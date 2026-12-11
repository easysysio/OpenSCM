// =============================================================================
// identity.rs — a program's identity with one server, on disk
//
// Per server URL (its namespace): an Ed25519 key pair, the ID the server gave
// us, the pinned server key and the protocol marker, as client_<ns>.* and
// server_<ns>.* files in a key folder. The agent and scmproxy each use their
// own folder. An identity can be carried over to a new URL of the same server.
// =============================================================================
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::info;

use crate::crypto::write_private_file;

// Per-server identity: filesystem paths + loaded signing key + current id.
pub struct Identity {
    pub namespace:       String,
    pub id_path:         PathBuf,
    pub server_pub_path: PathBuf,
    pub protocol_path:   PathBuf,
    pub signing_key:     SigningKey,
    pub public_base64:   String,
    pub current_id:      String,
}

// ─────────────────────────────────────────────────────────────────────────────
// url_namespace — a consistent 8-character hex prefix for a server URL, used
// to name the identity files of each server.
// ─────────────────────────────────────────────────────────────────────────────
pub fn url_namespace(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.trim_end_matches('/').as_bytes());
    let result = hasher.finalize();
    hex::encode(result)[..8].to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// load_or_create_in — the identity for `namespace` in `key_dir`,
// generating a keypair on first use.
// ─────────────────────────────────────────────────────────────────────────────
pub fn load_or_create_in(key_dir: &Path, namespace: &str) -> Result<Identity, Box<dyn std::error::Error>> {
    let priv_path = key_dir.join(format!("client_{}.key", namespace));
    let pub_path  = key_dir.join(format!("client_{}.pub", namespace));

    // Generate keys on first run for this namespace.
    if !priv_path.exists() {
        info!("No identity found for namespace '{}'. Generating new Ed25519 keypair...", namespace);
        let mut csprng = OsRng;
        let signing_key   = SigningKey::generate(&mut csprng);
        let verifying_key = VerifyingKey::from(&signing_key);

        write_private_file(&priv_path, &general_purpose::STANDARD.encode(signing_key.to_bytes()))?;
        fs::write(&pub_path, general_purpose::STANDARD.encode(verifying_key.to_bytes()))?;
        info!("New keypair generated for namespace '{}'.", namespace);
    }
    load_in(key_dir, namespace)
}

// ─────────────────────────────────────────────────────────────────────────────
// load_in — read an existing identity; never generates one.
// ─────────────────────────────────────────────────────────────────────────────
pub fn load_in(key_dir: &Path, namespace: &str) -> Result<Identity, Box<dyn std::error::Error>> {
    let id_path         = key_dir.join(format!("client_{}.id",  namespace));
    let priv_path       = key_dir.join(format!("client_{}.key", namespace));
    let pub_path        = key_dir.join(format!("client_{}.pub", namespace));
    let server_pub_path = key_dir.join(format!("server_{}.pub", namespace));
    // Present once the server has been seen speaking protocol 1 (check_binding).
    let protocol_path   = key_dir.join(format!("server_{}.protocol", namespace));

    let current_id = if id_path.exists() {
        fs::read_to_string(&id_path)?.trim().to_string()
    } else {
        "0".to_string()
    };

    let private_base64 = fs::read_to_string(&priv_path)?;
    let private_bytes  = general_purpose::STANDARD.decode(private_base64.trim())?;
    let key_array: [u8; 32] = private_bytes
        .try_into()
        .map_err(|_| "Invalid private key length: expected 32 bytes")?;
    let signing_key = SigningKey::from_bytes(&key_array);

    let public_base64 = fs::read_to_string(&pub_path)?.trim().to_string();

    Ok(Identity {
        namespace: namespace.to_string(),
        id_path,
        server_pub_path,
        protocol_path,
        signing_key,
        public_base64,
        current_id,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// previous — the most recently registered identity of another server
// URL: one with an ID, a keypair and a pinned server key. When the configured
// URL changes, this is the identity that may still be ours on the new URL.
// ─────────────────────────────────────────────────────────────────────────────
pub fn previous(key_dir: &Path, current_ns: &str) -> Option<String> {
    let mut best: Option<(std::time::SystemTime, String)> = None;
    for entry in fs::read_dir(key_dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(ns) = name.strip_prefix("client_").and_then(|n| n.strip_suffix(".id")) else { continue };
        if ns == current_ns || ns.len() != 8 || !ns.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let id = fs::read_to_string(entry.path()).unwrap_or_default();
        let id = id.trim();
        if id.is_empty() || id == "0"
            || !key_dir.join(format!("client_{ns}.key")).exists()
            || !key_dir.join(format!("client_{ns}.pub")).exists()
            || !key_dir.join(format!("server_{ns}.pub")).exists()
        {
            continue;
        }
        let when = entry.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(t, _)| when > *t) {
            best = Some((when, ns.to_string()));
        }
    }
    best.map(|(_, ns)| ns)
}

// ─────────────────────────────────────────────────────────────────────────────
// adopt — copy the identity of namespace `from` to namespace `to`
// (ID, keypair, pinned server key, protocol and vouch markers), replacing
// what `to` had.
// The source is left in place, so switching the URL back still works.
// ─────────────────────────────────────────────────────────────────────────────
pub fn adopt(key_dir: &Path, from: &str, to: &str) -> Result<(), Box<dyn std::error::Error>> {
    for (prefix, ext) in [("client", "id"), ("client", "key"), ("client", "pub"),
                          ("server", "pub"), ("server", "protocol"), ("server", "vouch")] {
        let src = key_dir.join(format!("{prefix}_{from}.{ext}"));
        let dst = key_dir.join(format!("{prefix}_{to}.{ext}"));
        if !src.exists() {
            let _ = fs::remove_file(&dst);
            continue;
        }
        let body = fs::read_to_string(&src)?;
        if ext == "key" { write_private_file(&dst, &body)? } else { fs::write(&dst, body)? }
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    // A fresh, empty identity folder for one test.
    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("scmclient-ident-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    // A registered identity for `ns`: keypair, ID and pinned server key.
    fn registered(dir: &Path, ns: &str, id: &str, server_key: &str) {
        load_or_create_in(dir, ns).unwrap();
        fs::write(dir.join(format!("client_{ns}.id")), id).unwrap();
        fs::write(dir.join(format!("server_{ns}.pub")), server_key).unwrap();
    }

    #[test]
    fn the_previous_identity_is_another_urls_registered_one() {
        let dir = scratch_dir("prev");
        // Nothing but the current URL's fresh identity: nothing to carry over.
        load_or_create_in(&dir, "aaaaaaaa").unwrap();
        assert_eq!(previous(&dir, "aaaaaaaa"), None);
        // Unregistered (ID 0) and unpinned identities do not count.
        registered(&dir, "bbbbbbbb", "0", "k");
        load_or_create_in(&dir, "cccccccc").unwrap();
        fs::write(dir.join("client_cccccccc.id"), "7").unwrap();
        assert_eq!(previous(&dir, "aaaaaaaa"), None);
        // A registered, pinned identity of another URL does.
        registered(&dir, "dddddddd", "42", "k");
        assert_eq!(previous(&dir, "aaaaaaaa").as_deref(), Some("dddddddd"));
        // The most recently registered wins.
        std::thread::sleep(std::time::Duration::from_millis(20));
        registered(&dir, "eeeeeeee", "43", "k");
        assert_eq!(previous(&dir, "aaaaaaaa").as_deref(), Some("eeeeeeee"));
        // Never the current URL's own.
        assert_eq!(previous(&dir, "eeeeeeee").as_deref(), Some("dddddddd"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adopting_carries_id_keys_and_pin_and_keeps_the_source() {
        let dir = scratch_dir("adopt");
        registered(&dir, "11111111", "42", "server-key");
        fs::write(dir.join("server_11111111.protocol"), "1").unwrap();
        let old = load_in(&dir, "11111111").unwrap();
        // The new URL already generated a keypair of its own this cycle.
        let fresh = load_or_create_in(&dir, "22222222").unwrap();
        assert_ne!(fresh.public_base64, old.public_base64);

        adopt(&dir, "11111111", "22222222").unwrap();
        let now = load_in(&dir, "22222222").unwrap();
        assert_eq!(now.current_id, "42");
        assert_eq!(now.public_base64, old.public_base64);
        assert_eq!(now.signing_key.to_bytes(), old.signing_key.to_bytes());
        assert_eq!(fs::read_to_string(&now.server_pub_path).unwrap(), "server-key");
        assert!(now.protocol_path.exists());
        assert!(dir.join("client_11111111.id").exists(), "the old URL's identity stays");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("client_22222222.key")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the copied private key stays private");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
