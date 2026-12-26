// =============================================================================
// upgrade.rs — remote upgrade of scmproxy itself (1.2.1)
//
// docs/design/1.2.0-scmproxy.md, R8. The proxy runs unprivileged and cannot
// write its own binary, so an upgrade happens in two halves:
//
//   stage (the running proxy, as `scmproxy`) — on an UPGRADE reply signed by
//     the pinned server key: download the binary from its own server, check
//     the SHA-256 the reply names and that it is newer, and leave the binary
//     and the signed reply in <state_dir>/upgrade/. The proxy then exits with
//     EXIT_UPGRADE and systemd starts it again.
//
//   apply (`scmproxy --apply-staged-upgrade`, run as root by systemd's
//     `ExecStartPre=+` before every start) — trusts nothing in the state
//     folder on its own, since the scmproxy account can write there. It keeps
//     its own root-owned copy of the server key (ROOT_KEY_PATH), follows key
//     rotations only through replies signed by the key it already has, and
//     swaps the binary only if the staged reply verifies against that key,
//     names an UPGRADE to a newer version, and the staged bytes match its
//     hash, are built for this CPU and run. The staged files are removed
//     whatever the outcome, so a bad stage is not retried on every start.
//
// A container (SCMPROXY_UPGRADE=container) or a proxy run by hand never
// stages: it is upgraded with its image or package.
// =============================================================================
use scmcommon::crypto::{decode_public_key, verify_server_response};
use scmcommon::identity::url_namespace;
use scmcommon::protocol::SignedResponse;
use scmcommon::trust::{parse_version, upgrade_source};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

use crate::config::Config;

// The privileged step's own copy of the server key: root-owned, outside the
// state folder.
pub const ROOT_KEY_PATH: &str = "/etc/openscm/scmproxy.server-key";
// Exit code of a proxy that staged an upgrade (systemd restarts it).
pub const EXIT_UPGRADE: u8 = 3;
// An upgrade download may take far longer than a check-in.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
// Nothing staged larger than this is read (an scmproxy binary is ~10 MB).
const MAX_BINARY: u64 = 200 * 1024 * 1024;

// ─────────────────────────────────────────────────────────────────────────────
// upgrade_mode — how this proxy is upgraded, from SCMPROXY_UPGRADE (set by
// the packaged systemd unit and the container image): "service", "container"
// or "manual". Reported at every check-in; only "service" stages upgrades.
// ─────────────────────────────────────────────────────────────────────────────
pub fn upgrade_mode() -> &'static str {
    match std::env::var("SCMPROXY_UPGRADE").as_deref().map(str::trim) {
        Ok("service") => "service",
        Ok("container") => "container",
        _ => "manual",
    }
}

fn staging_dir(state_dir: &Path) -> PathBuf { state_dir.join("upgrade") }
fn rotations_dir(state_dir: &Path) -> PathBuf { state_dir.join("key-rotations") }

// ─────────────────────────────────────────────────────────────────────────────
// marked_version — the version in scmproxy's <<OPENSCM_PROXY_VERSION:x.y.z>>
// marker (see main.rs), or None when the bytes carry none. The first
// occurrence followed by a version: this very function's PREFIX is also in
// the binary, and the linker decides whether it comes first.
// ─────────────────────────────────────────────────────────────────────────────
pub fn marked_version(bytes: &[u8]) -> Option<String> {
    const PREFIX: &[u8] = b"<<OPENSCM_PROXY_VERSION:";
    let mut from = 0;
    while let Some(pos) = bytes[from..].windows(PREFIX.len()).position(|w| w == PREFIX) {
        let start = from + pos + PREFIX.len();
        from = start;
        let tail = &bytes[start..bytes.len().min(start + 32)];
        let Some(end) = tail.windows(2).position(|w| w == b">>") else { continue };
        let v = &tail[..end];
        if !v.is_empty() && v[0].is_ascii_digit()
            && v.iter().all(|c| c.is_ascii_alphanumeric() || b".-+".contains(c))
        {
            return std::str::from_utf8(v).ok().map(str::to_string);
        }
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// built_for_this_cpu — an ELF executable for the CPU this proxy runs on
// (x86_64 or aarch64). Anything else would leave a proxy that cannot start.
// ─────────────────────────────────────────────────────────────────────────────
fn built_for_this_cpu(bytes: &[u8]) -> bool {
    if bytes.len() < 20 || &bytes[..4] != b"\x7fELF" || bytes[5] != 1 {
        return false; // not ELF, or not little-endian
    }
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    match std::env::consts::ARCH {
        "x86_64" => machine == 0x3E,
        "aarch64" => machine == 0xB7,
        _ => false,
    }
}

// The order an UPGRADE reply carries.
struct Order { url: String, sha256: String, version: String }

fn order(reply: &SignedResponse) -> Result<Order, String> {
    let p = &reply.payload;
    if p.get("command").and_then(|c| c.as_str()) != Some("UPGRADE") {
        return Err("the staged reply is not an UPGRADE".into());
    }
    let field = |k: &str| p.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    Ok(Order {
        url: field("upgrade_url").ok_or("the UPGRADE names no URL")?,
        sha256: field("upgrade_sha256").ok_or("the UPGRADE names no SHA-256")?.to_lowercase(),
        version: field("upgrade_version").ok_or("the UPGRADE names no version")?,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// check_binary — the checks both halves make on the bytes: the hash the
// signed reply names, scmproxy's marker with that version, and this CPU.
// ─────────────────────────────────────────────────────────────────────────────
fn check_binary(bytes: &[u8], o: &Order) -> Result<(), String> {
    let got = format!("{:x}", Sha256::digest(bytes));
    if got != o.sha256 {
        return Err(format!("SHA-256 mismatch: expected {}, got {}", o.sha256, got));
    }
    match marked_version(bytes) {
        Some(v) if v == o.version => {}
        Some(v) => return Err(format!("the binary says it is v{v}, not v{}", o.version)),
        None => return Err("the binary is not an scmproxy (no version marker)".into()),
    }
    if !built_for_this_cpu(bytes) {
        return Err(format!("the binary is not a Linux executable for {}", std::env::consts::ARCH));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// stage — the unprivileged half. On success the binary and the reply are in
// <state_dir>/upgrade/ and the caller exits with EXIT_UPGRADE. Returns the
// version staged.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn stage(cfg: &Config, http: &reqwest::Client, reply: &SignedResponse) -> Result<String, String> {
    let o = order(reply)?;
    if upgrade_mode() != "service" {
        return Err(format!(
            "this proxy runs as '{}', not as the packaged service, and cannot replace itself; \
             upgrade its {} to v{}",
            upgrade_mode(), if upgrade_mode() == "container" { "image" } else { "package" }, o.version
        ));
    }
    let url = upgrade_source(cfg.base_url(), &o.url, env!("CARGO_PKG_VERSION"), &o.version)?;
    info!("Upgrade to v{} requested — downloading from {}", o.version, url);
    let resp = http.get(&url).timeout(DOWNLOAD_TIMEOUT).send().await
        .map_err(|e| format!("upgrade download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("upgrade download failed with HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("upgrade download failed: {e}"))?;
    check_binary(&bytes, &o)?;

    let dir = staging_dir(&cfg.state_dir());
    let _ = tokio::fs::remove_dir_all(&dir).await;
    tokio::fs::create_dir_all(&dir).await.map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let json = serde_json::to_vec(reply).map_err(|e| e.to_string())?;
    let not_staged = |e: std::io::Error| format!("cannot stage the upgrade in {}: {e}", dir.display());
    tokio::fs::write(dir.join("scmproxy.new"), &bytes).await.map_err(not_staged)?;
    tokio::fs::write(dir.join("reply.json"), json).await.map_err(not_staged)?;
    info!("Upgrade to v{} verified and staged; restarting to apply it.", o.version);
    Ok(o.version)
}

// ─────────────────────────────────────────────────────────────────────────────
// record_rotation — keep a reply that rotated the server key, signed by the
// old key and naming the new one, so the privileged step can follow the
// rotation from the key it trusts. Called by the check-in after it switched.
// ─────────────────────────────────────────────────────────────────────────────
pub fn record_rotation(state_dir: &Path, reply: &SignedResponse) {
    let dir = rotations_dir(state_dir);
    let name = format!("{:020}.json", jiff::Timestamp::now().as_millisecond());
    if let Err(e) = fs::create_dir_all(&dir)
        .and_then(|_| fs::write(dir.join(name), serde_json::to_vec(reply).unwrap_or_default()))
    {
        warn!("Could not record the server key rotation for upgrades: {e}");
    }
}

// What the privileged step works on (paths are parameters for the tests).
pub struct ApplyPaths {
    pub state_dir: PathBuf,
    // The proxy's pinned server key, server_<ns>.pub in the state folder.
    pub pinned_key: PathBuf,
    // The root-owned copy (ROOT_KEY_PATH).
    pub root_key: PathBuf,
    // The binary to replace (/usr/bin/scmproxy).
    pub exe: PathBuf,
}

impl ApplyPaths {
    // ─────────────────────────────────────────────────────────────────────
    // for_config — the real paths for a config, computed without creating
    // anything (this runs as root, and the state folder is the proxy's).
    // ─────────────────────────────────────────────────────────────────────
    pub fn for_config(cfg: &Config) -> std::io::Result<ApplyPaths> {
        let state_dir = cfg.state_dir();
        Ok(ApplyPaths {
            pinned_key: state_dir.join(format!("server_{}.pub", url_namespace(cfg.base_url()))),
            state_dir,
            root_key: PathBuf::from(ROOT_KEY_PATH),
            exe: std::env::current_exe()?,
        })
    }
}

#[derive(Debug, PartialEq)]
pub enum Applied {
    Nothing,
    Upgraded(String),
}

// A regular file (never a link) no larger than MAX_BINARY, read whole.
fn read_regular(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.len() > MAX_BINARY {
        return Err(format!("{} is not a regular file of a sensible size", path.display()));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_reply(path: &Path) -> Result<SignedResponse, String> {
    serde_json::from_slice(&read_regular(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn signed_by(reply: &SignedResponse, key_b64: &str) -> bool {
    decode_public_key(key_b64.trim())
        .map(|k| verify_server_response(&reply.payload, &reply.signature, &k).is_ok())
        .unwrap_or(false)
}

// ─────────────────────────────────────────────────────────────────────────────
// sync_root_key — the root copy of the server key. Taken once from the
// proxy's pinned key when there is none yet; afterwards changed only by
// recorded rotations signed by the key it holds (a chain is followed in
// order). The rotation records are removed once read.
// ─────────────────────────────────────────────────────────────────────────────
fn sync_root_key(paths: &ApplyPaths) -> Option<String> {
    let mut key = fs::read_to_string(&paths.root_key).ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
    if key.is_none() {
        let pinned = read_regular(&paths.pinned_key).ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|k| k.trim().to_string())
            .filter(|k| decode_public_key(k).is_ok())?;
        if let Err(e) = write_root_file(&paths.root_key, pinned.as_bytes(), 0o600) {
            warn!("Cannot keep the server key for upgrades in {}: {e}", paths.root_key.display());
            return None;
        }
        info!("Server key for upgrades kept in {}.", paths.root_key.display());
        key = Some(pinned);
    }
    let mut key = key?;
    let dir = rotations_dir(&paths.state_dir);
    let mut files: Vec<PathBuf> = fs::read_dir(&dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    let replies: Vec<SignedResponse> = files.iter().filter_map(|f| read_reply(f).ok()).collect();
    loop {
        let next = replies.iter().find_map(|r| {
            let n = r.payload.get("next_server_public_key")?.as_str()?.trim().to_string();
            (n != key && signed_by(r, &key) && decode_public_key(&n).is_ok()).then_some(n)
        });
        match next {
            Some(n) => {
                if let Err(e) = write_root_file(&paths.root_key, n.as_bytes(), 0o600) {
                    warn!("Cannot follow the server key rotation in {}: {e}", paths.root_key.display());
                    break;
                }
                info!("Server key for upgrades follows a rotation.");
                key = n;
            }
            None => break,
        }
    }
    let _ = fs::remove_dir_all(&dir);
    Some(key)
}

// ─────────────────────────────────────────────────────────────────────────────
// write_root_file — write next to `path` and rename over it.
// ─────────────────────────────────────────────────────────────────────────────
fn write_root_file(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    fs::rename(&tmp, path)
}

// ─────────────────────────────────────────────────────────────────────────────
// apply_staged — the privileged half (see the file header). `running` is the
// version of the binary being replaced; `runs` checks that a written binary
// starts and reports the version (`scmproxy --version`).
// ─────────────────────────────────────────────────────────────────────────────
pub fn apply_staged(
    paths: &ApplyPaths,
    running: &str,
    runs: &dyn Fn(&Path, &str) -> Result<(), String>,
) -> Result<Applied, String> {
    let key = sync_root_key(paths);
    let dir = staging_dir(&paths.state_dir);
    if fs::symlink_metadata(&dir).is_err() {
        return Ok(Applied::Nothing);
    }
    let result = (|| {
        let key = key.ok_or("no server key is kept for upgrades yet (the proxy has not registered)")?;
        let reply = read_reply(&dir.join("reply.json"))?;
        if !signed_by(&reply, &key) {
            return Err(format!(
                "the staged UPGRADE is not signed by the server key in {}; refused. \
                 If the server was reinstalled, remove that file and run scmproxy --reset-server-key",
                paths.root_key.display()
            ));
        }
        let o = order(&reply)?;
        match (parse_version(running), parse_version(&o.version)) {
            (Some(c), Some(t)) if t > c => {}
            _ => return Err(format!("v{} is not newer than the installed v{running}", o.version)),
        }
        let bytes = read_regular(&dir.join("scmproxy.new"))?;
        check_binary(&bytes, &o)?;

        let tmp = paths.exe.with_extension("upgrade");
        let _ = fs::remove_file(&tmp);
        write_root_file(&tmp, &bytes, 0o755).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        if let Err(e) = runs(&tmp, &o.version) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, &paths.exe).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", paths.exe.display())
        })?;
        Ok(Applied::Upgraded(o.version))
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

// ─────────────────────────────────────────────────────────────────────────────
// runs_and_reports — the real `runs` check: `<binary> --version` prints the
// version it was staged as.
// ─────────────────────────────────────────────────────────────────────────────
pub fn runs_and_reports(binary: &Path, version: &str) -> Result<(), String> {
    let out = std::process::Command::new(binary).arg("--version").output()
        .map_err(|e| format!("the new binary does not start: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && text.split_whitespace().any(|w| w == version) {
        Ok(())
    } else {
        Err(format!("the new binary does not report v{version} (it printed '{}')", text.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};

    fn b64(b: &[u8]) -> String { general_purpose::STANDARD.encode(b) }
    fn key(n: u8) -> SigningKey { SigningKey::from_bytes(&[n; 32]) }
    fn pubkey(k: &SigningKey) -> String { b64(k.verifying_key().as_bytes()) }
    fn sign(k: &SigningKey, payload: serde_json::Value) -> SignedResponse {
        let sig = k.sign(&serde_json::to_vec(&payload).unwrap());
        SignedResponse { payload, signature: b64(&sig.to_bytes()) }
    }

    // A fake scmproxy for this CPU: an ELF header and the marker.
    fn binary(version: &str) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        let m: u16 = if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E };
        b[18..20].copy_from_slice(&m.to_le_bytes());
        b.extend_from_slice(format!("<<OPENSCM_PROXY_VERSION:{version}>>").as_bytes());
        b
    }

    fn upgrade_reply(k: &SigningKey, bin: &[u8], version: &str) -> SignedResponse {
        sign(k, serde_json::json!({
            "command": "UPGRADE", "status": "active",
            "upgrade_url": "/agents/scmproxy-x86_64-linux",
            "upgrade_sha256": format!("{:x}", Sha256::digest(bin)),
            "upgrade_version": version,
        }))
    }

    struct Env { paths: ApplyPaths, _dir: PathBuf }

    fn env(tag: &str) -> Env {
        let dir = std::env::temp_dir().join(format!("scmproxy-upgrade-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin").join("scmproxy");
        fs::write(&exe, binary("1.2.1")).unwrap();
        fs::write(state.join("server_ns.pub"), pubkey(&key(1))).unwrap();
        Env {
            paths: ApplyPaths { pinned_key: state.join("server_ns.pub"), state_dir: state, root_key: dir.join("root.key"), exe },
            _dir: dir,
        }
    }

    fn stage_files(e: &Env, bin: &[u8], reply: &SignedResponse) {
        let d = staging_dir(&e.paths.state_dir);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("scmproxy.new"), bin).unwrap();
        fs::write(d.join("reply.json"), serde_json::to_vec(reply).unwrap()).unwrap();
    }

    fn ok_runs(_: &Path, _: &str) -> Result<(), String> { Ok(()) }

    #[test]
    fn the_marker_is_found_past_a_bare_prefix() {
        assert_eq!(marked_version(b"<<OPENSCM_PROXY_VERSION:\x00>>x<<OPENSCM_PROXY_VERSION:1.2.2>>").as_deref(), Some("1.2.2"));
        assert_eq!(marked_version(b"<<OPENSCM_PROXY_VERSION:"), None);
    }

    #[test]
    fn nothing_staged_does_nothing_but_keeps_the_server_key() {
        let e = env("nothing");
        assert_eq!(apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap(), Applied::Nothing);
        assert_eq!(fs::read_to_string(&e.paths.root_key).unwrap(), pubkey(&key(1)), "taken from the pin once");
        assert_eq!(fs::read(&e.paths.exe).unwrap(), binary("1.2.1"));
    }

    #[test]
    fn a_signed_newer_matching_upgrade_replaces_the_binary_and_clears_the_stage() {
        let e = env("good");
        let bin = binary("1.2.2");
        stage_files(&e, &bin, &upgrade_reply(&key(1), &bin, "1.2.2"));
        assert_eq!(apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap(), Applied::Upgraded("1.2.2".into()));
        assert_eq!(fs::read(&e.paths.exe).unwrap(), bin);
        assert!(!staging_dir(&e.paths.state_dir).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&e.paths.exe).unwrap().permissions().mode() & 0o777, 0o755);
        }
    }

    #[test]
    fn the_root_copy_of_the_key_wins_over_a_rewritten_pin() {
        let e = env("repin");
        assert_eq!(apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap(), Applied::Nothing);
        // The scmproxy account rewrites its pin and signs its own UPGRADE.
        fs::write(&e.paths.pinned_key, pubkey(&key(7))).unwrap();
        let bin = binary("9.9.9");
        stage_files(&e, &bin, &upgrade_reply(&key(7), &bin, "9.9.9"));
        let err = apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap_err();
        assert!(err.contains("not signed"), "{err}");
        assert_eq!(fs::read(&e.paths.exe).unwrap(), binary("1.2.1"), "unchanged");
        assert!(!staging_dir(&e.paths.state_dir).exists(), "a refused stage is cleared");
    }

    #[test]
    fn bad_hash_older_version_wrong_marker_or_failing_binary_are_refused() {
        let cases: Vec<(&str, Vec<u8>, SignedResponse, &str)> = {
            let good = binary("1.2.2");
            let mut tampered = good.clone();
            tampered.push(0);
            vec![
                ("hash", tampered, upgrade_reply(&key(1), &good, "1.2.2"), "SHA-256"),
                ("older", binary("1.2.0"), upgrade_reply(&key(1), &binary("1.2.0"), "1.2.0"), "not newer"),
                ("same", binary("1.2.1"), upgrade_reply(&key(1), &binary("1.2.1"), "1.2.1"), "not newer"),
                ("marker", binary("1.2.3"), upgrade_reply(&key(1), &binary("1.2.3"), "1.2.2"), "says it is v1.2.3"),
                ("notelf", b"<<OPENSCM_PROXY_VERSION:1.2.2>>".to_vec(),
                    upgrade_reply(&key(1), b"<<OPENSCM_PROXY_VERSION:1.2.2>>", "1.2.2"), "Linux executable"),
                ("unsigned", good.clone(), {
                    let mut r = upgrade_reply(&key(1), &good, "1.2.2");
                    r.payload["upgrade_version"] = serde_json::json!("1.2.3");
                    r
                }, "not signed"),
            ]
        };
        for (tag, bin, reply, want) in cases {
            let e = env(tag);
            stage_files(&e, &bin, &reply);
            let err = apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap_err();
            assert!(err.contains(want), "{tag}: {err}");
            assert_eq!(fs::read(&e.paths.exe).unwrap(), binary("1.2.1"), "{tag}: unchanged");
            assert!(!staging_dir(&e.paths.state_dir).exists(), "{tag}: cleared");
        }
        // A binary that does not start is not swapped in.
        let e = env("noexec");
        let bin = binary("1.2.2");
        stage_files(&e, &bin, &upgrade_reply(&key(1), &bin, "1.2.2"));
        let err = apply_staged(&e.paths, "1.2.1", &|_, _| Err("does not start".into())).unwrap_err();
        assert!(err.contains("does not start"));
        assert_eq!(fs::read(&e.paths.exe).unwrap(), binary("1.2.1"));
        assert!(!e.paths.exe.with_extension("upgrade").exists());
    }

    #[test]
    fn a_rotation_signed_by_the_kept_key_is_followed_and_a_forged_one_is_not() {
        let e = env("rotate");
        assert_eq!(apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap(), Applied::Nothing);
        // A forged rotation (signed by another key) and a real one, 1 → 2.
        record_rotation(&e.paths.state_dir, &sign(&key(7), serde_json::json!({"next_server_public_key": pubkey(&key(8))})));
        std::thread::sleep(std::time::Duration::from_millis(2));
        record_rotation(&e.paths.state_dir, &sign(&key(1), serde_json::json!({"next_server_public_key": pubkey(&key(2))})));
        let bin = binary("1.2.2");
        stage_files(&e, &bin, &upgrade_reply(&key(2), &bin, "1.2.2"));
        assert_eq!(apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap(), Applied::Upgraded("1.2.2".into()));
        assert_eq!(fs::read_to_string(&e.paths.root_key).unwrap(), pubkey(&key(2)));
        assert!(!rotations_dir(&e.paths.state_dir).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_staged_file_is_not_read() {
        let e = env("link");
        let bin = binary("1.2.2");
        stage_files(&e, &bin, &upgrade_reply(&key(1), &bin, "1.2.2"));
        let d = staging_dir(&e.paths.state_dir);
        let real = d.join("elsewhere");
        fs::rename(d.join("scmproxy.new"), &real).unwrap();
        std::os::unix::fs::symlink(&real, d.join("scmproxy.new")).unwrap();
        let err = apply_staged(&e.paths, "1.2.1", &ok_runs).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
        assert_eq!(fs::read(&e.paths.exe).unwrap(), binary("1.2.1"));
    }

    #[test]
    fn only_the_packaged_service_stages() {
        // SAFETY: tests in this module that read the variable run serially here.
        unsafe { std::env::remove_var("SCMPROXY_UPGRADE"); }
        assert_eq!(upgrade_mode(), "manual");
        unsafe { std::env::set_var("SCMPROXY_UPGRADE", "container"); }
        assert_eq!(upgrade_mode(), "container");
        unsafe { std::env::set_var("SCMPROXY_UPGRADE", "service"); }
        assert_eq!(upgrade_mode(), "service");
        unsafe { std::env::remove_var("SCMPROXY_UPGRADE"); }
    }
}
