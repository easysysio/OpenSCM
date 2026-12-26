// =============================================================================
// checkin.rs — one scmproxy check-in with the OpenSCM server
//
// POST /proxy/send with protocol 2 and role "proxy", signed with the proxy's
// own key (docs/design/1.2.0-scmproxy.md, R2). The reply must be signed by
// the pinned server key and repeat this request's nonce; the first reply pins
// the key (trust on first use, as for agents), later ones may hand over a
// rotated key. Identity files live in the proxy's own state folder. An
// UPGRADE in a verified reply is staged (upgrade.rs, 1.2.1) and reported as
// Status::Upgrading, for main to exit and systemd to apply it.
// =============================================================================
use scmcommon::crypto::{decode_public_key, sign_payload, verify_server_response};
use scmcommon::identity::{self, Identity};
use scmcommon::protocol::{check_binding, new_nonce, next_sent_at_ms, SignedRequest, SignedResponse, UnsignedPayload};
use scmcommon::trust::{check_trust, command_allowed, Trust};
use std::fs;
use tracing::{info, warn};

use crate::config::Config;

// The protocol scmproxy speaks (the server's PROXY_PROTOCOL).
pub const PROXY_PROTOCOL: i64 = 2;

// What the server said about this proxy.
#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Pending,
    Active,
    // The server did not know our ID (deleted there); the ID was cleared and
    // the next check-in registers again.
    Forgotten,
    // An upgrade to this version is staged: exit with upgrade::EXIT_UPGRADE.
    Upgrading(String),
    Other(String),
}

// ─────────────────────────────────────────────────────────────────────────────
// load_identity — this proxy's identity for the configured server, created
// on first use in the state folder.
// ─────────────────────────────────────────────────────────────────────────────
pub fn load_identity(cfg: &Config) -> Result<Identity, Box<dyn std::error::Error>> {
    let dir = cfg.state_dir();
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    identity::load_or_create_in(&dir, &identity::url_namespace(cfg.base_url()))
}

// ─────────────────────────────────────────────────────────────────────────────
// reset_server_key — forget the pinned server key, so the next registration
// reply pins the key the server presents. Returns the removed file, if any.
// ─────────────────────────────────────────────────────────────────────────────
pub fn reset_server_key(cfg: &Config) -> Result<Option<std::path::PathBuf>, Box<dyn std::error::Error>> {
    let id = load_identity(cfg)?;
    if id.server_pub_path.exists() {
        fs::remove_file(&id.server_pub_path)?;
        Ok(Some(id.server_pub_path))
    } else {
        Ok(None)
    }
}

// The host details a check-in reports.
fn host_payload(cfg: &Config, id: &Identity, nonce: &str, cert_sha256: Option<&str>) -> UnsignedPayload {
    let handshake = id.current_id == "0" || !id.server_pub_path.exists();
    let os = os_info::get();
    UnsignedPayload {
        id:               id.current_id.clone(),
        organization:     cfg.server.organization.clone(),
        hostname:         gethostname::gethostname().to_string_lossy().into_owned(),
        ver:              env!("CARGO_PKG_VERSION").to_string(),
        ip:               local_ip_address::local_ip().map(|i| i.to_string()).unwrap_or_else(|_| "0.0.0.0".into()),
        os:               format!("{} {}", os.os_type(), os.version()),
        arch:             std::env::consts::ARCH.to_string(),
        timestamp:        (next_sent_at_ms() / 1000).to_string(),
        public_key:       handshake.then(|| id.public_base64.clone()),
        enrollment_token: None,
        server_key:       fs::read_to_string(&id.server_pub_path).ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty()),
        protocol:         Some(PROXY_PROTOCOL),
        nonce:            Some(nonce.to_string()),
        sent_at_ms:       Some(next_sent_at_ms()),
        role:             Some("proxy".into()),
        agent_url:        cfg.listen.public_url.as_deref().map(|u| u.trim().trim_end_matches('/').to_string()),
        cert_sha256:      cert_sha256.map(str::to_string),
        upgrade_mode:     Some(crate::upgrade::upgrade_mode().to_string()),
        probe:            None,
        cmd_enabled:      None,
        ps_enabled:       None,
        cpu_usage:        None,
        mem_used_mb:      None,
        mem_total_mb:     None,
        disk_used_gb:     None,
        disk_total_gb:    None,
        uptime_secs:      None,
        containers:       None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// checkin — one signed check-in. Pins the server key from the first reply,
// saves the ID it is given, follows a key rotation, and reports the status.
// A reply not signed by the pinned key, or not answering this request, is
// refused and nothing is changed.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn checkin(cfg: &Config, http: &reqwest::Client, cert_sha256: Option<&str>) -> Result<Status, Box<dyn std::error::Error>> {
    let id = load_identity(cfg)?;
    let nonce = new_nonce();
    let payload = host_payload(cfg, &id, &nonce, cert_sha256);
    let signature = sign_payload(&payload, &id.signing_key)?;
    let url = format!("{}/proxy/send", cfg.base_url());

    let resp = http.post(&url).json(&SignedRequest { payload, signature }).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND && id.current_id != "0" {
        // Deleted on the server. Register again; the pinned key is KEPT — an
        // unsigned 404 is no reason to trust a new one.
        warn!("The server does not know proxy ID {}; registering again.", id.current_id);
        let _ = tokio::fs::remove_file(&id.id_path).await;
        return Ok(Status::Forgotten);
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let detail = resp.json::<serde_json::Value>().await.ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| "(no detail)".into());
        return Err(format!("server answered {status}: {detail}").into());
    }
    let reply: SignedResponse = resp.json().await?;
    let status = handle_reply(&id, &reply, &nonce)?;
    // handle_reply let it through, so the reply is signed by the pinned key.
    if reply.payload.get("command").and_then(|c| c.as_str()) == Some("UPGRADE") {
        match crate::upgrade::stage(cfg, http, &reply).await {
            Ok(version) => return Ok(Status::Upgrading(version)),
            Err(e) => warn!("Upgrade not applied: {e}"),
        }
    }
    Ok(status)
}

// ─────────────────────────────────────────────────────────────────────────────
// handle_reply — judge a reply and act on it (split out to test without a
// network). See checkin.
// ─────────────────────────────────────────────────────────────────────────────
pub fn handle_reply(id: &Identity, reply: &SignedResponse, nonce: &str) -> Result<Status, Box<dyn std::error::Error>> {
    let pinned = fs::read_to_string(&id.server_pub_path).ok();
    let trust = check_trust(pinned.as_deref(), reply);
    if trust == Trust::Rejected {
        return Err("SECURITY ALERT: the reply is not signed by the pinned server key; refused, the pin is kept. \
                    If the server was reinstalled, run `scmproxy --reset-server-key`.".into());
    }
    // A proxy always speaks protocol 2: every reply must answer this request.
    check_binding(&reply.payload, nonce, true).map_err(|e| format!("SECURITY ALERT: reply refused: {e}"))?;

    let p = &reply.payload;
    let command = p.get("command").and_then(|c| c.as_str());
    if !command_allowed(&trust, command) {
        return Err(format!("ignoring '{}': no server key is pinned yet", command.unwrap_or("")).into());
    }
    match trust {
        Trust::Unpinned => {
            // First contact: pin the key the reply carries, and only if the
            // reply is signed by it.
            let key = p.get("server_public_key").and_then(|k| k.as_str())
                .ok_or("the registration reply carries no server key")?;
            let verifier = decode_public_key(key)?;
            verify_server_response(p, &reply.signature, &verifier)
                .map_err(|_| "the registration reply is not signed by the key it carries")?;
            fs::write(&id.server_pub_path, key.trim())?;
            info!("Server public key pinned.");
        }
        Trust::Verified => {
            if let Some(next) = p.get("next_server_public_key").and_then(|k| k.as_str())
                && decode_public_key(next).is_ok()
            {
                let held = fs::read_to_string(&id.server_pub_path).unwrap_or_default();
                if held.trim() != next.trim() {
                    fs::write(&id.server_pub_path, next.trim())?;
                    if let Some(dir) = id.server_pub_path.parent() {
                        crate::upgrade::record_rotation(dir, reply);
                    }
                    info!("Server signing key rotated; now trusting the new key.");
                }
            }
        }
        Trust::Rejected => unreachable!("refused above"),
    }
    if command == Some("REGISTER")
        && let Some(new_id) = p.get("id").and_then(|v| v.as_i64())
        && new_id.to_string() != id.current_id
    {
        fs::write(&id.id_path, new_id.to_string())?;
        info!("Registered with the server as proxy ID {}.", new_id);
    }
    Ok(match p.get("status").and_then(|s| s.as_str()) {
        Some("pending") => Status::Pending,
        Some("active") => Status::Active,
        other => Status::Other(other.unwrap_or("").to_string()),
    })
}

