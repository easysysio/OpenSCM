// =============================================================================
// trust.rs — how far a server reply may be trusted, and what it may ask for
//
// A reply is Verified (signed by the pinned server key), Unpinned (no key yet:
// it may only register us) or Rejected. Upgrades come only from our own server
// and only to a newer version. docs/design/0.11.0-agent-protocol.md D1, D4.
// =============================================================================
use crate::crypto::{decode_public_key, verify_server_response};
use crate::protocol::SignedResponse;

// ─────────────────────────────────────────────────────────────────────────────
// How far a server reply can be trusted.
//   Verified — signed by the server key pinned on disk.
//   Unpinned — no key pinned yet (first registration, or after
//              `scmclient --reset-server-key`): the reply may only register
//              us and hand over the key to pin. It cannot run anything.
//   Rejected — a key is pinned and the reply is not signed by it. Refused and
//              the pinned key KEPT: dropping it on a bad reply is what let
//              anyone on the network make the agent trust a key of their
//              choosing (docs/design/0.11.0-agent-protocol.md, D1).
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Debug, PartialEq)]
pub enum Trust {
    Verified,
    Unpinned,
    Rejected,
}

// ─────────────────────────────────────────────────────────────────────────────
// check_trust — the decision above, for a reply and the pinned key (if any).
// ─────────────────────────────────────────────────────────────────────────────
pub fn check_trust(pinned_b64: Option<&str>, signed_res: &SignedResponse) -> Trust {
    let Some(pinned) = pinned_b64.map(str::trim).filter(|k| !k.is_empty()) else {
        return Trust::Unpinned;
    };
    match decode_public_key(pinned) {
        Ok(verifier) => match verify_server_response(&signed_res.payload, &signed_res.signature, &verifier) {
            Ok(()) => Trust::Verified,
            Err(_) => Trust::Rejected,
        },
        // A pinned key we cannot read is not "no key": refuse, never re-pin.
        Err(_) => Trust::Rejected,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// command_allowed — whether a reply at this trust level may carry `command`.
// Without a pinned key only registration (and doing nothing) is accepted.
// ─────────────────────────────────────────────────────────────────────────────
pub fn command_allowed(trust: &Trust, command: Option<&str>) -> bool {
    match trust {
        Trust::Verified => true,
        Trust::Unpinned => matches!(command, None | Some("REGISTER") | Some("NONE")),
        Trust::Rejected => false,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// upgrade_source — where an UPGRADE may be downloaded from, or why not.
//   • Only from our own server: a path, or a URL with the same scheme, host
//     and port as base_url. Never an address the reply merely names.
//   • Only to a newer version than the running one (no downgrades, which a
//     replayed old reply could otherwise cause).
// docs/design/0.11.0-agent-protocol.md, D4.
// ─────────────────────────────────────────────────────────────────────────────
pub fn upgrade_source(base_url: &str, url: &str, current: &str, target: &str) -> Result<String, String> {
    match (parse_version(current), parse_version(target)) {
        (Some(c), Some(t)) if t > c => {}
        (Some(_), Some(_)) => return Err(format!("v{target} is not newer than the running v{current}")),
        _ => return Err(format!("cannot compare versions '{current}' and '{target}'")),
    }
    let base = url::Url::parse(base_url).map_err(|e| format!("bad server URL: {e}"))?;
    if url.starts_with('/') && !url.starts_with("//") {
        return Ok(format!("{}{}", base_url.trim_end_matches('/'), url));
    }
    let target_url = url::Url::parse(url).map_err(|e| format!("bad upgrade URL: {e}"))?;
    if target_url.scheme() == base.scheme()
        && target_url.host_str() == base.host_str()
        && target_url.port_or_known_default() == base.port_or_known_default()
    {
        Ok(url.to_string())
    } else {
        Err(format!("{url} is not on this agent's server"))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// parse_version — "1.2.3" (anything after a '-' or '+' ignored) → (1, 2, 3).
// ─────────────────────────────────────────────────────────────────────────────
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??);
    if it.next().is_some() { return None; }
    Some(v)
}


#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};
    use ed25519_dalek::{Signer, SigningKey};

    // A reply signed by `key`, the way the server signs: serde_json bytes of
    // the payload value.
    fn reply(key: &SigningKey, payload: serde_json::Value) -> SignedResponse {
        let sig = key.sign(&serde_json::to_vec(&payload).unwrap());
        SignedResponse { payload, signature: general_purpose::STANDARD.encode(sig.to_bytes()) }
    }
    fn pub_b64(key: &SigningKey) -> String {
        general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
    }

    #[test]
    fn a_reply_signed_by_the_pinned_key_is_verified() {
        let server = SigningKey::from_bytes(&[1u8; 32]);
        let r = reply(&server, serde_json::json!({"command": "TEST"}));
        assert_eq!(check_trust(Some(&pub_b64(&server)), &r), Trust::Verified);
    }

    #[test]
    fn a_reply_signed_by_any_other_key_is_rejected_not_re_trusted() {
        let server = SigningKey::from_bytes(&[1u8; 32]);
        let attacker = SigningKey::from_bytes(&[2u8; 32]);
        let r = reply(&attacker, serde_json::json!({"command": "UPGRADE", "server_public_key": pub_b64(&attacker)}));
        assert_eq!(check_trust(Some(&pub_b64(&server)), &r), Trust::Rejected);
        // Garbage instead of a signature, or an unreadable pin, is no better.
        let mut bad = reply(&server, serde_json::json!({"command": "NONE"}));
        bad.signature = "not-a-signature".into();
        assert_eq!(check_trust(Some(&pub_b64(&server)), &bad), Trust::Rejected);
        assert_eq!(check_trust(Some("corrupt-pin"), &reply(&server, serde_json::json!({}))), Trust::Rejected);
    }

    #[test]
    fn without_a_pin_a_reply_may_only_register() {
        let anyone = SigningKey::from_bytes(&[3u8; 32]);
        let r = reply(&anyone, serde_json::json!({"command": "REGISTER"}));
        let t = check_trust(None, &r);
        assert_eq!(t, Trust::Unpinned);
        assert!(command_allowed(&t, Some("REGISTER")));
        assert!(command_allowed(&t, Some("NONE")));
        assert!(command_allowed(&t, None));
        assert!(!command_allowed(&t, Some("TEST")), "tests must not run on an unverified reply");
        assert!(!command_allowed(&t, Some("UPGRADE")), "upgrades must not run on an unverified reply");
        assert!(!command_allowed(&Trust::Rejected, Some("NONE")));
        assert!(command_allowed(&Trust::Verified, Some("UPGRADE")));
    }

    #[test]
    fn upgrades_come_only_from_our_own_server() {
        let base = "https://scm.example.com";
        assert_eq!(upgrade_source(base, "/agents/scmclient-x86_64-linux", "0.10.3", "0.10.4").unwrap(),
                   "https://scm.example.com/agents/scmclient-x86_64-linux");
        assert_eq!(upgrade_source("https://scm.example.com/", "/agents/a", "0.10.3", "0.10.4").unwrap(),
                   "https://scm.example.com/agents/a");
        assert!(upgrade_source(base, "https://scm.example.com:443/agents/a", "0.10.3", "0.10.4").is_ok());
        for evil in [
            "https://evil.example/agents/a",
            "http://scm.example.com/agents/a",        // scheme differs
            "https://scm.example.com:8443/agents/a",  // port differs
            "//evil.example/agents/a",                 // protocol-relative
            "https://scm.example.com.evil.example/a",
        ] {
            assert!(upgrade_source(base, evil, "0.10.3", "0.10.4").is_err(), "{evil} accepted");
        }
    }

    #[test]
    fn upgrades_never_go_backwards() {
        let base = "http://10.0.0.5:8000";
        assert!(upgrade_source(base, "/agents/a", "0.10.4", "0.10.4").is_err(), "same version");
        assert!(upgrade_source(base, "/agents/a", "0.10.4", "0.9.9").is_err(), "downgrade");
        assert!(upgrade_source(base, "/agents/a", "0.9.9", "0.10.0").is_ok(), "numeric, not text, order");
        assert!(upgrade_source(base, "/agents/a", "0.10.4", "unknown").is_err());
    }
}
