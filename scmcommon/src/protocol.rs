// =============================================================================
// protocol.rs — the agent protocol's messages, send clock and reply binding
//
// What an agent (or a proxy) sends to the server and gets back, and the two
// freshness rules of docs/design/0.11.0-agent-protocol.md D3: send times that
// never go backwards, and replies that must repeat the request's nonce.
// =============================================================================
use serde::{Deserialize, Serialize};

// The agent protocol this agent speaks (docs/design/0.11.0-agent-protocol.md,
// D5). 1: requests carry protocol, nonce and sent_at_ms, and replies must
// repeat the nonce.
pub const PROTOCOL: i64 = 1;

pub(crate) static LAST_SENT_AT_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

// ─────────────────────────────────────────────────────────────────────────────
// next_sent_at_ms — the send time for the next request: now in ms, but always
// later than the previous one. The server refuses a request that is not newer
// than the last it accepted (design D3), and heartbeats and results share this
// clock, so two results in the same millisecond, or a clock stepped back by
// NTP, must not make the agent send an older time.
// ─────────────────────────────────────────────────────────────────────────────
pub fn next_sent_at_ms() -> i64 {
    use std::sync::atomic::Ordering;
    let now = jiff::Timestamp::now().as_millisecond();
    let mut prev = LAST_SENT_AT_MS.load(Ordering::SeqCst);
    loop {
        let next = now.max(prev + 1);
        match LAST_SENT_AT_MS.compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// new_nonce — a fresh random nonce (128 bits, hex).
// ─────────────────────────────────────────────────────────────────────────────
pub fn new_nonce() -> String {
    let bytes: [u8; 16] = rand::random();
    hex::encode(bytes)
}

// ─────────────────────────────────────────────────────────────────────────────
// check_binding — whether a reply answers the request that carried `nonce`
// (design D3). A reply that says it speaks a protocol must repeat our nonce.
// One that does not is from a server older than protocol 1 — acceptable only
// until this agent has seen its server speak protocol 1 (`ratcheted`); after
// that, a reply without a protocol can only be a recording of an old one.
// Ok(true): the server speaks protocol 1.
// ─────────────────────────────────────────────────────────────────────────────
pub fn check_binding(reply: &serde_json::Value, nonce: &str, ratcheted: bool) -> Result<bool, String> {
    match reply.get("protocol").and_then(|p| p.as_i64()) {
        Some(_) => match reply.get("nonce").and_then(|n| n.as_str()) {
            Some(n) if n == nonce => Ok(true),
            _ => Err("the reply does not carry this request's nonce (a replayed reply?)".into()),
        },
        None if ratcheted => Err("the server speaks protocol 1 but this reply has no protocol (a replayed old reply?)".into()),
        None => Ok(false),
    }
}

// =========================
// MESSAGES
// =========================

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UnsignedPayload {
    pub id: String,
    pub organization: String,
    pub hostname: String,
    pub ver: String,
    pub ip: String,
    pub os: String,
    pub arch: String,
    pub timestamp: String,
    pub public_key: Option<String>,
    /// Golden enrollment token — sent only at first registration (id = 0).
    /// Omitted entirely otherwise so heartbeats never carry the secret and old
    /// servers see no new field. See docs/design/0.6.0-enrollment-tokens.md.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    /// The server public key this agent has pinned (base64), so during a key
    /// rotation the server signs with the key we trust and hands us the new
    /// one. Omitted until a key is pinned. See
    /// docs/design/0.11.0-agent-protocol.md, D2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
    /// Agent protocol version; see PROTOCOL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<i64>,
    /// Random per request; the server repeats it inside its signed reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Send time in ms since the epoch, never going backwards (next_sent_at_ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_at_ms: Option<i64>,
    /// "proxy" when scmproxy checks in (protocol 2); never sent by the agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// scmproxy only (1.2.1): the URL agents should use to reach it
    /// (`[listen] public_url`), and the SHA-256 of the certificate it serves
    /// them, so Systems → Proxies can show a ready install command
    /// (docs/design/1.2.0-scmproxy.md, R9 part 1). Never sent by the agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
    /// scmproxy only (1.2.1, R8): how this proxy can be upgraded —
    /// "service" (the packaged systemd service: it replaces itself on an
    /// UPGRADE), "container" (pull a new image) or "manual". Never sent by
    /// the agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade_mode: Option<String>,
    /// Agent only (1.2.2, R10): a request that asks the server to vouch for
    /// the proxy it came through, sent before the agent trusts that proxy's
    /// certificate. It carries no system information; the server answers
    /// with a signed VOUCH and records nothing else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<bool>,
    /// This agent's cmd_enabled / ps_enabled, so the server knows which fix
    /// scripts it may offer (1.1.0, docs/design/1.1.0-remediation.md). The
    /// agent still checks its own config before running any fix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmd_enabled:  Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ps_enabled:   Option<bool>,
    // Telemetry — optional so old servers ignore unknown fields gracefully.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_usage:    Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_mb:  Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_mb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_used_gb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_total_gb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs:  Option<u64>,
    /// App-container inventory (Docker / Podman). Omitted entirely on non-Linux
    /// or when no runtime is installed so old servers see no new field at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containers:   Option<Vec<DiscoveredContainer>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignedRequest<T> {
    pub payload: T,
    pub signature: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SignedResponse {
    pub payload: serde_json::Value,
    pub signature: String,
}

/// One discovered container, ready to ship in the heartbeat payload.
/// Mirrors the columns of the `containers` table 1-to-1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredContainer {
    pub runtime:         String,              // "docker" | "podman"
    pub runtime_id:      String,
    pub name:            String,
    pub image:           Option<String>,
    pub image_digest:    Option<String>,
    pub status:          Option<String>,
    pub ip:              Option<String>,
    pub is_privileged:   Option<bool>,
    pub run_user:        Option<String>,
    pub network_mode:    Option<String>,
    /// Stored as a JSON-encoded string for compact transit + cheap server-side storage.
    pub exposed_ports:   Option<String>,
    pub mounts:          Option<String>,
    pub capabilities_add: Option<String>,
    pub read_only_fs:    Option<bool>,
    pub restart_policy:  Option<String>,
    pub health_check:    Option<bool>,
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_must_carry_this_requests_nonce() {
        let ok = serde_json::json!({"protocol": 1, "nonce": "abc", "command": "TEST"});
        assert_eq!(check_binding(&ok, "abc", false), Ok(true));
        assert_eq!(check_binding(&ok, "abc", true), Ok(true));
        // A recording of a reply to an earlier request.
        let old = serde_json::json!({"protocol": 1, "nonce": "zzz", "command": "TEST"});
        assert!(check_binding(&old, "abc", true).is_err());
        let missing = serde_json::json!({"protocol": 1, "command": "TEST"});
        assert!(check_binding(&missing, "abc", false).is_err());
    }

    #[test]
    fn old_style_replies_are_accepted_only_until_the_server_spoke_protocol_1() {
        let legacy = serde_json::json!({"command": "TEST"});
        assert_eq!(check_binding(&legacy, "abc", false), Ok(false), "a server older than protocol 1");
        assert!(check_binding(&legacy, "abc", true).is_err(), "a replayed pre-upgrade reply");
    }

    #[test]
    fn the_send_clock_never_goes_backwards() {
        let mut prev = next_sent_at_ms();
        for _ in 0..10_000 {
            let t = next_sent_at_ms();
            assert!(t > prev, "{t} is not after {prev}");
            prev = t;
        }
        // Even if the wall clock falls far behind the last value sent.
        LAST_SENT_AT_MS.store(i64::MAX / 2, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(next_sent_at_ms(), i64::MAX / 2 + 1);
    }
}
