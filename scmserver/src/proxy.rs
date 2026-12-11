// =============================================================================
// proxy.rs — scmproxy: its check-in endpoint and the Systems → Proxies page
//
// scmproxy speaks the agent protocol (version 2, role "proxy") on its own
// endpoint, POST /proxy/send, and lives in its own table, `proxies`, never in
// `systems`: a proxy is not checked, grouped, linked to policies or counted
// toward plan limits. A proxy always enrolls as pending — an enrollment token
// does not approve it — and only an Admin approves or deletes one.
// docs/design/1.2.0-scmproxy.md (R2, R6). From 1.2.1 it also keeps what a
// proxy reports about how agents reach it (R9 part 1), for the install
// command on Systems → New System, and an Admin can upgrade a proxy run as
// the packaged service from Systems → Proxies (R8): the check-in reply then
// carries UPGRADE, handed out with the agents' retry rules.
// =============================================================================

use axum::extract::{Extension, Path, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sqlx::SqlitePool;
use std::sync::Arc;
use tera::{Context, Tera};
use tracing::{debug, error, info, warn};

use crate::auth;
use crate::client::{claim_request, decode_public_key, reject, sign_response_for, verify_signature, within_clock_window, Table};
use crate::handlers::{render_template, ClientIp};
use crate::models::{AuthSession, ErrorQuery, SignedRequest, SignedResult, UnsignedPayload, UserRole};

// The protocol scmproxy speaks: protocol 1 plus `role: "proxy"`.
pub const PROXY_PROTOCOL: i64 = 2;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: bind_proxy_reply
// The reply repeats the request's nonce inside the signed payload, as for
// agents (0.11.0, D3), and names the protocol it answers in.
// ─────────────────────────────────────────────────────────────────────────────
fn bind_proxy_reply(reply: &mut serde_json::Value, payload: &UnsignedPayload) {
    reply["protocol"] = serde_json::json!(PROXY_PROTOCOL);
    if let Some(n) = &payload.nonce {
        reply["nonce"] = serde_json::json!(n);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: active_server_key
// The organization's active server public key, handed out at registration
// and when the proxy asks for it again (it sends its own key).
// ─────────────────────────────────────────────────────────────────────────────
async fn active_server_key(pool: &SqlitePool, tenant_id: &str) -> Option<String> {
    sqlx::query_scalar("SELECT public_key FROM tenant_keys WHERE tenant_id = ? AND is_active = 1")
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| {
            error!("Failed to fetch the server public key for tenant '{}': {}", tenant_id, e);
            None
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: signed
// Sign the reply with the key the proxy holds (rotation grace, as for
// agents) and return it.
// ─────────────────────────────────────────────────────────────────────────────
async fn signed(pool: &SqlitePool, tenant_id: &str, mut reply: serde_json::Value, payload: &UnsignedPayload) -> axum::response::Response {
    bind_proxy_reply(&mut reply, payload);
    match sign_response_for(pool, tenant_id, reply, payload.server_key.as_deref()).await {
        Ok(s) => (StatusCode::OK, Json(s)).into_response(),
        Err(e) => {
            error!("Failed to sign a proxy reply for tenant '{}': {}", tenant_id, e);
            reject(StatusCode::INTERNAL_SERVER_ERROR, "Signing error")
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /proxy/send  [scmproxy — no session auth, Ed25519 signed]
// Registration (id 0) and heartbeat (id > 0) of an scmproxy. Requires
// protocol 2 with role "proxy", a nonce and a fresh send time. A new proxy
// is pending until an Admin approves it; its replies carry no commands in
// 1.2.0's first milestone (the relay comes with milestone 2).
// ─────────────────────────────────────────────────────────────────────────────
pub async fn send(
    Extension(pool): Extension<SqlitePool>,
    ip: ClientIp,
    Json(signed_req): Json<SignedRequest>,
) -> impl IntoResponse {
    let payload: UnsignedPayload = match serde_json::from_str(signed_req.payload.get()) {
        Ok(p) => p,
        Err(e) => {
            warn!("Proxy check-in with an unreadable payload: {}", e);
            return reject(StatusCode::BAD_REQUEST, "Invalid payload");
        }
    };
    if payload.role.as_deref() != Some("proxy") {
        return reject(StatusCode::BAD_REQUEST, "This endpoint is for scmproxy; agents check in at /send");
    }
    if payload.protocol != Some(PROXY_PROTOCOL) {
        return reject(
            StatusCode::BAD_REQUEST,
            &format!("scmproxy must speak protocol {PROXY_PROTOCOL}; upgrade the proxy or the server"),
        );
    }
    if payload.nonce.as_deref().is_none_or(str::is_empty) {
        return reject(StatusCode::BAD_REQUEST, "A proxy request needs a nonce");
    }
    let Ok(id) = payload.id.parse::<i64>() else {
        return reject(StatusCode::BAD_REQUEST, "Invalid ID");
    };
    let tenant_id = if payload.organization.is_empty() { "default" } else { payload.organization.as_str() };

    let tenant_exists: bool = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tenants WHERE id = ?")
        .bind(tenant_id)
        .fetch_one(&pool)
        .await
        .map(|n| n > 0)
        .unwrap_or(false);
    if !tenant_exists {
        warn!("REJECTED: proxy '{}' named a non-existent organization '{}'.", payload.hostname, tenant_id);
        return reject(StatusCode::FORBIDDEN, "Unauthorized: Tenant does not exist");
    }

    if id == 0 {
        register(&pool, &ip, tenant_id, &signed_req, &payload).await
    } else {
        heartbeat(&pool, tenant_id, id, &signed_req, &payload).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// register — a proxy presenting its key. The request must be signed by that
// key. A key already enrolled gets its existing ID and status back; a new
// one is stored as pending, whatever enrollment token it carries.
// ─────────────────────────────────────────────────────────────────────────────
async fn register(
    pool: &SqlitePool,
    ip: &ClientIp,
    tenant_id: &str,
    signed_req: &SignedRequest,
    payload: &UnsignedPayload,
) -> axum::response::Response {
    let Some(pub_key) = payload.public_key.as_deref() else {
        return reject(StatusCode::BAD_REQUEST, "Registration requires a public key");
    };
    if decode_public_key(pub_key).is_err() {
        return reject(StatusCode::BAD_REQUEST, "Invalid public key format");
    }
    if let Err(e) = verify_signature(&signed_req.payload, &signed_req.signature, pub_key) {
        warn!("REJECTED: proxy registration for '{}' is not signed by the key it presents: {}", payload.hostname, e);
        return reject(StatusCode::UNAUTHORIZED, "Registration is not signed by the presented key");
    }
    if let Err(resp) = within_clock_window(payload.sent_at_ms) {
        return resp;
    }
    if payload.enrollment_token.as_deref().is_some_and(|t| !t.is_empty()) {
        info!("Proxy '{}' presented an enrollment token; proxies are approved by an Admin only, so it is ignored.",
              payload.hostname);
    }

    let existing: Option<(i64, String)> = match sqlx::query_as(
        "SELECT id, status FROM proxies WHERE tenant_id = ? AND key = ?",
    )
    .bind(tenant_id)
    .bind(pub_key)
    .fetch_optional(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to look up proxy key for '{}': {}", payload.hostname, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };

    let (proxy_id, status) = match existing {
        Some(row) => {
            debug!("Proxy '{}' re-registered: existing ID {} ({}).", payload.hostname, row.0, row.1);
            row
        }
        None => {
            if let Some(left) = crate::rate_limit::REGISTER_PENDING.locked(ip.as_str()) {
                warn!("Proxy registration from {} refused: rate limited", ip.as_str());
                return reject(
                    StatusCode::TOO_MANY_REQUESTS,
                    &crate::rate_limit::retry_message("new registrations from this address", left),
                );
            }
            let inserted = sqlx::query(
                "INSERT INTO proxies (tenant_id, key, name, ver, ip, os, arch, status)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')",
            )
            .bind(tenant_id)
            .bind(pub_key)
            .bind(&payload.hostname)
            .bind(&payload.ver)
            .bind(&payload.ip)
            .bind(&payload.os)
            .bind(&payload.arch)
            .execute(pool)
            .await;
            let new_id = match inserted {
                Ok(r) => r.last_insert_rowid(),
                Err(e) => {
                    error!("Failed to register proxy '{}': {}", payload.hostname, e);
                    return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
                }
            };
            crate::rate_limit::REGISTER_PENDING.record(ip.as_str());
            info!("Proxy '{}' registered with ID {} (pending Admin approval).", payload.hostname, new_id);
            crate::audit::record(
                pool, tenant_id, None, Some(ip.as_str()),
                "proxy.enroll",
                Some("proxy"), Some(&new_id.to_string()),
                Some(serde_json::json!({"hostname": payload.hostname, "ip": payload.ip})),
            ).await;
            (new_id, "pending".to_string())
        }
    };

    let mut reply = serde_json::json!({
        "status": status,
        "id": proxy_id,
        "tenant_id": tenant_id,
        "command": "REGISTER",
    });
    if let Some(k) = active_server_key(pool, tenant_id).await {
        reply["server_public_key"] = serde_json::json!(k);
    }
    signed(pool, tenant_id, reply, payload).await
}

// ─────────────────────────────────────────────────────────────────────────────
// heartbeat — an enrolled proxy checking in. Unknown ID → 404 (it registers
// again); otherwise the signature and freshness are checked, its details and
// last_seen updated, and it is told its status.
// ─────────────────────────────────────────────────────────────────────────────
async fn heartbeat(
    pool: &SqlitePool,
    tenant_id: &str,
    id: i64,
    signed_req: &SignedRequest,
    payload: &UnsignedPayload,
) -> axum::response::Response {
    let row: Option<(String, String, Option<i64>, Option<String>)> = match sqlx::query_as(
        "SELECT key, status, agent_protocol, cert_sha256 FROM proxies WHERE id = ? AND tenant_id = ?",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("DB error fetching proxy {} for tenant '{}': {}", id, tenant_id, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    let Some((key, status, known_protocol, old_cert)) = row else {
        warn!("Proxy ID {} not found for tenant '{}'.", id, tenant_id);
        return reject(StatusCode::NOT_FOUND, "Proxy not found");
    };
    if let Err(e) = verify_signature(&signed_req.payload, &signed_req.signature, &key) {
        warn!("SECURITY: invalid signature from proxy ID {} (tenant '{}'): {}", id, tenant_id, e);
        return reject(StatusCode::UNAUTHORIZED, "Invalid Signature");
    }
    if let Err(resp) = claim_request(pool, Table::Proxies, tenant_id, id, known_protocol, payload.protocol, payload.sent_at_ms).await {
        return resp;
    }

    // How agents reach it (1.2.1): kept as last reported; a proxy that
    // reports nothing (before 1.2.1, or no public_url set) leaves them as
    // they are. Malformed values are ignored.
    let cert = payload.cert_sha256.as_deref().and_then(normalize_cert_sha256);
    let agent_url = payload.agent_url.as_deref().and_then(normalize_agent_url);
    if let (Some(old), Some(new)) = (old_cert.as_deref(), cert.as_deref())
        && old != new
    {
        warn!("Proxy ID {} (tenant '{}') now serves another certificate: {} (was {}). \
               Agents that pin the old one will refuse it.", id, tenant_id, new, old);
        crate::audit::record(
            pool, tenant_id, None, Some(payload.ip.as_str()),
            "proxy.cert_changed", Some("proxy"), Some(&id.to_string()),
            Some(serde_json::json!({"old": old, "new": new})),
        ).await;
    }
    if let Err(e) = sqlx::query(
        "UPDATE proxies SET name = ?, ver = ?, ip = ?, os = ?, arch = ?, agent_server_key = ?,
                cert_sha256 = COALESCE(?, cert_sha256), agent_url = COALESCE(?, agent_url),
                upgrade_mode = ?, last_seen = CURRENT_TIMESTAMP
          WHERE id = ? AND tenant_id = ?",
    )
    .bind(&payload.hostname)
    .bind(&payload.ver)
    .bind(&payload.ip)
    .bind(&payload.os)
    .bind(&payload.arch)
    .bind(&payload.server_key)
    .bind(&cert)
    .bind(&agent_url)
    .bind(normalize_upgrade_mode(payload.upgrade_mode.as_deref()))
    .bind(id)
    .bind(tenant_id)
    .execute(pool)
    .await
    {
        error!("Failed to update proxy {}: {}", id, e);
        return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }

    let mut reply = serde_json::json!({ "status": status, "command": "NONE" });
    if status == "active"
        && let Some(pkg) = queued_upgrade(pool, tenant_id, id, payload).await
    {
        info!("UPGRADE dispatched to proxy ID {} (v{} → v{}).", id, payload.ver, pkg.version);
        reply["command"] = serde_json::json!("UPGRADE");
        reply["upgrade_url"] = serde_json::json!(pkg.url);
        reply["upgrade_sha256"] = serde_json::json!(pkg.sha256);
        reply["upgrade_version"] = serde_json::json!(pkg.version);
    }
    if payload.public_key.is_some()
        && let Some(k) = active_server_key(pool, tenant_id).await
    {
        reply["server_public_key"] = serde_json::json!(k);
    }
    signed(pool, tenant_id, reply, payload).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: normalize_upgrade_mode
// What a proxy says about how it is upgraded: "service", "container" or
// "manual". Anything else (and older proxies, which say nothing) is "manual",
// so only a proxy that says it can replace itself gets an Upgrade button.
// ─────────────────────────────────────────────────────────────────────────────
pub fn normalize_upgrade_mode(mode: Option<&str>) -> &'static str {
    match mode.map(str::trim) {
        Some("service") => "service",
        Some("container") => "container",
        _ => "manual",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: available_proxy_upgrade
// The bundled scmproxy a proxy can be upgraded to, or None: a package for its
// platform (scmproxy is Linux only) with a strictly newer version.
// ─────────────────────────────────────────────────────────────────────────────
pub fn available_proxy_upgrade(
    pkgs: &std::collections::HashMap<String, crate::models::AgentPackage>,
    ver: &str,
    arch: &str,
) -> Option<crate::models::AgentPackage> {
    let pkg = pkgs.get(&format!("{}-linux", arch.trim()))?;
    let current = semver::Version::parse(ver.trim()).ok()?;
    let available = semver::Version::parse(&pkg.version).ok()?;
    (available > current).then(|| pkg.clone())
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: queued_upgrade
// The package to hand a checking-in proxy, if an upgrade is queued for it.
// The agents' rules (client.rs): the queue entry stays until the proxy
// reports a version that needs no upgrade; it is handed out again at most
// once per UPGRADE_RETRY_SECS and dropped after UPGRADE_MAX_ATTEMPTS. Only a
// proxy run as the packaged service is sent one.
// ─────────────────────────────────────────────────────────────────────────────
async fn queued_upgrade(
    pool: &SqlitePool,
    tenant_id: &str,
    id: i64,
    payload: &UnsignedPayload,
) -> Option<crate::models::AgentPackage> {
    use crate::client::{UPGRADE_MAX_ATTEMPTS, UPGRADE_RETRY_SECS};
    let queued: Option<(Option<i64>, i64)> = sqlx::query_as(
        "SELECT CAST(strftime('%s', 'now') AS INTEGER) - CAST(strftime('%s', upgrade_dispatched_at) AS INTEGER),
                upgrade_attempts
           FROM proxies
          WHERE id = ? AND tenant_id = ? AND upgrade_queued_at IS NOT NULL",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .unwrap_or_else(|e| { error!("Failed to read proxy {}'s queued upgrade: {}", id, e); None });
    let (since_secs, attempts) = queued?;

    let clear = || async {
        sqlx::query(
            "UPDATE proxies SET upgrade_version = NULL, upgrade_queued_at = NULL,
                    upgrade_dispatched_at = NULL, upgrade_attempts = 0
              WHERE id = ? AND tenant_id = ?",
        )
        .bind(id).bind(tenant_id).execute(pool).await.ok();
    };
    let pkgs = crate::agents::load_proxy_packages(pool).await;
    let Some(pkg) = available_proxy_upgrade(&pkgs, &payload.ver, &payload.arch) else {
        if attempts > 0 {
            info!("Proxy ID {} reports v{}: queued upgrade complete.", id, payload.ver);
        }
        clear().await;
        return None;
    };
    if normalize_upgrade_mode(payload.upgrade_mode.as_deref()) != "service" {
        warn!("Proxy ID {} no longer runs as the packaged service; dropping its queued upgrade.", id);
        clear().await;
        return None;
    }
    if attempts >= UPGRADE_MAX_ATTEMPTS {
        warn!(
            "Proxy ID {} still on v{} after {} upgrade attempts; dropping the queued upgrade. \
             Check the proxy's log, then queue it again or upgrade the package by hand.",
            id, payload.ver, attempts
        );
        clear().await;
        return None;
    }
    if since_secs.is_some_and(|s| s < UPGRADE_RETRY_SECS) {
        return None; // handed out recently; give that attempt time
    }
    sqlx::query(
        "UPDATE proxies SET upgrade_dispatched_at = CURRENT_TIMESTAMP, upgrade_attempts = upgrade_attempts + 1
          WHERE id = ? AND tenant_id = ?",
    )
    .bind(id).bind(tenant_id).execute(pool).await.ok();
    Some(pkg)
}

// ─────────────────────────────────────────────────────────────────────────────
// The relay envelope (docs/design/1.2.0-scmproxy.md, R1/R2): an agent's own
// signed request, unchanged, wrapped and signed by the proxy that carried it.
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Deserialize)]
pub struct Envelope {
    pub payload: Box<RawValue>,
    pub signature: String,
}

#[derive(Deserialize)]
struct EnvelopePayload {
    proxy_id: i64,
    organization: String,
    // Which agent endpoint the inner request was sent to.
    path: String,
    // The agent's address as the proxy saw it.
    agent_addr: String,
    sent_at_ms: i64,
    inner: Box<RawValue>,
}

// The organization an agent request names (`organization`, or the older
// `tenant_id`); empty means the default organization, as in the handlers.
fn inner_organization(inner: &RawValue) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(inner.get()).ok()?;
    let payload = v.get("payload")?;
    let org = payload.get("organization").or_else(|| payload.get("tenant_id"))
        .and_then(|o| o.as_str()).unwrap_or("");
    Some(if org.is_empty() { "default".into() } else { org.to_string() })
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /proxy/relay  [scmproxy — no session auth, Ed25519 signed]
// An agent's request carried by an approved proxy. The envelope must be
// signed by the proxy's key, sent within the clock window, for an agent
// endpoint, and for the proxy's own organization; the inner request then
// goes through the agent handler unchanged, which checks the AGENT's
// signature, nonce and send time as for a direct request. The agent's
// address comes from the envelope, and the system is marked as behind this
// proxy. The handler's answer is returned as it is.
//
// No "newer than the last envelope" rule: a proxy carries many agents at
// once and their envelopes may arrive out of order. A replayed envelope only
// replays the inner request, which the agent's own checks refuse.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn relay(
    Extension(pool): Extension<SqlitePool>,
    Extension(sync_tx): Extension<tokio::sync::mpsc::Sender<()>>,
    Json(env): Json<Envelope>,
) -> axum::response::Response {
    let p: EnvelopePayload = match serde_json::from_str(env.payload.get()) {
        Ok(p) => p,
        Err(e) => {
            warn!("Relay with an unreadable envelope: {}", e);
            return reject(StatusCode::BAD_REQUEST, "Invalid envelope");
        }
    };
    let tenant_id = if p.organization.is_empty() { "default".to_string() } else { p.organization.clone() };

    let row: Option<(String, String)> = match sqlx::query_as(
        "SELECT key, status FROM proxies WHERE id = ? AND tenant_id = ?",
    )
    .bind(p.proxy_id)
    .bind(&tenant_id)
    .fetch_optional(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("DB error fetching proxy {}: {}", p.proxy_id, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    let Some((key, status)) = row else {
        warn!("Relay from unknown proxy {} (tenant '{}') refused.", p.proxy_id, tenant_id);
        return reject(StatusCode::FORBIDDEN, "Unknown proxy");
    };
    if let Err(e) = verify_signature(&env.payload, &env.signature, &key) {
        warn!("SECURITY: relay envelope not signed by proxy {} (tenant '{}'): {}", p.proxy_id, tenant_id, e);
        return reject(StatusCode::UNAUTHORIZED, "Invalid envelope signature");
    }
    if status != "active" {
        return reject(StatusCode::FORBIDDEN, "This proxy is not approved yet; an Admin approves it under Systems → Proxies");
    }
    if let Err(resp) = within_clock_window(Some(p.sent_at_ms)) {
        return resp;
    }
    let Ok(agent_ip) = p.agent_addr.parse::<std::net::IpAddr>() else {
        return reject(StatusCode::BAD_REQUEST, "Invalid agent address");
    };
    if inner_organization(&p.inner).as_deref() != Some(tenant_id.as_str()) {
        warn!("SECURITY: proxy {} (tenant '{}') relayed a request for another organization; refused.", p.proxy_id, tenant_id);
        return reject(StatusCode::FORBIDDEN, "A proxy relays only its own organization's agents");
    }

    let agent_ip = agent_ip.to_string();
    match p.path.as_str() {
        "/send" => match serde_json::from_str::<SignedRequest>(p.inner.get()) {
            Ok(inner) => crate::client::send_inner(pool, &agent_ip, inner, Some(p.proxy_id)).await,
            Err(_) => reject(StatusCode::BAD_REQUEST, "Invalid relayed request"),
        },
        "/result" => match serde_json::from_str::<SignedResult>(p.inner.get()) {
            Ok(inner) => crate::client::receive_result_inner(pool, sync_tx, inner).await,
            Err(_) => reject(StatusCode::BAD_REQUEST, "Invalid relayed request"),
        },
        "/fix_result" => match serde_json::from_str::<SignedResult>(p.inner.get()) {
            Ok(inner) => crate::client::receive_fix_result_inner(pool, inner).await,
            Err(_) => reject(StatusCode::BAD_REQUEST, "Invalid relayed request"),
        },
        other => {
            warn!("Proxy {} tried to relay to '{}'; refused.", p.proxy_id, other);
            reject(StatusCode::BAD_REQUEST, "A proxy relays only /send, /result and /fix_result")
        }
    }
}

// One row of the Proxies page.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ProxyRow {
    pub id: i64,
    pub name: Option<String>,
    pub ver: Option<String>,
    pub ip: Option<String>,
    pub os: Option<String>,
    pub status: String,
    pub created_date: String,
    pub last_seen: String,
    pub is_offline: bool,
    pub approved_by: Option<String>,
    pub agents: i64,
    /// SHA-256 of the certificate it serves agents, "AB:CD:…" (1.2.1).
    pub cert_sha256: Option<String>,
    /// The URL agents use: an Admin's, else the one the proxy reported.
    pub agent_url: Option<String>,
    /// Whether agent_url is an Admin's (true) or reported (false).
    pub agent_url_by_admin: bool,
    pub arch: Option<String>,
    /// "service", "container" or "manual" (1.2.1, R8).
    pub upgrade_mode: String,
    /// Whether an upgrade is queued (handed out at the next check-in).
    pub upgrade_queued: bool,
    /// The bundled scmproxy version it can be upgraded to, if any.
    #[sqlx(skip)]
    pub upgrade_to: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// load_proxies — the organization's proxies, pending first, with how many
// agents are behind each and whether it is offline (the Systems page's rule:
// last check-in older than offline_threshold minutes, default 60).
// ─────────────────────────────────────────────────────────────────────────────
pub async fn load_proxies(pool: &SqlitePool, tenant_id: &str) -> Result<Vec<ProxyRow>, sqlx::Error> {
    let threshold_min: i64 = sqlx::query_scalar(
        "SELECT CAST(value AS INTEGER) FROM settings WHERE tenant_id = ? AND skey = 'offline_threshold'",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .unwrap_or(60);
    let mut rows = sqlx::query_as::<_, ProxyRow>(
        "SELECT p.id, p.name, p.ver, p.ip, p.os, p.status,
                COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', p.created_date), '') AS created_date,
                COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', p.last_seen), '')    AS last_seen,
                (p.last_seen IS NOT NULL
                 AND CAST(strftime('%s','now') AS INTEGER)
                   - CAST(strftime('%s', p.last_seen) AS INTEGER) > ?) AS is_offline,
                p.approved_by,
                (SELECT COUNT(*) FROM systems s
                  WHERE s.tenant_id = p.tenant_id AND s.via_proxy_id = p.id) AS agents,
                p.cert_sha256,
                COALESCE(NULLIF(p.agent_url_admin, ''), p.agent_url) AS agent_url,
                (COALESCE(p.agent_url_admin, '') <> '') AS agent_url_by_admin,
                p.arch, COALESCE(p.upgrade_mode, 'manual') AS upgrade_mode,
                (p.upgrade_queued_at IS NOT NULL) AS upgrade_queued
           FROM proxies p
          WHERE p.tenant_id = ?
          ORDER BY (p.status = 'pending') DESC, p.name COLLATE NOCASE ASC",
    )
    .bind(threshold_min * 60)
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    let pkgs = crate::agents::load_proxy_packages(pool).await;
    for r in rows.iter_mut() {
        r.upgrade_to = available_proxy_upgrade(&pkgs, r.ver.as_deref().unwrap_or(""), r.arch.as_deref().unwrap_or(""))
            .map(|p| p.version);
    }
    Ok(rows)
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /systems/proxies
// The Proxies page. Role: Viewer (approve and delete are Admin).
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxies_page(
    auth: AuthSession,
    Query(query): Query<ErrorQuery>,
    Extension(pool): Extension<SqlitePool>,
    Extension(tera): Extension<Arc<Tera>>,
) -> impl IntoResponse {
    if let Some(redir) = auth::authorize(&auth.role, UserRole::Viewer) {
        return redir;
    }
    let mut ctx = Context::new();
    match load_proxies(&pool, &auth.tenant_id).await {
        Ok(rows) => ctx.insert("proxies", &rows),
        Err(e) => {
            error!("Failed to load proxies: {}", e);
            ctx.insert("proxies", &Vec::<ProxyRow>::new());
            ctx.insert("error_message", "Failed to load proxies.");
        }
    }
    if let Some(msg) = query.error_message {
        ctx.insert("error_message", &msg);
    }
    render_template(&tera, Some(&pool), "proxies.html", ctx, Some(auth))
        .await
        .into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /systems/proxies/approve/{id}
// Approve a pending proxy. Role: Admin — an approved proxy relays agents'
// traffic and, in later releases, is told which systems to log in to.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxies_approve(
    auth: AuthSession,
    Path(id): Path<i64>,
    Extension(pool): Extension<SqlitePool>,
    ip: ClientIp,
) -> impl IntoResponse {
    if let Some(redir) = auth::authorize(&auth.role, UserRole::Admin) {
        return redir;
    }
    let done = sqlx::query(
        "UPDATE proxies SET status = 'active', approved_by = ?, approved_at = CURRENT_TIMESTAMP
          WHERE id = ? AND tenant_id = ? AND status = 'pending'",
    )
    .bind(&auth.username)
    .bind(id)
    .bind(&auth.tenant_id)
    .execute(&pool)
    .await;
    match done {
        Ok(r) if r.rows_affected() == 1 => {
            info!("Proxy ID {} approved by '{}'.", id, auth.username);
            crate::audit::record(
                &pool, &auth.tenant_id, Some(&auth), Some(ip.as_str()),
                "proxy.approve", Some("proxy"), Some(&id.to_string()), None,
            ).await;
            Redirect::to("/systems/proxies").into_response()
        }
        Ok(_) => Redirect::to("/systems/proxies?error_message=No%20pending%20proxy%20with%20that%20ID.").into_response(),
        Err(e) => {
            error!("Failed to approve proxy {}: {}", id, e);
            Redirect::to("/systems/proxies?error_message=Error%20approving%20the%20proxy.").into_response()
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /systems/proxies/upgrade/{id}
// Queue an upgrade of an active proxy run as the packaged service to the
// bundled scmproxy; it is handed out at the proxy's next check-in. Role:
// Admin, as approving one. Audited as proxy.upgrade.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxies_upgrade(
    auth: AuthSession,
    Path(id): Path<i64>,
    Extension(pool): Extension<SqlitePool>,
    ip: ClientIp,
) -> impl IntoResponse {
    if let Some(redir) = auth::authorize(&auth.role, UserRole::Admin) {
        return redir;
    }
    let fail = |m: &str| Redirect::to(&format!("/systems/proxies?error_message={}", urlencoding::encode(m))).into_response();
    // status, ver, arch, upgrade_mode, name
    type UpgradeRow = (String, Option<String>, Option<String>, Option<String>, Option<String>);
    let row: Option<UpgradeRow> = match sqlx::query_as(
        "SELECT status, ver, arch, upgrade_mode, name FROM proxies WHERE id = ? AND tenant_id = ?",
    )
    .bind(id)
    .bind(&auth.tenant_id)
    .fetch_optional(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to load proxy {} to upgrade: {}", id, e);
            return fail("Error queuing the upgrade.");
        }
    };
    let Some((status, ver, arch, mode, name)) = row else {
        return fail("No proxy with that ID.");
    };
    if status != "active" {
        return fail("Approve the proxy before upgrading it.");
    }
    if normalize_upgrade_mode(mode.as_deref()) != "service" {
        return fail("This proxy cannot upgrade itself: update its package or container image.");
    }
    let pkgs = crate::agents::load_proxy_packages(&pool).await;
    let Some(pkg) = available_proxy_upgrade(&pkgs, ver.as_deref().unwrap_or(""), arch.as_deref().unwrap_or("")) else {
        return fail("No newer scmproxy is bundled for this proxy.");
    };
    let done = sqlx::query(
        "UPDATE proxies SET upgrade_version = ?, upgrade_queued_at = CURRENT_TIMESTAMP,
                upgrade_dispatched_at = NULL, upgrade_attempts = 0
          WHERE id = ? AND tenant_id = ?",
    )
    .bind(&pkg.version)
    .bind(id)
    .bind(&auth.tenant_id)
    .execute(&pool)
    .await;
    if let Err(e) = done {
        error!("Failed to queue the upgrade of proxy {}: {}", id, e);
        return fail("Error queuing the upgrade.");
    }
    info!("Upgrade of proxy ID {} to v{} queued by '{}'.", id, pkg.version, auth.username);
    crate::audit::record(
        &pool, &auth.tenant_id, Some(&auth), Some(ip.as_str()),
        "proxy.upgrade", Some("proxy"), Some(&id.to_string()),
        Some(serde_json::json!({"name": name, "from": ver, "to": pkg.version})),
    ).await;
    Redirect::to("/systems/proxies").into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /systems/proxies/delete/{id}
// Delete a proxy. Agents behind it lose their via-proxy mark and stay as
// systems; they go offline until they reach the server another way. Role: Admin.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxies_delete(
    auth: AuthSession,
    Path(id): Path<i64>,
    Extension(pool): Extension<SqlitePool>,
    ip: ClientIp,
) -> impl IntoResponse {
    if let Some(redir) = auth::authorize(&auth.role, UserRole::Admin) {
        return redir;
    }
    let result: Result<(Option<String>, u64), sqlx::Error> = async {
        let mut tx = pool.begin().await?;
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM proxies WHERE id = ? AND tenant_id = ?")
            .bind(id).bind(&auth.tenant_id)
            .fetch_optional(&mut *tx).await?.flatten();
        let agents = sqlx::query("UPDATE systems SET via_proxy_id = NULL WHERE via_proxy_id = ? AND tenant_id = ?")
            .bind(id).bind(&auth.tenant_id)
            .execute(&mut *tx).await?.rows_affected();
        let gone = sqlx::query("DELETE FROM proxies WHERE id = ? AND tenant_id = ?")
            .bind(id).bind(&auth.tenant_id)
            .execute(&mut *tx).await?.rows_affected();
        tx.commit().await?;
        Ok((if gone == 1 { Some(name.unwrap_or_default()) } else { None }, agents))
    }.await;
    match result {
        Ok((Some(name), agents)) => {
            info!("Proxy ID {} ('{}') deleted by '{}'; {} agent(s) were behind it.", id, name, auth.username, agents);
            crate::audit::record(
                &pool, &auth.tenant_id, Some(&auth), Some(ip.as_str()),
                "proxy.delete", Some("proxy"), Some(&id.to_string()),
                Some(serde_json::json!({"name": name, "agents": agents})),
            ).await;
            Redirect::to("/systems/proxies").into_response()
        }
        Ok((None, _)) => Redirect::to("/systems/proxies?error_message=No%20proxy%20with%20that%20ID.").into_response(),
        Err(e) => {
            error!("Failed to delete proxy {}: {}", id, e);
            Redirect::to("/systems/proxies?error_message=Error%20deleting%20the%20proxy.").into_response()
        }
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// normalize_cert_sha256 — a reported certificate fingerprint as "AB:CD:…"
// (32 upper-case hex pairs), or None when it is not a SHA-256.
// ─────────────────────────────────────────────────────────────────────────────
pub fn normalize_cert_sha256(s: &str) -> Option<String> {
    let hex: String = s.trim().chars().filter(|c| *c != ':').collect::<String>().to_ascii_uppercase();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(":"))
}

// ─────────────────────────────────────────────────────────────────────────────
// normalize_agent_url — an http(s) URL with a host, no trailing slash, at
// most 300 characters; None otherwise. It ends up in an install command, so
// anything a shell would read specially is refused too.
// ─────────────────────────────────────────────────────────────────────────────
pub fn normalize_agent_url(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('/');
    if s.is_empty() || s.len() > 300 {
        return None;
    }
    if s.chars().any(|c| c.is_whitespace() || "'\"`$\\;&|<>(){}*?!#~^".contains(c)) {
        return None;
    }
    let u = url::Url::parse(s).ok()?;
    (matches!(u.scheme(), "http" | "https") && u.host().is_some()).then(|| s.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// InstallTarget — one choice in Systems → New System's "Connect through":
// this server, or an approved proxy that has reported its certificate and
// has an agent URL. `ready` is false (with `why`) when one is missing.
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Debug, Clone, Serialize)]
pub struct InstallTarget {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub pin: String,
    pub ready: bool,
    pub why: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// install_targets — the organization's proxies as New System choices (the
// direct choice is the page's own, from app_url). Pending proxies are left
// out: they relay nothing yet.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn install_targets(pool: &SqlitePool, tenant_id: &str) -> Vec<InstallTarget> {
    let rows = load_proxies(pool, tenant_id).await.unwrap_or_else(|e| {
        error!("Failed to load proxies for New System: {}", e);
        Vec::new()
    });
    rows.into_iter()
        .filter(|p| p.status == "active")
        .map(|p| {
            let url = p.agent_url.clone().unwrap_or_default();
            let pin = p.cert_sha256.clone().unwrap_or_default();
            let why = if pin.is_empty() {
                "it has not reported its certificate yet (scmproxy 1.2.1 or later)".to_string()
            } else if url.is_empty() {
                "it has no agent URL: set one under Systems → Proxies".to_string()
            } else {
                String::new()
            };
            InstallTarget {
                id: p.id,
                name: p.name.unwrap_or_else(|| format!("proxy {}", p.id)),
                ready: why.is_empty(),
                url, pin, why,
            }
        })
        .collect()
}

#[derive(Deserialize)]
pub struct AgentUrlForm {
    #[serde(default)]
    pub agent_url: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /systems/proxies/agent_url/{id}
// Set the URL agents use to reach a proxy, over the one it reports; empty
// goes back to the reported one. Role: Admin, as approving a proxy.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn proxies_agent_url(
    auth: AuthSession,
    Path(id): Path<i64>,
    Extension(pool): Extension<SqlitePool>,
    ip: ClientIp,
    axum::extract::Form(form): axum::extract::Form<AgentUrlForm>,
) -> impl IntoResponse {
    if let Some(redir) = auth::authorize(&auth.role, UserRole::Admin) {
        return redir;
    }
    let value = if form.agent_url.trim().is_empty() {
        None
    } else {
        match normalize_agent_url(&form.agent_url) {
            Some(u) => Some(u),
            None => return Redirect::to("/systems/proxies?error_message=The%20agent%20URL%20must%20be%20an%20http%3A%2F%2F%20or%20https%3A%2F%2F%20URL%20with%20a%20host%2C%20like%20https%3A%2F%2Fproxy.example.com%3A8443.").into_response(),
        }
    };
    let done = sqlx::query("UPDATE proxies SET agent_url_admin = ? WHERE id = ? AND tenant_id = ?")
        .bind(&value).bind(id).bind(&auth.tenant_id)
        .execute(&pool).await;
    match done {
        Ok(r) if r.rows_affected() == 1 => {
            info!("Agent URL of proxy ID {} set to {:?} by '{}'.", id, value, auth.username);
            crate::audit::record(
                &pool, &auth.tenant_id, Some(&auth), Some(ip.as_str()),
                "proxy.agent_url", Some("proxy"), Some(&id.to_string()),
                Some(serde_json::json!({"agent_url": value})),
            ).await;
            Redirect::to("/systems/proxies").into_response()
        }
        Ok(_) => Redirect::to("/systems/proxies?error_message=No%20proxy%20with%20that%20ID.").into_response(),
        Err(e) => {
            error!("Failed to set the agent URL of proxy {}: {}", id, e);
            Redirect::to("/systems/proxies?error_message=Error%20saving%20the%20agent%20URL.").into_response()
        }
    }
}

#[cfg(test)]
mod install_tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_kept_as_colon_separated_upper_case() {
        let plain = "39f731525da8d0f9dd01c65a167c3d42cb7e63bee27b5c31511a72dfccbfa667";
        let want = "39:F7:31:52:5D:A8:D0:F9:DD:01:C6:5A:16:7C:3D:42:CB:7E:63:BE:E2:7B:5C:31:51:1A:72:DF:CC:BF:A6:67";
        assert_eq!(normalize_cert_sha256(plain).as_deref(), Some(want));
        assert_eq!(normalize_cert_sha256(want).as_deref(), Some(want));
        assert_eq!(normalize_cert_sha256("39:F7"), None);
        assert_eq!(normalize_cert_sha256(&"ZZ".repeat(32)), None);
    }

    #[test]
    fn an_agent_url_is_an_http_url_safe_for_a_command_line() {
        assert_eq!(normalize_agent_url(" https://proxy.dmz:8443/ ").as_deref(), Some("https://proxy.dmz:8443"));
        assert_eq!(normalize_agent_url("http://10.0.0.5:8443").as_deref(), Some("http://10.0.0.5:8443"));
        for bad in ["", "proxy.dmz:8443", "ftp://proxy.dmz", "https://proxy.dmz:8443/$(reboot)",
                    "https://a.b/`id`", "https://a.b/x;rm", "https://a.b/ x", "https://a.b/'q'"] {
            assert_eq!(normalize_agent_url(bad), None, "{bad}");
        }
        assert_eq!(normalize_agent_url(&format!("https://{}.example.com", "a".repeat(300))), None);
    }
}
