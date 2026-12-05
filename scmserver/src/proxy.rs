// =============================================================================
// proxy.rs — scmproxy: its check-in endpoint and the Systems → Proxies page
//
// scmproxy speaks the agent protocol (version 2, role "proxy") on its own
// endpoint, POST /proxy/send, and lives in its own table, `proxies`, never in
// `systems`: a proxy is not checked, grouped, linked to policies or counted
// toward plan limits. A proxy always enrolls as pending — an enrollment token
// does not approve it — and only an Admin approves or deletes one.
// docs/design/1.2.0-scmproxy.md (R2, R6).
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
    let row: Option<(String, String, Option<i64>)> = match sqlx::query_as(
        "SELECT key, status, agent_protocol FROM proxies WHERE id = ? AND tenant_id = ?",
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
    let Some((key, status, known_protocol)) = row else {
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

    if let Err(e) = sqlx::query(
        "UPDATE proxies SET name = ?, ver = ?, ip = ?, os = ?, arch = ?, agent_server_key = ?,
                last_seen = CURRENT_TIMESTAMP
          WHERE id = ? AND tenant_id = ?",
    )
    .bind(&payload.hostname)
    .bind(&payload.ver)
    .bind(&payload.ip)
    .bind(&payload.os)
    .bind(&payload.arch)
    .bind(&payload.server_key)
    .bind(id)
    .bind(tenant_id)
    .execute(pool)
    .await
    {
        error!("Failed to update proxy {}: {}", id, e);
        return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
    }

    let mut reply = serde_json::json!({ "status": status, "command": "NONE" });
    if payload.public_key.is_some()
        && let Some(k) = active_server_key(pool, tenant_id).await
    {
        reply["server_public_key"] = serde_json::json!(k);
    }
    signed(pool, tenant_id, reply, payload).await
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
    sqlx::query_as::<_, ProxyRow>(
        "SELECT p.id, p.name, p.ver, p.ip, p.os, p.status,
                COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', p.created_date), '') AS created_date,
                COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', p.last_seen), '')    AS last_seen,
                (p.last_seen IS NOT NULL
                 AND CAST(strftime('%s','now') AS INTEGER)
                   - CAST(strftime('%s', p.last_seen) AS INTEGER) > ?) AS is_offline,
                p.approved_by,
                (SELECT COUNT(*) FROM systems s
                  WHERE s.tenant_id = p.tenant_id AND s.via_proxy_id = p.id) AS agents
           FROM proxies p
          WHERE p.tenant_id = ?
          ORDER BY (p.status = 'pending') DESC, p.name COLLATE NOCASE ASC",
    )
    .bind(threshold_min * 60)
    .bind(tenant_id)
    .fetch_all(pool)
    .await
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
