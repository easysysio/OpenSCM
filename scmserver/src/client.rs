// =============================================================================
// client.rs — agent API endpoints: register, heartbeat, and compliance results
//
// All routes are unauthenticated (no session cookie). Requests are validated
// by Ed25519 signature over the raw JSON payload bytes. A tenant must exist
// before any agent can register or submit results for it.
// =============================================================================

use axum::{extract::Extension, http::StatusCode, response::IntoResponse, Json};
use tokio::sync::mpsc;
use sqlx::{SqlitePool, QueryBuilder, Row};
use std::collections::HashMap;
use tracing::{info, error, debug, warn};
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Verifier, VerifyingKey, Signature, SigningKey, Signer};

use serde_json::value::RawValue;
use crate::models::{SignedRequest, SignedResult, UnsignedPayload, ComplianceResult, SignedResponse, Test, TestCondition, TestWithConditions, TestPayload};


use crate::agents::derive_platform;
use crate::enrollment::TokenOutcome;


#[derive(sqlx::FromRow)]
struct AuthCheck {
    pub key: String,
    pub status: Option<String>,
    pub agent_protocol: Option<i64>,
}

// The agent protocol this server speaks. Requests without a version are the
// agents from before it, accepted on their old terms ("legacy protocol").
// docs/design/0.11.0-agent-protocol.md, D5.
pub const PROTOCOL: i64 = 1;

// Features this server's signed replies advertise (bind_reply). "vouch": it
// answers a probe with the certificate of the proxy the probe came through
// (docs/design/1.2.0-scmproxy.md, R10).
pub const FEATURES: &[&str] = &["vouch"];

// How far a protocol-1 request's sent_at_ms may be from the server's clock.
pub const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

// A queued upgrade the agent has not completed is handed out again after this
// long (its download may have failed), at most UPGRADE_MAX_ATTEMPTS times.
pub const UPGRADE_RETRY_SECS: i64 = 60 * 60;
pub const UPGRADE_MAX_ATTEMPTS: i64 = 24;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: reject
// An unsigned JSON error. The agent logs `error`, so it says what to fix.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn reject(status: StatusCode, msg: &str) -> axum::response::Response {
    (status, Json(serde_json::json!({"error": msg}))).into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: check_protocol
// A version this server does not speak is refused outright.
// ─────────────────────────────────────────────────────────────────────────────
// The Err is the finished reply, returned at once: boxing it gains nothing.
#[allow(clippy::result_large_err)]
fn check_protocol(protocol: Option<i64>) -> Result<(), axum::response::Response> {
    match protocol {
        Some(p) if p > PROTOCOL || p < 1 => Err(reject(
            StatusCode::BAD_REQUEST,
            &format!("Unsupported agent protocol {p}; this server speaks protocol {PROTOCOL}. Upgrade the server."),
        )),
        _ => Ok(()),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: within_clock_window
// sent_at_ms present and within MAX_CLOCK_SKEW_MS of the server's clock.
// ─────────────────────────────────────────────────────────────────────────────
// The Err is the finished reply, returned at once: boxing it gains nothing.
#[allow(clippy::result_large_err)]
pub(crate) fn within_clock_window(sent_at_ms: Option<i64>) -> Result<i64, axum::response::Response> {
    let ts = sent_at_ms.ok_or_else(|| reject(StatusCode::BAD_REQUEST, "Protocol 1 requires sent_at_ms"))?;
    let now = jiff::Timestamp::now().as_millisecond();
    if (ts - now).abs() > MAX_CLOCK_SKEW_MS {
        return Err(reject(
            StatusCode::UNAUTHORIZED,
            "Request timestamp is more than 5 minutes from the server's clock. Check the clock on this host (NTP).",
        ));
    }
    Ok(ts)
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: claim_request
// Freshness for a signed request from an existing system (design D3, D5).
// Call only after the signature has been verified.
//
//   • No version (an agent from before protocol 1): accepted as before —
//     unless the system has already spoken protocol 1, in which case an
//     old-format request can only be a recording, and is refused.
//   • Protocol 1: within 5 minutes of the server's clock, and newer than the
//     last request accepted from the system. The comparison and the record
//     are one UPDATE, so two copies of a request cannot both get through.
// `table` says where the sender lives: systems (agents) or proxies (scmproxy);
// both carry last_request_ts and agent_protocol.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) async fn claim_request(
    pool: &SqlitePool,
    table: Table,
    tenant_id: &str,
    system_id: i64,
    known_protocol: Option<i64>,
    protocol: Option<i64>,
    sent_at_ms: Option<i64>,
) -> Result<(), axum::response::Response> {
    let Some(p) = protocol else {
        if known_protocol.unwrap_or(0) >= 1 {
            warn!("SECURITY: old-format request for system {} (tenant '{}'), which speaks protocol {} — refused as a replay.",
                  system_id, tenant_id, known_protocol.unwrap_or(0));
            return Err(reject(StatusCode::UNAUTHORIZED, "This agent speaks protocol 1; old-format requests are refused"));
        }
        return Ok(());
    };
    let ts = within_clock_window(sent_at_ms)?;
    let sql = format!(
        "UPDATE {}
            SET last_request_ts = ?,
                agent_protocol = MAX(COALESCE(agent_protocol, 0), ?)
          WHERE id = ? AND tenant_id = ?
            AND (last_request_ts IS NULL OR last_request_ts < ?)",
        table.name(),
    );
    let claimed = sqlx::query(&sql)
    .bind(ts).bind(p).bind(system_id).bind(tenant_id).bind(ts)
    .execute(pool)
    .await
    .map_err(|e| {
        error!("Failed to record request time for system {}: {}", system_id, e);
        reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
    })?;
    if claimed.rows_affected() == 0 {
        warn!("SECURITY: replayed or out-of-order request for system {} (tenant '{}') refused.", system_id, tenant_id);
        return Err(reject(StatusCode::UNAUTHORIZED, "Request is not newer than the last one accepted from this agent"));
    }
    Ok(())
}

// Where a signed request's sender lives, for claim_request.
#[derive(Clone, Copy)]
pub(crate) enum Table { Systems, Proxies }
impl Table {
    fn name(self) -> &'static str {
        match self { Table::Systems => "systems", Table::Proxies => "proxies" }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: bind_reply
// A reply to a protocol-1 request repeats its nonce inside the signed
// payload, so the agent can tell it answers THIS request and is not a
// recording of an earlier reply (design D3).
// ─────────────────────────────────────────────────────────────────────────────
fn bind_reply(reply: &mut serde_json::Value, payload: &UnsignedPayload) {
    if payload.protocol.is_some() {
        reply["protocol"] = serde_json::json!(PROTOCOL);
        // What this server understands beyond the protocol, so an agent only
        // asks for it from a server that answers (1.2.2: "vouch", R10).
        reply["features"] = serde_json::json!(FEATURES);
        if let Some(n) = &payload.nonce {
            reply["nonce"] = serde_json::json!(n);
        }
    }
}



// ============================================================
// HELPERS
// ============================================================

// ─────────────────────────────────────────────────────────────────────────────
// Helper: sign_response
// Signs a JSON payload with the tenant's active Ed25519 private key.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn sign_response(
    pool: &SqlitePool,
    tenant_id: &str,
    payload: serde_json::Value,
) -> Result<SignedResponse, Box<dyn std::error::Error>> {
    sign_response_for(pool, tenant_id, payload, None).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: sign_response_for
// Signs a reply for an agent that says which server key it holds.
//
// The agent pins the server key it got at registration and accepts a new one
// only from a reply signed by the key it already has (design D1/D2). So while
// a rotated-out key is within its grace period (tenant_keys.retire_after) and
// the agent still holds it, the reply is signed with THAT key and carries
// `next_server_public_key`: the agent switches on reading it. Any other case —
// no key named (agents before 0.10.4), the active key, or a key that is
// unknown or past its grace period — is signed with the active key. In the
// last case a current agent refuses the reply, as it should: it needs
// `scmclient --reset-server-key` on the host.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn sign_response_for(
    pool: &SqlitePool,
    tenant_id: &str,
    mut payload: serde_json::Value,
    agent_server_key: Option<&str>,
) -> Result<SignedResponse, Box<dyn std::error::Error>> {
    let active: (String, String) = sqlx::query_as(
        "SELECT public_key, private_key FROM tenant_keys WHERE tenant_id = ? AND is_active = 1",
    )
    .bind(tenant_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| format!("CRITICAL: No signing key found for tenant '{}'", tenant_id))?;

    let mut priv_stored = active.1;
    if let Some(held) = agent_server_key.map(str::trim).filter(|k| !k.is_empty() && *k != active.0) {
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT private_key FROM tenant_keys
              WHERE tenant_id = ? AND public_key = ? AND is_active = 0
                AND retire_after IS NOT NULL AND retire_after > CURRENT_TIMESTAMP
              ORDER BY id DESC LIMIT 1",
        )
        .bind(tenant_id)
        .bind(held)
        .fetch_optional(pool)
        .await?;
        match previous {
            Some(p) => {
                priv_stored = p;
                payload["next_server_public_key"] = serde_json::json!(active.0);
            }
            None => warn!(
                "An agent of tenant '{}' holds a server key that is unknown or past its grace \
                 period; it will refuse this reply until reset with --reset-server-key.",
                tenant_id
            ),
        }
    }

    let priv_base64 = crate::secrets::open(crate::secrets::COL_TENANT_KEY, &priv_stored)
        .map_err(|e| format!("Signing key for tenant '{}': {}. Rotate Signing Key under Settings → Danger Zone issues a new one.", tenant_id, e))?;
    let priv_bytes = general_purpose::STANDARD.decode(priv_base64.trim())?;
    let key_array: [u8; 32] = priv_bytes
        .try_into()
        .map_err(|_| "Invalid private key length: expected 32 bytes")?;

    let signing_key = SigningKey::from_bytes(&key_array);

    let payload_bytes = serde_json::to_vec(&payload)?;
    let signature = signing_key.sign(&payload_bytes);
    let signature_base64 = general_purpose::STANDARD.encode(signature.to_bytes());

    Ok(SignedResponse {
        payload,
        signature: signature_base64,
    })
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: decode_public_key
// Decodes a base64-encoded Ed25519 verifying key.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn decode_public_key(base64_key: &str) -> Result<VerifyingKey, String> {
    let bytes = general_purpose::STANDARD
        .decode(base64_key)
        .map_err(|e| format!("Invalid base64 in public key: {}", e))?;

    let key_array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Public key must be exactly 32 bytes".to_string())?;

    VerifyingKey::from_bytes(&key_array)
        .map_err(|e| format!("Invalid Ed25519 public key: {}", e))
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: decode_signature
// Decodes a base64-encoded Ed25519 signature into a Signature value.
// ─────────────────────────────────────────────────────────────────────────────
fn decode_signature(base64_sig: &str) -> Result<Signature, String> {
    let bytes = general_purpose::STANDARD
        .decode(base64_sig)
        .map_err(|e| format!("Invalid base64 in signature: {}", e))?;

    let sig_array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "Signature must be exactly 64 bytes".to_string())?;

    Ok(Signature::from_bytes(&sig_array))
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: verify_signature
// Verifies an Ed25519 signature against the raw, unmodified payload bytes.
// raw_payload is a RawValue so key order is preserved exactly as received,
// matching what the client signed regardless of field-name version (tenant_id
// vs organization).
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) fn verify_signature(
    raw_payload: &RawValue,
    signature_b64: &str,
    public_key_b64: &str,
) -> Result<(), String> {
    let verifier = decode_public_key(public_key_b64)?;
    let signature = decode_signature(signature_b64)?;
    let payload_bytes = raw_payload.get().as_bytes(); // exact original bytes — no re-serialisation

    verifier
        .verify(payload_bytes, &signature)
        .map_err(|_| "Signature verification failed".to_string())
}


// ============================================================
// HANDLERS
// ============================================================

// ─────────────────────────────────────────────────────────────────────────────
// POST /send  [Agent API — no session auth, Ed25519 signed]
// Handles agent registration (id=0) and heartbeat (id>0).
// Returns pending test commands for approved agents.
// ─────────────────────────────────────────────────────────────────────────────
// Helper: token_blocked_by_plan
// A system presented a VALID enrollment token but the plan has no room for
// another active system, so it was left pending and the token was not used.
// Audited, and the administrators are told once (a fleet enrolling at the
// limit must not fill the bell).
// ─────────────────────────────────────────────────────────────────────────────
async fn token_blocked_by_plan(
    pool: &SqlitePool,
    tenant_id: &str,
    payload: &UnsignedPayload,
    system_id: i64,
    limit: &crate::plan::LimitReached,
) {
    warn!(
        "Agent '{}' (ID {}) presented a valid enrollment token but tenant '{}' is at its {} plan's limit of {} systems — left pending.",
        payload.hostname, system_id, tenant_id, limit.plan, limit.limit
    );
    crate::audit::record(
        pool, tenant_id, None, Some(payload.ip.as_str()),
        "enrollment.token_plan_limit",
        Some("system"), Some(&system_id.to_string()),
        Some(serde_json::json!({"hostname": payload.hostname, "plan": limit.plan, "limit": limit.limit})),
    ).await;
    crate::plan::notify_admins_once(
        pool,
        tenant_id,
        "warning",
        &format!(
            "Systems enrolling with a token are being left pending approval. {}",
            limit.message()
        ),
    ).await;
}

// ─────────────────────────────────────────────────────────────────────────────
pub async fn send(
    Extension(pool): Extension<SqlitePool>,
    ip: crate::handlers::ClientIp,
    Json(signed_req): Json<SignedRequest>,
) -> impl IntoResponse {
    send_inner(pool, ip.as_str(), signed_req, None).await
}

// ─────────────────────────────────────────────────────────────────────────────
// send_inner — /send itself. `ip` is the agent's address (for the
// registration rate limit): the connection's, or the one an approved proxy
// reports. `via` is that proxy's ID, recorded on the system as via_proxy_id;
// None for a direct check-in, which clears it (docs/design/1.2.0-scmproxy.md, R6).
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) async fn send_inner(
    pool: SqlitePool,
    ip: &str,
    signed_req: SignedRequest,
    via: Option<i64>,
) -> axum::response::Response {
    // Parse the typed payload from the raw bytes.
    // `signed_req.payload` is a RawValue — exact bytes as received.
    // Parsing into UnsignedPayload here only to extract fields; signature
    // verification always uses the original raw bytes so key order is preserved.
    let payload: UnsignedPayload = match serde_json::from_str(signed_req.payload.get()) {
        Ok(p) => p,
        Err(e) => {
            warn!("Failed to parse payload: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Invalid payload"})),
            ).into_response();
        }
    };

    let tenant_id = if payload.organization.is_empty() {
        "default"
    } else {
        &payload.organization
    };

    let id = match payload.id.parse::<i64>() {
        Ok(val) => val,
        Err(_) => {
            warn!("Rejected request with invalid ID from host '{}'", payload.hostname);
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Invalid ID"})),
            )
                .into_response();
        }
    };

    // scmproxy checks in on its own endpoint, never as an agent. Checked
    // before the version, so a proxy sent here is told where to go.
    if payload.role.is_some() {
        return reject(StatusCode::BAD_REQUEST, "This endpoint is for agents; scmproxy checks in at /proxy/send");
    }
    if let Err(resp) = check_protocol(payload.protocol) {
        return resp;
    }

    // =========================================================
    // STEP 1: VALIDATE TENANT EXISTENCE
    // =========================================================
    let tenant_exists = match sqlx::query_scalar::<_, i32>(
        "SELECT COUNT(*) FROM tenants WHERE id = ?",
    )
    .bind(tenant_id)
    .fetch_one(&pool)
    .await
    {
        Ok(count) => count > 0,
        Err(e) => {
            error!("Database error checking tenant '{}': {}", tenant_id, e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Database error"})),
            )
                .into_response();
        }
    };

    if !tenant_exists {
        warn!(
            "REJECTED: Agent '{}' attempted to connect to non-existent tenant '{}'.",
            payload.hostname, tenant_id
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "Unauthorized: Tenant does not exist"})),
        )
            .into_response();
    }

    // A probe asks only which certificate the proxy it came through serves
    // (R10); it is answered before anything else and records nothing else.
    if payload.probe == Some(true) {
        return answer_probe(&pool, tenant_id, id, &signed_req, &payload, via).await;
    }

    let mut response_data = serde_json::json!({});

    // =========================================================
    // STEP 2: REGISTRATION (ID == 0)
    // =========================================================
    if id == 0 {
        // A registration presents the agent's public key, and the request is
        // signed with the matching private key — agents have always done
        // this, but it was never checked. Now it is, so registering (or
        // learning an existing system's ID and status) takes possession of
        // the key, not just knowledge of it (design D6).
        let Some(ref pub_key) = payload.public_key else {
            return reject(StatusCode::BAD_REQUEST, "Registration requires a public key");
        };
        if decode_public_key(pub_key).is_err() {
            warn!(
                "REJECTED: Agent '{}' provided malformed public key during registration.",
                payload.hostname
            );
            return reject(StatusCode::BAD_REQUEST, "Invalid public key format");
        }
        if let Err(err) = verify_signature(&signed_req.payload, &signed_req.signature, pub_key) {
            warn!("REJECTED: registration for '{}' is not signed by the key it presents: {}", payload.hostname, err);
            return reject(StatusCode::UNAUTHORIZED, "Registration is not signed by the presented key");
        }
        if payload.protocol.is_some()
            && let Err(resp) = within_clock_window(payload.sent_at_ms) {
            return resp;
        }

        // Golden enrollment token (optional, registration only). Computed once
        // here so both the re-registration and new-registration paths can use
        // it. Empty string is treated as absent.
        let token_opt = payload.enrollment_token.as_deref().filter(|s| !s.is_empty());

        // If this public key already exists (e.g. client lost its stored ID),
        // return the existing system rather than creating a duplicate row.
        if let Some(ref pub_key) = payload.public_key {
            match sqlx::query("SELECT id, status FROM systems WHERE key = ? AND tenant_id = ?")
                .bind(pub_key)
                .bind(tenant_id)
                .fetch_optional(&pool)
                .await
            {
                Ok(Some(row)) => {
                    let existing_id: i64 = row.get("id");
                    let mut existing_status: String = row.try_get("status").unwrap_or_else(|_| "pending".into());

                    // Promote an already-pending system to active if it now
                    // presents a valid token (covers "enrolled before minting
                    // the token, then added it"). Runs in its own short tx so
                    // the token use is consumed atomically with the status flip.
                    if existing_status == "pending"
                        && let Some(tok) = token_opt
                        && let Ok(mut tx) = pool.begin().await {
                        match crate::enrollment::approve_with_token(&mut tx, tenant_id, tok).await {
                            Ok(TokenOutcome::Approved) => {
                                if sqlx::query("UPDATE systems SET status = 'active' WHERE id = ? AND tenant_id = ?")
                                    .bind(existing_id).bind(tenant_id)
                                    .execute(&mut *tx).await.is_ok()
                                    && tx.commit().await.is_ok()
                                {
                                    existing_status = "active".into();
                                    info!("Agent '{}' (ID {}) auto-approved via enrollment token on re-registration.",
                                          payload.hostname, existing_id);
                                    crate::audit::record(
                                        &pool, tenant_id, None, Some(payload.ip.as_str()),
                                        "enrollment.token_approve",
                                        Some("system"), Some(&existing_id.to_string()),
                                        Some(serde_json::json!({"hostname": payload.hostname, "stage": "re-registration"})),
                                    ).await;
                                }
                            }
                            Ok(TokenOutcome::PlanLimit(limit)) => {
                                let _ = tx.rollback().await;
                                token_blocked_by_plan(&pool, tenant_id, &payload, existing_id, &limit).await;
                            }
                            _ => { let _ = tx.rollback().await; }
                        }
                    }

                    debug!(
                        "Agent '{}' re-registration: returning existing system ID {} (status: {})",
                        payload.hostname, existing_id, existing_status
                    );
                    let mut rereg_data = serde_json::json!({
                        "status": existing_status,
                        "id": existing_id,
                        "tenant_id": tenant_id,
                        "command": "REGISTER"
                    });
                    bind_reply(&mut rereg_data, &payload);
                    // Include server public key so the client can verify signatures
                    if let Ok(Some(pub_key)) = sqlx::query_scalar::<_, String>(
                        "SELECT public_key FROM tenant_keys WHERE tenant_id = ? AND is_active = 1",
                    )
                    .bind(tenant_id)
                    .fetch_optional(&pool)
                    .await
                    {
                        rereg_data["server_public_key"] = serde_json::json!(pub_key);
                    }
                    // Must go through sign_response — client verifies the signature on every response.
                    return match sign_response_for(&pool, tenant_id, rereg_data, payload.server_key.as_deref()).await {
                        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
                        Err(e) => {
                            error!("Failed to sign re-registration response for '{}': {}", payload.hostname, e);
                            (StatusCode::INTERNAL_SERVER_ERROR,
                             Json(serde_json::json!({"error": "Signing error"}))).into_response()
                        }
                    };
                }
                Ok(None) => { /* not found — proceed with normal insert */ }
                Err(e) => {
                    error!("Failed to check existing registration for '{}': {}", payload.hostname, e);
                }
            }
        }

        // Without a token, a new system lands in the pending queue: limit how
        // many one client address can put there (design D6).
        if token_opt.is_none()
            && let Some(left) = crate::rate_limit::REGISTER_PENDING.locked(ip) {
            warn!("Registration from {} refused: rate limited", ip);
            return reject(
                StatusCode::TOO_MANY_REQUESTS,
                &crate::rate_limit::retry_message("new registrations from this address", left),
            );
        }

        info!(
            "New agent registration: '{}' (Tenant: {})",
            payload.hostname, tenant_id
        );

        // `token_opt` was computed above (shared with the re-registration
        // path). When a valid token is presented the system comes up `active`
        // instead of `pending` — approval bypass only, the ed25519 handshake
        // above still ran. See docs/design/0.6.0-enrollment-tokens.md.

        // Use a transaction so token-consume, INSERT, and last_insert_rowid()
        // run atomically on the same connection.
        let reg_result: Result<(i64, Option<TokenOutcome>), sqlx::Error> = async {
            let mut tx = pool.begin().await?;
            let outcome = match token_opt {
                Some(tok) => Some(crate::enrollment::approve_with_token(&mut tx, tenant_id, tok).await?),
                None      => None,
            };
            let status = if outcome == Some(TokenOutcome::Approved) { "active" } else { "pending" };
            sqlx::query(
                "INSERT INTO systems (tenant_id, key, name, ver, os, ip, arch, status, via_proxy_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(tenant_id)
            .bind(&payload.public_key)
            .bind(&payload.hostname)
            .bind(&payload.ver)
            .bind(&payload.os)
            .bind(&payload.ip)
            .bind(&payload.arch)
            .bind(status)
            .bind(via)
            .execute(&mut *tx)
            .await?;
            let id: i64 = sqlx::query_scalar("SELECT last_insert_rowid()")
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            Ok((id, outcome))
        }.await;

        match reg_result {
            Ok((new_id, outcome)) => {
                let auto_approved = outcome == Some(TokenOutcome::Approved);
                if !auto_approved {
                    crate::rate_limit::REGISTER_PENDING.record(ip);
                }
                let status_str = if auto_approved { "active" } else { "pending" };
                info!(
                    "Agent '{}' registered with ID {} ({}).",
                    payload.hostname, new_id,
                    if auto_approved { "auto-approved via enrollment token" } else { "pending approval" }
                );

                // Audit the token outcome. A presented-but-invalid token is
                // logged (lenient — the system still enrolled as pending) so a
                // bad/expired token attempt is visible.
                if auto_approved {
                    crate::audit::record(
                        &pool, tenant_id, None, Some(payload.ip.as_str()),
                        "enrollment.token_approve",
                        Some("system"), Some(&new_id.to_string()),
                        Some(serde_json::json!({"hostname": payload.hostname, "stage": "enrollment"})),
                    ).await;
                } else if let Some(TokenOutcome::PlanLimit(ref limit)) = outcome {
                    token_blocked_by_plan(&pool, tenant_id, &payload, new_id, limit).await;
                } else if token_opt.is_some() {
                    warn!("Agent '{}' presented an invalid/expired enrollment token — enrolled as pending.",
                          payload.hostname);
                    crate::audit::record(
                        &pool, tenant_id, None, Some(payload.ip.as_str()),
                        "enrollment.token_rejected",
                        Some("system"), Some(&new_id.to_string()),
                        Some(serde_json::json!({"hostname": payload.hostname, "reason": "invalid_or_expired"})),
                    ).await;
                }

                response_data = serde_json::json!({
                    "status": status_str,
                    "id": new_id,
                    "tenant_id": tenant_id,
                    "command": "REGISTER"
                });

                // Send server public key on registration so the client can
                // verify signatures immediately without waiting for the next heartbeat.
                match sqlx::query_scalar::<_, String>(
                    "SELECT public_key FROM tenant_keys WHERE tenant_id = ? AND is_active = 1",
                )
                .bind(tenant_id)
                .fetch_optional(&pool)
                .await
                {
                    Ok(Some(pub_key)) => {
                        response_data["server_public_key"] = serde_json::json!(pub_key);
                    }
                    Ok(None) => warn!("No active public key found for tenant '{}' during registration.", tenant_id),
                    Err(e)  => error!("Failed to fetch server public key for tenant '{}': {}", tenant_id, e),
                }
            }
            Err(e) => {
                error!("Failed to register agent '{}': {}", payload.hostname, e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        }
    } else {
        // =========================================================
        // STEP 3: HEARTBEAT (ID > 0)
        // =========================================================
        let auth_result = sqlx::query_as::<_, AuthCheck>(
            "SELECT key, status, agent_protocol FROM systems WHERE id = ? AND tenant_id = ?",
        )
        .bind(id)
        .bind(tenant_id)
        .fetch_optional(&pool)
        .await;

        let auth = match auth_result {
            Ok(Some(a)) => a,
            Ok(None) => {
                warn!(
                    "Identity Check: Agent ID {} not found for tenant '{}'.",
                    id, tenant_id
                );
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({"error": "Agent not found"})),
                )
                    .into_response();
            }
            Err(e) => {
                error!("DB error fetching agent {} for tenant '{}': {}", id, tenant_id, e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": e.to_string()})),
                )
                    .into_response();
            }
        };

        // M8: Check denied BEFORE signature verification — no benefit verifying a denied agent,
        // and doing so leaks status information (denied → 200 vs pending → 200 vs bad sig → 401).
        if auth.status.as_deref() == Some("denied") {
            info!("Agent ID {} is denied — request rejected without signature check.", id);
            response_data = serde_json::json!({
                "status": "denied",
                "command": "NONE"
            });
        } else {

        debug!("Verifying signature for Agent ID {} (Tenant: {}).", id, tenant_id);
        if let Err(err) = verify_signature(&signed_req.payload, &signed_req.signature, &auth.key) {
            warn!(
                "SECURITY: Invalid signature from Agent ID {} (Tenant: '{}'): {}",
                id, tenant_id, err
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "Invalid Signature"})),
            )
                .into_response();
        }
        debug!("Signature verified for Agent ID {}.", id);
        if let Err(resp) = claim_request(&pool, Table::Systems, tenant_id, id, auth.agent_protocol, payload.protocol, payload.sent_at_ms).await {
            return resp;
        }

        match auth.status.as_deref().unwrap_or("pending") {
            "approved" | "active" => {
                let mut tx = match pool.begin().await {
                    Ok(tx) => tx,
                    Err(e) => {
                        error!("Failed to begin transaction for agent {}: {}", id, e);
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": "Database error"})),
                        )
                            .into_response();
                    }
                };

                // Update system info. Platform is derived from arch + os on every read
                // rather than persisted — keeps the schema simple and means a binary
                // rebuild can't get out of sync with stale stored data.
                if let Err(e) = sqlx::query(
                    "UPDATE systems SET name=?, ver=?, os=?, ip=?, arch=?, status='active', last_seen=CURRENT_TIMESTAMP,
                     cpu_usage=?, mem_used_mb=?, mem_total_mb=?, disk_used_gb=?, disk_total_gb=?, uptime_secs=?,
                     agent_server_key=?, cmd_enabled=?, ps_enabled=?, via_proxy_id=?
                     WHERE id=? AND tenant_id=?",
                )
                .bind(&payload.hostname)
                .bind(&payload.ver)
                .bind(&payload.os)
                .bind(&payload.ip)
                .bind(&payload.arch)
                .bind(payload.cpu_usage)
                .bind(payload.mem_used_mb)
                .bind(payload.mem_total_mb)
                .bind(payload.disk_used_gb)
                .bind(payload.disk_total_gb)
                .bind(payload.uptime_secs)
                .bind(&payload.server_key)
                .bind(payload.cmd_enabled)
                .bind(payload.ps_enabled)
                .bind(via)
                .bind(id)
                .bind(tenant_id)
                .execute(&mut *tx)
                .await
                {
                    error!("Failed to update system info for agent {}: {}", id, e);
                    tx.rollback().await.ok();
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "Database error"})),
                    )
                        .into_response();
                }

                // Container inventory — only act when the agent sent the field
                // (None = old agent / non-Linux, leave existing rows alone).
                // Some([...]) including the empty case ingests as design doc §3.
                if let Some(ref containers) = payload.containers
                    && let Err(e) = ingest_containers(&mut tx, tenant_id, id, containers).await {
                    error!("Failed to ingest containers for agent {}: {}", id, e);
                    tx.rollback().await.ok();
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "Database error"})),
                    )
                        .into_response();
                }

                // Automatic group assignment — reconcile this system's
                // auto-group membership against the tenant's enabled rules.
                // Called on every heartbeat; the evaluator no-ops cheaply when
                // there are no enabled rules (one short SELECT against an
                // empty / tiny auto_group_rules) or when nothing changed.
                // Membership churn flips systems.compliance_dirty = 1 so the
                // existing scheduler picks up the recalc on its next tick —
                // no synchronous compliance work on the heartbeat hot path.
                // See docs/design/0.5.2-auto-groups.md.
                match crate::auto_groups::apply_auto_groups(&mut tx, tenant_id, id).await {
                    Ok(true)  => {
                        debug!("auto-groups: membership changed for system {}", id);
                    }
                    Ok(false) => { /* no change — common path */ }
                    Err(e) => {
                        // Don't fail the heartbeat — auto-group reconciliation
                        // is best-effort. Log and continue; the next heartbeat
                        // will retry. The systems UPDATE + container ingest
                        // above are the user-visible operations and must not
                        // be rolled back over a rule-eval glitch.
                        warn!("auto-groups: apply_auto_groups failed for system {}: {}",
                              id, e);
                    }
                }

                // A queued UPGRADE (a commands row, command_type 'UPGRADE') is
                // handed out with the matching agent_packages row's URL /
                // SHA256 / version. The row stays until the agent reports a
                // version that needs no upgrade — deleting it on hand-out meant
                // a failed download (slow link, timeout) was never retried.
                // It is handed out again at most once per UPGRADE_RETRY, and
                // dropped after UPGRADE_MAX_ATTEMPTS so a host that can never
                // download does not fetch the binary forever.
                let platform = derive_platform(&payload.arch, &payload.os);
                let queued: Option<(Option<i64>, i64)> = sqlx::query_as(
                    "SELECT CAST(strftime('%s', 'now') AS INTEGER)
                              - CAST(strftime('%s', dispatched_at) AS INTEGER),
                            attempts
                       FROM commands
                      WHERE tenant_id = ? AND system_id = ? AND command_type = 'UPGRADE'",
                )
                .bind(tenant_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .unwrap_or(None);

                let upgrade_pkg = match queued {
                    None => None,
                    Some((since_secs, attempts)) => {
                        let pkgs = crate::agents::load_packages(&pool).await;
                        let still_needed = crate::agents::available_upgrade(
                            &pkgs, &payload.ver, &payload.arch, &payload.os,
                        ).is_some();
                        if !still_needed {
                            sqlx::query("DELETE FROM commands WHERE tenant_id = ? AND system_id = ? AND command_type = 'UPGRADE'")
                                .bind(tenant_id).bind(id).execute(&mut *tx).await.ok();
                            if attempts > 0 {
                                info!("Agent ID {} reports v{}: queued upgrade complete.", id, payload.ver);
                            }
                            None
                        } else if attempts >= UPGRADE_MAX_ATTEMPTS {
                            warn!(
                                "Agent ID {} still on v{} after {} upgrade attempts; dropping the queued upgrade. \
                                 Check the agent's log, then queue it again or install the agent by hand.",
                                id, payload.ver, attempts
                            );
                            sqlx::query("DELETE FROM commands WHERE tenant_id = ? AND system_id = ? AND command_type = 'UPGRADE'")
                                .bind(tenant_id).bind(id).execute(&mut *tx).await.ok();
                            None
                        } else if since_secs.is_some_and(|s| s < UPGRADE_RETRY_SECS) {
                            None // handed out recently; give that attempt time
                        } else {
                            pkgs.get(&platform).cloned()
                        }
                    }
                };

                // Fetch pending test commands. The INNER JOIN on tests.id naturally
                // skips UPGRADE rows (test_id IS NULL).
                let tests: Vec<Test> = match sqlx::query_as::<_, Test>(
                    "SELECT t.* FROM commands c
                     JOIN tests t ON c.test_id = t.id
                     WHERE c.system_id = ? AND c.tenant_id = ? AND c.command_type = 'TEST'
                     ORDER BY c.test_id
                     LIMIT 500",
                )
                .bind(id)
                .bind(tenant_id)
                .fetch_all(&mut *tx)
                .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        error!("Failed to fetch commands for agent {}: {}", id, e);
                        tx.rollback().await.ok();
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"error": "Database error"})),
                        )
                            .into_response();
                    }
                };

                // M1: Batch-fetch ALL conditions for ALL tests in one query instead of N+1.
                let test_ids: Vec<i64> = tests.iter().map(|t| t.id.unwrap_or(0) as i64).collect();

                let all_conditions: Vec<TestCondition> = if test_ids.is_empty() {
                    vec![]
                } else {
                    let mut qb = QueryBuilder::new(
                        "SELECT id, tenant_id, test_id, `type`, element, input, selement, condition, sinput
                         FROM test_conditions WHERE tenant_id = ",
                    );
                    qb.push_bind(tenant_id);
                    qb.push(" AND test_id IN (");
                    let mut sep = qb.separated(", ");
                    for tid in &test_ids { sep.push_bind(*tid); }
                    qb.push(") ORDER BY test_id ASC, id ASC");

                    qb.build_query_as::<TestCondition>()
                        .fetch_all(&pool)
                        .await
                        .unwrap_or_else(|e| {
                            error!("Failed to batch-fetch conditions for agent {}: {}", id, e);
                            vec![]
                        })
                };

                // Group by (test_id, type)
                let mut cond_map: HashMap<(i64, &str), Vec<TestCondition>> = HashMap::new();
                for c in all_conditions {
                    let key = (c.test_id, if c.r#type == "applicability" { "applicability" } else { "condition" });
                    cond_map.entry(key).or_default().push(c);
                }

                let mut tests_with_conditions: Vec<TestWithConditions> = Vec::new();
                for test in tests {
                    let test_id = test.id.unwrap_or(0) as i64;
                    let conditions = cond_map.remove(&(test_id, "condition")).unwrap_or_default();
                    let applicability = cond_map.remove(&(test_id, "applicability")).filter(|v| !v.is_empty());
                    tests_with_conditions.push(TestWithConditions { test, conditions, applicability });
                }

                // Clear only the commands we're about to deliver in this heartbeat:
                //   • UPGRADE dispatch → record the hand-out, KEEP the TEST rows so
                //     they get re-dispatched after the client restarts on the new
                //     binary. (Without this, an upgrade silently drops in-flight tests.)
                //   • Otherwise        → wipe TEST rows as before. Any queued UPGRADE
                //     row stays put for a future heartbeat once a matching package
                //     becomes available.
                //
                // "The TEST rows" means the ones in THIS response, not every TEST
                // row the system has. The SELECT above is capped at 500, but the
                // DELETE used to clear the whole queue, so a system with more
                // than 500 queued tests had the rest discarded unsent — they
                // never ran, and nothing was logged. Only what is dispatched is
                // removed; the remainder goes out on the following heartbeats.
                let dispatched: Vec<i64> = tests_with_conditions
                    .iter()
                    .map(|t| t.test.id.unwrap_or(0) as i64)
                    .collect();
                let clear_result = if upgrade_pkg.is_some() {
                    // Not deleted: kept until the agent reports the new
                    // version (see above). Record this hand-out.
                    sqlx::query(
                        "UPDATE commands SET dispatched_at = CURRENT_TIMESTAMP, attempts = attempts + 1
                          WHERE system_id = ? AND tenant_id = ? AND command_type = 'UPGRADE'",
                    )
                    .bind(id)
                    .bind(tenant_id)
                    .execute(&mut *tx)
                    .await
                    .map(|_| ())
                } else if dispatched.is_empty() {
                    Ok(())
                } else {
                    let mut qb = QueryBuilder::new("DELETE FROM commands WHERE system_id = ");
                    qb.push_bind(id);
                    qb.push(" AND tenant_id = ");
                    qb.push_bind(tenant_id);
                    qb.push(" AND command_type = 'TEST' AND test_id IN (");
                    let mut sep = qb.separated(", ");
                    for tid in &dispatched { sep.push_bind(*tid); }
                    qb.push(")");
                    qb.build().execute(&mut *tx).await.map(|_| ())
                };
                if let Err(e) = clear_result {
                    error!("Failed to clear commands for agent {}: {}", id, e);
                    tx.rollback().await.ok();
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "Database error"})),
                    )
                        .into_response();
                }

                // Queued fix scripts (1.1.0 remediation). Not during an
                // upgrade: the agent restarts and would drop them. Only agents
                // that report their CMD/PS settings understand `fixes`.
                let fixes = if upgrade_pkg.is_some() {
                    Vec::new()
                } else {
                    let agent_can_fix = payload.cmd_enabled.is_some() || payload.ps_enabled.is_some();
                    match crate::fixes::take_queued_fixes(&mut tx, tenant_id, id, agent_can_fix).await {
                        Ok(f) => f,
                        Err(e) => {
                            error!("Failed to fetch fixes for agent {}: {}", id, e);
                            tx.rollback().await.ok();
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                Json(serde_json::json!({"error": "Database error"})),
                            )
                                .into_response();
                        }
                    }
                };

                // How many tests are still waiting (0 in the usual case). On
                // an UPGRADE dispatch nothing was sent, so all of them are.
                let remaining: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM commands
                     WHERE system_id = ? AND tenant_id = ? AND command_type = 'TEST'",
                )
                .bind(id)
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap_or(0);

                if let Err(e) = tx.commit().await {
                    error!("Failed to commit heartbeat transaction for agent {}: {}", id, e);
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": "Database error"})),
                    )
                        .into_response();
                }

                if upgrade_pkg.is_some() {
                    info!(
                        "Heartbeat from Agent ID {} — upgrade dispatched, {} test(s) held for after it.",
                        id, remaining
                    );
                } else if remaining > 0 {
                    info!(
                        "Heartbeat from Agent ID {} — {} test(s) dispatched, {} more queued for the next heartbeat.",
                        id, tests_with_conditions.len(), remaining
                    );
                } else {
                    info!(
                        "Heartbeat from Agent ID {} — {} test(s) dispatched.",
                        id,
                        tests_with_conditions.len()
                    );
                }

                // Convert to flat TestPayload (mirrors client struct) — eliminates
                // #[serde(flatten)] and ensures deterministic JSON for Ed25519 signing.
                let test_payloads: Vec<TestPayload> = tests_with_conditions
                    .into_iter()
                    .map(TestPayload::from)
                    .collect();

                // UPGRADE takes priority over TEST — the client will replace itself
                // and restart; pending tests are re-queued on the next heartbeat from
                // the new binary.
                if let Some(pkg) = upgrade_pkg {
                    response_data = serde_json::json!({
                        "status": "approved",
                        "id": id,
                        "tenant_id": tenant_id,
                        "command": "UPGRADE",
                        "upgrade_url":     pkg.url,
                        "upgrade_sha256":  pkg.sha256,
                        "upgrade_version": pkg.version,
                    });
                    info!(
                        "UPGRADE command dispatched to Agent ID {} (platform: {}, version: {}).",
                        id, platform, pkg.version
                    );
                } else {
                    response_data = serde_json::json!({
                        "status": "approved",
                        "id": id,
                        "tenant_id": tenant_id,
                        "command": if test_payloads.is_empty() { "NONE" } else { "TEST" },
                        "data": test_payloads
                    });
                    // Only when there are some, so a reply without fixes is
                    // exactly what older agents have always received.
                    if !fixes.is_empty() {
                        info!("{} fix(es) dispatched to Agent ID {}.", fixes.len(), id);
                        response_data["fixes"] = serde_json::json!(fixes);
                    }
                }

                // Only send the server public key when the client explicitly
                // requests it — indicated by the client including its own
                // public_key in the payload (needs_handshake path in the agent).
                // This covers two cases: first heartbeat after registration
                // (server key not yet saved) and key file loss/corruption.
                // On normal heartbeats public_key is None so we skip the DB
                // lookup entirely.
                if payload.public_key.is_some() {
                    match sqlx::query_scalar::<_, String>(
                        "SELECT public_key FROM tenant_keys WHERE tenant_id = ? AND is_active = 1",
                    )
                    .bind(tenant_id)
                    .fetch_optional(&pool)
                    .await
                    {
                        Ok(Some(pub_key)) => {
                            response_data["server_public_key"] = serde_json::json!(pub_key);
                            debug!("Server public key included in response for Agent ID {} (re-handshake).", id);
                        }
                        Ok(None) => warn!("No active public key found for tenant '{}'.", tenant_id),
                        Err(e)  => error!("Failed to fetch server public key for tenant '{}': {}", tenant_id, e),
                    }
                }
            }

            _ => {
                // Pending (or any other unrecognised status): update last_seen only.
                if let Err(e) = sqlx::query(
                    "UPDATE systems SET last_seen=CURRENT_TIMESTAMP, via_proxy_id=? WHERE id=? AND tenant_id=?",
                )
                .bind(via)
                .bind(id)
                .bind(tenant_id)
                .execute(&pool)
                .await
                {
                    error!("Failed to update last_seen for pending agent {}: {}", id, e);
                }

                response_data = serde_json::json!({
                    "status": "pending",
                    "command": "NONE"
                });
            }
        }
        } // end else (not denied)
    } // end else (id > 0 heartbeat path)

    // Sign and return response — with the key this agent holds while a
    // rotation's grace period lasts (sign_response_for), carrying back the
    // request's nonce (bind_reply).
    bind_reply(&mut response_data, &payload);
    match sign_response_for(&pool, tenant_id, response_data, payload.server_key.as_deref()).await {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => {
            error!("Failed to sign response for tenant '{}': {}", tenant_id, e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Signing Error"})),
            )
                .into_response()
        }
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// answer_probe — the server vouches for its proxy (docs/design/1.2.0-
// scmproxy.md, R10). A registered agent that meets a proxy certificate it does
// not trust asks, through that proxy, which certificate the proxy serves. The
// reply is signed with the key the agent holds and repeats its nonce:
//   {"command": "VOUCH", "proxy": <name>, "proxy_cert_sha256": "AB:CD:…"}
// The fingerprint is the one the proxy reported at its last check-in, and is
// left out when the probe did not come through an approved proxy, or the
// proxy has not reported one. Nothing but the request time (replay guard) is
// recorded: no heartbeat, no last_seen, no via_proxy_id.
// ─────────────────────────────────────────────────────────────────────────────
async fn answer_probe(
    pool: &SqlitePool,
    tenant_id: &str,
    id: i64,
    signed_req: &SignedRequest,
    payload: &UnsignedPayload,
    via: Option<i64>,
) -> axum::response::Response {
    if id <= 0 || payload.protocol.is_none() {
        return reject(StatusCode::BAD_REQUEST, "A probe comes from a registered agent speaking protocol 1");
    }
    let auth = match sqlx::query_as::<_, AuthCheck>(
        "SELECT key, status, agent_protocol FROM systems WHERE id = ? AND tenant_id = ?",
    )
    .bind(id)
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(a)) => a,
        Ok(None) => return reject(StatusCode::NOT_FOUND, "Agent not found"),
        Err(e) => {
            error!("DB error fetching agent {} for a probe: {}", id, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if auth.status.as_deref() == Some("denied") {
        return reject(StatusCode::FORBIDDEN, "Agent is denied");
    }
    if let Err(err) = verify_signature(&signed_req.payload, &signed_req.signature, &auth.key) {
        warn!("SECURITY: probe with an invalid signature for Agent ID {} (tenant '{}'): {}", id, tenant_id, err);
        return reject(StatusCode::UNAUTHORIZED, "Invalid Signature");
    }
    if let Err(resp) = claim_request(pool, Table::Systems, tenant_id, id, auth.agent_protocol, payload.protocol, payload.sent_at_ms).await {
        return resp;
    }

    let mut reply = serde_json::json!({ "command": "VOUCH" });
    if let Some(proxy_id) = via {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT name, cert_sha256 FROM proxies WHERE id = ? AND tenant_id = ? AND status = 'active'",
        )
        .bind(proxy_id)
        .bind(tenant_id)
        .fetch_optional(pool)
        .await
        .unwrap_or(None);
        if let Some((name, cert)) = row {
            reply["proxy"] = serde_json::json!(name);
            if let Some(fp) = cert.as_deref().and_then(crate::proxy::normalize_cert_sha256) {
                reply["proxy_cert_sha256"] = serde_json::json!(fp);
            }
        }
    }
    info!("Agent ID {} (tenant '{}') asked which certificate {} serves: {}.", id, tenant_id,
          reply["proxy"].as_str().map(|n| format!("proxy '{n}'")).unwrap_or_else(|| "its connection".into()),
          reply["proxy_cert_sha256"].as_str().unwrap_or("none known"));

    bind_reply(&mut reply, payload);
    match sign_response_for(pool, tenant_id, reply, payload.server_key.as_deref()).await {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => {
            error!("Failed to sign a probe reply for tenant '{}': {}", tenant_id, e);
            reject(StatusCode::INTERNAL_SERVER_ERROR, "Signing Error")
        }
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// POST /result  [Agent API — no session auth, Ed25519 signed]
// Stores a single PASS/FAIL/NA compliance result from an approved agent.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn receive_result(
    Extension(pool): Extension<SqlitePool>,
    Extension(sync_tx): Extension<mpsc::Sender<()>>,
    Json(signed_req): Json<SignedResult>,
) -> impl IntoResponse {
    receive_result_inner(pool, sync_tx, signed_req).await
}

// ─────────────────────────────────────────────────────────────────────────────
// receive_result_inner — /result itself, also reached through a proxy.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) async fn receive_result_inner(
    pool: SqlitePool,
    sync_tx: mpsc::Sender<()>,
    signed_req: SignedResult,
) -> axum::response::Response {
    // Parse typed payload from raw bytes — same pattern as /send
    let payload: ComplianceResult = match serde_json::from_str(signed_req.payload.get()) {
        Ok(p) => p,
        Err(e) => {
            warn!("Failed to parse result payload: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Invalid payload"})),
            ).into_response();
        }
    };

    let tenant_id = if payload.organization.is_empty() {
        "default"
    } else {
        &payload.organization
    };

    info!(
        "Result received from Agent ID {} (Tenant: '{}', Test ID: {})",
        payload.client_id, tenant_id, payload.test_id
    );

    // H-new-1: Fetch key AND status together — denied/pending agents must not be able
    // to submit results even if they still hold valid signing keys from a prior active period.
    let auth_check = match sqlx::query_as::<_, AuthCheck>(
        "SELECT key, status, agent_protocol FROM systems WHERE id = ? AND tenant_id = ?",
    )
    .bind(payload.client_id)
    .bind(tenant_id)
    .fetch_optional(&pool)
    .await
    {
        Ok(Some(a)) => a,
        Ok(None) => {
            warn!(
                "Result Rejected: Unknown Agent ID {} for tenant '{}'.",
                payload.client_id, tenant_id
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "Unknown Agent"})),
            )
                .into_response();
        }
        Err(e) => {
            error!(
                "DB error fetching key for Agent ID {} (Tenant: '{}'): {}",
                payload.client_id, tenant_id, e
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Database error"})),
            )
                .into_response();
        }
    };

    // Reject results from agents that are not active/approved
    match auth_check.status.as_deref().unwrap_or("pending") {
        "active" | "approved" => {}
        "denied" => {
            warn!(
                "Result Rejected: Agent ID {} (Tenant: '{}') is denied.",
                payload.client_id, tenant_id
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "Agent is denied"})),
            )
                .into_response();
        }
        _ => {
            warn!(
                "Result Rejected: Agent ID {} (Tenant: '{}') is pending approval.",
                payload.client_id, tenant_id
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error": "Agent not yet approved"})),
            )
                .into_response();
        }
    }

    // H-new-2: Validate result value — only PASS/FAIL/NA are meaningful;
    // an agent cannot write arbitrary strings into the compliance results table.
    let normalized_result = match payload.result.to_uppercase().as_str() {
        "PASS" => "PASS",
        "FAIL" => "FAIL",
        "NA"   => "NA",
        other  => {
            warn!(
                "Result Rejected: Agent ID {} sent invalid result value '{}'.",
                payload.client_id, other
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "Invalid result value"})),
            )
                .into_response();
        }
    };

    if let Err(err) = verify_signature(&signed_req.payload, &signed_req.signature, &auth_check.key) {
        error!(
            "SECURITY ALERT: Invalid signature on results from Agent ID {} (Tenant: '{}'): {}",
            payload.client_id, tenant_id, err
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "Result Auth Failed"})),
        )
            .into_response();
    }

    debug!(
        "Signature verified for Agent ID {} (Tenant: '{}').",
        payload.client_id, tenant_id
    );
    if let Err(resp) = check_protocol(payload.protocol) {
        return resp;
    }
    if let Err(resp) = claim_request(
        &pool, Table::Systems, tenant_id, payload.client_id, auth_check.agent_protocol, payload.protocol, payload.sent_at_ms,
    ).await {
        return resp;
    }

    let now = crate::clock::utc_now_fmt("%Y-%m-%dT%H:%M:%S");

    // A test can be deleted while a scan that includes it is still running.
    // Its result then has nowhere to go: the INSERT below fails on the foreign
    // key, which used to surface as a 500 "Storage Error" and an ERROR in the
    // log for what is an ordinary race. Answer it as what it is.
    let test_exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM tests WHERE id = ? AND tenant_id = ?",
    )
    .bind(payload.test_id)
    .bind(tenant_id)
    .fetch_one(&pool)
    .await
    .unwrap_or(0);
    if test_exists == 0 {
        info!(
            "Result from Agent ID {} for test {} discarded — no such test (Tenant: '{}').",
            payload.client_id, payload.test_id, tenant_id
        );
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "Unknown test"})),
        )
            .into_response();
    }

    // Resolve container scope. The agent ships `container_runtime_id` when
    // the result is per-container; the server looks up the matching row in
    // `containers` to get its surrogate id. If the lookup misses (rare —
    // would require the container to have vanished between heartbeat ingest
    // and the result POST), fall back to container_id=0 so the row is still
    // recorded but at host scope.
    let container_id: i64 = match payload.container_runtime_id.as_deref().filter(|s| !s.is_empty()) {
        Some(rid) => sqlx::query_scalar::<_, i64>(
            "SELECT id FROM containers
             WHERE host_system_id = ? AND runtime_id = ? AND tenant_id = ?",
        )
        .bind(payload.client_id).bind(rid).bind(tenant_id)
        .fetch_optional(&pool).await
        .ok().flatten()
        .unwrap_or(0),
        None => 0,
    };

    // IMPORTANT: the DO UPDATE clause lists ONLY `result` and `last_updated`.
    // Per-finding exclusions live in the same row (excluded / excluded_by /
    // excluded_at) and must NEVER be touched by a client heartbeat — that's
    // the whole guarantee that re-running a policy cannot clear an exclusion.
    // Do not change this to `INSERT OR REPLACE` (which would delete + re-insert
    // and silently wipe the exclusion flag).
    // container_id is part of the results PK (schema v26): 0 for host results,
    // the resolved containers.id for per-container results.
    if let Err(e) = sqlx::query(
        "INSERT INTO results (tenant_id, system_id, test_id, container_id, result, last_updated, evidence)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant_id, system_id, test_id, container_id)
     DO UPDATE SET result = excluded.result, last_updated = excluded.last_updated, evidence = excluded.evidence"
    )
    .bind(tenant_id)
    .bind(payload.client_id)
    .bind(payload.test_id)
    .bind(container_id)
    .bind(normalized_result)
    .bind(&now)
    .bind(&payload.evidence)
    .execute(&pool)
    .await
    {
        error!(
            "Failed to store result from Agent ID {} (Tenant: '{}'): {}",
            payload.client_id, tenant_id, e
        );
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "Storage Error"})),
        )
            .into_response();
    }

    info!(
        "Result stored: Agent ID {} | Test ID {} | Result: {} (Tenant: '{}')",
        payload.client_id, payload.test_id, normalized_result, tenant_id
    );

    let _ = sync_tx.send(()).await;

    let response_data = serde_json::json!({"status": "ok"});
    match sign_response(&pool, tenant_id, response_data).await {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => {
            error!(
                "Failed to sign response for Agent ID {} (Tenant: '{}'): {}",
                payload.client_id, tenant_id, e
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "Signing Error"})),
            )
                .into_response()
        }
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: ingest_containers
// Apply a heartbeat's container list to the `containers` table for this host.
// Semantics matching the design doc (§3, "Lifecycle"):
//
//   - `payload.containers == None`  → do nothing (old agent / non-Linux);
//     existing rows continue to age out via the retention prune.
//
//   - `payload.containers == Some([])` → agent explicitly reports no
//     containers; delete every row for this host so the UI matches reality
//     immediately.
//
//   - `payload.containers == Some([...])` → upsert each entry keyed on
//     `(host_system_id, runtime, name)`, preserving `first_seen`; delete any
//     row for this host whose `(runtime, name)` is no longer in the list.
//
// Runs inside the heartbeat transaction so a transient DB error rolls back
// the systems-table UPDATE too — the agent will retry the whole payload
// on the next tick.
// ─────────────────────────────────────────────────────────────────────────────
async fn ingest_containers(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant_id: &str,
    host_system_id: i64,
    incoming: &[crate::models::IncomingContainer],
) -> Result<(), sqlx::Error> {
    // Single stable timestamp for this scan boundary so the DELETE-stragglers
    // step is monotonic (any row we just touched has last_seen >= now_str).
    let now_str = crate::clock::utc_now_fmt("%Y-%m-%d %H:%M:%S");

    for c in incoming {
        sqlx::query(
            "INSERT INTO containers
               (tenant_id, host_system_id, runtime, runtime_id, name, image, image_digest,
                status, ip, is_privileged, run_user, network_mode, exposed_ports, mounts,
                capabilities_add, read_only_fs, restart_policy, health_check,
                first_seen, last_seen)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(host_system_id, runtime, name) DO UPDATE SET
                runtime_id       = excluded.runtime_id,
                image            = excluded.image,
                image_digest     = excluded.image_digest,
                status           = excluded.status,
                ip               = excluded.ip,
                is_privileged    = excluded.is_privileged,
                run_user         = excluded.run_user,
                network_mode     = excluded.network_mode,
                exposed_ports    = excluded.exposed_ports,
                mounts           = excluded.mounts,
                capabilities_add = excluded.capabilities_add,
                read_only_fs     = excluded.read_only_fs,
                restart_policy   = excluded.restart_policy,
                health_check     = excluded.health_check,
                last_seen        = excluded.last_seen",
        )
        .bind(tenant_id)
        .bind(host_system_id)
        .bind(&c.runtime)
        .bind(&c.runtime_id)
        .bind(&c.name)
        .bind(&c.image)
        .bind(&c.image_digest)
        .bind(&c.status)
        .bind(&c.ip)
        .bind(c.is_privileged.map(|b| if b { 1i64 } else { 0 }))
        .bind(&c.run_user)
        .bind(&c.network_mode)
        .bind(&c.exposed_ports)
        .bind(&c.mounts)
        .bind(&c.capabilities_add)
        .bind(c.read_only_fs.map(|b| if b { 1i64 } else { 0 }))
        .bind(&c.restart_policy)
        .bind(c.health_check.map(|b| if b { 1i64 } else { 0 }))
        .bind(&now_str)
        .bind(&now_str)
        .execute(&mut **tx)
        .await?;
    }

    // Delete stragglers — rows for this host that the agent didn't report this
    // tick. Either the container was removed since the last heartbeat, or
    // (when `incoming` is empty) the runtime is gone entirely. The retention
    // prune is for stale rows from hosts that stop checking in altogether.
    sqlx::query("DELETE FROM containers WHERE host_system_id = ? AND last_seen < ?")
        .bind(host_system_id)
        .bind(&now_str)
        .execute(&mut **tx)
        .await?;

    Ok(())
}


// ─────────────────────────────────────────────────────────────────────────────
// POST /fix_result  [Agent API — no session auth, Ed25519 signed]
// Records what the agent did with a fix it was sent (docs/design/
// 1.1.0-remediation.md §4): done, failed, timeout or refused, with the exit
// code and output. Only the system the fix was sent to can report it, and
// only once (the run must still be `sent`, or `lost` when the result is late:
// see fixes::mark_lost).
// ─────────────────────────────────────────────────────────────────────────────
pub async fn receive_fix_result(
    Extension(pool): Extension<SqlitePool>,
    Json(signed_req): Json<SignedResult>,
) -> impl IntoResponse {
    receive_fix_result_inner(pool, signed_req).await
}

// ─────────────────────────────────────────────────────────────────────────────
// receive_fix_result_inner — /fix_result itself, also reached through a proxy.
// ─────────────────────────────────────────────────────────────────────────────
pub(crate) async fn receive_fix_result_inner(
    pool: SqlitePool,
    signed_req: SignedResult,
) -> axum::response::Response {
    let payload: crate::fixes::FixResult = match serde_json::from_str(signed_req.payload.get()) {
        Ok(p) => p,
        Err(e) => {
            warn!("Failed to parse fix result payload: {}", e);
            return reject(StatusCode::BAD_REQUEST, "Invalid payload");
        }
    };
    let tenant_id = if payload.organization.is_empty() { "default" } else { &payload.organization };

    let auth_check = match sqlx::query_as::<_, AuthCheck>(
        "SELECT key, status, agent_protocol FROM systems WHERE id = ? AND tenant_id = ?",
    )
    .bind(payload.client_id).bind(tenant_id)
    .fetch_optional(&pool).await
    {
        Ok(Some(a)) => a,
        Ok(None) => return reject(StatusCode::UNAUTHORIZED, "Unknown Agent"),
        Err(e) => {
            error!("DB error fetching key for Agent ID {}: {}", payload.client_id, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    };
    if !matches!(auth_check.status.as_deref(), Some("active") | Some("approved")) {
        return reject(StatusCode::FORBIDDEN, "Agent is not active");
    }
    if let Err(err) = verify_signature(&signed_req.payload, &signed_req.signature, &auth_check.key) {
        error!(
            "SECURITY ALERT: Invalid signature on fix result from Agent ID {} (Tenant: '{}'): {}",
            payload.client_id, tenant_id, err
        );
        return reject(StatusCode::UNAUTHORIZED, "Fix Result Auth Failed");
    }
    if let Err(resp) = check_protocol(payload.protocol) {
        return resp;
    }
    if let Err(resp) = claim_request(
        &pool, Table::Systems, tenant_id, payload.client_id, auth_check.agent_protocol, payload.protocol, payload.sent_at_ms,
    ).await {
        return resp;
    }
    if !crate::fixes::FIX_OUTCOMES.contains(&payload.status.as_str()) {
        return reject(StatusCode::BAD_REQUEST, "Invalid fix status");
    }

    let output = payload.output.as_deref().map(crate::fixes::cap_output);
    let updated = sqlx::query(
        "UPDATE fix_runs SET status = ?, exit_code = ?, output = ?, finished_at = CURRENT_TIMESTAMP
          WHERE id = ? AND tenant_id = ? AND system_id = ? AND status IN ('sent', 'lost')",
    )
    .bind(&payload.status).bind(payload.exit_code).bind(&output)
    .bind(payload.fix_id).bind(tenant_id).bind(payload.client_id)
    .execute(&pool).await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            warn!(
                "Fix result from Agent ID {} for fix {} ignored — not a fix sent to this system.",
                payload.client_id, payload.fix_id
            );
            return reject(StatusCode::NOT_FOUND, "Unknown fix");
        }
        Err(e) => {
            error!("Failed to store fix result {}: {}", payload.fix_id, e);
            return reject(StatusCode::INTERNAL_SERVER_ERROR, "Database error");
        }
    }

    let test_id: Option<i64> = sqlx::query_scalar("SELECT test_id FROM fix_runs WHERE id = ?")
        .bind(payload.fix_id).fetch_optional(&pool).await.ok().flatten();
    info!(
        "Fix {} on Agent ID {} (Tenant: '{}'): {} (exit code {:?}).",
        payload.fix_id, payload.client_id, tenant_id, payload.status, payload.exit_code
    );
    crate::audit::record(
        &pool, tenant_id, None, None, "fix.result",
        Some("system"), Some(&payload.client_id.to_string()),
        Some(serde_json::json!({
            "fix_id": payload.fix_id, "test_id": test_id,
            "status": payload.status, "exit_code": payload.exit_code,
        })),
    ).await;
    (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))).into_response()
}
