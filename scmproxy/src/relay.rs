// =============================================================================
// relay.rs — scmproxy's agent endpoints
//
// An agent talks to the proxy as it would to the server: POST /send, /result
// and /fix_result. The proxy does not read or change the agent's signed
// request; it wraps it in an envelope with the agent's address, signs the
// envelope with its own key and posts it to the server's /proxy/relay
// (docs/design/1.2.0-scmproxy.md, R1/R2). The server's answer, signed for the
// agent, goes back to the agent as it is.
// =============================================================================
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use ipnet::IpNet;
use scmcommon::crypto::sign_payload;
use scmcommon::protocol::next_sent_at_ms;
use serde::Serialize;
use serde_json::value::RawValue;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{debug, warn};

use crate::checkin::load_identity;
use crate::config::Config;

// The largest agent request relayed (a full result batch is far smaller).
pub const MAX_BODY: usize = 1 << 20;

#[derive(Clone)]
struct Relay {
    cfg: Arc<Config>,
    http: reqwest::Client,
    allowed: Arc<Vec<IpNet>>,
}

// What the proxy signs; the server's proxy::EnvelopePayload.
#[derive(Serialize)]
struct EnvelopePayload<'a> {
    proxy_id: i64,
    organization: &'a str,
    path: &'a str,
    agent_addr: String,
    sent_at_ms: i64,
    inner: &'a RawValue,
}

#[derive(Serialize)]
struct Envelope<'a> {
    payload: &'a RawValue,
    signature: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// router — the agent endpoints, relaying to the configured server with `http`.
// ─────────────────────────────────────────────────────────────────────────────
pub fn router(cfg: Config, http: reqwest::Client) -> Router {
    let state = Relay { allowed: Arc::new(cfg.allowed_agents()), cfg: Arc::new(cfg), http };
    Router::new()
        .route("/send", post(relay))
        .route("/result", post(relay))
        .route("/fix_result", post(relay))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// relay — one agent request: check the agent's address against
// listen.allowed_agents, wrap and sign, post to the server, answer with what
// the server answered.
// ─────────────────────────────────────────────────────────────────────────────
async fn relay(
    State(r): State<Relay>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    uri: Uri,
    body: Bytes,
) -> Response {
    let agent_ip = addr.ip().to_canonical();
    if !r.allowed.is_empty() && !r.allowed.iter().any(|n| n.contains(&agent_ip)) {
        warn!("Refused {agent_ip}: not in listen.allowed_agents.");
        return refuse(StatusCode::FORBIDDEN, "This address may not use this proxy");
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "Invalid request");
    };
    let Ok(inner) = serde_json::from_str::<&RawValue>(text) else {
        return refuse(StatusCode::BAD_REQUEST, "Invalid request");
    };

    let id = match load_identity(&r.cfg) {
        Ok(id) => id,
        Err(e) => {
            warn!("Cannot load this proxy's identity: {e}");
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Proxy error");
        }
    };
    let Ok(proxy_id) = id.current_id.parse::<i64>() else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "This proxy is not registered with the server yet");
    };
    if proxy_id <= 0 {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "This proxy is not registered with the server yet");
    }

    let payload = EnvelopePayload {
        proxy_id,
        organization: &r.cfg.server.organization,
        path: uri.path(),
        agent_addr: agent_ip.to_string(),
        sent_at_ms: next_sent_at_ms(),
        inner,
    };
    // Sign the exact bytes the server will check.
    let signed = serde_json::to_string(&payload).ok()
        .and_then(|s| RawValue::from_string(s).ok())
        .and_then(|raw| sign_payload(&raw, &id.signing_key).ok().map(|sig| (raw, sig)));
    let Some((raw, signature)) = signed else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Proxy error");
    };
    let envelope = match serde_json::to_vec(&Envelope { payload: &raw, signature }) {
        Ok(b) => b,
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Proxy error"),
    };

    let url = format!("{}/proxy/relay", r.cfg.base_url());
    let resp = match r.http.post(&url).header(header::CONTENT_TYPE, "application/json").body(envelope).send().await {
        Ok(resp) => resp,
        Err(e) => {
            warn!("Relaying {} for {agent_ip} failed: {e}", uri.path());
            return refuse(StatusCode::BAD_GATEWAY, "The proxy cannot reach the OpenSCM server");
        }
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let ctype = resp.headers().get(header::CONTENT_TYPE).cloned();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            warn!("Reading the server's answer for {agent_ip} failed: {e}");
            return refuse(StatusCode::BAD_GATEWAY, "The proxy cannot reach the OpenSCM server");
        }
    };
    debug!("Relayed {} for {agent_ip}: {status}", uri.path());
    let mut out = (status, bytes).into_response();
    if let Some(c) = ctype {
        out.headers_mut().insert(header::CONTENT_TYPE, c);
    }
    out
}
