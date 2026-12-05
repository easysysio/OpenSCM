// =============================================================================
// relay.rs — scmproxy's agent endpoints
//
// An agent talks to the proxy as it would to the server: POST /send, /result
// and /fix_result. The proxy does not read or change the agent's signed
// request; it wraps it in an envelope with the agent's address, signs the
// envelope with its own key and posts it to the server's /proxy/relay
// (docs/design/1.2.0-scmproxy.md, R1/R2). The server's answer, signed for the
// agent, goes back to the agent as it is.
//
// GET /agents/<file> serves agent upgrades (R5). The proxy notes the SHA-256
// of each UPGRADE the server sends through it, fetches that binary from the
// server once, and serves it from its cache in the state folder; a file whose
// hash is not the one the server named is never served or kept. The agent
// still checks the hash itself before installing.
// =============================================================================
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::IpNet;
use scmcommon::crypto::sign_payload;
use scmcommon::protocol::next_sent_at_ms;
use serde::Serialize;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, info, warn};

use crate::checkin::load_identity;
use crate::config::Config;

// The largest agent request relayed (a full result batch is far smaller).
pub const MAX_BODY: usize = 1 << 20;
// The largest agent binary fetched for the cache, and how long it may take.
const MAX_BINARY: usize = 256 << 20;
const BINARY_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct Relay {
    cfg: Arc<Config>,
    http: reqwest::Client,
    allowed: Arc<Vec<IpNet>>,
    cache: Arc<Cache>,
}

// The upgrade cache: which hash the server last named for each file, and one
// fetch at a time (agents told to upgrade together all ask at once).
struct Cache {
    dir: PathBuf,
    expected: Mutex<HashMap<String, String>>,
    fetching: tokio::sync::Mutex<()>,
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
    let cache = Arc::new(Cache {
        dir: cfg.state_dir().join("cache"),
        expected: Mutex::new(HashMap::new()),
        fetching: tokio::sync::Mutex::new(()),
    });
    let state = Relay { allowed: Arc::new(cfg.allowed_agents()), cfg: Arc::new(cfg), http, cache };
    Router::new()
        .route("/send", post(relay))
        .route("/result", post(relay))
        .route("/fix_result", post(relay))
        .route("/agents/{file}", get(agent_binary))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

// Whether `ip` may use this proxy (listen.allowed_agents; empty = any).
fn allowed(r: &Relay, ip: &IpAddr) -> bool {
    r.allowed.is_empty() || r.allowed.iter().any(|n| n.contains(ip))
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
    if !allowed(&r, &agent_ip) {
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
    if uri.path() == "/send" && status.is_success() {
        note_upgrade(&r.cache, &bytes);
    }
    let mut out = (status, bytes).into_response();
    if let Some(c) = ctype {
        out.headers_mut().insert(header::CONTENT_TYPE, c);
    }
    out
}

// ─────────────────────────────────────────────────────────────────────────────
// note_upgrade — if a check-in reply tells the agent to UPGRADE, remember the
// hash the server named for that file.
// ─────────────────────────────────────────────────────────────────────────────
fn note_upgrade(cache: &Cache, reply: &[u8]) {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(reply) else { return };
    let p = &v["payload"];
    if p["command"] != "UPGRADE" {
        return;
    }
    let (Some(url), Some(sha)) = (p["upgrade_url"].as_str(), p["upgrade_sha256"].as_str()) else { return };
    let Some(file) = url.strip_prefix("/agents/").filter(|f| valid_name(f)) else { return };
    if sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        cache.expected.lock().unwrap().insert(file.to_string(), sha.to_ascii_lowercase());
    }
}

// A plain file name: letters, digits, '.', '-', '_' and no "..".
fn valid_name(f: &str) -> bool {
    !f.is_empty() && f.len() <= 128 && !f.contains("..")
        && f.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|x| format!("{x:02x}")).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// agent_binary — GET /agents/<file>: from the cache when it holds the file
// with the hash the server named, else fetched from the server, checked and
// kept. Without a named hash (no UPGRADE seen since the proxy started) the
// file is passed through from the server and not kept.
// ─────────────────────────────────────────────────────────────────────────────
async fn agent_binary(
    State(r): State<Relay>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    UrlPath(file): UrlPath<String>,
) -> Response {
    let agent_ip = addr.ip().to_canonical();
    if !allowed(&r, &agent_ip) {
        warn!("Refused {agent_ip}: not in listen.allowed_agents.");
        return refuse(StatusCode::FORBIDDEN, "This address may not use this proxy");
    }
    if !valid_name(&file) {
        return refuse(StatusCode::NOT_FOUND, "Not found");
    }
    let expected = r.cache.expected.lock().unwrap().get(&file).cloned();
    let Some(expected) = expected else {
        return match fetch(&r, &file).await {
            Ok(bytes) => binary(bytes),
            Err(resp) => resp,
        };
    };

    let path = r.cache.dir.join(&expected);
    if let Some(bytes) = read_checked(&path, &expected).await {
        return binary(bytes);
    }
    let _one = r.cache.fetching.lock().await;
    // Another request may have fetched it while this one waited.
    if let Some(bytes) = read_checked(&path, &expected).await {
        return binary(bytes);
    }
    let bytes = match fetch(&r, &file).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let got = sha256_hex(&bytes);
    if got != expected {
        warn!("The server sent {file} with SHA-256 {got}, not {expected} as it named; not served.");
        return refuse(StatusCode::BAD_GATEWAY, "The upgrade file did not match its hash");
    }
    if let Err(e) = store(&r.cache.dir, &expected, &bytes).await {
        warn!("Cannot keep {file} in the cache: {e}");
    } else {
        info!("Cached the agent upgrade {file} ({} bytes).", bytes.len());
    }
    binary(bytes)
}

// The cached file, if it is there and still has its hash; a damaged one is
// deleted.
async fn read_checked(path: &std::path::Path, expected: &str) -> Option<Vec<u8>> {
    let bytes = tokio::fs::read(path).await.ok()?;
    if sha256_hex(&bytes) == expected {
        return Some(bytes);
    }
    warn!("Cached {} does not match its hash; fetching it again.", path.display());
    let _ = tokio::fs::remove_file(path).await;
    None
}

// Keep `bytes` as cache/<sha>, written whole before it appears.
async fn store(dir: &std::path::Path, sha: &str, bytes: &[u8]) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    let tmp = dir.join(format!(".{sha}.part"));
    tokio::fs::write(&tmp, bytes).await?;
    tokio::fs::rename(&tmp, dir.join(sha)).await
}

// GET <server>/agents/<file>.
async fn fetch(r: &Relay, file: &str) -> Result<Vec<u8>, Response> {
    let url = format!("{}/agents/{file}", r.cfg.base_url());
    let resp = r.http.get(&url).timeout(BINARY_TIMEOUT).send().await.map_err(|e| {
        warn!("Fetching {file} from the server failed: {e}");
        refuse(StatusCode::BAD_GATEWAY, "The proxy cannot reach the OpenSCM server")
    })?;
    if !resp.status().is_success() {
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        return Err(refuse(status, "The server does not have this file"));
    }
    if resp.content_length().is_some_and(|n| n as usize > MAX_BINARY) {
        return Err(refuse(StatusCode::BAD_GATEWAY, "The upgrade file is too large"));
    }
    let bytes = resp.bytes().await.map_err(|e| {
        warn!("Fetching {file} from the server failed: {e}");
        refuse(StatusCode::BAD_GATEWAY, "The proxy cannot reach the OpenSCM server")
    })?;
    if bytes.len() > MAX_BINARY {
        return Err(refuse(StatusCode::BAD_GATEWAY, "The upgrade file is too large"));
    }
    Ok(bytes.to_vec())
}

fn binary(bytes: Vec<u8>) -> Response {
    ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()
}
