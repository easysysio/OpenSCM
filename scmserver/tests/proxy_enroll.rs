// proxy_enroll.rs — scmproxy enrollment, approval and check-in (1.2.0, milestone 1).
//
// docs/design/1.2.0-scmproxy.md, R2 and R6. A proxy checks in at
// /proxy/send with protocol 2 and role "proxy", lives in `proxies` (never in
// `systems`), always enrolls as pending, and only an Admin approves it.

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query};
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::{Extension, Router};
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};
use scmserver::handlers::ClientIp;
use scmserver::models::AuthSession;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

fn b64(bytes: &[u8]) -> String { general_purpose::STANDARD.encode(bytes) }
fn proxy_key() -> SigningKey { SigningKey::from_bytes(&[9u8; 32]) }
fn now_ms() -> i64 { jiff::Timestamp::now().as_millisecond() }

async fn db() -> SqlitePool {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    scmserver::schema::run_migrations(&pool).await.unwrap();
    pool
}

fn session(role: &str) -> AuthSession {
    AuthSession { username: format!("{role}-user"), userid: 1, tenant_id: "default".into(),
                  role: role.into(), impersonating: None }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: call
// POSTs `payload` signed by `key` to `path` from 10.9.0.1; returns the status
// and JSON body.
// ─────────────────────────────────────────────────────────────────────────────
async fn call(pool: &SqlitePool, path: &str, payload: &Value, key: &SigningKey) -> (StatusCode, Value) {
    let raw = payload.to_string();
    let sig = b64(&key.sign(raw.as_bytes()).to_bytes());
    let body = format!(r#"{{"payload":{raw},"signature":"{sig}"}}"#);
    let (tx, _rx) = tokio::sync::mpsc::channel::<()>(64);
    let app = Router::new()
        .route("/send", axum::routing::post(scmserver::client::send))
        .route("/proxy/send", axum::routing::post(scmserver::proxy::send))
        .layer(Extension(tx))
        .layer(Extension(pool.clone()));
    let mut req = Request::post(path).header("content-type", "application/json").body(Body::from(body)).unwrap();
    req.extensions_mut().insert(ConnectInfo("10.9.0.1:40000".parse::<SocketAddr>().unwrap()));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

// A proxy check-in: registration with id "0", a heartbeat otherwise.
fn checkin(id: &str, nonce: &str, sent_at_ms: i64) -> Value {
    let mut p = json!({
        "id": id, "organization": "default", "hostname": "edge-proxy", "ver": "1.2.0",
        "ip": "10.9.0.1", "os": "Debian 13", "arch": "x86_64", "timestamp": "0",
        "protocol": 2, "role": "proxy", "nonce": nonce, "sent_at_ms": sent_at_ms,
    });
    if id == "0" { p["public_key"] = json!(b64(proxy_key().verifying_key().as_bytes())); }
    p
}

async fn count(pool: &SqlitePool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

// Registers the proxy and returns its ID.
async fn enroll(pool: &SqlitePool) -> i64 {
    let (s, body) = call(pool, "/proxy/send", &checkin("0", "n-reg", now_ms()), &proxy_key()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    body["payload"]["id"].as_i64().unwrap()
}

#[tokio::test]
async fn a_proxy_enrolls_as_pending_in_its_own_table_with_a_signed_reply() {
    let pool = db().await;
    let (s, body) = call(&pool, "/proxy/send", &checkin("0", "n-1", now_ms()), &proxy_key()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let p = &body["payload"];
    assert_eq!(p["command"], json!("REGISTER"));
    assert_eq!(p["status"], json!("pending"));
    assert_eq!(p["protocol"], json!(2));
    assert_eq!(p["nonce"], json!("n-1"), "the reply answers this request");

    // Signed by the server key it hands over, so the proxy can pin it.
    let server_pub = p["server_public_key"].as_str().expect("server key at registration");
    let vk = VerifyingKey::from_bytes(&general_purpose::STANDARD.decode(server_pub).unwrap().try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&general_purpose::STANDARD.decode(body["signature"].as_str().unwrap()).unwrap().try_into().unwrap());
    vk.verify(&serde_json::to_vec(p).unwrap(), &sig).expect("reply signed by the server key");

    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies WHERE status = 'pending'").await, 1);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM systems").await, 0, "a proxy is never a system");
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.enroll'").await, 1);

    // The same key registering again gets the same proxy back.
    let (_, again) = call(&pool, "/proxy/send", &checkin("0", "n-2", now_ms() + 1), &proxy_key()).await;
    assert_eq!(again["payload"]["id"], p["id"]);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies").await, 1);
}

#[tokio::test]
async fn an_enrollment_token_does_not_approve_a_proxy() {
    let pool = db().await;
    let mut reg = checkin("0", "n-1", now_ms());
    reg["enrollment_token"] = json!("oscm_anything");
    let (s, body) = call(&pool, "/proxy/send", &reg, &proxy_key()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["status"], json!("pending"));
}

#[tokio::test]
async fn only_an_admin_approves_a_proxy_and_its_heartbeat_then_says_active() {
    let pool = db().await;
    let id = enroll(&pool).await;
    let (_, hb) = call(&pool, "/proxy/send", &checkin(&id.to_string(), "n-a", now_ms() + 10), &proxy_key()).await;
    assert_eq!(hb["payload"]["status"], json!("pending"));
    assert_eq!(hb["payload"]["command"], json!("NONE"));

    // An Editor may approve agents, not proxies.
    let _ = scmserver::proxy::proxies_approve(session("editor"), Path(id), Extension(pool.clone()),
                                               ClientIp("10.0.0.1".into())).await.into_response();
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies WHERE status = 'active'").await, 0, "an Editor cannot approve a proxy");

    let _ = scmserver::proxy::proxies_approve(session("admin"), Path(id), Extension(pool.clone()),
                                               ClientIp("10.0.0.1".into())).await.into_response();
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies WHERE status = 'active' AND approved_by = 'admin-user'").await, 1);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.approve'").await, 1);

    let (s, hb) = call(&pool, "/proxy/send", &checkin(&id.to_string(), "n-b", now_ms() + 20), &proxy_key()).await;
    assert_eq!(s, StatusCode::OK, "{hb}");
    assert_eq!(hb["payload"]["status"], json!("active"));
    assert_eq!(hb["payload"]["nonce"], json!("n-b"));
}

#[tokio::test]
async fn a_proxy_heartbeat_is_signed_fresh_and_cannot_be_replayed() {
    let pool = db().await;
    let id = enroll(&pool).await.to_string();
    let hb = checkin(&id, "n-1", now_ms() + 10);
    assert_eq!(call(&pool, "/proxy/send", &hb, &proxy_key()).await.0, StatusCode::OK);
    assert_eq!(call(&pool, "/proxy/send", &hb, &proxy_key()).await.0, StatusCode::UNAUTHORIZED, "replay");
    let stale = checkin(&id, "n-2", now_ms() + 6 * 60 * 1000);
    assert_eq!(call(&pool, "/proxy/send", &stale, &proxy_key()).await.0, StatusCode::UNAUTHORIZED, "far from the clock");
    let forged = checkin(&id, "n-3", now_ms() + 20);
    assert_eq!(call(&pool, "/proxy/send", &forged, &SigningKey::from_bytes(&[3u8; 32])).await.0,
               StatusCode::UNAUTHORIZED, "signed by another key");
    assert_eq!(call(&pool, "/proxy/send", &checkin("999", "n-4", now_ms() + 30), &proxy_key()).await.0,
               StatusCode::NOT_FOUND, "an unknown proxy registers again");
}

#[tokio::test]
async fn agents_and_proxies_each_use_their_own_endpoint() {
    let pool = db().await;
    // A proxy at the agent endpoint.
    let (s, body) = call(&pool, "/send", &checkin("0", "n", now_ms()), &proxy_key()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"].as_str().unwrap().contains("/proxy/send"));
    // An agent at the proxy endpoint.
    let mut agent = checkin("0", "n", now_ms());
    agent.as_object_mut().unwrap().remove("role");
    agent["protocol"] = json!(1);
    let (s, body) = call(&pool, "/proxy/send", &agent, &proxy_key()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    // A proxy speaking the agent protocol.
    let mut old = checkin("0", "n", now_ms());
    old["protocol"] = json!(1);
    assert_eq!(call(&pool, "/proxy/send", &old, &proxy_key()).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies").await + count(&pool, "SELECT COUNT(*) FROM systems").await, 0);
}

#[tokio::test]
async fn the_proxies_page_lists_them_and_delete_frees_their_agents() {
    let pool = db().await;
    let id = enroll(&pool).await;
    sqlx::query("INSERT INTO systems (id, tenant_id, name, status, via_proxy_id) VALUES (1, 'default', 'zone-host', 'active', ?)")
        .bind(id).execute(&pool).await.unwrap();

    let render = |role: &str| {
        let pool = pool.clone();
        let auth = session(role);
        async move {
            let resp = scmserver::proxy::proxies_page(auth, Query(serde_json::from_value::<scmserver::models::ErrorQuery>(json!({})).unwrap()),
                Extension(pool), Extension(Arc::new(scmserver::init_tera().unwrap()))).await.into_response();
            assert_eq!(resp.status(), StatusCode::OK);
            String::from_utf8_lossy(&axum::body::to_bytes(resp.into_body(), 1 << 22).await.unwrap()).to_string()
        }
    };
    let html = render("admin").await;
    assert!(html.contains("edge-proxy") && html.contains("Pending approval"));
    assert!(html.contains(&format!("/systems/proxies/approve/{id}")));
    let viewer = render("viewer").await;
    assert!(viewer.contains("edge-proxy"), "Viewers see proxies");
    assert!(!viewer.contains("/systems/proxies/approve/"), "but get no Approve");

    let _ = scmserver::proxy::proxies_delete(session("admin"), Path(id), Extension(pool.clone()),
                                              ClientIp("10.0.0.1".into())).await.into_response();
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies").await, 0);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM systems WHERE via_proxy_id IS NULL").await, 1, "its agent stays, unmarked");
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.delete'").await, 1);
}

// ─────────────────────────────────────────────────────────────────────────────
// 1.2.1, R9 part 1: a proxy reports where agents reach it and its certificate.
// ─────────────────────────────────────────────────────────────────────────────
const FP: &str = "39:F7:31:52:5D:A8:D0:F9:DD:01:C6:5A:16:7C:3D:42:CB:7E:63:BE:E2:7B:5C:31:51:1A:72:DF:CC:BF:A6:67";

async fn proxy_row(pool: &SqlitePool) -> scmserver::proxy::ProxyRow {
    scmserver::proxy::load_proxies(pool, "default").await.unwrap().remove(0)
}

#[tokio::test]
async fn a_proxy_reports_its_agent_url_and_certificate_and_a_change_is_audited() {
    let pool = db().await;
    let id = enroll(&pool).await;
    let mut hb = checkin(&id.to_string(), "n-1", now_ms() + 10);
    hb["agent_url"] = json!("https://edge.dmz.example.com:8443/");
    hb["cert_sha256"] = json!(FP.replace(':', "").to_lowercase());
    assert_eq!(call(&pool, "/proxy/send", &hb, &proxy_key()).await.0, StatusCode::OK);
    let p = proxy_row(&pool).await;
    assert_eq!(p.agent_url.as_deref(), Some("https://edge.dmz.example.com:8443"), "trailing slash dropped");
    assert_eq!(p.cert_sha256.as_deref(), Some(FP), "kept as AB:CD:…");
    assert!(!p.agent_url_by_admin);

    // A heartbeat without them (an older proxy) keeps what was reported.
    assert_eq!(call(&pool, "/proxy/send", &checkin(&id.to_string(), "n-2", now_ms() + 20), &proxy_key()).await.0, StatusCode::OK);
    assert_eq!(proxy_row(&pool).await.cert_sha256.as_deref(), Some(FP));

    // Malformed values are ignored, not stored.
    let mut bad = checkin(&id.to_string(), "n-3", now_ms() + 30);
    bad["agent_url"] = json!("https://edge/$(reboot)");
    bad["cert_sha256"] = json!("39:F7");
    assert_eq!(call(&pool, "/proxy/send", &bad, &proxy_key()).await.0, StatusCode::OK);
    let p = proxy_row(&pool).await;
    assert_eq!(p.agent_url.as_deref(), Some("https://edge.dmz.example.com:8443"));
    assert_eq!(p.cert_sha256.as_deref(), Some(FP));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.cert_changed'").await, 0);

    // Another certificate is kept and audited.
    let mut other = checkin(&id.to_string(), "n-4", now_ms() + 40);
    other["cert_sha256"] = json!("AB".repeat(32));
    assert_eq!(call(&pool, "/proxy/send", &other, &proxy_key()).await.0, StatusCode::OK);
    assert!(proxy_row(&pool).await.cert_sha256.unwrap().starts_with("AB:AB"));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.cert_changed'").await, 1);
}

#[tokio::test]
async fn an_admins_agent_url_wins_and_only_ready_active_proxies_are_install_choices() {
    let pool = db().await;
    let id = enroll(&pool).await;
    let set = |role: &'static str, url: &'static str| {
        let pool = pool.clone();
        async move {
            let _ = scmserver::proxy::proxies_agent_url(
                session(role), Path(id), Extension(pool), ClientIp("10.0.0.1".into()),
                axum::extract::Form(scmserver::proxy::AgentUrlForm { agent_url: url.into() }),
            ).await.into_response();
        }
    };

    // Pending: not offered at all.
    assert!(scmserver::proxy::install_targets(&pool, "default").await.is_empty());
    let _ = scmserver::proxy::proxies_approve(session("admin"), Path(id), Extension(pool.clone()),
                                               ClientIp("10.0.0.1".into())).await.into_response();
    // Active without a certificate: offered, not ready.
    let t = scmserver::proxy::install_targets(&pool, "default").await;
    assert_eq!(t.len(), 1);
    assert!(!t[0].ready && t[0].why.contains("certificate"), "{}", t[0].why);

    let mut hb = checkin(&id.to_string(), "n-1", now_ms() + 10);
    hb["cert_sha256"] = json!(FP);
    hb["agent_url"] = json!("https://reported.example.com:8443");
    assert_eq!(call(&pool, "/proxy/send", &hb, &proxy_key()).await.0, StatusCode::OK);
    let t = &scmserver::proxy::install_targets(&pool, "default").await[0];
    assert!(t.ready);
    assert_eq!((t.url.as_str(), t.pin.as_str()), ("https://reported.example.com:8443", FP));

    // An Editor cannot set it; an Admin can, and it wins; empty goes back.
    set("editor", "https://editor.example.com").await;
    assert_eq!(proxy_row(&pool).await.agent_url.as_deref(), Some("https://reported.example.com:8443"));
    set("admin", "https://edge.example.com:8443").await;
    let p = proxy_row(&pool).await;
    assert_eq!((p.agent_url.as_deref(), p.agent_url_by_admin), (Some("https://edge.example.com:8443"), true));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.agent_url'").await, 1);
    set("admin", "not a url").await;
    assert_eq!(proxy_row(&pool).await.agent_url.as_deref(), Some("https://edge.example.com:8443"), "refused");
    set("admin", "").await;
    let p = proxy_row(&pool).await;
    assert_eq!((p.agent_url.as_deref(), p.agent_url_by_admin), (Some("https://reported.example.com:8443"), false));
}

// ─────────────────────────────────────────────────────────────────────────────
// 1.2.1, R8: an Admin upgrades a proxy run as the packaged service.
// ─────────────────────────────────────────────────────────────────────────────
async fn queue_upgrade(pool: &SqlitePool, role: &str, id: i64) {
    let _ = scmserver::proxy::proxies_upgrade(session(role), Path(id), Extension(pool.clone()),
                                               ClientIp("10.0.0.1".into())).await.into_response();
}

#[tokio::test]
async fn only_an_admin_upgrades_an_active_service_proxy_to_a_newer_bundled_one() {
    let pool = db().await;
    let id = enroll(&pool).await;
    sqlx::query("INSERT INTO proxy_packages (platform, version, sha256, url) VALUES ('x86_64-linux', '1.2.5', 'ab', '/agents/scmproxy-x86_64-linux')")
        .execute(&pool).await.unwrap();
    let queued = || async { count(&pool, "SELECT COUNT(*) FROM proxies WHERE upgrade_queued_at IS NOT NULL").await };

    // Pending: refused.
    queue_upgrade(&pool, "admin", id).await;
    assert_eq!(queued().await, 0, "a pending proxy is not upgraded");
    let _ = scmserver::proxy::proxies_approve(session("admin"), Path(id), Extension(pool.clone()),
                                               ClientIp("10.0.0.1".into())).await.into_response();

    // An older proxy says nothing about how it is upgraded: no button, refused.
    assert_eq!(call(&pool, "/proxy/send", &checkin(&id.to_string(), "n-1", now_ms() + 10), &proxy_key()).await.0, StatusCode::OK);
    let p = proxy_row(&pool).await;
    assert_eq!((p.upgrade_mode.as_str(), p.upgrade_to.as_deref()), ("manual", Some("1.2.5")));
    queue_upgrade(&pool, "admin", id).await;
    assert_eq!(queued().await, 0, "a manual proxy is not sent an upgrade");

    // A container: shown, still refused.
    let mut hb = checkin(&id.to_string(), "n-2", now_ms() + 20);
    hb["upgrade_mode"] = json!("container");
    call(&pool, "/proxy/send", &hb, &proxy_key()).await;
    assert_eq!(proxy_row(&pool).await.upgrade_mode, "container");
    queue_upgrade(&pool, "admin", id).await;
    assert_eq!(queued().await, 0);

    // The packaged service: an Editor cannot, an Admin can (audited).
    let mut hb = checkin(&id.to_string(), "n-3", now_ms() + 30);
    hb["upgrade_mode"] = json!("service");
    call(&pool, "/proxy/send", &hb, &proxy_key()).await;
    queue_upgrade(&pool, "editor", id).await;
    assert_eq!(queued().await, 0, "an Editor cannot upgrade a proxy");
    queue_upgrade(&pool, "admin", id).await;
    assert_eq!(queued().await, 1);
    assert!(proxy_row(&pool).await.upgrade_queued);
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM audit_log WHERE action = 'proxy.upgrade'").await, 1);

    // The next check-in carries UPGRADE, signed and bound like any reply.
    let mut hb = checkin(&id.to_string(), "n-4", now_ms() + 40);
    hb["upgrade_mode"] = json!("service");
    let (s, body) = call(&pool, "/proxy/send", &hb, &proxy_key()).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["payload"]["command"], json!("UPGRADE"));
    assert_eq!(body["payload"]["upgrade_version"], json!("1.2.5"));
    assert_eq!(body["payload"]["upgrade_url"], json!("/agents/scmproxy-x86_64-linux"));
    assert_eq!(body["payload"]["nonce"], json!("n-4"));

    // Not newer than what the proxy runs: nothing to offer, the queue clears.
    let mut hb = checkin(&id.to_string(), "n-5", now_ms() + 50);
    hb["ver"] = json!("1.2.5");
    hb["upgrade_mode"] = json!("service");
    let (_, body) = call(&pool, "/proxy/send", &hb, &proxy_key()).await;
    assert_eq!(body["payload"]["command"], json!("NONE"));
    assert_eq!(queued().await, 0);
    assert_eq!(proxy_row(&pool).await.upgrade_to, None);
}

#[tokio::test]
async fn a_queued_proxy_upgrade_is_dropped_after_the_agents_attempt_limit() {
    let pool = db().await;
    let id = enroll(&pool).await;
    sqlx::query("UPDATE proxies SET status = 'active', upgrade_version = '1.2.5', upgrade_queued_at = CURRENT_TIMESTAMP, upgrade_attempts = ?")
        .bind(scmserver::client::UPGRADE_MAX_ATTEMPTS).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO proxy_packages (platform, version, sha256, url) VALUES ('x86_64-linux', '1.2.5', 'ab', '/agents/scmproxy-x86_64-linux')")
        .execute(&pool).await.unwrap();
    let mut hb = checkin(&id.to_string(), "n-1", now_ms() + 10);
    hb["upgrade_mode"] = json!("service");
    let (_, body) = call(&pool, "/proxy/send", &hb, &proxy_key()).await;
    assert_eq!(body["payload"]["command"], json!("NONE"));
    assert_eq!(count(&pool, "SELECT COUNT(*) FROM proxies WHERE upgrade_queued_at IS NOT NULL").await, 0);
}
