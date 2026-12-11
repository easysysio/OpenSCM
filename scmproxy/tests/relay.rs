// relay.rs — agents through scmproxy to the real server (1.2.0, milestone 2 step 2).
//
// The server's agent and proxy endpoints run in-process on 127.0.0.1; a real
// scmproxy listener (TLS, its own self-signed certificate) relays to them.
// The "agent" here builds and signs its requests as scmclient does, and (1.2.2)
// asks the server to vouch for the proxy's certificate.
// docs/design/1.2.0-scmproxy.md, R1/R2/R4/R10.

use axum::{Extension, Router};
use scmcommon::crypto::sign_payload;
use scmcommon::identity::{self, Identity};
use scmcommon::protocol::{new_nonce, next_sent_at_ms, UnsignedPayload};
use scmproxy::checkin;
use scmproxy::config::Config;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::path::PathBuf;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: server
// A fresh server database with one test, and the agent and proxy endpoints
// on a free local port. Returns the pool and the base URL.
// ─────────────────────────────────────────────────────────────────────────────
async fn server() -> (SqlitePool, String) {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    scmserver::schema::run_migrations(&pool).await.unwrap();
    sqlx::query("INSERT INTO tests (id, tenant_id, name) VALUES (5, 'default', 'ssh root login')")
        .execute(&pool).await.unwrap();
    let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel::<()>(16);
    tokio::spawn(async move { while sync_rx.recv().await.is_some() {} });
    let app = Router::new()
        .route("/send", axum::routing::post(scmserver::client::send))
        .route("/proxy/send", axum::routing::post(scmserver::proxy::send))
        .route("/proxy/relay", axum::routing::post(scmserver::proxy::relay))
        .layer(Extension(pool.clone()))
        .layer(Extension(sync_tx));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    (pool, format!("http://{addr}"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("scmproxy-relay-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: proxy
// A proxy for `url` with `extra` config lines; enrolled (and approved when
// `approve`), listening over TLS on a free local port. Returns its config,
// its proxy ID (0 if not enrolled) and its https URL.
// ─────────────────────────────────────────────────────────────────────────────
async fn proxy(pool: &SqlitePool, url: &str, tag: &str, enroll: bool, approve: bool, extra: &str) -> (Config, i64, String) {
    let dir = temp_dir(tag);
    let cfg = Config::parse(&format!(
        "[server]\nurl = \"{url}\"\n[proxy]\nstate_dir = \"{}\"\n{extra}", dir.display())).unwrap();
    let mut id = 0;
    if enroll {
        checkin::checkin(&cfg, &http(), None).await.unwrap();
        id = checkin::load_identity(&cfg).unwrap().current_id.parse().unwrap();
        if approve {
            sqlx::query("UPDATE proxies SET status = 'active' WHERE id = ?").bind(id).execute(pool).await.unwrap();
        }
    } else {
        checkin::load_identity(&cfg).unwrap();
    }
    let (tls, _) = scmproxy::tls::server_config(&cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(scmproxy::tls::serve(listener, tls, scmproxy::relay::router(cfg.clone(), http())));
    (cfg, id, format!("https://{addr}"))
}

fn http() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

// The agent's client: the proxy's certificate is self-signed (agents pin it
// in a later step; here it is simply accepted).
fn agent_http() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
}

// An agent identity of its own.
fn agent(tag: &str) -> Identity {
    let dir = temp_dir(&format!("agent-{tag}"));
    std::fs::create_dir_all(&dir).unwrap();
    identity::load_or_create_in(&dir, "test").unwrap()
}

// A signed request body, as scmclient sends it: the payload's own bytes, then
// the signature over exactly those bytes. (Not a serde_json::Value, which
// would sort the payload's keys and break the signature.)
fn signed(payload_json: String, a: &Identity) -> String {
    let raw = RawValue::from_string(payload_json).unwrap();
    let signature = sign_payload(&raw, &a.signing_key).unwrap();
    format!("{{\"payload\":{},\"signature\":\"{signature}\"}}", raw.get())
}

// An agent check-in, signed as scmclient signs it.
fn checkin_body(a: &Identity, id: i64) -> String {
    let payload = UnsignedPayload {
        id: id.to_string(), organization: "default".into(), hostname: "web-01".into(),
        ver: "1.2.0".into(), ip: "10.20.0.7".into(), os: "Linux".into(), arch: "x86_64".into(),
        timestamp: "0".into(), public_key: Some(a.public_base64.clone()), enrollment_token: None,
        server_key: None, protocol: Some(1), nonce: Some(new_nonce()), sent_at_ms: Some(next_sent_at_ms()),
        role: None, cmd_enabled: None, ps_enabled: None, cpu_usage: None, mem_used_mb: None,
        agent_url: None,
        cert_sha256: None,
        upgrade_mode: None,
        probe: None,
        mem_total_mb: None, disk_used_gb: None, disk_total_gb: None, uptime_secs: None, containers: None,
    };
    signed(serde_json::to_string(&payload).unwrap(), a)
}

// An agent result, signed as scmclient signs it.
fn result_body(a: &Identity, id: i64) -> String {
    let payload = json!({ "client_id": id, "organization": "default", "test_id": 5, "result": "PASS",
                          "protocol": 1, "sent_at_ms": next_sent_at_ms() });
    signed(payload.to_string(), a)
}

async fn post(client: &reqwest::Client, url: &str, body: &str) -> (u16, Value) {
    let resp = client.post(url).header("content-type", "application/json").body(body.to_string())
        .send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: envelope
// A relay envelope made by hand, signed with `cfg`'s proxy key (or another
// key when `forge`), with the fields given.
// ─────────────────────────────────────────────────────────────────────────────
#[allow(clippy::too_many_arguments)]
fn envelope(cfg: &Config, proxy_id: i64, org: &str, path: &str, addr: &str, sent_at_ms: i64, inner: &str, forge: bool) -> String {
    let p = json!({ "proxy_id": proxy_id, "organization": org, "path": path, "agent_addr": addr,
                    "sent_at_ms": sent_at_ms, "inner": "INNER" }).to_string().replace("\"INNER\"", inner);
    let key = if forge { agent("forger") } else { checkin::load_identity(cfg).unwrap() };
    signed(p, &key)
}

#[tokio::test]
async fn an_agent_registers_and_reports_through_the_proxy() {
    let (pool, url) = server().await;
    let (cfg, proxy_id, purl) = proxy(&pool, &url, "flow", true, true, "").await;
    let a = agent("flow");

    // Registration through the proxy: the server's own signed answer comes back.
    let (status, reply) = post(&agent_http(), &format!("{purl}/send"), &checkin_body(&a, 0)).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["payload"]["command"], "REGISTER");
    let pinned = std::fs::read_to_string(checkin::load_identity(&cfg).unwrap().server_pub_path).unwrap();
    assert_eq!(reply["payload"]["server_public_key"].as_str().unwrap(), pinned.trim(),
               "signed by the server, not by the proxy");
    let system_id = reply["payload"]["id"].as_i64().unwrap();
    let (via, ip): (Option<i64>, String) = sqlx::query_as("SELECT via_proxy_id, ip FROM systems WHERE id = ?")
        .bind(system_id).fetch_one(&pool).await.unwrap();
    assert_eq!(via, Some(proxy_id), "the system is marked as behind the proxy");
    assert_eq!(ip, "10.20.0.7");

    // Approved, it reports a result through the proxy.
    sqlx::query("UPDATE systems SET status = 'active' WHERE id = ?").bind(system_id).execute(&pool).await.unwrap();
    let (status, reply) = post(&agent_http(), &format!("{purl}/result"), &result_body(&a, system_id)).await;
    assert_eq!(status, 200, "{reply}");
    let stored: String = sqlx::query_scalar("SELECT result FROM results WHERE system_id = ? AND test_id = 5")
        .bind(system_id).fetch_one(&pool).await.unwrap();
    assert_eq!(stored, "PASS");

    // The proxy cannot change what the agent signed: a changed result is refused.
    let forged = result_body(&a, system_id).replace("\"PASS\"", "\"FAIL\"");
    let (status, _) = post(&agent_http(), &format!("{purl}/result"), &forged).await;
    assert_eq!(status, 401, "the agent's own signature is still checked");

    // The same agent checking in directly is no longer behind the proxy.
    let (status, reply) = post(&http(), &format!("{url}/send"), &checkin_body(&a, system_id)).await;
    assert_eq!(status, 200, "{reply}");
    let via: Option<i64> = sqlx::query_scalar("SELECT via_proxy_id FROM systems WHERE id = ?")
        .bind(system_id).fetch_one(&pool).await.unwrap();
    assert_eq!(via, None);
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn the_server_refuses_envelopes_it_should_not_trust() {
    let (pool, url) = server().await;
    let (cfg, proxy_id, _) = proxy(&pool, &url, "refuse", true, false, "").await;
    let inner = checkin_body(&agent("refuse"), 0);
    let relay = format!("{url}/proxy/relay");
    let now = next_sent_at_ms();
    let send = |env: String| { let relay = relay.clone(); async move { post(&http(), &relay, &env).await.0 } };

    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", now, &inner, false)).await, 403,
               "a pending proxy");
    sqlx::query("UPDATE proxies SET status = 'active'").execute(&pool).await.unwrap();

    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", now, &inner, true)).await, 401,
               "not signed by the proxy's key");
    assert_eq!(send(envelope(&cfg, proxy_id + 1, "default", "/send", "10.0.0.1", now, &inner, false)).await, 403,
               "an unknown proxy");
    assert_eq!(send(envelope(&cfg, proxy_id, "acme", "/send", "10.0.0.1", now, &inner, false)).await, 403,
               "a proxy of another organization");
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", now - 10 * 60_000, &inner, false)).await, 401,
               "outside the clock window");
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/proxy/send", "10.0.0.1", now, &inner, false)).await, 400,
               "not an agent endpoint");
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "not-an-ip", now, &inner, false)).await, 400,
               "a bad agent address");
    let other_org = inner.replace("\"organization\":\"default\"", "\"organization\":\"acme\"");
    assert_ne!(other_org, inner);
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", now, &other_org, false)).await, 403,
               "an agent of another organization");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM systems").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0, "nothing was registered");

    // And the good one goes through.
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", now, &inner, false)).await, 200);

    // A deleted proxy relays no more.
    sqlx::query("DELETE FROM proxies").execute(&pool).await.unwrap();
    let again = checkin_body(&agent("refuse"), 0);
    assert_eq!(send(envelope(&cfg, proxy_id, "default", "/send", "10.0.0.1", next_sent_at_ms(), &again, false)).await, 403);
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn the_proxy_refuses_agents_outside_allowed_agents_and_before_it_is_enrolled() {
    let (pool, url) = server().await;
    let (cfg, _, purl) = proxy(&pool, &url, "allowed", true, true, "[listen]\nallowed_agents = [\"10.0.0.0/8\"]\n").await;
    let (status, reply) = post(&agent_http(), &format!("{purl}/send"), &checkin_body(&agent("allowed"), 0)).await;
    assert_eq!(status, 403, "127.0.0.1 is not in 10.0.0.0/8");
    assert_eq!(reply["error"], "This address may not use this proxy");
    let _ = std::fs::remove_dir_all(cfg.state_dir());

    let (cfg, _, purl) = proxy(&pool, &url, "unenrolled", false, false, "").await;
    let (status, _) = post(&agent_http(), &format!("{purl}/send"), &checkin_body(&agent("unenrolled"), 0)).await;
    assert_eq!(status, 503, "no proxy ID yet");
    let (status, _) = post(&agent_http(), &format!("{purl}/proxy/relay"), "{}").await;
    assert_eq!(status, 404, "only the agent endpoints are served");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM systems").fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0);
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn the_self_signed_certificate_is_made_once_and_kept() {
    let dir = temp_dir("cert");
    let cfg = Config::parse(&format!(
        "[server]\nurl = \"http://x\"\n[proxy]\nstate_dir = \"{}\"\n[listen]\nnames = [\"proxy.dmz.example.com\"]\n",
        dir.display())).unwrap();
    let (_, first) = scmproxy::tls::server_config(&cfg).unwrap();
    let (_, second) = scmproxy::tls::server_config(&cfg).unwrap();
    assert_eq!(first, second, "the same certificate on the next start");
    let pem = std::fs::read_to_string(dir.join("proxy.crt")).unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("proxy.key")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the key is owner-only");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: probe_body
// The probe a registered agent sends to ask which certificate the proxy it
// reaches serves (1.2.2, docs/design/1.2.0-scmproxy.md, R10): no system
// information, `probe: true`, signed as scmclient signs it.
// ─────────────────────────────────────────────────────────────────────────────
fn probe_body(a: &Identity, id: i64, server_key: &str, nonce: &str) -> String {
    let payload = UnsignedPayload {
        id: id.to_string(), organization: "default".into(), hostname: String::new(),
        ver: String::new(), ip: String::new(), os: String::new(), arch: String::new(),
        timestamp: "0".into(), public_key: None, enrollment_token: None,
        server_key: Some(server_key.to_string()), protocol: Some(1), nonce: Some(nonce.to_string()),
        sent_at_ms: Some(next_sent_at_ms()), role: None, agent_url: None, cert_sha256: None,
        upgrade_mode: None, probe: Some(true), cmd_enabled: None, ps_enabled: None,
        cpu_usage: None, mem_used_mb: None, mem_total_mb: None, disk_used_gb: None,
        disk_total_gb: None, uptime_secs: None, containers: None,
    };
    signed(serde_json::to_string(&payload).unwrap(), a)
}

#[tokio::test]
async fn the_server_vouches_for_the_certificate_of_the_proxy_a_probe_came_through() {
    use scmcommon::protocol::{check_binding, SignedResponse};
    use scmcommon::trust::{check_trust, Trust};

    let (pool, url) = server().await;
    let (cfg, proxy_id, purl) = proxy(&pool, &url, "vouch", true, true, "").await;
    // The proxy reports the certificate it serves agents at its check-in.
    let (_, fp) = scmproxy::tls::server_config(&cfg).unwrap();
    checkin::checkin(&cfg, &http(), Some(&fp)).await.unwrap();

    // An agent registered through the proxy holds the server's key.
    let a = agent("vouch");
    let (status, reply) = post(&agent_http(), &format!("{purl}/send"), &checkin_body(&a, 0)).await;
    assert_eq!(status, 200, "{reply}");
    let system_id = reply["payload"]["id"].as_i64().unwrap();
    let server_key = reply["payload"]["server_public_key"].as_str().unwrap().to_string();
    assert!(reply["payload"]["features"].as_array().unwrap().contains(&json!("vouch")),
            "a signed reply says the server vouches for its proxies");
    let seen_before: Option<String> = sqlx::query_scalar("SELECT last_seen FROM systems WHERE id = ?")
        .bind(system_id).fetch_one(&pool).await.unwrap();

    // Through the proxy: a signed VOUCH with the proxy's own fingerprint.
    let nonce = new_nonce();
    let body = probe_body(&a, system_id, &server_key, &nonce);
    let (status, reply) = post(&agent_http(), &format!("{purl}/send"), &body).await;
    assert_eq!(status, 200, "{reply}");
    let signed_reply: SignedResponse = serde_json::from_value(reply.clone()).unwrap();
    assert_eq!(check_trust(Some(&server_key), &signed_reply), Trust::Verified, "signed by the server");
    assert!(check_binding(&signed_reply.payload, &nonce, true).is_ok(), "answers this probe");
    assert_eq!(reply["payload"]["command"], "VOUCH");
    assert_eq!(reply["payload"]["proxy_cert_sha256"].as_str(), Some(fp.as_str()));
    assert!(reply["payload"]["proxy"].as_str().is_some_and(|n| !n.is_empty()));

    // The same probe again is a replay, and refused.
    let (status, _) = post(&agent_http(), &format!("{purl}/send"), &body).await;
    assert_eq!(status, 401, "a replayed probe");

    // Directly, not through a proxy: VOUCH with no certificate.
    let (status, reply) = post(&http(), &format!("{url}/send"), &probe_body(&a, system_id, &server_key, &new_nonce())).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["payload"]["command"], "VOUCH");
    assert!(reply["payload"].get("proxy_cert_sha256").is_none(), "{reply}");

    // A probe is not a heartbeat: the system is still behind the proxy and
    // was not seen again.
    let (via, seen_after): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT via_proxy_id, last_seen FROM systems WHERE id = ?")
        .bind(system_id).fetch_one(&pool).await.unwrap();
    assert_eq!(via, Some(proxy_id));
    assert_eq!(seen_after, seen_before);

    // Only a registered agent probes, and only with its own key.
    let (status, _) = post(&agent_http(), &format!("{purl}/send"), &probe_body(&a, 0, &server_key, &new_nonce())).await;
    assert_eq!(status, 400, "an unregistered agent");
    let (status, _) = post(&agent_http(), &format!("{purl}/send"),
                           &probe_body(&agent("vouch-other"), system_id, &server_key, &new_nonce())).await;
    assert_eq!(status, 401, "another agent's key");

    // A proxy that has not reported its certificate: no fingerprint, but the
    // reply names it.
    sqlx::query("UPDATE proxies SET cert_sha256 = NULL WHERE id = ?").bind(proxy_id).execute(&pool).await.unwrap();
    let (status, reply) = post(&agent_http(), &format!("{purl}/send"), &probe_body(&a, system_id, &server_key, &new_nonce())).await;
    assert_eq!(status, 200, "{reply}");
    assert!(reply["payload"].get("proxy_cert_sha256").is_none());
    assert!(reply["payload"]["proxy"].is_string());
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}
