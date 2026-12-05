// enroll.rs — scmproxy against the real server endpoint (1.2.0, milestone 2 step 1).
//
// The server's POST /proxy/send runs in-process on 127.0.0.1; scmproxy's own
// check-in code talks to it over HTTP. docs/design/1.2.0-scmproxy.md, R2.

use axum::{Extension, Router};
use scmproxy::checkin::{self, Status};
use scmproxy::config::Config;
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::path::PathBuf;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: server
// A fresh server database and /proxy/send on a free local port. Returns the
// pool and the base URL.
// ─────────────────────────────────────────────────────────────────────────────
async fn server() -> (SqlitePool, String) {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    scmserver::schema::run_migrations(&pool).await.unwrap();
    let app = Router::new()
        .route("/proxy/send", axum::routing::post(scmserver::proxy::send))
        .layer(Extension(pool.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    (pool, format!("http://{addr}"))
}

// A config for `url` with its own empty state folder.
fn config(url: &str, tag: &str) -> Config {
    let dir: PathBuf = std::env::temp_dir().join(format!("scmproxy-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Config::parse(&format!("[server]\nurl = \"{url}\"\n[proxy]\nstate_dir = \"{}\"\n", dir.display())).unwrap()
}

fn http() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

async fn status_in_db(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar("SELECT status FROM proxies ORDER BY id").fetch_all(pool).await.unwrap()
}

#[tokio::test]
async fn a_proxy_enrolls_waits_for_approval_then_is_active() {
    let (pool, url) = server().await;
    let cfg = config(&url, "approve");

    assert_eq!(checkin::checkin(&cfg, &http()).await.unwrap(), Status::Pending);
    assert_eq!(status_in_db(&pool).await, vec!["pending"]);
    let id = checkin::load_identity(&cfg).unwrap();
    assert_ne!(id.current_id, "0", "the ID it was given is saved");
    assert!(id.server_pub_path.exists(), "the server key is pinned at registration");

    // Heartbeats while pending: still the one proxy, still pending.
    assert_eq!(checkin::checkin(&cfg, &http()).await.unwrap(), Status::Pending);
    assert_eq!(status_in_db(&pool).await.len(), 1);

    sqlx::query("UPDATE proxies SET status = 'active'").execute(&pool).await.unwrap();
    assert_eq!(checkin::checkin(&cfg, &http()).await.unwrap(), Status::Active);
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn a_proxy_deleted_on_the_server_registers_again_and_keeps_its_pin() {
    let (pool, url) = server().await;
    let cfg = config(&url, "deleted");
    checkin::checkin(&cfg, &http()).await.unwrap();
    let pin = std::fs::read_to_string(checkin::load_identity(&cfg).unwrap().server_pub_path).unwrap();

    sqlx::query("DELETE FROM proxies").execute(&pool).await.unwrap();
    assert_eq!(checkin::checkin(&cfg, &http()).await.unwrap(), Status::Forgotten);
    assert_eq!(checkin::checkin(&cfg, &http()).await.unwrap(), Status::Pending, "registered again");
    assert_eq!(status_in_db(&pool).await, vec!["pending"]);
    let id = checkin::load_identity(&cfg).unwrap();
    assert_eq!(std::fs::read_to_string(id.server_pub_path).unwrap(), pin, "the pinned key is kept");
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn a_reply_from_a_different_server_key_is_refused_and_the_pin_kept() {
    let (pool, url) = server().await;
    let cfg = config(&url, "pin");
    checkin::checkin(&cfg, &http()).await.unwrap();
    let id = checkin::load_identity(&cfg).unwrap();
    let pin = std::fs::read_to_string(&id.server_pub_path).unwrap();

    // The server's key is replaced (as by a reinstall or an attacker).
    sqlx::query("DELETE FROM tenant_keys").execute(&pool).await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    let err = checkin::checkin(&cfg, &http()).await.unwrap_err().to_string();
    assert!(err.contains("SECURITY ALERT"), "{err}");
    assert_eq!(std::fs::read_to_string(&id.server_pub_path).unwrap(), pin, "the pin is not replaced");

    // The operator decides to trust the new key.
    checkin::reset_server_key(&cfg).unwrap();
    assert!(checkin::checkin(&cfg, &http()).await.is_ok(), "re-pinned after --reset-server-key");
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}
