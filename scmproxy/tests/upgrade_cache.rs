// upgrade_cache.rs — agent upgrades through scmproxy (1.2.0, milestone 2 step 3).
//
// A stand-in server answers /proxy/relay with an UPGRADE reply and serves the
// binary at /agents/<file>, counting downloads; a real scmproxy listener sits
// in front. docs/design/1.2.0-scmproxy.md, R5.

use axum::extract::State;
use axum::routing::{get, post};
use axum::Router;
use scmproxy::checkin;
use scmproxy::config::Config;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const FILE: &str = "scmclient-linux-x86_64";

#[derive(Clone, Default)]
struct Fake {
    downloads: Arc<AtomicUsize>,
    binary: Arc<Mutex<Vec<u8>>>,
    sha: Arc<Mutex<String>>,
}

fn sha(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: setup
// The stand-in server and a proxy (already holding a proxy ID) in front of
// it. Returns the server state, the proxy config and the proxy's URL.
// ─────────────────────────────────────────────────────────────────────────────
async fn setup(tag: &str) -> (Fake, Config, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let fake = Fake::default();
    *fake.binary.lock().unwrap() = b"agent v1.2.1".to_vec();
    *fake.sha.lock().unwrap() = sha(b"agent v1.2.1");
    let app = Router::new()
        .route("/proxy/relay", post(|State(f): State<Fake>| async move {
            let sha = f.sha.lock().unwrap().clone();
            axum::Json(serde_json::json!({ "payload": { "command": "UPGRADE",
                "upgrade_url": format!("/agents/{FILE}"), "upgrade_sha256": sha,
                "upgrade_version": "1.2.1" }, "signature": "x" }))
        }))
        .route("/agents/{file}", get(|State(f): State<Fake>| async move {
            f.downloads.fetch_add(1, Ordering::SeqCst);
            f.binary.lock().unwrap().clone()
        }))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });

    let dir = std::env::temp_dir().join(format!("scmproxy-cache-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config::parse(&format!("[server]\nurl = \"{url}\"\n[proxy]\nstate_dir = \"{}\"\n", dir.display())).unwrap();
    let id = checkin::load_identity(&cfg).unwrap();
    std::fs::write(&id.id_path, "7").unwrap();
    let (tls, _) = scmproxy::tls::server_config(&cfg).unwrap();
    let pl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let purl = format!("https://{}", pl.local_addr().unwrap());
    tokio::spawn(scmproxy::tls::serve(pl, tls, scmproxy::relay::router(cfg.clone(), reqwest::Client::new())));
    (fake, cfg, purl)
}

fn agent() -> reqwest::Client {
    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
}

async fn download(purl: &str, file: &str) -> (u16, Vec<u8>) {
    let r = agent().get(format!("{purl}/agents/{file}")).send().await.unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
}

async fn heartbeat(purl: &str) {
    let r = agent().post(format!("{purl}/send")).header("content-type", "application/json")
        .body(r#"{"payload":{"organization":"default"},"signature":"s"}"#).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn an_upgrade_is_fetched_once_and_served_from_the_cache() {
    let (fake, cfg, purl) = setup("once").await;

    // Before any UPGRADE went through: passed through, not kept.
    assert_eq!(download(&purl, FILE).await, (200, b"agent v1.2.1".to_vec()));
    assert_eq!(fake.downloads.load(Ordering::SeqCst), 1);
    assert!(!cfg.state_dir().join("cache").exists());

    heartbeat(&purl).await; // the server says UPGRADE, naming the hash
    for _ in 0..3 {
        assert_eq!(download(&purl, FILE).await, (200, b"agent v1.2.1".to_vec()));
    }
    assert_eq!(fake.downloads.load(Ordering::SeqCst), 2, "fetched once more, then from the cache");

    // A damaged cached file is fetched again.
    let cached = cfg.state_dir().join("cache").join(sha(b"agent v1.2.1"));
    std::fs::write(&cached, b"garbage").unwrap();
    assert_eq!(download(&purl, FILE).await, (200, b"agent v1.2.1".to_vec()));
    assert_eq!(fake.downloads.load(Ordering::SeqCst), 3);
    assert_eq!(std::fs::read(&cached).unwrap(), b"agent v1.2.1");
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}

#[tokio::test]
async fn a_file_that_does_not_match_the_named_hash_is_not_served_or_kept() {
    let (fake, cfg, purl) = setup("mismatch").await;
    heartbeat(&purl).await;
    *fake.binary.lock().unwrap() = b"something else".to_vec();
    let (status, body) = download(&purl, FILE).await;
    assert_eq!(status, 502);
    assert!(!String::from_utf8_lossy(&body).contains("something else"));
    let kept = std::fs::read_dir(cfg.state_dir().join("cache")).map(|d| d.count()).unwrap_or(0);
    assert_eq!(kept, 0);

    assert_eq!(download(&purl, "a..b").await.0, 404, "not a plain file name");
    let _ = std::fs::remove_dir_all(cfg.state_dir());
}
