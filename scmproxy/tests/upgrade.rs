// upgrade.rs — a remote scmproxy upgrade end to end (1.2.1, design R8).
//
// The server's /proxy/send and a bundled "scmproxy" download run in-process;
// the proxy's own check-in receives the signed UPGRADE, downloads and stages
// the binary, and the privileged step (with temp paths for /usr/bin and
// /etc/openscm) swaps it in. One test: it sets SCMPROXY_UPGRADE.

use axum::{Extension, Router};
use scmproxy::checkin::{self, Status};
use scmproxy::config::Config;
use scmproxy::upgrade::{apply_staged, Applied, ApplyPaths};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::path::PathBuf;

// A fake scmproxy for this CPU: an ELF header and the version marker.
fn binary(version: &str) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    let m: u16 = if std::env::consts::ARCH == "aarch64" { 0xB7 } else { 0x3E };
    b[18..20].copy_from_slice(&m.to_le_bytes());
    b.extend_from_slice(format!("<<OPENSCM_PROXY_VERSION:{version}>>").as_bytes());
    b
}

#[tokio::test]
async fn an_admin_queued_upgrade_is_signed_staged_and_applied() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // SAFETY: the only test in this binary.
    unsafe { std::env::set_var("SCMPROXY_UPGRADE", "service"); }

    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    scmserver::schema::initialize_database(&pool).await.unwrap();
    scmserver::schema::run_migrations(&pool).await.unwrap();
    let new_bin = binary("9.9.9");
    let name = format!("scmproxy-{}-linux", std::env::consts::ARCH);
    let served = new_bin.clone();
    let app = Router::new()
        .route("/proxy/send", axum::routing::post(scmserver::proxy::send))
        .route(&format!("/agents/{name}"), axum::routing::get(move || { let b = served.clone(); async move { b } }))
        .layer(Extension(pool.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });

    let dir: PathBuf = std::env::temp_dir().join(format!("scmproxy-e2e-upgrade-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = Config::parse(&format!("[server]\nurl = \"{url}\"\n[proxy]\nstate_dir = \"{}\"\n", dir.join("state").display())).unwrap();
    let http = reqwest::Client::new();

    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Pending);
    sqlx::query("UPDATE proxies SET status = 'active'").execute(&pool).await.unwrap();
    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Active, "nothing queued yet");
    let mode: String = sqlx::query_scalar("SELECT upgrade_mode FROM proxies").fetch_one(&pool).await.unwrap();
    assert_eq!(mode, "service");

    sqlx::query("INSERT INTO proxy_packages (platform, version, sha256, url) VALUES (?, '9.9.9', ?, ?)")
        .bind(format!("{}-linux", std::env::consts::ARCH))
        .bind(format!("{:x}", Sha256::digest(&new_bin)))
        .bind(format!("/agents/{name}"))
        .execute(&pool).await.unwrap();
    sqlx::query("UPDATE proxies SET upgrade_version = '9.9.9', upgrade_queued_at = CURRENT_TIMESTAMP")
        .execute(&pool).await.unwrap();

    // The check-in stages it and asks to restart.
    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Upgrading("9.9.9".into()));
    let staged = cfg.state_dir().join("upgrade");
    assert_eq!(std::fs::read(staged.join("scmproxy.new")).unwrap(), new_bin);
    let attempts: i64 = sqlx::query_scalar("SELECT upgrade_attempts FROM proxies").fetch_one(&pool).await.unwrap();
    assert_eq!(attempts, 1);
    // Handed out once an hour at most: the next check-in carries nothing.
    let _ = std::fs::remove_dir_all(&staged);
    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Active);
    // Stage it again, as the retry an hour later would.
    sqlx::query("UPDATE proxies SET upgrade_dispatched_at = datetime('now', '-2 hours')").execute(&pool).await.unwrap();
    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Upgrading("9.9.9".into()));

    // The privileged step, with temp paths standing in for /usr/bin and /etc.
    let exe = dir.join("scmproxy");
    std::fs::write(&exe, binary(env!("CARGO_PKG_VERSION"))).unwrap();
    let mut paths = ApplyPaths::for_config(&cfg).unwrap();
    paths.exe = exe.clone();
    paths.root_key = dir.join("scmproxy.server-key");
    let got = apply_staged(&paths, env!("CARGO_PKG_VERSION"), &|_, _| Ok(())).unwrap();
    assert_eq!(got, Applied::Upgraded("9.9.9".into()));
    assert_eq!(std::fs::read(&exe).unwrap(), new_bin);

    // A proxy reporting the new version clears the queue on the server.
    // (Simulated: the real binary here is still this build.)
    sqlx::query("UPDATE proxy_packages SET version = ?").bind(env!("CARGO_PKG_VERSION")).execute(&pool).await.unwrap();
    assert_eq!(checkin::checkin(&cfg, &http, None).await.unwrap(), Status::Active);
    let queued: Option<String> = sqlx::query_scalar("SELECT upgrade_queued_at FROM proxies").fetch_one(&pool).await.unwrap();
    assert!(queued.is_none(), "queue cleared once no upgrade is needed");

    unsafe { std::env::remove_var("SCMPROXY_UPGRADE"); }
    let _ = std::fs::remove_dir_all(&dir);
}

// The real scmproxy binary carries its marker, and `--version` prints what
// the privileged step checks before it swaps a binary in.
#[test]
fn the_built_binary_carries_its_marker_and_reports_its_version() {
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_scmproxy"));
    let bytes = std::fs::read(exe).unwrap();
    assert_eq!(scmproxy::upgrade::marked_version(&bytes).as_deref(), Some(env!("CARGO_PKG_VERSION")));
    scmproxy::upgrade::runs_and_reports(exe, env!("CARGO_PKG_VERSION")).unwrap();
    assert!(scmproxy::upgrade::runs_and_reports(exe, "9.9.9").is_err());
}
