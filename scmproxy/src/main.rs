// =============================================================================
// main.rs — scmproxy, the OpenSCM proxy
//
// Runs as its own unprivileged service, apart from any agent on the same host
// (docs/design/1.2.0-scmproxy.md, R7): its own config, state folder, lock and
// identity. It enrolls with the server and checks in on a heartbeat (an Admin
// approves it under Systems → Proxies), and listens over TLS for the agents
// of its network zone, relaying their requests to the server.
//
// `scmproxy --apply-staged-upgrade` is the privileged half of a remote
// upgrade (1.2.1, upgrade.rs): systemd runs it as root before each start.
// =============================================================================
use scmproxy::checkin::{self, Status};
use scmproxy::config::{Config, DEFAULT_CONFIG_PATH};
use scmproxy::{relay, tls, upgrade};
use std::path::PathBuf;
use std::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

// The version, as a byte string the server can find in the binary without
// running it (agents.rs, register_proxy_package; upgrade.rs checks it too).
// Kept by #[used] and the black_box in main, like the agent's marker.
#[used]
#[unsafe(no_mangle)]
pub static OPENSCM_PROXY_VERSION_TAG: &[u8] =
    concat!("<<OPENSCM_PROXY_VERSION:", env!("CARGO_PKG_VERSION"), ">>").as_bytes();

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // rustls has no default crypto provider in this build (see Cargo.toml).
    let _ = rustls::crypto::ring::default_provider().install_default();
    std::hint::black_box(OPENSCM_PROXY_VERSION_TAG);

    let args: Vec<String> = std::env::args().collect();
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut reset_key = false;
    let mut apply_upgrade = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => { print_usage(); return std::process::ExitCode::SUCCESS; }
            "-V" | "--version" => {
                println!("OpenSCM Proxy version: {}", env!("CARGO_PKG_VERSION"));
                return std::process::ExitCode::SUCCESS;
            }
            "--config" if i + 1 < args.len() => { config_path = PathBuf::from(&args[i + 1]); i += 1; }
            "--reset-server-key" => reset_key = true,
            "--apply-staged-upgrade" => apply_upgrade = true,
            other => {
                eprintln!("Error: unknown argument '{other}'. See scmproxy --help.");
                return std::process::ExitCode::from(2);
            }
        }
        i += 1;
    }

    let cfg = match Config::load(&config_path) {
        Ok(c) => c,
        Err(e) if apply_upgrade => {
            // Not this step's to report: the service start that follows does.
            eprintln!("No staged upgrade applied: {e}");
            return std::process::ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("Configuration error: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(cfg.log_level()))
        .init();

    if apply_upgrade {
        // Always exits 0: a refused upgrade must not keep the proxy from starting.
        match upgrade::ApplyPaths::for_config(&cfg) {
            Ok(paths) => match upgrade::apply_staged(&paths, env!("CARGO_PKG_VERSION"), &upgrade::runs_and_reports) {
                Ok(upgrade::Applied::Upgraded(v)) => info!("Upgraded scmproxy to v{v}; starting it."),
                Ok(upgrade::Applied::Nothing) => {}
                Err(e) => error!("Staged upgrade refused and removed: {e}"),
            },
            Err(e) => error!("Cannot find this binary to upgrade it: {e}"),
        }
        return std::process::ExitCode::SUCCESS;
    }

    if reset_key {
        // The privileged copy kept for upgrades goes too, where we may (root).
        match tokio::fs::remove_file(upgrade::ROOT_KEY_PATH).await {
            Ok(()) => println!("Removed {}.", upgrade::ROOT_KEY_PATH),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => println!("Also remove {} as root ({e}), or upgrades stay refused.", upgrade::ROOT_KEY_PATH),
        }
        return match checkin::reset_server_key(&cfg) {
            Ok(Some(p)) => {
                println!("Forgot the pinned server key for {} ({}). The next check-in pins the key the server presents.",
                         cfg.base_url(), p.display());
                std::process::ExitCode::SUCCESS
            }
            Ok(None) => { println!("No server key was pinned for {}.", cfg.base_url()); std::process::ExitCode::SUCCESS }
            Err(e) => { eprintln!("Error: {e}"); std::process::ExitCode::FAILURE }
        };
    }

    let _lock = match acquire_instance_lock(&cfg) {
        Ok(Some(f)) => f,
        Ok(None) => return std::process::ExitCode::SUCCESS,
        Err(e) => { error!("Cannot take the instance lock: {e}"); return std::process::ExitCode::FAILURE; }
    };

    info!("================ OpenSCM Proxy ================");
    info!("Version     : {}", env!("CARGO_PKG_VERSION"));
    info!("Upgrades    : {}", match upgrade::upgrade_mode() {
        "service" => "from the server (Systems → Proxies → Upgrade)",
        "container" => "pull a new image",
        _ => "upgrade the package by hand",
    });
    info!("Server URL  : {}", cfg.base_url());
    info!("Heartbeat   : {} seconds", cfg.heartbeat_secs());
    info!("State folder: {}", cfg.state_dir().display());
    info!("===============================================");

    let http = match reqwest::Client::builder().timeout(Duration::from_secs(15)).build() {
        Ok(c) => c,
        Err(e) => { error!("Failed to build the HTTP client: {e}"); return std::process::ExitCode::FAILURE; }
    };

    // The identity exists before the listener needs it (made once, here).
    if let Err(e) = checkin::load_identity(&cfg) {
        error!("Cannot load or create this proxy's identity: {e}");
        return std::process::ExitCode::FAILURE;
    }
    let (tls_config, print) = match tls::server_config(&cfg) {
        Ok(t) => t,
        Err(e) => { error!("TLS setup failed: {e}"); return std::process::ExitCode::FAILURE; }
    };
    let listener = match tokio::net::TcpListener::bind(cfg.listen_address()).await {
        Ok(l) => l,
        Err(e) => { error!("Cannot listen on {}: {e}", cfg.listen_address()); return std::process::ExitCode::FAILURE; }
    };
    let relay_http = match reqwest::Client::builder().timeout(Duration::from_secs(30)).build() {
        Ok(c) => c,
        Err(e) => { error!("Failed to build the HTTP client: {e}"); return std::process::ExitCode::FAILURE; }
    };
    info!("Listening for agents on {} (certificate SHA-256 {}).", tls::describe(&listener), print);
    if cfg.allowed_agents().is_empty() {
        info!("Any address may connect; set listen.allowed_agents to limit it.");
    }
    tokio::spawn(tls::serve(listener, tls_config, relay::router(cfg.clone(), relay_http)));

    let mut last: Option<Status> = None;
    loop {
        match checkin::checkin(&cfg, &http, Some(&print)).await {
            Ok(status) => {
                if last.as_ref() != Some(&status) {
                    match &status {
                        Status::Pending => info!("Waiting for an Admin to approve this proxy under Systems → Proxies."),
                        Status::Active => info!("Approved: this proxy is active."),
                        Status::Forgotten => {}
                        Status::Upgrading(_) => {}
                        Status::Other(s) => warn!("The server reports status '{s}'."),
                    }
                }
                if let Status::Upgrading(v) = &status {
                    info!("Exiting so the service restarts on v{v}.");
                    return std::process::ExitCode::from(upgrade::EXIT_UPGRADE);
                }
                let again = status == Status::Forgotten;
                last = Some(status);
                if again { continue; }
            }
            Err(e) => warn!("Check-in failed: {e}"),
        }
        let jitter = rand::random::<u64>() % 5;
        tokio::time::sleep(Duration::from_secs(cfg.heartbeat_secs() + jitter)).await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// acquire_instance_lock — an exclusive lock file in the state folder, so one
// scmproxy runs per state folder. None (and a warning) if another holds it.
// ─────────────────────────────────────────────────────────────────────────────
fn acquire_instance_lock(cfg: &Config) -> std::io::Result<Option<std::fs::File>> {
    use fs2::FileExt;
    use std::io::Write;
    let dir = cfg.state_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("scmproxy.lock");
    let mut file = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&path)?;
    if file.try_lock_exclusive().is_err() {
        warn!("Another scmproxy already holds {} — exiting.", path.display());
        return Ok(None);
    }
    let _ = file.set_len(0);
    let _ = writeln!(file, "{}", std::process::id());
    Ok(Some(file))
}

// ─────────────────────────────────────────────────────────────────────────────
// print_usage — the --help text.
// ─────────────────────────────────────────────────────────────────────────────
fn print_usage() {
    println!(r#"
OpenSCM Proxy - relays the agents of a network zone to the OpenSCM server

USAGE:
    scmproxy [OPTIONS]

OPTIONS:
    -h, --help            Print this help message
    -V, --version         Print version information
    --config <FILE>       Configuration file (default: {DEFAULT_CONFIG_PATH})
    --reset-server-key    Forget the pinned server key; the next check-in trusts the
                          key the server presents (after a server reinstall).
    --apply-staged-upgrade
                          Apply an upgrade the proxy staged (run as root by the
                          packaged service before each start; nothing staged, nothing done).

A new proxy waits for an Admin to approve it under Systems -> Proxies.
"#);
}
