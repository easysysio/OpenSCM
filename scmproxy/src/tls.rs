// =============================================================================
// tls.rs — scmproxy's TLS listener and its certificate
//
// Agents reach the proxy over HTTPS (docs/design/1.2.0-scmproxy.md, R4). The
// certificate is the operator's own (listen.cert_file / key_file) or, by
// default, a self-signed one made on first start and kept in the state
// folder; agents pin it rather than trust a CA. Its SHA-256 fingerprint is
// logged at start so an operator can check what agents pin.
// =============================================================================
use axum::extract::ConnectInfo;
use axum::Router;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::config::Config;

// How many agent connections are served at once; more wait to be accepted.
const MAX_CONNECTIONS: usize = 1024;
// A client gets this long for the TLS handshake and for each request header.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
// A self-signed certificate is valid this many years.
const CERT_YEARS: i16 = 10;

// ─────────────────────────────────────────────────────────────────────────────
// cert_paths — the certificate and key files: the configured ones, or the
// self-signed pair in the state folder.
// ─────────────────────────────────────────────────────────────────────────────
pub fn cert_paths(cfg: &Config) -> (PathBuf, PathBuf, bool) {
    match (&cfg.listen.cert_file, &cfg.listen.key_file) {
        (Some(c), Some(k)) => (c.clone(), k.clone(), false),
        _ => (cfg.state_dir().join("proxy.crt"), cfg.state_dir().join("proxy.key"), true),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// fingerprint — SHA-256 of a certificate, as colon-separated hex.
// ─────────────────────────────────────────────────────────────────────────────
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    Sha256::digest(cert.as_ref()).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

// ─────────────────────────────────────────────────────────────────────────────
// server_config — the rustls setup for the listener, making the self-signed
// certificate first if it is the one to use and does not exist yet. Returns
// it with the certificate's fingerprint.
// ─────────────────────────────────────────────────────────────────────────────
pub fn server_config(cfg: &Config) -> Result<(Arc<rustls::ServerConfig>, String), Box<dyn std::error::Error>> {
    let (cert_path, key_path, own) = cert_paths(cfg);
    if own && !(cert_path.exists() && key_path.exists()) {
        generate(cfg, &cert_path, &key_path)?;
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert_path)
        .map_err(|e| format!("cannot read {}: {e}", cert_path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert_path.display()))?;
    let first = certs.first().ok_or_else(|| format!("{} holds no certificate", cert_path.display()))?;
    let print = fingerprint(first);
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| format!("cannot read the key in {}: {e}", key_path.display()))?;

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("{} and {} do not make a certificate: {e}", cert_path.display(), key_path.display()))?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(tls), print))
}

// ─────────────────────────────────────────────────────────────────────────────
// generate — a self-signed ECDSA P-256 certificate, valid CERT_YEARS from
// today, for this host's name, its local addresses, localhost and any
// listen.names. The key is written owner-only.
// ─────────────────────────────────────────────────────────────────────────────
fn generate(cfg: &Config, cert_path: &Path, key_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let mut names: Vec<String> = cfg.listen.names.iter().map(|n| n.trim().to_string()).collect();
    names.push(host.clone());
    names.push("localhost".into());
    names.push("127.0.0.1".into());
    names.push("::1".into());
    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        names.extend(ifaces.into_iter().map(|(_, ip)| ip.to_string()));
    }
    // Names a certificate cannot hold (empty, not ASCII) are left out.
    names.retain(|n| !n.is_empty() && n.is_ascii());
    names.sort();
    names.dedup();

    let mut params = rcgen::CertificateParams::new(names.clone())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, format!("OpenSCM proxy {host}"));
    let today = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
    let day = today.day().min(28) as u8; // the same date each year exists
    params.not_before = rcgen::date_time_ymd(today.year() as i32, today.month() as u8, day);
    params.not_after = rcgen::date_time_ymd((today.year() + CERT_YEARS) as i32, today.month() as u8, day);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;

    if let Some(dir) = cert_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    scmcommon::crypto::write_private_file(key_path, &key.serialize_pem())?;
    std::fs::write(cert_path, cert.pem())?;
    info!("Made a self-signed certificate {} for: {}", cert_path.display(), names.join(", "));
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// serve — accept agent connections on `listener`, over TLS, and hand each
// request to `app` with the agent's address as ConnectInfo. Runs until the
// task is dropped.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn serve(listener: TcpListener, tls: Arc<rustls::ServerConfig>, app: Router) {
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else { return };
        let (tcp, addr) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("Accepting a connection failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => { debug!("TLS handshake with {addr} failed: {e}"); return; }
                Err(_) => { debug!("TLS handshake with {addr} timed out"); return; }
            };
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo(addr));
                let mut app = app.clone();
                async move { tower::Service::call(&mut app, req).await }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HANDSHAKE_TIMEOUT)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await
            {
                debug!("Connection from {addr} ended: {e}");
            }
        });
    }
}

// Where a listener is bound, for the start-up log.
pub fn describe(listener: &TcpListener) -> String {
    listener.local_addr().map(|a: SocketAddr| a.to_string()).unwrap_or_else(|_| "?".into())
}
