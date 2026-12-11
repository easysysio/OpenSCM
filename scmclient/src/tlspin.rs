// =============================================================================
// tlspin.rs — pinning the certificate of a server or proxy the agent talks to
//
// scmproxy uses a self-signed certificate (docs/design/1.2.0-scmproxy.md,
// R4), which the agent's usual check (the public CAs in webpki-roots) does not
// accept. With `[server] pin_certificate` set, a certificate the CAs do not
// vouch for is accepted only if it is the pinned one:
//
//   pin_certificate = "first-use"     pin the certificate seen first, refuse
//                                     any other later (security alert)
//   pin_certificate = "AB:CD:…"       accept only the certificate with this
//                                     SHA-256 (scmproxy logs it at start)
//
// Unset, nothing changes: only CA-signed certificates are accepted. A
// CA-signed certificate is always accepted, pinned or not. The pin for
// "first-use" is kept per host in the agent's key folder; `scmclient
// --reset-proxy-cert` forgets it. The server's signing key stays pinned as
// before — this only decides which TLS endpoint the agent will talk to.
// =============================================================================
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{error, info};

pub const FIRST_USE: &str = "first-use";

#[derive(Debug, Clone, PartialEq)]
pub enum Pin {
    FirstUse,
    Fingerprint(String),
}

// ─────────────────────────────────────────────────────────────────────────────
// parse_pin — the pin_certificate setting: None when unset or empty, an error
// when it is neither "first-use" nor a SHA-256 fingerprint.
// ─────────────────────────────────────────────────────────────────────────────
pub fn parse_pin(setting: Option<&str>) -> Result<Option<Pin>, String> {
    let Some(s) = setting.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(None) };
    if s.eq_ignore_ascii_case(FIRST_USE) {
        return Ok(Some(Pin::FirstUse));
    }
    let hex: String = s.chars().filter(|c| *c != ':').collect::<String>().to_ascii_uppercase();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(Some(Pin::Fingerprint(hex)));
    }
    Err(format!("server.pin_certificate must be \"{FIRST_USE}\" or a SHA-256 fingerprint (got '{s}')"))
}

// SHA-256 of a certificate as plain upper-case hex.
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    hex::encode_upper(Sha256::digest(cert.as_ref()))
}

// The same, colon-separated, as scmproxy logs it.
fn pretty(fp: &str) -> String {
    fp.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}

// The pin file for `host` in `dir`.
pub fn pin_path(dir: &Path, host: &str) -> PathBuf {
    let h = hex::encode(Sha256::digest(host.to_ascii_lowercase().as_bytes()));
    dir.join(format!("tls_{}.pin", &h[..8]))
}

// The host part of a server URL ("" if it has none).
pub fn url_host(url: &str) -> String {
    url::Url::parse(url.trim()).ok()
        .and_then(|u| u.host().map(|h| match h {
            url::Host::Domain(d) => d.to_string(),
            url::Host::Ipv4(ip) => ip.to_string(),
            url::Host::Ipv6(ip) => ip.to_string(),
        }))
        .unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// url_endpoint — "host:port" of a server URL, the port filled in from the
// scheme when the URL has none ("" if it has no host). Two URLs with the same
// endpoint reach the same TLS server, so a pin for one holds for the other.
// ─────────────────────────────────────────────────────────────────────────────
pub fn url_endpoint(url: &str) -> String {
    let host = url_host(url);
    if host.is_empty() {
        return String::new();
    }
    let port = url::Url::parse(url.trim()).ok().and_then(|u| u.port_or_known_default());
    match port {
        Some(p) if host.contains(':') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

// A fingerprint shortened for the log: the first and last two bytes.
fn short(fp: &str) -> String {
    let p = pretty(fp);
    if p.len() <= 11 { p } else { format!("{}…{}", &p[..5], &p[p.len() - 5..]) }
}

// ─────────────────────────────────────────────────────────────────────────────
// describe — the start banner's "Certificate" line: which certificates the
// agent accepts for `url`. Printed whether or not a pin is set, so a missing
// pin shows at a glance (docs/design/1.2.0-scmproxy.md, R9 part 7).
// ─────────────────────────────────────────────────────────────────────────────
pub fn describe(pin: Option<&Pin>, url: &str, dir: &Path) -> String {
    let ep = url_endpoint(url);
    match pin {
        None => "CA-signed only".to_string(),
        Some(Pin::Fingerprint(fp)) => format!("CA-signed, or pinned for {ep}: {}", short(fp)),
        Some(Pin::FirstUse) => match std::fs::read_to_string(pin_path(dir, &url_host(url))) {
            Ok(fp) => format!("CA-signed, or pinned on first use for {ep}: {}", short(fp.trim())),
            Err(_) => format!("CA-signed, or pinned on first use for {ep} (nothing pinned yet)"),
        },
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// is_unknown_issuer — whether a failed request failed because the server's
// certificate is not one the agent trusts. Walks the error chain (reqwest →
// hyper → io::Error → io::Error → rustls::Error) looking for the rustls
// error. io::Error::source() skips the error it wraps, so each io::Error is
// opened with get_ref(). Matches UnknownIssuer (rustls' own check, Linux) and
// Other (the platform's check: macOS and Windows say "not trusted" there);
// not a pin mismatch, which is a security alert of its own.
// ─────────────────────────────────────────────────────────────────────────────
pub fn is_unknown_issuer(err: &(dyn std::error::Error + 'static)) -> bool {
    use rustls::CertificateError as C;
    fn untrusted(e: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(TlsError::InvalidCertificate(c)) = e.downcast_ref::<TlsError>() {
            return matches!(c, C::UnknownIssuer | C::Other(_));
        }
        if let Some(inner) = e.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            return untrusted(inner);
        }
        false
    }
    let mut cur = Some(err);
    while let Some(e) = cur {
        if untrusted(e) {
            return true;
        }
        cur = e.source();
    }
    false
}

// The hint logged once when a certificate is refused and no pin is set.
pub const UNKNOWN_ISSUER_HINT: &str = "The server's certificate is not signed by a public CA. \
    If this URL is an scmproxy, use the install command from Systems → Proxies, or run \
    `scmclient --pin <fingerprint>` with the fingerprint the proxy logs at start \
    (https://openscm.io/guide/proxies/#trusting-the-proxys-certificate).";

#[derive(Debug)]
pub struct PinningVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    pin: Pin,
    dir: PathBuf,
}

impl PinningVerifier {
    pub fn new(pin: Pin, dir: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
        Ok(PinningVerifier { webpki, provider, pin, dir })
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Ok(ok) = self.webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            return Ok(ok);
        }
        let seen = fingerprint(end_entity);
        let host = server_name.to_str();
        match &self.pin {
            Pin::Fingerprint(want) if *want == seen => Ok(ServerCertVerified::assertion()),
            Pin::Fingerprint(_) => {
                error!("SECURITY ALERT: {host} presented certificate {} which is not the one in \
                        server.pin_certificate; refused.", pretty(&seen));
                Err(TlsError::General("certificate does not match server.pin_certificate".into()))
            }
            Pin::FirstUse => {
                let path = pin_path(&self.dir, &host);
                match std::fs::read_to_string(&path) {
                    Ok(pinned) if pinned.trim() == seen => Ok(ServerCertVerified::assertion()),
                    Ok(_) => {
                        error!("SECURITY ALERT: {host} presented certificate {}, not the one pinned \
                                on first use; refused. If the proxy's certificate was replaced, run \
                                `scmclient --reset-proxy-cert` on this host.", pretty(&seen));
                        Err(TlsError::General("certificate does not match the pinned one".into()))
                    }
                    Err(_) => {
                        std::fs::write(&path, &seen)
                            .map_err(|e| TlsError::General(format!("cannot save the certificate pin: {e}")))?;
                        info!("Pinned the certificate of {host} on first use: SHA-256 {}.", pretty(&seen));
                        Ok(ServerCertVerified::assertion())
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// http_client — the agent's HTTP client: the usual one when no pin is set,
// else one whose TLS check is the PinningVerifier, pins kept in `dir`.
// ─────────────────────────────────────────────────────────────────────────────
pub fn http_client(pin: Option<Pin>, dir: &Path, timeout: std::time::Duration)
    -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let builder = reqwest::Client::builder().timeout(timeout);
    let Some(pin) = pin else { return Ok(builder.build()?) };
    let verifier = PinningVerifier::new(pin, dir.to_path_buf())?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(builder.use_preconfigured_tls(tls).build()?)
}

// ─────────────────────────────────────────────────────────────────────────────
// reset — `scmclient --reset-proxy-cert`: forget the first-use pin for the
// host of `url`. Returns the removed file, if any.
// ─────────────────────────────────────────────────────────────────────────────
pub fn reset(dir: &Path, url: &str) -> std::io::Result<Option<PathBuf>> {
    let path = pin_path(dir, &url_host(url));
    if path.exists() {
        std::fs::remove_file(&path)?;
        Ok(Some(path))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> CertificateDer<'static> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["proxy.zone".to_string()]).unwrap().self_signed(&key).unwrap();
        cert.der().clone()
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("scmclient-pin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn check(v: &PinningVerifier, cert: &CertificateDer<'_>) -> bool {
        let name = ServerName::try_from("proxy.zone").unwrap();
        v.verify_server_cert(cert, &[], &name, &[], UnixTime::now()).is_ok()
    }

    #[test]
    fn an_endpoint_is_host_and_port_with_the_default_port_filled_in() {
        assert_eq!(url_endpoint("https://proxy.zone:8443/"), "proxy.zone:8443");
        assert_eq!(url_endpoint("https://Scm.Example.com"), "scm.example.com:443");
        assert_eq!(url_endpoint("http://10.0.0.5"), "10.0.0.5:80");
        assert_eq!(url_endpoint("https://[::1]:8443"), "[::1]:8443");
        assert_eq!(url_endpoint("not a url"), "");
    }

    #[test]
    fn the_banner_says_what_is_accepted() {
        let d = dir("describe");
        let url = "https://proxy.zone:8443";
        assert_eq!(describe(None, url, &d), "CA-signed only");
        let fp = "39F731525DA8D0F9DD01C65A167C3D42CB7E63BEE27B5C31511A72DFCCBFA667".to_string();
        assert_eq!(describe(Some(&Pin::Fingerprint(fp.clone())), url, &d),
                   "CA-signed, or pinned for proxy.zone:8443: 39:F7…A6:67");
        assert_eq!(describe(Some(&Pin::FirstUse), url, &d),
                   "CA-signed, or pinned on first use for proxy.zone:8443 (nothing pinned yet)");
        std::fs::write(pin_path(&d, "proxy.zone"), &fp).unwrap();
        assert_eq!(describe(Some(&Pin::FirstUse), url, &d),
                   "CA-signed, or pinned on first use for proxy.zone:8443: 39:F7…A6:67");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unknown_issuer_is_found_anywhere_in_the_error_chain() {
        let tls = TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let io = std::io::Error::other(tls);
        // An outer error whose source is the io::Error, as reqwest's is.
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("error sending request") }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
        }
        assert!(is_unknown_issuer(&Outer(io)));
        let other = std::io::Error::other(TlsError::InvalidCertificate(rustls::CertificateError::Expired));
        assert!(!is_unknown_issuer(&Outer(other)));
        assert!(!is_unknown_issuer(&std::io::Error::other("connection refused")));
    }

    #[test]
    fn the_setting_is_first_use_a_fingerprint_or_nothing() {
        assert_eq!(parse_pin(None), Ok(None));
        assert_eq!(parse_pin(Some("  ")), Ok(None));
        assert_eq!(parse_pin(Some("First-Use")), Ok(Some(Pin::FirstUse)));
        let colons = (0..32).map(|_| "ab").collect::<Vec<_>>().join(":");
        assert_eq!(parse_pin(Some(&colons)), Ok(Some(Pin::Fingerprint("AB".repeat(32)))));
        assert!(parse_pin(Some("yes")).is_err());
        assert!(parse_pin(Some(&"AB".repeat(31))).is_err());
    }

    #[test]
    fn first_use_pins_the_first_certificate_and_refuses_another() {
        let d = dir("tofu");
        let v = PinningVerifier::new(Pin::FirstUse, d.clone()).unwrap();
        let (first, other) = (self_signed(), self_signed());
        assert!(check(&v, &first), "pinned on first use");
        assert!(pin_path(&d, "proxy.zone").exists());
        assert!(check(&v, &first), "the same certificate again");
        assert!(!check(&v, &other), "a different certificate is refused");
        assert_eq!(reset(&d, "https://proxy.zone:8443").unwrap(), Some(pin_path(&d, "proxy.zone")));
        assert!(check(&v, &other), "after --reset-proxy-cert the new one is pinned");
        assert!(!check(&v, &first));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_fingerprint_accepts_only_that_certificate() {
        let d = dir("fixed");
        let (good, bad) = (self_signed(), self_signed());
        let v = PinningVerifier::new(Pin::Fingerprint(fingerprint(&good)), d.clone()).unwrap();
        assert!(check(&v, &good));
        assert!(!check(&v, &bad));
        assert!(!pin_path(&d, "proxy.zone").exists(), "nothing is written");
        let _ = std::fs::remove_dir_all(&d);
    }

    // A one-request HTTPS server on 127.0.0.1 with a fresh self-signed
    // certificate; returns its URL.
    async fn https_server() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap().self_signed(&key).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()],
                              rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut s) = acceptor.accept(tcp).await else { continue };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                let _ = s.shutdown().await;
            }
        });
        format!("https://{addr}/")
    }

    #[tokio::test]
    async fn a_real_handshake_with_a_self_signed_proxy() {
        let _ = rustls::crypto::ring::default_provider().install_default(); // as main() does
        let d = dir("handshake");
        let (first, second) = (https_server().await, https_server().await);
        let timeout = std::time::Duration::from_secs(5);

        let plain = http_client(None, &d, timeout).unwrap();
        let refused = plain.get(&first).send().await.expect_err("without a pin, as before: refused");
        assert!(is_unknown_issuer(&refused), "the hint fires on a real refusal: {refused:?}");

        let pinning = http_client(Some(Pin::FirstUse), &d, timeout).unwrap();
        assert_eq!(pinning.get(&first).send().await.unwrap().status(), 200, "pinned on first use");
        assert_eq!(pinning.get(&first).send().await.unwrap().status(), 200);
        // Same host (127.0.0.1), other certificate: as a replaced proxy would look.
        let mismatch = pinning.get(&second).send().await.expect_err("another certificate on the pinned host");
        assert!(!is_unknown_issuer(&mismatch), "a pin mismatch is a security alert, not the hint");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_host_of_a_url() {
        assert_eq!(url_host("https://Proxy.Zone:8443/"), "proxy.zone");
        assert_eq!(url_host("https://10.0.0.5:8443"), "10.0.0.5");
        assert_eq!(url_host("https://[::1]:8443"), "::1");
        assert_eq!(pin_path(Path::new("/k"), "PROXY.zone"), pin_path(Path::new("/k"), "proxy.zone"));
    }
}
