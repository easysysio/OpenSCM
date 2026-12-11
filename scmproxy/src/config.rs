// =============================================================================
// config.rs — scmproxy's configuration file
//
// TOML at /etc/openscm/scmproxy.config (or --config <path>):
//
//   [server]
//   url          = "https://openscm.example.com"
//   organization = "default"
//
//   [proxy]
//   heartbeat_secs = 60                              # optional
//   log_level      = "info"                          # optional
//   state_dir      = "/var/lib/openscm/scmproxy"     # optional
//
//   [listen]                                         # all optional
//   address        = "0.0.0.0:8443"
//   cert_file      = "/etc/openscm/scmproxy.crt"     # with key_file; else a
//   key_file       = "/etc/openscm/scmproxy.key"     # self-signed one is made
//   names          = ["proxy.dmz.example.com"]       # extra names for it
//   allowed_agents = ["10.20.0.0/16", "10.30.1.5"]   # empty = any address
//
// No enrollment token: a proxy is always approved by an Admin
// (docs/design/1.2.0-scmproxy.md, R2). The state folder holds the proxy's
// identity and is its own, apart from any agent on the same host (R7).
// =============================================================================
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/openscm/scmproxy.config";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/openscm/scmproxy";
pub const DEFAULT_HEARTBEAT_SECS: u64 = 60;
pub const DEFAULT_LISTEN_ADDRESS: &str = "0.0.0.0:8443";

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub listen: ListenConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub url: String,
    #[serde(default = "default_organization")]
    pub organization: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProxyConfig {
    pub heartbeat_secs: Option<u64>,
    pub log_level: Option<String>,
    pub state_dir: Option<PathBuf>,
}

// Where agents reach the proxy (docs/design/1.2.0-scmproxy.md, R4).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ListenConfig {
    pub address: Option<String>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    /// The URL agents use to reach this proxy, reported to the server so
    /// Systems → Proxies can show a ready install command (1.2.1, R9).
    pub public_url: Option<String>,
}

fn default_organization() -> String { "default".into() }

impl Config {
    // ─────────────────────────────────────────────────────────────────────────
    // load — read and check the file at `path`.
    // ─────────────────────────────────────────────────────────────────────────
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    // ─────────────────────────────────────────────────────────────────────────
    // parse — the configuration in `text`; the server URL must be http(s).
    // ─────────────────────────────────────────────────────────────────────────
    pub fn parse(text: &str) -> Result<Config, String> {
        let cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        let url = cfg.server.url.trim();
        if url.is_empty() {
            return Err("server.url is required".into());
        }
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!("server.url must start with https:// or http:// (got '{url}')"));
        }
        cfg.listen_address().parse::<std::net::SocketAddr>()
            .map_err(|_| format!("listen.address must be an address and port, like {DEFAULT_LISTEN_ADDRESS} (got '{}')", cfg.listen_address()))?;
        if cfg.listen.cert_file.is_some() != cfg.listen.key_file.is_some() {
            return Err("listen.cert_file and listen.key_file go together".into());
        }
        if let Some(u) = cfg.listen.public_url.as_deref() {
            let ok = url::Url::parse(u.trim()).ok()
                .filter(|p| matches!(p.scheme(), "https" | "http") && p.host().is_some());
            if ok.is_none() {
                return Err(format!("listen.public_url must be a URL like https://proxy.example.com:8443 (got '{u}')"));
            }
        }
        for a in &cfg.listen.allowed_agents {
            parse_net(a).ok_or_else(|| format!("listen.allowed_agents: '{a}' is not an address or a network like 10.20.0.0/16"))?;
        }
        Ok(cfg)
    }

    // The server URL without a trailing slash.
    pub fn base_url(&self) -> &str { self.server.url.trim().trim_end_matches('/') }

    pub fn state_dir(&self) -> PathBuf {
        self.proxy.state_dir.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
    }

    pub fn heartbeat_secs(&self) -> u64 {
        self.proxy.heartbeat_secs.filter(|s| *s >= 5).unwrap_or(DEFAULT_HEARTBEAT_SECS)
    }

    pub fn log_level(&self) -> &str { self.proxy.log_level.as_deref().unwrap_or("info") }

    pub fn listen_address(&self) -> &str {
        self.listen.address.as_deref().map(str::trim).unwrap_or(DEFAULT_LISTEN_ADDRESS)
    }

    // The networks agents may connect from; empty means any.
    pub fn allowed_agents(&self) -> Vec<ipnet::IpNet> {
        self.listen.allowed_agents.iter().filter_map(|a| parse_net(a)).collect()
    }
}

// A network ("10.20.0.0/16") or a single address ("10.30.1.5").
fn parse_net(s: &str) -> Option<ipnet::IpNet> {
    let s = s.trim();
    s.parse::<ipnet::IpNet>().ok()
        .or_else(|| s.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minimal_config_takes_the_defaults() {
        let c = Config::parse("[server]\nurl = \"https://scm.example.com/\"\n").unwrap();
        assert_eq!(c.base_url(), "https://scm.example.com");
        assert_eq!(c.server.organization, "default");
        assert_eq!(c.heartbeat_secs(), DEFAULT_HEARTBEAT_SECS);
        assert_eq!(c.state_dir(), PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(c.log_level(), "info");
        assert_eq!(c.listen_address(), DEFAULT_LISTEN_ADDRESS);
        assert!(c.allowed_agents().is_empty());
    }

    #[test]
    fn the_listen_section_is_checked() {
        let base = "[server]\nurl = \"https://x\"\n[listen]\n";
        let c = Config::parse(&format!("{base}allowed_agents = [\"10.20.0.0/16\", \"10.30.1.5\"]\n")).unwrap();
        let nets = c.allowed_agents();
        assert!(nets[0].contains(&"10.20.9.9".parse::<std::net::IpAddr>().unwrap()));
        assert!(nets[1].contains(&"10.30.1.5".parse::<std::net::IpAddr>().unwrap()));
        assert!(!nets[1].contains(&"10.30.1.6".parse::<std::net::IpAddr>().unwrap()));
        assert!(Config::parse(&format!("{base}allowed_agents = [\"10.20.0.0/99\"]\n")).is_err());
        assert!(Config::parse(&format!("{base}address = \"8443\"\n")).is_err());
        assert!(Config::parse(&format!("{base}cert_file = \"/x.crt\"\n")).is_err(), "a cert without its key");
    }

    #[test]
    fn a_bad_url_or_a_tiny_heartbeat_is_not_accepted() {
        assert!(Config::parse("[server]\nurl = \"\"\n").is_err());
        assert!(Config::parse("[server]\nurl = \"scm.example.com\"\n").is_err());
        let c = Config::parse("[server]\nurl = \"http://x\"\n[proxy]\nheartbeat_secs = 1\n").unwrap();
        assert_eq!(c.heartbeat_secs(), DEFAULT_HEARTBEAT_SECS, "below 5 s falls back to the default");
    }

    // The example the packages install as /etc/openscm/scmproxy.config: as
    // shipped it must stop the service with a clear error (no server URL),
    // and with only the URL filled in it must load with every default.
    #[test]
    fn the_packaged_example_config_needs_only_a_url() {
        let shipped = include_str!("../package/scmproxy.config");
        let err = Config::parse(shipped).unwrap_err();
        assert!(err.contains("server.url is required"), "{err}");
        let filled = shipped.replacen("url          = \"\"", "url          = \"https://scm.example.com\"", 1);
        assert_ne!(filled, shipped, "the example's url line changed; update this test");
        let c = Config::parse(&filled).unwrap();
        assert_eq!(c.base_url(), "https://scm.example.com");
        assert_eq!(c.listen_address(), DEFAULT_LISTEN_ADDRESS);
        assert_eq!(c.state_dir(), PathBuf::from(DEFAULT_STATE_DIR));
        assert!(c.allowed_agents().is_empty());
    }
}
