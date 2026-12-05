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
// No enrollment token: a proxy is always approved by an Admin
// (docs/design/1.2.0-scmproxy.md, R2). The state folder holds the proxy's
// identity and is its own, apart from any agent on the same host (R7).
// =============================================================================
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/openscm/scmproxy.config";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/openscm/scmproxy";
pub const DEFAULT_HEARTBEAT_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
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
    }

    #[test]
    fn a_bad_url_or_a_tiny_heartbeat_is_not_accepted() {
        assert!(Config::parse("[server]\nurl = \"\"\n").is_err());
        assert!(Config::parse("[server]\nurl = \"scm.example.com\"\n").is_err());
        let c = Config::parse("[server]\nurl = \"http://x\"\n[proxy]\nheartbeat_secs = 1\n").unwrap();
        assert_eq!(c.heartbeat_secs(), DEFAULT_HEARTBEAT_SECS, "below 5 s falls back to the default");
    }
}
