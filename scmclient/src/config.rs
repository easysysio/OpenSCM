// =============================================================================
// config.rs — the agent's settings: /etc/openscm/scmclient.config (TOML) on
// Linux, BSD and macOS, the registry (HKLM\SOFTWARE\OpenSCM\Client) on Windows
//
// Loading, defaults, saving, and the two settings the command line may change,
// the server URL (`--url`) and the certificate pin (`--pin`), which move
// together: a fingerprint pin is for one endpoint and is cleared when the URL
// moves to another (docs/design/1.2.0-scmproxy.md, R9 part 6).
// =============================================================================
use serde::{Deserialize, Serialize};
use std::error::Error;
use tracing::{info, warn, error};
use cfg_if::cfg_if;

// load OS specific modules
cfg_if! {
    if #[cfg(not(target_os = "windows"))] {
        use std::path::Path;
        use std::fs;
        use std::path::PathBuf;
    } else if #[cfg(target_os = "windows")] {
        use winreg::enums::*;
        use winreg::RegKey;
    }
}


// ============================================================
// CONSTANTS
// ============================================================

cfg_if! {
    if #[cfg(target_os = "linux")] {
        const CONFIG_PATH: &str = "/etc/openscm/scmclient.config";
        const KEY_PATH: &str = "/etc/openscm/keys/scmclient";
        const LOCK_PATH: &str = "/etc/openscm/scmclient.lock";
    } else if #[cfg(target_os = "freebsd")] {
        const CONFIG_PATH: &str = "/usr/local/etc/openscm/scmclient.config";
        const KEY_PATH: &str = "/usr/local/etc/openscm/keys/scmclient";
        const LOCK_PATH: &str = "/usr/local/etc/openscm/scmclient.lock";
    } else if #[cfg(target_os = "windows")] {
        const CONFIG_PATH: &str = r"C:\ProgramData\OpenSCM\Client\scmclient.config";
        const KEY_PATH: &str = r"C:\ProgramData\OpenSCM\Client\keys\scmclient";
        const LOCK_PATH: &str = r"C:\ProgramData\OpenSCM\Client\scmclient.lock";
    } else if #[cfg(target_os = "macos")] {
        const CONFIG_PATH: &str = "/usr/local/etc/openscm/scmclient.config";
        const KEY_PATH: &str = "/usr/local/etc/openscm/keys/scmclient";
        const LOCK_PATH: &str = "/usr/local/etc/openscm/scmclient.lock";
    }
}

pub fn key_path() -> &'static str { KEY_PATH }
pub fn config_path() -> &'static str { CONFIG_PATH }
// Single-instance advisory-lock file (same dir as the config, created by
// check_required_directories). See the lock guard in main().
pub fn lock_path() -> &'static str { LOCK_PATH }

// ============================================================
// REGISTRY SCHEMA (Windows)
// ============================================================
//
// Defines the canonical set of registry values.
// On every startup, values NOT in this list are deleted automatically.
// When adding a new setting: add it here + add it to normalize() below.
//
#[cfg(target_os = "windows")]
const CURRENT_REGISTRY_KEYS: &[&str] = &[
    "ServerURL",
    "Organization",
    "Heartbeat",
    "LogLevel",
    "CmdEnabled",
    "PsEnabled",
    "EnrollmentToken",
    "PinCertificate",
];

// ============================================================
// STRUCTS
// ============================================================

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    pub client: ClientConfig,
}

#[derive(Debug, Deserialize, Clone, Serialize)]
pub struct ServerConfig {
    pub url: String,
    #[serde(alias = "tenant_id")]   // v0.2.2 and older used tenant_id
    pub organization: String,
    /// Optional golden enrollment token. When set, sent at first registration
    /// so the server auto-approves this system instead of leaving it pending.
    /// Approval bypass only — see docs/design/0.6.0-enrollment-tokens.md.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    /// Certificate pinning for a server or scmproxy whose certificate no
    /// public CA signs: "first-use" or a SHA-256 fingerprint. Unset = public
    /// CAs only, as before 1.2.0. See src/tlspin.rs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_certificate: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Serialize, Default)]
pub struct ClientConfig {
    pub heartbeat:   Option<String>,
    pub loglevel:    Option<String>,
    pub cmd_enabled: Option<bool>,
    pub ps_enabled:  Option<bool>,
}


// ============================================================
// DEFAULT
// ============================================================

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                url:          "http://localhost:8000".to_string(),
                organization: "default".to_string(),
                enrollment_token: None,
                pin_certificate: None,
            },
            client: ClientConfig {
                heartbeat:   Some("300".to_string()),
                loglevel:    Some("info".to_string()),
                cmd_enabled: Some(false),
                ps_enabled:  Some(false),
            },
        }
    }
}


// ============================================================
// NORMALIZE
// ============================================================
//
// Fills any absent optional fields with their defaults.
// Called on every load so the on-disk config is always up to date.
//
// When adding a new optional setting:
//   1. Add the field to ClientConfig above
//   2. Add its default to Config::default() above
//   3. Add one line here
//   4. Add the registry key name to CURRENT_REGISTRY_KEYS (Windows)
//   5. Add it to the NSIS installer WriteRegStr block
//
impl Config {
    // Fills any absent optional fields with their defaults. Returns a tuple of
    // (normalised_config, changed) so callers can skip rewriting the file when
    // the on-disk form already matches the in-memory form — avoiding pointless
    // disk writes (and mtime churn that confuses file-integrity monitors).
    fn normalize(mut self) -> (Self, bool) {
        let d = Config::default();
        let mut changed = false;
        if self.client.heartbeat.is_none()   { self.client.heartbeat   = d.client.heartbeat;   changed = true; }
        if self.client.loglevel.is_none()    { self.client.loglevel    = d.client.loglevel;    changed = true; }
        if self.client.cmd_enabled.is_none() { self.client.cmd_enabled = d.client.cmd_enabled; changed = true; }
        if self.client.ps_enabled.is_none()  { self.client.ps_enabled  = d.client.ps_enabled;  changed = true; }
        (self, changed)
    }
}


// ============================================================
// SAVE
// ============================================================

impl Config {
    pub fn save(&self) -> Result<(), Box<dyn Error>> {
        cfg_if! {
            if #[cfg(target_os = "windows")] {
                let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
                let (key, _) = hklm.create_subkey("SOFTWARE\\OpenSCM\\Client")?;

                key.set_value("ServerURL",    &self.server.url)?;
                key.set_value("Organization", &self.server.organization)?;
                if let Some(tok) = &self.server.enrollment_token { key.set_value("EnrollmentToken", tok)?; }
                match &self.server.pin_certificate {
                    Some(pin) => key.set_value("PinCertificate", pin)?,
                    None => { let _ = key.delete_value("PinCertificate"); }
                }

                if let Some(hb)  = &self.client.heartbeat   { key.set_value("Heartbeat",  hb)?; }
                if let Some(ll)  = &self.client.loglevel     { key.set_value("LogLevel",   ll)?; }
                if let Some(cmd) =  self.client.cmd_enabled  { key.set_value("CmdEnabled", &cmd.to_string())?; }
                if let Some(ps)  =  self.client.ps_enabled   { key.set_value("PsEnabled",  &ps.to_string())?;  }

                Ok(())
            } else {
                let path = PathBuf::from(CONFIG_PATH);
                let toml_string = toml::to_string_pretty(self)?;
                fs::write(&path, toml_string)?;
                Ok(())
            }
        }
    }
}


// ============================================================
// PUBLIC ENTRY POINT
// ============================================================

pub fn get_config() -> Result<Config, Box<dyn Error>> {
    cfg_if! {
        if #[cfg(target_os = "windows")] {
            load_from_registry()
        } else {
            let path = PathBuf::from(CONFIG_PATH);

            if !path.exists() {
                warn!(
                    "Config file not found at '{}'. Bootstrapping defaults.",
                    CONFIG_PATH
                );
                bootstrap_default_config(&path)?;
            }

            load_from_toml(&path)
        }
    }
}


// ============================================================
// PRIVATE HELPERS
// ============================================================

#[cfg(target_os = "windows")]
fn load_from_registry() -> Result<Config, Box<dyn Error>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey("SOFTWARE\\OpenSCM\\Client")?;

    let read_val = |name: &str, default: &str| -> String {
        key.get_value::<String, _>(name)
            .unwrap_or_else(|_| default.to_string())
            .trim_matches(char::from(0))
            .trim()
            .to_string()
    };

    // Field migration: TenantId → Organization (v0.2.3)
    let organization = {
        let org = read_val("Organization", "");
        if org.is_empty() {
            let legacy = read_val("TenantId", "default");
            if legacy != "default" {
                warn!("Migrating registry: 'TenantId' → 'Organization'.");
            }
            legacy
        } else {
            org
        }
    };

    let url = read_val("ServerURL", "http://localhost:8000");
    if url.is_empty() {
        error!("Registry: ServerURL is empty. Please set a valid server URL.");
        return Err("ServerURL is required but empty in registry".into());
    }

    let enrollment_token = {
        let t = read_val("EnrollmentToken", "");
        if t.is_empty() { None } else { Some(t) }
    };

    let pin_certificate = {
        let p = read_val("PinCertificate", "");
        if p.is_empty() { None } else { Some(p) }
    };

    let (config, changed) = Config {
        server: ServerConfig { url, organization, enrollment_token, pin_certificate },
        client: ClientConfig {
            heartbeat:   Some(read_val("Heartbeat",  "300")),
            loglevel:    Some(read_val("LogLevel",   "info")),
            cmd_enabled: Some(read_val("CmdEnabled", "false") == "true"),
            ps_enabled:  Some(read_val("PsEnabled",  "false") == "true"),
        },
    }
    .normalize();

    // Save only when normalize filled in something missing.
    if changed {
        if let Err(e) = config.save() {
            warn!("Failed to update registry: {}.", e);
        }
    }

    // Delete any registry values outside the current schema (stale / renamed)
    let existing: Vec<String> = key
        .enum_values()
        .filter_map(|r| r.ok().map(|(name, _)| name))
        .collect();

    for name in &existing {
        if !CURRENT_REGISTRY_KEYS.contains(&name.as_str()) {
            match key.delete_value(name) {
                Ok(_)  => info!("Removed stale registry value: '{}'.", name),
                Err(e) => warn!("Could not remove stale registry value '{}': {}.", name, e),
            }
        }
    }

    Ok(config)
}


#[cfg(not(target_os = "windows"))]
fn bootstrap_default_config(path: &Path) -> Result<(), Box<dyn Error>> {
    let default_config = Config::default();
    let toml_string = toml::to_string_pretty(&default_config)?;
    fs::write(path, &toml_string)?;
    info!("Default configuration written to '{}'.", path.display());
    info!("Please edit the configuration file and set your server URL before running.");
    Ok(())
}


#[cfg(not(target_os = "windows"))]
fn load_from_toml(path: &Path) -> Result<Config, Box<dyn Error>> {
    let content = fs::read_to_string(path)?;
    for (key, place) in misplaced_server_keys(&content) {
        warn!("'{}' is at {} in '{}': it belongs under [server] and is ignored there.",
              key, place, path.display());
    }
    let config: Config = toml::from_str(&content)?;  // serde aliases handle field renames

    if config.server.url.trim().is_empty() {
        error!("Configuration error: 'server.url' is empty in '{}'.", path.display());
        return Err("server.url is required but empty in config file".into());
    }
    if config.server.organization.trim().is_empty() {
        error!("Configuration error: 'server.organization' is empty in '{}'.", path.display());
        return Err("server.organization is required but empty in config file".into());
    }

    let (config, changed) = config.normalize();

    // Save only when normalize filled in something missing (or to migrate a
    // legacy field rename — handled by serde aliases during deserialisation
    // and surfaced here by comparing the post-load text).
    if changed
        && let Err(e) = config.save()
    {
        warn!("Failed to update config file: {}.", e);
    }

    Ok(config)
}


// ============================================================
// COMMAND LINE: --url AND --pin
// ============================================================

// ─────────────────────────────────────────────────────────────────────────────
// apply_url_and_pin — `scmclient --url <URL>` and `--pin <PIN>`. Returns
// whether anything changed and one line per change, for the log.
//   --pin <fingerprint|first-use>  sets server.pin_certificate
//   --pin none                     clears it
//   --url <URL>                    sets server.url; a fingerprint pin for
//                                  another endpoint is cleared with it (unless
//                                  --pin is given too). first-use is kept: it
//                                  already pins per host.
// Nothing is changed when either value is invalid.
// ─────────────────────────────────────────────────────────────────────────────
pub fn apply_url_and_pin(server: &mut ServerConfig, url: Option<&str>, pin: Option<&str>)
    -> Result<(bool, Vec<String>), String> {
    let pin = pin.map(str::trim);
    let new_pin = match pin {
        None => None,
        Some(p) if p.is_empty() || p.eq_ignore_ascii_case("none") => Some(None),
        Some(p) => {
            crate::tlspin::parse_pin(Some(p)).map_err(|e| e.replace("server.pin_certificate", "--pin"))?;
            Some(Some(p.to_string()))
        }
    };
    let url = url.map(str::trim);
    if let Some(u) = url {
        let ok = url::Url::parse(u).ok()
            .filter(|p| matches!(p.scheme(), "http" | "https") && p.host().is_some());
        if ok.is_none() {
            return Err(format!("--url must be an http:// or https:// URL with a host (got '{u}')"));
        }
    }

    let mut notes = Vec::new();
    if let Some(u) = url
        && u != server.url
    {
        let (from, to) = (crate::tlspin::url_endpoint(&server.url), crate::tlspin::url_endpoint(u));
        let fingerprint = matches!(crate::tlspin::parse_pin(server.pin_certificate.as_deref()),
                                   Ok(Some(crate::tlspin::Pin::Fingerprint(_))));
        if new_pin.is_none() && fingerprint && from != to {
            server.pin_certificate = None;
            notes.push(format!("Cleared pin_certificate: it was for {from}, not {to}."));
        }
        server.url = u.to_string();
        notes.push(format!("Server URL set to {u}."));
    }
    match new_pin {
        Some(Some(p)) if server.pin_certificate.as_deref() != Some(p.as_str()) => {
            notes.push(format!("pin_certificate set to {p}."));
            server.pin_certificate = Some(p);
        }
        Some(None) if server.pin_certificate.is_some() => {
            server.pin_certificate = None;
            notes.push("Cleared pin_certificate.".to_string());
        }
        _ => {}
    }
    Ok((!notes.is_empty(), notes))
}

// ─────────────────────────────────────────────────────────────────────────────
// misplaced_server_keys — [server] settings written somewhere TOML does not
// read them from: at the top level (above [server]) or under [client]. Serde
// drops them without a word, which hid a missing pin in the first report of
// R9. Returns (key, where) pairs; an unparsable file returns none (the real
// parse reports it).
// ─────────────────────────────────────────────────────────────────────────────
#[cfg_attr(target_os = "windows", allow(dead_code))] // TOML only; Windows reads the registry
pub fn misplaced_server_keys(content: &str) -> Vec<(String, String)> {
    const SERVER_KEYS: [&str; 5] = ["url", "organization", "tenant_id", "enrollment_token", "pin_certificate"];
    let Ok(table) = content.parse::<toml::Table>() else { return Vec::new() };
    let mut found = Vec::new();
    for key in SERVER_KEYS {
        if table.get(key).is_some_and(|v| !v.is_table()) {
            found.push((key.to_string(), "the top level".to_string()));
        }
        if table.get("client").and_then(|c| c.as_table()).is_some_and(|c| c.contains_key(key)) {
            found.push((key.to_string(), "[client]".to_string()));
        }
    }
    found
}


#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "39:F7:31:52:5D:A8:D0:F9:DD:01:C6:5A:16:7C:3D:42:CB:7E:63:BE:E2:7B:5C:31:51:1A:72:DF:CC:BF:A6:67";

    fn server(url: &str, pin: Option<&str>) -> ServerConfig {
        ServerConfig {
            url: url.to_string(),
            organization: "default".to_string(),
            enrollment_token: None,
            pin_certificate: pin.map(str::to_string),
        }
    }

    #[test]
    fn moving_to_another_endpoint_clears_a_fingerprint_pin() {
        let mut s = server("https://proxy.zone:8443", Some(FP));
        let (changed, notes) = apply_url_and_pin(&mut s, Some("https://scm.example.com"), None).unwrap();
        assert!(changed);
        assert_eq!(s.url, "https://scm.example.com");
        assert_eq!(s.pin_certificate, None);
        assert_eq!(notes[0], "Cleared pin_certificate: it was for proxy.zone:8443, not scm.example.com:443.");
    }

    #[test]
    fn the_same_endpoint_or_first_use_keeps_the_pin() {
        let mut s = server("https://proxy.zone:8443", Some(FP));
        apply_url_and_pin(&mut s, Some("https://PROXY.zone:8443/"), None).unwrap();
        assert_eq!(s.pin_certificate.as_deref(), Some(FP), "same host and port");
        let mut s = server("https://proxy.zone:8443", Some("first-use"));
        apply_url_and_pin(&mut s, Some("https://scm.example.com"), None).unwrap();
        assert_eq!(s.pin_certificate.as_deref(), Some("first-use"), "first-use pins per host already");
    }

    #[test]
    fn url_and_pin_together_move_behind_a_proxy() {
        let mut s = server("https://scm.example.com", None);
        let (changed, _) = apply_url_and_pin(&mut s, Some("https://proxy.zone:8443"), Some(FP)).unwrap();
        assert!(changed);
        assert_eq!(s.url, "https://proxy.zone:8443");
        assert_eq!(s.pin_certificate.as_deref(), Some(FP));
        // And a new pin replaces an old one for another endpoint, not cleared.
        let mut s = server("https://old.zone:8443", Some(&"AB".repeat(32)));
        apply_url_and_pin(&mut s, Some("https://proxy.zone:8443"), Some(FP)).unwrap();
        assert_eq!(s.pin_certificate.as_deref(), Some(FP));
    }

    #[test]
    fn pin_alone_sets_or_clears_and_nothing_changes_on_bad_input() {
        let mut s = server("https://proxy.zone:8443", None);
        assert!(apply_url_and_pin(&mut s, None, Some("first-use")).unwrap().0);
        assert_eq!(s.pin_certificate.as_deref(), Some("first-use"));
        assert!(!apply_url_and_pin(&mut s, None, Some("first-use")).unwrap().0, "unchanged");
        assert!(apply_url_and_pin(&mut s, None, Some("none")).unwrap().0);
        assert_eq!(s.pin_certificate, None);

        let before = server("https://proxy.zone:8443", Some(FP));
        let mut s = before.clone();
        let e = apply_url_and_pin(&mut s, Some("https://scm.example.com"), Some("yes")).unwrap_err();
        assert!(e.contains("--pin"), "{e}");
        assert_eq!((s.url.as_str(), s.pin_certificate.as_deref()), (before.url.as_str(), Some(FP)));
        assert!(apply_url_and_pin(&mut s, Some("scm.example.com"), None).is_err(), "no scheme");
        assert!(apply_url_and_pin(&mut s, Some("ftp://scm.example.com"), None).is_err());
        assert_eq!(s.url, before.url);
    }

    #[test]
    fn server_settings_outside_server_are_found() {
        let good = "[server]\nurl = \"https://a\"\norganization = \"default\"\npin_certificate = \"first-use\"\n[client]\nheartbeat = \"300\"\n";
        assert!(misplaced_server_keys(good).is_empty());
        let top = "pin_certificate = \"first-use\"\n[server]\nurl = \"https://a\"\norganization = \"default\"\n";
        assert_eq!(misplaced_server_keys(top), vec![("pin_certificate".to_string(), "the top level".to_string())]);
        let client = "[server]\nurl = \"https://a\"\norganization = \"default\"\n[client]\nheartbeat = \"300\"\npin_certificate = \"39:F7\"\n";
        assert_eq!(misplaced_server_keys(client), vec![("pin_certificate".to_string(), "[client]".to_string())]);
        assert!(misplaced_server_keys("not = [toml").is_empty());
    }
}
