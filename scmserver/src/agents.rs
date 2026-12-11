// =============================================================================
// agents.rs — client-agent binary distribution and auto-upgrade support
//
// Agent binaries are embedded into the server binary at compile time via
// include_dir! in lib.rs (under `static/agents/`). At runtime they are served
// by the regular `/static/<file>` route — no separate download handler is
// needed, and there is no on-disk agents directory to manage. The trade-off
// is a bigger server binary in exchange for a single-file deployment.
//
// startup_scan
//   Called once after DB migrations on server startup. Iterates the embedded
//   `static/agents/` directory, computes SHA256 over each binary's in-memory
//   bytes, and upserts agent_packages. The agent version is read from the
//   bundled `agents/VERSION` file. It used to be the server's own
//   CARGO_PKG_VERSION on the reasoning that agents ship alongside the server
//   "so the two are guaranteed to match" — they are not, and when they diverge
//   the upgrade silently loops forever. See startup_scan. If the directory is
//   empty (e.g. a dev build with no bundled agents) the scan is skipped.
//
// From 1.2.1 the bundle also carries scmproxy for Linux (scmproxy-{arch}-linux,
// docs/design/1.2.0-scmproxy.md R8). The same scan registers them in
// proxy_packages, with the version read from their own marker
// (<<OPENSCM_PROXY_VERSION:x.y.z>>), for the Upgrade button on
// Systems → Proxies.
// =============================================================================

use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use tracing::{error, info, warn};

use std::collections::HashMap;

use crate::models::AgentPackage;
use crate::STATIC_FILES_DIR;


// ─────────────────────────────────────────────────────────────────────────────
// Helper: load_packages
// The bundled agent for each platform, keyed by platform. Empty on a database
// error, which shows as "no upgrades available" rather than a failed page.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn load_packages(pool: &SqlitePool) -> HashMap<String, AgentPackage> {
    sqlx::query_as::<_, AgentPackage>("SELECT platform, version, sha256, url FROM agent_packages")
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| { error!("Failed to fetch agent packages: {}", e); Vec::new() })
        .into_iter()
        .map(|p| (p.platform.clone(), p))
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: load_proxy_packages
// The bundled scmproxy for each platform ("x86_64-linux"…), keyed by
// platform. Empty on a database error: no Upgrade button, not a failed page.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn load_proxy_packages(pool: &SqlitePool) -> HashMap<String, AgentPackage> {
    sqlx::query_as::<_, AgentPackage>("SELECT platform, version, sha256, url FROM proxy_packages")
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| { error!("Failed to fetch proxy packages: {}", e); Vec::new() })
        .into_iter()
        .map(|p| (p.platform.clone(), p))
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: available_upgrade
// The version a system's agent can be upgraded to, or None. The ONE place
// that decides it: the Systems page's Upgrade buttons, Upgrade All and the
// sidebar's "waiting for an agent update" badge all ask here, so they cannot
// disagree. None when the platform is unknown ("NA" or empty — the agent has
// not reported it), when no agent is bundled for it, or when either version
// is not semver (very old agents).
// ─────────────────────────────────────────────────────────────────────────────
pub fn available_upgrade(
    pkgs: &HashMap<String, AgentPackage>,
    ver: &str,
    arch: &str,
    os: &str,
) -> Option<String> {
    let known = |v: &str| !v.is_empty() && v != "NA";
    if !known(ver) || !known(arch) || !known(os) {
        return None;
    }
    let pkg = pkgs.get(&derive_platform(arch, os))?;
    let current = semver::Version::parse(ver).ok()?;
    let available = semver::Version::parse(&pkg.version).ok()?;
    (available > current).then(|| pkg.version.clone())
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: systems_awaiting_update
// How many of the tenant's approved, ONLINE systems run an older agent than
// the one bundled for their platform. Offline systems are left out: nothing
// can be done for them until they come back, and the Upgrade button skips
// them too. "Offline" is the Systems page's own rule — last check-in older
// than the tenant's offline_threshold (minutes, default 60); a system that has
// never checked in is not offline. A system with an upgrade already queued
// still counts until its agent reports the new version.
// Drives the sidebar badge, so it runs on every page load: one indexed query
// over the tenant's active systems plus the (small) package table.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn systems_awaiting_update(pool: &SqlitePool, tenant_id: &str) -> i64 {
    let offline_threshold_min: i64 = sqlx::query_scalar(
        "SELECT CAST(value AS INTEGER) FROM settings WHERE tenant_id = ? AND skey = 'offline_threshold'",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .unwrap_or(60);
    let rows: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT COALESCE(ver, ''), COALESCE(arch, ''), COALESCE(os, '')
           FROM systems
          WHERE tenant_id = ? AND status = 'active'
            AND NOT (last_seen IS NOT NULL
                     AND CAST(strftime('%s','now') AS INTEGER)
                       - CAST(strftime('%s', last_seen) AS INTEGER) > ?)",
    )
    .bind(tenant_id)
    .bind(offline_threshold_min * 60)
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!("Failed to count systems awaiting an agent update: {}", e);
            return 0;
        }
    };
    if rows.is_empty() {
        return 0;
    }
    let pkgs = load_packages(pool).await;
    rows.iter()
        .filter(|(ver, arch, os)| available_upgrade(&pkgs, ver, arch, os).is_some())
        .count() as i64
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: derive_platform
// Converts the raw arch + os strings from the agent heartbeat into a normalised
// "{arch}-{os_type}" string (e.g. "x86_64-linux", "aarch64-linux",
// "x86_64-windows") that matches the filenames in the agents directory and the
// keys in the agent_packages table.
// ─────────────────────────────────────────────────────────────────────────────
pub fn derive_platform(arch: &str, os: &str) -> String {
    // os_info reports macOS as "Mac OS 14.4.1" (with a space) — collapse all
    // whitespace before substring matching so "mac os" and "macos" both hit.
    let os_norm: String = os
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let os_type = if os_norm.contains("windows") {
        "windows"
    } else if os_norm.contains("darwin")
        || os_norm.contains("macos")
        || os_norm.contains("osx")
        || os_norm.contains("apple")
    {
        "macos"
    } else if os_norm.contains("freebsd") {
        "freebsd"
    } else {
        "linux"
    };
    format!("{}-{}", arch, os_type)
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: platform_from_filename
// Extracts the platform string from a filename such as:
//   scmclient-x86_64-linux         →  "x86_64-linux"
//   scmclient-aarch64-linux        →  "aarch64-linux"
//   scmclient-x86_64-windows.exe   →  "x86_64-windows"
// Returns None if the name does not match the expected pattern.
// ─────────────────────────────────────────────────────────────────────────────
fn platform_from_filename(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".exe").unwrap_or(name);
    let platform = stem.strip_prefix("scmclient-")?;
    if platform.is_empty() {
        return None;
    }
    Some(platform.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: proxy_platform_from_filename
// "scmproxy-x86_64-linux" → "x86_64-linux". scmproxy is built for Linux only.
// ─────────────────────────────────────────────────────────────────────────────
fn proxy_platform_from_filename(name: &str) -> Option<String> {
    let platform = name.strip_prefix("scmproxy-")?;
    (platform.ends_with("-linux") && platform.len() > "-linux".len()).then(|| platform.to_string())
}


// ─────────────────────────────────────────────────────────────────────────────
// Helper: version_from_binary
// Reads an agent's version out of the binary itself.
//
// The client embeds `<<OPENSCM_AGENT_VERSION:x.y.z>>` as a contiguous, linker-
// retained byte string (see scmclient/src/main.rs). Finding it is a plain byte
// scan with no executable-format parsing, so one implementation covers Mach-O,
// ELF — little and big endian — and PE alike. Verified on macOS aarch64, Linux
// x86_64/aarch64/riscv64 musl, s390x gnu and Windows x86_64.
//
// This makes the advertised version an OBSERVATION of the payload rather than
// an assertion about it, which is what the whole upgrade path depends on: a
// version that does not match its binary produces upgrades that apply cleanly,
// report success, and change nothing, forever.
// ─────────────────────────────────────────────────────────────────────────────
fn version_from_binary(bytes: &[u8]) -> Option<String> {
    marked_version(bytes, b"<<OPENSCM_AGENT_VERSION:")
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: marked_version
// The version after `prefix` and before ">>" in a binary — the agent's
// marker above, or scmproxy's <<OPENSCM_PROXY_VERSION:x.y.z>>. The first
// occurrence followed by a version: the bare prefix can also sit in a
// binary's strings (scmproxy's own upgrade.rs looks for it), and the linker
// decides whether that copy comes first.
// ─────────────────────────────────────────────────────────────────────────────
fn marked_version(bytes: &[u8], prefix: &[u8]) -> Option<String> {
    const SUFFIX: &[u8] = b">>";
    const MAX_LEN: usize = 32; // "255.255.255-something" and then some

    let mut from = 0;
    while let Some(pos) = bytes[from..].windows(prefix.len()).position(|w| w == prefix) {
        let start = from + pos + prefix.len();
        from = start;
        let tail = &bytes[start..bytes.len().min(start + MAX_LEN)];
        let Some(end) = tail.windows(SUFFIX.len()).position(|w| w == SUFFIX) else { continue };
        let v = &tail[..end];
        if !v.is_empty() && v[0].is_ascii_digit()
            && v.iter().all(|c| c.is_ascii_alphanumeric() || b".-+".contains(c))
        {
            return std::str::from_utf8(v).ok().map(str::to_string);
        }
    }
    None
}

// ─────────────────────────────────────────────────────────────────────────────
// startup_scan
// Walks the embedded `static/agents/` directory and upserts agent_packages
// for every recognised client binary found there.
//
// The advertised version comes from the `VERSION` file the CI workflow bundles
// alongside the binaries — NOT from the server's own version.
//
// This used to stamp env!("CARGO_PKG_VERSION"), i.e. whatever the SERVER was
// built as. When server and bundled agent are built from the same tag those
// agree and the bug is invisible, which is why it survived so long. When they
// diverge — a stale bundle, a hand-placed binary, a dev build — the server
// advertises an upgrade to a version the payload does not contain. The agent
// then does everything right: downloads, verifies the SHA, replaces itself,
// restarts... and reports the SAME version it had before, so the server offers
// the upgrade again, forever, with no error anywhere. Every log line says
// success.
//
// Reading the version from the payload's own metadata makes the advertised
// version an observation rather than an assumption.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn startup_scan(pool: &SqlitePool) {
    let agents_dir = match STATIC_FILES_DIR.get_dir("agents") {
        Some(d) => d,
        None => {
            // Dev builds typically don't bundle client binaries; the directory
            // is absent or empty and the upgrade feature is simply unavailable.
            info!("No bundled agents directory — upgrade packages unavailable.");
            return;
        }
    };

    // Falls back to the server's version only if the bundle predates the
    // VERSION file, and says so loudly — that fallback is the broken behaviour.
    let version: String = match agents_dir.get_file("agents/VERSION") {
        Some(f) => match std::str::from_utf8(f.contents()) {
            Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => {
                warn!("agents/VERSION is unreadable — falling back to the server version.");
                env!("CARGO_PKG_VERSION").to_string()
            }
        },
        None => {
            warn!(
                "Bundled agents have no VERSION file — advertising the server version ({}). \
                 If the bundled agents are not that version, upgrades will appear to succeed \
                 and never take effect.",
                env!("CARGO_PKG_VERSION")
            );
            env!("CARGO_PKG_VERSION").to_string()
        }
    };

    let mut count: u32 = 0;

    for file in agents_dir.files() {
        // file.path() returns "agents/scmclient-x86_64-linux" — we want the
        // bare filename.
        let name = match file.path().file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };

        if let Some(platform) = proxy_platform_from_filename(name) {
            register_proxy_package(pool, &platform, name, file.contents()).await;
            continue;
        }
        let platform = match platform_from_filename(name) {
            Some(p) => p,
            None => continue, // VERSION file and anything else
        };

        let sha256 = {
            let mut hasher = Sha256::new();
            hasher.update(file.contents());
            format!("{:x}", hasher.finalize())
        };

        // Relative URL — served by the catch-all route which forwards to
        // STATIC_FILES_DIR.get_file("agents/<name>"). The client prepends the
        // server base URL before fetching.
        let url = format!("/agents/{}", name);

        // Prefer what the binary says about itself; fall back to the bundle's
        // VERSION file, then to the server's version (the historically broken
        // behaviour, kept only so older bundles still function).
        let file_version = version_from_binary(file.contents()).unwrap_or_else(|| {
            warn!(
                "{} carries no embedded version marker — falling back to {}. \
                 If that is not this binary's real version, upgrades to it will \
                 apply cleanly and never take effect.",
                name, version
            );
            version.clone()
        });

        match sqlx::query(
            "INSERT INTO agent_packages (platform, version, sha256, url, updated_at)
             VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
             ON CONFLICT(platform) DO UPDATE SET
               version    = excluded.version,
               sha256     = excluded.sha256,
               url        = excluded.url,
               updated_at = excluded.updated_at",
        )
        .bind(&platform)
        .bind(&file_version)
        .bind(&sha256)
        .bind(&url)
        .execute(pool)
        .await
        {
            Ok(_) => {
                info!(
                    "Agent package registered: {} v{} sha256={}…",
                    platform,
                    version,
                    &sha256[..12]
                );
                count += 1;
            }
            Err(e) => error!("Failed to upsert agent_packages for {}: {}", platform, e),
        }
    }

    if count > 0 {
        info!(
            "Agent scan complete: {} platform(s) registered at v{}.",
            count, version
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helper: register_proxy_package
// Upserts proxy_packages for one bundled scmproxy binary. Its version comes
// only from its own marker: a binary without one is skipped (and logged), so
// the server never offers an upgrade the binary does not contain.
// ─────────────────────────────────────────────────────────────────────────────
async fn register_proxy_package(pool: &SqlitePool, platform: &str, name: &str, bytes: &[u8]) {
    let Some(version) = marked_version(bytes, b"<<OPENSCM_PROXY_VERSION:") else {
        warn!("{} carries no OPENSCM_PROXY_VERSION marker — not offered as a proxy upgrade.", name);
        return;
    };
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    let url = format!("/agents/{}", name);
    match sqlx::query(
        "INSERT INTO proxy_packages (platform, version, sha256, url, updated_at)
         VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
         ON CONFLICT(platform) DO UPDATE SET
           version = excluded.version, sha256 = excluded.sha256,
           url = excluded.url, updated_at = excluded.updated_at",
    )
    .bind(platform).bind(&version).bind(&sha256).bind(&url)
    .execute(pool)
    .await
    {
        Ok(_) => info!("Proxy package registered: {} v{} sha256={}…", platform, version, &sha256[..12]),
        Err(e) => error!("Failed to upsert proxy_packages for {}: {}", platform, e),
    }
}

#[cfg(test)]
mod proxy_package_tests {
    use super::*;

    #[test]
    fn only_linux_scmproxy_files_are_proxy_packages() {
        assert_eq!(proxy_platform_from_filename("scmproxy-x86_64-linux").as_deref(), Some("x86_64-linux"));
        assert_eq!(proxy_platform_from_filename("scmproxy-aarch64-linux").as_deref(), Some("aarch64-linux"));
        assert_eq!(proxy_platform_from_filename("scmproxy-x86_64-windows.exe"), None);
        assert_eq!(proxy_platform_from_filename("scmproxy--linux"), None);
        assert_eq!(proxy_platform_from_filename("scmclient-x86_64-linux"), None);
        // and an scmproxy file is never taken for an agent
        assert_eq!(platform_from_filename("scmproxy-x86_64-linux"), None);
    }

    #[test]
    fn the_proxy_and_agent_markers_are_told_apart() {
        let bin = b"junk<<OPENSCM_AGENT_VERSION:1.0.0>>more<<OPENSCM_PROXY_VERSION:1.2.1>>end";
        assert_eq!(marked_version(bin, b"<<OPENSCM_PROXY_VERSION:").as_deref(), Some("1.2.1"));
        assert_eq!(version_from_binary(bin).as_deref(), Some("1.0.0"));
        assert_eq!(marked_version(b"none here", b"<<OPENSCM_PROXY_VERSION:"), None);
        // A bare prefix before the real marker is skipped.
        let bin = b"<<OPENSCM_PROXY_VERSION:\x00\x01garbage>>....<<OPENSCM_PROXY_VERSION:1.2.1>>";
        assert_eq!(marked_version(bin, b"<<OPENSCM_PROXY_VERSION:").as_deref(), Some("1.2.1"));
    }
}
