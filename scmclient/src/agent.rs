// =============================================================================
// agent.rs — the agent's conversation with its server
//
// Per-server identity (keypair, ID, pinned server key), the signed heartbeat,
// the server's reply (trust, binding, commands) and the tests, fixes and
// upgrades it asks for. An identity carries over to a new server URL when the
// server proves, by signing with the pinned key, that it is the same server.
// The server can also vouch for an scmproxy's certificate (vouch, R10).
// =============================================================================
use tracing::{info, warn, error, debug};
use std::fs;
use std::path::{Path, PathBuf};
use ed25519_dalek::SigningKey;
use sha2::{Sha256, Digest};

use scmcommon::crypto::{decode_public_key, sign_payload};
use scmcommon::identity::{self, Identity};
use scmcommon::protocol::{next_sent_at_ms, new_nonce, check_binding, PROTOCOL,
                          UnsignedPayload, SignedRequest, SignedResponse};
use scmcommon::trust::{Trust, check_trust, command_allowed, upgrade_source};
use crate::models::{Test, ComplianceResult};
use crate::config::{Config, key_path};
use crate::compliance::{evaluate, EvalResult};


// ============================================================
// HELPERS
// ============================================================

// How long an upgrade download may take, start to finish. The 15-second
// client timeout covers everything else.
const UPGRADE_DOWNLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);


/// Send a compliance result to the server.
// One argument per field of the signed result.
#[allow(clippy::too_many_arguments)]
async fn send_result(
    client_id_int: i64,
    organization: &str,
    test_id: i64,
    result: &str,
    container_runtime_id: Option<String>,
    evidence: Option<String>,
    signing_key: &SigningKey,
    http_client: &reqwest::Client,
    result_url: &str,
) {
    let payload = ComplianceResult {
        client_id: client_id_int,
        organization: organization.to_string(),
        test_id,
        result: result.to_string(),
        container_runtime_id,
        evidence,
        protocol: Some(PROTOCOL),
        sent_at_ms: Some(next_sent_at_ms()),
    };

    let signature = match sign_payload(&payload, signing_key) {
        Ok(sig) => sig,
        Err(e) => {
            error!("Failed to sign result for test {}: {}", test_id, e);
            return;
        }
    };

    let req = SignedRequest { payload, signature };

    match http_client.post(result_url).json(&req).send().await {
        Ok(resp) if resp.status().is_success() => {
            debug!("Test {} result sent successfully.", test_id);
        }
        Ok(resp) => {
            let status = resp.status();
            error!(
                "Server rejected result for test {} with status {}: {}",
                test_id, status, server_error(resp).await
            );
        }
        Err(e) => {
            error!("Failed to send result for test {}: {}", test_id, e);
        }
    }
}


// ─────────────────────────────────────────────────────────────────────────────
// send_fix_result — report one fix's outcome, signed, to POST /fix_result.
// ─────────────────────────────────────────────────────────────────────────────
async fn send_fix_result(
    payload:     crate::fixes::FixResult,
    signing_key: &SigningKey,
    http_client: &reqwest::Client,
    fix_url:     &str,
) {
    let fix_id = payload.fix_id;
    let signature = match sign_payload(&payload, signing_key) {
        Ok(sig) => sig,
        Err(e) => {
            error!("Failed to sign the result of fix {}: {}", fix_id, e);
            return;
        }
    };
    let req = SignedRequest { payload, signature };
    match http_client.post(fix_url).json(&req).send().await {
        Ok(resp) if resp.status().is_success() => debug!("Fix {} result sent.", fix_id),
        Ok(resp) => {
            let status = resp.status();
            error!("Server rejected the result of fix {} with status {}: {}", fix_id, status, server_error(resp).await);
        }
        Err(e) => error!("Failed to send the result of fix {}: {}", fix_id, e),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// run_fixes — run each fix in the heartbeat reply's `fixes` list, report it,
// then check its test again so the server sees whether the fix worked
// (docs/design/1.1.0-remediation.md §4).
// ─────────────────────────────────────────────────────────────────────────────
async fn run_fixes(
    config:      &Config,
    identity:    &Identity,
    http_client: &reqwest::Client,
    base_url:    &str,
    result_url:  &str,
    list:        &[serde_json::Value],
) {
    let client_id: i64 = match identity.current_id.parse() {
        Ok(id) if id > 0 => id,
        _ => {
            error!("Invalid client_id '{}' — cannot run fixes.", identity.current_id);
            return;
        }
    };
    let cmd_enabled = config.client.cmd_enabled.unwrap_or(false);
    let ps_enabled  = config.client.ps_enabled.unwrap_or(false);
    let fix_url = format!("{}/fix_result", base_url.trim_end_matches('/'));

    for value in list {
        let job: crate::fixes::FixJob = match serde_json::from_value(value.clone()) {
            Ok(j) => j,
            Err(e) => {
                error!("Ignoring a fix the server sent: {}", e);
                continue;
            }
        };
        info!("Running fix {} ({}) for test {}.", job.id, job.kind, job.test_id);
        let out = crate::fixes::run_job(&job, cmd_enabled, ps_enabled).await;
        match out.status {
            "refused" => warn!("Fix {} refused: {}.", job.id, out.output),
            status    => info!("Fix {} finished: {} (exit code {:?}).", job.id, status, out.exit_code),
        }
        let refused = out.status == "refused";
        send_fix_result(
            crate::fixes::FixResult {
                client_id,
                organization: config.server.organization.clone(),
                fix_id:       job.id,
                status:       out.status.to_string(),
                exit_code:    out.exit_code,
                output:       Some(out.output).filter(|o| !o.is_empty()),
                protocol:     Some(PROTOCOL),
                sent_at_ms:   Some(next_sent_at_ms()),
            },
            &identity.signing_key, http_client, &fix_url,
        ).await;

        // Nothing changed if nothing ran.
        if !refused {
            process_compliance_tests(
                vec![job.test], &identity.current_id, &config.server.organization,
                &identity.signing_key, http_client, result_url, cmd_enabled, ps_enabled,
            ).await;
        }
    }
}


// ============================================================
// COMPLIANCE TEST PROCESSING
// ============================================================

// Identity, transport and config switches, passed down from the heartbeat.
#[allow(clippy::too_many_arguments)]
async fn process_compliance_tests(
    tests: Vec<Test>,
    client_id: &str,
    organization: &str,
    signing_key: &SigningKey,
    http_client: &reqwest::Client,
    result_url: &str,
    cmd_enabled: bool,
    ps_enabled:  bool,
) {
    info!("Processing {} compliance test(s).", tests.len());

    // Start each scan from a clean CMD cache. Within one scan a repeated
    // command runs once (the CIS Debian profile asks `sshd -T` twenty
    // separate questions); across scans nothing is reused, so a remediation
    // applied between two scans shows up in the next one.
    crate::compliance::reset_cmd_cache();

    // Parse client_id once — reject if invalid
    let client_id_int: i64 = match client_id.parse() {
        Ok(id) if id > 0 => id,
        _ => {
            error!("Invalid client_id '{}' — cannot send results.", client_id);
            return;
        }
    };

    for test in tests {
        // A test with no id is unaddressable — sending test_id=0 would be
        // silently dropped by the server, so skip with a warning instead.
        let test_id = match test.id {
            Some(id) if id > 0 => id,
            _ => {
                warn!("Server sent test '{}' with no id — skipping.", test.name);
                continue;
            }
        };
        debug!("Starting evaluation of test ID {}", test_id);

        // =====================================================
        // APPLICABILITY CHECK
        // =====================================================
        if let Some(app_conditions) = &test.applicability {
            for c in app_conditions {
                debug!("Applicability condition: element='{}', selement='{}', condition='{}', sinput='{:?}'",
                    c.element, c.selement, c.condition.as_deref().unwrap_or(""), c.sinput);
            }
            if !app_conditions.is_empty() {
                // Applicability is always host-level — applies to the system as a
                // whole, not to individual containers. Evaluate with container=None.
                let app_results: Vec<EvalResult> = app_conditions.iter()
                    .map(|c| evaluate(
                        &c.element,
                        &c.input,
                        &c.selement,
                        c.condition.as_deref().unwrap_or(""),
                        c.sinput.as_deref().unwrap_or(""),
                        cmd_enabled,
                        ps_enabled,
                        None,
                    ))
                    .collect();
                
                for (i, r) in app_results.iter().enumerate() {
                    debug!("Applicability result {}: {:?}", i, r);
                }

                let is_applicable = match test.app_filter.as_deref().unwrap_or("all") {
                    "any" => app_results.contains(&EvalResult::Pass),
                    _ => {
                        app_results.iter().all(|r| *r == EvalResult::Pass || *r == EvalResult::Na)
                        && app_results.contains(&EvalResult::Pass)
                    }
                };

                debug!("Test ID {} is_applicable: {}", test_id, is_applicable);

                if !is_applicable {
                    debug!("Test ID {} is not applicable — sending NA.", test_id);
                    // Evidence: which applicability condition(s) gated it out.
                    let app_refs: Vec<&crate::models::TestCondition> = app_conditions.iter().collect();
                    let evidence = crate::compliance::build_evidence("applicability", &app_refs, &app_results);
                    send_result(client_id_int, organization, test_id, "NA", None, evidence, signing_key, http_client, result_url).await;
                    debug!("Completed evaluation of test ID {}", test_id);
                    continue;
                }
            }
        }

        // =====================================================
        // TEST EVALUATION
        // =====================================================
        // Drop conditions with empty element/selement up front so both
        // dispatch paths see only the real ones.
        let conds: Vec<&crate::models::TestCondition> = test.conditions.iter()
            .filter(|c| !c.element.is_empty() && c.element != "None"
                     && !c.selement.is_empty() && c.selement != "None")
            .collect();

        // Print the test shape — filter, every condition, the dispatch decision.
        // Gives the operator an at-a-glance view of what the agent is about to
        // do without having to trace through individual condition logs.
        debug!(
            "Test ID {} '{}' — filter='{}', {} condition(s):",
            test_id,
            test.name,
            test.filter.as_deref().unwrap_or("all"),
            conds.len()
        );
        for (i, c) in conds.iter().enumerate() {
            debug!(
                "  cond[{}]: element='{}' selement='{}' input='{}' condition='{}' sinput='{}' (per-container={})",
                i,
                c.element,
                c.selement,
                c.input,
                c.condition.as_deref().unwrap_or(""),
                c.sinput.as_deref().unwrap_or(""),
                crate::compliance::is_per_container_element(&c.element),
            );
        }

        // Per-container elements (EXEC + the metadata elements IMAGE,
        // PRIVILEGED, …) fan the test out across every container; everything
        // else runs once on the host. See compliance::is_per_container_element.
        let is_per_container = conds.iter()
            .any(|c| crate::compliance::is_per_container_element(&c.element));

        if is_per_container {
            // Enumerate containers ONCE and iterate. Each container produces a
            // separate result row identified by its runtime_id (the server
            // resolves it to containers.id at result-receive time).
            let containers = crate::containers::enumerate().unwrap_or_default();
            debug!("Test ID {} dispatch: per-container — {} container(s)", test_id, containers.len());
            if containers.is_empty() {
                debug!("Test ID {} is per-container but host has zero containers — sending NA.", test_id);
                send_result(client_id_int, organization, test_id, "NA", None, None, signing_key, http_client, result_url).await;
            } else {
                for container in &containers {
                    debug!(
                        "Test ID {} evaluating against container '{}' (runtime={}, runtime_id={}, image={:?}, run_user={:?}, net_mode={:?}, privileged={:?})",
                        test_id, container.name, container.runtime, &container.runtime_id[..container.runtime_id.len().min(12)],
                        container.image, container.run_user, container.network_mode, container.is_privileged
                    );
                    let results: Vec<EvalResult> = conds.iter().enumerate().map(|(i, c)| {
                        let r = evaluate(
                            &c.element, &c.input, &c.selement,
                            c.condition.as_deref().unwrap_or(""),
                            c.sinput.as_deref().unwrap_or(""),
                            cmd_enabled, ps_enabled,
                            Some(container),
                        );
                        debug!("  cond[{}] {} {} → {:?}", i, c.element, c.selement, r);
                        r
                    }).collect();
                    let verdict = crate::compliance::combine_verdict(&results, test.filter.as_deref().unwrap_or("all"));
                    debug!("Test ID {} container '{}' final verdict: {}", test_id, container.name, verdict);
                    let evidence = crate::compliance::build_evidence("condition", &conds, &results);
                    send_result(client_id_int, organization, test_id, &verdict,
                                Some(container.runtime_id.clone()), evidence,
                                signing_key, http_client, result_url).await;
                }
            }
        } else {
            // Host-scope test — single result, no container context.
            debug!("Test ID {} dispatch: host-scope", test_id);
            let results: Vec<EvalResult> = conds.iter().enumerate().map(|(i, c)| {
                let r = evaluate(
                    &c.element, &c.input, &c.selement,
                    c.condition.as_deref().unwrap_or(""),
                    c.sinput.as_deref().unwrap_or(""),
                    cmd_enabled, ps_enabled,
                    None,
                );
                debug!("  cond[{}] {} {} → {:?}", i, c.element, c.selement, r);
                r
            }).collect();
            let verdict = crate::compliance::combine_verdict(&results, test.filter.as_deref().unwrap_or("all"));
            debug!("Test ID {} final verdict: {}", test_id, verdict);
            let evidence = crate::compliance::build_evidence("condition", &conds, &results);
            send_result(client_id_int, organization, test_id, &verdict, None, evidence, signing_key, http_client, result_url).await;
        }
        debug!("Completed evaluation of test ID {}", test_id);
    }
}


// ============================================================
// AGENT IDENTITY + SYSTEM INFO + HEARTBEAT
//
// The four steps of a heartbeat — load identity, collect host info,
// post the signed payload, dispatch the server's command — were
// previously a single 200-line function. Each step is now in its own
// helper so the top-level send_system_info reads as a flow.
// ============================================================

// Snapshot of host attributes reported to the server.
struct SystemInfo {
    hostname:     String,
    ip:           String,
    os:           String,
    arch:         String,
    ver:          String,
    // Telemetry
    cpu_usage:    Option<f32>,
    mem_used_mb:  Option<u64>,
    mem_total_mb: Option<u64>,
    disk_used_gb: Option<u64>,
    disk_total_gb: Option<u64>,
    uptime_secs:  Option<u64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// identity_dir — the folder holding every per-server identity file.
// ─────────────────────────────────────────────────────────────────────────────
pub fn identity_dir() -> &'static Path {
    Path::new(key_path())
        .parent()
        .expect("Core key directory must have a parent path")
}

// ─────────────────────────────────────────────────────────────────────────────
// Load (or create) the per-server agent identity.
// ─────────────────────────────────────────────────────────────────────────────
fn load_or_create_identity(config: &Config) -> Result<Identity, Box<dyn std::error::Error>> {
    identity::load_or_create_in(identity_dir(), &identity::url_namespace(&config.server.url))
}

// ─────────────────────────────────────────────────────────────────────────────
// Collect host metadata for the heartbeat payload.
// ─────────────────────────────────────────────────────────────────────────────
fn collect_system_info() -> SystemInfo {
    use sysinfo::{System, Disks, RefreshKind, CpuRefreshKind, MemoryRefreshKind};

    let osinfo = os_info::get();
    let ip = local_ip_address::local_ip()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|e| {
            warn!("Could not determine local IP address: {} — reporting 0.0.0.0", e);
            "0.0.0.0".to_string()
        });

    // Collect telemetry via sysinfo.
    //
    // Refresh ONLY cpu + memory. The previous System::new_all() + refresh_all()
    // enumerated every process on the host — twice — for data this function
    // never reads: it uses cpus(), total_memory() and used_memory() and nothing
    // else. On a container host that walk covers every process in every
    // container (they share the host PID namespace), so it allocated thousands
    // of process structs and their command lines every heartbeat and dropped
    // them again. The agent is a static musl binary and musl's allocator
    // returns very little of that to the OS, so RSS climbed steadily —
    // ~2.9 GB after a week on a busy hypervisor — and it burned CPU doing it.
    let mut sys = System::new_with_specifics(
        RefreshKind::new()
            .with_cpu(CpuRefreshKind::new().with_cpu_usage())
            .with_memory(MemoryRefreshKind::new().with_ram()),
    );
    // CPU usage is a delta between two samples, so take the second one after a
    // brief pause. Only the CPU figures need re-reading here.
    std::thread::sleep(std::time::Duration::from_millis(500));
    sys.refresh_cpu_usage();

    // System-wide CPU usage: average across all logical CPUs.
    let cpu_usage = {
        let cpus = sys.cpus();
        if cpus.is_empty() {
            None
        } else {
            let avg = cpus.iter().map(|c| c.cpu_usage()).sum::<f32>() / cpus.len() as f32;
            Some((avg * 10.0).round() / 10.0) // round to 1 decimal
        }
    };

    let mem_total_mb = if sys.total_memory() > 0 { Some(sys.total_memory() / 1024 / 1024) } else { None };
    let mem_used_mb  = mem_total_mb.map(|_| sys.used_memory() / 1024 / 1024);

    // Root disk (largest mount or C:\ on Windows).
    let disks = Disks::new_with_refreshed_list();
    let (disk_used_gb, disk_total_gb) = {
        // Pick the disk mounted at "/" (Unix) or with the most total space (Windows/fallback).
        let root = disks.iter()
            .find(|d| d.mount_point().to_str() == Some("/"))
            .or_else(|| disks.iter().max_by_key(|d| d.total_space()));

        if let Some(d) = root {
            let total = d.total_space();
            let avail = d.available_space();
            let used  = total.saturating_sub(avail);
            (Some(used / 1024 / 1024 / 1024), Some(total / 1024 / 1024 / 1024))
        } else {
            (None, None)
        }
    };

    let uptime_secs = Some(System::uptime());

    SystemInfo {
        hostname:     gethostname::gethostname().to_string_lossy().into_owned(),
        ip,
        os:           format!("{} {}", osinfo.os_type(), osinfo.version()),
        arch:         std::env::consts::ARCH.to_string(),
        ver:          env!("CARGO_PKG_VERSION").to_string(),
        cpu_usage,
        mem_used_mb,
        mem_total_mb,
        disk_used_gb,
        disk_total_gb,
        uptime_secs,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Post the signed heartbeat to /send. Returns the parsed SignedResponse on
// success; Ok(None) on transient/recoverable failures (404 → identity reset,
// non-2xx → log+skip) so the caller treats them as "this cycle is over".
// `probe`: the identity is another URL's (try_previous_identity) — a 404 then
// leaves its ID in place and any failure is quiet.
// ─────────────────────────────────────────────────────────────────────────────
// One argument per piece of the request, plus the probe switch.
#[allow(clippy::too_many_arguments)]
async fn post_heartbeat(
    http_client:   &reqwest::Client,
    config:        &Config,
    identity:      &Identity,
    sys:           &SystemInfo,
    send_url:      &str,
    base_url:      &str,
    nonce:         &str,
    probe:         bool,
) -> Result<Option<SignedResponse>, Box<dyn std::error::Error>> {
    let needs_handshake = identity.current_id == "0" || !identity.server_pub_path.exists();

    // Container discovery — Linux only, soft-fails on missing runtime / no
    // enumerate() already returns the correct Option semantics:
    //   None      → no runtime / daemon unreachable: omitted from the payload,
    //               server leaves existing rows alone (old servers see nothing).
    //   Some([])  → runtime present, zero running containers: server prunes all
    //               of this host's rows (THIS is what removes a stopped
    //               container's last entry).
    //   Some([…]) → current running set: server upserts + prunes stragglers.
    let containers = crate::containers::enumerate();

    let unsigned = UnsignedPayload {
        id:           identity.current_id.clone(),
        organization: config.server.organization.clone(),
        hostname:     sys.hostname.clone(),
        ver:          sys.ver.clone(),
        ip:           sys.ip.clone(),
        os:           sys.os.clone(),
        arch:         sys.arch.clone(),
        timestamp:    jiff::Timestamp::now().as_second().to_string(),
        public_key:   if needs_handshake { Some(identity.public_base64.clone()) } else { None },
        // Send the enrollment token only at registration (alongside the public
        // key handshake) — never on routine heartbeats, so the secret isn't
        // repeatedly transmitted once the system has an ID.
        enrollment_token: if needs_handshake {
            config.server.enrollment_token.clone()
        } else { None },
        server_key:   tokio::fs::read_to_string(&identity.server_pub_path).await.ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty()),
        protocol:     Some(PROTOCOL),
        nonce:        Some(nonce.to_string()),
        sent_at_ms:   Some(next_sent_at_ms()),
        role:         None,
        agent_url: None,
        cert_sha256: None,
        upgrade_mode: None,
        probe:        None,
        cmd_enabled:  Some(config.client.cmd_enabled.unwrap_or(false)),
        ps_enabled:   Some(config.client.ps_enabled.unwrap_or(false)),
        cpu_usage:    sys.cpu_usage,
        mem_used_mb:  sys.mem_used_mb,
        mem_total_mb: sys.mem_total_mb,
        disk_used_gb: sys.disk_used_gb,
        disk_total_gb: sys.disk_total_gb,
        uptime_secs:  sys.uptime_secs,
        containers,
    };

    let signature = sign_payload(&unsigned, &identity.signing_key)?;
    let request = SignedRequest { payload: unsigned, signature };

    let response = http_client.post(send_url).json(&request).send().await?;

    if response.status() == reqwest::StatusCode::NOT_FOUND && probe {
        // A probe with another URL's identity: this server does not know it.
        // That identity still belongs to its own server — leave its ID alone.
        return Ok(None);
    }
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        // The system was deleted on the server: register again. The pinned
        // server key is KEPT — an unsigned 404 is not a reason to trust a new
        // one (design D1); the registration reply must verify against it.
        warn!(
            "Server at '{}' rejected ID '{}'. Resetting the ID for re-registration.",
            base_url, identity.current_id
        );
        let _ = tokio::fs::remove_file(&identity.id_path).await;
        return Ok(None);
    }
    if !response.status().is_success() {
        let status = response.status();
        if probe {
            debug!("Probe with a previous identity got status {}.", status);
            return Ok(None);
        }
        error!("Server returned error status {}: {}", status, server_error(response).await);
        return Ok(None);
    }

    Ok(Some(response.json::<SignedResponse>().await?))
}

// ─────────────────────────────────────────────────────────────────────────────
// download_upgrade — fetch an upgrade binary within `limit`. The agent's
// client allows 15 s per request, right for a check-in but not for an ~10 MB
// binary over a slow link: the download was cut off, and reported as "error
// decoding response body" (the body arrives compressed). A per-request
// timeout replaces the client's for this one request, connect to last byte.
// ─────────────────────────────────────────────────────────────────────────────
async fn download_upgrade(
    http_client: &reqwest::Client,
    url: &str,
    limit: std::time::Duration,
) -> Result<Vec<u8>, String> {
    let resp = http_client.get(url).timeout(limit).send().await
        .map_err(|e| format!("Upgrade download request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Upgrade download failed with HTTP {}", resp.status()));
    }
    resp.bytes().await
        .map(|b| b.to_vec())
        .map_err(|e| format!("Failed to read upgrade download body: {e} (gave up after {}s)", limit.as_secs()))
}

// ─────────────────────────────────────────────────────────────────────────────
// server_error — the server's `{"error": "..."}` message, for the log. The
// server says what to fix (clock out of sync, unsupported protocol, rate
// limit), so it is worth showing rather than just the status code.
// ─────────────────────────────────────────────────────────────────────────────
async fn server_error(resp: reqwest::Response) -> String {
    resp.json::<serde_json::Value>().await.ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_else(|| "(no detail)".into())
}

// ─────────────────────────────────────────────────────────────────────────────
// Read the pinned key and judge the reply; logs a refusal.
// ─────────────────────────────────────────────────────────────────────────────
fn verify_response(
    identity:    &Identity,
    signed_res:  &SignedResponse,
    base_url:    &str,
) -> Trust {
    let pinned = fs::read_to_string(&identity.server_pub_path).ok();
    let trust = check_trust(pinned.as_deref(), signed_res);
    match trust {
        Trust::Verified => debug!("Server signature verified for '{}'.", base_url),
        Trust::Unpinned => info!("No server key pinned for '{}' yet; accepting registration only.", base_url),
        Trust::Rejected => error!(
            "SECURITY ALERT: reply from '{}' is not signed by the pinned server key. Refused; \
             the pinned key is kept. If the server was reinstalled or its key replaced, run \
             `scmclient --reset-server-key` on this host to trust the new one.",
            base_url
        ),
    }
    trust
}

// ─────────────────────────────────────────────────────────────────────────────
// reset_server_key — `scmclient --reset-server-key`: forget the pinned key for
// the configured server so the next registration reply pins a new one.
// Returns the removed file, or None if none was pinned.
// ─────────────────────────────────────────────────────────────────────────────
pub fn reset_server_key(config: &Config) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    let identity = load_or_create_identity(config)?;
    // A new server may speak an older protocol, or not vouch for proxies;
    // both are learned again too.
    let _ = fs::remove_file(&identity.protocol_path);
    let _ = fs::remove_file(vouch_marker(&identity.namespace));
    if identity.server_pub_path.exists() {
        fs::remove_file(&identity.server_pub_path)?;
        Ok(Some(identity.server_pub_path))
    } else {
        Ok(None)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Dispatch a server response: persist the server public key if included,
// then act on the embedded command (REGISTER / TEST / NONE / unknown).
// ─────────────────────────────────────────────────────────────────────────────
async fn dispatch_server_command(
    config:      &Config,
    identity:    &Identity,
    http_client: &reqwest::Client,
    result_url:  &str,
    base_url:    &str,
    inner_json:  &serde_json::Value,
    trust:       &Trust,
) -> Result<(), Box<dyn std::error::Error>> {
    let command = inner_json.get("command").and_then(|c| c.as_str());

    match trust {
        // Nothing pinned yet: the registration reply hands us the key to pin
        // (trust on first use — the one moment it is unavoidable).
        Trust::Unpinned => {
            if let Some(server_key) = inner_json.get("server_public_key").and_then(|k| k.as_str())
                && decode_public_key(server_key.trim()).is_ok()
            {
                tokio::fs::write(&identity.server_pub_path, server_key.trim()).await?;
                info!("Server public key pinned for namespace '{}'.", identity.namespace);
            }
        }
        // A reply signed by the key we trust may hand over its successor
        // (rotation, design D2). `server_public_key` is never taken from a
        // verified reply: the pin only changes this way.
        Trust::Verified => {
            if let Some(next) = inner_json.get("next_server_public_key").and_then(|k| k.as_str())
                && decode_public_key(next.trim()).is_ok()
            {
                tokio::fs::write(&identity.server_pub_path, next.trim()).await?;
                info!("Server signing key rotated; now trusting the new key for namespace '{}'.",
                      identity.namespace);
            }
        }
        Trust::Rejected => return Ok(()),
    }

    if !command_allowed(trust, command) {
        warn!(
            "Ignoring '{}' from '{}': no server key is pinned yet, so only registration is accepted.",
            command.unwrap_or(""), base_url
        );
        return Ok(());
    }

    match command {
        Some("REGISTER") => {
            if let Some(new_id) = inner_json.get("id").and_then(|id| id.as_i64()) {
                tokio::fs::write(&identity.id_path, new_id.to_string()).await?;
                info!("Registered with server '{}' as Agent ID: {}.", base_url, new_id);
            } else {
                error!("REGISTER command received but no ID in response.");
            }
        }
        Some("TEST") => {
            if let Some(tests_val) = inner_json.get("data") {
                match serde_json::from_value::<Vec<Test>>(tests_val.clone()) {
                    Ok(tests) => {
                        let cmd_enabled = config.client.cmd_enabled.unwrap_or(false);
                        let ps_enabled  = config.client.ps_enabled.unwrap_or(false);
                        process_compliance_tests(
                            tests,
                            &identity.current_id,
                            &config.server.organization,
                            &identity.signing_key,
                            http_client,
                            result_url,
                            cmd_enabled,
                            ps_enabled,
                        ).await;
                    }
                    Err(e) => error!("Failed to deserialize test data: {}", e),
                }
            } else {
                warn!("TEST command received but no data in response.");
            }
        }
        Some("UPGRADE") => {
            let url = inner_json.get("upgrade_url")
                .and_then(|u| u.as_str())
                .unwrap_or("");
            let expected_sha256 = inner_json.get("upgrade_sha256")
                .and_then(|h| h.as_str())
                .unwrap_or("");
            let version = inner_json.get("upgrade_version")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");

            if url.is_empty() || expected_sha256.is_empty() {
                error!("UPGRADE command missing url or sha256 — ignoring.");
                return Ok(());
            }

            let full_url = match upgrade_source(base_url, url, env!("CARGO_PKG_VERSION"), version) {
                Ok(u) => u,
                Err(why) => {
                    error!("UPGRADE to v{} refused: {}.", version, why);
                    return Ok(());
                }
            };
            info!("Upgrade to v{} requested — downloading from {}", version, full_url);

            let bytes = match download_upgrade(http_client, &full_url, UPGRADE_DOWNLOAD_TIMEOUT).await {
                Ok(b) => b,
                Err(why) => {
                    error!("{}", why);
                    return Ok(());
                }
            };

            // Verify SHA256 before touching disk.
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual_sha256 = format!("{:x}", hasher.finalize());

            if actual_sha256 != expected_sha256 {
                error!(
                    "Upgrade SHA256 mismatch — expected {} got {}. Aborting.",
                    expected_sha256, actual_sha256
                );
                return Ok(());
            }
            info!("SHA256 verified ({}…)", &actual_sha256[..12]);

            // Write to a temp file next to the current binary (same filesystem →
            // atomic rename). The .new suffix is cleaned up after self_replace.
            let current_exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    error!("Cannot determine current executable path: {}", e);
                    return Ok(());
                }
            };
            let tmp_path = current_exe.with_extension("new");

            if let Err(e) = tokio::fs::write(&tmp_path, &bytes).await {
                error!("Failed to write upgrade binary to {:?}: {}", tmp_path, e);
                return Ok(());
            }

            // Give the new binary the mode of the one it replaces, so the
            // upgrade keeps whatever the package installed, minus any
            // setuid/setgid bits. 0o700 only if that cannot be read: the agent
            // runs it as its own user.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = tokio::fs::metadata(&current_exe).await
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0o700);
                let _ = tokio::fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).await;
            }

            // Atomically replace the running binary on disk.
            if let Err(e) = self_replace::self_replace(&tmp_path) {
                error!("self_replace failed: {}", e);
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Ok(());
            }
            let _ = tokio::fs::remove_file(&tmp_path).await;

            info!("Binary replaced with v{}. Restarting...", version);

            // Restart: exec() replaces the current process image on Unix (systemd
            // detects the restart cleanly). On Windows we spawn a new process and exit.
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                let err = std::process::Command::new(&current_exe)
                    .args(std::env::args().skip(1))
                    .exec();
                // exec() only returns on error.
                error!("exec failed after upgrade: {}", err);
            }

            #[cfg(not(unix))]
            {
                let _ = std::process::Command::new(&current_exe)
                    .args(std::env::args().skip(1))
                    .spawn();
                std::process::exit(0);
            }
        }
        Some("NONE") | None => debug!("Heartbeat OK — no commands pending."),
        Some(unknown)       => warn!("Unknown command received from server: '{}'.", unknown),
    }

    // Fix scripts (1.1.0) — only ever from a reply signed by the pinned key.
    if *trust == Trust::Verified
        && let Some(list) = inner_json.get("fixes").and_then(|f| f.as_array())
    {
        run_fixes(config, identity, http_client, base_url, result_url, list).await;
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// try_previous_identity — send the heartbeat with the identity of namespace
// `prev_ns` (another server URL) and return the reply only when it proves the
// server is that identity's server: signed by its pinned key and answering
// this request. Anything else (unknown ID, another key, no answer) is None,
// and the agent registers as new, as for any new server.
// ─────────────────────────────────────────────────────────────────────────────
async fn try_previous_identity(
    http_client: &reqwest::Client,
    config:      &Config,
    sys:         &SystemInfo,
    send_url:    &str,
    base_url:    &str,
    nonce:       &str,
    prev_ns:     &str,
) -> Option<SignedResponse> {
    let prev = identity::load_in(identity_dir(), prev_ns).ok()?;
    let reply = match post_heartbeat(http_client, config, &prev, sys, send_url, base_url, nonce, true).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            info!("'{}' does not know this agent's previous identity; registering as a new system.", base_url);
            return None;
        }
        Err(e) => {
            debug!("Probe of '{}' with the previous identity failed: {}", base_url, e);
            return None;
        }
    };
    let pinned = tokio::fs::read_to_string(&prev.server_pub_path).await.ok();
    if check_trust(pinned.as_deref(), &reply) != Trust::Verified
        || check_binding(&reply.payload, nonce, prev.protocol_path.exists()).is_err()
    {
        info!("'{}' is not the server this agent was registered with; registering as a new system.", base_url);
        return None;
    }
    Some(reply)
}

// ─────────────────────────────────────────────────────────────────────────────
// Top-level heartbeat: orchestrates the four steps above. Kept small and
// readable as a flow; each step is testable in isolation.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn send_system_info(
    config:      &Config,
    http_client: &reqwest::Client,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut identity = load_or_create_identity(config)?;
    let sys          = collect_system_info();

    let base_url   = config.server.url.trim_end_matches('/').to_string();
    let send_url   = format!("{}/send",   base_url);
    let result_url = format!("{}/result", base_url);

    let mut nonce = new_nonce();

    // No ID for this URL: the URL may have changed while the server did not.
    // Use this cycle's heartbeat to ask with the previous identity first.
    let mut probed = None;
    if identity.current_id == "0"
        && let Some(prev_ns) = identity::previous(identity_dir(), &identity.namespace)
        && let Some(reply) = try_previous_identity(http_client, config, &sys, &send_url, &base_url, &nonce, &prev_ns).await
    {
        identity::adopt(identity_dir(), &prev_ns, &identity.namespace)?;
        identity = load_or_create_identity(config)?;
        info!(
            "Server '{}' is the server this agent knew under another URL (it signed with the pinned key). \
             Keeping Agent ID {} instead of registering again.",
            base_url, identity.current_id
        );
        probed = Some(reply);
    } else if identity.current_id == "0" {
        nonce = new_nonce();  // a probe may have spent the first one
    }

    let signed_res = match probed {
        Some(r) => r,
        None => match post_heartbeat(http_client, config, &identity, &sys, &send_url, &base_url, &nonce, false).await? {
            Some(r) => r,
            None    => return Ok(()),  // 404 reset or non-2xx — cycle ends here.
        },
    };

    let trust = verify_response(&identity, &signed_res, &base_url);
    if trust == Trust::Rejected {
        return Ok(());
    }

    // The reply must answer THIS request (design D3).
    match check_binding(&signed_res.payload, &nonce, identity.protocol_path.exists()) {
        Ok(speaks_protocol) => {
            // Remember, from a reply signed by the pinned key only, that this
            // server speaks protocol 1: from then on old-style replies are refused.
            if speaks_protocol && trust == Trust::Verified && !identity.protocol_path.exists() {
                let _ = tokio::fs::write(&identity.protocol_path, PROTOCOL.to_string()).await;
                info!("Server '{}' speaks agent protocol {}; replies are now bound to their request.", base_url, PROTOCOL);
            }
            // Remember, from a verified reply only, that this server vouches
            // for its proxies (R10), so the agent may ask it later.
            if trust == Trust::Verified {
                note_features(&identity.namespace, &signed_res.payload);
            }
        }
        Err(why) => {
            error!("SECURITY ALERT: reply from '{}' refused: {}.", base_url, why);
            return Ok(());
        }
    }

    dispatch_server_command(config, &identity, http_client, &result_url, &base_url, &signed_res.payload, &trust).await
}


// ============================================================
// THE SERVER VOUCHES FOR ITS PROXY (docs/design/1.2.0-scmproxy.md, R10)
// ============================================================

// The marker that this namespace's server vouches for its proxies: written
// from a verified reply listing "vouch" in `features` (servers from 1.2.2).
fn vouch_marker(namespace: &str) -> PathBuf {
    identity_dir().join(format!("server_{namespace}.vouch"))
}

// ─────────────────────────────────────────────────────────────────────────────
// note_features — record or clear the vouch marker from a verified reply.
// ─────────────────────────────────────────────────────────────────────────────
fn note_features(namespace: &str, reply: &serde_json::Value) {
    let vouches = reply.get("features").and_then(|f| f.as_array())
        .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("vouch")));
    let marker = vouch_marker(namespace);
    if vouches && !marker.exists() {
        let _ = fs::write(&marker, "1");
    } else if !vouches && marker.exists() {
        let _ = fs::remove_file(&marker);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// vouching_identity — the identity to probe with: this URL's, if registered
// with a pinned server key that vouches; else the previous URL's (the one the
// agent would keep, identity::previous), on the same terms. None: the agent
// cannot ask, and the certificate stays refused.
// ─────────────────────────────────────────────────────────────────────────────
fn vouching_identity(config: &Config) -> Option<Identity> {
    let ns = identity::url_namespace(&config.server.url);
    let usable = |id: &Identity| id.current_id != "0" && id.server_pub_path.exists() && vouch_marker(&id.namespace).exists();
    if let Ok(current) = identity::load_in(identity_dir(), &ns)
        && usable(&current)
    {
        return Some(current);
    }
    let prev = identity::previous(identity_dir(), &ns)?;
    identity::load_in(identity_dir(), &prev).ok().filter(usable)
}

// ─────────────────────────────────────────────────────────────────────────────
// vouch — ask the server, through the proxy at the configured URL, which
// certificate that proxy serves, and pin it if it is the one this connection
// saw. Ok(None): the agent cannot ask (no pin wanted, not https, no server
// key that vouches). Ok(Some(proxy name)): pinned. Err: refused, and why.
// The probe carries the agent ID, the time and a nonce, no system
// information; the reply must be signed by the pinned server key and repeat
// the nonce, so neither a stranger nor a replay can choose the pin.
// ─────────────────────────────────────────────────────────────────────────────
pub async fn vouch(config: &Config) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let base_url = config.server.url.trim().trim_end_matches('/').to_string();
    let host = crate::tlspin::url_host(&base_url);
    if config.server.pin_certificate.as_deref().is_some_and(|p| !p.trim().is_empty())
        || !base_url.starts_with("https://") || host.is_empty()
    {
        return Ok(None);
    }
    let Some(ident) = vouching_identity(config) else { return Ok(None) };
    let pinned_key = tokio::fs::read_to_string(&ident.server_pub_path).await?.trim().to_string();

    let nonce = new_nonce();
    let unsigned = UnsignedPayload {
        id: ident.current_id.clone(),
        organization: config.server.organization.clone(),
        hostname: String::new(), ver: String::new(), ip: String::new(),
        os: String::new(), arch: String::new(),
        timestamp: jiff::Timestamp::now().as_second().to_string(),
        public_key: None, enrollment_token: None,
        server_key: Some(pinned_key.clone()),
        protocol: Some(PROTOCOL),
        nonce: Some(nonce.clone()),
        sent_at_ms: Some(next_sent_at_ms()),
        role: None, agent_url: None, cert_sha256: None, upgrade_mode: None,
        probe: Some(true),
        cmd_enabled: None, ps_enabled: None,
        cpu_usage: None, mem_used_mb: None, mem_total_mb: None,
        disk_used_gb: None, disk_total_gb: None, uptime_secs: None,
        containers: None,
    };
    let signature = sign_payload(&unsigned, &ident.signing_key)?;
    let request = SignedRequest { payload: unsigned, signature };

    let (client, seen) = crate::tlspin::probe_client(std::time::Duration::from_secs(15))?;
    let response = client.post(format!("{base_url}/send")).json(&request).send().await?;
    if !response.status().is_success() {
        return Err(format!("the server did not answer the probe ({}: {})",
                           response.status(), server_error(response).await).into());
    }
    let reply: SignedResponse = response.json().await?;
    if check_trust(Some(&pinned_key), &reply) != Trust::Verified {
        error!("SECURITY ALERT: the answer about {}'s certificate is not signed by the pinned server key; refused.", host);
        return Err("the answer is not signed by the pinned server key".into());
    }
    check_binding(&reply.payload, &nonce, true).map_err(|why| format!("the answer was refused: {why}"))?;
    if reply.payload.get("command").and_then(|c| c.as_str()) != Some("VOUCH") {
        return Err("the server did not vouch (it answered with something else)".into());
    }
    let proxy = reply.payload.get("proxy").and_then(|p| p.as_str()).unwrap_or("").to_string();
    let Some(vouched) = reply.payload.get("proxy_cert_sha256").and_then(|f| f.as_str()) else {
        return Err(if proxy.is_empty() {
            format!("{host} is not an approved proxy of this server").into()
        } else {
            format!("the server does not know the certificate of proxy '{proxy}' yet (it reports it at its next check-in)").into()
        });
    };
    let vouched: String = vouched.chars().filter(|c| *c != ':').collect::<String>().to_ascii_uppercase();
    let saw = seen.lock().map_err(|_| "poisoned")?.clone().unwrap_or_default();
    if saw != vouched {
        error!("SECURITY ALERT: {} presented a certificate that is not the one the server vouches for \
                (proxy '{}'); refused. Something on this network may be impersonating the proxy.", host, proxy);
        return Err("the certificate is not the one the server vouches for".into());
    }
    crate::tlspin::save_vouched(identity_dir(), &host, &vouched)?;
    info!("The server vouched for the certificate of {} (proxy '{}'); pinned it.", host, proxy);
    Ok(Some(proxy))
}


#[cfg(test)]
mod tests {
    use super::*;

    // The fix for slow links: a download that takes longer than the agent's
    // 15-second request timeout still completes. Takes ~17 s to run.
    #[tokio::test]
    async fn an_upgrade_download_may_outlast_the_check_in_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = vec![b'x'; 17];
            s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            // One byte a second: 17 s in all.
            for b in body {
                s.write_all(&[b]).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
        // The agent's real client settings (main.rs), which installs the
        // TLS provider first, as main does.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build().unwrap();
        let got = download_upgrade(&client, &format!("http://{addr}/agents/x"), UPGRADE_DOWNLOAD_TIMEOUT).await;
        assert_eq!(got.map(|b| b.len()), Ok(17));
    }
}
