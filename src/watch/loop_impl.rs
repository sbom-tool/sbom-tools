//! Main watch loop orchestrator.
//!
//! Coordinates file monitoring, parsing, diffing, enrichment, and alerting.

use super::WatchError;
use super::alerts::{AlertSink, CraEventKind, CraStandardEvent, build_alert_sinks};
use super::config::WatchConfig;
use super::monitor::{FileChange, FileMonitor};
use super::state::{DiffSnapshot, MonitorStatus, WatchState, WatchSummary};
use crate::cli::{cra_catalogue, probe_cra_standards};
use crate::diff::DiffEngine;
use crate::model::NormalizedSbom;
use crate::reports::escape::{sanitize_line, sanitize_path};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Run the main watch loop.
///
/// Polls directories for SBOM file changes at `config.poll_interval` and
/// optionally re-enriches on `config.enrich_interval`. Returns only when
/// the process is interrupted or `exit_on_change` triggers.
///
/// Returns the process exit code: [`exit_codes::SUCCESS`] for a normal
/// shutdown (interrupt, dry-run) and [`exit_codes::CHANGES_DETECTED`] when
/// exiting because `--exit-on-change` observed a change — the change gate is
/// a verdict (exit 1), not a success.
///
/// [`exit_codes::SUCCESS`]: crate::pipeline::exit_codes::SUCCESS
/// [`exit_codes::CHANGES_DETECTED`]: crate::pipeline::exit_codes::CHANGES_DETECTED
pub fn run_watch_loop(config: &WatchConfig) -> anyhow::Result<i32> {
    use crate::pipeline::exit_codes;

    refuse_network_options_offline(config)?;

    let mut monitor = FileMonitor::new(config.watch_dirs.clone());
    let mut state = WatchState::new(config.max_snapshots);
    let mut sinks = build_alert_sinks(config)?;
    let engine = DiffEngine::new();

    let mut cra_status: HashMap<&'static str, String> = HashMap::new();
    let mut cra_last_probe: Option<Instant> = None;

    // Graceful shutdown flag
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop_flag = Arc::clone(&stop);
        ctrlc::set_handler(move || {
            stop_flag.store(true, Ordering::Relaxed);
        })
        .ok(); // Non-fatal if handler cannot be installed
    }

    // --- initial scan ---
    let initial = monitor.poll();
    if initial.is_empty() {
        return Err(WatchError::NoFilesFound.into());
    }

    for change in &initial {
        if let FileChange::Added(path) = change {
            process_initial(path, config, &mut state);
        }
    }

    log_watch_started(&state, &monitor, config);

    // Emit initial status
    emit_status(&state, &mut sinks);

    // CRA-standards baseline probe at startup (if enabled).
    if config.cra_standards_enabled {
        run_cra_standards_cycle(config, &mut cra_status, &mut cra_last_probe, &mut sinks);
    }

    // Dry-run mode: print discovered files and exit
    if config.dry_run {
        if !config.quiet {
            let healthy = state.count_status(MonitorStatus::Healthy);
            let errors = state.count_status(MonitorStatus::Error);
            eprintln!("Dry run complete: {healthy} SBOM(s) parsed successfully, {errors} error(s)");
            for (path, entry) in &state.sboms {
                let status = match entry.status {
                    MonitorStatus::Healthy => format!(
                        "OK ({} components, {} vulns, {} EOL)",
                        entry.component_count, entry.vuln_count, entry.eol_count
                    ),
                    MonitorStatus::Error => format!(
                        "ERROR: {}",
                        entry.last_error.as_deref().unwrap_or("unknown")
                    ),
                    _ => format!("{}", entry.status),
                };
                eprintln!("  {} — {}", sanitize_path(path), sanitize_line(&status));
            }
        }
        return Ok(exit_codes::SUCCESS);
    }

    // If exit_on_change and we already discovered files, we wait for _changes_
    // (initial discovery doesn't count).

    // --- main loop ---
    loop {
        // Graceful shutdown check
        if stop.load(Ordering::Relaxed) {
            if !config.quiet {
                eprintln!("Shutting down gracefully...");
            }
            emit_status(&state, &mut sinks);
            return Ok(exit_codes::SUCCESS);
        }

        std::thread::sleep(config.poll_interval);
        state.poll_count += 1;
        state.last_poll = Some(Instant::now());

        let changes = monitor.poll();

        // Debounce: if changes detected, wait briefly and re-poll to coalesce rapid writes
        let changes = if !changes.is_empty() && !config.debounce.is_zero() {
            std::thread::sleep(config.debounce);
            let mut merged = changes;
            let extra = monitor.poll();
            for change in extra {
                if !merged.contains(&change) {
                    merged.push(change);
                }
            }
            merged
        } else {
            changes
        };

        for change in &changes {
            match change {
                FileChange::Added(p) | FileChange::Modified(p) => {
                    state.total_changes += 1;
                    process_sbom_change(p, config, &mut state, &mut sinks, &engine);
                }
                FileChange::Removed(p) => {
                    state.mark_removed(p);
                    for sink in &mut sinks {
                        if let Err(e) = sink.on_sbom_removed(p) {
                            tracing::warn!("Alert sink error: {e}");
                        }
                    }
                }
            }
        }

        // Periodic re-enrichment
        let should_enrich = state
            .last_enrichment
            .is_none_or(|t| t.elapsed() >= config.enrich_interval);
        if should_enrich && config.enrichment.enabled {
            run_enrichment_cycle(config, &mut state, &mut sinks);
        }

        // Periodic CRA-standards drift check
        if config.cra_standards_enabled
            && cra_last_probe.is_none_or(|t| t.elapsed() >= config.cra_standards_interval)
        {
            run_cra_standards_cycle(config, &mut cra_status, &mut cra_last_probe, &mut sinks);
        }

        // Periodic status
        if !changes.is_empty() {
            emit_status(&state, &mut sinks);
        }

        // CI mode: exit after detecting a real change. The change gate maps
        // to exit code 1 (like diff --fail-on-change), not 0 — CI must be
        // able to distinguish "change seen" from "shut down cleanly".
        if config.exit_on_change && state.total_changes > 0 {
            if !config.quiet {
                eprintln!("Change detected, exiting (--exit-on-change)");
            }
            return Ok(exit_codes::CHANGES_DETECTED);
        }

        // Check stop flag again after processing
        if stop.load(Ordering::Relaxed) {
            if !config.quiet {
                eprintln!("Shutting down gracefully...");
            }
            emit_status(&state, &mut sinks);
            return Ok(exit_codes::SUCCESS);
        }
    }
}

/// Enrich an SBOM in place with OSV/KEV/EPSS/EOL/staleness/HuggingFace/VEX data
/// per the watch config.
///
/// `bypass_cache` forces fresh data (used by periodic enrichment cycles);
/// otherwise the configured cache behavior applies.
#[cfg(feature = "enrichment")]
fn enrich_watched_sbom(sbom: &mut NormalizedSbom, config: &WatchConfig, bypass_cache: bool) {
    let mut osv_config = crate::pipeline::build_enrichment_config(&config.enrichment);
    osv_config.bypass_cache = osv_config.bypass_cache || bypass_cache;
    crate::pipeline::enrich_sbom(sbom, &osv_config, true);

    if config.enrichment.enable_kev {
        let mut kev_config = crate::enrichment::KevClientConfig {
            cache_dir: config
                .enrichment
                .cache_dir
                .clone()
                .unwrap_or_else(crate::pipeline::dirs::kev_cache_dir),
            cache_ttl: std::time::Duration::from_secs(config.enrichment.cache_ttl_hours * 3600),
            bypass_cache,
            timeout: std::time::Duration::from_secs(config.enrichment.timeout_secs),
            ..Default::default()
        };
        if let Some(ref url) = config.enrichment.kev_url {
            kev_config.kev_url = url.clone();
        }
        crate::pipeline::enrich_kev(sbom, &kev_config, true);
    }

    if config.enrichment.enable_epss {
        let mut epss_config = crate::enrichment::EpssClientConfig {
            cache_dir: config
                .enrichment
                .cache_dir
                .clone()
                .unwrap_or_else(crate::pipeline::dirs::epss_cache_dir),
            cache_ttl: std::time::Duration::from_secs(config.enrichment.cache_ttl_hours * 3600),
            bypass_cache,
            timeout: std::time::Duration::from_secs(config.enrichment.timeout_secs),
            ..Default::default()
        };
        if let Some(ref url) = config.enrichment.epss_url {
            epss_config.epss_url = url.clone();
        }
        crate::pipeline::enrich_epss(sbom, &epss_config, true);
    }

    if config.enrichment.enable_eol {
        let eol_config = crate::enrichment::EolClientConfig {
            cache_dir: config
                .enrichment
                .cache_dir
                .clone()
                .unwrap_or_else(crate::pipeline::dirs::eol_cache_dir),
            cache_ttl: std::time::Duration::from_secs(config.enrichment.cache_ttl_hours * 3600),
            bypass_cache,
            timeout: std::time::Duration::from_secs(config.enrichment.timeout_secs),
            ..Default::default()
        };
        crate::pipeline::enrich_eol(sbom, &eol_config, true);
    }

    if config.enrichment.enable_staleness {
        let staleness_config = crate::enrichment::RegistryConfig {
            cache_dir: config
                .enrichment
                .cache_dir
                .clone()
                .unwrap_or_else(crate::pipeline::dirs::staleness_cache_dir),
            cache_ttl: std::time::Duration::from_secs(config.enrichment.cache_ttl_hours * 3600),
            bypass_cache,
            timeout: std::time::Duration::from_secs(config.enrichment.timeout_secs),
            ..Default::default()
        };
        crate::pipeline::enrich_staleness(sbom, &staleness_config, true);
    }

    if config.enrichment.enable_huggingface {
        let mut hf_config = crate::enrichment::HuggingFaceConfig {
            cache_dir: config
                .enrichment
                .cache_dir
                .clone()
                .unwrap_or_else(crate::pipeline::dirs::huggingface_cache_dir),
            cache_ttl: std::time::Duration::from_secs(config.enrichment.cache_ttl_hours * 3600),
            bypass_cache,
            timeout: std::time::Duration::from_secs(config.enrichment.timeout_secs),
            ..Default::default()
        };
        if let Some(ref url) = config.enrichment.huggingface_url {
            hf_config.api_url = url.clone();
        }
        crate::pipeline::enrich_huggingface(sbom, &hf_config, true);
    }

    if !config.enrichment.vex_paths.is_empty() {
        crate::pipeline::enrich_vex(sbom, &config.enrichment.vex_paths, true);
    }
}

/// Parse and record the initial state of a discovered SBOM (no diff).
///
/// When enrichment is enabled, also enriches the SBOM with vulnerability/EOL/VEX
/// data so the initial state reflects the full picture.
#[allow(unused_variables)]
fn process_initial(path: &Path, config: &WatchConfig, state: &mut WatchState) {
    let entry = state.get_or_insert(path);
    entry.status = MonitorStatus::Updating;

    match crate::pipeline::parse_sbom_with_context(path, true) {
        Ok(parsed) => {
            #[cfg_attr(not(feature = "enrichment"), allow(unused_mut))]
            let mut sbom = parsed.into_sbom();

            // Enrich on initial scan when enrichment is configured
            #[cfg(feature = "enrichment")]
            if config.enrichment.enabled {
                enrich_watched_sbom(&mut sbom, config, false);
                entry.last_enriched = Some(Instant::now());
            }

            entry.component_count = sbom.component_count();
            entry.vuln_count = count_vulns(&sbom);
            entry.eol_count = count_eol(&sbom);
            entry.current_sbom = Some(sbom);
            entry.last_parsed = Some(Instant::now());
            entry.status = MonitorStatus::Healthy;
            entry.last_error = None;
        }
        Err(e) => {
            tracing::warn!(
                "Failed to parse {}: {}",
                sanitize_path(path),
                sanitize_line(&e.to_string())
            );
            entry.status = MonitorStatus::Error;
            entry.last_error = Some(e.to_string());
        }
    }
}

/// Handle a new or modified SBOM file: parse, diff against previous, alert.
///
/// When enrichment is enabled, the re-parsed SBOM is enriched before diffing;
/// otherwise every file touch would report all previously enriched
/// vulnerabilities as resolved.
#[allow(unused_variables)]
fn process_sbom_change(
    path: &Path,
    config: &WatchConfig,
    state: &mut WatchState,
    sinks: &mut [Box<dyn AlertSink>],
    engine: &DiffEngine,
) {
    let entry = state.get_or_insert(path);
    entry.status = MonitorStatus::Updating;

    let previous_sbom = entry.current_sbom.take();

    match crate::pipeline::parse_sbom_with_context(path, true) {
        Ok(parsed) => {
            #[cfg_attr(not(feature = "enrichment"), allow(unused_mut))]
            let mut new_sbom = parsed.into_sbom();

            #[cfg(feature = "enrichment")]
            if config.enrichment.enabled {
                enrich_watched_sbom(&mut new_sbom, config, false);
                entry.last_enriched = Some(Instant::now());
            }

            entry.component_count = new_sbom.component_count();
            entry.vuln_count = count_vulns(&new_sbom);
            entry.eol_count = count_eol(&new_sbom);
            entry.last_parsed = Some(Instant::now());
            entry.status = MonitorStatus::Healthy;
            entry.last_error = None;

            // Diff against previous snapshot
            let snapshot = if let Some(ref old) = previous_sbom {
                build_diff_snapshot(old, &new_sbom, engine)
            } else {
                // First time seeing this file (added) — summarize as "all added"
                DiffSnapshot {
                    timestamp: jiff::Timestamp::now(),
                    components_added: new_sbom.component_count(),
                    components_removed: 0,
                    components_modified: 0,
                    new_vulns: new_sbom
                        .components
                        .values()
                        .flat_map(|c| c.vulnerabilities.iter().map(|v| v.id.clone()))
                        .collect(),
                    resolved_vulns: vec![],
                    new_kev: new_sbom
                        .components
                        .values()
                        .flat_map(|c| {
                            c.vulnerabilities
                                .iter()
                                .filter(|v| v.is_kev)
                                .map(|v| v.id.clone())
                        })
                        .collect(),
                    new_eol: new_sbom
                        .components
                        .values()
                        .filter(|c| c.eol.is_some())
                        .map(|c| c.name.clone())
                        .collect(),
                    crypto_changes: vec![],
                    crypto_downgrades: vec![],
                }
            };

            // Fire alerts
            if snapshot.has_changes() {
                for sink in sinks.iter_mut() {
                    if let Err(e) = sink.on_change(path, &snapshot) {
                        tracing::warn!("Alert sink error: {e}");
                    }
                }
            }

            // Record snapshot in history
            let path_buf = path.to_path_buf();
            entry.current_sbom = Some(new_sbom);
            // Need to drop the mutable borrow of entry before calling record_snapshot
            state.record_snapshot(&path_buf, snapshot);
        }
        Err(e) => {
            tracing::warn!(
                "Failed to parse {}: {}",
                sanitize_path(path),
                sanitize_line(&e.to_string())
            );
            entry.status = MonitorStatus::Error;
            entry.last_error = Some(e.to_string());
            // Restore previous SBOM so we can diff again next time
            entry.current_sbom = previous_sbom;
        }
    }
}

/// Build a [`DiffSnapshot`] by diffing two SBOMs.
fn build_diff_snapshot(
    old: &NormalizedSbom,
    new: &NormalizedSbom,
    engine: &DiffEngine,
) -> DiffSnapshot {
    match engine.diff(old, new) {
        Ok(result) => {
            let new_vulns: Vec<String> = result
                .vulnerabilities
                .introduced
                .iter()
                .map(|v| v.id.clone())
                .collect();
            let resolved_vulns: Vec<String> = result
                .vulnerabilities
                .resolved
                .iter()
                .map(|v| v.id.clone())
                .collect();
            // KEV-transition signal: introduced vulnerabilities flagged as
            // actively exploited in CISA's KEV catalog.
            let new_kev: Vec<String> = result
                .vulnerabilities
                .introduced
                .iter()
                .filter(|v| v.is_kev)
                .map(|v| v.id.clone())
                .collect();

            // Detect newly EOL components (in new but not old)
            let old_eol: std::collections::HashSet<&str> = old
                .components
                .values()
                .filter(|c| c.eol.is_some())
                .map(|c| c.name.as_str())
                .collect();
            let new_eol: Vec<String> = new
                .components
                .values()
                .filter(|c| c.eol.is_some() && !old_eol.contains(c.name.as_str()))
                .map(|c| c.name.clone())
                .collect();

            // Detect crypto-specific changes
            let mut crypto_changes = Vec::new();
            let mut crypto_downgrades = Vec::new();
            for mc in &result.components.modified {
                for fc in &mc.field_changes {
                    if fc.field.starts_with("crypto_") {
                        let old = fc.old_value.as_deref().unwrap_or("?");
                        let new = fc.new_value.as_deref().unwrap_or("?");
                        let label = format!("{}: {} ({old} → {new})", mc.name, fc.field);
                        if fc.field == "crypto_downgrade" {
                            crypto_downgrades.push(label);
                        } else {
                            crypto_changes.push(label);
                        }
                    }
                }
            }

            DiffSnapshot {
                timestamp: jiff::Timestamp::now(),
                components_added: result.components.added.len(),
                components_removed: result.components.removed.len(),
                components_modified: result
                    .components
                    .modified
                    .iter()
                    .filter(|c| c.change_type != crate::diff::ChangeType::Unchanged)
                    .count(),
                new_vulns,
                resolved_vulns,
                new_kev,
                new_eol,
                crypto_changes,
                crypto_downgrades,
            }
        }
        Err(e) => {
            tracing::warn!("Diff failed: {e}");
            DiffSnapshot {
                timestamp: jiff::Timestamp::now(),
                components_added: 0,
                components_removed: 0,
                components_modified: 0,
                new_vulns: vec![],
                resolved_vulns: vec![],
                new_kev: vec![],
                new_eol: vec![],
                crypto_changes: vec![],
                crypto_downgrades: vec![],
            }
        }
    }
}

/// Re-enrich all healthy SBOMs and fire alerts for any newly discovered vulns.
#[allow(unused_variables)]
fn run_enrichment_cycle(
    config: &WatchConfig,
    state: &mut WatchState,
    sinks: &mut [Box<dyn AlertSink>],
) {
    state.last_enrichment = Some(Instant::now());

    #[cfg(feature = "enrichment")]
    {
        let paths: Vec<_> = state
            .sboms
            .iter()
            .filter(|(_, s)| s.status == MonitorStatus::Healthy && s.current_sbom.is_some())
            .map(|(p, _)| p.clone())
            .collect();

        for path in paths {
            let entry = match state.sboms.get_mut(&path) {
                Some(e) => e,
                None => continue,
            };

            let sbom = match entry.current_sbom.as_mut() {
                Some(s) => s,
                None => continue,
            };

            let known_before = KnownVulns::of(sbom);

            // Bypass caches so enrichment cycles see fresh data
            enrich_watched_sbom(sbom, config, true);

            entry.last_enriched = Some(Instant::now());
            entry.vuln_count = count_vulns(sbom);
            entry.eol_count = count_eol(sbom);

            // Detect newly discovered vulns
            let new_vuln_ids = known_before.newly_discovered(sbom);

            if !new_vuln_ids.is_empty() {
                for sink in sinks.iter_mut() {
                    if let Err(e) = sink.on_new_vulns(&path, &new_vuln_ids) {
                        tracing::warn!("Alert sink error: {e}");
                    }
                }
            }
        }
    }

    if !config.quiet {
        tracing::info!("Enrichment cycle complete");
    }
}

/// The vulnerabilities each component of an SBOM carried before an
/// enrichment pass, by every identifier they were known by.
#[cfg(feature = "enrichment")]
struct KnownVulns {
    by_component: HashMap<crate::model::CanonicalId, std::collections::HashSet<String>>,
}

#[cfg(feature = "enrichment")]
impl KnownVulns {
    fn identifier(identifier: &str) -> String {
        identifier.trim().to_ascii_uppercase()
    }

    fn of(sbom: &NormalizedSbom) -> Self {
        Self {
            by_component: sbom
                .components
                .iter()
                .map(|(id, component)| {
                    let known = component
                        .vulnerabilities
                        .iter()
                        .flat_map(|vuln| vuln.identifiers().map(Self::identifier))
                        .collect();
                    (id.clone(), known)
                })
                .collect(),
        }
    }

    /// The ids of the vulnerabilities some component of `sbom` carries now
    /// and did not carry before, each once, sorted.
    ///
    /// The comparison is per component, the same rule the diff uses for
    /// "introduced": a CVE the SBOM already had on one component is still a
    /// discovery when enrichment finds it on another. A vulnerability the
    /// component already carried under another of its identifiers is not.
    fn newly_discovered(&self, sbom: &NormalizedSbom) -> Vec<String> {
        let mut discovered = std::collections::BTreeSet::new();
        for (id, component) in &sbom.components {
            let known = self.by_component.get(id);
            for vuln in &component.vulnerabilities {
                let was_known = known.is_some_and(|known| {
                    vuln.identifiers()
                        .any(|identifier| known.contains(&Self::identifier(identifier)))
                });
                if !was_known {
                    discovered.insert(vuln.id.clone());
                }
            }
        }
        discovered.into_iter().collect()
    }
}

/// Emit a status summary to all sinks.
fn emit_status(state: &WatchState, sinks: &mut [Box<dyn AlertSink>]) {
    let summary = WatchSummary {
        tracked_count: state.sboms.len(),
        healthy_count: state.count_status(MonitorStatus::Healthy),
        error_count: state.count_status(MonitorStatus::Error),
        total_vulns: state.total_vulns(),
        total_changes: state.total_changes,
        uptime_secs: state.started_at.elapsed().as_secs(),
    };
    for sink in sinks.iter_mut() {
        if let Err(e) = sink.on_status(&summary) {
            tracing::warn!("Alert sink error: {e}");
        }
    }
}

fn log_watch_started(state: &WatchState, monitor: &FileMonitor, config: &WatchConfig) {
    if config.quiet {
        return;
    }
    let healthy = state.count_status(MonitorStatus::Healthy);
    let errors = state.count_status(MonitorStatus::Error);
    let total = monitor.tracked_count();
    eprintln!(
        "Watching {} SBOM file(s) across {} dir(s) (poll: {:?}, enrich: {:?})",
        total,
        config.watch_dirs.len(),
        config.poll_interval,
        config.enrich_interval,
    );
    if errors > 0 {
        eprintln!("  {healthy} healthy, {errors} with errors");
    }
}

fn count_vulns(sbom: &NormalizedSbom) -> usize {
    sbom.components
        .values()
        .map(|c| c.vulnerabilities.len())
        .sum()
}

fn count_eol(sbom: &NormalizedSbom) -> usize {
    sbom.components.values().filter(|c| c.eol.is_some()).count()
}

#[cfg(all(test, feature = "enrichment"))]
mod tests {
    use super::*;
    use crate::config::{EnrichmentConfig, OutputConfig};
    use crate::model::{Component, ComponentType, MlModelInfo};
    use httpmock::prelude::*;
    use std::time::Duration;

    fn watched_sbom(components: &[(&str, &[&str])]) -> NormalizedSbom {
        use crate::model::{VulnerabilityRef, VulnerabilitySource};
        let mut sbom = NormalizedSbom::default();
        for (name, vulnerabilities) in components {
            let mut component = Component::new((*name).to_string(), format!("{name}@1.0.0"));
            for id in *vulnerabilities {
                component.vulnerabilities.push(VulnerabilityRef::new(
                    (*id).to_string(),
                    VulnerabilitySource::Osv,
                ));
            }
            sbom.add_component(component);
        }
        sbom
    }

    /// An enrichment pass reports a CVE on a second component. The SBOM
    /// already had that CVE on the first, so the old SBOM-wide check raised
    /// no alert for a newly vulnerable component.
    #[test]
    fn a_known_cve_found_on_another_component_is_newly_discovered() {
        let before = watched_sbom(&[("lodash", &["CVE-2021-23337"]), ("lodash-es", &[])]);
        let after = watched_sbom(&[
            ("lodash", &["CVE-2021-23337"]),
            ("lodash-es", &["CVE-2021-23337"]),
        ]);
        assert_eq!(
            KnownVulns::of(&before).newly_discovered(&after),
            ["CVE-2021-23337"]
        );
    }

    #[test]
    fn nothing_is_newly_discovered_when_enrichment_changes_nothing() {
        let sbom = watched_sbom(&[("lodash", &["CVE-2021-23337"]), ("express", &[])]);
        assert!(KnownVulns::of(&sbom).newly_discovered(&sbom).is_empty());
    }

    /// One id per alert, however many components gained it, in a fixed order.
    #[test]
    fn newly_discovered_ids_are_distinct_and_sorted() {
        let before = watched_sbom(&[("a", &[]), ("b", &[]), ("c", &[])]);
        let after = watched_sbom(&[
            ("a", &["CVE-2024-0002"]),
            ("b", &["CVE-2024-0002", "CVE-2024-0001"]),
            ("c", &[]),
        ]);
        assert_eq!(
            KnownVulns::of(&before).newly_discovered(&after),
            ["CVE-2024-0001", "CVE-2024-0002"]
        );
    }

    /// OSV refiling a CVE under its GHSA id, with the CVE as an alias, is
    /// not a discovery.
    #[test]
    fn a_vulnerability_now_named_by_an_alias_is_not_newly_discovered() {
        let before = watched_sbom(&[("lodash", &["CVE-2021-23337"])]);
        let mut after = watched_sbom(&[("lodash", &["GHSA-35jh-r3h4-6jhm"])]);
        for component in after.components.values_mut() {
            component.vulnerabilities[0].add_alias("CVE-2021-23337");
        }
        assert!(KnownVulns::of(&before).newly_discovered(&after).is_empty());
    }

    fn hf_model_body() -> serde_json::Value {
        serde_json::json!({
            "id": "google-bert/bert-base-uncased",
            "pipeline_tag": "fill-mask",
            "lastModified": "2020-02-19T11:06:12.000Z",
            "license": "apache-2.0",
            "siblings": [
                { "rfilename": "model.safetensors", "lfs": { "sha256": "AAAA1111", "size": 1 } }
            ]
        })
    }

    fn watch_config(enrichment: EnrichmentConfig) -> WatchConfig {
        WatchConfig {
            watch_dirs: vec![],
            poll_interval: Duration::from_secs(1),
            enrich_interval: Duration::from_secs(1),
            debounce: Duration::ZERO,
            output: OutputConfig::default(),
            enrichment,
            webhook_url: None,
            exit_on_change: false,
            max_snapshots: 10,
            quiet: true,
            dry_run: false,
            cra_standards_enabled: false,
            cra_standards_interval: Duration::from_secs(1),
            cra_standards_timeout: Duration::from_secs(1),
        }
    }

    /// Regression: `watch --huggingface` (enable_huggingface) was accepted but
    /// `enrich_watched_sbom` had no HuggingFace dispatch, so ML-model weight
    /// hashes were never injected during watch cycles. With the HF block added,
    /// the mocked Hub IS queried and the sha256 weight hash lands on the model.
    #[test]
    fn enrich_watched_sbom_runs_huggingface() {
        let server = MockServer::start();
        let cache_dir = tempfile::tempdir().unwrap();

        let hf_mock = server.mock(|when, then| {
            when.method(GET)
                .path("/api/models/google-bert/bert-base-uncased");
            then.status(200).json_body(hf_model_body());
        });

        let mut model = Component::new("bert-base-uncased".to_string(), "ml-1".to_string())
            .with_purl("pkg:huggingface/google-bert/bert-base-uncased@1.0.0".to_string())
            .with_version("1.0.0".to_string());
        model.component_type = ComponentType::MachineLearningModel;
        model.ml_model = Some(MlModelInfo::default());

        let mut sbom = NormalizedSbom::default();
        sbom.add_component(model);

        let enrichment = EnrichmentConfig::default()
            .with_huggingface()
            .with_huggingface_url(server.base_url())
            .with_cache_dir(cache_dir.path().to_path_buf());
        let config = watch_config(enrichment);

        // bypass_cache=true so the mock is hit deterministically.
        enrich_watched_sbom(&mut sbom, &config, true);

        hf_mock.assert();
        let enriched = sbom
            .components
            .values()
            .find(|c| c.name == "bert-base-uncased")
            .expect("model present");
        let hashes: Vec<&str> = enriched.hashes.iter().map(|h| h.value.as_str()).collect();
        assert!(
            hashes.contains(&"aaaa1111"),
            "watch HF enrichment must inject the sha256 weight hash; got {hashes:?}"
        );
    }
}

/// Offline mode means no network call. The webhook and the standards probe
/// exist to make one, so a watch asked for both is refused before it scans
/// anything: a watch that ran on without its alerts would look healthy and
/// tell nobody.
fn refuse_network_options_offline(config: &WatchConfig) -> Result<(), WatchError> {
    #[cfg(feature = "enrichment")]
    if config.enrichment.offline || crate::enrichment::source::is_offline() {
        if config.webhook_url.is_some() {
            return Err(WatchError::NetworkOptionOffline {
                option: "--webhook",
                does: "posts each alert to a URL",
            });
        }
        if config.cra_standards_enabled {
            return Err(WatchError::NetworkOptionOffline {
                option: "--cra-standards",
                does: "requests the URL of each tracked standard",
            });
        }
    }
    #[cfg(not(feature = "enrichment"))]
    let _ = config;
    Ok(())
}

/// Probe the curated CRA-standards catalogue and emit
/// [`CraStandardEvent`] alerts for new entries (`InitialBaseline`) and
/// status drift (`StatusChanged`). Mutates `last_status` so the next
/// tick can compare. No-op when no entries are available.
fn run_cra_standards_cycle(
    config: &WatchConfig,
    last_status: &mut HashMap<&'static str, String>,
    last_probe: &mut Option<Instant>,
    sinks: &mut [Box<dyn AlertSink>],
) {
    *last_probe = Some(Instant::now());
    let catalogue = cra_catalogue();
    if catalogue.is_empty() {
        return;
    }
    let probes = probe_cra_standards(catalogue, config.cra_standards_timeout);
    for probe in probes {
        let entry = catalogue.iter().find(|e| e.id == probe.id);
        let Some(entry) = entry else { continue };
        let kind = match last_status.get(probe.id) {
            None => CraEventKind::InitialBaseline {
                status: probe.status.clone(),
            },
            Some(prev) if prev == &probe.status => continue,
            Some(prev) => CraEventKind::StatusChanged {
                from: prev.clone(),
                to: probe.status.clone(),
            },
        };
        last_status.insert(probe.id, probe.status.clone());
        let event = CraStandardEvent {
            id: entry.id,
            title: entry.title,
            url: entry.url,
            kind,
        };
        for sink in sinks.iter_mut() {
            if let Err(e) = sink.on_cra_standard(&event) {
                tracing::warn!("Alert sink error: {e}");
            }
        }
    }
}
