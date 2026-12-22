//! Main watch loop orchestrator.
//!
//! Coordinates file monitoring, parsing, diffing, enrichment, and alerting.

use super::WatchError;
use super::alerts::{AlertSink, CraEventKind, CraStandardEvent, build_alert_sinks};
use super::config::WatchConfig;
use super::monitor::{FileChange, FileMonitor};
use super::state::{DiffSnapshot, MonitorStatus, WatchState, WatchSummary};
use super::stop::StopRequest;
use crate::cli::{cra_catalogue, gates, probe_cra_standards};
use crate::diff::DiffEngine;
use crate::model::NormalizedSbom;
use crate::reports::escape::{sanitize_line, sanitize_path};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Run the main watch loop.
///
/// Polls directories for SBOM file changes at `config.poll_interval` and
/// optionally re-enriches on `config.enrich_interval`. Returns only when
/// the process is interrupted or `exit_on_change` triggers.
///
/// Ctrl-C stops the watch when the file it is working on is done, whatever
/// the interval. A second Ctrl-C ends the process at once, with exit code
/// 130.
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

    // Without a pause between two polls the loop used a whole processor core.
    if config.poll_interval.is_zero() {
        return Err(WatchError::ZeroInterval.into());
    }

    // A build without the `enrichment` feature runs no source. Say so before
    // the first scan, as every command does: a watch that went on in silence
    // would look as if its lookups had found nothing.
    #[cfg(not(feature = "enrichment"))]
    crate::cli::warn_enrichment_unavailable(&crate::pipeline::enrich_sbom_full(
        &mut NormalizedSbom::default(),
        &config.enrichment,
        true,
    ));

    let mut monitor = FileMonitor::new(config.watch_dirs.clone());
    let mut state = WatchState::new(config.max_snapshots);
    let mut sinks = build_alert_sinks(config)?;
    let engine = DiffEngine::new();

    let mut cra_status: HashMap<&'static str, String> = HashMap::new();
    let mut cra_last_probe: Option<Instant> = None;

    let mut stop = StopRequest::on_ctrl_c();

    // --- initial scan ---
    let initial = monitor.poll();
    if initial.is_empty() {
        return Err(WatchError::NoFilesFound.into());
    }

    for change in &initial {
        if stop.requested() {
            return Ok(shut_down(&state, &mut sinks, config));
        }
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
        if stop.wait(config.poll_interval) {
            return Ok(shut_down(&state, &mut sinks, config));
        }
        state.poll_count += 1;
        state.last_poll = Some(Instant::now());

        let changes = monitor.poll();

        // Debounce: if changes detected, wait briefly and re-poll to coalesce rapid writes.
        // A stop cuts the wait short, and the changes are still reported.
        let changes = if !changes.is_empty() && !config.debounce.is_zero() {
            stop.wait(config.debounce);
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

        // A changed file that could not be read as an SBOM, and why.
        let mut unreadable: Option<(PathBuf, String)> = None;
        for change in &changes {
            match change {
                FileChange::Added(p) | FileChange::Modified(p) => {
                    state.total_changes += 1;
                    if let Err(reason) =
                        process_sbom_change(p, config, &mut state, &mut sinks, &engine)
                    {
                        unreadable.get_or_insert((p.clone(), reason));
                    }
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
        if should_enrich && config.enrichment.any_source() {
            run_enrichment_cycle(config, &mut state, &mut sinks, &mut stop);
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

        // CI mode: a changed file that is not an SBOM is not the change the
        // watch waits for. Ending with exit 1 would say a new SBOM was seen,
        // when nothing was compared and no alert was sent: it is an error
        // (exit 3), as it is for every command that is given such a file.
        if config.exit_on_change
            && let Some((path, reason)) = unreadable
        {
            anyhow::bail!(
                "{} changed and cannot be read as an SBOM, so --exit-on-change has no change \
                 to report: {}",
                sanitize_path(&path),
                sanitize_line(&reason)
            );
        }

        // CI mode: exit after detecting a real change. The change gate maps
        // to exit code 1 (like diff --fail-on-change), not 0 — CI must be
        // able to distinguish "change seen" from "shut down cleanly".
        if config.exit_on_change {
            let changed: BTreeSet<&PathBuf> = changes
                .iter()
                .filter_map(|change| match change {
                    FileChange::Added(path) | FileChange::Modified(path) => Some(path),
                    FileChange::Removed(_) => None,
                })
                .collect();
            if !changed.is_empty() {
                gates::say(
                    "Change gate",
                    &format!(
                        "{} (--exit-on-change){}",
                        gates::plural(changed.len(), "SBOM changed", "SBOMs changed"),
                        gates::named(changed.iter().map(|path| path.display().to_string()))
                    ),
                );
                return Ok(exit_codes::CHANGES_DETECTED);
            }
        }
    }
}

/// End a watch that was asked to stop: a clean end, so the exit code is 0.
fn shut_down(state: &WatchState, sinks: &mut [Box<dyn AlertSink>], config: &WatchConfig) -> i32 {
    if !config.quiet {
        eprintln!("Shutting down gracefully...");
    }
    emit_status(state, sinks);
    crate::pipeline::exit_codes::SUCCESS
}

/// Enrich an SBOM in place with every source the watch configuration asks
/// for, the way every command does ([`crate::pipeline::enrich_sbom_full`]).
///
/// `bypass_cache` forces fresh data from every source (used by periodic
/// enrichment cycles); otherwise the configured cache behavior applies.
#[cfg(feature = "enrichment")]
fn enrich_watched_sbom(sbom: &mut NormalizedSbom, config: &WatchConfig, bypass_cache: bool) {
    let mut enrichment = config.enrichment.clone();
    enrichment.bypass_cache |= bypass_cache;
    // Quiet: a watch reports through its alert sinks. A source that fails
    // still says why on stderr.
    crate::pipeline::enrich_sbom_full(sbom, &enrichment, true);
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

            // Enrich on initial scan when a source is configured: any of
            // them, not only OSV.
            #[cfg(feature = "enrichment")]
            if config.enrichment.any_source() {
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
///
/// `Err` when the file cannot be read as an SBOM, with the reason: nothing
/// was compared and no alert was sent, and the previous SBOM is kept.
#[allow(unused_variables)]
fn process_sbom_change(
    path: &Path,
    config: &WatchConfig,
    state: &mut WatchState,
    sinks: &mut [Box<dyn AlertSink>],
    engine: &DiffEngine,
) -> Result<(), String> {
    let entry = state.get_or_insert(path);
    entry.status = MonitorStatus::Updating;

    let previous_sbom = entry.current_sbom.take();

    match crate::pipeline::parse_sbom_with_context(path, true) {
        Ok(parsed) => {
            #[cfg_attr(not(feature = "enrichment"), allow(unused_mut))]
            let mut new_sbom = parsed.into_sbom();

            #[cfg(feature = "enrichment")]
            if config.enrichment.any_source() {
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
            Ok(())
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
            // What is wrong with the file; the caller names the file.
            Err(e.root_cause().to_string())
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
    stop: &mut StopRequest,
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
            if stop.requested() {
                return;
            }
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

    /// `watch --vex doc` without `--enrich-vulns` did not apply the document:
    /// the watch ran every source, or none, on the OSV switch alone.
    #[test]
    fn a_vex_document_is_applied_without_osv_enrichment() {
        let enrichment = EnrichmentConfig::default()
            .with_vex_paths(vec!["tests/fixtures/vex/openvex-sample.json".into()]);
        let config = watch_config(enrichment);
        let mut state = WatchState::new(10);
        let path = Path::new("tests/fixtures/demo-old.cdx.json");

        process_initial(path, &config, &mut state);

        let sbom = state.sboms[path]
            .current_sbom
            .as_ref()
            .expect("the SBOM was parsed");
        let statuses: Vec<_> = sbom
            .components
            .values()
            .flat_map(|component| &component.vulnerabilities)
            .filter(|vulnerability| vulnerability.id == "CVE-2021-23337")
            .map(|vulnerability| {
                vulnerability
                    .vex_status
                    .as_ref()
                    .map(|vex| vex.status.clone())
            })
            .collect();
        assert_eq!(
            statuses,
            [Some(crate::model::VexState::NotAffected)],
            "the document says the SBOM's lodash is not affected"
        );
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
        model.ml_model = Some(Box::new(MlModelInfo::default()));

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
