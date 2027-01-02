//! Multi-SBOM command handlers.
//!
//! Implements the `diff-multi`, `timeline`, and `matrix` subcommands.
//! Uses the pipeline module for parsing and enrichment (shared with `diff`).

use super::gates::{PairDirection, judge_diffs};
use crate::config::{
    GraphAwareDiffConfig, MatchingRulesPathConfig, MatrixConfig, MultiDiffConfig, TimelineConfig,
};
use crate::diff::MultiDiffEngine;
use crate::matching::FuzzyMatchConfig;
use crate::model::NormalizedSbom;
use crate::pipeline::{
    OutputTarget, apply_post_diff_filters, auto_detect_format, enrich_sbom_full, enrich_sboms,
    graph_diff_config_from, parse_sbom_with_context, validate_post_diff_filters, write_output,
};
use crate::reports::{ReportFormat, to_json_with_tool};
#[cfg(feature = "tui")]
use crate::tui::{App, run_tui};
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

/// The formats `diff-multi`, `timeline` and `matrix` render. A build without
/// the `tui` feature has no `tui`.
pub const MULTI_OUTPUT_FORMATS: &[ReportFormat] = &[
    ReportFormat::Auto,
    #[cfg(feature = "tui")]
    ReportFormat::Tui,
    ReportFormat::Json,
];

/// How a multi-SBOM command should emit its result.
enum MultiOutput {
    /// Launch the interactive TUI.
    #[cfg(feature = "tui")]
    Tui,
    /// Serialize to pretty JSON and write to the resolved target.
    Json(OutputTarget),
}

/// Resolve and validate the output mode for the multi-SBOM command `command`.
///
/// Multi-SBOM results only have two real renderers: the interactive TUI and
/// pretty JSON. `auto` resolves to TUI on a terminal and JSON when piped/redirected.
/// Any other explicitly requested format (summary, table, markdown, sarif, …) has
/// no multi-SBOM renderer, so it is rejected with a clear error rather than
/// silently emitting JSON.
fn resolve_multi_output(
    command: &str,
    output: &crate::config::OutputConfig,
) -> Result<MultiOutput> {
    super::ensure_output_format_supported(command, output.format, MULTI_OUTPUT_FORMATS)?;
    let target = OutputTarget::from_option(output.file.clone());
    // Off a terminal, `auto` is the summary of a single diff. There is none
    // of several, so it is JSON here.
    Ok(match auto_detect_format(output.format, &target) {
        #[cfg(feature = "tui")]
        ReportFormat::Tui => MultiOutput::Tui,
        _ => MultiOutput::Json(target),
    })
}

/// Build a `MultiDiffEngine` with graph diffing and matching rules wired in
/// from CLI configuration.
fn build_multi_engine(
    fuzzy_config: FuzzyMatchConfig,
    include_unchanged: bool,
    graph: &GraphAwareDiffConfig,
    rules: &MatchingRulesPathConfig,
    ecosystem_rules: &crate::config::EcosystemRulesConfig,
) -> Result<MultiDiffEngine> {
    let mut engine = MultiDiffEngine::new()
        .with_fuzzy_config(fuzzy_config)
        .include_unchanged(include_unchanged);
    if graph.enabled {
        engine = engine.with_graph_diff(graph_diff_config_from(graph));
    }
    if let Some(loaded) = crate::pipeline::load_matching_rules(rules)? {
        engine = engine.with_matching_rules(loaded.into_config());
    }
    if let Some(loaded) = crate::pipeline::load_ecosystem_rules(ecosystem_rules)? {
        engine = engine.with_ecosystem_rules(loaded);
    }
    Ok(engine)
}

/// Run the diff-multi command (1:N comparison), returning the desired exit code.
#[allow(clippy::needless_pass_by_value)]
pub fn run_diff_multi(config: MultiDiffConfig) -> Result<i32> {
    let quiet = config.behavior.quiet;

    // Validate output mode and filter values before doing work (parsing,
    // enrichment) so unsupported formats and unknown filter labels fail fast,
    // matching timeline/matrix.
    let output_mode = resolve_multi_output("diff-multi", &config.output)?;
    validate_post_diff_filters(&config.filtering, &config.graph_diff)?;

    let gates = super::VulnGates::of(&config.behavior, &config.filtering);

    // Parse baseline
    let mut baseline_parsed = parse_sbom_with_context(&config.baseline, quiet)?;
    // Parse and optionally enrich targets. A source that failed has said so on
    // stderr; the TUI says it again in its footer.
    #[cfg_attr(not(feature = "tui"), allow(unused_variables))]
    let (target_sboms, target_stats) =
        parse_and_enrich_sboms(&config.targets, &config.enrichment, gates, quiet)?;

    // Enrich baseline
    let baseline_stats = enrich_sbom_full(baseline_parsed.sbom_mut(), &config.enrichment, quiet);
    super::require_gate_data(gates, &config.enrichment, &[&baseline_stats])?;
    super::warn_no_vuln_data(gates, &config.enrichment, "the targets list", &target_sboms);

    tracing::info!(
        "Comparing baseline ({} components) against {} targets",
        baseline_parsed.sbom().component_count(),
        target_sboms.len()
    );

    let fuzzy_config = crate::config::matcher_config(&config.matching, &config.ecosystem_rules);

    // Prepare display names, unique across the baseline AND all targets —
    // the engine keys spreads and the vulnerability matrix by these names.
    let mut all_paths = vec![config.baseline.clone()];
    all_paths.extend(config.targets.iter().cloned());
    let mut all_names = unique_sbom_names(&all_paths);
    let baseline_name = all_names.remove(0);

    let targets: Vec<(&NormalizedSbom, String, String)> = target_sboms
        .iter()
        .zip(all_names)
        .zip(config.targets.iter())
        .map(|((sbom, name), path)| (sbom, name, path.to_string_lossy().to_string()))
        .collect();
    let target_refs: Vec<_> = targets
        .iter()
        .map(|(sbom, name, path)| (*sbom, name.as_str(), path.as_str()))
        .collect();

    // Run multi-diff
    let mut engine = build_multi_engine(
        fuzzy_config,
        config.matching.include_unchanged,
        &config.graph_diff,
        &config.rules,
        &config.ecosystem_rules,
    )?;

    let mut result = engine.diff_multi(
        baseline_parsed.sbom(),
        &baseline_name,
        &config.baseline.to_string_lossy(),
        &target_refs,
    )?;

    // Apply severity/VEX/graph-impact post-processing to each pairwise diff.
    for comparison in &mut result.comparisons {
        apply_post_diff_filters(&mut comparison.diff, &config.filtering, &config.graph_diff);
    }

    tracing::info!(
        "Multi-diff complete: {} comparisons, max deviation: {:.1}%",
        result.comparisons.len(),
        result.summary.max_deviation * 100.0
    );

    // A failed gate says why after a JSON report; the TUI takes the result,
    // so there the gates are judged before it opens.
    let judge = |result: &crate::diff::MultiDiffResult| {
        judge_diffs(
            &config.behavior,
            &config.filtering,
            result.comparisons.iter().map(|c| &c.diff),
            PairDirection::Ordered,
        )
    };

    match output_mode {
        MultiOutput::Json(ref output_target) => {
            let json = to_json_with_tool(&result)?;
            write_output(&json, output_target, quiet)?;
            Ok(judge(&result))
        }
        #[cfg(feature = "tui")]
        MultiOutput::Tui => {
            let exit_code = judge(&result);
            let mut app = App::new_multi_diff(result);
            app.export_template = config.output.export_template.clone();
            app.sla_policy = config.output.sla_days;

            // Show enrichment warnings if any
            let all_warnings: Vec<_> = std::iter::once(&baseline_stats)
                .chain(target_stats.iter())
                .flat_map(|s| s.warnings.iter())
                .collect();
            if !all_warnings.is_empty() {
                app.set_status_message(format!(
                    "Warning: {}",
                    all_warnings
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                app.status_sticky = true;
            }

            run_tui(&mut app, config.output.no_color)?;
            Ok(exit_code)
        }
    }
}

/// Run the timeline command, returning the desired exit code.
#[allow(clippy::needless_pass_by_value)]
pub fn run_timeline(config: TimelineConfig) -> Result<i32> {
    let quiet = config.behavior.quiet;

    if config.sbom_paths.len() < 2 {
        bail!("Timeline analysis requires at least 2 SBOMs");
    }

    // Validate output mode and filter values before doing work so unsupported
    // formats and unknown filter labels fail fast.
    let output_mode = resolve_multi_output("timeline", &config.output)?;
    validate_post_diff_filters(&config.filtering, &config.graph_diff)?;
    // The compliance trend checks every standard.
    config
        .compliance
        .warn_on_unmatched_rules(crate::quality::ComplianceLevel::all(), "the standards");

    let gates = super::VulnGates::of(&config.behavior, &config.filtering);
    let (sboms, _enrich_stats) =
        parse_and_enrich_sboms(&config.sbom_paths, &config.enrichment, gates, quiet)?;
    super::warn_no_vuln_data(
        gates,
        &config.enrichment,
        "the later SBOMs list",
        &sboms[1..],
    );

    tracing::info!("Analyzing timeline of {} SBOMs", sboms.len());

    // Chronological argv order (oldest first) is a documented precondition;
    // a shuffled invocation silently inverts every Initial/Removed/Downgrade
    // classification, so at least warn when document timestamps disagree. A
    // quiet run too: the result can be wrong.
    let out_of_order: Vec<usize> = sboms
        .windows(2)
        .enumerate()
        .filter(|(_, w)| w[1].document.created < w[0].document.created)
        .map(|(i, _)| i + 1)
        .collect();
    if !out_of_order.is_empty() {
        eprintln!(
            "Warning: SBOM document timestamps are not in chronological order \
             (position{} {}); timeline analysis assumes oldest-first argument order",
            if out_of_order.len() == 1 { "" } else { "s" },
            out_of_order
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let fuzzy_config = crate::config::matcher_config(&config.matching, &config.ecosystem_rules);

    // Prepare SBOM references with names
    let sbom_data = prepare_sbom_refs(&sboms, &config.sbom_paths);
    let sbom_refs: Vec<_> = sbom_data
        .iter()
        .map(|(sbom, name, path)| (*sbom, name.as_str(), path.as_str()))
        .collect();

    // Run timeline analysis
    let mut engine = build_multi_engine(
        fuzzy_config,
        config.matching.include_unchanged,
        &config.graph_diff,
        &config.rules,
        &config.ecosystem_rules,
    )?;
    // Resolve each SBOM's compliance run (shared CLI flags plus any adjacent
    // CRA/AI sidecar next to that release) so high-risk AI sidecars are honored
    // per timeline point instead of silently ignored.
    let per_sbom_runs: Vec<_> = config
        .sbom_paths
        .iter()
        .map(|path| crate::pipeline::side_compliance(&config.compliance, path))
        .collect::<Result<Vec<_>>>()?;
    engine = engine
        .with_compliance(config.compliance.clone())
        .with_per_sbom_compliance(per_sbom_runs);
    let mut result = engine.timeline(&sbom_refs)?;

    // Apply severity/VEX/graph-impact post-processing to each incremental diff.
    for diff in result
        .incremental_diffs
        .iter_mut()
        .chain(result.cumulative_from_first.iter_mut())
    {
        apply_post_diff_filters(diff, &config.filtering, &config.graph_diff);
    }

    tracing::info!(
        "Timeline analysis complete: {} incremental diffs",
        result.incremental_diffs.len()
    );

    let judge = |result: &crate::diff::TimelineResult| {
        judge_diffs(
            &config.behavior,
            &config.filtering,
            &result.incremental_diffs,
            PairDirection::Ordered,
        )
    };

    match output_mode {
        MultiOutput::Json(ref output_target) => {
            let json = to_json_with_tool(&result)?;
            write_output(&json, output_target, quiet)?;
            Ok(judge(&result))
        }
        #[cfg(feature = "tui")]
        MultiOutput::Tui => {
            let exit_code = judge(&result);
            let mut app = App::new_timeline(result);
            app.export_template = config.output.export_template.clone();
            app.sla_policy = config.output.sla_days;
            run_tui(&mut app, config.output.no_color)?;
            Ok(exit_code)
        }
    }
}

/// Run the matrix command (N×N comparison), returning the desired exit code.
#[allow(clippy::needless_pass_by_value)]
pub fn run_matrix(config: MatrixConfig) -> Result<i32> {
    let quiet = config.behavior.quiet;

    if config.sbom_paths.len() < 2 {
        bail!("Matrix comparison requires at least 2 SBOMs");
    }

    // Validate output mode and filter values before doing work so unsupported
    // formats and unknown filter labels fail fast.
    let output_mode = resolve_multi_output("matrix", &config.output)?;
    validate_post_diff_filters(&config.filtering, &config.graph_diff)?;

    let gates = super::VulnGates::of(&config.behavior, &config.filtering);
    let (sboms, _enrich_stats) =
        parse_and_enrich_sboms(&config.sbom_paths, &config.enrichment, gates, quiet)?;
    super::warn_no_vuln_data(gates, &config.enrichment, "the SBOMs list", &sboms);

    tracing::info!(
        "Computing {}x{} comparison matrix",
        sboms.len(),
        sboms.len()
    );

    let fuzzy_config = crate::config::matcher_config(&config.matching, &config.ecosystem_rules);

    // Prepare SBOM references with names
    let sbom_data = prepare_sbom_refs(&sboms, &config.sbom_paths);
    let sbom_refs: Vec<_> = sbom_data
        .iter()
        .map(|(sbom, name, path)| (*sbom, name.as_str(), path.as_str()))
        .collect();

    // Run matrix comparison
    let mut engine = build_multi_engine(
        fuzzy_config,
        config.matching.include_unchanged,
        &config.graph_diff,
        &config.rules,
        &config.ecosystem_rules,
    )?;
    let mut result = engine.matrix(&sbom_refs, Some(config.cluster_threshold))?;

    // Apply severity/VEX/graph-impact post-processing to each pairwise diff.
    for diff in result.diffs.iter_mut().flatten() {
        apply_post_diff_filters(diff, &config.filtering, &config.graph_diff);
    }

    tracing::info!(
        "Matrix comparison complete: {} pairs computed",
        result.num_pairs()
    );

    if let Some(ref clustering) = result.clustering {
        tracing::info!(
            "Found {} clusters, {} outliers",
            clustering.clusters.len(),
            clustering.outliers.len()
        );
    }

    let judge = |result: &crate::diff::MatrixResult| {
        judge_diffs(
            &config.behavior,
            &config.filtering,
            result.diffs.iter().flatten(),
            PairDirection::Unordered,
        )
    };

    match output_mode {
        MultiOutput::Json(ref output_target) => {
            let json = to_json_with_tool(&result)?;
            write_output(&json, output_target, quiet)?;
            Ok(judge(&result))
        }
        #[cfg(feature = "tui")]
        MultiOutput::Tui => {
            let exit_code = judge(&result);
            let mut app = App::new_matrix(result);
            app.export_template = config.output.export_template.clone();
            app.sla_policy = config.output.sla_days;
            run_tui(&mut app, config.output.no_color)?;
            Ok(exit_code)
        }
    }
}

/// Parse and optionally enrich multiple SBOMs.
///
/// Fails when one of the vulnerability gates is set and a source it judges
/// gave no data for one of them: the gate cannot be judged (exit 3).
fn parse_and_enrich_sboms(
    paths: &[PathBuf],
    enrichment: &crate::config::EnrichmentConfig,
    gates: super::VulnGates,
    quiet: bool,
) -> Result<(
    Vec<NormalizedSbom>,
    Vec<crate::pipeline::AggregatedEnrichmentStats>,
)> {
    let mut sboms = Vec::with_capacity(paths.len());
    for path in paths {
        let parsed = parse_sbom_with_context(path, quiet)?;
        sboms.push(parsed.into_sbom());
    }
    let stats = enrich_sboms(&mut sboms, enrichment, quiet);
    // A build without the `enrichment` feature ran no source: say so once.
    if let Some(first) = stats.first() {
        super::warn_enrichment_unavailable(first);
    }
    super::require_gate_data(gates, enrichment, &stats.iter().collect::<Vec<_>>())?;
    Ok((sboms, stats))
}

/// Get SBOM name from path
pub(crate) fn get_sbom_name(path: &Path) -> String {
    path.file_stem().map_or_else(
        || "unknown".to_string(),
        |s| s.to_string_lossy().to_string(),
    )
}

/// Prepare SBOM references with names and paths
fn prepare_sbom_refs<'a>(
    sboms: &'a [NormalizedSbom],
    paths: &[PathBuf],
) -> Vec<(&'a NormalizedSbom, String, String)> {
    let names = unique_sbom_names(paths);
    sboms
        .iter()
        .zip(names)
        .zip(paths.iter())
        .map(|((sbom, name), path)| {
            let path_str = path.to_string_lossy().to_string();
            (sbom, name, path_str)
        })
        .collect()
}

/// Derive display names from paths, guaranteed unique.
///
/// The multi-diff engine keys version spreads and the vulnerability matrix by
/// display name, so duplicate names (the natural `v1/app.json v2/app.json`
/// layout collapses to one "app" key) silently erase spreads and corrupt the
/// matrix. Colliding stems get their parent directory prepended; anything
/// still colliding gets a positional ordinal.
pub(crate) fn unique_sbom_names(paths: &[PathBuf]) -> Vec<String> {
    use std::collections::HashMap;

    let stems: Vec<String> = paths.iter().map(|p| get_sbom_name(p)).collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for stem in &stems {
        *counts.entry(stem.as_str()).or_default() += 1;
    }

    let mut names: Vec<String> = stems
        .iter()
        .zip(paths.iter())
        .map(|(stem, path)| {
            if counts[stem.as_str()] > 1 {
                match path.parent().and_then(|p| p.file_name()) {
                    Some(parent) => format!("{}/{}", parent.to_string_lossy(), stem),
                    None => stem.clone(),
                }
            } else {
                stem.clone()
            }
        })
        .collect();

    // Ordinal fallback for anything still colliding (same parent dir name).
    // Ordinals are bumped until the generated name is unused ANYWHERE in the
    // final set — a plain " (1)" suffix can collide with a literal stem like
    // "app (1).json", silently re-collapsing the name-keyed maps this
    // function exists to protect.
    let mut totals: HashMap<String, usize> = HashMap::new();
    for name in &names {
        *totals.entry(name.clone()).or_default() += 1;
    }
    let mut taken: std::collections::HashSet<String> = names
        .iter()
        .filter(|n| totals[n.as_str()] == 1)
        .cloned()
        .collect();
    for name in &mut names {
        if totals[name.as_str()] > 1 {
            let mut ordinal = 1;
            while taken.contains(&format!("{name} ({ordinal})")) {
                ordinal += 1;
            }
            *name = format!("{name} ({ordinal})");
            taken.insert(name.clone());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_sbom_name() {
        let path = PathBuf::from("/path/to/my-sbom.cdx.json");
        assert_eq!(get_sbom_name(&path), "my-sbom.cdx");

        let path = PathBuf::from("simple.json");
        assert_eq!(get_sbom_name(&path), "simple");
    }

    /// Duplicate file stems (v1/app.json v2/app.json — the natural way to
    /// snapshot one application) previously collapsed to one HashMap key in
    /// the engine, erasing version spreads and corrupting the vulnerability
    /// matrix.
    #[test]
    fn test_unique_sbom_names_disambiguates_duplicates() {
        let paths = vec![
            PathBuf::from("v1/app.json"),
            PathBuf::from("v2/app.json"),
            PathBuf::from("v3/app.json"),
        ];
        assert_eq!(
            unique_sbom_names(&paths),
            vec!["v1/app", "v2/app", "v3/app"]
        );

        // Same parent directory: ordinal fallback
        let paths = vec![PathBuf::from("a/x.json"), PathBuf::from("a/x.json")];
        assert_eq!(unique_sbom_names(&paths), vec!["a/x (1)", "a/x (2)"]);

        // Distinct stems stay untouched
        let paths = vec![PathBuf::from("old.json"), PathBuf::from("new.json")];
        assert_eq!(unique_sbom_names(&paths), vec!["old", "new"]);

        // Audit regression: an ordinal-suffixed name must not collide with a
        // literal stem — "app (1).json" is a real browser-download name.
        let paths = vec![
            PathBuf::from("app.json"),
            PathBuf::from("app.xml"),
            PathBuf::from("app (1).json"),
        ];
        let names = unique_sbom_names(&paths);
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(
            unique.len(),
            names.len(),
            "names must be unique even against literal ordinal-style stems: {names:?}"
        );
    }

    #[test]
    fn test_prepare_sbom_refs() {
        let sbom1 = NormalizedSbom::default();
        let sbom2 = NormalizedSbom::default();
        let sboms = vec![sbom1, sbom2];
        let paths = vec![PathBuf::from("first.json"), PathBuf::from("second.json")];

        let refs = prepare_sbom_refs(&sboms, &paths);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].1, "first");
        assert_eq!(refs[1].1, "second");
    }

    fn output_config(format: ReportFormat, file: Option<PathBuf>) -> crate::config::OutputConfig {
        crate::config::OutputConfig {
            format,
            file,
            ..Default::default()
        }
    }

    #[test]
    fn resolve_multi_output_accepts_json_and_the_tui_where_there_is_one() {
        let tui = resolve_multi_output("matrix", &output_config(ReportFormat::Tui, None));
        #[cfg(feature = "tui")]
        assert!(matches!(tui.unwrap(), MultiOutput::Tui));
        #[cfg(not(feature = "tui"))]
        assert!(tui.is_err_and(|e| e.to_string().contains("headless build")));
        assert!(matches!(
            resolve_multi_output("matrix", &output_config(ReportFormat::Json, None)).unwrap(),
            MultiOutput::Json(_)
        ));
    }

    #[test]
    fn resolve_multi_output_auto_to_file_is_json() {
        // Writing to a file is never a TTY, so `auto` must resolve to JSON.
        let cfg = output_config(ReportFormat::Auto, Some(PathBuf::from("/tmp/out.json")));
        assert!(matches!(
            resolve_multi_output("matrix", &cfg).unwrap(),
            MultiOutput::Json(_)
        ));
    }

    #[test]
    fn resolve_multi_output_rejects_unsupported_formats() {
        for fmt in [
            ReportFormat::Table,
            ReportFormat::Markdown,
            ReportFormat::Summary,
            ReportFormat::Sarif,
            ReportFormat::Html,
            ReportFormat::Csv,
            ReportFormat::SideBySide,
        ] {
            let result = resolve_multi_output("matrix", &output_config(fmt, None));
            let msg = match result {
                Ok(_) => panic!("format {fmt} must be rejected"),
                Err(e) => e.to_string(),
            };
            assert!(
                msg.contains("not supported by `sbom-tools matrix`"),
                "{msg}"
            );
            let supported = if cfg!(feature = "tui") {
                "auto, tui, json"
            } else {
                "auto, json"
            };
            assert!(msg.contains(supported), "{msg}");
        }
    }
}
