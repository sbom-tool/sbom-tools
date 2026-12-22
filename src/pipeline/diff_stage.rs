//! Diff computation stage.
//!
//! Encapsulates the core diff logic: building the engine, applying matching
//! rules, running the diff, and post-processing (severity/VEX filtering).

use crate::config::{DiffConfig, FilterConfig, GraphAwareDiffConfig, MatchingRulesPathConfig};
use crate::diff::{DiffEngine, DiffResult, GraphDiffConfig};
use crate::matching::{FuzzyMatchConfig, MatchingRulesConfig, RuleEngine, RulePrecedence};
use crate::model::{DependencyType, NormalizedSbom};
use crate::reports::escape::sanitize_line;
use anyhow::{Result, bail};

/// Labels accepted by `--graph-impact-threshold`.
const VALID_LEVELS: [&str; 4] = ["critical", "high", "medium", "low"];

/// Validate user-supplied post-diff filter values up front.
///
/// Previously an unknown `--severity` value silently filtered nothing (an
/// unrecognized label coerces to rank 0, so every vulnerability passes the
/// `>=` check) and an unknown `--graph-impact-threshold` silently coerced to
/// `low`. Both are now hard errors (operational error, exit 3 via `main`)
/// listing the valid values. So is an unknown name in `--graph-relations`,
/// which compared no relationship at all.
///
/// # Errors
///
/// Returns an error if `filtering.min_severity` or `graph.impact_threshold`
/// is not one of `critical`, `high`, `medium`, `low`, or if
/// `graph.relation_filter` names a relationship that no SBOM format has.
pub fn validate_post_diff_filters(
    filtering: &FilterConfig,
    graph: &GraphAwareDiffConfig,
) -> Result<()> {
    if let Some(ref sev) = filtering.min_severity
        && crate::model::Severity::threshold(sev).is_none()
    {
        bail!(
            "invalid --severity value '{sev}'; valid values: {}",
            crate::model::Severity::THRESHOLDS.join(", ")
        );
    }
    if let Some(ref threshold) = graph.impact_threshold
        && !VALID_LEVELS.contains(&threshold.to_lowercase().as_str())
    {
        bail!(
            "invalid --graph-impact-threshold value '{threshold}'; \
             valid values: critical, high, medium, low"
        );
    }
    if let Some(name) = graph
        .relation_filter
        .iter()
        .find(|name| !name.trim().is_empty() && !DependencyType::is_name(name))
    {
        bail!(
            "invalid --graph-relations value '{}' (`relation_filter` in a config file); \
             valid values: {}",
            sanitize_line(name),
            DependencyType::valid_names()
        );
    }
    Ok(())
}

/// Convert a [`GraphAwareDiffConfig`] (CLI/config representation) into the
/// engine-level [`GraphDiffConfig`] consumed by the diff engine.
///
/// Shared between the single-SBOM pipeline and the multi-SBOM commands so that
/// `--graph-max-depth`, `--graph-relations`, and reparenting/depth toggles take
/// effect identically in both paths.
#[must_use]
pub fn graph_diff_config_from(config: &GraphAwareDiffConfig) -> GraphDiffConfig {
    GraphDiffConfig {
        detect_reparenting: config.detect_reparenting,
        detect_depth_changes: config.detect_depth_changes,
        max_depth: config.max_depth,
        relation_filter: config.relation_filter.clone(),
    }
}

/// Apply the graph impact threshold to an already-computed [`DiffResult`].
///
/// Mirrors the post-processing the single-SBOM pipeline performs after the
/// engine runs. Recomputes the graph summary and overall summary so the result
/// stays internally consistent.
fn apply_graph_impact_threshold(result: &mut DiffResult, threshold: &str) {
    let min_impact = crate::diff::GraphChangeImpact::from_label(threshold);
    let impact_rank = |i: &crate::diff::GraphChangeImpact| match i {
        crate::diff::GraphChangeImpact::Critical => 4,
        crate::diff::GraphChangeImpact::High => 3,
        crate::diff::GraphChangeImpact::Medium => 2,
        crate::diff::GraphChangeImpact::Low => 1,
    };
    let min_rank = impact_rank(&min_impact);
    result
        .graph_changes
        .retain(|c| impact_rank(&c.impact) >= min_rank);
    result.graph_summary = Some(crate::diff::GraphChangeSummary::from_changes(
        &result.graph_changes,
    ));
    result.calculate_summary();
}

/// Apply severity, VEX, and graph-impact post-processing filters to a
/// [`DiffResult`], driven by filtering and graph configuration.
///
/// Shared between the single-SBOM pipeline and the multi-SBOM commands so that
/// `--severity`, `--exclude-vex-resolved`, and `--graph-impact-threshold` are
/// honored consistently across `diff`, `diff-multi`, `timeline`, and `matrix`.
pub fn apply_post_diff_filters(
    result: &mut DiffResult,
    filtering: &FilterConfig,
    graph: &GraphAwareDiffConfig,
) {
    if graph.enabled
        && let Some(ref threshold) = graph.impact_threshold
    {
        apply_graph_impact_threshold(result, threshold);
    }
    if let Some(ref sev) = filtering.min_severity {
        result.filter_by_severity(sev);
    }
    if filtering.exclude_vex_resolved {
        result.filter_by_vex();
    }
}

/// Run the core diff computation between two SBOMs.
///
/// This builds the diff engine with the configured options, runs the diff,
/// and applies any post-processing filters (severity, VEX).
///
/// The diagnostics the configuration asks for (`explain_matches`,
/// `warn_lookalikes`, `recommend_threshold`) are printed to stderr, as the
/// command line shows them. [`compute_diff_with_diagnostics`] returns them
/// instead.
pub fn compute_diff(
    config: &DiffConfig,
    old_sbom: &NormalizedSbom,
    new_sbom: &NormalizedSbom,
) -> Result<DiffResult> {
    let (result, diagnostics) = compute_diff_with_diagnostics(config, old_sbom, new_sbom)?;
    diagnostics.print();
    Ok(result)
}

/// [`compute_diff`] for a program that uses the library: nothing is printed.
/// The diagnostics the configuration asks for come back beside the result.
pub fn compute_diff_with_diagnostics(
    config: &DiffConfig,
    old_sbom: &NormalizedSbom,
    new_sbom: &NormalizedSbom,
) -> Result<(DiffResult, DiffDiagnostics)> {
    let quiet = config.behavior.quiet;
    let fuzzy_config = crate::config::matcher_config(&config.matching, &config.ecosystem_rules);

    // Reject unknown filter values before doing any work. Callers that want
    // to fail before parsing validate earlier as well; this is the backstop
    // for any path that reaches the diff stage directly.
    validate_post_diff_filters(&config.filtering, &config.graph_diff)?;

    // Load matching rules if specified
    let matching_rules = load_matching_rules(&config.rules)?;
    let ecosystem_rules = load_ecosystem_rules(&config.ecosystem_rules)?;

    if !quiet {
        tracing::info!("Computing semantic diff...");
    }

    // Build the diff engine
    let mut engine = DiffEngine::new()
        .with_fuzzy_config(fuzzy_config.clone())
        .include_unchanged(config.matching.include_unchanged);

    // Look-alike names are judged under the rules the diff matched with.
    let lookalike_rules = ecosystem_rules.clone();
    if let Some(rules) = ecosystem_rules {
        engine = engine.with_ecosystem_rules(rules);
    }

    // Enable graph-aware diffing if requested
    if config.graph_diff.enabled {
        if !quiet {
            tracing::info!("Graph-aware diffing enabled");
        }
        engine = engine.with_graph_diff(graph_diff_config_from(&config.graph_diff));
    }

    if let Some(rules) = matching_rules {
        engine = engine.with_rule_engine(rules);
    }

    let mut result = engine
        .diff(old_sbom, new_sbom)
        .map_err(|e| super::PipelineError::DiffFailed { source: e.into() })?;

    apply_post_diff_filters(&mut result, &config.filtering, &config.graph_diff);

    if !quiet {
        if config.graph_diff.enabled {
            if let Some(ref threshold) = config.graph_diff.impact_threshold {
                tracing::info!("Filtered graph changes to impact >= {threshold}");
            }
            if let Some(ref summary) = result.graph_summary {
                tracing::info!(
                    "Graph changes: {} total ({} added, {} removed, {} reparented, {} depth changes)",
                    summary.total_changes,
                    summary.dependencies_added,
                    summary.dependencies_removed,
                    summary.reparented,
                    summary.depth_changed
                );
            }
        }
        if let Some(ref sev) = config.filtering.min_severity {
            tracing::info!("Filtered vulnerabilities to severity >= {}", sev);
        }
        if config.filtering.exclude_vex_resolved {
            tracing::info!("Filtered out vulnerabilities with VEX status not_affected or fixed");
        }
    }

    if !quiet {
        tracing::info!(
            "Diff complete: {} changes, semantic score: {:.1}",
            result.summary.total_changes,
            result.semantic_score
        );
    }

    let diagnostics = DiffDiagnostics {
        match_explanations: config
            .behavior
            .explain_matches
            .then(|| match_explanations(&result)),
        lookalikes: config
            .behavior
            .warn_lookalikes
            .then(|| lookalikes(old_sbom, new_sbom, &result, lookalike_rules.as_ref())),
        // Recommend the optimal threshold if requested (consumes fuzzy_config)
        threshold: config
            .behavior
            .recommend_threshold
            .then(|| recommend_threshold(old_sbom, new_sbom, fuzzy_config)),
    };

    // Compute quality delta. Profile-aware: CBOM sides score with `Cbom` and
    // AI-BOM sides score with `AiReadiness` so `QualityDelta::from_reports`
    // reports the exact profile categories/checks used in the TUI and CLI.
    {
        let profile_for =
            |sbom: &crate::model::NormalizedSbom| match crate::model::BomProfile::detect(sbom) {
                crate::model::BomProfile::Cbom => crate::quality::ScoringProfile::Cbom,
                crate::model::BomProfile::AiBom => crate::quality::ScoringProfile::AiReadiness,
                crate::model::BomProfile::Sbom => crate::quality::ScoringProfile::Standard,
            };
        // Scored with the run's shared compliance inputs (the `--as-of`
        // clock dates the time-sensitive metrics), as the TUI scores them.
        let score = |sbom: &crate::model::NormalizedSbom| {
            crate::quality::QualityScorer::new(profile_for(sbom))
                .with_compliance(config.compliance.clone())
                .score(sbom)
        };
        let old_report = score(old_sbom);
        let new_report = score(new_sbom);
        result.quality_delta = Some(crate::diff::QualityDelta::from_reports(
            &old_report,
            &new_report,
        ));
    }

    Ok((result, diagnostics))
}

/// The matching rules a run names, ready to apply, if it names a file.
///
/// `None` means none: no file is named, or it is a dry run, which reads and
/// checks the file and applies nothing.
///
/// A file that cannot be read, a key it does not have and a rule that cannot
/// be applied stop the run, for `diff` and for the multi-SBOM commands. The
/// run that was asked for uses these rules: comparing without them, behind a
/// warning, gave a different result under the same exit code.
pub(crate) fn load_matching_rules(config: &MatchingRulesPathConfig) -> Result<Option<RuleEngine>> {
    let Some(path) = &config.rules_file else {
        return Ok(None);
    };
    tracing::info!("Loading matching rules from {path:?}");
    let load = || -> Result<RuleEngine, String> {
        let rules = MatchingRulesConfig::from_file(path).map_err(|e| e.to_string())?;
        tracing::info!("Loaded {}", rules.summary());
        if rules.precedence == RulePrecedence::MostSpecific {
            tracing::warn!(
                "`precedence: most-specific` in {} has no effect: the first rule that matches \
                 applies. It will be an error in the next release",
                path.display()
            );
        }
        // The error itself says that a rule is invalid, its cause says which.
        RuleEngine::new(rules).map_err(|e| anyhow::Error::from(e).root_cause().to_string())
    };
    let engine = load().map_err(|e| {
        anyhow::anyhow!(
            "failed to load the --matching-rules file {}: {e}",
            path.display()
        )
    })?;
    if config.dry_run {
        tracing::info!("Dry-run mode: matching rules are checked and not applied");
        return Ok(None);
    }
    Ok(Some(engine))
}

/// Load the ecosystem rules file a run names, if it names one.
///
/// `None` means the built-in rules: no file is named, or ecosystem rules are
/// switched off altogether (`--no-ecosystem-rules`), in which case the file
/// is not read. A file that is named and cannot be loaded stops the run.
pub(crate) fn load_ecosystem_rules(
    config: &crate::config::EcosystemRulesConfig,
) -> Result<Option<crate::matching::EcosystemRules>> {
    if config.disabled {
        return Ok(None);
    }
    let Some(path) = &config.config_file else {
        return Ok(None);
    };
    let rules = crate::matching::EcosystemRules::from_file(path).map_err(|e| {
        anyhow::anyhow!(
            "failed to load the --ecosystem-rules file {}: {e}",
            path.display()
        )
    })?;
    Ok(Some(rules))
}

/// What a diff can say besides its result: the diagnostics behind
/// `--explain-matches`, `--warn-lookalikes` and `--recommend-threshold`.
///
/// Each is `None` unless the configuration asked for it. They are for a
/// person: the report and the exit code are the same with and without them.
/// `Display` writes them as the command line prints them.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DiffDiagnostics {
    /// Why each modified component was paired with its old self
    /// (`explain_matches`).
    pub match_explanations: Option<Vec<MatchExplanation>>,
    /// Added or renamed packages one edit from a name the old SBOM had
    /// (`warn_lookalikes`).
    pub lookalikes: Option<Vec<crate::diff::Lookalike>>,
    /// The matching threshold these two SBOMs suggest
    /// (`recommend_threshold`).
    pub threshold: Option<crate::matching::AdaptiveThresholdResult>,
}

/// Why one modified component was paired with its old self.
#[derive(Debug, Clone)]
pub struct MatchExplanation {
    /// The component's name
    pub component: String,
    /// The match: score, method, reason, score breakdown, normalizations
    pub info: crate::diff::MatchInfo,
}

impl DiffDiagnostics {
    /// Print the diagnostics to stderr.
    ///
    /// Stderr, because the report itself (including `-o json`, `sarif` and
    /// `csv`) is written to stdout, and these blocks among it would corrupt
    /// machine-parseable output.
    pub fn print(&self) {
        eprint!("{self}");
    }
}

impl std::fmt::Display for DiffDiagnostics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(explanations) = &self.match_explanations {
            writeln!(f, "\n=== Match Explanations ===\n")?;
            for MatchExplanation { component, info } in explanations {
                writeln!(f, "Component: {component}")?;
                writeln!(f, "  Score: {:.2} ({})", info.score, info.method)?;
                writeln!(f, "  Reason: {}", info.reason)?;
                if !info.score_breakdown.is_empty() {
                    writeln!(f, "  Score breakdown:")?;
                    for part in &info.score_breakdown {
                        writeln!(
                            f,
                            "    - {}: {:.2} x {:.2} = {:.2}",
                            part.name, part.raw_score, part.weight, part.weighted_score
                        )?;
                    }
                }
                if !info.normalizations.is_empty() {
                    writeln!(f, "  Normalizations: {}", info.normalizations.join(", "))?;
                }
                writeln!(f)?;
            }
        }

        // A diff without look-alikes says nothing about them.
        if let Some(lookalikes) = self.lookalikes.as_ref().filter(|found| !found.is_empty()) {
            writeln!(f, "\nLook-alike package names: {}", lookalikes.len())?;
            for lookalike in lookalikes {
                writeln!(f, "  {lookalike}")?;
            }
            writeln!(
                f,
                "A name one edit from a package the old SBOM had can be a typosquat, a slip, or \
                 an unrelated package. Check each one; this does not change the exit code."
            )?;
        }

        if let Some(recommendation) = &self.threshold {
            writeln!(f, "\n=== Threshold Recommendation ===\n")?;
            writeln!(f, "Recommended threshold: {:.2}", recommendation.threshold)?;
            writeln!(f, "Confidence: {:.0}%", recommendation.confidence * 100.0)?;
            writeln!(f, "Method used: {:?}", recommendation.method)?;
            writeln!(f, "Samples analyzed: {}", recommendation.samples)?;
            writeln!(
                f,
                "Match ratio at threshold: {:.1}%",
                recommendation.match_ratio * 100.0
            )?;
            writeln!(f, "\nScore distribution:")?;
            writeln!(f, "  Mean: {:.3}", recommendation.score_stats.mean)?;
            writeln!(f, "  Std dev: {:.3}", recommendation.score_stats.std_dev)?;
            writeln!(f, "  Median: {:.3}", recommendation.score_stats.median)?;
            writeln!(
                f,
                "  Min: {:.3}, Max: {:.3}",
                recommendation.score_stats.min, recommendation.score_stats.max
            )?;
            writeln!(f)?;
        }

        Ok(())
    }
}

/// The match behind each modified component of `result` that has one.
fn match_explanations(result: &DiffResult) -> Vec<MatchExplanation> {
    result
        .components
        .modified
        .iter()
        .filter_map(|change| {
            change.match_info.as_ref().map(|info| MatchExplanation {
                component: change.name.clone(),
                info: info.clone(),
            })
        })
        .collect()
}

/// The look-alike package names of a diff, judged under `rules`, or under
/// the built-in rules when the diff matched with those.
fn lookalikes(
    old_sbom: &NormalizedSbom,
    new_sbom: &NormalizedSbom,
    result: &DiffResult,
    rules: Option<&crate::matching::EcosystemRules>,
) -> Vec<crate::diff::Lookalike> {
    let builtin;
    let rules = match rules {
        Some(rules) => rules,
        None => {
            builtin = crate::matching::EcosystemRules::new();
            &builtin
        }
    };
    crate::diff::find_lookalikes(old_sbom, new_sbom, result, rules)
}

/// The matching threshold the two SBOMs suggest.
fn recommend_threshold(
    old_sbom: &NormalizedSbom,
    new_sbom: &NormalizedSbom,
    fuzzy_config: FuzzyMatchConfig,
) -> crate::matching::AdaptiveThresholdResult {
    use crate::matching::{AdaptiveThreshold, AdaptiveThresholdConfig, FuzzyMatcher};

    let adaptive = AdaptiveThreshold::new(AdaptiveThresholdConfig::default());
    let matcher = FuzzyMatcher::new(fuzzy_config);
    adaptive.compute_threshold(old_sbom, new_sbom, &matcher)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtering(min_severity: Option<&str>) -> FilterConfig {
        FilterConfig {
            min_severity: min_severity.map(str::to_string),
            ..Default::default()
        }
    }

    fn graph(threshold: Option<&str>) -> GraphAwareDiffConfig {
        GraphAwareDiffConfig {
            impact_threshold: threshold.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn validate_accepts_known_severity_labels_case_insensitively() {
        for sev in ["critical", "high", "medium", "low", "HIGH", "Critical"] {
            validate_post_diff_filters(&filtering(Some(sev)), &graph(None)).unwrap();
        }
        // No filters at all is fine.
        validate_post_diff_filters(&filtering(None), &graph(None)).unwrap();
    }

    #[test]
    fn validate_rejects_unknown_severity() {
        let err = validate_post_diff_filters(&filtering(Some("bogus")), &graph(None)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--severity"), "{msg}");
        assert!(msg.contains("bogus"), "{msg}");
        assert!(msg.contains("critical, high, medium, low"), "{msg}");
    }

    #[test]
    fn validate_rejects_unknown_graph_impact_threshold() {
        // The threshold must be validated even when graph diffing is not
        // enabled — the old behavior silently coerced unknown labels to
        // `low`, which is exactly the silent no-op being fixed.
        let err = validate_post_diff_filters(&filtering(None), &graph(Some("bogus"))).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--graph-impact-threshold"), "{msg}");
        assert!(msg.contains("bogus"), "{msg}");
        assert!(msg.contains("critical, high, medium, low"), "{msg}");
    }

    #[test]
    fn validate_accepts_known_graph_impact_thresholds() {
        for level in ["critical", "high", "medium", "low"] {
            validate_post_diff_filters(&filtering(None), &graph(Some(level))).unwrap();
        }
    }
}
