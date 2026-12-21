//! Diff command handler.
//!
//! Implements the `diff` subcommand for comparing two SBOMs.

use crate::config::DiffConfig;
use crate::pipeline::{
    OutputTarget, auto_detect_format, compute_diff, exit_codes, is_stdin_path,
    output_report_with_sarif, parse_sbom_with_context,
};
use crate::reports::ReportFormat;
use crate::reports::escape::sanitize_line;
use crate::tui::{App, run_tui};
use anyhow::{Result, bail};

/// Run the diff command, returning the desired exit code.
///
/// Both SBOMs are enriched with every source `config.enrichment` asks for
/// ([`crate::pipeline::enrich_sbom_full`]). A build without the `enrichment`
/// feature runs none of them and says so; a gate that needs their data then
/// fails the run rather than pass on data that is missing.
///
/// The caller is responsible for calling `std::process::exit()` with the
/// returned code when it is non-zero.
#[allow(clippy::needless_pass_by_value)]
pub fn run_diff(config: DiffConfig) -> Result<i32> {
    let quiet = config.behavior.quiet;

    // `diff` renders every format except OSCAL (which is compliance-
    // assessment output produced by `validate`); reject it up front instead
    // of silently emitting plain JSON.
    if config.output.format == ReportFormat::OscalJson {
        bail!(
            "output format 'oscal-json' is not supported by `sbom-tools diff`; \
             use `sbom-tools validate -o oscal-json` for OSCAL assessment results"
        );
    }
    // Same reasoning for the sbomqs comparison view: it is a `quality`
    // renderer, and falling through to the JSON reporter emitted ordinary
    // diff JSON under a format the caller did not ask for.
    if config.output.format == ReportFormat::SbomqsJson {
        bail!(
            "output format 'sbomqs-json' is not supported by `sbom-tools diff`; \
             use `sbom-tools quality -o sbomqs-json` for sbomqs-comparable scores"
        );
    }

    super::check_sarif_flags(
        config.output.format,
        config.output.sarif_base.as_deref(),
        config.output.sarif_category.as_deref(),
    )?;
    // The compliance tab checks every standard.
    config
        .compliance
        .warn_on_unmatched_rules(crate::quality::ComplianceLevel::all(), "the standards");

    // Stdin can only be consumed once, so a diff can read at most one side from "-".
    if is_stdin_path(&config.paths.old) && is_stdin_path(&config.paths.new) {
        bail!("Cannot read both SBOMs from stdin ('-'); only one '-' is allowed per diff");
    }

    // Reject unknown --severity / --graph-impact-threshold values before
    // parsing or enrichment; previously they silently filtered nothing /
    // coerced to `low`.
    crate::pipeline::validate_post_diff_filters(&config.filtering, &config.graph_diff)?;

    // Parse SBOMs
    let mut old_parsed = parse_sbom_with_context(&config.paths.old, quiet)?;
    let mut new_parsed = parse_sbom_with_context(&config.paths.new, quiet)?;

    if !quiet {
        tracing::info!(
            "Parsed {} components from old SBOM, {} from new SBOM",
            old_parsed.sbom().component_count(),
            new_parsed.sbom().component_count()
        );
    }

    // Enrich both SBOMs with every source the configuration asks for, the
    // way every command does. A source that failed has said why on stderr.
    let old_enrichment =
        crate::pipeline::enrich_sbom_full(old_parsed.sbom_mut(), &config.enrichment, quiet);
    let new_enrichment =
        crate::pipeline::enrich_sbom_full(new_parsed.sbom_mut(), &config.enrichment, quiet);
    super::warn_enrichment_unavailable(&old_enrichment);
    let enrichment_runs = [&old_enrichment, &new_enrichment];

    // A gate is not judged on data that is missing (exit 3).
    super::require_vuln_data(
        super::VulnGates::of(&config.behavior, &config.filtering),
        enrichment_runs
            .iter()
            .any(|run| run.osv_missing(&config.enrichment)),
    )?;
    super::require_kev_data(
        config.behavior.fail_on_kev,
        enrichment_runs
            .iter()
            .map(|run| run.outcome(crate::pipeline::EnrichmentSource::Kev, &config.enrichment)),
    )?;

    // Compute the diff
    let mut result = compute_diff(&config, &old_parsed.sbom, &new_parsed.sbom)?;
    result.ml_regressions = find_ml_regressions(&result);

    // Determine exit code before potentially moving result into TUI
    let exit_code = determine_exit_code(&config, &result);

    // Route output
    let output_target = OutputTarget::from_option(config.output.file.clone());
    let effective_output = auto_detect_format(config.output.format, &output_target);

    if effective_output == ReportFormat::Tui {
        // Each side's compliance run: the shared `--as-of` and
        // `--cra-product-class` plus the CRA sidecar auto-discovered next to
        // that SBOM (unless it reads from stdin), identically to the report
        // stage. The compliance tab then shows the verdicts `validate`
        // reports for each side — most importantly EU AI Act high-risk
        // escalation, which otherwise renders COMPLIANT in the TUI.
        let old_compliance =
            crate::pipeline::side_compliance(&config.compliance, &config.paths.old)?;
        let new_compliance =
            crate::pipeline::side_compliance(&config.compliance, &config.paths.new)?;

        let (old_sbom, old_raw) = old_parsed.into_parts();
        let (new_sbom, new_raw) = new_parsed.into_parts();
        let mut app = App::new_diff_with_compliance(
            result,
            old_sbom,
            new_sbom,
            &old_raw,
            &new_raw,
            old_compliance,
            new_compliance,
        );

        #[cfg(feature = "enrichment")]
        if config.enrichment.enabled {
            app = app.with_enrichment_stats(old_enrichment.osv_stats(), new_enrichment.osv_stats());
        }

        // Set export template if configured
        app.export_template = config.output.export_template.clone();
        app.sla_policy = config.output.sla_days;

        // The sources that gave no data, in the footer
        if let Some(notice) = super::failed_enrichment_notice(&config.enrichment, &enrichment_runs)
        {
            app.set_status_message(notice);
            app.status_sticky = true;
        }

        run_tui(&mut app, config.output.no_color)?;
    } else {
        // SARIF reports into the new SBOM only: its results point at the
        // lines of the new file, found in the text before it is dropped.
        let sarif = if effective_output == ReportFormat::Sarif {
            Some(super::sarif_artifact(
                &config.paths.new,
                config.output.sarif_base.as_deref(),
                &new_parsed.sbom,
                &new_parsed.raw_content,
            )?)
        } else {
            None
        };
        old_parsed.drop_raw_content();
        new_parsed.drop_raw_content();
        output_report_with_sarif(&config, &result, &old_parsed.sbom, &new_parsed.sbom, sarif)?;
    }

    Ok(exit_code)
}

/// Determine the appropriate exit code based on diff results and config flags.
///
/// Priority (most specific gate wins): ML regression (7) > VEX gaps (4) >
/// KEV (6) > vulns introduced (2) > changes (1). VEX gaps are checked before
/// the generic vuln gate because they are more specific — a user who sets
/// `--fail-on-vex-gap` wants to know about missing VEX statements, not just
/// that vulns were introduced.
fn determine_exit_code(config: &DiffConfig, result: &crate::diff::DiffResult) -> i32 {
    if config.filtering.fail_on_ml_regression && !result.ml_regressions.is_empty() {
        for regression in &result.ml_regressions {
            eprintln!(
                "ML regression: component={} metric={} previous={} new={}",
                sanitize_line(&regression.component),
                sanitize_line(&regression.metric),
                regression.previous_value,
                regression.new_value
            );
        }
        return exit_codes::ML_REGRESSION;
    }
    // Check for VEX gaps first (most specific gate)
    if config.filtering.fail_on_vex_gap {
        let vex_summary = result.vulnerabilities.vex_summary();
        let total_gaps = vex_summary.introduced_without_vex + vex_summary.persistent_without_vex;
        if total_gaps > 0 {
            eprintln!(
                "VEX gap: {} vulnerability(ies) lack VEX statements ({} introduced, {} persistent)",
                total_gaps, vex_summary.introduced_without_vex, vex_summary.persistent_without_vex,
            );
            return exit_codes::VEX_GAPS_FOUND;
        }
    }
    // KEV gate is more specific than the generic vuln gate: an actively
    // exploited (KEV) finding is the highest-priority signal for CRA Art.14
    // reporting, so it outranks --fail-on-vuln.
    if config.behavior.fail_on_kev {
        let kev_count = result
            .vulnerabilities
            .introduced
            .iter()
            .filter(|v| v.is_kev)
            .count();
        if kev_count > 0 {
            eprintln!(
                "KEV gate: {kev_count} introduced vulnerability(ies) are in CISA's Known Exploited Vulnerabilities catalog",
            );
            return exit_codes::KEV_INTRODUCED;
        }
    }
    if config.behavior.fail_on_vuln && result.summary.vulnerabilities_introduced > 0 {
        return exit_codes::VULNS_INTRODUCED;
    }
    if config.behavior.fail_on_change && result.summary.total_changes > 0 {
        return exit_codes::CHANGES_DETECTED;
    }
    exit_codes::SUCCESS
}

fn find_ml_regressions(result: &crate::diff::DiffResult) -> Vec<crate::diff::MlRegression> {
    result
        .components
        .modified
        .iter()
        .flat_map(|component| {
            component.field_changes.iter().filter_map(move |change| {
                let metric = change.field.strip_prefix("ml_metric:")?;
                let higher_is_better = crate::diff::ml_metric_higher_is_better(metric)?;
                let previous_value = change.old_value.as_deref()?.parse::<f64>().ok()?;
                let new_value = change.new_value.as_deref()?.parse::<f64>().ok()?;
                let regressed = if higher_is_better {
                    new_value < previous_value
                } else {
                    new_value > previous_value
                };
                regressed.then(|| crate::diff::MlRegression {
                    component: component.name.clone(),
                    metric: metric.to_string(),
                    previous_value,
                    new_value,
                })
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::find_ml_regressions;
    use crate::diff::{ChangeType, ComponentChange, DiffResult, FieldChange};
    use crate::pipeline::OutputTarget;
    use std::path::PathBuf;

    #[test]
    fn test_output_target_conversion() {
        let none_target = OutputTarget::from_option(None);
        assert!(matches!(none_target, OutputTarget::Stdout));

        let some_target = OutputTarget::from_option(Some(PathBuf::from("/tmp/test.json")));
        assert!(matches!(some_target, OutputTarget::File(_)));
    }

    fn result_with_metric(metric: &str, old: &str, new: &str) -> DiffResult {
        let mut result = DiffResult::new();
        result.components.modified.push(ComponentChange {
            id: "model".to_string(),
            canonical_id: None,
            component_ref: None,
            old_canonical_id: None,
            name: "classifier".to_string(),
            renamed_from: None,
            old_version: None,
            new_version: None,
            ecosystem: None,
            component_type: None,
            change_type: ChangeType::Modified,
            field_changes: vec![FieldChange {
                field: format!("ml_metric:{metric}"),
                old_value: Some(old.to_string()),
                new_value: Some(new.to_string()),
            }],
            cost: 1,
            match_info: None,
        });
        result
    }

    #[test]
    fn ml_regression_respects_metric_direction() {
        assert_eq!(
            find_ml_regressions(&result_with_metric("accuracy", "0.9", "0.8")).len(),
            1
        );
        assert_eq!(
            find_ml_regressions(&result_with_metric("loss", "0.2", "0.3")).len(),
            1
        );
        assert!(find_ml_regressions(&result_with_metric("accuracy", "0.8", "0.9")).is_empty());
        assert!(find_ml_regressions(&result_with_metric("loss", "0.3", "0.2")).is_empty());
    }

    #[test]
    fn ml_regression_ignores_unknown_or_non_numeric_metrics() {
        assert!(find_ml_regressions(&result_with_metric("custom", "1", "0")).is_empty());
        assert!(find_ml_regressions(&result_with_metric("accuracy", "high", "low")).is_empty());
    }
}
