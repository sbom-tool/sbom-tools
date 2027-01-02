//! View command handler.
//!
//! Implements the `view` subcommand for viewing a single SBOM.

use crate::config::ViewConfig;
use crate::model::{
    BomProfile, CanonicalId, Ecosystem, NormalizedSbom, Severity, VulnerabilityRef,
};
use crate::pipeline::{
    OutputTarget, ParsedSbom, auto_detect_format, parse_sbom_with_context, write_output,
};
use crate::quality::{ComplianceLevel, ComplianceRunConfig};
use crate::reports::{ReportConfig, ReportFormat, create_reporter_with_options};
#[cfg(feature = "tui")]
use crate::tui::{ViewApp, run_view_tui};
use anyhow::Result;
use std::collections::HashSet;

/// Run the view command
#[allow(clippy::needless_pass_by_value)]
pub fn run_view(config: ViewConfig) -> Result<i32> {
    super::ensure_output_format_supported(
        "view",
        config.output.format,
        super::REPORT_OUTPUT_FORMATS,
    )?;
    super::check_sarif_flags(
        config.output.format,
        config.output.sarif_base.as_deref(),
        config.output.sarif_category.as_deref(),
    )?;

    // Validate --severity before any parsing or (network) enrichment work so
    // a typo fails fast instead of after expensive I/O.
    let floor = config
        .min_severity
        .as_deref()
        .map(parse_severity)
        .transpose()?;

    // Resolve the compliance inputs once for the TUI, the reports and
    // `--validate-ntia`, exactly as `validate` does (the TUI used to drop the
    // clock and hand every standard the sidecar and the product class).
    let compliance = compliance_run(&config)?;

    let mut parsed = parse_sbom_with_context(&config.sbom_path, false)?;

    // Enrich with every source the configuration asks for, the way every
    // command does. A source that failed has said why on stderr.
    let enrichment =
        crate::pipeline::enrich_sbom_full(parsed.sbom_mut(), &config.enrichment, false);
    super::warn_enrichment_unavailable(&enrichment);
    super::require_vex_documents(&config.enrichment, &[&enrichment])?;
    // `--fail-on-vuln` is not judged on a vulnerability list that is
    // missing or short (exit 3).
    super::require_vuln_data(
        super::VulnGates::vuln_only(config.fail_on_vuln),
        enrichment.osv_missing(&config.enrichment),
    )?;

    super::warn_no_vuln_data(
        super::VulnGates::vuln_only(config.fail_on_vuln),
        &config.enrichment,
        "the SBOM lists",
        [parsed.sbom()],
    );

    // Judge the vulnerabilities BEFORE the list is narrowed: --ecosystem and
    // --vulnerable-only choose what is shown and must not mask the exit code.
    // --severity is the floor of the gate too, as it is in `diff`: the same
    // vulnerability used to fail the one command and pass the other.
    let vuln_reason = if config.fail_on_vuln {
        vulnerabilities_listed(parsed.sbom(), floor.as_ref())
    } else {
        None
    };

    // The display filters narrow the component list only. What judges the
    // SBOM (--validate-ntia, the compliance tab and its exports, the
    // quality score, the CRA section of a report) reads the whole SBOM,
    // `whole`, so its verdicts are those of `validate`.
    let whole = filter_view(&mut parsed, &config)?;

    // Output the result
    let output_target = OutputTarget::from_option(config.output.file.clone());
    let effective_output = auto_detect_format(config.output.format, &output_target);

    // Run NTIA validation if requested. A document on stdout stays the only
    // thing there: the verdict used to come before it, and `-o json` was no
    // JSON.
    let ntia_failed = if config.validate_ntia {
        let judged = whole.as_ref().unwrap_or_else(|| parsed.sbom());
        let mut out: Box<dyn std::io::Write> =
            if matches!(output_target, OutputTarget::Stdout) && is_document(effective_output) {
                Box::new(std::io::stderr())
            } else {
                Box::new(std::io::stdout())
            };
        !super::validate::print_ntia_validation(judged, &compliance, &mut out)?
    } else {
        false
    };

    // Resolve BOM profile (CLI override or auto-detect), of the whole SBOM
    // like the quality score it picks the scoring profile for.
    let bom_profile = config
        .bom_profile
        .unwrap_or_else(|| BomProfile::detect(whole.as_ref().unwrap_or_else(|| parsed.sbom())));
    tracing::info!("BOM profile: {bom_profile}");

    match effective_output {
        #[cfg(feature = "tui")]
        ReportFormat::Tui => {
            // The compliance tab, its exports and the quality tab judge the same
            // run as `validate`: one clock, and the sidecar and product class
            // only where `validate` applies them.
            let mut app = view_app(parsed, whole, bom_profile, compliance);
            app.export_template = config.output.export_template.clone();
            app.sla_policy = config.output.sla_days;

            // The sources that gave no data, in the footer
            if let Some(notice) =
                super::failed_enrichment_notice(&config.enrichment, &[&enrichment])
            {
                app.set_status_message(notice);
                app.status_sticky = true;
            }

            run_view_tui(&mut app, config.output.no_color)?;
        }
        _ => {
            // SARIF results point at the SBOM lines of their components, found
            // in the text before it is dropped. The CRA findings judge the whole
            // SBOM, so its components are the ones to locate.
            let sarif_artifact = if effective_output == ReportFormat::Sarif {
                Some(super::sarif_artifact(
                    &config.sbom_path,
                    config.output.sarif_base.as_deref(),
                    whole.as_ref().unwrap_or_else(|| parsed.sbom()),
                    parsed.raw_content(),
                )?)
            } else {
                None
            };
            parsed.drop_raw_content();
            output_view_report(
                &config,
                &compliance,
                parsed.sbom(),
                whole.as_ref().unwrap_or_else(|| parsed.sbom()),
                &output_target,
                sarif_artifact,
            )?;
        }
    }

    if let Some(reason) = vuln_reason {
        super::gates::say("Vulnerability gate", &reason);
        return Ok(crate::pipeline::exit_codes::VULNS_INTRODUCED);
    }
    // The verdict `validate --standard ntia` gives with the same code
    if ntia_failed {
        return Ok(crate::pipeline::exit_codes::CHANGES_DETECTED);
    }

    Ok(crate::pipeline::exit_codes::SUCCESS)
}

/// Why `--fail-on-vuln` fails on `sbom`: the vulnerabilities it lists at or
/// above `floor`, the most severe named first. `None` when it lists none.
///
/// One nobody rated counts under every floor ([`Severity::meets_minimum`]):
/// it is not known to be below it.
fn vulnerabilities_listed(sbom: &NormalizedSbom, floor: Option<&Severity>) -> Option<String> {
    let mut listed: Vec<_> = sbom
        .components
        .values()
        .flat_map(|component| {
            component
                .vulnerabilities
                .iter()
                .map(move |v| (component, v))
        })
        .collect();
    let rating = |v: &VulnerabilityRef| v.severity.clone().unwrap_or(Severity::Unknown);
    let mut judged = String::new();
    if let Some(floor) = floor {
        let name = floor.to_string().to_lowercase();
        let all = listed.len();
        listed.retain(|(_, v)| severity_meets_minimum(&rating(v), floor));
        if listed.len() < all {
            tracing::info!(
                "--fail-on-vuln does not judge {} below {name}",
                super::gates::plural(all - listed.len(), "vulnerability", "vulnerabilities"),
            );
        }
        let unrated = listed
            .iter()
            .filter(|(_, v)| rating(v) == Severity::Unknown)
            .count();
        judged = match unrated {
            0 => format!(" at or above {name}"),
            all if all == listed.len() => " with no rating".to_string(),
            _ => format!(" at or above {name} or with no rating"),
        };
    }
    if listed.is_empty() {
        return None;
    }
    listed.sort_by_key(|(_, v)| rating(v).priority());
    Some(format!(
        "the SBOM lists {}{judged}{}",
        super::gates::plural(listed.len(), "vulnerability", "vulnerabilities"),
        super::gates::named(listed.iter().map(|(component, v)| {
            super::gates::finding(&v.id, &component.name, component.version.as_deref())
        })),
    ))
}

/// Whether `format` is a document that other text on the same stream would
/// break, rather than text for a terminal.
const fn is_document(format: ReportFormat) -> bool {
    !matches!(
        format,
        ReportFormat::Auto
            | ReportFormat::Tui
            | ReportFormat::Summary
            | ReportFormat::Table
            | ReportFormat::SideBySide
    )
}

/// The compliance run of `view`: its `--as-of`, `--cra-product-class`, CRA
/// sidecar (`--cra-sidecar`, else the one next to the SBOM), PQC flags, rule
/// settings and component scope, resolved by the helper `validate` uses.
pub(crate) fn compliance_run(config: &ViewConfig) -> Result<ComplianceRunConfig> {
    let run = super::compliance_run_config_for(
        &config.sbom_path,
        config.cra_sidecar_path.as_deref(),
        config.cra_product_class.as_deref(),
        config.as_of.as_deref(),
        super::PqcOptions {
            mode: config.pqc_mode.unwrap_or_default(),
            profile: config.pqc_profile,
            cnsa_category: config.cnsa_category,
        },
        &super::RuleOptions {
            settings: config.rule_settings.clone(),
            include_excluded_scope: config.include_excluded_scope,
        },
    )?;
    // The compliance tab checks every standard.
    run.warn_on_unmatched_rules(ComplianceLevel::all(), "the standards");
    Ok(run)
}

/// Apply the view filters (`--severity`, `--ecosystem`,
/// `--vulnerable-only`) to the listed SBOM, and return the whole SBOM it was
/// when they removed a component: the SBOM the view's verdicts judge.
/// `None` when nothing was removed, so the listed SBOM is whole.
///
/// # Errors
///
/// An unrecognized `--severity` value.
pub(crate) fn filter_view(
    parsed: &mut ParsedSbom,
    config: &ViewConfig,
) -> Result<Option<NormalizedSbom>> {
    if let Some(ecosystem) = &config.ecosystem_filter {
        super::warn_unmatched_ecosystem("--ecosystem", ecosystem, [parsed.sbom()]);
    }
    let removed = filtered_out(parsed.sbom(), config)?;
    if removed.is_empty() {
        return Ok(None);
    }
    let whole = parsed.sbom().clone();
    remove_components(parsed.sbom_mut(), &removed);
    tracing::info!(
        "Filtered to {} components (removed {}); compliance and the quality score judge all {}",
        parsed.sbom().component_count(),
        removed.len(),
        whole.component_count()
    );
    Ok(Some(whole))
}

/// The `view` TUI for `parsed`, the SBOM the filters left. With `whole`,
/// the SBOM before filtering (see [`filter_view`]), the compliance tab, its
/// exports and the quality score judge `whole`, as `validate` does; the
/// tabs list `parsed`.
#[cfg(feature = "tui")]
pub(crate) fn view_app(
    parsed: ParsedSbom,
    whole: Option<NormalizedSbom>,
    bom_profile: BomProfile,
    compliance: ComplianceRunConfig,
) -> ViewApp {
    let (sbom, raw_content) = parsed.into_parts();
    match whole {
        Some(whole) => ViewApp::new_filtered(sbom, whole, &raw_content, bom_profile, compliance),
        None => ViewApp::new_with_compliance(sbom, &raw_content, bom_profile, compliance),
    }
}

/// Drop the components `removed` names, keeping the others in order.
fn remove_components(sbom: &mut NormalizedSbom, removed: &HashSet<CanonicalId>) {
    sbom.components.retain(|id, _| !removed.contains(id));
}

/// The canonical ids of the components the view filters remove.
///
/// Errors if `--severity` carries an unrecognized value (which previously
/// disabled severity filtering silently).
fn filtered_out(sbom: &NormalizedSbom, config: &ViewConfig) -> Result<HashSet<CanonicalId>> {
    // Parse minimum severity if provided (strict: unknown values hard-error)
    let min_severity = config
        .min_severity
        .as_deref()
        .map(parse_severity)
        .transpose()?;

    // Parse ecosystem filter if provided
    let ecosystem_filter = config.ecosystem_filter.as_deref().map(Ecosystem::from_name);

    // Collect keys to remove
    let keys_to_remove = sbom
        .components
        .iter()
        .filter_map(|(key, comp)| {
            // Check vulnerable_only filter
            if config.vulnerable_only && comp.vulnerabilities.is_empty() {
                return Some(key.clone());
            }

            // Check severity filter
            if let Some(min_sev) = &min_severity {
                // One nobody rated is not known to be below the threshold.
                let has_matching_vuln = comp.vulnerabilities.iter().any(|v| {
                    v.severity
                        .as_ref()
                        .is_none_or(|s| severity_meets_minimum(s, min_sev))
                });
                if !has_matching_vuln && !comp.vulnerabilities.is_empty() {
                    return Some(key.clone());
                }
                // If vulnerable_only is set and min_severity is set, only keep vulns meeting threshold
                if config.vulnerable_only && !has_matching_vuln {
                    return Some(key.clone());
                }
            }

            // Check ecosystem filter
            if ecosystem_filter.is_some() && comp.ecosystem != ecosystem_filter {
                return Some(key.clone());
            }

            None
        })
        .collect();
    Ok(keys_to_remove)
}

/// Parse a `--severity` filter value strictly.
///
/// An unrecognized value used to map to [`Severity::Unknown`] (threshold
/// order 0), which silently disabled the filter entirely — `--severity
/// banana` behaved like no filter at all. It is now a hard error listing the
/// valid values.
fn parse_severity(s: &str) -> Result<Severity> {
    Severity::threshold(s).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid --severity '{s}'; valid values: {}",
            Severity::THRESHOLDS.join(", ")
        )
    })
}

/// Whether a `--severity` filter at `minimum` keeps a vulnerability rated
/// `severity`: its rating is `minimum` or above, or nobody rated it
/// ([`Severity::meets_minimum`]).
pub fn severity_meets_minimum(severity: &Severity, minimum: &Severity) -> bool {
    severity.meets_minimum(minimum)
}

/// Output view report to file or stdout: the components of `sbom`, the SBOM
/// the filters left, and the CRA verdict on `judged`, the whole SBOM.
fn output_view_report(
    config: &ViewConfig,
    compliance: &ComplianceRunConfig,
    sbom: &NormalizedSbom,
    judged: &NormalizedSbom,
    output_target: &OutputTarget,
    sarif_artifact: Option<crate::reports::SarifArtifact>,
) -> Result<()> {
    let effective_output = auto_detect_format(config.output.format, output_target);

    // Pre-compute CRA compliance once for reporters, with the run resolved
    // in `run_view` (explicit values hard-error there).
    let cra_result = compliance.check(ComplianceLevel::CraPhase2, judged);

    let report_config = ReportConfig {
        report_types: vec![config.output.report_types],
        metadata: crate::reports::ReportMetadata {
            old_sbom_path: Some(config.sbom_path.to_string_lossy().to_string()),
            ..Default::default()
        },
        view_cra_compliance: Some(cra_result),
        sla: config.output.sla_days,
        sarif: match sarif_artifact {
            Some(artifact) => config.output.sarif_options().with_artifact(artifact),
            None => config.output.sarif_options(),
        },
        ..Default::default()
    };

    let use_color = output_target.use_color(config.output.no_color);
    let reporter = create_reporter_with_options(effective_output, use_color);
    let report = reporter.generate_view_report(sbom, &report_config)?;

    write_output(&report, output_target, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_severity() {
        assert!(matches!(parse_severity("critical"), Ok(Severity::Critical)));
        assert!(matches!(parse_severity("HIGH"), Ok(Severity::High)));
        assert!(matches!(parse_severity("Medium"), Ok(Severity::Medium)));
        assert!(matches!(parse_severity("low"), Ok(Severity::Low)));
    }

    #[test]
    fn test_parse_severity_rejects_unknown() {
        // Regression: unknown values mapped to Severity::Unknown (order 0),
        // which passed every vulnerability and silently disabled the filter.
        for bad in ["banana", "unknown", "info", "none", ""] {
            let err = parse_severity(bad).expect_err("should reject");
            let msg = err.to_string();
            assert!(msg.contains("invalid --severity"), "message: {msg}");
            assert!(
                msg.contains("critical, high, medium, low"),
                "message should list valid values: {msg}"
            );
        }
    }

    #[test]
    fn test_severity_meets_minimum() {
        assert!(severity_meets_minimum(&Severity::Critical, &Severity::High));
        assert!(severity_meets_minimum(&Severity::High, &Severity::High));
        assert!(!severity_meets_minimum(&Severity::Medium, &Severity::High));
        assert!(!severity_meets_minimum(&Severity::Low, &Severity::High));
    }

    #[test]
    fn a_rating_below_low_does_not_meet_low_and_no_rating_meets_every_minimum() {
        assert!(!severity_meets_minimum(&Severity::Info, &Severity::Low));
        assert!(!severity_meets_minimum(&Severity::None, &Severity::Low));
        for minimum in [
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert!(severity_meets_minimum(&Severity::Unknown, &minimum));
        }
    }

    #[test]
    fn test_severity_order() {
        assert!(severity_meets_minimum(&Severity::Critical, &Severity::Low));
        assert!(severity_meets_minimum(
            &Severity::Critical,
            &Severity::Medium
        ));
        assert!(severity_meets_minimum(&Severity::Critical, &Severity::High));
        assert!(severity_meets_minimum(
            &Severity::Critical,
            &Severity::Critical
        ));
    }

    fn test_view_config(min_severity: Option<&str>) -> ViewConfig {
        ViewConfig {
            sbom_path: std::path::PathBuf::from("test.json"),
            output: crate::config::OutputConfig {
                format: ReportFormat::Summary,
                file: None,
                report_types: crate::reports::ReportType::All,
                no_color: false,
                streaming: None,
                export_template: None,
                sarif_base: None,
                sarif_category: None,
                sarif_max_results: None,
                cra_violations: false,
                sla_days: crate::diff::SlaPolicy::default(),
            },
            validate_ntia: false,
            min_severity: min_severity.map(str::to_string),
            vulnerable_only: false,
            ecosystem_filter: None,
            fail_on_vuln: false,
            bom_profile: None,
            enrichment: crate::config::EnrichmentConfig::default(),
            cra_sidecar_path: None,
            cra_product_class: None,
            as_of: None,
            pqc_mode: None,
            pqc_profile: None,
            cnsa_category: None,
            rule_settings: crate::quality::RuleSettings::new(),
            include_excluded_scope: false,
        }
    }

    #[test]
    fn test_view_filters_no_filters() {
        let sbom = NormalizedSbom::default();
        let config = test_view_config(None);

        let removed = filtered_out(&sbom, &config).expect("no filters should succeed");
        assert!(removed.is_empty());
    }

    #[test]
    fn test_view_filters_invalid_severity_errors() {
        let sbom = NormalizedSbom::default();
        let config = test_view_config(Some("banana"));

        let err = filtered_out(&sbom, &config).expect_err("should reject");
        assert!(err.to_string().contains("invalid --severity"));
    }

    /// `--ecosystem go` listed the Cargo packages too: the filter looked for
    /// "go" inside "cargo".
    #[test]
    fn the_ecosystem_filter_compares_the_whole_name() {
        use crate::model::Component;
        let mut sbom = NormalizedSbom::default();
        for (name, ecosystem) in [
            ("cobra", Some(Ecosystem::Golang)),
            ("serde", Some(Ecosystem::Cargo)),
            ("rails", Some(Ecosystem::RubyGems)),
            ("unknown", None),
        ] {
            let mut component = Component::new(name.to_string(), name.to_string());
            component.ecosystem = ecosystem;
            sbom.add_component(component);
        }
        let listed = |filter: &str| {
            let mut config = test_view_config(None);
            config.ecosystem_filter = Some(filter.to_string());
            let removed = filtered_out(&sbom, &config).expect("filters");
            sbom.components
                .iter()
                .filter(|(id, _)| !removed.contains(*id))
                .map(|(_, component)| component.name.as_str())
                .collect::<Vec<_>>()
        };
        for go in ["go", "Go", "golang"] {
            assert_eq!(listed(go), ["cobra"], "{go}");
        }
        assert_eq!(listed("cargo"), ["serde"]);
        assert_eq!(listed("rubygems"), ["rails"]);
        assert_eq!(listed("gem"), ["rails"]);
        assert!(listed("car").is_empty());
    }

    /// A filter that removes components keeps the whole SBOM aside for the
    /// verdicts; one that removes nothing keeps nothing aside.
    #[test]
    fn filter_view_keeps_the_whole_sbom_when_it_removes_components() {
        use crate::model::{Component, VulnerabilityRef, VulnerabilitySource};
        let mut sbom = NormalizedSbom::default();
        let mut vulnerable = Component::new("axios".to_string(), "axios".to_string());
        vulnerable.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2023-45857".to_string(),
            VulnerabilitySource::Osv,
        ));
        sbom.add_component(vulnerable);
        sbom.add_component(Component::new("zod".to_string(), "zod".to_string()));
        let parsed = || ParsedSbom::new(sbom.clone(), String::new());

        let mut config = test_view_config(None);
        let mut unfiltered = parsed();
        assert!(
            filter_view(&mut unfiltered, &config)
                .expect("filters")
                .is_none()
        );
        assert_eq!(unfiltered.sbom().component_count(), 2);

        config.vulnerable_only = true;
        let mut listed = parsed();
        let whole = filter_view(&mut listed, &config).expect("filters");
        assert_eq!(listed.sbom().component_count(), 1);
        assert_eq!(whole.map(|w| w.component_count()), Some(2));
    }
}
