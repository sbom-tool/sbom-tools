//! Validate command handler.
//!
//! Implements the `validate` subcommand for validating SBOMs against compliance standards.

use super::gates::plural;
use crate::model::NormalizedSbom;
use crate::pipeline::{
    OutputTarget, exit_codes, is_stdin_path, parse_sbom_with_context, write_output,
};
use crate::quality::{
    ComplianceLevel, ComplianceResult, ComplianceRunConfig, StandardSelector, ViolationSeverity,
};
use crate::reports::escape::sanitize_line;
use crate::reports::{
    AssessedSbom, ReportFormat, SarifOptions, Tool, generate_compliance_json_at,
    generate_compliance_sarif_with,
};
use anyhow::Result;
use std::path::PathBuf;

/// Output formats the `validate` command has a real renderer for.
/// `auto`/`summary` render the plain-text report; everything else here is a
/// dedicated machine-readable emitter. All other [`ReportFormat`] values are
/// rejected up front instead of silently falling back to text.
pub const VALIDATE_OUTPUT_FORMATS: &[ReportFormat] = &[
    ReportFormat::Auto,
    ReportFormat::Summary,
    ReportFormat::Json,
    ReportFormat::Sarif,
    ReportFormat::OscalJson,
];

/// Layout of `validate -o json` (`--json-schema`).
///
/// There is one. The pre-0.4 layout (`v1`: a bare result object for one
/// standard, an array of them for several) was deprecated in v0.4 and
/// removed in v0.5.0; the option stays for the layout that follows `v2`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ValidateJsonSchema {
    /// The `sbom-tools/compliance/v2` envelope: one object for any number
    /// of standards
    #[default]
    V2,
}

/// Run the validate command, returning the desired exit code.
///
/// # Exit codes
/// - [`exit_codes::SUCCESS`] (0): compliant (no errors; no warnings when
///   `--fail-on-warning` is set). A standard that does not apply to the SBOM
///   counts as compliant unless `require_applicable` is set.
/// - [`exit_codes::COMPLIANCE_ERRORS`] (1): one or more compliance errors
///   found, a finding of a `fail_on` rule (`--fail-on`) at any severity, or
///   (with `require_applicable`) a standard did not apply
/// - [`exit_codes::COMPLIANCE_WARNINGS`] (2): warnings found with
///   `--fail-on-warning`
///
/// The codes follow the severities the rule settings (`rules`: `--rule`,
/// the config file's `compliance.rules`) set, and a finding of a rule that
/// is off counts toward none of them.
///
/// These gate codes only apply to runs that completed a validation. A
/// usage/configuration error surfaced from this function (unsupported output
/// format, invalid `--as-of` or `--cra-product-class`, broken explicit
/// sidecar, `--pqc-profile` or `--cnsa-category` without
/// `--pqc-mode deadline`) propagates as an `Err`, which the binary's `main()` maps to
/// [`exit_codes::ERROR`] (3) — the code clap's own argument-parse errors
/// exit with too, so exit 2 only ever means the warnings gate.
///
/// The caller is responsible for calling `std::process::exit()` with the
/// returned code when it is non-zero.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn run_validate(
    sbom_path: PathBuf,
    standards: Vec<StandardSelector>,
    output: ReportFormat,
    output_file: Option<PathBuf>,
    fail_on_warning: bool,
    summary: bool,
    cra_sidecar_path: Option<PathBuf>,
    cra_product_class: Option<String>,
    as_of: Option<&str>,
    require_applicable: bool,
    json_schema: ValidateJsonSchema,
    sarif_base: Option<PathBuf>,
    sarif_category: Option<String>,
    sarif_include_passes: bool,
    sarif_max_results: usize,
    pqc: super::PqcOptions,
    rules: &super::RuleOptions,
    fail_on: &[&'static str],
) -> Result<i32> {
    // `--summary` overrides `--output` (documented on the flag), so the
    // requested format is never rendered and must not be gated.
    if !summary {
        super::ensure_output_format_supported("validate", output, VALIDATE_OUTPUT_FORMATS)?;
        super::check_sarif_flags(output, sarif_base.as_deref(), sarif_category.as_deref())?;
    }
    // The run's inputs: the pinned clock, the product class, the CRA
    // sidecar (explicit, else found next to the SBOM), the PQC mode, the
    // rule settings and the component scope, resolved like every other
    // compliance command's. The run configuration hands each level the
    // inputs it reads.
    let compliance = super::compliance_run_config_for(
        &sbom_path,
        cra_sidecar_path.as_deref(),
        cra_product_class.as_deref(),
        as_of,
        pqc,
        rules,
    )?;
    anyhow::ensure!(
        !standards.is_empty(),
        "no compliance standard selected; pass --standard (valid values: {})",
        StandardSelector::valid_values()
    );
    let levels = selected_levels(&standards);
    compliance.warn_on_unmatched_rules(&levels, "the selected standards");
    warn_on_untrippable_fail_on(fail_on, &levels, &compliance);

    let parsed = parse_sbom_with_context(&sbom_path, false)?;
    // One instant for the whole run: `--as-of`, else the wall clock now, to
    // the second. Every standard is judged at it, and the machine outputs
    // state it (`as_of` in -o json, the OSCAL timestamps). It is read after
    // the SBOM: a generator that pipes into this run stamps its document when
    // it is done, and this run started before that.
    let judged_at = compliance.judged_at();
    let compliance = compliance.with_as_of(judged_at);
    let results = compliance.check_levels(&levels, parsed.sbom());

    // Inputs that make machine output reproducible: -o json, SARIF and
    // OSCAL describe the SBOM (its SHA-256, format, file name and how it was
    // read) and state the instant it was judged at; OSCAL derives its UUIDs
    // from both, and also describes the components its findings are about.
    // SARIF results point at the SBOM lines of their components, and list
    // the passed checks only under --sarif-include-passes.
    let mut assessed = AssessedSbom::new(parsed.sbom(), parsed.raw_content().as_bytes());
    if !is_stdin_path(&sbom_path) {
        assessed = assessed.with_file_name(&sbom_path);
    }
    let mut sarif = SarifOptions::new()
        .with_passes(sarif_include_passes)
        .with_max_results(sarif_max_results);
    if !summary && output == ReportFormat::Sarif {
        sarif = sarif
            .with_artifact(super::sarif_artifact(
                &sbom_path,
                sarif_base.as_deref(),
                parsed.sbom(),
                parsed.raw_content(),
            )?)
            .with_subject(&assessed, judged_at);
        if let Some(category) = sarif_category {
            sarif = sarif.with_category(category);
        }
    }
    let provenance = OutputProvenance {
        assessed,
        judged_at,
        sarif,
    };

    if summary {
        write_compliance_summary(&results, output_file)?;
    } else if let [result] = &results[..] {
        write_compliance_output(result, output, output_file, &provenance, json_schema)?;
    } else {
        // Multi-standard: merge results for output
        write_multi_compliance_output(&results, output, output_file, &provenance, json_schema)?;
    }

    // Every reason for exit 1 is given, each on its own line: the errors, a
    // standard that did not evaluate the SBOM (a failed gate under
    // `--require-applicable`, not a pass), and the findings of a `--fail-on`
    // rule, which fail the run whatever their severity.
    let mut failures = Vec::new();
    failures.extend(counts_by_standard(&results, "error", "errors", |r| {
        r.error_count
    }));
    if require_applicable {
        failures.extend(results.iter().filter(|r| !r.is_applicable()).map(|r| {
            format!(
                "{} does not apply to this SBOM (--require-applicable)",
                r.level.name()
            )
        }));
    }
    failures.extend(
        fail_on_findings(&results, fail_on)
            .iter()
            .map(|(rule_id, findings)| {
                format!(
                    "{} of {rule_id} (--fail-on)",
                    plural(*findings, "finding", "findings")
                )
            }),
    );
    if !failures.is_empty() {
        for reason in &failures {
            super::gates::say("Compliance gate", reason);
        }
        return Ok(exit_codes::COMPLIANCE_ERRORS);
    }
    if fail_on_warning
        && let Some(warnings) =
            counts_by_standard(&results, "warning", "warnings", |r| r.warning_count)
    {
        super::gates::say(
            "Compliance gate",
            &format!("{warnings} (--fail-on-warning)"),
        );
        return Ok(exit_codes::COMPLIANCE_WARNINGS);
    }

    Ok(exit_codes::SUCCESS)
}

/// How many findings of one severity each of `results` has, naming the
/// standards that have any: `11 errors in NTIA Minimum Elements, 2 errors in
/// CNSA 2.0`. `None` when none has one.
fn counts_by_standard(
    results: &[ComplianceResult],
    one: &str,
    many: &str,
    count: impl Fn(&ComplianceResult) -> usize,
) -> Option<String> {
    let counts: Vec<String> = results
        .iter()
        .filter(|result| count(result) > 0)
        .map(|result| {
            format!(
                "{} in {}",
                plural(count(result), one, many),
                result.level.name()
            )
        })
        .collect();
    (!counts.is_empty()).then(|| counts.join(", "))
}

/// The `fail_on` rules `results` report findings of, with how many each
/// reports, in `fail_on` order.
fn fail_on_findings(
    results: &[ComplianceResult],
    fail_on: &[&'static str],
) -> Vec<(&'static str, usize)> {
    fail_on
        .iter()
        .filter_map(|rule_id| {
            let findings = results
                .iter()
                .flat_map(|r| &r.violations)
                .filter(|v| v.rule_id == *rule_id)
                .count();
            (findings > 0).then_some((*rule_id, findings))
        })
        .collect()
}

/// Warn about each `--fail-on` rule that can never fail this run: no
/// selected standard reports it, or the run's rule settings turn it off.
fn warn_on_untrippable_fail_on(
    fail_on: &[&'static str],
    levels: &[ComplianceLevel],
    compliance: &ComplianceRunConfig,
) {
    for rule_id in fail_on {
        if !levels
            .iter()
            .any(|level| crate::quality::rules_for_level(*level).contains(rule_id))
        {
            tracing::warn!(
                "--fail-on {rule_id} can never fail this run: the selected standards report no \
                 {rule_id} finding"
            );
        } else if let Some((crate::quality::RuleSetting::Off, source)) =
            compliance.rule_settings().get(rule_id)
        {
            tracing::warn!(
                "--fail-on {rule_id} can never fail this run: {} turns the rule off",
                source.label()
            );
        }
    }
}

/// The levels `standards` select, each once, in the order it was first
/// selected. A repeat (`--standard cra,cra-phase2` names CRA Phase 2 twice)
/// would report every finding twice, and in SARIF as a second alert, so it is
/// dropped with a warning on stderr.
fn selected_levels(standards: &[StandardSelector]) -> Vec<ComplianceLevel> {
    let (kept, repeats) = StandardSelector::dedup_by_level(standards);
    for repeat in repeats {
        tracing::warn!(
            "standard {repeat} ({}) is selected more than once; checking it once",
            repeat.level().name()
        );
    }
    kept.into_iter().map(StandardSelector::level).collect()
}

/// What a machine-readable report needs to know about the run itself.
struct OutputProvenance<'a> {
    /// The validated SBOM, with the SHA-256 of the bytes read and the name
    /// of its file.
    assessed: AssessedSbom<'a>,
    /// The instant every standard was judged at.
    judged_at: jiff::Timestamp,
    /// How `-o sarif` renders the results: the SBOM file they point into,
    /// their category and whether passed checks are listed.
    sarif: SarifOptions,
}

fn write_compliance_output(
    result: &ComplianceResult,
    output: ReportFormat,
    output_file: Option<PathBuf>,
    provenance: &OutputProvenance<'_>,
    json_schema: ValidateJsonSchema,
) -> Result<()> {
    let target = OutputTarget::from_option(output_file);

    let content = match output {
        ReportFormat::Json => match json_schema {
            ValidateJsonSchema::V2 => generate_compliance_json_at(
                std::slice::from_ref(result),
                &provenance.assessed,
                provenance.judged_at,
            )?,
        },
        ReportFormat::Sarif => generate_compliance_sarif_with(result, &provenance.sarif)?,
        ReportFormat::OscalJson => crate::reports::oscal::generate_assessment_results_at(
            std::slice::from_ref(result),
            &provenance.assessed,
            provenance.judged_at,
        )?,
        _ => format_compliance_text(result),
    };

    write_output(&content, &target, false)?;
    Ok(())
}

/// What `--summary` writes: an entry for each standard, as `-o json` has a
/// result for each. It was an object for one standard and a list for two.
#[derive(serde::Serialize)]
struct SummaryDocument<'a> {
    tool: Tool,
    /// The only entry, when there is one: its fields are at the top level
    /// too, where a script for a badge reads them.
    #[serde(flatten)]
    only: Option<&'a ComplianceSummary>,
    results: &'a [ComplianceSummary],
}

/// Compact summary for CI badge generation
#[derive(serde::Serialize)]
struct ComplianceSummary {
    standard: String,
    /// Whether the standard actually evaluated the SBOM. When false,
    /// `compliant` is the documented always-true N/A contract and `score`
    /// is null — dashboards must not read either as a pass.
    applicable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_applicable_reason: Option<String>,
    compliant: bool,
    score: Option<u8>,
    errors: usize,
    warnings: usize,
    info: usize,
    /// Findings the rule settings turned off; omitted when none.
    #[serde(skip_serializing_if = "is_zero")]
    suppressed: usize,
    /// Components the package rules left out for their excluded scope;
    /// omitted when none.
    #[serde(skip_serializing_if = "is_zero")]
    excluded_components: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(count: &usize) -> bool {
    *count == 0
}

fn compliance_summary(result: &ComplianceResult) -> ComplianceSummary {
    let not_applicable_reason = match &result.applicability {
        crate::quality::Applicability::NotApplicable(reason) => Some(reason.clone()),
        crate::quality::Applicability::Applicable => None,
    };
    ComplianceSummary {
        standard: result.level.name().to_string(),
        applicable: result.is_applicable(),
        not_applicable_reason,
        compliant: result.is_compliant,
        score: result.score(),
        errors: result.error_count,
        warnings: result.warning_count,
        info: result.info_count,
        suppressed: result.suppressed_count(),
        excluded_components: result.excluded_components,
    }
}

fn write_compliance_summary(
    results: &[ComplianceResult],
    output_file: Option<PathBuf>,
) -> Result<()> {
    let target = OutputTarget::from_option(output_file);
    let results: Vec<ComplianceSummary> = results.iter().map(compliance_summary).collect();
    let content = serde_json::to_string(&SummaryDocument {
        tool: Tool::THIS,
        only: match &results[..] {
            [only] => Some(only),
            _ => None,
        },
        results: &results,
    })
    .map_err(|e| anyhow::anyhow!("Failed to serialize summary: {e}"))?;
    write_output(&content, &target, false)?;
    Ok(())
}

fn write_multi_compliance_output(
    results: &[ComplianceResult],
    output: ReportFormat,
    output_file: Option<PathBuf>,
    provenance: &OutputProvenance<'_>,
    json_schema: ValidateJsonSchema,
) -> Result<()> {
    let target = OutputTarget::from_option(output_file);

    let content = match output {
        ReportFormat::Json => match json_schema {
            ValidateJsonSchema::V2 => {
                generate_compliance_json_at(results, &provenance.assessed, provenance.judged_at)?
            }
        },
        ReportFormat::Sarif => {
            crate::reports::generate_multi_compliance_sarif_with(results, &provenance.sarif)?
        }
        ReportFormat::OscalJson => crate::reports::oscal::generate_assessment_results_at(
            results,
            &provenance.assessed,
            provenance.judged_at,
        )?,
        _ => {
            let mut parts = Vec::new();
            for result in results {
                parts.push(format_compliance_text(result));
            }
            parts.join("\n---\n\n")
        }
    };

    write_output(&content, &target, false)?;
    Ok(())
}

/// The "N checks passed" line under a result's status, when it passed any.
fn passed_checks_line(result: &ComplianceResult) -> Option<String> {
    match result.passed.len() {
        0 => None,
        1 => Some("1 check passed".to_string()),
        n => Some(format!("{n} checks passed")),
    }
}

/// Render a compliance result as plain text, one finding per three lines:
/// the finding (its severity, rule id, category, requirement and element),
/// its message, and a `fix:` line with the remediation for the SBOM's
/// format. Before the `fix:` line, a finding that read a value adds an
/// `observed:` line with the value and the field it was read from, a
/// finding `--pqc-mode deadline` dates adds a `deadline:` line with the date
/// and its source, and a finding whose rule the run sets (`--rule`) adds a
/// `severity:` line naming the setting's source and the severity the check
/// gave it. Under the status, an `Excluded:` line counts the components
/// left out for their excluded scope. The checks the standard did not
/// evaluate follow the findings, under `Not evaluated:`, one line per
/// reason, and then the rules the settings turned off, under
/// `Suppressed by settings:`, one line per rule.
///
/// Requirement, element, message, observed value and the N/A reason can
/// carry SBOM-supplied text (component names, versions, purls), so each
/// passes through [`sanitize_line`]: a crafted name must not be able to start
/// a new line (CI runners such as GitHub Actions parse a line beginning with
/// `::error` as a workflow command) or smuggle terminal escape or bidi
/// sequences. The remediation, field and reasons are sanitized too: a
/// deserialized result carries whatever text its payload held.
fn format_compliance_text(result: &ComplianceResult) -> String {
    let mut lines = Vec::new();
    lines.push(format!("Compliance ({})", result.level.name()));
    if let crate::quality::Applicability::NotApplicable(reason) = &result.applicability {
        lines.push(format!(
            "Status: NOT APPLICABLE — {}",
            sanitize_line(reason)
        ));
    } else {
        lines.push(format!(
            "Status: {} ({} errors, {} warnings, {} info)",
            if result.is_compliant {
                "COMPLIANT"
            } else {
                "NON-COMPLIANT"
            },
            result.error_count,
            result.warning_count,
            result.info_count
        ));
    }
    // Passed checks are no findings: a count, never a finding line.
    if let Some(passed) = passed_checks_line(result) {
        lines.push(passed);
    }
    if result.excluded_components > 0 {
        lines.push(format!(
            "Excluded: {} with scope excluded, left out of the package rules \
             (--include-excluded-scope judges them)",
            plural(result.excluded_components, "component", "components")
        ));
    }
    lines.push(String::new());

    if result.violations.is_empty() {
        lines.push("No violations found.".to_string());
    }

    for v in &result.violations {
        let severity = severity_label(v.severity);
        let element = v.element.as_deref().unwrap_or("-");
        lines.push(format!(
            "[{}] {} | {} | {} | {}",
            severity,
            v.rule_id,
            v.category.name(),
            sanitize_line(&v.requirement),
            sanitize_line(element)
        ));
        lines.push(format!("  {}", sanitize_line(&v.message)));
        if let Some(observed) = &v.observed {
            let field = v
                .field
                .as_deref()
                .map(|field| format!(" in {}", sanitize_line(field)))
                .unwrap_or_default();
            lines.push(format!(
                "  observed: \"{}\"{field}",
                sanitize_line(observed)
            ));
        }
        if let Some(deadline) = &v.deadline {
            lines.push(format!(
                "  deadline: {} ({})",
                deadline.date,
                sanitize_line(&deadline.source)
            ));
        }
        if let Some(severity_override) = &v.severity_override {
            lines.push(format!(
                "  severity: {} from {} (default {})",
                severity_label(v.severity),
                severity_override.source.label(),
                severity_label(severity_override.default)
            ));
        }
        lines.push(format!(
            "  fix: {}",
            sanitize_line(&v.remediation_guidance())
        ));
    }

    if let Some(section) = not_evaluated_lines(result) {
        lines.push(String::new());
        lines.extend(section);
    }
    if let Some(section) = suppressed_lines(result) {
        lines.push(String::new());
        lines.extend(section);
    }

    lines.join("\n")
}

/// The `Not evaluated:` section of a result that skipped checks: one line
/// per reason, naming its rules in report order, so the four hardware
/// checks a software-only SBOM skips share a line.
fn not_evaluated_lines(result: &ComplianceResult) -> Option<Vec<String>> {
    if result.evaluated.is_empty() {
        return None;
    }
    let mut by_reason: Vec<(&str, Vec<&str>)> = Vec::new();
    for entry in &result.evaluated {
        match by_reason
            .iter_mut()
            .find(|(reason, _)| *reason == entry.reason)
        {
            Some((_, rules)) => rules.push(entry.rule_id),
            None => by_reason.push((&entry.reason, vec![entry.rule_id])),
        }
    }
    let mut lines = vec!["Not evaluated:".to_string()];
    lines.extend(
        by_reason
            .into_iter()
            .map(|(reason, rules)| format!("  {}: {}", rules.join(", "), sanitize_line(reason))),
    );
    Some(lines)
}

/// The label a finding line shows for `severity`.
const fn severity_label(severity: ViolationSeverity) -> &'static str {
    match severity {
        ViolationSeverity::Error => "ERROR",
        ViolationSeverity::Warning => "WARN",
        ViolationSeverity::Info => "INFO",
    }
}

/// The `Suppressed by settings:` section of a result whose rule settings
/// turned findings off: one line per rule, with how many findings it
/// dropped and where the `off` setting comes from. It follows
/// `Not evaluated:`, the checks that did not run: a suppressed rule's check
/// did run, and its findings exist.
fn suppressed_lines(result: &ComplianceResult) -> Option<Vec<String>> {
    if result.suppressed.is_empty() {
        return None;
    }
    let mut lines = vec!["Suppressed by settings:".to_string()];
    lines.extend(result.suppressed.iter().map(|rule| {
        format!(
            "  {}: {} turned off by {}",
            sanitize_line(&rule.rule_id),
            plural(rule.findings, "finding", "findings"),
            rule.source.label()
        )
    }));
    Some(lines)
}

/// Run the engine's NtiaMinimum check with `compliance`'s inputs and write a
/// compact PASSED/FAILED summary to `out`. Used by `view --validate-ntia`;
/// gating errors are listed, each with a `fix:` line, and warnings go to the
/// log. Returns whether the SBOM passes.
pub fn print_ntia_validation(
    sbom: &NormalizedSbom,
    compliance: &ComplianceRunConfig,
    out: &mut dyn std::io::Write,
) -> std::io::Result<bool> {
    let result = compliance.check(ComplianceLevel::NtiaMinimum, sbom);
    for v in result.violations_by_severity(ViolationSeverity::Warning) {
        tracing::warn!("{}", v.message);
    }
    if result.is_compliant {
        tracing::info!("SBOM passes NTIA minimum elements validation");
        writeln!(out, "NTIA Validation: PASSED")?;
    } else {
        tracing::warn!("SBOM has {} NTIA validation errors", result.error_count);
        writeln!(out, "NTIA Validation: FAILED")?;
        for v in result.violations_by_severity(ViolationSeverity::Error) {
            writeln!(out, "  - {}", sanitize_line(&v.message))?;
            writeln!(out, "    fix: {}", sanitize_line(&v.remediation_guidance()))?;
        }
    }
    Ok(result.is_compliant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn print_ntia_validation_says_and_returns_the_verdict() {
        let mut out = Vec::new();
        let passes = print_ntia_validation(
            &NormalizedSbom::default(),
            &ComplianceRunConfig::default(),
            &mut out,
        )
        .expect("written");
        assert!(!passes, "an empty SBOM has no minimum elements");
        let out = String::from_utf8(out).expect("utf-8");
        assert!(out.starts_with("NTIA Validation: FAILED\n  - "), "{out}");
        assert!(out.contains("\n    fix: "), "{out}");
    }

    /// The text report counts passed checks under the status and lists none
    /// of them as a finding.
    #[test]
    fn text_counts_passed_checks_and_lists_no_pass() {
        let pass = |name: &str| crate::quality::PassedCheck {
            rule_id: "SBOM-PQC-009",
            message: format!("'{name}' uses NIST-approved PQC algorithm (FIPS 203/204/205)"),
            element: Some(name.to_string()),
            component_id: Some(format!("crypto/algorithm/{name}")),
            finding_detail: None,
            requirement: "FIPS 203/204/205: approved".to_string(),
            standard_refs: Cow::Borrowed(&[]),
        };
        let result = ComplianceResult::new(ComplianceLevel::NistPqc, Vec::new())
            .with_passed(vec![pass("ML-KEM-1024"), pass("ML-DSA-87")]);
        let text = format_compliance_text(&result);
        assert_eq!(
            text.lines().take(3).collect::<Vec<_>>(),
            [
                "Compliance (NIST PQC Readiness)",
                "Status: COMPLIANT (0 errors, 0 warnings, 0 info)",
                "2 checks passed",
            ],
            "{text}"
        );
        assert!(text.contains("No violations found."), "{text}");
        assert!(!text.contains("NIST-approved"), "no pass is listed: {text}");

        let none = ComplianceResult::new(ComplianceLevel::NistPqc, Vec::new());
        assert!(!format_compliance_text(&none).contains("passed"));
        let one = none.with_passed(vec![pass("XMSS")]);
        assert!(format_compliance_text(&one).contains("\n1 check passed\n"));
    }

    fn text_of(level: ComplianceLevel, sbom: &str) -> String {
        let sbom = crate::parse_sbom_str(sbom).expect("fixture parses");
        let as_of =
            crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant");
        let result = crate::quality::ComplianceChecker::new(level)
            .with_as_of(as_of)
            .check(&sbom);
        format_compliance_text(&result)
    }

    const SPDX_MINIMAL: &str = include_str!("../../tests/fixtures/spdx/minimal.spdx.json");

    /// Each finding line names its rule, so a text finding matches its SARIF
    /// alert and JSON entry; a finding that read a value says what and where.
    #[test]
    fn text_names_the_rule_and_the_observed_value() {
        let text = text_of(ComplianceLevel::FdaMedicalDevice, SPDX_MINIMAL);
        assert!(
            text.lines()
                .any(|l| l.starts_with("[ERROR] SBOM-FDA-HASH | Integrity Information | ")),
            "{text}"
        );
        let lines: Vec<&str> = text.lines().collect();
        let observed = lines
            .iter()
            .position(|l| *l == "  observed: \"SHA-256:abc123def456...\" in packages[].checksums[]")
            .unwrap_or_else(|| panic!("no observed line in:\n{text}"));
        assert!(lines[observed + 1].starts_with("  fix: "), "{text}");
        assert!(!text.contains("Not evaluated:"), "{text}");
    }

    /// The checks a standard skipped follow the findings, one line per
    /// reason naming its rules.
    #[test]
    fn text_lists_the_checks_not_evaluated() {
        let text = text_of(ComplianceLevel::Cisa2026, SPDX_MINIMAL);
        assert!(
            text.ends_with(
                "\n\nNot evaluated:\n  \
                 SBOM-CISA2026-SIGNATURE: SPDX 2.x cannot carry a document signature\n  \
                 SBOM-CISA2026-GENERATION-CONTEXT: SPDX 2.x has no field for the lifecycle phase\n  \
                 SBOM-CISA2026-COVERAGE: SPDX 2.x cannot declare the completeness of its inventory"
            ),
            "{text}"
        );

        let text = text_of(
            ComplianceLevel::CraPhase2,
            include_str!("../../tests/fixtures/cra/cra-compliant.cdx.json"),
        );
        assert!(
            text.contains(
                "\n  SBOM-CRA-PRE-8-RQ-02-PRODUCER, SBOM-CRA-PRE-8-RQ-02-IDENTIFIER, \
                 SBOM-CRA-PRE-8-RQ-02-FIRMWARE-VERSION, SBOM-CRA-PRE-8-RQ-02-DEVICE-FIRMWARE: \
                 the SBOM lists no device, firmware or device-driver component"
            ),
            "{text}"
        );
        assert!(
            text.contains("\n  SBOM-CRA-ANNEX-IV, SBOM-CRA-ANNEX-VIII: the check depends on"),
            "{text}"
        );
    }

    /// The text report cleans what a deserialized result carries, like any
    /// other SBOM text: an observed value cannot start a line.
    #[test]
    fn text_cleans_an_observed_value() {
        let violation: crate::quality::Violation = serde_json::from_value(serde_json::json!({
            "severity": "Error", "category": "SupplierInfo", "message": "m", "element": null,
            "requirement": "r", "rule_id": "SBOM-NTIA-SUPPLIER",
            "field": "components[].supplier.name", "observed": "x\n::error::forged\u{1b}[31m"
        }))
        .expect("violation deserializes");
        let result = ComplianceResult::new(ComplianceLevel::NtiaMinimum, vec![violation]);
        let text = format_compliance_text(&result);
        assert!(
            text.contains(
                "\n  observed: \"x\\n::error::forged[31m\" in components[].supplier.name\n"
            ),
            "{text}"
        );
        assert!(
            !text.lines().any(|l| l.trim_start().starts_with("::")),
            "{text}"
        );
    }

    #[test]
    fn rejects_unsupported_output_format_before_reading_sbom() {
        // html/markdown/etc. used to silently fall through to the text
        // renderer; they must now fail fast (before the SBOM is even read —
        // the path here does not exist).
        for format in [
            ReportFormat::Html,
            ReportFormat::Markdown,
            ReportFormat::Csv,
            ReportFormat::Ndjson,
            ReportFormat::Table,
            ReportFormat::SideBySide,
            ReportFormat::Tui,
        ] {
            let err = run_validate(
                PathBuf::from("/nonexistent/never-read.cdx.json"),
                vec![StandardSelector::Ntia],
                format,
                None,
                false,
                false,
                None,
                None,
                None,
                false,
                ValidateJsonSchema::V2,
                None,
                None,
                false,
                crate::reports::DEFAULT_SARIF_MAX_RESULTS,
                crate::cli::PqcOptions::default(),
                &crate::cli::RuleOptions::default(),
                &[],
            )
            .expect_err("unsupported format must be rejected");
            let msg = err.to_string();
            assert!(
                msg.contains("not supported by `sbom-tools validate`"),
                "unexpected error for {format}: {msg}"
            );
            assert!(
                msg.contains("oscal-json") && msg.contains("sarif"),
                "error must list the supported formats: {msg}"
            );
        }
    }

    #[test]
    fn rejects_empty_standard_list() {
        let err = run_validate(
            PathBuf::from("/nonexistent/never-read.cdx.json"),
            Vec::new(),
            ReportFormat::Summary,
            None,
            false,
            false,
            None,
            None,
            None,
            false,
            ValidateJsonSchema::V2,
            None,
            None,
            false,
            crate::reports::DEFAULT_SARIF_MAX_RESULTS,
            crate::cli::PqcOptions::default(),
            &crate::cli::RuleOptions::default(),
            &[],
        )
        .expect_err("empty standard list must be rejected");
        assert!(err.to_string().contains("no compliance standard selected"));
    }

    #[test]
    fn summary_overrides_output_and_skips_the_format_gate() {
        // `--summary` is documented as "(overrides --output)", so a stray
        // `-o html` must not hard-error; the compact JSON summary is written.
        let dir = tempfile::tempdir().unwrap();
        let sbom_path = dir.path().join("app.cdx.json");
        std::fs::write(
            &sbom_path,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#,
        )
        .unwrap();
        let out = dir.path().join("summary.json");
        run_validate(
            sbom_path,
            vec![StandardSelector::Ntia],
            ReportFormat::Html, // rejected without --summary; ignored with it
            Some(out.clone()),
            false,
            true,
            None,
            None,
            None,
            false,
            ValidateJsonSchema::V2,
            None,
            None,
            false,
            crate::reports::DEFAULT_SARIF_MAX_RESULTS,
            crate::cli::PqcOptions::default(),
            &crate::cli::RuleOptions::default(),
            &[],
        )
        .expect("--summary must override -o html instead of hard-erroring");
        let content = std::fs::read_to_string(out).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(content.trim()).expect("compact summary JSON");
        assert!(json["standard"].is_string(), "summary JSON shape: {json}");
    }

    #[test]
    fn typod_cra_product_class_is_a_hard_error() {
        // Regression: `--cra-product-class critcal` used to be silently
        // dropped (scored as Default class), flipping the CRA verdict.
        let dir = tempfile::tempdir().unwrap();
        let sbom_path = dir.path().join("app.cdx.json");
        std::fs::write(
            &sbom_path,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#,
        )
        .unwrap();
        let err = run_validate(
            sbom_path,
            vec![StandardSelector::Cra],
            ReportFormat::Summary,
            None,
            false,
            true,
            None,
            Some("critcal".to_string()),
            None,
            false,
            ValidateJsonSchema::V2,
            None,
            None,
            false,
            crate::reports::DEFAULT_SARIF_MAX_RESULTS,
            crate::cli::PqcOptions::default(),
            &crate::cli::RuleOptions::default(),
            &[],
        )
        .expect_err("typo'd --cra-product-class must be a hard error");
        let msg = err.to_string();
        assert!(msg.contains("critcal"), "must name the bad value: {msg}");
        assert!(
            msg.contains("important-class-2") && msg.contains("critical"),
            "must list the valid values: {msg}"
        );
    }

    #[test]
    fn as_of_accepts_offsetless_datetime() {
        // Regression: "2027-01-01T00:00:00" used to fail with a misleading
        // "trailing input" error; it now parses as UTC.
        let dir = tempfile::tempdir().unwrap();
        let sbom_path = dir.path().join("app.cdx.json");
        std::fs::write(
            &sbom_path,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#,
        )
        .unwrap();
        run_validate(
            sbom_path,
            vec![StandardSelector::Cra],
            ReportFormat::Summary,
            Some(dir.path().join("out.json")),
            false,
            true,
            None,
            None,
            Some("2027-01-01T00:00:00"),
            false,
            ValidateJsonSchema::V2,
            None,
            None,
            false,
            crate::reports::DEFAULT_SARIF_MAX_RESULTS,
            crate::cli::PqcOptions::default(),
            &crate::cli::RuleOptions::default(),
            &[],
        )
        .expect("offset-less --as-of datetime must parse (assumed UTC)");
    }

    /// `--standard cra,cra-phase2` names CRA Phase 2 twice (clap parses both
    /// spellings to `cra`). It is checked once: one result, and SARIF with no
    /// repeated alert, byte-identical to `--standard cra`.
    #[test]
    fn a_standard_selected_twice_is_checked_once() {
        let dir = tempfile::tempdir().unwrap();
        let sbom_path = dir.path().join("app.cdx.json");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/cra/cra-compliant.cdx.json"
            ),
            &sbom_path,
        )
        .unwrap();
        let twice: Vec<StandardSelector> = ["cra", "cra-phase2"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let render = |standards: Vec<StandardSelector>, output: ReportFormat, name: &str| {
            let out = dir.path().join(name);
            run_validate(
                sbom_path.clone(),
                standards,
                output,
                Some(out.clone()),
                false,
                false,
                None,
                None,
                Some("2026-10-12"),
                false,
                ValidateJsonSchema::V2,
                None,
                None,
                false,
                crate::reports::DEFAULT_SARIF_MAX_RESULTS,
                crate::cli::PqcOptions::default(),
                &crate::cli::RuleOptions::default(),
                &[],
            )
            .expect("validate runs");
            std::fs::read_to_string(out).unwrap()
        };

        let json = render(twice.clone(), ReportFormat::Json, "twice.json");
        let envelope: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(envelope["results"].as_array().unwrap().len(), 1, "{json}");
        assert_eq!(
            json,
            render(vec![StandardSelector::Cra], ReportFormat::Json, "once.json")
        );

        let sarif = render(twice, ReportFormat::Sarif, "twice.sarif");
        let log: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        let results = log["runs"][0]["results"].as_array().unwrap();
        assert!(!results.is_empty(), "the fixture has CRA findings");
        let mut keys = std::collections::HashSet::new();
        for result in results {
            let key = result["properties"]["findingKey"].as_str().unwrap();
            assert!(keys.insert(key), "repeated SARIF result {key}");
            assert!(!key.contains("#2"), "a numbered repeat: {key}");
        }
        assert_eq!(
            sarif,
            render(
                vec![StandardSelector::Cra],
                ReportFormat::Sarif,
                "once.sarif"
            )
        );
    }

    #[test]
    fn explicit_missing_sidecar_is_a_hard_error() {
        // Regression guard for the loader contract: an explicitly passed
        // sidecar path that cannot be loaded must abort validation.
        let dir = tempfile::tempdir().unwrap();
        let sbom_path = dir.path().join("app.cdx.json");
        std::fs::write(
            &sbom_path,
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#,
        )
        .unwrap();
        let err = run_validate(
            sbom_path,
            vec![StandardSelector::Cra],
            ReportFormat::Summary,
            None,
            false,
            true,
            Some(dir.path().join("missing.cra.json")),
            None,
            None,
            false,
            ValidateJsonSchema::V2,
            None,
            None,
            false,
            crate::reports::DEFAULT_SARIF_MAX_RESULTS,
            crate::cli::PqcOptions::default(),
            &crate::cli::RuleOptions::default(),
            &[],
        )
        .expect_err("broken explicit sidecar must be a hard error");
        assert!(err.to_string().contains("Failed to load CRA sidecar"));
    }
}
