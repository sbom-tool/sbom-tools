//! CLI handler for the `license-check` command.
//!
//! Evaluates license policy compliance and dependency propagation risks.
//!
//! Exit codes: 0 = policy passed, 5 = policy violations (denied licenses,
//! review-needed licenses under `--strict`, or propagation conflicts under
//! `--check-propagation`). Operational errors (unreadable SBOM, invalid
//! policy file, …) surface as `Err` and are routed to exit code 3 in `main`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::gates;
use crate::license::{
    LicenseConflict, LicensePolicyConfig, LicensePolicyResult, PolicyDecision,
    check_license_propagation, evaluate_license_policy,
};
use crate::pipeline::{OutputTarget, exit_codes, write_output};
use crate::reports::escape::sanitize_line;
use crate::reports::to_json_with_tool;

/// Run the license-check command. The report goes to `output_file`, or to
/// standard output, where a quiet run prints no table.
pub fn run_license_check(
    file: &Path,
    policy_file: Option<&PathBuf>,
    check_propagation: bool,
    strict: bool,
    format: &str,
    output_file: Option<PathBuf>,
    quiet: bool,
) -> Result<i32> {
    // Same parse path as validate/quality: supports `-` for stdin and adds
    // file context to parse errors.
    let sbom = crate::pipeline::parse_sbom_with_context(file, quiet)?.into_sbom();

    let config = if let Some(pf) = policy_file {
        let content = std::fs::read_to_string(pf)
            .with_context(|| format!("failed to read license policy file {}", pf.display()))?;
        serde_json::from_str(&content)
            .with_context(|| format!("invalid license policy file {}", pf.display()))?
    } else if strict {
        LicensePolicyConfig::strict_permissive()
    } else {
        LicensePolicyConfig::permissive()
    };

    let result = evaluate_license_policy(&sbom, &config, strict);

    // Compute propagation conflicts up front so both output formats and the
    // exit code see them.
    let conflicts = if check_propagation {
        Some(check_license_propagation(&sbom))
    } else {
        None
    };

    let target = OutputTarget::from_option(output_file);
    if format == "json" {
        let doc = build_json_report(&result, conflicts.as_deref())?;
        write_output(&to_json_with_tool(&doc)?, &target, quiet)?;
    } else if !quiet || matches!(target, OutputTarget::File(_)) {
        let table = text_report(&result, conflicts.as_deref().unwrap_or_default())?;
        write_output(&table, &target, quiet)?;
    }

    let reasons = violations(&result, conflicts.as_deref().unwrap_or_default(), strict);
    if reasons.is_empty() {
        return Ok(exit_codes::SUCCESS);
    }
    for reason in &reasons {
        gates::say("License gate", reason);
    }
    Ok(exit_codes::LICENSE_VIOLATIONS)
}

/// Why the check fails: the licenses the policy does not allow, and the
/// copyleft that reaches a component through its dependencies. Empty when it
/// passes.
///
/// `passed` is the policy's own verdict: no denied license and, under
/// `--strict`, no undeclared one. Reading the denied count here instead let
/// strict mode exit 0 with undeclared licenses.
fn violations(
    result: &LicensePolicyResult,
    conflicts: &[LicenseConflict],
    strict: bool,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if !result.passed {
        let failing: Vec<_> = result
            .violations
            .iter()
            .filter(|v| match v.decision {
                PolicyDecision::Denied => true,
                PolicyDecision::Undeclared => strict,
                _ => false,
            })
            .collect();
        reasons.push(format!(
            "{}{}",
            gates::plural(failing.len(), "policy violation", "policy violations"),
            gates::named(failing.iter().map(|v| gates::finding(
                &v.license,
                &v.component,
                v.version.as_deref()
            )))
        ));
    }
    if !conflicts.is_empty() {
        reasons.push(format!(
            "{}{}",
            gates::plural(
                conflicts.len(),
                "license propagation conflict",
                "license propagation conflicts"
            ),
            gates::named(
                conflicts
                    .iter()
                    .map(|c| format!("{} → {}", c.component, c.dependency))
            )
        ));
    }
    reasons
}

/// The table: the counts, the licenses the policy does not allow, and the
/// copyleft that reaches a component through its dependencies.
fn text_report(result: &LicensePolicyResult, conflicts: &[LicenseConflict]) -> Result<String> {
    let mut out = String::from("License Policy Check\n====================\n");
    writeln!(
        out,
        "Total: {}  Allowed: {}  Denied: {}  Review: {}  Undeclared: {}",
        result.total_components,
        result.allowed_count,
        result.denied_count,
        result.review_count,
        result.undeclared_count,
    )?;

    if result.denied_count > 0 || result.review_count > 0 || result.undeclared_count > 0 {
        writeln!(out, "\nViolations:")?;
        for v in &result.violations {
            let label = match v.decision {
                PolicyDecision::Denied => "DENIED",
                PolicyDecision::NeedsReview => "REVIEW",
                PolicyDecision::Undeclared => "UNDECLARED",
                _ => "INFO",
            };
            // SBOM text is sanitized: a line break or a leading `:` must
            // not let a component name start an output line.
            writeln!(
                out,
                "  {label:>10}  {} {} — {}",
                sanitize_line(&v.component),
                sanitize_line(v.version.as_deref().unwrap_or("")),
                sanitize_line(&v.license),
            )?;
        }
    }

    if !conflicts.is_empty() {
        writeln!(out, "\nLicense Propagation Risks:")?;
        for c in conflicts {
            writeln!(
                out,
                "  {} → {} : {}",
                sanitize_line(&c.component),
                sanitize_line(&c.dependency),
                sanitize_line(&c.reason)
            )?;
            if !c.path.is_empty() {
                let path: Vec<_> = c.path.iter().map(|p| sanitize_line(p)).collect();
                writeln!(out, "    path: {}", path.join(" → "))?;
            }
        }
    }
    Ok(out)
}

/// Build the JSON report document: the policy result, plus a
/// `propagation_conflicts` array when `--check-propagation` was requested.
/// Everything lives inside the single JSON document so stdout stays
/// machine-parseable.
fn build_json_report(
    result: &LicensePolicyResult,
    conflicts: Option<&[LicenseConflict]>,
) -> Result<serde_json::Value> {
    let mut doc = serde_json::to_value(result)?;
    if let Some(conflicts) = conflicts {
        doc.as_object_mut()
            .expect("LicensePolicyResult serializes to a JSON object")
            .insert(
                "propagation_conflicts".to_string(),
                serde_json::to_value(conflicts)?,
            );
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LicenseFamily;

    fn empty_result() -> LicensePolicyResult {
        LicensePolicyResult {
            total_components: 0,
            allowed_count: 0,
            denied_count: 0,
            review_count: 0,
            undeclared_count: 0,
            passed: true,
            violations: Vec::new(),
        }
    }

    #[test]
    fn json_report_without_propagation_has_no_conflicts_key() {
        let doc = build_json_report(&empty_result(), None).unwrap();
        assert!(doc.get("propagation_conflicts").is_none());
        assert!(doc.get("passed").is_some());
    }

    #[test]
    fn json_report_embeds_propagation_conflicts() {
        let conflicts = vec![LicenseConflict {
            component: "app".to_string(),
            component_family: LicenseFamily::Permissive,
            dependency: "copyleft-dep".to_string(),
            dependency_family: LicenseFamily::Copyleft,
            path: vec!["app".to_string(), "copyleft-dep".to_string()],
            reason: "strong copyleft under permissive".to_string(),
        }];
        let doc = build_json_report(&empty_result(), Some(&conflicts)).unwrap();
        let arr = doc
            .get("propagation_conflicts")
            .and_then(|v| v.as_array())
            .expect("propagation_conflicts must be an array inside the document");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["component"], "app");
    }

    #[test]
    fn json_report_empty_conflicts_is_empty_array() {
        let doc = build_json_report(&empty_result(), Some(&[])).unwrap();
        assert_eq!(
            doc.get("propagation_conflicts"),
            Some(&serde_json::json!([]))
        );
    }
}
