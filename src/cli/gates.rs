//! The gates of a run, and what one says when it fails.
//!
//! A gate fails a run with an exit code, and the code alone does not say what
//! was found. `--fail-on-vuln` and `--fail-on-change` ended a run with 2 or 1
//! and no word, and so did `validate`, `license-check`, `vex
//! --actionable-only` and `verify audit-hashes` when their report was JSON or
//! went to a file. A gate that fails says which one it is and why, in one line
//! on stderr ([`say`]), whatever the report is and also under `--quiet`: the
//! reason a run failed is not progress.

use crate::config::{BehaviorConfig, FilterConfig};
use crate::diff::{DiffResult, DiffSummary, VulnerabilityDetail};
use crate::pipeline::exit_codes;
use crate::reports::escape::sanitize_line;
use std::collections::HashSet;

/// How many findings a reason names before it counts the rest.
const NAMED: usize = 5;

/// Say on stderr that `gate` failed the run, and why. A reason names
/// components and vulnerabilities, so it is cleaned like any SBOM text.
pub(crate) fn say(gate: &str, reason: &str) {
    eprintln!("{}", line(gate, reason));
}

fn line(gate: &str, reason: &str) -> String {
    format!("{gate}: {}", sanitize_line(reason))
}

/// `count` and the noun for it, singular for one.
pub(crate) fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// A finding and the component it is on: `CVE-2021-44228 in log4j-core 2.14.1`.
pub(crate) fn finding(what: &str, component: &str, version: Option<&str>) -> String {
    match version.filter(|version| !version.is_empty()) {
        Some(version) => format!("{what} in {component} {version}"),
        None => format!("{what} in {component}"),
    }
}

/// The end of a reason: `: a, b and 3 more`. Each item is named once, however
/// many comparisons list it. Nothing for no items.
pub(crate) fn named(items: impl IntoIterator<Item = String>) -> String {
    let mut seen = HashSet::new();
    let mut first = Vec::new();
    for item in items {
        if seen.contains(&item) {
            continue;
        }
        if first.len() < NAMED {
            first.push(item.clone());
        }
        seen.insert(item);
    }
    match (first.is_empty(), seen.len() - first.len()) {
        (true, _) => String::new(),
        (false, 0) => format!(": {}", first.join(", ")),
        (false, more) => format!(": {} and {more} more", first.join(", ")),
    }
}

/// How pairwise diffs should be interpreted when aggregating gate counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairDirection {
    /// Pairs have a meaningful old→new orientation (diff; diff-multi:
    /// baseline vs target; timeline: chronological order). Only
    /// vulnerabilities introduced in that direction count.
    Ordered,
    /// Pairs are unordered (matrix: the engine computes only the i<j upper
    /// triangle, so which side is "old" depends on argv order). A vuln
    /// present in exactly one side of a pair counts regardless of direction:
    /// `resolved` in diff(a,b) is `introduced` in diff(b,a), so both are
    /// counted to make every vulnerability gate symmetric — `matrix a b` and
    /// `matrix b a` must agree.
    Unordered,
}

/// A gate that failed: its exit code, its name and the reason.
#[derive(Debug, PartialEq, Eq)]
struct Failure {
    code: i32,
    gate: &'static str,
    reason: String,
}

/// The exit code the vulnerability gates and the change gate give the diffs
/// of a run, with the reason on stderr when one fails. `diff` has one diff;
/// `diff-multi`, `timeline` and `matrix` have one for each pair, and a gate
/// judges them together.
///
/// Priority: VEX gaps (4) > KEV (6) > vulns (2) > changes (1).
/// `--fail-on-vex-gap` is checked first because it is the most specific
/// signal a user can ask for, and an actively exploited vulnerability is the
/// highest-priority one for CRA Art. 14 reporting, so it outranks
/// `--fail-on-vuln`.
pub(crate) fn judge_diffs<'a>(
    behavior: &BehaviorConfig,
    filtering: &FilterConfig,
    diffs: impl IntoIterator<Item = &'a DiffResult>,
    direction: PairDirection,
) -> i32 {
    let diffs: Vec<&DiffResult> = diffs.into_iter().collect();
    match first_failure(behavior, filtering, &diffs, direction) {
        Some(failure) => {
            say(failure.gate, &failure.reason);
            failure.code
        }
        None => exit_codes::SUCCESS,
    }
}

fn first_failure(
    behavior: &BehaviorConfig,
    filtering: &FilterConfig,
    diffs: &[&DiffResult],
    direction: PairDirection,
) -> Option<Failure> {
    let unordered = direction == PairDirection::Unordered;
    // The vulnerabilities that are new in a pair. Reverse-direction
    // introductions surface as "resolved" in the single computed orientation
    // of an unordered pair.
    let new_rows: Vec<&VulnerabilityDetail> = diffs
        .iter()
        .flat_map(|diff| {
            let vulnerabilities = &diff.vulnerabilities;
            let reverse = if unordered {
                vulnerabilities.resolved.as_slice()
            } else {
                &[]
            };
            vulnerabilities.introduced.iter().chain(reverse)
        })
        .collect();
    // A count over several pairs can be higher than the findings it names.
    let across = if diffs.len() > 1 {
        format!(" across {} comparisons", diffs.len())
    } else {
        String::new()
    };

    if filtering.fail_on_vex_gap {
        let gap = |row: &&VulnerabilityDetail| row.vex_state.is_none();
        let introduced: Vec<_> = new_rows.iter().copied().filter(gap).collect();
        let persistent: Vec<_> = diffs
            .iter()
            .flat_map(|diff| &diff.vulnerabilities.persistent)
            .filter(gap)
            .collect();
        let total = introduced.len() + persistent.len();
        if total > 0 {
            return Some(Failure {
                code: exit_codes::VEX_GAPS_FOUND,
                gate: "VEX gap",
                reason: format!(
                    "{} no VEX statement ({} introduced, {} persistent){across}{}",
                    plural(total, "vulnerability has", "vulnerabilities have"),
                    introduced.len(),
                    persistent.len(),
                    named_vulnerabilities(introduced.iter().chain(&persistent).copied()),
                ),
            });
        }
    }

    if behavior.fail_on_kev {
        let listed: Vec<_> = new_rows.iter().copied().filter(|v| v.is_kev).collect();
        if !listed.is_empty() {
            return Some(Failure {
                code: exit_codes::KEV_INTRODUCED,
                gate: "KEV gate",
                reason: format!(
                    "{} in CISA's Known Exploited Vulnerabilities catalog{across}{}",
                    plural(
                        listed.len(),
                        "introduced vulnerability is",
                        "introduced vulnerabilities are"
                    ),
                    named_vulnerabilities(listed.iter().copied()),
                ),
            });
        }
    }

    let introduced: usize = diffs
        .iter()
        .map(|diff| {
            let summary = &diff.summary;
            let reverse = if unordered {
                summary.vulnerabilities_resolved
            } else {
                0
            };
            summary.vulnerabilities_introduced + reverse
        })
        .sum();
    if behavior.fail_on_vuln && introduced > 0 {
        let what = if unordered {
            "in one SBOM of a pair and not in the other"
        } else {
            "introduced"
        };
        return Some(Failure {
            code: exit_codes::VULNS_INTRODUCED,
            gate: "Vulnerability gate",
            reason: format!(
                "{} {what}{across}{}",
                plural(introduced, "vulnerability", "vulnerabilities"),
                named_vulnerabilities(new_rows.iter().copied()),
            ),
        });
    }

    let changes: usize = diffs.iter().map(|diff| diff.summary.total_changes).sum();
    if behavior.fail_on_change && changes > 0 {
        return Some(Failure {
            code: exit_codes::CHANGES_DETECTED,
            gate: "Change gate",
            reason: format!(
                "{}{across}{}",
                plural(changes, "change", "changes"),
                kinds_of_change(diffs)
            ),
        });
    }
    None
}

fn named_vulnerabilities<'a>(rows: impl IntoIterator<Item = &'a VulnerabilityDetail>) -> String {
    named(
        rows.into_iter()
            .map(|row| finding(&row.id, &row.component_name, row.version.as_deref())),
    )
}

/// What the changes of `diffs` are: `: 1 component added, 2 components
/// modified`. These are the counts [`DiffSummary::total_changes`] adds up.
fn kinds_of_change(diffs: &[&DiffResult]) -> String {
    type Count = fn(&DiffSummary) -> usize;
    let kinds: [(Count, &str, &str); 7] = [
        (
            |s| s.components_added,
            "component added",
            "components added",
        ),
        (
            |s| s.components_removed,
            "component removed",
            "components removed",
        ),
        (
            |s| s.components_modified,
            "component modified",
            "components modified",
        ),
        (
            |s| s.dependencies_added,
            "dependency added",
            "dependencies added",
        ),
        (
            |s| s.dependencies_removed,
            "dependency removed",
            "dependencies removed",
        ),
        (|s| s.graph_changes_count, "graph change", "graph changes"),
        (
            |s| s.metadata_changes_count,
            "metadata change",
            "metadata changes",
        ),
    ];
    let present: Vec<String> = kinds
        .iter()
        .filter_map(|(count, one, many)| {
            let total: usize = diffs.iter().map(|diff| count(&diff.summary)).sum();
            (total > 0).then(|| plural(total, one, many))
        })
        .collect();
    if present.is_empty() {
        String::new()
    } else {
        format!(": {}", present.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vulnerability(id: &str, component: &str, version: &str) -> VulnerabilityDetail {
        let mut component = crate::model::Component::new(component.to_string(), id.to_string());
        component.version = Some(version.to_string());
        let vulnerability = crate::model::VulnerabilityRef::new(
            id.to_string(),
            crate::model::VulnerabilitySource::Osv,
        );
        VulnerabilityDetail::from_ref(&vulnerability, &component)
    }

    fn introducing(rows: Vec<VulnerabilityDetail>) -> DiffResult {
        let mut diff = DiffResult::new();
        diff.vulnerabilities.introduced = rows;
        diff.calculate_summary();
        diff
    }

    fn every_gate() -> (BehaviorConfig, FilterConfig) {
        (
            BehaviorConfig {
                fail_on_vuln: true,
                fail_on_kev: true,
                fail_on_change: true,
                ..Default::default()
            },
            FilterConfig {
                fail_on_vex_gap: true,
                ..Default::default()
            },
        )
    }

    fn only_vuln() -> (BehaviorConfig, FilterConfig) {
        (
            BehaviorConfig {
                fail_on_vuln: true,
                ..Default::default()
            },
            FilterConfig::default(),
        )
    }

    #[test]
    fn change_gate() {
        let mut diff = DiffResult::new();
        diff.summary.total_changes = 3;
        let behavior = BehaviorConfig {
            fail_on_change: true,
            ..Default::default()
        };
        let filtering = FilterConfig::default();
        assert_eq!(
            judge_diffs(&behavior, &filtering, [&diff], PairDirection::Ordered),
            exit_codes::CHANGES_DETECTED
        );

        // Without the gate flag, the same diff is success.
        let behavior = BehaviorConfig::default();
        assert_eq!(
            judge_diffs(&behavior, &filtering, [&diff], PairDirection::Ordered),
            exit_codes::SUCCESS
        );
    }

    /// Matrix pairs are unordered (the engine only computes the i<j upper
    /// triangle), so `--fail-on-vuln` must fire when a vuln exists in either
    /// side of a pair but not the other — otherwise `matrix a b` and
    /// `matrix b a` disagree on the exit code.
    #[test]
    fn vuln_gate_is_symmetric_for_unordered_pairs() {
        let (behavior, filtering) = only_vuln();

        // `matrix a vuln.json` computes diff(a, vuln): vulns are "introduced".
        let mut forward = DiffResult::new();
        forward.summary.vulnerabilities_introduced = 1;
        // `matrix vuln.json a` computes diff(vuln, a): same vulns are "resolved".
        let mut reverse = DiffResult::new();
        reverse.summary.vulnerabilities_resolved = 1;

        for diff in [&forward, &reverse] {
            assert_eq!(
                judge_diffs(&behavior, &filtering, [diff], PairDirection::Unordered),
                exit_codes::VULNS_INTRODUCED,
                "matrix vuln gate must be argument-order independent"
            );
        }

        // Ordered commands (diff/diff-multi/timeline) keep directional
        // semantics: a resolved vuln is progress, not a gate failure.
        assert_eq!(
            judge_diffs(&behavior, &filtering, [&reverse], PairDirection::Ordered),
            exit_codes::SUCCESS
        );
    }

    /// `--fail-on-vuln` and `--fail-on-change` failed a run without a word.
    #[test]
    fn a_failed_gate_names_what_it_found() {
        let (behavior, filtering) = only_vuln();
        let diff = introducing(vec![
            vulnerability("CVE-2021-44228", "log4j-core", "2.14.1"),
            vulnerability("CVE-2021-45046", "log4j-core", "2.14.1"),
        ]);
        let failure = first_failure(&behavior, &filtering, &[&diff], PairDirection::Ordered)
            .expect("the gate fails");
        assert_eq!(
            line(failure.gate, &failure.reason),
            "Vulnerability gate: 2 vulnerabilities introduced: CVE-2021-44228 in log4j-core \
             2.14.1, CVE-2021-45046 in log4j-core 2.14.1"
        );

        let mut diff = DiffResult::new();
        diff.summary.components_added = 1;
        diff.summary.components_modified = 2;
        diff.summary.total_changes = 3;
        let changes = BehaviorConfig {
            fail_on_change: true,
            ..Default::default()
        };
        let failure = first_failure(&changes, &filtering, &[&diff], PairDirection::Ordered)
            .expect("the gate fails");
        assert_eq!(
            line(failure.gate, &failure.reason),
            "Change gate: 3 changes: 1 component added, 2 components modified"
        );
    }

    /// The same finding in several comparisons is counted for each and named
    /// once, and a long list ends in a count.
    #[test]
    fn a_reason_names_each_finding_once_and_counts_the_rest() {
        let (behavior, filtering) = only_vuln();
        let one = introducing(vec![vulnerability("CVE-2026-0001", "a", "1.0")]);
        let failure = first_failure(
            &behavior,
            &filtering,
            &[&one, &one, &one],
            PairDirection::Ordered,
        )
        .expect("the gate fails");
        assert_eq!(
            failure.reason,
            "3 vulnerabilities introduced across 3 comparisons: CVE-2026-0001 in a 1.0"
        );

        assert_eq!(named(Vec::new()), "");
        assert_eq!(
            named((1..=8).map(|n| format!("c{n}"))),
            ": c1, c2, c3, c4, c5 and 3 more"
        );
        assert_eq!(
            finding("GPL-3.0-only", "readline", None),
            "GPL-3.0-only in readline"
        );
    }

    /// The most specific gate gives the code and the reason.
    #[test]
    fn the_most_specific_gate_speaks() {
        let (behavior, filtering) = every_gate();
        let mut row = vulnerability("CVE-2026-0001", "a", "1.0");
        row.is_kev = true;
        let gap = introducing(vec![row.clone()]);
        let failure = first_failure(&behavior, &filtering, &[&gap], PairDirection::Ordered)
            .expect("the gate fails");
        assert_eq!(failure.code, exit_codes::VEX_GAPS_FOUND);
        assert_eq!(
            line(failure.gate, &failure.reason),
            "VEX gap: 1 vulnerability has no VEX statement (1 introduced, 0 persistent): \
             CVE-2026-0001 in a 1.0"
        );

        row.vex_state = Some(crate::model::VexState::Affected);
        let listed = introducing(vec![row]);
        let failure = first_failure(&behavior, &filtering, &[&listed], PairDirection::Ordered)
            .expect("the gate fails");
        assert_eq!(failure.code, exit_codes::KEV_INTRODUCED);
        assert_eq!(
            line(failure.gate, &failure.reason),
            "KEV gate: 1 introduced vulnerability is in CISA's Known Exploited Vulnerabilities \
             catalog: CVE-2026-0001 in a 1.0"
        );
    }

    /// The names in a reason come from the SBOM.
    #[test]
    fn a_reason_is_one_clean_line() {
        let (behavior, filtering) = only_vuln();
        let diff = introducing(vec![vulnerability(
            "CVE-2026-0001",
            "evil\n::error::pwned\u{1b}[2J##[error]x",
            "1.0",
        )]);
        let failure = first_failure(&behavior, &filtering, &[&diff], PairDirection::Ordered)
            .expect("the gate fails");
        let said = line(failure.gate, &failure.reason);
        assert!(!said.contains(['\n', '\u{1b}']), "{said:?}");
        assert!(!said.contains("##["), "{said:?}");
    }
}
