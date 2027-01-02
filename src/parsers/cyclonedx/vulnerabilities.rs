//! Vulnerabilities and the analysis (VEX) embedded with them, attached to the
//! components they affect.

use super::CycloneDxParser;
use super::wire::CdxVulnerability;
use crate::model::{
    CanonicalId, CvssScore, CvssVersion, NormalizedSbom, Remediation, RemediationType, Severity,
    VexState, VulnerabilityRef, VulnerabilitySource,
};
use crate::parsers::cyclonedx_analysis;
use std::collections::{HashMap, HashSet};

impl CycloneDxParser {
    /// Apply vulnerability information to components. `index` is the
    /// entry's position in the document's vulnerabilities array, used to
    /// disambiguate fully-anonymous records.
    pub(super) fn apply_vulnerability(
        &self,
        sbom: &mut NormalizedSbom,
        vuln: &CdxVulnerability,
        index: usize,
        id_map: &HashMap<String, CanonicalId>,
    ) {
        // vulnerability.id is optional per the schema (a record may be
        // identified via references or source only): fall back to the
        // first reference that carries an id — and in that case take THAT
        // reference's source too, so the id isn't attributed to the wrong
        // database. A fully-anonymous record gets an index-disambiguated
        // UNKNOWN-{n} id: a shared literal would collide in id-keyed
        // consumers and silently merge distinct vulnerabilities.
        let fallback_ref = if vuln.id.is_none() {
            vuln.references.iter().flatten().find(|r| r.id.is_some())
        } else {
            None
        };
        let id = vuln
            .id
            .clone()
            .or_else(|| fallback_ref.and_then(|r| r.id.clone()))
            .unwrap_or_else(|| format!("UNKNOWN-{index}"));

        // vulnerabilitySource has no required fields: a source may carry
        // only a URL — keep it rather than fabricating a name.
        let source_field = vuln
            .source
            .as_ref()
            .or_else(|| fallback_ref.and_then(|r| r.source.as_ref()));
        let source = source_field.map_or(VulnerabilitySource::Cve, |s| {
            match s.name.as_deref().map(str::to_lowercase).as_deref() {
                Some("nvd") => VulnerabilitySource::Nvd,
                Some("ghsa" | "github") => VulnerabilitySource::Ghsa,
                Some("osv") => VulnerabilitySource::Osv,
                Some("snyk") => VulnerabilitySource::Snyk,
                Some(other) => VulnerabilitySource::Other(other.to_string()),
                None => VulnerabilitySource::Other(
                    s.url.clone().unwrap_or_else(|| "unknown".to_string()),
                ),
            }
        });
        let mut vuln_ref = VulnerabilityRef::new(id, source);
        // `references` are the same vulnerability's ids in other databases.
        // Keep them: KEV and EPSS are keyed by CVE id, and a VEX statement
        // may name any of them. `add_alias` skips the record's own id.
        for reference in vuln.references.iter().flatten() {
            if let Some(alias) = &reference.id {
                vuln_ref.add_alias(alias);
            }
        }
        vuln_ref.description = crate::parsers::capped_description(&vuln.description);
        // `created` is when the record entered its database, not when it
        // was published: it is not taken for the publication date.
        vuln_ref.published = vuln.published.as_deref().and_then(vulnerability_date);
        vuln_ref.modified = vuln.updated.as_deref().and_then(vulnerability_date);

        // Parse CVSS scores
        if let Some(ratings) = &vuln.ratings {
            for rating in ratings {
                // Only CVSS methods produce a CVSS score; OWASP/SSVC/etc. are
                // different scoring systems and must not be mislabeled as CVSS.
                let version = match rating.method.as_deref() {
                    Some("CVSSv2") => Some(CvssVersion::V2),
                    Some("CVSSv3") => Some(CvssVersion::V3),
                    Some("CVSSv31") => Some(CvssVersion::V31),
                    Some("CVSSv4") => Some(CvssVersion::V4),
                    // Unmethoded ratings historically defaulted to v3.1.
                    None => Some(CvssVersion::V31),
                    Some(_) => None,
                };
                if let (Some(version), Some(score)) = (version, rating.score)
                    // The XML path parses score text with str::parse, which
                    // accepts NaN/inf; reject non-finite so a hostile score
                    // can't reach Severity::from_cvss and forge Critical.
                    && score.is_finite()
                {
                    let mut cvss = CvssScore::new(version, score);
                    cvss.vector.clone_from(&rating.vector);
                    vuln_ref.cvss.push(cvss);
                }
                // Take the HIGHEST severity across ratings, not the first:
                // otherwise a leading rating with severity "none"/"low" freezes
                // the value and suppresses a higher CVSS score in a later one.
                // (priority() is lower-is-more-severe.)
                if let Some(sev) =
                    rating
                        .severity
                        .as_ref()
                        .map(|s| match s.to_lowercase().as_str() {
                            "critical" => Severity::Critical,
                            "high" => Severity::High,
                            "medium" => Severity::Medium,
                            "low" => Severity::Low,
                            "info" | "informational" => Severity::Info,
                            "none" => Severity::None,
                            _ => Severity::Unknown,
                        })
                {
                    let more_severe = vuln_ref
                        .severity
                        .as_ref()
                        .is_none_or(|cur| sev.priority() < cur.priority());
                    if more_severe {
                        vuln_ref.severity = Some(sev);
                    }
                }
            }
        }

        // Fallback: derive severity from CVSS score if no explicit severity was provided
        if vuln_ref.severity.is_none()
            && let Some(max_score) = vuln_ref.max_cvss_score()
        {
            vuln_ref.severity = Some(Severity::from_cvss(max_score));
        }

        // Parse CWEs
        if let Some(cwes) = &vuln.cwes {
            vuln_ref.cwes = cwes.iter().map(|c| format!("CWE-{c}")).collect();
        }

        // Parse remediation (see `cdx_remediation`)
        vuln_ref.remediation = cdx_remediation(vuln);

        // Parse analysis (VEX), the way the CycloneDX VEX reader of `--vex`
        // reads it too (see `cyclonedx_analysis`).
        let vex_status = vuln.analysis.as_ref().map(|analysis| {
            cyclonedx_analysis::vex_status(
                analysis.state.as_deref(),
                analysis.justification.as_deref(),
                analysis.response.as_deref().unwrap_or_default(),
                analysis.detail.as_deref(),
            )
        });

        // Apply vulnerability to affected components. Dedup targets by
        // canonical id: the same component listed twice in affects[] must not
        // receive the vulnerability twice (and, with a capped description,
        // caps this vuln's total memory at O(distinct components)).
        if let Some(affects) = &vuln.affects {
            let mut seen: HashSet<&CanonicalId> = HashSet::new();
            for affect in affects {
                if let Some(canonical_id) = id_map.get(&affect.ref_field)
                    && seen.insert(canonical_id)
                    && let Some(comp) = sbom.components.get_mut(canonical_id)
                {
                    // Per-entry version status also gates the attachment
                    // itself: a component whose concrete version is
                    // explicitly declared "unaffected" must not receive the
                    // vulnerability. Only exact `version` matches skip —
                    // `range` entries are not evaluated (no vers-range
                    // parsing), and a component without a version always
                    // attaches: false positives are safer here.
                    if let (Some(versions), Some(comp_version)) =
                        (&affect.versions, comp.version.as_deref())
                        && versions.iter().any(|ver| {
                            ver.status.as_deref() == Some("unaffected")
                                && ver.version.as_deref() == Some(comp_version)
                        })
                    {
                        continue;
                    }
                    let mut v = vuln_ref.clone();
                    if let Some(versions) = &affect.versions {
                        // Respect per-entry status: only "affected" (or
                        // absent — the spec default) entries name affected
                        // versions. "unaffected"/"unknown" must never be
                        // reported as affected. Range entries (vers syntax)
                        // are kept, not dropped.
                        v.affected_versions = versions
                            .iter()
                            .filter(|ver| matches!(ver.status.as_deref(), None | Some("affected")))
                            .filter_map(|ver| ver.version.clone().or_else(|| ver.range.clone()))
                            .collect();
                    }
                    if let Some(vex) = &vex_status {
                        v.vex_status = Some(vex.clone());
                        // Component-level VEX is a single slot: keep the
                        // HIGHEST-risk status across all vulns, so a trailing
                        // fabricated `not_affected` cannot erase a real
                        // `affected` from an earlier vulnerability.
                        if comp.vex_status.as_ref().is_none_or(|cur| {
                            vex_state_risk(&vex.status) > vex_state_risk(&cur.status)
                        }) {
                            comp.vex_status = Some(vex.clone());
                        }
                    }
                    comp.vulnerabilities.push(v);
                }
            }
        }
    }
}

/// The remediation a CycloneDX vulnerability declares, if any.
///
/// CycloneDX carries remediation details only as free text —
/// `recommendation` ("how the vulnerability can be remediated or
/// mitigated") and, since 1.5, `workaround` — and declares the remediation
/// route in `analysis.response`. It has no fixed-version field: an
/// `affects[].versions[]` entry with status `unaffected` may also be a
/// version that predates the flaw, so it is not read as "fixed in", and
/// `fixed_version` stays unset.
///
/// - The description is the `recommendation`, else the `workaround` text;
///   blank text counts as none.
/// - The type follows the declared response: `update` ("update to a
///   different revision or release") is an upgrade, `workaround_available`
///   a workaround. Without either, a recommendation keeps its long-standing
///   upgrade type and a lone workaround text is a workaround.
/// - A response of `update` or `workaround_available` with neither text is
///   a remediation without details, which CRA Phase 2 reports
///   (SBOM-CRA-VULN-METADATA-REMEDIATION: Annex I Part II (4) asks for
///   information that helps users remediate). `rollback` has no remediation type in the
///   model, and `can_not_fix` / `will_not_fix` state that no remediation
///   will come, so they create no record.
fn cdx_remediation(vuln: &CdxVulnerability) -> Option<Remediation> {
    let responses = vuln
        .analysis
        .as_ref()
        .and_then(|a| a.response.as_deref())
        .unwrap_or_default();
    let declared = |response: &str| responses.iter().any(|r| r == response);
    let declared_type = if declared("update") {
        Some(RemediationType::Upgrade)
    } else if declared("workaround_available") {
        Some(RemediationType::Workaround)
    } else {
        None
    };
    let text = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
    };
    let (default_type, description) = match (text(&vuln.recommendation), text(&vuln.workaround)) {
        (Some(recommendation), _) => (RemediationType::Upgrade, Some(recommendation)),
        (None, Some(workaround)) => (RemediationType::Workaround, Some(workaround)),
        (None, None) => {
            return declared_type.map(|remediation_type| Remediation {
                remediation_type,
                description: None,
                fixed_version: None,
            });
        }
    };
    Some(Remediation {
        remediation_type: declared_type.unwrap_or(default_type),
        description,
        fixed_version: None,
    })
}

/// Risk ordering for component-level VEX resolution: higher = more actionable.
/// Affected outranks the uncertain state, which outranks the not-actionable
/// states, so a later low-risk claim never overwrites a higher-risk one.
const fn vex_state_risk(state: &VexState) -> u8 {
    match state {
        VexState::Affected => 3,
        VexState::UnderInvestigation => 2,
        VexState::NotAffected | VexState::Fixed => 1,
    }
}

/// A date of a vulnerability record: an RFC 3339 timestamp, or a date
/// without a time (some producers write one), read as the start of that day
/// in UTC. Anything else is no date.
fn vulnerability_date(text: &str) -> Option<jiff::Timestamp> {
    let text = text.trim();
    crate::utils::time::parse_rfc3339(text).ok().or_else(|| {
        crate::utils::time::parse_date(text)
            .ok()
            .map(crate::utils::time::midnight_utc)
    })
}
