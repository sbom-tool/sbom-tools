//! Provenance metrics (who made the document, with what, when and how
//! complete) and auditability metrics (the references and contacts to follow
//! up with).

use crate::model::{CompletenessDeclaration, CreatorType, ExternalRefType, NormalizedSbom};
use crate::utils::time::WholeDays as _;
use serde::{Deserialize, Serialize};

// ============================================================================
// Provenance metrics
// ============================================================================

/// Document provenance and authorship quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceMetrics {
    /// Whether the SBOM was created by an identified tool
    pub has_tool_creator: bool,
    /// Whether the tool creator includes version information
    pub has_tool_version: bool,
    /// Whether an organization is identified as creator
    pub has_org_creator: bool,
    /// Whether any creator has a contact email
    pub has_contact_email: bool,
    /// Whether the document has a serial number / namespace
    pub has_serial_number: bool,
    /// Whether the document has a name
    pub has_document_name: bool,
    /// Age of the SBOM in days (since creation timestamp). Meaningful only
    /// when `timestamp_known` is true; a missing timestamp is not "very old".
    pub timestamp_age_days: u32,
    /// Whether the document carries a real creation timestamp (vs. the epoch
    /// sentinel parsers substitute for a missing/invalid one).
    #[serde(default = "default_timestamp_known")]
    pub timestamp_known: bool,
    /// Whether the SBOM is considered fresh (< 90 days old). False when the
    /// timestamp is unknown — a missing timestamp is not fresh.
    pub is_fresh: bool,
    /// Whether a primary/described component is identified
    pub has_primary_component: bool,
    /// SBOM lifecycle phase (from CycloneDX 1.5+ metadata)
    pub lifecycle_phase: Option<String>,
    /// Self-declared completeness level of the SBOM
    pub completeness_declaration: CompletenessDeclaration,
    /// Whether the SBOM has a digital signature
    pub has_signature: bool,
    /// Whether the SBOM has data provenance citations (CycloneDX 1.7+)
    pub has_citations: bool,
    /// Number of data provenance citations
    pub citations_count: usize,
}

/// Freshness threshold in days
const FRESHNESS_THRESHOLD_DAYS: u32 = 90;

/// serde default for `ProvenanceMetrics::timestamp_known` when deserializing
/// older records that predate the field: assume the timestamp was known
/// (the field only distinguishes the epoch-sentinel case introduced later).
const fn default_timestamp_known() -> bool {
    true
}

impl ProvenanceMetrics {
    /// Compute provenance metrics, measuring document age at `now` (the
    /// scorer's `--as-of` instant) instead of the wall clock.
    #[must_use]
    pub fn from_sbom_at(sbom: &NormalizedSbom, now: jiff::Timestamp) -> Self {
        Self::compute(sbom, now)
    }

    /// Calculate provenance metrics from an SBOM, measuring document age
    /// against the wall clock. Use [`Self::from_sbom_at`] to pin the instant.
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        Self::compute(sbom, jiff::Timestamp::now())
    }

    fn compute(sbom: &NormalizedSbom, now: jiff::Timestamp) -> Self {
        let doc = &sbom.document;

        let has_tool_creator = doc
            .creators
            .iter()
            .any(|c| c.creator_type == CreatorType::Tool);
        let has_tool_version = doc.creators.iter().any(|c| {
            c.creator_type == CreatorType::Tool
                && (c.name.contains(' ')
                    || c.name.contains('/')
                    || c.name.contains('@')
                    // SPDX 2.3 §6.8 mandates the hyphen-joined
                    // "toolidentifier-version" form (e.g. "LicenseFind-1.0"),
                    // which the separator heuristics above never match.
                    || c.name
                        .match_indices('-')
                        .any(|(i, _)| c.name[i + 1..].starts_with(|ch: char| ch.is_ascii_digit())))
        });
        let has_org_creator = doc
            .creators
            .iter()
            .any(|c| c.creator_type == CreatorType::Organization);
        let has_contact_email = doc.creators.iter().any(|c| c.email.is_some());

        let timestamp_known = doc.has_known_timestamp();
        // Signed age: negative means the document is dated in the future.
        let age_days_signed = (now - doc.created).whole_days();
        let age_days = age_days_signed.max(0) as u32;

        Self {
            has_tool_creator,
            has_tool_version,
            has_org_creator,
            has_contact_email,
            has_serial_number: doc.serial_number.is_some(),
            has_document_name: doc.name.is_some(),
            // Report 0 for an unknown timestamp rather than ~20000 days;
            // consumers gate the display on timestamp_known.
            timestamp_age_days: if timestamp_known { age_days } else { 0 },
            timestamp_known,
            // A missing timestamp is not fresh, and neither is a FUTURE-dated
            // document (negative signed age): a bogus forward date must not
            // read as "recently generated". Display-only — freshness is
            // deliberately NOT part of quality_score (see below).
            is_fresh: timestamp_known
                && (0..i64::from(FRESHNESS_THRESHOLD_DAYS)).contains(&age_days_signed),
            has_primary_component: sbom.primary_component_id.is_some(),
            lifecycle_phase: doc.lifecycle_phase.clone(),
            completeness_declaration: doc.completeness_declaration.clone(),
            // An entry without a value signs nothing.
            has_signature: doc.signature.as_ref().is_some_and(|s| s.has_value),
            has_citations: doc.citations_count > 0,
            citations_count: doc.citations_count,
        }
    }

    /// Calculate provenance quality score (0-100)
    ///
    /// Weighted checklist: tool creator (15%), tool version (5%), org creator (12%),
    /// contact email (8%), serial number (8%), document name (5%),
    /// primary component (12%), completeness declaration (8%), signature (5%),
    /// lifecycle phase (10% CDX-only).
    ///
    /// Freshness (`is_fresh`) is deliberately NOT scored: it is computed from
    /// the live wall clock, so identical SBOM bytes would score differently
    /// across days (and flip at midnight). It remains available as display
    /// metadata; the score itself is a pure function of the document.
    #[must_use]
    pub fn quality_score(&self, is_cyclonedx: bool) -> f32 {
        let mut score = 0.0;
        let mut total_weight = 0.0;

        let completeness_declared =
            self.completeness_declaration != CompletenessDeclaration::Unknown;

        let checks: &[(bool, f32)] = &[
            (self.has_tool_creator, 15.0),
            (self.has_tool_version, 5.0),
            (self.has_org_creator, 12.0),
            (self.has_contact_email, 8.0),
            (self.has_serial_number, 8.0),
            (self.has_document_name, 5.0),
            (self.has_primary_component, 12.0),
            (completeness_declared, 8.0),
            (self.has_signature, 5.0),
        ];

        for &(present, weight) in checks {
            if present {
                score += weight;
            }
            total_weight += weight;
        }

        // Lifecycle phase: only applicable for CycloneDX 1.5+
        if is_cyclonedx {
            let weight = 10.0;
            if self.lifecycle_phase.is_some() {
                score += weight;
            }
            total_weight += weight;

            // Data provenance citations bonus (CycloneDX 1.7+)
            let citations_weight = 5.0;
            if self.has_citations {
                score += citations_weight;
            }
            total_weight += citations_weight;
        }

        if total_weight > 0.0 {
            (score / total_weight) * 100.0
        } else {
            0.0
        }
    }
}

// ============================================================================
// Auditability metrics
// ============================================================================

/// External reference and auditability quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditabilityMetrics {
    /// Components with VCS (version control) references
    pub components_with_vcs: usize,
    /// Components with website references
    pub components_with_website: usize,
    /// Components with security advisory references
    pub components_with_advisories: usize,
    /// Components with any external reference
    pub components_with_any_external_ref: usize,
    /// Whether the document has a security contact
    pub has_security_contact: bool,
    /// Whether the document has a vulnerability disclosure URL
    pub has_vuln_disclosure_url: bool,
}

impl AuditabilityMetrics {
    /// Calculate auditability metrics from an SBOM
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        let mut with_vcs = 0;
        let mut with_website = 0;
        let mut with_advisories = 0;
        let mut with_any = 0;

        for comp in sbom.components.values() {
            if comp.external_refs.is_empty() {
                continue;
            }
            with_any += 1;

            let has_vcs = comp
                .external_refs
                .iter()
                .any(|r| r.ref_type == ExternalRefType::Vcs);
            let has_website = comp
                .external_refs
                .iter()
                .any(|r| r.ref_type == ExternalRefType::Website);
            let has_advisories = comp
                .external_refs
                .iter()
                .any(|r| r.ref_type == ExternalRefType::Advisories);

            if has_vcs {
                with_vcs += 1;
            }
            if has_website {
                with_website += 1;
            }
            if has_advisories {
                with_advisories += 1;
            }
        }

        Self {
            components_with_vcs: with_vcs,
            components_with_website: with_website,
            components_with_advisories: with_advisories,
            components_with_any_external_ref: with_any,
            has_security_contact: sbom.document.security_contact.is_some(),
            has_vuln_disclosure_url: sbom.document.vulnerability_disclosure_url.is_some(),
        }
    }

    /// Calculate auditability quality score (0-100)
    ///
    /// Component-level coverage (60%) + document-level security metadata (40%).
    #[must_use]
    pub fn quality_score(&self, total_components: usize) -> f32 {
        if total_components == 0 {
            return 0.0;
        }

        // Component-level: external ref coverage
        let ref_coverage =
            (self.components_with_any_external_ref as f32 / total_components as f32) * 40.0;
        let vcs_coverage = (self.components_with_vcs as f32 / total_components as f32) * 20.0;

        // Document-level security metadata
        let security_contact_score = if self.has_security_contact { 20.0 } else { 0.0 };
        let disclosure_score = if self.has_vuln_disclosure_url {
            20.0
        } else {
            0.0
        };

        (ref_coverage + vcs_coverage + security_contact_score + disclosure_score).min(100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::time::TimestampExt as _;

    /// The provenance score must be a pure function of the document — no
    /// wall-clock term. Freshness is display-only metadata.
    #[test]
    fn provenance_score_has_no_wall_clock_term() {
        let fresh = ProvenanceMetrics {
            is_fresh: true,
            ..base_provenance()
        };
        let stale = ProvenanceMetrics {
            is_fresh: false,
            ..base_provenance()
        };
        assert!(
            (fresh.quality_score(true) - stale.quality_score(true)).abs() < f32::EPSILON,
            "is_fresh must not affect the score"
        );
    }

    fn base_provenance() -> ProvenanceMetrics {
        ProvenanceMetrics {
            has_tool_creator: true,
            has_tool_version: false,
            has_org_creator: false,
            has_contact_email: false,
            has_serial_number: false,
            has_document_name: false,
            timestamp_age_days: 0,
            timestamp_known: true,
            is_fresh: false,
            has_primary_component: false,
            lifecycle_phase: None,
            completeness_declaration: CompletenessDeclaration::Unknown,
            has_signature: false,
            has_citations: false,
            citations_count: 0,
        }
    }

    #[test]
    fn test_provenance_quality_score() {
        let metrics = ProvenanceMetrics {
            has_tool_creator: true,
            has_tool_version: true,
            has_org_creator: true,
            has_contact_email: true,
            has_serial_number: true,
            has_document_name: true,
            timestamp_age_days: 10,
            timestamp_known: true,
            is_fresh: true,
            has_primary_component: true,
            lifecycle_phase: Some("build".to_string()),
            completeness_declaration: CompletenessDeclaration::Complete,
            has_signature: true,
            has_citations: true,
            citations_count: 3,
        };
        // All checks pass for CycloneDX
        assert_eq!(metrics.quality_score(true), 100.0);
    }

    #[test]
    fn test_provenance_score_without_cyclonedx() {
        let metrics = ProvenanceMetrics {
            has_tool_creator: true,
            has_tool_version: true,
            has_org_creator: true,
            has_contact_email: true,
            has_serial_number: true,
            has_document_name: true,
            timestamp_age_days: 10,
            timestamp_known: true,
            is_fresh: true,
            has_primary_component: true,
            lifecycle_phase: None,
            completeness_declaration: CompletenessDeclaration::Complete,
            has_signature: true,
            has_citations: false,
            citations_count: 0,
        };
        // Lifecycle phase and citations excluded for non-CDX
        assert_eq!(metrics.quality_score(false), 100.0);
    }

    #[test]
    fn test_completeness_declaration_display() {
        assert_eq!(CompletenessDeclaration::Complete.to_string(), "complete");
        assert_eq!(
            CompletenessDeclaration::IncompleteFirstPartyOnly.to_string(),
            "incomplete (first-party only)"
        );
        assert_eq!(CompletenessDeclaration::Unknown.to_string(), "unknown");
    }

    /// The rule of the compliance checks: an entry without a value is no
    /// signature. `"signature": {}` raised the score of an unsigned SBOM. Of
    /// several signers, or a chain, one with a value is enough.
    #[test]
    fn a_signature_without_a_value_does_not_count_as_one() {
        let signature = r#"{"algorithm":"ES256","value":"abc"}"#;
        for (jsf, signed) in [
            (signature.to_string(), true),
            (format!(r#"{{"signers":[{signature}]}}"#), true),
            (format!(r#"{{"chain":[{signature}]}}"#), true),
            (r#"{"signers":[{"algorithm":"ES256"}]}"#.to_string(), false),
            (r#"{"algorithm":"ES256"}"#.to_string(), false),
            ("{}".to_string(), false),
        ] {
            let sbom = crate::parsers::parse_sbom_str(&format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"signature":{jsf}}}"#
            ))
            .expect("parse");
            let provenance = ProvenanceMetrics::from_sbom(&sbom);
            assert_eq!(provenance.has_signature, signed, "{jsf}");
        }
    }

    /// A document with no timestamp (epoch sentinel) must NOT be counted as
    /// fresh, and its age must report as unknown (0), not ~20000 days — the
    /// old Timestamp::now() fallback silently granted freshness credit.
    #[test]
    fn provenance_missing_timestamp_is_not_fresh() {
        let cdx = r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
            "components":[{"type":"library","name":"a","version":"1.0"}]}"#;
        let sbom = crate::parsers::parse_sbom_str(cdx).expect("parse");
        assert!(
            !sbom.document.has_known_timestamp(),
            "fixture must have no timestamp"
        );
        let prov = ProvenanceMetrics::from_sbom(&sbom);
        assert!(!prov.timestamp_known);
        assert!(!prov.is_fresh, "a timestamp-less SBOM must not be fresh");
        assert_eq!(
            prov.timestamp_age_days, 0,
            "unknown age must not leak a huge number"
        );

        // A recently-timestamped document is fresh.
        let now = jiff::Timestamp::now().to_rfc3339();
        let cdx_ts = format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.5",
            "metadata":{{"timestamp":"{now}"}},
            "components":[{{"type":"library","name":"a","version":"1.0"}}]}}"#
        );
        let sbom_ts = crate::parsers::parse_sbom_str(&cdx_ts).expect("parse");
        let prov_ts = ProvenanceMetrics::from_sbom(&sbom_ts);
        assert!(prov_ts.timestamp_known && prov_ts.is_fresh);

        // A FUTURE-dated document is known but must NOT read as fresh —
        // a bogus forward date is not "recently generated".
        let cdx_future = r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
            "metadata":{"timestamp":"3999-01-01T00:00:00Z"},
            "components":[{"type":"library","name":"a","version":"1.0"}]}"#;
        let sbom_future = crate::parsers::parse_sbom_str(cdx_future).expect("parse");
        let prov_future = ProvenanceMetrics::from_sbom(&sbom_future);
        assert!(prov_future.timestamp_known);
        assert!(!prov_future.is_fresh, "future-dated must not be fresh");
    }
}
