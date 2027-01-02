//! VEX (Vulnerability Exploitability eXchange) enrichment.
//!
//! Parses external VEX documents (OpenVEX, CycloneDX VEX, and CSAF v2.0 /
//! ISO/IEC 20153:2025) and applies VEX status to matching vulnerabilities
//! in an SBOM. Format is auto-detected from each file's content.

pub(crate) mod csaf;
pub(crate) mod cyclonedx_vex;
pub(crate) mod openvex;

use crate::model::{NormalizedSbom, VexStatus};
use crate::reports::escape::sanitize_path;
use csaf::{is_csaf, parse_csaf};
use cyclonedx_vex::{is_cyclonedx_vex, parse_cyclonedx_vex};
use openvex::{VexParseError, extract_product_purl, parse_openvex, vex_status_from_statement};
use std::collections::HashMap;
use std::path::PathBuf;

/// Statistics from VEX enrichment.
#[derive(Debug, Clone, Default)]
pub struct VexEnrichmentStats {
    /// Number of VEX documents loaded
    pub documents_loaded: usize,
    /// Number of VEX statements parsed
    pub statements_parsed: usize,
    /// Number of vulnerabilities matched to VEX statements
    pub vulns_matched: usize,
    /// Number of components with at least one VEX-enriched vulnerability
    pub components_with_vex: usize,
}

/// VEX enricher that applies external VEX document data to SBOM vulnerabilities.
///
/// Maintains two lookup tables:
/// - `lookup`: keyed by `(vuln_id, purl)` for product-specific VEX
/// - `vuln_only`: keyed by `vuln_id` for statements without product scope
///
/// Later files override earlier entries for the same key.
pub struct VexEnricher {
    /// (vuln_id, purl) -> VexStatus for product-scoped statements
    lookup: HashMap<(String, String), VexStatus>,
    /// vuln_id -> VexStatus for statements with no product filter
    vuln_only: HashMap<String, VexStatus>,
    stats: VexEnrichmentStats,
}

impl VexEnricher {
    /// Load VEX data from one or more VEX files.
    ///
    /// Supports OpenVEX, CycloneDX VEX, and CSAF v2.0 (auto-detected by
    /// content peek). Detection priority: CSAF (`document.csaf_version`
    /// starts with `2.`) → CycloneDX VEX (`bomFormat: CycloneDX` + empty
    /// components) → OpenVEX (catch-all). Files are processed in order;
    /// later files override earlier entries for the same `(vuln_id, purl)`
    /// key.
    ///
    /// # Errors
    ///
    /// The first file that cannot be read or parsed, by name
    /// ([`VexParseError::InFile`]).
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, VexParseError> {
        let mut lookup = HashMap::new();
        let mut vuln_only = HashMap::new();
        let mut documents_loaded = 0;
        let mut statements_parsed = 0;

        let mut load = |path: &PathBuf| -> Result<(), VexParseError> {
            // Auto-detect format by peeking at file content
            let content = std::fs::read_to_string(path)?;

            if is_csaf(&content) {
                let result = parse_csaf(&content)?;
                documents_loaded += 1;
                statements_parsed += result.statements_parsed;
                if let Some(warning) = &result.version_warning {
                    tracing::warn!(file = %sanitize_path(path), "{warning}");
                }
                // CSAF has no document-wide statements: every product_status
                // entry is product-scoped. Entries whose product_id did not
                // resolve to a PURL are dropped in parse_csaf (never promoted
                // to global scope), so there is no unscoped table to merge.
                if result.unresolved_products > 0 {
                    tracing::warn!(
                        file = %path.display(),
                        unresolved_products = result.unresolved_products,
                        "CSAF: skipped product_status entries whose product_id \
                         did not resolve to a PURL (not applied — a per-product \
                         statement cannot be safely scoped to a component)"
                    );
                }
                for ((vuln_id, purl), status) in result.scoped {
                    lookup.insert((vuln_id, purl), status);
                }
            } else if is_cyclonedx_vex(&content) {
                let result = parse_cyclonedx_vex(&content)?;
                documents_loaded += 1;
                statements_parsed += result.statements_parsed;

                // CycloneDX VEX uses bom-ref as key (often a PURL)
                for ((vuln_id, bom_ref), status) in result.scoped {
                    lookup.insert((vuln_id, bom_ref), status);
                }
                for (vuln_id, status) in result.unscoped {
                    vuln_only.insert(vuln_id, status);
                }
            } else {
                // Default: try OpenVEX
                let doc = parse_openvex(&content)?;
                documents_loaded += 1;

                for stmt in &doc.statements {
                    statements_parsed += 1;
                    let vuln_id = &stmt.vulnerability.name;

                    // Skip statements with empty vulnerability names
                    if vuln_id.is_empty() {
                        tracing::warn!("skipping OpenVEX statement with empty vulnerability name");
                        continue;
                    }

                    let status = vex_status_from_statement(stmt);

                    if stmt.products.is_empty() {
                        vuln_only.insert(vuln_id.clone(), status.clone());
                        for alias in &stmt.vulnerability.aliases {
                            vuln_only.insert(alias.clone(), status.clone());
                        }
                    } else {
                        for product in &stmt.products {
                            if let Some(purl) = extract_product_purl(product) {
                                lookup.insert((vuln_id.clone(), purl.to_string()), status.clone());
                                for alias in &stmt.vulnerability.aliases {
                                    lookup
                                        .insert((alias.clone(), purl.to_string()), status.clone());
                                }
                            }
                            // Products without PURLs are skipped — don't promote
                            // scoped statements to global scope, as that could
                            // apply VEX status to unintended components.
                        }
                    }
                }
            }
            Ok(())
        };
        for path in paths {
            load(path).map_err(|source| VexParseError::InFile {
                path: path.clone(),
                source: Box::new(source),
            })?;
        }

        Ok(Self {
            lookup,
            vuln_only,
            stats: VexEnrichmentStats {
                documents_loaded,
                statements_parsed,
                ..Default::default()
            },
        })
    }

    /// Get current enrichment statistics.
    #[must_use]
    pub fn stats(&self) -> &VexEnrichmentStats {
        &self.stats
    }

    /// Enrich an SBOM by applying VEX status to matching vulnerabilities.
    ///
    /// Matching priority, each step tried for the vulnerability's id and
    /// then for each of its aliases:
    /// 1. Exact `(vuln_id, component_purl)` match, then `(vuln_id, bom-ref)`
    /// 2. Vuln-only match (no product scope)
    pub fn enrich_sbom(&mut self, sbom: &mut NormalizedSbom) -> VexEnrichmentStats {
        let mut vulns_matched = 0;
        let mut components_with_vex = 0;

        // Collect keys first to avoid borrow issues
        let comp_keys: Vec<_> = sbom.components.keys().cloned().collect();

        for key in comp_keys {
            let comp = match sbom.components.get_mut(&key) {
                Some(c) => c,
                None => continue,
            };

            let comp_purl = comp.identifiers.purl.clone();
            // CycloneDX VEX scopes statements by bom-ref, which lands in the
            // component's format_id — not necessarily its PURL. Match on both
            // so a component-scoped CDX-VEX statement (keyed by an opaque
            // bom-ref) actually applies instead of silently missing.
            let comp_bom_ref = comp.identifiers.format_id.clone();
            let mut comp_had_vex = false;

            for vuln in &mut comp.vulnerabilities {
                // Skip if already has VEX status
                if vuln.vex_status.is_some() {
                    comp_had_vex = true;
                    continue;
                }

                // A statement may name the vulnerability by any identifier
                // the record carries: OSV files an advisory under its GHSA id
                // and lists the CVE as an alias, while VEX statements usually
                // name the CVE. Scoped matches, (identifier, purl) then
                // (identifier, bom-ref), are tried for every identifier
                // before the document-wide fallback, so a product-scoped
                // statement found through an alias still outranks an
                // unscoped one found through the primary id.
                let scoped = vuln.identifiers().find_map(|identifier| {
                    comp_purl
                        .as_ref()
                        .and_then(|purl| self.lookup.get(&(identifier.to_string(), purl.clone())))
                        .or_else(|| {
                            (!comp_bom_ref.is_empty())
                                .then(|| {
                                    self.lookup
                                        .get(&(identifier.to_string(), comp_bom_ref.clone()))
                                })
                                .flatten()
                        })
                });
                let matched = scoped
                    .or_else(|| {
                        vuln.identifiers()
                            .find_map(|identifier| self.vuln_only.get(identifier))
                    })
                    .cloned();

                if let Some(status) = matched {
                    vuln.vex_status = Some(status);
                    vulns_matched += 1;
                    comp_had_vex = true;
                }
            }

            if comp_had_vex {
                components_with_vex += 1;
            }
        }

        self.stats.vulns_matched = vulns_matched;
        self.stats.components_with_vex = components_with_vex;
        self.stats.clone()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, VexState, VulnerabilityRef, VulnerabilitySource};

    fn make_sbom_with_vulns() -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();

        // Component with PURL and vulnerability
        let mut comp1 = Component::new("log4j-core".to_string(), "log4j-core@2.14.1".to_string());
        comp1.version = Some("2.14.1".to_string());
        comp1.identifiers.purl =
            Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string());
        comp1.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2021-44228".to_string(),
            VulnerabilitySource::Osv,
        ));
        sbom.add_component(comp1);

        // Component with vulnerability but no PURL
        let mut comp2 = Component::new("my-lib".to_string(), "my-lib@1.0.0".to_string());
        comp2.version = Some("1.0.0".to_string());
        comp2.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2024-0001".to_string(),
            VulnerabilitySource::Cve,
        ));
        sbom.add_component(comp2);

        sbom
    }

    #[test]
    fn test_enricher_from_files_with_fixture() {
        let fixture = std::path::PathBuf::from("tests/fixtures/vex/openvex-sample.json");
        if !fixture.exists() {
            // Skip if fixture doesn't exist yet
            return;
        }
        let enricher = VexEnricher::from_files(&[fixture]).expect("should parse");
        assert_eq!(enricher.stats.documents_loaded, 1);
        assert!(enricher.stats.statements_parsed > 0);
    }

    #[test]
    fn test_enricher_match_by_vuln_and_purl() {
        // Build lookup manually
        let mut lookup = HashMap::new();
        lookup.insert(
            (
                "CVE-2021-44228".to_string(),
                "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string(),
            ),
            VexStatus::new(VexState::NotAffected),
        );

        let mut enricher = VexEnricher {
            lookup,
            vuln_only: HashMap::new(),
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();
        let stats = enricher.enrich_sbom(&mut sbom);

        assert_eq!(stats.vulns_matched, 1);
        assert_eq!(stats.components_with_vex, 1);

        // Verify the specific vuln got VEX status
        for comp in sbom.components.values() {
            if comp.name == "log4j-core" {
                let vuln = &comp.vulnerabilities[0];
                assert!(vuln.vex_status.is_some());
                assert_eq!(
                    vuln.vex_status.as_ref().unwrap().status,
                    VexState::NotAffected
                );
            }
        }
    }

    #[test]
    fn test_enricher_vuln_only_fallback() {
        let mut vuln_only = HashMap::new();
        vuln_only.insert(
            "CVE-2024-0001".to_string(),
            VexStatus::new(VexState::UnderInvestigation),
        );

        let mut enricher = VexEnricher {
            lookup: HashMap::new(),
            vuln_only,
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();
        let stats = enricher.enrich_sbom(&mut sbom);

        assert_eq!(stats.vulns_matched, 1);

        for comp in sbom.components.values() {
            if comp.name == "my-lib" {
                let vuln = &comp.vulnerabilities[0];
                assert!(vuln.vex_status.is_some());
                assert_eq!(
                    vuln.vex_status.as_ref().unwrap().status,
                    VexState::UnderInvestigation
                );
            }
        }
    }

    #[test]
    fn test_enricher_no_match() {
        let enricher_lookup = HashMap::new();
        let mut enricher = VexEnricher {
            lookup: enricher_lookup,
            vuln_only: HashMap::new(),
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();
        let stats = enricher.enrich_sbom(&mut sbom);

        assert_eq!(stats.vulns_matched, 0);
        assert_eq!(stats.components_with_vex, 0);
    }

    /// A CycloneDX-VEX statement scoped by an opaque bom-ref (which lands in
    /// the component's format_id, not its PURL) must still apply. Previously
    /// the lookup only tried the PURL, so such statements silently missed.
    /// A statement about the bom-ref `openssl`, which is libssl's, does not
    /// silence the CVE of a component that is only called `openssl`.
    #[test]
    fn a_bom_ref_statement_does_not_reach_a_namesake() {
        let mut sbom = crate::parsers::parse_sbom_str(
            r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                {"type":"library","bom-ref":"openssl","name":"libssl","purl":"pkg:generic/libssl@3"},
                {"type":"library","name":"openssl","purl":"pkg:generic/openssl@1"}],
                "vulnerabilities":[{"id":"CVE-2099-0001","affects":[
                    {"ref":"openssl"},{"ref":"pkg:generic/openssl@1"}]}]}"#,
        )
        .expect("parses");
        let statement = ("CVE-2099-0001".to_string(), "openssl".to_string());
        let mut enricher = VexEnricher {
            lookup: HashMap::from([(statement, VexStatus::new(VexState::NotAffected))]),
            vuln_only: HashMap::new(),
            stats: VexEnrichmentStats::default(),
        };
        enricher.enrich_sbom(&mut sbom);
        let silenced: Vec<_> = sbom
            .components
            .values()
            .map(|c| (c.name.as_str(), c.vulnerabilities[0].vex_status.is_some()))
            .collect();
        assert_eq!(silenced, [("libssl", true), ("openssl", false)]);
    }

    #[test]
    fn test_enricher_matches_by_bom_ref_when_purl_absent() {
        let mut sbom = NormalizedSbom::default();
        // Component whose bom-ref (format_id) is opaque and NOT a PURL.
        let mut comp = Component::new("widget".to_string(), "component-42".to_string());
        comp.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2024-5555".to_string(),
            VulnerabilitySource::Cve,
        ));
        sbom.add_component(comp);

        // Scoped entry keyed by (vuln_id, bom-ref) — as CycloneDX VEX produces.
        let mut lookup = HashMap::new();
        lookup.insert(
            ("CVE-2024-5555".to_string(), "component-42".to_string()),
            VexStatus::new(VexState::NotAffected),
        );
        let mut enricher = VexEnricher {
            lookup,
            vuln_only: HashMap::new(),
            stats: VexEnrichmentStats::default(),
        };

        let stats = enricher.enrich_sbom(&mut sbom);
        assert_eq!(
            stats.vulns_matched, 1,
            "bom-ref-scoped statement must apply"
        );
        let comp = sbom.components.values().next().unwrap();
        assert_eq!(
            comp.vulnerabilities[0].vex_status.as_ref().unwrap().status,
            VexState::NotAffected
        );
    }

    #[test]
    fn test_enricher_later_files_override() {
        let mut lookup = HashMap::new();
        let key = (
            "CVE-2021-44228".to_string(),
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1".to_string(),
        );

        // First "file" says affected
        lookup.insert(key.clone(), VexStatus::new(VexState::Affected));
        // Override: second "file" says not_affected
        lookup.insert(key, VexStatus::new(VexState::NotAffected));

        let mut enricher = VexEnricher {
            lookup,
            vuln_only: HashMap::new(),
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();
        enricher.enrich_sbom(&mut sbom);

        for comp in sbom.components.values() {
            if comp.name == "log4j-core" {
                let vuln = &comp.vulnerabilities[0];
                assert_eq!(
                    vuln.vex_status.as_ref().unwrap().status,
                    VexState::NotAffected,
                    "later file should override"
                );
            }
        }
    }

    #[test]
    fn test_enricher_skips_existing_vex() {
        let mut vuln_only = HashMap::new();
        vuln_only.insert(
            "CVE-2021-44228".to_string(),
            VexStatus::new(VexState::Affected),
        );

        let mut enricher = VexEnricher {
            lookup: HashMap::new(),
            vuln_only,
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();

        // Pre-set VEX on the vuln
        for comp in sbom.components.values_mut() {
            if comp.name == "log4j-core" {
                comp.vulnerabilities[0].vex_status = Some(VexStatus::new(VexState::NotAffected));
            }
        }

        let stats = enricher.enrich_sbom(&mut sbom);

        // Should not overwrite existing VEX
        for comp in sbom.components.values() {
            if comp.name == "log4j-core" {
                assert_eq!(
                    comp.vulnerabilities[0].vex_status.as_ref().unwrap().status,
                    VexState::NotAffected,
                    "should not overwrite existing VEX"
                );
            }
        }
        // The log4j vuln had existing VEX so wasn't "matched" by enricher
        // my-lib CVE-2024-0001 has no VEX and no lookup entry
        assert_eq!(stats.vulns_matched, 0);
    }

    #[test]
    fn test_scoped_match_takes_priority_over_vuln_only() {
        let purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

        // Scoped says NotAffected
        let mut lookup = HashMap::new();
        lookup.insert(
            ("CVE-2021-44228".to_string(), purl.to_string()),
            VexStatus::new(VexState::NotAffected),
        );

        // vuln_only says Affected (less specific, should lose)
        let mut vuln_only = HashMap::new();
        vuln_only.insert(
            "CVE-2021-44228".to_string(),
            VexStatus::new(VexState::Affected),
        );

        let mut enricher = VexEnricher {
            lookup,
            vuln_only,
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = make_sbom_with_vulns();
        enricher.enrich_sbom(&mut sbom);

        for comp in sbom.components.values() {
            if comp.name == "log4j-core" {
                assert_eq!(
                    comp.vulnerabilities[0].vex_status.as_ref().unwrap().status,
                    VexState::NotAffected,
                    "scoped (vuln_id, purl) match should take priority over vuln_only"
                );
            }
        }
    }

    fn sbom_with_ghsa_vuln() -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();
        let mut comp = Component::new("lodash".to_string(), "lodash@4.17.11".to_string());
        comp.identifiers.purl = Some("pkg:npm/lodash@4.17.11".to_string());
        let mut vuln =
            VulnerabilityRef::new("GHSA-jf85-cpcp-j695".to_string(), VulnerabilitySource::Osv);
        vuln.add_alias("CVE-2019-10744");
        comp.vulnerabilities.push(vuln);
        sbom.add_component(comp);
        sbom
    }

    /// OSV reports the advisory under its GHSA id; the VEX statement names
    /// the CVE. The statement still applies, because the CVE is an alias.
    #[test]
    fn vuln_only_statement_matches_through_an_alias() {
        let mut vuln_only = HashMap::new();
        vuln_only.insert(
            "CVE-2019-10744".to_string(),
            VexStatus::new(VexState::NotAffected),
        );
        let mut enricher = VexEnricher {
            lookup: HashMap::new(),
            vuln_only,
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = sbom_with_ghsa_vuln();
        let stats = enricher.enrich_sbom(&mut sbom);
        assert_eq!(stats.vulns_matched, 1);
        let vuln = &sbom.components.values().next().unwrap().vulnerabilities[0];
        assert_eq!(
            vuln.vex_status.as_ref().map(|s| &s.status),
            Some(&VexState::NotAffected)
        );
    }

    /// A product-scoped statement found through an alias still outranks a
    /// document-wide statement found through the primary id.
    #[test]
    fn scoped_alias_match_takes_priority_over_vuln_only_id_match() {
        let mut lookup = HashMap::new();
        lookup.insert(
            (
                "CVE-2019-10744".to_string(),
                "pkg:npm/lodash@4.17.11".to_string(),
            ),
            VexStatus::new(VexState::NotAffected),
        );
        let mut vuln_only = HashMap::new();
        vuln_only.insert(
            "GHSA-jf85-cpcp-j695".to_string(),
            VexStatus::new(VexState::Affected),
        );
        let mut enricher = VexEnricher {
            lookup,
            vuln_only,
            stats: VexEnrichmentStats::default(),
        };

        let mut sbom = sbom_with_ghsa_vuln();
        enricher.enrich_sbom(&mut sbom);
        let vuln = &sbom.components.values().next().unwrap().vulnerabilities[0];
        assert_eq!(
            vuln.vex_status.as_ref().map(|s| &s.status),
            Some(&VexState::NotAffected)
        );
    }
}
