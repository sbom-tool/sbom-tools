//! Software inventory metrics: how completely the packages are described,
//! and the quality of their hashes, identifiers, licenses and vulnerability
//! records.

use std::collections::{BTreeMap, HashSet};

use crate::model::{Component, HashAlgorithm, NormalizedSbom};
use serde::{Deserialize, Serialize};

/// Overall completeness metrics for an SBOM
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletenessMetrics {
    /// Percentage of components with versions (0-100)
    pub components_with_version: f32,
    /// Percentage of components with PURLs (0-100)
    pub components_with_purl: f32,
    /// Percentage of components with CPEs (0-100)
    pub components_with_cpe: f32,
    /// Percentage of components with suppliers (0-100)
    pub components_with_supplier: f32,
    /// Percentage of components with hashes (0-100)
    pub components_with_hashes: f32,
    /// Percentage of components with licenses (0-100)
    pub components_with_licenses: f32,
    /// Percentage of components with descriptions (0-100)
    pub components_with_description: f32,
    /// Whether document has creator information
    pub has_creator_info: bool,
    /// Whether document has timestamp
    pub has_timestamp: bool,
    /// Whether document has serial number/ID
    pub has_serial_number: bool,
    /// Total component count
    pub total_components: usize,
    /// How many components the percentages are of: the package-scoped
    /// ones. File and snippet entries, cryptographic assets and services
    /// have no version, supplier or hash to ask for, and are left out.
    #[serde(default)]
    pub package_components: usize,
    /// Package-scoped components without a version.
    #[serde(default)]
    pub missing_version: usize,
    /// Package-scoped components without a supplier.
    #[serde(default)]
    pub missing_supplier: usize,
    /// Package-scoped components without a hash.
    #[serde(default)]
    pub missing_hashes: usize,
}

impl CompletenessMetrics {
    /// Calculate completeness metrics from an SBOM
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        let total = sbom.components.len();
        if total == 0 {
            return Self::empty();
        }

        let mut with_version = 0;
        let mut with_purl = 0;
        let mut with_cpe = 0;
        let mut with_supplier = 0;
        let mut with_hashes = 0;
        let mut with_licenses = 0;
        let mut with_description = 0;

        // File/snippet inventory entries are not packages: NTIA-style
        // completeness fields (version, supplier, purl, …) do not apply to
        // them. Counting them cratered scores for file-cataloguing SBOMs
        // (thousands of files → ~0% version coverage on an otherwise
        // complete document).
        let mut countable = 0;

        for comp in sbom.components.values() {
            if !comp.component_type.is_package_scoped() {
                continue;
            }
            countable += 1;
            if comp.version.is_some() {
                with_version += 1;
            }
            if comp.identifiers.purl.is_some() {
                with_purl += 1;
            }
            if !comp.identifiers.cpe.is_empty() {
                with_cpe += 1;
            }
            if comp.supplier.is_some() {
                with_supplier += 1;
            }
            if !comp.hashes.is_empty() {
                with_hashes += 1;
            }
            // A NOASSERTION entry carries zero license information (the
            // CycloneDX parser emits declared=["NOASSERTION"] for empty
            // license objects), so it must not count as "has license".
            // SPDX NONE *is* information (the author asserts no license
            // exists) and still counts as documented.
            let has_license_info = comp
                .licenses
                .declared
                .iter()
                .any(|l| l.expression != "NOASSERTION")
                || comp
                    .licenses
                    .concluded
                    .as_ref()
                    .is_some_and(|c| c.expression != "NOASSERTION");
            if has_license_info {
                with_licenses += 1;
            }
            if comp.description.is_some() {
                with_description += 1;
            }
        }

        let pct = |count: usize| {
            if countable == 0 {
                0.0
            } else {
                (count as f32 / countable as f32) * 100.0
            }
        };

        Self {
            components_with_version: pct(with_version),
            components_with_purl: pct(with_purl),
            components_with_cpe: pct(with_cpe),
            components_with_supplier: pct(with_supplier),
            components_with_hashes: pct(with_hashes),
            components_with_licenses: pct(with_licenses),
            components_with_description: pct(with_description),
            has_creator_info: !sbom.document.creators.is_empty(),
            // A missing/invalid source timestamp is stored as the epoch
            // sentinel — report it as absent, not hardcoded true.
            has_timestamp: sbom.document.has_known_timestamp(),
            has_serial_number: sbom.document.serial_number.is_some(),
            total_components: total,
            package_components: countable,
            missing_version: countable - with_version,
            missing_supplier: countable - with_supplier,
            missing_hashes: countable - with_hashes,
        }
    }

    /// Create empty metrics
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            components_with_version: 0.0,
            components_with_purl: 0.0,
            components_with_cpe: 0.0,
            components_with_supplier: 0.0,
            components_with_hashes: 0.0,
            components_with_licenses: 0.0,
            components_with_description: 0.0,
            has_creator_info: false,
            has_timestamp: false,
            has_serial_number: false,
            total_components: 0,
            package_components: 0,
            missing_version: 0,
            missing_supplier: 0,
            missing_hashes: 0,
        }
    }

    /// Calculate overall completeness score (0-100)
    #[must_use]
    pub fn overall_score(&self, weights: &CompletenessWeights) -> f32 {
        let mut score = 0.0;
        let mut total_weight = 0.0;

        // Component field scores
        score += self.components_with_version * weights.version;
        total_weight += weights.version * 100.0;

        score += self.components_with_purl * weights.purl;
        total_weight += weights.purl * 100.0;

        score += self.components_with_cpe * weights.cpe;
        total_weight += weights.cpe * 100.0;

        score += self.components_with_supplier * weights.supplier;
        total_weight += weights.supplier * 100.0;

        score += self.components_with_hashes * weights.hashes;
        total_weight += weights.hashes * 100.0;

        score += self.components_with_licenses * weights.licenses;
        total_weight += weights.licenses * 100.0;

        // Document metadata scores
        if self.has_creator_info {
            score += 100.0 * weights.creator_info;
        }
        total_weight += weights.creator_info * 100.0;

        if self.has_serial_number {
            score += 100.0 * weights.serial_number;
        }
        total_weight += weights.serial_number * 100.0;

        if total_weight > 0.0 {
            (score / total_weight) * 100.0
        } else {
            0.0
        }
    }
}

/// Weights for completeness score calculation
#[derive(Debug, Clone)]
pub struct CompletenessWeights {
    pub version: f32,
    pub purl: f32,
    pub cpe: f32,
    pub supplier: f32,
    pub hashes: f32,
    pub licenses: f32,
    pub creator_info: f32,
    pub serial_number: f32,
}

impl Default for CompletenessWeights {
    fn default() -> Self {
        Self {
            version: 1.0,
            purl: 1.5, // Higher weight for PURL
            cpe: 0.5,  // Lower weight, nice to have
            supplier: 1.0,
            hashes: 1.0,
            licenses: 1.2, // Important for compliance
            creator_info: 0.3,
            serial_number: 0.2,
        }
    }
}

// ============================================================================
// Hash quality metrics
// ============================================================================

/// Hash/integrity quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashQualityMetrics {
    /// Components with any hash
    pub components_with_any_hash: usize,
    /// Components with at least one strong hash (SHA-256+, SHA-3, BLAKE, Blake3)
    pub components_with_strong_hash: usize,
    /// Components with only weak hashes (MD5, SHA-1) and no strong backup
    pub components_with_weak_only: usize,
    /// Distribution of hash algorithms across all components
    pub algorithm_distribution: BTreeMap<String, usize>,
    /// Total hash entries across all components
    pub total_hashes: usize,
    /// Vendor-supplied components — a known supplier, manufacturer or author
    /// (a `NOASSERTION` or placeholder name names no vendor) AND a PURL,
    /// CPE, SWHID or SWID (`has_cra_identifier`), whatever the component's
    /// canonical id: one re-keyed after a canonical-id collision keeps its
    /// identifiers. Tracks how many such "upstream" components exist, used
    /// to verify CRA prEN 40000-1-3 `[PRE-7-RQ-07-RE]` (carry-through of
    /// vendor hashes).
    pub vendor_components_total: usize,
    /// Vendor components that carry at least one hash whose value is a
    /// plausible digest (hex, as long as the algorithm's output): the
    /// carry-through rule counts no empty or garbage value, as every
    /// compliance hash rule does.
    pub vendor_components_with_hash: usize,
    /// Vendor components that carry at least one strong hash (SHA-256+)
    /// with a plausible digest.
    pub vendor_components_with_strong_hash: usize,
}

/// The components that [`HashQualityMetrics::from_sbom`] judges.
pub(crate) fn hashable_components(sbom: &NormalizedSbom) -> impl Iterator<Item = &Component> {
    sbom.components
        .values()
        .filter(|c| c.component_type.is_hashable())
}

impl HashQualityMetrics {
    /// Calculate hash quality metrics from an SBOM, over its packages and
    /// files: a cryptographic asset or a service has no content to hash.
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        Self::from_components(hashable_components(sbom))
    }

    /// Calculate hash quality metrics over `components`, such as the
    /// components a compliance run judges.
    #[must_use]
    pub fn from_components<'a>(components: impl IntoIterator<Item = &'a Component>) -> Self {
        let mut with_any = 0;
        let mut with_strong = 0;
        let mut with_weak_only = 0;
        let mut distribution: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_hashes = 0;
        let mut vendor_total = 0;
        let mut vendor_with_hash = 0;
        let mut vendor_with_strong = 0;

        for comp in components {
            // Vendor-component classification (independent of hash presence),
            // with the sentinel-aware producer test: a NOASSERTION or
            // placeholder supplier names no vendor, exactly like an absent one.
            // The identifier test reads the component's identifiers, as the
            // CRA identifier checks do, not the source of its canonical id: a
            // component re-keyed after a canonical-id collision has a
            // format-specific canonical id and still has its purl.
            let is_vendor = crate::quality::compliance::has_known_producer(comp)
                && comp.identifiers.has_cra_identifier();
            if is_vendor {
                vendor_total += 1;
                let mut plausible = comp.hashes.iter().filter(|h| {
                    crate::quality::compliance::plausible_digest(&h.algorithm, &h.value)
                });
                if let Some(first) = plausible.next() {
                    vendor_with_hash += 1;
                    if is_strong_hash(&first.algorithm)
                        || plausible.any(|h| is_strong_hash(&h.algorithm))
                    {
                        vendor_with_strong += 1;
                    }
                }
            }

            if comp.hashes.is_empty() {
                continue;
            }
            with_any += 1;
            total_hashes += comp.hashes.len();

            let mut has_strong = false;
            let mut has_weak = false;

            for hash in &comp.hashes {
                let label = hash_algorithm_label(&hash.algorithm);
                *distribution.entry(label).or_insert(0) += 1;

                if is_strong_hash(&hash.algorithm) {
                    has_strong = true;
                } else {
                    has_weak = true;
                }
            }

            if has_strong {
                with_strong += 1;
            } else if has_weak {
                with_weak_only += 1;
            }
        }

        Self {
            components_with_any_hash: with_any,
            components_with_strong_hash: with_strong,
            components_with_weak_only: with_weak_only,
            algorithm_distribution: distribution,
            total_hashes,
            vendor_components_total: vendor_total,
            vendor_components_with_hash: vendor_with_hash,
            vendor_components_with_strong_hash: vendor_with_strong,
        }
    }

    /// Vendor-hash coverage (fraction of vendor-supplied components carrying
    /// at least one hash). Returns `None` when there are no vendor components,
    /// so the caller can suppress the violation rather than divide by zero.
    #[must_use]
    pub fn vendor_hash_coverage(&self) -> Option<f64> {
        if self.vendor_components_total == 0 {
            None
        } else {
            #[allow(clippy::cast_precision_loss)]
            Some(self.vendor_components_with_hash as f64 / self.vendor_components_total as f64)
        }
    }

    /// Vendor strong-hash coverage (fraction with at least one SHA-256+ hash).
    #[must_use]
    pub fn vendor_strong_hash_coverage(&self) -> Option<f64> {
        if self.vendor_components_total == 0 {
            None
        } else {
            #[allow(clippy::cast_precision_loss)]
            Some(
                self.vendor_components_with_strong_hash as f64
                    / self.vendor_components_total as f64,
            )
        }
    }

    /// Calculate integrity quality score (0-100)
    ///
    /// Base 60% for any-hash coverage + 40% bonus for strong-hash coverage,
    /// with a penalty for weak-only components. `total_components` is the
    /// number of components that the metrics were calculated over.
    #[must_use]
    pub fn quality_score(&self, total_components: usize) -> f32 {
        if total_components == 0 {
            return 0.0;
        }

        let any_coverage = self.components_with_any_hash as f32 / total_components as f32;
        let strong_coverage = self.components_with_strong_hash as f32 / total_components as f32;
        let weak_only_ratio = self.components_with_weak_only as f32 / total_components as f32;

        let base = any_coverage * 60.0;
        let strong_bonus = strong_coverage * 40.0;
        let weak_penalty = weak_only_ratio * 10.0;

        (base + strong_bonus - weak_penalty).clamp(0.0, 100.0)
    }
}

/// Whether a hash algorithm is considered cryptographically strong
fn is_strong_hash(algo: &HashAlgorithm) -> bool {
    matches!(
        algo,
        HashAlgorithm::Sha256
            | HashAlgorithm::Sha384
            | HashAlgorithm::Sha512
            | HashAlgorithm::Sha3_256
            | HashAlgorithm::Sha3_384
            | HashAlgorithm::Sha3_512
            | HashAlgorithm::Blake2b256
            | HashAlgorithm::Blake2b384
            | HashAlgorithm::Blake2b512
            | HashAlgorithm::Blake3
            | HashAlgorithm::Streebog256
            | HashAlgorithm::Streebog512
    )
}

/// Human-readable label for a hash algorithm
fn hash_algorithm_label(algo: &HashAlgorithm) -> String {
    match algo {
        HashAlgorithm::Md5 => "MD5".to_string(),
        HashAlgorithm::Sha1 => "SHA-1".to_string(),
        HashAlgorithm::Sha256 => "SHA-256".to_string(),
        HashAlgorithm::Sha384 => "SHA-384".to_string(),
        HashAlgorithm::Sha512 => "SHA-512".to_string(),
        HashAlgorithm::Sha3_256 => "SHA3-256".to_string(),
        HashAlgorithm::Sha3_384 => "SHA3-384".to_string(),
        HashAlgorithm::Sha3_512 => "SHA3-512".to_string(),
        HashAlgorithm::Blake2b256 => "BLAKE2b-256".to_string(),
        HashAlgorithm::Blake2b384 => "BLAKE2b-384".to_string(),
        HashAlgorithm::Blake2b512 => "BLAKE2b-512".to_string(),
        HashAlgorithm::Blake3 => "BLAKE3".to_string(),
        HashAlgorithm::Streebog256 => "Streebog-256".to_string(),
        HashAlgorithm::Streebog512 => "Streebog-512".to_string(),
        HashAlgorithm::Other(s) => s.clone(),
    }
}

// ============================================================================
// Identifier quality metrics
// ============================================================================

/// Identifier quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentifierMetrics {
    /// Components with valid PURLs
    pub valid_purls: usize,
    /// Components with invalid/malformed PURLs
    pub invalid_purls: usize,
    /// Components with at least one valid CPE
    pub valid_cpes: usize,
    /// Components with at least one invalid/malformed CPE
    pub invalid_cpes: usize,
    /// Components with SWID tags
    pub with_swid: usize,
    /// Components with at least one valid identifier of any kind. This is the
    /// coverage numerator: summing the per-type counts would let one
    /// multi-identifier component mask components with no identifier at all.
    #[serde(default)]
    pub components_with_valid_id: usize,
    /// Unique ecosystems identified
    pub ecosystems: Vec<String>,
    /// Components missing all identifiers (only name)
    pub missing_all_identifiers: usize,
    /// File and cryptographic-asset entries excluded from per-component
    /// counting (denominator plumbing for `quality_score`; not part of the
    /// report).
    #[serde(skip)]
    pub non_package_components: usize,
}

impl IdentifierMetrics {
    /// Calculate identifier metrics from an SBOM
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        let mut valid_purls = 0;
        let mut invalid_purls = 0;
        let mut valid_cpes = 0;
        let mut invalid_cpes = 0;
        let mut with_swid = 0;
        let mut with_valid_id = 0;
        let mut missing_all = 0;
        let mut non_package_components = 0;
        let mut ecosystems = std::collections::HashSet::new();

        for comp in sbom.components.values() {
            // File/snippet inventory entries are not packages: they
            // structurally lack purl/cpe/swid, and counting them cratered
            // identifier coverage for file-cataloguing SBOMs (same exemption
            // as CompletenessMetrics).
            if !comp.component_type.is_package_scoped() {
                non_package_components += 1;
                continue;
            }

            let has_purl = comp.identifiers.purl.is_some();
            let has_cpe = !comp.identifiers.cpe.is_empty();
            let has_swid = comp.identifiers.swid.is_some();

            let mut purl_valid = false;
            if let Some(ref purl) = comp.identifiers.purl {
                if is_valid_purl(purl) {
                    purl_valid = true;
                    valid_purls += 1;
                    // Extract ecosystem from PURL
                    if let Some(eco) = extract_ecosystem_from_purl(purl) {
                        ecosystems.insert(eco);
                    }
                } else {
                    invalid_purls += 1;
                }
            }

            // Per-COMPONENT, not per-entry: a component with several CPEs
            // counts once, so it cannot mask components with no identifier.
            let any_cpe_valid = comp.identifiers.cpe.iter().any(|c| is_valid_cpe(c));
            let any_cpe_invalid = comp.identifiers.cpe.iter().any(|c| !is_valid_cpe(c));
            if any_cpe_valid {
                valid_cpes += 1;
            }
            if any_cpe_invalid {
                invalid_cpes += 1;
            }

            if has_swid {
                with_swid += 1;
            }

            if purl_valid || any_cpe_valid || has_swid {
                with_valid_id += 1;
            }

            if !has_purl && !has_cpe && !has_swid {
                missing_all += 1;
            }
        }

        let mut ecosystem_list: Vec<String> = ecosystems.into_iter().collect();
        ecosystem_list.sort();

        Self {
            valid_purls,
            invalid_purls,
            valid_cpes,
            invalid_cpes,
            with_swid,
            components_with_valid_id: with_valid_id,
            ecosystems: ecosystem_list,
            missing_all_identifiers: missing_all,
            non_package_components,
        }
    }

    /// Calculate identifier quality score (0-100)
    #[must_use]
    pub fn quality_score(&self, total_components: usize) -> f32 {
        // File entries are exempt from identifier counting (see from_sbom),
        // so remove them from the denominator too — otherwise a file
        // catalogue dilutes package identifier coverage.
        let countable = total_components.saturating_sub(self.non_package_components);
        if countable == 0 {
            return 0.0;
        }

        // Coverage over components with at least one valid identifier — NOT
        // the sum of per-type counts, which a single PURL+CPE+SWID component
        // would inflate 3x (masking identifier-less components).
        let coverage =
            (self.components_with_valid_id.min(countable) as f32 / countable as f32) * 100.0;

        // Penalize invalid identifiers
        let invalid_count = self.invalid_purls + self.invalid_cpes;
        let penalty = (invalid_count as f32 / countable as f32) * 20.0;

        (coverage - penalty).clamp(0.0, 100.0)
    }
}

/// License quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseMetrics {
    /// Components with at least one real (non-NOASSERTION) declared license
    pub with_declared: usize,
    /// Components with concluded licenses
    pub with_concluded: usize,
    /// Components whose declared licenses are all valid SPDX expressions
    /// (subset of `with_declared`)
    pub valid_spdx_expressions: usize,
    /// Components with at least one non-standard declared license name
    /// (subset of `with_declared`; disjoint with `valid_spdx_expressions`)
    pub non_standard_licenses: usize,
    /// Components with at least one NOASSERTION declared entry
    pub noassertion_count: usize,
    /// Components with at least one deprecated SPDX license identifier
    pub deprecated_licenses: usize,
    /// Components with restrictive/copyleft licenses (GPL family)
    pub restrictive_licenses: usize,
    /// Specific copyleft license identifiers found
    pub copyleft_license_ids: Vec<String>,
    /// Unique licenses found
    pub unique_licenses: Vec<String>,
    /// File and cryptographic-asset entries excluded from per-component
    /// counting (denominator plumbing for `quality_score`; not part of the
    /// report).
    #[serde(skip)]
    pub non_package_components: usize,
}

impl LicenseMetrics {
    /// Calculate license metrics from an SBOM
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        let mut with_declared = 0;
        let mut with_concluded = 0;
        let mut valid_spdx = 0;
        let mut non_standard = 0;
        let mut noassertion = 0;
        let mut deprecated = 0;
        let mut restrictive = 0;
        let mut non_package_components = 0;
        let mut licenses = HashSet::new();
        let mut copyleft_ids = HashSet::new();

        // All counters are PER-COMPONENT (matching the field docs). The old
        // per-entry counting let a component with several declared licenses
        // push valid_spdx_expressions above with_declared, blowing the SPDX
        // ratio past 1.0 — and a NOASSERTION-only component counted as
        // license-documented.
        for comp in sbom.components.values() {
            // File/snippet inventory entries are not packages: per-file
            // license facts (e.g. SPDX LicenseInfoInFile) must not dilute
            // per-component license counting (same exemption as
            // CompletenessMetrics). Their license strings still feed the
            // informational unique/copyleft lists below.
            let is_non_package = !comp.component_type.is_package_scoped();
            if is_non_package {
                non_package_components += 1;
            }

            let mut has_real_entry = false;
            let mut has_noassertion = false;
            let mut all_valid = true;
            let mut any_deprecated = false;
            let mut any_restrictive = false;

            for lic in &comp.licenses.declared {
                let expr = &lic.expression;
                licenses.insert(expr.clone());

                if expr == "NOASSERTION" {
                    has_noassertion = true;
                    continue;
                }
                has_real_entry = true;

                // is_valid_spdx is computed at construction via the `spdx`
                // crate (real expression parsing), unlike the old substring
                // heuristic that accepted any string containing " OR ".
                if !lic.is_valid_spdx {
                    all_valid = false;
                }
                if is_deprecated_spdx_license(expr) {
                    any_deprecated = true;
                }
                if is_restrictive_license(expr) {
                    any_restrictive = true;
                    copyleft_ids.insert(expr.clone());
                }
            }

            if is_non_package {
                // Exempt from all per-component counters (license strings
                // were still collected above).
                continue;
            }

            if has_noassertion {
                noassertion += 1;
            }
            if has_real_entry {
                with_declared += 1;
                if all_valid {
                    valid_spdx += 1;
                } else {
                    non_standard += 1;
                }
                if any_deprecated {
                    deprecated += 1;
                }
                if any_restrictive {
                    restrictive += 1;
                }
            }

            if comp.licenses.concluded.is_some() {
                with_concluded += 1;
            }
        }

        let mut license_list: Vec<String> = licenses.into_iter().collect();
        license_list.sort();

        let mut copyleft_list: Vec<String> = copyleft_ids.into_iter().collect();
        copyleft_list.sort();

        Self {
            with_declared,
            with_concluded,
            valid_spdx_expressions: valid_spdx,
            non_standard_licenses: non_standard,
            noassertion_count: noassertion,
            deprecated_licenses: deprecated,
            restrictive_licenses: restrictive,
            copyleft_license_ids: copyleft_list,
            unique_licenses: license_list,
            non_package_components,
        }
    }

    /// Calculate license quality score (0-100)
    #[must_use]
    pub fn quality_score(&self, total_components: usize) -> f32 {
        // File entries are exempt from per-component license counting (see
        // from_sbom), so remove them from the denominator too — otherwise a
        // file catalogue dilutes package license coverage.
        let countable = total_components.saturating_sub(self.non_package_components);
        if countable == 0 {
            return 0.0;
        }

        let coverage = (self.with_declared as f32 / countable as f32) * 60.0;

        // Bonus for SPDX compliance
        let spdx_ratio = if self.with_declared > 0 {
            self.valid_spdx_expressions as f32 / self.with_declared as f32
        } else {
            0.0
        };
        let spdx_bonus = spdx_ratio * 30.0;

        // Penalty for NOASSERTION
        let noassertion_penalty = (self.noassertion_count as f32 / countable as f32) * 10.0;

        // Penalty for deprecated licenses (2 points each, capped)
        let deprecated_penalty = (self.deprecated_licenses as f32 * 2.0).min(10.0);

        (coverage + spdx_bonus - noassertion_penalty - deprecated_penalty).clamp(0.0, 100.0)
    }
}

/// Vulnerability information quality metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityMetrics {
    /// Components with vulnerability information
    pub components_with_vulns: usize,
    /// Total vulnerabilities reported
    pub total_vulnerabilities: usize,
    /// Vulnerabilities with CVSS scores
    pub with_cvss: usize,
    /// Vulnerabilities with CWE information
    pub with_cwe: usize,
    /// Vulnerabilities with remediation info
    pub with_remediation: usize,
    /// Components with VEX status
    pub with_vex_status: usize,
}

impl VulnerabilityMetrics {
    /// Calculate vulnerability metrics from an SBOM
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        let mut components_with_vulns = 0;
        let mut total_vulns = 0;
        let mut with_cvss = 0;
        let mut with_cwe = 0;
        let mut with_remediation = 0;
        let mut with_vex = 0;

        for comp in sbom.components.values() {
            if !comp.vulnerabilities.is_empty() {
                components_with_vulns += 1;
            }

            for vuln in &comp.vulnerabilities {
                total_vulns += 1;

                if !vuln.cvss.is_empty() {
                    with_cvss += 1;
                }
                if !vuln.cwes.is_empty() {
                    with_cwe += 1;
                }
                if vuln.remediation.is_some() {
                    with_remediation += 1;
                }
            }

            if comp.vex_status.is_some()
                || comp.vulnerabilities.iter().any(|v| v.vex_status.is_some())
            {
                with_vex += 1;
            }
        }

        Self {
            components_with_vulns,
            total_vulnerabilities: total_vulns,
            with_cvss,
            with_cwe,
            with_remediation,
            with_vex_status: with_vex,
        }
    }

    /// Calculate vulnerability documentation quality score (0-100)
    ///
    /// Returns `None` when no vulnerability data exists, signaling that this
    /// category should be excluded from the weighted score (N/A-aware).
    /// This prevents inflating the overall score when vulnerability assessment
    /// was not performed.
    ///
    /// Disclosing vulnerabilities at all earns a 40-point baseline; the
    /// remaining 60 points reward per-vulnerability documentation quality
    /// (CVSS 24, CWE 18, remediation 18). Without the baseline, a bare
    /// disclosure scored 0 — LOWER than saying nothing (N/A redistributes the
    /// category weight), which punished transparency: an author was better
    /// off stripping vulnerability data than disclosing it undocumented.
    #[must_use]
    pub fn documentation_score(&self) -> Option<f32> {
        if self.total_vulnerabilities == 0 {
            return None; // No vulnerability data — treat as N/A
        }

        let cvss_ratio = self.with_cvss as f32 / self.total_vulnerabilities as f32;
        let cwe_ratio = self.with_cwe as f32 / self.total_vulnerabilities as f32;
        let remediation_ratio = self.with_remediation as f32 / self.total_vulnerabilities as f32;

        let quality = remediation_ratio.mul_add(18.0, cvss_ratio.mul_add(24.0, cwe_ratio * 18.0));
        Some((40.0 + quality).min(100.0))
    }
}

// ============================================================================
// Helper functions
// ============================================================================

fn is_valid_purl(purl: &str) -> bool {
    // Basic PURL validation: pkg:type/namespace/name@version
    purl.starts_with("pkg:") && purl.contains('/')
}

fn extract_ecosystem_from_purl(purl: &str) -> Option<String> {
    // Extract type from pkg:type/...
    if let Some(rest) = purl.strip_prefix("pkg:")
        && let Some(slash_idx) = rest.find('/')
    {
        return Some(rest[..slash_idx].to_string());
    }
    None
}

fn is_valid_cpe(cpe: &str) -> bool {
    // Basic CPE validation
    cpe.starts_with("cpe:2.3:") || cpe.starts_with("cpe:/")
}

/// Whether a license identifier is on the SPDX deprecated list.
///
/// These are license IDs that SPDX has deprecated in favor of more specific
/// identifiers (e.g., `GPL-2.0` → `GPL-2.0-only` or `GPL-2.0-or-later`).
fn is_deprecated_spdx_license(expr: &str) -> bool {
    const DEPRECATED: &[&str] = &[
        "GPL-2.0",
        "GPL-2.0+",
        "GPL-3.0",
        "GPL-3.0+",
        "LGPL-2.0",
        "LGPL-2.0+",
        "LGPL-2.1",
        "LGPL-2.1+",
        "LGPL-3.0",
        "LGPL-3.0+",
        "AGPL-1.0",
        "AGPL-3.0",
        "GFDL-1.1",
        "GFDL-1.2",
        "GFDL-1.3",
        "BSD-2-Clause-FreeBSD",
        "BSD-2-Clause-NetBSD",
        "eCos-2.0",
        "Nunit",
        "StandardML-NJ",
        "wxWindows",
    ];
    let trimmed = expr.trim();
    DEPRECATED.contains(&trimmed)
}

/// Whether a license is considered restrictive/copyleft (GPL family).
///
/// This is informational — restrictive licenses are not inherently a quality
/// issue, but organizations need to know about them for compliance.
fn is_restrictive_license(expr: &str) -> bool {
    let trimmed = expr.trim().to_uppercase();
    trimmed.starts_with("GPL")
        || trimmed.starts_with("LGPL")
        || trimmed.starts_with("AGPL")
        || trimmed.starts_with("EUPL")
        || trimmed.starts_with("SSPL")
        || trimmed.starts_with("OSL")
        || trimmed.starts_with("CPAL")
        || trimmed.starts_with("CC-BY-SA")
        || trimmed.starts_with("CC-BY-NC")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// File inventory entries (SPDX files/snippets, CycloneDX type=file)
    /// must not dilute package completeness percentages: files structurally
    /// lack version/supplier/purl, and a file-cataloguing SBOM with
    /// thousands of files would otherwise report ~0% coverage on an
    /// otherwise complete document.
    #[test]
    fn file_components_do_not_dilute_completeness() {
        use crate::model::{Component, ComponentType, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let pkg =
            Component::new("app".to_string(), "app@1".to_string()).with_version("1.0".to_string());
        sbom.add_component(pkg);
        for i in 0..10 {
            let mut f = Component::new(format!("file-{i}"), format!("file-{i}@x"));
            f.component_type = ComponentType::File;
            sbom.add_component(f);
        }

        let m = CompletenessMetrics::from_sbom(&sbom);
        assert!(
            (m.components_with_version - 100.0).abs() < f32::EPSILON,
            "10 files must not dilute the package's 100% version coverage, got {}",
            m.components_with_version
        );
    }

    /// Same File exemption for identifier scoring: files structurally lack
    /// purl/cpe/swid, so a file catalogue must not dilute package identifier
    /// coverage.
    #[test]
    fn file_components_do_not_dilute_identifier_score() {
        use crate::model::{Component, ComponentType, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut pkg = Component::new("app".to_string(), "app@1".to_string());
        pkg.identifiers.purl = Some("pkg:cargo/app@1.0.0".to_string());
        sbom.add_component(pkg);
        for i in 0..30 {
            let mut f = Component::new(format!("file-{i}"), format!("file-{i}@x"));
            f.component_type = ComponentType::File;
            sbom.add_component(f);
        }

        let im = IdentifierMetrics::from_sbom(&sbom);
        assert_eq!(im.non_package_components, 30);
        assert_eq!(
            im.missing_all_identifiers, 0,
            "exempt files must not count as identifier-less"
        );
        let score = im.quality_score(sbom.components.len());
        assert!(
            (score - 100.0).abs() < 0.01,
            "30 files must not dilute the package's identifier coverage, got {score}"
        );
    }

    /// Same File exemption for license scoring: per-file license facts are
    /// not package license documentation, so a file catalogue must not dilute
    /// package license coverage (license strings still reach the lists).
    #[test]
    fn file_components_do_not_dilute_license_score() {
        use crate::model::{Component, ComponentType, LicenseExpression, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut pkg = Component::new("app".to_string(), "app@1".to_string());
        pkg.licenses
            .add_declared(LicenseExpression::new("MIT".to_string()));
        sbom.add_component(pkg);
        for i in 0..30 {
            let mut f = Component::new(format!("file-{i}"), format!("file-{i}@x"));
            f.component_type = ComponentType::File;
            f.licenses
                .add_declared(LicenseExpression::new("GPL-2.0-only".to_string()));
            sbom.add_component(f);
        }

        let lm = LicenseMetrics::from_sbom(&sbom);
        assert_eq!(lm.non_package_components, 30);
        assert_eq!(lm.with_declared, 1, "files are exempt from counters");
        assert!(
            lm.unique_licenses.contains(&"GPL-2.0-only".to_string()),
            "file license strings still feed the informational lists"
        );
        // Coverage 1/1 * 60 + full SPDX bonus 30 = 90 for the one package.
        let score = lm.quality_score(sbom.components.len());
        assert!(
            (score - 90.0).abs() < 0.01,
            "30 files must not dilute the package's license coverage, got {score}"
        );
    }

    /// A NOASSERTION-only component must not count as "has license" — the
    /// CycloneDX parser emits declared=["NOASSERTION"] for empty license
    /// objects, which carries zero license information.
    #[test]
    fn noassertion_only_component_is_not_licensed() {
        use crate::model::{Component, LicenseExpression, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("no-info".to_string(), "ni@1".to_string());
        c.licenses
            .add_declared(LicenseExpression::new("NOASSERTION".to_string()));
        sbom.add_component(c);
        let mut licensed = Component::new("real".to_string(), "real@1".to_string());
        licensed
            .licenses
            .add_declared(LicenseExpression::new("MIT".to_string()));
        sbom.add_component(licensed);

        let completeness = CompletenessMetrics::from_sbom(&sbom);
        assert!(
            (completeness.components_with_licenses - 50.0).abs() < 0.01,
            "1 of 2 components has real license info, got {}",
            completeness.components_with_licenses
        );

        let lm = LicenseMetrics::from_sbom(&sbom);
        assert_eq!(
            lm.with_declared, 1,
            "NOASSERTION-only must not count as declared"
        );
        assert_eq!(lm.noassertion_count, 1);
        assert_eq!(lm.valid_spdx_expressions, 1);
    }

    /// spdx_ratio must never exceed 1.0: a component with several valid
    /// declared licenses previously pushed the per-entry numerator above the
    /// per-component denominator, blowing the 30-pt SPDX bonus past its cap.
    #[test]
    fn multi_license_component_does_not_inflate_spdx_bonus() {
        use crate::model::{Component, LicenseExpression, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut multi = Component::new("multi".to_string(), "m@1".to_string());
        for id in ["MIT", "Apache-2.0", "BSD-3-Clause"] {
            multi
                .licenses
                .add_declared(LicenseExpression::new(id.to_string()));
        }
        sbom.add_component(multi);
        // A second component with NO license at all.
        sbom.add_component(Component::new("bare".to_string(), "b@1".to_string()));

        let lm = LicenseMetrics::from_sbom(&sbom);
        assert_eq!(lm.with_declared, 1);
        assert_eq!(lm.valid_spdx_expressions, 1, "per-component, not per-entry");
        assert!(
            lm.valid_spdx_expressions <= lm.with_declared,
            "spdx ratio numerator must not exceed its denominator"
        );
        // coverage 50% of 60 = 30, bonus 1.0*30 = 30 → 60. The old per-entry
        // count gave ratio 3.0 → bonus 90 → clamped 100 despite 50% coverage.
        let score = lm.quality_score(2);
        assert!(
            (score - 60.0).abs() < 0.01,
            "expected 60 (half coverage + full SPDX bonus), got {score}"
        );
    }

    /// One component with many CPEs must not mask components with no
    /// identifier at all in the coverage score.
    #[test]
    fn multi_cpe_component_does_not_mask_identifierless_ones() {
        use crate::model::{Component, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut multi = Component::new("multi-cpe".to_string(), "mc@1".to_string());
        for i in 0..3 {
            multi
                .identifiers
                .cpe
                .push(format!("cpe:2.3:a:vendor:product{i}:1.0:*:*:*:*:*:*:*"));
        }
        sbom.add_component(multi);
        sbom.add_component(Component::new("bare-1".to_string(), "b1@1".to_string()));
        sbom.add_component(Component::new("bare-2".to_string(), "b2@1".to_string()));

        let im = IdentifierMetrics::from_sbom(&sbom);
        assert_eq!(im.components_with_valid_id, 1);
        assert_eq!(im.valid_cpes, 1, "per-component CPE count");
        assert_eq!(im.missing_all_identifiers, 2);
        let score = im.quality_score(3);
        assert!(
            (score - 33.33).abs() < 0.1,
            "1/3 coverage expected, got {score} (old per-entry count gave 100)"
        );
    }

    /// Disclosing a bare vulnerability (no CVSS/CWE/remediation) earns the
    /// 40-point disclosure baseline, not 0 — scoring 0 made an SBOM better
    /// off stripping vulnerability data than disclosing it (non-monotonic).
    #[test]
    fn bare_vuln_disclosure_earns_baseline_credit() {
        use crate::model::{Component, NormalizedSbom, VulnerabilityRef, VulnerabilitySource};
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("app".to_string(), "app@1".to_string());
        c.vulnerabilities.push(VulnerabilityRef::new(
            "CVE-2024-0001".to_string(),
            VulnerabilitySource::Osv,
        ));
        sbom.add_component(c);

        let vm = VulnerabilityMetrics::from_sbom(&sbom);
        let score = vm.documentation_score().expect("vuln data present");
        assert!(
            (score - 40.0).abs() < 0.01,
            "bare disclosure must earn the 40-pt baseline, got {score}"
        );

        // No vulnerability data at all stays N/A (None), not 40.
        let empty = NormalizedSbom::default();
        assert!(
            VulnerabilityMetrics::from_sbom(&empty)
                .documentation_score()
                .is_none()
        );
    }

    #[test]
    fn test_purl_validation() {
        assert!(is_valid_purl("pkg:npm/@scope/name@1.0.0"));
        assert!(is_valid_purl("pkg:maven/group/artifact@1.0"));
        assert!(!is_valid_purl("npm:something"));
        assert!(!is_valid_purl("invalid"));
    }

    #[test]
    fn test_cpe_validation() {
        assert!(is_valid_cpe("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"));
        assert!(is_valid_cpe("cpe:/a:vendor:product:1.0"));
        assert!(!is_valid_cpe("something:else"));
    }

    /// License validity comes from the model's spdx-crate parse (stored in
    /// `LicenseExpression.is_valid_spdx`), not the old substring heuristic
    /// that accepted any string containing " OR "/" AND "/" WITH ".
    #[test]
    fn test_spdx_license_validation() {
        use crate::model::LicenseExpression;
        let valid = |e: &str| LicenseExpression::new(e.to_string()).is_valid_spdx;
        assert!(valid("MIT"));
        assert!(valid("Apache-2.0"));
        assert!(valid("MIT AND Apache-2.0"));
        assert!(valid("GPL-2.0 OR MIT"));
        assert!(valid("GPL-2.0-only WITH Classpath-exception-2.0"));
        assert!(valid("Zlib"));
        // The substring heuristic accepted these; real parsing must not.
        assert!(!valid("GARBAGE OR NONSENSE"));
        assert!(!valid("foo AND bar"));
        assert!(!valid("NOASSERTION"));
    }

    #[test]
    fn test_strong_hash_classification() {
        assert!(is_strong_hash(&HashAlgorithm::Sha256));
        assert!(is_strong_hash(&HashAlgorithm::Sha3_256));
        assert!(is_strong_hash(&HashAlgorithm::Blake3));
        assert!(!is_strong_hash(&HashAlgorithm::Md5));
        assert!(!is_strong_hash(&HashAlgorithm::Sha1));
        assert!(!is_strong_hash(&HashAlgorithm::Other("custom".to_string())));
    }

    #[test]
    fn test_deprecated_license_detection() {
        assert!(is_deprecated_spdx_license("GPL-2.0"));
        assert!(is_deprecated_spdx_license("LGPL-2.1"));
        assert!(is_deprecated_spdx_license("AGPL-3.0"));
        assert!(!is_deprecated_spdx_license("GPL-2.0-only"));
        assert!(!is_deprecated_spdx_license("MIT"));
        assert!(!is_deprecated_spdx_license("Apache-2.0"));
    }

    #[test]
    fn test_restrictive_license_detection() {
        assert!(is_restrictive_license("GPL-3.0-only"));
        assert!(is_restrictive_license("LGPL-2.1-or-later"));
        assert!(is_restrictive_license("AGPL-3.0-only"));
        assert!(is_restrictive_license("EUPL-1.2"));
        assert!(is_restrictive_license("CC-BY-SA-4.0"));
        assert!(!is_restrictive_license("MIT"));
        assert!(!is_restrictive_license("Apache-2.0"));
        assert!(!is_restrictive_license("BSD-3-Clause"));
    }

    #[test]
    fn test_hash_quality_score_no_components() {
        let metrics = HashQualityMetrics {
            components_with_any_hash: 0,
            components_with_strong_hash: 0,
            components_with_weak_only: 0,
            algorithm_distribution: BTreeMap::new(),
            total_hashes: 0,
            vendor_components_total: 0,
            vendor_components_with_hash: 0,
            vendor_components_with_strong_hash: 0,
        };
        assert_eq!(metrics.quality_score(0), 0.0);
    }

    #[test]
    fn test_hash_quality_score_all_strong() {
        let metrics = HashQualityMetrics {
            components_with_any_hash: 10,
            components_with_strong_hash: 10,
            components_with_weak_only: 0,
            algorithm_distribution: BTreeMap::new(),
            total_hashes: 10,
            vendor_components_total: 0,
            vendor_components_with_hash: 0,
            vendor_components_with_strong_hash: 0,
        };
        assert_eq!(metrics.quality_score(10), 100.0);
    }

    #[test]
    fn test_hash_quality_score_weak_only_penalty() {
        let metrics = HashQualityMetrics {
            components_with_any_hash: 10,
            components_with_strong_hash: 0,
            components_with_weak_only: 10,
            algorithm_distribution: BTreeMap::new(),
            total_hashes: 10,
            vendor_components_total: 0,
            vendor_components_with_hash: 0,
            vendor_components_with_strong_hash: 0,
        };
        // 60 (any) + 0 (strong) - 10 (weak penalty) = 50
        assert_eq!(metrics.quality_score(10), 50.0);
    }
}
