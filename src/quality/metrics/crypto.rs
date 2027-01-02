//! Cryptography metrics: the algorithms, certificates, keys and protocols of
//! a CBOM, and the scores of the CBOM categories.
//!
//! Whether an algorithm is broken, quantum-vulnerable or quantum-safe is the
//! verdict of the NIST PQC check ([`QuantumPosture`]), not decided here.

use crate::model::{
    ComponentType, CryptoAssetType, CryptoMaterialState, CryptoPrimitive, NormalizedSbom,
};
use crate::quality::QuantumPosture;
use serde::{Deserialize, Serialize};

// ============================================================================
// Cryptography Metrics
// ============================================================================

/// Cryptographic asset metrics for quantum readiness and crypto hygiene assessment.
///
/// Computed from components with `component_type == Cryptographic` and
/// populated `crypto_properties`. Returns `None` for quality score when
/// no crypto components are present (N/A-aware).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CryptographyMetrics {
    /// Total number of cryptographic-asset components
    pub total_crypto_components: usize,
    /// Number of algorithm assets
    pub algorithms_count: usize,
    /// Number of certificate assets
    pub certificates_count: usize,
    /// Number of key material assets
    pub keys_count: usize,
    /// Number of protocol assets
    pub protocols_count: usize,
    /// Algorithms the NIST PQC check identifies and finds neither broken
    /// nor quantum-vulnerable: a standardized post-quantum algorithm, a
    /// hybrid by its post-quantum part, a symmetric cipher or a hash. The
    /// declared `nistQuantumSecurityLevel` does not decide it.
    pub quantum_safe_count: usize,
    /// Algorithms the NIST PQC check reports as quantum-vulnerable
    /// (`SBOM-PQC-001`)
    pub quantum_vulnerable_count: usize,
    /// Algorithms the NIST PQC check reports as broken or disallowed
    /// (`SBOM-PQC-005`: MD5, SHA-1, DES, etc.)
    pub weak_algorithm_count: usize,
    /// Hybrid PQC combiner algorithms
    pub hybrid_pqc_count: usize,
    /// Certificates past `notValidAfter`
    pub expired_certificates: usize,
    /// Certificates expiring within 90 days
    pub expiring_soon_certificates: usize,
    /// Key material in `compromised` state
    pub compromised_keys: usize,
    /// Symmetric keys < 128 bits or asymmetric keys below recommended minimum
    pub inadequate_key_sizes: usize,
    /// Names of weak/broken algorithms found
    pub weak_algorithm_names: Vec<String>,

    // --- Algorithm completeness (slot 1: Crpt) ---
    /// Algorithms with an OID identifier
    pub algorithms_with_oid: usize,
    /// Algorithms with `algorithm_family` set
    pub algorithms_with_family: usize,
    /// Algorithms with a recognized primitive (not `Other`)
    pub algorithms_with_primitive: usize,
    /// Algorithms with classical or quantum security level set
    pub algorithms_with_security_level: usize,

    // --- Cross-reference resolution (slot 4: Refs) ---
    /// Certificates with `signature_algorithm_ref` set
    pub certs_with_signature_algo_ref: usize,
    /// Keys with `algorithm_ref` set
    pub keys_with_algorithm_ref: usize,
    /// Protocols with at least one cipher suite
    pub protocols_with_cipher_suites: usize,
    /// Protocols linked to the algorithms they use by any means: cipher
    /// suites, `cryptoRefArray` / `relatedCryptographicAssets`, or IKEv2
    /// transform types
    #[serde(default)]
    pub protocols_with_algorithm_refs: usize,

    // --- Key lifecycle (slot 5: Life) ---
    /// Keys with `state` tracked
    pub keys_with_state: usize,
    /// Keys with `secured_by` protection
    pub keys_with_protection: usize,
    /// Keys with `creation_date` or `activation_date`
    pub keys_with_lifecycle_dates: usize,

    // --- Certificate health (slot 5: Life) ---
    /// Certificates with both `not_valid_before` and `not_valid_after`
    pub certs_with_validity_dates: usize,
}

impl CryptographyMetrics {
    /// Compute cryptography metrics from an SBOM, judging certificate expiry
    /// against the wall clock. Use [`Self::from_sbom_at`] to pin the instant.
    #[must_use]
    pub fn from_sbom(sbom: &NormalizedSbom) -> Self {
        Self::from_sbom_at(sbom, jiff::Timestamp::now())
    }

    /// Compute cryptography metrics, judging certificate expiry at `now`
    /// (the scorer's `--as-of` instant).
    #[must_use]
    pub fn from_sbom_at(sbom: &NormalizedSbom, now: jiff::Timestamp) -> Self {
        let mut m = Self::default();
        // References only earn credit when they resolve inside the SBOM.
        let index = sbom.build_index();
        let resolves = |r: &str| index.resolve_bom_ref(r).is_some();

        for comp in sbom.components.values() {
            if comp.component_type != ComponentType::Cryptographic {
                continue;
            }
            let Some(cp) = &comp.crypto_properties else {
                // A Cryptographic component with no cryptoProperties carries no
                // evaluable crypto data. Counting it toward total_crypto_
                // components would make has_data() true and let the CBOM
                // sub-scores return 100 on empty denominators (grade A for
                // undocumented crypto), so only count documented assets.
                continue;
            };
            m.total_crypto_components += 1;

            match cp.asset_type {
                CryptoAssetType::Algorithm => {
                    m.algorithms_count += 1;
                    if cp.oid.is_some() {
                        m.algorithms_with_oid += 1;
                    }
                    if let Some(algo) = &cp.algorithm_properties {
                        if algo.algorithm_family.is_some() {
                            m.algorithms_with_family += 1;
                        }
                        if !matches!(algo.primitive, CryptoPrimitive::Other(_)) {
                            m.algorithms_with_primitive += 1;
                        }
                        if algo.classical_security_level.is_some()
                            || algo.nist_quantum_security_level.is_some()
                        {
                            m.algorithms_with_security_level += 1;
                        }
                        if algo.is_hybrid_pqc() {
                            m.hybrid_pqc_count += 1;
                        }
                    }

                    // Weak, quantum-vulnerable and quantum-safe are the
                    // verdicts of the NIST PQC check, decided by the one
                    // function both use, so the score can be neither softer
                    // nor harder than `validate` on the same file. What the
                    // asset declares of itself decides nothing: a declared
                    // level of 0 made AES-256 quantum-vulnerable and a
                    // level above 0 made an unknown algorithm quantum-safe,
                    // an undeclared AES-256 counted as neither, and a name
                    // that begins like a weak cipher's ("Destination key
                    // wrap") counted as DES. A broken algorithm (RSA-1024)
                    // is weak and not quantum-vulnerable as well, and an
                    // asset the check cannot verify is none of the three.
                    match QuantumPosture::of_asset(comp) {
                        QuantumPosture::Broken => {
                            m.weak_algorithm_count += 1;
                            m.weak_algorithm_names.push(comp.name.clone());
                        }
                        QuantumPosture::Vulnerable => m.quantum_vulnerable_count += 1,
                        QuantumPosture::Safe => m.quantum_safe_count += 1,
                        QuantumPosture::Unverified => {}
                    }
                }
                CryptoAssetType::Certificate => {
                    m.certificates_count += 1;
                    if let Some(cert) = &cp.certificate_properties {
                        if cert.not_valid_before.is_some() && cert.not_valid_after.is_some() {
                            m.certs_with_validity_dates += 1;
                        }
                        if cert.signature_algorithm_refs().into_iter().any(&resolves) {
                            m.certs_with_signature_algo_ref += 1;
                        }
                        if cert.is_expired_at(now) {
                            m.expired_certificates += 1;
                        } else if cert.is_expiring_soon_at(90, now) {
                            m.expiring_soon_certificates += 1;
                        }
                    }
                }
                CryptoAssetType::RelatedCryptoMaterial => {
                    m.keys_count += 1;
                    if let Some(mat) = &cp.related_crypto_material_properties {
                        if mat.state.is_some() {
                            m.keys_with_state += 1;
                        }
                        if mat.secured_by.is_some() {
                            m.keys_with_protection += 1;
                        }
                        if mat.creation_date.is_some() || mat.activation_date.is_some() {
                            m.keys_with_lifecycle_dates += 1;
                        }
                        if mat.algorithm_ref.as_deref().is_some_and(resolves) {
                            m.keys_with_algorithm_ref += 1;
                        }
                        if mat.state == Some(CryptoMaterialState::Compromised) {
                            m.compromised_keys += 1;
                        }
                        // Flag inadequate key sizes. A key size is a BIT-LENGTH,
                        // and its adequacy is key-type-dependent: an ECC curve
                        // bit-length (P-256 → 256) provides ~size/2-bit security,
                        // so 256-bit ECC is strong, whereas RSA/finite-field
                        // needs ≥2048. The old flat `<2048` rule false-failed
                        // every standard ECC key. Recognize the strong ECC curve
                        // sizes; otherwise apply the finite-field ≥2048 rule.
                        if let Some(size) = mat.size {
                            let is_symmetric = matches!(
                                mat.material_type,
                                crate::model::CryptoMaterialType::SymmetricKey
                                    | crate::model::CryptoMaterialType::SecretKey
                            );
                            // Curve bit-lengths giving ≥128-bit security:
                            // Curve25519(255), P-256, P-384, Curve448, P-521.
                            // 512 is deliberately EXCLUDED: a 512-bit RSA/DSA key
                            // is trivially factorable, and matching it here would
                            // false-PASS it; a 512-bit ECC curve (brainpoolP512r1,
                            // rare) instead takes the finite-field path and is
                            // flagged — an acceptable over-caution vs. a false pass.
                            const STRONG_ECC_SIZES: &[u32] = &[255, 256, 384, 448, 521];
                            let inadequate = if is_symmetric {
                                size < 128
                            } else if STRONG_ECC_SIZES.contains(&size) {
                                false
                            } else {
                                size < 2048
                            };
                            if inadequate {
                                m.inadequate_key_sizes += 1;
                            }
                        }
                    }
                }
                CryptoAssetType::Protocol => {
                    m.protocols_count += 1;
                    if let Some(proto) = &cp.protocol_properties {
                        if !proto.cipher_suites.is_empty() {
                            m.protocols_with_cipher_suites += 1;
                        }
                        if !proto.cipher_suites.is_empty()
                            || !proto.crypto_ref_array.is_empty()
                            || proto.ikev2_transform_types.is_some()
                        {
                            m.protocols_with_algorithm_refs += 1;
                        }
                    }
                }
                _ => {}
            }
        }

        m
    }

    /// Whether any crypto components exist (i.e., CBOM data is present).
    #[must_use]
    pub fn has_data(&self) -> bool {
        self.total_crypto_components > 0
    }

    /// Percentage of algorithms that are quantum-safe (0-100).
    /// Returns `None` when no algorithms are present: a 0/0 readiness is
    /// absence of evidence, not a perfect score, and every renderer shows
    /// it as "n/a" rather than a vacuous 100.
    #[must_use]
    pub fn quantum_readiness_score(&self) -> Option<f32> {
        if self.algorithms_count == 0 {
            return None;
        }
        Some((self.quantum_safe_count as f32 / self.algorithms_count as f32) * 100.0)
    }

    /// Quality score (0-100) based on crypto hygiene. Returns `None` if no crypto data.
    #[must_use]
    pub fn quality_score(&self) -> Option<f32> {
        if !self.has_data() {
            return None;
        }

        // Documented crypto assets exist but NONE are classifiable as an
        // algorithm/certificate/key/protocol, so no penalty below can ever
        // trigger and the 100 baseline would be vacuous. The compliance
        // checkers treat such an inventory as unverifiable (the CNSA2/PQC
        // "evaluable assets" gates fail it), so the score reads fully
        // degraded instead of perfect.
        let classified = self.algorithms_count
            + self.certificates_count
            + self.keys_count
            + self.protocols_count;
        if classified == 0 {
            return Some(0.0);
        }

        let mut score = 100.0_f32;

        // Weak algorithms: severe penalty (15 each, capped at 50)
        score -= (self.weak_algorithm_count as f32 * 15.0).min(50.0);
        // Quantum-vulnerable: moderate penalty (8 each, capped at 40)
        score -= (self.quantum_vulnerable_count as f32 * 8.0).min(40.0);
        // Expired certs: moderate penalty (10 each, capped at 30)
        score -= (self.expired_certificates as f32 * 10.0).min(30.0);
        // Compromised keys: severe penalty (20 each, capped at 40)
        score -= (self.compromised_keys as f32 * 20.0).min(40.0);
        // Inadequate key sizes: mild penalty (5 each, capped at 20)
        score -= (self.inadequate_key_sizes as f32 * 5.0).min(20.0);
        // Expiring-soon certs: mild penalty (3 each, capped at 15)
        score -= (self.expiring_soon_certificates as f32 * 3.0).min(15.0);
        // Unresolved crypto references: cert/key/protocol assets whose
        // algorithm linkage can't be resolved are documented-but-unverifiable
        // (the compliance checkers warn on them, and none of the penalties
        // above can ever fire for them), so an inventory of opaque refs must
        // not read as perfect hygiene. Proportional, mirroring
        // `crypto_dependency_score`.
        let linkable = self.certificates_count + self.keys_count + self.protocols_count;
        if linkable > 0 {
            let resolved = self.certs_with_signature_algo_ref
                + self.keys_with_algorithm_ref
                + self.protocols_with_algorithm_refs;
            let unresolved_pct = 1.0 - (resolved as f32 / linkable as f32);
            score -= unresolved_pct * 30.0;
        }
        // Hybrid PQC bonus: +2 each (capped at +10)
        score += (self.hybrid_pqc_count as f32 * 2.0).min(10.0);

        Some(score.clamp(0.0, 100.0))
    }

    // ----- Per-category scores for CBOM ScoringProfile -----

    /// Crypto completeness: how fully documented are the crypto assets?
    #[must_use]
    pub fn crypto_completeness_score(&self) -> f32 {
        if self.algorithms_count == 0 {
            return 100.0;
        }
        let family_pct = self.algorithms_with_family as f32 / self.algorithms_count as f32;
        let primitive_pct = self.algorithms_with_primitive as f32 / self.algorithms_count as f32;
        let level_pct = self.algorithms_with_security_level as f32 / self.algorithms_count as f32;
        (family_pct * 40.0 + primitive_pct * 30.0 + level_pct * 30.0).clamp(0.0, 100.0)
    }

    /// Crypto identifier quality: OID coverage.
    #[must_use]
    pub fn crypto_identifier_score(&self) -> f32 {
        if self.algorithms_count == 0 {
            return 100.0;
        }
        let oid_pct = self.algorithms_with_oid as f32 / self.algorithms_count as f32;
        (oid_pct * 100.0).clamp(0.0, 100.0)
    }

    /// Algorithm strength: penalizes broken/weak/quantum-vulnerable algorithms.
    #[must_use]
    pub fn algorithm_strength_score(&self) -> f32 {
        if self.algorithms_count == 0 {
            return 100.0;
        }
        let mut score = 100.0_f32;
        score -= (self.weak_algorithm_count as f32 * 15.0).min(60.0);
        score -= (self.inadequate_key_sizes as f32 * 8.0).min(30.0);
        if self.algorithms_count > 0 {
            let vuln_pct = self.quantum_vulnerable_count as f32 / self.algorithms_count as f32;
            score -= vuln_pct * 30.0;
        }
        score.clamp(0.0, 100.0)
    }

    /// Crypto dependency references: how well are cert/key/protocol -> algorithm refs resolved?
    #[must_use]
    pub fn crypto_dependency_score(&self) -> f32 {
        let linkable = self.certificates_count + self.keys_count + self.protocols_count;
        if linkable == 0 {
            return 100.0;
        }
        let resolved = self.certs_with_signature_algo_ref
            + self.keys_with_algorithm_ref
            + self.protocols_with_algorithm_refs;
        let pct = resolved as f32 / linkable as f32;
        (pct * 100.0).clamp(0.0, 100.0)
    }

    /// Crypto lifecycle: merged key management + certificate health.
    #[must_use]
    pub fn crypto_lifecycle_score(&self) -> f32 {
        let mut score = 100.0_f32;

        if self.keys_count > 0 {
            let state_pct = self.keys_with_state as f32 / self.keys_count as f32;
            let protection_pct = self.keys_with_protection as f32 / self.keys_count as f32;
            let lifecycle_pct = self.keys_with_lifecycle_dates as f32 / self.keys_count as f32;
            let key_completeness =
                (state_pct * 0.4 + protection_pct * 0.3 + lifecycle_pct * 0.3) * 100.0;
            score = score * 0.5 + key_completeness * 0.5;
            score -= (self.compromised_keys as f32 * 20.0).min(40.0);
            score -= (self.inadequate_key_sizes as f32 * 5.0).min(20.0);
        }

        if self.certificates_count > 0 {
            let validity_pct =
                self.certs_with_validity_dates as f32 / self.certificates_count as f32;
            score -= (1.0 - validity_pct) * 15.0;
            score -= (self.expired_certificates as f32 * 15.0).min(45.0);
            score -= (self.expiring_soon_certificates as f32 * 5.0).min(20.0);
        }

        score.clamp(0.0, 100.0)
    }

    /// PQC readiness: quantum migration preparedness.
    /// Returns `None` when no algorithms are present — there is nothing to
    /// be ready about, so the scorer redistributes this category's weight
    /// (mirroring `vulnerability_score`) instead of granting a vacuous 100.
    #[must_use]
    pub fn pqc_readiness_score(&self) -> Option<f32> {
        if self.algorithms_count == 0 {
            return None;
        }
        let mut score = 0.0_f32;
        let qs_pct = self.quantum_safe_count as f32 / self.algorithms_count as f32;
        score += qs_pct * 60.0;
        if self.hybrid_pqc_count > 0 {
            score += 15.0;
        }
        if self.weak_algorithm_count == 0 {
            score += 25.0;
        } else {
            score += (25.0 - self.weak_algorithm_count as f32 * 5.0).max(0.0);
        }
        Some(score.clamp(0.0, 100.0))
    }

    /// Percentage of algorithms that are quantum-safe (for overview display).
    #[must_use]
    pub fn quantum_readiness_pct(&self) -> f32 {
        if self.algorithms_count == 0 {
            return 0.0;
        }
        (self.quantum_safe_count as f32 / self.algorithms_count as f32) * 100.0
    }

    /// Category labels for CBOM quality chart.
    #[must_use]
    pub const fn cbom_category_labels() -> [&'static str; 8] {
        ["Crpt", "OIDs", "Algo", "Refs", "Life", "PQC", "Prov", "Lic"]
    }

    /// Full category names for CBOM quality scoring, in the same slot order
    /// as [`Self::cbom_category_labels`] (the short chart labels) and as the
    /// scorer's CBOM slot substitution (`scorer.rs`). These are the names
    /// serialized into diff `QualityDelta` categories for CBOM pairs and the
    /// names the TUI's CBOM category rows display — one category, one name.
    #[must_use]
    pub const fn cbom_category_names() -> [&'static str; 8] {
        [
            "Crypto Compl",
            "OIDs",
            "Algo Strength",
            "Crypto Refs",
            "Crypto Life",
            "PQC Readiness",
            "Provenance",
            "Licenses",
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Cryptographic component with NO cryptoProperties must not count as
    /// crypto inventory — otherwise has_data() is true and the CBOM sub-scores
    /// return 100 (grade A) for undocumented crypto.
    #[test]
    fn property_less_crypto_component_is_not_crypto_inventory() {
        use crate::model::{Component, ComponentType, NormalizedSbom};
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("mystery-crypto".to_string(), "mc@1".to_string());
        c.component_type = ComponentType::Cryptographic;
        // No crypto_properties set.
        sbom.add_component(c);

        let m = CryptographyMetrics::from_sbom(&sbom);
        assert_eq!(
            m.total_crypto_components, 0,
            "undocumented crypto is not inventory"
        );
        assert!(
            !m.has_data(),
            "has_data must be false → CBOM scores are N/A, not 100"
        );
    }

    /// A CBOM whose documented crypto assets are ALL unclassifiable (asset
    /// types outside algorithm/certificate/key/protocol) has nothing
    /// evaluable, so no hygiene penalty can ever trigger — the score must
    /// read fully degraded, not a vacuous 100 (matching the CNSA2/PQC
    /// "evaluable assets" compliance gates, which fail such inventories).
    #[test]
    fn unclassifiable_crypto_inventory_scores_degraded_not_perfect() {
        use crate::model::{
            Component, ComponentType, CryptoAssetType, CryptoProperties, NormalizedSbom,
        };
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("mystery-asset".to_string(), "ma@1".to_string());
        c.component_type = ComponentType::Cryptographic;
        c.crypto_properties = Some(Box::new(CryptoProperties::new(CryptoAssetType::Other(
            "unknown".to_string(),
        ))));
        sbom.add_component(c);

        let m = CryptographyMetrics::from_sbom(&sbom);
        assert!(m.has_data(), "documented crypto assets are inventory");
        assert_eq!(m.algorithms_count, 0);
        assert_eq!(
            m.quality_score(),
            Some(0.0),
            "all-unclassifiable inventory must read degraded, not 100"
        );
    }

    /// Certificates/protocols whose algorithm references cannot be resolved
    /// are documented-but-unverifiable: none of the hygiene penalties can
    /// fire for them, so without the unresolved-reference penalty an
    /// inventory of opaque refs would read a perfect 100 while the
    /// compliance checkers warn on every asset.
    #[test]
    fn unresolved_crypto_references_degrade_the_quality_score() {
        use crate::model::{
            CertificateProperties, Component, ComponentType, CryptoAssetType, CryptoProperties,
            NormalizedSbom,
        };
        let mut sbom = NormalizedSbom::default();
        let mut c = Component::new("opaque-cert".to_string(), "oc@1".to_string());
        c.component_type = ComponentType::Cryptographic;
        // Certificate with no signatureAlgorithmRef: classified, unlinked.
        c.crypto_properties = Some(Box::new(
            CryptoProperties::new(CryptoAssetType::Certificate)
                .with_certificate_properties(CertificateProperties::new()),
        ));
        sbom.add_component(c);

        let m = CryptographyMetrics::from_sbom(&sbom);
        assert_eq!(m.certificates_count, 1);
        assert_eq!(m.certs_with_signature_algo_ref, 0);
        let score = m.quality_score().expect("has data");
        assert!(
            score <= 70.0,
            "fully-unresolved references must degrade the score, got {score}"
        );
    }

    /// Standard ECC keys (P-256/384/etc.) must NOT be flagged as inadequate —
    /// their size is the curve bit-length, giving ~size/2-bit security. The old
    /// flat `<2048` rule false-failed every ECC key. RSA-1024 stays flagged.
    #[test]
    fn ecc_key_sizes_are_not_falsely_inadequate() {
        use crate::model::{
            Component, ComponentType, CryptoAssetType, CryptoMaterialType, CryptoProperties,
            NormalizedSbom, RelatedCryptoMaterialProperties,
        };
        let key = |name: &str, mtype: CryptoMaterialType, size: u32| {
            let mut c = Component::new(name.to_string(), format!("{name}@1"));
            c.component_type = ComponentType::Cryptographic;
            let mat = RelatedCryptoMaterialProperties::new(mtype).with_size(size);
            c.crypto_properties = Some(Box::new(
                CryptoProperties::new(CryptoAssetType::RelatedCryptoMaterial)
                    .with_related_crypto_material_properties(mat),
            ));
            c
        };
        let mut sbom = NormalizedSbom::default();
        sbom.add_component(key("ecc-p256", CryptoMaterialType::PublicKey, 256));
        sbom.add_component(key("ecc-p384", CryptoMaterialType::PublicKey, 384));
        sbom.add_component(key("ecc-p521", CryptoMaterialType::PublicKey, 521));
        sbom.add_component(key("rsa-1024", CryptoMaterialType::PublicKey, 1024));
        // A 512-bit key must be inadequate — it would be a factorable RSA/DSA
        // key; 512 must NOT be treated as a "strong ECC" size.
        sbom.add_component(key("weak-512", CryptoMaterialType::PublicKey, 512));
        sbom.add_component(key("aes-256", CryptoMaterialType::SymmetricKey, 256));

        let m = CryptographyMetrics::from_sbom(&sbom);
        assert_eq!(
            m.inadequate_key_sizes, 2,
            "RSA-1024 and the 512-bit key are inadequate; strong ECC (256/384/521) is not"
        );
    }

    // ── CryptographyMetrics scoring tests ──

    #[test]
    fn crypto_completeness_all_documented() {
        let m = CryptographyMetrics {
            algorithms_count: 4,
            algorithms_with_family: 4,
            algorithms_with_primitive: 4,
            algorithms_with_security_level: 4,
            ..Default::default()
        };
        let score = m.crypto_completeness_score();
        assert!(
            (score - 100.0).abs() < 0.1,
            "fully documented → 100, got {score}"
        );
    }

    #[test]
    fn crypto_completeness_partial() {
        let m = CryptographyMetrics {
            algorithms_count: 4,
            algorithms_with_family: 2,         // 50%
            algorithms_with_primitive: 4,      // 100%
            algorithms_with_security_level: 0, // 0%
            ..Default::default()
        };
        // 0.5*40 + 1.0*30 + 0.0*30 = 20+30+0 = 50
        let score = m.crypto_completeness_score();
        assert!((score - 50.0).abs() < 0.1, "partial → 50, got {score}");
    }

    #[test]
    fn crypto_identifier_full_oid_coverage() {
        let m = CryptographyMetrics {
            algorithms_count: 5,
            algorithms_with_oid: 5,
            ..Default::default()
        };
        assert!((m.crypto_identifier_score() - 100.0).abs() < 0.1);
    }

    #[test]
    fn crypto_identifier_no_oids() {
        let m = CryptographyMetrics {
            algorithms_count: 5,
            algorithms_with_oid: 0,
            ..Default::default()
        };
        assert!((m.crypto_identifier_score() - 0.0).abs() < 0.1);
    }

    #[test]
    fn algorithm_strength_weak_penalty() {
        let m = CryptographyMetrics {
            algorithms_count: 5,
            weak_algorithm_count: 2,
            ..Default::default()
        };
        // 100 - 2*15 = 70
        let score = m.algorithm_strength_score();
        assert!((score - 70.0).abs() < 0.1, "2 weak → 70, got {score}");
    }

    #[test]
    fn algorithm_strength_quantum_vulnerable() {
        let m = CryptographyMetrics {
            algorithms_count: 10,
            quantum_vulnerable_count: 10,
            ..Default::default()
        };
        // 100 - (10/10)*30 = 70
        let score = m.algorithm_strength_score();
        assert!(
            (score - 70.0).abs() < 0.1,
            "all quantum vuln → 70, got {score}"
        );
    }

    #[test]
    fn crypto_lifecycle_compromised_keys() {
        let m = CryptographyMetrics {
            keys_count: 3,
            keys_with_state: 3,
            keys_with_protection: 3,
            keys_with_lifecycle_dates: 3,
            compromised_keys: 1,
            ..Default::default()
        };
        let score = m.crypto_lifecycle_score();
        // With full key completeness: 100*0.5 + 100*0.5 = 100, then -20 penalty
        assert!(score < 85.0);
        assert!(score > 50.0);
    }

    #[test]
    fn crypto_lifecycle_expired_certs() {
        let m = CryptographyMetrics {
            certificates_count: 4,
            certs_with_validity_dates: 4,
            expired_certificates: 2,
            expiring_soon_certificates: 1,
            ..Default::default()
        };
        let score = m.crypto_lifecycle_score();
        // 100 - 2*15 - 1*5 = 100 - 30 - 5 = 65
        assert!(score < 70.0);
    }

    #[test]
    fn pqc_readiness_all_quantum_safe() {
        let m = CryptographyMetrics {
            algorithms_count: 5,
            quantum_safe_count: 5,
            hybrid_pqc_count: 2,
            weak_algorithm_count: 0,
            ..Default::default()
        };
        // (5/5)*60 + 15 + 25 = 100
        let score = m.pqc_readiness_score().expect("algorithms present");
        assert!(
            (score - 100.0).abs() < 0.1,
            "all safe + hybrid → 100, got {score}"
        );
    }

    #[test]
    fn pqc_readiness_no_quantum_safe() {
        let m = CryptographyMetrics {
            algorithms_count: 5,
            quantum_safe_count: 0,
            hybrid_pqc_count: 0,
            weak_algorithm_count: 0,
            ..Default::default()
        };
        // 0*60 + 0 + 25 = 25
        let score = m.pqc_readiness_score().expect("algorithms present");
        assert!(
            (score - 25.0).abs() < 0.1,
            "no safe, no weak → 25, got {score}"
        );
    }

    /// Zero algorithms is absence of evidence, not readiness: both quantum
    /// readiness scores must be `None` so renderers show "n/a" and the CBOM
    /// scorer redistributes the PQC weight instead of granting a free 100.
    #[test]
    fn readiness_scores_none_with_zero_algorithms() {
        let m = CryptographyMetrics {
            algorithms_count: 0,
            certificates_count: 2, // crypto data exists, just no algorithms
            ..Default::default()
        };
        assert!(m.quantum_readiness_score().is_none());
        assert!(m.pqc_readiness_score().is_none());
    }

    #[test]
    fn crypto_dependency_all_resolved() {
        let m = CryptographyMetrics {
            certificates_count: 2,
            keys_count: 3,
            protocols_count: 1,
            certs_with_signature_algo_ref: 2,
            keys_with_algorithm_ref: 3,
            protocols_with_cipher_suites: 1,
            protocols_with_algorithm_refs: 1,
            ..Default::default()
        };
        assert!((m.crypto_dependency_score() - 100.0).abs() < 0.1);
    }

    #[test]
    fn crypto_dependency_none_resolved() {
        let m = CryptographyMetrics {
            certificates_count: 2,
            keys_count: 3,
            protocols_count: 1,
            ..Default::default()
        };
        assert!((m.crypto_dependency_score() - 0.0).abs() < 0.1);
    }

    #[test]
    fn quality_score_none_when_no_crypto() {
        let m = CryptographyMetrics::default();
        assert!(m.quality_score().is_none());
    }

    #[test]
    fn quantum_readiness_pct_zero_algorithms() {
        let m = CryptographyMetrics::default();
        assert!((m.quantum_readiness_pct() - 0.0).abs() < 0.01);
    }
}
