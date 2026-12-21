//! Registry-driven per-rule matrix for `ComplianceLevel::Cnsa2` (NSA CNSA
//! 2.0 allowlist).
//!
//! Every rule id in `CNSA2_SARIF_RULE_IDS` gets a firing fixture and a
//! silent fixture (a CycloneDX 1.6 CBOM, in JSON and in XML, through the
//! real parser; SPDX has no cryptographic-asset model), or an explicit
//! skip-with-reason; exhaustiveness is enforced against the registry slice. Each row breaks one asset of the approved baseline, so a
//! crypto-vocabulary change that moves a verdict touches exactly the row
//! that pins it.
//!
//! Rows whose findings `--pqc-mode deadline` dates add cases in that mode
//! ([`DeadlineFixture`]): a CNSA 1.0 algorithm or TLS 1.2 is an Info until
//! its equipment category is to prefer CNSA 2.0, a Warning until it is to
//! use CNSA 2.0 exclusively, and an Error after; anything outside CNSA 1.0
//! stays an Error.

use crate::rule_matrix;

use crate::rule_matrix::{
    CBOM_IS_CYCLONEDX, CryptoAssetFixture, DeadlineFixture, Encoding, RuleEntry, SbomFixture,
    assert_no_violations_in, run_matrix,
};
use sbom_tools::quality::{
    CNSA2_SARIF_RULE_IDS, CnsaCategory, ComplianceLevel, ViolationSeverity as Sev,
};

const LEVEL: ComplianceLevel = ComplianceLevel::Cnsa2;

/// Deadline-mode instants: the shared test clock, after the strictest
/// category's 2025 preference date and before its 2030 exclusive-use date,
/// and a date past the latter.
const BEFORE_2031: &str = rule_matrix::clock::AS_OF;
const IN_2031: &str = "2031-06-01T00:00:00Z";

/// An ECDH key agreement over `curve`.
fn ecdh(curve: &str) -> CryptoAssetFixture {
    CryptoAssetFixture::algorithm("algo-ecdh", "ECDH")
        .primitive("key-agree")
        .curve(curve)
}

/// An ECDSA signature over P-384, a CNSA 1.0 algorithm.
fn ecdsa_p384() -> CryptoAssetFixture {
    CryptoAssetFixture::algorithm("algo-ecdsa", "ECDSA")
        .primitive("signature")
        .curve("secp384r1")
}

/// A CBOM of CNSA 2.0 allowlisted assets only: AES-256, SHA-384,
/// ML-KEM-1024 and ML-DSA-87 (both declaring quantum level 5), a
/// certificate signed with the ML-DSA-87 asset, and a TLS 1.3 protocol
/// whose cipher suite resolves to the AES-256 and SHA-384 assets and whose
/// key exchange is the ML-KEM-1024 asset.
fn base() -> SbomFixture {
    SbomFixture {
        spec_version: "1.6".to_string(),
        timestamp: Some("2026-10-01T00:00:00Z".to_string()),
        tools: vec![("acme-cbom-tool".to_string(), "1.0.0".to_string())],
        crypto_assets: vec![
            CryptoAssetFixture::algorithm("algo-aes256", "AES")
                .primitive("block-cipher")
                .parameter_set("256")
                .mode("gcm"),
            CryptoAssetFixture::algorithm("algo-sha384", "SHA-2")
                .primitive("hash")
                .parameter_set("384"),
            CryptoAssetFixture::algorithm("algo-mlkem1024", "ML-KEM")
                .primitive("kem")
                .parameter_set("1024")
                .quantum_level(5),
            CryptoAssetFixture::algorithm("algo-mldsa87", "ML-DSA")
                .primitive("signature")
                .parameter_set("87")
                .quantum_level(5),
            CryptoAssetFixture::certificate("leaf-cert", "algo-mldsa87"),
            CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                .crypto_ref("algo-mlkem1024"),
        ],
        ..SbomFixture::default()
    }
}

/// An RSA-3072 algorithm asset.
fn rsa_3072() -> CryptoAssetFixture {
    CryptoAssetFixture::algorithm("algo-rsa", "RSA")
        .primitive("signature")
        .parameter_set("3072")
}

fn broken(mutate: impl FnOnce(&mut SbomFixture)) -> SbomFixture {
    let mut fixture = base();
    mutate(&mut fixture);
    fixture
}

/// Replace the baseline asset `bom_ref` with `asset` (keeping its position).
fn replace(s: &mut SbomFixture, bom_ref: &str, asset: CryptoAssetFixture) {
    *s.crypto_mut(bom_ref) = asset;
}

/// The all-approved CBOM must pass with a clean verdict, in JSON and XML.
#[test]
fn cnsa2_conforming_fixture_is_compliant_with_zero_violations() {
    assert_no_violations_in(LEVEL, &base(), Encoding::CYCLONEDX);
}

#[test]
fn cnsa2_rule_matrix_is_exhaustive_with_firing_and_silent_cases() {
    let entries = vec![
        // No asset the check can identify: an empty CBOM, one of key
        // material only (never evaluated), or one of unidentifiable
        // algorithms cannot claim CNSA 2.0.
        RuleEntry::tested(
            "SBOM-CNSA2-000",
            Sev::Error,
            broken(|s| s.crypto_assets.clear()),
            base(),
        )
        .with_firing(
            "key material only",
            Sev::Error,
            broken(|s| {
                s.crypto_assets = vec![CryptoAssetFixture::material(
                    "session-key",
                    "symmetric-key",
                    Some(256),
                )];
            }),
        )
        .with_firing(
            "unidentifiable algorithms only",
            Sev::Error,
            broken(|s| {
                s.crypto_assets = vec![CryptoAssetFixture::algorithm("algo-x", "acme-cipher")];
            }),
        )
        // An SPDX document lists no cryptographic asset at all: it is an
        // empty CBOM, so only the empty-CBOM case runs in every encoding.
        .case_only("key material only", Encoding::CYCLONEDX, CBOM_IS_CYCLONEDX)
        .case_only(
            "unidentifiable algorithms only",
            Encoding::CYCLONEDX,
            CBOM_IS_CYCLONEDX,
        )
        .case_only("silent", Encoding::CYCLONEDX, CBOM_IS_CYCLONEDX),
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-001",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("algo-aes256").algorithm_mut().parameter_set = Some("128".to_string())
            }),
            base(),
        )
        .with_firing(
            "AES-128 identified by OID only",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-aes256",
                    CryptoAssetFixture::unidentified_algorithm("algo-aes256")
                        .primitive("block-cipher")
                        .oid("2.16.840.1.101.3.4.1.2"),
                );
            }),
        )
        .with_firing(
            "AES key size from classicalSecurityLevel only",
            Sev::Error,
            broken(|s| {
                // A neutral name: the classifier mines a component name for
                // a key size ("algo-aes256" would read as AES-256).
                replace(
                    s,
                    "algo-aes256",
                    CryptoAssetFixture::algorithm("algo-aes256", "AES")
                        .named("bulk-cipher")
                        .primitive("block-cipher")
                        .classical_level(128),
                );
            }),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-002",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("algo-sha384").algorithm_mut().parameter_set = Some("256".to_string())
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-003",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("algo-mlkem1024").algorithm_mut().parameter_set =
                    Some("768".to_string())
            }),
            base(),
        )
        .with_firing(
            "ML-KEM-768 identified by OID only",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mlkem1024",
                    CryptoAssetFixture::unidentified_algorithm("algo-mlkem1024")
                        .primitive("kem")
                        .oid("2.16.840.1.101.3.4.4.2")
                        .quantum_level(5),
                );
            }),
        )
        // A PQ/T hybrid is judged by both parts: X25519MLKEM768 fails on
        // ML-KEM-768 and on X25519, which is not a CNSA 1.0 algorithm.
        .with_firing(
            "hybrid of X25519 and ML-KEM-768",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-hybrid", "X25519MLKEM768")
                        .primitive("combiner")
                        .quantum_level(3),
                );
            }),
        )
        // The round-3 submission is not FIPS 203, whatever its size.
        .with_firing(
            "CRYSTALS-Kyber at 1024, the submission ML-KEM replaced",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mlkem1024",
                    CryptoAssetFixture::algorithm("algo-mlkem1024", "Kyber")
                        .primitive("kem")
                        .parameter_set("1024")
                        .quantum_level(5),
                );
            }),
        )
        // A post-quantum KEM is not thereby a CNSA 2.0 one.
        .with_firing(
            "Classic McEliece, a post-quantum KEM outside the suite",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mlkem1024",
                    CryptoAssetFixture::algorithm("algo-mlkem1024", "Classic McEliece")
                        .primitive("kem")
                        .parameter_set("6960119")
                        .quantum_level(5),
                );
            }),
        )
        .with_firing(
            "HQC-256 by name only",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::unidentified_algorithm("algo-hqc")
                        .named("HQC-256")
                        .primitive("kem")
                        .quantum_level(5),
                );
            }),
        ),
        // Signatures: pure ML-DSA-87, or single-tree LMS or XMSS with an
        // SP 800-208 parameter set.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-004",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("algo-mldsa87").algorithm_mut().parameter_set = Some("65".to_string())
            }),
            base(),
        )
        .with_firing(
            "HashML-DSA-87, the pre-hash form, by OID",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::unidentified_algorithm("algo-mldsa87")
                        .primitive("signature")
                        .oid("2.16.840.1.101.3.4.3.34")
                        .quantum_level(5),
                );
            }),
        )
        .with_firing(
            "HashML-DSA-87 by name",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::unidentified_algorithm("algo-mldsa87")
                        .named("HashML-DSA-87")
                        .primitive("signature")
                        .quantum_level(5),
                );
            }),
        )
        .with_firing(
            "CRYSTALS-Dilithium5, the submission ML-DSA replaced",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "Dilithium")
                        .primitive("signature")
                        .parameter_set("5")
                        .quantum_level(5),
                );
            }),
        )
        .with_firing(
            "HSS, the multi-tree form of LMS",
            Sev::Error,
            broken(|s| {
                s.crypto_assets
                    .push(CryptoAssetFixture::algorithm("algo-hss", "HSS").primitive("signature"));
            }),
        )
        .with_firing(
            "XMSS^MT, named by its parameter set under the family XMSS",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-xmssmt", "XMSS")
                        .primitive("signature")
                        .parameter_set("XMSSMT-SHA2_20/2_256"),
                );
            }),
        )
        .with_firing(
            "XMSS over SHA-512, which SP 800-208 does not approve",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-xmss", "XMSS")
                        .primitive("signature")
                        .parameter_set("XMSS-SHA2_10_512"),
                );
            }),
        )
        .with_silent(
            "LMS with SHA-256/192, declared at level 3",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-lms", "LMS")
                        .primitive("signature")
                        .parameter_set("LMS_SHA256_M24_H10")
                        .quantum_level(3),
                );
            }),
        )
        .with_silent(
            "single-tree XMSS with an SP 800-208 parameter set",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-xmss", "XMSS")
                        .primitive("signature")
                        .parameter_set("XMSS-SHA2_10_256"),
                );
            }),
        )
        .with_silent(
            "HSS/LMS by its only OID, which also names a single-level LMS",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::unidentified_algorithm("algo-lms")
                        .primitive("signature")
                        .oid("1.2.840.113549.1.9.16.3.17"),
                );
            }),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-005",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-sha384",
                    CryptoAssetFixture::algorithm("algo-sha384", "MD5").primitive("hash"),
                );
            }),
            base(),
        )
        .with_firing(
            "3DES block cipher",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-aes256",
                    CryptoAssetFixture::algorithm("algo-aes256", "3DES").primitive("block-cipher"),
                );
            }),
        ),
        // The family alone is authoritative for classical public-key
        // algorithms; a declared level 0 judges an unclassified asset.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-006",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "RSA")
                        .primitive("signature")
                        .parameter_set("3072"),
                );
            }),
            base(),
        )
        .with_firing(
            "declared quantum level 0 on an unclassified algorithm",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "acme-legacy-pk")
                        .primitive("signature")
                        .quantum_level(0),
                );
            }),
        )
        .with_firing(
            "named elliptic curve only",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::unidentified_algorithm("algo-ec")
                        .primitive("signature")
                        .curve("P-256"),
                );
            }),
        )
        .with_firing(
            "identified by component name only",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::unidentified_algorithm("algo-legacy")
                        .named("RSA-2048")
                        .primitive("signature"),
                );
            }),
        )
        // Deadline mode: CNSA 1.0's ECDH over P-384 keeps its place until
        // the category is to use CNSA 2.0 exclusively; P-256 never had one.
        .with_departing_firing(
            "deadline mode, strictest category: ECDH over P-384 after the 2025 preference date",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(ecdh("secp384r1"));
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_departing_firing(
            "deadline mode, niche equipment: ECDH over P-384 before the 2030 preference date",
            Sev::Info,
            broken(|s| {
                s.crypto_assets.push(ecdh("secp384r1"));
                s.deadline = Some(DeadlineFixture::cnsa(CnsaCategory::Niche, BEFORE_2031));
            }),
        )
        .with_firing(
            "deadline mode, strictest category: ECDH over P-384 after the 2030 exclusive-use date",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(ecdh("secp384r1"));
                s.deadline = Some(DeadlineFixture::nist(IN_2031));
            }),
        )
        .with_firing(
            "deadline mode keeps ECDH over P-256, which is not CNSA 1.0, an error",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(ecdh("secp256r1"));
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        ),
        // A declared quantum level that contradicts the algorithm is a
        // faulty declaration: the verdict follows the algorithm.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-007",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("algo-mlkem1024").algorithm_mut().quantum_level = Some(3);
            }),
            broken(|s| {
                // Silent: a block cipher declared below its category claims
                // less than it gives.
                s.crypto_mut("algo-aes256").algorithm_mut().quantum_level = Some(1);
            }),
        )
        .with_firing(
            "AES-256 declared quantum-vulnerable",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("algo-aes256").algorithm_mut().quantum_level = Some(0);
            }),
        )
        .with_firing(
            "RSA-3072 declared at level 5",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-rsa", "RSA")
                        .primitive("signature")
                        .parameter_set("3072")
                        .quantum_level(5),
                );
            }),
        )
        .with_silent(
            "LMS with SHA-256/192 declared at level 3",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-lms", "LMS")
                        .primitive("signature")
                        .parameter_set("LMS_SHA256_M24_H10")
                        .quantum_level(3),
                );
            }),
        ),
        // ECB: the suite names the cipher, not the mode, so a Warning.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-009",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("algo-aes256").algorithm_mut().mode = Some("ecb".to_string());
            }),
            base(),
        ),
        // Fields that name different algorithms: which one the asset is
        // cannot be told. A primitive the algorithm cannot be is a Warning.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-CONFLICT",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "ML-DSA")
                        .named("RSA-2048")
                        .primitive("signature")
                        .parameter_set("87")
                        .quantum_level(5),
                );
            }),
            base(),
        )
        .with_firing(
            "family ML-KEM beside the OID of RSA",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mlkem1024",
                    CryptoAssetFixture::algorithm("algo-mlkem1024", "ML-KEM")
                        .primitive("kem")
                        .parameter_set("1024")
                        .oid("1.2.840.113549.1.1.1")
                        .quantum_level(5),
                );
            }),
        )
        .with_departing_firing(
            "ML-DSA-87 declared as a KEM",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("algo-mldsa87").algorithm_mut().primitive = Some("kem".to_string());
            }),
        )
        .with_silent(
            "a name that describes the asset's use",
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "ML-DSA")
                        .named("Firmware signing, replaces RSA-2048")
                        .primitive("signature")
                        .parameter_set("87")
                        .quantum_level(5),
                );
            }),
        )
        .with_silent(
            "a combiner names its parts in its family and its name",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-hybrid", "ML-KEM")
                        .named("ECDH-P384-ML-KEM-1024")
                        .primitive("combiner")
                        .parameter_set("1024")
                        .quantum_level(5),
                );
            }),
        ),
        // Recognized but not on the allowlist.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-008",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-aes256",
                    CryptoAssetFixture::algorithm("algo-aes256", "ChaCha20").primitive("ae"),
                );
            }),
            base(),
        )
        .with_firing(
            "SHA3-384 hash",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-sha384",
                    CryptoAssetFixture::algorithm("algo-sha384", "SHA3-384").primitive("hash"),
                );
            }),
        )
        .with_firing(
            "SLH-DSA signature (FIPS 205, not CNSA 2.0)",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "algo-mldsa87",
                    CryptoAssetFixture::algorithm("algo-mldsa87", "SLH-DSA")
                        .primitive("signature")
                        .quantum_level(5),
                );
            }),
        ),
        // CNSA 2.0 is an allowlist: an algorithm it cannot identify fails
        // closed, including a hybrid combiner of unidentifiable parts.
        RuleEntry::tested(
            "SBOM-CNSA2-ALG-UNKNOWN",
            Sev::Error,
            broken(|s| {
                s.crypto_assets
                    .push(CryptoAssetFixture::algorithm("algo-x", "acme-cipher"));
            }),
            base(),
        )
        .with_firing(
            "hybrid combiner of unidentifiable algorithms",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-hybrid", "acme-hybrid-kem")
                        .primitive("combiner")
                        .quantum_level(5),
                );
            }),
        ),
        // The signature algorithm ref is not a CNSA asset: an unresolvable
        // ref is token-classified ("ecdsa-p384" → ECDSA).
        RuleEntry::tested(
            "SBOM-CNSA2-CERT-001",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("leaf-cert").signature_algorithm_ref = Some("ecdsa-p384".to_string());
            }),
            base(),
        )
        // Deadline mode judges a CNSA 1.0 signature on the later of the
        // evaluation date and the certificate's notValidAfter.
        .with_departing_firing(
            "deadline mode, strictest category: signed with ECDSA over P-384",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(ecdsa_p384());
                s.crypto_mut("leaf-cert").signature_algorithm_ref = Some("algo-ecdsa".to_string());
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_departing_firing(
            "deadline mode: an unresolved ecdsa-p384 reference names its curve",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("leaf-cert").signature_algorithm_ref = Some("ecdsa-p384".to_string());
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_firing(
            "deadline mode: valid past 2030, judged on its notValidAfter",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(ecdsa_p384());
                *s.crypto_mut("leaf-cert") =
                    CryptoAssetFixture::certificate("leaf-cert", "algo-ecdsa")
                        .valid_until("2031-06-30T00:00:00Z");
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-CERT-UNKNOWN",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("leaf-cert").signature_algorithm_ref = Some("sig-algo-42".to_string());
            }),
            base(),
        )
        // New in 0.5.0, so a Warning: it was passed over in silence.
        .with_departing_firing(
            "a certificate that names no signature algorithm",
            Sev::Warning,
            broken(|s| {
                *s.crypto_mut("leaf-cert") = CryptoAssetFixture::unsigned_certificate("leaf-cert");
            }),
        ),
        // The key a certificate certifies is judged as its signature is.
        // New in 0.5.0, so at most a Warning.
        RuleEntry::tested(
            "SBOM-CNSA2-CERT-002",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("rsa-2048".to_string());
            }),
            base(),
        )
        .with_firing(
            "the subject key is key material of an RSA asset",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(rsa_3072());
                s.crypto_assets.push(
                    CryptoAssetFixture::material("subject-key", "public-key", Some(3072))
                        .algorithm_ref("algo-rsa"),
                );
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("subject-key".to_string());
            }),
        )
        .with_firing(
            "a subject key reference that names nothing",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("key-42".to_string());
            }),
        )
        .with_departing_firing(
            "deadline mode, niche equipment: a P-384 subject key before 2030",
            Sev::Info,
            broken(|s| {
                s.crypto_assets.push(ecdsa_p384());
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("algo-ecdsa".to_string());
                s.deadline = Some(DeadlineFixture::cnsa(CnsaCategory::Niche, BEFORE_2031));
            }),
        )
        .with_firing(
            "deadline mode, strictest category: a P-384 subject key in 2031 stays a warning",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(ecdsa_p384());
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("algo-ecdsa".to_string());
                s.deadline = Some(DeadlineFixture::nist(IN_2031));
            }),
        )
        .with_silent(
            "the subject key is key material of the ML-KEM-1024 asset",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("subject-key", "public-key", None)
                        .algorithm_ref("algo-mlkem1024"),
                );
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("subject-key".to_string());
            }),
        )
        .with_silent(
            "the subject key is the ML-DSA-87 asset itself",
            broken(|s| {
                s.crypto_mut("leaf-cert").subject_public_key_ref = Some("algo-mldsa87".to_string());
            }),
        ),
        // Key material: a symmetric key below 256 bits, a key of an
        // algorithm that is no asset of its own, a size that contradicts
        // the algorithm. New in 0.5.0, so Warnings.
        RuleEntry::tested(
            "SBOM-CNSA2-KEY-001",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(CryptoAssetFixture::material(
                    "session-key",
                    "symmetric-key",
                    Some(128),
                ));
            }),
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("session-key", "symmetric-key", Some(256))
                        .algorithm_ref("algo-aes256"),
                );
            }),
        )
        .with_firing(
            "a 128-bit key that names the AES-256 asset",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("session-key", "secret-key", Some(128))
                        .algorithm_ref("algo-aes256"),
                );
            }),
        )
        .with_firing(
            "a key of RSA-3072, named by a reference that is no asset",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("host-key", "private-key", Some(3072))
                        .algorithm_ref("rsa-3072"),
                );
            }),
        )
        .with_firing(
            "a 1024-bit key that names the RSA-3072 asset",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(rsa_3072());
                s.crypto_assets.push(
                    CryptoAssetFixture::material("host-key", "private-key", Some(1024))
                        .algorithm_ref("algo-rsa"),
                );
            }),
        )
        .with_silent(
            "a key of the RSA-3072 asset, which is judged as its own asset",
            broken(|s| {
                s.crypto_assets.push(rsa_3072());
                s.crypto_assets.push(
                    CryptoAssetFixture::material("host-key", "private-key", Some(3072))
                        .algorithm_ref("algo-rsa"),
                );
            }),
        )
        .with_firing(
            "deadline mode: a 128-bit symmetric key, which no transition dates",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(CryptoAssetFixture::material(
                    "session-key",
                    "symmetric-key",
                    Some(128),
                ));
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_departing_firing(
            "deadline mode, niche equipment: a key of ECDSA over P-384 before 2030",
            Sev::Info,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("host-key", "private-key", None)
                        .algorithm_ref("ecdsa-p384"),
                );
                s.deadline = Some(DeadlineFixture::cnsa(CnsaCategory::Niche, BEFORE_2031));
            }),
        )
        // CNSA 2.0 states no key size for a MAC: the key is left to its
        // algorithm.
        .with_silent(
            "a 128-bit key of HMAC-SHA-384",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-hmac", "HMAC")
                        .named("HMAC-SHA-384")
                        .primitive("mac")
                        .parameter_set("SHA-384"),
                );
                s.crypto_assets.push(
                    CryptoAssetFixture::material("mac-key", "secret-key", Some(128))
                        .algorithm_ref("algo-hmac"),
                );
            }),
        )
        .with_silent(
            "a private key of the ML-DSA-87 asset",
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("signing-key", "private-key", None)
                        .algorithm_ref("algo-mldsa87"),
                );
            }),
        )
        .with_silent(
            "a 128-bit nonce is no key",
            broken(|s| {
                s.crypto_assets
                    .push(CryptoAssetFixture::material("nonce", "nonce", Some(128)));
            }),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-KEY-UNKNOWN",
            Sev::Warning,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::material("host-key", "private-key", None)
                        .algorithm_ref("alg-42"),
                );
            }),
            // A key that states no algorithm reference is left alone.
            broken(|s| {
                s.crypto_assets.push(CryptoAssetFixture::material(
                    "host-key",
                    "private-key",
                    Some(2048),
                ));
            }),
        ),
        // TLS 1.3 only: an older TLS, SSL, or an unstated version fails.
        RuleEntry::tested(
            "SBOM-CNSA2-PROTO-001",
            Sev::Error,
            broken(|s| {
                s.crypto_mut("tls13").protocol_mut().version = Some("1.2".to_string());
            }),
            base(),
        )
        .with_firing(
            "SSL",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "ssl", Some("3.0")),
                );
            }),
        )
        .with_firing(
            "TLS without a version",
            Sev::Error,
            broken(|s| s.crypto_mut("tls13").protocol_mut().version = None),
        )
        // Deadline mode: TLS 1.2 is CNSA 1.0 (RFC 9151), SSL is not.
        .with_departing_firing(
            "deadline mode, strictest category: TLS 1.2",
            Sev::Warning,
            broken(|s| {
                s.crypto_mut("tls13").protocol_mut().version = Some("1.2".to_string());
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_departing_firing(
            "deadline mode, networking equipment: TLS 1.2 before the 2026 preference date ends",
            Sev::Info,
            broken(|s| {
                s.crypto_mut("tls13").protocol_mut().version = Some("1.2".to_string());
                s.deadline = Some(DeadlineFixture::cnsa(CnsaCategory::Networking, BEFORE_2031));
            }),
        )
        .with_firing(
            "deadline mode keeps SSL an error",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "ssl", Some("3.0")),
                );
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        ),
        RuleEntry::tested(
            "SBOM-CNSA2-PROTO-002",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_128_GCM_SHA256", &[]),
                );
            }),
            base(),
        )
        .with_firing(
            "cryptoRefArray reference to a non-allowlisted algorithm asset",
            Sev::Error,
            broken(|s| {
                s.crypto_assets.push(
                    CryptoAssetFixture::algorithm("algo-aes128", "AES")
                        .primitive("block-cipher")
                        .parameter_set("128"),
                );
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .crypto_ref("algo-aes128"),
                );
            }),
        )
        // A protocol with no cipher agility names its algorithms by its
        // type: WireGuard always runs X25519, ChaCha20-Poly1305 and BLAKE2s.
        .with_firing(
            "a WireGuard protocol that lists no algorithm",
            Sev::Error,
            broken(|s| {
                s.crypto_assets
                    .push(CryptoAssetFixture::protocol("wg0", "wireguard", None));
            }),
        )
        // Each TLS group and signature scheme a suite offers is an
        // alternative a peer may negotiate (CycloneDX 1.7): one that is not
        // allowlisted fails beside approved ones.
        .with_firing(
            "TLS 1.3 suite offering x25519 beside MLKEM1024",
            Sev::Error,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["MLKEM1024", "x25519"]),
                );
            }),
        )
        .with_firing(
            "TLS 1.3 suite offering the hybrid group X25519MLKEM768",
            Sev::Error,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["X25519MLKEM768"]),
                );
            }),
        )
        .with_firing(
            "TLS 1.3 suite offering the mldsa65 signature scheme beside mldsa87",
            Sev::Error,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_signature_schemes(&["mldsa87", "0x0905"]),
                );
            }),
        )
        // Deadline mode: secp384r1 is CNSA 1.0's ECDH group; x25519 never was.
        .with_departing_firing(
            "deadline mode, strictest category: TLS 1.3 suite offering secp384r1",
            Sev::Warning,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["MLKEM1024", "secp384r1"]),
                );
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        )
        .with_firing(
            "deadline mode keeps a suite offering x25519 an error",
            Sev::Error,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["MLKEM1024", "secp384r1", "x25519"]),
                );
                s.deadline = Some(DeadlineFixture::nist(BEFORE_2031));
            }),
        ),
        // Opaque references, or a protocol declaring nothing evaluable,
        // cannot be shown to be on the allowlist.
        RuleEntry::tested(
            "SBOM-CNSA2-PROTO-UNKNOWN",
            Sev::Error,
            broken(|s| {
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("ACME_PROPRIETARY_SUITE", &["opaque-ref-1"]),
                );
            }),
            base(),
        )
        // A TLS 1.3 suite names the cipher and the hash only. New in
        // 0.5.0, so a Warning.
        .with_departing_firing(
            "TLS 1.3 that names no key exchange",
            Sev::Warning,
            broken(|s| {
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"]),
                );
            }),
        )
        .with_silent(
            "TLS 1.3 whose key exchange is a group it offers",
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["MLKEM1024"]),
                );
            }),
        )
        .with_firing(
            "SSH protocol declaring nothing evaluable",
            Sev::Error,
            broken(|s| {
                s.crypto_assets
                    .push(CryptoAssetFixture::protocol("ssh2", "ssh", Some("2.0")));
            }),
        )
        .with_firing(
            "TLS group the IANA registry obsoletes (pre-standard Kyber)",
            Sev::Error,
            broken(|s| {
                s.spec_version = "1.7".to_string();
                replace(
                    s,
                    "tls13",
                    CryptoAssetFixture::protocol("tls13", "tls", Some("1.3"))
                        .cipher_suite("TLS_AES_256_GCM_SHA384", &["algo-aes256", "algo-sha384"])
                        .tls_groups(&["X25519Kyber768Draft00"]),
                );
            }),
        ),
    ];

    // A CBOM is CycloneDX only: every row runs in CycloneDX JSON and XML,
    // but for the empty-CBOM case of SBOM-CNSA2-000 (its own row says so).
    let entries: Vec<RuleEntry> = entries
        .into_iter()
        .map(|entry| match entry.id {
            "SBOM-CNSA2-000" => entry,
            _ => entry.only(Encoding::CYCLONEDX, CBOM_IS_CYCLONEDX),
        })
        .collect();
    run_matrix(LEVEL, CNSA2_SARIF_RULE_IDS, &entries);
}
