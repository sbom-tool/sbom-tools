//! Post-quantum KEMs that are no NIST standard — HQC (selected, FIPS 207 in
//! development), Classic McEliece, FrodoKEM, BIKE, NTRU and Streamlined
//! NTRU Prime — and the X-Wing hybrid. They are read as what they are, by
//! the names CBOM generators, liboqs and the OpenSSH key exchange give
//! them, and judged as post-quantum algorithms the standard does not name:
//! never as "cannot be classified", as the cipher or hash in their
//! parameter set, or as the classical half of a hybrid alone.

use crate::clock::checker;
use sbom_tools::model::{
    AlgorithmClass, AlgorithmClassification, PqcKind, classify_algorithm, classify_algorithm_names,
};
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{ComplianceLevel, ComplianceResult, ViolationSeverity};

fn named(name: &str) -> AlgorithmClassification {
    classify_algorithm(None, Some(name), None, None, None)
}

fn declared(family: &str, parameter_set: Option<&str>) -> AlgorithmClassification {
    classify_algorithm(Some(family), None, None, parameter_set, None)
}

/// One CBOM holding the algorithm assets `(name, family, parameter set)`,
/// each a KEM declaring quantum security level 3.
fn cbom(assets: &[(&str, Option<&str>, Option<&str>)]) -> sbom_tools::model::NormalizedSbom {
    let components: Vec<String> = assets
        .iter()
        .enumerate()
        .map(|(i, (name, family, set))| {
            let family = family
                .map(|f| format!(r#""algorithmFamily": "{f}","#))
                .unwrap_or_default();
            let set = set
                .map(|s| format!(r#""parameterSetIdentifier": "{s}","#))
                .unwrap_or_default();
            format!(
                r#"{{"type": "cryptographic-asset", "bom-ref": "alg-{i}", "name": "{name}",
                    "cryptoProperties": {{"assetType": "algorithm", "algorithmProperties": {{
                    {family} {set} "primitive": "kem", "nistQuantumSecurityLevel": 3}}}}}}"#
            )
        })
        .collect();
    let json = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-12-01T00:00:00Z"}},
            "components": [{}]}}"#,
        components.join(",")
    );
    parse_sbom_str(&json).expect("the CBOM parses")
}

fn findings(result: &ComplianceResult) -> Vec<(&str, ViolationSeverity, &str)> {
    result
        .violations
        .iter()
        .map(|v| (v.rule_id, v.severity, v.message.as_str()))
        .collect()
}

// ── Classification ──────────────────────────────────────────────────────

/// Each family by the names in use: the submission's, liboqs's and the
/// OQS provider's TLS group names.
#[test]
fn names_classify_as_their_family_and_parameter_set() {
    use PqcKind as K;
    for (name, kind, label) in [
        ("HQC-128", K::Hqc, "HQC-128"),
        ("hqc192", K::Hqc, "HQC-192"),
        ("HQC-KEM-256", K::Hqc, "HQC-256"),
        ("HQC", K::Hqc, "HQC"),
        (
            "Classic-McEliece-348864",
            K::ClassicMcEliece,
            "Classic-McEliece-348864",
        ),
        (
            "mceliece6960119f",
            K::ClassicMcEliece,
            "Classic-McEliece-6960119f",
        ),
        (
            "Classic McEliece 8192128pcf",
            K::ClassicMcEliece,
            "Classic-McEliece-8192128pcf",
        ),
        ("McEliece", K::ClassicMcEliece, "Classic-McEliece"),
        ("FrodoKEM-640-AES", K::FrodoKem, "FrodoKEM-640-AES"),
        ("FrodoKEM-976-SHAKE", K::FrodoKem, "FrodoKEM-976-SHAKE"),
        ("eFrodoKEM-1344-SHAKE", K::FrodoKem, "FrodoKEM-1344-SHAKE"),
        ("frodo640aes", K::FrodoKem, "FrodoKEM-640-AES"),
        ("FrodoKEM", K::FrodoKem, "FrodoKEM"),
        ("BIKE-L1", K::Bike, "BIKE-L1"),
        ("bikel3", K::Bike, "BIKE-L3"),
        ("NTRU-HPS-2048-509", K::Ntru, "NTRU-HPS-2048-509"),
        ("ntruhps4096821", K::Ntru, "NTRU-HPS-4096-821"),
        ("ntruhrss701", K::Ntru, "NTRU-HRSS-701"),
        ("NTRU", K::Ntru, "NTRU"),
        ("sntrup761", K::NtruPrime, "sntrup761"),
        ("ntrulpr857", K::NtruPrime, "ntrulpr857"),
        ("Streamlined NTRU Prime 761", K::NtruPrime, "NTRU-Prime-761"),
    ] {
        let cls = named(name);
        assert_eq!(cls.class, AlgorithmClass::PostQuantum(kind), "{name}");
        assert_eq!(cls.label(), label, "{name}");
        // The parameter set is part of the mention: nothing in it is read
        // as an algorithm of its own (the AES of FrodoKEM-640-AES).
        match classify_algorithm_names(name).as_slice() {
            [one] => assert_eq!(one.label(), label, "scan of {name}"),
            other => panic!("{name}: expected one mention, got {other:?}"),
        }
    }
}

/// The CycloneDX fields: a family with its parameter set, repeated or not.
#[test]
fn declared_families_classify_with_their_parameter_set() {
    for (family, set, label) in [
        ("HQC", Some("192"), "HQC-192"),
        (
            "Classic McEliece",
            Some("8192128f"),
            "Classic-McEliece-8192128f",
        ),
        (
            "Classic McEliece",
            Some("mceliece460896"),
            "Classic-McEliece-460896",
        ),
        ("FrodoKEM", Some("976-SHAKE"), "FrodoKEM-976-SHAKE"),
        ("FrodoKEM", Some("FrodoKEM-1344-AES"), "FrodoKEM-1344-AES"),
        ("BIKE", Some("L5"), "BIKE-L5"),
        ("NTRU", Some("HRSS-701"), "NTRU-HRSS-701"),
        ("NTRU Prime", Some("sntrup761"), "sntrup761"),
        ("sntrup761", None, "sntrup761"),
    ] {
        let cls = declared(family, set);
        assert!(
            matches!(cls.class, AlgorithmClass::PostQuantum(_)),
            "{family} {set:?}: {cls:?}"
        );
        assert_eq!(cls.label(), label, "{family} {set:?}");
    }
}

/// Every one of them is a KEM, so it makes a hybrid with a key agreement
/// and with nothing else.
#[test]
fn hybrids_with_them_are_read_as_hybrids() {
    for (name, classical, post_quantum) in [
        ("x25519_frodo640shake", "X25519", "FrodoKEM-640-SHAKE"),
        ("p384_frodo976aes", "EC-P-384", "FrodoKEM-976-AES"),
        ("p256_hqc128", "EC-P-256", "HQC-128"),
        ("ECDH P-384 + HQC-192", "ECDH-P-384", "HQC-192"),
        ("x25519_bikel1", "X25519", "BIKE-L1"),
        (
            "X25519 with Classic-McEliece-460896",
            "X25519",
            "Classic-McEliece-460896",
        ),
        ("sntrup761x25519-sha512", "X25519", "sntrup761"),
        ("sntrup761x25519-sha512@openssh.com", "X25519", "sntrup761"),
        ("X25519-sntrup761", "X25519", "sntrup761"),
        // X-Wing is X25519 with ML-KEM-768
        // (draft-connolly-cfrg-xwing-kem-11, abstract).
        ("X-Wing", "X25519", "ML-KEM-768"),
        ("XWing", "X25519", "ML-KEM-768"),
        ("X-Wing KEM", "X25519", "ML-KEM-768"),
    ] {
        let cls = named(name);
        assert_eq!(cls.class, AlgorithmClass::Hybrid, "{name}: {cls:?}");
        let parts = cls.hybrid_parts().expect("a hybrid has parts");
        assert_eq!(
            (parts.classical.label(), parts.post_quantum.label()),
            (classical.to_string(), post_quantum.to_string()),
            "{name}"
        );
    }
    // X-Wing by the OID its draft gives it (§5.8) and as a declared family.
    let by_oid = classify_algorithm(None, None, Some("1.3.6.1.4.1.62253.25722"), None, None);
    assert_eq!(by_oid.label(), "X25519 + ML-KEM-768");
    assert_eq!(declared("X-Wing", None).label(), "X25519 + ML-KEM-768");
    // A KEM beside a signature is no hybrid.
    assert_ne!(named("ECDSA-P384-HQC-192").class, AlgorithmClass::Hybrid);
}

/// Words that are no algorithm: "Frodo" and "bike" alone name nothing in a
/// free-form name, and a size FrodoKEM does not have is no FrodoKEM.
#[test]
fn everyday_words_are_not_read_as_kems() {
    for name in ["frodo-service", "bike-shed", "frodo512", "Frodo"] {
        assert_eq!(named(name).class, AlgorithmClass::Unknown, "{name}");
    }
    // The declared family is the generator's own statement.
    assert_eq!(
        declared("BIKE", None).class,
        AlgorithmClass::PostQuantum(PqcKind::Bike)
    );
}

// ── Verdicts ────────────────────────────────────────────────────────────

const SINGLE: &[(&str, Option<&str>, Option<&str>)] = &[
    ("HQC-128", None, None),
    ("HQC-256", Some("HQC"), Some("256")),
    ("Classic-McEliece-348864", None, None),
    ("mceliece6960119", None, None),
    ("FrodoKEM-640-AES", None, None),
    ("eFrodoKEM-1344-SHAKE", None, None),
    ("BIKE-L1", None, None),
    ("NTRU-HPS-2048-509", None, None),
    ("ntruhrss701", None, None),
    ("sntrup761", None, None),
];

const HYBRID: &[(&str, Option<&str>, Option<&str>)] = &[
    ("x25519_frodo640shake", None, None),
    ("ECDH P-384 + HQC-192", None, None),
    ("p256_hqc128", None, None),
    ("x25519_bikel1", None, None),
    ("sntrup761x25519-sha512", None, None),
];

/// NIST PQC: each is a post-quantum algorithm NIST has not standardized —
/// the warning of a round-3 name or of FN-DSA, not "cannot be classified",
/// not a pass, and for a hybrid not the quantum-vulnerable error of its
/// classical half.
#[test]
fn nist_pqc_warns_that_they_are_no_nist_standard() {
    for asset in SINGLE.iter().chain(HYBRID) {
        let name = asset.0;
        let result = checker(ComplianceLevel::NistPqc).check(&cbom(&[*asset]));
        let rules: Vec<&str> = result.violations.iter().map(|v| v.rule_id).collect();
        assert!(
            rules.contains(&"SBOM-PQC-ALG-DRAFT"),
            "{name}: {:#?}",
            findings(&result)
        );
        for absent in ["SBOM-PQC-ALG-UNKNOWN", "SBOM-PQC-001", "SBOM-PQC-005"] {
            assert!(
                !rules.contains(&absent),
                "{name}: no {absent} expected in {:#?}",
                findings(&result)
            );
        }
        let draft = result
            .violations
            .iter()
            .find(|v| v.rule_id == "SBOM-PQC-ALG-DRAFT")
            .expect("checked above");
        assert_eq!(draft.severity, ViolationSeverity::Warning, "{name}");
        assert!(
            !result
                .passed
                .iter()
                .any(|p| matches!(p.rule_id, "SBOM-PQC-009" | "SBOM-PQC-010")),
            "{name}: no approval expected"
        );
    }
    // HQC is selected; the others are not.
    let hqc = checker(ComplianceLevel::NistPqc).check(&cbom(&[("HQC-128", None, None)]));
    let message = &hqc
        .violations
        .iter()
        .find(|v| v.rule_id == "SBOM-PQC-ALG-DRAFT")
        .expect("HQC warns")
        .message;
    assert!(message.contains("selected"), "{message}");
    assert!(message.contains("FIPS 207"), "{message}");
}

/// CNSA 2.0: key establishment is ML-KEM-1024, so each fails the key
/// establishment rule by name — it is recognized, not unknown.
#[test]
fn cnsa2_fails_them_on_the_key_establishment_rule() {
    for asset in SINGLE.iter().chain(HYBRID) {
        let name = asset.0;
        let result = checker(ComplianceLevel::Cnsa2).check(&cbom(&[*asset]));
        let finding = result
            .violations
            .iter()
            .find(|v| v.rule_id == "SBOM-CNSA2-ALG-003")
            .unwrap_or_else(|| panic!("{name}: no ALG-003 in {:#?}", findings(&result)));
        assert_eq!(finding.severity, ViolationSeverity::Error, "{name}");
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id.ends_with("UNKNOWN")),
            "{name}: {:#?}",
            findings(&result)
        );
        assert!(
            !result
                .violations
                .iter()
                .any(|v| matches!(v.rule_id, "SBOM-CNSA2-ALG-001" | "SBOM-CNSA2-ALG-006")),
            "{name}: judged by a part of its name: {:#?}",
            findings(&result)
        );
    }
}

/// X-Wing is a hybrid whose post-quantum part is ML-KEM-768: NIST PQC
/// accepts it as it does X25519MLKEM768, and CNSA 2.0 fails it as that.
#[test]
fn x_wing_is_judged_as_x25519_with_ml_kem_768() {
    let sbom = cbom(&[("X-Wing", None, None)]);
    let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
    assert!(
        pqc.passed.iter().any(|p| p.rule_id == "SBOM-PQC-010"),
        "{:#?}",
        findings(&pqc)
    );
    assert!(
        !pqc.violations
            .iter()
            .any(|v| v.severity == ViolationSeverity::Error),
        "{:#?}",
        findings(&pqc)
    );
    let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
    let finding = cnsa
        .violations
        .iter()
        .find(|v| v.rule_id == "SBOM-CNSA2-ALG-003")
        .unwrap_or_else(|| panic!("{:#?}", findings(&cnsa)));
    assert!(
        finding.message.contains("ML-KEM-768"),
        "{}",
        finding.message
    );
}
