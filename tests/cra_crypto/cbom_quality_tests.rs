//! CBOM evaluation must judge cryptographic assets on their cryptography,
//! not on package fields they cannot have (issue #370): a crypto asset has
//! no package version, supplier, license or hash, so the package-only
//! elements are scoped away from it (as for File entries), and the CBOM
//! quality profile embeds NIST PQC rather than the generic package checks.
//! Real findings — broken algorithms, unclassifiable assets — must stay.

use crate::clock::{as_of, checker};
use sbom_tools::{
    model::NormalizedSbom,
    parsers::{parse_sbom, parse_sbom_str},
    quality::{ComplianceLevel, QualityScorer, ScoringProfile, Violation, ViolationSeverity},
};
use std::path::Path;

fn sparse_cbom() -> NormalizedSbom {
    parse_sbom(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cyclonedx/cbom-1.7-sparse-ike.cdx.json"),
    )
    .expect("fixture parses")
}

const CRYPTO_ASSETS: [&str; 6] = [
    "IKEv1",
    "SSH",
    "HMAC_SHA1",
    "modp1024",
    "AES-128-CBC",
    "3DES",
];

/// Package-only findings: NTIA/CRA component elements and the quality
/// profiles' license/hash recommendations (`SBOM-QUALITY-*`; each is its
/// own rule since v0.4.0, so none reports under the never-emitted
/// SBOM-QUALITY-GENERAL fallback).
fn is_package_finding(v: &Violation) -> bool {
    v.rule_id.starts_with("SBOM-NTIA-")
        || v.rule_id.starts_with("SBOM-CRA-COMPONENT-")
        || v.rule_id.starts_with("SBOM-QUALITY-")
}

fn names_crypto_asset(v: &Violation) -> bool {
    CRYPTO_ASSETS
        .iter()
        .any(|n| v.element.as_deref() == Some(*n) || v.message.contains(&format!("'{n}'")))
}

#[test]
fn cbom_profile_embeds_nist_pqc_not_package_checks() {
    let report = QualityScorer::new(ScoringProfile::Cbom).score(&sparse_cbom());
    assert_eq!(report.compliance.level, ComplianceLevel::NistPqc);

    let package: Vec<_> = report
        .compliance
        .violations
        .iter()
        .filter(|v| is_package_finding(v))
        .collect();
    assert!(
        package.is_empty(),
        "no package-only findings on a CBOM: {package:?}"
    );

    // Real cryptographic findings stay.
    for broken in ["HMAC_SHA1", "3DES"] {
        assert!(
            report
                .compliance
                .violations
                .iter()
                .any(|v| v.rule_id == "SBOM-PQC-005"
                    && v.severity == ViolationSeverity::Error
                    && v.element.as_deref() == Some(broken)),
            "{broken} must still be reported broken: {:?}",
            report.compliance.violations
        );
    }
}

#[test]
fn package_standards_do_not_require_package_fields_of_crypto_assets() {
    let sbom = sparse_cbom();
    for level in [
        ComplianceLevel::NtiaMinimum,
        ComplianceLevel::Standard,
        ComplianceLevel::Comprehensive,
        ComplianceLevel::CraPhase2,
        ComplianceLevel::Cisa2026,
    ] {
        let offending: Vec<_> = checker(level)
            .check(&sbom)
            .violations
            .into_iter()
            .filter(|v| {
                names_crypto_asset(v)
                    && v.category != sbom_tools::quality::ViolationCategory::CryptographyInfo
            })
            .collect();
        assert!(
            offending.is_empty(),
            "{level:?}: crypto assets must not be held to package elements: {offending:?}"
        );
    }
}

/// In a mixed document the carve-out is per component: a package without a
/// version is still flagged, the crypto asset next to it is not.
#[test]
fn mixed_sbom_still_holds_packages_to_ntia() {
    let sbom = parse_sbom_str(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
            "metadata":{"timestamp":"2026-10-04T00:00:00Z"},
            "components":[
              {"type":"library","bom-ref":"openssl","name":"openssl"},
              {"type":"cryptographic-asset","bom-ref":"aes","name":"AES-256-GCM",
               "cryptoProperties":{"assetType":"algorithm",
                 "algorithmProperties":{"primitive":"ae","algorithmFamily":"AES","parameterSetIdentifier":"256"}}}]}"#,
    )
    .expect("parses");
    let violations = checker(ComplianceLevel::NtiaMinimum)
        .check(&sbom)
        .violations;
    for rule in ["SBOM-NTIA-VERSION", "SBOM-NTIA-SUPPLIER"] {
        assert!(
            violations
                .iter()
                .any(|v| v.rule_id == rule && v.element.as_deref() == Some("openssl")),
            "the openssl package must still get {rule}: {violations:?}"
        );
        assert!(
            !violations
                .iter()
                .any(|v| v.rule_id == rule && v.element.as_deref() == Some("AES-256-GCM")),
            "the crypto asset must not get {rule}: {violations:?}"
        );
    }
}

/// `modp1024` is the IKE name for 1024-bit finite-field DH: it must be
/// classified (quantum-vulnerable), not reported as unclassifiable.
#[test]
fn ike_group_names_are_classified() {
    let result = checker(ComplianceLevel::Cnsa2).check(&sparse_cbom());
    let modp: Vec<_> = result
        .violations
        .iter()
        .filter(|v| v.element.as_deref() == Some("modp1024"))
        .collect();
    assert!(
        modp.iter()
            .any(|v| v.rule_id == "SBOM-CNSA2-ALG-006" && v.message.contains("DH-1024")),
        "modp1024 must be judged as DH-1024: {modp:?}"
    );
    assert!(
        !modp.iter().any(|v| v.rule_id == "SBOM-CNSA2-ALG-UNKNOWN"),
        "modp1024 is not unclassifiable: {modp:?}"
    );
}

/// The quality metrics must count exactly the algorithms the compliance
/// engine calls broken — `HMAC_SHA1` used to escape a `starts_with` check,
/// so the score was softer than `validate` on the same file.
#[test]
fn quality_weak_count_matches_compliance_verdict() {
    let sbom = sparse_cbom();
    let report = QualityScorer::new(ScoringProfile::Cbom)
        .with_as_of(as_of())
        .score(&sbom);
    let cm = &report.cryptography_metrics;
    let mut weak = cm.weak_algorithm_names.clone();
    weak.sort();
    assert_eq!(weak, ["3DES", "HMAC_SHA1"]);

    let broken_by_compliance = checker(ComplianceLevel::NistPqc)
        .check(&sbom)
        .violations
        .iter()
        .filter(|v| v.rule_id == "SBOM-PQC-005")
        .count();
    assert_eq!(cm.weak_algorithm_count, broken_by_compliance);

    // modp1024 (DH) is quantum-vulnerable via the shared classifier.
    assert!(cm.quantum_vulnerable_count >= 1, "{cm:?}");
}

/// The CBOM fixtures, in both encodings.
fn cbom_fixtures() -> Vec<std::path::PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx");
    let mut fixtures: Vec<_> = std::fs::read_dir(&dir)
        .expect("fixture directory")
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("cbom-"))
        })
        .collect();
    fixtures.sort();
    assert!(fixtures.len() >= 20, "{fixtures:?}");
    fixtures
}

/// The quality counts are the verdicts of `validate --standard pqc`, on
/// every CBOM fixture: an algorithm is weak when the check calls it broken
/// (`SBOM-PQC-005`), quantum-vulnerable when the check says so
/// (`SBOM-PQC-001`), and quantum-safe when it is neither and the check
/// could tell what it is: no `-ALG-UNKNOWN`, no parameter set outside its
/// standard (`-ALG-PARAM`), no algorithm that is not a standard yet
/// (`-ALG-DRAFT`). What an asset declares of itself (a quantum security
/// level, a name that begins like a weak cipher's) decides none of them.
#[test]
fn quality_counts_agree_with_validate_on_every_cbom_fixture() {
    use std::collections::BTreeSet;
    for path in cbom_fixtures() {
        let label = path.file_name().unwrap().to_string_lossy().into_owned();
        let sbom = parse_sbom(&path).expect("fixture parses");
        let report = QualityScorer::new(ScoringProfile::Cbom)
            .with_as_of(as_of())
            .score(&sbom);
        let cm = &report.cryptography_metrics;
        let result = checker(ComplianceLevel::NistPqc).check(&sbom);
        let assets = |rules: &[&str]| -> BTreeSet<String> {
            result
                .violations
                .iter()
                .filter(|v| rules.contains(&v.rule_id))
                .map(|v| {
                    v.component_id
                        .clone()
                        .expect("a crypto finding names its asset")
                })
                .collect()
        };
        let broken = assets(&["SBOM-PQC-005"]);
        let vulnerable = assets(&["SBOM-PQC-001"]);
        let unverified = assets(&[
            "SBOM-PQC-ALG-UNKNOWN",
            "SBOM-PQC-ALG-PARAM",
            "SBOM-PQC-ALG-DRAFT",
        ]);
        let not_safe: BTreeSet<_> = broken
            .iter()
            .chain(&vulnerable)
            .chain(&unverified)
            .collect();

        assert_eq!(
            cm.weak_algorithm_count,
            broken.len(),
            "{label}: weak, {broken:?}"
        );
        assert_eq!(
            cm.weak_algorithm_names.len(),
            cm.weak_algorithm_count,
            "{label}: {:?}",
            cm.weak_algorithm_names
        );
        assert_eq!(
            cm.quantum_vulnerable_count,
            vulnerable.len(),
            "{label}: quantum-vulnerable, {vulnerable:?}"
        );
        assert_eq!(
            cm.quantum_safe_count,
            cm.algorithms_count - not_safe.len(),
            "{label}: quantum-safe of {} algorithms, not safe: {not_safe:?}",
            cm.algorithms_count
        );
    }
}

/// A CBOM of one algorithm asset.
fn one_algorithm(
    name: &str,
    family: Option<&str>,
    parameter_set: Option<&str>,
    quantum_level: Option<u8>,
) -> NormalizedSbom {
    let mut properties = serde_json::json!({ "primitive": "other" });
    if let Some(family) = family {
        properties["algorithmFamily"] = serde_json::json!(family);
    }
    if let Some(parameter_set) = parameter_set {
        properties["parameterSetIdentifier"] = serde_json::json!(parameter_set);
    }
    if let Some(level) = quantum_level {
        properties["nistQuantumSecurityLevel"] = serde_json::json!(level);
    }
    let bom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{
            "type": "cryptographic-asset",
            "bom-ref": "asset",
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": properties,
            },
        }],
    });
    parse_sbom_str(&bom.to_string()).expect("the CBOM parses")
}

/// What an asset declares of itself decides no quality count: each asset
/// below was counted by its declared level or by the first letters of its
/// name, against the verdict of `validate --standard pqc`. The counts are
/// (quantum-safe, quantum-vulnerable, weak).
#[test]
fn a_declaration_decides_no_quality_count() {
    type Case<'a> = (
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        Option<u8>,
        (usize, usize, usize),
        &'a str,
    );
    const SAFE: (usize, usize, usize) = (1, 0, 0);
    const VULNERABLE: (usize, usize, usize) = (0, 1, 0);
    const WEAK: (usize, usize, usize) = (0, 0, 1);
    const NONE: (usize, usize, usize) = (0, 0, 0);
    let cases: &[Case] = &[
        // A level of 0 made a quantum-safe algorithm quantum-vulnerable.
        ("AES-256-GCM", Some("AES"), Some("256"), Some(0), SAFE, ""),
        (
            "ML-KEM-1024",
            Some("ML-KEM"),
            Some("1024"),
            Some(0),
            SAFE,
            "",
        ),
        // No level made it neither.
        ("AES-256-GCM", Some("AES"), Some("256"), None, SAFE, ""),
        ("ML-KEM-768", Some("ML-KEM"), Some("768"), None, SAFE, ""),
        ("SHA-384", Some("SHA-2"), Some("384"), None, SAFE, ""),
        ("X25519MLKEM768", None, None, None, SAFE, ""),
        // A level above 0 made anything quantum-safe.
        (
            "acme-cipher",
            None,
            None,
            Some(3),
            NONE,
            "SBOM-PQC-ALG-UNKNOWN",
        ),
        (
            "RSA-2048",
            Some("RSA"),
            Some("2048"),
            Some(3),
            VULNERABLE,
            "SBOM-PQC-001",
        ),
        // Only an asset nothing identifies is judged by its level.
        (
            "acme-cipher",
            None,
            None,
            Some(0),
            VULNERABLE,
            "SBOM-PQC-001",
        ),
        // A name that begins like a weak cipher's made it weak.
        (
            "Destination key wrap",
            Some("AES"),
            Some("256"),
            Some(1),
            SAFE,
            "",
        ),
        (
            "DESCRIPTOR-HASH",
            Some("SHA-2"),
            Some("384"),
            Some(2),
            SAFE,
            "",
        ),
        ("MD5", Some("MD5"), None, None, WEAK, "SBOM-PQC-005"),
        (
            "legacy-digest",
            Some("SHA-1"),
            None,
            Some(1),
            WEAK,
            "SBOM-PQC-005",
        ),
        // A post-quantum name that is no NIST standard is not shown safe.
        ("Kyber768", None, None, Some(3), NONE, "SBOM-PQC-ALG-DRAFT"),
        (
            "FN-DSA-512",
            None,
            None,
            Some(1),
            NONE,
            "SBOM-PQC-ALG-DRAFT",
        ),
        (
            "ML-KEM-2048",
            Some("ML-KEM"),
            Some("2048"),
            Some(5),
            NONE,
            "SBOM-PQC-ALG-PARAM",
        ),
        ("HQC-256", None, None, Some(5), NONE, "SBOM-PQC-ALG-DRAFT"),
        // Nor is a hybrid whose post-quantum part is none: it was counted
        // as quantum-vulnerable, by its classical half.
        (
            "x25519_frodo640shake",
            None,
            None,
            Some(1),
            NONE,
            "SBOM-PQC-ALG-DRAFT",
        ),
        // X-Wing is X25519 with ML-KEM-768.
        ("X-Wing", None, None, Some(3), SAFE, ""),
    ];
    for (name, family, parameter_set, level, counts, rule) in cases {
        let label = format!("{name} (family {family:?}, level {level:?})");
        let sbom = one_algorithm(name, *family, *parameter_set, *level);
        let report = QualityScorer::new(ScoringProfile::Cbom)
            .with_as_of(as_of())
            .score(&sbom);
        let cm = &report.cryptography_metrics;
        assert_eq!(cm.algorithms_count, 1, "{label}");
        assert_eq!(
            (
                cm.quantum_safe_count,
                cm.quantum_vulnerable_count,
                cm.weak_algorithm_count
            ),
            *counts,
            "{label}: (quantum-safe, quantum-vulnerable, weak)"
        );
        // The verdict `validate` gives the same asset.
        let result = checker(ComplianceLevel::NistPqc).check(&sbom);
        let decisive: Vec<&str> = result
            .violations
            .iter()
            .map(|v| v.rule_id)
            .filter(|id| {
                [
                    "SBOM-PQC-001",
                    "SBOM-PQC-005",
                    "SBOM-PQC-ALG-UNKNOWN",
                    "SBOM-PQC-ALG-PARAM",
                    "SBOM-PQC-ALG-DRAFT",
                ]
                .contains(id)
            })
            .collect();
        let expected: Vec<&str> = if rule.is_empty() { vec![] } else { vec![rule] };
        assert_eq!(decisive, expected, "{label}: the verdict of validate");
    }
}

/// The profile `quality` scores a fixture with, as its JSON reports it.
fn cli_profile(fixture: &str, extra: &[&str]) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sbom-tools"))
        .args(["--no-config", "--no-color", "quality"])
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(fixture),
        )
        .args(["-o", "json", "--as-of", "2026-10-12"])
        .args(extra)
        .env("RUST_LOG", "error")
        .output()
        .expect("quality runs");
    assert!(
        output.status.success(),
        "{fixture} {extra:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("quality JSON");
    json["report"]["profile"]
        .as_str()
        .expect("the report names its profile")
        .to_string()
}

/// `quality` scores a CBOM with the `cbom` profile when none is named: the
/// `standard` profile grades package fields a cryptographic asset cannot
/// have, and runs no cryptographic check. A named profile is kept, and an
/// SBOM is scored as before.
#[test]
fn quality_scores_a_cbom_with_the_cbom_profile_by_default() {
    assert_eq!(cli_profile("cyclonedx/cbom-1.7.cdx.json", &[]), "Cbom");
    assert_eq!(cli_profile("cyclonedx/cbom-1.6.cdx.xml", &[]), "Cbom");
    assert_eq!(
        cli_profile("cyclonedx/cbom-1.7.cdx.json", &["--profile", "standard"]),
        "Standard"
    );
    assert_eq!(
        cli_profile("cyclonedx/cbom-1.7.cdx.json", &["--profile", "security"]),
        "Security"
    );
    assert_eq!(cli_profile("demo-old.cdx.json", &[]), "Standard");
}

/// A protocol linked to its algorithms through `relatedCryptographicAssets`
/// (or `cryptoRefArray` / IKEv2 transforms) counts as linked in the CBOM
/// refs slot — only cipher suites used to count.
#[test]
fn refs_slot_counts_protocol_algorithm_references() {
    let sbom = parse_sbom(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/cyclonedx/cbom-1.7-related-assets.cdx.json"),
    )
    .expect("fixture parses");
    let cm = QualityScorer::new(ScoringProfile::Cbom)
        .score(&sbom)
        .cryptography_metrics;
    assert_eq!(cm.protocols_count, 1);
    assert_eq!(cm.protocols_with_cipher_suites, 0);
    assert_eq!(cm.protocols_with_algorithm_refs, 1);
}
