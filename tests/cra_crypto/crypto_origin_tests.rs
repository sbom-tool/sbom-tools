//! A finding on a cryptographic asset names where the asset comes from:
//! the library that implements it (CycloneDX `dependencies[].provides`)
//! and the components that use it (`dependencies[].dependsOn`). Without
//! that a reader knows AES-128 is in the product and not which dependency
//! to replace.

use crate::clock::checker;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{ComplianceLevel, Violation, finding_key};

/// A CBOM with the algorithm assets `AES-128-GCM`, `RSA-2048` and
/// `ML-KEM-1024`, the libraries `openssl 3.2.1`, `boringssl` (no version)
/// and `payments-core 2.4.0`, the primary component `shop 1.0`, and the
/// given `dependencies` (a JSON array).
fn cbom(dependencies: &str) -> NormalizedSbom {
    let algorithm = |name: &str, primitive: &str, level: u8| {
        format!(
            r#"{{"type": "cryptographic-asset", "bom-ref": "{name}", "name": "{name}",
                "cryptoProperties": {{"assetType": "algorithm",
                "algorithmProperties": {{"primitive": "{primitive}",
                "nistQuantumSecurityLevel": {level}}}}}}}"#
        )
    };
    let json = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-10-01T00:00:00Z",
                "component": {{"type": "application", "bom-ref": "shop", "name": "shop",
                    "version": "1.0"}}}},
            "components": [
                {{"type": "library", "bom-ref": "openssl", "name": "openssl", "version": "3.2.1"}},
                {{"type": "library", "bom-ref": "boringssl", "name": "boringssl"}},
                {{"type": "library", "bom-ref": "payments", "name": "payments-core",
                    "version": "2.4.0"}},
                {}, {}, {}],
            "dependencies": {dependencies}}}"#,
        algorithm("AES-128-GCM", "ae", 1),
        algorithm("RSA-2048", "signature", 0),
        algorithm("ML-KEM-1024", "kem", 5),
    );
    parse_sbom_str(&json).expect("the CBOM parses")
}

fn findings_on<'r>(violations: &'r [Violation], element: &str) -> Vec<&'r Violation> {
    violations
        .iter()
        .filter(|v| v.element.as_deref() == Some(element))
        .collect()
}

#[test]
fn a_finding_names_the_library_that_implements_the_algorithm() {
    let sbom = cbom(
        r#"[{"ref": "shop", "dependsOn": ["openssl", "payments"]},
            {"ref": "openssl", "provides": ["AES-128-GCM", "RSA-2048", "ML-KEM-1024"]}]"#,
    );
    for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
        let result = checker(level).check(&sbom);
        let findings = findings_on(&result.violations, "RSA-2048");
        assert!(!findings.is_empty(), "{level:?}: RSA-2048 fails");
        for finding in findings {
            assert!(
                finding.message.ends_with("; implemented by openssl 3.2.1"),
                "{level:?}: {}",
                finding.message
            );
        }
    }
    // AES-128 fails CNSA 2.0 only.
    let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
    let findings = findings_on(&cnsa.violations, "AES-128-GCM");
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0]
            .message
            .ends_with("; implemented by openssl 3.2.1"),
        "{}",
        findings[0].message
    );
}

#[test]
fn a_finding_names_the_components_that_use_the_algorithm() {
    let sbom = cbom(
        r#"[{"ref": "shop", "dependsOn": ["openssl", "payments", "RSA-2048"]},
            {"ref": "payments", "dependsOn": ["RSA-2048"]},
            {"ref": "boringssl", "dependsOn": ["RSA-2048"]},
            {"ref": "openssl", "provides": ["RSA-2048"]},
            {"ref": "AES-128-GCM", "dependsOn": ["RSA-2048"]}]"#,
    );
    let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
    let findings = findings_on(&pqc.violations, "RSA-2048");
    assert_eq!(findings.len(), 1);
    // The users are libraries, in the order the SBOM lists its
    // relationships; a component with no version is named alone. Not the
    // product itself (every asset of a CBOM is used by it), and not another
    // crypto asset, whose own finding names the algorithm.
    assert!(
        findings[0]
            .message
            .ends_with("; implemented by openssl 3.2.1; used by payments-core 2.4.0, boringssl"),
        "{}",
        findings[0].message
    );
}

#[test]
fn several_libraries_are_listed_and_a_long_list_is_cut() {
    let sbom = cbom(
        r#"[{"ref": "openssl", "provides": ["RSA-2048"]},
            {"ref": "boringssl", "provides": ["RSA-2048", "RSA-2048"]},
            {"ref": "payments", "provides": ["RSA-2048"]},
            {"ref": "shop", "provides": ["RSA-2048"]}]"#,
    );
    let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
    let findings = findings_on(&pqc.violations, "RSA-2048");
    assert_eq!(findings.len(), 1);
    // Each library once; three are named and the rest are counted. The
    // product may implement an algorithm itself, so it is named here.
    assert!(
        findings[0]
            .message
            .ends_with("; implemented by openssl 3.2.1, boringssl, payments-core 2.4.0 and 1 more"),
        "{}",
        findings[0].message
    );
}

/// An asset no relationship names reads as before, and the note is no part
/// of a finding's identity: the same finding with and without it keeps its
/// key, so a baseline written before the SBOM stated its relationships
/// still matches.
#[test]
fn the_note_is_not_part_of_the_finding_key() {
    let bare = cbom("[]");
    let related = cbom(r#"[{"ref": "openssl", "provides": ["RSA-2048"]}]"#);
    for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
        let bare = checker(level).check(&bare);
        let related = checker(level).check(&related);
        let before = findings_on(&bare.violations, "RSA-2048");
        let after = findings_on(&related.violations, "RSA-2048");
        assert_eq!(before.len(), after.len());
        for (before, after) in before.iter().zip(&after) {
            assert!(
                !before.message.contains("implemented by"),
                "{}",
                before.message
            );
            assert!(!before.message.contains("used by"), "{}", before.message);
            assert_eq!(
                format!("{}; implemented by openssl 3.2.1", before.message),
                after.message
            );
            assert_eq!(finding_key(level, *before), finding_key(level, *after));
        }
    }
}

/// An approved algorithm has no finding, so nothing is added anywhere.
#[test]
fn an_approved_algorithm_gets_no_note() {
    let sbom = cbom(r#"[{"ref": "openssl", "provides": ["ML-KEM-1024"]}]"#);
    for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
        let result = checker(level).check(&sbom);
        assert!(findings_on(&result.violations, "ML-KEM-1024").is_empty());
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.message.contains("openssl")),
            "{level:?}"
        );
    }
}
