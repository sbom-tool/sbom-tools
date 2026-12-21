//! What CBOMs written by other generators showed. Each test here is the
//! shape of a document one of them writes (cdxgen, cbomkit, cbomkit-theia,
//! the CycloneDX examples), reduced to the part that was misjudged.

use crate::clock::checker;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{ComplianceLevel, Violation};

/// A CBOM of the given components (JSON objects) and dependencies (a JSON
/// array).
fn cbom(components: &[String], dependencies: &str) -> NormalizedSbom {
    let json = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-10-01T00:00:00Z"}},
            "components": [{}], "dependencies": {dependencies}}}"#,
        components.join(",")
    );
    parse_sbom_str(&json).expect("the CBOM parses")
}

fn algorithm(name: &str, primitive: &str) -> String {
    format!(
        r#"{{"type": "cryptographic-asset", "bom-ref": "algorithm/{name}", "name": "{name}",
            "cryptoProperties": {{"assetType": "algorithm",
                "algorithmProperties": {{"primitive": "{primitive}"}}}}}}"#
    )
}

/// A TLS protocol asset `protocol/tls` with the given version and the
/// given extra `protocolProperties` members (JSON, with a leading comma).
fn tls(version: Option<&str>, more: &str) -> String {
    let version = version.map_or_else(String::new, |v| format!(r#", "version": "{v}""#));
    format!(
        r#"{{"type": "cryptographic-asset", "bom-ref": "protocol/tls", "name": "TLS",
            "cryptoProperties": {{"assetType": "protocol",
                "protocolProperties": {{"type": "tls"{version}{more}}}}}}}"#
    )
}

fn on_protocol(violations: &[Violation]) -> Vec<&Violation> {
    violations
        .iter()
        .filter(|v| v.message.starts_with("Protocol 'TLS'"))
        .collect()
}

fn messages(violations: &[&Violation]) -> Vec<String> {
    violations
        .iter()
        .map(|v| format!("{}: {}", v.rule_id, v.message))
        .collect()
}

/// cdxgen says which algorithm a protocol runs through the dependency
/// graph (its `cbom-hybrid-tls-direct` sample): the protocol asset lists
/// no cipher suite and `dependsOn` the algorithm asset. Such a protocol
/// was "unverifiable": it named no algorithm the checker looked at.
#[test]
fn a_protocol_is_judged_by_the_algorithms_it_depends_on() {
    let sbom = cbom(
        &[
            tls(Some("1.3"), ""),
            algorithm("X25519MLKEM768", "combiner"),
            algorithm("ML-KEM-768", "kem"),
            algorithm("x25519", "key-agree"),
        ],
        r#"[{"ref": "protocol/tls", "dependsOn": ["algorithm/X25519MLKEM768"]},
            {"ref": "algorithm/X25519MLKEM768",
             "dependsOn": ["algorithm/ML-KEM-768", "algorithm/x25519"]}]"#,
    );
    // CNSA 2.0 approves no hybrid of X25519 and ML-KEM-768.
    let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
    let found = messages(&on_protocol(&cnsa.violations));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("SBOM-CNSA2-PROTO-002"), "{found:?}");
    assert!(
        found[0].contains("depends on non-CNSA 2.0 algorithms: X25519 + ML-KEM-768"),
        "{found:?}"
    );
    // A hybrid with ML-KEM is what the NIST transition asks for.
    let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
    let found = messages(&on_protocol(&pqc.violations));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_protocol_that_depends_on_a_quantum_vulnerable_algorithm_fails() {
    let sbom = cbom(
        &[tls(Some("1.3"), ""), algorithm("x25519", "key-agree")],
        r#"[{"ref": "protocol/tls", "dependsOn": ["algorithm/x25519"]}]"#,
    );
    let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
    let found = messages(&on_protocol(&pqc.violations));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("SBOM-PQC-PROTO-002"), "{found:?}");
    assert!(found[0].contains("depends on"), "{found:?}");
    assert!(
        found[0].contains("X25519 (quantum-vulnerable)"),
        "{found:?}"
    );
}

/// An algorithm the protocol names in a cipher suite or in its references
/// is judged there, and not a second time for the dependency that repeats
/// it.
#[test]
fn an_algorithm_named_twice_by_a_protocol_is_reported_once() {
    for more in [
        r#", "cipherSuites": [{"name": "suite", "algorithms": ["algorithm/x25519"]}]"#,
        r#", "cryptoRefArray": ["algorithm/x25519"]"#,
    ] {
        let sbom = cbom(
            &[tls(Some("1.3"), more), algorithm("x25519", "key-agree")],
            r#"[{"ref": "protocol/tls", "dependsOn": ["algorithm/x25519"]}]"#,
        );
        for level in [ComplianceLevel::Cnsa2, ComplianceLevel::NistPqc] {
            let result = checker(level).check(&sbom);
            let found = messages(&on_protocol(&result.violations));
            assert_eq!(found.len(), 1, "{level:?}: {found:?}");
            assert!(!found[0].contains("depends on"), "{level:?}: {found:?}");
        }
    }
}

/// A dependency on something that is no algorithm asset (a certificate, a
/// key, a library) says nothing about the protocol's algorithms.
#[test]
fn a_protocol_that_depends_on_no_algorithm_stays_unverifiable() {
    let library = r#"{"type": "library", "bom-ref": "openssl", "name": "openssl",
        "version": "3.2.1"}"#
        .to_string();
    let sbom = cbom(
        &[tls(Some("1.3"), ""), library],
        r#"[{"ref": "protocol/tls", "dependsOn": ["openssl"]}]"#,
    );
    let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
    let found = messages(&on_protocol(&cnsa.violations));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("SBOM-CNSA2-PROTO-UNKNOWN"), "{found:?}");
}

/// cbomkit's example has a TLS protocol with no version. The finding read
/// "uses TLS an unspecified version".
#[test]
fn a_protocol_without_a_version_is_said_to_state_none() {
    let sbom = cbom(&[tls(None, "")], "[]");
    let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
    let found = messages(&on_protocol(&cnsa.violations));
    assert!(
        found.iter().any(|m| m
            .contains("Protocol 'TLS' uses TLS and states no version, CNSA 2.0 requires TLS 1.3")),
        "{found:?}"
    );
}
