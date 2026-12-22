//! A protocol whose specification fixes its algorithms names them all by
//! its type. WireGuard has no cipher agility: every WireGuard tunnel runs
//! `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` — Curve25519, ChaCha20-Poly1305
//! and BLAKE2s (wireguard.com/protocol). A CBOM that lists a WireGuard
//! protocol and no algorithm is therefore not "cannot be verified": both
//! crypto profiles judge it by that suite.

use crate::clock::checker;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{
    ComplianceLevel, ComplianceResult, PqcMode, Violation, ViolationSeverity,
};

/// A CBOM of the protocol asset `protocol_properties` (a JSON object) and
/// the algorithm assets named in `algorithms`, each under its name as
/// `bom-ref`.
fn cbom(protocol_properties: &str, algorithms: &[&str]) -> NormalizedSbom {
    let mut components = vec![format!(
        r#"{{"type": "cryptographic-asset", "bom-ref": "proto", "name": "tunnel",
            "cryptoProperties": {{"assetType": "protocol",
            "protocolProperties": {protocol_properties}}}}}"#
    )];
    for name in algorithms {
        components.push(format!(
            r#"{{"type": "cryptographic-asset", "bom-ref": "{name}", "name": "{name}",
                "cryptoProperties": {{"assetType": "algorithm",
                "algorithmProperties": {{"primitive": "other"}}}}}}"#
        ));
    }
    let json = format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-10-01T00:00:00Z"}},
            "components": [{}]}}"#,
        components.join(",")
    );
    parse_sbom_str(&json).expect("the CBOM parses")
}

/// The findings on the protocol asset.
fn on_protocol(result: &ComplianceResult) -> Vec<&Violation> {
    result
        .violations
        .iter()
        .filter(|v| v.element.as_deref() == Some("tunnel"))
        .collect()
}

fn describe(findings: &[&Violation]) -> Vec<String> {
    findings
        .iter()
        .map(|v| format!("{:?} {}: {}", v.severity, v.rule_id, v.message))
        .collect()
}

#[test]
fn a_wireguard_protocol_is_judged_by_its_fixed_suite() {
    for properties in [
        r#"{"type": "wireguard"}"#,
        r#"{"type": "wireguard", "version": "1"}"#,
    ] {
        let sbom = cbom(properties, &[]);

        let pqc = checker(ComplianceLevel::NistPqc).check(&sbom);
        let findings = on_protocol(&pqc);
        let [finding] = findings.as_slice() else {
            panic!(
                "{properties}: one finding expected: {:#?}",
                describe(&findings)
            );
        };
        assert_eq!(finding.rule_id, "SBOM-PQC-PROTO-002", "{}", finding.message);
        assert_eq!(finding.severity, ViolationSeverity::Error);
        assert_eq!(finding.finding_detail.as_deref(), Some("fixed-suite"));
        for says in [
            "WireGuard",
            "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s",
            "X25519",
        ] {
            assert!(finding.message.contains(says), "{}", finding.message);
        }
        // ChaCha20-Poly1305 and BLAKE2s are not quantum-vulnerable.
        assert!(!finding.message.contains("CHACHA20"), "{}", finding.message);

        let cnsa = checker(ComplianceLevel::Cnsa2).check(&sbom);
        let findings = on_protocol(&cnsa);
        let [finding] = findings.as_slice() else {
            panic!(
                "{properties}: one finding expected: {:#?}",
                describe(&findings)
            );
        };
        assert_eq!(
            finding.rule_id, "SBOM-CNSA2-PROTO-002",
            "{}",
            finding.message
        );
        assert_eq!(finding.severity, ViolationSeverity::Error);
        assert_eq!(finding.finding_detail.as_deref(), Some("fixed-suite"));
        for says in ["WireGuard", "X25519", "CHACHA20", "BLAKE2"] {
            assert!(finding.message.contains(says), "{}", finding.message);
        }
    }
}

/// A WireGuard tunnel is evaluable inventory: a CBOM of it alone fails on
/// its key exchange, not on the gate for a CBOM nothing can be said about.
#[test]
fn a_wireguard_protocol_counts_as_inventory() {
    let sbom = cbom(r#"{"type": "wireguard"}"#, &[]);
    for level in [ComplianceLevel::NistPqc, ComplianceLevel::Cnsa2] {
        let result = checker(level).check(&sbom);
        assert!(
            !result
                .violations
                .iter()
                .any(|v| v.rule_id.ends_with("-000") || v.rule_id.ends_with("UNKNOWN")),
            "{level:?}: {:#?}",
            describe(&result.violations.iter().collect::<Vec<_>>())
        );
    }
}

/// Deadline mode dates the key exchange as it dates X25519 anywhere else:
/// IR 8547 deprecates it after 2030.
#[test]
fn deadline_mode_dates_the_wireguard_key_exchange() {
    let sbom = cbom(r#"{"type": "wireguard"}"#, &[]);
    let pqc = checker(ComplianceLevel::NistPqc)
        .with_pqc_mode(PqcMode::Deadline)
        .check(&sbom);
    let findings = on_protocol(&pqc);
    let [finding] = findings.as_slice() else {
        panic!("one finding expected: {:#?}", describe(&findings));
    };
    assert_eq!(finding.rule_id, "SBOM-PQC-PROTO-002");
    assert_eq!(
        finding.severity,
        ViolationSeverity::Info,
        "{}",
        finding.message
    );
    assert!(finding.deadline.is_some(), "{}", finding.message);
}

/// What the CBOM states comes first: a WireGuard protocol that references
/// its algorithms is judged by those, once.
#[test]
fn a_wireguard_protocol_that_names_its_algorithms_is_judged_by_them() {
    let sbom = cbom(
        r#"{"type": "wireguard", "cryptoRefArray": ["X25519", "ChaCha20-Poly1305"]}"#,
        &["X25519", "ChaCha20-Poly1305"],
    );
    for (level, rule) in [
        (ComplianceLevel::NistPqc, "SBOM-PQC-PROTO-002"),
        (ComplianceLevel::Cnsa2, "SBOM-CNSA2-PROTO-002"),
    ] {
        let result = checker(level).check(&sbom);
        let findings = on_protocol(&result);
        let [finding] = findings.as_slice() else {
            panic!(
                "{level:?}: one finding expected: {:#?}",
                describe(&findings)
            );
        };
        assert_eq!(finding.rule_id, rule);
        assert_eq!(finding.finding_detail.as_deref(), Some("crypto-refs"));
    }
}

/// Only a protocol with no cipher agility has a fixed suite: SSH and IPsec
/// negotiate theirs, so one that names nothing still cannot be verified.
#[test]
fn a_protocol_that_negotiates_its_algorithms_has_no_fixed_suite() {
    for properties in [
        r#"{"type": "ssh", "version": "2"}"#,
        r#"{"type": "ipsec"}"#,
        r#"{"type": "quic"}"#,
    ] {
        let sbom = cbom(properties, &[]);
        for (level, rule) in [
            (ComplianceLevel::NistPqc, "SBOM-PQC-PROTO-UNKNOWN"),
            (ComplianceLevel::Cnsa2, "SBOM-CNSA2-PROTO-UNKNOWN"),
        ] {
            let result = checker(level).check(&sbom);
            let findings = on_protocol(&result);
            assert!(
                findings.iter().any(|v| v.rule_id == rule),
                "{properties} {level:?}: {:#?}",
                describe(&findings)
            );
        }
    }
}
