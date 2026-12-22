//! ECB under the two crypto standards. The document that disallows ECB for
//! encryption, SP 800-131A Rev. 3, is a draft (initial public draft,
//! 2024-10-21); Rev. 2, which is in force, does not disallow it. Both checks
//! therefore report the mode as a warning, name the draft as the source, and
//! say which mode to use instead.

use crate::clock::checker;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parse_sbom_str;
use sbom_tools::quality::{ComplianceLevel, PqcMode, Violation, ViolationSeverity};

/// A CBOM whose one asset is AES-256 in ECB mode: nothing else in it is a
/// finding.
fn aes_256_ecb() -> NormalizedSbom {
    parse_sbom_str(
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"timestamp": "2026-10-01T00:00:00Z"},
            "components": [{
                "type": "cryptographic-asset", "bom-ref": "aes", "name": "AES-256-ECB",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
                    "primitive": "block-cipher", "parameterSetIdentifier": "256",
                    "mode": "ecb", "nistQuantumSecurityLevel": 5}}}]}"#,
    )
    .expect("the CBOM parses")
}

/// The one finding on the ECB asset, and whether the CBOM is compliant.
fn judged(level: ComplianceLevel, mode: PqcMode) -> (Violation, bool) {
    let result = checker(level).with_pqc_mode(mode).check(&aes_256_ecb());
    let on_asset: Vec<&Violation> = result
        .violations
        .iter()
        .filter(|v| v.element.as_deref() == Some("AES-256-ECB"))
        .collect();
    let [finding] = on_asset.as_slice() else {
        panic!("{level:?} {mode:?}: one finding expected: {on_asset:#?}");
    };
    ((*finding).clone(), result.is_compliant)
}

#[test]
fn ecb_alone_fails_neither_standard_in_either_mode() {
    for (level, rule) in [
        (ComplianceLevel::NistPqc, "SBOM-PQC-008"),
        (ComplianceLevel::Cnsa2, "SBOM-CNSA2-ALG-009"),
    ] {
        for mode in [PqcMode::Readiness, PqcMode::Deadline] {
            let (finding, compliant) = judged(level, mode);
            assert_eq!(finding.rule_id, rule, "{mode:?}");
            assert_eq!(
                finding.severity,
                ViolationSeverity::Warning,
                "{level:?} {mode:?}: {}",
                finding.message
            );
            assert!(compliant, "{level:?} {mode:?}: a warning fails nothing");
            assert!(
                finding.message.contains("draft of SP 800-131A Rev. 3"),
                "the message says what it rests on: {}",
                finding.message
            );
        }
    }
}

/// The finding cited SP 800-131A Rev. 2, which does not disallow ECB, and
/// its fix was to adopt ML-KEM and ML-DSA.
#[test]
fn the_pqc_finding_cites_the_draft_and_says_which_mode_to_use() {
    let (finding, _) = judged(ComplianceLevel::NistPqc, PqcMode::Readiness);

    let cited: Vec<&str> = finding
        .standard_refs
        .iter()
        .map(|r| r.id.as_ref())
        .collect();
    assert_eq!(cited, ["SP 800-131A Rev. 3 (draft)"]);

    let fix = finding.remediation.as_deref().expect("a fix");
    assert!(fix.contains("AES-256-GCM"), "{fix}");
    assert!(
        !fix.contains("ML-KEM"),
        "no key exchange is at fault: {fix}"
    );
}
