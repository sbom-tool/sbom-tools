//! Registry-driven per-rule matrix for `ComplianceLevel::BsiTr03183_2`
//! (BSI TR-03183-2 v2.1.0). The Error-level §5.2.1 timestamp (5-2) and
//! §5.2.2 dependency (5-5) rules were previously never asserted.
//!
//! The universe is every registered `SBOM-BSI-TR-03183-2-*` rule but the
//! fallback, which `run_matrix` requires to be the level's rule list
//! (`rules_for_level`): a BSI rule added to the registry cannot land
//! without a row here. Every id gets a firing fixture
//! and a silent fixture (rendered in each of the four encodings and run
//! through the real parser), or an explicit skip-with-reason. §4 admits SPDX
//! from 3.0.1 only, so every SPDX 2.3 rendering also fails SBOM-BSI-TR-03183-2-4.

#[path = "common/rule_matrix.rs"]
mod rule_matrix;

use rule_matrix::{
    ComponentFixture, Encoding, IMPLAUSIBLE_SHA512_DIGESTS, Outcome, RuleEntry, SHA256_FILLER,
    SHA512_FILLER, SPDX_VERSION_CASE, SPDX3_AGENT_EMAILS_NOT_READ, SPDX23_HAS_NO_COMPLETENESS,
    SPDX23_HAS_NO_VULNERABILITIES, SbomFixture, UNPARSEABLE_TIMESTAMP, assert_no_violations_in,
    run_matrix,
};
use sbom_tools::quality::{
    ComplianceLevel, ViolationSeverity as Sev, all_rule_ids, generic_rule_id_for_level,
};

const LEVEL: ComplianceLevel = ComplianceLevel::BsiTr03183_2;

/// The registered BSI rules but the fallback rule, which no check emits.
fn bsi_universe() -> Vec<&'static str> {
    all_rule_ids()
        .iter()
        .copied()
        .filter(|id| {
            id.starts_with("SBOM-BSI-TR-03183-2-") && *id != generic_rule_id_for_level(LEVEL)
        })
        .collect()
}

/// A component carrying every §5.2.2 / §5.2.4 field: name, version, SPDX
/// licence, creator (supplier), a SHA-512 hash, and a PURL.
fn comp(name: &str) -> ComponentFixture {
    let mut c = ComponentFixture::conforming(name);
    // The hash of the deployable component (§5.2.2), where §8.2 maps it:
    // on the distribution reference in CycloneDX, on the
    // hasDistributionArtifact file in SPDX 3 (rendered from the same
    // reference), on the package in SPDX 2.3 (which the TR does not map).
    c.hashes = vec![("SHA-512".to_string(), SHA512_FILLER.to_string())];
    c.hashed_external_refs = vec![distribution(name, "SHA-512", SHA512_FILLER)];
    c.licenses = vec!["Apache-2.0".to_string()];
    c
}

/// A distribution reference of `name` that carries one hash.
fn distribution(name: &str, alg: &str, value: &str) -> (String, String, Vec<(String, String)>) {
    (
        "distribution".to_string(),
        format!("https://downloads.acme.example/{name}-1.0.0.tar.gz"),
        vec![(alg.to_string(), value.to_string())],
    )
}

/// The hashes of `libalpha`, on the component and on no reference: the
/// hash rules read them in every encoding.
fn component_hashes(s: &mut SbomFixture, hashes: Vec<(String, String)>) {
    let c = s.component_mut("libalpha");
    c.hashes = hashes;
    c.hashed_external_refs.clear();
}

/// A fixture that satisfies every TR-03183-2 element the engine checks:
/// CycloneDX 1.6 (§4), a Person creator with an email and a timestamp
/// (§5.2.1), fully attributed components with dependencies and a declared
/// complete enumeration (§5.2.2), PURLs (§5.2.4), and no vulnerability data
/// (§3.1).
fn base() -> SbomFixture {
    SbomFixture {
        spec_version: "1.6".to_string(),
        timestamp: Some("2026-01-15T10:00:00Z".to_string()),
        serial_number: Some("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_string()),
        tools: vec![("acme-sbom-tool".to_string(), "1.0.0".to_string())],
        authors: vec![(
            "Dana Author".to_string(),
            Some("dana@acme.example".to_string()),
        )],
        components: vec![comp("libalpha"), comp("libbeta")],
        dependencies: vec![("ref-libalpha".to_string(), vec!["ref-libbeta".to_string()])],
        completeness: Some("complete".to_string()),
        ..SbomFixture::default()
    }
}

fn broken(mutate: impl FnOnce(&mut SbomFixture)) -> SbomFixture {
    let mut fixture = base();
    mutate(&mut fixture);
    fixture
}

/// The conforming BSI fixture must pass with a clean verdict, in CycloneDX:
/// SPDX 2.3 is no eligible format and cannot declare completeness, and the
/// SPDX 3 parser reads no creator email (the §4, §5.2.2 completeness and
/// §5.2.1 contact rows).
#[test]
fn bsi_conforming_fixture_is_compliant_with_zero_violations() {
    assert_no_violations_in(LEVEL, &base(), Encoding::CYCLONEDX);
}

#[test]
fn bsi_rule_matrix_is_exhaustive_with_firing_and_silent_cases() {
    let entries = vec![
        // §4: CycloneDX >= 1.6 or SPDX >= 3.0.1 for newly generated SBOMs
        // (the §7 grace for CycloneDX 1.5 / SPDX 2.2.1 ended 2026-02-20).
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-4",
            Sev::Error,
            broken(|s| s.spec_version = "1.5".to_string()),
            base(),
        )
        .with_firing(
            "SPDX 3.0 predates the eligible 3.0.1",
            Sev::Error,
            broken(|s| s.spdx_version = Some("3.0".to_string())),
        )
        .case_only(
            "firing",
            Encoding::ALL_BUT_SPDX3,
            "the case is about the CycloneDX 1.6 floor, which an SPDX 3.0.1 rendering does not \
             meet or miss (an SPDX 2.3 rendering fails the SPDX floor, as the silent case shows)",
        )
        .case_only(
            "SPDX 3.0 predates the eligible 3.0.1",
            Encoding::SPDX,
            SPDX_VERSION_CASE,
        )
        .case_differs(
            "silent",
            &[Encoding::Spdx23Json],
            Outcome::Fires(Sev::Error),
            "§4 admits SPDX from 3.0.1 only, so an SPDX 2.3 document is no eligible format",
        ),
        // §5.2.1: tools do not satisfy "Creator of the SBOM" — a tools-only
        // document has no creator in the TR's sense.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-1",
            Sev::Error,
            broken(|s| s.authors.clear()),
            base(),
        ),
        // A creator is present but carries neither an email nor a URL, or
        // only one that reaches nobody (as in every contact check).
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-1-CONTACT",
            Sev::Warning,
            broken(|s| s.authors = vec![("Dana Author".to_string(), None)]),
            base(),
        )
        .with_firing(
            "the creator's email is a placeholder",
            Sev::Warning,
            broken(|s| s.authors = vec![("Dana Author".to_string(), Some("n/a".to_string()))]),
        )
        .with_firing(
            "the creator's email is at a documentation domain",
            Sev::Warning,
            broken(|s| {
                s.authors = vec![(
                    "Dana Author".to_string(),
                    Some("dana@example.org".to_string()),
                )];
            }),
        )
        .case_only(
            "silent",
            Encoding::ALL_BUT_SPDX3,
            SPDX3_AGENT_EMAILS_NOT_READ,
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-2",
            Sev::Error,
            broken(|s| s.timestamp = None),
            base(),
        )
        .with_firing(
            "unparseable timestamp",
            Sev::Error,
            broken(|s| s.timestamp = Some(UNPARSEABLE_TIMESTAMP.to_string())),
        ),
        // "unknown" without a corroborating PURL name segment is no name.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-3",
            Sev::Error,
            broken(|s| s.component_mut("libalpha").name = "unknown".to_string()),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-VERSION",
            Sev::Error,
            broken(|s| s.component_mut("libalpha").version = None),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-INVENTORY",
            Sev::Error,
            broken(|s| {
                s.components.clear();
                s.dependencies.clear();
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-LICENSE",
            Sev::Error,
            broken(|s| s.component_mut("libalpha").licenses.clear()),
            base(),
        ),
        // §6.1: a licence that is not an SPDX identifier or expression.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-LICENSE-SPDX",
            Sev::Warning,
            broken(|s| {
                s.component_mut("libalpha").licenses = vec!["Acme-Proprietary-1.0".to_string()];
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-CREATOR",
            Sev::Warning,
            broken(|s| s.component_mut("libalpha").supplier = None),
            base(),
        ),
        // §5.2.2 names the algorithm: a SHA-256 hash alone does not satisfy
        // the field.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-4",
            Sev::Error,
            broken(|s| {
                component_hashes(s, vec![("SHA-256".to_string(), SHA256_FILLER.to_string())]);
            }),
            base(),
        )
        // The distribution is where CycloneDX and SPDX 3 carry the field
        // (§8.2): a SHA-256 there fails it, whatever the component carries.
        .with_firing(
            "SHA-256 on the distribution reference",
            Sev::Error,
            broken(|s| {
                s.component_mut("libalpha").hashed_external_refs =
                    vec![distribution("libalpha", "SHA-256", SHA256_FILLER)];
            }),
        )
        .case_only(
            "SHA-256 on the distribution reference",
            Encoding::ALL_BUT_SPDX23,
            "the SPDX 2.3 rendering carries no hash on a reference, and reads the package's \
             SHA-512",
        )
        // The SHA-512 must be a plausible digest: an empty, non-hex or
        // wrong-length value is a present field that fails, not an
        // omission (§3.2.1).
        .with_implausible_digests(Sev::Error, &IMPLAUSIBLE_SHA512_DIGESTS, |alg, value| {
            broken(|s| component_hashes(s, vec![(alg.to_string(), value.to_string())]))
        }),
        // No hash at all is a Warning (§3.2.1 allows omission when the
        // information cannot exist for the component).
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-4-MISSING",
            Sev::Warning,
            broken(|s| component_hashes(s, Vec::new())),
            base(),
        ),
        // §8.2: a SHA-512 on the component and none on a distribution
        // reference is a Warning that names the place.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-4-LOCATION",
            Sev::Warning,
            broken(|s| s.component_mut("libalpha").hashed_external_refs.clear()),
            base(),
        )
        .only(
            Encoding::ALL_BUT_SPDX23,
            "the rule is about where the formats §8.2 maps carry the field; the SPDX 2.3 \
             rendering reads the package's hash",
        ),
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-5",
            Sev::Error,
            // The rule reads "no relationship at all": the SPDX 3
            // rendering states a distribution reference's hash as a
            // hasDistributionArtifact relationship, so those go too.
            broken(|s| {
                s.dependencies.clear();
                for c in &mut s.components {
                    c.hashed_external_refs.clear();
                }
            }),
            base(),
        ),
        // Completeness of the dependency enumeration: undeclared and
        // declared-not-specified both warn; "complete" satisfies.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-5-COMPLETENESS",
            Sev::Warning,
            broken(|s| s.completeness = None),
            base(),
        )
        .with_firing(
            "compositions aggregate not_specified",
            Sev::Warning,
            broken(|s| s.completeness = Some("not_specified".to_string())),
        )
        .case_differs(
            "silent",
            &[Encoding::Spdx23Json],
            Outcome::Fires(Sev::Warning),
            SPDX23_HAS_NO_COMPLETENESS,
        ),
        // §5.2.4 additional tier: identifiers MUST be given when they exist,
        // which the document cannot prove — a Warning.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-5-2-4",
            Sev::Warning,
            broken(|s| s.component_mut("libalpha").purl = None),
            base(),
        ),
        // §3.1: an SBOM must not carry vulnerability information.
        RuleEntry::tested(
            "SBOM-BSI-TR-03183-2-3-1",
            Sev::Warning,
            broken(|s| {
                s.vulnerabilities = vec![(
                    "CVE-2026-0001".to_string(),
                    "high".to_string(),
                    "ref-libalpha".to_string(),
                )];
            }),
            base(),
        )
        .case_only(
            "firing",
            Encoding::ALL_BUT_SPDX23,
            SPDX23_HAS_NO_VULNERABILITIES,
        ),
    ];

    run_matrix(LEVEL, &bsi_universe(), &entries);
}
