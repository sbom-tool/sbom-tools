//! Registry-driven per-rule matrix for `ComplianceLevel::Fsct` — the CISA
//! "Framing Software Component Transparency" (3rd ed., 2024)
//! attribute-maturity profile.
//!
//! Every rule id in `FSCT_SARIF_RULE_IDS` gets a firing fixture and a silent
//! fixture (rendered in each of the four encodings and run through the real
//! parser), or an explicit skip-with-reason; exhaustiveness is enforced
//! against the registry slice. The tier→severity pinning (Minimum Expected →
//! Error, Recommended Practice → Warning, Aspirational Goal → Info) is
//! asserted against the registry defaults — no entry departs from them.
//!
//! Four rules are evidence-gated to one format family (see the profile's
//! module docs): SBOM-TYPE and SIGNATURE read CycloneDX only, DYNAMIC-DEPS
//! and LICENSE-CONCLUDED SPDX only. Their rows assert the gate in the other
//! encodings; the raw-JSON and SPDX tag-value tests below pin the same pairs
//! on whole documents.

use crate::rule_matrix::clock::checker;
use crate::rule_matrix::{
    ComponentFixture, Encoding, IMPLAUSIBLE_SHA256_DIGESTS, MD5_FILLER, Outcome, RuleEntry,
    SHA256_FILLER, SPDX23_HAS_NO_COMPLETENESS, SbomFixture, UNPARSEABLE_TIMESTAMP, run_matrix,
};
use sbom_tools::parsers::parse_sbom_str;
use sbom_tools::quality::{
    ComplianceLevel, ComplianceResult, FSCT_SARIF_RULE_IDS, ViolationSeverity as Sev,
};
use std::collections::BTreeMap;

const LEVEL: ComplianceLevel = ComplianceLevel::Fsct;

/// The conforming core: person author with email, versioned generation
/// tool, timestamp, JSF signature, primary component wired to a depth-2
/// dependency chain, and components carrying version + PURL + supplier +
/// SHA-256 hash + license.
///
/// NOT fully conforming — it carries no copyright, a single identifier kind
/// and no lifecycle, and leaves the relationship completeness undeclared (a
/// declaration counts as direct-dependency evidence and would mask
/// SBOM-FSCT-DIRECT-DEPS), so
/// `SBOM-FSCT-{COPYRIGHT-*,IDENTIFIER-MULTI,SBOM-TYPE,COMPLETENESS}` fire on
/// every fixture built from it (all inside the declared universe); the rows
/// of those rules add what silences them, and the fully conforming document
/// lives in `conforming_doc()` below.
fn base() -> SbomFixture {
    let mut app = ComponentFixture::conforming("acme-app");
    app.licenses = vec!["Apache-2.0".to_string()];
    let mut liba = ComponentFixture::conforming("liba");
    liba.licenses = vec!["MIT".to_string()];
    let mut libb = ComponentFixture::conforming("libb");
    libb.licenses = vec!["MIT".to_string()];
    SbomFixture {
        spec_version: "1.6".to_string(),
        timestamp: Some("2026-01-15T10:00:00Z".to_string()),
        serial_number: Some("urn:uuid:11111111-2222-3333-4444-555555555555".to_string()),
        tools: vec![("acme-sbomgen".to_string(), "3.1.4".to_string())],
        authors: vec![(
            "Dana Producer".to_string(),
            Some("dana@acme.example".to_string()),
        )],
        manufacturer: None,
        primary: Some(app),
        components: vec![liba, libb],
        dependencies: vec![
            ("ref-acme-app".to_string(), vec!["ref-liba".to_string()]),
            ("ref-liba".to_string(), vec!["ref-libb".to_string()]),
        ],
        vulnerabilities: Vec::new(),
        signature: Some(("ES256".to_string(), "c2lnbmF0dXJlLXZhbHVl".to_string())),
        ..SbomFixture::default()
    }
}

fn broken(mutate: impl FnOnce(&mut SbomFixture)) -> SbomFixture {
    let mut fixture = base();
    mutate(&mut fixture);
    fixture
}

/// No primary and no components at all: the per-component aggregates
/// (identifier multiplicity, copyright coverage) have nothing to count, so
/// they stay silent while staying inside the declared universe.
fn empty_inventory() -> SbomFixture {
    broken(|s| {
        s.primary = None;
        s.components.clear();
        s.dependencies.clear();
    })
}

/// Primary removed (components stay wired among themselves): the
/// primary-scoped checks have no subject and stay silent —
/// `SBOM-FSCT-PRIMARY` fires instead.
fn no_primary() -> SbomFixture {
    broken(|s| {
        s.primary = None;
        s.dependencies = vec![("ref-liba".to_string(), vec!["ref-libb".to_string()])];
    })
}

/// Give the primary and every component a copyright notice.
fn copyright_everywhere(s: &mut SbomFixture) {
    for c in s.primary.iter_mut().chain(&mut s.components) {
        c.copyright = Some("Copyright (c) 2026 Acme Components Ltd".to_string());
    }
}

/// The CycloneDX-only evidence gate (SBOM Type).
const CYCLONEDX_GATED: &str = "FSCT reads this attribute from CycloneDX only (its documented \
     evidence gate): the SPDX parsers record no lifecycle phase";
/// The signature gate: SPDX 2.x cannot carry an in-document signature.
const SPDX23_HAS_NO_SIGNATURE: &str = "SPDX 2.3 has no in-document signature field, so FSCT, \
     like CISA 2026, asks no SPDX 2.x document for one (CycloneDX and SPDX 3 are asked)";
/// The SPDX-only evidence gate (dynamic links).
const SPDX_GATED: &str = "FSCT reads this evidence from SPDX only (its documented evidence \
     gate): a CycloneDX document can carry no dynamic link";

#[test]
fn fsct_rule_matrix_is_exhaustive_with_firing_and_silent_cases() {
    let entries = vec![
        // ── Minimum Expected (Error) + its Recommended companions, in
        //    registry-slice order ─────────────────────────────────────────
        RuleEntry::tested(
            "SBOM-FSCT-AUTHOR",
            Sev::Error,
            broken(|s| s.authors.clear()),
            base(),
        ),
        // §2.2.1.1 Recommended has two sites sharing the id: no tool at
        // all, and tools without a discernible version.
        RuleEntry::tested(
            "SBOM-FSCT-AUTHOR-TOOL",
            Sev::Warning,
            broken(|s| s.tools.clear()),
            base(),
        )
        .with_firing(
            "tool identified without a version",
            Sev::Warning,
            broken(|s| s.tools = vec![("acme-sbomgen".to_string(), String::new())]),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-TIMESTAMP",
            Sev::Error,
            broken(|s| s.timestamp = None),
            base(),
        )
        .with_firing(
            "unparseable timestamp",
            Sev::Error,
            broken(|s| s.timestamp = Some(UNPARSEABLE_TIMESTAMP.to_string())),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-SBOM-TYPE",
            Sev::Info,
            base(),
            broken(|s| s.lifecycles = vec!["build".to_string()]),
        )
        .case_differs("firing", Encoding::SPDX, Outcome::Silent, CYCLONEDX_GATED),
        RuleEntry::tested("SBOM-FSCT-PRIMARY", Sev::Error, no_primary(), base()),
        RuleEntry::tested(
            "SBOM-FSCT-DIRECT-DEPS",
            Sev::Error,
            broken(|s| s.dependencies.clear()),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-TRANSITIVE-DEPS",
            Sev::Warning,
            broken(|s| {
                s.dependencies = vec![("ref-acme-app".to_string(), vec!["ref-liba".to_string()])];
            }),
            base(),
        ),
        // The positive signal is a DYNAMIC_LINK (or RUNTIME_DEPENDENCY_OF,
        // PROVIDED_DEPENDENCY_OF) relationship.
        RuleEntry::tested(
            "SBOM-FSCT-DYNAMIC-DEPS",
            Sev::Info,
            base(),
            broken(|s| {
                s.dynamic_links = vec![("ref-acme-app".to_string(), "ref-libb".to_string())];
            }),
        )
        .case_differs("firing", Encoding::CYCLONEDX, Outcome::Silent, SPDX_GATED),
        RuleEntry::tested(
            "SBOM-FSCT-COMPONENT-NAME",
            Sev::Error,
            broken(|s| s.component_mut("liba").name = "NOASSERTION".to_string()),
            base(),
        ),
        // Silent case proves the §2.2.2.2 documented fallback: no version
        // but an author-provided hash passes.
        RuleEntry::tested(
            "SBOM-FSCT-VERSION",
            Sev::Error,
            broken(|s| {
                let liba = s.component_mut("liba");
                liba.version = None;
                liba.hashes.clear();
            }),
            broken(|s| s.component_mut("liba").version = None),
        ),
        // Silent case proves the §2.2.2.3 letter: an explicit 'unknown'
        // declaration satisfies (silent absence does not).
        RuleEntry::tested(
            "SBOM-FSCT-SUPPLIER",
            Sev::Error,
            broken(|s| s.component_mut("liba").supplier = None),
            broken(|s| s.component_mut("liba").supplier = Some("unknown".to_string())),
        ),
        // Silent case proves the hash-as-intrinsic-identifier acceptance.
        RuleEntry::tested(
            "SBOM-FSCT-IDENTIFIER",
            Sev::Error,
            broken(|s| {
                let liba = s.component_mut("liba");
                liba.purl = None;
                liba.hashes.clear();
            }),
            broken(|s| s.component_mut("liba").purl = None),
        ),
        // The base components are PURL-only (< 2 identifier kinds), so the
        // base fixture fires; a second kind (a CPE) on every component, or
        // an empty inventory, is silent.
        RuleEntry::tested(
            "SBOM-FSCT-IDENTIFIER-MULTI",
            Sev::Warning,
            base(),
            empty_inventory(),
        )
        .with_silent(
            "PURL and CPE on every component",
            broken(|s| {
                for c in s.primary.iter_mut().chain(&mut s.components) {
                    c.cpe = Some(format!("cpe:2.3:a:acme:{}:1.2.3:*:*:*:*:*:*:*", c.name));
                }
            }),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-HASH",
            Sev::Error,
            broken(|s| s.component_mut("liba").hashes.clear()),
            base(),
        )
        // Only plausible digests count.
        .with_implausible_digests(Sev::Error, &IMPLAUSIBLE_SHA256_DIGESTS, |alg, value| {
            broken(|s| {
                s.component_mut("liba").hashes = vec![(alg.to_string(), value.to_string())];
            })
        }),
        // §2.2.2.5 Recommended has two sites sharing the id: hashless
        // primary, and components hashed only below SHA-256/SHA-2.
        RuleEntry::tested(
            "SBOM-FSCT-HASH-PRIMARY-SHA2",
            Sev::Warning,
            broken(|s| {
                s.primary
                    .as_mut()
                    .expect("base fixture has a primary")
                    .hashes
                    .clear();
            }),
            base(),
        )
        .with_firing(
            "weak-only (MD5) hashes",
            Sev::Warning,
            broken(|s| {
                s.component_mut("liba").hashes = vec![("MD5".to_string(), MD5_FILLER.to_string())];
            }),
        )
        // A primary whose only hash is no plausible digest has none.
        .with_firing(
            "primary hashed only with an empty SHA-256 digest",
            Sev::Warning,
            broken(|s| {
                s.primary
                    .as_mut()
                    .expect("base fixture has a primary")
                    .hashes = vec![("SHA-256".to_string(), String::new())];
            }),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-RELATIONSHIP",
            Sev::Error,
            broken(|s| {
                s.dependencies = vec![("ref-liba".to_string(), vec!["ref-libb".to_string()])];
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-RELATIONSHIP-ALL",
            Sev::Warning,
            broken(|s| {
                let mut stray = ComponentFixture::conforming("stray");
                stray.licenses = vec!["MIT".to_string()];
                s.components.push(stray);
            }),
            base(),
        ),
        // The base leaves the aggregate undeclared (see base()); a
        // not_specified aggregate is no assertion either, a complete one is.
        // Unlike CISA 2026, FSCT asks SPDX 2.x for a declaration too.
        RuleEntry::tested(
            "SBOM-FSCT-COMPLETENESS",
            Sev::Warning,
            base(),
            broken(|s| s.completeness = Some("complete".to_string())),
        )
        .with_firing(
            "aggregate not_specified",
            Sev::Warning,
            broken(|s| s.completeness = Some("not_specified".to_string())),
        )
        .case_differs(
            "silent",
            &[Encoding::Spdx23Json],
            Outcome::Fires(Sev::Warning),
            SPDX23_HAS_NO_COMPLETENESS,
        ),
        RuleEntry::tested(
            "SBOM-FSCT-LICENSE-PRIMARY",
            Sev::Error,
            broken(|s| {
                s.primary
                    .as_mut()
                    .expect("base fixture has a primary")
                    .licenses
                    .clear();
            }),
            base(),
        ),
        // 1/3 licensed (33%) is below the 50% profile-policy floor; the
        // LICENSE-ALL Info firing below stays above it (2/3) so the two
        // tiers separate cleanly.
        RuleEntry::tested(
            "SBOM-FSCT-LICENSE-COVERAGE",
            Sev::Warning,
            broken(|s| {
                s.component_mut("liba").licenses.clear();
                s.component_mut("libb").licenses.clear();
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-LICENSE-ALL",
            Sev::Info,
            broken(|s| s.component_mut("liba").licenses.clear()),
            base(),
        ),
        // The concluded-license prong of §2.2.2.7: a concluded licence on
        // any package is the attestation.
        RuleEntry::tested(
            "SBOM-FSCT-LICENSE-CONCLUDED",
            Sev::Info,
            base(),
            broken(|s| s.component_mut("liba").concluded_license = Some("MIT".to_string())),
        ),
        // The base carries no copyright, so it fires; the silent states are
        // a copyright notice, no primary, or an empty inventory.
        RuleEntry::tested(
            "SBOM-FSCT-COPYRIGHT-PRIMARY",
            Sev::Error,
            base(),
            no_primary(),
        )
        .with_silent(
            "copyright on the primary component",
            broken(|s| {
                s.primary_mut().copyright =
                    Some("Copyright (c) 2026 Acme Components Ltd".to_string());
            }),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-COPYRIGHT-COVERAGE",
            Sev::Warning,
            base(),
            empty_inventory(),
        )
        .with_silent("copyright on every component", broken(copyright_everywhere)),
        RuleEntry::tested(
            "SBOM-FSCT-COPYRIGHT-ALL",
            Sev::Info,
            base(),
            empty_inventory(),
        )
        .with_silent("copyright on every component", broken(copyright_everywhere)),
        // Ambiguous placeholders fire §2.3.1 while the per-attribute rules
        // stay silent (the attribute counts as populated for their letter).
        RuleEntry::tested(
            "SBOM-FSCT-NOASSERTION",
            Sev::Error,
            broken(|s| s.component_mut("liba").supplier = Some("TBD".to_string())),
            base(),
        )
        .with_firing(
            "ambiguous version placeholder",
            Sev::Error,
            broken(|s| s.component_mut("liba").version = Some("N/A".to_string())),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-UPSTREAM-SBOM",
            Sev::Warning,
            broken(|s| {
                s.dependencies = vec![(
                    "ref-acme-app".to_string(),
                    vec!["ref-liba".to_string(), "ref-libb".to_string()],
                )];
            }),
            base(),
        ),
        RuleEntry::tested(
            "SBOM-FSCT-SIGNATURE",
            Sev::Info,
            broken(|s| s.signature = None),
            base(),
        )
        .with_firing(
            "signature without a value",
            Sev::Info,
            broken(|s| s.signature = Some(("ES256".to_string(), String::new()))),
        )
        .case_differs(
            "firing",
            &[Encoding::Spdx23Json],
            Outcome::Silent,
            SPDX23_HAS_NO_SIGNATURE,
        )
        .case_differs(
            "signature without a value",
            &[Encoding::Spdx23Json],
            Outcome::Silent,
            SPDX23_HAS_NO_SIGNATURE,
        ),
    ];

    run_matrix(LEVEL, FSCT_SARIF_RULE_IDS, &entries);
}

// ════════════════════════════════════════════════════════════════════════
// Raw-JSON fixtures: the fully conforming document (all three tiers
// satisfied) and the minimum-only document (Minimum tier satisfied, every
// reachable Recommended/Aspirational rule firing).
// ════════════════════════════════════════════════════════════════════════

/// A CycloneDX 1.6 component that satisfies all three FSCT tiers: name,
/// version, PURL + CPE (two identifier kinds), supplier, SHA-256 hash,
/// license, and copyright.
fn conforming_component(name: &str, license: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "library",
        "bom-ref": format!("ref-{name}"),
        "name": name,
        "version": "1.2.3",
        "purl": format!("pkg:npm/{name}@1.2.3"),
        "cpe": format!("cpe:2.3:a:acme:{name}:1.2.3:*:*:*:*:*:*:*"),
        "supplier": { "name": "Acme Components Ltd" },
        "copyright": "Copyright (c) 2026 Acme Components Ltd",
        "hashes": [{ "alg": "SHA-256", "content": SHA256_FILLER }],
        "licenses": [{ "license": { "id": license } }],
    })
}

/// `component` with one more licence, acknowledged as concluded
/// (CycloneDX 1.6+): the concluded-licence attestation of §2.2.2.7.
fn concluded(mut component: serde_json::Value, license: &str) -> serde_json::Value {
    component["licenses"]
        .as_array_mut()
        .expect("the component has licenses")
        .push(serde_json::json!({
            "license": { "id": license, "acknowledgement": "concluded" }
        }));
    component
}

/// A CycloneDX 1.6 document that satisfies all three maturity tiers:
/// person author + versioned tool, timestamp, lifecycle (SBOM Type),
/// signature, completeness declaration, a primary wired to a depth-2
/// dependency chain, and fully attributed components (two identifier
/// kinds, SHA-256 hashes, licenses, one of them concluded, copyright).
fn conforming_doc() -> serde_json::Value {
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "timestamp": "2026-01-15T10:00:00Z",
            "lifecycles": [{ "phase": "build" }],
            "tools": [{ "name": "acme-sbomgen", "version": "3.1.4" }],
            "authors": [{ "name": "Dana Producer", "email": "dana@acme.example" }],
            "component": conforming_component("acme-app", "Apache-2.0"),
        },
        "components": [
            concluded(conforming_component("liba", "MIT"), "MIT"),
            conforming_component("libb", "MIT"),
        ],
        "dependencies": [
            { "ref": "ref-acme-app", "dependsOn": ["ref-liba"] },
            { "ref": "ref-liba", "dependsOn": ["ref-libb"] },
            { "ref": "ref-libb", "dependsOn": [] },
        ],
        "compositions": [{ "aggregate": "complete" }],
        "signature": { "algorithm": "ES256", "value": "c2lnbmF0dXJlLXZhbHVl" },
    })
}

fn check_doc(doc: &serde_json::Value) -> ComplianceResult {
    let json = serde_json::to_string_pretty(doc).expect("fixture JSON must serialize");
    let sbom = parse_sbom_str(&json)
        .unwrap_or_else(|e| panic!("fixture must parse as CycloneDX: {e}\n{json}"));
    checker(LEVEL).check(&sbom)
}

fn render(result: &ComplianceResult) -> String {
    result
        .violations
        .iter()
        .map(|v| {
            format!(
                "  [{}] {} : {}",
                v.severity.name(),
                v.sarif_rule_id(),
                v.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The fully conforming CycloneDX document passes all three tiers with zero
/// violations of any severity — a checker that always errored (or an
/// aspirational rule firing on satisfied evidence) would fail here.
#[test]
fn fsct_fully_conforming_fixture_is_compliant_with_zero_violations() {
    let result = check_doc(&conforming_doc());
    assert!(
        result.violations.is_empty() && result.is_compliant,
        "[Fsct] fully conforming fixture must pass with zero violations; got \
         is_compliant={}:\n{}",
        result.is_compliant,
        render(&result)
    );
}

/// A document satisfying ONLY the Minimum Expected tier: person author but
/// no tool, PURL-only identifiers, MD5-only hashes, licenses/copyright on
/// the primary only, a single-level dependency graph with an orphan, no
/// lifecycle/compositions/signature.
fn minimum_only_doc() -> serde_json::Value {
    // Weakened component: PURL only (one identifier kind), MD5 hash only
    // (satisfies the Minimum hash tier), no license, no copyright.
    let weak = |name: &str| {
        serde_json::json!({
            "type": "library",
            "bom-ref": format!("ref-{name}"),
            "name": name,
            "version": "1.2.3",
            "purl": format!("pkg:npm/{name}@1.2.3"),
            "supplier": { "name": "Acme Components Ltd" },
            "hashes": [{ "alg": "MD5", "content": MD5_FILLER }],
        })
    };
    let mut primary = weak("acme-app");
    primary["licenses"] = serde_json::json!([{ "license": { "id": "Apache-2.0" } }]);
    primary["copyright"] = serde_json::json!("Copyright (c) 2026 Acme Components Ltd");
    serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "timestamp": "2026-01-15T10:00:00Z",
            "authors": [{ "name": "Dana Producer", "email": "dana@acme.example" }],
            "component": primary,
        },
        // depa: direct dependency, no nested data; orphanb: in no edge.
        "components": [weak("depa"), weak("orphanb")],
        "dependencies": [
            { "ref": "ref-acme-app", "dependsOn": ["ref-depa"] },
        ],
    })
}

/// The minimum-only document fires EXACTLY the Recommended-tier rules as
/// Warning and the reachable Aspirational-tier rules as Info — no
/// Minimum-tier Error and nothing outside the expected set.
///
/// `SBOM-FSCT-DYNAMIC-DEPS` is the one Aspirational rule absent from the
/// expected set: its positive signal exists only in SPDX input, so the
/// readiness note is evidence-gated off CycloneDX documents (see
/// `fsct_dynamic_deps_is_spdx_gated_with_firing_and_silent_states`).
#[test]
fn fsct_minimum_only_fixture_fires_exactly_recommended_and_aspirational_rules() {
    let result = check_doc(&minimum_only_doc());

    let expected: BTreeMap<&str, Sev> = [
        ("SBOM-FSCT-AUTHOR-TOOL", Sev::Warning),
        ("SBOM-FSCT-TRANSITIVE-DEPS", Sev::Warning),
        ("SBOM-FSCT-IDENTIFIER-MULTI", Sev::Warning),
        ("SBOM-FSCT-HASH-PRIMARY-SHA2", Sev::Warning),
        ("SBOM-FSCT-RELATIONSHIP-ALL", Sev::Warning),
        ("SBOM-FSCT-COMPLETENESS", Sev::Warning),
        ("SBOM-FSCT-LICENSE-COVERAGE", Sev::Warning),
        ("SBOM-FSCT-COPYRIGHT-COVERAGE", Sev::Warning),
        ("SBOM-FSCT-UPSTREAM-SBOM", Sev::Warning),
        ("SBOM-FSCT-SBOM-TYPE", Sev::Info),
        ("SBOM-FSCT-LICENSE-ALL", Sev::Info),
        ("SBOM-FSCT-LICENSE-CONCLUDED", Sev::Info),
        ("SBOM-FSCT-COPYRIGHT-ALL", Sev::Info),
        ("SBOM-FSCT-SIGNATURE", Sev::Info),
    ]
    .into_iter()
    .collect();

    let mut fired: BTreeMap<&str, Sev> = BTreeMap::new();
    for v in &result.violations {
        let id = v.sarif_rule_id();
        if let Some(prev) = fired.insert(id, v.severity) {
            assert_eq!(
                prev,
                v.severity,
                "[Fsct] {id} fired at two different severities:\n{}",
                render(&result)
            );
        }
    }

    assert_eq!(
        fired,
        expected,
        "[Fsct] minimum-only fixture must fire exactly the Recommended rules \
         as Warning and the reachable Aspirational rules as Info \
         (left = fired, right = expected); emitted:\n{}",
        render(&result)
    );
    // The tier mapping stays honest: the fixture satisfies the Minimum
    // Expected tier, so it must remain compliant (Errors gate compliance).
    assert!(
        result.is_compliant && result.error_count == 0,
        "[Fsct] minimum-only fixture must carry no Error and stay compliant:\n{}",
        render(&result)
    );
}

// ════════════════════════════════════════════════════════════════════════
// Firing/silent pairs on whole documents for the evidence-gated rules and
// the signature and completeness pairs on the raw conforming document (the
// matrix rows cover each through the DSL as well, in every encoding).
// ════════════════════════════════════════════════════════════════════════

fn fired_severities(result: &ComplianceResult, id: &str) -> Vec<Sev> {
    result
        .violations
        .iter()
        .filter(|v| v.sarif_rule_id() == id)
        .map(|v| v.severity)
        .collect()
}

#[test]
fn fsct_sbom_type_fires_without_lifecycles_and_silences_with() {
    let mut firing = conforming_doc();
    firing["metadata"]
        .as_object_mut()
        .expect("metadata is an object")
        .remove("lifecycles");
    let result = check_doc(&firing);
    assert_eq!(
        fired_severities(&result, "SBOM-FSCT-SBOM-TYPE"),
        vec![Sev::Info],
        "[Fsct] removing metadata.lifecycles must fire SBOM-FSCT-SBOM-TYPE as \
         Info:\n{}",
        render(&result)
    );

    let silent = check_doc(&conforming_doc());
    assert!(
        fired_severities(&silent, "SBOM-FSCT-SBOM-TYPE").is_empty(),
        "[Fsct] a declared lifecycle must silence SBOM-FSCT-SBOM-TYPE:\n{}",
        render(&silent)
    );
}

#[test]
fn fsct_signature_fires_without_signature_and_silences_with() {
    let mut firing = conforming_doc();
    firing
        .as_object_mut()
        .expect("document is an object")
        .remove("signature");
    let result = check_doc(&firing);
    assert_eq!(
        fired_severities(&result, "SBOM-FSCT-SIGNATURE"),
        vec![Sev::Info],
        "[Fsct] removing the JSF signature must fire SBOM-FSCT-SIGNATURE as \
         Info:\n{}",
        render(&result)
    );

    let silent = check_doc(&conforming_doc());
    assert!(
        fired_severities(&silent, "SBOM-FSCT-SIGNATURE").is_empty(),
        "[Fsct] a structurally valid signature must silence \
         SBOM-FSCT-SIGNATURE:\n{}",
        render(&silent)
    );
}

#[test]
fn fsct_completeness_fires_without_compositions_and_silences_with() {
    let mut firing = conforming_doc();
    firing
        .as_object_mut()
        .expect("document is an object")
        .remove("compositions");
    let result = check_doc(&firing);
    assert_eq!(
        fired_severities(&result, "SBOM-FSCT-COMPLETENESS"),
        vec![Sev::Warning],
        "[Fsct] removing compositions must fire SBOM-FSCT-COMPLETENESS as \
         Warning:\n{}",
        render(&result)
    );

    let silent = check_doc(&conforming_doc());
    assert!(
        fired_severities(&silent, "SBOM-FSCT-COMPLETENESS").is_empty(),
        "[Fsct] a declared completeness aggregate must silence \
         SBOM-FSCT-COMPLETENESS:\n{}",
        render(&silent)
    );
}

/// SPDX tag-value document (the only format whose parsed model can carry
/// the dynamic-link positive signal).
const SPDX_TAG_VALUE_BASE: &str = "\
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: fsct-dynamic-deps
DocumentNamespace: https://acme.example/spdxdocs/fsct-dynamic-deps
Creator: Person: Dana Producer (dana@acme.example)
Creator: Tool: acme-sbomgen-3.1.4
Created: 2026-01-15T10:00:00Z

PackageName: acme-app
SPDXID: SPDXRef-app
PackageVersion: 1.0.0
PackageSupplier: Organization: Acme Components Ltd
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseConcluded: Apache-2.0
PackageLicenseDeclared: Apache-2.0
PackageCopyrightText: Copyright (c) 2026 Acme Components Ltd

PackageName: liba
SPDXID: SPDXRef-liba
PackageVersion: 2.0.0
PackageSupplier: Organization: Acme Components Ltd
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseConcluded: MIT
PackageLicenseDeclared: MIT
PackageCopyrightText: Copyright (c) 2026 Acme Components Ltd

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-app
Relationship: SPDXRef-app DEPENDS_ON SPDXRef-liba
";

fn check_str(content: &str) -> ComplianceResult {
    let sbom = parse_sbom_str(content)
        .unwrap_or_else(|e| panic!("fixture must parse as SPDX tag-value: {e}"));
    checker(LEVEL).check(&sbom)
}

#[test]
fn fsct_dynamic_deps_is_spdx_gated_with_firing_and_silent_states() {
    // SPDX without any dynamic/runtime/provided relationship: the
    // aspirational readiness note fires as Info.
    let firing = check_str(SPDX_TAG_VALUE_BASE);
    assert_eq!(
        fired_severities(&firing, "SBOM-FSCT-DYNAMIC-DEPS"),
        vec![Sev::Info],
        "[Fsct] SPDX without dynamic-link relationships must fire \
         SBOM-FSCT-DYNAMIC-DEPS as Info:\n{}",
        render(&firing)
    );

    // A DYNAMIC_LINK relationship is the positive signal.
    let with_dynamic =
        format!("{SPDX_TAG_VALUE_BASE}Relationship: SPDXRef-app DYNAMIC_LINK SPDXRef-liba\n");
    let silent = check_str(&with_dynamic);
    assert!(
        fired_severities(&silent, "SBOM-FSCT-DYNAMIC-DEPS").is_empty(),
        "[Fsct] a DYNAMIC_LINK relationship must silence \
         SBOM-FSCT-DYNAMIC-DEPS:\n{}",
        render(&silent)
    );

    // CycloneDX input never fires the note — the evidence path does not
    // exist in its parsed model (the fully conforming CycloneDX document is
    // already asserted to be violation-free above).
    let cyclonedx = check_doc(&conforming_doc());
    assert!(
        fired_severities(&cyclonedx, "SBOM-FSCT-DYNAMIC-DEPS").is_empty(),
        "[Fsct] CycloneDX input must never fire SBOM-FSCT-DYNAMIC-DEPS:\n{}",
        render(&cyclonedx)
    );
}

#[test]
fn fsct_license_concluded_fires_and_is_silent_where_the_format_can_say_it() {
    // SBOM-FSCT-LICENSE-CONCLUDED is a rule of its own beside LICENSE-ALL
    // (the two shared one SARIF rule until v0.4.0).
    let concluded = |result: &ComplianceResult| -> Vec<Sev> {
        result
            .violations
            .iter()
            .filter(|v| v.rule_id == "SBOM-FSCT-LICENSE-CONCLUDED")
            .map(|v| v.severity)
            .collect()
    };

    // No package carries a concluded license: the aspirational
    // attestation note fires as Info.
    let without = SPDX_TAG_VALUE_BASE
        .replace("PackageLicenseConcluded: Apache-2.0\n", "")
        .replace("PackageLicenseConcluded: MIT\n", "");
    let firing = check_str(&without);
    assert_eq!(
        concluded(&firing),
        vec![Sev::Info],
        "[Fsct] SPDX without PackageLicenseConcluded must fire \
         SBOM-FSCT-LICENSE-CONCLUDED as Info:\n{}",
        render(&firing)
    );

    // A concluded license on any package is the attestation.
    let silent = check_str(SPDX_TAG_VALUE_BASE);
    assert!(
        concluded(&silent).is_empty(),
        "[Fsct] a PackageLicenseConcluded value must silence \
         SBOM-FSCT-LICENSE-CONCLUDED:\n{}",
        render(&silent)
    );

    // CycloneDX 1.6 marks a concluded licence (`acknowledgement`): a
    // document without one gets the note, as an SPDX document does.
    let not_evaluated = |result: &ComplianceResult| {
        result
            .evaluated
            .iter()
            .any(|e| e.rule_id == "SBOM-FSCT-LICENSE-CONCLUDED")
    };
    let mut without = conforming_doc();
    without["components"][0]["licenses"] = serde_json::json!([{ "license": { "id": "MIT" } }]);
    let cyclonedx = check_doc(&without);
    assert_eq!(
        concluded(&cyclonedx),
        vec![Sev::Info],
        "[Fsct] CycloneDX 1.6 without a concluded licence must fire \
         SBOM-FSCT-LICENSE-CONCLUDED as Info:\n{}",
        render(&cyclonedx)
    );
    assert!(!not_evaluated(&cyclonedx), "the check ran");

    // A licence acknowledged as concluded on any component is the
    // attestation: the conforming document has one.
    let attested = check_doc(&conforming_doc());
    assert!(
        concluded(&attested).is_empty(),
        "[Fsct] a licence acknowledged as concluded must silence \
         SBOM-FSCT-LICENSE-CONCLUDED:\n{}",
        render(&attested)
    );
    assert!(!not_evaluated(&attested), "the check ran");

    // Before 1.6 the format cannot say which licence is concluded: the
    // document is not asked, and the check is listed as not evaluated.
    let mut older = conforming_doc();
    older["specVersion"] = serde_json::json!("1.5");
    let older = check_doc(&older);
    assert!(
        concluded(&older).is_empty(),
        "[Fsct] CycloneDX before 1.6 must never fire SBOM-FSCT-LICENSE-CONCLUDED:\n{}",
        render(&older)
    );
    assert!(
        not_evaluated(&older),
        "the check is listed as not evaluated"
    );
}
