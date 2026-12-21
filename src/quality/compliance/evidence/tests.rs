//! Tests of the evidence layer: each fact group on a constructed SBOM, the
//! agreement of every fact with the predicates it replaces on every SBOM
//! fixture, and that the facts do not depend on when or on which thread a
//! group is derived.

use std::path::{Path, PathBuf};

use super::super::ai_shared;
use super::super::cisa2026::hash_algorithm_shortfall;
use super::super::shared::{
    ValueState, creator_identified, document_signed, has_known_producer, has_known_value,
    inventory_absent_finding, is_declared_unknown, is_placeholder, is_spdx2,
    justified_not_affected, known_component_name, known_contact, known_value,
    manufacturer_identified, manufacturer_scope_components, plausible_digest,
    unreachable_contact_in, value_state,
};
use super::super::{ComplianceChecker, Violation};
use super::document::tool_name_carries_version;
use super::{ComponentIx, ComponentView, Known, Placeholders, SbomEvidence, Text};
use crate::model::{
    AttestationDeclarations, AttestationRuleFamily, Component, ComponentType, Creator, CreatorType,
    DatasetInfo, DatasetRef, DependencyEdge, DependencyScope, DependencyType, Ecosystem, EolInfo,
    EolStatus, ExternalRefType, ExternalReference, Hash, HashAlgorithm, HashProvenance,
    LicenseExpression, MlModelInfo, NormalizedSbom, Organization, Property, SbomFormat,
    SignatureInfo, VexJustification, VexState, VexStatus, VulnerabilityRef, VulnerabilitySource,
};

// ----------------------------------------------------------------------------
// Legacy references
// ----------------------------------------------------------------------------
//
// The SBOM-based predicates the checkers called before they read the
// evidence, kept verbatim (but for their names) as the reference the
// agreement tests pin the evidence's forms to. No production code calls
// them, and the facts they pin have no unit tests of their own beyond the
// agreement.

impl ComplianceChecker {
    /// `ComplianceChecker::leaves_out` before the checkers read the
    /// evidence: whether the run leaves `comp` out of the package rules. Its
    /// evidence form is `ComplianceContext::leaves_out`.
    fn legacy_leaves_out(&self, sbom: &NormalizedSbom, comp: &crate::model::Component) -> bool {
        !self.include_excluded_scope
            && comp.scope == Some(crate::model::DependencyScope::Excluded)
            && sbom.primary_component_id.as_ref() != Some(&comp.canonical_id)
    }

    /// `ComplianceChecker::judges_package` before the checkers read the
    /// evidence: whether the package rules judge `comp`. Its evidence form
    /// is `ComplianceContext::judges_package`.
    fn legacy_judges_package(&self, sbom: &NormalizedSbom, comp: &crate::model::Component) -> bool {
        comp.component_type.is_package_scoped() && !self.legacy_leaves_out(sbom, comp)
    }

    /// `ComplianceChecker::package_components` before the checkers read the
    /// evidence: the components the package rules apply to. Its evidence
    /// form is `ComplianceContext::package_components`.
    fn legacy_package_components<'a>(
        &'a self,
        sbom: &'a NormalizedSbom,
    ) -> impl Iterator<Item = &'a crate::model::Component> + 'a {
        sbom.components
            .values()
            .filter(move |c| self.legacy_judges_package(sbom, c))
    }

    /// `ComplianceChecker::inventory_absent_violation` before the checkers
    /// read the evidence: the inventory-absent finding for `rule_id`, or
    /// `None` when the package rules judge at least one component. Its
    /// evidence form is `ComplianceContext::inventory_absent_violation`.
    fn legacy_inventory_absent_violation(
        &self,
        sbom: &NormalizedSbom,
        rule_id: &'static str,
        requirement: &str,
    ) -> Option<Violation> {
        if self.legacy_package_components(sbom).next().is_some() {
            return None;
        }
        Some(inventory_absent_finding(
            sbom.components.len(),
            sbom.components
                .values()
                .filter(|c| c.component_type.is_package_scoped())
                .count(),
            || {
                sbom.components
                    .values()
                    .all(|c| c.component_type == crate::model::ComponentType::Cryptographic)
            },
            rule_id,
            requirement,
        ))
    }
}

/// `shared::unreachable_contact` before the checkers read the evidence: the
/// first vulnerability contact the SBOM gives that reaches nobody. Its
/// evidence form is `ManufacturerFacts::unreachable_contact`.
fn legacy_unreachable_contact(sbom: &NormalizedSbom) -> Option<&str> {
    unreachable_contact_in(sbom, &manufacturer_scope_components(sbom))
}

/// The package rules of a context over `sbom`'s evidence, against the
/// checker's own, for both excluded-scope settings: the components they
/// judge, in order, their count, and the inventory-absent finding.
fn assert_context_package_rules_agree(sbom: &NormalizedSbom, at: &str) {
    use super::super::ComplianceLevel;
    use super::super::context::ComplianceContext;
    let ev = SbomEvidence::new(sbom, as_of());
    for include in [false, true] {
        let checker = ComplianceChecker::new(ComplianceLevel::NtiaMinimum)
            .with_as_of(as_of())
            .with_include_excluded_scope(include);
        let ctx = ComplianceContext::new(&checker, &ev);
        let judged: Vec<_> = ctx
            .package_components()
            .map(|c| c.canonical_id().clone())
            .collect();
        let expected: Vec<_> = checker
            .legacy_package_components(sbom)
            .map(|c| c.canonical_id.clone())
            .collect();
        assert_eq!(judged, expected, "{at} (include: {include})");
        assert_eq!(ctx.package_count(), expected.len(), "{at}");
        for c in ev.components() {
            assert_eq!(
                ctx.leaves_out(&c),
                checker.legacy_leaves_out(sbom, &sbom.components[c.canonical_id()]),
                "{at}"
            );
        }
        let rule = "SBOM-NTIA-INVENTORY";
        assert_eq!(
            ctx.inventory_absent_violation(rule, "inventory")
                .map(|v| format!("{v:?}")),
            checker
                .legacy_inventory_absent_violation(sbom, rule, "inventory")
                .map(|v| format!("{v:?}")),
            "{at} (include: {include})"
        );

        // The CRA vendor-hash cohort, as cra.rs derived it: every type, minus
        // the left-out components, with a known producer and an identifier,
        // and the metric's counts over it.
        let vendors: Vec<_> = ctx
            .vendor_components()
            .map(|c| c.canonical_id().clone())
            .collect();
        let expected: Vec<_> = sbom
            .components
            .values()
            .filter(|c| {
                !checker.legacy_leaves_out(sbom, c)
                    && has_known_producer(c)
                    && c.identifiers.has_cra_identifier()
            })
            .map(|c| c.canonical_id.clone())
            .collect();
        assert_eq!(vendors, expected, "{at} (include: {include})");
        let metrics = crate::quality::HashQualityMetrics::from_components(
            sbom.components
                .values()
                .filter(|c| !checker.legacy_leaves_out(sbom, c)),
        );
        let coverage = ctx.vendor_hash_coverage();
        assert_eq!(
            (coverage.total, coverage.with_hash),
            (
                metrics.vendor_components_total,
                metrics.vendor_components_with_hash
            ),
            "{at} (include: {include})"
        );
        assert_eq!(
            coverage.fraction().map(f64::to_bits),
            metrics.vendor_hash_coverage().map(f64::to_bits),
            "{at} (include: {include})"
        );
    }
}

/// The pinned evaluation instant (tests/common/clock.rs).
fn as_of() -> jiff::Timestamp {
    crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant")
}

fn component(name: &str) -> Component {
    Component::new(name.to_string(), format!("ref-{name}"))
}

fn sbom_of(components: Vec<Component>) -> NormalizedSbom {
    let mut sbom = NormalizedSbom::default();
    for c in components {
        sbom.add_component(c);
    }
    sbom
}

fn edge(from: &Component, to: &Component) -> DependencyEdge {
    DependencyEdge::new(
        from.canonical_id.clone(),
        to.canonical_id.clone(),
        DependencyType::DependsOn,
    )
}

fn view<'e, 'a>(ev: &'e SbomEvidence<'a>, name: &str) -> ComponentView<'e, 'a> {
    ev.components()
        .find(|c| c.name() == name)
        .expect("the component is in the inventory")
}

// ----------------------------------------------------------------------------
// Fact groups on constructed SBOMs
// ----------------------------------------------------------------------------

#[test]
fn text_keeps_the_raw_value_and_classifies_it() {
    assert_eq!(
        Text::of(Some(" 1.0 ")),
        Text {
            raw: Some(" 1.0 "),
            value: Known::Value("1.0")
        }
    );
    assert_eq!(Text::of(Some("NOASSERTION")).value, Known::DeclaredUnknown);
    assert_eq!(Text::of(Some("TBD")).value, Known::Missing);
    assert_eq!(Text::of(Some("  ")).value, Known::Missing);
    assert_eq!(Text::of(None).value, Known::Missing);
    assert!(Text::of(Some("1.0")).is_known());
    assert!(!Text::of(Some("unknown")).is_known());
}

#[test]
fn version_column_reads_each_component_once_in_order() {
    let mut a = component("a");
    a.version = Some("1.0".to_string());
    let mut b = component("b");
    b.version = Some("TBD".to_string());
    let c = component("c");
    let sbom = sbom_of(vec![a, b, c]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let versions: Vec<_> = ev.components().map(|c| c.version()).collect();
    assert_eq!(versions[0].value, Known::Value("1.0"));
    assert_eq!(versions[1].raw, Some("TBD"));
    assert_eq!(versions[1].value, Known::Missing);
    assert_eq!(versions[2].raw, None);
}

#[test]
fn producer_is_the_best_of_three_fields_and_quotes_the_first() {
    let org = |name: &str| Some(Organization::new(name.to_string()));
    // A placeholder supplier does not hide a real manufacturer.
    let mut placeholder_then_real = component("p");
    placeholder_then_real.supplier = org("TBD");
    placeholder_then_real.manufacturer = org("Acme");
    // An explicit sentinel is declared unknown, not missing.
    let mut sentinel = component("s");
    sentinel.author = Some("NOASSERTION".to_string());
    let nobody = component("n");
    let sbom = sbom_of(vec![placeholder_then_real, sentinel, nobody]);
    let ev = SbomEvidence::new(&sbom, as_of());

    let p = view(&ev, "p").producer();
    assert!(p.is_known());
    assert_eq!(p.observed, Some("TBD"));
    let s = view(&ev, "s").producer();
    assert_eq!(s.state, ValueState::DeclaredUnknown);
    assert_eq!(s.observed, Some("NOASSERTION"));
    let n = view(&ev, "n").producer();
    assert_eq!(n.state, ValueState::Missing);
    assert_eq!(n.observed, None);

    // The observed value is the first present of the supplier, the
    // manufacturer and the author, whatever the others say.
    let mut author_only = component("a");
    author_only.author = Some("TBD".to_string());
    let mut supplier_and_author = component("sa");
    supplier_and_author.supplier = org("NOASSERTION");
    supplier_and_author.author = Some("TBD".to_string());
    let sbom = sbom_of(vec![author_only, supplier_and_author]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert_eq!(view(&ev, "a").producer().observed, Some("TBD"));
    assert_eq!(view(&ev, "a").producer().state, ValueState::Missing);
    let sa = view(&ev, "sa").producer();
    assert_eq!(sa.observed, Some("NOASSERTION"));
    assert_eq!(sa.state, ValueState::DeclaredUnknown);
}

/// The producer column skips absent fields and stops at the first real
/// value; it gives what classifying all three names and keeping the best
/// gave, for every mix of absent, real, sentinel, placeholder and blank
/// names.
#[test]
fn the_producer_state_is_the_best_of_all_three_classified() {
    let rank = |state: &ValueState| match state {
        ValueState::Known => 0,
        ValueState::DeclaredUnknown => 1,
        ValueState::Missing => 2,
    };
    let names = [
        None,
        Some("Acme"),
        Some("NOASSERTION"),
        Some("TBD"),
        Some(" "),
    ];
    for supplier in names {
        for manufacturer in names {
            for author in names {
                let mut c = component("c");
                c.supplier = supplier.map(|n| Organization::new(n.to_string()));
                c.manufacturer = manufacturer.map(|n| Organization::new(n.to_string()));
                c.author = author.map(str::to_string);
                let best = [supplier, manufacturer, author]
                    .into_iter()
                    .map(value_state)
                    .min_by_key(rank)
                    .unwrap_or(ValueState::Missing);
                assert_eq!(
                    super::component::producer_state(&c),
                    best,
                    "{supplier:?} {manufacturer:?} {author:?}"
                );
            }
        }
    }
}

#[test]
fn licence_state_is_the_best_of_declared_and_concluded() {
    let mut known = component("k");
    known
        .licenses
        .add_declared(LicenseExpression::new("NOASSERTION".to_string()));
    known.licenses.concluded = Some(LicenseExpression::new("MIT".to_string()));
    let mut sentinel = component("s");
    sentinel
        .licenses
        .add_declared(LicenseExpression::new("NONE".to_string()));
    let none = component("n");
    let sbom = sbom_of(vec![known, sentinel, none]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "k").licenses().is_known());
    assert_eq!(view(&ev, "s").licenses().state, ValueState::DeclaredUnknown);
    assert_eq!(view(&ev, "n").licenses().state, ValueState::Missing);
}

#[test]
fn a_licence_is_known_declared_unknown_or_missing() {
    let with = |name: &str, declared: &[&str], concluded: Option<&str>| {
        let mut c = component(name);
        for l in declared {
            c.licenses
                .add_declared(LicenseExpression::new((*l).to_string()));
        }
        c.licenses.concluded = concluded.map(|l| LicenseExpression::new(l.to_string()));
        c
    };
    let cases = [
        (with("k1", &["MIT"], None), ValueState::Known),
        (
            with("k2", &["LicenseRef-acme-proprietary"], None),
            ValueState::Known,
        ),
        (
            with("k3", &["NOASSERTION"], Some("Apache-2.0")),
            ValueState::Known,
        ),
        (
            with("k4", &["TBD", "MIT OR Apache-2.0"], None),
            ValueState::Known,
        ),
        (
            with("u1", &["NOASSERTION"], None),
            ValueState::DeclaredUnknown,
        ),
        (
            with("u2", &["NONE", "TBD"], None),
            ValueState::DeclaredUnknown,
        ),
        (with("m1", &[], None), ValueState::Missing),
        (with("m2", &["TBD"], None), ValueState::Missing),
        (with("m3", &["N/A", " "], None), ValueState::Missing),
    ];
    let expected: Vec<_> = cases
        .iter()
        .map(|(c, state)| (c.name.clone(), *state))
        .collect();
    let sbom = sbom_of(cases.into_iter().map(|(c, _)| c).collect());
    let ev = SbomEvidence::new(&sbom, as_of());
    for (name, state) in expected {
        let licenses = view(&ev, &name).licenses();
        assert_eq!(licenses.state, state, "{name}");
        assert_eq!(licenses.is_known(), state == ValueState::Known, "{name}");
    }
}

#[test]
fn only_plausible_digests_count_and_strength_reads_them_only() {
    let with = |name: &str, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.hashes = hashes;
        c
    };
    let sha256 = "a".repeat(64);
    let sbom = sbom_of(vec![
        with("none", vec![]),
        with(
            "empty",
            vec![Hash::new(HashAlgorithm::Sha256, String::new())],
        ),
        with("md5", vec![Hash::new(HashAlgorithm::Md5, "b".repeat(32))]),
        with(
            "bad-strong-good-weak",
            vec![
                Hash::new(HashAlgorithm::Sha256, "zz".to_string()),
                Hash::new(HashAlgorithm::Sha1, "c".repeat(40)),
            ],
        ),
        with("sha256", vec![Hash::new(HashAlgorithm::Sha256, sha256)]),
        with(
            "streebog",
            vec![Hash::new(HashAlgorithm::Streebog512, "d".repeat(128))],
        ),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let facts = |name| view(&ev, name).hashes().facts;
    assert!(!facts("none").plausible);
    assert!(!facts("empty").plausible);
    assert!(facts("md5").plausible && !facts("md5").plausible_strong);
    assert!(facts("bad-strong-good-weak").plausible);
    assert!(!facts("bad-strong-good-weak").plausible_strong);
    assert!(facts("sha256").plausible_strong);
    assert!(facts("streebog").plausible_strong);
    assert_eq!(view(&ev, "empty").hashes().raw.len(), 1);
}

#[test]
fn package_scope_and_excluded_scope_spare_the_primary() {
    let mut file = component("file");
    file.component_type = ComponentType::File;
    let mut crypto = component("crypto");
    crypto.component_type = ComponentType::Cryptographic;
    let mut test_dep = component("test-dep");
    test_dep.scope = Some(DependencyScope::Excluded);
    let mut product = component("product");
    product.scope = Some(DependencyScope::Excluded);
    let product_id = product.canonical_id.clone();
    let lib = component("lib");
    let mut sbom = sbom_of(vec![file, crypto, test_dep, product, lib]);
    sbom.primary_component_id = Some(product_id);
    let ev = SbomEvidence::new(&sbom, as_of());

    assert!(!view(&ev, "file").package_scoped());
    assert!(!view(&ev, "crypto").package_scoped());
    assert!(view(&ev, "test-dep").excluded_scope());
    assert!(!view(&ev, "product").excluded_scope());
    assert!(!view(&ev, "lib").excluded_scope());
    assert_eq!(ev.package_count(false), 2);
    assert_eq!(ev.package_count(true), 3);
}

#[test]
fn identifier_kinds_are_presence_only() {
    let mut purl = component("purl");
    purl.identifiers.purl = Some("pkg:npm/purl@1.0.0".to_string());
    let mut cpe = component("cpe");
    cpe.identifiers
        .cpe
        .push("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*".to_string());
    let sbom = sbom_of(vec![purl, cpe, component("none")]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "purl").ids().purl && view(&ev, "purl").ids().any());
    assert!(view(&ev, "cpe").ids().cpe && !view(&ev, "cpe").ids().purl);
    assert!(!view(&ev, "none").ids().any());
}

/// Only a relationship that says one component depends on, links or
/// includes another is a dependency relationship.
#[test]
fn only_dependency_relationships_are_dependency_edges() {
    use DependencyType as T;
    let cases = [
        (T::DependsOn, true),
        (T::OptionalDependsOn, true),
        (T::DevDependsOn, true),
        (T::BuildDependsOn, true),
        (T::TestDependsOn, true),
        (T::RuntimeDependsOn, true),
        (T::ProvidedDependsOn, true),
        (T::Contains, true),
        (T::DynamicLink, true),
        (T::StaticLink, true),
        (T::Provides, true),
        (T::Describes, false),
        (T::Generates, false),
        (T::AncestorOf, false),
        (T::VariantOf, false),
        (T::DistributionArtifact, false),
        (T::PatchFor, false),
        (T::CopyOf, false),
        (T::FileAdded, false),
        (T::FileDeleted, false),
        (T::FileModified, false),
        (T::Other("hasTest".to_string()), false),
    ];
    for (relationship, expected) in cases {
        let app = component("app");
        let lib = component("lib");
        let mut sbom = sbom_of(vec![app.clone(), lib.clone()]);
        sbom.add_edge(DependencyEdge::new(
            app.canonical_id.clone(),
            lib.canonical_id.clone(),
            relationship.clone(),
        ));
        let ev = SbomEvidence::new(&sbom, as_of());
        assert_eq!(ev.has_dependency_edges(), expected, "{relationship:?}");
    }
    let empty = sbom_of(vec![component("app")]);
    assert!(!SbomEvidence::new(&empty, as_of()).has_dependency_edges());
}

#[test]
fn graph_facts_follow_the_inventory_and_ignore_unknown_ids() {
    let app = component("app");
    let lib = component("lib");
    let mut leaf = component("leaf");
    leaf.extensions.properties.push(Property {
        name: crate::parsers::DECLARED_NO_DEPENDENCIES_PROPERTY.to_string(),
        value: "true".to_string(),
    });
    let lone = component("lone");
    let ghost = component("ghost");
    let mut sbom = sbom_of(vec![app.clone(), lib.clone(), leaf.clone(), lone]);
    sbom.add_edge(edge(&app, &lib));
    sbom.add_edge(edge(&lib, &ghost));
    sbom.add_edge(edge(&lib, &lib));
    let ev = SbomEvidence::new(&sbom, as_of());

    assert!(ev.has_dependency_edges());
    assert!(view(&ev, "app").touched() && view(&ev, "lib").touched());
    assert!(!view(&ev, "leaf").touched() && !view(&ev, "lone").touched());
    assert!(view(&ev, "leaf").declares_no_dependencies());
    assert!(!view(&ev, "app").declares_no_dependencies());
    // app, leaf and lone have no incoming edge; lib points at itself.
    assert_eq!(ev.graph().root_count, 3);
    assert_eq!(ev.cycle_count(), 1);
}

#[test]
fn lifecycle_properties_match_by_token_and_need_a_value() {
    let with = |name: &str, property: &str, value: &str| {
        let mut c = component(name);
        c.extensions.properties.push(Property {
            name: property.to_string(),
            value: value.to_string(),
        });
        c
    };
    let lifecycle = |c: Component| {
        let sbom = sbom_of(vec![c]);
        SbomEvidence::new(&sbom, as_of()).has_lifecycle_property()
    };
    assert!(lifecycle(with("a", "cdx:eol", "2027-01-01")));
    assert!(lifecycle(with("b", "End-Of-Support", "2027")));
    assert!(!lifecycle(with("c", "geolocation", "berlin")));
    assert!(!lifecycle(with("d", "lifecycle", "TBD")));
}

#[test]
fn vulnerabilities_keep_inventory_order_and_the_vex_justification() {
    let vuln = |id: &str, justified: bool| {
        let mut v = VulnerabilityRef::new(id.to_string(), VulnerabilitySource::Osv);
        if justified {
            let mut vex = VexStatus::new(VexState::NotAffected);
            vex.justification = Some(VexJustification::VulnerableCodeNotPresent);
            v.vex_status = Some(vex);
        }
        v
    };
    let mut a = component("a");
    a.vulnerabilities = vec![vuln("CVE-1", false), vuln("CVE-2", true)];
    let b = component("b");
    let mut c = component("c");
    c.vulnerabilities = vec![vuln("CVE-3", false)];
    let sbom = sbom_of(vec![a, b, c]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let seen: Vec<_> = ev
        .vulnerabilities()
        .iter()
        .map(|f| {
            (
                ev.component(f.component).name(),
                f.vuln.id.as_str(),
                f.justified_not_affected,
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("a", "CVE-1", false),
            ("a", "CVE-2", true),
            ("c", "CVE-3", false)
        ]
    );
}

#[test]
fn duplicates_are_listed_in_inventory_order() {
    let mut first = component("dup");
    first.version = Some("1.0".to_string());
    let mut again = first.clone();
    again.identifiers.format_id = "ref-dup-again".to_string();
    let sbom = sbom_of(vec![component("other"), first, again]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let listed: Vec<_> = ev.duplicates().iter().map(|d| d.entries).collect();
    assert_eq!(listed, [2]);
    let clean = sbom_of(vec![component("x")]);
    assert!(SbomEvidence::new(&clean, as_of()).duplicates().is_empty());
}

#[test]
fn document_facts_keep_the_declared_and_the_resolved_primary_apart() {
    let lib = component("lib");
    let mut sbom = sbom_of(vec![lib.clone()]);
    sbom.primary_component_id = Some(component("missing").canonical_id);
    sbom.document.name = Some("NOASSERTION".to_string());
    sbom.document.creators = vec![
        Creator {
            creator_type: CreatorType::Organization,
            name: "Acme".to_string(),
            email: Some("not-an-email".to_string()),
        },
        Creator {
            creator_type: CreatorType::Tool,
            name: "syft 1.0".to_string(),
            email: None,
        },
    ];
    sbom.document.security_contact = Some("security@example.com".to_string());
    sbom.document.vulnerability_disclosure_url = Some("https://acme.test/psirt".to_string());
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();

    assert!(doc.primary_declared.is_some());
    assert!(doc.primary.is_none() && ev.primary().is_none());
    assert_eq!(doc.name.value, Known::DeclaredUnknown);
    assert_eq!(doc.creators.len(), 2);
    assert_eq!(doc.creators[0].email_well_formed, Some(false));
    assert_eq!(doc.creators[1].email_well_formed, None);
    assert!(!doc.security_contact_reaches);
    assert!(doc.vulnerability_disclosure_url_reaches);

    sbom.primary_component_id = Some(lib.canonical_id);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert_eq!(ev.primary().map(|p| p.name()), Some("lib"));
}

#[test]
fn manufacturer_references_count_on_the_described_product_only() {
    let reference = |ref_type| ExternalReference {
        ref_type,
        url: "https://acme.test/security".to_string(),
        comment: None,
        hashes: Vec::new(),
    };
    let product = component("product");
    let mut dependency = component("dependency");
    dependency
        .external_refs
        .push(reference(ExternalRefType::Advisories));
    let mut sbom = sbom_of(vec![product.clone(), dependency]);
    sbom.primary_component_id = Some(product.canonical_id);
    let ev = SbomEvidence::new(&sbom, as_of());
    let advisories = |r: &ExternalReference| r.ref_type == ExternalRefType::Advisories;
    assert!(!ev.manufacturer().reference(advisories));
    assert!(!ev.manufacturer().identified);
}

#[test]
fn document_facts_read_the_signature_the_profiles_and_the_written_spdx3_version() {
    let mut sbom = sbom_of(vec![]);
    sbom.document.format = SbomFormat::Spdx;
    sbom.document.spec_version = "SPDX-3.0".to_string();
    sbom.document.signature = Some(SignatureInfo {
        algorithm: "ES256".to_string(),
        has_value: false,
    });
    sbom.document.profile_conformance = vec!["core".to_string(), "Security".to_string()];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert_eq!(doc.created, sbom.document.created);
    assert!(doc.signature_present && !doc.signed);
    // The written version does not start with "3.", whatever it parses to.
    assert!(!doc.spdx3_by_prefix);
    assert!(doc.security_profile_declared && !doc.licensing_profile_declared);

    sbom.document.spec_version = "3.0.1-rc".to_string();
    sbom.document.signature = Some(SignatureInfo {
        algorithm: "ES256".to_string(),
        has_value: true,
    });
    sbom.document.profile_conformance = vec!["simpleLicensing".to_string()];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(doc.spdx3_by_prefix);
    assert!(doc.signed && doc.signature_present);
    assert!(!doc.security_profile_declared && doc.licensing_profile_declared);

    // A CycloneDX document is never SPDX 3, whatever its version says.
    sbom.document.format = SbomFormat::CycloneDx;
    assert!(!SbomEvidence::new(&sbom, as_of()).document().spdx3_by_prefix);
}

#[test]
fn presence_facts_read_the_field_whatever_it_says() {
    let mut sentinel = component("sentinel");
    sentinel.version = Some("NOASSERTION".to_string());
    sentinel
        .licenses
        .add_declared(LicenseExpression::new("TBD".to_string()));
    sentinel.eol = Some(EolInfo {
        status: EolStatus::ApproachingEol,
        product: "p".to_string(),
        cycle: "1".to_string(),
        eol_date: None,
        support_end_date: None,
        is_lts: false,
        latest_in_cycle: None,
        latest_release_date: None,
        days_until_eol: None,
    });
    let mut concluded = component("concluded");
    concluded.licenses.concluded = Some(LicenseExpression::new("MIT".to_string()));
    let sbom = sbom_of(vec![sentinel, concluded, component("bare")]);
    let ev = SbomEvidence::new(&sbom, as_of());

    let sentinel = view(&ev, "sentinel");
    assert!(sentinel.version_present() && !sentinel.version().is_known());
    assert!(sentinel.license_present() && !sentinel.licenses().is_known());
    assert_eq!(sentinel.eol_status(), Some(EolStatus::ApproachingEol));
    assert!(view(&ev, "concluded").license_present());
    let bare = view(&ev, "bare");
    assert!(!bare.version_present() && !bare.license_present());
    assert_eq!(bare.eol_status(), None);
}

#[test]
fn direct_dependencies_hang_off_the_primary_or_else_the_roots() {
    let app = component("app");
    let lib = component("lib");
    let deep = component("deep");
    let other = component("other");
    let mut sbom = sbom_of(vec![app.clone(), lib.clone(), deep.clone(), other.clone()]);
    sbom.add_edge(edge(&app, &lib));
    sbom.add_edge(edge(&lib, &deep));
    sbom.add_edge(edge(&other, &deep));
    let direct = |sbom: &NormalizedSbom| -> Vec<bool> {
        SbomEvidence::new(sbom, as_of())
            .components()
            .map(|c| c.direct_dependency())
            .collect()
    };
    // No primary: app and other are the roots, so lib and deep are direct.
    assert_eq!(direct(&sbom), [false, true, true, false]);
    sbom.primary_component_id = Some(app.canonical_id);
    assert_eq!(direct(&sbom), [false, true, false, false]);
}

#[test]
fn firmware_dependencies_need_an_edge_to_a_firmware_component() {
    let typed = |name: &str, component_type: ComponentType| {
        let mut c = component(name);
        c.component_type = component_type;
        c
    };
    let board = typed("board", ComponentType::Device);
    let radio = typed("radio", ComponentType::Device);
    let blob = typed("blob", ComponentType::Firmware);
    let driver = typed("driver", ComponentType::DeviceDriver);
    let mut sbom = sbom_of(vec![
        board.clone(),
        radio.clone(),
        blob.clone(),
        driver.clone(),
    ]);
    sbom.add_edge(edge(&board, &blob));
    sbom.add_edge(edge(&radio, &driver));
    sbom.add_edge(edge(&blob, &component("ghost")));
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "board").depends_on_firmware());
    assert!(!view(&ev, "radio").depends_on_firmware());
    assert!(!view(&ev, "blob").depends_on_firmware());
}

#[test]
fn a_vulnerability_assertion_is_a_vex_or_exploitability_reference_anywhere() {
    let with_ref = |ref_type| {
        let mut c = component("dep");
        c.external_refs.push(ExternalReference {
            ref_type,
            url: "https://acme.test/vex.json".to_string(),
            comment: None,
            hashes: Vec::new(),
        });
        sbom_of(vec![component("app"), c])
    };
    let asserted =
        |sbom: &NormalizedSbom| SbomEvidence::new(sbom, as_of()).has_vulnerability_assertion();
    assert!(asserted(&with_ref(ExternalRefType::VulnerabilityAssertion)));
    assert!(asserted(&with_ref(
        ExternalRefType::ExploitabilityStatement
    )));
    assert!(!asserted(&with_ref(ExternalRefType::Advisories)));
    assert!(!asserted(&sbom_of(vec![])));
}

#[test]
fn the_vendor_cohort_takes_every_type_but_the_left_out() {
    use super::super::context::ComplianceContext;
    use super::super::{ComplianceChecker, ComplianceLevel};
    let vendor = |name: &str, component_type: ComponentType, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.component_type = component_type;
        c.supplier = Some(Organization::new("Acme".to_string()));
        c.identifiers.purl = Some(format!("pkg:generic/{name}@1"));
        c.hashes = hashes;
        c
    };
    let mut excluded = vendor("test-dep", ComponentType::Library, Vec::new());
    excluded.scope = Some(DependencyScope::Excluded);
    let mut anonymous = vendor("anonymous", ComponentType::Library, Vec::new());
    anonymous.supplier = None;
    let sbom = sbom_of(vec![
        vendor(
            "lib",
            ComponentType::Library,
            vec![Hash::new(HashAlgorithm::Sha256, "a".repeat(64))],
        ),
        vendor(
            "aes",
            ComponentType::Cryptographic,
            vec![Hash::new(HashAlgorithm::Sha256, "zz".to_string())],
        ),
        excluded,
        anonymous,
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let coverage = |include: bool| {
        let checker = ComplianceChecker::new(ComplianceLevel::CraPhase2)
            .with_as_of(as_of())
            .with_include_excluded_scope(include);
        let ctx = ComplianceContext::new(&checker, &ev);
        let names: Vec<_> = ctx.vendor_components().map(|c| c.name()).collect();
        (names, ctx.vendor_hash_coverage())
    };
    let (names, left_out) = coverage(false);
    assert_eq!(names, ["lib", "aes"]);
    assert_eq!((left_out.total, left_out.with_hash), (2, 1));
    assert_eq!(left_out.fraction(), Some(0.5));
    let (names, judged) = coverage(true);
    assert_eq!(names, ["lib", "aes", "test-dep"]);
    assert_eq!((judged.total, judged.with_hash), (3, 1));
    let empty = sbom_of(vec![]);
    let ev = SbomEvidence::new(&empty, as_of());
    let checker = ComplianceChecker::new(ComplianceLevel::CraPhase2).with_as_of(as_of());
    let ctx = ComplianceContext::new(&checker, &ev);
    assert_eq!(ctx.vendor_hash_coverage().fraction(), None);
}

#[test]
fn a_non_tool_creator_is_judged_by_its_type_only() {
    let creator = |creator_type, name: &str| Creator {
        creator_type,
        name: name.to_string(),
        email: None,
    };
    let mut sbom = sbom_of(vec![]);
    sbom.document.creators = vec![creator(CreatorType::Tool, "syft 1.0")];
    assert!(
        !SbomEvidence::new(&sbom, as_of())
            .document()
            .has_non_tool_creator
    );
    // A placeholder name still counts here: BSI TR-03183-2 judges the
    // creator's contact apart.
    sbom.document
        .creators
        .push(creator(CreatorType::Person, "NOASSERTION"));
    assert!(
        SbomEvidence::new(&sbom, as_of())
            .document()
            .has_non_tool_creator
    );
}

#[test]
fn vulnerability_presence_is_read_per_component() {
    let mut a = component("a");
    a.vulnerabilities = vec![VulnerabilityRef::new(
        "CVE-1".to_string(),
        VulnerabilitySource::Osv,
    )];
    let sbom = sbom_of(vec![a, component("b")]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "a").has_vulnerabilities());
    assert!(!view(&ev, "b").has_vulnerabilities());
}

#[test]
fn the_first_non_spdx_licence_is_a_real_one_in_licence_order() {
    let with = |name: &str, declared: &[&str], concluded: Option<&str>| {
        let mut c = component(name);
        for expression in declared {
            c.licenses
                .add_declared(LicenseExpression::new((*expression).to_string()));
        }
        c.licenses.concluded = concluded.map(|e| LicenseExpression::new(e.to_string()));
        c
    };
    let sbom = sbom_of(vec![
        with("spdx", &["MIT"], Some("Apache-2.0")),
        with(
            "text",
            &["MIT", "Custom Licence A"],
            Some("Custom Licence B"),
        ),
        with("sentinel", &["NOASSERTION"], None),
        with("placeholder", &["TBD"], Some("Custom Licence C")),
        with("none", &[], None),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let first = |name| view(&ev, name).first_non_spdx_license();
    assert_eq!(first("spdx"), None);
    assert_eq!(first("text"), Some("Custom Licence A"));
    assert_eq!(first("sentinel"), None);
    assert_eq!(first("placeholder"), Some("Custom Licence C"));
    assert_eq!(first("none"), None);
}

#[test]
fn authored_hash_facts_leave_out_enriched_hashes() {
    let hash = |algorithm, value: String, provenance| {
        let mut h = Hash::new(algorithm, value);
        h.provenance = provenance;
        h
    };
    let with = |name: &str, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.hashes = hashes;
        c
    };
    let (authored, enriched) = (HashProvenance::Authored, HashProvenance::Enriched);
    let sbom = sbom_of(vec![
        with("none", vec![]),
        with(
            "enriched",
            vec![hash(HashAlgorithm::Sha512, "a".repeat(128), enriched)],
        ),
        with(
            "sha256",
            vec![hash(HashAlgorithm::Sha256, "b".repeat(64), authored)],
        ),
        with(
            "bad-sha512",
            vec![hash(HashAlgorithm::Sha512, "zz".to_string(), authored)],
        ),
        with(
            "sha512",
            vec![
                hash(HashAlgorithm::Sha256, "c".repeat(64), enriched),
                hash(HashAlgorithm::Sha512, "d".repeat(128), authored),
            ],
        ),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let facts = |name| view(&ev, name).authored_hashes().facts;
    assert!(!facts("none").present);
    assert!(!facts("enriched").present && !facts("enriched").plausible_sha512);
    assert!(facts("sha256").present && !facts("sha256").plausible_sha512);
    assert!(facts("bad-sha512").present && !facts("bad-sha512").plausible_sha512);
    assert!(facts("sha512").plausible_sha512);
    let listed: Vec<_> = view(&ev, "sha512")
        .authored_hashes()
        .iter()
        .map(|h| h.algorithm.clone())
        .collect();
    assert_eq!(listed, [HashAlgorithm::Sha512]);
}

#[test]
fn cisa_document_facts_keep_the_serial_as_read_and_classified() {
    let creator = |creator_type, name: &str| Creator {
        creator_type,
        name: name.to_string(),
        email: None,
    };
    let mut sbom = sbom_of(vec![]);
    sbom.document.format = SbomFormat::CycloneDx;
    sbom.document.spec_version = "1.6".to_string();
    sbom.document.creators = vec![
        creator(CreatorType::Tool, "syft 1.0"),
        creator(CreatorType::Person, "NOASSERTION"),
    ];
    sbom.document.serial_number = Some("NOASSERTION".to_string());
    sbom.document.lifecycle_phase = Some("build".to_string());
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(!doc.spdx2);
    assert!(doc.has_tool_creator);
    // A person named by a sentinel is a non-tool creator, but no identified
    // author.
    assert!(doc.has_non_tool_creator && !doc.has_identified_non_tool_creator);
    // The serial is present as read, and declares nothing.
    assert_eq!(doc.serial_number, Some("NOASSERTION"));
    assert_eq!(doc.serial_number_text.raw, Some("NOASSERTION"));
    assert_eq!(doc.serial_number_text.value, Known::DeclaredUnknown);
    assert_eq!(doc.lifecycle_phase.value, Known::Value("build"));
    assert_eq!(doc.doc_version, None);
    assert!(!doc.signed);

    sbom.document.creators[1].email = Some("sbom@acme.test".to_string());
    sbom.document.doc_version = Some(3);
    sbom.document.signature = Some(SignatureInfo {
        algorithm: "ES256".to_string(),
        has_value: true,
    });
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(doc.has_identified_non_tool_creator);
    assert_eq!(doc.doc_version, Some(3));
    assert!(doc.signed);

    sbom.document.format = SbomFormat::Spdx;
    // A version that does not parse counts as 2.x.
    for (spec_version, spdx2) in [("SPDX-2.3", true), ("3.0.1", false), ("draft", true)] {
        sbom.document.spec_version = spec_version.to_string();
        let ev = SbomEvidence::new(&sbom, as_of());
        assert_eq!(ev.document().spdx2, spdx2, "{spec_version}");
    }
}

#[test]
fn the_tool_version_follows_cisa_2026s_heuristic() {
    let discernible = |creator_type, name: &str| {
        let mut sbom = sbom_of(vec![]);
        sbom.document.creators = vec![Creator {
            creator_type,
            name: name.to_string(),
            email: None,
        }];
        SbomEvidence::new(&sbom, as_of())
            .document()
            .tool_version_discernible
    };
    assert!(discernible(CreatorType::Tool, "syft 1.0"));
    assert!(discernible(CreatorType::Tool, "cyclonedx-npm-1.19.3"));
    assert!(!discernible(CreatorType::Tool, "acme"));
    // A digit in an earlier segment is no version (FSCT reads it as one),
    // and an explicit unknown is one (FSCT does not).
    assert!(!discernible(CreatorType::Tool, "syft2 scanner"));
    assert!(discernible(CreatorType::Tool, "acme NOASSERTION"));
    // Only tools are read.
    assert!(!discernible(CreatorType::Person, "acme 1.0"));
}

#[test]
fn authored_hash_facts_read_the_explicit_unknown_and_the_strength() {
    let hash = |algorithm, value: &str, provenance| {
        let mut h = Hash::new(algorithm, value.to_string());
        h.provenance = provenance;
        h
    };
    let with = |name: &str, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.hashes = hashes;
        c
    };
    let (authored, enriched) = (HashProvenance::Authored, HashProvenance::Enriched);
    let md5 = "a".repeat(32);
    let sha256 = "b".repeat(64);
    let sbom = sbom_of(vec![
        with(
            "sentinel",
            vec![hash(HashAlgorithm::Sha256, " NOASSERTION ", authored)],
        ),
        with("weak", vec![hash(HashAlgorithm::Md5, &md5, authored)]),
        with(
            "weak-and-strong",
            vec![
                hash(HashAlgorithm::Md5, &md5, authored),
                hash(HashAlgorithm::Sha256, &sha256, authored),
            ],
        ),
        with(
            "enriched-strong",
            vec![
                hash(HashAlgorithm::Md5, &md5, authored),
                hash(HashAlgorithm::Sha256, &sha256, enriched),
            ],
        ),
        with(
            "bad-strong",
            vec![hash(HashAlgorithm::Sha256, "zz", authored)],
        ),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let facts = |name| view(&ev, name).authored_hashes().facts;
    let sentinel = facts("sentinel");
    assert!(sentinel.present && !sentinel.plausible && sentinel.declared_unknown);
    assert!(facts("weak").plausible && !facts("weak").plausible_strong);
    assert!(facts("weak-and-strong").plausible_strong);
    assert!(facts("enriched-strong").plausible && !facts("enriched-strong").plausible_strong);
    let bad = facts("bad-strong");
    assert!(bad.present && !bad.plausible && !bad.plausible_strong && !bad.declared_unknown);
}

#[test]
fn the_strong_algorithms_are_those_cisa_2026_finds_no_shortfall_in() {
    let algorithms = [
        (HashAlgorithm::Md5, 32),
        (HashAlgorithm::Sha1, 40),
        (HashAlgorithm::Sha256, 64),
        (HashAlgorithm::Sha384, 96),
        (HashAlgorithm::Sha512, 128),
        (HashAlgorithm::Sha3_256, 64),
        (HashAlgorithm::Sha3_384, 96),
        (HashAlgorithm::Sha3_512, 128),
        (HashAlgorithm::Blake2b256, 64),
        (HashAlgorithm::Blake2b384, 96),
        (HashAlgorithm::Blake2b512, 128),
        (HashAlgorithm::Blake3, 64),
        (HashAlgorithm::Streebog256, 64),
        (HashAlgorithm::Streebog512, 128),
        (HashAlgorithm::Other("SHA224".to_string()), 56),
        (HashAlgorithm::Other("MD6".to_string()), 64),
    ];
    for (algorithm, digits) in algorithms {
        let mut c = component("c");
        c.hashes = vec![Hash::new(algorithm.clone(), "e".repeat(digits))];
        let sbom = sbom_of(vec![c]);
        let ev = SbomEvidence::new(&sbom, as_of());
        let facts = view(&ev, "c").authored_hashes().facts;
        assert!(facts.plausible, "{algorithm}");
        assert_eq!(
            facts.plausible_strong,
            hash_algorithm_shortfall(&algorithm).is_none(),
            "{algorithm}"
        );
    }
}

#[test]
fn a_bom_reference_on_any_component_links_an_external_sbom() {
    let mut dependency = component("dependency");
    dependency.external_refs.push(ExternalReference {
        ref_type: ExternalRefType::Bom,
        url: "https://acme.test/dependency.cdx.json".to_string(),
        comment: None,
        hashes: Vec::new(),
    });
    let linked = sbom_of(vec![component("app"), dependency]);
    assert!(SbomEvidence::new(&linked, as_of()).has_bom_reference());
    let alone = sbom_of(vec![component("app")]);
    assert!(!SbomEvidence::new(&alone, as_of()).has_bom_reference());
}

#[test]
fn version_range_group_and_ecosystem_are_facts_of_their_own() {
    let mut external = component("external");
    external.is_external = true;
    external.version_range = Some(">=1.0 <2.0".to_string());
    let mut grouped = component("grouped");
    grouped.group = Some(" org.acme ".to_string());
    grouped.version_range = Some("TBD".to_string());
    let mut placeholder_group = component("placeholder-group");
    placeholder_group.group = Some("N/A".to_string());
    let mut npm = component("npm");
    npm.ecosystem = Some(Ecosystem::Npm);
    let sbom = sbom_of(vec![external, grouped, placeholder_group, npm]);
    let ev = SbomEvidence::new(&sbom, as_of());

    let external = view(&ev, "external");
    assert!(external.is_external());
    assert_eq!(external.version_range().value, Known::Value(">=1.0 <2.0"));
    assert!(!external.version().is_known());
    let grouped = view(&ev, "grouped");
    assert!(!grouped.is_external());
    assert_eq!(grouped.version_range().raw, Some("TBD"));
    assert!(!grouped.version_range().is_known());
    assert_eq!(grouped.group().value, Known::Value("org.acme"));
    assert_eq!(view(&ev, "placeholder-group").group().value, Known::Missing);
    assert_eq!(view(&ev, "npm").group().raw, None);
    assert!(view(&ev, "npm").ecosystem_declared());
    assert!(!grouped.ecosystem_declared());
}

#[test]
fn the_primary_is_the_component_the_document_names() {
    let product = component("product");
    let lib = component("lib");
    let mut sbom = sbom_of(vec![lib, product.clone()]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.components().all(|c| !c.is_primary()));

    sbom.primary_component_id = Some(product.canonical_id);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "product").is_primary());
    assert!(!view(&ev, "lib").is_primary());

    // A primary id that names no component makes none of them the primary.
    sbom.primary_component_id = Some(component("missing").canonical_id);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.components().all(|c| !c.is_primary()));
}

#[test]
fn vulnerability_hook_references_count_on_any_component() {
    let hooked = |ref_type, url: &str| {
        let product = component("product");
        let mut dependency = component("dependency");
        dependency.external_refs.push(ExternalReference {
            ref_type,
            url: url.to_string(),
            comment: None,
            hashes: Vec::new(),
        });
        let mut sbom = sbom_of(vec![product.clone(), dependency]);
        sbom.primary_component_id = Some(product.canonical_id);
        SbomEvidence::new(&sbom, as_of()).vulnerability_hook_reference()
    };
    let reachable = "https://acme.test/security";
    assert!(hooked(ExternalRefType::Advisories, reachable));
    assert!(hooked(ExternalRefType::SecurityContact, reachable));
    assert!(!hooked(
        ExternalRefType::SecurityContact,
        "security@example.com"
    ));
    // A VEX/VDR or a linked BOM is a document, not a contact.
    assert!(hooked(ExternalRefType::VulnerabilityAssertion, "TBD"));
    assert!(hooked(ExternalRefType::Bom, "https://example.com/bom.json"));
    assert!(!hooked(ExternalRefType::Support, reachable));
    let bare = sbom_of(vec![component("lib")]);
    assert!(!SbomEvidence::new(&bare, as_of()).vulnerability_hook_reference());
}

#[test]
fn the_creation_timestamp_is_read_as_parsed() {
    // The parsers write the Unix epoch for a missing timestamp.
    let mut sbom = sbom_of(vec![]);
    sbom.document.created = jiff::Timestamp::UNIX_EPOCH;
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(!ev.document().has_known_timestamp);
    assert_eq!(ev.document().created, jiff::Timestamp::UNIX_EPOCH);

    sbom.document.created = as_of();
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.document().has_known_timestamp);
    assert_eq!(ev.document().created, as_of());
}

#[test]
fn copyright_and_concluded_licence_are_value_states() {
    let mut known = component("known");
    known.copyright = Some(" (c) Acme ".to_string());
    known.licenses.concluded = Some(LicenseExpression::new("MIT".to_string()));
    let mut sentinel = component("sentinel");
    sentinel.copyright = Some("NOASSERTION".to_string());
    sentinel.licenses.concluded = Some(LicenseExpression::new("NOASSERTION".to_string()));
    let mut declared_only = component("declared-only");
    declared_only
        .licenses
        .add_declared(LicenseExpression::new("MIT".to_string()));
    let sbom = sbom_of(vec![known, sentinel, declared_only]);
    let ev = SbomEvidence::new(&sbom, as_of());

    assert_eq!(
        view(&ev, "known").copyright().value,
        Known::Value("(c) Acme")
    );
    assert_eq!(view(&ev, "known").concluded_license().raw, Some("MIT"));
    assert!(view(&ev, "known").concluded_license().is_known());
    let sentinel = view(&ev, "sentinel");
    assert_eq!(sentinel.copyright().value, Known::DeclaredUnknown);
    assert!(!sentinel.concluded_license().is_known());
    let declared_only = view(&ev, "declared-only");
    assert_eq!(declared_only.copyright().raw, None);
    assert_eq!(declared_only.concluded_license().value, Known::Missing);
    assert!(declared_only.licenses().is_known());
}

#[test]
fn authored_hash_facts_read_the_sha2_family() {
    let with = |name: &str, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.hashes = hashes;
        c
    };
    let sha256 = "a".repeat(64);
    let sbom = sbom_of(vec![
        with(
            "authored-sha256",
            vec![Hash::new(HashAlgorithm::Sha256, sha256.clone())],
        ),
        with(
            "enriched-sha256",
            vec![Hash::enriched(HashAlgorithm::Sha256, sha256.clone())],
        ),
        with(
            "sha3",
            vec![Hash::new(HashAlgorithm::Sha3_256, sha256.clone())],
        ),
        with(
            "md5-and-enriched-sha256",
            vec![
                Hash::enriched(HashAlgorithm::Sha256, sha256),
                Hash::new(HashAlgorithm::Md5, "b".repeat(32)),
                Hash::new(HashAlgorithm::Sha512, "zz".to_string()),
            ],
        ),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let facts = |name| view(&ev, name).authored_hashes().facts;

    assert!(facts("authored-sha256").plausible);
    assert!(facts("authored-sha256").plausible_sha2_256_plus);
    assert!(!facts("enriched-sha256").plausible);
    // SHA-3 is strong, but not of the SHA-2 family.
    assert!(facts("sha3").plausible && !facts("sha3").plausible_sha2_256_plus);
    // An implausible SHA-512 counts for nothing.
    assert!(facts("md5-and-enriched-sha256").plausible);
    assert!(!facts("md5-and-enriched-sha256").plausible_sha2_256_plus);
    let listed: Vec<_> = view(&ev, "md5-and-enriched-sha256")
        .authored_hashes()
        .iter()
        .map(|h| h.algorithm.clone())
        .collect();
    assert_eq!(listed, [HashAlgorithm::Md5, HashAlgorithm::Sha512]);
    // The any-provenance facts still count the enriched hash.
    assert!(view(&ev, "enriched-sha256").hashes().facts.plausible);
}

#[test]
fn placeholders_name_the_fields_that_hold_one() {
    let mut vague = component("vague");
    vague.version = Some(" TBD ".to_string());
    vague.supplier = Some(Organization::new("N/A".to_string()));
    vague
        .licenses
        .add_declared(LicenseExpression::new("MIT".to_string()));
    vague
        .licenses
        .add_declared(LicenseExpression::new("tbd".to_string()));
    vague.licenses.concluded = Some(LicenseExpression::new("unspecified".to_string()));
    vague.copyright = Some("-".to_string());
    let mut concluded = component("concluded");
    concluded.licenses.concluded = Some(LicenseExpression::new("todo".to_string()));
    let mut sentinels = component("sentinels");
    sentinels.version = Some("NOASSERTION".to_string());
    sentinels.supplier = Some(Organization::new("UNKNOWN".to_string()));
    let sbom = sbom_of(vec![vague, concluded, sentinels]);
    let ev = SbomEvidence::new(&sbom, as_of());

    assert_eq!(
        view(&ev, "vague").placeholders(),
        Placeholders {
            version: Some(" TBD "),
            supplier: Some("N/A"),
            license: Some("tbd"),
            copyright: Some("-"),
        }
    );
    assert_eq!(view(&ev, "concluded").placeholders().license, Some("todo"));
    // An explicit sentinel declares the value unknown; it is no placeholder.
    assert_eq!(
        view(&ev, "sentinels").placeholders(),
        Placeholders::default()
    );
}

#[test]
fn supplier_declared_reads_the_supplier_name_only() {
    let with_supplier = |name: &str, supplier: &str| {
        let mut c = component(name);
        c.supplier = Some(Organization::new(supplier.to_string()));
        c
    };
    let mut manufacturer = component("manufacturer");
    manufacturer.manufacturer = Some(Organization::new("Acme".to_string()));
    let sbom = sbom_of(vec![
        with_supplier("acme", "Acme"),
        with_supplier("tbd", "TBD"),
        with_supplier("blank", "  "),
        manufacturer,
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "acme").supplier_declared());
    assert!(view(&ev, "tbd").supplier_declared());
    assert!(!view(&ev, "blank").supplier_declared());
    assert!(!view(&ev, "manufacturer").supplier_declared());
    assert!(view(&ev, "manufacturer").producer().is_known());
}

#[test]
fn identifier_kinds_are_counted_and_bom_references_found() {
    let mut two = component("two");
    two.identifiers.purl = Some("pkg:npm/two@1.0.0".to_string());
    two.identifiers
        .cpe
        .push("cpe:2.3:a:acme:two:1.0.0:*:*:*:*:*:*:*".to_string());
    let mut linked = component("linked");
    linked.external_refs.push(ExternalReference {
        ref_type: ExternalRefType::Bom,
        url: "https://acme.test/linked.cdx.json".to_string(),
        comment: None,
        hashes: Vec::new(),
    });
    let sbom = sbom_of(vec![two, linked]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert_eq!(view(&ev, "two").ids().count(), 2);
    assert_eq!(view(&ev, "linked").ids().count(), 0);
    assert!(view(&ev, "linked").bom_reference());
    assert!(!view(&ev, "two").bom_reference());
}

#[test]
fn primary_direct_dependencies_follow_the_edges() {
    let app = component("app");
    let lib = component("lib");
    let leaf = component("leaf");
    let ghost = component("ghost");
    let mut sbom = sbom_of(vec![leaf.clone(), lib.clone(), app.clone()]);
    sbom.add_edge(edge(&app, &lib));
    sbom.add_edge(edge(&app, &ghost));
    sbom.add_edge(edge(&app, &lib));
    sbom.add_edge(edge(&lib, &leaf));
    // Without a primary there are no direct dependencies.
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.graph().direct.is_empty());
    assert_eq!(ev.graph().direct_edge_count, 0);
    assert!(!ev.graph().dynamic_edge);

    sbom.primary_component_id = Some(app.canonical_id.clone());
    sbom.add_edge(DependencyEdge::new(
        leaf.canonical_id.clone(),
        lib.canonical_id.clone(),
        DependencyType::DynamicLink,
    ));
    let ev = SbomEvidence::new(&sbom, as_of());
    let graph = ev.graph();
    let names: Vec<_> = graph
        .direct
        .iter()
        .map(|ix| ev.component(*ix).name())
        .collect();
    assert_eq!(names, ["lib"]);
    assert_eq!(graph.direct_edge_count, 3);
    assert_eq!(graph.unresolved_direct.as_ref(), [&ghost.canonical_id]);
    assert!(graph.dynamic_edge);
    assert!(view(&ev, "app").has_outgoing() && view(&ev, "lib").has_outgoing());
    assert!(view(&ev, "leaf").has_outgoing());
    let sbom = sbom_of(vec![leaf, lib]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.components().all(|c| !c.has_outgoing()));
}

#[test]
fn document_format_signature_lifecycle_and_creators() {
    let mut sbom = sbom_of(vec![]);
    sbom.document.format = SbomFormat::Spdx;
    sbom.document.spec_version = "SPDX-2.3".to_string();
    sbom.document.creators = vec![
        Creator {
            creator_type: CreatorType::Tool,
            name: "syft 1.0".to_string(),
            email: None,
        },
        Creator {
            creator_type: CreatorType::Person,
            name: "NOASSERTION".to_string(),
            email: Some("TBD".to_string()),
        },
        Creator {
            creator_type: CreatorType::Organization,
            name: "TBD".to_string(),
            email: Some("sbom@acme.test".to_string()),
        },
    ];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(doc.spdx2 && !doc.signed);
    assert_eq!(doc.lifecycle_phase.value, Known::Missing);
    // The organization is identified by its email address.
    assert!(doc.has_identified_non_tool_creator);
    assert!(doc.has_tool_creator && doc.tool_name_has_digit);

    sbom.document.format = SbomFormat::CycloneDx;
    sbom.document.spec_version = "1.6".to_string();
    sbom.document.lifecycle_phase = Some("build".to_string());
    sbom.document.signature = Some(SignatureInfo {
        algorithm: "ES256".to_string(),
        has_value: true,
    });
    sbom.document.creators = vec![
        Creator {
            creator_type: CreatorType::Tool,
            name: "syft".to_string(),
            email: None,
        },
        Creator {
            creator_type: CreatorType::Person,
            name: "TBD".to_string(),
            email: None,
        },
    ];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(!doc.spdx2 && doc.signed);
    assert!(doc.lifecycle_phase.is_known());
    assert!(!doc.has_identified_non_tool_creator);
    assert!(doc.has_tool_creator && !doc.tool_name_has_digit);

    // A digit in a person's name says nothing about a tool.
    sbom.document.creators = vec![Creator {
        creator_type: CreatorType::Person,
        name: "Jane Doe 2".to_string(),
        email: None,
    }];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(doc.has_identified_non_tool_creator);
    assert!(!doc.has_tool_creator && !doc.tool_name_has_digit);
}

#[test]
fn a_tool_creator_counts_whatever_its_name() {
    let creator = |creator_type, name: &str| Creator {
        creator_type,
        name: name.to_string(),
        email: None,
    };
    let mut sbom = sbom_of(vec![]);
    sbom.document.creators = vec![
        creator(CreatorType::Person, "Jane Doe"),
        creator(CreatorType::Organization, "Tooling Inc"),
    ];
    assert!(
        !SbomEvidence::new(&sbom, as_of())
            .document()
            .has_tool_creator
    );
    sbom.document
        .creators
        .push(creator(CreatorType::Tool, "NOASSERTION"));
    assert!(
        SbomEvidence::new(&sbom, as_of())
            .document()
            .has_tool_creator
    );
}

/// The rule families attestation evidence can count for.
const FAMILIES: [AttestationRuleFamily; 3] = [
    AttestationRuleFamily::Ssdf,
    AttestationRuleFamily::Eo14028,
    AttestationRuleFamily::Cra,
];

/// Declarations whose one attestation fully supports one requirement of
/// each standard in `requirements`, given as (standard name, requirement
/// identifier), with evidence valid from 2026-01-10 to 2027-01-10.
fn declarations_supporting(requirements: &[(&str, &str)]) -> AttestationDeclarations {
    use crate::model::{
        AttestationAssertion, AttestationMapEntry, CdxaRef, CdxaResolution, DeclaredClaim,
        DeclaredEvidence, DefinedRequirement, DefinedStandard,
    };
    let reference = |raw: &str, resolution: CdxaResolution| CdxaRef {
        raw: raw.to_string(),
        resolution,
    };
    let at = |instant: &str| crate::utils::time::parse_rfc3339(instant).expect("valid instant");
    AttestationDeclarations {
        claims: vec![DeclaredClaim {
            bom_ref: Some("claim".to_string()),
            target: Some(reference("target", CdxaResolution::Target)),
            evidence: vec![reference("evidence", CdxaResolution::Evidence)],
            ..DeclaredClaim::default()
        }],
        evidence: vec![DeclaredEvidence {
            bom_ref: Some("evidence".to_string()),
            created: Some(at("2026-01-10T00:00:00Z")),
            expires: Some(at("2027-01-10T00:00:00Z")),
            ..DeclaredEvidence::default()
        }],
        attestations: vec![AttestationAssertion {
            map: (0..requirements.len())
                .map(|n| AttestationMapEntry {
                    requirement: Some(reference(
                        &format!("requirement-{n}"),
                        CdxaResolution::Requirement,
                    )),
                    claims: vec![reference("claim", CdxaResolution::Claim)],
                    conformance_score: Some(1.0),
                    ..AttestationMapEntry::default()
                })
                .collect(),
            ..AttestationAssertion::default()
        }],
        standards: requirements
            .iter()
            .enumerate()
            .map(|(n, (standard, identifier))| DefinedStandard {
                bom_ref: Some(format!("standard-{n}")),
                name: Some((*standard).to_string()),
                requirements: vec![DefinedRequirement {
                    bom_ref: Some(format!("requirement-{n}")),
                    identifier: Some((*identifier).to_string()),
                    ..DefinedRequirement::default()
                }],
                ..DefinedStandard::default()
            })
            .collect(),
        ..AttestationDeclarations::default()
    }
}

/// The identifiers of the requirements of `family` that `ev` holds as
/// supported, in order.
fn supported_ids(ev: &SbomEvidence<'_>, family: AttestationRuleFamily) -> Vec<String> {
    ev.supported_requirements(family)
        .filter_map(|s| s.requirement.identifier.clone())
        .collect()
}

#[test]
fn attestations_are_judged_once_and_read_by_family() {
    let mut sbom = NormalizedSbom::default();
    sbom.extensions.declarations = Some(declarations_supporting(&[
        ("NIST Secure Software Development Framework", "PS.1"),
        ("Executive Order 14028", "4e-autogeneration"),
        ("Internal policy", "X.1"),
    ]));
    let ev = SbomEvidence::new(&sbom, as_of());
    assert_eq!(supported_ids(&ev, AttestationRuleFamily::Ssdf), ["PS.1"]);
    assert_eq!(
        supported_ids(&ev, AttestationRuleFamily::Eo14028),
        ["4e-autogeneration"]
    );
    // A requirement no family knows counts for none.
    assert!(supported_ids(&ev, AttestationRuleFamily::Cra).is_empty());
    let declarations = sbom.declarations().expect("declarations");
    for family in FAMILIES {
        let derived: Vec<_> = declarations
            .evidence_for_family(family, as_of())
            .iter()
            .map(|s| format!("{s:?}"))
            .collect();
        let cached: Vec<_> = ev
            .supported_requirements(family)
            .map(|s| format!("{s:?}"))
            .collect();
        assert_eq!(cached, derived, "{family:?}");
    }

    // Evidence that has expired at the instant supports nothing.
    let later = crate::utils::time::parse_rfc3339("2027-06-01T00:00:00Z").expect("valid instant");
    let expired = SbomEvidence::new(&sbom, later);
    assert!(supported_ids(&expired, AttestationRuleFamily::Ssdf).is_empty());

    let bare = NormalizedSbom::default();
    let ev = SbomEvidence::new(&bare, as_of());
    assert!(FAMILIES.iter().all(|f| supported_ids(&ev, *f).is_empty()));
}

#[test]
fn references_on_any_component_count_a_dependency() {
    let reference = |ref_type, url: &str| ExternalReference {
        ref_type,
        url: url.to_string(),
        comment: None,
        hashes: Vec::new(),
    };
    // [VCS, build, vulnerability reference] of a product and one dependency
    // that carries `refs`.
    let facts = |refs: Vec<ExternalReference>| {
        let product = component("product");
        let mut dependency = component("dependency");
        dependency.external_refs = refs;
        let mut sbom = sbom_of(vec![product.clone(), dependency]);
        sbom.primary_component_id = Some(product.canonical_id);
        let ev = SbomEvidence::new(&sbom, as_of());
        [
            ev.has_vcs_reference(),
            ev.has_build_reference(),
            ev.has_vulnerability_reference_on_any_component(),
        ]
    };
    assert_eq!(facts(vec![]), [false; 3]);
    assert_eq!(
        facts(vec![reference(
            ExternalRefType::Vcs,
            "https://git.test/dep"
        )]),
        [true, false, false]
    );
    for build in [ExternalRefType::BuildMeta, ExternalRefType::BuildSystem] {
        assert_eq!(
            facts(vec![reference(build, "https://ci.test/dep")]),
            [false, true, false]
        );
    }
    // A dependency's own advisories count here.
    assert_eq!(
        facts(vec![reference(
            ExternalRefType::Advisories,
            "https://dep.test/advisories"
        )]),
        [false, false, true]
    );
    // A contact that reaches nobody does not, nor does a support reference.
    assert_eq!(
        facts(vec![
            reference(ExternalRefType::SecurityContact, "security@example.com"),
            reference(ExternalRefType::Support, "https://dep.test/support"),
        ]),
        [false; 3]
    );
    // A vulnerability assertion is a document, whatever its locator.
    assert_eq!(
        facts(vec![reference(
            ExternalRefType::VulnerabilityAssertion,
            "NOASSERTION"
        )]),
        [false, false, true]
    );
}

#[test]
fn has_vulnerabilities_tells_whether_any_component_lists_one() {
    let mut vulnerable = component("vulnerable");
    let sbom = sbom_of(vec![component("clean"), vulnerable.clone()]);
    assert!(!SbomEvidence::new(&sbom, as_of()).has_vulnerabilities());
    vulnerable.vulnerabilities = vec![VulnerabilityRef::new(
        "CVE-1".to_string(),
        VulnerabilitySource::Osv,
    )];
    let sbom = sbom_of(vec![component("clean"), vulnerable]);
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(ev.has_vulnerabilities());
    assert_eq!(ev.vulnerabilities().len(), 1);
}

#[test]
fn a_crypto_reference_names_the_last_component_with_that_bom_ref() {
    let with_ref = |name: &str, bom_ref: &str| {
        let mut c = Component::new(name.to_string(), bom_ref.to_string());
        c.identifiers.purl = Some(format!("pkg:generic/{name}@1"));
        c.canonical_id = c.identifiers.canonical_id();
        c
    };
    let sbom = sbom_of(vec![
        with_ref("first", "algo-1"),
        with_ref("unnamed", ""),
        with_ref("second", "algo-1"),
        with_ref("other", "algo-2"),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let named = |bom_ref: &str| ev.resolve_bom_ref(bom_ref).map(|c| c.name());
    assert_eq!(named("algo-1"), Some("second"));
    assert_eq!(named("algo-2"), Some("other"));
    assert_eq!(named(""), None);
    assert_eq!(named("algo-3"), None);
    // As the SBOM's own index resolves them.
    let index = sbom.build_index();
    for bom_ref in ["algo-1", "algo-2", "", "algo-3"] {
        assert_eq!(
            ev.resolve_bom_ref(bom_ref).map(|c| c.canonical_id()),
            index.resolve_bom_ref(bom_ref),
            "{bom_ref}"
        );
    }
}

#[test]
fn a_component_is_classified_once_as_the_crypto_checks_classify_it() {
    use super::super::crypto::{Declared, crypto_component_identity};
    use crate::model::{
        AlgorithmClass, AlgorithmProperties, CryptoAssetType, CryptoPrimitive, CryptoProperties,
    };
    let mut aes = component("AES-GCM");
    aes.component_type = ComponentType::Cryptographic;
    aes.crypto_properties = Some(Box::new(
        CryptoProperties::new(CryptoAssetType::Algorithm).with_algorithm_properties(
            AlgorithmProperties::new(CryptoPrimitive::Ae)
                .with_algorithm_family("AES".to_string())
                .with_classical_security_level(256),
        ),
    ));
    // A component without crypto properties is classified by its name, as
    // the target of a crypto reference is.
    let sbom = sbom_of(vec![
        aes,
        component("sha224WithRSAEncryption"),
        component("lib"),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());

    let aes = view(&ev, "AES-GCM");
    assert_eq!(aes.algorithm().family.as_deref(), Some("AES"));
    assert_eq!(aes.classical_bits(), Some(256));
    assert!(aes.crypto_properties().is_some());
    assert!(
        std::ptr::eq(aes.algorithm(), view(&ev, "AES-GCM").algorithm()),
        "the classification is derived once"
    );
    let signature = view(&ev, "sha224WithRSAEncryption");
    assert_eq!(
        signature.algorithm().class,
        AlgorithmClass::ClassicalQuantumVulnerable
    );
    assert!(signature.crypto_properties().is_none());
    assert_eq!(signature.classical_bits(), None);
    let declared = format!("{:?}", signature.algorithm_declared());
    assert!(
        declared.contains("SHA-224"),
        "the signature names its 112-bit digest: {declared}"
    );
    assert_eq!(view(&ev, "lib").algorithm().class, AlgorithmClass::Unknown);
    for (c, comp) in ev.components().zip(sbom.components.values()) {
        assert_eq!(
            c.algorithm(),
            &crypto_component_identity(comp).classification
        );
        assert_eq!(
            format!("{:?}", c.algorithm_declared()),
            format!("{:?}", Declared::of(comp))
        );
    }
}

#[test]
fn the_ai_scope_lists_models_datasets_and_suspects_by_position() {
    let typed = |name: &str, component_type: ComponentType| {
        let mut c = component(name);
        c.component_type = component_type;
        c
    };
    let lib = typed("lib", ComponentType::Library);
    let model = typed("model", ComponentType::MachineLearningModel);
    let mut described = typed("described", ComponentType::Application);
    described.ml_model = Some(Box::new(MlModelInfo::default()));
    let mut dataset = typed("dataset", ComponentType::Data);
    dataset.dataset = Some(DatasetInfo::default());
    // A model with dataset evidence is in both lists and counts once.
    let mut both = typed("both", ComponentType::MachineLearningModel);
    both.dataset = Some(DatasetInfo::default());
    let config = typed("config", ComponentType::Data);
    let mut suspect = typed("suspect", ComponentType::Library);
    suspect.identifiers.purl = Some("pkg:huggingface/acme/suspect@1".to_string());
    let mut hosted = typed("hosted", ComponentType::Data);
    hosted.identifiers.purl = Some("pkg:huggingface/datasets/hosted@1".to_string());
    hosted.dataset = Some(DatasetInfo::default());
    let sbom = sbom_of(vec![
        lib, model, described, dataset, both, config, suspect, hosted,
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let ai = ev.ai();
    let names =
        |ixs: &[ComponentIx]| -> Vec<&str> { ev.components_at(ixs).map(|c| c.name()).collect() };
    assert_eq!(names(&ai.models), ["model", "described", "both"]);
    assert_eq!(names(&ai.datasets), ["dataset", "both", "hosted"]);
    assert_eq!(names(&ai.untyped_models), ["suspect"]);
    assert!(ai.applicable);
    assert_eq!(ai.component_count, 6);

    let plain = sbom_of(vec![component("lib"), typed("config", ComponentType::Data)]);
    let ev = SbomEvidence::new(&plain, as_of());
    assert!(!ev.ai().applicable);
    assert_eq!(ev.ai().component_count, 0);
}

#[test]
fn a_model_declares_training_datasets_in_its_card_or_by_nesting_one() {
    let typed = |name: &str, component_type: ComponentType| {
        let mut c = component(name);
        c.component_type = component_type;
        c
    };
    let contains = |from: &Component, to: &Component| {
        DependencyEdge::new(
            from.canonical_id.clone(),
            to.canonical_id.clone(),
            DependencyType::Contains,
        )
    };
    let nesting = typed("nesting", ComponentType::MachineLearningModel);
    let depending = typed("depending", ComponentType::MachineLearningModel);
    let config_only = typed("config-only", ComponentType::MachineLearningModel);
    let mut carded = typed("carded", ComponentType::MachineLearningModel);
    carded.ml_model = Some(Box::new(MlModelInfo {
        training_datasets: vec![DatasetRef {
            reference: Some("ds".to_string()),
            name: None,
            purl: None,
        }],
        ..MlModelInfo::default()
    }));
    let mut data = typed("data", ComponentType::Data);
    data.dataset = Some(DatasetInfo::default());
    let config = typed("config", ComponentType::Data);
    let mut sbom = sbom_of(vec![
        nesting.clone(),
        depending.clone(),
        config_only.clone(),
        carded,
        data.clone(),
        config.clone(),
    ]);
    sbom.add_edge(contains(&nesting, &data));
    sbom.add_edge(edge(&depending, &data));
    sbom.add_edge(contains(&config_only, &config));
    sbom.add_edge(contains(&component("ghost"), &data));
    let ev = SbomEvidence::new(&sbom, as_of());
    assert!(view(&ev, "nesting").declares_training_datasets());
    assert!(!view(&ev, "depending").declares_training_datasets());
    assert!(!view(&ev, "config-only").declares_training_datasets());
    assert!(view(&ev, "carded").declares_training_datasets());
    assert!(!view(&ev, "data").declares_training_datasets());
}

#[test]
fn each_ai_profile_keeps_its_own_documentation_reading() {
    let model = |name: &str, ml: MlModelInfo| {
        let mut c = component(name);
        c.component_type = ComponentType::MachineLearningModel;
        c.ml_model = Some(Box::new(ml));
        c
    };
    let ethics = model(
        "ethics",
        MlModelInfo {
            ethical_considerations: vec![crate::model::EthicalConsideration::default()],
            ..MlModelInfo::default()
        },
    );
    let limited = model(
        "limited",
        MlModelInfo {
            limitations: Some("English only".to_string()),
            ..MlModelInfo::default()
        },
    );
    let architected = model(
        "architected",
        MlModelInfo {
            architecture_name: Some("bert".to_string()),
            use_cases: vec!["triage".to_string()],
            energy_kwh_training: Some(1.0),
            ..MlModelInfo::default()
        },
    );
    let mut described = component("described");
    described.description = Some("A model".to_string());
    let mut referenced = component("referenced");
    referenced.external_refs.push(ExternalReference {
        ref_type: ExternalRefType::ModelCard,
        url: "https://acme.test/card".to_string(),
        comment: None,
        hashes: Vec::new(),
    });
    referenced.external_refs.push(ExternalReference {
        ref_type: ExternalRefType::Bom,
        url: "https://acme.test/runtime.cdx.json".to_string(),
        comment: None,
        hashes: Vec::new(),
    });
    let raw = |name: &str, analysis: serde_json::Value| {
        let mut c = component(name);
        c.extensions.raw = Some(serde_json::json!({
            "modelCard": { "quantitativeAnalysis": analysis }
        }));
        c
    };
    let dataset = |name: &str, ds: DatasetInfo| {
        let mut c = component(name);
        c.dataset = Some(ds);
        c
    };
    let sbom = sbom_of(vec![
        ethics,
        limited,
        architected,
        described,
        referenced,
        raw(
            "measured",
            serde_json::json!({ "performanceMetrics": [{}] }),
        ),
        raw("empty-analysis", serde_json::json!({})),
        raw("null-analysis", serde_json::Value::Null),
        dataset(
            "pii",
            DatasetInfo {
                sensitivity_classifications: vec!["Contains PII".to_string()],
                ..DatasetInfo::default()
            },
        ),
        dataset(
            "public",
            DatasetInfo {
                sensitivity_classifications: vec!["none".to_string()],
                ..DatasetInfo::default()
            },
        ),
        dataset(
            "confidential-level",
            DatasetInfo {
                confidentiality_level: Some("internal".to_string()),
                anonymization: vec!["k-anonymity".to_string()],
                ..DatasetInfo::default()
            },
        ),
        dataset("bare-dataset", DatasetInfo::default()),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());

    // Limitations: the EU AI Act accepts considerations, BSI/G7 does not.
    assert!(view(&ev, "ethics").states_limitations_or_considerations());
    assert!(!view(&ev, "ethics").states_limitations());
    assert!(view(&ev, "limited").states_limitations());
    assert!(view(&ev, "limited").states_limitations_or_considerations());
    // A general description (EU AI Act) is more than a model card (BSI/G7).
    let architected = view(&ev, "architected");
    assert!(architected.has_general_description() && architected.declares_architecture());
    assert!(!architected.references_model_card());
    assert!(architected.declares_use_cases() && architected.declares_training_energy());
    let described = view(&ev, "described");
    assert!(described.has_general_description() && !described.references_model_card());
    assert!(!described.declares_use_cases() && !described.declares_training_energy());
    let referenced = view(&ev, "referenced");
    assert!(referenced.has_general_description() && referenced.references_model_card());
    assert!(!referenced.declares_architecture());
    assert!(referenced.references_bom() && !described.references_bom());
    // Validation metrics: a non-empty quantitative analysis in the raw model card.
    assert!(view(&ev, "measured").declares_validation_metrics());
    assert!(!view(&ev, "empty-analysis").declares_validation_metrics());
    assert!(!view(&ev, "null-analysis").declares_validation_metrics());
    assert!(!view(&ev, "limited").declares_validation_metrics());
    // Sensitivity: the EU AI Act reads the classifications, BSI/G7 the
    // confidentiality level too.
    let pii = view(&ev, "pii");
    assert!(pii.classifies_sensitivity() && pii.classifies_personal_data());
    let public = view(&ev, "public");
    assert!(public.classifies_sensitivity() && !public.classifies_personal_data());
    let level = view(&ev, "confidential-level");
    assert!(!level.classifies_sensitivity() && level.declares_sensitivity_or_confidentiality());
    assert!(level.declares_dataset_provenance() && !public.declares_dataset_provenance());
    let bare = view(&ev, "bare-dataset");
    assert!(!bare.declares_sensitivity_or_confidentiality() && !bare.classifies_personal_data());
}

#[test]
fn the_bsi_ai_name_check_rejects_placeholders() {
    let mut placeholder = component("TBD");
    placeholder.identifiers.format_id = "ref-placeholder".to_string();
    let mut none = component("none");
    none.identifiers.purl = Some("pkg:npm/none@1.0.0".to_string());
    let sbom = sbom_of(vec![placeholder, none, component("real")]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let tbd = view(&ev, "TBD");
    assert!(tbd.name_known() && !tbd.name_known_not_placeholder());
    assert!(view(&ev, "none").name_known_not_placeholder());
    assert!(view(&ev, "real").name_known_not_placeholder());
}

#[test]
fn the_nist_approved_hash_set_leaves_out_streebog() {
    let with = |name: &str, hashes: Vec<Hash>| {
        let mut c = component(name);
        c.hashes = hashes;
        c
    };
    let sbom = sbom_of(vec![
        with(
            "streebog",
            vec![Hash::new(HashAlgorithm::Streebog256, "d".repeat(64))],
        ),
        with(
            "sha3",
            vec![Hash::new(HashAlgorithm::Sha3_256, "a".repeat(64))],
        ),
        with(
            "bad-sha256",
            vec![Hash::new(HashAlgorithm::Sha256, "zz".to_string())],
        ),
    ]);
    let ev = SbomEvidence::new(&sbom, as_of());
    let facts = |name| view(&ev, name).hashes().facts;
    assert!(facts("streebog").plausible_strong && !facts("streebog").plausible_nist_approved);
    assert!(facts("sha3").plausible_nist_approved);
    assert!(!facts("bad-sha256").plausible_nist_approved);
}

#[test]
fn document_facts_read_the_tool_and_organization_creators_and_the_format_version() {
    let creator = |creator_type, name: &str| Creator {
        creator_type,
        name: name.to_string(),
        email: None,
    };
    let mut sbom = sbom_of(vec![]);
    sbom.document.format_version = String::new();
    sbom.document.spec_version = String::new();
    sbom.document.creators = vec![creator(CreatorType::Person, "Jane")];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(!doc.has_tool_creator && !doc.has_organization_creator);
    assert!(doc.format_version.is_empty());

    // Any organization creator counts, a placeholder name too.
    sbom.document.format_version = "1.6".to_string();
    sbom.document.creators = vec![
        creator(CreatorType::Organization, "NOASSERTION"),
        creator(CreatorType::Tool, "syft"),
    ];
    let ev = SbomEvidence::new(&sbom, as_of());
    let doc = ev.document();
    assert!(doc.has_tool_creator && doc.has_organization_creator);
    assert_eq!(doc.format_version, "1.6");
    assert!(!ev.manufacturer().identified);
}

// ----------------------------------------------------------------------------
// The facts do not depend on when or where a group is derived
// ----------------------------------------------------------------------------

/// Every fact of `ev`, derived in the order given, as text.
fn every_fact(ev: &SbomEvidence<'_>, reversed: bool) -> String {
    let mut groups: Vec<Box<dyn Fn() -> String + '_>> = vec![
        Box::new(|| format!("{:?}", ev.document())),
        Box::new(|| format!("{:?}", ev.graph())),
        Box::new(|| format!("{:?}", ev.manufacturer())),
        Box::new(|| format!("{:?}", ev.vulnerabilities())),
        Box::new(|| format!("{:?}", ev.duplicates())),
        Box::new(|| {
            format!(
                "{} {} {} {} {} {} {}",
                ev.cycle_count(),
                ev.has_lifecycle_property(),
                ev.package_count(false),
                ev.package_count(true),
                ev.has_vulnerability_assertion(),
                ev.has_bom_reference(),
                ev.vulnerability_hook_reference()
            )
        }),
        Box::new(|| {
            ev.components()
                .map(|c| {
                    format!(
                        "{:?} {:?} {:?} {:?} {:?} {} {} {} {} {} {:?} {} {} {} {} {:?} {:?} {} {} {:?} {:?} {} \
                         {} {:?} {:?} {:?} {} {}\n",
                        c.version(),
                        c.producer(),
                        c.licenses().state,
                        c.hashes().facts,
                        c.ids(),
                        c.name_known(),
                        c.package_scoped(),
                        c.excluded_scope(),
                        c.touched(),
                        c.version_present(),
                        c.eol_status(),
                        c.license_present(),
                        c.direct_dependency(),
                        c.depends_on_firmware(),
                        c.has_vulnerabilities(),
                        c.first_non_spdx_license(),
                        c.authored_hashes().facts,
                        c.is_primary(),
                        c.is_external(),
                        c.version_range(),
                        c.group(),
                        c.ecosystem_declared(),
                        c.supplier_declared(),
                        c.copyright(),
                        c.concluded_license(),
                        c.placeholders(),
                        c.bom_reference(),
                        c.has_outgoing(),
                    ) + &format!(
                        "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
                        c.name_known_not_placeholder(),
                        c.declares_training_datasets(),
                        c.has_general_description(),
                        c.declares_use_cases(),
                        c.declares_validation_metrics(),
                        c.states_limitations_or_considerations(),
                        c.declares_training_energy(),
                        c.references_model_card(),
                        c.declares_architecture(),
                        c.states_limitations(),
                        c.references_bom(),
                        c.classifies_sensitivity(),
                        c.classifies_personal_data(),
                        c.declares_sensitivity_or_confidentiality(),
                        c.declares_dataset_provenance(),
                    )
                })
                .collect()
        }),
        Box::new(|| {
            format!(
                "{:?}",
                FAMILIES.map(|f| ev.supported_requirements(f).collect::<Vec<_>>())
            )
        }),
        Box::new(|| {
            format!(
                "{} {} {} {}",
                ev.has_vcs_reference(),
                ev.has_build_reference(),
                ev.has_vulnerabilities(),
                ev.has_vulnerability_reference_on_any_component()
            )
        }),
        Box::new(|| {
            ev.components()
                .map(|c| {
                    format!(
                        "{:?} {:?} {:?}\n",
                        c.algorithm(),
                        c.algorithm_declared(),
                        ev.resolve_bom_ref(c.format_id()).map(|t| t.canonical_id()),
                    )
                })
                .collect()
        }),
        Box::new(|| format!("{:?}", ev.ai())),
    ];
    if reversed {
        groups.reverse();
    }
    let mut parts: Vec<String> = groups.iter().map(|group| group()).collect();
    if reversed {
        parts.reverse();
    }
    parts.concat()
}

#[test]
fn derived_twice_the_facts_are_equal() {
    for fixture in fixtures().into_iter().step_by(5) {
        let first = every_fact(&SbomEvidence::new(&fixture.1, as_of()), false);
        let second = every_fact(&SbomEvidence::new(&fixture.1, as_of()), true);
        assert_eq!(first, second, "{}", fixture.0.display());
    }
}

#[test]
fn facts_derived_on_several_threads_equal_those_derived_on_one() {
    for fixture in fixtures().into_iter().step_by(7) {
        let alone = every_fact(&SbomEvidence::new(&fixture.1, as_of()), false);
        let shared = SbomEvidence::new(&fixture.1, as_of());
        let seen: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|n| {
                    let shared = &shared;
                    scope.spawn(move || every_fact(shared, n % 2 == 1))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("no thread panics"))
                .collect()
        });
        for facts in seen {
            assert_eq!(facts, alone, "{}", fixture.0.display());
        }
    }
}

// ----------------------------------------------------------------------------
// Agreement: every fact equals the predicates it replaces, on every fixture
// ----------------------------------------------------------------------------

/// The extensions of the SBOM fixtures (as the equivalence gate reads them).
const SUFFIXES: &[&str] = &[".json", ".xml", ".spdx", ".rdf", ".jsonld", ".tv"];

/// Every fixture under tests/fixtures that parses as an SBOM, by path.
fn fixtures() -> Vec<(PathBuf, NormalizedSbom)> {
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, found);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| SUFFIXES.iter().any(|s| n.ends_with(s)))
                && std::fs::metadata(&path).is_ok_and(|m| m.len() <= 2_000_000)
            {
                found.push(path);
            }
        }
    }
    let mut paths = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"),
        &mut paths,
    );
    let parsed: Vec<_> = paths
        .into_iter()
        .filter_map(|path| {
            let sbom = crate::parsers::parse_sbom(&path).ok()?;
            Some((path, sbom))
        })
        .collect();
    assert!(
        parsed.len() > 100,
        "the agreement tests read the fixtures; only {} parsed",
        parsed.len()
    );
    parsed
}

/// FSCT's component facts against what fsct.rs derived from the component.
fn assert_fsct_component_facts_agree(view: &ComponentView<'_, '_>, comp: &Component, at: &str) {
    let supplier_declared = comp
        .supplier
        .as_ref()
        .is_some_and(|s| !s.name.trim().is_empty());
    assert_eq!(view.supplier_declared(), supplier_declared, "{at}");
    let kinds = usize::from(comp.identifiers.purl.is_some())
        + usize::from(!comp.identifiers.cpe.is_empty())
        + usize::from(!comp.identifiers.swhid.is_empty())
        + usize::from(comp.identifiers.swid.is_some());
    assert_eq!(view.ids().count(), kinds, "{at}");
    assert_eq!(view.copyright().raw, comp.copyright.as_deref(), "{at}");
    assert_eq!(
        view.copyright().is_known(),
        has_known_value(&comp.copyright),
        "{at}"
    );
    let concluded = comp
        .licenses
        .concluded
        .as_ref()
        .is_some_and(|l| known_value(Some(l.expression.as_str())).is_some());
    assert_eq!(view.concluded_license().is_known(), concluded, "{at}");

    let authored: Vec<_> = comp
        .hashes
        .iter()
        .filter(|h| h.provenance == HashProvenance::Authored)
        .collect();
    let plausible: Vec<_> = authored
        .iter()
        .filter(|h| plausible_digest(&h.algorithm, &h.value))
        .collect();
    let facts = view.authored_hashes().facts;
    assert_eq!(
        facts.plausible_sha2_256_plus,
        plausible.iter().any(|h| matches!(
            h.algorithm,
            HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512
        )),
        "{at}"
    );

    let licenses = comp.licenses.all_licenses();
    let expected = Placeholders {
        version: comp.version.as_deref().filter(|v| is_placeholder(v)),
        supplier: comp
            .supplier
            .as_ref()
            .filter(|s| is_placeholder(&s.name))
            .map(|s| s.name.as_str()),
        license: licenses
            .iter()
            .find(|l| is_placeholder(&l.expression))
            .map(|l| l.expression.as_str()),
        copyright: comp.copyright.as_deref().filter(|c| is_placeholder(c)),
    };
    assert_eq!(view.placeholders(), expected, "{at}");
    assert_eq!(
        view.bom_reference(),
        comp.external_refs
            .iter()
            .any(|r| r.ref_type == ExternalRefType::Bom),
        "{at}"
    );
}

#[test]
fn component_facts_agree_with_the_predicates_on_every_fixture() {
    use super::super::{ComplianceChecker, ComplianceLevel};
    let checkers = [false, true].map(|include| {
        ComplianceChecker::new(ComplianceLevel::NtiaMinimum)
            .with_as_of(as_of())
            .with_include_excluded_scope(include)
    });
    for (path, sbom) in fixtures() {
        let at = path.display();
        let ev = SbomEvidence::new(&sbom, as_of());
        assert_eq!(ev.component_count(), sbom.components.len(), "{at}");
        let direct_ids = sbom.direct_dependency_ids();
        for (view, comp) in ev.components().zip(sbom.components.values()) {
            let at = format!("{at}: {}", comp.canonical_id.value());
            assert!(std::ptr::eq(view.name(), comp.name.as_str()), "{at}");
            assert_eq!(view.name_known(), known_component_name(comp), "{at}");
            assert_eq!(view.version().raw, comp.version.as_deref(), "{at}");
            assert_eq!(
                view.version().is_known(),
                has_known_value(&comp.version),
                "{at}"
            );
            let producer = view.producer();
            assert_eq!(producer.is_known(), has_known_producer(comp), "{at}");
            // CISA 2026's explicit-unknown producer (cisa2026.rs).
            let marked_unknown = comp
                .supplier
                .iter()
                .chain(&comp.manufacturer)
                .any(|o| is_declared_unknown(o.name.trim()))
                || comp
                    .author
                    .as_deref()
                    .is_some_and(|a| is_declared_unknown(a.trim()));
            assert_eq!(
                producer.state != ValueState::Missing,
                has_known_producer(comp) || marked_unknown,
                "{at}"
            );
            assert_eq!(
                view.hashes().facts.plausible,
                comp.hashes
                    .iter()
                    .any(|h| plausible_digest(&h.algorithm, &h.value)),
                "{at}"
            );
            assert_eq!(
                view.ids().any(),
                comp.identifiers.has_cra_identifier(),
                "{at}"
            );
            // The CRA checks' raw reads (cra.rs).
            assert_eq!(view.version_present(), comp.version.is_some(), "{at}");
            assert_eq!(
                view.eol_status(),
                comp.eol.as_ref().map(|e| e.status),
                "{at}"
            );
            assert_eq!(
                view.license_present(),
                !comp.licenses.declared.is_empty() || comp.licenses.concluded.is_some(),
                "{at}"
            );
            assert_eq!(
                view.direct_dependency(),
                direct_ids.contains(&comp.canonical_id),
                "{at}"
            );
            assert_eq!(
                view.depends_on_firmware(),
                sbom.edges.iter().any(|e| {
                    e.from == comp.canonical_id
                        && sbom.components.get(&e.to).is_some_and(|child| {
                            matches!(child.component_type, ComponentType::Firmware)
                        })
                }),
                "{at}"
            );
            assert_eq!(
                view.has_vulnerabilities(),
                !comp.vulnerabilities.is_empty(),
                "{at}"
            );
            // BSI TR-03183-2's licence-name and authored-hash reading (bsi.rs).
            let known_licenses: Vec<_> = comp
                .licenses
                .all_licenses()
                .into_iter()
                .filter(|l| known_value(Some(l.expression.as_str())).is_some())
                .collect();
            assert_eq!(
                view.first_non_spdx_license(),
                known_licenses
                    .iter()
                    .find(|l| !l.is_valid_spdx)
                    .map(|l| l.expression.as_str()),
                "{at}"
            );
            let authored: Vec<&Hash> = comp
                .hashes
                .iter()
                .filter(|h| h.provenance == HashProvenance::Authored)
                .collect();
            let authored_facts = view.authored_hashes().facts;
            assert_eq!(authored_facts.present, !authored.is_empty(), "{at}");
            assert_eq!(
                authored_facts.plausible_sha512,
                authored.iter().any(|h| {
                    h.algorithm == HashAlgorithm::Sha512 && plausible_digest(&h.algorithm, &h.value)
                }),
                "{at}"
            );
            assert!(
                view.authored_hashes()
                    .iter()
                    .map(std::ptr::from_ref)
                    .eq(authored.iter().map(|h| std::ptr::from_ref(*h))),
                "{at}"
            );
            // CISA 2026's authored-hash and version reading (cisa2026.rs).
            assert_eq!(
                authored_facts.plausible,
                authored
                    .iter()
                    .any(|h| plausible_digest(&h.algorithm, &h.value)),
                "{at}"
            );
            assert_eq!(
                authored_facts.plausible_strong,
                authored.iter().any(|h| {
                    hash_algorithm_shortfall(&h.algorithm).is_none()
                        && plausible_digest(&h.algorithm, &h.value)
                }),
                "{at}"
            );
            assert_eq!(
                authored_facts.declared_unknown,
                authored.iter().any(|h| is_declared_unknown(h.value.trim())),
                "{at}"
            );
            assert_eq!(
                view.version().value != Known::Missing,
                value_state(comp.version.as_deref()) != ValueState::Missing,
                "{at}"
            );
            // PCI DSS 6.3.2's version range and supplier evidence
            // (pci_dss.rs).
            assert_eq!(view.is_external(), comp.is_external, "{at}");
            assert_eq!(
                view.version_range().raw,
                comp.version_range.as_deref(),
                "{at}"
            );
            assert_eq!(
                view.version_range().is_known(),
                has_known_value(&comp.version_range),
                "{at}"
            );
            assert_eq!(
                view.group().is_known(),
                has_known_value(&comp.group),
                "{at}"
            );
            assert_eq!(view.ecosystem_declared(), comp.ecosystem.is_some(), "{at}");
            assert_fsct_component_facts_agree(&view, comp, &at);
            for (include, checker) in [false, true].into_iter().zip(&checkers) {
                assert_eq!(
                    !include && view.excluded_scope(),
                    checker.legacy_leaves_out(&sbom, comp),
                    "{at}"
                );
                assert_eq!(
                    view.package_scoped() && (include || !view.excluded_scope()),
                    checker.legacy_judges_package(&sbom, comp),
                    "{at}"
                );
            }
            assert_ai_facts_agree(&sbom, &view, comp, &at);
        }
        for (include, checker) in [false, true].into_iter().zip(&checkers) {
            assert_eq!(
                ev.package_count(include),
                checker.legacy_package_components(&sbom).count(),
                "{at}"
            );
        }
    }
}

/// FSCT's document and graph facts against what fsct.rs derived from the
/// SBOM.
fn assert_fsct_document_and_graph_facts_agree(
    ev: &SbomEvidence<'_>,
    sbom: &NormalizedSbom,
    at: &str,
) {
    use std::collections::HashSet;
    let doc = ev.document();
    assert_eq!(
        doc.lifecycle_phase.raw,
        sbom.document.lifecycle_phase.as_deref(),
        "{at}"
    );
    // The tool test of fsct.rs.
    let creators = &sbom.document.creators;
    let tools: Vec<_> = creators
        .iter()
        .filter(|c| c.creator_type == CreatorType::Tool)
        .collect();
    assert_eq!(
        doc.tool_name_has_digit,
        tools
            .iter()
            .any(|c| c.name.chars().any(|ch| ch.is_ascii_digit())),
        "{at}"
    );

    // The primary's direct dependencies, as FSCT derived them.
    let primary = sbom
        .primary_component_id
        .as_ref()
        .filter(|id| sbom.components.contains_key(*id));
    let mut direct_edge_count = 0;
    let mut unresolved = Vec::new();
    let mut direct = Vec::new();
    let mut seen = HashSet::new();
    if let Some(primary) = primary {
        for edge in &sbom.edges {
            if &edge.from == primary {
                direct_edge_count += 1;
                if sbom.components.contains_key(&edge.to) {
                    if seen.insert(&edge.to) {
                        direct.push(&edge.to);
                    }
                } else {
                    unresolved.push(&edge.to);
                }
            }
        }
    }
    let graph = ev.graph();
    assert_eq!(graph.direct_edge_count, direct_edge_count, "{at}");
    assert_eq!(graph.unresolved_direct.to_vec(), unresolved, "{at}");
    let listed: Vec<_> = graph
        .direct
        .iter()
        .map(|ix: &ComponentIx| ev.component(*ix).canonical_id())
        .collect();
    assert_eq!(listed, direct, "{at}");
    let sources: HashSet<_> = sbom.edges.iter().map(|e| &e.from).collect();
    for (view, id) in ev.components().zip(sbom.components.keys()) {
        assert_eq!(view.has_outgoing(), sources.contains(id), "{at}");
    }
    let dynamic = sbom.edges.iter().any(|e| {
        matches!(
            e.relationship,
            DependencyType::DynamicLink
                | DependencyType::RuntimeDependsOn
                | DependencyType::ProvidedDependsOn
        )
    });
    assert_eq!(graph.dynamic_edge, dynamic, "{at}");
}

/// The AI checks' component reads (eu_ai_act.rs, bsi_sbom_for_ai.rs), as
/// they derived them, against the facts that replace them.
fn assert_ai_facts_agree(
    sbom: &NormalizedSbom,
    view: &ComponentView<'_, '_>,
    comp: &Component,
    at: &str,
) {
    assert_eq!(
        view.name_known_not_placeholder(),
        known_component_name(comp) && !is_placeholder(&comp.name),
        "{at}"
    );
    let nist_approved = |a: &HashAlgorithm| {
        matches!(
            a,
            HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
                | HashAlgorithm::Sha3_256
                | HashAlgorithm::Sha3_384
                | HashAlgorithm::Sha3_512
                | HashAlgorithm::Blake2b256
                | HashAlgorithm::Blake2b384
                | HashAlgorithm::Blake2b512
                | HashAlgorithm::Blake3
        )
    };
    assert_eq!(
        view.hashes().facts.plausible_nist_approved,
        comp.hashes
            .iter()
            .filter(|h| plausible_digest(&h.algorithm, &h.value))
            .any(|h| nist_approved(&h.algorithm)),
        "{at}"
    );
    assert_eq!(
        view.declares_training_datasets(),
        ai_shared::declares_training_datasets(sbom, comp),
        "{at}"
    );
    let ml = comp.ml_model.as_ref();
    assert_eq!(
        view.has_general_description(),
        comp.description.is_some()
            || ai_shared::has_model_card_ref(comp)
            || ml.is_some_and(|m| {
                m.architecture_family.is_some()
                    || m.architecture_name.is_some()
                    || m.model_card_url.is_some()
            }),
        "{at}"
    );
    assert_eq!(
        view.declares_use_cases(),
        ml.is_some_and(|m| !m.use_cases.is_empty()),
        "{at}"
    );
    let typed_metrics = ml.is_some_and(|m| !m.performance_metrics.is_empty());
    let raw_metrics = !typed_metrics
        && comp.extensions.raw.as_ref().is_some_and(|raw| {
            [
                "/modelCard/quantitativeAnalysis",
                "/mlModel/modelCard/quantitativeAnalysis",
            ]
            .iter()
            .filter_map(|p| raw.pointer(p))
            .any(|v| match v {
                serde_json::Value::Null => false,
                serde_json::Value::Array(a) => !a.is_empty(),
                serde_json::Value::Object(o) => !o.is_empty(),
                _ => true,
            })
        });
    assert_eq!(
        view.declares_validation_metrics(),
        typed_metrics || raw_metrics,
        "{at}"
    );
    assert_eq!(
        view.states_limitations_or_considerations(),
        ml.is_some_and(|m| {
            m.limitations.is_some()
                || !m.ethical_considerations.is_empty()
                || !m.fairness.is_empty()
        }),
        "{at}"
    );
    assert_eq!(
        view.declares_training_energy(),
        ml.is_some_and(|m| m.energy_kwh_training.is_some()),
        "{at}"
    );
    assert_eq!(
        view.references_model_card(),
        ml.and_then(|m| m.model_card_url.as_ref()).is_some() || ai_shared::has_model_card_ref(comp),
        "{at}"
    );
    assert_eq!(
        view.declares_architecture(),
        ml.is_some_and(|m| m.architecture_family.is_some() || m.architecture_name.is_some()),
        "{at}"
    );
    assert_eq!(
        view.states_limitations(),
        ml.and_then(|m| m.limitations.as_ref()).is_some(),
        "{at}"
    );
    assert_eq!(
        view.references_bom(),
        comp.external_refs
            .iter()
            .any(|r| r.ref_type == ExternalRefType::Bom),
        "{at}"
    );
    let ds = comp.dataset.as_ref();
    assert_eq!(
        view.classifies_sensitivity(),
        ds.is_some_and(|d| !d.sensitivity_classifications.is_empty()),
        "{at}"
    );
    assert_eq!(
        view.classifies_personal_data(),
        ds.is_some_and(|d| {
            d.sensitivity_classifications.iter().any(|s| {
                let s = s.to_lowercase();
                s.contains("personal")
                    || s.contains("pii")
                    || s.contains("sensitive")
                    || s.contains("confidential")
            })
        }),
        "{at}"
    );
    assert_eq!(
        view.declares_sensitivity_or_confidentiality(),
        ds.is_some_and(|d| {
            !d.sensitivity_classifications.is_empty() || d.confidentiality_level.is_some()
        }),
        "{at}"
    );
    assert_eq!(
        view.declares_dataset_provenance(),
        ds.is_some_and(|d| {
            d.intended_use.is_some()
                || !d.preprocessing.is_empty()
                || !d.anonymization.is_empty()
                || !d.governance_owners.is_empty()
        }),
        "{at}"
    );
}

#[test]
fn document_graph_and_manufacturer_facts_agree_on_every_fixture() {
    use std::collections::HashSet;
    for (path, sbom) in fixtures() {
        let at = path.display();
        let ev = SbomEvidence::new(&sbom, as_of());
        let doc = ev.document();
        let document = &sbom.document;
        assert_eq!(doc.spec_version, document.spec_version_parsed(), "{at}");
        assert_eq!(
            doc.has_known_timestamp,
            document.has_known_timestamp(),
            "{at}"
        );
        assert_eq!(
            doc.created_unparsed,
            document.created_unparsed.as_deref(),
            "{at}"
        );
        assert_eq!(doc.creators.len(), document.creators.len(), "{at}");
        // BSI TR-03183-2's creator of the SBOM (bsi.rs).
        assert_eq!(
            doc.has_non_tool_creator,
            document
                .creators
                .iter()
                .any(|c| c.creator_type != CreatorType::Tool),
            "{at}"
        );
        // CISA 2026's document reading (cisa2026.rs).
        assert_eq!(doc.spdx2, is_spdx2(&sbom), "{at}");
        assert_eq!(
            doc.has_identified_non_tool_creator,
            document
                .creators
                .iter()
                .any(|c| c.creator_type != CreatorType::Tool && creator_identified(c)),
            "{at}"
        );
        assert_eq!(
            doc.lifecycle_phase.is_known(),
            known_value(document.lifecycle_phase.as_deref()).is_some(),
            "{at}"
        );
        let tools: Vec<_> = document
            .creators
            .iter()
            .filter(|c| c.creator_type == CreatorType::Tool)
            .collect();
        assert_eq!(doc.has_tool_creator, !tools.is_empty(), "{at}");
        assert_eq!(
            doc.tool_version_discernible,
            tools.iter().any(|t| tool_name_carries_version(&t.name)),
            "{at}"
        );
        assert_eq!(doc.doc_version, document.doc_version, "{at}");
        assert_eq!(
            doc.serial_number_text.raw,
            document.serial_number.as_deref(),
            "{at}"
        );
        assert_eq!(
            doc.serial_number_text.is_known(),
            known_value(document.serial_number.as_deref()).is_some(),
            "{at}"
        );
        assert_eq!(
            ev.has_bom_reference(),
            sbom.components.values().any(|c| {
                c.external_refs
                    .iter()
                    .any(|r| matches!(r.ref_type, ExternalRefType::Bom))
            }),
            "{at}"
        );
        assert_eq!(doc.name.is_known(), has_known_value(&document.name), "{at}");
        assert_eq!(
            doc.security_contact_reaches,
            known_contact(document.security_contact.as_deref()),
            "{at}"
        );
        assert_eq!(
            doc.vulnerability_disclosure_url_reaches,
            known_contact(document.vulnerability_disclosure_url.as_deref()),
            "{at}"
        );
        assert_eq!(
            ev.primary().map(|p| p.canonical_id()),
            sbom.primary_component().map(|p| &p.canonical_id),
            "{at}"
        );
        // The CRA checks' document reads (cra.rs).
        assert_eq!(doc.created, document.created, "{at}");
        assert_eq!(doc.signed, document_signed(&sbom), "{at}");
        assert_eq!(doc.signature_present, document.signature.is_some(), "{at}");
        assert_eq!(
            doc.spdx3_by_prefix,
            document.format == SbomFormat::Spdx && document.spec_version.starts_with("3."),
            "{at}"
        );
        assert_eq!(
            doc.security_profile_declared,
            document
                .profile_conformance
                .iter()
                .any(|p| p.to_lowercase().contains("security")),
            "{at}"
        );
        assert_eq!(
            doc.licensing_profile_declared,
            document
                .profile_conformance
                .iter()
                .any(|p| p.to_lowercase().contains("licensing")),
            "{at}"
        );
        assert_eq!(
            ev.has_vulnerability_assertion(),
            sbom.components.values().any(|comp| {
                comp.external_refs.iter().any(|r| {
                    matches!(
                        r.ref_type,
                        ExternalRefType::VulnerabilityAssertion
                            | ExternalRefType::ExploitabilityStatement
                    )
                })
            }),
            "{at}"
        );
        // The primary as PCI DSS 6.3.2 tells it apart: by the inventory's
        // key (pci_dss.rs).
        for (view, id) in ev.components().zip(sbom.components.keys()) {
            assert_eq!(
                view.is_primary(),
                sbom.primary_component_id.as_ref() == Some(id),
                "{at}"
            );
        }
        // PCI DSS 6.3.2's vulnerability-management hooks (pci_dss.rs).
        let hook_reference = sbom.components.values().any(|c| {
            c.external_refs.iter().any(|r| match r.ref_type {
                ExternalRefType::Advisories | ExternalRefType::SecurityContact => {
                    super::super::shared::is_contact_reference(r)
                }
                ExternalRefType::VulnerabilityAssertion | ExternalRefType::Bom => true,
                _ => false,
            })
        });
        assert_eq!(ev.vulnerability_hook_reference(), hook_reference, "{at}");
        assert_fsct_document_and_graph_facts_agree(&ev, &sbom, &at.to_string());

        // The dependency graph, as the generic dependency checks derived it.
        let mut connected = HashSet::new();
        let mut incoming = HashSet::new();
        for edge in &sbom.edges {
            connected.insert(&edge.from);
            connected.insert(&edge.to);
            incoming.insert(&edge.to);
        }
        for (view, comp) in ev.components().zip(sbom.components.values()) {
            assert_eq!(
                view.touched(),
                connected.contains(&comp.canonical_id),
                "{at}"
            );
            assert_eq!(
                view.declares_no_dependencies(),
                comp.extensions
                    .properties
                    .iter()
                    .any(|p| p.name == crate::parsers::DECLARED_NO_DEPENDENCIES_PROPERTY),
                "{at}"
            );
        }
        assert_eq!(
            ev.graph().root_count,
            sbom.components
                .keys()
                .filter(|id| !incoming.contains(id))
                .count(),
            "{at}"
        );
        assert_eq!(
            ev.cycle_count(),
            crate::quality::cycles::dependency_cycle_count(&sbom),
            "{at}"
        );

        let vulns: Vec<_> = ev
            .vulnerabilities()
            .iter()
            .map(|f| {
                (
                    ev.component(f.component).canonical_id().clone(),
                    f.vuln.id.clone(),
                    f.justified_not_affected,
                )
            })
            .collect();
        let expected: Vec<_> = sbom
            .all_vulnerabilities()
            .into_iter()
            .map(|(c, v)| {
                (
                    c.canonical_id.clone(),
                    v.id.clone(),
                    justified_not_affected(v),
                )
            })
            .collect();
        assert_eq!(vulns, expected, "{at}");

        let duplicates: Vec<_> = sbom
            .components
            .keys()
            .filter_map(|id| sbom.duplicate_components.get(id))
            .map(|d| d.canonical_id.clone())
            .collect();
        let listed: Vec<_> = ev
            .duplicates()
            .iter()
            .map(|d| d.canonical_id.clone())
            .collect();
        assert_eq!(listed, duplicates, "{at}");

        let manufacturer = ev.manufacturer();
        assert_eq!(
            manufacturer.identified,
            manufacturer_identified(&sbom),
            "{at}"
        );
        assert_eq!(
            manufacturer.unreachable_contact,
            legacy_unreachable_contact(&sbom),
            "{at}"
        );
        // The supported requirements, as
        // `AttestationDeclarations::evidence_for_family` derives them.
        for family in FAMILIES {
            let cached: Vec<_> = ev
                .supported_requirements(family)
                .map(|s| format!("{s:?}"))
                .collect();
            let derived: Vec<_> = sbom.declarations().map_or_else(Vec::new, |d| {
                d.evidence_for_family(family, as_of())
                    .iter()
                    .map(|s| format!("{s:?}"))
                    .collect()
            });
            assert_eq!(cached, derived, "{at}: {family:?}");
        }

        // The references and vulnerabilities of any component, as the SSDF
        // checks derived them.
        let any_reference = |accepts: &dyn Fn(&ExternalReference) -> bool| {
            sbom.components
                .values()
                .any(|c| c.external_refs.iter().any(accepts))
        };
        assert_eq!(
            ev.has_vcs_reference(),
            any_reference(&|r| matches!(r.ref_type, ExternalRefType::Vcs)),
            "{at}"
        );
        assert_eq!(
            ev.has_build_reference(),
            any_reference(&|r| matches!(
                r.ref_type,
                ExternalRefType::BuildMeta | ExternalRefType::BuildSystem
            )),
            "{at}"
        );
        assert_eq!(
            ev.has_vulnerability_reference_on_any_component(),
            any_reference(&|r| match r.ref_type {
                ExternalRefType::Advisories | ExternalRefType::SecurityContact => {
                    super::super::shared::is_contact_reference(r)
                }
                ExternalRefType::VulnerabilityAssertion => true,
                _ => false,
            }),
            "{at}"
        );
        assert_eq!(
            ev.has_vulnerabilities(),
            sbom.components
                .values()
                .any(|c| !c.vulnerabilities.is_empty()),
            "{at}"
        );
        assert_eq!(
            ev.has_vulnerabilities(),
            !ev.vulnerabilities().is_empty(),
            "{at}"
        );

        // The AI checks' document reads (bsi_sbom_for_ai.rs).
        assert_eq!(doc.format_version, document.format_version, "{at}");
        assert_eq!(
            doc.has_organization_creator,
            document
                .creators
                .iter()
                .any(|c| c.creator_type == CreatorType::Organization),
            "{at}"
        );
        // The AI-BOM scope (ai_shared::ai_bom_scope): the same components,
        // in the same order.
        let scope = ai_shared::ai_bom_scope(&sbom);
        let ai = ev.ai();
        let same = |positions: &[ComponentIx], listed: &[&Component]| {
            positions.len() == listed.len()
                && ev
                    .components_at(positions)
                    .zip(listed)
                    .all(|(view, comp)| std::ptr::eq(view.name(), comp.name.as_str()))
        };
        assert!(same(&ai.models, &scope.ml_components), "{at}");
        assert!(same(&ai.datasets, &scope.dataset_components), "{at}");
        assert!(
            same(&ai.untyped_models, &scope.untyped_ml_components),
            "{at}"
        );
        assert_eq!(ai.applicable, scope.is_applicable(), "{at}");
        assert_eq!(ai.component_count, scope.component_count(), "{at}");
        // BSI/G7's infrastructure link: a model in a dependency relationship.
        for model in ev.components_at(&ai.models) {
            let id = model.canonical_id();
            assert_eq!(
                model.touched(),
                sbom.edges.iter().any(|e| e.from == *id || e.to == *id),
                "{at}"
            );
        }
    }
}

#[test]
fn crypto_facts_agree_with_the_classifier_and_the_index_on_every_fixture() {
    use super::super::crypto::{Declared, classical_bits_of, crypto_component_identity};
    for (path, sbom) in fixtures() {
        let at = path.display();
        let ev = SbomEvidence::new(&sbom, as_of());
        for (view, comp) in ev.components().zip(sbom.components.values()) {
            let at = format!("{at}: {}", comp.canonical_id.value());
            assert_eq!(
                view.algorithm(),
                &crypto_component_identity(comp).classification,
                "{at}"
            );
            assert_eq!(
                format!("{:?}", view.algorithm_declared()),
                format!("{:?}", Declared::of(comp)),
                "{at}"
            );
            assert_eq!(view.classical_bits(), classical_bits_of(comp), "{at}");
            assert_eq!(
                view.crypto_properties().map(std::ptr::from_ref),
                comp.crypto_properties.as_deref().map(std::ptr::from_ref),
                "{at}"
            );
        }
        // Every bom-ref the crypto checks resolve (the references of every
        // crypto asset), each component's own, and two that name nothing.
        let index = sbom.build_index();
        let mut refs = vec![String::new(), "no-such-ref".to_string()];
        for comp in sbom.components.values() {
            refs.push(comp.identifiers.format_id.clone());
            let Some(cp) = &comp.crypto_properties else {
                continue;
            };
            if let Some(cert) = &cp.certificate_properties {
                refs.extend(
                    cert.signature_algorithm_refs()
                        .into_iter()
                        .map(str::to_string),
                );
            }
            if let Some(proto) = &cp.protocol_properties {
                for suite in &proto.cipher_suites {
                    refs.extend(suite.algorithms.iter().cloned());
                }
                if let Some(ike) = &proto.ikev2_transform_types {
                    refs.extend(
                        ike.judged_transforms()
                            .into_iter()
                            .filter_map(|t| t.algorithm_ref),
                    );
                }
                refs.extend(proto.crypto_ref_array.iter().cloned());
            }
        }
        for bom_ref in &refs {
            assert_eq!(
                ev.resolve_bom_ref(bom_ref).map(|t| t.canonical_id()),
                index.resolve_bom_ref(bom_ref),
                "{at}: {bom_ref}"
            );
        }
    }
}

#[test]
fn context_package_rules_agree_with_the_checker_on_every_fixture() {
    for (path, sbom) in fixtures() {
        assert_context_package_rules_agree(&sbom, &path.display().to_string());
    }
}

#[test]
fn context_inventory_finding_agrees_in_every_case() {
    let typed = |name: &str, component_type: ComponentType| {
        let mut c = component(name);
        c.component_type = component_type;
        c
    };
    let mut excluded = component("test-dep");
    excluded.scope = Some(DependencyScope::Excluded);
    let cases = [
        ("empty", sbom_of(vec![])),
        (
            "crypto only",
            sbom_of(vec![typed("aes", ComponentType::Cryptographic)]),
        ),
        (
            "files and crypto",
            sbom_of(vec![
                typed("a.c", ComponentType::File),
                typed("aes", ComponentType::Cryptographic),
            ]),
        ),
        ("excluded only", sbom_of(vec![excluded])),
        ("a package", sbom_of(vec![component("lib")])),
    ];
    for (what, sbom) in cases {
        assert_context_package_rules_agree(&sbom, what);
    }
}
