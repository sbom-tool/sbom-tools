//! A diff of SBOMs built through the library's API, not read from a file.
//!
//! A reader computes a content hash for every component; the diff uses
//! equal hashes to skip a field-by-field comparison. A component built with
//! `Component::new` has no hash yet (`content_hash == 0`), and so has every
//! other one built that way. Two components without a hash are not two
//! equal components.

use sbom_tools::diff::DiffEngine;
use sbom_tools::model::{Component, DocumentMetadata, LicenseExpression, NormalizedSbom};

/// An SBOM with one component. Every one of them was created at the same
/// moment, so two of them differ in their component only.
fn sbom_of(component: Component) -> NormalizedSbom {
    static CREATED: std::sync::OnceLock<DocumentMetadata> = std::sync::OnceLock::new();
    let document = CREATED.get_or_init(DocumentMetadata::default).clone();
    let mut sbom = NormalizedSbom::new(document);
    sbom.add_component(component);
    sbom
}

fn express(version: &str) -> Component {
    Component::new("express".to_string(), "express-ref".to_string())
        .with_version(version.to_string())
}

fn licensed(license: &str) -> Component {
    let mut component = express("4.18.2");
    component
        .licenses
        .add_declared(LicenseExpression::new(license.to_string()));
    component
}

#[test]
fn a_version_change_is_a_modified_component() {
    let old = sbom_of(express("4.18.2"));
    let new = sbom_of(express("4.18.3"));
    assert_eq!(old.components[0].content_hash, 0, "no hash was computed");

    let result = DiffEngine::new().diff(&old, &new).expect("diff");

    assert_eq!(
        result.components.modified.len(),
        1,
        "the version change is not reported"
    );
    assert_eq!(result.components.modified[0].name, "express");
}

#[test]
fn a_licence_change_is_reported_for_the_component() {
    let old = sbom_of(licensed("MIT"));
    let new = sbom_of(licensed("GPL-3.0-only"));

    let result = DiffEngine::new().diff(&old, &new).expect("diff");

    assert_eq!(
        result.licenses.component_changes.len(),
        1,
        "the licence change is not reported"
    );
    let change = &result.licenses.component_changes[0];
    assert_eq!(change.old_licenses, ["MIT"]);
    assert_eq!(change.new_licenses, ["GPL-3.0-only"]);
}

/// Components that are the same are still not reported.
#[test]
fn equal_components_are_not_modified() {
    let old = sbom_of(licensed("MIT"));
    let new = sbom_of(licensed("MIT"));

    let result = DiffEngine::new().diff(&old, &new).expect("diff");

    assert!(result.components.modified.is_empty());
    assert!(result.licenses.component_changes.is_empty());
    assert_eq!(result.summary.total_changes, 0, "{:?}", result.summary);
}
