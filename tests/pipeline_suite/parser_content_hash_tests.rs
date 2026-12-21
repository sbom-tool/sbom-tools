//! A component's content hash covers everything the reader put on it.
//!
//! The readers compute the hash of a component when they convert it, and
//! then go on: licences, vulnerabilities, annotations and scopes that the
//! document states apart from the component are attached afterwards. A hash
//! computed before that describes a component the document does not hold.
//! The diff trusts the hash twice: two documents with one hash are reported
//! identical without a comparison, and a component whose hash did not change
//! is not compared.

use std::path::{Path, PathBuf};

use sbom_tools::DiffEngine;
use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::parse_sbom_str;

/// The hashes of `sbom`: the document's, and each component's by name.
fn hashes(sbom: &NormalizedSbom) -> (u64, Vec<(String, u64)>) {
    (
        sbom.content_hash,
        sbom.components
            .values()
            .map(|component| (component.name.clone(), component.content_hash))
            .collect(),
    )
}

/// `sbom` with every hash computed again from what it holds now.
fn rehashed(mut sbom: NormalizedSbom) -> NormalizedSbom {
    for component in sbom.components.values_mut() {
        component.calculate_content_hash();
    }
    sbom.calculate_content_hash();
    sbom
}

/// Every file under `dir`.
fn files_under(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("fixture directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            files_under(&path, found);
        } else {
            found.push(path);
        }
    }
}

/// Every fixture a reader accepts keeps its hashes when they are computed
/// again: none of them was computed too early.
#[test]
fn no_reader_leaves_a_hash_computed_before_the_component_was_complete() {
    let mut files = Vec::new();
    files_under(Path::new("tests/fixtures"), &mut files);
    files.sort();

    let mut read = 0;
    let mut stale = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let Ok(sbom) = parse_sbom_str(&text) else {
            continue;
        };
        read += 1;
        let parsed = hashes(&sbom);
        let complete = hashes(&rehashed(sbom));
        let components: Vec<&str> = parsed
            .1
            .iter()
            .zip(&complete.1)
            .filter(|(early, late)| early != late)
            .map(|(early, _)| early.0.as_str())
            .collect();
        if !components.is_empty() || parsed.0 != complete.0 {
            stale.push(format!("{}: {components:?}", file.display()));
        }
    }

    assert!(read > 50, "only {read} fixtures were read");
    assert!(
        stale.is_empty(),
        "{} of {read} fixtures have a hash computed too early:\n{}",
        stale.len(),
        stale.join("\n")
    );
}

/// Two SPDX 3 documents that differ in the licence a package declares were
/// reported identical: SPDX 3 states the licence in a relationship, which
/// the reader follows after it has hashed the package.
#[test]
fn a_licence_stated_by_an_spdx3_relationship_is_part_of_the_hash() {
    let text = std::fs::read_to_string("tests/fixtures/spdx3/minimal.spdx3.json").expect("fixture");
    let relicensed = text.replace(
        r#""licenseExpression": "MIT""#,
        r#""licenseExpression": "GPL-3.0-only""#,
    );
    assert_ne!(text, relicensed, "the fixture states the MIT licence");
    let old = parse_sbom_str(&text).expect("fixture parses");
    let new = parse_sbom_str(&relicensed).expect("variant parses");

    assert_ne!(old.content_hash, new.content_hash, "the documents differ");
    let result = DiffEngine::new().diff(&old, &new).expect("diff");
    let modified: Vec<&str> = result
        .components
        .modified
        .iter()
        .map(|change| change.name.as_str())
        .collect();
    assert_eq!(modified, ["my-app"], "the package whose licence changed");
}

/// A development dependency that became a runtime one was not a change to
/// the package: SPDX states the scope in the relationship, which the reader
/// turns into the component's scope after it has hashed the package.
#[test]
fn a_scope_stated_by_an_spdx_relationship_is_part_of_the_hash() {
    let text =
        std::fs::read_to_string("tests/fixtures/spdx/dev-dependencies.spdx.json").expect("fixture");
    let shipped = text.replace("DEV_DEPENDENCY_OF", "DEPENDENCY_OF");
    assert_ne!(text, shipped, "the fixture has a development dependency");
    let old = parse_sbom_str(&text).expect("fixture parses");
    let new = parse_sbom_str(&shipped).expect("variant parses");

    let result = DiffEngine::new().diff(&old, &new).expect("diff");
    let mut modified: Vec<&str> = result
        .components
        .modified
        .iter()
        .map(|change| change.name.as_str())
        .collect();
    modified.sort_unstable();
    assert_eq!(
        modified,
        ["@babel/core", "jest"],
        "the development dependency and what only it brought in"
    );
}
