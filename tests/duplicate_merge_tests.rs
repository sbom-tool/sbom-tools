//! A component that a document lists many times loads in time that grows
//! with the number of entries, not with its square.
//!
//! Every repeat was merged into the entries before it by sorting all their
//! values again, each by its JSON form: 8,000 entries of one component with
//! a checksum, a reference and a property each took 7 seconds to load in an
//! optimised build, 16,000 took 30, and the time went on growing fourfold
//! for each doubling. The values are now sorted once, when the document
//! has been read.

use std::fmt::Write as _;
use std::sync::mpsc;
use std::time::Duration;

use sbom_tools::model::NormalizedSbom;
use sbom_tools::parsers::parse_sbom_str;

/// A CycloneDX document that lists `alpha` `entries` times, each time with
/// another checksum, reference and property, beside one other component.
fn document(entries: usize) -> String {
    let mut components = String::new();
    for i in 0..entries {
        write!(
            components,
            r#"{{"type":"library","name":"alpha","version":"1.0.0","bom-ref":"ref-{i}",
"purl":"pkg:cargo/alpha@1.0.0",
"supplier":{{"name":"Alpha Org","url":["https://example.com/org/{i}"]}},
"externalReferences":[{{"type":"website","url":"https://example.com/{i}"}}],
"properties":[{{"name":"k{i}","value":"v{i}"}}],
"hashes":[{{"alg":"SHA-256","content":"{i:064x}"}}]}},"#
        )
        .unwrap();
    }
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{components}
{{"type":"library","name":"beta","version":"2.0.0","bom-ref":"beta","purl":"pkg:cargo/beta@2.0.0"}}]}}"#
    )
}

/// The document loaded, or `None` when the loader is still at work after
/// `limit`.
fn load_within(document: String, limit: Duration) -> Option<NormalizedSbom> {
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(parse_sbom_str(&document).expect("the document parses"));
    });
    result.recv_timeout(limit).ok()
}

#[test]
fn many_entries_of_one_component_load_in_time_that_grows_with_their_number() {
    const ENTRIES: usize = 30_000;
    let sbom = load_within(document(ENTRIES), Duration::from_secs(30))
        .unwrap_or_else(|| panic!("{ENTRIES} entries of one component did not load in 30 seconds"));

    assert_eq!(sbom.components.len(), 2);
    let alpha = sbom
        .components
        .values()
        .find(|c| c.name == "alpha")
        .expect("alpha");
    // Nothing of any entry is lost.
    assert_eq!(alpha.hashes.len(), ENTRIES);
    assert_eq!(alpha.external_refs.len(), ENTRIES);
    assert_eq!(alpha.extensions.properties.len(), ENTRIES);
    assert_eq!(
        alpha.supplier.as_ref().map(|org| org.urls.len()),
        Some(ENTRIES)
    );
    let record = sbom
        .duplicate_components
        .values()
        .next()
        .expect("the duplicate is recorded");
    assert_eq!(record.entries, ENTRIES);
    assert_eq!(record.format_ids.len(), ENTRIES);
    assert_eq!(sbom.collision_count, ENTRIES - 1);
}

/// The merged component holds its values in one order whatever order the
/// entries came in, and that order is the sorted one.
#[test]
fn the_merged_values_are_sorted_whatever_the_order_of_the_entries() {
    let forward = parse_sbom_str(&document(40)).expect("the document parses");
    let alpha = forward
        .components
        .values()
        .find(|c| c.name == "alpha")
        .expect("alpha");

    let urls: Vec<&str> = alpha.external_refs.iter().map(|r| r.url.as_str()).collect();
    let mut sorted = urls.clone();
    sorted.sort_unstable();
    assert_eq!(urls, sorted);
    let record = forward
        .duplicate_components
        .values()
        .next()
        .expect("record");
    let mut ids = record.format_ids.clone();
    ids.sort();
    ids.dedup();
    assert_eq!(record.format_ids, ids);

    // The same entries in reverse.
    let reversed = {
        let document = document(40);
        let mut value: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        value["components"]
            .as_array_mut()
            .expect("components")
            .reverse();
        parse_sbom_str(&value.to_string()).expect("the document parses")
    };
    let alpha_reversed = reversed
        .components
        .values()
        .find(|c| c.name == "alpha")
        .expect("alpha");
    assert_eq!(alpha.content_hash, alpha_reversed.content_hash);
    assert_eq!(
        serde_json::to_string(alpha).unwrap(),
        serde_json::to_string(alpha_reversed).unwrap()
    );
}
