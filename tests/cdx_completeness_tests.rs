//! The completeness a CycloneDX document declares comes from all of its
//! compositions, not from the first.
//!
//! A document states the completeness of each part in a composition of its
//! own. Only the first was read: a document whose first composition says
//! `complete` and whose second says `incomplete` counted as declared
//! complete, and the same document with the two the other way round did
//! not. The declaration is now the least any composition claims.

use sbom_tools::model::CompletenessDeclaration::{
    self, Complete, Incomplete, IncompleteFirstPartyOnly, IncompleteThirdPartyOnly, NotSpecified,
    Unknown,
};
use sbom_tools::parsers::parse_sbom_str;

fn json_document(aggregates: &[Option<&str>]) -> String {
    let compositions: Vec<String> = aggregates
        .iter()
        .enumerate()
        .map(|(i, aggregate)| match aggregate {
            Some(aggregate) => {
                format!(r#"{{"aggregate":"{aggregate}","assemblies":["c{i}"]}}"#)
            }
            None => format!(r#"{{"assemblies":["c{i}"]}}"#),
        })
        .collect();
    let components: Vec<String> = (0..aggregates.len().max(1))
        .map(|i| {
            format!(r#"{{"type":"library","name":"c{i}","version":"1.0.0","bom-ref":"c{i}"}}"#)
        })
        .collect();
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"components":[{}],"compositions":[{}]}}"#,
        components.join(","),
        compositions.join(",")
    )
}

fn xml_document(aggregates: &[&str]) -> String {
    let compositions: String = aggregates
        .iter()
        .map(|aggregate| format!("<composition><aggregate>{aggregate}</aggregate></composition>"))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library" bom-ref="c0"><name>c0</name><version>1.0.0</version></component>
  </components>
  <compositions>{compositions}</compositions>
</bom>"#
    )
}

fn declared(document: &str) -> CompletenessDeclaration {
    parse_sbom_str(document)
        .expect("the document parses")
        .document
        .completeness_declaration
}

#[test]
fn the_declaration_is_the_least_any_composition_claims() {
    let cases: &[(&[&str], CompletenessDeclaration)] = &[
        (&[], Unknown),
        (&["complete"], Complete),
        (&["complete", "complete"], Complete),
        // One part that is not complete, and the whole is not.
        (&["complete", "incomplete"], Incomplete),
        (
            &["complete", "incomplete_first_party_only"],
            IncompleteFirstPartyOnly,
        ),
        (
            &["complete", "incomplete_third_party_only"],
            IncompleteThirdPartyOnly,
        ),
        // Two kinds of incomplete are incomplete.
        (
            &["incomplete_first_party_only", "incomplete_third_party_only"],
            Incomplete,
        ),
        (&["incomplete", "incomplete_first_party_only"], Incomplete),
        // A part nobody vouches for: the whole is not known to be complete.
        (&["complete", "unknown"], Unknown),
        (&["complete", "not_specified"], Unknown),
        (&["complete", "a_value_of_a_later_version"], Unknown),
        (&["unknown", "not_specified"], Unknown),
        (&["not_specified"], NotSpecified),
        (&["not_specified", "not_specified"], NotSpecified),
        // A part stated to be incomplete says more than one left open.
        (&["incomplete", "unknown"], Incomplete),
        (
            &["incomplete_first_party_only", "not_specified", "complete"],
            IncompleteFirstPartyOnly,
        ),
    ];
    for (aggregates, expected) in cases {
        let mut order: Vec<Option<&str>> = aggregates.iter().copied().map(Some).collect();
        // Every rotation and the reverse: the order has no say.
        for _ in 0..order.len().max(1) {
            assert_eq!(declared(&json_document(&order)), *expected, "{order:?}");
            let reversed: Vec<Option<&str>> = order.iter().rev().copied().collect();
            assert_eq!(
                declared(&json_document(&reversed)),
                *expected,
                "{reversed:?}"
            );
            if !order.is_empty() {
                order.rotate_left(1);
            }
        }
    }
}

/// CycloneDX 1.5 added finer kinds of incomplete. They were read as "no
/// declaration"; each is the kind it narrows.
#[test]
fn the_finer_kinds_of_incomplete_are_incomplete() {
    for (aggregate, expected) in [
        (
            "incomplete_first_party_proprietary_only",
            IncompleteFirstPartyOnly,
        ),
        (
            "incomplete_first_party_opensource_only",
            IncompleteFirstPartyOnly,
        ),
        (
            "incomplete_third_party_proprietary_only",
            IncompleteThirdPartyOnly,
        ),
        (
            "incomplete_third_party_opensource_only",
            IncompleteThirdPartyOnly,
        ),
    ] {
        assert_eq!(
            declared(&json_document(&[Some(aggregate)])),
            expected,
            "{aggregate}"
        );
        assert_eq!(
            declared(&json_document(&[Some("complete"), Some(aggregate)])),
            expected,
            "{aggregate} beside complete"
        );
    }
}

/// A composition that states no aggregate vouches for nothing.
#[test]
fn a_composition_without_an_aggregate_is_not_complete() {
    assert_eq!(declared(&json_document(&[Some("complete"), None])), Unknown);
    assert_eq!(declared(&json_document(&[None, Some("complete")])), Unknown);
    assert_eq!(
        declared(&json_document(&[None, Some("incomplete")])),
        Incomplete
    );
}

#[test]
fn the_xml_compositions_are_read_the_same_way() {
    assert_eq!(
        declared(&xml_document(&["complete", "incomplete"])),
        Incomplete
    );
    assert_eq!(
        declared(&xml_document(&["incomplete", "complete"])),
        Incomplete
    );
    assert_eq!(declared(&xml_document(&["complete", "complete"])), Complete);
    assert_eq!(
        declared(&xml_document(&["complete", "incomplete_first_party_only"])),
        IncompleteFirstPartyOnly
    );
}
