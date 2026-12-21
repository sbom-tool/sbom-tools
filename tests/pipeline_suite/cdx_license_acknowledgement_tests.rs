//! A CycloneDX licence says whether it is declared or concluded
//! (`acknowledgement`, CycloneDX 1.6 and later), and that is kept.
//!
//! The reader took every licence of a component for a declared one, and the
//! writer wrote a concluded licence as one more plain entry: the licence an
//! analysis concluded was reported as the one the author declared, and a
//! document converted to CycloneDX and read back had lost which was which.

use sbom_tools::model::{Component, NormalizedSbom};
use sbom_tools::parsers::parse_sbom_str;

fn json_document(licenses: &str) -> String {
    format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
"components":[{{"type":"library","name":"alpha","version":"1.0.0","bom-ref":"alpha",
"purl":"pkg:cargo/alpha@1.0.0","licenses":{licenses}}}]}}"#
    )
}

fn xml_document(licenses: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <components>
    <component type="library" bom-ref="alpha">
      <name>alpha</name>
      <version>1.0.0</version>
      <licenses>{licenses}</licenses>
      <purl>pkg:cargo/alpha@1.0.0</purl>
    </component>
  </components>
</bom>"#
    )
}

fn alpha(sbom: &NormalizedSbom) -> &Component {
    sbom.components
        .values()
        .find(|c| c.name == "alpha")
        .expect("alpha")
}

/// The declared expressions and the concluded one.
fn licenses(document: &str) -> (Vec<String>, Option<String>) {
    let sbom = parse_sbom_str(document).expect("the document parses");
    let component = alpha(&sbom);
    (
        component
            .licenses
            .declared
            .iter()
            .map(|l| l.expression.clone())
            .collect(),
        component
            .licenses
            .concluded
            .as_ref()
            .map(|l| l.expression.clone()),
    )
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_string()).collect()
}

#[test]
fn a_concluded_licence_is_not_a_declared_one() {
    assert_eq!(
        licenses(&json_document(
            r#"[{"license":{"id":"MIT","acknowledgement":"declared"}},
                {"license":{"id":"Apache-2.0","acknowledgement":"concluded"}}]"#
        )),
        (strings(&["MIT"]), Some("Apache-2.0".to_string()))
    );
    // A named licence, and one that says nothing: declared, as before.
    assert_eq!(
        licenses(&json_document(
            r#"[{"license":{"name":"Custom License","acknowledgement":"concluded"}},
                {"license":{"id":"MIT"}}]"#
        )),
        (strings(&["MIT"]), Some("Custom License".to_string()))
    );
}

#[test]
fn a_concluded_expression_is_not_a_declared_one() {
    assert_eq!(
        licenses(&json_document(
            r#"[{"expression":"MIT OR Apache-2.0","acknowledgement":"concluded"}]"#
        )),
        (Vec::new(), Some("MIT OR Apache-2.0".to_string()))
    );
    assert_eq!(
        licenses(&json_document(
            r#"[{"expression":"MIT OR Apache-2.0","acknowledgement":"declared"}]"#
        )),
        (strings(&["MIT OR Apache-2.0"]), None)
    );
}

#[test]
fn licences_without_an_acknowledgement_are_declared() {
    assert_eq!(
        licenses(&json_document(
            r#"[{"license":{"id":"MIT"}},{"license":{"name":"Custom License"}}]"#
        )),
        (strings(&["MIT", "Custom License"]), None)
    );
    // A value no version of the format defines says nothing.
    assert_eq!(
        licenses(&json_document(
            r#"[{"license":{"id":"MIT","acknowledgement":"observed"}}]"#
        )),
        (strings(&["MIT"]), None)
    );
}

/// Several concluded licences are one conclusion: all of them apply.
#[test]
fn several_concluded_licences_are_joined() {
    assert_eq!(
        licenses(&json_document(
            r#"[{"license":{"id":"MIT","acknowledgement":"concluded"}},
                {"license":{"id":"BSD-3-Clause","acknowledgement":"concluded"}},
                {"license":{"id":"Apache-2.0","acknowledgement":"declared"}}]"#
        )),
        (
            strings(&["Apache-2.0"]),
            Some("(MIT) AND (BSD-3-Clause)".to_string())
        )
    );
}

#[test]
fn the_xml_acknowledgement_is_read() {
    assert_eq!(
        licenses(&xml_document(
            r#"<license acknowledgement="declared"><id>MIT</id></license>
               <license acknowledgement="concluded"><id>Apache-2.0</id></license>"#
        )),
        (strings(&["MIT"]), Some("Apache-2.0".to_string()))
    );
    assert_eq!(
        licenses(&xml_document(
            r#"<expression acknowledgement="concluded">MIT OR Apache-2.0</expression>"#
        )),
        (Vec::new(), Some("MIT OR Apache-2.0".to_string()))
    );
    assert_eq!(
        licenses(&xml_document(
            "<license><id>MIT</id></license><expression>MIT OR Apache-2.0</expression>"
        )),
        (strings(&["MIT", "MIT OR Apache-2.0"]), None)
    );
}

/// The `licenses` of `alpha` as the CycloneDX writer emits them.
fn written_licenses(sbom: &NormalizedSbom) -> (serde_json::Value, String) {
    let (document, _) =
        sbom_tools::serialization::emit_cyclonedx(sbom).expect("the SBOM is written");
    let value: serde_json::Value = serde_json::from_str(&document).expect("JSON");
    let licenses = value["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["name"] == "alpha")
        .expect("alpha")["licenses"]
        .clone();
    (licenses, document)
}

/// An SPDX package: its declared licence and the one concluded.
fn spdx_document(declared: &str, concluded: &str) -> String {
    format!(
        r#"{{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"doc",
"documentNamespace":"https://example.com/doc",
"creationInfo":{{"created":"2026-01-01T00:00:00Z","creators":["Tool: test"]}},
"packages":[{{"SPDXID":"SPDXRef-alpha","name":"alpha","versionInfo":"1.0.0",
"downloadLocation":"NOASSERTION","filesAnalyzed":false,
"licenseDeclared":"{declared}","licenseConcluded":"{concluded}"}}]}}"#
    )
}

#[test]
fn the_writer_marks_the_concluded_licence() {
    let sbom = parse_sbom_str(&spdx_document("MIT", "Apache-2.0")).expect("the document parses");
    let (written, _) = written_licenses(&sbom);
    assert_eq!(
        written,
        serde_json::json!([
            { "license": { "id": "MIT" } },
            { "license": { "id": "Apache-2.0", "acknowledgement": "concluded" } }
        ])
    );

    let sbom = parse_sbom_str(&spdx_document("MIT", "MIT OR Apache-2.0")).expect("parses");
    let (written, _) = written_licenses(&sbom);
    assert_eq!(
        written,
        serde_json::json!([
            { "license": { "id": "MIT" } },
            { "expression": "MIT OR Apache-2.0", "acknowledgement": "concluded" }
        ])
    );
}

/// A document written as CycloneDX and read back has the declared and the
/// concluded licence it had, also when the two are the same licence.
#[test]
fn a_converted_document_keeps_which_licence_is_which() {
    for (declared, concluded) in [
        ("MIT", "Apache-2.0"),
        ("MIT", "MIT"),
        ("MIT OR Apache-2.0", "MIT"),
        ("MIT", "MIT OR Apache-2.0"),
        ("NOASSERTION", "MIT"),
    ] {
        let sbom = parse_sbom_str(&spdx_document(declared, concluded)).expect("parses");
        let before = alpha(&sbom).licenses.clone();
        let (_, document) = written_licenses(&sbom);
        let back = parse_sbom_str(&document).expect("the written document parses");
        let after = &alpha(&back).licenses;

        let expressions = |list: &[sbom_tools::model::LicenseExpression]| -> Vec<String> {
            list.iter().map(|l| l.expression.clone()).collect()
        };
        assert_eq!(
            after.concluded.as_ref().map(|l| &l.expression),
            before.concluded.as_ref().map(|l| &l.expression),
            "the concluded licence of {declared} / {concluded}"
        );
        assert_eq!(
            expressions(&after.declared),
            expressions(&before.declared),
            "the declared licence of {declared} / {concluded}"
        );
    }
}
