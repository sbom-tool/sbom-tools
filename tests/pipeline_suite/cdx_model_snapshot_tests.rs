//! What the CycloneDX parser makes of a document, recorded whole.
//!
//! The other parser tests each look at the field they are about. These
//! record the complete normalized model (`normalized_sbom_json`, the payload
//! of `convert --to normalized` and of the C ABI) of documents that together
//! go through every conversion, and the exact text of every refusal, so that
//! a change to the parser that is meant to change nothing can show it.
//!
//! An XML twin of a JSON fixture is not recorded again:
//! `reports_formats::cyclonedx_xml_twin_tests` holds every pair to one
//! model. Nothing here reads the clock. Accept an intended change with
//! `cargo insta review`.

use std::fmt::Write as _;
use std::path::Path;

use sbom_tools::parsers::{CycloneDxParser, SbomParser};
use sbom_tools::serialization::normalized_sbom_json;

/// The normalized model of a document, as the JSON every consumer gets.
fn model(content: &str) -> String {
    let sbom = CycloneDxParser::new()
        .parse_str(content)
        .expect("the document parses");
    normalized_sbom_json(&sbom).expect("the model serialises")
}

/// One test, and one snapshot of the same name, for each fixture.
macro_rules! model_of_fixture {
    ($($name:ident: $path:literal,)+) => {$(
        #[test]
        fn $name() {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join($path);
            let content = std::fs::read_to_string(&path).expect("the fixture is readable");
            insta::assert_snapshot!(model(&content));
        }
    )+};
}

model_of_fixture! {
    // Components, licences, hashes, scopes and vulnerabilities.
    software_json: "cyclonedx/with-vulnerabilities.cdx.json",
    software_xml: "cyclonedx/minimal-1.5.cdx.xml",
    software_scopes_xml: "cyclonedx/scope-excluded.cdx.xml",
    software_swhid_json: "cra/swhid-roundtrip.cdx.json",
    // Document metadata, compositions, signature and citations.
    metadata_json: "cyclonedx/metadata-1.7.cdx.json",
    metadata_xml: "cyclonedx/metadata-1.5.cdx.xml",
    metadata_signed_xml: "cra/cra-compliant.cdx.xml",
    // Cryptographic assets.
    cbom_json: "cyclonedx/cbom-1.7.cdx.json",
    cbom_related_assets_json: "cyclonedx/cbom-1.7-related-assets.cdx.json",
    cbom_ikev2_xml: "cyclonedx/cbom-1.7-ikev2-objects.cdx.xml",
    // Models and datasets.
    ml_model_card_json: "cyclonedx/aibom-complete.cdx.json",
    ml_training_energy_json: "cyclonedx/minimal-mlbom.cdx.json",
    ml_external_card_json: "cyclonedx/mlbom-extref-card.cdx.json",
    dataset_json: "cyclonedx/minimal-dataset.cdx.json",
    dataset_xml: "cyclonedx/aibom-dataset-complete.cdx.xml",
    // Attestation declarations and the standards they refer to.
    declarations_json: "cyclonedx/declarations-cdxa.cdx.json",
}

/// Every way a reference resolves, or does not: by bom-ref; by purl; by name
/// for a component with neither; a bom-ref that is another component's purl;
/// one bom-ref on two components; one component listed twice; the nested
/// components of the primary and of another component; nested services; and
/// references to nothing. The same references are asked of dependencies, of
/// vulnerabilities and of declarations.
const REFERENCES_JSON: &str = r#"{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 3,
  "metadata": {
    "timestamp": "2026-01-15T10:00:00Z",
    "component": {"type": "application", "bom-ref": "app", "name": "shop", "version": "1.0.0",
      "purl": "pkg:generic/shop@1.0.0",
      "properties": [{"name": "support:endOfSupport", "value": "2031-12-31"}],
      "externalReferences": [{"type": "security-contact", "url": "mailto:security@example.org"}],
      "components": [{"type": "library", "bom-ref": "app-part", "name": "shop-part", "version": "1.0.0"}]}
  },
  "components": [
    {"type": "library", "bom-ref": "a", "name": "alpha", "version": "1.0.0", "purl": "pkg:cargo/alpha@1.0.0",
      "components": [
        {"type": "library", "bom-ref": "a-part", "name": "alpha-part", "version": "1.0.0", "scope": "optional"}]},
    {"type": "library", "name": "beta", "version": "2.0.0", "purl": "pkg:cargo/beta@2.0.0", "scope": "excluded"},
    {"type": "library", "name": "gamma", "version": "3.0.0"},
    {"type": "library", "bom-ref": "pkg:cargo/beta@2.0.0", "name": "shadow", "version": "9.0.0"},
    {"type": "library", "bom-ref": "twice", "name": "first", "version": "1.0.0"},
    {"type": "library", "bom-ref": "twice", "name": "second", "version": "2.0.0"},
    {"type": "library", "bom-ref": "d1", "name": "delta", "version": "4.0.0", "purl": "pkg:cargo/delta@4.0.0",
      "hashes": [{"alg": "SHA-256", "content": "aa"}]},
    {"type": "library", "bom-ref": "d2", "name": "delta", "version": "4.0.0", "purl": "pkg:cargo/delta@4.0.0",
      "hashes": [{"alg": "SHA-512", "content": "bb"}], "properties": [{"name": "k"}, {"value": "nameless"}]},
    {"type": "library", "bom-ref": "empty-purl", "name": "epsilon", "version": "5.0.0", "purl": ""}
  ],
  "services": [
    {"bom-ref": "svc", "name": "api", "version": "1", "provider": {"url": ["https://example.org"]},
      "endpoints": ["https://example.org/api"],
      "services": [{"bom-ref": "svc-part", "name": "api-part"}]}
  ],
  "dependencies": [
    {"ref": "app", "dependsOn": ["a", "pkg:cargo/alpha@1.0.0", "pkg:cargo/beta@2.0.0", "gamma", "twice", "svc", "nowhere"]},
    {"ref": "pkg:cargo/alpha@1.0.0", "dependsOn": ["a-part", "d2", "pkg:cargo/delta@4.0.0"]},
    {"ref": "gamma", "provides": ["beta", "nowhere"]},
    {"ref": "twice", "dependsOn": []},
    {"ref": "svc", "dependsOn": ["svc-part"]},
    {"ref": "nowhere", "dependsOn": ["a"]}
  ],
  "vulnerabilities": [
    {"id": "CVE-2026-0001", "source": {"name": "NVD"}, "ratings": [
        {"method": "CVSSv31", "score": 5.0, "severity": "medium"}, {"method": "OWASP", "score": 9.0, "severity": "high"}],
      "affects": [{"ref": "a"}, {"ref": "pkg:cargo/alpha@1.0.0"}, {"ref": "beta"}, {"ref": "nowhere"}],
      "analysis": {"state": "not_affected", "justification": "code_not_reachable"}},
    {"references": [{"id": "GHSA-0001", "source": {"name": "GitHub"}}, {"id": "CVE-2026-0002"}],
      "recommendation": "Update to 4.0.1", "affects": [{"ref": "d1", "versions": [{"version": "4.0.0"}]}],
      "analysis": {"state": "exploitable", "response": ["update"]}},
    {"description": "anonymous", "affects": [
        {"ref": "twice", "versions": [{"version": "2.0.0", "status": "unaffected"}]}, {"ref": "app-part"}]}
  ],
  "declarations": {
    "assessors": [{"bom-ref": "assessor", "thirdParty": true, "organization": {"name": "Assessor GmbH"}}],
    "claims": [
      {"bom-ref": "claim-purl", "target": "pkg:cargo/alpha@1.0.0", "predicate": "by purl", "evidence": ["proof"]},
      {"bom-ref": "claim-shadowed", "target": "pkg:cargo/beta@2.0.0", "predicate": "by a bom-ref that is a purl"},
      {"bom-ref": "a", "target": "a", "predicate": "a claim's own reference comes first"},
      {"bom-ref": "claim-lost", "target": "nowhere", "predicate": "to nothing", "evidence": ["nowhere"]}],
    "evidence": [{"bom-ref": "proof", "propertyName": "scan", "created": "2026-01-01T00:00:00Z"}],
    "attestations": [{"assessor": "assessor", "map": [{"requirement": "req", "claims": ["claim-purl", "nowhere"]}]}]
  },
  "definitions": {"standards": [{"bom-ref": "std", "name": "Standard", "requirements": [{"bom-ref": "req", "identifier": "R1"}]}]}
}"#;

/// The same kinds of reference in XML, where dependencies nest.
const REFERENCES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="3">
  <metadata>
    <component type="application" bom-ref="app"><name>shop</name><version>1.0.0</version>
      <components><component type="library" bom-ref="app-part"><name>shop-part</name></component></components>
    </component>
  </metadata>
  <components>
    <component type="library" bom-ref="a"><name>alpha</name><version>1.0.0</version><purl>pkg:cargo/alpha@1.0.0</purl>
      <components><component type="library" bom-ref="a-part"><name>alpha-part</name><scope>optional</scope></component></components>
    </component>
    <component type="library"><name>beta</name><version>2.0.0</version><purl>pkg:cargo/beta@2.0.0</purl></component>
    <component type="library" bom-ref="pkg:cargo/beta@2.0.0"><name>shadow</name><version>9.0.0</version></component>
    <component type="library" bom-ref="twice"><name>first</name><version>1.0.0</version></component>
    <component type="library" bom-ref="twice"><name>second</name><version>2.0.0</version></component>
  </components>
  <services>
    <service bom-ref="svc"><name>api</name><endpoints><endpoint>https://example.org/api</endpoint></endpoints>
      <services><service bom-ref="svc-part"><name>api-part</name></service></services>
    </service>
  </services>
  <dependencies>
    <dependency ref="app"><dependency ref="pkg:cargo/alpha@1.0.0"/><dependency ref="pkg:cargo/beta@2.0.0"/>
      <dependency ref="twice"/><dependency ref="nowhere"/></dependency>
    <dependency ref="a"><dependency ref="a-part"/><provides ref="svc"/></dependency>
    <dependency ref="twice"/>
  </dependencies>
  <vulnerabilities>
    <vulnerability><id>CVE-2026-0001</id>
      <ratings><rating><score>9.8</score><method>CVSSv31</method></rating></ratings>
      <affects><target><ref>pkg:cargo/alpha@1.0.0</ref></target><target><ref>twice</ref></target><target><ref>nowhere</ref></target></affects>
    </vulnerability>
  </vulnerabilities>
</bom>"#;

#[test]
fn references_json() {
    insta::assert_snapshot!(model(REFERENCES_JSON));
}

#[test]
fn references_xml() {
    insta::assert_snapshot!(model(REFERENCES_XML));
}

/// For each document, how sure the parser is that it can read it, and what
/// it then says: by either entry point, where they differ. Includes the
/// guards (nesting depth in both encodings, a later major version) and, for
/// contrast, a later minor version and a document without a namespace, which
/// are read.
#[test]
fn refusals() {
    let deep_xml = format!(
        r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6">{}{}</bom>"#,
        "<components><component>".repeat(100),
        "</component></components>".repeat(100)
    );
    let deep_json = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","components":{}1{}}}"#,
        r#"[{"name":"n","type":"library","components":"#.repeat(100),
        "}]".repeat(100)
    );
    let documents = [
        ("empty", ""),
        ("neither JSON nor XML", "bomFormat: CycloneDX"),
        (
            "truncated JSON",
            "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"components\": [{\"type\": ",
        ),
        (
            "bytes after the JSON document",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.6"} x"#,
        ),
        ("no specVersion", r#"{"bomFormat": "CycloneDX"}"#),
        (
            "a repeated key",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "specVersion": "1.5"}"#,
        ),
        (
            "components is an object",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {}}"#,
        ),
        (
            "a component without a name",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library"}]}"#,
        ),
        (
            "a dependency without a ref",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "dependencies": [{"dependsOn": ["a"]}]}"#,
        ),
        ("JSON nested too deep", &deep_json),
        (
            "JSON of version 2.0",
            r#"{"specFormat": "CycloneDX", "specVersion": "2.0", "inventories": []}"#,
        ),
        (
            "JSON of version 1.8",
            r#"{"bomFormat": "CycloneDX", "specVersion": "1.8"}"#,
        ),
        (
            "mismatched XML tags",
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components></bom>"#,
        ),
        (
            "an XML component without a name",
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><components><component type="library"/></components></bom>"#,
        ),
        ("XML nested too deep", &deep_xml),
        (
            "XML of version 2.0",
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/2.0" version="1"/>"#,
        ),
        ("XML without a namespace", r#"<bom version="1.4"/>"#),
    ];

    let parser = CycloneDxParser::new();
    let mut out = String::new();
    for (name, content) in documents {
        let detected = parser.detect(content);
        writeln!(
            out,
            "{name}\n  detect: confidence {}, variant {:?}, version {:?}, warnings {:?}",
            detected.confidence.value(),
            detected.variant,
            detected.version,
            detected.warnings,
        )
        .unwrap();
        let by_string = match parser.parse_str(content) {
            Ok(sbom) => format!("read as {}", sbom.document.spec_version),
            Err(error) => format!("{error}"),
        };
        writeln!(out, "  parse:  {by_string}").unwrap();
        if content.starts_with('{') {
            let by_reader = match parser.parse_json_reader(content.as_bytes()) {
                Ok(sbom) => format!("read as {}", sbom.document.spec_version),
                Err(error) => format!("{error}"),
            };
            if by_reader != by_string {
                writeln!(out, "  reader: {by_reader}").unwrap();
            }
        }
    }
    insta::assert_snapshot!(out);
}
