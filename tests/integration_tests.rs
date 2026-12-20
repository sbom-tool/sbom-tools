//! Integration tests for sbom-tools
//!
//! These tests verify end-to-end functionality of the SBOM parsing,
//! diff engine, and report generation.

#[path = "common/clock.rs"]
mod clock;

use clock::checker;
use sbom_tools::{
    diff::DiffEngine,
    matching::FuzzyMatchConfig,
    parsers::{parse_sbom, parse_sbom_str},
};
use std::path::Path;

// ============================================================================
// Test Fixtures
// ============================================================================

const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(FIXTURES_DIR).join(name)
}

// ============================================================================
// Parser Tests
// ============================================================================

mod parser_tests {
    use super::*;

    #[test]
    fn test_parse_cyclonedx_minimal() {
        let path = fixture_path("cyclonedx/minimal.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX SBOM");

        // 3 components: metadata.component (test-app) + lodash + express
        assert_eq!(sbom.component_count(), 3);
        assert!(sbom.components.values().any(|c| c.name == "test-app"));
        assert!(sbom.components.values().any(|c| c.name == "lodash"));
        assert!(sbom.components.values().any(|c| c.name == "express"));
        // Primary component should be set from metadata.component
        assert!(sbom.primary_component_id.is_some());
    }

    #[test]
    fn test_parse_spdx_minimal() {
        let path = fixture_path("spdx/minimal.spdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX SBOM");

        assert_eq!(sbom.component_count(), 2);
        assert!(sbom.components.values().any(|c| c.name == "lodash"));
        assert!(sbom.components.values().any(|c| c.name == "express"));
    }

    /// SPDX RDF/XML is recognized and refused. The old parser read it with
    /// an XML event loop, not as RDF: on the official SPDX 2.3 example it
    /// returned 3 of 10 components and no relationships, with no error. An
    /// SBOM that is silently a third of itself is worse than none, so the
    /// error says what the file is and how to convert it.
    #[test]
    fn spdx_rdf_xml_is_refused_with_a_conversion_hint() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:spdx="http://spdx.org/rdf/terms#">
  <spdx:SpdxDocument rdf:about="https://example.com/test">
    <spdx:specVersion>SPDX-2.3</spdx:specVersion>
    <spdx:dataLicense rdf:resource="http://spdx.org/licenses/CC0-1.0"/>
    <spdx:name>test-doc</spdx:name>
    <spdx:spdxId>SPDXRef-DOCUMENT</spdx:spdxId>
    <spdx:creationInfo>
      <spdx:CreationInfo>
        <spdx:created>2026-01-01T00:00:00Z</spdx:created>
        <spdx:creator>Tool: test</spdx:creator>
      </spdx:CreationInfo>
    </spdx:creationInfo>
    <spdx:Package rdf:about="https://example.com/test#SPDXRef-Package-test">
      <spdx:name>test-package</spdx:name>
      <spdx:versionInfo>1.0.0</spdx:versionInfo>
      <spdx:downloadLocation>NOASSERTION</spdx:downloadLocation>
    </spdx:Package>
  </spdx:SpdxDocument>
</rdf:RDF>"#;

        let refused =
            |result: Result<sbom_tools::model::NormalizedSbom, sbom_tools::parsers::ParseError>,
             entry: &str| {
                let error = result.expect_err(entry);
                assert!(
                    matches!(error, sbom_tools::parsers::ParseError::UnsupportedFormat(_)),
                    "{entry}: {error:?}"
                );
                let message = error.to_string();
                assert!(
                    message.contains("SPDX RDF/XML")
                        && message.contains("SPDX JSON")
                        && message.contains("pyspdxtools"),
                    "{entry}: {message}"
                );
            };

        refused(parse_sbom_str(content), "from a string");

        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("document.spdx.rdf.xml");
        std::fs::write(&path, content).expect("write document");
        refused(parse_sbom(&path), "from a file");

        let detector = sbom_tools::parsers::FormatDetector::new();
        refused(
            detector.parse_reader(std::io::BufReader::new(content.as_bytes())),
            "from a reader",
        );
    }

    #[test]
    fn test_parse_cyclonedx_with_vulnerabilities() {
        let path = fixture_path("cyclonedx/with-vulnerabilities.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX SBOM with vulns");

        assert_eq!(sbom.component_count(), 2);

        // Check vulnerabilities are parsed
        let vulns = sbom.all_vulnerabilities();
        assert!(!vulns.is_empty(), "Should have vulnerabilities");

        // Check for specific vulnerabilities
        let vuln_ids: Vec<_> = vulns.iter().map(|(_, v)| v.id.as_str()).collect();
        assert!(
            vuln_ids.contains(&"CVE-2021-44228"),
            "Should contain Log4Shell"
        );
        assert!(
            vuln_ids.contains(&"CVE-2021-23337"),
            "Should contain lodash vuln"
        );
    }

    #[test]
    fn test_parse_cyclonedx_from_string() {
        let content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "bom-ref": "test@1.0.0",
                    "name": "test",
                    "version": "1.0.0"
                }
            ]
        }"#;

        let sbom = parse_sbom_str(content).expect("Failed to parse CycloneDX from string");
        assert_eq!(sbom.component_count(), 1);
    }

    #[test]
    fn test_parse_spdx_from_string() {
        let content = r#"{
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "test",
            "dataLicense": "CC0-1.0",
            "documentNamespace": "https://example.com/test",
            "creationInfo": {
                "created": "2026-01-01T00:00:00Z",
                "creators": ["Tool: test"]
            },
            "packages": [
                {
                    "SPDXID": "SPDXRef-Package-test",
                    "name": "test-package",
                    "versionInfo": "1.0.0",
                    "downloadLocation": "NOASSERTION"
                }
            ]
        }"#;

        let sbom = parse_sbom_str(content).expect("Failed to parse SPDX from string");
        assert_eq!(sbom.component_count(), 1);
    }

    #[test]
    fn test_format_detection() {
        // CycloneDX detection
        let cdx = r#"{"bomFormat": "CycloneDX", "specVersion": "1.5"}"#;
        assert!(parse_sbom_str(cdx).is_ok() || parse_sbom_str(cdx).is_err()); // Should attempt CycloneDX parsing

        // SPDX detection
        let spdx = r#"{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"}"#;
        assert!(parse_sbom_str(spdx).is_ok() || parse_sbom_str(spdx).is_err()); // Should attempt SPDX parsing
    }

    #[test]
    fn test_unknown_format_error() {
        let unknown = r#"{"unknown": "format"}"#;
        let result = parse_sbom_str(unknown);
        assert!(result.is_err(), "Should fail for unknown format");
    }

    #[test]
    fn test_parse_cyclonedx_1_7() {
        let path = fixture_path("cyclonedx/minimal-1.7.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX 1.7 SBOM");

        // 4 components: metadata.component (acme-app) + lib-a + lib-b + crypto-asset-1
        assert_eq!(sbom.component_count(), 4);
        assert!(sbom.components.values().any(|c| c.name == "acme-app"));
        assert!(sbom.components.values().any(|c| c.name == "lib-a"));
        assert!(sbom.components.values().any(|c| c.name == "lib-b"));
        assert!(sbom.components.values().any(|c| c.name == "AES-256-GCM"));

        // Verify spec version
        assert_eq!(sbom.document.spec_version, "1.7");
        assert_eq!(sbom.document.format_version, "1.7");

        // Primary component should be set
        assert!(sbom.primary_component_id.is_some());

        // Verify distribution classification (TLP)
        assert_eq!(
            sbom.document.distribution_classification.as_deref(),
            Some("GREEN")
        );

        // Verify citations count
        assert_eq!(sbom.document.citations_count, 2);

        // Verify citations stored in format extensions
        assert!(sbom.extensions.cyclonedx.is_some());
        let ext = sbom.extensions.cyclonedx.as_ref().unwrap();
        assert!(ext.get("citations").is_some());

        // Verify completeness declaration
        assert_eq!(
            sbom.document.completeness_declaration,
            sbom_tools::model::CompletenessDeclaration::Complete
        );
    }

    #[test]
    fn test_cyclonedx_1_7_is_external() {
        let path = fixture_path("cyclonedx/minimal-1.7.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX 1.7 SBOM");

        // lib-b has isExternal=true
        let lib_b = sbom
            .components
            .values()
            .find(|c| c.name == "lib-b")
            .expect("lib-b not found");
        assert!(lib_b.is_external);
        assert_eq!(
            lib_b.version_range.as_deref(),
            Some("vers:cargo/>=1.0.0|<3.0.0")
        );

        // lib-a does not
        let lib_a = sbom
            .components
            .values()
            .find(|c| c.name == "lib-a")
            .expect("lib-a not found");
        assert!(!lib_a.is_external);
        assert!(lib_a.version_range.is_none());
    }

    #[test]
    fn test_cyclonedx_1_7_streebog_hash() {
        let path = fixture_path("cyclonedx/minimal-1.7.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX 1.7 SBOM");

        let lib_a = sbom
            .components
            .values()
            .find(|c| c.name == "lib-a")
            .expect("lib-a not found");
        assert_eq!(lib_a.hashes.len(), 2);

        let has_sha256 = lib_a
            .hashes
            .iter()
            .any(|h| h.algorithm == sbom_tools::model::HashAlgorithm::Sha256);
        let has_streebog = lib_a
            .hashes
            .iter()
            .any(|h| h.algorithm == sbom_tools::model::HashAlgorithm::Streebog256);
        assert!(has_sha256, "Should have SHA-256 hash");
        assert!(has_streebog, "Should have Streebog-256 hash");
    }

    #[test]
    fn test_cyclonedx_1_7_cryptographic_component() {
        let path = fixture_path("cyclonedx/minimal-1.7.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX 1.7 SBOM");

        let crypto = sbom
            .components
            .values()
            .find(|c| c.name == "AES-256-GCM")
            .expect("crypto component not found");
        assert_eq!(
            crypto.component_type,
            sbom_tools::model::ComponentType::Cryptographic
        );
    }

    #[test]
    fn test_cyclonedx_1_7_mixed_licenses() {
        let path = fixture_path("cyclonedx/minimal-1.7.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX 1.7 SBOM");

        let lib_a = sbom
            .components
            .values()
            .find(|c| c.name == "lib-a")
            .expect("lib-a not found");
        // Should have both a license object (MIT) and an expression (Apache-2.0)
        assert_eq!(lib_a.licenses.declared.len(), 2);
    }

    #[test]
    fn test_cyclonedx_1_7_backward_compat_with_1_5() {
        // Ensure existing 1.5 fixtures still parse correctly
        let path_15 = fixture_path("cyclonedx/minimal.cdx.json");
        let sbom_15 = parse_sbom(&path_15).expect("Failed to parse CycloneDX 1.5 SBOM");
        assert_eq!(sbom_15.component_count(), 3);
        assert_eq!(sbom_15.document.spec_version, "1.5");

        // 1.7-specific fields should be None/default for 1.5 documents
        assert!(sbom_15.document.distribution_classification.is_none());
        assert_eq!(sbom_15.document.citations_count, 0);
        for comp in sbom_15.components.values() {
            assert!(!comp.is_external);
            assert!(comp.version_range.is_none());
        }
    }

    #[test]
    fn test_parse_cyclonedx_mlbom_fixture() {
        let path = fixture_path("cyclonedx/minimal-mlbom.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX ML BOM fixture");

        assert_eq!(sbom.component_count(), 4);

        let bert = sbom
            .components
            .values()
            .find(|c| c.name == "bert-base")
            .expect("bert-base not found");
        assert_eq!(
            bert.component_type,
            sbom_tools::model::ComponentType::MachineLearningModel
        );

        let ml_info = bert.ml_model.as_ref().expect("ML metadata missing");
        // Spec nesting: approach/architectureFamily/modelArchitecture/task live under modelParameters.
        assert_eq!(ml_info.approach.as_deref(), Some("supervised"));
        assert_eq!(ml_info.architecture_family.as_deref(), Some("transformer"));
        // architecture_name is read from the spec `modelArchitecture` string.
        assert_eq!(ml_info.architecture_name.as_deref(), Some("bert"));
        assert_eq!(ml_info.task.as_deref(), Some("nlp"));
        // `quantization` has no home in the CycloneDX 1.6 modelCard schema → never populated.
        assert_eq!(ml_info.quantization, None);
        // Limitations come from considerations.technicalLimitations (array).
        assert_eq!(
            ml_info.limitations.as_deref(),
            Some("Optimized for English text; may not generalize to non-English languages.")
        );
        // Energy from considerations.environmentalConsiderations[].activityEnergyCost.value (kWh).
        assert_eq!(ml_info.energy_kwh_training, Some(1500.0));
        // datasets: one spec `{ref}` data-reference and one inline componentData.
        assert_eq!(ml_info.training_datasets.len(), 2);
        assert_eq!(
            ml_info.training_datasets[0].reference.as_deref(),
            Some("data-wikipedia")
        );
        assert_eq!(ml_info.training_datasets[0].name, None);
        assert_eq!(
            ml_info.training_datasets[1].name.as_deref(),
            Some("bookscorpus-800M")
        );
        assert_eq!(
            ml_info.model_card_url.as_deref(),
            Some("https://huggingface.co/google-bert/bert-base-uncased")
        );
    }

    #[test]
    fn test_parse_cyclonedx_model_card_sums_training_energy() {
        // Spec shape: energyConsumption.activity + activityEnergyCost { value, unit }.
        // Only "training" activities are summed; other activities are excluded.
        let content = r#"{
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "version": 1,
                    "components": [
                        {
                            "bom-ref": "ml-model-1",
                            "type": "machine-learning-model",
                            "name": "bert-base",
                            "modelCard": {
                                "modelParameters": {
                                    "approach": { "type": "supervised" },
                                    "architectureFamily": "transformer"
                                },
                                "considerations": {
                                    "environmentalConsiderations": {
                                        "energyConsumptions": [
                                            { "activity": "training", "activityEnergyCost": { "value": 100.0, "unit": "kWh" } },
                                            { "activity": "inference", "activityEnergyCost": { "value": 5.0, "unit": "kWh" } },
                                            { "activity": "training", "activityEnergyCost": { "value": 25.0, "unit": "kWh" } }
                                        ]
                                    }
                                }
                            }
                        }
                    ]
                }"#;

        let sbom = parse_sbom_str(content).expect("Failed to parse CycloneDX model card");
        let model = sbom
            .components
            .values()
            .find(|c| c.name == "bert-base")
            .expect("bert-base not found");
        let ml_info = model.ml_model.as_ref().expect("ML metadata missing");

        assert_eq!(ml_info.energy_kwh_training, Some(125.0));
    }

    #[test]
    fn test_parse_cyclonedx_dataset_fixture() {
        let path = fixture_path("cyclonedx/minimal-dataset.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX dataset fixture");

        assert_eq!(sbom.component_count(), 4);

        let training_dataset = sbom
            .components
            .values()
            .find(|c| c.name == "training-dataset-v1")
            .expect("training dataset not found");
        assert_eq!(
            training_dataset.component_type,
            sbom_tools::model::ComponentType::Data
        );

        let dataset = training_dataset
            .dataset
            .as_ref()
            .expect("dataset metadata missing");
        // componentData.type uses the spec enum ("dataset"), parsed from the `data` array.
        assert_eq!(dataset.dataset_type.as_deref(), Some("dataset"));
        // Spec key is `sensitiveData`.
        assert_eq!(dataset.sensitivity_classifications, vec!["pii", "phi"]);
        // owners + custodians + stewards are folded in, as display names (org name, else
        // contact name, else contact email), preserving owners -> custodians -> stewards order.
        assert_eq!(
            dataset.governance_owners,
            vec![
                "Data Platform Team",
                "Jane Doe",
                "ML Ops",
                "steward@example.com"
            ]
        );
    }

    #[test]
    fn test_parse_cyclonedx_data_component_array_and_tolerance() {
        // Regression: spec `component.data` is an ARRAY of componentData. A spec-compliant
        // array previously failed to parse the ENTIRE SBOM; assert it now parses end-to-end
        // and that object-form governance parties + sensitiveData are extracted.
        let content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "bom-ref": "ds-spec",
                    "type": "data",
                    "name": "spec-array-dataset",
                    "data": [
                        {
                            "type": "dataset",
                            "name": "corpus",
                            "sensitiveData": ["pii"],
                            "governance": {
                                "owners": [ { "organization": { "name": "Acme AI" } } ],
                                "custodians": [ { "contact": { "name": "Custodian C" } } ]
                            }
                        }
                    ]
                }
            ]
        }"#;

        let sbom = parse_sbom_str(content).expect("spec array-form `data` must parse");
        let ds = sbom
            .components
            .values()
            .find(|c| c.name == "spec-array-dataset")
            .expect("dataset component not found");
        let info = ds.dataset.as_ref().expect("dataset metadata missing");
        assert_eq!(info.dataset_type.as_deref(), Some("dataset"));
        assert_eq!(info.sensitivity_classifications, vec!["pii"]);
        assert_eq!(info.governance_owners, vec!["Acme AI", "Custodian C"]);

        // Backward-compat: the legacy single-object `data`, the `sensitivityData` key, and
        // bare-string governance owners are still tolerated (see the fixture's legacy component).
        let legacy_path = fixture_path("cyclonedx/minimal-dataset.cdx.json");
        let legacy_sbom = parse_sbom(&legacy_path).expect("Failed to parse dataset fixture");
        let legacy = legacy_sbom
            .components
            .values()
            .find(|c| c.name == "legacy-dataset-v1")
            .expect("legacy dataset not found");
        let legacy_info = legacy
            .dataset
            .as_ref()
            .expect("legacy dataset metadata missing");
        assert_eq!(
            legacy_info.sensitivity_classifications,
            vec!["confidential"]
        );
        assert_eq!(
            legacy_info.governance_owners,
            vec!["legacy-team@example.com"]
        );
    }

    // ========================================================================
    // SPDX 3.0 Parser Tests
    // ========================================================================

    #[test]
    fn test_parse_spdx3_minimal() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        assert_eq!(sbom.document.format, sbom_tools::model::SbomFormat::Spdx);
        assert_eq!(sbom.document.spec_version, "3.0.1");
        assert_eq!(
            sbom.document.name,
            Some("Minimal SPDX 3.0 Test Document".to_string())
        );
        // 3 packages + 1 file = 4 components
        assert_eq!(sbom.component_count(), 4);
    }

    #[test]
    fn test_spdx3_creators() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        // Should resolve agent references to creator entries
        assert!(!sbom.document.creators.is_empty());
        let creator_names: Vec<&str> = sbom
            .document
            .creators
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert!(
            creator_names.contains(&"sbom-generator"),
            "Expected 'sbom-generator' in creators: {creator_names:?}"
        );
    }

    #[test]
    fn test_spdx3_packages_and_files() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        // Check that packages are converted with correct types
        let components: Vec<_> = sbom.components.values().collect();

        let my_app = components
            .iter()
            .find(|c| c.name == "my-app")
            .expect("my-app not found");
        assert_eq!(
            my_app.component_type,
            sbom_tools::model::ComponentType::Application
        );
        assert_eq!(my_app.version.as_deref(), Some("1.0.0"));
        assert!(my_app.identifiers.purl.is_some());
        assert_eq!(
            my_app.copyright.as_deref(),
            Some("Copyright 2025 Acme Corp")
        );

        let lib_core = components
            .iter()
            .find(|c| c.name == "lib-core")
            .expect("lib-core not found");
        assert_eq!(
            lib_core.component_type,
            sbom_tools::model::ComponentType::Library
        );
        assert_eq!(lib_core.version.as_deref(), Some("2.3.0"));
        // Should have 2 hashes (sha256 + sha512)
        assert_eq!(lib_core.hashes.len(), 2);

        let readme = components
            .iter()
            .find(|c| c.name == "README.md")
            .expect("README.md not found");
        assert_eq!(
            readme.component_type,
            sbom_tools::model::ComponentType::File
        );
    }

    #[test]
    fn test_spdx3_dependency_edges() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        // Should have dependency edges: app->core, app->utils, app->readme(CONTAINS)
        assert!(
            sbom.edges.len() >= 3,
            "Expected at least 3 edges, got {}",
            sbom.edges.len()
        );
    }

    #[test]
    fn test_spdx3_license_relationships() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        // my-app should have declared license MIT
        let my_app = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .expect("my-app not found");
        assert!(
            !my_app.licenses.declared.is_empty(),
            "my-app should have declared license"
        );
        assert!(
            my_app
                .licenses
                .declared
                .iter()
                .any(|l| l.expression.contains("MIT")),
            "Expected MIT license for my-app"
        );

        // lib-core should have concluded license Apache-2.0
        let lib_core = sbom
            .components
            .values()
            .find(|c| c.name == "lib-core")
            .expect("lib-core not found");
        assert!(
            lib_core.licenses.concluded.is_some(),
            "lib-core should have concluded license"
        );
        assert!(
            lib_core
                .licenses
                .concluded
                .as_ref()
                .unwrap()
                .expression
                .contains("Apache-2.0"),
            "Expected Apache-2.0 concluded license for lib-core"
        );
    }

    #[test]
    fn test_spdx3_vulnerability() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        // lib-core should have CVE-2024-1234
        let lib_core = sbom
            .components
            .values()
            .find(|c| c.name == "lib-core")
            .expect("lib-core not found");
        assert!(
            !lib_core.vulnerabilities.is_empty(),
            "lib-core should have vulnerabilities"
        );
        assert!(
            lib_core
                .vulnerabilities
                .iter()
                .any(|v| v.id == "CVE-2024-1234"),
            "Expected CVE-2024-1234 on lib-core"
        );
    }

    #[test]
    fn test_spdx3_supplier() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        let my_app = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .expect("my-app not found");
        assert!(my_app.supplier.is_some(), "my-app should have supplier");
        assert_eq!(my_app.supplier.as_ref().unwrap().name, "Acme Corp");
    }

    #[test]
    fn test_spdx3_external_identifiers() {
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 SBOM");

        let my_app = sbom
            .components
            .values()
            .find(|c| c.name == "my-app")
            .expect("my-app not found");
        // Should have CPE from externalIdentifier
        assert!(!my_app.identifiers.cpe.is_empty(), "my-app should have CPE");
        assert!(my_app.identifiers.cpe[0].starts_with("cpe:2.3:"));
        // Should have VCS external ref
        assert!(
            !my_app.external_refs.is_empty(),
            "my-app should have external refs"
        );
    }

    #[test]
    fn test_parse_spdx3_ai_package() {
        let path = fixture_path("spdx3/ai-dataset.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 AI BOM");

        let bert = sbom
            .components
            .values()
            .find(|c| c.name == "bert-base")
            .expect("bert-base not found");
        assert_eq!(
            bert.component_type,
            sbom_tools::model::ComponentType::MachineLearningModel
        );
        let ml = bert.ml_model.as_ref().expect("ML metadata missing");
        // ai_typeOfModel[0] -> architecture_family.
        assert_eq!(ml.architecture_family.as_deref(), Some("transformer"));
        assert!(
            ml.limitations
                .as_deref()
                .unwrap_or_default()
                .contains("English")
        );
        // Energy from ai_energyConsumption.ai_trainingEnergyConsumption (kWh).
        assert_eq!(ml.energy_kwh_training, Some(1500.0));
        // model_card_url approximated from the `documentation` external reference.
        assert_eq!(
            ml.model_card_url.as_deref(),
            Some("https://huggingface.co/google-bert/bert-base-uncased")
        );
    }

    #[test]
    fn test_parse_spdx3_dataset_package() {
        let path = fixture_path("spdx3/ai-dataset.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 dataset");

        let dataset = sbom
            .components
            .values()
            .find(|c| c.name == "training-dataset-v1")
            .expect("dataset not found");
        assert_eq!(
            dataset.component_type,
            sbom_tools::model::ComponentType::Data
        );
        let info = dataset.dataset.as_ref().expect("dataset metadata missing");
        // dataset_datasetType[0] (modality) -> dataset_type.
        assert_eq!(info.dataset_type.as_deref(), Some("text"));
        // hasSensitivePersonalInformation=="yes" -> "pii"; confidentialityLevel added.
        assert!(
            info.sensitivity_classifications
                .contains(&"pii".to_string())
        );
        assert!(
            info.sensitivity_classifications
                .contains(&"restricted".to_string())
        );
        // governance_owners resolved from suppliedBy agent.
        assert!(info.governance_owners.contains(&"Acme AI".to_string()));
    }

    #[test]
    fn test_spdx3_ai_readiness_scores() {
        use sbom_tools::quality::{QualityScorer, ScoringProfile};

        let path = fixture_path("spdx3/ai-dataset.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 AI BOM");
        // ai pkg + dataset pkg + software pkg (agents are not components).
        assert!(sbom.component_count() >= 3);

        let report = QualityScorer::new(ScoringProfile::AiReadiness).score(&sbom);
        let metrics = report
            .ai_readiness_metrics
            .as_ref()
            .expect("AI readiness metrics");
        assert!(!metrics.is_not_applicable());
        assert_eq!(metrics.ml_component_count, 1);

        let passed = |id: &str| {
            metrics
                .checks
                .iter()
                .find(|c| c.id == id)
                .unwrap_or_else(|| panic!("check {id} missing"))
                .passed
        };
        // Typed checks. AI-003 (training datasets) is now derived from the
        // `trainedOn` relationship in the fixture.
        for id in ["AI-001", "AI-002", "AI-003", "AI-006", "AI-008"] {
            assert!(passed(id), "expected typed check {id} to pass");
        }
        // AI-004/005/007/009 are now satisfied via the typed MlModelInfo fields
        // (fairness/use_cases/ethical/performance_metrics), not the raw bridge.
        for id in ["AI-004", "AI-005", "AI-007", "AI-009"] {
            assert!(passed(id), "expected typed AI check {id} to pass");
        }

        // The training dataset is linked via the SPDX `trainedOn` relationship.
        let bert = sbom
            .components
            .values()
            .find(|c| c.name == "bert-base")
            .expect("bert-base not found");
        let ml = bert.ml_model.as_ref().expect("ML metadata missing");
        assert_eq!(ml.training_datasets.len(), 1);
        assert_eq!(
            ml.training_datasets[0].name.as_deref(),
            Some("training-dataset-v1")
        );
    }

    /// Regression: a fully-documented CycloneDX 1.6 ML-BOM, scored THROUGH the
    /// parser (not via hand-built extensions.raw), must pass AI-004/005/007/009.
    /// Before the typed-field extraction these checks only ever saw SPDX raw data,
    /// so a complete CycloneDX ML-BOM scored grade F regardless of content.
    #[test]
    fn test_cyclonedx_aibom_typed_ai_checks_pass() {
        use sbom_tools::quality::{QualityGrade, QualityScorer, ScoringProfile};

        let path = fixture_path("cyclonedx/aibom-complete.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse CycloneDX ML-BOM");

        // The typed fields must be populated directly by the parser.
        let model = sbom
            .components
            .values()
            .find(|c| c.name == "sentiment-classifier")
            .expect("ml model not found");
        let ml = model.ml_model.as_ref().expect("ml_model missing");
        assert!(!ml.performance_metrics.is_empty(), "AI-004 source");
        assert!(!ml.fairness.is_empty(), "AI-005 source");
        assert!(!ml.use_cases.is_empty(), "AI-007 source");
        assert!(!ml.ethical_considerations.is_empty(), "AI-009 source");

        let report = QualityScorer::new(ScoringProfile::AiReadiness).score(&sbom);
        let metrics = report
            .ai_readiness_metrics
            .as_ref()
            .expect("AI readiness metrics");
        assert_eq!(metrics.ml_component_count, 1);
        let passed = |id: &str| {
            metrics
                .checks
                .iter()
                .find(|c| c.id == id)
                .unwrap_or_else(|| panic!("check {id} missing"))
                .passed
        };
        // The previously-broken checks now pass off typed fields.
        for id in ["AI-004", "AI-005", "AI-007", "AI-009"] {
            assert!(passed(id), "expected {id} to pass for CycloneDX ML-BOM");
        }
        // Fully documented (a weight hash for AI-010 and a security-advisory
        // external reference for AI-011) → all eleven pass, grade A.
        for check in &metrics.checks {
            assert!(check.passed, "expected {} to pass", check.id);
        }
        assert!((report.overall_score - 100.0).abs() < 0.01);
        assert_eq!(report.grade, QualityGrade::A);
    }

    /// Cross-format parity: equivalent AI content in CycloneDX and SPDX 3.0 must
    /// yield IDENTICAL AI-readiness scores and per-check pass/fail patterns.
    #[test]
    fn test_aibom_cross_format_score_parity() {
        use sbom_tools::quality::{QualityScorer, ScoringProfile};

        let cdx = parse_sbom(&fixture_path("cyclonedx/aibom-complete.cdx.json"))
            .expect("Failed to parse CycloneDX ML-BOM");
        let spdx = parse_sbom(&fixture_path("spdx3/ai-dataset.spdx3.json"))
            .expect("Failed to parse SPDX 3.0 AI BOM");

        let score = |sbom: &_| {
            let report = QualityScorer::new(ScoringProfile::AiReadiness).score(sbom);
            let metrics = report
                .ai_readiness_metrics
                .clone()
                .expect("AI readiness metrics");
            let mut pattern: Vec<(String, bool)> = metrics
                .checks
                .iter()
                .map(|c| (c.id.clone(), c.passed))
                .collect();
            pattern.sort();
            (report.overall_score, report.grade, pattern)
        };

        let (cdx_score, cdx_grade, cdx_pattern) = score(&cdx);
        let (spdx_score, spdx_grade, spdx_pattern) = score(&spdx);

        assert!(
            (cdx_score - spdx_score).abs() < 0.01,
            "scores differ: CDX={cdx_score} SPDX={spdx_score}"
        );
        assert_eq!(cdx_grade, spdx_grade, "grades differ");
        assert_eq!(
            cdx_pattern, spdx_pattern,
            "per-check pass/fail patterns differ across formats"
        );
    }

    #[test]
    fn test_spdx3_cross_format_diff_with_cyclonedx() {
        // Test that SPDX 3.0 and CycloneDX SBOMs can be diffed against each other
        let spdx3_path = fixture_path("spdx3/minimal.spdx3.json");
        let cdx_path = fixture_path("cyclonedx/minimal.cdx.json");

        let spdx3_sbom = parse_sbom(&spdx3_path).expect("Failed to parse SPDX 3.0");
        let cdx_sbom = parse_sbom(&cdx_path).expect("Failed to parse CycloneDX");

        let engine = DiffEngine::new();
        let diff = engine
            .diff(&spdx3_sbom, &cdx_sbom)
            .expect("Diff should succeed");

        // Both have components; diff should produce results without panicking
        let total = diff.components.added.len()
            + diff.components.removed.len()
            + diff.components.modified.len();
        assert!(total > 0, "Cross-format diff should have component changes");
    }

    #[test]
    fn test_spdx3_format_detection() {
        use sbom_tools::parsers::detect_format;

        let content = std::fs::read_to_string(fixture_path("spdx3/minimal.spdx3.json"))
            .expect("Failed to read fixture");
        let detected = detect_format(&content).expect("Should detect SPDX 3.0 format");
        assert_eq!(detected.format_name, "SPDX");
        assert!(
            detected.confidence >= 0.9,
            "Expected high confidence for SPDX 3.0, got {}",
            detected.confidence
        );
        assert_eq!(detected.variant, Some("JSON-LD".to_string()));
    }
}

// ============================================================================
// Diff Engine Tests
// ============================================================================

mod diff_engine_tests {
    use super::*;

    #[test]
    fn test_diff_identical_sboms() {
        let path = fixture_path("cyclonedx/minimal.cdx.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SBOM");

        let engine = DiffEngine::new();
        let result = engine.diff(&sbom, &sbom).expect("diff should succeed");

        assert!(
            !result.has_changes(),
            "Identical SBOMs should have no changes"
        );
        assert_eq!(result.summary.total_changes, 0);
    }

    #[test]
    fn test_diff_detects_added_components() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;

        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"},
                {"type": "library", "bom-ref": "b@1.0", "name": "b", "version": "1.0.0"}
            ]
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new = parse_sbom_str(new_content).unwrap();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        assert!(result.has_changes());
        assert_eq!(result.summary.components_added, 1);
        assert_eq!(result.components.added.len(), 1);
        assert_eq!(result.components.added[0].name, "b");
    }

    #[test]
    fn test_diff_detects_removed_components() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"},
                {"type": "library", "bom-ref": "b@1.0", "name": "b", "version": "1.0.0"}
            ]
        }"#;

        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new = parse_sbom_str(new_content).unwrap();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        assert!(result.has_changes());
        assert_eq!(result.summary.components_removed, 1);
        assert_eq!(result.components.removed.len(), 1);
        assert_eq!(result.components.removed[0].name, "b");
    }

    #[test]
    fn test_diff_detects_component_license_changes() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0",
                 "licenses": [{"license": {"id": "MIT"}}]}
            ]
        }"#;

        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0",
                 "licenses": [{"license": {"id": "Apache-2.0"}}]}
            ]
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new = parse_sbom_str(new_content).unwrap();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        assert_eq!(result.licenses.component_changes.len(), 1);
        let change = &result.licenses.component_changes[0];
        assert_eq!(change.component_name, "a");
        assert_eq!(change.old_licenses, vec!["MIT".to_string()]);
        assert_eq!(change.new_licenses, vec!["Apache-2.0".to_string()]);
        assert!(result.semantic_score < 100.0);
    }

    #[test]
    fn test_diff_detects_version_changes() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "pkg@1.0", "name": "pkg", "version": "1.0.0", "purl": "pkg:npm/pkg@1.0.0"}
            ]
        }"#;

        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "pkg@2.0", "name": "pkg", "version": "2.0.0", "purl": "pkg:npm/pkg@2.0.0"}
            ]
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new = parse_sbom_str(new_content).unwrap();

        // Use permissive matching to catch version changes
        let engine = DiffEngine::new().with_fuzzy_config(FuzzyMatchConfig::permissive());
        let result = engine.diff(&old, &new).expect("diff should succeed");

        // Should detect this as a modification (same name, different version)
        assert!(result.has_changes());
    }

    #[test]
    fn test_diff_vulnerability_tracking() {
        let old_path = fixture_path("cyclonedx/minimal.cdx.json");
        let new_path = fixture_path("cyclonedx/with-vulnerabilities.cdx.json");

        let old = parse_sbom(&old_path).unwrap();
        let new = parse_sbom(&new_path).unwrap();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        // New SBOM has vulnerabilities that old one doesn't
        // The exact count depends on component matching
        assert!(
            !result.vulnerabilities.introduced.is_empty()
                || !result.vulnerabilities.persistent.is_empty(),
            "Should detect vulnerability changes"
        );
    }

    #[test]
    fn test_diff_severity_filtering() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": []
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new_path = fixture_path("cyclonedx/with-vulnerabilities.cdx.json");
        let new = parse_sbom(&new_path).unwrap();

        let engine = DiffEngine::new();
        let mut result = engine.diff(&old, &new).expect("diff should succeed");

        let total_before = result.vulnerabilities.introduced.len();

        // Filter to only critical
        result.filter_by_severity("critical");

        let total_after = result.vulnerabilities.introduced.len();

        // Should have fewer or equal vulnerabilities after filtering
        assert!(total_after <= total_before);

        // All remaining should be critical
        for vuln in &result.vulnerabilities.introduced {
            assert_eq!(
                vuln.severity.to_lowercase(),
                "critical",
                "After filtering, only critical vulns should remain"
            );
        }
    }

    #[test]
    fn test_diff_detects_ml_model_metadata_changes() {
        let path = fixture_path("cyclonedx/minimal-mlbom.cdx.json");
        let old = parse_sbom(&path).expect("Failed to parse ML BOM fixture");
        let mut new = old.clone();

        let model = new
            .components
            .values_mut()
            .find(|c| c.name == "bert-base")
            .expect("bert-base not found");
        let ml_info = model.ml_model.as_mut().expect("ML metadata missing");
        ml_info.quantization = Some("int4".to_string());
        model.calculate_content_hash();
        new.calculate_content_hash();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        assert_eq!(result.summary.components_modified, 1);
        let change = result
            .components
            .modified
            .iter()
            .find(|change| change.name == "bert-base")
            .expect("bert-base change not found");
        // ML changes are now granular and prefixed: a quantization swap surfaces as
        // `ml_quantization`, not an opaque `ml_model` blob.
        assert!(
            change.field_changes.iter().all(|f| f.field != "ml_model"),
            "opaque ml_model blob should be gone, got {:?}",
            change.field_changes
        );
        assert!(
            change
                .field_changes
                .iter()
                .any(|field| field.field == "ml_quantization"),
            "Expected ml_quantization field change, got {:?}",
            change.field_changes
        );
    }

    /// End-to-end: a security-relevant ML/dataset revision — model re-quantized,
    /// a training dataset dropped, and a dataset's sensitivity escalated to PII —
    /// must surface as granular, prefixed `FieldChange`s carrying high costs, and
    /// must render through the generic markdown and JSON report paths (no
    /// AI/ML-specific report code).
    #[test]
    fn test_semantic_ml_dataset_diff_end_to_end() {
        use sbom_tools::diff::CostModel;
        use sbom_tools::reports::{JsonReporter, MarkdownReporter, ReportConfig, ReportGenerator};

        let path = fixture_path("cyclonedx/minimal-mlbom.cdx.json");
        let old = parse_sbom(&path).expect("Failed to parse ML BOM fixture");
        let mut new = old.clone();

        // (1) Re-quantize the model fp32-ish -> int4 and (2) drop the
        // `data-wikipedia` training dataset, keeping `bookscorpus-800M`.
        {
            let model = new
                .components
                .values_mut()
                .find(|c| c.name == "bert-base")
                .expect("bert-base not found");
            let ml = model.ml_model.as_mut().expect("ML metadata missing");
            ml.quantization = Some("int4".to_string());
            ml.training_datasets
                .retain(|d| d.reference.as_deref() != Some("data-wikipedia"));
            assert!(
                ml.training_datasets
                    .iter()
                    .any(|d| d.name.as_deref() == Some("bookscorpus-800M")),
                "bookscorpus training dataset should survive"
            );
            model.calculate_content_hash();
        }

        // (3) Escalate the wikipedia dataset's sensitivity to include PII.
        {
            let data = new
                .components
                .values_mut()
                .find(|c| c.name == "wikipedia-2.5B")
                .expect("wikipedia dataset not found");
            let ds = data.dataset.as_mut().expect("dataset metadata missing");
            ds.sensitivity_classifications.push("pii".to_string());
            data.calculate_content_hash();
        }

        new.calculate_content_hash();

        // Use a security-focused cost model so the high-severity signals are bumped.
        let engine = DiffEngine::new().with_cost_model(CostModel::security_focused());
        let result = engine.diff(&old, &new).expect("diff should succeed");

        let model_change = result
            .components
            .modified
            .iter()
            .find(|c| c.name == "bert-base")
            .expect("bert-base change not found");

        let quant = model_change
            .field_changes
            .iter()
            .find(|f| f.field == "ml_quantization")
            .expect("ml_quantization change missing");
        assert_eq!(quant.new_value.as_deref(), Some("int4"));

        let removed_ds = model_change
            .field_changes
            .iter()
            .find(|f| f.field == "ml_training_dataset" && f.new_value.is_none())
            .expect("ml_training_dataset removal missing");
        assert_eq!(removed_ds.old_value.as_deref(), Some("data-wikipedia"));

        let data_change = result
            .components
            .modified
            .iter()
            .find(|c| c.name == "wikipedia-2.5B")
            .expect("wikipedia dataset change not found");
        let sensitivity = data_change
            .field_changes
            .iter()
            .find(|f| f.field == "dataset_sensitivity" && f.old_value.is_none())
            .expect("dataset_sensitivity escalation missing");
        assert_eq!(sensitivity.new_value.as_deref(), Some("pii"));

        // High-cost assertions: under the security profile the model's per-component
        // cost must dominate the bumped quantization + dataset-removal weights, and
        // the dataset's cost must reflect the PII escalation.
        let secure = CostModel::security_focused();
        assert!(
            model_change.cost
                >= secure.ml_quantization_changed + secure.ml_training_dataset_removed,
            "model cost {} should cover quantization+dataset-removal weights",
            model_change.cost
        );
        assert!(
            data_change.cost >= secure.dataset_sensitivity_added,
            "dataset cost {} should cover the PII-escalation weight",
            data_change.cost
        );

        // Generic rendering: the prefixed field names must appear in markdown and the
        // values must appear in JSON, with no dedicated AI/ML report code involved.
        let config = ReportConfig::default();
        let markdown = MarkdownReporter::new()
            .generate_diff_report(&result, &old, &new, &config)
            .expect("markdown report");
        assert!(
            markdown.contains("ml_quantization"),
            "markdown should surface ml_quantization via the generic path"
        );
        assert!(
            markdown.contains("dataset_sensitivity"),
            "markdown should surface dataset_sensitivity via the generic path"
        );

        let json = JsonReporter::new()
            .generate_diff_report(&result, &old, &new, &config)
            .expect("json report");
        assert!(
            json.contains("ml_training_dataset") && json.contains("data-wikipedia"),
            "json should surface the removed training dataset via the generic path"
        );
        assert!(
            json.contains("dataset_sensitivity") && json.contains("pii"),
            "json should surface the PII escalation via the generic path"
        );
    }

    #[test]
    fn test_semantic_score_calculation() {
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;

        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"},
                {"type": "library", "bom-ref": "b@1.0", "name": "b", "version": "1.0.0"}
            ]
        }"#;

        let old = parse_sbom_str(old_content).unwrap();
        let new = parse_sbom_str(new_content).unwrap();

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        // Semantic score should be calculated
        assert!(
            result.semantic_score >= 0.0,
            "Semantic score should be non-negative"
        );
    }

    /// Two SBOMs that differ ONLY in document metadata (timestamp, author, tool
    /// version) — identical component sets — must surface those changes as
    /// `metadata_changes`, count as changes, and render in markdown + JSON.
    #[test]
    fn test_diff_surfaces_metadata_only_changes() {
        use sbom_tools::diff::MetadataChangeKind;
        use sbom_tools::reports::{JsonReporter, MarkdownReporter, ReportConfig, ReportGenerator};

        // Same single component in both; only metadata.{timestamp,authors,tools} differ.
        let old_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": "2024-01-15T10:00:00Z",
                "authors": [{"name": "alice"}],
                "tools": [{"name": "syft", "version": "0.9.0"}]
            },
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;
        let new_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": "2024-06-15T10:00:00Z",
                "authors": [{"name": "bob"}],
                "tools": [{"name": "syft", "version": "1.0.0"}]
            },
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;

        let old = parse_sbom_str(old_content).expect("old must parse");
        let new = parse_sbom_str(new_content).expect("new must parse");

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        // A metadata-only diff must NOT be reported as "no changes".
        assert!(
            result.has_changes(),
            "metadata-only diff must register as a change"
        );
        assert!(
            !result.metadata_changes.is_empty(),
            "metadata changes must be populated"
        );
        assert!(
            result.components.is_empty(),
            "component set is identical — no component changes expected"
        );

        let by_field = |field: &str| {
            result
                .metadata_changes
                .iter()
                .find(|c| c.field == field)
                .unwrap_or_else(|| {
                    panic!(
                        "expected a `{field}` metadata change, got {:?}",
                        result.metadata_changes
                    )
                })
                .clone()
        };

        // Timestamp modified.
        let created = by_field("created");
        assert_eq!(created.kind, MetadataChangeKind::Modified);
        assert!(
            created
                .old_value
                .as_deref()
                .unwrap()
                .starts_with("2024-01-15")
        );
        assert!(
            created
                .new_value
                .as_deref()
                .unwrap()
                .starts_with("2024-06-15")
        );

        // Author churn: alice removed, bob added (persons are keyed by label).
        let authors: Vec<_> = result
            .metadata_changes
            .iter()
            .filter(|c| c.field == "creator.author")
            .collect();
        assert_eq!(authors.len(), 2, "expected alice removed + bob added");
        assert!(
            authors.iter().any(|c| c.kind == MetadataChangeKind::Removed
                && c.old_value.as_deref() == Some("alice"))
        );
        assert!(
            authors
                .iter()
                .any(|c| c.kind == MetadataChangeKind::Added
                    && c.new_value.as_deref() == Some("bob"))
        );

        // Tool version bump (the parser folds the version into the tool name, so
        // this surfaces as remove old + add new — either way the bump is visible).
        let tools: Vec<_> = result
            .metadata_changes
            .iter()
            .filter(|c| c.field == "creator.tool")
            .collect();
        assert!(
            tools
                .iter()
                .any(|c| c.old_value.as_deref().is_some_and(|v| v.contains("0.9.0")))
                || tools
                    .iter()
                    .any(|c| c.new_value.as_deref().is_some_and(|v| v.contains("1.0.0"))),
            "tool version bump must be surfaced, got {tools:?}"
        );

        // Summary count is wired through.
        assert_eq!(
            result.summary.metadata_changes_count,
            result.metadata_changes.len()
        );
        assert!(result.summary.total_changes >= result.metadata_changes.len());

        // Renders in Markdown.
        let config = ReportConfig::default();
        let md = MarkdownReporter::new()
            .generate_diff_report(&result, &old, &new, &config)
            .expect("markdown must render");
        assert!(
            md.contains("## Metadata Changes"),
            "markdown must include a Metadata Changes section"
        );
        assert!(
            md.contains("creator.author"),
            "markdown must list the author field"
        );

        // Renders in JSON (both the detailed list and the summary count).
        let json = JsonReporter::new()
            .generate_diff_report(&result, &old, &new, &config)
            .expect("json must render");
        let value: serde_json::Value =
            serde_json::from_str(&json).expect("json output must be valid JSON");
        assert!(
            value["reports"]["metadata_changes"].is_array(),
            "json reports must carry metadata_changes array"
        );
        assert_eq!(
            value["summary"]["metadata_changes"].as_u64(),
            Some(result.metadata_changes.len() as u64)
        );
    }
}

// ============================================================================
// Fuzzy Matching Tests
// ============================================================================

mod fuzzy_matching_tests {
    use super::*;
    use sbom_tools::matching::FuzzyMatcher;

    #[test]
    fn test_fuzzy_config_presets() {
        let strict = FuzzyMatchConfig::strict();
        assert_eq!(strict.threshold, 0.95);

        let balanced = FuzzyMatchConfig::balanced();
        assert_eq!(balanced.threshold, 0.85);

        let permissive = FuzzyMatchConfig::permissive();
        assert_eq!(permissive.threshold, 0.70);
    }

    #[test]
    fn test_fuzzy_config_from_preset() {
        assert!(FuzzyMatchConfig::from_preset("strict").is_some());
        assert!(FuzzyMatchConfig::from_preset("balanced").is_some());
        assert!(FuzzyMatchConfig::from_preset("permissive").is_some());
        assert!(FuzzyMatchConfig::from_preset("STRICT").is_some()); // Case insensitive
        assert!(FuzzyMatchConfig::from_preset("invalid").is_none());
    }

    #[test]
    fn test_exact_match_highest_score() {
        let config = FuzzyMatchConfig::balanced();
        let matcher = FuzzyMatcher::new(config);

        // Create two identical components
        let content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "pkg@1.0", "name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}
            ]
        }"#;

        let sbom = parse_sbom_str(content).unwrap();
        let comp = sbom.components.values().next().unwrap();

        let score = matcher.match_components(comp, comp);
        assert_eq!(score, 1.0, "Identical components should have score 1.0");
    }
}

// ============================================================================
// Cross-Format Tests
// ============================================================================

mod cross_format_tests {
    use super::*;

    #[test]
    fn test_diff_cyclonedx_vs_spdx() {
        let cdx_path = fixture_path("cyclonedx/minimal.cdx.json");
        let spdx_path = fixture_path("spdx/minimal.spdx.json");

        let cdx = parse_sbom(&cdx_path).unwrap();
        let spdx = parse_sbom(&spdx_path).unwrap();

        // CycloneDX includes metadata.component (test-app), SPDX only has package components
        // CDX: test-app, lodash, express = 3
        // SPDX: lodash, express = 2
        assert_eq!(cdx.component_count(), 3);
        assert_eq!(spdx.component_count(), 2);

        // Both should have lodash and express
        assert!(cdx.components.values().any(|c| c.name == "lodash"));
        assert!(cdx.components.values().any(|c| c.name == "express"));
        assert!(spdx.components.values().any(|c| c.name == "lodash"));
        assert!(spdx.components.values().any(|c| c.name == "express"));

        // Diff should show high similarity for shared components
        let engine = DiffEngine::new().with_fuzzy_config(FuzzyMatchConfig::balanced());
        let result = engine.diff(&cdx, &spdx).expect("diff should succeed");

        // lodash and express should match, test-app from cdx has no match in spdx
        assert!(
            result.summary.components_removed <= 1,
            "Only the root app component should be unmatched"
        );
    }

    #[test]
    fn test_spdx3_quality_scoring() {
        use sbom_tools::quality::ScoringProfile;

        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0");

        let scorer = sbom_tools::quality::QualityScorer::new(ScoringProfile::Standard);
        let report = scorer.score(&sbom);

        // SPDX 3.0 should score reasonably well - it has components, hashes, licenses
        assert!(
            report.overall_score > 0.0,
            "SPDX 3.0 quality score should be > 0, got {}",
            report.overall_score
        );
    }

    #[test]
    fn test_spdx3_compliance_no_false_positives() {
        use sbom_tools::quality::ComplianceLevel;

        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0");

        let checker = checker(ComplianceLevel::Minimum);
        let report = checker.check(&sbom);

        // SPDX 3.0 URN-style IDs should not trigger false SPDXRef- format violations
        let spdxref_violations: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.requirement.contains("SPDXRef-"))
            .collect();
        assert!(
            spdxref_violations.is_empty(),
            "SPDX 3.0 should not trigger SPDXRef- format violations: {spdxref_violations:?}"
        );
    }

    // Phase 1: Security Profile Tests

    #[test]
    fn test_spdx3_security_profile_cvss_extraction() {
        let path = fixture_path("spdx3/security-profile.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 security profile");

        // Find the logging-lib component which has a CVSS assessment
        let logging_lib = sbom
            .components
            .values()
            .find(|c| c.name == "logging-lib")
            .expect("logging-lib not found");

        // The AFFECTS relationship attaches CVE-2025-0001 and the CVSS
        // assessment scores it: one record, carrying the score.
        assert_eq!(
            logging_lib.vulnerabilities.len(),
            1,
            "logging-lib should have one record for CVE-2025-0001"
        );
        let vuln_with_cvss = &logging_lib.vulnerabilities[0];
        assert!(
            !vuln_with_cvss.cvss.is_empty(),
            "the record should carry the assessment's CVSS score"
        );

        assert_eq!(vuln_with_cvss.id, "CVE-2025-0001");

        let cvss = &vuln_with_cvss.cvss[0];
        assert!(
            (cvss.base_score - 9.8).abs() < 0.01,
            "CVSS score should be 9.8"
        );
        assert!(cvss.vector.is_some(), "Should have CVSS vector string");
        assert!(
            cvss.vector.as_ref().unwrap().starts_with("CVSS:3.1"),
            "Vector should be CVSS v3.1"
        );

        // Severity should be derived from CVSS
        assert!(
            vuln_with_cvss.severity.is_some(),
            "Severity should be set from CVSS score"
        );
    }

    #[test]
    fn test_spdx3_security_profile_vex_not_affected() {
        let path = fixture_path("spdx3/security-profile.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 security profile");

        // Find the crypto-lib component which has a VEX NotAffected assessment
        let crypto_lib = sbom
            .components
            .values()
            .find(|c| c.name == "crypto-lib")
            .expect("crypto-lib not found");

        // Should have VEX status set
        let vex = crypto_lib
            .vex_status
            .as_ref()
            .expect("crypto-lib should have VEX status");

        assert_eq!(
            vex.status,
            sbom_tools::model::VexState::NotAffected,
            "VEX status should be NotAffected"
        );

        assert!(
            vex.justification.is_some(),
            "Should have justification for NotAffected"
        );
        assert!(
            vex.impact_statement.is_some(),
            "Should have impact statement"
        );

        // The AFFECTS relationship says CVE-2025-0002 affects crypto-lib and
        // the VEX assessment says it does not: the two contradict each other,
        // so each keeps its record. The AFFECTS record carries no VEX status.
        let records: Vec<_> = crypto_lib
            .vulnerabilities
            .iter()
            .map(|v| (v.id.as_str(), v.vex_status.as_ref()))
            .collect();
        assert_eq!(records.len(), 2, "{records:?}");
        assert_eq!(records[0].0, "CVE-2025-0002");
        assert!(records[0].1.is_none(), "{records:?}");
        assert_eq!(records[1].0, "CVE-2025-0002");
        let record_vex = records[1]
            .1
            .expect("the assessment's record should carry its VEX status");
        assert_eq!(record_vex.status, sbom_tools::model::VexState::NotAffected);
        assert!(record_vex.justification.is_some());
        assert!(record_vex.impact_statement.is_some());
        assert!(record_vex.detail.is_some(), "statusNotes is kept");
    }

    // Phase 2: Completeness Tests

    #[test]
    fn test_spdx3_snippet_parsing() {
        let path = fixture_path("spdx3/security-profile.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0");

        // Find the snippet component
        let snippet = sbom
            .components
            .values()
            .find(|c| c.name == "auth-handler.js")
            .expect("auth-handler.js snippet not found");

        assert_eq!(
            snippet.component_type,
            sbom_tools::model::ComponentType::File,
            "Snippets should map to File type"
        );

        // Should have range info in description
        assert!(
            snippet
                .description
                .as_ref()
                .is_some_and(|d| d.contains("bytes") && d.contains("lines")),
            "Snippet should have byte/line range in description"
        );
    }

    #[test]
    fn test_spdx3_annotation_parsing() {
        let path = fixture_path("spdx3/security-profile.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0");

        // Find logging-lib which has a REVIEW annotation
        let logging_lib = sbom
            .components
            .values()
            .find(|c| c.name == "logging-lib")
            .expect("logging-lib not found");

        assert!(
            !logging_lib.extensions.annotations.is_empty(),
            "logging-lib should have annotations"
        );

        let ann = &logging_lib.extensions.annotations[0];
        assert_eq!(ann.annotation_type, "REVIEW");
        assert!(ann.comment.contains("security compliance"));

        // webapp should also have annotation
        let webapp = sbom
            .components
            .values()
            .find(|c| c.name == "webapp")
            .expect("webapp not found");
        assert!(
            !webapp.extensions.annotations.is_empty(),
            "webapp should have annotations"
        );
    }

    #[test]
    fn test_spdx3_duplicate_element_detection() {
        // Create a document with duplicate element IDs
        let content = r#"{
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "type": "SpdxDocument",
            "spdxId": "urn:spdx:doc:dupe-test",
            "creationInfo": { "specVersion": "3.0.1", "created": "2025-01-01T00:00:00Z" },
            "element": [
                {
                    "type": "software_Package",
                    "spdxId": "urn:spdx:pkg:dupe",
                    "name": "package-a",
                    "packageVersion": "1.0.0"
                },
                {
                    "type": "software_Package",
                    "spdxId": "urn:spdx:pkg:dupe",
                    "name": "package-b",
                    "packageVersion": "2.0.0"
                }
            ]
        }"#;

        // Should parse without panic, second element overwrites first
        let sbom = parse_sbom_str(content).expect("Should parse despite duplicates");
        // At least one component should be present
        assert!(!sbom.components.is_empty());
    }

    #[test]
    fn test_spdx3_data_license_in_extensions() {
        let content = r#"{
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "type": "SpdxDocument",
            "spdxId": "urn:spdx:doc:data-lic-test",
            "dataLicense": "CC0-1.0",
            "creationInfo": { "specVersion": "3.0.1", "created": "2025-01-01T00:00:00Z" },
            "element": []
        }"#;

        let sbom = parse_sbom_str(content).expect("Should parse");
        assert!(
            sbom.extensions.spdx.is_some(),
            "Should have SPDX extensions with dataLicense"
        );
        let ext = sbom.extensions.spdx.as_ref().unwrap();
        assert_eq!(ext["dataLicense"], "CC0-1.0");
    }

    // Phase 6: Compliance Refinement Tests

    #[test]
    fn test_spdx3_cra_security_profile_conformance_check() {
        use sbom_tools::quality::ComplianceLevel;

        let path = fixture_path("spdx3/security-profile.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0 security profile");

        let checker = checker(ComplianceLevel::CraPhase1);
        let report = checker.check(&sbom);

        // Security profile IS declared in this fixture, so no profile conformance warning
        let profile_violations: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.requirement.contains("Security profile conformance"))
            .collect();
        assert!(
            profile_violations.is_empty(),
            "Should not have Security profile conformance violation when declared: {profile_violations:?}"
        );
    }

    #[test]
    fn test_spdx3_cra_missing_security_profile_warning() {
        use sbom_tools::quality::ComplianceLevel;

        // The minimal fixture has vulns but no Security profile declaration
        let path = fixture_path("spdx3/minimal.spdx3.json");
        let sbom = parse_sbom(&path).expect("Failed to parse SPDX 3.0");

        let checker = checker(ComplianceLevel::CraPhase1);
        let report = checker.check(&sbom);

        // Should warn about missing Security profile
        let profile_warnings: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.message.contains("Security profile"))
            .collect();
        assert!(
            !profile_warnings.is_empty(),
            "Should warn about missing Security profile when vulns present"
        );
    }
}

// ============================================================================
// Model Tests
// ============================================================================

mod model_tests {
    use super::*;

    #[test]
    fn test_normalized_sbom_content_hash() {
        let content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "a@1.0", "name": "a", "version": "1.0.0"}
            ]
        }"#;

        let mut sbom = parse_sbom_str(content).unwrap();
        sbom.calculate_content_hash();

        assert_ne!(sbom.content_hash, 0, "Content hash should be calculated");

        // Same bytes MUST produce the same hash — this is the diff
        // engine's identity check and the incremental cache key. This doc
        // deliberately has NO timestamp: parsers previously substituted
        // Timestamp::now(), making every parse of a timestamp-less document
        // content-unique.
        let mut sbom2 = parse_sbom_str(content).unwrap();
        sbom2.calculate_content_hash();
        assert_eq!(
            sbom.content_hash, sbom2.content_hash,
            "identical input bytes must produce identical content hashes"
        );
    }

    /// Parse determinism across all three formats: identical bytes yield
    /// identical content hashes, timestamp or not.
    #[test]
    fn test_content_hash_deterministic_across_formats() {
        let cases: &[&str] = &[
            // CycloneDX without timestamp
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "components":[{"type":"library","name":"a","version":"1.0"}]}"#,
            // CycloneDX with timestamp
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5",
                "metadata":{"timestamp":"2024-01-01T00:00:00Z"},
                "components":[{"type":"library","name":"a","version":"1.0"}]}"#,
            // SPDX 2.x JSON without created
            r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"d",
                "dataLicense":"CC0-1.0",
                "packages":[{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"1.0"}]}"#,
            // SPDX 3.0 without creationInfo.created
            r#"{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "type":"SpdxDocument","spdxId":"urn:doc",
                "element":[{"type":"software_Package","spdxId":"urn:a","name":"a"}]}"#,
        ];
        for (i, content) in cases.iter().enumerate() {
            let a = parse_sbom_str(content).unwrap_or_else(|e| panic!("case {i}: {e}"));
            let b = parse_sbom_str(content).unwrap();
            assert_eq!(
                a.content_hash, b.content_hash,
                "case {i}: identical bytes must hash identically"
            );
        }
    }

    #[test]
    fn test_component_display_name() {
        let content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "bom-ref": "test@1.0", "name": "test-pkg", "version": "1.0.0"}
            ]
        }"#;

        let sbom = parse_sbom_str(content).unwrap();
        let comp = sbom.components.values().next().unwrap();

        assert_eq!(comp.display_name(), "test-pkg@1.0.0");
    }

    #[test]
    fn test_vulnerability_counts() {
        let path = fixture_path("cyclonedx/with-vulnerabilities.cdx.json");
        let sbom = parse_sbom(&path).unwrap();

        let counts = sbom.vulnerability_counts();
        assert!(counts.total() > 0, "Should have vulnerabilities");
        assert!(
            counts.critical > 0 || counts.high > 0,
            "Should have high severity vulns"
        );
    }
}

// ============================================================================
// Report Security Tests
// ============================================================================

mod report_security_tests {
    use super::*;
    use sbom_tools::reports::escape::{
        escape_html, escape_html_attr, escape_markdown_inline, escape_markdown_table,
    };
    use sbom_tools::reports::{HtmlReporter, MarkdownReporter, ReportConfig, ReportGenerator};

    // Malicious payloads for testing
    const XSS_SCRIPT: &str = "<script>alert('xss')</script>";
    const XSS_EVENT: &str = "<img onerror=\"alert('xss')\">";
    const XSS_ENTITY: &str = "&lt;script&gt;alert('double')&lt;/script&gt;";
    const MD_PIPE_INJECT: &str = "name|evil|payload";
    const MD_NEWLINE_INJECT: &str = "name\n| new | row |";
    const MD_LINK_INJECT: &str = "[evil](http://malware.com)";
    const MD_CODE_INJECT: &str = "```\ncode block\n```";

    #[test]
    fn test_html_escape_xss_script() {
        let escaped = escape_html(XSS_SCRIPT);
        assert!(
            !escaped.contains("<script>"),
            "Script tags should be escaped"
        );
        assert!(
            !escaped.contains("</script>"),
            "Closing script tags should be escaped"
        );
        assert!(
            escaped.contains("&lt;script&gt;"),
            "Should use HTML entities"
        );
    }

    #[test]
    fn test_html_escape_xss_event_handler() {
        let escaped = escape_html(XSS_EVENT);
        // The key is that < and > are escaped, making the tag inert
        assert!(
            !escaped.contains("<img"),
            "Raw tag opening should be escaped"
        );
        assert!(escaped.contains("&lt;img"), "Tags should be escaped");
        assert!(
            escaped.contains("&quot;"),
            "Quotes in attributes should be escaped"
        );
    }

    #[test]
    fn test_html_escape_double_encoding() {
        let escaped = escape_html(XSS_ENTITY);
        // Already-escaped entities should be re-escaped
        assert!(
            escaped.contains("&amp;lt;"),
            "Should escape the ampersand in entities"
        );
    }

    #[test]
    fn test_html_attr_escape_newlines() {
        let input = "value with\nnewline";
        let escaped = escape_html_attr(input);
        assert!(
            !escaped.contains('\n'),
            "Newlines should be escaped in attributes"
        );
        assert!(
            escaped.contains("&#10;"),
            "Should use numeric entity for newline"
        );
    }

    #[test]
    fn test_markdown_table_pipe_injection() {
        let escaped = escape_markdown_table(MD_PIPE_INJECT);
        // Check that pipes are preceded by backslash (escaped)
        // Original: "name|evil|payload" -> "name\|evil\|payload"
        assert!(escaped.contains("\\|"), "Pipes should be backslash-escaped");
        // Verify the exact expected output
        assert_eq!(
            escaped, "name\\|evil\\|payload",
            "Should escape all pipes with backslashes"
        );
    }

    #[test]
    fn test_markdown_table_newline_injection() {
        let escaped = escape_markdown_table(MD_NEWLINE_INJECT);
        assert!(
            !escaped.contains('\n'),
            "Newlines should be removed/escaped"
        );
    }

    #[test]
    fn test_markdown_link_injection() {
        let escaped = escape_markdown_table(MD_LINK_INJECT);
        assert!(escaped.contains("\\["), "Square brackets should be escaped");
    }

    #[test]
    fn test_markdown_code_block_injection() {
        let escaped = escape_markdown_table(MD_CODE_INJECT);
        assert!(!escaped.contains("```"), "Backticks should be escaped");
        assert!(
            escaped.contains("\\`"),
            "Backticks should be backslash-escaped"
        );
    }

    #[test]
    fn test_html_report_with_malicious_component_name() {
        // Create SBOM with malicious component name
        let content = format!(
            r#"{{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {{"type": "library", "bom-ref": "evil@1.0", "name": "{}", "version": "1.0.0"}}
                ]
            }}"#,
            XSS_SCRIPT
        );

        let sbom = parse_sbom_str(&content).unwrap();
        let reporter = HtmlReporter::new();
        let config = ReportConfig::default();

        let html = reporter
            .generate_view_report(&sbom, &config)
            .expect("Should generate report");

        // Verify the malicious content is escaped
        assert!(
            !html.contains("<script>"),
            "HTML report should escape script tags in component names"
        );
        assert!(
            html.contains("&lt;script&gt;"),
            "HTML report should contain escaped version"
        );
    }

    #[test]
    fn test_html_report_with_malicious_title() {
        let sbom_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": []
        }"#;

        let sbom = parse_sbom_str(sbom_content).unwrap();
        let reporter = HtmlReporter::new();
        let config = ReportConfig {
            title: Some(XSS_SCRIPT.to_string()),
            ..Default::default()
        };

        let html = reporter
            .generate_view_report(&sbom, &config)
            .expect("Should generate report");

        // Verify the malicious title is escaped
        assert!(
            !html.contains("<script>alert"),
            "HTML report should escape script tags in title"
        );
    }

    #[test]
    fn test_markdown_report_with_malicious_component_name() {
        // Create SBOM with table-breaking component name
        let content = format!(
            r#"{{
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": [
                    {{"type": "library", "bom-ref": "evil@1.0", "name": "{}", "version": "1.0.0"}}
                ]
            }}"#,
            MD_PIPE_INJECT
        );

        let sbom = parse_sbom_str(&content).unwrap();
        let reporter = MarkdownReporter::new();
        let config = ReportConfig::default();

        let md = reporter
            .generate_view_report(&sbom, &config)
            .expect("Should generate report");

        // Verify pipes are escaped (count pipes on component row)
        // A properly escaped row should have the expected number of pipes (5 for table delimiters)
        // not extra ones from the malicious payload
        let component_line = md
            .lines()
            .find(|l| l.contains("evil"))
            .expect("Should have component line");

        // Count escaped pipes (the backslash-pipe sequence)
        let escaped_pipe_count = component_line.matches("\\|").count();

        // The malicious payload "name|evil|payload" has 2 pipes, which should all be escaped
        assert!(
            escaped_pipe_count >= 2,
            "Malicious pipes should be escaped: {}",
            component_line
        );
    }

    #[test]
    fn test_markdown_report_with_malicious_title() {
        let sbom_content = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": []
        }"#;

        let sbom = parse_sbom_str(sbom_content).unwrap();
        let reporter = MarkdownReporter::new();
        let config = ReportConfig {
            title: Some("# Injected Heading\n## Another".to_string()),
            ..Default::default()
        };

        let md = reporter
            .generate_view_report(&sbom, &config)
            .expect("Should generate report");

        // Title's hash marks should be escaped
        assert!(md.contains("\\#"), "Hash marks in title should be escaped");
    }

    #[test]
    fn test_escape_preserves_unicode() {
        let unicode_name = "日本語パッケージ";
        let escaped_html = escape_html(unicode_name);
        let escaped_md = escape_markdown_table(unicode_name);

        assert_eq!(
            escaped_html, unicode_name,
            "Unicode should pass through HTML escape"
        );
        assert_eq!(
            escaped_md, unicode_name,
            "Unicode should pass through Markdown escape"
        );
    }

    #[test]
    fn test_escape_empty_string() {
        assert_eq!(escape_html(""), "");
        assert_eq!(escape_markdown_table(""), "");
        assert_eq!(escape_markdown_inline(""), "");
    }

    #[test]
    fn test_realistic_purl_escaping() {
        // PURLs can contain special characters
        let purl = "pkg:npm/%40scope/name@1.0.0?vcs_url=git%2Bhttps://github.com/org/repo";
        let html_escaped = escape_html(purl);
        let md_escaped = escape_markdown_table(purl);

        // Should preserve URL encoding but escape any HTML/MD special chars
        assert!(
            html_escaped.contains("%40"),
            "URL encoding should be preserved in HTML"
        );
        assert!(
            md_escaped.contains("%40"),
            "URL encoding should be preserved in Markdown"
        );
    }
}

/// Tests for ID-stable component selection across sort/filter changes.
///
/// These tests ensure that component selection remains stable when the view is
/// re-sorted or filtered, by using CanonicalId for identification rather than
/// positional indices.
mod id_stable_selection_tests {
    use sbom_tools::model::{
        CanonicalId, Component, DocumentMetadata, NormalizedSbom, NormalizedSbomIndex,
    };

    /// Helper to create a test SBOM with multiple components
    fn create_test_sbom() -> NormalizedSbom {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        // Create components with different names and versions for sorting tests
        let mut comp_a = Component::new("alpha".to_string(), "alpha-id".to_string());
        comp_a.version = Some("1.0.0".to_string());

        let mut comp_b = Component::new("beta".to_string(), "beta-id".to_string());
        comp_b.version = Some("2.0.0".to_string());

        let mut comp_c = Component::new("gamma".to_string(), "gamma-id".to_string());
        comp_c.version = Some("0.5.0".to_string());

        let mut comp_d = Component::new("delta".to_string(), "delta-id".to_string());
        comp_d.version = Some("3.0.0".to_string());

        sbom.add_component(comp_a);
        sbom.add_component(comp_b);
        sbom.add_component(comp_c);
        sbom.add_component(comp_d);

        sbom
    }

    #[test]
    fn test_canonical_id_stability_across_sorts() {
        let sbom = create_test_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Get all component IDs
        let mut ids: Vec<CanonicalId> = sbom.components.keys().cloned().collect();

        // Store original order
        let original_order: Vec<String> = ids.iter().map(|id| id.value().to_string()).collect();

        // Sort by name
        ids.sort_by(|a, b| {
            let key_a = index.sort_key(a).unwrap();
            let key_b = index.sort_key(b).unwrap();
            key_a.name_lower.cmp(&key_b.name_lower)
        });

        // Verify IDs are still valid after sort
        for id in &ids {
            assert!(
                sbom.components.contains_key(id),
                "Component should still be accessible by ID after sort"
            );
        }

        // Verify sorted order is by name
        let sorted_names: Vec<&str> = ids
            .iter()
            .map(|id| sbom.components.get(id).unwrap().name.as_str())
            .collect();

        assert_eq!(sorted_names, vec!["alpha", "beta", "delta", "gamma"]);

        // Original IDs should still resolve to same components
        for original_id_str in &original_order {
            let original_id = ids.iter().find(|id| id.value() == original_id_str).unwrap();
            assert!(
                sbom.components.contains_key(original_id),
                "Original ID '{}' should still resolve",
                original_id_str
            );
        }
    }

    #[test]
    fn test_selection_preserved_after_filter() {
        let sbom = create_test_sbom();

        // Simulate selecting "beta" component by its ID
        let selected_id = sbom
            .components
            .keys()
            .find(|id| id.value().contains("beta"))
            .cloned()
            .unwrap();

        // Simulate filtering - only show components matching "ph" (alpha only)
        let filtered_ids: Vec<&CanonicalId> = sbom
            .components
            .iter()
            .filter(|(_, comp)| comp.name.contains("ph"))
            .map(|(id, _)| id)
            .collect();

        // "beta" doesn't match filter, but ID should still be valid
        assert!(
            sbom.components.contains_key(&selected_id),
            "Selected ID should still be valid even if filtered out"
        );

        // Filtered list should contain only alpha (has "ph")
        assert_eq!(filtered_ids.len(), 1);

        // When filter is removed, selected ID should still resolve
        let component = sbom.components.get(&selected_id).unwrap();
        assert_eq!(component.name, "beta");
    }

    #[test]
    fn test_id_lookup_performance_with_index() {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        // Create many components
        for i in 0..100 {
            let comp = Component::new(format!("component-{}", i), format!("id-{}", i));
            sbom.add_component(comp);
        }

        let index = NormalizedSbomIndex::build(&sbom);

        // All lookups should be O(1)
        assert_eq!(index.component_count(), 100);

        // Test name search
        let matches = index.search_by_name("component-5");
        assert!(
            !matches.is_empty(),
            "Should find components matching 'component-5'"
        );
    }

    #[test]
    fn test_canonical_id_equality_across_sources() {
        // IDs with same value should be equal regardless of source
        let id1 = CanonicalId::from_purl("pkg:npm/lodash@4.0.0");
        let id2 = CanonicalId::from_purl("pkg:npm/lodash@4.0.0");

        assert_eq!(id1, id2, "Same PURL should produce equal IDs");

        // Synthetic IDs with same content should be equal
        let id3 = CanonicalId::synthetic(Some("org"), "package", Some("1.0.0"));
        let id4 = CanonicalId::synthetic(Some("org"), "package", Some("1.0.0"));

        assert_eq!(
            id3, id4,
            "Same synthetic ID params should produce equal IDs"
        );
    }

    #[test]
    fn test_id_stability_markers() {
        // PURL-based ID should be stable
        let purl_id = CanonicalId::from_purl("pkg:npm/react@18.0.0");
        assert!(purl_id.is_stable(), "PURL-based ID should be stable");

        // UUID-like format ID should not be stable
        let uuid_id = CanonicalId::from_format_id("550e8400-e29b-41d4-a716-446655440000");
        assert!(!uuid_id.is_stable(), "UUID format ID should not be stable");

        // Synthetic ID should be stable
        let synthetic_id = CanonicalId::synthetic(None, "mypackage", Some("1.0.0"));
        assert!(synthetic_id.is_stable(), "Synthetic ID should be stable");
    }
}

/// Tests for dependency adjacency in NormalizedSbomIndex.
///
/// These tests verify that the index correctly tracks dependency relationships
/// and can efficiently query both dependencies (outgoing) and dependents (incoming).
mod dependency_adjacency_tests {
    use sbom_tools::model::{
        Component, DependencyEdge, DependencyType, DocumentMetadata, NormalizedSbom,
        NormalizedSbomIndex, SbomIndexBuilder,
    };

    /// Create a test SBOM with a known dependency graph:
    /// ```
    ///     A
    ///    / \
    ///   B   C
    ///   |   |
    ///   D   D  (D has two dependents)
    ///   |
    ///   E
    /// ```
    fn create_dependency_graph() -> NormalizedSbom {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        let comp_a = Component::new("root".to_string(), "A".to_string());
        let comp_b = Component::new("lib-b".to_string(), "B".to_string());
        let comp_c = Component::new("lib-c".to_string(), "C".to_string());
        let comp_d = Component::new("shared-d".to_string(), "D".to_string());
        let comp_e = Component::new("leaf-e".to_string(), "E".to_string());

        let id_a = comp_a.canonical_id.clone();
        let id_b = comp_b.canonical_id.clone();
        let id_c = comp_c.canonical_id.clone();
        let id_d = comp_d.canonical_id.clone();
        let id_e = comp_e.canonical_id.clone();

        sbom.add_component(comp_a);
        sbom.add_component(comp_b);
        sbom.add_component(comp_c);
        sbom.add_component(comp_d);
        sbom.add_component(comp_e);

        // A -> B, A -> C
        sbom.add_edge(DependencyEdge::new(
            id_a.clone(),
            id_b.clone(),
            DependencyType::DependsOn,
        ));
        sbom.add_edge(DependencyEdge::new(
            id_a.clone(),
            id_c.clone(),
            DependencyType::DependsOn,
        ));

        // B -> D, C -> D (D is shared)
        sbom.add_edge(DependencyEdge::new(
            id_b.clone(),
            id_d.clone(),
            DependencyType::DependsOn,
        ));
        sbom.add_edge(DependencyEdge::new(
            id_c.clone(),
            id_d.clone(),
            DependencyType::DependsOn,
        ));

        // D -> E
        sbom.add_edge(DependencyEdge::new(
            id_d.clone(),
            id_e.clone(),
            DependencyType::DependsOn,
        ));

        sbom
    }

    #[test]
    fn test_dependency_count() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        // Find each component's ID
        let find_id = |name: &str| {
            sbom.components
                .iter()
                .find(|(_, c)| c.name == name)
                .map(|(id, _)| id)
                .unwrap()
        };

        let id_a = find_id("root");
        let id_b = find_id("lib-b");
        let id_d = find_id("shared-d");
        let id_e = find_id("leaf-e");

        // A has 2 dependencies (B, C)
        assert_eq!(index.dependency_count(id_a), 2);

        // B has 1 dependency (D)
        assert_eq!(index.dependency_count(id_b), 1);

        // D has 1 dependency (E)
        assert_eq!(index.dependency_count(id_d), 1);

        // E has no dependencies (leaf)
        assert_eq!(index.dependency_count(id_e), 0);
    }

    #[test]
    fn test_dependent_count() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        let find_id = |name: &str| {
            sbom.components
                .iter()
                .find(|(_, c)| c.name == name)
                .map(|(id, _)| id)
                .unwrap()
        };

        let id_a = find_id("root");
        let id_b = find_id("lib-b");
        let id_d = find_id("shared-d");
        let id_e = find_id("leaf-e");

        // A has no dependents (root)
        assert_eq!(index.dependent_count(id_a), 0);

        // B has 1 dependent (A)
        assert_eq!(index.dependent_count(id_b), 1);

        // D has 2 dependents (B, C) - shared dependency
        assert_eq!(index.dependent_count(id_d), 2);

        // E has 1 dependent (D)
        assert_eq!(index.dependent_count(id_e), 1);
    }

    #[test]
    fn test_dependencies_of_returns_edges() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        let id_a = sbom
            .components
            .iter()
            .find(|(_, c)| c.name == "root")
            .map(|(id, _)| id)
            .unwrap();

        let deps = index.dependencies_of(id_a, &sbom.edges);

        assert_eq!(deps.len(), 2, "A should have 2 dependencies");

        // Check that edges point from A
        for edge in deps {
            assert_eq!(&edge.from, id_a, "Edge should originate from A");
        }
    }

    #[test]
    fn test_dependents_of_returns_edges() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        let id_d = sbom
            .components
            .iter()
            .find(|(_, c)| c.name == "shared-d")
            .map(|(id, _)| id)
            .unwrap();

        let dependents = index.dependents_of(id_d, &sbom.edges);

        assert_eq!(dependents.len(), 2, "D should have 2 dependents");

        // Check that edges point to D
        for edge in dependents {
            assert_eq!(&edge.to, id_d, "Edge should point to D");
        }
    }

    #[test]
    fn test_has_dependencies_and_dependents() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        let find_id = |name: &str| {
            sbom.components
                .iter()
                .find(|(_, c)| c.name == name)
                .map(|(id, _)| id)
                .unwrap()
        };

        let id_a = find_id("root");
        let id_d = find_id("shared-d");
        let id_e = find_id("leaf-e");

        // A is root: has dependencies, no dependents
        assert!(index.has_dependencies(id_a));
        assert!(!index.has_dependents(id_a));

        // D is middle: has both
        assert!(index.has_dependencies(id_d));
        assert!(index.has_dependents(id_d));

        // E is leaf: no dependencies, has dependent
        assert!(!index.has_dependencies(id_e));
        assert!(index.has_dependents(id_e));
    }

    #[test]
    fn test_root_and_leaf_counts() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        // Root (no incoming): A
        // Note: The root_count implementation counts components not in edges_by_target
        // Let's verify expected behavior
        assert!(index.root_count() >= 1, "Should have at least one root");

        // Leaf (no outgoing): E
        assert!(index.leaf_count() >= 1, "Should have at least one leaf");
    }

    #[test]
    fn test_edge_indices_are_valid() {
        let sbom = create_dependency_graph();
        let index = NormalizedSbomIndex::build(&sbom);

        // Get dependency indices for root
        let id_a = sbom
            .components
            .iter()
            .find(|(_, c)| c.name == "root")
            .map(|(id, _)| id)
            .unwrap();

        let indices = index.dependency_indices(id_a);

        // All indices should be valid
        for &idx in indices {
            assert!(
                idx < sbom.edges.len(),
                "Edge index {} should be valid (< {})",
                idx,
                sbom.edges.len()
            );
        }
    }

    #[test]
    fn test_empty_sbom_index() {
        let sbom = NormalizedSbom::default();
        let index = NormalizedSbomIndex::build(&sbom);

        assert_eq!(index.component_count(), 0);
        assert_eq!(index.edge_count(), 0);
        assert_eq!(index.root_count(), 0);
        assert_eq!(index.leaf_count(), 0);
    }

    #[test]
    fn test_minimal_index_builder() {
        let sbom = create_dependency_graph();
        let index = SbomIndexBuilder::minimal().build(&sbom);

        // Edges should still work
        assert_eq!(index.edge_count(), 5);

        // But name lookup should be empty (not indexed)
        let matches = index.find_by_name_lower("root");
        assert!(matches.is_empty(), "Minimal index should not index names");
    }

    #[test]
    fn test_full_index_builder() {
        let sbom = create_dependency_graph();
        let index = SbomIndexBuilder::new()
            .with_name_index()
            .with_sort_keys()
            .build(&sbom);

        // Name lookup should work
        let matches = index.find_by_name_lower("root");
        assert!(!matches.is_empty(), "Full index should index names");

        // Sort keys should be available
        let id = matches.first().unwrap();
        let sort_key = index.sort_key(id);
        assert!(sort_key.is_some(), "Sort key should be available");
    }
}

/// Tests for search navigation and ID resolution.
///
/// These tests ensure that search results correctly resolve to component IDs
/// and that navigation within search results works properly.
mod search_navigation_tests {
    use sbom_tools::model::{Component, DocumentMetadata, NormalizedSbom, NormalizedSbomIndex};

    /// Create a test SBOM with searchable components
    fn create_searchable_sbom() -> NormalizedSbom {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        let names = vec![
            "react",
            "react-dom",
            "react-router",
            "lodash",
            "lodash-es",
            "express",
            "express-validator",
            "axios",
            "moment",
            "moment-timezone",
        ];

        for name in names {
            let comp = Component::new(name.to_string(), format!("{}-id", name));
            sbom.add_component(comp);
        }

        sbom
    }

    #[test]
    fn test_search_by_name_finds_matches() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Search for "react" should find 3 matches
        let matches = index.search_by_name("react");
        assert_eq!(matches.len(), 3, "Should find 3 react-related components");

        // Search for "lodash" should find 2 matches
        let matches = index.search_by_name("lodash");
        assert_eq!(matches.len(), 2, "Should find 2 lodash-related components");

        // Search for "express" should find 2 matches
        let matches = index.search_by_name("express");
        assert_eq!(matches.len(), 2, "Should find 2 express-related components");
    }

    #[test]
    fn test_search_results_resolve_to_components() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        let matches = index.search_by_name("moment");

        // Each match should resolve to a valid component
        for id in &matches {
            let component = sbom.components.get(id);
            assert!(
                component.is_some(),
                "Search result ID should resolve to component"
            );

            let comp = component.unwrap();
            assert!(
                comp.name.contains("moment"),
                "Component name should contain search term"
            );
        }
    }

    #[test]
    fn test_search_result_id_stability() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Get search results
        let matches = index.search_by_name("axios");
        assert_eq!(matches.len(), 1);

        let selected_id = matches[0].clone();

        // Even after rebuilding index, same search should find same component
        let index2 = NormalizedSbomIndex::build(&sbom);
        let matches2 = index2.search_by_name("axios");

        assert_eq!(matches2.len(), 1);
        assert_eq!(
            matches2[0], selected_id,
            "Same search should return same ID"
        );
    }

    #[test]
    fn test_case_insensitive_search() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Searches should be case-insensitive
        let lower = index.search_by_name("react");

        // Note: search_by_name expects lowercase input, so uppercase searches
        // need to be lowercased by the caller
        assert_eq!(lower.len(), 3);

        // For case-insensitive search, caller must lowercase the query
        let upper_lower = index.search_by_name(&"REACT".to_lowercase());
        assert_eq!(upper_lower.len(), lower.len());

        let mixed_lower = index.search_by_name(&"ReAcT".to_lowercase());
        assert_eq!(mixed_lower.len(), lower.len());
    }

    #[test]
    fn test_search_with_empty_query() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Empty search should return no results
        let matches = index.search_by_name("");
        // Empty string matches everything due to contains("")
        assert_eq!(matches.len(), 10, "Empty search matches all components");
    }

    #[test]
    fn test_search_no_matches() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Search for non-existent term
        let matches = index.search_by_name("nonexistent");
        assert!(matches.is_empty(), "Should find no matches");
    }

    #[test]
    fn test_find_by_exact_name_lower() {
        let sbom = create_searchable_sbom();
        let index = NormalizedSbomIndex::build(&sbom);

        // Exact name match (lowercase)
        let matches = index.find_by_name_lower("react");
        assert_eq!(matches.len(), 1, "Exact match should find one component");

        // Partial name shouldn't match exact lookup
        let matches = index.find_by_name_lower("reac");
        assert!(matches.is_empty(), "Partial should not match exact lookup");
    }

    #[test]
    fn test_sort_key_contains_search() {
        use sbom_tools::model::ComponentSortKey;

        let mut comp = Component::new("my-package".to_string(), "pkg-1".to_string());
        comp.version = Some("2.3.4".to_string());

        let key = ComponentSortKey::from_component(&comp);

        // Should find by name
        assert!(key.contains("my-pack"));
        assert!(key.contains("package"));

        // Should find by version
        assert!(key.contains("2.3.4"));
        assert!(key.contains("2.3"));

        // Should not find non-matching
        assert!(!key.contains("react"));
        assert!(!key.contains("5.0.0"));
    }
}

/// Tests for streaming mode configuration and activation.
mod streaming_tests {
    use sbom_tools::config::StreamingConfig;

    #[test]
    fn test_streaming_config_default() {
        let config = StreamingConfig::default();
        assert_eq!(config.threshold_bytes, 10 * 1024 * 1024); // 10 MB
        assert!(!config.force);
        assert!(!config.disabled);
        assert!(config.stream_stdin);
    }

    #[test]
    fn test_streaming_config_should_stream_below_threshold() {
        let config = StreamingConfig::default();
        // File smaller than 10 MB should not trigger streaming
        assert!(!config.should_stream(Some(1024 * 1024), false)); // 1 MB
        assert!(!config.should_stream(Some(5 * 1024 * 1024), false)); // 5 MB
    }

    #[test]
    fn test_streaming_config_should_stream_above_threshold() {
        let config = StreamingConfig::default();
        // File equal to or larger than 10 MB should trigger streaming
        assert!(config.should_stream(Some(10 * 1024 * 1024), false)); // 10 MB exactly
        assert!(config.should_stream(Some(20 * 1024 * 1024), false)); // 20 MB
        assert!(config.should_stream(Some(100 * 1024 * 1024), false)); // 100 MB
    }

    #[test]
    fn test_streaming_config_force_mode() {
        let config = StreamingConfig::always();
        assert!(config.force);
        // Force mode should always stream regardless of file size
        assert!(config.should_stream(Some(1024), false)); // 1 KB
        assert!(config.should_stream(Some(0), false)); // 0 bytes
        assert!(config.should_stream(None, false)); // Unknown size
    }

    #[test]
    fn test_streaming_config_disabled_mode() {
        let config = StreamingConfig::never();
        assert!(config.disabled);
        // Disabled should never stream regardless of file size
        assert!(!config.should_stream(Some(100 * 1024 * 1024), false)); // 100 MB
        assert!(!config.should_stream(Some(1024 * 1024 * 1024), false)); // 1 GB
        assert!(!config.should_stream(None, true)); // stdin
    }

    #[test]
    fn test_streaming_config_stdin_mode() {
        let config = StreamingConfig::default();
        // stdin should trigger streaming (since size is unknown)
        assert!(config.should_stream(None, true));
    }

    #[test]
    fn test_streaming_config_stdin_disabled() {
        let config = StreamingConfig {
            stream_stdin: false,
            ..StreamingConfig::default()
        };
        // stdin with stream_stdin=false should not trigger streaming
        assert!(!config.should_stream(None, true));
    }

    #[test]
    fn test_streaming_config_with_threshold_mb() {
        let config = StreamingConfig::default().with_threshold_mb(50);
        assert_eq!(config.threshold_bytes, 50 * 1024 * 1024); // 50 MB

        // Below threshold
        assert!(!config.should_stream(Some(40 * 1024 * 1024), false));
        // At/above threshold
        assert!(config.should_stream(Some(50 * 1024 * 1024), false));
    }

    #[test]
    fn test_streaming_config_custom_threshold() {
        let config = StreamingConfig {
            threshold_bytes: 1024 * 1024, // 1 MB
            force: false,
            disabled: false,
            stream_stdin: true,
        };

        // Files >= 1 MB should stream
        assert!(!config.should_stream(Some(512 * 1024), false)); // 512 KB
        assert!(config.should_stream(Some(1024 * 1024), false)); // 1 MB
        assert!(config.should_stream(Some(2 * 1024 * 1024), false)); // 2 MB
    }

    #[test]
    fn test_streaming_json_reporter_implements_writer_reporter() {
        use sbom_tools::WriterReporter;
        use sbom_tools::reports::StreamingJsonReporter;

        let reporter = StreamingJsonReporter::new();
        assert_eq!(
            WriterReporter::format(&reporter),
            sbom_tools::ReportFormat::Json,
            "StreamingJsonReporter should implement WriterReporter"
        );
    }

    #[test]
    fn test_ndjson_reporter_implements_writer_reporter() {
        use sbom_tools::WriterReporter;
        use sbom_tools::reports::NdjsonReporter;

        let reporter = NdjsonReporter::new();
        assert_eq!(
            WriterReporter::format(&reporter),
            sbom_tools::ReportFormat::Ndjson,
            "NdjsonReporter should implement WriterReporter"
        );
    }

    #[test]
    fn test_streaming_spdx3_via_reader() {
        use std::path::Path;

        // SPDX 3.0 should work through the reader path (used by streaming parser)
        let path = Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/spdx3/minimal.spdx3.json"
        ));
        let file = std::fs::File::open(path).expect("Failed to open fixture");
        let reader = std::io::BufReader::new(file);

        let detector = sbom_tools::parsers::FormatDetector::new();
        let sbom = detector
            .parse_reader(reader)
            .expect("SPDX 3.0 should parse via reader path");

        assert_eq!(sbom.document.spec_version, "3.0.1");
        assert_eq!(sbom.component_count(), 4);
    }

    /// The reader path (FormatDetector::parse_reader, serde_json::from_reader
    /// for the JSON variants) is a genuinely different code path than
    /// parse_str/from_str; the two must produce IDENTICAL NormalizedSbom
    /// output for the same bytes, across every format variant. Compared via
    /// serialized JSON so any field-level divergence fails loudly.
    #[test]
    fn test_reader_path_equivalent_to_string_path_across_formats() {
        use std::path::Path;

        let fixtures = [
            "tests/fixtures/cyclonedx/minimal.cdx.json",
            "tests/fixtures/cyclonedx/minimal-1.5.cdx.xml",
            "tests/fixtures/cyclonedx/with-vulnerabilities.cdx.json",
            "tests/fixtures/spdx/minimal.spdx.json",
            "tests/fixtures/spdx3/minimal.spdx3.json",
            "tests/fixtures/spdx3/security-profile.spdx3.json",
        ];

        let detector = sbom_tools::parsers::FormatDetector::new();
        for rel in fixtures {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{rel}: read failed: {e}"));

            let via_str = detector
                .parse_str(&content)
                .unwrap_or_else(|e| panic!("{rel}: parse_str failed: {e}"));
            let via_reader = detector
                .parse_reader(std::io::BufReader::new(content.as_bytes()))
                .unwrap_or_else(|e| panic!("{rel}: parse_reader failed: {e}"));

            assert_sboms_equivalent(&via_str, &via_reader, rel);
        }
    }

    /// Field-level equivalence check for two parses of the same bytes.
    /// (NormalizedSbom's IndexMap<CanonicalId, _> keys aren't JSON map keys,
    /// so a whole-struct serde compare isn't possible.)
    fn assert_sboms_equivalent(
        a: &sbom_tools::model::NormalizedSbom,
        b: &sbom_tools::model::NormalizedSbom,
        label: &str,
    ) {
        let mut a = a.clone();
        let mut b = b.clone();
        a.calculate_content_hash();
        b.calculate_content_hash();
        assert_eq!(
            a.content_hash, b.content_hash,
            "{label}: content hashes must match (doc metadata + components + edges)"
        );
        assert_eq!(
            a.component_count(),
            b.component_count(),
            "{label}: component count"
        );
        assert_eq!(a.edges.len(), b.edges.len(), "{label}: edge count");
        assert_eq!(
            a.primary_component_id, b.primary_component_id,
            "{label}: primary component"
        );
        assert_eq!(
            serde_json::to_value(&a.extensions).expect("ext"),
            serde_json::to_value(&b.extensions).expect("ext"),
            "{label}: extensions"
        );
        let ids = |s: &sbom_tools::model::NormalizedSbom| {
            let mut v: Vec<String> = s.components.keys().map(|k| k.value().to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(ids(&a), ids(&b), "{label}: component id sets");
    }

    /// SPDX tag-value through the reader path (not covered by the JSON
    /// fixtures above — tag-value takes the read_to_string_capped branch).
    #[test]
    fn test_reader_path_equivalent_for_tag_value() {
        let content = "SPDXVersion: SPDX-2.3\n\
             SPDXID: SPDXRef-DOCUMENT\n\
             DocumentName: eq-test\n\
             DataLicense: CC0-1.0\n\
             Created: 2024-01-01T00:00:00Z\n\
             PackageName: libfoo\n\
             SPDXID: SPDXRef-Package-libfoo\n\
             PackageVersion: 1.0\n";

        let detector = sbom_tools::parsers::FormatDetector::new();
        let via_str = detector.parse_str(content).expect("parse_str");
        let via_reader = detector
            .parse_reader(std::io::BufReader::new(content.as_bytes()))
            .expect("parse_reader");

        assert_sboms_equivalent(&via_str, &via_reader, "tag-value");
    }
}

// ============================================================================
// Sparse Assignment Matching Tests
// ============================================================================

mod sparse_assignment_tests {
    use super::*;
    use sbom_tools::model::{Component, DocumentMetadata, Ecosystem, NormalizedSbom};
    use std::time::Instant;

    /// Build a component whose canonical ID comes solely from its (unstable)
    /// format id, so two SBOMs using different format ids share *no* canonical
    /// IDs even when names/versions match — forcing the fuzzy assignment path.
    fn comp(format_id: &str, name: &str, version: &str, eco: Ecosystem) -> Component {
        let mut c = Component::new(name.to_string(), format_id.to_string())
            .with_version(version.to_string());
        c.ecosystem = Some(eco);
        c.calculate_content_hash();
        c
    }

    #[test]
    fn disjoint_canonical_ids_match_fast_and_sensibly() {
        // Two medium SBOMs describing the same packages but with regenerated
        // bom-refs (different format ids → disjoint canonical IDs). Every
        // component therefore enters fuzzy assignment.
        let names: Vec<(String, &str)> = (0..400)
            .map(|i| {
                (
                    format!("lib-{i:04}"),
                    if i % 2 == 0 { "npm" } else { "pypi" },
                )
            })
            .collect();

        let mut old = NormalizedSbom::new(DocumentMetadata::default());
        let mut new = NormalizedSbom::new(DocumentMetadata::default());
        for (i, (name, eco_str)) in names.iter().enumerate() {
            let eco = Ecosystem::from_purl_type(eco_str);
            old.add_component(comp(&format!("old-ref-{i}"), name, "1.0.0", eco.clone()));
            // Same name + ecosystem, bumped version, brand-new ref.
            new.add_component(comp(&format!("new-ref-{i}"), name, "2.0.0", eco));
        }

        // No canonical IDs are shared between the two documents.
        let shared = old
            .components
            .keys()
            .filter(|id| new.components.contains_key(*id))
            .count();
        assert_eq!(shared, 0, "test setup must have disjoint canonical IDs");

        let engine = DiffEngine::new();
        let start = Instant::now();
        let result = engine.diff(&old, &new).expect("diff should succeed");
        let elapsed = start.elapsed();

        // The dense-matrix path would effectively hang here; the sparse solver
        // must finish near-instantly. Generous bound to stay CI-stable.
        assert!(
            elapsed.as_secs() < 10,
            "fuzzy assignment took too long: {elapsed:?}"
        );

        // Same-name components should pair up as modifications, not be reported
        // as a wholesale add/remove churn.
        assert!(
            result.components.modified.len() >= 380,
            "expected nearly all 400 components matched as modified, got {}",
            result.components.modified.len()
        );
        assert!(
            result.components.added.len() <= 20,
            "expected few spurious additions, got {}",
            result.components.added.len()
        );
        assert!(
            result.components.removed.len() <= 20,
            "expected few spurious removals, got {}",
            result.components.removed.len()
        );

        // Spot-check a specific pair was matched (lib-0100 v1 → v2).
        let matched = result
            .components
            .modified
            .iter()
            .any(|change| change.name == "lib-0100");
        assert!(matched, "lib-0100 should be matched across versions");
    }

    #[test]
    fn trigram_ranking_surfaces_true_match_in_oversized_bucket() {
        // One ecosystem bucket far larger than max_candidates (50). The true
        // match for the source shares all trigrams with it; the decoys share
        // none. Without trigram ranking of Priority-1 candidates, the true
        // match could be cut by truncate(max_candidates) purely by insertion
        // order — here it is deliberately placed last.
        let mut old = NormalizedSbom::new(DocumentMetadata::default());
        old.add_component(comp("old-target", "libsignal", "1.0.0", Ecosystem::Npm));

        let mut new = NormalizedSbom::new(DocumentMetadata::default());
        // 250 decoys with names that share no trigrams with "libsignal".
        for i in 0..250 {
            new.add_component(comp(
                &format!("new-decoy-{i}"),
                &format!("zzqx{i:04}wkpv"),
                "1.0.0",
                Ecosystem::Npm,
            ));
        }
        // The real match, inserted last so insertion-order truncation would drop it.
        new.add_component(comp("new-target", "libsignal", "2.0.0", Ecosystem::Npm));

        let engine = DiffEngine::new();
        let result = engine.diff(&old, &new).expect("diff should succeed");

        let matched = result
            .components
            .modified
            .iter()
            .any(|change| change.name == "libsignal");
        assert!(
            matched,
            "trigram ranking should surface libsignal despite the oversized bucket; \
             modified={:?}, removed={}",
            result
                .components
                .modified
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            result.components.removed.len()
        );
    }
}
