//! Regression pins for the third-party AI-BOM corpus in `tests/fixtures/aibom/`.
//!
//! These documents were produced by other vendors' generators (see the README
//! there for provenance) and are kept verbatim. The assertions below record
//! how sbom-tools reads them *today*, so a parser or scoring change that
//! shifts the result is a deliberate decision rather than silent drift.
//! `scripts/test-aibom.sh` runs the same corpus through the CLI.

use sbom_tools::model::{ComponentType, DependencyType, NormalizedSbom};
use sbom_tools::quality::{QualityScorer, ScoringProfile};

fn corpus(name: &str) -> NormalizedSbom {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/aibom")
        .join(name);
    sbom_tools::parse_sbom(&path).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

fn check_passed(sbom: &NormalizedSbom, id: &str) -> bool {
    let report = QualityScorer::new(ScoringProfile::AiReadiness).score(sbom);
    let metrics = report
        .ai_readiness_metrics
        .as_ref()
        .expect("AI readiness metrics");
    assert_eq!(
        metrics.ml_component_count, 1,
        "exactly one model per corpus document"
    );
    metrics
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("check {id} missing"))
        .passed
}

/// Manifest `aibom-gen` nests weight files and datasets under the model as
/// sub-components. The parser must flatten them into the inventory and keep
/// the containment edges.
#[test]
fn manifest_corpus_nested_components_are_flattened_with_containment() {
    for (name, total, nested_data) in [
        ("Llama-3.2-1B-Instruct.cdx.json", 36, 21),
        ("Qwen2.5-7B-Instruct.cdx.json", 59, 45),
    ] {
        let sbom = corpus(name);
        assert_eq!(
            sbom.component_count(),
            total,
            "{name}: flattened component count"
        );

        let models: Vec<_> = sbom
            .components
            .values()
            .filter(|c| c.component_type == ComponentType::MachineLearningModel)
            .collect();
        assert_eq!(models.len(), 1, "{name}: one machine-learning-model");
        let model = models[0];

        let contained: Vec<_> = sbom
            .get_dependencies(&model.canonical_id)
            .into_iter()
            .filter(|e| e.relationship == DependencyType::Contains)
            .filter_map(|e| sbom.components.get(&e.to))
            .collect();
        assert!(
            !contained.is_empty(),
            "{name}: nested sub-components must be parented to the model"
        );
        let data_children = contained
            .iter()
            .filter(|c| c.component_type == ComponentType::Data)
            .count();
        assert_eq!(
            data_children, nested_data,
            "{name}: nested `type: data` children"
        );
    }
}

/// The corpus datasets are bare `type: data` children with properties only
/// (no `data[]` block), which is not dataset evidence under the shared AI
/// scope. AI-003 therefore fails for both documents by policy, even though
/// Llama declares 21 datasets that way. Flip this assertion only with a
/// deliberate change to `ai_shared::declares_training_datasets`.
#[test]
fn manifest_corpus_bare_nested_datasets_do_not_satisfy_ai_003() {
    for name in [
        "Llama-3.2-1B-Instruct.cdx.json",
        "Qwen2.5-7B-Instruct.cdx.json",
    ] {
        let sbom = corpus(name);
        assert!(
            sbom.components.values().all(|c| c.dataset.is_none()),
            "{name}: corpus datasets carry no `data[]` evidence (fixture drift?)"
        );
        assert!(
            !check_passed(&sbom, "AI-003"),
            "{name}: AI-003 must not pass on bare nested data components"
        );
    }
}

/// What the corpus *does* satisfy today: the model-card external reference
/// (AI-001) and the declared architecture (AI-002) are read from both files.
#[test]
fn manifest_corpus_model_card_and_architecture_are_read() {
    for name in [
        "Llama-3.2-1B-Instruct.cdx.json",
        "Qwen2.5-7B-Instruct.cdx.json",
    ] {
        let sbom = corpus(name);
        assert!(
            check_passed(&sbom, "AI-001"),
            "{name}: model card reference"
        );
        assert!(
            check_passed(&sbom, "AI-002"),
            "{name}: architecture declared"
        );
    }
}

/// Multi-model CycloneDX AI-BOM: partial coverage produces intermediate AI
/// readiness scores, per-model pass fractions, and accurate EU AI Act / BSI AI
/// evaluation.
#[test]
fn multi_model_cyclonedx_aibom_scores_partial_pass_rates_and_compliance() {
    use crate::clock::checker;
    use sbom_tools::model::BomProfile;
    use sbom_tools::quality::ComplianceLevel;

    let json = r#"{
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "version": 1,
      "metadata": {
        "component": { "type": "application", "name": "multi-model-app", "version": "1.0.0" }
      },
      "components": [
        {
          "type": "machine-learning-model",
          "bom-ref": "model-complete",
          "name": "complete-model",
          "version": "1.0.0",
          "hashes": [{ "alg": "SHA-256", "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }],
          "externalReferences": [
            { "type": "model-card", "url": "https://example.test/cards/complete" },
            { "type": "advisories", "url": "https://example.test/advisories/complete" }
          ],
          "modelCard": {
            "modelParameters": {
              "approach": { "type": "supervised" },
              "task": "nlp",
              "architectureFamily": "transformer",
              "datasets": [{ "ref": "ds-train" }]
            },
            "quantitativeAnalysis": {
              "performanceMetrics": [{ "type": "accuracy", "value": "0.95" }]
            },
            "considerations": {
              "useCases": ["classification"],
              "technicalLimitations": ["English only"],
              "fairnessAssessments": [{ "groupAtRisk": "none identified" }],
              "ethicalConsiderations": [{ "name": "privacy reviewed" }],
              "environmentalConsiderations": {
                "energyConsumptions": [{
                  "activity": "training",
                  "activityEnergyCost": { "value": 12.0, "unit": "kWh" }
                }]
              }
            }
          }
        },
        {
          "type": "machine-learning-model",
          "bom-ref": "model-partial",
          "name": "partial-model",
          "version": "1.0.0",
          "modelCard": {
            "modelParameters": {
              "architectureFamily": "cnn"
            }
          }
        },
        {
          "type": "data",
          "bom-ref": "ds-train",
          "name": "training-corpus",
          "version": "1.0.0",
          "data": [{ "type": "dataset", "classification": "public" }]
        }
      ]
    }"#;

    let sbom = sbom_tools::parsers::parse_sbom_str(json).expect("parse multi-model cdx");
    assert_eq!(BomProfile::detect(&sbom), BomProfile::AiBom);

    let report = QualityScorer::new(ScoringProfile::AiReadiness).score(&sbom);
    let metrics = report.ai_readiness_metrics.as_ref().expect("ai metrics");
    assert_eq!(metrics.ml_component_count, 2);
    assert_eq!(metrics.components_fully_documented, 1);
    assert!(
        report.overall_score > 45.0 && report.overall_score < 65.0,
        "partial multi-model score should sit near mid-50s, got {}",
        report.overall_score
    );

    let ai002 = metrics
        .checks
        .iter()
        .find(|c| c.id == "AI-002")
        .expect("AI-002");
    assert!(ai002.passed, "both models declare architecture");
    assert_eq!(ai002.pass_fraction(), Some((2, 2)));

    let ai005 = metrics
        .checks
        .iter()
        .find(|c| c.id == "AI-005")
        .expect("AI-005");
    assert!(!ai005.passed, "only 1 of 2 models has fairness");
    assert_eq!(ai005.pass_fraction(), Some((1, 2)));
    assert!((ai005.pass_rate_pct() - 50.0).abs() < 1e-4);

    let eu = checker(ComplianceLevel::EuAiAct).check(&sbom);
    assert!(eu.is_applicable());
    let bsi = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
    assert!(bsi.is_applicable());
}

/// CycloneDX XML `<modelCard>` + `<data>` parses into typed `MlModelInfo` and
/// `DatasetInfo`, triggers `BomProfile::AiBom`, and scores AI readiness cleanly.
#[test]
fn cyclonedx_xml_model_card_and_dataset_parse_and_score() {
    use sbom_tools::model::BomProfile;

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
  <metadata>
    <component type="application" bom-ref="app-1">
      <name>xml-ai-app</name>
      <version>1.0.0</version>
    </component>
  </metadata>
  <components>
    <component type="machine-learning-model" bom-ref="xml-model">
      <name>xml-classifier</name>
      <version>1.0.0</version>
      <hashes>
        <hash alg="SHA-256">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</hash>
      </hashes>
      <externalReferences>
        <reference type="model-card"><url>https://example.test/xml-card</url></reference>
      </externalReferences>
      <modelCard>
        <modelParameters>
          <approach><type>supervised</type></approach>
          <task>nlp</task>
          <architectureFamily>transformer</architectureFamily>
          <modelArchitecture>bert-base</modelArchitecture>
          <datasets>
            <ref>xml-ds</ref>
          </datasets>
        </modelParameters>
        <quantitativeAnalysis>
          <performanceMetrics>
            <performanceMetric>
              <type>accuracy</type>
              <value>0.93</value>
            </performanceMetric>
          </performanceMetrics>
        </quantitativeAnalysis>
        <considerations>
          <useCases><useCase>Support triage</useCase></useCases>
          <technicalLimitations><technicalLimitation>English text only</technicalLimitation></technicalLimitations>
        </considerations>
      </modelCard>
    </component>
    <component type="data" bom-ref="xml-ds">
      <name>tickets-corpus</name>
      <version>2026.1</version>
      <data>
        <type>dataset</type>
        <classification>public</classification>
      </data>
    </component>
  </components>
</bom>"#;

    let sbom = sbom_tools::parsers::parse_sbom_str(xml).expect("parse CycloneDX XML AI-BOM");
    assert_eq!(BomProfile::detect(&sbom), BomProfile::AiBom);

    let model = sbom
        .components
        .values()
        .find(|c| c.component_type == ComponentType::MachineLearningModel)
        .expect("XML ML model");
    let ml = model.ml_model.as_deref().expect("XML modelCard parsed");
    assert_eq!(ml.architecture_family.as_deref(), Some("transformer"));
    assert_eq!(
        ml.model_card_url.as_deref(),
        Some("https://example.test/xml-card")
    );
    assert_eq!(ml.performance_metrics.len(), 1);

    let ds = sbom
        .components
        .values()
        .find(|c| c.component_type == ComponentType::Data)
        .expect("XML dataset");
    assert_eq!(
        ds.dataset
            .as_ref()
            .and_then(|d| d.confidentiality_level.as_deref()),
        Some("public"),
        "XML <data><classification> must populate DatasetInfo.confidentiality_level"
    );

    assert!(check_passed(&sbom, "AI-001"));
    assert!(check_passed(&sbom, "AI-002"));
    assert!(check_passed(&sbom, "AI-003"));
    assert!(check_passed(&sbom, "AI-004"));
    assert!(check_passed(&sbom, "AI-010"));
}

/// Sparse SPDX 3.0 AI-BOM: `ai_useSensitivePersonalInformation: "no"` must not
/// create a synthetic ethical consideration, `TRAINED_ON` emits `TrainedOn`
/// without falsely satisfying runtime-link checks, and compliance evaluates cleanly.
#[test]
fn sparse_spdx3_aibom_parses_detects_and_evaluates_cleanly() {
    use crate::clock::checker;
    use sbom_tools::model::BomProfile;
    use sbom_tools::quality::ComplianceLevel;

    let jsonld = r#"{
      "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
      "@graph": [
        {
          "type": "SpdxDocument",
          "spdxId": "urn:spdx:doc-sparse-ai",
          "name": "sparse-spdx3-aibom",
          "creationInfo": {
            "specVersion": "3.0.1",
            "created": "2026-01-01T00:00:00Z"
          }
        },
        {
          "type": "ai_AIPackage",
          "spdxId": "urn:spdx:model-sparse",
          "name": "sparse-llm",
          "software_packageVersion": "0.1.0",
          "ai_typeOfModel": ["transformer"],
          "ai_useSensitivePersonalInformation": "no"
        },
        {
          "type": "dataset_DatasetPackage",
          "spdxId": "urn:spdx:dataset-sparse",
          "name": "open-corpus",
          "software_packageVersion": "1.0.0",
          "dataset_confidentialityLevel": "clear"
        },
        {
          "type": "Relationship",
          "spdxId": "urn:spdx:rel-trained",
          "relationshipType": "trainedOn",
          "from": "urn:spdx:model-sparse",
          "to": ["urn:spdx:dataset-sparse"]
        }
      ]
    }"#;

    let sbom = sbom_tools::parsers::parse_sbom_str(jsonld).expect("parse sparse SPDX 3.0 AI-BOM");
    assert_eq!(BomProfile::detect(&sbom), BomProfile::AiBom);

    let model = sbom
        .components
        .values()
        .find(|c| c.component_type == ComponentType::MachineLearningModel)
        .expect("SPDX 3.0 AI model");
    let ml = model.ml_model.as_deref().expect("ml_model metadata");
    assert!(
        ml.ethical_considerations.is_empty(),
        "ai_useSensitivePersonalInformation: 'no' must not fabricate ethical considerations"
    );
    assert!(
        sbom.edges
            .iter()
            .any(|e| matches!(&e.relationship, DependencyType::Other(s) if s == "trained-on")),
        "trainedOn relationship must emit DependencyType::Other(\"trained-on\")"
    );

    assert!(!check_passed(&sbom, "AI-009"));
    assert!(check_passed(&sbom, "AI-002"));

    let bsi = checker(ComplianceLevel::BsiSbomForAi).check(&sbom);
    assert!(bsi.is_applicable());
    assert!(
        bsi.violations
            .iter()
            .any(|v| v.rule_id == "SBOM-BSIAI-INFRA-RUNTIME"),
        "training-only edge must not satisfy SBOM-BSIAI-INFRA-RUNTIME"
    );
}
