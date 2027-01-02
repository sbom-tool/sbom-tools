//! The `CycloneDX` JSON structures, as they are written in a document, and the
//! deserializers for the fields that come in more than one form.
//!
//! XML documents end up here too: see `wire_xml`. Nothing in this module knows
//! the normalized model.

use serde::Deserialize;

// CycloneDX JSON structures for deserialization
// Many fields are parsed but not fully utilized yet

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CycloneDxBom {
    #[serde(alias = "bomFormat")]
    pub(super) bom_format: Option<String>,
    pub(super) spec_version: String,
    pub(super) serial_number: Option<String>,
    pub(super) version: Option<u32>,
    pub(super) metadata: Option<CdxMetadata>,
    pub(super) components: Option<Vec<CdxComponent>>,
    /// Services (SaaSBOM, 1.4+) — inventory alongside components
    pub(super) services: Option<Vec<CdxService>>,
    pub(super) dependencies: Option<Vec<CdxDependency>>,
    pub(super) vulnerabilities: Option<Vec<CdxVulnerability>>,
    pub(super) compositions: Option<Vec<CdxComposition>>,
    pub(super) signature: Option<serde_json::Value>,
    /// Data provenance citations (1.7+)
    pub(super) citations: Option<Vec<CdxCitation>>,
    /// CDXA attestation declarations (1.6+)
    pub(super) declarations: Option<CdxDeclarations>,
    /// Reusable definitions (1.6+) — carries the `standards` encodings that
    /// CDXA attestations map their requirements into
    pub(super) definitions: Option<CdxDefinitions>,
}

/// CycloneDX composition entry (1.4+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxComposition {
    /// Aggregate completeness: complete, incomplete, incomplete_first_party_only,
    /// incomplete_third_party_only, unknown, not_specified
    pub(super) aggregate: Option<String>,
    /// References to components included in this composition
    pub(super) assemblies: Option<Vec<String>>,
}

/// CycloneDX citation for data provenance (1.7+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxCitation {
    /// BOM reference
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    /// JSON Pointers (RFC 6901) identifying attributed BOM fields
    pub(super) pointers: Option<Vec<String>>,
    /// Path expressions (JSONPath/XPath) identifying attributed BOM fields
    pub(super) expressions: Option<Vec<String>>,
    /// When the attribution was made
    pub(super) timestamp: Option<String>,
    /// Reference to the entity that supplied the data
    pub(super) attributed_to: Option<String>,
    /// Reference to a formulation/workflow/task that generated the data
    pub(super) process: Option<String>,
    /// Freeform description
    pub(super) note: Option<String>,
}

/// CycloneDX distribution constraints (1.7+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxDistributionConstraints {
    /// Traffic Light Protocol classification
    pub(super) tlp: Option<String>,
}

// ---------------------------------------------------------------------------
// CDXA (CycloneDX 1.6 Attestations): raw `declarations` / `definitions`
// deserialization structures, coded from the frozen 1.6 schema tag
// (https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json).
//
// Verification scope (phase 1): STRUCTURAL ONLY. JSF signature slots are
// captured as raw JSON so their presence and named signatory (algorithm,
// keyId, signer count) can be recorded — the signatures are NEVER
// cryptographically verified, and the normalized model caps the reported
// evidence level at `EvidenceLevel::SignaturePresent`.
// ---------------------------------------------------------------------------

/// Root `declarations` object (1.6+, `additionalProperties: false` in the
/// schema; unknown keys are ignored here per the parser's tolerance
/// conventions).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDeclarations {
    pub(super) assessors: Option<Vec<CdxAssessor>>,
    pub(super) attestations: Option<Vec<CdxAttestation>>,
    pub(super) claims: Option<Vec<CdxClaim>>,
    pub(super) evidence: Option<Vec<CdxDeclEvidence>>,
    pub(super) targets: Option<CdxDeclTargets>,
    pub(super) affirmation: Option<CdxAffirmation>,
    pub(super) signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAssessor {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) third_party: Option<bool>,
    pub(super) organization: Option<CdxOrgEntity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAttestation {
    pub(super) summary: Option<String>,
    /// refLink into `declarations.assessors[]`
    pub(super) assessor: Option<String>,
    pub(super) map: Option<Vec<CdxAttestationMap>>,
    pub(super) signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAttestationMap {
    /// refLink to the requirement being attested to
    pub(super) requirement: Option<String>,
    pub(super) claims: Option<Vec<String>>,
    pub(super) counter_claims: Option<Vec<String>>,
    pub(super) conformance: Option<CdxConformance>,
    pub(super) confidence: Option<CdxConfidence>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxConformance {
    /// `0..=1`, where 1 is 100% conformance
    pub(super) score: Option<f64>,
    pub(super) rationale: Option<String>,
    pub(super) mitigation_strategies: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxConfidence {
    /// `0..=1`, where 1 is 100% confidence
    pub(super) score: Option<f64>,
    pub(super) rationale: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxClaim {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    /// refLink to the claim's target
    pub(super) target: Option<String>,
    pub(super) predicate: Option<String>,
    pub(super) mitigation_strategies: Option<Vec<String>>,
    pub(super) reasoning: Option<String>,
    pub(super) evidence: Option<Vec<String>>,
    pub(super) counter_evidence: Option<Vec<String>>,
    pub(super) external_references: Option<Vec<CdxExternalReference>>,
    pub(super) signature: Option<serde_json::Value>,
}

/// `declarations.evidence[]` entry (distinct from component `evidence`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDeclEvidence {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) property_name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) data: Option<Vec<CdxEvidenceData>>,
    pub(super) created: Option<String>,
    pub(super) expires: Option<String>,
    pub(super) author: Option<CdxOrgContact>,
    pub(super) reviewer: Option<CdxOrgContact>,
    pub(super) signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEvidenceData {
    pub(super) name: Option<String>,
    pub(super) contents: Option<CdxEvidenceDataContents>,
    pub(super) classification: Option<String>,
    pub(super) sensitive_data: Option<Vec<String>>,
    /// dataGovernance block — normalized to a presence bit in phase 1
    pub(super) governance: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEvidenceDataContents {
    /// Inline attachment — normalized to a presence bit in phase 1
    pub(super) attachment: Option<serde_json::Value>,
    pub(super) url: Option<String>,
}

/// Tolerant identity subset of the `declarations.targets` entries. The
/// schema types them as full organizationalEntity / component / service
/// objects; only bom-ref (for claim-target resolution) and name are
/// normalized — the entries are claim targets, not BOM inventory.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxTargetEntry {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDeclTargets {
    pub(super) organizations: Option<Vec<CdxTargetEntry>>,
    pub(super) components: Option<Vec<CdxTargetEntry>>,
    pub(super) services: Option<Vec<CdxTargetEntry>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAffirmation {
    pub(super) statement: Option<String>,
    pub(super) signatories: Option<Vec<CdxSignatory>>,
    pub(super) signature: Option<serde_json::Value>,
}

/// Affirmation signatory. The schema's `oneOf` (signature XOR
/// externalReference+organization) is not enforced at parse time — the
/// normalized model records completeness via
/// `AffirmationSignatory::has_complete_identity` so rules can flag it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxSignatory {
    pub(super) name: Option<String>,
    pub(super) role: Option<String>,
    pub(super) signature: Option<serde_json::Value>,
    pub(super) organization: Option<CdxOrgEntity>,
    pub(super) external_reference: Option<CdxExternalReference>,
}

/// Root `definitions` object (1.6+).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDefinitions {
    pub(super) standards: Option<Vec<CdxStandard>>,
}

/// `definitions.standards[]` entry. `levels` and requirement `properties`
/// are not normalized in phase 1.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxStandard {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
    pub(super) description: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) requirements: Option<Vec<CdxRequirementDef>>,
    pub(super) signature: Option<serde_json::Value>,
}

/// `definitions.standards[].requirements[]` entry. Per the frozen 1.6
/// schema: `text` is a plain string and `descriptions` is a PLURAL array of
/// supplemental strings.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxRequirementDef {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) identifier: Option<String>,
    pub(super) title: Option<String>,
    pub(super) text: Option<String>,
    pub(super) descriptions: Option<Vec<String>>,
    pub(super) open_cre: Option<Vec<String>>,
    pub(super) parent: Option<String>,
    pub(super) external_references: Option<Vec<CdxExternalReference>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxMetadata {
    pub(super) timestamp: Option<String>,
    /// Tools field - can be either array (1.4/1.5) or object with components (1.6)
    #[serde(default, deserialize_with = "deserialize_tools")]
    pub(super) tools: Option<Vec<CdxTool>>,
    /// Authors field (1.6+)
    pub(super) authors: Option<Vec<CdxAuthor>>,
    /// Organization that created the BOM (1.5+). BSI TR-03183-2 v2.1.0
    /// Table 8 maps the required "Creator of the SBOM" to this field.
    pub(super) manufacturer: Option<CdxOrgEntity>,
    /// Deprecated pre-1.6 spelling: manufacturer of the described component,
    /// historically also used for the BOM creator. Accepted as a fallback.
    pub(super) manufacture: Option<CdxOrgEntity>,
    /// Organization that supplied the described component (1.2+).
    pub(super) supplier: Option<CdxOrgEntity>,
    pub(super) component: Option<CdxComponent>,
    /// Lifecycles field (1.5+) - contains phases like end-of-support dates
    pub(super) lifecycles: Option<Vec<CdxLifecycle>>,
    /// Distribution constraints (1.7+) with TLP classification
    pub(super) distribution_constraints: Option<CdxDistributionConstraints>,
}

/// `CycloneDX` organizational entity (`metadata.manufacturer`, the
/// deprecated `metadata.manufacture`, `metadata.supplier`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxOrgEntity {
    pub(super) name: Option<String>,
    pub(super) url: Option<Vec<String>>,
    pub(super) contact: Option<Vec<CdxOrgContact>>,
}

/// Contact entry of a `CycloneDX` organizational entity.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxOrgContact {
    pub(super) name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) phone: Option<String>,
}

/// `CycloneDX` lifecycle entry (1.5+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxLifecycle {
    /// Lifecycle phase: design, pre-build, build, post-build, operations, discovery, decommission
    pub(super) phase: Option<String>,
    /// Name of the lifecycle phase (for custom phases)
    pub(super) name: Option<String>,
    /// Description of the lifecycle phase
    description: Option<String>,
}

/// `CycloneDX` 1.6 tools object format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxToolsObject {
    components: Option<Vec<CdxToolComponent>>,
    services: Option<Vec<CdxToolService>>,
}

/// Tool component in `CycloneDX` 1.6 format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxToolComponent {
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
}

/// Tool service in `CycloneDX` 1.6 format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxToolService {
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
}

/// Author in `CycloneDX` 1.6 format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxAuthor {
    pub(super) name: Option<String>,
    pub(super) email: Option<String>,
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxTool {
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
}

/// Custom deserializer to handle both `CycloneDX` 1.4/1.5 (array) and 1.6 (object) tool formats
fn deserialize_tools<'de, D>(deserializer: D) -> Result<Option<Vec<CdxTool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct ToolsVisitor;

    impl<'de> Visitor<'de> for ToolsVisitor {
        type Value = Option<Vec<CdxTool>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an array of tools or an object with components/services")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            // CycloneDX 1.4/1.5 format: array of tools
            let mut tools = Vec::new();
            while let Some(tool) = seq.next_element::<CdxTool>()? {
                tools.push(tool);
            }
            Ok(Some(tools))
        }

        fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            // CycloneDX 1.6 format: object with components/services
            let tools_obj: CdxToolsObject =
                serde::Deserialize::deserialize(de::value::MapAccessDeserializer::new(map))?;

            let mut tools = Vec::new();

            // Convert components to tools
            if let Some(components) = tools_obj.components {
                for comp in components {
                    tools.push(CdxTool {
                        name: comp.name,
                        version: comp.version,
                    });
                }
            }

            // Convert services to tools
            if let Some(services) = tools_obj.services {
                for svc in services {
                    tools.push(CdxTool {
                        name: svc.name,
                        version: svc.version,
                    });
                }
            }

            Ok(if tools.is_empty() { None } else { Some(tools) })
        }
    }

    deserializer.deserialize_any(ToolsVisitor)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxComponent {
    #[serde(rename = "type")]
    pub(super) component_type: String,
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) group: Option<String>,
    pub(super) scope: Option<String>,
    pub(super) purl: Option<String>,
    pub(super) cpe: Option<String>,
    /// Software Heritage persistent identifiers (1.6+).
    /// CRA prEN 40000-1-3 `[PRE-7-RQ-07]` names SWHID alongside PURL/CPE.
    #[serde(default)]
    pub(super) swhid: Vec<String>,
    pub(super) description: Option<String>,
    pub(super) author: Option<String>,
    /// CycloneDX 1.6+; deprecates `author`.
    pub(super) authors: Option<Vec<CdxAuthor>>,
    /// CycloneDX 1.6+: the organization that created the component.
    pub(super) manufacturer: Option<CdxSupplier>,
    pub(super) copyright: Option<String>,
    pub(super) licenses: Option<Vec<CdxLicenseChoice>>,
    pub(super) supplier: Option<CdxSupplier>,
    pub(super) hashes: Option<Vec<CdxHash>>,
    pub(super) external_references: Option<Vec<CdxExternalReference>>,
    pub(super) properties: Option<Vec<CdxProperty>>,
    /// Whether this component is external (1.7+)
    #[serde(default)]
    pub(super) is_external: bool,
    /// Package URL Version Range syntax (1.7+, mutually exclusive with version)
    pub(super) version_range: Option<String>,
    /// ML Model metadata (CycloneDX 1.5+)
    #[serde(rename = "modelCard")]
    pub(super) model_card: Option<Box<CdxMlModelCard>>,
    /// Dataset metadata (CycloneDX 1.5+). Per spec `data` is an array of componentData;
    /// a single object is also accepted for non-spec emitters.
    #[serde(
        rename = "data",
        default,
        deserialize_with = "deserialize_component_data"
    )]
    pub(super) data_components: Vec<CdxDataComponent>,
    /// Cryptographic properties (1.6+)
    pub(super) crypto_properties: Option<Box<CdxCryptoProperties>>,
    /// Nested component assemblies (recursive since 1.0). Real inventory:
    /// their bom-refs participate in dependencies and vulnerability affects.
    pub(super) components: Option<Vec<CdxComponent>>,
}

/// CycloneDX service (SaaSBOM, 1.4+). Only `name` is required per the
/// schema; services nest recursively like component assemblies.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxService {
    #[serde(alias = "bom-ref")]
    pub(super) bom_ref: Option<String>,
    pub(super) provider: Option<CdxSupplier>,
    pub(super) group: Option<String>,
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) description: Option<String>,
    pub(super) endpoints: Option<Vec<String>>,
    pub(super) licenses: Option<Vec<CdxLicenseChoice>>,
    pub(super) external_references: Option<Vec<CdxExternalReference>>,
    pub(super) properties: Option<Vec<CdxProperty>>,
    pub(super) services: Option<Vec<CdxService>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxLicenseChoice {
    pub(super) license: Option<CdxLicense>,
    pub(super) expression: Option<String>,
    /// Of an `expression` (CycloneDX 1.6+): `declared` or `concluded`. A
    /// `license` carries its own.
    pub(super) acknowledgement: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxLicense {
    pub(super) id: Option<String>,
    pub(super) name: Option<String>,
    url: Option<String>,
    /// CycloneDX 1.6+: `declared` (what the author states) or `concluded`
    /// (what an analysis found). An attribute in XML.
    #[serde(alias = "@acknowledgement")]
    pub(super) acknowledgement: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxSupplier {
    /// Optional per the schema: organizationalEntity has NO required
    /// fields — a supplier may carry only a URL or contact.
    pub(super) name: Option<String>,
    pub(super) url: Option<Vec<String>>,
    pub(super) contact: Option<Vec<CdxOrgContact>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxHash {
    pub(super) alg: String,
    pub(super) content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxExternalReference {
    #[serde(rename = "type")]
    pub(super) ref_type: String,
    pub(super) url: String,
    pub(super) comment: Option<String>,
    /// Hashes of the referenced content.
    pub(super) hashes: Option<Vec<CdxHash>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxProperty {
    /// Optional: bom-1.6+ requires `name`, but 1.4/1.5 have NO required
    /// list at all — name-less entries must not fail the document (they
    /// are skipped, being unaddressable).
    pub(super) name: Option<String>,
    /// Optional in every schema version.
    pub(super) value: Option<String>,
}

// ML Model and Dataset structures (CycloneDX 1.5+ AI/ML BOM support)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxMlModelCard {
    pub(super) model_parameters: Option<CdxModelParameters>,
    pub(super) considerations: Option<CdxConsiderations>,
    /// Spec: `modelCard.quantitativeAnalysis` (performance metrics, graphics).
    pub(super) quantitative_analysis: Option<CdxQuantitativeAnalysis>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxMlApproach {
    #[serde(rename = "type")]
    pub(super) approach_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxModelParameters {
    pub(super) approach: Option<CdxMlApproach>,
    pub(super) task: Option<String>,
    pub(super) architecture_family: Option<String>,
    /// Spec: `modelArchitecture` is a string (e.g. "ResNet-50").
    pub(super) model_architecture: Option<String>,
    /// Non-spec object form `{ name }`, retained as a fallback only.
    pub(super) architecture: Option<CdxModelArchitecture>,
    #[serde(default)]
    pub(super) datasets: Vec<CdxDatasetChoice>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxModelArchitecture {
    pub(super) name: Option<String>,
}

/// A `modelParameters.datasets` item: the spec data-reference form `{ "ref": ... }`, or an
/// inline dataset (spec `componentData` carrying a `name`, or the non-spec `{ name, purl }`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CdxDatasetChoice {
    Reference {
        #[serde(rename = "ref")]
        reference: String,
    },
    Inline(CdxDatasetInline),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDatasetInline {
    pub(super) name: Option<String>,
    /// Non-spec; spec `componentData` datasets have no purl.
    pub(super) purl: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxConsiderations {
    #[serde(default)]
    pub(super) technical_limitations: Vec<String>,
    pub(super) environmental_considerations: Option<CdxEnvironmentalConsiderations>,
    /// Spec (CDX 1.5+): `considerations.fairnessAssessments` is an array of objects.
    /// The non-spec `fairnessConsiderations` (a string array used by some emitters)
    /// is accepted via alias and coerced into the structured form.
    #[serde(
        rename = "fairnessAssessments",
        alias = "fairnessConsiderations",
        default,
        deserialize_with = "deserialize_fairness"
    )]
    pub(super) fairness_assessments: Vec<CdxFairnessAssessment>,
    /// Spec: `considerations.ethicalConsiderations` is an array of objects
    /// `{ name, mitigationStrategy }`; a bare string is accepted for non-spec emitters.
    #[serde(default)]
    pub(super) ethical_considerations: Vec<CdxEthicalConsideration>,
    /// Spec: `considerations.useCases` is a string array.
    #[serde(default)]
    pub(super) use_cases: Vec<String>,
}

/// One `considerations.fairnessAssessments` entry. Per spec these are objects;
/// a bare string (non-spec `fairnessConsiderations`) is accepted and lands in
/// `group_at_risk` so it is still surfaced.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CdxFairnessAssessment {
    Text(String),
    Structured(CdxFairnessObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxFairnessObj {
    pub(super) group_at_risk: Option<String>,
    pub(super) benefits: Option<String>,
    pub(super) harms: Option<String>,
    pub(super) mitigation_strategy: Option<String>,
}

/// Accept `fairnessAssessments` as either the spec object array or a non-spec string array.
fn deserialize_fairness<'de, D>(deserializer: D) -> Result<Vec<CdxFairnessAssessment>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<CdxFairnessAssessment>>::deserialize(deserializer)?.unwrap_or_default())
}

/// One `considerations.ethicalConsiderations` entry: the spec object
/// `{ name, mitigationStrategy }`, or a bare string for non-spec emitters.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CdxEthicalConsideration {
    Text(String),
    Structured(CdxEthicalObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEthicalObj {
    pub(super) name: Option<String>,
    pub(super) mitigation_strategy: Option<String>,
}

/// `modelCard.quantitativeAnalysis` — performance metrics for the model.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxQuantitativeAnalysis {
    #[serde(default)]
    pub(super) performance_metrics: Vec<CdxPerformanceMetric>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxPerformanceMetric {
    #[serde(rename = "type")]
    pub(super) metric_type: Option<String>,
    /// Spec `value` is a string; a JSON number is also accepted and stringified.
    #[serde(default, deserialize_with = "de_metric_value")]
    pub(super) value: Option<String>,
    pub(super) slice: Option<String>,
}

/// A performance-metric `value` per spec is a string, but numbers appear in the
/// wild; accept both and normalize to the string form.
fn de_metric_value<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<serde_json::Value>::deserialize(deserializer)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(Some(text)),
        Some(serde_json::Value::Number(number)) => Ok(Some(number.to_string())),
        Some(serde_json::Value::Bool(flag)) => Ok(Some(flag.to_string())),
        Some(other) => Ok(Some(other.to_string())),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEnvironmentalConsiderations {
    #[serde(default)]
    pub(super) energy_consumptions: Vec<CdxEnergyConsumption>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEnergyConsumption {
    #[serde(alias = "type")]
    pub(super) activity: Option<String>,
    /// Spec: `activityEnergyCost` is an energyMeasure `{ value, unit }`.
    pub(super) activity_energy_cost: Option<CdxEnergyMeasure>,
    /// Non-spec flat kWh value; fallback only.
    #[serde(rename = "energyKwh", alias = "value")]
    pub(super) energy_kwh: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxEnergyMeasure {
    pub(super) value: f64,
    pub(super) unit: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDataComponent {
    #[serde(rename = "type")]
    pub(super) data_type: Option<String>,
    /// CycloneDX 1.5+ `componentData.classification` (e.g., "public", "confidential", "restricted").
    pub(super) classification: Option<String>,
    /// Spec key is `sensitiveData`; `sensitivityData` accepted for non-spec emitters.
    #[serde(rename = "sensitiveData", alias = "sensitivityData", default)]
    pub(super) sensitivity_data: Vec<String>,
    pub(super) governance: Option<CdxDataGovernance>,
}

/// Accept `component.data` as either the spec array of componentData or a single object.
fn deserialize_component_data<'de, D>(deserializer: D) -> Result<Vec<CdxDataComponent>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<CdxDataComponent>),
        One(CdxDataComponent),
    }

    Ok(match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(OneOrMany::Many(items)) => items,
        Some(OneOrMany::One(item)) => vec![item],
    })
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDataGovernance {
    #[serde(default)]
    pub(super) owners: Vec<CdxGovParty>,
    #[serde(default)]
    pub(super) custodians: Vec<CdxGovParty>,
    #[serde(default)]
    pub(super) stewards: Vec<CdxGovParty>,
}

/// A data-governance responsible party: the spec object `{ organization | contact }`,
/// or a bare string for non-spec emitters.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum CdxGovParty {
    Text(String),
    Structured(CdxGovPartyObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxGovPartyObj {
    pub(super) organization: Option<CdxGovOrganization>,
    pub(super) contact: Option<CdxGovContact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxGovOrganization {
    pub(super) name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxGovContact {
    pub(super) name: Option<String>,
    pub(super) email: Option<String>,
}

// ── CycloneDX Crypto Deserialization Structs (1.6+) ─────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxCryptoProperties {
    pub(super) asset_type: Option<String>,
    pub(super) oid: Option<String>,
    pub(super) algorithm_properties: Option<CdxAlgorithmProperties>,
    pub(super) certificate_properties: Option<CdxCertificateProperties>,
    pub(super) related_crypto_material_properties: Option<CdxRelatedCryptoMaterialProperties>,
    pub(super) protocol_properties: Option<CdxProtocolProperties>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAlgorithmProperties {
    pub(super) primitive: Option<String>,
    pub(super) algorithm_family: Option<String>,
    pub(super) parameter_set_identifier: Option<String>,
    pub(super) mode: Option<String>,
    pub(super) padding: Option<String>,
    pub(super) crypto_functions: Option<Vec<String>>,
    pub(super) execution_environment: Option<String>,
    pub(super) implementation_platform: Option<String>,
    pub(super) certification_level: Option<Vec<String>>,
    pub(super) classical_security_level: Option<u32>,
    pub(super) nist_quantum_security_level: Option<u8>,
    /// CycloneDX 1.7 named curve (`ellipticCurve`).
    pub(super) elliptic_curve: Option<String>,
    /// CycloneDX 1.6 named curve, deprecated in 1.7 in favor of
    /// `ellipticCurve`. A separate field rather than a serde alias: a 1.7
    /// document carrying both keys would otherwise fail as a duplicate.
    pub(super) curve: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxCertificateProperties {
    pub(super) subject_name: Option<String>,
    pub(super) issuer_name: Option<String>,
    pub(super) not_valid_before: Option<String>,
    pub(super) not_valid_after: Option<String>,
    pub(super) signature_algorithm_ref: Option<String>,
    pub(super) subject_public_key_ref: Option<String>,
    pub(super) certificate_format: Option<String>,
    /// Deprecated in 1.7 in favor of `certificateFileExtension`.
    pub(super) certificate_extension: Option<String>,
    /// CycloneDX 1.7.
    pub(super) certificate_file_extension: Option<String>,
    /// CycloneDX 1.7; supersedes `signatureAlgorithmRef` and
    /// `subjectPublicKeyRef`.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    pub(super) related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

/// CycloneDX 1.7 `relatedCryptographicAsset`.
#[derive(Debug, Deserialize)]
pub(super) struct CdxRelatedCryptoAsset {
    #[serde(rename = "type")]
    pub(super) asset_type: Option<String>,
    #[serde(rename = "ref")]
    pub(super) ref_field: Option<String>,
}

/// `relatedCryptographicAssets` is a bare array in JSON but, in XML, a
/// wrapper element around repeated `<relatedCryptographicAsset>` children.
/// Anything else in the wrapper is ignored rather than failing the document.
pub(super) fn deserialize_related_crypto_assets<'de, D>(
    deserializer: D,
) -> Result<Vec<CdxRelatedCryptoAsset>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct RelatedAssetsVisitor;

    impl<'de> Visitor<'de> for RelatedAssetsVisitor {
        type Value = Vec<CdxRelatedCryptoAsset>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("an array of related cryptographic assets")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        // An empty XML wrapper element.
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut assets = Vec::new();
            while let Some(asset) = seq.next_element()? {
                assets.push(asset);
            }
            Ok(assets)
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut assets = Vec::new();
            while let Some(key) = map.next_key::<String>()? {
                if key == "relatedCryptographicAsset" {
                    assets.push(map.next_value()?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(assets)
        }
    }

    deserializer.deserialize_any(RelatedAssetsVisitor)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxRelatedCryptoMaterialProperties {
    #[serde(rename = "type")]
    pub(super) material_type: Option<String>,
    pub(super) id: Option<String>,
    pub(super) state: Option<String>,
    pub(super) size: Option<u32>,
    pub(super) algorithm_ref: Option<String>,
    pub(super) secured_by: Option<CdxSecuredBy>,
    pub(super) format: Option<String>,
    pub(super) creation_date: Option<String>,
    pub(super) activation_date: Option<String>,
    pub(super) update_date: Option<String>,
    pub(super) expiration_date: Option<String>,
    /// CycloneDX 1.7; supersedes `algorithmRef`.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    pub(super) related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxSecuredBy {
    pub(super) mechanism: Option<String>,
    pub(super) algorithm_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxProtocolProperties {
    #[serde(rename = "type")]
    pub(super) protocol_type: Option<String>,
    pub(super) version: Option<String>,
    pub(super) cipher_suites: Option<Vec<CdxCipherSuite>>,
    pub(super) ikev2_transform_types: Option<CdxIkev2TransformTypes>,
    /// Deprecated in 1.7 in favor of `relatedCryptographicAssets`.
    pub(super) crypto_ref_array: Option<Vec<String>>,
    /// CycloneDX 1.7.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    pub(super) related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxCipherSuite {
    pub(super) name: Option<String>,
    pub(super) algorithms: Option<Vec<String>>,
    pub(super) identifiers: Option<Vec<String>>,
    /// CycloneDX 1.7: TLS named groups, by IANA name or codepoint.
    pub(super) tls_groups: Option<Vec<String>>,
    /// CycloneDX 1.7: TLS signature schemes, by IANA name or codepoint.
    pub(super) tls_signature_schemes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxIkev2TransformTypes {
    #[serde(default)]
    pub(super) encr: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) prf: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) integ: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) ke: Vec<CdxIkev2Transform>,
    /// CycloneDX 1.7.
    #[serde(default)]
    pub(super) auth: Vec<CdxIkev2Transform>,
    /// RFC 9370 additional key exchanges ADDKE1–ADDKE7 (Transform Types
    /// 6–12). CycloneDX 1.7 has no field for them, so they are read from
    /// keys named after the IANA abbreviations, shaped like `ke`.
    #[serde(default)]
    pub(super) addke1: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke2: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke3: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke4: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke5: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke6: Vec<CdxIkev2Transform>,
    #[serde(default)]
    pub(super) addke7: Vec<CdxIkev2Transform>,
}

/// One IKEv2 transform entry. CycloneDX 1.6 gives a bare bom-ref string
/// (deprecated in 1.7); 1.7 gives an object `{name, keyLength | group,
/// algorithm}`. In XML the 1.6 form is the element's text. Hand-written
/// because quick-xml cannot buffer an untagged enum.
#[derive(Debug, Default)]
pub(super) struct CdxIkev2Transform {
    pub(super) name: Option<String>,
    pub(super) key_length: Option<u32>,
    pub(super) group: Option<u32>,
    pub(super) algorithm: Option<String>,
}

impl<'de> Deserialize<'de> for CdxIkev2Transform {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{IgnoredAny, MapAccess, Visitor};
        use std::fmt;

        struct TransformVisitor;

        impl<'de> Visitor<'de> for TransformVisitor {
            type Value = CdxIkev2Transform;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an IKEv2 transform bom-ref or object")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CdxIkev2Transform {
                    algorithm: Some(v.to_string()),
                    ..CdxIkev2Transform::default()
                })
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(CdxIkev2Transform::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut t = CdxIkev2Transform::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "name" => t.name = map.next_value()?,
                        "keyLength" => t.key_length = map.next_value::<LooseU32>()?.0,
                        "group" => t.group = map.next_value::<LooseU32>()?.0,
                        // `$text`: an XML element carrying the 1.6 bom-ref.
                        "algorithm" | "$text" => t.algorithm = map.next_value()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(t)
            }
        }

        deserializer.deserialize_any(TransformVisitor)
    }
}

/// An integer given as a JSON number or as XML text; anything unparsable or
/// out of range is `None` rather than failing the document.
struct LooseU32(Option<u32>);

impl<'de> Deserialize<'de> for LooseU32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Visitor;
        use std::fmt;

        struct LooseU32Visitor;

        impl<'de> Visitor<'de> for LooseU32Visitor {
            type Value = LooseU32;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an unsigned integer")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(LooseU32(u32::try_from(v).ok()))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(LooseU32(u32::try_from(v).ok()))
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LooseU32(None))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(LooseU32(v.trim().parse().ok()))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LooseU32(None))
            }

            // quick-xml presents an element's text as a `$text` entry.
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut value = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "$text" {
                        value = map.next_value::<LooseU32>()?.0;
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(LooseU32(value))
            }
        }

        deserializer.deserialize_any(LooseU32Visitor)
    }
}

// ── Dependencies ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxDependency {
    #[serde(rename = "ref")]
    pub(super) ref_field: String,
    pub(super) depends_on: Option<Vec<String>>,
    /// CycloneDX 1.7: components this ref provides/implements
    pub(super) provides: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxVulnerability {
    /// Optional per the schema: the vulnerability definition has NO
    /// required properties — a record may be identified via references
    /// or source only.
    pub(super) id: Option<String>,
    pub(super) source: Option<CdxVulnSource>,
    /// Alternate identifiers in other sources (id fallback)
    pub(super) references: Option<Vec<CdxVulnReference>>,
    pub(super) description: Option<String>,
    pub(super) recommendation: Option<String>,
    /// CycloneDX 1.5+: a temporary bypass that reduces the vulnerability's
    /// likelihood or impact.
    pub(super) workaround: Option<String>,
    pub(super) ratings: Option<Vec<CdxRating>>,
    pub(super) cwes: Option<Vec<u32>>,
    /// When the record was first published (CycloneDX 1.4+): the day the
    /// remediation deadline counts from.
    pub(super) published: Option<String>,
    /// When the record was last updated (CycloneDX 1.4+).
    pub(super) updated: Option<String>,
    pub(super) affects: Option<Vec<CdxAffects>>,
    pub(super) analysis: Option<CdxAnalysis>,
}

/// Entry of vulnerability.references: an id in another source
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxVulnReference {
    pub(super) id: Option<String>,
    pub(super) source: Option<CdxVulnSource>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxVulnSource {
    /// Optional per the schema: vulnerabilitySource has NO required
    /// fields — a source may be given as a URL only.
    pub(super) name: Option<String>,
    pub(super) url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxRating {
    pub(super) score: Option<f32>,
    pub(super) severity: Option<String>,
    pub(super) method: Option<String>,
    pub(super) vector: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAffects {
    #[serde(rename = "ref")]
    pub(super) ref_field: String,
    pub(super) versions: Option<Vec<CdxVersionAffected>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub(super) struct CdxVersionAffected {
    pub(super) version: Option<String>,
    pub(super) range: Option<String>,
    pub(super) status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxAnalysis {
    pub(super) state: Option<String>,
    pub(super) justification: Option<String>,
    pub(super) response: Option<Vec<String>>,
    pub(super) detail: Option<String>,
}
