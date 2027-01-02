//! The `CycloneDX` XML structures, and their conversion into the JSON ones of
//! `wire`, which the rest of the parser reads.

use super::wire::{
    CdxAffects, CdxAlgorithmProperties, CdxAnalysis, CdxAuthor, CdxCertificateProperties,
    CdxCipherSuite, CdxCitation, CdxComponent, CdxComposition, CdxConsiderations,
    CdxCryptoProperties, CdxDataComponent, CdxDataGovernance, CdxDatasetChoice, CdxDatasetInline,
    CdxDependency, CdxDistributionConstraints, CdxEnergyConsumption,
    CdxEnvironmentalConsiderations, CdxEthicalConsideration, CdxEthicalObj, CdxExternalReference,
    CdxFairnessAssessment, CdxFairnessObj, CdxGovContact, CdxGovOrganization, CdxGovParty,
    CdxGovPartyObj, CdxHash, CdxIkev2TransformTypes, CdxLicense, CdxLicenseChoice, CdxLifecycle,
    CdxMlApproach, CdxMlModelCard, CdxModelParameters, CdxOrgEntity, CdxPerformanceMetric,
    CdxProperty, CdxProtocolProperties, CdxQuantitativeAnalysis, CdxRating, CdxRelatedCryptoAsset,
    CdxRelatedCryptoMaterialProperties, CdxService, CdxSupplier, CdxTool, CdxToolComponent,
    CdxToolService, CdxVersionAffected, CdxVulnReference, CdxVulnSource, CdxVulnerability,
    deserialize_related_crypto_assets,
};
use serde::Deserialize;

// =============================================================================
// CycloneDX XML structures for deserialization
// XML uses wrapper elements for collections (e.g., <components><component>...)
// =============================================================================

/// Derive the spec version of an XML BOM.
///
/// Spec-conformant documents carry it in the xmlns namespace URI
/// (e.g., `http://cyclonedx.org/schema/bom/1.5`); the `version` attribute is
/// the integer BOM document version. Documents that put a dotted spec version
/// in the `version` attribute are accepted for back-compat.
pub(super) fn xml_spec_version(xmlns: Option<&str>, version_attr: Option<&str>) -> String {
    if let Some(ns) = xmlns
        && ns.contains("cyclonedx.org/schema/bom/")
        && let Some(segment) = ns.rsplit('/').next()
        && !segment.is_empty()
    {
        return segment.to_string();
    }
    if let Some(v) = version_attr
        && v.contains('.')
    {
        return v.to_string();
    }
    "1.4".to_string()
}

/// Root BOM element for XML format
#[derive(Debug, Deserialize)]
#[serde(rename = "bom")]
pub(super) struct CycloneDxBomXml {
    /// Namespace attribute carrying the spec version (e.g., `.../schema/bom/1.5`)
    #[serde(rename = "@xmlns")]
    pub(super) xmlns: Option<String>,
    /// Version attribute on bom element: the integer BOM document version
    #[serde(rename = "@version")]
    pub(super) version: Option<String>,
    /// Serial number attribute
    #[serde(rename = "@serialNumber")]
    pub(super) serial_number: Option<String>,
    /// Metadata element
    pub(super) metadata: Option<CdxMetadataXml>,
    /// Components wrapper element
    pub(super) components: Option<CdxComponentsXml>,
    /// Services wrapper element (SaaSBOM, 1.4+)
    pub(super) services: Option<CdxServicesXml>,
    /// Dependencies wrapper element
    pub(super) dependencies: Option<CdxDependenciesXml>,
    /// Vulnerabilities wrapper element
    pub(super) vulnerabilities: Option<CdxVulnerabilitiesXml>,
    /// Compositions wrapper element
    pub(super) compositions: Option<CdxCompositionsXml>,
    /// Citations wrapper element (1.7+)
    pub(super) citations: Option<CdxCitationsXml>,
    /// Enveloped XML Signatures: CycloneDX XML is signed with XML-DSig
    /// (`<ds:Signature>`, admitted by the root's `##other` extension point),
    /// where JSON uses JSF. Element names match on their local name, so any
    /// namespace prefix is accepted.
    #[serde(rename = "Signature", default)]
    pub(super) signatures: Vec<CdxXmlSignature>,
}

/// Metadata element for XML format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxMetadataXml {
    pub(super) timestamp: Option<String>,
    /// Lifecycles wrapper element (1.5+)
    pub(super) lifecycles: Option<CdxLifecyclesXml>,
    pub(super) tools: Option<CdxToolsXml>,
    /// The people/organizations responsible for the BOM
    pub(super) authors: Option<CdxAuthorsXml>,
    pub(super) component: Option<CdxComponentXml>,
    /// Organization that created the BOM (1.6+)
    pub(super) manufacturer: Option<CdxOrgEntity>,
    /// Deprecated pre-1.6 spelling, accepted as a fallback as in JSON
    pub(super) manufacture: Option<CdxOrgEntity>,
    /// Organization that supplied the described component (1.2+)
    pub(super) supplier: Option<CdxOrgEntity>,
    /// Distribution constraints (1.7+) with TLP classification
    pub(super) distribution_constraints: Option<CdxDistributionConstraints>,
}

/// `<authors>` wrapper element of the XML metadata or of a component.
#[derive(Debug, Deserialize)]
pub(super) struct CdxAuthorsXml {
    #[serde(default)]
    pub(super) author: Vec<CdxAuthor>,
}

/// Lifecycles wrapper element for XML format: repeated `<lifecycle>`
/// elements, each a `<phase>` or a `<name>` with optional `<description>`.
#[derive(Debug, Deserialize)]
pub(super) struct CdxLifecyclesXml {
    #[serde(rename = "lifecycle", default)]
    pub(super) lifecycle: Vec<CdxLifecycle>,
}

/// Tools wrapper element for XML format: the legacy repeated `<tool>`
/// (deprecated since 1.5) or the 1.5+ `<components>` / `<services>` lists.
#[derive(Debug, Deserialize)]
pub(super) struct CdxToolsXml {
    #[serde(rename = "tool", default)]
    tool: Vec<CdxTool>,
    components: Option<CdxToolComponentsXml>,
    services: Option<CdxToolServicesXml>,
}

impl CdxToolsXml {
    /// Flatten either form into tool entries, components before services
    /// like the JSON path's `deserialize_tools`.
    pub(super) fn into_tools(self) -> Vec<CdxTool> {
        let components = self
            .components
            .into_iter()
            .flat_map(|w| w.component)
            .map(|c| CdxTool {
                name: c.name,
                version: c.version,
            });
        let services = self
            .services
            .into_iter()
            .flat_map(|w| w.service)
            .map(|s| CdxTool {
                name: s.name,
                version: s.version,
            });
        self.tool
            .into_iter()
            .chain(components)
            .chain(services)
            .collect()
    }
}

/// `<tools><components>` wrapper element (1.5+)
#[derive(Debug, Deserialize)]
struct CdxToolComponentsXml {
    #[serde(rename = "component", default)]
    component: Vec<CdxToolComponent>,
}

/// `<tools><services>` wrapper element (1.5+)
#[derive(Debug, Deserialize)]
struct CdxToolServicesXml {
    #[serde(rename = "service", default)]
    service: Vec<CdxToolService>,
}

/// Compositions wrapper element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxCompositionsXml {
    #[serde(rename = "composition", default)]
    pub(super) composition: Vec<CdxCompositionXml>,
}

/// Composition element for XML format. Only `aggregate` is read: assembly
/// references feed no check, so a malformed `<assembly>` cannot fail the
/// document.
#[derive(Debug, Deserialize)]
pub(super) struct CdxCompositionXml {
    aggregate: Option<String>,
}

impl From<CdxCompositionXml> for CdxComposition {
    fn from(xml: CdxCompositionXml) -> Self {
        Self {
            aggregate: xml.aggregate,
            assemblies: None,
        }
    }
}

/// Citations wrapper element for XML format (1.7+)
#[derive(Debug, Deserialize)]
pub(super) struct CdxCitationsXml {
    #[serde(rename = "citation", default)]
    pub(super) citation: Vec<CdxCitationXml>,
}

/// Citation element for XML format: the bom-ref is an attribute, and the
/// JSON Pointers and path expressions are wrapped (`<pointers><pointer>`,
/// `<expressions><expression>`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxCitationXml {
    #[serde(rename = "@bom-ref")]
    bom_ref: Option<String>,
    pointers: Option<CdxCitationPointersXml>,
    expressions: Option<CdxCitationExpressionsXml>,
    timestamp: Option<String>,
    attributed_to: Option<String>,
    process: Option<String>,
    note: Option<String>,
}

/// `<pointers>` wrapper element of an XML citation
#[derive(Debug, Deserialize)]
struct CdxCitationPointersXml {
    #[serde(rename = "pointer", default)]
    pointer: Vec<String>,
}

/// `<expressions>` wrapper element of an XML citation
#[derive(Debug, Deserialize)]
struct CdxCitationExpressionsXml {
    #[serde(rename = "expression", default)]
    expression: Vec<String>,
}

impl From<CdxCitationXml> for CdxCitation {
    fn from(xml: CdxCitationXml) -> Self {
        Self {
            bom_ref: xml.bom_ref,
            pointers: xml.pointers.map(|w| w.pointer),
            expressions: xml.expressions.map(|w| w.expression),
            timestamp: xml.timestamp,
            attributed_to: xml.attributed_to,
            process: xml.process,
            note: xml.note,
        }
    }
}

/// Enveloped XML-DSig `<Signature>` element. Read for its shape only, as
/// the JSF signature is in JSON: the declared method and whether a value is
/// present. Nothing is canonicalized or verified.
#[derive(Debug, Deserialize)]
pub(super) struct CdxXmlSignature {
    #[serde(rename = "SignedInfo")]
    signed_info: Option<CdxXmlSignedInfo>,
    #[serde(rename = "SignatureValue")]
    signature_value: Option<String>,
}

/// `<SignedInfo>` of an XML-DSig signature
#[derive(Debug, Deserialize)]
struct CdxXmlSignedInfo {
    #[serde(rename = "SignatureMethod")]
    signature_method: Option<CdxXmlSignatureMethod>,
}

/// `<SignatureMethod Algorithm="…"/>` of an XML-DSig signature
#[derive(Debug, Deserialize)]
struct CdxXmlSignatureMethod {
    #[serde(rename = "@Algorithm")]
    algorithm: Option<String>,
}

impl From<CdxXmlSignature> for serde_json::Value {
    /// The same signature as JSF, so that one rule reads both.
    fn from(xml: CdxXmlSignature) -> Self {
        // The algorithm URI as declared (e.g.
        // `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`), kept
        // verbatim just as JSON keeps the JSF algorithm name.
        let algorithm = xml
            .signed_info
            .and_then(|si| si.signature_method)
            .and_then(|m| m.algorithm);
        serde_json::json!({ "algorithm": algorithm, "value": xml.signature_value })
    }
}

/// Components wrapper element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxComponentsXml {
    #[serde(rename = "component", default)]
    pub(super) component: Vec<CdxComponentXml>,
}

/// Component element for XML format (attributes plus wrapper child elements)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxComponentXml {
    /// Type attribute (e.g., type="library")
    #[serde(rename = "@type")]
    component_type: String,
    /// bom-ref attribute
    #[serde(rename = "@bom-ref")]
    bom_ref: Option<String>,
    name: String,
    version: Option<String>,
    group: Option<String>,
    scope: Option<String>,
    purl: Option<String>,
    cpe: Option<String>,
    /// Software Heritage persistent identifiers (1.6+)
    #[serde(default)]
    swhid: Vec<String>,
    description: Option<String>,
    author: Option<String>,
    /// CycloneDX 1.6+; deprecates `author`.
    authors: Option<CdxAuthorsXml>,
    /// CycloneDX 1.6+.
    manufacturer: Option<CdxSupplier>,
    copyright: Option<String>,
    licenses: Option<CdxLicensesXml>,
    supplier: Option<CdxSupplier>,
    hashes: Option<CdxHashesXml>,
    #[serde(rename = "externalReferences")]
    external_references: Option<CdxExternalReferencesXml>,
    properties: Option<CdxPropertiesXml>,
    /// Package URL Version Range syntax (1.7+)
    version_range: Option<String>,
    /// `isExternal` attribute (1.7+): an XML Schema boolean, false when
    /// absent. Read as text, so a malformed value cannot fail the document.
    #[serde(rename = "@isExternal")]
    is_external: Option<String>,
    /// ML model card (CycloneDX 1.5+)
    #[serde(rename = "modelCard")]
    model_card: Option<CdxModelCardXml>,
    /// Dataset metadata (CycloneDX 1.5+): repeated `<data>` componentData
    /// elements directly under `<component>` (no wrapper element in XML).
    #[serde(rename = "data", default)]
    data: Vec<CdxDataXml>,
    /// Cryptographic properties (1.6+, camelCase in XML)
    #[serde(rename = "cryptoProperties")]
    crypto_properties: Option<CdxCryptoPropertiesXml>,
    /// Nested component assemblies (recursive)
    components: Option<CdxComponentsXml>,
}

impl From<CdxComponentXml> for CdxComponent {
    fn from(xml: CdxComponentXml) -> Self {
        let licenses = xml.licenses.map(|wrapper| {
            wrapper
                .licenses
                .into_iter()
                .map(|choice| match choice {
                    CdxLicenseChoiceXml::License(license) => CdxLicenseChoice {
                        license: Some(license),
                        expression: None,
                        acknowledgement: None,
                    },
                    CdxLicenseChoiceXml::Expression(expression) => CdxLicenseChoice {
                        license: None,
                        expression: Some(expression.expression),
                        acknowledgement: expression.acknowledgement,
                    },
                })
                .collect()
        });

        let hashes = xml.hashes.map(|wrapper| {
            wrapper
                .hash
                .into_iter()
                .map(|h| CdxHash {
                    alg: h.alg,
                    content: h.content,
                })
                .collect()
        });

        let external_references = xml.external_references.map(|wrapper| {
            wrapper
                .reference
                .into_iter()
                .map(CdxExternalReference::from)
                .collect()
        });

        let properties = xml.properties.map(|wrapper| {
            wrapper
                .property
                .into_iter()
                .map(|p| CdxProperty {
                    // XSD requires the @name attribute
                    name: Some(p.name),
                    value: p.value,
                })
                .collect()
        });

        Self {
            component_type: xml.component_type,
            bom_ref: xml.bom_ref,
            name: xml.name,
            version: xml.version,
            group: xml.group,
            scope: xml.scope,
            purl: xml.purl,
            cpe: xml.cpe,
            swhid: xml.swhid,
            description: xml.description,
            author: xml.author,
            authors: xml.authors.map(|w| w.author),
            manufacturer: xml.manufacturer,
            copyright: xml.copyright,
            licenses,
            supplier: xml.supplier,
            hashes,
            external_references,
            properties,
            // XML Schema booleans are `true`/`1` and `false`/`0`; anything
            // else is taken as the default, false.
            is_external: xml
                .is_external
                .as_deref()
                .is_some_and(|v| matches!(v.trim(), "true" | "1")),
            version_range: xml.version_range,
            // The model card and the dataset evidence (`<data>`
            // componentData) read like their JSON forms, so the AI
            // compliance gates see an XML AI-BOM as its JSON twin.
            model_card: xml.model_card.map(|card| Box::new(card.into())),
            data_components: xml.data.into_iter().map(CdxDataComponent::from).collect(),
            crypto_properties: xml.crypto_properties.map(|crypto| Box::new(crypto.into())),
            components: xml
                .components
                .map(|w| w.component.into_iter().map(Into::into).collect()),
        }
    }
}

/// Licenses wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxLicensesXml {
    #[serde(rename = "$value", default)]
    licenses: Vec<CdxLicenseChoiceXml>,
}

/// License choice for XML format: either a `<license>` or `<expression>` element
#[derive(Debug, Deserialize)]
enum CdxLicenseChoiceXml {
    #[serde(rename = "license")]
    License(CdxLicense),
    #[serde(rename = "expression")]
    Expression(CdxExpressionXml),
}

/// An `<expression>` element: the expression is its text, the
/// acknowledgement (CycloneDX 1.6+) an attribute.
#[derive(Debug, Deserialize)]
struct CdxExpressionXml {
    #[serde(rename = "@acknowledgement")]
    acknowledgement: Option<String>,
    #[serde(rename = "$value", default)]
    expression: String,
}

/// Hashes wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxHashesXml {
    #[serde(rename = "hash", default)]
    hash: Vec<CdxHashXml>,
}

/// Hash element for XML format. An empty element (`<hash alg="…"/>`) is an
/// empty digest, as an empty JSON `content` is: the hash checks report it
/// instead of the whole document failing to parse.
#[derive(Debug, Deserialize)]
struct CdxHashXml {
    #[serde(rename = "@alg")]
    alg: String,
    #[serde(rename = "$value", default)]
    content: String,
}

/// External references wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxExternalReferencesXml {
    #[serde(rename = "reference", default)]
    reference: Vec<CdxExternalReferenceXml>,
}

/// External reference element for XML format
#[derive(Debug, Deserialize)]
struct CdxExternalReferenceXml {
    #[serde(rename = "@type")]
    ref_type: String,
    url: String,
    comment: Option<String>,
    /// `<hashes><hash alg="…">…</hash></hashes>` of the referenced content.
    hashes: Option<CdxHashesXml>,
}

impl From<CdxExternalReferenceXml> for CdxExternalReference {
    fn from(xml: CdxExternalReferenceXml) -> Self {
        Self {
            ref_type: xml.ref_type,
            url: xml.url,
            comment: xml.comment,
            hashes: xml.hashes.map(|wrapper| {
                wrapper
                    .hash
                    .into_iter()
                    .map(|h| CdxHash {
                        alg: h.alg,
                        content: h.content,
                    })
                    .collect()
            }),
        }
    }
}

/// Properties wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxPropertiesXml {
    #[serde(rename = "property", default)]
    property: Vec<CdxPropertyXml>,
}

/// Property element for XML format
#[derive(Debug, Deserialize)]
struct CdxPropertyXml {
    #[serde(rename = "@name")]
    name: String,
    /// Optional: a self-closing `<property name="x"/>` is schema-valid
    #[serde(rename = "$value", default)]
    value: Option<String>,
}

/// componentData element for XML format (CycloneDX 1.5+ `<data>` child of
/// `<component>`): `<type>` / repeated `<sensitiveData>` / `<governance>`
/// child elements instead of JSON object keys.
#[derive(Debug, Deserialize)]
struct CdxDataXml {
    #[serde(rename = "type")]
    data_type: Option<String>,
    classification: Option<String>,
    #[serde(rename = "sensitiveData", default)]
    sensitive_data: Vec<String>,
    governance: Option<CdxDataGovernanceXml>,
}

impl From<CdxDataXml> for CdxDataComponent {
    fn from(xml: CdxDataXml) -> Self {
        Self {
            data_type: xml.data_type,
            classification: xml.classification,
            sensitivity_data: xml.sensitive_data,
            governance: xml.governance.map(CdxDataGovernance::from),
        }
    }
}

/// dataGovernance element for XML format: unlike JSON, each responsible-party
/// list is wrapped (`<owners><owner>…</owner></owners>` etc.).
#[derive(Debug, Deserialize)]
struct CdxDataGovernanceXml {
    owners: Option<CdxGovOwnersXml>,
    custodians: Option<CdxGovCustodiansXml>,
    stewards: Option<CdxGovStewardsXml>,
}

impl From<CdxDataGovernanceXml> for CdxDataGovernance {
    fn from(xml: CdxDataGovernanceXml) -> Self {
        Self {
            owners: xml
                .owners
                .map_or_else(Vec::new, |w| w.owner.into_iter().map(Into::into).collect()),
            custodians: xml.custodians.map_or_else(Vec::new, |w| {
                w.custodian.into_iter().map(Into::into).collect()
            }),
            stewards: xml.stewards.map_or_else(Vec::new, |w| {
                w.steward.into_iter().map(Into::into).collect()
            }),
        }
    }
}

/// Owners wrapper element for XML data governance
#[derive(Debug, Deserialize)]
struct CdxGovOwnersXml {
    #[serde(rename = "owner", default)]
    owner: Vec<CdxGovPartyXml>,
}

/// Custodians wrapper element for XML data governance
#[derive(Debug, Deserialize)]
struct CdxGovCustodiansXml {
    #[serde(rename = "custodian", default)]
    custodian: Vec<CdxGovPartyXml>,
}

/// Stewards wrapper element for XML data governance
#[derive(Debug, Deserialize)]
struct CdxGovStewardsXml {
    #[serde(rename = "steward", default)]
    steward: Vec<CdxGovPartyXml>,
}

/// Responsible-party element for XML data governance: a choice of
/// `<organization>` or `<contact>` (spec `dataGovernanceResponsiblePartyType`).
#[derive(Debug, Deserialize)]
struct CdxGovPartyXml {
    organization: Option<CdxGovOrganization>,
    contact: Option<CdxGovContact>,
}

impl From<CdxGovPartyXml> for CdxGovParty {
    fn from(xml: CdxGovPartyXml) -> Self {
        Self::Structured(CdxGovPartyObj {
            organization: xml.organization,
            contact: xml.contact,
        })
    }
}

/// modelCard element for XML format (CycloneDX 1.5+): the fields of the
/// JSON model card, with each list wrapped (`<datasets>`,
/// `<performanceMetrics><performanceMetric>`, `<useCases><useCase>`,
/// `<technicalLimitations><technicalLimitation>`, …). It converts into the
/// JSON structures, so both encodings build the same model metadata.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxModelCardXml {
    model_parameters: Option<CdxModelParametersXml>,
    quantitative_analysis: Option<CdxQuantitativeAnalysisXml>,
    considerations: Option<CdxConsiderationsXml>,
}

impl From<CdxModelCardXml> for CdxMlModelCard {
    fn from(xml: CdxModelCardXml) -> Self {
        Self {
            model_parameters: xml.model_parameters.map(Into::into),
            considerations: xml.considerations.map(Into::into),
            quantitative_analysis: xml.quantitative_analysis.map(|q| CdxQuantitativeAnalysis {
                performance_metrics: q.performance_metrics.map_or_else(Vec::new, |w| {
                    w.performance_metric.into_iter().map(Into::into).collect()
                }),
            }),
        }
    }
}

/// `<modelParameters>` of an XML model card
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxModelParametersXml {
    approach: Option<CdxMlApproach>,
    task: Option<String>,
    architecture_family: Option<String>,
    model_architecture: Option<String>,
    datasets: Option<CdxModelDatasetsXml>,
}

impl From<CdxModelParametersXml> for CdxModelParameters {
    fn from(xml: CdxModelParametersXml) -> Self {
        Self {
            approach: xml.approach,
            task: xml.task,
            architecture_family: xml.architecture_family,
            model_architecture: xml.model_architecture,
            architecture: None,
            datasets: xml.datasets.map_or_else(Vec::new, |w| {
                w.datasets
                    .into_iter()
                    .map(|dataset| match dataset {
                        CdxModelDatasetXml::Ref(reference) => {
                            CdxDatasetChoice::Reference { reference }
                        }
                        CdxModelDatasetXml::Dataset(inline) => CdxDatasetChoice::Inline(inline),
                    })
                    .collect()
            }),
        }
    }
}

/// `<datasets>` of XML model parameters: data references (`<ref>`) and
/// inline componentData (`<dataset>`), in any order.
#[derive(Debug, Deserialize)]
struct CdxModelDatasetsXml {
    #[serde(rename = "$value", default)]
    datasets: Vec<CdxModelDatasetXml>,
}

/// One `<datasets>` entry: the XSD choice of `<ref>` and `<dataset>`
#[derive(Debug, Deserialize)]
enum CdxModelDatasetXml {
    #[serde(rename = "ref")]
    Ref(String),
    #[serde(rename = "dataset")]
    Dataset(CdxDatasetInline),
}

/// `<quantitativeAnalysis>` of an XML model card
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxQuantitativeAnalysisXml {
    performance_metrics: Option<CdxPerformanceMetricsXml>,
}

/// `<performanceMetrics>` wrapper element of an XML model card
#[derive(Debug, Deserialize)]
struct CdxPerformanceMetricsXml {
    #[serde(rename = "performanceMetric", default)]
    performance_metric: Vec<CdxPerformanceMetricXml>,
}

/// `<performanceMetric>` of an XML model card: the value is element text
#[derive(Debug, Deserialize)]
struct CdxPerformanceMetricXml {
    #[serde(rename = "type")]
    metric_type: Option<String>,
    value: Option<String>,
    slice: Option<String>,
}

impl From<CdxPerformanceMetricXml> for CdxPerformanceMetric {
    fn from(xml: CdxPerformanceMetricXml) -> Self {
        Self {
            metric_type: xml.metric_type,
            value: xml.value,
            slice: xml.slice,
        }
    }
}

/// `<considerations>` of an XML model card
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxConsiderationsXml {
    use_cases: Option<CdxUseCasesXml>,
    technical_limitations: Option<CdxTechnicalLimitationsXml>,
    ethical_considerations: Option<CdxEthicalConsiderationsXml>,
    environmental_considerations: Option<CdxEnvironmentalConsiderationsXml>,
    fairness_assessments: Option<CdxFairnessAssessmentsXml>,
}

impl From<CdxConsiderationsXml> for CdxConsiderations {
    fn from(xml: CdxConsiderationsXml) -> Self {
        Self {
            technical_limitations: xml
                .technical_limitations
                .map_or_else(Vec::new, |w| w.technical_limitation),
            environmental_considerations: xml.environmental_considerations.map(|env| {
                CdxEnvironmentalConsiderations {
                    energy_consumptions: env
                        .energy_consumptions
                        .into_iter()
                        .flat_map(|w| w.energy_consumption)
                        .collect(),
                }
            }),
            fairness_assessments: xml.fairness_assessments.map_or_else(Vec::new, |w| {
                w.fairness_assessment
                    .into_iter()
                    .map(CdxFairnessAssessment::Structured)
                    .collect()
            }),
            ethical_considerations: xml.ethical_considerations.map_or_else(Vec::new, |w| {
                w.ethical_consideration
                    .into_iter()
                    .map(CdxEthicalConsideration::Structured)
                    .collect()
            }),
            use_cases: xml.use_cases.map_or_else(Vec::new, |w| w.use_case),
        }
    }
}

/// `<useCases>` wrapper element of XML model-card considerations
#[derive(Debug, Deserialize)]
struct CdxUseCasesXml {
    #[serde(rename = "useCase", default)]
    use_case: Vec<String>,
}

/// `<technicalLimitations>` wrapper element of XML model-card considerations
#[derive(Debug, Deserialize)]
struct CdxTechnicalLimitationsXml {
    #[serde(rename = "technicalLimitation", default)]
    technical_limitation: Vec<String>,
}

/// `<ethicalConsiderations>` wrapper element of XML model-card considerations
#[derive(Debug, Deserialize)]
struct CdxEthicalConsiderationsXml {
    #[serde(rename = "ethicalConsideration", default)]
    ethical_consideration: Vec<CdxEthicalObj>,
}

/// `<fairnessAssessments>` wrapper element of XML model-card considerations
#[derive(Debug, Deserialize)]
struct CdxFairnessAssessmentsXml {
    #[serde(rename = "fairnessAssessment", default)]
    fairness_assessment: Vec<CdxFairnessObj>,
}

/// `<environmentalConsiderations>` of XML model-card considerations:
/// repeated `<energyConsumptions>` wrappers of `<energyConsumption>`
/// elements, read with the JSON energy-consumption structure.
#[derive(Debug, Deserialize)]
struct CdxEnvironmentalConsiderationsXml {
    #[serde(rename = "energyConsumptions", default)]
    energy_consumptions: Vec<CdxEnergyConsumptionsXml>,
}

/// `<energyConsumptions>` wrapper element of XML environmental considerations
#[derive(Debug, Deserialize)]
struct CdxEnergyConsumptionsXml {
    #[serde(rename = "energyConsumption", default)]
    energy_consumption: Vec<CdxEnergyConsumption>,
}

/// cryptoProperties element for XML format (1.6+). Algorithm and protocol
/// properties lay out their lists differently from JSON and have XML shapes
/// of their own. Certificate and related-material properties, and IKEv2
/// transform types, read with the JSON structures, which accept their XML
/// forms (`deserialize_related_crypto_assets`, `CdxIkev2Transform`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxCryptoPropertiesXml {
    asset_type: Option<String>,
    oid: Option<String>,
    algorithm_properties: Option<CdxAlgorithmPropertiesXml>,
    certificate_properties: Option<CdxCertificateProperties>,
    related_crypto_material_properties: Option<CdxRelatedCryptoMaterialProperties>,
    protocol_properties: Option<CdxProtocolPropertiesXml>,
}

impl From<CdxCryptoPropertiesXml> for CdxCryptoProperties {
    fn from(xml: CdxCryptoPropertiesXml) -> Self {
        Self {
            asset_type: xml.asset_type,
            oid: xml.oid,
            algorithm_properties: xml.algorithm_properties.map(Into::into),
            certificate_properties: xml.certificate_properties,
            related_crypto_material_properties: xml.related_crypto_material_properties,
            protocol_properties: xml.protocol_properties.map(Into::into),
        }
    }
}

/// algorithmProperties element for XML format: `<certificationLevel>`
/// repeats directly, while the crypto functions are wrapped
/// (`<cryptoFunctions><cryptoFunction>`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAlgorithmPropertiesXml {
    primitive: Option<String>,
    /// CycloneDX 1.7.
    algorithm_family: Option<String>,
    parameter_set_identifier: Option<String>,
    /// CycloneDX 1.6, deprecated in 1.7 in favor of `ellipticCurve`.
    curve: Option<String>,
    /// CycloneDX 1.7.
    elliptic_curve: Option<String>,
    execution_environment: Option<String>,
    implementation_platform: Option<String>,
    certification_level: Option<Vec<String>>,
    mode: Option<String>,
    padding: Option<String>,
    crypto_functions: Option<CdxCryptoFunctionsXml>,
    classical_security_level: Option<u32>,
    nist_quantum_security_level: Option<u8>,
}

impl From<CdxAlgorithmPropertiesXml> for CdxAlgorithmProperties {
    fn from(xml: CdxAlgorithmPropertiesXml) -> Self {
        Self {
            primitive: xml.primitive,
            algorithm_family: xml.algorithm_family,
            parameter_set_identifier: xml.parameter_set_identifier,
            mode: xml.mode,
            padding: xml.padding,
            crypto_functions: xml.crypto_functions.map(|w| w.crypto_function),
            execution_environment: xml.execution_environment,
            implementation_platform: xml.implementation_platform,
            certification_level: xml.certification_level,
            classical_security_level: xml.classical_security_level,
            nist_quantum_security_level: xml.nist_quantum_security_level,
            elliptic_curve: xml.elliptic_curve,
            curve: xml.curve,
        }
    }
}

/// `<cryptoFunctions>` wrapper element of XML algorithm properties
#[derive(Debug, Deserialize)]
struct CdxCryptoFunctionsXml {
    #[serde(rename = "cryptoFunction", default)]
    crypto_function: Vec<String>,
}

/// protocolProperties element for XML format: cipher suites are wrapped
/// (`<cipherSuites><cipherSuite>`), and the references JSON lists in
/// `cryptoRefArray` repeat as `<cryptoRef>` elements.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxProtocolPropertiesXml {
    #[serde(rename = "type")]
    protocol_type: Option<String>,
    version: Option<String>,
    cipher_suites: Option<CdxCipherSuitesXml>,
    ikev2_transform_types: Option<CdxIkev2TransformTypes>,
    /// Deprecated in 1.7 in favor of `relatedCryptographicAssets`.
    crypto_ref: Option<Vec<String>>,
    /// CycloneDX 1.7.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

impl From<CdxProtocolPropertiesXml> for CdxProtocolProperties {
    fn from(xml: CdxProtocolPropertiesXml) -> Self {
        Self {
            protocol_type: xml.protocol_type,
            version: xml.version,
            cipher_suites: xml
                .cipher_suites
                .map(|w| w.cipher_suite.into_iter().map(Into::into).collect()),
            ikev2_transform_types: xml.ikev2_transform_types,
            crypto_ref_array: xml.crypto_ref,
            related_cryptographic_assets: xml.related_cryptographic_assets,
        }
    }
}

/// `<cipherSuites>` wrapper element of XML protocol properties
#[derive(Debug, Deserialize)]
struct CdxCipherSuitesXml {
    #[serde(rename = "cipherSuite", default)]
    cipher_suite: Vec<CdxCipherSuiteXml>,
}

/// cipherSuite element for XML format: the algorithm references, the
/// identifiers and the 1.7 TLS groups and signature schemes are wrapped
/// (`<algorithms><algorithm>`, `<identifiers><identifier>`,
/// `<tlsGroups><group>`, `<tlsSignatureSchemes><signatureScheme>`).
#[derive(Debug, Deserialize)]
struct CdxCipherSuiteXml {
    name: Option<String>,
    algorithms: Option<CdxCipherSuiteAlgorithmsXml>,
    identifiers: Option<CdxCipherSuiteIdentifiersXml>,
    #[serde(rename = "tlsGroups")]
    tls_groups: Option<CdxTlsGroupsXml>,
    #[serde(rename = "tlsSignatureSchemes")]
    tls_signature_schemes: Option<CdxTlsSignatureSchemesXml>,
}

impl From<CdxCipherSuiteXml> for CdxCipherSuite {
    fn from(xml: CdxCipherSuiteXml) -> Self {
        Self {
            name: xml.name,
            algorithms: xml.algorithms.map(|w| w.algorithm),
            identifiers: xml.identifiers.map(|w| w.identifier),
            tls_groups: xml.tls_groups.map(|w| w.group),
            tls_signature_schemes: xml.tls_signature_schemes.map(|w| w.signature_scheme),
        }
    }
}

/// `<tlsGroups>` wrapper element of an XML cipher suite (CycloneDX 1.7)
#[derive(Debug, Deserialize)]
struct CdxTlsGroupsXml {
    #[serde(rename = "group", default)]
    group: Vec<String>,
}

/// `<tlsSignatureSchemes>` wrapper element of an XML cipher suite
/// (CycloneDX 1.7)
#[derive(Debug, Deserialize)]
struct CdxTlsSignatureSchemesXml {
    #[serde(rename = "signatureScheme", default)]
    signature_scheme: Vec<String>,
}

/// `<algorithms>` wrapper element of an XML cipher suite
#[derive(Debug, Deserialize)]
struct CdxCipherSuiteAlgorithmsXml {
    #[serde(rename = "algorithm", default)]
    algorithm: Vec<String>,
}

/// `<identifiers>` wrapper element of an XML cipher suite
#[derive(Debug, Deserialize)]
struct CdxCipherSuiteIdentifiersXml {
    #[serde(rename = "identifier", default)]
    identifier: Vec<String>,
}

/// Dependencies wrapper element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxDependenciesXml {
    #[serde(rename = "dependency", default)]
    pub(super) dependency: Vec<CdxDependencyXml>,
}

/// Dependency element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxDependencyXml {
    #[serde(rename = "@ref")]
    ref_field: String,
    #[serde(rename = "dependency", default)]
    depends_on: Vec<CdxDependencyRefXml>,
    /// CycloneDX 1.7: components this ref provides/implements
    #[serde(rename = "provides", default)]
    provides: Vec<CdxDependencyRefXml>,
}

/// Dependency reference for XML nested dependencies
#[derive(Debug, Deserialize)]
struct CdxDependencyRefXml {
    #[serde(rename = "@ref")]
    ref_field: String,
}

impl From<CdxDependencyXml> for CdxDependency {
    fn from(xml: CdxDependencyXml) -> Self {
        let depends_on: Vec<String> = xml.depends_on.into_iter().map(|d| d.ref_field).collect();
        let provides: Vec<String> = xml.provides.into_iter().map(|p| p.ref_field).collect();
        Self {
            ref_field: xml.ref_field,
            depends_on: (!depends_on.is_empty()).then_some(depends_on),
            provides: (!provides.is_empty()).then_some(provides),
        }
    }
}

/// Vulnerabilities wrapper element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxVulnerabilitiesXml {
    #[serde(rename = "vulnerability", default)]
    pub(super) vulnerability: Vec<CdxVulnerabilityXml>,
}

/// Vulnerability element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxVulnerabilityXml {
    /// Optional per the spec (minOccurs="0" in the XSD)
    id: Option<String>,
    source: Option<CdxVulnSource>,
    /// References wrapper (alternate ids in other sources)
    references: Option<CdxVulnReferencesXml>,
    description: Option<String>,
    recommendation: Option<String>,
    workaround: Option<String>,
    ratings: Option<CdxRatingsXml>,
    cwes: Option<CdxCwesXml>,
    published: Option<String>,
    updated: Option<String>,
    affects: Option<CdxAffectsXml>,
    analysis: Option<CdxAnalysisXml>,
}

/// References wrapper element for XML vulnerabilities
#[derive(Debug, Deserialize)]
struct CdxVulnReferencesXml {
    #[serde(rename = "reference", default)]
    reference: Vec<CdxVulnReference>,
}

/// Ratings wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxRatingsXml {
    #[serde(rename = "rating", default)]
    rating: Vec<CdxRating>,
}

/// CWEs wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxCwesXml {
    #[serde(rename = "cwe", default)]
    cwe: Vec<u32>,
}

/// Affects wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxAffectsXml {
    #[serde(rename = "target", default)]
    target: Vec<CdxAffectsTargetXml>,
}

/// Affects target element for XML format
#[derive(Debug, Deserialize)]
struct CdxAffectsTargetXml {
    #[serde(rename = "ref")]
    ref_field: String,
    versions: Option<CdxVersionsXml>,
}

/// Affected versions wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxVersionsXml {
    #[serde(rename = "version", default)]
    version: Vec<CdxVersionAffected>,
}

/// Analysis element for XML format
#[derive(Debug, Deserialize)]
struct CdxAnalysisXml {
    state: Option<String>,
    justification: Option<String>,
    detail: Option<String>,
    responses: Option<CdxResponsesXml>,
}

/// Analysis responses wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxResponsesXml {
    #[serde(rename = "response", default)]
    response: Vec<String>,
}

impl From<CdxVulnerabilityXml> for CdxVulnerability {
    fn from(xml: CdxVulnerabilityXml) -> Self {
        Self {
            id: xml.id,
            source: xml.source,
            references: xml.references.map(|r| r.reference),
            description: xml.description,
            recommendation: xml.recommendation,
            workaround: xml.workaround,
            ratings: xml.ratings.map(|r| r.rating),
            cwes: xml.cwes.map(|c| c.cwe),
            published: xml.published,
            updated: xml.updated,
            affects: xml.affects.map(|a| {
                a.target
                    .into_iter()
                    .map(|t| CdxAffects {
                        ref_field: t.ref_field,
                        versions: t.versions.map(|v| v.version),
                    })
                    .collect()
            }),
            analysis: xml.analysis.map(|a| CdxAnalysis {
                state: a.state,
                justification: a.justification,
                response: a.responses.map(|r| r.response),
                detail: a.detail,
            }),
        }
    }
}

/// Services wrapper element for XML format
#[derive(Debug, Deserialize)]
pub(super) struct CdxServicesXml {
    #[serde(rename = "service", default)]
    pub(super) service: Vec<CdxServiceXml>,
}

/// Service element for XML format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CdxServiceXml {
    #[serde(rename = "@bom-ref")]
    bom_ref: Option<String>,
    provider: Option<CdxSupplier>,
    group: Option<String>,
    name: String,
    version: Option<String>,
    description: Option<String>,
    endpoints: Option<CdxEndpointsXml>,
    licenses: Option<CdxLicensesXml>,
    #[serde(rename = "externalReferences")]
    external_references: Option<CdxExternalReferencesXml>,
    properties: Option<CdxPropertiesXml>,
    /// Nested services (recursive)
    services: Option<CdxServicesXml>,
}

/// Endpoints wrapper element for XML services
#[derive(Debug, Deserialize)]
struct CdxEndpointsXml {
    #[serde(rename = "endpoint", default)]
    endpoint: Vec<String>,
}

impl From<CdxServiceXml> for CdxService {
    fn from(xml: CdxServiceXml) -> Self {
        Self {
            bom_ref: xml.bom_ref,
            provider: xml.provider,
            group: xml.group,
            name: xml.name,
            version: xml.version,
            description: xml.description,
            endpoints: xml.endpoints.map(|e| e.endpoint),
            licenses: xml.licenses.map(|wrapper| {
                wrapper
                    .licenses
                    .into_iter()
                    .map(|choice| match choice {
                        CdxLicenseChoiceXml::License(license) => CdxLicenseChoice {
                            license: Some(license),
                            expression: None,
                            acknowledgement: None,
                        },
                        CdxLicenseChoiceXml::Expression(expression) => CdxLicenseChoice {
                            license: None,
                            expression: Some(expression.expression),
                            acknowledgement: expression.acknowledgement,
                        },
                    })
                    .collect()
            }),
            external_references: xml.external_references.map(|wrapper| {
                wrapper
                    .reference
                    .into_iter()
                    .map(CdxExternalReference::from)
                    .collect()
            }),
            properties: xml.properties.map(|wrapper| {
                wrapper
                    .property
                    .into_iter()
                    .map(|p| CdxProperty {
                        // XSD requires the @name attribute
                        name: Some(p.name),
                        value: p.value,
                    })
                    .collect()
            }),
            services: xml
                .services
                .map(|w| w.service.into_iter().map(Into::into).collect()),
        }
    }
}
