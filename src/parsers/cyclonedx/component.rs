//! Components and services, and the parts other conversions share with them:
//! hashes, external references, licences and organizations.

use super::CycloneDxParser;
use super::wire::{
    CdxComponent, CdxEnergyConsumption, CdxEthicalConsideration, CdxExternalReference,
    CdxFairnessAssessment, CdxGovParty, CdxHash, CdxLicenseChoice, CdxPerformanceMetric,
    CdxService, CdxSupplier,
};
use crate::model::{
    Component, ComponentType, Contact, DependencyScope, ExternalRefType, ExternalReference, Hash,
    HashAlgorithm, LicenseExpression, Organization, Property,
};

impl CycloneDxParser {
    /// Convert a `CycloneDX` component to normalized Component
    pub(super) fn convert_component(&self, cdx: &CdxComponent) -> Component {
        let format_id = cdx.bom_ref.clone().unwrap_or_else(|| cdx.name.clone());
        let mut comp = Component::new(cdx.name.clone(), format_id);

        // Set version
        if let Some(version) = &cdx.version {
            comp = comp.with_version(version.clone());
        }

        // Set PURL
        if let Some(purl) = &cdx.purl {
            comp = comp.with_purl(purl.clone());
        }

        // Scope: whether the product needs the component at runtime. An
        // unknown value reads as the default, `required`.
        comp.scope = cdx
            .scope
            .as_deref()
            .map(|scope| match scope.to_lowercase().as_str() {
                "optional" => DependencyScope::Optional,
                "excluded" => DependencyScope::Excluded,
                _ => DependencyScope::Required,
            });

        // Set component type
        comp.component_type = match cdx.component_type.as_str() {
            "application" => ComponentType::Application,
            "framework" => ComponentType::Framework,
            "library" => ComponentType::Library,
            "container" => ComponentType::Container,
            "operating-system" => ComponentType::OperatingSystem,
            "device" => ComponentType::Device,
            "firmware" => ComponentType::Firmware,
            "file" => ComponentType::File,
            "machine-learning-model" => ComponentType::MachineLearningModel,
            "data" => ComponentType::Data,
            "platform" => ComponentType::Platform,
            "device-driver" => ComponentType::DeviceDriver,
            "cryptographic" | "cryptographic-asset" => ComponentType::Cryptographic,
            other => ComponentType::Other(other.to_string()),
        };

        // Set CPEs (validated; refreshes the canonical ID)
        if let Some(cpe) = &cdx.cpe {
            comp.add_cpe(cpe.clone());
        }

        // Set SWHIDs (CycloneDX 1.6+, CRA [PRE-7-RQ-07])
        for swhid in &cdx.swhid {
            comp = comp.with_swhid(swhid.clone());
        }

        // Set licenses
        set_licenses(&mut comp, cdx.licenses.as_deref());

        // Set supplier. organizationalEntity has no required fields, so a
        // supplier may carry only a URL — fall back to it as the name
        // rather than failing or dropping the organization.
        comp.supplier = cdx.supplier.as_ref().and_then(organization);

        // Set hashes
        comp.hashes
            .extend(convert_cdx_hashes(cdx.hashes.as_deref()));

        // Set external references
        comp.external_refs.extend(
            cdx.external_references
                .iter()
                .flatten()
                .map(convert_cdx_external_reference),
        );

        // Set properties as extensions. Both fields are optional in the
        // schema: value-less properties keep their name; name-less ones
        // are unaddressable and skipped.
        if let Some(props) = &cdx.properties {
            for prop in props {
                let Some(name) = prop.name.clone() else {
                    continue;
                };
                comp.extensions.properties.push(Property {
                    name,
                    value: prop.value.clone().unwrap_or_default(),
                });
            }
        }

        // Set description
        comp.description.clone_from(&cdx.description);
        comp.group.clone_from(&cdx.group);
        // The deprecated `author` string wins; otherwise the CycloneDX 1.6+
        // `authors` that replace it, named (or, lacking a name, by email).
        comp.author = cdx.author.clone().or_else(|| {
            let names: Vec<&str> = cdx
                .authors
                .iter()
                .flatten()
                .filter_map(|a| a.name.as_deref().or(a.email.as_deref()))
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .collect();
            (!names.is_empty()).then(|| names.join("; "))
        });
        // As for the supplier, a manufacturer may carry only a URL.
        comp.manufacturer = cdx.manufacturer.as_ref().and_then(organization);
        comp.copyright.clone_from(&cdx.copyright);

        // Set 1.7+ fields
        comp.is_external = cdx.is_external;
        comp.version_range.clone_from(&cdx.version_range);

        // Set ML model metadata (CycloneDX 1.5+)
        if let Some(model_card) = &cdx.model_card {
            let mut ml_info = crate::model::MlModelInfo::default();

            // Per the CycloneDX 1.6 schema, `approach`, `architectureFamily`,
            // `modelArchitecture`, `task` and `datasets` all live under `modelParameters`.
            if let Some(model_params) = &model_card.model_parameters {
                if let Some(approach) = &model_params.approach {
                    ml_info.approach = approach.approach_type.clone();
                }
                ml_info.architecture_family = model_params.architecture_family.clone();
                ml_info.task = model_params.task.clone();

                // Spec: `modelArchitecture` is a string; fall back to the non-spec
                // `architecture.name` object only if the string form is absent.
                ml_info.architecture_name = model_params.model_architecture.clone().or_else(|| {
                    model_params
                        .architecture
                        .as_ref()
                        .and_then(|arch| arch.name.clone())
                });

                for dataset in &model_params.datasets {
                    ml_info.training_datasets.push(dataset.to_model());
                }
            }

            // `quantization` has no home in the CycloneDX 1.6 modelCard schema, so it is
            // intentionally not parsed (left as None) rather than read from a non-existent field.

            if let Some(considerations) = &model_card.considerations {
                // Spec: limitations live in `considerations.technicalLimitations` (array).
                if !considerations.technical_limitations.is_empty() {
                    ml_info.limitations = Some(considerations.technical_limitations.join("; "));
                }

                if let Some(env_considerations) = &considerations.environmental_considerations {
                    let total_training_energy: f64 = env_considerations
                        .energy_consumptions
                        .iter()
                        .filter(|energy| energy.activity.as_deref() == Some("training"))
                        .filter_map(CdxEnergyConsumption::training_energy_kwh)
                        .sum();

                    if total_training_energy > 0.0 {
                        ml_info.energy_kwh_training = Some(total_training_energy);
                    }
                }

                ml_info.fairness = considerations
                    .fairness_assessments
                    .iter()
                    .map(CdxFairnessAssessment::to_model)
                    .collect();
                ml_info.ethical_considerations = considerations
                    .ethical_considerations
                    .iter()
                    .map(CdxEthicalConsideration::to_model)
                    .collect();
                ml_info.use_cases.clone_from(&considerations.use_cases);
            }

            if let Some(quant) = &model_card.quantitative_analysis {
                ml_info.performance_metrics = quant
                    .performance_metrics
                    .iter()
                    .map(CdxPerformanceMetric::to_model)
                    .collect();
            }

            // Extract model card URL from external references
            for ext_ref in &comp.external_refs {
                if ext_ref.ref_type == ExternalRefType::ModelCard {
                    ml_info.model_card_url = Some(ext_ref.url.clone());
                    break;
                }
            }

            comp.ml_model = Some(Box::new(ml_info));
        } else if comp.component_type == ComponentType::MachineLearningModel
            && let Some(model_card_url) = comp
                .external_refs
                .iter()
                .find(|r| r.ref_type == ExternalRefType::ModelCard && !r.url.trim().is_empty())
                .map(|r| r.url.clone())
        {
            // Typed ML models carrying a `model-card` external reference without an
            // inline `modelCard` still populate `ml_model.model_card_url` so AI-001
            // and model views stay consistent with compliance checks. Untyped
            // components (e.g. `type: library`) are deliberately excluded here so
            // evasion-suspect detection (`ai_shared::looks_like_ml_content`) still
            // flags them.
            comp.ml_model = Some(Box::new(crate::model::MlModelInfo {
                model_card_url: Some(model_card_url),
                ..Default::default()
            }));
        }

        // Set dataset metadata (CycloneDX 1.5+). Per spec `component.data` is an array of
        // componentData; merge all entries instead of silently dropping entries after index 0.
        if !cdx.data_components.is_empty() {
            let mut dataset_type: Option<String> = None;
            let mut confidentiality_level: Option<String> = None;
            let mut sensitivity_classifications: Vec<String> = Vec::new();
            let mut governance_owners: Vec<String> = Vec::new();

            for data_component in &cdx.data_components {
                if dataset_type.is_none() {
                    dataset_type.clone_from(&data_component.data_type);
                }
                if confidentiality_level.is_none() {
                    confidentiality_level.clone_from(&data_component.classification);
                }
                for tag in &data_component.sensitivity_data {
                    if !sensitivity_classifications.contains(tag) {
                        sensitivity_classifications.push(tag.clone());
                    }
                }
                if let Some(governance) = &data_component.governance {
                    for party in governance
                        .owners
                        .iter()
                        .chain(governance.custodians.iter())
                        .chain(governance.stewards.iter())
                        .filter_map(CdxGovParty::display_name)
                    {
                        if !governance_owners.contains(&party) {
                            governance_owners.push(party);
                        }
                    }
                }
            }

            comp.dataset = Some(crate::model::DatasetInfo {
                dataset_type,
                sensitivity_classifications,
                governance_owners,
                confidentiality_level,
                // intended_use / preprocessing / anonymization have no CycloneDX
                // `componentData` analogue; they are SPDX-3.0-only and left unset here.
                ..Default::default()
            });
        }

        // Set cryptographic properties (1.6+)
        if let Some(cdx_crypto) = &cdx.crypto_properties {
            comp.crypto_properties = Some(Box::new(Self::convert_crypto_properties(cdx_crypto)));
        }

        // The content hash is computed when the document is complete
        // (`refresh_content_hashes`): vulnerabilities, scopes and licences
        // stated elsewhere in it are part of what is hashed.
        comp
    }

    /// Convert a `CycloneDX` service (SaaSBOM, 1.4+) to a normalized
    /// Component. The normalized model has no first-class service kind, so
    /// services map to `ComponentType::Service`, with provider →
    /// supplier and endpoints preserved as external references.
    pub(super) fn convert_service(&self, svc: &CdxService) -> Component {
        let format_id = svc.bom_ref.clone().unwrap_or_else(|| svc.name.clone());
        let mut comp = Component::new(svc.name.clone(), format_id);
        comp.component_type = ComponentType::Service;

        if let Some(version) = &svc.version {
            comp = comp.with_version(version.clone());
        }
        comp.description.clone_from(&svc.description);
        comp.group.clone_from(&svc.group);

        comp.supplier = svc.provider.as_ref().and_then(organization);

        // Service licenses (same licenseChoice shape as components)
        set_licenses(&mut comp, svc.licenses.as_deref());

        for endpoint in svc.endpoints.iter().flatten() {
            comp.external_refs.push(ExternalReference {
                ref_type: ExternalRefType::Other("endpoint".to_string()),
                url: endpoint.clone(),
                comment: None,
                hashes: Vec::new(),
            });
        }
        comp.external_refs.extend(
            svc.external_references
                .iter()
                .flatten()
                .map(convert_cdx_external_reference),
        );
        if let Some(props) = &svc.properties {
            for prop in props {
                let Some(name) = prop.name.clone() else {
                    continue;
                };
                comp.extensions.properties.push(Property {
                    name,
                    value: prop.value.clone().unwrap_or_default(),
                });
            }
        }

        // The content hash is computed when the document is complete
        // (`refresh_content_hashes`): vulnerabilities, scopes and licences
        // stated elsewhere in it are part of what is hashed.
        comp
    }
}

/// Convert CycloneDX `hashes[]` entries (`{alg, content}`) to the model.
/// Shared by components and external references, JSON and XML alike.
fn convert_cdx_hashes(hashes: Option<&[CdxHash]>) -> Vec<Hash> {
    hashes
        .unwrap_or_default()
        .iter()
        .map(|h| {
            let algorithm = match h.alg.to_uppercase().as_str() {
                "MD5" => HashAlgorithm::Md5,
                "SHA-1" => HashAlgorithm::Sha1,
                "SHA-256" => HashAlgorithm::Sha256,
                "SHA-384" => HashAlgorithm::Sha384,
                "SHA-512" => HashAlgorithm::Sha512,
                "SHA3-256" => HashAlgorithm::Sha3_256,
                "SHA3-384" => HashAlgorithm::Sha3_384,
                "SHA3-512" => HashAlgorithm::Sha3_512,
                "BLAKE2B-256" => HashAlgorithm::Blake2b256,
                "BLAKE2B-384" => HashAlgorithm::Blake2b384,
                "BLAKE2B-512" => HashAlgorithm::Blake2b512,
                "BLAKE3" => HashAlgorithm::Blake3,
                "STREEBOG-256" => HashAlgorithm::Streebog256,
                "STREEBOG-512" => HashAlgorithm::Streebog512,
                other => HashAlgorithm::Other(other.to_string()),
            };
            Hash::new(algorithm, h.content.clone())
        })
        .collect()
}

/// Convert one CycloneDX `externalReferences[]` entry: its type, URL and
/// comment, and the hashes of the referenced content
/// (`externalReference.hashes`, in every schema version from 1.4 to 1.7),
/// which the CRA document-integrity check reads on attestation and
/// certification references.
pub(super) fn convert_cdx_external_reference(r: &CdxExternalReference) -> ExternalReference {
    ExternalReference {
        ref_type: map_cdx_external_ref_type(&r.ref_type),
        url: r.url.clone(),
        comment: r.comment.clone(),
        hashes: convert_cdx_hashes(r.hashes.as_deref()),
    }
}

/// Map a CycloneDX external-reference type string to the normalized enum.
/// Shared by every conversion path that reads `externalReferences` —
/// components, services and CDXA declarations, JSON and XML alike.
///
/// The vocabulary is the `externalReference.type` enum of the CycloneDX
/// schemas (`definitions.externalReference.properties.type` in
/// bom-1.4…1.7.schema.json, `externalReferenceType` in the XSDs). 1.4 has
/// 16 values; 1.5 adds `distribution-intake`, `security-contact`,
/// `model-card` and the assurance-evidence types from `log` to `poam`; 1.6
/// adds `source-distribution`, `electronic-signature`, `digital-signature`
/// and `rfc-9116`; 1.7 adds `patent`, `patent-family`, `patent-assertion`
/// and `citation`.
///
/// Every value with a model variant maps to it, and the variant displays as
/// that same value, so a CycloneDX document round-trips through the model.
/// The rest stay `Other`, verbatim: `source-distribution` (the model's
/// `SourceDistribution` is CycloneDX `distribution`, which is also how the
/// SPDX 2.x parser stores a download location), `poam`,
/// `electronic-signature`, `digital-signature`, `rfc-9116`, `other`, and any
/// unlisted string.
///
/// Until v0.4.0 only 16 values were mapped. Among the ones that were not,
/// `attestation`, `certification-report`, `risk-assessment`,
/// `vulnerability-assertion`, `exploitability-statement` and `build-system`
/// are what the CRA, EUCC, SSDF and PCI DSS checks look for, so no CycloneDX
/// document could satisfy those checks through its external references.
pub(super) fn map_cdx_external_ref_type(ref_type: &str) -> ExternalRefType {
    match ref_type {
        // CycloneDX 1.4
        "vcs" => ExternalRefType::Vcs,
        "issue-tracker" => ExternalRefType::IssueTracker,
        "website" => ExternalRefType::Website,
        "advisories" => ExternalRefType::Advisories,
        "bom" => ExternalRefType::Bom,
        "mailing-list" => ExternalRefType::MailingList,
        "social" => ExternalRefType::Social,
        "chat" => ExternalRefType::Chat,
        "documentation" => ExternalRefType::Documentation,
        "support" => ExternalRefType::Support,
        "distribution" => ExternalRefType::SourceDistribution,
        "license" => ExternalRefType::License,
        "build-meta" => ExternalRefType::BuildMeta,
        "build-system" => ExternalRefType::BuildSystem,
        "release-notes" => ExternalRefType::ReleaseNotes,
        // CycloneDX 1.5
        "distribution-intake" => ExternalRefType::BinaryDistribution,
        "security-contact" => ExternalRefType::SecurityContact,
        "model-card" => ExternalRefType::ModelCard,
        "log" => ExternalRefType::Log,
        "configuration" => ExternalRefType::Configuration,
        "evidence" => ExternalRefType::Evidence,
        "formulation" => ExternalRefType::Formulation,
        "attestation" => ExternalRefType::Attestation,
        "threat-model" => ExternalRefType::ThreatModel,
        "adversary-model" => ExternalRefType::AdversaryModel,
        "risk-assessment" => ExternalRefType::RiskAssessment,
        "vulnerability-assertion" => ExternalRefType::VulnerabilityAssertion,
        "exploitability-statement" => ExternalRefType::ExploitabilityStatement,
        "pentest-report" => ExternalRefType::Pentest,
        "static-analysis-report" => ExternalRefType::StaticAnalysis,
        "dynamic-analysis-report" => ExternalRefType::DynamicAnalysis,
        "runtime-analysis-report" => ExternalRefType::RuntimeAnalysis,
        "component-analysis-report" => ExternalRefType::ComponentAnalysis,
        "maturity-report" => ExternalRefType::Maturity,
        "certification-report" => ExternalRefType::Certification,
        "codified-infrastructure" => ExternalRefType::Codified,
        "quality-metrics" => ExternalRefType::QualityMetrics,
        // CycloneDX 1.7
        "patent" => ExternalRefType::Patent,
        "patent-family" => ExternalRefType::PatentFamily,
        "patent-assertion" => ExternalRefType::PatentAssertion,
        "citation" => ExternalRefType::Citation,
        other => ExternalRefType::Other(other.to_string()),
    }
}

/// The organization a component names as its supplier, manufacturer or
/// provider, with its URLs and contacts.
///
/// An organizationalEntity has no required fields. One that carries only a
/// URL is named by it, rather than dropped; one with neither a name nor a
/// URL is not an organization.
fn organization(entity: &CdxSupplier) -> Option<Organization> {
    let name = entity
        .name
        .clone()
        .or_else(|| entity.url.as_ref().and_then(|urls| urls.first().cloned()))?;
    let mut organization = Organization::new(name);
    organization.urls = entity
        .url
        .iter()
        .flatten()
        .filter(|url| !url.trim().is_empty())
        .cloned()
        .collect();
    organization.contacts = entity
        .contact
        .iter()
        .flatten()
        .map(|contact| Contact {
            name: contact.name.clone(),
            email: contact.email.clone(),
            phone: contact.phone.clone(),
        })
        .collect();
    Some(organization)
}

/// The licences of a component or service: the declared ones, and the one
/// concluded.
///
/// An entry says which it is in its `acknowledgement` (CycloneDX 1.6+);
/// one that says nothing, or a value the format does not define, is
/// declared, as every entry of an earlier version is. Several concluded
/// entries are one conclusion, that all of them apply, joined the way the
/// SPDX writer joins several declared ones.
fn set_licenses(comp: &mut Component, licenses: Option<&[CdxLicenseChoice]>) {
    let mut concluded: Vec<String> = Vec::new();
    let mut add = |expression: String, acknowledgement: Option<&str>| {
        if acknowledgement == Some("concluded") {
            concluded.push(expression);
        } else {
            comp.licenses
                .add_declared(LicenseExpression::new(expression));
        }
    };
    for choice in licenses.into_iter().flatten() {
        if let Some(license) = &choice.license {
            let expression = license
                .id
                .clone()
                .or_else(|| license.name.clone())
                .unwrap_or_else(|| "NOASSERTION".to_string());
            add(expression, license.acknowledgement.as_deref());
        }
        if let Some(expression) = &choice.expression {
            add(expression.clone(), choice.acknowledgement.as_deref());
        }
    }
    if concluded.len() > 1 {
        let joined: Vec<String> = concluded.iter().map(|e| format!("({e})")).collect();
        concluded = vec![joined.join(" AND ")];
    }
    if let Some(expression) = concluded.pop() {
        comp.licenses.concluded = Some(LicenseExpression::new(expression));
    }
}
