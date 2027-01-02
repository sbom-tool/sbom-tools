//! `CycloneDX` SBOM parser.
//!
//! Supports `CycloneDX` versions 1.4, 1.5, 1.6, and 1.7 in JSON and XML formats.

use crate::model::{
    AffirmationSignatory, AttestationAssertion, AttestationDeclarations, AttestationMapEntry,
    CdxaRef, CdxaResolution, Contact, DeclarationTarget, DeclarationTargets, DeclaredAffirmation,
    DeclaredAssessor, DeclaredClaim, DeclaredEvidence, DefinedRequirement, DefinedStandard,
    EvidenceDataItem, SignaturePresence,
};
use crate::model::{
    AlgorithmProperties, CanonicalId, CertificateProperties, CertificationLevel, CipherSuite,
    CompletenessDeclaration, Component, ComponentType, Creator, CreatorType, CryptoAssetType,
    CryptoFunction, CryptoMaterialState, CryptoMaterialType, CryptoMode, CryptoPadding,
    CryptoPrimitive, CryptoProperties, CvssScore, CvssVersion, DependencyEdge, DependencyScope,
    DependencyType, DocumentMetadata, ExecutionEnvironment, ExternalRefType, ExternalReference,
    Hash, HashAlgorithm, Ikev2Transform, Ikev2TransformKind, Ikev2TransformTypes,
    ImplementationPlatform, LicenseExpression, NormalizedSbom, Organization, Property,
    ProtocolProperties, ProtocolType, RelatedCryptoAsset, RelatedCryptoMaterialProperties,
    Remediation, RemediationType, SbomFormat, SecuredBy, Severity, SignatureInfo, VexState,
    VulnerabilityRef, VulnerabilitySource, ikev2_key_exchange_group, is_usable_purl,
};
use crate::parsers::cyclonedx_analysis;
use crate::parsers::traits::{ParseError, SbomParser};
use jiff::Timestamp;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

/// Parser for `CycloneDX` SBOM format
#[allow(dead_code)]
pub struct CycloneDxParser {
    /// Whether to validate strictly
    strict: bool,
}

impl CycloneDxParser {
    /// Create a new `CycloneDX` parser
    #[must_use]
    pub const fn new() -> Self {
        Self { strict: false }
    }

    /// Create a strict parser that validates more thoroughly
    #[must_use]
    pub const fn strict() -> Self {
        Self { strict: true }
    }

    /// Parse a `CycloneDX` BOM from JSON
    fn parse_json(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        let cdx: CycloneDxBom =
            serde_json::from_str(content).map_err(|e| ParseError::JsonError(e.to_string()))?;
        refuse_newer_major(&cdx.spec_version)?;

        Ok(self.convert_to_normalized(cdx))
    }

    /// Parse a `CycloneDX` BOM from a JSON reader.
    ///
    /// `serde_json::from_reader` stops at the first value and would accept bytes
    /// that `from_str` refuses. `Deserializer::end` applies that same trailing-byte
    /// check, so the reader and the string agree.
    pub fn parse_json_reader<R: std::io::Read>(
        &self,
        reader: R,
    ) -> Result<NormalizedSbom, ParseError> {
        let mut deserializer = serde_json::Deserializer::from_reader(reader);
        let cdx = CycloneDxBom::deserialize(&mut deserializer)
            .map_err(|e| ParseError::JsonError(e.to_string()))?;
        deserializer
            .end()
            .map_err(|e| ParseError::JsonError(e.to_string()))?;
        refuse_newer_major(&cdx.spec_version)?;

        Ok(self.convert_to_normalized(cdx))
    }

    /// Parse a `CycloneDX` BOM from XML
    fn parse_xml(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        // The component/service XML models are recursive (nested
        // assemblies), and quick-xml's serde deserializer recurses with
        // no depth limit — without this bound a crafted deeply-nested
        // document aborts the process by stack overflow instead of
        // returning an error. serde_json caps the JSON path at ~128
        // levels; enforce the equivalent here with an iterative pre-scan.
        xml_depth_within_limit(content)?;
        let cdx: CycloneDxBomXml =
            quick_xml::de::from_str(content).map_err(|e| ParseError::XmlError(e.to_string()))?;

        // Convert XML structure to common BOM structure. Metadata,
        // compositions and the signature land in the same fields the JSON
        // path fills, so `convert_metadata` treats both encodings alike.
        let bom = CycloneDxBom {
            bom_format: Some("CycloneDX".to_string()),
            spec_version: xml_spec_version(cdx.xmlns.as_deref(), cdx.version.as_deref()),
            serial_number: cdx.serial_number,
            version: cdx.version.as_deref().and_then(|v| v.parse().ok()),
            metadata: cdx.metadata.map(|m| CdxMetadata {
                timestamp: m.timestamp,
                tools: m.tools.map(CdxToolsXml::into_tools),
                authors: m.authors.map(|w| w.author),
                manufacturer: m.manufacturer,
                manufacture: m.manufacture,
                supplier: m.supplier,
                component: m.component.map(Into::into),
                lifecycles: m.lifecycles.map(|w| w.lifecycle),
                distribution_constraints: m.distribution_constraints,
            }),
            components: cdx
                .components
                .map(|c| c.component.into_iter().map(Into::into).collect()),
            services: cdx
                .services
                .map(|s| s.service.into_iter().map(Into::into).collect()),
            dependencies: cdx
                .dependencies
                .map(|d| d.dependency.into_iter().map(Into::into).collect()),
            vulnerabilities: cdx
                .vulnerabilities
                .map(|v| v.vulnerability.into_iter().map(Into::into).collect()),
            compositions: cdx
                .compositions
                .map(|c| c.composition.into_iter().map(Into::into).collect()),
            // JSON carries one JSF signature object; XML may append several
            // enveloped signatures, and the first stands for the document.
            signature: cdx.signatures.into_iter().next().map(Into::into),
            citations: cdx
                .citations
                .map(|c| c.citation.into_iter().map(Into::into).collect()),
            // CDXA declarations exist in the 1.6 XML schema too, but their
            // XML normalization is deferred: phase 1 ingests JSON only.
            declarations: None,
            definitions: None,
        };
        refuse_newer_major(&bom.spec_version)?;

        Ok(self.convert_to_normalized(bom))
    }

    /// Convert `CycloneDX` BOM to normalized representation
    fn convert_to_normalized(&self, mut cdx: CycloneDxBom) -> NormalizedSbom {
        let document = self.convert_metadata(&cdx);
        let mut sbom = NormalizedSbom::new(document);

        // Convert components
        let mut id_map: HashMap<String, CanonicalId> = HashMap::new();
        // Secondary ref-resolution keys: real-world emitters frequently use a
        // component's purl (not its bom-ref) in dependencies[].ref/dependsOn
        // and vulnerabilities[].affects[].ref — especially when components
        // declare no bom-ref at all. Collected during the component walk and
        // merged into `id_map` afterwards so genuine bom-refs always win.
        let mut purl_fallbacks: Vec<(String, CanonicalId)> = Vec::new();

        // Nested assemblies of the primary component join the component
        // walk below, parented to it.
        let meta_children = cdx
            .metadata
            .as_mut()
            .and_then(|m| m.component.as_mut())
            .and_then(|c| c.components.take());
        let mut primary_id: Option<CanonicalId> = None;

        // Handle metadata.component as primary/root product component (CRA requirement)
        if let Some(meta) = &cdx.metadata
            && let Some(meta_comp) = &meta.component
        {
            let mut comp = self.convert_component(meta_comp);
            let bom_ref = meta_comp
                .bom_ref
                .clone()
                .unwrap_or_else(|| comp.name.clone());
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            id_map.insert(bom_ref, canonical_id.clone());
            if let Some(purl) = meta_comp.purl.as_ref().filter(|p| is_usable_purl(p)) {
                purl_fallbacks.push((purl.clone(), canonical_id.clone()));
            }
            primary_id = Some(canonical_id.clone());

            // Set as primary component
            sbom.set_primary_component(canonical_id);

            // Extract security contact from primary component's external
            // references. The disclosure URL follows the rule every parser
            // shares (`lift_disclosure_url`, once the component is added).
            for ext_ref in &comp.external_refs {
                if ext_ref.ref_type == ExternalRefType::SecurityContact {
                    sbom.document.security_contact = Some(ext_ref.url.clone());
                }
            }

            // Extract support_end_date from primary component properties
            if let Some(props) = &meta_comp.properties {
                for prop in props {
                    // `name`/`value` are optional in the schema; entries
                    // missing either cannot carry a support-end date.
                    let (Some(name), Some(value)) = (&prop.name, &prop.value) else {
                        continue;
                    };
                    let name_lower = name.to_lowercase();
                    if name_lower.contains("endofsupport")
                        || name_lower.contains("end-of-support")
                        || name_lower.contains("eol")
                        || name_lower.contains("supportend")
                        || name_lower.contains("support_end")
                    {
                        if let Ok(dt) = crate::utils::time::parse_rfc3339(value) {
                            sbom.document.support_end_date = Some(dt);
                        } else if let Ok(dt) = crate::utils::time::parse_date(value) {
                            sbom.document.support_end_date =
                                Some(crate::utils::time::midnight_utc(dt));
                        }
                    }
                }
            }

            sbom.add_component_deferred(comp);
            super::lift_disclosure_url(&mut sbom);
        }

        // Build scope map from bom-ref to DependencyScope
        let mut scope_map: HashMap<String, DependencyScope> = HashMap::new();

        // Convert components, walking nested assemblies (component.components)
        // with an explicit worklist: nested components are real inventory and
        // their bom-refs participate in dependencies and vulnerability
        // affects — dropping them undercounted the SBOM and silently
        // discarded the edges and vulns that referenced them. Iteration is
        // bounded by element count (no recursion, so hostile nesting depth
        // cannot overflow the stack). Each entry carries its container's id
        // so the assembly hierarchy is preserved as Contains edges.
        //
        // The worklist holds the lists themselves, each with its container's
        // id, and takes the next component from the innermost one: the
        // components of a document are read where they are, never copied to
        // a second list. The order is the document's, each assembly's
        // children right after it; the primary component's children first.
        let mut comp_lists: Vec<(Option<CanonicalId>, std::vec::IntoIter<CdxComponent>)> =
            Vec::new();
        if let Some(components) = cdx.components.take() {
            // The map of components grows once, not by doubling as they
            // arrive: a doubling holds the old and the new table at once.
            sbom.components.reserve(components.len());
            comp_lists.push((None, components.into_iter()));
        }
        if let Some(children) = meta_children {
            comp_lists.push((primary_id.clone(), children.into_iter()));
        }
        while let Some((parent, list)) = comp_lists.last_mut() {
            let Some(mut cdx_comp) = list.next() else {
                comp_lists.pop();
                continue;
            };
            let parent = parent.clone();
            let children = cdx_comp.components.take();
            let mut comp = self.convert_component(&cdx_comp);
            let bom_ref = cdx_comp
                .bom_ref
                .clone()
                .unwrap_or_else(|| comp.name.clone());
            // The component's scope also marks the dependency edges to it.
            if let Some(scope) = &comp.scope {
                scope_map.insert(bom_ref.clone(), scope.clone());
            }
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            id_map.insert(bom_ref, canonical_id.clone());
            if let Some(purl) = cdx_comp.purl.as_ref().filter(|p| is_usable_purl(p)) {
                purl_fallbacks.push((purl.clone(), canonical_id.clone()));
            }
            if let Some(parent_id) = parent {
                sbom.add_edge(DependencyEdge::new(
                    parent_id,
                    canonical_id.clone(),
                    DependencyType::Contains,
                ));
            }
            sbom.add_component_deferred(comp);
            if let Some(children) = children {
                comp_lists.push((Some(canonical_id), children.into_iter()));
            }
        }

        // Convert services (SaaSBOM, 1.4+): they carry bom-refs that
        // participate in dependencies and vulnerability affects, so they
        // must join the inventory and id_map like components. Nested
        // services walk the same worklist pattern.
        let mut svc_stack: Vec<(Option<CanonicalId>, CdxService)> = Vec::new();
        if let Some(services) = cdx.services.take() {
            for s in services.into_iter().rev() {
                svc_stack.push((None, s));
            }
        }
        while let Some((parent, mut svc)) = svc_stack.pop() {
            let children = svc.services.take();
            let mut comp = self.convert_service(&svc);
            let bom_ref = svc.bom_ref.clone().unwrap_or_else(|| comp.name.clone());
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            id_map.insert(bom_ref, canonical_id.clone());
            if let Some(parent_id) = parent {
                sbom.add_edge(DependencyEdge::new(
                    parent_id,
                    canonical_id.clone(),
                    DependencyType::Contains,
                ));
            }
            sbom.add_component_deferred(comp);
            for child in children.into_iter().flatten().rev() {
                svc_stack.push((Some(canonical_id.clone()), child));
            }
        }

        // Every component is in: sort the value lists of those the document
        // lists more than once (once, here, not at each repeat).
        sbom.settle_duplicates();

        // Merge purl fallback keys now that every bom-ref is registered:
        // a purl key must never shadow a real bom-ref, and the earliest
        // component wins among purl duplicates (deterministic walk order).
        for (purl, cid) in purl_fallbacks {
            id_map.entry(purl).or_insert(cid);
        }

        // CDXA (CycloneDX 1.6+): normalize `declarations` and
        // `definitions.standards` into the typed attestation-evidence model.
        // Gated on specVersion >= 1.6 — CDXA was introduced in 1.6 and
        // parsers must not probe for it on earlier documents (its absence is
        // never a violation; attestation evidence is additive). Runs after
        // the purl-fallback merge so claim targets resolve through the same
        // id_map as dependencies and vulnerability affects. Documents
        // without these sections keep `extensions.declarations = None`, so
        // their serialized output is unchanged.
        if cdx_supports_cdxa(&cdx.spec_version)
            && (cdx.declarations.is_some()
                || cdx
                    .definitions
                    .as_ref()
                    .is_some_and(|d| d.standards.as_ref().is_some_and(|s| !s.is_empty())))
        {
            sbom.extensions.declarations = Some(convert_declarations(
                cdx.declarations.take(),
                cdx.definitions.take(),
                &id_map,
            ));
        }

        // Convert dependencies, attaching scope from component metadata
        if let Some(deps) = cdx.dependencies {
            for dep in deps {
                if let Some(from_id) = id_map.get(&dep.ref_field) {
                    // CycloneDX: an entry with an empty dependsOn positively
                    // asserts "this component has no dependencies". Preserve
                    // that assertion so graph-completeness checks don't
                    // mistake it for a missing relationship.
                    let declared_empty = dep.depends_on.as_ref().is_none_or(Vec::is_empty)
                        && dep.provides.as_ref().is_none_or(Vec::is_empty);
                    if declared_empty && let Some(comp) = sbom.components.get_mut(from_id) {
                        comp.extensions.properties.push(crate::model::Property {
                            name: super::DECLARED_NO_DEPENDENCIES_PROPERTY.to_string(),
                            value: "true".to_string(),
                        });
                    }
                    for depends_on in dep.depends_on.unwrap_or_default() {
                        if let Some(to_id) = id_map.get(&depends_on) {
                            // Infer relationship type from scope when available.
                            // CycloneDX scope "optional" → OptionalDependsOn,
                            // "excluded" → DependsOn (kept as marker via scope field).
                            let dep_type = scope_map.get(&depends_on).map_or(
                                DependencyType::DependsOn,
                                |scope| match scope {
                                    DependencyScope::Optional => DependencyType::OptionalDependsOn,
                                    _ => DependencyType::DependsOn,
                                },
                            );
                            let mut edge =
                                DependencyEdge::new(from_id.clone(), to_id.clone(), dep_type);
                            if let Some(scope) = scope_map.get(&depends_on) {
                                edge = edge.with_scope(scope.clone());
                            }
                            sbom.add_edge(edge);
                        }
                    }
                    // CycloneDX 1.7: "provides" — library implements/contains crypto assets
                    for provided in dep.provides.unwrap_or_default() {
                        if let Some(to_id) = id_map.get(&provided) {
                            sbom.add_edge(DependencyEdge::new(
                                from_id.clone(),
                                to_id.clone(),
                                DependencyType::Provides,
                            ));
                        }
                    }
                }
            }
        }

        // Convert vulnerabilities
        if let Some(vulns) = cdx.vulnerabilities {
            for (index, vuln) in vulns.iter().enumerate() {
                self.apply_vulnerability(&mut sbom, vuln, index, &id_map);
            }
        }

        // Store citations in format extensions for lossless preservation (1.7+)
        if let Some(citations) = &cdx.citations
            && !citations.is_empty()
            && let Ok(citations_json) = serde_json::to_value(
                citations
                    .iter()
                    .map(|c| {
                        serde_json::json!({
                            "timestamp": c.timestamp,
                            "attributedTo": c.attributed_to,
                            "process": c.process,
                            "note": c.note,
                            "pointers": c.pointers,
                            "expressions": c.expressions,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
        {
            sbom.extensions.cyclonedx = Some(serde_json::json!({ "citations": citations_json }));
        }

        // Vulnerabilities and VEX were attached after component conversion
        // computed each content hash. Hash what each component holds now:
        // without it a change in vulnerabilities alone is invisible to the
        // diff's modified-component gate and the incremental cache key.
        sbom.refresh_content_hashes();
        sbom
    }

    /// Convert `CycloneDX` metadata to `DocumentMetadata`
    fn convert_metadata(&self, cdx: &CycloneDxBom) -> DocumentMetadata {
        // Deterministic fallback: a document with a missing or invalid
        // timestamp must hash identically on every parse (created is folded
        // into the content hash; Timestamp::now() here made every parse of such a
        // document content-unique, defeating diff identity and the
        // incremental cache). Epoch is an honest "unknown" sentinel rather
        // than a fabricated parse time. An invalid value is kept, so the
        // checks report it as unparseable rather than missing.
        let (created, created_unparsed) = DocumentMetadata::parse_created(
            cdx.metadata.as_ref().and_then(|m| m.timestamp.as_deref()),
        );

        let mut creators = Vec::new();
        if let Some(meta) = &cdx.metadata {
            if let Some(tools) = &meta.tools {
                for tool in tools {
                    creators.push(Creator {
                        creator_type: CreatorType::Tool,
                        name: format!(
                            "{} {}",
                            tool.name.as_deref().unwrap_or("unknown"),
                            tool.version.as_deref().unwrap_or("")
                        )
                        .trim()
                        .to_string(),
                        email: None,
                    });
                }
            }
            // metadata.authors are the people/orgs responsible for the document.
            // Preserve them as Person creators so document-level author changes
            // surface in the diff (previously these were parsed but dropped).
            if let Some(authors) = &meta.authors {
                for author in authors {
                    let name = author
                        .name
                        .clone()
                        .or_else(|| author.email.clone())
                        .unwrap_or_else(|| "unknown".to_string());
                    creators.push(Creator {
                        creator_type: CreatorType::Person,
                        name,
                        email: author.email.clone(),
                    });
                }
            }
            // metadata.manufacturer (1.5+; deprecated pre-1.6 spelling:
            // metadata.manufacture) is the organization that created the BOM
            // — BSI TR-03183-2 v2.1.0 Table 8's canonical CycloneDX mapping
            // for the required "Creator of the SBOM". Map it to an
            // Organization creator; previously it was silently dropped, so
            // documents expressing their creator exactly as the TR
            // prescribes false-failed the §5.2.1 gate.
            if let Some(manufacturer) = meta.manufacturer.as_ref().or(meta.manufacture.as_ref()) {
                let email = manufacturer
                    .contact
                    .as_ref()
                    .and_then(|cs| cs.iter().find_map(|c| c.email.clone()));
                let mut name = manufacturer
                    .name
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                // Creators carry no URL field: when no contact email exists,
                // fold the first URL into the name so the TR's email-or-URL
                // fallback stays discernible downstream (BSI §5.2.1 contact
                // detection looks for "://" in the creator name).
                if email.is_none()
                    && let Some(url) = manufacturer
                        .url
                        .as_ref()
                        .and_then(|urls| urls.iter().find(|u| !u.is_empty()))
                {
                    name = format!("{name} ({url})");
                }
                creators.push(Creator {
                    creator_type: CreatorType::Organization,
                    name,
                    email,
                });
            }
        }

        // Extract lifecycle phase from CycloneDX 1.5+ metadata
        let lifecycle_phase = cdx
            .metadata
            .as_ref()
            .and_then(|m| m.lifecycles.as_ref())
            .and_then(|lcs| lcs.first())
            .and_then(|lc| lc.phase.clone().or_else(|| lc.name.clone()));

        // Extract completeness declaration from compositions
        let completeness_declaration =
            declared_completeness(cdx.compositions.as_deref().unwrap_or_default());

        // The document's signature, by the rule the attestations follow: one
        // signature, several `signers` or a `chain`. An object that signs
        // nothing is kept, so that a report can say the value is missing.
        let signature = cdx
            .signature
            .as_ref()
            .filter(|jsf| jsf.is_object())
            .map(|jsf| {
                let signed = SignaturePresence::from_jsf(jsf);
                let has_value = signed.is_some();
                let algorithm = match signed {
                    Some(signature) => signature.algorithm,
                    None => jsf["algorithm"].as_str().map(String::from),
                };
                SignatureInfo {
                    algorithm: algorithm.unwrap_or_else(|| "unknown".to_string()),
                    has_value,
                }
            });

        // Extract distribution classification from 1.7+ metadata
        let distribution_classification = cdx
            .metadata
            .as_ref()
            .and_then(|m| m.distribution_constraints.as_ref())
            .and_then(|dc| dc.tlp.clone());

        // Count citations for provenance tracking (1.7+)
        let citations_count = cdx.citations.as_ref().map_or(0, Vec::len);

        // metadata.supplier: the organization that supplied the described
        // component. As for a component supplier, it may carry only a URL.
        let supplier = cdx
            .metadata
            .as_ref()
            .and_then(|m| m.supplier.as_ref())
            .and_then(|entity| {
                let urls: Vec<String> = entity
                    .url
                    .iter()
                    .flatten()
                    .filter(|u| !u.trim().is_empty())
                    .cloned()
                    .collect();
                let name = entity.name.clone().or_else(|| urls.first().cloned())?;
                let contacts = entity
                    .contact
                    .iter()
                    .flatten()
                    .map(|c| Contact {
                        name: c.name.clone(),
                        email: c.email.clone(),
                        phone: c.phone.clone(),
                    })
                    .collect();
                Some(Organization {
                    name,
                    urls,
                    contacts,
                })
            });

        DocumentMetadata {
            format: SbomFormat::CycloneDx,
            format_version: cdx.spec_version.clone(),
            spec_version: cdx.spec_version.clone(),
            serial_number: cdx.serial_number.clone(),
            // Top-level `version`: the BOM revision counter (defaults to 1 in
            // the spec, but absence is preserved as None rather than invented).
            doc_version: cdx.version,
            created,
            created_unparsed,
            creators,
            supplier,
            name: cdx
                .metadata
                .as_ref()
                .and_then(|m| m.component.as_ref())
                .map(|c| c.name.clone()),
            security_contact: None,
            vulnerability_disclosure_url: None,
            support_end_date: None,
            lifecycle_phase,
            completeness_declaration,
            signature,
            distribution_classification,
            profile_conformance: Vec::new(),
            citations_count,
        }
    }

    /// Convert a `CycloneDX` component to normalized Component
    fn convert_component(&self, cdx: &CdxComponent) -> Component {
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

    /// Convert CycloneDX crypto properties to canonical model.
    fn convert_crypto_properties(cdx: &CdxCryptoProperties) -> CryptoProperties {
        let asset_type =
            cdx.asset_type
                .as_deref()
                .map_or(CryptoAssetType::Other("unknown".to_string()), |s| match s {
                    "algorithm" => CryptoAssetType::Algorithm,
                    "certificate" => CryptoAssetType::Certificate,
                    "related-crypto-material" => CryptoAssetType::RelatedCryptoMaterial,
                    "protocol" => CryptoAssetType::Protocol,
                    other => CryptoAssetType::Other(other.to_string()),
                });

        let mut props = CryptoProperties::new(asset_type);
        props.oid.clone_from(&cdx.oid);

        if let Some(algo) = &cdx.algorithm_properties {
            props.algorithm_properties = Some(Self::convert_algorithm_properties(algo));
        }
        if let Some(cert) = &cdx.certificate_properties {
            props.certificate_properties = Some(Self::convert_certificate_properties(cert));
        }
        if let Some(mat) = &cdx.related_crypto_material_properties {
            props.related_crypto_material_properties =
                Some(Self::convert_related_crypto_material_properties(mat));
        }
        if let Some(proto) = &cdx.protocol_properties {
            props.protocol_properties = Some(Self::convert_protocol_properties(proto));
        }

        props
    }

    fn convert_algorithm_properties(cdx: &CdxAlgorithmProperties) -> AlgorithmProperties {
        let primitive = cdx
            .primitive
            .as_deref()
            .map_or(CryptoPrimitive::Unknown, |s| match s {
                "ae" => CryptoPrimitive::Ae,
                "block-cipher" => CryptoPrimitive::BlockCipher,
                "stream-cipher" => CryptoPrimitive::StreamCipher,
                "hash" => CryptoPrimitive::Hash,
                "mac" => CryptoPrimitive::Mac,
                "signature" => CryptoPrimitive::Signature,
                "pke" => CryptoPrimitive::Pke,
                "kem" => CryptoPrimitive::Kem,
                "kdf" => CryptoPrimitive::Kdf,
                "key-agree" => CryptoPrimitive::KeyAgree,
                "xof" => CryptoPrimitive::Xof,
                "drbg" => CryptoPrimitive::Drbg,
                "combiner" => CryptoPrimitive::Combiner,
                "unknown" => CryptoPrimitive::Unknown,
                other => CryptoPrimitive::Other(other.to_string()),
            });

        let mut algo = AlgorithmProperties::new(primitive);
        algo.algorithm_family.clone_from(&cdx.algorithm_family);
        algo.parameter_set_identifier
            .clone_from(&cdx.parameter_set_identifier);
        algo.classical_security_level = cdx.classical_security_level;
        algo.nist_quantum_security_level = cdx.nist_quantum_security_level;
        // CycloneDX 1.7 `ellipticCurve` wins over the 1.6 `curve` it
        // deprecates; a blank 1.7 value must not hide a real 1.6 one.
        algo.elliptic_curve = first_non_blank([&cdx.elliptic_curve, &cdx.curve]);

        if let Some(mode) = cdx.mode.as_deref() {
            algo.mode = Some(match mode {
                "ecb" => CryptoMode::Ecb,
                "cbc" => CryptoMode::Cbc,
                "ofb" => CryptoMode::Ofb,
                "cfb" => CryptoMode::Cfb,
                "ctr" => CryptoMode::Ctr,
                "gcm" => CryptoMode::Gcm,
                "ccm" => CryptoMode::Ccm,
                "xts" => CryptoMode::Xts,
                other => CryptoMode::Other(other.to_string()),
            });
        }

        if let Some(padding) = cdx.padding.as_deref() {
            algo.padding = Some(match padding {
                "pkcs5" => CryptoPadding::Pkcs5,
                "oaep" => CryptoPadding::Oaep,
                "pss" => CryptoPadding::Pss,
                other => CryptoPadding::Other(other.to_string()),
            });
        }

        if let Some(funcs) = &cdx.crypto_functions {
            algo.crypto_functions = funcs
                .iter()
                .map(|s| match s.as_str() {
                    "keygen" => CryptoFunction::Keygen,
                    "encrypt" => CryptoFunction::Encrypt,
                    "decrypt" => CryptoFunction::Decrypt,
                    "sign" => CryptoFunction::Sign,
                    "verify" => CryptoFunction::Verify,
                    "digest" => CryptoFunction::Digest,
                    "tag" => CryptoFunction::Tag,
                    "keyderive" => CryptoFunction::KeyDerive,
                    "encapsulate" => CryptoFunction::Encapsulate,
                    "decapsulate" => CryptoFunction::Decapsulate,
                    "wrap" => CryptoFunction::Wrap,
                    "unwrap" => CryptoFunction::Unwrap,
                    other => CryptoFunction::Other(other.to_string()),
                })
                .collect();
        }

        if let Some(env) = cdx.execution_environment.as_deref() {
            algo.execution_environment = Some(match env {
                "software-plain-ram" => ExecutionEnvironment::SoftwarePlainRam,
                "software-encrypted-ram" => ExecutionEnvironment::SoftwareEncryptedRam,
                "software-tee" => ExecutionEnvironment::SoftwareTee,
                "hardware" => ExecutionEnvironment::Hardware,
                other => ExecutionEnvironment::Other(other.to_string()),
            });
        }

        if let Some(platform) = cdx.implementation_platform.as_deref() {
            algo.implementation_platform = Some(match platform {
                "x86_32" => ImplementationPlatform::X86_32,
                "x86_64" => ImplementationPlatform::X86_64,
                "armv7-a" => ImplementationPlatform::Armv7A,
                "armv7-m" => ImplementationPlatform::Armv7M,
                "armv8-a" => ImplementationPlatform::Armv8A,
                "s390x" => ImplementationPlatform::S390x,
                "generic" => ImplementationPlatform::Generic,
                other => ImplementationPlatform::Other(other.to_string()),
            });
        }

        if let Some(levels) = &cdx.certification_level {
            algo.certification_level = levels
                .iter()
                .map(|s| match s.as_str() {
                    "none" => CertificationLevel::None,
                    "fips140-1-l1" => CertificationLevel::Fips140_1L1,
                    "fips140-1-l2" => CertificationLevel::Fips140_1L2,
                    "fips140-1-l3" => CertificationLevel::Fips140_1L3,
                    "fips140-1-l4" => CertificationLevel::Fips140_1L4,
                    "fips140-2-l1" => CertificationLevel::Fips140_2L1,
                    "fips140-2-l2" => CertificationLevel::Fips140_2L2,
                    "fips140-2-l3" => CertificationLevel::Fips140_2L3,
                    "fips140-2-l4" => CertificationLevel::Fips140_2L4,
                    "fips140-3-l1" => CertificationLevel::Fips140_3L1,
                    "fips140-3-l2" => CertificationLevel::Fips140_3L2,
                    "fips140-3-l3" => CertificationLevel::Fips140_3L3,
                    "fips140-3-l4" => CertificationLevel::Fips140_3L4,
                    "cc-eal1" => CertificationLevel::CcEal1,
                    "cc-eal2" => CertificationLevel::CcEal2,
                    "cc-eal3" => CertificationLevel::CcEal3,
                    "cc-eal4" => CertificationLevel::CcEal4,
                    "cc-eal5" => CertificationLevel::CcEal5,
                    "cc-eal6" => CertificationLevel::CcEal6,
                    "cc-eal7" => CertificationLevel::CcEal7,
                    other => CertificationLevel::Other(other.to_string()),
                })
                .collect();
        }

        algo
    }

    fn convert_certificate_properties(cdx: &CdxCertificateProperties) -> CertificateProperties {
        let mut cert = CertificateProperties::new();
        cert.subject_name.clone_from(&cdx.subject_name);
        cert.issuer_name.clone_from(&cdx.issuer_name);
        cert.not_valid_before = cdx
            .not_valid_before
            .as_deref()
            .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());
        cert.not_valid_after = cdx
            .not_valid_after
            .as_deref()
            .and_then(|s| crate::utils::time::parse_rfc3339(s).ok());
        cert.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        // The deprecated single-ref fields stay populated for consumers that
        // read them, falling back to the first matching 1.7 typed reference.
        cert.signature_algorithm_ref = cdx
            .signature_algorithm_ref
            .clone()
            .or_else(|| first_related_ref(&cert.related_crypto_assets, "algorithm"));
        cert.subject_public_key_ref = cdx
            .subject_public_key_ref
            .clone()
            .or_else(|| first_related_ref(&cert.related_crypto_assets, "publicKey"));
        cert.certificate_format.clone_from(&cdx.certificate_format);
        cert.certificate_extension =
            first_non_blank([&cdx.certificate_file_extension, &cdx.certificate_extension]);
        cert
    }

    fn convert_related_crypto_material_properties(
        cdx: &CdxRelatedCryptoMaterialProperties,
    ) -> RelatedCryptoMaterialProperties {
        let material_type = cdx
            .material_type
            .as_deref()
            .map_or(CryptoMaterialType::Unknown, |s| match s {
                "public-key" => CryptoMaterialType::PublicKey,
                "private-key" => CryptoMaterialType::PrivateKey,
                "symmetric-key" => CryptoMaterialType::SymmetricKey,
                "secret-key" => CryptoMaterialType::SecretKey,
                "key-pair" => CryptoMaterialType::KeyPair,
                "ciphertext" => CryptoMaterialType::Ciphertext,
                "signature" => CryptoMaterialType::Signature,
                "digest" => CryptoMaterialType::Digest,
                "initialization-vector" => CryptoMaterialType::Iv,
                "nonce" => CryptoMaterialType::Nonce,
                "seed" => CryptoMaterialType::Seed,
                "salt" => CryptoMaterialType::Salt,
                "shared-secret" => CryptoMaterialType::SharedSecret,
                "tag" => CryptoMaterialType::Tag,
                "password" => CryptoMaterialType::Password,
                "credential" => CryptoMaterialType::Credential,
                "token" => CryptoMaterialType::Token,
                "unknown" => CryptoMaterialType::Unknown,
                other => CryptoMaterialType::Other(other.to_string()),
            });

        let mut mat = RelatedCryptoMaterialProperties::new(material_type);
        mat.id.clone_from(&cdx.id);
        mat.size = cdx.size;
        mat.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        mat.algorithm_ref = cdx
            .algorithm_ref
            .clone()
            .or_else(|| first_related_ref(&mat.related_crypto_assets, "algorithm"));
        mat.format.clone_from(&cdx.format);

        if let Some(state) = cdx.state.as_deref() {
            // Unknown/unrecognized state stays None: defaulting to Active
            // asserts key material is live/usable, a dangerous claim to
            // fabricate from a typo or hostile value.
            mat.state = match state {
                "pre-activation" => Some(CryptoMaterialState::PreActivation),
                "active" => Some(CryptoMaterialState::Active),
                "suspended" => Some(CryptoMaterialState::Suspended),
                "deactivated" => Some(CryptoMaterialState::Deactivated),
                "compromised" => Some(CryptoMaterialState::Compromised),
                "destroyed" => Some(CryptoMaterialState::Destroyed),
                _ => None,
            };
        }

        if let Some(sb) = &cdx.secured_by {
            mat.secured_by = Some(SecuredBy {
                mechanism: sb.mechanism.clone().unwrap_or_default(),
                algorithm_ref: sb.algorithm_ref.clone(),
            });
        }

        let parse_dt = |s: &Option<String>| -> Option<Timestamp> {
            s.as_deref()
                .and_then(|v| crate::utils::time::parse_rfc3339(v).ok())
        };
        mat.creation_date = parse_dt(&cdx.creation_date);
        mat.activation_date = parse_dt(&cdx.activation_date);
        mat.update_date = parse_dt(&cdx.update_date);
        mat.expiration_date = parse_dt(&cdx.expiration_date);

        mat
    }

    fn convert_ikev2_transform_types(cdx: &CdxIkev2TransformTypes) -> Ikev2TransformTypes {
        let lists = [
            (Ikev2TransformKind::Encr, &cdx.encr),
            (Ikev2TransformKind::Prf, &cdx.prf),
            (Ikev2TransformKind::Integ, &cdx.integ),
            (Ikev2TransformKind::Ke, &cdx.ke),
            (Ikev2TransformKind::Auth, &cdx.auth),
            (Ikev2TransformKind::Addke1, &cdx.addke1),
            (Ikev2TransformKind::Addke2, &cdx.addke2),
            (Ikev2TransformKind::Addke3, &cdx.addke3),
            (Ikev2TransformKind::Addke4, &cdx.addke4),
            (Ikev2TransformKind::Addke5, &cdx.addke5),
            (Ikev2TransformKind::Addke6, &cdx.addke6),
            (Ikev2TransformKind::Addke7, &cdx.addke7),
        ];
        let transforms: Vec<Ikev2Transform> = lists
            .into_iter()
            .flat_map(|(kind, entries)| {
                entries.iter().map(move |t| Ikev2Transform {
                    kind,
                    name: first_non_blank([&t.name]),
                    key_length: t.key_length,
                    group: t.group,
                    algorithm_ref: first_non_blank([&t.algorithm]),
                })
            })
            .filter(|t| t.name.is_some() || t.group.is_some() || t.algorithm_ref.is_some())
            .collect();

        // One display/compat identifier per transform: reference, else name,
        // else the key-exchange group.
        let ids = |kind: Ikev2TransformKind| -> Vec<String> {
            transforms
                .iter()
                .filter(|t| t.kind == kind)
                .filter_map(|t| {
                    t.algorithm_ref
                        .clone()
                        .or_else(|| t.name.clone())
                        .or_else(|| {
                            t.group.map(|g| match ikev2_key_exchange_group(g) {
                                Some((family, Some(param))) => format!("{family}-{param}"),
                                Some((family, None)) => family.to_string(),
                                None => format!("IKEv2 group {g}"),
                            })
                        })
                })
                .collect()
        };

        Ikev2TransformTypes {
            encr: ids(Ikev2TransformKind::Encr),
            prf: ids(Ikev2TransformKind::Prf),
            integ: ids(Ikev2TransformKind::Integ),
            ke: ids(Ikev2TransformKind::Ke),
            auth: ids(Ikev2TransformKind::Auth),
            transforms,
        }
    }

    fn convert_protocol_properties(cdx: &CdxProtocolProperties) -> ProtocolProperties {
        let protocol_type =
            cdx.protocol_type
                .as_deref()
                .map_or(ProtocolType::Unknown, |s| match s {
                    "tls" => ProtocolType::Tls,
                    "dtls" => ProtocolType::Dtls,
                    "ipsec" => ProtocolType::Ipsec,
                    "ssh" => ProtocolType::Ssh,
                    "srtp" => ProtocolType::Srtp,
                    "wireguard" => ProtocolType::Wireguard,
                    "ikev1" => ProtocolType::Ikev1,
                    "ikev2" => ProtocolType::Ikev2,
                    "zrtp" => ProtocolType::Zrtp,
                    "mikey" => ProtocolType::Mikey,
                    "ike" => ProtocolType::Ike,
                    "sstp" => ProtocolType::Sstp,
                    "wpa" => ProtocolType::Wpa,
                    "quic" => ProtocolType::Quic,
                    "eap-aka" => ProtocolType::EapAka,
                    "eap-aka-prime" => ProtocolType::EapAkaPrime,
                    "prins" => ProtocolType::Prins,
                    "5g-aka" => ProtocolType::FiveGAka,
                    "unknown" => ProtocolType::Unknown,
                    other => ProtocolType::Other(other.to_string()),
                });

        let mut proto = ProtocolProperties::new(protocol_type);
        proto.version.clone_from(&cdx.version);

        if let Some(suites) = &cdx.cipher_suites {
            proto.cipher_suites = suites
                .iter()
                .map(|s| CipherSuite {
                    name: s.name.clone(),
                    algorithms: s.algorithms.clone().unwrap_or_default(),
                    identifiers: s.identifiers.clone().unwrap_or_default(),
                    tls_groups: s.tls_groups.clone().unwrap_or_default(),
                    tls_signature_schemes: s.tls_signature_schemes.clone().unwrap_or_default(),
                })
                .collect();
        }

        if let Some(ike) = &cdx.ikev2_transform_types {
            proto.ikev2_transform_types = Some(Self::convert_ikev2_transform_types(ike));
        }

        // `cryptoRefArray` (1.6) and `relatedCryptographicAssets` (1.7) may
        // both be present while the former is deprecated: judge the union.
        proto.related_crypto_assets =
            convert_related_crypto_assets(&cdx.related_cryptographic_assets);
        let mut refs: Vec<String> = Vec::new();
        for r in cdx
            .crypto_ref_array
            .iter()
            .flatten()
            .chain(proto.related_crypto_assets.iter().map(|a| &a.bom_ref))
        {
            if !refs.contains(r) {
                refs.push(r.clone());
            }
        }
        proto.crypto_ref_array = refs;
        proto
    }

    /// Convert a `CycloneDX` service (SaaSBOM, 1.4+) to a normalized
    /// Component. The normalized model has no first-class service kind, so
    /// services map to `ComponentType::Service`, with provider →
    /// supplier and endpoints preserved as external references.
    fn convert_service(&self, svc: &CdxService) -> Component {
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

    /// Apply vulnerability information to components. `index` is the
    /// entry's position in the document's vulnerabilities array, used to
    /// disambiguate fully-anonymous records.
    fn apply_vulnerability(
        &self,
        sbom: &mut NormalizedSbom,
        vuln: &CdxVulnerability,
        index: usize,
        id_map: &HashMap<String, CanonicalId>,
    ) {
        // vulnerability.id is optional per the schema (a record may be
        // identified via references or source only): fall back to the
        // first reference that carries an id — and in that case take THAT
        // reference's source too, so the id isn't attributed to the wrong
        // database. A fully-anonymous record gets an index-disambiguated
        // UNKNOWN-{n} id: a shared literal would collide in id-keyed
        // consumers and silently merge distinct vulnerabilities.
        let fallback_ref = if vuln.id.is_none() {
            vuln.references.iter().flatten().find(|r| r.id.is_some())
        } else {
            None
        };
        let id = vuln
            .id
            .clone()
            .or_else(|| fallback_ref.and_then(|r| r.id.clone()))
            .unwrap_or_else(|| format!("UNKNOWN-{index}"));

        // vulnerabilitySource has no required fields: a source may carry
        // only a URL — keep it rather than fabricating a name.
        let source_field = vuln
            .source
            .as_ref()
            .or_else(|| fallback_ref.and_then(|r| r.source.as_ref()));
        let source = source_field.map_or(VulnerabilitySource::Cve, |s| {
            match s.name.as_deref().map(str::to_lowercase).as_deref() {
                Some("nvd") => VulnerabilitySource::Nvd,
                Some("ghsa" | "github") => VulnerabilitySource::Ghsa,
                Some("osv") => VulnerabilitySource::Osv,
                Some("snyk") => VulnerabilitySource::Snyk,
                Some(other) => VulnerabilitySource::Other(other.to_string()),
                None => VulnerabilitySource::Other(
                    s.url.clone().unwrap_or_else(|| "unknown".to_string()),
                ),
            }
        });
        let mut vuln_ref = VulnerabilityRef::new(id, source);
        // `references` are the same vulnerability's ids in other databases.
        // Keep them: KEV and EPSS are keyed by CVE id, and a VEX statement
        // may name any of them. `add_alias` skips the record's own id.
        for reference in vuln.references.iter().flatten() {
            if let Some(alias) = &reference.id {
                vuln_ref.add_alias(alias);
            }
        }
        vuln_ref.description = super::capped_description(&vuln.description);
        // `created` is when the record entered its database, not when it
        // was published: it is not taken for the publication date.
        vuln_ref.published = vuln.published.as_deref().and_then(vulnerability_date);
        vuln_ref.modified = vuln.updated.as_deref().and_then(vulnerability_date);

        // Parse CVSS scores
        if let Some(ratings) = &vuln.ratings {
            for rating in ratings {
                // Only CVSS methods produce a CVSS score; OWASP/SSVC/etc. are
                // different scoring systems and must not be mislabeled as CVSS.
                let version = match rating.method.as_deref() {
                    Some("CVSSv2") => Some(CvssVersion::V2),
                    Some("CVSSv3") => Some(CvssVersion::V3),
                    Some("CVSSv31") => Some(CvssVersion::V31),
                    Some("CVSSv4") => Some(CvssVersion::V4),
                    // Unmethoded ratings historically defaulted to v3.1.
                    None => Some(CvssVersion::V31),
                    Some(_) => None,
                };
                if let (Some(version), Some(score)) = (version, rating.score)
                    // The XML path parses score text with str::parse, which
                    // accepts NaN/inf; reject non-finite so a hostile score
                    // can't reach Severity::from_cvss and forge Critical.
                    && score.is_finite()
                {
                    let mut cvss = CvssScore::new(version, score);
                    cvss.vector.clone_from(&rating.vector);
                    vuln_ref.cvss.push(cvss);
                }
                // Take the HIGHEST severity across ratings, not the first:
                // otherwise a leading rating with severity "none"/"low" freezes
                // the value and suppresses a higher CVSS score in a later one.
                // (priority() is lower-is-more-severe.)
                if let Some(sev) =
                    rating
                        .severity
                        .as_ref()
                        .map(|s| match s.to_lowercase().as_str() {
                            "critical" => Severity::Critical,
                            "high" => Severity::High,
                            "medium" => Severity::Medium,
                            "low" => Severity::Low,
                            "info" | "informational" => Severity::Info,
                            "none" => Severity::None,
                            _ => Severity::Unknown,
                        })
                {
                    let more_severe = vuln_ref
                        .severity
                        .as_ref()
                        .is_none_or(|cur| sev.priority() < cur.priority());
                    if more_severe {
                        vuln_ref.severity = Some(sev);
                    }
                }
            }
        }

        // Fallback: derive severity from CVSS score if no explicit severity was provided
        if vuln_ref.severity.is_none()
            && let Some(max_score) = vuln_ref.max_cvss_score()
        {
            vuln_ref.severity = Some(Severity::from_cvss(max_score));
        }

        // Parse CWEs
        if let Some(cwes) = &vuln.cwes {
            vuln_ref.cwes = cwes.iter().map(|c| format!("CWE-{c}")).collect();
        }

        // Parse remediation (see `cdx_remediation`)
        vuln_ref.remediation = cdx_remediation(vuln);

        // Parse analysis (VEX), the way the CycloneDX VEX reader of `--vex`
        // reads it too (see `cyclonedx_analysis`).
        let vex_status = vuln.analysis.as_ref().map(|analysis| {
            cyclonedx_analysis::vex_status(
                analysis.state.as_deref(),
                analysis.justification.as_deref(),
                analysis.response.as_deref().unwrap_or_default(),
                analysis.detail.as_deref(),
            )
        });

        // Apply vulnerability to affected components. Dedup targets by
        // canonical id: the same component listed twice in affects[] must not
        // receive the vulnerability twice (and, with a capped description,
        // caps this vuln's total memory at O(distinct components)).
        if let Some(affects) = &vuln.affects {
            let mut seen: HashSet<&CanonicalId> = HashSet::new();
            for affect in affects {
                if let Some(canonical_id) = id_map.get(&affect.ref_field)
                    && seen.insert(canonical_id)
                    && let Some(comp) = sbom.components.get_mut(canonical_id)
                {
                    // Per-entry version status also gates the attachment
                    // itself: a component whose concrete version is
                    // explicitly declared "unaffected" must not receive the
                    // vulnerability. Only exact `version` matches skip —
                    // `range` entries are not evaluated (no vers-range
                    // parsing), and a component without a version always
                    // attaches: false positives are safer here.
                    if let (Some(versions), Some(comp_version)) =
                        (&affect.versions, comp.version.as_deref())
                        && versions.iter().any(|ver| {
                            ver.status.as_deref() == Some("unaffected")
                                && ver.version.as_deref() == Some(comp_version)
                        })
                    {
                        continue;
                    }
                    let mut v = vuln_ref.clone();
                    if let Some(versions) = &affect.versions {
                        // Respect per-entry status: only "affected" (or
                        // absent — the spec default) entries name affected
                        // versions. "unaffected"/"unknown" must never be
                        // reported as affected. Range entries (vers syntax)
                        // are kept, not dropped.
                        v.affected_versions = versions
                            .iter()
                            .filter(|ver| matches!(ver.status.as_deref(), None | Some("affected")))
                            .filter_map(|ver| ver.version.clone().or_else(|| ver.range.clone()))
                            .collect();
                    }
                    if let Some(vex) = &vex_status {
                        v.vex_status = Some(vex.clone());
                        // Component-level VEX is a single slot: keep the
                        // HIGHEST-risk status across all vulns, so a trailing
                        // fabricated `not_affected` cannot erase a real
                        // `affected` from an earlier vulnerability.
                        if comp.vex_status.as_ref().is_none_or(|cur| {
                            vex_state_risk(&vex.status) > vex_state_risk(&cur.status)
                        }) {
                            comp.vex_status = Some(vex.clone());
                        }
                    }
                    comp.vulnerabilities.push(v);
                }
            }
        }
    }
}

/// Maximum XML element nesting depth accepted before deserialization.
/// Matches the effective serde_json recursion cap on the JSON path; no
/// legitimate SBOM assembly tree approaches it.
const MAX_XML_DEPTH: usize = 128;

/// Reject XML nested deeper than [`MAX_XML_DEPTH`] with an iterative
/// event scan (constant stack), so the recursive serde models can never
/// be driven to a stack overflow by hostile input. Malformed XML passes
/// through — the real parser reports it (shallow input cannot overflow).
fn xml_depth_within_limit(content: &str) -> Result<(), ParseError> {
    let mut reader = quick_xml::Reader::from_str(content);
    let mut depth: usize = 0;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(_)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(ParseError::XmlError(format!(
                        "XML nesting depth exceeds the {MAX_XML_DEPTH} limit"
                    )));
                }
            }
            Ok(quick_xml::events::Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(quick_xml::events::Event::Eof) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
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
fn convert_cdx_external_reference(r: &CdxExternalReference) -> ExternalReference {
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
fn map_cdx_external_ref_type(ref_type: &str) -> ExternalRefType {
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

/// The remediation a CycloneDX vulnerability declares, if any.
///
/// CycloneDX carries remediation details only as free text —
/// `recommendation` ("how the vulnerability can be remediated or
/// mitigated") and, since 1.5, `workaround` — and declares the remediation
/// route in `analysis.response`. It has no fixed-version field: an
/// `affects[].versions[]` entry with status `unaffected` may also be a
/// version that predates the flaw, so it is not read as "fixed in", and
/// `fixed_version` stays unset.
///
/// - The description is the `recommendation`, else the `workaround` text;
///   blank text counts as none.
/// - The type follows the declared response: `update` ("update to a
///   different revision or release") is an upgrade, `workaround_available`
///   a workaround. Without either, a recommendation keeps its long-standing
///   upgrade type and a lone workaround text is a workaround.
/// - A response of `update` or `workaround_available` with neither text is
///   a remediation without details, which CRA Phase 2 reports
///   (SBOM-CRA-VULN-METADATA-REMEDIATION: Annex I Part II (4) asks for
///   information that helps users remediate). `rollback` has no remediation type in the
///   model, and `can_not_fix` / `will_not_fix` state that no remediation
///   will come, so they create no record.
fn cdx_remediation(vuln: &CdxVulnerability) -> Option<Remediation> {
    let responses = vuln
        .analysis
        .as_ref()
        .and_then(|a| a.response.as_deref())
        .unwrap_or_default();
    let declared = |response: &str| responses.iter().any(|r| r == response);
    let declared_type = if declared("update") {
        Some(RemediationType::Upgrade)
    } else if declared("workaround_available") {
        Some(RemediationType::Workaround)
    } else {
        None
    };
    let text = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
    };
    let (default_type, description) = match (text(&vuln.recommendation), text(&vuln.workaround)) {
        (Some(recommendation), _) => (RemediationType::Upgrade, Some(recommendation)),
        (None, Some(workaround)) => (RemediationType::Workaround, Some(workaround)),
        (None, None) => {
            return declared_type.map(|remediation_type| Remediation {
                remediation_type,
                description: None,
                fixed_version: None,
            });
        }
    };
    Some(Remediation {
        remediation_type: declared_type.unwrap_or(default_type),
        description,
        fixed_version: None,
    })
}

/// Risk ordering for component-level VEX resolution: higher = more actionable.
/// Affected outranks the uncertain state, which outranks the not-actionable
/// states, so a later low-risk claim never overwrites a higher-risk one.
const fn vex_state_risk(state: &VexState) -> u8 {
    match state {
        VexState::Affected => 3,
        VexState::UnderInvestigation => 2,
        VexState::NotAffected | VexState::Fixed => 1,
    }
}

impl Default for CycloneDxParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SbomParser for CycloneDxParser {
    fn parse_str(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        let content = super::strip_bom(content);
        let trimmed = content.trim();
        if trimmed.starts_with('{') {
            self.parse_json(content)
        } else if trimmed.starts_with('<') {
            self.parse_xml(content)
        } else {
            Err(ParseError::UnknownFormat(
                "Expected JSON or XML CycloneDX format".to_string(),
            ))
        }
    }

    fn supported_versions(&self) -> Vec<&str> {
        vec!["1.4", "1.5", "1.6", "1.7"]
    }

    fn format_name(&self) -> &'static str {
        "CycloneDX"
    }

    fn detect(&self, content: &str) -> crate::parsers::traits::FormatDetection {
        use crate::parsers::contains_json_key;
        use crate::parsers::traits::{FormatConfidence, FormatDetection};
        use std::cell::LazyCell;

        let content = super::strip_bom(content);
        let trimmed = content.trim();

        // Check for JSON CycloneDX
        if trimmed.starts_with('{') {
            // Look for CycloneDX-specific markers. Marker keys (bomFormat,
            // specVersion, $schema, components) must appear as actual JSON
            // keys, not merely as a coincidental string VALUE elsewhere in
            // the document (e.g. a component literally named "specVersion").
            //
            // Each marker is a search of the whole document, and one that is
            // not there is read to the end. A marker is looked for when the
            // answer depends on it, and not before: a document of another
            // format is told apart in three searches, not six.
            let has_bom_format = contains_json_key(content, "bomFormat");
            let has_cyclonedx =
                LazyCell::new(|| content.contains("CycloneDX") || content.contains("cyclonedx"));
            let has_spec_version = LazyCell::new(|| contains_json_key(content, "specVersion"));
            let has_schema = LazyCell::new(|| {
                contains_json_key(content, "$schema") && content.contains("cyclonedx")
            });

            // Extract version if possible
            let version = LazyCell::new(|| Self::extract_json_version(content));

            if has_bom_format && *has_cyclonedx {
                // Definitely CycloneDX JSON
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::CERTAIN).variant("JSON");
                if let Some(v) = version.as_deref() {
                    detection = detection.version(v);
                }
                return detection;
            } else if has_bom_format || *has_schema {
                // Likely CycloneDX JSON
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::HIGH).variant("JSON");
                if let Some(v) = version.as_deref() {
                    detection = detection.version(v);
                }
                return detection;
            } else if *has_spec_version && contains_json_key(content, "components") {
                // Might be CycloneDX JSON (missing bomFormat but has structure)
                return FormatDetection::with_confidence(FormatConfidence::MEDIUM)
                    .variant("JSON")
                    .warning("Missing bomFormat field - might not be CycloneDX");
            }
        }

        // Check for XML CycloneDX
        if trimmed.starts_with('<') {
            let has_bom_element = content.contains("<bom");
            let has_cyclonedx_ns = content.contains("cyclonedx.org");

            // Extract version from XML if possible
            let xml_version = Self::extract_xml_version(content);

            if has_bom_element && has_cyclonedx_ns {
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::CERTAIN).variant("XML");
                if let Some(v) = xml_version {
                    detection = detection.version(&v);
                }
                return detection;
            } else if has_bom_element {
                let mut detection = FormatDetection::with_confidence(FormatConfidence::MEDIUM)
                    .variant("XML")
                    .warning("Missing CycloneDX namespace");
                if let Some(v) = xml_version {
                    detection = detection.version(&v);
                }
                return detection;
            }
        }

        FormatDetection::no_match()
    }
}

impl CycloneDxParser {
    /// Extract version from JSON content (quick heuristic, not full parse)
    fn extract_json_version(content: &str) -> Option<String> {
        // Look for "specVersion": "X.Y"
        if let Some(idx) = content.find("\"specVersion\"") {
            let after = &content[idx..];
            if let Some(colon_idx) = after.find(':') {
                let value_part = &after[colon_idx + 1..];
                // Find the quoted value
                if let Some(quote_start) = value_part.find('"') {
                    let after_quote = &value_part[quote_start + 1..];
                    if let Some(quote_end) = after_quote.find('"') {
                        return Some(after_quote[..quote_end].to_string());
                    }
                }
            }
        }
        None
    }

    /// Extract version from XML content (quick heuristic, not full parse)
    fn extract_xml_version(content: &str) -> Option<String> {
        // Look for version="X.Y" in <bom> element
        if let Some(bom_idx) = content.find("<bom") {
            let bom_part = &content[bom_idx..];
            // Find the end of the opening tag
            if let Some(gt_idx) = bom_part.find('>') {
                let attrs = &bom_part[..gt_idx];
                // Look for version attribute
                if let Some(ver_idx) = attrs.find("version=") {
                    let after_ver = &attrs[ver_idx + 8..];
                    // Handle both version="1.5" and version='1.5'
                    let quote_char = after_ver.chars().next()?;
                    if quote_char == '"' || quote_char == '\'' {
                        let after_quote = &after_ver[1..];
                        if let Some(end_idx) = after_quote.find(quote_char) {
                            return Some(after_quote[..end_idx].to_string());
                        }
                    }
                }
            }
        }
        None
    }
}

// CycloneDX JSON structures for deserialization
// Many fields are parsed but not fully utilized yet

/// Refuses a `specVersion` of a later major version than this parser reads.
///
/// `CycloneDX` 2.0 keeps its components under `inventories`, which is not read:
/// the document parsed as one with no components, and every gate of `diff`
/// passed on it. A later 1.x adds to the structure read here, so it is read.
fn refuse_newer_major(spec_version: &str) -> Result<(), ParseError> {
    let major = spec_version.trim().split('.').next();
    if major
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|m| m > 1)
    {
        return Err(ParseError::UnsupportedVersion(format!(
            "CycloneDX {spec_version} is not supported: sbom-tools reads CycloneDX 1.4 to 1.7"
        )));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CycloneDxBom {
    #[serde(alias = "bomFormat")]
    bom_format: Option<String>,
    spec_version: String,
    serial_number: Option<String>,
    version: Option<u32>,
    metadata: Option<CdxMetadata>,
    components: Option<Vec<CdxComponent>>,
    /// Services (SaaSBOM, 1.4+) — inventory alongside components
    services: Option<Vec<CdxService>>,
    dependencies: Option<Vec<CdxDependency>>,
    vulnerabilities: Option<Vec<CdxVulnerability>>,
    compositions: Option<Vec<CdxComposition>>,
    signature: Option<serde_json::Value>,
    /// Data provenance citations (1.7+)
    citations: Option<Vec<CdxCitation>>,
    /// CDXA attestation declarations (1.6+)
    declarations: Option<CdxDeclarations>,
    /// Reusable definitions (1.6+) — carries the `standards` encodings that
    /// CDXA attestations map their requirements into
    definitions: Option<CdxDefinitions>,
}

/// CycloneDX composition entry (1.4+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxComposition {
    /// Aggregate completeness: complete, incomplete, incomplete_first_party_only,
    /// incomplete_third_party_only, unknown, not_specified
    aggregate: Option<String>,
    /// References to components included in this composition
    assemblies: Option<Vec<String>>,
}

/// CycloneDX citation for data provenance (1.7+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxCitation {
    /// BOM reference
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    /// JSON Pointers (RFC 6901) identifying attributed BOM fields
    pointers: Option<Vec<String>>,
    /// Path expressions (JSONPath/XPath) identifying attributed BOM fields
    expressions: Option<Vec<String>>,
    /// When the attribution was made
    timestamp: Option<String>,
    /// Reference to the entity that supplied the data
    attributed_to: Option<String>,
    /// Reference to a formulation/workflow/task that generated the data
    process: Option<String>,
    /// Freeform description
    note: Option<String>,
}

/// CycloneDX distribution constraints (1.7+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxDistributionConstraints {
    /// Traffic Light Protocol classification
    tlp: Option<String>,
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
struct CdxDeclarations {
    assessors: Option<Vec<CdxAssessor>>,
    attestations: Option<Vec<CdxAttestation>>,
    claims: Option<Vec<CdxClaim>>,
    evidence: Option<Vec<CdxDeclEvidence>>,
    targets: Option<CdxDeclTargets>,
    affirmation: Option<CdxAffirmation>,
    signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAssessor {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    third_party: Option<bool>,
    organization: Option<CdxOrgEntity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAttestation {
    summary: Option<String>,
    /// refLink into `declarations.assessors[]`
    assessor: Option<String>,
    map: Option<Vec<CdxAttestationMap>>,
    signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAttestationMap {
    /// refLink to the requirement being attested to
    requirement: Option<String>,
    claims: Option<Vec<String>>,
    counter_claims: Option<Vec<String>>,
    conformance: Option<CdxConformance>,
    confidence: Option<CdxConfidence>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxConformance {
    /// `0..=1`, where 1 is 100% conformance
    score: Option<f64>,
    rationale: Option<String>,
    mitigation_strategies: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxConfidence {
    /// `0..=1`, where 1 is 100% confidence
    score: Option<f64>,
    rationale: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxClaim {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    /// refLink to the claim's target
    target: Option<String>,
    predicate: Option<String>,
    mitigation_strategies: Option<Vec<String>>,
    reasoning: Option<String>,
    evidence: Option<Vec<String>>,
    counter_evidence: Option<Vec<String>>,
    external_references: Option<Vec<CdxExternalReference>>,
    signature: Option<serde_json::Value>,
}

/// `declarations.evidence[]` entry (distinct from component `evidence`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxDeclEvidence {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    property_name: Option<String>,
    description: Option<String>,
    data: Option<Vec<CdxEvidenceData>>,
    created: Option<String>,
    expires: Option<String>,
    author: Option<CdxOrgContact>,
    reviewer: Option<CdxOrgContact>,
    signature: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxEvidenceData {
    name: Option<String>,
    contents: Option<CdxEvidenceDataContents>,
    classification: Option<String>,
    sensitive_data: Option<Vec<String>>,
    /// dataGovernance block — normalized to a presence bit in phase 1
    governance: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxEvidenceDataContents {
    /// Inline attachment — normalized to a presence bit in phase 1
    attachment: Option<serde_json::Value>,
    url: Option<String>,
}

/// Tolerant identity subset of the `declarations.targets` entries. The
/// schema types them as full organizationalEntity / component / service
/// objects; only bom-ref (for claim-target resolution) and name are
/// normalized — the entries are claim targets, not BOM inventory.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxTargetEntry {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxDeclTargets {
    organizations: Option<Vec<CdxTargetEntry>>,
    components: Option<Vec<CdxTargetEntry>>,
    services: Option<Vec<CdxTargetEntry>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAffirmation {
    statement: Option<String>,
    signatories: Option<Vec<CdxSignatory>>,
    signature: Option<serde_json::Value>,
}

/// Affirmation signatory. The schema's `oneOf` (signature XOR
/// externalReference+organization) is not enforced at parse time — the
/// normalized model records completeness via
/// `AffirmationSignatory::has_complete_identity` so rules can flag it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxSignatory {
    name: Option<String>,
    role: Option<String>,
    signature: Option<serde_json::Value>,
    organization: Option<CdxOrgEntity>,
    external_reference: Option<CdxExternalReference>,
}

/// Root `definitions` object (1.6+).
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxDefinitions {
    standards: Option<Vec<CdxStandard>>,
}

/// `definitions.standards[]` entry. `levels` and requirement `properties`
/// are not normalized in phase 1.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxStandard {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    owner: Option<String>,
    requirements: Option<Vec<CdxRequirementDef>>,
    signature: Option<serde_json::Value>,
}

/// `definitions.standards[].requirements[]` entry. Per the frozen 1.6
/// schema: `text` is a plain string and `descriptions` is a PLURAL array of
/// supplemental strings.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxRequirementDef {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    identifier: Option<String>,
    title: Option<String>,
    text: Option<String>,
    descriptions: Option<Vec<String>>,
    open_cre: Option<Vec<String>>,
    parent: Option<String>,
    external_references: Option<Vec<CdxExternalReference>>,
}

/// True when `specVersion` is 1.6 or later. CDXA `declarations` and
/// `definitions` were introduced in CycloneDX 1.6; parsers must not probe
/// for them on earlier documents (their absence is never a violation —
/// attestation evidence is additive, not a new mandatory element).
fn cdx_supports_cdxa(spec_version: &str) -> bool {
    let mut parts = spec_version.trim().split('.');
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    major > 1 || (major == 1 && minor >= 6)
}

/// Normalize CDXA `declarations` + `definitions.standards` into the typed
/// attestation-evidence model.
///
/// Reference resolution reuses the id_map pattern established for
/// `dependencies[].ref`/`dependsOn` and `vulnerabilities[].affects[].ref`:
/// declarations-local bom-refs (claims, evidence, assessors, standards and
/// their requirements, `declarations.targets` entries) are indexed first,
/// then the BOM inventory `id_map` — whose purl-fallback keys already let a
/// claim target name a component by purl, with genuine bom-refs always
/// winning. Unresolvable refs are kept and marked `Dangling` (the parser's
/// tolerance convention — never an error); the model fails closed on them
/// at query time.
///
/// STRUCTURAL ONLY: JSF signatures become `SignaturePresence` records
/// (algorithm, keyId, signer count) with no cryptographic verification.
fn convert_declarations(
    declarations: Option<CdxDeclarations>,
    definitions: Option<CdxDefinitions>,
    id_map: &HashMap<String, CanonicalId>,
) -> AttestationDeclarations {
    let decls = declarations.unwrap_or_default();
    let standards_src: Vec<CdxStandard> = definitions.and_then(|d| d.standards).unwrap_or_default();

    // Declarations-local ref universe, by kind.
    let mut claim_refs: HashSet<&str> = HashSet::new();
    for claim in decls.claims.iter().flatten() {
        if let Some(r) = claim.bom_ref.as_deref() {
            claim_refs.insert(r);
        }
    }
    let mut evidence_refs: HashSet<&str> = HashSet::new();
    for evidence in decls.evidence.iter().flatten() {
        if let Some(r) = evidence.bom_ref.as_deref() {
            evidence_refs.insert(r);
        }
    }
    let mut assessor_refs: HashSet<&str> = HashSet::new();
    for assessor in decls.assessors.iter().flatten() {
        if let Some(r) = assessor.bom_ref.as_deref() {
            assessor_refs.insert(r);
        }
    }
    let mut requirement_refs: HashSet<&str> = HashSet::new();
    for standard in &standards_src {
        if let Some(r) = standard.bom_ref.as_deref() {
            requirement_refs.insert(r);
        }
        for requirement in standard.requirements.iter().flatten() {
            if let Some(r) = requirement.bom_ref.as_deref() {
                requirement_refs.insert(r);
            }
        }
    }
    let mut target_refs: HashSet<&str> = HashSet::new();
    if let Some(targets) = &decls.targets {
        for entry in [
            &targets.organizations,
            &targets.components,
            &targets.services,
        ]
        .into_iter()
        .flat_map(|list| list.iter().flatten())
        {
            if let Some(r) = entry.bom_ref.as_deref() {
                target_refs.insert(r);
            }
        }
    }

    let resolve = |raw: &str| -> CdxaResolution {
        if claim_refs.contains(raw) {
            CdxaResolution::Claim
        } else if evidence_refs.contains(raw) {
            CdxaResolution::Evidence
        } else if assessor_refs.contains(raw) {
            CdxaResolution::Assessor
        } else if requirement_refs.contains(raw) {
            CdxaResolution::Requirement
        } else if target_refs.contains(raw) {
            CdxaResolution::Target
        } else if let Some(id) = id_map.get(raw) {
            CdxaResolution::Inventory(id.clone())
        } else {
            CdxaResolution::Dangling
        }
    };
    let mk_ref = |raw: &String| CdxaRef {
        raw: raw.clone(),
        resolution: resolve(raw),
    };
    let mk_refs = |list: &Option<Vec<String>>| -> Vec<CdxaRef> {
        list.iter().flatten().map(mk_ref).collect()
    };

    let parse_dt = |value: &Option<String>| -> Option<Timestamp> {
        value
            .as_deref()
            .and_then(|s| crate::utils::time::parse_rfc3339(s).ok())
    };
    // Structural signature-presence only — never verifies the JSF signature.
    let jsf = |value: &Option<serde_json::Value>| -> Option<SignaturePresence> {
        value.as_ref().and_then(SignaturePresence::from_jsf)
    };
    let contact = |c: &CdxOrgContact| Contact {
        name: c.name.clone(),
        email: c.email.clone(),
        phone: c.phone.clone(),
    };
    let org = |o: &CdxOrgEntity| {
        let mut organization = Organization::new(o.name.clone().unwrap_or_default());
        organization.urls = o.url.clone().unwrap_or_default();
        organization.contacts = o.contact.iter().flatten().map(contact).collect();
        organization
    };
    let ext_ref = convert_cdx_external_reference;
    let ext_refs = |list: &Option<Vec<CdxExternalReference>>| -> Vec<ExternalReference> {
        list.iter().flatten().map(ext_ref).collect()
    };
    let target_entry = |t: &CdxTargetEntry| DeclarationTarget {
        bom_ref: t.bom_ref.clone(),
        name: t.name.clone(),
    };

    let assessors = decls
        .assessors
        .iter()
        .flatten()
        .map(|a| DeclaredAssessor {
            bom_ref: a.bom_ref.clone(),
            third_party: a.third_party,
            organization: a.organization.as_ref().map(org),
        })
        .collect();

    let attestations = decls
        .attestations
        .iter()
        .flatten()
        .map(|a| AttestationAssertion {
            summary: a.summary.clone(),
            assessor: a.assessor.as_ref().map(mk_ref),
            map: a
                .map
                .iter()
                .flatten()
                .map(|m| AttestationMapEntry {
                    requirement: m.requirement.as_ref().map(mk_ref),
                    claims: mk_refs(&m.claims),
                    counter_claims: mk_refs(&m.counter_claims),
                    conformance_score: m.conformance.as_ref().and_then(|c| c.score),
                    conformance_rationale: m.conformance.as_ref().and_then(|c| c.rationale.clone()),
                    conformance_mitigation_strategies: mk_refs(
                        &m.conformance
                            .as_ref()
                            .and_then(|c| c.mitigation_strategies.clone()),
                    ),
                    confidence_score: m.confidence.as_ref().and_then(|c| c.score),
                    confidence_rationale: m.confidence.as_ref().and_then(|c| c.rationale.clone()),
                })
                .collect(),
            signature: jsf(&a.signature),
        })
        .collect();

    let claims = decls
        .claims
        .iter()
        .flatten()
        .map(|c| DeclaredClaim {
            bom_ref: c.bom_ref.clone(),
            target: c.target.as_ref().map(mk_ref),
            predicate: c.predicate.clone(),
            mitigation_strategies: mk_refs(&c.mitigation_strategies),
            reasoning: c.reasoning.clone(),
            evidence: mk_refs(&c.evidence),
            counter_evidence: mk_refs(&c.counter_evidence),
            external_refs: ext_refs(&c.external_references),
            signature: jsf(&c.signature),
        })
        .collect();

    let evidence = decls
        .evidence
        .iter()
        .flatten()
        .map(|e| DeclaredEvidence {
            bom_ref: e.bom_ref.clone(),
            property_name: e.property_name.clone(),
            description: e.description.clone(),
            data: e
                .data
                .iter()
                .flatten()
                .map(|d| EvidenceDataItem {
                    name: d.name.clone(),
                    url: d.contents.as_ref().and_then(|c| c.url.clone()),
                    has_attachment: d.contents.as_ref().is_some_and(|c| c.attachment.is_some()),
                    classification: d.classification.clone(),
                    sensitive_data: d.sensitive_data.clone().unwrap_or_default(),
                    has_governance: d.governance.is_some(),
                })
                .collect(),
            created: parse_dt(&e.created),
            expires: parse_dt(&e.expires),
            author: e.author.as_ref().map(contact),
            reviewer: e.reviewer.as_ref().map(contact),
            signature: jsf(&e.signature),
        })
        .collect();

    let targets = decls.targets.as_ref().map(|t| DeclarationTargets {
        organizations: t.organizations.iter().flatten().map(target_entry).collect(),
        components: t.components.iter().flatten().map(target_entry).collect(),
        services: t.services.iter().flatten().map(target_entry).collect(),
    });

    let affirmation = decls.affirmation.as_ref().map(|a| DeclaredAffirmation {
        statement: a.statement.clone(),
        signatories: a
            .signatories
            .iter()
            .flatten()
            .map(|s| AffirmationSignatory {
                name: s.name.clone(),
                role: s.role.clone(),
                signature: jsf(&s.signature),
                organization: s.organization.as_ref().map(org),
                external_reference: s.external_reference.as_ref().map(ext_ref),
            })
            .collect(),
        signature: jsf(&a.signature),
    });

    let standards = standards_src
        .iter()
        .map(|s| DefinedStandard {
            bom_ref: s.bom_ref.clone(),
            name: s.name.clone(),
            version: s.version.clone(),
            description: s.description.clone(),
            owner: s.owner.clone(),
            requirements: s
                .requirements
                .iter()
                .flatten()
                .map(|r| DefinedRequirement {
                    bom_ref: r.bom_ref.clone(),
                    identifier: r.identifier.clone(),
                    title: r.title.clone(),
                    text: r.text.clone(),
                    descriptions: r.descriptions.clone().unwrap_or_default(),
                    open_cre: r.open_cre.clone().unwrap_or_default(),
                    parent: r.parent.clone(),
                    external_refs: ext_refs(&r.external_references),
                })
                .collect(),
            signature: jsf(&s.signature),
        })
        .collect();

    AttestationDeclarations {
        assessors,
        attestations,
        claims,
        evidence,
        targets,
        affirmation,
        signature: jsf(&decls.signature),
        standards,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxMetadata {
    timestamp: Option<String>,
    /// Tools field - can be either array (1.4/1.5) or object with components (1.6)
    #[serde(default, deserialize_with = "deserialize_tools")]
    tools: Option<Vec<CdxTool>>,
    /// Authors field (1.6+)
    authors: Option<Vec<CdxAuthor>>,
    /// Organization that created the BOM (1.5+). BSI TR-03183-2 v2.1.0
    /// Table 8 maps the required "Creator of the SBOM" to this field.
    manufacturer: Option<CdxOrgEntity>,
    /// Deprecated pre-1.6 spelling: manufacturer of the described component,
    /// historically also used for the BOM creator. Accepted as a fallback.
    manufacture: Option<CdxOrgEntity>,
    /// Organization that supplied the described component (1.2+).
    supplier: Option<CdxOrgEntity>,
    component: Option<CdxComponent>,
    /// Lifecycles field (1.5+) - contains phases like end-of-support dates
    lifecycles: Option<Vec<CdxLifecycle>>,
    /// Distribution constraints (1.7+) with TLP classification
    distribution_constraints: Option<CdxDistributionConstraints>,
}

/// `CycloneDX` organizational entity (`metadata.manufacturer`, the
/// deprecated `metadata.manufacture`, `metadata.supplier`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxOrgEntity {
    name: Option<String>,
    url: Option<Vec<String>>,
    contact: Option<Vec<CdxOrgContact>>,
}

/// Contact entry of a `CycloneDX` organizational entity.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxOrgContact {
    name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
}

/// `CycloneDX` lifecycle entry (1.5+)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxLifecycle {
    /// Lifecycle phase: design, pre-build, build, post-build, operations, discovery, decommission
    phase: Option<String>,
    /// Name of the lifecycle phase (for custom phases)
    name: Option<String>,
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
struct CdxToolComponent {
    name: Option<String>,
    version: Option<String>,
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
}

/// Tool service in `CycloneDX` 1.6 format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxToolService {
    name: Option<String>,
    version: Option<String>,
}

/// Author in `CycloneDX` 1.6 format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxAuthor {
    name: Option<String>,
    email: Option<String>,
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxTool {
    name: Option<String>,
    version: Option<String>,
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
struct CdxComponent {
    #[serde(rename = "type")]
    component_type: String,
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    name: String,
    version: Option<String>,
    group: Option<String>,
    scope: Option<String>,
    purl: Option<String>,
    cpe: Option<String>,
    /// Software Heritage persistent identifiers (1.6+).
    /// CRA prEN 40000-1-3 `[PRE-7-RQ-07]` names SWHID alongside PURL/CPE.
    #[serde(default)]
    swhid: Vec<String>,
    description: Option<String>,
    author: Option<String>,
    /// CycloneDX 1.6+; deprecates `author`.
    authors: Option<Vec<CdxAuthor>>,
    /// CycloneDX 1.6+: the organization that created the component.
    manufacturer: Option<CdxSupplier>,
    copyright: Option<String>,
    licenses: Option<Vec<CdxLicenseChoice>>,
    supplier: Option<CdxSupplier>,
    hashes: Option<Vec<CdxHash>>,
    external_references: Option<Vec<CdxExternalReference>>,
    properties: Option<Vec<CdxProperty>>,
    /// Whether this component is external (1.7+)
    #[serde(default)]
    is_external: bool,
    /// Package URL Version Range syntax (1.7+, mutually exclusive with version)
    version_range: Option<String>,
    /// ML Model metadata (CycloneDX 1.5+)
    #[serde(rename = "modelCard")]
    model_card: Option<Box<CdxMlModelCard>>,
    /// Dataset metadata (CycloneDX 1.5+). Per spec `data` is an array of componentData;
    /// a single object is also accepted for non-spec emitters.
    #[serde(
        rename = "data",
        default,
        deserialize_with = "deserialize_component_data"
    )]
    data_components: Vec<CdxDataComponent>,
    /// Cryptographic properties (1.6+)
    crypto_properties: Option<Box<CdxCryptoProperties>>,
    /// Nested component assemblies (recursive since 1.0). Real inventory:
    /// their bom-refs participate in dependencies and vulnerability affects.
    components: Option<Vec<CdxComponent>>,
}

/// CycloneDX service (SaaSBOM, 1.4+). Only `name` is required per the
/// schema; services nest recursively like component assemblies.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxService {
    #[serde(alias = "bom-ref")]
    bom_ref: Option<String>,
    provider: Option<CdxSupplier>,
    group: Option<String>,
    name: String,
    version: Option<String>,
    description: Option<String>,
    endpoints: Option<Vec<String>>,
    licenses: Option<Vec<CdxLicenseChoice>>,
    external_references: Option<Vec<CdxExternalReference>>,
    properties: Option<Vec<CdxProperty>>,
    services: Option<Vec<CdxService>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxLicenseChoice {
    license: Option<CdxLicense>,
    expression: Option<String>,
    /// Of an `expression` (CycloneDX 1.6+): `declared` or `concluded`. A
    /// `license` carries its own.
    acknowledgement: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxLicense {
    id: Option<String>,
    name: Option<String>,
    url: Option<String>,
    /// CycloneDX 1.6+: `declared` (what the author states) or `concluded`
    /// (what an analysis found). An attribute in XML.
    #[serde(alias = "@acknowledgement")]
    acknowledgement: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxSupplier {
    /// Optional per the schema: organizationalEntity has NO required
    /// fields — a supplier may carry only a URL or contact.
    name: Option<String>,
    url: Option<Vec<String>>,
    contact: Option<Vec<CdxOrgContact>>,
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxHash {
    alg: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxExternalReference {
    #[serde(rename = "type")]
    ref_type: String,
    url: String,
    comment: Option<String>,
    /// Hashes of the referenced content.
    hashes: Option<Vec<CdxHash>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxProperty {
    /// Optional: bom-1.6+ requires `name`, but 1.4/1.5 have NO required
    /// list at all — name-less entries must not fail the document (they
    /// are skipped, being unaddressable).
    name: Option<String>,
    /// Optional in every schema version.
    value: Option<String>,
}

// ML Model and Dataset structures (CycloneDX 1.5+ AI/ML BOM support)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxMlModelCard {
    model_parameters: Option<CdxModelParameters>,
    considerations: Option<CdxConsiderations>,
    /// Spec: `modelCard.quantitativeAnalysis` (performance metrics, graphics).
    quantitative_analysis: Option<CdxQuantitativeAnalysis>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxMlApproach {
    #[serde(rename = "type")]
    approach_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxModelParameters {
    approach: Option<CdxMlApproach>,
    task: Option<String>,
    architecture_family: Option<String>,
    /// Spec: `modelArchitecture` is a string (e.g. "ResNet-50").
    model_architecture: Option<String>,
    /// Non-spec object form `{ name }`, retained as a fallback only.
    architecture: Option<CdxModelArchitecture>,
    #[serde(default)]
    datasets: Vec<CdxDatasetChoice>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxModelArchitecture {
    name: Option<String>,
}

/// A `modelParameters.datasets` item: the spec data-reference form `{ "ref": ... }`, or an
/// inline dataset (spec `componentData` carrying a `name`, or the non-spec `{ name, purl }`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CdxDatasetChoice {
    Reference {
        #[serde(rename = "ref")]
        reference: String,
    },
    Inline(CdxDatasetInline),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxDatasetInline {
    name: Option<String>,
    /// Non-spec; spec `componentData` datasets have no purl.
    purl: Option<String>,
}

impl CdxDatasetChoice {
    fn to_model(&self) -> crate::model::DatasetRef {
        match self {
            Self::Reference { reference } => crate::model::DatasetRef {
                reference: Some(reference.clone()),
                name: None,
                purl: None,
            },
            Self::Inline(inline) => crate::model::DatasetRef {
                reference: None,
                name: inline.name.clone(),
                purl: inline.purl.clone(),
            },
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxConsiderations {
    #[serde(default)]
    technical_limitations: Vec<String>,
    environmental_considerations: Option<CdxEnvironmentalConsiderations>,
    /// Spec (CDX 1.5+): `considerations.fairnessAssessments` is an array of objects.
    /// The non-spec `fairnessConsiderations` (a string array used by some emitters)
    /// is accepted via alias and coerced into the structured form.
    #[serde(
        rename = "fairnessAssessments",
        alias = "fairnessConsiderations",
        default,
        deserialize_with = "deserialize_fairness"
    )]
    fairness_assessments: Vec<CdxFairnessAssessment>,
    /// Spec: `considerations.ethicalConsiderations` is an array of objects
    /// `{ name, mitigationStrategy }`; a bare string is accepted for non-spec emitters.
    #[serde(default)]
    ethical_considerations: Vec<CdxEthicalConsideration>,
    /// Spec: `considerations.useCases` is a string array.
    #[serde(default)]
    use_cases: Vec<String>,
}

/// One `considerations.fairnessAssessments` entry. Per spec these are objects;
/// a bare string (non-spec `fairnessConsiderations`) is accepted and lands in
/// `group_at_risk` so it is still surfaced.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CdxFairnessAssessment {
    Text(String),
    Structured(CdxFairnessObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CdxFairnessObj {
    group_at_risk: Option<String>,
    benefits: Option<String>,
    harms: Option<String>,
    mitigation_strategy: Option<String>,
}

impl CdxFairnessAssessment {
    fn to_model(&self) -> crate::model::FairnessAssessment {
        match self {
            Self::Text(text) => crate::model::FairnessAssessment {
                group_at_risk: Some(text.clone()),
                ..Default::default()
            },
            Self::Structured(obj) => crate::model::FairnessAssessment {
                group_at_risk: obj.group_at_risk.clone(),
                benefits: obj.benefits.clone(),
                harms: obj.harms.clone(),
                mitigation_strategy: obj.mitigation_strategy.clone(),
            },
        }
    }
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
enum CdxEthicalConsideration {
    Text(String),
    Structured(CdxEthicalObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CdxEthicalObj {
    name: Option<String>,
    mitigation_strategy: Option<String>,
}

impl CdxEthicalConsideration {
    fn to_model(&self) -> crate::model::EthicalConsideration {
        match self {
            Self::Text(text) => crate::model::EthicalConsideration {
                name: Some(text.clone()),
                mitigation_strategy: None,
            },
            Self::Structured(obj) => crate::model::EthicalConsideration {
                name: obj.name.clone(),
                mitigation_strategy: obj.mitigation_strategy.clone(),
            },
        }
    }
}

/// `modelCard.quantitativeAnalysis` — performance metrics for the model.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxQuantitativeAnalysis {
    #[serde(default)]
    performance_metrics: Vec<CdxPerformanceMetric>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CdxPerformanceMetric {
    #[serde(rename = "type")]
    metric_type: Option<String>,
    /// Spec `value` is a string; a JSON number is also accepted and stringified.
    #[serde(default, deserialize_with = "de_metric_value")]
    value: Option<String>,
    slice: Option<String>,
}

impl CdxPerformanceMetric {
    fn to_model(&self) -> crate::model::MetricEntry {
        crate::model::MetricEntry {
            metric_type: self.metric_type.clone(),
            value: self.value.clone(),
            slice: self.slice.clone(),
        }
    }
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
struct CdxEnvironmentalConsiderations {
    #[serde(default)]
    energy_consumptions: Vec<CdxEnergyConsumption>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxEnergyConsumption {
    #[serde(alias = "type")]
    activity: Option<String>,
    /// Spec: `activityEnergyCost` is an energyMeasure `{ value, unit }`.
    activity_energy_cost: Option<CdxEnergyMeasure>,
    /// Non-spec flat kWh value; fallback only.
    #[serde(rename = "energyKwh", alias = "value")]
    energy_kwh: Option<f64>,
}

impl CdxEnergyConsumption {
    /// Training energy in kWh: prefer the spec `activityEnergyCost` (unit-normalized),
    /// otherwise the non-spec flat value.
    fn training_energy_kwh(&self) -> Option<f64> {
        self.activity_energy_cost
            .as_ref()
            .and_then(CdxEnergyMeasure::as_kwh)
            .or_else(|| self.energy_kwh.filter(|v| v.is_finite() && *v >= 0.0))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxEnergyMeasure {
    value: f64,
    unit: Option<String>,
}

impl CdxEnergyMeasure {
    /// Normalize the measure to kWh based on its unit (defaults to kWh when unspecified).
    /// Returns `None` for unrecognized units or non-finite/negative values rather than
    /// silently mis-scaling by 10³–10⁶×.
    fn as_kwh(&self) -> Option<f64> {
        if !self.value.is_finite() || self.value < 0.0 {
            return None;
        }
        let unit = self.unit.as_deref().map(str::trim);
        match unit.map(str::to_ascii_lowercase).as_deref() {
            None | Some("kwh" | "") => Some(self.value),
            Some("wh") => Some(self.value / 1_000.0),
            Some("mwh") => Some(self.value * 1_000.0),
            Some("gwh") => Some(self.value * 1_000_000.0),
            Some("j") => Some(self.value / 3_600_000.0),
            Some("kj") => Some(self.value / 3_600.0),
            Some("mj") => Some(self.value / 3.6),
            Some("gj") => Some(self.value / 0.0036),
            Some(_) => None,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CdxDataComponent {
    #[serde(rename = "type")]
    data_type: Option<String>,
    /// CycloneDX 1.5+ `componentData.classification` (e.g., "public", "confidential", "restricted").
    classification: Option<String>,
    /// Spec key is `sensitiveData`; `sensitivityData` accepted for non-spec emitters.
    #[serde(rename = "sensitiveData", alias = "sensitivityData", default)]
    sensitivity_data: Vec<String>,
    governance: Option<CdxDataGovernance>,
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
struct CdxDataGovernance {
    #[serde(default)]
    owners: Vec<CdxGovParty>,
    #[serde(default)]
    custodians: Vec<CdxGovParty>,
    #[serde(default)]
    stewards: Vec<CdxGovParty>,
}

/// A data-governance responsible party: the spec object `{ organization | contact }`,
/// or a bare string for non-spec emitters.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CdxGovParty {
    Text(String),
    Structured(CdxGovPartyObj),
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CdxGovPartyObj {
    organization: Option<CdxGovOrganization>,
    contact: Option<CdxGovContact>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxGovOrganization {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxGovContact {
    name: Option<String>,
    email: Option<String>,
}

impl CdxGovParty {
    /// A human-readable display name for a governance party.
    fn display_name(&self) -> Option<String> {
        match self {
            Self::Text(text) => Some(text.clone()),
            Self::Structured(party) => party
                .organization
                .as_ref()
                .and_then(|org| org.name.clone())
                .or_else(|| {
                    party
                        .contact
                        .as_ref()
                        .and_then(|contact| contact.name.clone().or_else(|| contact.email.clone()))
                }),
        }
    }
}

// ── CycloneDX Crypto Deserialization Structs (1.6+) ─────────────────────

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxCryptoProperties {
    asset_type: Option<String>,
    oid: Option<String>,
    algorithm_properties: Option<CdxAlgorithmProperties>,
    certificate_properties: Option<CdxCertificateProperties>,
    related_crypto_material_properties: Option<CdxRelatedCryptoMaterialProperties>,
    protocol_properties: Option<CdxProtocolProperties>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAlgorithmProperties {
    primitive: Option<String>,
    algorithm_family: Option<String>,
    parameter_set_identifier: Option<String>,
    mode: Option<String>,
    padding: Option<String>,
    crypto_functions: Option<Vec<String>>,
    execution_environment: Option<String>,
    implementation_platform: Option<String>,
    certification_level: Option<Vec<String>>,
    classical_security_level: Option<u32>,
    nist_quantum_security_level: Option<u8>,
    /// CycloneDX 1.7 named curve (`ellipticCurve`).
    elliptic_curve: Option<String>,
    /// CycloneDX 1.6 named curve, deprecated in 1.7 in favor of
    /// `ellipticCurve`. A separate field rather than a serde alias: a 1.7
    /// document carrying both keys would otherwise fail as a duplicate.
    curve: Option<String>,
}

/// The first candidate that is present and non-blank, trimmed. Used to
/// merge a CycloneDX 1.7 field with the deprecated 1.6 field it replaces,
/// in precedence order.
fn first_non_blank<const N: usize>(candidates: [&Option<String>; N]) -> Option<String> {
    candidates
        .into_iter()
        .flatten()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxCertificateProperties {
    subject_name: Option<String>,
    issuer_name: Option<String>,
    not_valid_before: Option<String>,
    not_valid_after: Option<String>,
    signature_algorithm_ref: Option<String>,
    subject_public_key_ref: Option<String>,
    certificate_format: Option<String>,
    /// Deprecated in 1.7 in favor of `certificateFileExtension`.
    certificate_extension: Option<String>,
    /// CycloneDX 1.7.
    certificate_file_extension: Option<String>,
    /// CycloneDX 1.7; supersedes `signatureAlgorithmRef` and
    /// `subjectPublicKeyRef`.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

/// CycloneDX 1.7 `relatedCryptographicAsset`.
#[derive(Debug, Deserialize)]
struct CdxRelatedCryptoAsset {
    #[serde(rename = "type")]
    asset_type: Option<String>,
    #[serde(rename = "ref")]
    ref_field: Option<String>,
}

/// `relatedCryptographicAssets` is a bare array in JSON but, in XML, a
/// wrapper element around repeated `<relatedCryptographicAsset>` children.
/// Anything else in the wrapper is ignored rather than failing the document.
fn deserialize_related_crypto_assets<'de, D>(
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

/// Typed related-asset references with a usable (non-blank) bom-ref; an
/// entry without one names nothing that could be resolved or judged.
fn convert_related_crypto_assets(cdx: &[CdxRelatedCryptoAsset]) -> Vec<RelatedCryptoAsset> {
    cdx.iter()
        .filter_map(|a| {
            Some(RelatedCryptoAsset {
                asset_type: a.asset_type.clone(),
                bom_ref: first_non_blank([&a.ref_field])?,
            })
        })
        .collect()
}

/// The bom-ref of the first related asset of the given kind.
fn first_related_ref(assets: &[RelatedCryptoAsset], kind: &str) -> Option<String> {
    assets
        .iter()
        .find(|a| a.is_type(kind))
        .map(|a| a.bom_ref.clone())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxRelatedCryptoMaterialProperties {
    #[serde(rename = "type")]
    material_type: Option<String>,
    id: Option<String>,
    state: Option<String>,
    size: Option<u32>,
    algorithm_ref: Option<String>,
    secured_by: Option<CdxSecuredBy>,
    format: Option<String>,
    creation_date: Option<String>,
    activation_date: Option<String>,
    update_date: Option<String>,
    expiration_date: Option<String>,
    /// CycloneDX 1.7; supersedes `algorithmRef`.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxSecuredBy {
    mechanism: Option<String>,
    algorithm_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxProtocolProperties {
    #[serde(rename = "type")]
    protocol_type: Option<String>,
    version: Option<String>,
    cipher_suites: Option<Vec<CdxCipherSuite>>,
    ikev2_transform_types: Option<CdxIkev2TransformTypes>,
    /// Deprecated in 1.7 in favor of `relatedCryptographicAssets`.
    crypto_ref_array: Option<Vec<String>>,
    /// CycloneDX 1.7.
    #[serde(default, deserialize_with = "deserialize_related_crypto_assets")]
    related_cryptographic_assets: Vec<CdxRelatedCryptoAsset>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxCipherSuite {
    name: Option<String>,
    algorithms: Option<Vec<String>>,
    identifiers: Option<Vec<String>>,
    /// CycloneDX 1.7: TLS named groups, by IANA name or codepoint.
    tls_groups: Option<Vec<String>>,
    /// CycloneDX 1.7: TLS signature schemes, by IANA name or codepoint.
    tls_signature_schemes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxIkev2TransformTypes {
    #[serde(default)]
    encr: Vec<CdxIkev2Transform>,
    #[serde(default)]
    prf: Vec<CdxIkev2Transform>,
    #[serde(default)]
    integ: Vec<CdxIkev2Transform>,
    #[serde(default)]
    ke: Vec<CdxIkev2Transform>,
    /// CycloneDX 1.7.
    #[serde(default)]
    auth: Vec<CdxIkev2Transform>,
    /// RFC 9370 additional key exchanges ADDKE1–ADDKE7 (Transform Types
    /// 6–12). CycloneDX 1.7 has no field for them, so they are read from
    /// keys named after the IANA abbreviations, shaped like `ke`.
    #[serde(default)]
    addke1: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke2: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke3: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke4: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke5: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke6: Vec<CdxIkev2Transform>,
    #[serde(default)]
    addke7: Vec<CdxIkev2Transform>,
}

/// One IKEv2 transform entry. CycloneDX 1.6 gives a bare bom-ref string
/// (deprecated in 1.7); 1.7 gives an object `{name, keyLength | group,
/// algorithm}`. In XML the 1.6 form is the element's text. Hand-written
/// because quick-xml cannot buffer an untagged enum.
#[derive(Debug, Default)]
struct CdxIkev2Transform {
    name: Option<String>,
    key_length: Option<u32>,
    group: Option<u32>,
    algorithm: Option<String>,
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
struct CdxDependency {
    #[serde(rename = "ref")]
    ref_field: String,
    depends_on: Option<Vec<String>>,
    /// CycloneDX 1.7: components this ref provides/implements
    provides: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxVulnerability {
    /// Optional per the schema: the vulnerability definition has NO
    /// required properties — a record may be identified via references
    /// or source only.
    id: Option<String>,
    source: Option<CdxVulnSource>,
    /// Alternate identifiers in other sources (id fallback)
    references: Option<Vec<CdxVulnReference>>,
    description: Option<String>,
    recommendation: Option<String>,
    /// CycloneDX 1.5+: a temporary bypass that reduces the vulnerability's
    /// likelihood or impact.
    workaround: Option<String>,
    ratings: Option<Vec<CdxRating>>,
    cwes: Option<Vec<u32>>,
    /// When the record was first published (CycloneDX 1.4+): the day the
    /// remediation deadline counts from.
    published: Option<String>,
    /// When the record was last updated (CycloneDX 1.4+).
    updated: Option<String>,
    affects: Option<Vec<CdxAffects>>,
    analysis: Option<CdxAnalysis>,
}

/// Entry of vulnerability.references: an id in another source
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxVulnReference {
    id: Option<String>,
    source: Option<CdxVulnSource>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxVulnSource {
    /// Optional per the schema: vulnerabilitySource has NO required
    /// fields — a source may be given as a URL only.
    name: Option<String>,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxRating {
    score: Option<f32>,
    severity: Option<String>,
    method: Option<String>,
    vector: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAffects {
    #[serde(rename = "ref")]
    ref_field: String,
    versions: Option<Vec<CdxVersionAffected>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct CdxVersionAffected {
    version: Option<String>,
    range: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxAnalysis {
    state: Option<String>,
    justification: Option<String>,
    response: Option<Vec<String>>,
    detail: Option<String>,
}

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
fn xml_spec_version(xmlns: Option<&str>, version_attr: Option<&str>) -> String {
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
struct CycloneDxBomXml {
    /// Namespace attribute carrying the spec version (e.g., `.../schema/bom/1.5`)
    #[serde(rename = "@xmlns")]
    xmlns: Option<String>,
    /// Version attribute on bom element: the integer BOM document version
    #[serde(rename = "@version")]
    version: Option<String>,
    /// Serial number attribute
    #[serde(rename = "@serialNumber")]
    serial_number: Option<String>,
    /// Metadata element
    metadata: Option<CdxMetadataXml>,
    /// Components wrapper element
    components: Option<CdxComponentsXml>,
    /// Services wrapper element (SaaSBOM, 1.4+)
    services: Option<CdxServicesXml>,
    /// Dependencies wrapper element
    dependencies: Option<CdxDependenciesXml>,
    /// Vulnerabilities wrapper element
    vulnerabilities: Option<CdxVulnerabilitiesXml>,
    /// Compositions wrapper element
    compositions: Option<CdxCompositionsXml>,
    /// Citations wrapper element (1.7+)
    citations: Option<CdxCitationsXml>,
    /// Enveloped XML Signatures: CycloneDX XML is signed with XML-DSig
    /// (`<ds:Signature>`, admitted by the root's `##other` extension point),
    /// where JSON uses JSF. Element names match on their local name, so any
    /// namespace prefix is accepted.
    #[serde(rename = "Signature", default)]
    signatures: Vec<CdxXmlSignature>,
}

/// Metadata element for XML format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxMetadataXml {
    timestamp: Option<String>,
    /// Lifecycles wrapper element (1.5+)
    lifecycles: Option<CdxLifecyclesXml>,
    tools: Option<CdxToolsXml>,
    /// The people/organizations responsible for the BOM
    authors: Option<CdxAuthorsXml>,
    component: Option<CdxComponentXml>,
    /// Organization that created the BOM (1.6+)
    manufacturer: Option<CdxOrgEntity>,
    /// Deprecated pre-1.6 spelling, accepted as a fallback as in JSON
    manufacture: Option<CdxOrgEntity>,
    /// Organization that supplied the described component (1.2+)
    supplier: Option<CdxOrgEntity>,
    /// Distribution constraints (1.7+) with TLP classification
    distribution_constraints: Option<CdxDistributionConstraints>,
}

/// `<authors>` wrapper element of the XML metadata or of a component.
#[derive(Debug, Deserialize)]
struct CdxAuthorsXml {
    #[serde(default)]
    author: Vec<CdxAuthor>,
}

/// Lifecycles wrapper element for XML format: repeated `<lifecycle>`
/// elements, each a `<phase>` or a `<name>` with optional `<description>`.
#[derive(Debug, Deserialize)]
struct CdxLifecyclesXml {
    #[serde(rename = "lifecycle", default)]
    lifecycle: Vec<CdxLifecycle>,
}

/// Tools wrapper element for XML format: the legacy repeated `<tool>`
/// (deprecated since 1.5) or the 1.5+ `<components>` / `<services>` lists.
#[derive(Debug, Deserialize)]
struct CdxToolsXml {
    #[serde(rename = "tool", default)]
    tool: Vec<CdxTool>,
    components: Option<CdxToolComponentsXml>,
    services: Option<CdxToolServicesXml>,
}

impl CdxToolsXml {
    /// Flatten either form into tool entries, components before services
    /// like the JSON path's `deserialize_tools`.
    fn into_tools(self) -> Vec<CdxTool> {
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
struct CdxCompositionsXml {
    #[serde(rename = "composition", default)]
    composition: Vec<CdxCompositionXml>,
}

/// Composition element for XML format. Only `aggregate` is read: assembly
/// references feed no check, so a malformed `<assembly>` cannot fail the
/// document.
#[derive(Debug, Deserialize)]
struct CdxCompositionXml {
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
struct CdxCitationsXml {
    #[serde(rename = "citation", default)]
    citation: Vec<CdxCitationXml>,
}

/// Citation element for XML format: the bom-ref is an attribute, and the
/// JSON Pointers and path expressions are wrapped (`<pointers><pointer>`,
/// `<expressions><expression>`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxCitationXml {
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
struct CdxXmlSignature {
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
struct CdxComponentsXml {
    #[serde(rename = "component", default)]
    component: Vec<CdxComponentXml>,
}

/// Component element for XML format (attributes plus wrapper child elements)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxComponentXml {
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
struct CdxDependenciesXml {
    #[serde(rename = "dependency", default)]
    dependency: Vec<CdxDependencyXml>,
}

/// Dependency element for XML format
#[derive(Debug, Deserialize)]
struct CdxDependencyXml {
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
struct CdxVulnerabilitiesXml {
    #[serde(rename = "vulnerability", default)]
    vulnerability: Vec<CdxVulnerabilityXml>,
}

/// Vulnerability element for XML format
#[derive(Debug, Deserialize)]
struct CdxVulnerabilityXml {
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

/// The completeness a document declares: the least any of its compositions
/// claims, whatever their order.
///
/// Each composition states the completeness of one part of the document.
/// The whole is complete when every part is said to be; one part said to be
/// incomplete makes the whole incomplete, of that kind when it is the only
/// kind stated; and a part nobody vouches for (`unknown`, `not_specified`, a
/// value this version does not know, no `aggregate`) beside complete ones
/// leaves the whole unknown.
fn declared_completeness(compositions: &[CdxComposition]) -> CompletenessDeclaration {
    use CompletenessDeclaration as D;
    let stated: Vec<D> = compositions
        .iter()
        .map(|composition| match composition.aggregate.as_deref() {
            Some("complete") => D::Complete,
            Some("incomplete") => D::Incomplete,
            // CycloneDX 1.5 narrows the two kinds to proprietary or open
            // source parts; each is still its kind.
            Some(
                "incomplete_first_party_only"
                | "incomplete_first_party_proprietary_only"
                | "incomplete_first_party_opensource_only",
            ) => D::IncompleteFirstPartyOnly,
            Some(
                "incomplete_third_party_only"
                | "incomplete_third_party_proprietary_only"
                | "incomplete_third_party_opensource_only",
            ) => D::IncompleteThirdPartyOnly,
            Some("not_specified") => D::NotSpecified,
            _ => D::Unknown,
        })
        .collect();
    let Some(first) = stated.first() else {
        return D::Unknown;
    };
    let mut incomplete = stated.iter().filter(|d| {
        matches!(
            d,
            D::Incomplete | D::IncompleteFirstPartyOnly | D::IncompleteThirdPartyOnly
        )
    });
    if let Some(kind) = incomplete.next() {
        return if incomplete.all(|other| other == kind) {
            kind.clone()
        } else {
            D::Incomplete
        };
    }
    if stated.iter().all(|d| d == first) {
        first.clone()
    } else {
        D::Unknown
    }
}

/// A date of a vulnerability record: an RFC 3339 timestamp, or a date
/// without a time (some producers write one), read as the start of that day
/// in UTC. Anything else is no date.
fn vulnerability_date(text: &str) -> Option<jiff::Timestamp> {
    let text = text.trim();
    crate::utils::time::parse_rfc3339(text).ok().or_else(|| {
        crate::utils::time::parse_date(text)
            .ok()
            .map(crate::utils::time::midnight_utc)
    })
}

/// Services wrapper element for XML format
#[derive(Debug, Deserialize)]
struct CdxServicesXml {
    #[serde(rename = "service", default)]
    service: Vec<CdxServiceXml>,
}

/// Service element for XML format
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CdxServiceXml {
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

#[cfg(test)]
mod tests;
