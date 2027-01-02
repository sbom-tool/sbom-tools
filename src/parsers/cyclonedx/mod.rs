//! `CycloneDX` SBOM parser.
//!
//! Supports `CycloneDX` versions 1.4, 1.5, 1.6, and 1.7 in JSON and XML formats.

mod component;
mod crypto;
mod ml;
mod wire;
mod wire_xml;

use crate::model::{
    AffirmationSignatory, AttestationAssertion, AttestationDeclarations, AttestationMapEntry,
    CanonicalId, CdxaRef, CdxaResolution, CompletenessDeclaration, Contact, Creator, CreatorType,
    CvssScore, CvssVersion, DeclarationTarget, DeclarationTargets, DeclaredAffirmation,
    DeclaredAssessor, DeclaredClaim, DeclaredEvidence, DefinedRequirement, DefinedStandard,
    DependencyEdge, DependencyScope, DependencyType, DocumentMetadata, EvidenceDataItem,
    ExternalRefType, ExternalReference, NormalizedSbom, Organization, Remediation, RemediationType,
    SbomFormat, Severity, SignatureInfo, SignaturePresence, VexState, VulnerabilityRef,
    VulnerabilitySource, is_usable_purl,
};
use crate::parsers::cyclonedx_analysis;
use crate::parsers::traits::{ParseError, SbomParser};
use component::convert_cdx_external_reference;
use jiff::Timestamp;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use wire::{
    CdxComponent, CdxComposition, CdxDeclarations, CdxDefinitions, CdxExternalReference,
    CdxMetadata, CdxOrgContact, CdxOrgEntity, CdxService, CdxStandard, CdxTargetEntry,
    CdxVulnerability, CycloneDxBom,
};
use wire_xml::{CdxToolsXml, CycloneDxBomXml, xml_spec_version};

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

#[cfg(test)]
mod tests;
