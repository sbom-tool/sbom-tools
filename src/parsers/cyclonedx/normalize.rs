//! From a decoded document to the normalized SBOM: the walk over components
//! and services, and the one map that resolves every reference between them.
//!
//! A component or service is registered in `id_map` under its bom-ref as the
//! walk reaches it. The name of one without a bom-ref and the purl of a
//! component are fallback keys, merged in when the walk is done, so that a
//! bom-ref always wins over both. Dependencies, vulnerabilities and declarations are
//! resolved after that, through the same map: the modules that convert them
//! borrow it and build none of their own for the inventory.

use super::CycloneDxParser;
use super::declarations::{cdx_supports_cdxa, convert_declarations};
use super::wire::{CdxComponent, CdxService, CycloneDxBom};
use crate::model::{
    CanonicalId, DependencyEdge, DependencyScope, DependencyType, ExternalRefType, NormalizedSbom,
    is_usable_purl,
};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// A reference that is no bom-ref, the component it names and the scope of
/// that component.
type FallbackKey = (String, CanonicalId, Option<DependencyScope>);

impl CycloneDxParser {
    /// Convert `CycloneDX` BOM to normalized representation
    pub(super) fn convert_to_normalized(&self, mut cdx: CycloneDxBom) -> NormalizedSbom {
        let document = self.convert_metadata(&cdx);
        let mut sbom = NormalizedSbom::new(document);

        // Convert components
        let mut id_map: HashMap<String, CanonicalId> = HashMap::new();
        // Secondary ref-resolution keys: real-world emitters frequently use a
        // component's purl (not its bom-ref) in dependencies[].ref/dependsOn
        // and vulnerabilities[].affects[].ref — especially when components
        // declare no bom-ref at all. Others then use its name. Both are
        // collected during the component walk and merged into `id_map`
        // afterwards so genuine bom-refs always win.
        let mut name_fallbacks: Vec<FallbackKey> = Vec::new();
        let mut purl_fallbacks: Vec<FallbackKey> = Vec::new();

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
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            match &meta_comp.bom_ref {
                Some(bom_ref) => {
                    id_map.insert(bom_ref.clone(), canonical_id.clone());
                }
                None => name_fallbacks.push((comp.name.clone(), canonical_id.clone(), None)),
            }
            if let Some(purl) = meta_comp.purl.as_ref().filter(|p| is_usable_purl(p)) {
                purl_fallbacks.push((purl.clone(), canonical_id.clone(), None));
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
            crate::parsers::lift_disclosure_url(&mut sbom);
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
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            // The component's scope also marks the dependency edges to it.
            match &cdx_comp.bom_ref {
                Some(bom_ref) => {
                    if let Some(scope) = &comp.scope {
                        scope_map.insert(bom_ref.clone(), scope.clone());
                    }
                    id_map.insert(bom_ref.clone(), canonical_id.clone());
                }
                None => name_fallbacks.push((
                    comp.name.clone(),
                    canonical_id.clone(),
                    comp.scope.clone(),
                )),
            }
            if let Some(purl) = cdx_comp.purl.as_ref().filter(|p| is_usable_purl(p)) {
                purl_fallbacks.push((purl.clone(), canonical_id.clone(), comp.scope.clone()));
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
            let canonical_id = sbom.claim_canonical_id(&mut comp);
            match &svc.bom_ref {
                Some(bom_ref) => {
                    id_map.insert(bom_ref.clone(), canonical_id.clone());
                }
                None => name_fallbacks.push((comp.name.clone(), canonical_id.clone(), None)),
            }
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

        sbom.clear_shadowed_names(
            name_fallbacks.iter().map(|(name, id, _)| (name, id)),
            &id_map,
        );

        // Merge the fallback keys now that every bom-ref is registered: a
        // name or a purl must never shadow a real bom-ref, and the earliest
        // component wins among duplicates (deterministic walk order).
        for (key, canonical_id, scope) in name_fallbacks.into_iter().chain(purl_fallbacks) {
            if let Entry::Vacant(entry) = id_map.entry(key) {
                if let Some(scope) = scope {
                    scope_map.insert(entry.key().clone(), scope);
                }
                entry.insert(canonical_id);
            }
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
                            name: crate::parsers::DECLARED_NO_DEPENDENCIES_PROPERTY.to_string(),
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
}
