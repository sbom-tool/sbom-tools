//! Attestation declarations (CDXA, `CycloneDX` 1.6+) and the standards they
//! refer to.

use super::component::convert_cdx_external_reference;
use super::wire::{
    CdxDeclarations, CdxDefinitions, CdxExternalReference, CdxOrgContact, CdxOrgEntity,
    CdxStandard, CdxTargetEntry,
};
use crate::model::{
    AffirmationSignatory, AttestationAssertion, AttestationDeclarations, AttestationMapEntry,
    CanonicalId, CdxaRef, CdxaResolution, Contact, DeclarationTarget, DeclarationTargets,
    DeclaredAffirmation, DeclaredAssessor, DeclaredClaim, DeclaredEvidence, DefinedRequirement,
    DefinedStandard, EvidenceDataItem, ExternalReference, Organization, SignaturePresence,
};
use jiff::Timestamp;
use std::collections::{HashMap, HashSet};

/// True when `specVersion` is 1.6 or later. CDXA `declarations` and
/// `definitions` were introduced in CycloneDX 1.6; parsers must not probe
/// for them on earlier documents (their absence is never a violation —
/// attestation evidence is additive, not a new mandatory element).
pub(super) fn cdx_supports_cdxa(spec_version: &str) -> bool {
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
pub(super) fn convert_declarations(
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
