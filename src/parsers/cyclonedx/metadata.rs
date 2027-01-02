//! Document metadata: creators, supplier, lifecycle, completeness, signature.

use super::CycloneDxParser;
use super::wire::{CdxComposition, CycloneDxBom};
use crate::model::{
    CompletenessDeclaration, Contact, Creator, CreatorType, DocumentMetadata, Organization,
    SbomFormat, SignatureInfo, SignaturePresence,
};

impl CycloneDxParser {
    /// Convert `CycloneDX` metadata to `DocumentMetadata`
    pub(super) fn convert_metadata(&self, cdx: &CycloneDxBom) -> DocumentMetadata {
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
