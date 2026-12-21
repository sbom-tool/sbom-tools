//! The fields of a component that the comparison of two SBOMs looks at.
//!
//! Two parts of a diff have to agree on this list. The content hash
//! ([`Component::calculate_content_hash`]) answers "did this component
//! change?", and the component differ answers "what changed?". While each
//! kept a list of its own, a field in neither was invisible (two SBOMs that
//! differed only in a supplier's URL were reported as identical), and a field
//! in the hash alone marked a component as changed with nothing to show for
//! it.
//!
//! [`ComparedField`] is the one list. [`Component::write_fingerprint`] gives,
//! for each field, the bytes the hash covers; the differ reports a change for
//! each field whose bytes differ. Both are exhaustive matches over the enum,
//! and `write_fingerprint` names every field of [`Component`], so a new field
//! does not compile until it is either compared or left out on purpose.

use super::{
    Component, ComponentIdentifiers, ExternalReference, Hash, LicenseExpression, LicenseInfo,
    Organization,
};

macro_rules! compared_fields {
    ($( $(#[$doc:meta])* $variant:ident ),+ $(,)?) => {
        /// A field of a [`Component`] that the comparison of two SBOMs looks
        /// at. The order is the order the changes of one component are
        /// reported in.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ComparedField {
            $( $(#[$doc])* $variant ),+
        }

        impl ComparedField {
            /// Every compared field.
            pub const ALL: &'static [Self] = &[ $( Self::$variant ),+ ];
        }
    };
}

compared_fields! {
    /// The name.
    Name,
    /// The package ecosystem.
    Ecosystem,
    /// The group or namespace (a Maven `groupId`).
    Group,
    /// The version.
    Version,
    /// The version range of an external component.
    VersionRange,
    /// The package URL.
    Purl,
    /// The CPE names.
    Cpe,
    /// The Software Heritage identifiers.
    Swhid,
    /// The SWID tag.
    Swid,
    /// The component type (library, application, ...).
    ComponentType,
    /// Whether the product needs the component at runtime.
    Scope,
    /// Whether the component is external to the product.
    External,
    /// The declared licenses.
    DeclaredLicenses,
    /// The concluded license.
    ConcludedLicense,
    /// The supplier: name, URLs and contacts.
    Supplier,
    /// The manufacturer: name, URLs and contacts.
    Manufacturer,
    /// The author.
    Author,
    /// The digests of the component.
    Hashes,
    /// The external references.
    ExternalReferences,
    /// The description.
    Description,
    /// The copyright text.
    Copyright,
    /// The vulnerabilities. The diff reports them in its own section.
    Vulnerabilities,
    /// The component's VEX status. Reported with the vulnerabilities.
    VexStatus,
    /// The machine-learning model record.
    MlModel,
    /// The dataset record.
    Dataset,
    /// The cryptographic properties.
    CryptoProperties,
}

/// Append `value` with its length, so that two values written one after the
/// other cannot be read as one.
fn put(out: &mut Vec<u8>, value: &str) {
    out.extend((value.len() as u64).to_le_bytes());
    out.extend(value.as_bytes());
}

fn put_optional(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            out.push(1);
            put(out, value);
        }
        None => out.push(0),
    }
}

/// Append `values` as a set: sorted and without repeats, since the order
/// an SBOM lists them in says nothing about the component.
fn put_set(out: &mut Vec<u8>, mut values: Vec<String>) {
    values.sort_unstable();
    values.dedup();
    out.extend((values.len() as u64).to_le_bytes());
    for value in &values {
        put(out, value);
    }
}

/// The digests as `(algorithm, value)`, with the value in lower case: hex
/// digests are the same in either case.
pub(crate) fn digests(hashes: &[Hash]) -> Vec<(String, String)> {
    let mut digests: Vec<(String, String)> = hashes
        .iter()
        .map(|hash| {
            // `provenance` says how far the digest is trusted, at run time.
            let Hash {
                algorithm,
                value,
                provenance: _,
            } = hash;
            (algorithm.to_string(), value.to_ascii_lowercase())
        })
        .collect();
    digests.sort_unstable();
    digests.dedup();
    digests
}

/// An external reference as the reports show it: `vcs: https://…`, with the
/// digests of the referenced content when `with_digests` is set.
pub(crate) fn describe_reference(reference: &ExternalReference, with_digests: bool) -> String {
    // The comment is free text about the reference.
    let ExternalReference {
        ref_type,
        url,
        comment: _,
        hashes,
    } = reference;
    let mut text = format!("{ref_type}: {url}");
    if with_digests {
        for (algorithm, value) in digests(hashes) {
            text.push_str(&format!(" [{algorithm} {value}]"));
        }
    }
    text
}

fn put_organization(out: &mut Vec<u8>, organization: Option<&Organization>) {
    let Some(organization) = organization else {
        out.push(0);
        return;
    };
    let Organization {
        name,
        urls,
        contacts,
    } = organization;
    out.push(1);
    put(out, name);
    put_set(out, urls.clone());
    put_set(out, contacts.iter().map(describe_contact).collect());
}

/// A contact as the reports show it: `Jane Roe <jane@example.com>`.
pub(crate) fn describe_contact(contact: &super::Contact) -> String {
    let super::Contact { name, email, phone } = contact;
    let mut text = name.clone().unwrap_or_default();
    if let Some(email) = email {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&format!("<{email}>"));
    }
    if let Some(phone) = phone {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(phone);
    }
    text
}

fn expressions(licenses: &[LicenseExpression]) -> Vec<String> {
    licenses
        .iter()
        .map(|license| license.expression.clone())
        .collect()
}

impl Component {
    /// Append to `out` the bytes that stand for `field` in a comparison.
    ///
    /// Two components agree on a field exactly when these bytes are equal.
    /// The content hash is taken over the bytes of every field, and the
    /// differ reports the fields whose bytes differ.
    pub(crate) fn write_fingerprint(&self, field: ComparedField, out: &mut Vec<u8>) {
        // Every field of the struct is named here. One that is compared is
        // bound and used below; one that is not is `_`, with the reason. A
        // new field compiles in neither way until someone has decided.
        let Self {
            // The identity the two components were paired by.
            canonical_id: _,
            identifiers,
            name,
            version,
            // Parsed from `version`.
            semver: _,
            component_type,
            ecosystem,
            licenses,
            supplier,
            hashes,
            external_refs,
            vulnerabilities,
            vex_status,
            // The result.
            content_hash: _,
            // Properties and annotations are the producing tool's own
            // notes (file paths, scan details): they differ between two runs
            // of one tool over one product.
            extensions: _,
            description,
            copyright,
            author,
            manufacturer,
            group,
            is_external,
            version_range,
            // Worked out from the version and today's date by enrichment.
            staleness: _,
            eol: _,
            ml_model,
            dataset,
            crypto_properties,
            scope,
        } = self;
        let ComponentIdentifiers {
            purl,
            cpe,
            swhid,
            swid,
            // The id inside one document (`bom-ref`, `SPDXID`).
            format_id: _,
            // Other names the matcher may pair the component by.
            aliases: _,
        } = identifiers;
        let LicenseInfo {
            declared,
            concluded,
            // What a scanner found, file by file.
            evidence: _,
        } = licenses;

        match field {
            ComparedField::Name => put(out, name),
            ComparedField::Ecosystem => put_optional(
                out,
                ecosystem
                    .as_ref()
                    .map(std::string::ToString::to_string)
                    .as_deref(),
            ),
            ComparedField::Group => put_optional(out, group.as_deref()),
            ComparedField::Version => put_optional(out, version.as_deref()),
            ComparedField::VersionRange => put_optional(out, version_range.as_deref()),
            ComparedField::Purl => put_optional(out, purl.as_deref()),
            ComparedField::Cpe => put_set(out, cpe.clone()),
            ComparedField::Swhid => put_set(
                out,
                swhid.iter().map(std::string::ToString::to_string).collect(),
            ),
            ComparedField::Swid => put_optional(out, swid.as_deref()),
            ComparedField::ComponentType => put(out, &component_type.to_string()),
            ComparedField::Scope => put_optional(
                out,
                scope
                    .as_ref()
                    .map(std::string::ToString::to_string)
                    .as_deref(),
            ),
            ComparedField::External => out.push(u8::from(*is_external)),
            ComparedField::DeclaredLicenses => put_set(out, expressions(declared)),
            ComparedField::ConcludedLicense => put_optional(
                out,
                concluded
                    .as_ref()
                    .map(|license| license.expression.as_str()),
            ),
            ComparedField::Supplier => put_organization(out, supplier.as_ref()),
            ComparedField::Manufacturer => put_organization(out, manufacturer.as_ref()),
            ComparedField::Author => put_optional(out, author.as_deref()),
            ComparedField::Hashes => {
                for (algorithm, value) in digests(hashes) {
                    put(out, &algorithm);
                    put(out, &value);
                }
            }
            ComparedField::ExternalReferences => put_set(
                out,
                external_refs
                    .iter()
                    .map(|reference| describe_reference(reference, true))
                    .collect(),
            ),
            ComparedField::Description => put_optional(out, description.as_deref()),
            ComparedField::Copyright => put_optional(out, copyright.as_deref()),
            ComparedField::Vulnerabilities => {
                Self::extend_with_vulnerabilities(out, vulnerabilities)
            }
            ComparedField::VexStatus => put_optional(
                out,
                vex_status
                    .as_ref()
                    .map(|status| format!("{status:?}"))
                    .as_deref(),
            ),
            ComparedField::MlModel => Self::extend_with_ml_model(out, ml_model.as_deref()),
            ComparedField::Dataset => Self::extend_with_dataset(out, dataset),
            ComparedField::CryptoProperties => {
                Self::extend_with_crypto(out, crypto_properties.as_deref());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_has_its_own_place_in_the_list() {
        let mut seen = std::collections::HashSet::new();
        for field in ComparedField::ALL {
            assert!(seen.insert(*field as u8), "{field:?} is listed twice");
        }
    }

    #[test]
    fn a_list_is_compared_as_a_set() {
        let fingerprint = |cpe: &[&str]| {
            let mut component = Component::new("widget".to_string(), "widget".to_string());
            component.identifiers.cpe = cpe.iter().map(ToString::to_string).collect();
            let mut out = Vec::new();
            component.write_fingerprint(ComparedField::Cpe, &mut out);
            out
        };
        assert_eq!(fingerprint(&["a", "b"]), fingerprint(&["b", "a", "b"]));
        assert_ne!(fingerprint(&["a", "b"]), fingerprint(&["ab"]));
        assert_ne!(fingerprint(&["a"]), fingerprint(&[]));
    }
}
