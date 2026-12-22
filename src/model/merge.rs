//! Merging the entries of a component a document lists more than once.
//!
//! A document can list one component twice: the same purl under two
//! bom-refs, or one bom-ref repeated. Parsers settle each entry's canonical
//! id with [`NormalizedSbom::claim_canonical_id`], which keeps entries of a
//! different known name or version apart, and gives a repeat the id its
//! first entry got, also when that entry was re-keyed, under any bom-ref or
//! SPDXID. Entries that share an id are one component
//! ([`Component::is_same_component`]).
//! [`NormalizedSbom::add_component`] merges them with
//! [`Component::merge_duplicate`] and records the duplicate as a
//! [`DuplicateComponent`]. The merged component does not depend on which
//! entry came first:
//!
//! - a list field (hashes, licences, external references, identifiers,
//!   properties, annotations, vulnerabilities) holds every value of every
//!   entry once, sorted; a licence that is not known (`NOASSERTION`, `NONE`,
//!   `TBD`, blank, …) is dropped when another entry names a known one;
//! - a single-valued field that one entry leaves empty, or gives a value
//!   that is not known (a placeholder or sentinel such as `NOASSERTION`,
//!   `NONE` or `TBD`), takes the other entry's known value, without a
//!   conflict;
//! - when the entries give a single-valued field two different known
//!   values, the value that sorts first is kept, and the field is recorded
//!   as a conflict;
//! - the scope is the one of the entry the product needs most at runtime:
//!   `required`, then a scope left unstated (which CycloneDX reads as
//!   `required`), then `optional`, then `excluded`. An entry marked
//!   `excluded` therefore never hides one the product needs, and the
//!   component stays judged by the package rules. Scopes that differ in
//!   effect are recorded as a conflict.
//!
//! Values sort by their JSON form. What counts as known is what every
//! compliance check counts (see `model::known`).
//!
//! [`NormalizedSbom::claim_canonical_id`]: super::NormalizedSbom::claim_canonical_id
//! [`NormalizedSbom::add_component`]: super::NormalizedSbom::add_component

use super::{
    CanonicalId, Component, ComponentExtensions, ComponentIdentifiers, DatasetInfo,
    DependencyScope, Hash, HashProvenance, LicenseExpression, LicenseInfo, MlModelInfo,
    Organization, is_known,
};
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;

/// A component the document lists more than once. Its entries were merged
/// into one component (see [`Component::merge_duplicate`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DuplicateComponent {
    /// The canonical id the entries share: the merged component's key.
    pub canonical_id: CanonicalId,
    /// How many entries the document lists for the component: two or more.
    pub entries: usize,
    /// The entries' format ids (bom-refs, SPDXIDs), each once, sorted.
    pub format_ids: Vec<String>,
    /// The single-valued fields the entries disagree on, by model field
    /// name (`supplier`, `description`, `licenses.concluded`, …), sorted.
    /// The merged component keeps the value that sorts first. Skipped in
    /// JSON when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
}

impl DuplicateComponent {
    /// The record of a component whose first entry has `format_id`, before
    /// its first repeat is counted.
    pub(super) fn first_entry(canonical_id: CanonicalId, format_id: String) -> Self {
        Self {
            canonical_id,
            entries: 1,
            format_ids: vec![format_id],
            conflicts: Vec::new(),
        }
    }

    /// Count one more entry, with its format id and the fields its merge
    /// found in conflict. The format ids are in order, each once, after
    /// [`Self::settle`].
    pub(super) fn count_entry(&mut self, format_id: String, conflicts: BTreeSet<&'static str>) {
        self.entries += 1;
        self.format_ids.push(format_id);
        for field in conflicts {
            insert_sorted(&mut self.conflicts, field.to_string());
        }
    }

    /// Put the format ids in order, each once.
    pub(super) fn settle(&mut self) {
        self.format_ids.sort_unstable();
        self.format_ids.dedup();
    }
}

/// The lists of a model record that a merge still has to sort.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct UnsortedMlLists {
    training_datasets: bool,
    fairness: bool,
    ethical_considerations: bool,
    use_cases: bool,
    performance_metrics: bool,
    data_preprocessing: bool,
}

/// The lists of a dataset record that a merge still has to sort.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct UnsortedDatasetLists {
    sensitivity_classifications: bool,
    governance_owners: bool,
    preprocessing: bool,
    anonymization: bool,
}

/// What the merges of one component have put off (see
/// [`Component::merge_duplicate_deferred`]) beyond its own value lists:
/// which of its organizations had the URLs and contacts of another entry
/// added, and so hold them unsorted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UnsettledMerge {
    supplier: bool,
    manufacturer: bool,
    ml_model: UnsortedMlLists,
    dataset: UnsortedDatasetLists,
}

/// Insert `value` into the sorted, duplicate-free `list`.
fn insert_sorted(list: &mut Vec<String>, value: String) {
    if let Err(at) = list.binary_search(&value) {
        list.insert(at, value);
    }
}

/// The serde form of [`NormalizedSbom::duplicate_components`]: a list of
/// records, since a canonical id is no JSON object key. Reading rebuilds the
/// map, keyed by each record's id.
///
/// [`NormalizedSbom::duplicate_components`]: super::NormalizedSbom::duplicate_components
pub(super) mod duplicate_list {
    use super::{CanonicalId, Deserialize, Deserializer, DuplicateComponent, IndexMap, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        map: &IndexMap<CanonicalId, DuplicateComponent>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map.values())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<IndexMap<CanonicalId, DuplicateComponent>, D::Error> {
        let records = Vec::<DuplicateComponent>::deserialize(deserializer)?;
        Ok(records
            .into_iter()
            .map(|record| (record.canonical_id.clone(), record))
            .collect())
    }
}

/// The key a value sorts by: its JSON form.
fn sort_key<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Every value of both lists once, sorted by `key`. `combine` folds a value
/// into an earlier one with the same key, for the parts the key leaves out;
/// it must not depend on which of the two comes first.
fn union_sorted_by<T>(
    kept: &mut Vec<T>,
    other: Vec<T>,
    key: impl Fn(&T) -> String,
    mut combine: impl FnMut(&mut T, T),
) {
    let mut keyed: Vec<(String, T)> = std::mem::take(kept)
        .into_iter()
        .chain(other)
        .map(|value| (key(&value), value))
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut merged: Vec<(String, T)> = Vec::with_capacity(keyed.len());
    for (k, value) in keyed {
        match merged.last_mut() {
            Some((last_key, last)) if *last_key == k => combine(last, value),
            _ => merged.push((k, value)),
        }
    }
    *kept = merged.into_iter().map(|(_, value)| value).collect();
}

/// Every value of both lists once, sorted by its JSON form.
fn union_sorted<T: Serialize>(kept: &mut Vec<T>, other: Vec<T>) {
    union_sorted_by(kept, other, sort_key, |_, _| {});
}

/// [`union_sorted`] for an identifier list whose first value can be the one
/// the canonical id derives from (CPEs, SWHIDs): the smaller of the two
/// first values stays first, so the merged identifiers still yield the id.
fn union_identifiers<T: Serialize>(kept: &mut Vec<T>, other: Vec<T>) {
    let front = match (kept.first().map(sort_key), other.first().map(sort_key)) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    union_sorted(kept, other);
    if let Some(front) = front
        && let Some(at) = kept.iter().position(|value| sort_key(value) == front)
    {
        let value = kept.remove(at);
        kept.insert(0, value);
    }
}

/// The first half of [`union_identifiers`], for a merge that is settled
/// later: the other entry's values are added at the end, and the smaller of
/// the two first values is kept in front. [`settle_identifiers`] does the
/// rest; several of these followed by one of it leave the list a
/// [`union_identifiers`] after each would.
fn append_identifiers<T: Serialize>(kept: &mut Vec<T>, other: Vec<T>) {
    let other_in_front = match (kept.first(), other.first()) {
        (Some(a), Some(b)) => sort_key(b) < sort_key(a),
        _ => false,
    };
    let at = kept.len();
    kept.extend(other);
    if other_in_front {
        kept.swap(0, at);
    }
}

/// Sort a list filled by [`append_identifiers`], each value once, with its
/// first value still first.
fn settle_identifiers<T: Serialize>(list: &mut Vec<T>) {
    union_identifiers(list, Vec::new());
}

/// Keep one value of a single-valued field: an absent value takes the other
/// entry's, and of two different values the one that sorts first is kept.
/// Returns whether the two entries disagree.
fn pick<T: Serialize>(kept: &mut Option<T>, other: Option<T>) -> bool {
    let Some(other) = other else {
        return false;
    };
    match kept {
        None => {
            *kept = Some(other);
            false
        }
        Some(current) => pick_value(current, other),
    }
}

/// [`pick`] for a field that always has a value.
fn pick_value<T: Serialize>(kept: &mut T, other: T) -> bool {
    let (current, incoming) = (sort_key(kept), sort_key(&other));
    if incoming < current {
        *kept = other;
    }
    current != incoming
}

/// Keep one value of a field some of whose values carry no information,
/// which `known` tells apart: a known value beats one that is not known,
/// whichever entry gives it, and the two do not disagree; of two known
/// values the one that sorts first is kept, and they disagree when they
/// differ; of two values that are not known, the one that sorts first is
/// kept without a disagreement. Returns whether the entries disagree.
fn pick_known<T: Serialize>(kept: &mut T, other: T, known: impl Fn(&T) -> bool) -> bool {
    match (known(kept), known(&other)) {
        (true, false) => false,
        (false, true) => {
            *kept = other;
            false
        }
        (true, true) => pick_value(kept, other),
        (false, false) => {
            pick_value(kept, other);
            false
        }
    }
}

/// Whether a text field holds a known value: present, not blank, and no
/// placeholder or sentinel such as `TBD` or `NOASSERTION`.
fn known_text(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(is_known)
}

/// [`pick_known`] for a text field.
fn pick_text(kept: &mut Option<String>, other: Option<String>) -> bool {
    pick_known(kept, other, known_text)
}

/// [`pick_known`] for an organization, known when its name is: two entries
/// naming the same organization add up its URLs and contacts. They are
/// added at the end, and `unsorted` is set: [`settle_organization`] sorts
/// them. An organization that replaces the kept one has its lists as its
/// entry gave them, and `unsorted` is cleared.
fn pick_organization(
    kept: &mut Option<Organization>,
    other: Option<Organization>,
    unsorted: &mut bool,
) -> bool {
    match (kept.as_mut(), other) {
        (Some(current), Some(incoming)) if current.name == incoming.name => {
            current.urls.extend(incoming.urls);
            current.contacts.extend(incoming.contacts);
            *unsorted = true;
            false
        }
        (_, other) => {
            let name_before = kept.as_ref().map(|org| org.name.clone());
            let disagree = pick_known(kept, other, |org| {
                org.as_ref().is_some_and(|org| is_known(&org.name))
            });
            // The pick is decided by the name, the first key of the JSON
            // form, so the unsorted lists have no say in it.
            if kept.as_ref().map(|org| &org.name) != name_before.as_ref() {
                *unsorted = false;
            }
            disagree
        }
    }
}

/// Sort the URLs and contacts of an organization that
/// [`pick_organization`] added to, each value once.
fn settle_organization(organization: &mut Option<Organization>) {
    if let Some(organization) = organization {
        union_sorted(&mut organization.urls, Vec::new());
        union_sorted(&mut organization.contacts, Vec::new());
    }
}

/// Deterministic order-independent pick for `Option<f64>` fields.
fn pick_f64(kept: &mut Option<f64>, other: Option<f64>) -> bool {
    let Some(other) = other else {
        return false;
    };
    match kept {
        None => {
            *kept = Some(other);
            false
        }
        Some(current) => {
            let ord = other.total_cmp(current);
            if ord == std::cmp::Ordering::Less {
                *current = other;
            }
            ord != std::cmp::Ordering::Equal
        }
    }
}

/// Merge two [`MlModelInfo`] blocks field-by-field so partial duplicate entries
/// (e.g. one carrying architecture/quantization and another carrying metrics or
/// training datasets) union cleanly without losing metadata from either entry.
fn merge_ml_model(
    kept: &mut Option<Box<MlModelInfo>>,
    other: Option<Box<MlModelInfo>>,
    unsorted: &mut UnsortedMlLists,
    record: &mut impl FnMut(&'static str, bool),
) {
    let Some(incoming) = other else {
        return;
    };
    let Some(current) = kept.as_deref_mut() else {
        *kept = Some(incoming);
        return;
    };
    let MlModelInfo {
        approach,
        architecture_family,
        architecture_name,
        task,
        quantization,
        limitations,
        training_datasets,
        energy_kwh_training,
        model_card_url,
        fairness,
        ethical_considerations,
        use_cases,
        performance_metrics,
        data_preprocessing,
    } = *incoming;

    record(
        "ml_model.approach",
        pick_text(&mut current.approach, approach),
    );
    record(
        "ml_model.architecture_family",
        pick_text(&mut current.architecture_family, architecture_family),
    );
    record(
        "ml_model.architecture_name",
        pick_text(&mut current.architecture_name, architecture_name),
    );
    record("ml_model.task", pick_text(&mut current.task, task));
    record(
        "ml_model.quantization",
        pick_text(&mut current.quantization, quantization),
    );
    record(
        "ml_model.limitations",
        pick_text(&mut current.limitations, limitations),
    );
    record(
        "ml_model.energy_kwh_training",
        pick_f64(&mut current.energy_kwh_training, energy_kwh_training),
    );
    record(
        "ml_model.model_card_url",
        pick_text(&mut current.model_card_url, model_card_url),
    );

    // Two values of one metric are a disagreement the lists alone would not
    // show. The first entry of a key is enough: any disagreement among the
    // values differs from it.
    record(
        "ml_model.performance_metrics",
        performance_metrics.iter().any(|metric| {
            metric.metric_type.is_some()
                && current
                    .performance_metrics
                    .iter()
                    .find(|kept| {
                        kept.metric_type == metric.metric_type && kept.slice == metric.slice
                    })
                    .is_some_and(|kept| kept.value != metric.value)
        }),
    );

    add_list(
        &mut current.training_datasets,
        training_datasets,
        &mut unsorted.training_datasets,
    );
    add_list(&mut current.fairness, fairness, &mut unsorted.fairness);
    add_list(
        &mut current.ethical_considerations,
        ethical_considerations,
        &mut unsorted.ethical_considerations,
    );
    add_list(&mut current.use_cases, use_cases, &mut unsorted.use_cases);
    add_list(
        &mut current.performance_metrics,
        performance_metrics,
        &mut unsorted.performance_metrics,
    );
    add_list(
        &mut current.data_preprocessing,
        data_preprocessing,
        &mut unsorted.data_preprocessing,
    );
}

/// Add another entry's values of a list. A list that only one entry gives, or
/// that both give alike, keeps its order: a diff compares lists in order, and
/// an entry listed twice must read as the same entry listed once. Any other
/// pair is left to be sorted.
fn add_list<T: PartialEq>(kept: &mut Vec<T>, other: Vec<T>, unsorted: &mut bool) {
    if other.is_empty() || *kept == other {
        return;
    }
    if kept.is_empty() {
        *kept = other;
    } else {
        kept.extend(other);
        *unsorted = true;
    }
}

/// Sort and deduplicate the list fields of an [`MlModelInfo`] merged by
/// [`merge_ml_model`].
fn settle_ml_model(ml_model: &mut Option<Box<MlModelInfo>>, unsorted: &UnsortedMlLists) {
    let Some(ml) = ml_model.as_deref_mut() else {
        return;
    };
    if unsorted.training_datasets {
        union_sorted_by(
            &mut ml.training_datasets,
            Vec::new(),
            |ds| {
                ds.reference
                    .as_deref()
                    .filter(|r| is_known(r))
                    .map_or_else(|| format!("raw:{}", sort_key(ds)), |r| format!("ref:{r}"))
            },
            |kept, other| {
                pick_text(&mut kept.name, other.name);
                pick_text(&mut kept.purl, other.purl);
            },
        );
    }
    if unsorted.fairness {
        union_sorted(&mut ml.fairness, Vec::new());
    }
    if unsorted.ethical_considerations {
        union_sorted(&mut ml.ethical_considerations, Vec::new());
    }
    if unsorted.use_cases {
        union_sorted(&mut ml.use_cases, Vec::new());
    }
    if unsorted.performance_metrics {
        union_sorted(&mut ml.performance_metrics, Vec::new());
    }
    if unsorted.data_preprocessing {
        union_sorted(&mut ml.data_preprocessing, Vec::new());
    }
}

/// Merge two [`DatasetInfo`] blocks field-by-field so partial duplicate entries
/// retain all sensitivity classifications, governance owners, preprocessing,
/// anonymization steps, and scalar metadata.
fn merge_dataset(
    kept: &mut Option<DatasetInfo>,
    other: Option<DatasetInfo>,
    unsorted: &mut UnsortedDatasetLists,
    record: &mut impl FnMut(&'static str, bool),
) {
    let Some(incoming) = other else {
        return;
    };
    let Some(current) = kept.as_mut() else {
        *kept = Some(incoming);
        return;
    };
    let DatasetInfo {
        dataset_type,
        sensitivity_classifications,
        governance_owners,
        intended_use,
        confidentiality_level,
        preprocessing,
        anonymization,
    } = incoming;

    record(
        "dataset.dataset_type",
        pick_text(&mut current.dataset_type, dataset_type),
    );
    record(
        "dataset.intended_use",
        pick_text(&mut current.intended_use, intended_use),
    );
    record(
        "dataset.confidentiality_level",
        pick_text(&mut current.confidentiality_level, confidentiality_level),
    );

    add_list(
        &mut current.sensitivity_classifications,
        sensitivity_classifications,
        &mut unsorted.sensitivity_classifications,
    );
    add_list(
        &mut current.governance_owners,
        governance_owners,
        &mut unsorted.governance_owners,
    );
    add_list(
        &mut current.preprocessing,
        preprocessing,
        &mut unsorted.preprocessing,
    );
    add_list(
        &mut current.anonymization,
        anonymization,
        &mut unsorted.anonymization,
    );
}

/// Sort and deduplicate the list fields of a [`DatasetInfo`] merged by
/// [`merge_dataset`].
fn settle_dataset(dataset: &mut Option<DatasetInfo>, unsorted: &UnsortedDatasetLists) {
    let Some(ds) = dataset.as_mut() else {
        return;
    };
    if unsorted.sensitivity_classifications {
        union_sorted(&mut ds.sensitivity_classifications, Vec::new());
    }
    if unsorted.governance_owners {
        union_sorted(&mut ds.governance_owners, Vec::new());
    }
    if unsorted.preprocessing {
        union_sorted(&mut ds.preprocessing, Vec::new());
    }
    if unsorted.anonymization {
        union_sorted(&mut ds.anonymization, Vec::new());
    }
}

/// Whether a licence expression is known (not `NOASSERTION`, `NONE`, a
/// placeholder or blank).
fn known_license(license: &LicenseExpression) -> bool {
    is_known(&license.expression)
}

impl Component {
    /// Whether `other`, which shares this component's canonical id, is
    /// another entry of it rather than another component: their names and
    /// versions agree wherever both are known. A name or version that is
    /// absent, blank or not known (`NOASSERTION`, `TBD`, …) agrees with any,
    /// so an entry that leaves it out is merged into the one that gives it.
    #[must_use]
    pub fn is_same_component(&self, other: &Self) -> bool {
        let agree = |a: Option<&str>, b: Option<&str>| match (
            a.filter(|v| is_known(v)),
            b.filter(|v| is_known(v)),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        agree(Some(&self.name), Some(&other.name))
            && agree(self.version.as_deref(), other.version.as_deref())
    }

    /// Merge `other`, another entry of this component (see
    /// [`Self::is_same_component`]), into it, and return the single-valued
    /// fields the two disagree on, by model field name.
    ///
    /// The result does not depend on which entry is `self` (see the module
    /// docs of `model::merge`): list fields hold every value once, sorted,
    /// and a licence that is not known is dropped when the other entry names
    /// a known one; an absent or unknown value (`NOASSERTION`, `NONE`, `TBD`,
    /// blank, …) takes the other entry's known value, without a conflict; of
    /// two different known values the one that sorts first (by its JSON
    /// form) is kept and the field is returned as a conflict. Two entries
    /// naming the same supplier or manufacturer add up its URLs and
    /// contacts. The format id (bom-ref, SPDXID) that sorts first is kept
    /// without a conflict, since entries of one component often carry two.
    /// The verbatim source JSON and the raw extension data follow the same
    /// rule but are not reported: they differ whenever the entries do. The
    /// content hash is recomputed.
    pub fn merge_duplicate(&mut self, other: Self) -> BTreeSet<&'static str> {
        let mut owed = UnsettledMerge::default();
        let conflicts = self.merge_duplicate_deferred(other, &mut owed);
        self.settle_merge(owed);
        conflicts
    }

    /// [`Self::merge_duplicate`] without its last step: every single value
    /// is decided, but the values of a list are only added at its end, and
    /// the content hash is left as it was. [`Self::settle_merge`] sorts the
    /// lists and computes the hash; any number of these followed by one of
    /// it leave the component as a [`Self::merge_duplicate`] for each entry
    /// would.
    ///
    /// Sorting a list means writing each of its values as JSON, so a merge
    /// that sorts costs as much as everything merged before it: a component
    /// listed thousands of times took the square of that to load. `owed`
    /// carries what the later step must know, from one merge to the next.
    pub(crate) fn merge_duplicate_deferred(
        &mut self,
        other: Self,
        owed: &mut UnsettledMerge,
    ) -> BTreeSet<&'static str> {
        let mut conflicts = BTreeSet::new();
        let mut record = |field: &'static str, disagree: bool| {
            if disagree {
                conflicts.insert(field);
            }
        };
        let Self {
            canonical_id: _,
            identifiers,
            name,
            version,
            semver: _,
            component_type,
            ecosystem,
            licenses,
            supplier,
            hashes,
            external_refs,
            vulnerabilities,
            vex_status,
            content_hash: _,
            extensions,
            description,
            copyright,
            author,
            manufacturer,
            group,
            is_external,
            version_range,
            staleness,
            eol,
            ml_model,
            dataset,
            crypto_properties,
            scope,
        } = other;

        record("name", pick_known(&mut self.name, name, |n| is_known(n)));
        let version_before = self.version.clone();
        record("version", pick_text(&mut self.version, version));
        if self.version != version_before {
            self.semver = self
                .version
                .as_deref()
                .and_then(|v| semver::Version::parse(v).ok());
        }

        let ComponentIdentifiers {
            purl,
            cpe,
            swhid,
            swid,
            format_id,
            aliases,
        } = identifiers;
        let ids = &mut self.identifiers;
        record("identifiers.purl", pick_text(&mut ids.purl, purl));
        append_identifiers(&mut ids.cpe, cpe);
        append_identifiers(&mut ids.swhid, swhid);
        record("identifiers.swid", pick_text(&mut ids.swid, swid));
        if format_id < ids.format_id {
            ids.format_id = format_id;
        }
        ids.aliases.extend(aliases);

        record(
            "component_type",
            pick_value(&mut self.component_type, component_type),
        );
        record("ecosystem", pick(&mut self.ecosystem, ecosystem));

        let LicenseInfo {
            declared,
            concluded,
            evidence,
        } = licenses;
        self.licenses.declared.extend(declared);
        record(
            "licenses.concluded",
            pick_known(&mut self.licenses.concluded, concluded, |l| {
                l.as_ref().is_some_and(known_license)
            }),
        );
        self.licenses.evidence.extend(evidence);

        record(
            "supplier",
            pick_organization(&mut self.supplier, supplier, &mut owed.supplier),
        );
        self.hashes.extend(hashes);
        self.external_refs.extend(external_refs);
        self.vulnerabilities.extend(vulnerabilities);
        record("vex_status", pick(&mut self.vex_status, vex_status));

        let ComponentExtensions {
            properties,
            annotations,
            raw,
            source_json,
        } = extensions;
        self.extensions.properties.extend(properties);
        self.extensions.annotations.extend(annotations);
        pick(&mut self.extensions.raw, raw);
        pick(&mut self.extensions.source_json, source_json);

        record("description", pick_text(&mut self.description, description));
        record("copyright", pick_text(&mut self.copyright, copyright));
        record("author", pick_text(&mut self.author, author));
        record(
            "manufacturer",
            pick_organization(&mut self.manufacturer, manufacturer, &mut owed.manufacturer),
        );
        record("group", pick_text(&mut self.group, group));
        record(
            "is_external",
            pick_value(&mut self.is_external, is_external),
        );
        record(
            "version_range",
            pick_text(&mut self.version_range, version_range),
        );
        record("staleness", pick(&mut self.staleness, staleness));
        record("eol", pick(&mut self.eol, eol));
        merge_ml_model(
            &mut self.ml_model,
            ml_model,
            &mut owed.ml_model,
            &mut record,
        );
        merge_dataset(&mut self.dataset, dataset, &mut owed.dataset, &mut record);
        record(
            "crypto_properties",
            pick(&mut self.crypto_properties, crypto_properties),
        );
        record("scope", pick_scope(&mut self.scope, scope));

        conflicts
    }

    /// The last step of a merge, after one or more
    /// [`Self::merge_duplicate_deferred`]: every value of a list once, in
    /// order, and the content hash of the result.
    pub(crate) fn settle_merge(&mut self, owed: UnsettledMerge) {
        let ids = &mut self.identifiers;
        settle_identifiers(&mut ids.cpe);
        settle_identifiers(&mut ids.swhid);
        union_sorted(&mut ids.aliases, Vec::new());

        // Keyed by the expression alone: the resolved name is display
        // metadata, and of two names the one that sorts first is kept. A
        // licence that is not known adds nothing beside a known one.
        union_sorted_by(
            &mut self.licenses.declared,
            Vec::new(),
            |license| license.expression.clone(),
            |kept, other| {
                pick(&mut kept.resolved_name, other.resolved_name);
            },
        );
        if self.licenses.declared.iter().any(known_license) {
            self.licenses.declared.retain(known_license);
        }
        union_sorted(&mut self.licenses.evidence, Vec::new());

        if owed.supplier {
            settle_organization(&mut self.supplier);
        }
        if owed.manufacturer {
            settle_organization(&mut self.manufacturer);
        }
        settle_ml_model(&mut self.ml_model, &owed.ml_model);
        settle_dataset(&mut self.dataset, &owed.dataset);
        // A hash several entries carry keeps the authored provenance if any
        // entry has it (provenance is no part of the JSON form).
        union_sorted_by(
            &mut self.hashes,
            Vec::new(),
            sort_key,
            |kept: &mut Hash, other| {
                if other.provenance == HashProvenance::Authored {
                    kept.provenance = HashProvenance::Authored;
                }
            },
        );
        union_sorted(&mut self.external_refs, Vec::new());
        union_sorted(&mut self.vulnerabilities, Vec::new());
        union_sorted(&mut self.extensions.properties, Vec::new());
        union_sorted(&mut self.extensions.annotations, Vec::new());

        self.calculate_content_hash();
    }
}

/// Keep the scope of the entry the product needs most at runtime (see the
/// module docs): an entry marked `excluded` never hides one that is
/// `required`, or that states no scope, which CycloneDX reads as
/// `required`. Returns whether the two scopes differ in effect, an unstated
/// scope counting as `required`.
fn pick_scope(kept: &mut Option<DependencyScope>, other: Option<DependencyScope>) -> bool {
    const fn need(scope: Option<&DependencyScope>) -> u8 {
        match scope {
            Some(DependencyScope::Required) => 3,
            None => 2,
            Some(DependencyScope::Optional) => 1,
            Some(DependencyScope::Excluded) => 0,
        }
    }
    let effective =
        |scope: Option<&DependencyScope>| scope.cloned().unwrap_or(DependencyScope::Required);
    let disagree = effective(kept.as_ref()) != effective(other.as_ref());
    if need(other.as_ref()) > need(kept.as_ref()) {
        *kept = other;
    }
    disagree
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ExternalRefType, ExternalReference, HashAlgorithm, LicenseExpression, NormalizedSbom,
        Property,
    };

    fn hash(value: &str) -> Hash {
        Hash::new(HashAlgorithm::Sha256, value.to_string())
    }

    fn reference(url: &str) -> ExternalReference {
        ExternalReference {
            ref_type: ExternalRefType::Vcs,
            url: url.to_string(),
            comment: None,
            hashes: Vec::new(),
        }
    }

    /// An entry of `lodash` 4.17.21 under one purl, with the bom-ref
    /// `format_id`.
    fn entry(format_id: &str) -> Component {
        Component::new("lodash".to_string(), format_id.to_string())
            .with_version("4.17.21".to_string())
            .with_purl("pkg:npm/lodash@4.17.21".to_string())
    }

    /// Three entries of one component that between them carry list values,
    /// fill each other's gaps and disagree on a description.
    fn three_entries() -> Vec<Component> {
        let mut a = entry("ref-a");
        a.hashes = vec![hash("bb"), hash("aa")];
        a.licenses
            .add_declared(LicenseExpression::new("MIT".to_string()));
        a.description = Some("Lodash utilities".to_string());
        a.extensions.properties = vec![Property {
            name: "cdx:npm:package:path".to_string(),
            value: "node_modules/lodash".to_string(),
        }];
        let mut b = entry("ref-b");
        b.hashes = vec![hash("aa")];
        b.licenses
            .add_declared(LicenseExpression::new("MIT".to_string()));
        b.external_refs = vec![reference("https://github.com/lodash/lodash")];
        b.description = Some("A utility library".to_string());
        b.supplier = Some(Organization::new("OpenJS Foundation".to_string()));
        let mut c = entry("ref-a");
        c.copyright = Some("Copyright OpenJS Foundation".to_string());
        c.description = Some("  ".to_string());
        vec![a, b, c]
    }

    /// Every order of `entries`.
    fn permutations(entries: &[Component]) -> Vec<Vec<Component>> {
        if entries.len() <= 1 {
            return vec![entries.to_vec()];
        }
        let mut all = Vec::new();
        for (i, first) in entries.iter().enumerate() {
            let mut rest = entries.to_vec();
            rest.remove(i);
            for mut tail in permutations(&rest) {
                tail.insert(0, first.clone());
                all.push(tail);
            }
        }
        all
    }

    fn sbom_of(entries: Vec<Component>) -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();
        for c in entries {
            sbom.add_component(c);
        }
        sbom
    }

    /// An entry marked `excluded` never hides one the product needs: the
    /// merged scope is the most needed one in every order, so the component
    /// stays judged, and scopes that differ in effect are a conflict.
    #[test]
    fn an_excluded_entry_never_hides_a_needed_one() {
        use crate::model::DependencyScope::{Excluded, Optional, Required};
        let with_scope = |format_id: &str, scope: Option<DependencyScope>| {
            let mut c = entry(format_id);
            c.scope = scope;
            c
        };
        for (a, b, merged, conflict) in [
            (Some(Excluded), Some(Required), Some(Required), true),
            (Some(Excluded), None, None, true),
            (Some(Excluded), Some(Optional), Some(Optional), true),
            (Some(Optional), Some(Required), Some(Required), true),
            (Some(Optional), None, None, true),
            (None, Some(Required), Some(Required), false),
            (Some(Excluded), Some(Excluded), Some(Excluded), false),
            (None, None, None, false),
        ] {
            for (first, second) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
                let mut kept = with_scope("ref-a", first.clone());
                let conflicts = kept.merge_duplicate(with_scope("ref-b", second.clone()));
                assert_eq!(kept.scope, merged, "{first:?} + {second:?}");
                assert_eq!(
                    conflicts.contains("scope"),
                    conflict,
                    "{first:?} + {second:?}: {conflicts:?}"
                );
            }
        }
    }

    #[test]
    fn the_merge_does_not_depend_on_entry_order() {
        let orders = permutations(&three_entries());
        assert_eq!(orders.len(), 6);
        let merged: Vec<(String, u64, String)> = orders
            .into_iter()
            .map(|order| {
                let sbom = sbom_of(order);
                assert_eq!(sbom.components.len(), 1);
                let component = sbom.components.values().next().expect("one component");
                let records: Vec<&DuplicateComponent> =
                    sbom.duplicate_components.values().collect();
                (
                    serde_json::to_string(component).expect("serializes"),
                    component.content_hash,
                    serde_json::to_string(&records).expect("serializes"),
                )
            })
            .collect();
        for other in &merged[1..] {
            assert_eq!(other, &merged[0]);
        }
    }

    /// The component, its content hash and the duplicate records of an SBOM
    /// that holds one component.
    fn merged(sbom: &NormalizedSbom) -> (String, u64, String) {
        assert_eq!(sbom.components.len(), 1);
        let component = sbom.components.values().next().expect("one component");
        let records: Vec<&DuplicateComponent> = sbom.duplicate_components.values().collect();
        (
            serde_json::to_string(component).expect("serializes"),
            component.content_hash,
            serde_json::to_string(&records).expect("serializes"),
        )
    }

    /// A parser merges every repeat first and sorts once
    /// ([`NormalizedSbom::add_component_deferred`], then
    /// [`NormalizedSbom::settle_duplicates`]); [`NormalizedSbom::add_component`]
    /// sorts at each repeat. The two give the same component, hash and
    /// record for every order of the entries.
    #[test]
    fn sorting_once_gives_what_sorting_at_every_repeat_gives() {
        let org = |name: &str, urls: &[&str]| {
            let mut org = Organization::new(name.to_string());
            org.urls = urls.iter().map(|url| (*url).to_string()).collect();
            org
        };
        let mut entries = three_entries();
        // Two entries name one supplier, with URLs out of order; a third
        // names another. A manufacturer only one entry names keeps its URLs
        // as that entry gave them.
        entries[0].supplier = Some(org("OpenJS Foundation", &["https://b", "https://a"]));
        entries[1].supplier = Some(org("OpenJS Foundation", &["https://c", "https://a"]));
        entries[2].supplier = Some(org("Acme", &["https://z", "https://y"]));
        entries[2].manufacturer = Some(org("Zeta", &["https://z", "https://y"]));
        entries[0].identifiers.cpe = vec![
            "cpe:2.3:a:m:lodash:4.17.21:*:*:*:*:*:*:*".to_string(),
            "cpe:2.3:a:b:lodash:4.17.21:*:*:*:*:*:*:*".to_string(),
        ];
        entries[1].identifiers.cpe = vec![
            "cpe:2.3:a:z:lodash:4.17.21:*:*:*:*:*:*:*".to_string(),
            "cpe:2.3:a:a:lodash:4.17.21:*:*:*:*:*:*:*".to_string(),
        ];
        entries[1].identifiers.aliases = vec!["lodash-js".to_string(), "Lodash".to_string()];
        let mut fourth = entry("ref-d");
        fourth.hashes = vec![hash("cc"), hash("aa")];
        fourth
            .licenses
            .add_declared(LicenseExpression::new("NOASSERTION".to_string()));
        fourth.manufacturer = Some(org("Acme", &["https://q", "https://p"]));
        entries.push(fourth);

        let orders = permutations(&entries);
        assert_eq!(orders.len(), 24);
        for order in orders {
            let at_every_repeat = sbom_of(order.clone());
            let mut once = NormalizedSbom::default();
            for component in order {
                once.add_component_deferred(component);
            }
            assert_eq!(once.unsettled.len(), 1, "the merges are owed a sort");
            once.settle_duplicates();
            assert!(once.unsettled.is_empty());
            assert_eq!(merged(&once), merged(&at_every_repeat));
        }
    }

    /// A manufacturer that only one entry names is not touched by the
    /// merge: its URLs stay as the entry gave them, in either order of the
    /// entries, sorted once or at every repeat.
    #[test]
    fn an_organization_of_one_entry_keeps_its_urls_as_given() {
        let mut named = entry("ref-a");
        let mut zeta = Organization::new("Zeta".to_string());
        zeta.urls = vec!["https://z".to_string(), "https://a".to_string()];
        named.manufacturer = Some(zeta.clone());
        let bare = entry("ref-b");
        for order in permutations(&[named, bare]) {
            let sbom = sbom_of(order);
            let component = sbom.components.values().next().expect("one component");
            assert_eq!(component.manufacturer, Some(zeta.clone()));
        }
    }

    /// A component of another version under a taken id replaces the one
    /// there; when that one still owes a sort, the newcomer owes none and
    /// keeps its lists as given, and the record's format ids are in order.
    #[test]
    fn a_replacement_owes_nothing_of_the_component_it_replaces() {
        let mut sbom = NormalizedSbom::default();
        sbom.add_component_deferred(entry("ref-b"));
        sbom.add_component_deferred(entry("ref-a"));
        assert_eq!(sbom.unsettled.len(), 1);
        let mut newcomer = entry("ref-c").with_version("5.0.0".to_string());
        newcomer.canonical_id = entry("ref-a").canonical_id;
        newcomer.hashes = vec![hash("bb"), hash("aa")];
        sbom.add_component_deferred(newcomer.clone());
        assert!(sbom.unsettled.is_empty());
        sbom.settle_duplicates();

        let component = sbom.components.values().next().expect("one component");
        assert_eq!(component.hashes, newcomer.hashes);
        let record = sbom.duplicate_components.values().next().expect("record");
        assert_eq!(record.format_ids, ["ref-a", "ref-b"]);
    }

    #[test]
    fn list_fields_hold_every_value_once_and_single_values_fill_gaps() {
        let sbom = sbom_of(three_entries());
        let c = sbom.components.values().next().expect("one component");
        let hashes: Vec<&str> = c.hashes.iter().map(|h| h.value.as_str()).collect();
        assert_eq!(hashes, ["aa", "bb"], "sorted, each once");
        assert_eq!(c.licenses.declared.len(), 1, "MIT once");
        assert_eq!(c.external_refs.len(), 1);
        assert_eq!(c.extensions.properties.len(), 1);
        // A gap takes the other entry's value, without a conflict.
        assert_eq!(
            c.supplier.as_ref().map(|s| s.name.as_str()),
            Some("OpenJS Foundation")
        );
        assert_eq!(c.copyright.as_deref(), Some("Copyright OpenJS Foundation"));
        // Two descriptions: the one that sorts first, and a conflict; the
        // blank one is no value.
        assert_eq!(c.description.as_deref(), Some("A utility library"));
        assert_eq!(
            c.identifiers.format_id, "ref-a",
            "the format id that sorts first"
        );

        let record = &sbom.duplicate_components[&c.canonical_id];
        assert_eq!(record.entries, 3);
        assert_eq!(record.format_ids, ["ref-a", "ref-b"]);
        assert_eq!(record.conflicts, ["description"]);
        assert_eq!(sbom.collision_count, 2, "two entries repeat the first");
    }

    #[test]
    fn an_exact_repeat_is_merged_and_counted() {
        let sbom = sbom_of(vec![entry("ref-a"), entry("ref-a")]);
        assert_eq!(sbom.components.len(), 1);
        assert_eq!(sbom.collision_count, 1, "an exact repeat counts too");
        let record = sbom.duplicate_components.values().next().expect("recorded");
        assert_eq!(record.entries, 2);
        assert_eq!(record.format_ids, ["ref-a"]);
        assert!(record.conflicts.is_empty());
    }

    #[test]
    fn the_same_organization_adds_up_and_another_one_conflicts() {
        let mut a = entry("ref-a");
        let mut acme = Organization::new("Acme".to_string());
        acme.urls = vec!["https://acme.example".to_string()];
        a.supplier = Some(acme.clone());
        let mut b = entry("ref-b");
        acme.urls = vec!["https://acme.example/oss".to_string()];
        b.supplier = Some(acme);
        let sbom = sbom_of(vec![a, b]);
        let c = sbom.components.values().next().expect("one component");
        assert_eq!(c.supplier.as_ref().map(|s| s.urls.len()), Some(2));
        assert!(
            sbom.duplicate_components[&c.canonical_id]
                .conflicts
                .is_empty()
        );

        let mut a = entry("ref-a");
        a.supplier = Some(Organization::new("Zeta".to_string()));
        let mut b = entry("ref-b");
        b.supplier = Some(Organization::new("Acme".to_string()));
        let sbom = sbom_of(vec![a, b]);
        let c = sbom.components.values().next().expect("one component");
        assert_eq!(c.supplier.as_ref().map(|s| s.name.as_str()), Some("Acme"));
        assert_eq!(
            sbom.duplicate_components[&c.canonical_id].conflicts,
            ["supplier"]
        );
    }

    /// A known value beats one that is not known (NOASSERTION, NONE, TBD,
    /// N/A, blank), whichever entry gives which, and that is no conflict.
    /// Every known value here sorts after its placeholder, so keeping the
    /// value that sorts first would keep the placeholder.
    #[test]
    fn a_known_value_beats_a_placeholder_in_either_order() {
        let license = |id: &str| LicenseExpression::new(id.to_string());
        let mut real = entry("ref-a");
        real.supplier = Some(Organization::new("Zeta Components Ltd".to_string()));
        real.manufacturer = Some(Organization::new("Zeta Labs".to_string()));
        real.author = Some("Zoe Writer".to_string());
        real.licenses.add_declared(license("MIT"));
        real.licenses.concluded = Some(license("Zlib"));
        real.identifiers.swid = Some("swid:zeta:lodash".to_string());
        real.description = Some("Zeta's lodash build".to_string());
        let mut placeholder = entry("ref-b");
        placeholder.supplier = Some(Organization::new("NOASSERTION".to_string()));
        placeholder.manufacturer = Some(Organization::new("  ".to_string()));
        placeholder.author = Some("TBD".to_string());
        placeholder.licenses.add_declared(license("NOASSERTION"));
        placeholder.licenses.add_declared(license("NONE"));
        placeholder.licenses.concluded = Some(license("NONE"));
        placeholder.identifiers.swid = Some("NOASSERTION".to_string());
        placeholder.description = Some("N/A".to_string());

        for order in [
            vec![real.clone(), placeholder.clone()],
            vec![placeholder, real],
        ] {
            let sbom = sbom_of(order);
            let c = sbom.components.values().next().expect("one component");
            let name = |org: &Option<Organization>| org.as_ref().map(|o| o.name.clone());
            assert_eq!(name(&c.supplier).as_deref(), Some("Zeta Components Ltd"));
            assert_eq!(name(&c.manufacturer).as_deref(), Some("Zeta Labs"));
            assert_eq!(c.author.as_deref(), Some("Zoe Writer"));
            let declared: Vec<&str> = c
                .licenses
                .declared
                .iter()
                .map(|l| l.expression.as_str())
                .collect();
            assert_eq!(declared, ["MIT"], "NOASSERTION and NONE add nothing to MIT");
            assert_eq!(
                c.licenses.concluded.as_ref().map(|l| l.expression.as_str()),
                Some("Zlib")
            );
            assert_eq!(c.identifiers.swid.as_deref(), Some("swid:zeta:lodash"));
            assert_eq!(c.description.as_deref(), Some("Zeta's lodash build"));
            assert!(
                sbom.duplicate_components[&c.canonical_id]
                    .conflicts
                    .is_empty(),
                "a placeholder against a known value is no conflict"
            );
        }
    }

    /// Placeholders alone stay as they are: a licence list of placeholders
    /// only is kept, and two placeholders are no conflict.
    #[test]
    fn placeholders_alone_are_kept_without_a_conflict() {
        let mut a = entry("ref-a");
        a.licenses
            .add_declared(LicenseExpression::new("NOASSERTION".to_string()));
        a.author = Some("TBD".to_string());
        let mut b = entry("ref-b");
        b.author = Some("N/A".to_string());
        let sbom = sbom_of(vec![a, b]);
        let c = sbom.components.values().next().expect("one component");
        assert_eq!(c.licenses.declared.len(), 1);
        assert!(c.author.is_some());
        assert!(
            sbom.duplicate_components[&c.canonical_id]
                .conflicts
                .is_empty()
        );
    }

    /// An entry that leaves out the name or version (absent, or a
    /// placeholder) is no other component: in either order the parsers'
    /// claim keeps the shared id, and the merged component has the known
    /// name and version. Two known versions stay two components.
    #[test]
    fn an_entry_without_a_known_name_or_version_merges_in_either_order() {
        const PURL: &str = "pkg:npm/lodash@4.17.21";
        let known = entry("ref-a");
        let unversioned =
            Component::new("lodash".to_string(), "ref-b".to_string()).with_purl(PURL.to_string());
        let placeholder_version = Component::new("lodash".to_string(), "ref-c".to_string())
            .with_version("NOASSERTION".to_string())
            .with_purl(PURL.to_string());
        let placeholder_name = Component::new("NOASSERTION".to_string(), "ref-d".to_string())
            .with_version("4.17.21".to_string())
            .with_purl(PURL.to_string());
        let parse = |entries: Vec<Component>| {
            let mut sbom = NormalizedSbom::default();
            for mut c in entries {
                sbom.claim_canonical_id(&mut c);
                sbom.add_component(c);
            }
            sbom
        };
        let entries = vec![known, unversioned, placeholder_version, placeholder_name];
        for order in permutations(&entries) {
            let sbom = parse(order);
            assert_eq!(sbom.components.len(), 1, "one component for four entries");
            let c = sbom.components.values().next().expect("one component");
            assert_eq!(c.name, "lodash");
            assert_eq!(c.version.as_deref(), Some("4.17.21"));
            assert!(c.semver.is_some());
            assert_eq!(sbom.duplicate_components[&c.canonical_id].entries, 4);
        }

        let other_version = Component::new("lodash".to_string(), "ref-e".to_string())
            .with_version("4.17.20".to_string())
            .with_purl("pkg:npm/lodash".to_string());
        let this_version = Component::new("lodash".to_string(), "ref-f".to_string())
            .with_version("4.17.21".to_string())
            .with_purl("pkg:npm/lodash".to_string());
        let sbom = parse(vec![other_version, this_version]);
        assert_eq!(
            sbom.components.len(),
            2,
            "two known versions are two components"
        );
        assert!(sbom.duplicate_components.is_empty());
    }

    /// A component listed twice under one bom-ref, beside a different
    /// component under the same purl, is one component in every order: when
    /// the other component took the purl's id first, the repeat gets the id
    /// the first entry was re-keyed to and merges into it, where it used to
    /// be re-keyed again (`pkg:npm/x#b#2`) and kept as a third component.
    /// Which of the two keeps the bare id still follows the order.
    #[test]
    fn a_repeat_of_a_rekeyed_entry_merges_in_every_order() {
        const PURL: &str = "pkg:npm/x";
        let a = Component::new("a".to_string(), "a".to_string()).with_purl(PURL.to_string());
        let mut b = Component::new("b".to_string(), "b".to_string()).with_purl(PURL.to_string());
        b.description = Some("first entry".to_string());
        let mut b_again =
            Component::new("b".to_string(), "b".to_string()).with_purl(PURL.to_string());
        b_again.supplier = Some(Organization::new("Acme".to_string()));
        let parse = |entries: Vec<Component>| {
            let mut sbom = NormalizedSbom::default();
            for mut c in entries {
                sbom.claim_canonical_id(&mut c);
                sbom.add_component(c);
            }
            sbom
        };
        for order in permutations(&[a, b, b_again]) {
            let names: Vec<&str> = order.iter().map(|c| c.name.as_str()).collect();
            let sbom = parse(order.clone());
            assert_eq!(sbom.components.len(), 2, "{names:?}: a and b");
            let b = sbom
                .components
                .values()
                .find(|c| c.name == "b")
                .expect("b is kept");
            assert_eq!(b.description.as_deref(), Some("first entry"), "{names:?}");
            assert!(b.supplier.is_some(), "{names:?}: the repeat's supplier");
            let duplicate = &sbom.duplicate_components[&b.canonical_id];
            assert_eq!(duplicate.entries, 2, "{names:?}");
            assert_eq!(sbom.duplicate_components.len(), 1, "{names:?}");
            // The bare id goes to whichever component comes first.
            let first = sbom.components.values().next().expect("a component");
            assert_eq!(first.canonical_id.value(), PURL, "{names:?}");
            assert_eq!(first.name, names[0], "{names:?}");
        }

        // `a, b, b` and `b, a, b`, the orders that used to differ: b's
        // entries share the id its first entry got.
        let ids = |sbom: &NormalizedSbom| {
            sbom.components
                .values()
                .map(|c| (c.name.clone(), c.canonical_id.value().to_string()))
                .collect::<Vec<_>>()
        };
        let entry = |name: &str| {
            Component::new(name.to_string(), name.to_string()).with_purl(PURL.to_string())
        };
        assert_eq!(
            ids(&parse(vec![entry("a"), entry("b"), entry("b")])),
            [
                ("a".to_string(), PURL.to_string()),
                ("b".to_string(), format!("{PURL}#b")),
            ]
        );
        assert_eq!(
            ids(&parse(vec![entry("b"), entry("a"), entry("b")])),
            [
                ("b".to_string(), PURL.to_string()),
                ("a".to_string(), format!("{PURL}#a")),
            ]
        );
    }

    /// A component re-keyed past a taken `#<n>` candidate keeps that id for
    /// its repeat too.
    #[test]
    fn a_repeat_reuses_a_numbered_rekeyed_id() {
        const PURL: &str = "pkg:npm/x";
        // Three different components under one purl and one bom-ref, then a
        // repeat of the third.
        let entry = |name: &str| {
            Component::new(name.to_string(), "ref".to_string()).with_purl(PURL.to_string())
        };
        let mut sbom = NormalizedSbom::default();
        let mut ids = Vec::new();
        for mut c in [entry("a"), entry("b"), entry("c"), entry("c")] {
            ids.push(sbom.claim_canonical_id(&mut c));
            sbom.add_component(c);
        }
        let ids: Vec<&str> = ids.iter().map(CanonicalId::value).collect();
        assert_eq!(
            ids,
            [PURL, "pkg:npm/x#ref", "pkg:npm/x#ref#2", "pkg:npm/x#ref#2"]
        );
        assert_eq!(sbom.components.len(), 3);
        assert_eq!(sbom.duplicate_components.len(), 1);
    }

    /// Entries in document order, each claimed and added as the parsers do.
    fn parse_entries(entries: Vec<Component>) -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();
        for mut c in entries {
            sbom.claim_canonical_id(&mut c);
            sbom.add_component(c);
        }
        sbom
    }

    /// A component listed under two bom-refs, beside a different component
    /// under the same purl, is one component in every order: its second
    /// entry finds the first one where it was re-keyed, whatever its own
    /// bom-ref. It used to be re-keyed under its own bom-ref and kept as a
    /// third component.
    #[test]
    fn a_repeat_under_another_bom_ref_merges_in_every_order() {
        const PURL: &str = "pkg:npm/x";
        let a = Component::new("a".to_string(), "a".to_string()).with_purl(PURL.to_string());
        let mut b1 = Component::new("b".to_string(), "b-1".to_string()).with_purl(PURL.to_string());
        b1.description = Some("first entry".to_string());
        let mut b2 = Component::new("b".to_string(), "b-2".to_string()).with_purl(PURL.to_string());
        b2.supplier = Some(Organization::new("Acme".to_string()));
        for order in permutations(&[a, b1, b2]) {
            let refs: Vec<&str> = order
                .iter()
                .map(|c| c.identifiers.format_id.as_str())
                .collect();
            let sbom = parse_entries(order.clone());
            assert_eq!(sbom.components.len(), 2, "{refs:?}: a and b");
            let b = sbom
                .components
                .values()
                .find(|c| c.name == "b")
                .expect("b is kept");
            assert_eq!(b.description.as_deref(), Some("first entry"), "{refs:?}");
            assert!(b.supplier.is_some(), "{refs:?}: both entries merged");
            assert_eq!(sbom.duplicate_components[&b.canonical_id].entries, 2);
            assert_eq!(sbom.duplicate_components.len(), 1, "{refs:?}");
        }
    }

    /// An entry that agrees with several components re-keyed from its id
    /// merges into the one re-keyed first, and one that a merge taught its
    /// version no longer takes an entry of another version.
    #[test]
    fn a_repeat_takes_the_first_rekeyed_component_it_agrees_with() {
        const PURL: &str = "pkg:npm/x";
        let entry = |name: &str, version: Option<&str>, format_id: &str| {
            let mut c =
                Component::new(name.to_string(), format_id.to_string()).with_purl(PURL.to_string());
            if let Some(version) = version {
                c = c.with_version(version.to_string());
            }
            c
        };
        // `a` holds the purl's id; b@1 and b@2 are re-keyed, in that order.
        // An unversioned `b` agrees with both and goes to b@1.
        let sbom = parse_entries(vec![
            entry("a", None, "a"),
            entry("b", Some("1"), "b-1"),
            entry("b", Some("2"), "b-2"),
            entry("b", None, "b-3"),
        ]);
        assert_eq!(sbom.components.len(), 3);
        let merged = &sbom.components[&CanonicalId::from_format_id("pkg:npm/x#b-1")];
        assert_eq!(merged.version.as_deref(), Some("1"));
        assert_eq!(sbom.duplicate_components.len(), 1);

        // An unversioned `c` is re-keyed, then learns version 1 from a
        // merge: a `c@2` after it is another component, and a `c@1` merges.
        let sbom = parse_entries(vec![
            entry("a", None, "a"),
            entry("c", None, "c-1"),
            entry("c", Some("1"), "c-2"),
            entry("c", Some("2"), "c-3"),
            entry("c", Some("1"), "c-4"),
        ]);
        assert_eq!(sbom.components.len(), 3, "a, c@1 and c@2");
        let c1 = &sbom.components[&CanonicalId::from_format_id("pkg:npm/x#c-1")];
        assert_eq!(c1.version.as_deref(), Some("1"));
        assert_eq!(sbom.duplicate_components[&c1.canonical_id].entries, 3);
    }

    /// Tens of thousands of different components under one purl, under one
    /// bom-ref or one each, with a repeat of some of them: each entry finds
    /// its id without a scan of the others, so parsing stays linear. A scan
    /// took about 15 s for 20,000 entries under one bom-ref in a release
    /// build.
    #[test]
    fn many_components_under_one_purl_parse_in_linear_time() {
        const N: usize = 20_000;
        const REPEATS: usize = 100;
        for same_ref in [true, false] {
            let entry = |i: usize, again: bool| {
                let format_id = match (same_ref, again) {
                    (true, _) => "x".to_string(),
                    (false, false) => format!("c{i}"),
                    (false, true) => format!("c{i}-again"),
                };
                Component::new(format!("c{i}"), format_id)
                    .with_version("1.0.0".to_string())
                    .with_purl("pkg:npm/x@1.0.0".to_string())
            };
            let entries: Vec<Component> = (0..N)
                .map(|i| entry(i, false))
                .chain((0..REPEATS).map(|i| entry(i, true)))
                .collect();
            let start = std::time::Instant::now();
            let sbom = parse_entries(entries);
            let elapsed = start.elapsed();
            assert_eq!(sbom.components.len(), N, "same bom-ref: {same_ref}");
            assert_eq!(sbom.duplicate_components.len(), REPEATS);
            assert!(
                elapsed < std::time::Duration::from_secs(5),
                "{N} entries under one purl (same bom-ref: {same_ref}) took {elapsed:?}"
            );
        }
    }

    #[test]
    fn a_hash_keeps_its_authored_provenance() {
        let mut a = entry("ref-a");
        a.hashes = vec![Hash::enriched(HashAlgorithm::Sha256, "aa".to_string())];
        let mut b = entry("ref-b");
        b.hashes = vec![hash("aa")];
        for order in [vec![a.clone(), b.clone()], vec![b, a]] {
            let sbom = sbom_of(order);
            let c = sbom.components.values().next().expect("one component");
            assert_eq!(c.hashes.len(), 1);
            assert_eq!(c.hashes[0].provenance, HashProvenance::Authored);
        }
    }

    /// The canonical id of a component without a purl comes from its first
    /// CPE; the merged CPE list keeps a first value that yields it.
    #[test]
    fn a_cpe_keyed_component_keeps_its_canonical_id() {
        let key = "cpe:2.3:a:vendor:zlib:1.3:*:*:*:*:*:*:*";
        let mut a = Component::new("zlib".to_string(), "zlib-a".to_string());
        a.add_cpe(key.to_string());
        a.add_cpe("cpe:2.3:a:alt:zlib:1.3:*:*:*:*:*:*:*".to_string());
        let mut b = Component::new("zlib".to_string(), "zlib-b".to_string());
        b.add_cpe(key.to_string());
        let sbom = sbom_of(vec![b, a]);
        let c = sbom.components.values().next().expect("one component");
        assert_eq!(c.identifiers.cpe.len(), 2);
        assert_eq!(c.identifiers.cpe[0], key);
        assert_eq!(c.identifiers.canonical_id(), c.canonical_id);
    }

    /// A component of another version under a taken id is no duplicate:
    /// `add_component` replaces, as it always has (parsers give such a
    /// component an id of its own first, see
    /// `NormalizedSbom::claim_canonical_id`).
    #[test]
    fn another_version_under_a_taken_id_replaces() {
        let v1 = Component::new("lodash".to_string(), "lodash".to_string())
            .with_version("1.0.0".to_string());
        let v2 = Component::new("lodash".to_string(), "lodash".to_string())
            .with_version("2.0.0".to_string());
        let sbom = sbom_of(vec![v1, v2]);
        let c = sbom.components.values().next().expect("one component");
        assert_eq!(c.version.as_deref(), Some("2.0.0"));
        assert!(sbom.duplicate_components.is_empty());
        assert_eq!(sbom.collision_count, 1);
    }

    /// The records serialize as a list and read back into the map.
    #[test]
    fn the_records_round_trip_as_a_list() {
        #[derive(Serialize, Deserialize)]
        struct Records {
            #[serde(with = "duplicate_list")]
            records: IndexMap<CanonicalId, DuplicateComponent>,
        }
        let sbom = sbom_of(three_entries());
        let json = serde_json::to_value(Records {
            records: sbom.duplicate_components.clone(),
        })
        .expect("serializes");
        let list = json["records"].as_array().expect("a list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["entries"], 3);
        let back: Records = serde_json::from_value(json).expect("deserializes");
        assert_eq!(back.records, sbom.duplicate_components);
    }

    #[test]
    fn ml_model_and_dataset_merge_field_by_field_in_either_order() {
        use crate::model::{DatasetRef, MetricEntry};

        let mut a = entry("model-a");
        a.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            quantization: Some("fp16".to_string()),
            energy_kwh_training: Some(12.5),
            training_datasets: vec![DatasetRef {
                reference: Some("ds-1".to_string()),
                name: None,
                purl: None,
            }],
            use_cases: vec!["chat".to_string()],
            ..Default::default()
        }));
        a.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            sensitivity_classifications: vec!["public".to_string()],
            preprocessing: vec!["deduplication".to_string()],
            ..Default::default()
        });

        let mut b = entry("model-b");
        b.ml_model = Some(Box::new(MlModelInfo {
            task: Some("nlp".to_string()),
            quantization: Some("int4".to_string()),
            model_card_url: Some("https://example.test/card".to_string()),
            training_datasets: vec![
                DatasetRef {
                    reference: Some("ds-1".to_string()),
                    name: Some("Common Crawl".to_string()),
                    purl: None,
                },
                DatasetRef {
                    reference: Some("ds-2".to_string()),
                    name: Some("Wiki".to_string()),
                    purl: None,
                },
            ],
            use_cases: vec!["summarization".to_string()],
            performance_metrics: vec![MetricEntry {
                metric_type: Some("accuracy".to_string()),
                value: Some("0.94".to_string()),
                slice: None,
            }],
            ..Default::default()
        }));
        b.dataset = Some(DatasetInfo {
            intended_use: Some("pretraining".to_string()),
            confidentiality_level: Some("clear".to_string()),
            sensitivity_classifications: vec!["pii".to_string()],
            governance_owners: vec!["Data Team".to_string()],
            anonymization: vec!["k-anonymity".to_string()],
            ..Default::default()
        });

        let sbom_ab = sbom_of(vec![a.clone(), b.clone()]);
        let sbom_ba = sbom_of(vec![b, a]);

        let merged_ab = sbom_ab.components.values().next().expect("merged ab");
        let merged_ba = sbom_ba.components.values().next().expect("merged ba");
        assert_eq!(
            merged_ab.ml_model, merged_ba.ml_model,
            "order-independent ml_model"
        );
        assert_eq!(
            merged_ab.dataset, merged_ba.dataset,
            "order-independent dataset"
        );
        assert_eq!(
            sbom_ab.duplicate_components[&merged_ab.canonical_id].conflicts,
            sbom_ba.duplicate_components[&merged_ba.canonical_id].conflicts
        );

        let ml = merged_ab.ml_model.as_deref().expect("ml_model present");
        assert_eq!(ml.architecture_family.as_deref(), Some("transformer"));
        assert_eq!(ml.task.as_deref(), Some("nlp"));
        assert_eq!(
            ml.model_card_url.as_deref(),
            Some("https://example.test/card")
        );
        assert_eq!(ml.energy_kwh_training, Some(12.5));
        assert_eq!(ml.quantization.as_deref(), Some("fp16")); // sorted-first wins
        assert_eq!(ml.training_datasets.len(), 2);
        assert_eq!(
            ml.training_datasets[0].name.as_deref(),
            Some("Common Crawl")
        );
        assert_eq!(ml.use_cases, vec!["chat", "summarization"]);
        assert_eq!(ml.performance_metrics.len(), 1);
        assert!(
            sbom_ab.duplicate_components[&merged_ab.canonical_id]
                .conflicts
                .contains(&"ml_model.quantization".to_string())
        );

        let ds = merged_ab.dataset.as_ref().expect("dataset present");
        assert_eq!(ds.dataset_type.as_deref(), Some("training"));
        assert_eq!(ds.intended_use.as_deref(), Some("pretraining"));
        assert_eq!(ds.confidentiality_level.as_deref(), Some("clear"));
        assert_eq!(ds.sensitivity_classifications, vec!["pii", "public"]);
        assert_eq!(ds.governance_owners, vec!["Data Team"]);
        assert_eq!(ds.preprocessing, vec!["deduplication"]);
        assert_eq!(ds.anonymization, vec!["k-anonymity"]);
    }
}
