//! Component change computer implementation.

use crate::diff::traits::{ChangeComputer, ComponentChangeSet, ComponentMatches};
use crate::diff::{
    ComponentChange, CostModel, FieldChange, ml_metric_higher_is_better, parse_ml_metric_value,
};
use crate::model::{
    ComparedField, Component, CryptoAssetType, CryptoProperties, DatasetInfo, DatasetRef,
    MlModelInfo, NormalizedSbom, Organization, describe_contact, describe_reference, digests,
    purl_package,
};
use crate::utils::time::TimestampExt as _;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Whether the two components are one package, whatever each calls it.
///
/// Producers put the namespace of a package in different places: a Maven
/// artifact is `commons-lang3` in the group `org.apache.commons` in one SBOM
/// and `org.apache.commons:commons-lang3` in another. Their PURLs name one
/// package, or without PURLs their qualified names are equal.
fn same_package(old: &Component, new: &Component) -> bool {
    if old.name == new.name && old.group == new.group {
        return true;
    }
    if let (Some(old_purl), Some(new_purl)) = (&old.identifiers.purl, &new.identifiers.purl)
        && purl_package(old_purl) == purl_package(new_purl)
    {
        return true;
    }
    old.qualified_name() == new.qualified_name()
}

/// The values of a list as the reports show them, or `None` for an empty
/// list.
fn joined(values: &[String]) -> Option<String> {
    (!values.is_empty()).then(|| values.join(", "))
}

/// Computes component-level changes between SBOMs.
pub struct ComponentChangeComputer {
    cost_model: CostModel,
    include_unchanged: bool,
}

impl ComponentChangeComputer {
    /// Create a new component change computer with the given cost model.
    #[must_use]
    pub const fn new(cost_model: CostModel) -> Self {
        Self {
            cost_model,
            include_unchanged: false,
        }
    }

    /// Also emit `ChangeType::Unchanged` entries for matched, content-equal
    /// pairs (drives `--include-unchanged`).
    #[must_use]
    pub const fn with_include_unchanged(mut self, include_unchanged: bool) -> Self {
        self.include_unchanged = include_unchanged;
        self
    }

    /// Compute individual field changes between two components.
    ///
    /// Walks [`ComparedField::ALL`], the list the content hash is taken
    /// over, and reports each field the two components disagree on. A
    /// component whose hash changed therefore has a change to show, except
    /// where its vulnerabilities alone changed: those have their own section.
    fn compute_field_changes(&self, old: &Component, new: &Component) -> (Vec<FieldChange>, u32) {
        let mut changes = Vec::new();
        let mut total_cost = 0u32;
        let mut old_value = Vec::new();
        let mut new_value = Vec::new();

        for &field in ComparedField::ALL {
            let differs = match field {
                // The hash covers these records whole, and so does this
                // comparison: their reports name every field that differs.
                ComparedField::MlModel => old.ml_model != new.ml_model,
                ComparedField::Dataset => old.dataset != new.dataset,
                ComparedField::CryptoProperties => old.crypto_properties != new.crypto_properties,
                _ => {
                    old_value.clear();
                    new_value.clear();
                    old.write_fingerprint(field, &mut old_value);
                    new.write_fingerprint(field, &mut new_value);
                    old_value != new_value
                }
            };
            if differs {
                total_cost += self.report_field(field, old, new, &mut changes);
            }
        }

        (changes, total_cost)
    }

    /// Report what changed in `field`, and return the cost of the change.
    fn report_field(
        &self,
        field: ComparedField,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let costs = &self.cost_model;
        // A new release has a new PURL, CPE, digest and download address,
        // and a renamed or moved package has new identifiers. The change to
        // the version or the name is the news, and that one is reported.
        let version_changed = old.version != new.version;
        // One package, whatever each SBOM calls it: the name and the group
        // are then two spellings, not a rename and a move.
        let same_package = same_package(old, new);
        // An ecosystem one of the two does not state is not a migration.
        let migrated = matches!((&old.ecosystem, &new.ecosystem), (Some(a), Some(b)) if a != b);
        let identity_changed = version_changed || migrated || !same_package;
        let mut push = |field: &str, old_value: Option<String>, new_value: Option<String>| {
            changes.push(FieldChange {
                field: field.to_string(),
                old_value,
                new_value,
            });
        };

        match field {
            // The pair was matched through fuzzy, alias or cross-ecosystem
            // rules, so differing names mean a rename or a migration.
            ComparedField::Name => {
                if same_package {
                    return 0;
                }
                push("name", Some(old.name.clone()), Some(new.name.clone()));
                costs.supplier_changed
            }
            // An ecosystem migration (a curated cross-ecosystem match) is a
            // supply-chain-relevant change.
            ComparedField::Ecosystem => {
                push(
                    "ecosystem",
                    old.ecosystem.as_ref().map(ToString::to_string),
                    new.ecosystem.as_ref().map(ToString::to_string),
                );
                costs.supplier_changed
            }
            ComparedField::Group => {
                if same_package {
                    return 0;
                }
                push("group", old.group.clone(), new.group.clone());
                costs.supplier_changed
            }
            ComparedField::Version => {
                push("version", old.version.clone(), new.version.clone());
                costs.version_change_cost(&old.semver, &new.semver)
            }
            ComparedField::VersionRange => {
                push(
                    "version_range",
                    old.version_range.clone(),
                    new.version_range.clone(),
                );
                costs.metadata_changed
            }
            ComparedField::Purl => {
                if identity_changed {
                    return 0;
                }
                push(
                    "purl",
                    old.identifiers.purl.clone(),
                    new.identifiers.purl.clone(),
                );
                costs.metadata_changed
            }
            ComparedField::Cpe => {
                if identity_changed {
                    return 0;
                }
                push(
                    "cpe",
                    joined(&old.identifiers.cpe),
                    joined(&new.identifiers.cpe),
                );
                costs.metadata_changed
            }
            // A SWHID names content, as a digest does.
            ComparedField::Swhid => {
                if version_changed {
                    return 0;
                }
                let swhids = |component: &Component| {
                    let swhids: Vec<String> = component
                        .identifiers
                        .swhid
                        .iter()
                        .map(ToString::to_string)
                        .collect();
                    joined(&swhids)
                };
                push("swhid", swhids(old), swhids(new));
                costs.metadata_changed
            }
            ComparedField::Swid => {
                if identity_changed {
                    return 0;
                }
                push(
                    "swid",
                    old.identifiers.swid.clone(),
                    new.identifiers.swid.clone(),
                );
                costs.metadata_changed
            }
            ComparedField::ComponentType => {
                push(
                    "type",
                    Some(old.component_type.to_string()),
                    Some(new.component_type.to_string()),
                );
                costs.metadata_changed
            }
            ComparedField::Scope => {
                push(
                    "scope",
                    old.scope.as_ref().map(ToString::to_string),
                    new.scope.as_ref().map(ToString::to_string),
                );
                costs.metadata_changed
            }
            ComparedField::External => {
                push(
                    "external",
                    Some(old.is_external.to_string()),
                    Some(new.is_external.to_string()),
                );
                costs.metadata_changed
            }
            ComparedField::DeclaredLicenses => {
                let declared = |component: &Component| {
                    component
                        .licenses
                        .declared
                        .iter()
                        .map(|license| license.expression.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                push("licenses", Some(declared(old)), Some(declared(new)));
                costs.license_changed
            }
            ComparedField::ConcludedLicense => {
                let concluded = |component: &Component| {
                    component
                        .licenses
                        .concluded
                        .as_ref()
                        .map(|license| license.expression.clone())
                };
                push("concluded_license", concluded(old), concluded(new));
                costs.license_changed
            }
            ComparedField::Supplier => Self::report_organization(
                "supplier",
                old.supplier.as_ref(),
                new.supplier.as_ref(),
                costs,
                changes,
            ),
            ComparedField::Manufacturer => Self::report_organization(
                "manufacturer",
                old.manufacturer.as_ref(),
                new.manufacturer.as_ref(),
                costs,
                changes,
            ),
            ComparedField::Author => {
                push("author", old.author.clone(), new.author.clone());
                costs.metadata_changed
            }
            ComparedField::Hashes => Self::report_hashes(costs, old, new, changes),
            ComparedField::ExternalReferences => Self::report_references(costs, old, new, changes),
            ComparedField::Description => {
                push(
                    "description",
                    old.description.clone(),
                    new.description.clone(),
                );
                costs.metadata_changed
            }
            ComparedField::Copyright => {
                push("copyright", old.copyright.clone(), new.copyright.clone());
                costs.metadata_changed
            }
            // The vulnerability section of the diff reports these.
            ComparedField::Vulnerabilities | ComparedField::VexStatus => 0,
            // Granular, prefixed per-field changes.
            ComparedField::MlModel => Self::compute_ml_changes(costs, old, new, changes),
            ComparedField::Dataset => Self::compute_dataset_changes(costs, old, new, changes),
            ComparedField::CryptoProperties => {
                Self::compute_crypto_changes(costs, old, new, changes)
            }
        }
    }

    /// Report a change to a supplier or a manufacturer: its name as
    /// `prefix`, and for one that stays, its URLs as `{prefix}_url` and its
    /// contacts as `{prefix}_contact`.
    fn report_organization(
        prefix: &str,
        old: Option<&Organization>,
        new: Option<&Organization>,
        costs: &CostModel,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0;
        let name = |organization: Option<&Organization>| organization.map(|o| o.name.clone());
        if name(old) != name(new) {
            changes.push(FieldChange {
                field: prefix.to_string(),
                old_value: name(old),
                new_value: name(new),
            });
            cost += costs.supplier_changed;
        }
        // An organization that appears or goes is one change, not three.
        let (Some(old), Some(new)) = (old, new) else {
            return cost;
        };

        let contacts = |organization: &Organization| -> Vec<String> {
            organization.contacts.iter().map(describe_contact).collect()
        };
        for (detail, old_values, new_values) in [
            ("url", old.urls.clone(), new.urls.clone()),
            ("contact", contacts(old), contacts(new)),
        ] {
            let old_set: BTreeSet<&String> = old_values.iter().collect();
            let new_set: BTreeSet<&String> = new_values.iter().collect();
            if old_set != new_set {
                changes.push(FieldChange {
                    field: format!("{prefix}_{detail}"),
                    old_value: joined(&old_values),
                    new_value: joined(&new_values),
                });
                cost += costs.metadata_changed;
            }
        }
        cost
    }

    /// Report a change to the digests of one version of a component.
    ///
    /// Two digests can be compared only under one algorithm. A different
    /// digest under an algorithm both SBOMs give is an integrity concern
    /// (`hashes`): the same version, different content. A different set of
    /// algorithms (`hash_algorithms`) says nothing about the content.
    fn report_hashes(
        costs: &CostModel,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        // A new version has new content.
        if old.version != new.version {
            return 0;
        }
        let by_algorithm = |component: &Component| {
            let mut by_algorithm: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (algorithm, value) in digests(&component.hashes) {
                by_algorithm.entry(algorithm).or_default().insert(value);
            }
            by_algorithm
        };
        let (old_digests, new_digests) = (by_algorithm(old), by_algorithm(new));
        let mut cost = 0;

        let mismatched: Vec<&String> = old_digests
            .iter()
            .filter(|(algorithm, values)| {
                new_digests
                    .get(*algorithm)
                    .is_some_and(|new_values| new_values != *values)
            })
            .map(|(algorithm, _)| algorithm)
            .collect();
        if !mismatched.is_empty() {
            let describe = |digests: &BTreeMap<String, BTreeSet<String>>| {
                let digests: Vec<String> = mismatched
                    .iter()
                    .flat_map(|algorithm| {
                        digests[*algorithm]
                            .iter()
                            .map(move |value| format!("{algorithm} {value}"))
                    })
                    .collect();
                joined(&digests)
            };
            changes.push(FieldChange {
                field: "hashes".to_string(),
                old_value: describe(&old_digests),
                new_value: describe(&new_digests),
            });
            cost += costs.hash_mismatch;
        }

        if !old_digests.keys().eq(new_digests.keys()) {
            let algorithms = |digests: &BTreeMap<String, BTreeSet<String>>| {
                joined(&digests.keys().cloned().collect::<Vec<_>>())
            };
            changes.push(FieldChange {
                field: "hash_algorithms".to_string(),
                old_value: algorithms(&old_digests),
                new_value: algorithms(&new_digests),
            });
            cost += costs.metadata_changed;
        }
        cost
    }

    /// Report the external references that one SBOM has and the other does
    /// not, as `vcs: https://…`.
    fn report_references(
        costs: &CostModel,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let version_changed = old.version != new.version;
        // What a reference is compared by, and what the report shows for it.
        // Across two versions the address of a download differs in the
        // version it carries, and its digest differs with the content:
        // neither is a change to the reference.
        let references = |component: &Component| -> BTreeMap<String, String> {
            component
                .external_refs
                .iter()
                .map(|reference| {
                    let shown = describe_reference(reference, !version_changed);
                    let key = match &component.version {
                        Some(version) if version_changed && !version.is_empty() => {
                            shown.replace(version.as_str(), "{version}")
                        }
                        _ => shown.clone(),
                    };
                    (key, shown)
                })
                .collect()
        };
        let (old_refs, new_refs) = (references(old), references(new));
        let only_in = |refs: &BTreeMap<String, String>, other: &BTreeMap<String, String>| {
            let only: Vec<String> = refs
                .iter()
                .filter(|(key, _)| !other.contains_key(*key))
                .map(|(_, shown)| shown.clone())
                .collect();
            joined(&only)
        };
        let (removed, added) = (only_in(&old_refs, &new_refs), only_in(&new_refs, &old_refs));
        if removed.is_none() && added.is_none() {
            return 0;
        }
        changes.push(FieldChange {
            field: "external_references".to_string(),
            old_value: removed,
            new_value: added,
        });
        costs.metadata_changed
    }

    /// Push a scalar `Option<String>` field change when the values differ.
    fn push_scalar_change(
        changes: &mut Vec<FieldChange>,
        field: &str,
        old: &Option<String>,
        new: &Option<String>,
        cost: &mut u32,
        field_cost: u32,
    ) {
        if old != new {
            changes.push(FieldChange {
                field: field.to_string(),
                old_value: old.clone(),
                new_value: new.clone(),
            });
            *cost += field_cost;
        }
    }

    /// Stable identity key for a training-dataset reference: prefer the BOM-ref,
    /// then the name, then the PURL. Used to detect added/removed datasets across
    /// two model revisions.
    fn dataset_ref_key(reference: &DatasetRef) -> Option<&str> {
        reference
            .reference
            .as_deref()
            .or(reference.name.as_deref())
            .or(reference.purl.as_deref())
    }

    /// Compute ML-model-specific field changes between two components.
    ///
    /// Emits granular, prefixed `ml_*` field changes (approach, architecture, task,
    /// quantization, model card) plus per-dataset `ml_training_dataset` add/remove
    /// entries, rather than one opaque serialized blob. This surfaces model-swap
    /// signals such as `fp32 -> int4` re-quantization or training-data provenance loss.
    fn compute_ml_changes(
        cost_model: &CostModel,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        match (&old.ml_model, &new.ml_model) {
            (Some(old_ml), Some(new_ml)) => {
                let from = changes.len();
                cost += Self::compute_ml_sub_changes(cost_model, old_ml, new_ml, changes);
                cost += Self::report_other_fields(
                    "ml_model",
                    &**old_ml,
                    &**new_ml,
                    ML_MODEL_NAMED,
                    from,
                    cost_model.metadata_changed,
                    changes,
                );
            }
            (None, Some(_)) | (Some(_), None) => {
                // Model metadata appeared or disappeared wholesale.
                changes.push(FieldChange {
                    field: "ml_model".to_string(),
                    old_value: old.ml_model.as_ref().map(|_| "present".to_string()),
                    new_value: new.ml_model.as_ref().map(|_| "present".to_string()),
                });
                cost += cost_model.ml_model_changed;
            }
            (None, None) => {}
        }

        cost
    }

    fn compute_ml_sub_changes(
        cost_model: &CostModel,
        old: &MlModelInfo,
        new: &MlModelInfo,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        Self::push_scalar_change(
            changes,
            "ml_approach",
            &old.approach,
            &new.approach,
            &mut cost,
            cost_model.ml_approach_changed,
        );

        // Architecture family and name are reported under a single prefixed field
        // so a "resnet -> bert" or "cnn -> transformer" swap reads as one signal.
        let old_arch = Self::join_architecture(old);
        let new_arch = Self::join_architecture(new);
        Self::push_scalar_change(
            changes,
            "ml_architecture",
            &old_arch,
            &new_arch,
            &mut cost,
            cost_model.ml_architecture_changed,
        );

        Self::push_scalar_change(
            changes,
            "ml_task",
            &old.task,
            &new.task,
            &mut cost,
            cost_model.ml_task_changed,
        );
        Self::push_scalar_change(
            changes,
            "ml_quantization",
            &old.quantization,
            &new.quantization,
            &mut cost,
            cost_model.ml_quantization_changed,
        );
        Self::push_scalar_change(
            changes,
            "ml_model_card",
            &old.model_card_url,
            &new.model_card_url,
            &mut cost,
            cost_model.ml_model_card_changed,
        );

        cost += Self::compute_training_dataset_changes(cost_model, old, new, changes);
        cost += Self::compute_performance_metric_changes(old, new, changes);

        cost
    }

    fn compute_performance_metric_changes(
        old: &MlModelInfo,
        new: &MlModelInfo,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let key = |metric: &crate::model::MetricEntry| {
            metric.metric_type.as_ref().map(|kind| {
                format!(
                    "{}{}",
                    kind.to_ascii_lowercase(),
                    metric
                        .slice
                        .as_ref()
                        .map(|slice| format!("@{slice}"))
                        .unwrap_or_default()
                )
            })
        };
        // A model can give one metric several values, as duplicate entries of
        // it do when they disagree. Each side is read by its worst value, so
        // that a better one beside it cannot hide a regression.
        let read = |model: &MlModelInfo| {
            let mut values = std::collections::HashMap::<String, BTreeSet<String>>::new();
            for metric in &model.performance_metrics {
                if let Some(key) = key(metric) {
                    values.entry(key).or_default().extend(metric.value.clone());
                }
            }
            values
                .into_iter()
                .map(|(key, values)| {
                    let worst = Self::worst_metric_value(&key, &values);
                    (key, worst)
                })
                .collect::<std::collections::HashMap<_, _>>()
        };
        let old_metrics = read(old);
        let new_metrics = read(new);

        let mut keys: Vec<String> = old_metrics
            .keys()
            .chain(new_metrics.keys())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        keys.sort();
        let mut changed = 0;
        for key in keys {
            match (old_metrics.get(&key), new_metrics.get(&key)) {
                (Some(old_val), Some(new_val)) if old_val != new_val => {
                    changes.push(FieldChange {
                        field: format!("ml_metric:{key}"),
                        old_value: old_val.clone(),
                        new_value: new_val.clone(),
                    });
                    changed += 1;
                }
                (Some(old_val), None) => {
                    changes.push(FieldChange {
                        field: format!("ml_metric:{key}"),
                        old_value: old_val.clone(),
                        new_value: None,
                    });
                    changed += 1;
                }
                (None, Some(new_val)) => {
                    changes.push(FieldChange {
                        field: format!("ml_metric:{key}"),
                        old_value: None,
                        new_value: new_val.clone(),
                    });
                    changed += 1;
                }
                _ => {}
            }
        }
        changed
    }

    /// The worst of the values given for the metric `key`. Where the metric
    /// has no known direction, or no value is a number, all of them.
    fn worst_metric_value(key: &str, values: &BTreeSet<String>) -> Option<String> {
        let worst = ml_metric_higher_is_better(key).and_then(|higher_is_better| {
            values
                .iter()
                .filter_map(|value| Some((parse_ml_metric_value(value)?, value)))
                .min_by(|(a, _), (b, _)| {
                    if higher_is_better {
                        a.total_cmp(b)
                    } else {
                        b.total_cmp(a)
                    }
                })
                .map(|(_, value)| value.clone())
        });
        worst.or_else(|| {
            (!values.is_empty()).then(|| values.iter().cloned().collect::<Vec<_>>().join(", "))
        })
    }

    /// Combine architecture family and name into a single display value.
    fn join_architecture(ml: &MlModelInfo) -> Option<String> {
        match (&ml.architecture_family, &ml.architecture_name) {
            (Some(family), Some(name)) => Some(format!("{family}/{name}")),
            (Some(value), None) | (None, Some(value)) => Some(value.clone()),
            (None, None) => None,
        }
    }

    /// Emit per-dataset `ml_training_dataset` add/remove changes keyed by
    /// `DatasetRef.reference`-or-`name`. Training-dataset removal is treated as a
    /// provenance-loss signal and carries a high cost.
    fn compute_training_dataset_changes(
        cost_model: &CostModel,
        old: &MlModelInfo,
        new: &MlModelInfo,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        let old_keys: HashSet<&str> = old
            .training_datasets
            .iter()
            .filter_map(Self::dataset_ref_key)
            .collect();
        let new_keys: HashSet<&str> = new
            .training_datasets
            .iter()
            .filter_map(Self::dataset_ref_key)
            .collect();

        // Removed training datasets (present in old, absent in new). Sorted for
        // deterministic output.
        let mut removed: Vec<&str> = old_keys.difference(&new_keys).copied().collect();
        removed.sort_unstable();
        for key in removed {
            changes.push(FieldChange {
                field: "ml_training_dataset".to_string(),
                old_value: Some(key.to_string()),
                new_value: None,
            });
            cost += cost_model.ml_training_dataset_removed;
        }

        // Added training datasets (absent in old, present in new).
        let mut added: Vec<&str> = new_keys.difference(&old_keys).copied().collect();
        added.sort_unstable();
        for key in added {
            changes.push(FieldChange {
                field: "ml_training_dataset".to_string(),
                old_value: None,
                new_value: Some(key.to_string()),
            });
            cost += cost_model.ml_training_dataset_added;
        }

        // Modified metadata (name/purl) on retained training datasets sharing the same key.
        let mut common: Vec<&str> = old_keys.intersection(&new_keys).copied().collect();
        common.sort_unstable();
        for key in common {
            let old_ref = old
                .training_datasets
                .iter()
                .find(|d| Self::dataset_ref_key(d) == Some(key));
            let new_ref = new
                .training_datasets
                .iter()
                .find(|d| Self::dataset_ref_key(d) == Some(key));
            if let (Some(o), Some(n)) = (old_ref, new_ref)
                && (o.name != n.name || o.purl != n.purl)
            {
                let fmt = |d: &crate::model::DatasetRef| {
                    format!(
                        "{}{}",
                        d.name.as_deref().unwrap_or(key),
                        d.purl
                            .as_deref()
                            .map(|p| format!(" ({p})"))
                            .unwrap_or_default()
                    )
                };
                changes.push(FieldChange {
                    field: format!("ml_training_dataset:{key}"),
                    old_value: Some(fmt(o)),
                    new_value: Some(fmt(n)),
                });
                cost += cost_model.metadata_changed;
            }
        }

        cost
    }

    /// Compute dataset-component-specific field changes between two components.
    ///
    /// Emits granular, prefixed `dataset_*` field changes: type, per-classification
    /// sensitivity add/remove, and governance. Gaining a sensitivity classification
    /// (e.g. a dataset newly tagged `pii`) is a data-governance signal and carries
    /// a high cost.
    fn compute_dataset_changes(
        cost_model: &CostModel,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        match (&old.dataset, &new.dataset) {
            (Some(old_ds), Some(new_ds)) => {
                let from = changes.len();
                cost += Self::compute_dataset_sub_changes(cost_model, old_ds, new_ds, changes);
                cost += Self::report_other_fields(
                    "dataset",
                    old_ds,
                    new_ds,
                    DATASET_NAMED,
                    from,
                    cost_model.metadata_changed,
                    changes,
                );
            }
            (None, Some(_)) | (Some(_), None) => {
                changes.push(FieldChange {
                    field: "dataset".to_string(),
                    old_value: old.dataset.as_ref().map(|_| "present".to_string()),
                    new_value: new.dataset.as_ref().map(|_| "present".to_string()),
                });
                cost += cost_model.dataset_changed;
            }
            (None, None) => {}
        }

        cost
    }

    fn compute_dataset_sub_changes(
        cost_model: &CostModel,
        old: &DatasetInfo,
        new: &DatasetInfo,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        Self::push_scalar_change(
            changes,
            "dataset_type",
            &old.dataset_type,
            &new.dataset_type,
            &mut cost,
            cost_model.dataset_type_changed,
        );

        // Sensitivity classifications: emit per-classification add/remove so a
        // dataset newly gaining "pii" is visible and costly.
        let old_sens: HashSet<&str> = old
            .sensitivity_classifications
            .iter()
            .map(String::as_str)
            .collect();
        let new_sens: HashSet<&str> = new
            .sensitivity_classifications
            .iter()
            .map(String::as_str)
            .collect();

        let mut added: Vec<&str> = new_sens.difference(&old_sens).copied().collect();
        added.sort_unstable();
        for class in added {
            changes.push(FieldChange {
                field: "dataset_sensitivity".to_string(),
                old_value: None,
                new_value: Some(class.to_string()),
            });
            cost += cost_model.dataset_sensitivity_added;
        }

        let mut removed: Vec<&str> = old_sens.difference(&new_sens).copied().collect();
        removed.sort_unstable();
        for class in removed {
            changes.push(FieldChange {
                field: "dataset_sensitivity".to_string(),
                old_value: Some(class.to_string()),
                new_value: None,
            });
            cost += cost_model.dataset_sensitivity_removed;
        }

        // Governance owners: report a single change when the owner set differs.
        let old_gov: HashSet<&str> = old.governance_owners.iter().map(String::as_str).collect();
        let new_gov: HashSet<&str> = new.governance_owners.iter().map(String::as_str).collect();
        if old_gov != new_gov {
            changes.push(FieldChange {
                field: "dataset_governance".to_string(),
                old_value: Self::join_sorted(&old.governance_owners),
                new_value: Self::join_sorted(&new.governance_owners),
            });
            cost += cost_model.dataset_governance_changed;
        }

        cost
    }

    /// Join a list of strings into a deterministic, comma-separated display value,
    /// or `None` when empty.
    fn join_sorted(values: &[String]) -> Option<String> {
        if values.is_empty() {
            return None;
        }
        let mut sorted: Vec<&str> = values.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        Some(sorted.join(", "))
    }

    /// Report the fields of a nested record that differ and that no report
    /// above names, each by its path in the record
    /// (`crypto_properties.algorithm_properties.mode`).
    ///
    /// The named reports cover the fields a reader looks for first. Every
    /// other field of the record is compared here, from its serialized
    /// form, so that a record that changed always has a change to show and
    /// a field added to a record later is compared without a list to
    /// extend. `changes[from..]` are the named reports of this record.
    fn report_other_fields<T: serde::Serialize>(
        record: &str,
        old: &T,
        new: &T,
        named: &[NamedField],
        from: usize,
        cost: u32,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let (Ok(old), Ok(new)) = (serde_json::to_value(old), serde_json::to_value(new)) else {
            return 0;
        };
        let mut differing = Vec::new();
        differing_fields("", &old, &new, &mut differing);

        let mut total = 0;
        for (path, old_value, new_value) in differing {
            let covered = named.iter().any(|field| {
                let within = path == field.path
                    || path
                        .strip_prefix(field.path)
                        .is_some_and(|rest| rest.starts_with('.'));
                within
                    && (field.complete
                        || changes[from..].iter().any(|change| {
                            change.field == field.reported_as
                                || (field.reported_as.ends_with(':')
                                    && change.field.starts_with(field.reported_as))
                        }))
            });
            if covered {
                continue;
            }
            changes.push(FieldChange {
                field: format!("{record}.{path}"),
                old_value,
                new_value,
            });
            total += cost;
        }
        total
    }

    /// Compute crypto-specific field changes between two components.
    fn compute_crypto_changes(
        cost_model: &CostModel,
        old: &Component,
        new: &Component,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        match (&old.crypto_properties, &new.crypto_properties) {
            (Some(old_cp), Some(new_cp)) => {
                let from = changes.len();
                cost += Self::compute_crypto_sub_changes(cost_model, old_cp, new_cp, changes);
                cost += Self::report_other_fields(
                    "crypto_properties",
                    &**old_cp,
                    &**new_cp,
                    CRYPTO_NAMED,
                    from,
                    cost_model.metadata_changed,
                    changes,
                );
            }
            (None, Some(new_cp)) => {
                changes.push(FieldChange {
                    field: "crypto_properties".to_string(),
                    old_value: None,
                    new_value: Some(new_cp.asset_type.to_string()),
                });
                cost += cost_model.crypto_algorithm_changed;
            }
            (Some(old_cp), None) => {
                changes.push(FieldChange {
                    field: "crypto_properties".to_string(),
                    old_value: Some(old_cp.asset_type.to_string()),
                    new_value: None,
                });
                cost += cost_model.crypto_algorithm_changed;
            }
            (None, None) => {}
        }

        cost
    }

    fn compute_crypto_sub_changes(
        cost_model: &CostModel,
        old: &CryptoProperties,
        new: &CryptoProperties,
        changes: &mut Vec<FieldChange>,
    ) -> u32 {
        let mut cost = 0u32;

        // Algorithm property changes
        if let (Some(old_algo), Some(new_algo)) =
            (&old.algorithm_properties, &new.algorithm_properties)
        {
            // Algorithm family change
            if old_algo.algorithm_family != new_algo.algorithm_family {
                changes.push(FieldChange {
                    field: "crypto_algorithm".to_string(),
                    old_value: old_algo.algorithm_family.clone(),
                    new_value: new_algo.algorithm_family.clone(),
                });
                cost += cost_model.crypto_algorithm_changed;
            }

            // Quantum security level change
            if old_algo.nist_quantum_security_level != new_algo.nist_quantum_security_level {
                changes.push(FieldChange {
                    field: "crypto_quantum_level".to_string(),
                    old_value: old_algo.nist_quantum_security_level.map(|l| l.to_string()),
                    new_value: new_algo.nist_quantum_security_level.map(|l| l.to_string()),
                });
                cost += cost_model.crypto_quantum_level_changed;
            }

            // Security downgrade detection: classical security level decreased
            if let (Some(old_bits), Some(new_bits)) = (
                old_algo.classical_security_level,
                new_algo.classical_security_level,
            ) && new_bits < old_bits
            {
                changes.push(FieldChange {
                    field: "crypto_downgrade".to_string(),
                    old_value: Some(format!("{old_bits} bits")),
                    new_value: Some(format!("{new_bits} bits")),
                });
                cost += cost_model.crypto_downgrade;
            }
        }

        // Key material state changes
        if let (Some(old_mat), Some(new_mat)) = (
            &old.related_crypto_material_properties,
            &new.related_crypto_material_properties,
        ) && old_mat.state != new_mat.state
        {
            changes.push(FieldChange {
                field: "crypto_key_state".to_string(),
                old_value: old_mat.state.as_ref().map(|s| s.to_string()),
                new_value: new_mat.state.as_ref().map(|s| s.to_string()),
            });
            cost += cost_model.crypto_key_rotated;
        }

        // Certificate expiry changes
        if let (Some(old_cert), Some(new_cert)) =
            (&old.certificate_properties, &new.certificate_properties)
            && old_cert.not_valid_after != new_cert.not_valid_after
        {
            changes.push(FieldChange {
                field: "crypto_cert_expiry".to_string(),
                old_value: old_cert.not_valid_after.map(|d| d.to_rfc3339()),
                new_value: new_cert.not_valid_after.map(|d| d.to_rfc3339()),
            });
            cost += cost_model.crypto_cert_expiry_changed;
        }

        // Protocol version changes
        if let (Some(old_proto), Some(new_proto)) =
            (&old.protocol_properties, &new.protocol_properties)
            && old_proto.version != new_proto.version
        {
            changes.push(FieldChange {
                field: "crypto_protocol_version".to_string(),
                old_value: old_proto.version.clone(),
                new_value: new_proto.version.clone(),
            });
            cost += cost_model.crypto_protocol_changed;
        }

        // Asset type change (e.g., algorithm → protocol)
        if old.asset_type != new.asset_type
            && old.asset_type != CryptoAssetType::Other("unknown".to_string())
        {
            changes.push(FieldChange {
                field: "crypto_asset_type".to_string(),
                old_value: Some(old.asset_type.to_string()),
                new_value: Some(new.asset_type.to_string()),
            });
            cost += cost_model.crypto_algorithm_changed;
        }

        cost
    }
}

/// A field of a nested record (an ML model, a dataset, a crypto record)
/// that has a report of its own.
struct NamedField {
    /// Where the field is in the record, as its serialized keys.
    path: &'static str,
    /// The name its changes are reported under; one that ends in `:` is the
    /// start of a keyed name (`ml_metric:accuracy@test`).
    reported_as: &'static str,
    /// Whether that report shows every change to the field. Where it does
    /// not (it shows a lower security level and not a higher one, a dataset
    /// added and not one whose PURL changed), a change it left out is
    /// reported by the field's path.
    complete: bool,
}

const fn named(path: &'static str, reported_as: &'static str, complete: bool) -> NamedField {
    NamedField {
        path,
        reported_as,
        complete,
    }
}

const ML_MODEL_NAMED: &[NamedField] = &[
    named("approach", "ml_approach", true),
    named("architecture_family", "ml_architecture", true),
    named("architecture_name", "ml_architecture", true),
    named("task", "ml_task", true),
    named("quantization", "ml_quantization", true),
    named("model_card_url", "ml_model_card", true),
    // Sets: reordering training datasets is not a semantic change; add/remove
    // and retained-dataset name/purl edits are emitted above.
    named("training_datasets", "ml_training_dataset", true),
    named("performance_metrics", "ml_metric:", false),
];

const DATASET_NAMED: &[NamedField] = &[
    named("dataset_type", "dataset_type", true),
    // Sets: their order is not a change.
    named("sensitivity_classifications", "dataset_sensitivity", true),
    named("governance_owners", "dataset_governance", true),
];

const CRYPTO_NAMED: &[NamedField] = &[
    // Silent on purpose when the old type was unknown.
    named("asset_type", "crypto_asset_type", true),
    named(
        "algorithm_properties.algorithm_family",
        "crypto_algorithm",
        false,
    ),
    named(
        "algorithm_properties.nist_quantum_security_level",
        "crypto_quantum_level",
        false,
    ),
    named(
        "algorithm_properties.classical_security_level",
        "crypto_downgrade",
        false,
    ),
    named(
        "related_crypto_material_properties.state",
        "crypto_key_state",
        false,
    ),
    named(
        "certificate_properties.not_valid_after",
        "crypto_cert_expiry",
        false,
    ),
    named(
        "protocol_properties.version",
        "crypto_protocol_version",
        false,
    ),
];

/// The fields two serialized records disagree on: the path of each, and
/// its value on either side. Records are walked field by field; a list is
/// one value, and so is a record that only one side has.
fn differing_fields(
    path: &str,
    old: &serde_json::Value,
    new: &serde_json::Value,
    out: &mut Vec<(String, Option<String>, Option<String>)>,
) {
    use serde_json::Value;

    fn shown(value: &Value) -> Option<String> {
        match value {
            Value::Null => None,
            Value::String(text) => Some(text.clone()),
            other => Some(other.to_string()),
        }
    }

    match (old, new) {
        (Value::Object(old_fields), Value::Object(new_fields)) => {
            let keys: BTreeSet<&String> = old_fields.keys().chain(new_fields.keys()).collect();
            for key in keys {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                differing_fields(
                    &path,
                    old_fields.get(key).unwrap_or(&Value::Null),
                    new_fields.get(key).unwrap_or(&Value::Null),
                    out,
                );
            }
        }
        (old, new) if old == new => {}
        (old, new) => out.push((path.to_string(), shown(old), shown(new))),
    }
}

impl Default for ComponentChangeComputer {
    fn default() -> Self {
        Self::new(CostModel::default())
    }
}

impl ChangeComputer for ComponentChangeComputer {
    type ChangeSet = ComponentChangeSet;

    fn compute(
        &self,
        old: &NormalizedSbom,
        new: &NormalizedSbom,
        matches: &ComponentMatches,
    ) -> ComponentChangeSet {
        let mut result = ComponentChangeSet::new();
        let matched_new_ids: HashSet<_> = matches
            .values()
            .filter_map(std::clone::Clone::clone)
            .collect();

        // Find removed components
        for (old_id, new_id_opt) in matches {
            if new_id_opt.is_none()
                && let Some(old_comp) = old.components.get(old_id)
            {
                result.removed.push(ComponentChange::removed(
                    old_comp,
                    self.cost_model.component_removed,
                ));
            }
        }

        // Find added components
        for new_id in new.components.keys() {
            if !matched_new_ids.contains(new_id)
                && let Some(new_comp) = new.components.get(new_id)
            {
                result.added.push(ComponentChange::added(
                    new_comp,
                    self.cost_model.component_added,
                ));
            }
        }

        // Find modified components
        for (old_id, new_id_opt) in matches {
            if let Some(new_id) = new_id_opt
                && let (Some(old_comp), Some(new_comp)) =
                    (old.components.get(old_id), new.components.get(new_id))
            {
                // Check if component was actually modified. Equal hashes
                // say it was not; hashes that were never computed (an SBOM
                // built through the API) say nothing.
                if !old_comp.has_same_content_hash(new_comp) {
                    let (field_changes, cost) = self.compute_field_changes(old_comp, new_comp);
                    if !field_changes.is_empty() {
                        result.modified.push(ComponentChange::modified(
                            old_comp,
                            new_comp,
                            field_changes,
                            cost,
                        ));
                    } else if self.include_unchanged {
                        // Hash differs only in untracked detail; no reportable
                        // field change — an unchanged entry for inventory view.
                        result
                            .modified
                            .push(ComponentChange::unchanged(old_comp, new_comp));
                    }
                } else if self.include_unchanged {
                    result
                        .modified
                        .push(ComponentChange::unchanged(old_comp, new_comp));
                }
            }
        }

        // Removed/modified are collected from hash-map iteration; sort by ID
        // for deterministic output ordering
        result.removed.sort_by(|a, b| a.id.cmp(&b.id));
        result.modified.sort_by(|a, b| a.id.cmp(&b.id));

        result
    }

    fn name(&self) -> &'static str {
        "ComponentChangeComputer"
    }
}

#[cfg(test)]
mod tests {
    // `DatasetInfo`, `DatasetRef`, and `MlModelInfo` are re-exported via the
    // parent module's `use crate::model::{...}`.
    use super::*;

    #[test]
    fn test_component_change_computer_default() {
        let computer = ComponentChangeComputer::default();
        assert_eq!(computer.name(), "ComponentChangeComputer");
    }

    #[test]
    fn test_empty_sboms() {
        let computer = ComponentChangeComputer::default();
        let old = NormalizedSbom::default();
        let new = NormalizedSbom::default();
        let matches = ComponentMatches::new();

        let result = computer.compute(&old, &new, &matches);
        assert!(result.is_empty());
    }

    /// The hash and the report are taken from one list of fields, so they
    /// agree: a change to any compared field changes the content hash, and
    /// has a change to show (the vulnerabilities apart, which the diff
    /// reports in a section of their own).
    ///
    /// The `match` is exhaustive: a field added to the list does not compile
    /// until it has a row here.
    #[test]
    fn a_change_to_any_compared_field_changes_the_hash_and_is_reported() {
        use crate::model::{
            Contact, DependencyScope, Ecosystem, ExternalRefType, ExternalReference, Hash,
            HashAlgorithm, LicenseExpression, SwhidObject, VexState, VexStatus, VulnerabilityRef,
            VulnerabilitySource,
        };

        let base = || {
            let mut component = Component::new("widget".to_string(), "widget-ref".to_string());
            component.version = Some("1.0.0".to_string());
            component.ecosystem = Some(Ecosystem::Npm);
            component.supplier = Some(Organization::new("Acme".to_string()));
            component.manufacturer = Some(Organization::new("Acme Works".to_string()));
            component
                .hashes
                .push(Hash::new(HashAlgorithm::Sha256, "aa".repeat(32)));
            component
        };
        let swhid = "swh:1:cnt:94a9ed024d3859793618152ea559a168bbcbb5e2";

        for &field in ComparedField::ALL {
            let mut changed = base();
            // What the report calls the change; none where another section
            // of the diff reports it.
            let reported: &[&str] = match field {
                ComparedField::Name => {
                    changed.name = "gadget".to_string();
                    &["name"]
                }
                ComparedField::Ecosystem => {
                    changed.ecosystem = Some(Ecosystem::PyPi);
                    &["ecosystem"]
                }
                ComparedField::Group => {
                    changed.group = Some("org.acme".to_string());
                    &["group"]
                }
                ComparedField::Version => {
                    changed.version = Some("1.0.1".to_string());
                    &["version"]
                }
                ComparedField::VersionRange => {
                    changed.version_range = Some("vers:npm/>=1.0.0".to_string());
                    &["version_range"]
                }
                ComparedField::Purl => {
                    changed.identifiers.purl = Some("pkg:npm/widget@1.0.0".to_string());
                    &["purl"]
                }
                ComparedField::Cpe => {
                    changed
                        .identifiers
                        .cpe
                        .push("cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*".to_string());
                    &["cpe"]
                }
                ComparedField::Swhid => {
                    changed
                        .identifiers
                        .swhid
                        .push(SwhidObject::parse(swhid).expect("a SWHID"));
                    &["swhid"]
                }
                ComparedField::Swid => {
                    changed.identifiers.swid = Some("acme-widget-1".to_string());
                    &["swid"]
                }
                ComparedField::ComponentType => {
                    changed.component_type = crate::model::ComponentType::Framework;
                    &["type"]
                }
                ComparedField::Scope => {
                    changed.scope = Some(DependencyScope::Optional);
                    &["scope"]
                }
                ComparedField::External => {
                    changed.is_external = true;
                    &["external"]
                }
                ComparedField::DeclaredLicenses => {
                    changed
                        .licenses
                        .add_declared(LicenseExpression::new("MIT".to_string()));
                    &["licenses"]
                }
                ComparedField::ConcludedLicense => {
                    changed.licenses.concluded = Some(LicenseExpression::new("MIT".to_string()));
                    &["concluded_license"]
                }
                ComparedField::Supplier => {
                    let supplier = changed.supplier.as_mut().expect("a supplier");
                    supplier.urls.push("https://acme.example".to_string());
                    supplier.contacts.push(Contact {
                        name: Some("Jane Roe".to_string()),
                        email: Some("jane@acme.example".to_string()),
                        phone: None,
                    });
                    &["supplier_url", "supplier_contact"]
                }
                ComparedField::Manufacturer => {
                    changed.manufacturer = Some(Organization::new("Other Works".to_string()));
                    &["manufacturer"]
                }
                ComparedField::Author => {
                    changed.author = Some("Jane Roe".to_string());
                    &["author"]
                }
                ComparedField::Hashes => {
                    changed.hashes[0] = Hash::new(HashAlgorithm::Sha256, "bb".repeat(32));
                    &["hashes"]
                }
                ComparedField::ExternalReferences => {
                    changed.external_refs.push(ExternalReference {
                        ref_type: ExternalRefType::Vcs,
                        url: "https://git.example/acme/widget".to_string(),
                        comment: None,
                        hashes: Vec::new(),
                    });
                    &["external_references"]
                }
                ComparedField::Description => {
                    changed.description = Some("Draws widgets".to_string());
                    &["description"]
                }
                ComparedField::Copyright => {
                    changed.copyright = Some("Copyright Acme".to_string());
                    &["copyright"]
                }
                ComparedField::Vulnerabilities => {
                    changed.vulnerabilities.push(VulnerabilityRef::new(
                        "CVE-2024-0001".to_string(),
                        VulnerabilitySource::Osv,
                    ));
                    &[]
                }
                ComparedField::VexStatus => {
                    changed.vex_status = Some(VexStatus::new(VexState::NotAffected));
                    &[]
                }
                ComparedField::MlModel => {
                    changed.ml_model = Some(Box::new(MlModelInfo::default()));
                    &["ml_model"]
                }
                ComparedField::Dataset => {
                    changed.dataset = Some(DatasetInfo::default());
                    &["dataset"]
                }
                ComparedField::CryptoProperties => {
                    changed.crypto_properties =
                        Some(Box::new(CryptoProperties::new(CryptoAssetType::Algorithm)));
                    &["crypto_properties"]
                }
            };

            let mut old = base();
            old.calculate_content_hash();
            changed.calculate_content_hash();
            assert_ne!(
                old.content_hash, changed.content_hash,
                "{field:?} is not in the content hash"
            );

            let (changes, _) =
                ComponentChangeComputer::default().compute_field_changes(&old, &changed);
            let fields: Vec<&str> = changes.iter().map(|change| change.field.as_str()).collect();
            assert_eq!(fields, reported, "the report of a change to {field:?}");
        }

        let (mut one, mut other) = (base(), base());
        one.calculate_content_hash();
        other.calculate_content_hash();
        assert_eq!(one.content_hash, other.content_hash);
    }

    /// A field that only carries the version or the name is not a second
    /// change when the version or the name changed.
    #[test]
    fn a_new_version_or_name_explains_the_identifiers_that_carry_it() {
        use crate::model::{Hash, HashAlgorithm};

        let component = |name: &str, version: &str, digest: &str| {
            let mut component = Component::new(name.to_string(), format!("{name}-ref"));
            component.version = Some(version.to_string());
            component.identifiers.purl = Some(format!("pkg:npm/{name}@{version}"));
            component.identifiers.cpe =
                vec![format!("cpe:2.3:a:acme:{name}:{version}:*:*:*:*:*:*:*")];
            component
                .hashes
                .push(Hash::new(HashAlgorithm::Sha256, digest.repeat(32)));
            component
        };
        let fields = |old: &Component, new: &Component| -> Vec<String> {
            ComponentChangeComputer::default()
                .compute_field_changes(old, new)
                .0
                .into_iter()
                .map(|change| change.field)
                .collect()
        };

        let old = component("widget", "1.0.0", "aa");
        assert_eq!(
            fields(&old, &component("widget", "1.0.1", "bb")),
            ["version"]
        );
        // A rename keeps the version, so its digest is still compared.
        assert_eq!(
            fields(&old, &component("gadget", "1.0.0", "bb")),
            ["name", "hashes"]
        );
        assert_eq!(fields(&old, &component("gadget", "1.0.0", "aa")), ["name"]);
    }

    /// Locate the single field change with the given field name, asserting it exists.
    fn find_change<'a>(changes: &'a [FieldChange], field: &str) -> &'a FieldChange {
        changes
            .iter()
            .find(|c| c.field == field)
            .unwrap_or_else(|| panic!("expected a `{field}` field change, got {changes:?}"))
    }

    /// A matched pair differing only in name (rename) or ecosystem
    /// (migration) previously produced an empty field-change list and was
    /// silently dropped from the modified section — reported NOWHERE.
    #[test]
    fn renames_and_ecosystem_migrations_produce_field_changes() {
        let computer = ComponentChangeComputer::default();

        let mut old = Component::new("foo-utils".to_string(), "old-ref".to_string());
        old.version = Some("1.0.0".to_string());
        old.ecosystem = Some(crate::model::Ecosystem::Npm);
        old.calculate_content_hash();

        let mut renamed = Component::new("foo-util".to_string(), "new-ref".to_string());
        renamed.version = Some("1.0.0".to_string());
        renamed.ecosystem = Some(crate::model::Ecosystem::Npm);
        renamed.calculate_content_hash();

        let (changes, cost) = computer.compute_field_changes(&old, &renamed);
        let change = find_change(&changes, "name");
        assert_eq!(change.old_value.as_deref(), Some("foo-utils"));
        assert_eq!(change.new_value.as_deref(), Some("foo-util"));
        assert!(cost > 0, "a rename must carry a nonzero cost");

        let mut migrated = Component::new("foo-utils".to_string(), "new-ref-2".to_string());
        migrated.version = Some("1.0.0".to_string());
        migrated.ecosystem = Some(crate::model::Ecosystem::PyPi);
        migrated.calculate_content_hash();

        let (changes, _) = computer.compute_field_changes(&old, &migrated);
        let change = find_change(&changes, "ecosystem");
        assert_eq!(change.old_value.as_deref(), Some("npm"));
        assert_eq!(change.new_value.as_deref(), Some("pypi"));

        // End-to-end through compute(): the rename pair must appear in the
        // modified list, not vanish.
        let mut old_sbom = NormalizedSbom::default();
        let mut new_sbom = NormalizedSbom::default();
        let old_id = old.canonical_id.clone();
        let new_id = renamed.canonical_id.clone();
        old_sbom.add_component(old);
        new_sbom.add_component(renamed);
        let mut matches = ComponentMatches::new();
        matches.insert(old_id, Some(new_id));

        let result = computer.compute(&old_sbom, &new_sbom, &matches);
        assert_eq!(
            result.modified.len(),
            1,
            "matched rename must be reported as modified"
        );
        find_change(&result.modified[0].field_changes, "name");
    }

    #[test]
    fn test_ml_quantization_change_is_granular() {
        let computer = ComponentChangeComputer::default();
        let mut old = Component::new("model".to_string(), "model@1".to_string());
        let mut new = old.clone();

        old.ml_model = Some(Box::new(MlModelInfo {
            quantization: Some("fp32".to_string()),
            ..MlModelInfo::default()
        }));
        new.ml_model = Some(Box::new(MlModelInfo {
            quantization: Some("int4".to_string()),
            ..MlModelInfo::default()
        }));

        let (changes, total_cost) = computer.compute_field_changes(&old, &new);

        // The opaque "ml_model" blob is gone; a prefixed ml_quantization change appears.
        assert!(changes.iter().all(|c| c.field != "ml_model"));
        let change = find_change(&changes, "ml_quantization");
        assert_eq!(change.old_value.as_deref(), Some("fp32"));
        assert_eq!(change.new_value.as_deref(), Some("int4"));
        assert_eq!(total_cost, CostModel::default().ml_quantization_changed);
    }

    #[test]
    fn test_ml_architecture_and_task_changes_are_granular() {
        let computer = ComponentChangeComputer::default();
        let mut old = Component::new("model".to_string(), "model@1".to_string());
        let mut new = old.clone();

        old.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("cnn".to_string()),
            architecture_name: Some("resnet".to_string()),
            task: Some("computer-vision".to_string()),
            ..MlModelInfo::default()
        }));
        new.ml_model = Some(Box::new(MlModelInfo {
            architecture_family: Some("transformer".to_string()),
            architecture_name: Some("bert".to_string()),
            task: Some("nlp".to_string()),
            ..MlModelInfo::default()
        }));

        let (changes, _) = computer.compute_field_changes(&old, &new);

        let arch = find_change(&changes, "ml_architecture");
        assert_eq!(arch.old_value.as_deref(), Some("cnn/resnet"));
        assert_eq!(arch.new_value.as_deref(), Some("transformer/bert"));
        let task = find_change(&changes, "ml_task");
        assert_eq!(task.old_value.as_deref(), Some("computer-vision"));
        assert_eq!(task.new_value.as_deref(), Some("nlp"));
    }

    #[test]
    fn test_ml_training_dataset_removed_has_high_cost() {
        let computer = ComponentChangeComputer::default();
        let mut old = Component::new("model".to_string(), "model@1".to_string());
        let mut new = old.clone();

        old.ml_model = Some(Box::new(MlModelInfo {
            training_datasets: vec![
                DatasetRef {
                    reference: Some("ds-imagenet".to_string()),
                    name: Some("imagenet".to_string()),
                    purl: None,
                },
                DatasetRef {
                    reference: Some("ds-coco".to_string()),
                    name: Some("coco".to_string()),
                    purl: None,
                },
            ],
            ..MlModelInfo::default()
        }));
        new.ml_model = Some(Box::new(MlModelInfo {
            training_datasets: vec![DatasetRef {
                reference: Some("ds-imagenet".to_string()),
                name: Some("imagenet".to_string()),
                purl: None,
            }],
            ..MlModelInfo::default()
        }));

        let (changes, total_cost) = computer.compute_field_changes(&old, &new);

        let removed = find_change(&changes, "ml_training_dataset");
        assert_eq!(removed.old_value.as_deref(), Some("ds-coco"));
        assert_eq!(removed.new_value, None);
        assert_eq!(total_cost, CostModel::default().ml_training_dataset_removed);
    }

    #[test]
    fn test_dataset_sensitivity_escalation_has_high_cost() {
        let computer = ComponentChangeComputer::default();
        let mut old = Component::new("dataset".to_string(), "dataset@1".to_string());
        let mut new = old.clone();

        old.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            sensitivity_classifications: vec!["public".to_string()],
            ..DatasetInfo::default()
        });
        new.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            sensitivity_classifications: vec!["public".to_string(), "pii".to_string()],
            ..DatasetInfo::default()
        });

        let (changes, total_cost) = computer.compute_field_changes(&old, &new);

        // No opaque "dataset" blob; a prefixed dataset_sensitivity add appears.
        assert!(changes.iter().all(|c| c.field != "dataset"));
        let escalation = find_change(&changes, "dataset_sensitivity");
        assert_eq!(escalation.old_value, None);
        assert_eq!(escalation.new_value.as_deref(), Some("pii"));
        assert_eq!(total_cost, CostModel::default().dataset_sensitivity_added);
    }

    #[test]
    fn test_dataset_type_and_governance_changes_are_granular() {
        let computer = ComponentChangeComputer::default();
        let mut old = Component::new("dataset".to_string(), "dataset@1".to_string());
        let mut new = old.clone();

        old.dataset = Some(DatasetInfo {
            dataset_type: Some("training".to_string()),
            governance_owners: vec!["alice".to_string()],
            ..DatasetInfo::default()
        });
        new.dataset = Some(DatasetInfo {
            dataset_type: Some("validation".to_string()),
            governance_owners: vec!["bob".to_string()],
            ..DatasetInfo::default()
        });

        let (changes, _) = computer.compute_field_changes(&old, &new);

        let ty = find_change(&changes, "dataset_type");
        assert_eq!(ty.old_value.as_deref(), Some("training"));
        assert_eq!(ty.new_value.as_deref(), Some("validation"));
        let gov = find_change(&changes, "dataset_governance");
        assert_eq!(gov.old_value.as_deref(), Some("alice"));
        assert_eq!(gov.new_value.as_deref(), Some("bob"));
    }

    #[test]
    fn test_security_focused_escalates_ml_and_dataset_costs() {
        let secure = ComponentChangeComputer::new(CostModel::security_focused());
        let default = ComponentChangeComputer::default();

        let mut old = Component::new("dataset".to_string(), "dataset@1".to_string());
        let mut new = old.clone();
        old.dataset = Some(DatasetInfo {
            sensitivity_classifications: vec![],
            ..DatasetInfo::default()
        });
        new.dataset = Some(DatasetInfo {
            sensitivity_classifications: vec!["pii".to_string()],
            ..DatasetInfo::default()
        });

        let (_, secure_cost) = secure.compute_field_changes(&old, &new);
        let (_, default_cost) = default.compute_field_changes(&old, &new);
        assert!(
            secure_cost > default_cost,
            "security profile should weight PII escalation higher (secure={secure_cost}, default={default_cost})"
        );
    }

    /// The serialized `component_type` on every change entry resolves CBOM
    /// crypto assets to their cryptoProperties assetType — an added
    /// "algorithm" and a removed "certificate" must be distinguishable in
    /// diff JSON — with related-crypto-material narrowed to its declared
    /// material type. Plain components keep their CycloneDX type.
    #[test]
    fn component_type_is_resolved_on_change_entries() {
        use crate::model::{
            ComponentType, CryptoMaterialType, Ecosystem, RelatedCryptoMaterialProperties,
        };

        fn crypto_component(name: &str, asset_type: CryptoAssetType) -> Component {
            let mut c = Component::new(name.to_string(), format!("crypto/{name}"));
            c.component_type = ComponentType::Cryptographic;
            c.crypto_properties = Some(Box::new(CryptoProperties::new(asset_type)));
            c.calculate_content_hash();
            c
        }

        // Old side: a certificate, a private key, and a library.
        let cert = crypto_component("web-cert", CryptoAssetType::Certificate);
        let mut key = crypto_component("tls-key", CryptoAssetType::RelatedCryptoMaterial);
        key.crypto_properties = Some(Box::new(
            CryptoProperties::new(CryptoAssetType::RelatedCryptoMaterial)
                .with_related_crypto_material_properties(RelatedCryptoMaterialProperties::new(
                    CryptoMaterialType::PrivateKey,
                )),
        ));
        key.calculate_content_hash();
        let mut lib_old = Component::new("lodash".to_string(), "pkg:npm/lodash@1".to_string());
        lib_old.version = Some("1.0.0".to_string());
        lib_old.ecosystem = Some(Ecosystem::Npm);
        lib_old.calculate_content_hash();

        // New side: an algorithm appears, the library gets a version bump.
        let algo = crypto_component("AES-128-GCM", CryptoAssetType::Algorithm);
        let mut lib_new = Component::new("lodash".to_string(), "pkg:npm/lodash@2".to_string());
        lib_new.version = Some("2.0.0".to_string());
        lib_new.ecosystem = Some(Ecosystem::Npm);
        lib_new.calculate_content_hash();

        let mut old_sbom = NormalizedSbom::default();
        let mut new_sbom = NormalizedSbom::default();
        let mut matches = ComponentMatches::new();
        matches.insert(cert.canonical_id.clone(), None);
        matches.insert(key.canonical_id.clone(), None);
        matches.insert(
            lib_old.canonical_id.clone(),
            Some(lib_new.canonical_id.clone()),
        );
        old_sbom.add_component(cert);
        old_sbom.add_component(key);
        old_sbom.add_component(lib_old);
        new_sbom.add_component(algo);
        new_sbom.add_component(lib_new);

        let result = ComponentChangeComputer::default().compute(&old_sbom, &new_sbom, &matches);

        assert_eq!(result.added.len(), 1);
        assert_eq!(
            result.added[0].component_type.as_deref(),
            Some("algorithm"),
            "added CBOM algorithm must carry its assetType"
        );

        let type_of = |name: &str| {
            result
                .removed
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("expected a removed `{name}` entry"))
                .component_type
                .clone()
        };
        assert_eq!(
            type_of("web-cert").as_deref(),
            Some("certificate"),
            "removed CBOM certificate must carry its assetType"
        );
        assert_eq!(
            type_of("tls-key").as_deref(),
            Some("private-key"),
            "related-crypto-material must narrow to its material type"
        );

        assert_eq!(result.modified.len(), 1);
        assert_eq!(
            result.modified[0].component_type.as_deref(),
            Some("library"),
            "plain SBOM components keep their CycloneDX type"
        );
    }

    /// Every field of an ML model, a dataset and a crypto record, populated.
    /// A field added to one of them belongs here: the test below fails on a
    /// field left empty, so that it cannot go untested.
    mod nested_records {
        use super::*;
        use crate::model::{
            AlgorithmProperties, CertificateProperties, CertificationLevel, CipherSuite,
            CryptoFunction, CryptoMaterialState, CryptoMaterialType, CryptoMode, CryptoPadding,
            CryptoPrimitive, EthicalConsideration, ExecutionEnvironment, FairnessAssessment,
            Ikev2Transform, Ikev2TransformKind, Ikev2TransformTypes, ImplementationPlatform,
            MetricEntry, ProtocolProperties, ProtocolType, RelatedCryptoAsset,
            RelatedCryptoMaterialProperties, SecuredBy,
        };
        use serde::Serialize;
        use serde::de::DeserializeOwned;
        use serde_json::Value;

        fn text(value: &str) -> Option<String> {
            Some(value.to_string())
        }

        fn date(value: &str) -> Option<jiff::Timestamp> {
            Some(value.parse().expect("a timestamp"))
        }

        fn related() -> Vec<RelatedCryptoAsset> {
            vec![RelatedCryptoAsset {
                asset_type: text("algorithm"),
                bom_ref: "crypto/aes".to_string(),
            }]
        }

        fn ml_model() -> MlModelInfo {
            MlModelInfo {
                approach: text("supervised"),
                architecture_family: text("transformer"),
                architecture_name: text("bert-base"),
                task: text("text-classification"),
                quantization: text("fp32"),
                limitations: text("English only"),
                training_datasets: vec![DatasetRef {
                    reference: text("dataset-1"),
                    name: text("corpus"),
                    purl: text("pkg:huggingface/acme/corpus@1"),
                }],
                energy_kwh_training: Some(12.5),
                model_card_url: text("https://example.com/card"),
                fairness: vec![FairnessAssessment {
                    group_at_risk: text("non-native speakers"),
                    benefits: text("triage"),
                    harms: text("misclassification"),
                    mitigation_strategy: text("human review"),
                }],
                ethical_considerations: vec![EthicalConsideration {
                    name: text("privacy"),
                    mitigation_strategy: text("redaction"),
                }],
                use_cases: vec!["support triage".to_string()],
                performance_metrics: vec![MetricEntry {
                    metric_type: text("accuracy"),
                    value: text("0.91"),
                    slice: text("test"),
                }],
                data_preprocessing: vec!["lowercasing".to_string()],
            }
        }

        fn dataset() -> DatasetInfo {
            DatasetInfo {
                dataset_type: text("training"),
                sensitivity_classifications: vec!["internal".to_string()],
                governance_owners: vec!["data office".to_string()],
                intended_use: text("fine-tuning"),
                confidentiality_level: text("restricted"),
                preprocessing: vec!["deduplication".to_string()],
                anonymization: vec!["pseudonymisation".to_string()],
            }
        }

        fn crypto() -> CryptoProperties {
            CryptoProperties {
                asset_type: CryptoAssetType::Algorithm,
                oid: text("2.16.840.1.101.3.4.1.46"),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: CryptoPrimitive::Ae,
                    algorithm_family: text("AES"),
                    parameter_set_identifier: text("256"),
                    mode: Some(CryptoMode::Gcm),
                    padding: Some(CryptoPadding::Pkcs5),
                    crypto_functions: vec![CryptoFunction::Encrypt],
                    execution_environment: Some(ExecutionEnvironment::Hardware),
                    implementation_platform: Some(ImplementationPlatform::X86_64),
                    certification_level: vec![CertificationLevel::Fips140_3L1],
                    classical_security_level: Some(256),
                    nist_quantum_security_level: Some(5),
                    elliptic_curve: text("secp256r1"),
                }),
                certificate_properties: Some(CertificateProperties {
                    subject_name: text("CN=example.com"),
                    issuer_name: text("CN=Example CA"),
                    not_valid_before: date("2026-01-01T00:00:00Z"),
                    not_valid_after: date("2027-01-01T00:00:00Z"),
                    signature_algorithm_ref: text("crypto/sha256-rsa"),
                    subject_public_key_ref: text("crypto/key"),
                    certificate_format: text("X.509"),
                    certificate_extension: text("crt"),
                    related_crypto_assets: related(),
                }),
                related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                    material_type: CryptoMaterialType::PrivateKey,
                    id: text("key-1"),
                    state: Some(CryptoMaterialState::Active),
                    size: Some(2048),
                    algorithm_ref: text("crypto/rsa"),
                    secured_by: Some(SecuredBy {
                        mechanism: "HSM".to_string(),
                        algorithm_ref: text("crypto/aes"),
                    }),
                    format: text("PEM"),
                    creation_date: date("2026-01-01T00:00:00Z"),
                    activation_date: date("2026-01-02T00:00:00Z"),
                    update_date: date("2026-01-03T00:00:00Z"),
                    expiration_date: date("2027-01-01T00:00:00Z"),
                    related_crypto_assets: related(),
                }),
                protocol_properties: Some(ProtocolProperties {
                    protocol_type: ProtocolType::Tls,
                    version: text("1.3"),
                    cipher_suites: vec![CipherSuite {
                        name: text("TLS_AES_256_GCM_SHA384"),
                        algorithms: vec!["crypto/aes".to_string()],
                        identifiers: vec!["0x13,0x02".to_string()],
                        tls_groups: vec!["x25519".to_string()],
                        tls_signature_schemes: vec!["ed25519".to_string()],
                    }],
                    ikev2_transform_types: Some(Ikev2TransformTypes {
                        encr: vec!["crypto/aes".to_string()],
                        prf: vec!["crypto/sha256".to_string()],
                        integ: vec!["crypto/sha256".to_string()],
                        ke: vec!["crypto/x25519".to_string()],
                        auth: vec!["crypto/rsa".to_string()],
                        transforms: vec![Ikev2Transform {
                            kind: Ikev2TransformKind::Encr,
                            name: text("ENCR_AES_GCM_16"),
                            key_length: Some(256),
                            group: Some(31),
                            algorithm_ref: text("crypto/aes"),
                        }],
                    }),
                    crypto_ref_array: vec!["crypto/aes".to_string()],
                    related_crypto_assets: related(),
                }),
            }
        }

        /// The leaves of `value`, by path: objects are walked, and every
        /// other value is a leaf.
        fn leaves(path: &str, value: &Value, out: &mut Vec<(String, Value)>) {
            match value {
                Value::Object(fields) => {
                    for (key, field) in fields {
                        let path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        leaves(&path, field, out);
                    }
                }
                other => out.push((path.to_string(), other.clone())),
            }
        }

        fn set(value: &mut Value, path: &str, leaf: Value) {
            let mut at = value;
            for key in path.split('.') {
                at = at.get_mut(key).expect("the path exists");
            }
            *at = leaf;
        }

        /// The record with the field at `path` changed: the first other
        /// value the field's type takes.
        fn changed_at<T>(record: &T, path: &str, leaf: &Value) -> T
        where
            T: Serialize + DeserializeOwned + PartialEq,
        {
            let candidates: Vec<Value> = match leaf {
                Value::Null => panic!("{path} is empty in the populated record"),
                Value::Array(items) => {
                    assert!(!items.is_empty(), "{path} is empty in the populated record");
                    vec![Value::Array(Vec::new())]
                }
                Value::String(text) => vec![
                    Value::String(format!("{text}-changed")),
                    serde_json::json!({ "Other": "changed" }),
                    Value::String("2031-05-06T07:08:09Z".to_string()),
                    Value::Null,
                ],
                Value::Number(number) => vec![
                    serde_json::json!(number.as_f64().expect("a number") + 1.0),
                    serde_json::json!(number.as_u64().unwrap_or(0) + 1),
                ],
                Value::Bool(flag) => vec![Value::Bool(!flag)],
                Value::Object(_) => unreachable!("objects are walked"),
            };
            for candidate in candidates {
                let mut json = serde_json::to_value(record).expect("the record serialises");
                set(&mut json, path, candidate);
                if let Ok(changed) = serde_json::from_value::<T>(json)
                    && changed != *record
                {
                    return changed;
                }
            }
            panic!("no other value found for {path}");
        }

        /// Change each field of `record` in turn; `install` puts a record
        /// into a component. The content hash must see every change, and the
        /// report must name one.
        fn every_field_is_hashed_and_reported<T>(
            record: &T,
            reported_as: &[&str],
            install: impl Fn(&mut Component, T),
        ) where
            T: Serialize + DeserializeOwned + PartialEq + Clone,
        {
            let component = |record: T| {
                let mut component = Component::new("asset".to_string(), "asset-ref".to_string());
                install(&mut component, record);
                component.calculate_content_hash();
                component
            };
            let old = component(record.clone());

            let mut fields = Vec::new();
            leaves(
                "",
                &serde_json::to_value(record).expect("the record serialises"),
                &mut fields,
            );
            assert!(!fields.is_empty());
            for (path, leaf) in fields {
                let new = component(changed_at(record, &path, &leaf));
                assert_ne!(
                    old.content_hash, new.content_hash,
                    "a change to {path} is not in the content hash"
                );
                let (changes, _) =
                    ComponentChangeComputer::default().compute_field_changes(&old, &new);
                assert!(
                    changes.iter().any(|change| reported_as
                        .iter()
                        .any(|prefix| change.field.starts_with(prefix))),
                    "a change to {path} is not reported: {changes:?}"
                );
            }
        }

        /// The names of the changes between two records.
        fn reported<T: Clone>(
            old: &T,
            new: &T,
            install: impl Fn(&mut Component, T),
        ) -> Vec<String> {
            let component = |record: &T| {
                let mut component = Component::new("asset".to_string(), "asset-ref".to_string());
                install(&mut component, record.clone());
                component.calculate_content_hash();
                component
            };
            let (changes, _) = ComponentChangeComputer::default()
                .compute_field_changes(&component(old), &component(new));
            changes.into_iter().map(|change| change.field).collect()
        }

        fn in_model(component: &mut Component, record: MlModelInfo) {
            component.ml_model = Some(Box::new(record));
        }

        fn in_crypto(component: &mut Component, record: CryptoProperties) {
            component.crypto_properties = Some(Box::new(record));
        }

        /// A field with a report of its own is reported under that name
        /// only.
        #[test]
        fn a_named_change_is_reported_once() {
            let mut requantized = ml_model();
            requantized.quantization = text("int8");
            assert_eq!(
                reported(&ml_model(), &requantized, in_model),
                ["ml_quantization"]
            );

            let mut weaker = crypto();
            weaker
                .algorithm_properties
                .as_mut()
                .expect("algorithm properties")
                .classical_security_level = Some(128);
            assert_eq!(
                reported(&crypto(), &weaker, in_crypto),
                ["crypto_downgrade"]
            );
        }

        /// What a named report does not show is reported by the field's
        /// path: a security level that rose, a training dataset whose PURL
        /// changed, a metric that was added, a record that appeared.
        #[test]
        fn what_a_named_report_leaves_out_is_reported_by_its_path() {
            let mut stronger = crypto();
            stronger
                .algorithm_properties
                .as_mut()
                .expect("algorithm properties")
                .classical_security_level = Some(384);
            assert_eq!(
                reported(&crypto(), &stronger, in_crypto),
                ["crypto_properties.algorithm_properties.classical_security_level"]
            );

            let mut moved = ml_model();
            moved.training_datasets[0].purl = text("pkg:huggingface/acme/corpus@2");
            assert_eq!(
                reported(&ml_model(), &moved, in_model),
                ["ml_training_dataset:dataset-1"]
            );

            let mut measured = ml_model();
            measured.performance_metrics.push(MetricEntry {
                metric_type: text("f1"),
                value: text("0.88"),
                slice: None,
            });
            assert_eq!(reported(&ml_model(), &measured, in_model), ["ml_metric:f1"]);

            let mut limited = ml_model();
            limited.limitations = text("English and French");
            assert_eq!(
                reported(&ml_model(), &limited, in_model),
                ["ml_model.limitations"]
            );

            let mut without_certificate = crypto();
            without_certificate.certificate_properties = None;
            assert_eq!(
                reported(&without_certificate, &crypto(), in_crypto),
                ["crypto_properties.certificate_properties"]
            );
        }

        /// The sensitivity classifications and the governance owners of a
        /// dataset are sets: another order is not a change to report.
        #[test]
        fn the_order_of_a_set_is_not_a_change() {
            let mut old = dataset();
            old.sensitivity_classifications = vec!["pii".to_string(), "internal".to_string()];
            let mut new = dataset();
            new.sensitivity_classifications = vec!["internal".to_string(), "pii".to_string()];
            let changes = reported(&old, &new, |component, record| {
                component.dataset = Some(record);
            });
            assert!(changes.is_empty(), "{changes:?}");
        }

        #[test]
        fn every_field_of_an_ml_model_is_hashed_and_reported() {
            every_field_is_hashed_and_reported(&ml_model(), &["ml_"], |component, record| {
                component.ml_model = Some(Box::new(record));
            });
        }

        #[test]
        fn every_field_of_a_dataset_is_hashed_and_reported() {
            every_field_is_hashed_and_reported(&dataset(), &["dataset"], |component, record| {
                component.dataset = Some(record);
            });
        }

        #[test]
        fn every_field_of_a_crypto_record_is_hashed_and_reported() {
            every_field_is_hashed_and_reported(&crypto(), &["crypto_"], |component, record| {
                component.crypto_properties = Some(Box::new(record));
            });
        }
    }
}
