//! Look-alike names: a package the new SBOM brings in whose name is one edit
//! away from a package the old SBOM already had.
//!
//! This is the shape of a typosquat (`crossenv` beside `cross-env`) and of a
//! slip in a manifest. It is also the shape of some unrelated packages
//! (`react` and `preact`), so a look-alike is a prompt to check a name and
//! nothing more: it is reported on request, and it never changes a diff's
//! result or an exit code.
//!
//! What is compared:
//!
//! - an **added** component against every component of the old SBOM in the
//!   same ecosystem, whether the diff kept or removed it;
//! - the two names of a component the diff reports as **renamed**: a
//!   look-alike that copies the original's version is paired with it.
//!
//! Names are compared after their ecosystem's normalisation, so two
//! spellings of one package (`python_dateutil`, `python-dateutil`) are not a
//! look-alike. Only package-registry ecosystems are checked: distribution
//! packages are named in series (`libfoo1`, `libfoo2`).
//!
//! Two kinds of pair are left out because they are common among unrelated
//! packages. Among the 416 crates this project depends on, four pairs of
//! real crates are one edit apart, and all four are of these kinds:
//!
//! - names shorter than [`MIN_NAME_LEN`] (`libc` and `libm`, `mime` and
//!   `time`): short names are one edit from each other by chance;
//! - names that differ in one digit (`sha1` and `sha2`, `wasip2` and
//!   `wasip3`): numbered members of one family.
//!
//! # How often a look-alike is a real, unrelated package
//!
//! Often enough that it cannot be a default or a gate. Measured in December
//! 2026 on the lockfiles of five projects (npm: the npm CLI, create-react-app
//! and VS Code; PyPI: Home Assistant and Apache Airflow; 700 to 1,750
//! package names each):
//!
//! - within one lockfile, 1.5% to 2.9% of the names are one edit from
//!   another name in it (1.8% to 2.9% on npm, 1.5% on PyPI): 59 pairs, every
//!   one of two legitimate packages;
//! - across one upgrade of each project, 664 added packages in all, two of
//!   the five diffs reported a look-alike (`dedent` beside `redent`,
//!   `nprogress` beside `progress`), and neither is a squat.
//!
//! The pairs have the shape of a squat and cannot be told from one by the
//! names: a separator dropped (`word-wrap` and `wordwrap`, `camel-case` and
//! `camelcase`, as `cross-env` and `crossenv`), one letter more
//! (`http-proxy-agent` and `https-proxy-agent`, `cookie` and `cookies`) or
//! one letter changed (`dargs` and `yargs`, `enquirer` and `inquirer`).

use super::DiffResult;
use crate::matching::EcosystemRules;
use crate::model::{CanonicalId, Component, Ecosystem, NormalizedSbom};
use std::collections::{HashMap, HashSet};

/// The shortest name that is checked, in characters after normalisation.
pub const MIN_NAME_LEN: usize = 5;

/// How the package a look-alike resembles relates to the diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Resembles {
    /// A component that is in both SBOMs.
    Retained,
    /// A component the new SBOM no longer has.
    Removed,
    /// The component's own name in the old SBOM: the diff paired the two.
    RenamedFrom,
}

/// A package whose name is one edit away from one the old SBOM had.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lookalike {
    /// The ecosystem of both packages, as in a package URL type.
    pub ecosystem: String,
    /// The package the new SBOM brings in.
    pub name: String,
    /// Its version, when it has one.
    pub version: Option<String>,
    /// The package of the old SBOM it resembles.
    pub resembles: String,
    /// How that package relates to the diff.
    pub relation: Resembles,
}

impl std::fmt::Display for Lookalike {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let version = self
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        let (verb, relation) = match self.relation {
            Resembles::Retained => ("added", "still present"),
            Resembles::Removed => ("added", "removed"),
            Resembles::RenamedFrom => ("renamed", "its old name"),
        };
        write!(
            f,
            "{}: {}{version} ({verb}) is one edit from {} ({relation})",
            self.ecosystem, self.name, self.resembles
        )
    }
}

/// Whether package names of `ecosystem` are chosen by whoever publishes to a
/// registry, so that a name close to a known one can be a squat.
const fn is_registry(ecosystem: &Ecosystem) -> bool {
    !matches!(
        ecosystem,
        Ecosystem::Deb
            | Ecosystem::Rpm
            | Ecosystem::Apk
            | Ecosystem::Generic
            | Ecosystem::Unknown(_)
    )
}

/// A component's name as it is compared: group and name, normalised.
struct Key {
    group: String,
    name: String,
}

impl Key {
    fn of(component: &Component, ecosystem: &Ecosystem, rules: &EcosystemRules) -> Self {
        Self {
            group: component
                .group
                .as_deref()
                .map(str::to_lowercase)
                .unwrap_or_default(),
            name: rules.normalize_name(&component.name, ecosystem),
        }
    }

    fn len(&self) -> usize {
        self.name.chars().count()
    }

    /// Whether the two are different names exactly one edit apart: one
    /// character inserted, deleted or replaced, or two neighbours swapped,
    /// in the name or in the group but not both.
    fn one_edit_from(&self, other: &Self) -> bool {
        if self.len() < MIN_NAME_LEN || other.len() < MIN_NAME_LEN {
            return false;
        }
        strsim::osa_distance(&self.group, &other.group)
            + strsim::osa_distance(&self.name, &other.name)
            == 1
            && !differ_in_one_digit(&self.name, &other.name)
    }
}

/// Whether the two names are the same but for one digit replaced by another
/// (`sha1` and `sha2`): numbered members of one family, not a look-alike.
fn differ_in_one_digit(a: &str, b: &str) -> bool {
    if a.chars().count() != b.chars().count() {
        return false;
    }
    let mut differing = a.chars().zip(b.chars()).filter(|(x, y)| x != y);
    matches!(
        (differing.next(), differing.next()),
        (Some((x, y)), None) if x.is_ascii_digit() && y.is_ascii_digit()
    )
}

/// The look-alikes of a diff, sorted, each pair once.
///
/// `rules` are the ecosystem rules the diff ran with: names that are equal
/// under them are one package and never a look-alike.
#[must_use]
pub fn find_lookalikes(
    old: &NormalizedSbom,
    new: &NormalizedSbom,
    result: &DiffResult,
    rules: &EcosystemRules,
) -> Vec<Lookalike> {
    let mut found = Vec::new();

    // The old SBOM's registry packages, by ecosystem.
    let mut known: HashMap<&Ecosystem, Vec<(Key, &Component)>> = HashMap::new();
    for component in old.components.values() {
        if let Some(ecosystem) = component.ecosystem.as_ref().filter(|e| is_registry(e)) {
            known
                .entry(ecosystem)
                .or_default()
                .push((Key::of(component, ecosystem, rules), component));
        }
    }
    let removed: HashSet<&CanonicalId> = result
        .components
        .removed
        .iter()
        .filter_map(|change| change.canonical_id.as_ref())
        .collect();

    for change in &result.components.added {
        let Some(component) = change
            .canonical_id
            .as_ref()
            .and_then(|id| new.components.get(id))
        else {
            continue;
        };
        let Some(ecosystem) = component.ecosystem.as_ref().filter(|e| is_registry(e)) else {
            continue;
        };
        let key = Key::of(component, ecosystem, rules);
        for (other_key, other) in known.get(ecosystem).map_or(&[][..], Vec::as_slice) {
            if key.one_edit_from(other_key) {
                found.push(Lookalike {
                    ecosystem: ecosystem.to_string(),
                    name: component.name.clone(),
                    version: component.version.clone(),
                    resembles: other.name.clone(),
                    relation: if removed.contains(&other.canonical_id) {
                        Resembles::Removed
                    } else {
                        Resembles::Retained
                    },
                });
            }
        }
    }

    for change in &result.components.modified {
        if change.renamed_from.is_none() {
            continue;
        }
        let (Some(before), Some(after)) = (
            change
                .old_canonical_id
                .as_ref()
                .and_then(|id| old.components.get(id)),
            change
                .canonical_id
                .as_ref()
                .and_then(|id| new.components.get(id)),
        ) else {
            continue;
        };
        let Some(ecosystem) = after.ecosystem.as_ref().filter(|e| is_registry(e)) else {
            continue;
        };
        if before.ecosystem.as_ref() != Some(ecosystem) {
            continue;
        }
        if Key::of(after, ecosystem, rules).one_edit_from(&Key::of(before, ecosystem, rules)) {
            found.push(Lookalike {
                ecosystem: ecosystem.to_string(),
                name: after.name.clone(),
                version: after.version.clone(),
                resembles: before.name.clone(),
                relation: Resembles::RenamedFrom,
            });
        }
    }

    found.sort();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::DiffEngine;

    fn component(name: &str, version: &str, purl: &str, group: Option<&str>) -> Component {
        let mut component = Component::new(name.to_string(), purl.to_string())
            .with_version(version.to_string())
            .with_purl(purl.to_string());
        component.group = group.map(str::to_string);
        component
    }

    fn sbom(components: Vec<Component>) -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();
        for component in components {
            sbom.add_component(component);
        }
        sbom
    }

    fn lookalikes(old: &NormalizedSbom, new: &NormalizedSbom) -> Vec<String> {
        let result = DiffEngine::new().diff(old, new).expect("diff");
        find_lookalikes(old, new, &result, &EcosystemRules::new())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn npm(name: &str, version: &str) -> Component {
        component(name, version, &format!("pkg:npm/{name}@{version}"), None)
    }

    #[test]
    fn one_edit_is_an_insertion_a_deletion_a_replacement_or_a_swap() {
        let key = |name: &str| Key {
            group: String::new(),
            name: name.to_string(),
        };
        for other in ["lodashs", "lodas", "lodasj", "lodahs"] {
            assert!(key("lodash").one_edit_from(&key(other)), "{other}");
        }
        for other in ["lodash", "lodashes", "loadsh2", "underscore"] {
            assert!(!key("lodash").one_edit_from(&key(other)), "{other}");
        }
        // Short names are one edit from each other by chance.
        assert!(!key("ms").one_edit_from(&key("mz")));
        assert!(!key("vue").one_edit_from(&key("vuex")));
        assert!(!key("libc").one_edit_from(&key("libm")));
        // Numbered members of one family.
        assert!(!key("wasip2").one_edit_from(&key("wasip3")));
        assert!(!key("python2").one_edit_from(&key("python3")));
        // A digit in place of a letter is not a family member.
        assert!(key("urllib3").one_edit_from(&key("urllibe")));
        assert!(key("urllib3").one_edit_from(&key("urlib3")));
    }

    #[test]
    fn an_added_package_is_compared_with_retained_and_removed_ones() {
        let old = sbom(vec![npm("cross-env", "7.0.3"), npm("requests", "2.31.0")]);
        let new = sbom(vec![
            npm("cross-env", "7.0.3"),
            npm("crossenv", "7.0.3"),
            npm("request", "0.0.1"),
        ]);
        assert_eq!(
            lookalikes(&old, &new),
            [
                "npm: crossenv 7.0.3 (added) is one edit from cross-env (still present)",
                "npm: request 0.0.1 (added) is one edit from requests (removed)",
            ]
        );
    }

    /// Real packages that are in one lockfile together (see the module
    /// notes for the measurement). Each pair is reported, and none is a
    /// squat: the warning cannot fail a run or be on by default.
    #[test]
    fn unrelated_real_packages_are_look_alikes_too() {
        for (present, added) in [
            ("redent", "dedent"),
            ("progress", "nprogress"),
            ("wordwrap", "word-wrap"),
            ("camelcase", "camel-case"),
            ("http-proxy-agent", "https-proxy-agent"),
            ("yargs", "dargs"),
            ("inquirer", "enquirer"),
        ] {
            let old = sbom(vec![npm(present, "1.0.0")]);
            let new = sbom(vec![npm(present, "1.0.0"), npm(added, "2.0.0")]);
            assert_eq!(lookalikes(&old, &new).len(), 1, "{added} beside {present}");
        }
    }

    #[test]
    fn packages_of_different_ecosystems_are_not_compared() {
        let old = sbom(vec![npm("requests", "2.31.0")]);
        let new = sbom(vec![
            npm("requests", "2.31.0"),
            component("request", "0.0.1", "pkg:pypi/request@0.0.1", None),
        ]);
        assert!(lookalikes(&old, &new).is_empty());
    }

    /// With a group (a Maven group id), one edit in the group or in the
    /// name is a look-alike; a different group with a similar name is not.
    #[test]
    fn a_group_is_part_of_the_name() {
        let maven = |group: &str, name: &str| {
            component(
                name,
                "1.0.0",
                &format!("pkg:maven/{group}/{name}@1.0.0"),
                Some(group),
            )
        };
        let old = sbom(vec![maven("org.apache.commons", "commons-lang3")]);

        let squatted_group = sbom(vec![
            maven("org.apache.commons", "commons-lang3"),
            maven("org.apache.common", "commons-lang3"),
        ]);
        assert_eq!(lookalikes(&old, &squatted_group).len(), 1);

        let other_group = sbom(vec![
            maven("org.apache.commons", "commons-lang3"),
            maven("com.example", "commons-lang4"),
        ]);
        assert!(lookalikes(&old, &other_group).is_empty());
    }
}
