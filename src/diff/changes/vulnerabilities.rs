//! Vulnerability change computer implementation.

use crate::diff::VulnerabilityDetail;
use crate::diff::result::VexStatusChange;
use crate::diff::traits::{ChangeComputer, ComponentMatches, VulnerabilityChangeSet};
use crate::model::{CanonicalId, Component, NormalizedSbom, VexState, VulnerabilityRef};
use std::collections::{HashMap, HashSet, VecDeque};

/// Computes vulnerability-level changes between SBOMs.
pub struct VulnerabilityChangeComputer;

impl VulnerabilityChangeComputer {
    /// Create a new vulnerability change computer.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for VulnerabilityChangeComputer {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute component depths from SBOM dependency edges using BFS.
/// Returns a map of component ID -> depth (1 = direct, 2+ = transitive).
fn compute_depths(sbom: &NormalizedSbom) -> HashMap<CanonicalId, u32> {
    let mut depths = HashMap::with_capacity(sbom.components.len());

    // Build forward edge map: parent -> [children]
    let mut edges: HashMap<&CanonicalId, Vec<&CanonicalId>> =
        HashMap::with_capacity(sbom.components.len());
    let mut has_parents: HashSet<&CanonicalId> = HashSet::with_capacity(sbom.components.len());

    for edge in &sbom.edges {
        edges.entry(&edge.from).or_default().push(&edge.to);
        has_parents.insert(&edge.to);
    }

    // Find roots (components with no incoming edges)
    let roots: Vec<&CanonicalId> = sbom
        .components
        .keys()
        .filter(|id| !has_parents.contains(id))
        .collect();

    // BFS from roots to compute minimum depths
    let mut queue: VecDeque<(&CanonicalId, u32)> = VecDeque::new();

    // Roots are at depth 0 (the "product" level)
    for root in &roots {
        queue.push_back((*root, 0));
    }

    while let Some((id, depth)) = queue.pop_front() {
        // Skip if we've already found a shorter path
        if let Some(&existing) = depths.get(id)
            && depth >= existing
        {
            continue;
        }
        depths.insert(id.clone(), depth);

        // Process children at depth + 1
        if let Some(children) = edges.get(id) {
            for child in children {
                let child_depth = depth + 1;
                // Only queue if we haven't seen a shorter path
                if depths.get(*child).is_none_or(|&d| d > child_depth) {
                    queue.push_back((*child, child_depth));
                }
            }
        }
    }

    depths
}

/// The form identifiers are compared in: surrounding whitespace and ASCII
/// case do not distinguish two vulnerability ids.
fn normalized(identifier: &str) -> String {
    identifier.trim().to_ascii_uppercase()
}

/// Looks a vulnerability up among a set of records by any identifier it
/// carries, its id or an alias, so `GHSA-…` with a CVE alias finds the
/// record filed under that CVE.
struct IdentifierIndex<'a> {
    by_identifier: HashMap<String, &'a VulnerabilityRef>,
}

impl<'a> IdentifierIndex<'a> {
    fn of(vulnerabilities: impl IntoIterator<Item = &'a VulnerabilityRef>) -> Self {
        let mut by_identifier = HashMap::new();
        for vulnerability in vulnerabilities {
            for identifier in vulnerability.identifiers() {
                by_identifier
                    .entry(normalized(identifier))
                    .or_insert(vulnerability);
            }
        }
        Self { by_identifier }
    }

    fn find(&self, vulnerability: &VulnerabilityRef) -> Option<&'a VulnerabilityRef> {
        vulnerability
            .identifiers()
            .find_map(|identifier| self.by_identifier.get(&normalized(identifier)).copied())
    }

    fn contains(&self, vulnerability: &VulnerabilityRef) -> bool {
        self.find(vulnerability).is_some()
    }
}

/// A component's vulnerabilities, one per id. When an id is listed twice the
/// last record wins, as it always has.
fn distinct_by_id(vulnerabilities: &[VulnerabilityRef]) -> Vec<&VulnerabilityRef> {
    let mut last: HashMap<&str, usize> = HashMap::with_capacity(vulnerabilities.len());
    for (position, vulnerability) in vulnerabilities.iter().enumerate() {
        last.insert(vulnerability.id.as_str(), position);
    }
    vulnerabilities
        .iter()
        .enumerate()
        .filter(|(position, vulnerability)| last[vulnerability.id.as_str()] == *position)
        .map(|(_, vulnerability)| vulnerability)
        .collect()
}

/// The VEX state a report shows for `vulnerability` on `component`: the
/// vulnerability's own statement, else the component's.
fn vex_state(vulnerability: &VulnerabilityRef, component: &Component) -> Option<VexState> {
    vulnerability
        .vex_status
        .as_ref()
        .or(component.vex_status.as_ref())
        .map(|vex| vex.status.clone())
}

impl ChangeComputer for VulnerabilityChangeComputer {
    type ChangeSet = VulnerabilityChangeSet;

    /// Classify every (vulnerability, component) pair against the component
    /// the diff paired it with:
    ///
    /// - **introduced**: on a new-side component, and its old counterpart did
    ///   not have it. An added component has no counterpart, so everything
    ///   it carries is introduced.
    /// - **persistent**: on a new-side component whose old counterpart had
    ///   it too.
    /// - **resolved**: on an old-side component, and its new counterpart
    ///   does not have it. A removed component resolves everything it
    ///   carried.
    ///
    /// Classifying by id across the whole SBOM, as this used to, reported a
    /// newly added component with a CVE the SBOM already had elsewhere as
    /// persistent, so `--fail-on-vuln` passed a build that had just gained a
    /// vulnerable package. The SBOM-wide answer is kept as `new_to_sbom` on
    /// introduced entries and `gone_from_sbom` on resolved ones.
    ///
    /// Two records are the same vulnerability when they share an id or an
    /// alias.
    fn compute(
        &self,
        old: &NormalizedSbom,
        new: &NormalizedSbom,
        matches: &ComponentMatches,
    ) -> VulnerabilityChangeSet {
        let mut result = VulnerabilityChangeSet::new();

        // Compute component depths for both SBOMs
        let old_depths = compute_depths(old);
        let new_depths = compute_depths(new);

        // Every identifier each SBOM knows a vulnerability by, for the
        // SBOM-wide flags.
        let known_to_old = IdentifierIndex::of(
            old.components
                .values()
                .flat_map(|component| &component.vulnerabilities),
        );
        let known_to_new = IdentifierIndex::of(
            new.components
                .values()
                .flat_map(|component| &component.vulnerabilities),
        );

        // New component -> the old component it was paired with.
        let counterpart_of_new: HashMap<&CanonicalId, &CanonicalId> = matches
            .iter()
            .filter_map(|(old_id, new_id)| new_id.as_ref().map(|new_id| (new_id, old_id)))
            .collect();

        let mut vex_changes = Vec::new();
        for (new_id, component) in &new.components {
            if component.vulnerabilities.is_empty() {
                continue;
            }
            let depth = new_depths.get(new_id).copied();
            let counterpart = counterpart_of_new
                .get(new_id)
                .and_then(|old_id| old.components.get(*old_id));
            let counterpart_index =
                counterpart.map(|counterpart| IdentifierIndex::of(&counterpart.vulnerabilities));

            for vulnerability in distinct_by_id(&component.vulnerabilities) {
                let mut detail =
                    VulnerabilityDetail::from_ref_with_depth(vulnerability, component, depth);
                let before =
                    counterpart
                        .zip(counterpart_index.as_ref())
                        .and_then(|(counterpart, index)| {
                            index.find(vulnerability).map(|old| (old, counterpart))
                        });
                match before {
                    Some((old_vulnerability, counterpart)) => {
                        let old_state = vex_state(old_vulnerability, counterpart);
                        if old_state != detail.vex_state {
                            vex_changes.push(VexStatusChange {
                                vuln_id: detail.id.clone(),
                                component_name: detail.component_name.clone(),
                                old_state,
                                new_state: detail.vex_state.clone(),
                            });
                        }
                        result.persistent.push(detail);
                    }
                    None => {
                        detail.new_to_sbom = Some(!known_to_old.contains(vulnerability));
                        result.introduced.push(detail);
                    }
                }
            }
        }

        for (old_id, component) in &old.components {
            if component.vulnerabilities.is_empty() {
                continue;
            }
            let depth = old_depths.get(old_id).copied();
            let counterpart_index = matches
                .get(old_id)
                .and_then(Option::as_ref)
                .and_then(|new_id| new.components.get(new_id))
                .map(|counterpart| IdentifierIndex::of(&counterpart.vulnerabilities));

            for vulnerability in distinct_by_id(&component.vulnerabilities) {
                let still_there = counterpart_index
                    .as_ref()
                    .is_some_and(|index| index.contains(vulnerability));
                if still_there {
                    continue;
                }
                let mut detail =
                    VulnerabilityDetail::from_ref_with_depth(vulnerability, component, depth);
                detail.gone_from_sbom = Some(!known_to_new.contains(vulnerability));
                result.resolved.push(detail);
            }
        }
        result.vex_changes = vex_changes;

        // Sort by severity
        result.sort_by_severity();

        result
    }

    fn name(&self) -> &'static str {
        "VulnerabilityChangeComputer"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vulnerability_change_computer_default() {
        let computer = VulnerabilityChangeComputer;
        assert_eq!(computer.name(), "VulnerabilityChangeComputer");
    }

    #[test]
    fn test_empty_sboms() {
        let computer = VulnerabilityChangeComputer;
        let old = NormalizedSbom::default();
        let new = NormalizedSbom::default();
        let matches = ComponentMatches::new();

        let result = computer.compute(&old, &new, &matches);
        assert!(result.is_empty());
    }

    #[test]
    fn test_vex_state_change_detection() {
        use crate::model::{Component, VexState, VexStatus, VulnerabilityRef, VulnerabilitySource};

        let computer = VulnerabilityChangeComputer;

        // Build old SBOM with a vuln that has VexState::NotAffected
        let mut old_comp = Component::new("libfoo".to_string(), "pkg:npm/libfoo@1.0".to_string());
        let old_vuln = VulnerabilityRef::new("CVE-2023-1234".to_string(), VulnerabilitySource::Osv)
            .with_vex_status(VexStatus::new(VexState::NotAffected));
        old_comp.vulnerabilities.push(old_vuln);

        let mut old_sbom = NormalizedSbom::default();
        let old_id = old_comp.canonical_id.clone();
        old_sbom.components.insert(old_id.clone(), old_comp);

        // Build new SBOM with the same vuln but VexState::Affected
        let mut new_comp = Component::new("libfoo".to_string(), "pkg:npm/libfoo@1.0".to_string());
        let new_vuln = VulnerabilityRef::new("CVE-2023-1234".to_string(), VulnerabilitySource::Osv)
            .with_vex_status(VexStatus::new(VexState::Affected));
        new_comp.vulnerabilities.push(new_vuln);

        let mut new_sbom = NormalizedSbom::default();
        let new_id = new_comp.canonical_id.clone();
        new_sbom.components.insert(new_id.clone(), new_comp);

        // The diff paired the two components.
        let mut matches = ComponentMatches::new();
        matches.insert(old_id, Some(new_id));
        let result = computer.compute(&old_sbom, &new_sbom, &matches);

        // The vuln should appear as persistent (present in both SBOMs)
        assert_eq!(result.persistent.len(), 1);
        assert!(result.introduced.is_empty());
        assert!(result.resolved.is_empty());

        // A VEX state change should be detected
        assert_eq!(result.vex_changes.len(), 1);
        let change = &result.vex_changes[0];
        assert_eq!(change.vuln_id, "CVE-2023-1234");
        assert_eq!(change.component_name, "libfoo");
        assert_eq!(change.old_state, Some(VexState::NotAffected));
        assert_eq!(change.new_state, Some(VexState::Affected));
    }

    #[test]
    fn test_no_vex_change_when_states_equal() {
        use crate::model::{Component, VexState, VexStatus, VulnerabilityRef, VulnerabilitySource};

        let computer = VulnerabilityChangeComputer;

        // Both SBOMs have the same VEX state
        let mut old_comp = Component::new("libbar".to_string(), "pkg:npm/libbar@2.0".to_string());
        let old_vuln = VulnerabilityRef::new("CVE-2023-5678".to_string(), VulnerabilitySource::Nvd)
            .with_vex_status(VexStatus::new(VexState::Fixed));
        old_comp.vulnerabilities.push(old_vuln);

        let mut old_sbom = NormalizedSbom::default();
        let old_id = old_comp.canonical_id.clone();
        old_sbom.components.insert(old_id.clone(), old_comp);

        let mut new_comp = Component::new("libbar".to_string(), "pkg:npm/libbar@2.0".to_string());
        let new_vuln = VulnerabilityRef::new("CVE-2023-5678".to_string(), VulnerabilitySource::Nvd)
            .with_vex_status(VexStatus::new(VexState::Fixed));
        new_comp.vulnerabilities.push(new_vuln);

        let mut new_sbom = NormalizedSbom::default();
        let new_id = new_comp.canonical_id.clone();
        new_sbom.components.insert(new_id.clone(), new_comp);

        // The diff paired the two components.
        let mut matches = ComponentMatches::new();
        matches.insert(old_id, Some(new_id));
        let result = computer.compute(&old_sbom, &new_sbom, &matches);

        assert_eq!(result.persistent.len(), 1);
        // No VEX changes since both have the same state
        assert!(result.vex_changes.is_empty());
    }

    #[test]
    fn test_vex_state_change_from_none_to_some() {
        use crate::model::{Component, VexState, VexStatus, VulnerabilityRef, VulnerabilitySource};

        let computer = VulnerabilityChangeComputer;

        // Old SBOM: vuln without any VEX status
        let mut old_comp = Component::new("libqux".to_string(), "pkg:npm/libqux@1.0".to_string());
        let old_vuln =
            VulnerabilityRef::new("CVE-2024-0001".to_string(), VulnerabilitySource::Ghsa);
        old_comp.vulnerabilities.push(old_vuln);

        let mut old_sbom = NormalizedSbom::default();
        let old_id = old_comp.canonical_id.clone();
        old_sbom.components.insert(old_id.clone(), old_comp);

        // New SBOM: same vuln now has VEX status UnderInvestigation
        let mut new_comp = Component::new("libqux".to_string(), "pkg:npm/libqux@1.0".to_string());
        let new_vuln =
            VulnerabilityRef::new("CVE-2024-0001".to_string(), VulnerabilitySource::Ghsa)
                .with_vex_status(VexStatus::new(VexState::UnderInvestigation));
        new_comp.vulnerabilities.push(new_vuln);

        let mut new_sbom = NormalizedSbom::default();
        let new_id = new_comp.canonical_id.clone();
        new_sbom.components.insert(new_id.clone(), new_comp);

        // The diff paired the two components.
        let mut matches = ComponentMatches::new();
        matches.insert(old_id, Some(new_id));
        let result = computer.compute(&old_sbom, &new_sbom, &matches);

        assert_eq!(result.persistent.len(), 1);
        assert_eq!(result.vex_changes.len(), 1);
        let change = &result.vex_changes[0];
        assert_eq!(change.vuln_id, "CVE-2024-0001");
        assert_eq!(change.old_state, None);
        assert_eq!(change.new_state, Some(VexState::UnderInvestigation));
    }
}
