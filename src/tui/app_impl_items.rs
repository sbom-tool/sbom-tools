//! Item list building methods for App.

use super::app::App;
use super::app_states::{
    ChangeType, ComponentFilter, DiffVulnItem, DiffVulnStatus, VulnFilter, sort_component_changes,
};
use crate::diff::SlaStatus;

/// Check whether a vulnerability matches the active filter.
fn matches_vuln_filter(vuln: &crate::diff::VulnerabilityDetail, filter: VulnFilter) -> bool {
    match filter {
        VulnFilter::Critical => vuln.severity == "Critical",
        VulnFilter::High => vuln.severity == "High" || vuln.severity == "Critical",
        VulnFilter::Kev => vuln.is_kev,
        VulnFilter::Direct => vuln.component_depth == Some(1),
        VulnFilter::Transitive => vuln.component_depth.is_some_and(|d| d > 1),
        VulnFilter::VexActionable => vuln.is_vex_actionable(),
        _ => true,
    }
}

/// Determine which vulnerability categories (introduced, resolved, persistent)
/// should be included for a given filter.
const fn vuln_category_includes(filter: VulnFilter) -> (bool, bool, bool) {
    let introduced = matches!(
        filter,
        VulnFilter::All
            | VulnFilter::Introduced
            | VulnFilter::Critical
            | VulnFilter::High
            | VulnFilter::Kev
            | VulnFilter::Direct
            | VulnFilter::Transitive
            | VulnFilter::VexActionable
    );
    let resolved = matches!(
        filter,
        VulnFilter::All
            | VulnFilter::Resolved
            | VulnFilter::Critical
            | VulnFilter::High
            | VulnFilter::Kev
            | VulnFilter::Direct
            | VulnFilter::Transitive
            | VulnFilter::VexActionable
    );
    let persistent = matches!(
        filter,
        VulnFilter::All
            | VulnFilter::Critical
            | VulnFilter::High
            | VulnFilter::Kev
            | VulnFilter::Direct
            | VulnFilter::Transitive
            | VulnFilter::VexActionable
    );
    (introduced, resolved, persistent)
}

/// A row of the Vulnerabilities table when it is grouped by component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroupedVulnRow {
    /// A component's header row, by the component's name.
    Header(String),
    /// A vulnerability, by its index in the table's flat list.
    Item(usize),
}

/// The groups of the Vulnerabilities table when it is grouped by component,
/// in the order the table shows them: components in the order they first
/// appear in `items`, sorted by their worst severity. A group is the
/// component's name and the indices of its vulnerabilities in `items`.
///
/// The one walk of that table: its rows, how many there are, and the row
/// under the cursor are all read from this.
pub(crate) fn vulnerability_groups<'a>(
    items: &'a [DiffVulnItem<'_>],
) -> Vec<(&'a str, Vec<usize>)> {
    use crate::tui::shared::vulnerabilities::severity_rank;

    let mut groups: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut group_of: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        let name = item.vuln.component_name.as_str();
        if let Some(&group) = group_of.get(name) {
            groups[group].1.push(idx);
        } else {
            group_of.insert(name, groups.len());
            groups.push((name, vec![idx]));
        }
    }
    groups.sort_by_key(|(_, members)| {
        members
            .iter()
            .filter_map(|&i| items.get(i))
            .map(|item| severity_rank(&item.vuln.severity))
            .min()
            .unwrap_or(99)
    });
    groups
}

/// The row at `selected` in the grouped Vulnerabilities table: each group's
/// header (see [`vulnerability_groups`]) followed by its vulnerabilities
/// when the group is expanded. For everything that resolves a cursor
/// position (enter, navigation to the component, copy).
pub(crate) fn grouped_vulnerability_row(
    items: &[DiffVulnItem<'_>],
    is_expanded: impl Fn(&str) -> bool,
    selected: usize,
) -> Option<GroupedVulnRow> {
    let groups = vulnerability_groups(items);

    let mut pos = 0;
    for (name, members) in &groups {
        if pos == selected {
            return Some(GroupedVulnRow::Header((*name).to_string()));
        }
        pos += 1;
        if is_expanded(name) {
            if let Some(&idx) = members.get(selected - pos) {
                return Some(GroupedVulnRow::Item(idx));
            }
            pos += members.len();
        }
    }
    None
}

impl App {
    /// Find component index in diff mode using the same ordering as the components view
    pub(super) fn find_component_index_all(
        &self,
        name: &str,
        change_type: Option<ChangeType>,
        version: Option<&str>,
    ) -> Option<usize> {
        let name_lower = name.to_lowercase();
        let version_lower = version.map(str::to_lowercase);

        self.diff_component_items(ComponentFilter::All)
            .iter()
            .position(|comp| {
                let matches_type = change_type.is_none_or(|t| match t {
                    ChangeType::Added => comp.change_type == crate::diff::ChangeType::Added,
                    ChangeType::Removed => comp.change_type == crate::diff::ChangeType::Removed,
                    ChangeType::Modified => comp.change_type == crate::diff::ChangeType::Modified,
                    ChangeType::Unchanged => comp.change_type == crate::diff::ChangeType::Unchanged,
                });
                let matches_name = comp.name.to_lowercase() == name_lower;
                let matches_version = version_lower.as_ref().is_none_or(|v| {
                    comp.new_version.as_deref().map(str::to_lowercase) == Some(v.clone())
                        || comp.old_version.as_deref().map(str::to_lowercase) == Some(v.clone())
                });

                matches_type && matches_name && matches_version
            })
    }

    /// Build diff-mode components list in the same order as the table.
    #[must_use]
    pub fn diff_component_items(
        &self,
        filter: ComponentFilter,
    ) -> Vec<&crate::diff::ComponentChange> {
        let Some(diff) = self.data.diff_result.as_ref() else {
            return Vec::new();
        };

        let mut items = Vec::new();
        // EOL filters are view-only; in diff mode they show all
        let effective = if filter.is_view_filter() && filter != ComponentFilter::All {
            ComponentFilter::All
        } else {
            filter
        };
        if effective == ComponentFilter::All || effective == ComponentFilter::Added {
            items.extend(diff.components.added.iter());
        }
        if effective == ComponentFilter::All || effective == ComponentFilter::Removed {
            items.extend(diff.components.removed.iter());
        }
        if effective == ComponentFilter::All || effective == ComponentFilter::Modified {
            items.extend(diff.components.modified.iter());
        }

        sort_component_changes(&mut items, self.components_state().sort_by);
        items
    }

    /// Count diff-mode components matching the filter (without building full list).
    /// More efficient than `diff_component_items().len()` for just getting a count.
    #[must_use]
    pub fn diff_component_count(&self, filter: ComponentFilter) -> usize {
        let Some(diff) = self.data.diff_result.as_ref() else {
            return 0;
        };

        match filter {
            ComponentFilter::All | ComponentFilter::EolOnly | ComponentFilter::EolRisk => {
                diff.components.added.len()
                    + diff.components.removed.len()
                    + diff.components.modified.len()
            }
            ComponentFilter::Added => diff.components.added.len(),
            ComponentFilter::Removed => diff.components.removed.len(),
            ComponentFilter::Modified => diff.components.modified.len(),
        }
    }

    /// The Vulnerabilities table's rows without mutable access: from the
    /// row cache when it was built for the current filter and sort, else
    /// built here. For readers that only hold `&App` (the footer's copy
    /// hint is drawn from one).
    #[must_use]
    pub(crate) fn vulnerability_rows(&self) -> Vec<DiffVulnItem<'_>> {
        let state = self.vulnerabilities_state();
        if state.cached_key == Some((state.filter, state.sort_by))
            && !state.cached_indices.is_empty()
        {
            self.diff_vulnerability_items_from_cache()
        } else {
            self.diff_vulnerability_items()
        }
    }

    /// Build diff-mode vulnerabilities list in the same order as the table.
    #[must_use]
    pub fn diff_vulnerability_items(&self) -> Vec<DiffVulnItem<'_>> {
        let Some(diff) = self.data.diff_result.as_ref() else {
            return Vec::new();
        };
        let filter = self.vulnerabilities_state().filter;
        let sort = &self.vulnerabilities_state().sort_by;
        let mut all_vulns: Vec<DiffVulnItem<'_>> = Vec::new();

        let (include_introduced, include_resolved, include_persistent) =
            vuln_category_includes(filter);

        if include_introduced {
            for vuln in &diff.vulnerabilities.introduced {
                if !matches_vuln_filter(vuln, filter) {
                    continue;
                }
                all_vulns.push(DiffVulnItem {
                    status: DiffVulnStatus::Introduced,
                    vuln,
                });
            }
        }

        if include_resolved {
            for vuln in &diff.vulnerabilities.resolved {
                if !matches_vuln_filter(vuln, filter) {
                    continue;
                }
                all_vulns.push(DiffVulnItem {
                    status: DiffVulnStatus::Resolved,
                    vuln,
                });
            }
        }

        if include_persistent {
            for vuln in &diff.vulnerabilities.persistent {
                if !matches_vuln_filter(vuln, filter) {
                    continue;
                }
                all_vulns.push(DiffVulnItem {
                    status: DiffVulnStatus::Persistent,
                    vuln,
                });
            }
        }

        // Apply the composable advanced filter on top of the primary filter.
        let advanced = &self.vulnerabilities_state().advanced_filter;
        if !advanced.is_empty() {
            all_vulns.retain(|item| advanced.matches(item));
        }

        // Get blast radius data for FixUrgency sorting
        let reverse_graph = &self.dependencies_state().cached_reverse_graph;

        match sort {
            super::app_states::VulnSort::Severity => {
                all_vulns.sort_by(|a, b| {
                    let sev_order = |s: &str| match s {
                        "Critical" => 0,
                        "High" => 1,
                        "Medium" => 2,
                        "Low" => 3,
                        _ => 4,
                    };
                    sev_order(&a.vuln.severity).cmp(&sev_order(&b.vuln.severity))
                });
            }
            super::app_states::VulnSort::Id => {
                all_vulns.sort_by(|a, b| a.vuln.id.cmp(&b.vuln.id));
            }
            super::app_states::VulnSort::Component => {
                all_vulns.sort_by(|a, b| a.vuln.component_name.cmp(&b.vuln.component_name));
            }
            super::app_states::VulnSort::FixUrgency => {
                // Sort by fix urgency (severity × blast radius)
                all_vulns.sort_by(|a, b| {
                    let urgency_a = calculate_vuln_urgency(a.vuln, reverse_graph);
                    let urgency_b = calculate_vuln_urgency(b.vuln, reverse_graph);
                    urgency_b.cmp(&urgency_a) // Higher urgency first
                });
            }
            super::app_states::VulnSort::CvssScore => {
                // Sort by CVSS score (highest first)
                all_vulns.sort_by(|a, b| {
                    let score_a = a.vuln.cvss_score.unwrap_or(0.0);
                    let score_b = b.vuln.cvss_score.unwrap_or(0.0);
                    score_b
                        .partial_cmp(&score_a)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            super::app_states::VulnSort::SlaUrgency => {
                // Sort by SLA urgency (most overdue first)
                all_vulns.sort_by(|a, b| {
                    let sla_a = sla_sort_key(a.vuln, &self.sla_policy);
                    let sla_b = sla_sort_key(b.vuln, &self.sla_policy);
                    sla_a.cmp(&sla_b)
                });
            }
        }

        all_vulns
    }

    /// Ensure the vulnerability cache is populated for the current filter+sort.
    ///
    /// Call this before `diff_vulnerability_items_from_cache()` to guarantee
    /// the cache is warm.
    pub fn ensure_vulnerability_cache(&mut self) {
        let current_key = (
            self.vulnerabilities_state().filter,
            self.vulnerabilities_state().sort_by,
        );

        if self.vulnerabilities_state().cached_key == Some(current_key)
            && !self.vulnerabilities_state().cached_indices.is_empty()
        {
            return; // Cache is warm
        }

        // Cache miss: compute full list, extract stable indices, then drop items
        let items = self.diff_vulnerability_items();
        let indices: Vec<(DiffVulnStatus, usize)> =
            self.data
                .diff_result
                .as_ref()
                .map_or_else(Vec::new, |diff| {
                    items
                        .iter()
                        .filter_map(|item| {
                            let list = match item.status {
                                DiffVulnStatus::Introduced => &diff.vulnerabilities.introduced,
                                DiffVulnStatus::Resolved => &diff.vulnerabilities.resolved,
                                DiffVulnStatus::Persistent => &diff.vulnerabilities.persistent,
                            };
                            // Find the index by pointer identity
                            let ptr = item.vuln as *const crate::diff::VulnerabilityDetail;
                            list.iter()
                                .position(|v| std::ptr::eq(v, ptr))
                                .map(|idx| (item.status, idx))
                        })
                        .collect()
                });
        drop(items);

        self.vulnerabilities_state_mut().cached_key = Some(current_key);
        self.vulnerabilities_state_mut().cached_indices = indices;
    }

    /// Reconstruct vulnerability items from the cache (cheap pointer lookups).
    ///
    /// Panics if the cache has not been populated. Call `ensure_vulnerability_cache()`
    /// first.
    #[must_use]
    pub fn diff_vulnerability_items_from_cache(&self) -> Vec<DiffVulnItem<'_>> {
        let Some(diff) = self.data.diff_result.as_ref() else {
            return Vec::new();
        };
        self.vulnerabilities_state()
            .cached_indices
            .iter()
            .filter_map(|(status, idx)| {
                let vuln = match status {
                    DiffVulnStatus::Introduced => diff.vulnerabilities.introduced.get(*idx),
                    DiffVulnStatus::Resolved => diff.vulnerabilities.resolved.get(*idx),
                    DiffVulnStatus::Persistent => diff.vulnerabilities.persistent.get(*idx),
                }?;
                Some(DiffVulnItem {
                    status: *status,
                    vuln,
                })
            })
            .collect()
    }

    /// Count diff-mode vulnerabilities matching the current filter (without building full list).
    /// More efficient than `diff_vulnerability_items().len()` for just getting a count.
    ///
    /// Falls back to the full list when the advanced composable filter is active,
    /// since it needs `DiffVulnItem` references to check multi-criteria.
    #[must_use]
    pub fn diff_vulnerability_count(&self) -> usize {
        // When the advanced filter is active, delegate to the full list builder
        // since VulnFilterSpec::matches needs DiffVulnItem references.
        if !self.vulnerabilities_state().advanced_filter.is_empty() {
            return self.diff_vulnerability_items().len();
        }

        let Some(diff) = self.data.diff_result.as_ref() else {
            return 0;
        };
        let filter = self.vulnerabilities_state().filter;

        let (include_introduced, include_resolved, include_persistent) =
            vuln_category_includes(filter);

        let mut count = 0;
        if include_introduced {
            count += diff
                .vulnerabilities
                .introduced
                .iter()
                .filter(|v| matches_vuln_filter(v, filter))
                .count();
        }
        if include_resolved {
            count += diff
                .vulnerabilities
                .resolved
                .iter()
                .filter(|v| matches_vuln_filter(v, filter))
                .count();
        }
        if include_persistent {
            count += diff
                .vulnerabilities
                .persistent
                .iter()
                .filter(|v| matches_vuln_filter(v, filter))
                .count();
        }
        count
    }

    /// Find a vulnerability index based on the current filter/sort settings
    pub(super) fn find_vulnerability_index(&self, id: &str) -> Option<usize> {
        self.diff_vulnerability_items()
            .iter()
            .position(|item| item.vuln.id == id)
    }

    // ========================================================================
    // Index access methods for O(1) lookups
    // ========================================================================

    /// Get the sort key for a component in the new SBOM (diff mode).
    ///
    /// Returns pre-computed lowercase strings to avoid repeated allocations during sorting.
    #[must_use]
    pub fn get_new_sbom_sort_key(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Option<&crate::model::ComponentSortKey> {
        self.data
            .new_sbom_index
            .as_ref()
            .and_then(|idx| idx.sort_key(id))
    }

    /// Get the sort key for a component in the old SBOM (diff mode).
    #[must_use]
    pub fn get_old_sbom_sort_key(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Option<&crate::model::ComponentSortKey> {
        self.data
            .old_sbom_index
            .as_ref()
            .and_then(|idx| idx.sort_key(id))
    }

    /// Get the sort key for a component in the single SBOM (view mode).
    #[must_use]
    pub fn get_sbom_sort_key(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Option<&crate::model::ComponentSortKey> {
        self.data
            .sbom_index
            .as_ref()
            .and_then(|idx| idx.sort_key(id))
    }

    /// Get dependencies of a component using the cached index (O(k) instead of O(edges)).
    #[must_use]
    pub fn get_dependencies_indexed(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Vec<&crate::model::DependencyEdge> {
        if let (Some(sbom), Some(idx)) = (&self.data.new_sbom, &self.data.new_sbom_index) {
            idx.dependencies_of(id, &sbom.edges)
        } else if let (Some(sbom), Some(idx)) = (&self.data.sbom, &self.data.sbom_index) {
            idx.dependencies_of(id, &sbom.edges)
        } else {
            Vec::new()
        }
    }

    /// Get dependents of a component using the cached index (O(k) instead of O(edges)).
    #[must_use]
    pub fn get_dependents_indexed(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Vec<&crate::model::DependencyEdge> {
        if let (Some(sbom), Some(idx)) = (&self.data.new_sbom, &self.data.new_sbom_index) {
            idx.dependents_of(id, &sbom.edges)
        } else if let (Some(sbom), Some(idx)) = (&self.data.sbom, &self.data.sbom_index) {
            idx.dependents_of(id, &sbom.edges)
        } else {
            Vec::new()
        }
    }
}

/// Calculate fix urgency for a vulnerability based on severity and blast radius
fn calculate_vuln_urgency(
    vuln: &crate::diff::VulnerabilityDetail,
    reverse_graph: &std::collections::HashMap<String, Vec<String>>,
) -> u8 {
    use crate::tui::security::{calculate_fix_urgency, severity_to_rank};

    let severity_rank = severity_to_rank(&vuln.severity);
    let cvss_score = vuln.cvss_score.unwrap_or(0.0);

    // Calculate blast radius for affected component
    let mut blast_radius = 0usize;
    if let Some(direct_deps) = reverse_graph.get(&vuln.component_name) {
        blast_radius = direct_deps.len();
        // Add transitive count (simplified - just use direct for performance)
        for dep in direct_deps {
            if let Some(transitive) = reverse_graph.get(dep) {
                blast_radius += transitive.len();
            }
        }
    }

    calculate_fix_urgency(severity_rank, blast_radius, cvss_score)
}

/// Calculate SLA sort key for a vulnerability (lower = more urgent)
fn sla_sort_key(vuln: &crate::diff::VulnerabilityDetail, policy: &crate::diff::SlaPolicy) -> i64 {
    match vuln.sla_status(policy) {
        SlaStatus::Overdue(days) => -(days + crate::tui::constants::SLA_OVERDUE_SORT_OFFSET), // Most urgent (very negative)
        SlaStatus::DueSoon(days) | SlaStatus::OnTrack(days) => days,
        SlaStatus::NoDueDate => i64::MAX,
    }
}
