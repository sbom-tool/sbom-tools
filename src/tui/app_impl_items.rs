//! Item list building methods for App.

use super::app::App;
use super::app_states::{
    ChangeType, ComponentFilter, ComponentSort, DiffComponentBucket, DiffVulnItem, DiffVulnStatus,
    VulnFilter, sort_component_changes,
};
use crate::diff::{ComponentChange, DiffResult, SlaStatus};
use crate::model::{CanonicalId, Component, EolStatus, NormalizedSbom};
use crate::tui::security::{
    LicenseRisk, SecurityAnalysisCache, VersionChange, detect_version_downgrade,
};
use crate::tui::viewmodel::{LicenseCategory, RiskLevel, SecurityFilterCriteria};

/// Look up the full component record for a diff entry in `new_sbom` (falling
/// back to `old_sbom` for removed components).
fn resolve_diff_component<'a>(
    comp: &ComponentChange,
    old_sbom: Option<&'a NormalizedSbom>,
    new_sbom: Option<&'a NormalizedSbom>,
) -> Option<&'a Component> {
    let cid = CanonicalId::from_format_id(&comp.id);
    let lookup = |sbom: &'a NormalizedSbom| {
        sbom.components
            .get(&cid)
            .or_else(|| {
                sbom.components
                    .values()
                    .find(|c| c.canonical_id.value() == comp.id)
            })
            .or_else(|| sbom.components.values().find(|c| c.name == comp.name))
    };
    match comp.change_type {
        crate::diff::ChangeType::Removed => old_sbom
            .and_then(lookup)
            .or_else(|| new_sbom.and_then(lookup)),
        _ => new_sbom
            .and_then(lookup)
            .or_else(|| old_sbom.and_then(lookup)),
    }
}

fn component_eol_status(
    comp: &ComponentChange,
    old_sbom: Option<&NormalizedSbom>,
    new_sbom: Option<&NormalizedSbom>,
) -> Option<EolStatus> {
    resolve_diff_component(comp, old_sbom, new_sbom)
        .and_then(|c| c.eol.as_ref())
        .map(|e| e.status)
}

fn is_direct_dep_in_sbom(sbom: &NormalizedSbom, comp: &Component) -> bool {
    if let Some(ref primary) = sbom.primary_component_id {
        if &comp.canonical_id == primary {
            return true;
        }
        return sbom
            .edges
            .iter()
            .any(|e| &e.from == primary && e.to == comp.canonical_id);
    }
    // Without a declared primary root, treat components with no incoming edges as direct.
    !sbom.edges.iter().any(|e| e.to == comp.canonical_id)
}

fn license_matches_category(expr: &str, category: LicenseCategory) -> bool {
    match category {
        LicenseCategory::Permissive => LicenseRisk::from_license(expr) == LicenseRisk::Low,
        LicenseCategory::WeakCopyleft => LicenseRisk::from_license(expr) == LicenseRisk::Medium,
        LicenseCategory::Copyleft => {
            let lower = expr.to_lowercase();
            (lower.contains("gpl") || lower.contains("agpl")) && !lower.contains("lgpl")
        }
        LicenseCategory::Proprietary => {
            let lower = expr.to_lowercase();
            lower.contains("proprietary") || lower.contains("commercial")
        }
        LicenseCategory::Unknown => {
            let lower = expr.to_lowercase();
            lower.is_empty() || lower.contains("unknown") || lower == "noassertion"
        }
    }
}

fn matches_security_criteria(
    comp: &ComponentChange,
    diff: &DiffResult,
    old_sbom: Option<&NormalizedSbom>,
    new_sbom: Option<&NormalizedSbom>,
    security_cache: &SecurityAnalysisCache,
    criteria: &SecurityFilterCriteria,
) -> bool {
    if criteria.is_empty() {
        return true;
    }

    let full_comp = resolve_diff_component(comp, old_sbom, new_sbom);

    // Collect vulnerabilities associated with this component across diff + SBOM record.
    let diff_vulns = diff
        .vulnerabilities
        .introduced
        .iter()
        .chain(diff.vulnerabilities.persistent.iter())
        .filter(|v| v.component_id == comp.id || v.component_name == comp.name);

    let has_any_vuln = || {
        diff_vulns.clone().next().is_some()
            || full_comp.is_some_and(|c| !c.vulnerabilities.is_empty())
    };

    if criteria.has_vulns == Some(true) && !has_any_vuln() {
        return false;
    }

    if let Some(min_count) = criteria.min_vuln_count {
        let count = diff_vulns
            .clone()
            .count()
            .max(full_comp.map_or(0, |c| c.vulnerabilities.len()));
        if count < min_count {
            return false;
        }
    }

    if let Some(ref sev) = criteria.vuln_severity {
        let matches_diff = diff_vulns
            .clone()
            .any(|v| v.severity.eq_ignore_ascii_case(sev));
        let matches_sbom = full_comp.is_some_and(|c| {
            c.vulnerabilities.iter().any(|v| {
                v.severity
                    .as_ref()
                    .is_some_and(|s| s.to_string().eq_ignore_ascii_case(sev))
            })
        });
        if !matches_diff && !matches_sbom {
            return false;
        }
    }

    if criteria.has_kev == Some(true) {
        let diff_kev = diff_vulns.clone().any(|v| v.is_kev);
        let sbom_kev = full_comp.is_some_and(|c| c.vulnerabilities.iter().any(|v| v.is_kev));
        if !diff_kev && !sbom_kev {
            return false;
        }
    }

    if let Some(min_risk) = criteria.min_risk {
        let has_crit_or_high = diff_vulns.clone().any(|v| {
            v.severity.eq_ignore_ascii_case("critical")
                || (min_risk <= RiskLevel::High && v.severity.eq_ignore_ascii_case("high"))
        }) || full_comp.is_some_and(|c| {
            c.vulnerabilities.iter().any(|v| {
                v.severity.as_ref().is_some_and(|s| {
                    let s = s.to_string();
                    s.eq_ignore_ascii_case("critical")
                        || (min_risk <= RiskLevel::High && s.eq_ignore_ascii_case("high"))
                })
            })
        });
        let has_downgrade = comp
            .old_version
            .as_deref()
            .zip(comp.new_version.as_deref())
            .is_some_and(|(old_v, new_v)| {
                matches!(
                    detect_version_downgrade(old_v, new_v),
                    VersionChange::Downgrade
                )
            })
            || comp
                .field_changes
                .iter()
                .any(|fc| fc.field == "crypto_downgrade");
        let is_eol = matches!(
            full_comp.and_then(|c| c.eol.as_ref()).map(|e| e.status),
            Some(EolStatus::EndOfLife)
        );
        if !has_crit_or_high && !has_downgrade && !is_eol {
            return false;
        }
    }

    if let Some(lic_cat) = criteria.license_type {
        let matches = full_comp.is_some_and(|c| {
            if c.licenses.declared.is_empty() && c.licenses.concluded.is_none() {
                lic_cat == LicenseCategory::Unknown
            } else {
                c.licenses
                    .declared
                    .iter()
                    .chain(c.licenses.concluded.iter())
                    .any(|l| license_matches_category(&l.expression, lic_cat))
            }
        });
        if !matches {
            return false;
        }
    }

    if criteria.is_flagged == Some(true) && !security_cache.is_flagged(&comp.name) {
        return false;
    }

    if criteria.max_age_months.is_some() {
        let is_stale = matches!(
            full_comp.and_then(|c| c.eol.as_ref()).map(|e| e.status),
            Some(EolStatus::EndOfLife | EolStatus::ApproachingEol | EolStatus::SecurityOnly)
        );
        if !is_stale {
            return false;
        }
    }

    if criteria.direct_deps_only == Some(true) {
        let direct = match comp.change_type {
            crate::diff::ChangeType::Removed => old_sbom
                .zip(full_comp)
                .is_some_and(|(sbom, c)| is_direct_dep_in_sbom(sbom, c)),
            _ => new_sbom
                .zip(full_comp)
                .is_some_and(|(sbom, c)| is_direct_dep_in_sbom(sbom, c)),
        };
        if !direct {
            return false;
        }
    }

    if let Some(ref q) = criteria.text_query {
        let ql = q.to_lowercase();
        let name_hit = comp.name.to_lowercase().contains(&ql);
        let purl_hit = full_comp
            .and_then(|c| c.identifiers.purl.as_deref())
            .is_some_and(|p| p.to_lowercase().contains(&ql));
        if !name_hit && !purl_hit {
            return false;
        }
    }

    true
}

/// Shared single source of truth for Diff Components filtering + sorting,
/// used by both `App` and `RenderContext`.
#[must_use]
pub(crate) fn filter_diff_component_items<'a>(
    diff: &'a DiffResult,
    old_sbom: Option<&NormalizedSbom>,
    new_sbom: Option<&NormalizedSbom>,
    security_cache: &SecurityAnalysisCache,
    filter: ComponentFilter,
    criteria: &SecurityFilterCriteria,
    sort_by: ComponentSort,
) -> Vec<&'a ComponentChange> {
    let mut items = Vec::new();
    match filter {
        ComponentFilter::All | ComponentFilter::EolOnly | ComponentFilter::EolRisk => {
            items.extend(diff.components.added.iter());
            items.extend(diff.components.removed.iter());
            items.extend(diff.components.modified.iter());
        }
        ComponentFilter::Added => items.extend(diff.components.added.iter()),
        ComponentFilter::Removed => items.extend(diff.components.removed.iter()),
        ComponentFilter::Modified => items.extend(diff.components.modified.iter()),
    }

    if matches!(filter, ComponentFilter::EolOnly | ComponentFilter::EolRisk) {
        items.retain(
            |comp| match component_eol_status(comp, old_sbom, new_sbom) {
                Some(EolStatus::EndOfLife) => true,
                Some(EolStatus::ApproachingEol) => filter == ComponentFilter::EolRisk,
                _ => false,
            },
        );
    }

    if !criteria.is_empty() {
        items.retain(|comp| {
            matches_security_criteria(comp, diff, old_sbom, new_sbom, security_cache, criteria)
        });
    }

    sort_component_changes(&mut items, sort_by);
    items
}

/// Filter and sort diff-mode components into stable `(bucket, index)` tuples
/// so `ComponentsState` can cache the sorted order across frames without
/// re-allocating lowercase sort keys or re-running security filters every tick.
pub(crate) fn filter_diff_component_indices(
    diff: &DiffResult,
    old_sbom: Option<&NormalizedSbom>,
    new_sbom: Option<&NormalizedSbom>,
    security_cache: &SecurityAnalysisCache,
    filter: ComponentFilter,
    criteria: &SecurityFilterCriteria,
    sort_by: ComponentSort,
) -> Vec<(DiffComponentBucket, usize)> {
    let mut entries: Vec<(DiffComponentBucket, usize, &ComponentChange)> = Vec::new();
    match filter {
        ComponentFilter::All | ComponentFilter::EolOnly | ComponentFilter::EolRisk => {
            entries.extend(
                diff.components
                    .added
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (DiffComponentBucket::Added, i, c)),
            );
            entries.extend(
                diff.components
                    .removed
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (DiffComponentBucket::Removed, i, c)),
            );
            entries.extend(
                diff.components
                    .modified
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (DiffComponentBucket::Modified, i, c)),
            );
        }
        ComponentFilter::Added => entries.extend(
            diff.components
                .added
                .iter()
                .enumerate()
                .map(|(i, c)| (DiffComponentBucket::Added, i, c)),
        ),
        ComponentFilter::Removed => entries.extend(
            diff.components
                .removed
                .iter()
                .enumerate()
                .map(|(i, c)| (DiffComponentBucket::Removed, i, c)),
        ),
        ComponentFilter::Modified => entries.extend(
            diff.components
                .modified
                .iter()
                .enumerate()
                .map(|(i, c)| (DiffComponentBucket::Modified, i, c)),
        ),
    }

    if matches!(filter, ComponentFilter::EolOnly | ComponentFilter::EolRisk) {
        entries.retain(
            |(_, _, comp)| match component_eol_status(comp, old_sbom, new_sbom) {
                Some(EolStatus::EndOfLife) => true,
                Some(EolStatus::ApproachingEol) => filter == ComponentFilter::EolRisk,
                _ => false,
            },
        );
    }

    if !criteria.is_empty() {
        entries.retain(|(_, _, comp)| {
            matches_security_criteria(comp, diff, old_sbom, new_sbom, security_cache, criteria)
        });
    }

    // Match `sort_component_changes` ordering identically.
    match sort_by {
        ComponentSort::MatchScore => {
            let score = |c: &ComponentChange| c.match_info.as_ref().map_or(2.0_f64, |m| m.score);
            entries.sort_by(|(_, _, a), (_, _, b)| {
                score(a).total_cmp(&score(b)).then_with(|| {
                    (a.name.to_lowercase(), a.id.to_lowercase())
                        .cmp(&(b.name.to_lowercase(), b.id.to_lowercase()))
                })
            });
        }
        ComponentSort::Name => {
            entries.sort_by_cached_key(|(_, _, comp)| {
                (
                    comp.name.to_lowercase(),
                    comp.new_version
                        .as_deref()
                        .or(comp.old_version.as_deref())
                        .unwrap_or("")
                        .to_lowercase(),
                    comp.id.to_lowercase(),
                )
            });
        }
        ComponentSort::Version => {
            entries.sort_by_cached_key(|(_, _, comp)| {
                (
                    comp.new_version
                        .as_deref()
                        .or(comp.old_version.as_deref())
                        .unwrap_or("")
                        .to_lowercase(),
                    comp.name.to_lowercase(),
                    comp.id.to_lowercase(),
                )
            });
        }
        ComponentSort::Ecosystem => {
            entries.sort_by_cached_key(|(_, _, comp)| {
                (
                    comp.ecosystem.as_deref().unwrap_or("").to_lowercase(),
                    comp.name.to_lowercase(),
                    comp.id.to_lowercase(),
                )
            });
        }
    }

    entries.into_iter().map(|(b, i, _)| (b, i)).collect()
}

/// Reconstruct `&ComponentChange` references from cached `(bucket, index)` tuples.
pub(crate) fn resolve_cached_component_items<'a>(
    diff: &'a DiffResult,
    indices: &[(DiffComponentBucket, usize)],
) -> Vec<&'a ComponentChange> {
    indices
        .iter()
        .filter_map(|&(bucket, idx)| match bucket {
            DiffComponentBucket::Added => diff.components.added.get(idx),
            DiffComponentBucket::Removed => diff.components.removed.get(idx),
            DiffComponentBucket::Modified => diff.components.modified.get(idx),
        })
        .collect()
}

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

        let empty_criteria = SecurityFilterCriteria::default();
        let diff = self.data.diff_result.as_ref()?;
        filter_diff_component_items(
            diff,
            self.data.old_sbom.as_ref(),
            self.data.new_sbom.as_ref(),
            &self.security_cache,
            ComponentFilter::All,
            &empty_criteria,
            self.components_state().sort_by,
        )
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

    /// Ensure the diff component index cache is up to date for the current
    /// `(filter, sort_by, security_filter.criteria)`.
    pub(crate) fn ensure_component_cache(&mut self) {
        let current_key = (
            self.components_state().filter,
            self.components_state().sort_by,
            self.components_state().security_filter.criteria.clone(),
        );
        if self.components_state().cached_diff_key.as_ref() == Some(&current_key) {
            return;
        }
        let indices = self
            .data
            .diff_result
            .as_ref()
            .map_or_else(Vec::new, |diff| {
                filter_diff_component_indices(
                    diff,
                    self.data.old_sbom.as_ref(),
                    self.data.new_sbom.as_ref(),
                    &self.security_cache,
                    current_key.0,
                    &current_key.2,
                    current_key.1,
                )
            });
        let st = self.components_state_mut();
        st.cached_diff_indices = indices;
        st.cached_diff_key = Some(current_key);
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
        let state = self.components_state();
        if let Some((cached_filter, cached_sort, ref cached_criteria)) = state.cached_diff_key
            && cached_filter == filter
            && cached_sort == state.sort_by
            && cached_criteria == &state.security_filter.criteria
        {
            return resolve_cached_component_items(diff, &state.cached_diff_indices);
        }
        filter_diff_component_items(
            diff,
            self.data.old_sbom.as_ref(),
            self.data.new_sbom.as_ref(),
            &self.security_cache,
            filter,
            &state.security_filter.criteria,
            state.sort_by,
        )
    }

    /// Count diff-mode components matching the active filter + quick filters.
    #[must_use]
    pub fn diff_component_count(&self, filter: ComponentFilter) -> usize {
        let Some(diff) = self.data.diff_result.as_ref() else {
            return 0;
        };
        if self.components_state().security_filter.criteria.is_empty()
            && !matches!(filter, ComponentFilter::EolOnly | ComponentFilter::EolRisk)
        {
            return match filter {
                ComponentFilter::All => {
                    diff.components.added.len()
                        + diff.components.removed.len()
                        + diff.components.modified.len()
                }
                ComponentFilter::Added => diff.components.added.len(),
                ComponentFilter::Removed => diff.components.removed.len(),
                ComponentFilter::Modified => diff.components.modified.len(),
                ComponentFilter::EolOnly | ComponentFilter::EolRisk => unreachable!(),
            };
        }
        self.diff_component_items(filter).len()
    }

    /// The Vulnerabilities table's rows without mutable access: from the
    /// row cache when it was built for the current filter and sort, else
    /// built here. For readers that only hold `&App` (the footer's copy
    /// hint is drawn from one).
    #[must_use]
    pub(crate) fn vulnerability_rows(&self) -> Vec<DiffVulnItem<'_>> {
        let state = self.vulnerabilities_state();
        if state.cached_key.as_ref()
            == Some(&(state.filter, state.sort_by, state.advanced_filter.clone()))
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
            self.vulnerabilities_state().advanced_filter.clone(),
        );

        if self.vulnerabilities_state().cached_key.as_ref() == Some(&current_key) {
            return; // Cache is warm (including validly empty filtered lists)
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

    /// Get dependencies of a component using the cached index (O(k) instead of O(edges)).
    #[must_use]
    pub fn get_dependencies_indexed(
        &self,
        id: &crate::model::CanonicalId,
    ) -> Vec<&crate::model::DependencyEdge> {
        if let (Some(sbom), Some(idx)) = (&self.data.new_sbom, &self.data.new_sbom_index) {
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
