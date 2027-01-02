//! Tab views for the TUI.

mod components;
mod dependencies;
mod diff_compliance;
mod graph_changes;
pub mod licenses;
mod matrix;
mod multi_dashboard;
mod overlays;
mod quality;
mod sidebyside;
mod source;
mod summary;
mod timeline;
mod vulnerabilities;

pub use components::render_components;
pub(crate) use components::render_quick_filter_picker;
pub use dependencies::render_dependencies;
pub(crate) use dependencies::update_graph_cache;
pub use diff_compliance::{
    diff_compliance_violation_count, render_diff_compliance, resolve_selected_group_element,
};
pub(crate) use diff_compliance::{
    selected_diff_compliance_component, selected_diff_compliance_yank_text,
};
pub use graph_changes::render_graph_changes;
pub use licenses::render_licenses;
pub(crate) use matrix::extend_with_status_or_hints as matrix_status_tail;
pub(crate) use matrix::ordered_sbom_indices;
pub(crate) use matrix::render_multi_search_bar;
pub use matrix::{MatrixPanel, render_matrix};
pub(crate) use multi_dashboard::multi_dashboard_vertical_constraints;
pub(crate) use multi_dashboard::ordered_comparison_indices;
pub use multi_dashboard::{MultiDashboardPanel, render_multi_dashboard};
pub use overlays::{
    ThresholdTuningState, render_component_deep_dive, render_shortcuts_overlay,
    render_threshold_tuning, render_view_switcher,
};
pub use quality::render_quality;
pub use sidebyside::render_sidebyside;
pub(crate) use sidebyside::{build_aligned_rows, build_unified_entries};
pub use source::{prepare_source, render_source};
pub(crate) use summary::all_changes_line_count;
pub use summary::render_summary;
pub(crate) use timeline::filtered_evolution_entries;
pub(crate) use timeline::ordered_version_indices;
#[cfg(test)]
pub(crate) use timeline::resolve_version_diff;
pub(crate) use timeline::timeline_vertical_constraints;
pub use timeline::{TimelinePanel, render_timeline};
pub(crate) use vulnerabilities::build_grouped_render_items_for_diff;
#[cfg(test)]
pub(crate) use vulnerabilities::count_grouped_items;
pub use vulnerabilities::render_vulnerabilities;
