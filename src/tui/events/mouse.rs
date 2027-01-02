//! Mouse event handlers.

use crate::tui::{App, AppMode};
use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};

pub fn handle_mouse_event(app: &mut App, mouse: MouseEvent) {
    // Ignore mouse input while the terminal-too-small screen is displayed.
    if app
        .last_frame_area
        .is_some_and(|a| crate::tui::widgets::check_terminal_size(a.width, a.height).is_err())
    {
        return;
    }

    // Clear status message on any mouse action
    app.clear_status_message();

    // The multi-comparison modes have their own layouts; the tabbed logic
    // below assumes the Diff chrome and mis-routed y<=2 clicks into
    // select_tab.
    match app.mode {
        AppMode::MultiDiff => {
            handle_multi_diff_mouse(app, mouse);
            return;
        }
        AppMode::Timeline => {
            handle_timeline_mouse(app, mouse);
            return;
        }
        AppMode::Matrix => {
            handle_matrix_mouse(app, mouse);
            return;
        }
        AppMode::Diff => {}
    }

    match mouse.kind {
        MouseEventKind::ScrollUp => {
            handle_diff_scroll(app, mouse.column, true);
        }
        MouseEventKind::ScrollDown => {
            handle_diff_scroll(app, mouse.column, false);
        }
        MouseEventKind::Down(MouseButton::Left) => {
            // Ignore clicks while the terminal-too-small screen is displayed.
            if app.last_frame_area.is_some_and(|a| {
                crate::tui::widgets::check_terminal_size(a.width, a.height).is_err()
            }) {
                return;
            }
            let x = mouse.column;
            let y = mouse.row;

            // Close overlays on click
            if app.has_overlay() {
                app.close_overlays();
                return;
            }

            // Tab bar lives on row 1 (with its bottom border on row 2); row 0
            // is the application header and must not trigger tab switches.
            if y == 1 || y == 2 {
                let entries = crate::tui::ui::diff_tab_entries(app);
                let labels: Vec<String> = entries
                    .iter()
                    .map(|(_, key, title)| crate::tui::ui::diff_tab_label(key, title))
                    .collect();
                // Shared geometry with the last render: the stashed window
                // makes marker clicks functional scroll affordances.
                match crate::tui::shared::tab_bar_hit_windowed(&labels, app.tab_window, 0, 3, x) {
                    crate::tui::shared::TabHit::Tab(idx) => {
                        if let Some(&(tab, _, _)) = entries.get(idx) {
                            app.select_tab(tab);
                        }
                    }
                    crate::tui::shared::TabHit::PrevMarker => {
                        if let Some(prev) = app.tab_window.start.checked_sub(1)
                            && let Some(&(tab, _, _)) = entries.get(prev)
                        {
                            app.select_tab(tab);
                        }
                    }
                    crate::tui::shared::TabHit::NextMarker => {
                        if let Some(&(tab, _, _)) = entries.get(app.tab_window.end) {
                            app.select_tab(tab);
                        }
                    }
                    crate::tui::shared::TabHit::Miss => {}
                }
                return;
            }

            // Handle click on list items
            // Layout: header (2 rows) + filter bar (3 rows) + content
            // Content area starts around row 5, with 1-row header inside tables
            // The Source tab has two lists side by side: the click goes to
            // the one under the pointer. A click inside the detail strip
            // below them selects nothing.
            if app.active_tab == crate::tui::TabKind::Source {
                if app
                    .source_state()
                    .detail_strip_top
                    .is_none_or(|top| y < top)
                {
                    handle_source_click(app, x, y);
                }
                return;
            }

            if let Some(clicked_index) = diff_click_index(app, y) {
                handle_list_click(app, clicked_index, x);
            }
        }
        // Right-click closes overlays
        MouseEventKind::Down(MouseButton::Right) if app.has_overlay() => {
            app.close_overlays();
        }
        _ => {}
    }
}

/// Route scroll wheel events in Diff mode: scroll open modals first, scroll
/// the right detail panel when hovering it, and cover all 10 Diff tabs.
fn handle_diff_scroll(app: &mut App, x: u16, up: bool) {
    use crate::tui::TabKind;
    use crate::tui::state::ListNavigation;

    if app.overlays.shortcuts.visible {
        if up {
            app.overlays.shortcuts.scroll_up();
        } else {
            app.overlays.shortcuts.scroll_down();
        }
        return;
    }
    if app.overlays.search.active {
        if up {
            app.overlays.search.select_prev();
        } else {
            app.overlays.search.select_next();
        }
        return;
    }
    if app.has_overlay() {
        return;
    }

    // Hovering over the right 45% detail pane on Components scrolls details.
    if app.active_tab == TabKind::Components
        && let Some(area) = app.last_frame_area
        && x >= area.width * 55 / 100
    {
        let st = app.components_state_mut();
        st.detail_scroll = if up {
            st.detail_scroll.saturating_sub(2)
        } else {
            st.detail_scroll.saturating_add(2)
        };
        return;
    }

    // Hovering over the right 40% detail pane on Dependencies scrolls details.
    if app.active_tab == TabKind::Dependencies
        && let Some(area) = app.last_frame_area
        && x >= area.width * 60 / 100
    {
        let st = app.dependencies_state_mut();
        st.detail_scroll = if up {
            st.detail_scroll.saturating_sub(2)
        } else {
            st.detail_scroll.saturating_add(2)
        };
        return;
    }

    match app.active_tab {
        TabKind::Source => {
            if up {
                app.source_state_mut().select_prev();
            } else {
                app.source_state_mut().select_next();
            }
        }
        TabKind::Dependencies => {
            if up {
                app.dependencies_state_mut().select_prev();
            } else {
                app.dependencies_state_mut().select_next();
            }
        }
        TabKind::Quality => {
            if up {
                app.quality_state_mut().select_prev();
            } else {
                app.quality_state_mut().select_next();
            }
        }
        TabKind::Compliance => {
            app.ensure_compliance_results();
            let max_v = {
                let ctx = crate::tui::render_context::RenderContext::from_app(app);
                crate::tui::views::diff_compliance_violation_count(&ctx)
            };
            if up {
                app.compliance_view.inner_mut().select_prev();
            } else {
                app.compliance_view.inner_mut().select_next(max_v);
            }
        }
        TabKind::SideBySide => {
            if up {
                app.side_by_side_state_mut().scroll_up();
            } else {
                app.side_by_side_state_mut().scroll_down();
            }
        }
        TabKind::GraphChanges => {
            if up {
                app.graph_changes_state_mut().select_prev();
            } else {
                app.graph_changes_state_mut().select_next();
            }
        }
        _ => {
            if up {
                app.select_up();
            } else {
                app.select_down();
            }
        }
    }
}

/// Handle a click on a list item, respecting the left/right 55/45 split so
/// clicking the detail panel focuses it instead of mutating left-list selection.
pub(super) fn handle_list_click(app: &mut App, clicked_index: usize, x: u16) {
    let left_pane_limit = app.last_frame_area.map_or(u16::MAX, |a| a.width * 55 / 100);

    match app.active_tab {
        crate::tui::TabKind::Components => {
            if x >= left_pane_limit {
                app.components_state_mut().focus_detail = true;
            } else if clicked_index < app.components_state().total {
                app.components_state_mut().focus_detail = false;
                if app.components_state().selected != clicked_index {
                    app.components_state_mut().detail_scroll = 0;
                }
                app.components_state_mut().selected = clicked_index;
            }
        }
        crate::tui::TabKind::Vulnerabilities => {
            if x < left_pane_limit && clicked_index < app.vulnerabilities_state().total {
                app.vulnerabilities_state_mut().selected = clicked_index;
            }
        }
        crate::tui::TabKind::Dependencies => {
            let deps_left_limit = app.last_frame_area.map_or(u16::MAX, |a| a.width * 60 / 100);
            if x < deps_left_limit && clicked_index < app.dependencies_state().total {
                let is_placeholder = app
                    .dependencies_state()
                    .visible_nodes
                    .get(clicked_index)
                    .is_some_and(|n| {
                        matches!(n.as_str(), "__header__" | "__spacer__" | "__empty__")
                    });
                if !is_placeholder {
                    let st = app.dependencies_state_mut();
                    if st.selected != clicked_index {
                        st.detail_scroll = 0;
                    }
                    st.selected = clicked_index;
                }
            }
        }
        _ => {}
    }
}

/// A click on the Source tab: select the row under the pointer, in the
/// panel under the pointer, which becomes the active one. Each panel is
/// read by its own rows and its own scroll position: with the panels
/// unlocked they show different parts of their documents.
fn handle_source_click(app: &mut App, x: u16, y: u16) {
    use crate::tui::app_states::SourceSide;

    let source = app.source_state_mut();
    let hit = [
        (SourceSide::Old, &source.old_panel),
        (SourceSide::New, &source.new_panel),
    ]
    .into_iter()
    .find_map(|(side, panel)| {
        crate::tui::shared::source::row_at(panel, x, y).map(|row| (side, row))
    });
    if let Some((side, row)) = hit {
        source.select_row(side, row);
    }
}

/// Map a click row to a list index for the active diff tab, reproducing the
/// rendered geometry exactly (chrome heights, per-tab context bars, and
/// ratatui's auto-scroll). Returns None for tabs without a stable 1:1
/// row-to-item mapping (Licenses: two stacked tables with unpersisted
/// offsets; Quality: a line-scrolled paragraph) — a safe no-op beats
/// selecting the wrong row.
fn diff_click_index(app: &App, y: u16) -> Option<usize> {
    let frame_h = app.last_frame_area?.height;
    match app.active_tab {
        crate::tui::TabKind::Components | crate::tui::TabKind::Vulnerabilities => {
            // content row 3 + filter bar 3 + block border 1 + header row 1
            let body_start = 8u16;
            // table area = frame_h - 8, minus 2 borders + 1 header
            let visible_rows = (frame_h.saturating_sub(11)) as usize;
            let row = y.checked_sub(body_start)? as usize;
            if row >= visible_rows {
                return None; // bottom border / status bar / footer
            }
            // Reproduce ratatui's auto-scroll: the persisted offset is always
            // 0, so the effective offset keeps the selection visible.
            let sel = match app.active_tab {
                crate::tui::TabKind::Components => app.components_state().selected,
                _ => app.vulnerabilities_state().selected,
            };
            let offset = sel.saturating_sub(visible_rows.saturating_sub(1));
            Some(offset + row)
        }
        crate::tui::TabKind::Dependencies => {
            // Mirror views/dependencies.rs: context bar 2 (+1 searching,
            // +1 breadcrumbs), then block border + no table header.
            let deps = app.dependencies_state();
            let mut context_height = 2u16;
            if deps.is_searching() || deps.has_search_query() {
                context_height += 1;
            }
            if deps.show_breadcrumbs && !deps.breadcrumb_trail.is_empty() {
                context_height += 1;
            }
            let body_start = 3 + context_height + 1;
            let row = y.checked_sub(body_start)? as usize;
            let viewport = (frame_h.saturating_sub(5 + context_height + 2)) as usize;
            if row >= viewport {
                return None;
            }
            // The render skips by exactly the (pre-clamped) scroll offset.
            Some(deps.scroll_offset + row)
        }
        _ => None,
    }
}

/// Route scroll wheel events when a global overlay (shortcuts/search/etc.) is
/// open in multi-comparison modes. Returns `true` if the wheel was consumed.
fn handle_overlay_wheel(app: &mut App, up: bool) -> bool {
    if app.overlays.shortcuts.visible {
        if up {
            app.overlays.shortcuts.scroll_up();
        } else {
            app.overlays.shortcuts.scroll_down();
        }
        return true;
    }
    if app.overlays.search.active {
        if up {
            app.overlays.search.select_prev();
        } else {
            app.overlays.search.select_next();
        }
        return true;
    }
    app.has_overlay()
}

/// Mouse in the Multi-Diff dashboard: wheel moves the target selection,
/// clicks close modals or select the target row under the cursor.
fn handle_multi_diff_mouse(app: &mut App, mouse: MouseEvent) {
    match mouse.kind {
        // The wheel scrolls the surface it points at: global overlays first,
        // then mode-local search or drill-down modal, otherwise the targets
        // list. The detail modal has no scrollable selection — the wheel is a
        // no-op there, matching the keyboard's refusal to move selection under it.
        MouseEventKind::ScrollUp => {
            if handle_overlay_wheel(app, true) {
                return;
            }
            if app.tabs.multi_diff.search.active {
                app.tabs.multi_diff.search.prev_match();
            } else if app.tabs.multi_diff.show_variable_drill_down {
                app.tabs.multi_diff.select_prev_variable_component();
            } else if !app.tabs.multi_diff.show_detail_modal {
                app.tabs.multi_diff.select_prev();
            }
        }
        MouseEventKind::ScrollDown => {
            if handle_overlay_wheel(app, false) {
                return;
            }
            if app.tabs.multi_diff.search.active {
                app.tabs.multi_diff.search.next_match();
            } else if app.tabs.multi_diff.show_variable_drill_down {
                app.tabs.multi_diff.select_next_variable_component();
            } else if !app.tabs.multi_diff.show_detail_modal {
                app.tabs.multi_diff.select_next();
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            if app.has_overlay() {
                app.close_overlays();
                return;
            }
            if app.tabs.multi_diff.search.active {
                app.tabs.multi_diff.search.cancel();
                return;
            }
            if app.tabs.multi_diff.show_detail_modal {
                app.tabs.multi_diff.close_detail_modal();
                return;
            }
            if app.tabs.multi_diff.show_variable_drill_down {
                app.tabs.multi_diff.close_variable_drill_down();
                return;
            }
            let Some(area) = app.last_frame_area else {
                return;
            };
            let Some(result) = app.data.multi_diff_result.as_ref() else {
                return;
            };
            // Reproduce render_multi_dashboard's layout exactly.
            let chunks = ratatui::layout::Layout::default()
                .direction(ratatui::layout::Direction::Vertical)
                .constraints(crate::tui::views::multi_dashboard_vertical_constraints(
                    area.height,
                ))
                .split(area);
            let constraints: Vec<ratatui::layout::Constraint> =
                if app.tabs.multi_diff.show_cross_target {
                    vec![
                        ratatui::layout::Constraint::Percentage(25),
                        ratatui::layout::Constraint::Percentage(40),
                        ratatui::layout::Constraint::Percentage(35),
                    ]
                } else {
                    vec![
                        ratatui::layout::Constraint::Percentage(35),
                        ratatui::layout::Constraint::Percentage(65),
                    ]
                };
            let main_chunks = ratatui::layout::Layout::default()
                .direction(ratatui::layout::Direction::Horizontal)
                .constraints(constraints)
                .split(chunks[2]);
            let targets = main_chunks[0];
            // top border + header row + header bottom_margin
            let first_row = targets.y + 3;
            let (x, y) = (mouse.column, mouse.row);
            if x >= targets.x
                && x < targets.right()
                && y >= first_row
                && y < targets.bottom().saturating_sub(1)
            {
                let visible_rows = usize::from(targets.height.saturating_sub(4)).max(1);
                let row_offset = app
                    .tabs
                    .multi_diff
                    .selected_target
                    .saturating_sub(visible_rows.saturating_sub(1));
                let row = row_offset + (y - first_row) as usize;
                let display_len =
                    crate::tui::views::ordered_comparison_indices(result, &app.tabs.multi_diff)
                        .len();
                if row < display_len {
                    app.tabs.multi_diff.selected_target = row;
                }
            }
        }
        MouseEventKind::Down(MouseButton::Right) if app.has_overlay() => {
            app.close_overlays();
        }
        _ => {}
    }
}

/// Mouse in the Timeline: wheel moves the panel-aware selection, clicks close
/// modals or select the version row under the cursor.
fn handle_timeline_mouse(app: &mut App, mouse: MouseEvent) {
    let timeline_modal_open = app.tabs.timeline.show_version_diff_modal
        || app.tabs.timeline.show_component_history
        || app.tabs.timeline.jump_mode
        || app.tabs.timeline.search.active;
    match mouse.kind {
        // No selection mutation under open overlays or modals.
        MouseEventKind::ScrollUp => {
            if handle_overlay_wheel(app, true) {
                return;
            }
            if app.tabs.timeline.search.active {
                app.tabs.timeline.search.prev_match();
            } else if !timeline_modal_open {
                app.tabs.timeline.select_prev();
            }
        }
        MouseEventKind::ScrollDown => {
            if handle_overlay_wheel(app, false) {
                return;
            }
            if app.tabs.timeline.search.active {
                app.tabs.timeline.search.next_match();
            } else if !timeline_modal_open {
                app.tabs.timeline.select_next();
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            if app.has_overlay() {
                app.close_overlays();
                return;
            }
            if app.tabs.timeline.search.active {
                app.tabs.timeline.search.cancel();
                return;
            }
            if app.tabs.timeline.jump_mode {
                app.tabs.timeline.cancel_jump_mode();
                return;
            }
            if app.tabs.timeline.show_version_diff_modal {
                app.tabs.timeline.close_version_diff_modal();
                return;
            }
            if app.tabs.timeline.show_component_history {
                app.tabs.timeline.close_component_history();
                return;
            }
            let Some(area) = app.last_frame_area else {
                return;
            };
            // Reproduce render_timeline's layout exactly.
            let constraints = crate::tui::views::timeline_vertical_constraints(
                area.height,
                app.tabs.timeline.show_statistics,
            );
            let chunks = ratatui::layout::Layout::default()
                .direction(ratatui::layout::Direction::Vertical)
                .constraints(constraints)
                .split(area);
            let main = if app.tabs.timeline.show_statistics {
                chunks[3]
            } else {
                chunks[2]
            };
            let main_chunks = ratatui::layout::Layout::default()
                .direction(ratatui::layout::Direction::Horizontal)
                .constraints([
                    ratatui::layout::Constraint::Percentage(40),
                    ratatui::layout::Constraint::Length(1),
                    ratatui::layout::Constraint::Min(10),
                ])
                .split(main);
            let versions = main_chunks[0];
            let first_row = versions.y + 3; // border + header + bottom_margin
            let (x, y) = (mouse.column, mouse.row);
            if x >= versions.x
                && x < versions.right()
                && y >= first_row
                && y < versions.bottom().saturating_sub(1)
            {
                let visible_rows = usize::from(versions.height.saturating_sub(4)).max(1);
                let row_offset = app
                    .tabs
                    .timeline
                    .selected_version
                    .saturating_sub(visible_rows.saturating_sub(1));
                let row = row_offset + (y - first_row) as usize;
                if row < app.tabs.timeline.total_versions {
                    app.tabs.timeline.selected_version = row;
                }
            }
        }
        MouseEventKind::Down(MouseButton::Right) if app.has_overlay() => {
            app.close_overlays();
        }
        _ => {}
    }
}

/// Mouse in the Matrix: the wheel moves the cell selection in both axes;
/// clicks close modals (cell-grid mapping is a gated follow-up).
fn handle_matrix_mouse(app: &mut App, mouse: MouseEvent) {
    let matrix_modal_open = app.tabs.matrix.show_pair_diff
        || app.tabs.matrix.show_export_options
        || app.tabs.matrix.show_clustering_details
        || app.tabs.matrix.search.active;
    match mouse.kind {
        // No selection mutation under open overlays or modals.
        MouseEventKind::ScrollUp => {
            if handle_overlay_wheel(app, true) {
                return;
            }
            if app.tabs.matrix.search.active {
                app.tabs.matrix.search.prev_match();
            } else if !matrix_modal_open {
                app.tabs.matrix.move_up();
            }
        }
        MouseEventKind::ScrollDown => {
            if handle_overlay_wheel(app, false) {
                return;
            }
            if app.tabs.matrix.search.active {
                app.tabs.matrix.search.next_match();
            } else if !matrix_modal_open {
                app.tabs.matrix.move_down();
            }
        }
        MouseEventKind::ScrollLeft if !app.has_overlay() && !matrix_modal_open => {
            app.tabs.matrix.move_left();
        }
        MouseEventKind::ScrollRight if !app.has_overlay() && !matrix_modal_open => {
            app.tabs.matrix.move_right();
        }
        MouseEventKind::Down(MouseButton::Left | MouseButton::Right) => {
            if app.has_overlay() {
                app.close_overlays();
                return;
            }
            if app.tabs.matrix.search.active {
                app.tabs.matrix.search.cancel();
                return;
            }
            if app.tabs.matrix.show_pair_diff {
                app.tabs.matrix.close_pair_diff();
            } else if app.tabs.matrix.show_export_options {
                app.tabs.matrix.close_export_options();
            } else if app.tabs.matrix.show_clustering_details {
                app.tabs.matrix.close_clustering_details();
            }
        }
        _ => {}
    }
}

// ============================================================================
// Cross-View Helper Functions
// ============================================================================

/// Switch to a different multi-comparison view (only when its data is loaded).
pub(super) fn switch_to_view(app: &mut App, view: crate::tui::app_states::MultiViewType) {
    match view {
        crate::tui::app_states::MultiViewType::MultiDiff => {
            if app.data.multi_diff_result.is_some() {
                app.mode = AppMode::MultiDiff;
                app.set_status_message("Switched to Multi-Diff Dashboard".to_string());
            } else {
                app.set_status_message("Multi-Diff data not loaded in this session".to_string());
            }
        }
        crate::tui::app_states::MultiViewType::Timeline => {
            if app.data.timeline_result.is_some() {
                app.mode = AppMode::Timeline;
                app.set_status_message("Switched to Timeline View".to_string());
            } else {
                app.set_status_message("Timeline data not loaded in this session".to_string());
            }
        }
        crate::tui::app_states::MultiViewType::Matrix => {
            if app.data.matrix_result.is_some() {
                app.mode = AppMode::Matrix;
                app.set_status_message("Switched to Matrix Comparison".to_string());
            } else {
                app.set_status_message("Matrix data not loaded in this session".to_string());
            }
        }
    }
}
