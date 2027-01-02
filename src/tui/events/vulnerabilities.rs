//! Vulnerabilities tab event handlers.

use crate::tui::App;
use crate::tui::app::AppMode;
use crate::tui::traits::{EventResult, ViewContext, ViewMode, ViewState};
use crossterm::event::{KeyCode, KeyEvent};

pub(super) fn handle_vulnerabilities_keys(app: &mut App, key: KeyEvent) -> bool {
    let view = &mut app.vulnerabilities_view;

    let mut ctx = ViewContext {
        mode: ViewMode::from_app_mode(app.mode),
        focused: true,
        width: 0,
        height: 0,
        tick: app.tick,
        status_message: &mut app.status_message,
    };

    let result = view.handle_key(key, &mut ctx);

    match result {
        EventResult::StatusMessage(msg) => {
            app.status_message = Some(msg);
            true
        }
        EventResult::Ignored => handle_data_dependent_keys(app, key),
        _ => true,
    }
}

/// Handle keys that need access to App data.
///
/// Returns `true` if the key is a data-dependent Vulnerabilities binding.
fn handle_data_dependent_keys(app: &mut App, key: KeyEvent) -> bool {
    match key.code {
        KeyCode::Char('E') => {
            if app.vulnerabilities_state().group_by_component {
                let group_names = collect_all_group_names(app);
                app.vulnerabilities_state_mut()
                    .expand_all_groups(&group_names);
                app.set_status_message("All groups expanded");
            }
        }
        KeyCode::Char('C') => {
            if app.vulnerabilities_state().group_by_component {
                app.vulnerabilities_state_mut().collapse_all_groups();
                app.set_status_message("All groups collapsed");
            }
        }
        KeyCode::Char('o') => {
            if let Some(vuln_id) = selected_vulnerability_id(app) {
                if let Some(url) = crate::tui::security::cve_url(&vuln_id) {
                    if crate::tui::security::open_in_browser(&url).is_ok() {
                        app.set_status_message(format!("Opened: {vuln_id}"));
                    } else {
                        app.set_status_message("Failed to open browser");
                    }
                } else {
                    app.set_status_message("Invalid vulnerability ID");
                }
            } else {
                app.set_status_message("No vulnerability selected to open");
            }
        }
        KeyCode::Enter => {
            if app.vulnerabilities_state().group_by_component {
                handle_grouped_enter(app);
            } else {
                handle_flat_enter(app);
            }
        }
        _ => return false,
    }
    true
}

/// Resolve the vulnerability ID of the currently selected row (flat or grouped).
fn selected_vulnerability_id(app: &mut App) -> Option<String> {
    let selected = app.vulnerabilities_state().selected;
    if app.vulnerabilities_state().group_by_component {
        match resolve_grouped_selection(app, selected) {
            GroupedSelection::Vuln(vuln_id, _) => Some(vuln_id),
            GroupedSelection::Header(_) | GroupedSelection::None => None,
        }
    } else {
        app.ensure_vulnerability_cache();
        let items = app.diff_vulnerability_items_from_cache();
        items.get(selected).map(|item| item.vuln.id.clone())
    }
}

/// Handle Enter key in flat (non-grouped) mode: navigate to affected component.
fn handle_flat_enter(app: &mut App) {
    let selected = app.vulnerabilities_state().selected;
    let target = {
        app.ensure_vulnerability_cache();
        let items = app.diff_vulnerability_items_from_cache();
        items
            .get(selected)
            .map(|item| (item.vuln.id.clone(), item.vuln.component_name.clone()))
    };

    if let Some((vuln_id, component_name)) = target {
        app.navigate_vuln_to_component(&vuln_id, &component_name);
    }
}

/// Handle Enter key in grouped mode: toggle group or navigate to component.
fn handle_grouped_enter(app: &mut App) {
    let selected = app.vulnerabilities_state().selected;

    let item_info = resolve_grouped_selection(app, selected);

    match item_info {
        GroupedSelection::Header(comp_name) => {
            app.vulnerabilities_state_mut().toggle_group(&comp_name);
        }
        GroupedSelection::Vuln(vuln_id, comp_name) => {
            app.navigate_vuln_to_component(&vuln_id, &comp_name);
        }
        GroupedSelection::None => {}
    }
}

enum GroupedSelection {
    Header(String),
    Vuln(String, String),
    None,
}

/// Resolve what item is at the given index in grouped mode.
fn resolve_grouped_selection(app: &mut App, selected: usize) -> GroupedSelection {
    match app.mode {
        AppMode::Diff => {
            use crate::tui::app_impl_items::{GroupedVulnRow, grouped_vulnerability_row};

            app.ensure_vulnerability_cache();
            let items = app.diff_vulnerability_items_from_cache();
            let state = app.vulnerabilities_state();
            match grouped_vulnerability_row(&items, |name| state.is_group_expanded(name), selected)
            {
                Some(GroupedVulnRow::Header(name)) => GroupedSelection::Header(name),
                Some(GroupedVulnRow::Item(idx)) => {
                    items.get(idx).map_or(GroupedSelection::None, |item| {
                        GroupedSelection::Vuln(
                            item.vuln.id.clone(),
                            item.vuln.component_name.clone(),
                        )
                    })
                }
                None => GroupedSelection::None,
            }
        }
        _ => GroupedSelection::None,
    }
}

/// Collect all unique component names for expand-all.
fn collect_all_group_names(app: &mut App) -> Vec<String> {
    match app.mode {
        AppMode::Diff => {
            app.ensure_vulnerability_cache();
            let items = app.diff_vulnerability_items_from_cache();
            let mut seen = std::collections::HashSet::new();
            let mut names = Vec::new();
            for item in &items {
                if seen.insert(item.vuln.component_name.clone()) {
                    names.push(item.vuln.component_name.clone());
                }
            }
            names
        }
        _ => Vec::new(),
    }
}
