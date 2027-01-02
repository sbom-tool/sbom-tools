//! Components tab event handlers.

use crate::tui::traits::{EventResult, ViewContext, ViewMode, ViewState};
use crate::tui::{App, AppMode};
use crossterm::event::{KeyCode, KeyEvent};

pub(super) fn handle_components_keys(app: &mut App, key: KeyEvent) -> bool {
    let view = &mut app.components_view;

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
        // The view ignored the key: give the data-dependent handler a chance.
        // Its return value is the final "consumed" verdict for this tab.
        EventResult::Ignored => handle_data_dependent_keys(app, key),
        EventResult::NavigateTo(ref target) => {
            // For Dependencies navigation, select the component in the dependency
            // tree when present so 'd' lands directly on its entry.
            if matches!(target, crate::tui::traits::TabTarget::Dependencies) {
                let comp_info = app.data.diff_result.as_ref().and_then(|_| {
                    let selected = app.components_state().selected;
                    let items = app.diff_component_items(app.components_state().filter);
                    items.get(selected).map(|c| (c.id.clone(), c.name.clone()))
                });
                if let Some((comp_id, name)) = comp_info {
                    let target_lower = name.to_lowercase();
                    let found_idx =
                        app.dependencies_state()
                            .visible_nodes
                            .iter()
                            .position(|node| {
                                node == &comp_id || node.to_lowercase().contains(&target_lower)
                            });
                    if let Some(idx) = found_idx {
                        app.dependencies_state_mut().selected = idx;
                        app.set_status_message(format!("Dependencies for: {name}"));
                    } else {
                        app.set_status_message(format!(
                            "No dependency changes for {name} (showing all dependency changes)"
                        ));
                    }
                }
            }
            app.handle_event_result(result);
            true
        }
        _ => {
            app.handle_event_result(result);
            true
        }
    }
}

/// Handle keys that need access to App data (browser, security cache).
///
/// `'y'` intentionally falls through to the global `handle_yank` handler so it
/// shares `get_yank_text`, `clipboard::copy_to_clipboard` (including OSC 52
/// fallback), and status formatting with `Ctrl+C` and the footer preview.
///
/// Returns `true` if the key matched one of the data-dependent actions.
fn handle_data_dependent_keys(app: &mut App, key: KeyEvent) -> bool {
    match key.code {
        // Enter drills into the selection like every sibling list tab —
        // same populated modal as the global 'D' binding.
        KeyCode::Enter => {
            super::helpers::open_diff_component_deep_dive(app);
        }
        KeyCode::Char('F') => {
            if let Some(comp_name) = get_components_tab_selected_name(app) {
                let was_flagged = app.security_cache.is_flagged(&comp_name);
                app.security_cache
                    .toggle_flag(&comp_name, "Flagged for review");
                // The Flagged quick filter reads the flags, and the key of the
                // cached list does not hold them.
                app.components_state_mut().cached_diff_key = None;
                if was_flagged {
                    app.status_message = Some(format!("Unflagged: {comp_name}"));
                } else {
                    app.status_message = Some(format!("Flagged: {comp_name}"));
                }
            }
        }
        KeyCode::Char('o') => {
            if let Some(vuln_id) = get_components_tab_selected_vuln(app) {
                if let Some(url) = crate::tui::security::cve_url(&vuln_id) {
                    if crate::tui::security::open_in_browser(&url).is_ok() {
                        app.status_message = Some(format!("Opened: {vuln_id}"));
                    } else {
                        app.status_message = Some("Failed to open browser".to_string());
                    }
                } else {
                    app.status_message = Some("Invalid vulnerability ID".to_string());
                }
            } else {
                app.status_message = Some("No vulnerability to open".to_string());
            }
        }
        KeyCode::Char('n') => {
            if let Some(comp_name) = get_components_tab_selected_name(app) {
                if app.security_cache.is_flagged(&comp_name) {
                    let preset_notes = [
                        "Needs investigation",
                        "Potential supply chain risk",
                        "Version downgrade detected",
                        "License compliance issue",
                        "Security review required",
                    ];
                    let current_note = app.security_cache.get_note(&comp_name);
                    let next_note = match current_note {
                        None => preset_notes[0],
                        Some(note) => {
                            let idx = preset_notes.iter().position(|&n| n == note);
                            match idx {
                                Some(i) if i + 1 < preset_notes.len() => preset_notes[i + 1],
                                _ => {
                                    app.security_cache.add_note(&comp_name, "");
                                    app.status_message = Some("Note cleared".to_string());
                                    return true;
                                }
                            }
                        }
                    };
                    app.security_cache.add_note(&comp_name, next_note);
                    app.status_message = Some(format!("Note: {next_note}"));
                } else {
                    app.status_message = Some("Flag component first with [F]".to_string());
                }
            }
        }
        _ => return false,
    }
    true
}

/// Get the name of the currently selected component (for Components tab quick actions)
pub(super) fn get_components_tab_selected_name(app: &App) -> Option<String> {
    let selected = app.components_state().selected;
    match app.mode {
        AppMode::Diff => app.data.diff_result.as_ref().and_then(|_| {
            let items = app.diff_component_items(app.components_state().filter);
            items.get(selected).map(|c| c.name.clone())
        }),
        _ => None,
    }
}

/// Get the first vulnerability ID for the selected component
pub(super) fn get_components_tab_selected_vuln(app: &App) -> Option<String> {
    let selected = app.components_state().selected;
    match app.mode {
        AppMode::Diff => app.data.diff_result.as_ref().and_then(|r| {
            let items = app.diff_component_items(app.components_state().filter);
            items.get(selected).and_then(|comp| {
                r.vulnerabilities
                    .introduced
                    .iter()
                    .chain(r.vulnerabilities.persistent.iter())
                    .chain(r.vulnerabilities.resolved.iter())
                    .find(|v| v.component_id == comp.id || v.component_name == comp.name)
                    .map(|v| v.id.clone())
            })
        }),
        _ => None,
    }
}
