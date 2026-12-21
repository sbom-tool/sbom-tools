//! Side-by-side tab event handlers.

use crate::tui::App;
use crate::tui::traits::{EventResult, ViewContext, ViewMode, ViewState};
use crossterm::event::{KeyCode, KeyEvent};

pub(super) fn handle_sidebyside_keys(app: &mut App, key: KeyEvent) -> bool {
    let view = &mut app.sidebyside_view;

    let mut ctx = ViewContext {
        mode: ViewMode::from_app_mode(app.mode),
        focused: true,
        width: 0,
        height: 0,
        tick: app.tick,
        status_message: &mut app.status_message,
    };

    let result = view.handle_key(key, &mut ctx);

    // Update search matches if search is active and text changed
    if app.side_by_side_state().search_active
        && matches!(key.code, KeyCode::Char(_) | KeyCode::Backspace)
    {
        update_sidebyside_search_matches(app);
    }

    // A filter toggle rebuilds the aligned rows, invalidating the index space
    // of a pinned search's matches — recompute so n/N keep landing on rows.
    if !app.side_by_side_state().search_active
        && app.side_by_side_state().search_query.is_some()
        && matches!(key.code, KeyCode::Char('A' | 'r' | 'm' | 'x'))
    {
        update_sidebyside_search_matches(app);
    }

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
/// Returns `true` if the key is a data-dependent side-by-side binding.
fn handle_data_dependent_keys(app: &mut App, key: KeyEvent) -> bool {
    if key.code == KeyCode::Char('y') {
        let info = get_current_row_info(app);
        if let Some(text) = info {
            // Actually copy — the status previously claimed "Copied" without
            // ever touching the clipboard.
            if crate::tui::clipboard::copy_to_clipboard(&text) {
                app.set_status_message(format!(
                    "Copied: {}",
                    text.chars().take(50).collect::<String>()
                ));
            } else {
                app.set_status_message("Clipboard unavailable");
            }
        }
        true
    } else {
        false
    }
}

pub(super) fn update_sidebyside_search_matches(app: &mut App) {
    let query = app
        .side_by_side_state()
        .search_query
        .clone()
        .unwrap_or_default();

    if query.is_empty() {
        app.side_by_side_state_mut().update_search_matches(vec![]);
        return;
    }

    let query_lower = query.to_lowercase();
    let mut matches = Vec::new();

    if let Some(result) = &app.data.diff_result {
        let filter = &app.side_by_side_state().filter.clone();
        let mut idx = 0;

        if filter.show_removed {
            for comp in &result.components.removed {
                if comp.name.to_lowercase().contains(&query_lower) {
                    matches.push(idx);
                }
                idx += 1;
            }
        }

        if filter.show_modified {
            for comp in &result.components.modified {
                if comp.name.to_lowercase().contains(&query_lower) {
                    matches.push(idx);
                }
                idx += 1;
            }
        }

        if filter.show_added {
            for comp in &result.components.added {
                if comp.name.to_lowercase().contains(&query_lower) {
                    matches.push(idx);
                }
                idx += 1;
            }
        }
    }

    app.side_by_side_state_mut().update_search_matches(matches);
}

pub(super) fn get_current_row_info(app: &App) -> Option<String> {
    use crate::tui::app_states::sidebyside::{AlignmentMode, UnifiedChangeType};

    let state = app.side_by_side_state();
    let selected = state.selected_row;

    if state.alignment_mode == AlignmentMode::Unified {
        let entry = state.unified_entries.get(selected)?;
        let old_ver = entry.old_version.as_deref().unwrap_or("");
        let new_ver = entry.new_version.as_deref().unwrap_or("");
        return Some(match entry.change_type {
            UnifiedChangeType::Added => format!("+ {} {}", entry.name, new_ver),
            UnifiedChangeType::Removed => format!("- {} {}", entry.name, old_ver),
            UnifiedChangeType::Upgrade
            | UnifiedChangeType::Downgrade
            | UnifiedChangeType::Modified => {
                format!("~ {} {} -> {}", entry.name, old_ver, new_ver)
            }
        });
    }

    if let Some(row) = state.aligned_rows.get(selected) {
        let name = row
            .left_name
            .as_deref()
            .or(row.right_name.as_deref())
            .unwrap_or("");
        let old_ver = row.left_version.as_deref().unwrap_or("");
        let new_ver = row.right_version.as_deref().unwrap_or("");
        return Some(match row.change_type {
            crate::diff::ChangeType::Added => format!("+ {name} {new_ver}"),
            crate::diff::ChangeType::Removed => format!("- {name} {old_ver}"),
            crate::diff::ChangeType::Modified | crate::diff::ChangeType::Unchanged => {
                format!("~ {name} {old_ver} -> {new_ver}")
            }
        });
    }

    let result = app.data.diff_result.as_ref()?;
    let filter = &state.filter;
    let mut idx = 0;

    if filter.show_removed {
        for comp in &result.components.removed {
            if idx == selected {
                let version = comp.old_version.as_deref().unwrap_or("");
                return Some(format!("- {} {}", comp.name, version));
            }
            idx += 1;
        }
    }

    if filter.show_modified {
        for comp in &result.components.modified {
            if idx == selected {
                let old_ver = comp.old_version.as_deref().unwrap_or("");
                let new_ver = comp.new_version.as_deref().unwrap_or("");
                return Some(format!("~ {} {} -> {}", comp.name, old_ver, new_ver));
            }
            idx += 1;
        }
    }

    if filter.show_added {
        for comp in &result.components.added {
            if idx == selected {
                let version = comp.new_version.as_deref().unwrap_or("");
                return Some(format!("+ {} {}", comp.name, version));
            }
            idx += 1;
        }
    }

    None
}
