//! Event handling for the `ViewApp`.

use super::app::{ComponentDetailTab, FocusPanel, ViewApp, ViewTab};
use super::views::resolve_source_reference;
use crate::config::TuiPreferences;
use crate::tui::app_states::SourceViewMode;
use crate::tui::toggle_theme;
use crossterm::event::{
    self, Event as CrosstermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEventKind,
};
use std::io;
use std::time::Duration;

/// Action for Enter key on Source tab (computed before borrow to avoid borrow conflicts).
enum SourceEnterAction {
    ToggleExpand(String),
    Link(super::views::SourceLink),
}

/// Determine the Enter action for the Source tab, handling both tree and raw modes.
fn source_enter_action(app: &ViewApp) -> Option<SourceEnterAction> {
    match app.source_state.view_mode {
        SourceViewMode::Tree => {
            let item = app
                .source_state
                .cached_flat_items
                .get(app.source_state.selected)?;
            // Try cross-tab link first (works for both leaf refs AND expandable components)
            if let Some(link) = resolve_source_reference(item, &app.source_state, &app.sbom) {
                // For expandable items that resolve (component/vuln objects), navigate
                // For leaf refs, navigate
                return Some(SourceEnterAction::Link(link));
            }
            // Expandable but not a navigable object → toggle expand
            if item.is_expandable {
                return Some(SourceEnterAction::ToggleExpand(item.node_id.clone()));
            }
            None
        }
        SourceViewMode::Raw => {
            // Bridge raw line → tree node via raw_line_node_ids mapping
            let node_id = app
                .source_state
                .raw_line_node_ids
                .get(app.source_state.selected)
                .filter(|nid| !nid.is_empty())?;
            // Find the matching FlatJsonItem by node_id
            let item = app
                .source_state
                .cached_flat_items
                .iter()
                .find(|i| i.node_id == *node_id)?;
            resolve_source_reference(item, &app.source_state, &app.sbom)
                .map(SourceEnterAction::Link)
        }
    }
}

/// Terminal events.
#[allow(dead_code)]
pub enum Event {
    Key(KeyEvent),
    Mouse(event::MouseEvent),
    Resize(u16, u16),
    Tick,
    Terminate,
}

/// Event handler.
///
/// Polls with a bounded timeout when idle (zero idle redraws, prompt wake on
/// `SIGTERM`/`SIGHUP`) and at `tick_rate` while an inline search cursor is
/// actively blinking on screen. Synchronous reading also ensures TTY errors
/// propagate cleanly and no background reader races `TerminalGuard::drop()`.
pub struct EventHandler {
    tick_rate: Duration,
}

impl Default for EventHandler {
    fn default() -> Self {
        Self {
            tick_rate: Duration::from_millis(100),
        }
    }
}

impl EventHandler {
    /// Wait for the next terminal event.
    ///
    /// When `poll_for_blink` is `true`, wakes every `tick_rate` to emit
    /// `Event::Tick` for the inline search cursor blink. Otherwise wakes
    /// internally every 150ms only to check for termination signals while
    /// performing zero idle redraws.
    pub fn next(&self, poll_for_blink: bool) -> io::Result<Event> {
        const SIGNAL_POLL: Duration = Duration::from_millis(150);
        if poll_for_blink {
            if crate::tui::shared::termination_requested() {
                return Ok(Event::Terminate);
            }
            if event::poll(self.tick_rate)? {
                match event::read()? {
                    CrosstermEvent::Key(key)
                        if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                    {
                        Ok(Event::Key(key))
                    }
                    CrosstermEvent::Mouse(mouse) => Ok(Event::Mouse(mouse)),
                    CrosstermEvent::Resize(w, h) => Ok(Event::Resize(w, h)),
                    _ => Ok(Event::Tick),
                }
            } else if crate::tui::shared::termination_requested() {
                Ok(Event::Terminate)
            } else {
                Ok(Event::Tick)
            }
        } else {
            loop {
                if crate::tui::shared::termination_requested() {
                    return Ok(Event::Terminate);
                }
                if event::poll(SIGNAL_POLL)? {
                    match event::read()? {
                        CrosstermEvent::Key(key)
                            if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                        {
                            return Ok(Event::Key(key));
                        }
                        CrosstermEvent::Mouse(mouse) => return Ok(Event::Mouse(mouse)),
                        CrosstermEvent::Resize(w, h) => return Ok(Event::Resize(w, h)),
                        _ => {}
                    }
                }
            }
        }
    }
}

/// Handle key events for `ViewApp`.
pub fn handle_key_event(app: &mut ViewApp, key: KeyEvent) {
    // Clear any status message on key press
    app.clear_status_message();

    // Ctrl+C copies the selected item (universal shortcut)
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        handle_yank(app);
        return;
    }

    // Handle source-local search input
    if app.active_tab == ViewTab::Source && app.source_state.search_active {
        match key.code {
            KeyCode::Esc => {
                app.source_state.stop_search();
                app.source_state.clear_search();
            }
            KeyCode::Enter => {
                app.source_state.stop_search();
            }
            KeyCode::Backspace => {
                app.source_state.search_pop_char();
            }
            KeyCode::Char('r') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.source_state.toggle_search_regex();
            }
            KeyCode::Char(c) => {
                app.source_state.search_push_char(c);
            }
            _ => {}
        }
        return;
    }

    // Handle vulnerability-local search input
    if app.active_tab == ViewTab::Vulnerabilities && app.vuln_state.search_active {
        match key.code {
            KeyCode::Esc => {
                app.vuln_state.clear_vuln_search();
            }
            KeyCode::Enter => {
                app.vuln_state.stop_vuln_search();
            }
            KeyCode::Backspace => {
                app.vuln_state.search_pop();
            }
            KeyCode::Char(c) => {
                app.vuln_state.search_push(c);
            }
            _ => {}
        }
        return;
    }

    // Handle dependency search input
    if app.active_tab == ViewTab::Dependencies && app.dependency_state.search_active {
        match key.code {
            KeyCode::Esc => {
                app.dependency_state.clear_search();
            }
            KeyCode::Enter => {
                app.dependency_state.stop_search();
            }
            KeyCode::Backspace => {
                app.dependency_state.search_pop();
            }
            KeyCode::Char(c) => {
                app.dependency_state.search_push(c);
            }
            _ => {}
        }
        return;
    }

    // Handle tree search input
    if app.active_tab == ViewTab::Tree && app.tree_search_active {
        match key.code {
            KeyCode::Esc => {
                app.clear_tree_search();
            }
            KeyCode::Enter => {
                app.stop_tree_search();
            }
            KeyCode::Backspace => {
                app.tree_search_pop_char();
            }
            KeyCode::Char(c) => {
                app.tree_search_push_char(c);
            }
            _ => {}
        }
        return;
    }

    // Handle overlays first
    if app.search_state.active {
        handle_search_key(app, key);
        return;
    }

    // Handle overlays consistently - toggle or close with Esc/q
    if app.has_overlay() {
        // Legend overlay: its footer promises "Press any key to close" — honor
        // it literally (the legend is read-only, so no key is lost).
        if app.show_legend {
            app.toggle_legend();
            return;
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => app.close_overlays(),
            // 'K' honors the overlay footer's "Press Esc, ? or K to close"
            // (and Diff-app muscle memory). Safe here: the overlay swallows
            // keys, so the Vulnerabilities tab's KEV toggle is unaffected.
            KeyCode::Char('?' | 'K') if app.show_help => app.toggle_help(),
            KeyCode::Down | KeyCode::Char('j') if app.show_help => {
                app.help_scroll = app.help_scroll.saturating_add(1).min(app.help_max_scroll);
            }
            KeyCode::Up | KeyCode::Char('k') if app.show_help => {
                app.help_scroll = app.help_scroll.saturating_sub(1);
            }
            KeyCode::Char('e') if app.show_export => app.toggle_export(),
            // Export format selection
            KeyCode::Char('j' | 's' | 'm' | 'h' | 'c') if app.show_export => {
                handle_export_key(app, key);
            }
            _ => {} // Ignore other keys when overlay is shown
        }
        return;
    }

    if app.focus_panel == FocusPanel::Right
        && app.selected_component.is_some()
        && app.active_tab == ViewTab::Tree
    {
        match key.code {
            KeyCode::Char('1') => {
                app.select_component_tab(ComponentDetailTab::Overview);
                return;
            }
            KeyCode::Char('2') => {
                app.select_component_tab(ComponentDetailTab::Identifiers);
                return;
            }
            KeyCode::Char('3') => {
                app.select_component_tab(ComponentDetailTab::Vulnerabilities);
                return;
            }
            KeyCode::Char('4') => {
                app.select_component_tab(ComponentDetailTab::Dependencies);
                return;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_sub(1);
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_add(1);
                return;
            }
            KeyCode::PageUp => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_sub(10);
                return;
            }
            KeyCode::PageDown => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_add(10);
                return;
            }
            _ => {}
        }
    }

    // Handle Vulnerabilities detail panel scrolling when right panel is focused
    if app.focus_panel == FocusPanel::Right && app.active_tab == ViewTab::Vulnerabilities {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.vuln_state.detail_scroll_up();
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.vuln_state.detail_scroll_down();
                return;
            }
            KeyCode::PageUp => {
                for _ in 0..10 {
                    app.vuln_state.detail_scroll_up();
                }
                return;
            }
            KeyCode::PageDown => {
                for _ in 0..10 {
                    app.vuln_state.detail_scroll_down();
                }
                return;
            }
            KeyCode::Char('p') => {
                app.toggle_focus();
                return;
            }
            _ => {}
        }
    }

    // Handle Dependencies detail panel scrolling when right panel is focused
    if app.focus_panel == FocusPanel::Right && app.active_tab == ViewTab::Dependencies {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_sub(1);
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_add(1);
                return;
            }
            KeyCode::PageUp => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_sub(10);
                return;
            }
            KeyCode::PageDown => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_add(10);
                return;
            }
            KeyCode::Home | KeyCode::Char('g') => {
                app.dependency_state.detail_scroll = 0;
                return;
            }
            KeyCode::Char('p') => {
                app.toggle_focus();
                return;
            }
            _ => {}
        }
    }

    // Handle Source tab map panel navigation when map is focused
    if app.focus_panel == FocusPanel::Right && app.active_tab == ViewTab::Source {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.source_state.map_selected = app.source_state.map_selected.saturating_sub(1);
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.source_state.map_selected += 1;
                // Clamping happens in render
                return;
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                app.handle_source_map_enter();
                return;
            }
            KeyCode::Char('p') => {
                app.toggle_focus();
                return;
            }
            KeyCode::Char('t') => {
                // Jump to Tree tab for the component in context footer
                if let Some(comp_id) = app.get_map_context_component_id() {
                    app.push_current_breadcrumb(comp_id.clone());
                    app.selected_component = Some(comp_id.clone());
                    app.ensure_tab_visible(ViewTab::Tree);
                    app.active_tab = ViewTab::Tree;
                    app.component_tab = ComponentDetailTab::Overview;
                    app.focus_panel = FocusPanel::Right;
                    app.jump_to_component_in_tree(&comp_id);
                }
                return;
            }
            KeyCode::Char('u') => {
                // Jump to Vulnerabilities tab for the component in context footer
                if let Some(comp_id) = app.get_map_context_component_id() {
                    app.push_current_breadcrumb(comp_id.clone());
                    app.selected_component = Some(comp_id);
                    app.ensure_tab_visible(ViewTab::Vulnerabilities);
                    app.active_tab = ViewTab::Vulnerabilities;
                    app.focus_panel = FocusPanel::Left;
                }
                return;
            }
            _ => {}
        }
    }

    // Global keys
    match key.code {
        KeyCode::Char('q') => {
            // Save last active tab before quitting
            let mut prefs = TuiPreferences::load();
            prefs.last_view_tab = Some(app.active_tab.as_str().to_string());
            let _ = prefs.save();
            app.should_quit = true;
        }
        // Esc backs out one level instead of quitting the app (overlays and
        // ACTIVE local searches already consumed Esc earlier in this
        // function, so this arm only fires at top level).
        KeyCode::Esc => {
            // First rung: clear an APPLIED (Enter-confirmed) tree search, so
            // the tree empty-state's "[Esc] to clear" promise stays truthful.
            if app.active_tab == ViewTab::Tree && !app.tree_search_query.is_empty() {
                app.clear_tree_search();
            } else if app.active_tab == ViewTab::Vulnerabilities && app.vuln_state.filter_kev {
                // The KEV no-results state promises "[Esc] to clear" — keep it true.
                app.vuln_state.toggle_kev_filter();
            } else if app.active_tab == ViewTab::Vulnerabilities
                && app.vuln_state.filter_severity.is_some()
            {
                // Same promise for the severity-filter no-results state.
                app.vuln_state.clear_severity_filter();
            } else if app.focus_panel == super::app::FocusPanel::Right {
                app.focus_panel = super::app::FocusPanel::Left;
            } else if app.navigation_ctx.has_history() {
                app.go_back();
            }
        }
        KeyCode::Char('?') => {
            app.toggle_help();
        }
        KeyCode::Char('/') => {
            if app.active_tab == ViewTab::Source {
                app.source_state.start_search();
            } else if app.active_tab == ViewTab::Tree {
                app.start_tree_search();
            } else if app.active_tab == ViewTab::Vulnerabilities {
                app.vuln_state.start_vuln_search();
            } else if app.active_tab == ViewTab::Dependencies {
                app.dependency_state.start_search();
            } else {
                app.start_search();
            }
        }
        // 'e' means export on EVERY tab (Dependencies expand-all lives on 'x',
        // so the global "e export" footer hint is never a lie).
        KeyCode::Char('e') => {
            app.toggle_export();
        }
        KeyCode::Char('l') => {
            app.toggle_legend();
        }
        KeyCode::Char('T') => {
            // Toggle theme (dark -> light -> high-contrast) and save preference.
            // Monochrome is sticky (NO_COLOR): explain why it didn't change
            // instead of silently ignoring the keypress.
            let before = crate::tui::theme::current_theme_name();
            let theme_name = toggle_theme();
            if theme_name != before {
                if let Ok(parsed) = theme_name.parse() {
                    let mut prefs = TuiPreferences::load();
                    prefs.theme = parsed;
                    let _ = prefs.save();
                }
                app.set_status_message(format!("Theme: {theme_name}"));
            } else {
                app.set_status_message("Theme locked to monochrome (NO_COLOR)");
            }
        }
        KeyCode::Char('P') => {
            // Cycle BOM profile (SBOM → CBOM → AI-BOM → SBOM) and re-score.
            app.bom_profile = match app.bom_profile {
                crate::model::BomProfile::Sbom => crate::model::BomProfile::Cbom,
                crate::model::BomProfile::Cbom => crate::model::BomProfile::AiBom,
                crate::model::BomProfile::AiBom => crate::model::BomProfile::Sbom,
            };
            let scoring_profile = crate::tui::scoring_profile_for(app.bom_profile);
            let scorer = crate::quality::QualityScorer::new(scoring_profile)
                .with_compliance(app.compliance_run.clone());
            app.quality_report = scorer.score(app.judged_sbom());
            app.quality_state.total_recommendations = app.quality_report.recommendations.len();
            app.quality_state.selected_recommendation = 0;
            app.quality_state.scroll_offset = 0;
            app.ai_readiness_scroll = 0;
            // Align default compliance standard with the newly selected profile.
            let profile_std = match app.bom_profile {
                crate::model::BomProfile::Cbom => crate::quality::ComplianceLevel::Cnsa2,
                crate::model::BomProfile::AiBom => crate::quality::ComplianceLevel::EuAiAct,
                crate::model::BomProfile::Sbom => crate::quality::ComplianceLevel::NtiaMinimum,
            };
            if let Some(idx) = crate::quality::ComplianceLevel::all()
                .iter()
                .position(|l| *l == profile_std)
            {
                app.compliance_state.selected_standard = idx;
                app.compliance_state.selected_violation = 0;
                app.compliance_state.scroll_offset = 0;
            }
            // The active tab may not exist in the new profile's tab set; reset.
            app.active_tab = ViewTab::Overview;
            app.tab_window = crate::tui::shared::TabWindow::default();
            app.status_message = Some(format!("Switched to {} mode", app.bom_profile.label()));
        }
        KeyCode::Char('b') | KeyCode::Backspace => {
            // Navigate back using breadcrumb history
            if app.navigation_ctx.has_history() {
                app.go_back();
            }
        }
        KeyCode::Char('y') => {
            handle_yank(app);
        }

        // Tab navigation
        KeyCode::Char('1') => app.select_tab(ViewTab::Overview),
        // Number keys 1-9: positional tab selection based on profile
        KeyCode::Char(c @ '1'..='9') => {
            let idx = (c as usize) - ('1' as usize);
            let tabs = ViewTab::tabs_for_profile(app.bom_profile);
            if let Some(&tab) = tabs.get(idx) {
                app.select_tab(tab);
            }
        }

        KeyCode::Tab if key.modifiers.contains(KeyModifiers::SHIFT) => {
            app.prev_tab();
        }
        KeyCode::BackTab => {
            app.prev_tab();
        }
        KeyCode::Tab => {
            app.next_tab();
        }

        // View-specific keys
        _ => handle_view_key(app, key),
    }
}

fn handle_view_key(app: &mut ViewApp, key: KeyEvent) {
    // Handle component detail tab switching when right panel is focused
    if app.focus_panel == FocusPanel::Right
        && app.selected_component.is_some()
        && app.active_tab == ViewTab::Tree
    {
        match key.code {
            KeyCode::Char('[') => {
                app.prev_component_tab();
                return;
            }
            KeyCode::Char(']') => {
                app.next_component_tab();
                return;
            }
            // Number keys 1-4 for direct component detail tab selection
            KeyCode::Char('!') => {
                app.select_component_tab(ComponentDetailTab::Overview);
                return;
            }
            KeyCode::Char('@') => {
                app.select_component_tab(ComponentDetailTab::Identifiers);
                return;
            }
            KeyCode::Char('#') => {
                app.select_component_tab(ComponentDetailTab::Vulnerabilities);
                return;
            }
            KeyCode::Char('$') => {
                app.select_component_tab(ComponentDetailTab::Dependencies);
                return;
            }
            _ => {}
        }
    }

    match key.code {
        // Navigation — j/k are sacred: no tab may shadow them.
        KeyCode::Up | KeyCode::Char('k') => {
            app.navigate_up();
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.navigate_down();
        }
        KeyCode::PageUp => {
            app.page_up();
        }
        KeyCode::PageDown => {
            app.page_down();
        }
        KeyCode::Home => {
            app.go_first();
        }
        KeyCode::End | KeyCode::Char('G') => {
            app.go_last();
        }

        // Actions
        KeyCode::Enter => {
            if app.active_tab == ViewTab::Source {
                app.source_state.ensure_flat_cache();
                // Resolve the current item — works for both tree and raw mode
                let action = source_enter_action(app);
                match action {
                    Some(SourceEnterAction::ToggleExpand(node_id)) => {
                        app.source_state.toggle_expand(&node_id);
                    }
                    Some(SourceEnterAction::Link(link)) => {
                        app.push_current_breadcrumb(link.display_label.clone());
                        app.ensure_tab_visible(link.tab);
                        match link.tab {
                            ViewTab::Tree => {
                                app.selected_component = Some(link.entity_id.clone());
                                app.component_tab = ComponentDetailTab::Overview;
                                app.focus_panel = FocusPanel::Right;
                                app.jump_to_component_in_tree(&link.entity_id);
                            }
                            ViewTab::Vulnerabilities => {
                                app.jump_to_vuln_by_id(&link.entity_id);
                            }
                            _ => {}
                        }
                        app.active_tab = link.tab;
                        app.set_status_message(format!(
                            "\u{2192} {} (Backspace to return)",
                            link.display_label
                        ));
                    }
                    None => {}
                }
            } else {
                app.handle_enter();
            }
        }
        KeyCode::Char(' ') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Tree {
                app.source_state.ensure_flat_cache();
                if let Some(item) = app
                    .source_state
                    .cached_flat_items
                    .get(app.source_state.selected)
                    && item.is_expandable
                {
                    let node_id = item.node_id.clone();
                    app.source_state.toggle_expand(&node_id);
                }
            }
        }
        // 'l' or Right arrow with Ctrl to toggle focus between panels
        KeyCode::Char('p') if app.active_tab == ViewTab::Vulnerabilities => {
            // Previous affected component for multi-component vulns
            if let Some(cache) = &app.vuln_state.cached_data.clone() {
                if let Some(vuln) = app.vuln_state.get_selected_vuln_row(cache) {
                    let total = vuln.affected_component_ids.len();
                    if total > 1 {
                        let new_idx = if app.vuln_state.inspect_component_idx == 0 {
                            total - 1
                        } else {
                            app.vuln_state.inspect_component_idx - 1
                        };
                        app.vuln_state.inspect_component_idx = new_idx;
                        let comp_name = vuln
                            .affected_components
                            .get(new_idx)
                            .map(|s| s.as_str())
                            .unwrap_or("?");
                        app.set_status_message(format!(
                            "Component {}/{total}: {comp_name}",
                            new_idx + 1
                        ));
                    } else {
                        app.toggle_focus();
                    }
                } else {
                    app.toggle_focus();
                }
            } else {
                app.toggle_focus();
            }
        }
        KeyCode::Char('p') => {
            app.toggle_focus();
        }

        // View-specific (`g` toggles grouping on Tree/Vulns/Licenses/Compliance,
        // and jumps to the first row on every other tab to match `G` / `Home`).
        KeyCode::Char('g') => match app.active_tab {
            ViewTab::Tree => app.toggle_tree_grouping(),
            ViewTab::Vulnerabilities => app.vuln_state.toggle_group(),
            ViewTab::Licenses => app.license_state.toggle_group(),
            ViewTab::Compliance => app.compliance_state.toggle_grouped(),
            _ => app.go_first(),
        },
        // Scroll detail panes (K/J) — plus the Vulnerabilities KEV toggle,
        // which lives on capital 'K' so plain 'k' stays pure navigation.
        KeyCode::Char('K') => match app.active_tab {
            ViewTab::Tree => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_sub(1);
            }
            ViewTab::Licenses => app.license_state.scroll_components_up(),
            ViewTab::Dependencies => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_sub(1);
            }
            ViewTab::Compliance => app.compliance_state.affected_scroll_up(),
            // KEV-only filter toggle — mirrors diff-mode VulnFilter::Kev.
            ViewTab::Vulnerabilities => app.vuln_state.toggle_kev_filter(),
            ViewTab::Models => {
                app.models_detail_scroll = app.models_detail_scroll.saturating_sub(1);
            }
            ViewTab::Datasets => {
                app.datasets_detail_scroll = app.datasets_detail_scroll.saturating_sub(1);
            }
            _ => {}
        },
        KeyCode::Char('J') => match app.active_tab {
            ViewTab::Tree => {
                app.component_detail_scroll = app.component_detail_scroll.saturating_add(1);
            }
            ViewTab::Licenses => {
                let visible = app.license_state.component_visible_rows.max(1);
                app.license_state.scroll_components_down(visible);
            }
            ViewTab::Dependencies => {
                app.dependency_state.detail_scroll =
                    app.dependency_state.detail_scroll.saturating_add(1);
            }
            ViewTab::Compliance => {
                // Max lines is approximate — the panel will clamp
                app.compliance_state.affected_scroll_down(500);
            }
            ViewTab::Models => {
                app.models_detail_scroll = app.models_detail_scroll.saturating_add(1);
            }
            ViewTab::Datasets => {
                app.datasets_detail_scroll = app.datasets_detail_scroll.saturating_add(1);
            }
            _ => {}
        },
        KeyCode::Char('m') => {
            if app.active_tab == ViewTab::Source {
                app.source_state.toggle_bookmark();
            } else if app.active_tab == ViewTab::Tree {
                app.toggle_bookmark();
            }
        }
        KeyCode::Char('f') => match app.active_tab {
            ViewTab::Tree => app.toggle_tree_filter(),
            ViewTab::Vulnerabilities => app.vuln_state.toggle_filter(),
            ViewTab::Compliance => {
                app.compliance_state.severity_filter = app.compliance_state.severity_filter.next();
                app.compliance_state.selected_violation = 0;
                app.compliance_state.scroll_offset = 0;
            }
            ViewTab::Source if app.source_state.view_mode == SourceViewMode::Tree => {
                app.source_state.cycle_filter_type();
            }
            _ => {}
        },
        KeyCode::Char('s') => match app.active_tab {
            ViewTab::Vulnerabilities => app.vuln_state.toggle_sort(),
            ViewTab::Algorithms => {
                app.algorithm_sort_by = app.algorithm_sort_by.next();
            }
            _ => {}
        },
        KeyCode::Char('d') => {
            if app.active_tab == ViewTab::Vulnerabilities {
                app.vuln_state.toggle_deduplicate();
            }
        }
        KeyCode::Char('o') if app.active_tab == ViewTab::Vulnerabilities => {
            let vuln_id = app
                .vuln_state
                .cached_data
                .as_ref()
                .and_then(|cache| app.vuln_state.get_selected_vuln_row(cache))
                .map(|v| v.vuln_id.clone());
            if let Some(id) = vuln_id {
                if let Some(url) = crate::tui::security::cve_url(&id) {
                    match crate::tui::security::open_in_browser(&url) {
                        Ok(()) => app.set_status_message(format!("Opened {url}")),
                        Err(e) => app.set_status_message(format!("Could not open URL: {e}")),
                    }
                } else {
                    app.set_status_message(format!("No advisory URL for {id}"));
                }
            } else {
                app.set_status_message("Select a vulnerability row to open its advisory");
            }
        }
        KeyCode::Char('i') if app.active_tab == ViewTab::Vulnerabilities => {
            // Inspect: jump to component in Tree tab (works on vuln rows and component group headers)
            if let Some(cache) = &app.vuln_state.cached_data.clone()
                && let Some((comp_id, target_label)) = app.vuln_state.get_nav_component_id(cache)
            {
                app.push_current_breadcrumb(target_label.clone());
                app.ensure_tab_visible(ViewTab::Tree);
                app.selected_component = Some(comp_id.clone());
                app.component_tab = ComponentDetailTab::Overview;
                app.active_tab = ViewTab::Tree;
                app.focus_panel = FocusPanel::Right;
                app.jump_to_component_in_tree(&comp_id);
                let vuln = app.vuln_state.get_selected_vuln_row(cache);
                let total = vuln.map_or(1, |v| v.affected_component_ids.len());
                let idx = app.vuln_state.inspect_component_idx + 1;
                if total > 1 {
                    app.set_status_message(format!(
                        "→ {target_label} [{idx}/{total}] (Backspace to return; n/p in Vulnerabilities)"
                    ));
                } else {
                    app.set_status_message(format!("→ {target_label} (Backspace to return)"));
                }
            }
        }
        KeyCode::Char('n') if app.active_tab == ViewTab::Vulnerabilities => {
            // Next affected component for multi-component vulns
            if let Some(cache) = &app.vuln_state.cached_data.clone()
                && let Some(vuln) = app.vuln_state.get_selected_vuln_row(cache)
            {
                let total = vuln.affected_component_ids.len();
                if total > 1 {
                    let new_idx = (app.vuln_state.inspect_component_idx + 1) % total;
                    app.vuln_state.inspect_component_idx = new_idx;
                    let comp_name = vuln
                        .affected_components
                        .get(new_idx)
                        .map(|s| s.as_str())
                        .unwrap_or("?");
                    app.set_status_message(format!(
                        "Component {}/{total}: {comp_name}",
                        new_idx + 1
                    ));
                }
            }
        }
        KeyCode::Char('c') if app.active_tab == ViewTab::Dependencies => {
            // Jump to selected dependency's component in the Tree tab
            if let Some(node_id) = app.get_selected_dependency_node_id() {
                app.push_current_breadcrumb(node_id.clone());
                app.ensure_tab_visible(ViewTab::Tree);
                app.selected_component = Some(node_id.clone());
                app.active_tab = ViewTab::Tree;
                app.component_tab = ComponentDetailTab::Overview;
                app.focus_panel = FocusPanel::Right;
                app.jump_to_component_in_tree(&node_id);
            }
        }
        // Reverse navigation: jump to Source tab for the selected entity
        KeyCode::Char('S')
            if matches!(
                app.active_tab,
                ViewTab::Tree | ViewTab::Vulnerabilities | ViewTab::Dependencies
            ) =>
        {
            let ref_value = match app.active_tab {
                ViewTab::Tree => {
                    let active_id = match app.get_selected_tree_node() {
                        Some(super::app::SelectedTreeNode::Component(id)) => Some(id),
                        Some(super::app::SelectedTreeNode::Group(_)) => None,
                        None => app.selected_component.clone(),
                    };
                    active_id.and_then(|comp_id| {
                        app.sbom
                            .components
                            .iter()
                            .find(|(id, _)| id.value() == comp_id)
                            .map(|(_, c)| (c.identifiers.format_id.clone(), comp_id))
                    })
                }
                ViewTab::Vulnerabilities => app
                    .vuln_state
                    .cached_data
                    .as_ref()
                    .and_then(|cache| app.vuln_state.get_selected_vuln_row(cache))
                    .map(|v| (v.vuln_id.clone(), v.vuln_id.clone())),
                ViewTab::Dependencies => app.get_selected_dependency_node_id().and_then(|nid| {
                    app.sbom
                        .components
                        .iter()
                        .find(|(id, _)| id.value() == nid)
                        .map(|(_, c)| (c.identifiers.format_id.clone(), nid))
                }),
                _ => None,
            };
            if let Some((format_id, label)) = ref_value {
                if let Some(source_idx) = app.find_source_item_for_ref(&format_id) {
                    app.push_current_breadcrumb(label.clone());
                    app.source_state.selected = source_idx;
                    app.source_state.view_mode = SourceViewMode::Tree;
                    // Ensure the item is visible by adjusting scroll
                    if source_idx < app.source_state.scroll_offset
                        || source_idx
                            >= app.source_state.scroll_offset + app.source_state.viewport_height
                    {
                        app.source_state.scroll_offset =
                            source_idx.saturating_sub(app.source_state.viewport_height / 3);
                    }
                    app.active_tab = ViewTab::Source;
                    app.set_status_message(format!("Source: {label} (Backspace to return)"));
                } else {
                    app.set_status_message("Reference not found in source".to_string());
                }
            }
        }
        KeyCode::Char('w') if app.active_tab == ViewTab::Source => {
            app.toggle_focus();
        }
        KeyCode::Char('n') if app.active_tab == ViewTab::Source => {
            app.source_state.next_search_match();
        }
        KeyCode::Char('N') if app.active_tab == ViewTab::Source => {
            app.source_state.prev_search_match();
        }
        // Source: Line numbers toggle
        KeyCode::Char('I') if app.active_tab == ViewTab::Source => {
            app.source_state.toggle_line_numbers();
        }
        // Source: Word wrap toggle (raw mode only)
        KeyCode::Char('W') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Raw {
                app.source_state.toggle_word_wrap();
            }
        }
        // Source: Next bookmark
        KeyCode::Char('\'') if app.active_tab == ViewTab::Source => {
            app.source_state.next_bookmark();
        }
        // Source: Copy JSON path
        KeyCode::Char('c') if app.active_tab == ViewTab::Source => {
            app.source_state.ensure_flat_cache();
            if let Some(item) = app
                .source_state
                .cached_flat_items
                .get(app.source_state.selected)
            {
                let path = item.node_id.clone();
                if crate::tui::clipboard::copy_to_clipboard(&path) {
                    app.set_status_message(format!("Copied path: {path}"));
                }
            }
        }
        // Source: Export content
        KeyCode::Char('E') if app.active_tab == ViewTab::Source => {
            let content = app.source_state.get_full_content();
            let result = crate::tui::export::export_source_content(
                &content,
                "source",
                app.export_template.as_deref(),
            );
            app.set_status_message(result.message);
        }
        // Source: Sort cycle (tree mode only)
        KeyCode::Char('S') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Tree {
                app.source_state.cycle_sort();
            }
        }
        // Source: Toggle fold at current line (raw mode)
        KeyCode::Char('z') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Raw {
                app.source_state.toggle_fold();
            }
        }
        // Source: Fold all top-level / Unfold all (raw mode)
        KeyCode::Char('Z') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Raw {
                if app.source_state.folded_lines.is_empty() {
                    app.source_state.fold_all_top_level();
                } else {
                    app.source_state.unfold_all();
                }
            }
        }
        // Source: Jump to matching bracket (raw mode)
        KeyCode::Char('%') if app.active_tab == ViewTab::Source => {
            if app.source_state.view_mode == SourceViewMode::Raw {
                app.source_state.jump_to_matching_bracket();
            }
        }
        // Source: Toggle indent guides
        KeyCode::Char('|') if app.active_tab == ViewTab::Source => {
            app.source_state.show_indent_guides = !app.source_state.show_indent_guides;
        }
        KeyCode::Char('v') => {
            if app.active_tab == ViewTab::Quality {
                app.quality_state.toggle_view();
            } else if app.active_tab == ViewTab::Source {
                app.source_state.toggle_view_mode();
            }
        }

        // Left/Right for tree expand/collapse or compliance standard switching
        KeyCode::Left | KeyCode::Char('h') => {
            match app.active_tab {
                ViewTab::Tree => {
                    // Collapse current node or go to parent
                    if let Some(node_id) = get_selected_node_id(app)
                        && app.tree_state.is_expanded(&node_id)
                    {
                        app.tree_state.collapse(&node_id);
                    }
                }
                ViewTab::Dependencies => {
                    // Collapse current dependency node
                    if let Some(node_id) = app.get_selected_dependency_node_id()
                        && app.dependency_state.is_expanded(&node_id)
                    {
                        app.dependency_state.expanded.remove(&node_id);
                    }
                }
                ViewTab::Compliance => {
                    // Switch to previous compliance standard
                    app.compliance_state.prev_standard();
                }
                ViewTab::Source => {
                    if app.source_state.view_mode == SourceViewMode::Raw {
                        app.source_state.scroll_left();
                    } else {
                        app.source_state.ensure_flat_cache();
                        if let Some(item) = app
                            .source_state
                            .cached_flat_items
                            .get(app.source_state.selected)
                            && item.is_expandable
                            && item.is_expanded
                        {
                            let node_id = item.node_id.clone();
                            app.source_state.toggle_expand(&node_id);
                        }
                    }
                }
                _ => {}
            }
        }
        KeyCode::Char('E') if app.active_tab == ViewTab::Vulnerabilities => {
            // Expand all vuln groups — use cached display items
            let labels: Vec<String> = app
                .vuln_state
                .cached_display_items
                .iter()
                .filter_map(|item| match item {
                    super::views::VulnDisplayItem::GroupHeader { label, .. } => Some(label.clone()),
                    _ => None,
                })
                .collect();
            app.vuln_state.expand_all_groups(&labels);
            // Rebuild to reveal sub-groups, then expand those too
            app.vuln_state.rebuild_display_items();
            let sub_labels: Vec<String> = app
                .vuln_state
                .cached_display_items
                .iter()
                .filter_map(|item| match item {
                    super::views::VulnDisplayItem::SubGroupHeader {
                        parent_label,
                        label,
                        ..
                    } => Some(format!("{parent_label}::{label}")),
                    _ => None,
                })
                .collect();
            if !sub_labels.is_empty() {
                app.vuln_state.expand_all_groups(&sub_labels);
                app.vuln_state.rebuild_display_items();
            }
        }
        KeyCode::Char('C') if app.active_tab == ViewTab::Vulnerabilities => {
            // Collapse all vuln groups
            app.vuln_state.collapse_all_groups();
            app.vuln_state.rebuild_display_items();
            // Move selection to nearest group header
            if let Some(pos) =
                app.vuln_state.cached_display_items.iter().position(|item| {
                    matches!(item, super::views::VulnDisplayItem::GroupHeader { .. })
                })
            {
                app.vuln_state.selected = pos;
            }
        }
        // Group jump on }/{ — Tab/BackTab always switch app tabs (the old
        // Tab-guarded arms here were unreachable behind the global Tab arm),
        // and 'n'/'N' are taken on this tab (cycle affected component).
        KeyCode::Char('}') if app.active_tab == ViewTab::Vulnerabilities => {
            // Jump to next group header — use cached display items
            app.vuln_state.jump_next_group_cached();
        }
        KeyCode::Char('{') if app.active_tab == ViewTab::Vulnerabilities => {
            // Jump to previous group header — use cached display items
            app.vuln_state.jump_prev_group_cached();
        }
        // Expand/collapse all dependency nodes ('x'/'X'; 'e' is reserved for export).
        KeyCode::Char('x') if app.active_tab == ViewTab::Dependencies => {
            let all_ids: Vec<String> = app
                .sbom
                .components
                .keys()
                .map(|id| id.value().to_string())
                .collect();
            app.dependency_state.expand_all(&all_ids);
        }
        KeyCode::Char('X') if app.active_tab == ViewTab::Dependencies => {
            app.dependency_state.collapse_all();
        }
        KeyCode::Char('E') if app.active_tab == ViewTab::Compliance => {
            // Export compliance results as JSON
            app.export_compliance(crate::tui::export::ExportFormat::Json);
        }
        // 'l' is NOT bound here: the global arm above consumes it for the
        // legend on every tab, so only the arrow key switches standards.
        KeyCode::Right if app.active_tab == ViewTab::Compliance => {
            // Switch to next compliance standard
            app.compliance_state.next_standard();
        }
        KeyCode::Right => {
            match app.active_tab {
                ViewTab::Tree => {
                    // Expand current node
                    if let Some(node_id) = get_selected_node_id(app) {
                        app.tree_state.expand(&node_id);
                    }
                }
                ViewTab::Dependencies => {
                    // Expand current dependency node
                    if let Some(node_id) = app.get_selected_dependency_node_id() {
                        app.dependency_state.expanded.insert(node_id);
                    }
                }
                ViewTab::Source => {
                    if app.source_state.view_mode == SourceViewMode::Raw {
                        app.source_state.scroll_right();
                    } else {
                        app.source_state.ensure_flat_cache();
                        if let Some(item) = app
                            .source_state
                            .cached_flat_items
                            .get(app.source_state.selected)
                            && item.is_expandable
                            && !item.is_expanded
                        {
                            let node_id = item.node_id.clone();
                            app.source_state.toggle_expand(&node_id);
                        }
                    }
                }
                _ => {}
            }
        }
        KeyCode::Char('H') if app.active_tab == ViewTab::Source => {
            app.source_state.collapse_all();
        }
        KeyCode::Char('L') if app.active_tab == ViewTab::Source => {
            app.source_state.expand_all();
        }
        // Fold depth presets for Source tab: Shift+1/2/3
        KeyCode::Char('!') if app.active_tab == ViewTab::Source => {
            app.source_state.expand_to_depth(1);
        }
        KeyCode::Char('@') if app.active_tab == ViewTab::Source => {
            app.source_state.expand_to_depth(2);
        }
        KeyCode::Char('#') if app.active_tab == ViewTab::Source => {
            app.source_state.expand_to_depth(3);
        }

        _ => {}
    }
}

fn get_selected_node_id(app: &ViewApp) -> Option<String> {
    let nodes = app.build_tree_nodes();
    let mut flat_items: Vec<String> = Vec::new();
    flatten_tree_ids(nodes, &app.tree_state, &mut flat_items);

    flat_items.get(app.tree_state.selected).cloned()
}

fn flatten_tree_ids(
    nodes: &[crate::tui::widgets::TreeNode],
    state: &crate::tui::widgets::TreeState,
    items: &mut Vec<String>,
) {
    for node in nodes {
        items.push(node.id().to_string());
        if state.is_expanded(node.id())
            && let Some(children) = node.children()
        {
            flatten_tree_ids(children, state, items);
        }
    }
}

fn handle_search_key(app: &mut ViewApp, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.stop_search();
        }
        KeyCode::Char('r') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            use crate::tui::app_states::SearchMode;
            app.search_state.mode = match app.search_state.mode {
                SearchMode::Substring => SearchMode::Regex,
                SearchMode::Regex => SearchMode::Substring,
            };
            app.execute_search();
            app.set_status_message(format!("Search mode: {}", app.search_state.mode.label()));
        }
        KeyCode::Enter => {
            // Jump to selected result
            if let Some(result) = app
                .search_state
                .results
                .get(app.search_state.selected)
                .cloned()
            {
                match result {
                    super::app::SearchResult::Component { id, name, .. } => {
                        app.push_current_breadcrumb(name);
                        app.selected_component = Some(id.clone());
                        match app.bom_profile {
                            crate::model::BomProfile::Cbom => {
                                let target_tab = app
                                    .sbom
                                    .components
                                    .values()
                                    .find(|c| c.canonical_id.value() == id)
                                    .and_then(|c| c.crypto_properties.as_ref())
                                    .map_or(ViewTab::Overview, |cp| match cp.asset_type {
                                        crate::model::CryptoAssetType::Algorithm => {
                                            ViewTab::Algorithms
                                        }
                                        crate::model::CryptoAssetType::Certificate => {
                                            ViewTab::Certificates
                                        }
                                        crate::model::CryptoAssetType::RelatedCryptoMaterial => {
                                            ViewTab::Keys
                                        }
                                        crate::model::CryptoAssetType::Protocol => {
                                            ViewTab::Protocols
                                        }
                                        _ => ViewTab::Overview,
                                    });
                                app.active_tab = target_tab;
                                let visible = app.visible_crypto_components(target_tab);
                                if let Some(idx) =
                                    visible.iter().position(|c| c.canonical_id.value() == id)
                                {
                                    match target_tab {
                                        ViewTab::Algorithms => app.algorithms_selected = idx,
                                        ViewTab::Certificates => app.certificates_selected = idx,
                                        ViewTab::Keys => app.keys_selected = idx,
                                        ViewTab::Protocols => app.protocols_selected = idx,
                                        _ => {}
                                    }
                                }
                            }
                            crate::model::BomProfile::AiBom => {
                                // Models and Datasets, including mistyped carriers.
                                // Anything else stays on Overview so the jump does
                                // not land on a tab this profile hides.
                                if !app.jump_to_model_or_dataset(&id) {
                                    app.active_tab = ViewTab::Overview;
                                }
                            }
                            crate::model::BomProfile::Sbom => {
                                app.active_tab = ViewTab::Tree;
                                app.component_tab = ComponentDetailTab::Overview;
                                app.focus_panel = FocusPanel::Right;
                                app.jump_to_component_in_tree(&id);
                            }
                        }
                    }
                    super::app::SearchResult::Vulnerability {
                        id, component_id, ..
                    } => {
                        // Switching profiles re-scores quality_report so the tab bar
                        // and the quality views stay on the same profile.
                        app.push_current_breadcrumb(id.clone());
                        app.selected_component = Some(component_id.clone());
                        app.ensure_tab_visible(ViewTab::Vulnerabilities);
                        app.jump_to_component_in_tree(&component_id);
                        app.active_tab = ViewTab::Vulnerabilities;
                        app.focus_panel = FocusPanel::Left;
                        app.jump_to_vuln_by_id(&id);
                    }
                }
                app.stop_search();
            }
        }
        KeyCode::Up => {
            app.search_state.select_prev();
        }
        KeyCode::Down => {
            app.search_state.select_next();
        }
        KeyCode::Backspace => {
            app.search_state.pop_char();
            app.execute_search();
        }
        KeyCode::Char(c) => {
            app.search_state.push_char(c);
            app.execute_search();
        }
        _ => {}
    }
}

fn handle_export_key(app: &mut ViewApp, key: KeyEvent) {
    use crate::tui::export::ExportFormat;

    let format = match key.code {
        KeyCode::Esc => {
            app.show_export = false;
            return;
        }
        KeyCode::Char('j') => ExportFormat::Json,
        KeyCode::Char('s') => ExportFormat::Sarif,
        KeyCode::Char('m') => ExportFormat::Markdown,
        KeyCode::Char('h') => ExportFormat::Html,
        KeyCode::Char('c') => ExportFormat::Csv,
        _ => return,
    };

    app.show_export = false;
    match app.active_tab {
        ViewTab::Compliance => app.export_compliance(format),
        ViewTab::PqcCompliance => app.export_pqc_compliance(format),
        _ => app.export(format),
    }
}

/// Handle mouse events for `ViewApp`.
pub fn handle_mouse_event(app: &mut ViewApp, mouse: event::MouseEvent) {
    // Ignore mouse input while the terminal-too-small screen is displayed.
    if app
        .last_frame_area
        .is_some_and(|a| crate::tui::widgets::check_terminal_size(a.width, a.height).is_err())
    {
        return;
    }

    // Clear status message on any mouse interaction
    app.clear_status_message();

    // If overlay is showing, allow wheel scrolling in scrollable overlays and
    // close on click instead of bleeding behind the modal.
    if app.has_overlay() {
        match mouse.kind {
            MouseEventKind::Down(event::MouseButton::Left | event::MouseButton::Right) => {
                app.close_overlays();
            }
            MouseEventKind::ScrollUp => {
                if app.show_help {
                    app.help_scroll = app.help_scroll.saturating_sub(2);
                } else if app.search_state.active {
                    app.search_state.select_prev();
                }
            }
            MouseEventKind::ScrollDown => {
                if app.show_help {
                    app.help_scroll = app.help_scroll.saturating_add(2).min(app.help_max_scroll);
                } else if app.search_state.active {
                    app.search_state.select_next();
                }
            }
            _ => {}
        }
        return;
    }

    match mouse.kind {
        MouseEventKind::Down(event::MouseButton::Left) => {
            // Handle click on list items
            let y = mouse.row;
            let x = mouse.column;

            // Tab bar lives on row 1 (with its bottom border on row 2); row 0
            // is the application header and must not trigger tab switches.
            if y == 1 || y == 2 {
                handle_tab_click(app, x);
                return;
            }

            // Enforce bottom Y-bounds: status bar is `height - 2`, footer is
            // `height - 1`, and the list block's bottom border is `height - 3`.
            let content_bottom = app
                .last_frame_area
                .map_or(u16::MAX, |a| a.height.saturating_sub(3));

            // The Source list is read through the rows its last frame
            // drew: its first row is not at a fixed place (a path line may
            // come first) and the text view does not always draw from the
            // scroll position on. The click selects the row under the
            // pointer and gives the list the focus.
            if app.active_tab == ViewTab::Source {
                if let Some(row) = crate::tui::shared::source::row_at(&app.source_state, x, y) {
                    app.source_state.select_row(row);
                    app.focus_panel = FocusPanel::Left;
                }
                return;
            }

            // Respect pane X-bounds so clicking the right detail pane focuses it
            // rather than mutating selection in the left list.
            if let Some(left_pct) = view_left_pane_percent(app.active_tab)
                && app.last_frame_width > 0
                && x >= app.last_frame_width * left_pct / 100
            {
                if matches!(
                    app.active_tab,
                    ViewTab::Tree | ViewTab::Vulnerabilities | ViewTab::Dependencies
                ) && y < content_bottom
                {
                    app.focus_panel = FocusPanel::Right;
                }
                return;
            }

            if let Some(body_start) = view_list_body_start(app.active_tab)
                && y >= body_start
                && y < content_bottom
            {
                let row = (y - body_start) as usize;
                handle_list_click(app, row, x);
            }
        }
        MouseEventKind::ScrollDown => {
            if handle_view_detail_wheel(app, mouse.column, false) {
                return;
            }
            if app.active_tab == ViewTab::Source {
                app.source_state.select_next();
            } else {
                app.navigate_down();
            }
        }
        MouseEventKind::ScrollUp => {
            if handle_view_detail_wheel(app, mouse.column, true) {
                return;
            }
            if app.active_tab == ViewTab::Source {
                app.source_state.select_prev();
            } else {
                app.navigate_up();
            }
        }
        _ => {}
    }
}

/// Left master-pane width percentage for split ViewApp tabs (for mouse X-bounds).
const fn view_left_pane_percent(tab: ViewTab) -> Option<u16> {
    match tab {
        ViewTab::Tree
        | ViewTab::Vulnerabilities
        | ViewTab::Licenses
        | ViewTab::Dependencies
        | ViewTab::Compliance => Some(55),
        ViewTab::Algorithms | ViewTab::Certificates | ViewTab::Keys | ViewTab::Protocols => {
            Some(45)
        }
        ViewTab::Models | ViewTab::Datasets => Some(40),
        _ => None,
    }
}

/// If the pointer is hovering over a scrollable right-hand detail panel, scroll
/// that detail pane and return `true`.
fn handle_view_detail_wheel(app: &mut ViewApp, x: u16, up: bool) -> bool {
    let Some(left_pct) = view_left_pane_percent(app.active_tab) else {
        return false;
    };
    if app.last_frame_width == 0 || x < app.last_frame_width * left_pct / 100 {
        return false;
    }
    match app.active_tab {
        ViewTab::Tree => {
            app.component_detail_scroll = if up {
                app.component_detail_scroll.saturating_sub(2)
            } else {
                app.component_detail_scroll.saturating_add(2)
            };
            true
        }
        ViewTab::Vulnerabilities => {
            for _ in 0..2 {
                if up {
                    app.vuln_state.detail_scroll_up();
                } else {
                    app.vuln_state.detail_scroll_down();
                }
            }
            true
        }
        ViewTab::Compliance => {
            for _ in 0..2 {
                if up {
                    app.compliance_state.affected_scroll_up();
                } else {
                    app.compliance_state.affected_scroll_down(500);
                }
            }
            true
        }
        ViewTab::Dependencies => {
            app.dependency_state.detail_scroll = if up {
                app.dependency_state.detail_scroll.saturating_sub(2)
            } else {
                app.dependency_state.detail_scroll.saturating_add(2)
            };
            true
        }
        ViewTab::Licenses => {
            if up {
                app.license_state.scroll_components_up();
            } else {
                let visible = app.license_state.component_visible_rows.max(1);
                app.license_state.scroll_components_down(visible);
            }
            true
        }
        ViewTab::Models => {
            app.models_detail_scroll = if up {
                app.models_detail_scroll.saturating_sub(2)
            } else {
                app.models_detail_scroll.saturating_add(2)
            };
            true
        }
        ViewTab::Datasets => {
            app.datasets_detail_scroll = if up {
                app.datasets_detail_scroll.saturating_sub(2)
            } else {
                app.datasets_detail_scroll.saturating_add(2)
            };
            true
        }
        _ => false,
    }
}

/// Handle click on tab bar
fn handle_tab_click(app: &mut ViewApp, x: u16) {
    // Shared geometry with the last render (windowed): marker clicks select
    // the adjacent hidden tab, mirroring diff mode.
    let tabs = ViewTab::tabs_for_profile(app.bom_profile);
    let labels: Vec<String> = tabs
        .iter()
        .enumerate()
        .map(|(i, tab)| format!("[{}] {} ", i + 1, tab.title()))
        .collect();
    match crate::tui::shared::tab_bar_hit_windowed(&labels, app.tab_window, 0, 3, x) {
        crate::tui::shared::TabHit::Tab(idx) => {
            if let Some(&tab) = tabs.get(idx) {
                app.select_tab(tab);
            }
        }
        crate::tui::shared::TabHit::PrevMarker => {
            if let Some(prev) = app.tab_window.start.checked_sub(1)
                && let Some(&tab) = tabs.get(prev)
            {
                app.select_tab(tab);
            }
        }
        crate::tui::shared::TabHit::NextMarker => {
            if let Some(&tab) = tabs.get(app.tab_window.end) {
                app.select_tab(tab);
            }
        }
        crate::tui::shared::TabHit::Miss => {}
    }
}

/// Absolute frame row of the first selectable list item, for tabs whose list origin
/// is fixed *and* whose scroll offset is persisted render-exact. Returns `None` for
/// tabs where mouse selection is intentionally gated as a no-op.
///
/// Content starts at row 3 (header `Length(1)` + tabs `Length(2)`, see `view/ui.rs`);
/// each value below adds that tab's fixed chrome (verified against the `view_*`
/// render snapshots). Source is handled before this (through the rows its last
/// frame drew).
fn view_list_body_start(tab: ViewTab) -> Option<u16> {
    match tab {
        ViewTab::Tree => Some(5),         // + filter bar (1) + block top border (1)
        ViewTab::Licenses => Some(8),     // + filter/stats (3) + border (1) + table header (1)
        ViewTab::Dependencies => Some(6), // + toolbar (2) + block top border (1)
        // CBOM & AI-BOM split-pane lists: content row 3 + block top border (1)
        ViewTab::Algorithms
        | ViewTab::Certificates
        | ViewTab::Keys
        | ViewTab::Protocols
        | ViewTab::Models
        | ViewTab::Datasets => Some(4),
        ViewTab::Overview
        | ViewTab::Vulnerabilities
        | ViewTab::Quality
        | ViewTab::Compliance
        | ViewTab::Source
        | ViewTab::Crypto
        | ViewTab::PqcCompliance
        | ViewTab::AiReadiness => None,
    }
}

/// Select the list item under a click. `row` is the click's row within the list body;
/// the tab's scroll offset is added to get the absolute item index. Only the tabs
/// whitelisted by [`view_list_body_start`] reach here.
fn handle_list_click(app: &mut ViewApp, row: usize, _x: u16) {
    match app.active_tab {
        ViewTab::Tree => {
            app.focus_panel = FocusPanel::Left;
            let nodes = app.build_tree_nodes();
            let mut flat_count = 0;
            count_visible_tree_nodes(nodes, &app.tree_state, &mut flat_count);
            let idx = app.tree_state.offset + row;
            if idx < flat_count {
                app.tree_state.selected = idx;
                app.component_detail_scroll = 0;
                app.sync_selected_component_from_tree();
            }
        }
        ViewTab::Licenses => {
            let idx = app.license_state.scroll_offset + row;
            if idx < app.license_state.total {
                app.license_state.selected = idx;
                app.license_state.reset_component_scroll();
            }
        }
        ViewTab::Dependencies => {
            app.focus_panel = FocusPanel::Left;
            let idx = app.dependency_state.scroll_offset + row;
            if idx < app.dependency_state.total {
                if app.dependency_state.selected != idx {
                    app.dependency_state.detail_scroll = 0;
                }
                app.dependency_state.selected = idx;
            }
        }
        ViewTab::Algorithms => {
            let total = app.visible_crypto_components(ViewTab::Algorithms).len();
            let idx = app.algorithms_list_offset + row;
            if idx < total {
                app.algorithms_selected = idx;
            }
        }
        ViewTab::Certificates => {
            let total = app.visible_crypto_components(ViewTab::Certificates).len();
            let idx = app.certificates_list_offset + row;
            if idx < total {
                app.certificates_selected = idx;
            }
        }
        ViewTab::Keys => {
            let total = app.visible_crypto_components(ViewTab::Keys).len();
            let idx = app.keys_list_offset + row;
            if idx < total {
                app.keys_selected = idx;
            }
        }
        ViewTab::Protocols => {
            let total = app.visible_crypto_components(ViewTab::Protocols).len();
            let idx = app.protocols_list_offset + row;
            if idx < total {
                app.protocols_selected = idx;
            }
        }
        ViewTab::Models => {
            let total = app.ml_model_count();
            let idx = app.models_list_offset + row;
            if idx < total {
                app.models_selected = idx;
                app.models_detail_scroll = 0;
            }
        }
        ViewTab::Datasets => {
            let total = app.dataset_count();
            let idx = app.datasets_list_offset + row;
            if idx < total {
                app.datasets_selected = idx;
                app.datasets_detail_scroll = 0;
            }
        }
        // All other tabs are gated at `view_list_body_start` (unreachable here).
        _ => {}
    }
}

/// Get the text that would be copied for the current selection.
///
/// Returns `None` if nothing is selected or the tab has no copyable item.
///
/// INVARIANT: every arm must resolve through the SAME display-ordered,
/// filtered collection its tab renders — never a re-derived or re-sorted
/// list — so the clipboard always receives the item the user is looking at.
pub fn get_yank_text(app: &ViewApp) -> Option<String> {
    fn component_yank_text(comp: &crate::model::Component) -> String {
        if let Some(ref purl) = comp.identifiers.purl {
            purl.clone()
        } else {
            let ver = comp.version.as_deref().unwrap_or("unknown");
            format!("{}@{ver}", comp.name)
        }
    }
    match app.active_tab {
        ViewTab::Tree => {
            // Resolve through the tree cursor (the list the user actually
            // sees): component rows copy purl/name@ver, group rows copy the
            // group label (matching diff mode's copy-any-row behavior).
            match app.get_selected_tree_node()? {
                super::app::SelectedTreeNode::Component(id) => app
                    .sbom
                    .components
                    .iter()
                    .find(|(cid, _)| cid.value() == id)
                    .map(|(_, comp)| component_yank_text(comp)),
                super::app::SelectedTreeNode::Group(id) => {
                    // Group ids carry a namespace prefix ("eco:npm",
                    // "lic:MIT", "type:library"); copy the human label.
                    let label = id
                        .strip_prefix("eco:")
                        .or_else(|| id.strip_prefix("lic:"))
                        .or_else(|| id.strip_prefix("type:"))
                        .unwrap_or(&id)
                        .to_string();
                    Some(label)
                }
            }
        }
        ViewTab::Overview => {
            let comp = app.get_selected_component()?;
            Some(component_yank_text(comp))
        }
        ViewTab::Vulnerabilities => {
            // Same grouped/sorted/deduped display list the table renders.
            let cache = app.vuln_state.cached_data.as_ref()?;
            match app
                .vuln_state
                .cached_display_items
                .get(app.vuln_state.selected)?
            {
                super::views::VulnDisplayItem::Vuln { idx, .. } => {
                    cache.vulns.get(*idx).map(|v| v.vuln_id.clone())
                }
                super::views::VulnDisplayItem::GroupHeader { label, .. }
                | super::views::VulnDisplayItem::SubGroupHeader { label, .. } => {
                    Some(label.clone())
                }
            }
        }
        ViewTab::Dependencies => {
            let node_id = app.get_selected_dependency_node_id()?;
            Some(
                app.sbom
                    .components
                    .iter()
                    .find(|(id, _)| id.value() == node_id)
                    .map_or(node_id, |(_, comp)| comp.name.clone()),
            )
        }
        ViewTab::Licenses => {
            // Same count-desc list (including the synthetic "Unknown" bucket)
            // the table renders — NOT a fresh alphabetical rebuild.
            let license_data = super::views::build_license_data_from_app(app);
            license_data
                .get(app.license_state.selected)
                .map(|(license, _, _)| license.clone())
        }
        ViewTab::Quality => app
            .quality_report
            .recommendations
            .get(app.quality_state.selected_recommendation)
            .map(|rec| rec.message.clone()),
        ViewTab::Compliance => {
            let results = app.compliance_results.as_ref()?;
            let result = results.get(app.compliance_state.selected_standard)?;
            if app.compliance_state.grouped {
                let groups =
                    super::views::build_groups(result, app.compliance_state.severity_filter);
                groups
                    .get(app.compliance_state.selected_violation)
                    .map(|g| format!("{} ({})", g.pattern, g.violations.len()))
            } else {
                let violations: Vec<_> = result
                    .violations
                    .iter()
                    .filter(|v| app.compliance_state.severity_filter.matches(v.severity))
                    .collect();
                violations
                    .get(app.compliance_state.selected_violation)
                    .map(|v| v.message.clone())
            }
        }
        ViewTab::Source => match app.source_state.view_mode {
            SourceViewMode::Tree => {
                // Need to ensure flat cache is warm — it normally is from rendering
                // but we can't call ensure_flat_cache on an immutable ref.
                // The cache is already warm from the last render, so read directly.
                app.source_state
                    .cached_flat_items
                    .get(app.source_state.selected)
                    .map(|item| {
                        if !item.value_preview.is_empty() {
                            let v = &item.value_preview;
                            if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                                v[1..v.len() - 1].to_string()
                            } else {
                                v.clone()
                            }
                        } else {
                            item.node_id.clone()
                        }
                    })
            }
            SourceViewMode::Raw => app
                .source_state
                .raw_lines
                .get(app.source_state.selected)
                .map(|line| line.trim().to_string()),
        },
        ViewTab::Crypto
        | ViewTab::Algorithms
        | ViewTab::Certificates
        | ViewTab::Keys
        | ViewTab::Protocols => {
            // Per-tab asset filter + sort, exactly as the renderers build it.
            let visible = app.visible_crypto_components(app.active_tab);
            let selected = app
                .active_crypto_selected()
                .min(visible.len().saturating_sub(1));
            visible.get(selected).map(|c| c.name.clone())
        }
        ViewTab::Models => {
            let models = app.visible_models();
            let selected = app.models_selected.min(models.len().saturating_sub(1));
            models
                .get(selected)
                .map(|c| c.identifiers.purl.clone().unwrap_or_else(|| c.name.clone()))
        }
        ViewTab::Datasets => {
            let datasets = app.visible_datasets();
            let selected = app.datasets_selected.min(datasets.len().saturating_sub(1));
            datasets
                .get(selected)
                .map(|c| c.identifiers.purl.clone().unwrap_or_else(|| c.name.clone()))
        }
        ViewTab::PqcCompliance | ViewTab::AiReadiness => None,
    }
}

/// Handle `y` / `Ctrl+C` to copy the focused item to clipboard.
fn handle_yank(app: &mut ViewApp) {
    // The Tree yank path resolves through the cached tree nodes; warm the
    // cache so a yank fired before the first render still resolves.
    if app.active_tab == ViewTab::Tree {
        app.ensure_tree_cache();
    }
    let Some(text) = get_yank_text(app) else {
        if app.active_tab == ViewTab::Source {
            app.set_status_message("Shift+drag to select text, then Cmd/Ctrl+C");
        } else {
            app.set_status_message("Nothing selected to copy");
        }
        return;
    };

    if crate::tui::clipboard::copy_to_clipboard(&text) {
        let display = if text.len() > 50 {
            let end = crate::tui::shared::floor_char_boundary(&text, 47);
            format!("{}...", &text[..end])
        } else {
            text
        };
        app.set_status_message(format!("Copied: {display}"));
    } else {
        app.set_status_message("Failed to copy to clipboard");
    }
}

/// Count visible tree nodes for click handling
fn count_visible_tree_nodes(
    nodes: &[crate::tui::widgets::TreeNode],
    state: &crate::tui::widgets::TreeState,
    count: &mut usize,
) {
    for node in nodes {
        *count += 1;
        if state.is_expanded(node.id())
            && let Some(children) = node.children()
        {
            count_visible_tree_nodes(children, state, count);
        }
    }
}
