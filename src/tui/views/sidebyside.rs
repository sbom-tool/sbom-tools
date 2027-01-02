//! Side-by-side diff view similar to difftastic.
//!
//! This view supports three modes:
//! - Grouped: Changes organized by type (removed, modified, added)
//! - Aligned: Components aligned on same row for direct comparison
//! - Unified: Matches removed+added by name to show version upgrades/downgrades

use crate::diff::{ChangeType, DiffResult};
use crate::tui::app::{AlignmentMode, AppMode};
use crate::tui::app_states::{AlignedRow, ChangeTypeFilter, UnifiedChangeType, UnifiedEntry};
use crate::tui::render_context::RenderContext;
use crate::tui::security::{VersionChange, detect_version_downgrade};
use crate::tui::theme::colors;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
};

/// Inline diff span for character-level highlighting
#[derive(Debug, Clone)]
pub struct DiffSpan {
    pub text: String,
    pub style: DiffSpanStyle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffSpanStyle {
    Unchanged,
    Removed,
    Added,
}

/// Semver bump level for sorting upgrades
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SemverBump {
    Major,
    Minor,
    Patch,
    Unknown,
}

/// Render side-by-side diff view
pub fn render_sidebyside(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    match ctx.mode {
        AppMode::Diff => render_diff_sidebyside(frame, area, ctx),
        // Multi-comparison modes have their own views
        AppMode::MultiDiff | AppMode::Timeline | AppMode::Matrix => {
            crate::tui::widgets::render_empty_state_enhanced(
                frame,
                area,
                "⇔",
                "Side-by-side view is only available in Diff mode",
                Some("This mode compares exactly two SBOMs"),
                None,
            );
        }
    }
}

fn render_diff_sidebyside(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    // Handle search input mode
    if ctx.side_by_side.search_active {
        render_with_search_input(frame, area, ctx);
        return;
    }

    // Handle component detail modal
    if ctx.side_by_side.show_detail_modal {
        render_with_detail_modal(frame, area, ctx);
        return;
    }

    // Normal rendering based on alignment mode
    match ctx.side_by_side.alignment_mode {
        AlignmentMode::Grouped => render_grouped_mode(frame, area, ctx),
        AlignmentMode::Aligned => render_aligned_mode(frame, area, ctx),
        AlignmentMode::Unified => render_unified_mode(frame, area, ctx),
    }
}

fn render_grouped_mode(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    // Split into context bar and panels
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // Context bar
            Constraint::Min(10),   // Panels
        ])
        .split(area);

    // Render context bar
    render_sidebyside_context_bar(frame, main_chunks[0], ctx);

    // Split panels area into left, divider, right
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(49),
            Constraint::Length(2),
            Constraint::Percentage(49),
        ])
        .split(main_chunks[1]);

    let left_area = chunks[0];
    let divider_area = chunks[1];
    let right_area = chunks[2];

    // Get SBOM names
    let old_name = ctx
        .old_sbom
        .and_then(|s| s.document.name.clone())
        .unwrap_or_else(|| "Old SBOM".to_string());
    let new_name = ctx
        .new_sbom
        .and_then(|s| s.document.name.clone())
        .unwrap_or_else(|| "New SBOM".to_string());

    // Track which panel is focused
    let focus_right = ctx.side_by_side.focus_right;

    // Render left panel (old)
    render_old_panel(frame, left_area, ctx, &old_name, !focus_right);

    // Render divider with focus indicator
    render_divider(frame, divider_area, focus_right);

    // Render right panel (new)
    render_new_panel(frame, right_area, ctx, &new_name, focus_right);
}

fn render_aligned_mode(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();

    // Split into context bar and main area
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // Context bar
            Constraint::Min(10),   // Main content
        ])
        .split(area);

    // Render context bar
    render_sidebyside_context_bar(frame, main_chunks[0], ctx);

    // Split main area into left, divider, right
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(49),
            Constraint::Length(2),
            Constraint::Percentage(49),
        ])
        .split(main_chunks[1]);

    let left_area = chunks[0];
    let divider_area = chunks[1];
    let right_area = chunks[2];

    // Aligned rows are built once per frame in `App::prepare_render` and cached.
    let rows = &ctx.side_by_side.aligned_rows;

    // Calculate visible range based on scroll
    let scroll = ctx.side_by_side.left_scroll;
    let visible_height = (left_area.height.saturating_sub(2)) as usize; // Account for borders
    let selected = ctx.side_by_side.selected_row;

    // Get search query for highlighting
    let search_query = ctx.side_by_side.search_query.clone();

    // Build left and right lines
    let mut left_lines: Vec<Line> = vec![];
    let mut right_lines: Vec<Line> = vec![];

    // Get SBOM names for headers
    let old_name = ctx
        .old_sbom
        .and_then(|s| s.document.name.clone())
        .unwrap_or_else(|| "Old SBOM".to_string());
    let new_name = ctx
        .new_sbom
        .and_then(|s| s.document.name.clone())
        .unwrap_or_else(|| "New SBOM".to_string());

    for (idx, row) in rows.iter().enumerate().skip(scroll).take(visible_height) {
        let is_selected = idx == selected;
        let is_search_match = search_query.as_ref().is_some_and(|q| {
            row.left_name.as_ref().is_some_and(|n| n.contains(q))
                || row.right_name.as_ref().is_some_and(|n| n.contains(q))
        });

        let (left_line, right_line) = render_aligned_row(
            row,
            is_selected,
            is_search_match,
            search_query.as_ref(),
            &scheme,
        );
        left_lines.push(left_line);
        right_lines.push(right_line);
    }

    // Render left panel
    let focus_right = ctx.side_by_side.focus_right;
    let left_border_style = if focus_right {
        Style::default().fg(scheme.muted)
    } else {
        Style::default().fg(scheme.removed).bold()
    };

    let left_panel = Paragraph::new(left_lines).block(
        Block::default()
            .title(format!(" {old_name} (Old) "))
            .title_style(Style::default().fg(scheme.removed).bold())
            .borders(Borders::ALL)
            .border_style(left_border_style),
    );
    frame.render_widget(left_panel, left_area);

    // Render divider
    render_aligned_divider(frame, divider_area, rows, scroll, visible_height, &scheme);

    // Render right panel
    let right_border_style = if focus_right {
        Style::default().fg(scheme.added).bold()
    } else {
        Style::default().fg(scheme.muted)
    };

    let right_panel = Paragraph::new(right_lines).block(
        Block::default()
            .title(format!(" {new_name} (New) "))
            .title_style(Style::default().fg(scheme.added).bold())
            .borders(Borders::ALL)
            .border_style(right_border_style),
    );
    frame.render_widget(right_panel, right_area);
}

pub(crate) fn build_aligned_rows(
    result: &DiffResult,
    filter: &ChangeTypeFilter,
) -> Vec<AlignedRow> {
    let mut rows = Vec::new();

    // Add removed components
    if filter.show_removed {
        for comp in &result.components.removed {
            rows.push(AlignedRow {
                left_name: Some(comp.name.clone()),
                left_version: comp.old_version.clone(),
                right_name: None,
                right_version: None,
                change_type: ChangeType::Removed,
                component_id: Some(comp.id.clone()), // Use ID, not name
            });
        }
    }

    // Add modified components (aligned on same row)
    if filter.show_modified {
        for comp in &result.components.modified {
            rows.push(AlignedRow {
                left_name: Some(comp.name.clone()),
                left_version: comp.old_version.clone(),
                right_name: Some(comp.name.clone()),
                right_version: comp.new_version.clone(),
                // The modified stream carries Unchanged inventory entries
                // under --include-unchanged; hard-coding Modified here broke
                // the change-jump filter and the Unchanged style arms.
                change_type: comp.change_type,
                component_id: Some(comp.id.clone()), // Use ID, not name
            });
        }
    }

    // Add added components
    if filter.show_added {
        for comp in &result.components.added {
            rows.push(AlignedRow {
                left_name: None,
                left_version: None,
                right_name: Some(comp.name.clone()),
                right_version: comp.new_version.clone(),
                change_type: ChangeType::Added,
                component_id: Some(comp.id.clone()), // Use ID, not name
            });
        }
    }

    rows
}

/// Build unified entries that match removed+added by name to show version upgrades.
pub(crate) fn build_unified_entries(result: &DiffResult) -> Vec<UnifiedEntry> {
    let mut entries = Vec::new();

    // 1. All modified components are Modified entries
    for comp in &result.components.modified {
        let change_type = match (comp.old_version.as_deref(), comp.new_version.as_deref()) {
            (Some(old), Some(new)) if old != new => match detect_version_downgrade(old, new) {
                VersionChange::Downgrade => UnifiedChangeType::Downgrade,
                VersionChange::Upgrade => UnifiedChangeType::Upgrade,
                VersionChange::NoChange | VersionChange::Unknown => UnifiedChangeType::Modified,
            },
            _ => UnifiedChangeType::Modified,
        };
        entries.push(UnifiedEntry {
            name: comp.name.clone(),
            old_version: comp.old_version.clone(),
            new_version: comp.new_version.clone(),
            change_type,
        });
    }

    // 2. Match removed+added by name to find upgrades/downgrades: each
    // removed component takes the first added component of its name (case
    // ignored) that no earlier one took. The added components wait in a
    // queue per name, so a removed component finds its match without
    // scanning the others.
    let added = &result.components.added;
    let mut waiting: std::collections::HashMap<String, std::collections::VecDeque<usize>> =
        std::collections::HashMap::new();
    for (idx, added_comp) in added.iter().enumerate() {
        waiting
            .entry(added_comp.name.to_lowercase())
            .or_default()
            .push_back(idx);
    }
    let mut matched_added = vec![false; added.len()];

    for removed_comp in &result.components.removed {
        let matched = waiting
            .get_mut(&removed_comp.name.to_lowercase())
            .and_then(std::collections::VecDeque::pop_front);

        if let Some(idx) = matched {
            matched_added[idx] = true;
            let added_comp = &added[idx];
            let change_type = match (
                removed_comp.old_version.as_deref(),
                added_comp.new_version.as_deref(),
            ) {
                (Some(old), Some(new)) => match detect_version_downgrade(old, new) {
                    VersionChange::Downgrade => UnifiedChangeType::Downgrade,
                    _ => UnifiedChangeType::Upgrade,
                },
                _ => UnifiedChangeType::Upgrade,
            };
            entries.push(UnifiedEntry {
                name: removed_comp.name.clone(),
                old_version: removed_comp.old_version.clone(),
                new_version: added_comp.new_version.clone(),
                change_type,
            });
        } else {
            // Unmatched removed
            entries.push(UnifiedEntry {
                name: removed_comp.name.clone(),
                old_version: removed_comp.old_version.clone(),
                new_version: None,
                change_type: UnifiedChangeType::Removed,
            });
        }
    }

    // 3. Remaining unmatched added
    for (idx, comp) in added.iter().enumerate() {
        if !matched_added[idx] {
            entries.push(UnifiedEntry {
                name: comp.name.clone(),
                old_version: None,
                new_version: comp.new_version.clone(),
                change_type: UnifiedChangeType::Added,
            });
        }
    }

    // 4. Sort: upgrades with MAJOR first, then minor, patch, downgrades, modified, removed, added
    // The key is built once for each entry, not at every comparison.
    entries.sort_by_cached_key(unified_sort_key);

    entries
}

/// Sort key: (change priority, semver bump, name)
fn unified_sort_key(entry: &UnifiedEntry) -> (u8, SemverBump, String) {
    let (priority, bump) = match entry.change_type {
        UnifiedChangeType::Upgrade => (
            0,
            classify_semver_bump(entry.old_version.as_deref(), entry.new_version.as_deref()),
        ),
        UnifiedChangeType::Downgrade => (1, SemverBump::Unknown),
        UnifiedChangeType::Modified => (2, SemverBump::Unknown),
        UnifiedChangeType::Removed => (3, SemverBump::Unknown),
        UnifiedChangeType::Added => (4, SemverBump::Unknown),
    };
    (priority, bump, entry.name.to_lowercase())
}

/// Classify the semver bump level between two versions.
fn classify_semver_bump(old: Option<&str>, new: Option<&str>) -> SemverBump {
    let (Some(old), Some(new)) = (old, new) else {
        return SemverBump::Unknown;
    };
    let old_parts: Vec<u32> = old
        .split('.')
        .filter_map(|s| s.trim_start_matches('v').parse().ok())
        .collect();
    let new_parts: Vec<u32> = new
        .split('.')
        .filter_map(|s| s.trim_start_matches('v').parse().ok())
        .collect();

    if old_parts.first() != new_parts.first() {
        SemverBump::Major
    } else if old_parts.get(1) != new_parts.get(1) {
        SemverBump::Minor
    } else if old_parts.get(2) != new_parts.get(2) {
        SemverBump::Patch
    } else {
        SemverBump::Unknown
    }
}

/// Get version badge text and color for unified view.
fn version_badge(
    old: Option<&str>,
    new: Option<&str>,
    scheme: &crate::tui::theme::ColorScheme,
) -> (&'static str, Color) {
    match (old, new) {
        (Some(o), Some(n)) => match detect_version_downgrade(o, n) {
            VersionChange::Downgrade => ("DOWN!", scheme.critical),
            VersionChange::NoChange => ("=", scheme.muted),
            VersionChange::Upgrade | VersionChange::Unknown => classify_upgrade_badge(o, n, scheme),
        },
        (None, Some(_)) => ("(new)", scheme.added),
        (Some(_), None) => ("(gone)", scheme.removed),
        (None, None) => ("", scheme.muted),
    }
}

/// Classify upgrade level for badge display.
fn classify_upgrade_badge(
    old: &str,
    new: &str,
    scheme: &crate::tui::theme::ColorScheme,
) -> (&'static str, Color) {
    let old_parts: Vec<u32> = old
        .split('.')
        .filter_map(|s| s.trim_start_matches('v').parse().ok())
        .collect();
    let new_parts: Vec<u32> = new
        .split('.')
        .filter_map(|s| s.trim_start_matches('v').parse().ok())
        .collect();

    if old_parts.first() != new_parts.first() {
        ("MAJOR", scheme.warning)
    } else if old_parts.get(1) != new_parts.get(1) {
        ("minor", scheme.modified)
    } else {
        ("patch", scheme.muted)
    }
}

/// Render the unified upgrade mode as a single full-width panel.
fn render_unified_mode(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();

    // Split into context bar and main content
    let main_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // Context bar
            Constraint::Min(10),   // Main content
        ])
        .split(area);

    // Render context bar
    render_sidebyside_context_bar(frame, main_chunks[0], ctx);

    let content_area = main_chunks[1];

    if ctx.diff_result.is_none() {
        let empty = Paragraph::new("No diff result available")
            .style(Style::default().fg(scheme.muted))
            .block(
                Block::default()
                    .title(" Unified Upgrade View ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(scheme.muted)),
            );
        frame.render_widget(empty, content_area);
        return;
    }

    // Unified entries are built once per frame in `App::prepare_render` and cached.
    let entries = &ctx.side_by_side.unified_entries;

    // Render border block first
    let block = Block::default()
        .title(" Unified Upgrade View ")
        .title_style(Style::default().fg(scheme.accent).bold())
        .borders(Borders::ALL)
        .border_style(Style::default().fg(scheme.accent));
    let inner = block.inner(content_area);
    frame.render_widget(block, content_area);

    if inner.height < 2 || inner.width < 40 {
        return;
    }

    let buf = frame.buffer_mut();
    let x = inner.x;

    // Column layout — adapt to available width
    let col_name: u16 = 1;
    let name_width = 25u16.min(inner.width.saturating_sub(42));
    let col_old = col_name + name_width + 1;
    let col_arrow = col_old + 15;
    let col_new = col_arrow + 3;
    let col_badge = col_new + 15;

    // Header row
    let header_style = Style::default().fg(scheme.muted).bold();
    buf.set_string(x + col_name, inner.y, "Component", header_style);
    buf.set_string(x + col_old, inner.y, "Old Version", header_style);
    buf.set_string(x + col_arrow, inner.y, "   ", header_style);
    buf.set_string(x + col_new, inner.y, "New Version", header_style);
    buf.set_string(x + col_badge, inner.y, "Change", header_style);

    // Separator line
    if inner.height >= 2 {
        let sep: String = "\u{2500}".repeat(inner.width.saturating_sub(1) as usize);
        buf.set_string(x, inner.y + 1, &sep, Style::default().fg(scheme.muted));
    }

    // Data rows
    let visible_height = (inner.height.saturating_sub(2)) as usize; // header + separator
    let scroll = ctx.side_by_side.left_scroll;
    let selected = ctx.side_by_side.selected_row;

    for (i, entry) in entries.iter().enumerate().skip(scroll).take(visible_height) {
        let y = inner.y + 2 + (i - scroll) as u16;
        if y >= inner.y + inner.height {
            break;
        }

        let is_selected = i == selected;

        // Row background for selection
        if is_selected {
            let sel_style = scheme.side_by_side_selection_style();
            // Fill entire row with selection background
            for cx in x..(x + inner.width) {
                buf[(cx, y)].set_style(sel_style);
            }
        }

        // Determine row color by change type
        let row_color = match entry.change_type {
            UnifiedChangeType::Upgrade => {
                match classify_semver_bump(
                    entry.old_version.as_deref(),
                    entry.new_version.as_deref(),
                ) {
                    SemverBump::Major => scheme.warning,
                    SemverBump::Minor => scheme.modified,
                    SemverBump::Patch | SemverBump::Unknown => scheme.muted,
                }
            }
            UnifiedChangeType::Downgrade => scheme.critical,
            UnifiedChangeType::Modified => scheme.modified,
            UnifiedChangeType::Added => scheme.added,
            UnifiedChangeType::Removed => scheme.removed,
        };

        let name_style = Style::default().fg(row_color);
        let version_style = Style::default().fg(scheme.text);

        // Component name (truncated — width-aware, char-boundary-safe)
        let name_display = crate::tui::widgets::truncate_str(&entry.name, name_width as usize);
        buf.set_string(x + col_name, y, &name_display, name_style);

        // Old version
        let old_display = entry
            .old_version
            .as_deref()
            .unwrap_or(match entry.change_type {
                UnifiedChangeType::Added => "(new)",
                _ => "",
            });
        let old_display_trunc = crate::tui::widgets::truncate_str(old_display, 15);
        let old_style = if entry.change_type == UnifiedChangeType::Added {
            Style::default()
                .fg(scheme.muted)
                .add_modifier(Modifier::DIM)
        } else {
            version_style
        };
        buf.set_string(
            x + col_old,
            y,
            format!("{old_display_trunc:<15}"),
            old_style,
        );

        // Arrow
        let arrow = match entry.change_type {
            UnifiedChangeType::Upgrade | UnifiedChangeType::Modified => "\u{2192}",
            UnifiedChangeType::Downgrade => "\u{2193}",
            UnifiedChangeType::Added => " + ",
            UnifiedChangeType::Removed => " x ",
        };
        let arrow_style = Style::default().fg(row_color);
        buf.set_string(x + col_arrow, y, format!(" {arrow} "), arrow_style);

        // New version
        let new_display = entry
            .new_version
            .as_deref()
            .unwrap_or(match entry.change_type {
                UnifiedChangeType::Removed => "(removed)",
                _ => "",
            });
        let new_display_trunc = crate::tui::widgets::truncate_str(new_display, 15);
        let new_style = if entry.change_type == UnifiedChangeType::Removed {
            Style::default()
                .fg(scheme.removed)
                .add_modifier(Modifier::DIM)
        } else {
            version_style
        };
        buf.set_string(
            x + col_new,
            y,
            format!("{new_display_trunc:<15}"),
            new_style,
        );

        // Change badge
        if col_badge < inner.width {
            let (badge_text, badge_color) = version_badge(
                entry.old_version.as_deref(),
                entry.new_version.as_deref(),
                &scheme,
            );
            let badge_style = if entry.change_type == UnifiedChangeType::Downgrade {
                Style::default().fg(badge_color).bold()
            } else {
                Style::default().fg(badge_color)
            };
            buf.set_string(x + col_badge, y, badge_text, badge_style);
        }
    }

    // Render scrollbar if needed
    if entries.len() > visible_height {
        crate::tui::widgets::render_scrollbar(frame, inner, entries.len(), scroll);
    }
}

fn render_aligned_row<'a>(
    row: &AlignedRow,
    is_selected: bool,
    is_search_match: bool,
    search_query: Option<&String>,
    scheme: &crate::tui::theme::ColorScheme,
) -> (Line<'a>, Line<'a>) {
    let base_style = if is_selected {
        scheme.side_by_side_selection_style()
    } else if is_search_match {
        Style::default().bg(scheme.search_highlight_bg)
    } else {
        Style::default()
    };

    // Left side
    let left_line = row.left_name.as_ref().map_or_else(
        || {
            Line::styled(
                "  ...",
                base_style.fg(scheme.muted).add_modifier(Modifier::DIM),
            )
        },
        |name| {
            let version = row.left_version.as_deref().unwrap_or("");
            let (name_spans, version_spans) =
                highlight_with_search(name, version, search_query, scheme, row.change_type, false);

            let mut spans = vec![match row.change_type {
                ChangeType::Removed => Span::styled("- ", base_style.fg(scheme.removed).bold()),
                ChangeType::Modified => Span::styled("~ ", base_style.fg(scheme.modified)),
                _ => Span::styled("  ", base_style),
            }];
            spans.extend(name_spans);
            spans.push(Span::styled(" ", base_style));
            spans.extend(version_spans);

            Line::from(spans)
        },
    );

    // Right side
    let right_line = row.right_name.as_ref().map_or_else(
        || {
            Line::styled(
                "  ...",
                base_style.fg(scheme.muted).add_modifier(Modifier::DIM),
            )
        },
        |name| {
            let version = row.right_version.as_deref().unwrap_or("");
            let (name_spans, version_spans) =
                highlight_with_search(name, version, search_query, scheme, row.change_type, true);

            let mut spans = vec![match row.change_type {
                ChangeType::Added => Span::styled("+ ", base_style.fg(scheme.added).bold()),
                ChangeType::Modified => Span::styled("~ ", base_style.fg(scheme.modified)),
                _ => Span::styled("  ", base_style),
            }];
            spans.extend(name_spans);
            spans.push(Span::styled(" ", base_style));
            spans.extend(version_spans);

            Line::from(spans)
        },
    );

    (left_line, right_line)
}

fn highlight_with_search<'a>(
    name: &str,
    version: &str,
    search_query: Option<&String>,
    scheme: &crate::tui::theme::ColorScheme,
    change_type: ChangeType,
    is_right: bool,
) -> (Vec<Span<'a>>, Vec<Span<'a>>) {
    let name_color = match change_type {
        ChangeType::Added => scheme.added,
        ChangeType::Removed => scheme.removed,
        ChangeType::Modified => {
            if is_right {
                scheme.added
            } else {
                scheme.removed
            }
        }
        ChangeType::Unchanged => scheme.text,
    };

    let name_spans = search_query.map_or_else(
        || {
            vec![Span::styled(
                name.to_string(),
                Style::default().fg(name_color),
            )]
        },
        |query| {
            if query.is_empty() {
                vec![Span::styled(
                    name.to_string(),
                    Style::default().fg(name_color),
                )]
            } else {
                highlight_search_matches(name, query, name_color, scheme.search_highlight_bg)
            }
        },
    );

    let version_spans = vec![Span::styled(
        version.to_string(),
        Style::default().fg(scheme.muted),
    )];

    (name_spans, version_spans)
}

fn highlight_search_matches<'a>(
    text: &str,
    query: &str,
    base_color: Color,
    highlight_bg: Color,
) -> Vec<Span<'a>> {
    if query.is_empty() {
        return vec![Span::styled(
            text.to_string(),
            Style::default().fg(base_color),
        )];
    }

    let mut spans = Vec::new();
    let mut last_end = 0;

    for (start, end) in crate::tui::shared::text::case_insensitive_match_spans(text, query) {
        // Add text before match
        if start > last_end {
            spans.push(Span::styled(
                text[last_end..start].to_string(),
                Style::default().fg(base_color),
            ));
        }
        // Add highlighted match
        spans.push(Span::styled(
            text[start..end].to_string(),
            Style::default().fg(base_color).bg(highlight_bg).bold(),
        ));
        last_end = end;
    }

    // Add remaining text
    if last_end < text.len() {
        spans.push(Span::styled(
            text[last_end..].to_string(),
            Style::default().fg(base_color),
        ));
    }

    if spans.is_empty() {
        spans.push(Span::styled(
            text.to_string(),
            Style::default().fg(base_color),
        ));
    }

    spans
}

/// Compute inline diff between two version strings
pub fn compute_inline_diff(old: &str, new: &str) -> (Vec<DiffSpan>, Vec<DiffSpan>) {
    if old == new {
        return (
            vec![DiffSpan {
                text: old.to_string(),
                style: DiffSpanStyle::Unchanged,
            }],
            vec![DiffSpan {
                text: new.to_string(),
                style: DiffSpanStyle::Unchanged,
            }],
        );
    }

    // Simple character-by-character diff for version strings
    let old_chars: Vec<char> = old.chars().collect();
    let new_chars: Vec<char> = new.chars().collect();

    let mut old_spans = Vec::new();
    let mut new_spans = Vec::new();

    // Find common prefix
    let prefix_len = old_chars
        .iter()
        .zip(new_chars.iter())
        .take_while(|(a, b)| a == b)
        .count();

    // Find common suffix (after prefix)
    let old_remaining = &old_chars[prefix_len..];
    let new_remaining = &new_chars[prefix_len..];
    let suffix_len = old_remaining
        .iter()
        .rev()
        .zip(new_remaining.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    // Build spans
    if prefix_len > 0 {
        old_spans.push(DiffSpan {
            text: old_chars[..prefix_len].iter().collect(),
            style: DiffSpanStyle::Unchanged,
        });
        new_spans.push(DiffSpan {
            text: new_chars[..prefix_len].iter().collect(),
            style: DiffSpanStyle::Unchanged,
        });
    }

    // Changed middle part
    let old_mid_end = old_chars.len().saturating_sub(suffix_len);
    let new_mid_end = new_chars.len().saturating_sub(suffix_len);

    if prefix_len < old_mid_end {
        old_spans.push(DiffSpan {
            text: old_chars[prefix_len..old_mid_end].iter().collect(),
            style: DiffSpanStyle::Removed,
        });
    }

    if prefix_len < new_mid_end {
        new_spans.push(DiffSpan {
            text: new_chars[prefix_len..new_mid_end].iter().collect(),
            style: DiffSpanStyle::Added,
        });
    }

    // Common suffix
    if suffix_len > 0 {
        old_spans.push(DiffSpan {
            text: old_chars[old_mid_end..].iter().collect(),
            style: DiffSpanStyle::Unchanged,
        });
        new_spans.push(DiffSpan {
            text: new_chars[new_mid_end..].iter().collect(),
            style: DiffSpanStyle::Unchanged,
        });
    }

    (old_spans, new_spans)
}

fn render_aligned_divider(
    frame: &mut Frame,
    area: Rect,
    rows: &[AlignedRow],
    scroll: usize,
    visible_height: usize,
    scheme: &crate::tui::theme::ColorScheme,
) {
    let mut lines: Vec<Line> = Vec::with_capacity(area.height as usize);

    // Top border continuation
    lines.push(Line::styled("┬", Style::default().fg(scheme.muted)));

    for (idx, row) in rows.iter().enumerate().skip(scroll).take(visible_height) {
        let (char, style) = match row.change_type {
            ChangeType::Added => ("►", Style::default().fg(scheme.added)),
            ChangeType::Removed => ("◄", Style::default().fg(scheme.removed)),
            ChangeType::Modified => ("◆", Style::default().fg(scheme.modified)),
            ChangeType::Unchanged => ("│", Style::default().fg(scheme.muted)),
        };

        // Highlight if this is a change we're navigating to
        let _ = idx; // suppress unused warning
        lines.push(Line::styled(char, style));
    }

    // Fill remaining space
    while lines.len() < (area.height as usize).saturating_sub(1) {
        lines.push(Line::styled("│", Style::default().fg(scheme.muted)));
    }

    // Bottom border continuation
    lines.push(Line::styled("┴", Style::default().fg(scheme.muted)));

    let divider = Paragraph::new(lines).alignment(Alignment::Center);
    frame.render_widget(divider, area);
}

fn render_sidebyside_context_bar(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();
    let state = &ctx.side_by_side;

    // Ordered segments with drop priorities: when the bar overflows the
    // width, the lowest-priority segments go first so the key hints the bar
    // exists to teach survive at 80 cols. Mode and the hints never drop.
    let mut segments: Vec<(u8, Vec<Span<'static>>)> = Vec::new();

    segments.push((
        u8::MAX,
        vec![
            Span::styled("Mode: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                state.alignment_mode.name(),
                Style::default().fg(scheme.accent).bold(),
            ),
        ],
    ));

    if state.alignment_mode != AlignmentMode::Unified {
        let mut focus = vec![Span::styled(
            "Focus: ",
            Style::default().fg(scheme.text_muted),
        )];
        if state.focus_right {
            focus.push(Span::styled(" Old ", Style::default().fg(scheme.removed)));
        } else {
            focus.push(Span::styled(
                " \u{25c4} Old ",
                Style::default()
                    .fg(scheme.badge_fg_for(scheme.removed))
                    .bg(scheme.removed)
                    .bold(),
            ));
        }
        focus.push(Span::styled("\u{2502}", Style::default().fg(scheme.muted)));
        if state.focus_right {
            focus.push(Span::styled(
                " New \u{25ba} ",
                Style::default()
                    .fg(scheme.badge_fg_for(scheme.added))
                    .bg(scheme.added)
                    .bold(),
            ));
        } else {
            focus.push(Span::styled(" New ", Style::default().fg(scheme.added)));
        }
        segments.push((2, focus));

        segments.push((
            1, // Sync goes first
            vec![
                Span::styled("Sync: ", Style::default().fg(scheme.text_muted)),
                Span::styled(state.sync_mode.name(), Style::default().fg(scheme.text)),
            ],
        ));
    }

    if state.filter.is_filtered() {
        segments.push((
            3,
            vec![
                Span::styled("Filter: ", Style::default().fg(scheme.text_muted)),
                Span::styled(state.filter.summary(), Style::default().fg(scheme.warning)),
            ],
        ));
    }

    if state.alignment_mode == AlignmentMode::Grouped {
        let grouped_total = ctx.diff_result.map_or(0, |r| {
            let mut n = 0;
            if state.filter.show_removed {
                n += r.components.removed.len();
            }
            if state.filter.show_modified {
                n += r.components.modified.len();
            }
            if state.filter.show_added {
                n += r.components.added.len();
            }
            n
        });
        segments.push((
            4,
            vec![
                Span::styled("Changes: ", Style::default().fg(scheme.text_muted)),
                Span::styled(
                    grouped_total.to_string(),
                    Style::default().fg(scheme.modified),
                ),
            ],
        ));
    } else {
        segments.push((
            4,
            vec![
                Span::styled("Change: ", Style::default().fg(scheme.text_muted)),
                Span::styled(
                    state.change_position(),
                    Style::default().fg(scheme.modified),
                ),
            ],
        ));
    }

    if state.search_query.is_some() {
        segments.push((
            5,
            vec![
                Span::styled("Search: ", Style::default().fg(scheme.text_muted)),
                Span::styled(state.match_position(), Style::default().fg(scheme.accent)),
            ],
        ));
    }

    let mut hints = vec![
        Span::styled("[a]", Style::default().fg(scheme.accent)),
        Span::styled("lign ", Style::default().fg(scheme.text_muted)),
        Span::styled("[/]", Style::default().fg(scheme.accent)),
        Span::styled("search ", Style::default().fg(scheme.text_muted)),
        Span::styled("[A/r/m]", Style::default().fg(scheme.accent)),
        Span::styled("filter ", Style::default().fg(scheme.text_muted)),
    ];
    // n/N only navigate in row-selection modes; Grouped gates them behind a
    // hint, so don't advertise keys the same screen refuses to execute.
    if state.alignment_mode.uses_row_selection() {
        hints.push(Span::styled("[n/N]", Style::default().fg(scheme.accent)));
        // Truthful label: with a finished search that produced matches, n/N
        // walk matches; otherwise they walk changes.
        // Match-routing is Aligned-only (sxs-1): Unified's n/N always walk
        // changes, so the label must not promise match navigation there.
        let label = if state.alignment_mode == AlignmentMode::Aligned
            && state.search_query.is_some()
            && !state.search_active
            && !state.search_matches.is_empty()
        {
            "match"
        } else {
            "ext/prev"
        };
        hints.push(Span::styled(label, Style::default().fg(scheme.text_muted)));
    } else {
        hints.push(Span::styled("[a]", Style::default().fg(scheme.accent)));
        hints.push(Span::styled(
            " for row actions",
            Style::default().fg(scheme.text_muted),
        ));
    }
    segments.push((u8::MAX, hints));

    let context_line = Line::from(fit_segments(segments, area.width));
    let paragraph = Paragraph::new(context_line).style(Style::default().fg(scheme.text_muted));
    frame.render_widget(paragraph, area);
}

/// Join segments with " \u{2502} " separators, dropping the lowest-priority
/// segments until the line fits `width`. Pure for unit testing.
fn fit_segments(mut segments: Vec<(u8, Vec<Span<'static>>)>, width: u16) -> Vec<Span<'static>> {
    let scheme = colors();
    let join = |segs: &[(u8, Vec<Span<'static>>)]| -> Vec<Span<'static>> {
        let mut out: Vec<Span> = Vec::new();
        for (i, (_, spans)) in segs.iter().enumerate() {
            if i > 0 {
                out.push(Span::styled(
                    " \u{2502} ",
                    Style::default().fg(scheme.muted),
                ));
            }
            out.extend(spans.iter().cloned());
        }
        out
    };

    loop {
        let joined = join(&segments);
        if Line::from(joined.clone()).width() <= width as usize {
            return joined;
        }
        // Drop the lowest-priority droppable segment; when only keep-always
        // segments remain, return them and let the Paragraph clip.
        let Some(pos) = segments
            .iter()
            .enumerate()
            .filter(|(_, (p, _))| *p != u8::MAX)
            .min_by_key(|(_, (p, _))| *p)
            .map(|(i, _)| i)
        else {
            return joined;
        };
        segments.remove(pos);
    }
}

/// Line count a Grouped-mode section contributes above the Modified section:
/// its rows plus title and trailing blank, or 0 when hidden/empty.
pub(crate) const fn grouped_section_lines(shown: bool, len: usize) -> usize {
    if shown && len > 0 { len + 2 } else { 0 }
}

fn render_old_panel(frame: &mut Frame, area: Rect, ctx: &RenderContext, name: &str, focused: bool) {
    let scheme = colors();
    let mut lines: Vec<Line> = vec![];
    let filter = &ctx.side_by_side.filter;

    if let Some(result) = ctx.diff_result {
        // Header showing counts
        lines.push(Line::from(vec![
            Span::styled("Removed: ", Style::default().fg(scheme.removed)),
            Span::styled(
                format!("{}", result.summary.components_removed),
                Style::default().fg(scheme.removed).bold(),
            ),
            Span::styled(" │ ", Style::default().fg(scheme.muted)),
            Span::styled("Modified: ", Style::default().fg(scheme.modified)),
            Span::styled(
                format!("{}", result.summary.components_modified),
                Style::default().fg(scheme.modified).bold(),
            ),
        ]));
        lines.push(Line::raw(""));

        // Removed components
        if filter.show_removed && !result.components.removed.is_empty() {
            lines.push(Line::styled(
                "─── Removed ───",
                Style::default().fg(scheme.removed).bold(),
            ));
            for comp in &result.components.removed {
                let version = comp.old_version.as_deref().unwrap_or("");
                lines.push(Line::from(vec![
                    Span::styled("- ", Style::default().fg(scheme.removed).bold()),
                    Span::styled(&comp.name, Style::default().fg(scheme.removed)),
                    Span::styled(format!(" {version}"), Style::default().fg(scheme.muted)),
                ]));
            }
            lines.push(Line::raw(""));
        }

        // Pad so the Modified sections start on the same row in both panels
        // (the opposite panel's Added/Removed section may be taller).
        let own = grouped_section_lines(filter.show_removed, result.components.removed.len());
        let other = grouped_section_lines(filter.show_added, result.components.added.len());
        for _ in 0..other.saturating_sub(own) {
            lines.push(Line::raw(""));
        }

        // Modified components (old versions)
        if filter.show_modified && !result.components.modified.is_empty() {
            lines.push(Line::styled(
                "─── Modified (old) ───",
                Style::default().fg(scheme.modified).bold(),
            ));
            for comp in &result.components.modified {
                let old_version = comp.old_version.as_deref().unwrap_or("");
                let new_version = comp.new_version.as_deref().unwrap_or("");

                // Compute inline diff for versions
                let (old_spans, _) = compute_inline_diff(old_version, new_version);

                let mut line_spans = vec![
                    Span::styled("~ ", Style::default().fg(scheme.modified)),
                    Span::styled(&comp.name, Style::default().fg(scheme.modified)),
                    Span::styled(" ", Style::default()),
                ];

                // Add version with inline diff highlighting
                for span in old_spans {
                    let style = match span.style {
                        DiffSpanStyle::Unchanged => Style::default().fg(scheme.muted),
                        DiffSpanStyle::Removed => Style::default()
                            .fg(scheme.removed)
                            .add_modifier(Modifier::CROSSED_OUT),
                        DiffSpanStyle::Added => Style::default().fg(scheme.added),
                    };
                    line_spans.push(Span::styled(span.text, style));
                }

                lines.push(Line::from(line_spans));
            }
        }

        // Resolved vulnerabilities
        if !result.vulnerabilities.resolved.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "─── Resolved Vulns ───",
                Style::default().fg(scheme.added).bold(),
            ));
            for vuln in result.vulnerabilities.resolved.iter().take(10) {
                let severity_style = Style::default().fg(scheme.severity_color(&vuln.severity));
                lines.push(Line::from(vec![
                    Span::styled("✓ ", Style::default().fg(scheme.added)),
                    Span::styled(&vuln.id, severity_style),
                    Span::styled(
                        format!(" [{}]", vuln.severity),
                        Style::default().fg(scheme.muted),
                    ),
                ]));
            }
        }
    }

    let scroll = ctx.side_by_side.left_scroll;

    // Border style changes based on focus
    let border_style = if focused {
        Style::default().fg(scheme.removed).bold()
    } else {
        Style::default().fg(scheme.muted)
    };

    let title_suffix = if focused { " ◄" } else { "" };

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .title(format!(" {name} (Old){title_suffix} "))
                .title_style(Style::default().fg(scheme.removed).bold())
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .scroll((scroll as u16, 0));

    frame.render_widget(panel, area);
}

fn render_new_panel(frame: &mut Frame, area: Rect, ctx: &RenderContext, name: &str, focused: bool) {
    let scheme = colors();
    let mut lines: Vec<Line> = vec![];
    let filter = &ctx.side_by_side.filter;

    if let Some(result) = ctx.diff_result {
        // Header showing counts
        lines.push(Line::from(vec![
            Span::styled("Added: ", Style::default().fg(scheme.added)),
            Span::styled(
                format!("{}", result.summary.components_added),
                Style::default().fg(scheme.added).bold(),
            ),
            Span::styled(" │ ", Style::default().fg(scheme.muted)),
            Span::styled("Modified: ", Style::default().fg(scheme.modified)),
            Span::styled(
                format!("{}", result.summary.components_modified),
                Style::default().fg(scheme.modified).bold(),
            ),
        ]));
        lines.push(Line::raw(""));

        // Added components
        if filter.show_added && !result.components.added.is_empty() {
            lines.push(Line::styled(
                "─── Added ───",
                Style::default().fg(scheme.added).bold(),
            ));
            for comp in &result.components.added {
                let version = comp.new_version.as_deref().unwrap_or("");
                lines.push(Line::from(vec![
                    Span::styled("+ ", Style::default().fg(scheme.added).bold()),
                    Span::styled(&comp.name, Style::default().fg(scheme.added)),
                    Span::styled(format!(" {version}"), Style::default().fg(scheme.muted)),
                ]));
            }
            lines.push(Line::raw(""));
        }

        // Pad so the Modified sections start on the same row in both panels
        // (mirrors render_old_panel).
        let own = grouped_section_lines(filter.show_added, result.components.added.len());
        let other = grouped_section_lines(filter.show_removed, result.components.removed.len());
        for _ in 0..other.saturating_sub(own) {
            lines.push(Line::raw(""));
        }

        // Modified components (new versions)
        if filter.show_modified && !result.components.modified.is_empty() {
            lines.push(Line::styled(
                "─── Modified (new) ───",
                Style::default().fg(scheme.modified).bold(),
            ));
            for comp in &result.components.modified {
                let old_version = comp.old_version.as_deref().unwrap_or("");
                let new_version = comp.new_version.as_deref().unwrap_or("");

                // Compute inline diff for versions
                let (_, new_spans) = compute_inline_diff(old_version, new_version);

                let mut line_spans = vec![
                    Span::styled("~ ", Style::default().fg(scheme.modified)),
                    Span::styled(&comp.name, Style::default().fg(scheme.modified)),
                    Span::styled(" ", Style::default()),
                ];

                // Add version with inline diff highlighting
                for span in new_spans {
                    let style = match span.style {
                        DiffSpanStyle::Unchanged => Style::default().fg(scheme.muted),
                        DiffSpanStyle::Removed => Style::default().fg(scheme.removed),
                        DiffSpanStyle::Added => Style::default()
                            .fg(scheme.added)
                            .add_modifier(Modifier::BOLD),
                    };
                    line_spans.push(Span::styled(span.text, style));
                }

                lines.push(Line::from(line_spans));
            }
        }

        // Introduced vulnerabilities
        if !result.vulnerabilities.introduced.is_empty() {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "─── New Vulns ───",
                Style::default().fg(scheme.removed).bold(),
            ));
            for vuln in result.vulnerabilities.introduced.iter().take(10) {
                let severity_style = Style::default().fg(scheme.severity_color(&vuln.severity));
                lines.push(Line::from(vec![
                    Span::styled("! ", Style::default().fg(scheme.removed).bold()),
                    Span::styled(&vuln.id, severity_style.bold()),
                    Span::styled(
                        format!(" [{}]", vuln.severity),
                        Style::default().fg(scheme.muted),
                    ),
                ]));
            }
        }
    }

    let scroll = ctx.side_by_side.right_scroll;

    // Border style changes based on focus
    let border_style = if focused {
        Style::default().fg(scheme.added).bold()
    } else {
        Style::default().fg(scheme.muted)
    };

    let title_suffix = if focused { " ◄" } else { "" };

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .title(format!(" {name} (New){title_suffix} "))
                .title_style(Style::default().fg(scheme.added).bold())
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .scroll((scroll as u16, 0));

    frame.render_widget(panel, area);
}

fn render_divider(frame: &mut Frame, area: Rect, focus_right: bool) {
    let scheme = colors();
    let height = area.height;
    let mut lines: Vec<Line> = Vec::with_capacity(height as usize);

    for i in 0..height {
        let (char, style) = if i == 0 || i == height - 1 {
            ("│", Style::default().fg(scheme.muted))
        } else if i == height / 2 {
            // Show arrow pointing to focused panel
            if focus_right {
                ("►", Style::default().fg(scheme.added).bold())
            } else {
                ("◄", Style::default().fg(scheme.removed).bold())
            }
        } else {
            ("│", Style::default().fg(scheme.muted))
        };
        lines.push(Line::styled(char, style));
    }

    let divider = Paragraph::new(lines).alignment(Alignment::Center);
    frame.render_widget(divider, area);
}

fn render_with_search_input(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();

    // First render the normal view
    match ctx.side_by_side.alignment_mode {
        AlignmentMode::Grouped => render_grouped_mode(frame, area, ctx),
        AlignmentMode::Aligned => render_aligned_mode(frame, area, ctx),
        AlignmentMode::Unified => render_unified_mode(frame, area, ctx),
    }

    // Then render search input overlay at bottom
    let search_area = Rect {
        x: area.x.saturating_add(2),
        y: area.y.saturating_add(area.height.saturating_sub(3)),
        width: area.width.saturating_sub(4).min(60),
        height: area.height.min(3),
    };

    frame.render_widget(Clear, search_area);

    let query = ctx.side_by_side.search_query.as_deref().unwrap_or("");
    let match_info = if !ctx.side_by_side.search_matches.is_empty() {
        format!(" ({} matches)", ctx.side_by_side.search_matches.len())
    } else if !query.is_empty() {
        " (no matches)".to_string()
    } else {
        String::new()
    };

    let search_text = format!("/{query}{match_info}");
    let search_input = Paragraph::new(search_text)
        .style(Style::default().fg(scheme.text))
        .block(
            Block::default()
                .title(" Search ")
                .title_style(Style::default().fg(scheme.accent).bold())
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.accent)),
        );

    frame.render_widget(search_input, search_area);
}

fn render_with_detail_modal(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();

    // First render the normal view (dimmed)
    match ctx.side_by_side.alignment_mode {
        AlignmentMode::Grouped => render_grouped_mode(frame, area, ctx),
        AlignmentMode::Aligned => render_aligned_mode(frame, area, ctx),
        AlignmentMode::Unified => render_unified_mode(frame, area, ctx),
    }

    // Calculate modal area (centered, 80% width, 70% height)
    let modal_width = (f32::from(area.width) * 0.8) as u16;
    let modal_height = (f32::from(area.height) * 0.7) as u16;
    let modal_x = area.x + (area.width - modal_width) / 2;
    let modal_y = area.y + (area.height - modal_height) / 2;

    let modal_area = Rect {
        x: modal_x,
        y: modal_y,
        width: modal_width,
        height: modal_height,
    };

    // Clear area for modal
    frame.render_widget(Clear, modal_area);

    // Get component details
    let mut content_lines: Vec<Line> = vec![];

    // Resolve selected row from the active row model (Unified vs Aligned).
    let resolved_row: Option<(String, String, String, ChangeType, Option<String>)> =
        if ctx.side_by_side.alignment_mode == AlignmentMode::Unified {
            ctx.side_by_side
                .unified_entries
                .get(ctx.side_by_side.selected_row)
                .map(|entry| {
                    let ct = match entry.change_type {
                        UnifiedChangeType::Added => ChangeType::Added,
                        UnifiedChangeType::Removed => ChangeType::Removed,
                        UnifiedChangeType::Upgrade
                        | UnifiedChangeType::Downgrade
                        | UnifiedChangeType::Modified => ChangeType::Modified,
                    };
                    (
                        entry.name.clone(),
                        entry
                            .old_version
                            .clone()
                            .unwrap_or_else(|| "(none)".to_string()),
                        entry
                            .new_version
                            .clone()
                            .unwrap_or_else(|| "(none)".to_string()),
                        ct,
                        None,
                    )
                })
        } else {
            ctx.side_by_side
                .aligned_rows
                .get(ctx.side_by_side.selected_row)
                .map(|row| {
                    (
                        row.left_name
                            .as_ref()
                            .or(row.right_name.as_ref())
                            .cloned()
                            .unwrap_or_default(),
                        row.left_version
                            .clone()
                            .unwrap_or_else(|| "(none)".to_string()),
                        row.right_version
                            .clone()
                            .unwrap_or_else(|| "(none)".to_string()),
                        row.change_type,
                        row.component_id.clone(),
                    )
                })
        };

    if let Some((component_name, old_ver, new_ver, change_type, component_id)) = resolved_row {
        // Header
        content_lines.push(Line::from(vec![
            Span::styled("Component: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                component_name.clone(),
                Style::default().fg(scheme.text).bold(),
            ),
        ]));

        content_lines.push(Line::raw(""));

        // Change type
        let change_label = match change_type {
            ChangeType::Added => ("ADDED", scheme.added),
            ChangeType::Removed => ("REMOVED", scheme.removed),
            ChangeType::Modified => ("MODIFIED", scheme.modified),
            ChangeType::Unchanged => ("UNCHANGED", scheme.text_muted),
        };
        content_lines.push(Line::from(vec![
            Span::styled("Status: ", Style::default().fg(scheme.text_muted)),
            Span::styled(change_label.0, Style::default().fg(change_label.1).bold()),
        ]));

        content_lines.push(Line::raw(""));

        // Versions side by side
        content_lines.push(Line::styled(
            "─── Version Comparison ───",
            Style::default().fg(scheme.accent),
        ));

        content_lines.push(Line::from(vec![
            Span::styled("Old: ", Style::default().fg(scheme.removed)),
            Span::styled(old_ver.clone(), Style::default().fg(scheme.text)),
        ]));

        content_lines.push(Line::from(vec![
            Span::styled("New: ", Style::default().fg(scheme.added)),
            Span::styled(new_ver.clone(), Style::default().fg(scheme.text)),
        ]));

        // If modified, show inline diff
        if change_type == ChangeType::Modified {
            content_lines.push(Line::raw(""));
            content_lines.push(Line::styled(
                "─── Inline Diff ───",
                Style::default().fg(scheme.accent),
            ));

            let (old_spans, new_spans) = compute_inline_diff(&old_ver, &new_ver);

            let mut old_line = vec![Span::styled("Old: ", Style::default().fg(scheme.removed))];
            for span in old_spans {
                let style = match span.style {
                    DiffSpanStyle::Unchanged => Style::default().fg(scheme.text),
                    DiffSpanStyle::Removed => Style::default()
                        .fg(scheme.removed)
                        .bg(scheme.error_bg)
                        .bold(),
                    DiffSpanStyle::Added => Style::default().fg(scheme.added),
                };
                old_line.push(Span::styled(span.text, style));
            }
            content_lines.push(Line::from(old_line));

            let mut new_line = vec![Span::styled("New: ", Style::default().fg(scheme.added))];
            for span in new_spans {
                let style = match span.style {
                    DiffSpanStyle::Unchanged => Style::default().fg(scheme.text),
                    DiffSpanStyle::Removed => Style::default().fg(scheme.removed),
                    DiffSpanStyle::Added => Style::default()
                        .fg(scheme.added)
                        .bg(scheme.success_bg)
                        .bold(),
                };
                new_line.push(Span::styled(span.text, style));
            }
            content_lines.push(Line::from(new_line));
        }

        // Show structured field changes (crypto, ML, dataset, license, supplier)
        if let Some(result) = ctx.diff_result {
            let comp_id = component_id.as_deref().unwrap_or("");
            if let Some(modified) = result
                .components
                .modified
                .iter()
                .find(|c| (!comp_id.is_empty() && c.id == comp_id) || c.name == component_name)
            {
                let non_ver: Vec<_> = modified
                    .field_changes
                    .iter()
                    .filter(|fc| fc.field != "version")
                    .collect();
                if !non_ver.is_empty() {
                    content_lines.push(Line::raw(""));
                    content_lines.push(Line::styled(
                        "─── Field Changes ───",
                        Style::default().fg(scheme.accent),
                    ));
                    for fc in non_ver.iter().take(6) {
                        let old_v = fc.old_value.as_deref().unwrap_or("(none)");
                        let new_v = fc.new_value.as_deref().unwrap_or("(none)");
                        content_lines.push(Line::from(vec![
                            Span::styled(
                                format!("{}: ", fc.field),
                                Style::default().fg(scheme.text_muted),
                            ),
                            Span::styled(old_v.to_string(), Style::default().fg(scheme.removed)),
                            Span::styled(" \u{2192} ", Style::default().fg(scheme.text_muted)),
                            Span::styled(new_v.to_string(), Style::default().fg(scheme.added)),
                        ]));
                    }
                    if non_ver.len() > 6 {
                        content_lines.push(Line::styled(
                            format!("  ... and {} more", non_ver.len() - 6),
                            Style::default().fg(scheme.text_muted),
                        ));
                    }
                }
            }
        }

        // Find related vulnerabilities - lookup by ID
        if let Some(result) = ctx.diff_result {
            let comp_id = component_id.as_deref().unwrap_or("");
            let related_vulns: Vec<_> = result
                .vulnerabilities
                .introduced
                .iter()
                .chain(result.vulnerabilities.resolved.iter())
                .filter(|v| v.component_id == comp_id) // ID-based lookup
                .collect();

            if !related_vulns.is_empty() {
                content_lines.push(Line::raw(""));
                content_lines.push(Line::styled(
                    "─── Related Vulnerabilities ───",
                    Style::default().fg(scheme.accent),
                ));

                for vuln in related_vulns.iter().take(5) {
                    let severity_color = scheme.severity_color(&vuln.severity);
                    content_lines.push(Line::from(vec![
                        Span::styled(vuln.id.clone(), Style::default().fg(severity_color).bold()),
                        Span::styled(
                            format!(" [{}]", vuln.severity),
                            Style::default().fg(scheme.text_muted),
                        ),
                    ]));
                }
            }
        }
    }

    // Footer hint
    content_lines.push(Line::raw(""));
    content_lines.push(Line::styled(
        "Press Esc or Enter to close",
        Style::default().fg(scheme.text_muted),
    ));

    let modal = Paragraph::new(content_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .title(" Component Details ")
                .title_style(Style::default().fg(scheme.accent).bold())
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.accent)),
        );

    frame.render_widget(modal, modal_area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_inline_diff_same() {
        let (old, new) = compute_inline_diff("1.2.3", "1.2.3");
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].style, DiffSpanStyle::Unchanged);
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].style, DiffSpanStyle::Unchanged);
    }

    #[test]
    fn test_compute_inline_diff_version_change() {
        let (old, new) = compute_inline_diff("1.2.3", "1.2.4");

        // Should have: "1.2." unchanged, "3" removed for old
        // Should have: "1.2." unchanged, "4" added for new
        assert!(old.iter().any(|s| s.style == DiffSpanStyle::Removed));
        assert!(new.iter().any(|s| s.style == DiffSpanStyle::Added));
    }

    #[test]
    fn test_highlight_search_matches() {
        let spans = highlight_search_matches("lodash", "das", Color::White, Color::Yellow);
        assert!(spans.len() >= 2); // Should have at least pre-match and match
    }

    #[test]
    fn test_highlight_search_no_match() {
        let spans = highlight_search_matches("lodash", "xyz", Color::White, Color::Yellow);
        assert_eq!(spans.len(), 1);
    }
}

#[cfg(test)]
mod grouped_padding_tests {
    use super::grouped_section_lines;

    /// Padding math for aligning the two Grouped panels' Modified sections.
    #[test]
    fn grouped_section_lines_counts_title_and_trailing_blank() {
        assert_eq!(grouped_section_lines(true, 4), 6, "4 rows + title + blank");
        assert_eq!(grouped_section_lines(false, 4), 0, "hidden section");
        assert_eq!(grouped_section_lines(true, 0), 0, "empty section");

        // 2 removed vs 5 added: the old panel pads by the difference so both
        // Modified headers land on the same row.
        let own = grouped_section_lines(true, 2);
        let other = grouped_section_lines(true, 5);
        assert_eq!(other.saturating_sub(own), 3);
    }
}

#[cfg(test)]
mod context_bar_tests {
    use super::fit_segments;
    use ratatui::text::{Line, Span};

    fn seg(priority: u8, text: &str) -> (u8, Vec<Span<'static>>) {
        (priority, vec![Span::raw(text.to_string())])
    }

    /// The Sync then Focus segments drop first; the hint segment survives.
    #[test]
    fn fit_segments_drops_lowest_priority_first() {
        crate::tui::test_support::pin_theme();
        let segments = vec![
            seg(u8::MAX, &"M".repeat(14)), // Mode
            seg(2, &"F".repeat(21)),       // Focus
            seg(1, &"S".repeat(18)),       // Sync
            seg(4, &"C".repeat(13)),       // Change
            seg(u8::MAX, &"H".repeat(29)), // hints
        ];
        // Total = 14+21+18+13+29 + 4*3 separators = 107.
        let fitted = fit_segments(segments.clone(), 80);
        let text: String = Line::from(fitted.clone()).to_string();
        assert!(!text.contains('S'), "Sync must drop first: {text}");
        assert!(!text.contains('F'), "Focus must drop second: {text}");
        assert!(text.contains('H'), "hints must survive: {text}");
        assert!(Line::from(fitted).width() <= 80);

        // At 120 nothing drops.
        let fitted = fit_segments(segments, 120);
        let text: String = Line::from(fitted).to_string();
        assert!(text.contains('S') && text.contains('F'));
    }
}

#[cfg(test)]
mod unified_entries_tests {
    use super::*;
    use crate::diff::ComponentChange;
    use crate::model::Component;

    fn component(name: &str, version: &str, index: usize) -> Component {
        Component::new(name.to_string(), format!("ref-{index}")).with_version(version.to_string())
    }

    /// A diff with these removed and added components, `(name, version)`.
    fn diff_of(removed: &[(&str, &str)], added: &[(&str, &str)]) -> DiffResult {
        let mut result = DiffResult::new();
        for (index, (name, version)) in removed.iter().enumerate() {
            result.components.removed.push(ComponentChange::removed(
                &component(name, version, index),
                1,
            ));
        }
        for (index, (name, version)) in added.iter().enumerate() {
            result
                .components
                .added
                .push(ComponentChange::added(&component(name, version, index), 1));
        }
        result
    }

    type Row = (String, Option<String>, Option<String>, UnifiedChangeType);

    fn rows(entries: &[UnifiedEntry]) -> Vec<Row> {
        entries
            .iter()
            .map(|entry| {
                (
                    entry.name.clone(),
                    entry.old_version.clone(),
                    entry.new_version.clone(),
                    entry.change_type,
                )
            })
            .collect()
    }

    /// The rows by the rule itself, written out the slow way: each removed
    /// component, in order, takes the first added component of its name
    /// (case ignored) that no earlier one took.
    fn rows_by_scanning(result: &DiffResult) -> Vec<Row> {
        let mut rows: Vec<Row> = Vec::new();
        let mut taken = vec![false; result.components.added.len()];
        for removed in &result.components.removed {
            let found = result
                .components
                .added
                .iter()
                .enumerate()
                .find(|(index, added)| {
                    !taken[*index] && added.name.to_lowercase() == removed.name.to_lowercase()
                });
            match found {
                Some((index, added)) => {
                    taken[index] = true;
                    let change =
                        match (removed.old_version.as_deref(), added.new_version.as_deref()) {
                            (Some(old), Some(new))
                                if detect_version_downgrade(old, new)
                                    == VersionChange::Downgrade =>
                            {
                                UnifiedChangeType::Downgrade
                            }
                            _ => UnifiedChangeType::Upgrade,
                        };
                    rows.push((
                        removed.name.clone(),
                        removed.old_version.clone(),
                        added.new_version.clone(),
                        change,
                    ));
                }
                None => rows.push((
                    removed.name.clone(),
                    removed.old_version.clone(),
                    None,
                    UnifiedChangeType::Removed,
                )),
            }
        }
        for (index, added) in result.components.added.iter().enumerate() {
            if !taken[index] {
                rows.push((
                    added.name.clone(),
                    None,
                    added.new_version.clone(),
                    UnifiedChangeType::Added,
                ));
            }
        }
        // The builder's order, by the same key, with a stable sort.
        let mut entries: Vec<UnifiedEntry> = rows
            .into_iter()
            .map(
                |(name, old_version, new_version, change_type)| UnifiedEntry {
                    name,
                    old_version,
                    new_version,
                    change_type,
                },
            )
            .collect();
        entries.sort_by_key(unified_sort_key);
        self::rows(&entries)
    }

    #[test]
    fn a_removed_component_takes_the_first_added_one_of_its_name() {
        let result = diff_of(
            &[
                ("lodash", "4.17.20"),
                ("Left-Pad", "1.0.0"),
                ("gone", "1.0.0"),
            ],
            &[
                ("new", "0.1.0"),
                ("left-pad", "1.3.0"),
                ("lodash", "4.17.21"),
                ("lodash", "5.0.0"),
            ],
        );

        let entries = build_unified_entries(&result);

        let some = |text: &str| Some(text.to_string());
        assert_eq!(
            rows(&entries),
            [
                // Upgrades first, the larger bump first.
                (
                    "Left-Pad".to_string(),
                    some("1.0.0"),
                    some("1.3.0"),
                    UnifiedChangeType::Upgrade
                ),
                (
                    "lodash".to_string(),
                    some("4.17.20"),
                    some("4.17.21"),
                    UnifiedChangeType::Upgrade
                ),
                (
                    "gone".to_string(),
                    some("1.0.0"),
                    None,
                    UnifiedChangeType::Removed
                ),
                // The second `lodash` was taken by no removed component.
                (
                    "lodash".to_string(),
                    None,
                    some("5.0.0"),
                    UnifiedChangeType::Added
                ),
                (
                    "new".to_string(),
                    None,
                    some("0.1.0"),
                    UnifiedChangeType::Added
                ),
            ]
        );
    }

    /// Names that repeat, in several spellings, on both sides: the rows are
    /// those the rule gives when it is applied by scanning.
    #[test]
    fn the_rows_are_those_of_a_scan_for_each_removed_component() {
        let names = ["alpha", "Alpha", "ALPHA", "beta", "Beta", "gamma", "delta"];
        let pick = |seed: usize| -> (&str, String) {
            let name = names[(seed * 7 + seed / 3) % names.len()];
            (
                name,
                format!("{}.{}.{}", seed % 3, (seed * 5) % 4, seed % 7),
            )
        };
        let removed: Vec<(&str, String)> = (0..60).map(pick).collect();
        let added: Vec<(&str, String)> = (100..175).map(pick).collect();
        let removed: Vec<(&str, &str)> = removed.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let added: Vec<(&str, &str)> = added.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let result = diff_of(&removed, &added);

        assert_eq!(
            rows(&build_unified_entries(&result)),
            rows_by_scanning(&result)
        );
    }

    /// Two SBOMs with little in common give a diff of thousands of removed
    /// and added components. Pairing them took a scan of every added
    /// component for each removed one, and it ran for every frame: 0.15 s
    /// a frame at 2,000 of each, a hundred times that at 20,000.
    #[test]
    fn twenty_thousand_removed_and_added_components_are_paired_at_once() {
        let removed: Vec<(String, String)> = (0..20_000)
            .map(|i| (format!("removed-package-{i}"), format!("1.{i}.0")))
            .collect();
        let added: Vec<(String, String)> = (0..20_000)
            .map(|i| (format!("added-package-{i}"), format!("2.{i}.0")))
            .collect();
        let removed: Vec<(&str, &str)> = removed
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let added: Vec<(&str, &str)> = added
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let result = diff_of(&removed, &added);

        let started = std::time::Instant::now();
        let entries = build_unified_entries(&result);
        let took = started.elapsed();

        assert_eq!(entries.len(), 40_000);
        assert!(
            took < std::time::Duration::from_secs(5),
            "pairing 20,000 removed with 20,000 added components took {took:?}"
        );
    }

    /// Regression for Side-by-Side search panic when a component name contains
    /// Turkish `İ` (2B -> 3B on `.to_lowercase()`).
    #[test]
    fn highlight_search_matches_handles_turkish_dotted_i() {
        let scheme = crate::tui::theme::colors();
        let spans = super::highlight_search_matches(
            "İstanbul-pkg",
            "pkg",
            scheme.text,
            scheme.search_highlight_bg,
        );
        let joined: String = spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(joined, "İstanbul-pkg");
        assert!(
            spans
                .iter()
                .any(|s| s.content == "pkg" && s.style.bg == Some(scheme.search_highlight_bg)),
            "expected 'pkg' span to be highlighted: {spans:?}"
        );
    }
}
