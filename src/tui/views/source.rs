//! Source tab rendering for App (diff mode) — side-by-side layout.

use crate::tui::app_states::SourceSide;
use crate::tui::app_states::source::SourceDiffState;
use crate::tui::shared::source::{prepare_source_panel, render_source_panel, render_str};
use crate::tui::theme::colors;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Scrollbar, ScrollbarOrientation, ScrollbarState};
use std::fmt::Write;

/// Where the Source tab drawn at some area puts its parts.
struct SourceAreas {
    old: Rect,
    new: Rect,
    /// The detail strip, when it is shown.
    detail: Option<Rect>,
}

/// Lay out the Source tab. The step that prepares a frame and the one that
/// draws it both go through this.
fn source_areas(area: Rect, show_detail: bool) -> SourceAreas {
    // Detail is a bottom strip: the old side-column squeezed both source
    // panels to ~30 cols for six one-line facts; a horizontal strip keeps the
    // panels full-width and fits the detail lines comfortably.
    let (panels_area, detail) = if show_detail {
        let vchunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(10), Constraint::Length(8)])
            .split(area);
        (vchunks[0], Some(vchunks[1]))
    } else {
        (area, None)
    };

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(panels_area);

    SourceAreas {
        old: chunks[0],
        new: chunks[1],
        detail,
    }
}

/// The block around the detail strip.
fn detail_block() -> Block<'static> {
    let scheme = colors();
    Block::default()
        .title(" Detail ")
        .title_style(Style::default().fg(scheme.accent).bold())
        .borders(Borders::ALL)
        .border_style(Style::default().fg(scheme.accent))
}

/// Bring the Source tab's state up to date for a frame drawn at `area`.
///
/// Everything a frame changes is changed here, so that [`render_source`]
/// only reads: where the detail strip is (for the mouse), each panel's row
/// list, selection and scroll position, the alignment of the two panels,
/// and the scroll position of the detail strip.
pub fn prepare_source(area: Rect, source: &mut SourceDiffState) {
    let areas = source_areas(area, source.show_detail);
    source.detail_strip_top = areas.detail.map(|detail| detail.y);

    // Reset alignment if either panel's flat cache was invalidated (will be rebuilt below)
    if !source.old_panel.flat_cache_valid || !source.new_panel.flat_cache_valid {
        source.alignment_applied = false;
    }

    // Align component panels by inserting gap placeholders. It brings both
    // row lists up to date first; the selection, the change positions and
    // the scroll position are then worked out from the rows as drawn.
    source.align_component_panels();

    prepare_source_panel(&mut source.old_panel, areas.old);
    prepare_source_panel(&mut source.new_panel, areas.new);

    // Clamp the detail strip's scroll to the text of the selected row
    if let Some(detail_area) = areas.detail {
        let inner = detail_block().inner(detail_area);
        if inner.width >= 2 && inner.height >= 1 {
            let total_lines = source
                .selected_detail()
                .map_or(0, |detail| detail.lines().count());
            let last_start = total_lines.saturating_sub(inner.height as usize);
            if source.detail_scroll > last_start {
                source.detail_scroll = last_start;
            }
        }
    }
}

/// Render the source tab with side-by-side old/new SBOM panels.
///
/// It reads the state and changes none of it: [`prepare_source`] must have
/// run for the same `area` since the state last changed.
pub fn render_source(frame: &mut Frame, area: Rect, source: &SourceDiffState) {
    let areas = source_areas(area, source.show_detail);
    if let Some(detail_area) = areas.detail {
        render_detail_panel(frame, detail_area, source);
    }

    let active = source.active_side;
    let sync_label = if source.is_synced() { " [sync]" } else { "" };

    let (old_added, old_removed, old_modified) =
        SourceDiffState::annotation_counts(&source.old_panel);
    let (new_added, new_removed, new_modified) =
        SourceDiffState::annotation_counts(&source.new_panel);

    let old_badge = format_change_badge(old_added, old_removed, old_modified);
    let new_badge = format_change_badge(new_added, new_removed, new_modified);

    let old_title = format!("Old SBOM{sync_label}{old_badge}");
    let new_title = format!("New SBOM{sync_label}{new_badge}");

    render_source_panel(
        frame,
        areas.old,
        &source.old_panel,
        &old_title,
        active == SourceSide::Old,
    );
    render_source_panel(
        frame,
        areas.new,
        &source.new_panel,
        &new_title,
        active == SourceSide::New,
    );
}

/// Render the detail panel showing info about the selected item.
fn render_detail_panel(frame: &mut Frame, area: Rect, source: &SourceDiffState) {
    let scheme = colors();

    let detail_text = source.selected_detail().unwrap_or_default();
    let lines: Vec<&str> = detail_text.lines().collect();
    let total_lines = lines.len();

    let block = detail_block();
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width < 2 || inner.height < 1 {
        return;
    }

    let visible_height = inner.height as usize;

    for (i, line) in lines
        .iter()
        .skip(source.detail_scroll)
        .take(visible_height)
        .enumerate()
    {
        let y = inner.y + i as u16;
        // Word-wrap: just truncate for now (detail values are typically short)
        render_str(
            frame.buffer_mut(),
            inner.x,
            y,
            line,
            inner.width,
            Style::default().fg(scheme.text),
        );
    }

    // Scrollbar
    if total_lines > visible_height {
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .thumb_style(Style::default().fg(scheme.accent))
            .track_style(Style::default().fg(scheme.muted));
        let mut sb_state = ScrollbarState::new(total_lines).position(source.detail_scroll);
        frame.render_stateful_widget(scrollbar, inner, &mut sb_state);
    }
}

/// Format a compact badge string showing change counts.
fn format_change_badge(added: usize, removed: usize, modified: usize) -> String {
    if added == 0 && removed == 0 && modified == 0 {
        return String::new();
    }
    let mut badge = String::new();
    if added > 0 {
        let _ = write!(badge, " +{added}");
    }
    if removed > 0 {
        let _ = write!(badge, " -{removed}");
    }
    if modified > 0 {
        let _ = write!(badge, " ~{modified}");
    }
    badge
}
