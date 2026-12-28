//! Custom widgets for the TUI.
//!
//! This module provides reusable widgets for both View and Diff TUI modes.

mod severity_badge;
mod tree;

pub use severity_badge::SeverityBadge;
pub use tree::{
    Tree, TreeNode, TreeState, detect_component_label, detect_component_type, extract_display_name,
};

use crate::tui::theme::colors;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState},
};

/// Standard master-detail split ratio (55% master, 45% detail).
pub const MASTER_DETAIL_SPLIT: [Constraint; 2] =
    [Constraint::Percentage(55), Constraint::Percentage(45)];

/// Standard filter bar height.
pub const FILTER_BAR_HEIGHT: u16 = 3;

/// Render a vertical scrollbar on the right side of an area.
///
/// Only renders if `total` items exceed the visible viewport height.
/// The area should be the inner area (after borders) — typically obtained
/// via `area.inner(Margin { vertical: 1, horizontal: 0 })`.
pub fn render_scrollbar(frame: &mut ratatui::Frame, area: Rect, total: usize, position: usize) {
    if total <= area.height as usize || area.height == 0 {
        return;
    }
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .thumb_style(Style::default().fg(colors().accent))
        .track_style(Style::default().fg(colors().muted))
        .begin_symbol(Some("▲"))
        .end_symbol(Some("▼"));

    let mut scrollbar_state = ScrollbarState::new(total).position(position);

    frame.render_stateful_widget(scrollbar, area, &mut scrollbar_state);
}

/// Helper function to create a centered rectangle.
pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

/// Truncate a string with ellipsis, using Unicode display width for accuracy.
pub fn truncate_str(s: &str, max_width: usize) -> String {
    use unicode_width::UnicodeWidthChar;
    use unicode_width::UnicodeWidthStr;

    let display_width = UnicodeWidthStr::width(s);
    if display_width <= max_width {
        s.to_string()
    } else if max_width > 3 {
        let mut width = 0;
        let truncated: String = s
            .chars()
            .take_while(|ch| {
                let w = UnicodeWidthChar::width(*ch).unwrap_or(0);
                if width + w > max_width - 3 {
                    return false;
                }
                width += w;
                true
            })
            .collect();
        format!("{truncated}...")
    } else {
        let mut width = 0;
        s.chars()
            .take_while(|ch| {
                let w = UnicodeWidthChar::width(*ch).unwrap_or(0);
                if width + w > max_width {
                    return false;
                }
                width += w;
                true
            })
            .collect()
    }
}

/// Format a count with appropriate suffix (K, M).
pub fn format_count(count: usize) -> String {
    if count >= 1_000_000 {
        format!("{:.1}M", count as f64 / 1_000_000.0)
    } else if count >= 1_000 {
        format!("{:.1}K", count as f64 / 1_000.0)
    } else {
        count.to_string()
    }
}

/// Render an enhanced empty state with icon and action hint.
pub fn render_empty_state_enhanced(
    frame: &mut ratatui::Frame,
    area: Rect,
    icon: &str,
    message: &str,
    reason: Option<&str>,
    action_hint: Option<&str>,
) {
    let mut lines = vec![
        Line::from(""),
        Line::styled(icon, Style::default().fg(colors().text_muted)),
        Line::from(""),
        Line::styled(message, Style::default().fg(colors().text)),
    ];

    if let Some(r) = reason {
        lines.push(Line::from(""));
        lines.push(Line::styled(r, Style::default().fg(colors().text_muted)));
    }

    if let Some(hint) = action_hint {
        lines.push(Line::from(""));
        lines.push(Line::styled(hint, Style::default().fg(colors().accent)));
    }

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(colors().border)),
        )
        .alignment(Alignment::Center);

    frame.render_widget(paragraph, area);
}

/// Render a "no results" state specifically for filtered views.
pub fn render_no_results_state(
    frame: &mut ratatui::Frame,
    area: Rect,
    filter_name: &str,
    filter_value: &str,
) {
    let lines = vec![
        Line::from(""),
        Line::styled("(empty)", Style::default().fg(colors().text_muted)),
        Line::from(""),
        Line::styled("No results found", Style::default().fg(colors().text)),
        Line::from(""),
        Line::from(vec![
            Span::styled("Filter: ", Style::default().fg(colors().text_muted)),
            Span::styled(
                format!("{filter_name} = {filter_value}"),
                Style::default().fg(colors().accent),
            ),
        ]),
        Line::from(""),
        Line::styled(
            "Press [f] to change filter or [Esc] to clear",
            Style::default().fg(colors().text_muted),
        ),
    ];

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(colors().border)),
        )
        .alignment(Alignment::Center);

    frame.render_widget(paragraph, area);
}

/// Render no-results state with an additional contextual hint line.
pub fn render_no_results_state_with_hint(
    frame: &mut ratatui::Frame,
    area: Rect,
    filter_name: &str,
    filter_value: &str,
    hint: &str,
) {
    let mut lines = vec![
        Line::from(""),
        Line::styled("\u{1f50d}", Style::default().fg(colors().text_muted)),
        Line::from(""),
        Line::styled("No results found", Style::default().fg(colors().text)),
        Line::from(""),
        Line::from(vec![
            Span::styled("Filter: ", Style::default().fg(colors().text_muted)),
            Span::styled(
                format!("{filter_name} = {filter_value}"),
                Style::default().fg(colors().accent),
            ),
        ]),
    ];
    if !hint.is_empty() {
        lines.push(Line::styled(
            hint.to_string(),
            Style::default().fg(colors().text_muted),
        ));
    }
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "Press [f] to change filter or [Esc] to clear",
        Style::default().fg(colors().text_muted),
    ));

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(colors().border)),
        )
        .alignment(Alignment::Center);

    frame.render_widget(paragraph, area);
}

/// Render a mode indicator badge for the header.
pub fn render_mode_indicator(mode: &str) -> Span<'static> {
    let scheme = colors();
    let (label, color) = match mode.to_lowercase().as_str() {
        "diff" => ("DIFF", scheme.modified),
        "view" => ("VIEW", scheme.primary),
        "multi-diff" | "multidiff" => ("MULTI", scheme.added),
        "timeline" => ("TIME", scheme.secondary),
        "matrix" => ("MATRIX", scheme.high),
        _ => ("MODE", scheme.muted),
    };

    Span::styled(
        format!(" {label} "),
        Style::default()
            .fg(scheme.badge_fg_for(color))
            .bg(color)
            .bold(),
    )
}

/// Minimum terminal size requirements.
pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 24;

/// Check if terminal meets minimum size requirements.
pub const fn check_terminal_size(width: u16, height: u16) -> Result<(), (u16, u16)> {
    if width < MIN_WIDTH || height < MIN_HEIGHT {
        Err((MIN_WIDTH, MIN_HEIGHT))
    } else {
        Ok(())
    }
}

/// Render a "terminal too small" message.
pub fn render_size_warning(
    frame: &mut ratatui::Frame,
    area: Rect,
    required_width: u16,
    required_height: u16,
) {
    let lines = vec![
        Line::styled(
            "Terminal too small",
            Style::default().fg(colors().warning).bold(),
        ),
        Line::from(""),
        Line::from(vec![
            Span::raw("Current: "),
            Span::styled(
                format!("{}x{}", area.width, area.height),
                Style::default().fg(colors().text),
            ),
        ]),
        Line::from(vec![
            Span::raw("Required: "),
            Span::styled(
                format!("{required_width}x{required_height}"),
                Style::default().fg(colors().accent),
            ),
        ]),
        Line::from(""),
        Line::styled(
            "Please resize your terminal",
            Style::default().fg(colors().text_muted),
        ),
    ];

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(colors().warning)),
        )
        .alignment(Alignment::Center);

    frame.render_widget(paragraph, area);
}

#[cfg(test)]
mod truncate_str_tests {
    use super::truncate_str;
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn shorter_than_max_is_unchanged() {
        assert_eq!(truncate_str("hello", 10), "hello");
        assert_eq!(truncate_str("hello", 5), "hello");
    }

    #[test]
    fn longer_ascii_gets_ellipsis_at_exact_width() {
        assert_eq!(truncate_str("abcdefghij", 8), "abcde..."); // 5 + "..." == 8
    }

    #[test]
    fn multibyte_never_panics_and_stays_within_width() {
        // Accented Latin: each char is 1 display col but 2 bytes — byte-slicing
        // at a non-char boundary used to panic here.
        let out = truncate_str("café-latté-münchen", 6);
        assert!(UnicodeWidthStr::width(out.as_str()) <= 6);
        assert!(out.ends_with("..."));
    }

    #[test]
    fn cjk_double_width_is_counted_as_two_cells() {
        let out = truncate_str("字符串截断测试", 7);
        assert!(UnicodeWidthStr::width(out.as_str()) <= 7);
    }

    #[test]
    fn emoji_stays_within_width() {
        let out = truncate_str("🚀🚀🚀🚀🚀", 5);
        assert!(UnicodeWidthStr::width(out.as_str()) <= 5);
    }

    #[test]
    fn tiny_and_zero_max_width_do_not_panic_or_ellipsize() {
        assert_eq!(truncate_str("hello", 0), "");
        let out = truncate_str("hello", 2);
        assert!(UnicodeWidthStr::width(out.as_str()) <= 2);
        assert!(!out.contains("...")); // max_width <= 3 => no ellipsis
    }
}
