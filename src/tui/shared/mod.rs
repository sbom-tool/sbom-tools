//! Shared rendering functions used by both App (diff mode) and `ViewApp` (view mode).
//!
//! These pure rendering functions take domain types directly (`&QualityReport`,
//! `&Violation`) with no app-specific dependencies, enabling both TUIs to
//! delegate to common code.

pub mod compliance;
pub mod components;
pub mod crypto;
pub mod export;
pub mod licenses;
pub mod quality;
pub mod source;
pub mod text;
pub mod vulnerabilities;

use crossterm::{
    cursor::Show,
    event::DisableMouseCapture,
    execute,
    terminal::{LeaveAlternateScreen, disable_raw_mode},
};
use std::sync::atomic::{AtomicBool, Ordering};

/// Tracks whether this process currently owns the terminal in raw/alt-screen mode.
/// Guards the global panic hook so panics outside an active TUI session do not
/// emit terminal escape sequences to stdout.
static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Set by the `SIGINT`/`SIGTERM`/`SIGHUP` handler while a TUI is running so the
/// event loop exits cleanly and `TerminalGuard::drop` restores the terminal.
static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Install the process-wide termination signal handler (at most once).
fn install_signal_handler() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = ctrlc::set_handler(|| {
            TERMINATE_REQUESTED.store(true, Ordering::SeqCst);
        });
    });
}

/// Whether an external termination signal (`SIGINT`/`SIGTERM`/`SIGHUP`) asked
/// the TUI to exit cleanly.
#[must_use]
pub(crate) fn termination_requested() -> bool {
    TERMINATE_REQUESTED.load(Ordering::SeqCst)
}

/// Restore the terminal to its normal state (cooked mode, mouse capture off,
/// main screen, cursor visible).
///
/// Errors are ignored so this is safe to call from a panic hook and
/// idempotent with the normal TUI exit path.
pub(crate) fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(
        std::io::stdout(),
        DisableMouseCapture,
        LeaveAlternateScreen,
        Show
    );
}

/// Install a panic hook that restores the terminal before delegating to the
/// previously installed hook, so a panic inside the TUI doesn't leave the
/// shell in raw mode with the backtrace swallowed by the alternate screen.
///
/// Installs at most once per process; subsequent calls are no-ops.
pub(crate) fn install_panic_hook() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
                restore_terminal();
            }
            previous(info);
        }));
    });
}

/// Find the largest byte index <= `index` that is on a UTF-8 char boundary.
pub(crate) const fn floor_char_boundary(s: &str, index: usize) -> usize {
    s.floor_char_boundary(index)
}

/// A hash value shortened for a detail panel: its first `head` characters,
/// `...`, and its last `tail` characters. A value of no more than `head +
/// tail` characters is shown whole.
///
/// A digest is hex, but the value is whatever text the document holds, so
/// it is cut by characters: a cut by bytes panics inside a character that
/// takes more than one.
pub(crate) fn shorten_hash(value: &str, head: usize, tail: usize) -> String {
    let count = value.chars().count();
    if count <= head + tail {
        return value.to_string();
    }
    let byte_at = |place: usize| {
        value
            .char_indices()
            .nth(place)
            .map_or(value.len(), |(at, _)| at)
    };
    format!(
        "{}...{}",
        &value[..byte_at(head)],
        &value[byte_at(count - tail)..]
    )
}

/// RAII guard that switches the terminal into raw + alternate-screen mode on
/// construction and restores it on drop.
///
/// The run loop returns `io::Error` via `?` from `terminal.draw` / `events.next`,
/// which previously skipped the manual teardown and left the shell in raw mode (the
/// panic hook only covers unwinds). Because `Drop` runs on normal return, on the `?`
/// early-return, and during panic unwinding, this restores the terminal on every exit
/// path — and de-duplicates the enter/leave sequence shared by `run_tui` and
/// `run_view_tui`.
pub(crate) struct TerminalGuard;

impl TerminalGuard {
    /// Enter raw + alternate-screen mode with mouse capture.
    ///
    /// Fails early without writing escape sequences when stdin or stdout is not
    /// an interactive terminal (e.g. explicit `--output tui` on a piped stream).
    pub(crate) fn enter() -> std::io::Result<Self> {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Err(std::io::Error::other(
                "TUI requires an interactive terminal (use --output summary or --output json when piped)",
            ));
        }
        if std::env::var("TERM")
            .ok()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("dumb"))
        {
            return Err(std::io::Error::other(
                "TUI is unsupported on TERM=dumb (use --output summary or --output json)",
            ));
        }
        TERMINATE_REQUESTED.store(false, Ordering::SeqCst);
        install_signal_handler();
        crossterm::terminal::enable_raw_mode()?;
        // Construct the guard right after enabling raw mode so Drop still
        // restores the terminal if entering alternate screen fails.
        TUI_ACTIVE.store(true, Ordering::SeqCst);
        let guard = Self;
        crossterm::execute!(
            std::io::stdout(),
            crossterm::terminal::EnterAlternateScreen,
            crossterm::event::EnableMouseCapture
        )?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        TUI_ACTIVE.store(false, Ordering::SeqCst);
        // Best-effort restore; ignore errors (nothing useful to do on failure, and
        // Drop must not panic).
        restore_terminal();
    }
}

/// A horizontal window over the tab list: which entries render, and whether
/// either side is clipped (rendered as a "« "/" »" marker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TabWindow {
    pub start: usize,
    pub end: usize,
    pub clipped_left: bool,
    pub clipped_right: bool,
}

/// What a click on the windowed tab bar hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabHit {
    /// A visible tab (GLOBAL index into the full entry list).
    Tab(usize),
    /// The leading "«" overflow marker.
    PrevMarker,
    /// The trailing "»" overflow marker.
    NextMarker,
    /// A divider or dead space.
    Miss,
}

/// Compute the window of tab labels that fits `avail` columns, always keeping
/// `selected` visible and growing greedily around it. Two columns per clipped
/// side are reserved for the "« "/" »" markers.
///
/// The single geometry contract shared by both render paths and both mouse
/// hit-tests — the ratatui `Tabs` widget's internal truncation silently hid
/// tabs past the width with no indicator.
#[must_use]
pub fn tab_window(
    label_widths: &[u16],
    divider_width: u16,
    selected: usize,
    avail: u16,
) -> TabWindow {
    let n = label_widths.len();
    if n == 0 {
        return TabWindow::default();
    }
    let selected = selected.min(n - 1);

    let fits = |start: usize, end: usize| -> bool {
        let labels: u16 = label_widths[start..end].iter().sum();
        let dividers = divider_width * (end - start).saturating_sub(1) as u16;
        let markers = u16::from(start > 0) * 2 + u16::from(end < n) * 2;
        labels + dividers + markers <= avail
    };

    // Everything fits: no window, no markers.
    let full: u16 = label_widths.iter().sum::<u16>() + divider_width * (n - 1) as u16;
    if full <= avail {
        return TabWindow {
            start: 0,
            end: n,
            clipped_left: false,
            clipped_right: false,
        };
    }

    let (mut start, mut end) = (selected, selected + 1);
    loop {
        let can_right = end < n && fits(start, end + 1);
        let can_left = start > 0 && fits(start - 1, end);
        if can_right {
            end += 1;
        } else if can_left {
            start -= 1;
        } else {
            break;
        }
    }

    TabWindow {
        start,
        end,
        clipped_left: start > 0,
        clipped_right: end < n,
    }
}

/// Hit-test a click against the WINDOWED tab bar. Mirrors the hand-rolled
/// render exactly: optional 2-col "« " marker, then `labels[start..end]`
/// joined by `divider_width`-col dividers, then an optional 2-col " »".
/// Returned tab indices are GLOBAL (offset by `window.start`).
#[must_use]
pub fn tab_bar_hit_windowed(
    labels: &[String],
    window: TabWindow,
    left: u16,
    divider_width: u16,
    click_x: u16,
) -> TabHit {
    use unicode_width::UnicodeWidthStr;

    if click_x < left {
        return TabHit::Miss;
    }
    let mut cursor = left;
    if window.clipped_left {
        if click_x < cursor + 2 {
            return TabHit::PrevMarker;
        }
        cursor += 2;
    }
    let start = window.start.min(labels.len());
    let end = window.end.min(labels.len()).max(start);
    let visible = &labels[start..end];
    for (i, label) in visible.iter().enumerate() {
        let span = UnicodeWidthStr::width(label.as_str()) as u16;
        if click_x >= cursor && click_x < cursor.saturating_add(span) {
            return TabHit::Tab(start + i);
        }
        cursor = cursor.saturating_add(span);
        if i + 1 != visible.len() {
            cursor = cursor.saturating_add(divider_width);
        }
    }
    if window.clipped_right
        && end < labels.len()
        && click_x >= cursor
        && click_x < cursor.saturating_add(2)
    {
        return TabHit::NextMarker;
    }
    TabHit::Miss
}

/// Render a windowed `[key] title ` tab bar with bottom rule and `«`/`»` overflow
/// indicators, returning the computed [`TabWindow`] so mouse hit-testing stays
/// strictly in sync with what was painted.
///
/// Shared by both Diff (`tui::ui`) and View (`tui::view::ui`) modes.
pub(crate) fn render_windowed_tab_bar(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    tabs: &[(String, &str)],
    selected_idx: usize,
) -> TabWindow {
    use crate::tui::theme::colors;
    use ratatui::{
        style::Style,
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
    };
    use unicode_width::UnicodeWidthStr;

    let widths: Vec<u16> = tabs
        .iter()
        .map(|(key, title)| UnicodeWidthStr::width(format!("[{key}] {title} ").as_str()) as u16)
        .collect();
    let window = tab_window(&widths, 3, selected_idx, area.width);

    let mut spans: Vec<Span> = Vec::new();
    if window.clipped_left {
        spans.push(Span::styled(
            "\u{ab} ",
            Style::default().fg(colors().accent).bold(),
        ));
    }
    for (rel, (idx, (key, title))) in tabs
        .iter()
        .enumerate()
        .skip(window.start)
        .take(window.end - window.start)
        .enumerate()
    {
        if rel > 0 {
            spans.push(Span::styled(
                " \u{2502} ",
                Style::default().fg(colors().muted),
            ));
        }
        let is_active = idx == selected_idx;
        let key_style = if is_active {
            Style::default().fg(colors().accent).bold()
        } else {
            Style::default().fg(colors().muted)
        };
        let title_style = if is_active {
            Style::default().fg(colors().accent).bold()
        } else {
            Style::default().fg(colors().text_muted)
        };
        spans.push(Span::styled(format!("[{key}]"), key_style));
        spans.push(Span::styled(format!(" {title} "), title_style));
    }
    if window.clipped_right {
        spans.push(Span::styled(
            " \u{bb}",
            Style::default().fg(colors().accent).bold(),
        ));
    }

    let bar = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(colors().border)),
    );
    frame.render_widget(bar, area);
    window
}

/// Render the centered 1-line footer bar shared by Diff and View TUIs:
/// - When `status_message` is `Some`, paints a prominent `ℹ <msg>` notice.
/// - Otherwise budgets `hints` against `area.width`, reserving room for the
///   optional `[y] copy <preview>` suffix (sacrificed before global hints if
///   narrow).
pub(crate) fn render_budgeted_footer(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    status_message: Option<&str>,
    hints: &[(&str, &str)],
    yank_text: Option<String>,
) {
    use crate::tui::theme::{colors, fit_footer_hints, footer_hints_width, render_footer_hints};
    use ratatui::{
        layout::Alignment,
        style::Style,
        text::{Line, Span},
        widgets::Paragraph,
    };
    use unicode_width::UnicodeWidthStr;

    if let Some(msg) = status_message {
        let status_line = Line::from(vec![
            Span::styled("ℹ ", Style::default().fg(colors().accent)),
            Span::styled(msg, Style::default().fg(colors().accent).bold()),
        ]);
        let footer = Paragraph::new(status_line)
            .alignment(Alignment::Center)
            .style(Style::default());
        frame.render_widget(footer, area);
        return;
    }

    let yank_suffix = yank_text.map(|t| {
        if t.len() > 30 {
            let end = floor_char_boundary(&t, 27);
            format!("{}...", &t[..end])
        } else {
            t
        }
    });
    let yank_width = yank_suffix
        .as_ref()
        .map_or(0, |t| 10 + UnicodeWidthStr::width(t.as_str()) as u16);

    let (mut kept, mut elided) = fit_footer_hints(hints, area.width.saturating_sub(yank_width));
    let elision_w = if elided { 2 } else { 0 };
    let yank_suffix = if footer_hints_width(&kept) + elision_w + yank_width > area.width {
        let refit = fit_footer_hints(hints, area.width);
        kept = refit.0;
        elided = refit.1;
        None
    } else {
        yank_suffix
    };
    let mut footer_spans = render_footer_hints(&kept, elided);

    if let Some(truncated) = yank_suffix {
        footer_spans.push(Span::styled(" ", Style::default()));
        footer_spans.push(Span::styled("[y]", Style::default().fg(colors().accent)));
        footer_spans.push(Span::styled(
            format!(" copy {truncated}"),
            Style::default().fg(colors().text_muted),
        ));
    }

    let footer = Paragraph::new(Line::from(footer_spans))
        .alignment(Alignment::Center)
        .style(Style::default().fg(colors().text_muted));
    frame.render_widget(footer, area);
}

#[cfg(test)]
mod tab_window_tests {
    use super::{
        TabHit, TabWindow, render_budgeted_footer, render_windowed_tab_bar, tab_bar_hit_windowed,
        tab_window,
    };

    #[test]
    fn shared_tab_bar_and_footer_render_cleanly() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let tabs = vec![
            ("1".to_string(), "Overview"),
            ("2".to_string(), "Components"),
            ("3".to_string(), "Vulnerabilities"),
            ("4".to_string(), "Compliance"),
            ("5".to_string(), "Source"),
        ];
        let mut term = Terminal::new(TestBackend::new(40, 3)).expect("test terminal");
        let mut win = TabWindow::default();
        term.draw(|frame| {
            let area = frame.area();
            win = render_windowed_tab_bar(
                frame,
                ratatui::layout::Rect::new(0, 0, area.width, 2),
                &tabs,
                2,
            );
            render_budgeted_footer(
                frame,
                ratatui::layout::Rect::new(0, 2, area.width, 1),
                Some("Theme: light"),
                &[("q", "quit")],
                Some("pkg".to_string()),
            );
        })
        .expect("draw");
        assert!(win.clipped_left || win.clipped_right);
        let row2: String = (0..40)
            .map(|x| term.backend().buffer()[(x, 2)].symbol())
            .collect();
        assert!(row2.contains("Theme: light"));
    }

    const W: &[u16] = &[12, 14, 16, 12, 18, 11, 14, 8, 9, 9]; // 10 tabs

    #[test]
    fn tab_window_no_markers_when_fits() {
        let w = tab_window(W, 3, 0, 400);
        assert_eq!((w.start, w.end), (0, 10));
        assert!(!w.clipped_left && !w.clipped_right);
    }

    #[test]
    fn tab_window_keeps_selected_visible() {
        for avail in [40u16, 60, 80, 120, 200] {
            for selected in [0usize, 4, 9] {
                let w = tab_window(W, 3, selected, avail);
                assert!(
                    (w.start..w.end).contains(&selected),
                    "selected {selected} outside window {w:?} at avail {avail}"
                );
                // Rendered width must fit the budget.
                let labels: u16 = W[w.start..w.end].iter().sum();
                let dividers = 3 * (w.end - w.start).saturating_sub(1) as u16;
                let markers = u16::from(w.clipped_left) * 2 + u16::from(w.clipped_right) * 2;
                assert!(
                    labels + dividers + markers <= avail,
                    "window {w:?} overflows {avail}"
                );
            }
        }
    }

    #[test]
    fn tab_window_marks_clipped_sides() {
        let w = tab_window(W, 3, 4, 60);
        assert!(w.clipped_left, "tabs before the window need a « marker");
        assert!(w.clipped_right, "tabs after the window need a » marker");
    }

    #[test]
    fn tab_bar_hit_windowed_respects_offset() {
        let labels: Vec<String> = (0..10).map(|i| format!("[{i}] Tab{i} ")).collect();
        let window = TabWindow {
            start: 3,
            end: 6,
            clipped_left: true,
            clipped_right: true,
        };
        // Click on the « marker cell.
        assert_eq!(
            tab_bar_hit_windowed(&labels, window, 0, 3, 0),
            TabHit::PrevMarker
        );
        // First visible label starts after the 2-col marker; its hit returns
        // the GLOBAL index 3.
        assert_eq!(
            tab_bar_hit_windowed(&labels, window, 0, 3, 3),
            TabHit::Tab(3)
        );
    }

    /// Regression: switching from an 8-tab profile to a 6-tab profile while
    /// below minimum terminal size leaves `tab_window.end == 8`; clicking the
    /// tab bar must clamp safely instead of panicking on `&labels[start..end]`.
    #[test]
    fn tab_bar_hit_windowed_clamps_stale_window() {
        let labels: Vec<String> = (0..6).map(|i| format!("[{}] Tab{i} ", i + 1)).collect();
        let stale = TabWindow {
            start: 0,
            end: 8,
            clipped_left: false,
            clipped_right: true,
        };
        let hit = tab_bar_hit_windowed(&labels, stale, 0, 3, 2);
        assert_eq!(hit, TabHit::Tab(0));
    }
}
