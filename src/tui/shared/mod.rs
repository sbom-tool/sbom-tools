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

    let truncate_yank = |t: &str, max_len: usize| -> String {
        if t.len() > max_len {
            let end = floor_char_boundary(t, max_len.saturating_sub(3));
            format!("{}...", &t[..end])
        } else {
            t.to_string()
        }
    };
    let yank_w = |s: &str| 10 + UnicodeWidthStr::width(s) as u16;
    let has_tab_hints = hints.len() > crate::tui::theme::FooterHints::GLOBAL_COUNT;
    let base_fit = fit_footer_hints(hints, area.width);
    let base_keeps_tab = base_fit.0.len() > crate::tui::theme::FooterHints::GLOBAL_COUNT;

    // Prefer keeping tab-local shortcuts visible over a verbose `[y] copy ...`
    // preview: try the full 30-char preview first when it drops nothing, then
    // shorten the preview to 16 chars before evicting tab hints, and sacrifice
    // the preview altogether if it would evict every tab-local hint or overflow.
    let (kept, elided, yank_suffix) = if let Some(raw_yank) = yank_text {
        let full_preview = truncate_yank(&raw_yank, 30);
        let full_w = yank_w(&full_preview);
        if footer_hints_width(hints) + full_w <= area.width {
            (hints.to_vec(), false, Some(full_preview))
        } else {
            let short_preview = truncate_yank(&raw_yank, 16);
            let short_w = yank_w(&short_preview);
            let (short_kept, short_elided) =
                fit_footer_hints(hints, area.width.saturating_sub(short_w));
            let short_elision_w = if short_elided { 2 } else { 0 };
            let short_fits =
                footer_hints_width(&short_kept) + short_elision_w + short_w <= area.width;
            let short_keeps_tab = !has_tab_hints
                || !base_keeps_tab
                || short_kept.len() > crate::tui::theme::FooterHints::GLOBAL_COUNT;
            if short_fits && short_keeps_tab {
                (short_kept, short_elided, Some(short_preview))
            } else {
                (base_fit.0, base_fit.1, None)
            }
        }
    } else {
        (base_fit.0, base_fit.1, None)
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

/// Truncate a batch of SBOM/target names to at most `max_width` display
/// characters while keeping distinct inputs visually distinct.
///
/// Naive prefix truncation turns `["fleet-v1.cdx", "fleet-v2.cdx", "fleet-v3.cdx"]`
/// into identical `"fleet-"` labels in Matrix headers and Multi-Diff target lists.
/// When prefix truncation collides:
/// 1. Strip any common filename/version suffix (`.cdx.json`, `.json`, or shared
///    trailing characters) and retry stripping a shared prefix when the unique
///    remainder fits within `max_width`.
/// 2. Otherwise middle-ellipsize (`head…tail`) so the distinguishing tail stays
///    visible.
#[must_use]
pub fn disambiguate_short_labels(names: &[&str], max_width: usize) -> Vec<String> {
    if names.is_empty() || max_width == 0 {
        return vec![String::new(); names.len()];
    }

    let prefix_trunc = |s: &str| -> String { s.chars().take(max_width).collect() };
    let naive: Vec<String> = names.iter().map(|s| prefix_trunc(s)).collect();

    let distinct_inputs: std::collections::HashSet<&str> = names.iter().copied().collect();
    let has_collision = |labels: &[String]| -> bool {
        let distinct_out: std::collections::HashSet<&str> =
            labels.iter().map(String::as_str).collect();
        distinct_out.len() < distinct_inputs.len()
    };

    if !has_collision(&naive) {
        return naive;
    }

    // 1. Strip common suffix (char-aligned) if all names remain non-empty.
    let char_vecs: Vec<Vec<char>> = names.iter().map(|s| s.chars().collect()).collect();
    let min_len = char_vecs.iter().map(Vec::len).min().unwrap_or(0);
    let mut common_suffix = 0usize;
    while common_suffix < min_len {
        let idx_from_end = common_suffix + 1;
        let ch = char_vecs[0][char_vecs[0].len() - idx_from_end];
        if char_vecs.iter().all(|v| v[v.len() - idx_from_end] == ch) {
            common_suffix += 1;
        } else {
            break;
        }
    }
    let trimmed_suffix: Vec<Vec<char>> =
        if common_suffix >= 2 && char_vecs.iter().all(|v| v.len() > common_suffix) {
            char_vecs
                .iter()
                .map(|v| v[..v.len() - common_suffix].to_vec())
                .collect()
        } else {
            char_vecs
        };

    // 2. Find common prefix across the suffix-trimmed cores.
    let core_min = trimmed_suffix.iter().map(Vec::len).min().unwrap_or(0);
    let mut common_prefix = 0usize;
    while common_prefix < core_min {
        let ch = trimmed_suffix[0][common_prefix];
        if trimmed_suffix.iter().all(|v| v[common_prefix] == ch) {
            common_prefix += 1;
        } else {
            break;
        }
    }

    // Try stripping common prefix (e.g. "fleet-" -> "v1", "v2", "v3") when all
    // remainders are non-empty and collision-free. Prefer snapping back to a
    // separator boundary ('-', '_', '/', '.', ' ') so "fleet-v2"/"fleet-v3"
    // become "v2"/"v3" rather than bare "2"/"3".
    if common_prefix >= 2 && trimmed_suffix.iter().all(|v| v.len() > common_prefix) {
        let sep_prefix = trimmed_suffix[0][..common_prefix]
            .iter()
            .rposition(|c| matches!(c, '-' | '_' | '/' | '.' | ' '))
            .map(|pos| pos + 1);
        for strip_len in sep_prefix
            .into_iter()
            .filter(|&l| l >= 2)
            .chain(std::iter::once(common_prefix))
        {
            let stripped: Vec<String> = trimmed_suffix
                .iter()
                .map(|v| v[strip_len..].iter().take(max_width).collect())
                .collect();
            if !has_collision(&stripped) {
                return stripped;
            }
        }
    }

    // 3. Middle-ellipsis (`head…tail`) on the suffix-trimmed cores.
    let middle_ellipsize = |v: &[char]| -> String {
        if v.len() <= max_width {
            return v.iter().collect();
        }
        if max_width == 1 {
            return v
                .last()
                .copied()
                .map_or_else(String::new, |c| c.to_string());
        }
        if max_width == 2 {
            return format!("\u{2026}{}", v[v.len() - 1]);
        }
        let body = max_width - 1;
        let tail_len = body.div_ceil(2);
        let head_len = body - tail_len;
        let head: String = v[..head_len].iter().collect();
        let tail: String = v[v.len() - tail_len..].iter().collect();
        format!("{head}\u{2026}{tail}")
    };

    let mid: Vec<String> = trimmed_suffix.iter().map(|v| middle_ellipsize(v)).collect();
    if !has_collision(&mid) {
        return mid;
    }

    // 4. Tail-focused fallback: keep the rightmost `max_width - 1` chars after '…'.
    let tails: Vec<String> = trimmed_suffix
        .iter()
        .map(|v| {
            if v.len() <= max_width {
                v.iter().collect()
            } else if max_width <= 1 {
                v.last()
                    .copied()
                    .map_or_else(String::new, |c| c.to_string())
            } else {
                let keep = max_width - 1;
                let tail: String = v[v.len() - keep..].iter().collect();
                format!("\u{2026}{tail}")
            }
        })
        .collect();
    if !has_collision(&tails) {
        return tails;
    }

    mid
}

/// Which TUI mode is requesting the shared Color & Symbol Legend overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LegendMode {
    /// Diff / Multi-comparison TUI (`Change Status` + `Severity` + `Licenses`).
    Diff,
    /// Single-SBOM View TUI (`Severity` + `Licenses` + `Tree Symbols`).
    View,
}

/// Shared Color & Symbol Legend popup used by both Diff (`src/tui/ui.rs`) and
/// View (`src/tui/view/ui.rs`) TUIs.
pub(crate) fn render_legend_overlay(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    mode: LegendMode,
) {
    use crate::tui::theme::colors;
    use ratatui::prelude::*;
    use ratatui::widgets::{Block, Borders, Clear, Paragraph};

    let compact = area.height <= 26;
    let mut legend_text = vec![Line::styled(
        "━━━ Color & Symbol Legend ━━━",
        Style::default().fg(colors().accent).bold(),
    )];
    if !compact {
        legend_text.push(Line::from(""));
    }

    if mode == LegendMode::Diff {
        legend_text.extend([
            Line::from(vec![Span::styled(
                "Change Status",
                Style::default().fg(colors().primary).bold(),
            )]),
            Line::from(vec![
                Span::styled("  + ■ ", Style::default().fg(colors().added)),
                Span::styled("Added    ", Style::default().fg(colors().text)),
                Span::styled("(new component)", Style::default().fg(colors().text_muted)),
            ]),
            Line::from(vec![
                Span::styled("  - ■ ", Style::default().fg(colors().removed)),
                Span::styled("Removed  ", Style::default().fg(colors().text)),
                Span::styled(
                    "(component deleted)",
                    Style::default().fg(colors().text_muted),
                ),
            ]),
            Line::from(vec![
                Span::styled("  ~ ■ ", Style::default().fg(colors().modified)),
                Span::styled("Modified ", Style::default().fg(colors().text)),
                Span::styled(
                    "(version/deps changed)",
                    Style::default().fg(colors().text_muted),
                ),
            ]),
        ]);
        if !compact {
            legend_text.push(Line::from(""));
        }
    }

    legend_text.extend([
        Line::from(vec![Span::styled(
            "Vulnerability Severity",
            Style::default().fg(colors().primary).bold(),
        )]),
        Line::from(vec![
            Span::styled("  C ■ ", Style::default().fg(colors().critical)),
            Span::styled("Critical ", Style::default().fg(colors().text)),
            Span::styled("(CVSS 9.0-10.0)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled("  H ■ ", Style::default().fg(colors().high)),
            Span::styled("High     ", Style::default().fg(colors().text)),
            Span::styled("(CVSS 7.0-8.9)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled("  M ■ ", Style::default().fg(colors().medium)),
            Span::styled("Medium   ", Style::default().fg(colors().text)),
            Span::styled("(CVSS 4.0-6.9)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled("  L ■ ", Style::default().fg(colors().low)),
            Span::styled("Low      ", Style::default().fg(colors().text)),
            Span::styled("(CVSS 0.1-3.9)", Style::default().fg(colors().text_muted)),
        ]),
    ]);
    if !compact {
        legend_text.push(Line::from(""));
    }

    let unknown_desc = match mode {
        LegendMode::Diff => "(undeclared/unrecognized)",
        LegendMode::View => "(No license data)",
    };
    legend_text.extend([
        Line::from(vec![Span::styled(
            "License Categories",
            Style::default().fg(colors().primary).bold(),
        )]),
        Line::from(vec![
            Span::styled(
                format!("  {} ■ ", licenses::category_glyph_str("permissive")),
                Style::default().fg(colors().permissive),
            ),
            Span::styled("Permissive  ", Style::default().fg(colors().text)),
            Span::styled(
                "(MIT, Apache, BSD)",
                Style::default().fg(colors().text_muted),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("  {} ■ ", licenses::category_glyph_str("copyleft")),
                Style::default().fg(colors().copyleft),
            ),
            Span::styled("Copyleft    ", Style::default().fg(colors().text)),
            Span::styled("(GPL, AGPL)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("  {} ■ ", licenses::category_glyph_str("weak copyleft")),
                Style::default().fg(colors().weak_copyleft),
            ),
            Span::styled("Weak Copyleft ", Style::default().fg(colors().text)),
            Span::styled("(LGPL, MPL)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("  {} ■ ", licenses::category_glyph_str("proprietary")),
                Style::default().fg(colors().proprietary),
            ),
            Span::styled("Proprietary ", Style::default().fg(colors().text)),
            Span::styled("(Commercial)", Style::default().fg(colors().text_muted)),
        ]),
        Line::from(vec![
            Span::styled("  ? ■ ", Style::default().fg(colors().text_muted)),
            Span::styled("Unknown     ", Style::default().fg(colors().text)),
            Span::styled(unknown_desc, Style::default().fg(colors().text_muted)),
        ]),
    ]);

    if mode == LegendMode::View {
        if !compact {
            legend_text.push(Line::from(""));
        }
        legend_text.extend([
            Line::from(vec![Span::styled(
                "Tree Symbols",
                Style::default().fg(colors().primary).bold(),
            )]),
            Line::from(vec![
                Span::styled("  ▶ ▼ ", Style::default().fg(colors().accent)),
                Span::styled(
                    "Group collapsed / expanded",
                    Style::default().fg(colors().text),
                ),
            ]),
            Line::from(vec![
                Span::styled("  ·   ", Style::default().fg(colors().text_muted)),
                Span::styled("Component", Style::default().fg(colors().text)),
            ]),
            Line::from(vec![
                Span::styled("  !   ", Style::default().fg(colors().critical)),
                Span::styled("Has vulnerabilities", Style::default().fg(colors().text)),
            ]),
            Line::from(vec![
                Span::styled("  C 2 H 1 ", Style::default().fg(colors().critical)),
                Span::styled(
                    "Vulnerability count by severity",
                    Style::default().fg(colors().text),
                ),
            ]),
        ]);
    }

    if !compact {
        legend_text.push(Line::from(""));
    }
    legend_text.push(Line::styled(
        "Press any key to close",
        Style::default().fg(colors().text_muted),
    ));

    let popup_h = (legend_text.len() as u16 + 2).min(area.height.saturating_sub(2));
    let popup_w = 52u16.min(area.width.saturating_sub(4));
    let popup_area = Rect {
        x: area.x + area.width.saturating_sub(popup_w) / 2,
        y: area.y + area.height.saturating_sub(popup_h) / 2,
        width: popup_w,
        height: popup_h,
    };
    frame.render_widget(Clear, popup_area);

    let legend = Paragraph::new(legend_text).block(
        Block::default()
            .title(" Legend ")
            .title_style(Style::default().fg(colors().accent).bold())
            .borders(Borders::ALL)
            .border_style(Style::default().fg(colors().accent)),
    );

    frame.render_widget(legend, popup_area);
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

    #[test]
    fn disambiguate_short_labels_keeps_prefix_sharing_names_distinct() {
        let names = ["fleet-v1.cdx", "fleet-v2.cdx", "fleet-v3.cdx"];
        let short = super::disambiguate_short_labels(&names, 6);
        assert_eq!(short.len(), 3);
        let uniq: std::collections::HashSet<&str> = short.iter().map(String::as_str).collect();
        assert_eq!(uniq.len(), 3, "labels must stay distinct: {short:?}");
        for label in &short {
            assert!(
                label.chars().count() <= 6,
                "label {label:?} exceeds width 6"
            );
        }

        // Non-colliding names keep normal prefix truncation.
        let simple = super::disambiguate_short_labels(&["alpha", "beta", "gamma"], 6);
        assert_eq!(simple, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn render_scrollbar_skips_when_content_fits_viewport() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let mut term = Terminal::new(TestBackend::new(10, 10)).expect("test terminal");
        term.draw(|frame| {
            crate::tui::widgets::render_scrollbar(frame, frame.area(), 5, 0);
        })
        .expect("draw");
        let buf = term.backend().buffer();
        for cell in &buf.content {
            assert_eq!(
                cell.symbol(),
                " ",
                "scrollbar must not draw when total <= area.height"
            );
        }
    }

    #[test]
    fn search_matcher_regex_error_is_concise_single_line() {
        use crate::tui::app_states::{SearchMatcher, SearchMode};

        let err =
            SearchMatcher::build("((", SearchMode::Regex).expect_err("unclosed group must fail");
        assert!(
            !err.contains('\n') && !err.contains('\r'),
            "regex error must be single-line: {err:?}"
        );
        assert!(
            err.starts_with("Invalid regex: "),
            "regex error must have concise prefix: {err:?}"
        );
    }
}
