//! Quality score view for the TUI with enhanced explainability.
//!
//! Diff-specific rendering lives here; shared rendering functions are
//! delegated to `crate::tui::shared::quality`.

use crate::diff::QualityDelta;
use crate::quality::QualityReport;
use crate::tui::app::AppMode;
use crate::tui::render_context::RenderContext;
use crate::tui::shared::quality as shared;
use crate::tui::theme::{ColorScheme, colors};
use crate::tui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Paragraph},
};

pub fn render_quality(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    match ctx.mode {
        AppMode::Diff => render_diff_quality(frame, area, ctx),
        AppMode::MultiDiff | AppMode::Timeline | AppMode::Matrix => {}
    }
}

fn render_diff_quality(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let old_report = ctx.old_quality;
    let new_report = ctx.new_quality;

    if old_report.is_none() && new_report.is_none() {
        render_no_quality_data(frame, area);
        return;
    }

    // The pipeline computes quality_delta with the Standard scoring profile,
    // while this tab displays profile-aware reports (AI readiness, CBOM). Only
    // trust the engine delta when it describes the scores actually on screen;
    // otherwise fall back to display-derived deltas so headline, change
    // reasons, and per-category rows stay consistent with the gauges above.
    let quality_delta = ctx
        .diff_result
        .and_then(|r| r.quality_delta.as_ref())
        .filter(|qd| {
            matches!((old_report, new_report), (Some(o), Some(n))
                if (qd.overall_score_delta - (n.overall_score - o.overall_score)).abs() < 0.75)
        });

    use crate::tui::app_states::QualityViewMode;

    // Size the Summary chart to fit all rows (11 AI checks need 14 rows;
    // standard ≤8 categories keep the 12-row baseline) while reserving at
    // least 8 rows for recommendations.
    let row_count = new_report
        .or(old_report)
        .map_or(8, |r| shared::profile_category_rows(r).len());
    let max_chart_h = area.height.saturating_sub(5 + 8).max(8);
    let chart_h = (row_count as u16 + 3).max(12).min(max_chart_h);

    match ctx.quality.view_mode {
        QualityViewMode::Summary => {
            // Tall terminals grow the chart so all 11 AI checks fit.
            // Compact terminals (80x24, about 19 content rows) keep the
            // shorter chart so Category Scores show real rows.
            let constraints = if area.height >= 25 {
                [
                    Constraint::Length(5),       // Compact header (2 gauges + separator + 2 border)
                    Constraint::Length(chart_h), // Category bar chart
                    Constraint::Min(8),          // Linked recommendations
                ]
            } else {
                [
                    Constraint::Length(5), // Compact header
                    Constraint::Length(9), // Category bar chart (5-6 categories visible)
                    Constraint::Min(5),    // Linked recommendations
                ]
            };
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints(constraints)
                .split(area);

            render_quality_header(
                frame,
                chunks[0],
                old_report,
                new_report,
                quality_delta,
                ctx.quality.view_mode,
            );
            render_category_bar_chart(frame, chunks[1], old_report, new_report, quality_delta);
            render_combined_recommendations(
                frame,
                chunks[2],
                old_report,
                new_report,
                ctx,
                quality_delta,
            );
        }
        QualityViewMode::Breakdown => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(5), Constraint::Min(10)])
                .split(area);

            render_quality_header(
                frame,
                chunks[0],
                old_report,
                new_report,
                quality_delta,
                ctx.quality.view_mode,
            );
            render_category_bar_chart(frame, chunks[1], old_report, new_report, quality_delta);
        }
        QualityViewMode::Metrics => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(5), Constraint::Min(10)])
                .split(area);

            render_quality_header(
                frame,
                chunks[0],
                old_report,
                new_report,
                quality_delta,
                ctx.quality.view_mode,
            );
            render_metrics_comparison(frame, chunks[1], old_report, new_report, quality_delta);
        }
        QualityViewMode::Recommendations => {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(5), Constraint::Min(10)])
                .split(area);

            render_quality_header(
                frame,
                chunks[0],
                old_report,
                new_report,
                quality_delta,
                ctx.quality.view_mode,
            );
            render_combined_recommendations(
                frame,
                chunks[1],
                old_report,
                new_report,
                ctx,
                quality_delta,
            );
        }
    }
}

fn render_no_quality_data(frame: &mut Frame, area: Rect) {
    widgets::render_empty_state_enhanced(
        frame,
        area,
        "--",
        "Quality analysis unavailable",
        Some("Quality scoring requires a valid SBOM to analyze"),
        Some("Ensure the SBOM was successfully parsed"),
    );
}

// ---------------------------------------------------------------------------
// Compact header: scores + grade in one card (replaces gauges + grade banner)
// ---------------------------------------------------------------------------

fn render_quality_header(
    frame: &mut Frame,
    area: Rect,
    old_report: Option<&QualityReport>,
    new_report: Option<&QualityReport>,
    quality_delta: Option<&QualityDelta>,
    view_mode: crate::tui::app_states::QualityViewMode,
) {
    let scheme = colors();

    // Build title with score transition
    let old_score = old_report.map_or(0.0, |r| r.overall_score);
    let new_score = new_report.map_or(0.0, |r| r.overall_score);
    let old_grade = old_report.map_or("?", |r| r.grade.letter());
    let new_grade = new_report.map_or("?", |r| r.grade.letter());

    let effective_delta = quality_delta.map(|qd| qd.overall_score_delta).or_else(|| {
        old_report
            .zip(new_report)
            .map(|(o, n)| n.overall_score - o.overall_score)
    });
    let delta_label = effective_delta.map_or("", |d| {
        if d > 0.5 {
            "improved"
        } else if d < -0.5 {
            "regressed"
        } else {
            "unchanged"
        }
    });

    let border_color = if delta_label == "improved" {
        scheme.added
    } else if delta_label == "regressed" {
        scheme.removed
    } else {
        scheme.border
    };

    let mode_label = match view_mode {
        crate::tui::app_states::QualityViewMode::Summary => "Summary",
        crate::tui::app_states::QualityViewMode::Breakdown => "Breakdown",
        crate::tui::app_states::QualityViewMode::Metrics => "Metrics",
        crate::tui::app_states::QualityViewMode::Recommendations => "Recommendations",
    };

    let title = if delta_label.is_empty() {
        format!(
            " Quality: {old_score:.0}/100 ({old_grade}) \u{2192} {new_score:.0}/100 ({new_grade}) [{mode_label}] "
        )
    } else {
        format!(
            " Quality: {old_score:.0}/100 ({old_grade}) \u{2192} {new_score:.0}/100 ({new_grade})  {delta_label} [{mode_label}] "
        )
    };

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Render two gauge bars with a separator line between them
    if inner.height >= 1 {
        render_text_gauge(
            frame,
            inner.x,
            inner.y,
            inner.width,
            old_score,
            "Old",
            &scheme,
        );
    }
    if inner.height >= 2 {
        // Thin separator line
        let separator = "\u{2500}".repeat(inner.width as usize);
        frame.buffer_mut().set_string(
            inner.x,
            inner.y + 1,
            separator,
            Style::default().fg(scheme.border),
        );
    }
    if inner.height >= 3 {
        render_text_gauge(
            frame,
            inner.x,
            inner.y + 2,
            inner.width,
            new_score,
            "New",
            &scheme,
        );
    }
}

fn render_text_gauge(
    frame: &mut Frame,
    x: u16,
    y: u16,
    width: u16,
    score: f32,
    label: &str,
    scheme: &ColorScheme,
) {
    let label_prefix = format!(" {label}: ");
    let prefix_len = label_prefix.len();
    let bar_width = (width as usize).saturating_sub(prefix_len + 6); // Reserve for " XXX% "
    let filled = ((score / 100.0) * bar_width as f32) as usize;
    let filled = filled.min(bar_width);
    let bar_color = if score >= 80.0 {
        scheme.added
    } else if score >= 50.0 {
        scheme.warning
    } else {
        scheme.removed
    };

    let spans = vec![
        Span::styled(label_prefix, Style::default().fg(scheme.muted)),
        Span::styled("\u{2588}".repeat(filled), Style::default().fg(bar_color)),
        Span::styled(
            "\u{2591}".repeat(bar_width.saturating_sub(filled)),
            Style::default().fg(scheme.muted),
        ),
        Span::styled(format!(" {score:>3.0}%"), Style::default().fg(scheme.text)),
    ];
    frame.buffer_mut().set_line(x, y, &Line::from(spans), width);
}

// ---------------------------------------------------------------------------
// Category bar chart (replaces metrics comparison table)
// ---------------------------------------------------------------------------

fn render_category_bar_chart(
    frame: &mut Frame,
    area: Rect,
    old_report: Option<&QualityReport>,
    new_report: Option<&QualityReport>,
    quality_delta: Option<&QualityDelta>,
) {
    let scheme = colors();
    let (Some(old), Some(new)) = (old_report, new_report) else {
        // Fallback for single report — render a simple placeholder
        let label = if old_report.is_some() {
            "Only old report available"
        } else {
            "Only new report available"
        };
        let paragraph = Paragraph::new(format!(
            " {label} — category comparison requires both SBOMs"
        ))
        .block(
            Block::default()
                .title(" Category Scores ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.border)),
        );
        frame.render_widget(paragraph, area);
        return;
    };

    // Profile-aware rows: CBOM diffs get the crypto category labels/scores
    // the engine's weighted sum actually used (the generic labels paired
    // with reinterpreted weight slots made the panel arithmetic impossible),
    // and AI-readiness diffs get the per-check comparison instead of six
    // vacuous "0% ×0%" rows.
    let new_rows = shared::profile_category_rows(new);
    let old_rows = shared::profile_category_rows(old);
    let mut categories: Vec<(String, f32, f32, f32)> = new_rows
        .into_iter()
        .map(|(name, new_s, weight)| {
            let old_s = old_rows
                .iter()
                .find(|(n, _, _)| *n == name)
                .map_or(0.0, |(_, s, _)| *s);
            (name, old_s, new_s, weight)
        })
        .collect();
    if categories.is_empty() {
        let paragraph = Paragraph::new(" No per-category data for this scoring profile").block(
            Block::default()
                .title(" Category Scores ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.border)),
        );
        frame.render_widget(paragraph, area);
        return;
    }

    // Sort by new score DESCENDING (best at top, worst at bottom)
    categories.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));

    let is_ai = new.profile == crate::quality::ScoringProfile::AiReadiness;
    let title = if is_ai {
        " AI Readiness Checks (pass rate) "
    } else {
        " Category Scores "
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(scheme.border));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Render using absolute column positions for guaranteed alignment.
    // Standard categories fit in 14 chars; AI check labels include their
    // "AI-001: " ID prefix and expand dynamically when horizontal room allows.
    let col_name: u16 = 1;
    let name_width: usize = if is_ai && inner.width >= 76 {
        (inner.width as usize).saturating_sub(56).clamp(14, 34)
    } else {
        14
    };
    let col_bar: u16 = col_name + name_width as u16 + 1;
    let bar_width: u16 = 20;
    let col_old = col_bar + bar_width + 1;
    let col_new = col_old + 6;
    let col_delta = col_new + 6;
    let col_wt = col_delta + 6;
    let col_warn = col_wt + 8;

    let buf = frame.buffer_mut();
    let x = inner.x;
    let bold_muted = Style::default().fg(scheme.muted).bold();

    // Header row
    if inner.height >= 1 {
        buf.set_string(x + col_old, inner.y, "  Old", bold_muted);
        buf.set_string(x + col_new, inner.y, "  New", bold_muted);
        buf.set_string(x + col_delta, inner.y, " Delta", bold_muted);
        buf.set_string(x + col_wt, inner.y, " Weight", bold_muted);
    }

    // Data rows. At reduced heights, sacrifice the last visible row for an
    // explicit "+N more" marker instead of silently hiding categories.
    let visible_rows = inner.height.saturating_sub(1) as usize;
    let shown = if categories.len() > visible_rows {
        visible_rows.saturating_sub(1)
    } else {
        categories.len()
    };
    if shown < categories.len() {
        let y = inner.y + 1 + shown as u16;
        if y < inner.y + inner.height {
            buf.set_string(
                x + col_name,
                y,
                format!(
                    "\u{2026} +{} more (enlarge terminal)",
                    categories.len() - shown
                ),
                Style::default().fg(scheme.warning),
            );
        }
    }
    for (i, (name, old_s, new_s, weight)) in categories.iter().take(shown).enumerate() {
        let y = inner.y + 1 + i as u16;
        if y >= inner.y + inner.height {
            break;
        }

        // Prefer the engine-computed per-category delta; fall back to the
        // local recompute when the engine didn't ship one.
        let delta = quality_delta
            .and_then(|qd| qd.category_deltas.iter().find(|cd| cd.category == *name))
            .map_or(new_s - old_s, |cd| cd.delta);
        let name_color = if delta < -0.5 {
            scheme.removed
        } else {
            scheme.text
        };

        // Category name (ellipsis-truncated: AI check names are prose-length
        // and would otherwise run under the bar column)
        buf.set_string(
            x + col_name,
            y,
            format!(
                "{:<width$}",
                widgets::truncate_str(name, name_width),
                width = name_width
            ),
            Style::default().fg(name_color).bold(),
        );

        // Bar chart
        let filled = ((*new_s / 100.0) * bar_width as f32) as usize;
        let filled = filled.min(bar_width as usize);
        let bar_color = if *new_s >= 80.0 {
            scheme.added
        } else if *new_s >= 50.0 {
            scheme.warning
        } else {
            scheme.removed
        };
        for c in 0..bar_width as usize {
            let ch = if c < filled { "\u{2588}" } else { "\u{2591}" };
            let color = if c < filled { bar_color } else { scheme.muted };
            buf.set_string(x + col_bar + c as u16, y, ch, Style::default().fg(color));
        }

        // Old score
        buf.set_string(
            x + col_old,
            y,
            format!("{old_s:>4.0}%"),
            Style::default().fg(scheme.muted),
        );

        // New score
        buf.set_string(
            x + col_new,
            y,
            format!("{new_s:>4.0}%"),
            Style::default().fg(scheme.text).bold(),
        );

        // Delta
        if delta > 0.5 {
            buf.set_string(
                x + col_delta,
                y,
                format!("  \u{25b2}+{delta:.0}"),
                Style::default().fg(scheme.added),
            );
        } else if delta < -0.5 {
            buf.set_string(
                x + col_delta,
                y,
                format!("  \u{25bc}{delta:.0}"),
                Style::default().fg(scheme.removed),
            );
        }

        // Weight
        buf.set_string(
            x + col_wt,
            y,
            format!("  \u{00d7}{:.0}%", weight * 100.0),
            Style::default().fg(scheme.muted),
        );

        // Warning badge
        if *new_s == 0.0 {
            buf.set_string(
                x + col_warn,
                y,
                " \u{2717}",
                Style::default().fg(scheme.removed),
            );
        } else if *new_s < 30.0 {
            buf.set_string(
                x + col_warn,
                y,
                " \u{26a0}low",
                Style::default().fg(scheme.warning),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Metrics comparison with delta column
// ---------------------------------------------------------------------------

fn render_metrics_comparison(
    frame: &mut Frame,
    area: Rect,
    old_report: Option<&QualityReport>,
    new_report: Option<&QualityReport>,
    quality_delta: Option<&QualityDelta>,
) {
    // When both reports are available, render the unified Score Factors table
    // plus detailed SBOM metrics comparison when vertical space permits.
    if let (Some(old), Some(new)) = (old_report, new_report) {
        let factors = score_factors(old, new);
        // Borders, header and the space below it.
        let table_height = factors.len() as u16 + 4;
        if area.height >= table_height + 8 {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(table_height), Constraint::Min(8)])
                .split(area);
            render_unified_metrics_table(frame, chunks[0], &factors, quality_delta);
            render_detailed_metrics_comparison(frame, chunks[1], old, new);
        } else {
            render_unified_metrics_table(frame, area, &factors, quality_delta);
        }
        return;
    }

    // Fall back to side-by-side panels when only one report is present.
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    if let Some(report) = old_report {
        render_metrics_panel_with_explanation(frame, chunks[0], report, "Old");
    } else {
        render_empty_metrics(frame, chunks[0], "Old");
    }

    if let Some(report) = new_report {
        render_metrics_panel_with_explanation(frame, chunks[1], report, "New");
    } else {
        render_empty_metrics(frame, chunks[1], "New");
    }
}

/// One row of the Score Factors table: a category that made up the score of
/// at least one side. The score of a side that does not have it is `None`.
struct ScoreFactor {
    name: String,
    old: Option<f32>,
    new: Option<f32>,
    weight: f32,
}

/// The categories behind both scores, with the names and weights that the
/// profile of each report uses: a CBOM is scored by its cryptography and an
/// AI-BOM by its checks, not by the categories of an ordinary SBOM.
fn score_factors(old: &QualityReport, new: &QualityReport) -> Vec<ScoreFactor> {
    let mut old_rows = shared::profile_category_rows(old);
    let mut factors: Vec<ScoreFactor> = shared::profile_category_rows(new)
        .into_iter()
        .map(|(name, score, weight)| {
            let old = old_rows
                .iter()
                .position(|(old_name, _, _)| *old_name == name)
                .map(|at| old_rows.remove(at).1);
            ScoreFactor {
                name,
                old,
                new: Some(score),
                weight,
            }
        })
        .collect();
    // What only the old score had carries no weight in the new one.
    factors.extend(old_rows.into_iter().map(|(name, score, _)| ScoreFactor {
        name,
        old: Some(score),
        new: None,
        weight: 0.0,
    }));
    factors
}

/// Render a single unified table showing all categories with Old, New, and
/// Delta columns. The delta column uses colored arrows for quick scanning.
fn render_unified_metrics_table(
    frame: &mut Frame,
    area: Rect,
    factors: &[ScoreFactor],
    quality_delta: Option<&QualityDelta>,
) {
    let scheme = colors();

    // The names of the AI checks are sentences: give them the room that the
    // other columns leave, and cut them where it ends.
    let other_columns: u16 = 2 + 7 + 7 + 10 + 6 + 4;
    let name_width = factors
        .iter()
        .map(|factor| factor.name.chars().count())
        .max()
        .unwrap_or(0)
        .min(area.width.saturating_sub(other_columns) as usize)
        .max(14);

    // Say so when not every row fits, as the Category Scores panel does.
    let visible_rows = area.height.saturating_sub(4) as usize;
    let shown = if factors.len() > visible_rows {
        visible_rows.saturating_sub(1)
    } else {
        factors.len()
    };

    let score_cell = |score: Option<f32>| {
        ratatui::widgets::Cell::from(score.map_or("N/A".to_string(), |s| format!("{s:.0}%")))
    };
    let mut rows: Vec<ratatui::widgets::Row> = factors
        .iter()
        .take(shown)
        .map(|factor| {
            let delta_cell = if let (Some(old), Some(new)) = (factor.old, factor.new) {
                // The engine's delta when there is one, else the difference.
                let delta = quality_delta
                    .and_then(|qd| {
                        qd.category_deltas
                            .iter()
                            .find(|cd| shared::category_display_name(&cd.category) == factor.name)
                    })
                    .map_or(new - old, |cd| cd.delta);
                let (arrow, color) = if delta > 0.5 {
                    ("\u{25b2}", scheme.added) // up-pointing triangle
                } else if delta < -0.5 {
                    ("\u{25bc}", scheme.removed) // down-pointing triangle
                } else {
                    ("\u{2014}", scheme.muted) // em-dash
                };
                Span::styled(format!("{arrow} {delta:+.1}"), Style::default().fg(color))
            } else {
                Span::styled("\u{2014}", Style::default().fg(scheme.muted))
            };

            ratatui::widgets::Row::new(vec![
                ratatui::widgets::Cell::from(
                    widgets::truncate_str(&factor.name, name_width).to_string(),
                ),
                score_cell(factor.old),
                score_cell(factor.new),
                ratatui::widgets::Cell::from(delta_cell),
                ratatui::widgets::Cell::from(format!("\u{00d7}{:.0}%", factor.weight * 100.0)),
            ])
        })
        .collect();
    if shown < factors.len() {
        rows.push(
            ratatui::widgets::Row::new(vec![format!("\u{2026} +{} more", factors.len() - shown)])
                .style(Style::default().fg(scheme.warning)),
        );
    }

    let widths = [
        Constraint::Length(name_width as u16),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(10),
        Constraint::Length(6),
    ];

    let table = ratatui::widgets::Table::new(rows, widths)
        .block(
            Block::default()
                .title(" Score Factors (Old vs New) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.info)),
        )
        .header(
            ratatui::widgets::Row::new(vec!["Category", "Old", "New", "Delta", "Weight"])
                .style(Style::default().fg(scheme.primary).bold())
                .bottom_margin(1),
        );
    frame.render_widget(table, area);
}

/// Detailed SBOM sub-metrics comparison (completeness, identifiers, integrity,
/// provenance) rendered below Score Factors in the Metrics view.
fn render_detailed_metrics_comparison(
    frame: &mut Frame,
    area: Rect,
    old: &QualityReport,
    new: &QualityReport,
) {
    let scheme = colors();
    let pct_delta = |o: f32, n: f32| -> Span<'static> {
        let d = n - o;
        if d > 0.5 {
            Span::styled(
                format!("\u{25b2} {d:+.1}%"),
                Style::default().fg(scheme.added),
            )
        } else if d < -0.5 {
            Span::styled(
                format!("\u{25bc} {d:+.1}%"),
                Style::default().fg(scheme.removed),
            )
        } else {
            Span::styled("\u{2014}", Style::default().fg(scheme.muted))
        }
    };

    let oc = &old.completeness_metrics;
    let nc = &new.completeness_metrics;

    let rows = vec![
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("Components"),
            ratatui::widgets::Cell::from(oc.total_components.to_string()),
            ratatui::widgets::Cell::from(nc.total_components.to_string()),
            ratatui::widgets::Cell::from(format!(
                "{:+}",
                nc.total_components as isize - oc.total_components as isize
            )),
        ]),
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("Versions"),
            ratatui::widgets::Cell::from(format!("{:.0}%", oc.components_with_version)),
            ratatui::widgets::Cell::from(format!("{:.0}%", nc.components_with_version)),
            ratatui::widgets::Cell::from(pct_delta(
                oc.components_with_version,
                nc.components_with_version,
            )),
        ]),
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("Suppliers"),
            ratatui::widgets::Cell::from(format!("{:.0}%", oc.components_with_supplier)),
            ratatui::widgets::Cell::from(format!("{:.0}%", nc.components_with_supplier)),
            ratatui::widgets::Cell::from(pct_delta(
                oc.components_with_supplier,
                nc.components_with_supplier,
            )),
        ]),
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("Hashes"),
            ratatui::widgets::Cell::from(format!("{:.0}%", oc.components_with_hashes)),
            ratatui::widgets::Cell::from(format!("{:.0}%", nc.components_with_hashes)),
            ratatui::widgets::Cell::from(pct_delta(
                oc.components_with_hashes,
                nc.components_with_hashes,
            )),
        ]),
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("PURLs"),
            ratatui::widgets::Cell::from(format!("{:.0}%", oc.components_with_purl)),
            ratatui::widgets::Cell::from(format!("{:.0}%", nc.components_with_purl)),
            ratatui::widgets::Cell::from(pct_delta(
                oc.components_with_purl,
                nc.components_with_purl,
            )),
        ]),
        ratatui::widgets::Row::new(vec![
            ratatui::widgets::Cell::from("Licenses"),
            ratatui::widgets::Cell::from(format!("{:.0}%", oc.components_with_licenses)),
            ratatui::widgets::Cell::from(format!("{:.0}%", nc.components_with_licenses)),
            ratatui::widgets::Cell::from(pct_delta(
                oc.components_with_licenses,
                nc.components_with_licenses,
            )),
        ]),
    ];

    let widths = [
        Constraint::Length(14),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Min(10),
    ];

    let table = ratatui::widgets::Table::new(rows, widths)
        .block(
            Block::default()
                .title(" Coverage Metrics (Old vs New) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.border)),
        )
        .header(
            ratatui::widgets::Row::new(vec!["Metric", "Old", "New", "Delta"])
                .style(Style::default().fg(scheme.accent).bold()),
        );
    frame.render_widget(table, area);
}

fn render_metrics_panel_with_explanation(
    frame: &mut Frame,
    area: Rect,
    report: &QualityReport,
    label: &str,
) {
    let scheme = colors();
    let weights = shared::get_profile_weights(report.profile);

    let rows = vec![
        ratatui::widgets::Row::new(vec![
            "Completeness".to_string(),
            format!("{:.0}%", report.completeness_score),
            format!("×{:.0}%", weights.0 * 100.0),
            shared::explain_completeness_score(report),
        ]),
        ratatui::widgets::Row::new(vec![
            "Identifiers".to_string(),
            format!("{:.0}%", report.identifier_score),
            format!("×{:.0}%", weights.1 * 100.0),
            shared::explain_identifier_score(report),
        ]),
        ratatui::widgets::Row::new(vec![
            "Licenses".to_string(),
            format!("{:.0}%", report.license_score),
            format!("×{:.0}%", weights.2 * 100.0),
            shared::explain_license_score(report),
        ]),
        ratatui::widgets::Row::new(vec![
            "Vulnerabilities".to_string(),
            match report.vulnerability_score {
                Some(score) => format!("{score:.0}%"),
                None => "N/A".to_string(),
            },
            format!(
                "×{:.0}%",
                if report.vulnerability_score.is_some() {
                    weights.3 * 100.0
                } else {
                    0.0
                }
            ),
            shared::explain_vulnerability_score(report),
        ]),
        ratatui::widgets::Row::new(vec![
            "Dependencies".to_string(),
            format!("{:.0}%", report.dependency_score),
            format!("×{:.0}%", weights.4 * 100.0),
            shared::explain_dependency_score(report),
        ]),
    ];

    let widths = [
        Constraint::Length(14),
        Constraint::Length(7),
        Constraint::Length(6),
        Constraint::Min(15),
    ];

    let table = ratatui::widgets::Table::new(rows, widths)
        .block(
            Block::default()
                .title(format!(" {label} - Score Factors "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.info)),
        )
        .header(
            ratatui::widgets::Row::new(vec!["Category", "Score", "Weight", "Reason"])
                .style(Style::default().fg(scheme.primary).bold())
                .bottom_margin(1),
        );
    frame.render_widget(table, area);
}

fn render_empty_metrics(frame: &mut Frame, area: Rect, label: &str) {
    crate::tui::widgets::render_empty_state_enhanced(
        frame,
        area,
        "--",
        &format!("No {} metrics available", label.to_lowercase()),
        Some("Quality analysis could not be performed for this SBOM"),
        Some("SBOM may lack the required metadata for scoring"),
    );
}

fn render_combined_recommendations(
    frame: &mut Frame,
    area: Rect,
    old_report: Option<&QualityReport>,
    new_report: Option<&QualityReport>,
    ctx: &RenderContext,
    quality_delta: Option<&QualityDelta>,
) {
    let scheme = colors();
    let mut lines: Vec<Line> = vec![];

    if let (Some(old), Some(new)) = (old_report, new_report) {
        // Headline driven by the engine's overall delta when available,
        // falling back to the local recompute.
        let score_diff = quality_delta.map_or_else(
            || f64::from(new.overall_score as i32 - old.overall_score as i32),
            |qd| f64::from(qd.overall_score_delta),
        );
        // Branch on the rounded value: {:.0} rounds, so branching on the raw
        // float could print "by 5 points" inside a strictly-more-than-5 branch.
        let shown = score_diff.round();
        let (icon, color, text) = if shown > 5.0 {
            (
                "↑",
                scheme.added,
                format!("Quality improved by {shown:.0} points"),
            )
        } else if shown < -5.0 {
            (
                "↓",
                scheme.removed,
                format!("Quality decreased by {:.0} points", shown.abs()),
            )
        } else {
            ("→", scheme.warning, "Quality score unchanged".to_string())
        };

        lines.push(Line::from(vec![
            Span::styled(format!(" {icon} "), Style::default().fg(color).bold()),
            Span::styled(text, Style::default().fg(color)),
        ]));

        // Engine-computed regressed/improved category chips + the compliance
        // violation delta — the explicit "what got worse" the tab previously
        // approximated with a partial 4-of-8-category recompute.
        if let Some(qd) = quality_delta {
            if !qd.regressions.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled(" Regressed: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(
                        qd.regressions
                            .iter()
                            .map(|c| shared::category_display_name(c))
                            .collect::<Vec<_>>()
                            .join(", "),
                        Style::default().fg(scheme.removed).bold(),
                    ),
                ]));
            }
            if !qd.improvements.is_empty() {
                lines.push(Line::from(vec![
                    Span::styled(" Improved: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(
                        qd.improvements
                            .iter()
                            .map(|c| shared::category_display_name(c))
                            .collect::<Vec<_>>()
                            .join(", "),
                        Style::default().fg(scheme.added).bold(),
                    ),
                ]));
            }
            if qd.violation_count_delta != 0 {
                let c = if qd.violation_count_delta > 0 {
                    scheme.error
                } else {
                    scheme.success
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        " Compliance violations: ",
                        Style::default().fg(scheme.text_muted),
                    ),
                    Span::styled(
                        format!("{:+}", qd.violation_count_delta),
                        Style::default().fg(c).bold(),
                    ),
                ]));
            }
        }

        // Add specific change reasons
        lines.push(Line::from(""));
        if let Some(qd) = quality_delta {
            add_change_reasons(&mut lines, qd);
        }
    }

    if let Some(report) = new_report {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            " Top Actions to Improve Score:",
            Style::default().fg(scheme.primary).bold(),
        ));

        // "(+Npts)" estimates come from the STANDARD category weights; for
        // profiles whose overall score does not consume that category (CBOM
        // crypto slots, AI readiness checks) the promised points are
        // fictional, so suppress them there.
        let profile = report.profile;
        let pts_are_real = |cat: crate::quality::RecommendationCategory| -> bool {
            use crate::quality::{RecommendationCategory as RC, ScoringProfile as SP};
            match profile {
                SP::AiReadiness => false,
                SP::Cbom => matches!(cat, RC::Licenses | RC::Provenance),
                _ => true,
            }
        };
        let max_recs =
            if ctx.quality.view_mode == crate::tui::app_states::QualityViewMode::Recommendations {
                report.recommendations.len()
            } else {
                4
            };
        for (i, rec) in report.recommendations.iter().take(max_recs).enumerate() {
            let is_selected = i == ctx.quality.selected_recommendation;
            let prefix = if is_selected { "▶ " } else { "  " };
            let style = if is_selected {
                Style::default().fg(scheme.text).bold()
            } else {
                Style::default().fg(scheme.text)
            };

            let mut spans = vec![
                Span::styled(prefix, Style::default().fg(scheme.primary)),
                Span::styled(
                    format!("[P{}] ", rec.priority),
                    shared::priority_style(rec.priority),
                ),
                Span::styled(&rec.message, style),
            ];
            if pts_are_real(rec.category) {
                spans.push(Span::styled(
                    format!(" (+{:.0}pts)", rec.impact),
                    Style::default().fg(scheme.success),
                ));
            }
            spans.push(Span::styled(
                format!("  {}", rec.category.name()),
                Style::default().fg(scheme.accent),
            ));
            lines.push(Line::from(spans));
        }
    }

    let total_lines = lines.len();
    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" Quality Analysis ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.error)),
        )
        .scroll((ctx.quality.scroll_offset as u16, 0));
    frame.render_widget(paragraph, area);

    // Render scrollbar
    if total_lines > area.height.saturating_sub(2) as usize {
        widgets::render_scrollbar(
            frame,
            area.inner(ratatui::prelude::Margin {
                vertical: 1,
                horizontal: 0,
            }),
            total_lines,
            ctx.quality.scroll_offset,
        );
    }
}

fn add_change_reasons(lines: &mut Vec<Line>, qd: &QualityDelta) {
    let scheme = colors();
    // The engine's per-category deltas cover all categories (incl. Integrity
    // and Provenance, which the previous hardcoded 4-category list omitted —
    // a regression there was silently invisible).
    for cd in &qd.category_deltas {
        let (name, old_score, new_score) = (cd.category.as_str(), cd.old_score, cd.new_score);
        let diff = cd.delta;
        if diff.abs() > 5.0 {
            let (icon, color) = if diff > 0.0 {
                ("↑", scheme.added)
            } else {
                ("↓", scheme.removed)
            };
            lines.push(Line::from(vec![
                Span::styled(format!("   {icon} "), Style::default().fg(color)),
                Span::styled(format!("{name}: "), Style::default().fg(scheme.text)),
                Span::styled(
                    format!("{old_score:.0}% → {new_score:.0}%"),
                    Style::default().fg(color),
                ),
            ]));
        }
    }
}

#[cfg(test)]
mod ai_quality_diff_tests {
    use super::*;
    use crate::diff::DiffEngine;
    use crate::model::{Component, ComponentType, FairnessAssessment, MlModelInfo, NormalizedSbom};
    use crate::quality::{QualityScorer, ScoringProfile};
    use crate::tui::App;
    use crate::tui::test_support::{pin_theme, render_to_text};

    fn multi_model_aibom(second_has_fairness: bool) -> NormalizedSbom {
        let mut sbom = NormalizedSbom::default();
        for (name, has_fairness) in [("model-alpha", true), ("model-beta", second_has_fairness)] {
            let mut c = Component::new(name.to_string(), name.to_string())
                .with_version("1.0.0".to_string());
            c.component_type = ComponentType::MachineLearningModel;
            c.ml_model = Some(Box::new(MlModelInfo {
                architecture_family: Some("transformer".to_string()),
                model_card_url: Some(format!("https://example.test/{name}")),
                fairness: if has_fairness {
                    vec![FairnessAssessment {
                        group_at_risk: Some("general".to_string()),
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
                ..Default::default()
            }));
            sbom.add_component(c);
        }
        sbom
    }

    #[test]
    fn diff_quality_renders_all_eleven_ai_checks_with_partial_pass_rates() {
        pin_theme();
        let old = multi_model_aibom(false);
        let new = multi_model_aibom(true);
        let mut diff = DiffEngine::new().diff(&old, &new).expect("diff");
        let old_q = QualityScorer::new(ScoringProfile::AiReadiness).score(&old);
        let new_q = QualityScorer::new(ScoringProfile::AiReadiness).score(&new);
        diff.quality_delta = Some(QualityDelta::from_reports(&old_q, &new_q));

        let mut app = App::new_diff(diff, old, new, "", "");
        app.data.old_quality = Some(old_q);
        app.data.new_quality = Some(new_q);
        let ctx = RenderContext::from_app(&app);

        let text = render_to_text(120, 40, |frame| {
            render_quality(frame, Rect::new(0, 0, 120, 40), &ctx);
        });

        for id in [
            "AI-001", "AI-002", "AI-003", "AI-004", "AI-005", "AI-006", "AI-007", "AI-008",
            "AI-009", "AI-010", "AI-011",
        ] {
            assert!(
                text.contains(id),
                "all 11 AI checks must render without clipping at 120x40; missing {id}:\n{text}"
            );
        }
        assert!(
            !text.contains("more (enlarge terminal)"),
            "11 AI checks must fit at 120x40 without overflow banner:\n{text}"
        );
        assert!(
            text.contains("50%") && text.contains("100%") && text.contains("+50"),
            "AI-005 partial pass rate (50% -> 100%, +50) must render:\n{text}"
        );
    }
}
