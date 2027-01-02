//! Licenses view with enhanced categorization, compatibility checking, and risk assessment.

use crate::tui::app::{AppMode, LicenseGroupBy, LicenseRiskFilter, LicenseSort};
use crate::tui::app_states::{CachedLicenseCompatibility, LicenseEntry, LicenseHeaderCounts};
use crate::tui::license_conflicts::{ConflictDetector, ConflictSeverity};
use crate::tui::license_utils::{
    LicenseCategory, LicenseInfo, RiskLevel, SpdxExpression, analyze_license_compatibility,
};
use crate::tui::render_context::RenderContext;
use crate::tui::theme::colors;
use crate::tui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState},
};
use std::collections::HashMap;

pub fn render_licenses(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(5)])
        .split(area);

    // Filter bar with group by and sort
    render_filter_bar(frame, chunks[0], ctx);

    // License content
    match ctx.mode {
        AppMode::Diff => render_diff_licenses(frame, chunks[1], ctx),
        // Multi-comparison modes have their own views
        AppMode::MultiDiff | AppMode::Timeline | AppMode::Matrix => {}
    }
}

fn render_filter_bar(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();
    let group = &ctx.licenses.group_by;
    let sort = &ctx.licenses.sort_by;
    let is_diff_mode = ctx.mode == AppMode::Diff;

    let group_label = match group {
        LicenseGroupBy::License => "License",
        LicenseGroupBy::Component => "Component",
        LicenseGroupBy::Compatibility => "Category",
        LicenseGroupBy::Family => "Family",
        LicenseGroupBy::Risk => "Risk",
    };

    let sort_label = match sort {
        LicenseSort::License => "License",
        LicenseSort::Count => "Count",
        LicenseSort::Permissiveness => "Permissive",
        LicenseSort::Risk => "Risk",
    };

    let risk_filter_label = match ctx.licenses.risk_filter {
        None => "All",
        Some(LicenseRiskFilter::Low) => "Low+",
        Some(LicenseRiskFilter::Medium) => "Medium+",
        Some(LicenseRiskFilter::High) => "High+",
        Some(LicenseRiskFilter::Critical) => "Critical",
    };

    let compat_label = if ctx.licenses.show_compatibility {
        "On"
    } else {
        "Off"
    };

    // Assemble the row as whole segments and fit them to the width: state
    // values must never clip mid-word ("Focus:  Ne") and key hints must
    // never clip mid-token ("[c] com") — drop whole trailing segments with
    // an ellipsis marker instead (hints are recoverable from '?').
    let risk_bg = if ctx.licenses.risk_filter.is_some() {
        scheme.warning
    } else {
        scheme.success
    };
    let compat_bg = if ctx.licenses.show_compatibility {
        scheme.accent
    } else {
        scheme.border
    };
    let mut segments: Vec<Vec<Span>> = vec![
        vec![
            Span::styled("Group: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!(" {group_label} "),
                Style::default()
                    .fg(scheme.badge_fg_for(scheme.primary))
                    .bg(scheme.primary)
                    .bold(),
            ),
            Span::raw("  "),
            Span::styled("Sort: ", Style::default().fg(scheme.text_muted)),
            Span::styled(sort_label, Style::default().fg(scheme.accent).bold()),
        ],
        vec![
            Span::styled("Risk: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!(" {risk_filter_label} "),
                Style::default()
                    .fg(scheme.badge_fg_for(risk_bg))
                    .bg(risk_bg)
                    .bold(),
            ),
        ],
        vec![
            Span::styled("Compat: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!(" {compat_label} "),
                Style::default()
                    .fg(scheme.badge_fg_for(compat_bg))
                    .bg(compat_bg)
                    .bold(),
            ),
        ],
    ];

    // Show panel focus indicator only in Diff mode
    if is_diff_mode {
        let focus_label = if ctx.licenses.focus_left {
            "New"
        } else {
            "Removed"
        };
        let focus_bg = if ctx.licenses.focus_left {
            scheme.added
        } else {
            scheme.removed
        };
        segments.push(vec![
            Span::styled("Focus: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!(" {focus_label} "),
                Style::default()
                    .fg(scheme.badge_fg_for(focus_bg))
                    .bg(focus_bg)
                    .bold(),
            ),
        ]);
    }

    // Keyboard hints, one segment per hint so each survives or drops whole.
    let hint = |key: &'static str, label: &'static str| {
        vec![
            Span::styled(key, Style::default().fg(scheme.accent)),
            Span::styled(label, Style::default().fg(scheme.text_muted)),
        ]
    };
    segments.push(hint("[g]", " grp"));
    segments.push(hint("[s]", " sort"));
    segments.push(hint("[r]", " risk"));
    segments.push(hint("[c]", " compat"));
    if is_diff_mode {
        segments.push(hint("[p]", " panel"));
    }

    let spans = fit_option_segments(segments, area.width);

    let paragraph = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(scheme.border)),
    );

    frame.render_widget(paragraph, area);
}

/// Join option-row segments left-to-right, keeping only whole segments that
/// fit `width` and appending a `…` marker when anything was dropped.
/// Key-hint segments (starting with "[") are joined with a space; state
/// segments get the "  │  " divider.
fn fit_option_segments(segments: Vec<Vec<Span<'static>>>, width: u16) -> Vec<Span<'static>> {
    use unicode_width::UnicodeWidthStr;

    let scheme = colors();
    let seg_width = |seg: &[Span]| -> u16 {
        seg.iter()
            .map(|s| UnicodeWidthStr::width(s.content.as_ref()) as u16)
            .sum()
    };
    let is_hint = |seg: &[Span]| {
        seg.first()
            .is_some_and(|s| s.content.as_ref().starts_with('['))
    };

    let mut out: Vec<Span<'static>> = Vec::new();
    let mut used: u16 = 0;
    let total = segments.len();
    for (i, seg) in segments.into_iter().enumerate() {
        let hint = is_hint(&seg);
        let sep_w = if i == 0 {
            0
        } else if hint && used > 0 {
            1
        } else {
            3
        };
        let w = seg_width(&seg);
        // Reserve 2 columns for the "…" marker unless this is the last segment.
        let reserve = if i + 1 < total { 2 } else { 0 };
        if used + sep_w + w + reserve > width {
            out.push(Span::styled(
                " \u{2026}",
                Style::default().fg(scheme.text_muted),
            ));
            return out;
        }
        if i > 0 {
            if hint {
                out.push(Span::raw(" "));
            } else {
                out.push(Span::styled(" │ ", Style::default().fg(scheme.border)));
            }
        }
        used += sep_w + w;
        out.extend(seg);
    }
    out
}

fn render_diff_licenses(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let Some(result) = ctx.diff_result else {
        crate::tui::widgets::render_empty_state_enhanced(
            frame,
            area,
            "--",
            "No license data available",
            Some("License analysis requires a completed diff"),
            None,
        );
        return;
    };

    let has_aggregate_changes =
        !result.licenses.new_licenses.is_empty() || !result.licenses.removed_licenses.is_empty();
    let has_component_changes = !result.licenses.component_changes.is_empty();

    if !has_aggregate_changes && !has_component_changes {
        crate::tui::widgets::render_empty_state_enhanced(
            frame,
            area,
            "✓",
            "No license changes detected",
            Some("All licenses remain the same between both SBOMs"),
            None,
        );
        return;
    }

    // Scannable before→after risk posture header (Quality and Compliance
    // both lead with one; Licenses was the only risk-bearing diff tab
    // without it). Skipped entirely when the empty states above fire.
    let header_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);
    render_license_delta_header(
        frame,
        header_chunks[0],
        result,
        ctx.licenses.cached_header_counts,
    );
    let area = header_chunks[1];

    // Per-component license churn can exist without any net new/removed license
    // across the whole SBOM (e.g. a component swaps MIT for GPL while another
    // adds MIT). Previously this view early-returned "No license changes" in
    // that case, contradicting the Summary card's non-zero "Changed" count.
    // When there are no aggregate changes to populate the new/removed tables,
    // render the component-change panel full-area instead.
    if !has_aggregate_changes {
        render_component_license_changes(frame, area, result, true);
        return;
    }

    // Layout depends on whether compatibility panel is shown
    let main_chunks = if ctx.licenses.show_compatibility {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints(widgets::MASTER_DETAIL_SPLIT)
            .split(area)
    };

    // Left panel: split between new and removed (or compatibility stats)
    let list_area = if ctx.licenses.show_compatibility {
        // When showing compatibility, give more space to lists
        let left_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(main_chunks[0]);

        // Render compatibility panel on the right
        render_compatibility_panel(frame, main_chunks[1], ctx);

        left_chunks
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(main_chunks[0])
    };

    let sort = ctx.licenses.sort_by;
    let group = ctx.licenses.group_by;
    let risk_filter = ctx.licenses.risk_filter;

    // Use the precomputed lists cached by prepare_render when the key matches;
    // fall back to computing on demand for direct render-only unit tests.
    let cache_hit = ctx.licenses.cached_list_key == Some((sort, group, risk_filter));
    let fallback_new;
    let fallback_removed;
    let (new_licenses, removed_licenses): (&[LicenseEntry], &[LicenseEntry]) = if cache_hit {
        (
            &ctx.licenses.cached_new_licenses,
            &ctx.licenses.cached_removed_licenses,
        )
    } else {
        fallback_new = build_license_list(&result.licenses.new_licenses, sort, group, risk_filter);
        fallback_removed =
            build_license_list(&result.licenses.removed_licenses, sort, group, risk_filter);
        (&fallback_new, &fallback_removed)
    };

    // Render new licenses table
    render_license_table(
        frame,
        list_area[0],
        new_licenses,
        " + New Licenses ",
        true,
        ctx.licenses.focus_left,
        if ctx.licenses.focus_left {
            Some(ctx.licenses.selected)
        } else {
            None
        },
        group,
    );

    // Render removed licenses table
    render_license_table(
        frame,
        list_area[1],
        removed_licenses,
        " - Removed Licenses ",
        false,
        !ctx.licenses.focus_left,
        if ctx.licenses.focus_left {
            None
        } else {
            Some(ctx.licenses.selected)
        },
        group,
    );

    // Detail panel (only when compatibility is off)
    if !ctx.licenses.show_compatibility {
        let selected_license = if ctx.licenses.focus_left {
            new_licenses.get(ctx.licenses.selected)
        } else {
            removed_licenses.get(ctx.licenses.selected)
        };

        // When per-component license changes also exist, split the detail column
        // so they remain visible alongside the selected-license detail.
        if has_component_changes {
            let detail_chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                .split(main_chunks[1]);
            render_license_details(
                frame,
                detail_chunks[0],
                selected_license,
                ctx.licenses.focus_left,
                ctx.diff_result,
            );
            render_component_license_changes(frame, detail_chunks[1], result, false);
        } else {
            render_license_details(
                frame,
                main_chunks[1],
                selected_license,
                ctx.licenses.focus_left,
                ctx.diff_result,
            );
        }
    }
}

/// Compute immutable risk-posture header counts once per diff.
pub(crate) fn compute_license_header_counts(
    result: &crate::diff::DiffResult,
) -> LicenseHeaderCounts {
    let hc_removed = result
        .licenses
        .removed_licenses
        .iter()
        .filter(|l| LicenseInfo::from_spdx(&l.license).risk_level >= RiskLevel::High)
        .count();

    let mut hc_new = 0usize;
    let mut incoming_risk = [0usize; 4]; // [Critical, High, Medium, Low]
    for l in &result.licenses.new_licenses {
        let risk = LicenseInfo::from_spdx(&l.license).risk_level;
        if risk >= RiskLevel::High {
            hc_new += 1;
        }
        match risk {
            RiskLevel::Critical => incoming_risk[0] += 1,
            RiskLevel::High => incoming_risk[1] += 1,
            RiskLevel::Medium => incoming_risk[2] += 1,
            RiskLevel::Low => incoming_risk[3] += 1,
        }
    }

    LicenseHeaderCounts {
        hc_removed,
        hc_new,
        incoming_risk,
    }
}

/// Compute immutable SPDX compatibility + conflict analysis once per diff.
pub(crate) fn compute_license_compatibility(
    result: &crate::diff::DiffResult,
) -> CachedLicenseCompatibility {
    let all_licenses: Vec<&str> = result
        .licenses
        .new_licenses
        .iter()
        .map(|l| l.license.as_str())
        .chain(
            result
                .licenses
                .removed_licenses
                .iter()
                .map(|l| l.license.as_str()),
        )
        .collect();
    let report = analyze_license_compatibility(&all_licenses);

    let detector = ConflictDetector::new();
    let mut license_map: HashMap<String, Vec<String>> = HashMap::new();
    for lic in &result.licenses.new_licenses {
        license_map
            .entry(lic.license.clone())
            .or_default()
            .extend(lic.components.clone());
    }
    for lic in &result.licenses.removed_licenses {
        license_map
            .entry(lic.license.clone())
            .or_default()
            .extend(lic.components.clone());
    }
    let conflicts = detector.detect_conflicts(&license_map);

    CachedLicenseCompatibility { report, conflicts }
}

/// Before→after license risk posture: counts of incoming/outgoing licenses,
/// the High/Critical-risk transition, and the incoming risk distribution.
fn render_license_delta_header(
    frame: &mut Frame,
    area: Rect,
    result: &crate::diff::DiffResult,
    cached: Option<LicenseHeaderCounts>,
) {
    let scheme = colors();
    // Counted over the RAW engine lists, not the risk-filtered build —
    // the header must reflect the whole diff regardless of the active filter.
    let header_counts = cached.unwrap_or_else(|| compute_license_header_counts(result));
    let hc_removed = header_counts.hc_removed;
    let hc_new = header_counts.hc_new;

    let (label, tone) = match hc_new.cmp(&hc_removed) {
        std::cmp::Ordering::Greater => ("regressed", scheme.removed),
        std::cmp::Ordering::Less => ("improved", scheme.added),
        std::cmp::Ordering::Equal => ("unchanged", scheme.border),
    };

    let title = format!(
        " Licenses: +{} new  -{} removed  \u{2502}  High/Critical: {hc_removed} \u{2192} {hc_new}  {label} ",
        result.licenses.new_licenses.len(),
        result.licenses.removed_licenses.len(),
    );

    let counts = header_counts.incoming_risk;
    // Same mapping as the table rows below (risk_color): Critical=error,
    // High=warning, Medium=info, Low=success — one color legend per screen.
    let risk_colors = [scheme.error, scheme.warning, scheme.info, scheme.success];
    let risk_labels = ["Critical", "High", "Medium", "Low"];
    let mut spans = vec![Span::styled(
        "Incoming risk: ",
        Style::default().fg(scheme.text_muted),
    )];
    for i in 0..4 {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            format!("{} {}", risk_labels[i], counts[i]),
            if counts[i] > 0 {
                Style::default().fg(risk_colors[i]).bold()
            } else {
                Style::default().fg(scheme.muted)
            },
        ));
    }
    spans.push(Span::styled(
        format!(
            "  \u{2502}  Component changes: {}",
            result.licenses.component_changes.len()
        ),
        Style::default().fg(scheme.text_muted),
    ));

    let para = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(tone)),
    );
    frame.render_widget(para, area);
}

/// Render the per-component license-change panel: one row per component whose
/// declared license set changed, as `name: old -> new`. Surfaces churn that the
/// aggregate new/removed tables miss (a swap that nets to zero across the SBOM).
fn render_component_license_changes(
    frame: &mut Frame,
    area: Rect,
    result: &crate::diff::DiffResult,
    full_area: bool,
) {
    let scheme = colors();
    let changes = &result.licenses.component_changes;

    let mut lines: Vec<Line> = Vec::with_capacity(changes.len());
    for change in changes {
        let old = if change.old_licenses.is_empty() {
            "(none)".to_string()
        } else {
            change.old_licenses.join(", ")
        };
        let new = if change.new_licenses.is_empty() {
            "(none)".to_string()
        } else {
            change.new_licenses.join(", ")
        };
        lines.push(Line::from(vec![
            Span::styled(
                widgets::truncate_str(&change.component_name, 28),
                Style::default().fg(scheme.text).bold(),
            ),
            Span::styled(": ", Style::default().fg(scheme.text_muted)),
            Span::styled(old, Style::default().fg(scheme.removed)),
            Span::styled(" \u{2192} ", Style::default().fg(scheme.text_muted)),
            Span::styled(new, Style::default().fg(scheme.added)),
        ]));
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No component license changes",
            Style::default().fg(scheme.text_muted),
        )));
    }

    let title = format!(" Component License Changes ({}) ", changes.len());
    let border_color = if full_area {
        scheme.warning
    } else {
        scheme.border
    };
    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(border_color)),
    );
    frame.render_widget(paragraph, area);
}

/// Render compatibility analysis panel
fn render_compatibility_panel(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let scheme = colors();

    let Some(result) = ctx.diff_result else {
        return;
    };

    let computed_fallback;
    let compat = if let Some(ref cached) = ctx.licenses.cached_compatibility {
        cached
    } else {
        computed_fallback = compute_license_compatibility(result);
        &computed_fallback
    };
    let report = &compat.report;

    let mut lines = vec![];

    // Overall score
    let score_color = if report.overall_score >= 80 {
        scheme.success
    } else if report.overall_score >= 50 {
        scheme.warning
    } else {
        scheme.error
    };

    lines.push(Line::from(vec![
        Span::styled(
            "Compatibility Score: ",
            Style::default().fg(scheme.text_muted),
        ),
        Span::styled(
            format!("{}%", report.overall_score),
            Style::default().fg(score_color).bold(),
        ),
    ]));
    lines.push(Line::from(""));

    // Category distribution
    lines.push(Line::styled(
        "License Categories:",
        Style::default().fg(scheme.primary).bold(),
    ));

    let category_order = [
        LicenseCategory::Permissive,
        LicenseCategory::WeakCopyleft,
        LicenseCategory::StrongCopyleft,
        LicenseCategory::NetworkCopyleft,
        LicenseCategory::PublicDomain,
        LicenseCategory::Proprietary,
        LicenseCategory::Unknown,
    ];

    for cat in category_order {
        if let Some(licenses) = report.categories.get(&cat) {
            let cat_color = crate::tui::shared::licenses::category_color(cat);

            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(scheme.text_muted)),
                Span::styled(cat.as_str(), Style::default().fg(cat_color)),
                Span::styled(
                    format!(": {}", licenses.len()),
                    Style::default().fg(scheme.text),
                ),
            ]));
        }
    }

    // Issues
    lines.push(Line::from(""));
    if report.issues.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("✓ ", Style::default().fg(scheme.success)),
            Span::styled(
                "No compatibility issues detected",
                Style::default().fg(scheme.success),
            ),
        ]));
    } else {
        lines.push(Line::styled(
            "Compatibility Issues:",
            Style::default().fg(scheme.error).bold(),
        ));

        for issue in report.issues.iter().take(5) {
            let icon = match issue.severity {
                crate::tui::license_utils::IssueSeverity::Error => "✗",
                crate::tui::license_utils::IssueSeverity::Warning => "⚠",
            };
            let color = match issue.severity {
                crate::tui::license_utils::IssueSeverity::Error => scheme.error,
                crate::tui::license_utils::IssueSeverity::Warning => scheme.warning,
            };

            lines.push(Line::from(vec![
                Span::styled(format!("  {icon} "), Style::default().fg(color)),
                Span::raw(issue.message.clone()),
            ]));
        }

        if report.issues.len() > 5 {
            lines.push(Line::from(vec![Span::styled(
                format!("  ... and {} more issues", report.issues.len() - 5),
                Style::default().fg(scheme.text_muted),
            )]));
        }
    }

    // Conflict Detection (cached alongside compatibility report)
    let conflicts = &compat.conflicts;

    if !conflicts.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            format!("License Conflicts ({}):", conflicts.len()),
            Style::default().fg(scheme.critical).bold(),
        ));

        for conflict in conflicts.iter().take(4) {
            let (icon, color) = match conflict.rule.severity {
                ConflictSeverity::Error => ("✗", scheme.critical),
                ConflictSeverity::Warning => ("⚠", scheme.warning),
                ConflictSeverity::Info => ("ℹ", scheme.info),
            };

            lines.push(Line::from(vec![
                Span::styled(format!("  {icon} "), Style::default().fg(color)),
                Span::styled(
                    format!("{} + {}", conflict.license_a, conflict.license_b),
                    Style::default().fg(color).bold(),
                ),
            ]));
            lines.push(Line::from(vec![Span::styled(
                format!("    {}: ", conflict.rule.conflict_type),
                Style::default().fg(scheme.text_muted),
            )]));
            lines.push(Line::from(vec![
                Span::styled("    ", Style::default()),
                Span::styled(
                    conflict.rule.description.clone(),
                    Style::default().fg(scheme.text).italic(),
                ),
            ]));
        }

        if conflicts.len() > 4 {
            lines.push(Line::from(vec![Span::styled(
                format!("  ... and {} more conflicts", conflicts.len() - 4),
                Style::default().fg(scheme.text_muted),
            )]));
        }
    }

    // Family distribution
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "License Families:",
        Style::default().fg(scheme.primary).bold(),
    ));

    let mut families: Vec<_> = report.families.iter().collect();
    families.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));

    for (family, licenses) in families.iter().take(6) {
        lines.push(Line::from(vec![
            Span::styled("  • ", Style::default().fg(scheme.text_muted)),
            Span::styled(family.to_string(), Style::default().fg(scheme.accent)),
            Span::styled(
                format!(": {}", licenses.len()),
                Style::default().fg(scheme.text),
            ),
        ]));
    }

    let block = Block::default()
        .title(" Compatibility Analysis ")
        .title_style(Style::default().fg(scheme.primary).bold())
        .borders(Borders::ALL)
        .border_style(Style::default().fg(scheme.border));

    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(ratatui::widgets::Wrap { trim: true });

    frame.render_widget(paragraph, area);
}

/// The licence of the row the cursor is on: in the pane that has the
/// focus, in the order and with the filter the table shows it in.
///
/// The cursor counts rows within its pane, and the panes are sorted, so it
/// is not an index into the diff's own lists. Copy and enter both ask here.
pub(crate) fn selected_license(app: &crate::tui::App) -> Option<String> {
    let result = app.data.diff_result.as_ref()?;
    let state = app.licenses_state();
    if state.cached_list_key == Some((state.sort_by, state.group_by, state.risk_filter)) {
        let pane = if state.focus_left {
            &state.cached_new_licenses
        } else {
            &state.cached_removed_licenses
        };
        return pane.get(state.selected).map(|entry| entry.license.clone());
    }
    let pane = if state.focus_left {
        &result.licenses.new_licenses
    } else {
        &result.licenses.removed_licenses
    };
    build_license_list(pane, state.sort_by, state.group_by, state.risk_filter)
        .into_iter()
        .nth(state.selected)
        .map(|entry| entry.license)
}

/// Find `(focus_left, row_index)` for `license` in the sorted license panes
/// (ignoring any active risk filter, which callers clear before jumping).
pub(crate) fn find_license_position(app: &crate::tui::App, license: &str) -> Option<(bool, usize)> {
    let result = app.data.diff_result.as_ref()?;
    let state = app.licenses_state();
    if let Some(idx) = build_license_list(
        &result.licenses.new_licenses,
        state.sort_by,
        state.group_by,
        None,
    )
    .iter()
    .position(|entry| entry.license == license)
    {
        return Some((true, idx));
    }
    build_license_list(
        &result.licenses.removed_licenses,
        state.sort_by,
        state.group_by,
        None,
    )
    .iter()
    .position(|entry| entry.license == license)
    .map(|idx| (false, idx))
}

pub(crate) fn build_license_list(
    licenses: &[crate::diff::LicenseChange],
    sort: LicenseSort,
    group: LicenseGroupBy,
    risk_filter: Option<LicenseRiskFilter>,
) -> Vec<LicenseEntry> {
    let mut entries: Vec<LicenseEntry> = licenses
        .iter()
        .map(|lic| {
            let info = LicenseInfo::from_spdx(&lic.license);
            let parsed = SpdxExpression::parse(&lic.license);

            LicenseEntry {
                license: lic.license.clone(),
                components: lic.components.clone(),
                category: info.category,
                risk_level: info.risk_level,
                family: info.family.to_string(),
                is_dual_licensed: parsed.is_choice(),
            }
        })
        .collect();

    // Apply risk filter
    if let Some(min_risk) = risk_filter {
        let min_level = match min_risk {
            LicenseRiskFilter::Low => RiskLevel::Low,
            LicenseRiskFilter::Medium => RiskLevel::Medium,
            LicenseRiskFilter::High => RiskLevel::High,
            LicenseRiskFilter::Critical => RiskLevel::Critical,
        };
        entries.retain(|e| e.risk_level >= min_level);
    }

    // Apply sorting
    match sort {
        LicenseSort::License => entries.sort_by(|a, b| a.license.cmp(&b.license)),
        LicenseSort::Count => entries.sort_by_key(|a| std::cmp::Reverse(a.components.len())),
        LicenseSort::Permissiveness => {
            entries.sort_by(|a, b| {
                a.category
                    .copyleft_strength()
                    .cmp(&b.category.copyleft_strength())
            });
        }
        LicenseSort::Risk => {
            entries.sort_by_key(|a| std::cmp::Reverse(a.risk_level));
        }
    }

    // Apply grouping (affects display order)
    match group {
        LicenseGroupBy::Family => {
            entries.sort_by(|a, b| a.family.cmp(&b.family));
        }
        LicenseGroupBy::Compatibility => {
            entries.sort_by(|a, b| {
                a.category
                    .copyleft_strength()
                    .cmp(&b.category.copyleft_strength())
            });
        }
        LicenseGroupBy::Risk => {
            entries.sort_by_key(|a| std::cmp::Reverse(a.risk_level));
        }
        _ => {} // License and Component grouping use default sort
    }

    entries
}

#[allow(clippy::too_many_arguments)]
fn render_license_table(
    frame: &mut Frame,
    area: Rect,
    licenses: &[LicenseEntry],
    title: &str,
    is_new: bool,
    is_focused: bool,
    selected: Option<usize>,
    group: LicenseGroupBy,
) {
    let scheme = colors();
    let border_color = if is_new { scheme.added } else { scheme.removed };
    let focus_border = if is_focused {
        scheme.border_focused
    } else {
        scheme.border
    };

    // Determine columns based on grouping
    let (headers, widths, rows) = match group {
        LicenseGroupBy::Family => {
            let headers = vec!["License", "Family", "Risk"];
            let widths = [
                Constraint::Min(15),
                Constraint::Length(10),
                Constraint::Length(8),
            ];
            let rows: Vec<Row> = licenses
                .iter()
                .map(|entry| {
                    let risk_color = match entry.risk_level {
                        RiskLevel::Low => scheme.success,
                        RiskLevel::Medium => scheme.info,
                        RiskLevel::High => scheme.warning,
                        RiskLevel::Critical => scheme.error,
                    };
                    Row::new(vec![
                        Cell::from(entry.license.as_str()),
                        Cell::from(entry.family.as_str()),
                        Cell::from(Span::styled(
                            entry.risk_level.as_str(),
                            Style::default().fg(risk_color),
                        )),
                    ])
                })
                .collect();
            (headers, widths, rows)
        }
        LicenseGroupBy::Risk => {
            let headers = vec!["License", "Risk", "Count"];
            let widths = [
                Constraint::Min(15),
                Constraint::Length(8),
                Constraint::Length(6),
            ];
            let rows: Vec<Row> = licenses
                .iter()
                .map(|entry| {
                    let risk_color = match entry.risk_level {
                        RiskLevel::Low => scheme.success,
                        RiskLevel::Medium => scheme.info,
                        RiskLevel::High => scheme.warning,
                        RiskLevel::Critical => scheme.error,
                    };
                    Row::new(vec![
                        Cell::from(entry.license.as_str()),
                        Cell::from(Span::styled(
                            entry.risk_level.as_str(),
                            Style::default().fg(risk_color),
                        )),
                        Cell::from(entry.components.len().to_string()),
                    ])
                })
                .collect();
            (headers, widths, rows)
        }
        _ => {
            // Default: License, Count, Category
            let headers = vec!["License", "Count", "Category"];
            let widths = [
                Constraint::Min(15),
                Constraint::Length(6),
                Constraint::Length(14),
            ];
            let rows: Vec<Row> = licenses
                .iter()
                .map(|entry| {
                    let cat_color = crate::tui::shared::licenses::category_color(entry.category);

                    let license_display = if entry.is_dual_licensed {
                        format!("{} ⊕", entry.license)
                    } else {
                        entry.license.clone()
                    };

                    Row::new(vec![
                        Cell::from(license_display),
                        Cell::from(entry.components.len().to_string()),
                        Cell::from(Span::styled(
                            format!(
                                "{} {}",
                                crate::tui::shared::licenses::category_glyph(entry.category),
                                entry.category.as_str()
                            ),
                            Style::default().fg(cat_color),
                        )),
                    ])
                })
                .collect();
            (headers, widths, rows)
        }
    };

    let header = Row::new(headers).style(Style::default().fg(scheme.accent).bold());

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .title(format!("{} ({}) ", title, licenses.len()))
                .title_style(Style::default().fg(border_color).bold())
                .borders(Borders::ALL)
                .border_style(Style::default().fg(focus_border)),
        )
        .row_highlight_style(scheme.selection_style().add_modifier(Modifier::BOLD))
        .highlight_symbol(if is_focused { "▶ " } else { "  " });

    let mut state = TableState::default().with_selected(selected);

    frame.render_stateful_widget(table, area, &mut state);

    // Render scrollbar using the actual viewport offset resolved by TableState.
    let scroll_offset = state.offset();
    if licenses.len() > area.height.saturating_sub(3) as usize {
        crate::tui::widgets::render_scrollbar(
            frame,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            licenses.len(),
            scroll_offset,
        );
    }
}

fn render_license_details(
    frame: &mut Frame,
    area: Rect,
    entry: Option<&LicenseEntry>,
    is_new: bool,
    diff_result: Option<&crate::diff::DiffResult>,
) {
    let scheme = colors();

    let Some(entry) = entry else {
        crate::tui::shared::components::render_empty_detail_panel(
            frame,
            area,
            " License Details ",
            "",
            "Select a license to view details",
            &[],
            false,
        );
        return;
    };

    // Status badge (diff-specific, before metadata)
    let (status_text, status_color) = if is_new {
        ("+ NEW LICENSE", scheme.added)
    } else {
        ("- REMOVED LICENSE", scheme.removed)
    };

    let mut lines = vec![Line::from(vec![Span::styled(
        status_text,
        Style::default().fg(status_color).bold(),
    )])];

    lines.extend(crate::tui::shared::licenses::render_license_metadata_lines(
        &entry.license,
        entry.category,
        entry.risk_level,
        &entry.family,
        entry.components.len(),
        entry.is_dual_licensed,
    ));

    // Show parsed SPDX structure for compound licenses
    if entry.is_dual_licensed || entry.license.contains(" AND ") {
        lines.push(Line::from(""));
        let structure = if entry.license.contains(" OR ") {
            let parts: Vec<&str> = entry.license.split(" OR ").collect();
            format!("Choice: {}", parts.join(" | "))
        } else {
            let parts: Vec<&str> = entry.license.split(" AND ").collect();
            format!("All required: {}", parts.join(" + "))
        };
        lines.push(Line::from(vec![
            Span::styled("Expression: ", Style::default().fg(scheme.text_muted)),
            Span::styled(structure, Style::default().fg(scheme.accent)),
        ]));
    }

    lines.push(Line::from(""));

    lines
        .extend(crate::tui::shared::licenses::render_license_characteristics_lines(&entry.license));

    lines.push(Line::from(""));

    // Affected components
    lines.push(Line::styled(
        "Affected Components:",
        Style::default().fg(scheme.primary).bold(),
    ));

    let max_components = (area.height as usize).saturating_sub(24).max(3);
    for comp in entry.components.iter().take(max_components) {
        // Check if component has vulnerabilities
        let has_vulns = diff_result.is_some_and(|r| {
            r.vulnerabilities
                .introduced
                .iter()
                .chain(r.vulnerabilities.resolved.iter())
                .any(|v| v.component_name == *comp)
        });

        let vuln_indicator = if has_vulns {
            Span::styled(" ⚠", Style::default().fg(scheme.critical))
        } else {
            Span::raw("")
        };

        let display_name = crate::tui::widgets::extract_display_name(comp);
        lines.push(Line::from(vec![
            Span::styled("  • ", Style::default().fg(scheme.text_muted)),
            Span::styled(display_name, Style::default().fg(scheme.text)),
            vuln_indicator,
        ]));
    }

    if entry.components.len() > max_components {
        lines.push(Line::from(vec![Span::styled(
            format!("  ... and {} more", entry.components.len() - max_components),
            Style::default().fg(scheme.text_muted),
        )]));
    }

    let border_color = if is_new { scheme.added } else { scheme.removed };

    let detail = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" License Details ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_color)),
        )
        .wrap(ratatui::widgets::Wrap { trim: true });

    frame.render_widget(detail, area);
}
