//! Vulnerabilities view with master-detail layout.

use crate::diff::SlaStatus;
use crate::tui::app::{App, AppMode, DiffVulnItem, DiffVulnStatus, VulnFilter};
use crate::tui::render_context::RenderContext;
use crate::tui::theme::colors;
use crate::tui::widgets;
use ratatui::{
    prelude::*,
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};
use std::cell::RefCell;

// Thread-local cache for grouped vulnerability render items.
// Avoids rebuilding the grouped item list every frame when
// the filter/sort/expand state hasn't changed.
thread_local! {
    static GROUPED_ITEMS_CACHE: RefCell<GroupedItemsCache> = const { RefCell::new(GroupedItemsCache {
        instance_id: 0, // Valid instance IDs start at 1
        generation: u64::MAX,
        items: Vec::new(),
    }) };
}

struct GroupedItemsCache {
    instance_id: u64,
    generation: u64,
    items: Vec<VulnRenderItem>,
}

/// Whether the document itself carries any vulnerability entries — the
/// "scanned (or VEX-embedded) but clean" vs "no data at all" distinction.
fn has_embedded_vulns(sbom: &crate::model::NormalizedSbom) -> bool {
    sbom.components
        .values()
        .any(|c| !c.vulnerabilities.is_empty())
}

/// Structured vulnerability detail for the detail panel.
struct VulnDetailInfo {
    status: String,
    /// Where else the SBOM has the vulnerability, when it does: what
    /// `new_to_sbom: false` says of an introduced one and
    /// `gone_from_sbom: false` of a resolved one.
    elsewhere: Option<&'static str>,
    id: String,
    severity: String,
    cvss: Option<f32>,
    component: String,
    description: Option<String>,
    cwes: Vec<String>,
    source: String,
    remediation: Option<String>,
    fixed_version: Option<String>,
    is_kev: bool,
    epss_score: Option<f64>,
    is_ransomware: bool,
    affected_versions: Vec<String>,
    cvss_vector: Option<String>,
    published_age_days: Option<i64>,
    vex_state: Option<crate::model::VexState>,
    vex_justification: Option<crate::model::VexJustification>,
    vex_impact_statement: Option<String>,
    kev_due_date: Option<String>,
    days_until_due: Option<i64>,
}

/// Render item for grouped vulnerability display.
enum VulnRenderItem {
    /// A component group header row
    ComponentHeader {
        name: String,
        vuln_count: usize,
        max_severity: String,
        expanded: bool,
    },
    /// A vulnerability row (index into the underlying vuln list)
    VulnRow(usize),
}

/// Pre-built vulnerability list to avoid rebuilding on each render call.
/// Built once per frame in `render_vulnerabilities` and passed to sub-functions.
pub enum VulnListData<'a> {
    Diff(Vec<DiffVulnItem<'a>>),
    Empty,
}

pub fn render_vulnerabilities(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(widgets::FILTER_BAR_HEIGHT), // Filter bar + stats
            Constraint::Min(10),                            // Main content
        ])
        .split(area);

    // Filter bar with stats
    render_filter_bar(frame, chunks[0], ctx);

    // Compute total unfiltered count (totals/clamping already done in prepare_render)
    let total_unfiltered = match ctx.mode {
        AppMode::Diff => ctx.diff_result.map_or(0, |r| {
            r.vulnerabilities.introduced.len()
                + r.vulnerabilities.resolved.len()
                + r.vulnerabilities.persistent.len()
        }),
        AppMode::MultiDiff | AppMode::Timeline | AppMode::Matrix => 0,
    };

    // Build the list data once for rendering (cache already warmed in prepare_render)
    let vuln_data = match ctx.mode {
        AppMode::Diff => VulnListData::Diff(ctx.diff_vulnerability_items_from_cache()),
        AppMode::MultiDiff | AppMode::Timeline | AppMode::Matrix => VulnListData::Empty,
    };

    // Pre-compute grouped render items (cached across frames, keyed per state instance)
    if ctx.vulnerabilities.group_by_component {
        let instance_id = ctx.vulnerabilities.instance_id;
        let generation = ctx.vulnerabilities.grouped_cache_generation;
        GROUPED_ITEMS_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.instance_id != instance_id || cache.generation != generation {
                cache.items = build_grouped_render_items(ctx, &vuln_data);
                cache.instance_id = instance_id;
                cache.generation = generation;
            }
        });
    }

    // Master-detail layout
    let content_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(widgets::MASTER_DETAIL_SPLIT)
        .split(chunks[1]);

    // Borrow the cached grouped items for the duration of rendering
    GROUPED_ITEMS_CACHE.with(|cache| {
        let cache = cache.borrow();
        let grouped_items = if ctx.vulnerabilities.group_by_component {
            Some(cache.items.as_slice())
        } else {
            None
        };

        // Vulnerability table (master)
        render_vuln_table(
            frame,
            content_chunks[0],
            ctx,
            &vuln_data,
            total_unfiltered,
            grouped_items,
        );

        // Detail panel
        render_detail_panel(frame, content_chunks[1], ctx, &vuln_data, grouped_items);
    });
}

/// Resolve the component name of the currently selected vulnerability (for cache keying).
fn render_filter_bar(frame: &mut Frame, area: Rect, ctx: &RenderContext) {
    let filter = ctx.vulnerabilities.filter;
    let sort = ctx.vulnerabilities.sort_by;

    let sort_label = sort.label();

    let mut spans = vec![
        Span::styled("Filter: ", Style::default().fg(colors().text_muted)),
        filter_badge(filter),
    ];
    if ctx.vulnerabilities.advanced_filter.kev_only {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            " KEV ",
            Style::default()
                .fg(colors().badge_fg_light)
                .bg(colors().critical)
                .bold(),
        ));
    }
    if ctx.vulnerabilities.advanced_filter.actionable_only {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            " Actionable ",
            Style::default()
                .fg(colors().badge_fg_dark)
                .bg(colors().accent)
                .bold(),
        ));
    }
    spans.extend(vec![
        Span::raw("  "),
        Span::styled("Sort: ", Style::default().fg(colors().text_muted)),
        Span::styled(sort_label, Style::default().fg(colors().accent).bold()),
        Span::raw("  "),
    ]);

    // Add stats based on mode
    if ctx.mode == AppMode::Diff
        && let Some(result) = ctx.diff_result
    {
        let scheme = colors();

        // Compute per-severity deltas
        let count_by_sev = |vulns: &[crate::diff::VulnerabilityDetail]| -> [usize; 4] {
            let mut counts = [0usize; 4]; // [C, H, M, L]
            for v in vulns {
                match v.severity.to_lowercase().as_str() {
                    "critical" => counts[0] += 1,
                    "high" => counts[1] += 1,
                    "medium" | "moderate" => counts[2] += 1,
                    "low" => counts[3] += 1,
                    _ => {}
                }
            }
            counts
        };
        let intro = count_by_sev(&result.vulnerabilities.introduced);
        let resolved = count_by_sev(&result.vulnerabilities.resolved);

        spans.push(Span::styled("│ ", Style::default().fg(scheme.border)));

        let sev_labels = [
            ("C", scheme.critical, "critical"),
            ("H", scheme.high, "high"),
            ("M", scheme.medium, "medium"),
            ("L", scheme.low, "low"),
        ];
        for (i, (label, bg, sev_name)) in sev_labels.iter().enumerate() {
            spans.push(Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(scheme.severity_badge_fg(sev_name))
                    .bg(*bg)
                    .bold(),
            ));
            let net: i32 = intro[i] as i32 - resolved[i] as i32;
            let delta_str = if net > 0 {
                format!("+{net}")
            } else if net < 0 {
                format!("{net}")
            } else {
                "0".to_string()
            };
            let delta_color = if net > 0 {
                scheme.removed // worse
            } else if net < 0 {
                scheme.added // better
            } else {
                scheme.text_muted
            };
            spans.push(Span::styled(
                format!(" {delta_str} "),
                Style::default().fg(delta_color),
            ));
        }

        // Total summary
        spans.extend(vec![
            Span::styled("│ ", Style::default().fg(scheme.border)),
            Span::styled("+ ", Style::default().fg(scheme.removed).bold()),
            Span::styled(
                format!("{}  ", result.summary.vulnerabilities_introduced),
                Style::default().fg(scheme.text),
            ),
            Span::styled("- ", Style::default().fg(scheme.added).bold()),
            Span::styled(
                format!("{}  ", result.summary.vulnerabilities_resolved),
                Style::default().fg(scheme.text),
            ),
            Span::styled("= ", Style::default().fg(scheme.modified).bold()),
            Span::styled(
                format!("{}", result.summary.vulnerabilities_persistent),
                Style::default().fg(scheme.text),
            ),
        ]);

        // Add enrichment stats if available
        #[cfg(feature = "enrichment")]
        {
            let combined = match (ctx.enrichment_stats_old, ctx.enrichment_stats_new) {
                (Some(old), Some(new)) => {
                    let mut c = old.clone();
                    c.merge(new);
                    Some(c)
                }
                (Some(s), None) | (None, Some(s)) => Some(s.clone()),
                (None, None) => None,
            };
            if let Some(stats) = combined
                && stats.total_vulns_found > 0
                && area.width >= 100
            {
                spans.extend(vec![
                    Span::styled("  │ ", Style::default().fg(scheme.border)),
                    Span::styled("OSV ", Style::default().fg(scheme.accent).bold()),
                    Span::styled(
                        format!("+{}", stats.total_vulns_found),
                        Style::default().fg(scheme.accent),
                    ),
                ]);
            }
        }
    }

    // Second row: VEX transition summary (diff mode), View badge, key hints.
    // The bar previously packed everything into one unwrapped line that
    // hard-truncated from "View:" onward at 80 cols while its reserved second
    // row sat blank.
    let mut row2: Vec<Span<'static>> = Vec::new();

    if ctx.mode == AppMode::Diff
        && let Some(result) = ctx.diff_result
        && !result.vulnerabilities.vex_changes.is_empty()
    {
        row2.extend(vex_transition_spans(
            &result.vulnerabilities.vex_changes,
            &colors(),
        ));
        row2.push(Span::styled("  │  ", Style::default().fg(colors().border)));
    }

    let grouped_label = if ctx.vulnerabilities.group_by_component {
        "Grouped"
    } else {
        "List"
    };
    let scheme = colors();
    let view_badge_bg = if ctx.vulnerabilities.group_by_component {
        scheme.secondary
    } else {
        scheme.primary
    };
    row2.extend(vec![
        Span::styled("View: ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!(" {grouped_label} "),
            Style::default()
                .fg(scheme.badge_fg_for(view_badge_bg))
                .bg(view_badge_bg)
                .bold(),
        ),
    ]);

    row2.extend(vec![
        Span::styled("  │  ", Style::default().fg(colors().border)),
        Span::styled("[f]", Style::default().fg(colors().accent)),
        Span::styled(" filter  ", Style::default().fg(colors().text_muted)),
        Span::styled("[s]", Style::default().fg(colors().accent)),
        Span::styled(" sort  ", Style::default().fg(colors().text_muted)),
        Span::styled("[g]", Style::default().fg(colors().accent)),
        Span::styled(" group", Style::default().fg(colors().text_muted)),
    ]);

    let paragraph = Paragraph::new(vec![Line::from(spans), Line::from(row2)]).block(
        Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(colors().border)),
    );

    frame.render_widget(paragraph, area);
}

/// Summarize VEX status transitions for the filter bar, bucketed by new
/// state and colored by the same conventions as the detail panel.
fn vex_transition_spans(
    changes: &[crate::diff::VexStatusChange],
    scheme: &crate::tui::theme::ColorScheme,
) -> Vec<Span<'static>> {
    use std::collections::BTreeMap;

    let mut buckets: BTreeMap<String, usize> = BTreeMap::new();
    for c in changes {
        // Human-readable labels matching the detail panel's VEX section.
        let label = c.new_state.as_ref().map_or("None", |s| match s {
            crate::model::VexState::NotAffected => "Not Affected",
            crate::model::VexState::Fixed => "Fixed",
            crate::model::VexState::Affected => "Affected",
            crate::model::VexState::UnderInvestigation => "Under Investigation",
        });
        *buckets.entry(label.to_string()).or_insert(0) += 1;
    }

    let mut spans = vec![Span::styled(
        "VEX \u{394}: ",
        Style::default().fg(scheme.text_muted),
    )];
    for (i, (state, count)) in buckets.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw(" "));
        }
        let color = match state.as_str() {
            "Not Affected" | "Fixed" => scheme.success,
            "Affected" => scheme.critical,
            "Under Investigation" => scheme.warning,
            _ => scheme.text_muted,
        };
        spans.push(Span::styled(
            format!("{count}\u{2192}{state}"),
            Style::default().fg(color),
        ));
    }
    spans
}

fn filter_badge(filter: VulnFilter) -> Span<'static> {
    let (label, color) = match filter {
        VulnFilter::All => ("All", colors().primary),
        VulnFilter::Introduced => ("Introduced", colors().removed),
        VulnFilter::Resolved => ("Resolved", colors().added),
        VulnFilter::Critical => ("Critical", colors().critical),
        VulnFilter::High => ("High+", colors().high),
        VulnFilter::Kev => ("KEV", colors().kev()),
        VulnFilter::Direct => ("Direct", colors().direct_dep()),
        VulnFilter::Transitive => ("Transitive", colors().transitive_dep()),
        VulnFilter::VexActionable => ("VEX Actionable", colors().primary),
    };

    let scheme = colors();
    Span::styled(
        format!(" {label} "),
        Style::default()
            .fg(scheme.badge_fg_for(color))
            .bg(color)
            .bold(),
    )
}

fn render_vuln_table(
    frame: &mut Frame,
    area: Rect,
    ctx: &RenderContext,
    vuln_data: &VulnListData,
    total_unfiltered: usize,
    grouped_items: Option<&[VulnRenderItem]>,
) {
    let is_diff = ctx.mode == AppMode::Diff;
    let compact_cols = is_diff && area.width < 56;
    let header_style = Style::default().fg(colors().accent).bold();
    let header = if compact_cols {
        Row::new(vec![
            Cell::from("St").style(header_style),
            Cell::from("Sev").style(header_style),
            Cell::from("ID").style(header_style),
            Cell::from("Component").style(header_style),
        ])
    } else if is_diff {
        Row::new(vec![
            Cell::from("Status").style(header_style),
            Cell::from("Sev").style(header_style),
            Cell::from("ID").style(header_style),
            Cell::from("CVSS").style(header_style),
            Cell::from("SLA").style(header_style),
            Cell::from("Component").style(header_style),
        ])
    } else {
        Row::new(vec![
            Cell::from("Status").style(header_style),
            Cell::from("ID").style(header_style),
            Cell::from("CVSS").style(header_style),
            Cell::from("SLA").style(header_style),
            Cell::from("Component").style(header_style),
        ])
    }
    .height(1);

    // Use pre-built vulnerability list (state already updated in render_vulnerabilities)
    let cached_depths = &ctx.dependencies.cached_depths;

    // Rows whose VEX status changed carry a scannable marker.
    let vex_changed: std::collections::HashSet<&str> = ctx
        .diff_result
        .map(|r| {
            r.vulnerabilities
                .vex_changes
                .iter()
                .map(|c| c.vuln_id.as_str())
                .collect()
        })
        .unwrap_or_default();

    // Build rows (flat or grouped)
    let rows: Vec<Row> = if let Some(items) = grouped_items {
        build_grouped_rows(
            ctx,
            vuln_data,
            cached_depths,
            items,
            &vex_changed,
            compact_cols,
        )
    } else {
        match vuln_data {
            VulnListData::Diff(items) => {
                get_diff_vuln_rows(items, &vex_changed, &ctx.sla_policy, compact_cols)
            }
            VulnListData::Empty => vec![],
        }
    };

    // Handle empty states
    if rows.is_empty() {
        if total_unfiltered == 0 {
            // Only celebrate when a scan actually happened: an un-enriched
            // diff has no vulnerability data at all, which is not the same
            // claim as "scanned and clean".
            #[cfg(feature = "enrichment")]
            let is_enriched =
                ctx.enrichment_stats_old.is_some() || ctx.enrichment_stats_new.is_some();
            #[cfg(not(feature = "enrichment"))]
            let is_enriched = false;
            let embedded_vulns = ctx.old_sbom.is_some_and(has_embedded_vulns)
                || ctx.new_sbom.is_some_and(has_embedded_vulns);
            if is_enriched || embedded_vulns {
                widgets::render_empty_state_enhanced(
                    frame,
                    area,
                    "✓",
                    "No vulnerability changes",
                    Some("Scanned: no known vulnerabilities found"),
                    None,
                );
            } else {
                widgets::render_empty_state_enhanced(
                    frame,
                    area,
                    "--",
                    "No vulnerability data",
                    Some("Neither document carries vulnerability data"),
                    Some("Run 'sbom-tools enrich' or embed VEX"),
                );
            }
        } else {
            // Contextual empty state: show unfiltered counts
            let hint = if total_unfiltered > 0 {
                format!(
                    "{total_unfiltered} {} in unfiltered view",
                    if total_unfiltered == 1 {
                        "vulnerability"
                    } else {
                        "vulnerabilities"
                    },
                )
            } else {
                String::new()
            };
            let filter_label = ctx.vulnerabilities.filter.label();
            widgets::render_no_results_state_with_hint(frame, area, "Filter", filter_label, &hint);
        }
        return;
    }

    let table = if compact_cols {
        // Narrow master pane (e.g. 80x24 left 55% = 44 cols): drop CVSS & SLA
        // (both shown in the detail panel beside it) so CVE IDs and component
        // names remain legible instead of crushing to "TRN" / "ax".
        let widths = [
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(15),
            Constraint::Min(8),
        ];
        Table::new(rows, widths)
    } else if is_diff {
        let widths = [
            Constraint::Length(12),
            Constraint::Length(3),
            Constraint::Percentage(25),
            Constraint::Length(5),
            Constraint::Length(10),
            Constraint::Percentage(30),
        ];
        Table::new(rows, widths)
    } else {
        let widths = [
            Constraint::Length(12),
            Constraint::Percentage(25),
            Constraint::Length(5),
            Constraint::Length(10),
            Constraint::Percentage(30),
        ];
        Table::new(rows, widths)
    };

    let table = table
        .header(header)
        .block(
            Block::default()
                .title(" Vulnerabilities ")
                .title_style(Style::default().fg(colors().border_focused).bold())
                .borders(Borders::ALL)
                .border_style(Style::default().fg(colors().border_focused)),
        )
        .row_highlight_style(colors().selection_style())
        .highlight_symbol("▶ ");

    let mut state = TableState::default();
    state.select(Some(ctx.vulnerabilities.selected));

    frame.render_stateful_widget(table, area, &mut state);

    // Render scrollbar
    let total_rows = match vuln_data {
        VulnListData::Diff(items) => grouped_items.map_or(items.len(), <[VulnRenderItem]>::len),
        VulnListData::Empty => 0,
    };
    if total_rows > area.height.saturating_sub(3) as usize {
        widgets::render_scrollbar(
            frame,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            total_rows,
            ctx.vulnerabilities.selected,
        );
    }
}

/// Build the grouped render items list from vulnerability data.
/// Groups vulns by component name, renders headers with expand/collapse.
fn build_grouped_render_items(
    ctx: &RenderContext,
    vuln_data: &VulnListData,
) -> Vec<VulnRenderItem> {
    let mut items = Vec::new();

    match vuln_data {
        VulnListData::Diff(diff_items) => {
            // The groups and their order are those the cursor is resolved by
            for (comp_name, members) in vulnerability_groups(diff_items) {
                let max_sev = members
                    .iter()
                    .filter_map(|&idx| diff_items.get(idx))
                    .map(|item| item.vuln.severity.as_str())
                    .min_by_key(|s| severity_rank(s))
                    .unwrap_or("Unknown")
                    .to_string();
                let expanded = ctx.vulnerabilities.is_group_expanded(comp_name);

                items.push(VulnRenderItem::ComponentHeader {
                    name: comp_name.to_string(),
                    vuln_count: members.len(),
                    max_severity: max_sev,
                    expanded,
                });

                if expanded {
                    items.extend(members.into_iter().map(VulnRenderItem::VulnRow));
                }
            }
        }
        VulnListData::Empty => {}
    }

    items
}

use crate::tui::app_impl_items::vulnerability_groups;
use crate::tui::shared::vulnerabilities::severity_rank;

/// Build table rows for grouped mode using pre-computed render items.
fn build_grouped_rows(
    ctx: &RenderContext,
    vuln_data: &VulnListData<'_>,
    _cached_depths: &std::collections::HashMap<String, usize>,
    render_items: &[VulnRenderItem],
    vex_changed: &std::collections::HashSet<&str>,
    compact_cols: bool,
) -> Vec<Row<'static>> {
    let scheme = colors();

    render_items
        .iter()
        .map(|item| match item {
            VulnRenderItem::ComponentHeader {
                name,
                vuln_count,
                max_severity,
                expanded,
            } => {
                let arrow = if *expanded { "▼" } else { "▶" };
                let sev_color = scheme.severity_color(max_severity);
                let bg_tint = scheme.severity_bg_tint(max_severity);

                let sev_badge = Cell::from(Span::styled(
                    format!(" {} ", max_severity.chars().next().unwrap_or('?')),
                    Style::default()
                        .fg(scheme.severity_badge_fg(max_severity))
                        .bg(sev_color)
                        .bold(),
                ));
                let name_cell = Cell::from(Line::from(vec![
                    Span::styled(format!("{arrow} "), Style::default().fg(scheme.accent)),
                    Span::styled(name.clone(), Style::default().fg(scheme.text).bold()),
                ]));
                let count_cell = Cell::from(Span::styled(
                    format!(
                        "{vuln_count} {}",
                        if *vuln_count == 1 { "CVE" } else { "CVEs" }
                    ),
                    Style::default().fg(scheme.text_muted),
                ));

                let cells: Vec<Cell<'static>> = if compact_cols {
                    vec![Cell::from(""), sev_badge, name_cell, count_cell]
                } else if ctx.mode == AppMode::Diff {
                    vec![
                        Cell::from(""),
                        sev_badge,
                        name_cell,
                        Cell::from(""),
                        count_cell,
                        Cell::from(""),
                    ]
                } else {
                    vec![
                        sev_badge,
                        name_cell,
                        Cell::from(""),
                        count_cell,
                        Cell::from(""),
                    ]
                };
                Row::new(cells).style(Style::default().bg(bg_tint))
            }
            VulnRenderItem::VulnRow(idx) => match vuln_data {
                VulnListData::Diff(items) => items.get(*idx).map_or_else(
                    || Row::new(vec![Cell::from("")]),
                    |row| {
                        build_single_diff_row(
                            row,
                            &scheme,
                            vex_changed.contains(row.vuln.id.as_str()),
                            &ctx.sla_policy,
                            compact_cols,
                        )
                    },
                ),
                VulnListData::Empty => Row::new(vec![Cell::from("")]),
            },
        })
        .collect()
}

/// Build a single diff-mode row (extracted for reuse in grouped mode).
fn build_single_diff_row(
    item: &DiffVulnItem<'_>,
    scheme: &crate::tui::theme::ColorScheme,
    vex_changed: bool,
    policy: &crate::diff::SlaPolicy,
    compact_cols: bool,
) -> Row<'static> {
    use crate::tui::shared::vulnerabilities::{
        render_depth_badge_spans, render_kev_badge_spans, render_vex_badge_spans,
    };

    let (status_label, status_bg, status_fg, row_style) = match item.status {
        DiffVulnStatus::Introduced => (
            if compact_cols { " +NEW" } else { " + NEW " },
            scheme.removed,
            scheme.badge_fg_light,
            Style::default().fg(scheme.text),
        ),
        DiffVulnStatus::Resolved => (
            if compact_cols { " -FIX" } else { " - FIXED " },
            scheme.added,
            scheme.badge_fg_dark,
            Style::default().fg(scheme.added),
        ),
        DiffVulnStatus::Persistent => (
            if compact_cols { " =PER" } else { " = PERSIST " },
            scheme.modified,
            scheme.badge_fg_dark,
            Style::default().fg(scheme.text),
        ),
    };

    let vuln = item.vuln;

    // Build ID cell: in compact mode keep the CVE ID legible by omitting the
    // DIR/TRN depth prefix (depth/CVSS/SLA live in the adjacent detail pane).
    let mut id_spans: Vec<Span<'_>> = Vec::new();
    id_spans.extend(render_kev_badge_spans(vuln.is_kev, scheme));
    if !compact_cols {
        id_spans.extend(render_depth_badge_spans(
            vuln.component_depth.map(|d| d as usize),
            scheme,
        ));
        id_spans.extend(render_vex_badge_spans(vuln.vex_state.as_ref(), scheme));
    }
    if vex_changed {
        // VEX status transitioned between the two SBOMs (summarized in the
        // filter bar); mark the row so the transition is scannable.
        id_spans.push(Span::styled(
            "\u{394} ",
            Style::default().fg(scheme.modified),
        ));
    }
    id_spans.push(Span::raw(vuln.id.clone()));

    let bg_tint = if item.status == DiffVulnStatus::Resolved {
        Color::Reset
    } else {
        scheme.severity_bg_tint(&vuln.severity)
    };

    let sev_color = scheme.severity_color(&vuln.severity);
    let status_cell = Cell::from(Span::styled(
        status_label,
        Style::default().fg(status_fg).bg(status_bg).bold(),
    ));
    let sev_cell = Cell::from(Span::styled(
        format!(" {} ", vuln.severity.chars().next().unwrap_or('?')),
        Style::default()
            .fg(scheme.severity_badge_fg(&vuln.severity))
            .bg(sev_color)
            .bold(),
    ));
    let id_cell = Cell::from(Line::from(id_spans));
    let comp_cell = Cell::from(widgets::truncate_str(&vuln.component_name, 30));

    let cells = if compact_cols {
        vec![status_cell, sev_cell, id_cell, comp_cell]
    } else {
        use crate::tui::shared::vulnerabilities::cvss_score_color;
        let sla_cell = format_sla_cell(vuln.sla_status(policy), vuln.days_since_published, scheme);
        let cvss_cell = vuln.cvss_score.map_or_else(
            || Cell::from("-".to_string()),
            |s| {
                Cell::from(Span::styled(
                    format!("{s:.1}"),
                    Style::default().fg(cvss_score_color(s, scheme)).bold(),
                ))
            },
        );
        vec![
            status_cell,
            sev_cell,
            id_cell,
            cvss_cell,
            sla_cell,
            comp_cell,
        ]
    };

    Row::new(cells).style(row_style.bg(bg_tint))
}

fn render_detail_panel(
    frame: &mut Frame,
    area: Rect,
    ctx: &RenderContext,
    vuln_data: &VulnListData,
    grouped_items: Option<&[VulnRenderItem]>,
) {
    let selected = ctx.vulnerabilities.selected;

    // In grouped mode, resolve the selected index through the pre-computed render items
    let vuln_info = if let Some(items) = grouped_items {
        match items.get(selected) {
            Some(VulnRenderItem::VulnRow(idx)) => match vuln_data {
                VulnListData::Diff(items) => get_diff_vuln_at(items, *idx),
                VulnListData::Empty => None,
            },
            Some(VulnRenderItem::ComponentHeader {
                name,
                vuln_count,
                max_severity,
                ..
            }) => {
                // Show a summary for the component group header
                Some(VulnDetailInfo {
                    status: "Component Group".to_string(),
                    elsewhere: None,
                    id: name.clone(),
                    severity: max_severity.clone(),
                    cvss: None,
                    component: name.clone(),
                    description: Some(format!("{vuln_count} vulnerabilities in this component")),
                    cwes: Vec::new(),
                    source: String::new(),
                    remediation: None,
                    fixed_version: None,
                    // A collapsed component group header carries the KEV /
                    // ransomware badges when any member vulnerability does
                    // (a RANSOMWARE badge without KEV would be contradictory).
                    is_kev: matches!(
                        vuln_data,
                        VulnListData::Diff(items)
                            if items.iter().any(|it| {
                                it.vuln.component_name == *name && it.vuln.is_kev
                            })
                    ),
                    epss_score: None,
                    is_ransomware: matches!(
                        vuln_data,
                        VulnListData::Diff(items)
                            if items.iter().any(|it| {
                                it.vuln.component_name == *name && it.vuln.is_ransomware
                            })
                    ),
                    affected_versions: Vec::new(),
                    cvss_vector: None,
                    published_age_days: None,
                    vex_state: None,
                    vex_justification: None,
                    vex_impact_statement: None,
                    kev_due_date: None,
                    days_until_due: None,
                })
            }
            None => None,
        }
    } else {
        match vuln_data {
            VulnListData::Diff(items) => get_diff_vuln_at(items, selected),
            VulnListData::Empty => None,
        }
    };

    if let Some(info) = vuln_info {
        let scheme = colors();
        let sev_color = scheme.severity_color(&info.severity);
        let source_color = crate::tui::shared::vulnerabilities::source_color(&info.source, &scheme);

        // === Section 1: Risk Summary ===
        let mut badge_spans = vec![
            Span::styled(
                format!(" {} ", info.severity.chars().next().unwrap_or('?')),
                Style::default()
                    .fg(scheme.severity_badge_fg(&info.severity))
                    .bg(sev_color)
                    .bold(),
            ),
            Span::styled(
                format!(" {} ", info.severity),
                Style::default().fg(sev_color).bold(),
            ),
        ];
        if let Some(score) = info.cvss {
            let cvss_color = crate::tui::shared::vulnerabilities::cvss_score_color(score, &scheme);
            badge_spans.push(Span::styled(
                format!(" {score:.1} "),
                Style::default()
                    .fg(scheme.severity_badge_fg(&info.severity))
                    .bg(cvss_color)
                    .bold(),
            ));
        }
        if info.is_kev {
            badge_spans.push(Span::raw(" "));
            badge_spans.push(Span::styled(
                "KEV",
                Style::default()
                    .fg(scheme.kev_badge_fg())
                    .bg(scheme.kev())
                    .bold(),
            ));
        }
        if let Some(epss) = info.epss_score {
            let epss_bg = crate::tui::shared::vulnerabilities::epss_band_color(epss, &scheme);
            badge_spans.push(Span::raw(" "));
            badge_spans.push(Span::styled(
                format!("EPSS {:.0}%", epss * 100.0),
                Style::default()
                    .fg(scheme.badge_fg_light)
                    .bg(epss_bg)
                    .bold(),
            ));
        }
        if info.is_ransomware {
            badge_spans.push(Span::raw(" "));
            badge_spans.push(Span::styled(
                "RANSOMWARE",
                Style::default()
                    .fg(scheme.badge_fg_light)
                    .bg(scheme.critical)
                    .bold(),
            ));
        }
        {
            let vex_badge = crate::tui::shared::vulnerabilities::render_vex_badge_spans(
                info.vex_state.as_ref(),
                &scheme,
            );
            if !vex_badge.is_empty() {
                badge_spans.push(Span::raw(" "));
                badge_spans.extend(vex_badge);
            }
        }

        let mut lines = vec![
            Line::from(badge_spans),
            // ID + Source + Published
            Line::from({
                let mut spans = vec![
                    Span::styled(&info.id, Style::default().fg(scheme.text).bold()),
                    Span::styled(
                        format!(" [{}]", info.source),
                        Style::default().fg(source_color),
                    ),
                ];
                if let Some(age) = info.published_age_days {
                    spans.push(Span::styled(
                        format!("  {age}d ago"),
                        Style::default().fg(scheme.text_muted),
                    ));
                }
                spans
            }),
            // Status + Component
            Line::from(vec![
                status_span(&info.status),
                Span::styled("  ", Style::default()),
                Span::styled(&info.component, Style::default().fg(scheme.secondary)),
            ]),
        ];
        if let Some(elsewhere) = info.elsewhere {
            lines.push(Line::from(Span::styled(
                elsewhere,
                Style::default().fg(scheme.text_muted),
            )));
        }

        // === Section 2: Remediation (actionable fix) ===
        if info.fixed_version.is_some()
            || info.remediation.is_some()
            || !info.affected_versions.is_empty()
            || info.kev_due_date.is_some()
        {
            lines.push(Line::from(""));
            if let Some(ref fix_ver) = info.fixed_version {
                lines.push(Line::from(vec![Span::styled(
                    format!("\u{2b06} Upgrade to {fix_ver}"),
                    Style::default().fg(scheme.accent).bold(),
                )]));
            }
            if let Some(ref rem) = info.remediation {
                lines.push(Line::from(vec![
                    Span::styled("Remediation: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(rem.clone(), Style::default().fg(scheme.text)),
                ]));
            }
            if !info.affected_versions.is_empty() {
                let versions_str = info.affected_versions.join(", ");
                lines.push(Line::from(vec![
                    Span::styled("Affects: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(versions_str, Style::default().fg(scheme.text)),
                ]));
            }
            // CISA KEV remediation deadline — the single most actionable KEV
            // fact, previously discarded before render.
            if let Some(ref due) = info.kev_due_date {
                let (urgency, style) = match info.days_until_due {
                    Some(d) if d < 0 => (
                        format!(" ({}d overdue)", -d),
                        Style::default().fg(scheme.critical).bold(),
                    ),
                    Some(d) if d <= 3 => (
                        format!(" ({d}d left)"),
                        Style::default().fg(scheme.high).bold(),
                    ),
                    Some(d) => (
                        format!(" ({d}d left)"),
                        Style::default().fg(scheme.text_muted),
                    ),
                    None => (String::new(), Style::default().fg(scheme.text_muted)),
                };
                lines.push(Line::from(vec![
                    Span::styled("KEV due: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(due.clone(), Style::default().fg(scheme.text)),
                    Span::styled(urgency, style),
                ]));
            }
        }

        // === VEX Exploitability Context ===
        if info.vex_state.is_some() {
            lines.push(Line::from(""));
            if let Some(ref state) = info.vex_state {
                let (vex_label, vex_color) = match state {
                    crate::model::VexState::NotAffected => ("Not Affected", scheme.low),
                    crate::model::VexState::Fixed => ("Fixed", scheme.low),
                    crate::model::VexState::Affected => ("Affected", scheme.critical),
                    crate::model::VexState::UnderInvestigation => {
                        ("Under Investigation", scheme.medium)
                    }
                };
                lines.push(Line::from(vec![
                    Span::styled("VEX Status: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(vex_label, Style::default().fg(vex_color).bold()),
                ]));
            }
            if let Some(ref justification) = info.vex_justification {
                lines.push(Line::from(vec![
                    Span::styled("Justification: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(
                        format!("{justification:?}"),
                        Style::default().fg(scheme.text),
                    ),
                ]));
            }
            if let Some(ref impact) = info.vex_impact_statement {
                let max_width = area.width.saturating_sub(4) as usize;
                lines.push(Line::from(Span::styled(
                    "Impact: ",
                    Style::default().fg(scheme.text_muted),
                )));
                for wrapped in crate::tui::shared::vulnerabilities::word_wrap(impact, max_width) {
                    lines.push(Line::from(Span::styled(
                        format!("  {wrapped}"),
                        Style::default().fg(scheme.text),
                    )));
                }
            }
        }

        // === VEX State Transition (item 1.4) ===
        if let Some(vex_change) = ctx.diff_result.and_then(|r| {
            r.vulnerabilities
                .vex_changes
                .iter()
                .find(|c| c.vuln_id == info.id)
        }) {
            lines.push(Line::from(""));
            let old_label = vex_change
                .old_state
                .as_ref()
                .map_or_else(|| "None".to_string(), ToString::to_string);
            let new_label = vex_change
                .new_state
                .as_ref()
                .map_or_else(|| "None".to_string(), ToString::to_string);
            let transition_color = match vex_change.new_state.as_ref() {
                Some(crate::model::VexState::NotAffected | crate::model::VexState::Fixed) => {
                    scheme.success
                }
                Some(crate::model::VexState::Affected) => scheme.critical,
                Some(crate::model::VexState::UnderInvestigation) => scheme.warning,
                None => scheme.text_muted,
            };
            lines.push(Line::from(vec![
                Span::styled("VEX Transition: ", Style::default().fg(scheme.text_muted)),
                Span::styled(old_label, Style::default().fg(scheme.text)),
                Span::styled(" \u{2192} ", Style::default().fg(scheme.text_muted)),
                Span::styled(new_label, Style::default().fg(transition_color).bold()),
            ]));
        }

        // === Section 3: Impact (CWEs + CVSS vector) ===
        if !info.cwes.is_empty() || info.cvss_vector.is_some() {
            lines.push(Line::from(""));
        }
        // CWEs with names
        lines.extend(crate::tui::shared::vulnerabilities::render_vuln_cwe_lines(
            &info.cwes, 3,
        ));
        if let Some(ref vector) = info.cvss_vector {
            // Show abbreviated attack vector (e.g., AV:N/AC:L from full CVSS string)
            let brief = vector.split('/').take(2).collect::<Vec<_>>().join("/");
            lines.push(Line::from(vec![
                Span::styled("Vector: ", Style::default().fg(scheme.text_muted)),
                Span::styled(brief, Style::default().fg(scheme.text)),
            ]));
        }

        // === Section 4: Description ===
        if let Some(ref desc) = info.description {
            lines.push(Line::from(""));
            let max_width = area.width.saturating_sub(4) as usize;
            for wrapped_line in crate::tui::shared::vulnerabilities::word_wrap(desc, max_width) {
                lines.push(Line::styled(
                    wrapped_line,
                    Style::default().fg(scheme.text).italic(),
                ));
            }
        }

        // Attack Paths (show how to reach this vulnerable component from entry points)
        // Uses cached paths when the selected component hasn't changed
        if matches!(ctx.mode, AppMode::Diff) {
            let attack_paths = if let Some((ref cached_comp, ref cached_paths)) =
                ctx.vulnerabilities.cached_attack_paths
            {
                if *cached_comp == info.component {
                    cached_paths.clone()
                } else {
                    compute_attack_paths(&info.component, ctx)
                }
            } else {
                compute_attack_paths(&info.component, ctx)
            };

            if !attack_paths.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(vec![Span::styled(
                    format!("Attack Paths ({}): ", attack_paths.len()),
                    Style::default().fg(colors().high).bold(),
                )]));

                for (i, path) in attack_paths.iter().take(3).enumerate() {
                    let risk_color = if path.risk_score >= 70 {
                        colors().critical
                    } else if path.risk_score >= 40 {
                        colors().high
                    } else {
                        colors().medium
                    };

                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("  {}. ", i + 1),
                            Style::default().fg(colors().text_muted),
                        ),
                        Span::styled(
                            format!("[{}]", path.description()),
                            Style::default().fg(risk_color).bold(),
                        ),
                    ]));

                    // Show path (truncated if too long)
                    let path_str = if path.path.len() <= 3 {
                        path.format()
                    } else {
                        format!(
                            "{} → ... → {}",
                            path.path.first().unwrap_or(&String::new()),
                            path.path.last().unwrap_or(&String::new())
                        )
                    };
                    lines.push(Line::from(vec![
                        Span::styled("     ", Style::default()),
                        Span::styled(
                            widgets::truncate_str(
                                &path_str,
                                (area.width as usize).saturating_sub(8),
                            ),
                            Style::default().fg(colors().text).italic(),
                        ),
                    ]));
                }
            }
        }

        // Quick actions hint
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("[o]", Style::default().fg(colors().accent)),
            Span::styled(" open CVE  ", Style::default().fg(colors().text_muted)),
            Span::styled("[Enter]", Style::default().fg(colors().accent)),
            Span::styled(" go to component", Style::default().fg(colors().text_muted)),
        ]));

        let detail = Paragraph::new(lines)
            .block(
                Block::default()
                    .title(" Vulnerability Details ")
                    .title_style(Style::default().fg(colors().primary).bold())
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(colors().primary)),
            )
            .wrap(Wrap { trim: true });

        frame.render_widget(detail, area);
    } else {
        render_empty_detail(frame, area);
    }
}

fn status_span(status: &str) -> Span<'static> {
    let (color, symbol) = match status.to_lowercase().as_str() {
        "introduced" => (colors().removed, "+"),
        "resolved" => (colors().added, "-"),
        "persistent" => (colors().modified, "="),
        _ => (colors().text, "•"),
    };

    Span::styled(format!("{symbol} {status}"), Style::default().fg(color))
}

fn render_empty_detail(frame: &mut Frame, area: Rect) {
    crate::tui::shared::components::render_empty_detail_panel(
        frame,
        area,
        " Vulnerability Details ",
        "⚠",
        // Short enough to survive the half-width pane at 80x24 unclipped.
        "Select a vulnerability",
        &[("[↑↓]", " navigate  "), ("[Enter]", " expand")],
        false,
    );
}

fn get_diff_vuln_at(
    items: &[crate::tui::app::DiffVulnItem<'_>],
    index: usize,
) -> Option<VulnDetailInfo> {
    items.get(index).map(|item| {
        let vuln = item.vuln;
        // "Introduced" is new to the component, and "resolved" is gone from
        // it. The line says so when the SBOM as a whole says otherwise: it
        // had the vulnerability before, or still has it, on another
        // component. The usual case (new to the SBOM, gone from it) needs
        // no line.
        let elsewhere = match (item.status, vuln.new_to_sbom, vuln.gone_from_sbom) {
            (DiffVulnStatus::Introduced, Some(false), _) => {
                Some("Already in the old SBOM, on another component")
            }
            (DiffVulnStatus::Resolved, _, Some(false)) => {
                Some("Still in the new SBOM, on another component")
            }
            _ => None,
        };
        VulnDetailInfo {
            status: item.status.label().to_string(),
            elsewhere,
            id: vuln.id.clone(),
            severity: vuln.severity.clone(),
            cvss: vuln.cvss_score,
            component: vuln.component_name.clone(),
            description: vuln.description.clone(),
            cwes: vuln.cwes.clone(),
            source: vuln.source.clone(),
            remediation: vuln.remediation.clone(),
            fixed_version: None,
            is_kev: vuln.is_kev,
            epss_score: vuln.epss_score,
            is_ransomware: vuln.is_ransomware,
            // The engine carries the affected version and the CISA deadline;
            // both were discarded here before render.
            affected_versions: vuln.version.clone().map_or_else(Vec::new, |v| vec![v]),
            cvss_vector: None,
            published_age_days: vuln.days_since_published,
            vex_state: vuln.vex_state.clone(),
            vex_justification: vuln.vex_justification.clone(),
            vex_impact_statement: vuln.vex_impact_statement.clone(),
            kev_due_date: vuln.kev_due_date.clone(),
            days_until_due: vuln.days_until_due,
        }
    })
}

fn get_diff_vuln_rows(
    items: &[crate::tui::app::DiffVulnItem<'_>],
    vex_changed: &std::collections::HashSet<&str>,
    policy: &crate::diff::SlaPolicy,
    compact_cols: bool,
) -> Vec<Row<'static>> {
    let scheme = colors();
    items
        .iter()
        .map(|item| {
            build_single_diff_row(
                item,
                &scheme,
                vex_changed.contains(item.vuln.id.as_str()),
                policy,
                compact_cols,
            )
        })
        .collect()
}

/// Format SLA cell for diff mode (using `VulnerabilityDetail`)
fn format_sla_cell(
    sla_status: SlaStatus,
    days_since_published: Option<i64>,
    scheme: &crate::tui::theme::ColorScheme,
) -> Cell<'static> {
    match sla_status {
        SlaStatus::Overdue(days) => Cell::from(Span::styled(
            format!("{days}d late"),
            Style::default().fg(scheme.critical).bold(),
        )),
        SlaStatus::DueSoon(days) => Cell::from(Span::styled(
            format!("{days}d left"),
            Style::default().fg(scheme.high),
        )),
        SlaStatus::OnTrack(days) => Cell::from(Span::styled(
            format!("{days}d left"),
            Style::default().fg(scheme.text_muted),
        )),
        SlaStatus::NoDueDate => days_since_published.map_or_else(
            || Cell::from("-".to_string()),
            |age| {
                Cell::from(Span::styled(
                    format!("{age}d old"),
                    Style::default().fg(scheme.text_muted),
                ))
            },
        ),
    }
}

/// Compute attack paths for a component (used by both render and cache).
fn compute_attack_paths(
    component: &str,
    ctx: &RenderContext,
) -> Vec<crate::tui::security::AttackPath> {
    let forward_graph = &ctx.dependencies.cached_forward_graph;
    let reverse_graph = &ctx.dependencies.cached_reverse_graph;
    let all_components: Vec<String> = reverse_graph.keys().cloned().collect();
    let roots = crate::tui::security::find_root_components(&all_components, reverse_graph);
    crate::tui::security::find_attack_paths(component, forward_graph, &roots, 3, 5)
}

/// Count the number of visible items in grouped mode without building full `VulnListData`.
/// Each component group adds 1 header + N vulns (if expanded).
pub(crate) fn count_grouped_items(app: &App) -> usize {
    match app.mode {
        AppMode::Diff => {
            let items = app.diff_vulnerability_items_from_cache();
            let state = app.vulnerabilities_state();
            vulnerability_groups(&items)
                .iter()
                .map(|(comp_name, members)| {
                    // header, and the vulnerabilities of an open group
                    1 + if state.is_group_expanded(comp_name) {
                        members.len()
                    } else {
                        0
                    }
                })
                .sum()
        }
        _ => 0,
    }
}
