//! Dataset inventory view for the AI-BOM TUI mode.
//!
//! Lists `Data` components (plus mistyped carriers holding parsed dataset
//! metadata) with a detail panel that reuses the shared ML / dataset metadata
//! renderer.

use crate::model::ComponentType;
use crate::tui::shared::components::render_ml_dataset_lines;
use crate::tui::theme::colors;
use crate::tui::view::app::ViewApp;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

/// Render the Datasets tab (AI-BOM mode).
pub fn render_datasets(frame: &mut Frame, area: Rect, app: &mut ViewApp) {
    let scheme = colors();
    let datasets = app.visible_datasets();

    if datasets.is_empty() {
        crate::tui::widgets::render_empty_state_enhanced(
            frame,
            area,
            "∅",
            "No datasets found",
            Some("Requires CycloneDX data components"),
            None,
        );
        return;
    }

    let panels = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
        .split(area);

    // ── Left: dataset list ──
    let selected = app.datasets_selected.min(datasets.len().saturating_sub(1));
    let items: Vec<ListItem> = datasets
        .iter()
        .enumerate()
        .map(|(i, comp)| {
            let style = if i == selected {
                scheme.selection_style().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let ver = comp.version.as_deref().unwrap_or("");
            let mut spans = vec![
                Span::styled(comp.name.clone(), Style::default().fg(scheme.text)),
                Span::styled(format!("  {ver}"), Style::default().fg(scheme.text_muted)),
            ];
            if comp.component_type != ComponentType::Data {
                spans.push(Span::styled(
                    format!("  [typed: {}]", comp.component_type),
                    Style::default().fg(scheme.warning),
                ));
            }
            ListItem::new(Line::from(spans)).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Datasets ({}) ", datasets.len())),
    );
    let mut list_state =
        ratatui::widgets::ListState::default().with_offset(app.datasets_list_offset);
    if !datasets.is_empty() {
        list_state.select(Some(selected));
    }
    frame.render_stateful_widget(list, panels[0], &mut list_state);
    let list_offset = list_state.offset();

    // ── Right: detail panel ──
    let Some(comp) = datasets.get(selected) else {
        app.datasets_list_offset = list_offset;
        return;
    };
    let mut lines: Vec<Line> = vec![Line::from(vec![
        Span::styled("Name: ", Style::default().add_modifier(Modifier::BOLD)),
        Span::styled(comp.name.clone(), Style::default().fg(scheme.accent)),
    ])];
    if let Some(version) = &comp.version {
        lines.push(Line::from(vec![
            Span::styled("Version: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(version.clone(), Style::default().fg(scheme.text)),
        ]));
    }
    if comp.component_type != ComponentType::Data {
        lines.push(Line::from(vec![
            Span::styled("Type: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(
                format!(
                    "{} — has dataset metadata but is not typed data; fix the 'type' field",
                    comp.component_type
                ),
                Style::default().fg(scheme.warning),
            ),
        ]));
    }
    if let Some(purl) = &comp.identifiers.purl {
        lines.push(Line::from(vec![
            Span::styled("PURL: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(purl.clone(), Style::default().fg(scheme.text_muted)),
        ]));
    }
    if let Some(supplier) = &comp.supplier {
        lines.push(Line::from(vec![
            Span::styled("Supplier: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(supplier.name.clone(), Style::default().fg(scheme.text)),
        ]));
    }
    if !comp.licenses.declared.is_empty() {
        let licenses: Vec<&str> = comp
            .licenses
            .declared
            .iter()
            .map(|l| l.expression.as_str())
            .collect();
        lines.push(Line::from(vec![
            Span::styled("License: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(licenses.join(", "), Style::default().fg(scheme.text)),
        ]));
    }
    if !comp.hashes.is_empty() {
        let summary: Vec<String> = comp
            .hashes
            .iter()
            .take(3)
            .map(|h| {
                let short = crate::tui::widgets::truncate_str(&h.value, 17);
                format!("{}: {short}", h.algorithm)
            })
            .collect();
        lines.push(Line::from(vec![
            Span::styled("Hashes: ", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(summary.join(", "), Style::default().fg(scheme.text_muted)),
        ]));
    }
    // Reuse the shared ML / Dataset metadata renderer (dataset governance,
    // etc.), retitled for this tab and with the tautological
    // "Dataset Type: dataset" row dropped.
    let dataset = comp
        .dataset
        .as_ref()
        .map(super::without_generic_dataset_type);
    let mut ml_lines =
        render_ml_dataset_lines(comp.ml_model.as_deref(), dataset.as_ref(), panels[1].width);
    super::relabel_ml_section_header(&mut ml_lines, "Dataset");
    lines.extend(ml_lines);

    // K/J detail scrolling (governance metadata can overflow 80x24).
    let inner_width = panels[1].width.saturating_sub(2);
    let visible_rows = panels[1].height.saturating_sub(2) as usize;
    let total_rows = crate::tui::shared::text::wrapped_line_count(&lines, inner_width);
    let max_scroll = total_rows.saturating_sub(visible_rows) as u16;
    let scroll = app.datasets_detail_scroll.min(max_scroll);

    let mut block = Block::default()
        .borders(Borders::ALL)
        .title(" Dataset Detail ");
    if max_scroll > 0 {
        block = block.title_bottom(Line::styled(
            " [J/K] scroll ",
            Style::default().fg(scheme.text_muted),
        ));
    }
    let detail = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: true })
        .scroll((scroll, 0));
    frame.render_widget(detail, panels[1]);
    app.datasets_list_offset = list_offset;
    app.datasets_detail_scroll = scroll;
}
