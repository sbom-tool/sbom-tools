//! Shared quality rendering functions used by both App (diff mode) and `ViewApp` (view mode).
//!
//! All functions take domain types directly (`&QualityReport`, `&QualityGrade`, etc.)
//! and have no dependency on App or `ViewApp` state.

use crate::quality::{
    ComplexityLevel, CryptographyMetrics, DependencyMetrics, QualityGrade, QualityReport,
    RecommendationCategory, SCORING_ENGINE_VERSION, ScoringProfile,
};
use crate::tui::theme::colors;
use ratatui::{
    prelude::*,
    widgets::{Bar, BarChart, BarGroup, Block, Borders, Gauge, Paragraph, Row, Table},
};

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Returns display weights for the 8 scoring categories.
///
/// Order: (completeness, identifiers, licenses, vulnerabilities, dependencies,
///          integrity, provenance, lifecycle)
pub const fn get_profile_weights(
    profile: ScoringProfile,
) -> (f32, f32, f32, f32, f32, f32, f32, f32) {
    match profile {
        ScoringProfile::Minimal => (0.35, 0.20, 0.10, 0.05, 0.10, 0.05, 0.10, 0.05),
        ScoringProfile::Standard => (0.25, 0.20, 0.12, 0.08, 0.10, 0.08, 0.10, 0.07),
        ScoringProfile::Security => (0.12, 0.18, 0.05, 0.20, 0.10, 0.15, 0.10, 0.10),
        ScoringProfile::LicenseCompliance => (0.15, 0.12, 0.35, 0.05, 0.10, 0.05, 0.10, 0.08),
        ScoringProfile::Cra => (0.12, 0.18, 0.08, 0.15, 0.12, 0.12, 0.15, 0.08),
        ScoringProfile::BsiTr03183_2 => (0.10, 0.22, 0.08, 0.10, 0.12, 0.18, 0.12, 0.08),
        ScoringProfile::Comprehensive => (0.15, 0.13, 0.13, 0.10, 0.12, 0.12, 0.13, 0.12),
        ScoringProfile::Cbom => (0.15, 0.15, 0.22, 0.10, 0.13, 0.15, 0.08, 0.02),
        // AiReadiness uses its own scoring path; neutral weights here keep the
        // standard category bar chart from rendering misleading values.
        ScoringProfile::AiReadiness => (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    }
}

/// Per-profile `(label, score, weight)` rows for the category panels.
///
/// The CBOM engine substitutes crypto-specific scores into the 8 weight
/// slots (scorer.rs: completeness→CryptoCompl, identifiers→OIDs,
/// licenses→AlgoStrength, vulnerabilities→CryptoRefs, dependencies→
/// CryptoLifecycle, integrity→PQCReadiness, provenance/lifecycle→standard
/// Provenance/Licenses), so pairing the generic category labels with those
/// weights produced a panel whose weighted sum could not reproduce the
/// headline score. This returns the labels the engine's arithmetic actually
/// used — the same crypto category names the View app shows.
///
/// `AiReadiness` has its own check-based scoring path; its rows are the
/// per-check pass/fail results (score 100/0) with the real check weights.
pub fn profile_category_rows(report: &QualityReport) -> Vec<(String, f32, f32)> {
    let w = get_profile_weights(report.profile);
    match report.profile {
        ScoringProfile::Cbom => {
            let cm = &report.cryptography_metrics;
            let mut rows = vec![
                (
                    "Crypto Compl".to_string(),
                    cm.crypto_completeness_score(),
                    w.0,
                ),
                ("OIDs".to_string(), cm.crypto_identifier_score(), w.1),
                (
                    "Algo Strength".to_string(),
                    cm.algorithm_strength_score(),
                    w.2,
                ),
                ("Crypto Refs".to_string(), cm.crypto_dependency_score(), w.3),
                ("Crypto Life".to_string(), cm.crypto_lifecycle_score(), w.4),
            ];
            // `None` (no algorithms) means the engine reweighted PQC away —
            // omit the row, same as VulnDocs/Lifecycle below.
            if let Some(pqc) = cm.pqc_readiness_score() {
                rows.push(("PQC Readiness".to_string(), pqc, w.5));
            }
            rows.push(("Provenance".to_string(), report.provenance_score, w.6));
            rows.push(("Licenses".to_string(), report.license_score, w.7));
            rows
        }
        ScoringProfile::AiReadiness => report
            .ai_readiness_metrics
            .as_ref()
            .map(|m| {
                m.checks
                    .iter()
                    .map(|c| (format!("{}: {}", c.id, c.name), c.pass_rate_pct(), c.weight))
                    .collect()
            })
            .unwrap_or_default(),
        _ => {
            let mut rows = vec![
                ("Completeness".to_string(), report.completeness_score, w.0),
                ("Identifiers".to_string(), report.identifier_score, w.1),
                ("Licenses".to_string(), report.license_score, w.2),
                ("Dependencies".to_string(), report.dependency_score, w.4),
                ("Hashes".to_string(), report.integrity_score, w.5),
                ("Provenance".to_string(), report.provenance_score, w.6),
            ];
            if let Some(v) = report.vulnerability_score {
                rows.push(("VulnDocs".to_string(), v, w.3));
            }
            if let Some(l) = report.lifecycle_score {
                rows.push(("Lifecycle".to_string(), l, w.7));
            }
            rows
        }
    }
}

/// Map an engine-side quality category name to its display name.
///
/// The scoring engine's `CategoryDelta` names are serialized into JSON
/// reports and cannot be renamed, but on screen every surface must use one
/// name per category: the engine's "Integrity" is shown as "Hashes",
/// matching the chart's "Hash" bar and the checklist.
#[must_use]
pub fn category_display_name(engine_name: &str) -> &str {
    match engine_name {
        "Integrity" => "Hashes",
        other => other,
    }
}

/// Human display label for a scoring profile — never the Rust enum debug name
/// ("Cbom"/"AiReadiness") and never the CLI slug ("ai-readiness").
pub fn profile_display_label(profile: ScoringProfile) -> &'static str {
    match profile {
        ScoringProfile::Minimal => "Minimal",
        ScoringProfile::Standard => "Standard",
        ScoringProfile::Security => "Security",
        ScoringProfile::LicenseCompliance => "License Compliance",
        ScoringProfile::Cra => "CRA",
        ScoringProfile::BsiTr03183_2 => "BSI TR-03183-2",
        ScoringProfile::Comprehensive => "Comprehensive",
        ScoringProfile::Cbom => "CBOM",
        ScoringProfile::AiReadiness => "AI Readiness",
    }
}

pub fn explain_completeness_score(report: &QualityReport) -> String {
    let m = &report.completeness_metrics;
    if m.components_with_version >= 90.0 && m.components_with_purl >= 80.0 {
        "Good coverage".to_string()
    } else if m.components_with_version < 50.0 {
        "Missing versions".to_string()
    } else if m.components_with_purl < 50.0 {
        "Need more PURLs".to_string()
    } else {
        "Partial coverage".to_string()
    }
}

pub fn explain_identifier_score(report: &QualityReport) -> String {
    let m = &report.identifier_metrics;
    if m.invalid_purls > 0 || m.invalid_cpes > 0 {
        format!("{} invalid IDs", m.invalid_purls + m.invalid_cpes)
    } else if m.missing_all_identifiers > 0 {
        format!("{} missing IDs", m.missing_all_identifiers)
    } else {
        "All identified".to_string()
    }
}

pub fn explain_license_score(report: &QualityReport) -> String {
    let m = &report.license_metrics;
    if m.noassertion_count > 0 {
        format!("{} NOASSERTION", m.noassertion_count)
    } else if m.non_standard_licenses > 0 {
        format!("{} non-SPDX", m.non_standard_licenses)
    } else if m.with_declared > 0 {
        "Good coverage".to_string()
    } else {
        "No licenses".to_string()
    }
}

pub fn explain_vulnerability_score(report: &QualityReport) -> String {
    let m = &report.vulnerability_metrics;
    if m.total_vulnerabilities == 0 {
        "N/A (no vuln data)".to_string()
    } else if m.with_cvss == m.total_vulnerabilities {
        "All have CVSS".to_string()
    } else {
        format!("{} missing CVSS", m.total_vulnerabilities - m.with_cvss)
    }
}

pub fn explain_dependency_score(report: &QualityReport) -> String {
    let m = &report.dependency_metrics;
    if m.total_dependencies == 0 {
        "No deps defined".to_string()
    } else if m.cycle_count > 0 {
        format!("{} cycle(s)", m.cycle_count)
    } else if matches!(
        m.complexity_level,
        Some(ComplexityLevel::High | ComplexityLevel::VeryHigh)
    ) {
        format!(
            "Complexity: {}",
            m.complexity_level.as_ref().map_or("?", |l| l.label())
        )
    } else if m.orphan_components > 5 {
        format!("{} orphans", m.orphan_components)
    } else {
        "Good graph".to_string()
    }
}

pub fn explain_integrity_score(report: &QualityReport) -> String {
    let m = &report.hash_quality_metrics;
    if m.components_with_any_hash == 0 {
        "No hashes".to_string()
    } else if m.components_with_weak_only > 0 {
        format!("{} weak-only", m.components_with_weak_only)
    } else if m.components_with_strong_hash == m.components_with_any_hash {
        "All strong hashes".to_string()
    } else {
        "Partial coverage".to_string()
    }
}

pub fn explain_provenance_score(report: &QualityReport) -> String {
    // Freshness is display-only metadata and deliberately NOT part of the
    // provenance score, so the score explanation must not cite it — a
    // stale-but-complete document scores full provenance.
    let m = &report.provenance_metrics;
    if m.has_tool_creator && m.has_org_creator {
        "Good provenance".to_string()
    } else if !m.has_tool_creator {
        "No tool info".to_string()
    } else {
        "Partial provenance".to_string()
    }
}

pub fn explain_lifecycle_score(report: &QualityReport) -> String {
    match report.lifecycle_score {
        None => "N/A (no enrichment)".to_string(),
        Some(score) if score >= 90.0 => "Healthy lifecycle".to_string(),
        Some(_) => {
            let m = &report.lifecycle_metrics;
            if m.eol_components > 0 {
                format!("{} EOL", m.eol_components)
            } else if m.stale_components > 0 {
                format!("{} stale", m.stale_components)
            } else {
                "Some concerns".to_string()
            }
        }
    }
}

/// Build a styled TUI line for the complexity index + factor breakdown.
fn complexity_line(
    d: &DependencyMetrics,
    scheme: &crate::tui::theme::ColorScheme,
) -> Line<'static> {
    match (d.software_complexity_index, &d.complexity_level) {
        (Some(simplicity), Some(level)) => {
            let level_color = match level {
                ComplexityLevel::Low => scheme.success,
                ComplexityLevel::Moderate => scheme.primary,
                ComplexityLevel::High => scheme.warning,
                ComplexityLevel::VeryHigh => scheme.error,
            };
            let mut spans = vec![
                Span::styled("  Complexity: ", Style::default().fg(scheme.text_muted)),
                Span::styled(
                    format!("{simplicity:.0}"),
                    Style::default().fg(level_color).bold(),
                ),
                Span::styled("/100 ", Style::default().fg(scheme.text_muted)),
                Span::styled(
                    format!("({})", level.label()),
                    Style::default().fg(level_color),
                ),
            ];
            if let Some(ref f) = d.complexity_factors {
                spans.push(Span::styled("  ", Style::default()));
                spans.push(Span::styled(
                    format!(
                        "V:{:.2} D:{:.2} F:{:.2} C:{:.2} Fr:{:.2}",
                        f.dependency_volume,
                        f.normalized_depth,
                        f.fanout_concentration,
                        f.cycle_ratio,
                        f.fragmentation
                    ),
                    Style::default().fg(scheme.text_muted),
                ));
            }
            Line::from(spans)
        }
        _ => Line::from(vec![
            Span::styled("  Complexity: ", Style::default().fg(scheme.text_muted)),
            Span::styled("N/A", Style::default().fg(scheme.text_muted)),
        ]),
    }
}

pub fn generate_key_factors(report: &QualityReport) -> Vec<Line<'static>> {
    let scheme = colors();
    let mut lines = vec![];

    lines.push(Line::styled(
        " Positive Factors:",
        Style::default().fg(scheme.success).bold(),
    ));

    let m = &report.completeness_metrics;
    if m.components_with_version >= 80.0 {
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                format!(
                    "{:.0}% of components have versions",
                    m.components_with_version
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.identifier_metrics.valid_purls > 0 {
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                format!(
                    "{} valid PURL identifiers",
                    report.identifier_metrics.valid_purls
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.license_metrics.valid_spdx_expressions > 0 {
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                format!(
                    "{} SPDX-compliant licenses",
                    report.license_metrics.valid_spdx_expressions
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::styled(
        " Areas for Improvement:",
        Style::default().fg(scheme.warning).bold(),
    ));

    if m.components_with_version < 80.0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{:.0}% components missing versions",
                    100.0 - m.components_with_version
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.identifier_metrics.missing_all_identifiers > 0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{} components without any identifier",
                    report.identifier_metrics.missing_all_identifiers
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.license_metrics.noassertion_count > 0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{} licenses marked as NOASSERTION",
                    report.license_metrics.noassertion_count
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.hash_quality_metrics.components_with_strong_hash > 0 {
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                format!(
                    "{} components with strong hashes",
                    report.hash_quality_metrics.components_with_strong_hash
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.provenance_metrics.has_signature {
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled("SBOM is digitally signed", Style::default().fg(scheme.text)),
        ]));
    }

    if report.dependency_metrics.orphan_components > 3 {
        lines.push(Line::from(vec![
            Span::styled("   ! ", Style::default().fg(scheme.warning)),
            Span::styled(
                format!(
                    "{} orphan components (no dependency links)",
                    report.dependency_metrics.orphan_components
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.hash_quality_metrics.components_with_weak_only > 0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{} components with weak-only hashes (MD5/SHA-1)",
                    report.hash_quality_metrics.components_with_weak_only
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.lifecycle_metrics.eol_components > 0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{} end-of-life components",
                    report.lifecycle_metrics.eol_components
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    if report.dependency_metrics.cycle_count > 0 {
        lines.push(Line::from(vec![
            Span::styled("   - ", Style::default().fg(scheme.error)),
            Span::styled(
                format!(
                    "{} dependency cycle(s) detected",
                    report.dependency_metrics.cycle_count
                ),
                Style::default().fg(scheme.text),
            ),
        ]));
    }
    // Complexity insight
    match report.dependency_metrics.complexity_level {
        Some(ComplexityLevel::High) => {
            lines.push(Line::from(vec![
                Span::styled("   ! ", Style::default().fg(scheme.warning)),
                Span::styled(
                    format!(
                        "High dependency complexity (simplicity {:.0}/100)",
                        report
                            .dependency_metrics
                            .software_complexity_index
                            .unwrap_or(0.0)
                    ),
                    Style::default().fg(scheme.text),
                ),
            ]));
        }
        Some(ComplexityLevel::VeryHigh) => {
            lines.push(Line::from(vec![
                Span::styled("   - ", Style::default().fg(scheme.error)),
                Span::styled(
                    format!(
                        "Very high dependency complexity (simplicity {:.0}/100)",
                        report
                            .dependency_metrics
                            .software_complexity_index
                            .unwrap_or(0.0)
                    ),
                    Style::default().fg(scheme.text),
                ),
            ]));
        }
        _ => {}
    }

    lines
}

pub fn get_recommendation_reason(category: RecommendationCategory) -> String {
    match category {
        RecommendationCategory::Completeness => {
            "Complete data enables accurate vulnerability scanning and license compliance"
                .to_string()
        }
        RecommendationCategory::Identifiers => {
            "Package URLs (PURLs) enable precise matching in vulnerability databases".to_string()
        }
        RecommendationCategory::Licenses => {
            "Clear licensing is required for legal compliance and distribution".to_string()
        }
        RecommendationCategory::Vulnerabilities => {
            "CVSS scores help prioritize security remediation efforts".to_string()
        }
        RecommendationCategory::Dependencies => {
            "Dependency info reveals transitive risks and update impacts".to_string()
        }
        RecommendationCategory::Compliance => {
            "Meeting standards ensures SBOM is usable by tools and partners".to_string()
        }
        RecommendationCategory::Integrity => {
            "Strong hashes verify component integrity and detect tampering".to_string()
        }
        RecommendationCategory::Provenance => {
            "Provenance metadata traces SBOM origin and enables supply chain auditing".to_string()
        }
        RecommendationCategory::Lifecycle => {
            "Lifecycle awareness identifies end-of-life and outdated components".to_string()
        }
    }
}

pub fn grade_color_and_label(grade: QualityGrade) -> (Color, &'static str) {
    let scheme = colors();
    match grade {
        QualityGrade::A => (scheme.success, "Excellent"),
        QualityGrade::B => (scheme.primary, "Good"),
        QualityGrade::C => (scheme.warning, "Fair"),
        QualityGrade::D => (scheme.high, "Poor"),
        QualityGrade::F => (scheme.error, "Failing"),
    }
}

pub fn grade_color(grade: QualityGrade) -> Color {
    grade_color_and_label(grade).0
}

pub fn priority_style(priority: u8) -> Style {
    let scheme = colors();
    match priority {
        1 => Style::default().fg(scheme.error).bold(),
        2 => Style::default().fg(scheme.warning),
        3 => Style::default().fg(scheme.primary),
        _ => Style::default().fg(scheme.muted),
    }
}

/// Continuous RGB gradient bar color for better visual differentiation.
/// Score 0 → dark red, 50 → yellow, 100 → green.
///
/// The gradient is dark-theme-tuned; other themes (light, high-contrast, and
/// monochrome, which `NO_COLOR` forces) get the discrete theme-derived score
/// buckets so bars stay legible.
fn bar_grade_style(score: f32) -> Style {
    bar_grade_style_for(score, crate::tui::theme::current_theme_name())
}

fn bar_grade_style_for(score: f32, theme_name: &str) -> Style {
    if theme_name != "dark" {
        return score_style(score);
    }
    let t = score.clamp(0.0, 100.0) / 100.0;
    let (r, g, b) = if t < 0.5 {
        // 0..50: dark red (180,40,40) → yellow (220,180,0)
        let s = t / 0.5;
        (
            40.0_f32.mul_add(s, 180.0),
            140.0_f32.mul_add(s, 40.0),
            (-40.0_f32).mul_add(s, 40.0),
        )
    } else {
        // 50..100: yellow (220,180,0) → green (40,200,40)
        let s = (t - 0.5) / 0.5;
        (
            (-180.0_f32).mul_add(s, 220.0),
            20.0_f32.mul_add(s, 180.0),
            40.0_f32.mul_add(s, 0.0),
        )
    };
    Style::default().fg(Color::Rgb(r as u8, g as u8, b as u8))
}

pub fn score_color(score: f32) -> Color {
    let scheme = colors();
    if score >= 80.0 {
        scheme.success
    } else if score >= 50.0 {
        scheme.warning
    } else {
        scheme.error
    }
}

pub fn score_style(score: f32) -> Style {
    Style::default().fg(score_color(score))
}

// ---------------------------------------------------------------------------
// Rendering functions
// ---------------------------------------------------------------------------

pub fn render_quality_summary(
    frame: &mut Frame,
    area: Rect,
    report: &QualityReport,
    selected_rec: usize,
    checks_scroll: usize,
) {
    if report.profile == ScoringProfile::AiReadiness {
        render_ai_readiness_summary(frame, area, report, selected_rec, checks_scroll);
        return;
    }

    let scheme = colors();
    // Adaptive layout: cap bar chart height, give more space to recommendations
    let rec_count = report.recommendations.len().min(6);
    let rec_height = if rec_count == 0 {
        5_u16 // "No issues found" + border
    } else {
        (rec_count as u16) * 2 + 3 // 2 lines per item + title/border
    };
    // Cap chart height: enough for bars + labels + border, max 18
    let chart_height = 18_u16.min(area.height.saturating_sub(4 + 4 + rec_height).max(10));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),            // Compact header
            Constraint::Length(4),            // Insights panel (2 lines + border)
            Constraint::Length(chart_height), // Bar chart + checklist (capped)
            Constraint::Min(rec_height),      // Recommendations get remaining space
        ])
        .split(area);

    // --- Compact header ---
    render_compact_header(frame, chunks[0], report);

    // --- Insights panel ---
    render_insights_panel(frame, chunks[1], report);

    // Middle row: bar chart (left) + checklist (right)
    let mid_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(chunks[2]);

    // Bar chart with 8 category scores (CBOM-aware)
    // Use max(1) so even 0% bars have a stub for the text_value to render on
    let is_cbom = report.profile == ScoringProfile::Cbom;
    let bars: Vec<Bar> = if is_cbom {
        let cm = &report.cryptography_metrics;
        let labels = CryptographyMetrics::cbom_category_labels();
        // PQC is `None` (reweighted away) when no algorithms exist; render
        // an N/A bar exactly like VulnDocs/Lifecycle in the standard chart.
        let pqc = cm.pqc_readiness_score();
        let scores = [
            cm.crypto_completeness_score(),
            cm.crypto_identifier_score(),
            cm.algorithm_strength_score(),
            cm.crypto_dependency_score(),
            cm.crypto_lifecycle_score(),
            pqc.unwrap_or(0.0),
            report.provenance_score,
            report.license_score,
        ];
        let na_flags = [
            false,
            false,
            false,
            false,
            false,
            pqc.is_none(),
            false,
            false,
        ];
        labels
            .iter()
            .zip(scores.iter())
            .zip(na_flags.iter())
            .map(|((label, &score), &is_na)| {
                if is_na {
                    Bar::default()
                        .value(1)
                        .label(Line::styled(*label, Style::default().fg(scheme.muted)))
                        .style(Style::default().fg(scheme.muted))
                        .text_value("N/A".to_string())
                } else {
                    Bar::default()
                        .value((score.round() as u64).max(1))
                        .label(Line::from(*label))
                        .style(bar_grade_style(score))
                        .text_value(format!("{}", score.round() as u64))
                }
            })
            .collect()
    } else {
        let vuln_val = report.vulnerability_score.unwrap_or(0.0);
        let vuln_is_na = report.vulnerability_score.is_none();
        let lifecycle_val = report.lifecycle_score.unwrap_or(0.0);
        let lifecycle_is_na = report.lifecycle_score.is_none();
        let sbom_labels = ["Cmpl", "IDs", "Lic", "VDoc", "Deps", "Hash", "Prov", "Life"];
        let sbom_scores = [
            report.completeness_score,
            report.identifier_score,
            report.license_score,
            vuln_val,
            report.dependency_score,
            report.integrity_score,
            report.provenance_score,
            lifecycle_val,
        ];
        let na_flags = [
            false,
            false,
            false,
            vuln_is_na,
            false,
            false,
            false,
            lifecycle_is_na,
        ];
        sbom_labels
            .iter()
            .zip(sbom_scores.iter())
            .zip(na_flags.iter())
            .map(|((label, &score), &is_na)| {
                if is_na {
                    Bar::default()
                        .value(1)
                        .label(Line::styled(*label, Style::default().fg(scheme.muted)))
                        .style(Style::default().fg(scheme.muted))
                        .text_value("N/A".to_string())
                } else {
                    Bar::default()
                        .value((score.round() as u64).max(1))
                        .label(Line::from(*label))
                        .style(bar_grade_style(score))
                        .text_value(format!("{}", score.round() as u64))
                }
            })
            .collect()
    };

    let chart_title = if is_cbom {
        " CBOM Category Scores (passing: 70) "
    } else {
        " Category Scores (passing: 70) "
    };
    let bar_chart = BarChart::default()
        .block(
            Block::default()
                .title(chart_title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.muted)),
        )
        .bar_width(6)
        .bar_gap(1)
        .value_style(Style::default().fg(scheme.text).bold())
        .data(BarGroup::default().bars(&bars));
    frame.render_widget(bar_chart, mid_chunks[0]);

    if is_cbom {
        render_crypto_inventory(frame, mid_chunks[1], report);
    } else {
        render_completeness_checklist(frame, mid_chunks[1], report);
    }

    // Bottom row: full-width recommendations
    render_top_recommendations(frame, chunks[3], report, selected_rec);
}

/// Render the AI-readiness summary view (per-check pass/fail table, not the 8-category chart).
fn render_ai_readiness_summary(
    frame: &mut Frame,
    area: Rect,
    report: &QualityReport,
    selected_rec: usize,
    checks_scroll: usize,
) {
    let scheme = colors();
    let Some(metrics) = report.ai_readiness_metrics.as_ref() else {
        return;
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(5),
            Constraint::Min(10),
            Constraint::Min(8),
        ])
        .split(area);

    let score_label = if metrics.is_not_applicable() {
        "N/A".to_string()
    } else {
        format!("{:.0}/100", report.overall_score)
    };
    let grade_label = if metrics.is_not_applicable() {
        "Not applicable".to_string()
    } else {
        report.grade.letter().to_string()
    };
    let score_style = if metrics.is_not_applicable() {
        Style::default().fg(scheme.warning).bold()
    } else {
        Style::default().fg(grade_color(report.grade)).bold()
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled("Overall Score: ", Style::default().fg(scheme.text)),
        Span::styled(score_label, score_style),
        Span::styled(
            format!(" ({grade_label}) "),
            Style::default().fg(scheme.muted),
        ),
        Span::styled("| Profile: ", Style::default().fg(scheme.text)),
        Span::styled(
            profile_display_label(report.profile),
            Style::default().fg(scheme.primary),
        ),
    ]))
    .block(
        Block::default()
            .title(" AI Readiness Summary ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    );
    frame.render_widget(header, chunks[0]);

    let summary_lines = if metrics.is_not_applicable() {
        vec![
            Line::styled(
                " AI readiness not applicable for this SBOM",
                Style::default().fg(scheme.warning).bold(),
            ),
            Line::from(metrics.na_reason.clone().unwrap_or_default()),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled(" ML Components: ", Style::default().fg(scheme.text_muted)),
                Span::styled(
                    metrics.ml_component_count.to_string(),
                    Style::default().fg(scheme.primary).bold(),
                ),
                Span::styled(
                    "  |  Fully documented: ",
                    Style::default().fg(scheme.text_muted),
                ),
                Span::styled(
                    metrics.components_fully_documented.to_string(),
                    Style::default().fg(scheme.success).bold(),
                ),
            ]),
            Line::from(vec![Span::styled(
                " Checks passing for every ML component are shown below.",
                Style::default().fg(scheme.text_muted),
            )]),
        ]
    };
    let summary = Paragraph::new(summary_lines).block(
        Block::default()
            .title(" AI Readiness Overview ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    );
    frame.render_widget(summary, chunks[1]);

    let rows: Vec<Row> = metrics
        .checks
        .iter()
        .map(|check| {
            let status = if check.passed { "PASS" } else { "FAIL" };
            let status_style = if check.passed {
                Style::default().fg(scheme.success)
            } else {
                Style::default().fg(scheme.error)
            };
            Row::new(vec![
                check.id.clone(),
                check.name.clone(),
                format!("{:.0}%", check.weight * 100.0),
                status.to_string(),
            ])
            .style(status_style)
        })
        .collect();
    let checks = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(28),
            Constraint::Length(8),
            Constraint::Length(8),
        ],
    )
    .block(
        Block::default()
            .title(" AI Readiness Checks ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.accent)),
    )
    .header(
        Row::new(vec!["Check", "Description", "Weight", "Status"])
            .style(Style::default().fg(scheme.accent).bold())
            .bottom_margin(1),
    );
    let n_checks = metrics.checks.len();
    let offset = checks_scroll.min(n_checks.saturating_sub(1));
    let mut table_state = ratatui::widgets::TableState::default().with_offset(offset);
    frame.render_stateful_widget(checks, chunks[2], &mut table_state);
    // Visible rows: inner height minus borders, header and its bottom margin.
    let visible = chunks[2].height.saturating_sub(2 + 2) as usize;
    if n_checks > visible {
        crate::tui::widgets::render_scrollbar(
            frame,
            chunks[2].inner(ratatui::layout::Margin {
                vertical: 1,
                horizontal: 0,
            }),
            n_checks,
            offset,
        );
    }

    // One shared offset scrolls both panes (coarse by design: the footer
    // advertises a single up/down pair for the whole tab), each clamped to
    // its own list so the shorter pane never scrolls into blank space.
    render_quality_recommendations(
        frame,
        chunks[3],
        report,
        selected_rec,
        checks_scroll.min(report.recommendations.len().saturating_sub(1)),
    );
}

/// Render a compact 4-line header with grade, inline bar, score, profile, and strongest/weakest.
fn render_compact_header(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let score = report.overall_score.round() as u16;
    let (gauge_color, grade_label) = grade_color_and_label(report.grade);

    // Build inline gauge bar using block characters
    // Use area width minus borders and padding for bar width
    let bar_max = 20usize;
    let filled = ((f32::from(score.min(100)) / 100.0) * bar_max as f32).round() as usize;
    let empty = bar_max.saturating_sub(filled);
    let bar_str: String = "\u{2588}".repeat(filled) + &"\u{2591}".repeat(empty);

    // Identify strongest and weakest across all 8 categories
    let is_cbom = report.profile == ScoringProfile::Cbom;
    let scores: Vec<(&str, f32)> = if is_cbom {
        let cm = &report.cryptography_metrics;
        let mut s = vec![
            ("Crypto Compl", cm.crypto_completeness_score()),
            ("OIDs", cm.crypto_identifier_score()),
            ("Algo Strength", cm.algorithm_strength_score()),
            ("Crypto Refs", cm.crypto_dependency_score()),
            ("Crypto Life", cm.crypto_lifecycle_score()),
        ];
        // `None` (no algorithms) is excluded from Best/Focus, matching the
        // Vuln Docs / Lifecycle treatment below.
        if let Some(pqc) = cm.pqc_readiness_score() {
            s.push(("PQC Readiness", pqc));
        }
        s.push(("Provenance", report.provenance_score));
        s.push(("Licenses", report.license_score));
        s
    } else {
        // Names must agree with the chart's short labels below ("Hash") and
        // the checklist's "Hashes": one category, one name — a header saying
        // "Focus: Integrity (0%)" over a bar labeled "Hash" reads as two
        // different metrics.
        let mut s = vec![
            ("Completeness", report.completeness_score),
            ("Identifiers", report.identifier_score),
            ("Licenses", report.license_score),
            ("Dependencies", report.dependency_score),
            ("Hashes", report.integrity_score),
            ("Provenance", report.provenance_score),
        ];
        if let Some(vs) = report.vulnerability_score {
            s.push(("Vuln Docs", vs));
        }
        if let Some(lc) = report.lifecycle_score {
            s.push(("Lifecycle", lc));
        }
        s
    };
    let strongest = scores
        .iter()
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .unwrap_or(&scores[0]);
    let weakest = scores
        .iter()
        .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .unwrap_or(&scores[0]);

    // Line 1: grade + label + bar + score + profile
    let line1 = Line::from(vec![
        Span::styled(
            format!(" {} ", report.grade.letter()),
            Style::default().fg(gauge_color).bold(),
        ),
        Span::styled(format!("{grade_label} "), Style::default().fg(scheme.text)),
        Span::styled(bar_str, Style::default().fg(gauge_color)),
        Span::styled(
            format!(" {score}/100"),
            Style::default().fg(scheme.text).bold(),
        ),
        Span::styled("  Profile: ", Style::default().fg(scheme.muted)),
        Span::styled(
            profile_display_label(report.profile),
            Style::default().fg(scheme.primary),
        ),
        Span::styled(
            format!("  Engine v{SCORING_ENGINE_VERSION}"),
            Style::default().fg(scheme.muted),
        ),
    ]);

    // Line 2: strongest + weakest
    let mut line2_spans = vec![
        Span::styled(" Best: ", Style::default().fg(scheme.success)),
        Span::styled(
            format!("{} ({:.0}%)", strongest.0, strongest.1),
            Style::default().fg(scheme.text),
        ),
    ];
    if weakest.1 < 70.0 {
        line2_spans.push(Span::styled(
            "  Focus: ",
            Style::default().fg(scheme.warning),
        ));
        line2_spans.push(Span::styled(
            format!("{} ({:.0}%)", weakest.0, weakest.1),
            Style::default().fg(scheme.text),
        ));
    }
    let line2 = Line::from(line2_spans);

    let header_title = if is_cbom {
        " CBOM Quality Score "
    } else {
        " SBOM Quality Score "
    };
    let widget = Paragraph::new(vec![line1, line2]).block(
        Block::default()
            .title(header_title)
            .title_style(Style::default().bold().fg(scheme.text))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(gauge_color)),
    );
    frame.render_widget(widget, area);
}

/// Render a 2-line insights panel with component stats, ecosystems, age, and risk flags.
fn render_insights_panel(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let cm = &report.completeness_metrics;
    let id = &report.identifier_metrics;
    let dep = &report.dependency_metrics;
    let prov = &report.provenance_metrics;
    let lm = &report.license_metrics;
    let lc = &report.lifecycle_metrics;
    let hq = &report.hash_quality_metrics;

    // --- Line 1: component count, ecosystems, SBOM age, complexity ---
    let mut line1 = vec![Span::styled(
        format!(
            " {}",
            crate::tui::shared::text::count_noun(cm.total_components, "component")
        ),
        Style::default().fg(scheme.text).bold(),
    )];

    // Ecosystem badges (top 4)
    if !id.ecosystems.is_empty() {
        line1.push(Span::styled("  ", Style::default()));
        for (i, eco) in id.ecosystems.iter().take(4).enumerate() {
            if i > 0 {
                line1.push(Span::styled(" ", Style::default()));
            }
            line1.push(Span::styled(
                eco.to_string(),
                Style::default().fg(scheme.primary),
            ));
        }
        if id.ecosystems.len() > 4 {
            line1.push(Span::styled(
                format!(" +{}", id.ecosystems.len() - 4),
                Style::default().fg(scheme.muted),
            ));
        }
    }

    line1.push(Span::styled(
        "  \u{2502}  ",
        Style::default().fg(scheme.border),
    ));

    // SBOM age
    let age_color = if prov.is_fresh {
        scheme.success
    } else {
        scheme.warning
    };
    line1.push(Span::styled("Age: ", Style::default().fg(scheme.muted)));
    let age_text = if prov.timestamp_known {
        format!("{}d", prov.timestamp_age_days)
    } else {
        "unknown".to_string()
    };
    line1.push(Span::styled(age_text, Style::default().fg(age_color)));

    // Complexity level
    if let Some(ref level) = dep.complexity_level {
        line1.push(Span::styled(
            "  \u{2502}  ",
            Style::default().fg(scheme.border),
        ));
        let (label, color) = match level {
            ComplexityLevel::Low => ("Low", scheme.success),
            ComplexityLevel::Moderate => ("Moderate", scheme.info),
            ComplexityLevel::High => ("High", scheme.warning),
            ComplexityLevel::VeryHigh => ("Very High", scheme.error),
        };
        line1.push(Span::styled(
            "Complexity: ",
            Style::default().fg(scheme.muted),
        ));
        line1.push(Span::styled(label, Style::default().fg(color)));
    }

    // --- Line 2: risk flags (conditional, only non-zero) ---
    let mut flags: Vec<(String, Color)> = Vec::new();

    if lc.eol_components > 0 {
        flags.push((format!("{} EOL", lc.eol_components), scheme.error));
    }
    if lc.deprecated_components > 0 {
        flags.push((
            format!("{} deprecated", lc.deprecated_components),
            scheme.warning,
        ));
    }
    if id.missing_all_identifiers > 0 {
        flags.push((
            format!("{} no-ID", id.missing_all_identifiers),
            scheme.warning,
        ));
    }
    if !lm.copyleft_license_ids.is_empty() {
        flags.push((
            format!("{} copyleft", lm.copyleft_license_ids.len()),
            scheme.warning,
        ));
    }
    if lm.noassertion_count > 0 {
        flags.push((format!("{} NOASSERTION", lm.noassertion_count), scheme.high));
    }
    if dep.cycle_count > 0 {
        flags.push((format!("{} cycles", dep.cycle_count), scheme.error));
    }
    if dep.orphan_components > 0 {
        flags.push((
            crate::tui::shared::text::count_noun(dep.orphan_components, "orphan"),
            scheme.muted,
        ));
    }

    let mut line2: Vec<Span> = Vec::new();
    if flags.is_empty() {
        line2.push(Span::styled(
            " \u{2713} No risk signals detected",
            Style::default().fg(scheme.success),
        ));
    } else {
        line2.push(Span::styled(
            " \u{26a0} ",
            Style::default().fg(scheme.warning),
        ));
        for (i, (label, color)) in flags.iter().enumerate() {
            if i > 0 {
                line2.push(Span::styled("  ", Style::default()));
            }
            line2.push(Span::styled(label, Style::default().fg(*color)));
        }
    }

    // Hash strength summary after separator
    let total_with_hash = hq.components_with_any_hash;
    if total_with_hash > 0 || cm.total_components > 0 {
        line2.push(Span::styled(
            "  \u{2502}  ",
            Style::default().fg(scheme.border),
        ));
        let strong_pct = if cm.total_components > 0 {
            (hq.components_with_strong_hash as f32 / cm.total_components as f32) * 100.0
        } else {
            0.0
        };
        let weak_pct = if cm.total_components > 0 {
            (hq.components_with_weak_only as f32 / cm.total_components as f32) * 100.0
        } else {
            0.0
        };
        let hash_color = if strong_pct >= 80.0 {
            scheme.success
        } else if strong_pct >= 50.0 {
            scheme.warning
        } else {
            scheme.error
        };
        line2.push(Span::styled("Hashes: ", Style::default().fg(scheme.muted)));
        line2.push(Span::styled(
            format!("{strong_pct:.0}% strong"),
            Style::default().fg(hash_color),
        ));
        if hq.components_with_weak_only > 0 {
            line2.push(Span::styled(
                format!(" {weak_pct:.0}% weak-only"),
                Style::default().fg(scheme.warning),
            ));
        }
    }

    let widget = Paragraph::new(vec![Line::from(line1), Line::from(line2)]).block(
        Block::default()
            .title(" Insights ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.info)),
    );
    frame.render_widget(widget, area);
}

/// Render a crypto asset inventory panel for CBOM mode.
fn render_crypto_inventory(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let cm = &report.cryptography_metrics;

    let mut lines = vec![];

    // Asset counts
    lines.push(Line::from(vec![
        Span::styled("  Algorithms:    ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!("{}", cm.algorithms_count),
            Style::default().fg(scheme.text).bold(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  Certificates:  ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!("{}", cm.certificates_count),
            Style::default().fg(scheme.text).bold(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  Keys:          ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!("{}", cm.keys_count),
            Style::default().fg(scheme.text).bold(),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled("  Protocols:     ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!("{}", cm.protocols_count),
            Style::default().fg(scheme.text).bold(),
        ),
    ]));
    lines.push(Line::from(""));

    // PQC readiness percentage
    let pqc_pct = cm.quantum_readiness_pct();
    let pqc_color = if pqc_pct >= 80.0 {
        scheme.success
    } else if pqc_pct >= 40.0 {
        scheme.warning
    } else {
        scheme.error
    };
    lines.push(Line::from(vec![
        Span::styled("  PQC Ready:     ", Style::default().fg(scheme.text_muted)),
        Span::styled(
            format!("{pqc_pct:.0}%"),
            Style::default().fg(pqc_color).bold(),
        ),
    ]));

    // Warnings
    if cm.weak_algorithm_count > 0 {
        lines.push(Line::from(vec![
            Span::styled("  \u{26a0} ", Style::default().fg(scheme.warning)),
            Span::styled(
                format!("{} weak algorithm(s)", cm.weak_algorithm_count),
                Style::default().fg(scheme.warning),
            ),
        ]));
    }
    if cm.expired_certificates > 0 {
        lines.push(Line::from(vec![
            Span::styled("  \u{26a0} ", Style::default().fg(scheme.error)),
            Span::styled(
                format!("{} expired cert(s)", cm.expired_certificates),
                Style::default().fg(scheme.error),
            ),
        ]));
    }
    if cm.compromised_keys > 0 {
        lines.push(Line::from(vec![
            Span::styled("  \u{26a0} ", Style::default().fg(scheme.error)),
            Span::styled(
                format!("{} compromised key(s)", cm.compromised_keys),
                Style::default().fg(scheme.error),
            ),
        ]));
    }

    let widget = Paragraph::new(lines).block(
        Block::default()
            .title(" Crypto Inventory ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.accent)),
    );
    frame.render_widget(widget, area);
}

fn render_completeness_checklist(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let m = &report.completeness_metrics;

    let check = |val: bool| -> Span<'static> {
        if val {
            Span::styled("  \u{2713} ", Style::default().fg(scheme.success))
        } else {
            Span::styled("  \u{2717} ", Style::default().fg(scheme.error))
        }
    };

    // Use available panel width for coverage bars (minus label, pct, borders, padding)
    let bar_width = (area.width as usize).saturating_sub(22).clamp(8, 30);

    let pct_bar = |label: &str, pct: f32, width: usize| -> Line<'static> {
        let filled = if pct > 0.0 {
            ((pct / 100.0) * width as f32).round().max(1.0) as usize
        } else {
            0
        };
        let empty = width.saturating_sub(filled);
        let bar: String = "\u{2588}".repeat(filled) + &"\u{2591}".repeat(empty);
        Line::from(vec![
            Span::styled(format!("  {label:<10}"), Style::default().fg(scheme.muted)),
            Span::styled(format!("{pct:>3.0}%  "), score_style(pct)),
            Span::styled(bar, score_style(pct)),
        ])
    };

    let mut lines = vec![Line::from(vec![
        check(m.has_creator_info),
        Span::styled("Creator info", Style::default().fg(scheme.text)),
        check(m.has_serial_number),
        Span::styled("Serial number", Style::default().fg(scheme.text)),
    ])];
    lines.push(Line::from(vec![
        check(m.has_timestamp),
        Span::styled("Timestamp", Style::default().fg(scheme.text)),
    ]));
    lines.push(Line::from(""));

    // Component field coverage bars (adaptive width)
    lines.push(pct_bar("Versions", m.components_with_version, bar_width));
    lines.push(pct_bar("PURLs", m.components_with_purl, bar_width));
    lines.push(pct_bar("Licenses", m.components_with_licenses, bar_width));
    lines.push(pct_bar("Suppliers", m.components_with_supplier, bar_width));
    lines.push(pct_bar("Hashes", m.components_with_hashes, bar_width));

    let widget = Paragraph::new(lines).block(
        Block::default()
            .title(" SBOM Checklist ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.accent)),
    );
    frame.render_widget(widget, area);
}

fn render_top_recommendations(
    frame: &mut Frame,
    area: Rect,
    report: &QualityReport,
    selected_rec: usize,
) {
    let scheme = colors();
    let mut lines: Vec<Line> = vec![];

    if report.recommendations.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "  No issues found",
            Style::default().fg(scheme.success).bold(),
        ));
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  \u{2713} ", Style::default().fg(scheme.success)),
            Span::styled(
                "SBOM meets all quality checks",
                Style::default().fg(scheme.text),
            ),
        ]));
    } else {
        for (i, rec) in report.recommendations.iter().take(6).enumerate() {
            let is_selected = i == selected_rec;
            let prefix = if is_selected { "> " } else { "  " };
            let sel_bg = if is_selected {
                scheme.selection
            } else {
                Color::Reset
            };
            let msg_style = if is_selected {
                Style::default().fg(scheme.text).bold().bg(sel_bg)
            } else {
                Style::default().fg(scheme.text)
            };

            lines.push(Line::from(vec![
                Span::styled(prefix, Style::default().fg(scheme.primary).bg(sel_bg)),
                Span::styled(
                    format!("[P{}] ", rec.priority),
                    priority_style(rec.priority).bg(sel_bg),
                ),
                Span::styled(
                    format!("[{}] ", rec.category.name()),
                    Style::default().fg(scheme.info).bg(sel_bg),
                ),
                Span::styled(&rec.message, msg_style),
            ]));
            // Color-code the +pts value based on impact magnitude
            let pts_color = if rec.impact >= 5.0 {
                scheme.success
            } else if rec.impact >= 2.0 {
                scheme.warning
            } else {
                scheme.muted
            };
            lines.push(Line::from(vec![
                Span::raw("       "),
                Span::styled(
                    // A zero count means the gap is document-wide (e.g. a
                    // missing top-level field), not "affects nothing".
                    if rec.affected_count == 0 {
                        "document-level".to_string()
                    } else {
                        format!("{} affected", rec.affected_count)
                    },
                    Style::default().fg(scheme.muted),
                ),
                Span::styled("  |  ", Style::default().fg(scheme.border)),
                Span::styled(
                    format!("+{:.1}pts", rec.impact),
                    Style::default().fg(pts_color),
                ),
            ]));
        }
    }

    let title = if report.recommendations.is_empty() {
        " Top Recommendations (0) ".to_string()
    } else {
        format!(
            " Top Recommendations ({}) [\u{2191}\u{2193} select, Enter\u{2192}detail] ",
            report.recommendations.len()
        )
    };

    let widget = Paragraph::new(lines).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.warning)),
    );
    frame.render_widget(widget, area);
}

pub fn render_score_gauge(frame: &mut Frame, area: Rect, report: &QualityReport, title: &str) {
    let scheme = colors();
    let score = report.overall_score.round() as u16;
    let (gauge_color, grade_label) = grade_color_and_label(report.grade);

    let gauge = Gauge::default()
        .block(
            Block::default()
                .title(format!(" {title} "))
                .title_style(Style::default().bold().fg(scheme.text))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(gauge_color)),
        )
        .gauge_style(Style::default().fg(gauge_color).bg(scheme.muted))
        .percent(score.min(100))
        .label(format!("{score}/100 - {grade_label}"));
    frame.render_widget(gauge, area);
}

pub fn render_score_breakdown(frame: &mut Frame, area: Rect, report: &QualityReport) {
    if report.profile == ScoringProfile::AiReadiness {
        render_ai_readiness_breakdown(frame, area, report);
        return;
    }

    let scheme = colors();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(15), // 8 category rows + header + margin
            Constraint::Min(8),
        ])
        .split(area);

    // Header with overall score
    let (_, grade_label) = grade_color_and_label(report.grade);
    let header = Paragraph::new(Line::from(vec![
        Span::styled("Overall Score: ", Style::default().fg(scheme.text)),
        Span::styled(
            format!("{:.0}/100", report.overall_score),
            Style::default().fg(grade_color(report.grade)).bold(),
        ),
        Span::styled(
            format!(" ({grade_label}) "),
            Style::default().fg(scheme.muted),
        ),
        Span::styled("| Profile: ", Style::default().fg(scheme.text)),
        Span::styled(
            profile_display_label(report.profile),
            Style::default().fg(scheme.primary),
        ),
    ]))
    .block(
        Block::default()
            .title(" Score Calculation ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    );
    frame.render_widget(header, chunks[0]);

    // Weighted breakdown table (8 categories)
    let weights = get_profile_weights(report.profile);
    let vuln_val = report.vulnerability_score.unwrap_or(0.0);
    let lifecycle_val = report.lifecycle_score.unwrap_or(0.0);
    let rows = vec![
        create_breakdown_row(
            "Completeness",
            report.completeness_score,
            weights.0,
            &explain_completeness_score(report),
        ),
        create_breakdown_row(
            "Identifiers",
            report.identifier_score,
            weights.1,
            &explain_identifier_score(report),
        ),
        create_breakdown_row(
            "Licenses",
            report.license_score,
            weights.2,
            &explain_license_score(report),
        ),
        create_breakdown_row(
            "Vuln Docs",
            vuln_val,
            if report.vulnerability_score.is_some() {
                weights.3
            } else {
                0.0
            },
            &explain_vulnerability_score(report),
        ),
        create_breakdown_row(
            "Dependencies",
            report.dependency_score,
            weights.4,
            &explain_dependency_score(report),
        ),
        create_breakdown_row(
            "Integrity",
            report.integrity_score,
            weights.5,
            &explain_integrity_score(report),
        ),
        create_breakdown_row(
            "Provenance",
            report.provenance_score,
            weights.6,
            &explain_provenance_score(report),
        ),
        create_breakdown_row(
            "Lifecycle",
            lifecycle_val,
            if report.lifecycle_score.is_some() {
                weights.7
            } else {
                0.0
            },
            &explain_lifecycle_score(report),
        ),
    ];

    let widths = [
        Constraint::Length(15),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(12),
        Constraint::Min(25),
    ];

    let table = Table::new(rows, widths)
        .block(
            Block::default()
                .title(" Weighted Category Contributions ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.accent)),
        )
        .header(
            Row::new(vec![
                "Category",
                "Score",
                "Weight",
                "Contrib.",
                "Explanation",
            ])
            .style(Style::default().fg(scheme.accent).bold())
            .bottom_margin(1),
        );
    frame.render_widget(table, chunks[1]);

    // Key factors
    let factors = generate_key_factors(report);
    let factors_widget = Paragraph::new(factors).block(
        Block::default()
            .title(" Key Score Factors ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.success)),
    );
    frame.render_widget(factors_widget, chunks[2]);
}

fn render_ai_readiness_breakdown(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let Some(metrics) = report.ai_readiness_metrics.as_ref() else {
        return;
    };

    let rows: Vec<Row> = metrics
        .checks
        .iter()
        .map(|check| {
            let contribution = check.pass_rate_pct() * check.weight;
            Row::new(vec![
                check.id.clone(),
                check.name.clone(),
                format!("{:.0}%", check.weight * 100.0),
                if check.passed { "PASS" } else { "FAIL" }.to_string(),
                format!("+{contribution:.1}pts"),
                check.detail.clone().unwrap_or_default(),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(24),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(12),
            Constraint::Min(30),
        ],
    )
    .block(
        Block::default()
            .title(" AI Readiness Breakdown ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    )
    .header(
        Row::new(vec![
            "Check",
            "Description",
            "Weight",
            "Status",
            "Contrib.",
            "Detail",
        ])
        .style(Style::default().fg(scheme.accent).bold())
        .bottom_margin(1),
    );
    frame.render_widget(table, area);
}

fn create_breakdown_row(name: &str, score: f32, weight: f32, explanation: &str) -> Row<'static> {
    let contribution = score * weight;
    let sc = score_color(score);

    Row::new(vec![
        name.to_string(),
        format!("{:.0}%", score),
        format!("{:.0}%", weight * 100.0),
        format!("+{:.1}pts", contribution),
        explanation.to_string(),
    ])
    .style(Style::default().fg(sc))
}

pub fn render_quality_metrics(frame: &mut Frame, area: Rect, report: &QualityReport) {
    if report.profile == ScoringProfile::AiReadiness {
        render_ai_readiness_metrics(frame, area, report);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Min(6),
        ])
        .split(area);

    render_completeness_details(frame, chunks[0], report);
    render_id_license_details(frame, chunks[1], report);
    render_integrity_provenance_details(frame, chunks[2], report);
    render_dependency_details(frame, chunks[3], report);
}

fn render_ai_readiness_metrics(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let Some(metrics) = report.ai_readiness_metrics.as_ref() else {
        return;
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("ML components: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                metrics.ml_component_count.to_string(),
                Style::default().fg(scheme.primary),
            ),
        ]),
        Line::from(vec![
            Span::styled("Fully documented: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                metrics.components_fully_documented.to_string(),
                Style::default().fg(scheme.success),
            ),
        ]),
        Line::from(""),
    ];

    if metrics.is_not_applicable() {
        lines.push(Line::styled(
            metrics.na_reason.clone().unwrap_or_default(),
            Style::default().fg(scheme.warning),
        ));
    } else {
        for check in &metrics.checks {
            let status_style = if check.passed {
                Style::default().fg(scheme.success)
            } else {
                Style::default().fg(scheme.error)
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", check.id), Style::default().fg(scheme.accent)),
                Span::styled(if check.passed { "PASS" } else { "FAIL" }, status_style),
                Span::styled(
                    format!(" {:.0}% {}", check.weight * 100.0, check.name),
                    Style::default().fg(scheme.text),
                ),
            ]));
            if let Some(detail) = &check.detail {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(detail.clone(), Style::default().fg(scheme.text_muted)),
                ]));
            }
        }
    }

    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .title(" AI Readiness Metrics ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    );
    frame.render_widget(paragraph, area);
}

pub fn render_completeness_details(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let m = &report.completeness_metrics;
    let total = m.total_components;

    let lines = vec![
        Line::from(vec![Span::styled(
            "Component Field Coverage:",
            Style::default().fg(scheme.primary).bold(),
        )]),
        Line::from(vec![
            Span::styled("  Versions:    ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{:.0}%", m.components_with_version),
                score_style(m.components_with_version),
            ),
            Span::styled(
                format!(
                    " ({} of {} components)",
                    (m.components_with_version / 100.0 * total as f32) as usize,
                    total
                ),
                Style::default().fg(scheme.text_muted),
            ),
        ]),
        Line::from(vec![
            Span::styled("  PURLs:       ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{:.0}%", m.components_with_purl),
                score_style(m.components_with_purl),
            ),
            Span::styled(
                " - Package URLs enable precise identification",
                Style::default().fg(scheme.text_muted),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Suppliers:   ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{:.0}%", m.components_with_supplier),
                score_style(m.components_with_supplier),
            ),
            Span::styled(
                " - Required for supply chain transparency",
                Style::default().fg(scheme.text_muted),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Hashes:      ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{:.0}%", m.components_with_hashes),
                score_style(m.components_with_hashes),
            ),
            Span::styled(
                " - Enables integrity verification",
                Style::default().fg(scheme.text_muted),
            ),
        ]),
    ];

    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .title(" Completeness Analysis ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.primary)),
    );
    frame.render_widget(paragraph, area);
}

pub fn render_id_license_details(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let id_m = &report.identifier_metrics;
    let lic_m = &report.license_metrics;

    let h_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Identifiers
    let id_lines = vec![
        Line::from(vec![
            Span::styled("Valid PURLs: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", id_m.valid_purls),
                Style::default().fg(scheme.success),
            ),
        ]),
        Line::from(vec![
            Span::styled("Invalid PURLs: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", id_m.invalid_purls),
                if id_m.invalid_purls > 0 {
                    Style::default().fg(scheme.error)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Valid CPEs: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", id_m.valid_cpes),
                Style::default().fg(scheme.primary),
            ),
        ]),
        Line::from(vec![
            Span::styled("Missing IDs: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", id_m.missing_all_identifiers),
                if id_m.missing_all_identifiers > 0 {
                    Style::default().fg(scheme.warning)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
            Span::styled(" components", Style::default().fg(scheme.text_muted)),
        ]),
    ];
    let id_widget = Paragraph::new(id_lines).block(
        Block::default()
            .title(" Identifiers ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.info)),
    );
    frame.render_widget(id_widget, h_chunks[0]);

    // Licenses
    let lic_lines = vec![
        Line::from(vec![
            Span::styled("Declared: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", lic_m.with_declared),
                Style::default().fg(scheme.success),
            ),
            Span::styled(" components", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            Span::styled("SPDX Valid: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", lic_m.valid_spdx_expressions),
                Style::default().fg(scheme.success),
            ),
        ]),
        Line::from(vec![
            Span::styled("NOASSERTION: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", lic_m.noassertion_count),
                if lic_m.noassertion_count > 0 {
                    Style::default().fg(scheme.warning)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
            Span::styled(
                " - Indicates missing data",
                Style::default().fg(scheme.text_muted),
            ),
        ]),
        Line::from(vec![
            Span::styled("Non-standard: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", lic_m.non_standard_licenses),
                if lic_m.non_standard_licenses > 0 {
                    Style::default().fg(scheme.warning)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
        ]),
    ];
    let lic_widget = Paragraph::new(lic_lines).block(
        Block::default()
            .title(" Licenses ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.error)),
    );
    frame.render_widget(lic_widget, h_chunks[1]);
}

fn render_integrity_provenance_details(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let h = &report.hash_quality_metrics;
    let p = &report.provenance_metrics;

    let h_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    // Integrity / Hash details
    let hash_lines = vec![
        Line::from(vec![
            Span::styled("Any hash:    ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", h.components_with_any_hash),
                Style::default().fg(scheme.success),
            ),
            Span::styled(" components", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            Span::styled("Strong hash: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", h.components_with_strong_hash),
                Style::default().fg(scheme.success),
            ),
            Span::styled(" (SHA-256+, BLAKE)", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            Span::styled("Weak only:   ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", h.components_with_weak_only),
                if h.components_with_weak_only > 0 {
                    Style::default().fg(scheme.warning)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
            Span::styled(" (MD5/SHA-1 only)", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            Span::styled("Signature:   ", Style::default().fg(scheme.text_muted)),
            if p.has_signature {
                Span::styled("\u{2713} Present", Style::default().fg(scheme.success))
            } else {
                Span::styled("\u{2717} None", Style::default().fg(scheme.muted))
            },
        ]),
    ];
    let hash_widget = Paragraph::new(hash_lines).block(
        Block::default()
            .title(" Integrity ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.accent)),
    );
    frame.render_widget(hash_widget, h_chunks[0]);

    // Provenance details
    let check = |val: bool| -> Span<'static> {
        if val {
            Span::styled("\u{2713} ", Style::default().fg(scheme.success))
        } else {
            Span::styled("\u{2717} ", Style::default().fg(scheme.error))
        }
    };

    let prov_lines = vec![
        Line::from(vec![
            check(p.has_tool_creator),
            Span::styled("Tool creator", Style::default().fg(scheme.text_muted)),
            Span::styled("  ", Style::default()),
            check(p.has_org_creator),
            Span::styled("Org creator", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            check(p.is_fresh),
            Span::styled(
                if p.timestamp_known {
                    format!("Fresh ({} days old)", p.timestamp_age_days)
                } else {
                    "Fresh (no timestamp)".to_string()
                },
                Style::default().fg(scheme.text_muted),
            ),
        ]),
        Line::from(vec![
            check(p.has_primary_component),
            Span::styled("Primary component", Style::default().fg(scheme.text_muted)),
        ]),
        Line::from(vec![
            Span::styled("Completeness: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", p.completeness_declaration),
                Style::default().fg(scheme.text),
            ),
        ]),
    ];
    let prov_widget = Paragraph::new(prov_lines).block(
        Block::default()
            .title(" Provenance ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.info)),
    );
    frame.render_widget(prov_widget, h_chunks[1]);
}

pub fn render_dependency_details(frame: &mut Frame, area: Rect, report: &QualityReport) {
    let scheme = colors();
    let d = &report.dependency_metrics;
    let v = &report.vulnerability_metrics;

    let depth_str = d
        .max_depth
        .map_or("N/A".to_string(), |depth| format!("{depth}"));
    let cycle_style = if d.cycle_count > 0 {
        Style::default().fg(scheme.error)
    } else {
        Style::default().fg(scheme.success)
    };

    let lines = vec![
        Line::from(vec![Span::styled(
            "Dependency Graph:",
            Style::default().fg(scheme.primary).bold(),
        )]),
        Line::from(vec![
            Span::styled("  Edges: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", d.total_dependencies),
                Style::default().fg(scheme.text),
            ),
            Span::styled("  Roots: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", d.root_components),
                Style::default().fg(scheme.text),
            ),
            Span::styled("  Max depth: ", Style::default().fg(scheme.text_muted)),
            Span::styled(&depth_str, Style::default().fg(scheme.text)),
            Span::styled("  Islands: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", d.island_count),
                Style::default().fg(scheme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Orphans: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", d.orphan_components),
                if d.orphan_components > 5 {
                    Style::default().fg(scheme.warning)
                } else {
                    Style::default().fg(scheme.success)
                },
            ),
            Span::styled("  Cycles: ", Style::default().fg(scheme.text_muted)),
            Span::styled(format!("{}", d.cycle_count), cycle_style),
        ]),
        // Software complexity index
        complexity_line(d, &scheme),
        Line::from(""),
        Line::from(vec![Span::styled(
            "Vulnerability Data:",
            Style::default().fg(scheme.error).bold(),
        )]),
        Line::from(vec![
            Span::styled("  Total vulns: ", Style::default().fg(scheme.text_muted)),
            Span::styled(
                format!("{}", v.total_vulnerabilities),
                Style::default().fg(scheme.text),
            ),
            Span::styled("  |  With CVSS: ", Style::default().fg(scheme.text_muted)),
            Span::styled(format!("{}", v.with_cvss), Style::default().fg(scheme.text)),
            Span::styled("  |  With CWE: ", Style::default().fg(scheme.text_muted)),
            Span::styled(format!("{}", v.with_cwe), Style::default().fg(scheme.text)),
        ]),
    ];

    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .title(" Dependency & Vulnerability Analysis ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(scheme.accent)),
    );
    frame.render_widget(paragraph, area);
}

pub fn render_quality_recommendations(
    frame: &mut Frame,
    area: Rect,
    report: &QualityReport,
    selected_recommendation: usize,
    scroll_offset: usize,
) {
    let scheme = colors();
    let mut lines: Vec<Line> = vec![];

    if report.recommendations.is_empty() {
        let success_message = if report.profile == ScoringProfile::AiReadiness {
            " Excellent! All AI readiness checks passed for every ML component."
        } else {
            " Excellent! This SBOM meets all quality standards."
        };
        lines.push(Line::styled(
            success_message,
            Style::default().fg(scheme.success).bold(),
        ));
        lines.push(Line::from(""));
        lines.push(Line::styled(
            " No improvements needed - the SBOM includes:",
            Style::default().fg(scheme.text),
        ));
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                "Complete component information",
                Style::default().fg(scheme.text),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                "Valid package identifiers (PURLs/CPEs)",
                Style::default().fg(scheme.text),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                "Proper license declarations",
                Style::default().fg(scheme.text),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("   + ", Style::default().fg(scheme.success)),
            Span::styled(
                "Dependency relationships defined",
                Style::default().fg(scheme.text),
            ),
        ]));
    } else {
        lines.push(Line::styled(
            " Actionable Recommendations (ordered by impact):",
            Style::default().fg(scheme.primary).bold(),
        ));
        lines.push(Line::from(""));

        for (i, rec) in report.recommendations.iter().enumerate() {
            let is_selected = i == selected_recommendation;
            let prefix = if is_selected { "> " } else { "  " };
            let style = if is_selected {
                Style::default().fg(scheme.text).bold()
            } else {
                Style::default().fg(scheme.text)
            };

            lines.push(Line::from(vec![
                Span::styled(prefix, Style::default().fg(scheme.primary)),
                Span::styled(
                    format!("[P{}] ", rec.priority),
                    priority_style(rec.priority),
                ),
                Span::styled(
                    format!("[{}] ", rec.category.name()),
                    Style::default().fg(scheme.info),
                ),
                Span::styled(&rec.message, style),
            ]));

            if is_selected {
                lines.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled("Why: ", Style::default().fg(scheme.accent)),
                    Span::styled(
                        get_recommendation_reason(rec.category),
                        Style::default().fg(scheme.text_muted),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled("Affected: ", Style::default().fg(scheme.text_muted)),
                    Span::styled(
                        if rec.affected_count == 0 {
                            "document-level".to_string()
                        } else {
                            crate::tui::shared::text::count_noun(rec.affected_count, "component")
                        },
                        Style::default().fg(scheme.accent),
                    ),
                    Span::styled(
                        "  |  Potential gain: ",
                        Style::default().fg(scheme.text_muted),
                    ),
                    Span::styled(
                        format!("+{:.1} points", rec.impact),
                        Style::default().fg(scheme.success),
                    ),
                ]));
                lines.push(Line::from(""));
            }
        }
    }

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .title(format!(
                    " Recommendations ({}) - 'v' to switch view ",
                    report.recommendations.len()
                ))
                .title_style(Style::default().fg(scheme.error).bold())
                .borders(Borders::ALL)
                .border_style(Style::default().fg(scheme.error)),
        )
        .scroll((scroll_offset as u16, 0));
    frame.render_widget(paragraph, area);
}

#[cfg(test)]
mod bar_style_tests {
    use super::*;

    /// Off-dark themes (light, high-contrast, and monochrome, which NO_COLOR
    /// forces) must use the discrete theme-derived buckets, not the dark-tuned
    /// RGB ramp.
    #[test]
    fn bar_gradient_uses_discrete_buckets_off_dark() {
        // Pin the global theme: score_style reads it, and both sides of the
        // equality must evaluate under the same scheme.
        crate::tui::test_support::pin_theme();
        assert_eq!(bar_grade_style_for(85.0, "light"), score_style(85.0));
        assert_eq!(
            bar_grade_style_for(85.0, "high-contrast"),
            score_style(85.0)
        );
        assert_eq!(bar_grade_style_for(85.0, "monochrome"), score_style(85.0));
        match bar_grade_style_for(85.0, "dark").fg {
            Some(Color::Rgb(..)) => {}
            other => panic!("dark theme keeps the RGB ramp, got {other:?}"),
        }
    }
}
