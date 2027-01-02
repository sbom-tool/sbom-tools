//! Snapshot + key-event tests for the single-SBOM `ViewApp` TUI.
//!
//! Locks render output and event handling of the view-mode app before the
//! planned `App`/`ViewApp` unification. Render tests snapshot a [`TestBackend`]
//! buffer via `insta`; event tests drive the real key handler and assert on
//! `ViewApp` state.
//!
//! [`TestBackend`]: ratatui::backend::TestBackend

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::{ViewApp, ViewTab, render};
use crate::tui::test_support::{
    AIBOM_BSI, DEMO_NEW, SIZES, aibom_single, demo_single, pin_theme, render_to_text,
};
use crate::tui::view::events::handle_key_event;
use std::borrow::Cow;

/// Build a `ViewApp` from the demo fixture with a deterministic tab.
///
/// `active_tab` is forced because the constructor restores the last-used tab
/// from on-disk `TuiPreferences`, which would make snapshots environment-dependent.
fn demo_view_app(active_tab: ViewTab) -> ViewApp {
    pin_theme();
    let (sbom, profile) = demo_single();
    let mut app = ViewApp::new(sbom, DEMO_NEW, profile);
    app.active_tab = active_tab;
    app
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

/// Render one view tab at a given size and return the trimmed buffer text.
fn render_tab(active_tab: ViewTab, width: u16, height: u16) -> String {
    let mut app = demo_view_app(active_tab);
    pin_view_reports(&mut app);
    render_to_text(width, height, |frame| {
        render(frame, &mut app);
    })
}

/// Keep render fixtures independent of the calendar: the constructor scores
/// quality (SBOM age) and the compliance tab checks every standard at the
/// wall clock, so recompute both at the shared test clock
/// (tests/common/clock.rs).
fn pin_view_reports(app: &mut ViewApp) {
    use crate::quality::{ComplianceChecker, ComplianceLevel, QualityScorer};
    let as_of = crate::utils::time::parse_rfc3339("2026-10-12T00:00:00Z").expect("valid instant");
    let profile = crate::tui::scoring_profile_for(app.bom_profile);
    app.quality_report = QualityScorer::new(profile)
        .with_as_of(as_of)
        .score(&app.sbom);
    app.compliance_results = Some(
        ComplianceLevel::all()
            .iter()
            .map(|level| {
                ComplianceChecker::new(*level)
                    .with_as_of(as_of)
                    .check(&app.sbom)
            })
            .collect(),
    );
}

/// The SBOM-profile view tabs (the demo fixture is a plain SBOM).
const VIEW_TABS: [(&str, ViewTab); 8] = [
    ("overview", ViewTab::Overview),
    ("tree", ViewTab::Tree),
    ("vulnerabilities", ViewTab::Vulnerabilities),
    ("licenses", ViewTab::Licenses),
    ("dependencies", ViewTab::Dependencies),
    ("quality", ViewTab::Quality),
    ("compliance", ViewTab::Compliance),
    ("source", ViewTab::Source),
];

#[test]
fn snapshot_all_view_tabs() {
    // The Overview tab renders the document's relative age (e.g. "1 year ago")
    // next to its fixed creation timestamp. The age is derived from `Timestamp::now()`
    // and drifts over time (and is truncated at narrow widths), so anchor on the
    // ISO timestamp and redact everything after it on that line.
    let mut settings = insta::Settings::clone_current();
    settings.add_filter(
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+\([^│\n]*",
        "$1 (AGE)",
    );
    // Lifecycle "Age: 728d" drifts daily; redact the day count.
    settings.add_filter(r"Age: \d+d", "Age: [N]d");
    settings.bind(|| {
        for (name, tab) in VIEW_TABS {
            for (w, h) in SIZES {
                let text = render_tab(tab, w, h);
                insta::assert_snapshot!(format!("view_{name}_{w}x{h}"), text);
            }
        }
    });
}

// ============================================================================
// Key-event behaviour tests (real assertions, not snapshots)
// ============================================================================

#[test]
fn tab_switch_cycles_within_profile() {
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Tab));
    assert_eq!(app.active_tab, ViewTab::Tree);

    handle_key_event(&mut app, key(KeyCode::Tab));
    assert_eq!(app.active_tab, ViewTab::Dependencies);

    handle_key_event(&mut app, KeyEvent::new(KeyCode::Tab, KeyModifiers::SHIFT));
    assert_eq!(app.active_tab, ViewTab::Tree);
}

#[test]
fn numeric_keys_jump_to_view_tab() {
    let mut app = demo_view_app(ViewTab::Overview);
    // Positions 3/4/5 in the SBOM profile mirror the Diff app's tab bar:
    // Dependencies=3, Licenses=4, Vulnerabilities=5.
    handle_key_event(&mut app, key(KeyCode::Char('3')));
    assert_eq!(app.active_tab, ViewTab::Dependencies);
    handle_key_event(&mut app, key(KeyCode::Char('5')));
    assert_eq!(app.active_tab, ViewTab::Vulnerabilities);
    handle_key_event(&mut app, key(KeyCode::Char('1')));
    assert_eq!(app.active_tab, ViewTab::Overview);
}

#[test]
fn help_overlay_toggles() {
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert!(app.show_help);
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert!(!app.show_help);
}

/// The overlay footer promises "Press Esc, ? or K to close" — 'K' must
/// actually close it in View mode too (KEV filtering only applies while no
/// overlay is open).
#[test]
fn help_overlay_closes_on_capital_k() {
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert!(app.show_help);
    handle_key_event(&mut app, key(KeyCode::Char('K')));
    assert!(
        !app.show_help,
        "'K' must close the help overlay as advertised"
    );
}

#[test]
fn tree_search_entry_activates_filter() {
    let mut app = demo_view_app(ViewTab::Tree);
    assert!(!app.tree_search_active);
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    assert!(
        app.tree_search_active,
        "'/' on the Tree tab starts the inline tree filter"
    );
}

// ============================================================================
// AI-BOM (first-class profile) tests
// ============================================================================

/// Build a `ViewApp` from the BSI AI-BOM fixture with a deterministic tab.
fn aibom_view_app(active_tab: ViewTab) -> ViewApp {
    pin_theme();
    let (sbom, profile) = aibom_single();
    let mut app = ViewApp::new(sbom, AIBOM_BSI, profile);
    app.active_tab = active_tab;
    app
}

#[test]
fn aibom_fixture_detected_as_aibom_profile() {
    let (_sbom, profile) = aibom_single();
    assert_eq!(profile, crate::model::BomProfile::AiBom);
}

#[test]
fn aibom_view_app_uses_ai_readiness_scoring() {
    // The single shared `scoring_profile_for` must route AI-BOMs to the
    // dedicated AI-readiness scoring path (which activates the AI renderer).
    let app = aibom_view_app(ViewTab::AiReadiness);
    assert_eq!(
        app.quality_report.profile,
        crate::quality::ScoringProfile::AiReadiness
    );
}

#[test]
fn aibom_profile_exposes_ai_tab_suite() {
    let tabs = ViewTab::tabs_for_profile(crate::model::BomProfile::AiBom);
    assert!(tabs.contains(&ViewTab::Models));
    assert!(tabs.contains(&ViewTab::Datasets));
    assert!(tabs.contains(&ViewTab::AiReadiness));
}

/// The AI-BOM-profile view tabs (rendered from the BSI AI-BOM fixture).
const AIBOM_TABS: [(&str, ViewTab); 3] = [
    ("models", ViewTab::Models),
    ("datasets", ViewTab::Datasets),
    ("ai_readiness", ViewTab::AiReadiness),
];

#[test]
fn snapshot_aibom_tabs() {
    let mut settings = insta::Settings::clone_current();
    // Lifecycle/age content can drift; redact day counts defensively.
    settings.add_filter(r"Age: \d+d", "Age: [N]d");
    settings.bind(|| {
        for (name, tab) in AIBOM_TABS {
            let mut app = aibom_view_app(tab);
            // Render at the wide size where AI panels have room to breathe.
            let text = render_to_text(120, 40, |frame| {
                render(frame, &mut app);
            });
            insta::assert_snapshot!(format!("aibom_{name}_120x40"), text);
        }
    });
}

// ============================================================================
// Residual polish behavior (profile label, AI overview, mistyped ML,
// compliance hints/truncation, tree filter labels)
// ============================================================================

/// The AI-Readiness header must use the humanized profile label, never the
/// raw enum name (siblings render "Profile: CBOM" / "Profile: Standard").
#[test]
fn ai_readiness_header_uses_humanized_profile_label() {
    let mut app = aibom_view_app(ViewTab::AiReadiness);
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("Profile: AI Readiness"),
        "header must humanize the profile name:\n{text}"
    );
    assert!(
        !text.contains("Profile: AiReadiness"),
        "raw enum literal must not leak into the header:\n{text}"
    );
}

/// The AI-BOM Overview renders AI-tailored panels (model/dataset inventory +
/// readiness gauge) instead of only the generic SBOM panels.
#[test]
fn aibom_overview_renders_ai_panels() {
    let mut app = aibom_view_app(ViewTab::Overview);
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("AI Inventory"),
        "AI inventory panel missing:\n{text}"
    );
    assert!(
        text.contains("Models: 1") && text.contains("Datasets: 1"),
        "model/dataset counts missing:\n{text}"
    );
    assert!(
        text.contains("AI Readiness"),
        "AI readiness panel missing:\n{text}"
    );
    assert!(
        text.contains("Checks passed:"),
        "readiness summary missing:\n{text}"
    );
    // The shared stat cards stay on top.
    assert!(text.contains("Components"), "stat cards missing:\n{text}");
}

/// A CycloneDX doc whose only model card sits on a wrongly-typed component
/// (`type: application`).
const MISTYPED_MLBOM: &str =
    include_str!("../../../../tests/fixtures/cyclonedx/mistyped-mlbom.cdx.json");

/// Components carrying a parsed model card under a wrong CycloneDX type are
/// listed on the Models tab, badged with the declared type, with a fix hint
/// in the detail panel — not silently hidden behind the empty state.
#[test]
fn models_tab_surfaces_mistyped_model_card_carriers() {
    pin_theme();
    let sbom = crate::parsers::parse_sbom_str(MISTYPED_MLBOM).expect("fixture must parse");
    // Forced AI-BOM profile: the doc detects as plain SBOM precisely because
    // its model is mistyped — that is the situation being surfaced.
    let mut app = ViewApp::new(sbom, MISTYPED_MLBOM, crate::model::BomProfile::AiBom);
    app.active_tab = ViewTab::Models;
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        !text.contains("No machine-learning models found"),
        "model-card carrier must not be hidden behind the empty state:\n{text}"
    );
    assert!(
        text.contains("sentiment-model"),
        "mistyped model missing from the list:\n{text}"
    );
    assert!(
        text.contains("[typed: application]"),
        "declared-type badge missing:\n{text}"
    );
    assert!(
        text.contains("fix the 'type' field"),
        "detail panel fix hint missing:\n{text}"
    );
}

/// Compliance violations title surfaces Grouped vs Flat state cleanly without
/// spending 3 vertical rows on a duplicate boxed help bar.
#[test]
fn compliance_help_bar_labels_grouping_toggle() {
    let mut app = demo_view_app(ViewTab::Compliance);
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("[Grouped:"),
        "grouped state must be visible in Violations title:\n{text}"
    );
    handle_key_event(&mut app, key(KeyCode::Char('g')));
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("[Flat:"),
        "toggled Flat state must be visible in Violations title:\n{text}"
    );
}

/// Compliance grouped table: overlong Issue Pattern cells end in a visible
/// ellipsis instead of being hard-clipped mid-word at the column edge.
#[test]
fn compliance_grouped_pattern_cells_elide() {
    let mut app = demo_view_app(ViewTab::Compliance);
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("supplier/manufa..."),
        "clipped pattern cell must end in '...':\n{text}"
    );
}

/// The Tree tab's '/' is an inline list filter, not the jump-search palette —
/// footer hint and inline bar must both say "filter".
#[test]
fn tree_slash_is_labeled_filter() {
    let mut app = demo_view_app(ViewTab::Tree);
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("/ filter"),
        "Tree footer must advertise '/ filter':\n{text}"
    );
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for c in "ssl".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("Filter: ssl"),
        "inline bar must be labeled 'Filter:':\n{text}"
    );
    assert!(
        !text.contains("Search: ssl"),
        "inline bar must not be labeled 'Search:':\n{text}"
    );
}

// ============================================================================
// View-mode vuln explorer parity (EPSS + KEV filter) and compliance selector
// ============================================================================

use crate::model::{
    CanonicalId, Component, NormalizedSbom, Severity, VulnerabilityRef, VulnerabilitySource,
};

/// Build a `ViewApp` whose single component carries a KEV vuln with a high
/// EPSS score, parked on the Vulnerabilities tab.
fn epss_kev_view_app() -> ViewApp {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let mut comp = Component::new("openssl".to_string(), "openssl-ref".to_string())
        .with_version("3.0.0".to_string());
    let mut vuln = VulnerabilityRef::new("CVE-2024-9999".to_string(), VulnerabilitySource::Nvd);
    vuln.severity = Some(Severity::Critical);
    vuln.is_kev = true;
    vuln.epss_score = Some(0.84);
    comp.vulnerabilities.push(vuln);
    sbom.components
        .insert(CanonicalId::from_name_version("openssl", None), comp);

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Vulnerabilities;
    app
}

#[test]
fn vuln_explorer_renders_epss_badge() {
    let mut app = epss_kev_view_app();
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    // EPSS 84% appears in the detail panel / row badge.
    assert!(
        text.contains("EPSS 84%"),
        "EPSS badge should render in the view-mode vuln explorer:\n{text}"
    );
}

#[test]
fn kev_filter_key_toggles_and_renders_state() {
    let mut app = epss_kev_view_app();
    assert!(!app.vuln_state.filter_kev);
    // Capital 'K' toggles the KEV-only filter; plain 'k' must stay navigation.
    handle_key_event(&mut app, key(KeyCode::Char('K')));
    assert!(app.vuln_state.filter_kev, "'K' enables the KEV-only filter");

    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    // The KEV row survives the filter and the filter bar advertises the toggle.
    assert!(text.contains("CVE-2024-9999"), "KEV vuln survives filter");
    assert!(text.contains("KEV:"), "filter bar shows KEV state");
    assert!(
        text.contains("[K]"),
        "toolbar hint advertises the [K] toggle:\n{text}"
    );

    handle_key_event(&mut app, key(KeyCode::Char('K')));
    assert!(
        !app.vuln_state.filter_kev,
        "'K' toggles the filter back off"
    );

    // Plain 'k' navigates and must NOT touch the filter (the old binding
    // hijacked vim navigation and blanked the list on 0-KEV documents).
    handle_key_event(&mut app, key(KeyCode::Char('k')));
    assert!(!app.vuln_state.filter_kev, "'k' must never toggle KEV");
}

#[test]
fn compliance_selector_exposes_every_standard() {
    use crate::quality::ComplianceLevel;

    // Every standard — including the high-index EU AI Act + BSI SBOM-for-AI
    // tabs that previously overflowed off-screen — must be reachable: the
    // selector scrolls a window so the selected standard is always rendered.
    let levels = ComplianceLevel::all();
    for (idx, level) in levels.iter().enumerate() {
        let mut app = aibom_view_app(ViewTab::Compliance);
        app.ensure_compliance_results();
        app.compliance_state.selected_standard = idx;
        let text = render_to_text(120, 40, |frame| {
            render(frame, &mut app);
        });
        let label = level.short_name();
        assert!(
            text.contains(label),
            "compliance standard `{label}` (index {idx}) must scroll into view:\n{text}"
        );
    }

    // Spot-check the two previously-hidden AI standards by name.
    assert!(levels.iter().any(|l| l.short_name() == "AI-Act"));
    assert!(levels.iter().any(|l| l.short_name() == "BSI-AI"));
}

#[test]
fn compliance_overview_marks_na_standards_muted_not_green() {
    use crate::quality::{ComplianceLevel, ComplianceResult};

    // Readiness N/A results keep `is_compliant = true` and warning_count = 0
    // by contract — indistinguishable from a clean pass unless the renderer
    // checks `is_applicable()` first. The cross-standard overview must show
    // them as muted "not applicable", matching the tab strip one panel up.
    let mut app = demo_view_app(ViewTab::Compliance);
    // Synthetic per-standard results: everything clean except the two AI
    // readiness profiles, which are N/A. Selecting a clean standard (index 0)
    // makes the violations pane render the Cross-Standard Overview.
    let results: Vec<ComplianceResult> = ComplianceLevel::all()
        .iter()
        .map(|level| match level {
            ComplianceLevel::EuAiAct | ComplianceLevel::BsiSbomForAi => {
                ComplianceResult::not_applicable(*level, "SBOM contains no AI components")
            }
            _ => ComplianceResult::new(*level, Vec::new()),
        })
        .collect();
    let ai_idx = ComplianceLevel::all()
        .iter()
        .position(|l| *l == ComplianceLevel::EuAiAct)
        .expect("EU AI Act must be in ComplianceLevel::all()");
    assert!(!results[ai_idx].is_applicable(), "fixture must be N/A");
    app.compliance_results = Some(results);
    app.compliance_state.selected_standard = 0;

    // Tall enough that the overview lists all 16 standards (the panel clips
    // at short heights and the AI profiles sit at the end of the list).
    let text = render_to_text(120, 60, |frame| {
        render(frame, &mut app);
    });

    let ai_line = text
        .lines()
        .find(|l| l.contains("EU AI Act Annex IV Readiness"))
        .unwrap_or_else(|| panic!("overview must list the AI Act standard:\n{text}"))
        .to_string();
    assert!(
        ai_line.contains("\u{2014}") && ai_line.contains("not applicable"),
        "N/A standard must render muted em-dash + 'not applicable': {ai_line}"
    );
    assert!(
        !ai_line.contains('\u{2713}')
            && !ai_line.contains("passed")
            && !ai_line.contains("warnings"),
        "N/A standard must not render as a pass in the overview: {ai_line}"
    );
}

/// Passed checks are no violations: the compliance view counts them on the
/// verdict line, in the full and the compact layout, and lists none.
#[test]
fn compliance_verdict_counts_passed_checks_and_lists_none() {
    use crate::quality::{ComplianceLevel, ComplianceResult, PassedCheck};

    let pass = |name: &str| PassedCheck {
        rule_id: "SBOM-PQC-009",
        message: format!("'{name}' uses NIST-approved PQC algorithm (FIPS 203/204/205)"),
        element: Some(name.to_string()),
        component_id: Some(format!("crypto/algorithm/{name}")),
        finding_detail: None,
        requirement: "FIPS 203/204/205: approved".to_string(),
        standard_refs: Cow::Borrowed(&[]),
    };
    let mut app = demo_view_app(ViewTab::Compliance);
    let pqc_idx = ComplianceLevel::all()
        .iter()
        .position(|l| *l == ComplianceLevel::NistPqc)
        .expect("NIST PQC must be in ComplianceLevel::all()");
    let results: Vec<ComplianceResult> = ComplianceLevel::all()
        .iter()
        .map(|level| {
            let result = ComplianceResult::new(*level, Vec::new());
            if *level == ComplianceLevel::NistPqc {
                result.with_passed(vec![pass("ML-KEM-1024"), pass("ML-DSA-87")])
            } else {
                result
            }
        })
        .collect();
    app.compliance_results = Some(results);
    app.compliance_state.selected_standard = pqc_idx;

    // 120x40 renders the full breakdown, 80x24 the compact verdict line.
    for (width, height) in [(120, 40), (80, 24)] {
        let text = render_to_text(width, height, |frame| render(frame, &mut app));
        assert!(text.contains("2 passed"), "{width}x{height}:\n{text}");
        assert!(
            !text.contains("NIST-approved"),
            "no pass is listed as a violation ({width}x{height}):\n{text}"
        );
    }
}

#[test]
fn crypto_list_scrolls_the_selection_into_view() {
    let (sbom, profile) = crate::tui::test_support::cbom_single();
    let mut app = ViewApp::new(sbom, crate::tui::test_support::CBOM, profile);
    // The Crypto tab lists every cryptographic asset (16 here), which overflows the
    // list panel at the minimum 80x24 terminal size.
    app.active_tab = ViewTab::Crypto;

    app.crypto_list_selected = 0;
    let top = render_to_text(80, 24, |frame| render(frame, &mut app));
    app.crypto_list_selected = usize::MAX; // clamps to the last asset
    let scrolled = render_to_text(80, 24, |frame| render(frame, &mut app));

    // render_to_text strips styling, so any difference must come from the list
    // window scrolling to reveal the selected (last) row — which the previous
    // stateless render_widget never did (it always showed the top of the list).
    assert_ne!(
        top, scrolled,
        "selecting the last algorithm in a short panel must scroll it into view"
    );
}

/// Regression: the component-detail scroll was an unbounded saturating_add —
/// over-scrolling emptied the panel. The render-side clamp must write back.
#[test]
fn component_detail_scroll_clamps_to_content() {
    let mut app = demo_view_app(ViewTab::Tree);
    // First render builds the tree cache the key handler navigates over.
    render_to_text(80, 24, |frame| render(frame, &mut app));
    handle_key_event(&mut app, key(KeyCode::Down));
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert!(
        app.get_selected_component().is_some(),
        "Down+Enter must select the first leaf component"
    );
    app.component_detail_scroll = 999;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        app.component_detail_scroll < 999,
        "render must clamp the over-scrolled offset, got {}",
        app.component_detail_scroll
    );
    assert!(
        text.contains("fields"),
        "clamped panel must still show content (the completeness line):
{text}"
    );
}

/// Regression: the Overview tab buried vulns/EOL/staleness below PURL/hash
/// plumbing; risk must render first and the hash lives on the [2] tab only.
#[test]
fn overview_tab_orders_risk_before_identifiers() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let mut comp = Component::new("kev-lib".to_string(), "kev-ref".to_string())
        .with_version("1.0.0".to_string());
    let mut v = VulnerabilityRef::new("CVE-2024-0001".to_string(), VulnerabilitySource::Nvd);
    v.severity = Some(Severity::Critical);
    comp.vulnerabilities.push(v);
    comp.eol = Some(crate::model::EolInfo {
        status: crate::model::EolStatus::EndOfLife,
        product: "kev-lib".to_string(),
        cycle: "1.0".to_string(),
        eol_date: None,
        support_end_date: None,
        is_lts: false,
        latest_in_cycle: None,
        latest_release_date: None,
        days_until_eol: Some(-30),
    });
    comp.staleness = Some(crate::model::StalenessInfo {
        level: crate::model::StalenessLevel::Stale,
        last_published: None,
        is_deprecated: false,
        is_archived: false,
        deprecation_message: None,
        days_since_update: Some(700),
        latest_version: None,
    });
    comp.identifiers.purl = Some("pkg:npm/kev-lib@1.0.0".to_string());
    comp.hashes.push(crate::model::Hash::new(
        crate::model::HashAlgorithm::Sha256,
        "abc123".to_string(),
    ));
    let id = CanonicalId::from_name_version("kev-lib", None);
    sbom.components.insert(id.clone(), comp);

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Tree;
    app.selected_component = Some(id.value().to_string());
    app.focus_panel = crate::tui::view::app::FocusPanel::Right;
    // 120x40: the EOL block is tall enough that PURL would fall below the
    // fold at 80x24, making the ordering assertions vacuous.
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    // Risk-summary badges under the name: vulns + EOL + staleness.
    assert!(text.contains("1 vulns"), "vuln badge must render:\n{text}");
    assert!(
        text.contains(crate::model::EolStatus::EndOfLife.label()),
        "EOL badge must render:\n{text}"
    );
    assert!(
        text.contains(crate::model::StalenessLevel::Stale.label()),
        "staleness badge must render:\n{text}"
    );
    assert!(
        !text.contains("no known risk signals"),
        "all-clear line must not render alongside risk badges:\n{text}"
    );
    let vulns_at = text.find("Vulns:").expect("Vulns section must render");
    let eol_at = text.find("End-of-Life:").expect("EOL section must render");
    let purl_at = text.find("PURL:").expect("PURL must render");
    assert!(
        vulns_at < purl_at && eol_at < purl_at,
        "risk sections must precede identifier plumbing:\n{text}"
    );
    assert!(
        !text.contains("Hash:"),
        "the hash belongs to the Identifiers tab, not Overview:\n{text}"
    );
}

/// Lock the risk-first component detail panel (badge line, reordered
/// sections, scrollbar) at the minimum supported size.
#[test]
fn view_tree_component_detail_80x24() {
    let mut app = demo_view_app(ViewTab::Tree);
    render_to_text(80, 24, |frame| render(frame, &mut app));
    handle_key_event(&mut app, key(KeyCode::Down));
    handle_key_event(&mut app, key(KeyCode::Enter));
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    insta::assert_snapshot!("view_tree_component_detail_80x24", text);
}

#[test]
fn pqc_selection_scrolls_into_view() {
    let (sbom, profile) = crate::tui::test_support::cbom_single();
    let mut app = ViewApp::new(sbom, crate::tui::test_support::CBOM, profile);
    app.active_tab = ViewTab::PqcCompliance;

    app.pqc_selected = 0;
    let top = render_to_text(80, 24, |frame| render(frame, &mut app));
    app.go_last();
    assert!(app.pqc_selected > 0, "fixture must have several algorithms");
    let scrolled = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert_ne!(
        top, scrolled,
        "selecting the last algorithm must scroll it into view / update the detail pane"
    );
}

#[test]
fn ai_readiness_scroll_reveals_rows_below_fold() {
    let (sbom, profile) = crate::tui::test_support::aibom_single();
    let mut app = ViewApp::new(sbom, AIBOM_BSI, profile);
    app.active_tab = ViewTab::AiReadiness;

    app.ai_readiness_scroll = 0;
    let top = render_to_text(80, 24, |frame| render(frame, &mut app));
    app.go_last();
    assert!(
        app.ai_readiness_scroll > 0,
        "fixture must overflow the fold"
    );
    let scrolled = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert_ne!(
        top, scrolled,
        "scrolling must reveal checks/recommendations below the fold"
    );
}

#[test]
fn view_list_click_selects_the_item_under_the_cursor() {
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    // (tab, a distinctive item in the LEFT list, its selected index by the demo
    // fixture's rendered order — see the view_{tree,licenses,dependencies} snapshots).
    let cases = [
        (ViewTab::Tree, "axios@1.4.0", 1usize), // "npm (8)" group is flat index 0
        (ViewTab::Licenses, "Apache-2.0", 1usize), // MIT(0), Apache-2.0(1), Unknown(2)
        (ViewTab::Dependencies, "axios@1.4.0", 1usize), // acme-webapp(0), axios(1)
    ];
    for (tab, needle, expected) in cases {
        let mut app = demo_view_app(tab);
        // Render first so the list totals are populated, then find the item's real
        // row from the buffer and click it — a wrong body_start would select a
        // different (or no) item and fail the assertion.
        let text = render_to_text(80, 24, |frame| {
            render(frame, &mut app);
        });
        let row = text
            .lines()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not rendered on {tab:?}")) as u16;
        handle_mouse_event(
            &mut app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 5,
                row,
                modifiers: KeyModifiers::empty(),
            },
        );
        let selected = match tab {
            ViewTab::Tree => app.tree_state.selected,
            ViewTab::Licenses => app.license_state.selected,
            ViewTab::Dependencies => app.dependency_state.selected,
            _ => unreachable!(),
        };
        assert_eq!(selected, expected, "click {needle:?} on {tab:?} @row {row}");
    }
}

#[test]
fn aibom_tab_click_selects_a_profile_specific_tab() {
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
    use unicode_width::UnicodeWidthStr;

    let tabs = ViewTab::tabs_for_profile(crate::model::BomProfile::AiBom);
    let target = *tabs.last().expect("AI-BOM has tabs"); // rightmost: most drift-sensitive
    let first = tabs[0];
    let mut app = aibom_view_app(first);

    let text = render_to_text(240, 40, |frame| {
        render(frame, &mut app);
    });
    let tab_row = text.lines().nth(1).expect("tab bar row").to_string();
    let needle = target.title();
    let byte = tab_row
        .rfind(needle)
        .unwrap_or_else(|| panic!("{needle} not in tab row: {tab_row:?}"));
    let col = UnicodeWidthStr::width(&tab_row[..byte]) as u16;

    // Header row 0 must not trigger tab switches.
    handle_mouse_event(
        &mut app,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row: 0,
            modifiers: KeyModifiers::empty(),
        },
    );
    assert_eq!(app.active_tab, first, "header row 0 must not switch tabs");

    handle_mouse_event(
        &mut app,
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: col,
            row: 1,
            modifiers: KeyModifiers::empty(),
        },
    );
    assert_eq!(app.active_tab, target, "click on {needle} @col {col}");
}

/// Regression: a GPL-licensed component must count into the copyleft (⚠)
/// bucket of the Licenses risk summary, not "unknown" (the old string match
/// compared against "Strong Copyleft", which the category never stringifies
/// to, so GPL exposure was reported as unknown).
#[test]
fn gpl_risk_summary_renders_as_copyleft() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let mut comp = Component::new("readline".to_string(), "readline-ref".to_string())
        .with_version("8.2".to_string());
    comp.licenses
        .add_declared(crate::model::LicenseExpression::new(
            "GPL-3.0-only".to_string(),
        ));
    sbom.components
        .insert(CanonicalId::from_name_version("readline", None), comp);

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Licenses;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("\u{26a0} 1"),
        "GPL must count as copyleft in the risk summary:\n{text}"
    );
    assert!(
        text.contains("? 0"),
        "GPL must not fall into the unknown bucket:\n{text}"
    );
}

/// Esc must never quit the viewer: it backs out one level (right panel ->
/// left, breadcrumb -> back) and otherwise no-ops; only 'q' quits.
#[test]
fn esc_never_quits_view_app() {
    let mut app = demo_view_app(ViewTab::Tree);

    handle_key_event(&mut app, key(KeyCode::Esc));
    assert!(!app.should_quit, "Esc at top level must not quit");

    // Backing out of the right detail panel.
    app.focus_panel = crate::tui::view::app::FocusPanel::Right;
    handle_key_event(&mut app, key(KeyCode::Esc));
    assert!(!app.should_quit);
    assert_eq!(
        app.focus_panel,
        crate::tui::view::app::FocusPanel::Left,
        "Esc backs out of the right panel"
    );

    handle_key_event(&mut app, key(KeyCode::Char('q')));
    assert!(app.should_quit, "'q' still quits");
}

/// A filter with zero matches must render an explanatory empty state, not a
/// silent blank panel. Bookmarked is deterministically empty (the bookmark
/// set starts empty); Critical would NOT be — the demo fixture carries a
/// critical vuln on axios@1.4.0.
#[test]
fn view_tree_filter_empty_state() {
    let mut app = demo_view_app(ViewTab::Tree);
    app.tree_filter = crate::tui::view::app::TreeFilter::Bookmarked;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("No components match filter 'Bookmarked'"),
        "empty tree must explain the active filter:\n{text}"
    );
    assert!(
        text.contains("[f] to change filter"),
        "empty state must offer the recovery hint:\n{text}"
    );
    insta::assert_snapshot!("view_tree_filter_bookmarked_empty_80x24", text);
}

/// Regression: the vuln filter bar previously rendered as one ~185-column
/// line, clipping every hint from "[d] dedupe" onward at 80 cols while its
/// reserved second row sat blank. The hint row must now be fully visible.
#[test]
fn filter_bar_hints_all_visible_at_80_cols() {
    let mut app = epss_kev_view_app();
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("[}/{] group jump"),
        "the tail of the hint row must render at 80 cols:\n{text}"
    );
    assert!(
        text.contains("[E/C]"),
        "the expand/collapse hint must render at 80 cols:\n{text}"
    );
}

/// Regression: at the 80x24 minimum the Overview's Vulnerability Severity
/// panel rendered as an empty titled box (the stacked bordered layout needed
/// more height than exists). The compact path must keep the bars visible.
#[test]
fn overview_severity_bars_visible_at_min_size() {
    let mut app = demo_view_app(ViewTab::Overview);
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("Critical"),
        "severity bars must render at 80x24:\n{text}"
    );
    assert!(
        text.contains("Vulnerability Severity"),
        "severity section header must render at 80x24:\n{text}"
    );
}

/// Lock the EOL-enriched compact Overview path (previously untested: the
/// 5-panel stacked layout never fit 80x24 at all).
#[test]
fn view_overview_eol_compact_snapshot() {
    let mut app = demo_view_app(ViewTab::Overview);
    app.stats.eol_enriched = true;
    app.stats.eol_count = 2;
    app.stats.eol_approaching_count = 1;
    app.stats.eol_security_only_count = 1;
    app.stats.eol_supported_count = 8;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("End-of-Life"),
        "EOL section must render in compact mode:\n{text}"
    );
    // Redact the wall-clock-relative document age (same filters as
    // snapshot_all_view_tabs) so the snapshot doesn't rot with time.
    let mut settings = insta::Settings::clone_current();
    settings.add_filter(
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+\([^│\n]*",
        "$1 (AGE)",
    );
    settings.bind(|| {
        insta::assert_snapshot!("view_overview_eol_80x24", text);
    });
}

/// Build a `ViewApp` on the CBOM fixture with a deterministic tab.
///
/// The crypto tabs judge certificate expiry at the wall clock (the TUI has
/// no clock seam), and the fixture's one certificate expires on 2028-01-01,
/// so its expiry moves out of reach here to keep renders date-independent.
fn cbom_view_app(active_tab: ViewTab) -> ViewApp {
    pin_theme();
    let (mut sbom, profile) = crate::tui::test_support::cbom_single();
    let far_future =
        crate::utils::time::parse_rfc3339("2099-01-01T23:59:59Z").expect("valid instant");
    for comp in sbom.components.values_mut() {
        if let Some(cert) = comp
            .crypto_properties
            .as_mut()
            .and_then(|p| p.certificate_properties.as_mut())
        {
            cert.not_valid_after = Some(far_future);
        }
    }
    let mut app = ViewApp::new(sbom, crate::tui::test_support::CBOM, profile);
    app.active_tab = active_tab;
    app
}

/// Baseline snapshots for all six CBOM tabs at both sizes. The theme-routing
/// PR that introduces these is glyph-neutral (render_to_text strips styles),
/// so they lock a clean baseline for the following data-surfacing PRs.
#[test]
fn snapshot_cbom_tabs() {
    // The certificate detail's "Remaining: N days" is wall-clock relative
    // (fixture expiry minus today) and would decay the baseline daily.
    let mut settings = insta::Settings::clone_current();
    settings.add_filter(r"Remaining:  \d+ days *", "Remaining:  [N] days   ");
    let _guard = settings.bind_to_scope();

    let tabs = [
        ("crypto", ViewTab::Crypto),
        ("algorithms", ViewTab::Algorithms),
        ("certificates", ViewTab::Certificates),
        ("keys", ViewTab::Keys),
        ("protocols", ViewTab::Protocols),
        ("pqc_compliance", ViewTab::PqcCompliance),
    ];
    for (name, tab) in tabs {
        for (w, h) in SIZES {
            let mut app = cbom_view_app(tab);
            let text = render_to_text(w, h, |frame| {
                render(frame, &mut app);
            });
            insta::assert_snapshot!(format!("cbom_{name}_{w}x{h}"), text);
        }
    }
}

/// Regression: selected CBOM list rows must take their background from the
/// theme's selection slot (the hardcoded DarkGray defeated the high-contrast
/// selection fix and lost contrast under the light theme).
#[test]
fn cbom_selected_row_uses_theme_selection_bg() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let mut app = cbom_view_app(ViewTab::Crypto);
    app.crypto_list_selected = 0;

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("render");

    let buffer = terminal.backend().buffer();
    let expected = crate::tui::theme::colors().selection;
    let found = (0..24u16).any(|y| {
        (0..80u16).any(|x| {
            buffer
                .cell((x, y))
                .is_some_and(|c| c.style().bg == Some(expected))
        })
    });
    assert!(
        found,
        "some cell must carry the theme selection background {expected:?}"
    );
    let darkgray = (0..24u16).any(|y| {
        (0..80u16).any(|x| {
            buffer
                .cell((x, y))
                .is_some_and(|c| c.style().bg == Some(ratatui::style::Color::DarkGray))
        })
    });
    assert!(
        !darkgray,
        "no cell may use the hardcoded DarkGray selection background"
    );
}

/// Two-severity fixture: full-card path with the triage row underneath.
fn triage_view_app(active_tab: ViewTab) -> ViewApp {
    pin_theme();
    let mut sbom = NormalizedSbom::default();

    let mut kev_comp = Component::new("kev-lib".to_string(), "kev-ref".to_string())
        .with_version("1.0.0".to_string());
    let mut kev_vuln = VulnerabilityRef::new("CVE-2024-0001".to_string(), VulnerabilitySource::Nvd);
    kev_vuln.severity = Some(Severity::Critical);
    kev_vuln.is_kev = true;
    kev_vuln.epss_score = Some(0.73);
    kev_comp.vulnerabilities.push(kev_vuln);
    sbom.components
        .insert(CanonicalId::from_name_version("kev-lib", None), kev_comp);

    let mut fix_comp = Component::new("fix-lib".to_string(), "fix-ref".to_string())
        .with_version("2.0.0".to_string());
    let mut fix_vuln = VulnerabilityRef::new("CVE-2024-0002".to_string(), VulnerabilitySource::Nvd);
    fix_vuln.severity = Some(Severity::High);
    fix_vuln.remediation = Some(crate::model::Remediation {
        remediation_type: crate::model::RemediationType::Upgrade,
        description: None,
        fixed_version: Some("2.1.0".to_string()),
    });
    fix_comp.vulnerabilities.push(fix_vuln);
    sbom.components
        .insert(CanonicalId::from_name_version("fix-lib", None), fix_comp);

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = active_tab;
    app
}

/// The triage row must render under the full severity cards, answering
/// exploited/fixable/likely-exploited without touching a filter.
#[test]
fn view_vuln_triage_snapshots() {
    for (w, h) in SIZES {
        let mut app = triage_view_app(ViewTab::Vulnerabilities);
        let text = render_to_text(w, h, |frame| {
            render(frame, &mut app);
        });
        assert!(
            text.contains("KEV 1") && text.contains("Fixable 1"),
            "triage row must render at {w}x{h}:\n{text}"
        );
        insta::assert_snapshot!(format!("view_vuln_triage_{w}x{h}"), text);
    }
}

/// Regression for the broadened compact trigger: an all-Critical SBOM must
/// take the compact path instead of rows of empty '0' cards.
#[test]
fn all_critical_sbom_uses_compact_stats() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    for i in 0..2 {
        let name = format!("crit-{i}");
        let mut comp =
            Component::new(name.clone(), format!("{name}-ref")).with_version("1.0.0".to_string());
        let mut v = VulnerabilityRef::new(format!("CVE-2024-1{i:03}"), VulnerabilitySource::Nvd);
        v.severity = Some(Severity::Critical);
        comp.vulnerabilities.push(v);
        sbom.components
            .insert(CanonicalId::from_name_version(&name, None), comp);
    }
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Vulnerabilities;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        !text.contains(" MEDIUM "),
        "compact path must not render the empty MEDIUM card:\n{text}"
    );
    assert!(
        text.contains("2 vulns") || text.contains("2 vulnerabilities"),
        "compact summary must render UN-CLIPPED (the old assertion was \
         satisfied by an unrelated '(1 vulnerabilities)' grammar bug while \
         the card clipped '2 vulnerabiliti' mid-word):\n{text}"
    );
}

/// Lock the legend overlay vocabulary (severity letters, license glyphs) to
/// the shared helpers: the legend and the list rows must not drift apart.
/// 80x30 because the popup is 60% of frame height: at 80x24 the last legend
/// rows (including the Proprietary glyph) are clipped and would go unlocked.
#[test]
fn view_legend_overlay_80x30() {
    let mut app = demo_view_app(ViewTab::Licenses);
    app.toggle_legend();
    let text = render_to_text(80, 30, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("\u{2298}"),
        "the full license vocabulary (incl. \u{2298} Proprietary) must be visible:\n{text}"
    );
    insta::assert_snapshot!("view_legend_overlay_80x30", text);
}

/// Compact stats (single-severity SBOM) must show the full triage line —
/// KEV, Fixable, and EPSS — as a full-width row even at 80 cols; embedded in
/// the 35%-wide summary card the EPSS segment was clipped.
#[test]
fn view_vuln_compact_80x24_shows_full_triage_line() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    // Distinct vuln counts (3/2/1) keep the top-components bar order
    // deterministic: ties preserve the SBOM map's arbitrary iteration order.
    for i in 0..3 {
        let name = format!("crit-{i}");
        let mut comp =
            Component::new(name.clone(), format!("{name}-ref")).with_version("1.0.0".to_string());
        for j in 0..(3 - i) {
            let mut v =
                VulnerabilityRef::new(format!("CVE-2024-2{i}{j:02}"), VulnerabilitySource::Nvd);
            v.severity = Some(Severity::Critical);
            // Distinct CVSS scores: the table sorts severity -> cvss, and a
            // full tie would surface the dedupe HashMap's random order.
            v.cvss.push(crate::model::CvssScore {
                version: crate::model::CvssVersion::V31,
                base_score: 9.8 - (i as f32).mul_add(0.3, j as f32 * 0.1),
                vector: None,
                exploitability_score: None,
                impact_score: None,
            });
            if i == 0 && j == 0 {
                v.is_kev = true;
                v.epss_score = Some(0.42);
            }
            if i == 1 && j == 0 {
                v.remediation = Some(crate::model::Remediation {
                    remediation_type: crate::model::RemediationType::Upgrade,
                    description: None,
                    fixed_version: Some("1.1.0".to_string()),
                });
            }
            comp.vulnerabilities.push(v);
        }
        sbom.components
            .insert(CanonicalId::from_name_version(&name, None), comp);
    }
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Vulnerabilities;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("EPSS\u{2265}10% 1"),
        "the EPSS triage count must survive 80 cols:\n{text}"
    );
    insta::assert_snapshot!("view_vuln_compact_80x24", text);
}

/// Regression: at 80 cols the single-line crypto header clipped its most
/// severe token (Compromised) and never rendered QVuln/WeakKeys/Expiring at
/// all. The two-line danger-first header must surface every non-zero danger
/// metric at the minimum supported width.
#[test]
fn crypto_header_surfaces_danger_counts_at_80_cols() {
    use crate::model::{
        AlgorithmProperties, CertificateProperties, CryptoAssetType, CryptoMaterialState,
        CryptoMaterialType, CryptoPrimitive, CryptoProperties, RelatedCryptoMaterialProperties,
    };
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let mut add = |name: &str, cp: CryptoProperties| {
        let mut c = Component::new(name.to_string(), format!("{name}-ref"));
        c.component_type = crate::model::ComponentType::Cryptographic;
        c.crypto_properties = Some(Box::new(cp));
        sbom.components
            .insert(CanonicalId::from_name_version(name, None), c);
    };
    add(
        "MD5",
        CryptoProperties::new(CryptoAssetType::Algorithm)
            .with_algorithm_properties(AlgorithmProperties::new(CryptoPrimitive::Hash)),
    );
    add(
        "RSA-2048",
        CryptoProperties::new(CryptoAssetType::Algorithm).with_algorithm_properties(
            AlgorithmProperties::new(CryptoPrimitive::Pke).with_nist_quantum_security_level(0),
        ),
    );
    add(
        "expired-cert",
        CryptoProperties::new(CryptoAssetType::Certificate).with_certificate_properties(
            CertificateProperties::new()
                .with_not_valid_after(jiff::Timestamp::now() - crate::utils::time::days(30)),
        ),
    );
    add(
        "expiring-cert",
        CryptoProperties::new(CryptoAssetType::Certificate).with_certificate_properties(
            CertificateProperties::new()
                .with_not_valid_after(jiff::Timestamp::now() + crate::utils::time::days(30)),
        ),
    );
    add(
        "compromised-key",
        CryptoProperties::new(CryptoAssetType::RelatedCryptoMaterial)
            .with_related_crypto_material_properties(
                RelatedCryptoMaterialProperties::new(CryptoMaterialType::PrivateKey)
                    .with_state(CryptoMaterialState::Compromised),
            ),
    );
    add(
        "small-key",
        CryptoProperties::new(CryptoAssetType::RelatedCryptoMaterial)
            .with_related_crypto_material_properties(
                RelatedCryptoMaterialProperties::new(CryptoMaterialType::PrivateKey)
                    .with_size(1024),
            ),
    );

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Cbom);
    app.active_tab = ViewTab::Crypto;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    for token in [
        "Compromised:1",
        "Weak:1",
        "QVuln:1",
        "Expired:1",
        "WeakKeys:1",
        "Expiring:1",
    ] {
        assert!(
            text.contains(token),
            "danger header must surface {token}:\n{text}"
        );
    }
}

/// The single-SBOM License tab previously threw away the engine's pairwise
/// SPDX conflicts; the list header must count them and the detail panel must
/// name the clashing pair.
#[test]
fn license_tab_surfaces_compat_conflicts() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    for (name, lic) in [("gpl-lib", "GPL-2.0-only"), ("apache-lib", "Apache-2.0")] {
        let mut comp =
            Component::new(name.to_string(), format!("{name}-ref")).with_version("1.0".to_string());
        comp.licenses
            .add_declared(crate::model::LicenseExpression::new(lic.to_string()));
        sbom.components
            .insert(CanonicalId::from_name_version(name, None), comp);
    }
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Licenses;
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("conflicts"),
        "list header must count conflicts:\n{text}"
    );
    assert!(
        text.contains("Compatibility"),
        "detail panel must render the Compatibility section:\n{text}"
    );
    insta::assert_snapshot!("view_licenses_conflicts_120x40", text);
}

/// All eight CBOM/AI tabs must render the enhanced empty state (icon +
/// centered reason) instead of an unstyled paragraph.
#[test]
fn empty_cbom_and_ai_tabs_use_enhanced_empty_state() {
    pin_theme();
    for (tab, reason) in [
        (ViewTab::Crypto, "CycloneDX 1.6+"),
        (ViewTab::Algorithms, "CycloneDX 1.6+"),
        (ViewTab::Certificates, "CycloneDX 1.6+"),
        (ViewTab::Keys, "CycloneDX 1.6+"),
        (ViewTab::Protocols, "CycloneDX 1.6+"),
        (ViewTab::PqcCompliance, "cryptoProperties"),
        (ViewTab::Models, "machine-learning-model"),
        (ViewTab::Datasets, "data components"),
    ] {
        let profile = if matches!(tab, ViewTab::Models | ViewTab::Datasets) {
            crate::model::BomProfile::AiBom
        } else {
            crate::model::BomProfile::Cbom
        };
        let mut app = ViewApp::new(NormalizedSbom::default(), "", profile);
        app.active_tab = tab;
        let text = render_to_text(80, 24, |frame| {
            render(frame, &mut app);
        });
        assert!(
            text.contains(reason),
            "{tab:?} empty state must explain what data is required:\n{text}"
        );
    }
}

/// Lock one representative enhanced empty state.
#[test]
fn snapshot_cbom_empty_algorithms() {
    pin_theme();
    let mut app = ViewApp::new(
        NormalizedSbom::default(),
        "",
        crate::model::BomProfile::Cbom,
    );
    app.active_tab = ViewTab::Algorithms;
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    insta::assert_snapshot!("cbom_empty_algorithms_80x24", text);
}

/// Regression: regex search was unavailable in view mode. Ctrl+R toggles the
/// mode, the badge + hint render, and invalid patterns surface an error.
#[test]
fn view_global_search_ctrl_r_toggles_regex() {
    pin_theme();
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL),
    );
    assert_eq!(
        app.search_state.mode,
        crate::tui::app_states::SearchMode::Regex
    );
    for c in "ax.*s".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    assert!(
        app.search_state
            .results
            .iter()
            .any(|r| matches!(r, crate::tui::view::app::SearchResult::Component { name, .. } if name == "axios")),
        "regex 'ax.*s' must match axios: {:?}",
        app.search_state.results.len()
    );

    // Invalid pattern sets the error and empties results.
    for _ in 0..5 {
        handle_key_event(&mut app, key(KeyCode::Backspace));
    }
    handle_key_event(&mut app, key(KeyCode::Char('(')));
    handle_key_event(&mut app, key(KeyCode::Char('(')));
    assert!(app.search_state.search_error.is_some(), "error must be set");
    assert!(app.search_state.results.is_empty());

    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("[regex]") && text.contains("invalid pattern"),
        "badge + error must render:\n{text}"
    );
    insta::assert_snapshot!("view_search_overlay_error_80x24", text);
}

/// The view-mode '?' help overlay scrolls: the render measures the ceiling
/// through the shared render_shortcuts_overlay and writes help_max_scroll
/// back (src/tui/view/ui.rs), then j/k and Up/Down step help_scroll clamped
/// to it (src/tui/view/events.rs:225-230); reopening resets the offset.
#[test]
fn view_help_overlay_scrolls_and_clamps() {
    pin_theme();
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert!(app.show_help);
    let text = render_to_text(80, 24, |frame| {
        render(frame, &mut app);
    });
    assert!(
        app.help_max_scroll > 0,
        "the View shortcuts content must clip at 80x24 and write a scroll range back:\n{text}"
    );
    assert!(
        text.contains("more"),
        "the clipped overlay must advertise its hidden rows:\n{text}"
    );

    handle_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(
        app.help_scroll, 1,
        "j must scroll the view help overlay down"
    );
    handle_key_event(&mut app, key(KeyCode::Up));
    assert_eq!(app.help_scroll, 0, "Up must scroll back");
    for _ in 0..500 {
        handle_key_event(&mut app, key(KeyCode::Down));
    }
    assert_eq!(
        app.help_scroll, app.help_max_scroll,
        "scrolling must clamp to the measured ceiling, not run away"
    );

    // Close and reopen: toggle_help resets the offset.
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert!(!app.show_help);
    handle_key_event(&mut app, key(KeyCode::Char('?')));
    assert_eq!(app.help_scroll, 0, "reopening must reset the scroll offset");
}

/// View-mode Ctrl+R (global search, src/tui/view/events.rs handle_search_key)
/// must announce the toggle with the same 'Search mode: ...' status message
/// as every other surface.
#[test]
fn view_ctrl_r_sets_search_mode_status() {
    let mut app = demo_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    assert!(app.search_state.active);
    let ctrl_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
    handle_key_event(&mut app, ctrl_r);
    assert_eq!(
        app.status_message.as_deref(),
        Some("Search mode: regex"),
        "view-mode Ctrl+R must set the status message"
    );
    handle_key_event(&mut app, ctrl_r);
    assert_eq!(
        app.status_message.as_deref(),
        Some("Search mode: substring"),
        "toggling back must announce substring mode"
    );
}

/// The compact/tall threshold counts the license section's true minimum as 3
/// rows (required = 8+8+8+eco_height+3 in render_stats_panel,
/// src/tui/view/views/overview.rs), so an EOL-enriched SBOM at 120x40 keeps
/// the richer stacked bordered panels instead of flapping into compact mode.
#[test]
fn overview_eol_enriched_keeps_stacked_panels_at_120x40() {
    let mut app = demo_view_app(ViewTab::Overview);
    app.stats.eol_enriched = true;
    app.stats.eol_count = 2;
    app.stats.eol_approaching_count = 1;
    app.stats.eol_security_only_count = 1;
    app.stats.eol_supported_count = 8;
    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    // Stacked layout markers: the bordered EOL panel title carries the
    // at-risk count in parens; the ecosystem panel is a bordered title.
    assert!(
        text.contains(" End-of-Life Status ("),
        "EOL-enriched 120x40 must render the stacked bordered EOL panel:\n{text}"
    );
    assert!(
        text.contains(" Ecosystem Distribution "),
        "EOL-enriched 120x40 must render the stacked Ecosystem panel:\n{text}"
    );
    // Compact-mode idiom: '── <title> ──' section headers inside one panel.
    assert!(
        !text.contains("\u{2500}\u{2500} Vulnerability Severity \u{2500}\u{2500}"),
        "120x40 with EOL data must not flap into the compact section-header layout:\n{text}"
    );
}

/// In VIEW mode, clicking the «/» overflow markers selects the adjacent
/// hidden tab (PrevMarker/NextMarker arms of handle_tab_click in
/// src/tui/view/events.rs, sharing the window geometry stashed by the render).
#[test]
fn view_tab_marker_clicks_select_adjacent_hidden_tabs() {
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
    use unicode_width::UnicodeWidthStr;

    let click = |app: &mut ViewApp, column: u16| {
        handle_mouse_event(
            app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row: 2,
                modifiers: KeyModifiers::empty(),
            },
        );
    };

    // « (PrevMarker): a right-side tab at 80 cols clips earlier tabs.
    let mut app = demo_view_app(ViewTab::Compliance);
    let tabs = ViewTab::tabs_for_profile(app.bom_profile);
    let _ = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        app.tab_window.clipped_left,
        "Compliance at 80 cols must clip earlier tabs: {:?}",
        app.tab_window
    );
    let before = app.tab_window.start;
    click(&mut app, 0); // the « marker cell
    assert_eq!(
        app.active_tab,
        tabs[before - 1],
        "\u{ab} click must select the tab just left of the window"
    );

    // » (NextMarker): Overview at 80 cols clips trailing tabs.
    let mut app = demo_view_app(ViewTab::Overview);
    let _ = render_to_text(80, 24, |frame| render(frame, &mut app));
    let window = app.tab_window;
    assert!(
        window.clipped_right && window.end < tabs.len(),
        "Overview at 80 cols must clip trailing tabs: {window:?}"
    );
    // Mirror tab_bar_hit_windowed's geometry: optional 2-col « marker, the
    // visible labels joined by 3-col dividers, then the 2-col » marker.
    let mut cursor: u16 = if window.clipped_left { 2 } else { 0 };
    for (i, tab) in tabs.iter().enumerate().take(window.end).skip(window.start) {
        let label = format!("[{}] {} ", i + 1, tab.title());
        cursor += UnicodeWidthStr::width(label.as_str()) as u16;
        if i + 1 != window.end {
            cursor += 3;
        }
    }
    click(&mut app, cursor);
    assert_eq!(
        app.active_tab, tabs[window.end],
        "\u{bb} click must select the tab just right of the window"
    );
}

/// Both terminal branches of render_violation_detail
/// (src/tui/view/views/pqc_compliance.rs): an overflowing detail pane must
/// flag hidden lines explicitly, and a violation-free algorithm must render
/// the Compliant line instead of an empty pane.
#[test]
fn pqc_detail_pane_overflow_marker_and_compliant_branch() {
    // X25519 (index 7 -- component order is pinned by the
    // cbom_pqc_compliance snapshots) FAILs both CNSA 2.0 and NIST PQC, so its
    // detail (>= 2 violations x 4 lines each) overflows the pane, whose inner
    // height is squeezed to 4 rows at 80x24.
    let mut app = cbom_view_app(ViewTab::PqcCompliance);
    app.pqc_selected = 7;
    let text = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        text.contains("\u{250c} X25519 "),
        "detail pane must be titled for the selected algorithm (fixture index drift?):\n{text}"
    );
    assert!(
        text.contains("more lines \u{2014} press e to export the full report"),
        "overflowing violation detail must render the explicit truncation marker \
         (pointing at export — the CBOM profile has no Compliance tab) instead of \
         clipping silently:\n{text}"
    );

    // AES-256-GCM (index 5) has ZERO violations of any severity (CNSA emits
    // only Errors and its cell is PASS; NIST emits nothing for a level-1,
    // non-broken, non-PQC-family algorithm).
    let mut app = cbom_view_app(ViewTab::PqcCompliance);
    app.pqc_selected = 5;
    let text = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        text.contains("\u{250c} AES-256-GCM "),
        "detail pane must be titled for the selected algorithm (fixture index drift?):\n{text}"
    );
    assert!(
        text.contains("Compliant \u{2014} no violations for this algorithm"),
        "violation-free algorithms must render the Compliant branch:\n{text}"
    );
    assert!(
        !text.contains("more lines"),
        "the truncation marker must not render when the detail fits:\n{text}"
    );
}

/// The CNSA 2.0 PASS/FAIL cell keys off Error-severity violations only
/// (src/tui/view/views/pqc_compliance.rs): a Warning naming the algorithm
/// must not flip the cell (or the header verdict) to FAIL.
#[test]
fn pqc_cnsa_cell_ignores_non_error_violations() {
    use crate::quality::{
        ComplianceLevel, ComplianceResult, Violation, ViolationCategory, ViolationSeverity,
    };
    pin_theme();

    let algo_x_app = |severity: ViolationSeverity| -> ViewApp {
        let mut sbom = NormalizedSbom::default();
        let mut comp = Component::new("ALGO-X".to_string(), "algo-x-ref".to_string());
        comp.component_type = crate::model::ComponentType::Cryptographic;
        comp.crypto_properties = Some(Box::new(crate::model::CryptoProperties::new(
            crate::model::CryptoAssetType::Algorithm,
        )));
        sbom.components
            .insert(CanonicalId::from_name_version("ALGO-X", None), comp);
        let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Cbom);
        app.active_tab = ViewTab::PqcCompliance;
        // Pre-seed the cache: ensure_compliance_results is a no-op when Some,
        // so the render sees exactly one CNSA violation of the given severity.
        // (check_cnsa2 emits only Errors today, so no fixture can drive this.)
        app.compliance_results = Some(vec![
            ComplianceResult::new(
                ComplianceLevel::Cnsa2,
                vec![Violation {
                    severity,
                    category: ViolationCategory::CryptographyInfo,
                    message: "advisory note about parameter choice".to_string(),
                    element: Some("ALGO-X".to_string()),
                    requirement: "advisory requirement".to_string(),
                    rule_id: "TEST-CNSA-PROBE",
                    component_id: None,
                    counts: None,
                    standard_refs: Cow::Borrowed(&[]),
                    remediation: None,
                    finding_detail: None,
                    severity_override: None,
                    deadline: None,
                    field: None,
                    observed: None,
                }],
            ),
            ComplianceResult::new(ComplianceLevel::NistPqc, vec![]),
        ]);
        app
    };

    let mut app = algo_x_app(ViolationSeverity::Warning);
    let text = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        text.contains("ALGO-X"),
        "precondition: the algorithm row must render:\n{text}"
    );
    assert!(
        text.contains("PASS"),
        "the CNSA/NIST cells must show PASS for a Warning-only violation:\n{text}"
    );
    assert!(
        !text.contains("FAIL"),
        "a Warning-severity CNSA violation must not flip the cell to FAIL:\n{text}"
    );
    assert!(
        !text.contains("NON-COMPLIANT"),
        "a Warning must not flip the header verdict:\n{text}"
    );

    let mut app = algo_x_app(ViolationSeverity::Error);
    let text = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        text.contains("FAIL"),
        "an Error-severity CNSA violation naming the algorithm must flip the cell to FAIL:\n{text}"
    );
}

/// Hard-pins the AI-Readiness clamp bound with a constant instead of the
/// self-oracle: the BSI fixture has 11 checks vs 4 recommendations, so
/// go_last must land on 10 (checks - 1). ai_readiness_navigation_scrolls_
/// and_clamps asserts against ai_readiness_max_scroll() itself, so a
/// regression of that function to recommendations.len()-1 passes it.
#[test]
fn ai_readiness_go_last_scrolls_to_checks_bound() {
    let mut app = aibom_view_app(ViewTab::AiReadiness);
    app.go_last();
    assert_eq!(
        app.ai_readiness_scroll, 10,
        "max scroll must be the LONGER list (11 checks) - 1, not 4 recommendations - 1"
    );
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    // Table-only needle: the checks row carries a Weight cell (the raw 0.12
    // is renormalized across all checks before display, so don't pin the
    // number), while the rec-pane line for the same check
    // ('[P2] [Completeness] [AI-011] ..') has no weight column.
    assert!(
        text.lines()
            .any(|l| l.contains("AI-011") && l.contains('%')),
        "at max scroll the checks TABLE must reveal the last check row (AI-011 with its weight cell):\n{text}"
    );
    assert!(
        !text.lines().any(|l| l.contains("AI-001")),
        "at max scroll the first check row must have scrolled off (offset not driving the table?):\n{text}"
    );
}

/// The shared AI-Readiness offset must be clamped PER PANE
/// (src/tui/shared/quality.rs render_ai_readiness_summary): at max scroll
/// (10) the 9-line recommendations paragraph must clamp to its own list
/// (offset 3) instead of scrolling into blank space.
#[test]
fn ai_readiness_rec_pane_clamps_to_its_own_length_at_max_scroll() {
    let mut app = aibom_view_app(ViewTab::AiReadiness);
    app.go_last(); // shared offset 10 for 11 checks; recs pane has only 4 items
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("Recommendations (4)"),
        "precondition: the recommendations pane must render:\n{text}"
    );
    // Bracketed rec-pane-only format: the checks table renders 'AI-009'
    // without brackets, so this needle cannot be satisfied by the table.
    // With impact-sorted recommendations, AI-009 (+7.3pts) sits at the bottom.
    assert!(
        text.contains("[P2] [Completeness] [AI-009]"),
        "the recommendations pane must still show content at max checks scroll \
         (an unclamped shared offset of 10 blanks the 9-line pane):\n{text}"
    );
}

/// The AI-BOM Quality tab routes to the same AI-readiness summary renderer
/// and must scroll its checks table via quality_state.scroll_offset
/// (src/tui/view/views/quality.rs), not a hardcoded 0.
#[test]
fn aibom_quality_tab_scroll_offset_drives_checks_table() {
    let mut app = aibom_view_app(ViewTab::Quality);
    let top = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        top.contains("AI Readiness Checks"),
        "AI-BOM Quality tab must route to the AI-readiness renderer:\n{top}"
    );
    // AI-010 passes on the BSI fixture, so it is absent from the 4-item
    // recommendations pane; at offset 0 the table shows AI-001..AI-008 only.
    assert!(
        !top.contains("AI-010"),
        "precondition: AI-010 must sit below the checks-table fold at offset 0:\n{top}"
    );

    app.quality_state.scroll_offset = 8;
    let scrolled = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert_ne!(
        top, scrolled,
        "quality_state.scroll_offset must drive the AI-BOM Quality checks table (hardcoded 0 regression)"
    );
    assert!(
        scrolled.contains("AI-010"),
        "offset 8 must reveal the below-the-fold AI-010 check row:\n{scrolled}"
    );
}

/// When every danger metric is zero the crypto header must render the
/// success 'No crypto risk flags' line instead of an empty first line
/// (src/tui/view/views/crypto.rs render_header danger.is_empty() branch).
#[test]
fn crypto_header_renders_all_clear_when_no_danger_metrics() {
    use crate::model::{AlgorithmProperties, CryptoAssetType, CryptoPrimitive, CryptoProperties};
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let mut comp = Component::new("ML-KEM-1024".to_string(), "ml-kem-ref".to_string());
    comp.component_type = crate::model::ComponentType::Cryptographic;
    // Level 5 => quantum-safe (not QVuln); name is not weak-by-name; Kem is
    // not the hybrid Combiner primitive; no certs/keys exist — so every
    // CryptographyMetrics danger counter stays 0.
    comp.crypto_properties = Some(Box::new(
        CryptoProperties::new(CryptoAssetType::Algorithm).with_algorithm_properties(
            AlgorithmProperties::new(CryptoPrimitive::Kem).with_nist_quantum_security_level(5),
        ),
    ));
    sbom.components
        .insert(CanonicalId::from_name_version("ML-KEM-1024", None), comp);
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Cbom);
    app.active_tab = ViewTab::Crypto;
    let text = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        text.contains("No crypto risk flags"),
        "an all-clear CBOM must render the success line, not an empty first header row:\n{text}"
    );
    for token in [
        "Compromised:",
        "Weak:",
        "QVuln:",
        "Expired:",
        "WeakKeys:",
        "Expiring:",
        "HybridPQC:",
    ] {
        assert!(
            !text.contains(token),
            "zero-count danger token {token} must be omitted from the header:\n{text}"
        );
    }
    assert!(
        text.contains("Quantum:"),
        "the neutral counts line must still render under the all-clear line:\n{text}"
    );
}

// ============================================================================
// Yank correctness + key-policy regression tests (findings 3/20/119/157,
// 2/135, 105/190, 106, 109, 147): 'y' must copy the item the user SEES, and
// j/k/e/y/l/digits keep their app-wide meanings on every tab.
// ============================================================================

use crate::tui::view::events::get_yank_text;

/// Two components, one vuln each (Critical 10.0 / High 7.2) — renders as two
/// collapsed component groups on the Vulnerabilities tab.
fn two_group_vuln_app() -> ViewApp {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    for (name, cve, score, sev) in [
        ("log4j", "CVE-2021-44228", 10.0_f32, Severity::Critical),
        ("lodash", "CVE-2021-23337", 7.2_f32, Severity::High),
    ] {
        let mut comp =
            Component::new(name.to_string(), format!("{name}-ref")).with_version("1.0.0".into());
        let mut vuln = VulnerabilityRef::new(cve.to_string(), VulnerabilitySource::Nvd);
        vuln.severity = Some(sev);
        vuln.cvss.push(crate::model::CvssScore::new(
            crate::model::CvssVersion::V31,
            score,
        ));
        vuln.affected_versions.push("1.0.0".to_string());
        comp.vulnerabilities.push(vuln);
        sbom.components
            .insert(CanonicalId::from_name_version(name, None), comp);
    }
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Vulnerabilities;
    app
}

/// Licenses yank must resolve through the SAME count-desc display list the
/// table renders (old code re-sorted alphabetically and dropped "Unknown",
/// so the footer offered Apache-2.0 while MIT was selected).
#[test]
fn yank_follows_displayed_selection_on_licenses() {
    let mut app = demo_view_app(ViewTab::Licenses);
    render_to_text(120, 40, |frame| render(frame, &mut app));

    // Display order (count-desc): MIT(6), Apache-2.0(2), Unknown(1).
    assert_eq!(get_yank_text(&app).as_deref(), Some("MIT"));
    handle_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(get_yank_text(&app).as_deref(), Some("Apache-2.0"));
    handle_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(
        get_yank_text(&app).as_deref(),
        Some("Unknown"),
        "the synthetic Unknown bucket is part of the display list and must be yankable"
    );
}

/// Vulnerabilities yank must resolve through the grouped display list: group
/// headers copy the group label, vuln rows copy that row's CVE id.
#[test]
fn yank_follows_displayed_selection_on_vulnerabilities() {
    let mut app = two_group_vuln_app();
    render_to_text(120, 40, |frame| render(frame, &mut app));

    // Row 0 is the first (Critical) group header — copying it yields the label.
    let first = get_yank_text(&app).expect("group header row must be yankable");
    assert!(
        first.contains("log4j"),
        "group-header yank must be the group label, got {first:?}"
    );

    // Expand all groups, move onto the vuln row, and yank the CVE id.
    handle_key_event(&mut app, key(KeyCode::Char('E')));
    render_to_text(120, 40, |frame| render(frame, &mut app));
    handle_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(
        get_yank_text(&app).as_deref(),
        Some("CVE-2021-44228"),
        "vuln-row yank must be the displayed row's CVE id"
    );
}

/// CBOM tabs: yank must index the per-tab filtered+sorted list, not the raw
/// mixed crypto-component walk (which offered "ML-KEM-1024" on every tab).
#[test]
fn yank_follows_displayed_selection_on_cbom_tabs() {
    let (sbom, profile) = crate::tui::test_support::cbom_single();
    let mut app = ViewApp::new(sbom, crate::tui::test_support::CBOM, profile);

    // Algorithms tab: default sort is by name — expected order derived
    // independently of the code under test.
    use crate::model::{ComponentType, CryptoAssetType};
    let mut algo_names: Vec<String> = app
        .sbom
        .components
        .values()
        .filter(|c| {
            c.component_type == ComponentType::Cryptographic
                && c.crypto_properties
                    .as_ref()
                    .is_some_and(|cp| cp.asset_type == CryptoAssetType::Algorithm)
        })
        .map(|c| c.name.clone())
        .collect();
    algo_names.sort();
    assert!(
        algo_names.len() >= 2,
        "fixture must have several algorithms"
    );

    app.active_tab = ViewTab::Algorithms;
    render_to_text(120, 40, |frame| render(frame, &mut app));
    assert_eq!(get_yank_text(&app).as_deref(), Some(algo_names[0].as_str()));
    handle_key_event(&mut app, key(KeyCode::Char('j')));
    assert_eq!(get_yank_text(&app).as_deref(), Some(algo_names[1].as_str()));

    // Keys tab: the yanked item must actually BE key material, not an
    // algorithm that happens to share the raw-list index.
    app.active_tab = ViewTab::Keys;
    render_to_text(120, 40, |frame| render(frame, &mut app));
    let yanked = get_yank_text(&app).expect("keys tab has a selection");
    let is_key_material = app.sbom.components.values().any(|c| {
        c.name == yanked
            && c.crypto_properties
                .as_ref()
                .is_some_and(|cp| cp.asset_type == CryptoAssetType::RelatedCryptoMaterial)
    });
    assert!(
        is_key_material,
        "Keys-tab yank must name key material, got {yanked:?}"
    );
}

/// A selected tree GROUP row must yank its label instead of reporting
/// "Nothing selected to copy" (finding 147).
#[test]
fn yank_on_tree_group_row_copies_group_label() {
    let mut app = demo_view_app(ViewTab::Tree);
    render_to_text(120, 40, |frame| render(frame, &mut app));
    // Row 0 in the demo fixture is the "npm" ecosystem group.
    assert_eq!(get_yank_text(&app).as_deref(), Some("npm"));
}

/// 'e' must open the export dialog on EVERY tab; Dependencies fold-all moved
/// to x/X (finding 106).
#[test]
fn e_exports_and_x_folds_on_dependencies() {
    let mut app = demo_view_app(ViewTab::Dependencies);
    render_to_text(120, 40, |frame| render(frame, &mut app));

    handle_key_event(&mut app, key(KeyCode::Char('e')));
    assert!(app.show_export, "'e' on Dependencies must open export");
    handle_key_event(&mut app, key(KeyCode::Esc));
    assert!(!app.show_export);

    handle_key_event(&mut app, key(KeyCode::Char('x')));
    assert!(
        !app.dependency_state.expanded.is_empty(),
        "'x' expands all dependency nodes"
    );
    handle_key_event(&mut app, key(KeyCode::Char('X')));
    assert!(
        app.dependency_state.expanded.is_empty(),
        "'X' collapses all dependency nodes"
    );
}

/// }/{ jump between vuln group headers; Tab keeps switching app tabs
/// (the old Tab-guarded group-jump arms were unreachable dead code).
#[test]
fn group_jump_keys_work_and_tab_still_switches_tabs() {
    let mut app = two_group_vuln_app();
    render_to_text(120, 40, |frame| render(frame, &mut app));

    assert_eq!(app.vuln_state.selected, 0);
    handle_key_event(&mut app, key(KeyCode::Char('}')));
    assert_eq!(
        app.vuln_state.selected, 1,
        "}} jumps to the next group header"
    );
    handle_key_event(&mut app, key(KeyCode::Char('{')));
    assert_eq!(app.vuln_state.selected, 0, "{{ jumps back");

    handle_key_event(&mut app, key(KeyCode::Tab));
    assert_ne!(
        app.active_tab,
        ViewTab::Vulnerabilities,
        "Tab must still switch app tabs on the Vulnerabilities tab"
    );
}

/// The legend's "Press any key to close" must be literally true (finding 109).
#[test]
fn legend_closes_on_any_key() {
    let mut app = demo_view_app(ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Char('l')));
    assert!(app.show_legend);
    handle_key_event(&mut app, key(KeyCode::Char('z')));
    assert!(!app.show_legend, "any key must close the legend");
}

/// The zero-data empty state must be neutral and actionable, not a
/// celebration: absence of data is not proof of absence of vulnerabilities.
#[test]
fn vuln_empty_state_is_neutral_not_celebratory() {
    pin_theme();
    let mut sbom = NormalizedSbom::default();
    let comp = Component::new("leftpad".to_string(), "leftpad-ref".to_string())
        .with_version("1.0.0".to_string());
    sbom.components
        .insert(CanonicalId::from_name_version("leftpad", None), comp);
    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Vulnerabilities;

    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("No vulnerability data in this document"),
        "empty state must describe missing DATA:\n{text}"
    );
    assert!(
        text.contains("enrich"),
        "empty state must point at the enrich/VEX remedy:\n{text}"
    );
    assert!(
        !text.contains("Great news"),
        "celebratory wording must be gone:\n{text}"
    );
}

/// Group rows must show their max CVSS in the CVSS column — never a clipped
/// "max:1" for a 10.0 inside the ID cell (findings 5/140/182) — and a vuln
/// without a fix must show an em-dash under "Fix", not its affected version
/// (finding 6).
#[test]
fn group_max_cvss_and_fix_column_are_honest() {
    let mut app = two_group_vuln_app();
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));

    assert!(
        !text.contains("max:"),
        "the clipped-prone 'max:' suffix must not render:\n{text}"
    );
    assert!(
        text.contains("10.0"),
        "the group's max CVSS must render in the CVSS column:\n{text}"
    );

    // Expand groups and check the vuln row's Fix cell.
    handle_key_event(&mut app, key(KeyCode::Char('E')));
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    let row = text
        .lines()
        .find(|l| l.contains("CVE-2021-44228") && l.contains('\u{2500}'))
        .unwrap_or_else(|| panic!("expanded vuln row must render:\n{text}"));
    assert!(
        row.contains('\u{2014}'),
        "no-fix vulns must show an em-dash under Fix, got: {row}"
    );
    assert!(
        !row.contains("1.0.0"),
        "the AFFECTED version must not masquerade as a fix: {row}"
    );
}

/// The Licenses summary strip must label its units (components vs licenses).
#[test]
fn licenses_summary_strip_labels_units() {
    let mut app = demo_view_app(ViewTab::Licenses);
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("components: "),
        "risk glyphs must be labelled as component counts:\n{text}"
    );
    assert!(
        text.contains("3 licenses"),
        "the right side must be labelled as a license count:\n{text}"
    );
}

/// Overview "By Type" must respect declared CycloneDX types: the npm demo
/// fixture is libraries + an application, not "Other Files 100%".
#[test]
fn tree_stats_by_type_uses_declared_types() {
    let mut app = demo_view_app(ViewTab::Tree);
    render_to_text(120, 40, |frame| render(frame, &mut app));
    // Move off the group header: the Component Statistics panel (with the
    // "By Type" chart) renders while the cursor is on a component row with
    // no component inspected.
    handle_key_event(&mut app, key(KeyCode::Char('j')));
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("Libraries"),
        "declared library components must bucket as Libraries:\n{text}"
    );
    assert!(
        !text.contains("Other Files"),
        "npm components must not fall into the filename heuristic:\n{text}"
    );
}

/// One-ecosystem SBOMs must show that ecosystem's bar — not a lone
/// "Other N more" rollup (findings 10/44) — and the Unknown license bucket
/// must not count as a unique license (finding 52).
#[test]
fn overview_distributions_are_labelled_and_complete() {
    let mut app = demo_view_app(ViewTab::Overview);
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("npm"),
        "the only ecosystem must render its own bar:\n{text}"
    );
    // demo fixture: MIT + Apache-2.0 declared, 1 unlicensed component.
    assert!(
        text.contains("2") && text.contains("Unique Licenses"),
        "unique-license count must exclude the Unknown bucket:\n{text}"
    );
    assert!(
        text.contains("unlicensed:"),
        "unlicensed components get their own labelled line:\n{text}"
    );
}

/// SPDX 3 `profileConformance` renders as the document's profiles, not as
/// a distribution classification: until v0.4.0 the parser stored the
/// profiles in the TLP field, so they showed as "Distribution".
#[test]
fn overview_shows_spdx3_profiles_apart_from_the_distribution() {
    let mut app = demo_view_app(ViewTab::Overview);
    app.sbom.document.profile_conformance = vec![
        "core".to_string(),
        "software".to_string(),
        "security".to_string(),
    ];
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("Profiles:     core, software, security"),
        "the declared profiles get their own line:\n{text}"
    );
    assert!(
        !text.contains("Distribution:"),
        "no distribution classification is shown:\n{text}"
    );
}

/// Models tab: training datasets referenced by bom-ref must resolve to the
/// referenced component's name (findings 39/189), the section header must
/// say what it is, and K/J must scroll the detail pane (finding 46).
#[test]
fn model_detail_resolves_dataset_refs_and_scrolls() {
    let mut app = aibom_view_app(ViewTab::Models);
    let text = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        text.contains("product-reviews-1M"),
        "dataset bom-ref must resolve to the component name:\n{text}"
    );
    assert!(
        text.contains("Model Card"),
        "section header must be contextual, not 'ML / Dataset':\n{text}"
    );
    assert!(
        !text.contains("ML / Dataset"),
        "generic section header must be gone:\n{text}"
    );

    // K/J scrolling: at 80x24 the model card overflows; J must reveal content.
    let before = render_to_text(80, 24, |frame| render(frame, &mut app));
    handle_key_event(&mut app, key(KeyCode::Char('J')));
    let after = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert_ne!(before, after, "J must scroll the model detail pane");
}

/// A component that states one licence twice (tools that list a licence per
/// file do) was counted twice for it, so a licence could have more
/// components than the SBOM has. The Overview drew a bar longer than its
/// track for it and took the difference of the two lengths: a panic, on the
/// first screen of `view`.
#[test]
fn overview_draws_a_license_stated_twice_by_one_component() {
    use crate::model::{
        CanonicalId, Component, DocumentMetadata, LicenseExpression, NormalizedSbom,
    };

    pin_theme();
    let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
    let mut twice = Component::new("alpha".to_string(), "alpha".to_string());
    for _ in 0..3 {
        twice
            .licenses
            .add_declared(LicenseExpression::new("MIT".to_string()));
    }
    sbom.components
        .insert(CanonicalId::from_name_version("alpha", None), twice);
    sbom.components.insert(
        CanonicalId::from_name_version("beta", None),
        Component::new("beta".to_string(), "beta".to_string()),
    );

    let mut app = ViewApp::new(sbom, "", crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Overview;
    for (width, height) in [(80, 24), (120, 40), (200, 60)] {
        let text = render_to_text(width, height, |frame| render(frame, &mut app));
        assert!(text.contains("MIT"), "{width}x{height}:\n{text}");
    }
    assert_eq!(
        app.stats.license_counts.get("MIT"),
        Some(&1),
        "one component has the licence"
    );

    // A bar is never longer than its track, whatever the counts say.
    app.stats.license_counts.insert("MIT".to_string(), 9);
    for (width, height) in [(80, 24), (120, 40)] {
        let text = render_to_text(width, height, |frame| render(frame, &mut app));
        assert!(text.contains("MIT"), "{width}x{height}:\n{text}");
    }
}

/// Searching the Source tab for a character of two or more bytes closed the
/// TUI: the highlight stepped one byte past the start of each match and
/// sliced the line inside the character.
#[test]
fn source_search_for_a_non_ascii_character_keeps_the_tui_open() {
    const RAW: &str = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "components": [
    { "type": "library", "name": "café-crème", "version": "1.0.0" },
    { "type": "library", "name": "名前テスト", "version": "2.0.0" }
  ]
}"#;
    pin_theme();
    let sbom = crate::parsers::parse_sbom_str(RAW).expect("the SBOM parses");
    let mut app = ViewApp::new(sbom, RAW, crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Source;

    // Tree view with every node open, then the raw view: the same highlight
    // runs over the rows of both.
    app.source_state.expand_all();
    for raw_view in [false, true] {
        if raw_view {
            handle_key_event(&mut app, key(KeyCode::Char('v')));
        }
        for query in ["é", "テス", "crè"] {
            handle_key_event(&mut app, key(KeyCode::Char('/')));
            for ch in query.chars() {
                handle_key_event(&mut app, key(KeyCode::Char(ch)));
            }
            assert!(
                !app.source_state.search_matches.is_empty(),
                "{query} is in the source (raw view: {raw_view})"
            );
            for (width, height) in [(80, 24), (120, 40)] {
                let text = render_to_text(width, height, |frame| render(frame, &mut app));
                assert!(
                    text.contains("café"),
                    "{query} at {width}x{height}, raw view: {raw_view}:\n{text}"
                );
            }
            // Leave the search with its highlight on, draw, then clear it.
            handle_key_event(&mut app, key(KeyCode::Enter));
            let _ = render_to_text(120, 40, |frame| render(frame, &mut app));
            handle_key_event(&mut app, key(KeyCode::Char('/')));
            handle_key_event(&mut app, key(KeyCode::Esc));
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The two apps answer the shared keys alike
// ─────────────────────────────────────────────────────────────────────────────
//
// `diff` and `view` are two apps by design. The keys that are not about a
// tab (help, export, legend, search, Esc, quit) must still do the same in
// both, or a user learns the tool twice. Each app is driven with the same
// keys and the two are compared on what a user can see of the result.

/// What a key sequence leaves behind, in terms both apps have.
#[derive(Debug, PartialEq, Eq)]
struct SharedState {
    help: bool,
    export: bool,
    legend: bool,
    search: bool,
    quit: bool,
}

fn diff_after(keys: &[KeyCode]) -> SharedState {
    use crate::tui::test_support::{DEMO_OLD, demo_diff};

    pin_theme();
    let (diff, old, new) = demo_diff();
    let mut app = crate::tui::App::new_diff(diff, old, new, DEMO_OLD, DEMO_NEW);
    app.active_tab = crate::tui::app::TabKind::Summary;
    for code in keys {
        crate::tui::events::handle_key_event(&mut app, key(*code));
    }
    SharedState {
        help: app.overlays.shortcuts.visible,
        export: app.overlays.show_export,
        legend: app.overlays.show_legend,
        search: app.overlays.search.active,
        quit: app.should_quit,
    }
}

fn view_after(keys: &[KeyCode]) -> SharedState {
    let mut app = demo_view_app(ViewTab::Overview);
    for code in keys {
        handle_key_event(&mut app, key(*code));
    }
    SharedState {
        help: app.show_help,
        export: app.show_export,
        legend: app.show_legend,
        search: app.search_state.active,
        quit: app.should_quit,
    }
}

#[test]
fn the_two_apps_answer_the_shared_keys_alike() {
    use KeyCode::{Char, Esc};

    let sequences: &[&[KeyCode]] = &[
        // One key from a fresh app.
        &[Char('?')],
        &[Char('e')],
        &[Char('l')],
        &[Char('/')],
        &[Esc],
        &[Char('q')],
        // An overlay, then the key that closes it.
        &[Char('?'), Esc],
        &[Char('e'), Esc],
        &[Char('l'), Esc],
        &[Char('/'), Esc],
        &[Char('?'), Char('?')],
        &[Char('e'), Char('e')],
        &[Char('l'), Char('l')],
        // `q` under an overlay closes the overlay, not the app.
        &[Char('?'), Char('q')],
        &[Char('e'), Char('q')],
        &[Char('l'), Char('q')],
        // In the search box a letter is text.
        &[Char('/'), Char('q')],
        &[Char('/'), Char('e')],
        // One overlay at a time.
        &[Char('e'), Char('l')],
        &[Char('l'), Char('e')],
        &[Char('?'), Char('e')],
        // Esc twice never quits.
        &[Esc, Esc],
    ];

    let mut differences = Vec::new();
    for keys in sequences {
        let (diff, view) = (diff_after(keys), view_after(keys));
        if diff != view {
            differences.push(format!("{keys:?}\n  diff: {diff:?}\n  view: {view:?}"));
        }
    }
    assert!(
        differences.is_empty(),
        "{} of {} key sequences leave the two apps in different states:\n{}",
        differences.len(),
        sequences.len(),
        differences.join("\n")
    );

    // The comparison sees the keys: each overlay opens in both.
    assert!(diff_after(&[Char('?')]).help && diff_after(&[Char('e')]).export);
    assert!(diff_after(&[Char('l')]).legend && diff_after(&[Char('/')]).search);
    assert!(diff_after(&[Char('q')]).quit && !diff_after(&[Esc]).quit);
}

/// `view` opens on the Tree tab with the first group selected, and the
/// panel beside the tree shows that group's statistics. It found each of
/// the group's components by scanning every component of the SBOM, on
/// every frame: 0.3 s a frame for a group of 6,000, the square of that for
/// more (measured in a debug build).
#[test]
fn a_frame_with_a_large_group_selected_takes_time_in_proportion_to_it() {
    let components: Vec<String> = (0..20_000)
        .map(|i| {
            format!(
                r#"{{"type":"library","bom-ref":"ref-{i}","name":"package-{i}","version":"1.{i}.0","purl":"pkg:npm/package-{i}@1.{i}.0"}}"#
            )
        })
        .collect();
    let raw = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{}]}}"#,
        components.join(",")
    );
    let sbom = crate::parsers::parse_sbom_str(&raw).expect("the document parses");
    let profile = crate::model::BomProfile::detect(&sbom);
    pin_theme();
    let mut app = ViewApp::new(sbom, &raw, profile);
    app.active_tab = ViewTab::Tree;

    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(160, 50))
        .expect("TestBackend terminal");
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("the first frame draws");
    let selected = app
        .get_selected_group_info()
        .map(|(label, children)| (label, children.len()));
    assert_eq!(
        selected.as_ref().map(|(_, children)| *children),
        Some(20_000),
        "the test needs the group of all components selected, not {selected:?}"
    );
    let started = std::time::Instant::now();
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("the second frame draws");
    let took = started.elapsed();

    assert!(
        took < std::time::Duration::from_secs(2),
        "one frame with a group of 20,000 components selected took {took:?}"
    );
}

/// The scroll step of the Source tree kept the cursor inside a window one
/// row taller than the one drawn (it did not count the path line), so at
/// the bottom of a scrolled list the cursor row was shown nowhere.
#[test]
fn the_source_tree_keeps_its_cursor_row_on_screen() {
    let mut app = demo_view_app(ViewTab::Source);
    app.source_state.expand_all();
    let selection = crate::tui::theme::colors().selection;
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 24))
        .expect("TestBackend terminal");
    let mut scrolled = false;
    for step in 0..40 {
        if step > 0 {
            handle_key_event(&mut app, key(KeyCode::Down));
        }
        let frame = terminal
            .draw(|frame| render(frame, &mut app))
            .expect("the frame draws");
        // The source panel is the left 70 % of the tab.
        let rows: Vec<u16> = (0..24u16)
            .filter(|&y| (0..80u16).any(|x| frame.buffer[(x, y)].bg == selection))
            .collect();
        scrolled |= app.source_state.scroll_offset > 0;
        assert_eq!(
            rows.len(),
            1,
            "after {step} presses of Down the cursor (row {} of {}, list scrolled by {}) \
             is on screen rows {rows:?}",
            app.source_state.selected,
            app.source_state.cached_flat_items.len(),
            app.source_state.scroll_offset
        );
    }
    assert!(scrolled, "the test needs a list longer than the panel");
}

/// A click on a row of the Source tab selects that row and gives the list
/// the focus. The view app ignored the click: the tab was left out of the
/// mouse handling because the first row of its list is not at a fixed
/// place.
#[test]
fn a_click_on_a_source_row_selects_that_row() {
    use crate::tui::view::app::FocusPanel;
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};

    // Click on the text `needle` of the last frame, then draw the next one.
    fn click_on(app: &mut ViewApp, needle: &str) {
        let text = render_to_text(120, 40, |frame| render(frame, app));
        let (row, column) = text
            .lines()
            .enumerate()
            .find_map(|(row, line)| {
                line.find(needle)
                    .map(|at| (row as u16, line[..at].chars().count() as u16))
            })
            .unwrap_or_else(|| panic!("{needle} is not on the screen:\n{text}"));
        handle_mouse_event(
            app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row,
                modifiers: KeyModifiers::NONE,
            },
        );
        render_to_text(120, 40, |frame| render(frame, app));
    }
    fn selected_node(app: &ViewApp) -> &str {
        &app.source_state.cached_flat_items[app.source_state.selected].node_id
    }
    fn selected_line(app: &ViewApp) -> &str {
        &app.source_state.raw_lines[app.source_state.selected]
    }

    // The tree.
    let mut app = demo_view_app(ViewTab::Source);
    click_on(&mut app, "specVersion: \"1.5\"");
    assert!(
        selected_node(&app).ends_with("specVersion"),
        "selected {}",
        selected_node(&app)
    );
    click_on(&mut app, "dependencies: []");
    assert!(
        selected_node(&app).ends_with("dependencies"),
        "selected {}",
        selected_node(&app)
    );

    // The list takes the focus from the map; a click on the map leaves the
    // list's selection alone.
    app.focus_panel = FocusPanel::Right;
    click_on(&mut app, "bomFormat: \"CycloneDX\"");
    assert!(selected_node(&app).ends_with("bomFormat"));
    assert_eq!(app.focus_panel, FocusPanel::Left);
    click_on(&mut app, "9 components");
    assert!(selected_node(&app).ends_with("bomFormat"));

    // The text.
    handle_key_event(&mut app, key(KeyCode::Char('v')));
    click_on(&mut app, "\"purl\": \"pkg:npm/lodash@4.17.21\"");
    assert!(
        selected_line(&app).contains("pkg:npm/lodash@4.17.21"),
        "selected {}",
        selected_line(&app)
    );

    // With a region folded, the lines below it are drawn right under its
    // first line: the click selects the line that is drawn, not the one
    // that would be there without the fold.
    click_on(&mut app, "\"components\": [");
    assert!(selected_line(&app).contains("\"components\": ["));
    handle_key_event(&mut app, key(KeyCode::Char('z')));
    assert_eq!(
        app.source_state.folded_lines.len(),
        1,
        "components is folded"
    );
    click_on(&mut app, "\"dependencies\": [");
    assert!(
        selected_line(&app).contains("\"dependencies\": ["),
        "selected {}",
        selected_line(&app)
    );
}

/// The text view of the Source tab shows every line it draws whole,
/// whichever line is selected. The guide of the selected scope was drawn at
/// the scope's own indent on every line at least as deep, in and out of the
/// scope: on a line exactly as deep, that column holds the first character
/// of the text, so `"bomFormat"` was shown as `┆bomFormat"`.
#[test]
fn the_text_view_shows_each_line_whole_whichever_line_is_selected() {
    let mut app = demo_view_app(ViewTab::Source);
    handle_key_event(&mut app, key(KeyCode::Char('v')));
    assert!(
        app.source_state.show_indent_guides,
        "guides are on by default"
    );

    for selected in 0..60 {
        let text = render_to_text(120, 40, |frame| render(frame, &mut app));
        assert_eq!(app.source_state.selected, selected);
        let mut checked = 0;
        for row in text.lines() {
            // A row of the list: "│", a fold marker or a space, the line
            // number, " │ ", the text.
            let Some((gutter, shown)) = row.strip_prefix('│').and_then(|r| r.split_once(" │ "))
            else {
                continue;
            };
            let Ok(number) = gutter
                .trim_start_matches(['▼', '▶', ' '])
                .trim()
                .parse::<usize>()
            else {
                continue;
            };
            let line = app.source_state.raw_lines[number - 1].trim();
            assert!(
                shown.contains(line),
                "line {number} with line {} selected: {line:?} is drawn as {shown:?}",
                selected + 1
            );
            checked += 1;
        }
        assert!(
            checked > 20,
            "{checked} lines were read from the frame:\n{text}"
        );
        handle_key_event(&mut app, key(KeyCode::Down));
    }
}

/// Whether a row of the Source tree has `query` in its key or its value.
fn source_row_has(item: &crate::tui::shared::source::FlatJsonItem, query: &str) -> bool {
    item.display_key.to_lowercase().contains(query)
        || item.value_preview.to_lowercase().contains(query)
}

/// The map of the Source tab describes the entry the cursor is on, and
/// Enter goes to it. Both took the number of the entry in its array of the
/// document as a position in the parsed SBOM, whose first component is the
/// main one from the metadata: on a document that names its main component
/// every component was described as the one before it, and Enter opened
/// the wrong one. A vulnerability was taken by position among the
/// vulnerabilities of the components in their order, and a dependency as a
/// component of that position.
#[test]
fn the_source_map_describes_the_entry_under_the_cursor() {
    /// The map panel of a drawn frame: each line from the panel's left edge.
    fn map_panel(text: &str) -> String {
        let column = text
            .lines()
            .find_map(|line| line.find("┌ SBOM Map").map(|at| line[..at].chars().count()))
            .expect("the map panel is drawn");
        text.lines()
            .map(|line| line.chars().skip(column).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }
    /// Put the cursor on a node of the open tree and draw.
    fn select(app: &mut ViewApp, node_id: &str) -> String {
        app.source_state.expand_all();
        app.source_state.ensure_flat_cache();
        let row = app
            .source_state
            .cached_flat_items
            .iter()
            .position(|item| item.node_id == node_id)
            .unwrap_or_else(|| panic!("{node_id} is a row of the tree"));
        app.source_state.select_row(row);
        render_to_text(220, 40, |frame| render(frame, app))
    }
    fn text<'a>(entry: &'a serde_json::Value, field: &str) -> &'a str {
        entry[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} in {entry}"))
    }

    let document: serde_json::Value =
        serde_json::from_str(crate::tui::test_support::DEMO_NEW).expect("the demo is JSON");
    assert!(
        document["metadata"]["component"].is_object(),
        "the demo names its main component"
    );
    let components = document["components"].as_array().expect("components");
    assert!(components.len() >= 3);

    for (index, component) in components.iter().enumerate() {
        let label = format!("{}@{}", text(component, "name"), text(component, "version"));
        let mut app = demo_view_app(ViewTab::Source);
        let node_id = format!("root.components.[{index}]");
        let map = map_panel(&select(&mut app, &node_id));
        assert!(
            map.contains(&format!("components > {label}")),
            "the path of {node_id} names {label}:\n{map}"
        );
        assert!(
            map.contains(&format!(" {label} (")),
            "the map describes {label} at {node_id}:\n{map}"
        );

        // A field of the entry is the same entry.
        let map = map_panel(&select(&mut app, &format!("{node_id}.name")));
        assert!(
            map.contains(&format!(" {label} (")),
            "{node_id}.name:\n{map}"
        );

        // A number further down the path is not a component's: the first
        // license of this component was labelled as the first component.
        let map = map_panel(&select(&mut app, &format!("{node_id}.licenses.[0]")));
        assert!(
            map.contains(&format!("components > {label} > licenses > [0]")),
            "{node_id}.licenses.[0]:\n{map}"
        );

        // The text view describes the same entry on the same line.
        select(&mut app, &format!("{node_id}.name"));
        handle_key_event(&mut app, key(KeyCode::Char('v')));
        let map = map_panel(&render_to_text(220, 40, |frame| render(frame, &mut app)));
        assert!(
            map.contains(&format!(" {label} (")),
            "{node_id}.name in the text view:\n{map}"
        );
        handle_key_event(&mut app, key(KeyCode::Char('v')));

        // Enter on the entry goes to that component.
        select(&mut app, &node_id);
        handle_key_event(&mut app, key(KeyCode::Enter));
        assert_eq!(app.active_tab, ViewTab::Tree, "{node_id}");
        let crumb = app.navigation_ctx.breadcrumbs.last().expect("a way back");
        assert_eq!(crumb.label, label, "{node_id}");
        let selected = app.selected_component.as_deref().expect("a component");
        let opened = app
            .sbom
            .components
            .iter()
            .find(|(id, _)| id.value() == selected)
            .map(|(_, component)| component.name.as_str());
        assert_eq!(opened, Some(text(component, "name")), "{node_id}");
    }

    let vulnerabilities = document["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities");
    assert!(vulnerabilities.len() >= 2);
    for (index, vulnerability) in vulnerabilities.iter().enumerate() {
        let id = text(vulnerability, "id");
        let mut app = demo_view_app(ViewTab::Source);
        let node_id = format!("root.vulnerabilities.[{index}]");
        let map = map_panel(&select(&mut app, &node_id));
        assert!(
            map.contains(&format!(" {id} (")),
            "{node_id} is {id}:\n{map}"
        );

        handle_key_event(&mut app, key(KeyCode::Enter));
        assert_eq!(app.active_tab, ViewTab::Vulnerabilities, "{node_id}");
        let crumb = app.navigation_ctx.breadcrumbs.last().expect("a way back");
        assert_eq!(crumb.label, id, "{node_id}");
    }

    // A dependency is described by the component its `ref` names, here by
    // package URL.
    let dependencies = document["dependencies"].as_array().expect("dependencies");
    assert!(dependencies.len() >= 3);
    for (index, dependency) in dependencies.iter().enumerate() {
        let reference = text(dependency, "ref");
        let component = components
            .iter()
            .find(|component| component["purl"].as_str() == Some(reference))
            .unwrap_or_else(|| panic!("{reference} is a component of the demo"));
        let label = format!("{}@{}", text(component, "name"), text(component, "version"));
        let mut app = demo_view_app(ViewTab::Source);
        let node_id = format!("root.dependencies.[{index}]");
        let map = map_panel(&select(&mut app, &node_id));
        assert!(
            map.contains(&format!(" {label}")),
            "{node_id} ({reference}) is {label}:\n{map}"
        );
    }
}

/// The row a search goes to is drawn. The search bar is drawn in the last
/// row of the panel, and the list used all of the panel's rows: a match
/// that the list had to scroll down to was put in the last row, under the
/// bar, and the reader saw the count change and no match.
#[test]
fn the_search_bar_does_not_cover_the_selected_match() {
    fn draw(app: &mut ViewApp) -> String {
        render_to_text(80, 24, |frame| render(frame, app))
    }
    /// The row of the Source panel that has the cursor mark, if one is drawn.
    fn cursor_row(text: &str) -> Option<&str> {
        text.lines().find(|line| line.starts_with("│>"))
    }

    let mut app = demo_view_app(ViewTab::Source);
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for c in "type".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    let text = draw(&mut app);
    let count = app.source_state.search_match_count();
    assert!(
        count >= 8,
        "{count} rows of the demo have \"type\":\n{text}"
    );

    for position in 1..=count {
        let text = draw(&mut app);
        assert!(
            text.contains(&format!("/type ({position}/{count})")),
            "{text}"
        );
        let selected = &app.source_state.cached_flat_items[app.source_state.selected];
        let row = cursor_row(&text)
            .unwrap_or_else(|| panic!("match {position} ({}) is drawn:\n{text}", selected.node_id));
        assert!(
            row.contains(selected.display_key.as_str()),
            "the cursor is on {}: {row}",
            selected.node_id
        );
        handle_key_event(&mut app, key(KeyCode::Char('n')));
    }

    // The text view has the same bar.
    let mut app = demo_view_app(ViewTab::Source);
    handle_key_event(&mut app, key(KeyCode::Char('v')));
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for c in "version".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    let count = app.source_state.search_match_count();
    assert!(count >= 8, "{count} lines of the demo have \"version\"");
    for position in 1..=count {
        let text = draw(&mut app);
        assert!(
            text.contains(&format!("/version ({position}/{count})")),
            "{text}"
        );
        let line = &app.source_state.raw_lines[app.source_state.selected];
        assert!(
            text.contains(line.trim()),
            "line {} is drawn ({}):\n{text}",
            app.source_state.selected + 1,
            line.trim()
        );
        handle_key_event(&mut app, key(KeyCode::Char('n')));
    }
}

/// A search of the Source tree finds a match inside a closed node: it is
/// counted, and going to it opens the nodes above it. The search looked
/// through the rows of the list only. The tree opens with its top level
/// shown, so a search for a package name said "no matches" until the
/// reader had opened the right nodes by hand.
#[test]
fn a_tree_search_finds_a_match_in_a_closed_node() {
    fn draw(app: &mut ViewApp) -> String {
        render_to_text(120, 40, |frame| render(frame, app))
    }
    fn type_query(app: &mut ViewApp, query: &str) {
        handle_key_event(app, key(KeyCode::Char('/')));
        for c in query.chars() {
            handle_key_event(app, key(KeyCode::Char(c)));
        }
    }
    fn selected(app: &ViewApp) -> &crate::tui::shared::source::FlatJsonItem {
        &app.source_state.cached_flat_items[app.source_state.selected]
    }

    // What the whole tree holds, counted with every node open.
    let expected = {
        let mut open = demo_view_app(ViewTab::Source);
        open.source_state.expand_all();
        open.source_state.ensure_flat_cache();
        open.source_state
            .cached_flat_items
            .iter()
            .filter(|item| source_row_has(item, "lodash"))
            .count()
    };
    assert!(expected >= 3, "{expected} rows of the demo have lodash");

    let mut app = demo_view_app(ViewTab::Source);
    assert!(
        !draw(&mut app).contains("lodash"),
        "the tree opens with its top level only"
    );

    type_query(&mut app, "lodash");
    let text = draw(&mut app);
    assert!(!text.contains("no matches"), "{text}");
    assert!(text.contains(&format!("(1/{expected})")), "{text}");
    assert!(
        source_row_has(selected(&app), "lodash"),
        "the first match is selected: {}",
        selected(&app).node_id
    );
    assert!(text.contains("lodash"), "and drawn:\n{text}");

    // `n` goes through every match, in the order of the tree, and back to
    // the first; `N` goes the other way.
    handle_key_event(&mut app, key(KeyCode::Enter));
    let first = selected(&app).node_id.clone();
    let mut seen = vec![first.clone()];
    for position in 2..=expected {
        handle_key_event(&mut app, key(KeyCode::Char('n')));
        let text = draw(&mut app);
        assert!(
            source_row_has(selected(&app), "lodash"),
            "match {position} is selected: {}",
            selected(&app).node_id
        );
        assert!(text.contains(&format!("({position}/{expected})")), "{text}");
        seen.push(selected(&app).node_id.clone());
    }
    let mut distinct = seen.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), expected, "each match once: {seen:?}");
    handle_key_event(&mut app, key(KeyCode::Char('n')));
    draw(&mut app);
    assert_eq!(selected(&app).node_id, first, "after the last, the first");
    handle_key_event(&mut app, key(KeyCode::Char('N')));
    draw(&mut app);
    assert_eq!(&selected(&app).node_id, seen.last().unwrap());

    // With the tree closed again the matches are still counted, and `n`
    // opens the way to the next one.
    app.source_state.collapse_all();
    let text = draw(&mut app);
    assert!(text.contains(&format!("({expected}/{expected})")), "{text}");
    handle_key_event(&mut app, key(KeyCode::Char('n')));
    let text = draw(&mut app);
    assert_eq!(selected(&app).node_id, first);
    assert!(text.contains(&format!("(1/{expected})")), "{text}");

    // The same with a pattern.
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    handle_key_event(&mut app, key(KeyCode::Esc));
    app.source_state.collapse_all();
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    handle_key_event(
        &mut app,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL),
    );
    for c in "lod.sh".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    let text = draw(&mut app);
    assert!(text.contains(&format!("(1/{expected})")), "{text}");
    assert!(source_row_has(selected(&app), "lodash"));

    // And a text that is nowhere in the document.
    handle_key_event(&mut app, key(KeyCode::Esc));
    type_query(&mut app, "no-such-package");
    assert!(draw(&mut app).contains("no matches"));

    // The text view has lines, not rows of the tree: a switch of view runs
    // the query again there, and does not move the cursor.
    handle_key_event(&mut app, key(KeyCode::Esc));
    type_query(&mut app, "lodash");
    handle_key_event(&mut app, key(KeyCode::Enter));
    draw(&mut app);
    handle_key_event(&mut app, key(KeyCode::Char('v')));
    let line = app.source_state.selected;
    let text = draw(&mut app);
    assert_eq!(app.source_state.selected, line);
    let lines: Vec<usize> = app
        .source_state
        .raw_lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.to_lowercase().contains("lodash"))
        .map(|(number, _)| number)
        .collect();
    assert_eq!(app.source_state.search_matches, lines);
    assert!(text.contains(&format!("/{})", lines.len())), "{text}");
    handle_key_event(&mut app, key(KeyCode::Char('v')));
    let text = draw(&mut app);
    assert!(text.contains(&format!("/{expected})")), "{text}");
    for &row in &app.source_state.search_matches {
        assert!(source_row_has(
            &app.source_state.cached_flat_items[row],
            "lodash"
        ));
    }
}

/// The tree of an XML document names a node by the element names on the way
/// to it, so two `<component>` elements go by one name. A search tells its
/// matches apart by where they are in the tree, not by that name: each one
/// is counted and gone to.
#[test]
fn a_tree_search_of_an_xml_document_goes_to_each_match() {
    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <components>
    <component type="library"><name>alpha-lib</name><version>1.0.0</version></component>
    <component type="library"><name>beta-lib</name><version>2.0.0</version></component>
    <component type="library"><name>gamma-lib</name><version>3.0.0</version></component>
  </components>
</bom>"#;
    pin_theme();
    let sbom = crate::parsers::parse_sbom_str(XML).expect("the document parses");
    let mut app = ViewApp::new(sbom, XML, crate::model::BomProfile::Sbom);
    app.active_tab = ViewTab::Source;
    render_to_text(120, 40, |frame| render(frame, &mut app));
    app.source_state.collapse_all();

    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for c in "-lib".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    let mut found = Vec::new();
    for position in 1..=3 {
        let text = render_to_text(120, 40, |frame| render(frame, &mut app));
        assert!(text.contains(&format!("({position}/3)")), "{text}");
        let state = &app.source_state;
        assert!(state.is_current_search_row(state.selected));
        found.push(
            state.cached_flat_items[state.selected]
                .value_preview
                .clone(),
        );
        handle_key_event(&mut app, key(KeyCode::Char('n')));
    }
    assert_eq!(found, ["\"alpha-lib\"", "\"beta-lib\"", "\"gamma-lib\""]);
}

#[test]
fn utf8_hashes_and_control_chars_render_without_panicking() {
    use crate::model::{
        BomProfile, Component, DependencyEdge, DependencyType, DocumentMetadata, Hash,
        HashAlgorithm, NormalizedSbom,
    };
    use crate::tui::app_states::SourceViewMode;
    use crate::tui::view::app::{ComponentDetailTab, FocusPanel};

    let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
    let mut root = Component::new("root\x1b[31mAPP\x1b[0m".to_string(), "root-ref".to_string());
    root.version = Some("1.0.0".to_string());
    let root_id = root.canonical_id.clone();
    sbom.add_component(root);

    let mut comp = Component::new(
        "evil\x1b[31mRED\x1b[0m\t🔥中文".to_string(),
        "comp-ref".to_string(),
    );
    comp.version = Some("2.0.0".to_string());
    // Byte indices 8 and 16 both fall inside 4-byte '🔥' characters.
    comp.hashes.push(Hash::new(
        HashAlgorithm::Sha256,
        "a🔥🔥🔥🔥🔥🔥🔥🔥".to_string(),
    ));
    let comp_id = comp.canonical_id.clone();
    sbom.add_component(comp);
    sbom.add_edge(DependencyEdge::new(
        root_id,
        comp_id.clone(),
        DependencyType::DependsOn,
    ));

    let raw = "{\n\t\"bomFormat\": \"CycloneDX\",\n\t\"components\": [{\"name\": \"evil\x1b[31mRED\x1b[0m\x07\r\n\"}]\n}";
    let mut app = ViewApp::new(sbom, raw, BomProfile::Sbom);
    app.selected_component = Some(comp_id.value().to_string());
    app.component_tab = ComponentDetailTab::Identifiers;
    app.focus_panel = FocusPanel::Right;

    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 30))
        .expect("TestBackend terminal");

    // Tree detail (Identifiers tab) — previously panicked on UTF-8 hash slice.
    app.active_tab = ViewTab::Tree;
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("Tree Identifiers with UTF-8 hash renders");

    // Dependencies tab (tree + detail) — previously panicked on `&hash.value[..8]`
    // and raw control characters in `cell.set_char`.
    app.active_tab = ViewTab::Dependencies;
    app.dependency_state.selected = 1;
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("Dependencies with UTF-8 hash and control chars renders");

    // Source tab in both Tree and Raw modes — previously panicked in
    // `ratatui_core::buffer::cell_width` on embedded control chars.
    app.active_tab = ViewTab::Source;
    app.source_state.expand_all();
    app.source_state.view_mode = SourceViewMode::Tree;
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("Source Tree with control chars renders");
    app.source_state.view_mode = SourceViewMode::Raw;
    terminal
        .draw(|frame| render(frame, &mut app))
        .expect("Source Raw with control chars renders");
}

/// Pins: Pressing `e` -> format on CBOM `PqcCompliance` routes to CNSA 2.0 +
/// NIST PQC compliance export (matching the tab's "press e to export" prompt)
/// instead of falling back to generic SBOM export.
#[test]
fn view_cbom_pqc_compliance_export_includes_cnsa2_and_nist_pqc() {
    use crate::tui::export::ExportFormat;

    let mut app = cbom_view_app(ViewTab::PqcCompliance);
    let dir = tempfile::tempdir().expect("tempdir");
    app.export_template = Some(format!("{}/pqc_out", dir.path().display()));

    app.export_pqc_compliance(ExportFormat::Json);
    let out_path = dir.path().join("pqc_out.json");
    let json = std::fs::read_to_string(&out_path).expect("pqc export json written");
    let parsed_json: serde_json::Value =
        serde_json::from_str(&json).expect("valid compliance JSON");
    assert_eq!(parsed_json.as_array().map(Vec::len), Some(2));
    assert!(
        json.contains("\"Cnsa2\"") && json.contains("\"NistPqc\""),
        "PQC export must contain both Cnsa2 and NistPqc results:\n{json}"
    );

    // SARIF multi-standard export must combine runs cleanly (not error).
    app.export_pqc_compliance(ExportFormat::Sarif);
    let sarif_path = dir.path().join("pqc_out.sarif.json");
    let sarif = std::fs::read_to_string(&sarif_path).expect("pqc export sarif written");
    let parsed: serde_json::Value = serde_json::from_str(&sarif).expect("valid SARIF JSON");
    assert_eq!(
        parsed["runs"].as_array().map(Vec::len),
        Some(2),
        "SARIF must contain 2 runs (CNSA 2.0 + NIST PQC)"
    );
}

/// Pins: `ViewApp` Models yank includes mistyped model-card carriers (non-ML
/// components carrying `ml_model`) in the same order `render_models` paints.
#[test]
fn view_models_yank_includes_mistyped_carrier() {
    use crate::model::{BomProfile, Component, ComponentType, MlModelInfo, NormalizedSbom};

    let mut sbom = NormalizedSbom::default();
    let mut typed = Component::new("alpha-model".to_string(), "m1".to_string());
    typed.component_type = ComponentType::MachineLearningModel;
    sbom.add_component(typed);

    let mut mistyped = Component::new("beta-carrier".to_string(), "m2".to_string());
    mistyped.component_type = ComponentType::Library;
    mistyped.ml_model = Some(Box::new(MlModelInfo::default()));
    sbom.add_component(mistyped);

    let mut app = ViewApp::new(sbom, "{}", BomProfile::AiBom);
    app.active_tab = ViewTab::Models;
    app.models_selected = 1;
    assert_eq!(
        get_yank_text(&app).as_deref(),
        Some("beta-carrier"),
        "yank on mistyped carrier row must copy its name, not clamp to typed models"
    );
}

/// Pins: Global search Enter on a CBOM routes to the matching CBOM tab
/// (`Algorithms`/`Certificates`/`Keys`/`Protocols`) instead of stranding the
/// user on the SBOM-only `ViewTab::Tree`.
#[test]
fn view_search_jump_respects_cbom_profile() {
    let mut app = cbom_view_app(ViewTab::Overview);
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for c in "ML-KEM".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(c)));
    }
    assert!(
        !app.search_state.results.is_empty(),
        "CBOM search must find ML-KEM algorithm"
    );
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert_eq!(
        app.active_tab,
        ViewTab::Algorithms,
        "CBOM search jump must land on Algorithms, not hidden Tree tab"
    );
}

/// Pins: `ViewApp` `?` help overlay surfaces tab-specific shortcuts, `g` jumps
/// to first item on non-grouping tabs (matching `G`), and `J`/`K` scroll detail
/// panes on Tree as well as Models/Datasets.
#[test]
fn view_help_shows_tab_shortcuts_and_g_and_jk_work_consistently() {
    // 1. CBOM Algorithms: `?` renders "This Tab" shortcuts, G -> g jumps last -> first.
    let mut cbom = cbom_view_app(ViewTab::Algorithms);
    handle_key_event(&mut cbom, key(KeyCode::Char('?')));
    let help_text = render_to_text(120, 40, |frame| {
        render(frame, &mut cbom);
    });
    assert!(
        help_text.contains("This Tab") && help_text.contains("Cycle sort"),
        "help overlay must include per-tab shortcuts for Algorithms:\n{help_text}"
    );
    handle_key_event(&mut cbom, key(KeyCode::Esc));

    handle_key_event(&mut cbom, key(KeyCode::Char('G')));
    assert!(cbom.algorithms_selected > 0);
    handle_key_event(&mut cbom, key(KeyCode::Char('g')));
    assert_eq!(
        cbom.algorithms_selected, 0,
        "'g' must jump to first item on Algorithms"
    );

    // 2. Tree tab: J/K scroll component_detail_scroll.
    let mut sbom = demo_view_app(ViewTab::Tree);
    handle_key_event(&mut sbom, key(KeyCode::Char('J')));
    assert_eq!(sbom.component_detail_scroll, 1);
    handle_key_event(&mut sbom, key(KeyCode::Char('K')));
    assert_eq!(sbom.component_detail_scroll, 0);
}

/// Pins: `ViewApp` status bar displays `Filtered: -N/M` when CLI display
/// filters removed components from `sbom`.
#[test]
fn view_status_bar_surfaces_cli_filtered_badge() {
    let mut app = demo_view_app(ViewTab::Overview);
    let mut whole = app.sbom.clone();
    whole.add_component(crate::model::Component::new(
        "extra-filtered-pkg".to_string(),
        "extra-1".to_string(),
    ));
    app.unfiltered_sbom = Some(whole);

    let text = render_to_text(120, 40, |frame| {
        render(frame, &mut app);
    });
    assert!(
        text.contains("Filtered: -1/"),
        "status bar must surface active CLI display filter:\n{text}"
    );
}

/// Pins: `ViewApp` mouse clicks select CBOM/AI-BOM list rows only inside the
/// left pane, wheel over right detail pane scrolls details, and wheel with Help
/// open scrolls the help modal instead of leaking to tabs behind it.
#[test]
fn view_mouse_respects_panes_overlays_and_cbom_rows() {
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};

    let mouse = |kind: MouseEventKind, column: u16, row: u16| MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };

    // CBOM Algorithms: left-pane click selects row; right-pane click does not.
    let mut cbom = cbom_view_app(ViewTab::Algorithms);
    let _ = render_to_text(120, 40, |frame| {
        render(frame, &mut cbom);
    });
    assert_eq!(cbom.algorithms_selected, 0);
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Left), 20, 6),
    );
    assert!(
        cbom.algorithms_selected > 0,
        "left-pane click must select clicked algorithm row"
    );
    let sel_after_left = cbom.algorithms_selected;
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Left), 95, 5),
    );
    assert_eq!(
        cbom.algorithms_selected, sel_after_left,
        "right-pane click must not mutate left list selection"
    );

    // Tree: wheel over right pane scrolls detail; wheel with Help open scrolls help.
    let mut sbom = demo_view_app(ViewTab::Tree);
    let _ = render_to_text(120, 40, |frame| {
        render(frame, &mut sbom);
    });
    let tree_sel = sbom.tree_state.selected;
    handle_mouse_event(&mut sbom, mouse(MouseEventKind::ScrollDown, 95, 10));
    assert!(sbom.component_detail_scroll > 0);
    assert_eq!(sbom.tree_state.selected, tree_sel);

    sbom.show_help = true;
    let _ = render_to_text(120, 30, |frame| {
        render(frame, &mut sbom);
    });
    let detail_before = sbom.component_detail_scroll;
    handle_mouse_event(&mut sbom, mouse(MouseEventKind::ScrollDown, 95, 10));
    assert!(sbom.help_scroll > 0);
    assert_eq!(sbom.component_detail_scroll, detail_before);
}

/// Pins: `ViewApp` defaults Compliance standard by BOM profile (CNSA 2.0 for
/// CBOM, EU AI Act for AI-BOM) and updates both compliance default and
/// `quality_state.total_recommendations` when cycling profile via `'P'`.
#[test]
fn view_profile_defaults_compliance_standard_and_resyncs_on_p_switch() {
    use crate::quality::ComplianceLevel;

    let stds = ComplianceLevel::all();
    let cbom = cbom_view_app(ViewTab::Overview);
    assert_eq!(
        stds[cbom.compliance_state.selected_standard],
        ComplianceLevel::Cnsa2,
        "CBOM ViewApp must default Compliance to CNSA 2.0"
    );

    let mut aibom = aibom_view_app(ViewTab::Overview);
    assert_eq!(
        stds[aibom.compliance_state.selected_standard],
        ComplianceLevel::EuAiAct,
        "AI-BOM ViewApp must default Compliance to EU AI Act"
    );

    // Cycle profile via 'P': AiBom -> Sbom -> Cbom.
    handle_key_event(&mut aibom, key(KeyCode::Char('P')));
    assert_eq!(aibom.bom_profile, crate::model::BomProfile::Sbom);
    assert_eq!(
        aibom.quality_state.total_recommendations,
        aibom.quality_report.recommendations.len()
    );
    handle_key_event(&mut aibom, key(KeyCode::Char('P')));
    assert_eq!(aibom.bom_profile, crate::model::BomProfile::Cbom);
    assert_eq!(
        stds[aibom.compliance_state.selected_standard],
        ComplianceLevel::Cnsa2,
        "switching to CBOM via 'P' must default Compliance to CNSA 2.0"
    );
    assert_eq!(
        aibom.quality_state.total_recommendations,
        aibom.quality_report.recommendations.len()
    );
}

#[test]
fn aibom_overview_models_datasets_parity_for_mistyped_carriers_and_nested_datasets() {
    use crate::model::{
        BomProfile, Component, ComponentType, DatasetInfo, DependencyEdge, DependencyType, Hash,
        HashAlgorithm, LicenseExpression, MlModelInfo, NormalizedSbom, Organization,
        VulnerabilityRef,
    };

    pin_theme();
    let mut sbom = NormalizedSbom::default();

    let mut mistyped_model = Component::new("hidden-llm".to_string(), "m-1".to_string())
        .with_version("2.0.0".to_string())
        .with_purl("pkg:huggingface/acme/hidden-llm@2.0.0".to_string());
    mistyped_model.component_type = ComponentType::Library;
    mistyped_model.supplier = Some(Organization::new("Acme AI".to_string()));
    mistyped_model
        .licenses
        .add_declared(LicenseExpression::new("Apache-2.0".to_string()));
    mistyped_model.hashes.push(Hash::new(
        HashAlgorithm::Sha256,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
    ));
    mistyped_model.vulnerabilities.push(VulnerabilityRef::new(
        "CVE-2026-0001".to_string(),
        crate::model::VulnerabilitySource::Osv,
    ));
    mistyped_model.ml_model = Some(Box::new(MlModelInfo {
        architecture_family: Some("transformer".to_string()),
        ..Default::default()
    }));
    let model_id = mistyped_model.canonical_id.clone();
    sbom.add_component(mistyped_model);

    let mut mistyped_ds =
        Component::new("corpus-v1".to_string(), "d-1".to_string()).with_version("1.0".to_string());
    mistyped_ds.component_type = ComponentType::Library;
    mistyped_ds.supplier = Some(Organization::new("Data Org".to_string()));
    mistyped_ds.hashes.push(Hash::new(
        HashAlgorithm::Sha256,
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
    ));
    mistyped_ds.dataset = Some(DatasetInfo {
        sensitivity_classifications: vec!["none".to_string()],
        confidentiality_level: Some("clear".to_string()),
        preprocessing: vec!["tokenized".to_string()],
        anonymization: vec!["pii-scrubbed".to_string()],
        ..Default::default()
    });
    let ds_id = mistyped_ds.canonical_id.clone();
    sbom.add_component(mistyped_ds);
    sbom.add_edge(DependencyEdge::new(
        model_id,
        ds_id,
        DependencyType::Contains,
    ));

    let mut app = ViewApp::new(sbom, "", BomProfile::AiBom);
    assert_eq!(app.ml_model_count(), 1);
    assert_eq!(app.dataset_count(), 1);

    // Overview lists both mistyped model and mistyped dataset with [typed: library].
    app.active_tab = ViewTab::Overview;
    let overview = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        overview.contains("Models: 1") && overview.contains("hidden-llm"),
        "Overview must include mistyped models:\n{overview}"
    );
    assert!(
        overview.contains("Datasets: 1") && overview.contains("corpus-v1"),
        "Overview must include mistyped datasets:\n{overview}"
    );
    assert!(
        overview.contains("[typed: library]"),
        "Overview must badge mistyped AI carriers:\n{overview}"
    );

    // Models tab renders Supplier, License, Hashes, Vulnerabilities, and Nested Datasets.
    app.active_tab = ViewTab::Models;
    let models = render_to_text(120, 40, |frame| render(frame, &mut app));
    for needle in [
        "Supplier: Acme AI",
        "License: Apache-2.0",
        "Hashes: SHA-256: 0123456789abcd...",
        "Vulnerabilities (1): CVE-2026-0001",
        "Nested Datasets (1):",
        "corpus-v1",
    ] {
        assert!(
            models.contains(needle),
            "Models detail missing {needle:?}:\n{models}"
        );
    }

    // Datasets tab renders Version, Supplier, Hashes, Preprocessing, Anonymization.
    app.active_tab = ViewTab::Datasets;
    let datasets = render_to_text(120, 40, |frame| render(frame, &mut app));
    for needle in [
        "Version: 1.0",
        "Supplier: Data Org",
        "Hashes: SHA-256: fedcba98765432...",
        "Preprocessing: tokenized",
        "Anonymization: pii-scrubbed",
    ] {
        assert!(
            datasets.contains(needle),
            "Datasets detail missing {needle:?}:\n{datasets}"
        );
    }

    // Benign sensitivity ("none") and confidentiality ("clear") must NOT use critical red.
    let benign_lines = crate::tui::shared::components::render_ml_dataset_lines(
        None,
        Some(&DatasetInfo {
            sensitivity_classifications: vec!["none".to_string()],
            confidentiality_level: Some("clear".to_string()),
            ..Default::default()
        }),
        80,
    );
    let scheme = crate::tui::theme::colors();
    let sens_span = benign_lines
        .iter()
        .flat_map(|l| l.spans.iter())
        .find(|s| s.content.as_ref() == "none")
        .expect("sensitivity span");
    assert_ne!(
        sens_span.style.fg,
        Some(scheme.critical),
        "benign sensitivity must not render in critical red"
    );
    let conf_span = benign_lines
        .iter()
        .flat_map(|l| l.spans.iter())
        .find(|s| s.content.as_ref() == "clear")
        .expect("confidentiality span");
    assert_ne!(
        conf_span.style.fg,
        Some(scheme.critical),
        "benign confidentiality must not render in critical red"
    );
}

#[test]
fn aibom_multi_model_ai_readiness_and_search_navigation() {
    use crate::model::{
        BomProfile, Component, ComponentType, FairnessAssessment, MlModelInfo, NormalizedSbom,
        VulnerabilityRef, VulnerabilitySource,
    };
    use crate::quality::ScoringProfile;

    pin_theme();
    let mut sbom = NormalizedSbom::default();
    for (name, has_fairness, has_vuln) in
        [("model-alpha", true, false), ("model-beta", false, true)]
    {
        let mut c =
            Component::new(name.to_string(), name.to_string()).with_version("1.0.0".to_string());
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
        if has_vuln {
            c.vulnerabilities.push(VulnerabilityRef::new(
                "CVE-2026-9999".to_string(),
                VulnerabilitySource::Osv,
            ));
        }
        sbom.add_component(c);
    }

    let mut app = ViewApp::new(sbom, "", BomProfile::AiBom);
    app.active_tab = ViewTab::AiReadiness;

    // Multi-model partial pass renders "1/2" and pinpoints the missing model at 120x40.
    let wide = render_to_text(120, 40, |frame| render(frame, &mut app));
    assert!(
        wide.contains("1/2") && wide.contains("missing: model-beta"),
        "wide AI-Readiness must surface 1/2 partial pass and failing model:\n{wide}"
    );
    // And renders cleanly without panic at 80x24; scrolling to AI-005 surfaces
    // the partial pass ratio even on the compact 4-column table.
    let _compact_top = render_to_text(80, 24, |frame| render(frame, &mut app));
    app.ai_readiness_scroll = 4; // AI-005 (0-indexed)
    let compact = render_to_text(80, 24, |frame| render(frame, &mut app));
    assert!(
        compact.contains("AI-005") && compact.contains("1/2"),
        "80x24 AI-Readiness must surface partial pass ratio for AI-005:\n{compact}"
    );
    app.ai_readiness_scroll = 0;

    // Global search for a model stays in AI-BOM mode and opens Models tab on that model.
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for ch in "model-beta".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(ch)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert_eq!(app.bom_profile, BomProfile::AiBom);
    assert_eq!(app.active_tab, ViewTab::Models);
    assert_eq!(app.models_selected, 1);

    // Global search for a vulnerability switches to SBOM mode and re-scores quality_report.
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for ch in "CVE-2026-9999".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(ch)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert_eq!(app.bom_profile, BomProfile::Sbom);
    assert_eq!(app.active_tab, ViewTab::Vulnerabilities);
    assert_eq!(app.quality_report.profile, ScoringProfile::Standard);

    // Backspace pops the breadcrumb pushed by global search and restores AI-BOM profile + Models tab.
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.bom_profile, BomProfile::AiBom);
    assert_eq!(app.active_tab, ViewTab::Models);
    assert_eq!(app.models_selected, 1);
}

/// Regressions for Phase 1.4 View state bugs:
/// - Moving the Tree cursor back to a Group clears `selected_component` so
///   group stats stay reachable.
/// - Bookmarking (`m`) targets the active Tree cursor row (not a stale
///   `selected_component`) and invalidates `TreeCacheKey` immediately.
/// - View Quality `g`/`G` update `selected_recommendation`.
/// - Vulnerabilities `i` works on a Component group header and `Backspace` returns.
#[test]
fn view_tree_cursor_sync_bookmark_cache_quality_and_vuln_inspect() {
    pin_theme();
    let mut app = demo_view_app(ViewTab::Tree);
    let _ = render_to_text(100, 30, |frame| render(frame, &mut app));

    // Row 0 is a Group, row 1 is its first Component.
    handle_key_event(&mut app, key(KeyCode::Down));
    handle_key_event(&mut app, key(KeyCode::Enter));
    let first_id = app
        .selected_component
        .clone()
        .expect("Enter selects first component");

    // Moving back up to the Group clears selected_component so group stats can render.
    app.focus_panel = crate::tui::view::app::FocusPanel::Left;
    handle_key_event(&mut app, key(KeyCode::Up));
    assert!(
        app.selected_component.is_none(),
        "moving cursor onto a Group node must clear selected_component"
    );

    // Move down to first component, bookmark it with `m`, then switch filter to Bookmarked.
    handle_key_event(&mut app, key(KeyCode::Down));
    handle_key_event(&mut app, key(KeyCode::Char('m')));
    assert!(app.bookmarked.contains(&first_id));
    app.tree_filter = crate::tui::view::app::TreeFilter::Bookmarked;
    app.ensure_tree_cache();
    assert!(
        !app.cached_tree_nodes.is_empty(),
        "TreeCacheKey must invalidate on bookmark toggle"
    );
    // Unbookmarking must also invalidate the cache immediately.
    app.tree_filter = crate::tui::view::app::TreeFilter::All;
    app.ensure_tree_cache();
    handle_key_event(&mut app, key(KeyCode::Char('m')));
    assert!(!app.bookmarked.contains(&first_id));

    // View Quality g/G must update selected_recommendation (not only scroll_offset).
    app.select_tab(ViewTab::Quality);
    let total_recs = app.quality_state.total_recommendations;
    if total_recs > 1 {
        handle_key_event(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.quality_state.selected_recommendation, total_recs - 1);
        handle_key_event(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.quality_state.selected_recommendation, 0);
    }

    // View Vulnerabilities: pressing `i` on a Component group header jumps to Tree and pushes breadcrumb.
    app.select_tab(ViewTab::Vulnerabilities);
    let _ = render_to_text(100, 30, |frame| render(frame, &mut app));
    assert_eq!(
        app.vuln_state.group_by,
        crate::tui::view::app::VulnGroupBy::Component
    );
    app.vuln_state.selected = 0; // GroupHeader
    handle_key_event(&mut app, key(KeyCode::Char('i')));
    assert_eq!(app.active_tab, ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.active_tab, ViewTab::Vulnerabilities);
}

/// Regression for Phase 1.2, 1.5 & 2.4 in ViewApp:
/// - Strict zero-color monochrome across every SBOM/CBOM/AI-BOM tab.
/// - Mouse ignores right-clicks and bottom chrome rows, respects 45/55 CBOM
///   pane split & Algorithms row 4 origin, persists list scroll offsets past
///   row 17, scrolls Vulnerabilities/Compliance/Licenses right panes, and
///   supports Dependencies FocusPanel::Right keyboard scrolling.
/// - View Source `?` overlay advertises `v` (not `r`) for Tree/Raw toggle.
#[test]
fn view_monochrome_mouse_bounds_scroll_offsets_and_shortcut_honesty() {
    use crate::tui::theme::{Theme, with_scoped_theme};
    use crate::tui::view::app::FocusPanel;
    use crate::tui::view::events::handle_mouse_event;
    use crossterm::event::{KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::style::Color;

    let mouse = |kind: MouseEventKind, column: u16, row: u16| MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };

    // 1. Strict zero-color monochrome across all View tabs (SBOM, CBOM, AI-BOM).
    with_scoped_theme(Theme::monochrome(), || {
        let mut term = Terminal::new(TestBackend::new(80, 24)).expect("test terminal");
        for mut app in [
            demo_view_app(ViewTab::Overview),
            cbom_view_app(ViewTab::Overview),
            aibom_view_app(ViewTab::Overview),
        ] {
            let tabs = ViewTab::tabs_for_profile(app.bom_profile).to_vec();
            for tab in tabs {
                app.select_tab(tab);
                term.draw(|frame| render(frame, &mut app))
                    .expect("draw view tab");
                for cell in &term.backend().buffer().content {
                    assert_eq!(cell.fg, Color::Reset, "monochrome fg leak on {tab:?}");
                    assert_eq!(cell.bg, Color::Reset, "monochrome bg leak on {tab:?}");
                }
            }
        }
    });

    // 2. Mouse right-click must NOT switch tabs or mutate list selection;
    // bottom chrome (status bar / footer / bottom border) must NOT select items.
    let mut cbom = cbom_view_app(ViewTab::Algorithms);
    let _ = render_to_text(100, 24, |frame| render(frame, &mut cbom));
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Right), 20, 5),
    );
    assert_eq!(
        cbom.algorithms_selected, 0,
        "right-click must not select row"
    );
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Left), 20, 22),
    );
    assert_eq!(
        cbom.algorithms_selected, 0,
        "clicking status bar (row 22) must not select off-screen item"
    );
    // Algorithms list starts at row 4 (no sort bar): clicking row 5 selects idx 1.
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Left), 20, 5),
    );
    assert_eq!(cbom.algorithms_selected, 1);
    // Clicking x = 46 on 100-col frame is inside right 55% detail pane (45/55 split).
    handle_mouse_event(
        &mut cbom,
        mouse(MouseEventKind::Down(MouseButton::Left), 46, 6),
    );
    assert_eq!(
        cbom.algorithms_selected, 1,
        "45/55 split: x=46 must hit detail pane, not left list"
    );

    // 3. View Vulnerabilities & Compliance right-pane wheel scrolling + Dependencies FocusPanel::Right.
    let mut sbom = demo_view_app(ViewTab::Vulnerabilities);
    let _ = render_to_text(100, 24, |frame| render(frame, &mut sbom));
    handle_mouse_event(&mut sbom, mouse(MouseEventKind::ScrollDown, 80, 10));
    assert!(
        sbom.vuln_state.detail_scroll > 0,
        "wheel over Vulnerabilities right pane must scroll detail_scroll"
    );

    sbom.select_tab(ViewTab::Dependencies);
    let _ = render_to_text(100, 24, |frame| render(frame, &mut sbom));
    sbom.focus_panel = FocusPanel::Right;
    handle_key_event(&mut sbom, key(KeyCode::Char('j')));
    assert_eq!(sbom.dependency_state.detail_scroll, 1);
    handle_key_event(&mut sbom, key(KeyCode::Char('g')));
    assert_eq!(sbom.dependency_state.detail_scroll, 0);

    // 4. View Source `?` overlay must advertise `v` (not `r`) for Tree/Raw toggle.
    sbom.select_tab(ViewTab::Source);
    sbom.show_help = true;
    let help_text = render_to_text(120, 40, |frame| render(frame, &mut sbom));
    assert!(
        help_text.contains("v  Toggle Tree / Raw view"),
        "View Source help overlay must advertise 'v', not 'r':\n{help_text}"
    );
    assert!(
        !help_text.contains("r  Toggle Tree / Raw view"),
        "stale 'r' binding must be gone:\n{help_text}"
    );
}

/// Phase 4 invariant: hostile C0/C1/DEL/OSC52/Bidi/NBSP/Turkish-İ text must
/// never panic or leak raw control/Bidi chars into any rendered cell across
/// every SBOM View tab (8), CBOM tab (8), and AI-BOM tab (6).
#[test]
fn phase4_hostile_escape_and_bidi_scrubbed_across_all_view_profiles_and_tabs() {
    use crate::model::{BomProfile, LicenseExpression, NormalizedSbom};
    use crate::tui::test_support::{aibom_single, cbom_single, demo_single};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    pin_theme();
    let hostile = "İstanbul-\x1b[31mRED\x1b[0m\x07\u{009B}31m\x7f\x1b]52;c;ZHVtbXk=\x07\u{202E}RLO\u{2066}LRI\u{2069}\u{00A0}x";

    let poison = |mut sbom: NormalizedSbom| -> NormalizedSbom {
        sbom.document.name = Some(format!("doc-{hostile}"));
        for comp in sbom.components.values_mut() {
            comp.name = format!("{}-{hostile}", comp.name);
            comp.version = Some(format!("1.0-{hostile}"));
            comp.description = Some(format!("desc-{hostile}"));
            comp.licenses
                .declared
                .push(LicenseExpression::new(format!("MIT-{hostile}")));
            for vuln in &mut comp.vulnerabilities {
                vuln.id = format!("{}-{hostile}", vuln.id);
                vuln.description = Some(format!("vdesc-{hostile}"));
            }
        }
        sbom
    };

    let raw = format!("{{\"bomFormat\":\"CycloneDX\",\"name\":\"{hostile}\"}}");
    let mut term = Terminal::new(TestBackend::new(100, 30)).expect("test terminal");

    let fixtures = [
        (poison(demo_single().0), BomProfile::Sbom),
        (poison(cbom_single().0), BomProfile::Cbom),
        (poison(aibom_single().0), BomProfile::AiBom),
    ];

    for (sbom, profile) in fixtures {
        let mut app = ViewApp::new(sbom, &raw, profile);
        let tabs = ViewTab::tabs_for_profile(profile).to_vec();
        for tab in tabs {
            app.select_tab(tab);
            term.draw(|frame| render(frame, &mut app))
                .expect("draw hostile view tab");
            for cell in &term.backend().buffer().content {
                for ch in cell.symbol().chars() {
                    assert!(
                        !ch.is_control()
                            && !matches!(
                                ch,
                                '\u{061C}'
                                    | '\u{200E}'
                                    | '\u{200F}'
                                    | '\u{202A}'..='\u{202E}'
                                    | '\u{2066}'..='\u{2069}'
                                    | '\u{2028}'
                                    | '\u{2029}'
                            ),
                        "hostile char {ch:?} leaked on {profile:?}/{tab:?}"
                    );
                }
            }
        }
    }
}

/// Phase 4 invariant: ViewApp cross-tab jumps (`i`, `Enter`, global search)
/// record breadcrumbs and restore the origin tab on `Backspace`.
#[test]
fn phase4_view_breadcrumb_round_trips_restore_origin_tab() {
    pin_theme();
    let mut app = demo_view_app(ViewTab::Overview);
    let _ = render_to_text(100, 30, |f| render(f, &mut app));

    // Global Search from Overview -> jump to matched component in Tree -> Backspace -> Overview.
    handle_key_event(&mut app, key(KeyCode::Char('/')));
    for ch in "lodash".chars() {
        handle_key_event(&mut app, key(KeyCode::Char(ch)));
    }
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert_eq!(app.active_tab, ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.active_tab, ViewTab::Overview);

    // Vulnerabilities -> `i` -> Tree -> Backspace -> Vulnerabilities.
    app.select_tab(ViewTab::Vulnerabilities);
    let _ = render_to_text(100, 30, |f| render(f, &mut app));
    handle_key_event(&mut app, key(KeyCode::Char('i')));
    assert_eq!(app.active_tab, ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.active_tab, ViewTab::Vulnerabilities);

    // Licenses -> `Enter` -> Tree -> Backspace -> Licenses.
    app.select_tab(ViewTab::Licenses);
    let _ = render_to_text(100, 30, |f| render(f, &mut app));
    handle_key_event(&mut app, key(KeyCode::Enter));
    assert_eq!(app.active_tab, ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.active_tab, ViewTab::Licenses);

    // Dependencies -> `c` -> Tree -> Backspace -> Dependencies.
    app.select_tab(ViewTab::Dependencies);
    let _ = render_to_text(100, 30, |f| render(f, &mut app));
    handle_key_event(&mut app, key(KeyCode::Char('c')));
    assert_eq!(app.active_tab, ViewTab::Tree);
    handle_key_event(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.active_tab, ViewTab::Dependencies);
}
