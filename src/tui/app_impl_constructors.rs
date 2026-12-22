//! Constructor methods for App.

use super::app::{App, AppMode, AppOverlays, DataContext, ModeStates, TabKind};
use super::app_states::{
    MatrixState, MultiDiffState, NavigationContext, SourceDiffState, TimelineState,
};
use crate::diff::{DiffResult, MatrixResult, MultiDiffResult, TimelineResult};
use crate::model::NormalizedSbom;
use crate::quality::{ComplianceLevel, ComplianceRunConfig, QualityScorer};

impl App {
    /// Shared default initialization for all mode-independent fields.
    /// Mode-specific fields (mode, `active_tab`, and data fields) must be set by the caller.
    fn base(mode: AppMode) -> Self {
        Self {
            mode,
            active_tab: crate::config::TuiPreferences::load()
                .last_tab
                .as_deref()
                .and_then(TabKind::from_str_opt)
                .unwrap_or(TabKind::Summary),
            data: DataContext {
                diff_result: None,
                old_sbom: None,
                new_sbom: None,
                sbom: None,
                multi_diff_result: None,
                timeline_result: None,
                matrix_result: None,
                old_sbom_index: None,
                new_sbom_index: None,
                sbom_index: None,
                old_quality: None,
                new_quality: None,
                quality_report: None,
                old_crypto_metrics: None,
                new_crypto_metrics: None,
                old_cra_compliance: None,
                new_cra_compliance: None,
                old_compliance_results: None,
                new_compliance_results: None,
                old_compliance_run: ComplianceRunConfig::default(),
                new_compliance_run: ComplianceRunConfig::default(),
                matching_threshold: 0.85,
                #[cfg(feature = "enrichment")]
                enrichment_stats_old: None,
                #[cfg(feature = "enrichment")]
                enrichment_stats_new: None,
            },
            tabs: ModeStates {
                multi_diff: MultiDiffState::new(),
                timeline: TimelineState::new(),
                matrix: MatrixState::new(),
            },
            overlays: AppOverlays::new(),
            should_quit: false,
            status_message: None,
            status_sticky: false,
            tick: 0,
            last_export_path: None,
            navigation_ctx: NavigationContext::new(),
            security_cache: crate::tui::security::SecurityAnalysisCache::new(),
            compliance_state: crate::tui::app_states::PolicyComplianceState::new(),
            export_template: None,
            sla_policy: crate::diff::SlaPolicy::default(),
            tab_window: crate::tui::shared::TabWindow::default(),
            last_frame_area: None,
            summary_view: crate::tui::view_states::SummaryView::new(),
            components_view: crate::tui::view_states::ComponentsView::new(),
            dependencies_view: crate::tui::view_states::DependenciesView::new(),
            licenses_view: crate::tui::view_states::LicensesView::new(),
            vulnerabilities_view: crate::tui::view_states::VulnerabilitiesView::new(),
            quality_view: crate::tui::view_states::QualityView::new(),
            compliance_view: crate::tui::view_states::ComplianceView::new(),
            sidebyside_view: crate::tui::view_states::SideBySideView::new(),
            graph_changes_view: crate::tui::view_states::GraphChangesView::new(),
            source_view: crate::tui::view_states::SourceView::new(),
        }
    }

    /// Create a new app for diff mode, judging both SBOMs on the wall clock
    /// with no CRA sidecar or product class (see
    /// [`Self::new_diff_with_compliance`]).
    #[must_use]
    pub fn new_diff(
        diff_result: DiffResult,
        old_sbom: NormalizedSbom,
        new_sbom: NormalizedSbom,
        old_raw: &str,
        new_raw: &str,
    ) -> Self {
        Self::new_diff_with_compliance(
            diff_result,
            old_sbom,
            new_sbom,
            old_raw,
            new_raw,
            ComplianceRunConfig::default(),
            ComplianceRunConfig::default(),
        )
    }

    /// Create a new app for diff mode whose compliance tab, summary card,
    /// exports and quality scores judge each SBOM with its own compliance
    /// run: the shared `--as-of` clock and `--cra-product-class`, plus the
    /// CRA sidecar found next to that SBOM. Each side then shows the
    /// verdicts `validate` reports for it.
    #[must_use]
    pub fn new_diff_with_compliance(
        mut diff_result: DiffResult,
        old_sbom: NormalizedSbom,
        new_sbom: NormalizedSbom,
        old_raw: &str,
        new_raw: &str,
        old_compliance: ComplianceRunConfig,
        new_compliance: ComplianceRunConfig,
    ) -> Self {
        let old_profile = crate::model::BomProfile::detect(&old_sbom);
        let new_profile = crate::model::BomProfile::detect(&new_sbom);

        // Calculate quality reports for both SBOMs using profile-aware scoring
        let score = |sbom: &NormalizedSbom,
                     profile: crate::model::BomProfile,
                     compliance: &ComplianceRunConfig| {
            let scoring_profile = crate::tui::scoring_profile_for(profile);
            QualityScorer::new(scoring_profile)
                .with_compliance(compliance.clone())
                .score(sbom)
        };
        let old_quality = Some(score(&old_sbom, old_profile, &old_compliance));
        let new_quality = Some(score(&new_sbom, new_profile, &new_compliance));

        // Compute only CRA Phase2 for the summary card; full compliance is lazy
        let old_cra_compliance = Some(old_compliance.check(ComplianceLevel::CraPhase2, &old_sbom));
        let new_cra_compliance = Some(new_compliance.check(ComplianceLevel::CraPhase2, &new_sbom));

        // Build indexes for fast lookups (O(1) instead of O(n))
        let old_sbom_index = Some(old_sbom.build_index());
        let new_sbom_index = Some(new_sbom.build_index());

        // Align `quality_delta` with the profile-aware quality reports shown in
        // the TUI (prevents AI-BOM/CBOM diffs from showing Standard grades in
        // Summary and AiReadiness/Cbom grades in Quality).
        if let (Some(oldq), Some(newq)) = (old_quality.as_ref(), new_quality.as_ref()) {
            let needs_recompute = diff_result.quality_delta.as_ref().is_none_or(|qd| {
                (qd.overall_score_delta - (newq.overall_score - oldq.overall_score)).abs() >= 0.75
            });
            if needs_recompute {
                diff_result.quality_delta =
                    Some(crate::diff::QualityDelta::from_reports(oldq, newq));
            }
        }

        // Cache cryptography metrics once when comparing CBOMs so the status
        // bar never rescans both SBOMs on every frame.
        let is_cbom = old_profile == crate::model::BomProfile::Cbom
            || new_profile == crate::model::BomProfile::Cbom;
        let old_crypto_metrics =
            is_cbom.then(|| crate::quality::CryptographyMetrics::from_sbom(&old_sbom));
        let new_crypto_metrics =
            is_cbom.then(|| crate::quality::CryptographyMetrics::from_sbom(&new_sbom));

        let mut app = Self::base(AppMode::Diff);
        // Never restore the Graph Changes tab when this diff has no graph changes
        // (the tab bar hides GraphChanges in that case, causing tab/content drift).
        if app.active_tab == TabKind::GraphChanges && diff_result.graph_changes.is_empty() {
            app.active_tab = TabKind::Summary;
        }
        // Default Compliance standard to the BOM profile's primary standard
        // (CNSA 2.0 for CBOMs, EU AI Act for AI-BOMs, CRA Phase 1 for SBOMs).
        let default_std = if old_profile == crate::model::BomProfile::Cbom
            || new_profile == crate::model::BomProfile::Cbom
        {
            ComplianceLevel::all()
                .iter()
                .position(|l| *l == ComplianceLevel::Cnsa2)
        } else if old_profile == crate::model::BomProfile::AiBom
            || new_profile == crate::model::BomProfile::AiBom
        {
            ComplianceLevel::all()
                .iter()
                .position(|l| *l == ComplianceLevel::EuAiAct)
        } else {
            None
        };
        if let Some(std_idx) = default_std {
            app.compliance_view.inner_mut().selected_standard = std_idx;
        }
        let mut source = SourceDiffState::new(old_raw, new_raw);
        source.populate_annotations(&diff_result);
        app.source_view = crate::tui::view_states::SourceView::with_state(source);
        app.data.diff_result = Some(diff_result);
        app.data.old_sbom = Some(old_sbom);
        app.data.new_sbom = Some(new_sbom);
        app.data.old_quality = old_quality;
        app.data.new_quality = new_quality;
        app.data.old_crypto_metrics = old_crypto_metrics;
        app.data.new_crypto_metrics = new_crypto_metrics;
        app.data.old_cra_compliance = old_cra_compliance;
        app.data.new_cra_compliance = new_cra_compliance;
        app.data.old_compliance_run = old_compliance;
        app.data.new_compliance_run = new_compliance;
        app.data.old_sbom_index = old_sbom_index;
        app.data.new_sbom_index = new_sbom_index;
        app
    }

    /// Set enrichment statistics for the diff mode
    #[must_use]
    #[cfg(feature = "enrichment")]
    pub fn with_enrichment_stats(
        mut self,
        old_stats: Option<crate::enrichment::EnrichmentStats>,
        new_stats: Option<crate::enrichment::EnrichmentStats>,
    ) -> Self {
        self.data.enrichment_stats_old = old_stats;
        self.data.enrichment_stats_new = new_stats;
        self
    }

    /// Get combined enrichment stats for display
    #[cfg(feature = "enrichment")]
    #[must_use]
    pub fn combined_enrichment_stats(&self) -> Option<crate::enrichment::EnrichmentStats> {
        match (
            &self.data.enrichment_stats_old,
            &self.data.enrichment_stats_new,
        ) {
            (Some(old), Some(new)) => {
                let mut combined = old.clone();
                combined.merge(new);
                Some(combined)
            }
            (Some(stats), None) | (None, Some(stats)) => Some(stats.clone()),
            (None, None) => None,
        }
    }

    /// Create a new app for multi-diff mode
    #[must_use]
    pub fn new_multi_diff(result: MultiDiffResult) -> Self {
        let target_count = result.comparisons.len();
        // Selection bounds must be set at construction or j/k in the variable
        // drill-down stays frozen at index 0 (the guard checks total > 0).
        let variable_count = result.summary.variable_components.len();

        let mut app = Self::base(AppMode::MultiDiff);
        app.data.multi_diff_result = Some(result);
        app.tabs.multi_diff = MultiDiffState::new_with_targets(target_count);
        app.tabs.multi_diff.total_variable_components = variable_count;
        app.overlays.view_switcher.available_views =
            vec![crate::tui::app_states::MultiViewType::MultiDiff];
        app
    }

    /// Create a new app for timeline mode
    #[must_use]
    pub fn new_timeline(result: TimelineResult) -> Self {
        let version_count = result.sboms.len();
        // Component filter defaults to All, so the unfiltered count is
        // correct at construction (the 'f' handler resyncs on filter change).
        // Must be the DISPLAY list's length: filtered_evolution_entries
        // dedupes components the engine lists as both added and removed, so
        // the raw list lengths would let the cursor walk past the end.
        let component_count = crate::tui::views::filtered_evolution_entries(
            &result,
            crate::tui::app::TimelineComponentFilter::All,
        )
        .len();

        let mut app = Self::base(AppMode::Timeline);
        app.data.timeline_result = Some(result);
        app.tabs.timeline = TimelineState::new_with_versions(version_count);
        app.tabs.timeline.total_components = component_count;
        app.overlays.view_switcher.available_views =
            vec![crate::tui::app_states::MultiViewType::Timeline];
        app
    }

    /// Create a new app for matrix mode
    #[must_use]
    pub fn new_matrix(result: MatrixResult) -> Self {
        let sbom_count = result.sboms.len();
        let cluster_count = result.clustering.as_ref().map_or(0, |c| c.clusters.len());

        let mut app = Self::base(AppMode::Matrix);
        app.data.matrix_result = Some(result);
        app.tabs.matrix = MatrixState::new_with_size(sbom_count);
        app.tabs.matrix.total_clusters = cluster_count;
        app.overlays.view_switcher.available_views =
            vec![crate::tui::app_states::MultiViewType::Matrix];
        app
    }
}
