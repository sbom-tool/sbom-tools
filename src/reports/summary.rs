//! Summary report generator for shell output.
//!
//! Provides a compact, human-readable summary for terminal usage.

use super::escape::sanitize_line;
use super::{ReportConfig, ReportError, ReportFormat, ReportGenerator, ReportType};
use crate::diff::DiffResult;
use crate::model::NormalizedSbom;

/// Apply ANSI color formatting if colored output is enabled.
fn ansi_color(text: &str, color: &str, colored: bool) -> String {
    if colored {
        match color {
            "red" => format!("\x1b[31m{text}\x1b[0m"),
            "green" => format!("\x1b[32m{text}\x1b[0m"),
            "yellow" => format!("\x1b[33m{text}\x1b[0m"),
            "magenta" => format!("\x1b[35m{text}\x1b[0m"),
            "cyan" => format!("\x1b[36m{text}\x1b[0m"),
            "bold" => format!("\x1b[1m{text}\x1b[0m"),
            "dim" => format!("\x1b[2m{text}\x1b[0m"),
            _ => text.to_string(),
        }
    } else {
        text.to_string()
    }
}

/// Map a severity label to the shared 4-color scheme used by the TUI
/// (`src/tui/theme.rs`) and the side-by-side report: Critical=magenta,
/// High=red, Medium=yellow, Low=cyan. Unknown severities are left uncolored.
fn severity_color_name(severity: &str) -> &'static str {
    match severity.to_lowercase().as_str() {
        "critical" => "magenta",
        "high" => "red",
        "medium" => "yellow",
        "low" => "cyan",
        _ => "",
    }
}

/// Summary reporter for shell output
pub struct SummaryReporter {
    /// Use colored output
    colored: bool,
}

impl SummaryReporter {
    /// Create a new summary reporter
    #[must_use]
    pub const fn new() -> Self {
        Self { colored: true }
    }

    /// Disable colored output
    #[must_use]
    pub const fn no_color(mut self) -> Self {
        self.colored = false;
        self
    }

    fn color(&self, text: &str, color: &str) -> String {
        ansi_color(text, color, self.colored)
    }
}

impl Default for SummaryReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportGenerator for SummaryReporter {
    fn generate_diff_report(
        &self,
        result: &DiffResult,
        old_sbom: &NormalizedSbom,
        new_sbom: &NormalizedSbom,
        _config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut lines = Vec::new();

        // Header
        lines.push(self.color("SBOM Diff Summary", "bold"));
        lines.push(self.color("─".repeat(40).as_str(), "dim"));

        // File info
        let old_name = sanitize_line(old_sbom.document.name.as_deref().unwrap_or("old"));
        let new_name = sanitize_line(new_sbom.document.name.as_deref().unwrap_or("new"));
        lines.push(format!(
            "{}  {} → {}",
            self.color("Files:", "cyan"),
            old_name,
            new_name
        ));

        // Component counts
        lines.push(format!(
            "{}  {} → {} components",
            self.color("Size:", "cyan"),
            old_sbom.component_count(),
            new_sbom.component_count()
        ));

        lines.push(String::new());

        // Changes
        lines.push(self.color("Changes:", "bold"));

        let added = result.summary.components_added;
        let removed = result.summary.components_removed;
        let modified = result.summary.components_modified;

        if added > 0 {
            lines.push(format!(
                "  {} {} added",
                self.color(&format!("+{added}"), "green"),
                if added == 1 {
                    "component"
                } else {
                    "components"
                }
            ));
        }
        if removed > 0 {
            lines.push(format!(
                "  {} {} removed",
                self.color(&format!("-{removed}"), "red"),
                if removed == 1 {
                    "component"
                } else {
                    "components"
                }
            ));
        }
        if modified > 0 {
            lines.push(format!(
                "  {} {} modified",
                self.color(&format!("~{modified}"), "yellow"),
                if modified == 1 {
                    "component"
                } else {
                    "components"
                }
            ));
        }
        // Renames are part of the modified count. They are named here
        // because a rename is the matcher's judgement that two differently
        // named components are one: worth a look, never to be buried in a
        // count.
        let renamed = result.summary.components_renamed;
        if renamed > 0 {
            const SHOWN: usize = 5;
            let mut names: Vec<String> = result
                .components
                .modified
                .iter()
                .filter(|comp| comp.change_type != crate::diff::ChangeType::Unchanged)
                .filter_map(|comp| {
                    comp.renamed_from.as_deref().map(|old_name| {
                        format!(
                            "{} → {}",
                            sanitize_line(old_name),
                            sanitize_line(&comp.name)
                        )
                    })
                })
                .take(SHOWN)
                .collect();
            if renamed > SHOWN {
                names.push(format!("and {} more", renamed - SHOWN));
            }
            lines.push(format!("     {renamed} renamed: {}", names.join(", ")));
        }
        if added == 0 && removed == 0 && modified == 0 {
            lines.push(format!("  {}", self.color("No changes", "dim")));
        }

        // Document-metadata changes (author/tool/timestamp/spec-version/etc.)
        if !result.metadata_changes.is_empty() {
            lines.push(String::new());
            lines.push(self.color("Metadata:", "bold"));
            for change in &result.metadata_changes {
                let old = change.old_value.as_deref().unwrap_or("∅");
                let new = change.new_value.as_deref().unwrap_or("∅");
                lines.push(format!(
                    "  {}: {} → {}",
                    sanitize_line(&change.field),
                    sanitize_line(old),
                    sanitize_line(new),
                ));
            }
        }

        // Vulnerabilities
        let vulns_intro = result.summary.vulnerabilities_introduced;
        let vulns_resolved = result.summary.vulnerabilities_resolved;

        if vulns_intro > 0 || vulns_resolved > 0 {
            lines.push(String::new());
            lines.push(self.color("Vulnerabilities:", "bold"));

            if vulns_intro > 0 {
                lines.push(format!(
                    "  {} {} introduced",
                    self.color(&format!("!{vulns_intro}"), "red"),
                    if vulns_intro == 1 {
                        "vulnerability"
                    } else {
                        "vulnerabilities"
                    }
                ));
            }
            if vulns_resolved > 0 {
                lines.push(format!(
                    "  {} {} resolved",
                    self.color(&format!("✓{vulns_resolved}"), "green"),
                    if vulns_resolved == 1 {
                        "vulnerability"
                    } else {
                        "vulnerabilities"
                    }
                ));
            }
        }

        // End-of-life summary (from new SBOM)
        {
            let eol_counts = count_eol_statuses(new_sbom);
            if eol_counts.total > 0 {
                lines.push(String::new());
                lines.push(self.color("End-of-Life:", "bold"));
                let mut parts = Vec::new();
                if eol_counts.eol > 0 {
                    parts.push(self.color(&format!("{} EOL", eol_counts.eol), "red"));
                }
                if eol_counts.approaching > 0 {
                    parts.push(
                        self.color(&format!("{} approaching", eol_counts.approaching), "yellow"),
                    );
                }
                if eol_counts.supported > 0 {
                    parts.push(self.color(&format!("{} supported", eol_counts.supported), "green"));
                }
                if eol_counts.security_only > 0 {
                    parts.push(format!("{} security-only", eol_counts.security_only));
                }
                if eol_counts.unknown > 0 {
                    parts.push(format!("{} unknown", eol_counts.unknown));
                }
                lines.push(format!("  {}", parts.join(", ")));
            }
        }

        // Graph changes
        if let Some(ref summary) = result.graph_summary
            && summary.total_changes > 0
        {
            lines.push(String::new());
            lines.push(self.color("Graph Changes:", "bold"));
            lines.push(format!(
                "  {} added, {} removed, {} rel changed, {} reparented, {} depth changes",
                summary.dependencies_added,
                summary.dependencies_removed,
                summary.relationship_changed,
                summary.reparented,
                summary.depth_changed,
            ));

            // Impact breakdown
            let mut impact_parts = Vec::new();
            if summary.by_impact.critical > 0 {
                impact_parts
                    .push(self.color(&format!("{} critical", summary.by_impact.critical), "red"));
            }
            if summary.by_impact.high > 0 {
                impact_parts
                    .push(self.color(&format!("{} high", summary.by_impact.high), "yellow"));
            }
            if summary.by_impact.medium > 0 {
                impact_parts.push(format!("{} medium", summary.by_impact.medium));
            }
            if summary.by_impact.low > 0 {
                impact_parts.push(format!("{} low", summary.by_impact.low));
            }
            if !impact_parts.is_empty() {
                lines.push(format!("  By impact: {}", impact_parts.join(", ")));
            }
        }

        // ML metric regressions (and AI-BOM provenance/PII signals)
        if !result.ml_regressions.is_empty() {
            lines.push(String::new());
            lines.push(self.color(
                &format!("ML Regressions ({}):", result.ml_regressions.len()),
                "red",
            ));
            for reg in &result.ml_regressions {
                lines.push(format!(
                    "  {} {}: {} -> {}",
                    sanitize_line(&reg.component),
                    sanitize_line(&reg.metric),
                    reg.previous_value,
                    reg.new_value
                ));
            }
        }

        // Cryptographic downgrades between two CBOMs
        if !result.crypto_regressions.is_empty() {
            lines.push(String::new());
            lines.push(self.color("Cryptographic downgrades:", "bold"));
            for regression in &result.crypto_regressions {
                lines.push(format!(
                    "  {} {}",
                    self.color("↓", "red"),
                    sanitize_line(&regression.detail)
                ));
            }
        }

        // Score
        lines.push(String::new());
        let score = result.semantic_score;
        let score_color = if score > 90.0 {
            "green"
        } else if score > 70.0 {
            "yellow"
        } else {
            "red"
        };
        lines.push(format!(
            "{}  {}",
            self.color("Similarity:", "cyan"),
            self.color(&format!("{score:.1}%"), score_color)
        ));

        Ok(lines.join("\n"))
    }

    fn generate_view_report(
        &self,
        sbom: &NormalizedSbom,
        _config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut lines = Vec::new();

        // Header
        lines.push(self.color("SBOM Summary", "bold"));
        lines.push(self.color("─".repeat(40).as_str(), "dim"));

        // Basic info
        if let Some(name) = &sbom.document.name {
            lines.push(format!(
                "{}  {}",
                self.color("Name:", "cyan"),
                sanitize_line(name)
            ));
        }
        lines.push(format!(
            "{}  {}",
            self.color("Format:", "cyan"),
            sbom.document.format
        ));
        lines.push(format!(
            "{}  {}",
            self.color("Components:", "cyan"),
            sbom.component_count()
        ));
        lines.push(format!(
            "{}  {}",
            self.color("Dependencies:", "cyan"),
            sbom.edges.len()
        ));

        // Ecosystems
        let ecosystems: Vec<_> = sbom
            .ecosystems()
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        if !ecosystems.is_empty() {
            let joined = ecosystems.join(", ");
            lines.push(format!(
                "{}  {}",
                self.color("Ecosystems:", "cyan"),
                sanitize_line(&joined)
            ));
        }

        // Vulnerabilities
        let counts = sbom.vulnerability_counts();
        let total_vulns = counts.critical + counts.high + counts.medium + counts.low;
        if total_vulns > 0 {
            lines.push(String::new());
            lines.push(self.color("Vulnerabilities:", "bold"));
            if counts.critical > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!("Critical: {}", counts.critical),
                        severity_color_name("critical")
                    )
                ));
            }
            if counts.high > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!("High: {}", counts.high),
                        severity_color_name("high")
                    )
                ));
            }
            if counts.medium > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!("Medium: {}", counts.medium),
                        severity_color_name("medium")
                    )
                ));
            }
            if counts.low > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(&format!("Low: {}", counts.low), severity_color_name("low"))
                ));
            }
        }

        // Crypto summary (if crypto components exist)
        let crypto_metrics = crate::quality::CryptographyMetrics::from_sbom(sbom);
        if crypto_metrics.has_data() {
            lines.push(String::new());
            lines.push(self.color(
                &format!("Crypto: {} assets", crypto_metrics.total_crypto_components),
                "bold",
            ));
            lines.push(format!(
                "  Algorithms: {} | Certificates: {} | Keys: {} | Protocols: {}",
                crypto_metrics.algorithms_count,
                crypto_metrics.certificates_count,
                crypto_metrics.keys_count,
                crypto_metrics.protocols_count,
            ));
            // `None` (no algorithms) omits the row — 0/0 readiness is absence
            // of evidence, not a perfect score.
            if let Some(readiness) = crypto_metrics.quantum_readiness_score() {
                let color = if readiness >= 80.0 {
                    "green"
                } else if readiness >= 40.0 {
                    "yellow"
                } else {
                    "red"
                };
                lines.push(format!(
                    "  {}",
                    self.color(&format!("Quantum readiness: {readiness:.0}%"), color)
                ));
            }
            if crypto_metrics.weak_algorithm_count > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!("Weak algorithms: {}", crypto_metrics.weak_algorithm_count),
                        "red"
                    )
                ));
            }
            if crypto_metrics.expired_certificates > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!(
                            "Expired certificates: {}",
                            crypto_metrics.expired_certificates
                        ),
                        "red"
                    )
                ));
            }
            if crypto_metrics.compromised_keys > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!("Compromised keys: {}", crypto_metrics.compromised_keys),
                        "red"
                    )
                ));
            }
        }

        // AI-BOM summary (if ML model or dataset components exist)
        let ml_models: Vec<_> = sbom
            .components
            .values()
            .filter(|c| {
                c.component_type == crate::model::ComponentType::MachineLearningModel
                    || c.ml_model.is_some()
            })
            .collect();
        let datasets: Vec<_> = sbom
            .components
            .values()
            .filter(|c| c.dataset.is_some())
            .collect();
        if !ml_models.is_empty() || !datasets.is_empty() {
            lines.push(String::new());
            lines.push(self.color(
                &format!(
                    "AI-BOM: {} model(s), {} dataset(s)",
                    ml_models.len(),
                    datasets.len()
                ),
                "bold",
            ));
            let mut archs: Vec<String> = ml_models
                .iter()
                .filter_map(|c| {
                    c.ml_model.as_ref().and_then(|m| {
                        m.architecture_family
                            .clone()
                            .or_else(|| m.architecture_name.clone())
                    })
                })
                .collect();
            archs.sort();
            archs.dedup();
            if !archs.is_empty() {
                let sanitized: Vec<_> = archs.iter().map(|a| sanitize_line(a)).collect();
                lines.push(format!("  Architectures: {}", sanitized.join(", ")));
            }
            let pii_count = datasets
                .iter()
                .filter(|c| {
                    c.dataset.as_ref().is_some_and(|d| {
                        d.sensitivity_classifications.iter().any(|s| {
                            let s = s.to_ascii_lowercase();
                            s.contains("pii")
                                || s.contains("personal")
                                || s.contains("sensitive")
                                || s.contains("confidential")
                        })
                    })
                })
                .count();
            if pii_count > 0 {
                lines.push(format!(
                    "  {}",
                    self.color(&format!("PII/sensitive datasets: {pii_count}"), "yellow")
                ));
            }
            let ai_report =
                crate::quality::QualityScorer::new(crate::quality::ScoringProfile::AiReadiness)
                    .score(sbom);
            if let Some(ai_m) = ai_report.ai_readiness_metrics.as_ref()
                && !ai_m.is_not_applicable()
            {
                let color = if ai_report.overall_score >= 80.0 {
                    "green"
                } else if ai_report.overall_score >= 60.0 {
                    "yellow"
                } else {
                    "red"
                };
                lines.push(format!(
                    "  {}",
                    self.color(
                        &format!(
                            "AI Readiness: {:.1}/100 (Grade {})",
                            ai_report.overall_score,
                            ai_report.grade.letter()
                        ),
                        color
                    )
                ));
            }
        }

        Ok(lines.join("\n"))
    }

    fn format(&self) -> ReportFormat {
        ReportFormat::Summary
    }
}

/// Table reporter for terminal output with aligned columns
pub struct TableReporter {
    /// Use colored output
    colored: bool,
}

impl TableReporter {
    /// Create a new table reporter
    #[must_use]
    pub const fn new() -> Self {
        Self { colored: true }
    }

    /// Disable colored output
    #[must_use]
    pub const fn no_color(mut self) -> Self {
        self.colored = false;
        self
    }

    fn color(&self, text: &str, color: &str) -> String {
        ansi_color(text, color, self.colored)
    }
}

impl Default for TableReporter {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportGenerator for TableReporter {
    fn generate_diff_report(
        &self,
        result: &DiffResult,
        _old_sbom: &NormalizedSbom,
        _new_sbom: &NormalizedSbom,
        config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut lines = Vec::new();

        // Header
        lines.push(format!(
            "{:<12} {:<40} {:<15} {:<15}",
            self.color("STATUS", "bold"),
            self.color("COMPONENT", "bold"),
            self.color("OLD VERSION", "bold"),
            self.color("NEW VERSION", "bold")
        ));
        lines.push("─".repeat(85));

        // Added components
        for comp in &result.components.added {
            let version = sanitize_line(comp.new_version.as_deref().unwrap_or("-"));
            lines.push(format!(
                "{:<12} {:<40} {:<15} {:<15}",
                self.color("+ Added", "green"),
                truncate(&sanitize_line(&comp.name), 40),
                "-",
                version
            ));
        }

        // Removed components
        for comp in &result.components.removed {
            let version = sanitize_line(comp.old_version.as_deref().unwrap_or("-"));
            lines.push(format!(
                "{:<12} {:<40} {:<15} {:<15}",
                self.color("- Removed", "red"),
                truncate(&sanitize_line(&comp.name), 40),
                version,
                "-"
            ));
        }

        // Modified components
        for comp in &result.components.modified {
            let old_ver = sanitize_line(comp.old_version.as_deref().unwrap_or("-"));
            let new_ver = sanitize_line(comp.new_version.as_deref().unwrap_or("-"));
            let (label, color) = if comp.change_type == crate::diff::ChangeType::Unchanged {
                ("= Unchanged", "white")
            } else if comp.renamed_from.is_some() {
                ("→ Renamed", "yellow")
            } else {
                ("~ Modified", "yellow")
            };
            // A rename shows both names; the row is not truncated, so
            // neither name is cut off.
            let name = match comp.renamed_from.as_deref() {
                Some(old_name) => {
                    format!(
                        "{} → {}",
                        sanitize_line(old_name),
                        sanitize_line(&comp.name)
                    )
                }
                None => truncate(&sanitize_line(&comp.name), 40),
            };
            lines.push(format!(
                "{:<12} {:<40} {:<15} {:<15}",
                self.color(label, color),
                name,
                old_ver,
                new_ver
            ));
        }

        // Vulnerabilities section
        if !result.vulnerabilities.introduced.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{:<12} {:<20} {:<10} {:<40}",
                self.color("VULNS", "bold"),
                self.color("ID", "bold"),
                self.color("SEVERITY", "bold"),
                self.color("COMPONENT", "bold")
            ));
            lines.push("─".repeat(85));

            for vuln in &result.vulnerabilities.introduced {
                let severity = sanitize_line(&vuln.severity);
                let severity_colored = match severity_color_name(&vuln.severity) {
                    "" => severity.into_owned(),
                    name => self.color(&severity, name),
                };
                lines.push(format!(
                    "{:<12} {:<20} {:<10} {:<40}",
                    self.color("! NEW", "red"),
                    truncate(&sanitize_line(&vuln.id), 20),
                    severity_colored,
                    truncate(&sanitize_line(&vuln.component_name), 40)
                ));
            }
        }

        // Dependency graph changes (`--graph-diff`)
        if config.includes(ReportType::Dependencies) && !result.graph_changes.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{:<12} {:<10} {:<40} {}",
                self.color("GRAPH", "bold"),
                self.color("IMPACT", "bold"),
                self.color("COMPONENT", "bold"),
                self.color("CHANGE", "bold")
            ));
            lines.push("─".repeat(85));

            for change in &result.graph_changes {
                let row = super::graph_changes::GraphChangeRow::of(change);
                let impact = row.impact.to_uppercase();
                let impact = match row.impact {
                    "critical" => self.color(&impact, "red"),
                    "high" => self.color(&impact, "yellow"),
                    _ => impact,
                };
                // The change is last and is not cut: it names what moved
                // where.
                lines.push(format!(
                    "{:<12} {:<10} {:<40} {}: {}",
                    self.color("~ Graph", "yellow"),
                    impact,
                    truncate(&sanitize_line(row.component), 40),
                    row.kind,
                    sanitize_line(&row.details())
                ));
            }
        }

        // ML Metric Regressions
        if !result.ml_regressions.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{:<12} {:<30} {:<20} {:<12} {:<12}",
                self.color("ML REGR", "bold"),
                self.color("COMPONENT", "bold"),
                self.color("METRIC", "bold"),
                self.color("PREVIOUS", "bold"),
                self.color("NEW", "bold")
            ));
            lines.push("─".repeat(85));
            for reg in &result.ml_regressions {
                lines.push(format!(
                    "{:<12} {:<30} {:<20} {:<12} {:<12}",
                    self.color("! REGRESS", "red"),
                    truncate(&sanitize_line(&reg.component), 30),
                    truncate(&sanitize_line(&reg.metric), 20),
                    reg.previous_value,
                    reg.new_value
                ));
            }
        }

        // Cryptographic downgrades between two CBOMs
        if !result.crypto_regressions.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "{:<12} {:<22} {}",
                self.color("CRYPTO", "bold"),
                self.color("KIND", "bold"),
                self.color("DOWNGRADE", "bold")
            ));
            lines.push("─".repeat(85));
            for regression in &result.crypto_regressions {
                // The sentence is last and is not cut: it names both
                // algorithms.
                lines.push(format!(
                    "{:<12} {:<22} {}",
                    self.color("↓ Crypto", "red"),
                    regression.kind.as_str(),
                    sanitize_line(&regression.detail)
                ));
            }
        }

        // Summary footer
        lines.push(String::new());
        let renamed = match result.summary.components_renamed {
            0 => String::new(),
            count => format!(" ({count} renamed)"),
        };
        lines.push(format!(
            "Total: {} added, {} removed, {} modified{renamed} | Vulns: {} new, {} resolved | Similarity: {:.1}%",
            result.summary.components_added,
            result.summary.components_removed,
            result.summary.components_modified,
            result.summary.vulnerabilities_introduced,
            result.summary.vulnerabilities_resolved,
            result.semantic_score
        ));

        Ok(lines.join("\n"))
    }

    fn generate_view_report(
        &self,
        sbom: &NormalizedSbom,
        _config: &ReportConfig,
    ) -> Result<String, ReportError> {
        let mut lines = Vec::new();

        // Header
        lines.push(format!(
            "{:<40} {:<15} {:<20} {:<10}",
            self.color("COMPONENT", "bold"),
            self.color("VERSION", "bold"),
            self.color("LICENSE", "bold"),
            self.color("VULNS", "bold")
        ));
        lines.push("─".repeat(90));

        // Components (limit to 50 for readability)
        let mut components: Vec<_> = sbom.components.values().collect();
        components.sort_by(|a, b| a.name.cmp(&b.name));

        for comp in components.iter().take(50) {
            let version = comp.version.as_deref().unwrap_or("-");
            let license = comp
                .licenses
                .declared
                .first()
                .map_or("-", |l| l.display_name());
            let vulns = comp.vulnerabilities.len();
            let vuln_display = if vulns > 0 {
                self.color(&vulns.to_string(), "red")
            } else {
                "0".to_string()
            };

            lines.push(format!(
                "{:<40} {:<15} {:<20} {:<10}",
                truncate(&sanitize_line(&comp.name), 40),
                truncate(&sanitize_line(version), 15),
                truncate(&sanitize_line(license), 20),
                vuln_display
            ));
        }

        if components.len() > 50 {
            lines.push(self.color(
                &format!("... and {} more components", components.len() - 50),
                "dim",
            ));
        }

        // Summary
        lines.push(String::new());
        let counts = sbom.vulnerability_counts();
        let unknown_str = if counts.unknown > 0 {
            format!(", {} unknown", counts.unknown)
        } else {
            String::new()
        };
        lines.push(format!(
            "Total: {} components, {} dependencies | Vulns: {} critical, {} high, {} medium, {} low{}",
            sbom.component_count(),
            sbom.edges.len(),
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            unknown_str
        ));

        Ok(lines.join("\n"))
    }

    fn format(&self) -> ReportFormat {
        ReportFormat::Table
    }
}

/// Truncate a string to fit within `max_len` (UTF-8 safe)
fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else if max_len > 3 {
        let end = floor_char_boundary(s, max_len - 3);
        format!("{}...", &s[..end])
    } else {
        let end = floor_char_boundary(s, max_len);
        s[..end].to_string()
    }
}

/// EOL status counts for summary display.
struct EolCounts {
    total: usize,
    eol: usize,
    approaching: usize,
    supported: usize,
    security_only: usize,
    unknown: usize,
}

/// Count EOL statuses across all components in an SBOM.
fn count_eol_statuses(sbom: &NormalizedSbom) -> EolCounts {
    use crate::model::EolStatus;

    let mut counts = EolCounts {
        total: 0,
        eol: 0,
        approaching: 0,
        supported: 0,
        security_only: 0,
        unknown: 0,
    };

    for comp in sbom.components.values() {
        if let Some(eol) = &comp.eol {
            counts.total += 1;
            match eol.status {
                EolStatus::EndOfLife => counts.eol += 1,
                EolStatus::ApproachingEol => counts.approaching += 1,
                EolStatus::Supported => counts.supported += 1,
                EolStatus::SecurityOnly => counts.security_only += 1,
                EolStatus::Unknown => counts.unknown += 1,
            }
        }
    }

    counts
}

/// Find the largest byte index <= `index` that is a valid UTF-8 char boundary.
const fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        s.len()
    } else {
        let mut i = index;
        while i > 0 && !s.is_char_boundary(i) {
            i -= 1;
        }
        i
    }
}

#[cfg(test)]
mod tests {
    use super::{ansi_color, severity_color_name};

    #[test]
    fn severity_colors_match_shared_four_color_scheme() {
        // The shared scheme (src/tui/theme.rs, src/reports/sidebyside.rs):
        // Critical=magenta, High=red, Medium=yellow, Low=cyan.
        assert_eq!(severity_color_name("critical"), "magenta");
        assert_eq!(severity_color_name("high"), "red");
        assert_eq!(severity_color_name("medium"), "yellow");
        assert_eq!(severity_color_name("low"), "cyan");

        // Case-insensitive.
        assert_eq!(severity_color_name("CRITICAL"), "magenta");
        assert_eq!(severity_color_name("High"), "red");

        // Unknown severities are left uncolored.
        assert_eq!(severity_color_name("none"), "");
        assert_eq!(severity_color_name(""), "");
    }

    #[test]
    fn four_severities_render_distinct_ansi_colors() {
        let critical = ansi_color("x", severity_color_name("critical"), true);
        let high = ansi_color("x", severity_color_name("high"), true);
        let medium = ansi_color("x", severity_color_name("medium"), true);
        let low = ansi_color("x", severity_color_name("low"), true);

        // Each severity maps to its own ANSI SGR code: 35/31/33/36.
        assert_eq!(critical, "\x1b[35mx\x1b[0m");
        assert_eq!(high, "\x1b[31mx\x1b[0m");
        assert_eq!(medium, "\x1b[33mx\x1b[0m");
        assert_eq!(low, "\x1b[36mx\x1b[0m");

        // All four are distinct from one another.
        let all = [&critical, &high, &medium, &low];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "severities {i} and {j} share a color");
                }
            }
        }
    }
}
