//! One vulnerability has one remediation deadline, whichever report shows it.
//!
//! `view -o html` worked the deadline out with its own table of days per
//! severity (15, 30, 90, 180) and never looked at a KEV due date. Every diff
//! report used another (1, 7, 30, 90, after the KEV due date). A critical
//! vulnerability published ten days ago was "5d left" in one report and
//! "9d late" in the other.

use jiff::{SignedDuration, Timestamp};
use sbom_tools::DiffEngine;
use sbom_tools::diff::{SlaPolicy, SlaStatus};
use sbom_tools::model::{
    Component, DocumentMetadata, KevInfo, NormalizedSbom, Severity, VulnerabilityRef,
    VulnerabilitySource,
};
use sbom_tools::reports::{HtmlReporter, JsonReporter, ReportConfig, ReportGenerator};

fn days_ago(days: i64) -> Timestamp {
    // Whole days back: the same time of day in UTC, so the two dates are
    // exactly `days` apart whenever the test runs.
    Timestamp::now() - SignedDuration::from_hours(days * 24)
}

fn vulnerability(id: &str, severity: Severity, published_days_ago: i64) -> VulnerabilityRef {
    let mut vuln = VulnerabilityRef::new(id.to_string(), VulnerabilitySource::Nvd);
    vuln.severity = Some(severity);
    vuln.published = Some(days_ago(published_days_ago));
    vuln
}

fn sbom(vulnerabilities: Vec<VulnerabilityRef>) -> NormalizedSbom {
    let mut component = Component::new("alpha".to_string(), "alpha-ref".to_string());
    component.version = Some("1.0.0".to_string());
    component.vulnerabilities = vulnerabilities;
    let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
    sbom.add_component(component);
    sbom.calculate_content_hash();
    sbom
}

/// The SLA cell of a vulnerability's row in an HTML report: its class and
/// its text.
fn sla_cell(html: &str, id: &str) -> (String, String) {
    let row_start = html
        .find(&format!("<td>{id}</td>"))
        .unwrap_or_else(|| panic!("no row for {id}"));
    let row = &html[row_start..];
    let row = &row[..row.find("</tr>").expect("the row ends")];
    let class_start = row.find("class=\"sla-").expect("an SLA cell") + "class=\"".len();
    let class_end = class_start + row[class_start..].find('"').expect("the class ends");
    let text_start = class_end + "\">".len();
    let text_end = text_start + row[text_start..].find('<').expect("the text ends");
    (
        row[class_start..class_end].to_string(),
        row[text_start..text_end].to_string(),
    )
}

fn reports(new: &NormalizedSbom) -> (String, String, serde_json::Value) {
    let old = sbom(Vec::new());
    let diff = DiffEngine::new().diff(&old, new).expect("the diff");
    let config = ReportConfig::all();
    let view = HtmlReporter::new()
        .generate_view_report(new, &config)
        .expect("the view report");
    let diff_html = HtmlReporter::new()
        .generate_diff_report(&diff, &old, new, &config)
        .expect("the diff report");
    let diff_json = JsonReporter::new()
        .generate_diff_report(&diff, &old, new, &config)
        .expect("the diff JSON");
    (
        view,
        diff_html,
        serde_json::from_str(&diff_json).expect("JSON"),
    )
}

#[test]
fn the_view_report_and_the_diff_report_show_the_same_deadline() {
    let new = sbom(vec![
        vulnerability("CVE-2026-0001", Severity::Critical, 10),
        vulnerability("CVE-2026-0002", Severity::High, 5),
        vulnerability("CVE-2026-0003", Severity::Medium, 40),
        vulnerability("CVE-2026-0004", Severity::Low, 20),
    ]);
    let (view, diff, _) = reports(&new);

    for (id, class, text) in [
        // Critical: 1 day. High: 7. Medium: 30. Low: 90.
        ("CVE-2026-0001", "sla-overdue", "9d late"),
        ("CVE-2026-0002", "sla-due-soon", "2d left"),
        ("CVE-2026-0003", "sla-overdue", "10d late"),
        ("CVE-2026-0004", "sla-on-track", "70d left"),
    ] {
        let expected = (class.to_string(), text.to_string());
        assert_eq!(sla_cell(&diff, id), expected, "{id} in the diff report");
        assert_eq!(sla_cell(&view, id), expected, "{id} in the view report");
    }
}

/// A KEV due date is a deadline somebody set: it comes before the days a
/// severity allows, in the view report as in the diff.
#[test]
fn a_kev_due_date_comes_first_in_both_reports() {
    let mut vuln = vulnerability("CVE-2026-0005", Severity::Low, 2);
    vuln.is_kev = true;
    vuln.kev_info = Some(KevInfo::new(
        days_ago(2),
        days_ago(-2),
        "Apply the update".to_string(),
    ));
    let new = sbom(vec![vuln]);
    let (view, diff, json) = reports(&new);

    let expected = ("sla-due-soon".to_string(), "2d left".to_string());
    assert_eq!(sla_cell(&diff, "CVE-2026-0005"), expected);
    assert_eq!(sla_cell(&view, "CVE-2026-0005"), expected);
    assert_eq!(
        json["reports"]["vulnerabilities"]["introduced"][0]["sla_category"],
        "due_soon"
    );
}

/// The policy is one function, and a report that has only the SBOM's own
/// record of a vulnerability gets the status a diff gives it.
#[test]
fn the_status_of_a_vulnerability_is_the_status_the_diff_gives_it() {
    let cases = [
        (Severity::Critical, 0, SlaStatus::DueSoon(1)),
        (Severity::Critical, 10, SlaStatus::Overdue(9)),
        (Severity::High, 3, SlaStatus::OnTrack(4)),
        (Severity::Medium, 28, SlaStatus::DueSoon(2)),
        (Severity::Low, 100, SlaStatus::Overdue(10)),
        (Severity::Info, 100, SlaStatus::NoDueDate),
    ];
    for (severity, age, expected) in cases {
        let vuln = vulnerability("CVE-2026-0009", severity.clone(), age);
        let (status, days) = SlaStatus::of_vulnerability(&vuln, &SlaPolicy::default());
        assert_eq!(status, expected, "{severity} published {age} days ago");
        assert_eq!(days, Some(age));

        let new = sbom(vec![vuln]);
        let diff = DiffEngine::new()
            .diff(&sbom(Vec::new()), &new)
            .expect("the diff");
        assert_eq!(
            diff.vulnerabilities.introduced[0].sla_status(&SlaPolicy::default()),
            expected
        );
    }

    let undated = VulnerabilityRef::new("CVE-2026-0010".to_string(), VulnerabilitySource::Nvd);
    assert_eq!(
        SlaStatus::of_vulnerability(&undated, &SlaPolicy::default()),
        (SlaStatus::NoDueDate, None)
    );
}

/// The days come from the report's configuration (`output.sla_days`), and
/// both reports read the same ones. A KEV due date still comes first.
#[test]
fn both_reports_follow_the_days_they_are_given() {
    let mut kev = vulnerability("CVE-2026-0012", Severity::High, 2);
    kev.is_kev = true;
    kev.kev_info = Some(KevInfo::new(
        days_ago(2),
        days_ago(-2),
        "Apply the update".to_string(),
    ));
    let new = sbom(vec![
        vulnerability("CVE-2026-0011", Severity::High, 10),
        kev,
    ]);
    let old = sbom(Vec::new());
    let diff = DiffEngine::new().diff(&old, &new).expect("the diff");
    let config = ReportConfig {
        sla: SlaPolicy {
            high: 30,
            ..SlaPolicy::default()
        },
        ..ReportConfig::all()
    };
    let view = HtmlReporter::new()
        .generate_view_report(&new, &config)
        .expect("the view report");
    let diff_html = HtmlReporter::new()
        .generate_diff_report(&diff, &old, &new, &config)
        .expect("the diff report");

    for (id, class, text) in [
        ("CVE-2026-0011", "sla-on-track", "20d left"),
        ("CVE-2026-0012", "sla-due-soon", "2d left"),
    ] {
        let expected = (class.to_string(), text.to_string());
        assert_eq!(
            sla_cell(&diff_html, id),
            expected,
            "{id} in the diff report"
        );
        assert_eq!(sla_cell(&view, id), expected, "{id} in the view report");
    }
}

#[test]
fn a_severity_without_days_has_no_deadline_under_any_policy() {
    let policy = SlaPolicy {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
    };
    for severity in ["info", "none", "unknown", ""] {
        assert_eq!(policy.days_for(severity), None, "{severity:?}");
        assert_eq!(
            SlaStatus::from_days(severity, Some(400), None, &policy),
            SlaStatus::NoDueDate
        );
    }
    // Zero days: due on the day of publication.
    assert_eq!(
        SlaStatus::from_days("critical", Some(0), None, &policy),
        SlaStatus::DueSoon(0)
    );
}
