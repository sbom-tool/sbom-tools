//! The number of components a quality recommendation names is a count, not
//! a percentage turned back into one.
//!
//! "Add version information" said how many components it was about by
//! taking the percentage that have a version, as a 32-bit float, and
//! multiplying it back by the number of components. The product was cut to
//! a whole number, so it was one too many for about one SBOM in nine (five
//! of six with a version gave "2 affected"), and the number it was
//! multiplied by counted file entries that the percentage leaves out.

use sbom_tools::model::{Component, ComponentType, DocumentMetadata, NormalizedSbom};
use sbom_tools::quality::{QualityScorer, Recommendation, ScoringProfile};

fn package(index: usize, with_version: bool) -> Component {
    let name = format!("lib{index}");
    let mut component = Component::new(name.clone(), format!("ref-{index}"));
    if with_version {
        component.version = Some("1.0.0".to_string());
    }
    component
}

fn file(index: usize) -> Component {
    let mut component = Component::new(format!("src/file{index}.c"), format!("file-{index}"));
    component.component_type = ComponentType::File;
    component
}

fn sbom(components: Vec<Component>) -> NormalizedSbom {
    let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
    for component in components {
        sbom.add_component(component);
    }
    sbom.calculate_content_hash();
    sbom
}

fn recommendation(sbom: &NormalizedSbom, about: &str) -> Option<Recommendation> {
    QualityScorer::new(ScoringProfile::Standard)
        .score(sbom)
        .recommendations
        .into_iter()
        .find(|r| r.message.to_lowercase().contains(about))
}

#[test]
fn five_of_six_with_a_version_is_one_without() {
    let sbom = sbom((0..6).map(|i| package(i, i != 0)).collect());

    let versions = recommendation(&sbom, "version").expect("a version recommendation");
    assert_eq!(versions.affected_count, 1);
    // One sixth of the 15 points the recommendation is worth.
    assert!((versions.impact - 2.5).abs() < 0.01, "{}", versions.impact);
}

#[test]
fn the_count_is_the_number_of_components_without_a_version() {
    for total in 1..=60 {
        for without in 0..=total {
            let sbom = sbom((0..total).map(|i| package(i, i >= without)).collect());
            let reported = recommendation(&sbom, "version").map_or(0, |r| r.affected_count);
            assert_eq!(reported, without, "{without} of {total} without a version");
        }
    }
}

/// A file entry has no version, supplier or hash to ask for: the
/// percentages leave it out, and so must the counts.
#[test]
fn file_entries_are_not_counted() {
    let mut components = vec![package(0, true), package(1, false)];
    components.extend((0..8).map(file));
    let sbom = sbom(components);

    let versions = recommendation(&sbom, "version").expect("a version recommendation");
    assert_eq!(versions.affected_count, 1, "one package has no version");
    // Half of the packages, so half of the 15 points.
    assert!((versions.impact - 7.5).abs() < 0.01, "{}", versions.impact);

    let suppliers = recommendation(&sbom, "supplier").expect("a supplier recommendation");
    assert_eq!(suppliers.affected_count, 2, "two packages have no supplier");
}

/// The counts are in the metrics next to the percentages they belong to.
#[test]
fn the_metrics_carry_the_counts() {
    let mut components = vec![package(0, true), package(1, false), package(2, false)];
    components.extend((0..4).map(file));
    let metrics = QualityScorer::new(ScoringProfile::Standard)
        .score(&sbom(components))
        .completeness_metrics;

    assert_eq!(metrics.total_components, 7);
    assert_eq!(metrics.package_components, 3);
    assert_eq!(metrics.missing_version, 2);
    assert_eq!(metrics.missing_supplier, 3);
    assert_eq!(metrics.missing_hashes, 3);
}
