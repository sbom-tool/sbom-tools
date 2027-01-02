//! From the bytes of an SBOM to its quality assessment, in three steps that
//! touch nothing else.
//!
//! 1. [`SbomInput::parse`] reads the bytes: the normalized SBOM, and the
//!    SHA-256 that says which document it is.
//! 2. [`assess_quality`] scores it with explicit [`QualityOptions`].
//! 3. [`QualityAssessment::to_json`] writes the `sbom-tools/quality/v1`
//!    document.
//!
//! No step opens a file, a connection or a config file, reads an environment
//! variable, or looks at the clock: the instant to judge at is an argument.
//! The same bytes and options therefore give the same result.
//! `sbom-tools quality` and the C ABI's score-with-options call assess
//! through this module; what they add is around it (files, `--config`,
//! enrichment, the other report formats, the gates and their exit codes).
//!
//! To score an SBOM with data from elsewhere, add the data to
//! [`SbomInput::sbom_mut`] between the first two steps, and name its sources
//! with [`QualityOptions::with_enriched_by`]: the digest is of the document
//! as it was read, so the report has to say that there was more.
//!
//! The result is what this library found in the document. It proves neither
//! where the document comes from nor that somebody else would find the same.
//!
//! ```
//! use sbom_tools::assessment::{QualityOptions, SbomInput, assess_quality};
//!
//! let document = br#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
//!     "components": [{"type": "library", "name": "zlib", "version": "1.3.1"}]}"#;
//! let as_of = "2027-01-01T00:00:00Z".parse()?;
//!
//! let input = SbomInput::parse(document)?;
//! let assessment = assess_quality(input.sbom(), &QualityOptions::at(as_of));
//!
//! assert_eq!(assessment.report().profile.to_string(), "standard");
//! assert!(assessment.score().is_some_and(|score| score < 100.0));
//! let json = assessment.to_json(&input.assessed())?;
//! assert!(json.contains(input.sha256()));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::model::NormalizedSbom;
use crate::parsers::{MAX_SBOM_FILE_SIZE, ParseError, parse_sbom_str};
use crate::pipeline::EnrichmentSource;
use crate::quality::{ComplianceRunConfig, QualityReport, QualityScorer, ScoringProfile};
use crate::reports::{AssessedSbom, ReportError, generate_quality_json_at};
use jiff::Timestamp;
use std::path::Path;

/// Why bytes are not an SBOM this library can read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum InputError {
    /// More bytes than the parsers take, from a file or from anywhere else.
    #[error("the SBOM has {size} bytes, more than the limit of {limit}")]
    TooLarge {
        /// The bytes passed in.
        size: u64,
        /// The most there may be.
        limit: u64,
    },
    /// Every format this library reads is UTF-8 text.
    #[error("the SBOM is not UTF-8 text: {0}")]
    NotUtf8(#[from] std::str::Utf8Error),
    /// The text is no SBOM, or none of a format and version that is read.
    #[error(transparent)]
    Parse(#[from] ParseError),
}

/// A parsed SBOM, and which document it was parsed from.
#[derive(Debug, Clone)]
pub struct SbomInput {
    sbom: NormalizedSbom,
    sha256: String,
    file_name: Option<String>,
}

impl SbomInput {
    /// Parse `bytes`, an SBOM in any format [`parse_sbom_str`] reads.
    ///
    /// The bytes are borrowed and not copied. They may be as many as an SBOM
    /// file may have.
    pub fn parse(bytes: &[u8]) -> Result<Self, InputError> {
        Self::parse_within(bytes, MAX_SBOM_FILE_SIZE)
    }

    fn parse_within(bytes: &[u8], limit: u64) -> Result<Self, InputError> {
        let size = bytes.len() as u64;
        if size > limit {
            return Err(InputError::TooLarge { size, limit });
        }
        let sbom = parse_sbom_str(std::str::from_utf8(bytes)?)?;
        let sha256 = AssessedSbom::new(&sbom, bytes).sha256().to_string();
        Ok(Self {
            sbom,
            sha256,
            file_name: None,
        })
    }

    /// The input as read from the file at `path`, which is not opened.
    /// Reports name the file without its directory.
    #[must_use]
    pub fn with_file_name(mut self, path: impl AsRef<Path>) -> Self {
        self.file_name = self
            .assessed()
            .with_file_name(path)
            .file_name()
            .map(str::to_string);
        self
    }

    /// The normalized SBOM.
    #[must_use]
    pub const fn sbom(&self) -> &NormalizedSbom {
        &self.sbom
    }

    /// The normalized SBOM, to add data to. The digest stays the one of the
    /// document as it was read.
    pub const fn sbom_mut(&mut self) -> &mut NormalizedSbom {
        &mut self.sbom
    }

    /// Lowercase hex SHA-256 of the bytes that were parsed.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The input as the report writers take it.
    #[must_use]
    pub fn assessed(&self) -> AssessedSbom<'_> {
        AssessedSbom::from_parts(&self.sbom, self.sha256.clone(), self.file_name.clone())
    }
}

/// What a quality assessment depends on besides the SBOM.
#[derive(Debug, Clone)]
pub struct QualityOptions {
    as_of: Timestamp,
    profile: Option<ScoringProfile>,
    compliance: ComplianceRunConfig,
    enriched_by: Vec<EnrichmentSource>,
}

impl QualityOptions {
    /// Judge at `as_of`, with the profile the document calls for (see
    /// [`ScoringProfile::default_for`]) and no compliance inputs.
    #[must_use]
    pub fn at(as_of: Timestamp) -> Self {
        Self {
            as_of,
            profile: None,
            compliance: ComplianceRunConfig::new().with_as_of(as_of),
            enriched_by: Vec::new(),
        }
    }

    /// Score with `profile`; `None` leaves the choice to the document.
    #[must_use]
    pub fn with_profile(mut self, profile: impl Into<Option<ScoringProfile>>) -> Self {
        self.profile = profile.into();
        self
    }

    /// The inputs of the profile's compliance check: the rule settings, the
    /// component scope, the PQC mode, the CRA sidecar and the product class.
    /// Its clock is the one of these options, whatever `compliance` has.
    #[must_use]
    pub fn with_compliance(mut self, compliance: ComplianceRunConfig) -> Self {
        self.compliance = compliance.with_as_of(self.as_of);
        self
    }

    /// The sources whose data was added to the SBOM after it was parsed, for
    /// the report to name.
    #[must_use]
    pub fn with_enriched_by(mut self, sources: Vec<EnrichmentSource>) -> Self {
        self.enriched_by = sources;
        self
    }

    /// The profile `sbom` is scored with.
    #[must_use]
    pub fn profile_for(&self, sbom: &NormalizedSbom) -> ScoringProfile {
        self.profile
            .unwrap_or_else(|| ScoringProfile::default_for(sbom))
    }

    /// The inputs of the compliance check, with the clock of these options.
    #[must_use]
    pub const fn compliance(&self) -> &ComplianceRunConfig {
        &self.compliance
    }
}

/// Score `sbom` with `options`.
#[must_use]
pub fn assess_quality(sbom: &NormalizedSbom, options: &QualityOptions) -> QualityAssessment {
    QualityAssessment {
        report: QualityScorer::new(options.profile_for(sbom))
            .with_compliance(options.compliance.clone())
            .score(sbom),
        as_of: options.as_of,
        enriched_by: options.enriched_by.clone(),
    }
}

/// A quality report, and what the run that made it says about itself.
#[derive(Debug, Clone)]
pub struct QualityAssessment {
    report: QualityReport,
    as_of: Timestamp,
    enriched_by: Vec<EnrichmentSource>,
}

impl QualityAssessment {
    /// The report. When the profile did not apply, its `overall_score` and
    /// `grade` mean nothing; [`Self::score`] says so.
    pub const fn report(&self) -> &QualityReport {
        &self.report
    }

    /// The instant the SBOM was judged at.
    #[must_use]
    pub const fn as_of(&self) -> Timestamp {
        self.as_of
    }

    /// The overall score, 0 to 100; `None` when the profile did not apply
    /// (see [`QualityReport::is_applicable`]), which is neither a 0 nor a
    /// pass.
    #[must_use]
    pub fn score(&self) -> Option<f32> {
        self.report
            .is_applicable()
            .then_some(self.report.overall_score)
    }

    /// The `sbom-tools/quality/v1` document about `assessed`, the SBOM that
    /// was scored: what `sbom-tools quality -o json` prints.
    pub fn to_json(&self, assessed: &AssessedSbom<'_>) -> Result<String, ReportError> {
        generate_quality_json_at(&self.report, assessed, self.as_of, &self.enriched_by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quality::{RuleSetting, RuleSettings, SettingSource};

    const SBOM: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"timestamp":"2026-12-01T00:00:00Z"},
        "components":[{"type":"library","name":"zlib","version":"1.3.1"}]}"#;

    fn at(text: &str) -> Timestamp {
        crate::utils::time::parse_rfc3339(text).expect("valid instant")
    }

    fn json(input: &SbomInput, options: &QualityOptions) -> serde_json::Value {
        let assessment = assess_quality(input.sbom(), options);
        let json = assessment.to_json(&input.assessed()).expect("renders");
        serde_json::from_str(&json).expect("JSON")
    }

    #[test]
    fn what_is_no_sbom_is_a_typed_error() {
        let refused = |bytes: &[u8]| SbomInput::parse(bytes).expect_err("refused");
        assert!(matches!(
            refused(b"{\"bomFormat\": \"\xff\"}"),
            InputError::NotUtf8(_)
        ));
        assert!(matches!(
            refused(b"not an SBOM"),
            InputError::Parse(ParseError::UnknownFormat(_))
        ));
        assert!(matches!(
            refused(br#"{"bomFormat":"CycloneDX","specVersion":"2.0","version":1}"#),
            InputError::Parse(ParseError::UnsupportedVersion(_))
        ));
        assert!(matches!(refused(b""), InputError::Parse(_)));
        // One byte over the limit is refused before it is read.
        let size = SBOM.len() as u64;
        assert!(SbomInput::parse_within(SBOM, size).is_ok());
        let error = SbomInput::parse_within(SBOM, size - 1).expect_err("refused");
        assert!(
            matches!(error, InputError::TooLarge { size: s, limit } if s == size && limit == size - 1),
            "{error}"
        );
    }

    /// The result depends on the instant passed in and on no other clock:
    /// the one of the compliance inputs is not read either.
    #[test]
    fn the_instant_is_the_one_passed_in() {
        let input = SbomInput::parse(SBOM).expect("parses");
        let age = |options: &QualityOptions| {
            let report = assess_quality(input.sbom(), options);
            report.report().provenance_metrics.timestamp_age_days
        };
        let options = QualityOptions::at(at("2026-12-11T00:00:00Z"));
        assert_eq!(age(&options), 10);
        let other = ComplianceRunConfig::new().with_as_of(at("2030-01-01T00:00:00Z"));
        let options = options.with_compliance(other);
        assert_eq!(age(&options), 10);
        assert_eq!(
            options.compliance().as_of(),
            Some(at("2026-12-11T00:00:00Z"))
        );
        assert_eq!(json(&input, &options)["as_of"], "2026-12-11T00:00:00Z");
    }

    #[test]
    fn the_document_names_the_input_and_the_sources() {
        let options = QualityOptions::at(at("2027-01-01T00:00:00Z"));
        let mut input = SbomInput::parse(SBOM)
            .expect("parses")
            .with_file_name("dir/app.cdx.json");
        let digest = input.sha256().to_string();
        let plain = json(&input, &options);
        assert_eq!(plain["subject"]["sha256"], digest.as_str());
        assert_eq!(plain["sbom"], "app.cdx.json");
        assert!(plain.get("enriched_by").is_none());

        // Data that is added later changes the score and not the digest.
        for component in input.sbom_mut().components.values_mut() {
            component.version = None;
        }
        let options = options.with_enriched_by(vec![EnrichmentSource::Eol]);
        let changed = json(&input, &options);
        assert_eq!(changed["subject"]["sha256"], digest.as_str());
        assert_eq!(changed["enriched_by"], serde_json::json!(["eol"]));
        assert_ne!(
            changed["report"]["overall_score"],
            plain["report"]["overall_score"]
        );
    }

    #[test]
    fn a_profile_that_does_not_apply_has_no_score() {
        let input = SbomInput::parse(SBOM).expect("parses");
        let options = QualityOptions::at(at("2027-01-01T00:00:00Z"));
        assert!(assess_quality(input.sbom(), &options).score().is_some());
        let options = options.with_profile(ScoringProfile::AiReadiness);
        let assessment = assess_quality(input.sbom(), &options);
        assert_eq!(assessment.score(), None);
        assert!(!assessment.report().is_applicable());
    }

    #[test]
    fn the_compliance_inputs_reach_the_check() {
        let input = SbomInput::parse(SBOM).expect("parses");
        let options =
            QualityOptions::at(at("2027-01-01T00:00:00Z")).with_profile(ScoringProfile::Security);
        let plain = assess_quality(input.sbom(), &options);
        let rule = plain.report().compliance.violations[0].rule_id;
        let mut rules = RuleSettings::new();
        rules
            .set(rule, RuleSetting::Off, SettingSource::Cli)
            .expect("a rule");
        let compliance = ComplianceRunConfig::new()
            .with_as_of(at("2027-01-01T00:00:00Z"))
            .with_rule_settings(rules);
        let options = options.with_compliance(compliance);
        let report = assess_quality(input.sbom(), &options);
        assert!(
            report
                .report()
                .compliance
                .suppressed
                .iter()
                .any(|suppressed| suppressed.rule_id == rule),
            "{rule}"
        );
    }
}
