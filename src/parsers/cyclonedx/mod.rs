//! `CycloneDX` SBOM parser.
//!
//! Supports `CycloneDX` versions 1.4, 1.5, 1.6, and 1.7 in JSON and XML formats.
//!
//! A document goes through two steps. It is first decoded into the wire types
//! (`wire`), which mirror the JSON schema; XML is decoded into types of its
//! own (`wire_xml`) that convert into the same ones, so everything after this
//! step is shared by both encodings. The wire document is then converted into
//! the normalized model (`normalize`), one module per domain: the document
//! itself (`metadata`), components and services (`component`, with the entries
//! of model cards and dataset governance in `ml`), cryptographic assets
//! (`crypto`), attestation declarations (`declarations`) and vulnerabilities
//! (`vulnerabilities`).
//! This module holds the entry points, format detection, and the guards a
//! document passes on its way in: the XML nesting depth and the major version.

mod component;
mod crypto;
mod declarations;
mod metadata;
mod ml;
mod normalize;
mod vulnerabilities;
mod wire;
mod wire_xml;

use crate::model::NormalizedSbom;
use crate::parsers::traits::{ParseError, SbomParser};
use serde::Deserialize;
use wire::{CdxMetadata, CycloneDxBom};
use wire_xml::{CdxToolsXml, CycloneDxBomXml, xml_spec_version};

/// Parser for `CycloneDX` SBOM format
#[allow(dead_code)]
pub struct CycloneDxParser {
    /// Whether to validate strictly
    strict: bool,
}

impl CycloneDxParser {
    /// Create a new `CycloneDX` parser
    #[must_use]
    pub const fn new() -> Self {
        Self { strict: false }
    }

    /// Create a strict parser that validates more thoroughly
    #[must_use]
    pub const fn strict() -> Self {
        Self { strict: true }
    }

    /// Parse a `CycloneDX` BOM from JSON
    fn parse_json(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        let cdx: CycloneDxBom =
            serde_json::from_str(content).map_err(|e| ParseError::JsonError(e.to_string()))?;
        refuse_newer_major(&cdx.spec_version)?;

        Ok(self.convert_to_normalized(cdx))
    }

    /// Parse a `CycloneDX` BOM from a JSON reader.
    ///
    /// `serde_json::from_reader` stops at the first value and would accept bytes
    /// that `from_str` refuses. `Deserializer::end` applies that same trailing-byte
    /// check, so the reader and the string agree.
    pub fn parse_json_reader<R: std::io::Read>(
        &self,
        reader: R,
    ) -> Result<NormalizedSbom, ParseError> {
        let mut deserializer = serde_json::Deserializer::from_reader(reader);
        let cdx = CycloneDxBom::deserialize(&mut deserializer)
            .map_err(|e| ParseError::JsonError(e.to_string()))?;
        deserializer
            .end()
            .map_err(|e| ParseError::JsonError(e.to_string()))?;
        refuse_newer_major(&cdx.spec_version)?;

        Ok(self.convert_to_normalized(cdx))
    }

    /// Parse a `CycloneDX` BOM from XML
    fn parse_xml(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        // The component/service XML models are recursive (nested
        // assemblies), and quick-xml's serde deserializer recurses with
        // no depth limit — without this bound a crafted deeply-nested
        // document aborts the process by stack overflow instead of
        // returning an error. serde_json caps the JSON path at ~128
        // levels; enforce the equivalent here with an iterative pre-scan.
        xml_depth_within_limit(content)?;
        let cdx: CycloneDxBomXml =
            quick_xml::de::from_str(content).map_err(|e| ParseError::XmlError(e.to_string()))?;

        // Convert XML structure to common BOM structure. Metadata,
        // compositions and the signature land in the same fields the JSON
        // path fills, so `convert_metadata` treats both encodings alike.
        let bom = CycloneDxBom {
            bom_format: Some("CycloneDX".to_string()),
            spec_version: xml_spec_version(cdx.xmlns.as_deref(), cdx.version.as_deref()),
            serial_number: cdx.serial_number,
            version: cdx.version.as_deref().and_then(|v| v.parse().ok()),
            metadata: cdx.metadata.map(|m| CdxMetadata {
                timestamp: m.timestamp,
                tools: m.tools.map(CdxToolsXml::into_tools),
                authors: m.authors.map(|w| w.author),
                manufacturer: m.manufacturer,
                manufacture: m.manufacture,
                supplier: m.supplier,
                component: m.component.map(Into::into),
                lifecycles: m.lifecycles.map(|w| w.lifecycle),
                distribution_constraints: m.distribution_constraints,
            }),
            components: cdx
                .components
                .map(|c| c.component.into_iter().map(Into::into).collect()),
            services: cdx
                .services
                .map(|s| s.service.into_iter().map(Into::into).collect()),
            dependencies: cdx
                .dependencies
                .map(|d| d.dependency.into_iter().map(Into::into).collect()),
            vulnerabilities: cdx
                .vulnerabilities
                .map(|v| v.vulnerability.into_iter().map(Into::into).collect()),
            compositions: cdx
                .compositions
                .map(|c| c.composition.into_iter().map(Into::into).collect()),
            // JSON carries one JSF signature object; XML may append several
            // enveloped signatures, and the first stands for the document.
            signature: cdx.signatures.into_iter().next().map(Into::into),
            citations: cdx
                .citations
                .map(|c| c.citation.into_iter().map(Into::into).collect()),
            // CDXA declarations exist in the 1.6 XML schema too, but their
            // XML normalization is deferred: phase 1 ingests JSON only.
            declarations: None,
            definitions: None,
        };
        refuse_newer_major(&bom.spec_version)?;

        Ok(self.convert_to_normalized(bom))
    }
}

/// Maximum XML element nesting depth accepted before deserialization.
/// Matches the effective serde_json recursion cap on the JSON path; no
/// legitimate SBOM assembly tree approaches it.
const MAX_XML_DEPTH: usize = 128;

/// Reject XML nested deeper than [`MAX_XML_DEPTH`] with an iterative
/// event scan (constant stack), so the recursive serde models can never
/// be driven to a stack overflow by hostile input. Malformed XML passes
/// through — the real parser reports it (shallow input cannot overflow).
fn xml_depth_within_limit(content: &str) -> Result<(), ParseError> {
    let mut reader = quick_xml::Reader::from_str(content);
    let mut depth: usize = 0;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(_)) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    return Err(ParseError::XmlError(format!(
                        "XML nesting depth exceeds the {MAX_XML_DEPTH} limit"
                    )));
                }
            }
            Ok(quick_xml::events::Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(quick_xml::events::Event::Eof) | Err(_) => return Ok(()),
            Ok(_) => {}
        }
    }
}

impl Default for CycloneDxParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SbomParser for CycloneDxParser {
    fn parse_str(&self, content: &str) -> Result<NormalizedSbom, ParseError> {
        let content = super::strip_bom(content);
        let trimmed = content.trim();
        if trimmed.starts_with('{') {
            self.parse_json(content)
        } else if trimmed.starts_with('<') {
            self.parse_xml(content)
        } else {
            Err(ParseError::UnknownFormat(
                "Expected JSON or XML CycloneDX format".to_string(),
            ))
        }
    }

    fn supported_versions(&self) -> Vec<&str> {
        vec!["1.4", "1.5", "1.6", "1.7"]
    }

    fn format_name(&self) -> &'static str {
        "CycloneDX"
    }

    fn detect(&self, content: &str) -> crate::parsers::traits::FormatDetection {
        use crate::parsers::contains_json_key;
        use crate::parsers::traits::{FormatConfidence, FormatDetection};
        use std::cell::LazyCell;

        let content = super::strip_bom(content);
        let trimmed = content.trim();

        // Check for JSON CycloneDX
        if trimmed.starts_with('{') {
            // Look for CycloneDX-specific markers. Marker keys (bomFormat,
            // specVersion, $schema, components) must appear as actual JSON
            // keys, not merely as a coincidental string VALUE elsewhere in
            // the document (e.g. a component literally named "specVersion").
            //
            // Each marker is a search of the whole document, and one that is
            // not there is read to the end. A marker is looked for when the
            // answer depends on it, and not before: a document of another
            // format is told apart in three searches, not six.
            let has_bom_format = contains_json_key(content, "bomFormat");
            let has_cyclonedx =
                LazyCell::new(|| content.contains("CycloneDX") || content.contains("cyclonedx"));
            let has_spec_version = LazyCell::new(|| contains_json_key(content, "specVersion"));
            let has_schema = LazyCell::new(|| {
                contains_json_key(content, "$schema") && content.contains("cyclonedx")
            });

            // Extract version if possible
            let version = LazyCell::new(|| Self::extract_json_version(content));

            if has_bom_format && *has_cyclonedx {
                // Definitely CycloneDX JSON
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::CERTAIN).variant("JSON");
                if let Some(v) = version.as_deref() {
                    detection = detection.version(v);
                }
                return detection;
            } else if has_bom_format || *has_schema {
                // Likely CycloneDX JSON
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::HIGH).variant("JSON");
                if let Some(v) = version.as_deref() {
                    detection = detection.version(v);
                }
                return detection;
            } else if *has_spec_version && contains_json_key(content, "components") {
                // Might be CycloneDX JSON (missing bomFormat but has structure)
                return FormatDetection::with_confidence(FormatConfidence::MEDIUM)
                    .variant("JSON")
                    .warning("Missing bomFormat field - might not be CycloneDX");
            }
        }

        // Check for XML CycloneDX
        if trimmed.starts_with('<') {
            let has_bom_element = content.contains("<bom");
            let has_cyclonedx_ns = content.contains("cyclonedx.org");

            // Extract version from XML if possible
            let xml_version = Self::extract_xml_version(content);

            if has_bom_element && has_cyclonedx_ns {
                let mut detection =
                    FormatDetection::with_confidence(FormatConfidence::CERTAIN).variant("XML");
                if let Some(v) = xml_version {
                    detection = detection.version(&v);
                }
                return detection;
            } else if has_bom_element {
                let mut detection = FormatDetection::with_confidence(FormatConfidence::MEDIUM)
                    .variant("XML")
                    .warning("Missing CycloneDX namespace");
                if let Some(v) = xml_version {
                    detection = detection.version(&v);
                }
                return detection;
            }
        }

        FormatDetection::no_match()
    }
}

impl CycloneDxParser {
    /// Extract version from JSON content (quick heuristic, not full parse)
    fn extract_json_version(content: &str) -> Option<String> {
        // Look for "specVersion": "X.Y"
        if let Some(idx) = content.find("\"specVersion\"") {
            let after = &content[idx..];
            if let Some(colon_idx) = after.find(':') {
                let value_part = &after[colon_idx + 1..];
                // Find the quoted value
                if let Some(quote_start) = value_part.find('"') {
                    let after_quote = &value_part[quote_start + 1..];
                    if let Some(quote_end) = after_quote.find('"') {
                        return Some(after_quote[..quote_end].to_string());
                    }
                }
            }
        }
        None
    }

    /// Extract version from XML content (quick heuristic, not full parse)
    fn extract_xml_version(content: &str) -> Option<String> {
        // Look for version="X.Y" in <bom> element
        if let Some(bom_idx) = content.find("<bom") {
            let bom_part = &content[bom_idx..];
            // Find the end of the opening tag
            if let Some(gt_idx) = bom_part.find('>') {
                let attrs = &bom_part[..gt_idx];
                // Look for version attribute
                if let Some(ver_idx) = attrs.find("version=") {
                    let after_ver = &attrs[ver_idx + 8..];
                    // Handle both version="1.5" and version='1.5'
                    let quote_char = after_ver.chars().next()?;
                    if quote_char == '"' || quote_char == '\'' {
                        let after_quote = &after_ver[1..];
                        if let Some(end_idx) = after_quote.find(quote_char) {
                            return Some(after_quote[..end_idx].to_string());
                        }
                    }
                }
            }
        }
        None
    }
}

/// Refuses a `specVersion` of a later major version than this parser reads.
///
/// `CycloneDX` 2.0 keeps its components under `inventories`, which is not read:
/// the document parsed as one with no components, and every gate of `diff`
/// passed on it. A later 1.x adds to the structure read here, so it is read.
fn refuse_newer_major(spec_version: &str) -> Result<(), ParseError> {
    let major = spec_version.trim().split('.').next();
    if major
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|m| m > 1)
    {
        return Err(ParseError::UnsupportedVersion(format!(
            "CycloneDX {spec_version} is not supported: sbom-tools reads CycloneDX 1.4 to 1.7"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
