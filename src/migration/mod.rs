//! Bounded, offline inspection of one integration. Input is never executed.
use serde::Serialize;
use std::io::{self, Read, Write};

const MAX_BYTES: usize = 1 << 20;
const REGISTRY: &str = include_str!("registry.psv");
type Edge<'a> = Option<(&'a str, &'a str)>;

#[derive(Serialize)]
struct Finding {
    id: &'static str,
    line: usize,
    evidence: &'static str,
    command: &'static str,
    effect: &'static str,
    action: &'static str,
    reference: &'static str,
}

#[derive(Serialize)]
struct Report {
    schema: u8,
    state: &'static str,
    edge: Option<&'static str>,
    version_hints: Vec<&'static str>,
    unresolved: Vec<&'static str>,
    findings: Vec<Finding>,
}

impl Report {
    fn unknown(&mut self, why: &'static str) {
        if !self.unresolved.contains(&why) {
            self.unresolved.push(why);
        }
    }

    fn hint(&mut self, value: &'static str) {
        if !self.version_hints.contains(&value) {
            self.version_hints.push(value);
        }
    }

    fn hit(&mut self, id: &'static str, line: usize, command: &'static str) {
        // Keep the earliest example per family. Bound output independently of input.
        if self.findings.iter().any(|f| f.id == id) {
            return;
        }
        let Some((reference, action)) = REGISTRY.lines().find_map(|row| {
            let (key, rest) = row.split_once('|')?;
            (key == id).then(|| rest.split_once('|')).flatten()
        }) else {
            self.unknown("registry_error");
            return;
        };
        let (evidence, effect) = match id {
            "STREAM" | "SCHEMA" if command != "consumer" => ("literal", "removed_option"),
            "TRUST" => ("config_key", "trust_boundary"),
            "ACTION" => ("literal", "version_hint"),
            "LOOSER" | "RELAX" => ("candidate", "possible_new_pass"),
            "DATA" | "GAPS" | "OFFLINE" => ("candidate", "operational_failure"),
            "VIEW" | "SUMMARY" | "SARIF" | "TREND" | "CSV" | "CRA" => {
                ("candidate", "report_contract")
            }
            _ => ("candidate", "manual_review"),
        };
        self.findings.push(Finding {
            id,
            line,
            evidence,
            command,
            effect,
            action,
            reference,
        });
    }

    fn command(&mut self, line: usize, args: &[&str]) {
        let has = |key: &str| {
            args.iter()
                .any(|x| *x == key || x.strip_prefix(key).is_some_and(|v| v.starts_with('=')))
        };
        let val = |key: &str| {
            args.iter().enumerate().find_map(|(i, x)| {
                if *x == key {
                    args.get(i + 1).copied()
                } else {
                    x.strip_prefix(key)?.strip_prefix('=')
                }
            })
        };
        let cmd = match args {
            ["diff", ..] => "diff",
            ["view", ..] => "view",
            ["validate", ..] => "validate",
            ["query", ..] => "query",
            ["watch", ..] => "watch",
            ["matrix", ..] => "matrix",
            ["timeline", ..] => "timeline",
            ["diff-multi", ..] => "diff-multi",
            ["quality", ..] => "quality",
            ["license-check", ..] => "license-check",
            ["enrich", ..] => "enrich",
            ["cache", ..] => "cache",
            ["verify", ..] => "verify",
            ["config-schema", ..] => "config-schema",
            ["cra-docs", ..] => "cra-docs",
            ["vex", ..] => "vex",
            ["tailor", ..] => "tailor",
            ["cra-standards-watch", ..] => "cra-standards-watch",
            ["merge", ..] => "merge",
            ["convert", ..] => "convert",
            ["rules", ..] => "rules",
            ["config", ..] => "config",
            ["completions", ..] => "completions",
            ["man", ..] => "man",
            ["doctor", ..] => "doctor",
            ["migrate", ..] => "migrate",
            _ => {
                self.unknown("unsupported_command");
                return;
            }
        };
        let format = val("-o").or_else(|| val("--output"));
        let compare = matches!(cmd, "diff" | "diff-multi" | "matrix" | "timeline");
        let mut flag = |yes, id| {
            if yes {
                self.hit(id, line, cmd);
            }
        };
        flag(compare, "MATCH");
        flag(compare, "FIELDS");
        flag(compare, "IDENTITY");
        flag(has("--graph-relations") || has("--include-types"), "USAGE");
        flag(cmd == "validate", "COUNTS");
        flag(matches!(format, Some("ndjson" | "json")), "TOOL");
        flag(has("--quiet"), "LOG");
        flag(format == Some("tui"), "TUI");
        flag(args.iter().any(|s| s.ends_with(".rdf")), "INPUT");
        flag(has("--fail-on-vex-gap"), "VEX");
        flag(
            compare && (has("--fail-on-vuln") || has("--fail-on-kev")),
            "VULN",
        );
        flag(has("--severity"), "SEVERITY");
        flag(
            cmd == "view" && has("--fail-on-vuln") && has("--severity"),
            "LOOSER",
        );
        flag(
            has("--fail-on-kev")
                || has("--fail-on-vex-gap")
                || matches!(cmd, "enrich" | "cache")
                || args.get(1) == Some(&"model-weights"),
            "DATA",
        );
        flag(has("--vex") || has("--fail-on-vex-gap"), "GAPS");
        flag(
            has("--fail-on-ml-regression")
                || has("--min-score")
                || has("--validate-ntia")
                || cmd == "license-check" && has("--strict"),
            "SCORE",
        );
        flag(has("--matching-rules") || has("--ecosystem-rules"), "RULES");
        flag(has("--detect-typosquats"), "CONFIG");
        flag(
            matches!(cmd, "config-schema" | "cra-docs") && (has("-o") || has("--output"))
                || cmd == "verify" && args.get(1) == Some(&"receipt-generate") && has("--output")
                || has("--matching-rules")
                    && matches!(cmd, "query" | "quality" | "view" | "enrich" | "watch"),
            "FLAGS",
        );
        flag(
            cmd == "diff" && (has("--streaming") || has("--streaming-threshold")),
            "STREAM",
        );
        flag(
            cmd == "validate" && val("--json-schema") == Some("v1"),
            "SCHEMA",
        );
        flag(cmd == "validate" && has("--summary"), "SUMMARY");
        flag(cmd == "validate", "STRICT");
        flag(cmd == "validate", "RELAX");
        flag(cmd == "validate" && has("--fail-on-warning"), "POLICY");
        flag(cmd == "quality", "QUALITY");
        flag(cmd == "query" || has("--ecosystem"), "QUERY");
        flag(cmd == "watch", "WATCH");
        flag(
            has("--offline")
                && (has("--webhook") || has("--cra-standards") || has("--check-online")),
            "OFFLINE",
        );
        flag(format == Some("sarif"), "SARIF");
        flag(format == Some("csv"), "CSV");
        flag(
            format == Some("json") && cmd == "diff" && !has("--cra-violations"),
            "CRA",
        );
        flag(format == Some("json") && cmd == "view", "VIEW");
        flag(has("--enrich-vulns") || cmd == "cache", "CACHE");
        flag(
            has("--fail-on-crypto-regression") || has("--fail-on-vuln"),
            "EXIT",
        );
        if compare && val("--fuzzy-preset") == Some("balanced") {
            self.hint("explicit_balanced");
        }
        if args.iter().enumerate().any(|(index, token)| {
            let (key, value) = token.split_once('=').map_or_else(
                || (*token, args.get(index + 1).copied()),
                |(k, v)| (k, Some(v)),
            );
            matches!(
                key,
                "--severity"
                    | "--json-schema"
                    | "--output"
                    | "--fuzzy-preset"
                    | "--config"
                    | "-o"
                    | "-O"
            ) && value.is_none_or(|v| v.is_empty() || v.starts_with("--"))
        }) {
            self.unknown("missing_value");
        }
        if has("--config") {
            self.unknown("external_config");
        }
    }
}

// Recognize a deliberately small language. Never interpolate, follow includes,
// resolve aliases, load the user's config or report untrusted string values.
fn scan(text: &str, out: &mut Report) {
    let mut section = "";
    let mut indent = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = idx + 1;
        if line > 16384 || raw.len() > 16384 {
            out.unknown("line_limit");
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if !raw.starts_with(char::is_whitespace) {
            section = "";
            indent = None;
        }
        let s = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let s = s.strip_prefix("run:").unwrap_or(s).trim();
        let s = s.split_once(" #").map_or(s, |(left, _)| left).trim_end();
        if s.contains(['$', '`', '\\', '|', '&', ';', '<', '>']) {
            out.unknown("dynamic_or_compound");
        }
        if let Some(value) = s.strip_prefix("uses:") {
            let v = value.trim().trim_matches(['"', '\'']);
            if v == "sbom-tool/sbom-tools-action@v2" {
                out.hit("ACTION", line, "action");
                out.hint("action_v2_0.4.x");
                out.unknown("unconfirmed_binary");
            } else {
                out.unknown("unsupported_action");
            }
            continue;
        }
        if let Some((key, val)) = s.split_once(':') {
            let key = key.trim().trim_matches(['"', '\'']);
            if val.is_empty() && !raw.starts_with(char::is_whitespace) {
                section = match key {
                    "enrichment" => "enrichment",
                    "output" => "output",
                    "matching" => "matching",
                    "filtering" => "filtering",
                    "ecosystem_rules" => "ecosystem_rules",
                    "tui" => "tui",
                    _ => "",
                };
                if section == "tui" {
                    out.hit("DEPRECATED", line, "config");
                }
                if section.is_empty() {
                    out.unknown("unsupported_section");
                }
                continue;
            }
            if !key.contains(char::is_whitespace) && !val.starts_with(':') {
                let depth = raw.len() - raw.trim_start().len();
                if !section.is_empty()
                    && (depth != *indent.get_or_insert(depth) || raw.starts_with('\t'))
                {
                    out.unknown("nested_key");
                    continue;
                }
                if val.trim().is_empty() || val.trim().starts_with(['*', '{', '[']) {
                    out.unknown("nonliteral_value");
                }
                match (section, key) {
                    (
                        "enrichment",
                        "api_base" | "kev_url" | "epss_url" | "huggingface_url" | "cache_dir",
                    ) => {
                        out.hit("TRUST", line, "config");
                        out.unknown("config_origin");
                    }
                    ("enrichment", "provider" | "max_concurrent")
                    | ("output", "streaming")
                    | ("ecosystem_rules", "detect_typosquats")
                    | (_, "tui") => out.hit("DEPRECATED", line, "config"),
                    ("filtering", "min_severity") => {
                        out.hit("LOOSER", line, "config");
                        out.hit("SEVERITY", line, "config");
                    }
                    ("matching", "threshold" | "fuzzy_preset" | "preset") => {
                        out.hit("MATCH", line, "config");
                        if val.trim().trim_matches(['"', '\'']) == "balanced" {
                            out.hint("explicit_balanced");
                        }
                    }
                    (_, "scope" | "precedence" | "dry_run") => out.hit("RULES", line, "config"),
                    _ => out.unknown("unsupported_key"),
                }
                continue;
            }
        }
        if let Some(("sbom-tools", v)) = s.split_once('=').map(|(k, v)| (k.trim(), v.trim())) {
            out.hit("BUILD", line, "manifest");
            match v.trim_matches('"') {
                "=0.4.0" => out.hint("manifest_exact_0.4.0"),
                "=0.5.0" => {
                    out.hint("manifest_exact_0.5.0");
                    out.unknown("source_conflict");
                }
                _ => out.unknown("version_range"),
            }
            continue;
        }
        if s.starts_with("sbom-tools ") || s == "sbom-tools" || s.starts_with("sbom-tools\t") {
            let tokens: Vec<_> = s
                .split_ascii_whitespace()
                .map(|w| w.trim_matches(['"', '\'']))
                .collect();
            if tokens.len() > 512 {
                out.unknown("argument_limit");
                continue;
            }
            if s.contains(['"', '\'']) {
                out.unknown("quoted_shell");
            }
            // Anything following the option terminator is positional data.
            let end = tokens
                .iter()
                .position(|t| *t == "--")
                .unwrap_or(tokens.len());
            let mut args = &tokens[1..end];
            let mut offline = false;
            while let Some(&arg) = args.first() {
                match arg {
                    "-q" | "-v" | "--quiet" | "--verbose" | "--no-config" | "--no-color" => (),
                    "--offline" | "--offline=true" | "--offline=1" => offline = true,
                    "--offline=false" | "--offline=0" => (),
                    "--export-template" => {
                        if args.len() < 2 {
                            out.unknown("missing_value");
                        } else {
                            args = &args[1..];
                        }
                    }
                    _ if arg.starts_with("--export-template=") => (),
                    "--config" => {
                        out.unknown("external_config");
                        args = &args[1..];
                    }
                    _ if arg.starts_with("--config=") => out.unknown("external_config"),
                    _ => break,
                }
                args = args.get(1..).unwrap_or_default();
            }
            if offline
                && args.iter().any(|a| {
                    matches!(
                        a.split('=').next(),
                        Some("--webhook" | "--cra-standards" | "--check-online")
                    )
                })
            {
                out.hit("OFFLINE", line, "global");
            }
            out.command(line, args);
            continue;
        }
        // Only identify consumer candidates, never evaluate jq, Rust or Swift.
        for word in s.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            let id = match word {
                "standardIds" | "standardHelpUris" | "ruleIndex" => "SARIF",
                "vex_status" => "VIEW",
                "components_added" | "vulnerabilities_introduced" => "STREAM",
                "cra_compliance" => "CRA",
                "is_compliant" => "TREND",
                "StreamingParser" | "StreamingJsonWriter" | "StreamingJsonReporter" => "REPORTAPI",
                "PqcKind" | "AlgorithmClassification" => "CRYPTOAPI",
                "VulnerabilityRef" | "NormalizedSbom" => "MODEL",
                "RuleEngine" | "MultiDiffEngine" | "VulnerabilityDetail" | "DiffSummary" => {
                    "DIFFAPI"
                }
                "EnrichmentConfig" | "OutputConfig" | "BehaviorConfig" => "CONFIGAPI",
                "run_watch" | "VerifyAction" | "run_quality" => "PIPE",
                "ConfigError" | "VexParseError" | "ParseError" => "ERRORS",
                "ValueEnum" | "JsonSchema" => "FEATURE",
                "DateTime" | "NaiveDate" => "TIME",
                "macOS" => "SWIFT",
                _ if word.starts_with("sbom_tools_") => "ABI",
                _ => continue,
            };
            out.hit(id, line, "consumer");
        }
        out.unknown("unparsed_context");
    }
}

/// Emit a single JSON report. Status 1 requests review, 3 marks incomplete input.
/// A static candidate never establishes equivalence and therefore never exits 0.
pub fn run(input: impl Read, mut output: impl Write, edge: Edge<'_>) -> io::Result<i32> {
    let mut report = Report {
        schema: 1,
        state: "unknown",
        edge: None,
        version_hints: vec![],
        unresolved: vec![],
        findings: vec![],
    };
    let mut bytes = Vec::new();
    if edge.is_some() && edge != Some(("0.4.0", "0.5.0")) {
        report.unknown("unsupported_edge");
    } else {
        if edge.is_none() {
            report.unknown("version_unconfirmed");
        } else {
            report.edge = Some("0.4.0..0.5.0");
        }
        if input
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            report.unknown("read_error");
        } else if bytes.len() > MAX_BYTES {
            report.unknown("input_limit");
        } else if let Ok(text) = std::str::from_utf8(&bytes) {
            if text.contains('\0') {
                report.unknown("binary");
            } else {
                scan(text, &mut report);
            }
        } else {
            report.unknown("encoding");
        }
    }
    if report.findings.is_empty() {
        report.unknown("no_signal");
    }
    report.findings.sort_by_key(|f| (f.line, f.id));
    let code = if report.unresolved.is_empty() {
        report.state = "review";
        1
    } else {
        3
    };
    serde_json::to_writer(&mut output, &report)?;
    writeln!(output)?;
    output.flush()?;
    Ok(code)
}
