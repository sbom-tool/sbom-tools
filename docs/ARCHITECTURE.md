# Architecture

## Overview
sbom-tools follows a linear pipeline that normalizes inputs, performs semantic
diffing and scoring, and renders the result through reports or the TUI.

```
SBOM/CBOM/AI-BOM files
  -> parsers (CycloneDX 1.4-1.7, SPDX 2.2/2.3, SPDX 3.0 JSON-LD)
  -> NormalizedSbom (canonical model, incl. CryptoProperties)
  -> BomProfile detection (SBOM / CBOM / AI-BOM auto-detect)
  -> matching (PURL, cross-ecosystem gate, name identity, alias, fuzzy, LSH index)
  -> diff engine (semantic + graph)
  -> DiffResult / QualityReport (profile-aware: Standard, CBOM, or AI-readiness scoring)
  -> reports (json/ndjson/sarif/oscal-json/html/markdown/csv/summary/table/side-by-side;
     sbomqs-json on `quality`) or TUI
```

## Core Modules

- **binary** (`src/main.rs`, `src/command_line.rs`, `src/command_line/dispatch.rs`, `src/cli_config.rs`, `src/data_sources.rs`): `main` runs the command line and is the only place the process exits, except for a second Ctrl-C in `watch`. `command_line` defines the arguments; a group of arguments several subcommands take (enrichment, compliance, comparison gates and filters, graph diff, SARIF) is declared once and read by one method, so those subcommands accept it and combine it with the config file identically. `dispatch` builds each command's configuration, each flag over the file's setting, calls the handler and returns its exit code. `data_sources` takes the settings that name a server or the cache folder out of a config file the user did not choose, and stops a run they would have applied to: one rule for every command that looks data up.
- **cli** (`src/cli/`): Clap command handlers for diff, view, validate, quality, query, diff-multi, timeline, matrix, watch, enrich, tailor, merge, convert, license-check, verify, vex, cache, cra-docs, cra-standards-watch, config, completions, config-schema, and man.
- **config** (`src/config/`): Typed configuration with YAML/JSON support, presets, validation, and schema generation.
- **parsers** (`src/parsers/`): CycloneDX (1.4–1.7, JSON/XML) and SPDX (2.2/2.3 plus SPDX 3.0 JSON-LD via a separate `spdx3.rs` parser) format detection and parsing into NormalizedSbom. Every entry point reads the whole document and builds the whole model; inputs are capped at 512 MB (`MAX_SBOM_FILE_SIZE`). `StreamingParser` is an event interface over a finished model, not a parser that bounds memory, and is deprecated since 0.5.0. The CycloneDX parser resolves every internal ref (`dependencies[].ref`/`dependsOn`, `vulnerabilities[].affects[].ref`, and the CDXA refLinks below) through one `id_map`: bom-refs are registered during the component walk, and component purls are merged in afterwards as **fallback keys**, so a genuine bom-ref always wins a collision while purl-keyed edges and CVE affects still resolve instead of being dropped. Its code is a directory, `src/parsers/cyclonedx/`: `mod.rs` holds the entry points, format detection and the guards on XML nesting depth and major version; `wire.rs` the JSON structures of a document and `wire_xml.rs` their XML mirrors, which convert into the former, so both encodings are normalized by the same code; `normalize.rs` the walk over the document and the `id_map`, its only owner; and `metadata.rs`, `component.rs`, `ml.rs`, `crypto.rs`, `declarations.rs` and `vulnerabilities.rs` the conversion of each domain. `tests/pipeline_suite/cdx_model_snapshot_tests.rs` records the whole model of representative documents, and the message for each kind of document that is refused. The parser also captures the CycloneDX top-level `version` revision counter into `DocumentMetadata.doc_version`.
- **model** (`src/model/`): Canonical data model — NormalizedSbom, Component, CanonicalId, DocumentMetadata (incl. `doc_version`), Vulnerability, DependencyEdge, License, CryptoProperties, BomProfile. Includes CycloneDX 1.6/1.7 crypto types (CryptoAssetType, AlgorithmProperties, CertificateProperties, RelatedCryptoMaterialProperties, ProtocolProperties) and the normalized CDXA attestation model (`attestation.rs`: AttestationDeclarations, EvidenceLevel, AttestationRuleFamily, CdxaResolution — see "Attestation Evidence Ingestion" below).
- **matching** (`src/matching/`): Multi-tier fuzzy matching for component alignment.
  - Tiered scoring, in priority order: exact normalized PURL → 1.0; cross-ecosystem gate (known-different ecosystems match only via the curated equivalence DB in `cross_ecosystem.rs`, penalized and floored per config); name identity, ecosystem-normalized or case-insensitive → 1.0; alias table (opt-in) → 0.95; fuzzy/multi-field string similarity (Jaro-Winkler, Levenshtein), capped at 0.99 when names differ.
  - Adaptive threshold analysis (`adaptive.rs`) that derives a recommended threshold from the score distribution (target match ratio, Otsu, knee detection). It is a reporting facility exposed by `diff --recommend-threshold`, not a step in the scoring path — the matcher always applies the configured threshold.
  - LSH (locality-sensitive hashing) index for fast candidate lookup.
  - Custom rule engine for user-defined matching rules.
- **diff** (`src/diff/`): Semantic diff engine with graph-aware dependency diffing, incremental diff tracking, and cost-model scoring. Component changes carry a resolved `component_type` (crypto assets resolve to `algorithm`/`certificate`/`protocol`/`key-material`, ML components to `machine-learning-model`/`data`); document-level metadata changes — including `doc_version` — are recomputed on every path (full and incremental) rather than cached. `QualityDelta` is profile-aware: when both sides detect as CBOM they are scored under `ScoringProfile::Cbom` and the per-category deltas carry the crypto category names; mixed pairs fall back to the generic categories, and an N/A slot (PQC without algorithms) is omitted.
- **enrichment** (`src/enrichment/`): OSV and KEV vulnerability database integration, EPSS exploit-probability scores, EOL detection via endoflife.date API, package-registry staleness detection, Hugging Face model-registry metadata, and VEX ingestion (feature-gated behind `enrichment`). Includes file-based caching with TTL and staleness tracking, plus an offline mode served purely from cache.
- **quality** (`src/quality/`): 8-category quality scoring engine with profile-aware weights (Standard, Security, CRA, BSI, CBOM, AI-readiness, etc.). CBOM profile scores algorithm strength, PQC readiness, OID coverage, crypto completeness, key/cert lifecycle, and cross-reference resolution with hard caps for broken cryptography; its embedded compliance run is NIST PQC (IR 8547), not the generic package checks. File and `cryptographic-asset` components are not package-scoped (`ComponentType::is_package_scoped`), so package-only elements (version, supplier, license, unique identifier, hash, dependency coverage) are neither required of them by compliance nor counted against them by the quality metrics. The integrity score is the exception: it counts files too, because a file has content to hash, and leaves out only cryptographic assets and services (`ComponentType::is_hashable`). `CryptographyMetrics::{quantum_readiness_score, pqc_readiness_score}` return `Option<f32>` and are `None` when a document declares no algorithms at all — never a vacuous 100 — and the CBOM scorer redistributes the PQC weight proportionally across the remaining slots. Compliance checks against 16 selectable standards: NTIA, FDA, CRA Phase 1/2, CRA Art. 24 (OSS steward), BSI TR-03183-2 v2.1.0, NIST SSDF, EO 14028, CNSA 2.0, NIST PQC (IR 8547), EUCC, EU AI Act, BSI/G7 SBOM-for-AI, CISA 2026 Minimum Elements, PCI DSS Req. 6.3.2, and CISA FSCT 3rd ed.
  - Metrics live one module per domain under `src/quality/metrics/`: `software.rs` (completeness, hashes, identifiers, licenses, vulnerabilities), `dependencies.rs` (the graph and the software complexity index), `provenance.rs` (provenance and auditability), `lifecycle.rs`, `crypto.rs` and `ai_readiness.rs`; `mod.rs` only declares them and re-exports the public types. A metric measures the SBOM and, in its `*_score` methods, rates its own measurements from 0 to 100. `ai_readiness.rs` is facts only: which components are models, and which of the checks AI-001 to AI-011 each passes. `scorer.rs` holds the scoring policy: the profiles, their weights and the redistribution of a category that does not apply, the grades, the score caps, the weights of the AI-readiness checks, the recommendations, and `SCORING_ENGINE_VERSION`.
  - Dependencies within `src/quality/` go one way. `scorer.rs` may read `metrics/` and `compliance/`. `metrics/` may read `cycles.rs` and the classifications `compliance/` shares (the producer and digest tests, `QuantumPosture`, the AI-BOM scope), so that a metric and a check judge an element alike; its domain modules do not read each other, and none reads the scorer. `compliance/` reads `cycles.rs`, and neither the metrics nor the scorer. Only unit tests cross these lines. A new weight, cap or recommendation belongs in `scorer.rs`, not in a report or the TUI: the scorer records what each category added to the score (`QualityReport::contributions`), and the TUI's category panels show that.
  - Checker modules live one-per-standard-family under `src/quality/compliance/` (`bsi.rs`, `bsi_sbom_for_ai.rs`, `cisa2026.rs`, `cra.rs`, `crypto.rs`, `eo14028.rs`, `eu_ai_act.rs`, `eucc.rs`, `fsct.rs`, `generic.rs`, `pci_dss.rs`, `ssdf.rs`) over the engine core (`standards.rs` the standards table: one `StandardDescriptor` per level with its names, key and `--standard` spellings, CRA phase, fallback rule, rule list, checker, judged subjects and run inputs, which the code below reads instead of matching on the level; `level.rs` levels and CRA phases, `standard_ref.rs` standard references, `result.rs` result model and score, `checker.rs` `ComplianceChecker` and `check()`; `mod.rs` only declares the modules and re-exports the public items) and shared infrastructure (`registry/` rule registry: one declaration module per rule family, the shared field advice in `advice.rs`, and the lookups and the per-level rule lists of `rules_for_level()` in `mod.rs`; `catalog.rs` rule catalogue behind `sbom-tools rules`, `selector.rs` standard/alias parsing, `context.rs` dispatch (the `ComplianceContext` each checker gets: its configuration and the run's evidence), `evidence/` the shared evidence layer, `shared.rs`/`ai_shared.rs` helpers). The evidence layer (`SbomEvidence`) holds the facts the checks judge (document facts, per-component value states, hashes, the dependency graph, manufacturer scope, vulnerabilities, the requirements CDXA attestations support, the crypto facts: the component a crypto bom-ref names and each component's algorithm classification, the AI-BOM scope and what each model or dataset documents), derived once per SBOM and run, lazily and in inventory order, from the SBOM and the run's instant only; a level's own inputs (sidecar, product class, PQC inputs, excluded-scope choice) stay on its checker. Every checker reads only the evidence: a fact is defined once, in `evidence/`, and two standards that judge the same element read the same fact (where two standards judge it differently on purpose, the evidence keeps two separately named facts). `tests/evidence_layer_lint.rs` enforces it: it derives the checker files from the standards table and the dispatch, requires each on its `READS_EVIDENCE` list, and fails a listed file that names the SBOM, reads the clock, calls a predicate behind a fact (`has_known_producer`, `is_package_scoped`, `known_value` and its kin) or parses a spec version. Where no fact gives what a check needs, the check calls `SbomEvidence::raw_sbom()`, an escape hatch the lint allows only with a `// escape hatch: <why>` comment; no checker needs one today, and the one raw read outside `evidence/` is the driver's in `ComplianceChecker::check_with`, which picks each finding's remediation by the document's format. Every check is its own SARIF rule (the registry key is the SARIF rule id; until v0.4.0 dozens of checks shared bucket rules such as `SBOM-QUALITY-GENERAL` or `SBOM-CRA-ANNEX-I`). Every family also has a `SBOM-<FAMILY>-GENERAL` fallback rule that **no check site emits**: `generic_rule_id_for_level()` (`level.rs`, from the table) files a finding without a registered rule under it, and no per-standard SARIF catalogue lists it. The counts below are *firing* rules and exclude it; the per-rule matrix tests under `tests/rule_matrix_*.rs` cover every rule but the fallbacks. Each rule is declared once, in its family's module under `registry/`; on first use a rule index reads the declarations into a list sorted by id, with each rule's remediation rendered once per format and its standard references, and a finding borrows that text (`Violation::remediation`, `field` and `standard_refs` are `Cow`s) instead of a copy. `ComplianceRunConfig::check_levels` checks a run's standards in parallel on rayon's pool, all at the run's one instant (`judged_at()`), and returns them in selection order, so the number of threads changes no result. The levels of a run share one `SbomEvidence`, so a fact several standards read is derived once; `ComplianceChecker::check` builds its own, and an unpinned checker reads the wall clock once per check.
  - `cisa2026.rs` — CISA/NSA/FBI "2026 Minimum Elements for an SBOM" v2.1 (`SBOM-CISA2026-*`, 17 firing rules — 18 registry ids, the extra being the non-firing `SBOM-CISA2026-GENERAL` fallback). Deliberately stricter than the NTIA profile: an explicit `NOASSERTION`/`NONE`/`UNKNOWN` sentinel *satisfies* the honesty requirement on several elements while silent absence fails — the complement of the NTIA presence gates, where the same sentinels count as missing. Like FSCT, it gates checks by format: Author Signature, Generation Context and Coverage do not run on SPDX 2.x, which has no field for a signature, a lifecycle phase or a completeness declaration.
  - `pci_dss.rs` — PCI DSS v4.0.1 Requirement 6.3.2 software-inventory profile (`SBOM-PCI-*`, 10 firing rules — 9 × `SBOM-PCI-6-3-2-*` plus `SBOM-PCI-11-3-1-1-SEVERITY`; 11 registry ids, the extra being the non-firing `SBOM-PCI-GENERAL` fallback), with companions 6.3.1/11.3.1.1 as proxies where the SBOM embeds vulnerability data. No format gate (PCI DSS prescribes no SBOM schema). A passing verdict is evidence the inventory exists and is usable — not a PCI DSS compliance certification.
  - `fsct.rs` — CISA "Framing Software Component Transparency" 3rd ed. (2024) (`SBOM-FSCT-*`, 28 firing rules — 29 registry ids, the extra being the non-firing `SBOM-FSCT-GENERAL` fallback). The document's maturity tiers map onto severities: Minimum Expected → Error, Recommended Practice → Warning, Aspirational Goal → Info. Several checks are format-gated so absence never false-fails a format whose parsed model cannot carry the evidence.
- **assessment** (`src/assessment.rs`): From the bytes of an SBOM to its quality assessment: parse (`SbomInput`), score (`assess_quality`), write (`QualityAssessment::to_json`). It opens no file or connection and reads neither the environment nor the clock. `sbom-tools quality` and the C ABI's score-with-options call both score through it, so they share the default profile, the instant, the input digest and the N/A rule; files, config, enrichment, the other formats and the gates stay with the caller.
- **pipeline** (`src/pipeline/`): Orchestrates the parse → enrich → diff → report workflow. Handles stage sequencing and output routing.
- **reports** (`src/reports/`): Report generators for JSON, NDJSON, SARIF, OSCAL 1.2.3 assessment-results (validate), HTML, Markdown, CSV, summary, table, and side-by-side formats. Includes a streaming reporter for large outputs. The compliance SARIF writers decide `--sarif-max-results` before they build a result, so they build only the findings a run keeps; the OSCAL writer builds and writes one standard's result entry at a time; the `-o json` envelope serializes findings directly, without a `serde_json::Value` copy. `sbomqs_compat.rs` is an interoperability view, not a scoring engine: it recomputes interlynk-io/sbomqs **v2.1.2** legacy (v1) engine feature scores straight from the NormalizedSbom (plus the raw document text for file-format detection and the document licenses) and emits them in the exact shape of `sbomqs score --legacy --json`. It never reads `QualityReport` — the 0-100 pipeline and the sbomqs 0-10 model use different taxonomies, weights, and missing-data semantics, so dividing by 10 is not an sbomqs-comparable number. It backs the `quality --output sbomqs-json` format and the 0-10 category table appended to the plain-text quality summary; categories that cannot be computed are emitted as `ignored` with a reason. Per-feature fidelity (exact / approximate / not-computable) is tabulated in `docs/STANDARDS_VERSIONS.md`.
- **tui** (`src/tui/`): Interactive ratatui-based UI for exploring diffs and single SBOMs/CBOMs/AI-BOMs. Supports diff mode, view mode (with SBOM/CBOM/AI-BOM profile-driven tabs), fleet comparison, and timeline views. CBOM mode provides dedicated Algorithms, Certificates, Keys, Protocols, and PQC Compliance tabs with sorting and crypto inventory panels; AI-BOM mode provides Models, Datasets, and AI Readiness tabs plus AI inventory/readiness panels on the Overview.
- **verification** (`src/verification/`): File hash verification (SHA-256/512) and component hash auditing.
- **license** (`src/license/`): License policy engine (allow/deny/review lists) with dependency propagation analysis.
- **serialization** (`src/serialization/`): Raw JSON enrichment, SBOM tailoring (filter), merging with deduplication, and format emit/conversion (backing the `convert` command). The CycloneDX emitter writes `DocumentMetadata.doc_version` back out as the document's top-level `version`, defaulting to `1` only when the source carried none, so a document's revision counter survives a `convert` round-trip.
- **watch** (`src/watch/`): Continuous SBOM monitoring with file watcher, vulnerability alerts, and debounced change detection. `monitor.rs` polls: it knows an SBOM by its name and reads a folder once, however many links lead to it. `stop.rs` is Ctrl-C: the loop waits on it, not in a sleep, so a stop does not wait for the interval.

## Data Flow

### Single Diff (`diff` command)

The `diff` command uses the full pipeline:

1. CLI parses arguments and merges config (`src/cli/`, `src/config/`).
2. `pipeline::parse_sbom_with_context()` reads and parses both SBOMs into `ParsedSbom` (preserves raw content for TUI Source tab).
3. Optional enrichment mutates each SBOM in place with every source the configuration asks for (`pipeline::enrich_sbom_full()`, feature-gated; see Enrichment Flow).
4. `pipeline::compute_diff()` builds `DiffEngine` with matching config, rules, and graph options, then diffs.
5. `pipeline::output_report()` selects reporter format, pre-computes CRA compliance, and writes to file or stdout. For TUI output, raw content is preserved; for non-TUI, it is dropped to save memory.

### Multi-SBOM Commands (`diff-multi`, `timeline`, `matrix`)

Multi-SBOM commands reuse the pipeline for parsing and enrichment, then use `MultiDiffEngine` directly:

```
cli/multi.rs
  -> pipeline::parse_sbom_with_context() per path (+ optional enrichment)
  -> FuzzyMatchConfig + optional matching rules (load_multi_rules)
  -> MultiDiffEngine::new()
  -> .diff_multi() / .timeline() / .matrix()
  -> JSON or TUI output only
```

Key differences from single-diff:
- Typed `MultiDiffConfig` (baseline/targets, enrichment, filtering, graph-diff, output sections)
- No report format variety — JSON or TUI only. `-o` is a restricted enum (`auto|tui|json`) declared on the commands themselves, so `--help` lists exactly those and an unsupported value is a clap usage error (exit 3) before any SBOM is read
- No streaming support
- Timeline JSON carries `incremental_pairs` / `cumulative_pairs` alongside `incremental_diffs` / `cumulative_from_first`: index-aligned `{from_index, to_index, from_name, to_name}` records, so a consumer never has to infer which pair an array position refers to

### Query Command (`query`)

The `query` command searches for components across multiple SBOMs:

```
command_line/query_args.rs: is the first argument the pattern or a file?
cli/query.rs
  -> For each SBOM, one at a time:
       pipeline::parse_sbom_with_context()
       Optional: pipeline::enrich_sbom_full() (feature-gated)
       NormalizedSbomIndex::build()
       QueryFilter::matches() on each component via ComponentSortKey
       Deduplicate by (name_lower, version, PURL or ecosystem), merge found_in sources
  -> Output: table (default), JSON, or CSV
```

Key design:
- One SBOM is in memory at a time, so a fleet needs the memory of its largest one
- An SBOM that cannot be read does not stop the run: the result of the others is written, then the run exits 3
- `unique_sbom_names()` from `cli/multi.rs` tells apart SBOMs that share a file name
- Supports optional enrichment (every configured source) before searching
- The version filter is a range (`<2.17.0`, `cli/version_range.rs`), which compares versions of every form by their numbers, or an exact version
- All filters are AND-combined; pattern filter uses `ComponentSortKey::contains()` for broad matching
- Deduplication merges `found_in` sources and vulnerability IDs
- Exit code 1 if no matches (useful for CI gate checks); `--limit` cuts what is shown, not the count or the exit code

### Enrichment Flow

Enrichment is feature-gated behind the `enrichment` Cargo feature. One function
runs it for every command: `pipeline::enrich_sbom_full()` in
`src/pipeline/enrich.rs`. `diff`, `view`, `vex`, `watch`, `diff-multi`,
`timeline`, `matrix`, `quality`, `query`, `enrich` and `cache warm` all call it;
none of them runs a source or builds a source's client itself.

```
EnrichmentConfig
  → pipeline::enrich_sbom_full(&mut sbom, &config, quiet)
    → sets the process-wide offline switch when config.offline is set
    → for each EnrichmentSource the config asks for, in running order:
        OSV → KEV → EPSS → EOL → staleness → HuggingFace → VEX
        (client settings: cache directory, TTL, cache bypass, timeout, URL override)
    → refreshes the content hashes of the components and the document
  → AggregatedEnrichmentStats
      per-source statistics, warnings,
      outcome(source, &config): NotRequested | Done | Failed
```

A failed source is not an error of the function: it prints the cause and the
run records the failure. The command decides what that means. A gate that
needs a source's data reads its outcome and stops the run with exit code 3
when the data is missing (`cli::require_gate_data`: OSV for every vulnerability
gate, the KEV catalog for `--fail-on-kev`), and so do `enrich` and `cache warm`,
which exist to fetch it (`cli::require_enrichment`); the TUIs show the failed
sources in the footer. A source that looks components up one by one has failed
when it answered no lookup; when only some of them failed it is `Done` and warns.
"Not found" is an answer, and is cached like any other. Each source keeps its
cache in its own folder (`osv`, `kev`, `eol`, ...), which `cache warm` fills for a
later `--offline` run; `--vuln-cache-dir` puts them all in one.
The `vex` command reads its own `--vex` documents through
`pipeline::apply_vex()`, where an unreadable document is an error.

A new source, client setting or gate goes into that module, so every command
gets it.

### Gates and quiet runs

A gate that fails says so through `cli::gates::say`: one line on stderr with its
name and what it found, whatever the report format is and under `--quiet` too.
`gates::judge_diffs` evaluates `--fail-on-vex-gap`, `--fail-on-kev`,
`--fail-on-vuln` and `--fail-on-change` for `diff`, `diff-multi`, `timeline` and
`matrix`, so that they agree on what fails and in which order.

Everything else a command says beside its report is either progress, a line of
the log at `info`, or a warning on stderr. `dispatch` works out once whether the
run is quiet (`--quiet`, or `behavior.quiet` in the config file) and starts the
log at `warn` then, so a command does not have to pass the option on to have its
progress hidden.

### What the library prints

The stages of the pipeline do not write to the terminal on their own. Where a
command shows something beside its report, the stage has two forms: one that
returns or hands over the data, for a program that uses the library, and one
that prints it, which the commands call.

- Enrichment progress and warnings: `enrich_sbom_full_with()` gives each line
  to a listener as an `EnrichmentEvent`; `enrich_sbom_full()` logs the progress
  and prints the warnings to stderr (`EnrichmentEvent::print`).
- The diagnostics of `--explain-matches`, `--warn-lookalikes` and
  `--recommend-threshold`: `compute_diff_with_diagnostics()` returns a
  `DiffDiagnostics`; `compute_diff()` prints it to stderr.

The report itself goes through `pipeline::output_report()` / `write_output()`,
to a file or stdout as the configuration says. The watch loop is a command
body and prints its own status lines.

### The argument parser and the library

`clap` is a dependency of the `cli-headless` feature only (`cli` is that feature
and `tui`). The enums that are both
library types and command-line values (`ScoringProfile`, `PqcMode`,
`StandardSelector` and the like) implement `clap::ValueEnum` under
`cfg(feature = "cli-headless")`. The config file, `FromStr` and the C ABI read the same
names through `utils::NamedValue`, the library's own table of names and
aliases; a unit test (`the_command_line_and_the_library_agree_on_every_name`)
fails when the two tables differ. CI builds the library without the feature
(`cargo check --no-default-features --features ffi`), so a use of `clap`
outside `cfg(feature = "cli-headless")` does not compile there.

### The headless build

A binary built with `cli-headless` and without `tui` has every command and no
terminal UI: `ratatui`, `crossterm` and `unicode-width` are not in its
dependency tree. Code that opens the TUI is under `cfg(feature = "tui")` in the
five handlers that have it (`diff`, `view`, `diff-multi`, `timeline`,
`matrix`). `REPORT_OUTPUT_FORMATS` and `MULTI_OUTPUT_FORMATS` have no `tui`
there, so `ensure_output_format_supported()` refuses `-o tui` (exit 3), and
neither `--help` nor the completions offer it. `auto_detect_format()` never
picks it. `tests/headless_cli_tests.rs` holds the build to this; CI runs it on
Linux, macOS and Windows.

## TUI Architecture

The TUI has two independent app types:

- **DiffApp** (`src/tui/app.rs`, `src/tui/views/`): Handles diff mode with `App` struct holding all state — 10 tabs (Summary, Components, Dependencies, Licenses, Vulnerabilities, Quality, Compliance, Side-by-Side, Graph, Source; Graph appears only when the diff contains graph changes, and Source takes key `9` in its absence and `0` when it is present). Digit keys are reserved for tab jumps in diff mode — per-tab filters live behind letter keys and modals instead. Multi-diff, timeline, and matrix modes reuse the same `App` but render full-screen dashboards with panel navigation instead of tabs (no tab bar, so no digit dispatch). Uses `ViewState` trait with per-tab state structs for all tabs.

- **ViewApp** (`src/tui/view/app.rs`, `src/tui/view/views/`): Handles single-SBOM/CBOM/AI-BOM view mode. Profile-driven tab system via `ViewTab::tabs_for_profile(BomProfile)` — SBOM mode shows 8 tabs, CBOM mode shows 8 crypto-specific tabs, AI-BOM mode shows 6 tabs (Overview, Models, Datasets, AI Readiness, Compliance, Source). Quality scoring uses `ScoringProfile::Cbom` when CBOM is detected. Runtime toggle via `P` key re-scores with the selected profile. When `view --severity`, `--ecosystem` or `--vulnerable-only` filter the component list, the app keeps the whole SBOM (`ViewApp::new_filtered`), and the compliance tab, its exports and the quality score judge it (`ViewApp::judged_sbom`).

Both app types share rendering utilities in `src/tui/shared/` (quality charts, component info, theme) and use `RenderContext` for read-only frame preparation.

The two apps are separate by design: the view app is not being ported onto the diff app's trait. What they share is data preparation and row resolution, in `src/tui/shared/`, not an app type. Two rules hold in both:

- **A row is resolved in one place.** The cursor is a position in the table as it is shown (filtered, sorted, grouped, split in panes), never an index into the model's lists. Whatever acts on the cursor (the highlight, the detail panel, Enter, copy, export, the mouse) asks the same function for the row there, for example `grouped_vulnerability_row` and `views::licenses::selected_license`. Three diff tabs copied another row than the one shown because copy indexed the diff's lists instead.
- **The keys that are not about a tab do the same in both.** Help, export, legend, search, Esc and quit are compared between the apps by `the_two_apps_answer_the_shared_keys_alike`.

Color is resolved once at startup by `theme::startup_theme(no_color_flag, prefs_name)`: either the `--no-color` flag *or* a non-empty `NO_COLOR` environment variable forces the monochrome theme regardless of the saved preference, and monochrome is sticky — the `T` theme rotation cannot reintroduce hue for those users. `NO_COLOR=` (empty) counts as unset, matching the check the CLI applies to log and report output, so one invocation cannot be monochrome in one surface and colored in another.

## Invariants and Conventions

- NormalizedSbom is the single source of truth for parsed data.
- Components are keyed by CanonicalId for stability across formats. Entries
  that share a canonical id, and whose names and versions agree where both
  are real values, are one component listed twice:
  `NormalizedSbom::add_component` merges them without regard to their order,
  a real value always winning over a placeholder (`src/model/merge.rs`), and
  records them in `duplicate_components`. Parsers settle each entry's id
  with `NormalizedSbom::claim_canonical_id` first: a different component
  under a taken id is re-keyed to `<id>#<format id>`, and a later entry of
  it, under any format id, gets that id too, found through an index of the
  re-keyed components (`src/model/rekey.rs`), so parsing stays linear with
  any number of components under one id. One placeholder classification
  (`src/model/known.rs`) serves the merge and every compliance check.
- DiffResult summary values are derived from change lists.
- Similarity/deviation scales are fixed and test-pinned: `DiffResult.semantic_score` is **0-100** (single-diff scale), `MatrixResult::similarity_scores` is **0-1** (`semantic_score / 100`), and multi-SBOM `deviation_scores`/`max_deviation` are **0-1** (`1 - similarity`).
- Multi-SBOM aggregation (variable/inconsistent/divergent/evolution entries) is keyed by the **version-stripped logical purl**, so a version bump is one component with a version spread rather than an Added + Removed pair.
- Absence of data is never rendered as absence of risk: an empty vulnerability list, a document with no crypto assets, and an unavailable graph diff each render as an explicit "no data" state, not as a clean/100% result.
- A TUI cursor is a position in the table as shown; every reader of it resolves the row through the same function (see TUI Architecture).
- Builders use `with_*` naming and `mut self -> Self` pattern.
- Error handling: thiserror for library code, anyhow for CLI.
- No `&String`, `&Vec<T>`, `Box<dyn Error>`, or production panics.

## Extension Points

- **Matching rules**: Configurable matching behavior via YAML configs and custom rule engine.
- **Enrichment**: OSV/KEV integration for vulnerability data and EOL detection via endoflife.date API (feature-gated).
- **Reports**: Add new generators by implementing ReportGenerator.
- **Compliance**: Add new standards by extending the compliance engine (`src/quality/compliance/`), starting with an entry in its standards table (`standards.rs`; see "Adding a standard" in CONTRIBUTING.md), and its `rule_meta()` registry (currently: NTIA, FDA, CRA Phase 1/2, CRA Art. 24, BSI TR-03183-2, NIST SSDF, EO 14028, CNSA 2.0, NIST PQC, EUCC, EU AI Act, BSI/G7 SBOM-for-AI, CISA 2026 Minimum Elements, PCI DSS 6.3.2, CISA FSCT 3rd ed.). A registry-driven per-rule test matrix (`tests/rule_matrix_*.rs`, shared runner in `tests/common/rule_matrix.rs`) gives every rule in a covered profile a firing fixture and a silent fixture — or an explicit skip-with-reason — and enforces exhaustiveness against that profile's rule list (`rules_for_level()`, which is also its SARIF `rules[]`), so a new rule cannot land untested; every matrix fixture is also run at every other level, which must report only rules of its own list. `tests/rule_matrix_registry.rs` additionally enforces that every id in `all_rule_ids()` resolves via `rule_meta()` and belongs to a level's list or is a fallback rule.
- **CBOM Scoring**: Add new crypto quality categories by extending `CryptographyMetrics` (`src/quality/metrics/crypto.rs`) and adding scoring methods. New `ScoringProfile` variants can define custom weight distributions.
- **BOM Profiles**: Add new profile types beyond SBOM/CBOM/AI-BOM by extending `BomProfile` enum and `tabs_for_profile()`.

## Attestation Evidence Ingestion (CDXA, phase 1)

CycloneDX 1.6 introduced Attestations (CDXA): a root-level `declarations` object
(assessors, attestations, claims, evidence, targets, affirmation) plus
`definitions.standards` — machine-readable standard encodings whose requirements
attestations map claims onto. Phase 1 ingests this evidence from documents the
tool already loads; no new I/O surface is involved.

- **Parsing** (`src/parsers/cyclonedx/declarations.rs`): the JSON parser deserializes
  `declarations` + `definitions.standards` on `specVersion >= 1.6` only (the
  section is never probed on earlier documents, and its absence is never a
  violation). All CDXA refLinks (`claim.target`, `map[].requirement`,
  `claims[]/evidence[]` lists) are resolved at parse time against
  declarations-local bom-refs, standard/requirement bom-refs,
  `declarations.targets` entries, and the BOM inventory — through the same
  id_map (bom-refs plus purl-fallback keys) used for dependencies and
  vulnerability affects. Unresolvable refs are kept and marked `Dangling`
  (parse never fails) and fail closed at query time. XML declarations are not
  yet normalized.
- **Model** (`src/model/attestation.rs`): normalized `AttestationDeclarations`
  attached at `FormatExtensions::declarations` (accessor:
  `NormalizedSbom::declarations()`). Additive **in the NormalizedSbom's own
  serde output**: the field is `#[serde(default, skip_serializing_if =
  "Option::is_none")]`, so a serialized NormalizedSbom gains a `declarations`
  key only when the source document carried the section, and documents without
  declarations serialize byte-identically to previous releases. This is a
  statement about the model, not about emitted BOMs — the CycloneDX emitter has
  no declarations path, so `convert` **drops** both `declarations` and
  `definitions` (converting
  `tests/fixtures/cyclonedx/declarations-cdxa.cdx.json --to cyclonedx` yields a
  document carrying neither). CDXA is read-only, which is why
  `docs/cyclonedx-tool-center-submission.md` declines the CDXA capability.
  When present, the declarations are folded into the SBOM content hash so
  attestation changes are visible to diff identity.
- **Compliance exposure** (`src/quality/compliance/evidence/`):
  `SbomEvidence::supported_requirements(AttestationRuleFamily)` returns the
  requirements fully supported by resolved evidence, evaluated at the run's
  instant (`--as-of`): expired (`expires <= as_of`) or future-created evidence
  never counts, partial conformance (`score < 1`) never auto-satisfies, counter
  claims/evidence disqualify, and unknown (standard, requirement) pairs are
  recorded but satisfy nothing. Known families: NIST SSDF practice identifiers,
  EO 14028, EU CRA. The evidence layer judges the attestations once per run and
  each read picks its family's share; `SbomEvidence::attestation_declarations()`
  gives the declarations as read, for the messages that name the closest
  attestation.
- **Consumers**: the evidence is folded into *existing* rules rather than a new
  standard — `ssdf.rs` (practice identifiers such as PS.1/PO.3/PW.6),
  `eo14028.rs` (4(e) provenance), `cra.rs` (conformity route) and `eucc.rs`
  (EUCC / Common Criteria certification). Evidence only ever strengthens a
  verdict: every pre-existing satisfaction path remains valid as a
  `SelfDeclared`-level fallback, and on documents without `declarations` the
  attestation predicates are uniformly false, so those documents score exactly
  as before. When a rule still fires on a document that *does* carry
  declarations, `cdxa_note()` appends either the specific fail-closed rejection
  reason (expired, dangling, partial, countered, future-dated) or a pointer that
  a machine-readable CDXA attestation is an accepted evidence path; messages on
  declaration-free documents stay byte-identical.
- **Verification scope — structural only**: JSF signature objects are recorded
  as PRESENCE (algorithm, keyId, signer count, signatory identity) and never
  cryptographically verified. Evidence levels are ordered `SelfDeclared <
  Structural < SignaturePresent < SignatureVerified`; phase 1 emits at most
  `SignaturePresent`. `SignatureVerified` is reserved for a future JSF/DSSE
  verification phase.
- **Out of scope (phase 2)**: external in-toto attestation bundles
  (`*.intoto.jsonl`, DSSE envelopes, SLSA provenance/VSA, test-result and vulns
  predicates) — a later phase with its own strict-discovery loader; no CLI
  surface exists for it today.

## Known Technical Debt

- Multi-SBOM fleet commands (diff-multi, timeline, matrix) support enrichment but remain limited to JSON/TUI output — `-o` accepts only `auto|tui|json`, and anything else is rejected as a clap usage error before parsing begins.
- TUI has two parallel app types (DiffApp for diff modes, ViewApp for view mode) — intentionally separate but share rendering utilities.
- SPDX 3.0 parser does not extract crypto properties (CycloneDX-only for CBOM).
- CDXA `declarations` are normalized from CycloneDX JSON only; the XML path leaves them unparsed.
- ~2,400 tests (~1,730 unit + ~700 integration, counted by test attribute) across 64 integration test suites.
