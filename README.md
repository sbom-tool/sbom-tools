<p align="center">
  <img src="assets/logo.png" alt="sbom-tools logo" width="180">
</p>

<h1 align="center">sbom-tools</h1>

<p align="center">
  Know exactly what changed in your software supply chain — from components to cryptography.
</p>

<p align="center">
  <a href="https://github.com/sbom-tool/sbom-tools/actions/workflows/rust.yml"><img src="https://github.com/sbom-tool/sbom-tools/actions/workflows/rust.yml/badge.svg" alt="build"></a>
  <a href="https://crates.io/crates/sbom-tools"><img src="https://img.shields.io/crates/v/sbom-tools" alt="crates.io"></a>
  <a href="https://docs.rs/sbom-tools"><img src="https://docs.rs/sbom-tools/badge.svg" alt="docs.rs"></a>
  <a href="https://crates.io/crates/sbom-tools"><img src="https://img.shields.io/crates/d/sbom-tools" alt="downloads"></a>
  <a href="https://deps.rs/repo/github/sbom-tool/sbom-tools"><img src="https://deps.rs/repo/github/sbom-tool/sbom-tools/status.svg" alt="dependency status"></a>
  <a href="https://github.com/sbom-tool/sbom-tools"><img src="https://img.shields.io/crates/l/sbom-tools" alt="license"></a>
  <a href="https://github.com/sbom-tool/sbom-tools"><img src="https://img.shields.io/badge/MSRV-1.95-blue" alt="MSRV"></a>
  <a href="https://www.bestpractices.dev/projects/11992"><img src="https://www.bestpractices.dev/projects/11992/badge" alt="OpenSSF Best Practices"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/sbom-tool/sbom-tools"><img src="https://api.scorecard.dev/projects/github.com/sbom-tool/sbom-tools/badge" alt="OpenSSF Scorecard"></a>
</p>

Semantic SBOM/CBOM diff, quality scoring, and analysis tool. Compare, validate, and grade software and cryptographic bills of materials across CycloneDX and SPDX formats.

![sbom-tools diff summary](assets/tui-diff-summary.svg)

## Start with the big picture

`sbom-tools` converts CycloneDX and SPDX documents into one canonical model,
then uses the same Rust engine for semantic diffing, validation, quality
scoring, enrichment, and reports. The CLI is the complete operator interface;
language bindings provide application access to the JSON-oriented C ABI.

- [Project overview](docs/PROJECT_OVERVIEW.md) - purpose, audiences, data flow,
  and responsibility boundaries
- [User journeys](docs/USER_JOURNEYS.md) - reproducible scientist and
  developer/security workflows
- [Project briefing](docs/PROJECT_BRIEF.md) - compact orientation for
  contributors, integrators, and AI coding assistants
- [Architecture](docs/ARCHITECTURE.md) - internal modules and invariants

## Features

- **Semantic Diffing** — Component-level change detection (added, removed, modified), dependency graph diffing, vulnerability tracking, license change analysis, and document-revision (`version`) tracking
- **Multi-Format Support** — CycloneDX (1.4–1.7) in JSON and XML, SPDX 2.2–2.3 in JSON and tag-value, and SPDX 3.0 in JSON-LD, with automatic format detection. A CycloneDX document of a later major version (2.0 and up) is refused with exit code `3`. SPDX RDF/XML is recognized and refused with a hint to convert it to SPDX JSON
- **Stdin Input** — Every analysis command accepts `-` as the input path, reading the SBOM from standard input so generated/fetched SBOMs can be piped in without temp files (e.g. `syft -o cyclonedx-json . | sbom-tools quality -`)
- **One JSON Layout** — `diff -o json` has the same layout for every input (a file, standard input, any size) and is written to the output as it is produced; `-o ndjson` gives one record per line; inputs are capped at 512 MB
- **Fuzzy Matching** — Multi-tier matching engine using exact PURL match, alias lookup, ecosystem-specific normalization, and string similarity with adaptive thresholds and LSH indexing
- **Vulnerability Enrichment** — Integration with OSV and KEV databases to track new and resolved vulnerabilities, with VEX (Vulnerability Exploitability eXchange) overlay support (feature-gated)
- **EOL Detection** — End-of-life status for components via endoflife.date API with TUI visualization and compliance integration (feature-gated)
- **Quality Assessment** — Weighted 0–100 scoring across 9 profiles with quality delta tracking across versions, plus an `sbomqs-json` output that recomputes the [sbomqs](https://github.com/interlynk-io/sbomqs) 0–10 score model for side-by-side comparison
- **Compliance Validation** — 16 standards: NTIA, CISA 2026 Minimum Elements, FDA, CRA Phase 1 / Phase 2, NIST SSDF, EO 14028, CNSA 2.0, NIST PQC, BSI TR-03183-2, CRA Art. 24 OSS steward, EUCC, EU AI Act, BSI SBOM-for-AI, PCI DSS 6.3.2, and CISA FSCT 3rd ed.
- **Attestation Evidence (CDXA)** — Parses `declarations` (assessors, attestations, claims, evidence, affirmation) from CycloneDX 1.6+ **JSON** — the XML parser does not ingest them yet — and lets a declaration satisfy an SSDF practice, a CRA conformity route, an EUCC certificate reference, or EO 14028 provenance. **Structural verification only** — signature *presence* is recorded, never cryptographically verified
- **CBOM Quality Scoring** — Grade cryptographic inventory health across 8 categories: algorithm strength, PQC readiness, OID coverage, crypto completeness, key/certificate lifecycle, and cross-reference resolution, with hard caps for broken cryptography and compromised keys
- **PQC Compliance** — CNSA 2.0 (NSA) and NIST IR 8547 post-quantum cryptography compliance checking with per-algorithm PASS/FAIL assessment, and a deadline mode that judges each algorithm by its migration date (IR 8547 2030/2035, the federal EO 14412 deadlines, the CNSA 2.0 timeline)
- **Cryptographic Inventory** — Parse CycloneDX 1.6/1.7 `cryptoProperties` (algorithms, certificates, keys, protocols) with auto-detection of CBOM vs SBOM profiles
- **Fleet Comparison** — 1:N baseline comparison, timeline analysis across versions, and NxN matrix analysis, all with enrichment support
- **Incremental Diff** — Section-selective recomputation for partial changes with cached matching results
- **VEX Tracking** — Detect VEX state transitions (NotAffected → Affected) across SBOM versions, with `--fail-on-vex-gap` CI gate
- **Multiple Output Formats** — JSON, NDJSON, SARIF, OSCAL assessment results (`validate`), sbomqs-JSON (`quality`), HTML, Markdown, CSV, table, side-by-side, summary, and an interactive TUI
- **Ecosystem-Aware** — Configurable per-ecosystem name normalization rules, an opt-in warning for look-alike package names, pre-release version handling, and cross-ecosystem package correlation

## Installation

### Homebrew (macOS / Linux)

```sh
brew install sbom-tool/tap/sbom-tools
```

### Pre-built binaries

Download from [GitHub Releases](https://github.com/sbom-tool/sbom-tools/releases/latest):

```sh
# Linux (x86_64)
curl -sSL https://github.com/sbom-tool/sbom-tools/releases/latest/download/sbom-tools-linux-x86_64.tar.gz | tar xz
sudo mv sbom-tools /usr/local/bin/

# Linux (x86_64), static: Alpine and other musl systems, or an older glibc
curl -sSL https://github.com/sbom-tool/sbom-tools/releases/latest/download/sbom-tools-linux-x86_64-musl.tar.gz | tar xz
sudo mv sbom-tools /usr/local/bin/

# macOS (Apple Silicon)
curl -sSL https://github.com/sbom-tool/sbom-tools/releases/latest/download/sbom-tools-macos-aarch64.tar.gz | tar xz
sudo mv sbom-tools /usr/local/bin/

# macOS (Intel)
curl -sSL https://github.com/sbom-tool/sbom-tools/releases/latest/download/sbom-tools-macos-x86_64.tar.gz | tar xz
sudo mv sbom-tools /usr/local/bin/
```

On ARM64 Linux, take `linux-aarch64` or `linux-aarch64-musl` instead. The builds without `-musl` need glibc 2.39 or newer (Ubuntu 24.04, Debian 13). The `-musl` builds need no C library and are published from the release after v0.5.0 on.

Each pre-built archive is signed with [Sigstore](https://www.sigstore.dev/) and has a [GitHub build attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations). To verify a download:

```sh
# Verify Sigstore signature (requires cosign)
cosign verify-blob \
  --bundle sbom-tools-macos-aarch64.tar.gz.bundle \
  --certificate-identity 'https://github.com/sbom-tool/sbom-tools/.github/workflows/publish-crates.yml@refs/tags/v0.4.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sbom-tools-macos-aarch64.tar.gz

# Verify GitHub attestation (requires gh CLI)
gh attestation verify sbom-tools-macos-aarch64.tar.gz \
  --repo sbom-tool/sbom-tools
```

Replace `v0.4.0` with the version you downloaded. Homebrew users do not need to verify manually — Homebrew validates the source tarball SHA256 automatically.

### From crates.io

```sh
# Fast install (downloads pre-built binary)
cargo binstall sbom-tools

# Or compile from source
cargo install sbom-tools
```

### Build from source

Requires Rust 1.95+ (rolling ~6-month MSRV policy; see [CONTRIBUTING.md](CONTRIBUTING.md)).

```sh
# Release build (includes vulnerability enrichment by default)
cargo build --release

# Without enrichment (lightweight CLI binary, no network code; `--no-default-features` alone builds the library only)
cargo build --release --no-default-features --features cli

# Headless, for servers, containers and CI: every command, no terminal UI
cargo build --release --no-default-features --features cli-headless,enrichment
```

The binary is placed at `target/release/sbom-tools`.

The headless build has the same commands, options, reports and exit codes. What needs the terminal UI is refused: `-o tui` ends with exit code 3, and the error names the formats the command has. `auto`, the default of `-o`, is what it is off a terminal in the default build: the summary for `diff` and `view`, JSON for `diff-multi`, `timeline` and `matrix`. `tui` as `output.format` in a config file means `auto` in both builds, so they can share the file. Leave out `enrichment` for a binary without network code. The same features work with `cargo install sbom-tools --no-default-features --features …`; the pre-built binaries and the Homebrew formula are the default build.

### Go, Swift, Python, and Node.js bindings MVP

The repository includes a shared C ABI plus thin Go, Swift, Python, and Node.js wrappers for the MVP binding surface.

- Shared ABI header: [bindings/swift/Sources/CSbomTools/include/sbom_tools.h](bindings/swift/Sources/CSbomTools/include/sbom_tools.h)
- Go wrapper package: [bindings/go](bindings/go)
- Swift package: [bindings/swift](bindings/swift)
- Python package: [bindings/python](bindings/python)
- Node.js package: [bindings/nodejs](bindings/nodejs)

Current ABI scope:

- `detect_format` on raw content
- Parse from file path or raw SBOM string into normalized JSON
- Diff two normalized SBOM JSON payloads
- Score a normalized SBOM JSON payload by profile (unchanged, for
  compatibility), or score a raw SBOM with options: the document
  `quality -o json` prints, byte for byte, with any `--profile`, a pinned
  `as_of` and the compliance inputs
- Validate a raw SBOM against compliance standards: the
  `sbom-tools/compliance/v2` envelope `validate -o json` writes, byte for
  byte, with the same inputs as options (standards, `as_of`, an inline CRA
  sidecar, product class, PQC mode, rule settings, excluded scope). Its
  `subject` hashes exactly the bytes passed in and names a file only when
  the `file_name` option gives one
- The compliance rule catalogue (`sbom-tools/rules/v1`, as `rules -o json`)

Current ABI exclusions:

- Other CLI subcommands
- TUI and watch mode
- Enrichment providers
- Non-JSON report formats (SARIF, OSCAL, text)

The options and payloads are described in
[docs/compliance-output.md](docs/compliance-output.md#from-the-c-abi-and-the-bindings).

Build the native Rust library before using a wrapper:

```sh
bash ./scripts/build-bindings-mvp.sh
```

For interface selection and end-to-end examples, follow the
[user journeys](docs/USER_JOURNEYS.md).

#### Go wrapper

```sh
cd bindings/go
go test ./...
```

Example:

```go
package main

import (
  "fmt"
  "log"

  sbomtools "github.com/sbom-tool/sbom-tools/bindings/go"
)

func main() {
  version, err := sbomtools.Version()
  if err != nil {
    log.Fatal(err)
  }

  parsed, err := sbomtools.ParsePathJSON("../../tests/fixtures/cyclonedx/minimal.cdx.json")
  if err != nil {
    log.Fatal(err)
  }

  fmt.Println(version.ABIVersion)
  fmt.Println(string(parsed))
}
```

#### Swift wrapper

```sh
cd bindings/swift
swift test
```

Example:

```swift
import SbomTools

let version = try SbomTools.version()
let json = try SbomTools.parsePathJSON("../../tests/fixtures/cyclonedx/minimal.cdx.json")

print(version.abiVersion)
print(json)
```

#### Python wrapper

```sh
cd bindings/python
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/python -m pytest -q
```

Example:

```python
import json

from sbomtools import ScoringProfile, parse_path_json, score_json

parsed = parse_path_json("../../tests/fixtures/cyclonedx/minimal.cdx.json")
report = score_json(json.dumps(parsed), ScoringProfile.STANDARD)
print(report)
```

#### Node.js wrapper

```sh
cd bindings/nodejs
npm ci
npm test
```

Example:

```ts
import { parsePathJson, version } from "@sbom-tools/node";

const abi = version();
const parsed = parsePathJson("../../tests/fixtures/cyclonedx/minimal.cdx.json");

console.log(abi.abi_version);
console.log(parsed);
```

Memory and compatibility rules:

- The Rust ABI owns returned memory and wrappers must call `sbom_tools_string_result_free` exactly once.
- JSON payload shape is the compatibility contract for normalized SBOMs, diff results, quality reports, the compliance envelope and the rule catalogue.
- Error codes are stable across Go, Swift, Python, and Node.js wrappers.
- `version()` reports the ABI version, `2` since v0.4.0. A release raises it when it changes the contract incompatibly (a function, enum value or payload field removed, renamed or retyped); additions keep it, and wrappers must accept fields and variants they do not know. The header states the full rule.

Typed helper APIs are available in each wrapper:

- Go: `ParsePath`, `ParseString`, `Diff`, `Score`, `ScoreWithOptions`, `Validate`, `RuleCatalog` over typed payload structs
- Swift: `parsePath`, `parseString`, `diff`, `score`, `scoreWithOptions`, `validate`, `ruleCatalog` over Codable payload structs
- Python: typed version/format results, `TypedDict` hints for the compliance envelope, the rule catalogue and the quality document, and JSON-decoded parse, diff, and score values
- Node.js: TypeScript interfaces for the compliance envelope, the rule catalogue and the quality document

Compliance from a binding (Python; the other wrappers are alike):

```python
from sbomtools import rule_catalog_json, validate_json

with open("bom.cdx.json", encoding="utf-8") as file:
    envelope = validate_json(file.read(), standards=["cra", "ntia"], as_of="2027-01-01")

for result in envelope["results"]:
    print(result["standard"], result["compliant"], result["counts"])

rules = {rule["id"]: rule for rule in rule_catalog_json(["cra"])["rules"]}
```

Deduplication helper APIs are available in both wrappers:

- Go payload methods: `DeduplicateInPlace`, `Deduplicated`
- Swift payload methods: `deduplicateInPlace`, `deduplicated`
- Go helper APIs: `DiffDeduplicated`, `ScoreDeduplicated`
- Swift helper APIs: `diffDeduplicated`, `scoreDeduplicated`

Deduplication semantics:

- Components are deduplicated by canonical identifier with last occurrence winning.
- Dependency edges are deduplicated by full edge object equality with last occurrence winning.
- Dedup-aware diff/score helpers are opt-in and return deduplication stats so callers can track normalization impact.

Go dedup-aware helper example:

```go
oldPayload, err := sbomtools.ParsePath("../../tests/fixtures/demo-old.cdx.json")
if err != nil {
  log.Fatal(err)
}

newPayload, err := sbomtools.ParsePath("../../tests/fixtures/demo-new.cdx.json")
if err != nil {
  log.Fatal(err)
}

diff, err := sbomtools.DiffDeduplicated(oldPayload, newPayload)
if err != nil {
  log.Fatal(err)
}

score, err := sbomtools.ScoreDeduplicated(newPayload)
if err != nil {
  log.Fatal(err)
}

fmt.Println(diff.Result.Summary.TotalChanges, diff.NewStats.ComponentsRemoved)
fmt.Println(score.Result.OverallScore, score.Stats.ComponentsRemoved)
```

Swift dedup-aware helper example:

```swift
let oldPayload = try SbomTools.parsePath("../../tests/fixtures/demo-old.cdx.json")
let newPayload = try SbomTools.parsePath("../../tests/fixtures/demo-new.cdx.json")

let diff = try SbomTools.diffDeduplicated(old: oldPayload, new: newPayload)
let score = try SbomTools.scoreDeduplicated(newPayload)

print(diff.result.summary.totalChanges, diff.newStats.componentsRemoved)
print(score.result.overallScore, score.stats.componentsRemoved)
```

ABI contract snapshots are enforced in [tests/ffi_schema_snapshots.rs](tests/ffi_schema_snapshots.rs) using fixtures under [tests/fixtures/abi](tests/fixtures/abi).

Bindings CI checks (dedup-focused):

```sh
# Convenience script (runs both)
./scripts/test-bindings-dedup.sh all

# Go (dedup helper regression checks)
cd bindings/go
go test ./... -run 'TestDeduplicateInPlace_LastWins|TestDeduplicated_DoesNotMutateOriginal|TestDiffAndScoreDeduplicatedHelpers'

# Swift (dedup helper regression checks)
cd ../swift
swift test --filter dedup
```

### Dagger Rust SDK CI/CD

The repository now includes a Dagger Rust SDK runner for bindings CI/CD tasks and static library build/release activities.

- Dagger runner: [dagger/rust-sdk/src/main.rs](dagger/rust-sdk/src/main.rs)
- Commands: `build-staticlib`, `release-staticlib`, `test-abi`, `ci-all`

Run locally:

```sh
cargo run --manifest-path dagger/rust-sdk/Cargo.toml -- ci-all
```

## Usage

```sh
# Compare two SBOMs (launches interactive TUI)
sbom-tools diff old-sbom.json new-sbom.json

# Diff with vulnerability enrichment for CI
sbom-tools diff old.json new.json --enrich-vulns --fail-on-vuln -o sarif

# View SBOM contents interactively
sbom-tools view sbom.json --enrich-vulns

# Search for vulnerable components across your fleet
sbom-tools query "log4j" --version "<2.17.0" fleet/*.json

# Validate against multiple compliance standards
sbom-tools validate sbom.json --standard ntia,cra,eo14028

# List the rules a standard checks, or explain one rule
sbom-tools rules --standard cra
sbom-tools rules explain SBOM-CRA-ART-24

# Assess quality with CI gate
sbom-tools quality sbom.json --profile security --min-score 70

# Track SBOM evolution over releases
sbom-tools timeline v1.json v2.json v3.json --enrich-vulns

# Enrich an SBOM with vulnerability + EOL data
sbom-tools enrich app.cdx.json --enrich-vulns --enrich-eol -O enriched.json

# Grade cryptographic inventory quality (crypto metadata + NIST PQC readiness;
# package fields like version/supplier/license are not required of crypto assets)
sbom-tools quality cbom.cdx.json --profile cbom

# View CBOM with crypto-specific tabs
sbom-tools view cbom.cdx.json --bom-type cbom

# Pipe an SBOM in via stdin with '-' (no temp file needed)
syft -o cyclonedx-json . | sbom-tools quality - --profile security
cosign download sbom my-image:latest | sbom-tools validate - --standard ntia

# Diff a freshly generated SBOM against a committed baseline ('-' = one side only)
syft -o cyclonedx-json . | sbom-tools diff baseline.cdx.json -
```

### Diff

```sh
sbom-tools diff old-sbom.json new-sbom.json
```

Compares two SBOMs and reports added, removed, and modified components with version diffs, vulnerability changes, and license deltas.

<details>
<summary>Diff options</summary>

| Flag | Description |
|------|-------------|
| `--fail-on-change` | Exit with code 1 if changes are detected |
| `--fail-on-vuln` | Exit with code 2 if vulnerabilities are introduced: a component carries one that its counterpart in the old SBOM did not, or an added component carries any |
| `--fail-on-vex-gap` | Exit with code 4 if a vulnerability of the new SBOM has no VEX statement, whether it was introduced or was there before |
| `--fail-on-kev` | Exit with code 6 if an introduced vulnerability is in CISA's KEV catalog (implies `--kev` enrichment) |
| `--fail-on-ml-regression` | Exit with code 7 if a supported numeric ML metric regresses |
| `--fail-on-crypto-regression` | Exit with code 8 if the new CBOM's cryptography is worse than the old one's (see [Cryptographic downgrades between two CBOMs](#cryptographic-downgrades-between-two-cboms)) |
| `--graph-diff` | Enable dependency graph structure diffing. The changes are in the Graph tab and in every report that lists changes: a section of Markdown, HTML, the table and CSV (`# Graph Changes`), `reports.graph_changes` with the counts under `summary.graph_changes` in `-o json`, one `graph_change` record each in `-o ndjson`, and one `SBOM-TOOLS-009` result each in `-o sarif` |
| `--graph-max-depth <n>`, `--graph-impact-threshold <level>`, `--graph-relations <list>` | Narrow `--graph-diff`: how deep it looks (`0`, the default, is no limit), the lowest impact it reports (`low`, the default, `medium`, `high`, `critical`), and the relationships it compares, such as `depends-on,dev-depends-on` (all by default). A relationship can be written as CycloneDX or SPDX writes it (`dependsOn`, `DEPENDS_ON`); one that no format has is an error |
| `--ecosystem-rules <path>` | Change the per-ecosystem name normalization rules (see [Ecosystem rules](#ecosystem-rules)) |
| `--no-ecosystem-rules` | Compare names as written, without per-ecosystem normalization |
| `--matching-rules <path>` | Declare equivalent and excluded components (see [Matching rules](#matching-rules)). `--dry-run-rules` checks the file and applies nothing |
| `--cra-violations` | Write every CRA finding of both SBOMs into `-o json`, where the report otherwise carries the CRA summary (see [JSON output contract](#json-output-contract)) |
| `--fuzzy-preset <preset>` | Matching preset: `strict` (default), `balanced`, `permissive`; on a score of several fields (name, version, ecosystem, licenses, supplier, group): `strict-multi` (also `security-focused`), `balanced-multi` |
| `--enrich-vulns` | Query OSV/KEV databases for vulnerability data |
| `--enrich-eol` | Detect end-of-life status via endoflife.date API |
| `--vex <path>` | Apply external VEX document(s) (OpenVEX format) |
| `--exclude-vex-resolved` | Exclude vulnerabilities with VEX status `not_affected` or `fixed` |
| `--warn-lookalikes` | Warn on stderr about added packages whose name is one edit away from a package the old SBOM had (`crossenv` beside `cross-env`). A prompt to check a name: it does not change the report or the exit code. Legitimate packages trip it too (`dedent` beside `redent`): in real npm and PyPI lockfiles 1.5% to 2.9% of the names are one edit from another name |
| `--explain-matches` | Show why each component pair was matched |
| `--severity <level>` | Keep the vulnerabilities at or above a severity (`critical`, `high`, `medium`, `low`), and those with no rating: an unknown severity is not known to be below the threshold, so `--fail-on-vuln` does not pass on it |
| `--as-of <datetime>`, `--cra-product-class <class>`, `--pqc-mode`, `--pqc-profile`, `--cnsa-category` | Inputs of the compliance checks on both SBOMs (the TUI's compliance tab, the reports' CRA section): the evaluation clock (RFC 3339 or a date; default: the wall clock), the CRA product class and the PQC deadline mode. Each SBOM adds the CRA sidecar found next to it. Taken as `validate` takes them; see [Inputs of a run](docs/compliance-output.md#inputs-of-a-run) |
| `--sarif-base <dir>`, `--sarif-category <name>`, `--sarif-max-results <n>` | Where `-o sarif` results point, the code-scanning category they report under, and the most results a run keeps (25,000 by default); see [SARIF and code scanning](#sarif-and-code-scanning) |

</details>

<details>
<summary>Example output</summary>

```
sbom-tools diff old-sbom.json new-sbom.json --enrich-vulns

SBOM Diff: old-sbom.json → new-sbom.json

Components: 142 → 145 (+5 added, -2 removed, ~3 modified)

 + pkg:npm/express@4.19.2           (added)
 + pkg:npm/zod@3.23.8               (added)
 + pkg:npm/opentelemetry-api@1.9.0  (added)
 + pkg:npm/ws@8.18.0                (added)
 + pkg:npm/pino@9.3.2               (added)
 - pkg:npm/body-parser@1.20.2       (removed)
 - pkg:npm/winston@3.11.0           (removed)
 ~ pkg:npm/lodash@4.17.20 → 4.17.21  (version bump)
 ~ pkg:npm/axios@1.6.0 → 1.7.4       (version bump)
 ~ pkg:npm/semver@7.5.4 → 7.6.3      (version bump)

Vulnerabilities:
 ✗ CVE-2024-29041 (HIGH) — express <4.19.2  [resolved by upgrade]
 ✗ CVE-2024-4068  (HIGH) — braces <3.0.3    [new, in transitive dep]

License changes: none
```

</details>

### View

```sh
sbom-tools view sbom.json
```

Launches an interactive TUI with component tree, vulnerability details, license breakdown, and dependency graph.

<details>
<summary>View options</summary>

| Flag | Description |
|------|-------------|
| `--fail-on-vuln` | Exit with code 2 if the SBOM lists a vulnerability; with `--severity`, one at or above that severity or with no rating |
| `--severity <level>` | Filter by minimum vulnerability severity (`critical`, `high`, `medium`, `low`); a vulnerability with no rating counts as meeting it |
| `--vulnerable-only` | Only show components with known vulnerabilities |
| `--ecosystem <name>` | Filter components by ecosystem, in any case: the PURL type or the common name (`npm`, `cargo`, `pypi`, `go` or `golang`, `gem` or `rubygems`) |
| `--enrich-eol` | Detect end-of-life status via endoflife.date API |
| `--validate-ntia` | Check the NTIA minimum elements, and exit with code 1 when the SBOM does not meet them. The verdict comes before a summary or a table; a document on stdout (`-o json`, `sarif`, `csv`, `markdown`, `html`) stays whole and the verdict goes to stderr |
| `--bom-type <type>` | BOM type override (`sbom`, `cbom`, `aibom`). Auto-detected from content if omitted |
| `--as-of <datetime>`, `--cra-product-class <class>`, `--cra-sidecar <path>`, `--pqc-mode`, `--pqc-profile`, `--cnsa-category` | Inputs of the compliance checks (the TUI's compliance tab, `--validate-ntia`, the reports' CRA section), taken as `validate` takes them; see [Inputs of a run](docs/compliance-output.md#inputs-of-a-run) |
| `--sarif-base <dir>`, `--sarif-category <name>`, `--sarif-max-results <n>` | Where `-o sarif` results point, the code-scanning category they report under, and the most results a run keeps (25,000 by default); see [SARIF and code scanning](#sarif-and-code-scanning) |

`--severity`, `--vulnerable-only` and `--ecosystem` narrow the component list.
`--severity` is also the floor of `--fail-on-vuln`, as it is in `diff`; the
other two do not change that gate. The compliance tab and its exports, the
quality score, `--validate-ntia` and a report's CRA section judge the whole
SBOM, so they report what `validate` reports; the compliance tab says when the
list is filtered.

</details>

### Validate

```sh
sbom-tools validate sbom.json --standard ntia
sbom-tools validate sbom.json --standard cra -o sarif -O results.sarif
```

Checks an SBOM against a compliance standard and reports missing fields or failing requirements.

<details>
<summary>Validate options</summary>

| Flag | Description |
|------|-------------|
| `--standard <std>` | Standard to validate: `ntia` (default), `cisa-2026`, `fda`, `cra` (= Phase 2), `cra-phase1`, `ssdf`, `eo14028`, `cnsa2`, `pqc`, `bsi`, `oss-steward`, `eucc`, `ai-act`, `bsi-ai`, `pci-dss`, `fsct` (comma-separated for multiple; a standard named twice is checked once; aliases in `--help`) |
| `--as-of <datetime>`, `--cra-product-class <class>`, `--cra-sidecar <path>` | The evaluation clock (RFC 3339 or a date; default: the wall clock), the CRA Annex III/IV product class, and the CRA sidecar (default: `<sbom>.cra.{json,yaml}` next to the SBOM). Each standard reads only the inputs that apply to it; see [Inputs of a run](docs/compliance-output.md#inputs-of-a-run) |
| `-o, --output <fmt>` | Output format: `summary` (default via `auto`), `json`, `sarif`, `oscal-json` |
| `--require-applicable` | Exit `1` when a selected standard does not apply to the SBOM (e.g. `ai-act` on an SBOM without ML components); without it, such a standard is reported as N/A and exits `0` |
| `--json-schema <v2>` | Layout of `-o json`: `v2`, the `sbom-tools/compliance/v2` envelope, is the only one (the pre-0.4 `v1` layout was removed in v0.5.0) |
| `--pqc-mode <readiness\|deadline>` | How `cnsa2` and `pqc` judge quantum-vulnerable cryptography: `readiness` (default) makes each one an error; `deadline` judges each by its migration date at `--as-of` (info, then warning, then error) and adds `deadline` and `deadline_source` to the finding; see [PQC deadline mode](docs/compliance-output.md#pqc-deadline-mode) |
| `--pqc-profile <nist\|federal>` | With `--pqc-mode deadline`, whose dates `pqc` applies: `nist` (default, NIST IR 8547) or `federal` (EO 14412 / OMB M-26-15: PQC key establishment by 2030-12-31, signatures by 2031-12-31, TLS 1.3 by 2030-01-02) |
| `--cnsa-category <category>` | With `--pqc-mode deadline`, the CNSA 2.0 equipment category whose timeline `cnsa2` applies: `software-signing`, `web-cloud`, `networking`, `operating-systems`, `niche`, `custom-legacy`; the strictest when unset |
| `--rule <RULE=SETTING>` | Set a rule's severity for this run (`off`, `info`, `warning`, `error`; repeatable, e.g. `--rule SBOM-NTIA-SUPPLIER=warning`). The verdict, the counts, the score and the exit code follow it; each finding keeps the severity its check gave it as `default_severity`, and `off` counts the dropped findings under `suppressed`. Wins over the config file's `compliance.rules`; see [Rule settings](docs/compliance-output.md#rule-settings) |
| `--fail-on <RULE>` | Exit `1` on any finding of this rule, whatever its severity (repeatable; config key `compliance.fail_on`) |
| `--include-excluded-scope` | Also judge components whose scope is excluded (CycloneDX `scope: excluded`, SPDX development, build and test dependencies) by the package rules; by default they are left out and each result counts them in `excluded_components` |
| `--sarif-include-passes` | With `-o sarif`, also report every check the SBOM passed (e.g. an approved post-quantum algorithm) as a result of `kind: "pass"`, level `none`. Off by default, so code scanning shows no pass as an alert |
| `--sarif-base <dir>`, `--sarif-category <name>`, `--sarif-max-results <n>` | Where `-o sarif` results point, the code-scanning category they report under, and the most results a run keeps (25,000 by default); see [SARIF and code scanning](#sarif-and-code-scanning) |

`-o json` emits one object for any number of standards, with a stable
`finding_id` on every violation and every passed check;
[docs/compliance-output.md](docs/compliance-output.md) describes every field,
and the schema is
[`schemas/compliance/v2.schema.json`](schemas/compliance/v2.schema.json).
Checks the SBOM passed are listed under `passed`, never as violations.
Each result's `score` is 50–100 when the standard passes and 0–49 when it
fails, scaled by the errors and warnings per element checked (see
[Score](docs/compliance-output.md#score)). A violation names the field it
checks in the SBOM's format (`field`) and the value it read there
(`observed`, such as a `NOASSERTION` supplier), and the checks a standard
did not evaluate on the SBOM are listed under `evaluated` with the reason
(CISA 2026's signature check on SPDX 2.x, say). The envelope states the
instant the standards were judged at (`as_of`) and the SBOM it judged
(`subject`: its SHA-256, format, version and file name, and how the document
was read, such as duplicate entries merged). `-o sarif` and `-o oscal-json`
carry the same fields for every finding and every standard's verdict (see
[Fields in every output](docs/compliance-output.md#fields-in-every-output)).
The text report names the rule of each finding and lists the same checks
under `Not evaluated:`.

</details>

Notes on the newest profiles:

- `cisa-2026` — CISA/NSA/FBI *2026 Minimum Elements for an SBOM* (v2.1, 2026-07-29), the successor to NTIA 2021 and deliberately stricter: a tool-only creator list does not satisfy SBOM Author, and silently omitting a license fails where an explicit `NOASSERTION` passes.
- `pci-dss` — PCI DSS v4.0.1 Requirement 6.3.2 software-inventory profile. A passing verdict is evidence that the inventory exists and is usable — **not** a PCI DSS compliance certification.
- `fsct` — CISA *Framing Software Component Transparency* 3rd ed. (2024), with the three maturity tiers mapped Minimum Expected → error, Recommended Practice → warning, Aspirational Goal → info.

Where a CycloneDX JSON document carries `declarations`, a matching attestation
satisfies the corresponding SSDF / CRA / EUCC / EO 14028 rule at
structural (signature-present) level. Every pre-existing self-declared
evidence path stays valid, and documents without `declarations` are
unaffected. See [`docs/STANDARDS_VERSIONS.md`](docs/STANDARDS_VERSIONS.md)
for the exact edition, publication date, and citation behind every standard.

### Rules

```sh
sbom-tools rules --standard bsi                  # What BSI TR-03183-2 checks
sbom-tools rules explain SBOM-CRA-ART-24         # One rule in full
sbom-tools rules -o json > rules.json            # The whole catalogue
```

Lists the compliance rules: every rule in the registry, or those of the
standards `--standard` names (it takes the names and aliases `validate`
takes). For each rule it shows the id, name, default severity, the standards
that use it, its references with URLs, and the first sentence of its
remediation. `rules explain <RULE_ID>` adds the full remediation and where
the fix goes in CycloneDX, SPDX 2.x and SPDX 3.0. `-o markdown` writes a
table, and `-o json` the `sbom-tools/rules/v1` document
([`schemas/rules/v1.schema.json`](schemas/rules/v1.schema.json)). An unknown
rule id or standard exits `3`. The rules a standard lists are the ones its
`-o sarif` run declares in `rules[]`;
[docs/compliance-output.md](docs/compliance-output.md#rule-catalogue)
describes every field.

### Quality

```sh
sbom-tools quality sbom.json --profile security --recommendations
```

Scores an SBOM from 0–100 using a weighted profile. Use `--min-score` to fail CI if quality drops below a threshold.

The plain-text summary also appends an sbomqs-comparable 0–10 category
table, and `-o sbomqs-json` emits a full report in the
[sbomqs](https://github.com/interlynk-io/sbomqs) `score --legacy --json`
schema (parity target sbomqs v2.1.2, printed with the scores) so the two
tools can be compared side by side. It covers the five documented legacy
categories, so its average matches
`sbomqs score --legacy --category ntia,semantic,quality,sharing,structural`.
Categories that cannot be computed are emitted as `ignored` with a reason.
The two scales are **not** convertible — the 0–10 numbers are recomputed
per feature with sbomqs' own formulas, not the 0–100 score divided by ten.
Documented quirks live in [`docs/STANDARDS_VERSIONS.md`](docs/STANDARDS_VERSIONS.md).

<details>
<summary>Quality options</summary>

| Flag | Description |
|------|-------------|
| `--profile <name>` | Scoring profile: `minimal`, `standard`, `security`, `license-compliance`, `cra`, `bsi`, `comprehensive`, `cbom`, `ai-readiness`. Default: `cbom` for a CBOM, `standard` otherwise |
| `-o, --output <fmt>` | Output format: `summary` (default via `auto`), `json`, `sarif`, `sbomqs-json` |
| `--min-score <n>` | Fail if quality score is below threshold (0–100) |
| `--fail-on-noncompliant` | Exit with code 1 if the profile's embedded compliance check reports the SBOM as non-compliant |
| `--as-of <datetime>`, `--cra-product-class <class>`, `--cra-sidecar <path>`, `--pqc-mode`, `--pqc-profile`, `--cnsa-category` | Inputs of the embedded compliance check, taken as `validate` takes them; the clock also dates the score's age and expiry metrics, and `--pqc-mode` and `--pqc-profile` reach the `cbom` profile's NIST PQC check |
| `--recommendations` | Show detailed improvement recommendations |
| `--metrics` | Show detailed scoring metrics |
| `--sarif-base <dir>`, `--sarif-category <name>`, `--sarif-max-results <n>` | Where `-o sarif` results point, the code-scanning category they report under, and the most results a run keeps (25,000 by default); see [SARIF and code scanning](#sarif-and-code-scanning) |

</details>

`-o json` prints the `sbom-tools/quality/v1` document. Its `subject` holds the
SHA-256 of the bytes that were scored, and its `as_of` the instant they were
judged at; [docs/quality-output.md](docs/quality-output.md) describes it, and
the schema is
[`schemas/quality/v1.schema.json`](schemas/quality/v1.schema.json).

### Query

```sh
sbom-tools query "log4j" sbom1.json sbom2.json sbom3.json
```

Search for components across multiple SBOMs by name, version, ecosystem, license, supplier, or vulnerability ID. Answers the "where is Log4j?" question across your entire SBOM fleet. The SBOMs are read one at a time, so a fleet needs no more memory than its largest SBOM and the matches.

<details>
<summary>Query options</summary>

| Flag | Description |
|------|-------------|
| `--name <str>` | Filter by component name (substring) |
| `--version <ver>` | Filter by version — exact match or range (e.g., `<2.17.0`, `>=1.2, <2`); see below |
| `--ecosystem <eco>` | Filter by ecosystem, in any case: the PURL type or the common name (`npm`, `maven`, `go` or `golang`) |
| `--license <str>` | Filter by license (substring) |
| `--purl <str>` | Filter by PURL (substring) |
| `--supplier <str>` | Filter by supplier name (substring) |
| `--affected-by <id>` | Filter by vulnerability ID (e.g., `CVE-2021-44228`) |
| `--component-type <type>`, `--crypto-type <type>` | Filter by the type of a component (`library`, `machine-learning-model`, `data`, `cryptographic`) or of a crypto asset (`algorithm`, `certificate`, `key`, `protocol`), or by a part of its name. A type that does not exist is an error, and not "no match" |
| `--enrich-vulns` | Query OSV databases for vulnerability data |
| `--enrich-eol` | Detect end-of-life status via endoflife.date API |
| `--limit <n>` | Show at most this many results; the count (`total_matches` in JSON) and the exit code are those of all matches |
| `--group-by-sbom` | Group output by SBOM source |

The first argument is a file if there is one of that name, or if it ends like
an SBOM (`missing.json`) or starts in a folder that exists. Otherwise it is the
pattern: `log4j`, `@angular/core`, `pkg:npm/lodash`, `Newtonsoft.Json`. A name
that is nearly the name of an SBOM in the folder (`app.jsn` beside `app.json`)
is an error that says so. To search for a name that reads as a file, use
`--name`.

SBOMs that share a file name are told apart by their folder: `a/sbom.json` and
`b/sbom.json` are `a/sbom` and `b/sbom`. An SBOM that cannot be read does not
stop the run: the others are searched and their result is printed, then the run
exits `3` and names the file on stderr (and in `unreadable` in JSON).

A range compares the numbers of a version, however many it has, so
`<2.17.0` finds `2.14`, `v2.14.1` and `2.14.1.redhat-00001`. A pre-release is
lower than its release: `2.0-beta9` and `2.17.0-rc1` are both `<2.17.0`. A
component whose version has no number to compare (`latest`, a commit hash, none
at all) is not in the result; if it passes the other filters, a warning on
stderr names it, since it may still be one you are looking for.

</details>

<details>
<summary>Example output</summary>

```
$ sbom-tools query "log4j" --version "<2.17.0" fleet/*.cdx.json

Query: "log4j" AND version=<2.17.0 across 5 SBOMs (1247 components in total)

COMPONENT  VERSION  ECOSYSTEM  LICENSE     VULNS  FOUND IN
log4j      2.14.0   maven      Apache-2.0      1  firmware-v1, device-a
log4j      2.14.1   maven      Apache-2.0      1  gateway

2 components found across 5 SBOMs

$ sbom-tools query --ecosystem pypi *.json --group-by-sbom

Query: ecosystem=pypi across 2 SBOMs (33 components in total)

── backend-v3 (4 matches / 18 components) ──
  django 4.2.11 (pypi)
  flask 3.0.2 (pypi)
  celery 5.3.6 (pypi)
  numpy 1.26.4 (pypi)

── backend-v2 (4 matches / 15 components) ──
  django 3.2.23 (pypi)
  flask 2.2.5 (pypi)
  celery 5.3.4 (pypi)
  numpy 1.24.4 (pypi)

8 components found across 2 SBOMs
```

</details>

### Fleet comparison

Compare multiple SBOMs across a project portfolio:

```sh
# Compare a baseline against multiple targets (1:N)
sbom-tools diff-multi baseline.json target1.json target2.json target3.json

# Track evolution over time (provide SBOMs in chronological order)
sbom-tools timeline v1.json v2.json v3.json

# All-pairs comparison matrix (NxN)
sbom-tools matrix sbom1.json sbom2.json sbom3.json
```

Each command opens a full-screen dashboard: press `p`/`Tab` to switch panels, `v` for the variable-components drill-down (multi-diff), `Enter` for a pair diff (matrix), and `d` to compare adjacent versions (timeline).

`timeline` takes the compliance inputs of a run as `validate` does
(`--as-of`, `--cra-product-class`, the PQC flags, `--rule`,
`--include-excluded-scope`, with the config file's defaults) and checks every
SBOM of its compliance trend with them, so `--as-of` pins the trend.
`diff-multi` and `matrix` check no compliance and take none of them.

All three take the gates of `diff` on changes and vulnerabilities, with the same
exit codes: `--fail-on-change`, `--fail-on-vuln`, `--fail-on-vex-gap` and
`--fail-on-kev`. The pairs of a `matrix` have no old and new side, so a
vulnerability that only one SBOM of a pair has counts as introduced, whichever
SBOM was named first.

These three commands accept `-o auto|tui|json` only (`auto` = TUI on a TTY,
JSON when piped); any other format is refused before an SBOM is read.
`diff-multi` and `timeline` both key components by
version-stripped PURL, so a version bump is one entry rather than an
added/removed pair: in `diff-multi` that covers `summary.universal_components`,
`summary.variable_components`, `summary.inconsistent_components`, and each
comparison's `divergent_components`; in `timeline` it covers
`evolution_summary` (`version_history`, `components_added`,
`components_removed`). Deviation scores are `diff-multi` only —
`summary.deviation_scores` per target plus `summary.max_deviation`, both
fractions in `0.0`–`1.0`. `timeline` JSON carries `incremental_pairs` and
`cumulative_pairs`, index-aligned with the diff arrays, so consumers never
have to infer which SBOMs a diff came from.

### Watch

```sh
# Report every change to the SBOMs in a folder and the folders below it
sbom-tools watch --dir ./sboms --interval 1m

# Print the SBOMs it would watch, and exit
sbom-tools watch --dir ./sboms --dry-run
```

An SBOM is known by its name: `app.cdx.json`, `app.cdx.xml`, `app.spdx.json`,
`app.spdx`, and a `.json` or `.xml` file whose name ends in a word such as
`sbom`, `bom`, `cbom`, `cyclonedx` or `spdx3` (`sbom.json`, `app-bom.xml`,
`app.spdx3.json`). Files that lie beside an SBOM, such as its CRA sidecar
`sbom.cra.json`, are left alone. Links to other folders are followed, and a
folder is read once however many ways lead to it.

Ctrl-C ends the watch when the SBOM it is working on is done (exit `0`); a
second Ctrl-C ends it at once (exit `130`). With `--exit-on-change`, the first
SBOM that is added or changed ends it with exit `1`.

### Shell completions

```sh
sbom-tools completions bash > ~/.local/share/bash-completion/completions/sbom-tools
sbom-tools completions zsh > ~/.zfunc/_sbom-tools
sbom-tools completions fish > ~/.config/fish/completions/sbom-tools.fish
```

### Global flags

| Flag | Description |
|------|-------------|
| `-o, --output <fmt>` | Output format, accepted per command (see [Output Formats](#output-formats)) |
| `-O, --output-file <path>` | Write the report or the SBOM to this file instead of standard output |
| `-v, --verbose` | Enable debug output (wins over `--quiet`) |
| `-q, --quiet` | Print no progress on stderr: only warnings, errors, and the reason a gate failed. Reports are printed as always, except the text of `license-check` and `verify hash`: they answer with the exit code, and with the reason when it is not `0`. `behavior.quiet: true` in the config file does the same, and `RUST_LOG`, when it is set, decides what the log shows |
| `--config <path>`, `--no-config` | Read this config file, or none; see [Config file](#config-file) |
| `--no-color` | Disable colored output, including the TUI and side-by-side reports (also respects a non-empty `NO_COLOR`; an empty `NO_COLOR=` counts as unset) |
| `--offline` | Never make network calls; serve enrichment purely from cache, and refuse the options that exist to use the network (`watch --webhook`, `watch --cra-standards`, `cra-standards-watch --check-online`, `cache warm`). Fill the cache before, while online, with `sbom-tools cache warm sbom.json --all-sources`. Also settable via `SBOM_TOOLS_OFFLINE` |

## Interactive TUI

Both `diff` and `view` commands launch an interactive terminal UI by default when connected to a TTY. The compliance tab shows the verdicts `validate` reports for the same inputs: pass `--as-of`, `--cra-product-class`, the PQC flags (`--pqc-mode`, `--pqc-profile`, `--cnsa-category`) and, for `view`, `--cra-sidecar` as you would to `validate`.

### Diff Mode

Compare two SBOMs with semantic change detection across 10 tabs (the Graph tab appears when dependency-graph changes are detected).

**Summary** — Overall change score with component, vulnerability, and compliance breakdowns at a glance.

![Diff summary](assets/tui-diff-summary.svg)

**Components** — Every added, removed, and modified component with version diffs and ecosystem tags.

![Diff components](assets/tui-diff-components.svg)

<details>
<summary>More diff screenshots</summary>

**Side-by-Side** — Aligned dual-panel comparison with synchronized scrolling.

![Diff side-by-side](assets/tui-diff-sidebyside.svg)

**Source** — Raw SBOM JSON in a synced dual-panel tree view. Press `s` to lock navigation across panels.

![Diff source](assets/tui-diff-source.svg)

**Compliance** — CRA, NTIA, FDA, NIST SSDF, and EO 14028 readiness checks with pass/fail details for each requirement.

![Diff compliance](assets/tui-diff-compliance.svg)

</details>

### View Mode

Explore a single SBOM, CBOM, or AI-BOM interactively. SBOM mode shows 8 tabs (Overview, Tree, Dependencies, Licenses, Vulnerabilities, Quality, Compliance, Source). CBOM mode auto-detects and shows crypto-specific tabs (Overview, Algorithms, Certificates, Keys, Protocols, Quality, PQC Compliance, Source). AI-BOM mode shows model-centric tabs (Overview, Models, Datasets, AI-Readiness, Compliance, Source) with AI inventory and AI-readiness panels on the overview. Press `P` to cycle between modes.

**Overview** — SBOM metadata, component statistics, and vulnerability summary.

![View overview](assets/tui-view-overview.svg)

**Components** — Expandable component tree grouped by ecosystem.

![View components tree](assets/tui-view-tree.svg)

<details>
<summary>More view screenshots</summary>

**Vulnerabilities** — CVE table with severity, CVSS scores, and affected components.

![View vulnerabilities](assets/tui-view-vulns.svg)

**Quality** — Weighted quality score with category breakdown and improvement recommendations.

![View quality](assets/tui-view-quality.svg)

</details>

### Navigation

Press `?` for the in-app shortcut list — it is generated per mode, so it only
shows keys bound in the mode you are in. In `diff` it also adds a "This Tab"
section built from the active tab's own bindings. In `view` it lists the
global keys plus the tab jumps for the active profile and points at each
tab's toolbar for tab-specific actions; the multi-comparison modes have no
tabs, so they show their mode keys only.

| Key | Action |
|-----|--------|
| `1`–`0` / `Tab` | Jump to tab / next tab (two exceptions below) |
| `↑↓` / `jk` | Navigate items |
| `Enter` / `Space` | Expand / collapse; on diff Components, open the component deep dive |
| `/` | Search (on the view Tree tab, filter) |
| `f` | Filter |
| `Q` | Security quick-filter picker (diff Components) |
| `A` / `r` / `m` / `x` | Toggle added / removed / modified / all (Side-by-Side) |
| `s` | Sort / sync panels (Source) |
| `w` | Switch focus (Source) |
| `t` | Tune match threshold (diff; on Dependencies, toggle transitive) |
| `x` / `X` | Expand / collapse all (view Dependencies; diff uses `x` / `E`) |
| `C` | Toggle dependency cycles |
| `K` | Shortcut overlay (diff, except on Side-by-Side where it is synchronized scroll up — `?` always opens the overlay) / KEV-only filter (view Vulnerabilities) |
| `}` / `{` | Next / previous vulnerability group (view) |
| `P` | Cycle SBOM/CBOM/AI-BOM profile (view) |
| `v` | Multi-select (diff Components) / tree-raw toggle (Source) |
| `D` | Component deep dive |
| `e` | Export |
| `T` | Cycle theme |
| `q` | Quit |

In both `diff` and `view` a digit jumps tabs from every tab, with two
exceptions: while the diff Components `Q` quick-filter modal is open,
`1`–`8`/`0` toggle filters instead, and on the view Tree tab with the detail
panel focused, `1`–`4` select the component detail sub-tab. The
multi-comparison dashboards have no tabs, so digits do nothing there.

Empty panels state what is actually known: a tab with no vulnerability data
says so rather than claiming there are none, quantum readiness reports `n/a`
instead of 100% when a document declares no cryptographic assets, and the
Graph tab distinguishes "no graph data" from "graphs are identical".
`--no-color` (and a non-empty `NO_COLOR`) forces the monochrome theme, which
stays monochrome under the `T` toggle.

## Output Formats

Select with `-o` / `--output`; `-O` / `--output-file` names a file to write to:

| Format | Flag | Use Case |
|--------|------|----------|
| Auto | `auto` | Default — TUI if TTY, summary otherwise |
| TUI | `tui` | Interactive exploration |
| JSON | `json` | Programmatic integration |
| SARIF | `sarif` | CI/CD security dashboards (SARIF 2.1.0) |
| OSCAL assessment results | `oscal-json` | OSCAL 1.2.3 validation findings for assessment tooling (`validate` only) |
| sbomqs JSON | `sbomqs-json` | sbomqs v2.1.2 `score --legacy --json` 0–10 scores for tool comparison (`quality` only) |
| NDJSON | `ndjson` | Newline-delimited JSON, one record per line (streaming-friendly) |
| Markdown | `markdown` | Documentation, PR comments |
| HTML | `html` | Stakeholder reports |
| CSV | `csv` | Spreadsheet analysis |
| Summary | `summary` | Terminal quick overview |
| Table | `table` | Aligned, colored terminal output |
| Side-by-side | `side-by-side` | Terminal diff comparison |

Not every command has every format: `--help` and the shell completions list
the ones a command has. Any other is refused before an SBOM is read, with exit
`3` and the formats the command does have (`validate --summary` is the
exception: it overrides `-o`). `rules`, `vex`, `license-check`, `verify` and
`cra-standards-watch` take the format with `-o` and the file with `-O` too.
`cra-docs` writes a folder, which `-O` / `--output-dir` names.

### JSON output contract

Which JSON payloads are a compatibility contract, and how firm it is
(pre-1.0):

- **Contractual payloads.** The normalized SBOM, diff results, quality
  reports, the compliance envelope and the rule catalogue, as emitted by the
  C ABI (`sbom_tools_parse_sbom_*_json`, `sbom_tools_diff_*`,
  `sbom_tools_score_*`, `sbom_tools_validate_json`,
  `sbom_tools_rule_catalog_json`) and by the language bindings, and the
  `-o json` output of `diff`, `diff-multi`, `matrix`, `timeline`,
  `validate`, `quality` and `rules`. The ABI's validate envelope, quality
  document (`sbom_tools_score_sbom_with_options_json`) and rule catalogue
  are byte-identical to `validate -o json`, `quality -o json` and
  `rules -o json`, pinned by `tests/ffi_compliance.rs`. Field names are `snake_case` with no serde
  renames; `Option` fields serialize as `null`, except a few additive blocks
  (e.g. `crypto_properties`, `document.supplier`, `ml_model`-adjacent
  extensions) that are omitted when absent.
- **`diff -o json` has one layout.** The top-level keys are `metadata`,
  `summary`, `cra_compliance` and `reports` (plus `ml_regressions` and
  `crypto_regressions` when there are any), whether an SBOM comes from a
  file or from standard input
  and whatever its size. The report is written to the output as it is
  produced. For one record per line, use `-o ndjson`.
- **`diff -o json` carries a CRA summary of each SBOM.** `cra_compliance.old`
  and `cra_compliance.new` hold the verdict and its basis: `is_compliant`,
  `level`, `error_count`, `warning_count`, `info_count`, `applicability`,
  `violations_by_rule` (how many findings each rule has, by rule id) and
  `article_summary` (how many each CRA article has), with
  `conformity_summary`, `suppressed` and `excluded_components` when they
  apply. The findings themselves (`violations`, `passed` and `evaluated`)
  are written with `--cra-violations`, or `output.cra_violations: true` in
  the config file: they are about 1 KB each and one or more per component,
  which made them 98% of a report. A summary has no `violations` key, so
  read the counts and not the absence of a list.
- **`view -o json` is a projection, not the normalized model.** It emits a
  `summary` block plus, per component, `name`, `version`, `ecosystem`,
  `licenses`, `supplier`, `dependency_kind`, `vulnerability_count`,
  `vulnerabilities[]`, and optional EOL fields. A vulnerability's
  `vex_status` is the normalized model's object (`status`, `justification`,
  `action_statement`, `impact_statement`, `responses`, `detail`), absent
  when it has no VEX statement. Domain detail such as
  `crypto_properties`, `ml_model`, or `dataset` is **not** included.
- **The full normalized document comes from `convert --to normalized`** (or
  the ABI / bindings `parse` calls — the two are byte-identical, pinned by
  `tests/ffi_schema_snapshots.rs`). It is the canonical model as JSON:
  `document`, `components[]` as `{canonical_id, component}` entries in SBOM
  order, `edges`, `extensions`, `content_hash`, `primary_component_id`,
  `collision_count`, `described_root_ids` when an SPDX document
  describes more than one product, and `duplicate_components` when the
  document lists a component more than once (each omitted otherwise; see
  [Duplicate components](docs/compliance-output.md#duplicate-components)).
  `document.created_unparsed` keeps a creation timestamp that did not parse.
  Lossless, and carries every parsed field including `crypto_properties`.

  ```sh
  sbom-tools convert --to normalized my.cbom.json | jq '.components[].component.crypto_properties'
  ```
- **What is test-pinned.** The ABI snapshot tests pin the top-level keys of
  each payload (`tests/fixtures/abi/contract_required_keys.json`) and the
  numeric scales (`semantic_score` 0–100, similarity and deviation 0–1).
  Nested shape is covered by behaviour tests but is not frozen by a schema.
- **Every JSON report names the version that wrote it.** It is in `tool`
  (`{"name": "sbom-tools", "version": "0.5.0"}`), which `diff` and `view` have
  under `metadata`; in `tool` and `version` of `quality` and
  `cra-standards-watch`; and in the first record of `-o ndjson`. The lists of
  `vex apply` and `vex filter` and the events of `watch` do not have it.
- **No separate schema version.** The payload shape follows the crate version.
  Until 1.0 a breaking change may land in a minor release and is always listed
  under **Upgrade notes** in `CHANGELOG.md`; consumers should pin the crate
  version and read those notes on each bump. The exceptions are
  `validate -o json` and `quality -o json`, which name their layout
  (`"schema": "sbom-tools/compliance/v2"` and `"sbom-tools/quality/v1"`), have
  a published JSON Schema, and only add fields within a schema version; see
  [docs/compliance-output.md](docs/compliance-output.md) and
  [docs/quality-output.md](docs/quality-output.md).
- **Known conflation.** In the CycloneDX parser an absent
  `cryptoProperties.algorithmProperties.primitive` and an explicit
  `"unknown"` both normalize to `primitive: "Unknown"`. A consumer that must
  tell "omitted" from "declared unknown" should read the raw CycloneDX
  document, which is the stable contract for that distinction.

### SARIF and code scanning

`-o sarif` (`diff`, `view`, `validate`, `quality`) writes a SARIF 2.1.0 log
with one run, shaped for GitHub code scanning:

- **Every result points into the SBOM file**: at the line of the component's
  `bom-ref`, `SPDXID`, `spdxId` or `@id`, or, for a finding about the whole
  document, at the CycloneDX `metadata` or the SPDX creation information. A
  component whose id the text does not state points at line 1. A component
  result also names the component, by its purl or else its id, as a logical
  location. A minified SBOM is a single line, so all of its results point at
  line 1.
- **The SBOM path is relative to the repository** the file is in (the nearest
  ancestor directory holding a `.git`), under the `SRCROOT` base, so code
  scanning finds the file in the checkout. `--sarif-base <dir>` names another
  root. A file outside the root is named by its absolute `file://` URI, with a
  warning, and standard input is named `-`.
- **Every check is its own rule.** `ruleId` is the violation's `rule_id` from
  `validate -o json`. Each rule has a description, help text naming where the
  fix goes in each SBOM format, and a `helpUri` to the standard's text where
  one is known. `rules[]` lists exactly the rules of the standards checked,
  the ones `sbom-tools rules --standard <std>` prints; `diff` and `view` list
  the CRA Phase 2 rules they check against.
- **Alerts survive edits.** `partialFingerprints` are derived from the
  finding's identity (standard, rule, component; see
  [finding identity](docs/compliance-output.md#finding-identity)), never from
  its line or message, so moving, reformatting or reordering the SBOM keeps
  its alerts. `properties.findingKey` and `properties.findingId` carry the
  same identity, and the other properties the finding's severity, rule,
  references, field and observed value, remediation and help URI, as
  `-o json` does. The run's properties carry each standard's verdict, keyed
  by its canonical `--standard` value, with its counts, and `validate` adds
  the instant (`asOf`) and the SBOM it judged (`subject`, and the SBOM's
  SHA-256 in `artifacts`).
- **One category per kind of run.** `automationDetails.id` is
  `sbom-tools/<standards>/` for `validate` (the canonical `--standard` values,
  sorted and joined by `+`, as in `sbom-tools/cra+ntia/`),
  `sbom-tools/quality/<profile>/`, `sbom-tools/diff/` or `sbom-tools/view/`.
  Code scanning keeps one set of alerts per category, and each upload replaces
  that set. Because the SARIF already names its category, `upload-sarif`
  ignores its own `category` input, and it fails a job that uploads two files
  with the same category. When one workflow checks several SBOMs against the
  same standards, give each one its own category:

  ```sh
  sbom-tools validate services/api/sbom.cdx.json --standard cra \
    -o sarif -O api.sarif --sarif-category sbom-tools/cra/api
  sbom-tools validate services/web/sbom.cdx.json --standard cra \
    -o sarif -O web.sarif --sarif-category sbom-tools/cra/web
  ```
- **At most 25,000 results per run**, the most GitHub accepts (it shows the
  5,000 most severe). A run that would hold more keeps the most severe and
  says in `invocations[0].toolExecutionNotifications`, and on stderr, how many
  it omitted; `-o json` has the full list. `--sarif-max-results <n>` sets the
  cap (`0` for none).
- **Passed checks are no results**, so they raise no alert.
  `validate --sarif-include-passes` adds each as a result of `kind: "pass"` at
  level `none`, located and fingerprinted like a violation.
- **`diff` reports into the new SBOM.** Its results point into the new file: a
  removed component at the new SBOM's document line. The old SBOM's own CRA
  findings are not results; `diff -o json` and the text reports keep both
  sides.
- **TUI exports carry no physical location**: the TUI's SARIF export (`e`,
  then `s`) does not keep the SBOM file, so code scanning drops its results.
  Produce SARIF for code scanning with the CLI.

Upgrading from v0.3: SARIF results now carry locations and fingerprints, and
every check has its own SARIF rule. The first upload after upgrading re-keys
existing code-scanning alerts. `diff -o sarif` reports into the new SBOM
only: the old SBOM's CRA findings are no longer results, and removed
components point at the new SBOM. A run keeps at most 25,000 results unless
`--sarif-max-results` says otherwise. `rules[]` lists only the rules of the
standards checked; it used to list one shared catalogue of 107 CRA, BSI,
EUCC and AI rules for every CRA-family, BSI, EUCC, AI and quality run, and
for `diff` and `view`.

The field-by-field mapping is in
[docs/compliance-output.md](docs/compliance-output.md#sarif). Uploading to
code scanning from a workflow, choosing categories, and troubleshooting are
covered in [docs/github-code-scanning.md](docs/github-code-scanning.md).

## CI/CD Integration

Use sbom-tools in CI pipelines to gate deployments on SBOM changes, new vulnerabilities, or quality regressions.

```sh
# Fail if any components changed
sbom-tools diff old.json new.json --fail-on-change -o summary

# Fail if new vulnerabilities are introduced, output SARIF for dashboards
sbom-tools diff old.json new.json --fail-on-vuln --enrich-vulns -o sarif -O results.sarif

# Fail if a vulnerability of the new SBOM lacks a VEX statement
sbom-tools diff old.json new.json --fail-on-vex-gap --vex vex.json --enrich-vulns

# Fail if a supported ML performance metric regresses
sbom-tools diff baseline-ai-bom.json candidate-ai-bom.json \
  --fail-on-ml-regression -o json -O ml-diff.json

# Fail if quality score drops below 80
sbom-tools quality sbom.json --profile security --min-score 80 -o json

# Validate CRA compliance
sbom-tools validate sbom.json --standard cra -o sarif -O compliance.sarif

# Export existing validation findings as OSCAL assessment results
sbom-tools validate sbom.json --standard ntia \
  -o oscal-json -O validation-results.oscal.json

# Find vulnerable Log4j versions across all SBOMs (exits 1 if nothing matches)
sbom-tools query "log4j" --version "<2.17.0" fleet/*.json -o json

# Check license compliance with strict policy
sbom-tools license-check sbom.json --strict --check-propagation
```

<details>
<summary>GitHub Actions — using the action (recommended)</summary>

```yaml
name: SBOM Check

on:
  pull_request:
    paths: ['sbom.json']

jobs:
  sbom-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2

      - name: Get previous SBOM
        run: git show HEAD~1:sbom.json > /tmp/old-sbom.json

      - name: Diff SBOM
        uses: sbom-tool/sbom-tools-action@v1
        with:
          command: diff
          args: /tmp/old-sbom.json sbom.json
          fail-on-vuln: true
          enrich-vulns: true
          output-format: sarif
          output-file: results.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif

  sbom-quality:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Check quality
        uses: sbom-tool/sbom-tools-action@v1
        with:
          command: quality
          args: sbom.json
          profile: security
          min-score: '80'

  sbom-compliance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Validate CRA compliance
        uses: sbom-tool/sbom-tools-action@v1
        with:
          command: validate
          args: sbom.json
          standard: cra
          output-format: sarif
          output-file: compliance.sarif
```

</details>

<details>
<summary>GitHub Actions — manual binary download</summary>

```yaml
name: SBOM Check

on:
  pull_request:
    paths: ['sbom.json']

jobs:
  sbom-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2

      - name: Install sbom-tools
        run: |
          curl -fsSL -o sbom-tools.tar.gz \
            https://github.com/sbom-tool/sbom-tools/releases/latest/download/sbom-tools-linux-x86_64.tar.gz
          tar xzf sbom-tools.tar.gz
          sudo mv sbom-tools /usr/local/bin/

      - name: Diff SBOM against main
        run: |
          git show HEAD~1:sbom.json > /tmp/old-sbom.json
          sbom-tools diff /tmp/old-sbom.json sbom.json \
            --fail-on-vuln --enrich-vulns \
            -o sarif -O results.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

</details>

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success (no changes detected, or run without `--fail-on-change`) |
| `1` | Changes detected (`--fail-on-change`, `watch --exit-on-change`) / compliance errors, a `--fail-on` finding, or a not-applicable standard under `--require-applicable` (`validate`) / NTIA minimum elements not met (`view --validate-ntia`) / quality score below `--min-score` or non-compliant with `--fail-on-noncompliant` (`quality`) / no query matches |
| `2` | New vulnerabilities introduced (`--fail-on-vuln`) / compliance warnings (`validate --fail-on-warning`) |
| `3` | Usage error (unknown flag or value, missing argument) or operational error (I/O, parse, config, invalid flag values) |
| `4` | VEX coverage gaps found (`--fail-on-vex-gap`) |
| `5` | License policy violations found (`license-check`) |
| `6` | Actively exploited (KEV) vulnerability introduced (`--fail-on-kev`) |
| `7` | Supported ML performance metric regressed (`--fail-on-ml-regression`) |
| `8` | Cryptographic downgrade between two CBOMs (`--fail-on-crypto-regression`) |

A gate that fails says why in one line on stderr, whatever the report format is
and with `--quiet` too:

```
Vulnerability gate: 1 vulnerability introduced: CVE-2021-44228 in log4j-core 2.14.1
```

Gate codes only apply to runs that completed successfully and produced their
report. Every usage error (an unknown flag or standard, an invalid flag value,
a missing argument) and every operational error — I/O, parse failures, an
unsupported `-o` format for the command, an invalid `--as-of`/
`--cra-product-class` value, `--pqc-profile` or `--cnsa-category` without
`--pqc-mode deadline`, an unknown `--rule` or `--fail-on` rule id, a broken
explicit `--cra-sidecar`, an invalid config file, a file that changed under
`watch --exit-on-change` and cannot be read as an SBOM, or one of several SBOMs
that `query` cannot read — exits `3`, in every command. `--help` and `--version`
exit `0`. The compliance gates read the severities `--rule` sets.

Data that was asked for and is missing is an operational error too, so a run that
could check nothing does not pass: a vulnerability gate with `--enrich-vulns` or
`--fail-on-kev` when the source cannot be reached, `enrich` and `cache warm` when a
source did not answer or an OSV lookup failed, and `verify model-weights` when no
model has a hash to compare. A gate that has no vulnerability to judge because
none is listed and `--enrich-vulns` was not given does pass, with a warning on
stderr.

CI pipelines should therefore only interpret a nonzero exit as a gate verdict
when the expected report output was produced.

ML regression directions are explicit. Higher is better for `accuracy`, `f1`,
`precision`, `recall`, `auc`, `roc_auc`, `pr_auc`, `bleu`, `rouge` (and
`rouge-1`, `rouge-2`, `rouge-l`), `map`, `ndcg`, `r2`, `mmlu`, `exact_match`,
`pass@k` with any k, `throughput`, and `tokens_per_sec`. Lower is better for
`loss`, `error`, `error_rate`, `false_positive_rate`, `perplexity`, `latency`,
`latency_ms`, `mae`, `mse`, `rmse`, `wer`, `cer`, `ece`, and `brier`. Usual other
spellings, such as `acc` and `f1-score`, count too.

A value can have a unit: `%`, `ms`, `s`, `tok/s`, or `tokens/s`. Where the two
SBOMs use different ones, the gate converts them: `120ms` and `1.2s` are 120 and
1200 milliseconds, `0.935` and `80%` are 93.5 and 80 percent. Beside a
percentage, a number without a unit is a fraction up to 1 and a percentage above
it. Two numbers without a unit are compared as they are.

Missing and unrecognized metrics do not trigger the gate. Neither do values it
cannot compare, such as `120` and `1.2s` or a text, and a warning on stderr names
those. JSON output includes each trigger in `ml_regressions` with the component,
metric, previous value, and new value.

### Cryptographic downgrades between two CBOMs

`diff` of two CBOMs lists what the new one's cryptography does worse than the
old one's, by the verdicts of `validate --standard pqc`. Both read the
algorithm assets and what the protocols name: cipher suites, TLS groups and
signature schemes, IKEv2 transforms and references. The summary, table
and markdown reports show the list, and JSON carries it as
`crypto_regressions`, each entry with `kind`, `algorithm`, `previous`,
`detail` (one sentence) and `components` (the new SBOM's assets that carry
or name the algorithm).

| `kind` | Meaning | Example |
|--------|---------|---------|
| `post_quantum_removed` | The old SBOM had a post-quantum algorithm for key establishment (or for signatures), the new one has none and still uses a quantum-vulnerable one. A hybrid counts as post-quantum. | `X25519MLKEM768` and `X25519` before, `X25519` alone after |
| `weakened` | An algorithm below the weakest of its family in the old SBOM, or a TLS or DTLS version below the lowest it had. | AES-128 where the weakest AES was AES-256; ML-KEM-768 after ML-KEM-1024; TLS 1.2 after TLS 1.3 |
| `introduced` | A broken or quantum-vulnerable algorithm of a family the old SBOM did not have. | MD5, or RSA-2048 in a CBOM that had no RSA |

The two inventories are compared, not matched assets, so the list does not
depend on asset names or `bom-ref`s. What to know when reading it:

- A strength is compared only where both algorithms state one: a key or
  digest size, a NIST security category, a curve (in the name or in
  `ellipticCurve`). `ECDSA` with no curve is not below `ECDSA` on P-384.
- The comparison is made with the protocols and by the algorithm assets
  alone, and lists what either finds. So an algorithm that only a protocol of
  the old SBOM named is still listed when the new one adds an asset for it.
- A CBOM that describes its protocols in more detail than the old one did can
  list an algorithm as `introduced`.
- An algorithm `pqc` cannot verify (unknown, a parameter set its standard
  does not define, not a standard as named) is on neither side.
- A move between quantum-vulnerable families (ECDSA to RSA) is listed as
  `introduced`: the tool cannot tell a replacement from an addition. And
  when the old SBOM lists no cryptography at all, nothing is listed: that
  does not say it had none.

`--fail-on-crypto-regression` (or `filtering.fail_on_crypto_regression` in
the config file) turns the list into a gate: with at least one downgrade,
`diff` writes its report, names each downgrade on stderr and exits 8.

```bash
sbom-tools diff release.cbom.json build.cbom.json -o summary --fail-on-crypto-regression
```

## Configuration

### Config file

Options you always pass can go into a YAML file. `sbom-tools config init`
writes one that lists every option with its default, and `sbom-tools config
check` validates the file in use and prints the settings that result. An option
on the command line wins over the file.

The first file found is used, from these folders:

1. the current folder
2. the root of the git repository
3. `sbom-tools` in the user's config folder: `~/.config` on Linux (or
   `$XDG_CONFIG_HOME`), `~/Library/Application Support` on macOS, `%APPDATA%` on
   Windows
4. the home folder
5. `~/.config/sbom-tools`, on every platform

It is called `.sbom-tools.yaml`, `.sbom-tools.yml`, `sbom-tools.yaml`,
`sbom-tools.yml` or `.sbom-toolsrc`. A command that uses a file names it in its
log, and `sbom-tools config path` lists the folders and names the file in use.
`--config <path>` reads that file and searches nowhere, and `--no-config` reads
none.

`output.format` is the default format of `diff`, `view`, `validate`, `quality`,
`query`, `diff-multi`, `timeline`, `matrix` and `watch`. A command that does not
have it uses its own default, and `tui` is a report where there is no terminal.

### Ecosystem rules

Ecosystem rules decide when two spellings are one package name: `python_dateutil` and `python-dateutil` on PyPI, `k8s.io/klog` and `k8s.io/klog/v2` in Go. A pair of names that are equal under these rules is matched as one component. The rules are built in; a rules file changes them. Name the file with one of (first one wins):

1. `--ecosystem-rules <path>` (`diff`)
2. the `SBOM_TOOLS_ECOSYSTEM_RULES` environment variable (`diff`)
3. `ecosystem_rules.config_file` in the config file (`diff`, `diff-multi`, `timeline`, `matrix`)

No other location is searched. Each setting in the file replaces the built-in value of that setting, and everything the file leaves out keeps it. The file sets name normalisation only; an unknown key, or a section the format does not have, is an error. [`examples/ecosystem-rules.yaml`](examples/ecosystem-rules.yaml) spells out the built-in rules.

The rules also put the namespace of a package in one place before two names are compared, since producers do not agree on where it goes. A Maven artifact is `commons-lang3` in the group `org.apache.commons` in one SBOM and `org.apache.commons:commons-lang3` in another; a Go module is `github.com/gin-gonic/gin`, or `gin` in the group `github.com/gin-gonic`. These are one package, paired as one and not reported as a rename. A Go component that has no PURL may also give its module path without the host (`gin-gonic/gin`); set `shortened_path: false` under `golang` to switch that off.

`--no-ecosystem-rules` (or `ecosystem_rules.disabled: true`) switches the step off: names are then compared as written, by the fuzzy matcher alone.

To declare that two differently named packages are the same one, use [matching rules](#matching-rules) instead.

### Matching rules

A matching rules file says which packages are one component under different names, and which components to leave out of a comparison. `diff`, `diff-multi`, `timeline` and `matrix` read the file that `--matching-rules <path>` names, or `rules.rules_file` in the config file:

```yaml
equivalences:
  - name: "Log4j family"
    canonical: "pkg:maven/org.apache.logging.log4j/log4j-core"
    aliases:
      - "pkg:maven/org.apache.logging.log4j/log4j-api"
      - pattern: "pkg:maven/org.apache.logging.log4j/log4j-slf4j*"
exclusions:
  - "pkg:maven/junit/junit"
  - ecosystem: npm
    name: eslint
    reason: "Not shipped"
```

An alias and an exclusion are each a PURL or a set of conditions. A PURL without a version, as above, names the package in every version; with a version (`pkg:maven/junit/junit@4.13.2`) it names that version only. The conditions are:

| Key | Holds for |
|-----|-----------|
| `pattern` | A PURL that the pattern matches as a whole, version included; `*` stands for any text and `?` for one character |
| `regex` | A PURL in which the regular expression is found |
| `ecosystem` | A package of this ecosystem, by the names `--ecosystem` takes |
| `name` | A name (for an alias, a PURL) that contains this text, in any case |

An exclusion applies when all of its conditions hold, an alias when one of them does. `reason` is a note on an exclusion. `version_sensitive: true` on an equivalence pairs its packages only when their versions are equal. The first rule that matches a component applies, exclusions before equivalences. A rule without a condition matches nothing.

A file with an unknown key, or with a pattern that cannot be read, stops the run with exit `3`, and the error names the file and the key or the pattern.

### Matching presets

| Preset | Description |
|--------|-------------|
| `strict` | Default. Pairs names that differ only in spelling details (separators, case, one character of a long name) and keeps similar names of different packages apart |
| `balanced` | Pairs looser renames, and with them some different packages with similar names, such as `request` and `requests` |
| `permissive` | Aggressive fuzzy matching for noisy SBOMs; expect false pairings |

### Where vulnerability data comes from

`--enrich-vulns`, `--kev`, `--epss` and `--huggingface` ask the public servers of OSV, CISA, FIRST and the HuggingFace Hub. The `enrichment` block of the config file can name others, such as a mirror, and the folder their answers are cached in:

```yaml
enrichment:
  api_base: https://osv.example.com   # also: kev_url, epss_url, huggingface_url
  cache_dir: /var/cache/sbom-tools
```

Whoever writes these settings decides what `--fail-on-vuln` and `--fail-on-kev` see, so they are read only from a file you chose: one named with `--config`, or one in your home or user config folder. A file found in the working directory or the repository can be part of the change a gate is there to judge. A run that would use one of these settings from it stops with exit code `3`.

Such a file can still set everything else, `filtering.min_severity`, VEX documents and rule severities included. For a gate on changes from people you do not trust, name a file they cannot change with `--config`, or use `--no-config`. Do so too where the home folder is the checkout itself, as in some CI jobs: a config file in it counts as yours.

A run that asks another server than the public one says so on stderr, with `--quiet` too. Messages show its address without the user name, the password and the query.

### Remediation deadlines (SLA)

Every report that lists vulnerabilities dates a remediation deadline for each one (`sla_status` and `sla_category` in `diff -o json`, the SLA column of the Markdown, HTML and CSV reports and of the TUI, the `[SLA: …]` note in SARIF, and the SLA column of `view -o html`):

1. A vulnerability in CISA's Known Exploited Vulnerabilities catalog is due on the date the catalog sets.
2. Any other is due a number of days after it was published, by severity: critical 1, high 7, medium 30, low 90.
3. A vulnerability with another severity (`info`, `none`, unknown) or without a publication date has no deadline; the report shows its age.

Three days or fewer left is "due soon". The days are a config key, and every report follows it; a severity the block leaves out keeps its default:

```yaml
output:
  sla_days:
    critical: 15
    high: 30
    medium: 90
    low: 180
```

## Project Structure

```
src/
├── main.rs      Binary entry point: runs the command line and exits with its code
├── command_line.rs  The binary's arguments: subcommands and the argument groups they share (dispatch.rs runs the command)
├── cli/          Command handlers (diff, view, validate, quality, query, fleet, vex, watch, ...)
├── config/       YAML/JSON config with presets, validation, schema generation
├── model/        Canonical SBOM representation (NormalizedSbom, Component, CanonicalId, CDXA attestations)
├── parsers/      Format detection + parsing (stdin via '-', 512 MB input cap, PURL-fallback ref resolution)
├── matching/     Multi-tier fuzzy matching (PURL, alias, ecosystem, adaptive, LSH)
├── diff/         Semantic diffing engine with graph support + incremental section-selective diff
├── enrichment/   OSV/KEV vulnerability data + EOL detection + VEX (feature-gated)
├── quality/      8-category scoring engine + CBOM crypto scoring profile + 16 compliance standards (NTIA/CISA 2026/FDA/CRA Phase 1+2/SSDF/EO 14028/CNSA 2.0/NIST PQC/BSI TR-03183-2/OSS-steward/EUCC/EU AI Act/BSI SBOM-for-AI/PCI DSS 6.3.2/CISA FSCT)
├── pipeline/     parse → enrich → diff → report orchestration + shared enrichment pipeline
├── reports/      11 selectable output formats (json, ndjson, sarif, oscal-json, sbomqs-json, markdown, html, csv, summary, table, side-by-side) + streaming reporter
├── verification/ File hash verification + component hash auditing
├── license/      License policy engine (allow/deny/review) + propagation analysis
├── serialization/ Raw JSON enrichment, tailoring (filter), merging with dedup
├── watch/        Continuous monitoring (file watcher, vulnerability alerts)
└── tui/          Ratatui-based interactive UI (diff, view, multi-diff, timeline, matrix modes)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for detailed module responsibilities and data flow.

## Testing

```sh
# Run all tests
cargo test

# Run benchmarks
cargo bench
```

## Documentation

- [Architecture overview](docs/ARCHITECTURE.md)
- [Pipeline diagrams](docs/pipeline-diagrams.md)
- [Standards versions](docs/STANDARDS_VERSIONS.md) — the exact edition,
  publication date, and citation behind each of the 16 compliance
  standards, plus the sbomqs interoperability notes
- [CRA compliance reverse-mapping](docs/CRA_COMPLIANCE.md) — every
  CRA / BSI / prEN check sbom-tools surfaces, mapped to its
  regulation, harmonised standard, sidecar field, and canonical URL
- [Compliance output](docs/compliance-output.md) — the `validate -o json`
  envelope, SARIF and OSCAL fields, and the `sbom-tools rules` catalogue
- [TUI keyboard shortcuts](docs/TUI_SHORTCUTS.md) — every binding in the
  diff, multi-comparison, and view TUIs, with the guards that make a key
  mean different things on different tabs. `?` in the app shows the same
  keys, filtered to the current context
- [Changelog](CHANGELOG.md) — user-visible changes per release, with
  breaking changes called out first
- [Inspect an upgrade](docs/upgrade-inspection.md) — review an integration offline
- [Migrating to 0.5](docs/MIGRATING-0.5.md) — every breaking change in
  v0.5.0, who it affects and what to do
- [Migrating to 0.4](docs/MIGRATING-0.4.md) — the same for v0.4.0
- [GitHub code scanning](docs/github-code-scanning.md) — uploading SARIF
  from a workflow, categories, limits and troubleshooting
- [Releases](https://github.com/sbom-tool/sbom-tools/releases)

## Contributing

Contributions are welcome! Please open an issue to discuss your idea before submitting a pull request. Make sure `cargo test` passes and follow the existing code style.

## License

[MIT](LICENSE)
