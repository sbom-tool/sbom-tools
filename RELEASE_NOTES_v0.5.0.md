# sbom-tools v0.5.0

## Highlights

The **trustworthy-gate release.** v0.4.0 asked whether a compliance verdict can be gated on; this release asks the same of the rest of the tool. Reviews after v0.4.0 ran every command on crafted SBOMs, and with its data sources out of reach. They found gates that passed without checking, diffs that missed changes, and cryptography judged by its label. A vulnerable package could be added without `--fail-on-vuln` noticing. `--fail-on-kev` missed exploited vulnerabilities filed under a GHSA id. A look-alike package was a new version of the original. `ML-KEM-2048`, which does not exist, was an approved algorithm.

All of those are fixed, and a gate that cannot get the data it was told to use now exits `3` instead of `0`.

Alongside the fixes: **renames are reported as renames**, and `diff -o json` has **one layout** for every input; **certificates, keys and the TLS 1.3 key exchange** in a CBOM are judged, and `diff` lists the **cryptographic downgrades** between two CBOMs, with a gate of its own; **AI-BOMs** have an inventory in every report of `view`, filters in `query` and SARIF rules in `diff`; the **TUI** is readable at 80×24, with triage filters that work; and large SBOMs take **less time and memory**. The release also fixes a way to make a vulnerability gate pass from inside a repository, and completes the security fix of v0.4.0.

> **Please read [Upgrade notes](#upgrade-notes) below** — this release changes what counts as introduced, the default matching preset, exit codes of runs that had no data, which config files may name a server or the cache folder, what `view --severity` lets pass, CBOM verdicts in both directions, the `diff -o json` shape, and the Rust API, and it removes what v0.4.0 deprecated.

## What's New

### Diff and vulnerabilities

- **Renames are reported as renames.** The entry carries `renamed_from`, the summary counts it, and every report and the TUI show it. (#514, #515, #521)
- **`diff --warn-lookalikes`** warns when a package the new SBOM brings in has a name one edit away from one the old SBOM had, such as `crossenv` beside `cross-env`. (#515)
- **Vulnerability aliases.** Records carry their other ids, such as the CVE of a GHSA advisory, and KEV, EPSS, VEX and `query` use them. (#514)
- **Graph changes in every report.** `--graph-diff` reaches JSON, NDJSON, SARIF, CSV, HTML and the table; only Markdown and the TUI showed it. (#520, #521)
- **A KEV gate in every comparison:** `--fail-on-kev` in `diff-multi`, `timeline` and `matrix`. (#536)
- **`output.sla_days`** sets the days a remediation deadline allows, for every report and the TUI. (#520)

### CLI

- **`-o` is the format and `-O` the file, in every command,** and the help lists only the formats a command has. The old spellings still work in this release. (#545)
- **A failed gate says why,** in one line on stderr, with `--quiet` too: `Vulnerability gate: 1 vulnerability introduced: CVE-2021-44228 in log4j-core 2.14.1`. (#541)
- **`query` over many SBOMs** goes on when one cannot be read, tells files of the same name apart, and holds one SBOM in memory at a time. (#541)
- **`watch` finds `sbom.json`, `bom.xml` and similar names,** and stops when you press Ctrl-C. (#541)

### Cryptography (CBOM)

- **Certificates, keys and TLS 1.3.** `cnsa2` and `pqc` judge the key a certificate certifies and key material, and warn on a TLS 1.3 protocol that does not say how it establishes keys. (#532)
- **More of what CBOMs contain:** the post-quantum algorithms outside the NIST standards (HQC, FrodoKEM, `sntrup761`, X-Wing, …), the SP 800-90A DRBGs, WireGuard, and protocols that state their algorithms through `dependencies`. Every name pattern of the CycloneDX 1.7 registry and every parameter set of FIPS 203, 204 and 205 now has a tested verdict. (#539, #540)
- **Cryptographic downgrades.** `diff` lists what the new CBOM does worse than the old one: post-quantum protection removed, an algorithm or TLS version weakened, a vulnerable algorithm introduced. `--fail-on-crypto-regression` exits `8` on any. (#539)
- **Findings name the library to replace,** when the CBOM states it. (#539)
- **CNSA 2.0 fails hybrid TLS groups,** after NIAP TD1069. (#487, #489)
- **`quality` scores a CBOM with the `cbom` profile,** and counts the verdicts of `validate --standard pqc`. (#534)

### AI-BOM

- **An AI/ML inventory** in every report of `view`, and `query` filters by component type, architecture, task and dataset sensitivity. (#537)
- **ML regressions** in every report of `diff`, with four SARIF rules (`SBOM-AI-DIFF-001` to `-004`). (#535, #537)
- **Models and datasets are compared as what they are:** a HuggingFace model by its organization too, and never with a dataset of the same name. The similarity score counts what changed in them. (#538)
- **EU AI Act and BSI SBOM-for-AI** look at each model, and `ai-readiness` takes its verdict from the EU AI Act. (#535)

### Standards

- **BSI TR-03183-2** reads the hash of the deployable component where §8.2 puts it, in CycloneDX and SPDX 3. (#490, #493)
- **Only dependency relationships count as a dependency graph,** and SPDX 3.0.1 relationship names are read as the dependencies they state. (#498, #499)

### TUI

- **Readable at 80×24,** with two more rows of content on every screen. (#530)
- **Triage filters:** quick filters (`Q`) and end-of-life filters for components, known-exploited (`K`) and actionable (`a`) for vulnerabilities. (#528)
- **Details scroll, the mouse works in more tabs,** and diffs of CBOMs and AI-BOMs show their downgrades and regressions. (#531)

### Library and performance

- **Large SBOMs.** Two SBOMs of 64,000 components with nothing in common: 32 s → 2.7 s. Reading 100,000 CycloneDX components: 1,105 MB → 805 MB. (#518, #523)
- **Enrichment progress and diff diagnostics as data,** and a library build without `clap`. (#518)
- **Rust 1.95** is the minimum, with a rolling policy of about six months. `cargo binstall` works again, and the crate is less than half its size. (#504, #506, #507)

## Bug Fixes

- **Security: a config file in the repository could make a vulnerability gate pass.** A pull request could add a vulnerable package together with a `.sbom-tools.yaml` that names a server which finds nothing, or a prepared cache. The settings that name servers and the cache folder are now read only from a file named with `--config`, or from one in your home or user config folder. (#548)
- **Security: SBOM text could still run CI commands** through the log, the `verify` commands, `watch` alerts and usage errors, and in the older form `##[error]` through most outputs (completes the fix of GHSA-wmcq-2c3v-6pc3, #536). Control characters reached the terminal from two tabs of the TUI (#525), and SBOM text could leave its cell in the CSV and Markdown reports of `view` (#516). RUSTSEC-2026-0649 and -0650 (`serde_json`), RUSTSEC-2026-0538 (`quinn-udp`), RUSTSEC-2026-0486 (`rustix`), RUSTSEC-2026-0592 (`url`) and GHSA-qwgh-2vcv-g2f7 (`block-buffer`) are cleared, and `chrono`, unmaintained (RUSTSEC-2026-0543), is replaced by `jiff`. (#474, #482, #483, #493, #500)
- **A vulnerable package could be added unnoticed** when another component already carried the same CVE. Vulnerabilities are now compared component by component. (#514)
- **Gates passed without data.** With OSV out of reach, `--fail-on-kev` and `--fail-on-vex-gap` passed, and `vex` and `query` answered without having looked anything up. `enrich` and `cache warm` reported success after fetching nothing, and `verify model-weights` after comparing nothing. All exit `3` now. (#514, #536)
- **A VEX document that could not be read was only a warning,** and the report read as if it had been applied. The run stops with exit `3`. (#548)
- **Gates passed by the wrong rule.** A `--severity` filter hid malicious and unrated packages, `license-check --strict` passed undeclared licenses, `view --validate-ntia` never failed, `quality --min-score nan` passed everything, `--fail-on-ml-regression` passed over metrics it did not know, and `watch --exit-on-change` took an unreadable file for the change. (#514, #515, #520, #535, #536)
- **Typos were taken for answers.** `tailor` wrote an empty SBOM for a component type that does not exist, `vex apply -o sarif` printed JSON, and a matching rule with a `scope` or a mistyped key was applied without it: a rule for npm's dev packages took every npm package out of the comparison. All are errors now. (#545)
- **Names that sound alike or differ in one letter were one package:** `glob` and `gulp`, `request` and `requests`. (#514, #520)
- **Two SBOMs that differed only in a descriptive field were identical,** and so were two SPDX documents that differed in a license stated by a relationship. Every field is compared now, those of model cards, datasets and crypto records included. (#515, #518, #520)
- **Options that did nothing:** ecosystem rules files, `--no-ecosystem-rules`, matching rules without a version, `matching.threshold` outside `diff`, and the `enrichment:` block of the config file as soon as a flag was passed. (#514, #515)
- **Output that changed by itself.** `diff -o json` had another layout from 10 MB or from standard input, and graph diffs, the VEX table and `query` changed their order from run to run. (#515, #516, #536)
- **CNSA 2.0 and PQC approved what they should not:** HashML-DSA, multi-tree HSS and XMSS^MT, round-3 Kyber and Dilithium, parameter sets that do not exist, and assets whose fields contradict each other. The declared security level no longer decides a verdict. (#529)
- **CNSA 2.0 and PQC failed what they should not:** names of the CycloneDX registry read as a one-bit RSA key or as another algorithm, spaced hybrids, and ECB, which warns until SP 800-131A Rev. 3 is final. (#529, #539, #540, #543)
- **Enrichment and offline mode.** `watch` and `vex` left sources out, an offline run did not find what `cache warm --all-sources` had fetched, and `--offline` did not stop the webhook of `watch`. (#518, #536)
- **Command line.** `--quiet` did not silence seven commands, `quality` wrote color codes into files, an `output.format` in the config file ended commands that do not have the format, and errors did not name the file they were about. (#541)
- **Parsers.** SPDX RDF/XML was read incompletely without an error, and CycloneDX supplier contacts, vulnerability dates and concluded licenses were lost. (#514, #515, #517)
- **Crashes** on names, licenses and hash values that are not ASCII, in `diff` and in the TUI. (#517, #523, #525)
- **The TUI** copied, clicked and searched the wrong row in several tabs. (#518, #524, #527, #528)

## Upgrade notes

These behaviors changed in this release. `CHANGELOG.md` carries the full list, and [`docs/MIGRATING-0.5.md`](https://github.com/sbom-tool/sbom-tools/blob/v0.5.0/docs/MIGRATING-0.5.md) says what to do about each.

- **"Introduced" means new to a component,** so the vulnerability gates can trip where they did not. In `diff -o json`, `new_to_sbom: true` selects the entries v0.4.0 listed.
- **Runs without data exit `3`.** Give the job network access, or run `cache warm` first and pass `--offline`. Most caches have new places: warm and copy them again for a host that works offline.
- **A config file found in the repository names no data source.** If it sets a server or the cache folder, a run that looks data up exits `3`. Name the file with `--config`, or move the settings to your own config file.
- **`--vex` with a file that cannot be read exits `3`,** in every command but `watch`.
- **`strict` is the default matching preset.** A diff can report more added and removed components. Pass `--fuzzy-preset balanced` for the old threshold.
- **More components are modified,** because every field is compared. Check your use of `--fail-on-change`.
- **`--severity` keeps unrated vulnerabilities,** and known-malicious packages are critical. **`view --severity X --fail-on-vuln` is looser:** it judges what is at or above X, as `diff` does, so a run that failed can pass.
- **`--fail-on-ml-regression` judges more metrics,** `mae` and `wer` for example, and values with a unit, so it can exit `7` where it exited `0`.
- **`license-check --strict` exits `5`** for undeclared licenses, and **`view --validate-ntia` exits `1`** when the SBOM fails.
- **CBOM verdicts move both ways,** with 12 new rules, Warnings but for one. Run the release on your CBOMs, with the same `--as-of`, before you upgrade a gate, and revisit a `quality --min-score`.
- **`diff -o json`** has one layout, and a CRA summary instead of every finding; `--cra-violations` brings the lists back. `--streaming` is gone.
- **`view`:** `vex_status` is an object in JSON, and the HTML report counts deadlines like the diff reports.
- **Removed, as announced:** `validate --json-schema v1`, and the SARIF properties `standardIds` and `standardHelpUris` (read `standardRefs`).
- **SPDX RDF/XML exits `3`.** Convert the document to SPDX JSON first.
- **`watch` reads more file names,** so a change to one of them can end `--exit-on-change`. **`query --limit 0`** exits `0` when components match.
- **Lines on stderr changed.** Scripts should read the report and the exit code.
- **Names, formats and rules files are checked.** A component type, a relationship or a `vex` format that does not exist exits `3`, and so does a rules file with an unknown key, a `scope` or sections that never applied.
- **`validate --summary`** with several standards is an object: read `.results[]` instead of `.[]`.
- **Offline mode refuses** `watch --webhook`, `watch --cra-standards` and `cra-standards-watch --check-online`.
- **Deprecated, removed in the next release:** `config-schema -o FILE`, `cra-docs -o DIR` and `verify receipt-generate --output FILE` (use `-O`), `--detect-typosquats`, the config keys `tui:`, `enrichment.provider`, `enrichment.max_concurrent`, `ecosystem_rules.detect_typosquats` and `output.streaming`, and the library's `StreamingParser`.
- **Library:** dates are `jiff` types, `Component::crypto_properties` and `ml_model` are boxed, several types gain fields and variants, and the exports of `sbom_tools::ffi` are `unsafe fn`. The ABI version is unchanged. The Swift package needs macOS 13.
- **GitHub Action:** `sbom-tools-action@v2` stays on sbom-tools 0.4.x.

## Acknowledgments

Thanks to **@vmihalis** (Michalis Vasileiadis) for reporting that hybrid TLS groups are not CNSA 2.0 compliant and for the fix (#486, #487), to **@cycluser** for reporting that the BSI check read the wrong hash (#478), and to **@MChorfa** for the work on the build and release workflows (#475, #477).

---

Install: `cargo install sbom-tools`
Homebrew: `brew install sbom-tool/tap/sbom-tools`
Crate: https://crates.io/crates/sbom-tools
Full changelog: https://github.com/sbom-tool/sbom-tools/compare/v0.4.0...v0.5.0
