# Changelog

Release notes for every version, in the same form as the
[GitHub Releases page](https://github.com/sbom-tool/sbom-tools/releases):
**Highlights**, **What's New**, **Bug Fixes**, and **Upgrade notes**. The full
notes for each published version are on its GitHub release. The upcoming
release's notes are drafted in `RELEASE_NOTES_<tag>.md`, which the release
workflow publishes verbatim from the tagged commit.

sbom-tools is pre-1.0 (`0.x`), so breaking changes are permitted in a minor
release — but they are never implied by the version number alone. Every one of
them is listed under **Upgrade notes** for its release.

---

## v0.5.0 — 2026-12-22

Full notes: [`RELEASE_NOTES_v0.5.0.md`](RELEASE_NOTES_v0.5.0.md)
· [GitHub release](https://github.com/sbom-tool/sbom-tools/releases/tag/v0.5.0)
· every breaking change, with what to do: [`docs/MIGRATING-0.5.md`](docs/MIGRATING-0.5.md)

### Highlights

The **trustworthy-gate release.** v0.4.0 made a compliance verdict something to gate on. This release does the same for the rest of the tool. Reviews after v0.4.0 ran every command on crafted SBOMs, and with its data sources out of reach, and found:
- **Gates that passed without checking.** A vulnerable package could be added without `--fail-on-vuln` noticing, `--fail-on-kev` missed exploited vulnerabilities filed under a GHSA id, and `enrich` and `cache warm` reported success after fetching nothing.
- **Diffs that missed changes.** Two SBOMs that differed in a supplier's URL, a scope or a model card were "identical", and a look-alike package was a new version of the original.
- **Cryptography judged by its label.** A parameter set that does not exist was approved, an RSA key in a certificate signed with ML-DSA went unnoticed, and the declared security level decided verdicts.
- **Typos taken for answers.** `tailor` wrote an empty SBOM for a component type that does not exist, `vex apply -o sarif` printed JSON, and a matching rule was applied without its mistyped key.

This release fixes all of them.

What changes for you:
- **Gates that fail when they should.** A gate that cannot get its data exits `3` instead of `0`, a failed gate says why, and a vulnerability counts as introduced when it is new to a component, not only when it is new to the SBOM.
- **A diff that says what changed.** Renames are reported as renames, `strict` matching is the default, `diff -o json` has one layout for every input, and every format lists the graph changes of `--graph-diff`.
- **One meaning for each option.** `-o` is the format and `-O` the file in every command, the help lists the formats a command really has, and a name that does not exist is an error.
- **Cryptography judged by what it is.** Certificates, keys, the TLS 1.3 key exchange, DRBGs, WireGuard and the post-quantum algorithms outside the NIST standards are judged, and `diff` lists the cryptographic downgrades between two CBOMs, with a gate of its own (`--fail-on-crypto-regression`, exit `8`).
- **AI-BOMs in more commands.** `query` filters by model and dataset, every report of `view` has the AI/ML inventory, and ML regressions have SARIF rules.
- **A TUI you can triage in,** readable at 80×24, with working filters, details that scroll and the mouse in more tabs.
- **Less time and memory.** Two unrelated SBOMs of 64,000 components are compared in 2.7 seconds instead of 32, and a CycloneDX document of 100,000 components needs 805 MB instead of 1,105.
- **Security fixes.** A config file in the repository can no longer choose the server or the cache a vulnerability gate relies on, and SBOM text can no longer run CI commands through output that v0.4.0 had not cleaned (completes the fix of GHSA-wmcq-2c3v-6pc3).

> **Please read [Upgrade notes](#upgrade-notes) below, and the [migration guide](docs/MIGRATING-0.5.md).** Vulnerability gates can trip where they did not, runs without data exit `3`, a config file in the repository names no data source, `view --severity` loosens its vulnerability gate, `strict` matching reports more added and removed components, CBOM verdicts move in both directions, `diff -o json` changes shape, `validate --json-schema v1` and two SARIF properties are removed, SPDX RDF/XML is refused, names and formats that do not exist are errors, and the Rust API moves from `chrono` to `jiff`.

### Security

- **A config file in the repository could make a vulnerability gate pass.** The servers that are asked for vulnerability data (`enrichment.api_base`, `kev_url`, `epss_url`, `huggingface_url`) and the folder of their answers (`cache_dir`) were read from any config file, one that came with the repository included. A pull request could add a vulnerable package together with a `.sbom-tools.yaml` that names a server which finds nothing, or a prepared cache, and `--fail-on-vuln` and `--fail-on-kev` passed. The false answers also stayed in the user's cache, for later runs elsewhere. v0.4.0 is affected when the file switches the lookups on; with a flag such as `--enrich-vulns`, it ignored the file's block. The settings are now read only from a file named with `--config`, or from one in your home or user config folder, and a run that asks another server than the public one says so on stderr. (#548)
- **SBOM text could still run CI commands** (completes the fix of GHSA-wmcq-2c3v-6pc3). v0.4.0 cleaned the reports. Text from the SBOM still went out as it was:
  - in the log on stderr, in `verify audit-hashes` and `verify model-weights`, in the alerts of `watch`, and in some notices, gate messages and usage errors, where a crafted name could start a line with `::error` or carry a terminal escape;
  - in most outputs, JSON included, when it held the older form of a GitHub command, `##[error]`, which needs no line of its own.

  All of these are clean now. On standard output, the JSON formats spell the bracket of such a command `\u005b`, the same document to a JSON reader. (#536)
- **Control characters reached the terminal** from the Source and Dependencies tabs of the TUI. They are dropped. (#525)
- **SBOM text could leave its cell** in the CSV and Markdown reports of `view`, so a crafted SBOM could add a spreadsheet formula, HTML or links. The TUI's compliance CSV export did not guard formulas either. (#516)
- **Dependency advisories:** `serde_json` (RUSTSEC-2026-0649, -0650, #493), `quinn-udp` (RUSTSEC-2026-0538) and `rustix` (RUSTSEC-2026-0486, #474), `url` (RUSTSEC-2026-0592, #482), `block-buffer` (GHSA-qwgh-2vcv-g2f7, #500), and rustls 0.21 in the Dagger CI tooling (#488). `chrono`, which is unmaintained (RUSTSEC-2026-0543), is replaced by `jiff` (#483).

### What's New

#### Diff and vulnerabilities

- **Renames are reported as renames.** When the diff pairs two components whose names differ, the entry carries `renamed_from`, the summary counts it (`summary.components.renamed`), and every report and the TUI show it. A rename stays part of the modified count. (#514, #515, #521)
- **`diff --warn-lookalikes`** warns on stderr when a package the new SBOM brings in has a name one edit away from one the old SBOM had: `crossenv` beside `cross-env`. It changes neither the report nor the exit code. (#515)
- **Vulnerability aliases.** A record carries the other ids it is known by (`aliases`), from OSV, CycloneDX `references` and SPDX 3 external identifiers. (#514)
- **Graph changes in every report.** `diff --graph-diff` lists them in JSON (`reports.graph_changes`), NDJSON, SARIF (`SBOM-TOOLS-009`), CSV, HTML and the table. Only Markdown and the TUI showed them before. (#520, #521)
- **A KEV gate in every comparison.** `diff-multi`, `timeline` and `matrix` take `--fail-on-kev` and `behavior.fail_on_kev`, which they used to ignore. (#536)
- **`output.sla_days`** in the config file sets the days a remediation deadline allows, per severity, for every report and the TUI. (#520)

#### CLI

- **`-o` is the format and `-O` the file, in every command.** `-o` was a file in `config-schema` and a folder in `cra-docs`, and `verify`, `license-check`, `vex export` and `cra-standards-watch` took the format with `-f`. The old spellings still work in this release. Help and shell completions list only the formats a command has; `validate --help` listed 13, of which it accepts five. (#545)
- **A failed gate says why,** in one line on stderr, whatever the report format and with `--quiet` too: `Vulnerability gate: 1 vulnerability introduced: CVE-2021-44228 in log4j-core 2.14.1`. A vulnerability gate also says when no vulnerability was looked up. (#536, #541)
- **JSON reports name the version that wrote them** (`tool`), since their layout follows it. `query`, `diff-multi`, `timeline`, `matrix`, `vex status`, `license-check`, `verify` and `validate --summary` did not. (#545)
- **`vex apply` and `vex filter` print a table** with `-o table`. (#545)
- **`watch` finds SBOMs by more names:** `sbom.json`, `bom.json`, `bom.xml`, `app.spdx3.json` and the like. (#541)
- **The config file in use** is named in the log, and a global one in `~/.config/sbom-tools`, where `config init` says it goes, is found on macOS and Windows too. (#541)

#### Cryptography (CBOM)

- **Certificates, keys and TLS 1.3 are judged.** `cnsa2` and `pqc` follow a certificate to the key it certifies (`-CERT-002`), read key material by the algorithm and size it states (`-KEY-*`), and warn on a TLS 1.3 protocol that does not say how it establishes keys (`-PROTO-UNKNOWN`). Each new finding is a Warning. (#532)
- **Post-quantum algorithms outside the NIST standards** are read as what they are, alone and in hybrids: HQC, Classic McEliece, FrodoKEM, BIKE, NTRU, NTRU Prime and X-Wing. `pqc` warns (`SBOM-PQC-ALG-DRAFT`), and `cnsa2` fails them. (#539)
- **DRBGs and WireGuard.** The SP 800-90A DRBGs are judged by the primitive they run on, and a WireGuard protocol by the suite its specification fixes. (#539)
- **`diff` of two CBOMs lists the cryptographic downgrades:** post-quantum protection that is gone, a weaker algorithm or TLS version, and a broken or quantum-vulnerable algorithm of a new family. JSON has them as `crypto_regressions`, in `diff-multi`, `timeline` and `matrix` too. `diff --fail-on-crypto-regression` exits with the new code `8` when there is one. (#539)
- **A crypto finding names the library to replace,** when the CBOM states it: "…; implemented by openssl 3.2.1; used by payments-core 2.4.0". (#539)
- **`quality` scores a CBOM with the `cbom` profile** unless a profile is named, as `diff` already did. (#534)
- **Names and identifiers checked against their sources:** the 124 name patterns of the CycloneDX 1.7 cryptography registry, and every parameter set and identifier of FIPS 203, 204, 205 and SP 800-208, each with a tested verdict. (#540)

#### AI-BOM

- **`query` filters** by `--component-type`, `--architecture`, `--ml-task` and `--dataset-sensitivity`, and lists the four values for each match. (#537)
- **An AI/ML inventory in every report of `view`:** models, datasets and the AI-readiness score. (#537)
- **ML regressions in every report of `diff`,** and four SARIF rules: a metric that regressed (`SBOM-AI-DIFF-001`), a training dataset that is gone (`-002`), a dataset that became sensitive (`-003`) and a changed architecture or quantization (`-004`). (#535, #537)
- **Models and datasets are compared as what they are.** A HuggingFace model that has its organization in the name in one SBOM and in the package URL in the other is one component, and a model is not paired with a dataset or a cryptographic asset of the same name. (#538)
- **The similarity score of a diff** counts a removed training dataset, sensitive data, another quantization and a weakened algorithm. SBOMs without models, datasets or crypto assets keep their score. (#538)
- **`timeline` reads the CRA sidecar beside each SBOM,** and marks a standard that does not apply (`applicable: false`), where it used to look compliant. (#537)

#### Standards

- **CNSA 2.0 and hybrid TLS groups.** NIAP TD1069 lists `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` and `X25519MLKEM768` as not CNSA compliant in TLS, so a TLS or DTLS protocol that offers an ML-KEM hybrid fails `SBOM-CNSA2-PROTO-002`. `MLKEM1024` alone and the IKEv2 hybrids of RFC 9370 pass. (#487, #489)
- **BSI TR-03183-2: the hash of the deployable component** is read where §8.2 puts it: on the `distribution` reference in CycloneDX, and on the `hasDistributionArtifact` file in SPDX 3. A SHA-512 on the component alone is a Warning (`SBOM-BSI-TR-03183-2-5-4-LOCATION`). (#490, #493)
- **Only dependency relationships count as a dependency graph.** An SBOM with nothing but `describes` or `generates` no longer passes the dependency rules, and SPDX 3.0.1 names such as `hasDynamicLink` and `usesTool` are read as the dependencies they state. (#498, #499)
- **EU AI Act and BSI SBOM-for-AI.** Energy use is checked for each model, an untyped model under a high-risk sidecar is an Error, and the exploitability check reads the SBOM's vulnerabilities and advisories. (#535)

#### TUI

- **Readable at 80×24.** Every screen has two more rows for its content, and CVE ids, category scores and algorithms are no longer cut off. (#530)
- **Triage filters.** In the diff, the quick filters (`Q`) and the end-of-life filters of the Components tab work, the Vulnerabilities tab filters by KEV (`K`) and by what is still actionable (`a`), `o` opens the CVE, and `Esc` clears. (#528)
- **Details scroll, and the mouse works in more tabs.** `J` and `K` scroll the details of a component, the wheel scrolls what is under the pointer, and a click selects a row in the CBOM and AI-BOM tabs too. (#531)
- **CBOMs and AI-BOMs.** Their diffs list crypto downgrades and ML regressions among the risks, `e` on the PQC Compliance tab exports both standards, and the Models, Datasets and AI Readiness tabs show suppliers, licenses, hashes, vulnerabilities and which models miss a check. (#528, #531, #538)
- **Nothing is redrawn while the TUI is idle.** (#531)

#### Performance

- **Large SBOMs need less memory and are read faster.** For 100,000 components (about 100 MiB) and `view -o summary`: CycloneDX 1,105 MB → 805 MB and 0.83 s → 0.68 s; SPDX 2.3 810 MB → 665 MB and 0.71 s → 0.60 s. (#518)
- **A diff of two SBOMs with little in common** no longer takes time that grows with the square of their size. Two SBOMs of 64,000 components that share nothing: 32 s → 2.7 s, with the same report. (#523)
- **`query` over many SBOMs** holds one in memory at a time: 12 SBOMs of 28 MB together need 156 MB instead of 379. (#541)
- **Duplicates and format detection.** A component listed 16,000 times loads in 0.06 s instead of 30 s (#517), and the format of a 55 MB document is found in 59 ms instead of 135 (#523).

#### Library

- **Progress and diagnostics as data.** `pipeline::enrich_sbom_full_with` hands each progress line and warning to a listener, and `pipeline::compute_diff_with_diagnostics` returns the match explanations, the look-alike names and the threshold recommendation. (#518)
- **Fewer dependencies without default features.** `clap` and `tracing-subscriber` come with the `cli` feature, `unicode-width` with `tui`, and `schemars` with the new `schema` feature, which `cli` includes. (#506, #507, #518)
- **Installation.** `cargo binstall sbom-tools` finds the release archives, the archive on crates.io is less than half its size, and the Homebrew formula installs the shell completions and the man page. (#504, #506)
- **Rust 1.95** is the minimum version. The policy is now a rolling one: about six months behind the latest stable. (#507)

#### Internal

- **Tests and build.** 112 test binaries are now 17, a `justfile` mirrors the CI steps, two fuzz targets compare a reader with a string and CycloneDX JSON with XML, and the release workflow runs the new binary on its own SBOMs before it publishes. (#505, #506, #517)

### Bug Fixes

- **A vulnerable package could be added without `--fail-on-vuln` noticing.** Its CVE counted as persistent when another component already had it. Each vulnerability is now compared on the component the diff paired it with. (#514)
- **Gates and lookups passed without their data.** With OSV out of reach, `--fail-on-kev`, `--fail-on-vex-gap`, `vex status --actionable-only` and `query --affected-by` judged what they had. `enrich` and `cache warm` reported success after fetching nothing, and `verify model-weights` after comparing nothing. All exit `3` now. (#514, #536)
- **A VEX document that could not be read was only a warning.** `diff`, `view`, `query`, `quality`, `enrich`, `diff-multi`, `timeline` and `matrix` went on without the document of `--vex` or `enrichment.vex_paths`, and what they wrote read as if its statements had been applied. They exit `3` and write nothing, as `vex` did before. (#536, #548)
- **`--fail-on-kev` missed vulnerabilities filed under a GHSA id,** and so did EPSS, VEX and `query --affected-by`. They match the id or any alias. (#514)
- **A `--severity` filter hid vulnerabilities from `--fail-on-vuln`:** known-malicious packages (`MAL-` advisories, which are critical now) and those nobody rated. In `view`, the gate also failed on vulnerabilities below the severity, where `diff` passed. (#515, #520, #545)
- **Gates applied the wrong rule.** `license-check --strict` passed components with no license, `quality --min-score nan` passed every SBOM, `view --validate-ntia` never failed, `--fail-on-vex-gap` passed two identical SBOMs with a gap, and `watch --exit-on-change` took a file it could not read for the change. (#514, #520, #536)
- **`--fail-on-ml-regression` passed over metrics it did not know,** such as `mae`, `wer`, `mmlu` and `pass@1`, and over values with a unit. Now it also compares `0.935` with `80%` and `120ms` with `1.2s`, and names on stderr the values it cannot compare. Of a model that an SBOM lists twice, it saw one entry only. (#535, #538, #547)
- **A matching rule for some packages took out all of them.** A `scope` or a mistyped key was passed over, so a rule for the dev packages of npm took every npm package out of the comparison, and out of `--fail-on-vuln`. `diff-multi`, `timeline` and `matrix` also went on without a rules file that `diff` refused. (#545)
- **Rules files did less than they said.** `--ecosystem-rules` was never applied, `--no-ecosystem-rules` did nothing, a package URL without a version matched nothing, and a file that could not be loaded was ignored. (#514, #515)
- **Names and formats with a typo were accepted.** `tailor --include-types librarys` wrote an empty SBOM and exited `0`, `vex apply -o sarif` printed JSON, and `--graph-relations` did not match the names in its own help. (#545)
- **Names that sound alike, or differ in one letter, were one package:** `glob` and `gulp`, `request` and `requests`. (#514, #520)
- **Two SBOMs that differed only in a descriptive field were reported as identical:** a supplier's URL, the type, description or scope, a license stated by an SPDX relationship, and most fields of a model card, a dataset or a crypto record. (#515, #518, #520)
- **Hashes and VEX states in a diff.** Another hash algorithm was a mismatch, a changed SHA-256 beside an unchanged SHA-1 was not, and a vulnerability took its VEX state from another one on the same component. (#514, #515)
- **`diff-multi`, `timeline` and `matrix`** ignored `matching.threshold`. No diff command took graph options from the command line and the config file together. (#515, #518)
- **`diff -o json` changed its layout** from 10 MB on, and when an SBOM came from standard input. There is one layout. (#516)
- **Reports changed from run to run:** the rows and the total of `--graph-diff`, the VEX table of the Markdown report, and `query` for packages that share a name and a version. (#515, #516, #536)
- **Smaller report fixes:** a VEX status was a Rust debug string in `view -o json`, the deadlines of `view -o html` followed a table of their own, and quality recommendations named the wrong number of components. (#516)
- **`query`** ended without a result when one of several SBOMs could not be read, mixed up SBOMs with the same file name, took package names such as `@angular/core` for files, and missed `2.14` under `--version "<2.17.0"`. `--limit` changed its count and its exit code. (#536, #541)
- **`--ecosystem go`** meant something else in every command. All take `golang` and `go`, as a whole word. (#536)
- **An enrichment flag on the command line discarded the config file's `enrichment:` block.** A job that added `--refresh` stopped querying OSV, and `--fail-on-vuln` passed with no data. (#514)
- **`watch` and `vex` left sources out,** and `watch` raised no alert for a known CVE found on another component. (#514, #518)
- **Offline runs** did not find what `cache warm --all-sources` had fetched, and `--offline` did not stop `watch --webhook` and the standards probe. (#518, #536)
- **Config file.** `config init` wrote an example that did not load, the severity `info`, which no command takes, was accepted, and an `output.format` that a command does not have ended it. (#518, #521, #541)
- **Output in pipes and logs.** `--quiet` did not silence seven commands, color codes went into pipes and files, and an SBOM piped in on standard input opened a TUI that could not read a key. (#525, #526, #541)
- **`watch` went on after Ctrl-C** for up to five minutes, and counted one SBOM more than 30 times when a link led back to its folder. (#541)
- **Errors did not name the file they were about,** and `enrich`, `tailor` and `merge` refused an SBOM with a byte-order mark, which Windows PowerShell writes. (#541, #545)
- **Parsers.** SPDX RDF/XML was read incompletely without an error, and is refused by name now. CycloneDX supplier URLs and contacts were dropped, a concluded license was read as a declared one, and the declared completeness came from the first composition only. (#514, #515, #517)
- **An empty signature object counted as a signature.** `"signature": {}` raised the `quality` score of an unsigned SBOM, and the evidence of a CycloneDX attestation to `signature-present`. A signature needs a value, as it already did in the compliance checks. Those did not see one with several signers or a chain, and do now. (#548)
- **Messages showed the credentials in a server's address.** With `--verbose`, each retry printed the address with its user name, password and query, and so did the error for an address that is not valid. The warning about a KEV catalog that cannot be reached printed the query. All of them are left out. (#548)
- **AI-BOMs.** SPDX 3 models were not linked to their training datasets, a model card given as an external reference was not credited, dataset classifications and energy units were dropped or misread, and a metric that was added or removed went unlisted when another one changed. (#535)
- **CNSA 2.0 and PQC passed what they should not:** round-3 names (Kyber, Dilithium), parameter sets that do not exist (`ML-KEM-2048`), HashML-DSA-87 and multi-tree HSS and XMSS^MT under CNSA 2.0, and assets whose fields name different algorithms. Such an asset is judged as the most severe one, and the contradiction is reported (`-ALG-CONFLICT`). (#529)
- **CNSA 2.0 and PQC misread names and protocols.** `X25519 + ML-KEM-768` was X25519, `RSA-PKCS1-1.5-SHA256-2048` was a one-bit key, and a protocol that states its algorithms through `dependencies`, as cdxgen writes it, was "cannot be verified". `pqc` failed ECB on a draft; it is a Warning now. (#529, #539, #540, #543)
- **The declared quantum security level decided verdicts and quality counts.** The algorithm decides now, and a level that contradicts it is a Warning (`SBOM-CNSA2-ALG-007`, `SBOM-PQC-013`). (#529, #534)
- **Crashes** on names, licenses and hash values that are not ASCII, in `diff` and in the TUI, and on the first screen of `view` when a component states one license more than once. (#517, #523, #525)
- **TUI.** `y` copied another row than the one under the cursor, clicks and searches in the Source tab missed, and the global search of the diff hid what the filter of the Components tab hid. (#518, #524, #527)
- **Library and C ABI.** A diff of SBOMs built through the API missed every changed component, a document could be read differently through a reader than as a string, and `enrichment.offline` was not honored by `run_diff`, `run_view` and `run_vex`. (#517, #518)

### Upgrade notes

These behaviors changed in this release. The [migration guide](docs/MIGRATING-0.5.md) has every change, with what to do about it.

- **"Introduced" means new to a component,** so `vulnerabilities_introduced` can be higher, and `--fail-on-vuln`, `--fail-on-kev` and `--fail-on-vex-gap` can trip where they did not. `new_to_sbom: true` in `diff -o json` selects the entries v0.4.0 listed. A VEX state counts for its own vulnerability only. (#514)
- **Runs that exited `0` without checking anything** fail now. `enrich`, `cache warm`, `verify model-weights` and a `quality --min-score` outside 0 to 100 exit `3`, `view --validate-ntia` exits `1`, `license-check --strict` exits `5`, and `behavior.fail_on_kev` exits `6`, or `3` without the catalog, in `diff-multi`, `timeline` and `matrix`. (#514, #536)
- **A config file found in the repository names no data source.** If it sets `enrichment.api_base`, `kev_url`, `epss_url`, `huggingface_url` or `cache_dir`, a run that looks data up exits `3`. Name the file with `--config`, or move the settings to your own config file. `--vuln-cache-dir` and the environment variables for servers work as before. If you ran v0.4.0 in a repository you do not trust, run `sbom-tools cache clear` once. (#548)
- **`--vex` with a file that cannot be read exits `3`** in every command but `watch`, where it stays a warning. (#548)
- **`view --severity X --fail-on-vuln` is looser.** It judges what is at or above the severity, as `diff` does, so a run that failed can pass. `filtering.min_severity` in the config file counts too. To fail on every vulnerability, leave the severity out. (#545)
- **`--severity` keeps vulnerabilities with no rating,** and `MAL-` advisories are critical. (#515, #520)
- **`--fail-on-ml-regression` judges more,** so it can exit `7` where it exited `0`: more metrics, values with a unit, and both entries of a model that is listed twice. (#535, #538, #547)
- **`strict` is the default matching preset,** at a threshold of 0.95. Similar names of different packages are one removed and one added component. Pass `--fuzzy-preset balanced` for the old threshold. A config file from an older `config init` still says `balanced`. `security-focused` and the `security` and `ci-cd` config presets are strict too. (#514, #522)
- **More components are reported as modified,** because every field is compared. This shows most when two tools wrote the two SBOMs, and under `--fail-on-change`. (#515, #518, #520)
- **The similarity score of AI-BOMs and CBOMs** can be lower, because the changes of models, datasets and crypto assets count. (#538)
- **Names and formats that do not exist exit `3`:** component and crypto types in `tailor` and `query`, relationships in `--graph-relations`, and formats that `vex` does not have. `tailor --include-types ""`, from an unset variable for example, is an error too. (#545)
- **Rules files are checked as a whole.** A `--matching-rules` or `--ecosystem-rules` file exits `3` when it cannot be loaded, has an unknown key, a `scope` or a section that was never applied. `rules.dry_run`, `matching.threshold` and `ecosystem_rules.disabled` in the config file now hold in `diff-multi`, `timeline` and `matrix` too. (#514, #515, #545)
- **CBOM verdicts move both ways** under `cnsa2` and `pqc`. CNSA 2.0 fails hybrid TLS groups, ECB is a Warning, and there are new Warnings on certificates, keys and TLS 1.3. Run the release on your CBOMs before you upgrade a gate. (#487, #489, #529, #532, #539, #540, #543)
- **`quality` on a CBOM uses the `cbom` profile,** and its counts are verdicts: revisit a `--min-score`. The `ai-readiness` profile takes its compliance verdict from the EU AI Act, so `--fail-on-noncompliant` can exit `0` where it exited `1`. (#534, #535)
- **More SBOMs get findings** under BSI TR-03183-2 (the place of the SHA-512), the dependency rules (relationships that are no dependencies), CISA FSCT (an Info note on CycloneDX 1.6+ without a concluded license) and the rules that read the declared completeness of a CycloneDX document. (#490, #493, #499, #517)
- **`diff -o json`** has one layout, and a CRA summary where every finding used to be; `--cra-violations` brings the list back. `--streaming` and `--streaming-threshold` are usage errors. `diff -o csv` has a sixth component column, `Renamed From`. (#514, #516)
- **`validate --summary` with several standards is an object,** not a list: read `.results[]` where a script reads `.[]`. (#545)
- **Removed, as announced in 0.4:** `validate --json-schema v1`, and the SARIF properties `standardIds` and `standardHelpUris`; read `standardRefs`. (#521)
- **SARIF:** `diff` declares five more rules, and `validate` the new crypto rules, so `ruleIndex` values change. (#521, #529, #537)
- **`view`:** `vex_status` is an object in JSON, `Type` is the component type in CSV, with three columns after it, and the deadlines in HTML follow the diff reports. (#516, #537)
- **SPDX RDF/XML exits `3`.** Convert the document to SPDX JSON first. (#514)
- **`query`** prints what it found when one of several SBOMs cannot be read, and still exits `3`. `--limit 0` exits `0` when components match, SBOMs that share a file name are listed with their folder, version ranges find versions that are not semver, and `--ecosystem` matches whole names, in `view` too. (#536, #541)
- **`watch`** reads more file names, so a change to one of them can end `--exit-on-change`, which exits `3` when the file cannot be read as an SBOM. `--interval 0s` exits `3`. (#520, #541)
- **Standard error.** The progress of an enrichment is part of the log, and a failed gate adds a line. Scripts should read the report and the exit code. (#541)
- **A config file in `~/.config/sbom-tools`** takes effect on macOS and Windows, where it was ignored. (#541)
- **CycloneDX:** a license acknowledged as `concluded` no longer counts as declared, and vulnerabilities with a `published` date get deadlines. (#517)
- **Enrichment and cache:** the config file's settings stay on when a run passes a flag (#514), `watch` and `vex` ask the sources they left out (#518), and the caches of KEV, EPSS, end-of-life, staleness and HuggingFace data have new places. Run `cache warm --all-sources` again for a host that works offline (#536).
- **Offline mode refuses** `watch --webhook`, `watch --cra-standards` and `cra-standards-watch --check-online`. (#518)
- **Deprecated, removed in the next release** (#515, #516, #518, #520, #545):
  - `config-schema -o FILE`, `cra-docs -o DIR` and `verify receipt-generate --output FILE`: use `-O`;
  - `--matching-rules` on `view`, `quality`, `query`, `enrich` and `watch`, which never read it, and `precedence: most-specific` in a rules file;
  - `--detect-typosquats`: use `--warn-lookalikes`;
  - the config keys `tui:`, `enrichment.provider`, `enrichment.max_concurrent`, `ecosystem_rules.detect_typosquats` and `output.streaming`;
  - the library's `StreamingParser`.
- **Library:**
  - dates are `jiff` types (#483), and `Component::crypto_properties` and `ml_model` are boxed (#518);
  - the C ABI exports are `unsafe fn`, `cli::run_watch` returns its exit code, and the `clap::ValueEnum` implementations need the `cli` feature (#518);
  - `cli::run_rules`, `run_rules_explain`, `run_license_check`, `run_cra_standards_watch` and the variants of `cli::VerifyAction` take an `output_file`, and `RuleEngine::new` and `MultiDiffEngine` return an error for rules that cannot be applied (#545);
  - `PqcKind` is `#[non_exhaustive]`; it, `ParseError`, `ConfigError` and `VexParseError` have new variants, and several types have new fields (#514, #515, #529, #539, #541);
  - `VulnerabilityDetail::sla_status` takes a `SlaPolicy` (#520), and what nothing called in `EcosystemRules` and `EcosystemRulesConfig` is gone (#515).
- **Rust 1.95** is needed to build. (#507)
- **The Swift package needs macOS 13.** Add `platforms: [.macOS(.v13)]` to a package that depends on it. (#542)
- **GitHub Action.** `sbom-tools-action@v2` stays on sbom-tools 0.4.x.

---

## v0.4.0 — 2026-11-10

Full notes: [`RELEASE_NOTES_v0.4.0.md`](RELEASE_NOTES_v0.4.0.md)
· [GitHub release](https://github.com/sbom-tool/sbom-tools/releases/tag/v0.4.0)
· every breaking change, with what to do: [`docs/MIGRATING-0.4.md`](docs/MIGRATING-0.4.md)

### Highlights

The **trustworthy-verdict release.** A review of the compliance engine after v0.3.0 found 39 problems:
- **False passes:** checks that failed open.
- **False failures.**
- **Injection:** SBOM text could forge CI annotations.
- **Unusable machine output:** SARIF that GitHub code scanning dropped entirely, and JSON whose findings had no stable identity.

A second review, on 2026-10-31, found more of the same kind: a dependency's evidence counted as the manufacturer's, one error scored as high as a compliant result, standards disagreed about the same evidence, and checks skipped an SBOM without saying so.

This release fixes all of them. Every verdict is pinned by snapshots, a regression corpus, and a rule matrix that runs every check of every standard in CycloneDX JSON, CycloneDX XML, SPDX 2.3 and SPDX 3.

What changes for you:
- **Verdicts you can gate on.** Placeholders, empty identifiers, digests that are not digests and assets nothing can identify no longer satisfy a rule, and checks that failed open now fail closed. Only the product's own evidence counts as the manufacturer's. Some false failures are gone too: CycloneDX XML is read like JSON, evidence references count, and test and development dependencies leave the package rules.
- **Output tools can consume:**
  - `-o json` is one versioned envelope with a published schema, and every finding has a stable id;
  - JSON, SARIF and OSCAL carry the same fields: the SBOM judged, the instant, and each finding's rule, severity, references and fix;
  - every violation says how to fix it in the SBOM's own format, which field it checked and what value it read;
  - checks the SBOM passed are listed apart from violations, and checks a standard did not evaluate are listed with the reason;
  - SARIF puts each finding on the SBOM line it is about, with a fingerprint that survives edits;
  - OSCAL output moves to 1.2.3.
- **Runs you can tune:** `--rule RULE=off|info|warning|error` sets a rule's severity for a run, `validate --fail-on RULE` gates on one rule, and `sbom-tools rules` lists what each standard checks.
- **Cryptography completed:** every CycloneDX 1.7 algorithm family, PQ/T hybrids judged by their parts, TLS 1.3 groups and signature schemes, and, under `--pqc-mode deadline`, the migration deadlines of NIST IR 8547 (final), CNSA 2.0 and the US federal deadlines.
- **Compliance from the bindings:** the C ABI and the Go, Swift, Python and Node.js bindings return `validate`'s envelope byte for byte.
- **A security fix:** the security advisory published with this release (GHSA-wmcq-2c3v-6pc3) covers workflow-command, terminal-escape and Markdown injection through SBOM text in human-readable output.

> **Please read [Upgrade notes](#upgrade-notes-1) below, and the [migration guide](docs/MIGRATING-0.4.md).** Usage errors exit `3`, `-o json` changes shape, rule ids are split and renamed, verdicts move in both directions, scores use a new formula, SARIF alerts and OSCAL UUIDs are re-keyed, the ABI version is `2`, and the Rust result types are `#[non_exhaustive]`.

### Security

- **Injection through SBOM text in human-readable output** (GHSA-wmcq-2c3v-6pc3, Moderate, CVSS 4.3). A crafted component name, or a crafted file name, could:
  - run GitHub Actions workflow commands from `validate`'s default output, forging annotations or hiding log lines;
  - send terminal escapes and bidi overrides to a terminal or log viewer;
  - inject Markdown or HTML into the reports, the `cra-docs` dossier and OSCAL markup fields.

  SBOM text and file names are now neutralized in every human-readable output, error messages included. (#395, #413, #418, #420, #449)
- **`--fail-on-vuln` passed when OSV could not be queried.** With OSV enrichment on, an offline runner, an OSV outage or an endpoint that failed its queries left the gate with no data, and it exited `0`. `diff`, `view`, `diff-multi`, `timeline` and `matrix` now stop with exit `3`, as `--fail-on-kev` does without the KEV catalog. A run with failed lookups prints a warning. (#469)
- **Dependency advisories:** rustls, rustls-webpki and webpki-root-certs (RUSTSEC-2026-0346 to -0349, -0382, -0383, #403), tokio (RUSTSEC-2026-0386, #404), and anyhow in the Dagger CI tooling (RUSTSEC-2026-0190, #426).

### What's New

#### Output for tools

- **JSON envelope v2.** `validate -o json` emits one `sbom-tools/compliance/v2` object for any number of standards, described by `schemas/compliance/v2.schema.json` and `docs/compliance-output.md`. `--json-schema v1` keeps the old shape until v0.5.0. (#410)
- **Stable finding identity.**
  - Every violation has a `finding_key` (standard, rule, detail, subject) and a `finding_id`, unique within a result.
  - Bundled checks are split into rules of their own: 41 new rule ids, such as `SBOM-CRA-ART-14-PSIRT` and the `-ELEMENT-ID` checks.

  (#410, #417)
- **Remediation everywhere.** Each violation carries `remediation`, phrased for the input format (CycloneDX, SPDX 2.x or SPDX 3.0), and a `help_uri`. Text output adds a `fix:` line. (#408)
- **Passed checks are not violations.** Affirming checks, such as an approved post-quantum algorithm, move to `passed[]` and `counts.passed`. OSCAL reports them as satisfied, and SARIF only with `--sarif-include-passes`. (#421)
- **SARIF for code scanning.**
  - Every result points at the SBOM file and the element's line, relative to the repository (`--sarif-base`).
  - Fingerprints come from the finding identity, so alerts survive edits.
  - Every check is its own rule, with help text.
  - Runs carry a category (`--sarif-category`) and keep at most 25,000 results, GitHub's limit (`--sarif-max-results`).
  - A new guide, `docs/github-code-scanning.md`, covers the setup.

  (#422, #427)
- **A score that ranks verdicts.** Every compliance score is `(50 when compliant, else 0) + floor(50 × checked / (checked + failed))`: compliant results score 50–100 and non-compliant ones 0–49, normalised by the document and the components the standard checks. `-o json` results carry `score_basis: {checked, failed}`. (#438)
- **Findings explain themselves.** Each violation names the `field` it checked, in the SBOM's own format (`metadata.component.supplier.name`), and the value it read (`observed`). Each result lists the checks it did not evaluate and why (`evaluated`), such as CISA 2026's signature check on SPDX 2.x. Text output prints the rule id on every finding. (#442)
- **The same audit fields in JSON, SARIF and OSCAL.** Every output states the SBOM it judged (`subject`: SHA-256, format, spec version, components, merged duplicates) and the instant (`as_of`); every finding carries the same id, key, rule, severity, references, remediation, field and observed value; and every verdict carries the same counts. One standard key (`cra`) everywhere. Without `--as-of`, `validate` judges every standard at one instant, the wall clock when it starts. (#445)
- **OSCAL 1.2.3** assessment results. Observations name the SBOM and the component as subjects, and the SBOM is described in back-matter with its digest. (#420)
- **A rule catalogue.** `sbom-tools rules [--standard …]` lists each standard's rules with severity, references and a fix summary, and `sbom-tools rules explain <RULE_ID>` shows one rule in full, including where the fix goes in each format. `-o json` emits `sbom-tools/rules/v1` (`schemas/rules/v1.schema.json`). SARIF `rules[]` now lists exactly the rules of the standards checked. (#435)

#### CLI

- **Usage errors exit `3`** in every command (they used to exit `2`, like warnings). (#410)
- **`validate --require-applicable`** exits `1` when a selected standard does not apply to the SBOM, such as `ai-act` on an SBOM with no AI components. (#410)
- **Per-rule settings.** `--rule RULE=off|info|warning|error` (repeatable) and `compliance.rules` in the config file change a rule's severity for a run, or turn the rule off. An overridden finding keeps its own severity as `default_severity`, with `severity_source`. `off` drops the rule's findings and counts them under `suppressed`, so nothing disappears silently. Verdicts, scores and exit codes follow the settings. `validate --fail-on RULE` fails on any finding of that rule, whatever its severity. (#443)
- **Dev and test components are left out.** Components with CycloneDX `scope: excluded`, or reached only through SPDX dev, build or test relationships, are left out of package rules; each result says how many (`excluded_components`), and `--include-excluded-scope` judges them anyway. (#443)
- **`timeline --as-of`** and the other run flags pin the timeline's compliance trend; the PQC options have config-file keys. (#443)
- **Every command judges compliance like `validate`.** `view` and `diff` (TUIs, reports, quality delta), `quality`, `cra-docs` and the timeline trend give each standard the inputs `validate` gives it: the clock, the CRA sidecar and the product class. New flags: `--as-of` on `view`, `diff` and `cra-docs`, and `--cra-product-class` on `diff`. A standard selected twice, such as `--standard cra,cra-phase2`, is checked once. (#434)

#### Cryptography (CBOM)

- **Every CycloneDX 1.7 algorithm family** is classified, along with JCA names, curve aliases, and MACs and KDFs. This ends false failures on HMAC and HKDF. (#411)
- **PQ/T hybrids are judged by their parts.** P-384 with ML-KEM-1024 passes CNSA 2.0, and RFC 9370 additional key exchanges are read. (#415)
- **TLS 1.3 named groups and signature schemes** are judged against the IANA registries, GREASE excepted. A classical-only TLS 1.3 suite fails CNSA 2.0 and PQC. (#419)
- **CycloneDX XML CBOMs** load and read like JSON: crypto functions, cipher suites, crypto references and `isExternal`. (#412)

#### Standards

- **PQC migration deadlines.** `--pqc-mode deadline` judges `pqc` and `cnsa2` findings by their migration schedule at `--as-of`, and each finding carries its `deadline` and `deadline_source`. `pqc` uses NIST IR 8547 final (2026-10-27): quantum-vulnerable schemes are deprecated after 2030 and disallowed after 2035. `--pqc-profile federal` adds the EO 14412 / OMB M-26-15 dates, and TLS 1.3 by 2030-01-02 (EO 14306; new rule `SBOM-PQC-PROTO-003`). `cnsa2` uses NSA's CNSA 2.0 timeline, per `--cnsa-category`. The default readiness mode is unchanged. IR 8547 is cited as final everywhere. (#437)
- **112-bit hashes under PQC.** `pqc` reports SHA-224, SHA-512/224 and SHA3-224 crypto assets under the new rule `SBOM-PQC-HASH-001` (NIST IR 8547 §4.1.3: disallowed after 2030); a SHA-2 asset with no stated size draws a Warning. In deadline mode a signature over a 224-bit digest takes the 2030 deadline. (#444)
- **sbomqs v2.1.2.** `quality -o sbomqs-json` follows sbomqs v2.1.2 and prints the pinned version. A purl or CPE counts as a unique id, sharability follows sbomqs's free-for-any-use licences, and SPDX 3 documents are scored. (#431)
- **EO 14028 as practice.** The profile no longer reads as a federal mandate: OMB M-26-05 rescinded M-22-18 and M-23-16, and the FAR case was withdrawn. (#431)
- **CRA:**
  - A missing ENISA platform id is a Warning from 2026-09-11, the day Art. 14 began to apply. Naming the CSIRT designated as coordinator satisfies it.
  - The product classes cite Implementing Regulation (EU) 2025/2392.
  - A VEX `not_affected` statement with a machine-readable justification counts as vulnerability-handling evidence, following the CRA FAQ v1.4.

  (#431)
- **Citations:** CRA SBOM-content findings also cite ENISA's Technical Advisory for SBOMs (v1.10, October 2026); CNSA 2.0 findings cite CNSSP 15; EUCC is cited as amended by 2024/3144 and 2025/2462, and the AI Act as amended by Regulation (EU) 2026/1744 (the Digital Omnibus on AI). No check changed. (#439)
- **VEX:** the SBOM's own CycloneDX analysis and a `--vex` CycloneDX file map justifications the same way, and a CSAF document newer than 2.0 prints a warning. (#431)

#### Performance

- **Large SBOMs are faster.** All 16 standards on 50,000 components: `-o json` 1.63 s → 0.71 s, `-o sarif` 1.89 s → 0.42 s and `-o oscal-json` 16.3 s → 6.9 s, with peak memory down 40–70%. The standards run in parallel, each finding looks its rule up once, and SARIF builds only the results it keeps. Output is byte-identical. (#447)

#### Library

- **`#[non_exhaustive]`** on the compliance result types, `Component` and `NormalizedSbom`, so later additions stop being breaking. (#423, #455)
- **Compliance in the C ABI and every binding.** `sbom_tools_validate_json` returns exactly the `validate -o json` envelope for any standard, sidecar, product class, PQC mode, rule settings or `as_of`; `sbom_tools_rule_catalog_json` returns the rule catalogue; and `sbom_tools_score_sbom_with_options_json` returns exactly what `quality -o json` prints. Go, Swift, Python and Node expose them with types. The ABI version is now 2. (#446)
- **`ComplianceRunConfig`** holds one run's inputs (the clock, the CRA sidecar, the product class, the PQC mode, the rule settings and the excluded scope) and builds each standard's checker with exactly the inputs it reads. The CLI, the TUIs, the report writers and the C ABI use it. (#434, #437, #443)

#### Internal

- **The compliance engine is restructured, with output unchanged.** The engine is split into one module per standard, and the standards are one table. Every check reads one set of facts about the SBOM, derived once per run and shared by all the standards of the run. A source check keeps new checks on that path. Property tests and a fuzz target now cover the engine. On 5,979 command runs over the test fixtures, the output is byte-identical to the engine before the change. (#452, #453, #454, #456, #457–#465, #466)

### Bug Fixes

- **Placeholder identifiers counted.** Empty, `NOASSERTION` or scheme-less purls and CPEs satisfied identifier rules, and components that shared one collapsed into one. (#397)
- **An SBOM with no packages passed.** It now fails every inventory standard with an inventory finding. (#397)
- **Package rules applied to non-packages, and SPDX packages escaped them.** Files, services and crypto assets drew package findings under EO 14028, SSDF, BSI and CRA. SPDX packages with purpose `SOURCE`, `ARCHIVE` or `FILE` were exempt. (#398)
- **Placeholders satisfied elements.** `NOASSERTION`, `TBD`, `N/A` and the like satisfied supplier, author and version rules. (#399)
- **Crypto profiles failed open.** CNSA 2.0 and PQC passed algorithms, certificates and protocols they could not identify. (#400)
- **Smaller fixes:** the CRA sidecar's support date was ignored, `quality --as-of` did not reach certificate expiry, the format-version checks disagreed, and SARIF links pointed at an old repository. (#401)
- **CycloneDX XML metadata was dropped:** authors, manufacturer, lifecycles, tools, compositions and signature. So XML SBOMs failed rules their JSON twins pass. AI-BOM model cards were dropped too. (#406, #428)
- **Future timestamps counted as fresh,** CISA 2026 warned on the cyclonedx-maven-plugin's default hashes, and it asked SPDX 2.x for fields SPDX 2.x cannot express. (#409)
- **Evidence references were ignored,** and their hashes dropped: CycloneDX attestation, certification-report, risk-assessment and VEX references, and their SPDX 3 counterparts. Expired EUCC certificates still counted. (#416)
- **SPDX 3 vulnerabilities were counted twice** when a relationship and an assessment described the same one. Components re-keyed after an id collision were judged as if they had no identifiers. (#424)
- **Smaller parser and check fixes:** an empty SPDX 3 signature counted as a signature, SPDX 3 metrics were misnamed, and an empty or placeholder document name counted as a name. (#428)
- **The CRA status table for CSAF** in docs/CRA_COMPLIANCE.md swapped `last_affected` and `recommended`. (#431)
- **A dependency's evidence counted as the manufacturer's.** Security contacts, CVD policies, certificates and attestations on third-party components satisfied the product's CRA, EO 14028 and EUCC checks, whenever the dependency graph left them unlinked. Only the product's own references count now. (#436)
- **The manufacturer was read only from SBOM creators.** Art. 13(16) and FDA now accept the product's manufacturer or supplier, and CycloneDX `metadata.supplier`. Placeholders never count. (#436)
- **A support link counted as the disclosure policy, in CycloneDX only.** All three parsers now take the primary's first URL-shaped advisories reference. (#436)
- **Empty or garbage digests satisfied hash rules.** A hash counts only as hex digits of its algorithm's length, and the finding says why one did not count. An empty CycloneDX XML `<hash>` no longer fails the parse. (#436)
- **A component listed twice was judged on its last entry.** Entries of one component are now merged whatever their order: every hash, licence and reference is kept, and a real value beats a placeholder. The generic standards report the duplicates as an Info finding. (#440)
- **Cycles in very large graphs passed.** `SBOM-CRA-CYCLES` was skipped above 1,000,000 dependency edges; it now checks graphs of any size. (#440)
- **An unparseable timestamp was reported as missing.** The finding now quotes the value. (#440)
- **A filtered `view` judged a different SBOM.** With `--severity`, `--ecosystem` or `--vulnerable-only`, the compliance tab, its exports and the quality score now judge the whole SBOM. (#440)
- **Standards disagreed about the same evidence.** One test now answers each question in every standard (#441):
  - a licence must be a known SPDX expression or LicenseRef (`NOASSERTION` and `TBD` failed CRA but passed Standard);
  - a contact must reach someone (placeholders and `example.com`/`.net`/`.org` addresses no longer count, in the SBOM or the sidecar);
  - EUCC certificate URLs are recognised alike by CRA and EUCC;
  - a justified VEX `not_affected` statement counts the same under CRA, FDA and PCI DSS;
  - FSCT reads SPDX 3 signatures as CISA 2026 does.
- **A serial number counted as document integrity.** `SBOM-CRA-DOC-INTEGRITY` now needs a document signature, or a hashed attestation or certification reference on the product. (#441)

### Upgrade notes

These behaviours changed in this release. The [migration guide](docs/MIGRATING-0.4.md) has every change, with what to do about it.

- **Exit codes.** Usage errors exit `3`, not `2`. `2` still means warnings, or new vulnerabilities.
- **`--enrich-vulns --fail-on-vuln` needs OSV data.** A job that cannot reach OSV now exits `3`, not `0`. Run it with network access, or pre-populate the cache and pass `--offline`. (#469)
- **JSON.** `validate -o json` emits envelope v2. `--json-schema v1` keeps the old shape until v0.5.0.
- **Rule ids.** Bundled rules are split, and `SBOM-CRA-ART-14` is retired. The not-applicable markers SBOM-AIACT-NA and SBOM-BSIAI-NA are gone: read `applicable`.
- **More rule ids.** Standard and Comprehensive report `SBOM-QUALITY-VERSION`, `-TIMESTAMP`, `-SUPPLIER` and `-DEPENDENCY` instead of `SBOM-NTIA-*`; FDA's manufacturer check is `SBOM-FDA-MANUFACTURER` and its timestamp check `SBOM-FDA-TIMESTAMP`. (#441)
- **Verdicts move both ways.** Placeholders, empty inventories, garbage digests, unidentifiable crypto and 112-bit hashes now fail. CycloneDX XML, evidence references, hybrids, the classifier's new names and the product's own supplier now pass where they failed. Run the release on your SBOMs before you upgrade a gate.
- **More verdict moves.** Under PQC, algorithms the classifier now names, such as FFDH and `SHA1withRSA`, fail where 0.3 passed them. Coverage rules count packages only, so a ratio can rise: SSDF PS.2 can now fail an SBOM whose files carry the hashes its packages lack. An SBOM with no package components also fails `quality --fail-on-noncompliant` under the `minimal`, `standard` and `comprehensive` profiles. CycloneDX XML CBOMs that 0.3 could not parse (exit `3`) are now judged. (#397, #398, #411, #412)
- **Excluded scope.** Components a CycloneDX SBOM marks `scope: excluded`, and SPDX development, build and test dependencies, are left out of the package rules of every standard. Pass `--include-excluded-scope` to judge them as before. (#443)
- **Duplicate components** are merged whatever the order of their entries, and the generic standards report them as an Info finding. (#440)
- **Info counts drop.** Passed checks are not Info violations any more.
- **SARIF.** Results carry locations and fingerprints, and every check has its own rule, so the first upload after upgrading re-keys code-scanning alerts. Runs name their category, so upload-sarif's `category` input no longer applies: use `--sarif-category`. `diff -o sarif` reports into the new SBOM only.
- **SARIF `rules[]`** lists only the rules of the standards checked (BSI: 16 instead of a shared 107), so `ruleIndex` values change. Rule ids and fingerprints do not, and alerts are kept. `quality::COMPLIANCE_SARIF_RULE_IDS` is removed: use `rules_for_level`. (#435)
- **OSCAL** moves to 1.2.3. A result's `standard` is the canonical key (`cra`), `standard-reference` is renamed `requirement`, and assessment UUIDs change once. (#445)
- **Deprecated:** the SARIF result properties `standardIds` and `standardHelpUris`; read `standardRefs`. They are removed in v0.5.0. (#445)
- **sbomqs-compatible scores** follow sbomqs v2.1.2. 89 of the 129 test fixtures change score.
- **CRA:** a missing ENISA platform id is a Warning from 2026-09-11, so `--fail-on-warning` gates on `cra` and `cra-phase1` can fail.
- **Scores change.** The compliance score has a new formula (#438): a result with one error now scores below every compliant result, and one finding no longer halves a large SBOM's score. Revisit any threshold on the old scale.
- **Text output** escapes SBOM text, and the `validate` text report names each finding's rule, so a script that splits a finding line on ` | ` sees one more column (#442). Read `-o json` instead.
- **Manufacturer evidence and digests** (#436): a dependency's references no longer pass the product's manufacturer checks; a product supplier now names the manufacturer (fewer Art. 13(16) and FDA warnings); a hash value that is not a digest of its algorithm fails BSI, FDA, CRA, FSCT, CISA 2026, EO 14028, SSDF and BSI SBOM-for-AI hash rules.
- **TUI verdicts match `validate`.** The `view` and `diff` TUIs used to give every standard the CRA sidecar and read the wall clock. FDA no longer reads the sidecar's support date there, so `SBOM-FDA-SUPPORT` can appear where it did not. `oss-steward` takes no product class: no `conformity_summary`, and `SBOM-CRA-CYCLES` stays a Warning. (#434)
- **ABI version `2`.** Code that checks `abi_version == "1"` must accept `"2"`. `sbom_tools_score_sbom_json` is unchanged. (#446)
- **Library.** The result types, `Component` and `NormalizedSbom` are `#[non_exhaustive]`. `ComplianceResult`, `Violation`, `DocumentMetadata` and `NormalizedSbom` gain fields; `run_validate`, `run_quality` and `run_cra_docs_with_force` take more arguments; and the TUIs take a `ComplianceRunConfig` instead of their CRA sidecar setters. `Violation::remediation`, `field` and `standard_refs` are `Cow` types (#447).
- **GitHub Action.** v1.4.0 keeps `@v1` workflows on sbom-tools 0.3.x. Move to `sbom-tools-action@v2` for 0.4.
---

## v0.3.0 — 2026-10-12

Full notes, including contributor acknowledgments:
[GitHub release](https://github.com/sbom-tool/sbom-tools/releases/tag/v0.3.0)

### Highlights

The **CBOM fidelity release.** v0.2.0 checked whether the tool told the truth;
this release asks the same question of cryptography inventories, prompted
largely by people running real CBOMs through it. Three gaps stood out. A
CycloneDX 1.7 IPsec CBOM did not load at all — its IKEv2 transform objects
stopped the parser with exit `3`. Crypto fields renamed between CycloneDX 1.6
and 1.7 were read in only one spelling, so an elliptic-curve key declared the
1.6 way, or a certificate linked the 1.7 way, slipped past the CNSA 2.0 and
PQC gates instead of failing them. And CBOMs were graded as if every algorithm
were a package: one sparse IKE document drew 31 findings for missing versions,
suppliers, licenses and hashes on its crypto assets, while the quality score
undercounted its real problems — HMAC-SHA1, 3DES and a 1024-bit DH group.

All three are fixed, and fixtures in both spec versions pin the behaviour.

Also in this release: **`convert --to normalized`** puts the full normalized
model — crypto, ML and dataset detail included — on the command line,
byte-identical to what the C ABI and language bindings return. CycloneDX 1.6+
**`manufacturer` and `authors`** now count as producer evidence across nine
compliance standards. SPDX 3 documents generated by **Yocto** parse. And a
first, unsigned **pipeline receipt** contract lands under `sbom-tools verify`.

> **Please read [Upgrade notes](#upgrade-notes-2) below** — compliance verdicts
> move in both directions for CBOMs and for components that name a
> manufacturer, `quality --profile cbom` reports a different standard, and two
> public Rust structs gain fields.

### What's New

#### Cryptography (CBOM)

- **CycloneDX 1.7 IKEv2 transform objects.** Both shapes parse, in JSON and XML: the 1.6 bom-ref string and the 1.7 object carrying an IANA name, key length and group. `PROTO-002` under `--standard cnsa2` and `--standard pqc` judges each transform by its algorithm reference, then its IANA name, then its key-exchange group; a transform that cannot be identified reports `PROTO-UNKNOWN` rather than passing. IANA Transform Type 4 groups map to algorithm families, including ML-KEM groups 35–37, and the TUI shows the new `auth` transforms. (#380)
- **Crypto fields are read in both their 1.6 and 1.7 spellings** — the curve (`algorithmProperties.curve` / `ellipticCurve`), a certificate's signature algorithm, public key and file extension, a key material's algorithm, and protocol refs (`cryptoRefArray` / `relatedCryptographicAssets`). The 1.7 typed refs are kept losslessly in a new `related_crypto_assets` field. A 1.7 certificate that relates several algorithms without saying which one signs it has every candidate judged, failing closed. (#378)
- **Crypto assets are not packages.** Package-only checks — version, supplier, license, hash, identifier, dependency — no longer apply to `cryptographic-asset` components under NTIA, FDA, Standard, Comprehensive, CISA 2026, PCI DSS and FSCT, or in the quality metrics. EO 14028, SSDF, BSI and the CRA Art. 13(5) licence and Annex I supply-chain rules still count them. Crypto *libraries* typed `library` are still packages. (#382)
- **`quality --profile cbom` embeds NIST PQC compliance** instead of Comprehensive, which ran no crypto checks at all. Its License slot is N/A rather than 0 when a document has no package components. (#382)
- **One algorithm classifier.** Quality scoring now uses the same classifier as `validate`, so the two agree: `HMAC_SHA1` counts as weak, and IKE group names (`MODPnnnn`, `ECPnnn`, `curve25519`, `curve448`) are classified — `modp1024` is DH-1024, quantum-vulnerable, rather than "cannot be classified". The refs slot credits `relatedCryptographicAssets` and IKEv2 transforms. (#382)
- **CycloneDX 1.7 protocol types** `ike`, `sstp`, `wpa`, `quic`, `eap-aka`, `eap-aka-prime`, `prins` and `5g-aka`, which previously fell through to `Other`. (#382)

#### CLI

- **`convert --to normalized`** (alias `normalized-json`) prints the canonical normalized model as JSON — the same bytes the C ABI (`sbom_tools_parse_sbom_*_json`) and the language bindings' `parse` helpers return, pinned by a byte-identity test. Until now that payload, with its crypto, ML and dataset detail, was reachable only by linking the native library. It reads a file or stdin and is lossless, so no fidelity report is printed. (#367, requested in #366)
- **Pipeline receipts.** `verify receipt`, `verify receipt-generate` and `verify receipt-aggregate` validate, generate and aggregate `pipeline-shard-receipt/v1` documents that identify source contents, lock inputs, a build target, declared check results and artifact digests, with three versioned JSON Schemas under `schemas/`. Receipts are **unsigned and non-promotable** diagnostics: supplied check outcomes and versions are recorded, not authenticated. See `docs/pipeline-receipts.md`. (#353, proposed in #350)

#### Compliance and AI-BOM

- **Component `manufacturer` and `authors` (CycloneDX 1.6+)** are parsed, written back by the CycloneDX emitter, and accepted as producer evidence by NTIA, FDA, CRA, CISA 2026, EO 14028, SSDF, BSI TR-03183-2, BSI SBOM-for-AI and PCI DSS. `authors` names fill `author` when the deprecated string is absent. (#380)
- **AI-003 accepts nested dataset evidence.** A model that declares its training data as `contains` children carrying a CycloneDX `data[]` block now satisfies AI-003 and the BSI/G7 SBOM-for-AI model check, alongside `modelCard.modelParameters.datasets`. A bare nested `type: data` component with no `data[]` block is still not dataset evidence — CycloneDX `data` also covers configuration bundles — and `tests/fixtures/aibom/README.md` documents the policy. (#361)
- **Third-party AI-BOM corpus.** Two real-world CycloneDX 1.5 AI-BOMs from Manifest Cyber's `aibom-gen` (Apache-2.0) are kept verbatim with provenance, and `scripts/test-aibom.sh` runs `view`, `quality` and `validate` across the whole AI corpus. (#361)

#### Documentation

- **JSON output contract** in the README: which payloads are contractual, that `view -o json` is a curated projection without crypto/ML/dataset detail, what is test-pinned, and that the shape follows the crate version with breaking changes listed under Upgrade notes. (#364, prompted by #362)

### Bug Fixes

- **CycloneDX 1.7 IPsec CBOMs failed to load.** An IKEv2 transform written as a 1.7 object stopped the parser with `invalid type: map, expected a string` and exit `3`. (#380, #379)
- **CycloneDX 1.6 `curve` and 1.7 `relatedCryptographicAssets` were dropped, and the crypto gates failed open.** A 1.6 EC key whose only identity was its curve reported an UNKNOWN Warning instead of a quantum-vulnerable Error, and 1.7 certificates linked through `relatedCryptographicAssets` were skipped by `CERT-001` and left out of the inventory gate. (#378, #374)
- **CBOMs were graded on package fields.** On a sparse IKE CBOM, `quality --profile cbom` reported 31 package-only findings and `validate --standard ntia` 19; neither now reports any against crypto assets. (#382, #370)
- **The quality score undercounted weak crypto,** counting one weak algorithm where `validate` found two, and could not classify `modp1024`. (#382)
- **The protocol warning claimed "documents no version"** for protocols that declared one. It now states what the protocol declares and names exactly which evaluable fields are missing. (#382, #370)
- **Components that named a `manufacturer` or `authors` failed supplier and producer rules** as though they were anonymous. (#380)
- **SPDX 3 `suppliedBy` given as a single string** — as Yocto emits it — failed to parse with `expected a sequence`. The property has cardinality 0..1 and now accepts both forms. (#349, #348)
- **The TUI Violation Detail overlay clipped its content.** A fixed 60% of terminal height silently cut off remediation text and the close hint; the overlay now sizes to its content and, when even the full height is too small, shows a `… +N more lines` marker. (#355, #347)
- **The CRA supply-chain rule gave dependency advice.** `SBOM-CRA-ANNEX-I-SUPPLY-CHAIN` told users to add `DEPENDS_ON` relationships; its remediation now names the supplier fields. (#355)
- **Security.** Lockfile updates clear RUSTSEC-2026-0258 (`h2` 0.4.19), RUSTSEC-2026-0221 (`event-listener` 5.4.2), RUSTSEC-2026-0253 (`lru` 0.18.3, use-after-free), RUSTSEC-2026-0285 (`rustls` 0.23.45) and RUSTSEC-2026-0338 through -0342 (`quinn-proto` 0.11.19, via `reqwest`), with no advisory suppressions added. (#352, #369, #388)

### Upgrade notes

These behaviors changed in this release:

- **Some CBOM gates are stricter — a passing `validate` run can now exit `1`.** A 1.6 EC asset identified only by `curve` reports `ALG-006` as an Error (it was an `ALG-UNKNOWN` Warning). 1.7 certificates and protocols linked through `relatedCryptographicAssets` are now evaluated by `CERT-001` and `PROTO-002`. 1.7 IPsec CBOMs that previously failed to parse (exit `3`) are now judged.
- **Other gates are looser — a failing run can now exit `0`.** Package-only findings no longer appear on `cryptographic-asset` components under NTIA, FDA, Standard, Comprehensive, CISA 2026, PCI DSS or FSCT, and components that name a `manufacturer` or `authors` now satisfy supplier and producer rules. Both are intended; review any gate that relied on the old findings.
- **`quality --profile cbom` reports NIST PQC compliance,** not Comprehensive. CBOM scores move in both directions — up from the License N/A and the refs credit, down from accurate weak and quantum-vulnerable counts. The #370 fixture goes from 42.1 to 37.2 overall.
- **Normalized and quality JSON gain fields, additively:** `cryptography_metrics.protocols_with_algorithm_refs`; `related_crypto_assets` on certificate, related-material and protocol properties; `manufacturer` on components; `auth` and `transforms` on IKEv2 transform types. Older normalized payloads still deserialize. The eight new protocol types appear as their own values rather than `Other`.
- **Library API (source-breaking):** `Component` gains `manufacturer`, and `Ikev2TransformTypes` gains `auth` and `transforms`. Neither struct is `#[non_exhaustive]`, so code that builds them with struct-literal syntax must add the fields. `CryptographyMetrics` gains `protocols_with_algorithm_refs`, and the `#[non_exhaustive]` `ProtocolType` gains eight variants. New helpers: `ComponentType::is_package_scoped()`, `Component::has_producer()` and `ikev2_key_exchange_group()`.

---

## v0.2.0 — 2026-08-01

### Highlights

The **correctness release.** Where v0.1.22 added an AI-BOM domain, this release
goes back over what was already there and checks whether it told the truth.
Systematic audits of the diff engine, the parser layer, enrichment, quality
scoring, the compliance engine, the CLI surface and the TUI turned up defects
that shared a shape: the tool reporting something other than what it had
computed. A demo SBOM shipped in this repository reported "no vulnerabilities"
while its own Source view displayed a CVSS 9.8 entry. Fleet deviations rendered
as `10000.0%`. A document containing no cryptography scored a perfect 100 for
quantum readiness. A keyboard overlay advertised keys that did nothing.

All of those are fixed, and most are now pinned by tests that fail if the
behaviour regresses.

Alongside the audit work: three new compliance standards bring
`validate --standard` to **16** — **CISA's 2026 Minimum Elements**, **PCI DSS
v4.0.1 Requirement 6.3.2**, and **CISA Framing Software Component Transparency
3rd ed.** — plus **CDXA attestation ingestion**, so a signed machine-readable
declaration can satisfy an SSDF practice or a CRA conformity route that
previously accepted only self-declaration. A new **`quality -o sbomqs-json`**
emits the [sbomqs](https://github.com/interlynk-io/sbomqs) 0–10 score model for
side-by-side comparison.

> **Please read [Upgrade notes](#upgrade-notes-3) below** — this release changes
> machine-readable output, the Rust API, several compliance verdicts, and the
> TUI keymap.

### What's New

#### Compliance

- **CISA 2026 Minimum Elements** — `validate --standard cisa-2026` (aliases `cisa`, `cisa2026`, `minimum-elements-2026`), 17 rules against the final v2.1 document published July 2026, successor to the NTIA 2021 elements. Deliberately stricter than the NTIA profile where the document is: a tool-only creator list does not satisfy SBOM Author, and a silently absent license fails where an explicit no-assertion passes. (#333)
- **PCI DSS 6.3.2** — `validate --standard pci-dss` (aliases `pci`, `pci-dss-6-3-2`, `pci-dss-4`), 10 rules treating the SBOM as the required inventory of bespoke, custom and third-party components. A passing verdict is evidence the inventory exists and is usable, **not** a PCI compliance certification, and thresholds chosen by this tool rather than the standard are labelled as such in the message. (#333)
- **CISA FSCT 3rd ed.** — `validate --standard fsct` (aliases `fsct-3`, `component-transparency`), 27 rules across the document's three maturity tiers, mapped Minimum Expected → Error, Recommended Practice → Warning, Aspirational → Info. Checks are format-gated where the evidence cannot exist rather than failing a document for its format. (#333)
- **CDXA attestation ingestion (phase 1).** CycloneDX 1.6 `declarations` (assessors, attestations, claims, evidence, affirmation, signatories) parse into a normalized model, gated on `specVersion >= 1.6`, with refs resolved through the same id map as the rest of the document. **Structural verification only** — signature *presence* is recorded, never cryptographically verified. Phase 2 (external in-toto/DSSE bundles) is not implemented. (#333)
- **Attestation evidence satisfies existing rules.** A declaration covering an SSDF practice (PS.1/PO.3/PW.6), a CRA conformity route, an EUCC certificate reference or EO 14028 provenance satisfies that rule at structural/signature-present level. Every pre-existing satisfaction path remains valid as a self-declared fallback, so documents without declarations are unaffected. (#334)
- **`--as-of <DATETIME>`** on `validate` and `quality` pins the evaluation clock for deadline-sensitive checks (CRA Art. 14 readiness, SBOM age, EUCC expiry), so CI runs are reproducible instead of drifting with the wall clock. (#320)
- **Registry-driven rule identity** across JSON, SARIF, the quality CLI and OSCAL; structured violation identity (a `component_id` join key with affected/total counts); tri-state applicability so "not applicable" is distinct from "compliant". (#320)
- **Per-rule test matrix** — every rule in the FDA, SSDF, EO 14028, Standard and Comprehensive profiles has a firing and a silent fixture, with exhaustiveness enforced in both directions so a new check site forces a matrix entry. (#333)

#### Interoperability and output

- **`quality -o sbomqs-json`** emits the sbomqs v2.0.11 `score --json` schema (`run_id`, `creation_info`, `files[].scores[]`, `avg_score`), and the plain-text `quality` summary gains a 0–10 category table. Formulas were read from that release's sources rather than its documentation, including the behaviours a reimplementation would otherwise "correct"; categories that cannot be computed are emitted as `ignored` with a stated reason instead of approximated. Quirks are documented in `docs/STANDARDS_VERSIONS.md`. (#333)
- **`validate -o oscal-json`** — OSCAL 1.1.2 assessment-results export, applicability-faithful (N/A findings, multi-standard run summaries). (#280, #320)
- **`timeline` JSON gains `incremental_pairs` and `cumulative_pairs`** — index-aligned `from_index`/`to_index`/`from_name`/`to_name` records, so consumers no longer infer which pair an array position refers to. Additive. (#334)
- **`--fail-on-ml-regression`** on `diff` (exit code `7`) gates on regressions in supported ML performance metrics, and **`--fail-on-noncompliant`** on `quality` gates on the compliance verdict independently of `--min-score`. (#279, #320)
- **`cra-docs --force`** overwrites an existing dossier; a re-run otherwise refuses to clobber hand-completed documents. (#322)

#### Parsers

- **SPDX 3.0.1 canonical JSON-LD** parsing, plus document-level metadata completeness, shared `CreationInfo`, and `software_` aliases. (#311)
- **SPDX 2.x data-loss gaps closed** — `documentDescribes`, file entries, `LicenseRef` resolution, CPE, purpose and emails. (#315)
- **CycloneDX correctness** — spec-valid documents that hard-failed now parse, nested assemblies are inventory, and serialization round-trips. (#314)
- **purl-fallback ref resolution.** `dependencies[].ref`, `dependsOn` and `vulnerabilities[].affects[].ref` expressed as purls resolve to components (explicit bom-refs still win on collision). Such edges and CVEs were previously dropped silently. (#333)
- **Document revision tracking** — the CycloneDX top-level `version` counter is captured, diffed, and round-trips through `convert`, which previously hardcoded `"version": 1`. (#333, #334)

#### TUI

- Four phases land here: data surfacing and a theme backbone (#309), per-tab depth with detail panels and ML/VEX/match transparency (#310), a multi-mode overhaul with shared builders (#312), and unified search behind a single shortcuts surface (#313).
- **A UX audit of every mode** against a 269-frame corpus produced 203 findings; the 30 that survived adversarial verification are fixed, along with the tail. Empty states no longer celebrate, every advertised key exists, `y` copies the row you actually selected, and the Quality, Compliance and AI-Readiness tabs no longer collapse to empty borders at 80×24 — the app's own advertised minimum size. (#333, #334)
- **New surfaces:** component deep dive (Enter on diff Components), a threshold-tuning overlay on `t` (previously unreachable by any key), a `Q` quick-filter picker, AI Inventory and AI Readiness overview panels for the AI-BOM profile, a monochrome theme, VEX gap counts and by-state breakdown, KEV/Fixable/EPSS triage summaries, license-compatibility conflicts, ML performance regressions with direction-aware coloring, match-confidence intervals, and mouse support in the Matrix/Timeline/Multi-Diff modes. (#309, #310, #312, #333)

#### Bindings and documentation

- **Python (ctypes) and Node.js (Koffi) FFI bindings** alongside the existing Go and Swift wrappers. (#274, #275)
- **`docs/TUI_SHORTCUTS.md`** documents every binding across all three TUIs, each traced to its handler with the guard that makes a key mean different things on different tabs. (#334)
- **This changelog**, and a README/`docs/` refresh whose every claim was verified against the built binary and re-checked by independent adversarial review. (#323, #334)

### Bug Fixes

- **Vulnerabilities and dependency edges were silently dropped** whenever a CycloneDX document referenced components by purl — including this repository's own demo fixtures, where the Vulnerabilities tab reported a clean bill while the Source tab displayed a CVSS 9.8 CVE. (#333)
- **Fleet deviation was double-scaled**, rendering as `10000.0%` and saturating every gauge and severity band. It is now a 0–1 fraction, and the three similarity scales are pinned by tests. (#333)
- **A version bump counted as both an addition and a removal** in multi-SBOM analysis, so "Inconsistent" totals exceeded the number of distinct components and Timeline listed every upgrade twice. (#333)
- **Documents with no cryptography scored 100 for quantum readiness.** The score is now absent rather than vacuously perfect, and the CBOM scorer redistributes the weight. (#333)
- **Diff and matching.** Stale-splice and hash-blindness holes in incremental diffing; multi-engine version classification, clustering, naming and timeline semantics; equivalence rules bridging real IDs during matching instead of corrupting the result; `sparse_assignment` optimality restored; wrong-neighbor and cross-ecosystem false merges eliminated behind one tier pipeline; remaining quadratic hot paths removed. (#299)
- **Parsers.** 29 untrusted-input findings, CycloneDX hard-fails, assemblies, services and per-version VEX status gating, SPDX relationship parsing, `@graph` serialization, tag-value text blocks, UTF-8 BOM stripping, streaming metadata, format-detection misrouting, and deterministic content hashing. (#300, #314, #315)
- **Enrichment.** VEX status mapping corrected so external VEX can no longer silently suppress real vulnerabilities; OSV result attribution validated and hydration fan-out bounded; the network trust surface hardened (URL validation, hash provenance, cache integrity). (#303)
- **Compliance.** Vacuous CRA passes closed (steward gates, evidence scoping, class monotonicity, EUCC sidecar); crypto-compliance false passes (vacuous CNSA2/PQC, classical crypto, undocumented CBOM); AI profile applicability gates; CNSA2/PQC classification made input-robust; per-standard element gaps; registry/SARIF severity consistency. (#304, #320)
- **Quality scoring** is monotonic and deterministic (vulnerability baseline, freshness, coverage clamp); license and identifier metrics count per component rather than per entry; required compliance elements gate the score; the crypto score is honest about inventories it cannot verify. (#304)
- **CLI.** A UTF-8 panic in `query`, format gates that did not gate, and filters that claimed more than they did; security gates fail closed and machine output stays parseable; non-TUI reports honour the CRA sidecar and product class like the TUI does; `enrich` is lossless, `merge` stops dropping data, and `tailor` prunes by identity rather than by name; config files reject unknown keys. (#322)
- **`diff` and `view` accepted `-o sbomqs-json`** and silently emitted ordinary JSON under a format the caller never asked for. Both now reject it with a pointer to `quality`. (#334)
- **`--no-color` did not reach the TUI**, which consulted only the `NO_COLOR` environment variable, and the side-by-side reporter ignored both. An empty `NO_COLOR=` now counts as unset everywhere, per the convention. (#333, #334)
- **The shortcuts overlay contradicted itself** — its global rows were gated by mode but not by tab, so one frame could assert both `l Color legend` and `h/l Collapse/expand` on a tab where `l` switches standards. The Graph Changes tab also advertised a `g` binding it never had. (#334)
- **TUI robustness.** Terminal restored on all exits; UTF-8 render panics removed; selection kept on-screen at any terminal size; `Esc` never quits; wrapped-line scrolling; mouse hit-testing derived from the real rendered layout; compliance exports aligned with the canonical result contract. (#309, #310, #312, #313, #324)
- **Reports.** Resolved `LicenseRef` names are surfaced, CycloneDX authors and SPDX creators/files/licensing infos are emitted, and CycloneDX VEX unaffected-version handling is correct. (#321)
- **Security.** `quick-xml` 0.41 (RUSTSEC-2026-0194, RUSTSEC-2026-0195), `quinn-proto` 0.11.15 (RUSTSEC-2026-0185) and `crossbeam-epoch` 0.9.20 (RUSTSEC-2026-0204); untrusted-input DoS vectors bounded in the parsers, and every untrusted response read plus the EPSS gzip decompression are size-bounded. (#300, #303)

### Upgrade notes

These behaviors changed in this release:

- **Deviation is a 0–1 fraction — `diff-multi` only.** `diff-multi -o json` emits `summary.deviation_scores` and `summary.max_deviation` in `0.0…1.0`; they were previously double-scaled. `timeline -o json` has no `summary` object and no deviation field of any kind, so it is unaffected. The three scales are now pinned by tests: single-`diff` `semantic_score` is `0–100`, `matrix` `similarity_scores` is `0–1` (`= semantic_score / 100`), and deviation is `0–1` (`= 1 − similarity`). (#333, #334)
- **Multi-SBOM component identity is the version-stripped logical purl.** `variable_components`, `inconsistent_components` and the timeline evolution/divergence entries key on `pkg:npm/express` rather than `pkg:npm/express@4.18.2`, so a version bump is one component with a version spread instead of an Added + Removed pair. (#333)
- **`diff -o json`: `ComponentChange` gains `component_type`.** Additive, but strict consumers must accept it. Crypto assets resolve to their CycloneDX asset type (`algorithm`, `certificate`, `protocol`), except `related-crypto-material`, which narrows to its declared material type — any of the 17 kinds (`public-key`, `private-key`, `symmetric-key`, `key-pair`, `secret-key`, `signature`, `digest`, `initialization-vector`, `nonce`, `seed`, `salt`, `shared-secret`, `tag`, `password`, `credential`, `token`, `unknown`) or a custom declared string. ML components resolve to `machine-learning-model` and `data`. (#333)
- **`diff -o json`: `metadata_changes` gains `doc_version` entries**, so a pure revision bump is no longer reported as "no changes". Combined with purl ref resolution, change totals move: the `demo-old`/`demo-new` fixture pair goes from 15 to 18. (#333, #334)
- **`diff-multi`, `timeline` and `matrix` accept only `-o auto|tui|json`.** `--help` lists exactly those, and an unsupported value is a clap usage error (exit `2`) at parse time instead of a runtime failure (exit `3`) after every SBOM had been parsed. (#334)
- **Library API:** `CryptographyMetrics::{quantum_readiness_score, pqc_readiness_score}` return `Option<f32>` — `None` when a document declares zero algorithms, instead of a vacuous `100.0`; the CBOM scorer redistributes the PQC weight. `run_tui` and `run_view_tui` take a `no_color` parameter. (#333, #334)
- **Exit-code contract is reachable and fails closed.** Operational errors — I/O, parse failures, an unsupported `-o` for the command, an invalid `--as-of` or `--cra-product-class`, a broken explicit `--cra-sidecar`, an invalid config file — exit `3`; command-line parse errors exit `2`; gate verdicts keep `1`/`2`/`4`/`5`/`6`/`7`. A nonzero exit is only a gate verdict when the expected report was produced. (#322)
- **`validate --standard ntia` and `--standard fda` are engine-backed.** Their divergent fast paths are gone; both are stricter, and SBOMs that passed before can now fail. (#320)
- **Compliance rule identity comes from the registry.** Several SARIF/JSON `rule_id`s were renamed, EUCC checks got their own standard kind and rule ids, and fallback rule identity is family-correct at the source. (#320)
- **CRA phases re-anchored to Reg. (EU) 2024/2847.** Phase 1 is the Art. 14 reporting phase applying from 11 Sep 2026 (was labelled "11 December 2027") and Phase 2 is full application from 11 Dec 2027 (was "11 December 2029"). Article and Annex citations were corrected throughout. (#320)
- **`validate --standard bsi` is rebased on BSI TR-03183-2 v2.1.0** — format gate, SHA-512 hashes, ten required fields, corrected tiers. (#320)
- **The compliance verdict is tri-state** — compliant / non-compliant / not-applicable, the last surfaced as `"compliant": null` — with one honest compliance score shared across the TUI, reports and exports; N/A findings are surfaced rather than counted as passes. (#320)
- **The TUI keymap changed.** Digits always jump tabs in diff mode; Components' quick filters moved to a `Q` picker, Side-by-Side filters to `A`/`r`/`m`/`x`, the KEV filter from `k` to `K`, vulnerability group jump to `}`/`{`, Dependencies fold to `x`/`X`, the cycles toggle to `C`, and the threshold overlay to `t`. `e` is export on every tab. `docs/TUI_SHORTCUTS.md` is the full reference; `?` in the app is context-aware. Recorded demos, scripts and third-party docs referencing the old keys are stale. (#333, #334)

---

## v0.1.22 — 2026-06-15

The **AI BOM release.** Full notes:
[GitHub release](https://github.com/sbom-tool/sbom-tools/releases/tag/v0.1.22)

### Highlights

AI systems became a first-class domain across the whole pipeline: CycloneDX
ML-BOM and SPDX 3.0 AI/Dataset parsing, AI-readiness scoring (AI-001…AI-010),
machine-checked **EU AI Act (Annex IV)** and **G7/BSI "SBOM for AI — Minimum
Elements"** standards, semantic model and dataset diffing, model-weight
integrity verification, Hugging Face enrichment, and a dedicated AI-BOM TUI
profile. Alongside it: a `convert` command (CycloneDX ↔ SPDX), KEV/EPSS
enrichment with an offline/air-gapped mode, and broad CLI/TUI alignment.

### Upgrade notes

- Scoring engine 2.0 → 2.1 (cycle detection counts strongly-connected components), `semantic_score` counts per-component license transitions, and `license-check` gating is stricter. (#215, #211, #212)
- Logs moved to stderr so machine-readable output on stdout stays parseable; the EPSS default endpoint moved to the official FIRST host. (#256, #248)
- Library API: `IncrementalDiffEngine::diff` and `MultiDiffEngine::{diff_multi,timeline,matrix}` return `Result`. (#217)

---

Earlier releases: the
[GitHub Releases page](https://github.com/sbom-tool/sbom-tools/releases).

[0.3.0]: https://github.com/sbom-tool/sbom-tools/releases/tag/v0.3.0
[0.2.0]: https://github.com/sbom-tool/sbom-tools/releases/tag/v0.2.0
[0.1.22]: https://github.com/sbom-tool/sbom-tools/releases/tag/v0.1.22
