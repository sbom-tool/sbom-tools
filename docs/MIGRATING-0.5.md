# Migrating to sbom-tools 0.5

sbom-tools 0.5.0 is a breaking minor release. Most pipelines need to know three things:
- the vulnerability gates trip where 0.4 let a change through, and exit `3` when their data is missing;
- `strict` is the default matching preset, so packages with similar names are no longer paired, and a diff reports more added and removed components;
- `diff -o json` has one layout, with a CRA summary where every finding used to be.

Compliance verdicts move little outside cryptography. On the project's 140 test SBOMs and all 16 standards, two of 2,240 verdicts differ from 0.4, both for hybrid TLS groups under CNSA 2.0. Your SBOMs are not those: run the release on them before you upgrade a gate, with `--as-of` so that the comparison is reproducible.

## At a glance

| Change | Who it affects | What to do |
|---|---|---|
| A vulnerability is introduced when it is new to a component | CI on `--fail-on-vuln`, `--fail-on-kev` or `--fail-on-vex-gap`, and readers of the introduced and resolved lists | Expect more entries. `new_to_sbom: true` selects the ones 0.4 listed ([Vulnerability gates](#vulnerability-gates)). |
| Runs that checked nothing no longer exit `0` | Jobs without network access, with an empty cache or with missing files | Give the run its data ([Exit codes](#exit-codes)). |
| A config file found in the repository names no data source | Repositories whose config file sets a server or the cache folder | Name the file with `--config`, or move the settings to your own config file ([Configuration file](#configuration-file)). |
| `view --severity X --fail-on-vuln` judges only what is at or above X | Gates on `view` with a severity, or with `filtering.min_severity` | Leave the severity out to fail on every vulnerability ([Vulnerability gates](#vulnerability-gates)). |
| `strict` is the default matching preset | Everyone who reads or gates on a diff | Expect more added and removed components, or pass `--fuzzy-preset balanced` ([Matching](#matching)). |
| Every field of a component is compared | `--fail-on-change`, and dashboards on the modified count | Expect more modified components, most of all between SBOMs of different tools ([What counts as a change](#what-counts-as-a-change)). |
| `--fail-on-ml-regression` judges more metrics | Gates on the models of an AI-BOM | Expect it to trip on metrics it passed over ([Exit codes](#exit-codes)). |
| CBOM verdicts follow the algorithm | Gates on `cnsa2` and `pqc` | Read [Compliance verdicts](#compliance-verdicts); run the release on your CBOMs. |
| `quality` scores a CBOM with the `cbom` profile | `--min-score` and `--fail-on-noncompliant` on CBOMs | Revisit the threshold, or pass `--profile standard` ([Quality scores](#quality-scores)). |
| `diff -o json` has one layout, with a CRA summary | Anything that parses it | Read [JSON output](#json-output). Pass `--cra-violations` for the full lists. |
| `validate --json-schema v1` is removed | Consumers of the 0.3 layout | Read the v2 envelope ([JSON output](#json-output)). |
| SARIF `standardIds` and `standardHelpUris` are removed | SARIF consumers that read the references | Read `standardRefs` ([SARIF output](#sarif-output)). |
| `validate --summary` with several standards is an object | Scripts that read the list | Read `.results[]` instead of `.[]` ([JSON output](#json-output)). |
| SPDX RDF/XML exits `3` | Pipelines that pass RDF/XML files | Convert them to SPDX JSON first ([Input formats](#input-formats)). |
| A rules file that cannot be loaded, or has unknown keys, a `scope` or sections that never applied, exits `3` | Users of `--matching-rules` and `--ecosystem-rules` | Fix the file ([Rules files](#rules-files)). |
| Names and formats that do not exist exit `3` | Users of `tailor --include-types`, `query --component-type`, `--graph-relations` and `vex -o` | Use a name from the message ([Options, names and formats](#options-names-and-formats)). |
| `-o` is the format in every command | Scripts that name a path with `config-schema -o`, `cra-docs -o` or `verify receipt-generate --output` | Write `-O`. The old spellings warn, and go in the next release ([Options, names and formats](#options-names-and-formats)). |
| `license-check --strict` fails undeclared licenses | Users of `--strict` | Declare the licenses, or run without `--strict`. |
| Most enrichment caches have new places | Hosts that work offline | Run `cache warm --all-sources` again and copy the cache ([Enrichment and offline mode](#enrichment-and-offline-mode)). |
| Lines on standard error changed | Scripts that read them | Read the report and the exit code ([Other output](#other-output)). |
| `watch` reads more file names | `watch --exit-on-change` | List the files with `watch --dry-run` ([Watch](#watch)). |
| Config keys that never had an effect are deprecated | Every file written by `config init` before 0.5 | Remove them when a notice names them ([Configuration file](#configuration-file)). |
| Dates are `jiff` types, and some types change | Rust library users | Read [Rust library](#rust-library). |

## Command line and CI

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Compliance errors, changes under `--fail-on-change`, and the other per-command failures in the README |
| `2` | New vulnerabilities under `--fail-on-vuln`, or compliance warnings under `--fail-on-warning` |
| `3` | Usage or operational error, or a gate without its data |
| `4`–`7` | VEX gaps, license policy, KEV and ML regression gates, unchanged |
| `8` | **New:** a cryptographic downgrade under `diff --fail-on-crypto-regression` (#539) |

These runs exited `0`:

| Run | Exits now | What to do |
|---|---|---|
| `--fail-on-kev` or `--fail-on-vex-gap` with `--enrich-vulns`, when OSV cannot be reached or a lookup fails | `3` | Give the job network access, or run `cache warm` before it and pass `--offline` (#514). |
| `enrich` and `cache warm`, when a source did not answer or a lookup failed | `3` | The same. `enrich` writes no file then. An offline `enrich` that relied on part of a cache now stops: leave the missing source out (#536). |
| `vex status\|filter --actionable-only` and `query --affected-by`, when OSV cannot be reached | `3` | The same (#514). |
| `verify model-weights`, when `--model-dir` does not exist or no model has a SHA-256 or SHA-512 hash | `3` | Fix the path, or add the hashes (#536). |
| `quality --min-score` with a value outside 0 to 100, `nan` included | `3` | Use a number in the range (#536). |
| `license-check --strict` with undeclared licenses | `5` | Declare them, or run without `--strict` to keep them as findings (#514). |
| `view --validate-ntia`, when the SBOM fails | `1` | Handle the exit code, or leave the option out. The verdict is printed to stderr when standard output carries a document (#536). |
| `diff-multi`, `timeline` and `matrix` with `behavior.fail_on_kev: true` in the config file | `6`, or `3` without the catalog | They ignored the setting. Remove it if the gate is not wanted there (#536). |
| `--fail-on-ml-regression`, when the metric that got worse is new to the gate (`mae`, `mse`, `rmse`, `wer`, `cer`, `ece`, `brier`, `fpr`, `map`, `ndcg`, `pr_auc`, `r2`, `rouge-1`, `rouge-2`, `rouge-l`, `mmlu`, `pass@1` and every other `pass@k`, `exact_match`, `throughput`, and other spellings of those it knew, such as `f1-score`), has a value with a unit (`93.5%`, `120ms`), or is in the second entry of a model the SBOM lists twice | `7` | Look at the metric, as for any other regression (#535, #538, #547). |
| `--fail-on-vex-gap` on two identical SBOMs with a gap | `4` | Add the missing VEX statements (#536). |
| A lookup of vulnerability data, when a config file found in the working directory or the repository sets a server or the cache folder | `3` | Name the file with `--config` if you trust it, move the settings to your own config file, or pass `--no-config` (#548). |
| `--vex` or `enrichment.vex_paths` with a document that cannot be read, in every command but `vex`, which exited `3` already, and `watch`, which goes on with a warning | `3` | Fix the path or the document, or leave the option out when there is none (#536, #548). |
| `--matching-rules` or `--ecosystem-rules` with a missing or malformed file | `3` | Fix the path or the file (#514, #515). |
| `--matching-rules` with an unknown key, a `scope` or, in `diff-multi`, `timeline` and `matrix`, a pattern that cannot be read | `3` | See [Rules files](#rules-files) (#545). |
| `tailor --include-types` with a type that does not exist, or with `""` from an unset variable | `3` | Use a type from the message. It wrote an SBOM without components (#545). |
| `vex apply`, `status` and `filter` with a format they do not have | `3` | Ask for `json` if the script reads JSON (#545). |
| `--graph-relations` with a relationship that does not exist | `3` | Use a name from the message (#545). |

`watch --exit-on-change` exited `1`, the code for a change, when the changed file could not be read as an SBOM. It exits `3`. A file caught half written does this too: keep `--debounce` above zero, as the default is, or write a temporary file and rename it (#520).

Four runs of `query` and `watch` exit otherwise than before: `query --limit 0` exits `0` when components match, and no longer `1`; `query` with a mistyped file name exits `3`, where it searched for the name; `watch --interval 0s` exits `3`, where it polled without a pause (#541); and `query --component-type` or `--crypto-type` with a type that does not exist exits `3`, and no longer `1` (#545).

One run exits `0` where it exited `2`: `view --severity X --fail-on-vuln` when nothing is at or above X ([Vulnerability gates](#vulnerability-gates), #545).

`diff --fail-on-vuln` without `--enrich-vulns` still exits `0` on SBOMs that list no vulnerability, since a scanner may have found them clean. `diff`, `diff-multi`, `timeline`, `matrix` and `view` now warn on stderr that none was looked up (#536).

### Options, names and formats

- **`-o`/`--output` is the format, and `-O`/`--output-file` the file, in every command** (#545):

  | 0.4 | 0.5 |
  |---|---|
  | `config-schema -o FILE` | `config-schema -O FILE` |
  | `cra-docs -o DIR` | `cra-docs -O DIR` (`--output-dir`) |
  | `verify receipt-generate --output FILE` | `verify receipt-generate -O FILE` |
  | `verify … -f json`, `license-check -f json`, `vex export -f …`, `cra-standards-watch -f json` | `-o json` |

  The first three still work, with a warning, and are removed in the next release. `-f` and `--format` stay as other names of `-o` where they were, without a place in the help.
- **Formats.** The help and the shell completions list the formats a command has. `vex apply`, `vex status` and `vex filter` take `auto`, `json`, `summary` and `table`; for any other they printed JSON or text (#545).
- **Types and relationships** that do not exist are errors, and the message lists the valid ones. A component type is accepted as CycloneDX or SPDX spells it, and so is one that only the SBOM at hand has. In `--graph-relations`, `depends-on`, `DependsOn` and `DEPENDS_ON` are one relationship; the example in the help of 0.4 matched none (#545).
- **`--matching-rules`** on `view`, `quality`, `query`, `enrich` and `watch` was never read. It prints a warning, and is an error in the next release (#545).

### Vulnerability gates

- **Introduced, resolved, persistent.** A vulnerability is introduced when a component carries it and the component the diff paired it with in the old SBOM did not. Everything an added component carries is introduced. It is resolved when the counterpart no longer carries it or the component is gone, and persistent when both sides carry it. In 0.4 the question was whether the id appeared anywhere in the other SBOM, so a second vulnerable component was "persistent". One CVE can now be introduced on one component and persistent on another (#514).
- **The old view.** In `diff -o json`, `new_to_sbom` on an introduced entry and `gone_from_sbom` on a resolved one are `true` for the entries 0.4 listed (#514).
- **Aliases.** Two records that share an id or an alias are one vulnerability, so an SBOM that renames a CVE to its GHSA id reports it as persistent. KEV, EPSS and VEX look at the aliases too: `--fail-on-kev` can exit `6` for a vulnerability listed under a GHSA id (#514).
- **No rating.** `--severity` keeps vulnerabilities whose severity is `Unknown`, and `--fail-on-vuln` counts them. `info` and `none` are ratings and stay below `low` (#520). A `MAL-` advisory (a known-malicious package) states no severity and counts as critical (#515).
- **`view` with a severity.** `--severity critical --fail-on-vuln` judges the vulnerabilities at or above the severity, and those with no rating, as `diff` does. It used to fail on any vulnerability in the SBOM, so a run that failed can pass. `filtering.min_severity` in the config file counts too. To fail on every vulnerability, run the gate without a severity (#545).
- **VEX per vulnerability.** A vulnerability that showed a VEX state only because another one on the same component had one shows none now. It counts as a gap and as actionable, and `--exclude-vex-resolved` no longer drops it. Add a statement for each vulnerability (#514).
- **`matrix`.** `--fail-on-vex-gap` counts both SBOMs of a pair, so the order of the files no longer decides (#536).

### Matching

- **`strict` is the default preset** of `diff`, `diff-multi`, `timeline`, `matrix` and `watch`, and of `DiffEngine::new()` and `FuzzyMatchConfig::default()`. The threshold rises from 0.85 to 0.95. `request` and `requests`, `cross-env` and `crossenv`, `babel-core` and `babel-cli` were each one modified component; they are one removed and one added now. Spelling variants of one package (`foo_bar` and `foo-bar`, `Newtonsoft.Json` and `newtonsoft.json`) are still paired. For the old threshold pass `--fuzzy-preset balanced`, or set `matching.fuzzy_preset: balanced` (#514).
- **A config file written by `config init` before 0.5 pins the old preset:** it contains `fuzzy_preset: balanced`, which still takes effect. Change the line to `strict` or delete it to get the new default (#514).
- **Other presets.** `security-focused` is now the same as `strict-multi` (0.95). The `security` and `ci-cd` config presets use `strict` at 0.95; they had 0.9 and `balanced` (#514, #522).
- **Every preset.** Names that only sound alike no longer reach a threshold, and an equal version chooses between candidates but does not make a match (#514, #520).
- **`matching.threshold` and `ecosystem_rules.disabled`** in the config file now apply to `diff-multi`, `timeline` and `matrix`, as they are documented. Remove them to keep the pairings those commands had (#515).
- **Models, datasets and cryptographic assets** are not paired with each other because of a name. A model and a dataset that are both called `mnist` are one removed and one added component. A component whose type was corrected from `library` is still paired, and a HuggingFace model is paired with itself when one SBOM has the organization in the name and the other in the package URL (#538).
- **The similarity score** (`summary.semantic_score`) counts the changes of model cards, datasets and crypto records, so that of an AI-BOM or a CBOM can be lower. Other SBOMs keep theirs (#538).
- **A rename** is a pairing whose name changed, after the ecosystem's normalization and with the namespace in front. `commons-lang3` in the group `org.apache.commons` and `org.apache.commons:commons-lang3` are one name (#515).

#### Rules files

- **An ecosystem rules file sets name normalization only.** The keys are `version` and `ecosystems.<name>.normalization` with `case_sensitive`, `equivalent_chars`, `collapse_separators`, `strip_version_suffix`, `scope_handling` and `shortened_path`. In 0.4 the file was read and never applied, so review it before the first run (#515).
- **Sections that never applied exit `3`:** `settings`, `cross_ecosystem` and `custom_rules`; per ecosystem `aliases`, `strip_prefixes`, `strip_suffixes`, `package_groups`, `versioning`, `security`, `import_mappings` and `group_migrations`; and `normalization.use_full_coordinate`. Remove them, and declare equivalent packages in a matching rules file (`--matching-rules`). Any other unknown key is an error too (#515).
- **The file has to be named** with `--ecosystem-rules`, `SBOM_TOOLS_ECOSYSTEM_RULES` or `ecosystem_rules.config_file`. The two default locations the README listed were never searched (#515).
- **A package URL without a version** in a matching rules file names the package in every version. It used to match nothing (#515).
- **A matching rules file is checked as a whole,** by `diff`, `diff-multi`, `timeline` and `matrix` alike. An unknown key and a pattern that cannot be read exit `3`. So does `scope`: it was passed over, so an exclusion with `ecosystem: npm` and `scope: dev` took every npm package out of the comparison and out of `--fail-on-vuln`. Remove it, and name the packages with `pattern`, `regex` or `name` (#545).
- **`ecosystem`** in a rule takes the names `--ecosystem` takes. `go` matched nothing, because a Go package URL says `golang` (#545).
- **`rules.dry_run: true`** in the config file held for `diff` only. It holds for all four commands; remove it if the rules should apply (#545).
- **`precedence: most-specific`** never had an effect. It prints a warning, and is an error in the next release (#545).

### What counts as a change

A component is modified when any field differs, tool-specific properties and annotations aside. New in 0.5 are the type, description, copyright, author, group, scope, CPE, SWHID, SWID, supplier URL and contact, manufacturer, external references and the set of hash algorithms (#515); every field of a model card, a dataset and a crypto record (#520); and a license or scope that an SPDX document states in a relationship (#518).

- **Names in `field_changes`:** `type`, `description`, `copyright`, `author`, `group`, `scope`, `external`, `version_range`, `purl`, `cpe`, `swhid`, `swid`, `concluded_license`, `supplier_url`, `supplier_contact`, `manufacturer`, `manufacturer_url`, `manufacturer_contact`, `external_references` and `hash_algorithms`, and paths such as `ml_model.use_cases`, `dataset.<field>` and `crypto_properties.algorithm_properties.mode`. The named changes (`ml_*`, `dataset_*`, `crypto_*`) are unchanged.
- **A new version reports the version alone.** The package URL, CPE, digests and download address that follow it are not listed.
- **Hashes** are compared algorithm by algorithm. A different digest under an algorithm both SBOMs give is `hashes`; another set of algorithms is `hash_algorithms`.
- **`--fail-on-change`** can exit `1` where it exited `0`.

### Compliance verdicts

**Stricter.** These can fail an SBOM that passed in 0.4:
- **CNSA 2.0 and hybrid TLS groups.** A TLS or DTLS protocol that offers or references an ML-KEM hybrid (`SecP384r1MLKEM1024`, `X25519MLKEM768`) fails `SBOM-CNSA2-PROTO-002`, after NIAP TD1069. `MLKEM1024` alone passes, and so do the IKEv2 hybrids of RFC 9370 and hybrids under `pqc` (#487, #489).
- **CNSA 2.0 signatures and key establishment.** HashML-DSA, multi-tree HSS and XMSS^MT, XMSS over SHA-512, the round-3 names Kyber and Dilithium, and the KEMs outside the NIST standards (HQC, FrodoKEM, `sntrup761`, …) fail `SBOM-CNSA2-ALG-003` or `-004` (#529, #539).
- **Contradicting fields.** An asset whose name, family, identifier or curve name different algorithms is judged as the most severe one. The contradiction is an Error under `cnsa2` and a Warning under `pqc` (#529).
- **WireGuard** is judged by its fixed suite, whose X25519 key exchange fails `pqc` (`SBOM-PQC-PROTO-002`). It was a Warning (#539).
- **Dependency rules.** An SBOM with several components whose only relationships are of another kind (`describes`, `generates`, patches, copies, distribution artifacts, untyped ones) fails the rules that ask for a dependency graph: BSI `-5-5`, CISA 2026, EO 14028, SSDF PW.4, CRA Annex I, NTIA and FDA. Containment counts as a dependency (#499).
- **BSI TR-03183-2.** Hashes on the distribution reference or file, none of them a valid SHA-512, are an Error, whatever the component carries (#490, #493).
- **EU AI Act.** An untyped model is an Error when the sidecar declares a high-risk system (#535).

**Looser.** These can pass an SBOM that failed in 0.4:
- **ECB under `pqc`** is a Warning until NIST SP 800-131A Rev. 3 is final. `--rule SBOM-PQC-008=error` keeps the gate (#543).
- **Declared security levels** no longer fail anything by themselves: a level below 5 under `cnsa2`, or level 0 on a quantum-safe algorithm under `pqc`. A level that contradicts the algorithm is a Warning. Level 0 still fails an asset that nothing else identifies (#529).
- **Names and identifiers that were misread** are judged as what they are: `HashML-DSA-87` and spaced hybrids (`X25519 + ML-KEM-768`) under `pqc`, SP 800-90A DRBGs over approved primitives, the RSA names of the CycloneDX registry, XMSS by its X.509 identifier (#529, #539, #540).
- **Protocols that state their algorithms through `dependencies`,** and a CBOM that holds only `sntrup761x25519-sha512`, can be verified (#539, #540).
- **BSI TR-03183-2:** a SHA-512 where §8.2 puts it passes, with or without a hash on the component (#490, #493).

**New rules.** All are Warnings but one, so a gate on errors keeps its result. A gate with `--fail-on-warning` can fail:

| Rule | Reports |
|---|---|
| `SBOM-CNSA2-CERT-002`, `SBOM-PQC-CERT-002` | The key a certificate certifies is not acceptable (#532) |
| `SBOM-CNSA2-KEY-001`, `SBOM-PQC-KEY-002` | A key's algorithm or size is not acceptable, or its size contradicts the algorithm (#532) |
| `SBOM-CNSA2-KEY-UNKNOWN`, `SBOM-PQC-KEY-UNKNOWN` | A key names an algorithm that cannot be resolved or classified (#532) |
| `SBOM-CNSA2-ALG-CONFLICT` (Error), `SBOM-PQC-ALG-CONFLICT` | Fields that name different algorithms (#529) |
| `SBOM-PQC-ALG-PARAM` | A parameter set its standard does not define, such as `ML-KEM-2048` (#529) |
| `SBOM-PQC-ALG-DRAFT` | A post-quantum algorithm that is not a final NIST standard (#529, #539) |
| `SBOM-PQC-013` | A declared security level that contradicts the algorithm (#529) |
| `SBOM-CNSA2-ALG-009` | A cipher in ECB mode (#529) |
| `SBOM-BSI-TR-03183-2-5-4-LOCATION` | A SHA-512 on the component, not on its distribution reference or file (#490, #493) |

`SBOM-CNSA2-ALG-007` keeps its id and changes its meaning: it was an Error for a level below 5, and is a Warning for a level that contradicts the algorithm. `-CERT-UNKNOWN` and `-PROTO-UNKNOWN` have new cases: a certificate that names no signature algorithm, and a TLS 1.3 protocol that does not say how it establishes keys. No rule was removed. `sbom-tools rules explain <RULE_ID>` shows any of them, and `--rule <RULE_ID>=off|info|warning|error` sets its severity.

**Notes and counts.** These change no verdict:
- **CISA FSCT** asks CycloneDX 1.6 and later for a license acknowledged as `concluded`, as an Info finding (`SBOM-FSCT-LICENSE-CONCLUDED`, #517). Dynamic links that an SPDX 3 document declares satisfy `SBOM-FSCT-DYNAMIC-DEPS` (#498).
- **AI-BOMs.** `SBOM-AIACT-ANNEX-IV-2C-ENERGY` looks at each model, `SBOM-BSIAI-SEC-EXPLOITABILITY` reads the SBOM's vulnerabilities and advisories, and a training dataset an SPDX 3 model names is linked to it, so FDA and FSCT no longer call it an orphan (#535).
- **One fault, one finding.** An algorithm that fails under `cnsa2` no longer gets a second Error for its declared level (#529).
- **Messages** of crypto findings end with the library and the components concerned, and name a curve (`ECDSA-P-384`). Finding ids do not change for it (#539).

### Quality scores

- **CBOMs.** Without `--profile`, a document with at least three crypto assets, more than half of its components, is scored with the `cbom` profile, and its compliance verdict is the NIST PQC check. It was scored as a package list. `--profile standard` or `compliance.profile: standard` keeps that (#534).
- **Crypto counts.** Weak, quantum-vulnerable and quantum-safe are the verdicts of `validate --standard pqc`, not the declared security level, so the readiness percentage and the `cbom` score can rise or fall. `query --quantum-safe` and `--quantum-vulnerable` follow (#534).
- **`ai-readiness`.** Its compliance verdict is the EU AI Act's. It was the comprehensive profile's, so `--fail-on-noncompliant` can exit `0` where it exited `1`, as it does for 12 of the test SBOMs. The checks also credit an external model card, and reject placeholders and hashes that are no digests (#535).
- **Signatures.** An SBOM with an empty signature object (`"signature": {}`) is scored as unsigned. One with several signers or a chain now passes the check for a document signature (#548).
- **Recommendations** name the right number of components. `completeness_metrics` in `-o json` has `package_components`, `missing_version`, `missing_supplier` and `missing_hashes` (#516).

### JSON output

**`diff -o json`:**
- **One layout.** From 10 MB, from standard input or with `--streaming`, 0.4 wrote another one, with the lists at the top level. Read `reports.components.added` for `components_added`, `reports.vulnerabilities.introduced` for `vulnerabilities_introduced`, and so on, or use `-o ndjson` for one record per line. `--streaming` and `--streaming-threshold` exit `3` (#516).
- **A CRA summary.** `cra_compliance.old` and `.new` keep the verdict, the counts, `applicability` and `article_summary`, and gain `violations_by_rule`. The `violations`, `passed` and `evaluated` lists, 98% of a large report, are written with `--cra-violations` or `output.cra_violations: true` (#516).
- **New keys:** `summary.components.renamed` and `renamed_from` (#514), `new_to_sbom`, `gone_from_sbom` and `aliases` on vulnerabilities (#514), `summary.graph_changes` and `reports.graph_changes` with `--graph-diff` (#520), and `crypto_regressions` for CBOMs, which each comparison of `diff-multi`, `timeline` and `matrix` has too (#539).

**Other commands:**
- **`view`:** `vex_status` is an object (`status`, `justification`, `action_statement`, `impact_statement`, `responses`, `detail`), so read `.vex_status.status`. It was a debug string (#516). `component_type`, `ml_model` and `dataset` are new on components, and `bom_profile`, `ml_models_count` and `datasets_count` in the summary (#537).
- **`validate --summary`** is an object for any number of standards, with one entry for each in `results[]`. Several standards were a list, so read `.results[]` where a script reads `.[]`. With one standard, its fields are still at the top level too (#545).
- **`tool`,** with `name` and `version`, is new in `query`, `diff-multi`, `timeline`, `matrix`, `vex status`, `license-check`, `verify` and `validate --summary`. The first record of `view -o ndjson` has `tool` and `version` (#545).
- **`validate`:** `--json-schema v1` is a usage error. [Compliance output](compliance-output.md) maps each field of the old layout to its place in the envelope (#521).
- **`timeline`:** each entry of the compliance trend has `applicable`. Read it before `is_compliant` (#537).
- **`query`:** matches have `component_type`, `ml_architecture`, `ml_task` and `dataset_sensitivity` where they apply (#537).
- **On standard output,** JSON writes the bracket of a CI command inside SBOM text as `\u005b`. A JSON reader sees no difference (#536).

### SARIF output

- **`standardIds` and `standardHelpUris`** are gone from every log. Read `properties.standardRefs`, which gives each reference's standard, clause and URL. An AI-readiness result and a finding under a standard's fallback rule have no `standardRefs`: their references are on the rule (#521).
- **New rules of `diff`:** `SBOM-TOOLS-009` (a graph change, #521) and `SBOM-AI-DIFF-001` to `-004` (#537). They are in every `diff` log, so the `ruleIndex` of the rules after them is higher.
- **New rules of `validate`:** the ones in the table above.

### Other output

- **`diff -o csv`** has a sixth component column, `Renamed From`, and with `--graph-diff` a section `# Graph Changes` (#514, #521).
- **`view -o csv`** writes the component type by its name (`machine-learning-model`, `file`) and appends `ML Architecture`, `ML Task` and `Dataset Sensitivity` (#516, #537).
- **`view -o html`** counts deadlines like the diff reports: critical 1, high 7, medium 30 and low 90 days after publication, a KEV due date first. It had 15, 30, 90 and 180 (#516). `output.sla_days` sets the days for every report (#520).
- **Standard error.** The progress of an enrichment is part of the log, a failed gate adds one line, and the lines of the VEX and KEV gates are worded differently. `cra-docs` names the folder of the dossier in the log and no longer on standard output (#541).
- **`--quiet`** silences the log of every command. Warnings, errors and the reason a gate failed stay (#541).
- **Color codes** go to a terminal only. `quality` wrote them into pipes and files (#541).
- **The last line.** Standard output ends with one newline in every format. NDJSON and CSV ended with an empty line (#521).

### Queries and ecosystem names

- **`query --version` with a range** compares the numbers of a version, however many there are, and counts a pre-release as lower than its release. `"<2.17.0"` finds `2.14` and `2.0-beta9`, and `"<2.0.0"` includes `2.0.0-rc1`. `^` and `~` ranges still end before the pre-releases of the next version (#536).
- **`query` over several SBOMs** prints what it found in the others when one cannot be read, and still exits `3`. Check the exit code before you use the result; `-o json` lists the file under `unreadable`. SBOMs that share a file name have their folder in `found_in[].name` and `sbom_summaries[].name`, and `path` is unchanged. `--limit` cuts the list only: `total_matches` has the count (#541).
- **`--ecosystem` and `--exclude-ecosystems`** match a whole name: the package URL type (`golang`, `gem`) or the common name (`go`, `rubygems`), in any case. `view --ecosystem ruby` found RubyGems by a part of its name and finds nothing now; the message lists the ecosystems there are (#536).

### Watch

- **More files are watched:** `.json` and `.xml` files whose name ends in a word such as `sbom`, `bom`, `cbom`, `cyclonedx` or `spdx3`. With `--exit-on-change`, a change to one of them ends the run. `watch --dry-run` lists the files (#541).
- **A folder is read once,** however many links or `--dir` options lead to it (#541).

### Enrichment and offline mode

- **The config file's `enrichment:` block stays on** when a run passes an enrichment flag such as `--refresh`. Use `--no-config`, or edit the file, to run without it (#514).
- **`watch` and `vex` ask sources they left out.** A `watch` with `--kev`, `--epss`, `--enrich-eol`, `--enrich-staleness`, `--huggingface` or `--vex` and no `--enrich-vulns` now uses them, and `vex` uses every source the config file enables (#518).
- **New cache folders.** KEV, EPSS, end-of-life, staleness and HuggingFace data were kept in the `osv` folder by every command but `cache warm`. Each source has its own folder now, unless one directory is named for all. The next online run fetches the data again. For a host that works offline, run `cache warm --all-sources` and copy the cache once more. `cache clear` removes the old files (#536).
- **Offline mode refuses network-only options.** `watch --webhook`, `watch --cra-standards` and `cra-standards-watch --check-online` exit `3` with `--offline`, `SBOM_TOOLS_OFFLINE` or `enrichment.offline`. A webhook on the local network counts too (#518).

### Configuration file

**Servers and the cache folder** are read only from a file you chose: one named with `--config`, or one in your home or user config folder. This concerns `enrichment.api_base`, `kev_url`, `epss_url`, `huggingface_url` and `cache_dir`. Whoever writes them decides what the vulnerability gates see, and a file found in the repository can be part of the change a gate judges. `--vuln-cache-dir` and the environment variables for servers work as before, and a run that asks another server than the public one says so on stderr. For changes from people you do not trust, use `--no-config`, or name a file they cannot change: a file in the repository can still set the rest, `filtering.min_severity` included. False answers that 0.4 stored in your cache are used for 24 hours, and in offline mode for as long as they are there: if you ran it in a repository you do not trust, run `sbom-tools cache clear` once (#548).

These keys never had an effect. A file that has them loads with a notice in 0.5, and is an error in the next release: the `tui:` block, `enrichment.provider`, `enrichment.max_concurrent` (#518), `ecosystem_rules.detect_typosquats` (#515) and `output.streaming` (#516).

- **`~/.config/sbom-tools`** is searched on macOS and Windows too, after all other places. A file there was ignored and takes effect now. `sbom-tools config path` lists the folders, and a run names the file it uses in its log (#541).
- **`output.format`** no longer stops a command that does not have the format. The command uses its own default; a format given with `-o` is still refused (#541).
- **`filtering.min_severity`** takes `critical`, `high`, `medium` and `low`, as the commands do. `info` passed the file's check and stopped the run later (#521).
- **`--detect-typosquats`** did nothing. For this release it is another name for `--warn-lookalikes`, and says so (#515).
- **Graph options combine.** The `graph_diff:` limits of the file apply to a run with `--graph-diff`, where they used to be reset, and a limit flag applies when the file switches the analysis on. Pass the matching flag to override one, for example `--graph-max-depth 0` (#518).

### Input formats

- **SPDX RDF/XML exits `3`.** 0.4 read a part of it without an error, 3 of 10 components of the official example. Convert the document first: `pyspdxtools -i document.spdx.rdf.xml -o document.spdx.json`. SPDX JSON and tag-value are unaffected (#514).
- **CycloneDX licenses with `acknowledgement: "concluded"`** are concluded licenses, not declared ones. Several become one expression, `(A) AND (B)`, and `convert` writes the acknowledgement back (#517).
- **Declared completeness** of a CycloneDX document with several compositions is the least any of them claims. It was the first one's. PCI DSS, CISA 2026, FSCT and BSI read it (#517).
- **CycloneDX vulnerabilities with `published`** have an age and a deadline, so a gate on overdue vulnerabilities can start to fail (#517).

### Terminal UI

- **The default output** of `diff` and `view` is the summary when the keys cannot come from a terminal, for example with the SBOM on standard input. `-o tui` exits `3` there, and with `TERM=dumb` (#525, #526, #530).
- **Keys.** `y` copies the row under the cursor in every tab. In the diff, `Q` opens the quick filters of Components, `K` and `a` filter Vulnerabilities, and `J` and `K` scroll the details of Components (#518, #528, #531).
- **Defaults.** The Compliance tab opens with CNSA 2.0 for a CBOM and the EU AI Act for an AI-BOM (#531).

## Rust library

Building needs Rust 1.95. The policy is now a rolling one, about six months behind the latest stable (#507).

### Dates are `jiff` types

`chrono` is unmaintained (RUSTSEC-2026-0543). Public fields and functions that used `DateTime<Utc>` and `NaiveDate` use `jiff::Timestamp` and `jiff::civil::Date` (#483).
- **Building values:** `sbom_tools::utils::time` has `parse_rfc3339`, `parse_date`, `midnight_utc` and `utc`, and the traits `TimestampExt` (`to_rfc3339`, `to_rfc3339_z`, `to_rfc3339_secs`, `date_utc`) and `WholeDays`.
- **Serialized fractions** have the shortest exact digits (`.5Z`, not `.500Z`). Whole seconds, and the text of every report, are unchanged.
- **Parsing** follows `jiff`: a space is accepted instead of `T`, and a leap second reads as `:59`.

### Features

With `default-features = false`:
- `clap` is there only with `cli`. `ScoringProfile`, `PqcMode`, `PqcProfile`, `CnsaCategory`, `StandardSelector`, `FuzzyPreset`, `DeduplicationStrategy`, `ReportFormat` and `ReportType` implement `clap::ValueEnum` only with it. Without it, the first five read their names through `utils::NamedValue` (#518).
- `config::generate_json_schema` and the `JsonSchema` implementations need the new `schema` feature, which `cli` includes (#506).

### SBOM model

- **`Component::crypto_properties` and `Component::ml_model` are boxed.** Reading them is unchanged; use `as_deref()` where an `Option<&CryptoProperties>` is wanted. Set them with `Some(Box::new(…))`, or with `with_crypto_properties` and `with_ml_model`, which take the value (#518).
- **Content hashes differ from 0.4,** so a cache keyed on them misses once. A stored normalized SBOM has its hashes worked out again when it is loaded (#515, #518). `NormalizedSbom::refresh_content_hashes` and `Component::has_same_content_hash` are new: two components without a hash no longer count as equal, so a diff of SBOMs built through the API finds what changed (#518).
- **`VulnerabilityRef`** has `aliases` (#514).

### Diff and matching

- **New fields:** `ComponentChange::renamed_from`, `DiffSummary::components_renamed`, `VulnerabilityDetail::aliases`, `new_to_sbom` and `gone_from_sbom` (#514), `DiffResult::crypto_regressions` (#539), `CostModel::metadata_changed`, with the default 1 (#515), and `ComplianceScoreEntry::applicable` (#537).
- **`CostModel::compliance_focused`** weighs the governance fields of models and datasets higher (#538).
- **`SlaPolicy`.** `VulnerabilityDetail::sla_status` takes one; pass `&SlaPolicy::default()` for the days it used. `ReportConfig::sla` and `OutputConfig::sla_days` carry it (#520).
- **`EcosystemRules`** keeps `new`, `with_config`, `from_file`, `config` and `normalize_name`. The lookups nothing called are gone: `names_match`, `get_canonical`, `is_alias`, `get_strip_prefixes`, `get_strip_suffixes`, `strip_affixes`, `is_typosquat`, `is_suspicious`, `is_known_malicious`, `get_migrated_group`, `get_package_group`, `get_cross_ecosystem_equivalent`, `is_internal_package`, `is_ignored`, `from_default_locations`, and `EcosystemRulesConfig::load_with_precedence` and `to_yaml`. So are the types that fed them: `GlobalSettings`, `PackageGroup`, `VersioningConfig`, `VersionSpec`, `SecurityConfig`, `TyposquatEntry`, `ImportMapping`, `GroupMigration`, `CustomRules` and `CustomEquivalence` (#515).
- **Matching rules are checked where they are built.** Reading a `MatchingRulesConfig` fails on an unknown key, `RuleEngine::new` refuses an exclusion with a `scope`, and `MultiDiffEngine::diff_multi`, `timeline` and `matrix` return an error for rules that cannot be applied. They logged a warning and compared without them (#545).
- **`NormalizedEntry::qualified_names` and `NormalizationConfig::shortened_path`** are new (#515).

### Enrichment, pipeline and commands

- **What became of each source** is in `AggregatedEnrichmentStats::outcome` (`SourceOutcome`: not requested, done, failed) and `failed_sources`. `eol`, `staleness` and `huggingface` are `None`, and the outcome is `Failed`, when every lookup failed. `EolEnricher::new` is an error offline when the product list is not cached (#518, #536).
- **Data instead of printing:** `pipeline::enrich_sbom_full_with` takes a listener for `EnrichmentEvent`, and `pipeline::compute_diff_with_diagnostics` returns `DiffDiagnostics`. `compute_diff` prints as before, and `enrich_sbom_full` prints its warnings and writes its progress to the log (#541). `pipeline::apply_vex` applies VEX documents, and an unreadable one is an error (#518).
- **`cli::run_watch`** returns `Result<i32>`, the exit code. It ended the process (#518).
- **`cli::run_quality`** takes the profile as `Option<ScoringProfile>`, and `QualityConfig::profile` is one; `None` chooses by the document (#534).
- **`cli::ValidateJsonSchema::V1`** is gone (#521).
- **`cli::run_license_check`, `run_rules`, `run_rules_explain` and `run_cra_standards_watch`** have the new parameter `output_file`, where `None` is standard output. The variants of `cli::VerifyAction` that print a report have a field of that name, and `ReceiptGenerate::output` is now `output_file` (#545).
- **`cli::run_vex`** returns an error for a format that is not in `cli::VEX_OUTPUT_FORMATS` (#545).

### Configuration types

- `AppConfig::tui`, `OutputConfig::streaming`, `EnrichmentConfig::provider`, `EnrichmentConfig::max_concurrent` and `EcosystemRulesConfig::detect_typosquats` are `Option`s that nothing reads. `StreamingConfig` keeps optional fields only and loses `should_stream`, `always`, `never` and `with_threshold_mb` (#515, #516, #518).
- `OutputConfig` and `ReportConfig` have `cra_violations` (#516), `BehaviorConfig` has `warn_lookalikes` (#515), and `FilterConfig` has `fail_on_crypto_regression` (#539). `DiffConfigBuilder::detect_typosquats` is replaced by `warn_lookalikes` (#515).

### Errors

These enums have new variants, which an exhaustive `match` has to handle: `ParseError::UnsupportedFormat` (#514), `ConfigError::Unsupported` and `ConfigError::Version` (#515), and `VexParseError::InFile` (#541). `WatchError`, which is `#[non_exhaustive]`, gains `NetworkOptionOffline` (#518) and `ZeroInterval` (#541).

### Reports and parsers

- `StreamingJsonReporter` and `StreamingJsonWriter` are gone. `JsonReporter::write_diff_report` writes to any writer (#516).
- `StreamingParser` is deprecated and goes in the next release, with `StreamingConfig`, `ParseEvent`, `ParsedMetadata`, `ParseProgress`, `ProgressCallback` and `StreamingIterator` of `sbom_tools::parsers`. It never saved memory. Read a document with `parse_sbom`, `parse_sbom_str` or `FormatDetector::parse_reader`, and walk the `NormalizedSbom` (#520).
- `FormatDetector::parse_reader` holds the document as text while it parses, up to the size limit, because it now decides on the format from the whole document. With a known format, `parse_json_reader` of `CycloneDxParser` and `SpdxParser` still reads JSON from a stream (#518).

### Crypto model

- `PqcKind` is `#[non_exhaustive]` and has `XmssMt` (#529) and `Hqc`, `ClassicMcEliece`, `FrodoKem`, `Bike`, `Ntru` and `NtruPrime` (#539). `Hss` means the multi-tree scheme only. `PqcKind::nist_standard` and `is_kem` say what a caller usually matched for.
- `AlgorithmClassification` has the field `variant` (`PreStandard` or `PreHash`), so a struct literal has to set it, and `parameter_set_status` says whether its standard defines the parameter set (#529).
- `classify_algorithm` returns the most severe reading when its inputs name different algorithms, and `classify_algorithm_identity` returns it with the contradiction (#529).

### C ABI

- The ABI version stays `2`, and the C signatures and the header are unchanged, so callers in C and the bindings have nothing to do.
- For Rust callers of `sbom_tools::ffi`, the exports that take a pointer and `sbom_tools_string_result_free` are `unsafe fn`, and `sbom_tools_score_sbom_json` takes the profile as `u32` (`SbomToolsScoringProfile::Standard as u32`). A number that names no profile is a validation error (#518).
- The Swift package names macOS 13, the version its README asks for. A package that depends on it and names an older version, or none, no longer builds: add `platforms: [.macOS(.v13)]` to its `Package.swift` (#542).
