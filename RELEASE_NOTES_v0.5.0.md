# sbom-tools v0.5.0

> Draft. Entries are added as changes land; the Highlights are written at release time.

## Highlights

_To be written._

## What's New

- **Renames are reported as renames.** When the diff pairs two components whose names differ, the entry carries `renamed_from` and the summary counts it: `summary.components.renamed` in `diff -o json`, `components_renamed` in `-o ndjson`, a `renamed` line in `-o summary`, a `→ Renamed` row in `-o table`, `old → new` in Markdown and HTML, and a `Renamed From` column in CSV. A rename is the matcher's judgement that two names are one package, so it is shown instead of being one more "modified" component. Renames stay part of the modified count.
- **Vulnerability aliases.** A vulnerability record now carries the other identifiers it is known by (`aliases`), such as the CVE id of a GHSA advisory. They come from OSV `aliases`, CycloneDX `vulnerabilities[].references` and SPDX 3 external identifiers. The field is omitted from JSON when empty, and appears on the vulnerability entries of `diff -o json` too.

## Bug Fixes

- **A vulnerable package could be added without `--fail-on-vuln` noticing.** Vulnerabilities were classified by id across the whole SBOM, so a newly added component carrying a CVE that another component already had was reported as persistent and the gate exited `0`. Each vulnerability is now classified against the component the diff paired it with; see the upgrade notes.
- **`--fail-on-kev` and `--fail-on-vex-gap` passed when OSV could not be reached.** With `--enrich-vulns`, both judge the vulnerabilities OSV adds, as `--fail-on-vuln` does. When OSV was unreachable or a lookup failed they exited `0` on the short list. They now exit `3`, in `diff`, `diff-multi`, `timeline` and `matrix`.
- **One analysed vulnerability covered every other one on its component.** A vulnerability with no VEX statement was shown with the state of another vulnerability on the same component, so `--fail-on-vex-gap` exited `0` with unanalysed vulnerabilities, `vex status` under-counted gaps, and an unanalysed CVE could be reported as `not_affected`. A vulnerability's VEX state now comes from its own statement only.
- **A rules file that could not be loaded was ignored.** `diff --matching-rules <file>` warned and diffed without the rules, and `--ecosystem-rules <file>` said nothing, for a missing or malformed file. Both now stop the run with exit `3` and name the file.
- **`license-check --strict` passed components with no license.** The permissive-only gate listed them as `UNDECLARED` and exited `0`. It now exits `5`; the default policy still only reports them.
- **`vex status|filter --actionable-only` and `query --affected-by` answered from a list nobody had looked up.** With `--enrich-vulns` and OSV unreachable they reported "no actionable vulnerabilities" (exit `0`) and "no component is affected". They now exit `3`.
- **`query --affected-by CVE-…` missed advisories filed under a GHSA id.** It compared ids only; it now matches aliases too.
- **A command-line enrichment flag discarded the config file's `enrichment:` block.** A job whose file said `enabled: true` stopped querying OSV when it added `--refresh`, `--cache-ttl`, `--api-timeout`, `--cache-dir`, `--kev`, `--epss` or `--vex`, and `--fail-on-vuln` then passed with no data. Each flag now overrides its own setting only.
- **`watch` raised no alert for a known CVE found on another component.** The enrichment cycle compared ids across the whole SBOM. It now compares per component, lists each id once, and does not alert when a vulnerability is refiled under one of its aliases.
- **A VEX status change was missed when the component's version changed.** The change was looked up by the component's id, which includes the version. It is now read from the paired component.
- **KEV, EPSS and VEX missed vulnerabilities filed under a GHSA id.** OSV reports npm, PyPI and Go advisories under their GHSA id and lists the CVE as an alias. KEV and EPSS are keyed by CVE id and VEX statements usually name the CVE, so `--fail-on-kev` exited `0` for an actively exploited vulnerability, EPSS scores were missing, and a VEX statement did not apply. All three now match on the id or any alias; when several CVE aliases have an EPSS score, the highest is kept.
- **Names that sound alike were treated as one package.** A shared Soundex code alone scored `0.85`, exactly the `balanced` threshold, so `glob` → `gulp` and `lodash` → `lodahs` were reported as one modified component and the new package's vulnerabilities as persistent. Soundex agreement is still shown in `--explain-matches` but no longer adds to the score.
- **The side-by-side report showed a renamed component's new name in both columns.** The old column now shows the old name.
- **OSV enrichment listed one vulnerability twice.** A component that already listed a CVE gained a second entry when OSV reported the same vulnerability under its GHSA id. The existing entry now keeps its id and gains the alias.

## Upgrade notes

These behaviors changed in this release.

- **"Introduced" means new to a component.** A vulnerability is introduced when a component carries it and the component it was paired with in the old SBOM did not; everything an added component carries is introduced. It is resolved when a component's counterpart no longer carries it, or the component was removed, and persistent when both sides of a pairing carry it. Before, all three were decided by whether the id appeared anywhere in the other SBOM. The same CVE can now be introduced on one component and persistent on another, so `vulnerabilities_introduced` and `vulnerabilities_resolved` can be higher than v0.4.0 reported for the same inputs, and `--fail-on-vuln`, `--fail-on-kev` and `--fail-on-vex-gap` can trip where they did not. For the old view, read `new_to_sbom` on introduced entries and `gone_from_sbom` on resolved entries in `diff -o json`: `true` selects the entries v0.4.0 listed. Two records that share an id or an alias are one vulnerability, so an SBOM that renames a CVE to its GHSA id reports it as persistent.
- **`strict` is the default matching preset.** The fuzzy threshold rises from `0.85` to `0.95`. Similar names of different packages are no longer paired: `request` → `requests`, `cross-env` → `crossenv`, `babel-core` → `babel-cli` and `eslint-plugin-import` → `eslint-plugin-react` were each reported as one modified component and are now one removed and one added. Spelling variants of one package (`foo_bar` → `foo-bar`, `Newtonsoft.Json` → `newtonsoft.json`) are still paired. A diff can therefore report more added and removed components, and more introduced vulnerabilities, than v0.4.0 did for the same inputs. Pass `--fuzzy-preset balanced`, or set `matching.fuzzy_preset: balanced` in the config file, for the old threshold. The same default applies to `diff-multi`, `timeline`, `matrix`, `watch` and the library's `DiffEngine::new()` and `FuzzyMatchConfig::default()`.
- **A missing or malformed `--matching-rules` or `--ecosystem-rules` file exits `3`.** So does an `ecosystem_rules.config_file` in the config file. Fix the path or the file, or remove the option.
- **`license-check --strict` exits `5` for undeclared licenses.** Declare the licenses, or run without `--strict` to keep them as findings.
- **A VEX state is no longer inherited from the component.** Vulnerabilities that showed a state only because another vulnerability on the component had one now show none, count as VEX gaps and as actionable, and are no longer dropped by `--exclude-vex-resolved`. Add a statement for each vulnerability.
- **Config-file enrichment stays on when a run passes an enrichment flag.** A run that relied on a flag such as `--refresh` to switch off the file's `enrichment:` settings now enriches. Use `--no-config`, or edit the file, to run without them.
- **`diff -o csv` has a sixth component column, `Renamed From`.** It is appended, so the first five keep their position; it is empty unless the row is a rename.
- **A config file written by `config init` pins the old preset.** It contains `fuzzy_preset: balanced`, which still takes effect. Change the line to `strict`, or delete it, to get the new default. Files generated from this release on say `strict`.
- **The `security` and `ci-cd` config presets use `strict` matching at `0.95`.** `security` used to lower it to `0.9` and `ci-cd` used `balanced`; neither is looser than a plain run now.
- **`--fail-on-kev` can trip where it did not before.** A vulnerability whose id is not a CVE is now checked against KEV through its CVE aliases. A build that exited `0` with a KEV-listed vulnerability under a GHSA id now exits `6`.
