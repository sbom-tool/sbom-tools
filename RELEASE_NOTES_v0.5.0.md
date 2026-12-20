# sbom-tools v0.5.0

> Draft. Entries are added as changes land; the Highlights are written at release time.

## Highlights

_To be written._

## What's New

- **Vulnerability aliases.** A vulnerability record now carries the other identifiers it is known by (`aliases`), such as the CVE id of a GHSA advisory. They come from OSV `aliases`, CycloneDX `vulnerabilities[].references` and SPDX 3 external identifiers. The field is omitted from JSON when empty.

## Bug Fixes

- **`query --affected-by CVE-…` missed advisories filed under a GHSA id.** It compared ids only; it now matches aliases too.
- **KEV, EPSS and VEX missed vulnerabilities filed under a GHSA id.** OSV reports npm, PyPI and Go advisories under their GHSA id and lists the CVE as an alias. KEV and EPSS are keyed by CVE id and VEX statements usually name the CVE, so `--fail-on-kev` exited `0` for an actively exploited vulnerability, EPSS scores were missing, and a VEX statement did not apply. All three now match on the id or any alias; when several CVE aliases have an EPSS score, the highest is kept.
- **Names that sound alike were treated as one package.** A shared Soundex code alone scored `0.85`, exactly the `balanced` threshold, so `glob` → `gulp` and `lodash` → `lodahs` were reported as one modified component and the new package's vulnerabilities as persistent. Soundex agreement is still shown in `--explain-matches` but no longer adds to the score.
- **OSV enrichment listed one vulnerability twice.** A component that already listed a CVE gained a second entry when OSV reported the same vulnerability under its GHSA id. The existing entry now keeps its id and gains the alias.

## Upgrade notes

These behaviors changed in this release.

- **`strict` is the default matching preset.** The fuzzy threshold rises from `0.85` to `0.95`. Similar names of different packages are no longer paired: `request` → `requests`, `cross-env` → `crossenv`, `babel-core` → `babel-cli` and `eslint-plugin-import` → `eslint-plugin-react` were each reported as one modified component and are now one removed and one added. Spelling variants of one package (`foo_bar` → `foo-bar`, `Newtonsoft.Json` → `newtonsoft.json`) are still paired. A diff can therefore report more added and removed components, and more introduced vulnerabilities, than v0.4.0 did for the same inputs. Pass `--fuzzy-preset balanced`, or set `matching.fuzzy_preset: balanced` in the config file, for the old threshold. The same default applies to `diff-multi`, `timeline`, `matrix`, `watch` and the library's `DiffEngine::new()` and `FuzzyMatchConfig::default()`.
- **A config file written by `config init` pins the old preset.** It contains `fuzzy_preset: balanced`, which still takes effect. Change the line to `strict`, or delete it, to get the new default. Files generated from this release on say `strict`.
- **The `security` and `ci-cd` config presets use `strict` matching at `0.95`.** `security` used to lower it to `0.9` and `ci-cd` used `balanced`; neither is looser than a plain run now.
- **`--fail-on-kev` can trip where it did not before.** A vulnerability whose id is not a CVE is now checked against KEV through its CVE aliases. A build that exited `0` with a KEV-listed vulnerability under a GHSA id now exits `6`.
