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

- **`--fail-on-kev` can trip where it did not before.** A vulnerability whose id is not a CVE is now checked against KEV through its CVE aliases. A build that exited `0` with a KEV-listed vulnerability under a GHSA id now exits `6`.
