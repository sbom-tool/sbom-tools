# Quality output

`sbom-tools quality <SBOM> -o json` prints one JSON object, the
`sbom-tools/quality/v1` document. Its schema is
[`schemas/quality/v1.schema.json`](../schemas/quality/v1.schema.json), which
describes every field. The C ABI's `sbom_tools_score_sbom_with_options_json`
and the Go, Swift, Python and Node.js bindings return the same document, byte
for byte (see
[From the C ABI and the bindings](compliance-output.md#from-the-c-abi-and-the-bindings)).

`-o sbomqs-json` is another format with a contract of its own, that of
[sbomqs](STANDARDS_VERSIONS.md#sbomqs-interoperability-quality--o-sbomqs-json),
and `-o sarif` follows SARIF 2.1.0.

## Document

```json
{
  "applicable": true,
  "as_of": "2026-10-12T00:00:00Z",
  "enriched_by": ["osv", "kev"],
  "profile": "standard",
  "report": { "overall_score": 71.25, "grade": "C", "...": "scores, metrics, compliance, recommendations" },
  "sbom": "app.cdx.json",
  "schema": "sbom-tools/quality/v1",
  "subject": {
    "sha256": "be7995c235de8f84244baf2d5cd4a217deb705904ffe2e874647f3e3c0824d96",
    "format": "CycloneDX",
    "spec_version": "1.5",
    "file_name": "app.cdx.json",
    "components": 3,
    "duplicates": { "components": 0, "entries": 0, "conflicts": [] },
    "timestamp_unparsed": false
  },
  "tool": "sbom-tools",
  "version": "0.6.0"
}
```

| Field | Type | Meaning |
|---|---|---|
| `schema` | string | Always `sbom-tools/quality/v1`. |
| `tool`, `version` | string | `sbom-tools`, and the release that wrote the document. |
| `as_of` | string | The instant the SBOM was judged at: `--as-of`, else the wall clock when the SBOM had been read, to the second. RFC 3339 in UTC. |
| `subject` | object | The SBOM that was scored, as in the compliance envelope (see [subject](compliance-output.md#subject)). |
| `enriched_by` | array of strings | The sources whose data was added before the SBOM was scored: `osv`, `kev`, `epss`, `eol`, `staleness`, `huggingface`, `vex`. Absent when there are none. |
| `sbom` | string | The file's name without its directory, `-` for standard input. |
| `profile` | string | The scoring profile, as `--profile` names it. |
| `applicable` | boolean | Whether the profile applied. |
| `report` | object | The scores, the metrics behind them, the profile's compliance check and the recommendations. |

## Which document was scored

`subject.sha256` is the SHA-256 of the bytes that were read, before anything
parsed, normalized or enriched them. It is what `sha256sum app.cdx.json`
prints, whether the SBOM came from a file, from standard input or through the
C ABI. Two files with the same name have different digests, and so have two
layouts of the same SBOM. The bytes are hashed as they were read; the file is
not read a second time.

With `--enrich-vulns`, `--vex` and the other sources, the score is of the SBOM
with their data, which the digest does not cover. `enriched_by` names the
sources that answered; one that failed is not listed. A source that answered
only some of its lookups is listed, and the run says on stderr that its data is
incomplete.

The digest is what the tool says it read. It is not a signature, it does not
prove who made the report or that the report is right, and it gives no
permission for anything. To rely on it, compute the digest of your copy of the
SBOM and compare, and protect the report itself by other means, such as a
signature.

## No score is not a pass

- `report.overall_score` is `null` and `report.grade` is `N/A` exactly when
  `applicable` is `false`: `ai-readiness` on an SBOM without ML components.
  Read neither as a 0 nor as a pass.
- `vulnerability_score`, `lifecycle_score` and `cryptography_score` are `null`
  when the SBOM has no data of that kind. They then have no part in the
  overall score.
- `report.compliance.is_compliant` stays `true` when
  `report.compliance.applicability.status` is `not_applicable`. Read the
  status first.

## Versions

| What | Where | Changes when |
|---|---|---|
| Layout | `schema` | a field is removed, renamed, or given another type or meaning. The next one is `sbom-tools/quality/v2`. |
| Scoring rules | `report.scoring_engine_version` | the same SBOM can get another score. Compare scores only between equal values. |
| Release | `version` | every release. |

A release may **add** fields without changing `schema`, so ignore the fields
you do not know. A reader should check that `schema` is a version it knows, and
refuse the document otherwise.

### Documents of v0.5.0 and older

They have no `schema`, no `as_of` and no `subject`. All their fields are still
there with the same meaning, so a reader of the old layout reads the new one,
unless it refuses unknown fields: such a reader has to allow `schema`, `as_of`,
`subject` and `enriched_by`. Nothing in an old document says which SBOM was
scored. Treat it as unbound, and do not take its `sbom`, which is only a file
name, for an identity.

The library's `generate_quality_json(&report, path)` is not given the SBOM's
bytes, so what it writes is unbound too: it has the `schema`, but no `subject`
and no `as_of`. `generate_quality_json_at` writes the whole document, and the module
`sbom_tools::assessment` takes you from the bytes to it, without touching a
file, the network, the environment or the clock.

## The same input gives the same bytes

The keys are sorted at every level, and lists have a fixed order. The same SBOM,
options, `--as-of` and release give the same bytes, for any number of threads
and through the CLI or the C ABI. Without `--as-of`, the clock is read once per
run, and `as_of` says what it was: pass that value to repeat the run. Enriched
runs also depend on the answers of their sources.

This is not RFC 8785 (JCS): numbers and white space are written differently. To
compare or sign documents, use their bytes as they are, or canonicalize them
yourself.
