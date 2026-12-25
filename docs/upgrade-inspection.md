# Inspect an upgrade

Use a build containing these commands to review one integration on standard input.
Inspect reads literal commands, simple config sections and a limited set of consumer
identifiers. It does not run the workflow, consult the project configuration, write
a cache, or approve an upgrade. The [migration guide](MIGRATING-0.5.md) describes
the behavior behind each finding.

~~~sh
sbom-tools doctor < Cargo.toml
sbom-tools migrate inspect --from 0.4.0 --to 0.5.0 < workflow.yml
~~~

For example, pipe the following single line into the second command.

~~~sh
sbom-tools view a.json --severity high --fail-on-vuln
~~~

Review LOOSER. A medium finding alone can stop failing this gate. Check whether
the release policy covers every severity before deciding to keep the filter.

## Output contract

Both commands write one schema 1 JSON object after successful argument parsing.
Exit 1 requests review. Exit 3 means unknown, including partial analysis. Doctor
always returns 3 because version hints alone cannot establish the installed binary.
No inspection result exits 0. Help and argument errors keep normal CLI behavior.

The object contains schema, state, edge, version_hints, unresolved and findings.
Each finding has a stable id, first one-based line, command context, evidence class,
possible effect, suggested action and a reference relative to the v0.5.0 tree.
Results are sorted by line then ID and retain one example per family. An unknown
result can still carry useful findings. Values from the input are never echoed.

## Scope

Supply UTF-8 text up to 1 MiB, 16,384 lines, 16 KiB per line and 512 tokens per
command. Use literal sbom-tools invocations with space-separated tokens, simple
run steps, or top-level YAML sections with indented scalar keys. Doctor recognizes
exact Cargo pins and the upstream v2 action hint. Treat every consumer identifier
match as a prompt to inspect the surrounding code.

This is a conservative line scanner. It does not parse the full shell, YAML,
TOML or Rust grammars, validate every argument, resolve wrappers, infer an
effective configuration or compare runtime outcomes. Quotes, expressions,
unrecognized statements and compound commands can yield unknown or incomplete
matches. A review result only describes the detected candidates. Check unlisted
changes manually, including defaults, inherited settings and policy decisions.
For trusted source settings verify who controls the file separately.
