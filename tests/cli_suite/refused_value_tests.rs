//! A value that names nothing is refused, or said to have named nothing.
//!
//! `tailor --include-types nonsense` wrote an SBOM without components and
//! exited 0. `diff --graph-relations DependsOn`, the example of its own help,
//! compared no relationship at all. A matching rules file with a mistyped key
//! was read without the key, one with a pattern that does not compile stopped
//! `diff` and not the multi-SBOM commands, and five commands took
//! `--matching-rules` and never read it.

use super::sandbox::{LODASH, LOG4J, Run, Sandbox, npm};
use serde_json::Value;

/// A PyPI package, a crypto algorithm and an npm application.
const REQUESTS: &str = r#"{"type":"library","bom-ref":"requests","name":"requests","version":"2.0.0","purl":"pkg:pypi/requests@2.0.0"}"#;
const AES: &str = r#"{"type":"cryptographic-asset","bom-ref":"aes","name":"AES-256-GCM","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae"}}}"#;
const APP: &str = r#"{"type":"application","bom-ref":"app","name":"app","version":"1.0","purl":"pkg:npm/app@1.0"}"#;

fn json(run: &Run, what: &str) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("{what}: no JSON ({e}): {} {}", run.stdout, run.stderr))
}

/// The names under `list`, sorted.
fn names(list: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = list
        .as_array()
        .map(|all| all.iter().filter_map(|c| c["name"].as_str()).collect())
        .unwrap_or_default();
    names.sort_unstable();
    names
}

/// Each of `parts` is in what the run said on stderr.
fn assert_says(run: &Run, what: &str, parts: &[&str]) {
    for part in parts {
        assert!(
            run.stderr.contains(part),
            "{what}: no {part:?} in {}",
            run.stderr
        );
    }
}

// ---------------------------------------------------------------------------
// tailor
// ---------------------------------------------------------------------------

fn mixed() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.sbom("mixed.cdx.json", &[APP, LODASH, REQUESTS, AES], "");
    sandbox
}

#[test]
fn tailor_refuses_a_component_type_that_does_not_exist() {
    let sandbox = mixed();
    for types in [
        "nonsense",
        "library,nonsense",
        "librarys",
        "nonsense,library",
    ] {
        let run = sandbox.run(&[
            "tailor",
            "mixed.cdx.json",
            "--include-types",
            types,
            "-O",
            "out.json",
        ]);
        assert_eq!(run.code, Some(3), "{types}: {}", run.stderr);
        assert_says(
            &run,
            types,
            &["--include-types", "application", "cryptographic"],
        );
        assert!(
            !sandbox.path().join("out.json").exists(),
            "{types}: wrote a file"
        );
    }
    // A list that names no type, from an unset variable say, kept nothing.
    for types in ["", ",", " "] {
        let run = sandbox.run(&["tailor", "mixed.cdx.json", "--include-types", types]);
        assert_eq!(run.code, Some(3), "{types:?}: {}", run.stderr);
        assert_says(&run, types, &["--include-types"]);
    }
}

#[test]
fn tailor_takes_every_spelling_of_a_component_type() {
    let sandbox = mixed();
    for (types, expected) in [
        ("library", &["lodash", "requests"][..]),
        ("Library", &["lodash", "requests"]),
        ("library,", &["lodash", "requests"]),
        ("cryptographic-asset", &["AES-256-GCM"]),
        ("CryptographicAsset", &["AES-256-GCM"]),
        ("cryptographic,application", &["AES-256-GCM", "app"]),
    ] {
        let run = sandbox.run(&["-q", "tailor", "mixed.cdx.json", "--include-types", types]);
        assert_eq!(run.code, Some(0), "{types}: {}", run.stderr);
        assert_eq!(run.stderr, "", "{types}");
        assert_eq!(names(&json(&run, types)["components"]), expected, "{types}");
    }
}

/// A type that some SBOM format has is one the SBOM at hand need not have,
/// and one that it has need not be in a list of ours.
#[test]
fn tailor_takes_the_types_of_every_format_and_those_of_the_sbom() {
    let sandbox = mixed();
    // SPDX package purposes
    for types in [
        "source",
        "archive",
        "install",
        "documentation",
        "operating_system",
    ] {
        let run = sandbox.run(&["-q", "tailor", "mixed.cdx.json", "--include-types", types]);
        assert_eq!(run.code, Some(0), "{types}: {}", run.stderr);
        assert_says(&run, types, &["Warning", "no component"]);
    }
    let odd = r#"{"type":"hologram","bom-ref":"odd","name":"odd","version":"1.0"}"#;
    sandbox.sbom("odd.cdx.json", &[LODASH, odd], "");
    let run = sandbox.run(&[
        "-q",
        "tailor",
        "odd.cdx.json",
        "--include-types",
        "hologram",
    ]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(names(&json(&run, "hologram")["components"]), ["odd"]);
}

/// An SBOM that lost all its components is written, and said to be empty.
#[test]
fn tailor_says_that_no_component_is_left() {
    let sandbox = mixed();
    for filter in [
        &["--include-name", "zzz*"][..],
        &["--include-types", "firmware"],
        &[
            "--include-types",
            "library",
            "--exclude-ecosystems",
            "npm,pypi",
        ],
    ] {
        let run = sandbox.run(&[&["-q", "tailor", "mixed.cdx.json"], filter].concat());
        assert_eq!(run.code, Some(0), "{filter:?}: {}", run.stderr);
        assert_says(&run, "empty", &["Warning", "no component"]);
        assert_eq!(run.stderr.lines().count(), 1, "{filter:?}: {}", run.stderr);
    }
    // Nothing was lost: the SBOM had none, or one is left.
    sandbox.sbom("empty.cdx.json", &[], "");
    for args in [
        &["-q", "tailor", "empty.cdx.json", "--strip-vulns"][..],
        &["-q", "tailor", "mixed.cdx.json", "--include-name", "lodash"],
    ] {
        let run = sandbox.run(args);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        assert_eq!(run.stderr, "", "{args:?}");
    }
}

// ---------------------------------------------------------------------------
// query
// ---------------------------------------------------------------------------

#[test]
fn query_refuses_a_type_that_does_not_exist() {
    let sandbox = mixed();
    for (option, value, known) in [
        ("--component-type", "nonsense", "machine-learning-model"),
        ("--component-type", "librarys", "library"),
        ("--component-type", "", "library"),
        ("--crypto-type", "nonsense", "certificate"),
        ("--crypto-type", "algorithms", "algorithm"),
        ("--crypto-type", "", "algorithm"),
    ] {
        for format in ["table", "json"] {
            let run = sandbox.run(&["query", option, value, "mixed.cdx.json", "-o", format]);
            assert_eq!(run.code, Some(3), "{option} {value}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{option} {value}");
            assert_says(&run, value, &[option, known]);
        }
    }
}

#[test]
fn query_takes_the_types_it_took() {
    let sandbox = mixed();
    let odd = r#"{"type":"hologram","bom-ref":"odd","name":"odd","version":"1.0"}"#;
    sandbox.sbom("odd.cdx.json", &[LODASH, odd], "");
    for (option, value, matches) in [
        ("--component-type", "library", 2),
        ("--component-type", "Lib", 2),
        ("--component-type", "crypto", 1),
        ("--component-type", "cryptographic-asset", 1),
        ("--component-type", "app", 1),
        ("--component-type", "hologram", 1),
        // Types this SBOM does not have: no match, which is exit 1.
        ("--component-type", "ml", 0),
        ("--component-type", "dataset", 0),
        ("--component-type", "firmware", 0),
        ("--component-type", "source", 0),
        ("--component-type", "device-driver", 0),
        ("--crypto-type", "algo", 1),
        ("--crypto-type", "Algorithm", 1),
        ("--crypto-type", "cert", 0),
        ("--crypto-type", "key", 0),
        ("--crypto-type", "related-crypto-material", 0),
    ] {
        let run = sandbox.run(&[
            "-q",
            "query",
            option,
            value,
            "mixed.cdx.json",
            "odd.cdx.json",
            "-o",
            "json",
        ]);
        let code = i32::from(matches == 0);
        assert_eq!(run.code, Some(code), "{option} {value}: {}", run.stderr);
        assert_eq!(run.stderr, "", "{option} {value}");
        assert_eq!(
            json(&run, value)["total_matches"],
            matches,
            "{option} {value}"
        );
    }
}

// ---------------------------------------------------------------------------
// --graph-relations
// ---------------------------------------------------------------------------

/// `new.cdx.json` moves `leaf` from `lib` to `app`.
fn graphs() -> Sandbox {
    let sandbox = Sandbox::new();
    let components = [npm("app", "1.0"), npm("lib", "1.0"), npm("leaf", "1.0")];
    let components: Vec<&str> = components.iter().map(String::as_str).collect();
    for (name, dependencies) in [
        (
            "old.cdx.json",
            r#"{"ref":"app","dependsOn":["lib"]},{"ref":"lib","dependsOn":["leaf"]}"#,
        ),
        (
            "new.cdx.json",
            r#"{"ref":"app","dependsOn":["lib","leaf"]}"#,
        ),
    ] {
        sandbox.sbom(
            name,
            &components,
            &format!(r#","dependencies":[{dependencies}]"#),
        );
    }
    sandbox
}

/// How many graph changes `diff -o json` counts.
fn graph_changes(run: &Run, what: &str) -> i64 {
    json(run, what)["summary"]["graph_changes"]["total_changes"]
        .as_i64()
        .unwrap_or_else(|| panic!("{what}: no graph changes: {}", run.stdout))
}

#[test]
fn a_relationship_has_one_name_in_every_spelling() {
    let sandbox = graphs();
    let diff = &[
        "-q",
        "diff",
        "old.cdx.json",
        "new.cdx.json",
        "-o",
        "json",
        "--graph-diff",
    ];
    let all = graph_changes(&sandbox.run(diff), "no filter");
    assert!(all > 0, "the graphs differ");
    for relations in [
        "depends-on",
        "DependsOn",
        "dependsOn",
        "DEPENDS_ON",
        // The example of `--help`
        "DependsOn,DevDependsOn",
        " depends-on , contains ,",
        // "Empty = all types"
        "",
    ] {
        let run = sandbox.run(&[&diff[..], &["--graph-relations", relations]].concat());
        assert_eq!(run.code, Some(0), "{relations:?}: {}", run.stderr);
        assert_eq!(graph_changes(&run, relations), all, "{relations:?}");
    }
    // Relationships that exist, and that these SBOMs do not have. The last
    // two are some of SPDX 3 without a counterpart in CycloneDX.
    for relations in ["contains", "TESTED_ON,trained-on", "hasDependencyManifest"] {
        let run = sandbox.run(&[&diff[..], &["--graph-relations", relations]].concat());
        assert_eq!(run.code, Some(0), "{relations}: {}", run.stderr);
        assert_eq!(graph_changes(&run, relations), 0, "{relations}");
    }
}

#[test]
fn a_relationship_that_does_not_exist_is_refused() {
    let sandbox = graphs();
    let graph = &["old.cdx.json", "new.cdx.json", "-o", "json", "--graph-diff"];
    for command in ["diff", "diff-multi", "timeline", "matrix"] {
        for relations in ["nonsense", "depends-on,depend-on"] {
            let run =
                sandbox.run(&[&[command], &graph[..], &["--graph-relations", relations]].concat());
            assert_eq!(run.code, Some(3), "{command} {relations}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{command} {relations}");
            assert_says(
                &run,
                command,
                &["--graph-relations", "depends-on", "contains"],
            );
        }
        // The same names in the config file.
        for (relations, code) in [("[DependsOn]", 0), ("[nonsense]", 3)] {
            sandbox.write(
                "config.yaml",
                format!("graph_diff:\n  enabled: true\n  relation_filter: {relations}\n"),
            );
            let run = sandbox.run(&[&["--config", "config.yaml", command], &graph[..4]].concat());
            assert_eq!(
                run.code,
                Some(code),
                "{command} {relations}: {}",
                run.stderr
            );
            if code == 3 {
                assert_says(&run, command, &["relation_filter", "nonsense"]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Matching rules
// ---------------------------------------------------------------------------

/// `new.cdx.json` has a new version of each of the two npm packages.
fn updates() -> Sandbox {
    let sandbox = Sandbox::new();
    for (name, version) in [("old.cdx.json", "1.0"), ("new.cdx.json", "2.0")] {
        let components = [npm("shipped", version), npm("tooling", version)];
        let components: Vec<&str> = components.iter().map(String::as_str).collect();
        sandbox.sbom(name, &components, "");
    }
    sandbox
}

/// The commands that compare with matching rules.
const COMPARING: [&str; 4] = ["diff", "diff-multi", "timeline", "matrix"];

fn compare_with_rules(sandbox: &Sandbox, command: &str, rules: &str) -> Run {
    sandbox.write("rules.yaml", rules);
    sandbox.run(&[
        "-q",
        command,
        "old.cdx.json",
        "new.cdx.json",
        "-o",
        "json",
        "--matching-rules",
        "rules.yaml",
    ])
}

#[test]
fn a_key_that_a_rules_file_does_not_have_is_refused() {
    let sandbox = updates();
    for (rules, key) in [
        ("exclusion:\n  - 'pkg:npm/tooling'\n", "exclusion"),
        ("exclusions:\n  - patern: 'pkg:npm/tool*'\n", "patern"),
        (
            "equivalences:\n  - canonical: 'pkg:npm/shipped'\n    aliasess: ['pkg:npm/tooling']\n",
            "aliasess",
        ),
        (
            "equivalences:\n  - canonical: 'pkg:npm/shipped'\n    aliases:\n      - patern: 'pkg:npm/tool*'\n",
            "patern",
        ),
    ] {
        for command in COMPARING {
            let run = compare_with_rules(&sandbox, command, rules);
            assert_eq!(run.code, Some(3), "{command} {key}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{command} {key}");
            assert_says(&run, command, &["rules.yaml", key, "expected"]);
        }
    }
}

/// `scope: dev` was read and never applied, so a rule for the npm packages of
/// development took every npm package out of the comparison.
#[test]
fn the_scope_of_an_exclusion_is_refused_and_not_ignored() {
    let sandbox = updates();
    let rules = "exclusions:\n  - ecosystem: npm\n    scope: dev\n    reason: not shipped\n";
    for command in COMPARING {
        let run = compare_with_rules(&sandbox, command, rules);
        assert_eq!(
            run.code,
            Some(3),
            "{command}: {} {}",
            run.stdout,
            run.stderr
        );
        assert_says(&run, command, &["rules.yaml", "scope"]);
    }
}

/// A pattern that does not compile stopped `diff`, and the other three
/// compared without the rules and exited 0.
#[test]
fn a_rule_that_cannot_be_applied_stops_every_comparison() {
    let sandbox = updates();
    for (rules, pattern) in [
        ("exclusions:\n  - regex: '['\n", "'['"),
        (
            "equivalences:\n  - canonical: 'pkg:npm/shipped'\n    aliases:\n      - regex: '(('\n",
            "'(('",
        ),
    ] {
        for command in COMPARING {
            let run = compare_with_rules(&sandbox, command, rules);
            assert_eq!(run.code, Some(3), "{command}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{command}");
            // Which file, and which pattern in it.
            assert_says(&run, command, &["rules.yaml", pattern]);
        }
    }
}

#[test]
fn the_keys_a_rules_file_has_work() {
    let sandbox = updates();
    let every_key = "precedence: most-specific
equivalences:
  - name: a family
    canonical: 'pkg:npm/shipped'
    version_sensitive: true
    aliases:
      - 'pkg:npm/shipped-fork'
      - pattern: 'pkg:npm/shipped-*'
      - regex: '^pkg:npm/shipped2'
      - ecosystem: gem
      - name: shipped-too
exclusions:
  - 'pkg:maven/junit/junit'
  - pattern: 'pkg:npm/tool*'
    ecosystem: npm
    name: tooling
    regex: 'tooling'
    reason: not shipped
";
    let run = compare_with_rules(&sandbox, "diff", every_key);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    // The one key that is read and does nothing says so.
    assert_says(&run, "every key", &["most-specific", "no effect"]);
    assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
    let report = json(&run, "every key");
    assert_eq!(
        names(&report["reports"]["components"]["modified"]),
        ["shipped"],
        "tooling is excluded"
    );
}

/// The rules file that the README shows is one.
#[test]
fn the_rules_file_of_the_readme_is_read() {
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/README.md");
    let readme = std::fs::read_to_string(readme).expect("read the README");
    // Git checks the file out with "\r\n" on Windows.
    let readme = readme.replace("\r\n", "\n");
    let (_, section) = readme.split_once("### Matching rules\n").expect("section");
    let (_, rules) = section.split_once("```yaml\n").expect("example");
    let (rules, _) = rules.split_once("```").expect("end of the example");
    assert!(rules.contains("equivalences:") && rules.contains("exclusions:"));

    let run = compare_with_rules(&updates(), "diff", rules);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.stderr, "", "{rules}");
}

/// `rules.dry_run` checks the rules and applies none. The multi-SBOM commands
/// passed over it and applied them.
#[test]
fn a_dry_run_applies_the_rules_of_no_command() {
    let sandbox = updates();
    let run = |command: &str, config: &str| {
        sandbox.write("config.yaml", config);
        sandbox.run(&[
            "-q",
            "--config",
            "config.yaml",
            command,
            "old.cdx.json",
            "new.cdx.json",
            "-o",
            "json",
        ])
    };
    let applied = "rules:\n  rules_file: rules.yaml\n";
    let dry = &format!("{applied}  dry_run: true\n");
    for (command, result) in
        COMPARING
            .into_iter()
            .zip(["reports", "comparisons", "incremental_diffs", "diffs"])
    {
        sandbox.write("rules.yaml", "exclusions:\n  - 'pkg:npm/tooling'\n");
        let compared = |config: &str| {
            let run = run(command, config);
            assert_eq!(run.code, Some(0), "{command}: {}", run.stderr);
            json(&run, command)[result].clone()
        };
        let without = compared("{}\n");
        assert_ne!(compared(applied), without, "{command}: the rule matters");
        assert_eq!(compared(dry), without, "{command}: a dry run");

        sandbox.write("rules.yaml", "exclusions:\n  - regex: '['\n");
        let broken = run(command, dry);
        assert_eq!(broken.code, Some(3), "{command}: {}", broken.stderr);
    }
}

/// `--matching-rules` is about comparing two SBOMs. These commands compare
/// none by it, took the option all the same and did not even open the file.
#[test]
fn a_command_that_reads_no_matching_rules_says_so() {
    let sandbox = Sandbox::new();
    sandbox.sbom("b.cdx.json", &[LODASH, LOG4J], "");
    let mut commands: Vec<&[&str]> = vec![
        &["view", "b.cdx.json", "-o", "json"],
        &["quality", "b.cdx.json"],
        &["query", "lodash", "b.cdx.json"],
        &["watch", "--dir", ".", "--dry-run"],
    ];
    if cfg!(feature = "enrichment") {
        commands.push(&["enrich", "b.cdx.json"]);
    }
    for command in commands {
        let run = sandbox.run(&[&["-q"], command, &["--matching-rules", "none.yaml"]].concat());
        assert_eq!(run.code, Some(0), "{command:?}: {}", run.stderr);
        assert_says(
            &run,
            command[0],
            &["--matching-rules", "no effect", "next release"],
        );
        assert_eq!(run.stderr.lines().count(), 1, "{command:?}: {}", run.stderr);
        let help = sandbox.run(&[command[0], "--help"]);
        assert!(!help.stdout.contains("--matching-rules"), "{command:?}");
    }
    for command in COMPARING {
        let help = sandbox.run(&[command, "--help"]);
        assert!(help.stdout.contains("--matching-rules"), "{command}");
    }
}
