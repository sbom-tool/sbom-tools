//! `query` over the SBOMs of a fleet: files that share a name, a broken file,
//! a limit, and a first argument that can be a pattern or a file.

use super::sandbox::{LODASH, LOG4J, Run, Sandbox, npm};

fn json(run: &Run) -> serde_json::Value {
    serde_json::from_str(&run.stdout).unwrap_or_else(|e| panic!("{e}: {}", run.stdout))
}

/// `a/sbom.json` and `b/sbom.json` were both "sbom", in the column that is
/// there to tell them apart. `--group-by-sbom` looks components up by that
/// name, and listed each SBOM's components under the other one too.
#[test]
fn sboms_with_the_same_file_name_are_told_apart() {
    let sandbox = Sandbox::new();
    let (only_a, only_b) = (npm("only-a", "1.0.0"), npm("only-b", "1.0.0"));
    sandbox.sbom("a/sbom.json", &[LODASH, &only_a], "");
    sandbox.sbom("b/sbom.json", &[LODASH, &only_b], "");
    let query = |rest: &[&str]| {
        let args = [
            &["query", "--ecosystem", "npm", "a/sbom.json", "b/sbom.json"],
            rest,
        ]
        .concat();
        let run = sandbox.run(&args);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run
    };

    let table = query(&[]).stdout;
    let row = |name: &str| {
        table
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("no {name} in {table}"))
    };
    assert!(row("lodash").ends_with(" a/sbom, b/sbom"), "{table}");
    assert!(row("only-a").ends_with(" a/sbom"), "{table}");
    assert!(row("only-b").ends_with(" b/sbom"), "{table}");

    let grouped = query(&["--group-by-sbom"]).stdout;
    let (first, second) = grouped.split_once("── b/sbom").expect("two groups");
    assert!(
        first.contains("── a/sbom (2 matches / 2 components)"),
        "{grouped}"
    );
    assert!(
        first.contains("only-a") && !first.contains("only-b"),
        "{grouped}"
    );
    assert!(
        second.contains("only-b") && !second.contains("only-a"),
        "{grouped}"
    );
    assert!(
        first.contains("lodash") && second.contains("lodash"),
        "{grouped}"
    );

    let csv = query(&["-o", "csv"]).stdout;
    assert!(csv.contains("a/sbom; b/sbom"), "{csv}");
}

/// An SBOM that lists a component twice is still one place it is found in.
#[test]
fn a_component_listed_twice_is_found_in_one_sbom() {
    let sandbox = Sandbox::new();
    // Without a purl, the reference is all that tells the two apart.
    let listed = |reference: &str| {
        format!(
            r#"{{"type":"library","bom-ref":"{reference}","name":"inhouse","version":"1.0.0"}}"#
        )
    };
    sandbox.sbom("a.cdx.json", &[&listed("one"), &listed("two")], "");
    let run = sandbox.run(&["query", "inhouse", "a.cdx.json", "-o", "json"]);
    let result = json(&run);
    assert_eq!(
        result["matches"].as_array().map(Vec::len),
        Some(1),
        "{result}"
    );
    assert_eq!(
        result["matches"][0]["found_in"].as_array().map(Vec::len),
        Some(1),
        "{result}"
    );
}

/// One broken file ended the run before it had searched any other. The
/// result of the others is printed now, and the exit code is still that of an
/// error: "no match" would be a guess for the file nobody could read.
#[test]
fn a_file_that_cannot_be_read_does_not_hide_the_others() {
    let sandbox = Sandbox::new();
    sandbox.sbom("a.cdx.json", &[LODASH], "");
    sandbox.write("broken.cdx.json", r#"{"bomFormat":"CycloneDX","#);
    sandbox.sbom("c.cdx.json", &[LODASH, LOG4J], "");
    let files = ["a.cdx.json", "broken.cdx.json", "c.cdx.json"];

    let run = sandbox.run(&[&["query", "lodash"], files.as_slice()].concat());
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert!(run.stdout.contains("a.cdx, c.cdx"), "{}", run.stdout);
    assert!(
        run.stdout.contains("1 component found across 2 SBOMs"),
        "{}",
        run.stdout
    );
    assert!(
        run.stderr
            .contains("Error: 1 of 3 SBOMs could not be read, and the result is without it:"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("\n  broken.cdx.json: "),
        "{}",
        run.stderr
    );

    // A search without a match is not "no match" either.
    let run = sandbox.run(&[&["query", "nothing-like-it"], files.as_slice()].concat());
    assert_eq!(run.code, Some(3), "{}", run.stderr);

    let run = sandbox.run(&[&["query", "lodash", "-o", "json"], files.as_slice()].concat());
    let result = json(&run);
    assert_eq!(result["sboms_searched"], 2, "{result}");
    assert_eq!(
        result["unreadable"][0]["path"], "broken.cdx.json",
        "{result}"
    );
    assert!(result["unreadable"][0]["error"].is_string(), "{result}");

    let whole = json(&sandbox.run(&["query", "lodash", "a.cdx.json", "-o", "json"]));
    assert!(whole.get("unreadable").is_none(), "{whole}");
}

#[test]
fn without_any_readable_sbom_there_is_no_result() {
    let sandbox = Sandbox::new();
    sandbox.write("one.cdx.json", "{");
    sandbox.write("two.cdx.json", "{");
    for files in [&["one.cdx.json"][..], &["one.cdx.json", "two.cdx.json"]] {
        let run = sandbox.run(&[&["query", "lodash"], files].concat());
        assert_eq!(run.code, Some(3), "{}", run.stderr);
        assert_eq!(run.stdout, "", "{files:?}");
        for file in files {
            assert!(run.stderr.contains(file), "{file}: {}", run.stderr);
        }
    }
}

/// `--limit 1` said "1 components found" when 8 matched, and `--limit 0`
/// exited with 1, "no match".
#[test]
fn a_limit_does_not_change_what_was_found() {
    let sandbox = Sandbox::new();
    let components: Vec<String> = (1..=8).map(|n| npm(&format!("lib-{n}"), "1.0.0")).collect();
    let components: Vec<&str> = components.iter().map(String::as_str).collect();
    sandbox.sbom("a.cdx.json", &components, "");
    for (limit, shown, footer) in [
        (
            "0",
            0,
            "8 components found across 1 SBOM, showing none (--limit)",
        ),
        (
            "3",
            3,
            "8 components found across 1 SBOM, showing the first 3 (--limit)",
        ),
        ("8", 8, "8 components found across 1 SBOM\n"),
        ("20", 8, "8 components found across 1 SBOM\n"),
    ] {
        let args = ["query", "lib-", "a.cdx.json", "--limit", limit];
        let table = sandbox.run(&args);
        assert_eq!(table.code, Some(0), "--limit {limit}: {}", table.stderr);
        assert!(
            table.stdout.contains(footer),
            "--limit {limit}: {}",
            table.stdout
        );

        let run = sandbox.run(&[args.as_slice(), &["-o", "json"]].concat());
        assert_eq!(run.code, Some(0), "--limit {limit}: {}", run.stderr);
        let result = json(&run);
        assert_eq!(result["total_matches"], 8, "--limit {limit}");
        assert_eq!(
            result["matches"].as_array().map(Vec::len),
            Some(shown),
            "--limit {limit}"
        );
    }
}

/// A package name can look like a path or a file. The run took these for
/// files and ended with "No query filters specified".
#[test]
fn a_package_name_that_looks_like_a_file_is_searched_for() {
    let sandbox = Sandbox::new();
    let component = |name: &str, purl: &str| {
        format!(
            r#"{{"type":"library","bom-ref":"{purl}","name":"{name}","version":"1.0.0","purl":"{purl}"}}"#
        )
    };
    sandbox.sbom(
        "a.cdx.json",
        &[
            &component("@angular/core", "pkg:npm/%40angular/core@1.0.0"),
            &component("Newtonsoft.Json", "pkg:nuget/Newtonsoft.Json@1.0.0"),
            &component(
                "github.com/spf13/cobra",
                "pkg:golang/github.com/spf13/cobra@1.0.0",
            ),
            &component("chart.js", "pkg:npm/chart.js@1.0.0"),
        ],
        "",
    );
    // Not a misspelled `chart.json`.
    sandbox.sbom("chart.json", &[LODASH], "");
    for (pattern, name) in [
        ("@angular/core", "@angular/core"),
        ("pkg:npm/%40angular", "@angular/core"),
        ("Newtonsoft.Json", "Newtonsoft.Json"),
        ("github.com/spf13/cobra", "github.com/spf13/cobra"),
        ("chart.js", "chart.js"),
    ] {
        let run = sandbox.run(&["query", pattern, "a.cdx.json", "-o", "json"]);
        assert_eq!(run.code, Some(0), "{pattern}: {}", run.stderr);
        let result = json(&run);
        assert_eq!(result["total_matches"], 1, "{pattern}: {result}");
        assert_eq!(result["matches"][0]["name"], name, "{pattern}: {result}");
    }
    // A file of that name is that file, whatever else it could be.
    sandbox.sbom("Newtonsoft.Json", &[LODASH], "");
    let run = sandbox.run(&["query", "Newtonsoft.Json", "--name", "lodash", "-o", "json"]);
    assert_eq!(json(&run)["total_matches"], 1, "{}", run.stderr);
}

/// `query app.jsn web.json` searched `web.json` for the text "app.jsn" and
/// answered "0 components found".
#[test]
fn a_mistyped_file_name_is_not_searched_for() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.json", &[LODASH], "");
    sandbox.sbom("web.json", &[LODASH], "");

    for typed in ["app.jsn", "ap.jsn", "app.jsno"] {
        let run = sandbox.run(&["query", typed, "web.json"]);
        assert_eq!(run.code, Some(3), "{typed}: {}", run.stderr);
        assert_eq!(run.stdout, "", "{typed}");
        let expected = format!("there is no file {typed}. Did you mean app.json?");
        assert!(run.stderr.contains(&expected), "{typed}: {}", run.stderr);
        assert!(
            run.stderr.contains(&format!("--name {typed}")),
            "{}",
            run.stderr
        );
    }

    // With the right extension it is a file for certain, one that is missing.
    let run = sandbox.run(&["query", "ap.json", "web.json"]);
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert!(
        run.stderr
            .contains("there is no file ap.json (did you mean app.json?)"),
        "{}",
        run.stderr
    );
    let run = sandbox.run(&["query", "ap.json", "web.json", "--name", "lodash"]);
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert!(
        run.stdout.contains("1 component found across 1 SBOM"),
        "{}",
        run.stdout
    );
    assert!(run.stderr.contains("\n  ap.json: "), "{}", run.stderr);

    // Nothing is near this one: the search is made, and says what it did.
    let run = sandbox.run(&["query", "service.jsn", "web.json"]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(
        run.stderr
            .contains("Warning: there is no file service.jsn, so it was the text to search for"),
        "{}",
        run.stderr
    );
    let run = sandbox.run(&["-q", "query", "log4j", "web.json"]);
    assert_eq!((run.code, run.stderr.as_str()), (Some(1), ""));
}
