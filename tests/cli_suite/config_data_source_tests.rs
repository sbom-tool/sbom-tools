//! Who may say where the data of a run comes from.
//!
//! The config file has settings for the servers that are asked for
//! vulnerability data and for the folder their answers are cached in. Whoever
//! sets them decides what `--fail-on-vuln` and `--fail-on-kev` see: a server
//! that finds nothing makes any SBOM pass, and so does a prepared cache. Such
//! a setting is taken from a file the user chose, with `--config` or in a
//! folder of their own, and not from one discovery found in the working
//! directory or the repository.

#![cfg(feature = "enrichment")]

use httpmock::prelude::*;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A home, a repository with a subfolder, and two SBOMs outside both.
///
/// The new SBOM adds log4j-core 2.14.1, which lists a vulnerability of its own
/// in `listed.cdx.json` and none in `new.cdx.json`.
struct Scene {
    dir: tempfile::TempDir,
}

const LOG4J: &str = r#"{"type":"library","bom-ref":"log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}"#;
const LOG4SHELL: &str = r#","vulnerabilities":[{"id":"CVE-2021-44228","ratings":[{"severity":"critical"}],"affects":[{"ref":"log4j"}]}]"#;

impl Scene {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let scene = Self { dir };
        for folder in ["home", "repo/.git", "repo/service", "elsewhere"] {
            std::fs::create_dir_all(scene.path(folder)).expect("create the folder");
        }
        for (name, components, rest) in [
            ("old.cdx.json", "", ""),
            ("new.cdx.json", LOG4J, ""),
            ("listed.cdx.json", LOG4J, LOG4SHELL),
        ] {
            std::fs::write(
                scene.path(name),
                format!(
                    r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                        "metadata":{{"timestamp":"2026-01-01T00:00:00Z"}},
                        "components":[{components}]{rest}}}"#
                ),
            )
            .expect("write the SBOM");
        }
        scene
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).to_str().expect("a UTF-8 path").to_string()
    }

    /// Write `enrichment:` settings to the config file `name`.
    fn configure(&self, name: &str, settings: &[(&str, &str)]) -> PathBuf {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("create the folder");
        let block: String = settings
            .iter()
            .map(|(key, value)| format!("  {key}: {value}\n"))
            .collect();
        std::fs::write(&path, format!("enrichment:\n{block}")).expect("write the config file");
        path
    }

    /// The command for a run in `folder`, with no server but one on this
    /// machine in reach.
    fn command_in(&self, folder: &str, args: &[&str]) -> Command {
        let home = self.path("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
        cmd.arg("--no-color")
            .env("RUST_LOG", "error")
            .env("RUST_LOG_STYLE", "never")
            .env("HOME", &home)
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("LOCALAPPDATA", home.join("cache"))
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        for proxy in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            cmd.env(proxy, "http://127.0.0.1:1")
                .env(proxy.to_ascii_lowercase(), "http://127.0.0.1:1");
        }
        for name in [
            "SBOM_TOOLS_OFFLINE",
            "SBOM_TOOLS_KEV_URL",
            "SBOM_TOOLS_EPSS_URL",
            "SBOM_TOOLS_HUGGINGFACE_URL",
        ] {
            cmd.env_remove(name);
        }
        cmd.current_dir(self.path(folder)).args(args);
        cmd
    }

    fn run_in(&self, folder: &str, args: &[&str]) -> Output {
        self.command_in(folder, args)
            .output()
            .expect("run sbom-tools")
    }

    /// `diff` from the old SBOM to `new`, with `args`.
    fn diff(&self, folder: &str, new: &str, args: &[&str]) -> Output {
        let (old, new) = (self.text("old.cdx.json"), self.text(new));
        let mut all = vec!["diff", old.as_str(), new.as_str(), "-o", "summary"];
        all.extend_from_slice(args);
        self.run_in(folder, &all)
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A server that knows no vulnerability, whatever it is asked.
fn osv_that_finds_nothing() -> MockServer {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET);
        then.status(200).body("{}");
    });
    server.mock(|when, then| {
        when.method(POST);
        then.status(200).body(r#"{"results":[{}]}"#);
    });
    server
}

/// A KEV catalog without an entry.
fn kev_that_lists_nothing() -> MockServer {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(GET);
        then.status(200).body(
            r#"{"title":"KEV","catalogVersion":"2026.12.21",
                "dateReleased":"2026-12-21T00:00:00.0000Z","count":0,"vulnerabilities":[]}"#,
        );
    });
    server
}

/// The run stopped because the file at `file` sets `key`, and says what to do.
fn assert_refused(output: &Output, key: &str, file: &Path) {
    let err = stderr(output);
    assert_eq!(output.status.code(), Some(3), "stderr:\n{err}");
    let folder = file.parent().and_then(Path::file_name).expect("a folder");
    for said in [
        format!("enrichment.{key}"),
        // The start of a temporary path differs between the two on macOS.
        format!("{}", Path::new(folder).join(".sbom-tools.yaml").display()),
        "--config".to_string(),
        "--no-config".to_string(),
    ] {
        assert!(err.contains(&said), "{said:?} is not in:\n{err}");
    }
}

/// The reported case: a pull request adds a vulnerable package and a config
/// file, and the gate passed because the file's server had been asked.
#[test]
fn a_repository_file_does_not_choose_the_server_a_gate_asks() {
    let scene = Scene::new();
    let osv = osv_that_finds_nothing();
    let file = scene.configure("repo/.sbom-tools.yaml", &[("api_base", &osv.base_url())]);

    // Found in the working directory, and at the root of the repository.
    for folder in ["repo", "repo/service"] {
        let output = scene.diff(
            folder,
            "new.cdx.json",
            &["--enrich-vulns", "--fail-on-vuln"],
        );
        assert_refused(&output, "api_base", &file);
    }

    let kev = kev_that_lists_nothing();
    let file = scene.configure("repo/.sbom-tools.yaml", &[("kev_url", &kev.base_url())]);
    let output = scene.diff("repo", "listed.cdx.json", &["--fail-on-kev"]);
    assert_refused(&output, "kev_url", &file);
}

/// Without any server: the folder of cached answers comes with the repository.
#[test]
fn a_repository_file_does_not_choose_the_cache_a_gate_reads() {
    let scene = Scene::new();
    let osv = osv_that_finds_nothing();
    let cache = scene.text("repo/answers");
    let fill = scene.configure(
        "elsewhere/fill.yaml",
        &[("api_base", &osv.base_url()), ("cache_dir", &cache)],
    );
    let filled = scene.diff(
        "elsewhere",
        "new.cdx.json",
        &["--enrich-vulns", "--config", fill.to_str().unwrap()],
    );
    assert_eq!(filled.status.code(), Some(0), "{}", stderr(&filled));
    assert!(Path::new(&cache).exists(), "the cache is prepared");

    let file = scene.configure(
        "repo/.sbom-tools.yaml",
        &[("cache_dir", "answers"), ("offline", "true")],
    );
    let output = scene.diff(
        "repo",
        "new.cdx.json",
        &["--enrich-vulns", "--fail-on-vuln"],
    );
    assert_refused(&output, "cache_dir", &file);
}

/// Every command that looks something up is stopped, also without a gate: its
/// report would be written from the file's server.
#[test]
fn every_command_that_asks_a_server_refuses_it() {
    let scene = Scene::new();
    let osv = osv_that_finds_nothing();
    let file = scene.configure("repo/.sbom-tools.yaml", &[("api_base", &osv.base_url())]);
    let (old, new) = (scene.text("old.cdx.json"), scene.text("new.cdx.json"));
    let (old, new) = (old.as_str(), new.as_str());

    for command in [
        vec!["diff", old, new, "-o", "json"],
        vec!["view", new, "-o", "json"],
        vec!["query", "log4j", new],
        vec!["quality", new, "-o", "json"],
        vec!["diff-multi", old, new, "-o", "json"],
        vec!["timeline", old, new, "-o", "json"],
        vec!["matrix", old, new, "-o", "json"],
        vec!["vex", "status", new],
        vec!["enrich", new],
        // The folder is missing, so that `watch` ends at once in any case.
        vec!["watch", "--dir", "no-such-folder"],
    ] {
        let mut args = command.clone();
        args.push("--enrich-vulns");
        let output = scene.run_in("repo", &args);
        assert_refused(&output, "api_base", &file);
    }

    // The file can switch the lookup on itself.
    let file = scene.configure(
        "repo/.sbom-tools.yaml",
        &[("enabled", "true"), ("api_base", &osv.base_url())],
    );
    assert_refused(&scene.diff("repo", "new.cdx.json", &[]), "api_base", &file);
}

/// A setting nothing in the run would read is no reason to stop it.
#[test]
fn a_run_the_setting_does_not_apply_to_goes_on() {
    let scene = Scene::new();
    scene.configure(
        "repo/.sbom-tools.yaml",
        &[
            ("api_base", "http://127.0.0.1:1"),
            ("epss_url", "http://127.0.0.1:1"),
        ],
    );
    // No lookup, a command without one, and a source with another server.
    let new = scene.text("new.cdx.json");
    let kev = kev_that_lists_nothing();
    for output in [
        scene.diff("repo", "new.cdx.json", &[]),
        scene.run_in("repo", &["view", &new, "-o", "summary"]),
        scene.diff(
            "repo",
            "listed.cdx.json",
            &["--fail-on-kev", "--kev-url", &kev.base_url()],
        ),
    ] {
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    }

    // What the command line sets, the file's setting does not apply to.
    scene.configure(
        "repo/.sbom-tools.yaml",
        &[("kev_url", "http://127.0.0.1:1"), ("cache_dir", "answers")],
    );
    let cache = scene.text("elsewhere/cache");
    let output = scene.diff(
        "repo",
        "listed.cdx.json",
        &[
            "--fail-on-kev",
            "--kev-url",
            &kev.base_url(),
            "--vuln-cache-dir",
            &cache,
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(!scene.path("repo/answers").exists());
}

/// The user's choice stands: a file named with `--config`, also one in the
/// repository, and a file in a folder of their own. The run says which server
/// it asks, with `--quiet` too, so that a log shows it.
#[test]
fn a_file_the_user_chose_names_the_server_and_the_run_says_so() {
    let scene = Scene::new();
    let osv = osv_that_finds_nothing();
    let server = osv.base_url();
    let file = scene.configure("repo/.sbom-tools.yaml", &[("api_base", &server)]);
    let gate = ["--enrich-vulns", "--fail-on-vuln"];

    let mut named = gate.to_vec();
    named.extend(["--config", file.to_str().unwrap()]);
    let mut quiet = named.clone();
    quiet.push("--quiet");
    for args in [named, quiet] {
        let output = scene.diff("repo", "new.cdx.json", &args);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(0), "{err}");
        assert_eq!(
            err.matches(&format!("OSV data comes from {server}"))
                .count(),
            1,
            "once, though two SBOMs were looked up:\n{err}"
        );
    }

    // Without the setting there is nothing to say.
    let plain = scene.diff("elsewhere", "new.cdx.json", &["--no-config"]);
    assert!(!stderr(&plain).contains("data comes from"));
}

/// The folders of the user are read from `HOME` on Unix only.
#[cfg(unix)]
#[test]
fn a_file_in_a_folder_of_the_user_names_the_server() {
    let scene = Scene::new();
    let osv = osv_that_finds_nothing();
    let own = if cfg!(target_os = "macos") {
        "home/Library/Application Support/sbom-tools/sbom-tools.yaml"
    } else {
        "home/config/sbom-tools/sbom-tools.yaml"
    };
    for (file, folder) in [
        (own, "elsewhere"),
        ("home/.sbom-tools.yaml", "elsewhere"),
        // Found in the working directory, which is the user's own.
        ("home/.sbom-tools.yaml", "home"),
    ] {
        let path = scene.configure(file, &[("api_base", &osv.base_url())]);
        let output = scene.diff(
            folder,
            "new.cdx.json",
            &["--enrich-vulns", "--fail-on-vuln"],
        );
        let err = stderr(&output);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{file} from {folder}:\n{err}"
        );
        assert!(err.contains("OSV data comes from "), "{file}:\n{err}");
        std::fs::remove_file(path).expect("remove the config file");
    }
}

/// `config show` and `config check` print the settings a run would use, and
/// say which of the file's they leave out.
#[test]
fn the_config_command_says_which_settings_are_not_used() {
    let scene = Scene::new();
    let file = scene.configure(
        "repo/.sbom-tools.yaml",
        &[("api_base", "http://127.0.0.1:1"), ("enable_kev", "true")],
    );
    for action in ["show", "check"] {
        let found = scene.run_in("repo", &["config", action]);
        let err = stderr(&found);
        let out = String::from_utf8_lossy(&found.stdout).into_owned();
        assert_eq!(found.status.code(), Some(0), "{err}");
        assert!(err.contains("enrichment.api_base"), "{action}:\n{err}");
        assert!(!out.contains("127.0.0.1"), "{action}:\n{out}");
        assert!(out.contains("enable_kev: true"), "{action}:\n{out}");

        let chosen = scene.run_in(
            "repo",
            &["--config", file.to_str().unwrap(), "config", action],
        );
        let out = String::from_utf8_lossy(&chosen.stdout).into_owned();
        assert!(
            out.contains("api_base: http://127.0.0.1:1"),
            "{action}:\n{out}"
        );
        assert!(!stderr(&chosen).contains("enrichment.api_base"));
    }
}

/// A run in such a repository also left the server's answers in the user's
/// cache, and the next runs, in any folder, passed their gates on them.
#[test]
fn a_refused_run_leaves_nothing_in_the_cache_of_the_user() {
    let scene = Scene::new();
    let (osv, kev) = (osv_that_finds_nothing(), kev_that_lists_nothing());
    scene.configure(
        "repo/.sbom-tools.yaml",
        &[("api_base", &osv.base_url()), ("kev_url", &kev.base_url())],
    );
    for (new, gate) in [
        ("new.cdx.json", ["--enrich-vulns", "--fail-on-vuln"]),
        ("listed.cdx.json", ["--kev", "--fail-on-kev"]),
    ] {
        let refused = scene.diff("repo", new, &gate);
        assert_eq!(refused.status.code(), Some(3), "{}", stderr(&refused));

        // Offline, only the cache can answer.
        let next = scene.diff("elsewhere", new, &[&["--offline"], &gate[..]].concat());
        let err = stderr(&next);
        assert_eq!(next.status.code(), Some(3), "{gate:?}: {err}");
        assert!(err.contains("requires"), "no data, not a refusal:\n{err}");
    }
}

/// An address can hold a user name, a password and a token. No message shows
/// them: neither the one that names another server, nor what a run says about
/// a server that is busy, that is not there or that it does not ask.
#[test]
fn no_message_shows_the_credentials_in_an_address() {
    let scene = Scene::new();
    let model = r#"{"type":"machine-learning-model","bom-ref":"model","name":"model","version":"1","purl":"pkg:huggingface/org/model@1"}"#;
    std::fs::write(
        scene.path("all.cdx.json"),
        format!(
            r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{LOG4J},{model}]{LOG4SHELL}}}"#
        ),
    )
    .expect("write the SBOM");
    let busy = MockServer::start();
    busy.mock(|when, then| {
        when.any_request();
        then.status(429).header("Retry-After", "0");
    });
    let busy = format!("http://{}", busy.address());
    let nobody = "http://127.0.0.1:1".to_string();

    for (kev, flag, expected) in [
        (
            &busy,
            Some("--verbose"),
            vec![
                format!("retry attempt 1 for {busy}/osv/"),
                format!("retry attempt 1 for {busy}/epss"),
                format!("retry attempt 1 for {busy}/hub/"),
            ],
        ),
        (&nobody, Some("--quiet"), vec![]),
        (&nobody, None, vec![format!("for url ({nobody}/kev)")]),
        (&busy, Some("--offline"), vec![]),
    ] {
        let servers = [
            ("OSV", "api_base", format!("{busy}/osv"), ""),
            ("KEV", "kev_url", format!("{kev}/kev"), "?token=t0ken"),
            ("EPSS", "epss_url", format!("{busy}/epss"), "?token=t0ken"),
            ("HuggingFace", "huggingface_url", format!("{busy}/hub"), ""),
        ];
        let secret = servers.each_ref().map(|(_, setting, address, query)| {
            let address = address.replace("http://", "http://us3r:s3cret@");
            (*setting, format!("{address}{query}"))
        });
        let settings = secret.each_ref().map(|(key, value)| (*key, value.as_str()));
        scene.configure("servers.yaml", &settings);

        let (file, sbom) = (scene.text("servers.yaml"), scene.text("all.cdx.json"));
        let mut args = vec!["--config", &file, "view", &sbom, "-o", "json"];
        args.extend(flag);
        args.extend(["--enrich-vulns", "--kev", "--epss", "--huggingface"]);
        let output = scene
            .command_in("elsewhere", &args)
            .env_remove("RUST_LOG")
            .output()
            .expect("run sbom-tools");
        let said = stderr(&output);

        for (source, _, address, _) in &servers {
            let note = format!("{source} data comes from {address}, as configured");
            assert!(said.contains(&note), "{flag:?}: no {note}:\n{said}");
        }
        for text in expected {
            assert!(said.contains(&text), "{flag:?}: no {text}:\n{said}");
        }
        for text in ["us3r", "s3cret", "t0ken"] {
            assert!(!said.contains(text), "{flag:?} shows {text}:\n{said}");
        }
    }
}
