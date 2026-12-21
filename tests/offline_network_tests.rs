//! `--offline` means no network call, by any command.
//!
//! The switch was honoured by the enrichment sources only. `watch --webhook`
//! went on posting each change to its URL, and the standards probe
//! (`cra-standards-watch --check-online`, `watch --cra-standards`) went on
//! requesting every catalogue URL. An option that exists to use the network
//! is now refused in offline mode, before anything is sent.

#![cfg(feature = "enrichment")]

use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The exit code of a usage error.
const USAGE_ERROR: i32 = 3;

fn sbom_tools(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
    command
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("cache"))
        .env_remove("SBOM_TOOLS_OFFLINE")
        .arg("--no-config")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Wait for `child` to end by itself, up to `limit`.
fn ended_within(child: &mut Child, limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if child.try_wait().expect("wait").is_some() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// A local address that counts the connections made to it.
struct Webhook {
    url: String,
    connections: mpsc::Receiver<()>,
}

fn webhook() -> Webhook {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/hook", listener.local_addr().expect("address"));
    let (seen, connections) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if seen.send(()).is_err() {
                break;
            }
            // Answer, so that the sender is not left waiting.
            let mut request = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read(&mut request);
            let _ = std::io::Write::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    Webhook { url, connections }
}

/// Run `watch` on a directory with one SBOM, change the SBOM once the watch
/// is up, and return what the command made of it. The command is given
/// `--exit-on-change`, so it ends by itself after the change; one that does
/// not is stopped.
fn watch_one_change(extra: &[&str], offline: bool, webhook: &Webhook) -> Output {
    let home = tempfile::tempdir().expect("home");
    let dir = tempfile::tempdir().expect("watched directory");
    let sbom = dir.path().join("app.cdx.json");
    std::fs::copy("tests/fixtures/demo-old.cdx.json", &sbom).expect("fixture");

    let mut command = sbom_tools(home.path());
    if offline {
        command.arg("--offline");
    }
    command
        .args(["watch", "--dir"])
        .arg(dir.path())
        .args([
            "--interval",
            "100ms",
            "--debounce",
            "0s",
            "--exit-on-change",
        ])
        .args(["--webhook", &webhook.url])
        .args(extra);
    let mut child = command.spawn().expect("start");

    // A command that refuses its options ends at once. One that watches is
    // given a change to report.
    if !ended_within(&mut child, Duration::from_secs(3)) {
        // The new content arrives in one step. Copied over the watched
        // file, it could be read half written: the watch polls every 100 ms
        // here without its debounce, a file it cannot parse is a change that
        // ends it, and it ends without an alert.
        let incoming = dir.path().join("incoming");
        std::fs::copy("tests/fixtures/demo-new.cdx.json", &incoming).expect("new content");
        std::fs::rename(&incoming, &sbom).expect("change");
        if !ended_within(&mut child, Duration::from_secs(30)) {
            child.kill().expect("stop the watch this test started");
        }
    }
    child.wait_with_output().expect("output")
}

/// The harness sees a webhook call when one is made: without `--offline`
/// the change is posted.
#[test]
fn a_watch_posts_a_change_to_its_webhook() {
    let hook = webhook();
    let output = watch_one_change(&[], false, &hook);
    assert!(
        hook.connections
            .recv_timeout(Duration::from_secs(5))
            .is_ok(),
        "no call reached the webhook: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn an_offline_watch_refuses_a_webhook() {
    let hook = webhook();
    let output = watch_one_change(&[], true, &hook);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        hook.connections
            .recv_timeout(Duration::from_millis(500))
            .is_err(),
        "the watch called its webhook in offline mode"
    );
    assert_eq!(output.status.code(), Some(USAGE_ERROR), "{stderr}");
    assert!(
        stderr.contains("--webhook") && stderr.contains("offline"),
        "the message names the option and the mode: {stderr}"
    );
}

/// The environment variable is the same switch.
#[test]
fn offline_by_the_environment_refuses_a_webhook_too() {
    let hook = webhook();
    let home = tempfile::tempdir().expect("home");
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(
        "tests/fixtures/demo-old.cdx.json",
        dir.path().join("app.cdx.json"),
    )
    .expect("fixture");

    // `--dry-run` ends the command after its first scan either way.
    let output = sbom_tools(home.path())
        .env("SBOM_TOOLS_OFFLINE", "1")
        .args(["watch", "--dry-run", "--dir"])
        .arg(dir.path())
        .args(["--webhook", &hook.url])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(USAGE_ERROR), "{stderr}");
    assert!(stderr.contains("--webhook"), "{stderr}");
}

/// `--check-online` requests every URL of the standards catalogue.
#[test]
fn an_offline_standards_check_is_refused() {
    let home = tempfile::tempdir().expect("home");
    let output = sbom_tools(home.path())
        .args(["--offline", "cra-standards-watch", "--check-online"])
        .args(["--timeout", "1"])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(USAGE_ERROR), "{stderr}");
    assert!(
        stderr.contains("--check-online") && stderr.contains("offline"),
        "{stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "nothing is listed as probed: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// The catalogue itself is on disk: listing it offline stays possible.
#[test]
fn the_standards_list_is_shown_offline() {
    let home = tempfile::tempdir().expect("home");
    let output = sbom_tools(home.path())
        .args(["--offline", "cra-standards-watch", "--format", "json"])
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert!(listed.to_string().contains("prEN-40000-1-3"), "{listed}");
}

/// `watch --cra-standards` probes the same URLs when it starts.
#[test]
fn an_offline_watch_refuses_the_standards_probe() {
    let home = tempfile::tempdir().expect("home");
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(
        "tests/fixtures/demo-old.cdx.json",
        dir.path().join("app.cdx.json"),
    )
    .expect("fixture");

    let output = sbom_tools(home.path())
        .args(["--offline", "watch", "--dry-run", "--dir"])
        .arg(dir.path())
        .args(["--cra-standards", "--cra-standards-timeout", "1s"])
        .output()
        .expect("run");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(USAGE_ERROR), "{stderr}");
    assert!(
        stderr.contains("--cra-standards") && stderr.contains("offline"),
        "{stderr}"
    );
}

/// An offline watch with neither option runs as before.
#[test]
fn an_offline_watch_without_network_options_runs() {
    let home = tempfile::tempdir().expect("home");
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(
        "tests/fixtures/demo-old.cdx.json",
        dir.path().join("app.cdx.json"),
    )
    .expect("fixture");

    let output = sbom_tools(home.path())
        .args(["--offline", "watch", "--dry-run", "--dir"])
        .arg(dir.path())
        .output()
        .expect("run");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The library entry point refuses as the command does: the watch
/// configuration's own offline setting is enough.
#[test]
fn the_watch_loop_refuses_a_webhook_when_its_configuration_is_offline() {
    let dir = tempfile::tempdir().expect("watched directory");
    std::fs::copy(
        "tests/fixtures/demo-old.cdx.json",
        dir.path().join("app.cdx.json"),
    )
    .expect("fixture");
    let hook = webhook();
    let config =
        |webhook_url: Option<String>, cra_standards_enabled: bool| sbom_tools::watch::WatchConfig {
            watch_dirs: vec![dir.path().to_path_buf()],
            poll_interval: Duration::from_millis(50),
            enrich_interval: Duration::from_secs(3600),
            debounce: Duration::ZERO,
            output: sbom_tools::config::OutputConfig::default(),
            enrichment: sbom_tools::config::EnrichmentConfig::default().with_offline(),
            webhook_url,
            exit_on_change: true,
            max_snapshots: 10,
            quiet: true,
            dry_run: true,
            cra_standards_enabled,
            cra_standards_interval: Duration::from_secs(86_400),
            cra_standards_timeout: Duration::from_secs(1),
        };

    let refused = sbom_tools::watch::run_watch_loop(&config(Some(hook.url.clone()), false))
        .expect_err("a webhook is refused offline");
    assert!(refused.to_string().contains("--webhook"), "{refused}");

    let refused = sbom_tools::watch::run_watch_loop(&config(None, true))
        .expect_err("the standards probe is refused offline");
    assert!(refused.to_string().contains("--cra-standards"), "{refused}");

    sbom_tools::watch::run_watch_loop(&config(None, false)).expect("neither: the watch runs");
}

/// The probe itself sends nothing once the process-wide switch is on. This
/// is the only test here that sets the switch in this process; the others
/// start the command.
#[test]
fn the_standards_probe_sends_nothing_offline() {
    use sbom_tools::enrichment::source::set_offline;

    set_offline(true);
    let start = Instant::now();
    let probes = sbom_tools::cli::probe_cra_standards(
        sbom_tools::cli::cra_catalogue(),
        Duration::from_secs(30),
    );
    let took = start.elapsed();
    set_offline(false);

    assert!(!probes.is_empty());
    for probe in &probes {
        assert_eq!(probe.status, "offline: not probed", "{}", probe.id);
    }
    assert!(
        took < Duration::from_secs(2),
        "no request was waited for: {took:?}"
    );
}
