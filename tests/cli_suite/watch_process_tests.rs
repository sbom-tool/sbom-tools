//! `watch` as a process: how it starts, waits and ends.

use super::sandbox::{LODASH, LOG4J, Sandbox};
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Wait for `child` to end by itself, and end it when it does not.
fn wait_for_the_end(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("the watch's status") {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the watch did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Read `lines` up to the first one with `text`.
fn read_until(lines: &mut impl BufRead, text: &str) {
    let mut line = String::new();
    while lines.read_line(&mut line).expect("a line of the watch") > 0 {
        if line.contains(text) {
            return;
        }
        line.clear();
    }
    panic!("the watch ended without {text:?}");
}

/// The loop slept through the interval, five minutes by default, and only
/// then looked whether it should stop.
#[cfg(unix)]
#[test]
fn ctrl_c_ends_a_watch_that_waits() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.cdx.json", &[LODASH], "");
    let mut child = sandbox
        .command()
        .args(["watch", "--dir", ".", "--interval", "1h"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the watch");
    let mut log = BufReader::new(child.stderr.take().expect("stderr"));
    read_until(&mut log, "Watching 1 SBOM file(s)");
    // The loop checked for a stop before its first wait, and that was no
    // trouble: be sure that it waits.
    std::thread::sleep(Duration::from_millis(500));

    let interrupted = std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send the signal");
    assert!(interrupted.success());

    assert_eq!(wait_for_the_end(&mut child).code(), Some(0));
    let mut rest = String::new();
    log.read_to_string(&mut rest).expect("the end of the log");
    assert!(rest.contains("Shutting down gracefully"), "{rest}");
}

/// `SIGTERM` shuts down a waiting `watch` cleanly with exit code 0 (same
/// graceful path as `SIGINT`, enabled by `ctrlc`'s `termination` feature).
#[cfg(unix)]
#[test]
fn sigterm_ends_a_watch_that_waits() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.cdx.json", &[LODASH], "");
    let mut child = sandbox
        .command()
        .args(["watch", "--dir", ".", "--interval", "1h"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the watch");
    let mut log = BufReader::new(child.stderr.take().expect("stderr"));
    read_until(&mut log, "Watching 1 SBOM file(s)");
    std::thread::sleep(Duration::from_millis(250));

    let terminated = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(terminated.success());

    assert_eq!(wait_for_the_end(&mut child).code(), Some(0));
    let mut rest = String::new();
    log.read_to_string(&mut rest).expect("the end of the log");
    assert!(rest.contains("Shutting down gracefully"), "{rest}");
}

/// A first `SIGINT` during an in-flight read lets the watch finish; a second
/// `SIGINT` terminates immediately with exit code 130.
#[cfg(unix)]
#[test]
fn second_sigint_forces_immediate_exit_130() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.cdx.json", &[LODASH], "");
    let mut child = sandbox
        .command()
        .args([
            "watch",
            "--dir",
            ".",
            "--interval",
            "50ms",
            "--debounce",
            "0s",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the watch");
    let mut log = BufReader::new(child.stderr.take().expect("stderr"));
    read_until(&mut log, "Watching 1 SBOM file(s)");

    // Create a FIFO named like an SBOM so the next poll blocks inside
    // `std::fs::read` while the `ctrlc` signal-handler thread stays live.
    let fifo = sandbox.path().join("blocked.cdx.json");
    let mkfifo = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("create fifo");
    assert!(mkfifo.success());
    // Wait for the 50ms poll to enter the blocking FIFO open.
    std::thread::sleep(Duration::from_millis(250));

    let pid = child.id().to_string();
    assert!(
        std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .expect("send first SIGINT")
            .success()
    );
    // First SIGINT only requests graceful stop — the blocked read must keep running.
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        child.try_wait().expect("poll child").is_none(),
        "first SIGINT should not hard-kill an in-flight operation"
    );

    assert!(
        std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .expect("send second SIGINT")
            .success()
    );
    assert_eq!(wait_for_the_end(&mut child).code(), Some(130));
}

/// The exit code 1 of `--exit-on-change` comes with the file that changed,
/// in a quiet run too.
#[test]
fn a_watch_that_a_change_ends_names_the_file() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.cdx.json", &[LODASH], "");
    sandbox.sbom("web.cdx.json", &[LODASH], "");
    let mut child = sandbox
        .command()
        .args(["-q", "watch", "--dir", ".", "-o", "json"])
        .args(["--interval", "50ms", "--debounce", "0s", "--exit-on-change"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the watch");
    let mut alerts = BufReader::new(child.stdout.take().expect("stdout"));
    // The status after the first scan: from here on, a new file is a change.
    read_until(&mut alerts, "\"status\"");

    // In one step, so that the watch does not read half a file.
    sandbox.sbom("incoming", &[LODASH, LOG4J], "");
    std::fs::rename(
        sandbox.path().join("incoming"),
        sandbox.path().join("app.cdx.json"),
    )
    .expect("change the SBOM");

    assert_eq!(wait_for_the_end(&mut child).code(), Some(1));
    let mut reason = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut reason)
        .expect("the reason");
    assert!(
        reason.starts_with("Change gate: 1 SBOM changed (--exit-on-change): "),
        "{reason}"
    );
    assert!(reason.trim_end().ends_with("app.cdx.json"), "{reason}");
    assert_eq!(reason.lines().count(), 1, "{reason}");
}

/// `-i 0s` polled without a pause and used a whole processor core. No pause
/// before reading a changed file is fine.
#[test]
fn an_interval_of_zero_is_refused() {
    let sandbox = Sandbox::new();
    sandbox.sbom("app.cdx.json", &[LODASH], "");
    for zero in ["0s", "0ms", "0m"] {
        let run = sandbox.run(&["watch", "--dir", ".", "--dry-run", "-i", zero]);
        assert_eq!(run.code, Some(3), "{zero}: {}", run.stderr);
        assert!(run.stderr.contains("--interval"), "{zero}: {}", run.stderr);
    }
    let run = sandbox.run(&["watch", "--dir", ".", "--dry-run", "--debounce", "0s"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
}

/// The names that SBOM tools write by default were passed over in silence.
#[test]
fn an_sbom_with_a_common_name_is_watched() {
    let sandbox = Sandbox::new();
    for name in [
        "one/sbom.json",
        "two/bom.json",
        "three/app.spdx3.json",
        "four/app-sbom.json",
    ] {
        sandbox.sbom(name, &[LODASH], "");
    }
    sandbox.write("one/sbom.cra.json", "{}");
    sandbox.write("one/package.json", "{}");
    let run = sandbox.run(&["watch", "--dir", ".", "--dry-run"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stderr
            .contains("Dry run complete: 4 SBOM(s) parsed successfully, 0 error(s)"),
        "{}",
        run.stderr
    );

    // Without a file to watch, the error says which names it looks for.
    let empty = Sandbox::new();
    empty.write("package.json", "{}");
    let run = empty.run(&["watch", "--dir", ".", "--dry-run"]);
    assert_eq!(run.code, Some(3), "{}", run.stderr);
    assert!(run.stderr.contains("app.cdx.json"), "{}", run.stderr);
}

/// A hangup ends a watch like Ctrl-C does, but not one that `nohup` started:
/// that one has to outlive its terminal.
#[cfg(unix)]
#[test]
fn a_watch_outlives_its_terminal_under_nohup() {
    let signal = |child: &Child, name: &str| {
        let sent = std::process::Command::new("kill")
            .args([name, &child.id().to_string()])
            .status()
            .expect("send the signal");
        assert!(sent.success());
    };
    for ignored in [false, true] {
        let sandbox = Sandbox::new();
        sandbox.sbom("app.cdx.json", &[LODASH], "");
        let watch = sandbox.command();
        // What `nohup` does, without its handling of the output.
        let mut command = std::process::Command::new("sh");
        command
            .arg("-c")
            .arg(if ignored {
                "trap '' HUP; exec \"$@\""
            } else {
                "exec \"$@\""
            })
            .arg("sh")
            .arg(watch.get_program())
            .args(["watch", "--dir", ".", "--interval", "1h"])
            .current_dir(sandbox.path())
            .stderr(Stdio::piped());
        for (name, value) in watch.get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let mut child = command.spawn().expect("start the watch");
        let mut log = BufReader::new(child.stderr.take().expect("stderr"));
        read_until(&mut log, "Watching 1 SBOM file(s)");
        std::thread::sleep(Duration::from_millis(250));

        signal(&child, "-HUP");
        if ignored {
            std::thread::sleep(Duration::from_millis(500));
            assert!(
                child.try_wait().expect("the watch's status").is_none(),
                "the hangup ended a watch that ignores it"
            );
            // The other signals still end it.
            signal(&child, "-TERM");
        }
        assert_eq!(wait_for_the_end(&mut child).code(), Some(0), "{ignored}");
        let mut rest = String::new();
        log.read_to_string(&mut rest).expect("the end of the log");
        assert!(rest.contains("Shutting down gracefully"), "{rest}");
    }
}
