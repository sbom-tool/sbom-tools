#!/usr/bin/env python3
"""Automated PTY & real-TTY integration test suite for sbom-tools.

Runs against a compiled `sbom-tools` binary on Linux and macOS using only
the Python 3 standard library. Guards against regressions that cannot be
caught with piped stdout or Ratatui's `TestBackend`:

1. Terminal cleanup on graceful `q` exit AND external `SIGTERM`
   (leave alt screen `?1049l`, restore cursor `?25h`, disable mouse capture).
2. `TERM=dumb` rejected cleanly with exit code 3 without entering alt screen.
3. Interactive `doctor` on a TTY exits 3 immediately with a usage hint instead
   of blocking silently on stdin.
4. Non-vacuous `NO_COLOR=1` and `--no-color` verification across CLI outputs
   (`diff -o summary/table/side-by-side`, `quality`) and live TUIs (`view`,
   `diff`, including after pressing `T` to toggle theme).
5. Live PTY regressions for the 4 crash/hang bugs fixed in Phase 0:
   - View Source Raw `Z` (fold all) + `PageDown`
   - Turkish `"İstanbul-pkg"` Side-by-Side `/pkg` search
   - Unclosed regex `"foo ("` in View Vulnerabilities search
   - Tiny resize `160x40 -> 40x12` + `P` + `P` + mouse click
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path
from typing import Callable

# Matches CSI SGR sequences that set a foreground or background color:
# 30-37, 40-47, 90-97, 100-107, 38;..., 48;...
# Allows non-color SGR attributes such as reset (0), bold (1), dim (2),
# underline (4), reverse (7), etc.
SGR_RE = re.compile(rb"\x1b\[([0-9;]*)m")


def find_color_sgr(data: bytes) -> list[bytes]:
    """Return every CSI SGR sequence in `data` that sets an ANSI color."""
    found: list[bytes] = []
    for match in SGR_RE.finditer(data):
        params_raw = match.group(1)
        if not params_raw:
            continue
        parts = [int(p) if p else 0 for p in params_raw.split(b";")]
        i = 0
        while i < len(parts):
            code = parts[i]
            if (
                30 <= code <= 37
                or 40 <= code <= 47
                or 90 <= code <= 97
                or 100 <= code <= 107
            ):
                found.append(match.group(0))
                break
            if code in (38, 48):
                found.append(match.group(0))
                break
            i += 1
    return found


def set_winsize(fd: int, cols: int, rows: int) -> None:
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def read_available(fd: int, timeout: float) -> bytes:
    """Drain output from `fd` until `timeout` seconds elapse with no data."""
    chunks: list[bytes] = []
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        rlist, _, _ = select.select([fd], [], [], min(remaining, 0.05))
        if not rlist:
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def run_pty(
    cmd: list[str],
    *,
    cols: int = 80,
    rows: int = 24,
    env_overrides: dict[str, str | None] | None = None,
    interact: Callable[[int, subprocess.Popen[bytes], bytearray], None] | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes]:
    """Run `cmd` attached to a real PTY and return `(exit_code, raw_output)`."""
    master_fd, slave_fd = pty.openpty()
    set_winsize(slave_fd, cols, rows)

    env = os.environ.copy()
    env.pop("NO_COLOR", None)
    env.pop("CLICOLOR_FORCE", None)
    env["TERM"] = "xterm-256color"
    # Keep XDG/HOME isolated so TuiPreferences never leak across runs.
    if env_overrides:
        for k, v in env_overrides.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
        start_new_session=True,
    )
    os.close(slave_fd)

    buf = bytearray()
    try:
        if interact is not None:
            interact(master_fd, proc, buf)

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(
                    f"Command timed out after {timeout}s: {' '.join(cmd)}"
                )
            rlist, _, _ = select.select([master_fd], [], [], min(remaining, 0.05))
            if rlist:
                try:
                    chunk = os.read(master_fd, 65536)
                    if chunk:
                        buf.extend(chunk)
                    elif proc.poll() is not None:
                        break
                except OSError:
                    if proc.poll() is not None:
                        break
            elif proc.poll() is not None:
                # Drain any trailing bytes after child exit.
                buf.extend(read_available(master_fd, 0.1))
                break

        rc = proc.wait(timeout=5.0)
        return rc, bytes(buf)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
        try:
            os.close(master_fd)
        except OSError:
            pass


def wait_for_alt_screen(fd: int, buf: bytearray, timeout: float = 5.0) -> None:
    """Wait until the TUI enters alternate screen (`?1049h`) and draws a frame."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rlist, _, _ = select.select([fd], [], [], 0.05)
        if rlist:
            try:
                chunk = os.read(fd, 65536)
                if chunk:
                    buf.extend(chunk)
            except OSError:
                break
        if b"\x1b[?1049h" in buf and len(buf) > 128:
            # Give the first draw a brief moment to settle.
            buf.extend(read_available(fd, 0.15))
            return
    raise AssertionError(f"TUI did not enter alt screen within {timeout}s")


def send_and_settle(fd: int, buf: bytearray, data: bytes, wait: float = 0.12) -> None:
    os.write(fd, data)
    buf.extend(read_available(fd, wait))


def write_fixtures(tmpdir: Path) -> tuple[Path, Path, Path]:
    """Write self-contained CycloneDX test fixtures into `tmpdir`."""
    old_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "component": {
                "type": "application",
                "bom-ref": "app-root",
                "name": "demo-app",
                "version": "1.0.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:npm/lodash@4.17.20",
                "name": "lodash",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "bom-ref": "pkg:npm/istanbul-old",
                "name": "İstanbul-pkg",
                "version": "1.0.0",
                "purl": "pkg:npm/istanbul-pkg@1.0.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        ],
        "dependencies": [
            {
                "ref": "app-root",
                "dependsOn": ["pkg:npm/lodash@4.17.20", "pkg:npm/istanbul-old"],
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2021-23337",
                "ratings": [{"severity": "high", "score": 7.2}],
                "affects": [{"ref": "pkg:npm/lodash@4.17.20"}],
            }
        ],
    }

    new_sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 2,
        "metadata": {
            "timestamp": "2026-02-01T00:00:00Z",
            "component": {
                "type": "application",
                "bom-ref": "app-root",
                "name": "demo-app",
                "version": "2.0.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:npm/lodash@4.17.21",
                "name": "lodash",
                "version": "4.17.21",
                "purl": "pkg:npm/lodash@4.17.21",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "bom-ref": "pkg:npm/istanbul-new",
                "name": "İstanbul-pkg",
                "version": "2.0.0",
                "purl": "pkg:npm/istanbul-pkg@2.0.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "type": "library",
                "bom-ref": "pkg:npm/express@4.18.2",
                "name": "express",
                "version": "4.18.2",
                "purl": "pkg:npm/express@4.18.2",
                "licenses": [{"license": {"id": "GPL-3.0-only"}}],
            },
        ],
        "dependencies": [
            {
                "ref": "app-root",
                "dependsOn": [
                    "pkg:npm/lodash@4.17.21",
                    "pkg:npm/istanbul-new",
                    "pkg:npm/express@4.18.2",
                ],
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2024-99999",
                "ratings": [{"severity": "critical", "score": 9.8}],
                "affects": [{"ref": "pkg:npm/express@4.18.2"}],
            }
        ],
    }

    old_path = tmpdir / "old.cdx.json"
    new_path = tmpdir / "new.cdx.json"
    old_path.write_text(json.dumps(old_sbom, indent=2), encoding="utf-8")
    new_path.write_text(json.dumps(new_sbom, indent=2), encoding="utf-8")
    home_dir = tmpdir / "home"
    home_dir.mkdir(exist_ok=True)
    return old_path, new_path, home_dir


def assert_terminal_restored(output: bytes, context: str) -> None:
    assert b"\x1b[?1049l" in output, f"{context}: missing LeaveAlternateScreen (?1049l)"
    assert b"\x1b[?25h" in output, f"{context}: missing ShowCursor (?25h)"
    assert (
        b"\x1b[?1000l" in output or b"\x1b[?1006l" in output
    ), f"{context}: missing DisableMouseCapture (?1000l/?1006l)"


def run_suite(binary: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="sbom_tools_pty_") as raw_dir:
        tmpdir = Path(raw_dir)
        old_sbom, new_sbom, home_dir = write_fixtures(tmpdir)
        base_env: dict[str, str | None] = {
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(home_dir / ".config"),
            "XDG_CACHE_HOME": str(home_dir / ".cache"),
        }

        def test_graceful_q_restores_terminal() -> None:
            def interact(fd: int, _proc: subprocess.Popen[bytes], buf: bytearray) -> None:
                wait_for_alt_screen(fd, buf)
                send_and_settle(fd, buf, b"q", wait=0.1)

            rc, out = run_pty(
                [str(binary), "view", str(new_sbom)],
                env_overrides=base_env,
                interact=interact,
            )
            assert rc == 0, f"expected exit 0 on 'q', got {rc}"
            assert_terminal_restored(out, "view graceful 'q'")

        def test_sigterm_restores_terminal() -> None:
            def interact(fd: int, proc: subprocess.Popen[bytes], buf: bytearray) -> None:
                wait_for_alt_screen(fd, buf)
                proc.send_signal(signal.SIGTERM)

            rc, out = run_pty(
                [str(binary), "diff", str(old_sbom), str(new_sbom)],
                env_overrides=base_env,
                interact=interact,
            )
            assert rc in (0, 143, -signal.SIGTERM), f"unexpected SIGTERM exit {rc}"
            assert_terminal_restored(out, "diff SIGTERM")

        def test_term_dumb_rejected() -> None:
            dumb_env = {**base_env, "TERM": "dumb"}
            for args in (
                ["view", str(new_sbom)],
                ["diff", str(old_sbom), str(new_sbom)],
            ):
                rc, out = run_pty([str(binary), *args], env_overrides=dumb_env)
                assert rc == 3, f"TERM=dumb {args}: expected exit 3, got {rc}"
                assert b"\x1b[?1049h" not in out, f"TERM=dumb {args}: entered alt screen"

        def test_doctor_on_tty_exits_3() -> None:
            rc, out = run_pty(
                [str(binary), "doctor"],
                env_overrides=base_env,
                timeout=5.0,
            )
            assert rc == 3, f"doctor on TTY expected exit 3, got {rc}"
            decoded = out.decode("utf-8", errors="replace").lower()
            assert (
                "stdin" in decoded or "pipe" in decoded or "file" in decoded
            ), f"doctor on TTY missing usage hint: {decoded!r}"

        def test_no_color_cli_and_tui_non_vacuous() -> None:
            cli_cases = [
                ("diff summary", ["diff", str(old_sbom), str(new_sbom), "-o", "summary"]),
                ("diff table", ["diff", str(old_sbom), str(new_sbom), "-o", "table"]),
                (
                    "diff side-by-side",
                    ["diff", str(old_sbom), str(new_sbom), "-o", "side-by-side"],
                ),
                ("quality", ["quality", str(new_sbom)]),
            ]
            for label, args in cli_cases:
                rc_def, out_def = run_pty(
                    [str(binary), *args], env_overrides=base_env
                )
                assert rc_def in (0, 1), f"{label} default failed: rc={rc_def}"
                assert find_color_sgr(out_def), (
                    f"{label}: default TTY output must emit ANSI colors (non-vacuous check)"
                )

                rc_env, out_env = run_pty(
                    [str(binary), *args],
                    env_overrides={**base_env, "NO_COLOR": "1"},
                )
                assert rc_env in (0, 1), f"{label} NO_COLOR=1 failed: rc={rc_env}"
                leaks_env = find_color_sgr(out_env)
                assert not leaks_env, f"{label} NO_COLOR=1 leaked colors: {leaks_env[:5]}"

                rc_flag, out_flag = run_pty(
                    [str(binary), "--no-color", *args],
                    env_overrides=base_env,
                )
                assert rc_flag in (0, 1), f"{label} --no-color failed: rc={rc_flag}"
                leaks_flag = find_color_sgr(out_flag)
                assert not leaks_flag, f"{label} --no-color leaked colors: {leaks_flag[:5]}"

            # TUI live checks: default emits color; NO_COLOR=1 and --no-color emit zero
            # color SGR codes even after pressing 'T' (theme toggle).
            tui_cases = [
                ("view TUI", ["view", str(new_sbom)]),
                ("diff TUI", ["diff", str(old_sbom), str(new_sbom)]),
            ]
            for label, args in tui_cases:
                def enter_and_quit(
                    fd: int, _proc: subprocess.Popen[bytes], buf: bytearray
                ) -> None:
                    wait_for_alt_screen(fd, buf)
                    send_and_settle(fd, buf, b"q", wait=0.1)

                def enter_toggle_theme_and_quit(
                    fd: int, _proc: subprocess.Popen[bytes], buf: bytearray
                ) -> None:
                    wait_for_alt_screen(fd, buf)
                    send_and_settle(fd, buf, b"T", wait=0.15)
                    send_and_settle(fd, buf, b"q", wait=0.1)

                rc_def, out_def = run_pty(
                    [str(binary), *args],
                    env_overrides=base_env,
                    interact=enter_and_quit,
                )
                assert rc_def == 0, f"{label} default failed: rc={rc_def}"
                assert find_color_sgr(out_def), (
                    f"{label}: default TTY output must emit ANSI colors (non-vacuous check)"
                )

                rc_env, out_env = run_pty(
                    [str(binary), *args],
                    env_overrides={**base_env, "NO_COLOR": "1"},
                    interact=enter_toggle_theme_and_quit,
                )
                assert rc_env == 0, f"{label} NO_COLOR=1 failed: rc={rc_env}"
                leaks_env = find_color_sgr(out_env)
                assert not leaks_env, (
                    f"{label} NO_COLOR=1 leaked colors after 'T': {leaks_env[:5]}"
                )

                rc_flag, out_flag = run_pty(
                    [str(binary), "--no-color", *args],
                    env_overrides=base_env,
                    interact=enter_toggle_theme_and_quit,
                )
                assert rc_flag == 0, f"{label} --no-color failed: rc={rc_flag}"
                leaks_flag = find_color_sgr(out_flag)
                assert not leaks_flag, (
                    f"{label} --no-color leaked colors after 'T': {leaks_flag[:5]}"
                )

        def test_phase0_crash_regressions() -> None:
            # 1. View Source Raw Z (fold all) + PageDown (previously hung infinitely)
            def interact_source_fold(
                fd: int, _proc: subprocess.Popen[bytes], buf: bytearray
            ) -> None:
                wait_for_alt_screen(fd, buf)
                send_and_settle(fd, buf, b"8", wait=0.15)  # Source tab
                send_and_settle(fd, buf, b"v", wait=0.15)  # Raw mode
                send_and_settle(fd, buf, b"Z", wait=0.15)  # Fold all
                send_and_settle(fd, buf, b"\x1b[6~", wait=0.15)  # PageDown
                send_and_settle(fd, buf, b"\x1b[6~", wait=0.15)  # PageDown
                send_and_settle(fd, buf, b"q", wait=0.1)

            rc, out = run_pty(
                [str(binary), "view", str(new_sbom)],
                env_overrides=base_env,
                interact=interact_source_fold,
                timeout=10.0,
            )
            assert rc == 0, f"Source Raw Z+PageDown failed: rc={rc}"
            assert_terminal_restored(out, "Source Raw Z+PageDown")

            # 2. Turkish "İstanbul-pkg" Side-by-Side `/pkg` search (UTF-8 panic)
            def interact_turkish_search(
                fd: int, _proc: subprocess.Popen[bytes], buf: bytearray
            ) -> None:
                wait_for_alt_screen(fd, buf)
                send_and_settle(fd, buf, b"8", wait=0.15)  # Side-by-Side tab
                send_and_settle(fd, buf, b"/pkg\r", wait=0.2)
                send_and_settle(fd, buf, b"\x1b", wait=0.1)
                send_and_settle(fd, buf, b"q", wait=0.1)

            rc, out = run_pty(
                [str(binary), "diff", str(old_sbom), str(new_sbom)],
                env_overrides=base_env,
                interact=interact_turkish_search,
                timeout=10.0,
            )
            assert rc == 0, f"Turkish Side-by-Side /pkg failed: rc={rc}"
            assert_terminal_restored(out, "Turkish Side-by-Side /pkg")

            # 3. Unclosed regex "foo (" in View Vulnerabilities search (panic)
            def interact_bad_regex(
                fd: int, _proc: subprocess.Popen[bytes], buf: bytearray
            ) -> None:
                wait_for_alt_screen(fd, buf)
                send_and_settle(fd, buf, b"3", wait=0.15)  # Vulnerabilities tab
                send_and_settle(fd, buf, b"/foo (\r", wait=0.2)
                send_and_settle(fd, buf, b"\x1b", wait=0.1)
                send_and_settle(fd, buf, b"q", wait=0.1)

            rc, out = run_pty(
                [str(binary), "view", str(new_sbom)],
                env_overrides=base_env,
                interact=interact_bad_regex,
                timeout=10.0,
            )
            assert rc == 0, f"View Vulns unclosed regex failed: rc={rc}"
            assert_terminal_restored(out, "View Vulns unclosed regex")

            # 4. Tiny resize 160x40 -> 40x12 + P + P + mouse click (underflow panic)
            def interact_tiny_resize(
                fd: int, proc: subprocess.Popen[bytes], buf: bytearray
            ) -> None:
                wait_for_alt_screen(fd, buf)
                set_winsize(fd, 40, 12)
                proc.send_signal(signal.SIGWINCH)
                buf.extend(read_available(fd, 0.15))
                send_and_settle(fd, buf, b"P", wait=0.15)
                send_and_settle(fd, buf, b"P", wait=0.15)
                # SGR left click down + up at (10, 5)
                send_and_settle(fd, buf, b"\x1b[<0;10;5M\x1b[<0;10;5m", wait=0.15)
                send_and_settle(fd, buf, b"q", wait=0.1)

            rc, out = run_pty(
                [str(binary), "view", str(new_sbom)],
                cols=160,
                rows=40,
                env_overrides=base_env,
                interact=interact_tiny_resize,
                timeout=10.0,
            )
            assert rc == 0, f"Tiny resize 40x12 + P + P + click failed: rc={rc}"
            assert_terminal_restored(out, "Tiny resize 40x12")

        tests = [
            ("graceful_q_restores_terminal", test_graceful_q_restores_terminal),
            ("sigterm_restores_terminal", test_sigterm_restores_terminal),
            ("term_dumb_rejected", test_term_dumb_rejected),
            ("doctor_on_tty_exits_3", test_doctor_on_tty_exits_3),
            ("no_color_cli_and_tui_non_vacuous", test_no_color_cli_and_tui_non_vacuous),
            ("phase0_crash_regressions", test_phase0_crash_regressions),
        ]
        for name, fn in tests:
            t0 = time.monotonic()
            fn()
            dt = time.monotonic() - t0
            print(f"PASS {name} ({dt:.2f}s)")


def main() -> int:
    parser = argparse.ArgumentParser(description="sbom-tools PTY integration test gate")
    parser.add_argument(
        "--bin",
        default="target/debug/sbom-tools",
        help="Path to the compiled sbom-tools binary",
    )
    args = parser.parse_args()
    binary = Path(args.bin).resolve()
    if not binary.exists():
        print(f"error: binary not found at {binary}", file=sys.stderr)
        return 2
    run_suite(binary)
    print("All PTY & TUI invariant tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
