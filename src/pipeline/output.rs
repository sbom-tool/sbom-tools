//! Output handling for SBOM reports.
//!
//! Provides utilities for auto-detecting output format and writing reports.

use crate::reports::ReportFormat;
use crate::reports::escape::{CommandBreaker, break_json_commands};
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Target for output - either stdout or a file
#[derive(Debug, Clone)]
pub enum OutputTarget {
    /// Write to stdout
    Stdout,
    /// Write to a file
    File(PathBuf),
}

impl OutputTarget {
    /// Create output target from optional path
    pub fn from_option(path: Option<PathBuf>) -> Self {
        path.map_or(Self::Stdout, Self::File)
    }

    /// Check if output is to a terminal
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Stdout) && std::io::stdout().is_terminal()
    }

    /// Whether a report written here may be colored: it goes to a terminal,
    /// and neither `no_color` nor the environment asks for plain text
    /// ([`should_use_color`]).
    ///
    /// Never for a file. The commands asked about standard output alone, so
    /// `-O report.txt` typed at a terminal wrote the escape codes into the
    /// file.
    #[must_use]
    pub fn use_color(&self, no_color: bool) -> bool {
        self.is_terminal() && should_use_color(no_color)
    }
}

/// Auto-detect the output format based on TTY and output target
///
/// Returns TUI when the report goes to a terminal and the keys come from one,
/// otherwise Summary. With an SBOM piped in on standard input
/// (`syft … | sbom-tools diff base.json -`) the screen is a terminal and the
/// keyboard is not: the TUI refuses to start there, so the summary is what
/// the run shows.
#[must_use]
pub fn auto_detect_format(format: ReportFormat, target: &OutputTarget) -> ReportFormat {
    match format {
        ReportFormat::Auto => auto_format(target.is_terminal(), std::io::stdin().is_terminal()),
        other => other,
    }
}

/// What `auto` stands for: the TUI needs a terminal for its screen and for
/// its keys, and without both, or in a build without the TUI, the run prints
/// the summary.
const fn auto_format(output_is_terminal: bool, input_is_terminal: bool) -> ReportFormat {
    if cfg!(feature = "tui") && output_is_terminal && input_is_terminal {
        ReportFormat::Tui
    } else {
        ReportFormat::Summary
    }
}

/// Determine if color should be used on stdout based on flags, environment,
/// and whether stdout is actually a terminal — piped/redirected output must
/// not receive ANSI escapes. For a report that may go to a file, ask its
/// target: [`OutputTarget::use_color`].
#[must_use]
pub fn should_use_color(no_color_flag: bool) -> bool {
    use std::io::IsTerminal;
    // Per the NO_COLOR convention the variable counts only when present AND
    // non-empty, which is what the log setup and the TUI theme already do.
    // `var(..).is_err()` treated `NO_COLOR=` as "set" and stripped color from
    // reports while the same invocation kept it in logs and the TUI.
    let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    !no_color_flag && !no_color_env && std::io::stdout().is_terminal()
}

/// Write a whole file. An error names it: "No such file or directory" alone
/// does not say which of a command's files is meant.
pub fn write_file(path: &Path, content: impl AsRef<[u8]>) -> Result<()> {
    std::fs::write(path, content).with_context(|| cannot_write(path))
}

fn cannot_write(path: &Path) -> String {
    format!("Failed to write output to {}", path.display())
}

/// Write output to the target (stdout or file).
///
/// Standard output ends with one newline: it is added to a report that does
/// not end with one, and a report that ends its last line itself (NDJSON,
/// CSV) gets no second one, which would be an empty record. It may be a CI
/// log, so a CI command inside a JSON string is spelled so that no runner
/// finds it (`##\u005berror]`, the same text to a JSON reader). A file gets the
/// report's bytes alone.
pub fn write_output(content: &str, target: &OutputTarget, quiet: bool) -> Result<()> {
    match target {
        OutputTarget::Stdout => {
            let content = break_json_commands(content);
            if content.ends_with('\n') {
                print!("{content}");
            } else {
                println!("{content}");
            }
            Ok(())
        }
        OutputTarget::File(path) => {
            write_file(path, content)?;
            if !quiet {
                tracing::info!("Report written to {:?}", path);
            }
            Ok(())
        }
    }
}

/// Write a report to the target as `write` produces it, instead of from one
/// string in memory.
///
/// The bytes are the ones [`write_output`] writes for the same report:
/// standard output ends with one newline, added when the report does not
/// end with one, and spells a CI command so that no runner finds it, and a
/// file gets the report's bytes alone. A file is opened
/// at the first byte, so a report that fails before it has written anything
/// leaves the file as it was.
pub fn write_output_with<F>(target: &OutputTarget, quiet: bool, write: F) -> Result<()>
where
    F: FnOnce(&mut dyn Write) -> Result<()>,
{
    match target {
        OutputTarget::Stdout => {
            let stdout = BufWriter::new(std::io::stdout().lock());
            let mut out = LastByte::new(CommandBreaker::new(stdout));
            write(&mut out)?;
            if out.last != Some(b'\n') {
                writeln!(out)?;
            }
            out.flush()?;
            Ok(())
        }
        OutputTarget::File(path) => {
            let mut out = LazyFile::new(path);
            write(&mut out)?;
            out.finish()?;
            if !quiet {
                tracing::info!("Report written to {:?}", path);
            }
            Ok(())
        }
    }
}

/// A writer that remembers the last byte it was given, so that the caller
/// knows whether what was written ends its last line.
struct LastByte<W> {
    inner: W,
    last: Option<u8>,
}

impl<W> LastByte<W> {
    const fn new(inner: W) -> Self {
        Self { inner, last: None }
    }
}

impl<W: Write> Write for LastByte<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        if let Some(byte) = buf[..written].last() {
            self.last = Some(*byte);
        }
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// A buffered file that is created at the first write.
struct LazyFile<'a> {
    path: &'a Path,
    file: Option<BufWriter<File>>,
}

impl<'a> LazyFile<'a> {
    const fn new(path: &'a Path) -> Self {
        Self { path, file: None }
    }

    /// Run `act` on the file. An error names it: the report that is being
    /// written passes the error on, and does not know where it goes.
    fn with_file<T>(
        &mut self,
        act: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let opened = match self.file.take() {
            Some(file) => Ok(file),
            None => File::create(self.path).map(BufWriter::new),
        };
        opened
            .and_then(|file| act(self.file.insert(file)))
            .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", cannot_write(self.path))))
    }

    /// Write out what is buffered. A report with no bytes is an empty file.
    fn finish(mut self) -> std::io::Result<()> {
        self.with_file(BufWriter::flush)
    }
}

impl Write for LazyFile<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.with_file(|file| file.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.file.is_none() {
            return Ok(());
        }
        self.with_file(BufWriter::flush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_opened_at_the_first_byte() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("report.json");
        std::fs::write(&path, "the last report").expect("write");
        let target = OutputTarget::File(path.clone());

        // A report that fails before its first byte leaves the file alone.
        let failed = write_output_with(&target, true, |_| anyhow::bail!("no report"));
        assert!(failed.is_err());
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "the last report"
        );

        // A report replaces it, with no newline added.
        write_output_with(&target, true, |out| {
            out.write_all(b"{}")?;
            Ok(())
        })
        .expect("written");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "{}");

        // A report with no bytes is an empty file.
        write_output_with(&target, true, |_| Ok(())).expect("written");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "");
    }

    #[test]
    fn test_output_target_from_option_none() {
        let target = OutputTarget::from_option(None);
        assert!(matches!(target, OutputTarget::Stdout));
    }

    #[test]
    fn test_output_target_from_option_some() {
        let path = PathBuf::from("/tmp/test.json");
        let target = OutputTarget::from_option(Some(path.clone()));
        match target {
            OutputTarget::File(p) => assert_eq!(p, path),
            _ => panic!("Expected File variant"),
        }
    }

    #[test]
    fn test_auto_detect_format_non_auto() {
        let target = OutputTarget::Stdout;
        assert_eq!(
            auto_detect_format(ReportFormat::Json, &target),
            ReportFormat::Json
        );
        assert_eq!(
            auto_detect_format(ReportFormat::Sarif, &target),
            ReportFormat::Sarif
        );
    }

    /// `syft … | sbom-tools diff base.json -` in a terminal: the report goes
    /// to a terminal and the keys cannot come from one. `auto` chose the TUI
    /// by the output alone, and the TUI then refused to start (exit 3).
    #[test]
    fn auto_is_the_tui_only_with_a_terminal_for_the_screen_and_for_the_keys() {
        let on_a_terminal = if cfg!(feature = "tui") {
            ReportFormat::Tui
        } else {
            ReportFormat::Summary
        };
        assert_eq!(auto_format(true, true), on_a_terminal);
        assert_eq!(auto_format(true, false), ReportFormat::Summary);
        assert_eq!(auto_format(false, true), ReportFormat::Summary);
        assert_eq!(auto_format(false, false), ReportFormat::Summary);
    }

    #[test]
    fn test_auto_detect_format_file_target() {
        let target = OutputTarget::File(PathBuf::from("/tmp/test.json"));
        // File targets are never terminals, so Auto -> Summary
        assert_eq!(
            auto_detect_format(ReportFormat::Auto, &target),
            ReportFormat::Summary
        );
    }

    /// Escape codes are for a terminal. A file is never one, wherever the
    /// command was typed.
    #[test]
    fn a_file_never_gets_color() {
        let file = OutputTarget::File(PathBuf::from("report.txt"));
        assert!(!file.use_color(false));
        assert!(!file.use_color(true));
        assert!(!OutputTarget::Stdout.use_color(true));
        // The tests' standard output is captured, or a terminal.
        assert_eq!(
            OutputTarget::Stdout.use_color(false),
            should_use_color(false)
        );
    }

    #[test]
    fn a_failed_write_names_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("missing").join("out.json");
        let written = [
            write_file(&path, "{}"),
            write_output("{}", &OutputTarget::File(path.clone()), true),
            write_output_with(&OutputTarget::File(path.clone()), true, |_| Ok(())),
            write_output_with(&OutputTarget::File(path.clone()), true, |out| {
                out.write_all(b"{}")?;
                Ok(())
            }),
        ];
        for result in written {
            let message = result.expect_err("no such folder").to_string();
            assert!(message.contains("out.json"), "{message}");
        }
    }

    #[test]
    fn test_should_use_color_with_flag() {
        assert!(!should_use_color(true));
    }

    #[test]
    fn test_should_use_color_without_flag() {
        // Depends on NO_COLOR and whether the test harness stdout is a
        // terminal — under `cargo test` stdout is captured (not a TTY), so
        // color must be off regardless of env. The expectation mirrors the
        // convention the function implements (present AND non-empty), rather
        // than re-deriving it with `var(..).is_err()`, which would disagree
        // whenever the suite runs with an empty `NO_COLOR=`.
        use std::io::IsTerminal;
        let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let expected = !no_color_env && std::io::stdout().is_terminal();
        assert_eq!(should_use_color(false), expected);
    }
}
