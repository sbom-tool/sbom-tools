//! How the binary's log lines write their fields.

use std::fmt;

use tracing::field::{Field, Visit};
use tracing_subscriber::field::{RecordFields, VisitOutput};
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::{DefaultVisitor, Writer};

use crate::reports::escape::sanitize_line;

/// The default layout of a log line's message and fields, with every value
/// cleaned like SBOM text.
///
/// A log line can quote the SBOM or a file name: "distinct components share a
/// canonical ID" names the component, at the default level and for every
/// command that reads an SBOM. `tracing-subscriber` escapes terminal controls
/// in the message only, and line breaks nowhere, so a component name could
/// start a log line of its own and forge a CI annotation. Cleaning the values
/// here covers every log call, those of the libraries included.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogFields;

impl<'writer> FormatFields<'writer> for LogFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = CleanVisitor(DefaultVisitor::new(writer, true));
        fields.record(&mut visitor);
        visitor.0.finish()
    }
}

/// Hands each value to the default visitor, cleaned.
struct CleanVisitor<'writer>(DefaultVisitor<'writer>);

impl Visit for CleanVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.record_str(field, &sanitize_line(value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let text = format!("{value:?}");
        self.0
            .record_debug(field, &format_args!("{}", sanitize_line(&text)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `log` writes through the binary's log layer.
    fn logged(ansi: bool, log: impl FnOnce()) -> String {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_target(false)
            .without_time()
            .with_ansi(ansi)
            .fmt_fields(LogFields)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, log);
        let bytes = captured.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    const HOSTILE: &str = "x\n::error::FORGED\u{1b}[2J\u{7}\u{202E}##[error]y";
    const CLEAN: &str = "x\\n::error::FORGED[2J##\\[error]y";

    #[test]
    fn a_value_cannot_start_a_line_or_a_command() {
        let out = logged(false, || {
            tracing::warn!(component = %HOSTILE, plain = HOSTILE, "keeping both {}", HOSTILE);
        });
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(!out.contains(['\u{1b}', '\u{7}', '\u{202E}']), "{out:?}");
        assert!(!out.contains("##[error]"), "{out}");
        assert!(out.contains(&format!("keeping both {CLEAN}")), "{out}");
        assert!(out.contains(&format!("component={CLEAN}")), "{out}");
    }

    /// Without hostile text a line is the one the default fields write, in
    /// color or not.
    #[test]
    fn a_plain_line_keeps_the_default_layout() {
        for ansi in [false, true] {
            let captured = Captured::default();
            let writer = captured.clone();
            let default = tracing_subscriber::fmt()
                .with_target(false)
                .without_time()
                .with_ansi(ansi)
                .with_writer(move || writer.clone())
                .finish();
            let log = || tracing::info!(count = 3, name = "lodash", path = ?"a b", "parsed {}", 1);
            tracing::subscriber::with_default(default, log);
            let expected = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
            assert_eq!(logged(ansi, log), expected);
        }
    }
}
