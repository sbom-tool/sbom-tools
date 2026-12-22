//! CLI handler for the `watch` subcommand.

use crate::config::WatchConfig;
use crate::reports::ReportFormat;
use crate::watch::WatchError;
use anyhow::Result;

/// The formats `watch` writes its alerts in: a line for a reader (`auto` and
/// `summary`), or a JSON object per line.
pub const WATCH_OUTPUT_FORMATS: &[ReportFormat] = &[
    ReportFormat::Auto,
    ReportFormat::Summary,
    ReportFormat::Json,
];

/// Run the watch command with the given configuration, returning the
/// desired exit code.
///
/// The code is [`exit_codes::CHANGES_DETECTED`] (1) when the loop stops
/// because `--exit-on-change` observed a change, and
/// [`exit_codes::SUCCESS`] on a clean shutdown. Operational errors come back
/// as `Err`, which `main()` maps to exit 3.
///
/// The caller is responsible for calling `std::process::exit()` with the
/// returned code when it is non-zero.
///
/// [`exit_codes::CHANGES_DETECTED`]: crate::pipeline::exit_codes::CHANGES_DETECTED
/// [`exit_codes::SUCCESS`]: crate::pipeline::exit_codes::SUCCESS
pub fn run_watch(config: WatchConfig) -> Result<i32> {
    super::ensure_output_format_supported("watch", config.output.format, WATCH_OUTPUT_FORMATS)?;
    // Validate that all watch directories exist
    for dir in &config.watch_dirs {
        if !dir.is_dir() {
            return Err(WatchError::DirNotFound(dir.clone()).into());
        }
    }

    crate::watch::run_watch_loop(&config)
}
