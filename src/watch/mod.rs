//! Continuous monitoring / watch mode for SBOMs.
//!
//! Polls directories for SBOM file changes and optionally re-enriches
//! with vulnerability/EOL data on a configurable interval, firing alerts
//! through pluggable sinks (stdout, NDJSON, webhook).

pub(crate) mod alerts;
pub(crate) mod config;
pub(crate) mod loop_impl;
pub(crate) mod monitor;
pub(crate) mod state;
pub(crate) mod stop;

pub use config::{WatchConfig, parse_duration};
pub use loop_impl::run_watch_loop;

/// Errors specific to the watch subsystem.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WatchError {
    #[error("invalid interval '{0}': expected format like 30s, 5m, 1h")]
    InvalidInterval(String),

    #[error(
        "no SBOM files found in watched directories. An SBOM is known by its name, such as \
         app.cdx.json, app.spdx.json, sbom.json or app-bom.xml"
    )]
    NoFilesFound,

    /// A polling interval of zero, which would keep a processor core busy.
    #[error("the polling interval (--interval) must be longer than zero, such as 1s or 500ms")]
    ZeroInterval,

    #[error("watch directory does not exist: {}", .0.display())]
    DirNotFound(std::path::PathBuf),

    #[error("webhook delivery failed: {0}")]
    WebhookFailed(String),

    /// An option whose only use is a network call, given in offline mode.
    #[error(
        "{option} {does}, and offline mode is on (--offline, SBOM_TOOLS_OFFLINE, or \
         enrichment.offline in the config file): remove {option}, or turn offline mode off"
    )]
    NetworkOptionOffline {
        /// The command-line option, as the user typed it.
        option: &'static str,
        /// What the option does over the network.
        does: &'static str,
    },
}
