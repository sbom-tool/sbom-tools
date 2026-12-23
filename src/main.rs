//! sbom-tools: Semantic SBOM diff and analysis tool
//!
//! A format-agnostic SBOM comparison tool for `CycloneDX` and SPDX formats.

#![allow(clippy::needless_pass_by_value)]

mod cli_config;
mod command_line;
mod data_sources;

use sbom_tools::pipeline::exit_codes;

/// Restore the default `SIGPIPE` disposition.
///
/// Rust's runtime ignores `SIGPIPE`, so writes to a closed pipe surface as
/// `EPIPE` errors — which `println!`/`generate` turn into a panic (exit 101)
/// for pipelines like `sbom-tools completions bash | head`. Restoring
/// `SIG_DFL` makes the process terminate quietly (conventional exit 141),
/// matching standard CLI behaviour.
#[cfg(unix)]
fn reset_sigpipe() {
    unsafe extern "C" {
        fn signal(signum: std::ffi::c_int, handler: usize) -> usize;
    }
    /// `SIGPIPE` is 13 on every supported Unix (Linux, macOS, BSDs).
    const SIGPIPE: std::ffi::c_int = 13;
    /// `SIG_DFL` is 0 on every supported Unix.
    const SIG_DFL: usize = 0;
    // SAFETY: setting SIGPIPE back to its default disposition cannot violate
    // memory safety; this runs at the top of main() before any other threads
    // are spawned.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

fn main() {
    #[cfg(unix)]
    reset_sigpipe();

    // Central operational-error exit: every anyhow error (I/O, parse, config,
    // unsupported output format, invalid flag values) leaves with code 3 —
    // as do clap usage errors (`report_clap_error`) — so it can never
    // collide with gate codes (1 = verdict gates, 2 = diff/view
    // --fail-on-vuln and validate --fail-on-warning, 4 = --fail-on-vex-gap,
    // 5 = license-check denial, 6 = --fail-on-kev, 7 = diff ML regression).
    match command_line::run() {
        Ok(exit_codes::SUCCESS) => {}
        // A verdict (the command ran, and a gate tripped) or a usage error.
        Ok(code) => std::process::exit(code),
        Err(err) => {
            // Mirror the format the default `fn main() -> Result` termination
            // prints: message plus the "Caused by:" chain, each line cleaned.
            eprintln!("Error: {}", sbom_tools::cli::error_report(&err));
            std::process::exit(exit_codes::ERROR);
        }
    }
}
