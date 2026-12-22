//! The options that say what a command prints and where it goes.
//!
//! `-o` is the format of a report and `-O` the file it is written to, in
//! every command. `-o` was a file in `config-schema` and a folder in
//! `cra-docs`, and the format was `-f` in `verify` and `license-check`, so
//! each command had to be looked up.

use super::{AppConfig, ArgMatches, Args, PathBuf, ReportFormat, ValueEnum, arg_was_set_sub, cli};
use clap::builder::{EnumValueParser, PossibleValue, PossibleValuesParser, TypedValueParser};

/// The value parser of `-o` in a command that prints a report.
///
/// `--help` and the shell completions list the formats the command has: five
/// commands listed all 13 and refused most of them. A format that only
/// another command has still parses here, and the command refuses it
/// (`ensure_output_format_supported`), so that a format is refused in one
/// way, whether it was typed or a library caller asked for it.
#[derive(Clone, Copy)]
pub(super) struct FormatParser {
    supported: &'static [ReportFormat],
    /// What `auto` stands for in the command.
    auto: &'static str,
}

const TUI_OR_SUMMARY: &str = "TUI on a terminal, summary otherwise";
const TUI_OR_JSON: &str = "TUI on a terminal, JSON otherwise";
const SUMMARY: &str = "The same as summary";

impl FormatParser {
    /// `diff` and `view`
    pub(super) const REPORT: Self = Self::new(cli::REPORT_OUTPUT_FORMATS, TUI_OR_SUMMARY);
    /// `diff-multi`, `timeline` and `matrix`
    pub(super) const MULTI: Self = Self::new(cli::MULTI_OUTPUT_FORMATS, TUI_OR_JSON);
    pub(super) const VALIDATE: Self = Self::new(cli::VALIDATE_OUTPUT_FORMATS, SUMMARY);
    pub(super) const QUALITY: Self = Self::new(cli::QUALITY_OUTPUT_FORMATS, SUMMARY);
    pub(super) const QUERY: Self = Self::new(cli::QUERY_OUTPUT_FORMATS, "The same as table");
    pub(super) const WATCH: Self = Self::new(cli::WATCH_OUTPUT_FORMATS, SUMMARY);
    /// `vex apply` and `vex filter`
    pub(super) const VEX_LIST: Self = Self::new(cli::VEX_OUTPUT_FORMATS, "The same as json");
    pub(super) const VEX_STATUS: Self = Self::new(
        cli::VEX_OUTPUT_FORMATS,
        "summary on standard output, json in a file (-O)",
    );

    const fn new(supported: &'static [ReportFormat], auto: &'static str) -> Self {
        Self { supported, auto }
    }

    fn values(self) -> impl Iterator<Item = PossibleValue> {
        self.supported.iter().filter_map(move |format| {
            let value = format.to_possible_value()?;
            Some(match format {
                ReportFormat::Auto => value.help(self.auto),
                _ => value,
            })
        })
    }
}

impl TypedValueParser for FormatParser {
    type Value = ReportFormat;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<ReportFormat, clap::Error> {
        EnumValueParser::<ReportFormat>::new()
            .parse_ref(cmd, arg, value)
            // No command has it. The error lists the formats of this one, and
            // names the closest of them.
            .map_err(|unknown| {
                PossibleValuesParser::new(self.values())
                    .parse_ref(cmd, arg, value)
                    .err()
                    .unwrap_or(unknown)
            })
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(self.values()))
    }
}

/// `-o` and `-O` of the commands that print a table or JSON (`license-check`,
/// `cra-standards-watch` and four actions of `verify`).
#[derive(Args, Debug)]
pub(super) struct TableJsonArgs {
    /// Output format
    // `-f` and `--format` were its names in these commands. They mean the
    // same thing, so they go on working.
    #[arg(
        short,
        long,
        short_alias = 'f',
        alias = "format",
        value_enum,
        default_value_t
    )]
    output: TableJsonFormat,

    /// Output file path (stdout if not specified)
    #[arg(short = 'O', long)]
    pub(super) output_file: Option<PathBuf>,
}

impl TableJsonArgs {
    pub(super) fn format(&self) -> &'static str {
        match self.output {
            TableJsonFormat::Table => "table",
            TableJsonFormat::Json => "json",
        }
    }
}

/// The formats of a command that has these two alone. Separate from
/// [`ReportFormat`], so that another value is refused when it is parsed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum TableJsonFormat {
    /// Human-readable table
    #[default]
    Table,
    /// Machine-readable JSON
    Json,
}

/// The output format of a run: `-o` when it was typed, else the config file's
/// `output.format`, else the command's default (`typed` is the default when
/// nothing was typed).
///
/// The file has one format for all commands, and only `json` works for every
/// one. A command without a renderer for it falls back to its own default,
/// with a debug note: nobody asked *this* command for that format. `validate`
/// and `quality` did this from the start; `format: html`, set for `diff`,
/// ended `query`, `watch` and the multi-SBOM commands with an error. A format
/// typed with `-o` is not judged here: the command refuses one it lacks.
pub(super) fn output_format(
    command: &str,
    typed: ReportFormat,
    matches: Option<&ArgMatches>,
    app: &AppConfig,
    supported: &[ReportFormat],
) -> ReportFormat {
    let configured = app.output.format;
    if arg_was_set_sub(matches, "output") {
        return typed;
    }
    // `auto` is the default of every command. A configured `tui` means the
    // same: the TUI where it can open, and not an error in a pipe or a run
    // that writes a file.
    if matches!(configured, ReportFormat::Auto | ReportFormat::Tui) {
        return typed;
    }
    if supported.contains(&configured) {
        return configured;
    }
    tracing::debug!(
        "config output.format '{configured}' is not supported by `sbom-tools {command}`; \
         falling back to the command default"
    );
    typed
}

/// Say that `old`, which names a path, has another name now.
///
/// `-o` took a path in three commands, where it is the format of a report in
/// all others. It works for one more release in them.
pub(super) fn warn_renamed_path_option(old: &str, new: &str) {
    tracing::warn!(
        "{old} is deprecated and will be removed in the next release: -o is the format of a \
         report in every other command. Use {new}"
    );
}
