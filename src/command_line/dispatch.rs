//! From parsed arguments to a running command.
//!
//! [`run`] parses the command line, loads the config file, builds the
//! configuration of the command that was asked for (each flag over the
//! file's setting) and calls the command's handler in `sbom_tools::cli`. It
//! gives back the exit code; only `main` ends the process.

use super::*;
use crate::data_sources::DataSources;

/// Print a clap error and give the documented exit code for it.
///
/// `--help`, `--version` and the `help` subcommand are requests, not errors:
/// their text goes to stdout and the exit code is 0. Every other clap error
/// is a usage error and exits 3, including help printed because a required
/// argument or subcommand is missing. Clap's own `Error::exit` uses 2, which
/// is also the `validate --fail-on-warning` and `--fail-on-vuln` gate code,
/// so a mistyped standard used to pass a pipeline that tolerates warnings.
/// The message keeps clap's formatting; only the exit code differs. It can
/// quote an argument, and an argument can be a file name from a pull request
/// (`validate *.json` with two matches): a message that needs cleaning is
/// printed cleaned, without color.
fn report_clap_error(err: &clap::Error) -> i32 {
    use clap::error::ErrorKind;
    let message = err.render().to_string();
    let clean = sbom_tools::cli::clean_lines(&message);
    // A closed stream is no reason to panic (clap's `Error::exit` also
    // ignores this result).
    let _ = if !err.use_stderr() || clean == message {
        err.print()
    } else {
        write!(io::stderr(), "{clean}")
    };
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    match err.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => exit_codes::SUCCESS,
        _ => exit_codes::ERROR,
    }
}

/// Say on stderr what was done, unless the run is quiet: `--quiet` leaves
/// warnings, errors and the reason a gate failed.
fn confirm(quiet: bool, message: &str) {
    if !quiet {
        eprintln!("{}", cli::clean_lines(message));
    }
}

/// A command that has no verdict to give: it succeeded, or it is an error.
fn done(result: Result<()>) -> Result<i32> {
    result.map(|()| exit_codes::SUCCESS)
}

/// Where the settings that `config show` and `config check` print come from.
/// Only `--quiet` itself hides this line, not the file's `behavior.quiet`: a
/// file must not hide that it is the one in use.
fn config_source(loaded_from: Option<&std::path::Path>, no_config: bool) -> String {
    match loaded_from {
        Some(path) => format!("Loaded from: {}", path.display()),
        None if no_config => {
            "Config discovery disabled (--no-config); showing defaults".to_string()
        }
        None => "No config file found; showing defaults".to_string(),
    }
}

/// Start the log on stderr.
///
/// The level is what the flags ask for: `debug` with `--verbose`, `warn` in a
/// quiet run, else `info`. `RUST_LOG`, when it is set, decides instead. Every
/// line of progress is a line of this log, so `--quiet` needs no help from
/// the commands: `view`, `quality`, `validate`, `query` and the multi-SBOM
/// commands went on logging under `-q`, each because it did not pass the flag
/// on.
fn start_logging(verbose: bool, quiet: bool, no_color: bool) {
    let level = match (verbose, quiet) {
        (true, _) => "debug",
        (false, true) => "warn",
        (false, false) => "info",
    };
    // ANSI escapes only when stderr is a live terminal and neither --no-color
    // nor the NO_COLOR convention (set to a non-empty value) asked for
    // monochrome — piped/redirected stderr stays clean.
    let ansi = std::io::stderr().is_terminal()
        && !no_color
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| level.to_string()),
        ))
        // Logs go to stderr so machine-readable report output on stdout
        // (`-o json`/`sarif`/`ndjson`) stays parseable when piped or redirected.
        .with(
            tracing_subscriber::fmt::layer()
                .fmt_fields(sbom_tools::cli::LogFields)
                .with_target(false)
                .with_ansi(ansi)
                .with_writer(std::io::stderr),
        )
        .init();
}

/// Run the command the arguments ask for, and give back its exit code.
///
/// A handler's verdict (a gate that tripped) comes back as its code, and so
/// does a usage error or a request for help; an operational error comes back
/// as `Err`. Nothing in here ends the process: `main` does, once.
pub(crate) fn run() -> Result<i32> {
    let matches = match Cli::command().try_get_matches() {
        Ok(matches) => matches,
        Err(err) => return Ok(report_clap_error(&err)),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => return Ok(report_clap_error(&err)),
    };

    // Never load the integration under review as live configuration.
    let inspect_req = match &cli.command {
        Commands::Doctor { file } => Some((None, file.as_deref(), "doctor")),
        Commands::Migrate {
            action: MigrationAction::Inspect { from, to, file },
        } => Some((
            Some((from.as_str(), to.as_str())),
            file.as_deref(),
            "migrate inspect --from 0.4.0 --to 0.5.0",
        )),
        _ => None,
    };
    if let Some((edge, file, usage_cmd)) = inspect_req {
        if let Some(path) = file {
            let f = std::fs::File::open(path)
                .with_context(|| format!("failed to open '{}' for inspection", path.display()))?;
            return Ok(sbom_tools::migration::run(f, io::stdout().lock(), edge)?);
        }
        if std::io::IsTerminal::is_terminal(&io::stdin()) {
            eprintln!(
                "No input provided on stdin (interactive terminal).\n\
                 Pipe a script, workflow, or config file, or pass a file path:\n  \
                 sbom-tools {usage_cmd} < path/to/file\n  \
                 sbom-tools {usage_cmd} path/to/file"
            );
            return Ok(exit_codes::ERROR);
        }
        return Ok(sbom_tools::migration::run(
            io::stdin().lock(),
            io::stdout().lock(),
            edge,
        )?);
    }

    // Load the file-based config once, up front, so every command can use it
    // as the base layer that explicit CLI flags override. Consuming commands
    // get a strict (validated) load so a broken file fails loudly; meta
    // commands (config management, completions, man, schema) get a lenient load
    // so they are never blocked by an unrelated invalid config.
    //
    // The log starts after this: `behavior.quiet` in the file decides what it
    // shows. What the loading has to say is kept until then.
    let uses_config = cli.command.consumes_config();
    let effective = if uses_config {
        EffectiveConfig::load(cli.config.as_deref(), cli.no_config)?
    } else {
        EffectiveConfig::load_lenient(cli.config.as_deref(), cli.no_config)
    };

    // One answer for the whole run, for every command and for the log.
    // `--verbose` asks for more than the default, so it wins over a `quiet`
    // from either place.
    let quiet = !cli.verbose && resolve_bool(cli.quiet, effective.config().behavior.quiet);
    start_logging(cli.verbose, quiet, cli.no_color);
    // `config show` and `config check` load the file themselves, and say what
    // they find.
    if !matches!(
        cli.command,
        Commands::Config {
            action: ConfigAction::Show | ConfigAction::Check
        }
    ) {
        effective.log_source(uses_config);
    }
    let config_file = effective.loaded_from().map(std::path::Path::to_path_buf);
    let mut app = effective.into_app_config();
    let data_sources = DataSources::of(&mut app, config_file.as_deref(), cli.config.is_some());
    let app = app;

    // Resolve offline mode once: the global --offline flag (or
    // SBOM_TOOLS_OFFLINE), OR the config file's enrichment.offline. Setting the
    // process-wide switch here makes every code path — including the cache
    // subcommand and watch loop — refuse network calls and serve stale cache.
    let offline = cli.offline || app.enrichment.as_ref().is_some_and(|e| e.offline);
    #[cfg(feature = "enrichment")]
    sbom_tools::enrichment::source::set_offline(offline);

    // The key never had an effect. A file that has it (every file `config
    // init` wrote) keeps loading for one more release, with this notice.
    if app.ecosystem_rules.detect_typosquats.is_some() {
        tracing::warn!(
            "ecosystem_rules.detect_typosquats in the config file is deprecated and has no \
             effect; remove the key (it will be an error in the next release) and use \
             `diff --warn-lookalikes` for look-alike package names"
        );
    }

    // No command read these either: the `tui:` block (in every file `config
    // init` wrote), and two keys of `enrichment:`. Same notice, same grace.
    if app.tui.is_some() {
        tracing::warn!(
            "tui in the config file is deprecated and has no effect: the TUI keeps its own \
             theme (press T in it) and has no other setting. Remove the block (it will be an \
             error in the next release)"
        );
    }
    if let Some(enrichment) = &app.enrichment {
        if enrichment.provider.is_some() {
            tracing::warn!(
                "enrichment.provider in the config file is deprecated and has no effect: \
                 vulnerability data comes from OSV. Remove the key (it will be an error in \
                 the next release)"
            );
        }
        if enrichment.max_concurrent.is_some() {
            tracing::warn!(
                "enrichment.max_concurrent in the config file is deprecated and has no \
                 effect. Remove the key (it will be an error in the next release)"
            );
        }
    }

    // No command read the block. A file that has it keeps loading for one
    // more release, with this notice.
    if app.output.streaming.is_some() {
        tracing::warn!(
            "output.streaming in the config file is deprecated and has no effect: `diff -o \
             json` has one layout for every input. Remove the block (it will be an error in \
             the next release); for one record per line, use `-o ndjson`"
        );
    }

    // Per-subcommand argument matches, used to detect which CLI flags were set
    // explicitly (vs. left at their clap default).
    let sub_matches = matches.subcommand().map(|(_, m)| m);

    // Dispatch to command handlers
    match cli.command {
        Commands::Doctor { .. } | Commands::Migrate { .. } => {
            anyhow::bail!("inspection must precede configuration loading")
        }
        Commands::Diff(args) => {
            let sm = sub_matches;
            if args.detect_typosquats {
                tracing::warn!(
                    "--detect-typosquats is deprecated and will be removed in the next \
                     release; use --warn-lookalikes"
                );
            }
            // The flags asked for the second layout of `-o json`. A script
            // that passes one reads that layout, so it is told, and not
            // handed the other one.
            let removed = if args.streaming {
                Some("--streaming")
            } else if args.streaming_threshold.is_some() {
                Some("--streaming-threshold")
            } else {
                None
            };
            if let Some(flag) = removed {
                anyhow::bail!(
                    "{flag} was removed: `diff -o json` has one layout for every input and \
                     is written to the output as it is produced, so there is no streaming \
                     mode to choose. Drop the flag; for one record per line, use `-o ndjson`"
                );
            }
            let enrichment = data_sources.settle(args.comparison.enrichment(
                &args.enrichment,
                sm,
                &app,
                offline,
            ))?;
            // The compliance inputs both SBOMs share, parsed like every other
            // compliance command's (config-file fallback for the class, the
            // PQC flags and the rule settings).
            let compliance = args.compliance.shared_run(&app)?;

            let config = DiffConfig {
                paths: DiffPaths {
                    old: args.old,
                    new: args.new,
                },
                output: OutputConfig {
                    format: output_format(
                        "diff",
                        args.output,
                        sm,
                        &app,
                        cli::REPORT_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    report_types: args.reports,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    streaming: None,
                    export_template: cli.export_template.clone(),
                    sarif_base: args.sarif.base(&app),
                    sarif_category: args.sarif.category(&app),
                    sarif_max_results: args.sarif.max_results(&app),
                    cra_violations: resolve_bool(args.cra_violations, app.output.cra_violations),
                    sla_days: app.output.sla_days,
                },
                matching: MatchingConfig {
                    fuzzy_preset: args.comparison.fuzzy_preset(sm, &app),
                    threshold: app.matching.threshold,
                    include_unchanged: resolve_bool(
                        args.include_unchanged,
                        app.matching.include_unchanged,
                    ),
                },
                filtering: FilterConfig {
                    only_changes: resolve_bool(args.only_changes, app.filtering.only_changes),
                    fail_on_ml_regression: resolve_bool(
                        args.fail_on_ml_regression,
                        app.filtering.fail_on_ml_regression,
                    ),
                    fail_on_crypto_regression: resolve_bool(
                        args.fail_on_crypto_regression,
                        app.filtering.fail_on_crypto_regression,
                    ),
                    ..args.comparison.filtering(&app)
                },
                behavior: BehaviorConfig {
                    explain_matches: resolve_bool(
                        args.explain_matches,
                        app.behavior.explain_matches,
                    ),
                    recommend_threshold: resolve_bool(
                        args.recommend_threshold,
                        app.behavior.recommend_threshold,
                    ),
                    warn_lookalikes: args.warn_lookalikes || args.detect_typosquats,
                    ..args.comparison.behavior(quiet, &app)
                },
                graph_diff: args.graph.config(sm, &app.graph_diff),
                rules: MatchingRulesPathConfig {
                    dry_run: resolve_bool(args.dry_run_rules, app.rules.dry_run),
                    ..args.comparison.rules(&app)
                },
                ecosystem_rules: EcosystemRulesConfig {
                    config_file: args
                        .ecosystem_rules
                        .or_else(|| app.ecosystem_rules.config_file.clone()),
                    disabled: resolve_bool(args.no_ecosystem_rules, app.ecosystem_rules.disabled),
                    detect_typosquats: None,
                },
                enrichment,
                compliance,
            };

            cli::run_diff(config)
        }

        Commands::View(args) => {
            args.unread_rules.warn("view");
            let sm = sub_matches;
            let enrichment =
                data_sources.settle(seed_enrichment(&args.enrichment, sm, &app, offline))?;
            let pqc = args.compliance.pqc(&app)?;
            let rules = args.compliance.rules(&app)?;

            let config = ViewConfig {
                sbom_path: args.sbom,
                output: OutputConfig {
                    format: output_format(
                        "view",
                        args.output,
                        sm,
                        &app,
                        cli::REPORT_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    report_types: ReportType::All,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    streaming: None,
                    export_template: cli.export_template.clone(),
                    sarif_base: args.sarif.base(&app),
                    sarif_category: args.sarif.category(&app),
                    sarif_max_results: args.sarif.max_results(&app),
                    cra_violations: false,
                    sla_days: app.output.sla_days,
                },
                validate_ntia: args.validate_ntia,
                min_severity: args.severity.or_else(|| app.filtering.min_severity.clone()),
                vulnerable_only: args.vulnerable_only,
                ecosystem_filter: args.ecosystem,
                fail_on_vuln: resolve_bool(args.fail_on_vuln, app.behavior.fail_on_vuln),
                bom_profile: args.bom_type,
                enrichment,
                cra_sidecar_path: args
                    .cra_sidecar
                    .cra_sidecar
                    .or_else(|| app.compliance.cra_sidecar.clone()),
                cra_product_class: args
                    .compliance
                    .cra_product_class
                    .or_else(|| app.compliance.cra_product_class.clone()),
                as_of: args.compliance.as_of,
                pqc_mode: Some(pqc.mode),
                pqc_profile: pqc.profile,
                cnsa_category: pqc.cnsa_category,
                rule_settings: rules.settings,
                include_excluded_scope: rules.include_excluded_scope,
            };
            cli::run_view(config)
        }

        Commands::Validate(args) => {
            let sm = sub_matches;
            // Standards: explicit --standard > config `compliance.standards`
            // > built-in default (ntia). Config values go through the same
            // alias-aware parser as the CLI flag.
            let standards: Vec<StandardSelector> =
                if arg_was_set_sub(sm, "standard") || app.compliance.standards.is_empty() {
                    args.standard
                } else {
                    app.compliance
                        .standards
                        .iter()
                        .map(|s| {
                            s.parse().map_err(|e| {
                                anyhow::anyhow!("invalid `compliance.standards` in config: {e}")
                            })
                        })
                        .collect::<Result<_>>()?
                };
            let output = output_format(
                "validate",
                args.output,
                sm,
                &app,
                cli::VALIDATE_OUTPUT_FORMATS,
            );
            let pqc = args.compliance.pqc(&app)?;
            let rules = args.compliance.rules(&app)?;
            // `--fail-on` adds to the config file's `compliance.fail_on`
            // (validated at load, so a typo never gets here).
            let mut fail_on = app
                .compliance
                .fail_on
                .iter()
                .map(|id| {
                    cli::parse_fail_on_arg(id)
                        .map_err(|e| anyhow::anyhow!("invalid `compliance.fail_on` {id}: {e}"))
                })
                .collect::<Result<Vec<&'static str>>>()?;
            for id in &args.fail_on {
                if !fail_on.contains(id) {
                    fail_on.push(id);
                }
            }
            cli::run_validate(
                args.sbom,
                standards,
                output,
                args.output_file,
                resolve_bool(args.fail_on_warning, app.compliance.fail_on_warning),
                args.summary,
                args.cra_sidecar
                    .cra_sidecar
                    .or_else(|| app.compliance.cra_sidecar.clone()),
                args.compliance
                    .cra_product_class
                    .or_else(|| app.compliance.cra_product_class.clone()),
                args.compliance.as_of.as_deref(),
                args.require_applicable,
                args.json_schema,
                args.sarif.base(&app),
                args.sarif.category(&app),
                args.sarif_include_passes,
                args.sarif
                    .max_results(&app)
                    .unwrap_or(sbom_tools::reports::DEFAULT_SARIF_MAX_RESULTS),
                pqc,
                &rules,
                &fail_on,
            )
        }

        Commands::DiffMulti(args) => {
            let sm = sub_matches;
            let enrichment = data_sources.settle(args.comparison.enrichment(
                &args.enrichment,
                sm,
                &app,
                offline,
            ))?;
            let config = MultiDiffConfig {
                baseline: args.baseline,
                targets: args.targets,
                output: OutputConfig {
                    format: output_format(
                        "diff-multi",
                        args.output,
                        sm,
                        &app,
                        cli::MULTI_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    export_template: cli.export_template.clone(),
                    sarif_base: None,
                    sarif_category: None,
                    sarif_max_results: None,
                    sla_days: app.output.sla_days,
                    ..Default::default()
                },
                matching: MatchingConfig {
                    fuzzy_preset: args.comparison.fuzzy_preset(sm, &app),
                    include_unchanged: resolve_bool(
                        args.include_unchanged,
                        app.matching.include_unchanged,
                    ),
                    threshold: app.matching.threshold,
                },
                filtering: args.comparison.filtering(&app),
                behavior: args.comparison.behavior(quiet, &app),
                graph_diff: args.graph.config(sm, &app.graph_diff),
                rules: args.comparison.rules(&app),
                ecosystem_rules: app.ecosystem_rules.clone(),
                enrichment,
            };
            cli::run_diff_multi(config)
        }

        Commands::Timeline(args) => {
            let sm = sub_matches;
            let enrichment = data_sources.settle(args.comparison.enrichment(
                &args.enrichment,
                sm,
                &app,
                offline,
            ))?;
            // The compliance run the trend checks every SBOM with, parsed
            // like `diff`'s.
            let compliance = args.compliance.shared_run(&app)?;
            let config = TimelineConfig {
                sbom_paths: args.sboms,
                output: OutputConfig {
                    format: output_format(
                        "timeline",
                        args.output,
                        sm,
                        &app,
                        cli::MULTI_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    export_template: cli.export_template.clone(),
                    sarif_base: None,
                    sarif_category: None,
                    sarif_max_results: None,
                    sla_days: app.output.sla_days,
                    ..Default::default()
                },
                matching: MatchingConfig {
                    fuzzy_preset: args.comparison.fuzzy_preset(sm, &app),
                    threshold: app.matching.threshold,
                    ..Default::default()
                },
                filtering: args.comparison.filtering(&app),
                behavior: args.comparison.behavior(quiet, &app),
                graph_diff: args.graph.config(sm, &app.graph_diff),
                rules: args.comparison.rules(&app),
                ecosystem_rules: app.ecosystem_rules.clone(),
                enrichment,
                compliance,
            };
            cli::run_timeline(config)
        }

        Commands::Matrix(args) => {
            let sm = sub_matches;
            let enrichment = data_sources.settle(args.comparison.enrichment(
                &args.enrichment,
                sm,
                &app,
                offline,
            ))?;
            let config = MatrixConfig {
                sbom_paths: args.sboms,
                output: OutputConfig {
                    format: output_format(
                        "matrix",
                        args.output,
                        sm,
                        &app,
                        cli::MULTI_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    export_template: cli.export_template.clone(),
                    sarif_base: None,
                    sarif_category: None,
                    sarif_max_results: None,
                    sla_days: app.output.sla_days,
                    ..Default::default()
                },
                matching: MatchingConfig {
                    fuzzy_preset: args.comparison.fuzzy_preset(sm, &app),
                    threshold: app.matching.threshold,
                    ..Default::default()
                },
                cluster_threshold: args.cluster_threshold,
                filtering: args.comparison.filtering(&app),
                behavior: args.comparison.behavior(quiet, &app),
                graph_diff: args.graph.config(sm, &app.graph_diff),
                rules: args.comparison.rules(&app),
                ecosystem_rules: app.ecosystem_rules.clone(),
                enrichment,
            };
            cli::run_matrix(config)
        }

        Commands::Quality(args) => {
            args.unread_rules.warn("quality");
            let sm = sub_matches;
            let output = output_format(
                "quality",
                args.output,
                sm,
                &app,
                cli::QUALITY_OUTPUT_FORMATS,
            );
            // Profile: explicit --profile > config `compliance.profile` >
            // the document's (cbom for a CBOM, else standard), which the
            // command picks once it has read the SBOM. Config values go
            // through the same alias-aware parser as the CLI flag.
            let profile = match args.profile {
                Some(named) => Some(named),
                None => app
                    .compliance
                    .profile
                    .as_ref()
                    .map(|p| {
                        p.parse().map_err(|e| {
                            anyhow::anyhow!("invalid `compliance.profile` in config: {e}")
                        })
                    })
                    .transpose()?,
            };
            let enrichment =
                data_sources.settle(seed_enrichment(&args.enrichment, sm, &app, offline))?;
            let pqc = args.compliance.pqc(&app)?;
            let rules = args.compliance.rules(&app)?;
            cli::run_quality(
                args.sbom,
                profile,
                output,
                args.output_file,
                args.recommendations,
                args.metrics,
                args.min_score.or(app.compliance.min_score),
                resolve_bool(
                    args.fail_on_noncompliant,
                    app.compliance.fail_on_noncompliant,
                ),
                resolve_bool(cli.no_color, app.output.no_color),
                args.cra_sidecar
                    .cra_sidecar
                    .or_else(|| app.compliance.cra_sidecar.clone()),
                args.compliance
                    .cra_product_class
                    .or_else(|| app.compliance.cra_product_class.clone()),
                args.compliance.as_of,
                enrichment,
                args.sarif.base(&app),
                args.sarif.category(&app),
                args.sarif
                    .max_results(&app)
                    .unwrap_or(sbom_tools::reports::DEFAULT_SARIF_MAX_RESULTS),
                pqc,
                rules,
            )
        }

        Commands::Query(args) => {
            args.unread_rules.warn("query");
            let sm = sub_matches;
            let (pattern, sbom_paths) = query_args::split(&args.args)?;
            let searched_as_text = pattern.as_deref().and_then(query_args::searched_as_text);
            let missing_first_file = query_args::missing_first_file(&args.args);

            if sbom_paths.is_empty() {
                anyhow::bail!("No SBOM files specified. Usage: sbom-tools query [PATTERN] FILE...");
            }

            // Route through the shared seeder so the config file's `enrichment:`
            // block applies (ValueSource precedence) and the global --offline
            // flag is carried into the config. seed_enrichment already folds
            // `offline` in, so no double-setting is needed below.
            let enrichment =
                data_sources.settle(seed_enrichment(&args.enrichment, sm, &app, offline))?;

            let quantum_safe_filter = if args.quantum_safe {
                Some(true)
            } else if args.quantum_vulnerable {
                Some(false)
            } else {
                None
            };

            let filter = cli::QueryFilter {
                pattern,
                name: args.name,
                purl: args.purl,
                version: args.version,
                license: args.license,
                ecosystem: args.ecosystem,
                supplier: args.supplier,
                affected_by: args.affected_by,
                crypto_type: args.crypto_type,
                algorithm_family: args.algorithm_family,
                quantum_safe: quantum_safe_filter,
                component_type: args.component_type,
                architecture: args.architecture,
                ml_task: args.ml_task,
                dataset_sensitivity: args.dataset_sensitivity,
            };

            let config = QueryConfig {
                sbom_paths,
                output: OutputConfig {
                    format: output_format(
                        "query",
                        args.output,
                        sm,
                        &app,
                        cli::QUERY_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    report_types: ReportType::All,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    streaming: None,
                    export_template: None,
                    sarif_base: None,
                    sarif_category: None,
                    sarif_max_results: None,
                    cra_violations: false,
                    sla_days: app.output.sla_days,
                },
                enrichment,
                limit: args.limit,
                group_by_sbom: args.group_by_sbom,
            };

            if filter.is_empty()
                && let Some(reason) = missing_first_file
            {
                anyhow::bail!(reason);
            }
            let code = cli::run_query(config, filter)?;
            if code == exit_codes::NO_MATCHES
                && let Some(hint) = searched_as_text
            {
                eprintln!("{}", cli::clean_lines(&hint));
            }
            Ok(code)
        }

        Commands::Vex { action } => {
            // Argument matches of the nested vex sub-subcommand
            // (apply/status/filter/export), for CLI-explicitness detection.
            let vex_sub = sub_matches.and_then(|m| m.subcommand()).map(|(_, m)| m);
            let (args, cli_action) = match action {
                VexAction::Apply(args) => (args, cli::VexAction::Apply),
                VexAction::Status(args) => (args, cli::VexAction::Status),
                VexAction::Filter(args) => (args, cli::VexAction::Filter),
                VexAction::Export(export_args) => {
                    let fmt = match export_args.output {
                        VexExportFormatArg::Csaf => cli::VexExportFormat::Csaf,
                    };
                    let synth_args = VexArgs {
                        sbom: export_args.sbom,
                        vex: export_args.vex,
                        output: ReportFormat::Json,
                        output_file: export_args.output_file,
                        actionable_only: false,
                        state: None,
                        enrich_vulns: false,
                        enrich_eol: false,
                        vuln_cache_ttl: 24,
                        vuln_cache_dir: None,
                        refresh_vulns: false,
                        api_timeout: 10,
                    };
                    (synth_args, cli::VexAction::Export(fmt))
                }
            };

            // `vex export` exposes no enrichment flags (it exports existing
            // state), so it always runs with enrichment disabled. The other
            // vex actions honor the config file's `enrichment:` block exactly
            // like diff/view/query, with explicit CLI flags winning.
            let enrichment = if matches!(cli_action, cli::VexAction::Export(_)) {
                EnrichmentConfig {
                    enabled: false,
                    provider: None,
                    cache_ttl_hours: args.vuln_cache_ttl,
                    max_concurrent: None,
                    cache_dir: args.vuln_cache_dir.clone(),
                    bypass_cache: args.refresh_vulns,
                    timeout_secs: args.api_timeout,
                    enable_eol: false,
                    vex_paths: Vec::new(), // VEX paths handled separately
                    offline,
                    ..Default::default()
                }
            } else {
                data_sources.settle(seed_vex_enrichment(&args, vex_sub, &app, offline))?
            };

            let resolved_output = if matches!(cli_action, cli::VexAction::Export(_)) {
                args.output
            } else {
                output_format("vex", args.output, vex_sub, &app, cli::VEX_OUTPUT_FORMATS)
            };

            let config = sbom_tools::config::VexConfig {
                sbom_path: args.sbom,
                vex_paths: args.vex,
                output_format: resolved_output,
                output_file: args.output_file,
                quiet,
                actionable_only: args.actionable_only,
                filter_state: args.state,
                enrichment,
            };

            cli::run_vex(config, cli_action)
        }

        Commands::Watch(args) => {
            args.unread_rules.warn("watch");
            let sm = sub_matches;
            let enrichment =
                data_sources.settle(seed_enrichment(&args.enrichment, sm, &app, offline))?;

            let config = WatchConfig {
                watch_dirs: args.dirs,
                poll_interval: parse_duration(&args.interval)?,
                enrich_interval: parse_duration(&args.enrich_interval)?,
                debounce: parse_duration(&args.debounce)?,
                output: OutputConfig {
                    format: output_format(
                        "watch",
                        args.output,
                        sm,
                        &app,
                        cli::WATCH_OUTPUT_FORMATS,
                    ),
                    file: args.output_file,
                    report_types: ReportType::All,
                    no_color: resolve_bool(cli.no_color, app.output.no_color),
                    streaming: None,
                    export_template: None,
                    sarif_base: None,
                    sarif_category: None,
                    sarif_max_results: None,
                    cra_violations: false,
                    sla_days: app.output.sla_days,
                },
                enrichment,
                webhook_url: args.webhook,
                exit_on_change: args.exit_on_change,
                max_snapshots: args.max_snapshots,
                quiet,
                dry_run: args.dry_run,
                cra_standards_enabled: args.cra_standards,
                cra_standards_interval: parse_duration(&args.cra_standards_interval)?,
                cra_standards_timeout: parse_duration(&args.cra_standards_timeout)?,
            };

            cli::run_watch(config)
        }

        Commands::Completions { shell } => {
            generate(shell, &mut Cli::command(), "sbom-tools", &mut io::stdout());
            Ok(exit_codes::SUCCESS)
        }

        Commands::ConfigSchema {
            output_file,
            old_output,
        } => {
            if old_output.is_some() {
                warn_renamed_path_option("`config-schema -o FILE`", "-O/--output-file");
            }
            let schema = sbom_tools::config::generate_json_schema();
            match output_file.or(old_output) {
                Some(path) => {
                    sbom_tools::pipeline::write_file(&path, &schema)?;
                    confirm(quiet, &format!("Schema written to {}", path.display()));
                }
                None => {
                    println!("{schema}");
                }
            }
            Ok(exit_codes::SUCCESS)
        }

        Commands::Config { action } => match action {
            ConfigAction::Show => {
                // Strict like every consuming command: an explicit --config
                // that is missing or unparseable is an error, never a silent
                // fallback to a different discovered file or defaults.
                let loaded_from = if cli.no_config {
                    None
                } else {
                    sbom_tools::config::discover_config_file(cli.config.as_deref())
                };
                let mut config = match &loaded_from {
                    Some(path) => {
                        sbom_tools::config::load_config_file(path).with_context(|| {
                            format!("failed to load config file {}", path.display())
                        })?
                    }
                    None => AppConfig::default(),
                };
                confirm(
                    cli.quiet,
                    &format!("# {}", config_source(loaded_from.as_deref(), cli.no_config)),
                );
                let sources =
                    DataSources::of(&mut config, loaded_from.as_deref(), cli.config.is_some());
                if let Some(notice) = sources.notice() {
                    eprintln!("# {notice}");
                }
                let yaml =
                    serde_yaml_ng::to_string(&config).context("failed to serialize config")?;
                print!("{yaml}");
                Ok(exit_codes::SUCCESS)
            }
            ConfigAction::Path => {
                // The answer, so `--quiet` does not hide it.
                let answer = |line: &str| confirm(false, line);
                answer("Config file search paths (in order):");
                for dir in sbom_tools::config::config_search_dirs() {
                    answer(&format!("  {}", dir.display()));
                }
                answer("");
                answer("Recognized file names:");
                for name in sbom_tools::config::CONFIG_FILE_NAMES {
                    answer(&format!("  {name}"));
                }
                answer("");
                if cli.no_config {
                    answer("No config file is used: discovery is disabled (--no-config).");
                    return Ok(exit_codes::SUCCESS);
                }
                match sbom_tools::config::discover_config_file(cli.config.as_deref()) {
                    Some(path) => {
                        if cli.config.is_some() && !path.exists() {
                            anyhow::bail!("config file not found: {}", path.display());
                        }
                        answer(&format!("Active config file: {}", path.display()));
                    }
                    None => answer("No config file found."),
                }
                Ok(exit_codes::SUCCESS)
            }
            ConfigAction::Init => {
                let target = std::env::current_dir()
                    .context("cannot determine current directory")?
                    .join(".sbom-tools.yaml");
                if target.exists() {
                    anyhow::bail!(
                        "{} already exists. Remove it first to re-initialize.",
                        target.display()
                    );
                }
                let content = sbom_tools::config::generate_full_example_config();
                sbom_tools::pipeline::write_file(&target, content)?;
                confirm(quiet, &format!("Created {}", target.display()));
                Ok(exit_codes::SUCCESS)
            }
            ConfigAction::Check => {
                // Strict load: surfaces a hard error (with field-level detail)
                // when the discovered config fails validation.
                let checked = EffectiveConfig::load(cli.config.as_deref(), cli.no_config)?;
                confirm(
                    cli.quiet,
                    &format!(
                        "# Valid. {}",
                        config_source(checked.loaded_from(), cli.no_config)
                    ),
                );
                let loaded_from = checked.loaded_from().map(std::path::Path::to_path_buf);
                let mut config = checked.into_app_config();
                let sources =
                    DataSources::of(&mut config, loaded_from.as_deref(), cli.config.is_some());
                if let Some(notice) = sources.notice() {
                    eprintln!("# {notice}");
                }
                let yaml =
                    serde_yaml_ng::to_string(&config).context("failed to serialize config")?;
                print!("{yaml}");
                Ok(exit_codes::SUCCESS)
            }
        },

        Commands::Verify { action } => {
            let cli_action = match action {
                VerifyAction::Hash {
                    file,
                    expected,
                    hash_file,
                } => cli::VerifyAction::Hash {
                    file,
                    expected,
                    hash_file,
                },
                VerifyAction::AuditHashes { file, output } => cli::VerifyAction::AuditHashes {
                    file,
                    format: output.format().to_string(),
                    output_file: output.output_file,
                },
                VerifyAction::ModelWeights {
                    file,
                    model_dir,
                    output,
                } => cli::VerifyAction::ModelWeights {
                    file,
                    model_dir,
                    format: output.format().to_string(),
                    output_file: output.output_file,
                },
                VerifyAction::Receipt { file, output } => cli::VerifyAction::Receipt {
                    file,
                    format: output.format().to_string(),
                    output_file: output.output_file,
                },
                VerifyAction::ReceiptAggregate {
                    receipts,
                    policy,
                    output,
                } => cli::VerifyAction::ReceiptAggregate {
                    receipts,
                    policy,
                    format: output.format().to_string(),
                    output_file: output.output_file,
                },
                VerifyAction::ReceiptGenerate {
                    input,
                    output_file,
                    old_output,
                } => {
                    if old_output.is_some() {
                        warn_renamed_path_option(
                            "`verify receipt-generate --output FILE`",
                            "-O/--output-file",
                        );
                    }
                    cli::VerifyAction::ReceiptGenerate {
                        input,
                        output_file: output_file
                            .or(old_output)
                            .context("no --output-file for the receipt")?,
                    }
                }
            };

            cli::run_verify(cli_action, quiet)
        }

        #[cfg(feature = "enrichment")]
        Commands::Cache { action } => cli::run_cache(action, quiet),

        Commands::LicenseCheck(args) => cli::run_license_check(
            &args.file,
            args.policy.as_ref(),
            args.check_propagation,
            args.strict,
            args.output.format(),
            args.output.output_file,
            quiet,
        ),

        #[cfg(feature = "enrichment")]
        Commands::Enrich(args) => {
            args.unread_rules.warn("enrich");
            // Same layering as diff/view/query: the config file's `enrichment:`
            // block is the base and explicit CLI flags win.
            let enrichment = data_sources.settle(seed_enrichment(
                &args.enrichment,
                sub_matches,
                &app,
                offline,
            ))?;

            cli::run_enrich(&args.file, args.output_file.as_ref(), enrichment, quiet)
        }

        Commands::Tailor(args) => {
            let config = sbom_tools::serialization::TailorConfig {
                include_name_pattern: args.include_name,
                include_types: args
                    .include_types
                    .map(|s| s.split(',').map(|t| t.trim().to_string()).collect())
                    .unwrap_or_default(),
                exclude_ecosystems: args
                    .exclude_ecosystems
                    .map(|s| s.split(',').map(|e| e.trim().to_string()).collect())
                    .unwrap_or_default(),
                strip_vulns: args.strip_vulns,
                strip_extensions: args.strip_extensions,
                ..Default::default()
            };

            cli::run_tailor(&args.file, args.output_file.as_ref(), config, quiet)
        }

        Commands::Merge(args) => {
            let config = sbom_tools::serialization::MergeConfig {
                dedup_strategy: args.dedup,
            };

            cli::run_merge(
                &args.primary,
                &args.secondary,
                args.output_file.as_ref(),
                config,
                quiet,
            )
        }

        Commands::Convert(args) => cli::run_convert(
            &args.file,
            &args.to,
            args.output_file.as_ref(),
            args.preserve,
            quiet,
        ),

        // Same config fallback as validate/quality/view: the `compliance:`
        // section supplies the sidecar path and product class when the CLI
        // flags are absent, so the dossier agrees with the validate verdict
        // produced under the same config.
        Commands::CraDocs(args) => {
            if args.old_output.is_some() {
                warn_renamed_path_option("`cra-docs -o DIR`", "-O/--output-dir");
            }
            let pqc = args.compliance.pqc(&app)?;
            let rules = args.compliance.rules(&app)?;
            done(cli::run_cra_docs_with_force(
                args.sbom,
                args.old_output.unwrap_or(args.output_dir),
                args.cra_sidecar
                    .cra_sidecar
                    .or_else(|| app.compliance.cra_sidecar.clone()),
                args.compliance
                    .cra_product_class
                    .or_else(|| app.compliance.cra_product_class.clone()),
                args.compliance.as_of.as_deref(),
                args.force,
                pqc,
                &rules,
            ))
        }

        Commands::CraStandardsWatch(args) => done(cli::run_cra_standards_watch(
            cli::WatchOutputFormat::parse(args.output.format())?,
            args.check_online,
            args.timeout,
            args.output.output_file,
        )),

        Commands::Rules(args) => match args.action {
            Some(RulesAction::Explain(explain)) => done(cli::run_rules_explain(
                explain.rule_id,
                explain.output.into(),
                explain.output_file,
            )),
            None => done(cli::run_rules(
                &args.standard,
                args.output.into(),
                args.output_file,
            )),
        },

        Commands::Man => {
            let cmd = Cli::command();
            let man = clap_mangen::Man::new(cmd);
            let mut buf = Vec::new();
            man.render(&mut buf).context("failed to render man page")?;
            io::stdout().write_all(&buf)?;
            Ok(exit_codes::SUCCESS)
        }
    }
}
