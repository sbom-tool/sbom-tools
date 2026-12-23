//! Who may say where the data of a run comes from.
//!
//! A config file can name the servers that are asked for vulnerability data
//! and the folder their answers are cached in. Whoever writes those settings
//! decides what a gate sees: a server that finds nothing makes any SBOM pass,
//! and so does a prepared cache. They are read from a file the user chose:
//! one named with `--config`, or one in a folder of their own. A file that
//! discovery found in the working directory or the repository can be part of
//! the pull request the gate is there for.
//!
//! From such a file the settings are taken out as soon as it is loaded, so
//! that no command can use them by mistake, and a run they would have applied
//! to stops ([`DataSources::settle`]). It does not go on with the public
//! server instead: the file may be there to keep package names from it.

use anyhow::Result;
use sbom_tools::config::{AppConfig, EnrichmentConfig};
use sbom_tools::pipeline::EnrichmentSource;
use std::path::{Path, PathBuf};

/// A setting of the `enrichment:` block that says where data comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Setting {
    ApiBase,
    KevUrl,
    EpssUrl,
    HuggingfaceUrl,
    CacheDir,
}

impl Setting {
    const ALL: [Self; 5] = [
        Self::ApiBase,
        Self::KevUrl,
        Self::EpssUrl,
        Self::HuggingfaceUrl,
        Self::CacheDir,
    ];

    /// The setting, as a config file spells it.
    const fn key(self) -> &'static str {
        match self {
            Self::ApiBase => "enrichment.api_base",
            Self::KevUrl => "enrichment.kev_url",
            Self::EpssUrl => "enrichment.epss_url",
            Self::HuggingfaceUrl => "enrichment.huggingface_url",
            Self::CacheDir => "enrichment.cache_dir",
        }
    }

    /// Take the setting out of a file's block, and say whether it was there.
    fn take(self, file: &mut EnrichmentConfig) -> bool {
        match self {
            Self::ApiBase => file.api_base.take().is_some(),
            Self::KevUrl => file.kev_url.take().is_some(),
            Self::EpssUrl => file.epss_url.take().is_some(),
            Self::HuggingfaceUrl => file.huggingface_url.take().is_some(),
            Self::CacheDir => file.cache_dir.take().is_some(),
        }
    }

    /// Whether `run`, without the setting, would have used it: a source it is
    /// for is asked, and the command line says nothing in its place.
    fn applies_to(self, run: &EnrichmentConfig) -> bool {
        match self {
            Self::ApiBase => run.enabled && run.api_base.is_none(),
            Self::KevUrl => run.enable_kev && run.kev_url.is_none(),
            Self::EpssUrl => run.enable_epss && run.epss_url.is_none(),
            Self::HuggingfaceUrl => run.enable_huggingface && run.huggingface_url.is_none(),
            // Every source but the VEX documents keeps its answers.
            Self::CacheDir => {
                run.cache_dir.is_none()
                    && EnrichmentSource::ALL
                        .iter()
                        .any(|source| *source != EnrichmentSource::Vex && source.requested(run))
            }
        }
    }
}

/// What a config file says about where data comes from, and is not used.
#[derive(Debug, Default)]
pub struct DataSources {
    left_out: Option<(PathBuf, Vec<Setting>)>,
}

impl DataSources {
    /// Take the settings out of `config`, read from the file at `path`,
    /// unless the user chose the file: `named` with `--config`, or in a
    /// folder of their own.
    pub fn of(config: &mut AppConfig, path: Option<&Path>, named: bool) -> Self {
        let (Some(path), Some(block)) = (path, config.enrichment.as_mut()) else {
            return Self::default();
        };
        if named || is_in_a_folder_of_the_user(path) {
            return Self::default();
        }
        let found: Vec<_> = Setting::ALL
            .into_iter()
            .filter(|setting| setting.take(block))
            .collect();
        Self {
            left_out: (!found.is_empty()).then(|| (path.to_path_buf(), found)),
        }
    }

    /// Check the final enrichment settings of a run.
    ///
    /// A run that a setting left out would have applied to stops. One that
    /// asks another server than the public one names it on stderr, with
    /// `--quiet` too: the log of a gate shows where its data came from, and
    /// nothing of the credentials in the address.
    pub fn settle(&self, run: EnrichmentConfig) -> Result<EnrichmentConfig> {
        if let Some((path, settings)) = &self.left_out {
            let used: Vec<_> = settings
                .iter()
                .filter(|setting| setting.applies_to(&run))
                .map(|setting| setting.key())
                .collect();
            if !used.is_empty() {
                let file = path.display();
                let (refused, them) = if used.len() == 1 {
                    ("is not accepted: it decides", "the setting")
                } else {
                    ("are not accepted: they decide", "the settings")
                };
                anyhow::bail!(
                    "{} in {file} {refused} where vulnerability data comes from, and the file was \
                     found in the working directory or the repository. If you trust the file, name \
                     it with --config {file}. If not, remove {them}, or leave the file out with \
                     --no-config",
                    used.join(", "),
                );
            }
        }
        for source in EnrichmentSource::ALL {
            if source.requested(&run)
                && let Some(server) = source.other_server(&run)
            {
                let server = sbom_tools::cli::clean_lines(&server);
                eprintln!(
                    "{} data comes from {server}, as configured, not from the public server",
                    source.name()
                );
            }
        }
        Ok(run)
    }

    /// The settings that are left out of the file, for `config show` and
    /// `config check`.
    pub fn notice(&self) -> Option<String> {
        let (_, settings) = self.left_out.as_ref()?;
        let keys: Vec<_> = settings.iter().map(|setting| setting.key()).collect();
        Some(format!(
            "Not used from this file unless it is named with --config: {}",
            keys.join(", ")
        ))
    }
}

/// Whether the file at `path` is in a folder the user keeps their own config
/// file in: the config folder, or their home. A working directory that is one
/// of them counts.
fn is_in_a_folder_of_the_user(path: &Path) -> bool {
    let home = dirs::home_dir();
    let own = [
        dirs::config_dir().map(|dir| dir.join("sbom-tools")),
        home.as_ref()
            .map(|home| home.join(".config").join("sbom-tools")),
        home,
    ];
    let Some(folder) = path.parent().and_then(|dir| dir.canonicalize().ok()) else {
        return false;
    };
    own.into_iter()
        .flatten()
        .any(|dir| dir.canonicalize().is_ok_and(|dir| dir == folder))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(edit: impl FnOnce(&mut EnrichmentConfig)) -> AppConfig {
        let mut enrichment = EnrichmentConfig::default();
        edit(&mut enrichment);
        AppConfig {
            enrichment: Some(enrichment),
            ..AppConfig::default()
        }
    }

    /// Every setting that says where data comes from is taken out of a file
    /// nobody chose, and stops the run that asks the source it is for.
    #[test]
    fn each_setting_is_left_out_and_stops_the_run_it_applies_to() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".sbom-tools.yaml");
        type Edit = fn(&mut EnrichmentConfig);
        let cases: [(Setting, Edit, Edit, Edit); 5] = [
            (
                Setting::ApiBase,
                |c| c.api_base = Some("http://x.example".into()),
                |c| c.enabled = true,
                |c| c.enable_kev = true,
            ),
            (
                Setting::KevUrl,
                |c| c.kev_url = Some("http://x.example".into()),
                |c| c.enable_kev = true,
                |c| c.enabled = true,
            ),
            (
                Setting::EpssUrl,
                |c| c.epss_url = Some("http://x.example".into()),
                |c| c.enable_epss = true,
                |c| c.enabled = true,
            ),
            (
                Setting::HuggingfaceUrl,
                |c| c.huggingface_url = Some("http://x.example".into()),
                |c| c.enable_huggingface = true,
                |c| c.enabled = true,
            ),
            (
                Setting::CacheDir,
                |c| c.cache_dir = Some("answers".into()),
                |c| c.enable_eol = true,
                |c| c.vex_paths = vec!["statements.json".into()],
            ),
        ];
        assert_eq!(cases.each_ref().map(|case| case.0), Setting::ALL);

        for (setting, set, asks_it, asks_another) in cases {
            let mut found = block(set);
            let sources = DataSources::of(&mut found, Some(&path), false);
            let left = found.enrichment.expect("the block");
            assert!(!setting.take(&mut left.clone()), "{setting:?} is still set");
            assert!(
                sources
                    .notice()
                    .is_some_and(|text| text.contains(setting.key()))
            );

            let mut run = left.clone();
            asks_it(&mut run);
            let error = sources
                .settle(run)
                .expect_err("the run must stop")
                .to_string();
            assert!(error.contains(setting.key()), "{error}");
            let mut run = left;
            asks_another(&mut run);
            assert!(
                sources.settle(run).is_ok(),
                "{setting:?} is not for this source"
            );

            // Named with `--config`, the file is used as it is.
            let mut named = block(set);
            let sources = DataSources::of(&mut named, Some(&path), true);
            assert!(setting.take(named.enrichment.as_mut().expect("the block")));
            assert!(sources.notice().is_none());
        }
    }

    /// One message names every setting the run would have used, and only
    /// those.
    #[test]
    fn several_settings_are_refused_together() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".sbom-tools.yaml");
        let mut found = block(|c| {
            c.api_base = Some("http://x.example".into());
            c.kev_url = Some("http://x.example".into());
            c.epss_url = Some("http://x.example".into());
        });
        let sources = DataSources::of(&mut found, Some(&path), false);
        let mut run = found.enrichment.expect("the block");
        (run.enabled, run.enable_kev) = (true, true);
        let error = sources
            .settle(run)
            .expect_err("the run must stop")
            .to_string();
        assert!(
            error.starts_with("enrichment.api_base, enrichment.kev_url in "),
            "{error}"
        );
        assert!(
            error.contains(" are not accepted: they decide where "),
            "{error}"
        );
    }
}
