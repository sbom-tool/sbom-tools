//! The binary in a folder and a home of its own, and small SBOMs to run it on.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

pub(crate) const LODASH: &str = r#"{"type":"library","bom-ref":"lodash","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}"#;
pub(crate) const LOG4J: &str = r#"{"type":"library","bom-ref":"log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}"#;
/// What follows the components of an SBOM that lists Log4Shell on [`LOG4J`].
pub(crate) const LOG4SHELL: &str = r#","vulnerabilities":[{"id":"CVE-2021-44228","ratings":[{"severity":"critical"}],"affects":[{"ref":"log4j"}]}]"#;

/// A library from npm.
pub(crate) fn npm(name: &str, version: &str) -> String {
    format!(
        r#"{{"type":"library","bom-ref":"{name}","name":"{name}","version":"{version}","purl":"pkg:npm/{name}@{version}"}}"#
    )
}

/// What a finished run gave back.
pub(crate) struct Run {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// A folder that commands run in. File names in arguments are relative to it.
pub(crate) struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    pub(crate) fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("temp dir"),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The binary, run in this folder. No cache and no config file of the
    /// machine changes the result, and neither does a `RUST_LOG`: these tests
    /// are about what a user sees who has set nothing.
    pub(crate) fn command(&self) -> Command {
        let home = self.path().join("home");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sbom-tools"));
        cmd.current_dir(self.path())
            .stdin(Stdio::null())
            .env("HOME", &home)
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_CONFIG_HOME", home.join("xdg-config"))
            .env("LOCALAPPDATA", home.join("cache"));
        for name in [
            "RUST_LOG",
            "NO_COLOR",
            "SBOM_TOOLS_OFFLINE",
            "RUST_BACKTRACE",
        ] {
            cmd.env_remove(name);
        }
        cmd
    }

    pub(crate) fn run(&self, args: &[&str]) -> Run {
        self.command()
            .args(args)
            .output()
            .expect("run sbom-tools")
            .into()
    }

    /// Write a file, and the folders it is in.
    pub(crate) fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        let path = self.path().join(name);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("create folders");
        std::fs::write(path, content).expect("write a file");
    }

    /// Write a CycloneDX SBOM with `components`, and `rest` after them.
    pub(crate) fn sbom(&self, name: &str, components: &[&str], rest: &str) {
        self.sbom_of("2026-01-01", name, components, rest);
    }

    /// [`Self::sbom`], made on the day `date`.
    pub(crate) fn sbom_of(&self, date: &str, name: &str, components: &[&str], rest: &str) {
        self.write(
            name,
            format!(
                r#"{{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                    "metadata":{{"timestamp":"{date}T00:00:00Z"}},
                    "components":[{}]{rest}}}"#,
                components.join(",")
            ),
        );
    }
}
