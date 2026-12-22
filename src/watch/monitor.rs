//! File system monitor using mtime-based polling.
//!
//! Scans watched directories for files with the name of an SBOM and detects
//! additions, modifications, and removals by comparing mtime and file size.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Known SBOM file extensions to monitor.
const SBOM_EXTENSIONS: &[&str] = &[
    ".cdx.json",
    ".cdx.xml",
    ".spdx.json",
    ".spdx",
    ".spdx.rdf.xml",
    ".spdx.xml",
    ".spdx.yml",
    ".spdx.yaml",
];

/// The words that make a `.json` or `.xml` file an SBOM when its name ends in
/// one of them: `sbom.json`, `app-bom.xml`, `firmware.spdx3.json`.
///
/// Only the last word counts. The files that lie beside an SBOM are named
/// after it (`sbom.cra.json` is its CRA sidecar, `sbom.vex.json` its VEX
/// document), and a watch that took them for SBOMs would report an error for
/// each.
const SBOM_WORDS: &[&str] = &[
    "sbom",
    "bom",
    "cbom",
    "aibom",
    "mlbom",
    "hbom",
    "saasbom",
    "obom",
    "cdx",
    "cyclonedx",
    "spdx",
    "spdx3",
];

/// A detected file change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileChange {
    Added(PathBuf),
    Modified(PathBuf),
    Removed(PathBuf),
}

/// Per-file tracked metadata.
#[derive(Debug, Clone)]
struct FileState {
    mtime: SystemTime,
    size: u64,
    /// xxh3 content hash — only recomputed when mtime or size changes.
    content_hash: u64,
}

/// Polls directories for SBOM file changes by comparing mtime and size.
#[derive(Debug)]
pub(crate) struct FileMonitor {
    /// By path, so that the changes of a poll come in the same order every
    /// time.
    tracked: BTreeMap<PathBuf, FileState>,
    watch_dirs: Vec<PathBuf>,
}

impl FileMonitor {
    /// Create a new `FileMonitor` watching the given directories.
    pub(crate) fn new(watch_dirs: Vec<PathBuf>) -> Self {
        Self {
            tracked: BTreeMap::new(),
            watch_dirs,
        }
    }

    /// Poll all watched directories and return a list of changes since the last poll.
    ///
    /// On the first call, every discovered file is reported as [`FileChange::Added`].
    /// Uses mtime+size as a fast check; when those change, computes xxh3 content hash
    /// to confirm real changes (avoids false positives from `touch` or metadata-only updates).
    pub(crate) fn poll(&mut self) -> Vec<FileChange> {
        let mut changes = Vec::new();
        let mut seen = Self::scan(&self.watch_dirs);

        // Detect additions and modifications
        for (path, state) in &mut seen {
            match self.tracked.get(path) {
                None => {
                    // New file — compute hash for future comparisons
                    state.content_hash = hash_file_content(path);
                    changes.push(FileChange::Added(path.clone()));
                }
                Some(prev) if prev.mtime != state.mtime || prev.size != state.size => {
                    // Mtime/size changed — hash to verify content actually changed
                    state.content_hash = hash_file_content(path);
                    if prev.content_hash != state.content_hash {
                        changes.push(FileChange::Modified(path.clone()));
                    }
                }
                Some(prev) => {
                    // No metadata change — carry forward existing hash (no I/O)
                    state.content_hash = prev.content_hash;
                }
            }
        }

        // Detect removals (tracked but no longer on disk)
        for path in self.tracked.keys() {
            if !seen.contains_key(path) {
                changes.push(FileChange::Removed(path.clone()));
            }
        }

        self.tracked = seen;
        changes
    }

    /// Number of currently tracked files.
    pub(crate) fn tracked_count(&self) -> usize {
        self.tracked.len()
    }

    /// The SBOM files in `dirs` and the folders below them, with mtime and size.
    ///
    /// A folder is read once, however many ways lead to it: `--dir` twice, or
    /// a link. A link back to a folder above it was followed until the path
    /// was too long, and one file counted 33 times. Links to folders come
    /// after all real folders, so that a file found both ways keeps its own
    /// path, whatever order the folder lists its entries in.
    ///
    /// Content hashing is deferred to `poll()` and only performed when mtime/size change.
    fn scan(dirs: &[PathBuf]) -> BTreeMap<PathBuf, FileState> {
        let mut files = BTreeMap::new();
        let mut read = HashSet::new();
        let mut folders: VecDeque<PathBuf> = dirs.iter().cloned().collect();
        let mut links: BTreeSet<PathBuf> = BTreeSet::new();

        while let Some(dir) = folders.pop_front().or_else(|| links.pop_first()) {
            // A folder that cannot be resolved cannot be read either, which
            // is reported below.
            if !read.insert(std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone())) {
                continue;
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!("Cannot read directory {}: {}", dir.display(), e);
                    continue;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                        links.insert(path);
                    } else {
                        folders.push_back(path);
                    }
                } else if is_sbom_file(&path)
                    && let Ok(meta) = std::fs::metadata(&path)
                {
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    files.insert(
                        path,
                        FileState {
                            mtime,
                            size: meta.len(),
                            content_hash: 0, // filled lazily in poll()
                        },
                    );
                }
            }
        }
        files
    }
}

/// Compute an xxh3 hash of file contents. Returns 0 on read failure.
fn hash_file_content(path: &Path) -> u64 {
    match std::fs::read(path) {
        Ok(data) => xxhash_rust::xxh3::xxh3_64(&data),
        Err(_) => 0,
    }
}

/// Whether a file has the name of an SBOM: a known extension, or a `.json` or
/// `.xml` name that ends in one of [`SBOM_WORDS`].
///
/// `sbom.json` and `bom.xml`, the names most tools write, and the
/// `.spdx3.json` of SPDX 3 were not watched.
fn is_sbom_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let lower = name.to_lowercase();
    if SBOM_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    lower
        .strip_suffix(".json")
        .or_else(|| lower.strip_suffix(".xml"))
        .and_then(|stem| stem.rsplit(|c: char| !c.is_alphanumeric()).next())
        .is_some_and(|word| SBOM_WORDS.contains(&word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_sbom_file() {
        assert!(is_sbom_file(Path::new("app.cdx.json")));
        assert!(is_sbom_file(Path::new("firmware.spdx.json")));
        assert!(is_sbom_file(Path::new("lib.spdx")));
        assert!(is_sbom_file(Path::new("APP.CDX.JSON")));
        assert!(!is_sbom_file(Path::new("readme.md")));
        assert!(!is_sbom_file(Path::new("data.json")));
        assert!(!is_sbom_file(Path::new("config.yaml")));
    }

    /// The names SBOM tools write by default were not watched: `sbom.json`
    /// (Trivy, Syft), `bom.json` and `bom.xml` (the CycloneDX plugins), and
    /// `.spdx3.json`.
    #[test]
    fn a_name_that_ends_in_an_sbom_word_is_watched() {
        for name in [
            "sbom.json",
            "bom.json",
            "bom.xml",
            "SBOM.JSON",
            "app-sbom.json",
            "app_bom.xml",
            "my app cbom.json",
            "firmware.spdx3.json",
            "model.aibom.json",
            "app-1.2.3-cyclonedx.json",
        ] {
            assert!(is_sbom_file(Path::new(name)), "{name}");
        }
        for name in [
            // Files that lie beside an SBOM and are none.
            "sbom.cra.json",
            "sbom.vex.json",
            "sbom-report.json",
            "sbom-tools.yaml",
            // The word has to stand by itself.
            "bombom.json",
            "carbom.json",
            "package.json",
            "pom.xml",
            // No format that is read has these names.
            "sbom",
            "sbom.txt",
            "sbom.csv",
        ] {
            assert!(!is_sbom_file(Path::new(name)), "{name}");
        }
    }

    /// The paths a new monitor finds under `dirs`, in the order it reports
    /// them.
    fn found(dirs: &[PathBuf]) -> Vec<PathBuf> {
        FileMonitor::new(dirs.to_vec())
            .poll()
            .into_iter()
            .map(|change| match change {
                FileChange::Added(path) => path,
                other => panic!("a first poll only adds: {other:?}"),
            })
            .collect()
    }

    /// One file is one SBOM: a link to a folder above it made it 33, and two
    /// `--dir`s that overlap made it two.
    #[test]
    fn a_folder_is_read_once_however_it_is_reached() {
        let root = tempfile::tempdir().expect("create temp dir");
        let dir = root.path().join("sboms");
        let team = dir.join("team");
        std::fs::create_dir_all(&team).expect("folders");
        let own = dir.join("a.cdx.json");
        let below = team.join("b.cdx.json");
        std::fs::write(&own, "{}").expect("write");
        std::fs::write(&below, "{}").expect("write");

        assert_eq!(
            found(std::slice::from_ref(&dir)),
            [own.clone(), below.clone()]
        );
        let again = dir.join(".").join("team").join("..");
        assert_eq!(
            found(&[dir.clone(), again, team.clone(), dir.clone()]),
            [own.clone(), below.clone()]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let elsewhere = root.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).expect("folder");
            std::fs::write(elsewhere.join("c.cdx.json"), "{}").expect("write");
            // Back up, beside, and `a-link`, which sorts before `team`.
            symlink(&dir, team.join("loop")).expect("link");
            symlink(&team, dir.join("a-link")).expect("link");
            // A folder that is only here through its link is still watched.
            symlink(&elsewhere, dir.join("linked")).expect("link");
            symlink(dir.join("gone"), dir.join("broken")).expect("link");
            assert_eq!(
                found(std::slice::from_ref(&dir)),
                [own, dir.join("linked").join("c.cdx.json"), below]
            );
        }
    }

    /// The order of a poll does not change from run to run: the reason a
    /// watch gives for its exit names the files in it.
    #[test]
    fn changes_come_in_the_order_of_their_paths() {
        let dir = tempfile::tempdir().expect("create temp dir");
        for name in ["c", "a", "e", "b", "d"] {
            std::fs::write(dir.path().join(format!("{name}.cdx.json")), "{}").expect("write");
        }
        let names: Vec<String> = found(&[dir.path().to_path_buf()])
            .iter()
            .filter_map(|path| path.file_name()?.to_str().map(ToString::to_string))
            .collect();
        assert_eq!(
            names,
            ["a", "b", "c", "d", "e"].map(|name| format!("{name}.cdx.json"))
        );
    }

    #[test]
    fn test_monitor_empty_dir() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);
        let changes = monitor.poll();
        assert!(changes.is_empty());
        assert_eq!(monitor.tracked_count(), 0);
    }

    #[test]
    fn test_monitor_detects_new_file() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);

        // First poll — empty
        assert!(monitor.poll().is_empty());

        // Create an SBOM file
        let file_path = dir.path().join("test.cdx.json");
        std::fs::write(&file_path, "{}").expect("write file");

        let changes = monitor.poll();
        assert_eq!(changes.len(), 1);
        assert!(matches!(&changes[0], FileChange::Added(p) if p == &file_path));
    }

    #[test]
    fn test_monitor_detects_modification() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let file_path = dir.path().join("test.cdx.json");
        std::fs::write(&file_path, "{}").expect("write file");

        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);
        monitor.poll(); // initial scan

        // Modify the file (change size to ensure detection even if mtime granularity is coarse)
        std::fs::write(&file_path, r#"{"components":[]}"#).expect("write file");

        let changes = monitor.poll();
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, FileChange::Modified(p) if p == &file_path)),
            "expected Modified, got {changes:?}"
        );
    }

    #[test]
    fn test_monitor_detects_removal() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let file_path = dir.path().join("test.cdx.json");
        std::fs::write(&file_path, "{}").expect("write file");

        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);
        monitor.poll(); // initial scan
        assert_eq!(monitor.tracked_count(), 1);

        std::fs::remove_file(&file_path).expect("remove file");

        let changes = monitor.poll();
        assert_eq!(changes.len(), 1);
        assert!(matches!(&changes[0], FileChange::Removed(p) if p == &file_path));
        assert_eq!(monitor.tracked_count(), 0);
    }

    #[test]
    fn test_monitor_filters_by_extension() {
        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(dir.path().join("readme.md"), "# readme").expect("write");
        std::fs::write(dir.path().join("data.json"), "{}").expect("write");
        std::fs::write(dir.path().join("app.cdx.json"), "{}").expect("write");

        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);
        let changes = monitor.poll();
        assert_eq!(changes.len(), 1);
        assert!(
            matches!(&changes[0], FileChange::Added(p) if p.file_name().unwrap() == "app.cdx.json")
        );
    }

    #[test]
    fn test_monitor_no_change_on_repeated_poll() {
        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(dir.path().join("test.cdx.json"), "{}").expect("write");

        let mut monitor = FileMonitor::new(vec![dir.path().to_path_buf()]);
        monitor.poll(); // initial
        let changes = monitor.poll(); // no change
        assert!(changes.is_empty());
    }
}
