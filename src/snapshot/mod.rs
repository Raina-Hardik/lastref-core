//! Snapshot manager discovery.
//!
//! Discovers Snapper configurations and snapshots directly from
//! `/etc/snapper/configs` and Snapper's `info.xml` metadata, and Timeshift
//! configurations/snapshots directly from `/etc/timeshift/timeshift.json` and
//! Timeshift's `info.json` metadata. Neither manager CLI nor daemon is invoked.
//! Paths are resolved to Btrfs subvolume roots through the shared
//! [`SubvolumeResolver`] trait, so this module stays independent of the Btrfs
//! ioctl layer and is unit-testable without root privileges.

mod snapper;
mod timeshift;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::model::{LiveRoot, Snapshot};

pub use snapper::{
    DEFAULT_SNAPPER_CONFIG_DIR, ParsedConfig, SnapperInfo, SnapperSnapshotType, discover_snapper,
    parse_config_text, parse_snapper_date, parse_snapper_info_xml,
};
pub use timeshift::{
    DEFAULT_TIMESHIFT_CONFIG_PATH, LEGACY_TIMESHIFT_CONFIG_PATH, TimeshiftConfig,
    TimeshiftDiscovery, TimeshiftMetadata, TimeshiftSchedule, discover_timeshift,
    discover_timeshift_with_mountinfo, parse_timeshift_config, parse_timeshift_dir_timestamp,
    parse_timeshift_metadata, parse_timeshift_timestamp,
};

/// A resolved Btrfs subvolume for a filesystem path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSubvolume {
    /// Btrfs root id of the subvolume containing the path.
    pub root_id: u64,
    /// Placement parent root id reported for the subvolume, when known.
    pub parent_root_id: Option<u64>,
    /// Parent subvolume UUID reported by Btrfs, when known.
    pub parent_uuid: Option<String>,
    /// Whether the subvolume is read-only.
    pub read_only: bool,
}

/// Resolves filesystem paths to Btrfs subvolume roots.
///
/// The Btrfs layer implements this using `GET_SUBVOL_INFO` (and, where
/// available, root-tree validation). Implementations must return `Ok(None)` for
/// paths that do not resolve to a subvolume (for example missing directories)
/// and reserve `Err` for unexpected resolution failures.
pub trait SubvolumeResolver {
    /// Resolve `path` to the subvolume that contains it.
    fn resolve_path(&self, path: &Path) -> Result<Option<ResolvedSubvolume>, SnapshotError>;
}

/// Errors produced by snapshot discovery and its parser helpers.
///
/// This type was originally `SnapperError`; [`SnapperError`] remains as an
/// alias so existing Snapper callers and exports stay source-compatible while
/// Timeshift shares the same resolver/error boundary.
#[derive(Debug)]
pub enum SnapshotError {
    /// A Snapper config, metadata file, or directory could not be read.
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// The subvolume resolver failed for a path.
    Resolver {
        /// Path that failed to resolve.
        path: PathBuf,
        /// Resolver-provided description.
        message: String,
    },
    /// An `info.xml` document is not well-formed XML or has an invalid shape.
    InvalidInfoXml {
        /// Description including line/column where available.
        message: String,
    },
    /// An `info.xml` `<date>` value is not a valid UTC timestamp.
    InvalidDate {
        /// Original date text.
        value: String,
        /// Why the value was rejected.
        message: String,
    },
    /// An `info.xml` document is well-formed but missing or has invalid fields.
    InvalidSnapshotInfo {
        /// Description of the invalid metadata.
        message: String,
    },
    /// A Timeshift `timeshift.json` document is invalid JSON or has invalid fields.
    InvalidTimeshiftConfig {
        /// Description of the invalid configuration.
        message: String,
    },
    /// A Timeshift `info.json` document is invalid JSON or has invalid fields.
    InvalidTimeshiftMetadata {
        /// Description of the invalid metadata.
        message: String,
    },
    /// A Timeshift snapshot directory name is not a valid local timestamp.
    InvalidTimeshiftTimestamp {
        /// Original directory name or timestamp value.
        value: String,
        /// Why the value was rejected.
        message: String,
    },
}

/// Backwards-compatible alias for [`SnapshotError`].
pub type SnapperError = SnapshotError;

impl SnapshotError {
    /// Construct an I/O error tied to a path.
    pub fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Construct a resolver error tied to a path.
    pub fn resolver(path: impl Into<PathBuf>, message: impl Into<String>) -> Self {
        Self::Resolver {
            path: path.into(),
            message: message.into(),
        }
    }

    /// Construct an invalid `info.xml` error.
    pub fn invalid_info_xml(message: impl Into<String>) -> Self {
        Self::InvalidInfoXml {
            message: message.into(),
        }
    }

    /// Construct an invalid date error.
    pub fn invalid_date(value: impl Into<String>, message: impl Into<String>) -> Self {
        Self::InvalidDate {
            value: value.into(),
            message: message.into(),
        }
    }

    /// Construct an invalid snapshot metadata error.
    pub fn invalid_snapshot_info(message: impl Into<String>) -> Self {
        Self::InvalidSnapshotInfo {
            message: message.into(),
        }
    }

    /// Construct an invalid Timeshift config error.
    pub fn invalid_timeshift_config(message: impl Into<String>) -> Self {
        Self::InvalidTimeshiftConfig {
            message: message.into(),
        }
    }

    /// Construct an invalid Timeshift metadata error.
    pub fn invalid_timeshift_metadata(message: impl Into<String>) -> Self {
        Self::InvalidTimeshiftMetadata {
            message: message.into(),
        }
    }

    /// Construct an invalid Timeshift timestamp error.
    pub fn invalid_timeshift_timestamp(
        value: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::InvalidTimeshiftTimestamp {
            value: value.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "failed to read '{}': {source}", path.display())
            }
            Self::Resolver { path, message } => {
                write!(f, "failed to resolve '{}': {message}", path.display())
            }
            Self::InvalidInfoXml { message } => {
                write!(f, "invalid Snapper info.xml: {message}")
            }
            Self::InvalidDate { value, message } => {
                write!(f, "invalid Snapper date {value:?}: {message}")
            }
            Self::InvalidSnapshotInfo { message } => {
                write!(f, "invalid Snapper snapshot metadata: {message}")
            }
            Self::InvalidTimeshiftConfig { message } => {
                write!(f, "invalid Timeshift config: {message}")
            }
            Self::InvalidTimeshiftMetadata { message } => {
                write!(f, "invalid Timeshift snapshot metadata: {message}")
            }
            Self::InvalidTimeshiftTimestamp { value, message } => {
                write!(f, "invalid Timeshift timestamp {value:?}: {message}")
            }
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Result of Snapper discovery.
///
/// Discovery is best-effort: missing configs, snapshots, and malformed
/// metadata are reported through `warnings` instead of aborting the scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapperDiscovery {
    /// Deduplicated live source subvolumes configured in Snapper.
    pub live_roots: Vec<LiveRoot>,
    /// Deduplicated Snapper snapshots, ordered by root id.
    pub snapshots: Vec<Snapshot>,
    /// Non-fatal problems encountered during discovery.
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use crate::model::LiveRoot;
    use tempfile::TempDir;

    #[derive(Default)]
    struct FakeResolver {
        entries: BTreeMap<PathBuf, ResolvedSubvolume>,
        errors: BTreeMap<PathBuf, String>,
        calls: RefCell<Vec<PathBuf>>,
    }

    impl FakeResolver {
        fn insert(&mut self, path: impl Into<PathBuf>, subvolume: ResolvedSubvolume) {
            self.entries.insert(path.into(), subvolume);
        }

        fn insert_error(&mut self, path: impl Into<PathBuf>, message: impl Into<String>) {
            self.errors.insert(path.into(), message.into());
        }

        fn calls(&self) -> Vec<PathBuf> {
            self.calls.borrow().clone()
        }
    }

    impl SubvolumeResolver for FakeResolver {
        fn resolve_path(&self, path: &Path) -> Result<Option<ResolvedSubvolume>, SnapperError> {
            self.calls.borrow_mut().push(path.to_path_buf());
            if let Some(message) = self.errors.get(path) {
                return Err(SnapperError::resolver(path, message.clone()));
            }
            Ok(self.entries.get(path).cloned())
        }
    }

    fn subvol(
        root_id: u64,
        parent_root_id: Option<u64>,
        parent_uuid: Option<&str>,
        read_only: bool,
    ) -> ResolvedSubvolume {
        ResolvedSubvolume {
            root_id,
            parent_root_id,
            parent_uuid: parent_uuid.map(str::to_owned),
            read_only,
        }
    }

    fn write_config(dir: &Path, name: &str, subvolume: &Path, fstype: Option<&str>) -> PathBuf {
        let path = dir.join(name);
        let mut text = format!("SUBVOLUME=\"{}\"\n", subvolume.display());
        if let Some(fstype) = fstype {
            text.push_str(&format!("FSTYPE=\"{fstype}\"\n"));
        }
        text.push_str("QGROUP=\"1/0\"\n");
        fs::write(&path, text).expect("write config");
        path
    }

    fn write_info(dir: &Path, num: u64, date: &str, description: &str) {
        fs::create_dir_all(dir).expect("create snapshot dir");
        let xml = format!(
            "<?xml version=\"1.0\"?>\n<snapshot>\n  <type>single</type>\n  <num>{num}</num>\n  <date>{date}</date>\n  <description>{description}</description>\n  <cleanup>timeline</cleanup>\n</snapshot>\n"
        );
        fs::write(dir.join("info.xml"), xml).expect("write info.xml");
    }

    struct Fixture {
        _temp: TempDir,
        configs: PathBuf,
        live: PathBuf,
        snapshots: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = TempDir::new().expect("tempdir");
            let base = temp.path().to_path_buf();
            let configs = base.join("configs");
            let live = base.join("live");
            let snapshots = live.join(".snapshots");
            fs::create_dir_all(&configs).expect("create configs");
            fs::create_dir_all(&snapshots).expect("create snapshots dir");
            Self {
                _temp: temp,
                configs,
                live,
                snapshots,
            }
        }

        fn snapshot_dir(&self, num: u64) -> PathBuf {
            self.snapshots.join(num.to_string())
        }

        fn add_snapshot(&self, num: u64, date: &str, description: &str) -> PathBuf {
            let dir = self.snapshot_dir(num);
            write_info(&dir, num, date, description);
            let snapshot_path = dir.join("snapshot");
            fs::create_dir_all(&snapshot_path).expect("create snapshot path dir");
            snapshot_path
        }
    }

    fn live_resolver(fixture: &Fixture, live_root: u64) -> FakeResolver {
        let mut resolver = FakeResolver::default();
        resolver.insert(
            fixture.live.clone(),
            subvol(live_root, Some(5), None, false),
        );
        resolver.insert(
            fixture.snapshots.clone(),
            subvol(258, Some(live_root), None, false),
        );
        resolver
    }

    #[test]
    fn missing_config_dir_warns_and_returns_empty() {
        let temp = TempDir::new().expect("tempdir");
        let missing = temp.path().join("does-not-exist");
        let resolver = FakeResolver::default();

        let discovery = discover_snapper(&missing, &resolver);

        assert!(discovery.live_roots.is_empty());
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("config directory"));
        assert!(discovery.warnings[0].contains("does-not-exist"));
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn empty_config_dir_returns_empty_without_warnings() {
        let temp = TempDir::new().expect("tempdir");
        let resolver = FakeResolver::default();

        let discovery = discover_snapper(temp.path(), &resolver);

        assert_eq!(discovery, SnapperDiscovery::default());
    }

    #[test]
    fn single_config_maps_live_root_and_snapshots() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-12-29 08:30:21", "timeline");
        let p10 = fixture.add_snapshot(10, "2026-12-29 09:00:00", "second");
        let p2 = fixture.add_snapshot(2, "2026-12-29 08:45:00", "middle");

        let mut resolver = live_resolver(&fixture, 256);
        let uuid = "9b32f4ab45762141b3678e15b16b1b81";
        resolver.insert(p1.clone(), subvol(301, Some(258), Some(uuid), true));
        resolver.insert(p10.clone(), subvol(303, Some(258), Some(uuid), true));
        resolver.insert(p2.clone(), subvol(302, Some(258), Some(uuid), true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(
            discovery.live_roots,
            vec![LiveRoot {
                root_id: 256,
                path: fixture.live.display().to_string(),
            }]
        );
        assert_eq!(discovery.snapshots.len(), 3);
        let nums: Vec<&str> = discovery
            .snapshots
            .iter()
            .map(|snapshot| snapshot.display_name.as_str())
            .collect();
        // Final snapshots are ordered by root id: 1 -> 301, 2 -> 302, 10 -> 303.
        assert_eq!(nums, vec!["1", "2", "10"]);

        let first = &discovery.snapshots[0];
        assert_eq!(first.id, "snapper:root:1");
        assert_eq!(first.root_id, 301);
        assert_eq!(first.parent_root_id, Some(258));
        assert_eq!(first.source_root_id, Some(256));
        assert_eq!(first.parent_uuid.as_deref(), Some(uuid));
        assert_eq!(first.path, p1.display().to_string());
        assert_eq!(first.manager, "snapper");
        assert_eq!(first.config.as_deref(), Some("root"));
        assert_eq!(first.display_name, "1");
        assert_eq!(first.timestamp.as_deref(), Some("2026-12-29T08:30:21Z"));
        assert_eq!(first.description.as_deref(), Some("timeline"));
    }

    #[test]
    fn snapshot_directory_numbers_are_sorted_numerically_deterministically() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let mut resolver = live_resolver(&fixture, 256);
        // Create in non-sorted order; assign root ids in reverse so root-id
        // sorting and directory sorting differ and both are deterministic.
        let p10 = fixture.add_snapshot(10, "2026-01-10 00:00:00", "ten");
        let p2 = fixture.add_snapshot(2, "2026-01-02 00:00:00", "two");
        resolver.insert(p10, subvol(310, Some(258), None, true));
        resolver.insert(p2, subvol(302, Some(258), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 2);
        assert_eq!(discovery.snapshots[0].root_id, 302);
        assert_eq!(discovery.snapshots[1].root_id, 310);
    }

    #[test]
    fn multiple_configs_support_shared_snapshot_numbers() {
        let temp = TempDir::new().expect("tempdir");
        let base = temp.path();
        let configs = base.join("configs");
        let home_live = base.join("home");
        let root_live = base.join("rootfs");
        fs::create_dir_all(&configs).unwrap();
        fs::create_dir_all(home_live.join(".snapshots")).unwrap();
        fs::create_dir_all(root_live.join(".snapshots")).unwrap();
        write_config(&configs, "home", &home_live, Some("btrfs"));
        write_config(&configs, "root", &root_live, Some("btrfs"));

        write_info(
            &home_live.join(".snapshots/1"),
            1,
            "2026-01-01 00:00:00",
            "home 1",
        );
        let home_snap = home_live.join(".snapshots/1/snapshot");
        fs::create_dir_all(&home_snap).unwrap();
        write_info(
            &root_live.join(".snapshots/1"),
            1,
            "2026-01-02 00:00:00",
            "root 1",
        );
        let root_snap = root_live.join(".snapshots/1/snapshot");
        fs::create_dir_all(&root_snap).unwrap();

        let mut resolver = FakeResolver::default();
        resolver.insert(home_live.clone(), subvol(300, Some(5), None, false));
        resolver.insert(
            home_live.join(".snapshots"),
            subvol(400, Some(300), None, false),
        );
        resolver.insert(
            home_snap.clone(),
            subvol(401, Some(400), Some("uuid-home"), true),
        );
        resolver.insert(root_live.clone(), subvol(256, Some(5), None, false));
        resolver.insert(
            root_live.join(".snapshots"),
            subvol(258, Some(256), None, false),
        );
        resolver.insert(
            root_snap.clone(),
            subvol(259, Some(258), Some("uuid-root"), true),
        );

        let discovery = discover_snapper(&configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.live_roots.len(), 2);
        assert_eq!(discovery.snapshots.len(), 2);
        let by_id: BTreeMap<&str, &Snapshot> = discovery
            .snapshots
            .iter()
            .map(|snapshot| (snapshot.id.as_str(), snapshot))
            .collect();
        let home = by_id.get("snapper:home:1").expect("home snapshot");
        assert_eq!(home.root_id, 401);
        assert_eq!(home.config.as_deref(), Some("home"));
        assert_eq!(home.source_root_id, Some(300));
        let root = by_id.get("snapper:root:1").expect("root snapshot");
        assert_eq!(root.root_id, 259);
        assert_eq!(root.config.as_deref(), Some("root"));
        assert_eq!(root.source_root_id, Some(256));
    }

    #[test]
    fn non_btrfs_config_is_skipped_with_warning() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "xfs", &fixture.live, Some("xfs"));
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.live_roots[0].root_id, 256);
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("xfs"), "{warnings}");
        assert!(warnings.contains("non-btrfs"), "{warnings}");
        // Resolver called only for the btrfs live subvolume and .snapshots.
        let calls = resolver.calls();
        assert_eq!(calls.iter().filter(|p| p.ends_with("live")).count(), 1);
    }

    #[test]
    fn missing_fstype_defaults_to_btrfs() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, None);
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.live_roots[0].root_id, 256);
    }

    #[test]
    fn missing_or_relative_subvolume_configs_are_skipped_with_warnings() {
        let temp = TempDir::new().expect("tempdir");
        fs::write(temp.path().join("no-subvolume"), "FSTYPE=\"btrfs\"\n").unwrap();
        fs::write(
            temp.path().join("relative"),
            "SUBVOLUME=\"relative/path\"\nFSTYPE=\"btrfs\"\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("empty-subvolume"),
            "SUBVOLUME=\"\"\nFSTYPE=\"btrfs\"\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("malformed"),
            "this is not an assignment\nSUBVOLUME=\"/ok\"\n",
        )
        .unwrap();
        let mut resolver = FakeResolver::default();
        resolver.insert("/ok", subvol(42, Some(5), None, false));

        let discovery = discover_snapper(temp.path(), &resolver);

        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("no-subvolume"), "{warnings}");
        assert!(warnings.contains("relative"), "{warnings}");
        assert!(warnings.contains("empty-subvolume"), "{warnings}");
        assert!(warnings.contains("malformed"), "{warnings}");
        assert!(warnings.contains("line 1"), "{warnings}");
        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.live_roots[0].root_id, 42);
    }

    #[test]
    fn directory_entries_in_config_dir_are_ignored() {
        let temp = TempDir::new().expect("tempdir");
        fs::create_dir_all(temp.path().join("subdir")).unwrap();
        let resolver = FakeResolver::default();

        let discovery = discover_snapper(temp.path(), &resolver);

        assert_eq!(discovery, SnapperDiscovery::default());
    }

    #[test]
    fn missing_snapshots_dir_returns_live_root_with_warning() {
        let fixture = Fixture::new();
        fs::remove_dir_all(&fixture.snapshots).unwrap();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let mut resolver = FakeResolver::default();
        resolver.insert(fixture.live.clone(), subvol(256, Some(5), None, false));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(
            discovery.live_roots,
            vec![LiveRoot {
                root_id: 256,
                path: fixture.live.display().to_string(),
            }]
        );
        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("snapshots directory"));
        assert!(discovery.warnings[0].contains("does not exist"));
    }

    #[test]
    fn empty_snapshots_dir_has_no_snapshots_and_no_warning() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.live_roots.len(), 1);
        assert!(discovery.snapshots.is_empty());
    }

    #[test]
    fn numeric_dirs_without_info_xml_and_non_numeric_entries_are_ignored() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        fs::create_dir_all(fixture.snapshots.join("1")).unwrap(); // reserved empty dir
        fs::create_dir_all(fixture.snapshots.join("not-a-number")).unwrap();
        fs::write(fixture.snapshots.join("file.txt"), b"ignore").unwrap();
        // Number 0 is the pseudo "current" snapshot and must be ignored, even
        // if a directory with metadata is present.
        fs::create_dir_all(fixture.snapshot_dir(0)).unwrap();
        fs::write(
            fixture.snapshot_dir(0).join("info.xml"),
            "<snapshot><type>single</type><num>0</num><date>2026-01-01 00:00:00</date></snapshot>",
        )
        .unwrap();
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.live_roots.len(), 1);
        assert!(discovery.snapshots.is_empty());
    }

    #[test]
    fn malformed_info_xml_warns_and_skips_only_that_snapshot() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let good = fixture.add_snapshot(1, "2026-01-01 00:00:00", "good");
        let bad_dir = fixture.snapshot_dir(2);
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("info.xml"), b"not xml at all").unwrap();
        fs::create_dir_all(bad_dir.join("snapshot")).unwrap();

        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(good, subvol(300, Some(258), None, true));
        resolver.insert(bad_dir.join("snapshot"), subvol(301, Some(258), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].id, "snapper:root:1");
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("info.xml"), "{warnings}");
        assert!(warnings.contains("line 1"), "{warnings}");
    }

    #[test]
    fn invalid_utf8_info_xml_warns_without_panicking() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let dir = fixture.snapshot_dir(1);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("info.xml"), [0xff, 0xfe, 0xfd]).unwrap();
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("info.xml"));
    }

    #[test]
    fn missing_snapshot_path_or_resolver_none_warns_and_skips() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "missing");
        let p2 = fixture.add_snapshot(2, "2026-01-02 00:00:00", "also missing");
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.snapshots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains(&p1.display().to_string()), "{warnings}");
        assert!(warnings.contains(&p2.display().to_string()), "{warnings}");
        assert!(warnings.contains("could not be resolved"), "{warnings}");
    }

    #[test]
    fn resolver_error_for_snapshot_warns_and_skips() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "error");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert_error(p1, "ioctl failed");

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.snapshots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("ioctl failed"), "{warnings}");
    }

    #[test]
    fn non_read_only_snapshot_is_skipped_with_warning() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "writable");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(p1, subvol(300, Some(258), None, false));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.snapshots.is_empty());
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("not read-only"));
    }

    #[test]
    fn info_num_mismatch_warns_and_uses_metadata_number() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let dir = fixture.snapshot_dir(5);
        write_info(&dir, 6, "2026-01-01 00:00:00", "mismatch");
        let snapshot_path = dir.join("snapshot");
        fs::create_dir_all(&snapshot_path).unwrap();
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(snapshot_path, subvol(306, Some(258), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].id, "snapper:root:6");
        assert_eq!(discovery.snapshots[0].display_name, "6");
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("number"));
    }

    #[test]
    fn container_parent_mismatch_warns_but_snapshots_are_kept() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "ok");
        let mut resolver = FakeResolver::default();
        resolver.insert(fixture.live.clone(), subvol(256, Some(5), None, false));
        resolver.insert(
            fixture.snapshots.clone(),
            subvol(258, Some(999), None, false), // wrong parent
        );
        resolver.insert(p1, subvol(300, Some(258), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("parent root id 999"), "{warnings}");
    }

    #[test]
    fn snapshot_parent_mismatch_warns_but_snapshot_is_kept() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "ok");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(p1, subvol(300, Some(777), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.snapshots.len(), 1);
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("root id 777"), "{warnings}");
    }

    #[test]
    fn duplicate_live_roots_and_snapshot_roots_are_skipped_with_warnings() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "alpha", &fixture.live, Some("btrfs"));
        write_config(&fixture.configs, "beta", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "first");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(p1, subvol(300, Some(258), Some("uuid"), true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(discovery.snapshots[0].id, "snapper:alpha:1");
        assert_eq!(discovery.snapshots[0].config.as_deref(), Some("alpha"));
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("duplicate live root"), "{warnings}");
        assert!(warnings.contains("duplicate snapshot root"), "{warnings}");
    }

    #[test]
    fn snapshot_root_colliding_with_live_root_is_skipped_with_warning() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "collision");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(p1, subvol(256, Some(258), None, true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        assert!(discovery.snapshots.is_empty());
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("already discovered"), "{warnings}");
    }

    #[test]
    fn config_parse_warnings_are_prefixed_and_do_not_abort_other_configs() {
        let fixture = Fixture::new();
        let broken = fixture.configs.join("broken");
        fs::write(
            &broken,
            "SUBVOLUME=\"/no/close\nFSTYPE=\"btrfs\"\nno_equals_line\n",
        )
        .unwrap();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let resolver = live_resolver(&fixture, 256);

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.live_roots.len(), 1);
        let warnings = discovery.warnings.join("\n");
        assert!(warnings.contains("config 'broken'"), "{warnings}");
        assert!(warnings.contains("line 1"), "{warnings}");
        assert!(warnings.contains("line 3"), "{warnings}");
    }

    #[test]
    fn sempre_like_fixture_maps_real_root_ids_and_metadata() {
        let fixture = Fixture::new();
        // Real sempre config shape, with SUBVOLUME pointed at the temp fixture
        // root so the test never touches the host `/`.
        fs::write(
            fixture.configs.join("root"),
            format!(
                "# config for snapper\nSUBVOLUME=\"{}\"\nFSTYPE=\"btrfs\"\nQGROUP=\"1/0\"\nTIMELINE_CREATE=\"yes\"\nNUMBER_LIMIT=\"10\"\n",
                fixture.live.display()
            ),
        )
        .unwrap();

        let nums = [1973u64, 2577, 2601, 2625, 2639, 2640];
        let root_ids = [3090u64, 3712, 3736, 3760, 3774, 3775];
        let dates = [
            "2026-12-20 10:00:00",
            "2026-12-21 10:00:00",
            "2026-12-22 10:00:00",
            "2026-12-23 10:00:00",
            "2026-12-28 10:00:00",
            "2026-12-29 08:30:21",
        ];
        let live_uuid = "9b32f4ab45762141b3678e15b16b1b81";
        let mut resolver = FakeResolver::default();
        resolver.insert(fixture.live.clone(), subvol(256, Some(5), None, false));
        resolver.insert(
            fixture.snapshots.clone(),
            subvol(258, Some(256), None, false),
        );
        for ((num, root_id), date) in nums.into_iter().zip(root_ids).zip(dates) {
            let dir = fixture.snapshot_dir(num);
            fs::create_dir_all(&dir).unwrap();
            let xml = if num == 2639 {
                format!(
                    "<?xml version=\"1.0\"?>\n<snapshot>\n  <type>single</type>\n  <num>{num}</num>\n  <date>{date}</date>\n  <description>timeline</description>\n  <cleanup>timeline</cleanup>\n  <userdata>\n    <key>important</key>\n    <value>yes</value>\n  </userdata>\n</snapshot>\n"
                )
            } else {
                format!(
                    "<?xml version=\"1.0\"?>\n<snapshot>\n  <type>single</type>\n  <num>{num}</num>\n  <date>{date}</date>\n  <description>timeline</description>\n  <cleanup>timeline</cleanup>\n</snapshot>\n"
                )
            };
            fs::write(dir.join("info.xml"), xml).unwrap();
            let snapshot_path = dir.join("snapshot");
            fs::create_dir_all(&snapshot_path).unwrap();
            resolver.insert(
                snapshot_path,
                subvol(root_id, Some(258), Some(live_uuid), true),
            );
        }

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.live_roots.len(), 1);
        assert_eq!(discovery.live_roots[0].root_id, 256);
        assert_eq!(discovery.snapshots.len(), nums.len());
        for (position, num) in nums.into_iter().enumerate() {
            let snapshot = &discovery.snapshots[position];
            assert_eq!(snapshot.id, format!("snapper:root:{num}"));
            assert_eq!(snapshot.root_id, root_ids[position]);
            assert_eq!(snapshot.parent_root_id, Some(258));
            assert_eq!(snapshot.source_root_id, Some(256));
            assert_eq!(snapshot.parent_uuid.as_deref(), Some(live_uuid));
            assert_eq!(snapshot.manager, "snapper");
            assert_eq!(snapshot.config.as_deref(), Some("root"));
            assert_eq!(snapshot.display_name, num.to_string());
            assert_eq!(snapshot.description.as_deref(), Some("timeline"));
            assert!(snapshot.timestamp.as_deref().unwrap().ends_with('Z'));
        }
        let last = &discovery.snapshots[5];
        assert_eq!(last.timestamp.as_deref(), Some("2026-12-29T08:30:21Z"));
    }

    #[test]
    fn resolver_call_paths_are_relative_to_configured_subvolume() {
        let temp = TempDir::new().expect("tempdir");
        let base = temp.path();
        let configs = base.join("configs");
        let subvolume = base.join("nested/layout/root-subvol");
        let snapshots_dir = subvolume.join(".snapshots");
        fs::create_dir_all(&configs).unwrap();
        fs::create_dir_all(&snapshots_dir).unwrap();
        write_config(&configs, "root", &subvolume, Some("btrfs"));
        let snapshot_dir = snapshots_dir.join("7");
        write_info(&snapshot_dir, 7, "2026-05-05 05:05:05", "nested");
        let snapshot_path = snapshot_dir.join("snapshot");
        fs::create_dir_all(&snapshot_path).unwrap();

        let mut resolver = FakeResolver::default();
        resolver.insert(subvolume.clone(), subvol(100, Some(5), None, false));
        resolver.insert(snapshots_dir.clone(), subvol(101, Some(100), None, false));
        resolver.insert(snapshot_path.clone(), subvol(102, Some(101), None, true));

        let discovery = discover_snapper(&configs, &resolver);

        assert!(discovery.warnings.is_empty(), "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots.len(), 1);
        assert_eq!(
            discovery.snapshots[0].path,
            snapshot_path.display().to_string()
        );
        let calls: BTreeSet<PathBuf> = resolver.calls().into_iter().collect();
        assert!(calls.contains(&subvolume));
        assert!(calls.contains(&snapshots_dir));
        assert!(calls.contains(&snapshot_path));
    }

    #[test]
    fn empty_parent_uuid_is_normalized_to_none() {
        let fixture = Fixture::new();
        write_config(&fixture.configs, "root", &fixture.live, Some("btrfs"));
        let p1 = fixture.add_snapshot(1, "2026-01-01 00:00:00", "uuid");
        let mut resolver = live_resolver(&fixture, 256);
        resolver.insert(p1, subvol(300, Some(258), Some("   "), true));

        let discovery = discover_snapper(&fixture.configs, &resolver);

        assert_eq!(discovery.warnings.len(), 0, "{:?}", discovery.warnings);
        assert_eq!(discovery.snapshots[0].parent_uuid, None);
    }
}
