//! End-to-end read-only scan orchestration: Snapper/Timeshift discovery +
//! Btrfs extent accounting -> in-memory [`Index`].

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::btrfs::{Btrfs, BtrfsError, TreeSearchConfig, subvol_info_fd};
use crate::model::{FileDetail, Filesystem, GroupingError, Index, LiveRoot, Snapshot, Totals};
use crate::snapshot::{
    DEFAULT_TIMESHIFT_CONFIG_PATH, LEGACY_TIMESHIFT_CONFIG_PATH, ResolvedSubvolume,
    SnapperDiscovery, SnapperError, SubvolumeResolver, TimeshiftDiscovery, discover_snapper,
    discover_timeshift,
};

/// Result of one scan: a ready-to-write index plus non-fatal warnings.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Complete validated in-memory index.
    pub index: Index,
    /// Non-fatal problems encountered while scanning (Snapper discovery,
    /// staleness diagnostics, or a final stale result after retries).
    pub warnings: Vec<String>,
}

/// Errors that abort a scan.
#[derive(Debug)]
pub enum ScanError {
    /// A low-level Btrfs read failed.
    Btrfs(BtrfsError),
    /// Extent grouping failed (inconsistent extent sizes).
    Grouping(GroupingError),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Btrfs(error) => write!(f, "{error}"),
            Self::Grouping(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Btrfs(error) => Some(error),
            Self::Grouping(error) => Some(error),
        }
    }
}

impl From<BtrfsError> for ScanError {
    fn from(error: BtrfsError) -> Self {
        Self::Btrfs(error)
    }
}

impl From<GroupingError> for ScanError {
    fn from(error: GroupingError) -> Self {
        Self::Grouping(error)
    }
}

struct BtrfsSubvolumeResolver {
    expected_fs_uuid: String,
}

impl SubvolumeResolver for BtrfsSubvolumeResolver {
    fn resolve_path(&self, path: &Path) -> Result<Option<ResolvedSubvolume>, SnapperError> {
        match Btrfs::open(path) {
            Ok(fs) => {
                let fs_info = fs
                    .fs_info()
                    .map_err(|error| SnapperError::resolver(path, error.to_string()))?;
                if !fs_info.uuid.eq_ignore_ascii_case(&self.expected_fs_uuid) {
                    return Ok(None);
                }
                let info = subvol_info_fd(fs.fd())
                    .map_err(|error| SnapperError::resolver(path, error.to_string()))?;
                Ok(Some(ResolvedSubvolume {
                    root_id: info.treeid,
                    parent_root_id: (info.parent_id != 0).then_some(info.parent_id),
                    parent_uuid: info.parent_uuid,
                    read_only: info.readonly,
                }))
            }
            Err(BtrfsError::Io { source, .. })
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(SnapperError::resolver(path, error.to_string())),
        }
    }
}

fn should_discover_timeshift(config_path: &Path) -> bool {
    if config_path.exists() {
        return true;
    }
    config_path == Path::new(DEFAULT_TIMESHIFT_CONFIG_PATH)
        && Path::new(LEGACY_TIMESHIFT_CONFIG_PATH).exists()
}

fn format_unscanned_warning(unscanned: &[(u64, Option<String>)]) -> Option<String> {
    if unscanned.is_empty() {
        return None;
    }
    let sample_limit = 8usize;
    let mut sample = unscanned
        .iter()
        .take(sample_limit)
        .map(|(root_id, name)| match name {
            Some(name) if !name.is_empty() => format!("{root_id} ({name})"),
            _ => root_id.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    if unscanned.len() > sample_limit {
        sample.push_str(", ...");
    }
    let noun = if unscanned.len() == 1 {
        "subvolume"
    } else {
        "subvolumes"
    };
    Some(format!(
        "{} unscanned Btrfs {noun} outside Snapper/Timeshift scope (root id(s): {sample}); data shared with them is not attributed and may make freed-space predictions over-promise",
        unscanned.len()
    ))
}

struct MergedDiscoveries {
    live_roots: Vec<LiveRoot>,
    snapshots: Vec<Snapshot>,
    warnings: Vec<String>,
}

fn merge_discoveries(
    snapper: SnapperDiscovery,
    timeshift: TimeshiftDiscovery,
    known_roots: &BTreeSet<u64>,
) -> MergedDiscoveries {
    let mut warnings = snapper.warnings;
    warnings.extend(timeshift.warnings);

    let mut live_roots: Vec<LiveRoot> = Vec::new();
    let mut live_ids: BTreeSet<u64> = BTreeSet::new();
    for live in snapper.live_roots.into_iter().chain(timeshift.live_roots) {
        if !known_roots.contains(&live.root_id) {
            warnings.push(format!(
                "live root id {} ('{}') is not present in the scanned filesystem; skipping",
                live.root_id, live.path
            ));
            continue;
        }
        if live_ids.insert(live.root_id) {
            live_roots.push(live);
        }
    }

    let mut snapshots: Vec<Snapshot> = Vec::new();
    let mut snapshot_ids: BTreeSet<String> = BTreeSet::new();
    let mut snapshot_root_ids: BTreeSet<u64> = BTreeSet::new();
    for snapshot in snapper.snapshots.into_iter().chain(timeshift.snapshots) {
        if !known_roots.contains(&snapshot.root_id) {
            warnings.push(format!(
                "snapshot '{}' root id {} is not present in the scanned filesystem; skipping",
                snapshot.id, snapshot.root_id
            ));
            continue;
        }
        if live_ids.contains(&snapshot.root_id) {
            warnings.push(format!(
                "snapshot '{}' root id {} collides with a live root; skipping",
                snapshot.id, snapshot.root_id
            ));
            continue;
        }
        if snapshot_ids.contains(&snapshot.id) {
            warnings.push(format!(
                "duplicate snapshot id '{}' (root id {}); skipping",
                snapshot.id, snapshot.root_id
            ));
            continue;
        }
        if !snapshot_root_ids.insert(snapshot.root_id) {
            warnings.push(format!(
                "duplicate snapshot root id {} ('{}'); skipping",
                snapshot.root_id, snapshot.id
            ));
            continue;
        }
        snapshot_ids.insert(snapshot.id.clone());
        snapshots.push(snapshot);
    }

    live_roots.sort_by_key(|root| root.root_id);
    snapshots.sort_by(|a, b| a.root_id.cmp(&b.root_id).then_with(|| a.id.cmp(&b.id)));

    MergedDiscoveries {
        live_roots,
        snapshots,
        warnings,
    }
}

/// Maximum number of full scan attempts before returning a stale index.
pub const MAX_SCAN_ATTEMPTS: usize = 3;

/// Scan `mountpoint` and build a JSONL v2 index for Snapper/Timeshift-visible
/// roots.
///
/// Scope is each configured manager's live source root(s) plus their snapshots.
/// Unrelated subvolumes are not owners; their data shows up in the
/// `unexplained_data_bytes` bucket instead.
///
/// A stale attempt (generation changed anywhere across discovery, extent
/// scanning, and space usage, or extent accounting diagnostics) is retried up
/// to [`MAX_SCAN_ATTEMPTS`] total attempts. If an attempt completes cleanly,
/// its result is returned with no warnings from the discarded attempts. If all
/// attempts remain stale, the final stale index is returned with warnings
/// including the attempt count.
pub fn scan_mountpoint(
    mountpoint: &Path,
    snapper_config_dir: &Path,
    timeshift_config: &Path,
    detail: bool,
) -> Result<ScanResult, ScanError> {
    let fs = Btrfs::open(mountpoint)?;
    scan_with_retries(MAX_SCAN_ATTEMPTS, |_attempt| {
        scan_once(
            &fs,
            mountpoint,
            snapper_config_dir,
            timeshift_config,
            detail,
        )
    })
}

/// Run up to `max_attempts` attempts, retrying only when an attempt is stale.
///
/// Non-fatal warnings alone (for example Snapper discovery warnings) do not
/// set `stale`, so they never trigger a retry. The attempt count is bounded,
/// so continuously changing filesystems always terminate.
fn scan_with_retries<F>(max_attempts: usize, mut attempt: F) -> Result<ScanResult, ScanError>
where
    F: FnMut(usize) -> Result<ScanResult, ScanError>,
{
    let total_attempts = max_attempts.max(1);
    let mut attempt_number = 0usize;
    loop {
        attempt_number += 1;
        let mut result = attempt(attempt_number)?;
        if !result.index.filesystem.stale {
            return Ok(result);
        }
        if attempt_number >= total_attempts {
            result.index.filesystem.stale = true;
            let noun = if total_attempts == 1 {
                "attempt"
            } else {
                "attempts"
            };
            result.warnings.push(format!(
                "scan remained stale after {total_attempts} {noun}; returning stale index"
            ));
            return Ok(result);
        }
    }
}

/// Perform one complete scan attempt: discover roots, validate them against a
/// fresh root tree, scan and group data extents, and read space usage.
fn scan_once(
    fs: &Btrfs,
    mountpoint: &Path,
    snapper_config_dir: &Path,
    timeshift_config: &Path,
    detail: bool,
) -> Result<ScanResult, ScanError> {
    // Capture the generation before root enumeration and snapshot discovery so
    // a snapshot created while discovering paths cannot be missed silently.
    let fs_info_start = fs.fs_info()?;
    let root_tree = fs.root_tree()?;
    let resolver = BtrfsSubvolumeResolver {
        expected_fs_uuid: fs_info_start.uuid.clone(),
    };

    let snapper_discovery = discover_snapper(snapper_config_dir, &resolver);
    let timeshift_discovery = if should_discover_timeshift(timeshift_config) {
        discover_timeshift(timeshift_config, &resolver)
    } else {
        TimeshiftDiscovery::default()
    };
    let known_roots: BTreeSet<u64> = root_tree.root_ids().collect();
    let merged = merge_discoveries(snapper_discovery, timeshift_discovery, &known_roots);
    let mut warnings = merged.warnings;
    let live_roots = merged.live_roots;
    let snapshots = merged.snapshots;

    let owner_ids: Vec<u64> = live_roots
        .iter()
        .map(|root| root.root_id)
        .chain(snapshots.iter().map(|snapshot| snapshot.root_id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let placement_parents: BTreeSet<u64> = snapshots
        .iter()
        .filter_map(|snapshot| snapshot.parent_root_id)
        .collect();
    let scanned_owner_ids: BTreeSet<u64> = owner_ids.iter().copied().collect();
    let mut unscanned: Vec<(u64, Option<String>)> = root_tree
        .iter()
        .filter(|root| {
            !scanned_owner_ids.contains(&root.root_id) && !placement_parents.contains(&root.root_id)
        })
        .map(|root| (root.root_id, root.name().map(str::to_owned)))
        .collect();
    unscanned.sort_by_key(|(root_id, _)| *root_id);
    if let Some(warning) = format_unscanned_warning(&unscanned) {
        warnings.push(warning);
    }

    let config = TreeSearchConfig::default();
    let (data_groups, accounted_data_bytes, data_stats, detail_extents) = if detail {
        let extent_scan = fs.scan_extents(&owner_ids, &config)?;
        let accounted = extent_scan.accounted_data_bytes();
        let groups = extent_scan.groups()?;
        let stats = extent_scan.stats.clone();
        (groups, accounted, stats, Some(extent_scan.extents))
    } else {
        let scan = fs.scan_grouped(&owner_ids, &config)?;
        (scan.groups, scan.accounted_data_bytes, scan.stats, None)
    };

    let metadata_scan = fs.scan_metadata_extents(&owner_ids, &config)?;
    let accounted_metadata_bytes = metadata_scan.accounted_bytes;

    let mut detail_missing_extent_refs = 0u64;
    let files: Vec<FileDetail> = if let Some(extents) = detail_extents {
        let detail_scan = fs.scan_file_details(&owner_ids, &extents, &config)?;
        detail_missing_extent_refs = detail_scan.stats.missing_extent_refs;
        if detail_missing_extent_refs > 0 {
            warnings.push(format!(
                "detail scan found {detail_missing_extent_refs} referenced file extent(s) missing from the resolved extent map"
            ));
        }
        detail_scan
            .files
            .into_iter()
            .map(|entry| FileDetail {
                root_id: entry.root_id,
                path: entry.path,
                bytes: entry.bytes,
                exclusive_bytes: entry.exclusive_bytes,
                shared_bytes: entry.shared_bytes,
            })
            .collect()
    } else {
        Vec::new()
    };

    let usage = fs.space_usage()?;
    // Latest generation observation, after discovery, extent/detail/metadata scans, and usage.
    let fs_info_end = fs.fs_info()?;

    let stats = &data_stats;
    let generation_start = fs_info_start.generation;
    let generation_end = fs_info_end.generation;
    let generation_changed = generation_start != generation_end;
    let accounted_exceeds_used = accounted_data_bytes > usage.data_used_bytes;
    let metadata_exceeds_used = accounted_metadata_bytes > usage.metadata_used_bytes;
    let stale = generation_changed
        || stats.missing_count > 0
        || stats.non_data_items > 0
        || stats.ref_length_conflicts > 0
        || stats.length_mismatch_count > 0
        || accounted_exceeds_used
        || metadata_exceeds_used
        || detail_missing_extent_refs > 0;

    if generation_changed {
        warnings.push(format!(
            "filesystem generation changed during scan ({generation_start} -> {generation_end})"
        ));
    }
    if stats.missing_count > 0 {
        let sample = stats
            .missing_bytenrs
            .iter()
            .take(8)
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        warnings.push(format!(
            "{} referenced data extent(s) had no matching extent item (first bytenr(s): {sample}); index marked stale",
            stats.missing_count
        ));
    }
    if stats.non_data_items > 0 {
        warnings.push(format!(
            "{} referenced extent(s) lacked the DATA flag; index marked stale",
            stats.non_data_items
        ));
    }
    if stats.ref_length_conflicts > 0 {
        warnings.push(format!(
            "{} extent reference(s) reported conflicting lengths; index marked stale",
            stats.ref_length_conflicts
        ));
    }
    if stats.length_mismatch_count > 0 {
        warnings.push(format!(
            "{} extent(s) had extent-item lengths differing from disk_num_bytes; index marked stale",
            stats.length_mismatch_count
        ));
    }
    if accounted_exceeds_used {
        warnings.push(format!(
            "accounted data bytes ({accounted_data_bytes}) exceed filesystem data used ({}); index marked stale",
            usage.data_used_bytes
        ));
    }
    if metadata_exceeds_used {
        warnings.push(format!(
            "accounted metadata bytes ({accounted_metadata_bytes}) exceed filesystem metadata used ({}); index marked stale",
            usage.metadata_used_bytes
        ));
    }

    let unexplained_data_bytes = usage.data_used_bytes.saturating_sub(accounted_data_bytes);
    let unexplained_metadata_bytes = usage
        .metadata_used_bytes
        .saturating_sub(accounted_metadata_bytes);
    let mountpoint_string = std::fs::canonicalize(mountpoint)
        .unwrap_or_else(|_| mountpoint.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let index = Index {
        scanned_at: format_unix_utc(unix_now()),
        filesystem: Filesystem {
            uuid: fs_info_start.uuid.clone(),
            mountpoint: mountpoint_string,
            generation_start,
            generation_end,
            stale,
        },
        snapshots,
        live_roots,
        totals: Totals {
            accounted_data_bytes,
            unexplained_data_bytes,
            data_used_bytes: usage.data_used_bytes,
            metadata_used_bytes: usage.metadata_used_bytes,
            system_used_bytes: usage.system_used_bytes,
            accounted_metadata_bytes,
            unexplained_metadata_bytes,
        },
        groups: data_groups,
        metadata_groups: metadata_scan.groups,
        files,
    };

    Ok(ScanResult { index, warnings })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn format_unix_utc(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let time_of_day = seconds % 86_400;
    let hour = time_of_day / 3_600;
    let minute = (time_of_day % 3_600) / 60;
    let second = time_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = year + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_scan_result(stale: bool, warnings: &[&str], generation: u64) -> ScanResult {
        ScanResult {
            index: Index {
                scanned_at: "2026-12-29T12:00:00Z".to_string(),
                filesystem: Filesystem {
                    uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                    mountpoint: "/".to_string(),
                    generation_start: generation,
                    generation_end: if stale { generation + 1 } else { generation },
                    stale,
                },
                snapshots: Vec::new(),
                live_roots: Vec::new(),
                totals: Totals::default(),
                groups: Vec::new(),
                metadata_groups: Vec::new(),
                files: Vec::new(),
            },
            warnings: warnings
                .iter()
                .map(|warning| (*warning).to_string())
                .collect(),
        }
    }

    #[test]
    fn stale_attempt_retries_and_clean_attempt_discards_aborted_warnings() {
        let mut attempts = 0usize;
        let result = scan_with_retries(3, |attempt| {
            attempts += 1;
            match attempt {
                1 => Ok(test_scan_result(
                    true,
                    &["attempt 1 generation changed"],
                    10,
                )),
                2 => Ok(test_scan_result(false, &["snapper discovery warning"], 12)),
                other => panic!("unexpected attempt {other}"),
            }
        })
        .expect("retry succeeds");

        assert_eq!(attempts, 2);
        assert!(!result.index.filesystem.stale);
        assert_eq!(result.index.filesystem.generation_start, 12);
        assert_eq!(result.index.filesystem.generation_end, 12);
        assert_eq!(result.warnings, vec!["snapper discovery warning"]);
    }

    #[test]
    fn clean_first_attempt_does_not_retry() {
        let mut attempts = 0usize;
        let result = scan_with_retries(3, |_| {
            attempts += 1;
            Ok(test_scan_result(false, &[], 7))
        })
        .expect("clean scan succeeds");

        assert_eq!(attempts, 1);
        assert!(!result.index.filesystem.stale);
    }

    #[test]
    fn non_fatal_warnings_alone_do_not_trigger_retries() {
        let mut attempts = 0usize;
        let result = scan_with_retries(3, |_| {
            attempts += 1;
            Ok(test_scan_result(
                false,
                &["missing Snapper config", "snapshot metadata skipped"],
                9,
            ))
        })
        .expect("clean scan with warnings succeeds");

        assert_eq!(attempts, 1);
        assert!(!result.index.filesystem.stale);
        assert_eq!(
            result.warnings,
            vec!["missing Snapper config", "snapshot metadata skipped"]
        );
    }

    #[test]
    fn always_stale_returns_final_index_with_attempt_count_and_bound() {
        let mut attempts = 0usize;
        let result = scan_with_retries(3, |attempt| {
            attempts += 1;
            let mut result = test_scan_result(true, &[], 10 + attempt as u64);
            result.warnings.push(format!("attempt {attempt} stale"));
            Ok(result)
        })
        .expect("stale final result is returned");

        assert_eq!(attempts, 3, "attempts must be bounded by max_attempts");
        assert!(result.index.filesystem.stale);
        assert_eq!(result.index.filesystem.generation_start, 13);
        assert_eq!(result.index.filesystem.generation_end, 14);
        let warnings = result.warnings.join("\n");
        assert!(warnings.contains("attempt 3 stale"), "{warnings}");
        assert!(warnings.contains("after 3 attempts"), "{warnings}");
        assert!(!warnings.contains("attempt 1 stale"), "{warnings}");
        assert!(!warnings.contains("attempt 2 stale"), "{warnings}");
    }

    #[test]
    fn attempt_bound_clamps_to_at_least_one_attempt() {
        let mut attempts = 0usize;
        let result = scan_with_retries(0, |_| {
            attempts += 1;
            Ok(test_scan_result(true, &["still stale"], 4))
        })
        .expect("single stale attempt returns");

        assert_eq!(attempts, 1);
        assert!(result.index.filesystem.stale);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("after 1 attempt"))
        );
    }

    #[test]
    fn scan_errors_abort_without_retrying() {
        let mut attempts = 0usize;
        let error = scan_with_retries(3, |_| -> Result<ScanResult, ScanError> {
            attempts += 1;
            Err(ScanError::Btrfs(BtrfsError::Malformed("boom".to_string())))
        })
        .expect_err("errors propagate");

        assert_eq!(attempts, 1);
        assert!(error.to_string().contains("boom"));
    }

    #[test]
    fn merge_discoveries_combines_managers_and_dedupes_roots_and_ids() {
        let known_roots: BTreeSet<u64> = [256, 257, 258, 259, 260].into_iter().collect();
        let snapshot = |id: &str, root_id: u64| Snapshot {
            id: id.to_string(),
            root_id,
            parent_root_id: None,
            source_root_id: None,
            parent_uuid: None,
            path: format!("/snap/{id}"),
            manager: "test".to_string(),
            config: None,
            display_name: root_id.to_string(),
            timestamp: None,
            description: None,
        };
        let snapper = SnapperDiscovery {
            live_roots: vec![
                LiveRoot {
                    root_id: 256,
                    path: "/".to_string(),
                },
                LiveRoot {
                    root_id: 999,
                    path: "/missing".to_string(),
                },
            ],
            snapshots: vec![
                snapshot("snapper:root:1", 258),
                snapshot("snapper:root:2", 256),
                snapshot("snapper:root:3", 258),
            ],
            warnings: vec!["snapper warning".to_string()],
        };
        let timeshift = TimeshiftDiscovery {
            live_roots: vec![
                LiveRoot {
                    root_id: 256,
                    path: "/".to_string(),
                },
                LiveRoot {
                    root_id: 257,
                    path: "/home".to_string(),
                },
            ],
            snapshots: vec![
                snapshot("timeshift:timeshift:2026-12-29_18-00-00:@", 259),
                snapshot("timeshift:timeshift:2026-12-29_18-00-00:@home", 260),
                snapshot("snapper:root:1", 258),
            ],
            warnings: vec!["timeshift warning".to_string()],
        };

        let merged = merge_discoveries(snapper, timeshift, &known_roots);

        assert_eq!(
            merged
                .live_roots
                .iter()
                .map(|root| root.root_id)
                .collect::<Vec<_>>(),
            vec![256, 257]
        );
        assert_eq!(
            merged
                .snapshots
                .iter()
                .map(|snapshot| snapshot.root_id)
                .collect::<Vec<_>>(),
            vec![258, 259, 260]
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("snapper warning"))
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("timeshift warning"))
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("not present in the scanned filesystem"))
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("collides with a live root"))
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("duplicate snapshot root id 258"))
        );
        assert!(
            merged
                .warnings
                .iter()
                .any(|w| w.contains("duplicate snapshot id 'snapper:root:1'"))
        );
    }

    #[test]
    fn unscanned_subvolume_warning_formats_empty_single_and_truncated_samples() {
        assert!(format_unscanned_warning(&[]).is_none());

        let one = format_unscanned_warning(&[(258, Some("nested".to_string()))]).unwrap();
        assert!(one.contains("1 unscanned Btrfs subvolume"));
        assert!(one.contains("258 (nested)"));
        assert!(one.contains("over-promise"));

        let many: Vec<(u64, Option<String>)> = std::iter::once((999, None))
            .chain(
                (0..10).map(|index| (300 + index, (index % 2 == 0).then(|| format!("sub{index}")))),
            )
            .collect();
        let text = format_unscanned_warning(&many).unwrap();
        assert!(text.contains("11 unscanned Btrfs subvolumes"));
        assert!(text.contains("300 (sub0)"));
        assert!(text.contains("999"));
        assert!(text.contains(", ..."));
    }

    #[test]
    fn formats_unix_timestamps_as_rfc3339_utc() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_unix_utc(1_798_545_600), "2026-12-29T12:00:00Z");
        assert_eq!(format_unix_utc(951_782_400), "2000-02-29T00:00:00Z");
    }
}
