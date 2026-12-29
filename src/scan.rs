//! End-to-end read-only scan orchestration: Snapper discovery + Btrfs extent
//! accounting -> in-memory [`Index`].

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::btrfs::{Btrfs, BtrfsError, TreeSearchConfig};
use crate::model::{Filesystem, Group, GroupingError, Index, LiveRoot, Snapshot, Totals};
use crate::snapshot::{ResolvedSubvolume, SnapperError, SubvolumeResolver, discover_snapper};

/// Result of one scan: a ready-to-write index plus non-fatal warnings.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// Complete validated in-memory index.
    pub index: Index,
    /// Non-fatal problems discovered while resolving Snapper configs/snapshots.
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

struct BtrfsSubvolumeResolver;

impl SubvolumeResolver for BtrfsSubvolumeResolver {
    fn resolve_path(&self, path: &Path) -> Result<Option<ResolvedSubvolume>, SnapperError> {
        match Btrfs::subvol_info(path) {
            Ok(info) => Ok(Some(ResolvedSubvolume {
                root_id: info.treeid,
                parent_root_id: (info.parent_id != 0).then_some(info.parent_id),
                parent_uuid: info.parent_uuid,
                read_only: info.readonly,
            })),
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

/// Scan `mountpoint` and build a JSONL v1 index for the Snapper-visible roots.
///
/// Scope is exactly the Snapper-configured live source root(s) plus their
/// snapshots. Unrelated subvolumes are not owners; their data shows up in the
/// `unexplained_data_bytes` bucket instead.
pub fn scan_mountpoint(
    mountpoint: &Path,
    snapper_config_dir: &Path,
) -> Result<ScanResult, ScanError> {
    let fs = Btrfs::open(mountpoint)?;
    let root_tree = fs.root_tree()?;

    let discovery = discover_snapper(snapper_config_dir, &BtrfsSubvolumeResolver);
    let mut warnings = discovery.warnings;

    let mut live_roots: Vec<LiveRoot> = Vec::new();
    let mut live_ids: BTreeSet<u64> = BTreeSet::new();
    for live in discovery.live_roots {
        if !root_tree.contains(live.root_id) {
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
    let mut snapshot_ids: BTreeSet<u64> = BTreeSet::new();
    for snapshot in discovery.snapshots {
        if !root_tree.contains(snapshot.root_id) {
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
        if !snapshot_ids.insert(snapshot.root_id) {
            warnings.push(format!(
                "duplicate snapshot root id {} ('{}'); skipping",
                snapshot.root_id, snapshot.id
            ));
            continue;
        }
        snapshots.push(snapshot);
    }

    live_roots.sort_by_key(|root| root.root_id);
    snapshots.sort_by(|a, b| a.root_id.cmp(&b.root_id).then_with(|| a.id.cmp(&b.id)));

    let owner_ids: Vec<u64> = live_roots
        .iter()
        .map(|root| root.root_id)
        .chain(snapshots.iter().map(|snapshot| snapshot.root_id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mount_scan = fs.scan(&owner_ids, &TreeSearchConfig::default())?;
    let usage = fs.space_usage()?;
    let fs_info_end = fs.fs_info()?;

    let groups: Vec<Group> = mount_scan.scan.groups()?;
    let accounted_data_bytes: u64 = groups
        .iter()
        .fold(0u64, |total, group| total.saturating_add(group.bytes));
    let stats = &mount_scan.scan.stats;
    let accounted_exceeds_used = accounted_data_bytes > usage.data_used_bytes;
    let stale = mount_scan.generation_changed()
        || fs_info_end.generation != mount_scan.fs_info_end.generation
        || stats.missing_count > 0
        || stats.non_data_items > 0
        || stats.ref_length_conflicts > 0
        || stats.length_mismatch_count > 0
        || accounted_exceeds_used;

    if mount_scan.generation_changed() {
        warnings.push(format!(
            "filesystem generation changed during scan ({} -> {})",
            mount_scan.fs_info_start.generation, mount_scan.fs_info_end.generation
        ));
    }
    if fs_info_end.generation != mount_scan.fs_info_end.generation {
        warnings.push(format!(
            "filesystem generation changed after scan ({} -> {})",
            mount_scan.fs_info_end.generation, fs_info_end.generation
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

    let unexplained_data_bytes = usage.data_used_bytes.saturating_sub(accounted_data_bytes);
    let mountpoint_string = std::fs::canonicalize(mountpoint)
        .unwrap_or_else(|_| mountpoint.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let index = Index {
        scanned_at: format_unix_utc(unix_now()),
        filesystem: Filesystem {
            uuid: mount_scan.fs_info_start.uuid.clone(),
            mountpoint: mountpoint_string,
            generation_start: mount_scan.fs_info_start.generation,
            generation_end: fs_info_end.generation,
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
        },
        groups,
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

    #[test]
    fn formats_unix_timestamps_as_rfc3339_utc() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_unix_utc(1_798_545_600), "2026-12-29T12:00:00Z");
        assert_eq!(format_unix_utc(951_782_400), "2000-02-29T00:00:00Z");
    }
}
