//! Data-extent scanning for a set of subvolume root ids.
//!
//! Two streaming phases:
//!
//! 1. For each root id (in ascending order), stream its subvolume tree and
//!    decode `EXTENT_DATA` items. Non-inline, non-hole references are
//!    collected by `disk_bytenr` with their owner root set and `disk_num_bytes`.
//!    Duplicate references within or across roots are deduplicated.
//! 2. If any extents were referenced, stream the extent tree once and resolve
//!    each wanted `bytenr` against its `EXTENT_ITEM` (type 168). Items are
//!    accepted only when the DATA flag is set; the extent item key offset is
//!    the authoritative allocated length (cross-checked against the recorded
//!    `disk_num_bytes`). Missing items and non-data items are counted rather
//!    than silently guessed; metadata (`METADATA_ITEM`, type 169) items are
//!    ignored for data accounting.

use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::os::fd::{AsRawFd, RawFd};

use super::decode::{FileExtentKind, decode_extent_item_header, decode_file_extent};
use super::ioctl::{
    BtrfsError, EXTENT_DATA_KEY, EXTENT_ITEM_KEY, EXTENT_TREE, FIRST_FREE_OBJECTID,
    LAST_FREE_OBJECTID, METADATA_ITEM_KEY, open_dir,
};
use super::roots::FsInfo;
use super::tree_search::{
    Key, SYSTEM_SEARCH_IO, SearchIo, SearchStats, TreeSearch, TreeSearchConfig,
};
use crate::model::{Extent, Group, GroupingError, group_extents};

const SUBVOLUME_MIN_KEY: u64 = FIRST_FREE_OBJECTID;

/// Statistics collected during an extent scan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtentScanStats {
    /// Number of distinct root ids scanned.
    pub roots_scanned: u64,
    /// Total `EXTENT_DATA` items seen across all roots.
    pub extent_data_items: u64,
    /// Inline extents (metadata-resident; not data-extent accounted).
    pub inline_count: u64,
    /// Hole-like references (`disk_bytenr == 0` or `disk_num_bytes == 0`).
    pub hole_count: u64,
    /// Regular (`REG`) file extent items seen (including holes).
    pub regular_count: u64,
    /// Prealloc (`PREALLOC`) file extent items seen (including holes).
    pub prealloc_count: u64,
    /// Unique non-inline, non-hole bytenrs referenced by the scanned roots.
    pub referenced_extents: u64,
    /// Total `EXTENT_ITEM` (type 168) items streamed from the extent tree.
    pub data_items_seen: u64,
    /// Total `METADATA_ITEM` (type 169) items seen in the extent tree
    /// (ignored for data accounting).
    pub metadata_items_seen: u64,
    /// Wanted bytenrs resolved to a data-flagged `EXTENT_ITEM`.
    pub matched_data_items: u64,
    /// Wanted bytenrs whose `EXTENT_ITEM` existed but lacked the DATA flag.
    pub non_data_items: u64,
    /// Wanted data extents whose extent-item length differed from the
    /// recorded `disk_num_bytes`.
    pub length_mismatch_count: u64,
    /// References to the same bytenr that reported differing `disk_num_bytes`
    /// values (the first recorded value is cross-checked against the extent
    /// item).
    pub ref_length_conflicts: u64,
    /// Referenced bytenrs with no matching data-flagged extent item. Such
    /// extents are excluded from `extents` rather than guessed.
    pub missing_count: u64,
    /// Sorted bytenrs that were referenced but not resolved (missing or
    /// metadata-only).
    pub missing_bytenrs: Vec<u64>,
    /// Ioctl/item counters for all tree searches performed.
    pub search: SearchStats,
}

/// Result of scanning a set of roots for data extents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtentScan {
    /// Resolved data extents sorted deterministically by bytenr.
    pub extents: Vec<Extent>,
    /// Scan counters and diagnostics.
    pub stats: ExtentScanStats,
}

impl ExtentScan {
    /// Group resolved extents by identical owner set.
    pub fn groups(&self) -> Result<Vec<Group>, GroupingError> {
        group_extents(self.extents.iter().cloned())
    }

    /// Sum of allocated bytes of all resolved data extents.
    pub fn accounted_data_bytes(&self) -> u64 {
        self.extents.iter().fold(0u64, |total, extent| {
            total.saturating_add(extent.allocated_bytes)
        })
    }
}

#[derive(Debug, Clone)]
struct RefEntry {
    /// Sorted, deduplicated owner root ids (roots are scanned in ascending
    /// order, so a simple last-element check dedupes repeated refs).
    owners: Vec<u64>,
    disk_num_bytes: u64,
}

/// Scan data extents for `root_ids` using the real ioctl backend.
pub fn scan_extents(
    fd: RawFd,
    root_ids: &[u64],
    config: &TreeSearchConfig,
) -> Result<ExtentScan, BtrfsError> {
    scan_extents_with_io(fd, &SYSTEM_SEARCH_IO, root_ids, config)
}

/// Scan data extents for `root_ids` using an injected search backend.
pub fn scan_extents_with_io(
    fd: RawFd,
    io: &dyn SearchIo,
    root_ids: &[u64],
    config: &TreeSearchConfig,
) -> Result<ExtentScan, BtrfsError> {
    let root_ids: Vec<u64> = root_ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for &root_id in &root_ids {
        if !(FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&root_id) {
            return Err(BtrfsError::InvalidArgument(format!(
                "root id {root_id} is outside the user subvolume range [{FIRST_FREE_OBJECTID}, {LAST_FREE_OBJECTID}]"
            )));
        }
    }

    let mut stats = ExtentScanStats::default();
    let mut refs: HashMap<u64, RefEntry> = HashMap::new();

    let mut root_config = *config;
    root_config.only_type = Some(EXTENT_DATA_KEY);
    let root_min = Key::new(SUBVOLUME_MIN_KEY, 0, 0);
    let root_max = Key::new(u64::MAX, 255, u64::MAX);

    for &root_id in &root_ids {
        stats.roots_scanned += 1;
        let mut search = TreeSearch::with_io(fd, io, root_id, root_min, root_max, root_config)?;
        search.for_each(|item| {
            // TreeSearch filters client-side via only_type; keep the check
            // defensive in case this function is refactored.
            if item.key.type_ != EXTENT_DATA_KEY {
                return Ok(());
            }
            stats.extent_data_items += 1;
            let extent = decode_file_extent(item.data)?;
            match extent.kind {
                FileExtentKind::Inline { .. } => {
                    stats.inline_count += 1;
                    return Ok(());
                }
                FileExtentKind::Regular => stats.regular_count += 1,
                FileExtentKind::Prealloc => stats.prealloc_count += 1,
            }
            // Holes have no data extent to account for. This is defensive;
            // with the no-holes feature holes are simply absent.
            if extent.is_hole() {
                stats.hole_count += 1;
                return Ok(());
            }
            let owner = root_id;
            match refs.entry(extent.disk_bytenr) {
                Entry::Vacant(slot) => {
                    slot.insert(RefEntry {
                        owners: vec![owner],
                        disk_num_bytes: extent.disk_num_bytes,
                    });
                }
                Entry::Occupied(mut slot) => {
                    let entry = slot.get_mut();
                    if entry.disk_num_bytes != extent.disk_num_bytes {
                        stats.ref_length_conflicts += 1;
                    }
                    if entry.owners.last() != Some(&owner) {
                        entry.owners.push(owner);
                    }
                }
            }
            Ok(())
        })?;
        stats.search.merge(search.stats());
    }

    stats.referenced_extents = refs.len() as u64;

    let mut extents = Vec::with_capacity(refs.len());
    if !refs.is_empty() {
        let mut extent_config = *config;
        extent_config.only_type = None;
        let extent_min = Key::new(0, 0, 0);
        let extent_max = Key::new(u64::MAX, 255, u64::MAX);
        let mut wanted = refs;
        let mut search =
            TreeSearch::with_io(fd, io, EXTENT_TREE, extent_min, extent_max, extent_config)?;
        search.for_each(|item| {
            match item.key.type_ {
                EXTENT_ITEM_KEY => {
                    stats.data_items_seen += 1;
                    let Some(entry) = wanted.remove(&item.key.objectid) else {
                        return Ok(());
                    };
                    let header = decode_extent_item_header(item.data)?;
                    if !header.is_data() {
                        stats.non_data_items += 1;
                        return Ok(());
                    }
                    let allocated_bytes = item.key.offset;
                    if allocated_bytes == 0 {
                        return Err(BtrfsError::Malformed(format!(
                            "EXTENT_ITEM for bytenr {} has zero length",
                            item.key.objectid
                        )));
                    }
                    if allocated_bytes != entry.disk_num_bytes {
                        stats.length_mismatch_count += 1;
                    }
                    stats.matched_data_items += 1;
                    extents.push(Extent {
                        bytenr: item.key.objectid,
                        allocated_bytes,
                        owners: entry.owners,
                    });
                }
                METADATA_ITEM_KEY => {
                    // Skinny metadata item; metadata is not data accounting.
                    stats.metadata_items_seen += 1;
                }
                _ => {}
            }
            Ok(())
        })?;
        stats.search.merge(search.stats());

        let mut missing: Vec<u64> = wanted.keys().copied().collect();
        missing.sort_unstable();
        stats.missing_count = missing.len() as u64;
        stats.missing_bytenrs = missing;
    }

    extents.sort_by_key(|extent| extent.bytenr);
    Ok(ExtentScan { extents, stats })
}

/// Result of opening a mountpoint and scanning data extents with generation
/// capture around the scan.
#[derive(Debug, Clone)]
pub struct MountScan {
    /// Filesystem info observed before scanning.
    pub fs_info_start: FsInfo,
    /// Filesystem info observed after scanning.
    pub fs_info_end: FsInfo,
    /// Data-extent scan result.
    pub scan: ExtentScan,
}

impl MountScan {
    /// Generation observed before scanning.
    pub fn generation_start(&self) -> u64 {
        self.fs_info_start.generation
    }

    /// Generation observed after scanning.
    pub fn generation_end(&self) -> u64 {
        self.fs_info_end.generation
    }

    /// True when the filesystem generation changed during the scan.
    pub fn generation_changed(&self) -> bool {
        self.fs_info_start.generation != self.fs_info_end.generation
    }
}

/// Open a mountpoint and scan `root_ids`, capturing generation before/after.
pub fn open_and_scan(
    mountpoint: &std::path::Path,
    root_ids: &[u64],
    config: &TreeSearchConfig,
) -> Result<MountScan, BtrfsError> {
    let fd = open_dir(mountpoint)?;
    let fs_info_start = super::roots::read_fs_info(fd.as_raw_fd())?;
    let scan = scan_extents(fd.as_raw_fd(), root_ids, config)?;
    let fs_info_end = super::roots::read_fs_info(fd.as_raw_fd())?;
    Ok(MountScan {
        fs_info_start,
        fs_info_end,
        scan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ioctl::{
        BLOCK_GROUP_ITEM_KEY, COMPRESSION_ZSTD, EXTENT_FLAG_DATA, EXTENT_FLAG_TREE_BLOCK,
        FILE_EXTENT_PREALLOC, FILE_EXTENT_REG, INODE_ITEM_KEY,
    };
    use crate::btrfs::test_support::{
        FakeItem, FakeSearchIo, extent_item_payload, file_extent_inline_payload,
        file_extent_payload,
    };

    const ROOT_A: u64 = 256;
    const ROOT_B: u64 = 259;

    fn extent_data_item(inode: u64, file_offset: u64, payload: Vec<u8>) -> FakeItem {
        FakeItem::new(Key::new(inode, EXTENT_DATA_KEY, file_offset), payload)
    }

    fn extent_tree_item(bytenr: u64, item_type: u32, offset: u64, flags: u64) -> FakeItem {
        FakeItem::new(
            Key::new(bytenr, item_type, offset),
            extent_item_payload(1, 1, flags),
        )
    }

    fn fixture_io() -> FakeSearchIo {
        let mut io = FakeSearchIo::new();

        io.add_items(
            ROOT_A,
            vec![
                FakeItem::new(Key::new(256, INODE_ITEM_KEY, 0), vec![]),
                extent_data_item(256, 0, file_extent_inline_payload(5, b"hello")),
                extent_data_item(
                    257,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
                ),
                // Repeated reference to the same extent in the same root.
                extent_data_item(
                    258,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
                ),
                extent_data_item(
                    259,
                    0,
                    file_extent_payload(FILE_EXTENT_PREALLOC, 0, 0x2000, 8192, 0, 8192, 8192),
                ),
                // Explicit hole-like item.
                extent_data_item(
                    260,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0, 0, 0, 0, 0),
                ),
                // Partial compressed references to one 4096-byte disk extent.
                extent_data_item(
                    261,
                    0,
                    file_extent_payload(
                        FILE_EXTENT_REG,
                        COMPRESSION_ZSTD,
                        0x3000,
                        4096,
                        0,
                        4096,
                        131_072,
                    ),
                ),
                extent_data_item(
                    262,
                    8192,
                    file_extent_payload(
                        FILE_EXTENT_REG,
                        COMPRESSION_ZSTD,
                        0x3000,
                        4096,
                        8192,
                        122_880,
                        131_072,
                    ),
                ),
            ],
        );

        io.add_items(
            ROOT_B,
            vec![
                extent_data_item(
                    257,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
                ),
                extent_data_item(
                    258,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x4000, 4096, 0, 4096, 4096),
                ),
                // Missing from the extent tree.
                extent_data_item(
                    259,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x5000, 2048, 0, 2048, 2048),
                ),
                // Extent item exists but is not flagged DATA.
                extent_data_item(
                    260,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x6000, 4096, 0, 4096, 4096),
                ),
                // Extent item length differs from disk_num_bytes.
                extent_data_item(
                    261,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x7000, 4096, 0, 4096, 4096),
                ),
                extent_data_item(
                    262,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x8000, 4096, 0, 4096, 4096),
                ),
                // Only a METADATA_ITEM exists for this bytenr; ignored.
                extent_data_item(
                    263,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0x9000, 4096, 0, 4096, 4096),
                ),
            ],
        );

        io.add_items(
            EXTENT_TREE,
            vec![
                extent_tree_item(0x1000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_DATA),
                extent_tree_item(0x2000, EXTENT_ITEM_KEY, 8192, EXTENT_FLAG_DATA),
                extent_tree_item(0x3000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_DATA),
                extent_tree_item(0x4000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_DATA),
                extent_tree_item(0x6000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_TREE_BLOCK),
                extent_tree_item(0x7000, EXTENT_ITEM_KEY, 8192, EXTENT_FLAG_DATA),
                extent_tree_item(0x8000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_DATA),
                extent_tree_item(0x9000, METADATA_ITEM_KEY, 0, EXTENT_FLAG_TREE_BLOCK),
                extent_tree_item(0xA000, EXTENT_ITEM_KEY, 4096, EXTENT_FLAG_DATA),
                FakeItem::new(Key::new(0, BLOCK_GROUP_ITEM_KEY, 0), vec![0u8; 16]),
            ],
        );
        io
    }

    fn small_config() -> TreeSearchConfig {
        TreeSearchConfig {
            buffer_size: 4096,
            nr_items: 4,
            ..TreeSearchConfig::default()
        }
    }

    #[test]
    fn scan_extents_accounts_shared_compressed_prealloc_and_reports_stats() {
        let io = fixture_io();
        let result =
            scan_extents_with_io(-1, &io, &[ROOT_B, ROOT_A, ROOT_A], &small_config()).unwrap();

        let stats = &result.stats;
        assert_eq!(stats.roots_scanned, 2);
        assert_eq!(stats.extent_data_items, 14);
        assert_eq!(stats.inline_count, 1);
        assert_eq!(stats.hole_count, 1);
        assert_eq!(stats.regular_count, 12);
        assert_eq!(stats.prealloc_count, 1);
        assert_eq!(stats.referenced_extents, 9);
        assert_eq!(stats.data_items_seen, 8);
        assert_eq!(stats.metadata_items_seen, 1);
        assert_eq!(stats.matched_data_items, 6);
        assert_eq!(stats.non_data_items, 1);
        assert_eq!(stats.length_mismatch_count, 1);
        assert_eq!(stats.ref_length_conflicts, 0);
        assert_eq!(stats.missing_count, 2);
        assert_eq!(stats.missing_bytenrs, vec![0x5000, 0x9000]);
        assert!(stats.search.ioctls > 0);
        assert_eq!(stats.search.retries, 0);

        assert_eq!(
            result.extents,
            vec![
                Extent::new(0x1000, 4096, [ROOT_A, ROOT_B]),
                Extent::new(0x2000, 8192, [ROOT_A]),
                Extent::new(0x3000, 4096, [ROOT_A]),
                Extent::new(0x4000, 4096, [ROOT_B]),
                // Key offset (8192) is authoritative over disk_num_bytes (4096).
                Extent::new(0x7000, 8192, [ROOT_B]),
                Extent::new(0x8000, 4096, [ROOT_B]),
            ]
        );
        assert_eq!(result.accounted_data_bytes(), 32_768);
        assert_eq!(
            result.groups().unwrap(),
            vec![
                Group {
                    owners: vec![ROOT_A],
                    bytes: 8192 + 4096,
                },
                Group {
                    owners: vec![ROOT_A, ROOT_B],
                    bytes: 4096,
                },
                Group {
                    owners: vec![ROOT_B],
                    bytes: 4096 + 8192 + 4096,
                },
            ]
        );

        // Extent tree should be a single streaming pass, not one call per
        // bytenr: with 4 items/call over ~10 items, only a few requests.
        let extent_tree_requests = io
            .requests
            .borrow()
            .iter()
            .filter(|request| request.key.tree_id == EXTENT_TREE)
            .count();
        assert!(
            extent_tree_requests <= 5,
            "expected streaming extent-tree pass, got {extent_tree_requests} ioctls"
        );
    }

    #[test]
    fn roots_with_only_inline_and_holes_skip_extent_tree_pass() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![
                extent_data_item(257, 0, file_extent_inline_payload(3, b"abc")),
                extent_data_item(
                    258,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, 0, 0, 0, 0, 0),
                ),
            ],
        );
        let result = scan_extents_with_io(-1, &io, &[ROOT_A], &small_config()).unwrap();
        assert!(result.extents.is_empty());
        assert_eq!(result.stats.inline_count, 1);
        assert_eq!(result.stats.hole_count, 1);
        assert_eq!(result.stats.referenced_extents, 0);
        assert_eq!(result.stats.missing_count, 0);
        assert_eq!(result.stats.data_items_seen, 0);
        assert!(
            io.requests
                .borrow()
                .iter()
                .all(|request| request.key.tree_id == ROOT_A),
            "extent tree must not be queried when nothing is referenced"
        );
    }

    #[test]
    fn empty_root_set_returns_empty_result_without_ioctls() {
        let io = FakeSearchIo::new();
        let result = scan_extents_with_io(-1, &io, &[], &small_config()).unwrap();
        assert!(result.extents.is_empty());
        assert_eq!(result.stats, ExtentScanStats::default());
        assert!(io.requests.borrow().is_empty());
    }

    #[test]
    fn invalid_root_ids_are_rejected() {
        let io = FakeSearchIo::new();
        for root_id in [0u64, 1, 5, 255, u64::MAX, LAST_FREE_OBJECTID + 1] {
            let error = scan_extents_with_io(-1, &io, &[root_id], &small_config()).unwrap_err();
            assert!(
                matches!(error, BtrfsError::InvalidArgument(_)),
                "root {root_id}: {error}"
            );
        }
        assert!(io.requests.borrow().is_empty());
    }

    #[test]
    fn malformed_extent_data_item_returns_clean_error() {
        let mut io = FakeSearchIo::new();
        io.add_items(ROOT_A, vec![extent_data_item(257, 0, vec![0u8; 10])]);
        let error = scan_extents_with_io(-1, &io, &[ROOT_A], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("file_extent"));
    }

    #[test]
    fn malformed_extent_item_and_zero_length_extent_return_errors() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![extent_data_item(
                257,
                0,
                file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
            )],
        );
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, EXTENT_ITEM_KEY, 4096),
                vec![0u8; 4],
            )],
        );
        let error = scan_extents_with_io(-1, &io, &[ROOT_A], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));

        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![extent_data_item(
                257,
                0,
                file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
            )],
        );
        io.add_items(
            EXTENT_TREE,
            vec![extent_tree_item(
                0x1000,
                EXTENT_ITEM_KEY,
                0,
                EXTENT_FLAG_DATA,
            )],
        );
        let error = scan_extents_with_io(-1, &io, &[ROOT_A], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("zero length"));
    }

    #[test]
    fn conflicting_reference_lengths_are_counted() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![extent_data_item(
                257,
                0,
                file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 4096, 0, 4096, 4096),
            )],
        );
        io.add_items(
            ROOT_B,
            vec![extent_data_item(
                257,
                0,
                file_extent_payload(FILE_EXTENT_REG, 0, 0x1000, 8192, 0, 8192, 8192),
            )],
        );
        io.add_items(
            EXTENT_TREE,
            vec![extent_tree_item(
                0x1000,
                EXTENT_ITEM_KEY,
                4096,
                EXTENT_FLAG_DATA,
            )],
        );
        let result = scan_extents_with_io(-1, &io, &[ROOT_A, ROOT_B], &small_config()).unwrap();
        assert_eq!(result.stats.ref_length_conflicts, 1);
        assert_eq!(result.stats.length_mismatch_count, 0);
        assert_eq!(result.stats.missing_count, 0);
        assert_eq!(
            result.extents,
            vec![Extent::new(0x1000, 4096, [ROOT_A, ROOT_B])]
        );
    }

    #[test]
    fn extent_tree_scan_handles_many_bytenrs_streaming_with_small_buffers() {
        let mut io = FakeSearchIo::new();
        let mut root_items = Vec::new();
        let mut extent_items = Vec::new();
        for index in 0..40u64 {
            let bytenr = 0x10000 + index * 0x1000;
            root_items.push(extent_data_item(
                257 + index,
                0,
                file_extent_payload(FILE_EXTENT_REG, 0, bytenr, 4096, 0, 4096, 4096),
            ));
            extent_items.push(extent_tree_item(
                bytenr,
                EXTENT_ITEM_KEY,
                4096,
                EXTENT_FLAG_DATA,
            ));
        }
        io.add_items(ROOT_A, root_items);
        io.add_items(EXTENT_TREE, extent_items);
        let cfg = TreeSearchConfig {
            buffer_size: 512,
            nr_items: 3,
            ..TreeSearchConfig::default()
        };
        let result = scan_extents_with_io(-1, &io, &[ROOT_A], &cfg).unwrap();
        assert_eq!(result.extents.len(), 40);
        assert_eq!(result.stats.referenced_extents, 40);
        assert_eq!(result.stats.matched_data_items, 40);
        assert_eq!(result.stats.missing_count, 0);
        assert_eq!(result.accounted_data_bytes(), 40 * 4096);
        assert_eq!(result.extents[0].bytenr, 0x10000);
        assert_eq!(result.extents[39].bytenr, 0x10000 + 39 * 0x1000);
        // The extent tree must be streamed across many pages, not queried
        // per bytenr; 3 items * ~56 bytes/call roughly 15 calls plus headers.
        let extent_requests = io
            .requests
            .borrow()
            .iter()
            .filter(|request| request.key.tree_id == EXTENT_TREE)
            .count();
        assert!((10..60).contains(&extent_requests));
    }
}
