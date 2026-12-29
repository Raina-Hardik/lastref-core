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

use std::collections::{BTreeSet, HashMap};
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

/// Number of owner root ids stored inline in a [`CompactOwners`] set before
/// spilling to a heap-allocated `Vec`.
pub const INLINE_OWNER_CAPACITY: usize = 4;

/// Compact sorted, deduplicated set of owner root ids.
///
/// Most extents are referenced by only a handful of roots, so the common case
/// is stored inline with no heap allocation. Larger owner sets transparently
/// fall back to a `Vec<u64>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CompactOwners {
    /// Inline storage for up to [`INLINE_OWNER_CAPACITY`] sorted owners.
    Inline {
        /// Number of valid entries in `owners`.
        len: u8,
        /// Sorted owner root ids.
        owners: [u64; INLINE_OWNER_CAPACITY],
    },
    /// Heap storage for owner sets larger than [`INLINE_OWNER_CAPACITY`].
    Heap(Vec<u64>),
}

impl Default for CompactOwners {
    fn default() -> Self {
        Self::new()
    }
}

impl CompactOwners {
    /// Create an empty owner set.
    pub const fn new() -> Self {
        Self::Inline {
            len: 0,
            owners: [0; INLINE_OWNER_CAPACITY],
        }
    }

    /// Create an inline set containing exactly one owner.
    pub const fn singleton(owner: u64) -> Self {
        let mut owners = [0; INLINE_OWNER_CAPACITY];
        owners[0] = owner;
        Self::Inline { len: 1, owners }
    }

    /// Normalize an iterator of owners into sorted, deduplicated storage.
    pub fn from_owners<I>(owners: I) -> Self
    where
        I: IntoIterator<Item = u64>,
    {
        let mut values: Vec<u64> = owners.into_iter().collect();
        values.sort_unstable();
        values.dedup();
        Self::from_sorted_vec(values)
    }

    fn from_sorted_vec(values: Vec<u64>) -> Self {
        if values.len() <= INLINE_OWNER_CAPACITY {
            let mut owners = [0u64; INLINE_OWNER_CAPACITY];
            owners[..values.len()].copy_from_slice(&values);
            Self::Inline {
                len: values.len() as u8,
                owners,
            }
        } else {
            Self::Heap(values)
        }
    }

    /// Borrow the sorted owners as a slice.
    pub fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline { len, owners } => &owners[..usize::from(*len)],
            Self::Heap(owners) => owners.as_slice(),
        }
    }

    /// Number of owners.
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// True when no owners are present.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Largest (last) owner, when non-empty.
    pub fn last(&self) -> Option<&u64> {
        self.as_slice().last()
    }

    /// Insert `owner` while keeping the set sorted and deduplicated.
    ///
    /// Returns `true` when the owner was newly inserted and `false` when it was
    /// already present.
    pub fn insert(&mut self, owner: u64) -> bool {
        match self {
            Self::Inline { len, owners } => {
                let used = usize::from(*len);
                match owners[..used].binary_search(&owner) {
                    Ok(_) => false,
                    Err(index) if used < INLINE_OWNER_CAPACITY => {
                        owners.copy_within(index..used, index + 1);
                        owners[index] = owner;
                        *len += 1;
                        true
                    }
                    Err(index) => {
                        let mut values = owners[..used].to_vec();
                        values.insert(index, owner);
                        *self = Self::Heap(values);
                        true
                    }
                }
            }
            Self::Heap(owners) => match owners.binary_search(&owner) {
                Ok(_) => false,
                Err(index) => {
                    owners.insert(index, owner);
                    true
                }
            },
        }
    }
}

impl FromIterator<u64> for CompactOwners {
    fn from_iter<I: IntoIterator<Item = u64>>(iter: I) -> Self {
        Self::from_owners(iter)
    }
}

/// Interner assigning a compact id to each distinct owner set seen while
/// collecting extent references.
///
/// Ref-table entries then store a small integer id instead of a per-extent
/// owner vector, eliminating millions of tiny heap allocations on large
/// filesystems.
#[derive(Debug, Default)]
struct OwnerSetInterner {
    sets: Vec<CompactOwners>,
    ids: HashMap<CompactOwners, usize>,
}

impl OwnerSetInterner {
    fn intern(&mut self, set: CompactOwners) -> usize {
        if let Some(&id) = self.ids.get(&set) {
            return id;
        }
        let id = self.sets.len();
        self.ids.insert(set.clone(), id);
        self.sets.push(set);
        id
    }

    fn get(&self, id: usize) -> &CompactOwners {
        &self.sets[id]
    }

    fn into_sets(self) -> Vec<CompactOwners> {
        self.sets
    }
}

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

/// Result of a scan that accumulates groups directly without retaining
/// per-extent owner lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupedScan {
    /// Deterministically ordered groups (sorted by owner list).
    pub groups: Vec<Group>,
    /// Sum of allocated bytes of all groups.
    pub accounted_data_bytes: u64,
    /// Scan counters and diagnostics.
    pub stats: ExtentScanStats,
}

#[derive(Debug, Clone, Copy)]
struct RefSlot {
    disk_num_bytes: u64,
    owner_set: usize,
}

#[derive(Debug)]
struct RefTable {
    refs: HashMap<u64, RefSlot>,
    sets: OwnerSetInterner,
}

fn normalize_root_ids(root_ids: &[u64]) -> Result<Vec<u64>, BtrfsError> {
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
    Ok(root_ids)
}

fn collect_refs(
    fd: RawFd,
    io: &dyn SearchIo,
    root_ids: &[u64],
    config: &TreeSearchConfig,
    stats: &mut ExtentScanStats,
) -> Result<RefTable, BtrfsError> {
    let mut refs: HashMap<u64, RefSlot> = HashMap::new();
    let mut sets = OwnerSetInterner::default();

    let mut root_config = *config;
    root_config.only_type = Some(EXTENT_DATA_KEY);
    let root_min = Key::new(SUBVOLUME_MIN_KEY, 0, 0);
    let root_max = Key::new(u64::MAX, 255, u64::MAX);

    for &root_id in root_ids {
        stats.roots_scanned += 1;
        let singleton_id = sets.intern(CompactOwners::singleton(root_id));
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
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(RefSlot {
                        disk_num_bytes: extent.disk_num_bytes,
                        owner_set: singleton_id,
                    });
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let entry = slot.get_mut();
                    if entry.disk_num_bytes != extent.disk_num_bytes {
                        stats.ref_length_conflicts += 1;
                    }
                    if sets.get(entry.owner_set).last() != Some(&owner) {
                        let mut updated = sets.get(entry.owner_set).clone();
                        updated.insert(owner);
                        entry.owner_set = sets.intern(updated);
                    }
                }
            }
            Ok(())
        })?;
        stats.search.merge(search.stats());
    }

    stats.referenced_extents = refs.len() as u64;
    Ok(RefTable { refs, sets })
}

fn resolve_refs<F>(
    fd: RawFd,
    io: &dyn SearchIo,
    config: &TreeSearchConfig,
    stats: &mut ExtentScanStats,
    mut wanted: HashMap<u64, RefSlot>,
    mut on_resolved: F,
) -> Result<(), BtrfsError>
where
    F: FnMut(u64, u64, usize) -> Result<(), BtrfsError>,
{
    if wanted.is_empty() {
        return Ok(());
    }
    let mut extent_config = *config;
    extent_config.only_type = None;
    let extent_min = Key::new(0, 0, 0);
    let extent_max = Key::new(u64::MAX, 255, u64::MAX);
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
                on_resolved(item.key.objectid, allocated_bytes, entry.owner_set)?;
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
    Ok(())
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
    let root_ids = normalize_root_ids(root_ids)?;
    let mut stats = ExtentScanStats::default();
    let RefTable { refs, sets } = collect_refs(fd, io, &root_ids, config, &mut stats)?;
    let owner_sets = sets.into_sets();
    let mut extents = Vec::with_capacity(refs.len());
    resolve_refs(
        fd,
        io,
        config,
        &mut stats,
        refs,
        |bytenr, allocated_bytes, owner_set| {
            extents.push(Extent {
                bytenr,
                allocated_bytes,
                owners: owner_sets[owner_set].as_slice().to_vec(),
            });
            Ok(())
        },
    )?;
    extents.sort_by_key(|extent| extent.bytenr);
    Ok(ExtentScan { extents, stats })
}

/// Scan data extents and accumulate groups directly using the real ioctl
/// backend.
pub fn scan_grouped(
    fd: RawFd,
    root_ids: &[u64],
    config: &TreeSearchConfig,
) -> Result<GroupedScan, BtrfsError> {
    scan_grouped_with_io(fd, &SYSTEM_SEARCH_IO, root_ids, config)
}

/// Scan data extents and accumulate groups directly using an injected search
/// backend.
///
/// This keeps only compact owner-set ids in the reference table and adds each
/// resolved extent's allocated bytes straight into its group total, so it does
/// not materialize per-extent owner vectors or a second `Extent` list.
pub fn scan_grouped_with_io(
    fd: RawFd,
    io: &dyn SearchIo,
    root_ids: &[u64],
    config: &TreeSearchConfig,
) -> Result<GroupedScan, BtrfsError> {
    let root_ids = normalize_root_ids(root_ids)?;
    let mut stats = ExtentScanStats::default();
    let RefTable { refs, sets } = collect_refs(fd, io, &root_ids, config, &mut stats)?;
    let owner_sets = sets.into_sets();
    let mut group_bytes = vec![0u64; owner_sets.len()];
    resolve_refs(
        fd,
        io,
        config,
        &mut stats,
        refs,
        |_bytenr, allocated_bytes, owner_set| {
            let total = &mut group_bytes[owner_set];
            *total = total.saturating_add(allocated_bytes);
            Ok(())
        },
    )?;

    let mut groups: Vec<Group> = owner_sets
        .iter()
        .zip(group_bytes)
        .filter(|(_, bytes)| *bytes > 0)
        .map(|(owners, bytes)| Group {
            owners: owners.as_slice().to_vec(),
            bytes,
        })
        .collect();
    groups.sort_by(|left, right| left.owners.cmp(&right.owners));
    let accounted_data_bytes = groups
        .iter()
        .fold(0u64, |total, group| total.saturating_add(group.bytes));
    Ok(GroupedScan {
        groups,
        accounted_data_bytes,
        stats,
    })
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
    fn compact_owners_handles_inline_dedupe_ordering_and_heap_spill() {
        let empty = CompactOwners::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.last(), None);
        assert_eq!(empty.as_slice(), &[] as &[u64]);

        let one = CompactOwners::from_owners([7]);
        assert_eq!(one.as_slice(), &[7]);
        assert!(matches!(one, CompactOwners::Inline { .. }));

        // Unsorted with duplicates normalizes to sorted, deduplicated owners.
        let inline = CompactOwners::from_owners([9, 3, 7, 3, 7, 1]);
        assert_eq!(inline.as_slice(), &[1, 3, 7, 9]);
        assert!(matches!(inline, CompactOwners::Inline { .. }));

        // More than INLINE_OWNER_CAPACITY owners spill to the heap.
        let spilled = CompactOwners::from_owners([6, 2, 8, 4, 2, 10, 0]);
        assert_eq!(spilled.as_slice(), &[0, 2, 4, 6, 8, 10]);
        assert!(matches!(spilled, CompactOwners::Heap(_)));

        // Incremental inserts keep ordering, dedupe, and spill on the 5th owner.
        let mut set = CompactOwners::new();
        for owner in [5u64, 1, 9, 3] {
            assert!(set.insert(owner));
        }
        assert!(matches!(set, CompactOwners::Inline { .. }));
        assert_eq!(set.as_slice(), &[1, 3, 5, 9]);
        assert!(!set.insert(5));
        assert!(set.insert(7));
        assert!(matches!(set, CompactOwners::Heap(_)));
        assert_eq!(set.as_slice(), &[1, 3, 5, 7, 9]);
        assert_eq!(set.len(), 5);
        assert_eq!(set.last(), Some(&9));
        assert!(!set.insert(3));
        assert_eq!(set.as_slice(), &[1, 3, 5, 7, 9]);

        let collected: CompactOwners = [4u64, 2, 4, 3].into_iter().collect();
        assert_eq!(collected.as_slice(), &[2, 3, 4]);
    }

    #[test]
    fn scan_grouped_matches_extent_scan_groups_and_stats() {
        let io = fixture_io();
        let grouped =
            scan_grouped_with_io(-1, &io, &[ROOT_B, ROOT_A, ROOT_A], &small_config()).unwrap();
        let extents =
            scan_extents_with_io(-1, &io, &[ROOT_B, ROOT_A, ROOT_A], &small_config()).unwrap();

        assert_eq!(grouped.stats, extents.stats);
        assert_eq!(grouped.groups, extents.groups().unwrap());
        assert_eq!(grouped.accounted_data_bytes, extents.accounted_data_bytes());
        assert_eq!(grouped.accounted_data_bytes, 32_768);
        assert_eq!(
            grouped.groups.iter().map(|g| g.bytes).sum::<u64>(),
            grouped.accounted_data_bytes
        );
    }

    #[test]
    fn scan_grouped_handles_many_owners_and_duplicate_roots() {
        let mut io = FakeSearchIo::new();
        let mut extent_items = Vec::new();
        let roots = [256u64, 259, 260, 261, 262, 263, 264];
        let bytenr = 0x10000u64;
        for &root in &roots {
            io.add_items(
                root,
                vec![extent_data_item(
                    257,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 0, bytenr, 4096, 0, 4096, 4096),
                )],
            );
        }
        extent_items.push(extent_tree_item(
            bytenr,
            EXTENT_ITEM_KEY,
            4096,
            EXTENT_FLAG_DATA,
        ));
        io.add_items(EXTENT_TREE, extent_items);

        // Unordered roots with duplicates still yield one sorted owner group.
        let unordered = [264u64, 256, 263, 259, 262, 260, 261, 259, 264];
        let grouped = scan_grouped_with_io(-1, &io, &unordered, &small_config()).unwrap();
        assert_eq!(grouped.stats.roots_scanned, 7);
        assert_eq!(
            grouped.groups,
            vec![Group {
                owners: roots.to_vec(),
                bytes: 4096,
            }]
        );
        assert_eq!(grouped.accounted_data_bytes, 4096);
    }

    #[test]
    fn scan_grouped_propagates_malformed_data_errors() {
        let mut io = FakeSearchIo::new();
        io.add_items(ROOT_A, vec![extent_data_item(257, 0, vec![0u8; 10])]);
        let error = scan_grouped_with_io(-1, &io, &[ROOT_A], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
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
