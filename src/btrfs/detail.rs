//! Per-file data attribution and path reconstruction within subvolume trees.
//!
//! For each requested subvolume root id, one streaming pass over that root's
//! tree (tree id = root id) reads `INODE_REF`/`INODE_EXTREF` items to build
//! the inode-to-parent/name mapping and `EXTENT_DATA` items to accumulate
//! deduplicated allocated data bytes per inode. Paths are resolved after the
//! pass from inode 256 (the subvolume root directory) to each inode with
//! attributed bytes; nested subvolumes live in their own trees and are never
//! crossed because they have directory entries (ROOT_ITEM locations) but no
//! `INODE_REF` in the parent tree.
//!
//! On-disk layouts were verified against the kernel UAPI headers
//! (`/usr/include/linux/btrfs_tree.h`) and real images inspected with
//! `btrfs inspect-internal dump-tree`:
//!
//! - `INODE_REF` (key type 12): key `(child_inode, 12, parent_inode)`; the
//!   value is one or more packed records `{ index: u64, name_len: u16, name }`.
//! - `INODE_EXTREF` (key type 13, used when the extended-iref feature is on
//!   and the ref array overflows): key offset is a hash; the value is one or
//!   more packed records `{ parent_objectid: u64, index: u64, name_len: u16,
//!   name }`.
//! - `INODE_REF` for the root directory inode 256 is a self-reference named
//!   `..` and is ignored.
//!
//! Names are decoded as lossy UTF-8 (`String::from_utf8_lossy`), matching the
//! lossy names used elsewhere in this crate. Only files with at least one
//! attributed data byte are emitted; inline extents, holes, and files whose
//! only data references are missing from the provided extent list are skipped
//! (with statistics). Each hardlink path produces its own entry with the same
//! file byte counts. Paths are absolute within the subvolume and start with
//! `/`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::fd::RawFd;

use super::decode::{DecodeError, FileExtentKind, decode_file_extent};
use super::ioctl::{
    BtrfsError, EXTENT_DATA_KEY, FIRST_FREE_OBJECTID, INODE_REF_KEY, LAST_FREE_OBJECTID,
};
use super::tree_search::{
    Key, SYSTEM_SEARCH_IO, SearchIo, SearchStats, TreeSearch, TreeSearchConfig,
};
use crate::model::Extent;

/// `INODE_EXTREF` key type (`BTRFS_INODE_EXTREF_KEY`).
const INODE_EXTREF_KEY: u32 = 13;
/// Subvolume root directory inode (`BTRFS_FIRST_FREE_OBJECTID`).
const SUBVOLUME_ROOT_INODE: u64 = FIRST_FREE_OBJECTID;
/// Fixed header of one packed `btrfs_inode_ref`: `index` + `name_len`.
const INODE_REF_HEADER_LEN: usize = 10;
/// Fixed header of one packed `btrfs_inode_extref`: parent + index + name_len.
const INODE_EXTREF_HEADER_LEN: usize = 18;
/// Maximum number of path components followed before giving up.
const MAX_PATH_DEPTH: usize = 1024;
/// Maximum path length in bytes (Linux `PATH_MAX`).
const MAX_PATH_BYTES: usize = 4096;

/// One file path inside a subvolume with its attributed allocated data bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDetailEntry {
    /// Subvolume root id containing the file.
    pub root_id: u64,
    /// Absolute path within the subvolume, starting with `/`.
    pub path: String,
    /// Deduplicated allocated data bytes of extents referenced by this file.
    pub bytes: u64,
    /// Bytes of referenced extents whose owner set is exactly `{root_id}`.
    pub exclusive_bytes: u64,
    /// Bytes of referenced extents shared with at least one other owner.
    pub shared_bytes: u64,
}

/// Statistics and diagnostics collected during a file-detail scan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DetailScanStats {
    /// Number of distinct root ids scanned.
    pub roots_scanned: u64,
    /// Total `INODE_REF`/`INODE_EXTREF` items decoded.
    pub inode_ref_items: u64,
    /// Decoded inode ref records accepted into the parent map.
    pub inode_refs: u64,
    /// Decoded inode ref records skipped (root self-ref, empty, `.`/`..`).
    pub ignored_inode_refs: u64,
    /// Total `EXTENT_DATA` items seen.
    pub extent_data_items: u64,
    /// Inline extents skipped (metadata-resident, not data accounting).
    pub inline_skipped: u64,
    /// Hole references skipped (`disk_bytenr == 0` or `disk_num_bytes == 0`).
    pub holes_skipped: u64,
    /// Distinct `(inode, bytenr)` references resolved against the extent map.
    pub attributed_extent_refs: u64,
    /// Distinct `(inode, bytenr)` references missing from the extent map.
    pub missing_extent_refs: u64,
    /// Inodes with at least one attributed data byte.
    pub files_with_data: u64,
    /// Emitted file path entries (including one per hardlink path).
    pub file_entries: u64,
    /// Inodes with attributed bytes but no inode refs (deleted/orphaned).
    pub orphan_inodes: u64,
    /// Inodes with refs but no path reaching the subvolume root.
    pub unresolvable_paths: u64,
    /// Path branches skipped when a parent cycle was detected.
    pub path_cycles: u64,
    /// Path branches skipped for exceeding the depth/path-length limit.
    pub path_depth_skipped: u64,
    /// Duplicate `(root_id, path)` entries collapsed during path emission.
    pub duplicate_hardlink_paths: u64,
    /// Ioctl/item counters for all tree searches performed.
    pub search: SearchStats,
}

/// Result of a per-file detail scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailScan {
    /// Deterministically sorted by `(root_id, path)`.
    pub files: Vec<FileDetailEntry>,
    /// Scan counters and diagnostics.
    pub stats: DetailScanStats,
}

/// Scan per-file data attribution using the real ioctl backend.
pub fn scan_file_details(
    fd: RawFd,
    root_ids: &[u64],
    extents: &[Extent],
    config: &TreeSearchConfig,
) -> Result<DetailScan, BtrfsError> {
    scan_file_details_with_io(fd, &SYSTEM_SEARCH_IO, root_ids, extents, config)
}

/// Scan per-file data attribution using an injected search backend.
///
/// `extents` must be the resolved data extents for the scanned roots (for
/// example `ExtentScan.extents`), keyed by `bytenr` with allocated bytes and
/// the owner root ids that reference each extent. Only `root_ids` are scanned;
/// owner sets are used as provided, and an extent counts as exclusive for a
/// root only when every owner in its set is that root id.
pub fn scan_file_details_with_io(
    fd: RawFd,
    io: &dyn SearchIo,
    root_ids: &[u64],
    extents: &[Extent],
    config: &TreeSearchConfig,
) -> Result<DetailScan, BtrfsError> {
    let root_ids = normalize_root_ids(root_ids)?;
    let mut stats = DetailScanStats::default();
    let mut files = Vec::new();
    if root_ids.is_empty() {
        return Ok(DetailScan { files, stats });
    }

    let extent_map: HashMap<u64, (u64, &[u64])> = extents
        .iter()
        .map(|extent| {
            (
                extent.bytenr,
                (extent.allocated_bytes, extent.owners.as_slice()),
            )
        })
        .collect();

    let mut search_config = *config;
    search_config.only_type = None;
    let min_key = Key::new(FIRST_FREE_OBJECTID, 0, 0);
    let max_key = Key::new(u64::MAX, 255, u64::MAX);

    for &root_id in &root_ids {
        stats.roots_scanned += 1;
        let mut parent_refs: HashMap<u64, ParentRefs> = HashMap::new();
        let mut data_inodes: Vec<InodeBytes> = Vec::new();
        let mut accumulator = InodeAccumulator::default();

        let mut search = TreeSearch::with_io(fd, io, root_id, min_key, max_key, search_config)?;
        search.for_each(|item| {
            match item.key.type_ {
                INODE_REF_KEY | INODE_EXTREF_KEY | EXTENT_DATA_KEY => {}
                _ => return Ok(()),
            }

            let inode = item.key.objectid;
            if accumulator.inode != Some(inode) {
                finish_inode(&mut accumulator, &mut data_inodes, &mut stats);
                accumulator.inode = Some(inode);
            }

            match item.key.type_ {
                INODE_REF_KEY => {
                    stats.inode_ref_items += 1;
                    let records = decode_inode_ref_records(item.key.offset, item.data)?;
                    for record in records {
                        if inode == SUBVOLUME_ROOT_INODE || invalid_ref_name(&record.name) {
                            stats.ignored_inode_refs += 1;
                            continue;
                        }
                        stats.inode_refs += 1;
                        match parent_refs.entry(inode) {
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                entry.get_mut().push(record.parent, record.name);
                            }
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                entry.insert(ParentRefs::new(record.parent, record.name));
                            }
                        }
                    }
                }
                INODE_EXTREF_KEY => {
                    stats.inode_ref_items += 1;
                    let records = decode_inode_extref_records(item.data)?;
                    for record in records {
                        if inode == SUBVOLUME_ROOT_INODE || invalid_ref_name(&record.name) {
                            stats.ignored_inode_refs += 1;
                            continue;
                        }
                        stats.inode_refs += 1;
                        match parent_refs.entry(inode) {
                            std::collections::hash_map::Entry::Occupied(mut entry) => {
                                entry.get_mut().push(record.parent, record.name);
                            }
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                entry.insert(ParentRefs::new(record.parent, record.name));
                            }
                        }
                    }
                }
                EXTENT_DATA_KEY => {
                    stats.extent_data_items += 1;
                    let extent = decode_file_extent(item.data)?;
                    match extent.kind {
                        FileExtentKind::Inline { .. } => {
                            stats.inline_skipped += 1;
                            return Ok(());
                        }
                        FileExtentKind::Regular | FileExtentKind::Prealloc => {}
                    }
                    if extent.is_hole() {
                        stats.holes_skipped += 1;
                        return Ok(());
                    }
                    // Deduplicate repeated references to the same extent within
                    // one inode (compressed/partial refs, reflink copies, ...).
                    if !accumulator.seen_bytenrs.insert(extent.disk_bytenr) {
                        return Ok(());
                    }
                    match extent_map.get(&extent.disk_bytenr) {
                        Some(&(allocated_bytes, owners)) => {
                            stats.attributed_extent_refs += 1;
                            let exclusive =
                                !owners.is_empty() && owners.iter().all(|&owner| owner == root_id);
                            if exclusive {
                                accumulator.exclusive_bytes =
                                    accumulator.exclusive_bytes.saturating_add(allocated_bytes);
                            } else {
                                accumulator.shared_bytes =
                                    accumulator.shared_bytes.saturating_add(allocated_bytes);
                            }
                        }
                        None => {
                            stats.missing_extent_refs += 1;
                        }
                    }
                }
                _ => unreachable!("filtered item types above"),
            }
            Ok(())
        })?;
        stats.search.merge(search.stats());
        finish_inode(&mut accumulator, &mut data_inodes, &mut stats);

        let mut root_entries: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for bytes in data_inodes {
            if !parent_refs.contains_key(&bytes.inode) {
                stats.orphan_inodes += 1;
                continue;
            }
            let mut paths = Vec::new();
            let mut resolve_state = ResolveState::default();
            collect_paths(bytes.inode, &parent_refs, &mut paths, &mut resolve_state);
            stats.path_cycles += resolve_state.cycles;
            stats.path_depth_skipped += resolve_state.depth_skipped;
            if paths.is_empty() {
                stats.unresolvable_paths += 1;
                continue;
            }
            for path in paths {
                if root_entries
                    .insert(path, (bytes.exclusive_bytes, bytes.shared_bytes))
                    .is_some()
                {
                    stats.duplicate_hardlink_paths += 1;
                }
            }
        }
        for (path, (exclusive_bytes, shared_bytes)) in root_entries {
            files.push(FileDetailEntry {
                root_id,
                path,
                bytes: exclusive_bytes.saturating_add(shared_bytes),
                exclusive_bytes,
                shared_bytes,
            });
        }
    }

    stats.file_entries = files.len() as u64;
    Ok(DetailScan { files, stats })
}

fn normalize_root_ids(root_ids: &[u64]) -> Result<Vec<u64>, BtrfsError> {
    let root_ids: BTreeSet<u64> = root_ids.iter().copied().collect();
    for &root_id in &root_ids {
        if !(FIRST_FREE_OBJECTID..=LAST_FREE_OBJECTID).contains(&root_id) {
            return Err(BtrfsError::InvalidArgument(format!(
                "root id {root_id} is outside the user subvolume range [{FIRST_FREE_OBJECTID}, {LAST_FREE_OBJECTID}]"
            )));
        }
    }
    Ok(root_ids.into_iter().collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InodeRefRecord {
    parent: u64,
    name: String,
}

fn truncated(item: &'static str, needed: usize, available: usize) -> DecodeError {
    DecodeError {
        item,
        message: format!("truncated: need at least {needed} bytes, have {available}"),
    }
}

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// Decode all packed `btrfs_inode_ref` records in an `INODE_REF` value.
///
/// The key offset supplies the parent directory inode.
fn decode_inode_ref_records(parent: u64, data: &[u8]) -> Result<Vec<InodeRefRecord>, DecodeError> {
    const ITEM: &str = "inode_ref";
    if data.len() < INODE_REF_HEADER_LEN {
        return Err(truncated(ITEM, INODE_REF_HEADER_LEN, data.len()));
    }
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let header_end = offset
            .checked_add(INODE_REF_HEADER_LEN)
            .ok_or_else(|| truncated(ITEM, usize::MAX, data.len()))?;
        if header_end > data.len() {
            return Err(truncated(ITEM, header_end, data.len()));
        }
        let name_len = read_u16_le(data, offset + 8) as usize;
        let name_end = header_end
            .checked_add(name_len)
            .ok_or_else(|| truncated(ITEM, usize::MAX, data.len()))?;
        if name_end > data.len() {
            return Err(truncated(ITEM, name_end, data.len()));
        }
        let name = String::from_utf8_lossy(&data[header_end..name_end]).into_owned();
        records.push(InodeRefRecord { parent, name });
        offset = name_end;
    }
    Ok(records)
}

/// Decode all packed `btrfs_inode_extref` records in an `INODE_EXTREF` value.
fn decode_inode_extref_records(data: &[u8]) -> Result<Vec<InodeRefRecord>, DecodeError> {
    const ITEM: &str = "inode_extref";
    if data.len() < INODE_EXTREF_HEADER_LEN {
        return Err(truncated(ITEM, INODE_EXTREF_HEADER_LEN, data.len()));
    }
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let header_end = offset
            .checked_add(INODE_EXTREF_HEADER_LEN)
            .ok_or_else(|| truncated(ITEM, usize::MAX, data.len()))?;
        if header_end > data.len() {
            return Err(truncated(ITEM, header_end, data.len()));
        }
        let parent = read_u64_le(data, offset);
        let name_len = read_u16_le(data, offset + 16) as usize;
        let name_end = header_end
            .checked_add(name_len)
            .ok_or_else(|| truncated(ITEM, usize::MAX, data.len()))?;
        if name_end > data.len() {
            return Err(truncated(ITEM, name_end, data.len()));
        }
        let name = String::from_utf8_lossy(&data[header_end..name_end]).into_owned();
        records.push(InodeRefRecord { parent, name });
        offset = name_end;
    }
    Ok(records)
}

fn invalid_ref_name(name: &str) -> bool {
    name.is_empty() || name == "." || name == ".."
}

/// Parent references for one inode. Almost every inode has one link, so the
/// common case avoids a heap allocation.
#[derive(Debug)]
enum ParentRefs {
    One { parent: u64, name: String },
    Many(Vec<(u64, String)>),
}

impl ParentRefs {
    fn new(parent: u64, name: String) -> Self {
        Self::One { parent, name }
    }

    fn push(&mut self, parent: u64, name: String) {
        match self {
            Self::One {
                parent: first_parent,
                name: first_name,
            } => {
                let first_parent = *first_parent;
                let first_name = first_name.clone();
                *self = Self::Many(vec![(first_parent, first_name), (parent, name)]);
            }
            Self::Many(refs) => refs.push((parent, name)),
        }
    }
}

#[derive(Debug)]
struct InodeBytes {
    inode: u64,
    exclusive_bytes: u64,
    shared_bytes: u64,
}

#[derive(Debug, Default)]
struct InodeAccumulator {
    inode: Option<u64>,
    seen_bytenrs: HashSet<u64>,
    exclusive_bytes: u64,
    shared_bytes: u64,
}

fn finish_inode(
    accumulator: &mut InodeAccumulator,
    data_inodes: &mut Vec<InodeBytes>,
    stats: &mut DetailScanStats,
) {
    if let Some(inode) = accumulator.inode.take() {
        let bytes = accumulator
            .exclusive_bytes
            .saturating_add(accumulator.shared_bytes);
        if bytes > 0 {
            stats.files_with_data += 1;
            data_inodes.push(InodeBytes {
                inode,
                exclusive_bytes: accumulator.exclusive_bytes,
                shared_bytes: accumulator.shared_bytes,
            });
        }
    }
    accumulator.seen_bytenrs.clear();
    accumulator.exclusive_bytes = 0;
    accumulator.shared_bytes = 0;
}

#[derive(Debug, Default)]
struct ResolveState {
    cycles: u64,
    depth_skipped: u64,
}

enum WalkStep {
    Enter(u64),
    PushName(String),
    PopName,
    Exit(u64),
}

fn collect_paths(
    start: u64,
    parent_refs: &HashMap<u64, ParentRefs>,
    out: &mut Vec<String>,
    state: &mut ResolveState,
) {
    let mut ancestors: HashSet<u64> = HashSet::new();
    let mut components: Vec<String> = Vec::new();
    let mut stack = vec![WalkStep::Enter(start)];

    while let Some(step) = stack.pop() {
        match step {
            WalkStep::PushName(name) => components.push(name),
            WalkStep::PopName => {
                components.pop();
            }
            WalkStep::Exit(inode) => {
                ancestors.remove(&inode);
            }
            WalkStep::Enter(inode) => {
                if inode == SUBVOLUME_ROOT_INODE {
                    let path_bytes: usize = components.iter().map(|name| name.len() + 1).sum();
                    if path_bytes > MAX_PATH_BYTES {
                        state.depth_skipped += 1;
                        continue;
                    }
                    let mut path = String::with_capacity(path_bytes.max(1));
                    if components.is_empty() {
                        path.push('/');
                    } else {
                        for name in components.iter().rev() {
                            path.push('/');
                            path.push_str(name);
                        }
                    }
                    out.push(path);
                    continue;
                }
                if ancestors.contains(&inode) {
                    state.cycles += 1;
                    continue;
                }
                if components.len() >= MAX_PATH_DEPTH {
                    state.depth_skipped += 1;
                    continue;
                }
                let Some(refs) = parent_refs.get(&inode) else {
                    // Deleted/orphaned inode with a broken parent chain.
                    continue;
                };
                ancestors.insert(inode);
                stack.push(WalkStep::Exit(inode));
                match refs {
                    ParentRefs::One { parent, name } => {
                        stack.push(WalkStep::PopName);
                        stack.push(WalkStep::Enter(*parent));
                        stack.push(WalkStep::PushName(name.clone()));
                    }
                    ParentRefs::Many(refs) => {
                        for (parent, name) in refs.iter().rev() {
                            stack.push(WalkStep::PopName);
                            stack.push(WalkStep::Enter(*parent));
                            stack.push(WalkStep::PushName(name.clone()));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::decode::{DecodeError, FILE_EXTENT_REGULAR_LEN};
    use crate::btrfs::ioctl::{FILE_EXTENT_REG, INODE_ITEM_KEY};
    use crate::btrfs::test_support::{
        FakeItem, FakeSearchIo, file_extent_inline_payload, file_extent_payload,
    };
    use crate::model::Extent;

    const ROOT_A: u64 = 256;
    const ROOT_B: u64 = 259;

    fn small_config() -> TreeSearchConfig {
        TreeSearchConfig {
            buffer_size: 4096,
            nr_items: 4,
            ..TreeSearchConfig::default()
        }
    }

    fn inode_ref_record(index: u64, name: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&index.to_le_bytes());
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(name);
        data
    }

    fn inode_ref_item(inode: u64, parent: u64, index: u64, name: &[u8]) -> FakeItem {
        FakeItem::new(
            Key::new(inode, INODE_REF_KEY, parent),
            inode_ref_record(index, name),
        )
    }

    fn inode_ref_multi_item(inode: u64, parent: u64, records: &[(u64, &[u8])]) -> FakeItem {
        let mut data = Vec::new();
        for (index, name) in records {
            data.extend_from_slice(&inode_ref_record(*index, name));
        }
        FakeItem::new(Key::new(inode, INODE_REF_KEY, parent), data)
    }

    fn extref_record(parent: u64, index: u64, name: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&parent.to_le_bytes());
        data.extend_from_slice(&index.to_le_bytes());
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(name);
        data
    }

    fn extref_item(inode: u64, hash: u64, parent: u64, name: &[u8]) -> FakeItem {
        FakeItem::new(
            Key::new(inode, INODE_EXTREF_KEY, hash),
            extref_record(parent, 0, name),
        )
    }

    fn extent_item(inode: u64, file_offset: u64, payload: Vec<u8>) -> FakeItem {
        FakeItem::new(Key::new(inode, EXTENT_DATA_KEY, file_offset), payload)
    }

    fn reg_extent(bytenr: u64, disk_num_bytes: u64, offset: u64, num_bytes: u64) -> Vec<u8> {
        file_extent_payload(
            FILE_EXTENT_REG,
            0,
            bytenr,
            disk_num_bytes,
            offset,
            num_bytes,
            num_bytes,
        )
    }

    fn fixture_io() -> FakeSearchIo {
        let mut io = FakeSearchIo::new();

        io.add_items(
            ROOT_A,
            vec![
                // Root directory self-ref must be ignored.
                inode_ref_item(256, 256, 0, b".."),
                FakeItem::new(Key::new(256, INODE_ITEM_KEY, 0), vec![]),
                // /root.txt
                inode_ref_item(257, 256, 2, b"root.txt"),
                extent_item(257, 0, reg_extent(0x1000, 4096, 0, 4096)),
                // /a and /a/b directories.
                inode_ref_item(258, 256, 3, b"a"),
                inode_ref_item(259, 258, 2, b"b"),
                // /a/b/data.bin and /link.bin hardlink; same compressed
                // extent referenced twice by the same inode counts once.
                inode_ref_item(260, 259, 2, b"data.bin"),
                inode_ref_item(260, 256, 4, b"link.bin"),
                extent_item(
                    260,
                    0,
                    file_extent_payload(FILE_EXTENT_REG, 3, 0x2000, 8192, 0, 4096, 16384),
                ),
                extent_item(
                    260,
                    4096,
                    file_extent_payload(FILE_EXTENT_REG, 3, 0x2000, 8192, 4096, 4096, 16384),
                ),
                // /inline.txt only has inline data; skipped.
                inode_ref_item(261, 256, 5, b"inline.txt"),
                extent_item(261, 0, file_extent_inline_payload(5, b"hello")),
                // /hole.bin only has a hole; skipped.
                inode_ref_item(262, 256, 6, b"hole.bin"),
                extent_item(262, 0, reg_extent(0, 0, 0, 0)),
                extent_item(262, 4096, reg_extent(0, 4096, 0, 4096)),
                // /missing.bin references an extent not in the extent map.
                inode_ref_item(263, 256, 7, b"missing.bin"),
                extent_item(263, 0, reg_extent(0xDEAD, 4096, 0, 4096)),
                // Orphan inode with data but no inode refs.
                FakeItem::new(Key::new(264, INODE_ITEM_KEY, 0), vec![]),
                extent_item(264, 0, reg_extent(0x3000, 4096, 0, 4096)),
                // Two-inode parent cycle with data.
                inode_ref_item(265, 266, 2, b"x"),
                inode_ref_item(266, 265, 2, b"y"),
                extent_item(265, 0, reg_extent(0x4000, 4096, 0, 4096)),
                // Missing parent with data.
                inode_ref_item(267, 999, 2, b"lost"),
                extent_item(267, 0, reg_extent(0x4000, 4096, 0, 4096)),
                // Non-UTF-8 name in root directory.
                inode_ref_item(268, 256, 8, &[b'f', 0xff]),
                extent_item(268, 0, reg_extent(0x1000, 4096, 0, 4096)),
                // Preallocated extent (exclusive).
                inode_ref_item(269, 256, 9, b"pre.bin"),
                extent_item(
                    269,
                    0,
                    file_extent_payload(2, 0, 0x5000, 8192, 0, 8192, 8192),
                ),
                // Second file sharing 0x1000: per-file attribution counts it
                // in both files (each file references the whole extent).
                inode_ref_item(271, 256, 10, b"root2.txt"),
                extent_item(271, 0, reg_extent(0x1000, 4096, 0, 4096)),
                // Packed multi-record INODE_REF under one parent: /dup1, /dup2.
                inode_ref_multi_item(272, 256, &[(11, b"dup1"), (12, b"dup2")]),
                extent_item(272, 0, reg_extent(0x1000, 4096, 0, 4096)),
                // Extended inode ref (type 13) form: /ext.txt.
                extref_item(273, 0x1234, 256, b"ext.txt"),
                extent_item(273, 0, reg_extent(0x5000, 8192, 0, 8192)),
            ],
        );

        io.add_items(
            ROOT_B,
            vec![
                inode_ref_item(256, 256, 0, b".."),
                // /snap.bin references one shared extent and one exclusive one.
                inode_ref_item(270, 256, 2, b"snap.bin"),
                extent_item(270, 0, reg_extent(0x2000, 8192, 0, 8192)),
                extent_item(270, 8192, reg_extent(0x6000, 4096, 0, 4096)),
            ],
        );
        io
    }

    fn fixture_extents() -> Vec<Extent> {
        vec![
            Extent::new(0x1000, 4096, [ROOT_A]),
            Extent::new(0x2000, 8192, [ROOT_A, ROOT_B]),
            Extent::new(0x3000, 4096, [ROOT_A]),
            Extent::new(0x4000, 4096, [ROOT_A]),
            Extent::new(0x5000, 8192, [ROOT_A]),
            Extent::new(0x6000, 4096, [ROOT_B]),
        ]
    }

    #[test]
    fn reconstructs_paths_and_attributes_shared_and_exclusive_bytes() {
        let io = fixture_io();
        let result = scan_file_details_with_io(
            -1,
            &io,
            &[ROOT_B, ROOT_A, ROOT_A],
            &fixture_extents(),
            &small_config(),
        )
        .unwrap();

        assert_eq!(
            result.files,
            vec![
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/a/b/data.bin".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 0,
                    shared_bytes: 8192,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/dup1".to_string(),
                    bytes: 4096,
                    exclusive_bytes: 4096,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/dup2".to_string(),
                    bytes: 4096,
                    exclusive_bytes: 4096,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/ext.txt".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 8192,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/f\u{fffd}".to_string(),
                    bytes: 4096,
                    exclusive_bytes: 4096,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/link.bin".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 0,
                    shared_bytes: 8192,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/pre.bin".to_string(),
                    bytes: 8192,
                    exclusive_bytes: 8192,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/root.txt".to_string(),
                    bytes: 4096,
                    exclusive_bytes: 4096,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_A,
                    path: "/root2.txt".to_string(),
                    bytes: 4096,
                    exclusive_bytes: 4096,
                    shared_bytes: 0,
                },
                FileDetailEntry {
                    root_id: ROOT_B,
                    path: "/snap.bin".to_string(),
                    bytes: 12_288,
                    exclusive_bytes: 4096,
                    shared_bytes: 8192,
                },
            ]
        );
        for entry in &result.files {
            assert_eq!(entry.bytes, entry.exclusive_bytes + entry.shared_bytes);
            assert!(entry.path.starts_with('/'));
        }

        let stats = &result.stats;
        assert_eq!(stats.roots_scanned, 2);
        assert_eq!(stats.inode_ref_items, 19);
        assert_eq!(stats.inode_refs, 18);
        assert_eq!(stats.ignored_inode_refs, 2);
        assert_eq!(stats.extent_data_items, 17);
        assert_eq!(stats.inline_skipped, 1);
        assert_eq!(stats.holes_skipped, 2);
        assert_eq!(stats.missing_extent_refs, 1);
        assert_eq!(stats.attributed_extent_refs, 12);
        // 10 inodes with bytes in ROOT_A (including the orphan, cycle, and
        // missing-parent inodes) plus 1 in ROOT_B.
        assert_eq!(stats.files_with_data, 11);
        assert_eq!(stats.file_entries, 10);
        assert_eq!(stats.orphan_inodes, 1);
        assert_eq!(stats.unresolvable_paths, 2);
        assert_eq!(stats.path_cycles, 1);
        assert_eq!(stats.path_depth_skipped, 0);
        assert_eq!(stats.duplicate_hardlink_paths, 0);
        assert!(stats.search.ioctls > 0);
        // Input root ids were deduplicated and scanned in sorted order.
        assert_eq!(stats.roots_scanned, 2);
    }

    #[test]
    fn duplicate_paths_are_collapsed_deterministically() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![
                inode_ref_item(257, 256, 2, b"same"),
                extent_item(257, 0, reg_extent(0x1000, 4096, 0, 4096)),
                inode_ref_item(258, 256, 3, b"same"),
                extent_item(258, 0, reg_extent(0x1000, 4096, 0, 4096)),
            ],
        );
        let extents = [Extent::new(0x1000, 4096, [ROOT_A])];
        let result =
            scan_file_details_with_io(-1, &io, &[ROOT_A], &extents, &small_config()).unwrap();
        assert_eq!(
            result.files,
            vec![FileDetailEntry {
                root_id: ROOT_A,
                path: "/same".to_string(),
                bytes: 4096,
                exclusive_bytes: 4096,
                shared_bytes: 0,
            }]
        );
        assert_eq!(result.stats.files_with_data, 2);
        assert_eq!(result.stats.file_entries, 1);
        assert_eq!(result.stats.duplicate_hardlink_paths, 1);
    }

    #[test]
    fn deep_path_chain_is_capped_without_panicking() {
        let mut items = Vec::new();
        // Chain inodes 257..=(257 + MAX_PATH_DEPTH): depth MAX_PATH_DEPTH + 1.
        let first = 257u64;
        let deepest = first + MAX_PATH_DEPTH as u64;
        items.push(inode_ref_item(first, SUBVOLUME_ROOT_INODE, 2, b"d"));
        for inode in (first + 1)..=deepest {
            items.push(inode_ref_item(inode, inode - 1, 2, b"d"));
        }
        items.push(extent_item(deepest, 0, reg_extent(0x1000, 4096, 0, 4096)));
        let mut io = FakeSearchIo::new();
        io.add_items(ROOT_A, items);
        let extents = [Extent::new(0x1000, 4096, [ROOT_A])];
        let result =
            scan_file_details_with_io(-1, &io, &[ROOT_A], &extents, &small_config()).unwrap();
        assert!(result.files.is_empty());
        assert_eq!(result.stats.unresolvable_paths, 1);
        assert!(result.stats.path_depth_skipped >= 1);
    }

    #[test]
    fn empty_root_set_and_invalid_root_ids_behave_cleanly() {
        let io = FakeSearchIo::new();
        let result = scan_file_details_with_io(-1, &io, &[], &[], &small_config()).unwrap();
        assert!(result.files.is_empty());
        assert_eq!(result.stats, DetailScanStats::default());
        assert!(io.requests.borrow().is_empty());

        for root_id in [0u64, 1, 5, 255, u64::MAX, LAST_FREE_OBJECTID + 1] {
            let error =
                scan_file_details_with_io(-1, &io, &[root_id], &[], &small_config()).unwrap_err();
            assert!(
                matches!(error, BtrfsError::InvalidArgument(_)),
                "root {root_id}: {error}"
            );
        }
        assert!(io.requests.borrow().is_empty());
    }

    #[test]
    fn malformed_inode_ref_and_extent_data_return_clean_errors() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            ROOT_A,
            vec![FakeItem::new(
                Key::new(257, INODE_REF_KEY, 256),
                vec![0u8; 5],
            )],
        );
        let error =
            scan_file_details_with_io(-1, &io, &[ROOT_A], &[], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("inode_ref"));
        assert!(error.to_string().contains("truncated"));

        let mut io = FakeSearchIo::new();
        io.add_items(ROOT_A, vec![extent_item(257, 0, vec![0u8; 10])]);
        let error =
            scan_file_details_with_io(-1, &io, &[ROOT_A], &[], &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("file_extent"));
    }

    #[test]
    fn inode_ref_and_extref_decoders_handle_packed_records_and_bounds() {
        let mut packed = inode_ref_record(2, b"one");
        packed.extend_from_slice(&inode_ref_record(3, b"two"));
        let decoded = decode_inode_ref_records(257, &packed).unwrap();
        assert_eq!(
            decoded,
            vec![
                InodeRefRecord {
                    parent: 257,
                    name: "one".to_string()
                },
                InodeRefRecord {
                    parent: 257,
                    name: "two".to_string()
                },
            ]
        );
        for len in 0..INODE_REF_HEADER_LEN {
            let err = decode_inode_ref_records(257, &packed[..len]).unwrap_err();
            assert!(err.to_string().contains("truncated"));
        }
        let mut cut_packed = packed.clone();
        cut_packed.pop();
        assert!(decode_inode_ref_records(257, &cut_packed).is_err());
        let non_utf8 = inode_ref_record(0, &[0xff, b'a']);
        let decoded = decode_inode_ref_records(1, &non_utf8).unwrap();
        assert_eq!(decoded[0].name, "\u{fffd}a");

        let mut packed_ext = extref_record(42, 1, b"a");
        packed_ext.extend_from_slice(&extref_record(43, 2, b"b"));
        let decoded = decode_inode_extref_records(&packed_ext).unwrap();
        assert_eq!(
            decoded,
            vec![
                InodeRefRecord {
                    parent: 42,
                    name: "a".to_string()
                },
                InodeRefRecord {
                    parent: 43,
                    name: "b".to_string()
                },
            ]
        );
        for len in 0..INODE_EXTREF_HEADER_LEN {
            let err = decode_inode_extref_records(&packed_ext[..len]).unwrap_err();
            assert_eq!(err.item, "inode_extref");
            assert!(err.to_string().contains("truncated"));
        }
        let mut cut_ext = packed_ext;
        cut_ext.pop();
        assert!(decode_inode_extref_records(&cut_ext).is_err());
    }

    #[test]
    fn file_extent_regular_fixture_payload_size_matches_decoder_constant() {
        // Guard against test helper drift.
        let payload = reg_extent(0x1000, 4096, 0, 4096);
        assert_eq!(payload.len(), FILE_EXTENT_REGULAR_LEN);
        assert!(decode_file_extent(&payload).is_ok());
        let err = decode_file_extent(&payload[..5]).unwrap_err();
        assert!(matches!(err, DecodeError { .. }));
    }
}
