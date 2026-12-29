//! Read-only Btrfs metadata-extent scanning and owner attribution.
//!
//! A single streaming pass over the extent tree (`tree_id = 2`) collects every
//! metadata tree block:
//!
//! - Skinny `METADATA_ITEM` (type 169): key offset is the tree level, the
//!   allocated length is the filesystem `nodesize` supplied by the caller, and
//!   inline references start immediately after the 24-byte extent-item header.
//! - Non-skinny `EXTENT_ITEM` (type 168) with the `TREE_BLOCK` flag: key offset
//!   is the allocated length, and a packed `btrfs_tree_block_info` (17-byte
//!   disk key + 1-byte level = 18 bytes) follows the header before the inline
//!   references. Data-only `EXTENT_ITEM`s are ignored.
//!
//! Owner attribution follows the on-disk reference model verified against
//! `btrfs inspect-internal dump-tree` on a real image with shared snapshots:
//!
//! - `TREE_BLOCK_REF` (176) carries a direct owner root id.
//! - `SHARED_BLOCK_REF` (182) carries the bytenr of the parent tree block;
//!   blocks that have lost their original owner (for example a shared block
//!   that is now only reachable from a snapshot) are marked `FULL_BACKREF` and
//!   reference their children with `SHARED_BLOCK_REF` chains.
//! - The full owner set of a block is the transitive closure of its direct
//!   roots plus the owner sets of all shared parent blocks. A block can carry
//!   both direct roots and shared parents at the same time.
//!
//! Scanning is bounded by a single extent-tree walk and a worklist fixpoint
//! over the metadata-block graph (tree cycles terminate because owner sets only
//! grow monotonically). Memory is linear in the number of metadata extents in
//! the filesystem: per block a bytenr, allocated length, sorted direct root
//! list and sorted shared-parent list, plus the propagated owner list and
//! child adjacency list while resolving. On the order of hundreds of thousands
//! of metadata extents this is tens of MiB, well below the streaming data scan
//! cost on real filesystems.
//!
//! Only extents whose complete owner set is non-empty and contained in the
//! scanned `root_ids` are attributed. Extents with any owner root outside the
//! scanned set (internal roots 1..5, other subvolumes, data-reloc roots, ...)
//! are excluded and counted as out-of-scope so freed metadata bytes never
//! over-promise. Blocks with no resolved owner are counted as unowned, and
//! blocks with a known in-scope owner whose shared-parent chain is incomplete
//! are counted as unresolved; neither is guessed.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::os::fd::RawFd;

use super::decode::{
    EXTENT_ITEM_HEADER_LEN, InlineRef, decode_extent_item_header, decode_inline_refs,
};
use super::ioctl::{
    BtrfsError, EXTENT_ITEM_KEY, EXTENT_TREE, FIRST_FREE_OBJECTID, LAST_FREE_OBJECTID,
    METADATA_ITEM_KEY,
};
use super::tree_search::{
    Key, SYSTEM_SEARCH_IO, SearchIo, SearchStats, TreeSearch, TreeSearchConfig,
};
use crate::model::{Extent, Group};

/// Size of the packed `btrfs_tree_block_info` embedded in a non-skinny
/// tree-block `EXTENT_ITEM` (17-byte `btrfs_disk_key` + 1-byte level).
const TREE_BLOCK_INFO_LEN: usize = 18;

/// Statistics collected during a metadata-extent scan.
///
/// The mutually exclusive classification buckets are
/// `extents_attributed`, `out_of_scope_extents`, `unowned_extents`, and
/// `unresolved_extents`; together with duplicates (rejected) they cover every
/// metadata extent item seen in the extent tree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetadataScanStats {
    /// Metadata tree-block items accepted from the extent tree (skinny
    /// `METADATA_ITEM` plus non-skinny `EXTENT_ITEM` with `TREE_BLOCK`).
    pub metadata_items_seen: u64,
    /// Skinny `METADATA_ITEM` (type 169) items seen.
    pub skinny_items_seen: u64,
    /// Non-skinny `EXTENT_ITEM` (type 168) tree-block items seen.
    pub non_skinny_items_seen: u64,
    /// Data-only (or non-tree-block) `EXTENT_ITEM` items ignored.
    pub extent_items_data_ignored: u64,
    /// Unique metadata extents retained in the attribution graph.
    pub extents_total: u64,
    /// Metadata extents fully attributed to a non-empty subset of the scanned
    /// owner roots.
    pub extents_attributed: u64,
    /// Metadata extents with at least one owner outside the scanned roots
    /// (excluded, never counted as freed by scanned roots).
    pub out_of_scope_extents: u64,
    /// Metadata extents with no resolved owner at all (no reference or only a
    /// missing shared parent), excluded rather than guessed.
    pub unowned_extents: u64,
    /// Metadata extents with known in-scope owners but an incomplete shared
    /// parent chain (missing ancestor block), excluded rather than guessed.
    pub unresolved_extents: u64,
    /// Metadata extents whose owner propagation saw a missing shared parent
    /// anywhere in the chain (diagnostic; overlaps the buckets above).
    pub incomplete_extents: u64,
    /// Total inline references decoded from metadata items.
    pub inline_refs: u64,
    /// Direct `TREE_BLOCK_REF` inline references decoded.
    pub tree_block_refs: u64,
    /// `SHARED_BLOCK_REF` inline references decoded.
    pub shared_block_refs: u64,
    /// Data references (`EXTENT_DATA_REF`/`SHARED_DATA_REF`) encountered on
    /// metadata items and ignored.
    pub data_refs_ignored: u64,
    /// Distinct `SHARED_BLOCK_REF` parent links whose parent block had no
    /// metadata item in the extent tree.
    pub missing_parent_refs: u64,
    /// Saturating sum of allocated bytes of all metadata extents seen.
    pub allocated_bytes_total: u64,
    /// Saturating sum of allocated bytes attributed to scanned roots.
    pub allocated_bytes_attributed: u64,
    /// Saturating sum of allocated bytes excluded as out-of-scope.
    pub allocated_bytes_out_of_scope: u64,
    /// Saturating sum of allocated bytes with no resolved owner.
    pub allocated_bytes_unowned: u64,
    /// Saturating sum of allocated bytes with known owners but an incomplete
    /// shared-parent chain.
    pub allocated_bytes_unresolved: u64,
    /// Ioctl/item counters for the extent-tree tree search.
    pub search: SearchStats,
}

/// One parsed metadata tree-block extent and its raw reference edges.
#[derive(Debug, Clone)]
struct MetadataBlock {
    bytenr: u64,
    allocated_bytes: u64,
    direct_roots: Vec<u64>,
    shared_parents: Vec<u64>,
}

/// Result of scanning metadata extents for a set of owner root ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataScan {
    /// Attributed metadata extents sorted deterministically by bytenr.
    pub extents: Vec<Extent>,
    /// Groups of attributed extents sharing an identical owner set, sorted by
    /// owner list.
    pub groups: Vec<Group>,
    /// Sum of allocated bytes of all attributed metadata extents.
    pub accounted_bytes: u64,
    /// Scan counters and diagnostics.
    pub stats: MetadataScanStats,
}

impl MetadataScan {
    /// Sum of allocated bytes of all attributed metadata extents.
    pub fn accounted_metadata_bytes(&self) -> u64 {
        self.accounted_bytes
    }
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

/// Merge sorted, deduplicated `src` into sorted, deduplicated `dst`.
///
/// Returns `true` when `dst` gained at least one owner.
fn merge_sorted_owners(dst: &mut Vec<u64>, src: &[u64]) -> bool {
    if src.is_empty() {
        return false;
    }
    if dst.is_empty() {
        dst.extend_from_slice(src);
        return true;
    }
    // Fast path: most propagation steps add nothing.
    if src.iter().all(|value| dst.binary_search(value).is_ok()) {
        return false;
    }
    let mut merged = Vec::with_capacity(dst.len() + src.len());
    let (mut left, mut right) = (0usize, 0usize);
    while left < dst.len() && right < src.len() {
        match dst[left].cmp(&src[right]) {
            std::cmp::Ordering::Less => {
                merged.push(dst[left]);
                left += 1;
            }
            std::cmp::Ordering::Greater => {
                merged.push(src[right]);
                right += 1;
            }
            std::cmp::Ordering::Equal => {
                merged.push(dst[left]);
                left += 1;
                right += 1;
            }
        }
    }
    merged.extend_from_slice(&dst[left..]);
    merged.extend_from_slice(&src[right..]);
    *dst = merged;
    true
}

fn collect_metadata_blocks(
    fd: RawFd,
    io: &dyn SearchIo,
    nodesize: u32,
    config: &TreeSearchConfig,
    stats: &mut MetadataScanStats,
) -> Result<Vec<MetadataBlock>, BtrfsError> {
    let mut extent_config = *config;
    // Metadata extents can be either skinny (169) or non-skinny (168); the
    // search key type range is contiguous, so filter both client-side.
    extent_config.only_type = None;
    let extent_min = Key::new(0, 0, 0);
    let extent_max = Key::new(u64::MAX, 255, u64::MAX);
    let mut search =
        TreeSearch::with_io(fd, io, EXTENT_TREE, extent_min, extent_max, extent_config)?;

    let mut blocks: Vec<MetadataBlock> = Vec::new();
    // Reused when splicing a non-skinny item's header back onto its inline
    // references after skipping `btrfs_tree_block_info`.
    let mut scratch: Vec<u8> = Vec::new();

    search.for_each(|item| {
        let (allocated_bytes, refs) = match item.key.type_ {
            METADATA_ITEM_KEY => {
                stats.metadata_items_seen += 1;
                stats.skinny_items_seen += 1;
                let header = decode_extent_item_header(item.data)?;
                if !header.is_tree_block() {
                    return Err(BtrfsError::Malformed(format!(
                        "METADATA_ITEM for bytenr {} is missing the TREE_BLOCK flag",
                        item.key.objectid
                    )));
                }
                let refs = decode_inline_refs(item.data)?;
                (u64::from(nodesize), refs)
            }
            EXTENT_ITEM_KEY => {
                let header = decode_extent_item_header(item.data)?;
                if !header.is_tree_block() {
                    stats.extent_items_data_ignored += 1;
                    return Ok(());
                }
                stats.metadata_items_seen += 1;
                stats.non_skinny_items_seen += 1;
                if item.key.offset == 0 {
                    return Err(BtrfsError::Malformed(format!(
                        "EXTENT_ITEM for bytenr {} has zero length",
                        item.key.objectid
                    )));
                }
                let inline_start = EXTENT_ITEM_HEADER_LEN + TREE_BLOCK_INFO_LEN;
                if item.data.len() < inline_start {
                    return Err(BtrfsError::Malformed(format!(
                        "extent_item for bytenr {}: truncated tree_block_info: need at least {} bytes, have {}",
                        item.key.objectid,
                        inline_start,
                        item.data.len()
                    )));
                }
                scratch.clear();
                scratch.reserve(item.data.len() - TREE_BLOCK_INFO_LEN);
                scratch.extend_from_slice(&item.data[..EXTENT_ITEM_HEADER_LEN]);
                scratch.extend_from_slice(&item.data[inline_start..]);
                let refs = decode_inline_refs(&scratch)?;
                (item.key.offset, refs)
            }
            _ => return Ok(()),
        };

        stats.inline_refs += refs.len() as u64;
        let mut direct_roots = Vec::new();
        let mut shared_parents = Vec::new();
        for reference in refs {
            match reference {
                InlineRef::TreeBlockRef { root } => {
                    stats.tree_block_refs += 1;
                    direct_roots.push(root);
                }
                InlineRef::SharedBlockRef { parent } => {
                    stats.shared_block_refs += 1;
                    shared_parents.push(parent);
                }
                InlineRef::ExtentDataRef { .. } | InlineRef::SharedDataRef { .. } => {
                    stats.data_refs_ignored += 1;
                }
            }
        }
        direct_roots.sort_unstable();
        direct_roots.dedup();
        shared_parents.sort_unstable();
        shared_parents.dedup();
        blocks.push(MetadataBlock {
            bytenr: item.key.objectid,
            allocated_bytes,
            direct_roots,
            shared_parents,
        });
        Ok(())
    })?;
    stats.search.merge(search.stats());
    Ok(blocks)
}

/// Scan metadata extents for `root_ids` using the real ioctl backend.
///
/// `nodesize` is the filesystem node size from `BTRFS_IOC_FS_INFO` (16 KiB on
/// typical filesystems); it is the allocated length of every skinny
/// `METADATA_ITEM`. An empty `root_ids` returns an empty scan without issuing
/// any extent-tree search.
pub fn scan_metadata_extents(
    fd: RawFd,
    root_ids: &[u64],
    nodesize: u32,
    config: &TreeSearchConfig,
) -> Result<MetadataScan, BtrfsError> {
    scan_metadata_extents_with_io(fd, &SYSTEM_SEARCH_IO, root_ids, nodesize, config)
}

/// Scan metadata extents for `root_ids` using an injected search backend.
pub fn scan_metadata_extents_with_io(
    fd: RawFd,
    io: &dyn SearchIo,
    root_ids: &[u64],
    nodesize: u32,
    config: &TreeSearchConfig,
) -> Result<MetadataScan, BtrfsError> {
    let root_ids = normalize_root_ids(root_ids)?;
    if nodesize == 0 {
        return Err(BtrfsError::InvalidArgument(
            "nodesize must be greater than zero".to_string(),
        ));
    }
    if root_ids.is_empty() {
        return Ok(MetadataScan {
            extents: Vec::new(),
            groups: Vec::new(),
            accounted_bytes: 0,
            stats: MetadataScanStats::default(),
        });
    }

    let mut stats = MetadataScanStats::default();
    let mut blocks = collect_metadata_blocks(fd, io, nodesize, config, &mut stats)?;
    blocks.sort_by_key(|block| block.bytenr);
    for pair in blocks.windows(2) {
        if pair[0].bytenr == pair[1].bytenr {
            return Err(BtrfsError::Malformed(format!(
                "duplicate metadata extent item for bytenr {}",
                pair[0].bytenr
            )));
        }
    }
    stats.extents_total = blocks.len() as u64;

    let mut index: HashMap<u64, usize> = HashMap::with_capacity(blocks.len());
    for (position, block) in blocks.iter().enumerate() {
        index.insert(block.bytenr, position);
    }

    let count = blocks.len();
    // Directed edges parent -> children for shared-block references.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut incomplete = vec![false; count];
    let mut owners: Vec<Vec<u64>> = Vec::with_capacity(count);
    for (position, block) in blocks.iter().enumerate() {
        owners.push(block.direct_roots.clone());
        for &parent in &block.shared_parents {
            match index.get(&parent) {
                Some(&parent_position) => children[parent_position].push(position),
                None => {
                    incomplete[position] = true;
                    stats.missing_parent_refs += 1;
                }
            }
        }
    }

    // Worklist fixpoint: propagate owner sets and incompleteness from every
    // parent block to its shared children. Owner sets only grow (finite root
    // ids), so cycles terminate with a deterministic union.
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut queued = vec![false; count];
    for position in 0..count {
        if !owners[position].is_empty() || incomplete[position] {
            queue.push_back(position);
            queued[position] = true;
        }
    }
    while let Some(position) = queue.pop_front() {
        queued[position] = false;
        if children[position].is_empty() {
            continue;
        }
        // Clone the parent's owner set so a self-referencing (corrupt) edge can
        // safely merge into its own slot without losing the source values.
        let parent_owners = owners[position].clone();
        let parent_incomplete = incomplete[position];
        for &child in &children[position] {
            let mut changed = false;
            if !parent_owners.is_empty() {
                changed |= merge_sorted_owners(&mut owners[child], &parent_owners);
            }
            if parent_incomplete && !incomplete[child] {
                incomplete[child] = true;
                changed = true;
            }
            if changed && !queued[child] {
                queued[child] = true;
                queue.push_back(child);
            }
        }
    }

    let mut extents: Vec<Extent> = Vec::new();
    let mut group_bytes: BTreeMap<Vec<u64>, u64> = BTreeMap::new();
    for (position, block) in blocks.iter().enumerate() {
        let allocated = block.allocated_bytes;
        stats.allocated_bytes_total = stats.allocated_bytes_total.saturating_add(allocated);
        let block_owners = &owners[position];
        if incomplete[position] {
            stats.incomplete_extents += 1;
        }
        let has_out_of_scope = block_owners
            .iter()
            .any(|owner| root_ids.binary_search(owner).is_err());
        if has_out_of_scope {
            stats.out_of_scope_extents += 1;
            stats.allocated_bytes_out_of_scope =
                stats.allocated_bytes_out_of_scope.saturating_add(allocated);
        } else if block_owners.is_empty() {
            stats.unowned_extents += 1;
            stats.allocated_bytes_unowned = stats.allocated_bytes_unowned.saturating_add(allocated);
        } else if incomplete[position] {
            stats.unresolved_extents += 1;
            stats.allocated_bytes_unresolved =
                stats.allocated_bytes_unresolved.saturating_add(allocated);
        } else {
            stats.extents_attributed += 1;
            stats.allocated_bytes_attributed =
                stats.allocated_bytes_attributed.saturating_add(allocated);
            extents.push(Extent {
                bytenr: block.bytenr,
                allocated_bytes: allocated,
                owners: block_owners.clone(),
            });
            let total = group_bytes.entry(block_owners.clone()).or_insert(0);
            *total = total.saturating_add(allocated);
        }
    }

    let groups: Vec<Group> = group_bytes
        .into_iter()
        .map(|(owners, bytes)| Group { owners, bytes })
        .collect();
    let accounted_bytes = groups
        .iter()
        .fold(0u64, |total, group| total.saturating_add(group.bytes));

    Ok(MetadataScan {
        extents,
        groups,
        accounted_bytes,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btrfs::ioctl::{
        BLOCK_GROUP_ITEM_KEY, EXTENT_DATA_REF_KEY, EXTENT_FLAG_DATA, EXTENT_FLAG_TREE_BLOCK,
        SHARED_BLOCK_REF_KEY, SHARED_DATA_REF_KEY, TREE_BLOCK_REF_KEY,
    };
    use crate::btrfs::test_support::{FakeItem, FakeSearchIo};

    const ROOT_A: u64 = 256;
    const ROOT_B: u64 = 259;
    const ROOT_C: u64 = 260;
    const NODESIZE: u32 = 16 * 1024;

    fn extent_header_payload(refs: u64, generation: u64, flags: u64) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&refs.to_le_bytes());
        data.extend_from_slice(&generation.to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        data
    }

    fn tree_block_ref(root: u64) -> Vec<u8> {
        let mut data = vec![TREE_BLOCK_REF_KEY as u8];
        data.extend_from_slice(&root.to_le_bytes());
        data
    }

    fn shared_block_ref(parent: u64) -> Vec<u8> {
        let mut data = vec![SHARED_BLOCK_REF_KEY as u8];
        data.extend_from_slice(&parent.to_le_bytes());
        data
    }

    fn data_ref() -> Vec<u8> {
        let mut data = vec![EXTENT_DATA_REF_KEY as u8];
        data.extend_from_slice(&ROOT_A.to_le_bytes());
        data.extend_from_slice(&300u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data
    }

    fn shared_data_ref() -> Vec<u8> {
        let mut data = vec![SHARED_DATA_REF_KEY as u8];
        data.extend_from_slice(&0x9000u64.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data
    }

    fn metadata_payload(flags: u64, refs: &[Vec<u8>]) -> Vec<u8> {
        let mut data = extent_header_payload(refs.len() as u64, 1, flags);
        for reference in refs {
            data.extend_from_slice(reference);
        }
        data
    }

    fn non_skinny_payload(flags: u64, refs: &[Vec<u8>]) -> Vec<u8> {
        let mut data = extent_header_payload(refs.len() as u64, 1, flags);
        // Packed btrfs_tree_block_info: disk key (17 bytes) + level (1 byte).
        data.extend_from_slice(&[0u8; TREE_BLOCK_INFO_LEN]);
        for reference in refs {
            data.extend_from_slice(reference);
        }
        data
    }

    fn skinny_item(bytenr: u64, level: u64, refs: &[Vec<u8>]) -> FakeItem {
        FakeItem::new(
            Key::new(bytenr, METADATA_ITEM_KEY, level),
            metadata_payload(EXTENT_FLAG_TREE_BLOCK, refs),
        )
    }

    fn non_skinny_item(bytenr: u64, length: u64, refs: &[Vec<u8>]) -> FakeItem {
        FakeItem::new(
            Key::new(bytenr, EXTENT_ITEM_KEY, length),
            non_skinny_payload(EXTENT_FLAG_TREE_BLOCK, refs),
        )
    }

    fn data_item(bytenr: u64, length: u64) -> FakeItem {
        FakeItem::new(
            Key::new(bytenr, EXTENT_ITEM_KEY, length),
            extent_header_payload(1, 1, EXTENT_FLAG_DATA),
        )
    }

    fn small_config() -> TreeSearchConfig {
        TreeSearchConfig {
            buffer_size: 4096,
            nr_items: 4,
            ..TreeSearchConfig::default()
        }
    }

    #[test]
    fn attributes_skinny_and_non_skinny_tree_blocks_and_ignores_data() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(0x1000, 0, &[tree_block_ref(ROOT_A)]),
                non_skinny_item(
                    0x2000,
                    8192,
                    &[tree_block_ref(ROOT_B), tree_block_ref(ROOT_A)],
                ),
                data_item(0x3000, 4096),
                FakeItem::new(Key::new(0, BLOCK_GROUP_ITEM_KEY, 0), vec![0u8; 24]),
            ],
        );
        let scan = scan_metadata_extents_with_io(
            -1,
            &io,
            &[ROOT_B, ROOT_A, ROOT_A],
            NODESIZE,
            &small_config(),
        )
        .unwrap();

        assert_eq!(scan.stats.metadata_items_seen, 2);
        assert_eq!(scan.stats.skinny_items_seen, 1);
        assert_eq!(scan.stats.non_skinny_items_seen, 1);
        assert_eq!(scan.stats.extent_items_data_ignored, 1);
        assert_eq!(scan.stats.extents_total, 2);
        assert_eq!(scan.stats.extents_attributed, 2);
        assert_eq!(scan.stats.inline_refs, 3);
        assert_eq!(scan.stats.tree_block_refs, 3);
        assert_eq!(scan.stats.shared_block_refs, 0);
        assert!(scan.stats.search.ioctls > 0);
        assert_eq!(
            scan.extents,
            vec![
                Extent::new(0x1000, u64::from(NODESIZE), [ROOT_A]),
                // Non-skinny allocated length comes from the key offset, not nodesize.
                Extent::new(0x2000, 8192, [ROOT_A, ROOT_B]),
            ]
        );
        assert_eq!(
            scan.groups,
            vec![
                Group {
                    owners: vec![ROOT_A],
                    bytes: u64::from(NODESIZE),
                },
                Group {
                    owners: vec![ROOT_A, ROOT_B],
                    bytes: 8192,
                },
            ]
        );
        assert_eq!(scan.accounted_bytes, u64::from(NODESIZE) + 8192);
        assert_eq!(
            scan.stats.allocated_bytes_attributed,
            u64::from(NODESIZE) + 8192
        );
        assert_eq!(scan.stats.out_of_scope_extents, 0);
        assert_eq!(scan.stats.unowned_extents, 0);
        assert_eq!(scan.stats.unresolved_extents, 0);
    }

    #[test]
    fn propagates_shared_parent_chains_and_combines_direct_and_shared_refs() {
        // Tree shape:
        //   root 0x1000 -> direct ROOT_A, shared parent 0x2000
        //   0x2000 -> direct ROOT_B
        //   0x3000 -> shared parent 0x1000 (multi-level -> A+B)
        //   0x4000 -> shared parent 0x3000 -> ... (-> A+B)
        //   0x5000 -> direct ROOT_A + shared parent 0x2000 (-> A+B)
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(
                    0x1000,
                    1,
                    &[tree_block_ref(ROOT_A), shared_block_ref(0x2000)],
                ),
                skinny_item(0x2000, 2, &[tree_block_ref(ROOT_B)]),
                skinny_item(0x3000, 0, &[shared_block_ref(0x1000)]),
                skinny_item(0x4000, 0, &[shared_block_ref(0x3000)]),
                skinny_item(
                    0x5000,
                    0,
                    &[tree_block_ref(ROOT_A), shared_block_ref(0x2000)],
                ),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_B, ROOT_A], NODESIZE, &small_config())
                .unwrap();

        assert_eq!(
            scan.extents,
            vec![
                Extent::new(0x1000, u64::from(NODESIZE), [ROOT_A, ROOT_B]),
                Extent::new(0x2000, u64::from(NODESIZE), [ROOT_B]),
                Extent::new(0x3000, u64::from(NODESIZE), [ROOT_A, ROOT_B]),
                Extent::new(0x4000, u64::from(NODESIZE), [ROOT_A, ROOT_B]),
                Extent::new(0x5000, u64::from(NODESIZE), [ROOT_A, ROOT_B]),
            ]
        );
        assert_eq!(
            scan.groups,
            vec![
                Group {
                    owners: vec![ROOT_A, ROOT_B],
                    bytes: 4 * u64::from(NODESIZE),
                },
                Group {
                    owners: vec![ROOT_B],
                    bytes: u64::from(NODESIZE),
                },
            ]
        );
        assert_eq!(scan.stats.shared_block_refs, 4);
        assert_eq!(scan.stats.tree_block_refs, 3);
        assert_eq!(scan.stats.extents_attributed, 5);
        assert_eq!(scan.stats.out_of_scope_extents, 0);
        assert_eq!(scan.stats.unowned_extents, 0);
    }

    #[test]
    fn shared_parent_owned_by_out_of_scope_root_excludes_descendants() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                // In-scope leaf shares a parent owned by another subvolume (ROOT_C).
                skinny_item(0x1000, 0, &[shared_block_ref(0x2000)]),
                skinny_item(0x2000, 1, &[tree_block_ref(ROOT_C)]),
                // Direct in-scope + out-of-scope root on the same block.
                skinny_item(0x3000, 0, &[tree_block_ref(ROOT_A), tree_block_ref(5)]),
                // Internal root-tree block (root 1) is out of scope.
                skinny_item(0x4000, 0, &[tree_block_ref(1)]),
                // Purely in-scope block still attributes.
                skinny_item(0x5000, 0, &[tree_block_ref(ROOT_A)]),
                // Non-skinny shared parent owned out-of-scope.
                non_skinny_item(0x6000, 4096, &[shared_block_ref(0x2000)]),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config()).unwrap();

        assert_eq!(
            scan.extents,
            vec![Extent::new(0x5000, u64::from(NODESIZE), [ROOT_A])]
        );
        assert_eq!(scan.stats.extents_total, 6);
        assert_eq!(scan.stats.extents_attributed, 1);
        assert_eq!(scan.stats.out_of_scope_extents, 5);
        assert_eq!(scan.stats.unowned_extents, 0);
        assert_eq!(
            scan.stats.allocated_bytes_out_of_scope,
            4 * u64::from(NODESIZE) + 4096
        );
        assert_eq!(scan.accounted_bytes, u64::from(NODESIZE));
    }

    #[test]
    fn missing_parents_and_unowned_extents_are_not_guessed() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                // Parent missing; no owners resolved at all -> unowned.
                skinny_item(0x1000, 0, &[shared_block_ref(0xdead)]),
                // Parent exists but has no owner -> unowned.
                skinny_item(0x2000, 0, &[]),
                skinny_item(0x3000, 0, &[shared_block_ref(0x2000)]),
                // Known in-scope direct owner but shared parent missing -> unresolved.
                skinny_item(
                    0x4000,
                    1,
                    &[tree_block_ref(ROOT_A), shared_block_ref(0xbeef)],
                ),
                // Child of an incomplete parent, with direct in-scope owner -> unresolved.
                skinny_item(
                    0x5000,
                    0,
                    &[shared_block_ref(0x4000), tree_block_ref(ROOT_A)],
                ),
                // Proper in-scope block.
                skinny_item(0x6000, 0, &[tree_block_ref(ROOT_A)]),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config()).unwrap();

        assert_eq!(
            scan.extents,
            vec![Extent::new(0x6000, u64::from(NODESIZE), [ROOT_A])]
        );
        assert_eq!(scan.stats.extents_total, 6);
        assert_eq!(scan.stats.extents_attributed, 1);
        assert_eq!(scan.stats.unowned_extents, 3);
        assert_eq!(scan.stats.unresolved_extents, 2);
        assert_eq!(scan.stats.out_of_scope_extents, 0);
        assert_eq!(scan.stats.missing_parent_refs, 2);
        assert_eq!(scan.stats.incomplete_extents, 3);
        assert_eq!(scan.stats.allocated_bytes_unowned, 3 * u64::from(NODESIZE));
        assert_eq!(
            scan.stats.allocated_bytes_unresolved,
            2 * u64::from(NODESIZE)
        );
    }

    #[test]
    fn cycles_terminate_with_deterministic_owner_closure() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(
                    0x1000,
                    1,
                    &[tree_block_ref(ROOT_A), shared_block_ref(0x2000)],
                ),
                skinny_item(0x2000, 1, &[shared_block_ref(0x1000)]),
                // Pure cycle with no direct root remains unowned and terminates.
                skinny_item(0x3000, 1, &[shared_block_ref(0x4000)]),
                skinny_item(0x4000, 1, &[shared_block_ref(0x3000)]),
                // Self-referencing block with a direct root terminates cleanly.
                skinny_item(
                    0x5000,
                    0,
                    &[tree_block_ref(ROOT_A), shared_block_ref(0x5000)],
                ),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config()).unwrap();
        assert_eq!(
            scan.extents,
            vec![
                Extent::new(0x1000, u64::from(NODESIZE), [ROOT_A]),
                Extent::new(0x2000, u64::from(NODESIZE), [ROOT_A]),
                Extent::new(0x5000, u64::from(NODESIZE), [ROOT_A]),
            ]
        );
        assert_eq!(scan.stats.unowned_extents, 2);
        assert_eq!(scan.stats.unresolved_extents, 0);
        assert_eq!(scan.stats.incomplete_extents, 0);
    }

    #[test]
    fn data_refs_on_metadata_items_are_ignored_and_counted() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![skinny_item(
                0x1000,
                0,
                &[tree_block_ref(ROOT_A), data_ref(), shared_data_ref()],
            )],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config()).unwrap();
        assert_eq!(
            scan.extents,
            vec![Extent::new(0x1000, u64::from(NODESIZE), [ROOT_A])]
        );
        assert_eq!(scan.stats.inline_refs, 3);
        assert_eq!(scan.stats.tree_block_refs, 1);
        assert_eq!(scan.stats.data_refs_ignored, 2);
    }

    #[test]
    fn empty_roots_short_circuit_and_invalid_roots_and_nodesize_are_rejected() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![skinny_item(0x1000, 0, &[tree_block_ref(ROOT_A)])],
        );
        let empty = scan_metadata_extents_with_io(-1, &io, &[], NODESIZE, &small_config()).unwrap();
        assert!(empty.extents.is_empty());
        assert!(empty.groups.is_empty());
        assert_eq!(empty.accounted_bytes, 0);
        assert_eq!(empty.stats, MetadataScanStats::default());
        assert!(io.requests.borrow().is_empty());

        for root_id in [0u64, 1, 5, 255, u64::MAX, LAST_FREE_OBJECTID + 1] {
            let error = scan_metadata_extents_with_io(
                -1,
                &io,
                &[ROOT_A, root_id],
                NODESIZE,
                &small_config(),
            )
            .unwrap_err();
            assert!(matches!(error, BtrfsError::InvalidArgument(_)));
        }
        assert!(io.requests.borrow().is_empty());

        let error =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], 0, &small_config()).unwrap_err();
        assert!(matches!(error, BtrfsError::InvalidArgument(_)));
    }

    #[test]
    fn nodesize_controls_skinny_allocated_sizes() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(0x1000, 0, &[tree_block_ref(ROOT_A)]),
                skinny_item(0x2000, 1, &[tree_block_ref(ROOT_A)]),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], 4096, &small_config()).unwrap();
        assert_eq!(scan.extents[0].allocated_bytes, 4096);
        assert_eq!(scan.extents[1].allocated_bytes, 4096);
        assert_eq!(scan.accounted_bytes, 8192);
        assert_eq!(scan.groups[0].bytes, 8192);
    }

    #[test]
    fn caller_only_type_filter_does_not_hide_non_skinny_metadata() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(0x1000, 0, &[tree_block_ref(ROOT_A)]),
                non_skinny_item(0x2000, 4096, &[tree_block_ref(ROOT_A)]),
            ],
        );
        let config = TreeSearchConfig {
            only_type: Some(METADATA_ITEM_KEY),
            ..small_config()
        };
        let scan = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &config).unwrap();
        assert_eq!(scan.extents.len(), 2);
        assert_eq!(scan.stats.skinny_items_seen, 1);
        assert_eq!(scan.stats.non_skinny_items_seen, 1);
    }

    #[test]
    fn malformed_and_truncated_metadata_items_return_clean_errors() {
        // Truncated skinny header/inline ref.
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, METADATA_ITEM_KEY, 0),
                vec![0u8; 10],
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));

        // Truncated TREE_BLOCK_REF payload.
        let mut truncated_ref = vec![TREE_BLOCK_REF_KEY as u8];
        truncated_ref.extend_from_slice(&ROOT_A.to_le_bytes()[..3]);
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, METADATA_ITEM_KEY, 0),
                metadata_payload(EXTENT_FLAG_TREE_BLOCK, &[truncated_ref]),
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("truncated"));

        // Unknown inline ref type.
        let mut unknown = vec![200u8];
        unknown.extend_from_slice(&[0u8; 8]);
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, METADATA_ITEM_KEY, 0),
                metadata_payload(EXTENT_FLAG_TREE_BLOCK, &[unknown]),
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("unknown inline ref type"));

        // METADATA_ITEM lacking TREE_BLOCK flag.
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, METADATA_ITEM_KEY, 0),
                metadata_payload(EXTENT_FLAG_DATA, &[tree_block_ref(ROOT_A)]),
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("TREE_BLOCK"));

        // Non-skinny item truncated in tree_block_info.
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, EXTENT_ITEM_KEY, 4096),
                extent_header_payload(1, 1, EXTENT_FLAG_TREE_BLOCK),
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("tree_block_info"));

        // Non-skinny tree block with zero allocated length.
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![FakeItem::new(
                Key::new(0x1000, EXTENT_ITEM_KEY, 0),
                non_skinny_payload(EXTENT_FLAG_TREE_BLOCK, &[tree_block_ref(ROOT_A)]),
            )],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("zero length"));

        // Duplicate metadata extent item for the same bytenr.
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                skinny_item(0x1000, 0, &[tree_block_ref(ROOT_A)]),
                non_skinny_item(0x1000, 4096, &[tree_block_ref(ROOT_A)]),
            ],
        );
        let error = scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config())
            .unwrap_err();
        assert!(matches!(error, BtrfsError::Malformed(_)));
        assert!(error.to_string().contains("duplicate"));
    }

    #[test]
    fn groups_match_group_extents_and_stream_many_items() {
        let mut io = FakeSearchIo::new();
        let mut items = Vec::new();
        for index in 0..40u64 {
            let bytenr = 0x10000 + index * u64::from(NODESIZE);
            let refs = match index % 3 {
                0 => vec![tree_block_ref(ROOT_A)],
                1 => vec![tree_block_ref(ROOT_A), tree_block_ref(ROOT_B)],
                _ => vec![shared_block_ref(0x10000)],
            };
            items.push(skinny_item(bytenr, 0, &refs));
        }
        io.add_items(EXTENT_TREE, items);
        let cfg = TreeSearchConfig {
            buffer_size: 512,
            nr_items: 3,
            ..TreeSearchConfig::default()
        };
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_B, ROOT_A], NODESIZE, &cfg).unwrap();
        assert_eq!(scan.extents.len(), 40);
        assert_eq!(
            scan.groups,
            crate::model::group_extents(scan.extents.iter().cloned()).unwrap()
        );
        assert_eq!(
            scan.accounted_bytes,
            scan.extents
                .iter()
                .map(|extent| extent.allocated_bytes)
                .sum::<u64>()
        );
        assert_eq!(scan.stats.extents_attributed, 40);
        assert_eq!(scan.stats.extents_total, 40);
        // Sorted extents and deterministic groups.
        assert!(
            scan.extents
                .windows(2)
                .all(|pair| pair[0].bytenr < pair[1].bytenr)
        );
        assert!(
            scan.groups
                .windows(2)
                .all(|pair| pair[0].owners < pair[1].owners)
        );
        // Tree search is streamed in one pass with small buffers.
        let requests = io
            .requests
            .borrow()
            .iter()
            .filter(|request| request.key.tree_id == EXTENT_TREE)
            .count();
        assert!(requests > 1 && requests < 100, "{requests}");
    }

    #[test]
    fn saturated_totals_do_not_overflow() {
        let mut io = FakeSearchIo::new();
        io.add_items(
            EXTENT_TREE,
            vec![
                non_skinny_item(0x1000, u64::MAX, &[tree_block_ref(ROOT_A)]),
                non_skinny_item(0x2000, 4096, &[tree_block_ref(ROOT_A)]),
            ],
        );
        let scan =
            scan_metadata_extents_with_io(-1, &io, &[ROOT_A], NODESIZE, &small_config()).unwrap();
        assert_eq!(scan.accounted_bytes, u64::MAX);
        assert_eq!(scan.stats.allocated_bytes_attributed, u64::MAX);
        assert_eq!(scan.stats.allocated_bytes_total, u64::MAX);
        assert_eq!(scan.groups[0].bytes, u64::MAX);
    }
}
