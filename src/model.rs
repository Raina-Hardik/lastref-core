//! Pure data model for owners, extents, groups, and selection math.
//!
//! The types here describe the result of a scan in memory. Serialization and
//! validation live in [`crate::index`]; this module is intentionally free of
//! filesystem and I/O concerns.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// A managed snapshot root (for example a Snapper snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Stable manager-specific identifier, e.g. `snapper:1`.
    pub id: String,
    /// Btrfs subvolume root id.
    pub root_id: u64,
    /// Placement parent root id (for example the `.snapshots` container), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_root_id: Option<u64>,
    /// Live source root id this snapshot was taken from, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root_id: Option<u64>,
    /// Parent subvolume UUID reported by Btrfs, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_uuid: Option<String>,
    /// Absolute subvolume path as discovered on the scanned filesystem.
    pub path: String,
    /// Snapshot manager name, e.g. `snapper`.
    pub manager: String,
    /// Manager config name when the manager supports multiple configs, e.g. `root`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
    /// Human-readable name shown in the UI.
    pub display_name: String,
    /// Snapshot creation timestamp, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Snapshot description, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A live (non-snapshot) root in scope, such as a Snapper source subvolume.
///
/// Live roots are never selectable and their extents are never reported as
/// freed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveRoot {
    /// Btrfs subvolume root id.
    pub root_id: u64,
    /// Subvolume path.
    pub path: String,
}

/// Identity of the scanned filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filesystem {
    /// Btrfs filesystem UUID.
    pub uuid: String,
    /// Mountpoint that was scanned.
    pub mountpoint: String,
    /// Filesystem generation observed when the scan started.
    pub generation_start: u64,
    /// Filesystem generation observed when the scan finished.
    pub generation_end: u64,
    /// True when the filesystem changed during the scan or the totals are inconsistent.
    pub stale: bool,
}

/// Summary byte counters stored in the index header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    /// Sum of allocated data bytes in all groups.
    pub accounted_data_bytes: u64,
    /// Data bytes reported by the filesystem that the scan cannot explain.
    pub unexplained_data_bytes: u64,
    /// Total data bytes reported used by the filesystem.
    pub data_used_bytes: u64,
    /// Metadata bytes reported used by the filesystem.
    pub metadata_used_bytes: u64,
    /// System bytes reported used by the filesystem.
    pub system_used_bytes: u64,
    /// Sum of allocated metadata bytes in all metadata groups.
    pub accounted_metadata_bytes: u64,
    /// Metadata bytes reported by the filesystem that the scan cannot explain.
    pub unexplained_metadata_bytes: u64,
}

/// A set of extents sharing exactly the same owner root ids.
///
/// `owners` is always non-empty, sorted, and deduplicated in a valid index.
/// The same representation is used for data extent groups and metadata extent
/// groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Sorted, deduplicated owner root ids.
    pub owners: Vec<u64>,
    /// Total allocated bytes of all extents in this group.
    pub bytes: u64,
}

/// Per-file data attribution for one scanned root.
///
/// `path` is absolute within the subvolume and always starts with `/`.
/// `bytes` is the deduplicated allocated data bytes referenced by the file.
/// `exclusive_bytes` is the portion of `bytes` coming from extents owned only
/// by that root id, and `shared_bytes` is the remainder, so a valid record
/// satisfies `bytes == exclusive_bytes + shared_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDetail {
    /// Btrfs subvolume root id the file belongs to.
    pub root_id: u64,
    /// Absolute file path within the subvolume, starting with `/`.
    pub path: String,
    /// Deduplicated allocated data bytes referenced by this file.
    pub bytes: u64,
    /// Bytes from extents owned only by this root id.
    pub exclusive_bytes: u64,
    /// Bytes from extents shared with other roots.
    pub shared_bytes: u64,
}

/// One data extent with the owners referencing it.
///
/// `allocated_bytes` is the on-disk allocated length of the extent (not the
/// logical/ram length), counted once per `bytenr` even when several files or
/// roots reference it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extent {
    /// Btrfs physical/logical bytenr identifying the extent.
    pub bytenr: u64,
    /// Allocated bytes of the extent on disk.
    pub allocated_bytes: u64,
    /// Root ids that reference the extent.
    pub owners: Vec<u64>,
}

impl Extent {
    /// Create an extent, normalizing the owner list (sorted and deduplicated).
    pub fn new(bytenr: u64, allocated_bytes: u64, owners: impl IntoIterator<Item = u64>) -> Self {
        let owners = owners
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Self {
            bytenr,
            allocated_bytes,
            owners,
        }
    }
}

/// Error returned while grouping extents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupingError {
    /// Two references to the same extent reported different allocated sizes.
    ConflictingExtentSize {
        /// The conflicting extent bytenr.
        bytenr: u64,
        /// Size seen first.
        first: u64,
        /// Conflicting size seen later.
        second: u64,
    },
}

impl fmt::Display for GroupingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingExtentSize {
                bytenr,
                first,
                second,
            } => write!(
                f,
                "extent at bytenr {bytenr} has conflicting allocated sizes {first} and {second}"
            ),
        }
    }
}

impl std::error::Error for GroupingError {}

/// Group extents by identical owner set.
///
/// Duplicate references to the same `bytenr` are collapsed, merging their
/// owner sets and counting the extent's allocated bytes once. Extents with no
/// owners are ignored. The returned groups and each group's owner list are
/// sorted deterministically.
pub fn group_extents<I>(extents: I) -> Result<Vec<Group>, GroupingError>
where
    I: IntoIterator<Item = Extent>,
{
    let mut by_bytenr: BTreeMap<u64, (u64, BTreeSet<u64>)> = BTreeMap::new();

    for extent in extents {
        let owners: BTreeSet<u64> = extent.owners.into_iter().collect();
        if owners.is_empty() {
            continue;
        }
        match by_bytenr.get_mut(&extent.bytenr) {
            Some((existing_bytes, existing_owners)) => {
                if *existing_bytes != extent.allocated_bytes {
                    return Err(GroupingError::ConflictingExtentSize {
                        bytenr: extent.bytenr,
                        first: *existing_bytes,
                        second: extent.allocated_bytes,
                    });
                }
                existing_owners.extend(owners);
            }
            None => {
                by_bytenr.insert(extent.bytenr, (extent.allocated_bytes, owners));
            }
        }
    }

    let mut bytes_by_owners: BTreeMap<Vec<u64>, u64> = BTreeMap::new();
    for (_bytenr, (bytes, owners)) in by_bytenr {
        let owners: Vec<u64> = owners.into_iter().collect();
        let total = bytes_by_owners.entry(owners).or_insert(0);
        *total = total.saturating_add(bytes);
    }

    Ok(bytes_by_owners
        .into_iter()
        .map(|(owners, bytes)| Group { owners, bytes })
        .collect())
}

/// A complete in-memory index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// When the scan ran, in RFC 3339 format.
    pub scanned_at: String,
    /// Identity of the scanned filesystem.
    pub filesystem: Filesystem,
    /// Managed snapshot owners.
    pub snapshots: Vec<Snapshot>,
    /// Non-selectable live roots in scope.
    pub live_roots: Vec<LiveRoot>,
    /// Summary byte counters.
    pub totals: Totals,
    /// Data extent groups with identical owner sets.
    pub groups: Vec<Group>,
    /// Metadata extent groups with identical owner sets.
    pub metadata_groups: Vec<Group>,
    /// Optional per-file detail records; may be empty.
    pub files: Vec<FileDetail>,
}

impl Index {
    /// Return the sorted set of snapshot root ids, the only selectable roots.
    pub fn snapshot_root_ids(&self) -> BTreeSet<u64> {
        self.snapshots
            .iter()
            .map(|snapshot| snapshot.root_id)
            .collect()
    }

    /// All root ids known to this index (snapshots and live roots).
    pub fn owner_root_ids(&self) -> BTreeSet<u64> {
        self.snapshots
            .iter()
            .map(|snapshot| snapshot.root_id)
            .chain(self.live_roots.iter().map(|root| root.root_id))
            .collect()
    }

    /// Compute the bytes freed by deleting the selected snapshot root ids.
    ///
    /// A group is freed only when it has a non-empty owner set and every owner
    /// is a snapshot present in `selection`. Live roots are never selectable:
    /// passing a live root id (or any unknown id) in `selection` has no effect.
    /// The result is monotonic in the selection size and is `0` for an empty
    /// selection.
    pub fn freed_bytes<I>(&self, selection: I) -> u64
    where
        I: IntoIterator,
        I::Item: Borrow<u64>,
    {
        let snapshot_roots = self.snapshot_root_ids();
        let selected: BTreeSet<u64> = selection
            .into_iter()
            .map(|id| *id.borrow())
            .filter(|id| snapshot_roots.contains(id))
            .collect();

        freed_bytes_from_groups(&self.groups, &selected)
    }

    /// Compute the metadata bytes freed by deleting the selected snapshot root
    /// ids.
    ///
    /// Mirrors [`Index::freed_bytes`] over [`Index::metadata_groups`]: a group
    /// is freed only when it has a non-empty owner set and every owner is a
    /// snapshot present in `selection`. Live roots are never selectable:
    /// passing a live root id (or any unknown id) has no effect. The result is
    /// saturating and is `0` for an empty selection.
    pub fn freed_metadata_bytes<I>(&self, selection: I) -> u64
    where
        I: IntoIterator,
        I::Item: Borrow<u64>,
    {
        let snapshot_roots = self.snapshot_root_ids();
        let selected: BTreeSet<u64> = selection
            .into_iter()
            .map(|id| *id.borrow())
            .filter(|id| snapshot_roots.contains(id))
            .collect();
        freed_bytes_from_groups(&self.metadata_groups, &selected)
    }

    /// True when the index carries per-file detail records.
    pub fn has_detail(&self) -> bool {
        !self.files.is_empty()
    }
}

fn freed_bytes_from_groups(groups: &[Group], selected: &BTreeSet<u64>) -> u64 {
    groups
        .iter()
        .filter(|group| {
            !group.owners.is_empty() && group.owners.iter().all(|owner| selected.contains(owner))
        })
        .fold(0u64, |total, group| total.saturating_add(group.bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(id: &str, root_id: u64) -> Snapshot {
        Snapshot {
            id: id.to_string(),
            root_id,
            parent_root_id: None,
            source_root_id: None,
            parent_uuid: None,
            path: format!("/.snapshots/{root_id}/snapshot"),
            manager: "snapper".to_string(),
            config: Some("root".to_string()),
            display_name: root_id.to_string(),
            timestamp: None,
            description: None,
        }
    }

    fn index_with(groups: Vec<Group>) -> Index {
        let accounted = groups.iter().fold(0u64, |total, group| total + group.bytes);
        Index {
            scanned_at: "2026-12-29T12:00:00Z".to_string(),
            filesystem: Filesystem {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mountpoint: "/".to_string(),
                generation_start: 42,
                generation_end: 42,
                stale: false,
            },
            snapshots: vec![snapshot("snapper:1", 101), snapshot("snapper:2", 102)],
            live_roots: vec![LiveRoot {
                root_id: 100,
                path: "/".to_string(),
            }],
            totals: Totals {
                accounted_data_bytes: accounted,
                unexplained_data_bytes: 0,
                data_used_bytes: accounted,
                metadata_used_bytes: 0,
                system_used_bytes: 0,
                accounted_metadata_bytes: 0,
                unexplained_metadata_bytes: 0,
            },
            groups,
            metadata_groups: Vec::new(),
            files: Vec::new(),
        }
    }

    fn sample_index() -> Index {
        index_with(vec![
            Group {
                owners: vec![100],
                bytes: 1000,
            },
            Group {
                owners: vec![100, 101],
                bytes: 2000,
            },
            Group {
                owners: vec![101],
                bytes: 3000,
            },
            Group {
                owners: vec![102],
                bytes: 4000,
            },
            Group {
                owners: vec![101, 102],
                bytes: 5000,
            },
            Group {
                owners: vec![100, 101, 102],
                bytes: 6000,
            },
        ])
    }

    #[test]
    fn empty_selection_frees_zero() {
        assert_eq!(sample_index().freed_bytes([] as [u64; 0]), 0);
        assert_eq!(sample_index().freed_bytes(std::iter::empty::<u64>()), 0);
    }

    #[test]
    fn single_snapshot_selection_frees_only_its_own_groups() {
        assert_eq!(sample_index().freed_bytes([101]), 3000);
        assert_eq!(sample_index().freed_bytes([102]), 4000);
    }

    #[test]
    fn selecting_all_snapshots_frees_only_snapshot_only_groups() {
        let index = sample_index();
        assert_eq!(index.freed_bytes([101, 102]), 3000 + 4000 + 5000);
    }

    #[test]
    fn live_root_groups_are_never_freed() {
        let index = sample_index();
        assert_eq!(index.freed_bytes([100]), 0);
        assert_eq!(index.freed_bytes([100, 101]), 3000);
        assert_eq!(index.freed_bytes([100, 101, 102]), 12000);
    }

    #[test]
    fn unknown_selection_ids_are_ignored() {
        let index = sample_index();
        assert_eq!(index.freed_bytes([999]), 0);
        assert_eq!(index.freed_bytes([999, 101]), 3000);
    }

    #[test]
    fn metadata_groups_use_the_same_selection_rules() {
        let mut index = sample_index();
        index.metadata_groups = vec![
            Group {
                owners: vec![100],
                bytes: 10,
            },
            Group {
                owners: vec![100, 101],
                bytes: 20,
            },
            Group {
                owners: vec![101],
                bytes: 30,
            },
            Group {
                owners: vec![102],
                bytes: 40,
            },
            Group {
                owners: vec![101, 102],
                bytes: 50,
            },
        ];
        assert_eq!(index.freed_metadata_bytes([] as [u64; 0]), 0);
        assert_eq!(index.freed_metadata_bytes([101]), 30);
        assert_eq!(index.freed_metadata_bytes([102]), 40);
        assert_eq!(index.freed_metadata_bytes([101, 102]), 120);
        assert_eq!(index.freed_metadata_bytes([100]), 0);
        assert_eq!(index.freed_metadata_bytes([100, 101]), 30);
        assert_eq!(index.freed_metadata_bytes([999, 101]), 30);
        // Data selection math is independent from metadata groups.
        assert_eq!(index.freed_bytes([101]), 3000);
    }

    #[test]
    fn has_detail_reports_whether_file_records_are_present() {
        let mut index = sample_index();
        assert!(!index.has_detail());
        index.files.push(FileDetail {
            root_id: 101,
            path: "/file.bin".to_string(),
            bytes: 4096,
            exclusive_bytes: 2048,
            shared_bytes: 2048,
        });
        assert!(index.has_detail());
    }

    #[test]
    fn empty_owner_groups_are_never_freed() {
        let index = index_with(vec![Group {
            owners: vec![],
            bytes: 777,
        }]);
        assert_eq!(index.freed_bytes([] as [u64; 0]), 0);
        assert_eq!(index.freed_bytes([101, 102]), 0);
    }

    #[test]
    fn exhaustive_subsets_match_naive_formula() {
        let index = sample_index();
        let ids = [100u64, 101, 102, 999];
        for mask in 0..(1u32 << ids.len()) {
            let selection: Vec<u64> = ids
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, id)| *id)
                .collect();
            let snapshots: BTreeSet<u64> = [101, 102].into_iter().collect();
            let selected_snapshots: BTreeSet<u64> = selection
                .iter()
                .copied()
                .filter(|id| snapshots.contains(id))
                .collect();
            let expected: u64 = index
                .groups
                .iter()
                .filter(|group| {
                    !group.owners.is_empty()
                        && group.owners.iter().all(|o| selected_snapshots.contains(o))
                })
                .map(|group| group.bytes)
                .sum();
            assert_eq!(index.freed_bytes(&selection), expected, "mask {mask}");
        }
    }

    #[test]
    fn adding_a_snapshot_never_decreases_freed_bytes() {
        let index = sample_index();
        for base in [vec![], vec![101], vec![102]] {
            let without: u64 = index.freed_bytes(&base);
            for added in [101u64, 102] {
                let mut extended = base.clone();
                extended.push(added);
                let with = index.freed_bytes(&extended);
                assert!(with >= without, "{base:?} + {added}: {with} < {without}");
            }
        }
    }

    #[test]
    fn grouping_merges_identical_owner_sets_and_sorts_deterministically() {
        let groups = group_extents([
            Extent::new(1, 4096, [3, 1, 3]),
            Extent::new(2, 2048, [1, 3]),
            Extent::new(3, 100, [2]),
            Extent::new(4, 200, [1]),
        ])
        .unwrap();
        assert_eq!(
            groups,
            vec![
                Group {
                    owners: vec![1],
                    bytes: 200
                },
                Group {
                    owners: vec![1, 3],
                    bytes: 6144
                },
                Group {
                    owners: vec![2],
                    bytes: 100
                },
            ]
        );
    }

    #[test]
    fn grouping_deduplicates_duplicate_extent_references() {
        let groups = group_extents([
            Extent::new(100, 8192, [101, 101]),
            Extent::new(100, 8192, [102]),
            Extent::new(100, 8192, [101, 102]),
        ])
        .unwrap();
        assert_eq!(
            groups,
            vec![Group {
                owners: vec![101, 102],
                bytes: 8192
            }]
        );
    }

    #[test]
    fn grouping_skips_extents_without_owners() {
        let groups = group_extents([Extent::new(1, 4096, [])]).unwrap();
        assert!(groups.is_empty());
    }

    #[test]
    fn grouping_rejects_conflicting_extent_sizes() {
        let error =
            group_extents([Extent::new(7, 4096, [101]), Extent::new(7, 8192, [102])]).unwrap_err();
        assert_eq!(
            error,
            GroupingError::ConflictingExtentSize {
                bytenr: 7,
                first: 4096,
                second: 8192
            }
        );
        assert!(error.to_string().contains("bytenr 7"));
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    #[test]
    fn randomized_selection_matches_naive_per_extent_simulation() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let snapshot_ids = [101u64, 102, 103, 104, 105];
        let live_ids = [100u64, 106];
        let all_ids: Vec<u64> = live_ids
            .iter()
            .chain(snapshot_ids.iter())
            .copied()
            .collect();

        let mut extents = Vec::new();
        for bytenr in 0..100u64 {
            let bytes = 1 + rng.below(65_536);
            let mut owners = Vec::new();
            for &id in &all_ids {
                if rng.below(3) == 0 {
                    owners.push(id);
                    if rng.below(5) == 0 {
                        // Duplicate references and unsorted lists are normalized.
                        owners.insert(0, id);
                    }
                }
            }
            extents.push(Extent::new(bytenr + 1, bytes, owners));
        }

        let groups = group_extents(extents.clone()).unwrap();
        let accounted = groups.iter().map(|group| group.bytes).sum();
        let index = Index {
            scanned_at: "2026-12-29T12:00:00Z".to_string(),
            filesystem: Filesystem {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mountpoint: "/".to_string(),
                generation_start: 42,
                generation_end: 42,
                stale: false,
            },
            snapshots: snapshot_ids
                .iter()
                .map(|&root_id| snapshot(&format!("snapper:{root_id}"), root_id))
                .collect(),
            live_roots: vec![
                LiveRoot {
                    root_id: 100,
                    path: "/".to_string(),
                },
                LiveRoot {
                    root_id: 106,
                    path: "/other".to_string(),
                },
            ],
            totals: Totals {
                accounted_data_bytes: accounted,
                unexplained_data_bytes: 0,
                data_used_bytes: accounted,
                metadata_used_bytes: 0,
                system_used_bytes: 0,
                accounted_metadata_bytes: 0,
                unexplained_metadata_bytes: 0,
            },
            groups,
            metadata_groups: Vec::new(),
            files: Vec::new(),
        };
        assert!(index.owner_root_ids().contains(&100));
        assert!(index.owner_root_ids().contains(&106));

        let snapshot_set: BTreeSet<u64> = snapshot_ids.into_iter().collect();
        for _ in 0..200 {
            let selection: Vec<u64> = all_ids
                .iter()
                .copied()
                .filter(|_| rng.below(2) == 0)
                .collect();
            let selected_snapshots: BTreeSet<u64> = selection
                .iter()
                .copied()
                .filter(|id| snapshot_set.contains(id))
                .collect();
            let naive: u64 = extents
                .iter()
                .filter(|extent| {
                    let owners: BTreeSet<u64> = extent.owners.iter().copied().collect();
                    !owners.is_empty() && owners.iter().all(|o| selected_snapshots.contains(o))
                })
                .map(|extent| extent.allocated_bytes)
                .sum();
            assert_eq!(
                index.freed_bytes(&selection),
                naive,
                "selection {selection:?}"
            );

            // Adding any snapshot never decreases freed bytes.
            for &snapshot_id in &snapshot_ids {
                let mut extended = selection.clone();
                extended.push(snapshot_id);
                assert!(index.freed_bytes(&extended) >= index.freed_bytes(&selection));
            }
        }

        let all_snapshots = index.freed_bytes(snapshot_ids);
        let snapshot_only: u64 = index
            .groups
            .iter()
            .filter(|group| {
                !group.owners.is_empty()
                    && group
                        .owners
                        .iter()
                        .all(|owner| snapshot_set.contains(owner))
            })
            .map(|group| group.bytes)
            .sum();
        assert_eq!(all_snapshots, snapshot_only);
    }
}
