# Decisions and measured results

This is the short decision log for `lastref-core` v0.1.0, kept alongside the
code so future milestones know why the current design looks the way it does.
The longer planning draft lives outside the repository.

## Scanner design

- **Metadata access:** use direct Linux UAPI ioctls (`BTRFS_IOC_TREE_SEARCH_V2`,
  `BTRFS_IOC_FS_INFO`, `BTRFS_IOC_SPACE_INFO`, `BTRFS_IOC_GET_SUBVOL_INFO`,
  `BTRFS_IOC_GET_FEATURES`) through `libc`, never shelling out to
  `btrfs-progs` or `snapper` in production code. `FIEMAP` is not used.
- **Minimum kernel:** Linux ≥ 5.15 is the target baseline (M0 confirmed the
  ioctl/struct availability). No kernel headers are needed at build time:
  `#[repr(C)]` structs and ioctl numbers are defined with compile-time
  size/offset assertions.
- **Streaming:** tree search uses `TREE_SEARCH_V2` with a 256 KiB default
  payload buffer and a bounded retry loop for repeated `EOVERFLOW` responses
  (the kernel changes the returned required buffer size after each retry).
  Key advancement and pagination are client-side; type filtering is
  client-side because the search key is one contiguous 136-bit range.
- **Root discovery:** enumerate user roots `[256, u64 - 256]` from the root
  tree (`tree_id = 1`), noting `ROOT_ITEM` key offsets may be non-zero for
  snapshots. Paths are mapped to root ids through `GET_SUBVOL_INFO` on the
  path, with `/proc/self/mountinfo` and root-tree metadata as supporting
  evidence. No top-level layout assumptions such as `/` or `@` are baked in.
- **Extent accounting:** per-root tree walks collect `EXTENT_DATA` references;
  one streaming pass over the extent tree (`tree_id = 2`) resolves only the
  referenced `bytenr`s. Allocated bytes are `disk_num_bytes` / the
  `EXTENT_ITEM` key length, never `ram_bytes` or logical `num_bytes`.
  Inline extents and holes are not data-extent accounting; compressed,
  preallocated, reflinked, and partially referenced extents are counted once
  per `bytenr` with owners deduplicated.
- **Concurrency (v0.2):** the filesystem generation is captured before
  Snapper discovery/root enumeration and again after the extent scan and
  usage read. The whole discovery+validation+scan attempt is retried up to
  `MAX_SCAN_ATTEMPTS = 3` total attempts when stale (generation change,
  missing/non-data extents, length/ref conflicts, or accounted > data used).
  Non-fatal Snapper discovery warnings do not trigger retries. If every
  attempt is stale, the final index is returned with `stale: true` and a
  warning that says how many attempts were made. Errors abort immediately;
  the loop is strictly bounded. Quiescent scans stay `stale: false` on the
  first attempt.

## Owners, selection, and scope

- **Owners** are Btrfs root ids plus classification. v0.1 scope is the
  Snapper-configured live source root(s) plus their snapshots. Live roots are
  never selectable. Internal Btrfs roots and unrelated subvolumes are out of
  scope.
- **Freed-space rule:** a group is freed only when every owner is a snapshot
  in the selection; live roots and out-of-scope subvolumes keep data
  allocated. Unknown/live ids passed to `Index::freed_bytes` have no effect.
- **Known caveat:** extents shared with unscanned subvolumes are not
  attributed to those subvolumes; v0.1 documents this limitation rather than
  trying to reconstruct global owner maps from extent-tree refs (shared data
  refs dominate on real filesystems).

## Snapper discovery

- Read `/etc/snapper/configs/*` and `<SUBVOLUME>/.snapshots/<num>/info.xml`
  directly; do not depend on the Snapper CLI or D-Bus daemon.
- Config names are file names; snapshot ids are config-qualified
  (`snapper:<config>:<num>`). `source_root_id` is the live source root;
  `parent_root_id` is the placement parent (for example the `.snapshots`
  container root, id 258 on `sempre`), which is not the live source root.
- `info.xml` dates are UTC (`YYYY-MM-DD HH:MM:SS`) and normalize to RFC3339
  `...Z`. Malformed/missing metadata and missing/skipped snapshots are
  non-fatal warnings, never panics.
- Live source roots are included even when no snapshots exist yet. Numeric
  directories without `info.xml` and pseudo snapshot 0 are ignored.

## Index format and CLI

- **JSONL v1** (plain text, one JSON record per line): header record plus
  group records. Strict validation rejects unknown fields, duplicate ids,
  unsorted/empty owners, unknown owner ids, duplicate groups, version != 1,
  and inconsistent totals. Future schema versions fail clearly.
- Header fields include config-qualified snapshots with absolute paths,
  filesystem UUID/mountpoint/generation start-end/stale, and explicit buckets:
  `accounted_data_bytes`, `unexplained_data_bytes`, `data_used_bytes`,
  `metadata_used_bytes`, `system_used_bytes`.
- **CLI:** `lastref scan` with `--mountpoint`, `--output`, `--snapper-config-dir`,
  and global `--dry-run`. No output => pretty stdout; `--output -` => compact
  stdout; `--output FILE` => compact JSONL written atomically via temp file in
  the same directory then rename. `--dry-run` never creates/overwrites files.
  Errors go to stderr with non-zero exit; no delete/apply command exists.
- **XDG:** hand-rolled minimal XDG Base Directory helper in `src/xdg.rs`
  (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`,
  `$HOME` defaults, ignoring empty/relative values). v0.1 `scan` writes no
  default files; explicit `--output` paths are used literally.
- **Dependencies:** `clap` (derive), `serde` (derive), `serde_json`, `libc`;
  dev-only `tempfile`. Added via `cargo add`.

## Module boundaries

- `src/model.rs`: pure owners/groups/selection/grouping math.
- `src/index.rs`: JSONL v1 schema, validation, compact/pretty writers, atomic
  file writer.
- `src/btrfs/`: `ioctl`, `tree_search`, `decode`, `roots`, `scan` (low-level
  read-only Btrfs access; v0.2 adds `CompactOwners`/`OwnerSetInterner` and
  the streaming grouped scanner `scan_grouped`/`GroupedScan` behind
  `Btrfs::scan_grouped`).
- `src/snapshot/`: Snapper config/info.xml parsers and resolver-trait-based
  discovery; Timeshift can be added later as a separate module.
- `src/scan.rs`: orchestration from mountpoint + Snapper configs to `Index`.
- `src/cli.rs` / `src/bin/lastref.rs`: argument parsing, output policy,
  root/mountpoint validation, scanner/file-writer wiring.
- `src/xdg.rs`: XDG path resolution helper.

## Proof tolerance and results

- **Tolerance decision:** exact 0-byte match is the target on crafted
  quiescent fixtures; a hard ceiling of 4 KiB (one Btrfs sector) is the only
  documented noise allowance, and any discrepancy above that fails. Metadata
  and system deltas are reported separately and not claimed.
- **Measurement:** `btrfs filesystem usage -b` `Data used` / `Metadata used` /
  `System used`, with `sync`/commit and async-cleaner stabilization before
  measurements. Deletion uses `btrfs subvolume delete --commit-after`.
- **M0 fixture:** scoped scan accounted 241,664 bytes on fixture selection;
  deletion of snapshot 1 predicted 8,192 bytes freed and measured exactly
  8,192 bytes after the cleaner settled (~1 s). Full fixture accounted data
  matched `SPACE_INFO` DATA used exactly (274,432 bytes). Extent-tree metadata
  is tracked separately.
- **M3 proof run (2026-12-29, VM `lastref-proof`):** `mise run proof` passed
  5/5 selections on a fresh 1 GiB sparse Btrfs image per case with
  `compress=zstd:3,noatime` and Snapper-style snapshots 1/2/3:

  | Case | Selection | Predicted | Actual data delta | Diff | Metadata delta | System delta |
  | --- | --- | ---: | ---: | ---: | ---: | ---: |
  | single-1 | {1} | 147,456 | 147,456 | 0 | 16,384 | 0 |
  | single-2 | {2} | 16,384 | 16,384 | 0 | 16,384 | 0 |
  | single-3 | {3} | 20,480 | 20,480 | 0 | 16,384 | 0 |
  | pair-1-2 | {1,2} | 180,224 | 180,224 | 0 | 32,768 | 0 |
  | all | {1,2,3} | 258,048 | 258,048 | 0 | 49,152 | 0 |

  All cases reported `unexplained_data_bytes = 32,768` (the out-of-scope
  nested subvolume) and passed the scanner read-only check (usage and
  generation unchanged). Fixture baseline data used was 438,272 bytes;
  accounted scoped data was 405,504 bytes.

## Real-world validation and performance

- **`sempre` (read-only, Snapper 0.13.0, single device, `/` on subvolume
  `/root` id 256, `.snapshots` id 258, six snapshots):** scanned with the
  static musl binary.
  - v0.1 run wall time: **8.13 s**; user 2.35 s, sys 5.28 s; max RSS
    **547,348 KiB** (~535 MiB) on an active system.
  - Index: live root 256 + snapshots 3090/3712/3736/3760/3774/3775; 29 owner
    groups; accounted 375,389,622,272 bytes; data used 375,390,326,784;
    unexplained 704,512 bytes; metadata used 3,837,755,392; system 81,920.
  - The scan marked the index `stale: true` with warnings because background
    writes/Snapper activity changed the filesystem generation or left a few
    referenced extents without a matching extent item during the pass. Reruns
    on a quieter filesystem are the documented v0.1 behavior; no writes were
    made by the scanner.
- **VM proof fixture:** no measurable scan bottleneck at fixture scale; the
  proof run's per-case stabilization is ~0.5 s dominated by forced Btrfs
  commit/cleaner, not scanning.
- **v0.2 hardening measurement on `sempre` (read-only, static musl):**

  | Build | Peak RSS | Wall time | Notes |
  | --- | ---: | ---: | --- |
  | v0.1.0 (`0b3f0ad`) | 547,712 KiB (~535 MiB) | 7.56 s | 1 stale attempt (3 missing extents) |
  | v0.2 (`fe64913`) | 78,240 KiB (~76 MiB) | 22.31 s | 3 stale attempts due active writes; ~7.4 s per attempt |

  Peak RSS dropped ~7× via `CompactOwners` (4 inline owners + Vec spill) and
  owner-set interning: per-extent reference entries store a small set id
  instead of a `Vec<u64>` allocation, and the grouped scan accumulates bytes
  per owner set instead of building an intermediate `Vec<Extent>`. Wall time
  per attempt is comparable; the longer total is purely the bounded 3-attempt
  retry against an actively changing filesystem. `mise run proof` still passes
  5/5 with exact 0-byte data deltas.
- **M0 prototype context:** Python prototype on `sempre` read the full extent
  tree (~2.04M items, ~1995 V2 ioctls, ~169 MB copied) in ~4 s; the Rust v0.1
  scanner performs the full Snapper-scoped scan in ~8 s including all root
  trees, confirming streaming design and one-pass extent resolution scale to
  a real root filesystem.

## Deferred / future

- Timeshift discovery (separate manager module after Snapper proof path).
- Per-file/folder detail index extension.
- "Fewest snapshots to free X" optimizer on top of the same index.
- UI/TUI integration in their own repositories.
- Multi-device/RAID physical accounting and broader manager support.
- Exhaustive metadata extent attribution (v0.1 keeps metadata/unexplained
  buckets).
