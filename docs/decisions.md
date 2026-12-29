# Decisions and measured results

This is the short decision log for `lastref-core` v0.5.0, kept alongside the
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
- **Metadata extent attribution (v0.5):** a separate streaming pass over the
  extent tree reads metadata tree-block items—skinny `METADATA_ITEM` (type
  169, key offset is level, allocated length = filesystem `nodesize`, payload
  header + inline refs) and non-skinny `EXTENT_ITEM` with `TREE_BLOCK` (key
  offset is allocated length; payload is 24-byte header + 18-byte packed
  `btrfs_tree_block_info` + inline refs, spliced for `decode_inline_refs`).
  Verified owner rule on real VM images: `owners(block) = direct TREE_BLOCK_REF
  roots ∪ ⋃ owners(SHARED_BLOCK_REF parent)`, solved with a deterministic
  fixpoint/worklist handling multi-level chains, cycles, self-references, and
  missing parents. Metadata extents with any owner outside the scanned roots
  (including internal trees 1..5 and unrelated subvolumes) are excluded as
  out-of-scope; unowned/unresolved/incomplete chains are counted, never
  guessed. Attributed metadata is grouped by owner set into
  `metadata_groups` and reported in `accounted_metadata_bytes`, never mixed
  into data totals; `unexplained_metadata_bytes = metadata_used - accounted
  metadata` (saturating; accounted > metadata_used marks stale).
- **Per-file/folder detail (v0.5):** opt-in `--detail` scan reconstructs paths
  in each scanned subvolume tree from `INODE_REF` (key `(child, 12,
  parent_inode)`; value packed `{index: u64, name_len: u16, name}` records,
  including multiple hardlink records) and `INODE_EXTREF` (type 13); root dir
  inode 256 has an ignored self-ref `..`. Nested subvolumes appear as
  `ROOT_ITEM` dir entries and are not crossed (separate tree ids). Paths are
  resolved by iterative DFS with cycle/depth/path-length guards; hardlinks
  emit one entry per path; non-UTF-8 names are lossily decoded; inline/hole
  items are skipped. Per file: deduplicated allocated data bytes, exclusive
  bytes (extent owner set exactly `{root_id}`) vs shared remainder. One
  streaming tree pass per root; detail option uses the non-grouped extent scan
  because it needs bytenr→owner sets, and is opt-in to keep default scans
  memory/index sizes small. Only files with bytes > 0 are recorded; per-file
  sums are not expected to equal total accounted extents (shared extents count
  per referencing file/root, hardlinks repeat file bytes).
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

- **Owners** are Btrfs root ids plus classification. Scope is each configured
  manager's live source root(s) plus its snapshots (Snapper and Timeshift
  Btrfs mode as of v0.3). Live roots are never selectable. Internal Btrfs
  roots and unrelated subvolumes are out of scope.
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

## Timeshift discovery (v0.3)

- **Research evidence:** current `linuxmint/timeshift` source
  (`Main.vala`, `Snapshot.vala`, `SnapshotRepo.vala`, `Subvolume.vala`),
  original `teejee2008/timeshift` archive, installed package `timeshift
  24.01.1` in the proof VM, and real loopback Btrfs snapshot tests in the VM.
- **Config:** `/etc/timeshift/timeshift.json` (legacy `/etc/timeshift.json`
  fallback; template `/etc/timeshift/default.json`). JSON object with mostly
  string values: `btrfs_mode` (`"true"`/`"false"`), `backup_device_uuid`,
  `include_btrfs_home` / `include_btrfs_home_for_backup`, schedule flags,
  counts, excludes. There is no `snapshot_device` field; Btrfs mode uses the
  system root disk. Rsync-mode configs are skipped with a warning.
- **Storage layout:** `<top-level-mount>/timeshift-btrfs/snapshots/<dirname>/`
  for Btrfs mode (rsync uses `timeshift/snapshots`). Snapshot directory names
  are local wall-clock `YYYY-MM-DD_HH-MM-SS`; `info.json` `"created"` is Unix
  epoch seconds UTC and authoritative, with directory-name interpretation as
  UTC fallback plus warning.
- **Snapshot roots:** direct subdirectories `@` and optionally `@home`.
  `info.json` carries `created`, `sys-uuid`, `type`, `tags`, `comments`,
  `live`, `subvolumes`. **Real Timeshift snapshots are writable** (`btrfs
  subvolume snapshot` without `-r`), so discovery accepts read-only or
  writable distinct subvolumes rather than skipping every real snapshot.
- **Layout independence:** discovery reads mountinfo to locate the top-level
  storage mount (or a mount at `timeshift-btrfs` / its `snapshots` directory)
  and live source mounts by normalized root `@`/`@home`, not by a hardcoded
  mountpoint. No `timeshift` CLI/daemon or `btrfs` subprocess is invoked.
  **Caveat:** the top-level tree (or storage mount) must be visible in the
  mount namespace; if only a subvolume mount such as `/` on `/@` is visible,
  live roots are discovered with a warning but snapshots cannot be read.
- **Multi-root snapshots:** index v1 has one root id per `Snapshot`, so each
  physical Timeshift root (`@`, `@home`) is one entry sharing `manager =
  "timeshift"`, `config`, `display_name` (snapshot directory name), UTC
  `timestamp`, and `description`; ids are
  `timeshift:<config>:<display_name>:<subvol>`. Consumers must group by
  `(manager, config, display_name)` and select all roots in the group together
  when deleting that Timeshift snapshot.
- Integration validates resolved paths against the scanned filesystem UUID
  before trusting root ids, merges Snapper + Timeshift roots with dedupe and
  collision warnings, and silently skips a missing default Timeshift config
  when no legacy config exists (explicit missing path warns).

## Index format and CLI

- **JSONL v2 (v0.5; v1 still readable):** plain text, one JSON record per
  line. Header record plus `group` (data), `metadata_group` (metadata), and
  optional `file` (per-file detail) records. Strict validation rejects unknown
  fields/kinds, duplicate ids/records, unsorted/empty owners, unknown owner
  ids, invalid byte sums, version != 1/2, and inconsistent totals. Writing
  always emits v2; reading v1 converts to v2 accounting (`accounted_metadata =
  0`, `unexplained_metadata = metadata_used`, no metadata groups/files) and
  rejects `metadata_group`/`file` records in v1.
- Header fields include config-qualified snapshots with absolute paths,
  filesystem UUID/mountpoint/generation start-end/stale, and explicit buckets:
  data (`accounted_data_bytes`, `unexplained_data_bytes`, `data_used_bytes`),
  metadata (`accounted_metadata_bytes`, `unexplained_metadata_bytes`,
  `metadata_used_bytes`), and `system_used_bytes`. `file` records carry
  `root_id`, absolute-in-subvolume `path`, `bytes`, `exclusive_bytes`,
  `shared_bytes` (`bytes == exclusive + shared`).
- **CLI:** `lastref scan` with `--mountpoint`, `--output`, `--snapper-config-dir`,
  `--timeshift-config` (file or directory, default `/etc/timeshift/timeshift.json`),
  `--detail` (opt-in file detail records), and global `--dry-run`. No output =>
  pretty stdout; `--output -` => compact
  stdout; `--output FILE` => compact JSONL written atomically via temp file in
  the same directory then rename. `--dry-run` never creates/overwrites files.
  Errors go to stderr with non-zero exit; no delete/apply command exists.
- **XDG:** hand-rolled minimal XDG Base Directory helper in `src/xdg.rs`
  (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`,
  `$HOME` defaults, ignoring empty/relative values). v0.1 `scan` writes no
  default files; explicit `--output` paths are used literally.
- **Dependencies:** `clap` (derive), `serde` (derive), `serde_json`, `libc`;
  dev-only `tempfile`. Added via `cargo add`.

## Selection optimizer (v0.4)

- **API:** `src/optimize.rs` provides `fewest_snapshots_to_free` and
  `_with_options`, returning `SelectionSuggestion { snapshot_root_ids,
  freed_bytes, exact }` or `OptimizeError::Unreachable { max_freeable_bytes }`.
  Pure std/model code; no I/O or new dependencies.
- **Semantics:** target 0 => empty exact selection; otherwise candidates are
  sorted snapshot root ids appearing in positive-byte freeable groups (all
  owners snapshots; live/unknown-containing and zero-byte groups ignored to
  match `Index::freed_bytes`). Result ordering is deterministic: fewest
  snapshots, then greatest freed bytes, then lexicographically smallest sorted
  root-id list.
- **Exact solver:** iterative deepening on cardinality with branch-and-bound
  and admissible pruning (remaining candidate count, optimistic freeable-group
  bound, best-freed/lexicographic bounds), `u128` internal accumulation with
  saturation-safe `u64` output. Default budget `DEFAULT_MAX_SEARCH_NODES =
  1_000_000`; `OptimizeOptions { max_search_nodes }` can tune.
- **Fallback:** if the node budget is exhausted before proving optimality,
  deterministic greedy selection (largest marginal freed bytes, tie smaller
  root id; can add zero-marginal candidate to unlock synergy) reaches a
  reachable target and reports `exact: false`. Unreachable targets computed via
  `Index::freed_bytes(all snapshots)`.
- **Verification:** randomized brute-force agreement on small indexes (≤8
  snapshots), synergy pairs, tie-breaks, live/unknown/duplicate/zero groups,
  budget fallback determinism, saturation, fixture results, 50-snapshot/
  99-group medium case, zero-byte-candidate regression test.
- **Scope warning:** scans now warn when user subvolumes exist outside
  Snapper/Timeshift scope (excluding snapshot placement parents such as
  `.snapshots`), naming sample root ids/names and the shared-data over-promise
  caveat. Proof harness permits only this expected warning on fixtures with
  nested out-of-scope subvolumes while rejecting any other scanner stderr;
  proof remains 9/9 exact.

## Module boundaries

- `src/model.rs`: pure owners/groups/selection/grouping math.
- `src/index.rs`: JSONL v2 schema (v1 read compatibility), validation,
  compact/pretty writers, atomic file writer.
- `src/optimize.rs`: pure fewest-snapshots freed-space optimizer (data bytes).
- `src/btrfs/`: `ioctl`, `tree_search`, `decode`, `roots`, `scan` (low-level
  read-only Btrfs access; `scan` adds `CompactOwners`/`OwnerSetInterner` and
  the streaming grouped scanner `scan_grouped`/`GroupedScan` behind
  `Btrfs::scan_grouped`), `metadata.rs` (tree-block extent attribution),
  `detail.rs` (per-file path/data attribution).
- `src/snapshot/`: Snapper config/info.xml parsers + `snapper.rs`, Timeshift
  config/info.json parsers + `timeshift.rs`, shared resolver trait/error
  boundary; future managers add a separate module.
- `src/scan.rs`: orchestration from mountpoint + Snapper/Timeshift configs to
  `Index`.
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
  | snapper-single-1 | {1} | 147,456 | 147,456 | 0 | 16,384 | 0 |
  | snapper-single-2 | {2} | 16,384 | 16,384 | 0 | 16,384 | 0 |
  | snapper-single-3 | {3} | 20,480 | 20,480 | 0 | 16,384 | 0 |
  | snapper-pair-1-2 | {1,2} | 180,224 | 180,224 | 0 | 32,768 | 0 |
  | snapper-all | {1,2,3} | 258,048 | 258,048 | 0 | 49,152 | 0 |

  All cases reported `unexplained_data_bytes = 32,768` (the out-of-scope
  nested subvolume) and passed the scanner read-only check (usage and
  generation unchanged). Fixture baseline data used was 438,272 bytes;
  accounted scoped data was 405,504 bytes. Re-run after hardening (v0.2):
  still 5/5 exact.
- **v0.3 Timeshift proof run (2026-12-29, VM `lastref-proof`):** `mise run
  proof` now runs 5 Snapper + 4 Timeshift cases = **9/9 exact 0-byte matches**.
  Timeshift fixtures use a real layout: top-level `subvolid=5` mount storing
  `timeshift-btrfs/snapshots`, separate `@` and `@home` mounts, writable
  snapshot roots (`btrfs subvolume snapshot` without `-r`), `timeshift.json`
  in a temp config (file and directory forms), and `info.json` metadata whose
  UTC `created` epochs intentionally differ from the wall-clock directory
  names; each snapshot has writable `@` and `@home` roots and is selected by
  grouping all roots with the same `(manager, config, display_name)`:

  | Case | Selection | Predicted | Actual data delta | Diff | Metadata delta | Unexplained |
  | --- | --- | ---: | ---: | ---: | ---: | ---: |
  | timeshift-single-1 | {1} | 180,224 | 180,224 | 0 | 32,768 | 32,768 |
  | timeshift-single-2 | {2} | 32,768 | 32,768 | 0 | 32,768 | 32,768 |
  | timeshift-pair-1-2 | {1,2} | 262,144 | 262,144 | 0 | 65,536 | 32,768 |
  | timeshift-all | {1,2,3} | 413,696 | 413,696 | 0 | 98,304 | 32,768 |

  All Timeshift cases also validate live/snapshot root ids against
  `btrfs inspect-internal rootid`, `timeshift:...` ids, UTC timestamps from
  `created`, source roots, totals, `stale=false`, exact unexplained bytes,
  and isolation from Snapper discovery; read-only checks and cleanup
  (including SIGTERM mid-fixture) passed.
- **v0.5 metadata/detail validation (2026-12-29):**
  - Proof harness updated to validate index v2: metadata group sums,
    `accounted_metadata_bytes + unexplained_metadata_bytes ==
    metadata_used_bytes` when not stale, and file record invariants. All 9
    cases still pass exact 0-byte data deltas; `snapper-single-1` runs with
    `--detail` and validates 33 file records including live root
    `/plain.bin` = 65,536 bytes.
  - Metadata module on a 1 GiB skinny-metadata VM fixture (live 256 +
    snapshots 257/258, nodesize 4096): 1489 metadata items, 1576 inline refs,
    `allocated_bytes_total = 6,098,944` matching extent-tree bytes used
    exactly; SPACE_INFO metadata used 6,094,848 (known one-block difference);
    attributed 1455 extents / 5,959,680 bytes with groups `[256]`,
    `[256,257]`, `[256,257,258]`, `[256,258]`, `[257]`, `[258]`; 34 internal
    out-of-scope extents (139,264 bytes) excluded. Non-skinny fixture (`-O
    ^skinny-metadata`, nodesize 16384): 15 tree-block EXTENT_ITEMs,
    `allocated_bytes_total = 245,760`, attributed 6 extents / 98,304 bytes,
    9 internal out-of-scope extents excluded.
  - Detail module on a real VM fixture with nested dirs, hardlinks, sparse and
    inline files, compressed file and snapshot: 8 files with data / 10 path
    entries (`/a/b/data.bin`, `/hardlink.bin` both 16,384 shared bytes;
    `/compressed.bin` 4,096 on-disk; snapshot `/snap-only.bin` 8,192
    exclusive; inline/hole skipped; nested subvolume absent).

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
    referenced extents without a matching extent item during the pass. v0.2
    now retries up to 3 total attempts before returning a stale index; no
    writes were made by the scanner.
- **Timeshift real-layout validation (VM, 2026-12-29):** with a real
  `timeshift 24.01.1` package installed and a throwaway loopback Btrfs image,
  discovery wired to the real `Btrfs::subvol_info` resolver found live roots
  256/257 (`@`/`@home`) and snapshot roots 258/259 (`@`/`@home`, parent id 5)
  with 0 warnings, parent UUIDs populated, and `info.json` `created` epoch
  resolving to UTC despite local wall-clock directory names. Loop devices,
  mounts, and temp dirs cleaned afterward.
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

- UI/TUI integration in their own repositories.
- Multi-device/RAID physical accounting and additional snapshot managers
  (tracked as issues).
- Improving Timeshift discovery without a visible top-level mount (tracked as
  issue).
- Inline file data and system data attribution; deeper per-file freeing math
  (current detail records carry per-root bytes and exclusive/shared split;
  folding by folder prefix is left to UI consumers).
- Exhaustive metadata attribution of blocks shared with out-of-scope/internal
  trees (currently excluded into unexplained metadata rather than guessed).
