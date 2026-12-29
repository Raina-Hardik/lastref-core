# lastref-core

Core scanner and extent-sharing engine for lastref, a read-only Btrfs
snapshot space explorer.

lastref answers one question: if I delete these snapshots, how much space do
I get back? Snapshots share data, so the space freed by deleting several is
not the sum of their individual sizes. lastref-core scans the filesystem
once, records which snapshots reference each extent, and lets the UI or TUI
compute the freed space for any selection without rescanning.

## Status

v0.5.0 — read-only Snapper + Timeshift Btrfs snapshot scanner with bounded
stale-scan retries, a compact grouped extent scanner (~7× lower peak memory
than v0.1 on a real root filesystem), explicit unscanned-subvolume accuracy
warnings, metadata extent attribution, optional per-file/folder detail records
(`--detail`), and a pure fewest-snapshots freed-space optimizer. The proof
harness on throwaway Btrfs images matches predicted freed data bytes against
actual `Data used` deltas exactly (0 bytes difference across all 9 Snapper +
Timeshift cases) and validates index v2 metadata accounting and detail output.

## Scope

- Read-only. It never deletes snapshots or subvolumes; it only reports.
- Runs as a root-only scanner (`CAP_SYS_ADMIN` is required for Btrfs tree
  search) and writes an index to a file or stdout, so it works over SSH.
- Snapshot managers: **Snapper** and **Timeshift** (Btrfs mode). Other
  managers are deferred; Timeshift rsync mode is skipped with a warning.
  Timeshift multi-root snapshots (`@` + `@home`) are represented as one
  `Snapshot` entry per physical Btrfs root sharing the same `manager`,
  `config`, `display_name`, and `timestamp`; select/group them together when
  deleting that Timeshift snapshot.
- Single-device Btrfs logical allocated bytes are accounted. Multi-device /
  RAID physical-space accounting is out of scope for v0.5.
- Data extents and metadata tree-block extents are attributed to owner roots.
  Inline data, system data, and extents shared with out-of-scope subvolumes
  are reported separately in unexplained/metadata/system buckets rather than
  claimed as freed snapshot data.
- Linux only: ≥ 5.15 expected, glibc and musl (including Alpine), x86_64 and
  aarch64.

## How it works

1. Reads Snapper configs from `/etc/snapper/configs/*` and
   `<SUBVOLUME>/.snapshots/<num>/info.xml`, and Timeshift config
   `/etc/timeshift/timeshift.json` plus
   `<top-level>/timeshift-btrfs/snapshots/<dir>/info.json`, directly (no
   `snapper`/`timeshift` CLI or daemon).
2. Resolves the configured live source roots and snapshot paths to Btrfs
   root ids via `GET_SUBVOL_INFO` ioctls, mountinfo, and the root tree,
   independent of any hardcoded subvolume layout. Resolved paths must belong
   to the scanned filesystem UUID.
3. Scans `EXTENT_DATA` items in only those Snapper/Timeshift-visible roots,
   collects referenced `bytenr`s once, then streams the Btrfs extent tree in
   one pass to resolve allocated data-extent lengths and flags. A separate
   streaming pass attributes metadata tree-block extents (direct
   `TREE_BLOCK_REF` roots plus transitive `SHARED_BLOCK_REF` parents).
4. Groups data and metadata extents by identical owner root-id sets and
   writes a versioned JSONL v2 index (header + group/metadata_group records,
   plus optional `file` detail records with `--detail`).

The freed-space formula for a selected set `S` of snapshot root ids is:

```
freed_bytes(S) = sum(group.bytes for group in groups
                     if group.owners is non-empty
                     and every owner in group.owners is a snapshot in S)
```

Live source roots are never selectable. A group is freed only when all of its
owners are selected snapshots.

## Usage

Build:

```bash
cargo build --release
# binary at target/release/lastref
```

Scan the filesystem mounted at `/` as root:

```bash
# Pretty-print the index to stdout (no files written)
sudo ./target/release/lastref scan --mountpoint /

# Write compact JSONL atomically to a file
sudo ./target/release/lastref scan --mountpoint / --output /var/tmp/lastref-index.jsonl

# Explicit compact JSONL to stdout (for SSH piping)
sudo ./target/release/lastref scan --mountpoint / --output -

# Include per-file detail records (larger index; paths are subvolume-relative)
sudo ./target/release/lastref scan --mountpoint / --detail --output /var/tmp/lastref-index.jsonl

# Read-only dry run: never creates or overwrites an output file
sudo ./target/release/lastref --dry-run scan --mountpoint / --output /some/file
```

Options:

- `--mountpoint PATH` — Btrfs mount to scan (default `/`).
- `--output FILE` — write compact JSONL atomically (temp file in the same
  directory, then rename). `-` means compact JSONL to stdout.
- `--snapper-config-dir DIR` — Snapper config directory (default
  `/etc/snapper/configs`); useful for tests/overrides.
- `--timeshift-config PATH` — Timeshift config file or directory (default
  `/etc/timeshift/timeshift.json`); legacy `/etc/timeshift.json` is used as
  a fallback. If the default config is absent and no legacy config exists,
  Timeshift discovery is skipped silently; an explicit missing path warns.
- `--detail` — include per-file data attribution records (`root_id`, absolute
  path within the subvolume, deduplicated allocated bytes, exclusive/shared
  byte split) in the index. Opt-in because real filesystems can have very
  large file lists.
- `--dry-run` — reserved global flag; prevents all file writes and still scans
  and pretty-prints to stdout.
- `--help`, `--version`.

Without `--output`, the index is pretty-printed to stdout and still works
with `jq`. Errors go to stderr with a non-zero exit code; no partial success
is claimed. No delete/apply/prune command exists.

### Index format (JSONL v2)

Line 1 is a header record:

```json
{"kind":"header","format":"lastref-index","version":2,"scanned_at":"2026-12-29T12:00:00Z","filesystem":{"uuid":"...","mountpoint":"/","generation_start":42,"generation_end":42,"stale":false},"snapshots":[...],"live_roots":[{"root_id":256,"path":"/"}],"totals":{"accounted_data_bytes":12288,"unexplained_data_bytes":4096,"data_used_bytes":16384,"metadata_used_bytes":2048,"system_used_bytes":64,"accounted_metadata_bytes":1024,"unexplained_metadata_bytes":1024}}
```

Following lines are data/metadata groups and optional file details:

```json
{"kind":"group","owners":[256,257],"bytes":4096}
{"kind":"metadata_group","owners":[256,257],"bytes":1024}
{"kind":"file","root_id":256,"path":"/var/file","bytes":8192,"exclusive_bytes":4096,"shared_bytes":4096}
```

v1 indexes (without `metadata_group`/`file` records and metadata totals
fields) are still readable and convert to v2 accounting with zero accounted
metadata and `unexplained_metadata_bytes = metadata_used_bytes`. v2 strict
validation rejects unknown fields/kinds, duplicate records, invalid sums, and
unknown versions.

`filesystem.stale` becomes `true` (with stderr warnings) if every bounded
scan attempt saw the filesystem generation change or extent metadata was
inconsistent. By default the scanner retries up to 3 total attempts to obtain
a clean point-in-time index; rerun on a quieter filesystem if it still reports
stale. Unknown newer format versions are rejected clearly.

### Library API (for UI/TUI)

`lastref-core` is also a library:

- `read_index_file(path)` / `read_index(reader)` — parse and validate JSONL v2
  (v1 indexes are accepted and converted).
- `Index::freed_bytes(selection)` — freed data bytes for any snapshot root-id
  selection; live roots are never selectable.
- `Index::freed_metadata_bytes(selection)` — same selection math over
  `metadata_groups` (reported separately from data).
- `Index::files` / `FileDetail` / `Index::has_detail()` — optional per-file
  detail records when the index was scanned with `--detail`; fold paths by
  directory prefix for folder views.
- `fewest_snapshots_to_free(&index, target_bytes)` — deterministic suggestion
  of the fewest snapshots freeing at least the target data bytes. Exact
  branch-and-bound by default (`exact: true`); if the node budget
  (`OptimizeOptions`) is exhausted it falls back to a deterministic greedy
  result with `exact: false`; unreachable targets return
  `OptimizeError::Unreachable` with the maximum freeable data bytes.
- `scan_mountpoint(..., detail)` — end-to-end read-only scan (root only);
  `detail = true` collects per-file detail records.

Timeshift snapshots with multiple roots (`@` + `@home`) share `manager`,
`config`, `display_name`, and `timestamp`; group them together for selection
and command display.

### XDG paths

v0.5 `scan` has no default output path: no file is written unless `--output`
is passed, and explicit `--output` paths are used literally. Future per-user
config/state/cache paths follow the XDG Base Directory specification under
`lastref/` (see `src/xdg.rs`); no legacy dot-directories are used.

## Limitations

- Only Snapper/Timeshift-visible roots are owners: configured live roots plus
  their snapshots. Unrelated subvolumes are not scanned or selectable.
- **Timeshift top-level visibility:** Timeshift stores snapshots under the
  Btrfs top-level subvolume at `timeshift-btrfs/snapshots/...`. Discovery
  needs that top-level tree (or a mount of `timeshift-btrfs` / its
  `snapshots` directory) visible in the mount namespace; if it is not, live
  roots are still discovered with a warning but Timeshift snapshots may be
  skipped for this version.
- **Timeshift snapshots are writable:** real Timeshift uses
  `btrfs subvolume snapshot` without `-r`, so Timeshift snapshot roots are
  accepted whether read-only or writable. Timeshift `info.json` `created`
  (Unix UTC) is authoritative; directory-name wall-clock fallback is warned
  and interpreted as UTC.
- **Out-of-scope sharing caveat:** if a scanned Snapper/Timeshift root shares
  an extent with a subvolume outside the manager scope (for example an
  unrelated subvolume with a reflink), lastref does not see that owner and can
  over-promise the space freed by deleting snapshots. Scans now emit a warning
  when unscanned user subvolumes exist (excluding placement parents such as
  `.snapshots`), and `unexplained_data_bytes` shows data the scan cannot
  explain. Keep an eye on unscanned subvolumes in real-world use.
- Metadata extents are attributed only when all owners are in the scanned
  scope: metadata blocks also referenced by internal Btrfs trees or
  out-of-scope subvolumes are excluded and counted in
  `unexplained_metadata_bytes` rather than claimed as freed. Inline file data
  (metadata-resident) and system data are not attributed.
- `--detail` file attribution is per subvolume root using `INODE_REF`/
  `INODE_EXTREF` path reconstruction: absolute-in-subvolume paths, hardlinks
  emitted per path, non-UTF-8 names lossily decoded, inline/hole data skipped,
  and per-file sums not equal to total accounted extents (shared extents count
  in each referencing file/root and hardlink paths repeat the file size).
  Detail is opt-in and can produce large indexes on real filesystems.
- Concurrent filesystem changes can make all bounded retry attempts stale;
  retries run up to 3 total attempts (re-running discovery, root validation
  and extent/detail/metadata scans) and then mark the index stale with warnings
  rather than waiting forever.
- Multi-device/RAID physical accounting is deferred.

## Development and proof

`mise` tasks:

- `mise run fmt` / `mise run lint` / `mise run test` / `mise run check`
- `mise run proof` — run the throwaway-image proof harness (VM or local root)
- `mise run tag vX.Y.Z` — tag and push a release from clean synchronized master

See [docs/proof.md](docs/proof.md) for proof details and
[docs/decisions.md](docs/decisions.md) for the design/decision log and
measured results.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option.
