# lastref-core

Core scanner and extent-sharing engine for lastref, a read-only Btrfs
snapshot space explorer.

lastref answers one question: if I delete these snapshots, how much space do
I get back? Snapshots share data, so the space freed by deleting several is
not the sum of their individual sizes. lastref-core scans the filesystem
once, records which snapshots reference each extent, and lets the UI or TUI
compute the freed space for any selection without rescanning.

## Status

v0.2.0 — usable read-only Snapper scanner with bounded stale-scan retries
and a compact grouped extent scanner (~7× lower peak memory than v0.1 on a
real root filesystem). The proof harness on a throwaway Btrfs image matches
predicted freed data bytes against actual `Data used` deltas exactly (0 bytes
difference across all tested selections).

## Scope (v0.1)

- Read-only. It never deletes snapshots or subvolumes; it only reports.
- Runs as a root-only scanner (`CAP_SYS_ADMIN` is required for Btrfs tree
  search) and writes an index to a file or stdout, so it works over SSH.
- Snapshot manager: **Snapper** only in v0.1. Timeshift is planned next.
- Single-device Btrfs logical allocated bytes are accounted. Multi-device /
  RAID physical-space accounting is out of scope for v0.1.
- Data extents are attributed exactly. Metadata, inline data, and data in
  out-of-scope subvolumes are reported separately as `unexplained` /
  `metadata` buckets, not claimed as freed snapshot data.
- Linux only: ≥ 5.15 expected, glibc and musl (including Alpine), x86_64 and
  aarch64.

## How it works

1. Reads Snapper configs from `/etc/snapper/configs/*` and
   `<SUBVOLUME>/.snapshots/<num>/info.xml` directly (no `snapper` CLI/daemon).
2. Resolves the configured live source root and snapshot paths to Btrfs root
   ids via `GET_SUBVOL_INFO` ioctls and the root tree, independent of any
   hardcoded subvolume layout.
3. Scans `EXTENT_DATA` items in only those Snapper-visible roots, collects
   referenced `bytenr`s once, then streams the Btrfs extent tree in one pass
   to resolve allocated data-extent lengths and flags.
4. Groups extents by identical owner root-id sets and writes a versioned
   JSONL index (header + group records).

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

# Read-only dry run: never creates or overwrites an output file
sudo ./target/release/lastref --dry-run scan --mountpoint / --output /some/file
```

Options:

- `--mountpoint PATH` — Btrfs mount to scan (default `/`).
- `--output FILE` — write compact JSONL atomically (temp file in the same
  directory, then rename). `-` means compact JSONL to stdout.
- `--snapper-config-dir DIR` — Snapper config directory (default
  `/etc/snapper/configs`); useful for tests/overrides.
- `--dry-run` — reserved global flag; prevents all file writes and still scans
  and pretty-prints to stdout.
- `--help`, `--version`.

Without `--output`, the index is pretty-printed to stdout and still works
with `jq`. Errors go to stderr with a non-zero exit code; no partial success
is claimed. No delete/apply/prune command exists.

### Index format (JSONL v1)

Line 1 is a header record:

```json
{"kind":"header","format":"lastref-index","version":1,"scanned_at":"2026-12-29T12:00:00Z","filesystem":{"uuid":"...","mountpoint":"/","generation_start":42,"generation_end":42,"stale":false},"snapshots":[...],"live_roots":[{"root_id":256,"path":"/"}],"totals":{"accounted_data_bytes":12288,"unexplained_data_bytes":4096,"data_used_bytes":16384,"metadata_used_bytes":2048,"system_used_bytes":64}}
```

Following lines are groups:

```json
{"kind":"group","owners":[256,257],"bytes":4096}
```

`filesystem.stale` becomes `true` (with stderr warnings) if every bounded
scan attempt saw the filesystem generation change or extent metadata was
inconsistent. By default the scanner retries up to 3 total attempts to obtain
a clean point-in-time index; rerun on a quieter filesystem if it still reports
stale. Unknown newer format versions are rejected clearly.

### XDG paths

v0.1 `scan` has no default output path: no file is written unless `--output`
is passed, and explicit `--output` paths are used literally. Future per-user
config/state/cache paths follow the XDG Base Directory specification under
`lastref/` (see `src/xdg.rs`); no legacy dot-directories are used.

## Limitations

- Only Snapper-visible roots are owners: configured live roots plus their
  snapshots. Unrelated subvolumes are not scanned or selectable.
- **Out-of-scope sharing caveat:** if a scanned Snapper root shares an extent
  with a subvolume outside the Snapper scope (for example an unrelated
  subvolume with a reflink), lastref does not see that owner and can
  over-promise the space freed by deleting snapshots. Keep an eye on
  unexplained buckets and unscanned subvolumes in real-world use.
- Metadata extents, inline data, and filesystem metadata are not attributed
  to snapshots in v0.1; `metadata_used_bytes` / `system_used_bytes` are
  reported separately and `unexplained_data_bytes` is the remainder of
  `data_used_bytes - accounted_data_bytes`.
- Concurrent filesystem changes can make all bounded retry attempts stale;
  v0.2 retries up to 3 total attempts (re-running discovery, root validation
  and extent scan) and then marks the index stale with warnings rather than
  waiting forever.
- Multi-device/RAID physical accounting and exact metadata attribution are
  deferred.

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
