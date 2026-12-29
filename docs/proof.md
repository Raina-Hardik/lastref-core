# M3 throwaway-image proof harness

`scripts/proof.py` is the acceptance oracle for the v0.1 data-extent accounting
(`lastref-core` issue #14) and Timeshift discovery (`lastref-core` issue #30).
It creates a disposable Btrfs image for **every** selection case, builds a
deterministic Snapper-style or Timeshift-style fixture, runs `lastref scan`,
then independently deletes exactly the selected snapshot roots and compares the
index's predicted freed data bytes with the actual filesystem Data-used delta.

`scripts/proof-vm.sh` is the host-side orchestrator used by `mise run proof`.
By default it builds a static x86_64-musl `lastref`, uploads it plus the guest
harness to the `lastref-proof` libvirt VM, runs the harness as root via
`sudo -n`, streams the output, cleans up the remote temporary directory, and
propagates the exit code.

## How to run

### Default: disposable VM

```bash
mise run proof
```

Requirements on the host:

- Docker (to build a static musl `lastref` in `rust:1-alpine`),
- `virsh` with access to `qemu:///system`,
- the VM SSH key at `/home/hardik/vms/lastref-proof/id_ed25519` (default).

The task starts `lastref-proof` if it is stopped, resolves its IPv4 address with
`virsh -c qemu:///system domifaddr lastref-proof --source lease`, waits for SSH
and passwordless sudo, uploads `scripts/proof.py` and the compiled binary into a
remote `/tmp/lastref-proof.XXXXXX` directory, runs the guest script, and removes
the remote directory on exit (including failure).

Override VM settings with environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `LASTREF_PROOF_VM_NAME` | `lastref-proof` | libvirt domain name |
| `LASTREF_PROOF_VM_URI` | `qemu:///system` | libvirt connection URI |
| `LASTREF_PROOF_VM_HOST` | resolved via `virsh domifaddr ... --source lease` | skip libvirt lookup and SSH to this host/IP |
| `LASTREF_PROOF_VM_USER` | `proof` | SSH user |
| `LASTREF_PROOF_VM_KEY` | `/home/hardik/vms/lastref-proof/id_ed25519` | SSH private key |
| `LASTREF_PROOF_VM_PORT` | `22` | SSH port |
| `LASTREF_PROOF_VM_BOOT_TIMEOUT` | `120` | seconds to wait for a DHCP lease |
| `LASTREF_PROOF_SSH_TIMEOUT` | `120` | seconds to wait for SSH readiness |
| `LASTREF_BIN` | unset (build musl) | host executable to upload/use instead of building |
| `LASTREF_PROOF_LOCAL` | unset | `1`/`true` to run locally instead of using the VM |

### Local mode / direct invocation as root

On a normal Linux host with root (or passwordless sudo) and `btrfs-progs`:

```bash
# Orchestrated local run; builds target/release/lastref unless LASTREF_BIN is set.
LASTREF_PROOF_LOCAL=1 mise run proof

# Direct guest-script invocation.
sudo LASTREF_BIN=target/release/lastref python3 scripts/proof.py
```

The guest harness itself resolves the binary from `LASTREF_BIN`, otherwise
`lastref` on `PATH`, otherwise `target/release/lastref` (and the musl build
path `target/proof-musl/x86_64-unknown-linux-musl/release/lastref`). It must
run as root.

### Development override / plumbing tests

`LASTREF_BIN=/path/to/executable` makes `mise run proof` upload that executable
instead of building. This is useful while the M2 scanner is still landing, for
example to test the harness plumbing with a throwaway mock placed only under
`/tmp`. **A mock/plumbing run is not a proof of the scanner.** Do not commit a
mock into this repository.

## Snapper fixture

Each Snapper case starts from a fresh 1 GiB sparse image (`mkfs.btrfs`,
loop-mounted at a unique temp mountpoint with `compress=zstd:3,noatime`). A
temporary Snapper config directory contains:

```text
snapper-configs/root:
  SUBVOLUME="<mount>/live"
  FSTYPE="btrfs"
```

Inside `<mount>/live`:

- `live` itself is the live source subvolume (root id 256 on this setup).
- `live/.snapshots` is a nested Btrfs subvolume (mode `0750`) containing
  `1/`, `2/`, `3/`, each with an `info.xml` (Snapper `single`, numeric `<num>`,
  UTC `<date>`, description, cleanup) and a read-only
  `.snapshots/<n>/snapshot` Btrfs snapshot created with
  `btrfs subvolume snapshot -r`.
- `live/nested` is a nested subvolume with 32 KiB of incompressible data. It
  is deliberately out of Snapper scope and is excluded from snapshot owners;
  its data shows up in the index's `unexplained_data_bytes` bucket.

All content is deterministic (seeded Python bytes / repeated text / zeros;
`cp --reflink=always`; `fallocate`; `sync`). The timeline:

| Stage | Operations |
| --- | --- |
| Before snapshot 1 | `plain.bin` 64 KiB incompressible + reflinks `shared.bin`, `dup.bin`; `comp.bin` 512 KiB zeros (zstd compressed); snapshot-1-only `unique1.txt` (compressed text), `prealloc1.bin` (`fallocate` 64 KiB prealloc), `partial1_origin.bin` + reflinked `partial1.bin` with a 4 KiB middle overwrite (partial refs), `hole1.bin` (4 KiB data at 0 and 64 KiB, sparse hole between), `tiny1.txt` (inline metadata); `shared12.bin` (present in snapshots 1+2), `shared123.bin` (present in 1+2+3); `mutate.bin` (32 KiB, mutated later); nested subvolume `nested/nested.bin` |
| Between 1 and 2 | Delete snapshot-1-only files; create `s2only.bin`; reflink `comp.bin` → `comp_mut.bin` and overwrite 4 KiB (partial compressed refs); overwrite `plain.bin` fully; partial overwrite `mutate.bin` at 8 KiB |
| Between 2 and 3 | Delete `shared12.bin`, `s2only.bin`; create `s3only.bin`; partial overwrite `mutate.bin` at 16 KiB |
| After snapshot 3 | Delete `shared123.bin`, `s3only.bin`, `comp_mut.bin`, `mutate.bin` so live diverges from all snapshots |

This produces groups freed by single snapshots, a pair, and all snapshots,
plus live-owned shared groups that must never be freed, plus compressed,
reflinked, partially referenced, preallocated, sparse/hole, and inline content.

The Snapper scan invokes the CLI without `--timeshift-config`, so the missing
default `/etc/timeshift/timeshift.json` is silently skipped; the index must
contain Snapper snapshots only and exactly the Snapper live root and snapshot
root ids (no cross-manager discovery).

## Timeshift fixture layout

Each Timeshift case also starts from a fresh 1 GiB sparse Btrfs image, mounted
realistically as three mounts of the same filesystem:

```text
<work>/top     <- loop device, -o compress=zstd:3,noatime,subvolid=5  (top-level root id 5)
<work>/rootfs  <- loop device, -o compress=zstd:3,noatime,subvol=/@
<work>/homefs  <- loop device, -o compress=zstd:3,noatime,subvol=/@home
```

This makes `/proc/self/mountinfo` show Btrfs mounts whose subvolume roots are
`/` (top-level), `/@`, and `/@home`, matching real Timeshift layouts. The
top-level mount contains:

```text
<top>/@                    live source subvolume (root id 256)
<top>/@home                live home source subvolume (root id 257)
<top>/@/nested             nested out-of-scope subvolume with 32 KiB data
<top>/timeshift-btrfs/snapshots/<YYYY-MM-DD_HH-MM-SS>/
  info.json                real Timeshift metadata shape
  @                        writable snapshot of live @ (no `-r`)
  @home                    writable snapshot of live @home (no `-r`)
```

The temporary Timeshift config directory contains `timeshift.json` with the
real string-valued config shape: `"btrfs_mode": "true"`,
`"include_btrfs_home": "true"`, `"backup_device_uuid"` set to the image fsid,
schedule/count fields, and `"exclude": ["/timeshift-btrfs/*"]`. The Snapper
config directory passed via `--snapper-config-dir` is an existing empty
directory, so Snapper discovery must return nothing and must not leak into the
Timeshift index.

Three Timeshift snapshots are created, each capturing both `@` and `@home`
(six physical snapshot roots grouped into three logical snapshots). Directory
names deliberately use local-ish wall-clock strings different from the UTC
`created` epoch seconds:

| Snapshot | Directory name | `info.json` `created` (UTC epoch) | Expected RFC 3339 UTC timestamp |
| --- | --- | ---: | --- |
| 1 | `2026-12-29_18-30-00` | `1798545600` | `2026-12-29T12:00:00Z` |
| 2 | `2026-12-29_19-45-00` | `1798549200` | `2026-12-29T13:00:00Z` |
| 3 | `2026-12-29_21-15-00` | `1798552800` | `2026-12-29T14:00:00Z` |

`info.json` also contains `type: "btrfs"`, `sys-uuid`, `comments`, `tags`,
`live: "false"`, and a `subvolumes` map listing both `@` and `@home`. Snapshot
roots are created with `btrfs subvolume snapshot` **without** `-r` because real
Timeshift snapshots are writable.

The Timeshift content timeline mirrors the Snapper coverage while adding
cross-root reflinks to force `(manager, config, display_name)` multi-root
grouping:

| Stage | Operations |
| --- | --- |
| Before snapshot 1 | In `@`: `plain.bin` 64 KiB + reflinks `shared.bin`, `dup.bin`; `comp.bin` 512 KiB zeros; `unique1.txt`; `prealloc1.bin`; partial/reflinked `partial1*`; sparse `hole1.bin`; `tiny1.txt`; `shared12.bin`; `shared123.bin`; `mutate.bin`; cross-root reflinks `cross1.bin`, `cross12.bin`, `cross123.bin` mirrored into `@home`; nested `nested/nested.bin`. In `@home`: `home_shared_all.bin`, `home_reflink_plain.bin` (reflink of `@`'s `plain.bin`), `home_unique1.bin`, `home_shared12.bin`, `home_shared123.bin`, `home_mutate.bin`, plus the home side of the cross-root reflinks |
| Between 1 and 2 | Delete snapshot-1-only files including `cross1.bin`/`home_cross1.bin`; create `s2only.bin` and `home_s2only.bin`; reflink `comp.bin` → `comp_mut.bin` + partial overwrite; overwrite `plain.bin` fully; partial overwrite `mutate.bin` and `home_mutate.bin` |
| Between 2 and 3 | Delete `shared12.bin`, `s2only.bin`, `cross12.bin` and home counterparts; create `s3only.bin`/`home_s3only.bin`; partial overwrite `mutate.bin` and `home_mutate.bin` |
| After snapshot 3 | Delete `shared123.bin`, `s3only.bin`, `comp_mut.bin`, `mutate.bin`, `cross123.bin` and home counterparts so live `@`/`@home` diverge from all snapshots |

The cross-root files have extents owned by both `@` and `@home` snapshot roots
for the selected snapshot subset; freeing them is only predicted correctly when
all roots in the Timeshift snapshot directory are selected together. The
nested subvolume inside `@` is out of Timeshift scope, so its 32 KiB remains in
`unexplained_data_bytes`.

## Selection cases

Every case rebuilds the fixture on a **fresh image** so actual deletion deltas
are independent and there is no accumulation between cases:

| Case | Manager | Selected snapshots |
| --- | --- | --- |
| `snapper-single-1` | Snapper | `{1}` |
| `snapper-single-2` | Snapper | `{2}` |
| `snapper-single-3` | Snapper | `{3}` |
| `snapper-pair-1-2` | Snapper | `{1, 2}` |
| `snapper-all` | Snapper | `{1, 2, 3}` |
| `timeshift-single-1` | Timeshift | snapshot dir 1 (`@` + `@home` roots) |
| `timeshift-single-2` | Timeshift | snapshot dir 2 (`@` + `@home` roots) |
| `timeshift-pair-1-2` | Timeshift | snapshot dirs 1 + 2 (all four roots) |
| `timeshift-all` | Timeshift | snapshot dirs 1 + 2 + 3 (all six roots) |

For Timeshift selection, all index snapshot entries sharing a snapshot
directory are grouped by `(manager, config, display_name, timestamp)` as the
Timeshift module docs require; selecting a snapshot means selecting every root
id in that group.

For each case the harness:

1. Measures a stabilized baseline with `btrfs filesystem usage -b` (Data,
   Metadata, System) after `sync` / `btrfs filesystem sync`, and records the
   on-disk superblock generation.
2. For Timeshift cases, first probes a scan without `--timeshift-config` (when
   the host has no default `/etc/timeshift/timeshift.json` or
   `/etc/timeshift.json`) and with the empty Snapper config dir: the default
   missing Timeshift config must be silently skipped, producing no snapshots,
   no live roots, no stale flag, and no Timeshift warning. The probe scan must
   also leave usage/generation unchanged.
3. Runs `lastref scan --mountpoint <top> --snapper-config-dir <configs>
   --timeshift-config <config-dir-or-file> --output <index.jsonl>` (the
   `--timeshift-config` argument alternates between the config directory and
   the `timeshift.json` file across cases to cover both accepted forms).
4. Re-measures usage/generation and fails if the scanner changed the
   filesystem in any way (read-only verification).
5. Parses and strictly validates the JSONL v2 index (schema/fields, owner
   consistency, data/metadata group ordering/dedup and sums, file record
   invariants, data and metadata totals arithmetic, `stale=false`, no
   unexpected scanner warnings; only the expected unscanned-subvolume warning
   is allowed on fixtures with nested out-of-scope roots).
   `snapper-single-1` also runs with `--detail` and verifies non-empty file
   records including live `/plain.bin` bytes.
6. Verifies root ids and metadata:
   - Snapper: `btrfs inspect-internal rootid` for the live root and snapshots
     1/2/3; only those four roots are owners; `.snapshots` and `nested` roots
     are not owners; only Snapper manager entries exist.
   - Timeshift: live root ids for `@` and `@home`; six snapshot root ids for
     the three directories; snapshot ids are
     `timeshift:timeshift:<dir>:<subvol>`; `config` is `timeshift`;
     timestamps are RFC 3339 UTC from `info.json` `created` (not directory
     names); descriptions come from `comments`; each directory forms one
     `(manager, config, display_name, timestamp)` group with both `@` and
     `@home` roots; `source_root_id` maps to the matching live root; only
     Timeshift manager entries exist. It also checks the header `uuid` against
     the on-disk fsid and `totals.{data,metadata,system}` against the measured
     baseline usage, and that `unexplained_data_bytes` equals the 32 KiB
     out-of-scope nested-subvolume data.
7. Computes predicted freed bytes from the index groups:

   ```text
   freed_bytes(S) = sum(group.bytes for group in groups
                        if group.owners is non-empty
                        and every owner in group.owners is a snapshot in S)
   ```

   Live roots are never selectable, so any group containing a live root is
   never predicted as freed.
8. Deletes exactly the selected snapshot subvolumes with
   `btrfs subvolume delete --commit-after` (Timeshift: both `@` and `@home`
   under each selected snapshot directory), waits for async cleaner completion
   and stable usage/generation, and measures usage again.
9. Compares predicted freed bytes with the independent actual
   `Data used before - Data used after`. Metadata and System deltas are
   reported separately and are not part of the prediction (`unexplained` in
   the table is the index header's `unexplained_data_bytes`, here the 32 KiB
   nested-subvolume data).

It also verifies the live source root(s) still exist and keep the same root id
after deletion, and that unselected snapshot roots remain intact. The harness
never deletes live source roots.

## Measurement, async deletion, and tolerance

- Primary measurement: `btrfs filesystem usage -b` parsed for `Data used`,
  `Metadata used`, `System used` with `LC_ALL=C` (fallback: `btrfs filesystem
  df -b`). `sync` / `btrfs filesystem sync` precedes measurements.
- **Async deletion pitfall (M0):** `btrfs subvolume delete` removes the
  directory immediately, but the data extents are freed asynchronously by the
  Btrfs cleaner. After `--commit-after` the harness runs
  `btrfs filesystem sync`, `btrfs subvolume sync -s 1`, then polls usage and
  superblock generation until both are unchanged for 3 consecutive polls
  (0.25 s apart; timeout `LASTREF_PROOF_TIMEOUT`, default 60 s). It fails if
  stabilization times out or Data used increases after deletion.
- **Tolerance:** target exact **0-byte** difference between predicted and
  actual freed data. Any over-promise (`predicted > actual`) fails, even by 1
  byte. An under-promise (`actual > predicted`) of up to 4096 bytes is accepted
  only with a loud warning and `PASS(tolerance)` status; anything larger fails.
  The report also shows metadata/system deltas and the unexplained bucket
  separately.

## Expected output

Progress lines stream per case (`fixture ready`, `baseline`, `index ok`,
`deletion stabilized`, `result`), followed by a table with Snapper and
Timeshift case names:

```text
Proof report (Snapper + Timeshift; data delta = Data used before - after; positive means freed bytes)
Case                Selection      Predicted       Actual       Diff    MetaDelta   SysDelta  Unexplained Result
----------------------------------------------------------------------------------------------------------------------------
snapper-single-1    {1}              147,456      147,456          0       16,384          0       32,768 PASS
...
timeshift-all       {1,2,3}          413,696      413,696          0       98,304          0       32,768 PASS
----------------------------------------------------------------------------------------------------------------------------
RESULT: PASS (9/9 cases exact 0-byte match)
```

The exact byte values depend on Btrfs compression allocation but the
predicted and actual columns must agree. Exit code is 0 only when all cases pass
(exact or explicitly tolerated under-promise); any mismatch/failure returns
non-zero.

## VM details

- Domain: `lastref-proof` under `qemu:///system` (Ubuntu 24.04.5, kernel
  6.8.0-155, x86_64, glibc 2.39, Python 3.12, btrfs-progs 6.6.3).
- User `proof` has `NOPASSWD` sudo; key `/home/hardik/vms/lastref-proof/id_ed25519`.
- If the VM is shut off, `scripts/proof-vm.sh` starts it and waits for a DHCP
  lease.
- The host builds with `docker run ... rust:1-alpine`:
  `apk add --no-cache build-base` then
  `cargo build --release --locked --target x86_64-unknown-linux-musl`
  (`CARGO_TARGET_DIR=/src/target/proof-musl`), producing a static PIE binary
  compatible with the VM's older glibc. Docker build dependencies are cached in
  the `lastref-proof-cargo-registry` volume.

## btrfs-progs 6.6.3 quirks observed on the VM

- `btrfs filesystem usage -b` prints per-profile lines such as
  `Data,single: Size:8388608, Used:266240 (3.17%)` and
  `Metadata,DUP: Size:53673984, Used:212992 (0.40%)`; the harness parses the
  `Used:` values by type (summing any repeated type lines) and falls back to
  `btrfs filesystem df -b` (`Data, single: total=..., used=...`).
- `btrfs filesystem usage -b -T` can print a non-root
  `WARNING: cannot read detailed chunk info...`; the harness uses plain
  `usage -b` and captures stdout/stderr separately. It also prints a nonsensical
  unsigned-underflow `Device slack` value on small sparse images; the harness
  ignores it.
- Async subvolume deletion needed care: calling `btrfs subvolume sync` before
  forcing a transaction commit waited for Btrfs's ~30 s auto-commit interval per
  case. Deleting with `--commit-after`, forcing `btrfs filesystem sync`, then
  `btrfs subvolume sync` and polling usage + superblock generation reduced
  stabilization to ~0.5 s per case while still accounting for the cleaner. Do
  not measure immediately after `btrfs subvolume delete` and a single `sync`.
- `info.xml` `<date>` is UTC without a timezone suffix (e.g.
  `2026-12-29 08:00:00`); the fixture uses fixed UTC dates and the scanner
  should normalize them explicitly.
- Multiple mounts of the same loop device (top-level `subvolid=5`, `@`,
  `@home`) work cleanly, and `btrfs subvolume delete --commit-after` can delete
  snapshot root subvolumes through the top-level mount for Timeshift roots.

## Cleanup and failure handling

The fixture registers every image, temp mountpoint, loop device, and config
directory. Cleanup runs on normal completion, on any exception, and on
`SIGINT`/`SIGTERM`/`SIGHUP`. Mounts are unmounted in reverse mount order so
Timeshift's `@`/`@home` child subvolume mounts are detached before the
top-level mount, then the loop device is detached and temp directories/images
are removed. If an unmount or loop detach somehow fails, the temp directory is
preserved rather than recursively deleting a mounted filesystem, and a warning
is printed. The host orchestrator also removes the remote upload directory in
its `EXIT` trap.

## Recorded v0.3 Timeshift proof run (2026-12-29)

`mise run proof` passed on VM `lastref-proof` (Ubuntu 24.04.5, kernel
6.8.0-155, btrfs-progs 6.6.3) with **9/9 cases matching exactly (0-byte data
difference)**: 5 Snapper cases plus 4 Timeshift cases.

| Case | Selection | Predicted | Actual data delta | Diff | Metadata delta |
| --- | --- | ---: | ---: | ---: | ---: |
| snapper-single-1 | {1} | 147,456 | 147,456 | 0 | 16,384 |
| snapper-single-2 | {2} | 16,384 | 16,384 | 0 | 16,384 |
| snapper-single-3 | {3} | 20,480 | 20,480 | 0 | 16,384 |
| snapper-pair-1-2 | {1,2} | 180,224 | 180,224 | 0 | 32,768 |
| snapper-all | {1,2,3} | 258,048 | 258,048 | 0 | 49,152 |
| timeshift-single-1 | dir 1 (`@`+`@home`) | 180,224 | 180,224 | 0 | 32,768 |
| timeshift-single-2 | dir 2 (`@`+`@home`) | 32,768 | 32,768 | 0 | 32,768 |
| timeshift-pair-1-2 | dirs 1+2 (4 roots) | 262,144 | 262,144 | 0 | 65,536 |
| timeshift-all | dirs 1+2+3 (6 roots) | 413,696 | 413,696 | 0 | 98,304 |

All cases reported `unexplained_data_bytes = 32,768` (the out-of-scope nested
subvolume), `system_delta = 0`, and passed the scanner read-only check (usage
and generation unchanged). Timeshift cases each also passed the default-missing
Timeshift config probe (silently skipped, no roots discovered, no warnings),
discovered exactly live roots `@=256` and `@home=257` plus the six snapshot
roots grouped into three directories, and accepted both config-directory and
config-file forms of `--timeshift-config`. Snapper cases discovered only their
Snapper roots and ignored the absent Timeshift config.

Cleanup was additionally validated on the VM: after the full run, after an
injected scanner failure, and after `SIGTERM` mid-case both during a Snapper
fixture and after Timeshift's top-level, `@`, and `@home` mounts were all
active. In every case no leftover `lastref-proof-*` mounts, loop devices, or
temp directories remained.

If any future case fails, inspect the index groups and the real versus
predicted bytes before accepting; do not widen the tolerance silently. The
4 KiB ceiling is the tentative hard cap, with exact 0-byte matches expected on
these crafted fixtures.
