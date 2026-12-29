# M3 throwaway-image proof harness

`scripts/proof.py` is the acceptance oracle for the v0.1 data-extent accounting
(`lastref-core` issue #14). It creates a disposable Btrfs image for **every**
selection case, builds a deterministic Snapper-style fixture, runs
`lastref scan`, then independently deletes exactly the selected snapshots and
compares the index's predicted freed data bytes with the actual filesystem
Data-used delta.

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

## What the fixture contains

Each case starts from a fresh 1 GiB sparse image (`mkfs.btrfs`, loop-mounted at a
unique temp mountpoint with `compress=zstd:3,noatime`). A temporary Snapper
config directory contains:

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

## Selection cases

Every case rebuilds the fixture on a **fresh image** so actual deletion deltas
are independent and there is no accumulation between cases:

| Case | Selected snapshots |
| --- | --- |
| `single-1` | `{1}` |
| `single-2` | `{2}` |
| `single-3` | `{3}` |
| `pair-1-2` | `{1, 2}` |
| `all` | `{1, 2, 3}` |

For each case the harness:

1. Measures a stabilized baseline with `btrfs filesystem usage -b` (Data,
   Metadata, System) after `sync` / `btrfs filesystem sync`, and records the
   on-disk superblock generation.
2. Runs `lastref scan --mountpoint <mnt> --snapper-config-dir <configs>
   --output <index.jsonl>`.
3. Re-measures usage/generation and fails if the scanner changed the
   filesystem in any way (read-only verification).
4. Parses and strictly validates the JSONL v1 index (schema/fields, owner
   consistency, group ordering/dedup, totals arithmetic, `stale=false`).
5. Verifies the scanner's root ids match `btrfs inspect-internal rootid` for
   live root and snapshots 1/2/3, and that only those four roots are owners
   (nested `.snapshots` and `nested` roots are not owners). It also checks the
   header `uuid` against the on-disk fsid and `totals.{data,metadata,system}`
   against the measured baseline usage.
6. Computes predicted freed bytes from the index groups:

   ```text
   freed_bytes(S) = sum(group.bytes for group in groups
                        if group.owners is non-empty
                        and every owner in group.owners is a snapshot in S)
   ```

   Live roots are never selectable, so any group containing a live root is
   never predicted as freed.
7. Deletes exactly the selected snapshot subvolumes with
   `btrfs subvolume delete --commit-after`, waits for async cleaner completion
   and stable usage/generation, and measures usage again.
8. Compares predicted freed bytes with the independent actual
   `Data used before - Data used after`. Metadata and System deltas are
   reported separately and are not part of the prediction (`unexplained` in
   the table is the index header's `unexplained_data_bytes`, here the 32 KiB
   nested-subvolume data).

It also verifies the live source root still exists and is still the same root id
after deletion; the harness never deletes the live source root.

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
`deletion stabilized`, `result`), followed by a table:

```text
Proof report (data delta = Data used before - after; positive means freed bytes)
Case        Selection      Predicted       Actual       Diff    MetaDelta   SysDelta  Unexplained Result
--------------------------------------------------------------------------------------------------------------------
single-1    {1}              147,456      147,456          0       16,384          0       32,768 PASS
...
--------------------------------------------------------------------------------------------------------------------
RESULT: PASS (5/5 cases exact 0-byte match)
```

The exact byte values depend on Btrfs compression allocation but the
predicted and actual columns must agree. Exit code is 0 only when all cases pass
(exact or explicitly tolerated under-promise); any mismatch/failure returns
non-zero. With the fixture mechanics plumbing run (temporary M0 probe as a
mock, not a scanner proof), all five cases were exact zero-difference on the
VM with `single-1=147,456`, `single-2=16,384`, `single-3=20,480`,
`pair-1-2=180,224`, `all=258,048` freed Data bytes and `unexplained=32,768`.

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

## Cleanup and failure handling

The fixture registers every image, temp mountpoint, loop device, and config
directory. Cleanup runs on normal completion, on any exception, and on
`SIGINT`/`SIGTERM`/`SIGHUP` (unmount, loop detach, remove temp directories and
images). If an unmount or loop detach somehow fails, the temp directory is
preserved rather than recursively deleting a mounted filesystem, and a warning
is printed. The host orchestrator also removes the remote upload directory in
its `EXIT` trap.

## Recorded M3 run (2026-12-29)

`mise run proof` passed on VM `lastref-proof` (Ubuntu 24.04.5, kernel
6.8.0-155, btrfs-progs 6.6.3) with 5/5 cases matching exactly (0-byte data
difference):

| Case | Selection | Predicted | Actual data delta | Diff | Metadata delta |
| --- | --- | ---: | ---: | ---: | ---: |
| single-1 | {1} | 147,456 | 147,456 | 0 | 16,384 |
| single-2 | {2} | 16,384 | 16,384 | 0 | 16,384 |
| single-3 | {3} | 20,480 | 20,480 | 0 | 16,384 |
| pair-1-2 | {1,2} | 180,224 | 180,224 | 0 | 32,768 |
| all | {1,2,3} | 258,048 | 258,048 | 0 | 49,152 |

All cases reported `unexplained_data_bytes = 32,768` (the out-of-scope nested
subvolume) and passed the scanner read-only check (usage and generation
unchanged). Re-run after the v0.2.0 hardening changes (bounded stale retries +
compact grouped scanner): still 5/5 exact 0-byte match. If any future case
fails, inspect the index groups and the real versus predicted bytes before
accepting; do not widen the tolerance silently. The 4 KiB ceiling is the
tentative hard cap, with exact 0-byte matches expected on this crafted fixture.
