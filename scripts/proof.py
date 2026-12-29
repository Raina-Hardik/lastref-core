#!/usr/bin/env python3
"""M3 throwaway-Btrfs proof harness for lastref-core (issues #14 and #30).

This script must run as root on a Linux host with btrfs-progs. It creates a
fresh disposable Btrfs image for every selection case, builds a deterministic
Snapper-style or Timeshift-style fixture, runs `lastref scan`, then deletes
exactly the selected snapshot roots and compares the index's predicted freed
data bytes with the actual Data-used delta reported by the filesystem.

The fixture, image, loop device, mounts, and temporary directories are always
cleaned up on success, failure, or signal.
"""

from __future__ import annotations

import atexit
import dataclasses
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

IMAGE_SIZE = 1024 * 1024 * 1024  # 1 GiB sparse image.
MOUNT_OPTIONS = "compress=zstd:3,noatime"
TOLERANCE_BYTES = 4096
SNAPSHOT_NUMS = (1, 2, 3)
SNAPSHOT_TIMES = {
    1: ("2026-12-29 08:00:00", "proof baseline"),
    2: ("2026-12-29 09:00:00", "proof mutations 1"),
    3: ("2026-12-29 10:00:00", "proof mutations 2"),
}
STABILIZE_TIMEOUT = float(os.environ.get("LASTREF_PROOF_TIMEOUT", "60"))


@dataclasses.dataclass(frozen=True)
class TimeshiftSnapshotSpec:
    num: int
    dir_name: str
    created_unix: int
    timestamp_utc: str
    comments: str


# Directory names use a local-ish wall-clock string deliberately different from
# the UTC `created` value so the harness verifies that info.json's `created`
# Unix epoch seconds are authoritative for RFC 3339 timestamps.
TIMESHIFT_SNAPSHOTS: Dict[int, TimeshiftSnapshotSpec] = {
    1: TimeshiftSnapshotSpec(
        1,
        "2026-12-29_18-30-00",
        1_798_545_600,
        "2026-12-29T12:00:00Z",
        "proof timeshift snapshot 1",
    ),
    2: TimeshiftSnapshotSpec(
        2,
        "2026-12-29_19-45-00",
        1_798_549_200,
        "2026-12-29T13:00:00Z",
        "proof timeshift snapshot 2",
    ),
    3: TimeshiftSnapshotSpec(
        3,
        "2026-12-29_21-15-00",
        1_798_552_800,
        "2026-12-29T14:00:00Z",
        "proof timeshift snapshot 3",
    ),
}
TIMESHIFT_SUBVOLUMES = ("@", "@home")
TIMESHIFT_NESTED_BYTES = 32 * 1024
TIMESHIFT_CONFIG_LABEL = "timeshift"


@dataclasses.dataclass(frozen=True)
class CaseSpec:
    name: str
    manager: str
    selection: Tuple[int, ...]


CASES: List[CaseSpec] = [
    CaseSpec("snapper-single-1", "snapper", (1,)),
    CaseSpec("snapper-single-2", "snapper", (2,)),
    CaseSpec("snapper-single-3", "snapper", (3,)),
    CaseSpec("snapper-pair-1-2", "snapper", (1, 2)),
    CaseSpec("snapper-all", "snapper", (1, 2, 3)),
    CaseSpec("timeshift-single-1", "timeshift", (1,)),
    CaseSpec("timeshift-single-2", "timeshift", (2,)),
    CaseSpec("timeshift-pair-1-2", "timeshift", (1, 2)),
    CaseSpec("timeshift-all", "timeshift", (1, 2, 3)),
]


class ProofError(RuntimeError):
    """Harness or scanner failure (not just a predicted/actual mismatch)."""


@dataclasses.dataclass(frozen=True)
class Usage:
    data: int
    metadata: int
    system: int


@dataclasses.dataclass(frozen=True)
class Sample:
    usage: Usage
    generation: int


@dataclasses.dataclass
class StabilizeResult:
    sample: Sample
    polls: int
    elapsed: float
    subvol_sync_ok: Optional[bool] = None


@dataclasses.dataclass
class CaseResult:
    name: str
    selection: Tuple[int, ...]
    predicted: int
    actual: int
    diff: int
    metadata_delta: int
    system_delta: int
    unexplained: int
    status: str
    detail: str = ""


def log(message: str) -> None:
    print(f"==> {message}", flush=True)


def run(
    cmd: Sequence[str],
    *,
    check: bool = True,
    timeout: Optional[float] = None,
    echo: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a command with a stable C locale for output parsing."""
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        result = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise ProofError(f"required command not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProofError(
            f"command timed out after {timeout}s: {' '.join(map(str, cmd))}"
        ) from exc
    if echo and result.stdout:
        print(result.stdout, end="", flush=True)
    if check and result.returncode != 0:
        rendered = " ".join(map(str, cmd))
        raise ProofError(
            f"command failed (exit {result.returncode}): {rendered}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


# ---------------------------------------------------------------------------
# Image/mount lifecycle and cleanup
# ---------------------------------------------------------------------------

_active_fixtures: List["Fixture"] = []
_cleaning_up = False


def _cleanup_all_fixtures() -> None:
    global _cleaning_up
    if _cleaning_up:
        return
    _cleaning_up = True
    try:
        for fixture in list(_active_fixtures):
            try:
                fixture.cleanup()
            except Exception as exc:  # keep cleaning other fixtures
                print(
                    f"warning: cleanup of {fixture.workdir} failed: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
    finally:
        _cleaning_up = False


def _handle_signal(signum: int, _frame: object) -> None:
    # Turn SIGINT/SIGTERM/SIGHUP into a normal unwind so context managers and
    # atexit cleanup run (unmount, detach loop, remove temp files).
    raise SystemExit(128 + signum)


class Fixture:
    def __init__(self, label: str, *, manager: str = "snapper") -> None:
        tmp_parent = os.environ.get("LASTREF_PROOF_TMPDIR") or None
        self.manager = manager
        self.workdir = Path(
            tempfile.mkdtemp(prefix=f"lastref-proof-{label}-", dir=tmp_parent)
        )
        self.image = self.workdir / "fs.img"
        mount_dir_name = "mnt" if manager == "snapper" else "top"
        self.mountpoint = self.workdir / mount_dir_name
        self.mountpoint.mkdir()
        self.config_dir = self.workdir / "snapper-configs"
        self.index_path = self.workdir / "index.jsonl"
        self.probe_index_path = self.workdir / "probe-index.jsonl"
        self.loop_device: Optional[str] = None
        self.mountpoints: List[Path] = []
        self.cleaned = False
        if manager == "snapper":
            self.live = self.mountpoint / "live"
        else:
            self.top = self.mountpoint
            self.rootfs = self.workdir / "rootfs"
            self.rootfs.mkdir()
            self.homefs = self.workdir / "homefs"
            self.homefs.mkdir()
            self.timeshift_config_dir = self.workdir / "etc" / "timeshift"
            self.timeshift_config_path = self.timeshift_config_dir / "timeshift.json"
        _active_fixtures.append(self)

    def create_and_mount(self) -> None:
        # Sparse file; actual disk usage stays small.
        with open(self.image, "wb") as handle:
            handle.truncate(IMAGE_SIZE)
        run(["mkfs.btrfs", "-f", "-L", "lastref-proof", str(self.image)], timeout=120)
        loop = run(["losetup", "--find", "--show", str(self.image)], timeout=30)
        self.loop_device = loop.stdout.strip()
        if not self.loop_device:
            raise ProofError("losetup did not return a loop device")
        options = MOUNT_OPTIONS
        if self.manager == "timeshift":
            options = f"{MOUNT_OPTIONS},subvolid=5"
        self.mount_btrfs(self.mountpoint, options)

    def mount_btrfs(self, target: Path, options: str) -> None:
        if not self.loop_device:
            raise ProofError("cannot mount before attaching loop device")
        run(
            [
                "mount",
                "-t",
                "btrfs",
                "-o",
                options,
                self.loop_device,
                str(target),
            ],
            timeout=60,
        )
        self.mountpoints.append(target)

    @staticmethod
    def _is_mounted(target: Path) -> bool:
        try:
            return os.path.ismount(target)
        except OSError:
            return False

    def _loop_attached(self) -> bool:
        if not self.loop_device:
            return False
        result = run(["losetup", "-j", str(self.image)], check=False, timeout=15)
        return bool(result.stdout.strip())

    def cleanup(self) -> None:
        if self.cleaned:
            return
        self.cleaned = True
        keep_workdir = False
        try:
            # Unmount in reverse mount order so child subvolume mounts (`@`,
            # `@home`) are detached before their top-level superblock mount.
            for target in reversed(self.mountpoints):
                if not self._is_mounted(target):
                    continue
                unmounted = False
                for _ in range(5):
                    result = run(["umount", str(target)], check=False, timeout=30)
                    if result.returncode == 0 or not self._is_mounted(target):
                        unmounted = True
                        break
                    time.sleep(0.2)
                if not unmounted and self._is_mounted(target):
                    result = run(
                        ["umount", "-l", str(target)],
                        check=False,
                        timeout=30,
                    )
                    if result.returncode == 0 or not self._is_mounted(target):
                        unmounted = True
                if not unmounted:
                    keep_workdir = True
                    print(
                        f"warning: could not unmount {target}; preserving {self.workdir}",
                        file=sys.stderr,
                        flush=True,
                    )
            if self.loop_device:
                for _ in range(5):
                    if not self._loop_attached():
                        break
                    run(["losetup", "-d", self.loop_device], check=False, timeout=15)
                    if not self._loop_attached():
                        break
                    time.sleep(0.2)
                if self._loop_attached():
                    keep_workdir = True
                    print(
                        f"warning: could not detach {self.loop_device}; preserving {self.workdir}",
                        file=sys.stderr,
                        flush=True,
                    )
        finally:
            if not keep_workdir:
                shutil.rmtree(self.workdir, ignore_errors=True)
            if self in _active_fixtures:
                _active_fixtures.remove(self)

    def __enter__(self) -> "Fixture":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.cleanup()


def sync_fixture(fx: Fixture) -> None:
    os.sync()
    run(["btrfs", "filesystem", "sync", str(fx.mountpoint)], timeout=60)


# ---------------------------------------------------------------------------
# Fixture construction
# ---------------------------------------------------------------------------


def deterministic_bytes(seed: int, size: int) -> bytes:
    rng = random.Random(seed)
    if hasattr(rng, "randbytes"):
        return rng.randbytes(size)
    return bytes(rng.getrandbits(8) for _ in range(size))


def compressible_text(seed: int, size: int) -> bytes:
    line = (
        f"lastref proof fixture deterministic line seed={seed:04d} "
        "the quick brown fox jumps over the lazy dog\n"
    ).encode()
    copies = (size // len(line)) + 1
    return (line * copies)[:size]


def write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def reflink(source: Path, dest: Path) -> None:
    run(["cp", "--reflink=always", str(source), str(dest)], timeout=30)


def partial_overwrite(path: Path, offset: int, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY)
    try:
        written = os.pwrite(fd, data, offset)
        if written != len(data):
            raise ProofError(
                f"short pwrite to {path}: wrote {written} of {len(data)} bytes"
            )
    finally:
        os.close(fd)


def create_sparse_file(path: Path, chunks: Sequence[Tuple[int, bytes]]) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        for offset, data in chunks:
            written = os.pwrite(fd, data, offset)
            if written != len(data):
                raise ProofError(
                    f"short pwrite to {path}: wrote {written} of {len(data)} bytes"
                )
    finally:
        os.close(fd)


def btrfs_rootid(path: Path) -> int:
    result = run(["btrfs", "inspect-internal", "rootid", str(path)], timeout=30)
    try:
        return int(result.stdout.strip())
    except ValueError as exc:
        raise ProofError(f"could not parse rootid for {path}: {result.stdout!r}") from exc


def make_snapshot(fx: Fixture, num: int) -> None:
    date_text, description = SNAPSHOT_TIMES[num]
    snap_dir = fx.live / ".snapshots" / str(num)
    snap_dir.mkdir(parents=True)
    info = (
        '<?xml version="1.0"?>\n'
        "<snapshot>\n"
        "  <type>single</type>\n"
        f"  <num>{num}</num>\n"
        f"  <date>{date_text}</date>\n"
        f"  <description>{description}</description>\n"
        "  <cleanup>timeline</cleanup>\n"
        "</snapshot>\n"
    )
    info_path = snap_dir / "info.xml"
    info_path.write_text(info, encoding="utf-8")
    os.chmod(info_path, 0o644)
    sync_fixture(fx)
    run(
        [
            "btrfs",
            "subvolume",
            "snapshot",
            "-r",
            str(fx.live),
            str(snap_dir / "snapshot"),
        ],
        timeout=60,
    )


def build_fixture(fx: Fixture) -> None:
    """Create the deterministic Snapper-style fixture on a fresh image."""
    fx.create_and_mount()

    fx.config_dir.mkdir(mode=0o755)
    config_path = fx.config_dir / "root"
    config_path.write_text(
        f'# lastref proof fixture Snapper config\nSUBVOLUME="{fx.live}"\nFSTYPE="btrfs"\n',
        encoding="utf-8",
    )
    os.chmod(config_path, 0o640)

    run(["btrfs", "subvolume", "create", str(fx.live)], timeout=30)
    snapshots_subvol = fx.live / ".snapshots"
    run(["btrfs", "subvolume", "create", str(snapshots_subvol)], timeout=30)
    os.chmod(snapshots_subvol, 0o750)
    nested = fx.live / "nested"
    run(["btrfs", "subvolume", "create", str(nested)], timeout=30)

    # --- pre-snapshot-1 content -------------------------------------------
    # Uncompressed/incompressible data, reflink-shared across live/snapshots.
    write_file(fx.live / "plain.bin", deterministic_bytes(1001, 64 * 1024))
    reflink(fx.live / "plain.bin", fx.live / "shared.bin")
    reflink(fx.live / "plain.bin", fx.live / "dup.bin")

    # zstd-compressed data (zeros/compressible text) under compress=zstd:3.
    write_file(fx.live / "comp.bin", b"\x00" * (512 * 1024))

    # Present in snapshot 1 only, deleted before snapshot 2.
    write_file(fx.live / "unique1.txt", compressible_text(2001, 64 * 1024))
    prealloc = fx.live / "prealloc1.bin"
    prealloc.touch()
    run(["fallocate", "-l", "65536", str(prealloc)], timeout=30)

    origin = fx.live / "partial1_origin.bin"
    partial = fx.live / "partial1.bin"
    write_file(origin, deterministic_bytes(1004, 64 * 1024))
    reflink(origin, partial)
    partial_overwrite(partial, 16 * 1024, deterministic_bytes(1005, 4 * 1024))

    create_sparse_file(
        fx.live / "hole1.bin",
        [
            (0, deterministic_bytes(1006, 4 * 1024)),
            (64 * 1024, deterministic_bytes(1007, 4 * 1024)),
        ],
    )
    write_file(fx.live / "tiny1.txt", b"hello inline\n")

    # Present in snapshots 1 and 2, deleted before snapshot 3.
    write_file(fx.live / "shared12.bin", deterministic_bytes(1002, 16 * 1024))
    # Present in snapshots 1, 2, and 3, deleted from live after snapshot 3.
    write_file(fx.live / "shared123.bin", deterministic_bytes(1003, 16 * 1024))

    # Partially overwritten across snapshots.
    write_file(fx.live / "mutate.bin", deterministic_bytes(1009, 32 * 1024))

    # Nested subvolume: excluded from Snapper snapshot scope by design.
    write_file(nested / "nested.bin", deterministic_bytes(1008, 32 * 1024))

    sync_fixture(fx)
    make_snapshot(fx, 1)

    # --- mutations between snapshot 1 and snapshot 2 ----------------------
    for name in (
        "unique1.txt",
        "prealloc1.bin",
        "partial1_origin.bin",
        "partial1.bin",
        "hole1.bin",
        "tiny1.txt",
    ):
        (fx.live / name).unlink()

    write_file(fx.live / "s2only.bin", deterministic_bytes(1010, 16 * 1024))
    reflink(fx.live / "comp.bin", fx.live / "comp_mut.bin")
    partial_overwrite(
        fx.live / "comp_mut.bin", 4 * 1024, deterministic_bytes(1011, 4 * 1024)
    )
    write_file(fx.live / "plain.bin", deterministic_bytes(1012, 64 * 1024))
    partial_overwrite(
        fx.live / "mutate.bin", 8 * 1024, deterministic_bytes(1013, 4 * 1024)
    )
    sync_fixture(fx)
    make_snapshot(fx, 2)

    # --- mutations between snapshot 2 and snapshot 3 ----------------------
    for name in ("shared12.bin", "s2only.bin"):
        (fx.live / name).unlink()

    write_file(fx.live / "s3only.bin", deterministic_bytes(1014, 16 * 1024))
    partial_overwrite(
        fx.live / "mutate.bin", 16 * 1024, deterministic_bytes(1015, 4 * 1024)
    )
    sync_fixture(fx)
    make_snapshot(fx, 3)

    # --- mutations after snapshot 3 (live diverges from all snapshots) ----
    for name in ("shared123.bin", "s3only.bin", "comp_mut.bin", "mutate.bin"):
        (fx.live / name).unlink()
    sync_fixture(fx)


def write_timeshift_config(fx: Fixture, fsid: str) -> None:
    fx.timeshift_config_dir.mkdir(parents=True, exist_ok=True)
    config = {
        "backup_device_uuid": fsid,
        "parent_device_uuid": "",
        "do_first_run": "false",
        "btrfs_mode": "true",
        "include_btrfs_home": "true",
        "include_btrfs_home_for_backup": "true",
        "stop_cron_emails": "true",
        "schedule_monthly": "false",
        "schedule_weekly": "false",
        "schedule_daily": "true",
        "schedule_hourly": "false",
        "schedule_boot": "true",
        "count_monthly": "2",
        "count_weekly": "3",
        "count_daily": "5",
        "count_hourly": "6",
        "count_boot": "5",
        "snapshot_size": "0",
        "snapshot_count": "0",
        "date_format": "%Y-%m-%d %H:%M:%S",
        "exclude": ["/timeshift-btrfs/*"],
        "exclude-apps": [],
    }
    fx.timeshift_config_path.write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )
    os.chmod(fx.timeshift_config_path, 0o644)


def make_timeshift_snapshot(fx: Fixture, num: int) -> None:
    spec = TIMESHIFT_SNAPSHOTS[num]
    snap_dir = fx.top / "timeshift-btrfs" / "snapshots" / spec.dir_name
    snap_dir.mkdir(parents=True, exist_ok=True)
    _, fsid = read_superblock_info(fx.image)
    live_root = btrfs_rootid(fx.rootfs)
    live_home = btrfs_rootid(fx.homefs)
    metadata = {
        "created": str(spec.created_unix),
        "sys-uuid": fsid,
        "sys-distro": "Ubuntu 24.04 LTS",
        "app-version": "24.01.1",
        "file_count": "12345",
        "tags": "ondemand",
        "comments": spec.comments,
        "live": "false",
        "type": "btrfs",
        "subvolumes": {
            "@": ["@", str(live_root), "4096", "2048", fsid],
            "@home": ["@home", str(live_home), "4096", "2048", fsid],
        },
    }
    info_path = snap_dir / "info.json"
    info_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    os.chmod(info_path, 0o644)
    sync_fixture(fx)
    # Real Timeshift snapshots are writable; intentionally omit `-r`.
    run(
        ["btrfs", "subvolume", "snapshot", str(fx.rootfs), str(snap_dir / "@")],
        timeout=60,
    )
    run(
        ["btrfs", "subvolume", "snapshot", str(fx.homefs), str(snap_dir / "@home")],
        timeout=60,
    )


def build_timeshift_fixture(fx: Fixture) -> None:
    """Create a deterministic Timeshift-style fixture on a fresh image."""
    fx.create_and_mount()

    # Snapper is present but has no configs: Timeshift discovery must stand alone.
    fx.config_dir.mkdir(mode=0o755)
    _, fsid = read_superblock_info(fx.image)
    write_timeshift_config(fx, fsid)

    # Top-level Btrfs root id 5. `@` and `@home` are mounted separately so
    # /proc/self/mountinfo shows their subvolume roots (`/@`, `/@home`).
    run(["btrfs", "subvolume", "create", str(fx.top / "@")], timeout=30)
    run(["btrfs", "subvolume", "create", str(fx.top / "@home")], timeout=30)
    run(["btrfs", "subvolume", "create", str(fx.top / "@" / "nested")], timeout=30)
    fx.mount_btrfs(fx.rootfs, f"{MOUNT_OPTIONS},subvol=/@")
    fx.mount_btrfs(fx.homefs, f"{MOUNT_OPTIONS},subvol=/@home")

    # --- pre-snapshot-1 content in @ and @home ----------------------------
    write_file(fx.rootfs / "plain.bin", deterministic_bytes(3001, 64 * 1024))
    reflink(fx.rootfs / "plain.bin", fx.rootfs / "shared.bin")
    reflink(fx.rootfs / "plain.bin", fx.rootfs / "dup.bin")
    write_file(fx.rootfs / "comp.bin", b"\x00" * (512 * 1024))
    write_file(fx.rootfs / "unique1.txt", compressible_text(3002, 64 * 1024))
    prealloc = fx.rootfs / "prealloc1.bin"
    prealloc.touch()
    run(["fallocate", "-l", "65536", str(prealloc)], timeout=30)
    origin = fx.rootfs / "partial1_origin.bin"
    partial = fx.rootfs / "partial1.bin"
    write_file(origin, deterministic_bytes(3003, 64 * 1024))
    reflink(origin, partial)
    partial_overwrite(partial, 16 * 1024, deterministic_bytes(3004, 16 * 1024))
    create_sparse_file(
        fx.rootfs / "hole1.bin",
        [
            (0, deterministic_bytes(3005, 4 * 1024)),
            (64 * 1024, deterministic_bytes(3006, 4 * 1024)),
        ],
    )
    write_file(fx.rootfs / "tiny1.txt", b"hello inline timeshift\n")
    write_file(fx.rootfs / "shared12.bin", deterministic_bytes(3007, 16 * 1024))
    write_file(fx.rootfs / "shared123.bin", deterministic_bytes(3008, 16 * 1024))
    write_file(fx.rootfs / "mutate.bin", deterministic_bytes(3009, 32 * 1024))

    # Cross-root reflinks test (config, display_name) multi-root grouping:
    # extents are owned by both @ and @home snapshot roots.
    for name, seed in (
        ("cross1.bin", 3101),
        ("cross12.bin", 3102),
        ("cross123.bin", 3103),
    ):
        write_file(fx.rootfs / name, deterministic_bytes(seed, 16 * 1024))
        reflink(fx.rootfs / name, fx.homefs / f"home_{name}")

    # Out-of-scope nested subvolume: its data must land in `unexplained`.
    write_file(
        fx.rootfs / "nested" / "nested.bin",
        deterministic_bytes(3201, TIMESHIFT_NESTED_BYTES),
    )

    write_file(fx.homefs / "home_shared_all.bin", deterministic_bytes(3301, 32 * 1024))
    reflink(fx.rootfs / "plain.bin", fx.homefs / "home_reflink_plain.bin")
    write_file(
        fx.homefs / "home_unique1.bin", compressible_text(3302, 32 * 1024)
    )
    write_file(fx.homefs / "home_shared12.bin", deterministic_bytes(3303, 16 * 1024))
    write_file(fx.homefs / "home_shared123.bin", deterministic_bytes(3304, 16 * 1024))
    write_file(fx.homefs / "home_mutate.bin", deterministic_bytes(3305, 16 * 1024))

    sync_fixture(fx)
    make_timeshift_snapshot(fx, 1)

    # --- mutations between snapshot 1 and snapshot 2 ----------------------
    for name in (
        "unique1.txt",
        "prealloc1.bin",
        "partial1_origin.bin",
        "partial1.bin",
        "hole1.bin",
        "tiny1.txt",
        "cross1.bin",
    ):
        (fx.rootfs / name).unlink()
    (fx.homefs / "home_unique1.bin").unlink()
    (fx.homefs / "home_cross1.bin").unlink()
    write_file(fx.rootfs / "s2only.bin", deterministic_bytes(3401, 16 * 1024))
    reflink(fx.rootfs / "comp.bin", fx.rootfs / "comp_mut.bin")
    partial_overwrite(
        fx.rootfs / "comp_mut.bin",
        4 * 1024,
        deterministic_bytes(3402, 4 * 1024),
    )
    write_file(fx.rootfs / "plain.bin", deterministic_bytes(3403, 64 * 1024))
    partial_overwrite(
        fx.rootfs / "mutate.bin",
        8 * 1024,
        deterministic_bytes(3404, 4 * 1024),
    )
    write_file(fx.homefs / "home_s2only.bin", deterministic_bytes(3405, 16 * 1024))
    partial_overwrite(
        fx.homefs / "home_mutate.bin",
        4 * 1024,
        deterministic_bytes(3406, 4 * 1024),
    )
    sync_fixture(fx)
    make_timeshift_snapshot(fx, 2)

    # --- mutations between snapshot 2 and snapshot 3 ----------------------
    for name in ("shared12.bin", "s2only.bin", "cross12.bin"):
        (fx.rootfs / name).unlink()
    for name in ("home_shared12.bin", "home_s2only.bin", "home_cross12.bin"):
        (fx.homefs / name).unlink()
    write_file(fx.rootfs / "s3only.bin", deterministic_bytes(3407, 16 * 1024))
    write_file(fx.homefs / "home_s3only.bin", deterministic_bytes(3408, 16 * 1024))
    partial_overwrite(
        fx.rootfs / "mutate.bin",
        16 * 1024,
        deterministic_bytes(3409, 4 * 1024),
    )
    partial_overwrite(
        fx.homefs / "home_mutate.bin",
        8 * 1024,
        deterministic_bytes(3410, 4 * 1024),
    )
    sync_fixture(fx)
    make_timeshift_snapshot(fx, 3)

    # --- mutations after snapshot 3 (live diverges from all snapshots) ----
    for name in ("shared123.bin", "s3only.bin", "comp_mut.bin", "mutate.bin", "cross123.bin"):
        (fx.rootfs / name).unlink()
    for name in (
        "home_shared123.bin",
        "home_s3only.bin",
        "home_mutate.bin",
        "home_cross123.bin",
    ):
        (fx.homefs / name).unlink()
    sync_fixture(fx)


# ---------------------------------------------------------------------------
# Measurement and stabilization
# ---------------------------------------------------------------------------


def _parse_usage_stdout(stdout: str) -> Optional[Usage]:
    sums = {"data": 0, "metadata": 0, "system": 0}
    seen: Set[str] = set()
    for line in stdout.splitlines():
        match = re.match(
            r"^\s*(Data|Metadata|System)(?:,[^:]*)?:\s*Size:\s*\d+\s*,\s*Used:\s*(\d+)",
            line,
        )
        if match:
            key = match.group(1).lower()
            sums[key] += int(match.group(2))
            seen.add(key)
    if seen == {"data", "metadata", "system"}:
        return Usage(sums["data"], sums["metadata"], sums["system"])
    return None


def _parse_df_stdout(stdout: str) -> Optional[Usage]:
    sums = {"data": 0, "metadata": 0, "system": 0}
    seen: Set[str] = set()
    for line in stdout.splitlines():
        match = re.match(
            r"^\s*(Data|Metadata|System)(?:,[^:]*)?:\s*total=\d+\s*,\s*used=(\d+)",
            line,
        )
        if match:
            key = match.group(1).lower()
            sums[key] += int(match.group(2))
            seen.add(key)
    if seen == {"data", "metadata", "system"}:
        return Usage(sums["data"], sums["metadata"], sums["system"])
    return None


def measure_usage(mountpoint: Path) -> Usage:
    result = run(["btrfs", "filesystem", "usage", "-b", str(mountpoint)], timeout=30)
    usage = _parse_usage_stdout(result.stdout)
    if usage is not None:
        return usage
    fallback = run(
        ["btrfs", "filesystem", "df", "-b", str(mountpoint)], timeout=30
    )
    usage = _parse_df_stdout(fallback.stdout)
    if usage is not None:
        return usage
    raise ProofError(
        "could not parse `btrfs filesystem usage -b` or `df -b` output; "
        f"usage stdout was:\n{result.stdout}\nusage stderr was:\n{result.stderr}"
    )


def read_superblock_info(image: Path) -> Tuple[int, str]:
    result = run(
        ["btrfs", "inspect-internal", "dump-super", "-f", str(image)], timeout=30
    )
    gen_match = re.search(r"^generation\s+(\d+)\s*$", result.stdout, re.M)
    fsid_match = re.search(
        r"^fsid\s+([0-9a-fA-F-]+)\s*$", result.stdout, re.M
    )
    if not gen_match:
        raise ProofError("could not parse superblock generation from dump-super")
    if not fsid_match:
        raise ProofError("could not parse superblock fsid from dump-super")
    return int(gen_match.group(1)), fsid_match.group(1).lower()


def read_generation(image: Path) -> int:
    return read_superblock_info(image)[0]


def stabilize_usage(
    fx: Fixture,
    *,
    after_delete: bool,
    timeout: float = STABILIZE_TIMEOUT,
    interval: float = 0.25,
    required_stable: int = 3,
) -> StabilizeResult:
    """Sync, wait for async deletion cleanup, and poll until usage+generation settle."""
    start = time.monotonic()
    subvol_sync_ok: Optional[bool] = None
    if after_delete:
        # `btrfs subvolume delete` removes the directory immediately but data
        # blocks are freed asynchronously by the cleaner. Force a transaction
        # commit first, wait for any remaining deletion requests, then poll
        # usage/generation until stable.
        sync_fixture(fx)
        result = run(
            ["btrfs", "subvolume", "sync", "-s", "1", str(fx.mountpoint)],
            check=False,
            timeout=timeout,
        )
        subvol_sync_ok = result.returncode == 0
        if not subvol_sync_ok:
            log(
                "warning: `btrfs subvolume sync` failed; relying on usage polling: "
                + (result.stderr.strip() or result.stdout.strip())
            )
    sync_fixture(fx)

    last_key: Optional[Tuple[int, int, int, int]] = None
    stable = 0
    polls = 0
    while True:
        if time.monotonic() - start > timeout:
            raise ProofError(
                f"filesystem usage/generation did not stabilize within {timeout:.1f}s"
            )
        usage = measure_usage(fx.mountpoint)
        generation, _fsid = read_superblock_info(fx.image)
        polls += 1
        key = (usage.data, usage.metadata, usage.system, generation)
        if key == last_key:
            stable += 1
        else:
            stable = 1
            last_key = key
        if stable >= required_stable:
            return StabilizeResult(
                Sample(usage, generation),
                polls,
                time.monotonic() - start,
                subvol_sync_ok,
            )
        time.sleep(interval)


# ---------------------------------------------------------------------------
# Index parsing/validation (mirrors the JSONL v2 schema)
# ---------------------------------------------------------------------------

HEADER_REQUIRED = {
    "kind",
    "format",
    "version",
    "scanned_at",
    "filesystem",
    "snapshots",
    "live_roots",
    "totals",
}
FILESYSTEM_KEYS = {
    "uuid",
    "mountpoint",
    "generation_start",
    "generation_end",
    "stale",
}
SNAPSHOT_REQUIRED = {"id", "root_id", "path", "manager", "display_name"}
SNAPSHOT_OPTIONAL = {
    "parent_root_id",
    "source_root_id",
    "parent_uuid",
    "config",
    "timestamp",
    "description",
}
LIVE_ROOT_KEYS = {"root_id", "path"}
TOTALS_KEYS = {
    "accounted_data_bytes",
    "unexplained_data_bytes",
    "data_used_bytes",
    "metadata_used_bytes",
    "system_used_bytes",
    "accounted_metadata_bytes",
    "unexplained_metadata_bytes",
}
GROUP_KEYS = {"kind", "owners", "bytes"}
METADATA_GROUP_KEYS = {"kind", "owners", "bytes"}
FILE_KEYS = {
    "kind",
    "root_id",
    "path",
    "bytes",
    "exclusive_bytes",
    "shared_bytes",
}


@dataclasses.dataclass
class IndexInfo:
    header: dict
    snapshots: List[dict]
    live_roots: List[dict]
    totals: dict
    groups: List[Tuple[Tuple[int, ...], int]]
    metadata_groups: List[Tuple[Tuple[int, ...], int]]
    files: List[dict]
    fsid: str = ""
    generation: int = 0


def _fail(line: int, message: str) -> ProofError:
    return ProofError(f"malformed index at line {line}: {message}")


def _check_object(value: object, context: str, line: int) -> dict:
    if not isinstance(value, dict):
        raise _fail(line, f"{context} must be a JSON object")
    return value


def _check_keys(
    obj: dict,
    required: Iterable[str],
    optional: Iterable[str],
    context: str,
    line: int,
) -> None:
    required_set = set(required)
    allowed = required_set | set(optional)
    missing = sorted(required_set - set(obj))
    if missing:
        raise _fail(line, f"{context} missing required field(s): {', '.join(missing)}")
    extra = sorted(set(obj) - allowed)
    if extra:
        raise _fail(line, f"{context} has unknown field(s): {', '.join(extra)}")


def _str_field(obj: dict, key: str, context: str, line: int, *, nonempty: bool = True) -> str:
    value = obj[key]
    if not isinstance(value, str):
        raise _fail(line, f"{context}.{key} must be a string")
    if nonempty and not value.strip():
        raise _fail(line, f"{context}.{key} must not be empty")
    return value


def _uint_field(obj: dict, key: str, context: str, line: int) -> int:
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise _fail(line, f"{context}.{key} must be a non-negative integer")
    if value < 0 or value > 2**64 - 1:
        raise _fail(line, f"{context}.{key} is out of u64 range")
    return value


def _parse_snapshot(raw: object, position: int, line: int) -> dict:
    ctx = f"snapshot[{position}]"
    obj = _check_object(raw, ctx, line)
    _check_keys(obj, SNAPSHOT_REQUIRED, SNAPSHOT_OPTIONAL, ctx, line)
    parsed = {
        "id": _str_field(obj, "id", ctx, line),
        "root_id": _uint_field(obj, "root_id", ctx, line),
        "path": _str_field(obj, "path", ctx, line),
        "manager": _str_field(obj, "manager", ctx, line),
        "display_name": _str_field(obj, "display_name", ctx, line),
    }
    for key in ("parent_root_id", "source_root_id"):
        if key in obj:
            parsed[key] = _uint_field(obj, key, ctx, line)
    for key in ("parent_uuid", "config"):
        if key in obj:
            parsed[key] = _str_field(obj, key, ctx, line)
    for key in ("timestamp", "description"):
        if key in obj:
            parsed[key] = _str_field(obj, key, ctx, line, nonempty=False)
    return parsed


def parse_and_validate_index(path: Path) -> IndexInfo:
    if not path.is_file():
        raise ProofError(f"scanner did not create index file {path}")
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        raise ProofError(f"index file {path} is empty")
    lines = text.splitlines()
    parsed_records: List[Tuple[int, object]] = []
    for line_no, text_line in enumerate(lines, start=1):
        if not text_line.strip():
            raise _fail(line_no, "empty line (expected a JSON record)")
        try:
            parsed_records.append((line_no, json.loads(text_line)))
        except json.JSONDecodeError as exc:
            raise _fail(line_no, f"invalid JSON: {exc}") from exc

    line_no, raw_header = parsed_records[0]
    header = _check_object(raw_header, "header record", line_no)
    _check_keys(header, HEADER_REQUIRED, (), "header record", line_no)
    if header["kind"] != "header":
        raise _fail(line_no, f"first record kind must be 'header', got {header['kind']!r}")
    if header["format"] != "lastref-index":
        raise _fail(line_no, f"unsupported format {header['format']!r}")
    if header["version"] != 2 or isinstance(header["version"], bool):
        raise _fail(line_no, f"unsupported index version {header['version']!r}")
    _str_field(header, "scanned_at", "header", line_no)

    fs = _check_object(header["filesystem"], "filesystem", line_no)
    _check_keys(fs, FILESYSTEM_KEYS, (), "filesystem", line_no)
    _str_field(fs, "uuid", "filesystem", line_no)
    _str_field(fs, "mountpoint", "filesystem", line_no)
    _uint_field(fs, "generation_start", "filesystem", line_no)
    _uint_field(fs, "generation_end", "filesystem", line_no)
    if not isinstance(fs["stale"], bool):
        raise _fail(line_no, "filesystem.stale must be a boolean")

    totals = _check_object(header["totals"], "totals", line_no)
    _check_keys(totals, TOTALS_KEYS, (), "totals", line_no)
    for key in TOTALS_KEYS:
        _uint_field(totals, key, "totals", line_no)

    if not isinstance(header["snapshots"], list):
        raise _fail(line_no, "snapshots must be a list")
    snapshots = [
        _parse_snapshot(raw, idx, line_no)
        for idx, raw in enumerate(header["snapshots"])
    ]
    snapshot_ids: Set[str] = set()
    snapshot_roots: Set[int] = set()
    for idx, snap in enumerate(snapshots):
        if snap["id"] in snapshot_ids:
            raise _fail(line_no, f"snapshot[{idx}] duplicate id {snap['id']!r}")
        snapshot_ids.add(snap["id"])
        if snap["root_id"] in snapshot_roots:
            raise _fail(
                line_no,
                f"snapshot[{idx}] duplicate root id {snap['root_id']}",
            )
        snapshot_roots.add(snap["root_id"])

    if not isinstance(header["live_roots"], list):
        raise _fail(line_no, "live_roots must be a list")
    live_roots: List[dict] = []
    live_ids: Set[int] = set()
    for idx, raw in enumerate(header["live_roots"]):
        ctx = f"live_roots[{idx}]"
        obj = _check_object(raw, ctx, line_no)
        _check_keys(obj, LIVE_ROOT_KEYS, (), ctx, line_no)
        live = {
            "root_id": _uint_field(obj, "root_id", ctx, line_no),
            "path": _str_field(obj, "path", ctx, line_no),
        }
        if live["root_id"] in live_ids:
            raise _fail(line_no, f"{ctx} duplicate root id {live['root_id']}")
        live_ids.add(live["root_id"])
        live_roots.append(live)
    overlap = snapshot_roots & live_ids
    if overlap:
        raise _fail(
            line_no,
            f"root id(s) appear as both snapshot and live root: {sorted(overlap)}",
        )

    known_owners = snapshot_roots | live_ids

    def parse_owners_and_bytes(
        record: dict,
        context: str,
        record_line: int,
        seen: Set[Tuple[int, ...]],
    ) -> Tuple[Tuple[int, ...], int]:
        owners_raw = record["owners"]
        if not isinstance(owners_raw, list) or not owners_raw:
            raise _fail(record_line, f"{context}.owners must be a non-empty list")
        owners: List[int] = []
        for owner_idx, owner in enumerate(owners_raw):
            if isinstance(owner, bool) or not isinstance(owner, int) or owner < 0:
                raise _fail(
                    record_line,
                    f"{context}.owners[{owner_idx}] must be a non-negative integer",
                )
            if owner > 2**64 - 1:
                raise _fail(
                    record_line,
                    f"{context}.owners[{owner_idx}] is out of u64 range",
                )
            owners.append(owner)
        if len(set(owners)) != len(owners):
            raise _fail(record_line, f"{context}.owners contains duplicate root ids")
        if owners != sorted(owners):
            raise _fail(record_line, f"{context}.owners must be strictly increasing")
        for owner in owners:
            if owner not in known_owners:
                raise _fail(
                    record_line, f"{context} references unknown owner root id {owner}"
                )
        owner_tuple = tuple(owners)
        if owner_tuple in seen:
            raise _fail(
                record_line, f"duplicate {context} for owners {list(owner_tuple)}"
            )
        seen.add(owner_tuple)
        bytes_value = _uint_field(record, "bytes", context, record_line)
        return owner_tuple, bytes_value

    groups: List[Tuple[Tuple[int, ...], int]] = []
    seen_owner_sets: Set[Tuple[int, ...]] = set()
    metadata_groups: List[Tuple[Tuple[int, ...], int]] = []
    seen_metadata_owner_sets: Set[Tuple[int, ...]] = set()
    files: List[dict] = []
    seen_file_keys: Set[Tuple[int, str]] = set()
    accounted = 0
    accounted_metadata = 0
    for line_no, raw_record in parsed_records[1:]:
        record = _check_object(raw_record, "record", line_no)
        kind = record.get("kind")
        if kind == "group":
            _check_keys(record, GROUP_KEYS, (), "group record", line_no)
            owner_tuple, bytes_value = parse_owners_and_bytes(
                record, "group", line_no, seen_owner_sets
            )
            accounted += bytes_value
            groups.append((owner_tuple, bytes_value))
        elif kind == "metadata_group":
            _check_keys(record, METADATA_GROUP_KEYS, (), "metadata_group record", line_no)
            owner_tuple, bytes_value = parse_owners_and_bytes(
                record, "metadata_group", line_no, seen_metadata_owner_sets
            )
            accounted_metadata += bytes_value
            metadata_groups.append((owner_tuple, bytes_value))
        elif kind == "file":
            _check_keys(record, FILE_KEYS, (), "file record", line_no)
            root_id = _uint_field(record, "root_id", "file", line_no)
            if root_id not in known_owners:
                raise _fail(line_no, f"file references unknown root id {root_id}")
            path = _str_field(record, "path", "file", line_no)
            if not path.startswith("/") or "\x00" in path:
                raise _fail(line_no, "file.path must be a non-empty absolute path without NUL")
            bytes_value = _uint_field(record, "bytes", "file", line_no)
            exclusive = _uint_field(record, "exclusive_bytes", "file", line_no)
            shared = _uint_field(record, "shared_bytes", "file", line_no)
            if exclusive + shared != bytes_value:
                raise _fail(
                    line_no,
                    "file.bytes must equal exclusive_bytes + shared_bytes",
                )
            key = (root_id, path)
            if key in seen_file_keys:
                raise _fail(line_no, f"duplicate file record for root {root_id} path {path!r}")
            seen_file_keys.add(key)
            files.append(
                {
                    "root_id": root_id,
                    "path": path,
                    "bytes": bytes_value,
                    "exclusive_bytes": exclusive,
                    "shared_bytes": shared,
                }
            )
        else:
            raise _fail(line_no, f"unknown record kind {kind!r}")

    if accounted != totals["accounted_data_bytes"]:
        raise ProofError(
            f"index totals.accounted_data_bytes is {totals['accounted_data_bytes']}, "
            f"but groups sum to {accounted}"
        )
    if accounted_metadata != totals["accounted_metadata_bytes"]:
        raise ProofError(
            f"index totals.accounted_metadata_bytes is {totals['accounted_metadata_bytes']}, "
            f"but metadata groups sum to {accounted_metadata}"
        )
    if not fs["stale"]:
        expected_used = accounted + totals["unexplained_data_bytes"]
        if expected_used != totals["data_used_bytes"]:
            raise ProofError(
                f"index totals.data_used_bytes is {totals['data_used_bytes']}, "
                f"but accounted + unexplained is {expected_used}"
            )
        expected_metadata_used = accounted_metadata + totals["unexplained_metadata_bytes"]
        if expected_metadata_used != totals["metadata_used_bytes"]:
            raise ProofError(
                f"index totals.metadata_used_bytes is {totals['metadata_used_bytes']}, "
                f"but accounted metadata + unexplained is {expected_metadata_used}"
            )

    return IndexInfo(
        header=header,
        snapshots=snapshots,
        live_roots=live_roots,
        totals=totals,
        groups=groups,
        metadata_groups=metadata_groups,
        files=files,
        fsid=fs["uuid"].lower(),
    )


def snapshot_number(snapshot: dict) -> Optional[int]:
    if snapshot.get("manager") != "snapper":
        return None
    config = snapshot.get("config")
    if config is not None and config != "root":
        return None
    path_match = re.search(r"/\.snapshots/(\d+)/snapshot/?$", snapshot["path"])
    if path_match:
        return int(path_match.group(1))
    display = snapshot.get("display_name", "")
    if display.isdigit():
        return int(display)
    id_match = re.match(r"^snapper:(?:root:)?(\d+)$", snapshot.get("id", ""))
    if id_match:
        return int(id_match.group(1))
    return None


@dataclasses.dataclass
class FixtureRootIds:
    live: int
    snapshots: Dict[int, int]
    nested: int


def inspect_root_ids(fx: Fixture) -> FixtureRootIds:
    snapshot_ids = {
        num: btrfs_rootid(fx.live / ".snapshots" / str(num) / "snapshot")
        for num in SNAPSHOT_NUMS
    }
    return FixtureRootIds(
        live=btrfs_rootid(fx.live),
        snapshots=snapshot_ids,
        nested=btrfs_rootid(fx.live / "nested"),
    )


@dataclasses.dataclass
class TimeshiftFixtureRootIds:
    live: int
    live_home: int
    nested: int
    snapshots: Dict[Tuple[int, str], int]


def timeshift_snapshot_root_path(fx: Fixture, num: int, subvol: str) -> Path:
    spec = TIMESHIFT_SNAPSHOTS[num]
    return fx.top / "timeshift-btrfs" / "snapshots" / spec.dir_name / subvol


def inspect_timeshift_root_ids(fx: Fixture) -> TimeshiftFixtureRootIds:
    snapshot_ids: Dict[Tuple[int, str], int] = {}
    for num in TIMESHIFT_SNAPSHOTS:
        for subvol in TIMESHIFT_SUBVOLUMES:
            snapshot_ids[(num, subvol)] = btrfs_rootid(
                timeshift_snapshot_root_path(fx, num, subvol)
            )
    return TimeshiftFixtureRootIds(
        live=btrfs_rootid(fx.rootfs),
        live_home=btrfs_rootid(fx.homefs),
        nested=btrfs_rootid(fx.rootfs / "nested"),
        snapshots=snapshot_ids,
    )


def validate_index_against_fixture(
    index: IndexInfo,
    roots: FixtureRootIds,
    baseline: Sample,
    expected_fsid: str,
) -> Dict[int, dict]:
    fs = index.header["filesystem"]
    if fs["stale"]:
        raise ProofError("index marks filesystem stale=true on a quiescent fixture")
    normalize_uuid = lambda value: value.replace("-", "").lower()
    if normalize_uuid(index.fsid) != normalize_uuid(expected_fsid):
        raise ProofError(
            f"index filesystem.uuid {index.fsid!r} does not match "
            f"on-disk fsid {expected_fsid!r}"
        )

    if any(snap.get("manager") != "snapper" for snap in index.snapshots):
        raise ProofError(
            "Snapper-only fixture discovered non-Snapper snapshots: "
            f"{index.snapshots}"
        )
    snapshot_by_num: Dict[int, dict] = {}
    for snap in index.snapshots:
        num = snapshot_number(snap)
        if num in SNAPSHOT_NUMS:
            if num in snapshot_by_num:
                raise ProofError(f"multiple index snapshots map to Snapshot {num}")
            snapshot_by_num[num] = snap
    missing = [num for num in SNAPSHOT_NUMS if num not in snapshot_by_num]
    if missing:
        raise ProofError(
            f"index is missing Snapper snapshot(s) {missing}; "
            f"found snapshots: {index.snapshots}"
        )
    for num in SNAPSHOT_NUMS:
        actual_root = snapshot_by_num[num]["root_id"]
        if actual_root != roots.snapshots[num]:
            raise ProofError(
                f"index snapshot {num} root_id={actual_root}, but "
                f"btrfs rootid is {roots.snapshots[num]}"
            )

    expected_owners = {roots.live, *roots.snapshots.values()}
    actual_owners = {snap["root_id"] for snap in index.snapshots} | {
        live["root_id"] for live in index.live_roots
    }
    if actual_owners != expected_owners:
        raise ProofError(
            f"index owner roots {sorted(actual_owners)} != expected Snapper-scoped "
            f"roots {sorted(expected_owners)} (live={roots.live}, "
            f"snapshots={roots.snapshots}, nested out-of-scope={roots.nested})"
        )
    if roots.live not in {live["root_id"] for live in index.live_roots}:
        raise ProofError(f"index live_roots does not include live root {roots.live}")

    totals = index.totals
    if totals["data_used_bytes"] != baseline.usage.data:
        raise ProofError(
            f"index totals.data_used_bytes={totals['data_used_bytes']} != "
            f"measured btrfs Data used {baseline.usage.data}"
        )
    if totals["metadata_used_bytes"] != baseline.usage.metadata:
        raise ProofError(
            f"index totals.metadata_used_bytes={totals['metadata_used_bytes']} != "
            f"measured Metadata used {baseline.usage.metadata}"
        )
    if totals["system_used_bytes"] != baseline.usage.system:
        raise ProofError(
            f"index totals.system_used_bytes={totals['system_used_bytes']} != "
            f"measured System used {baseline.usage.system}"
        )
    return snapshot_by_num


def timeshift_snapshot_groups(snapshots: Sequence[dict]) -> Dict[Tuple[str, str, str, str], List[dict]]:
    """Group Timeshift snapshot root entries as the module docs require."""
    grouped: Dict[Tuple[str, str, str, str], List[dict]] = {}
    for snap in snapshots:
        if snap.get("manager") != "timeshift":
            continue
        key = (
            snap["manager"],
            snap.get("config") or "",
            snap["display_name"],
            snap.get("timestamp") or "",
        )
        grouped.setdefault(key, []).append(snap)
    return grouped


def validate_timeshift_index_against_fixture(
    index: IndexInfo,
    roots: TimeshiftFixtureRootIds,
    baseline: Sample,
    expected_fsid: str,
    fx: Fixture,
) -> Dict[Tuple[str, str, str, str], List[dict]]:
    fs = index.header["filesystem"]
    if fs["stale"]:
        raise ProofError("index marks filesystem stale=true on a quiescent fixture")
    normalize_uuid = lambda value: value.replace("-", "").lower()
    if normalize_uuid(index.fsid) != normalize_uuid(expected_fsid):
        raise ProofError(
            f"index filesystem.uuid {index.fsid!r} does not match "
            f"on-disk fsid {expected_fsid!r}"
        )

    expected_live_ids = {roots.live, roots.live_home}
    actual_live_ids = {live["root_id"] for live in index.live_roots}
    if actual_live_ids != expected_live_ids:
        raise ProofError(
            f"index live roots {sorted(actual_live_ids)} != expected Timeshift "
            f"live roots {sorted(expected_live_ids)} (expected @ and @home only)"
        )
    if any(snap.get("manager") != "timeshift" for snap in index.snapshots):
        raise ProofError(
            "Timeshift-only fixture discovered non-Timeshift snapshots: "
            f"{index.snapshots}"
        )

    expected_keys: Dict[Tuple[str, str], int] = {}
    for num, spec in TIMESHIFT_SNAPSHOTS.items():
        for subvol in TIMESHIFT_SUBVOLUMES:
            expected_keys[(spec.dir_name, subvol)] = num
    if len(index.snapshots) != len(expected_keys):
        raise ProofError(
            f"expected {len(expected_keys)} Timeshift snapshot roots, got "
            f"{len(index.snapshots)}: {index.snapshots}"
        )

    seen: Set[Tuple[str, str]] = set()
    for snap in index.snapshots:
        dir_name = snap["display_name"]
        path = Path(snap["path"])
        subvol = path.name
        key = (dir_name, subvol)
        if key not in expected_keys:
            raise ProofError(f"unexpected Timeshift snapshot entry: {snap}")
        if key in seen:
            raise ProofError(f"duplicate Timeshift snapshot entry: {snap}")
        seen.add(key)
        num = expected_keys[key]
        spec = TIMESHIFT_SNAPSHOTS[num]
        expected_id = (
            f"timeshift:{TIMESHIFT_CONFIG_LABEL}:{spec.dir_name}:{subvol}"
        )
        expected_path = timeshift_snapshot_root_path(fx, num, subvol)
        expected_source = roots.live if subvol == "@" else roots.live_home
        if snap["id"] != expected_id:
            raise ProofError(
                f"Timeshift snapshot id {snap['id']!r} != expected {expected_id!r}"
            )
        if not snap["id"].startswith("timeshift:"):
            raise ProofError(f"Timeshift snapshot id is not prefixed: {snap}")
        if snap.get("config") != TIMESHIFT_CONFIG_LABEL:
            raise ProofError(
                f"Timeshift snapshot config {snap.get('config')!r} != "
                f"{TIMESHIFT_CONFIG_LABEL!r}"
            )
        if snap["timestamp"] != spec.timestamp_utc:
            raise ProofError(
                f"Timeshift snapshot {key} timestamp {snap['timestamp']!r} != "
                f"UTC created timestamp {spec.timestamp_utc!r} "
                "(directory wall-clock name must not win)"
            )
        if snap.get("description") != spec.comments:
            raise ProofError(
                f"Timeshift snapshot {key} description {snap.get('description')!r} "
                f"!= info.json comments {spec.comments!r}"
            )
        if snap.get("source_root_id") != expected_source:
            raise ProofError(
                f"Timeshift snapshot {key} source_root_id "
                f"{snap.get('source_root_id')!r} != live root {expected_source}"
            )
        if snap["root_id"] != roots.snapshots[(num, subvol)]:
            raise ProofError(
                f"Timeshift snapshot {key} root_id {snap['root_id']} != "
                f"btrfs rootid {roots.snapshots[(num, subvol)]}"
            )
        if Path(snap["path"]) != expected_path:
            raise ProofError(
                f"Timeshift snapshot {key} path {snap['path']!r} != "
                f"{str(expected_path)!r}"
            )
    if len(seen) != len(expected_keys):
        raise ProofError(f"missing Timeshift snapshot entries: {sorted(expected_keys - seen)}")

    # Multi-root Timeshift snapshot grouping: each directory must group all its
    # captured roots under one (manager, config, display_name, timestamp) key.
    groups = timeshift_snapshot_groups(index.snapshots)
    if len(groups) != len(TIMESHIFT_SNAPSHOTS):
        raise ProofError(
            f"expected {len(TIMESHIFT_SNAPSHOTS)} Timeshift snapshot groups, got "
            f"{len(groups)}: {sorted(groups)}"
        )
    for num, spec in TIMESHIFT_SNAPSHOTS.items():
        matching = [
            (key, entries)
            for key, entries in groups.items()
            if key[2] == spec.dir_name
        ]
        if len(matching) != 1:
            raise ProofError(
                f"Timeshift snapshot {num} dir {spec.dir_name!r} did not form one "
                f"(config, display_name) group: {matching}"
            )
        key, entries = matching[0]
        if key[0] != "timeshift" or key[1] != TIMESHIFT_CONFIG_LABEL:
            raise ProofError(f"unexpected Timeshift group key {key}")
        if key[3] != spec.timestamp_utc:
            raise ProofError(
                f"Timeshift group {key} timestamp != {spec.timestamp_utc!r}"
            )
        entry_root_ids = {entry["root_id"] for entry in entries}
        expected_root_ids = {
            roots.snapshots[(num, subvol)] for subvol in TIMESHIFT_SUBVOLUMES
        }
        if entry_root_ids != expected_root_ids:
            raise ProofError(
                f"Timeshift group {key} roots {sorted(entry_root_ids)} != "
                f"expected {sorted(expected_root_ids)}"
            )

    totals = index.totals
    if totals["data_used_bytes"] != baseline.usage.data:
        raise ProofError(
            f"index totals.data_used_bytes={totals['data_used_bytes']} != "
            f"measured btrfs Data used {baseline.usage.data}"
        )
    if totals["metadata_used_bytes"] != baseline.usage.metadata:
        raise ProofError(
            f"index totals.metadata_used_bytes={totals['metadata_used_bytes']} != "
            f"measured Metadata used {baseline.usage.metadata}"
        )
    if totals["system_used_bytes"] != baseline.usage.system:
        raise ProofError(
            f"index totals.system_used_bytes={totals['system_used_bytes']} != "
            f"measured System used {baseline.usage.system}"
        )
    if totals["unexplained_data_bytes"] != TIMESHIFT_NESTED_BYTES:
        raise ProofError(
            f"Timeshift unexplained_data_bytes={totals['unexplained_data_bytes']} "
            f"!= expected out-of-scope nested-subvolume data {TIMESHIFT_NESTED_BYTES}"
        )
    return groups


def predicted_freed_roots(index: IndexInfo, selected_root_ids: Set[int]) -> int:
    total = 0
    for owners, bytes_value in index.groups:
        if owners and all(owner in selected_root_ids for owner in owners):
            total += bytes_value
    return total


def predicted_freed(
    index: IndexInfo,
    snapshot_by_num: Dict[int, dict],
    selection: Sequence[int],
) -> int:
    selected_root_ids = {snapshot_by_num[num]["root_id"] for num in selection}
    return predicted_freed_roots(index, selected_root_ids)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def resolve_lastref_bin() -> Path:
    raw = os.environ.get("LASTREF_BIN")
    if raw:
        candidate = Path(raw).expanduser()
        if "/" in raw:
            if not candidate.is_absolute():
                candidate = Path.cwd() / candidate
        else:
            located = shutil.which(raw)
            if located is None:
                raise ProofError(f"LASTREF_BIN={raw!r} was not found on PATH")
            candidate = Path(located)
        if not candidate.is_file():
            raise ProofError(f"LASTREF_BIN={raw!r} does not exist or is not a file")
        if not os.access(candidate, os.X_OK):
            raise ProofError(f"LASTREF_BIN={candidate} is not executable")
        return candidate

    on_path = shutil.which("lastref")
    if on_path:
        return Path(on_path)

    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        repo_root / "target" / "release" / "lastref",
        repo_root / "target" / "proof-musl" / "x86_64-unknown-linux-musl" / "release" / "lastref",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise ProofError(
        "could not find lastref binary; set LASTREF_BIN or place it on PATH / "
        "build target/release/lastref"
    )


def check_prerequisites(binary: Path) -> str:
    if os.geteuid() != 0:
        raise ProofError(f"proof harness must run as root (effective uid {os.geteuid()})")
    for command in (
        "btrfs",
        "mkfs.btrfs",
        "mount",
        "umount",
        "losetup",
        "sync",
        "fallocate",
        "cp",
    ):
        if shutil.which(command) is None:
            raise ProofError(f"required command not found: {command}")
    version = run(["btrfs", "--version"], timeout=15).stdout.strip()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ProofError(f"lastref binary is not executable: {binary}")
    return version


DEFAULT_TIMESHIFT_PATHS = (
    Path("/etc/timeshift/timeshift.json"),
    Path("/etc/timeshift.json"),
)


def default_timeshift_config_absent() -> bool:
    return not any(path.exists() for path in DEFAULT_TIMESHIFT_PATHS)


def run_scan(
    fx: Fixture,
    binary: Path,
    *,
    timeshift_config: Optional[Path] = None,
    snapper_config_dir: Optional[Path] = None,
    output_path: Optional[Path] = None,
    detail: bool = False,
) -> str:
    cmd = [
        str(binary),
        "scan",
        "--mountpoint",
        str(fx.mountpoint),
        "--snapper-config-dir",
        str(snapper_config_dir or fx.config_dir),
    ]
    if timeshift_config is not None:
        cmd.extend(["--timeshift-config", str(timeshift_config)])
    if detail:
        cmd.append("--detail")
    cmd.extend(["--output", str(output_path or fx.index_path)])
    result = run(cmd, check=False, timeout=300)
    if result.returncode != 0:
        raise ProofError(
            f"lastref scan failed (exit {result.returncode})\n"
            f"command: {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    stderr = result.stderr.strip()
    if stderr:
        log(f"scanner stderr: {stderr}")
        unexpected = [
            line
            for line in stderr.splitlines()
            if not (
                line.startswith("warning: ")
                and "unscanned Btrfs subvolume" in line
                and "outside Snapper/Timeshift scope" in line
            )
        ]
        if unexpected:
            raise ProofError(
                "unexpected scanner warning(s) on clean fixture:\n"
                + "\n".join(unexpected)
            )
    return stderr


def check_scan_read_only(
    fx: Fixture,
    baseline: Sample,
    phase: str,
) -> None:
    after = stabilize_usage(fx, after_delete=False)
    if after.sample.usage != baseline.usage or after.sample.generation != baseline.generation:
        raise ProofError(
            f"scanner modified the filesystem during {phase}: "
            f"before={baseline}, after={after.sample}"
        )


def finalize_case_result(
    case_name: str,
    selection: Tuple[int, ...],
    predicted: int,
    unexplained: int,
    baseline: Sample,
    after_delete: StabilizeResult,
) -> CaseResult:
    if after_delete.subvol_sync_ok is not None:
        log(
            f"[{case_name}] deletion stabilized after {after_delete.polls} polls "
            f"({after_delete.elapsed:.2f}s), "
            f"subvolume-sync={'ok' if after_delete.subvol_sync_ok else 'failed'}, "
            f"generation {baseline.generation} -> "
            f"{after_delete.sample.generation}"
        )
    if after_delete.sample.usage.data > baseline.usage.data:
        raise ProofError(
            f"Data used increased after deletion in {case_name}: "
            f"{baseline.usage.data} -> {after_delete.sample.usage.data}"
        )

    actual = baseline.usage.data - after_delete.sample.usage.data
    metadata_delta = baseline.usage.metadata - after_delete.sample.usage.metadata
    system_delta = baseline.usage.system - after_delete.sample.usage.system
    diff = predicted - actual

    if diff == 0:
        status = "PASS"
        detail = "exact 0-byte match"
    elif diff > 0:
        status = "FAIL(over-promise)"
        detail = f"predicted exceeds actual by {diff} bytes; any over-promise fails"
    elif -diff > TOLERANCE_BYTES:
        status = "FAIL(>4KiB)"
        detail = (
            f"actual exceeds predicted by {-diff} bytes, above the "
            f"{TOLERANCE_BYTES}-byte documented tolerance"
        )
    else:
        status = "PASS(tolerance)"
        detail = (
            f"actual exceeds predicted by {-diff} bytes (within documented "
            f"{TOLERANCE_BYTES}-byte tolerance; under-promise only)"
        )
    log(
        f"[{case_name}] result: predicted={predicted} actual={actual} "
        f"diff={diff} metadata_delta={metadata_delta} "
        f"system_delta={system_delta} -> {status}"
    )
    return CaseResult(
        name=case_name,
        selection=selection,
        predicted=predicted,
        actual=actual,
        diff=diff,
        metadata_delta=metadata_delta,
        system_delta=system_delta,
        unexplained=unexplained,
        status=status,
        detail=detail,
    )


def run_snapper_case(
    case_name: str,
    selection: Tuple[int, ...],
    binary: Path,
) -> CaseResult:
    log(f"[{case_name}] creating fresh 1 GiB sparse Btrfs image and fixture")
    with Fixture(case_name, manager="snapper") as fx:
        build_fixture(fx)
        roots = inspect_root_ids(fx)
        log(
            f"[{case_name}] fixture ready: live root={roots.live}, "
            f"snapshots={roots.snapshots}, nested out-of-scope root={roots.nested}"
        )

        baseline = stabilize_usage(fx, after_delete=False)
        log(
            f"[{case_name}] baseline: data={baseline.sample.usage.data} "
            f"metadata={baseline.sample.usage.metadata} "
            f"system={baseline.sample.usage.system} "
            f"generation={baseline.sample.generation} "
            f"(stable after {baseline.polls} polls, {baseline.elapsed:.2f}s)"
        )

        log(f"[{case_name}] running lastref scan")
        use_detail = case_name == "snapper-single-1"
        if default_timeshift_config_absent():
            run_scan(fx, binary, detail=use_detail)
        else:
            # Dedicated proof VM has no Timeshift config; on a host with one,
            # point explicitly at a nonexistent path so this stays Snapper-only.
            run_scan(
                fx,
                binary,
                timeshift_config=fx.workdir / "absent-timeshift.json",
                detail=use_detail,
            )

        check_scan_read_only(fx, baseline.sample, "scan")

        index = parse_and_validate_index(fx.index_path)
        if use_detail:
            live_plain = [
                entry
                for entry in index.files
                if entry["root_id"] == roots.live and entry["path"] == "/plain.bin"
            ]
            if not index.files or not live_plain:
                raise ProofError(
                    "--detail scan produced no /plain.bin record for live root "
                    f"{roots.live}; got {len(index.files)} file records"
                )
            log(
                f"[{case_name}] detail ok: {len(index.files)} file record(s), "
                f"live /plain.bin bytes={live_plain[0]['bytes']}"
            )
        snapshot_by_num = validate_index_against_fixture(
            index, roots, baseline.sample, read_superblock_info(fx.image)[1]
        )
        predicted = predicted_freed(index, snapshot_by_num, selection)
        unexplained = index.totals["unexplained_data_bytes"]
        log(
            f"[{case_name}] index ok: {len(index.groups)} group(s), "
            f"accounted={index.totals['accounted_data_bytes']} "
            f"unexplained={unexplained}, selection={list(selection)} -> "
            f"predicted freed={predicted}"
        )

        snapshot_paths = [
            fx.live / ".snapshots" / str(num) / "snapshot" for num in selection
        ]
        for num, path in zip(selection, snapshot_paths):
            if num not in SNAPSHOT_NUMS:
                raise ProofError(f"refusing to delete non-fixture snapshot {num}")
            if not path.is_dir():
                raise ProofError(f"selected snapshot path missing: {path}")

        log(f"[{case_name}] deleting selected snapshots: {list(selection)}")
        run(
            [
                "btrfs",
                "subvolume",
                "delete",
                "--commit-after",
                *[str(p) for p in snapshot_paths],
            ],
            timeout=120,
        )

        after_delete = stabilize_usage(fx, after_delete=True)
        if after_delete.sample.usage.data > baseline.sample.usage.data:
            raise ProofError(
                f"Data used increased after deletion in {case_name}: "
                f"{baseline.sample.usage.data} -> {after_delete.sample.usage.data}"
            )

        # Deleting selected snapshots must never remove the live source root.
        if not fx.live.is_dir():
            raise ProofError("live source root disappeared after deleting snapshots")
        if btrfs_rootid(fx.live) != roots.live:
            raise ProofError("live source root id changed after deleting snapshots")
        for path in snapshot_paths:
            if path.exists():
                raise ProofError(f"deleted snapshot path still exists: {path}")

        return finalize_case_result(
            case_name,
            selection,
            predicted,
            unexplained,
            baseline.sample,
            after_delete,
        )


def run_timeshift_case(
    case_name: str,
    selection: Tuple[int, ...],
    binary: Path,
) -> CaseResult:
    log(f"[{case_name}] creating fresh 1 GiB sparse Btrfs image and Timeshift fixture")
    with Fixture(case_name, manager="timeshift") as fx:
        build_timeshift_fixture(fx)
        roots = inspect_timeshift_root_ids(fx)
        log(
            f"[{case_name}] fixture ready: live roots @={roots.live} "
            f"@home={roots.live_home}, nested out-of-scope root={roots.nested}, "
            f"snapshots={roots.snapshots}"
        )

        baseline = stabilize_usage(fx, after_delete=False)
        log(
            f"[{case_name}] baseline: data={baseline.sample.usage.data} "
            f"metadata={baseline.sample.usage.metadata} "
            f"system={baseline.sample.usage.system} "
            f"generation={baseline.sample.generation} "
            f"(stable after {baseline.polls} polls, {baseline.elapsed:.2f}s)"
        )

        # Default missing Timeshift config must be silently skipped; the empty
        # Snapper config dir must not discover anything either.
        if default_timeshift_config_absent():
            log(
                f"[{case_name}] probing default missing Timeshift config "
                "(must be silently skipped) and empty Snapper config dir"
            )
            run_scan(
                fx,
                binary,
                snapper_config_dir=fx.config_dir,
                output_path=fx.probe_index_path,
            )
            check_scan_read_only(fx, baseline.sample, "default-config probe scan")
            probe_index = parse_and_validate_index(fx.probe_index_path)
            if probe_index.snapshots or probe_index.live_roots:
                raise ProofError(
                    "default missing Timeshift config and empty Snapper config dir "
                    f"discovered roots: snapshots={probe_index.snapshots}, "
                    f"live_roots={probe_index.live_roots}"
                )
            if probe_index.header["filesystem"]["stale"]:
                raise ProofError("default-config probe scan produced stale index")
            log(
                f"[{case_name}] default-config probe ok: no snapshots/live roots, "
                "no Timeshift warning"
            )
        else:
            log(
                f"[{case_name}] skipping default missing Timeshift config probe: "
                "host has a default Timeshift config"
            )

        # Exercise both accepted config argument shapes: a directory containing
        # timeshift.json and the timeshift.json file itself.
        if case_name == "timeshift-single-1":
            config_arg = fx.timeshift_config_dir
        else:
            config_arg = fx.timeshift_config_path
        log(f"[{case_name}] running lastref scan with --timeshift-config {config_arg}")
        run_scan(
            fx,
            binary,
            timeshift_config=config_arg,
            snapper_config_dir=fx.config_dir,
        )
        check_scan_read_only(fx, baseline.sample, "Timeshift scan")

        index = parse_and_validate_index(fx.index_path)
        groups = validate_timeshift_index_against_fixture(
            index,
            roots,
            baseline.sample,
            read_superblock_info(fx.image)[1],
            fx,
        )
        unexplained = index.totals["unexplained_data_bytes"]

        selected_dirs = {TIMESHIFT_SNAPSHOTS[num].dir_name for num in selection}
        selected_root_ids: Set[int] = set()
        matched_dirs: Set[str] = set()
        for key, entries in groups.items():
            if key[2] in selected_dirs:
                matched_dirs.add(key[2])
                selected_root_ids.update(entry["root_id"] for entry in entries)
        if matched_dirs != selected_dirs:
            raise ProofError(
                f"could not map selected Timeshift dirs {sorted(selected_dirs)} to "
                f"index groups; matched {sorted(matched_dirs)}"
            )
        predicted = predicted_freed_roots(index, selected_root_ids)
        log(
            f"[{case_name}] index ok: {len(groups)} Timeshift group(s) / "
            f"{len(index.groups)} extent group(s), "
            f"accounted={index.totals['accounted_data_bytes']} "
            f"unexplained={unexplained}, selection={list(selection)} "
            f"dirs={sorted(selected_dirs)} roots={sorted(selected_root_ids)} -> "
            f"predicted freed={predicted}"
        )

        selected_paths: List[Path] = []
        for num in selection:
            if num not in TIMESHIFT_SNAPSHOTS:
                raise ProofError(f"refusing to delete non-fixture Timeshift snapshot {num}")
            for subvol in TIMESHIFT_SUBVOLUMES:
                path = timeshift_snapshot_root_path(fx, num, subvol)
                if not path.is_dir():
                    raise ProofError(f"selected Timeshift snapshot path missing: {path}")
                if btrfs_rootid(path) != roots.snapshots[(num, subvol)]:
                    raise ProofError(f"Timeshift snapshot root id changed: {path}")
                selected_paths.append(path)
        unselected_paths = [
            timeshift_snapshot_root_path(fx, num, subvol)
            for num in TIMESHIFT_SNAPSHOTS
            if num not in selection
            for subvol in TIMESHIFT_SUBVOLUMES
        ]

        log(f"[{case_name}] deleting selected Timeshift root subvolumes: {list(selection)}")
        run(
            [
                "btrfs",
                "subvolume",
                "delete",
                "--commit-after",
                *[str(p) for p in selected_paths],
            ],
            timeout=120,
        )

        after_delete = stabilize_usage(fx, after_delete=True)
        if after_delete.sample.usage.data > baseline.sample.usage.data:
            raise ProofError(
                f"Data used increased after deletion in {case_name}: "
                f"{baseline.sample.usage.data} -> {after_delete.sample.usage.data}"
            )

        # Live @/@home roots must survive with their original root ids; selected
        # snapshot root dirs disappear and unselected roots remain intact.
        for label, path, expected in (
            ("@", fx.rootfs, roots.live),
            ("@home", fx.homefs, roots.live_home),
        ):
            if not path.is_dir():
                raise ProofError(f"live Timeshift root {label} disappeared")
            if btrfs_rootid(path) != expected:
                raise ProofError(f"live Timeshift root {label} id changed after deletion")
        for path in selected_paths:
            if path.exists():
                raise ProofError(f"deleted Timeshift snapshot path still exists: {path}")
        for path in unselected_paths:
            if not path.is_dir():
                raise ProofError(f"unselected Timeshift snapshot path disappeared: {path}")
            num = next(
                num
                for num in TIMESHIFT_SNAPSHOTS
                if path.parent.name == TIMESHIFT_SNAPSHOTS[num].dir_name
            )
            expected = roots.snapshots[(num, path.name)]
            if btrfs_rootid(path) != expected:
                raise ProofError(f"unselected Timeshift snapshot root changed: {path}")

        return finalize_case_result(
            case_name,
            selection,
            predicted,
            unexplained,
            baseline.sample,
            after_delete,
        )


def run_case(case: CaseSpec, binary: Path) -> CaseResult:
    if case.manager == "snapper":
        return run_snapper_case(case.name, case.selection, binary)
    if case.manager == "timeshift":
        return run_timeshift_case(case.name, case.selection, binary)
    raise ProofError(f"unknown case manager {case.manager!r}")


def print_report(results: Sequence[CaseResult]) -> None:
    warnings = [r for r in results if r.diff != 0]
    if warnings:
        print("", flush=True)
        for result in warnings:
            print(
                f"!!!!!!!! {result.status} {result.name} "
                f"selection={list(result.selection)}: {result.detail}",
                flush=True,
            )

    print("", flush=True)
    print(
        "Proof report (Snapper + Timeshift; "
        "data delta = Data used before - after; positive means freed bytes)",
        flush=True,
    )
    header = (
        f"{'Case':<19} {'Selection':<11} {'Predicted':>12} {'Actual':>12} "
        f"{'Diff':>10} {'MetaDelta':>12} {'SysDelta':>10} "
        f"{'Unexplained':>12} {'Result':<18}"
    )
    print(header, flush=True)
    print("-" * len(header), flush=True)
    for result in results:
        selection = "{" + ",".join(str(n) for n in result.selection) + "}"
        print(
            f"{result.name:<19} {selection:<11} {result.predicted:>12,d} "
            f"{result.actual:>12,d} {result.diff:>10,d} "
            f"{result.metadata_delta:>12,d} {result.system_delta:>10,d} "
            f"{result.unexplained:>12,d} {result.status:<18}",
            flush=True,
        )
    print("-" * len(header), flush=True)
    print(
        "Notes: Predicted = sum of index groups whose owners are all selected "
        "snapshots (live roots never selectable).",
        flush=True,
    )
    print(
        "       Actual = independent Data used delta (btrfs filesystem usage -b) "
        "for deleting exactly the selected snapshots.",
        flush=True,
    )
    print(
        "       MetaDelta/SysDelta are reported separately and not claimed. "
        "Unexplained = index totals.unexplained_data_bytes.",
        flush=True,
    )
    print(
        "       Scanner read-only check passed: usage and generation unchanged "
        "by every scan.",
        flush=True,
    )

    failed = [r for r in results if r.status.startswith("FAIL")]
    tolerated = [r for r in results if r.status == "PASS(tolerance)"]
    exact = [r for r in results if r.status == "PASS"]
    print("", flush=True)
    if failed:
        print(
            f"RESULT: FAIL ({len(failed)} failed, {len(exact)} exact, "
            f"{len(tolerated)} tolerated)",
            flush=True,
        )
    elif tolerated:
        print(
            f"RESULT: PASS WITH WARNINGS ({len(exact)} exact, "
            f"{len(tolerated)} tolerated, 0 failed; see !!!!!!!! above)",
            flush=True,
        )
    else:
        print(
            f"RESULT: PASS ({len(exact)}/{len(results)} cases exact 0-byte match)",
            flush=True,
        )


def main() -> int:
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _handle_signal)
    atexit.register(_cleanup_all_fixtures)

    try:
        binary = resolve_lastref_bin()
        btrfs_version = check_prerequisites(binary)
    except ProofError as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return 2

    print(
        "==> lastref throwaway-image proof harness "
        "(M3 / issues #14 and #30; Snapper + Timeshift)",
        flush=True,
    )
    print(f"==> lastref binary: {binary}", flush=True)
    print(f"==> btrfs-progs: {btrfs_version}", flush=True)
    print(
        f"==> fixture: 1 GiB sparse Btrfs image per case, mount options={MOUNT_OPTIONS}",
        flush=True,
    )
    print(
        "==> tolerance: target exact 0 bytes; any over-promise fails; "
        f"under-promise >{TOLERANCE_BYTES} bytes fails",
        flush=True,
    )

    results: List[CaseResult] = []
    try:
        for case in CASES:
            results.append(run_case(case, binary))
    except ProofError as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return 1
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        print(f"interrupted (exit {code}); cleaning up", file=sys.stderr, flush=True)
        return code
    finally:
        _cleanup_all_fixtures()

    print_report(results)
    return 1 if any(r.status.startswith("FAIL") for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
