#!/usr/bin/env python3
"""M3 throwaway-Btrfs proof harness for lastref-core (issue #14).

This script must run as root on a Linux host with btrfs-progs. It creates a
fresh disposable Btrfs image for every selection case, builds a deterministic
Snapper-style fixture, runs `lastref scan`, then deletes exactly the selected
snapshots and compares the index's predicted freed data bytes with the actual
Data-used delta reported by the filesystem.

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

CASES: List[Tuple[str, Tuple[int, ...]]] = [
    ("single-1", (1,)),
    ("single-2", (2,)),
    ("single-3", (3,)),
    ("pair-1-2", (1, 2)),
    ("all", (1, 2, 3)),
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
    def __init__(self, label: str) -> None:
        tmp_parent = os.environ.get("LASTREF_PROOF_TMPDIR") or None
        self.workdir = Path(
            tempfile.mkdtemp(prefix=f"lastref-proof-{label}-", dir=tmp_parent)
        )
        self.image = self.workdir / "fs.img"
        self.mountpoint = self.workdir / "mnt"
        self.mountpoint.mkdir()
        self.config_dir = self.workdir / "snapper-configs"
        self.index_path = self.workdir / "index.jsonl"
        self.live = self.mountpoint / "live"
        self.loop_device: Optional[str] = None
        self.mounted = False
        self.cleaned = False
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
        run(
            [
                "mount",
                "-t",
                "btrfs",
                "-o",
                MOUNT_OPTIONS,
                self.loop_device,
                str(self.mountpoint),
            ],
            timeout=60,
        )
        self.mounted = True

    def _is_mounted(self) -> bool:
        try:
            return os.path.ismount(self.mountpoint)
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
            if self.mounted or self._is_mounted():
                unmounted = False
                for _ in range(5):
                    result = run(["umount", str(self.mountpoint)], check=False, timeout=30)
                    if result.returncode == 0 or not self._is_mounted():
                        unmounted = True
                        break
                    time.sleep(0.2)
                if not unmounted and self._is_mounted():
                    result = run(
                        ["umount", "-l", str(self.mountpoint)],
                        check=False,
                        timeout=30,
                    )
                    if result.returncode == 0 or not self._is_mounted():
                        unmounted = True
                if not unmounted:
                    keep_workdir = True
                    print(
                        f"warning: could not unmount {self.mountpoint}; preserving {self.workdir}",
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
# Index parsing/validation (mirrors the JSONL v1 schema)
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
}
GROUP_KEYS = {"kind", "owners", "bytes"}


@dataclasses.dataclass
class IndexInfo:
    header: dict
    snapshots: List[dict]
    live_roots: List[dict]
    totals: dict
    groups: List[Tuple[Tuple[int, ...], int]]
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
    if header["version"] != 1 or isinstance(header["version"], bool):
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
    groups: List[Tuple[Tuple[int, ...], int]] = []
    seen_owner_sets: Set[Tuple[int, ...]] = set()
    accounted = 0
    for line_no, raw_group in parsed_records[1:]:
        group = _check_object(raw_group, "group record", line_no)
        _check_keys(group, GROUP_KEYS, (), "group record", line_no)
        if group["kind"] != "group":
            raise _fail(line_no, f"unknown record kind {group['kind']!r}")
        owners_raw = group["owners"]
        if not isinstance(owners_raw, list) or not owners_raw:
            raise _fail(line_no, "group.owners must be a non-empty list")
        owners: List[int] = []
        for owner_idx, owner in enumerate(owners_raw):
            if isinstance(owner, bool) or not isinstance(owner, int) or owner < 0:
                raise _fail(
                    line_no,
                    f"group.owners[{owner_idx}] must be a non-negative integer",
                )
            if owner > 2**64 - 1:
                raise _fail(line_no, f"group.owners[{owner_idx}] is out of u64 range")
            owners.append(owner)
        if len(set(owners)) != len(owners):
            raise _fail(line_no, "group.owners contains duplicate root ids")
        if owners != sorted(owners):
            raise _fail(line_no, "group.owners must be strictly increasing")
        for owner in owners:
            if owner not in known_owners:
                raise _fail(line_no, f"group references unknown owner root id {owner}")
        owner_tuple = tuple(owners)
        if owner_tuple in seen_owner_sets:
            raise _fail(line_no, f"duplicate group for owners {list(owner_tuple)}")
        seen_owner_sets.add(owner_tuple)
        bytes_value = _uint_field(group, "bytes", "group", line_no)
        accounted += bytes_value
        groups.append((owner_tuple, bytes_value))

    if accounted != totals["accounted_data_bytes"]:
        raise ProofError(
            f"index totals.accounted_data_bytes is {totals['accounted_data_bytes']}, "
            f"but groups sum to {accounted}"
        )
    if not fs["stale"]:
        expected_used = accounted + totals["unexplained_data_bytes"]
        if expected_used != totals["data_used_bytes"]:
            raise ProofError(
                f"index totals.data_used_bytes is {totals['data_used_bytes']}, "
                f"but accounted + unexplained is {expected_used}"
            )

    return IndexInfo(
        header=header,
        snapshots=snapshots,
        live_roots=live_roots,
        totals=totals,
        groups=groups,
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
    def rootid(path: Path) -> int:
        result = run(["btrfs", "inspect-internal", "rootid", str(path)], timeout=30)
        try:
            return int(result.stdout.strip())
        except ValueError as exc:
            raise ProofError(
                f"could not parse rootid for {path}: {result.stdout!r}"
            ) from exc

    snapshot_ids = {
        num: rootid(fx.live / ".snapshots" / str(num) / "snapshot")
        for num in SNAPSHOT_NUMS
    }
    return FixtureRootIds(
        live=rootid(fx.live),
        snapshots=snapshot_ids,
        nested=rootid(fx.live / "nested"),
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


def predicted_freed(index: IndexInfo, snapshot_by_num: Dict[int, dict], selection: Sequence[int]) -> int:
    selected_root_ids = {snapshot_by_num[num]["root_id"] for num in selection}
    total = 0
    for owners, bytes_value in index.groups:
        if owners and all(owner in selected_root_ids for owner in owners):
            total += bytes_value
    return total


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


def run_scan(fx: Fixture, binary: Path) -> None:
    cmd = [
        str(binary),
        "scan",
        "--mountpoint",
        str(fx.mountpoint),
        "--snapper-config-dir",
        str(fx.config_dir),
        "--output",
        str(fx.index_path),
    ]
    result = run(cmd, check=False, timeout=300)
    if result.returncode != 0:
        raise ProofError(
            f"lastref scan failed (exit {result.returncode})\n"
            f"command: {' '.join(cmd)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    if result.stderr.strip():
        log(f"scanner stderr: {result.stderr.strip()}")


def run_case(
    case_name: str,
    selection: Tuple[int, ...],
    binary: Path,
) -> CaseResult:
    log(f"[{case_name}] creating fresh 1 GiB sparse Btrfs image and fixture")
    with Fixture(case_name) as fx:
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
        run_scan(fx, binary)

        after_scan = stabilize_usage(fx, after_delete=False)
        if (
            after_scan.sample.usage != baseline.sample.usage
            or after_scan.sample.generation != baseline.sample.generation
        ):
            raise ProofError(
                "scanner modified the filesystem: "
                f"before={baseline.sample}, after={after_scan.sample}"
            )

        index = parse_and_validate_index(fx.index_path)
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
        if after_delete.subvol_sync_ok is not None:
            log(
                f"[{case_name}] deletion stabilized after {after_delete.polls} polls "
                f"({after_delete.elapsed:.2f}s), "
                f"subvolume-sync={'ok' if after_delete.subvol_sync_ok else 'failed'}, "
                f"generation {baseline.sample.generation} -> "
                f"{after_delete.sample.generation}"
            )
        if after_delete.sample.usage.data > baseline.sample.usage.data:
            raise ProofError(
                f"Data used increased after deletion in {case_name}: "
                f"{baseline.sample.usage.data} -> {after_delete.sample.usage.data}"
            )

        # Deleting selected snapshots must never remove the live source root.
        if not fx.live.is_dir():
            raise ProofError("live source root disappeared after deleting snapshots")
        live_rootid = int(
            run(["btrfs", "inspect-internal", "rootid", str(fx.live)], timeout=30).stdout.strip()
        )
        if live_rootid != roots.live:
            raise ProofError("live source root id changed after deleting snapshots")
        for path in snapshot_paths:
            if path.exists():
                raise ProofError(f"deleted snapshot path still exists: {path}")

        actual = baseline.sample.usage.data - after_delete.sample.usage.data
        metadata_delta = (
            baseline.sample.usage.metadata - after_delete.sample.usage.metadata
        )
        system_delta = baseline.sample.usage.system - after_delete.sample.usage.system
        diff = predicted - actual

        if diff == 0:
            status = "PASS"
            detail = "exact 0-byte match"
        elif diff > 0:
            status = "FAIL(over-promise)"
            detail = (
                f"predicted exceeds actual by {diff} bytes; any over-promise fails"
            )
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
        "Proof report "
        "(data delta = Data used before - after; positive means freed bytes)",
        flush=True,
    )
    header = (
        f"{'Case':<11} {'Selection':<11} {'Predicted':>12} {'Actual':>12} "
        f"{'Diff':>10} {'MetaDelta':>12} {'SysDelta':>10} "
        f"{'Unexplained':>12} {'Result':<18}"
    )
    print(header, flush=True)
    print("-" * len(header), flush=True)
    for result in results:
        selection = "{" + ",".join(str(n) for n in result.selection) + "}"
        print(
            f"{result.name:<11} {selection:<11} {result.predicted:>12,d} "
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

    print("==> lastref throwaway-image proof harness (M3 / issue #14)", flush=True)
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
        for case_name, selection in CASES:
            results.append(run_case(case_name, selection, binary))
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
