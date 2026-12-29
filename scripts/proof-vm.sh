#!/usr/bin/env bash
# Host-side orchestration for the lastref throwaway-Btrfs proof harness.
#
# Default: build a static x86_64-musl lastref in Docker, upload it with
# scripts/proof.py to the disposable libvirt VM, and run the guest harness as
# root via sudo -n.
#
# Environment overrides:
#   LASTREF_PROOF_LOCAL=1       Run locally instead of using the VM (needs root
#                               and btrfs-progs on this host).
#   LASTREF_BIN=/path/to/bin    Use this host executable as the scanner instead
#                               of building; it is uploaded in VM mode. Useful
#                               for testing harness plumbing with a mock, or to
#                               run the local mode against a prebuilt binary.
#   LASTREF_PROOF_VM_NAME       libvirt domain name (default: lastref-proof).
#   LASTREF_PROOF_VM_URI        libvirt connection URI (default: qemu:///system).
#   LASTREF_PROOF_VM_HOST       Override VM IPv4/hostname (skip virsh lookup).
#   LASTREF_PROOF_VM_USER       SSH user (default: proof).
#   LASTREF_PROOF_VM_KEY        SSH private key (default:
#                               /home/hardik/vms/lastref-proof/id_ed25519).
#   LASTREF_PROOF_VM_PORT       SSH port (default: 22).
#   LASTREF_PROOF_VM_BOOT_TIMEOUT  Seconds to wait for DHCP lease (default 120).
#   LASTREF_PROOF_SSH_TIMEOUT   Seconds to wait for SSH readiness (default 120).
#
# The guest harness itself also supports direct invocation as root:
#   sudo LASTREF_BIN=/path/to/lastref python3 scripts/proof.py

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

VM_NAME="${LASTREF_PROOF_VM_NAME:-lastref-proof}"
VM_URI="${LASTREF_PROOF_VM_URI:-qemu:///system}"
VM_HOST="${LASTREF_PROOF_VM_HOST:-}"
VM_USER="${LASTREF_PROOF_VM_USER:-proof}"
VM_KEY="${LASTREF_PROOF_VM_KEY:-/home/hardik/vms/lastref-proof/id_ed25519}"
VM_PORT="${LASTREF_PROOF_VM_PORT:-22}"
VM_BOOT_TIMEOUT="${LASTREF_PROOF_VM_BOOT_TIMEOUT:-120}"
SSH_TIMEOUT="${LASTREF_PROOF_SSH_TIMEOUT:-120}"

log() {
  printf '[proof] %s\n' "$*" >&2
}

die() {
  printf '[proof] error: %s\n' "$*" >&2
  exit 1
}

resolve_host_executable() {
  local raw="$1"
  if [[ "$raw" == */* ]]; then
    [[ -x "$raw" ]] || die "binary is not executable: $raw"
    if [[ "$raw" == /* ]]; then
      printf '%s\n' "$raw"
    else
      printf '%s/%s\n' "$(pwd)" "$raw"
    fi
  else
    local located
    located="$(command -v -- "$raw" || true)"
    [[ -n "$located" ]] || die "executable '$raw' was not found on PATH"
    printf '%s\n' "$located"
  fi
}

is_local_mode() {
  case "${LASTREF_PROOF_LOCAL:-0}" in
    1|true|TRUE|yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

run_local() {
  local bin
  if [[ -n "${LASTREF_BIN:-}" ]]; then
    bin="$(resolve_host_executable "$LASTREF_BIN")"
  else
    command -v cargo >/dev/null 2>&1 || die "cargo not found; cannot build local binary"
    log "building release binary on host"
    (cd "$REPO_ROOT" && cargo build --release --locked --bin lastref) >&2
    bin="$REPO_ROOT/target/release/lastref"
    [[ -x "$bin" ]] || die "built binary not found: $bin"
  fi

  local proof_py="$REPO_ROOT/scripts/proof.py"
  [[ -f "$proof_py" ]] || die "missing guest script: $proof_py"

  if [[ "$(id -u)" -eq 0 ]]; then
    exec env LASTREF_BIN="$bin" python3 "$proof_py" "$@"
  elif sudo -n true >/dev/null 2>&1; then
    exec sudo -n env LASTREF_BIN="$bin" python3 "$proof_py" "$@"
  else
    die "local proof mode needs root (run as root or configure passwordless sudo)"
  fi
}

build_musl_binary() {
  command -v docker >/dev/null 2>&1 || die "docker not found; needed to build static musl binary (or set LASTREF_BIN)"
  log "building static x86_64-unknown-linux-musl release binary with rust:1-alpine"
  # Create the output directory as the host user; the container runs as root
  # for apk/cargo, and its EXIT trap hands target/proof-musl back to the host
  # user so later host cargo builds are not blocked by root-owned files.
  mkdir -p "$REPO_ROOT/target/proof-musl"
  docker run --rm \
    -v "$REPO_ROOT:/src" \
    -v "lastref-proof-cargo-registry:/usr/local/cargo/registry" \
    -w /src \
    -e CARGO_TARGET_DIR=/src/target/proof-musl \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    rust:1-alpine sh -euc '
      cleanup() { chown -R "$HOST_UID:$HOST_GID" /src/target/proof-musl 2>/dev/null || true; }
      trap cleanup EXIT
      apk add --no-cache build-base >/dev/null
      cargo build --release --locked --target x86_64-unknown-linux-musl
    ' >&2
  printf '%s\n' "$REPO_ROOT/target/proof-musl/x86_64-unknown-linux-musl/release/lastref"
}

resolve_vm_host() {
  if [[ -n "$VM_HOST" ]]; then
    printf '%s\n' "$VM_HOST"
    return 0
  fi
  command -v virsh >/dev/null 2>&1 || die "virsh not found; set LASTREF_PROOF_VM_HOST or install libvirt-client"

  local state
  state="$(virsh -c "$VM_URI" domstate "$VM_NAME" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ -n "$state" ]] || die "libvirt domain '$VM_NAME' not found in $VM_URI"

  if [[ "$state" != "running" ]]; then
    if [[ "$state" == "paused" ]]; then
      log "resuming VM $VM_NAME"
      virsh -c "$VM_URI" resume "$VM_NAME" >&2 || die "failed to resume VM '$VM_NAME'"
    else
      log "starting VM $VM_NAME (state: $state)"
      virsh -c "$VM_URI" start "$VM_NAME" >&2 || die "failed to start VM '$VM_NAME'"
    fi
  else
    log "VM $VM_NAME is already running"
  fi

  local deadline=$((SECONDS + VM_BOOT_TIMEOUT))
  local ip=""
  while (( SECONDS < deadline )); do
    ip="$(virsh -c "$VM_URI" domifaddr "$VM_NAME" --source lease 2>/dev/null \
      | awk '$3 == "ipv4" { print $4 }' | cut -d/ -f1 | head -n1 || true)"
    if [[ -n "$ip" ]]; then
      printf '%s\n' "$ip"
      return 0
    fi
    sleep 1
  done
  die "could not resolve an IPv4 lease for VM '$VM_NAME' within ${VM_BOOT_TIMEOUT}s"
}

wait_for_ssh() {
  local host="$1"
  local deadline=$((SECONDS + SSH_TIMEOUT))
  while (( SECONDS < deadline )); do
    if ssh "${SSH_OPTS[@]}" "$VM_USER@$host" true >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  die "SSH to $VM_USER@$host did not become ready within ${SSH_TIMEOUT}s"
}

if is_local_mode; then
  run_local "$@"
fi

[[ -r "$VM_KEY" ]] || die "SSH key not readable: $VM_KEY (set LASTREF_PROOF_VM_KEY)"
[[ -f "$REPO_ROOT/scripts/proof.py" ]] || die "missing guest script: $REPO_ROOT/scripts/proof.py"

if [[ -n "${LASTREF_BIN:-}" ]]; then
  PROOF_BIN="$(resolve_host_executable "$LASTREF_BIN")"
  log "using prebuilt scanner binary: $PROOF_BIN"
else
  PROOF_BIN="$(build_musl_binary)"
fi
[[ -x "$PROOF_BIN" ]] || die "scanner binary not executable: $PROOF_BIN"

host="$(resolve_vm_host)"
log "VM $VM_NAME resolved to $host"

SSH_OPTS=(
  -i "$VM_KEY"
  -p "$VM_PORT"
  -o BatchMode=yes
  -o IdentitiesOnly=yes
  -o ConnectTimeout=10
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
)
SCP_OPTS=(
  -i "$VM_KEY"
  -P "$VM_PORT"
  -o BatchMode=yes
  -o IdentitiesOnly=yes
  -o ConnectTimeout=10
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
)

wait_for_ssh "$host"
if ! ssh "${SSH_OPTS[@]}" "$VM_USER@$host" "sudo -n true" >/dev/null 2>&1; then
  die "remote user $VM_USER on $host does not have passwordless sudo"
fi

remote_tmp=""
cleanup_remote() {
  if [[ -n "$remote_tmp" ]]; then
    ssh "${SSH_OPTS[@]}" "$VM_USER@$host" "rm -rf -- '$remote_tmp'" >/dev/null 2>&1 || true
    remote_tmp=""
  fi
}
on_exit() {
  local rc=$?
  cleanup_remote
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

remote_tmp="$(ssh "${SSH_OPTS[@]}" "$VM_USER@$host" 'mktemp -d /tmp/lastref-proof.XXXXXX')"
[[ -n "$remote_tmp" ]] || die "failed to create remote temporary directory"
log "uploading proof harness and scanner binary to $VM_USER@$host:$remote_tmp"
scp "${SCP_OPTS[@]}" "$REPO_ROOT/scripts/proof.py" "$VM_USER@$host:$remote_tmp/proof.py" >&2
scp "${SCP_OPTS[@]}" "$PROOF_BIN" "$VM_USER@$host:$remote_tmp/lastref" >&2

log "running guest proof harness as root via sudo -n"
rc=0
ssh "${SSH_OPTS[@]}" "$VM_USER@$host" \
  "chmod 755 '$remote_tmp/lastref' && sudo -n env LASTREF_BIN='$remote_tmp/lastref' python3 '$remote_tmp/proof.py'" \
  || rc=$?
exit "$rc"
