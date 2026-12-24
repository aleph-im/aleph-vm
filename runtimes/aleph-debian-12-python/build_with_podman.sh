#!/usr/bin/env bash
# Build aleph-debian-12-python/rootfs.squashfs in a Debian 12 container.
#
# Usage:
#   ./runtimes/aleph-debian-12-python/build_with_podman.sh
#
# On a machine where podman is not installed (e.g. a fresh NixOS system), the
# script re-executes itself under `nix-shell -p podman`. The container runs
# with only the runtime directory bind-mounted writable.
#
# SECURITY: debootstrap/chroot need elevated container capabilities, so the
# container is started with --privileged. Run this from a checkout you trust,
# on a build host (not in production). The Debian image is pinned by digest.
set -euo pipefail

usage() {
  cat <<'EOF'
Build the aleph-debian-12-python runtime squashfs in a Debian 12 container.

Usage:
  runtimes/aleph-debian-12-python/build_with_podman.sh

Podman is required. If it is not in PATH, the script re-executes itself under:
  nix-shell -p podman --run <this script>

Environment:
  ALEPH_VM_RUNTIME_BUILD_IMAGE  Container image override (must be digest-pinned)
EOF
}

if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then
  usage
  exit 0
fi
if [[ $# -gt 0 ]]; then
  echo "Unexpected arguments: $*" >&2
  usage >&2
  exit 2
fi

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
RUNTIME_DIR="$(dirname "$SCRIPT_PATH")"

if ! command -v podman >/dev/null 2>&1; then
  if [[ -z "${ALEPH_VM_IN_PODMAN_SHELL:-}" ]] && command -v nix-shell >/dev/null 2>&1; then
    echo "podman not found in PATH; re-executing under nix-shell -p podman..." >&2
    exec nix-shell -p podman --run \
      "ALEPH_VM_IN_PODMAN_SHELL=1 $(printf '%q' "$SCRIPT_PATH")"
  fi
  echo "error: podman not found. Run with: nix-shell -p podman --run $SCRIPT_PATH" >&2
  exit 1
fi

PODMAN_BIN="$(readlink -f "$(command -v podman)")"
if [[ "$(id -u)" -eq 0 ]]; then
  podman_cmd=("$PODMAN_BIN")
elif command -v sudo >/dev/null 2>&1; then
  # sudo resets PATH on NixOS; keep only immutable/system entries so root
  # resolves podman and its helpers from the Nix store rather than a
  # user-writable directory.
  safe_path=""
  IFS=: read -r -a path_entries <<< "$PATH"
  for entry in "${path_entries[@]}"; do
    [[ -n "$entry" ]] || continue
    resolved="$(readlink -f "$entry" 2>/dev/null || true)"
    case "$resolved" in
      /nix/store/*|/run/current-system/sw/bin|/run/wrappers/bin|/usr/bin|/bin|/usr/sbin|/sbin)
        safe_path="${safe_path:+${safe_path}:}${resolved}"
        ;;
    esac
  done
  if [[ -z "$safe_path" ]]; then
    safe_path="$(dirname "$PODMAN_BIN"):/run/current-system/sw/bin:/run/wrappers/bin:/usr/bin:/bin"
  fi
  podman_cmd=(sudo env PATH="$safe_path" "$PODMAN_BIN")
else
  echo "error: root privileges are required (sudo not found)." >&2
  exit 1
fi

DEFAULT_IMAGE="docker.io/library/debian:bookworm@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6"
IMAGE="${ALEPH_VM_RUNTIME_BUILD_IMAGE:-$DEFAULT_IMAGE}"
if [[ "$IMAGE" == "$DEFAULT_IMAGE" || "$IMAGE" =~ @sha256:[0-9a-f]{64}$ ]]; then
  :
else
  echo "error: ALEPH_VM_RUNTIME_BUILD_IMAGE must be digest-pinned" >&2
  exit 2
fi

echo "Building ${RUNTIME_DIR}/rootfs.squashfs in ${IMAGE}..."
"${podman_cmd[@]}" run --rm --privileged \
  -e DEBIAN_FRONTEND=noninteractive \
  -v "${RUNTIME_DIR}:/build" \
  -w /build \
  "${IMAGE}" \
  bash -eu -c '
    apt-get update
    apt-get install -y --no-install-recommends debootstrap squashfs-tools ca-certificates
    ./create_disk_image.sh
    unsquashfs -cat rootfs.squashfs root/init1.py | grep -q "class LifespanManager"
    echo "runtime init1.py verified"
  '

echo "Built ${RUNTIME_DIR}/rootfs.squashfs"
