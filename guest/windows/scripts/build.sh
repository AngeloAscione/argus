#!/usr/bin/env bash
# ARGUS Golden Image — end-to-end build wrapper.
#
# 1. verifies operator artifacts/ISOs against artifacts/versions.lock.json
# 2. runs Packer QEMU build (KVM, qcow2, autounattend via floppy + ARGUS_PROV
#    CD, provisioning via FirstLogonCommands, guest poweroff ends the build)
# 3. computes image-manifest.json + .sha256 sidecar and marks the qcow2
#    read-only (backing file invariant)
# 4. prints the smoke-test command (run it on the same KVM host)
#
# Equivalent manual Packer invocation (from guest/windows/packer):
#   packer init .
#   packer build -only=qemu.windows \
#     -var windows_iso_path=/abs/windows.iso \
#     -var windows_iso_sha256=<64hex> \
#     -var virtio_win_iso_path=/abs/virtio-win.iso \
#     -var virtio_win_iso_sha256=<64hex> \
#     -var artifacts_dir=/abs/artifacts \
#     -var output_directory=/abs/output \
#     windows.pkr.hcl
#
# Requirements on the build host: Linux x86_64 with KVM, Packer >= 1.10 +
# packer-plugin-qemu, qemu-system-x86_64/qemu-img, mkisofs/genisoimage or
# xorriso (Packer cd_files), jq, sha256sum.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build.sh --artifacts-dir DIR --windows-iso PATH --virtio-iso PATH [options]

Options:
  --artifacts-dir DIR   Operator staging dir (Sysmon64.exe, frida-server.exe,
                        argus-launcher.exe, filled versions.lock.json) (required).
  --windows-iso PATH    Operator Windows 10/11 x64 ISO (required).
  --virtio-iso PATH     Operator virtio-win ISO (required).
  --output-dir DIR      Packer output dir; must not exist yet
                        (default: guest/windows/output).
  --vm-name NAME        Output qcow2 filename (default: argus-windows-golden.qcow2).
  --skip-init           Skip `packer init` (plugin already installed/cached).
  --source-commit SHA   Optional source revision recorded in the manifest.
  --packer-binary PATH  Packer executable (default: packer).
  -h, --help            Show this help.

The script does NOT download anything and does NOT run the smoke test; it
prints the smoke-test command on success.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
need_value() { [[ $# -ge 2 && -n "${2:-}" ]] || die "option $1 requires a value"; }
info() { echo "==> $*"; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WINDOWS_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

ARTIFACTS_DIR=""
WINDOWS_ISO=""
VIRTIO_ISO=""
OUTPUT_DIR="$WINDOWS_DIR/output"
VM_NAME="argus-windows-golden.qcow2"
SKIP_INIT=0
SOURCE_COMMIT=""
PACKER_BIN="packer"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts-dir) need_value "$@"; ARTIFACTS_DIR="$2"; shift 2 ;;
    --windows-iso) need_value "$@"; WINDOWS_ISO="$2"; shift 2 ;;
    --virtio-iso) need_value "$@"; VIRTIO_ISO="$2"; shift 2 ;;
    --output-dir) need_value "$@"; OUTPUT_DIR="$2"; shift 2 ;;
    --vm-name) need_value "$@"; VM_NAME="$2"; shift 2 ;;
    --skip-init) SKIP_INIT=1; shift ;;
    --source-commit) need_value "$@"; SOURCE_COMMIT="$2"; shift 2 ;;
    --packer-binary) need_value "$@"; PACKER_BIN="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ARTIFACTS_DIR" ]] || { usage >&2; die "--artifacts-dir is required"; }
[[ -n "$WINDOWS_ISO" ]] || { usage >&2; die "--windows-iso is required"; }
[[ -n "$VIRTIO_ISO" ]] || { usage >&2; die "--virtio-iso is required"; }
[[ -d "$ARTIFACTS_DIR" ]] || die "artifacts dir not found: $ARTIFACTS_DIR"
[[ -f "$WINDOWS_ISO" ]] || die "windows ISO not found: $WINDOWS_ISO"
[[ -f "$VIRTIO_ISO" ]] || die "virtio ISO not found: $VIRTIO_ISO"

ARTIFACTS_DIR="$(cd -- "$ARTIFACTS_DIR" && pwd)"
WINDOWS_ISO="$(cd -- "$(dirname -- "$WINDOWS_ISO")" && pwd)/$(basename -- "$WINDOWS_ISO")"
VIRTIO_ISO="$(cd -- "$(dirname -- "$VIRTIO_ISO")" && pwd)/$(basename -- "$VIRTIO_ISO")"

# Resolve output dir without creating it (Packer requires it absent/empty).
if [[ -e "$OUTPUT_DIR" ]]; then
  die "output dir already exists: $OUTPUT_DIR (remove it or pass --output-dir)"
fi
OUT_PARENT="$(dirname -- "$OUTPUT_DIR")"
OUT_BASE="$(basename -- "$OUTPUT_DIR")"
mkdir -p -- "$OUT_PARENT"
OUT_PARENT_ABS="$(cd -- "$OUT_PARENT" && pwd)"
OUTPUT_DIR="$OUT_PARENT_ABS/$OUT_BASE"
if [[ -e "$OUTPUT_DIR" ]]; then
  die "output dir already exists: $OUTPUT_DIR (remove it or pass --output-dir)"
fi
[[ "$OUT_BASE" != "." && "$OUT_BASE" != ".." ]] || die "invalid output dir"

LOCK="$ARTIFACTS_DIR/versions.lock.json"
[[ -f "$LOCK" ]] || die "filled lock not found: $LOCK (run prepare-artifacts.sh --fill)"

for cmd in jq sha256sum stat; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required"
done
command -v "$PACKER_BIN" >/dev/null 2>&1 || die "Packer not found: $PACKER_BIN"
command -v qemu-system-x86_64 >/dev/null 2>&1 || die "qemu-system-x86_64 not found"
command -v qemu-img >/dev/null 2>&1 || die "qemu-img not found"
if ! command -v genisoimage >/dev/null 2>&1 && ! command -v mkisofs >/dev/null 2>&1 && ! command -v xorriso >/dev/null 2>&1; then
  die "Packer cd_files needs genisoimage, mkisofs or xorriso on the build host"
fi

info "Verifying operator artifacts and ISOs against $LOCK"
"$SCRIPT_DIR/prepare-artifacts.sh" \
  --artifacts-dir "$ARTIFACTS_DIR" \
  --out "$LOCK" \
  --windows-iso "$WINDOWS_ISO" \
  --virtio-iso "$VIRTIO_ISO"

WIN_SHA="$(jq -r '.windows.iso_sha256' "$LOCK")"
VIRTIO_SHA="$(jq -r '.virtio_win.iso_sha256' "$LOCK")"

info "Running Packer build (KVM, qcow2) -> $OUTPUT_DIR/$VM_NAME"
pushd "$WINDOWS_DIR/packer" >/dev/null
if [[ "$SKIP_INIT" -ne 1 ]]; then
  "$PACKER_BIN" init .
fi
"$PACKER_BIN" build -only=qemu.windows \
  -var "windows_iso_path=$WINDOWS_ISO" \
  -var "windows_iso_sha256=$WIN_SHA" \
  -var "virtio_win_iso_path=$VIRTIO_ISO" \
  -var "virtio_win_iso_sha256=$VIRTIO_SHA" \
  -var "artifacts_dir=$ARTIFACTS_DIR" \
  -var "output_directory=$OUTPUT_DIR" \
  -var "vm_name=$VM_NAME" \
  windows.pkr.hcl
popd >/dev/null

IMAGE="$OUTPUT_DIR/$VM_NAME"
[[ -f "$IMAGE" ]] || die "Packer did not produce expected image: $IMAGE"

info "Generating image manifest"
PACKER_VERSION="$("$PACKER_BIN" version 2>/dev/null | head -n1 | tr -d '\r' || true)"
MANIFEST_ARGS=(--image "$IMAGE" --lock "$LOCK")
[[ -n "$PACKER_VERSION" ]] && MANIFEST_ARGS+=(--packer-version "$PACKER_VERSION")
[[ -n "$SOURCE_COMMIT" ]] && MANIFEST_ARGS+=(--source-commit "$SOURCE_COMMIT")
"$SCRIPT_DIR/manifest.sh" "${MANIFEST_ARGS[@]}"

chmod 0444 -- "$IMAGE"
info "Golden image marked read-only: $IMAGE"

cat <<EOF

Build finished. Next steps (same KVM host):
  # Clone smoke test (does not modify the backing image):
  $SCRIPT_DIR/smoke-test.sh --image "$IMAGE" --manifest "$OUTPUT_DIR/image-manifest.json"

  # Verify image integrity later:
  $SCRIPT_DIR/manifest.sh --verify "$OUTPUT_DIR/image-manifest.json" --image "$IMAGE" --lock "$LOCK"
EOF
