#!/usr/bin/env bash
# ARGUS Linux Golden Image - end-to-end build wrapper (no Packer/PowerShell).
#
# 1. verifies operator artifacts, configs and base image against versions.lock.json
# 2. stages a cloud-init NoCloud seed ISO (label cidata) with user-data,
#    meta-data, network-config, provision.sh and payload/ (frida-server,
#    argus-launcher, argus-pause.so, versions.lock.json, systemd unit, audit
#    rules, sysctl)
# 3. copies the Debian 12 genericcloud qcow2 to the output image and boots it
#    with KVM/q35/virtio-blk, QEMU user-mode networking WITHOUT restrict=on
#    (the build guest needs Internet for apt-get) and the seed ISO as a second
#    read-only virtio-blk disk (cloud-init finds the cidata label).
#    cloud-init runs provision.sh, which installs everything, writes the image
#    marker, disables cloud-init/SSH and powers off; QEMU exits.
# 4. verifies the image is qcow2, marks it read-only (0444), runs smoke-test.sh
#    by default (runtime contract: restrict=on, hostfwd 27042, QGA online,
#    marker, Frida port, in-guest readiness; saves guest-marker.json)
# 5. writes image-manifest.json + .sha256 via manifest.sh
#
# Nothing is downloaded by this script (guest apt-get during the build needs
# the build VM to have Internet through QEMU user-mode NAT).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build.sh --artifacts-dir DIR --base-image PATH [options]

Options:
  --artifacts-dir DIR     Operator staging dir with frida-server, argus-launcher,
                          argus-pause.so and the filled versions.lock.json
                          (required).
  --base-image PATH       Debian 12 genericcloud amd64 qcow2 supplied by the
                          operator (required; hashed/verified against the lock).
  --lock PATH             Filled versions.lock.json
                          (default: <artifacts-dir>/versions.lock.json).
  --output-dir DIR        Output directory (default: guest/linux/output);
                          must not already contain the image or manifest.
  --vm-name NAME          Output qcow2 filename (default: argus-linux-golden.qcow2).
  --build-dir DIR         Scratch dir for seed ISO/serial log
                          (default: guest/linux/build).
  --memory-mb N           Guest RAM MiB for the build VM (default: 2048).
  --cpus N                vCPUs for the build VM (default: 2).
  --build-timeout N       Seconds to wait for the build VM to power off
                          (default: 1800).
  --qemu-binary PATH      qemu-system-x86_64 path (default: qemu-system-x86_64).
  --qemu-img-binary PATH  qemu-img path (default: /usr/bin/qemu-img when present,
                          to avoid Android SDK copies shadowing qemu-img in PATH).
  --skip-smoke-test       Do not boot the produced image; write the manifest
                          without guest_marker (not recommended).
  --source-commit SHA     Optional source revision recorded in the manifest.
  --keep-work             Keep the scratch seed/serial directory on success.
  -h, --help              Show this help.

Requires a Linux x86_64 host with KVM, qemu-system-x86_64, qemu-img,
xorriso/genisoimage/mkisofs, jq, sha256sum, stat, socat and timeout.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
need_value() { [[ $# -ge 2 && -n "${2:-}" ]] || die "option $1 requires a value"; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

ARTIFACTS_DIR=""
BASE_IMAGE=""
LOCK=""
OUTPUT_DIR="$LINUX_DIR/output"
BUILD_DIR="$LINUX_DIR/build"
VM_NAME="argus-linux-golden.qcow2"
MEMORY_MB=2048
CPUS=2
BUILD_TIMEOUT=1800
QEMU_BIN="qemu-system-x86_64"
QEMU_IMG_BIN=""
SKIP_SMOKE=0
SOURCE_COMMIT=""
KEEP_WORK=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts-dir) need_value "$@"; ARTIFACTS_DIR="$2"; shift 2 ;;
    --base-image) need_value "$@"; BASE_IMAGE="$2"; shift 2 ;;
    --lock) need_value "$@"; LOCK="$2"; shift 2 ;;
    --output-dir) need_value "$@"; OUTPUT_DIR="$2"; shift 2 ;;
    --vm-name) need_value "$@"; VM_NAME="$2"; shift 2 ;;
    --build-dir) need_value "$@"; BUILD_DIR="$2"; shift 2 ;;
    --memory-mb) need_value "$@"; MEMORY_MB="$2"; shift 2 ;;
    --cpus) need_value "$@"; CPUS="$2"; shift 2 ;;
    --build-timeout) need_value "$@"; BUILD_TIMEOUT="$2"; shift 2 ;;
    --qemu-binary) need_value "$@"; QEMU_BIN="$2"; shift 2 ;;
    --qemu-img-binary) need_value "$@"; QEMU_IMG_BIN="$2"; shift 2 ;;
    --skip-smoke-test) SKIP_SMOKE=1; shift ;;
    --source-commit) need_value "$@"; SOURCE_COMMIT="$2"; shift 2 ;;
    --keep-work) KEEP_WORK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ARTIFACTS_DIR" ]] || { usage >&2; die "--artifacts-dir is required"; }
[[ -n "$BASE_IMAGE" ]] || { usage >&2; die "--base-image is required"; }
[[ -d "$ARTIFACTS_DIR" ]] || die "artifacts dir not found: $ARTIFACTS_DIR"
[[ -f "$BASE_IMAGE" ]] || die "base image not found: $BASE_IMAGE"
[[ "$VM_NAME" != */* && "$VM_NAME" != "." && "$VM_NAME" != ".." ]] || die "invalid --vm-name: $VM_NAME"
[[ "$MEMORY_MB" =~ ^[0-9]+$ && "$MEMORY_MB" -ge 512 ]] || die "--memory-mb must be an integer >= 512"
[[ "$CPUS" =~ ^[0-9]+$ && "$CPUS" -ge 1 ]] || die "--cpus must be an integer >= 1"
[[ "$BUILD_TIMEOUT" =~ ^[0-9]+$ && "$BUILD_TIMEOUT" -ge 60 ]] || die "--build-timeout must be an integer >= 60"

ARTIFACTS_DIR="$(cd -- "$ARTIFACTS_DIR" && pwd)"
BASE_IMAGE="$(cd -- "$(dirname -- "$BASE_IMAGE")" && pwd)/$(basename -- "$BASE_IMAGE")"
[[ -n "$LOCK" ]] || LOCK="$ARTIFACTS_DIR/versions.lock.json"
[[ -f "$LOCK" ]] || die "filled lock not found: $LOCK (run prepare-artifacts.sh --fill first)"
LOCK="$(cd -- "$(dirname -- "$LOCK")" && pwd)/$(basename -- "$LOCK")"

for cmd in jq sha256sum stat timeout; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required"
done
if [[ -z "$QEMU_IMG_BIN" ]]; then
  if [[ -x /usr/bin/qemu-img ]]; then
    QEMU_IMG_BIN="/usr/bin/qemu-img"
  else
    QEMU_IMG_BIN="qemu-img"
  fi
fi
command -v "$QEMU_IMG_BIN" >/dev/null 2>&1 || die "qemu-img is required: $QEMU_IMG_BIN"
QEMU_IMG_BIN="$(command -v "$QEMU_IMG_BIN")"
command -v "$QEMU_BIN" >/dev/null 2>&1 || die "QEMU binary not found: $QEMU_BIN"
QEMU_BIN="$(command -v "$QEMU_BIN")"
[[ -r /dev/kvm && -w /dev/kvm ]] || die "KVM is not available (/dev/kvm missing or not read/write)"
if [[ "$SKIP_SMOKE" -ne 1 ]]; then
  command -v socat >/dev/null 2>&1 || die "socat is required by smoke-test.sh"
fi

if command -v xorriso >/dev/null 2>&1; then
  ISO_TOOL="xorriso"
elif command -v genisoimage >/dev/null 2>&1; then
  ISO_TOOL="genisoimage"
elif command -v mkisofs >/dev/null 2>&1; then
  ISO_TOOL="mkisofs"
else
  die "xorriso, genisoimage or mkisofs is required to create the cloud-init seed ISO"
fi

# Resolve/create output dir; refuse to overwrite an existing image/manifest.
OUT_PARENT="$(dirname -- "$OUTPUT_DIR")"
OUT_BASE="$(basename -- "$OUTPUT_DIR")"
[[ "$OUT_BASE" != "." && "$OUT_BASE" != ".." ]] || die "invalid --output-dir: $OUTPUT_DIR"
mkdir -p -- "$OUT_PARENT"
OUT_PARENT="$(cd -- "$OUT_PARENT" && pwd)"
OUTPUT_DIR="$OUT_PARENT/$OUT_BASE"
IMAGE="$OUTPUT_DIR/$VM_NAME"
MANIFEST="$OUTPUT_DIR/image-manifest.json"
[[ ! -e "$IMAGE" ]] || die "output image already exists: $IMAGE (remove it or pass --output-dir)"
[[ ! -e "$MANIFEST" ]] || die "output manifest already exists: $MANIFEST (remove it or pass --output-dir)"
mkdir -p -- "$OUTPUT_DIR" "$BUILD_DIR"
BUILD_DIR="$(cd -- "$BUILD_DIR" && pwd)"

info "Verifying operator artifacts, configs and base image against $LOCK"
"$SCRIPT_DIR/prepare-artifacts.sh" \
  --artifacts-dir "$ARTIFACTS_DIR" \
  --out "$LOCK" \
  --base-image "$BASE_IMAGE" \
  --qemu-binary "$QEMU_BIN"

WORK="$(mktemp -d "$BUILD_DIR/seed.XXXXXX")"
SEED_DIR="$WORK/seed"
SEED_ISO="$WORK/cidata.iso"
SERIAL_LOG="$WORK/serial.log"
SUCCESS=0
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ "$SUCCESS" -eq 1 && "$KEEP_WORK" -ne 1 ]]; then
    rm -rf -- "$WORK"
  else
    echo "build scratch directory kept: $WORK" >&2
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

info "Staging cloud-init NoCloud seed ISO (label cidata) using $ISO_TOOL"
mkdir -p "$SEED_DIR/payload"
cp -- "$LINUX_DIR/cloud-init/user-data.tpl" "$SEED_DIR/user-data"
cp -- "$LINUX_DIR/cloud-init/meta-data" "$SEED_DIR/meta-data"
cp -- "$LINUX_DIR/cloud-init/network-config" "$SEED_DIR/network-config"
cp -- "$LINUX_DIR/cloud-init/provision.sh" "$SEED_DIR/provision.sh"
cp -- "$ARTIFACTS_DIR/frida-server" "$SEED_DIR/payload/frida-server"
cp -- "$ARTIFACTS_DIR/argus-launcher" "$SEED_DIR/payload/argus-launcher"
cp -- "$ARTIFACTS_DIR/argus-pause.so" "$SEED_DIR/payload/argus-pause.so"
cp -- "$LOCK" "$SEED_DIR/payload/versions.lock.json"
cp -- "$LINUX_DIR/systemd/argus-frida.service" "$SEED_DIR/payload/argus-frida.service"
cp -- "$LINUX_DIR/audit/argus.rules" "$SEED_DIR/payload/argus.rules"
cp -- "$LINUX_DIR/sysctl/99-argus.conf" "$SEED_DIR/payload/99-argus.conf"
chmod 0755 "$SEED_DIR/provision.sh" "$SEED_DIR/payload/frida-server" "$SEED_DIR/payload/argus-launcher"
chmod 0644 "$SEED_DIR/user-data" "$SEED_DIR/meta-data" "$SEED_DIR/network-config"
chmod 0644 "$SEED_DIR/payload/versions.lock.json" "$SEED_DIR/payload/argus-pause.so" \
  "$SEED_DIR/payload/argus-frida.service" "$SEED_DIR/payload/argus.rules" \
  "$SEED_DIR/payload/99-argus.conf"

case "$ISO_TOOL" in
  xorriso)
    xorriso -as mkisofs -o "$SEED_ISO" -V cidata -J -R -quiet "$SEED_DIR" >/dev/null 2>&1 \
      || die "xorriso failed to create seed ISO"
    ;;
  genisoimage|mkisofs)
    "$ISO_TOOL" -o "$SEED_ISO" -V cidata -J -R -quiet "$SEED_DIR" >/dev/null 2>&1 \
      || die "$ISO_TOOL failed to create seed ISO"
    ;;
esac
[[ -s "$SEED_ISO" ]] || die "seed ISO was not created: $SEED_ISO"
info "Seed ISO ready ($(stat -c %s -- "$SEED_ISO") bytes)"

info "Copying base image to $IMAGE"
cp --reflink=auto -- "$BASE_IMAGE" "$IMAGE"
chmod 0644 -- "$IMAGE"

show_serial_tail() {
  if [[ -s "$SERIAL_LOG" ]]; then
    echo "--- last 40 lines of build serial log ($SERIAL_LOG) ---" >&2
    tail -n 40 -- "$SERIAL_LOG" >&2 || true
  fi
}

info "Booting build VM (KVM, q35, virtio-blk, user-mode net WITHOUT restrict=on for apt; timeout ${BUILD_TIMEOUT}s)"
set +e
timeout --foreground "${BUILD_TIMEOUT}s" "$QEMU_BIN" \
  -name argus-linux-build \
  -machine q35,accel=kvm \
  -cpu host \
  -smp "$CPUS" \
  -m "$MEMORY_MB" \
  -drive "file=$IMAGE,if=virtio,format=qcow2" \
  -netdev "user,id=buildnet" \
  -device virtio-net-pci,netdev=buildnet \
  -drive "file=$SEED_ISO,if=virtio,readonly=on,format=raw" \
  -boot order=c \
  -serial "file:$SERIAL_LOG" \
  -display none -monitor none -no-reboot
qemu_rc=$?
set -e

if [[ "$qemu_rc" -eq 124 || "$qemu_rc" -eq 137 ]]; then
  show_serial_tail
  die "build VM did not power off within ${BUILD_TIMEOUT}s (provisioning likely hung or failed before poweroff); image left at $IMAGE; serial log: $SERIAL_LOG"
fi
if [[ "$qemu_rc" -ne 0 ]]; then
  show_serial_tail
  die "QEMU exited with status $qemu_rc; image left at $IMAGE; serial log: $SERIAL_LOG"
fi
[[ -s "$IMAGE" ]] || die "build did not produce a non-empty image: $IMAGE"

qformat="$("$QEMU_IMG_BIN" info --output=json -- "$IMAGE" 2>/dev/null | jq -r '.format // empty' || true)"
[[ "$qformat" == "qcow2" ]] || die "output image format is '${qformat:-unknown}', expected qcow2: $IMAGE"
info "Build VM powered off; output image is qcow2"

chmod 0444 -- "$IMAGE"
info "Golden image marked read-only: $IMAGE"

GUEST_MARKER="$OUTPUT_DIR/guest-marker.json"
rm -f -- "$GUEST_MARKER"
if [[ "$SKIP_SMOKE" -ne 1 ]]; then
  info "Running smoke test against a temporary overlay (runtime contract: restrict=on)"
  if ! "$SCRIPT_DIR/smoke-test.sh" --image "$IMAGE" \
      --qemu-img-binary "$QEMU_IMG_BIN" \
      --save-marker "$GUEST_MARKER"; then
    die "smoke test failed; image left read-only at $IMAGE for inspection (chmod u+w to boot manually; serial log: $SERIAL_LOG)"
  fi
  [[ -s "$GUEST_MARKER" ]] || die "smoke test succeeded but did not save $GUEST_MARKER"
fi

info "Generating image manifest"
MANIFEST_ARGS=(--image "$IMAGE" --lock "$LOCK" --output "$MANIFEST")
if [[ -s "$GUEST_MARKER" ]]; then
  MANIFEST_ARGS+=(--marker "$GUEST_MARKER")
fi
if [[ -n "$SOURCE_COMMIT" ]]; then
  MANIFEST_ARGS+=(--source-commit "$SOURCE_COMMIT")
fi
"$SCRIPT_DIR/manifest.sh" "${MANIFEST_ARGS[@]}"

SUCCESS=1
cat <<EOF

Build finished. Next steps:
  # Install for the default linux-debian-minimal profile:
  install -m 0444 "$IMAGE" /var/lib/argus/images/linux-debian-minimal.qcow2
  install -m 0644 "$MANIFEST" /var/lib/argus/images/linux-debian-minimal.manifest.json

  # Re-verify provenance later:
  $SCRIPT_DIR/manifest.sh --verify "$MANIFEST" --image "$IMAGE" --lock "$LOCK"

  # Re-run the clone smoke test (optional):
  $SCRIPT_DIR/smoke-test.sh --image "$IMAGE" --manifest "$MANIFEST"
EOF
