#!/usr/bin/env bash
# ARGUS Linux Golden Image - generate/verify image-manifest.json.
#
# Create mode (default):
#   scripts/manifest.sh --image output/argus-linux-golden.qcow2 \
#     --lock artifacts/versions.lock.json \
#     [--marker output/guest-marker.json] [--output output/image-manifest.json] \
#     [--source-commit <sha>]
#
#   Validates the filled lock (required sha256 fields + pinned versions),
#   computes the qcow2 SHA-256/size/virtual size, derives
#   image_id = argus-linux-x86_64-<first 16 hex of lock SHA-256> (matching the
#   guest /var/lib/argus/image-id.txt), optionally checks and embeds the guest
#   image-marker.json read by smoke-test.sh --save-marker, and writes the
#   manifest plus <manifest>.sha256 sidecar.
#
# Verify mode:
#   scripts/manifest.sh --verify output/image-manifest.json \
#     --image output/argus-linux-golden.qcow2 [--lock artifacts/versions.lock.json]
#
#   Re-hashes the image and checks it against the manifest (and lock).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  manifest.sh --image IMAGE --lock LOCK [--output MANIFEST] [options]
  manifest.sh --verify MANIFEST --image IMAGE [--lock LOCK]

Create options:
  --image PATH           Golden qcow2 image (required).
  --lock PATH            Filled versions.lock.json (required).
  --output PATH          Manifest output (default: dirname(image)/image-manifest.json).
  --marker PATH          Guest image-marker.json saved during smoke test (optional).
  --source-commit STR    Source revision recorded in builder.source_commit.

Verify options:
  --verify MANIFEST      Verify IMAGE against MANIFEST.
  --image PATH           Image to hash (required).
  --lock PATH            Also verify manifest lock sha256 + image_id (optional).

  -h, --help             Show this help.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
need_value() { [[ $# -ge 2 && -n "${2:-}" ]] || die "option $1 requires a value"; }

sha256_file() {
  local path="$1"
  [[ -f "$path" ]] || die "missing file: $path"
  sha256sum -- "$path" | awk '{print $1}'
}

is_sha256_hex() { [[ "${1:-}" =~ ^[0-9a-f]{64}$ ]]; }

check_non_placeholder() {
  local label="$1" value="$2"
  if [[ -z "$value" || "$value" == "null" || "$value" == *REPLACE_WITH* ]]; then
    die "lock field $label is unset or still a placeholder ('$value')"
  fi
}

validate_filled_lock() {
  local lock="$1" key value
  jq -e '.schema_version == "1.0" and .base_image and .qemu and .artifacts and .configs' "$lock" >/dev/null \
    || die "lock is missing schema/sections: $lock"
  is_sha256_hex "$(jq -r '.base_image.sha256 // empty' "$lock")" \
    || die "lock field .base_image.sha256 must be a 64-char lowercase sha256"
  for key in frida_server argus_launcher; do
    value="$(jq -r --arg k "$key" '.artifacts[$k].sha256 // empty' "$lock")"
    is_sha256_hex "$value" || die "lock field .artifacts.$key.sha256 must be a 64-char lowercase sha256 (got '$value')"
  done
  local count
  count="$(jq -r '.configs | keys | length' "$lock")"
  [[ "$count" =~ ^[0-9]+$ && "$count" -ge 1 ]] || die "lock missing configs entries"
  while IFS= read -r key; do
    value="$(jq -r --arg k "$key" '.configs[$k].sha256 // empty' "$lock")"
    is_sha256_hex "$value" || die "lock field .configs.$key.sha256 must be a 64-char lowercase sha256 (got '$value')"
  done < <(jq -r '.configs | keys[]' "$lock")
  local qemu_sha
  qemu_sha="$(jq -r '.qemu.binary_sha256 // empty' "$lock")"
  if [[ -n "$qemu_sha" && "$qemu_sha" != "null" ]]; then
    is_sha256_hex "$qemu_sha" || die "lock field .qemu.binary_sha256 must be null or 64-char sha256"
  fi
  check_non_placeholder "base_image.version" "$(jq -r '.base_image.version // empty' "$lock")"
  check_non_placeholder "base_image.source_url" "$(jq -r '.base_image.source_url // empty' "$lock")"
  check_non_placeholder "qemu.host_version" "$(jq -r '.qemu.host_version // empty' "$lock")"
  while IFS= read -r key; do
    check_non_placeholder "artifacts.$key.version" "$(jq -r --arg k "$key" '.artifacts[$k].version // empty' "$lock")"
  done < <(jq -r '.artifacts | keys[]' "$lock")
  while IFS= read -r key; do
    check_non_placeholder "configs.$key.version" "$(jq -r --arg k "$key" '.configs[$k].version // empty' "$lock")"
  done < <(jq -r '.configs | keys[]' "$lock")
}

IMAGE=""
LOCK=""
OUTPUT=""
MARKER=""
SOURCE_COMMIT=""
VERIFY_MANIFEST=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) need_value "$@"; IMAGE="$2"; shift 2 ;;
    --lock) need_value "$@"; LOCK="$2"; shift 2 ;;
    --output) need_value "$@"; OUTPUT="$2"; shift 2 ;;
    --marker) need_value "$@"; MARKER="$2"; shift 2 ;;
    --source-commit) need_value "$@"; SOURCE_COMMIT="$2"; shift 2 ;;
    --verify) need_value "$@"; VERIFY_MANIFEST="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v jq >/dev/null 2>&1 || die "jq is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"

# --- Verify mode ---------------------------------------------------------
if [[ -n "$VERIFY_MANIFEST" ]]; then
  [[ -n "$IMAGE" ]] || die "--image is required with --verify"
  [[ -f "$VERIFY_MANIFEST" ]] || die "manifest not found: $VERIFY_MANIFEST"
  [[ -f "$IMAGE" ]] || die "image not found: $IMAGE"
  jq -e '.manifest_type == "argus.linux_golden_image.manifest" and .schema_version == "1.0"' "$VERIFY_MANIFEST" >/dev/null \
    || die "not an ARGUS Linux image manifest (schema 1.0): $VERIFY_MANIFEST"
  expected_sha="$(jq -r '.image.sha256 // empty' "$VERIFY_MANIFEST")"
  expected_size="$(jq -r '.image.size_bytes // empty' "$VERIFY_MANIFEST")"
  expected_id="$(jq -r '.image_id // empty' "$VERIFY_MANIFEST")"
  [[ -n "$expected_sha" && -n "$expected_size" && -n "$expected_id" ]] || die "manifest missing image fields"
  actual_sha="$(sha256_file "$IMAGE")"
  actual_size="$(stat -c %s -- "$IMAGE")"
  [[ "$actual_sha" == "$expected_sha" ]] || die "image SHA-256 mismatch: manifest=$expected_sha actual=$actual_sha"
  [[ "$actual_size" == "$expected_size" ]] || die "image size mismatch: manifest=$expected_size actual=$actual_size"
  manifest_lock_sha="$(jq -r '.lock.sha256 // empty' "$VERIFY_MANIFEST")"
  is_sha256_hex "$manifest_lock_sha" || die "manifest lock.sha256 missing or invalid"
  derived_id="argus-linux-x86_64-${manifest_lock_sha:0:16}"
  [[ "$expected_id" == "$derived_id" ]] || die "image_id '$expected_id' != lock-derived '$derived_id'"
  expected_marker_id="$(jq -r '.expected_guest_marker.image_id // empty' "$VERIFY_MANIFEST")"
  [[ "$expected_marker_id" == "$expected_id" ]] || die "expected_guest_marker.image_id mismatch"
  if [[ "$(jq -r '.guest_marker != null' "$VERIFY_MANIFEST")" == "true" ]]; then
    [[ "$(jq -r '.guest_marker.image_id // empty' "$VERIFY_MANIFEST")" == "$expected_id" ]] \
      || die "guest_marker.image_id mismatch"
    [[ "$(jq -r '.guest_marker.lock_sha256 // empty' "$VERIFY_MANIFEST")" == "$manifest_lock_sha" ]] \
      || die "guest_marker.lock_sha256 mismatch"
  fi
  if [[ -n "$LOCK" ]]; then
    [[ -f "$LOCK" ]] || die "lock not found: $LOCK"
    lock_sha="$(sha256_file "$LOCK")"
    [[ "$lock_sha" == "$manifest_lock_sha" ]] || die "lock SHA-256 mismatch: manifest=$manifest_lock_sha actual=$lock_sha"
  fi
  info "manifest verification OK: $VERIFY_MANIFEST (image_id=$expected_id sha256=$actual_sha)"
  exit 0
fi

# --- Create mode ---------------------------------------------------------
[[ -n "$IMAGE" ]] || { usage >&2; die "--image is required"; }
[[ -n "$LOCK" ]] || { usage >&2; die "--lock is required"; }
[[ -f "$IMAGE" ]] || die "image not found: $IMAGE"
[[ -f "$LOCK" ]] || die "lock not found: $LOCK"
[[ -n "$OUTPUT" ]] || OUTPUT="$(dirname -- "$IMAGE")/image-manifest.json"

validate_filled_lock "$LOCK"

image_sha="$(sha256_file "$IMAGE")"
image_size="$(stat -c %s -- "$IMAGE")"
image_name="$(basename -- "$IMAGE")"
lock_sha="$(sha256_file "$LOCK")"
image_id="argus-linux-x86_64-${lock_sha:0:16}"

img_format="qcow2"
virtual_size_json="null"
QEMU_IMG_BIN="qemu-img"
if [[ -x /usr/bin/qemu-img ]]; then
  QEMU_IMG_BIN="/usr/bin/qemu-img"
fi
if command -v "$QEMU_IMG_BIN" >/dev/null 2>&1; then
  qinfo="$("$QEMU_IMG_BIN" info --output=json -- "$IMAGE" 2>/dev/null || true)"
  if [[ -n "$qinfo" ]]; then
    fmt="$(jq -r '.format // empty' <<<"$qinfo" 2>/dev/null || true)"
    if [[ -n "$fmt" && "$fmt" != "null" ]]; then img_format="$fmt"; fi
    vsize="$(jq -r '.["virtual-size"] // empty' <<<"$qinfo" 2>/dev/null || true)"
    if [[ "$vsize" =~ ^[0-9]+$ ]]; then virtual_size_json="$vsize"; fi
  fi
fi
if [[ "$img_format" != "qcow2" ]]; then
  die "image format is '$img_format', expected qcow2: $IMAGE"
fi

read_only_json=false
mode_octal="$(stat -c %a -- "$IMAGE")"
if (( (8#$mode_octal & 8#222) == 0 )); then
  read_only_json=true
fi

marker_json="null"
if [[ -n "$MARKER" ]]; then
  [[ -f "$MARKER" ]] || die "marker file not found: $MARKER"
  jq -e . "$MARKER" >/dev/null || die "marker is not valid JSON: $MARKER"
  marker_type="$(jq -r '.type // empty' "$MARKER")"
  marker_id="$(jq -r '.image_id // empty' "$MARKER")"
  marker_lock="$(jq -r '.lock_sha256 // empty' "$MARKER")"
  [[ "$marker_type" == "argus.linux_golden_image.marker" ]] \
    || die "marker type '$marker_type' is not 'argus.linux_golden_image.marker'"
  [[ "$marker_id" == "$image_id" ]] || die "marker image_id '$marker_id' does not match lock-derived '$image_id'"
  [[ "$marker_lock" == "$lock_sha" ]] || die "marker lock_sha256 '$marker_lock' does not match lock '$lock_sha'"
  marker_json="$(cat -- "$MARKER")"
fi

mkdir -p -- "$(dirname -- "$OUTPUT")"
tmp_out="$(mktemp "${OUTPUT}.tmp.XXXXXX")"
trap 'rm -f "${tmp_out:-}"' EXIT

jq -n \
  --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg image_id "$image_id" \
  --arg image_filename "$image_name" \
  --arg image_format "$img_format" \
  --arg image_sha256 "$image_sha" \
  --argjson image_size_bytes "$image_size" \
  --argjson virtual_size_bytes "$virtual_size_json" \
  --argjson read_only "$read_only_json" \
  --arg lock_filename "$(basename -- "$LOCK")" \
  --arg lock_sha256 "$lock_sha" \
  --arg source_commit "$SOURCE_COMMIT" \
  --argjson guest_marker "$marker_json" \
  --slurpfile lock "$LOCK" \
  '
  ($lock[0]) as $lk |
  {
    schema_version: "1.0",
    manifest_type: "argus.linux_golden_image.manifest",
    generated_at_utc: $generated_at,
    guest_profile: "linux-debian-minimal",
    image_id: $image_id,
    image: {
      filename: $image_filename,
      format: $image_format,
      size_bytes: $image_size_bytes,
      virtual_size_bytes: $virtual_size_bytes,
      sha256: $image_sha256,
      read_only: $read_only
    },
    lock: {
      filename: $lock_filename,
      sha256: $lock_sha256,
      schema_version: $lk.schema_version
    },
    base_image: $lk.base_image,
    qemu: $lk.qemu,
    artifacts: $lk.artifacts,
    configs: $lk.configs,
    expected_guest_marker: {
      image_id: $image_id,
      lock_sha256: $lock_sha256,
      image_id_file: "/var/lib/argus/image-id.txt",
      marker_file: "/var/lib/argus/image-marker.json"
    },
    guest_marker: $guest_marker,
    builder: {
      qemu_version: $lk.qemu.host_version,
      source_commit: (if $source_commit == "" then null else $source_commit end)
    }
  }' > "$tmp_out"

mv -- "$tmp_out" "$OUTPUT"
chmod 0644 -- "$OUTPUT"
trap - EXIT
manifest_sha="$(sha256_file "$OUTPUT")"
printf '%s  %s\n' "$manifest_sha" "$(basename -- "$OUTPUT")" > "${OUTPUT}.sha256"

info "wrote $OUTPUT"
info "image_id=$image_id image_sha256=$image_sha image_size_bytes=$image_size read_only=$read_only_json"
info "manifest_sha256=$manifest_sha (${OUTPUT}.sha256)"
