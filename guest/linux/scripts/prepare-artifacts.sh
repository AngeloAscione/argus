#!/usr/bin/env bash
# ARGUS Linux Golden Image - operator artifact staging and validation.
#
# Two modes:
#   --fill     Compute SHA-256 for operator artifacts (in --artifacts-dir),
#              the Debian 12 genericcloud base qcow2 (--base-image), optional
#              QEMU binary (--qemu-binary), and repo configs, then write the
#              filled versions.lock.json (default: <artifacts-dir>/versions.lock.json).
#              Existing non-null hashes that differ require --overwrite-hashes.
#              The version fields (base_image.version, qemu.host_version) must
#              already be edited by the operator; placeholders are rejected.
#   (default)  Verify an already filled versions.lock.json: every required
#              sha256 field is 64-hex, artifact/config hashes match files, and
#              the base image and QEMU binary hashes match when paths are
#              supplied. Null or REPLACE_WITH values are rejected.
#
# Operator artifacts (in --artifacts-dir, flat):
#   frida-server        Frida 17.32.3 linux-x86_64 (frida-server-17.32.3-linux-x86_64)
#   argus-launcher      static x86_64-unknown-linux-musl binary built from
#                       guest/linux/argus-launcher
#   argus-pause.so      LD_PRELOAD pause shim built from guest/linux/argus-pause
#   versions.lock.json  filled lock (produced by --fill)
#
# Nothing is downloaded. Verify upstream-published hashes before pinning.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: prepare-artifacts.sh --artifacts-dir DIR [options]

Options:
  --artifacts-dir DIR   Directory with operator binaries (required).
  --fill                Compute/fill hashes into the lock (else verify mode).
  --out PATH            Filled lock path (default: <artifacts-dir>/versions.lock.json).
  --template PATH       Template lock (default: guest/linux/versions.lock.json).
  --base-image PATH     Debian 12 genericcloud qcow2 to hash/verify (required with --fill).
  --qemu-binary PATH    qemu-system-x86_64 to hash (stored in qemu.binary_sha256, optional).
  --overwrite-hashes    In --fill mode, allow replacing a different existing hash.
  -h, --help            Show this help.

Examples:
  # First pin (operator has edited base_image.version and qemu.host_version):
  scripts/prepare-artifacts.sh --fill \
    --artifacts-dir /srv/argus/inputs/linux/artifacts \
    --out /srv/argus/inputs/linux/artifacts/versions.lock.json \
    --base-image /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
    --qemu-binary /usr/bin/qemu-system-x86_64

  # Verify before build:
  scripts/prepare-artifacts.sh \
    --artifacts-dir /srv/argus/inputs/linux/artifacts \
    --out /srv/argus/inputs/linux/artifacts/versions.lock.json \
    --base-image /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

ARTIFACTS_DIR=""
LOCK_OUT=""
TEMPLATE="$LINUX_DIR/versions.lock.json"
BASE_IMAGE=""
QEMU_BINARY=""
MODE="verify"
OVERWRITE_HASHES=0

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
need_value() { [[ $# -ge 2 && -n "${2:-}" ]] || die "option $1 requires a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --artifacts-dir) need_value "$@"; ARTIFACTS_DIR="$2"; shift 2 ;;
    --out) need_value "$@"; LOCK_OUT="$2"; shift 2 ;;
    --template) need_value "$@"; TEMPLATE="$2"; shift 2 ;;
    --base-image) need_value "$@"; BASE_IMAGE="$2"; shift 2 ;;
    --qemu-binary) need_value "$@"; QEMU_BINARY="$2"; shift 2 ;;
    --fill) MODE="fill"; shift ;;
    --overwrite-hashes) OVERWRITE_HASHES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ARTIFACTS_DIR" ]] || { usage >&2; die "--artifacts-dir is required"; }
command -v jq >/dev/null 2>&1 || die "jq is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
[[ -d "$ARTIFACTS_DIR" ]] || die "artifacts dir not found: $ARTIFACTS_DIR"
ARTIFACTS_DIR="$(cd -- "$ARTIFACTS_DIR" && pwd)"
[[ -n "$LOCK_OUT" ]] || LOCK_OUT="$ARTIFACTS_DIR/versions.lock.json"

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

validate_lock_shape() {
  local lock="$1"
  jq -e '.schema_version == "1.0"' "$lock" >/dev/null || die "lock schema_version must be 1.0"
  jq -e '.base_image and .qemu and .artifacts and .configs' "$lock" >/dev/null \
    || die "lock missing base_image/qemu/artifacts/configs sections"
  for key in frida_server argus_launcher argus_pause; do
    jq -e --arg k "$key" '.artifacts[$k].file and (.artifacts[$k].file | type == "string")' "$lock" >/dev/null \
      || die "lock missing artifacts.$key.file"
  done
  local count
  count="$(jq -r '.configs | keys | length' "$lock")"
  [[ "$count" =~ ^[0-9]+$ && "$count" -ge 1 ]] || die "lock missing configs entries"
  local file
  while IFS= read -r file; do
    [[ -n "$file" && "$file" != */* && "$file" != "." && "$file" != ".." ]] \
      || die "invalid config file name in lock: '$file'"
  done < <(jq -r '.configs[] | .file // empty' "$lock")
  local src
  while IFS= read -r src; do
    check_non_placeholder "configs.*.source" "$src"
  done < <(jq -r '.configs[] | .source // empty' "$lock")
}

[[ -f "$TEMPLATE" ]] || die "template lock not found: $TEMPLATE"
for path_var in BASE_IMAGE QEMU_BINARY; do
  value="${!path_var}"
  if [[ -n "$value" ]]; then
    [[ -f "$value" ]] || die "$path_var not found: $value"
  fi
done

if [[ "$MODE" == "fill" ]]; then
  [[ -n "$BASE_IMAGE" ]] || die "--base-image is required in --fill mode"
  base="$LOCK_OUT"
  [[ -f "$base" ]] || base="$TEMPLATE"
  [[ -f "$base" ]] || die "lock template not found: $base"
  validate_lock_shape "$base"

  work="$(mktemp)"
  trapped=1
  trap 'rm -f "${work:-}"' EXIT
  cp -- "$base" "$work"

  set_hash() {
    local filter="$1" label="$2" new_sha="$3" existing lower
    existing="$(jq -r "$filter // empty" "$work")"
    if [[ -n "$existing" && "$existing" != "null" && "$existing" != "" ]]; then
      lower="${existing,,}"
      if [[ "$lower" != "$new_sha" && "$OVERWRITE_HASHES" -ne 1 ]]; then
        die "hash mismatch for $label: lock has $existing, file has $new_sha (pass --overwrite-hashes only after verifying upstream)"
      fi
    fi
    local tmp
    tmp="$(mktemp)"
    jq --arg sha "$new_sha" "$filter = \$sha" "$work" > "$tmp"
    mv -- "$tmp" "$work"
    info "filled $label = $new_sha"
  }

  # Artifacts.
  for key in frida_server argus_launcher argus_pause; do
    file="$(jq -r ".artifacts.$key.file // empty" "$work")"
    [[ -n "$file" ]] || die "lock missing artifacts.$key.file"
    path="$ARTIFACTS_DIR/$file"
    [[ -f "$path" ]] || die "missing operator artifact for $key: $path"
    [[ -s "$path" ]] || die "operator artifact for $key is empty: $path"
    sha="$(sha256_file "$path")"
    set_hash ".artifacts.$key.sha256" "artifacts.$key ($file)" "$sha"
  done

  # Repo configs (unit, audit rules, sysctl, provisioning/cloud-init files).
  while IFS= read -r key; do
    src_rel="$(jq -r --arg k "$key" '.configs[$k].source // empty' "$work")"
    [[ -n "$src_rel" ]] || die "lock missing configs.$key.source"
    src_path="$LINUX_DIR/$src_rel"
    [[ -f "$src_path" ]] || die "missing repo config for $key: $src_path"
    media_name="$(jq -r --arg k "$key" '.configs[$k].file // empty' "$work")"
    [[ -n "$media_name" && "$media_name" != */* ]] || die "lock missing/invalid configs.$key.file"
    sha="$(sha256_file "$src_path")"
    set_hash ".configs.$key.sha256" "configs.$key ($src_rel)" "$sha"
  done < <(jq -r '.configs | keys[]' "$work")

  # Base image.
  sha="$(sha256_file "$BASE_IMAGE")"
  set_hash ".base_image.sha256" "base_image" "$sha"
  tmp="$(mktemp)"
  jq --arg f "$(basename -- "$BASE_IMAGE")" '.base_image.file = $f' "$work" > "$tmp" \
    && mv -- "$tmp" "$work"

  if [[ -n "$QEMU_BINARY" ]]; then
    sha="$(sha256_file "$QEMU_BINARY")"
    set_hash ".qemu.binary_sha256" "QEMU binary" "$sha"
  fi

  # Versions/metadata must be set by the operator.
  check_non_placeholder "base_image.version" "$(jq -r '.base_image.version // empty' "$work")"
  check_non_placeholder "base_image.source_url" "$(jq -r '.base_image.source_url // empty' "$work")"
  check_non_placeholder "base_image.file" "$(jq -r '.base_image.file // empty' "$work")"
  check_non_placeholder "qemu.host_version" "$(jq -r '.qemu.host_version // empty' "$work")"
  while IFS= read -r key; do
    check_non_placeholder "artifacts.$key.version" "$(jq -r --arg k "$key" '.artifacts[$k].version // empty' "$work")"
  done < <(jq -r '.artifacts | keys[]' "$work")
  while IFS= read -r key; do
    check_non_placeholder "configs.$key.version" "$(jq -r --arg k "$key" '.configs[$k].version // empty' "$work")"
  done < <(jq -r '.configs | keys[]' "$work")

  mkdir -p -- "$(dirname -- "$LOCK_OUT")"
  out_tmp="$LOCK_OUT.new.$$"
  cp -- "$work" "$out_tmp"
  mv -- "$out_tmp" "$LOCK_OUT"
  rm -f -- "$work"
  trap - EXIT
  info "wrote filled lock to $LOCK_OUT"
  exit 0
fi

# --- Verify mode -----------------------------------------------------------
[[ -f "$LOCK_OUT" ]] || die "filled lock not found: $LOCK_OUT (run prepare-artifacts.sh --fill first)"
validate_lock_shape "$LOCK_OUT"

is_sha256_hex "$(jq -r '.base_image.sha256 // empty' "$LOCK_OUT")" \
  || die "lock field .base_image.sha256 must be a 64-char lowercase sha256 (got '$(jq -r '.base_image.sha256 // empty' "$LOCK_OUT")')"
for key in frida_server argus_launcher argus_pause; do
  value="$(jq -r --arg k "$key" '.artifacts[$k].sha256 // empty' "$LOCK_OUT")"
  is_sha256_hex "$value" || die "lock field .artifacts.$key.sha256 must be a 64-char lowercase sha256 (got '$value')"
done
while IFS= read -r key; do
  value="$(jq -r --arg k "$key" '.configs[$k].sha256 // empty' "$LOCK_OUT")"
  is_sha256_hex "$value" || die "lock field .configs.$key.sha256 must be a 64-char lowercase sha256 (got '$value')"
done < <(jq -r '.configs | keys[]' "$LOCK_OUT")
qemu_sha="$(jq -r '.qemu.binary_sha256 // empty' "$LOCK_OUT")"
if [[ -n "$qemu_sha" && "$qemu_sha" != "null" ]]; then
  is_sha256_hex "$qemu_sha" || die "lock field .qemu.binary_sha256 must be null or 64-char lowercase sha256 (got '$qemu_sha')"
fi

check_non_placeholder "base_image.version" "$(jq -r '.base_image.version // empty' "$LOCK_OUT")"
check_non_placeholder "base_image.source_url" "$(jq -r '.base_image.source_url // empty' "$LOCK_OUT")"
check_non_placeholder "base_image.file" "$(jq -r '.base_image.file // empty' "$LOCK_OUT")"
check_non_placeholder "qemu.host_version" "$(jq -r '.qemu.host_version // empty' "$LOCK_OUT")"
while IFS= read -r key; do
  check_non_placeholder "artifacts.$key.version" "$(jq -r --arg k "$key" '.artifacts[$k].version // empty' "$LOCK_OUT")"
done < <(jq -r '.artifacts | keys[]' "$LOCK_OUT")
while IFS= read -r key; do
  check_non_placeholder "configs.$key.version" "$(jq -r --arg k "$key" '.configs[$k].version // empty' "$LOCK_OUT")"
done < <(jq -r '.configs | keys[]' "$LOCK_OUT")

check_hash() {
  local label="$1" path="$2" expected="$3" actual
  [[ -f "$path" ]] || die "missing $label: $path"
  actual="$(sha256_file "$path")"
  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for $label ($path): lock=$expected actual=$actual"
  fi
  info "$label ok ($actual)"
}

for key in frida_server argus_launcher argus_pause; do
  file="$(jq -r --arg k "$key" '.artifacts[$k].file // empty' "$LOCK_OUT")"
  [[ -n "$file" ]] || die "lock missing artifacts.$key.file"
  expected="$(jq -r --arg k "$key" '.artifacts[$k].sha256' "$LOCK_OUT")"
  check_hash "artifacts.$key ($file)" "$ARTIFACTS_DIR/$file" "$expected"
done

while IFS= read -r key; do
  src_rel="$(jq -r --arg k "$key" '.configs[$k].source // empty' "$LOCK_OUT")"
  [[ -n "$src_rel" ]] || die "lock missing configs.$key.source"
  expected="$(jq -r --arg k "$key" '.configs[$k].sha256' "$LOCK_OUT")"
  check_hash "configs.$key ($src_rel)" "$LINUX_DIR/$src_rel" "$expected"
done < <(jq -r '.configs | keys[]' "$LOCK_OUT")

if [[ -n "$BASE_IMAGE" ]]; then
  check_hash "base image" "$BASE_IMAGE" "$(jq -r '.base_image.sha256' "$LOCK_OUT")"
else
  info "base image not supplied to verify; lock hash retained ($(jq -r '.base_image.sha256' "$LOCK_OUT"))"
fi
if [[ -n "$QEMU_BINARY" ]]; then
  if [[ -n "$qemu_sha" && "$qemu_sha" != "null" ]]; then
    check_hash "QEMU binary" "$QEMU_BINARY" "$qemu_sha"
  else
    info "QEMU binary hash not pinned in lock (optional field); skipping binary hash check"
  fi
fi

info "All required artifacts, configs and hashes verified against $LOCK_OUT"
