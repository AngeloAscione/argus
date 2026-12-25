#!/usr/bin/env bash
# ARGUS Golden Image — operator artifact staging/validation.
#
# Two modes:
#   --fill     Compute SHA-256 for operator artifacts (in --artifacts-dir),
#              repo configs (Sysmon XML, Frida JS, API list), and optionally
#              the Windows/virtio-win ISOs + QEMU binary, and write the filled
#              versions.lock.json (default: <artifacts-dir>/versions.lock.json).
#              Existing non-null hashes that differ require --overwrite-hashes.
#   (default)  Verify an already filled versions.lock.json: every required
#              sha256 field is 64-hex, artifact/config hashes match the files,
#              and ISO/QEMU hashes match when their paths are supplied.
#
# Operator artifacts (in --artifacts-dir, flat):
#   Sysmon64.exe          (Sysmon 15.x, from operator download)
#   frida-server.exe      (frida-server-<ver>-windows-x86_64.exe renamed)
#   argus-launcher.exe    (built from guest/windows/argus-launcher)
#   versions.lock.json    (produced by --fill)
#
# Repo configs referenced by the lock template (hashed from --repo-root):
#   sysmon/argus-sysmon.xml, frida/argus-trace.js, frida/api-list.json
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
  --template PATH       Template lock (default: guest/windows/versions.lock.json).
  --windows-iso PATH    Windows 10/11 ISO to hash/verify.
  --virtio-iso PATH     virtio-win ISO to hash/verify.
  --qemu-binary PATH    qemu-system-x86_64 to hash (stored in qemu.binary_sha256).
  --overwrite-hashes    In --fill mode, allow replacing a different existing hash.
  -h, --help            Show this help.

Examples:
  # First pin (operator has verified upstream hashes manually):
  scripts/prepare-artifacts.sh --fill \
    --artifacts-dir /srv/argus/inputs/artifacts \
    --windows-iso /srv/argus/inputs/iso/windows.iso \
    --virtio-iso /srv/argus/inputs/iso/virtio-win.iso \
    --qemu-binary /usr/bin/qemu-system-x86_64

  # Verify before build:
  scripts/prepare-artifacts.sh \
    --artifacts-dir /srv/argus/inputs/artifacts \
    --windows-iso /srv/argus/inputs/iso/windows.iso \
    --virtio-iso /srv/argus/inputs/iso/virtio-win.iso
EOF
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
WINDOWS_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

ARTIFACTS_DIR=""
LOCK_OUT=""
TEMPLATE="$WINDOWS_DIR/versions.lock.json"
WINDOWS_ISO=""
VIRTIO_ISO=""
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
    --windows-iso) need_value "$@"; WINDOWS_ISO="$2"; shift 2 ;;
    --virtio-iso) need_value "$@"; VIRTIO_ISO="$2"; shift 2 ;;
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

is_sha256_hex() {
  [[ "${1:-}" =~ ^[0-9a-f]{64}$ ]]
}

for iso_var in WINDOWS_ISO VIRTIO_ISO QEMU_BINARY; do
  value="${!iso_var}"
  if [[ -n "$value" ]]; then
    [[ -f "$value" ]] || die "$iso_var not found: $value"
  fi
done

if [[ "$MODE" == "fill" ]]; then
  base="$LOCK_OUT"
  [[ -f "$base" ]] || base="$TEMPLATE"
  [[ -f "$base" ]] || die "lock template not found: $base"
  jq -e '.schema_version == "1.0"' "$base" >/dev/null || die "lock schema_version must be 1.0"

  work="$(mktemp)"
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

  for key in sysmon frida_server argus_launcher; do
    file="$(jq -r ".artifacts.$key.file // empty" "$work")"
    [[ -n "$file" ]] || die "lock missing artifacts.$key.file"
    path="$ARTIFACTS_DIR/$file"
    [[ -f "$path" ]] || die "missing operator artifact for $key: $path"
    [[ -s "$path" ]] || die "operator artifact for $key is empty: $path"
    sha="$(sha256_file "$path")"
    set_hash ".artifacts.$key.sha256" "artifacts.$key ($file)" "$sha"
  done

  for key in sysmon frida_script frida_api_list; do
    src_rel="$(jq -r ".configs.$key.source // empty" "$work")"
    [[ -n "$src_rel" ]] || die "lock missing configs.$key.source"
    src_path="$WINDOWS_DIR/$src_rel"
    [[ -f "$src_path" ]] || die "missing repo config for $key: $src_path"
    media_name="$(jq -r ".configs.$key.file // empty" "$work")"
    [[ -n "$media_name" ]] || die "lock missing configs.$key.file"
    if [[ "$(basename -- "$src_rel")" != "$media_name" ]]; then
      die "configs.$key.file ($media_name) must match basename of source ($(basename -- "$src_rel")) so Packer cd_files places it where provisioning expects it"
    fi
    sha="$(sha256_file "$src_path")"
    set_hash ".configs.$key.sha256" "configs.$key ($src_rel)" "$sha"
  done

  if [[ -n "$WINDOWS_ISO" ]]; then
    sha="$(sha256_file "$WINDOWS_ISO")"
    set_hash ".windows.iso_sha256" "windows ISO" "$sha"
    tmp="$(mktemp)"
    jq --arg f "$(basename -- "$WINDOWS_ISO")" '.windows.iso_file = $f' "$work" > "$tmp" && mv -- "$tmp" "$work"
  fi
  if [[ -n "$VIRTIO_ISO" ]]; then
    sha="$(sha256_file "$VIRTIO_ISO")"
    set_hash ".virtio_win.iso_sha256" "virtio-win ISO" "$sha"
    tmp="$(mktemp)"
    jq --arg f "$(basename -- "$VIRTIO_ISO")" '.virtio_win.iso_file = $f' "$work" > "$tmp" && mv -- "$tmp" "$work"
  fi
  if [[ -n "$QEMU_BINARY" ]]; then
    sha="$(sha256_file "$QEMU_BINARY")"
    set_hash ".qemu.binary_sha256" "QEMU binary" "$sha"
  fi

  for pair in ".windows.version|windows.version" ".qemu.host_version|qemu.host_version" ".virtio_win.version|virtio_win.version"; do
    expr="${pair%%|*}"
    label="${pair##*|}"
    value="$(jq -r "$expr // empty" "$work")"
    if [[ -z "$value" || "$value" == *REPLACE_WITH* ]]; then
      die "lock field $label is unset or still a placeholder ('$value'); edit versions.lock.json before building"
    fi
  done

  mkdir -p -- "$(dirname -- "$LOCK_OUT")"
  out_tmp="$LOCK_OUT.new.$$"
  cp -- "$work" "$out_tmp"
  mv -- "$out_tmp" "$LOCK_OUT"
  info "wrote filled lock to $LOCK_OUT"
  exit 0
fi

# --- Verify mode ---------------------------------------------------------
[[ -f "$LOCK_OUT" ]] || die "filled lock not found: $LOCK_OUT (run prepare-artifacts.sh --fill first)"
jq -e '.schema_version == "1.0"' "$LOCK_OUT" >/dev/null || die "lock schema_version must be 1.0"

for field in \
  '.windows.iso_sha256' \
  '.virtio_win.iso_sha256' \
  '.artifacts.sysmon.sha256' \
  '.artifacts.frida_server.sha256' \
  '.artifacts.argus_launcher.sha256' \
  '.configs.sysmon.sha256' \
  '.configs.frida_script.sha256' \
  '.configs.frida_api_list.sha256'; do
  value="$(jq -r "$field // empty" "$LOCK_OUT")"
  is_sha256_hex "$value" || die "lock field $field must be a 64-char lowercase sha256 (got '$value'); run --fill or edit the lock"
done
qemu_sha="$(jq -r '.qemu.binary_sha256 // empty' "$LOCK_OUT")"
if [[ -n "$qemu_sha" && "$qemu_sha" != "null" ]]; then
  is_sha256_hex "$qemu_sha" || die "lock field .qemu.binary_sha256 must be null or 64-char lowercase sha256 (got '$qemu_sha')"
fi

for field in '.windows.version' '.qemu.host_version' '.virtio_win.version'; do
  value="$(jq -r "$field // empty" "$LOCK_OUT")"
  if [[ -z "$value" || "$value" == *REPLACE_WITH* ]]; then
    die "lock field $field is unset or still a placeholder ('$value')"
  fi
done

check_hash() {
  local label="$1" path="$2" expected="$3" actual
  [[ -f "$path" ]] || die "missing $label: $path"
  actual="$(sha256_file "$path")"
  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for $label ($path): lock=$expected actual=$actual"
  fi
  info "$label ok ($actual)"
}

for key in sysmon frida_server argus_launcher; do
  file="$(jq -r ".artifacts.$key.file // empty" "$LOCK_OUT")"
  [[ -n "$file" ]] || die "lock missing artifacts.$key.file"
  expected="$(jq -r ".artifacts.$key.sha256" "$LOCK_OUT")"
  check_hash "artifacts.$key ($file)" "$ARTIFACTS_DIR/$file" "$expected"
done

for key in sysmon frida_script frida_api_list; do
  src_rel="$(jq -r ".configs.$key.source // empty" "$LOCK_OUT")"
  [[ -n "$src_rel" ]] || die "lock missing configs.$key.source"
  media_name="$(jq -r ".configs.$key.file // empty" "$LOCK_OUT")"
  if [[ "$(basename -- "$src_rel")" != "$media_name" ]]; then
    die "configs.$key.file ($media_name) must match basename of source ($(basename -- "$src_rel"))"
  fi
  expected="$(jq -r ".configs.$key.sha256" "$LOCK_OUT")"
  check_hash "configs.$key ($src_rel)" "$WINDOWS_DIR/$src_rel" "$expected"
done

if [[ -n "$WINDOWS_ISO" ]]; then
  check_hash "windows ISO" "$WINDOWS_ISO" "$(jq -r '.windows.iso_sha256' "$LOCK_OUT")"
else
  info "windows ISO not supplied to verify; lock hash retained ($(jq -r '.windows.iso_sha256' "$LOCK_OUT"))"
fi
if [[ -n "$VIRTIO_ISO" ]]; then
  check_hash "virtio-win ISO" "$VIRTIO_ISO" "$(jq -r '.virtio_win.iso_sha256' "$LOCK_OUT")"
else
  info "virtio-win ISO not supplied to verify; lock hash retained ($(jq -r '.virtio_win.iso_sha256' "$LOCK_OUT"))"
fi
if [[ -n "$QEMU_BINARY" ]]; then
  if [[ -n "$qemu_sha" && "$qemu_sha" != "null" ]]; then
    check_hash "QEMU binary" "$QEMU_BINARY" "$qemu_sha"
  else
    info "QEMU binary hash not pinned in lock (optional field); skipping binary hash check"
  fi
fi

info "All required artifacts and hashes verified against $LOCK_OUT"
