#!/usr/bin/env bash
# ARGUS Golden Image — host-side clone smoke test.
#
# Boots a temporary qcow2 overlay backed by the golden image (the backing file
# is never modified), waits for QGA, waits for the Frida management port
# (hostfwd 127.0.0.1:<port> -> guest 27042, served by the argus logon task),
# runs C:\ProgramData\ARGUS\bin\step-verify-readiness.ps1 -RequireMarker via
# QGA guest-exec, shuts the guest down, and asserts the backing image SHA-256
# is unchanged. Requires KVM, qemu-system-x86_64, qemu-img, socat, jq,
# base64, timeout, sha256sum.
#
# QEMU flags match the M2 runtime contract:
#   -enable-kvm -machine q35 -drive file=overlay.qcow2,if=virtio,format=qcow2
#   -netdev user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:<port>-:27042
#   -device virtio-net-pci,netdev=mgmt
#   -chardev socket,id=qga0,path=<sock>,server=on,wait=off
#   -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: smoke-test.sh --image PATH [options]

Options:
  --image PATH             Golden qcow2 image (required; used as overlay backing).
  --manifest PATH          image-manifest.json to verify image SHA/size first.
  --save-marker PATH       Save the guest image-marker.json read via QGA to PATH.
  --frida-host-port N      Host loopback port for hostfwd (default: 27042).
  --memory-mb N            Guest RAM MiB (default: 4096).
  --cpus N                 vCPUs (default: 2).
  --qemu-binary PATH       qemu-system-x86_64 path (default: qemu-system-x86_64).
  --boot-timeout N         Seconds to wait for QGA (default: 240).
  --frida-timeout N        Seconds to wait for Frida port (default: 240).
  --verify-timeout N       Seconds for guest readiness script (default: 180).
  --shutdown-timeout N     Seconds to wait for guest poweroff (default: 90).
  --keep-temp              Keep the temporary overlay/socket directory on exit.
  -h, --help               Show this help.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }
need_value() { [[ $# -ge 2 && -n "${2:-}" ]] || die "option $1 requires a value"; }

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

IMAGE=""
MANIFEST=""
SAVE_MARKER=""
FRIDA_HOST_PORT=27042
MEMORY_MB=4096
CPUS=2
QEMU_BIN="qemu-system-x86_64"
BOOT_TIMEOUT=240
FRIDA_TIMEOUT=240
VERIFY_TIMEOUT=180
SHUTDOWN_TIMEOUT=90
KEEP_TEMP=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) need_value "$@"; IMAGE="$2"; shift 2 ;;
    --manifest) need_value "$@"; MANIFEST="$2"; shift 2 ;;
    --save-marker) need_value "$@"; SAVE_MARKER="$2"; shift 2 ;;
    --frida-host-port) need_value "$@"; FRIDA_HOST_PORT="$2"; shift 2 ;;
    --memory-mb) need_value "$@"; MEMORY_MB="$2"; shift 2 ;;
    --cpus) need_value "$@"; CPUS="$2"; shift 2 ;;
    --qemu-binary) need_value "$@"; QEMU_BIN="$2"; shift 2 ;;
    --boot-timeout) need_value "$@"; BOOT_TIMEOUT="$2"; shift 2 ;;
    --frida-timeout) need_value "$@"; FRIDA_TIMEOUT="$2"; shift 2 ;;
    --verify-timeout) need_value "$@"; VERIFY_TIMEOUT="$2"; shift 2 ;;
    --shutdown-timeout) need_value "$@"; SHUTDOWN_TIMEOUT="$2"; shift 2 ;;
    --keep-temp) KEEP_TEMP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$IMAGE" ]] || { usage >&2; die "--image is required"; }
[[ -f "$IMAGE" ]] || die "image not found: $IMAGE"
IMAGE_ABS="$(cd -- "$(dirname -- "$IMAGE")" && pwd)/$(basename -- "$IMAGE")"

for cmd in qemu-img socat jq sha256sum stat base64 timeout; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required"
done
command -v "$QEMU_BIN" >/dev/null 2>&1 || die "QEMU binary not found: $QEMU_BIN"

if [[ -n "$MANIFEST" ]]; then
  info "Verifying image against manifest $MANIFEST"
  "$SCRIPT_DIR/manifest.sh" --verify "$MANIFEST" --image "$IMAGE_ABS"
fi

BEFORE_SHA="$(sha256sum -- "$IMAGE_ABS" | awk '{print $1}')"
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/argus-smoke.XXXXXX")"
OVERLAY="$TMPDIR/overlay.qcow2"
QGA_SOCK="$TMPDIR/qga.sock"
PIDFILE="$TMPDIR/qemu.pid"

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ -f "$PIDFILE" ]]; then
    local pid
    pid="$(cat -- "$PIDFILE" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -- "$pid" 2>/dev/null || true
      local i=0
      while kill -0 "$pid" 2>/dev/null && (( i < 10 )); do
        sleep 1
        i=$((i + 1))
      done
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 -- "$pid" 2>/dev/null || true
      fi
    fi
  fi
  local after
  after="$(sha256sum -- "$IMAGE_ABS" | awk '{print $1}')"
  if [[ "$after" != "$BEFORE_SHA" ]]; then
    echo "ERROR: backing image changed during smoke test ($BEFORE_SHA -> $after)" >&2
    rc=1
  fi
  if [[ "$KEEP_TEMP" -eq 1 ]]; then
    echo "smoke test temp dir kept: $TMPDIR" >&2
  else
    rm -rf -- "$TMPDIR"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

info "Creating temporary overlay backed by $IMAGE_ABS"
qemu-img create -f qcow2 -F qcow2 -b "$IMAGE_ABS" "$OVERLAY" >/dev/null

info "Booting clone (KVM, q35, isolated user-net, hostfwd 127.0.0.1:${FRIDA_HOST_PORT}->27042)"
"$QEMU_BIN" \
  -enable-kvm \
  -cpu host \
  -machine q35 \
  -m "$MEMORY_MB" \
  -smp "$CPUS" \
  -drive "file=$OVERLAY,if=virtio,format=qcow2" \
  -netdev "user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:${FRIDA_HOST_PORT}-:27042" \
  -device virtio-net-pci,netdev=mgmt \
  -chardev "socket,id=qga0,path=$QGA_SOCK,server=on,wait=off" \
  -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
  -display none -monitor none -serial none \
  -pidfile "$PIDFILE" -daemonize
[[ -s "$PIDFILE" ]] || die "QEMU did not start (pidfile missing); is port ${FRIDA_HOST_PORT} free and KVM available?"
QEMU_PID="$(cat -- "$PIDFILE")"

qga_call() {
  local payload="$1"
  printf '%s\n' "$payload" | timeout 10 socat - "UNIX-CONNECT:$QGA_SOCK" 2>/dev/null | head -n1 || true
}

info "Waiting for QEMU Guest Agent (deadline ${BOOT_TIMEOUT}s)"
qga_ok=0
deadline=$((SECONDS + BOOT_TIMEOUT))
while (( SECONDS < deadline )); do
  if [[ -S "$QGA_SOCK" ]]; then
    resp="$(qga_call '{"execute":"guest-ping"}')"
    if [[ -n "$resp" ]] && jq -e 'has("return")' >/dev/null 2>&1 <<<"$resp"; then
      qga_ok=1
      break
    fi
  fi
  sleep 2
done
if (( qga_ok == 0 )); then
  die "QGA did not respond within ${BOOT_TIMEOUT}s"
fi
info "QGA ready"

GE_EXIT=""
GE_OUT=""
GE_ERR=""
qga_exec() {
  local path="$1" argjson="$2" timeout_s="$3"
  local req resp pid status deadline out_b64 err_b64
  req="$(jq -cn --arg p "$path" --argjson a "$argjson" \
    '{execute:"guest-exec",arguments:{path:$p,arg:$a,"capture-output":true}}')"
  resp="$(qga_call "$req")"
  pid="$(jq -r '.return.pid // empty' <<<"$resp" 2>/dev/null || true)"
  if [[ -z "$pid" ]]; then
    GE_EXIT="-1"
    GE_OUT=""
    GE_ERR="guest-exec failed: $resp"
    return 0
  fi
  deadline=$((SECONDS + timeout_s))
  while (( SECONDS < deadline )); do
    status="$(qga_call "$(jq -cn --argjson p "$pid" '{execute:"guest-exec-status",arguments:{pid:$p}}')")"
    if [[ -n "$status" ]] && [[ "$(jq -r '.return.exited // false' <<<"$status" 2>/dev/null || true)" == "true" ]]; then
      GE_EXIT="$(jq -r '.return.exitcode // 0' <<<"$status")"
      out_b64="$(jq -r '.["return"]["out-data"] // empty' <<<"$status")"
      err_b64="$(jq -r '.["return"]["err-data"] // empty' <<<"$status")"
      GE_OUT=""
      GE_ERR=""
      if [[ -n "$out_b64" ]]; then GE_OUT="$(base64 -d <<<"$out_b64" 2>/dev/null || true)"; fi
      if [[ -n "$err_b64" ]]; then GE_ERR="$(base64 -d <<<"$err_b64" 2>/dev/null || true)"; fi
      return 0
    fi
    sleep 1
  done
  GE_EXIT="-2"
  GE_OUT=""
  GE_ERR="guest-exec timed out after ${timeout_s}s (path=$path)"
  return 0
}

qga_read_file() {
  local guest_path="$1" host_path="$2" handle resp count b64
  resp="$(qga_call "$(jq -cn --arg p "$guest_path" '{execute:"guest-file-open",arguments:{path:$p,mode:"r"}}')")"
  handle="$(jq -r '.return // empty' <<<"$resp" 2>/dev/null || true)"
  if [[ ! "$handle" =~ ^[0-9]+$ ]]; then
    echo "WARN: guest-file-open failed for $guest_path: $resp" >&2
    return 1
  fi
  : > "$host_path"
  while :; do
    resp="$(qga_call "$(jq -cn --argjson h "$handle" '{execute:"guest-file-read",arguments:{handle:$h,count:4096}}')")"
    count="$(jq -r '.return.count // 0' <<<"$resp" 2>/dev/null || true)"
    b64="$(jq -r '.["return"]["buf-b64"] // empty' <<<"$resp" 2>/dev/null || true)"
    if [[ -n "$b64" ]]; then
      base64 -d <<<"$b64" >> "$host_path" 2>/dev/null || true
    fi
    if [[ ! "$count" =~ ^[0-9]+$ ]] || (( count == 0 )); then
      break
    fi
  done
  qga_call "$(jq -cn --argjson h "$handle" '{execute:"guest-file-close",arguments:{handle:$h}}')" >/dev/null || true
  return 0
}

# Frida server is started at logon of the argus user; wait for the hostfwd port.
info "Waiting for Frida management port on 127.0.0.1:${FRIDA_HOST_PORT} (deadline ${FRIDA_TIMEOUT}s)"
frida_ok=0
deadline=$((SECONDS + FRIDA_TIMEOUT))
while (( SECONDS < deadline )); do
  if timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/${FRIDA_HOST_PORT}" 2>/dev/null; then
    frida_ok=1
    break
  fi
  sleep 2
done
if (( frida_ok == 1 )); then
  info "Frida port reachable (argus logon task running)"
else
  echo "WARNING: Frida management port not reachable within ${FRIDA_TIMEOUT}s" >&2
fi

info "Running guest readiness verification (includes image marker)"
VERIFY_ARGS='["-NoProfile","-ExecutionPolicy","Bypass","-File","C:\\ProgramData\\ARGUS\\bin\\step-verify-readiness.ps1","-RequireMarker","-FridaListenHost","0.0.0.0","-FridaPort","27042"]'
qga_exec 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' "$VERIFY_ARGS" "$VERIFY_TIMEOUT"
if [[ -n "$GE_OUT" ]]; then echo "--- guest verify stdout ---"; printf '%s\n' "$GE_OUT"; fi
if [[ -n "$GE_ERR" ]]; then echo "--- guest verify stderr ---"; printf '%s\n' "$GE_ERR" >&2; fi

rc=0
if [[ "$GE_EXIT" != "0" ]] || ! grep -q 'ARGUS image readiness: OK' <<<"$GE_OUT"; then
  echo "ERROR: guest readiness verification failed (exit=$GE_EXIT)" >&2
  rc=1
fi
if (( frida_ok == 0 )); then
  echo "ERROR: Frida management port was not reachable" >&2
  rc=1
fi

if [[ -n "$SAVE_MARKER" ]]; then
  mkdir -p -- "$(dirname -- "$SAVE_MARKER")"
  if qga_read_file 'C:\ProgramData\ARGUS\image-marker.json' "$SAVE_MARKER"; then
    if jq -e '.type == "argus.golden_image.marker"' "$SAVE_MARKER" >/dev/null 2>&1; then
      info "Saved guest marker to $SAVE_MARKER"
    else
      echo "ERROR: saved marker is not valid ARGUS marker JSON: $SAVE_MARKER" >&2
      rc=1
    fi
  else
    echo "ERROR: could not read guest image-marker.json via QGA" >&2
    rc=1
  fi
fi

info "Requesting clean guest shutdown"
qga_call '{"execute":"guest-shutdown","arguments":{"mode":"powerdown"}}' >/dev/null || true
deadline=$((SECONDS + SHUTDOWN_TIMEOUT))
while kill -0 "$QEMU_PID" 2>/dev/null && (( SECONDS < deadline )); do
  sleep 1
done
if kill -0 "$QEMU_PID" 2>/dev/null; then
  echo "WARN: guest-shutdown did not power off; falling back to shutdown.exe" >&2
  qga_exec 'C:\Windows\System32\shutdown.exe' '["/s","/t","0","/f"]' 15
  deadline=$((SECONDS + 30))
  while kill -0 "$QEMU_PID" 2>/dev/null && (( SECONDS < deadline )); do
    sleep 1
  done
fi
if kill -0 "$QEMU_PID" 2>/dev/null; then
  echo "ERROR: QEMU did not exit after shutdown request" >&2
  rc=1
fi

if (( rc == 0 )); then
  info "ARGUS smoke test: OK (backing image unchanged, sha256=$BEFORE_SHA)"
fi
exit "$rc"
