#!/usr/bin/env bash
# ARGUS Linux Golden Image - host-side clone smoke test.
#
# Boots a temporary qcow2 overlay backed by the golden image (the backing file
# is never modified), waits for QGA guest-ping and the image marker, waits for
# the Frida management port (hostfwd 127.0.0.1:<port> -> guest 27042, served by
# argus-frida.service via the runtime eth0 DHCP), runs the in-guest readiness
# checks through QGA guest-exec, shuts the guest down, and asserts the backing
# image SHA-256 is unchanged. Requires KVM, qemu-system-x86_64, qemu-img, socat,
# jq, base64, timeout, sha256sum.
#
# QEMU flags match the runtime contract used by argus-hypervisor:
#   -machine q35,accel=kvm -cpu host -drive file=overlay.qcow2,if=virtio,format=qcow2
#   -netdev user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:<port>-:27042
#   -device virtio-net-pci,netdev=argusnet
#   -chardev socket,id=qga0,path=<sock>,server=on,wait=off
#   -device virtio-serial-pci -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: smoke-test.sh --image PATH [options]

Options:
  --image PATH             Golden qcow2 image (required; used as overlay backing).
  --manifest PATH          image-manifest.json to verify image SHA/size first.
  --save-marker PATH       Save the guest image-marker.json read via QGA to PATH.
  --frida-host-port N      Host loopback port for hostfwd (default: 27042).
  --memory-mb N            Guest RAM MiB (default: 1024).
  --cpus N                 vCPUs (default: 1).
  --qemu-binary PATH       qemu-system-x86_64 path (default: qemu-system-x86_64).
  --qemu-img-binary PATH   qemu-img path (default: /usr/bin/qemu-img when present,
                           to avoid Android SDK copies shadowing qemu-img in PATH).
  --boot-timeout N         Seconds to wait for QGA + marker (default: 240).
  --frida-timeout N        Seconds to wait for the Frida management port (default: 180).
  --verify-timeout N       Seconds for in-guest readiness checks (default: 120).
  --shutdown-timeout N     Seconds to wait for guest poweroff (default: 60).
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
MEMORY_MB=1024
CPUS=1
QEMU_BIN="qemu-system-x86_64"
QEMU_IMG_BIN=""
BOOT_TIMEOUT=240
FRIDA_TIMEOUT=180
VERIFY_TIMEOUT=120
SHUTDOWN_TIMEOUT=60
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
    --qemu-img-binary) need_value "$@"; QEMU_IMG_BIN="$2"; shift 2 ;;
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

for range_pair in \
  "FRIDA_HOST_PORT:$FRIDA_HOST_PORT" "MEMORY_MB:$MEMORY_MB" "CPUS:$CPUS" \
  "BOOT_TIMEOUT:$BOOT_TIMEOUT" "FRIDA_TIMEOUT:$FRIDA_TIMEOUT" \
  "VERIFY_TIMEOUT:$VERIFY_TIMEOUT" "SHUTDOWN_TIMEOUT:$SHUTDOWN_TIMEOUT"; do
  name="${range_pair%%:*}"
  value="${range_pair##*:}"
  [[ "$value" =~ ^[0-9]+$ && "$value" -ge 1 ]] || die "--$name must be a positive integer (got '$value')"
done
[[ "$FRIDA_HOST_PORT" -le 65535 ]] || die "--frida-host-port out of range"

if [[ -z "$QEMU_IMG_BIN" ]]; then
  if [[ -x /usr/bin/qemu-img ]]; then
    QEMU_IMG_BIN="/usr/bin/qemu-img"
  else
    QEMU_IMG_BIN="qemu-img"
  fi
fi
command -v "$QEMU_IMG_BIN" >/dev/null 2>&1 || die "qemu-img is required: $QEMU_IMG_BIN"
QEMU_IMG_BIN="$(command -v "$QEMU_IMG_BIN")"
for cmd in socat jq sha256sum stat base64 timeout; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required"
done
command -v "$QEMU_BIN" >/dev/null 2>&1 || die "QEMU binary not found: $QEMU_BIN"
QEMU_BIN="$(command -v "$QEMU_BIN")"
[[ -r /dev/kvm && -w /dev/kvm ]] || die "KVM is not available (/dev/kvm missing or not read/write)"

EXPECTED_IMAGE_ID=""
if [[ -n "$MANIFEST" ]]; then
  info "Verifying image against manifest $MANIFEST"
  "$SCRIPT_DIR/manifest.sh" --verify "$MANIFEST" --image "$IMAGE_ABS"
  EXPECTED_IMAGE_ID="$(jq -r '.image_id // empty' "$MANIFEST")"
fi

BEFORE_SHA="$(sha256sum -- "$IMAGE_ABS" | awk '{print $1}')"
TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/argus-linux-smoke.XXXXXX")"
OVERLAY="$TMPDIR/overlay.qcow2"
QGA_SOCK="$TMPDIR/qga.sock"
PIDFILE="$TMPDIR/qemu.pid"
SERIAL_LOG="$TMPDIR/serial.log"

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
  if (( rc != 0 )) && [[ -s "$SERIAL_LOG" ]]; then
    echo "--- last 30 lines of smoke VM serial log ---" >&2
    tail -n 30 -- "$SERIAL_LOG" >&2 || true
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
"$QEMU_IMG_BIN" create -f qcow2 -F qcow2 -b "$IMAGE_ABS" "$OVERLAY" >/dev/null

info "Booting clone (KVM, q35, restrict=on user-net, hostfwd 127.0.0.1:${FRIDA_HOST_PORT}->27042)"
"$QEMU_BIN" \
  -name argus-linux-smoke \
  -machine q35,accel=kvm \
  -cpu host \
  -smp "$CPUS" \
  -m "$MEMORY_MB" \
  -drive "file=$OVERLAY,if=virtio,format=qcow2" \
  -netdev "user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:${FRIDA_HOST_PORT}-:27042" \
  -device virtio-net-pci,netdev=argusnet \
  -chardev "socket,id=qga0,path=$QGA_SOCK,server=on,wait=off" \
  -device virtio-serial-pci \
  -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
  -display none -monitor none -serial "file:$SERIAL_LOG" \
  -boot order=c -no-reboot \
  -pidfile "$PIDFILE" -daemonize
[[ -s "$PIDFILE" ]] || die "QEMU did not start (pidfile missing); is port ${FRIDA_HOST_PORT} free and KVM available?"
QEMU_PID="$(cat -- "$PIDFILE")"

qga_call() {
  local payload="$1"
  # Keep stdin open briefly: closing the UNIX socket immediately after write
  # can discard the QGA response before QEMU forwards it from the guest.
  ( printf '%s\n' "$payload"; sleep 1 ) |
    timeout 10 socat - "UNIX-CONNECT:$QGA_SOCK" 2>/dev/null | head -n1 || true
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

qga_read_file() {
  local guest_path="$1" host_path="$2" handle resp count b64
  resp="$(qga_call "$(jq -cn --arg p "$guest_path" '{execute:"guest-file-open",arguments:{path:$p,mode:"r"}}')")"
  handle="$(jq -r '.return // empty' <<<"$resp" 2>/dev/null || true)"
  if [[ ! "$handle" =~ ^[0-9]+$ ]]; then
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

info "Reading image marker /var/lib/argus/image-id.txt"
MARKER_TXT="$TMPDIR/image-id.txt"
marker_ok=0
marker_deadline=$((SECONDS + BOOT_TIMEOUT))
while (( SECONDS < marker_deadline )); do
  if qga_read_file '/var/lib/argus/image-id.txt' "$MARKER_TXT" 2>/dev/null; then
    marker="$(tr -d '[:space:]' < "$MARKER_TXT" 2>/dev/null || true)"
    if [[ "$marker" =~ ^argus-linux-x86_64-[0-9a-f]{16}$ ]]; then
      marker_ok=1
      break
    fi
  fi
  sleep 1
done
[[ "$marker_ok" -eq 1 ]] || die "image marker missing, empty or malformed at /var/lib/argus/image-id.txt"
info "Image marker: $marker"
if [[ -n "$EXPECTED_IMAGE_ID" && "$marker" != "$EXPECTED_IMAGE_ID" ]]; then
  die "guest marker '$marker' does not match manifest image_id '$EXPECTED_IMAGE_ID'"
fi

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
  info "Frida management port reachable (eth0 DHCP + argus-frida.service running)"
else
  echo "ERROR: Frida management port not reachable within ${FRIDA_TIMEOUT}s" >&2
fi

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

read -r -d '' READY_SCRIPT <<'READY_EOF' || true
set -u
fail=0
ok() { printf 'ok: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1"; fail=1; }
check() {
  local desc="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi
}

printf 'hostname=%s kernel=%s\n' "$(hostname)" "$(uname -r)"
check "qemu-guest-agent.service active" systemctl is-active --quiet qemu-guest-agent.service
check "qemu-guest-agent.service enabled" systemctl is-enabled --quiet qemu-guest-agent.service
check "argus-frida.service active" systemctl is-active --quiet argus-frida.service
check "argus-frida.service enabled" systemctl is-enabled --quiet argus-frida.service
check "auditd.service active" systemctl is-active --quiet auditd.service
check "auditd.service enabled" systemctl is-enabled --quiet auditd.service
check "/opt/argus/frida-server executable" /usr/bin/test -x /opt/argus/frida-server
check "/opt/argus/argus-launcher executable" /usr/bin/test -x /opt/argus/argus-launcher
check "/opt/argus/argus-pause.so readable" /usr/bin/test -r /opt/argus/argus-pause.so
check "versions.lock.json installed" /usr/bin/test -s /opt/argus/versions.lock.json

if [ -x /opt/argus/argus-launcher ] && /usr/sbin/runuser -u argus -- /opt/argus/argus-launcher --version 2>/dev/null | grep -q '^argus-launcher '; then
  ok "argus-launcher --version runs as argus"
else
  bad "argus-launcher --version runs as argus"
fi

check "run dir owner/mode argus:argus 750" /usr/bin/test "$(stat -c '%U:%G %a' /var/lib/argus/run)" = "argus:argus 750"
check "run dir empty at boot" /usr/bin/test -z "$(ls -A /var/lib/argus/run)"
check "home dir owner/mode argus:argus 750" /usr/bin/test "$(stat -c '%U:%G %a' /home/argus)" = "argus:argus 750"
check "sample placeholder owner/mode root:root 755" /usr/bin/test "$(stat -c '%U:%G %a' /home/argus/argus-sample.bin)" = "root:root 755"
check "argus can read sample placeholder" /usr/sbin/runuser -u argus -- /usr/bin/test -r /home/argus/argus-sample.bin
check "argus can execute sample placeholder" /usr/sbin/runuser -u argus -- /usr/bin/test -x /home/argus/argus-sample.bin
check "argus not in sudo group" /usr/bin/test -z "$(id -nG argus | tr ' ' '\n' | grep -E '^(sudo|adm|wheel|root)$' || true)"
check "argus password locked" /usr/bin/grep -q '^argus:!' /etc/shadow
check "default debian user absent" bash -c "! id -u debian >/dev/null 2>&1"

check "image-id.txt present" /usr/bin/test -s /var/lib/argus/image-id.txt
check "image-marker.json present" /usr/bin/test -s /var/lib/argus/image-marker.json
check "provision-failed.flag absent" /usr/bin/test ! -e /var/lib/argus/provision-failed.flag
check "cloud-init disabled marker" /usr/bin/test -e /etc/cloud/cloud-init.disabled
check "audit.log exists" /usr/bin/test -e /var/log/audit/audit.log
check "audit rules argus_exec loaded" bash -c "auditctl -l 2>/dev/null | grep -q argus_exec"
check "audit rules argus_file loaded" bash -c "auditctl -l 2>/dev/null | grep -q argus_file"
check "audit rules argus_net loaded" bash -c "auditctl -l 2>/dev/null | grep -q argus_net"
check "kernel.yama.ptrace_scope=0" /usr/bin/test "$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null)" = "0"
check "eth0 interface present" /usr/bin/test -e /sys/class/net/eth0
check "systemd-networkd.service active" systemctl is-active --quiet systemd-networkd.service
if command -v netplan >/dev/null 2>&1; then
  check "netplan config /etc/netplan/01-argus-eth0.yaml present" /usr/bin/test -s /etc/netplan/01-argus-eth0.yaml
fi
check "SSH services inactive" bash -c "! systemctl is-active --quiet ssh.service sshd.service ssh.socket 2>/dev/null"
check "net.ifnames=0 in /etc/default/grub" /usr/bin/grep -q 'net.ifnames=0' /etc/default/grub

if [ "$fail" -eq 0 ]; then
  printf 'ARGUS image readiness: OK\n'
  exit 0
fi
printf 'ARGUS image readiness: FAILED\n'
exit 1
READY_EOF

info "Running in-guest readiness checks via QGA guest-exec (deadline ${VERIFY_TIMEOUT}s)"
qga_exec '/bin/bash' "$(jq -cn --arg s "$READY_SCRIPT" '["-c", $s]')" "$VERIFY_TIMEOUT"
if [[ -n "$GE_OUT" ]]; then echo "--- guest readiness stdout ---"; printf '%s\n' "$GE_OUT"; fi
if [[ -n "$GE_ERR" ]]; then echo "--- guest readiness stderr ---" >&2; printf '%s\n' "$GE_ERR" >&2; fi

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
  if qga_read_file '/var/lib/argus/image-marker.json' "$SAVE_MARKER"; then
    if jq -e --arg id "$marker" '.type == "argus.linux_golden_image.marker" and .image_id == $id' "$SAVE_MARKER" >/dev/null 2>&1; then
      info "Saved guest marker to $SAVE_MARKER"
    else
      echo "ERROR: saved marker is not a valid ARGUS Linux marker for $marker: $SAVE_MARKER" >&2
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
  echo "WARN: guest-shutdown did not power off; falling back to guest-exec poweroff -f" >&2
  qga_exec '/usr/sbin/poweroff' '["-f"]' 15 >/dev/null 2>&1 || true
  deadline=$((SECONDS + 20))
  while kill -0 "$QEMU_PID" 2>/dev/null && (( SECONDS < deadline )); do
    sleep 1
  done
fi
if kill -0 "$QEMU_PID" 2>/dev/null; then
  echo "ERROR: QEMU did not exit after shutdown request" >&2
  rc=1
fi

if (( rc == 0 )); then
  info "ARGUS Linux smoke test: OK (backing image unchanged, sha256=$BEFORE_SHA)"
fi
exit "$rc"
