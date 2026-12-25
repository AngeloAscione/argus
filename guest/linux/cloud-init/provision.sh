#!/usr/bin/env bash
# ARGUS Debian 12 Linux Golden Image - guest-side provisioning.
#
# Invoked once by cloud-init at build time (cloud-init/user-data.tpl):
#   /bin/bash /run/argus-prov/provision.sh
#
# The cidata seed ISO is mounted read-only at /run/argus-prov (or SCRIPT_DIR)
# and contains:
#   provision.sh, user-data, meta-data, network-config, payload/
#   payload/{frida-server,argus-launcher,argus-pause.so,versions.lock.json,
#            argus-frida.service,argus.rules,99-argus.conf}
#
# Effects:
#   - installs qemu-guest-agent, auditd, ca-certificates (apt needs build-time
#     Internet; the runtime VM uses restrict=on and never installs packages)
#   - creates unprivileged user argus (no sudo, locked password)
#   - installs /opt/argus/{frida-server,argus-launcher,argus-pause.so,versions.lock.json}
#   - installs argus-frida.service (argus user, listens 0.0.0.0:27042),
#     auditd rules (keys argus_exec/argus_file/argus_net),
#     /etc/sysctl.d/99-argus.conf (kernel.yama.ptrace_scope=0)
#   - pins eth0 naming + DHCP for the runtime restrict=on interface
#   - creates /var/lib/argus/run (argus:argus 0750), /home/argus (argus:argus
#     0750) and the pre-created executable sample placeholder
#     /home/argus/argus-sample.bin (root:root 0755). QEMU Guest Agent creates
#     new files with mode 0666 (no execute bit); because this placeholder
#     already exists, guest-file-open("w") truncates it while preserving mode,
#     so the sample written by the host as root is readable/executable by
#     argus. Do not delete the placeholder from the host adapter.
#   - writes /var/lib/argus/image-id.txt (argus-linux-x86_64-<16 hex of lock
#     sha256>) and /var/lib/argus/image-marker.json
#   - disables SSH and cloud-init, cleans apt caches, powers off the VM.
#
# Any failure writes /var/lib/argus/provision-failed.flag, logs to
# /var/log/argus-provision.log, syncs and powers off with a non-zero exit so
# build.sh does not hang waiting for QEMU.

set -Eeuo pipefail

ARGUS_ROOT="/opt/argus"
ARGUS_STATE="/var/lib/argus"
RUN_DIR="${ARGUS_STATE}/run"
LOG_FILE="/var/log/argus-provision.log"
FAIL_FLAG="${ARGUS_STATE}/provision-failed.flag"
SAMPLE_DIR="/home/argus"
SAMPLE_PATH="${SAMPLE_DIR}/argus-sample.bin"
HOSTNAME_VALUE="argus-linux-golden"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD_DIR="${ARGUS_PAYLOAD_DIR:-${SCRIPT_DIR}/payload}"

mkdir -p "$ARGUS_STATE" /var/log
printf '' > "$LOG_FILE"
rm -f "$FAIL_FLAG"

log() {
  local line
  line="[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"
  printf '%s\n' "$line"
  printf '%s\n' "$line" >> "$LOG_FILE" || true
}

poweroff_guest() {
  sync
  if command -v poweroff >/dev/null 2>&1; then
    poweroff -f || true
  else
    /sbin/poweroff -f 2>/dev/null || /usr/sbin/poweroff -f 2>/dev/null || true
  fi
  # Last resort if poweroff(8) returned: request immediate power off via sysrq.
  if [ -w /proc/sysrq-trigger ]; then
    printf 'o' > /proc/sysrq-trigger 2>/dev/null || true
  fi
}

fail() {
  local message="$*"
  log "ERROR: $message"
  {
    date -u +%Y-%m-%dT%H:%M:%SZ
    printf '%s\n' "$message"
  } > "$FAIL_FLAG" 2>/dev/null || true
  sync
  poweroff_guest
  exit 1
}

on_err() {
  local exit_code=$?
  local line="$1"
  local command="$2"
  local message="provisioning failed at line ${line} (exit ${exit_code}): ${command}"
  printf '[%s] ERROR: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$message" || true
  {
    date -u +%Y-%m-%dT%H:%M:%SZ
    printf '%s\n' "$message"
  } > "$FAIL_FLAG" 2>/dev/null || true
  sync
  poweroff_guest
  exit "$exit_code"
}

trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR
trap 'fail "provisioning interrupted by signal"' INT TERM

show_log_tail() {
  tail -n 30 "$LOG_FILE" 2>/dev/null || true
}

run_logged() {
  local description="$1"
  shift
  if ! "$@" >> "$LOG_FILE" 2>&1; then
    show_log_tail >&2
    fail "$description failed"
  fi
}

[ "$(id -u)" -eq 0 ] || fail "provision.sh must run as root"
[ -r /etc/os-release ] || fail "/etc/os-release is missing"
# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = "debian" ] || fail "expected a Debian base image (ID=${ID:-unset})"
[ "${VERSION_ID:-}" = "12" ] || fail "expected Debian 12 bookworm (VERSION_ID=${VERSION_ID:-unset})"

log "ARGUS Linux Golden Image provisioning started (hostname $(hostname))"
log "Script dir: $SCRIPT_DIR; payload dir: $PAYLOAD_DIR"

# --- 1. Verify seed/payload presence and hashes against the filled lock ----
for required in \
  "$PAYLOAD_DIR/versions.lock.json" \
  "$PAYLOAD_DIR/frida-server" \
  "$PAYLOAD_DIR/argus-launcher" \
  "$PAYLOAD_DIR/argus-pause.so" \
  "$PAYLOAD_DIR/argus-frida.service" \
  "$PAYLOAD_DIR/argus.rules" \
  "$PAYLOAD_DIR/99-argus.conf" \
  "$SCRIPT_DIR/provision.sh" \
  "$SCRIPT_DIR/user-data" \
  "$SCRIPT_DIR/meta-data" \
  "$SCRIPT_DIR/network-config"; do
  [ -s "$required" ] || fail "required seed/payload file missing or empty: $required"
done

command -v python3 >/dev/null 2>&1 || fail "python3 is required for lock verification and marker generation"
log "Verifying payload and config SHA-256 against versions.lock.json"
if ! python3 - "$PAYLOAD_DIR" "$SCRIPT_DIR" >> "$LOG_FILE" 2>&1 <<'PY'
import hashlib
import json
import os
import re
import sys

payload_dir, script_dir = sys.argv[1], sys.argv[2]
lock_path = os.path.join(payload_dir, "versions.lock.json")
sha_re = re.compile(r"^[0-9a-f]{64}$")


def die(message):
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_version(label, value):
    if not isinstance(value, str) or not value.strip() or "REPLACE_WITH" in value:
        die(f"{label}: version is unset or still a placeholder ({value!r})")


def check_sha(label, path, expected):
    if not isinstance(expected, str) or not sha_re.match(expected):
        die(f"{label}: lock sha256 is missing, placeholder or invalid ({expected!r})")
    if not os.path.isfile(path) or os.path.getsize(path) == 0:
        die(f"{label}: missing or empty file {path}")
    actual = sha256_file(path)
    if actual != expected:
        die(f"{label}: SHA-256 mismatch for {path}: lock={expected} actual={actual}")


try:
    with open(lock_path, encoding="utf-8") as handle:
        lock = json.load(handle)
except Exception as error:  # noqa: BLE001 - report any parse error loudly
    die(f"cannot parse {lock_path}: {error}")

if lock.get("schema_version") != "1.0":
    die("versions.lock.json schema_version must be '1.0'")

base_image = lock.get("base_image")
if not isinstance(base_image, dict):
    die("versions.lock.json missing base_image")
check_version("base_image.version", base_image.get("version"))
source_url = base_image.get("source_url")
if not isinstance(source_url, str) or not source_url or "REPLACE_WITH" in source_url:
    die("base_image.source_url is unset or still a placeholder")
if not isinstance(base_image.get("sha256"), str) or not sha_re.match(base_image["sha256"]):
    die("base_image.sha256 is missing, placeholder or invalid")

qemu = lock.get("qemu")
if not isinstance(qemu, dict):
    die("versions.lock.json missing qemu")
check_version("qemu.host_version", qemu.get("host_version"))

artifact_specs = {
    "frida_server": ("frida-server", os.path.join(payload_dir, "frida-server")),
    "argus_launcher": ("argus-launcher", os.path.join(payload_dir, "argus-launcher")),
    "argus_pause": ("argus-pause.so", os.path.join(payload_dir, "argus-pause.so")),
}
for key, (expected_file, path) in artifact_specs.items():
    entry = (lock.get("artifacts") or {}).get(key)
    if not isinstance(entry, dict):
        die(f"versions.lock.json missing artifacts.{key}")
    if entry.get("file") != expected_file:
        die(f"artifacts.{key}.file must be '{expected_file}' (got {entry.get('file')!r})")
    check_version(f"artifacts.{key}.version", entry.get("version"))
    check_sha(f"artifacts.{key}", path, entry.get("sha256"))

config_specs = {
    "argus_frida_unit": os.path.join(payload_dir, "argus-frida.service"),
    "argus_audit_rules": os.path.join(payload_dir, "argus.rules"),
    "argus_sysctl": os.path.join(payload_dir, "99-argus.conf"),
    "provision_script": os.path.join(script_dir, "provision.sh"),
    "cloud_init_user_data": os.path.join(script_dir, "user-data"),
    "cloud_init_meta_data": os.path.join(script_dir, "meta-data"),
    "cloud_init_network_config": os.path.join(script_dir, "network-config"),
}
for key, path in config_specs.items():
    entry = (lock.get("configs") or {}).get(key)
    if not isinstance(entry, dict):
        die(f"versions.lock.json missing configs.{key}")
    expected_name = os.path.basename(path)
    if entry.get("file") != expected_name:
        die(f"configs.{key}.file must be '{expected_name}' (got {entry.get('file')!r})")
    check_version(f"configs.{key}.version", entry.get("version"))
    if not isinstance(entry.get("source"), str) or not entry["source"]:
        die(f"configs.{key}.source is missing")
    check_sha(f"configs.{key}", path, entry.get("sha256"))

print("payload and config hashes verified")
PY
then
  show_log_tail >&2
  fail "versions.lock.json / payload verification failed"
fi
log "Payload and config hashes verified"

# --- 2. Install packages (build-time network required) ---------------------
export DEBIAN_FRONTEND=noninteractive
log "Installing qemu-guest-agent, auditd, ca-certificates via apt-get (needs build-time Internet)"
run_logged "apt-get update" apt-get update -y
run_logged "apt-get install" apt-get install -y --no-install-recommends \
  qemu-guest-agent auditd ca-certificates
command -v runuser >/dev/null 2>&1 || fail "/usr/sbin/runuser not found (util-linux)"
[ -x /usr/sbin/runuser ] || fail "/usr/sbin/runuser missing (LinuxGuest uses this path)"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"
command -v auditctl >/dev/null 2>&1 || fail "auditctl not found after auditd install"

# --- 3. User, directories and sample placeholder ---------------------------
if ! id -u argus >/dev/null 2>&1; then
  run_logged "useradd argus" useradd --create-home --home-dir "$SAMPLE_DIR" \
    --shell /bin/bash --user-group argus
fi
run_logged "passwd -l argus" passwd -l argus
install -d -o argus -g argus -m 0750 "$SAMPLE_DIR"
install -d -o root -g root -m 0755 "$ARGUS_STATE"
install -d -o argus -g argus -m 0750 "$RUN_DIR"
if id -nG argus | tr ' ' '\n' | grep -E '^(sudo|adm|wheel|root|docker|lxd)$' >/dev/null; then
  fail "user argus belongs to a privileged group: $(id -nG argus)"
fi
# Remove the cloud-init default user if the base image created it (it may be
# in the sudo group and has a well-known name; the analysis image needs only
# the locked-password, non-sudo argus account).
if id -u debian >/dev/null 2>&1; then
  log "Removing default cloud-init user 'debian'"
  run_logged "userdel -r debian" userdel -r debian
  rm -f /etc/sudoers.d/90-cloud-init-users
fi
# Clear any previous runtime files.
find "$RUN_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
# Pre-create the sample path as root:root 0755 (see header comment): QGA
# guest-file-open("w") truncates an existing file while preserving its mode,
# so the sample written by the host is readable/executable by argus.
: > "$SAMPLE_PATH"
chown root:root "$SAMPLE_PATH"
chmod 0755 "$SAMPLE_PATH"

# --- 4. Install artifacts and configuration --------------------------------
install -d -o root -g root -m 0755 "$ARGUS_ROOT"
install -o root -g root -m 0755 "$PAYLOAD_DIR/frida-server" "$ARGUS_ROOT/frida-server"
install -o root -g root -m 0755 "$PAYLOAD_DIR/argus-launcher" "$ARGUS_ROOT/argus-launcher"
install -o root -g root -m 0644 "$PAYLOAD_DIR/argus-pause.so" "$ARGUS_ROOT/argus-pause.so"
install -o root -g root -m 0644 "$PAYLOAD_DIR/versions.lock.json" "$ARGUS_ROOT/versions.lock.json"

install -d -o root -g root -m 0755 /etc/systemd/system
install -o root -g root -m 0644 "$PAYLOAD_DIR/argus-frida.service" \
  /etc/systemd/system/argus-frida.service

install -d -o root -g root -m 0755 /etc/audit/rules.d /var/log/audit
install -o root -g root -m 0640 "$PAYLOAD_DIR/argus.rules" /etc/audit/rules.d/argus.rules
# Keep /etc/audit/audit.rules consistent in case auditd is started before
# augenrules runs.
install -o root -g root -m 0640 "$PAYLOAD_DIR/argus.rules" /etc/audit/audit.rules
find /etc/audit/rules.d -maxdepth 1 -type f -name '*.rules' ! -name 'argus.rules' -delete

install -d -o root -g root -m 0755 /etc/sysctl.d
install -o root -g root -m 0644 "$PAYLOAD_DIR/99-argus.conf" /etc/sysctl.d/99-argus.conf

# --- 5. Auditd configuration and rules -------------------------------------
AUDITD_CONF="/etc/audit/auditd.conf"
if [ -f "$AUDITD_CONF" ]; then
  set_auditd_conf() {
    local key="$1" value="$2"
    if grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$AUDITD_CONF"; then
      sed -i -E "s|^[[:space:]]*${key}[[:space:]]*=.*|${key} = ${value}|" "$AUDITD_CONF"
    else
      printf '%s = %s\n' "$key" "$value" >> "$AUDITD_CONF"
    fi
  }
  set_auditd_conf log_file /var/log/audit/audit.log
  set_auditd_conf max_log_file 64
  set_auditd_conf max_log_file_action ROTATE
  set_auditd_conf num_logs 3
fi
run_logged "enable auditd.service" systemctl enable auditd.service
run_logged "start auditd.service" systemctl start auditd.service
if command -v augenrules >/dev/null 2>&1; then
  run_logged "augenrules --load" augenrules --load
else
  run_logged "auditctl -R argus.rules" auditctl -R /etc/audit/rules.d/argus.rules
fi
run_logged "check auditd active" systemctl is-active --quiet auditd.service
# Best-effort reload so auditd picks up auditd.conf changes now; next boot
# also loads the config. Some units refuse manual restart, so do not fail.
systemctl reload auditd.service >> "$LOG_FILE" 2>&1 || true
AUDIT_RULES_DUMP="$(auditctl -l 2>> "$LOG_FILE" || true)"
for key in argus_exec argus_file argus_net; do
  if ! grep -q -- "$key" <<< "$AUDIT_RULES_DUMP"; then
    fail "audit rule key '$key' is not loaded (auditctl -l)"
  fi
done
[ -e /var/log/audit/audit.log ] || fail "/var/log/audit/audit.log was not created by auditd"
log "auditd rules loaded (keys argus_exec, argus_file, argus_net)"

# --- 6. Sysctl baseline -----------------------------------------------------
modprobe yama >> "$LOG_FILE" 2>&1 || true
run_logged "sysctl -p 99-argus.conf" sysctl -p /etc/sysctl.d/99-argus.conf
PTRACE_SCOPE="$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null || true)"
[ "$PTRACE_SCOPE" = "0" ] || fail "kernel.yama.ptrace_scope=${PTRACE_SCOPE:-unset} (expected 0)"

# --- 7. Frida service -------------------------------------------------------
run_logged "systemctl daemon-reload" systemctl daemon-reload
run_logged "enable argus-frida.service" systemctl enable argus-frida.service
run_logged "restart argus-frida.service" systemctl restart argus-frida.service
FRIDA_OK=0
for _ in $(seq 1 50); do
  if systemctl is-active --quiet argus-frida.service; then
    FRIDA_OK=1
    break
  fi
  sleep 0.2
done
if [ "$FRIDA_OK" -ne 1 ]; then
  journalctl -u argus-frida.service -n 30 --no-pager >> "$LOG_FILE" 2>&1 || true
  show_log_tail >&2
  fail "argus-frida.service is not active"
fi
FRIDA_LISTENING=0
for _ in $(seq 1 50); do
  if grep -qiE '^[[:space:]]*[0-9]+:[[:space:]]+00000000:69A2[[:space:]]+00000000:0000[[:space:]]+0A ' \
      /proc/net/tcp 2>/dev/null; then
    FRIDA_LISTENING=1
    break
  fi
  sleep 0.2
done
if [ "$FRIDA_LISTENING" -ne 1 ]; then
  journalctl -u argus-frida.service -n 30 --no-pager >> "$LOG_FILE" 2>&1 || true
  show_log_tail >&2
  fail "argus-frida.service is not listening on 0.0.0.0:27042"
fi
log "argus-frida.service active and listening on 0.0.0.0:27042"

# --- 8. QEMU Guest Agent service -------------------------------------------
# Debian's /lib/systemd/system/qemu-guest-agent.service has BindsTo/After the
# virtio-serial device unit and an EMPTY [Install] section: udev's
# 60-qemu-guest-agent.rules starts it via SYSTEMD_WANTS when the port appears,
# and `systemctl enable` alone may refuse. Add the multi-user.target wants
# symlink explicitly so is-enabled reports enabled and boot also starts it
# whenever the virtio port is present.
run_logged "verify qemu-guest-agent.service unit" systemctl cat qemu-guest-agent.service
QGA_STATE="$(systemctl is-enabled qemu-guest-agent.service 2>/dev/null || true)"
if [ "$QGA_STATE" != "enabled" ]; then
  systemctl enable qemu-guest-agent.service >> "$LOG_FILE" 2>&1 || true
  QGA_STATE="$(systemctl is-enabled qemu-guest-agent.service 2>/dev/null || true)"
fi
if [ "$QGA_STATE" != "enabled" ]; then
  install -d -o root -g root -m 0755 /etc/systemd/system/multi-user.target.wants
  ln -sfn /lib/systemd/system/qemu-guest-agent.service \
    /etc/systemd/system/multi-user.target.wants/qemu-guest-agent.service
  systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
  QGA_STATE="$(systemctl is-enabled qemu-guest-agent.service 2>/dev/null || true)"
fi
[ "$QGA_STATE" = "enabled" ] \
  || fail "qemu-guest-agent.service is not enabled (state=${QGA_STATE:-unknown})"
log "qemu-guest-agent.service enabled (no virtio-serial port attached during build; starts at runtime via udev/BindsTo)"

# --- 9. Runtime networking: pin eth0 + DHCP for restrict=on ---------------
# runtime QEMU uses q35 + one virtio-net-pci; MAC/PCI slot can differ from the
# build VM, so pin the kernel interface name to eth0 via GRUB and configure
# DHCP persistently. cloud-init is disabled afterwards, so this file wins.
if [ ! -f /etc/default/grub ] || ! command -v update-grub >/dev/null 2>&1; then
  fail "/etc/default/grub or update-grub missing; cannot pin net.ifnames=0 for runtime networking"
fi
python3 - <<'PY' >> "$LOG_FILE" 2>&1
import re

path = "/etc/default/grub"
with open(path, encoding="utf-8") as handle:
    lines = handle.read().splitlines()
tokens = ["net.ifnames=0", "biosdevname=0"]
seen = set()
out = []
for line in lines:
    match = re.match(r'^(GRUB_CMDLINE_LINUX(?:_DEFAULT)?)=(["\'])(.*)\2\s*$', line)
    if match:
        key, value = match.group(1), match.group(3)
        seen.add(key)
        for token in tokens:
            if token not in value.split():
                value = (value + " " + token).strip()
        line = f'{key}="{value}"'
    out.append(line)
for key in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
    if key not in seen:
        out.append(key + '="' + " ".join(tokens) + '"')
with open(path, "w", encoding="utf-8") as handle:
    handle.write("\n".join(out) + "\n")
PY
run_logged "update-grub" update-grub

# Remove cloud-init generated network configs: they may reference the build
# VM interface name or MAC, which differ from the runtime VM.
rm -f /etc/network/interfaces.d/50-cloud-init /etc/network/interfaces.d/50-cloud-init.cfg
rm -f /etc/netplan/50-cloud-init.yaml /etc/netplan/50-cloud-init.yml
cat > /etc/network/interfaces <<'EOF'
# Managed by ARGUS provisioning: single runtime NIC renamed to eth0 by GRUB
# net.ifnames=0 and configured via DHCP (QEMU user-mode SLIRP, restrict=on).
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet dhcp
EOF
install -d -o root -g root -m 0755 /etc/systemd/network
cat > /etc/systemd/network/10-argus-eth0.network <<'EOF'
[Match]
Name=eth0

[Network]
DHCP=ipv4
EOF
# Debian 12 genericcloud ships netplan.io + systemd-networkd (no ifupdown).
# Keep explicit netplan YAML (netplan's systemd generator consumes it at boot)
# in addition to the native .network file; both describe the same DHCP eth0.
if command -v netplan >/dev/null 2>&1; then
  install -d -o root -g root -m 0755 /etc/netplan
  find /etc/netplan -maxdepth 1 -type f \( -name '*.yaml' -o -name '*.yml' \) \
    ! -name '01-argus-eth0.yaml' -delete
  cat > /etc/netplan/01-argus-eth0.yaml <<'EOF'
# Managed by ARGUS provisioning: single runtime NIC (eth0 via net.ifnames=0).
network:
  version: 2
  ethernets:
    eth0:
      dhcp4: true
      dhcp6: false
EOF
  chmod 0600 /etc/netplan/01-argus-eth0.yaml
  run_logged "netplan generate" netplan generate
fi
if systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -x 'systemd-networkd.service' >/dev/null; then
  run_logged "enable systemd-networkd.service" systemctl enable systemd-networkd.service
elif systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -x 'networking.service' >/dev/null; then
  run_logged "enable networking.service" systemctl enable networking.service
else
  fail "neither systemd-networkd.service nor networking.service is available"
fi

# --- 10. Hostname -----------------------------------------------------------
printf '%s\n' "$HOSTNAME_VALUE" > /etc/hostname
hostname "$HOSTNAME_VALUE" 2>/dev/null || true
if [ -f /etc/hosts ]; then
  sed -i -E '/^[[:space:]]*127\.0\.1\.1[[:space:]]+/d' /etc/hosts || true
  printf '127.0.1.1 %s\n' "$HOSTNAME_VALUE" >> /etc/hosts
else
  printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$HOSTNAME_VALUE" > /etc/hosts
fi

# --- 11. Disable SSH --------------------------------------------------------
for unit in ssh.service sshd.service ssh.socket; do
  if systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -x "$unit" >/dev/null; then
    systemctl disable --now "$unit" >> "$LOG_FILE" 2>&1 || true
    systemctl mask "$unit" >> "$LOG_FILE" 2>&1 || true
  fi
done
for unit in ssh.service sshd.service ssh.socket; do
  if systemctl is-active --quiet "$unit" 2>/dev/null; then
    fail "$unit is still active after being disabled"
  fi
done
log "SSH units disabled (if present)"

# --- 12. Image marker and lock provenance ----------------------------------
LOCK_SHA="$(sha256sum "$PAYLOAD_DIR/versions.lock.json" | awk '{print $1}')"
IMAGE_ID="argus-linux-x86_64-${LOCK_SHA:0:16}"
BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
QGA_VERSION="$(dpkg-query -W -f='${Version}' qemu-guest-agent 2>/dev/null || echo unknown)"
AUDITD_VERSION="$(dpkg-query -W -f='${Version}' auditd 2>/dev/null || echo unknown)"
KERNEL_RELEASE="$(uname -r)"
export LOCK_SHA IMAGE_ID BUILT_AT QGA_VERSION AUDITD_VERSION KERNEL_RELEASE HOSTNAME_VALUE

printf '%s\n' "$IMAGE_ID" > "${ARGUS_STATE}/image-id.txt.tmp"
mv -f "${ARGUS_STATE}/image-id.txt.tmp" "${ARGUS_STATE}/image-id.txt"
chown root:root "${ARGUS_STATE}/image-id.txt"
chmod 0644 "${ARGUS_STATE}/image-id.txt"

python3 - "$PAYLOAD_DIR/versions.lock.json" "$ARGUS_STATE/image-marker.json.tmp" <<'PY' >> "$LOG_FILE" 2>&1
import json
import os
import sys

lock_path, out_path = sys.argv[1], sys.argv[2]
with open(lock_path, encoding="utf-8") as handle:
    lock = json.load(handle)

os_release = {}
with open("/etc/os-release", encoding="utf-8") as handle:
    for line in handle:
        if "=" in line:
            key, value = line.rstrip("\n").split("=", 1)
            os_release[key] = value.strip('"')

env = os.environ


def versioned_sha(entry):
    return {"version": entry["version"], "sha256": entry["sha256"].lower()}


marker = {
    "schema_version": "1.0",
    "type": "argus.linux_golden_image.marker",
    "image_id": env["IMAGE_ID"],
    "built_at_utc": env["BUILT_AT"],
    "lock_sha256": env["LOCK_SHA"],
    "hostname": env["HOSTNAME_VALUE"],
    "os": {
        "id": os_release.get("ID", "debian"),
        "version_id": os_release.get("VERSION_ID", "12"),
        "pretty_name": os_release.get("PRETTY_NAME", "Debian GNU/Linux 12 (bookworm)"),
        "codename": os_release.get("VERSION_CODENAME", "bookworm"),
        "kernel": env["KERNEL_RELEASE"],
        "architecture": "x86_64",
    },
    "versions": {
        "base_image": lock["base_image"]["version"],
        "qemu_host": lock["qemu"]["host_version"],
        "qemu_guest_agent": env["QGA_VERSION"],
        "auditd": env["AUDITD_VERSION"],
        "frida_server": lock["artifacts"]["frida_server"]["version"],
        "argus_launcher": lock["artifacts"]["argus_launcher"]["version"],
        "argus_pause": lock["artifacts"]["argus_pause"]["version"],
    },
    "configs": {
        key: versioned_sha(lock["configs"][key])
        for key in (
            "argus_frida_unit",
            "argus_audit_rules",
            "argus_sysctl",
            "provision_script",
            "cloud_init_user_data",
            "cloud_init_meta_data",
            "cloud_init_network_config",
        )
    },
    "launcher": {
        "path": "/opt/argus/argus-launcher",
        "pause_shim": "/opt/argus/argus-pause.so",
        "run_dir": "/var/lib/argus/run",
        "job_file": "/var/lib/argus/run/job.json",
        "started_file": "/var/lib/argus/run/started.json",
        "resume_flag": "/var/lib/argus/run/resume.flag",
        "result_file": "/var/lib/argus/run/result.json",
        "user": "argus",
        "invocation": "/usr/sbin/runuser -u argus -- /opt/argus/argus-launcher",
    },
    "frida": {
        "service": "argus-frida.service",
        "path": "/opt/argus/frida-server",
        "listen_host": "0.0.0.0",
        "port": 27042,
        "user": "argus",
    },
    "audit": {
        "rules_file": "/etc/audit/rules.d/argus.rules",
        "log_file": "/var/log/audit/audit.log",
        "keys": ["argus_exec", "argus_file", "argus_net"],
    },
    "sysctl": {
        "file": "/etc/sysctl.d/99-argus.conf",
        "kernel.yama.ptrace_scope": 0,
    },
    "paths": {
        "argus_root": "/opt/argus",
        "run_dir": "/var/lib/argus/run",
        "image_id_file": "/var/lib/argus/image-id.txt",
        "image_marker": "/var/lib/argus/image-marker.json",
        "sample_dir": "/home/argus",
        "sample_path": "/home/argus/argus-sample.bin",
        "audit_log": "/var/log/audit/audit.log",
        "versions_lock": "/opt/argus/versions.lock.json",
        "provision_log": "/var/log/argus-provision.log",
    },
}

with open(out_path, "w", encoding="utf-8") as handle:
    json.dump(marker, handle, indent=2, sort_keys=True)
    handle.write("\n")
PY
mv -f "${ARGUS_STATE}/image-marker.json.tmp" "${ARGUS_STATE}/image-marker.json"
chown root:root "${ARGUS_STATE}/image-marker.json"
chmod 0644 "${ARGUS_STATE}/image-marker.json"
log "Image marker written: image_id=$IMAGE_ID lock_sha256=$LOCK_SHA"

# --- 13. In-guest readiness verification -----------------------------------
[ -x "$ARGUS_ROOT/argus-launcher" ] || fail "$ARGUS_ROOT/argus-launcher is not executable"
[ -x "$ARGUS_ROOT/frida-server" ] || fail "$ARGUS_ROOT/frida-server is not executable"
[ -r "$ARGUS_ROOT/argus-pause.so" ] || fail "$ARGUS_ROOT/argus-pause.so is not readable"
run_logged "argus-launcher --version as argus" \
  runuser -u argus -- "$ARGUS_ROOT/argus-launcher" --version
run_logged "test -x sample placeholder as argus" runuser -u argus -- /usr/bin/test -x "$SAMPLE_PATH"
[ "$(stat -c '%U:%G %a' "$RUN_DIR")" = "argus:argus 750" ] || fail "unexpected ownership/mode on $RUN_DIR: $(stat -c '%U:%G %a' "$RUN_DIR")"
[ "$(stat -c '%U:%G %a' "$SAMPLE_DIR")" = "argus:argus 750" ] || fail "unexpected ownership/mode on $SAMPLE_DIR: $(stat -c '%U:%G %a' "$SAMPLE_DIR")"
[ "$(stat -c '%U:%G %a' "$SAMPLE_PATH")" = "root:root 755" ] || fail "unexpected ownership/mode on $SAMPLE_PATH: $(stat -c '%U:%G %a' "$SAMPLE_PATH")"
[ ! -s "$SAMPLE_PATH" ] || fail "$SAMPLE_PATH must be an empty placeholder at build time"
[ -z "$(ls -A "$RUN_DIR")" ] || fail "$RUN_DIR must be empty at build time"
run_logged "auditd enabled check" systemctl is-enabled --quiet auditd.service
run_logged "auditd active check" systemctl is-active --quiet auditd.service
run_logged "argus-frida enabled check" systemctl is-enabled --quiet argus-frida.service
run_logged "argus-frida active check" systemctl is-active --quiet argus-frida.service
run_logged "qga enabled check" systemctl is-enabled --quiet qemu-guest-agent.service
[ -s "$ARGUS_STATE/image-id.txt" ] || fail "image-id.txt missing or empty"
[ -s "$ARGUS_STATE/image-marker.json" ] || fail "image-marker.json missing or empty"
python3 - "$ARGUS_STATE/image-marker.json" "$IMAGE_ID" "$LOCK_SHA" >> "$LOG_FILE" 2>&1 <<'PY' || fail "image marker validation failed"
import json
import sys

marker_path, image_id, lock_sha = sys.argv[1:4]
with open(marker_path, encoding="utf-8") as handle:
    marker = json.load(handle)
assert marker["type"] == "argus.linux_golden_image.marker"
assert marker["image_id"] == image_id
assert marker["lock_sha256"] == lock_sha
print("marker validation OK")
PY
[ ! -e "$FAIL_FLAG" ] || fail "provision-failed.flag must not exist after successful provisioning"

# --- 14. Disable cloud-init (runtime boots have no seed ISO) ----------------
# /etc/cloud/cloud-init.disabled makes cloud-init's systemd generator skip all
# cloud-init units at runtime. Do not call systemctl disable/mask on those
# units from inside cloud-final: touching the active transaction can send
# SIGTERM to this process before cleanup/poweroff completes.
mkdir -p /etc/cloud
touch /etc/cloud/cloud-init.disabled
log "cloud-init disabled for runtime boots (cloud-init.disabled marker)"

# --- 15. Cleanup ------------------------------------------------------------
apt-get autoremove -y >> "$LOG_FILE" 2>&1 || true
apt-get clean >> "$LOG_FILE" 2>&1 || true
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/* /var/tmp/* 2>/dev/null || true
rm -f "$FAIL_FLAG"
find "$RUN_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +

log "ARGUS Linux Golden Image provisioning completed successfully: image_id=$IMAGE_ID"

trap - ERR INT TERM
sync
log "Powering off build VM"
poweroff_guest
# If poweroff_guest returned, sleep briefly so the caller does not mistake a
# failed poweroff for success; build.sh's timeout will terminate QEMU.
sleep 5
exit 1
