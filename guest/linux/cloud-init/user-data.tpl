#cloud-config
# ARGUS Debian 12 Linux Golden Image - cloud-init NoCloud user-data.
#
# Build-time only. The build VM boots with a cidata seed ISO containing this
# file, meta-data, network-config, provision.sh and payload/. cloud-init runs
# the runcmd below in cloud-final, which mounts the seed ISO at /run/argus-prov
# and executes provision.sh as root. provision.sh installs everything, writes
# the image marker, disables cloud-init and powers off the VM for build.sh.
# Runtime boots never attach the seed ISO and cloud-init is disabled in the
# image, so this script never runs again.

hostname: argus-linux-golden
fqdn: argus-linux-golden
prefer_fqdn_over_hostname: false
preserve_hostname: false
manage_etc_hosts: true
timezone: UTC
disable_root: true
ssh_pwauth: false
users: []
package_update: false
package_upgrade: false
package_reboot_if_required: false

runcmd:
  - |
    bash -c '
      set -uo pipefail
      mkdir -p /var/lib/argus /var/log
      log() { printf "[argus-cloud-init] %s\n" "$*"; printf "[argus-cloud-init] %s\n" "$*" >> /var/log/argus-provision.log; }
      fail() {
        printf "%s\n%s\n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" > /var/lib/argus/provision-failed.flag
        log "FAILED: $1"
        sync
        if command -v poweroff >/dev/null 2>&1; then
          poweroff -f
        else
          /sbin/poweroff -f 2>/dev/null || /usr/sbin/poweroff -f 2>/dev/null || true
        fi
        exit 1
      }
      dev=""
      for label in cidata CIDATA; do
        dev="$(blkid -L "$label" 2>/dev/null || true)"
        if [ -n "$dev" ]; then break; fi
      done
      if [ -z "$dev" ]; then
        for cand in /dev/sr0 /dev/sr1 /dev/vd?; do
          [ -b "$cand" ] || continue
          lab="$(blkid -o value -s LABEL "$cand" 2>/dev/null || true)"
          case "$lab" in
            cidata|CIDATA) dev="$cand"; break ;;
          esac
        done
      fi
      if [ -z "$dev" ]; then
        fail "NoCloud seed ISO (label cidata/CIDATA) not found"
      fi
      mkdir -p /run/argus-prov
      mount -o ro "$dev" /run/argus-prov || fail "cannot mount seed ISO $dev at /run/argus-prov"
      if [ ! -f /run/argus-prov/provision.sh ]; then
        fail "provision.sh missing on seed ISO $dev"
      fi
      log "Starting provision.sh from $dev"
      /bin/bash /run/argus-prov/provision.sh
      rc=$?
      if [ "$rc" -ne 0 ]; then
        fail "provision.sh exited with status $rc"
      fi
      fail "provision.sh returned without powering off the VM"
    '
