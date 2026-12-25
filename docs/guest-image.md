# Golden Images

ARGUS executes samples inside disposable QEMU/KVM guest clones. Each guest
profile selects a read-only Golden Image plus an OS adapter; the hypervisor core
is OS-agnostic (see [`adr/0008-guest-adapters.md`](adr/0008-guest-adapters.md)).
Images and guest binaries are **not** stored in Git: only the build pipelines,
configuration, manifests, and lock templates are versioned.

## Profiles

| Profile | Adapter | Golden Image | Pipeline | Status |
|---|---|---|---|---|
| `linux-debian-minimal` (default) | `linux` | Debian 12 bookworm genericcloud x86_64 | [`../guest/linux/`](../guest/linux/README.md) | Primary; build, smoke test and E2E verified on a KVM host (image/manifest outside Git) |
| `windows-10-default` | `windows` | Windows 10/11 x64 hardened image | [`../guest/windows/`](../guest/windows/README.md) | Secondary; pipeline ready, Windows build needs Packer + operator ISO/artifacts |

The API accepts an optional multipart `profile` field; when absent it uses
`ArgusConfig::default_profile` (`linux-debian-minimal` by default). Unknown
profiles are rejected against the configured `qemu.profiles` set.

## Linux profile (`linux-debian-minimal`)

- **Base:** Debian 12 (bookworm) genericcloud qcow2 pinned by SHA-256.
- **Provisioning:** cloud-init NoCloud seed ISO + guest-side bash
  (`provision.sh`); no Packer, no PowerShell.
- **Guest components:** `qemu-guest-agent`, `auditd` baseline, Frida server
  17.x systemd unit running as `argus`, static Rust launcher at
  `/opt/argus/argus-launcher`, `kernel.yama.ptrace_scope=0`.
- **User:** `argus` (standard, no sudo, locked password); SSH disabled.
- **Run directory:** `/var/lib/argus/run` owned by `argus`; job, started,
  resume flag, and result files use the same JSON handshake as Windows.
- **Sample path:** `/home/argus/argus-sample.bin` (pre-created placeholder
  `root:root 0755` so QGA truncation preserves execute permission; the host
  adapter also `chmod 0755` before launch).
- **Image marker:** `/var/lib/argus/image-id.txt` (+ `image-marker.json`).
- **Artifacts:** `/var/log/audit/audit.log` exported as `audit_log`; QEMU
  `filter-dump` PCAP exported as `pcap`.

### Linux build outline

From `guest/linux/`:

```bash
# 1. Build the static launcher (x86_64-unknown-linux-musl).
cd argus-launcher
cargo build --release --target x86_64-unknown-linux-musl
cp target/x86_64-unknown-linux-musl/release/argus-launcher /srv/argus/inputs/linux/artifacts/argus-launcher

# 2. Copy/edit the lock and fill hashes.
cd ..
cp versions.lock.json /srv/argus/inputs/linux/artifacts/versions.lock.json
$EDITOR /srv/argus/inputs/linux/artifacts/versions.lock.json
scripts/prepare-artifacts.sh --fill \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --qemu-binary   /usr/bin/qemu-system-x86_64

# 3. Build + smoke test + manifest.
scripts/build.sh \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --output-dir    /srv/argus/golden/linux \
  --qemu-binary   /usr/bin/qemu-system-x86_64
```

Outputs: `argus-linux-golden.qcow2` (read-only 0444), `image-manifest.json`,
`image-manifest.json.sha256`, `guest-marker.json`. The build guest temporarily
uses QEMU user-mode networking without `restrict=on` for `apt-get`; runtime
analysis uses `restrict=on` with only the loopback Frida `hostfwd`.
See [`../guest/linux/README.md`](../guest/linux/README.md) for details and
troubleshooting.

## Windows profile (`windows-10-default`)

- **Base:** Windows 10/11 x64 operator ISO + virtio-win ISO, installed with
  Packer QEMU builder and `Autounattend.xml`.
- **Provisioning:** guest-side PowerShell at first logon (QGA, Sysmon 15.x,
  Frida 17.x, launcher, hardening, bait files, cleanup, readiness, marker).
- **Guest components:** QEMU Guest Agent, Sysmon + `argus-sysmon.xml`, Frida
  server as non-admin `argus` logon task, `ArgusLauncher` scheduled task running
  as `argus`, Rust launcher, image marker.
- **Artifacts:** Sysmon EVTX exported to `C:\ProgramData\ARGUS\out\sysmon.evtx`;
  QEMU `filter-dump` PCAP.

Windows remains a first-class adapter/profile but is secondary to Linux for the
first end-to-end milestone. The build needs a lab host with Packer >= 1.10 and
the operator-supplied ISO/artifacts; see
[`../guest/windows/README.md`](../guest/windows/README.md).

## Runtime invariants

- Backing images are immutable/read-only; each run uses a fresh qcow2 overlay
  that is deleted after the run (cleanup/reconciler).
- The guest boots from a clean state; previous samples/logs do not carry over.
- The sample executes as the standard non-admin `argus` user via the guest
  launcher, never directly as QGA/SYSTEM/root.
- QGA runs as root/SYSTEM only for file transfer, checksum/export commands, and
  triggering the guest launcher.
- Runtime networking is QEMU user-mode `restrict=on` with only the Frida
  loopback `hostfwd`; no NAT/bridge egress.
- Bait files and credentials are lab-only; rotate/disable build accounts before
  non-isolated use.

## Reproducibility and legal notes

- Linux: base image, Frida, launcher, QEMU binary, and configs are pinned by
  SHA-256 in `versions.lock.json`; manifest records image and lock hashes.
  `apt-get` package versions inside the build VM are recorded as installed
  versions in the marker; bit-for-bit Debian package determinism is not claimed.
- Windows: ISO, virtio-win, Sysmon, Frida, and launcher hashes are pinned in
  the lock; manifest records image/ISO/tool hashes. Bit-for-bit deterministic
  Windows installation is not claimed.
- Windows, Sysmon, Frida, and other third-party components have their own
  licenses/terms; the operator is responsible for compliance.
- Do not claim either image is undetectable by anti-VM/anti-sandbox techniques.
