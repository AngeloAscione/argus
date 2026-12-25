# ARGUS Linux Guest — Golden Image Pipeline (M3-Linux)

This directory contains the reproducible pipeline for the **Debian 12
(bookworm) genericcloud x86_64** Golden Image used by the default
`linux-debian-minimal` profile. It replaces any manual VM setup with
declarative assets: cloud-init provisioning (bash), a hardened systemd unit for
Frida server, an auditd baseline, the standalone Rust `argus-launcher`, the
version lock, and host-side bash scripts for artifact validation, image build,
manifest generation, and clone smoke testing.

Nothing binary or licensed is stored in Git: the Debian genericcloud qcow2,
Frida server, and compiled launcher are **operator-supplied inputs**. Only
pipeline code, configuration, schemas, and version pins live in the repository.

See also [`../../docs/architecture.md`](../../docs/architecture.md),
[`../../docs/adr/0001-qemu-direct.md`](../../docs/adr/0001-qemu-direct.md),
[`../../docs/adr/0004-network-modes.md`](../../docs/adr/0004-network-modes.md),
and [`../../docs/adr/0005-guest-agent.md`](../../docs/adr/0005-guest-agent.md).

---

## 1. Runtime contract (must match `argus-hypervisor::guest::LinuxGuest`)

The table below is the exact contract between the Golden Image and the host
(`argus-hypervisor` / `argus-worker`). Do not change these paths or fields
without updating both sides.

| Item | Value |
|---|---|
| Guest OS | Debian 12 (bookworm) minimal, x86_64, from `debian-12-genericcloud-amd64.qcow2` |
| Boot firmware / machine | Legacy BIOS (SeaBIOS), QEMU `-machine q35,accel=kvm -cpu host` |
| Root disk | qcow2 overlay on **virtio-blk** (`-drive file=...,if=virtio,format=qcow2`) |
| QGA device | virtio-serial port `org.qemu.guest_agent.0` (`virtio-serial-pci` + `virtserialport`) |
| QGA service | `qemu-guest-agent.service`, enabled; runs as root; started by udev (`SYSTEMD_WANTS`) / multi-user wants when the port exists |
| Network (runtime) | QEMU user-mode `restrict=on`; only `hostfwd=tcp:127.0.0.1:<port>-:27042`; guest interface pinned to `eth0` via DHCP |
| Analysis user | `argus` (auto UID >= 1000, shell `/bin/bash`, group `argus`, locked password, no sudo/privileged groups) |
| Root login | None; no root AutoLogon and no password login |
| Launcher executable | `/opt/argus/argus-launcher` (static x86_64 Linux musl binary) |
| Launcher invocation | `/usr/sbin/runuser -u argus -- /opt/argus/argus-launcher` (no args), spawned by QGA as root |
| Pause shim | `/opt/argus/argus-pause.so` (LD_PRELOAD constructor: one-shot socketpair handshake before main; writes ready, blocks in interruptible read, resumes on launcher byte) |
| Run directory | `/var/lib/argus/run`, owned `argus:argus`, mode `0750` |
| `job.json` | `/var/lib/argus/run/job.json` — `{"sample_path":"/home/argus/argus-sample.bin","timeout_seconds":N}` |
| `started.json` | `/var/lib/argus/run/started.json` — `{"pid":<u32>}` (written atomically after the child is stopped) |
| `resume.flag` | `/var/lib/argus/run/resume.flag` — host writes bytes `resume\n`; launcher requires trimmed content `resume` |
| `result.json` | `/var/lib/argus/run/result.json` — `{"exit_code":<i32\|null>,"timed_out":<bool>}`, written atomically (temp + rename) |
| Diagnostics (optional) | `/var/lib/argus/run/result-details.json` (ignored by the host) |
| Sample path | `/home/argus/argus-sample.bin` — pre-created placeholder `root:root 0755` (see below) |
| Home / sample directory | `/home/argus`, owned `argus:argus`, mode `0750` |
| Image marker (text) | `/var/lib/argus/image-id.txt` — one line `argus-linux-x86_64-<16 hex>` |
| Image marker (JSON) | `/var/lib/argus/image-marker.json` — schema `1.0`, type `argus.linux_golden_image.marker` |
| Installed lock | `/opt/argus/versions.lock.json` |
| Audit log | `/var/log/audit/audit.log` from `auditd.service`; rules keys `argus_exec`, `argus_file`, `argus_net` |
| Sysctl | `/etc/sysctl.d/99-argus.conf` sets `kernel.yama.ptrace_scope = 0` |
| Frida server | `/opt/argus/frida-server` (Frida 17.32.3 linux-x86_64), run by `argus-frida.service` as user `argus`, listening `0.0.0.0:27042`, `Restart=always` |
| SSH | Disabled and masked if present; no network exposure |
| Hostname | `argus-linux-golden` |
| Provenance | `/opt/argus/versions.lock.json`; marker records versions/paths; host manifest records image/lock/artifact hashes |

### Critical sample-placeholder detail

`QEMU Guest Agent` creates new files via `guest-file-open` with mode `0666`
(no execute bit). The host Linux adapter writes `/home/argus/argus-sample.bin`
as root and then runs `chmod 0755` via QGA before launch. Provisioning also
pre-creates `/home/argus/argus-sample.bin` as an **empty `root:root 0755`
placeholder** so QGA truncation preserves the mode even without the chmod.
When QGA opens the existing path with `"w"` (`O_CREAT|O_TRUNC` on the existing
file), the file is truncated and written while its owner/mode are preserved, so
the sample is readable and executable by `argus`. The launcher validates the
path (canonical under `/home/argus`, executable by `argus`) and executes it as
`argus`.

Do not delete or replace the placeholder with a new root-created file from the
host adapter, or the sample will lose the execute bit. If a future adapter
deletes the sample before writing, it must either recreate the placeholder with
mode `0755` or `chmod 0755 /home/argus/argus-sample.bin` via QGA `guest-exec`
after the transfer; otherwise `argus` cannot execute a root-owned non-executable
file.

### M2/M4 run sequence (Linux adapter)

1. Verify the backing image SHA-256 against `image-manifest.json` (and/or
   `argusctl`/worker provenance) and create a temporary qcow2 overlay with
   `qemu-img create -f qcow2 -F qcow2 -b <golden.qcow2> <overlay.qcow2>`; the
   backing image stays read-only.
2. Boot QEMU directly (no libvirt) with the contract flags:
   `-machine q35,accel=kvm -cpu host`, virtio-blk overlay, `virtio-net-pci`
   with `-netdev user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:<port>-:27042`,
   QGA `-chardev socket,...,server=on,wait=off` +
   `-device virtio-serial-pci` +
   `-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0`.
   Do not add a second NIC, host share, or NAT/bridge egress.
3. Readiness with deadlines (no fixed sleeps):
   - QGA `guest-ping` responds;
   - read `/var/lib/argus/image-id.txt` via QGA and require a non-empty
     `argus-linux-x86_64-<16 hex>` marker (M2 `wait_ready`);
   - wait until `127.0.0.1:<port>` accepts a TCP connection (hostfwd to guest
     Frida `27042`), proving `eth0` DHCP and `argus-frida.service` are up;
   - optionally run the readiness checks (`scripts/smoke-test.sh` does this).
4. Transfer the sample via QGA `guest-file-write` (base64 chunks) to
   `/home/argus/argus-sample.bin` (the pre-created placeholder preserves mode
   `0755`; QGA-created files are `0666`). Verify its SHA-256 guest-side with
   `/usr/bin/sha256sum /home/argus/argus-sample.bin`.
5. Remove stale run files, write `/var/lib/argus/run/job.json`, then spawn
   `/usr/sbin/runuser -u argus -- /opt/argus/argus-launcher` via QGA
   `guest-exec`/`spawn`.
6. Poll `/var/lib/argus/run/started.json` for `{"pid":N}` (dynamic sample
   paused by the one-shot `argus-pause.so` LD_PRELOAD constructor socketpair
   handshake before `main`; fallback ptrace `execve` trap is used only if the
   shim is absent in host unit tests). Attach Frida to PID `N`, load the trace
   script, then write `resume.flag`.
7. Write `/var/lib/argus/run/resume.flag` with bytes `resume\n`.
8. Launcher writes the handshake resume byte (or sends `SIGCONT` in fallback),
   enforces `timeout_seconds`, kills the sample
   process group on timeout, and writes `result.json` atomically. Poll
   `result.json` with deadline (`timeout_seconds` + margin; launcher's own
   resume timeout defaults to 120 s and yields `timed_out: true` if
   `resume.flag` never arrives).
9. Collect `/var/log/audit/audit.log` via QGA (`LinuxGuest::collect`).
10. Destroy the overlay/run directory. Never modify the backing image.

---

## 2. Directory layout

```text
guest/linux/
├── README.md                     this file
├── versions.lock.json            lock template (operator fills sha256 + versions)
├── .gitignore                    ignores artifacts/, build/, output/, *.qcow2, target/, secrets
├── argus-launcher/               standalone Rust crate (own [workspace])
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── src/{main.rs,lib.rs}
│   └── tests/launcher.rs         end-to-end tests using --allow-test-paths + temp dirs
├── argus-pause/                  standalone no_std LD_PRELOAD pause shim
│   ├── Cargo.toml
│   └── src/lib.rs
├── frida/                        versioned Linux trace script + API list
│   ├── argus-trace.js
│   └── api-list.json
├── systemd/argus-frida.service   Frida server unit (user argus, 0.0.0.0:27042, Restart=always)
├── audit/argus.rules             auditd baseline (uid >= 1000, argus_exec/argus_file/argus_net)
├── sysctl/99-argus.conf          kernel.yama.ptrace_scope = 0
├── cloud-init/
│   ├── provision.sh              guest-side bash provisioning (runs as root at build time)
│   ├── user-data.tpl             NoCloud user-data: mounts cidata ISO and runs provision.sh
│   ├── meta-data                 instance-id / local-hostname
│   └── network-config            build-time DHCP match for QEMU user-mode NIC
└── scripts/
    ├── prepare-artifacts.sh      fill/verify versions.lock.json hashes (rejects null/REPLACE_WITH)
    ├── build.sh                  verify -> seed ISO -> QEMU build -> chmod 0444 -> smoke -> manifest
    ├── manifest.sh               create/verify image-manifest.json + .sha256
    ├── smoke-test.sh             clone boot with runtime contract + QGA readiness + immutability
    ├── image-manifest.schema.json / image-manifest.example.json
    └── image-marker.schema.json
```

Not committed (see `.gitignore` and the root `.gitignore`):
`guest/linux/artifacts/`, `guest/linux/build/`, `guest/linux/output/`,
`*.qcow2`, `*.iso`, `argus-launcher/target/`, secrets.

---

## 3. Prerequisites

### Build host (Linux x86_64)

- Hardware virtualization (KVM) enabled; `/dev/kvm` readable/writable. Nested
  virtualization if the build host is itself a VM.
- QEMU/KVM: `qemu-system-x86_64`, `qemu-img` (pin the version in
  `versions.lock.json` `qemu.host_version`). Make sure `/usr/bin/qemu-img` is
  used, not an Android SDK copy shadowing it in `PATH`; pass
  `--qemu-binary /usr/bin/qemu-system-x86_64` and check `command -v qemu-img`.
- `xorriso`, `genisoimage`, or `mkisofs` (cloud-init `cidata` seed ISO).
- `jq`, `sha256sum`, `stat`, `socat`, `timeout`, `base64`.
- Rust toolchain `1.100.1` (see repository `rust-toolchain.toml`) with the
  `x86_64-unknown-linux-musl` target for the static launcher; optionally
  `clippy`/`rustfmt`.
- Free disk for the base qcow2 copy, output qcow2, and a small `build/` scratch
  dir (~1 GiB is plenty for a Debian genericcloud image; the virtual disk is
  typically 2 GiB).
- **Build-time Internet:** the build VM runs `apt-get update && apt-get install
  qemu-guest-agent auditd ca-certificates` through QEMU user-mode networking
  **without** `restrict=on`. Runtime boots use `restrict=on` and need no
  Internet. The host scripts themselves never download anything.
- A dedicated isolated lab host; never build or run untrusted samples on a
  workstation or CI runner.

### Operator-supplied inputs (not downloaded by the pipeline)

1. **Debian 12 genericcloud qcow2** (`debian-12-genericcloud-amd64.qcow2`)
   from <https://cloud.debian.org/images/cloud/bookworm/latest/> (or a pinned
   snapshot). Record the release date/build in `base_image.version` and verify
   the upstream SHA-256 signature before pinning.
2. **Frida server 17.32.3 linux-x86_64**
   (`frida-server-17.32.3-linux-x86_64`), renamed to `frida-server`.
3. **`argus-launcher`** built from `guest/linux/argus-launcher` for
   `x86_64-unknown-linux-musl` (static), see §4.
4. **`argus-pause.so`** built from `guest/linux/argus-pause` for
   `x86_64-unknown-linux-gnu` (`cargo build --release --target x86_64-unknown-linux-gnu`,
   copy `libargus_pause.so` as `argus-pause.so`).
5. A filled **`versions.lock.json`** inside the artifacts directory (copy of
   `guest/linux/versions.lock.json` with `base_image.version` and
   `qemu.host_version` edited and hashes filled).

Stage a flat artifacts directory (for example
`/srv/argus/inputs/linux/artifacts`, git-ignored if under `guest/linux/artifacts/`):

```text
/srv/argus/inputs/linux/
├── debian-12-genericcloud-amd64.qcow2
└── artifacts/
    ├── frida-server
    ├── argus-launcher
    ├── argus-pause.so
    └── versions.lock.json
```

`prepare-artifacts.sh` hashes `frida-server`, `argus-launcher`, `argus-pause.so`, the Debian base
qcow2, the optional QEMU binary, and every repo config referenced by the lock
(`systemd/argus-frida.service`, `audit/argus.rules`, `sysctl/99-argus.conf`,
`cloud-init/provision.sh`, `cloud-init/user-data.tpl`, `cloud-init/meta-data`,
`cloud-init/network-config`). Both the host scripts and guest provisioning
reject missing/null/`REPLACE_WITH` hashes and any mismatch.

---

## 4. Build steps

All commands run from `guest/linux/` unless noted. Paths are examples; use
absolute paths for inputs/outputs.

### 4.1 Build the static launcher artifact

```bash
cd guest/linux/argus-launcher
rustup target add x86_64-unknown-linux-musl   # once; needs toolchain network
cargo build --release --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/argus-launcher   # ELF 64-bit, statically linked
cp target/x86_64-unknown-linux-musl/release/argus-launcher \
   /srv/argus/inputs/linux/artifacts/argus-launcher
```

The crate uses only `serde`, `serde_json`, and `libc`; it is a separate Cargo
workspace with `Cargo.lock` committed and `target/` ignored. Local tests run
on a normal Linux host without KVM or a VM:

```bash
cd guest/linux/argus-launcher
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --offline
```

### 4.2 Fill and verify the lock

Copy the template into the artifacts directory and edit the two placeholder
version fields (`base_image.version`, `qemu.host_version`) first:

```bash
cp guest/linux/versions.lock.json /srv/argus/inputs/linux/artifacts/versions.lock.json
$EDITOR /srv/argus/inputs/linux/artifacts/versions.lock.json
```

Then hash everything (`--fill` requires `--base-image`; `--qemu-binary` is
optional but recommended):

```bash
cd guest/linux
scripts/prepare-artifacts.sh --fill \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --out           /srv/argus/inputs/linux/artifacts/versions.lock.json \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --qemu-binary   /usr/bin/qemu-system-x86_64

scripts/prepare-artifacts.sh \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --out           /srv/argus/inputs/linux/artifacts/versions.lock.json \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --qemu-binary   /usr/bin/qemu-system-x86_64
```

`--fill` refuses to overwrite a different existing hash unless
`--overwrite-hashes` is passed; only pass it after independently verifying the
upstream artifact.

### 4.3 Build the image

```bash
cd guest/linux
scripts/build.sh \
  --artifacts-dir /srv/argus/inputs/linux/artifacts \
  --base-image    /srv/argus/inputs/linux/debian-12-genericcloud-amd64.qcow2 \
  --output-dir    /srv/argus/golden/linux \
  --qemu-binary   /usr/bin/qemu-system-x86_64
```

What `build.sh` does:

1. Verifies artifacts/configs/base image against the lock via
   `prepare-artifacts.sh` (rejects null/placeholder/mismatch).
2. Stages a NoCloud seed ISO labelled `cidata` containing:
   `user-data` (from `user-data.tpl`), `meta-data`, `network-config`,
   `provision.sh`, and `payload/{frida-server,argus-launcher,versions.lock.json,
   argus-frida.service,argus.rules,99-argus.conf}`.
3. Copies the base qcow2 to `<output-dir>/argus-linux-golden.qcow2` and boots
   it with KVM/q35, virtio-blk, QEMU user-mode networking **without**
   `restrict=on` (Internet for apt), and the seed ISO as a second read-only
   virtio-blk disk (cloud-init detects its `cidata` label).
4. cloud-init (NoCloud) runs `user-data.tpl`'s `runcmd`, which mounts the seed
   ISO at `/run/argus-prov` and executes `provision.sh` as root. Provisioning
   verifies payload hashes, installs `qemu-guest-agent`, `auditd`,
   `ca-certificates`, creates `argus`, installs `/opt/argus/*`, the systemd
   unit, audit rules, sysctl, runtime `eth0` DHCP config, the sample
   placeholder, the image markers, disables SSH and cloud-init, cleans apt
   caches, and powers off. `build.sh` waits for QEMU to exit with
   `--build-timeout` (default 1800 s).
5. Checks the output is qcow2, `chmod 0444`s it, and by default runs
   `smoke-test.sh --image <image> --save-marker <output-dir>/guest-marker.json`.
   `--skip-smoke-test` skips this (manifest `guest_marker` becomes `null`; not
   recommended).
6. Writes `<output-dir>/image-manifest.json` and `image-manifest.json.sha256`
   with `manifest.sh`.

Outputs:

```text
output-dir/
├── argus-linux-golden.qcow2         read-only (0444) Golden Image
├── image-manifest.json              provenance manifest (schema 1.0)
├── image-manifest.json.sha256       sidecar hash of the manifest
└── guest-marker.json                copy of /var/lib/argus/image-marker.json read by smoke test
```

On failure, the scratch seed/serial directory is kept (`build scratch directory
kept: ...`), the serial log is printed (tail), and the output image (if already
copied) is left at `<output-dir>/argus-linux-golden.qcow2` for inspection
(`provision-failed.flag` inside the guest and serial log reveal the cause).
Remove the output image/manifest before retrying a clean build.

Install for the default profile path from `config/argus.toml.example`:

```bash
install -m 0444 /srv/argus/golden/linux/argus-linux-golden.qcow2 \
  /var/lib/argus/images/linux-debian-minimal.qcow2
install -m 0644 /srv/argus/golden/linux/image-manifest.json \
  /var/lib/argus/images/linux-debian-minimal.manifest.json
```

### 4.4 Standalone smoke test

`build.sh` already runs it unless `--skip-smoke-test`:

```bash
scripts/smoke-test.sh \
  --image  output/argus-linux-golden.qcow2 \
  --manifest output/image-manifest.json \
  --save-marker output/guest-marker.json
```

`smoke-test.sh` creates a temporary qcow2 overlay (backing image untouched),
boots QEMU with the **runtime contract** (`q35,accel=kvm`, virtio-blk,
`restrict=on` + `hostfwd 127.0.0.1:<port>->27042`, QGA `org.qemu.guest_agent.0`),
waits for QGA `guest-ping`, reads `/var/lib/argus/image-id.txt` and compares it
with the manifest when supplied, waits for the Frida port, runs readiness
checks through QGA `guest-exec`, optionally saves `image-marker.json`,
requests `guest-shutdown` (falling back to `poweroff -f`), and asserts the
backing image SHA-256 is unchanged. Options: `--frida-host-port`,
`--memory-mb`, `--cpus`, `--boot-timeout`, `--frida-timeout`, `--verify-timeout`,
`--shutdown-timeout`, `--keep-temp`.

In-guest readiness checks include: `qemu-guest-agent.service`,
`argus-frida.service`, and `auditd.service` active/enabled; launcher/Frida
binaries executable; `argus-launcher --version` works as `argus`; `argus`
locked password and not in privileged groups; default `debian` user absent;
run dir empty with `argus:argus 0750`; `/home/argus` `0750`; sample placeholder
`root:root 0755` readable/executable by `argus`; marker files present; no
`provision-failed.flag`; `cloud-init.disabled`; audit log exists and all three
audit keys are loaded; `kernel.yama.ptrace_scope=0`; `eth0` present;
`systemd-networkd.service` active and `/etc/netplan/01-argus-eth0.yaml`
present; SSH units inactive; `net.ifnames=0` in `/etc/default/grub`.

---

## 5. Guest provisioning details (`cloud-init/provision.sh`)

- **Fail loud:** any error (missing/mismatched payload, apt failure, service
  failure, missing marker, etc.) writes `/var/lib/argus/provision-failed.flag`
  with a timestamp/message, logs to `/var/log/argus-provision.log`, syncs, and
  powers off with non-zero exit so `build.sh` does not hang.
- **Verification:** every payload artifact and repo config is SHA-256 checked
  against `versions.lock.json` before installation; all fields must be
  non-placeholder. The installed copy is `/opt/argus/versions.lock.json` and
  the lock SHA-256 determines the marker:
  `image_id = argus-linux-x86_64-<first 16 hex of lock sha256>`.
- **Packages:** `apt-get update` and
  `apt-get install -y --no-install-recommends qemu-guest-agent auditd
  ca-certificates` with `DEBIAN_FRONTEND=noninteractive` (build-time network
  required). Lists/caches are cleaned before poweroff.
- **User:** `argus` created with `useradd --create-home --home-dir /home/argus
  --shell /bin/bash --user-group`; password locked (`passwd -l`); no sudo or
  privileged group; `debian` cloud-init user removed if present. `/home/argus`
  and `/var/lib/argus/run` are `argus:argus 0750`; `/var/lib/argus` is
  `root:root 0755`.
- **Artifacts:** `/opt/argus/frida-server`, `/opt/argus/argus-launcher`, and
  `/opt/argus/argus-pause.so`
  installed `root:root 0755`; `/opt/argus/versions.lock.json` `0644`.
- **Sample placeholder:** `/home/argus/argus-sample.bin` created empty as
  `root:root 0755` (see §1). Run dir is cleared and must be empty at poweroff.
- **Systemd:** `/etc/systemd/system/argus-frida.service` enabled and
  restarted; provisioning waits until it is active and listening on
  `0.0.0.0:27042` (checks `/proc/net/tcp`) before continuing.
  `qemu-guest-agent.service` is verified present and enabled: Debian's unit has
  an empty `[Install]` (static, started by the udev rule / `BindsTo` device
  unit); provisioning adds a `multi-user.target.wants` symlink if needed so
  `systemctl is-enabled` reports `enabled`. It is not required active during
  the build because no virtio-serial QGA port is attached to the build VM.
- **Auditd:** installs `audit/argus.rules` as
  `/etc/audit/rules.d/argus.rules` and `/etc/audit/audit.rules`, removes other
  `*.rules` files, tunes `auditd.conf` (`log_file=/var/log/audit/audit.log`,
  `max_log_file=64` MiB, `max_log_file_action=ROTATE`, `num_logs=3`), enables
  and starts `auditd.service`, applies rules with `augenrules --load`, and
  verifies all three keys via `auditctl -l`. Rules capture processes with real
  uid >= 1000 (`argus`, launcher, sample and children) for `execve`/
  `execveat` (`argus_exec`), file open/write/metadata syscalls (`argus_file`),
  and `connect`/`bind`/send/recv/listen/accept (`argus_net`). System daemons
  (uid < 1000) are excluded to keep the log focused and bounded.
- **Sysctl:** installs `/etc/sysctl.d/99-argus.conf`, applies it with
  `sysctl -p`, and verifies `kernel.yama.ptrace_scope=0` (needed so
  `frida-server` running as `argus` can ptrace the sample/children under the
  same uid even though they are not its descendants).
- **Runtime networking:** adds `net.ifnames=0 biosdevname=0` to
  `/etc/default/grub` and runs `update-grub`, so the single virtio NIC is
  always `eth0` regardless of QEMU PCI slot/MAC changes between build and
  runtime. Debian 12 genericcloud ships `netplan.io` + `systemd-networkd` (no
  `ifupdown`), so provisioning removes cloud-init's build-specific netplan
  config, writes `/etc/netplan/01-argus-eth0.yaml` and
  `/etc/systemd/network/10-argus-eth0.network` (both DHCP `eth0`), runs
  `netplan generate`, writes `/etc/network/interfaces` as a harmless fallback,
  and enables `systemd-networkd.service` (or `networking.service` if present
  instead). Runtime QEMU user networking with `restrict=on` still serves the
  internal SLIRP DHCP lease (`10.0.2.15`) and hostfwd to guest `27042`.
- **SSH/cloud-init:** `ssh.service`/`sshd.service`/`ssh.socket` are disabled,
  stopped and masked if present and verified inactive. Cloud-init is disabled
  (`/etc/cloud/cloud-init.disabled` plus disabled/masked units) so runtime
  boots without a seed ISO do not wait for a datasource or re-run provisioning.
  The persisted `/etc/network/interfaces` and GRUB cmdline keep networking
  working without cloud-init.
- **Marker:** writes `/var/lib/argus/image-id.txt` (`0644`) and
  `/var/lib/argus/image-marker.json` (`0644`) atomically; the marker schema is
  `scripts/image-marker.schema.json`.
- **Poweroff:** syncs and uses `poweroff -f` so QEMU exits and `build.sh`
  finalizes the image.

---

## 6. Launcher (`argus-launcher`)

Standalone Rust crate, edition 2024, `rust-version = "1.100"`, dependencies
`serde`, `serde_json`, `libc`. CLI:

```text
argus-launcher [--run-dir DIR] [--allow-test-paths] [--resume-timeout-seconds N]
  --run-dir DIR                default /var/lib/argus/run
  --allow-test-paths           test-only: allow sample_path outside /home/argus
  --resume-timeout-seconds N    default 120, max 600
  -V, --version / -h, --help
```

Behaviour:

1. Requires the run directory to exist. If `result.json` already exists, exits
   `0` without rerunning. If `started.json` exists without `result.json`,
   writes an error result (`exit_code:null`, `timed_out:false`) and exits
   non-zero. Removes a stale `resume.flag` for a fresh job.
2. Reads and validates `job.json`: `sample_path` (non-empty, max 4096 chars,
   absolute, no control characters, no `.`/`..` components, canonicalizes to a
   regular file, executable by the current user; unless `--allow-test-paths`,
   canonical path must be under `/home/argus`) and `timeout_seconds`
   (`1..=86400`). Invalid jobs write an error `result.json` plus
   `result-details.json` and exit non-zero.
3. Starts the sample using `fork(2)` + `CommandExt::exec()`. When
   `/opt/argus/argus-pause.so` exists (production Golden Image), the launcher
   creates a socketpair, duplicates the child endpoint onto a high descriptor
   (>= 200), sets `LD_PRELOAD` and `ARGUS_PAUSE_FD`, and closes the parent's
   copy after `fork`. The shim constructor runs after dynamic loader
   initialization, writes byte `R`, blocks in an interruptible `read` on the
   inherited descriptor, and returns to the real `main` only after the launcher
   writes resume byte `G`. Descendants inherit `LD_PRELOAD` but not the closed
   descriptor, so they skip the handshake. `pre_exec` runs only
   async-signal-safe calls: `setpgid(0, 0)`, `prctl(PR_SET_PDEATHSIG, SIGKILL)`,
   `close` of the parent endpoint, and — only when the shim is absent (host
   unit tests) — `ptrace(PTRACE_TRACEME)` as a fallback. stdin/stdout/stderr
   are `/dev/null`; cwd is the sample's directory.
4. Waits for the shim ready byte `R` (or for the fallback ptrace exec trap
   followed by detach with a pending `SIGSTOP`), then atomically writes
   `started.json` (`{"pid":N}`). This closes the race where the host could
   write `resume.flag` before the child is paused.
5. Polls `resume.flag` every 10 ms; only trimmed content `resume` counts (empty
   or partial files are ignored). On timeout (default 120 s): kills the process
   group, reaps it, writes `timed_out: true` (exit code from status, normally
   `null`), writes `result-details.json`, exits `0`.
6. On resume: writes handshake byte `G` (or sends `SIGCONT` in fallback), then polls `waitpid(..., WNOHANG)` every 10 ms until
   exit or `timeout_seconds`. On timeout: `kill(-pid, SIGKILL)` and
   `kill(pid, SIGKILL)`, reaps, writes `result.json` with `timed_out: true`
   and `exit_code: null` for signal termination. On normal exit:
   `exit_code = WIFEXITED ? WEXITSTATUS : null`, `timed_out: false`.
7. `started.json`, `result.json`, and `result-details.json` are written to a
   temp file in the run directory (`fsync` + `rename` + directory fsync),
   mode `0644`. Launcher exit code is `0` when a result was handled (including
   timeouts), `1` for protocol/launcher errors, `2` for CLI errors.

`result-details.json` is optional diagnostics (`error`, `timed_out_reason`,
`pid`, timestamps) and ignored by the host. `result.json` is authoritative only
for exit/timeout; like all guest output it is advisory/untrusted.

---

## 7. Audit, Frida, sysctl, and security notes

- **`argus-frida.service`:** `User=argus`, `Group=argus`,
  `ExecStart=/opt/argus/frida-server -l 0.0.0.0:27042`, `Restart=always`,
  `RestartSec=1`, `NoNewPrivileges=yes`, `PrivateTmp=yes`,
  `HOME=/home/argus`. It is never a root service. Host exposure is only the
  loopback `hostfwd` under QEMU `restrict=on`; never add NAT/bridge egress.
- **ptrace:** `kernel.yama.ptrace_scope=0` is a deliberate weakening inside the
  disposable analysis VM so unprivileged Frida can attach to the sample/children
  of the same uid. Host isolation relies on QEMU/KVM and `restrict=on`, not
  guest hardening. No anti-VM/anti-sandbox guarantee is claimed.
- **Audit volume:** rules audit all uid >= 1000 syscalls listed, including the
  sample's descendants; `auditd.conf` keeps a 64 MiB current log with 3
  rotations. The log is collected per run; increase limits if a long sample
  rotates the log during execution.
- **SSH/accounts:** SSH disabled/masked; `argus` password locked and not in
  `sudo`/privileged groups; default `debian` user removed; no root password
  login. The image has no credentials or secrets; `versions.lock.json` and the
  marker contain only public versions/hashes/paths.
- **Placeholder/sample ownership:** sample is written by root via QGA into the
  pre-created `root:root 0755` placeholder so `argus` can read/execute it while
  the sample cannot overwrite its own file. Keep this invariant in the host
  adapter.
- **Licensing:** Debian, Frida (LGPL-2.1+), and QEMU have their own licenses;
  operator-supplied artifacts are not redistributed in Git. Compliance is the
  operator's responsibility.
- **Malware handling:** samples are hostile. Run only on a dedicated isolated
  lab host; never on a workstation/CI runner. Do not expose the image to real
  networks or use it as a general-purpose VM. Guest artifacts (audit log,
  launcher result) are untrusted input on the host.

---

## 8. Manifest, hashes, and reproducibility

`scripts/manifest.sh` validates the filled lock, hashes the qcow2 (size,
virtual size via `qemu-img`, format must be `qcow2`, read-only flag from file
mode), derives `image_id = argus-linux-x86_64-<16 hex of lock sha256>` (identical
to the guest marker), optionally validates/embeds the guest marker captured by
smoke testing, and writes `image-manifest.json` plus `.sha256`. Schema:
`scripts/image-manifest.schema.json`; example:
`scripts/image-manifest.example.json`.

Verify anytime:

```bash
scripts/manifest.sh --verify output/image-manifest.json \
  --image output/argus-linux-golden.qcow2 \
  --lock  /srv/argus/inputs/linux/artifacts/versions.lock.json
```

Reproducibility is identity-by-pin, not bit-for-bit deterministic: rebuilding
with a different Debian base build, QEMU, Frida, launcher, config edit, or
Debian package version from apt yields a different lock hash and/or image
SHA-256. Record both; the manifest is the authoritative record. The lock hash
covers base image, artifacts, and all configs/provisioning/cloud-init files;
the guest lock copy and host lock are the same bytes.

---

## 9. Troubleshooting

- **`/dev/kvm` missing / permission denied:** enable virtualization; ensure the
  user can read/write `/dev/kvm`; check `qemu-system-x86_64` version.
- **`qemu-img` from Android SDK:** `which qemu-img` may resolve to
  `~/Android/Sdk/emulator/qemu-img`; put `/usr/bin` first or pass
  `--qemu-binary /usr/bin/qemu-system-x86_64` and fix `PATH`.
- **Build VM times out / never powers off:** inspect the kept
  `build/seed.*/serial.log` and tail printed by `build.sh`. Boot the leftover
  output image manually (or attach the seed ISO) and read
  `/var/log/argus-provision.log` and `/var/lib/argus/provision-failed.flag` in
  the guest. Common causes: build VM has no outbound Internet (apt-get update
  fails), seed ISO label not `cidata`, or `update-grub`/`provision.sh` failure.
- **cloud-init did not run provision.sh:** confirm the seed ISO is attached as
  a second read-only virtio-blk disk (`if=virtio`) and has volume label `cidata`
  (`blkid -o value -s LABEL` on the ISO), `user-data` is valid YAML and
  `cloud-init` is installed/enabled in the base image. The user-data mount step
  searches `blkid -L cidata/CIDATA`.
- **QGA does not respond in smoke test:** confirm runtime QEMU includes
  `-chardev socket,id=qga0,path=...` + `-device virtio-serial-pci` +
  `-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0`; inside the
  guest check `systemctl status qemu-guest-agent.service` and
  `/dev/virtio-ports/org.qemu.guest_agent.0`. The Debian unit is
  device-bound (`BindsTo`), started by udev when the port appears; the
  provisioning symlink also wants it in `multi-user.target`.
- **Frida port `27042` not reachable:** confirm `eth0` exists and got DHCP
  (`ip addr show eth0`, expect `10.0.2.15`), `net.ifnames=0` is in
  `/etc/default/grub` and `/boot/grub/grub.cfg`, `systemd-networkd.service` is
  active with `/etc/netplan/01-argus-eth0.yaml` or
  `/etc/systemd/network/10-argus-eth0.network`, and `argus-frida.service` is
  active (`journalctl -u argus-frida.service`). Check the host port is free:
  `smoke-test.sh --frida-host-port <other>`.
- **Smoke test marker missing/malformed:** provisioning failed (check for
  `/var/lib/argus/provision-failed.flag`), or `image-id.txt` was not written.
  The marker is derived from the installed lock SHA-256; ensure the lock in the
  seed payload matches the lock passed to `manifest.sh`.
- **`sample_path is not executable by the current user`:** the host adapter
  deleted/recreated `/home/argus/argus-sample.bin` (QGA creates new files
  `0666`) or the placeholder was lost. Keep the pre-created `root:root 0755`
  placeholder or `chmod 0755` the sample via QGA after transfer.
- **Launcher exits non-zero / no `result.json`:** inspect
  `result-details.json` and `/var/log/argus-provision.log`; check `job.json`
  shape and `sample_path` confinement, `run` dir ownership/mode (`argus:argus
  0750`), and that the launcher is invoked via
  `/usr/sbin/runuser -u argus -- /opt/argus/argus-launcher`.
- **`auditctl -l` rule load failure:** verify the audit rule syscall names are
  supported by the Debian 12 kernel/audit userspace; `provision.sh` logs the
  failing command to `/var/log/argus-provision.log` and writes
  `provision-failed.flag`. Keys must appear as `argus_exec`, `argus_file`,
  `argus_net`.
- **`qemu-guest-agent.service` static / enable failure:** Debian's unit has an
  empty `[Install]`; provisioning handles this by creating the
  `multi-user.target.wants` symlink and verifying `is-enabled` reports
  `enabled`.
- **Manifest verification failure:** ensure the image was not modified after
  `chmod 0444`; re-run `manifest.sh --verify` with the matching lock. Rebuild
  if the base image/lock/artifacts changed.

---

## 10. Parent integration notes

- No files outside `guest/linux/**` are modified by this pipeline.
- Root `Cargo.toml` currently excludes `guest/windows/argus-launcher`;
  `guest/linux/argus-launcher` is its own `[workspace]`. Add
  `guest/linux/argus-launcher` to the root `exclude` list if you want explicit
  exclusion from workspace discovery; otherwise `cargo build` in the host
  workspace ignores it because members are listed explicitly.
- The nested `guest/linux/.gitignore` ignores `artifacts/`, `build/`, `output/`,
  `*.qcow2`, `target/`, and secrets. Root `.gitignore` already ignores
  `*.qcow2`/`*.iso`; add `guest/linux/build/`, `guest/linux/output/`, and
  `guest/linux/artifacts/` to the root `.gitignore` if you want them ignored at
  the root level as well.
- Host `LinuxGuest` defaults already match §1 (`/var/lib/argus/run`,
  `/opt/argus/argus-launcher`, `/usr/sbin/runuser`, `argus`,
  `/usr/bin/sha256sum`, `/bin/rm`, `/home/argus/argus-sample.bin`,
  `/var/lib/argus/image-id.txt`, `/var/log/audit/audit.log`). Keep the sample
  placeholder invariant described in §1; `LinuxGuest::launch_sample` removes
  only the four run files, not the sample.
- Default profile `linux-debian-minimal` points to
  `/var/lib/argus/images/linux-debian-minimal.qcow2`; install the built image
  and manifest there (see §4.3). The manifest schema/type is
  `argus.linux_golden_image.manifest` with `guest_profile:
  "linux-debian-minimal"`; docs/README/changelog updates are owned by the
  parent.
- Runtime QEMU in `crates/argus-hypervisor/src/qemu.rs` uses
  `-machine q35,accel=kvm -cpu host`, `restrict=on`, hostfwd to `27042`,
  virtio-serial QGA; the image expects exactly that (one virtio-net-pci NIC,
  no second NIC, no host share).

### Nota Frida: descrittori bassi del sample

Frida usa descrittori di controllo nel processo tracciato. Un sample che esegue
`exec 3<>/dev/...` o `dup2` su fd bassi può chiudere il canale dell'agente e
interrompere la trace; l'E2E ARGUS usa per questo fd alti (`19/20/21`). è un
limite noto da tenere presente quando si analizzano sample che manipolano
descrittori bassi.

