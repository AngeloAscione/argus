# ARGUS Windows Guest — Golden Image Pipeline (M3)

This directory contains the complete, reproducible pipeline for the Windows
10/11 x64 **Golden Image** used by ARGUS dynamic analysis runs. It replaces the
manual legacy VM setup with declarative assets: Packer QEMU builder, unattended
Windows Setup answer file, idempotent PowerShell provisioning, versioned Sysmon
and Frida configuration, the Rust `argus-launcher`, and build/verification
scripts.

Nothing binary or licensed is stored in Git: the Windows ISO, virtio-win ISO,
Sysmon, Frida server, and the compiled launcher are **operator-supplied
inputs**. Only pipeline code, configuration, schemas, and version pins live in
the repository.

See also [`../../docs/guest-image.md`](../../docs/guest-image.md),
[`../../docs/adr/0001-qemu-direct.md`](../../docs/adr/0001-qemu-direct.md), and
[`../../docs/adr/0005-guest-agent.md`](../../docs/adr/0005-guest-agent.md).

---

## 1. What M2 and M4 need from the image (contract)

The table below is the exact runtime contract between the Golden Image and the
host (`argus-hypervisor` / `argus-worker`, M2/M4). Do not change these paths
without updating both sides.

| Item | Value |
|---|---|
| Boot firmware / machine | Legacy BIOS (SeaBIOS), QEMU `-machine q35` |
| Root disk | qcow2, attached as **virtio-blk** (`if=virtio`) |
| QGA device | virtio-serial port `org.qemu.guest_agent.0` |
| Network | QEMU user-mode, `restrict=on`, one NIC (`virtio-net-pci`); `hostfwd=tcp:127.0.0.1:<port>-:27042` |
| Guest IP / gateway | `10.0.2.15` / `10.0.2.2` (QEMU SLIRP defaults) |
| QGA service | `qemu-ga` (Automatic, Running) |
| Sysmon service | `Sysmon64` (Automatic, Running); channel `Microsoft-Windows-Sysmon/Operational` |
| Sysmon EVTX export path | `C:\ProgramData\ARGUS\out\sysmon.evtx` |
| Image marker (text ID) | `C:\ProgramData\ARGUS\image-id.txt` (one line: `argus-win-x86_64-<16 hex>`) |
| Image marker (rich JSON) | `C:\ProgramData\ARGUS\image-marker.json` |
| Installed lock | `C:\ProgramData\ARGUS\config\versions.lock.json` |
| Launcher executable | `C:\ProgramData\ARGUS\argus-launcher.exe` |
| Launcher scheduled task | `ArgusLauncher` (runs as standard user `argus`, Interactive, Limited, **no triggers**) |
| Frida scheduled task | `ArgusFridaServer` (runs as `argus`, AtLogOn, Interactive, Limited) |
| Frida listener | `0.0.0.0:27042` (guest), started by `ArgusFridaServer` at `argus` logon |
| Frida firewall rule | `ArgusFridaServer-27042`: inbound TCP 27042 from `10.0.2.2` only |
| Guest config/trace paths | `C:\ProgramData\ARGUS\config\{argus-sysmon.xml,frida-trace.js,api-list.json}` |
| Run directory | `C:\ProgramData\ARGUS\run` (writable by `argus`) |
| `job.json` | `C:\ProgramData\ARGUS\run\job.json` — `{"sample_path":"C:\\Users\\Public\\Downloads\\argus-sample.bin","timeout_seconds":N}` |
| `started.json` | `C:\ProgramData\ARGUS\run\started.json` — `{"pid":<u32>}` |
| `resume.flag` | `C:\ProgramData\ARGUS\run\resume.flag` — host writes bytes `resume\n` |
| `result.json` | `C:\ProgramData\ARGUS\run\result.json` — `{"exit_code":<i32\|null>,"timed_out":<bool>}` |
| Diagnostics (optional) | `C:\ProgramData\ARGUS\run\result-details.json` (ignored by M2) |
| Sample path | `C:\Users\Public\Downloads\argus-sample.bin` (confined by launcher to `C:\Users\Public\Downloads\<safe-name>`) |
| Analysis user | `argus` (standard, non-administrator; AutoLogon enabled) |
| Build admin account | `argusbuild` (local Administrator; lab-only default credentials) |
| Bait files | `C:\Users\Public\Documents\ARGUS\{corporate-vpn-credentials.txt,crypto-wallet-backup.txt,invoice-2026-0142.txt}` |

### M2 run sequence (per disposable overlay)

1. Verify the backing image SHA-256 against `image-manifest.json`; create a
   temporary qcow2 overlay with backing file (backing image read-only).
2. Boot QEMU directly (no libvirt): `-machine q35,accel=kvm -cpu host`,
   `-drive file=<overlay>.qcow2,if=virtio,format=qcow2`,
   `-netdev user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:<port>-:27042`,
   `-device virtio-net-pci,netdev=argusnet`,
   `-chardev socket,id=qga0,path=<qga.sock>,server=on,wait=off`,
   `-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0`.
   Do not add a second NIC, host share, or OVMF/TPM unless the image is rebuilt
   accordingly.
3. Readiness with deadlines (no fixed sleeps):
   - QGA `guest-ping` responds;
   - read `C:\ProgramData\ARGUS\image-id.txt` via QGA and require a non-empty
     marker (M2 `wait_ready`); the rich `image-marker.json` and `lock_sha256`
     cross-check are performed by `scripts/smoke-test.sh` and can be added to
     host provenance in M4;
   - M5 runtime probe (not enforced by M2 `wait_ready`, which verifies QGA ping
     and the image marker): wait until `127.0.0.1:<port>` (hostfwd to guest Frida
     `27042`) accepts a TCP connection, proving `argus` AutoLogon and the
     `ArgusFridaServer` logon task are up;
   - optionally verify services/tasks via the guest readiness script
     (`C:\ProgramData\ARGUS\bin\step-verify-readiness.ps1 -RequireMarker`).
4. Transfer the sample via QGA `guest-file-write` (base64 chunking per QGA
   protocol) to `C:\Users\Public\Downloads\argus-sample.bin`. Verify its
   SHA-256 guest-side (for example QGA `guest-exec` of `Get-FileHash`, or pass
   the optional `sample_sha256` in `job.json`, which the launcher verifies
   before starting).
5. Write `job.json` to `C:\ProgramData\ARGUS\run\job.json` (recommended:
   write `job.json.tmp` then QGA `guest-exec` `cmd.exe /c move /Y ...` so the
   launcher never reads a partial file). Fields: `sample_path` and
   `timeout_seconds` (1..3600). Optional extensions: `job_id`,
   `sample_sha256`, `resume_timeout_ms`, `child_grace_ms`.
6. Trigger the launcher task as the `argus` user via QGA:
   `guest-exec` `C:\Windows\System32\schtasks.exe` with args
   `/Run /TN ArgusLauncher` (wait for exit code 0). QGA itself runs as SYSTEM;
   it only triggers Task Scheduler — it must **never** execute the sample.
7. Poll `C:\ProgramData\ARGUS\run\started.json` (via QGA `guest-file-read`)
   until `{"pid":N}` appears. The sample is now created **suspended**.
8. Connect the host Frida client to `127.0.0.1:<port>`, attach to PID `N`, load
   `frida/argus-trace.js`, and call
   `script.exports_sync.init(<contents of frida/api-list.json>)`. Confirm the
   `init` result (`hooks_attached`, `pending_modules`). Then write
   `C:\ProgramData\ARGUS\run\resume.flag` with bytes `resume\n` via QGA.
9. Launcher resumes the sample, enforces `timeout_seconds`, and waits
   `child_grace_ms` (default 5 s) for children after the root exits, then
   kills remaining job members and writes `result.json`. Poll `result.json`
   with a deadline (`timeout_seconds` + grace + margin).
10. Before detaching Frida call `script.exports_sync.flush()` and
    `script.exports_sync.summary()`; the summary holds authoritative counts and
    truncation flags. Host-side batch messages have type
    `argus.frida.batch` (schema `1.0`).
11. Export Sysmon EVTX via QGA:
    `guest-exec C:\Windows\System32\wevtutil.exe epl Microsoft-Windows-Sysmon/Operational C:\ProgramData\ARGUS\out\sysmon.evtx /ow:true`
    (QGA runs as SYSTEM; `out\` is ACL-restricted to SYSTEM/Administrators, so
    the sample cannot tamper with it), then read the file in chunks via QGA.
12. Destroy the overlay/run directory. Never modify the backing image.

### M4 notes

- Authoritative telemetry: Sysmon EVTX (`Microsoft-Windows-Sysmon/Operational`,
  exported to `out\sysmon.evtx`) and the Frida trace (`argus.frida.batch` +
  `argus.frida.summary`). The launcher `result.json` and diagnostics are
  produced by a process running under the same user as the sample and are
  therefore **advisory/untrusted input**, as is every guest artifact.
- Launcher timeout semantics: `timeout_seconds` starts after `resume.flag`.
  On timeout the whole Job Object is terminated; `result.json` reports
  `timed_out: true` and an `exit_code` (1 from job termination, or `null` if
  unavailable). If the root exits naturally, remaining descendants get
  `child_grace_ms` before termination; `result-details.json` records
  `orphaned_children_terminated`.
- Entry `resume_timeout_ms` (default 120 s) covers the window between
  `started.json` and `resume.flag`. If Frida attach stalls beyond it, the
  suspended sample is terminated and `result.json` is written with
  `exit_code: null, timed_out: false` plus an error in
  `result-details.json`.
- Launcher `result.json` is written atomically; a job is not started twice
  (duplicate task trigger with an existing `result.json` exits 0; an existing
  `started.json` without `result.json` writes an error result instead of
  re-running). Use a fresh overlay per analysis.

---

## 2. Directory layout

```text
guest/windows/
├── README.md                     this file
├── versions.lock.json            lock template (operator fills sha256 fields)
├── .gitignore                    ignores artifacts/, outputs, binaries, launcher target
├── packer/
│   ├── windows.pkr.hcl           Packer QEMU builder (KVM, qcow2, floppy+CD unattended)
│   ├── variables.pkr.hcl         operator inputs and VM settings
│   └── example.pkrvars.hcl       example variable file (placeholders)
├── autounattend/
│   └── Autounattend.xml          Win10/11 x64 unattended setup (BIOS, virtio drivers, users)
├── provisioning/                 flat PowerShell scripts copied to the ARGUS_PROV CD
│   ├── provision.ps1             orchestrator (first logon)
│   ├── common.ps1                hashing, lock parsing, ACLs, logging, helpers
│   ├── step-install-qga.ps1      QEMU Guest Agent from virtio-win ISO
│   ├── step-install-sysmon.ps1   Sysmon + versioned config
│   ├── step-install-frida.ps1    frida-server + logon task + firewall rule
│   ├── step-install-launcher.ps1 argus-launcher + ArgusLauncher task
│   ├── step-configure-profile.ps1 UTC/power, update/telemetry/Defender off, AutoLogon
│   ├── step-create-bait.ps1      synthetic bait files
│   ├── step-cleanup-image.ps1    clear logs/temp/setup files
│   ├── step-verify-readiness.ps1 readiness checks (also copied into the image)
│   └── step-write-marker.ps1     image-id.txt + image-marker.json
├── sysmon/
│   └── argus-sysmon.xml          versioned Sysmon 15.x config (schema 4.90)
├── frida/
│   ├── argus-trace.js            versioned Frida 17.x guest trace script
│   └── api-list.json             API list + limits (sent via RPC init)
├── argus-launcher/               standalone Rust crate (own workspace, zero deps)
│   ├── Cargo.toml
│   └── src/{main.rs,lib.rs,json.rs,protocol.rs,sha256.rs,windows.rs}
└── scripts/                      host-side build/manifest/smoke tooling
    ├── prepare-artifacts.sh      fill/verify versions.lock.json hashes
    ├── build.sh                  prepare + Packer build + manifest
    ├── manifest.sh               generate/verify image-manifest.json + sidecar
    ├── smoke-test.sh             clone boot + QGA readiness + marker + immutability
    ├── image-manifest.schema.json / image-manifest.example.json
    └── image-marker.schema.json
```

Not committed (see `.gitignore` here and root `.gitignore`):
`guest/windows/artifacts/`, `guest/windows/output/`, `guest/windows/build/`,
`guest/windows/packer/.packer/`, `*.iso`, `*.qcow2`, `*.exe`, `*.msi`,
`argus-launcher/target/`. Note that the root `.gitignore` currently ignores
`guest/windows/build/`; that is why committed helper scripts live in
`scripts/` and transient build scratch (if any) belongs in `build/`.

---

## 3. Prerequisites

### Build host (Linux x86_64)

- Hardware virtualization (KVM) enabled; nested virtualization if the build
  host is itself a VM.
- QEMU/KVM (`qemu-system-x86_64`, `qemu-img`) — pin the version in
  `versions.lock.json` (`qemu.host_version`).
- Packer `>= 1.10.0` with `github.com/hashicorp/qemu` plugin `>= 1.1.3, < 2.0.0`
  (>= 1.1.3 is required so `communicator = "none"` waits for the guest to
  power off instead of halting it immediately).
- `genisoimage`, `mkisofs`, or `xorriso` (Packer `cd_files`).
- `jq`, `sha256sum`, `stat`, `socat`, `base64`, `timeout` (manifest/smoke).
- The `argus-launcher.exe` artifact built separately (Windows Rust target).
- Free disk for a 60 GiB sparse qcow2 plus ISO copies (roughly 30–60 GiB).
- An isolated lab host; do not run builds or analysis on a workstation with
  untrusted samples or on a CI runner.

### Operator-supplied inputs (never downloaded by this pipeline)

1. **Windows 10/11 x64 ISO** (retail/VL media, valid license). Windows 10
   22H2 is the default target in `Autounattend.xml`; for Windows 11 adjust the
   `w10` → `w11` driver paths and `IMAGE/INDEX` (see §5).
2. **virtio-win ISO** matching the pinned QEMU version, providing
   `guest-agent\qemu-ga-x86_64.msi` and driver directories.
3. **Sysmon 15.x** `Sysmon64.exe`.
4. **Frida server 17.x** (`frida-server-<version>-windows-x86_64.exe`,
   renamed to `frida-server.exe`).
5. **`argus-launcher.exe`** built from `guest/windows/argus-launcher`
   (see §8).
6. Filled **`versions.lock.json`** with every required SHA-256 pinned after
   checking upstream-published hashes (or `prepare-artifacts.sh --fill` after
   manual upstream verification).

Stage the flat **artifacts directory** (for example
`/srv/argus/inputs/artifacts`, git-ignored if placed under
`guest/windows/artifacts/`):

```text
artifacts/
├── Sysmon64.exe
├── frida-server.exe
├── argus-launcher.exe
└── versions.lock.json   # filled copy of guest/windows/versions.lock.json
```

`prepare-artifacts.sh` hashes/validates artifacts, the in-repo configs
(`sysmon/argus-sysmon.xml`, `frida/argus-trace.js`, `frida/api-list.json`), the
ISOs, and the QEMU binary. `versions.lock.json` also records pinned versions
and metadata (Windows build/edition index, virtio-win release/driver dir,
guest-agent MSI path, QEMU version). Placeholder strings containing
`REPLACE_WITH` or null hash fields are rejected by both the build scripts and
guest provisioning.

---

## 4. Build steps

From `guest/windows/` (all paths absolute or relative to this directory):

```bash
# 1. Fill the lock once (operator has independently verified upstream hashes).
#    Edit versions.lock.json version fields first (Windows build, QEMU, virtio).
scripts/prepare-artifacts.sh --fill \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso \
  --qemu-binary  /usr/bin/qemu-system-x86_64

# 2. Re-verify inputs before building (fails on any mismatch/missing field).
scripts/prepare-artifacts.sh \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso

# 3. Build: Packer QEMU build + image-manifest.json + read-only chmod.
scripts/build.sh \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso \
  --output-dir   /srv/argus/golden/output

# 4. Verify the produced image clone in KVM and destroy the overlay.
scripts/smoke-test.sh \
  --image /srv/argus/golden/output/argus-windows-golden.qcow2 \
  --manifest /srv/argus/golden/output/image-manifest.json
```

Equivalent manual Packer invocation (from `guest/windows/packer/`):

```bash
packer init .
packer build -only=qemu.windows \
  -var "windows_iso_path=/srv/argus/inputs/iso/windows-10-22h2-x64.iso" \
  -var "windows_iso_sha256=<64-hex from lock>" \
  -var "virtio_win_iso_path=/srv/argus/inputs/iso/virtio-win-0.1.262.iso" \
  -var "virtio_win_iso_sha256=<64-hex from lock>" \
  -var "artifacts_dir=/srv/argus/inputs/artifacts" \
  -var "output_directory=/srv/argus/golden/output" \
  windows.pkr.hcl
scripts/manifest.sh --image /srv/argus/golden/output/argus-windows-golden.qcow2 \
  --lock /srv/argus/inputs/artifacts/versions.lock.json
```

### How the Packer build works

1. Packer boots the Windows ISO with `autounattend/Autounattend.xml` on a
   floppy (`A:\Autounattend.xml`), the virtio-win ISO as an extra CD-ROM, and
   an `ARGUS_PROV` CD generated by Packer `cd_files` containing the
   provisioning scripts, Sysmon/Frida configs, and operator artifacts.
2. Windows Setup (WinPE) injects virtio storage/net/serial drivers from the
   virtio-win ISO (DriverPaths probe `E:`, `F:`, `G:` because CD letters vary),
   wipes disk 0, creates one active NTFS primary partition (BIOS boot), and
   installs `IMAGE/INDEX 1`. Windows 11 hardware Check bypass registry keys are
   included; they are ignored on Windows 10.
3. OOBE is skipped; locale/timezone are `it-IT` / `UTC` (matching the Italian
   Windows 10 Enterprise Evaluation ISO; change the language tags in
   `Autounattend.xml` for another locale). Accounts:
   `argusbuild` (Administrator, build/provisioning) and `argus` (standard
   user, never in Administrators). AutoLogon first uses `argusbuild`.
4. First logon runs `provision.ps1` from the ARGUS_PROV CD, located by scanning
   `D:`..`J:` for `provision.ps1`.
5. `provision.ps1` executes the steps in §6, writes the markers, switches
   AutoLogon to `argus`, and powers off the VM. Packer uses
   `communicator = "none"` (no WinRM/SSH is exposed during build) and waits for
   QEMU to exit; the `manifest` post-processor writes `packer-manifest.json`.
6. `scripts/build.sh` verifies the qcow2 exists, generates
   `image-manifest.json` (+ `.sha256`), and `chmod 0444`s the image.

Provisioning failures still power off the VM so Packer does not hang. They are
detected by `C:\ProgramData\ARGUS\provision-failed.flag`, a missing
`image-id.txt`/marker, and a failing `smoke-test.sh`; the provisioning log is
retained at `C:\ProgramData\ARGUS\logs\provision.log` for diagnosis.

There is no network requirement inside the build guest (no updates, no
downloads). `packer init` may use host network/cache to fetch the QEMU plugin
once.

### Build outputs

```text
output/
├── argus-windows-golden.qcow2     read-only Golden Image (backing file for M2)
├── image-manifest.json            provenance manifest (schema below)
├── image-manifest.json.sha256     sidecar hash of the manifest
├── packer-manifest.json           Packer artifact list (post-processor)
└── <Packer build artifacts>       logs/metadata written by Packer
```

---

## 5. Windows 10/11 and firmware notes

- Default `Autounattend.xml` targets **Windows 10 x64** (virtio driver path
  `w10`) on **legacy BIOS/SeaBIOS** with a single active NTFS partition.
- For **Windows 11**:
  - replace `w10` with `w11` in every `DriverPaths` entry in
    `autounattend/Autounattend.xml` and set
    `versions.lock.json` `virtio_win.driver_dir` to `w11`;
  - ensure `IMAGE/INDEX` selects your licensed edition (1 = Home, 2 = Pro on
    retail multi-edition ISOs) and document `windows.edition_index` in the lock;
  - keep BIOS/SeaBIOS as the firmware contract, or rebuild with OVMF/UEFI and
    GPT/EFI partitions and update M2 accordingly (M2's contract assumes
    SeaBIOS + virtio-blk).
- M2 must attach the root overlay as **virtio-blk** (not SATA/IDE/SCSI) and use
  `-machine q35` with SeaBIOS. The virtio-win drivers for viostor, vioscsi,
  NetKVM, Balloon, and vioserial are injected during setup and re-installed on
  best effort during provisioning.

---

## 6. Provisioning details

All scripts are Windows PowerShell 5.1 compatible, run elevated as
`argusbuild` on first logon, log to `C:\ProgramData\ARGUS\logs\provision.log`,
and fail closed on missing/null/mismatched hashes or missing lock fields.
They verify SHA-256 of every operator artifact and config against
`versions.lock.json` before installing.

- **QGA (`step-install-qga.ps1`)** — finds `guest-agent\qemu-ga-x86_64.msi` on
  the virtio-win ISO, best-effort `pnputil` installs virtio drivers for
  `driver_dir`, runs the MSI silently (accepts exit 0/3010), sets `qemu-ga`
  Automatic and verifies Running.
- **Sysmon (`step-install-sysmon.ps1`)** — verifies `Sysmon64.exe` and
  `argus-sysmon.xml`, copies the config to
  `C:\ProgramData\ARGUS\config\argus-sysmon.xml`, installs/updates Sysmon with
  `-accepteula -i` / `-c`, sets `Sysmon64` Automatic, verifies the
  `Microsoft-Windows-Sysmon/Operational` channel and caps it at 64 MiB with
  overwrite.
- **Frida (`step-install-frida.ps1`)** — verifies `frida-server.exe`,
  `argus-trace.js`, `api-list.json`; installs to
  `C:\ProgramData\ARGUS\bin\frida-server.exe` and config copies; adds firewall
  rule `ArgusFridaServer-27042` (inbound TCP 27042 from `10.0.2.2` only);
  registers logon task `ArgusFridaServer` for `argus` (Interactive, Limited)
  running `frida-server.exe -l 0.0.0.0:27042`. **Never a SYSTEM service.**
- **Launcher (`step-install-launcher.ps1`)** — verifies `argus-launcher.exe`,
  installs to `C:\ProgramData\ARGUS\argus-launcher.exe`, registers the
  on-demand task `ArgusLauncher` for `argus` (Interactive, Limited, no
  triggers). Run directory `C:\ProgramData\ARGUS\run` is ACL-modified for
  `argus`; `out\`, `logs\`, `config\`, `bin\`, and the launcher executable are
  not writable by `argus`.
- **Profile (`step-configure-profile.ps1`)** — sets UTC and never-sleep power
  settings; disables Windows Update (`NoAutoUpdate=1`, `wuauserv`, `UsoSvc`,
  `WaaSMedicSvc`, update tasks), telemetry (`AllowTelemetry=0`, `DiagTrack`,
  `dmwappushservice`, CEIP tasks, consumer features), and Microsoft Defender
  (policies, `Set-MpPreference` best effort, Defender tasks/services; Tamper
  Protection may resist some changes). Configures AutoLogon for `argus` with a
  plaintext registry password (lab-only). **Clear warnings:** these weakenings
  are only acceptable inside an isolated, disposable analysis VM; containment
  relies on KVM/QEMU network isolation, not AV.
- **Bait (`step-create-bait.ps1`)** — writes three synthetic bait files under
  `C:\Users\Public\Documents\ARGUS\` (fake VPN credentials, fake wallet backup,
  fake invoice). All values are explicitly synthetic; never put real
  credentials or personal data in the image.
- **Cleanup (`step-cleanup-image.ps1`)** — empties `run\` and `out\`, removes
  any transferred sample, temp files, unattended answer files
  (`C:\Windows\Panther\Unattend.xml` etc. contain the lab password), Panther
  setup logs, PowerShell history, update downloads, recycle bin; clears
  Application/Security/System/Setup/PowerShell/TaskScheduler/Sysmon event logs.
  Keeps bait files, configuration, and `provision.log`.
- **Verify (`step-verify-readiness.ps1`)** — checks services, event channel,
  tasks/principals (argus, Limited, no SYSTEM), firewall rule, AutoLogon,
  profile policies, `argus` non-admin membership, hash of installed binaries
  and configs (and media artifacts when `-MediaRoot` is given), empty
  `run\`/`out\`, bait files, absence of `provision-failed.flag` and sample;
  with `-RequireMarker` checks `image-id.txt` and `image-marker.json` against
  the installed lock hash. Copies of `common.ps1` and this script are placed in
  `C:\ProgramData\ARGUS\bin\` for smoke-time verification.
- **Marker (`step-write-marker.ps1`)** — writes:
  - `C:\ProgramData\ARGUS\image-id.txt`: one line
    `argus-win-x86_64-<first 16 hex of SHA-256 of installed versions.lock.json>`;
  - `C:\ProgramData\ARGUS\image-marker.json`: schema `1.0` rich metadata
    (see `scripts/image-marker.schema.json` and
    `scripts/image-manifest.example.json` `guest_marker`), including Windows
    build/family, versions, config hashes, launcher/Frida task names, listen
    address, and all contract paths.

### Lab-only credentials

`autounattend/Autounattend.xml` and `provisioning/provision.ps1` default to the
hardcoded password `Argus-Lab-Only-2026!` for `argusbuild` and `argus`. It is a
**lab default**, clearly marked in both files, and exists only to keep the
build reproducible without a secret store in Git. Before using the image for
anything beyond an isolated disposable lab: rotate the password (edit both
files or pass a per-build `ArgusPassword`), consider `-DisableBuildAccount`
(disables `argusbuild` with `Disable-LocalUser` after verification), and
never expose the image/network to untrusted traffic or real data.

---

## 7. Sysmon, Frida, and launcher contracts

### Sysmon (`sysmon/argus-sysmon.xml`, version 1.0.0)

- Target: Sysmon 15.x, schema `4.90`; hash pinned in `versions.lock.json`
  (`configs.sysmon.sha256`) and recorded in the image marker.
- Covers: ProcessCreate (1, with command line/hashes), FileCreateTime (2),
  NetworkConnect (3), ProcessTerminate (5), ImageLoad (7),
  CreateRemoteThread (8), ProcessAccess (10), FileCreate (11), RegistryEvent
  (12/13/14), PipeEvent (17/18), WmiEvent (19/20/21), DnsQuery (22),
  ProcessTampering (25), FileDelete (23, archived) and FileDeleteDetected
  (26; Sysmon >= 15).
- Filtering uses valid flat Sysmon filters (no nested rule-group event tags).
  Noise policy: system DLL image loads under `System32`/`SysWOW64`/`WinSxS`/
  `SystemApps`/`WindowsApps` and Prefetch/SoftwareDistribution file
  create/delete are excluded; ProcessAccess is restricted to commonly abused
  access masks (`0x1010`, `0x1410`, `0x143a`, `0x0810`, `0x1f0fff`, `0x1f1fff`,
  `0x1f3fff`, `0x1fffff`) plus a separate include filter for `lsass.exe`
  targets. Expand in M5 if needed.
- Export after a run: `wevtutil epl Microsoft-Windows-Sysmon/Operational
  C:\ProgramData\ARGUS\out\sysmon.evtx /ow:true` (via QGA as SYSTEM), then
  transfer `sysmon.evtx` to the host.

### Frida (`frida/argus-trace.js` version 1.0.0 + `frida/api-list.json`)

- Requires **Frida >= 17.0.0** (server and host bindings 17.x). Modern API only:
  `Process.getModuleByName` / `Process.enumerateModules` +
  `module.findExportByName()` / `module.getExportByName()` for module exports
  and `Module.findGlobalExportByName()` for global lookups. The deprecated
  static `Module.findExportByName` is never used. `Process.attachModuleObserver`
  is feature-detected to hook modules loaded after configuration.
- No hardcoded API list in JS: the host reads `frida/api-list.json` and calls
  `script.exports_sync.init(config)`; the script validates the list, clamps
  limits, resolves exports, attaches `Interceptor` hooks, and reports pending
  modules (for late loads) plus any hook errors.
- Output is bounded: per-API sampled records (`max_records_per_api`),
  total sampled records (`max_total_records`), argument count/length, and a
  bounded send buffer flushed on interval. Call counts keep incrementing after
  sampling stops; drops/truncation appear in `summary()`.
- Host flow: attach to suspended PID → load script → `init(api-list.json)` →
  write `resume.flag` → sample runs → `flush()` → `summary()` → detach.
  Records arrive as `send({type:"argus.frida.batch", schema_version:"1.0",
  script_version:"1.0.0", records:[...]})`; event records are
  `argus.frida.event`.
- `api-list.json` entries: `id`, `module`, `symbol`, `category`,
  `return_type` (`ptr|int32|bool|void`), optional `record_on_enter` (for
  non-returning calls like `ExitProcess`). Limits are clamped in-script.
- Limitations: pointers are logged as addresses (no dereferencing, avoiding
  guest crashes); typed argument decoding can be added in M5 without changing
  the protocol.

### `argus-launcher` (standalone crate)

- Location: `guest/windows/argus-launcher/` — separate Cargo workspace
  (`[workspace]`), excluded from the host workspace, zero external
  dependencies. The portable core (`json`, `protocol`, `sha256`) compiles and
  tests on Linux; `src/windows.rs` uses `#[link(name = "kernel32")]` FFI behind
  `cfg(windows)` and is only compiled on Windows targets.
- Windows behaviour: reads `job.json` from `C:\ProgramData\ARGUS\run`, validates
  fields and sample path confinement, rejects reparse points/symlinks,
  canonicalizes and hashes the sample (verifying optional `sample_sha256`),
  creates a Job Object with `KILL_ON_JOB_CLOSE`, starts the sample with
  `CREATE_SUSPENDED` (`lpApplicationName` = sample path, command line quoted
  path only, working directory `C:\Users\Public\Downloads`), assigns it to the
  job, writes `started.json` (`{"pid":N}`), waits for `resume.flag` with
  content `resume` up to `resume_timeout_ms`, resumes, waits up to
  `timeout_seconds`, gives children `child_grace_ms` after root exit, then
  writes `result.json` (`{"exit_code":N|null,"timed_out":bool}`) and optional
  `result-details.json`. Launcher process exit code: 0 when a result was
  handled (including sample timeout), non-zero for launcher/protocol errors.
- On non-Windows the binary prints a clear unsupported message and exits 2;
  `cargo test` exercises protocol/path/hash/JSON logic offline.

---

## 8. Building the launcher artifact and the image

### Build `argus-launcher.exe` (separate Windows target)

On a Windows host or Linux with the MinGW target installed:

```bash
cd guest/windows/argus-launcher
# Linux cross-compile (requires mingw-w64 linker and rust target x86_64-pc-windows-gnu):
rustup target add x86_64-pc-windows-gnu        # once, needs toolchain network
cargo build --release --target x86_64-pc-windows-gnu
# or on Windows:
cargo build --release --target x86_64-pc-windows-msvc

cp target/x86_64-pc-windows-gnu/release/argus-launcher.exe /srv/argus/inputs/artifacts/argus-launcher.exe
```

The crate uses zero external dependencies, so the portable core can also be
checked on Linux without network:

```bash
cd guest/windows/argus-launcher
cargo test --offline
```

The artifact is unsigned; sign it with Authenticode in production if required.
Pin its SHA-256 in the lock via `prepare-artifacts.sh --fill`.

### Quick local validation (no Packer/Windows needed)

```bash
xmllint --noout sysmon/argus-sysmon.xml autounattend/Autounattend.xml
node --check frida/argus-trace.js
jq -e . versions.lock.json frida/api-list.json scripts/*.json >/dev/null
bash -n scripts/prepare-artifacts.sh scripts/build.sh scripts/manifest.sh scripts/smoke-test.sh
(cd argus-launcher && cargo test --offline)
```

---

## 9. Manifest, hashes, and verification

`scripts/manifest.sh` validates the filled lock, computes the qcow2 SHA-256,
size, and (when `qemu-img` is available) virtual size/format (and rejects
non-qcow2 images), derives
`image_id = argus-win-x86_64-<first 16 hex of lock SHA-256>` (identical to the
guest `image-id.txt`), optionally embeds the guest marker captured with
`smoke-test.sh --save-marker`, and writes `image-manifest.json` plus
`image-manifest.json.sha256`. The schema is
`scripts/image-manifest.schema.json`; an example is
`scripts/image-manifest.example.json`.

Verify anytime:

```bash
scripts/manifest.sh --verify output/image-manifest.json \
  --image output/argus-windows-golden.qcow2 \
  --lock  /srv/argus/inputs/artifacts/versions.lock.json
```

Reproducibility is identity-by-pin, not bit-for-bit deterministic Windows
installation: rebuilding with a different ISO, Windows build, virtio/Sysmon/
Frida/launcher version, config edit, or Windows Update state yields a different
lock hash and/or image SHA-256. Record both in provenance. Windows image builds
are inherently sensitive to ISO media, firmware defaults, and timing; treat the
manifest as the authoritative record of what was built.

Recommended hardening of the build host: keep `output/` on local SSD with
tight permissions, never commit artifacts, and distribute the qcow2 + manifest
+ sidecar together.

---

## 10. Smoke test

`scripts/smoke-test.sh` (same KVM host as the build):

1. Verifies the image against `image-manifest.json` if supplied.
2. Records the backing image SHA-256 and creates a temporary qcow2 overlay with
   `-b <golden.qcow2> -F qcow2` (never boots the golden read-write).
3. Boots QEMU with the M2 contract flags (`q35`, SeaBIOS, virtio-blk,
   `restrict=on` user network with hostfwd to guest 27042, QGA virtio-serial).
4. Waits with deadlines for QGA `guest-ping`, then for the Frida port
   (`127.0.0.1:<port>` → `27042`, proving `argus` AutoLogon + logon task).
5. Runs `C:\ProgramData\ARGUS\bin\step-verify-readiness.ps1 -RequireMarker`
   through QGA `guest-exec` and requires `ARGUS image readiness: OK`.
6. Optionally saves the guest marker (`--save-marker marker.json`) via QGA
   `guest-file-read`, which `scripts/manifest.sh --marker marker.json` can then
   validate and embed in the manifest.
7. Requests QGA `guest-shutdown`, waits for QEMU exit, and asserts the backing
   image SHA-256 is unchanged; removes the temporary directory (use
   `--keep-temp` for debugging).

Requires `socat` for QGA Unix-socket JSON-RPC. The readiness script inside the
image is a copy made during provisioning (`C:\ProgramData\ARGUS\bin\`), so the
smoke test does not depend on the provisioning media.

---

## 11. Legal, licensing, and security notes

- **Licenses:** Windows 10/11, virtio-win drivers, Sysmon, and Frida have their
  own licenses/terms (Frida is LGPL-2.1+; Sysmon is Microsoft Sysinternals EULA;
  Windows requires a valid license). The operator is responsible for obtaining
  and complying with them. No ISO, driver bundle, or proprietary binary is
  redistributed here.
- **Malware handling:** samples are hostile code. Run analysis only on a
  dedicated isolated lab host, never on workstations or CI runners. The image
  deliberately disables Defender/Update/Telemetry; do not expose it to real
  networks or reuse it as a general-purpose VM.
- **Isolation:** the image has one network adapter intended for QEMU user-mode
  networking with `restrict=on` and hostfwd limited to Frida port 27042. It
  does not defend itself against a compromised guest; host-side per-run
  network isolation is the control. Never add NAT/bridge egress.
- **Credentials:** lab defaults are hardcoded only to make the build
  reproducible; rotate them before any non-isolated use and never store real
  credentials in the image, bait files, or repository.
- **Bait data:** synthetic only. Do not replace bait with real data.
- **Anti-VM / anti-sandbox:** no claim is made that the image is undetectable
  by anti-VM/anti-sandbox techniques. KVM/QEMU artifacts, default drivers, and
  lab configuration may be detectable. Do not claim guarantees; document
  limitations in reports (see `docs/guest-image.md`).
- **Integrity:** verify the image SHA-256 against the manifest and the guest
  marker (`image-id.txt` / `image-marker.json`) before every run. Treat guest
  output (including launcher result files) as untrusted input.

---

## 12. Troubleshooting

- **Windows Setup cannot see the disk:** confirm the virtio-win ISO is attached
  and driver directory matches the OS (`w10` vs `w11`), and that the ISO
  appears as drive `E:`, `F:`, or `G:` in WinPE. For Windows 11, swap `w10` →
  `w11`.
- **Packer build halts immediately with `communicator = "none"`:** upgrade
  `packer-plugin-qemu` to >= 1.1.3 (1.1.2 had a regression that halted the VM
  instead of waiting for guest poweroff).
- **Packer build hangs until shutdown_timeout:** provisioning likely failed;
  boot the qcow2 manually and read `C:\ProgramData\ARGUS\logs\provision.log`
  and `provision-failed.flag`. Packer uses `communicator = "none"`; a guest
  that never powers off means setup/provisioning stalled.
- **Hash mismatch failures:** provisioning deliberately aborts on any
  `versions.lock.json` mismatch (missing/null hash, wrong artifact or config).
  Re-run `prepare-artifacts.sh` and verify upstream hashes.
- **Frida port not reachable:** `ArgusFridaServer` runs only after `argus`
  logs on; wait for AutoLogon. Check the task (`schtasks /Query /TN
  ArgusFridaServer /V`), firewall rule `ArgusFridaServer-27042`, and
  `frida-server.exe -l 0.0.0.0:27042` in the task.
- **`ArgusLauncher` writes an error result:** inspect
  `C:\ProgramData\ARGUS\run\result-details.json` (e.g. invalid job.json, sample
  path confinement failure, SHA-256 mismatch, resume timeout, missing
  `started.json`/`result.json` state from a reused overlay).
- **QGA smoke test cannot connect:** verify `qemu-ga` is running in the guest
  and the QEMU args use `-chardev socket,...,server=on,wait=off` plus
  `-device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0`.

---

## 13. Parent integration notes

- No files outside `guest/windows/**` are modified by this pipeline.
- Root `.gitignore` already ignores `guest/windows/build/`, `guest/windows/output/`,
  `guest/windows/*.iso`, `guest/windows/*.qcow2`; `guest/windows/.gitignore`
  adds `/artifacts/`, nested binaries, and `argus-launcher/target/`. If the
  project wants `guest/windows/artifacts/` ignored at the root level as well,
  add it to the root `.gitignore` (the nested file already covers it).
- Root `Cargo.toml` excludes `guest/windows/argus-launcher`; the crate is also
  its own workspace. Build `argus-launcher.exe` separately and supply it as an
  operator artifact.
- Host-side M2/M4 must use the exact contract in §1 (task name
  `ArgusLauncher`, run directory `C:\ProgramData\ARGUS\run`, `image-id.txt`,
  `sysmon.evtx`, Frida `0.0.0.0:27042` + hostfwd, sample path). If any path or
  field must change, update both `crates/argus-hypervisor` (QemuConfig) and the
  provisioning/launcher/README together.
