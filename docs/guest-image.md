# Golden Image

The Golden Image is the immutable Windows template from which every analysis
overlay is created. It is not stored in Git; only the build pipeline,
configuration, and manifest schema are versioned.

The M3 pipeline lives in [`../guest/windows/`](../guest/windows/README.md) and
implements the contract expected by `argus-hypervisor` (M2).

## Pipeline layout

```text
guest/windows/
├── packer/                 # Packer QEMU/KVM builder, variables, example pkrvars
├── autounattend/           # Windows 10/11 x64 Autounattend.xml (BIOS, virtio)
├── provisioning/           # first-logon provision.ps1 + idempotent step scripts
├── sysmon/argus-sysmon.xml # versioned Sysmon 15.x configuration
├── frida/                  # Frida 17.x trace script + API list
├── argus-launcher/         # standalone Rust Windows launcher workspace
├── versions.lock.json      # pinned versions + expected SHA-256 (operator fills)
└── scripts/                # prepare-artifacts, build, manifest, smoke-test
```

## Requirements (operator-supplied)

- Windows 10/11 x64 ISO (valid license; not redistributed).
- `virtio-win` ISO matching the pinned QEMU version.
- Sysmon 64-bit binary, Frida server 17.x, and `argus-launcher.exe` built from
  `guest/windows/argus-launcher` for Windows x86_64.
- Filled `versions.lock.json` and an `artifacts/` staging directory.
- Linux build host with KVM, QEMU/qemu-img, Packer >= 1.10 with qemu plugin
  >= 1.1.3, `genisoimage`/`xorriso`, `jq`, `sha256sum`, `socat`.
- A dedicated isolated lab host; never build or run samples on a workstation
  or CI runner.

## Build and verification

```bash
cd guest/windows
scripts/prepare-artifacts.sh --fill \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso \
  --qemu-binary  /usr/bin/qemu-system-x86_64

scripts/prepare-artifacts.sh \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso \
  --qemu-binary  /usr/bin/qemu-system-x86_64

scripts/build.sh \
  --artifacts-dir /srv/argus/inputs/artifacts \
  --windows-iso  /srv/argus/inputs/iso/windows-10-22h2-x64.iso \
  --virtio-iso   /srv/argus/inputs/iso/virtio-win-0.1.262.iso

scripts/smoke-test.sh --image output/argus-windows-golden.qcow2 \
  --manifest output/image-manifest.json
```

`prepare-artifacts.sh` verifies hashes and rejects placeholder lock values.
`build.sh` runs Packer, verifies the output, writes `image-manifest.json` and
the `.sha256` sidecar, and marks the qcow2 read-only. `smoke-test.sh` boots a
temporary overlay, waits for QGA and the Frida port, runs the in-guest readiness
script with `-RequireMarker`, checks the backing image hash is unchanged, and
cleans up. See [`../guest/windows/README.md`](../guest/windows/README.md) for
full details and troubleshooting.

## Runtime contract with M2

| Item | Value |
|---|---|
| Firmware / machine | SeaBIOS, QEMU `q35`, KVM |
| Root disk | qcow2 overlay on virtio-blk |
| QGA | virtio-serial port `org.qemu.guest_agent.0` |
| Network | QEMU user-mode `restrict=on`; only loopback `hostfwd` to guest port 27042 |
| Image marker | `C:\ProgramData\ARGUS\image-id.txt` (checked by readiness) + `image-marker.json` |
| Launcher task | `ArgusLauncher`, runs as standard `argus` user |
| Frida task | `ArgusFridaServer`, runs as `argus` at logon, listens on `0.0.0.0:27042` |
| Sample path | `C:\Users\Public\Downloads\argus-sample.bin` |
| Run files | `C:\ProgramData\ARGUS\run\{job.json,started.json,resume.flag,result.json}` |
| Sysmon export | `C:\ProgramData\ARGUS\out\sysmon.evtx` |

The sample is never executed directly by QGA: QGA writes `job.json` and
triggers the `ArgusLauncher` task. The launcher starts the sample suspended,
writes `started.json` with its PID, waits for `resume.flag`, then resumes and
enforces the timeout. `result.json` is written atomically and treated as
untrusted/advisory guest output; Sysmon EVTX and Frida traces are authoritative.

## Runtime invariants

- The template is read-only and integrity-checked before each use; the overlay
  is deleted after the run.
- The guest boots from a clean state; no previous sample artifacts or logs carry over.
- The sample runs as the standard non-admin `argus` user via the launcher.
- QGA runs as SYSTEM only for file transfer, checksum/export commands, and
  triggering the scheduled task; it never executes the sample.
- The management channel (QGA/Frida) is separate from any egress network.
- Bait files contain synthetic data only.

## Reproducibility and legal notes

- Windows ISO, drivers, Sysmon, Frida, and the launcher binary are
  operator-supplied inputs, not repository files.
- Image builds pin inputs and record hashes; rebuilding with a different ISO or
  Windows update produces a new image ID. Bit-for-bit deterministic Windows
  installation is not claimed.
- Windows 10/11, virtio-win, Sysmon, and Frida have their own licenses/terms;
  the operator is responsible for compliance.
- `Autounattend.xml` and `provision.ps1` default to a clearly marked lab-only
  password for `argusbuild`/`argus`; rotate it before any non-isolated use and
  disable the build administrator account.
- Do not claim the image is undetectable by anti-VM/anti-sandbox techniques.
