# Golden Image

The Golden Image is the immutable Windows template from which every analysis
overlay is created. It is not stored in Git; only the build pipeline, configuration,
and manifest schema are versioned.

## Requirements

- Windows 10/11 x64 installation media (provided by the operator; license/redistribution
  rules apply).
- `virtio-win` drivers matching the QEMU version.
- Pinned QEMU/KVM, Sysmon, Frida server, QEMU Guest Agent, and the Rust launcher/agent.
- A reproducible build environment (Packer or equivalent) with autounattend and
  PowerShell provisioning scripts.
- A dedicated lab host with KVM and no exposure to untrusted Internet traffic.

## Build pipeline (target: M3)

1. **Base install:** unattended Windows installation with virtio storage/network
   drivers, fixed locale/timezone, dedicated non-admin analysis user.
2. **Agent install:** QEMU Guest Agent and `argus-launcher` (Rust Windows service
   or executable) with a restricted control channel; Frida server configured for
   the analysis user on the management interface only.
3. **Telemetry:** Sysmon installed with a versioned XML configuration; service
   configured to start automatically; relevant Event IDs validated.
4. **Hardening and realism:** remove/disables unnecessary services and telemetry;
   install realistic decoy applications and bait files; hide obvious KVM/QEMU
   signatures where appropriate; document that anti-VM evasion cannot be guaranteed.
5. **Clean snapshot:** clear logs and temporary files, stop the VM cleanly, create
   the read-only template, compute SHA-256.
6. **Manifest:** record Windows build, ISO hash, driver/QEMU/Sysmon/Frida/agent
   versions, Sysmon config hash, script commit, and template SHA-256.
7. **Verification:** boot a clone, check readiness (QGA, Sysmon, Frida, clock,
   image marker), then destroy it and assert no changes to the backing image.

## Runtime invariants

- The template is read-only and integrity-checked before each use.
- Each analysis gets a new qcow2 overlay with the template as backing file.
- The guest boots from a clean state; no previous sample artifacts or logs carry over.
- The analysis user is non-privileged; the sample must not inherit SYSTEM.
- The management channel (QGA/Frida) is separate from any egress network.
- Cleanup deletes the overlay and run directory; the template is never modified.

## Sysmon

- Configuration is versioned under `guest/windows/sysmon/` (to be created in M3)
  with a documented hash.
- Minimum coverage: process creation/termination, network connection, DNS query,
  file create/delete/time change, registry create/set/rename/delete, image load,
  remote thread, process access, pipe create/connect, WMI, process tampering.
- Parsing must preserve unknown events and must not assume a fixed event ordering.

## Reproducibility and legal notes

- Windows ISO and drivers are operator-supplied inputs, not repository files.
- Image builds must pin inputs and record hashes; rebuilding with a different ISO
  or Windows update produces a new image ID.
- Bait files contain only synthetic data; never place real credentials or personal
  data in the image.
- Do not claim the image is undetectable by anti-sandbox techniques.
