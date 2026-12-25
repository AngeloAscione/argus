# ARGUS Windows 10/11 x64 Golden Image — Packer QEMU builder.
#
# Flow (no WinRM/SSH communicator):
#   1. Packer boots the Windows ISO (CD index 0) with a floppy containing
#      autounattend/Autounattend.xml; Windows Setup reads A:\Autounattend.xml.
#   2. Windows Setup injects virtio drivers from the operator virtio-win ISO
#      (second CD-ROM) listed in Autounattend.xml DriverPaths (E:, F:, G: tried
#      to tolerate CD enumeration order).
#   3. Windows Setup creates the admin build account and standard `argus` user,
#      then FirstLogonCommands locates the ARGUS provisioning CD (label
#      ARGUS_PROV) and runs provisioning/provision.ps1.
#   4. Provisioning installs QGA, Sysmon, Frida, launcher, hardens the analysis
#      profile, creates bait files, cleans logs, verifies readiness, writes
#      C:\ProgramData\ARGUS\image-marker.json, switches AutoLogon to `argus`
#      and powers off the VM.
#   5. QEMU exits on guest poweroff; Packer finalizes the qcow2 in
#      output_directory. scripts/build.sh then validates artifacts, computes
#      the image SHA-256 and writes image-manifest.json + smoke-tests a clone.
#
# Because provisioning runs inside the guest via Autounattend (no network
# service exposed during build), communicator is "none" and no Packer shell
# provisioners are used. Build failures are detected by the absence of the
# image marker / presence of provision-failed.flag during scripts/smoke-test.sh.
#
# Prerequisites on the Linux build host:
#   - Packer >= 1.10 with packer-plugin-qemu >= 1.1.3
#   - QEMU/KVM (pinned version recorded in versions.lock.json)
#   - genisoimage, mkisofs, or xorriso for Packer's cd_files support
#   - Windows 10/11 x64 ISO, virtio-win ISO, and operator artifacts staged by
#     scripts/prepare-artifacts.sh
#
# Run from this directory (or use scripts/build.sh, which pins absolute paths):
#   packer init .
#   packer build -only=qemu.windows \
#     -var-file=example.pkrvars.hcl windows.pkr.hcl

packer {
  required_version = ">= 1.10.0"
  required_plugins {
    qemu = {
      # >= 1.1.3 is required: earlier 1.1.x releases immediately halted the VM
      # with communicator "none" instead of waiting for the guest to power off.
      version = ">= 1.1.3, < 2.0.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

source "qemu" "windows" {
  # Virtualization / VM shape
  accelerator  = var.qemu_accelerator
  qemu_binary  = var.qemu_binary
  machine_type = var.machine_type
  cpu_type     = var.cpu_type
  cpus         = var.vm_cpus
  memory       = var.vm_memory_mb
  headless     = var.headless

  # Output: single qcow2; scripts/build.sh verifies and marks it read-only.
  format           = "qcow2"
  disk_interface   = var.disk_interface
  disk_size        = var.disk_size
  disk_cache       = "writeback"
  disk_discard     = "unmap"
  disk_ssd         = true
  output_directory = var.output_directory
  vm_name          = var.vm_name

  # Networking at build time: QEMU user-mode only, no hostfwd needed. The
  # analysis VM's isolated user-mode net + hostfwd to Frida 27042 is configured
  # by M2 at run time; this image does not assume any other adapter.
  net_device = var.net_device

  # Installation media (operator-supplied, pinned by SHA-256)
  iso_url      = var.windows_iso_path
  iso_checksum = "sha256:${var.windows_iso_sha256}"

  # Unattended setup via floppy A:\Autounattend.xml.
  floppy_files = ["${path.root}/../autounattend/Autounattend.xml"]

  # Provisioning media CD (label ARGUS_PROV). Packer's cd_files places these
  # files at the CD root; WinPE finds them by label and scans D:..J: for
  # provision.ps1. The operator artifacts dir supplies binaries + filled
  # versions.lock.json.
  cd_files = [
    "${path.root}/../provisioning/*.ps1",
    "${path.root}/../sysmon/argus-sysmon.xml",
    "${path.root}/../frida/argus-trace.js",
    "${path.root}/../frida/api-list.json",
    "${var.artifacts_dir}/*",
  ]
  cd_label = "ARGUS_PROV"

  # Guest provisioning runs via Autounattend FirstLogonCommands and ends with a
  # clean poweroff; Packer waits for QEMU to exit.
  communicator     = "none"
  boot_wait        = var.boot_wait
  shutdown_timeout = var.shutdown_timeout

  # QEMU extra devices:
  #  - attach the virtio-win ISO as an additional CD-ROM (guest-agent MSI +
  #    virtio drivers); Autounattend DriverPaths probes E:, F:, G: for it.
  #  - boot order "dc": try CD first (falls through to disk after Windows
  #    Setup reboots and the "press any key" prompt times out).
  qemuargs = [
    ["-drive", "file=${var.virtio_win_iso_path},format=raw,media=cdrom,readonly=on"],
    ["-boot", "order=dc"],
  ]
}

build {
  name    = "argus-windows-golden"
  sources = ["source.qemu.windows"]

  # No Packer provisioners: the guest provisions itself from the ARGUS_PROV CD
  # during FirstLogonCommands (see comment at top). This avoids exposing WinRM
  # or SSH during the build and matches the runtime separation in ADR-0001.

  post-processor "manifest" {
    output     = "${var.output_directory}/packer-manifest.json"
    strip_path = true
  }
}
