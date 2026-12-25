# Inputs for the ARGUS Golden Image build.
#
# No ISO, binary, or credential is committed to the repository. Pass these
# variables via -var-file (see packer/example.pkrvars.hcl) or -var on the
# command line; scripts/build.sh sets them from the operator staging dir.

variable "windows_iso_path" {
  type        = string
  description = "Absolute path (or file:// URL) to the operator-supplied Windows 10/11 x64 ISO."
}

variable "windows_iso_sha256" {
  type        = string
  description = "Lowercase SHA-256 of the Windows ISO; must match versions.lock.json windows.iso_sha256."
}

variable "virtio_win_iso_path" {
  type        = string
  description = "Absolute path to the operator-supplied virtio-win ISO (guest-agent + virtio drivers)."
}

variable "virtio_win_iso_sha256" {
  type        = string
  description = "Lowercase SHA-256 of the virtio-win ISO; must match versions.lock.json virtio_win.iso_sha256."
}

variable "artifacts_dir" {
  type        = string
  default     = "../artifacts"
  description = "Directory containing operator artifacts (Sysmon64.exe, frida-server.exe, argus-launcher.exe, filled versions.lock.json). Relative paths are resolved from the packer working directory; build.sh passes an absolute path."
}

variable "output_directory" {
  type        = string
  default     = "../output"
  description = "Packer QEMU output_directory. Must not exist or be empty; build.sh passes an absolute path."
}

variable "vm_name" {
  type        = string
  default     = "argus-windows-golden.qcow2"
  description = "Output qcow2 file name inside output_directory; versioned by its SHA-256 in image-manifest.json."
}

variable "qemu_binary" {
  type        = string
  default     = "qemu-system-x86_64"
  description = "QEMU binary to invoke (pinned host QEMU version is recorded in versions.lock.json and the manifest)."
}

variable "qemu_accelerator" {
  type        = string
  default     = "kvm"
  description = "QEMU accelerator. Must stay kvm for ARGUS builds."
}

variable "machine_type" {
  type        = string
  default     = "q35"
  description = "QEMU machine type; must match the hypervisor backend (M2) device model."
}

variable "cpu_type" {
  type        = string
  default     = "host"
  description = "QEMU CPU model."
}

variable "vm_cpus" {
  type        = number
  default     = 4
  description = "vCPU count for the build VM."
}

variable "vm_memory_mb" {
  type        = number
  default     = 4096
  description = "RAM (MiB) for the build VM."
}

variable "disk_interface" {
  type        = string
  default     = "virtio"
  description = "Primary disk bus. virtio-blk is the contract with M2 (virtio drivers are installed by setup)."
}

variable "disk_size" {
  type        = string
  default     = "61440M"
  description = "Build VM disk size; the golden image uses qcow2 sparse allocation."
}

variable "net_device" {
  type        = string
  default     = "virtio-net"
  description = "NIC model. Build-time network is QEMU user-mode; analysis runs use isolated user-mode + hostfwd per M2."
}

variable "headless" {
  type        = bool
  default     = true
  description = "Run QEMU headless (set false only for local debugging with a display)."
}

variable "boot_wait" {
  type        = string
  default     = "10s"
  description = "Time Packer waits after starting QEMU before waiting for VM poweroff."
}

variable "shutdown_timeout" {
  type        = string
  default     = "3h"
  description = "Maximum time to wait for the guest to finish unattended setup + provisioning and power off."
}
