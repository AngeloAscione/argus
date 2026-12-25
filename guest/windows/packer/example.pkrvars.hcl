# Example operator variable file for packer/windows.pkr.hcl.
# Copy to a local *.auto.pkrvars.hcl (git-ignored) or a path outside the repo
# and replace every value with the operator-supplied absolute paths and the
# exact SHA-256 values recorded in the filled versions.lock.json.
# Do NOT commit real paths that reveal host layout or operator ISO hashes.

windows_iso_path         = "/srv/argus/inputs/iso/windows-10-22h2-x64.iso"
windows_iso_sha256       = "0000000000000000000000000000000000000000000000000000000000000000"
virtio_win_iso_path      = "/srv/argus/inputs/iso/virtio-win-0.1.262.iso"
virtio_win_iso_sha256    = "0000000000000000000000000000000000000000000000000000000000000000"
artifacts_dir            = "/srv/argus/inputs/artifacts"
output_directory         = "/srv/argus/golden/output"
vm_name                  = "argus-windows-golden.qcow2"

# Optional overrides (defaults shown):
# qemu_binary   = "qemu-system-x86_64"
# qemu_accelerator = "kvm"
# machine_type  = "q35"
# cpu_type      = "host"
# vm_cpus       = 4
# vm_memory_mb  = 4096
# disk_interface = "virtio"
# disk_size     = "61440M"
# net_device    = "virtio-net"
# headless      = true
# boot_wait     = "10s"
# shutdown_timeout = "3h"
