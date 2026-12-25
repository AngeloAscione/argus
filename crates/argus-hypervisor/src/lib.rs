//! Hypervisor adapters for ARGUS.
//!
//! The direct QEMU/KVM backend is implemented here behind the `Hypervisor`
//! port declared in `argus-domain`: qcow2 overlays, QMP control, QGA guest I/O,
//! restricted user-mode networking, readiness checks, and cleanup.

mod qemu;
mod qga;
mod qmp;

pub use qemu::QemuHypervisor;
