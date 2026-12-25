//! Hypervisor adapters for ARGUS.
//!
//! The direct QEMU/KVM backend is implemented here behind the `Hypervisor`
//! port declared in `argus-domain`: qcow2 overlays, QMP control, QGA guest I/O,
//! restricted user-mode networking, readiness checks, and cleanup.

pub mod guest;
mod qemu;
mod qga;
mod qmp;
mod simulator;

pub use guest::{GuestAdapter, GuestExecResult, GuestSession};
pub use qemu::QemuHypervisor;
