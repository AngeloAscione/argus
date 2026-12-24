//! Hypervisor boundary for ARGUS.
//!
//! This crate will own the `Hypervisor` port and the QEMU/KVM backend:
//! qcow2 overlays, QMP control, guest agent communication, per-run network
//! isolation, readiness checks, and idempotent cleanup. Implementation starts in
//! milestone M2.
