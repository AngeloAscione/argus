//! Analysis orchestration for ARGUS.
//!
//! This crate will own the analysis workflow, state transitions, worker leases,
//! phase timeouts, cancellation, cleanup, and crash reconciliation. It depends
//! on ports, never on concrete hypervisor or collector implementations.
//! Implementation starts in milestones M1 and M2.
