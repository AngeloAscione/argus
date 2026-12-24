//! Worker service for ARGUS.
//!
//! The worker claims persisted analyses, runs the orchestrator workflow, emits
//! heartbeats, and performs startup reconciliation of orphaned resources.
//! Implementation starts in milestone M1.
