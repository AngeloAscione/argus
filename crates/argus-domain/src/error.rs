use crate::AnalysisStatus;
use thiserror::Error;

/// Errors produced by pure domain operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    /// A string was not a valid SHA-256 digest.
    #[error("invalid SHA-256 digest: expected exactly 64 hexadecimal characters")]
    InvalidSha256,

    /// A string was not a valid analysis identifier.
    #[error("invalid analysis id: {0}")]
    InvalidAnalysisId(String),

    /// A state transition is not allowed by the analysis state machine.
    #[error("invalid analysis transition from {from} to {to}")]
    InvalidTransition {
        /// Current state.
        from: AnalysisStatus,
        /// Requested next state.
        to: AnalysisStatus,
    },

    /// A string was not a valid analysis status.
    #[error("invalid analysis status: {0}")]
    InvalidStatus(String),
}

/// Errors produced by persistence adapters.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// A requested record does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// A conflicting record already exists.
    #[error("conflict: {0}")]
    Conflict(String),
    /// Data or state violated a storage constraint.
    #[error("invalid data: {0}")]
    InvalidData(String),
    /// The backing store failed.
    #[error("backend error: {0}")]
    Backend(String),
}
