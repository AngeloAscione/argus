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
}
