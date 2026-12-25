//! Orchestration contracts for ARGUS.
//!
//! A `JobHandler` owns the analysis-specific phases (sandbox lifecycle,
//! collection, analysis, reporting). The worker owns claiming, leases,
//! heartbeats, reconciliation, and terminal error handling.

use argus_domain::{Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, StoreError};
use async_trait::async_trait;
use std::sync::Arc;
use thiserror::Error;
use time::OffsetDateTime;

/// Outcome returned by a handler after it reached a terminal hand-off state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutcome {
    /// The handler finished its phases and left the analysis in `reporting`.
    Completed,
    /// The handler left the analysis in `cancelling` after cancellation.
    Cancelled,
}

/// Errors produced while scheduling or executing a job.
#[derive(Debug, Error)]
pub enum OrchestratorError {
    /// Persistence operation failed.
    #[error("repository error: {0}")]
    Repository(#[from] StoreError),

    /// The handler attempted an invalid state transition.
    #[error("invalid transition from {from} to {to}")]
    InvalidTransition {
        /// Current status.
        from: AnalysisStatus,
        /// Requested status.
        to: AnalysisStatus,
    },

    /// The analysis lease could not be extended or was lost.
    #[error("lease lost for analysis {0}")]
    LeaseLost(AnalysisId),

    /// Handler-specific failure.
    #[error("handler error: {0}")]
    Handler(String),
}

/// Context passed to a job handler for one claimed analysis.
#[derive(Clone)]
pub struct JobContext {
    /// Analysis snapshot at claim time; status is `provisioning`.
    pub analysis: Analysis,
    /// Repository used to persist phase transitions.
    pub repository: Arc<dyn AnalysisRepository>,
    /// Worker owning the lease.
    pub worker_id: String,
    /// Lease duration granted to this worker.
    pub lease: time::Duration,
}

impl JobContext {
    /// Persists a validated phase transition.
    pub async fn transition(
        &self,
        from: AnalysisStatus,
        next: AnalysisStatus,
        now: OffsetDateTime,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<(), OrchestratorError> {
        if !from.can_transition_to(next) {
            return Err(OrchestratorError::InvalidTransition { from, to: next });
        }
        let updated = self
            .repository
            .transition_status(self.analysis.id, from, next, now, error_code, error_message)
            .await?;
        if !updated {
            return Err(OrchestratorError::InvalidTransition { from, to: next });
        }
        Ok(())
    }

    /// Persists a phase transition that carries no error metadata.
    pub async fn transition_phase(
        &self,
        from: AnalysisStatus,
        next: AnalysisStatus,
        now: OffsetDateTime,
    ) -> Result<(), OrchestratorError> {
        self.transition(from, next, now, None, None).await
    }

    /// Extends the worker lease for this analysis.
    pub async fn heartbeat(&self, now: OffsetDateTime) -> Result<bool, OrchestratorError> {
        let expires_at = now
            .checked_add(self.lease)
            .ok_or_else(|| OrchestratorError::Handler("lease expiration overflow".into()))?;
        Ok(self
            .repository
            .heartbeat(self.analysis.id, &self.worker_id, expires_at)
            .await?)
    }
}

/// Analysis-specific phase handler.
///
/// Contract:
/// - start from `provisioning`;
/// - on success leave the analysis in `reporting` and return `Completed`;
/// - on cancellation leave it in `cancelling` and return `Cancelled`;
/// - on error return `Err`; the worker marks the current state as `failed`.
#[async_trait]
pub trait JobHandler: Send + Sync {
    /// Executes the handler for one claimed analysis.
    async fn execute(&self, ctx: &JobContext) -> Result<JobOutcome, OrchestratorError>;
}

#[cfg(test)]
mod tests {
    use argus_domain::AnalysisStatus;

    #[test]
    fn invalid_transition_is_detected() {
        assert!(!AnalysisStatus::Provisioning.can_transition_to(AnalysisStatus::Completed));
        assert!(AnalysisStatus::Provisioning.can_transition_to(AnalysisStatus::Booting));
    }
}
