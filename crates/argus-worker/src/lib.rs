//! Worker service core for ARGUS.
//!
//! The worker claims queued analyses, extends leases while a handler runs,
//! finalizes handler outcomes, and marks failed analyses. The production
//! QEMU/KVM handler lives in [`sandbox`]; tests also use `argus-testkit`.

pub mod metrics;
mod sandbox;

pub use sandbox::{SandboxJobHandler, SandboxSettings};

use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ReconcileReport, StoreError,
};
use argus_orchestrator::{JobContext, JobHandler, JobOutcome, OrchestratorError};
use std::sync::Arc;
use thiserror::Error;
use time::OffsetDateTime;

/// Errors produced by the worker infrastructure.
#[derive(Debug, Error)]
pub enum WorkerError {
    /// Persistence operation failed.
    #[error("repository error: {0}")]
    Repository(#[from] StoreError),

    /// Orchestrator operation failed.
    #[error("orchestrator error: {0}")]
    Orchestrator(#[from] OrchestratorError),

    /// The handler left the analysis in an unexpected state.
    #[error("analysis {id} ended in unexpected state {status}")]
    UnexpectedState {
        /// Analysis identifier.
        id: AnalysisId,
        /// Status observed after the handler returned.
        status: AnalysisStatus,
    },

    /// An analysis record disappeared while processing.
    #[error("analysis {0} disappeared")]
    MissingAnalysis(AnalysisId),
}

/// Worker configuration values.
#[derive(Debug, Clone)]
pub struct WorkerSettings {
    /// Stable worker identifier written to leases.
    pub worker_id: String,
    /// Lease duration granted to claimed analyses.
    pub lease: time::Duration,
    /// Heartbeat interval used while a handler runs.
    pub heartbeat_interval: std::time::Duration,
    /// Idle poll interval when no job is queued.
    pub poll_interval: std::time::Duration,
}

/// Claims and executes analyses using a pluggable handler.
#[derive(Clone)]
pub struct Worker {
    repository: Arc<dyn AnalysisRepository>,
    handler: Arc<dyn JobHandler>,
    settings: WorkerSettings,
}

impl Worker {
    /// Creates a worker with the given repository, handler, and timing settings.
    pub fn new(
        repository: Arc<dyn AnalysisRepository>,
        handler: Arc<dyn JobHandler>,
        settings: WorkerSettings,
    ) -> Self {
        Self {
            repository,
            handler,
            settings,
        }
    }

    /// Reconciles leases that expired while a worker was unavailable.
    pub async fn reconcile_expired(
        &self,
        now: OffsetDateTime,
    ) -> Result<ReconcileReport, WorkerError> {
        Ok(self.repository.reconcile_expired(now).await?)
    }

    /// Claims and processes at most one queued analysis.
    pub async fn run_once(&self) -> Result<Option<Analysis>, WorkerError> {
        let now = OffsetDateTime::now_utc();
        let Some(claimed) = self
            .repository
            .claim_next(&self.settings.worker_id, now, self.settings.lease)
            .await?
        else {
            return Ok(None);
        };

        if claimed.cancel_requested() {
            return Ok(Some(self.cancel_claimed(&claimed).await?));
        }

        let ctx = JobContext {
            analysis: claimed.clone(),
            repository: self.repository.clone(),
            worker_id: self.settings.worker_id.clone(),
            lease: self.settings.lease,
        };

        match self.execute_with_heartbeat(&ctx).await {
            Ok(JobOutcome::Completed) => Ok(Some(self.finalize_completed(claimed.id).await?)),
            Ok(JobOutcome::Cancelled) => Ok(Some(self.finalize_cancelled(claimed.id).await?)),
            Err(OrchestratorError::LeaseLost(id)) => {
                Err(WorkerError::Orchestrator(OrchestratorError::LeaseLost(id)))
            }
            Err(error) => {
                tracing::warn!(
                    analysis_id = %claimed.id,
                    error = %error,
                    "analysis handler failed"
                );
                Ok(Some(
                    self.mark_failed(claimed.id, &error.to_string()).await?,
                ))
            }
        }
    }

    /// Runs claim attempts until the shutdown signal becomes true.
    pub async fn run_until(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), WorkerError> {
        loop {
            if *shutdown.borrow() {
                break;
            }

            if self.run_once().await?.is_some() {
                continue;
            }

            tokio::select! {
                () = tokio::time::sleep(self.settings.poll_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn execute_with_heartbeat(
        &self,
        ctx: &JobContext,
    ) -> Result<JobOutcome, OrchestratorError> {
        let future = self.handler.execute(ctx);
        tokio::pin!(future);

        let mut interval = tokio::time::interval(self.settings.heartbeat_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;

        loop {
            tokio::select! {
                result = &mut future => return result,
                _ = interval.tick() => {
                    let alive = ctx.heartbeat(OffsetDateTime::now_utc()).await?;
                    if !alive {
                        return Err(OrchestratorError::LeaseLost(ctx.analysis.id));
                    }
                }
            }
        }
    }

    async fn cancel_claimed(&self, analysis: &Analysis) -> Result<Analysis, WorkerError> {
        let now = OffsetDateTime::now_utc();
        if !self
            .repository
            .transition_status(
                analysis.id,
                AnalysisStatus::Provisioning,
                AnalysisStatus::Cancelling,
                now,
                None,
                None,
            )
            .await?
        {
            return Err(WorkerError::UnexpectedState {
                id: analysis.id,
                status: analysis.status,
            });
        }
        self.repository
            .transition_status(
                analysis.id,
                AnalysisStatus::Cancelling,
                AnalysisStatus::Cancelled,
                now,
                None,
                None,
            )
            .await?;
        self.load(analysis.id).await
    }

    async fn finalize_completed(&self, id: AnalysisId) -> Result<Analysis, WorkerError> {
        let current = self.load(id).await?;
        match current.status {
            AnalysisStatus::Completed => Ok(current),
            AnalysisStatus::Reporting => {
                self.repository
                    .transition_status(
                        id,
                        AnalysisStatus::Reporting,
                        AnalysisStatus::Completed,
                        OffsetDateTime::now_utc(),
                        None,
                        None,
                    )
                    .await?;
                self.load(id).await
            }
            status => Err(WorkerError::UnexpectedState { id, status }),
        }
    }

    async fn finalize_cancelled(&self, id: AnalysisId) -> Result<Analysis, WorkerError> {
        let current = self.load(id).await?;
        match current.status {
            AnalysisStatus::Cancelled => Ok(current),
            AnalysisStatus::Cancelling => {
                self.repository
                    .transition_status(
                        id,
                        AnalysisStatus::Cancelling,
                        AnalysisStatus::Cancelled,
                        OffsetDateTime::now_utc(),
                        None,
                        None,
                    )
                    .await?;
                self.load(id).await
            }
            status => Err(WorkerError::UnexpectedState { id, status }),
        }
    }

    async fn mark_failed(&self, id: AnalysisId, message: &str) -> Result<Analysis, WorkerError> {
        let current = self.load(id).await?;
        if current.is_terminal() {
            return Ok(current);
        }
        if !current.status.can_transition_to(AnalysisStatus::Failed) {
            return Err(WorkerError::UnexpectedState {
                id,
                status: current.status,
            });
        }
        self.repository
            .transition_status(
                id,
                current.status,
                AnalysisStatus::Failed,
                OffsetDateTime::now_utc(),
                Some("handler_failed"),
                Some(message),
            )
            .await?;
        self.load(id).await
    }

    async fn load(&self, id: AnalysisId) -> Result<Analysis, WorkerError> {
        self.repository
            .get_analysis(id)
            .await?
            .ok_or(WorkerError::MissingAnalysis(id))
    }
}
