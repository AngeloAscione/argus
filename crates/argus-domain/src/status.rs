use crate::DomainError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Lifecycle state of an analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    /// Accepted and waiting for a worker.
    Queued,
    /// Creating the per-run workspace and VM definition.
    Provisioning,
    /// Waiting for the guest to become ready.
    Booting,
    /// Transferring and verifying the sample inside the guest.
    Transferring,
    /// Executing the sample and collecting live telemetry.
    Running,
    /// Stopping capture and exporting guest artifacts.
    Collecting,
    /// Correlating events, extracting IOCs, and applying rules.
    Analyzing,
    /// Building and persisting report artifacts.
    Reporting,
    /// Analysis finished successfully.
    Completed,
    /// Analysis failed with a recorded error.
    Failed,
    /// Cancellation requested and cleanup in progress.
    Cancelling,
    /// Analysis cancelled and cleaned up.
    Cancelled,
}

impl AnalysisStatus {
    /// Returns true if no further transition is possible.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Returns true if the transition is permitted by the state machine.
    pub const fn can_transition_to(self, next: Self) -> bool {
        use AnalysisStatus::{
            Analyzing, Booting, Cancelled, Cancelling, Collecting, Completed, Failed, Provisioning,
            Queued, Reporting, Running, Transferring,
        };

        matches!(
            (self, next),
            (Queued, Provisioning | Cancelling)
                | (Provisioning, Booting | Failed | Cancelling)
                | (Booting, Transferring | Failed | Cancelling)
                | (Transferring, Running | Failed | Cancelling)
                | (Running, Collecting | Failed | Cancelling)
                | (Collecting, Analyzing | Failed | Cancelling)
                | (Analyzing, Reporting | Failed | Cancelling)
                | (Reporting, Completed | Failed | Cancelling)
                | (Cancelling, Cancelled | Failed)
        )
    }

    /// Validates and returns the next state.
    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(DomainError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

impl fmt::Display for AnalysisStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Queued => "queued",
            Self::Provisioning => "provisioning",
            Self::Booting => "booting",
            Self::Transferring => "transferring",
            Self::Running => "running",
            Self::Collecting => "collecting",
            Self::Analyzing => "analyzing",
            Self::Reporting => "reporting",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
        };
        f.write_str(text)
    }
}
