use crate::{AnalysisId, AnalysisStatus, DomainError, SampleSha256};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Metadata for a stored sample, content-addressed by SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleRecord {
    /// SHA-256 digest of the sample.
    pub sha256: SampleSha256,
    /// Sample size in bytes.
    pub size_bytes: u64,
    /// Original client filename, sanitized for display only.
    pub original_filename: String,
    /// Declared content type, if any.
    pub content_type: Option<String>,
    /// Creation timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Persistent state of an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// Unique analysis identifier.
    pub id: AnalysisId,
    /// SHA-256 of the submitted sample.
    pub sample_sha256: SampleSha256,
    /// Current lifecycle status.
    pub status: AnalysisStatus,
    /// Guest profile name.
    pub profile: String,
    /// Guest image identifier, when assigned.
    pub image_id: Option<String>,
    /// Network isolation mode used for the run.
    pub network_mode: String,
    /// Number of execution attempts.
    pub attempts: u32,
    /// Worker currently owning the analysis lease.
    pub worker_id: Option<String>,
    /// Lease expiration timestamp.
    #[serde(with = "rfc3339::option")]
    pub lease_expires_at: Option<OffsetDateTime>,
    /// Timestamp of the first cancellation request.
    #[serde(with = "rfc3339::option")]
    pub cancel_requested_at: Option<OffsetDateTime>,
    /// Creation timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
    /// Start timestamp in UTC.
    #[serde(with = "rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// Completion timestamp in UTC.
    #[serde(with = "rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// Machine-readable failure code.
    pub error_code: Option<String>,
    /// Human-readable failure message.
    pub error_message: Option<String>,
}

impl Analysis {
    /// Returns true if a cancellation has been requested.
    pub fn cancel_requested(&self) -> bool {
        self.cancel_requested_at.is_some()
    }

    /// Returns true if the analysis is in a terminal state.
    pub fn is_terminal(&self) -> bool {
        self.status.is_terminal()
    }

    /// Validates and applies a lifecycle transition in memory.
    pub fn transition_to(
        &mut self,
        next: AnalysisStatus,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        let next = self.status.transition_to(next)?;
        self.status = next;

        match next {
            AnalysisStatus::Provisioning if self.started_at.is_none() => {
                self.started_at = Some(now);
            }
            AnalysisStatus::Completed | AnalysisStatus::Failed | AnalysisStatus::Cancelled => {
                self.finished_at = Some(now);
                self.lease_expires_at = None;
            }
            _ => {}
        }

        Ok(())
    }
}

/// Metadata for an immutable artifact produced by an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Owning analysis.
    pub analysis_id: AnalysisId,
    /// Artifact kind, for example `events` or `pcap`.
    pub kind: String,
    /// SHA-256 of the artifact bytes.
    pub sha256: SampleSha256,
    /// Artifact size in bytes.
    pub size_bytes: u64,
    /// Artifact content type, if known.
    pub content_type: Option<String>,
    /// True if the collector truncated the artifact.
    pub truncated: bool,
    /// Creation timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Summary of a lease reconciliation pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Analyses returned to the queue before sample execution.
    pub requeued: u64,
    /// Analyses failed because they may already have executed the sample.
    pub failed: u64,
}
