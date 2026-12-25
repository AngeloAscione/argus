use crate::{
    Analysis, AnalysisId, AnalysisStatus, ArtifactRecord, ReconcileReport, SampleRecord,
    SampleSha256, StoreError,
};
use async_trait::async_trait;
use std::path::Path;
use time::OffsetDateTime;

/// Result of content-addressed blob ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob {
    /// SHA-256 digest of the stored bytes.
    pub sha256: SampleSha256,
    /// Stored size in bytes.
    pub size_bytes: u64,
}

/// Repository port for analyses, samples, and artifacts.
#[async_trait]
pub trait AnalysisRepository: Send + Sync {
    /// Verifies that the backing store is reachable.
    async fn ping(&self) -> Result<(), StoreError>;

    /// Inserts a sample if absent and creates a new analysis.
    async fn create_analysis(
        &self,
        sample: &SampleRecord,
        analysis: &Analysis,
    ) -> Result<(), StoreError>;

    /// Fetches sample metadata by digest.
    async fn get_sample(&self, sha256: &SampleSha256) -> Result<Option<SampleRecord>, StoreError>;

    /// Fetches an analysis by id.
    async fn get_analysis(&self, id: AnalysisId) -> Result<Option<Analysis>, StoreError>;

    /// Lists analyses in descending id order with optional status filter and cursor.
    async fn list_analyses(
        &self,
        limit: u32,
        cursor: Option<AnalysisId>,
        status: Option<AnalysisStatus>,
    ) -> Result<Vec<Analysis>, StoreError>;

    /// Atomically claims the next queued analysis for a worker.
    async fn claim_next(
        &self,
        worker_id: &str,
        now: OffsetDateTime,
        lease: time::Duration,
    ) -> Result<Option<Analysis>, StoreError>;

    /// Extends the lease of an analysis owned by a worker.
    async fn heartbeat(
        &self,
        id: AnalysisId,
        worker_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    /// Atomically transitions an analysis when its current status matches `expected`.
    async fn transition_status(
        &self,
        id: AnalysisId,
        expected: AnalysisStatus,
        next: AnalysisStatus,
        now: OffsetDateTime,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<bool, StoreError>;

    /// Records the guest image identifier observed during readiness checks.
    async fn set_image_id(&self, id: AnalysisId, image_id: &str) -> Result<bool, StoreError>;

    /// Requests cancellation of a non-terminal analysis.
    async fn request_cancel(&self, id: AnalysisId, now: OffsetDateTime)
    -> Result<bool, StoreError>;

    /// Requeues or fails analyses whose worker lease has expired.
    async fn reconcile_expired(&self, now: OffsetDateTime) -> Result<ReconcileReport, StoreError>;

    /// Persists an artifact metadata record.
    async fn insert_artifact(&self, artifact: &ArtifactRecord) -> Result<(), StoreError>;

    /// Lists artifacts for an analysis.
    async fn list_artifacts(
        &self,
        analysis_id: AnalysisId,
    ) -> Result<Vec<ArtifactRecord>, StoreError>;
}

/// Content-addressed blob store port.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Computes SHA-256, stores a file atomically, and returns its identity.
    async fn put_file(&self, source: &Path) -> Result<StoredBlob, StoreError>;

    /// Reads the bytes of a stored blob.
    async fn read_bytes(&self, sha256: &SampleSha256) -> Result<Vec<u8>, StoreError>;

    /// Returns true if a blob exists.
    async fn exists(&self, sha256: &SampleSha256) -> Result<bool, StoreError>;

    /// Verifies that the backing store is reachable.
    async fn ping(&self) -> Result<(), StoreError>;
}
