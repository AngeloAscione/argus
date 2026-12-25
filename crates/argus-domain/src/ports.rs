use crate::{
    Analysis, AnalysisId, AnalysisStatus, ApiKeyRecord, ArtifactRecord, AuditLogRecord,
    ImageRecord, ReconcileReport, RetentionDbReport, SampleRecord, SampleSha256, StoreError,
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

    /// Returns the number of queued analyses.
    async fn queue_depth(&self) -> Result<u64, StoreError>;

    /// Inserts an API key metadata record.
    async fn insert_api_key(&self, key: &ApiKeyRecord) -> Result<(), StoreError>;

    /// Looks up an API key by its SHA-256 hash.
    async fn get_api_key_by_hash(&self, hash: &str) -> Result<Option<ApiKeyRecord>, StoreError>;

    /// Lists API key metadata records.
    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>, StoreError>;

    /// Revokes an API key by identifier.
    async fn revoke_api_key(&self, id: &str, now: OffsetDateTime) -> Result<bool, StoreError>;

    /// Inserts or updates a registered image.
    async fn insert_image(&self, image: &ImageRecord) -> Result<(), StoreError>;

    /// Lists registered images.
    async fn list_images(&self) -> Result<Vec<ImageRecord>, StoreError>;

    /// Inserts an audit log entry.
    async fn insert_audit_log(&self, entry: &AuditLogRecord) -> Result<(), StoreError>;

    /// Prunes expired terminal analyses/artifacts and returns blob candidates.
    async fn retention_cleanup(
        &self,
        artifact_cutoff: OffsetDateTime,
        analysis_cutoff: OffsetDateTime,
        protected_kinds: &[String],
        limit: u32,
        dry_run: bool,
    ) -> Result<RetentionDbReport, StoreError>;

    /// Returns true if a blob hash is still referenced by a sample or artifact row.
    async fn is_blob_referenced(&self, sha256: &SampleSha256) -> Result<bool, StoreError>;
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

    /// Deletes a blob if present; returns true when a file was removed.
    async fn delete(&self, sha256: &SampleSha256) -> Result<bool, StoreError>;

    /// Returns the blob size in bytes when present.
    async fn size(&self, sha256: &SampleSha256) -> Result<Option<u64>, StoreError>;

    /// Verifies that the backing store is reachable.
    async fn ping(&self) -> Result<(), StoreError>;
}
