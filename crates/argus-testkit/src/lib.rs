//! Test doubles and deterministic helpers for ARGUS.
//!
//! Never place real malware or production secrets here.

use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ApiKeyRecord, ArtifactRecord,
    AuditLogRecord, BlobStore, CollectedArtifact, ExecutionReceipt, GuestIdentity, Hypervisor,
    HypervisorError, ImageRecord, ReconcileReport, RetentionDbReport, SampleLaunch, SampleRecord,
    SampleSha256, StoreError, StoredBlob, VmHandle,
};
use argus_orchestrator::{JobContext, JobHandler, JobOutcome, OrchestratorError};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use time::OffsetDateTime;

#[derive(Debug, Default, Clone)]
struct RepositoryState {
    samples: HashMap<SampleSha256, SampleRecord>,
    analyses: HashMap<AnalysisId, Analysis>,
    artifacts: Vec<ArtifactRecord>,
    api_keys: HashMap<String, ApiKeyRecord>,
    images: Vec<ImageRecord>,
    audit_logs: Vec<AuditLogRecord>,
}

/// In-memory implementation of [`AnalysisRepository`] for tests.
#[derive(Debug, Clone, Default)]
pub struct MemoryRepository {
    state: Arc<Mutex<RepositoryState>>,
}

impl MemoryRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, RepositoryState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns a snapshot of audit log entries for test assertions.
    pub fn audit_logs(&self) -> Vec<AuditLogRecord> {
        self.lock().audit_logs.clone()
    }
}

#[async_trait]
impl AnalysisRepository for MemoryRepository {
    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }

    async fn create_analysis(
        &self,
        sample: &SampleRecord,
        analysis: &Analysis,
    ) -> Result<(), StoreError> {
        let mut state = self.lock();
        state
            .samples
            .entry(sample.sha256.clone())
            .or_insert_with(|| sample.clone());
        if state.analyses.contains_key(&analysis.id) {
            return Err(StoreError::Conflict(format!(
                "analysis {} already exists",
                analysis.id
            )));
        }
        state.analyses.insert(analysis.id, analysis.clone());
        Ok(())
    }

    async fn get_sample(&self, sha256: &SampleSha256) -> Result<Option<SampleRecord>, StoreError> {
        Ok(self.lock().samples.get(sha256).cloned())
    }

    async fn get_analysis(&self, id: AnalysisId) -> Result<Option<Analysis>, StoreError> {
        Ok(self.lock().analyses.get(&id).cloned())
    }

    async fn list_analyses(
        &self,
        limit: u32,
        cursor: Option<AnalysisId>,
        status: Option<AnalysisStatus>,
    ) -> Result<Vec<Analysis>, StoreError> {
        let state = self.lock();
        let mut analyses: Vec<Analysis> = state
            .analyses
            .values()
            .filter(|analysis| status.is_none_or(|wanted| analysis.status == wanted))
            .filter(|analysis| cursor.is_none_or(|after| analysis.id < after))
            .cloned()
            .collect();
        analyses.sort_by_key(|analysis| std::cmp::Reverse(analysis.id));
        analyses.truncate(limit as usize);
        Ok(analyses)
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        now: OffsetDateTime,
        lease: time::Duration,
    ) -> Result<Option<Analysis>, StoreError> {
        let mut state = self.lock();
        let next_id = state
            .analyses
            .values()
            .filter(|analysis| analysis.status == AnalysisStatus::Queued)
            .min_by(|left, right| {
                left.created_at
                    .cmp(&right.created_at)
                    .then_with(|| left.id.cmp(&right.id))
            })
            .map(|analysis| analysis.id);

        let Some(id) = next_id else {
            return Ok(None);
        };
        let expires_at = now
            .checked_add(lease)
            .ok_or_else(|| StoreError::InvalidData("lease expiration overflow".into()))?;
        let analysis = state
            .analyses
            .get_mut(&id)
            .ok_or_else(|| StoreError::NotFound(format!("analysis {id}")))?;
        analysis.status = AnalysisStatus::Provisioning;
        analysis.worker_id = Some(worker_id.to_string());
        analysis.lease_expires_at = Some(expires_at);
        analysis.attempts = analysis.attempts.saturating_add(1);
        if analysis.started_at.is_none() {
            analysis.started_at = Some(now);
        }
        Ok(Some(analysis.clone()))
    }

    async fn heartbeat(
        &self,
        id: AnalysisId,
        worker_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(analysis) = state.analyses.get_mut(&id) else {
            return Ok(false);
        };
        if analysis.worker_id.as_deref() != Some(worker_id) || analysis.is_terminal() {
            return Ok(false);
        }
        analysis.lease_expires_at = Some(expires_at);
        Ok(true)
    }

    async fn transition_status(
        &self,
        id: AnalysisId,
        expected: AnalysisStatus,
        next: AnalysisStatus,
        now: OffsetDateTime,
        error_code: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(analysis) = state.analyses.get_mut(&id) else {
            return Ok(false);
        };
        if analysis.status != expected || analysis.transition_to(next, now).is_err() {
            return Ok(false);
        }
        if let Some(code) = error_code {
            analysis.error_code = Some(code.to_string());
        }
        if let Some(message) = error_message {
            analysis.error_message = Some(message.to_string());
        }
        Ok(true)
    }

    async fn set_image_id(&self, id: AnalysisId, image_id: &str) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(analysis) = state.analyses.get_mut(&id) else {
            return Ok(false);
        };
        analysis.image_id = Some(image_id.to_string());
        Ok(true)
    }

    async fn request_cancel(
        &self,
        id: AnalysisId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(analysis) = state.analyses.get_mut(&id) else {
            return Ok(false);
        };
        if analysis.is_terminal() {
            return Ok(false);
        }
        if analysis.cancel_requested_at.is_none() {
            analysis.cancel_requested_at = Some(now);
        }
        Ok(true)
    }

    async fn reconcile_expired(&self, now: OffsetDateTime) -> Result<ReconcileReport, StoreError> {
        let mut state = self.lock();
        let mut report = ReconcileReport::default();

        for analysis in state.analyses.values_mut() {
            let Some(expires_at) = analysis.lease_expires_at else {
                continue;
            };
            if expires_at >= now {
                continue;
            }
            match analysis.status {
                AnalysisStatus::Provisioning
                | AnalysisStatus::Booting
                | AnalysisStatus::Transferring => {
                    analysis.status = AnalysisStatus::Queued;
                    analysis.worker_id = None;
                    analysis.lease_expires_at = None;
                    report.requeued += 1;
                }
                AnalysisStatus::Running
                | AnalysisStatus::Collecting
                | AnalysisStatus::Analyzing
                | AnalysisStatus::Reporting
                | AnalysisStatus::Cancelling => {
                    analysis.status = AnalysisStatus::Failed;
                    analysis.worker_id = None;
                    analysis.lease_expires_at = None;
                    analysis.finished_at = Some(now);
                    analysis.error_code = Some("worker_lost".into());
                    analysis.error_message = Some("worker lease expired".into());
                    report.failed += 1;
                }
                AnalysisStatus::Queued
                | AnalysisStatus::Completed
                | AnalysisStatus::Failed
                | AnalysisStatus::Cancelled => {}
            }
        }

        Ok(report)
    }

    async fn insert_artifact(&self, artifact: &ArtifactRecord) -> Result<(), StoreError> {
        let mut state = self.lock();
        let exists = state
            .artifacts
            .iter()
            .any(|item| item.analysis_id == artifact.analysis_id && item.kind == artifact.kind);
        if !exists {
            state.artifacts.push(artifact.clone());
        }
        Ok(())
    }

    async fn list_artifacts(
        &self,
        analysis_id: AnalysisId,
    ) -> Result<Vec<ArtifactRecord>, StoreError> {
        let state = self.lock();
        let mut artifacts: Vec<ArtifactRecord> = state
            .artifacts
            .iter()
            .filter(|artifact| artifact.analysis_id == analysis_id)
            .cloned()
            .collect();
        artifacts.sort_by(|left, right| left.kind.cmp(&right.kind));
        Ok(artifacts)
    }

    async fn queue_depth(&self) -> Result<u64, StoreError> {
        let state = self.lock();
        Ok(state
            .analyses
            .values()
            .filter(|analysis| analysis.status == AnalysisStatus::Queued)
            .count() as u64)
    }

    async fn insert_api_key(&self, key: &ApiKeyRecord) -> Result<(), StoreError> {
        let mut state = self.lock();
        if state.api_keys.contains_key(&key.id)
            || state
                .api_keys
                .values()
                .any(|existing| existing.key_hash == key.key_hash)
        {
            return Err(StoreError::Conflict(format!("api key {} exists", key.id)));
        }
        state.api_keys.insert(key.id.clone(), key.clone());
        Ok(())
    }

    async fn get_api_key_by_hash(&self, hash: &str) -> Result<Option<ApiKeyRecord>, StoreError> {
        Ok(self
            .lock()
            .api_keys
            .values()
            .find(|key| key.key_hash == hash)
            .cloned())
    }

    async fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>, StoreError> {
        let mut keys: Vec<_> = self.lock().api_keys.values().cloned().collect();
        keys.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(keys)
    }

    async fn revoke_api_key(&self, id: &str, now: OffsetDateTime) -> Result<bool, StoreError> {
        let mut state = self.lock();
        let Some(key) = state.api_keys.get_mut(id) else {
            return Ok(false);
        };
        if key.revoked_at.is_some() {
            return Ok(false);
        }
        key.revoked_at = Some(now);
        Ok(true)
    }

    async fn insert_image(&self, image: &ImageRecord) -> Result<(), StoreError> {
        let mut state = self.lock();
        if let Some(existing) = state
            .images
            .iter_mut()
            .find(|item| item.profile == image.profile && item.image_id == image.image_id)
        {
            *existing = image.clone();
        } else {
            state.images.push(image.clone());
        }
        Ok(())
    }

    async fn list_images(&self) -> Result<Vec<ImageRecord>, StoreError> {
        let mut images = self.lock().images.clone();
        images.sort_by(|left, right| {
            left.profile
                .cmp(&right.profile)
                .then_with(|| left.image_id.cmp(&right.image_id))
        });
        Ok(images)
    }

    async fn insert_audit_log(&self, entry: &AuditLogRecord) -> Result<(), StoreError> {
        self.lock().audit_logs.push(entry.clone());
        Ok(())
    }

    async fn retention_cleanup(
        &self,
        artifact_cutoff: OffsetDateTime,
        analysis_cutoff: OffsetDateTime,
        protected_kinds: &[String],
        limit: u32,
        dry_run: bool,
    ) -> Result<RetentionDbReport, StoreError> {
        let snapshot = if dry_run {
            Some(self.lock().clone())
        } else {
            None
        };
        let mut working = snapshot.unwrap_or_default();
        let mut guard = if dry_run { None } else { Some(self.lock()) };
        let target = match guard.as_deref_mut() {
            Some(state) => state,
            None => &mut working,
        };
        retention_cleanup_state(
            target,
            artifact_cutoff,
            analysis_cutoff,
            protected_kinds,
            limit,
        )
    }

    async fn is_blob_referenced(&self, sha256: &SampleSha256) -> Result<bool, StoreError> {
        let state = self.lock();
        let sample_ref = state.samples.contains_key(sha256);
        let artifact_ref = state
            .artifacts
            .iter()
            .any(|artifact| &artifact.sha256 == sha256);
        Ok(sample_ref || artifact_ref)
    }
}

fn retention_cleanup_state(
    state: &mut RepositoryState,
    artifact_cutoff: OffsetDateTime,
    analysis_cutoff: OffsetDateTime,
    protected_kinds: &[String],
    limit: u32,
) -> Result<RetentionDbReport, StoreError> {
    let mut report = RetentionDbReport::default();
    let mut candidates = BTreeSet::new();
    let limit = limit.clamp(1, 500) as usize;
    let terminal = |status: AnalysisStatus| {
        matches!(
            status,
            AnalysisStatus::Completed | AnalysisStatus::Failed | AnalysisStatus::Cancelled
        )
    };

    let mut removed_artifacts = 0;
    let mut retained = Vec::new();
    let existing_artifacts = std::mem::take(&mut state.artifacts);
    for artifact in existing_artifacts {
        let terminal_analysis = state
            .analyses
            .get(&artifact.analysis_id)
            .is_some_and(|analysis| terminal(analysis.status));
        if removed_artifacts < limit
            && terminal_analysis
            && artifact.created_at < artifact_cutoff
            && !protected_kinds.contains(&artifact.kind)
        {
            candidates.insert(artifact.sha256.clone());
            removed_artifacts += 1;
        } else {
            retained.push(artifact);
        }
    }
    state.artifacts = retained;
    report.artifacts_deleted = removed_artifacts as u64;

    let mut expired_ids: Vec<AnalysisId> = state
        .analyses
        .values()
        .filter(|analysis| {
            terminal(analysis.status)
                && analysis.finished_at.unwrap_or(analysis.created_at) < analysis_cutoff
        })
        .map(|analysis| analysis.id)
        .collect();
    expired_ids.sort_by_key(|id| std::cmp::Reverse(*id));
    expired_ids.truncate(limit);
    for id in expired_ids {
        if let Some(analysis) = state.analyses.remove(&id) {
            candidates.insert(analysis.sample_sha256.clone());
            for artifact in &state.artifacts {
                if artifact.analysis_id == id {
                    candidates.insert(artifact.sha256.clone());
                }
            }
            state
                .artifacts
                .retain(|artifact| artifact.analysis_id != id);
            report.analyses_deleted += 1;
        }
    }

    let referenced: BTreeSet<SampleSha256> = state
        .analyses
        .values()
        .map(|analysis| analysis.sample_sha256.clone())
        .collect();
    let orphan_samples: Vec<_> = state
        .samples
        .keys()
        .filter(|sha| !referenced.contains(*sha))
        .cloned()
        .collect();
    for sha in orphan_samples {
        state.samples.remove(&sha);
        candidates.insert(sha);
        report.samples_deleted += 1;
    }
    let still_referenced: BTreeSet<SampleSha256> = state
        .analyses
        .values()
        .map(|analysis| analysis.sample_sha256.clone())
        .chain(
            state
                .artifacts
                .iter()
                .map(|artifact| artifact.sha256.clone()),
        )
        .collect();
    report.blob_candidates = candidates
        .into_iter()
        .filter(|sha| !still_referenced.contains(sha))
        .collect();
    Ok(report)
}

/// In-memory implementation of [`BlobStore`] for tests.
#[derive(Debug, Clone, Default)]
pub struct MemoryBlobStore {
    blobs: Arc<Mutex<HashMap<SampleSha256, Vec<u8>>>>,
}

impl MemoryBlobStore {
    /// Creates an empty blob store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl BlobStore for MemoryBlobStore {
    async fn put_file(&self, source: &Path) -> Result<StoredBlob, StoreError> {
        let bytes = tokio::fs::read(source)
            .await
            .map_err(|error| StoreError::Backend(format!("cannot read source file: {error}")))?;
        let hash = hex::encode(Sha256::digest(&bytes));
        let sha256 = SampleSha256::parse(&hash)
            .map_err(|error| StoreError::InvalidData(error.to_string()))?;
        let size_bytes = bytes.len() as u64;
        self.blobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(sha256.clone(), bytes);
        Ok(StoredBlob { sha256, size_bytes })
    }

    async fn read_bytes(&self, sha256: &SampleSha256) -> Result<Vec<u8>, StoreError> {
        self.blobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(sha256)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(format!("blob {sha256} does not exist")))
    }

    async fn exists(&self, sha256: &SampleSha256) -> Result<bool, StoreError> {
        Ok(self
            .blobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(sha256))
    }

    async fn size(&self, sha256: &SampleSha256) -> Result<Option<u64>, StoreError> {
        Ok(self
            .blobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(sha256)
            .map(|bytes| bytes.len() as u64))
    }

    async fn delete(&self, sha256: &SampleSha256) -> Result<bool, StoreError> {
        Ok(self
            .blobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(sha256)
            .is_some())
    }

    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Deterministic behavior for [`FakeJobHandler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeBehavior {
    /// Walk all phases and finish in `reporting`.
    Complete,
    /// Return a handler error while in the given phase.
    FailAt(AnalysisStatus),
    /// Transition to `cancelling` while in the given phase.
    CancelAt(AnalysisStatus),
}

/// Test handler that performs validated phase transitions.
#[derive(Debug, Clone)]
pub struct FakeJobHandler {
    behavior: FakeBehavior,
}

impl FakeJobHandler {
    /// Creates a handler that walks the happy path.
    pub fn complete() -> Self {
        Self {
            behavior: FakeBehavior::Complete,
        }
    }

    /// Creates a handler that fails when reaching `status`.
    pub fn fail_at(status: AnalysisStatus) -> Self {
        Self {
            behavior: FakeBehavior::FailAt(status),
        }
    }

    /// Creates a handler that cancels when reaching `status`.
    pub fn cancel_at(status: AnalysisStatus) -> Self {
        Self {
            behavior: FakeBehavior::CancelAt(status),
        }
    }
}

/// Deterministic in-memory hypervisor for tests.
#[derive(Debug, Clone, Default)]
pub struct FakeHypervisor {
    calls: Arc<Mutex<Vec<String>>>,
    artifacts: Arc<Mutex<Vec<CollectedArtifact>>>,
    fail_operation: Arc<Mutex<Option<String>>>,
}

impl FakeHypervisor {
    /// Creates a fake hypervisor that records lifecycle calls.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a fake hypervisor that returns the given collected artifacts.
    pub fn with_artifacts(artifacts: Vec<CollectedArtifact>) -> Self {
        let fake = Self::default();
        *fake
            .artifacts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = artifacts;
        fake
    }

    /// Creates a fake hypervisor that fails the named lifecycle operation.
    pub fn failing_on(operation: &str) -> Self {
        let fake = Self::default();
        *fake
            .fail_operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(operation.to_string());
        fake
    }

    /// Returns the recorded lifecycle calls in order.
    pub fn calls(&self) -> Vec<String> {
        self.lock_calls().clone()
    }

    fn lock_calls(&self) -> MutexGuard<'_, Vec<String>> {
        self.calls
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record(&self, call: &str) {
        self.lock_calls().push(call.to_string());
    }

    fn check_failure(&self, operation: &str) -> Result<(), HypervisorError> {
        let fail = self
            .fail_operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if fail.as_deref() == Some(operation) {
            return Err(HypervisorError::Guest(format!(
                "forced failure at {operation}"
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl Hypervisor for FakeHypervisor {
    async fn provision(&self, analysis: &Analysis) -> Result<VmHandle, HypervisorError> {
        self.record("provision");
        self.check_failure("provision")?;
        Ok(VmHandle {
            analysis_id: analysis.id,
            profile: analysis.profile.clone(),
            run_key: format!("{}-{}", analysis.id, analysis.attempts),
            run_dir: std::env::temp_dir()
                .join("argus-fake")
                .join(analysis.id.to_string()),
            host_frida_port: 0,
            network_mode: analysis.network_mode.clone(),
        })
    }

    async fn boot(
        &self,
        _vm: &VmHandle,
        _timeout: std::time::Duration,
    ) -> Result<(), HypervisorError> {
        self.record("boot");
        self.check_failure("boot")
    }

    async fn wait_ready(
        &self,
        _vm: &VmHandle,
        _timeout: std::time::Duration,
    ) -> Result<GuestIdentity, HypervisorError> {
        self.record("wait_ready");
        self.check_failure("wait_ready")?;
        Ok(GuestIdentity {
            hostname: Some("argus-fake".into()),
            image_marker: "fake-image".into(),
        })
    }

    async fn transfer_sample(
        &self,
        _vm: &VmHandle,
        _sample_sha: &SampleSha256,
        _source_path: &Path,
    ) -> Result<(), HypervisorError> {
        self.record("transfer_sample");
        self.check_failure("transfer_sample")
    }

    async fn launch_sample(
        &self,
        _vm: &VmHandle,
        _max_duration: std::time::Duration,
    ) -> Result<SampleLaunch, HypervisorError> {
        self.record("launch_sample");
        self.check_failure("launch_sample")?;
        Ok(SampleLaunch {
            guest_pid: Some(4242),
            started_at: OffsetDateTime::now_utc(),
        })
    }

    async fn resume_sample(&self, _vm: &VmHandle) -> Result<(), HypervisorError> {
        self.record("resume_sample");
        self.check_failure("resume_sample")
    }

    async fn wait_sample(
        &self,
        _vm: &VmHandle,
        _timeout: std::time::Duration,
    ) -> Result<ExecutionReceipt, HypervisorError> {
        self.record("wait_sample");
        self.check_failure("wait_sample")?;
        Ok(ExecutionReceipt {
            finished_at: OffsetDateTime::now_utc(),
            exit_code: Some(0),
            timed_out: false,
        })
    }

    async fn collect(&self, _vm: &VmHandle) -> Result<Vec<CollectedArtifact>, HypervisorError> {
        self.record("collect");
        self.check_failure("collect")?;
        Ok(self
            .artifacts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone())
    }

    async fn cleanup(&self, _vm: &VmHandle) -> Result<(), HypervisorError> {
        self.record("cleanup");
        self.check_failure("cleanup")
    }
}

#[async_trait]
impl JobHandler for FakeJobHandler {
    async fn execute(&self, ctx: &JobContext) -> Result<JobOutcome, OrchestratorError> {
        let mut current = AnalysisStatus::Provisioning;

        match self.behavior {
            FakeBehavior::FailAt(status) if status == current => {
                return Err(OrchestratorError::Handler(format!(
                    "forced failure at {current}"
                )));
            }
            FakeBehavior::CancelAt(status) if status == current => {
                ctx.transition_phase(
                    current,
                    AnalysisStatus::Cancelling,
                    OffsetDateTime::now_utc(),
                )
                .await?;
                return Ok(JobOutcome::Cancelled);
            }
            _ => {}
        }

        for next in [
            AnalysisStatus::Booting,
            AnalysisStatus::Transferring,
            AnalysisStatus::Running,
            AnalysisStatus::Collecting,
            AnalysisStatus::Analyzing,
            AnalysisStatus::Reporting,
        ] {
            ctx.transition_phase(current, next, OffsetDateTime::now_utc())
                .await?;
            current = next;

            match self.behavior {
                FakeBehavior::FailAt(status) if status == current => {
                    return Err(OrchestratorError::Handler(format!(
                        "forced failure at {current}"
                    )));
                }
                FakeBehavior::CancelAt(status) if status == current => {
                    ctx.transition_phase(
                        current,
                        AnalysisStatus::Cancelling,
                        OffsetDateTime::now_utc(),
                    )
                    .await?;
                    return Ok(JobOutcome::Cancelled);
                }
                _ => {}
            }
        }

        Ok(JobOutcome::Completed)
    }
}
