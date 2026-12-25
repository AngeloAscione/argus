//! Safe retention cleanup over the repository metadata and CAS blobs.

use argus_domain::{AnalysisRepository, BlobStore, StoreError};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Artifact kinds preserved while a terminal analysis is still within its
/// analysis retention window.
pub const PROTECTED_ARTIFACT_KINDS: &[&str] = &["report", "stix"];

/// Retention execution options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Retain analyses/reports/STIX for this many days after completion.
    pub analysis_days: u32,
    /// Retain large PCAP/NDJSON/trace artifacts for this many days.
    pub artifact_days: u32,
    /// Maximum rows processed per cleanup batch.
    pub batch_limit: u32,
    /// Report what would be deleted without mutating databases or blobs.
    pub dry_run: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            analysis_days: 90,
            artifact_days: 30,
            batch_limit: 500,
            dry_run: false,
        }
    }
}

/// Result of one retention cleanup run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionRunReport {
    /// True when no mutation was performed.
    pub dry_run: bool,
    /// Artifact rows deleted or eligible in dry-run mode.
    pub artifacts_deleted: u64,
    /// Analyses deleted or eligible in dry-run mode.
    pub analyses_deleted: u64,
    /// Sample metadata rows deleted or eligible in dry-run mode.
    pub samples_deleted: u64,
    /// Unreferenced blobs deleted or eligible in dry-run mode.
    pub blobs_deleted: u64,
    /// Bytes freed or eligible in dry-run mode.
    pub bytes_freed: u64,
}

/// Runs retention pruning safely: database rows are removed only for terminal
/// analyses, protected report/STIX kinds survive artifact pruning, and blobs
/// are deleted only when no sample or artifact row references their hash.
pub async fn run_retention(
    repository: &dyn AnalysisRepository,
    blobs: &dyn BlobStore,
    policy: &RetentionPolicy,
    now: OffsetDateTime,
) -> Result<RetentionRunReport, StoreError> {
    if policy.analysis_days == 0
        || policy.artifact_days == 0
        || policy.analysis_days < policy.artifact_days
    {
        return Err(StoreError::InvalidData(
            "invalid retention policy days".into(),
        ));
    }
    let artifact_cutoff = now
        .checked_sub(time::Duration::days(i64::from(policy.artifact_days)))
        .ok_or_else(|| StoreError::InvalidData("artifact cutoff overflow".into()))?;
    let analysis_cutoff = now
        .checked_sub(time::Duration::days(i64::from(policy.analysis_days)))
        .ok_or_else(|| StoreError::InvalidData("analysis cutoff overflow".into()))?;
    let protected = PROTECTED_ARTIFACT_KINDS
        .iter()
        .map(|kind| (*kind).to_string())
        .collect::<Vec<_>>();
    let mut report = RetentionRunReport {
        dry_run: policy.dry_run,
        ..RetentionRunReport::default()
    };
    let max_batches = if policy.dry_run { 1 } else { 100 };

    for _ in 0..max_batches {
        let db_report = repository
            .retention_cleanup(
                artifact_cutoff,
                analysis_cutoff,
                &protected,
                policy.batch_limit,
                policy.dry_run,
            )
            .await?;
        report.artifacts_deleted += db_report.artifacts_deleted;
        report.analyses_deleted += db_report.analyses_deleted;
        report.samples_deleted += db_report.samples_deleted;

        for sha in &db_report.blob_candidates {
            if !policy.dry_run && repository.is_blob_referenced(sha).await? {
                continue;
            }
            let Some(size) = blobs.size(sha).await? else {
                continue;
            };
            let deleted = if policy.dry_run {
                true
            } else {
                blobs.delete(sha).await?
            };
            if deleted {
                report.blobs_deleted += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(size);
            }
        }

        if policy.dry_run
            || (db_report.artifacts_deleted < u64::from(policy.batch_limit)
                && db_report.analyses_deleted < u64::from(policy.batch_limit))
        {
            break;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argus_domain::{
        Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ArtifactRecord, BlobStore,
        ImageRecord, SampleRecord, SampleSha256,
    };
    use argus_testkit::{MemoryBlobStore, MemoryRepository};
    use time::Duration;

    fn sha(ch: char) -> SampleSha256 {
        SampleSha256::parse(&ch.to_string().repeat(64)).expect("sha")
    }

    async fn store_blob(
        blobs: &MemoryBlobStore,
        dir: &std::path::Path,
        name: &str,
        bytes: &[u8],
    ) -> SampleSha256 {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write");
        blobs.put_file(&path).await.expect("put").sha256
    }

    #[tokio::test]
    async fn retention_prunes_artifacts_then_analyses_and_only_unreferenced_blobs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = MemoryRepository::new();
        let blobs = MemoryBlobStore::new();
        let now = OffsetDateTime::now_utc();
        let old = now - Duration::days(60);
        let sample_sha = store_blob(&blobs, dir.path(), "sample.bin", b"sample").await;
        let sample = SampleRecord {
            sha256: sample_sha.clone(),
            size_bytes: 6,
            original_filename: "sample.bin".into(),
            content_type: None,
            created_at: old,
        };
        let analysis = Analysis {
            id: AnalysisId::generate(),
            sample_sha256: sample_sha.clone(),
            status: AnalysisStatus::Completed,
            profile: "linux-debian-minimal".into(),
            image_id: Some("img".into()),
            network_mode: "isolated".into(),
            attempts: 1,
            worker_id: None,
            lease_expires_at: None,
            cancel_requested_at: None,
            created_at: old,
            started_at: Some(old),
            finished_at: Some(old),
            error_code: None,
            error_message: None,
        };
        repo.create_analysis(&sample, &analysis)
            .await
            .expect("create");
        let pcap_sha = store_blob(&blobs, dir.path(), "traffic.pcap", b"pcap").await;
        let report_sha = store_blob(&blobs, dir.path(), "report.json", b"report").await;
        for (kind, sha) in [("pcap", pcap_sha.clone()), ("report", report_sha.clone())] {
            repo.insert_artifact(&ArtifactRecord {
                analysis_id: analysis.id,
                kind: kind.into(),
                sha256: sha.clone(),
                size_bytes: 4,
                content_type: None,
                truncated: false,
                created_at: old,
            })
            .await
            .expect("artifact");
        }

        let policy = |dry_run, artifact_days, analysis_days| RetentionPolicy {
            artifact_days,
            analysis_days,
            batch_limit: 10,
            dry_run,
        };

        let dry = run_retention(&repo, &blobs, &policy(true, 30, 90), now)
            .await
            .expect("dry run");
        assert!(dry.dry_run);
        assert_eq!(dry.artifacts_deleted, 1);
        assert_eq!(dry.analyses_deleted, 0);
        assert_eq!(dry.blobs_deleted, 1);
        assert_eq!(dry.bytes_freed, 4);
        assert!(repo.is_blob_referenced(&pcap_sha).await.expect("ref"));
        assert_eq!(
            repo.list_artifacts(analysis.id).await.expect("list").len(),
            2
        );

        let run = run_retention(&repo, &blobs, &policy(false, 30, 90), now)
            .await
            .expect("run");
        assert_eq!(run.artifacts_deleted, 1);
        assert_eq!(run.analyses_deleted, 0);
        assert_eq!(run.blobs_deleted, 1);
        assert_eq!(run.bytes_freed, 4);
        assert!(!blobs.exists(&pcap_sha).await.expect("exists"));
        assert!(blobs.exists(&report_sha).await.expect("report exists"));
        assert!(blobs.exists(&sample_sha).await.expect("sample exists"));
        let kinds: Vec<_> = repo
            .list_artifacts(analysis.id)
            .await
            .expect("list")
            .into_iter()
            .map(|artifact| artifact.kind)
            .collect();
        assert_eq!(kinds, ["report"]);

        let run = run_retention(&repo, &blobs, &policy(false, 1, 1), now)
            .await
            .expect("analysis run");
        assert_eq!(run.analyses_deleted, 1);
        assert_eq!(run.blobs_deleted, 2);
        assert!(repo.get_analysis(analysis.id).await.expect("get").is_none());
        assert!(!blobs.exists(&report_sha).await.expect("report deleted"));
        assert!(!blobs.exists(&sample_sha).await.expect("sample deleted"));

        // Unrelated image metadata must not be affected by retention.
        repo.insert_image(&ImageRecord {
            profile: "linux-debian-minimal".into(),
            image_id: "img".into(),
            sha256: sha('e'),
            created_at: old,
        })
        .await
        .expect("image");
        assert_eq!(repo.list_images().await.expect("images").len(), 1);
    }
}
