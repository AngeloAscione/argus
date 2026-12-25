use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, SampleRecord, SampleSha256,
};
use argus_testkit::{FakeJobHandler, MemoryRepository};
use argus_worker::{Worker, WorkerSettings};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

fn sample_record() -> SampleRecord {
    SampleRecord {
        sha256: SampleSha256::parse(&"a".repeat(64)).expect("valid digest"),
        size_bytes: 4,
        original_filename: "sample.exe".into(),
        content_type: Some("application/octet-stream".into()),
        created_at: OffsetDateTime::now_utc(),
    }
}

fn analysis_with(
    sha: &SampleSha256,
    status: AnalysisStatus,
    lease_expires_at: Option<OffsetDateTime>,
) -> Analysis {
    Analysis {
        id: AnalysisId::generate(),
        sample_sha256: sha.clone(),
        status,
        profile: "windows-10-default".into(),
        image_id: None,
        network_mode: "isolated".into(),
        attempts: 0,
        worker_id: None,
        lease_expires_at,
        cancel_requested_at: None,
        created_at: OffsetDateTime::now_utc(),
        started_at: None,
        finished_at: None,
        error_code: None,
        error_message: None,
    }
}

async fn seed_queued(repo: &MemoryRepository) -> Analysis {
    let sample = sample_record();
    let analysis = analysis_with(&sample.sha256, AnalysisStatus::Queued, None);
    repo.create_analysis(&sample, &analysis)
        .await
        .expect("create analysis");
    analysis
}

fn worker(repo: Arc<MemoryRepository>, handler: FakeJobHandler) -> Worker {
    Worker::new(
        repo,
        Arc::new(handler),
        WorkerSettings {
            worker_id: "worker-test".into(),
            lease: Duration::seconds(30),
            heartbeat_interval: std::time::Duration::from_millis(10),
            poll_interval: std::time::Duration::from_millis(10),
        },
    )
}

#[tokio::test]
async fn worker_completes_queued_analysis_and_does_not_claim_twice() {
    let repo = Arc::new(MemoryRepository::new());
    let analysis = seed_queued(&repo).await;
    let worker = worker(repo.clone(), FakeJobHandler::complete());

    let processed = worker.run_once().await.expect("run once").expect("job");
    assert_eq!(processed.id, analysis.id);
    assert_eq!(processed.status, AnalysisStatus::Completed);
    assert_eq!(processed.attempts, 1);
    assert_eq!(processed.worker_id.as_deref(), Some("worker-test"));
    assert!(processed.started_at.is_some());
    assert!(processed.finished_at.is_some());
    assert!(processed.lease_expires_at.is_none());

    assert!(worker.run_once().await.expect("second run").is_none());
}

#[tokio::test]
async fn worker_cancels_claimed_analysis_when_cancel_was_requested() {
    let repo = Arc::new(MemoryRepository::new());
    let analysis = seed_queued(&repo).await;
    repo.request_cancel(analysis.id, OffsetDateTime::now_utc())
        .await
        .expect("request cancel");

    let worker = worker(repo.clone(), FakeJobHandler::complete());
    let processed = worker.run_once().await.expect("run once").expect("job");
    assert_eq!(processed.status, AnalysisStatus::Cancelled);
    assert!(processed.finished_at.is_some());
    assert_eq!(processed.attempts, 1);
}

#[tokio::test]
async fn worker_marks_analysis_failed_when_handler_fails() {
    let repo = Arc::new(MemoryRepository::new());
    let analysis = seed_queued(&repo).await;
    let worker = worker(
        repo.clone(),
        FakeJobHandler::fail_at(AnalysisStatus::Running),
    );

    let processed = worker.run_once().await.expect("run once").expect("job");
    assert_eq!(processed.id, analysis.id);
    assert_eq!(processed.status, AnalysisStatus::Failed);
    assert_eq!(processed.error_code.as_deref(), Some("handler_failed"));
    assert!(
        processed
            .error_message
            .as_deref()
            .is_some_and(|message| message.contains("forced failure at running"))
    );
    assert!(processed.finished_at.is_some());
}

#[tokio::test]
async fn worker_honors_handler_cancellation() {
    let repo = Arc::new(MemoryRepository::new());
    seed_queued(&repo).await;
    let worker = worker(
        repo.clone(),
        FakeJobHandler::cancel_at(AnalysisStatus::Collecting),
    );

    let processed = worker.run_once().await.expect("run once").expect("job");
    assert_eq!(processed.status, AnalysisStatus::Cancelled);
    assert!(processed.error_code.is_none());
}

#[tokio::test]
async fn reconcile_requeues_pre_execution_and_fails_post_execution_leases() {
    let repo = Arc::new(MemoryRepository::new());
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid timestamp");
    let expired = now - Duration::seconds(5);
    let future = now + Duration::seconds(60);
    let sample = sample_record();

    let requeue_cases = [
        (AnalysisStatus::Provisioning, expired),
        (AnalysisStatus::Booting, expired),
        (AnalysisStatus::Transferring, expired),
        (AnalysisStatus::Provisioning, future),
    ];
    let fail_cases = [
        (AnalysisStatus::Running, expired),
        (AnalysisStatus::Collecting, expired),
        (AnalysisStatus::Analyzing, expired),
        (AnalysisStatus::Reporting, expired),
        (AnalysisStatus::Cancelling, expired),
        (AnalysisStatus::Running, future),
    ];

    let mut ids = Vec::new();
    for (status, lease) in requeue_cases.into_iter().chain(fail_cases) {
        let analysis = analysis_with(&sample.sha256, status, Some(lease));
        repo.create_analysis(&sample, &analysis)
            .await
            .expect("create analysis");
        ids.push((analysis.id, status, lease));
    }

    let worker = self::worker(repo.clone(), FakeJobHandler::complete());
    let report = worker.reconcile_expired(now).await.expect("reconcile");
    assert_eq!(report.requeued, 3);
    assert_eq!(report.failed, 5);

    for (id, original, lease) in ids {
        let current = repo
            .get_analysis(id)
            .await
            .expect("get analysis")
            .expect("analysis exists");
        if lease == future {
            assert_eq!(current.status, original);
        } else if matches!(
            original,
            AnalysisStatus::Provisioning | AnalysisStatus::Booting | AnalysisStatus::Transferring
        ) {
            assert_eq!(current.status, AnalysisStatus::Queued);
            assert!(current.lease_expires_at.is_none());
        } else {
            assert_eq!(current.status, AnalysisStatus::Failed);
            assert_eq!(current.error_code.as_deref(), Some("worker_lost"));
            assert!(current.finished_at.is_some());
        }
    }
}

#[tokio::test]
async fn heartbeat_extends_only_live_worker_leases() {
    let repo = MemoryRepository::new();
    let analysis = seed_queued(&repo).await;
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid timestamp");
    let claimed = repo
        .claim_next("worker-a", now, Duration::seconds(10))
        .await
        .expect("claim")
        .expect("queued analysis");
    assert_eq!(claimed.id, analysis.id);

    let expires = now + Duration::seconds(120);
    assert!(
        repo.heartbeat(claimed.id, "worker-a", expires)
            .await
            .expect("heartbeat")
    );
    let updated = repo
        .get_analysis(claimed.id)
        .await
        .expect("get")
        .expect("analysis");
    assert_eq!(updated.lease_expires_at, Some(expires));
    assert!(
        !repo
            .heartbeat(claimed.id, "worker-b", expires)
            .await
            .expect("wrong worker heartbeat")
    );
}
