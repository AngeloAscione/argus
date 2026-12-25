use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, BlobStore, CollectedArtifact,
    SampleRecord, SampleSha256,
};
use argus_orchestrator::{JobContext, JobHandler, JobOutcome};
use argus_report::{Report, StixBundle, validate_stix_bundle};
use argus_testkit::{FakeHypervisor, MemoryBlobStore, MemoryRepository};
use argus_worker::{SandboxJobHandler, SandboxSettings, Worker, WorkerSettings};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;

const AUDIT_LOG: &str = "\
type=SYSCALL msg=audit(1700000000.123:100): arch=c000003e syscall=59 success=yes exit=0 ppid=10 pid=20 auid=1000 uid=1000 exe=\"/usr/bin/dash\" comm=\"sh\" key=\"argus_exec\"
type=EXECVE msg=audit(1700000000.123:100): argc=3 a0=\"/bin/sh\" a1=\"-c\" a2=\"echo hi\"
";

fn sample_record(sha: &SampleSha256) -> SampleRecord {
    SampleRecord {
        sha256: sha.clone(),
        size_bytes: 4,
        original_filename: "sample.sh".into(),
        content_type: Some("text/x-shellscript".into()),
        created_at: OffsetDateTime::now_utc(),
    }
}

fn analysis_with(sha: &SampleSha256, profile: &str) -> Analysis {
    Analysis {
        id: AnalysisId::generate(),
        sample_sha256: sha.clone(),
        status: AnalysisStatus::Queued,
        profile: profile.into(),
        image_id: None,
        network_mode: "isolated".into(),
        attempts: 0,
        worker_id: None,
        lease_expires_at: None,
        cancel_requested_at: None,
        created_at: OffsetDateTime::now_utc(),
        started_at: None,
        finished_at: None,
        error_code: None,
        error_message: None,
    }
}

async fn seed_sample(dir: &Path, repo: &MemoryRepository, blobs: &MemoryBlobStore) -> Analysis {
    let sample_path = dir.join("sample.sh");
    tokio::fs::write(&sample_path, b"echo hi\n")
        .await
        .expect("write sample");
    let stored = blobs.put_file(&sample_path).await.expect("store sample");
    let sample = sample_record(&stored.sha256);
    let analysis = analysis_with(&stored.sha256, "linux-debian-minimal");
    repo.create_analysis(&sample, &analysis)
        .await
        .expect("create analysis");
    analysis
}

fn settings(work_dir: &Path) -> SandboxSettings {
    SandboxSettings {
        analysis_duration: Duration::from_secs(5),
        boot_timeout: Duration::from_secs(5),
        collect_timeout: Duration::from_secs(5),
        work_dir: work_dir.to_path_buf(),
        config_hash: "0".repeat(64),
        image_sha256: None,
        versions: BTreeMap::from([("argus".into(), "test".into())]),
    }
}

fn worker(repo: Arc<MemoryRepository>, handler: SandboxJobHandler) -> Worker {
    Worker::new(
        repo,
        Arc::new(handler),
        WorkerSettings {
            worker_id: "worker-sandbox-test".into(),
            lease: time::Duration::seconds(30),
            heartbeat_interval: Duration::from_millis(20),
            poll_interval: Duration::from_millis(10),
        },
    )
}

#[tokio::test]
async fn sandbox_handler_completes_and_persists_events_tree_artifacts_and_report() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let analysis = seed_sample(dir.path(), &repo, &blobs).await;

    let artifacts_dir = dir.path().join("artifacts");
    tokio::fs::create_dir_all(&artifacts_dir)
        .await
        .expect("artifacts dir");
    let audit_path = artifacts_dir.join("audit.log");
    let pcap_path = artifacts_dir.join("traffic.pcap");
    tokio::fs::write(&audit_path, AUDIT_LOG)
        .await
        .expect("write audit");
    tokio::fs::write(&pcap_path, [0xD4, 0xC3, 0xB2, 0xA1])
        .await
        .expect("write pcap");

    let hypervisor = FakeHypervisor::with_artifacts(vec![
        CollectedArtifact {
            kind: "audit_log".into(),
            path: audit_path,
            content_type: Some("text/plain".into()),
            truncated: false,
        },
        CollectedArtifact {
            kind: "pcap".into(),
            path: pcap_path,
            content_type: Some("application/vnd.tcpdump.pcap".into()),
            truncated: false,
        },
    ]);
    let handler = SandboxJobHandler::new(
        Arc::new(hypervisor.clone()),
        blobs.clone(),
        settings(&dir.path().join("work")),
    );
    let processed = worker(repo.clone(), handler)
        .run_once()
        .await
        .expect("run once")
        .expect("processed analysis");

    assert_eq!(processed.id, analysis.id);
    assert_eq!(processed.status, AnalysisStatus::Completed);
    assert_eq!(processed.image_id.as_deref(), Some("fake-image"));
    assert_eq!(
        hypervisor.calls(),
        [
            "provision",
            "boot",
            "wait_ready",
            "transfer_sample",
            "launch_sample",
            "resume_sample",
            "wait_sample",
            "collect",
            "cleanup"
        ]
    );

    let records = repo
        .list_artifacts(analysis.id)
        .await
        .expect("list artifacts");
    let kinds = records
        .iter()
        .map(|record| record.kind.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            "audit_log",
            "events",
            "pcap",
            "process_tree",
            "report",
            "stix"
        ]
    );

    let report_record = records
        .iter()
        .find(|record| record.kind == "report")
        .expect("report artifact");
    assert_eq!(
        report_record.content_type.as_deref(),
        Some("application/json")
    );
    let report_bytes = blobs
        .read_bytes(&report_record.sha256)
        .await
        .expect("report bytes");
    let report: Report = serde_json::from_slice(&report_bytes).expect("parse report");
    report.validate().expect("valid report");
    assert_eq!(report.schema_version, "1.0");
    assert_eq!(report.analysis.id, analysis.id);
    assert_eq!(report.analysis.status, AnalysisStatus::Completed);
    assert_eq!(report.analysis.image_id.as_deref(), Some("fake-image"));
    assert_eq!(report.summary.event_count, 1);
    assert_eq!(report.summary.process_count, 1);
    assert_eq!(report.summary.ioc_count, 2);
    assert!(report.iocs.iter().any(|ioc| ioc.value == "/usr/bin/dash"));
    assert_eq!(report.process_tree.len(), 1);
    assert_eq!(report.process_tree[0].pid, 20);
    assert_eq!(
        report.process_tree[0].process_guid,
        "linux:20:1700000000123000000"
    );
    assert_eq!(report.process_tree[0].ppid, Some(10));
    assert_eq!(report.process_tree[0].name, "sh");
    assert_eq!(report.provenance.config_hash, "0".repeat(64));
    assert!(
        report
            .artifacts
            .iter()
            .any(|artifact| artifact.kind == "audit_log")
    );
    assert!(
        report
            .artifacts
            .iter()
            .any(|artifact| artifact.kind == "process_tree")
    );

    let stix_record = records
        .iter()
        .find(|record| record.kind == "stix")
        .expect("stix artifact");
    assert_eq!(
        stix_record.content_type.as_deref(),
        Some("application/stix+json;version=2.1")
    );
    let stix_bytes = blobs
        .read_bytes(&stix_record.sha256)
        .await
        .expect("stix bytes");
    let stix: StixBundle = serde_json::from_slice(&stix_bytes).expect("parse stix");
    validate_stix_bundle(&stix).expect("valid stix bundle");
    assert!(
        report
            .artifacts
            .iter()
            .any(|artifact| artifact.kind == "stix")
    );

    let events = records
        .iter()
        .find(|record| record.kind == "events")
        .expect("events artifact");
    let event_bytes = blobs.read_bytes(&events.sha256).await.expect("event bytes");
    assert_eq!(
        String::from_utf8(event_bytes)
            .expect("utf8")
            .lines()
            .count(),
        1
    );
}

#[tokio::test]
async fn sandbox_handler_cleans_up_vm_on_phase_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let analysis = seed_sample(dir.path(), &repo, &blobs).await;

    let hypervisor = FakeHypervisor::failing_on("wait_sample");
    let handler = SandboxJobHandler::new(
        Arc::new(hypervisor.clone()),
        blobs,
        settings(&dir.path().join("work")),
    );
    let processed = worker(repo, handler)
        .run_once()
        .await
        .expect("run once")
        .expect("processed analysis");

    assert_eq!(processed.id, analysis.id);
    assert_eq!(processed.status, AnalysisStatus::Failed);
    assert_eq!(processed.error_code.as_deref(), Some("handler_failed"));
    assert!(
        processed
            .error_message
            .as_deref()
            .is_some_and(|message| message.contains("wait_sample"))
    );
    let calls = hypervisor.calls();
    assert_eq!(calls.last().map(String::as_str), Some("cleanup"));
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.as_str() == "cleanup")
            .count(),
        1
    );
}

#[tokio::test]
async fn sandbox_handler_honors_cancel_requested_before_provisioning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let analysis = seed_sample(dir.path(), &repo, &blobs).await;

    let now = OffsetDateTime::now_utc();
    let claimed = repo
        .claim_next("worker-sandbox-test", now, time::Duration::seconds(30))
        .await
        .expect("claim")
        .expect("claimed analysis");
    assert_eq!(claimed.id, analysis.id);
    repo.request_cancel(analysis.id, now)
        .await
        .expect("request cancel");

    let hypervisor = FakeHypervisor::new();
    let handler = SandboxJobHandler::new(
        Arc::new(hypervisor.clone()),
        blobs,
        settings(&dir.path().join("work")),
    );
    let ctx = JobContext {
        analysis: claimed,
        repository: repo.clone(),
        worker_id: "worker-sandbox-test".into(),
        lease: time::Duration::seconds(30),
    };
    let outcome = handler.execute(&ctx).await.expect("handler result");
    assert_eq!(outcome, JobOutcome::Cancelled);

    let current = repo
        .get_analysis(analysis.id)
        .await
        .expect("get analysis")
        .expect("analysis");
    assert_eq!(current.status, AnalysisStatus::Cancelling);
    assert!(hypervisor.calls().is_empty());
}
