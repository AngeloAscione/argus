//! Full-stack benign E2E: API upload -> worker -> QEMU Linux Golden Image ->
//! artifacts/report retrieval through the API. Skipped unless
//! `ARGUS_TEST_LINUX_IMAGE` and KVM/QEMU are available.

use argus_api::{AnalysisResponse, ApiState, ArtifactResponse, router};
use argus_config::{ArgusConfig, DEFAULT_PROFILE_LINUX};
use argus_domain::AnalysisStatus;
use argus_hypervisor::QemuHypervisor;
use argus_report::Report;
use argus_store::LocalBlobStore;
use argus_testkit::MemoryRepository;
use argus_worker::{SandboxJobHandler, SandboxSettings, Worker, WorkerSettings};
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const API_KEY: &str = "worker-e2e-key";

struct ApiHarness {
    app: Router,
    repo: Arc<MemoryRepository>,
    blobs: Arc<LocalBlobStore>,
}

fn api_harness(config: &ArgusConfig) -> ApiHarness {
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(LocalBlobStore::new(config.data_dir.join("objects")));
    let state = ApiState::new(
        repo.clone(),
        blobs.clone(),
        API_KEY,
        4096,
        config.data_dir.join("uploads"),
        DEFAULT_PROFILE_LINUX,
        [DEFAULT_PROFILE_LINUX.to_string()],
    );
    ApiHarness {
        app: router(state),
        repo,
        blobs,
    }
}

fn multipart_upload(filename: &str, bytes: &[u8]) -> Request<Body> {
    let boundary = "argus-worker-e2e-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: text/x-shellscript\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Request::builder()
        .method("POST")
        .uri("/api/v1/analyses")
        .header(AUTHORIZATION, format!("Bearer {API_KEY}"))
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .expect("upload request")
}

fn authenticated_get(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {API_KEY}"))
        .body(Body::empty())
        .expect("get request")
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.expect("oneshot");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body collect")
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

fn qemu_available() -> bool {
    std::path::Path::new("/usr/bin/qemu-system-x86_64").exists()
        && std::path::Path::new("/usr/bin/qemu-img").exists()
        && std::path::Path::new("/dev/kvm").exists()
}

#[tokio::test]
async fn benign_sample_completes_via_api_worker_and_linux_image() {
    let Ok(image) = std::env::var("ARGUS_TEST_LINUX_IMAGE") else {
        eprintln!("skipping worker E2E: ARGUS_TEST_LINUX_IMAGE is not set");
        return;
    };
    if image.is_empty() || !std::path::Path::new(&image).is_file() {
        eprintln!("skipping worker E2E: Linux image not found at {image}");
        return;
    }
    if !qemu_available() {
        eprintln!(
            "skipping worker E2E: /usr/bin/qemu-system-x86_64, /usr/bin/qemu-img, or /dev/kvm missing"
        );
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = ArgusConfig {
        data_dir: dir.path().to_path_buf(),
        analysis_duration_seconds: 5,
        boot_timeout_seconds: 120,
        collect_timeout_seconds: 60,
        default_profile: DEFAULT_PROFILE_LINUX.into(),
        ..ArgusConfig::default()
    };
    config.qemu.binary = "/usr/bin/qemu-system-x86_64".into();
    config.qemu.img_binary = "/usr/bin/qemu-img".into();
    config.qemu.qmp_timeout_seconds = 10;
    config.qemu.ready_poll_interval_ms = 100;
    config
        .qemu
        .profiles
        .retain(|name, _| name == DEFAULT_PROFILE_LINUX);
    let profile = config
        .qemu
        .profiles
        .get_mut(DEFAULT_PROFILE_LINUX)
        .expect("linux profile");
    profile.golden_image = image.into();
    profile.memory_mb = 1024;
    profile.vcpus = 1;

    let harness = api_harness(&config);
    let payload = b"#!/bin/sh\necho argus-worker-e2e-ok\n";
    let (status, _, bytes) =
        send(&harness.app, multipart_upload("benign-sample.sh", payload)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = serde_json::from_slice(&bytes).expect("created analysis");
    assert_eq!(created.status, AnalysisStatus::Queued);

    let hypervisor = Arc::new(QemuHypervisor::new(
        config.qemu.clone(),
        config.data_dir.clone(),
    ));
    hypervisor
        .reconcile_orphans()
        .await
        .expect("reconcile orphans");
    let settings = SandboxSettings::from_config(&config).expect("sandbox settings");
    let worker = Worker::new(
        harness.repo.clone(),
        Arc::new(SandboxJobHandler::new(
            hypervisor.clone(),
            harness.blobs.clone(),
            settings,
        )),
        WorkerSettings {
            worker_id: "worker-e2e".into(),
            lease: time::Duration::seconds(60),
            heartbeat_interval: Duration::from_secs(2),
            poll_interval: Duration::from_millis(50),
        },
    );
    let processed = worker
        .run_once()
        .await
        .expect("run once")
        .expect("claimed analysis");
    assert_eq!(processed.id, created.id);
    assert_eq!(
        processed.status,
        AnalysisStatus::Completed,
        "analysis failed: {:?} {:?}",
        processed.error_code,
        processed.error_message
    );
    assert!(processed.image_id.is_some());

    let uri = format!("/api/v1/analyses/{}", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let fetched: AnalysisResponse = serde_json::from_slice(&bytes).expect("analysis");
    assert_eq!(fetched.status, AnalysisStatus::Completed);
    assert_eq!(fetched.image_id, processed.image_id);
    assert!(fetched.error_code.is_none());

    let uri = format!("/api/v1/analyses/{}/artifacts", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let manifest: Vec<ArtifactResponse> = serde_json::from_value(
        serde_json::from_slice::<serde_json::Value>(&bytes).expect("json")["items"].clone(),
    )
    .expect("artifact list");
    let kinds = manifest
        .iter()
        .map(|artifact| artifact.kind.as_str())
        .collect::<Vec<_>>();
    assert!(kinds.contains(&"audit_log"));
    assert!(kinds.contains(&"pcap"));
    assert!(kinds.contains(&"events"));
    assert!(kinds.contains(&"process_tree"));
    assert!(kinds.contains(&"report"));

    let uri = format!("/api/v1/analyses/{}/report", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let report: Report = serde_json::from_slice(&bytes).expect("report");
    report.validate().expect("valid report");
    assert_eq!(report.analysis.id, created.id);
    assert_eq!(report.analysis.status, AnalysisStatus::Completed);
    assert!(report.summary.event_count > 0);
    assert!(!report.process_tree.is_empty());
    assert_eq!(
        report.summary.process_count as usize,
        report.process_tree.len()
    );
    assert!(
        report
            .artifacts
            .iter()
            .any(|artifact| artifact.kind == "audit_log")
    );

    let uri = format!("/api/v1/analyses/{}/artifacts/audit_log", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!bytes.is_empty());
    assert!(String::from_utf8_lossy(&bytes).contains("type=SYSCALL"));

    let runs = std::fs::read_dir(hypervisor.runs_root()).expect("runs root");
    assert_eq!(
        runs.count(),
        0,
        "handler must remove the per-run directory after cleanup"
    );
}
