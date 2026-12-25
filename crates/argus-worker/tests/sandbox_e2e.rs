//! Full-stack benign E2E: API upload -> worker -> QEMU Linux Golden Image ->
//! artifacts/report retrieval through the API. Skipped unless
//! `ARGUS_TEST_LINUX_IMAGE` and KVM/QEMU are available.

use argus_api::{AnalysisResponse, ApiState, ArtifactResponse, router};
use argus_collectors::frida::{FridaCollector, FridaLimits, FridaTraceRecord, FridaTraceSummary};
use argus_collectors::pcap::PcapSummary;
use argus_config::{ArgusConfig, DEFAULT_PROFILE_LINUX};
use argus_domain::AnalysisStatus;
use argus_frida::FridaClient;
use argus_hypervisor::QemuHypervisor;
use argus_report::{Report, StixBundle, validate_stix_bundle};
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
            "--{boundary}\r\nContent-Disposition: form-data; name=\"network_mode\"\r\n\r\nsimulated\r\n"
        )
        .as_bytes(),
    );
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
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_test_writer()
        .try_init();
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
    config.frida.enabled = true;
    config.frida.mode = "detailed".into();
    config.frida.flush_interval_ms = 100;
    config.frida.max_buffered_records = 20;
    config.frida.max_total_records = 500;
    config.frida.max_records_per_api = 100;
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
    let tls_hex = bash_hex(&tls_client_hello("secure.argus.test"));
    let dns_hex = bash_hex(&dns_query("simulated.argus.test"));
    let payload = format!(
        r#"#!/bin/bash
exec 19<>/dev/udp/10.0.2.3/53
printf '%b' '{dns_hex}' >&19
exec 19>&-
exec 20<>/dev/tcp/10.0.2.100/80
printf 'GET /m5/simulated?ok=1 HTTP/1.1\r\nHost: simulated.argus.test\r\nUser-Agent: argus-m5-e2e/1.0\r\nConnection: close\r\n\r\n' >&20
sleep 0.2
exec 20>&-
exec 21<>/dev/tcp/10.0.2.100/443
printf '%b' '{tls_hex}' >&21
sleep 0.2
exec 21>&-
sleep 0.8
exit 0
"#
    );
    let (status, _, bytes) = send(
        &harness.app,
        multipart_upload("benign-sample.sh", payload.as_bytes()),
    )
    .await;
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
    let limits = FridaLimits {
        max_records_per_api: config.frida.max_records_per_api,
        max_total_records: config.frida.max_total_records,
        max_arg_length: config.frida.max_arg_length,
        max_args: config.frida.max_args,
        flush_interval_ms: config.frida.flush_interval_ms,
        max_buffered_records: config.frida.max_buffered_records,
        max_trace_bytes: config.frida.max_trace_bytes,
    };
    let frida: Option<Arc<dyn FridaCollector>> = if std::env::var_os("ARGUS_E2E_NO_FRIDA").is_some()
    {
        None
    } else {
        Some(Arc::new(
            FridaClient::from_embedded(&config.frida.mode, limits).expect("frida client"),
        ))
    };
    let settings = SandboxSettings::from_config(&config).expect("sandbox settings");
    let worker = Worker::new(
        harness.repo.clone(),
        Arc::new(
            SandboxJobHandler::new(hypervisor.clone(), harness.blobs.clone(), settings)
                .with_frida(frida),
        ),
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
    if std::env::var_os("ARGUS_E2E_DEBUG").is_some() {
        eprintln!("artifact manifest: {manifest:?}");
        let uri = format!("/api/v1/analyses/{}/artifacts/pcap", created.id);
        let (status, _, pcap_bytes) = send(&harness.app, authenticated_get(&uri)).await;
        eprintln!("pcap status={status} size={}", pcap_bytes.len());
        let _ = std::fs::write("/tmp/argus_m5_e2e.pcap", &pcap_bytes);
        for kind in ["frida_summary", "frida_trace", "events", "audit_log"] {
            let uri = format!("/api/v1/analyses/{}/artifacts/{kind}", created.id);
            let (_, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
            eprintln!("debug {kind} size={}", bytes.len());
            let _ = std::fs::write(format!("/tmp/argus_m5_e2e_{kind}"), &bytes);
        }
    }
    assert!(kinds.contains(&"audit_log"));
    assert!(kinds.contains(&"pcap"));
    assert!(kinds.contains(&"events"));
    assert!(kinds.contains(&"process_tree"));
    assert!(kinds.contains(&"report"));
    assert!(kinds.contains(&"frida_trace"));
    assert!(kinds.contains(&"frida_summary"));
    assert!(kinds.contains(&"network"));
    assert!(kinds.contains(&"stix"));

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
    assert!(report.summary.api_call_count > 0);
    assert!(!report.findings.is_empty());
    assert_eq!(report.summary.finding_count, report.findings.len());
    assert!(report.findings.iter().any(|finding| {
        finding.rule_id == "ARGUS-NET-001"
            && finding
                .attack_techniques
                .iter()
                .any(|technique| technique == "T1071.001")
            && !finding.evidence.is_empty()
    }));
    assert!(report.iocs.iter().any(|ioc| {
        ioc.kind == argus_report::IocKind::Domain && ioc.value == "simulated.argus.test"
    }));
    assert!(
        report
            .iocs
            .iter()
            .any(|ioc| ioc.value == created.sample_sha256.as_str())
    );
    for kind in [
        "audit_log",
        "network",
        "frida_trace",
        "frida_summary",
        "stix",
    ] {
        assert!(
            report
                .artifacts
                .iter()
                .any(|artifact| artifact.kind == kind),
            "report missing artifact kind {kind}"
        );
    }

    let uri = format!("/api/v1/analyses/{}/artifacts/network", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let network: PcapSummary = serde_json::from_slice(&bytes).expect("network summary");
    assert!(network.flows.len() >= 3);
    assert!(
        network
            .dns
            .iter()
            .any(|message| message.query == "simulated.argus.test")
    );
    assert!(
        network
            .http
            .iter()
            .any(|request| request.host.as_deref() == Some("simulated.argus.test"))
    );
    assert!(
        network
            .tls
            .iter()
            .any(|hello| hello.sni == "secure.argus.test")
    );

    let uri = format!("/api/v1/analyses/{}/artifacts/frida_summary", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let frida_summary: FridaTraceSummary = serde_json::from_slice(&bytes).expect("frida summary");
    assert!(frida_summary.total_calls > 0);

    let uri = format!("/api/v1/analyses/{}/artifacts/frida_trace", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let trace_lines = String::from_utf8_lossy(&bytes)
        .lines()
        .map(|line| serde_json::from_str::<FridaTraceRecord>(line).expect("frida record"))
        .collect::<Vec<_>>();
    assert!(!trace_lines.is_empty());
    assert!(trace_lines.iter().any(|record| !record.api.is_empty()));

    let uri = format!("/api/v1/analyses/{}/artifacts/audit_log", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!bytes.is_empty());
    assert!(String::from_utf8_lossy(&bytes).contains("type=SYSCALL"));

    let uri = format!("/api/v1/analyses/{}/stix", created.id);
    let (status, headers, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/stix+json;version=2.1")
    );
    let stix: StixBundle = serde_json::from_slice(&bytes).expect("stix bundle");
    validate_stix_bundle(&stix).expect("valid STIX 2.1 bundle");

    let uri = format!("/api/v1/analyses/{}/events?limit=2", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let page: serde_json::Value = serde_json::from_slice(&bytes).expect("events page");
    let first_page = page["items"].as_array().expect("items").clone();
    assert_eq!(first_page.len(), 2);
    assert!(page["next_cursor"].is_string());
    assert!(first_page[0].get("id").is_some());

    let uri = format!("/api/v1/analyses/{}/api-calls?limit=1", created.id);
    let (status, _, bytes) = send(&harness.app, authenticated_get(&uri)).await;
    assert_eq!(status, StatusCode::OK);
    let page: serde_json::Value = serde_json::from_slice(&bytes).expect("api calls page");
    assert!(!page["items"].as_array().expect("items").is_empty());
    assert_eq!(page["items"][0]["source"], "frida");

    let runs = std::fs::read_dir(hypervisor.runs_root()).expect("runs root");
    assert_eq!(
        runs.count(),
        0,
        "handler must remove the per-run directory after cleanup"
    );
}

fn bash_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 4);
    for byte in bytes {
        output.push_str(&format!("\\x{byte:02x}"));
    }
    output
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0_u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.push(1);
    body.push(0);
    let sni_bytes = sni.as_bytes();
    let mut server_name = vec![0x00];
    server_name.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    server_name.extend_from_slice(sni_bytes);
    let mut extension_data = Vec::new();
    extension_data.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    extension_data.extend_from_slice(&server_name);
    body.extend_from_slice(&((extension_data.len() + 4) as u16).to_be_bytes());
    body.extend_from_slice(&0_u16.to_be_bytes());
    body.extend_from_slice(&(extension_data.len() as u16).to_be_bytes());
    body.extend_from_slice(&extension_data);
    let mut handshake = vec![0x01, 0, 0, 0];
    handshake[1] = ((body.len() >> 16) & 0xff) as u8;
    handshake[2] = ((body.len() >> 8) & 0xff) as u8;
    handshake[3] = (body.len() & 0xff) as u8;
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}
