use argus_api::{AnalysisResponse, ApiState, metrics_router, router};
use argus_config::{DEFAULT_PROFILE_LINUX, DEFAULT_PROFILE_WINDOWS};
use argus_domain::{
    AnalysisRepository, AnalysisStatus, ApiKeyRecord, ArtifactRecord, AuthScope, BlobStore,
    hash_api_key,
};
use argus_testkit::{MemoryBlobStore, MemoryRepository};
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;
use time::OffsetDateTime;
use tower::ServiceExt;

const API_KEY: &str = "test-api-key";

struct TestApp {
    app: Router,
    repo: Arc<MemoryRepository>,
    blobs: Arc<MemoryBlobStore>,
    _dir: TempDir,
}

fn test_app(max_sample_bytes: u64) -> TestApp {
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let state = ApiState::new(
        repo.clone(),
        blobs.clone(),
        API_KEY,
        max_sample_bytes,
        dir.path().join("uploads"),
        DEFAULT_PROFILE_LINUX,
        [
            DEFAULT_PROFILE_LINUX.to_string(),
            DEFAULT_PROFILE_WINDOWS.to_string(),
        ],
    );
    TestApp {
        app: router(state),
        repo,
        blobs,
        _dir: dir,
    }
}

fn test_app_with<F>(max_sample_bytes: u64, configure: F) -> TestApp
where
    F: FnOnce(ApiState) -> ApiState,
{
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let state = ApiState::new(
        repo.clone(),
        blobs.clone(),
        API_KEY,
        max_sample_bytes,
        dir.path().join("uploads"),
        DEFAULT_PROFILE_LINUX,
        [
            DEFAULT_PROFILE_LINUX.to_string(),
            DEFAULT_PROFILE_WINDOWS.to_string(),
        ],
    );
    TestApp {
        app: router(configure(state)),
        repo,
        blobs,
        _dir: dir,
    }
}

async fn insert_key(repo: &MemoryRepository, raw: &str, scopes: &[AuthScope]) {
    let now = OffsetDateTime::now_utc();
    repo.insert_api_key(&ApiKeyRecord {
        id: format!("key-{}", &raw[..raw.len().min(8)]),
        name: "test".into(),
        key_prefix: raw[..raw.len().min(12)].into(),
        key_hash: hash_api_key(raw),
        scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
        created_at: now,
        expires_at: None,
        revoked_at: None,
    })
    .await
    .expect("insert key");
}

fn get_request(uri: &str, key: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(key) = key {
        builder = builder.header(AUTHORIZATION, format!("Bearer {key}"));
    }
    builder.body(Body::empty()).expect("request")
}

fn post_request(uri: &str, key: Option<&str>, body: Body) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(key) = key {
        builder = builder.header(AUTHORIZATION, format!("Bearer {key}"));
    }
    builder.body(body).expect("request")
}

fn multipart_request(filename: &str, bytes: &[u8]) -> Request<Body> {
    multipart_request_with_profile(filename, bytes, None)
}

fn multipart_request_with_profile(
    filename: &str,
    bytes: &[u8],
    profile: Option<&str>,
) -> Request<Body> {
    multipart_request_with_options(filename, bytes, profile, None)
}

fn multipart_request_with_options(
    filename: &str,
    bytes: &[u8],
    profile: Option<&str>,
    network_mode: Option<&str>,
) -> Request<Body> {
    let boundary = "argus-test-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    if let Some(profile) = profile {
        body.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"profile\"\r\n\r\n{profile}"
            )
            .as_bytes(),
        );
    }
    if let Some(mode) = network_mode {
        body.extend_from_slice(
            format!(
                "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"network_mode\"\r\n\r\n{mode}"
            )
            .as_bytes(),
        );
    }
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
        .expect("request")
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

fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> T {
    serde_json::from_slice(bytes).expect("valid json")
}

#[tokio::test]
async fn api_requires_bearer_key_on_v1_routes() {
    let app = test_app(1024);

    let (status, _, bytes) = send(&app.app, get_request("/api/v1/analyses", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "missing_api_key");

    let (status, _, bytes) =
        send(&app.app, get_request("/api/v1/analyses", Some("wrong-key"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_api_key");

    let (status, _, bytes) = send(&app.app, get_request("/api/v1/analyses", Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = parse_json(&bytes);
    assert_eq!(list["items"].as_array().expect("items array").len(), 0);
}

#[tokio::test]
async fn openapi_spec_is_public_and_contains_v1_paths() {
    let app = test_app(1024);

    let (status, _, bytes) = send(&app.app, get_request("/api/v1/openapi.json", None)).await;
    assert_eq!(status, StatusCode::OK);
    let spec: serde_json::Value = parse_json(&bytes);
    assert_eq!(spec["info"]["title"], "ARGUS API");
    assert!(spec["paths"]["/api/v1/analyses"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/cancel"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/report"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/events"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/api-calls"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/network"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/stix"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/artifacts"].is_object());
    assert!(spec["paths"]["/api/v1/analyses/{id}/artifacts/{kind}"].is_object());
    assert!(spec["components"]["securitySchemes"]["bearer_auth"].is_object());
}

#[tokio::test]
async fn health_and_readiness_are_unauthenticated() {
    let app = test_app(1024);

    let (status, _, bytes) = send(&app.app, get_request("/healthz", None)).await;
    assert_eq!(status, StatusCode::OK);
    let health: serde_json::Value = parse_json(&bytes);
    assert_eq!(health["status"], "ok");

    let (status, _, bytes) = send(&app.app, get_request("/readyz", None)).await;
    assert_eq!(status, StatusCode::OK);
    let ready: serde_json::Value = parse_json(&bytes);
    assert_eq!(ready["status"], "ready");
}

#[tokio::test]
async fn upload_creates_queued_analysis_and_can_be_listed_fetched_and_cancelled() {
    let app = test_app(1024);
    let payload = b"hello-argus";
    let expected_sha = hex::encode(Sha256::digest(payload));

    let (status, headers, bytes) =
        send(&app.app, multipart_request("../../evil.exe", payload)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let location = headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("Location header")
        .to_string();

    let created: AnalysisResponse = parse_json(&bytes);
    assert_eq!(created.status, AnalysisStatus::Queued);
    assert_eq!(created.profile, DEFAULT_PROFILE_LINUX);
    assert_eq!(created.sample_sha256.as_str(), expected_sha);
    assert!(!created.cancel_requested);
    assert_eq!(location, format!("/api/v1/analyses/{}", created.id));

    let sample = app
        .repo
        .get_sample(&created.sample_sha256)
        .await
        .expect("sample lookup")
        .expect("sample exists");
    assert_eq!(sample.original_filename, "evil.exe");
    assert_eq!(sample.size_bytes, payload.len() as u64);
    assert!(
        app.blobs
            .exists(&created.sample_sha256)
            .await
            .expect("blob exists")
    );
    assert_eq!(
        app.blobs
            .read_bytes(&created.sample_sha256)
            .await
            .expect("blob bytes"),
        payload
    );

    let (status, _, bytes) = send(&app.app, get_request(&location, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    let fetched: AnalysisResponse = parse_json(&bytes);
    assert_eq!(fetched.id, created.id);

    let (status, _, bytes) = send(
        &app.app,
        get_request("/api/v1/analyses?status=queued&limit=10", Some(API_KEY)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = parse_json(&bytes);
    assert_eq!(list["items"].as_array().expect("items array").len(), 1);
    assert_eq!(list["items"][0]["id"], created.id.to_string());
    assert!(list["next_cursor"].is_null());

    let (status, _, bytes) = send(
        &app.app,
        post_request(
            &format!("/api/v1/analyses/{}/cancel", created.id),
            Some(API_KEY),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let cancelled: AnalysisResponse = parse_json(&bytes);
    assert!(cancelled.cancel_requested);

    let stored = app
        .repo
        .get_analysis(created.id)
        .await
        .expect("analysis lookup")
        .expect("analysis exists");
    assert!(stored.cancel_requested_at.is_some());
}

#[tokio::test]
async fn report_and_artifact_endpoints_serve_persisted_bytes() {
    let app = test_app(1024);
    let (status, _, bytes) = send(&app.app, multipart_request("sample.bin", b"sample")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);

    let (status, _, bytes) = send(
        &app.app,
        get_request(
            &format!("/api/v1/analyses/{}/report", created.id),
            Some(API_KEY),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "report_not_found");

    let report_bytes = br#"{"schema_version":"1.0","summary":{"event_count":0}}"#;
    let report_path = app._dir.path().join("report.json");
    std::fs::write(&report_path, report_bytes).expect("write report fixture");
    let stored = app
        .blobs
        .put_file(&report_path)
        .await
        .expect("store report blob");
    let artifact = ArtifactRecord {
        analysis_id: created.id,
        kind: "report".into(),
        sha256: stored.sha256,
        size_bytes: stored.size_bytes,
        content_type: Some("application/json".into()),
        truncated: false,
        created_at: OffsetDateTime::now_utc(),
    };
    app.repo
        .insert_artifact(&artifact)
        .await
        .expect("insert artifact");

    let (status, _, bytes) = send(
        &app.app,
        get_request(
            &format!("/api/v1/analyses/{}/artifacts", created.id),
            Some(API_KEY),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let manifest: serde_json::Value = parse_json(&bytes);
    assert_eq!(manifest["items"][0]["kind"], "report");
    assert_eq!(
        manifest["items"][0]["size_bytes"].as_u64(),
        Some(report_bytes.len() as u64)
    );

    let uri = format!("/api/v1/analyses/{}/report", created.id);
    let (status, headers, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(bytes.as_slice(), report_bytes.as_slice());

    let uri = format!("/api/v1/analyses/{}/artifacts/report", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes.as_slice(), report_bytes.as_slice());

    let uri = format!("/api/v1/analyses/{}/artifacts/bad.kind", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_artifact_kind");
}

#[tokio::test]
async fn upload_accepts_simulated_network_and_rejects_nat_or_unknown_mode() {
    let app = test_app(1024);
    let (status, _, bytes) = send(
        &app.app,
        multipart_request_with_options("sample.bin", b"sample", None, Some("simulated")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);
    assert_eq!(created.network_mode, "simulated");

    for mode in ["nat", "bogus"] {
        let (status, _, bytes) = send(
            &app.app,
            multipart_request_with_options("sample.bin", b"sample", None, Some(mode)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let problem: serde_json::Value = parse_json(&bytes);
        assert_eq!(problem["code"], "invalid_network_mode");
    }
}

#[tokio::test]
async fn upload_can_select_a_registered_profile_and_rejects_unknown_profiles() {
    let app = test_app(1024);

    let (status, _, bytes) = send(
        &app.app,
        multipart_request_with_profile("sample.bin", b"sample", Some(DEFAULT_PROFILE_WINDOWS)),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);
    assert_eq!(created.profile, DEFAULT_PROFILE_WINDOWS);

    let (status, _, bytes) = send(
        &app.app,
        multipart_request_with_profile("sample.bin", b"sample", Some("unknown-profile")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_profile");
}

#[tokio::test]
async fn upload_rejects_oversized_sample() {
    let app = test_app(4);
    let (status, headers, bytes) = send(&app.app, multipart_request("big.bin", b"12345")).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "sample_too_large");
    assert!(
        app.repo
            .list_analyses(10, None, None)
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn upload_rejects_empty_sample() {
    let app = test_app(1024);
    let (status, _, bytes) = send(&app.app, multipart_request("empty.bin", b"")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "empty_sample");
}

#[tokio::test]
async fn invalid_ids_and_filters_return_problem_details() {
    let app = test_app(1024);

    let (status, _, bytes) = send(
        &app.app,
        get_request("/api/v1/analyses/not-a-uuid", Some(API_KEY)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_id");

    let (status, _, bytes) = send(
        &app.app,
        get_request("/api/v1/analyses?status=bogus", Some(API_KEY)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_status");
}

#[tokio::test]
async fn events_are_paginated_and_network_stix_endpoints_serve_artifacts() {
    let app = test_app(1024);
    let (status, _, bytes) = send(&app.app, multipart_request("sample.bin", b"sample")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);

    let events_path = app._dir.path().join("events.ndjson");
    let events_bytes = concat!(
        r#"{"id":"e1","source":"network","category":"http"}"#,
        "\n",
        r#"{"id":"e2","source":"network","category":"dns"}"#,
        "\n",
        r#"{"id":"e3","source":"frida","category":"api"}"#,
        "\n"
    );
    std::fs::write(&events_path, events_bytes).expect("write events");
    let stored = app
        .blobs
        .put_file(&events_path)
        .await
        .expect("store events");
    app.repo
        .insert_artifact(&ArtifactRecord {
            analysis_id: created.id,
            kind: "events".into(),
            sha256: stored.sha256,
            size_bytes: stored.size_bytes,
            content_type: Some("application/x-ndjson".into()),
            truncated: false,
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("insert events");

    let uri = format!("/api/v1/analyses/{}/events?limit=2", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    let page: serde_json::Value = parse_json(&bytes);
    assert_eq!(page["items"].as_array().expect("items").len(), 2);
    assert_eq!(page["items"][0]["id"], "e1");
    assert_eq!(page["items"][1]["id"], "e2");
    assert_eq!(page["next_cursor"], "e2");

    let uri = format!("/api/v1/analyses/{}/events?limit=2&cursor=e2", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    let page: serde_json::Value = parse_json(&bytes);
    assert_eq!(page["items"].as_array().expect("items").len(), 1);
    assert_eq!(page["items"][0]["id"], "e3");
    assert!(page["next_cursor"].is_null());

    let uri = format!("/api/v1/analyses/{}/events?cursor=missing", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "invalid_cursor");

    let uri = format!("/api/v1/analyses/{}/api-calls", created.id);
    let (status, _, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    let page: serde_json::Value = parse_json(&bytes);
    assert_eq!(page["items"].as_array().expect("items").len(), 1);
    assert_eq!(page["items"][0]["id"], "e3");

    let network_path = app._dir.path().join("network.json");
    let network_bytes = br#"{"truncated":false,"dns":[],"http":[],"tls":[],"flows":[]}"#;
    std::fs::write(&network_path, network_bytes).expect("write network");
    let stored = app
        .blobs
        .put_file(&network_path)
        .await
        .expect("store network");
    app.repo
        .insert_artifact(&ArtifactRecord {
            analysis_id: created.id,
            kind: "network".into(),
            sha256: stored.sha256,
            size_bytes: stored.size_bytes,
            content_type: Some("application/json".into()),
            truncated: false,
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("insert network");
    let uri = format!("/api/v1/analyses/{}/network", created.id);
    let (status, headers, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(bytes.as_slice(), network_bytes.as_slice());

    let stix_path = app._dir.path().join("stix.json");
    let stix_bytes = br#"{"type":"bundle","id":"bundle--x","objects":[]}"#;
    std::fs::write(&stix_path, stix_bytes).expect("write stix");
    let stored = app.blobs.put_file(&stix_path).await.expect("store stix");
    app.repo
        .insert_artifact(&ArtifactRecord {
            analysis_id: created.id,
            kind: "stix".into(),
            sha256: stored.sha256,
            size_bytes: stored.size_bytes,
            content_type: Some("application/stix+json;version=2.1".into()),
            truncated: false,
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("insert stix");
    let uri = format!("/api/v1/analyses/{}/stix", created.id);
    let (status, headers, bytes) = send(&app.app, get_request(&uri, Some(API_KEY))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/stix+json;version=2.1")
    );
    assert_eq!(bytes.as_slice(), stix_bytes.as_slice());
}

#[tokio::test]
async fn database_auth_enforces_scopes_and_records_audit() {
    let app = test_app_with(1024, ApiState::with_database_auth);
    insert_key(&app.repo, "read-only-key-123456", &[AuthScope::Read]).await;
    insert_key(&app.repo, "admin-key-123456789", &[AuthScope::Admin]).await;

    let (status, headers, bytes) = send(&app.app, get_request("/api/v1/analyses", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "missing_api_key");
    assert!(headers.get("x-request-id").is_some());

    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/analyses")
        .header(AUTHORIZATION, "Bearer read-only-key-123456")
        .header("x-request-id", "req-read-submit")
        .header(CONTENT_TYPE, "multipart/form-data; boundary=x")
        .body(Body::empty())
        .expect("request");
    let (status, headers, bytes) = send(&app.app, request).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get("x-request-id").and_then(|v| v.to_str().ok()),
        Some("req-read-submit")
    );
    let problem: serde_json::Value = parse_json(&bytes);
    assert_eq!(problem["code"], "insufficient_scope");

    // Add submit+read key and upload with that key.
    insert_key(
        &app.repo,
        "submit-read-key-12345",
        &[AuthScope::Submit, AuthScope::Read],
    )
    .await;
    let boundary = "argus-test-boundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"s.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes(),
    );
    body.extend_from_slice(b"sample");
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/analyses")
        .header(AUTHORIZATION, "Bearer submit-read-key-12345")
        .header(
            CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(body))
        .expect("request");
    let (status, _, bytes) = send(&app.app, request).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);
    let audit = app.repo.audit_logs();
    assert!(audit.iter().any(|entry| {
        entry.action == "submit"
            && entry.resource.as_deref() == Some(&format!("analysis:{}", created.id))
            && entry.actor.is_some()
    }));

    let (status, _, bytes) = send(
        &app.app,
        get_request(
            &format!("/api/v1/analyses/{}", created.id),
            Some("submit-read-key-12345"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(parse_json::<AnalysisResponse>(&bytes).id == created.id);

    let (status, _, bytes) = send(
        &app.app,
        get_request("/api/v1/admin/images", Some("submit-read-key-12345")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        parse_json::<serde_json::Value>(&bytes)["code"],
        "insufficient_scope"
    );

    let (status, _, bytes) = send(
        &app.app,
        get_request("/api/v1/admin/images", Some("admin-key-123456789")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        parse_json::<serde_json::Value>(&bytes)["items"],
        serde_json::json!([])
    );

    let body = serde_json::json!({
        "profile": DEFAULT_PROFILE_LINUX,
        "image_id": "image-m7",
        "sha256": "a".repeat(64),
    });
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/admin/images")
        .header(AUTHORIZATION, "Bearer admin-key-123456789")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request");
    let (status, _, bytes) = send(&app.app, request).await;
    assert_eq!(status, StatusCode::OK);
    let image: serde_json::Value = parse_json(&bytes);
    assert_eq!(image["image_id"], "image-m7");
}

#[tokio::test]
async fn rate_limit_and_sample_download_guard_and_metrics_work() {
    let app = test_app_with(1024, |state| {
        state
            .with_database_auth()
            .with_rate_limit(1)
            .with_sample_download(false)
    });
    insert_key(&app.repo, "limited-key-1234567", &[AuthScope::Read]).await;

    let (status, _, _) = send(
        &app.app,
        get_request("/api/v1/analyses", Some("limited-key-1234567")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, bytes) = send(
        &app.app,
        get_request("/api/v1/analyses", Some("limited-key-1234567")),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        headers.get("retry-after").and_then(|v| v.to_str().ok()),
        Some("60")
    );
    assert_eq!(
        parse_json::<serde_json::Value>(&bytes)["code"],
        "rate_limited"
    );

    // Sample artifact download is blocked even for a valid read caller.
    let app = test_app_with(1024, |state| state.with_sample_download(false));
    let (status, _, bytes) = send(&app.app, multipart_request("sample.bin", b"sample")).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let created: AnalysisResponse = parse_json(&bytes);
    let sample_path = app._dir.path().join("sample-artifact.bin");
    std::fs::write(&sample_path, b"sample").expect("write sample");
    let stored = app
        .blobs
        .put_file(&sample_path)
        .await
        .expect("store sample");
    app.repo
        .insert_artifact(&ArtifactRecord {
            analysis_id: created.id,
            kind: "sample".into(),
            sha256: stored.sha256,
            size_bytes: stored.size_bytes,
            content_type: Some("application/octet-stream".into()),
            truncated: false,
            created_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("insert sample artifact");
    let (status, _, bytes) = send(
        &app.app,
        get_request(
            &format!("/api/v1/analyses/{}/artifacts/sample", created.id),
            Some(API_KEY),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        parse_json::<serde_json::Value>(&bytes)["code"],
        "sample_download_disabled"
    );

    let metrics_state = test_app(1024);
    let _ = metrics_state;
    let state = test_app_with(1024, |state| state);
    let metrics_app = metrics_router(ApiState::new(
        state.repo.clone(),
        state.blobs.clone(),
        API_KEY,
        1024,
        state._dir.path().join("uploads"),
        DEFAULT_PROFILE_LINUX,
        [DEFAULT_PROFILE_LINUX.to_string()],
    ));
    let (status, headers, bytes) = send(&metrics_app, get_request("/metrics", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4")
    );
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("argus_queue_depth"));
    assert!(text.contains("argus_requests_total"));
}

#[tokio::test]
async fn web_ui_assets_are_served_with_csp_and_path_traversal_is_rejected() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("pkg")).expect("pkg dir");
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><title>ARGUS</title>",
    )
    .expect("index");
    std::fs::write(
        dir.path().join("pkg/argus_web.js"),
        "export default function init() {}",
    )
    .expect("js");
    let repo = Arc::new(MemoryRepository::new());
    let blobs = Arc::new(MemoryBlobStore::new());
    let state = ApiState::new(
        repo,
        blobs,
        API_KEY,
        1024,
        dir.path().join("uploads"),
        DEFAULT_PROFILE_LINUX,
        [DEFAULT_PROFILE_LINUX.to_string()],
    )
    .with_web_dir(dir.path());
    let app = router(state);

    let (status, headers, bytes) = send(&app, get_request("/ui/", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    let csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("csp");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(bytes, b"<!doctype html><title>ARGUS</title>");

    let (status, headers, _) = send(&app, get_request("/ui/pkg/argus_web.js", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/javascript; charset=utf-8")
    );

    let (status, _, _) = send(&app, get_request("/ui/../Cargo.toml", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, headers, _) = send(&app, get_request("/", None)).await;
    assert!(status.is_redirection());
    assert_eq!(
        headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("/ui/")
    );
}
