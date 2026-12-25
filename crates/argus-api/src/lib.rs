//! HTTP API for ARGUS.
//!
//! The API validates uploads, stores samples in the blob store, creates queued
//! analyses, and exposes status/cancel endpoints. It never invokes QEMU directly.

use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ArtifactRecord, BlobStore,
    SampleRecord, SampleSha256, StoreError,
};
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;
use thiserror::Error;
use time::OffsetDateTime;
use time::serde::rfc3339;
use tokio::io::AsyncWriteExt;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

/// Shared state for the HTTP API.
#[derive(Clone)]
pub struct ApiState {
    repository: Arc<dyn AnalysisRepository>,
    blobs: Arc<dyn BlobStore>,
    api_key: Arc<str>,
    max_sample_bytes: u64,
    uploads_dir: PathBuf,
    default_profile: String,
    profiles: Arc<BTreeSet<String>>,
}

impl ApiState {
    /// Creates API state with required dependencies and guest profiles.
    pub fn new(
        repository: Arc<dyn AnalysisRepository>,
        blobs: Arc<dyn BlobStore>,
        api_key: impl Into<String>,
        max_sample_bytes: u64,
        uploads_dir: impl Into<PathBuf>,
        default_profile: impl Into<String>,
        profiles: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            repository,
            blobs,
            api_key: Arc::from(api_key.into()),
            max_sample_bytes,
            uploads_dir: uploads_dir.into(),
            default_profile: default_profile.into(),
            profiles: Arc::new(profiles.into_iter().collect()),
        }
    }
}

/// Builds the Axum router for ARGUS API v1.
pub fn router(state: ApiState) -> Router {
    let body_limit = usize::try_from(state.max_sample_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(64 * 1024);

    let protected = Router::new()
        .route("/analyses", get(list_analyses).post(create_analysis))
        .route("/analyses/{id}", get(get_analysis))
        .route("/analyses/{id}/cancel", post(cancel_analysis))
        .route("/analyses/{id}/report", get(get_report))
        .route("/analyses/{id}/events", get(list_events))
        .route("/analyses/{id}/api-calls", get(list_api_calls))
        .route("/analyses/{id}/network", get(get_network))
        .route("/analyses/{id}/stix", get(get_stix))
        .route("/analyses/{id}/artifacts", get(list_analysis_artifacts))
        .route(
            "/analyses/{id}/artifacts/{kind}",
            get(get_analysis_artifact),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/openapi.json", get(openapi_spec))
        .nest("/api/v1", protected)
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state)
}

async fn openapi_spec() -> Json<OpenApiDocument> {
    Json(ApiDoc::openapi())
}

#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "Service is alive", body = HealthResponse)),
    tag = "health"
)]
async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

#[utoipa::path(
    get,
    path = "/readyz",
    responses(
        (status = 200, description = "Service is ready", body = ReadyResponse),
        (status = 503, description = "Dependency unavailable", body = ProblemDetails)
    ),
    tag = "health"
)]
async fn readyz(State(state): State<ApiState>) -> Result<Json<ReadyResponse>, ApiError> {
    if let Err(error) = state.repository.ping().await {
        tracing::error!(%error, "repository readiness check failed");
        return Err(ApiError::service_unavailable(
            "not_ready",
            "repository is unavailable",
        ));
    }
    if let Err(error) = state.blobs.ping().await {
        tracing::error!(%error, "blob store readiness check failed");
        return Err(ApiError::service_unavailable(
            "not_ready",
            "blob store is unavailable",
        ));
    }
    Ok(Json(ReadyResponse {
        status: "ready".into(),
    }))
}

async fn require_api_key(
    State(state): State<ApiState>,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, ApiError> {
    let provided = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let Some(provided) = provided else {
        return Err(ApiError::unauthorized(
            "missing_api_key",
            "a Bearer API key is required",
        ));
    };

    let matches: bool = provided.as_bytes().ct_eq(state.api_key.as_bytes()).into();
    if !matches {
        return Err(ApiError::unauthorized(
            "invalid_api_key",
            "the supplied API key is not valid",
        ));
    }

    Ok(next.run(request).await)
}

#[utoipa::path(
    post,
    path = "/api/v1/analyses",
    request_body(content = String, content_type = "multipart/form-data"),
    responses(
        (status = 202, description = "Analysis accepted and queued", body = AnalysisResponse),
        (status = 400, description = "Invalid request", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 413, description = "Sample exceeds size limit", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn create_analysis(
    State(state): State<ApiState>,
    mut multipart: Multipart,
) -> Result<Response, ApiError> {
    tokio::fs::create_dir_all(&state.uploads_dir)
        .await
        .map_err(|error| {
            tracing::error!(%error, "cannot create upload directory");
            ApiError::internal("cannot prepare upload storage")
        })?;

    let mut uploaded: Option<UploadedField> = None;
    let mut requested_profile: Option<String> = None;
    let mut requested_network_mode: Option<String> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|error| ApiError::bad_request("invalid_multipart", error.to_string()))?
    {
        match field.name() {
            Some("profile") => {
                let value = field
                    .text()
                    .await
                    .map_err(|error| ApiError::bad_request("invalid_profile", error.to_string()))?;
                let value = value.trim().to_string();
                if value.is_empty() {
                    return Err(ApiError::bad_request(
                        "invalid_profile",
                        "profile must not be empty",
                    ));
                }
                requested_profile = Some(value);
            }
            Some("network_mode") => {
                let value = field.text().await.map_err(|error| {
                    ApiError::bad_request("invalid_network_mode", error.to_string())
                })?;
                let value = value.trim().to_string();
                if value != "isolated" && value != "simulated" {
                    return Err(ApiError::bad_request(
                        "invalid_network_mode",
                        "network_mode must be `isolated` or `simulated`",
                    ));
                }
                requested_network_mode = Some(value);
            }
            Some("file") => {
                if uploaded.is_some() {
                    return Err(ApiError::bad_request(
                        "duplicate_file",
                        "only one `file` field is allowed",
                    ));
                }

                let filename = field
                    .file_name()
                    .map(sanitize_display_filename)
                    .unwrap_or_else(|| "sample.bin".to_string());
                let content_type = field.content_type().map(ToOwned::to_owned);

                let temp = NamedTempFile::new_in(&state.uploads_dir).map_err(|error| {
                    tracing::error!(%error, "cannot create temp upload");
                    ApiError::internal("cannot prepare upload storage")
                })?;
                let std_file = temp.as_file().try_clone().map_err(|error| {
                    tracing::error!(%error, "cannot clone temp upload handle");
                    ApiError::internal("cannot prepare upload storage")
                })?;
                let mut file = tokio::fs::File::from_std(std_file);

                let mut total: u64 = 0;
                while let Some(chunk) = field.chunk().await.map_err(|error| {
                    ApiError::bad_request("invalid_multipart", error.to_string())
                })? {
                    total = total.checked_add(chunk.len() as u64).ok_or_else(|| {
                        ApiError::payload_too_large("sample exceeds the configured size limit")
                    })?;
                    if total > state.max_sample_bytes {
                        return Err(ApiError::payload_too_large(
                            "sample exceeds the configured size limit",
                        ));
                    }
                    file.write_all(&chunk).await.map_err(|error| {
                        tracing::error!(%error, "cannot write temp upload");
                        ApiError::internal("cannot store uploaded sample")
                    })?;
                }

                file.flush().await.map_err(|error| {
                    tracing::error!(%error, "cannot flush temp upload");
                    ApiError::internal("cannot store uploaded sample")
                })?;
                file.sync_all().await.map_err(|error| {
                    tracing::error!(%error, "cannot sync temp upload");
                    ApiError::internal("cannot store uploaded sample")
                })?;
                drop(file);

                if total == 0 {
                    return Err(ApiError::bad_request(
                        "empty_sample",
                        "the uploaded sample is empty",
                    ));
                }

                uploaded = Some(UploadedField {
                    temp,
                    filename,
                    content_type,
                });
            }
            _ => {
                let _ = field.bytes().await;
            }
        }
    }

    let Some(uploaded) = uploaded else {
        return Err(ApiError::bad_request(
            "missing_file",
            "multipart field `file` is required",
        ));
    };

    let profile = requested_profile.unwrap_or_else(|| state.default_profile.clone());
    if !state.profiles.contains(&profile) {
        return Err(ApiError::bad_request(
            "invalid_profile",
            format!("unknown guest profile '{profile}'"),
        ));
    }

    let stored = state.blobs.put_file(uploaded.temp.path()).await?;
    drop(uploaded.temp);

    let now = OffsetDateTime::now_utc();
    let sample = SampleRecord {
        sha256: stored.sha256.clone(),
        size_bytes: stored.size_bytes,
        original_filename: uploaded.filename,
        content_type: uploaded.content_type,
        created_at: now,
    };
    let analysis = Analysis {
        id: AnalysisId::generate(),
        sample_sha256: stored.sha256,
        status: AnalysisStatus::Queued,
        profile,
        image_id: None,
        network_mode: requested_network_mode.unwrap_or_else(|| "isolated".into()),
        attempts: 0,
        worker_id: None,
        lease_expires_at: None,
        cancel_requested_at: None,
        created_at: now,
        started_at: None,
        finished_at: None,
        error_code: None,
        error_message: None,
    };

    state.repository.create_analysis(&sample, &analysis).await?;

    let dto = AnalysisResponse::from(analysis);
    let location = format!("/api/v1/analyses/{}", dto.id);
    let mut response = (StatusCode::ACCEPTED, Json(dto)).into_response();
    response.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(&location)
            .map_err(|_| ApiError::internal("cannot build Location header"))?,
    );
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses",
    params(
        ("limit" = Option<u32>, Query, description = "Page size, 1..=100"),
        ("cursor" = Option<String>, Query, description = "Cursor returned by the previous page"),
        ("status" = Option<String>, Query, description = "Lifecycle status filter")
    ),
    responses(
        (status = 200, description = "Analysis page", body = AnalysisListResponse),
        (status = 400, description = "Invalid cursor or status", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn list_analyses(
    State(state): State<ApiState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<AnalysisListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(20).clamp(1, 100);
    let cursor = match query.cursor.as_deref() {
        Some(raw) => Some(
            AnalysisId::from_str(raw)
                .map_err(|_| ApiError::bad_request("invalid_cursor", "cursor is not a valid id"))?,
        ),
        None => None,
    };
    let status =
        match query.status.as_deref() {
            Some(raw) => Some(AnalysisStatus::from_str(raw).map_err(|_| {
                ApiError::bad_request("invalid_status", "status filter is not valid")
            })?),
            None => None,
        };

    let analyses = state
        .repository
        .list_analyses(limit, cursor, status)
        .await?;
    let next_cursor = if analyses.len() == limit as usize {
        analyses.last().map(|analysis| analysis.id.to_string())
    } else {
        None
    };
    let items = analyses.into_iter().map(AnalysisResponse::from).collect();
    Ok(Json(AnalysisListResponse { items, next_cursor }))
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 200, description = "Analysis state", body = AnalysisResponse),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn get_analysis(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Json<AnalysisResponse>, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let analysis = state
        .repository
        .get_analysis(id)
        .await?
        .ok_or_else(|| ApiError::not_found("analysis_not_found", "analysis does not exist"))?;
    Ok(Json(AnalysisResponse::from(analysis)))
}

#[utoipa::path(
    post,
    path = "/api/v1/analyses/{id}/cancel",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 202, description = "Cancellation requested", body = AnalysisResponse),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis not found", body = ProblemDetails),
        (status = 409, description = "Analysis is terminal", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn cancel_analysis(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let analysis = state
        .repository
        .get_analysis(id)
        .await?
        .ok_or_else(|| ApiError::not_found("analysis_not_found", "analysis does not exist"))?;
    if analysis.is_terminal() {
        return Err(ApiError::conflict(
            "analysis_terminal",
            "analysis is already in a terminal state",
        ));
    }

    state
        .repository
        .request_cancel(id, OffsetDateTime::now_utc())
        .await?;
    let updated = state
        .repository
        .get_analysis(id)
        .await?
        .ok_or_else(|| ApiError::not_found("analysis_not_found", "analysis does not exist"))?;
    Ok((StatusCode::ACCEPTED, Json(AnalysisResponse::from(updated))).into_response())
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/report",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 200, description = "Bounded report JSON", body = String, content_type = "application/json"),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or report not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn get_report(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let artifact = find_artifact(&state, id, "report").await?.ok_or_else(|| {
        ApiError::not_found("report_not_found", "analysis report is not available")
    })?;
    artifact_response(&state, &artifact).await
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/events",
    params(
        ("id" = String, Path, description = "Analysis UUIDv7"),
        ("limit" = Option<u32>, Query, description = "Page size, 1..=200"),
        ("cursor" = Option<String>, Query, description = "Event id cursor from previous page")
    ),
    responses(
        (status = 200, description = "Paginated normalized events", body = EventPageResponse),
        (status = 400, description = "Invalid id or cursor", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or events artifact not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn list_events(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventPageResponse>, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let events = load_events(&state, id).await?;
    Ok(Json(paginate_events(events, &query, None)?))
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/api-calls",
    params(
        ("id" = String, Path, description = "Analysis UUIDv7"),
        ("limit" = Option<u32>, Query, description = "Page size, 1..=200"),
        ("cursor" = Option<String>, Query, description = "Event id cursor from previous page")
    ),
    responses(
        (status = 200, description = "Paginated Frida API events", body = EventPageResponse),
        (status = 400, description = "Invalid id or cursor", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or events artifact not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn list_api_calls(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventPageResponse>, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let events = load_events(&state, id).await?;
    Ok(Json(paginate_events(events, &query, Some("frida"))?))
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/network",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 200, description = "Parsed network summary", body = Object, content_type = "application/json"),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or network artifact not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn get_network(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let artifact = find_artifact(&state, id, "network").await?.ok_or_else(|| {
        ApiError::not_found(
            "network_not_found",
            "analysis network summary is not available",
        )
    })?;
    artifact_response(&state, &artifact).await
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/stix",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 200, description = "STIX 2.1 bundle", body = Object, content_type = "application/stix+json;version=2.1"),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or STIX artifact not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn get_stix(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    let artifact = find_artifact(&state, id, "stix").await?.ok_or_else(|| {
        ApiError::not_found("stix_not_found", "analysis STIX bundle is not available")
    })?;
    artifact_response(&state, &artifact).await
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/artifacts",
    params(("id" = String, Path, description = "Analysis UUIDv7")),
    responses(
        (status = 200, description = "Artifact manifest", body = ArtifactListResponse),
        (status = 400, description = "Invalid id", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn list_analysis_artifacts(
    State(state): State<ApiState>,
    Path(raw_id): Path<String>,
) -> Result<Json<ArtifactListResponse>, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    ensure_analysis_exists(&state, id).await?;
    let artifacts = state.repository.list_artifacts(id).await?;
    Ok(Json(ArtifactListResponse {
        items: artifacts.into_iter().map(ArtifactResponse::from).collect(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/analyses/{id}/artifacts/{kind}",
    params(
        ("id" = String, Path, description = "Analysis UUIDv7"),
        ("kind" = String, Path, description = "Artifact kind")
    ),
    responses(
        (status = 200, description = "Artifact bytes", body = Vec<u8>),
        (status = 400, description = "Invalid id or artifact kind", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 404, description = "Analysis or artifact not found", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "analyses"
)]
async fn get_analysis_artifact(
    State(state): State<ApiState>,
    Path((raw_id, kind)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let id = parse_analysis_id(&raw_id)?;
    validate_artifact_kind(&kind)?;
    let artifact = find_artifact(&state, id, &kind)
        .await?
        .ok_or_else(|| ApiError::not_found("artifact_not_found", "artifact does not exist"))?;
    artifact_response(&state, &artifact).await
}

const MAX_EVENTS_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

async fn load_events(state: &ApiState, id: AnalysisId) -> Result<Vec<serde_json::Value>, ApiError> {
    let artifact = find_artifact(state, id, "events").await?.ok_or_else(|| {
        ApiError::not_found("events_not_found", "analysis events are not available")
    })?;
    if artifact.size_bytes > MAX_EVENTS_ARTIFACT_BYTES {
        return Err(ApiError::internal("events artifact exceeds API limit"));
    }
    let bytes = state.blobs.read_bytes(&artifact.sha256).await?;
    let mut events = Vec::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .map_err(|_| ApiError::internal("events artifact is malformed"))?;
        events.push(value);
    }
    Ok(events)
}

fn paginate_events(
    events: Vec<serde_json::Value>,
    query: &EventsQuery,
    default_source: Option<&str>,
) -> Result<EventPageResponse, ApiError> {
    let source = query.source.as_deref().or(default_source);
    let events: Vec<_> = events
        .into_iter()
        .filter(|event| {
            source.is_none_or(|source| {
                event.get("source").and_then(serde_json::Value::as_str) == Some(source)
            })
        })
        .filter(|event| {
            query.category.as_deref().is_none_or(|category| {
                event.get("category").and_then(serde_json::Value::as_str) == Some(category)
            })
        })
        .collect();
    let start = match query.cursor.as_deref() {
        Some(cursor) => events
            .iter()
            .position(|event| event.get("id").and_then(serde_json::Value::as_str) == Some(cursor))
            .map(|index| index + 1)
            .ok_or_else(|| {
                ApiError::bad_request("invalid_cursor", "cursor does not match an event")
            })?,
        None => 0,
    };
    let limit = usize::try_from(query.limit.unwrap_or(50).clamp(1, 200)).unwrap_or(200);
    let end = start.saturating_add(limit).min(events.len());
    let items: Vec<_> = events[start..end].to_vec();
    let next_cursor = if end < events.len() {
        items
            .last()
            .and_then(|item| item.get("id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    } else {
        None
    };
    Ok(EventPageResponse { items, next_cursor })
}

async fn ensure_analysis_exists(state: &ApiState, id: AnalysisId) -> Result<(), ApiError> {
    if state.repository.get_analysis(id).await?.is_none() {
        return Err(ApiError::not_found(
            "analysis_not_found",
            "analysis does not exist",
        ));
    }
    Ok(())
}

async fn find_artifact(
    state: &ApiState,
    id: AnalysisId,
    kind: &str,
) -> Result<Option<ArtifactRecord>, ApiError> {
    ensure_analysis_exists(state, id).await?;
    let artifacts = state.repository.list_artifacts(id).await?;
    Ok(artifacts.into_iter().find(|artifact| artifact.kind == kind))
}

async fn artifact_response(
    state: &ApiState,
    artifact: &ArtifactRecord,
) -> Result<Response, ApiError> {
    let bytes = state.blobs.read_bytes(&artifact.sha256).await?;
    let mut response = bytes.into_response();
    let content_type = artifact
        .content_type
        .as_deref()
        .and_then(|value| HeaderValue::from_str(value).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    Ok(response)
}

fn validate_artifact_kind(kind: &str) -> Result<(), ApiError> {
    let valid = !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_artifact_kind",
            "artifact kind is not valid",
        ));
    }
    Ok(())
}

fn parse_analysis_id(raw: &str) -> Result<AnalysisId, ApiError> {
    AnalysisId::from_str(raw)
        .map_err(|_| ApiError::bad_request("invalid_id", "analysis id is not valid"))
}

fn sanitize_display_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("sample.bin");
    let cleaned: String = base
        .chars()
        .filter(|character| !character.is_control())
        .take(255)
        .collect();
    if cleaned.trim().is_empty() {
        "sample.bin".to_string()
    } else {
        cleaned
    }
}

struct UploadedField {
    temp: NamedTempFile,
    filename: String,
    content_type: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
struct HealthResponse {
    status: String,
    version: String,
}

#[derive(Debug, Serialize, ToSchema)]
struct ReadyResponse {
    status: String,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    source: Option<String>,
    category: Option<String>,
}

/// Paginated normalized event response.
#[derive(Debug, Serialize, ToSchema)]
pub struct EventPageResponse {
    /// Event objects in stored order.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<serde_json::Value>,
    /// Cursor for the next page, when available.
    pub next_cursor: Option<String>,
}

/// API representation of an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AnalysisResponse {
    /// Analysis identifier.
    #[schema(value_type = String)]
    pub id: AnalysisId,
    /// Sample SHA-256.
    #[schema(value_type = String)]
    pub sample_sha256: SampleSha256,
    /// Current status.
    #[schema(value_type = String)]
    pub status: AnalysisStatus,
    /// Guest profile.
    pub profile: String,
    /// Guest image identifier, if assigned.
    pub image_id: Option<String>,
    /// Network isolation mode.
    pub network_mode: String,
    /// True if cancellation was requested.
    pub cancel_requested: bool,
    /// Creation timestamp in UTC.
    #[serde(with = "rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
    /// Start timestamp in UTC.
    #[serde(with = "rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub started_at: Option<OffsetDateTime>,
    /// Completion timestamp in UTC.
    #[serde(with = "rfc3339::option")]
    #[schema(value_type = Option<String>)]
    pub finished_at: Option<OffsetDateTime>,
    /// Machine-readable failure code.
    pub error_code: Option<String>,
    /// Human-readable failure message.
    pub error_message: Option<String>,
}

impl From<Analysis> for AnalysisResponse {
    fn from(analysis: Analysis) -> Self {
        Self {
            id: analysis.id,
            sample_sha256: analysis.sample_sha256,
            status: analysis.status,
            profile: analysis.profile,
            image_id: analysis.image_id,
            network_mode: analysis.network_mode,
            cancel_requested: analysis.cancel_requested_at.is_some(),
            created_at: analysis.created_at,
            started_at: analysis.started_at,
            finished_at: analysis.finished_at,
            error_code: analysis.error_code,
            error_message: analysis.error_message,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct AnalysisListResponse {
    items: Vec<AnalysisResponse>,
    next_cursor: Option<String>,
}

/// API representation of an immutable analysis artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ArtifactResponse {
    /// Artifact kind.
    pub kind: String,
    /// SHA-256 of artifact bytes.
    #[schema(value_type = String)]
    pub sha256: SampleSha256,
    /// Artifact size in bytes.
    pub size_bytes: u64,
    /// Content type, if known.
    pub content_type: Option<String>,
    /// True if the collector truncated the artifact.
    pub truncated: bool,
    /// Creation timestamp in UTC.
    #[serde(with = "rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

impl From<ArtifactRecord> for ArtifactResponse {
    fn from(artifact: ArtifactRecord) -> Self {
        Self {
            kind: artifact.kind,
            sha256: artifact.sha256,
            size_bytes: artifact.size_bytes,
            content_type: artifact.content_type,
            truncated: artifact.truncated,
            created_at: artifact.created_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct ArtifactListResponse {
    items: Vec<ArtifactResponse>,
}

/// RFC 9457-style API error.
#[derive(Debug, Error)]
#[error("{detail}")]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    detail: String,
}

impl ApiError {
    fn bad_request(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            detail: detail.into(),
        }
    }

    fn unauthorized(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code,
            detail: detail.into(),
        }
    }

    fn not_found(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code,
            detail: detail.into(),
        }
    }

    fn conflict(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code,
            detail: detail.into(),
        }
    }

    fn payload_too_large(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "sample_too_large",
            detail: detail.into(),
        }
    }

    fn service_unavailable(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            detail: detail.into(),
        }
    }

    fn internal(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            detail: detail.into(),
        }
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(message) => Self::not_found("not_found", message),
            StoreError::Conflict(message) => Self::conflict("conflict", message),
            StoreError::InvalidData(message) => Self::bad_request("invalid_data", message),
            StoreError::Backend(message) => {
                tracing::error!(%message, "storage backend error");
                Self::internal("storage backend error")
            }
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct ProblemDetails {
    #[serde(rename = "type")]
    problem_type: String,
    title: String,
    status: u16,
    detail: String,
    code: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let title = self.status.canonical_reason().unwrap_or("Error");
        let body = ProblemDetails {
            problem_type: "about:blank".into(),
            title: title.into(),
            status: self.status.as_u16(),
            detail: self.detail,
            code: self.code.into(),
        };
        (self.status, Json(body)).into_response()
    }
}

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut OpenApiDocument) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("API key")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "ARGUS API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Dynamic malware behavior analysis sandbox API"
    ),
    paths(
        create_analysis,
        list_analyses,
        get_analysis,
        cancel_analysis,
        get_report,
        list_events,
        list_api_calls,
        get_network,
        get_stix,
        list_analysis_artifacts,
        get_analysis_artifact,
        healthz,
        readyz
    ),
    components(schemas(
        AnalysisResponse,
        AnalysisListResponse,
        ArtifactResponse,
        ArtifactListResponse,
        EventPageResponse,
        ProblemDetails,
        HealthResponse,
        ReadyResponse
    )),
    modifiers(&SecurityAddon),
    tags(
        (name = "analyses", description = "Sample submission and analysis lifecycle"),
        (name = "health", description = "Liveness and readiness")
    )
)]
struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_is_reduced_to_safe_basename() {
        assert_eq!(sanitize_display_filename("../../evil.exe"), "evil.exe");
        assert_eq!(
            sanitize_display_filename("C:\\Users\\Public\\sample.exe"),
            "sample.exe"
        );
        assert_eq!(sanitize_display_filename(""), "sample.bin");
        assert_eq!(sanitize_display_filename("a\u{0000}b"), "ab");
    }
}
