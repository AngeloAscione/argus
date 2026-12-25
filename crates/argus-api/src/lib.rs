//! HTTP API for ARGUS.
//!
//! The API validates uploads, stores samples in the blob store, creates queued
//! analyses, and exposes status/cancel endpoints. It never invokes QEMU directly.

use argus_domain::{
    Analysis, AnalysisId, AnalysisRepository, AnalysisStatus, ArtifactRecord, AuditLogRecord,
    AuthScope, BlobStore, ImageRecord, SampleRecord, SampleSha256, StoreError, hash_api_key,
};
use axum::extract::{DefaultBodyLimit, Extension, Multipart, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
enum ApiAuthMode {
    Static { key: Arc<str> },
    Database,
}

#[derive(Clone, Default)]
pub(crate) struct ApiMetrics {
    requests: Arc<AtomicU64>,
    request_errors: Arc<AtomicU64>,
    rate_limited: Arc<AtomicU64>,
    analyses_submitted: Arc<AtomicU64>,
}

impl ApiMetrics {
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

struct RateWindow {
    started: Instant,
    count: u32,
}

struct RateLimiter {
    windows: BTreeMap<String, RateWindow>,
}

impl RateLimiter {
    fn check(&mut self, key: &str, limit: u32) -> bool {
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        self.windows
            .retain(|_, entry| now.duration_since(entry.started) < window);
        let entry = self.windows.entry(key.to_string()).or_insert(RateWindow {
            started: now,
            count: 0,
        });
        if entry.count >= limit {
            false
        } else {
            entry.count += 1;
            true
        }
    }
}

/// Authenticated caller context attached to protected requests.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Stable key/actor identifier.
    pub key_id: String,
    /// Display actor (key prefix or `dev`).
    pub actor: String,
    /// Granted scopes.
    pub scopes: BTreeSet<AuthScope>,
}

impl AuthContext {
    /// Returns true when the caller has the requested scope.
    pub fn has(&self, scope: AuthScope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Request correlation identifier.
#[derive(Debug, Clone)]
pub struct RequestId(pub String);

/// Shared state for the HTTP API.
#[derive(Clone)]
pub struct ApiState {
    repository: Arc<dyn AnalysisRepository>,
    blobs: Arc<dyn BlobStore>,
    auth: ApiAuthMode,
    rate_limit_per_minute: u32,
    rate_limiter: Arc<Mutex<RateLimiter>>,
    allow_sample_download: bool,
    web_dir: PathBuf,
    max_sample_bytes: u64,
    uploads_dir: PathBuf,
    default_profile: String,
    profiles: Arc<BTreeSet<String>>,
    metrics: ApiMetrics,
}

impl ApiState {
    /// Creates API state with a static development API key (all scopes).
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
            auth: ApiAuthMode::Static {
                key: Arc::from(api_key.into()),
            },
            rate_limit_per_minute: 0,
            rate_limiter: Arc::new(Mutex::new(RateLimiter {
                windows: BTreeMap::new(),
            })),
            allow_sample_download: false,
            web_dir: PathBuf::from(argus_config::DEFAULT_WEB_DIR),
            max_sample_bytes,
            uploads_dir: uploads_dir.into(),
            default_profile: default_profile.into(),
            profiles: Arc::new(profiles.into_iter().collect()),
            metrics: ApiMetrics::default(),
        }
    }

    /// Switches authentication to hashed API keys stored in the repository.
    pub fn with_database_auth(mut self) -> Self {
        self.auth = ApiAuthMode::Database;
        self
    }

    /// Configures per-key request rate limiting (0 disables it).
    pub fn with_rate_limit(mut self, per_minute: u32) -> Self {
        self.rate_limit_per_minute = per_minute;
        self
    }

    /// Enables or disables raw sample artifact downloads.
    pub fn with_sample_download(mut self, allow: bool) -> Self {
        self.allow_sample_download = allow;
        self
    }

    /// Configures the built static web UI directory.
    pub fn with_web_dir(mut self, web_dir: impl Into<PathBuf>) -> Self {
        self.web_dir = web_dir.into();
        self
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
        .route(
            "/admin/images",
            get(list_admin_images).post(add_admin_image),
        )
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
        .route("/", get(ui_root))
        .route("/ui", get(ui_index))
        .route("/ui/", get(ui_index))
        .route("/ui/{*path}", get(ui_asset))
        .nest("/api/v1", protected)
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_id_middleware,
        ))
        .with_state(state)
}

/// Builds the internal Prometheus metrics router.
pub fn metrics_router(state: ApiState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_endpoint))
        .with_state(state)
}

async fn openapi_spec() -> Json<OpenApiDocument> {
    Json(ApiDoc::openapi())
}

async fn ui_root() -> Redirect {
    Redirect::to("/ui/")
}

async fn ui_index(State(state): State<ApiState>) -> Response {
    serve_ui_file(&state.web_dir, "index.html").await
}

async fn ui_asset(State(state): State<ApiState>, Path(path): Path<String>) -> Response {
    serve_ui_file(&state.web_dir, &path).await
}

async fn serve_ui_file(web_dir: &std::path::Path, relative: &str) -> Response {
    let mut safe = std::path::PathBuf::new();
    for component in std::path::Path::new(relative).components() {
        match component {
            std::path::Component::Normal(part) => safe.push(part),
            _ => return ui_not_found(),
        }
    }
    if safe.as_os_str().is_empty() {
        return ui_not_found();
    }
    let path = web_dir.join(&safe);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(_) => return ui_not_found(),
    };
    let content_type = match path.extension().and_then(|value| value.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        _ => "application/octet-stream",
    };
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

fn ui_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        "ARGUS web UI assets are not installed",
    )
        .into_response()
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
    let mut checks = BTreeMap::new();
    if let Err(error) = state.repository.ping().await {
        tracing::error!(%error, "repository readiness check failed");
        return Err(ApiError::service_unavailable(
            "not_ready",
            "repository check failed",
        ));
    }
    checks.insert("repository".to_string(), "ok".to_string());
    if let Err(error) = state.blobs.ping().await {
        tracing::error!(%error, "blob store readiness check failed");
        return Err(ApiError::service_unavailable(
            "not_ready",
            "blob_store check failed",
        ));
    }
    checks.insert("blob_store".to_string(), "ok".to_string());
    Ok(Json(ReadyResponse {
        status: "ready".into(),
        checks,
    }))
}

async fn request_id_middleware(
    State(state): State<ApiState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
        .map(str::to_string)
        .unwrap_or_else(|| AnalysisId::generate().to_string());
    request
        .extensions_mut()
        .insert(RequestId(request_id.clone()));
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let mut response = next.run(request).await;
    ApiMetrics::inc(&state.metrics.requests);
    if response.status().is_client_error() || response.status().is_server_error() {
        ApiMetrics::inc(&state.metrics.request_errors);
    }
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    tracing::info!(%request_id, %method, %path, status = response.status().as_u16(), "api request");
    response
}

async fn require_api_key(
    State(state): State<ApiState>,
    mut request: axum::extract::Request,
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

    let context = match &state.auth {
        ApiAuthMode::Static { key } => {
            let matches: bool = provided.as_bytes().ct_eq(key.as_bytes()).into();
            if !matches {
                return Err(ApiError::unauthorized(
                    "invalid_api_key",
                    "the supplied API key is not valid",
                ));
            }
            AuthContext {
                key_id: "dev".into(),
                actor: "dev".into(),
                scopes: [AuthScope::Submit, AuthScope::Read, AuthScope::Admin]
                    .into_iter()
                    .collect(),
            }
        }
        ApiAuthMode::Database => {
            let hash = hash_api_key(provided);
            let record = state
                .repository
                .get_api_key_by_hash(&hash)
                .await?
                .ok_or_else(|| {
                    ApiError::unauthorized("invalid_api_key", "the supplied API key is not valid")
                })?;
            if !record.is_active(OffsetDateTime::now_utc()) {
                return Err(ApiError::unauthorized(
                    "invalid_api_key",
                    "the supplied API key is expired or revoked",
                ));
            }
            let mut scopes = BTreeSet::new();
            for raw in &record.scopes {
                let scope = AuthScope::from_str(raw)
                    .map_err(|_| ApiError::internal("stored API key has an invalid scope"))?;
                scopes.insert(scope);
            }
            AuthContext {
                key_id: record.id,
                actor: record.key_prefix,
                scopes,
            }
        }
    };

    let allowed = {
        let mut limiter = state
            .rate_limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limiter.check(&context.key_id, state.rate_limit_per_minute)
    };
    if !allowed {
        ApiMetrics::inc(&state.metrics.rate_limited);
        let mut response =
            ApiError::too_many_requests("rate_limited", "rate limit exceeded for this API key")
                .into_response();
        response
            .headers_mut()
            .insert("retry-after", HeaderValue::from_static("60"));
        return Ok(response);
    }
    request.extensions_mut().insert(context);
    Ok(next.run(request).await)
}

fn require_scope(auth: &AuthContext, scope: AuthScope) -> Result<(), ApiError> {
    if auth.has(scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "insufficient_scope",
            format!("the API key lacks the `{scope}` scope"),
        ))
    }
}

fn request_id_from(request_id: Option<&RequestId>) -> Option<String> {
    request_id.map(|value| value.0.clone())
}

async fn write_audit(
    state: &ApiState,
    actor: Option<&str>,
    action: &str,
    resource: Option<String>,
    request_id: Option<&RequestId>,
) {
    let entry = AuditLogRecord {
        actor: actor.map(str::to_string),
        action: action.to_string(),
        resource,
        request_id: request_id_from(request_id),
        created_at: OffsetDateTime::now_utc(),
    };
    if let Err(error) = state.repository.insert_audit_log(&entry).await {
        tracing::warn!(%error, action, "failed to persist audit log");
    }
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
    Extension(auth): Extension<AuthContext>,
    Extension(request_id): Extension<RequestId>,
    mut multipart: Multipart,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Submit)?;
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
    ApiMetrics::inc(&state.metrics.analyses_submitted);
    write_audit(
        &state,
        Some(&auth.actor),
        "submit",
        Some(format!("analysis:{}", analysis.id)),
        Some(&request_id),
    )
    .await;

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
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListQuery>,
) -> Result<Json<AnalysisListResponse>, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
) -> Result<Json<AnalysisResponse>, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Extension(request_id): Extension<RequestId>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Submit)?;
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
    write_audit(
        &state,
        Some(&auth.actor),
        "cancel",
        Some(format!("analysis:{id}")),
        Some(&request_id),
    )
    .await;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventPageResponse>, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventPageResponse>, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Path(raw_id): Path<String>,
) -> Result<Json<ArtifactListResponse>, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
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
    Extension(auth): Extension<AuthContext>,
    Extension(request_id): Extension<RequestId>,
    Path((raw_id, kind)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    require_scope(&auth, AuthScope::Read)?;
    let id = parse_analysis_id(&raw_id)?;
    validate_artifact_kind(&kind)?;
    if kind == "sample" && !state.allow_sample_download {
        return Err(ApiError::forbidden(
            "sample_download_disabled",
            "raw sample downloads are disabled by configuration",
        ));
    }
    let artifact = find_artifact(&state, id, &kind)
        .await?
        .ok_or_else(|| ApiError::not_found("artifact_not_found", "artifact does not exist"))?;
    write_audit(
        &state,
        Some(&auth.actor),
        "download",
        Some(format!("analysis:{id}:artifact:{kind}")),
        Some(&request_id),
    )
    .await;
    artifact_response(&state, &artifact).await
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/images",
    responses(
        (status = 200, description = "Registered images", body = ImageListResponse),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 403, description = "Admin scope required", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "admin"
)]
async fn list_admin_images(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ImageListResponse>, ApiError> {
    require_scope(&auth, AuthScope::Admin)?;
    let items = state
        .repository
        .list_images()
        .await?
        .into_iter()
        .map(ImageResponse::from)
        .collect();
    Ok(Json(ImageListResponse { items }))
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/images",
    request_body = AddImageRequest,
    responses(
        (status = 200, description = "Image registered", body = ImageResponse),
        (status = 400, description = "Invalid image metadata", body = ProblemDetails),
        (status = 401, description = "Missing or invalid API key", body = ProblemDetails),
        (status = 403, description = "Admin scope required", body = ProblemDetails)
    ),
    security(("bearer_auth" = [])),
    tag = "admin"
)]
async fn add_admin_image(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
    Extension(request_id): Extension<RequestId>,
    Json(body): Json<AddImageRequest>,
) -> Result<Json<ImageResponse>, ApiError> {
    require_scope(&auth, AuthScope::Admin)?;
    if !state.profiles.contains(&body.profile) {
        return Err(ApiError::bad_request(
            "invalid_profile",
            "image profile is not configured",
        ));
    }
    if body.image_id.trim().is_empty() || body.image_id.len() > 128 {
        return Err(ApiError::bad_request(
            "invalid_image_id",
            "image_id must be 1..=128 characters",
        ));
    }
    let sha256 = SampleSha256::parse(&body.sha256)
        .map_err(|_| ApiError::bad_request("invalid_sha256", "sha256 is not a valid digest"))?;
    let image = ImageRecord {
        profile: body.profile,
        image_id: body.image_id,
        sha256,
        created_at: OffsetDateTime::now_utc(),
    };
    state.repository.insert_image(&image).await?;
    write_audit(
        &state,
        Some(&auth.actor),
        "admin_image_add",
        Some(format!("image:{}:{}", image.profile, image.image_id)),
        Some(&request_id),
    )
    .await;
    Ok(Json(ImageResponse::from(image)))
}

async fn metrics_endpoint(State(state): State<ApiState>) -> Response {
    let queue_depth = state.repository.queue_depth().await.unwrap_or(0);
    let body = format!(
        "# HELP argus_requests_total HTTP requests handled.\n# TYPE argus_requests_total counter\nargus_requests_total {}\n# HELP argus_request_errors_total HTTP 4xx/5xx responses.\n# TYPE argus_request_errors_total counter\nargus_request_errors_total {}\n# HELP argus_rate_limited_total Rate-limited requests.\n# TYPE argus_rate_limited_total counter\nargus_rate_limited_total {}\n# HELP argus_analyses_submitted_total Accepted submissions.\n# TYPE argus_analyses_submitted_total counter\nargus_analyses_submitted_total {}\n# HELP argus_queue_depth Queued analyses in PostgreSQL.\n# TYPE argus_queue_depth gauge\nargus_queue_depth {}\n",
        state.metrics.requests.load(Ordering::Relaxed),
        state.metrics.request_errors.load(Ordering::Relaxed),
        state.metrics.rate_limited.load(Ordering::Relaxed),
        state.metrics.analyses_submitted.load(Ordering::Relaxed),
        queue_depth,
    );
    let mut response = body.into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4"),
    );
    response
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
    checks: BTreeMap<String, String>,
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

/// Request to register a golden image.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AddImageRequest {
    /// Guest profile name.
    pub profile: String,
    /// Verified image identifier.
    pub image_id: String,
    /// Lowercase SHA-256 of the golden image.
    pub sha256: String,
}

/// API representation of a registered image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ImageResponse {
    /// Guest profile.
    pub profile: String,
    /// Image identifier.
    pub image_id: String,
    /// Image SHA-256.
    #[schema(value_type = String)]
    pub sha256: SampleSha256,
    /// Registration timestamp.
    #[serde(with = "rfc3339")]
    #[schema(value_type = String)]
    pub created_at: OffsetDateTime,
}

impl From<ImageRecord> for ImageResponse {
    fn from(image: ImageRecord) -> Self {
        Self {
            profile: image.profile,
            image_id: image.image_id,
            sha256: image.sha256,
            created_at: image.created_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
struct ImageListResponse {
    items: Vec<ImageResponse>,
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

    fn forbidden(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            detail: detail.into(),
        }
    }

    fn too_many_requests(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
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
        list_admin_images,
        add_admin_image,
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
        AddImageRequest,
        ImageResponse,
        ImageListResponse,
        ProblemDetails,
        HealthResponse,
        ReadyResponse
    )),
    modifiers(&SecurityAddon),
    tags(
        (name = "analyses", description = "Sample submission and analysis lifecycle"),
        (name = "admin", description = "Administrative image metadata"),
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
