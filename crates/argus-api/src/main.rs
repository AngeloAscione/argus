use argus_api::{ApiState, metrics_router, router};
use argus_config::ArgusConfig;
use argus_domain::BlobStore;
use argus_store::{LocalBlobStore, PostgresStore};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = ArgusConfig::load()?;
    let api_addr: SocketAddr = config.api_bind_addr.parse()?;

    let api_key = if config.auth.mode == "dev" {
        if !api_addr.ip().is_loopback() {
            return Err("auth.mode=dev is only allowed with a loopback api_bind_addr".into());
        }
        let key = std::env::var("ARGUS_API_KEY")
            .map_err(|_| "ARGUS_API_KEY must be set in auth.mode=dev")?;
        if key.trim().is_empty() {
            return Err("ARGUS_API_KEY must not be empty".into());
        }
        Some(key)
    } else {
        None
    };

    let repository = PostgresStore::connect(&config.database_url).await?;
    let blobs = LocalBlobStore::new(config.data_dir.join("objects"));
    blobs.ping().await?;

    let uploads_dir = config.data_dir.join("tmp").join("uploads");
    let profiles = config.qemu.profiles.keys().cloned().collect::<Vec<_>>();
    let mut state = ApiState::new(
        Arc::new(repository),
        Arc::new(blobs),
        api_key.clone().unwrap_or_default(),
        config.max_sample_bytes,
        uploads_dir,
        config.default_profile.clone(),
        profiles,
    )
    .with_rate_limit(config.auth.rate_limit_per_minute)
    .with_sample_download(config.allow_sample_download)
    .with_web_dir(config.web_dir.clone());
    if config.auth.mode == "api_key" {
        state = state.with_database_auth();
    }

    let metrics_state = state.clone();
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(api_addr).await?;
    tracing::info!(%api_addr, auth_mode = %config.auth.mode, "argus-api listening");

    let metrics_task = if config.metrics_bind_addr.is_empty() {
        None
    } else {
        let metrics_addr: SocketAddr = config.metrics_bind_addr.parse()?;
        let metrics_listener = tokio::net::TcpListener::bind(metrics_addr).await?;
        tracing::info!(%metrics_addr, "argus-api metrics listening");
        Some(tokio::spawn(async move {
            if let Err(error) = axum::serve(metrics_listener, metrics_router(metrics_state)).await {
                tracing::error!(%error, "metrics listener stopped");
            }
        }))
    };

    axum::serve(listener, app).await?;
    if let Some(task) = metrics_task {
        task.abort();
    }
    Ok(())
}
