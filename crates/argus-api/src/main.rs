use argus_api::{ApiState, router};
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

    let api_key =
        std::env::var("ARGUS_API_KEY").map_err(|_| "ARGUS_API_KEY must be set for argus-api")?;
    if api_key.trim().is_empty() {
        return Err("ARGUS_API_KEY must not be empty".into());
    }

    let repository = PostgresStore::connect(&config.database_url).await?;
    let blobs = LocalBlobStore::new(config.data_dir.join("objects"));
    blobs.ping().await?;

    let uploads_dir = config.data_dir.join("tmp").join("uploads");
    let profiles = config.qemu.profiles.keys().cloned().collect::<Vec<_>>();
    let state = ApiState::new(
        Arc::new(repository),
        Arc::new(blobs),
        api_key,
        config.max_sample_bytes,
        uploads_dir,
        config.default_profile.clone(),
        profiles,
    );
    let app = router(state);

    let addr: SocketAddr = config.api_bind_addr.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "argus-api listening");
    axum::serve(listener, app).await?;
    Ok(())
}
