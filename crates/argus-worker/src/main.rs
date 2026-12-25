use argus_config::ArgusConfig;
use argus_domain::{AnalysisRepository, BlobStore};
use argus_hypervisor::QemuHypervisor;
use argus_store::{LocalBlobStore, PostgresStore};
use argus_worker::{SandboxJobHandler, SandboxSettings, Worker, WorkerSettings};
use std::error::Error;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = ArgusConfig::load()?;
    let worker_id = worker_identity();
    let lease_seconds = i64::try_from(config.worker_lease_seconds).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "worker_lease_seconds is too large",
        )
    })?;
    let lease = time::Duration::seconds(lease_seconds);
    let heartbeat = Duration::from_secs(config.worker_heartbeat_seconds);
    let poll = Duration::from_millis(config.worker_poll_interval_ms);

    let repository = Arc::new(PostgresStore::connect(&config.database_url).await?);
    repository.ping().await?;
    let blobs = Arc::new(LocalBlobStore::new(config.data_dir.join("objects")));
    blobs.ping().await?;
    let hypervisor = Arc::new(QemuHypervisor::new(
        config.qemu.clone(),
        config.data_dir.clone(),
    ));

    let cleaned = hypervisor.reconcile_orphans().await?;
    if cleaned > 0 {
        info!(cleaned, "reconciled orphan QEMU runs at startup");
    }

    let sandbox_settings = SandboxSettings::from_config(&config)?;
    let handler = Arc::new(SandboxJobHandler::new(
        hypervisor.clone(),
        blobs,
        sandbox_settings,
    ));
    let worker = Worker::new(
        repository.clone(),
        handler,
        WorkerSettings {
            worker_id: worker_id.clone(),
            lease,
            heartbeat_interval: heartbeat,
            poll_interval: poll,
        },
    );
    let initial_reconcile = worker.reconcile_expired(OffsetDateTime::now_utc()).await?;
    info!(
        worker_id = %worker_id,
        requeued = initial_reconcile.requeued,
        failed = initial_reconcile.failed,
        "reconciled expired analyses at startup"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if let Err(error) = wait_for_shutdown_signal().await {
            warn!(error = %error, "shutdown signal listener failed");
        }
        let _ = signal_tx.send(true);
    });

    let reaper_worker = worker.clone();
    let mut reaper_shutdown = shutdown_rx.clone();
    let reaper_interval = Duration::from_secs((config.worker_lease_seconds / 2).clamp(1, 30));
    let reaper = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(reaper_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match reaper_worker.reconcile_expired(OffsetDateTime::now_utc()).await {
                        Ok(report) if report.requeued > 0 || report.failed > 0 => {
                            info!(
                                requeued = report.requeued,
                                failed = report.failed,
                                "reconciled expired analyses"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => warn!(error = %error, "periodic lease reconciliation failed"),
                    }
                }
                changed = reaper_shutdown.changed() => {
                    if changed.is_err() || *reaper_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    info!(
        worker_id = %worker_id,
        profiles = ?config.qemu.profiles.keys().collect::<Vec<_>>(),
        default_profile = %config.default_profile,
        "argus-worker ready"
    );
    worker.run_until(shutdown_rx).await?;
    let _ = reaper.await;
    let _ = shutdown_tx.send(true);
    info!(worker_id = %worker_id, "argus-worker stopped");
    Ok(())
}

fn worker_identity() -> String {
    match std::env::var("ARGUS_WORKER_ID") {
        Ok(value) if !value.trim().is_empty() => value,
        _ => format!("argus-worker-{}", std::process::id()),
    }
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
