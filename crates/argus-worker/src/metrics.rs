//! Internal Prometheus metrics for the worker process.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
struct PhaseStats {
    count: u64,
    seconds: f64,
}

struct WorkerMetrics {
    active_vms: AtomicI64,
    job_errors: AtomicU64,
    truncations: AtomicU64,
    frida_drops: AtomicU64,
    orphans_cleaned: AtomicU64,
    lease_requeued: AtomicU64,
    lease_failed: AtomicU64,
    phases: Mutex<BTreeMap<String, PhaseStats>>,
}

fn global() -> &'static WorkerMetrics {
    static METRICS: OnceLock<WorkerMetrics> = OnceLock::new();
    METRICS.get_or_init(|| WorkerMetrics {
        active_vms: AtomicI64::new(0),
        job_errors: AtomicU64::new(0),
        truncations: AtomicU64::new(0),
        frida_drops: AtomicU64::new(0),
        orphans_cleaned: AtomicU64::new(0),
        lease_requeued: AtomicU64::new(0),
        lease_failed: AtomicU64::new(0),
        phases: Mutex::new(BTreeMap::new()),
    })
}

pub fn vm_started() {
    global().active_vms.fetch_add(1, Ordering::Relaxed);
}

pub fn vm_stopped() {
    let _ = global()
        .active_vms
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_sub(1).max(0))
        });
}

pub fn job_error() {
    global().job_errors.fetch_add(1, Ordering::Relaxed);
}

pub fn truncation() {
    global().truncations.fetch_add(1, Ordering::Relaxed);
}

pub fn frida_drops(count: u64) {
    global().frida_drops.fetch_add(count, Ordering::Relaxed);
}

pub fn orphans_cleaned(count: u64) {
    global().orphans_cleaned.fetch_add(count, Ordering::Relaxed);
}

pub fn lease_reconciled(requeued: u64, failed: u64) {
    global()
        .lease_requeued
        .fetch_add(requeued, Ordering::Relaxed);
    global().lease_failed.fetch_add(failed, Ordering::Relaxed);
}

pub fn observe_phase(phase: &str, seconds: f64) {
    let metrics = global();
    let mut phases = metrics
        .phases
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entry = phases.entry(phase.to_string()).or_default();
    entry.count += 1;
    entry.seconds += seconds.max(0.0);
}

/// Renders Prometheus text exposition with the current queue depth.
pub fn render(queue_depth: u64) -> String {
    let metrics = global();
    let mut out = String::new();
    out.push_str("# HELP argus_worker_active_vms Active QEMU VMs.\n");
    out.push_str("# TYPE argus_worker_active_vms gauge\n");
    out.push_str(&format!(
        "argus_worker_active_vms {}\n",
        metrics.active_vms.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_job_errors_total Analysis handler errors.\n");
    out.push_str("# TYPE argus_worker_job_errors_total counter\n");
    out.push_str(&format!(
        "argus_worker_job_errors_total {}\n",
        metrics.job_errors.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_truncations_total Truncated artifacts/reports.\n");
    out.push_str("# TYPE argus_worker_truncations_total counter\n");
    out.push_str(&format!(
        "argus_worker_truncations_total {}\n",
        metrics.truncations.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_frida_dropped_records_total Dropped Frida trace records.\n");
    out.push_str("# TYPE argus_worker_frida_dropped_records_total counter\n");
    out.push_str(&format!(
        "argus_worker_frida_dropped_records_total {}\n",
        metrics.frida_drops.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_orphans_cleaned_total Orphan QEMU runs cleaned.\n");
    out.push_str("# TYPE argus_worker_orphans_cleaned_total counter\n");
    out.push_str(&format!(
        "argus_worker_orphans_cleaned_total {}\n",
        metrics.orphans_cleaned.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_leases_requeued_total Expired leases requeued.\n");
    out.push_str("# TYPE argus_worker_leases_requeued_total counter\n");
    out.push_str(&format!(
        "argus_worker_leases_requeued_total {}\n",
        metrics.lease_requeued.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_worker_leases_failed_total Expired leases failed.\n");
    out.push_str("# TYPE argus_worker_leases_failed_total counter\n");
    out.push_str(&format!(
        "argus_worker_leases_failed_total {}\n",
        metrics.lease_failed.load(Ordering::Relaxed)
    ));
    out.push_str("# HELP argus_queue_depth Queued analyses in PostgreSQL.\n");
    out.push_str("# TYPE argus_queue_depth gauge\n");
    out.push_str(&format!("argus_queue_depth {queue_depth}\n"));
    if let Ok(phases) = metrics.phases.lock() {
        out.push_str("# HELP argus_worker_phase_duration_seconds_sum Total duration by phase.\n");
        out.push_str("# TYPE argus_worker_phase_duration_seconds_sum counter\n");
        for (phase, stats) in phases.iter() {
            out.push_str(&format!(
                "argus_worker_phase_duration_seconds_sum{{phase=\"{phase}\"}} {:.6}\n",
                stats.seconds
            ));
        }
        out.push_str("# HELP argus_worker_phase_runs_total Runs by phase.\n");
        out.push_str("# TYPE argus_worker_phase_runs_total counter\n");
        for (phase, stats) in phases.iter() {
            out.push_str(&format!(
                "argus_worker_phase_runs_total{{phase=\"{phase}\"}} {}\n",
                stats.count
            ));
        }
    }
    out
}
