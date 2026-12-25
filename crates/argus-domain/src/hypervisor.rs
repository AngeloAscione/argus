use crate::{Analysis, AnalysisId, SampleSha256};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;
use time::OffsetDateTime;

/// Handle to a provisioned, per-analysis virtual machine.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VmHandle {
    /// Owning analysis.
    pub analysis_id: AnalysisId,
    /// Named guest profile selected for the analysis.
    pub profile: String,
    /// Unique run key used for paths and process names.
    pub run_key: String,
    /// Host directory containing the overlay, sockets, and artifacts.
    pub run_dir: PathBuf,
    /// Host loopback port forwarded to the guest Frida server.
    pub host_frida_port: u16,
    /// Requested per-run network mode (`isolated` or `simulated`).
    pub network_mode: String,
}

/// Identity reported by the guest after readiness checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIdentity {
    /// Guest hostname, if reported by the agent.
    pub hostname: Option<String>,
    /// Contents of the image identity marker.
    pub image_marker: String,
}

/// Result of launching the sample in suspended state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleLaunch {
    /// PID of the sample in the guest, if reported by the launcher.
    pub guest_pid: Option<u32>,
    /// Host-side UTC timestamp when launch was observed.
    pub started_at: OffsetDateTime,
}

/// Result of waiting for the sample process to finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    /// Host-side UTC timestamp when completion was observed.
    pub finished_at: OffsetDateTime,
    /// Process exit code when available.
    pub exit_code: Option<i32>,
    /// True if the maximum execution window was exceeded.
    pub timed_out: bool,
}

/// Artifact produced inside the guest and copied to the host run directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectedArtifact {
    /// Artifact kind, for example `sysmon_evtx`.
    pub kind: String,
    /// Host path of the copied artifact inside the run directory.
    pub path: PathBuf,
    /// Content type, if known.
    pub content_type: Option<String>,
    /// True if the collector truncated the artifact.
    pub truncated: bool,
}

/// Errors produced by hypervisor and guest-agent operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HypervisorError {
    /// Invalid hypervisor configuration or missing host asset.
    #[error("hypervisor configuration error: {0}")]
    Config(String),

    /// QEMU process or qemu-img failure.
    #[error("qemu process error: {0}")]
    Qemu(String),

    /// QMP protocol failure.
    #[error("qmp protocol error: {0}")]
    Qmp(String),

    /// Guest agent protocol failure.
    #[error("guest agent error: {0}")]
    GuestAgent(String),

    /// Operation exceeded its deadline.
    #[error("hypervisor timeout: {0}")]
    Timeout(String),

    /// Host filesystem or process I/O failure.
    #[error("hypervisor i/o error: {0}")]
    Io(String),

    /// Guest-side command or verification failure.
    #[error("guest failure: {0}")]
    Guest(String),

    /// Cleanup failure.
    #[error("cleanup error: {0}")]
    Cleanup(String),
}

/// Port for disposable QEMU/KVM sandbox lifecycle.
#[async_trait]
pub trait Hypervisor: Send + Sync {
    /// Creates the per-run directory, overlay disk, and network port reservation.
    async fn provision(&self, analysis: &Analysis) -> Result<VmHandle, HypervisorError>;

    /// Starts the VM process and performs the QMP handshake within the timeout.
    async fn boot(&self, vm: &VmHandle, timeout: Duration) -> Result<(), HypervisorError>;

    /// Waits for the guest agent and image identity marker within the timeout.
    async fn wait_ready(
        &self,
        vm: &VmHandle,
        timeout: Duration,
    ) -> Result<GuestIdentity, HypervisorError>;

    /// Transfers the sample into the guest and verifies its SHA-256.
    async fn transfer_sample(
        &self,
        vm: &VmHandle,
        sample_sha: &SampleSha256,
        source_path: &Path,
    ) -> Result<(), HypervisorError>;

    /// Starts the sample suspended through the non-privileged guest launcher.
    async fn launch_sample(
        &self,
        vm: &VmHandle,
        max_duration: Duration,
    ) -> Result<SampleLaunch, HypervisorError>;

    /// Resumes the suspended sample after host instrumentation is attached.
    async fn resume_sample(&self, vm: &VmHandle) -> Result<(), HypervisorError>;

    /// Waits for the sample result file within the timeout.
    async fn wait_sample(
        &self,
        vm: &VmHandle,
        timeout: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError>;

    /// Exports and retrieves guest artifacts into the host run directory.
    async fn collect(&self, vm: &VmHandle) -> Result<Vec<CollectedArtifact>, HypervisorError>;

    /// Stops the VM and removes all per-run host resources.
    async fn cleanup(&self, vm: &VmHandle) -> Result<(), HypervisorError>;
}
