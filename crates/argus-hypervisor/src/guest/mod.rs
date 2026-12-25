//! Guest adapter contract and shared helpers.
//!
//! The hypervisor core owns QEMU, QMP, overlay, networking, and cleanup. A
//! `GuestAdapter` owns everything operating-system specific: path conventions,
//! sample checksum command, suspended launch handshake, and artifact export.
//!
//! Adding a new operating system means adding a module that implements
//! `GuestAdapter`, registering it in `QemuHypervisor`'s adapter map (or passing
//! a custom map with `QemuHypervisor::with_adapters`), and adding a profile in
//! `qemu.profiles` with `adapter = "<name>"`.

mod linux;
mod windows;

pub use linux::LinuxGuest;
pub use windows::WindowsGuest;

use argus_domain::{
    CollectedArtifact, ExecutionReceipt, HypervisorError, SampleLaunch, SampleSha256,
};
use async_trait::async_trait;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use tokio::time::{Instant, sleep};

/// Result of a guest command executed through a guest session.
#[derive(Debug, Clone)]
pub struct GuestExecResult {
    /// Exit code when the process exited normally.
    pub exit_code: Option<i32>,
    /// Captured standard output.
    pub stdout: Vec<u8>,
    /// Captured standard error.
    pub stderr: Vec<u8>,
    /// True if the command was still running at the deadline.
    pub timed_out: bool,
}

/// Minimal guest I/O abstraction used by guest adapters.
#[async_trait]
pub trait GuestSession: Send {
    /// Reads a small guest file into memory.
    async fn read_small_file(
        &mut self,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HypervisorError>;

    /// Writes an in-memory byte slice to a guest file.
    async fn write_bytes(&mut self, guest_path: &str, bytes: &[u8]) -> Result<(), HypervisorError>;

    /// Copies a host file into the guest.
    async fn write_file_from_path(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError>;

    /// Copies a guest file to the host.
    async fn download_file(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError>;

    /// Runs a command and waits for its result or timeout.
    async fn exec(
        &mut self,
        path: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<GuestExecResult, HypervisorError>;

    /// Starts a command without waiting and returns its guest PID.
    async fn spawn(&mut self, path: &str, args: &[String]) -> Result<u32, HypervisorError>;
}

/// Operating-system specific guest behavior.
#[async_trait]
pub trait GuestAdapter: Send + Sync {
    /// Adapter identifier (`windows`, `linux`, ...).
    fn adapter_name(&self) -> &'static str;

    /// Guest path of the image identity marker.
    fn image_marker_path(&self) -> &str;

    /// Guest path where the sample is written.
    fn sample_guest_path(&self) -> &str;

    /// Extra QEMU arguments required by this guest OS.
    fn extra_qemu_args(&self) -> Vec<String> {
        Vec::new()
    }

    /// Verifies the guest-side SHA-256 of the transferred sample.
    async fn verify_sample(
        &self,
        session: &mut dyn GuestSession,
        sample_sha: &SampleSha256,
    ) -> Result<(), HypervisorError>;

    /// Starts the sample suspended and returns its PID once launched.
    async fn launch_sample(
        &self,
        session: &mut dyn GuestSession,
        max_duration: Duration,
    ) -> Result<SampleLaunch, HypervisorError>;

    /// Resumes the suspended sample after host instrumentation is attached.
    async fn resume_sample(&self, session: &mut dyn GuestSession) -> Result<(), HypervisorError>;

    /// Waits for the sample result file and returns the execution receipt.
    async fn wait_sample(
        &self,
        session: &mut dyn GuestSession,
        timeout: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError>;

    /// Exports OS-specific artifacts into the host run directory.
    async fn collect(
        &self,
        session: &mut dyn GuestSession,
        run_dir: &Path,
    ) -> Result<Vec<CollectedArtifact>, HypervisorError>;
}

/// Reads an optional adapter setting with a default.
pub(crate) fn setting(settings: &BTreeMap<String, String>, key: &str, default: &str) -> String {
    settings
        .get(key)
        .cloned()
        .unwrap_or_else(|| default.to_string())
}

/// Finds the first 64-character hexadecimal SHA-256 token in command output.
pub(crate) fn extract_sha256(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

/// Launcher job document shared by guest launchers.
#[derive(Debug, Serialize)]
pub(crate) struct LauncherJob {
    pub sample_path: String,
    pub timeout_seconds: u64,
}

/// Launcher started document shared by guest launchers.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct LauncherStarted {
    pub pid: Option<u32>,
}

/// Launcher result document shared by guest launchers.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct LauncherResult {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

/// Polls a guest JSON file until it parses or the timeout expires.
pub(crate) async fn wait_for_guest_json<T: DeserializeOwned>(
    session: &mut dyn GuestSession,
    guest_path: &str,
    timeout: Duration,
) -> Result<T, HypervisorError> {
    let deadline = Instant::now() + timeout;
    loop {
        let error = match session.read_small_file(guest_path, 64 * 1024).await {
            Ok(bytes) => match serde_json::from_slice::<T>(&bytes) {
                Ok(value) => return Ok(value),
                Err(error) => HypervisorError::GuestAgent(format!(
                    "invalid JSON in guest file {guest_path}: {error}"
                )),
            },
            Err(error) => error,
        };
        if Instant::now() >= deadline {
            return Err(HypervisorError::Timeout(format!(
                "waiting for guest file {guest_path}: {error}"
            )));
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Helper used by adapters to build the standard guest job document.
pub(crate) fn launcher_job(sample_path: &str, max_duration: Duration) -> LauncherJob {
    LauncherJob {
        sample_path: sample_path.to_string(),
        timeout_seconds: max_duration.as_secs().max(1),
    }
}
