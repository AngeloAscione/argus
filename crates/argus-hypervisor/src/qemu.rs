use crate::qga::QgaClient;
use crate::qmp::QmpClient;
use argus_config::QemuConfig;
use argus_domain::{
    Analysis, CollectedArtifact, ExecutionReceipt, GuestIdentity, Hypervisor, HypervisorError,
    SampleLaunch, SampleSha256, VmHandle,
};
use async_trait::async_trait;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

const LAUNCH_TIMEOUT_SECONDS: u64 = 30;
const RESULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const QGA_SMALL_FILE_LIMIT: usize = 64 * 1024;

struct ManagedVm {
    child: Child,
    run_dir: PathBuf,
}

struct RunPaths {
    overlay: PathBuf,
    qmp_socket: PathBuf,
    qga_socket: PathBuf,
    pcap: PathBuf,
    serial_log: PathBuf,
    pidfile: PathBuf,
    stderr_log: PathBuf,
    artifacts_dir: PathBuf,
}

impl RunPaths {
    fn new(run_dir: &Path) -> Self {
        Self {
            overlay: run_dir.join("overlay.qcow2"),
            qmp_socket: run_dir.join("qmp.sock"),
            qga_socket: run_dir.join("qga.sock"),
            pcap: run_dir.join("traffic.pcap"),
            serial_log: run_dir.join("serial.log"),
            pidfile: run_dir.join("qemu.pid"),
            stderr_log: run_dir.join("qemu.stderr.log"),
            artifacts_dir: run_dir.join("artifacts"),
        }
    }
}

#[derive(serde::Serialize)]
struct LauncherJob<'a> {
    sample_path: &'a str,
    timeout_seconds: u64,
}

#[derive(Deserialize)]
struct LauncherStarted {
    pid: Option<u32>,
}

#[derive(Deserialize)]
struct LauncherResult {
    exit_code: Option<i32>,
    timed_out: bool,
}

/// Direct QEMU/KVM hypervisor backend.
///
/// The backend never uses `sudo` or `virsh`: QEMU is launched directly, QMP is
/// spoken over a Unix socket, QGA over its virtio-serial chardev socket, and
/// the isolated network uses QEMU user-mode networking with `restrict=on`
/// (no host or Internet reachability except the explicit Frida hostfwd).
pub struct QemuHypervisor {
    config: QemuConfig,
    data_dir: PathBuf,
    active: Arc<Mutex<HashMap<String, ManagedVm>>>,
}

impl QemuHypervisor {
    /// Creates a QEMU/KVM backend rooted at `data_dir`.
    pub fn new(config: QemuConfig, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            config,
            data_dir: data_dir.into(),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns the runs root directory.
    pub fn runs_root(&self) -> PathBuf {
        self.data_dir.join("runs")
    }

    /// Removes stale run directories whose QEMU process is no longer alive.
    ///
    /// A directory whose PID file points to a live QEMU process matching the run
    /// directory (including another worker) is left untouched.
    pub async fn reconcile_orphans(&self) -> Result<u64, HypervisorError> {
        let runs_root = self.runs_root();
        if !runs_root.exists() {
            return Ok(0);
        }
        let active_dirs: HashSet<PathBuf> = {
            let active = self.active.lock().await;
            active.values().map(|vm| vm.run_dir.clone()).collect()
        };

        let mut entries = tokio::fs::read_dir(&runs_root)
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot read runs root: {error}")))?;
        let mut cleaned = 0_u64;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot read run entry: {error}")))?
        {
            let path = entry.path();
            if !path.is_dir() || active_dirs.contains(&path) {
                continue;
            }
            let paths = RunPaths::new(&path);
            if let Some(pid) = read_pid(&paths.pidfile).await
                && process_matches_run_dir(pid, &path).await
            {
                continue;
            }
            tokio::fs::remove_dir_all(&path).await.map_err(|error| {
                HypervisorError::Cleanup(format!(
                    "cannot remove orphan {}: {error}",
                    path.display()
                ))
            })?;
            cleaned = cleaned.saturating_add(1);
        }
        Ok(cleaned)
    }

    async fn connect_qmp(
        &self,
        path: &Path,
        timeout_duration: Duration,
    ) -> Result<QmpClient, HypervisorError> {
        QmpClient::connect(path, timeout_duration).await
    }

    async fn connect_qga(&self, path: &Path) -> Result<QgaClient, HypervisorError> {
        let timeout_duration = Duration::from_secs(self.config.qmp_timeout_seconds.max(1));
        QgaClient::connect(path, timeout_duration).await
    }

    async fn probe_ready(&self, paths: &RunPaths) -> Result<GuestIdentity, HypervisorError> {
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        qga.ping().await?;
        let marker_bytes = qga
            .read_small_file(&self.config.image_marker_path, 4096)
            .await?;
        let image_marker = String::from_utf8(marker_bytes)
            .map_err(|error| HypervisorError::Guest(format!("image marker is not UTF-8: {error}")))?
            .trim()
            .to_string();
        if image_marker.is_empty() {
            return Err(HypervisorError::Guest(
                "image identity marker is empty".into(),
            ));
        }
        let hostname = match qga.request("guest-get-host-name", None).await {
            Ok(value) => value
                .get("host-name")
                .and_then(Value::as_str)
                .map(str::to_string),
            Err(_) => None,
        };
        Ok(GuestIdentity {
            hostname,
            image_marker,
        })
    }

    fn ensure_run_dir(&self, handle: &VmHandle) -> Result<RunPaths, HypervisorError> {
        let runs_root = self.runs_root();
        if !handle.run_dir.starts_with(&runs_root) || handle.run_dir == runs_root {
            return Err(HypervisorError::Cleanup(format!(
                "run directory {} is outside {}",
                handle.run_dir.display(),
                runs_root.display()
            )));
        }
        Ok(RunPaths::new(&handle.run_dir))
    }
}

#[async_trait]
impl Hypervisor for QemuHypervisor {
    async fn provision(&self, analysis: &Analysis) -> Result<VmHandle, HypervisorError> {
        let runs_root = self.runs_root();
        tokio::fs::create_dir_all(&runs_root)
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot create runs root: {error}")))?;

        if !self.config.golden_image.is_file() {
            return Err(HypervisorError::Config(format!(
                "golden image {} does not exist",
                self.config.golden_image.display()
            )));
        }

        let run_key = format!("{}-{}", analysis.id, analysis.attempts);
        let run_dir = runs_root.join(&run_key);
        match tokio::fs::create_dir(&run_dir).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(HypervisorError::Config(format!(
                    "run directory {} already exists",
                    run_dir.display()
                )));
            }
            Err(error) => {
                return Err(HypervisorError::Io(format!(
                    "cannot create run directory: {error}"
                )));
            }
        }

        let paths = RunPaths::new(&run_dir);
        let overlay_result = create_overlay(
            &self.config.img_binary,
            &self.config.golden_image,
            &paths.overlay,
        )
        .await;
        if let Err(error) = overlay_result {
            let _ = tokio::fs::remove_dir_all(&run_dir).await;
            return Err(error);
        }

        let host_frida_port = match allocate_free_port() {
            Ok(port) => port,
            Err(error) => {
                let _ = tokio::fs::remove_dir_all(&run_dir).await;
                return Err(error);
            }
        };

        Ok(VmHandle {
            analysis_id: analysis.id,
            run_key,
            run_dir,
            host_frida_port,
        })
    }

    async fn boot(&self, vm: &VmHandle, timeout_duration: Duration) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        if !paths.overlay.is_file() {
            return Err(HypervisorError::Config(format!(
                "overlay disk {} is missing",
                paths.overlay.display()
            )));
        }
        {
            let active = self.active.lock().await;
            if active.contains_key(&vm.run_key) {
                return Err(HypervisorError::Qemu(format!(
                    "VM {} is already active",
                    vm.run_key
                )));
            }
        }

        let args = build_qemu_args(&self.config, vm);
        let stderr_file = fs::File::create(&paths.stderr_log).map_err(|error| {
            HypervisorError::Io(format!("cannot create qemu stderr log: {error}"))
        })?;
        let mut child = Command::new(&self.config.binary)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .kill_on_drop(false)
            .spawn()
            .map_err(|error| {
                HypervisorError::Qemu(format!(
                    "cannot spawn {}: {error}",
                    self.config.binary.display()
                ))
            })?;

        let qmp_result = async {
            let mut qmp = self
                .connect_qmp(&paths.qmp_socket, timeout_duration)
                .await?;
            qmp.negotiate().await?;
            qmp.command("query-status", None).await?;
            Ok::<(), HypervisorError>(())
        }
        .await;

        if let Err(error) = qmp_result {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(error);
        }

        let mut active = self.active.lock().await;
        active.insert(
            vm.run_key.clone(),
            ManagedVm {
                child,
                run_dir: vm.run_dir.clone(),
            },
        );
        info!(run_key = %vm.run_key, run_dir = %vm.run_dir.display(), "qemu vm booted");
        Ok(())
    }

    async fn wait_ready(
        &self,
        vm: &VmHandle,
        timeout_duration: Duration,
    ) -> Result<GuestIdentity, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let deadline = Instant::now() + timeout_duration;
        let poll = Duration::from_millis(self.config.ready_poll_interval_ms.max(1));
        let mut last_error = String::from("no readiness attempt");

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(HypervisorError::Timeout(format!(
                    "guest not ready: {last_error}"
                )));
            }
            match timeout(remaining, self.probe_ready(&paths)).await {
                Ok(Ok(identity)) => return Ok(identity),
                Ok(Err(error)) => last_error = error.to_string(),
                Err(_) => {
                    return Err(HypervisorError::Timeout(format!(
                        "guest not ready: {last_error}"
                    )));
                }
            }
            if Instant::now() >= deadline {
                continue;
            }
            sleep(poll.min(deadline.saturating_duration_since(Instant::now()))).await;
        }
    }

    async fn transfer_sample(
        &self,
        vm: &VmHandle,
        sample_sha: &SampleSha256,
        source_path: &Path,
    ) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        qga.write_file_from_path(&self.config.guest_sample_path, source_path)
            .await?;

        let result = qga
            .exec(
                r"C:\Windows\System32\certutil.exe",
                &[
                    "-hashfile".to_string(),
                    self.config.guest_sample_path.clone(),
                    "SHA256".to_string(),
                ],
                Duration::from_secs(self.config.qmp_timeout_seconds.max(30)),
            )
            .await?;
        if result.timed_out {
            return Err(HypervisorError::Timeout(
                "certutil checksum verification timed out".into(),
            ));
        }
        if result.exit_code != Some(0) {
            return Err(HypervisorError::Guest(format!(
                "certutil failed: {}",
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        let output = String::from_utf8_lossy(&result.stdout);
        let actual = extract_sha256(&output).ok_or_else(|| {
            HypervisorError::Guest("cannot parse SHA-256 from certutil output".into())
        })?;
        if actual != sample_sha.as_str() {
            return Err(HypervisorError::Guest(format!(
                "sample checksum mismatch: expected {}, got {actual}",
                sample_sha.as_str()
            )));
        }
        Ok(())
    }

    async fn launch_sample(
        &self,
        vm: &VmHandle,
        max_duration: Duration,
    ) -> Result<SampleLaunch, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let job = LauncherJob {
            sample_path: &self.config.guest_sample_path,
            timeout_seconds: max_duration.as_secs().max(1),
        };
        let job_bytes = serde_json::to_vec(&job)
            .map_err(|error| HypervisorError::Guest(format!("cannot encode job JSON: {error}")))?;

        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        let cleanup_script = format!(
            "del /q \"{}\" \"{}\" \"{}\" \"{}\" 2>nul & exit /b 0",
            self.config.launcher_job_path,
            self.config.launcher_started_path,
            self.config.launcher_resume_path,
            self.config.launcher_result_path
        );
        let cleanup = qga
            .exec(
                r"C:\Windows\System32\cmd.exe",
                &["/c".to_string(), cleanup_script],
                Duration::from_secs(15),
            )
            .await?;
        if cleanup.timed_out {
            return Err(HypervisorError::Timeout(
                "cleaning previous launcher files timed out".into(),
            ));
        }

        qga.write_bytes(&self.config.launcher_job_path, &job_bytes)
            .await?;
        let launch = qga
            .exec(
                r"C:\Windows\System32\schtasks.exe",
                &[
                    "/run".to_string(),
                    "/tn".to_string(),
                    self.config.launcher_task_name.clone(),
                ],
                Duration::from_secs(15),
            )
            .await?;
        if launch.timed_out {
            return Err(HypervisorError::Timeout("schtasks timed out".into()));
        }
        if launch.exit_code != Some(0) {
            return Err(HypervisorError::Guest(format!(
                "schtasks failed: {}",
                String::from_utf8_lossy(&launch.stderr)
            )));
        }
        drop(qga);

        let deadline = Instant::now() + Duration::from_secs(LAUNCH_TIMEOUT_SECONDS);
        loop {
            let error = match self
                .read_guest_json_from_path::<LauncherStarted>(
                    &paths.qga_socket,
                    &self.config.launcher_started_path,
                    QGA_SMALL_FILE_LIMIT,
                )
                .await
            {
                Ok(started) => {
                    return Ok(SampleLaunch {
                        guest_pid: started.pid,
                        started_at: OffsetDateTime::now_utc(),
                    });
                }
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                return Err(HypervisorError::Timeout(format!(
                    "waiting for launcher started file: {error}"
                )));
            }
            sleep(RESULT_POLL_INTERVAL).await;
        }
    }

    async fn resume_sample(&self, vm: &VmHandle) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        qga.write_bytes(&self.config.launcher_resume_path, b"resume\n")
            .await
    }

    async fn wait_sample(
        &self,
        vm: &VmHandle,
        timeout_duration: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let deadline = Instant::now() + timeout_duration;
        loop {
            let error = match self
                .read_guest_json_from_path::<LauncherResult>(
                    &paths.qga_socket,
                    &self.config.launcher_result_path,
                    QGA_SMALL_FILE_LIMIT,
                )
                .await
            {
                Ok(result) => {
                    return Ok(ExecutionReceipt {
                        finished_at: OffsetDateTime::now_utc(),
                        exit_code: result.exit_code,
                        timed_out: result.timed_out,
                    });
                }
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                return Err(HypervisorError::Timeout(format!(
                    "waiting for launcher result: {error}"
                )));
            }
            sleep(RESULT_POLL_INTERVAL).await;
        }
    }

    async fn collect(&self, vm: &VmHandle) -> Result<Vec<CollectedArtifact>, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        let export = qga
            .exec(
                r"C:\Windows\System32\wevtutil.exe",
                &[
                    "epl".to_string(),
                    "Microsoft-Windows-Sysmon/Operational".to_string(),
                    self.config.sysmon_export_path.clone(),
                    "/ow:true".to_string(),
                ],
                Duration::from_secs(60),
            )
            .await?;
        if export.timed_out {
            return Err(HypervisorError::Timeout(
                "wevtutil Sysmon export timed out".into(),
            ));
        }
        if export.exit_code != Some(0) {
            return Err(HypervisorError::Guest(format!(
                "wevtutil failed: {}",
                String::from_utf8_lossy(&export.stderr)
            )));
        }

        tokio::fs::create_dir_all(&paths.artifacts_dir)
            .await
            .map_err(|error| {
                HypervisorError::Io(format!("cannot create artifacts dir: {error}"))
            })?;
        let host_path = paths.artifacts_dir.join("sysmon.evtx");
        qga.download_file(&self.config.sysmon_export_path, &host_path)
            .await?;
        Ok(vec![CollectedArtifact {
            kind: "sysmon_evtx".into(),
            path: host_path,
            content_type: Some("application/octet-stream".into()),
            truncated: false,
        }])
    }

    async fn cleanup(&self, vm: &VmHandle) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let child = {
            let mut active = self.active.lock().await;
            active.remove(&vm.run_key).map(|vm| vm.child)
        };

        if paths.qmp_socket.exists()
            && let Ok(mut qmp) = QmpClient::connect(&paths.qmp_socket, Duration::from_secs(2)).await
        {
            let _ = qmp.quit().await;
        }

        if let Some(mut child) = child {
            match timeout(Duration::from_secs(5), child.wait()).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    warn!(run_key = %vm.run_key, %error, "qemu wait failed; killing");
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            }
        } else if let Some(pid) = read_pid(&paths.pidfile).await
            && process_matches_run_dir(pid, &vm.run_dir).await
        {
            terminate_owned_process(pid).await;
        }

        if vm.run_dir.exists() {
            tokio::fs::remove_dir_all(&vm.run_dir)
                .await
                .map_err(|error| {
                    HypervisorError::Cleanup(format!(
                        "cannot remove run directory {}: {error}",
                        vm.run_dir.display()
                    ))
                })?;
        }
        Ok(())
    }
}

impl QemuHypervisor {
    async fn read_guest_json_from_path<T: DeserializeOwned>(
        &self,
        qga_socket: &Path,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<T, HypervisorError> {
        let mut qga = self.connect_qga(qga_socket).await?;
        let bytes = qga.read_small_file(guest_path, max_bytes).await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| HypervisorError::GuestAgent(format!("invalid guest JSON: {error}")))
    }
}

fn build_qemu_args(config: &QemuConfig, vm: &VmHandle) -> Vec<String> {
    let paths = RunPaths::new(&vm.run_dir);
    vec![
        "-name".into(),
        format!("argus-{}", vm.run_key),
        "-machine".into(),
        "q35,accel=kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-smp".into(),
        config.vcpus.to_string(),
        "-m".into(),
        config.memory_mb.to_string(),
        "-drive".into(),
        format!("file={},if=virtio,format=qcow2", paths.overlay.display()),
        "-netdev".into(),
        format!(
            "user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:{}-:{}",
            vm.host_frida_port, config.frida_guest_port
        ),
        "-device".into(),
        "virtio-net-pci,netdev=argusnet".into(),
        "-object".into(),
        format!(
            "filter-dump,id=argusdump,netdev=argusnet,file={}",
            paths.pcap.display()
        ),
        "-chardev".into(),
        format!(
            "socket,id=qga0,path={},server=on,wait=off",
            paths.qga_socket.display()
        ),
        "-device".into(),
        "virtio-serial-pci".into(),
        "-device".into(),
        "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0".into(),
        "-qmp".into(),
        format!("unix:{},server=on,wait=off", paths.qmp_socket.display()),
        "-serial".into(),
        format!("file:{}", paths.serial_log.display()),
        "-display".into(),
        "none".into(),
        "-pidfile".into(),
        paths.pidfile.display().to_string(),
        "-boot".into(),
        "order=c".into(),
        "-no-reboot".into(),
    ]
}

async fn create_overlay(
    img_binary: &Path,
    golden_image: &Path,
    overlay: &Path,
) -> Result<(), HypervisorError> {
    let output = timeout(
        Duration::from_secs(60),
        Command::new(img_binary)
            .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
            .arg(golden_image)
            .arg(overlay)
            .output(),
    )
    .await
    .map_err(|_| HypervisorError::Timeout("qemu-img create timed out".into()))?
    .map_err(|error| HypervisorError::Qemu(format!("cannot run qemu-img: {error}")))?;
    if !output.status.success() {
        return Err(HypervisorError::Qemu(format!(
            "qemu-img create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

fn allocate_free_port() -> Result<u16, HypervisorError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|error| HypervisorError::Config(format!("cannot reserve host port: {error}")))?;
    let port = listener
        .local_addr()
        .map_err(|error| HypervisorError::Config(format!("cannot read host port: {error}")))?
        .port();
    if port == 0 {
        return Err(HypervisorError::Config(
            "allocated host port is zero".into(),
        ));
    }
    Ok(port)
}

fn extract_sha256(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

async fn read_pid(path: &Path) -> Option<u32> {
    let raw = tokio::fs::read_to_string(path).await.ok()?;
    raw.trim().parse::<u32>().ok()
}

async fn process_matches_run_dir(pid: u32, run_dir: &Path) -> bool {
    let cmdline = format!("/proc/{pid}/cmdline");
    let Ok(bytes) = tokio::fs::read(&cmdline).await else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    let needle = run_dir.display().to_string();
    text.contains(&needle)
}

async fn terminate_owned_process(pid: u32) {
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .await;
    sleep(Duration::from_millis(300)).await;
    if Path::new(&format!("/proc/{pid}")).exists() {
        let _ = Command::new("kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .status()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argus_domain::{AnalysisId, AnalysisStatus};

    fn config_for_test(_dir: &Path, golden_image: PathBuf) -> QemuConfig {
        let img_binary = if Path::new("/usr/bin/qemu-img").exists() {
            PathBuf::from("/usr/bin/qemu-img")
        } else {
            PathBuf::from("qemu-img")
        };
        QemuConfig {
            img_binary,
            golden_image,
            memory_mb: 128,
            vcpus: 1,
            qmp_timeout_seconds: 5,
            ready_poll_interval_ms: 50,
            ..QemuConfig::default()
        }
    }

    fn dummy_analysis() -> Analysis {
        let now = OffsetDateTime::now_utc();
        Analysis {
            id: AnalysisId::generate(),
            sample_sha256: SampleSha256::parse(&"f".repeat(64)).expect("valid digest"),
            status: AnalysisStatus::Queued,
            profile: "windows-10-default".into(),
            image_id: None,
            network_mode: "isolated".into(),
            attempts: 0,
            worker_id: None,
            lease_expires_at: None,
            cancel_requested_at: None,
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
            error_message: None,
        }
    }

    fn qemu_available() -> bool {
        Path::new("/usr/bin/qemu-system-x86_64").exists()
            && Path::new("/dev/kvm").exists()
            && Path::new("/usr/bin/qemu-img").exists()
    }

    #[test]
    fn qemu_args_are_isolated_and_do_not_use_sudo_or_nat() {
        let vm = VmHandle {
            analysis_id: AnalysisId::generate(),
            run_key: "run-key".into(),
            run_dir: PathBuf::from("/var/lib/argus/runs/run-key"),
            host_frida_port: 41000,
        };
        let args = build_qemu_args(&QemuConfig::default(), &vm);
        let joined = args.join(" ");
        assert!(joined.contains("q35,accel=kvm"));
        assert!(joined.contains("restrict=on"));
        assert!(joined.contains("hostfwd=tcp:127.0.0.1:41000-:27042"));
        assert!(joined.contains("filter-dump"));
        assert!(joined.contains("org.qemu.guest_agent.0"));
        assert!(joined.contains("unix:/var/lib/argus/runs/run-key/qmp.sock"));
        assert!(joined.contains("file=/var/lib/argus/runs/run-key/overlay.qcow2"));
        assert!(!joined.contains("sudo"));
        assert!(!joined.contains("mode=nat"));
        assert!(!joined.contains("network=default"));
    }

    #[test]
    fn certutil_output_parser_finds_sha256() {
        let digest = "a".repeat(64);
        let output = format!(
            "SHA256 hash of file argus-sample.bin:\n{digest}\nCertUtil: -hashfile command completed successfully.\n"
        );
        assert_eq!(extract_sha256(&output), Some(digest));
        assert_eq!(extract_sha256("no hash here"), None);
    }

    #[tokio::test]
    async fn provision_and_cleanup_overlay_with_real_qemu_img() {
        if !qemu_available() {
            eprintln!("skipping qemu-img overlay test: qemu-img not available");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.qcow2");
        let status = Command::new("/usr/bin/qemu-img")
            .args(["create", "-f", "qcow2"])
            .arg(&base)
            .arg("32M")
            .status()
            .await
            .expect("create base image");
        assert!(status.success());

        let data_dir = dir.path().join("data");
        let hypervisor = QemuHypervisor::new(config_for_test(&data_dir, base), &data_dir);
        let analysis = dummy_analysis();
        let handle = hypervisor.provision(&analysis).await.expect("provision");
        assert!(handle.run_dir.join("overlay.qcow2").is_file());

        let info = Command::new("/usr/bin/qemu-img")
            .args(["info", "--output=json"])
            .arg(handle.run_dir.join("overlay.qcow2"))
            .output()
            .await
            .expect("qemu-img info");
        assert!(info.status.success());
        let info_json: Value = serde_json::from_slice(&info.stdout).expect("info json");
        assert!(info_json["backing-filename"].as_str().is_some());

        hypervisor.cleanup(&handle).await.expect("cleanup");
        assert!(!handle.run_dir.exists());
    }

    #[tokio::test]
    async fn boot_dummy_vm_over_qmp_and_cleanup() {
        if !qemu_available() {
            eprintln!("skipping real QEMU QMP test: qemu/kvm/qemu-img not available");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.qcow2");
        let status = Command::new("/usr/bin/qemu-img")
            .args(["create", "-f", "qcow2"])
            .arg(&base)
            .arg("32M")
            .status()
            .await
            .expect("create base image");
        assert!(status.success());

        let data_dir = dir.path().join("data");
        let hypervisor = QemuHypervisor::new(config_for_test(&data_dir, base), &data_dir);
        let analysis = dummy_analysis();
        let handle = hypervisor.provision(&analysis).await.expect("provision");
        hypervisor
            .boot(&handle, Duration::from_secs(10))
            .await
            .expect("boot qemu");
        assert!(handle.run_dir.join("qmp.sock").exists());
        assert!(handle.run_dir.join("qemu.pid").exists());
        assert!(handle.run_dir.join("traffic.pcap").exists());

        let ready = hypervisor
            .wait_ready(&handle, Duration::from_millis(400))
            .await;
        assert!(matches!(ready, Err(HypervisorError::Timeout(_))));

        hypervisor.cleanup(&handle).await.expect("cleanup");
        assert!(!handle.run_dir.exists());
        assert_eq!(
            hypervisor
                .reconcile_orphans()
                .await
                .expect("reconcile empty"),
            0
        );
    }

    #[tokio::test]
    async fn reconcile_removes_stale_run_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let runs_root = data_dir.join("runs");
        let stale = runs_root.join("stale-run");
        tokio::fs::create_dir_all(&stale).await.expect("mkdir");
        tokio::fs::write(stale.join("overlay.qcow2"), b"stale")
            .await
            .expect("write");

        let hypervisor = QemuHypervisor::new(
            config_for_test(&data_dir, dir.path().join("unused.qcow2")),
            &data_dir,
        );
        let cleaned = hypervisor.reconcile_orphans().await.expect("reconcile");
        assert_eq!(cleaned, 1);
        assert!(!stale.exists());
    }
}
