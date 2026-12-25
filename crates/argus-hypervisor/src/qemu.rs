use crate::guest::{GuestAdapter, LinuxGuest, WindowsGuest};
use crate::qga::QgaClient;
use crate::qmp::QmpClient;
use crate::simulator::{SimulatorHandle, SimulatorPorts};
use argus_config::{GuestProfileConfig, QemuConfig};
use argus_domain::{
    Analysis, CollectedArtifact, ExecutionReceipt, GuestIdentity, Hypervisor, HypervisorError,
    SampleLaunch, SampleSha256, VmHandle,
};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};
use tracing::{info, warn};

struct ManagedVm {
    child: Child,
    run_dir: PathBuf,
    simulator: Option<SimulatorHandle>,
    capture_truncated: Arc<AtomicBool>,
    capture_monitor: Option<JoinHandle<()>>,
}

struct RunPaths {
    overlay: PathBuf,
    qmp_socket: PathBuf,
    qga_socket: PathBuf,
    pcap: PathBuf,
    serial_log: PathBuf,
    pidfile: PathBuf,
    stderr_log: PathBuf,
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
        }
    }
}

/// Direct QEMU/KVM hypervisor backend.
///
/// The core is OS-agnostic: it owns overlays, QMP, QGA connectivity, isolated
/// user-mode networking, cleanup, and reconciliation. Guest-specific behavior
/// is delegated to a [`GuestAdapter`] selected by the analysis profile.
pub struct QemuHypervisor {
    config: QemuConfig,
    data_dir: PathBuf,
    active: Arc<Mutex<HashMap<String, ManagedVm>>>,
    adapters: Arc<HashMap<String, Arc<dyn GuestAdapter>>>,
}

impl QemuHypervisor {
    /// Creates a QEMU/KVM backend using the built-in adapters from `config.profiles`.
    pub fn new(config: QemuConfig, data_dir: impl Into<PathBuf>) -> Self {
        let adapters = build_default_adapters(&config);
        Self::with_adapters(config, data_dir, adapters)
    }

    /// Creates a QEMU/KVM backend with a custom profile-to-adapter map.
    ///
    /// This is the extension point for operating systems implemented outside
    /// this crate: implement [`GuestAdapter`], register it under the profile
    /// names used by `config.profiles`, and pass the map here.
    pub fn with_adapters(
        config: QemuConfig,
        data_dir: impl Into<PathBuf>,
        adapters: HashMap<String, Arc<dyn GuestAdapter>>,
    ) -> Self {
        Self {
            config,
            data_dir: data_dir.into(),
            active: Arc::new(Mutex::new(HashMap::new())),
            adapters: Arc::new(adapters),
        }
    }

    /// Returns the runs root directory.
    pub fn runs_root(&self) -> PathBuf {
        self.data_dir.join("runs")
    }

    /// Removes stale run directories whose QEMU process is no longer alive.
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

    fn adapter_for(&self, profile: &str) -> Result<Arc<dyn GuestAdapter>, HypervisorError> {
        self.adapters.get(profile).cloned().ok_or_else(|| {
            HypervisorError::Config(format!(
                "no guest adapter registered for profile '{profile}'"
            ))
        })
    }

    fn profile_config(&self, profile: &str) -> Result<&GuestProfileConfig, HypervisorError> {
        self.config.profile(profile).ok_or_else(|| {
            HypervisorError::Config(format!(
                "guest profile '{profile}' is not defined in qemu.profiles"
            ))
        })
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

    async fn probe_ready(
        &self,
        paths: &RunPaths,
        adapter: &Arc<dyn GuestAdapter>,
    ) -> Result<GuestIdentity, HypervisorError> {
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        qga.ping().await?;
        let marker_bytes = qga
            .read_small_file(adapter.image_marker_path(), 4096)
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

fn build_default_adapters(config: &QemuConfig) -> HashMap<String, Arc<dyn GuestAdapter>> {
    let mut adapters: HashMap<String, Arc<dyn GuestAdapter>> = HashMap::new();
    for (profile_name, profile) in &config.profiles {
        let adapter: Option<Arc<dyn GuestAdapter>> = match profile.adapter.as_str() {
            "linux" => Some(Arc::new(LinuxGuest::from_settings(&profile.settings))),
            "windows" => Some(Arc::new(WindowsGuest::from_settings(&profile.settings))),
            other => {
                warn!(
                    profile = %profile_name,
                    adapter = other,
                    "unknown guest adapter; profile will be rejected at provision time"
                );
                None
            }
        };
        if let Some(adapter) = adapter {
            adapters.insert(profile_name.clone(), adapter);
        }
    }
    adapters
}

#[async_trait]
impl Hypervisor for QemuHypervisor {
    async fn provision(&self, analysis: &Analysis) -> Result<VmHandle, HypervisorError> {
        let profile = self.profile_config(&analysis.profile)?;
        let _adapter = self.adapter_for(&analysis.profile)?;
        if analysis.network_mode != "isolated" && analysis.network_mode != "simulated" {
            return Err(HypervisorError::Config(format!(
                "unsupported network_mode '{}'",
                analysis.network_mode
            )));
        }
        let runs_root = self.runs_root();
        tokio::fs::create_dir_all(&runs_root)
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot create runs root: {error}")))?;

        if !profile.golden_image.is_file() {
            return Err(HypervisorError::Config(format!(
                "golden image {} does not exist for profile '{}'",
                profile.golden_image.display(),
                analysis.profile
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
            &profile.golden_image,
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
            profile: analysis.profile.clone(),
            run_key,
            run_dir,
            host_frida_port,
            network_mode: analysis.network_mode.clone(),
        })
    }

    async fn boot(&self, vm: &VmHandle, timeout_duration: Duration) -> Result<(), HypervisorError> {
        let profile = self.profile_config(&vm.profile)?;
        let adapter = self.adapter_for(&vm.profile)?;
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

        let simulator = if vm.network_mode == "simulated" {
            Some(SimulatorHandle::start().await.map_err(|error| {
                HypervisorError::Io(format!("cannot start network simulator: {error}"))
            })?)
        } else {
            None
        };
        let simulator_ports = simulator.as_ref().map(SimulatorHandle::ports);
        let args = build_qemu_args(
            &self.config,
            profile,
            vm,
            &adapter.extra_qemu_args(),
            simulator_ports,
        );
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

        let capture_truncated = Arc::new(AtomicBool::new(false));
        let capture_monitor = spawn_capture_monitor(
            paths.qmp_socket.clone(),
            paths.pcap.clone(),
            self.config.capture_max_bytes,
            capture_truncated.clone(),
        );
        let mut active = self.active.lock().await;
        active.insert(
            vm.run_key.clone(),
            ManagedVm {
                child,
                run_dir: vm.run_dir.clone(),
                simulator,
                capture_truncated,
                capture_monitor: Some(capture_monitor),
            },
        );
        info!(
            run_key = %vm.run_key,
            profile = %vm.profile,
            run_dir = %vm.run_dir.display(),
            "qemu vm booted"
        );
        Ok(())
    }

    async fn wait_ready(
        &self,
        vm: &VmHandle,
        timeout_duration: Duration,
    ) -> Result<GuestIdentity, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let adapter = self.adapter_for(&vm.profile)?;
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
            match timeout(remaining, self.probe_ready(&paths, &adapter)).await {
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
        let adapter = self.adapter_for(&vm.profile)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        qga.write_file_from_path(adapter.sample_guest_path(), source_path)
            .await?;
        adapter.verify_sample(&mut qga, sample_sha).await
    }

    async fn launch_sample(
        &self,
        vm: &VmHandle,
        max_duration: Duration,
    ) -> Result<SampleLaunch, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let adapter = self.adapter_for(&vm.profile)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        adapter.launch_sample(&mut qga, max_duration).await
    }

    async fn resume_sample(&self, vm: &VmHandle) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let adapter = self.adapter_for(&vm.profile)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        adapter.resume_sample(&mut qga).await
    }

    async fn wait_sample(
        &self,
        vm: &VmHandle,
        timeout_duration: Duration,
    ) -> Result<ExecutionReceipt, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let adapter = self.adapter_for(&vm.profile)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        adapter.wait_sample(&mut qga, timeout_duration).await
    }

    async fn collect(&self, vm: &VmHandle) -> Result<Vec<CollectedArtifact>, HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let adapter = self.adapter_for(&vm.profile)?;
        let mut qga = self.connect_qga(&paths.qga_socket).await?;
        let mut artifacts = adapter.collect(&mut qga, &vm.run_dir).await?;
        let capture_flag = {
            let active = self.active.lock().await;
            active
                .get(&vm.run_key)
                .map(|managed| managed.capture_truncated.clone())
        };
        if paths.pcap.is_file() {
            let mut truncated = capture_flag
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            if let Ok(metadata) = tokio::fs::metadata(&paths.pcap).await
                && metadata.len() >= self.config.capture_max_bytes
            {
                truncated = true;
            }
            artifacts.push(CollectedArtifact {
                kind: "pcap".into(),
                path: paths.pcap,
                content_type: Some("application/vnd.tcpdump.pcap".into()),
                truncated,
            });
        }
        Ok(artifacts)
    }

    async fn cleanup(&self, vm: &VmHandle) -> Result<(), HypervisorError> {
        let paths = self.ensure_run_dir(vm)?;
        let managed = {
            let mut active = self.active.lock().await;
            active.remove(&vm.run_key)
        };
        let child = if let Some(managed) = managed {
            if let Some(monitor) = managed.capture_monitor {
                monitor.abort();
            }
            drop(managed.simulator);
            Some(managed.child)
        } else {
            None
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

fn spawn_capture_monitor(
    qmp_socket: PathBuf,
    pcap: PathBuf,
    max_bytes: u64,
    truncated: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = interval(Duration::from_millis(100));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let length = tokio::fs::metadata(&pcap)
                .await
                .map(|metadata| metadata.len())
                .unwrap_or(0);
            if length < max_bytes {
                continue;
            }
            truncated.store(true, Ordering::Relaxed);
            if let Ok(mut qmp) = QmpClient::connect(&qmp_socket, Duration::from_secs(2)).await {
                let _ = qmp.negotiate().await;
                if let Err(error) = qmp
                    .command("object-del", Some(json!({ "id": "argusdump" })))
                    .await
                {
                    warn!(error = %error, "cannot stop QEMU filter-dump at capture cap");
                }
            }
            break;
        }
    })
}

fn build_qemu_args(
    config: &QemuConfig,
    profile: &GuestProfileConfig,
    vm: &VmHandle,
    extra_args: &[String],
    simulator_ports: Option<SimulatorPorts>,
) -> Vec<String> {
    let paths = RunPaths::new(&vm.run_dir);
    let mut netdev = format!(
        "user,id=argusnet,restrict=on,hostfwd=tcp:127.0.0.1:{}-:{}",
        vm.host_frida_port, config.frida_guest_port
    );
    if let Some(ports) = simulator_ports {
        netdev.push_str(&format!(
            ",guestfwd=tcp:10.0.2.100:80-tcp:127.0.0.1:{}",
            ports.http
        ));
        netdev.push_str(&format!(
            ",guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:{}",
            ports.tls
        ));
    }
    let mut args = vec![
        "-name".into(),
        format!("argus-{}", vm.run_key),
        "-machine".into(),
        "q35,accel=kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-smp".into(),
        profile.vcpus.to_string(),
        "-m".into(),
        profile.memory_mb.to_string(),
        "-drive".into(),
        format!("file={},if=virtio,format=qcow2", paths.overlay.display()),
        "-netdev".into(),
        netdev,
        "-device".into(),
        "virtio-net-pci,netdev=argusnet".into(),
        "-object".into(),
        format!(
            "filter-dump,id=argusdump,netdev=argusnet,file={},maxlen={}",
            paths.pcap.display(),
            config.capture_snaplen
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
    ];
    args.extend(extra_args.iter().cloned());
    args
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
    use crate::guest::extract_sha256;
    use argus_config::{DEFAULT_PROFILE_LINUX, DEFAULT_PROFILE_WINDOWS};
    use argus_domain::{AnalysisId, AnalysisStatus};
    use std::collections::BTreeMap;
    use time::OffsetDateTime;

    fn config_for_test(golden_image: PathBuf) -> QemuConfig {
        let img_binary = if Path::new("/usr/bin/qemu-img").exists() {
            PathBuf::from("/usr/bin/qemu-img")
        } else {
            PathBuf::from("qemu-img")
        };
        QemuConfig {
            img_binary,
            qmp_timeout_seconds: 5,
            ready_poll_interval_ms: 50,
            profiles: BTreeMap::from([
                (
                    DEFAULT_PROFILE_LINUX.to_string(),
                    GuestProfileConfig {
                        adapter: "linux".into(),
                        golden_image: golden_image.clone(),
                        memory_mb: 128,
                        vcpus: 1,
                        extra_qemu_args: Vec::new(),
                        settings: BTreeMap::new(),
                    },
                ),
                (
                    DEFAULT_PROFILE_WINDOWS.to_string(),
                    GuestProfileConfig {
                        adapter: "windows".into(),
                        golden_image,
                        memory_mb: 256,
                        vcpus: 2,
                        extra_qemu_args: Vec::new(),
                        settings: BTreeMap::new(),
                    },
                ),
            ]),
            ..QemuConfig::default()
        }
    }

    fn dummy_analysis(profile: &str) -> Analysis {
        let now = OffsetDateTime::now_utc();
        Analysis {
            id: AnalysisId::generate(),
            sample_sha256: SampleSha256::parse(&"f".repeat(64)).expect("valid digest"),
            status: AnalysisStatus::Queued,
            profile: profile.into(),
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
            profile: DEFAULT_PROFILE_LINUX.into(),
            run_key: "run-key".into(),
            run_dir: PathBuf::from("/var/lib/argus/runs/run-key"),
            host_frida_port: 41000,
            network_mode: "isolated".into(),
        };
        let config = QemuConfig::default();
        let profile = config
            .profile(DEFAULT_PROFILE_LINUX)
            .expect("linux profile");
        let args = build_qemu_args(&config, profile, &vm, &[], None);
        let joined = args.join(" ");
        assert!(joined.contains("q35,accel=kvm"));
        assert!(joined.contains("restrict=on"));
        assert!(joined.contains("hostfwd=tcp:127.0.0.1:41000-:27042"));
        assert!(joined.contains("filter-dump"));
        assert!(joined.contains("maxlen=256"));
        assert!(joined.contains("org.qemu.guest_agent.0"));
        assert!(joined.contains("unix:/var/lib/argus/runs/run-key/qmp.sock"));
        assert!(joined.contains("file=/var/lib/argus/runs/run-key/overlay.qcow2"));
        assert!(joined.contains("-m 1024"));
        assert!(!joined.contains("sudo"));
        assert!(!joined.contains("mode=nat"));
        assert!(!joined.contains("network=default"));
    }

    #[test]
    fn simulated_args_add_only_loopback_guestfwd_rules() {
        let vm = VmHandle {
            analysis_id: AnalysisId::generate(),
            profile: DEFAULT_PROFILE_LINUX.into(),
            run_key: "simulated".into(),
            run_dir: PathBuf::from("/var/lib/argus/runs/simulated"),
            host_frida_port: 41000,
            network_mode: "simulated".into(),
        };
        let config = QemuConfig::default();
        let profile = config
            .profile(DEFAULT_PROFILE_LINUX)
            .expect("linux profile");
        let args = build_qemu_args(
            &config,
            profile,
            &vm,
            &[],
            Some(SimulatorPorts {
                http: 18080,
                tls: 18443,
            }),
        );
        let joined = args.join(" ");
        assert!(joined.contains("restrict=on"));
        assert!(joined.contains("guestfwd=tcp:10.0.2.100:80-tcp:127.0.0.1:18080"));
        assert!(joined.contains("guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:18443"));
        assert!(!joined.contains("mode=nat"));
        assert!(!joined.contains("network=default"));
    }

    #[tokio::test]
    async fn capture_monitor_marks_truncated_at_byte_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pcap = dir.path().join("traffic.pcap");
        fs::write(&pcap, vec![0_u8; 128]).expect("write pcap");
        let flag = Arc::new(AtomicBool::new(false));
        let monitor =
            spawn_capture_monitor(dir.path().join("missing-qmp.sock"), pcap, 64, flag.clone());
        tokio::time::timeout(Duration::from_secs(5), monitor)
            .await
            .expect("monitor finished")
            .expect("monitor task");
        assert!(flag.load(Ordering::Relaxed));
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

    #[test]
    fn unknown_profile_is_rejected_at_provision() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("base.qcow2");
        fs::write(&base, b"not-used").expect("write");
        let data_dir = dir.path().join("data");
        let hypervisor = QemuHypervisor::new(config_for_test(base), &data_dir);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let error = runtime
            .block_on(hypervisor.provision(&dummy_analysis("unknown-profile")))
            .expect_err("unknown profile must fail");
        assert!(matches!(error, HypervisorError::Config(_)));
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
        let hypervisor = QemuHypervisor::new(config_for_test(base), &data_dir);
        let analysis = dummy_analysis(DEFAULT_PROFILE_LINUX);
        let handle = hypervisor.provision(&analysis).await.expect("provision");
        assert_eq!(handle.profile, DEFAULT_PROFILE_LINUX);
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
        let hypervisor = QemuHypervisor::new(config_for_test(base), &data_dir);
        let analysis = dummy_analysis(DEFAULT_PROFILE_LINUX);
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

        let hypervisor =
            QemuHypervisor::new(config_for_test(dir.path().join("unused.qcow2")), &data_dir);
        let cleaned = hypervisor.reconcile_orphans().await.expect("reconcile");
        assert_eq!(cleaned, 1);
        assert!(!stale.exists());
    }
}
