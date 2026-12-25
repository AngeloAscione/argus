//! Typed configuration for ARGUS.
//!
//! Configuration is loaded from TOML and validated before any service starts.
//! Secrets are deliberately not part of this crate; API keys are supplied via
//! environment variables by the service entrypoints.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

/// Default directory for local runtime data.
pub const DEFAULT_DATA_DIR: &str = "./.argus";
/// Default maximum accepted sample size (100 MiB).
pub const DEFAULT_MAX_SAMPLE_BYTES: u64 = 100 * 1024 * 1024;
/// Default maximum sample execution window.
pub const DEFAULT_ANALYSIS_DURATION_SECONDS: u64 = 120;
/// Default number of VMs a single worker may run concurrently.
pub const DEFAULT_MAX_CONCURRENT_VMS: u32 = 1;
/// Default development PostgreSQL connection string.
pub const DEFAULT_DATABASE_URL: &str = "postgres://argus:argus@127.0.0.1:5432/argus";
/// Default API listen address (loopback for local development).
pub const DEFAULT_API_BIND_ADDR: &str = "127.0.0.1:8080";
/// Default internal API metrics listen address.
pub const DEFAULT_METRICS_BIND_ADDR: &str = "127.0.0.1:9090";
/// Default internal worker metrics listen address.
pub const DEFAULT_WORKER_METRICS_BIND_ADDR: &str = "127.0.0.1:9091";
/// Default static web UI directory.
pub const DEFAULT_WEB_DIR: &str = "web/dist";
/// Default authentication mode (`dev` or `api_key`).
pub const DEFAULT_AUTH_MODE: &str = "dev";
/// Default API rate limit per key per minute (0 disables limiting).
pub const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 120;
/// Default retention for large derived artifacts (PCAP/NDJSON) in days.
pub const DEFAULT_ARTIFACT_RETENTION_DAYS: u32 = 30;
/// Default retention for terminal analyses/reports/STIX in days.
pub const DEFAULT_ANALYSIS_RETENTION_DAYS: u32 = 90;
/// Default worker lease duration in seconds.
pub const DEFAULT_WORKER_LEASE_SECONDS: u64 = 60;
/// Default worker heartbeat interval in seconds.
pub const DEFAULT_WORKER_HEARTBEAT_SECONDS: u64 = 15;
/// Default worker poll interval in milliseconds.
pub const DEFAULT_WORKER_POLL_INTERVAL_MS: u64 = 250;
/// Default guest boot timeout in seconds.
pub const DEFAULT_BOOT_TIMEOUT_SECONDS: u64 = 120;
/// Default collection timeout in seconds.
pub const DEFAULT_COLLECT_TIMEOUT_SECONDS: u64 = 120;
/// Default QEMU system binary.
pub const DEFAULT_QEMU_BINARY: &str = "qemu-system-x86_64";
/// Default qemu-img binary.
pub const DEFAULT_QEMU_IMG_BINARY: &str = "qemu-img";
/// Default QMP/QGA request timeout in seconds.
pub const DEFAULT_QMP_TIMEOUT_SECONDS: u64 = 30;
/// Default ready polling interval in milliseconds.
pub const DEFAULT_READY_POLL_INTERVAL_MS: u64 = 250;
/// Default guest Frida server port.
pub const DEFAULT_FRIDA_GUEST_PORT: u16 = 27042;
/// Default Frida trace mode.
pub const DEFAULT_FRIDA_MODE: &str = "detailed";
/// Default Frida records retained per API.
pub const DEFAULT_FRIDA_MAX_RECORDS_PER_API: u64 = 200;
/// Default Frida records retained per run.
pub const DEFAULT_FRIDA_MAX_TOTAL_RECORDS: u64 = 5_000;
/// Default Frida argument length cap.
pub const DEFAULT_FRIDA_MAX_ARG_LENGTH: usize = 256;
/// Default Frida argument count cap.
pub const DEFAULT_FRIDA_MAX_ARGS: usize = 8;
/// Default Frida flush interval in milliseconds.
pub const DEFAULT_FRIDA_FLUSH_INTERVAL_MS: u64 = 250;
/// Default Frida guest buffer size.
pub const DEFAULT_FRIDA_MAX_BUFFERED_RECORDS: usize = 200;
/// Default Frida trace artifact byte cap.
pub const DEFAULT_FRIDA_MAX_TRACE_BYTES: u64 = 8 * 1024 * 1024;
/// Default per-packet capture snaplen.
pub const DEFAULT_CAPTURE_SNAPLEN: u32 = 256;
/// Default per-run PCAP byte cap.
pub const DEFAULT_CAPTURE_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default profile used when a submission does not select one.
pub const DEFAULT_DEFAULT_PROFILE: &str = "linux-debian-minimal";
/// Default Linux guest profile name.
pub const DEFAULT_PROFILE_LINUX: &str = "linux-debian-minimal";
/// Default Windows guest profile name.
pub const DEFAULT_PROFILE_WINDOWS: &str = "windows-10-default";
/// Default Linux golden image path.
pub const DEFAULT_LINUX_GOLDEN_IMAGE: &str = "/var/lib/argus/images/linux-debian-minimal.qcow2";
/// Default Windows golden image path.
pub const DEFAULT_WINDOWS_GOLDEN_IMAGE: &str = "/var/lib/argus/images/windows-10-x64.qcow2";
/// Default Linux guest memory in MiB.
pub const DEFAULT_LINUX_VM_MEMORY_MB: u32 = 1024;
/// Default Linux guest vCPU count.
pub const DEFAULT_LINUX_VM_VCPUS: u8 = 1;
/// Default Windows guest memory in MiB.
pub const DEFAULT_WINDOWS_VM_MEMORY_MB: u32 = 4096;
/// Default Windows guest vCPU count.
pub const DEFAULT_WINDOWS_VM_VCPUS: u8 = 2;

/// Errors produced while loading or validating configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("cannot read configuration file {path}: {source}")]
    Read {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The configuration is not valid TOML or does not match the schema.
    #[error("cannot parse configuration: {0}")]
    Parse(#[from] toml::de::Error),

    /// A value violates an invariant.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Configuration for one named guest profile.
///
/// `adapter` selects the guest-specific adapter in `argus-hypervisor` (for
/// example `linux` or `windows`). `extra_qemu_args` and `settings` are
/// adapter-specific escape hatches so new operating systems can be added
/// without changing the hypervisor core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestProfileConfig {
    /// Guest adapter kind (`linux`, `windows`, ...).
    pub adapter: String,
    /// Read-only golden image backing file for this profile.
    pub golden_image: PathBuf,
    /// Guest memory in MiB.
    pub memory_mb: u32,
    /// Guest vCPU count.
    pub vcpus: u8,
    /// Additional QEMU arguments appended to the base command.
    #[serde(default)]
    pub extra_qemu_args: Vec<String>,
    /// Adapter-specific string settings (paths, command names, ...).
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

impl GuestProfileConfig {
    /// Validates profile invariants.
    pub fn validate(&self, name: &str) -> Result<(), ConfigError> {
        if self.adapter.trim().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "qemu.profiles.{name}.adapter must not be empty"
            )));
        }
        if self.golden_image.as_os_str().is_empty() {
            return Err(ConfigError::Invalid(format!(
                "qemu.profiles.{name}.golden_image must not be empty"
            )));
        }
        if self.memory_mb < 128 {
            return Err(ConfigError::Invalid(format!(
                "qemu.profiles.{name}.memory_mb must be at least 128"
            )));
        }
        if self.vcpus == 0 {
            return Err(ConfigError::Invalid(format!(
                "qemu.profiles.{name}.vcpus must be greater than zero"
            )));
        }
        for argument in &self.extra_qemu_args {
            if argument.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "qemu.profiles.{name}.extra_qemu_args must not contain empty entries"
                )));
            }
        }
        for (key, value) in &self.settings {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "qemu.profiles.{name}.settings entries must be non-empty"
                )));
            }
        }
        Ok(())
    }
}

/// Returns the built-in guest profiles: Linux (default) and Windows.
pub fn default_profiles() -> BTreeMap<String, GuestProfileConfig> {
    BTreeMap::from([
        (
            DEFAULT_PROFILE_LINUX.to_string(),
            GuestProfileConfig {
                adapter: "linux".into(),
                golden_image: PathBuf::from(DEFAULT_LINUX_GOLDEN_IMAGE),
                memory_mb: DEFAULT_LINUX_VM_MEMORY_MB,
                vcpus: DEFAULT_LINUX_VM_VCPUS,
                extra_qemu_args: Vec::new(),
                settings: BTreeMap::new(),
            },
        ),
        (
            DEFAULT_PROFILE_WINDOWS.to_string(),
            GuestProfileConfig {
                adapter: "windows".into(),
                golden_image: PathBuf::from(DEFAULT_WINDOWS_GOLDEN_IMAGE),
                memory_mb: DEFAULT_WINDOWS_VM_MEMORY_MB,
                vcpus: DEFAULT_WINDOWS_VM_VCPUS,
                extra_qemu_args: Vec::new(),
                settings: BTreeMap::new(),
            },
        ),
    ])
}

/// QEMU/KVM hypervisor configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QemuConfig {
    /// QEMU system binary path or name.
    pub binary: PathBuf,
    /// qemu-img binary path or name.
    pub img_binary: PathBuf,
    /// QMP/QGA request timeout in seconds.
    pub qmp_timeout_seconds: u64,
    /// Polling interval while waiting for guest readiness.
    pub ready_poll_interval_ms: u64,
    /// Guest Frida server port.
    pub frida_guest_port: u16,
    /// Per-packet capture snaplen passed to QEMU filter-dump.
    pub capture_snaplen: u32,
    /// Per-run PCAP cap in bytes; capture stops when exceeded.
    pub capture_max_bytes: u64,
    /// Named guest profiles. Each profile selects an adapter and golden image.
    pub profiles: BTreeMap<String, GuestProfileConfig>,
}

/// Host-side Frida trace configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FridaConfig {
    /// Enable spawn-before-resume Frida tracing.
    pub enabled: bool,
    /// Trace mode: `summary` or `detailed`.
    pub mode: String,
    /// Optional path to an API list JSON; defaults to the embedded Linux list.
    pub api_list_path: Option<PathBuf>,
    /// Maximum recorded calls per API.
    pub max_records_per_api: u64,
    /// Maximum recorded calls per run.
    pub max_total_records: u64,
    /// Maximum characters per argument.
    pub max_arg_length: usize,
    /// Maximum arguments per call.
    pub max_args: usize,
    /// Script batch flush interval.
    pub flush_interval_ms: u64,
    /// Maximum buffered records before a guest flush.
    pub max_buffered_records: usize,
    /// Maximum trace artifact size in bytes.
    pub max_trace_bytes: u64,
}

impl Default for FridaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: DEFAULT_FRIDA_MODE.into(),
            api_list_path: None,
            max_records_per_api: DEFAULT_FRIDA_MAX_RECORDS_PER_API,
            max_total_records: DEFAULT_FRIDA_MAX_TOTAL_RECORDS,
            max_arg_length: DEFAULT_FRIDA_MAX_ARG_LENGTH,
            max_args: DEFAULT_FRIDA_MAX_ARGS,
            flush_interval_ms: DEFAULT_FRIDA_FLUSH_INTERVAL_MS,
            max_buffered_records: DEFAULT_FRIDA_MAX_BUFFERED_RECORDS,
            max_trace_bytes: DEFAULT_FRIDA_MAX_TRACE_BYTES,
        }
    }
}

impl FridaConfig {
    /// Validates Frida trace settings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode != "summary" && self.mode != "detailed" {
            return Err(ConfigError::Invalid(
                "frida.mode must be 'summary' or 'detailed'".into(),
            ));
        }
        if self.max_records_per_api == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_records_per_api must be greater than zero".into(),
            ));
        }
        if self.max_total_records == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_total_records must be greater than zero".into(),
            ));
        }
        if self.max_arg_length == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_arg_length must be greater than zero".into(),
            ));
        }
        if self.max_args == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_args must be greater than zero".into(),
            ));
        }
        if self.flush_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "frida.flush_interval_ms must be greater than zero".into(),
            ));
        }
        if self.max_buffered_records == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_buffered_records must be greater than zero".into(),
            ));
        }
        if self.max_trace_bytes == 0 {
            return Err(ConfigError::Invalid(
                "frida.max_trace_bytes must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

impl Default for QemuConfig {
    fn default() -> Self {
        Self {
            binary: PathBuf::from(DEFAULT_QEMU_BINARY),
            img_binary: PathBuf::from(DEFAULT_QEMU_IMG_BINARY),
            qmp_timeout_seconds: DEFAULT_QMP_TIMEOUT_SECONDS,
            ready_poll_interval_ms: DEFAULT_READY_POLL_INTERVAL_MS,
            frida_guest_port: DEFAULT_FRIDA_GUEST_PORT,
            capture_snaplen: DEFAULT_CAPTURE_SNAPLEN,
            capture_max_bytes: DEFAULT_CAPTURE_MAX_BYTES,
            profiles: default_profiles(),
        }
    }
}

impl QemuConfig {
    /// Validates QEMU configuration invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.binary.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("qemu.binary must not be empty".into()));
        }
        if self.img_binary.as_os_str().is_empty() {
            return Err(ConfigError::Invalid(
                "qemu.img_binary must not be empty".into(),
            ));
        }
        if self.qmp_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "qemu.qmp_timeout_seconds must be greater than zero".into(),
            ));
        }
        if self.ready_poll_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "qemu.ready_poll_interval_ms must be greater than zero".into(),
            ));
        }
        if self.frida_guest_port == 0 {
            return Err(ConfigError::Invalid(
                "qemu.frida_guest_port must be greater than zero".into(),
            ));
        }
        if !(64..=65_535).contains(&self.capture_snaplen) {
            return Err(ConfigError::Invalid(
                "qemu.capture_snaplen must be between 64 and 65535".into(),
            ));
        }
        if self.capture_max_bytes == 0 {
            return Err(ConfigError::Invalid(
                "qemu.capture_max_bytes must be greater than zero".into(),
            ));
        }
        if self.profiles.is_empty() {
            return Err(ConfigError::Invalid(
                "qemu.profiles must define at least one guest profile".into(),
            ));
        }
        for (name, profile) in &self.profiles {
            if name.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "qemu.profiles names must not be empty".into(),
                ));
            }
            profile.validate(name)?;
        }
        Ok(())
    }

    /// Returns a profile by name.
    pub fn profile(&self, name: &str) -> Option<&GuestProfileConfig> {
        self.profiles.get(name)
    }
}

/// API authentication and throttling configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Authentication mode: `dev` (single env key, loopback only) or `api_key` (DB key hashes).
    pub mode: String,
    /// Maximum requests per key per minute; 0 disables rate limiting.
    pub rate_limit_per_minute: u32,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: DEFAULT_AUTH_MODE.into(),
            rate_limit_per_minute: DEFAULT_RATE_LIMIT_PER_MINUTE,
        }
    }
}

impl AuthConfig {
    /// Validates authentication settings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.mode != "dev" && self.mode != "api_key" {
            return Err(ConfigError::Invalid(
                "auth.mode must be 'dev' or 'api_key'".into(),
            ));
        }
        Ok(())
    }
}

/// Retention configuration for the separate cleanup job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Days after which PCAP/NDJSON/trace artifacts are eligible for pruning.
    pub artifact_days: u32,
    /// Days after which terminal analyses and their reports/STIX are eligible for pruning.
    pub analysis_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            artifact_days: DEFAULT_ARTIFACT_RETENTION_DAYS,
            analysis_days: DEFAULT_ANALYSIS_RETENTION_DAYS,
        }
    }
}

impl RetentionConfig {
    /// Validates retention bounds.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.artifact_days == 0 || self.analysis_days == 0 {
            return Err(ConfigError::Invalid(
                "retention days must be greater than zero".into(),
            ));
        }
        if self.analysis_days < self.artifact_days {
            return Err(ConfigError::Invalid(
                "retention.analysis_days must be greater than or equal to artifact_days".into(),
            ));
        }
        Ok(())
    }
}

/// Top-level ARGUS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArgusConfig {
    /// Directory used for runtime state, artifacts, and temporary files.
    pub data_dir: PathBuf,
    /// Maximum size in bytes accepted for an uploaded sample.
    pub max_sample_bytes: u64,
    /// Maximum sample execution window in seconds.
    pub analysis_duration_seconds: u64,
    /// Maximum number of VMs that a worker may run concurrently.
    pub max_concurrent_vms: u32,
    /// PostgreSQL connection string. Override with `ARGUS_DATABASE_URL` in deployment.
    pub database_url: String,
    /// Address on which the HTTP API listens.
    pub api_bind_addr: String,
    /// Address on which the internal API metrics listener binds.
    pub metrics_bind_addr: String,
    /// Address on which the internal worker metrics listener binds.
    pub worker_metrics_bind_addr: String,
    /// Whether raw sample download is allowed through the API (disabled by default).
    pub allow_sample_download: bool,
    /// Directory containing the built static web UI (`index.html`, `pkg/`).
    pub web_dir: PathBuf,
    /// Authentication and rate-limit settings.
    pub auth: AuthConfig,
    /// Retention policy for the cleanup job.
    pub retention: RetentionConfig,
    /// Worker lease duration in seconds.
    pub worker_lease_seconds: u64,
    /// Worker heartbeat interval in seconds.
    pub worker_heartbeat_seconds: u64,
    /// Worker idle poll interval in milliseconds.
    pub worker_poll_interval_ms: u64,
    /// Guest boot timeout in seconds.
    pub boot_timeout_seconds: u64,
    /// Guest collection timeout in seconds.
    pub collect_timeout_seconds: u64,
    /// Profile selected when an API submission does not specify one.
    pub default_profile: String,
    /// Frida trace configuration.
    pub frida: FridaConfig,
    /// QEMU/KVM hypervisor configuration.
    pub qemu: QemuConfig,
}

impl Default for ArgusConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            max_sample_bytes: DEFAULT_MAX_SAMPLE_BYTES,
            analysis_duration_seconds: DEFAULT_ANALYSIS_DURATION_SECONDS,
            max_concurrent_vms: DEFAULT_MAX_CONCURRENT_VMS,
            database_url: DEFAULT_DATABASE_URL.into(),
            api_bind_addr: DEFAULT_API_BIND_ADDR.into(),
            metrics_bind_addr: DEFAULT_METRICS_BIND_ADDR.into(),
            worker_metrics_bind_addr: DEFAULT_WORKER_METRICS_BIND_ADDR.into(),
            allow_sample_download: false,
            web_dir: PathBuf::from(DEFAULT_WEB_DIR),
            auth: AuthConfig::default(),
            retention: RetentionConfig::default(),
            worker_lease_seconds: DEFAULT_WORKER_LEASE_SECONDS,
            worker_heartbeat_seconds: DEFAULT_WORKER_HEARTBEAT_SECONDS,
            worker_poll_interval_ms: DEFAULT_WORKER_POLL_INTERVAL_MS,
            boot_timeout_seconds: DEFAULT_BOOT_TIMEOUT_SECONDS,
            collect_timeout_seconds: DEFAULT_COLLECT_TIMEOUT_SECONDS,
            default_profile: DEFAULT_DEFAULT_PROFILE.into(),
            frida: FridaConfig::default(),
            qemu: QemuConfig::default(),
        }
    }
}

impl ArgusConfig {
    /// Loads configuration using `ARGUS_CONFIG` (if set) and environment overrides.
    pub fn load() -> Result<Self, ConfigError> {
        let mut config = match env::var("ARGUS_CONFIG") {
            Ok(path) if !path.is_empty() => Self::load_from_path(path)?,
            Ok(_) => Self::default(),
            Err(env::VarError::NotPresent) => Self::default(),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(ConfigError::Invalid(
                    "ARGUS_CONFIG must be valid Unicode".into(),
                ));
            }
        };
        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Loads configuration from a TOML string and validates it.
    pub fn load_from_str(raw: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(raw)?;
        config.validate()?;
        Ok(config)
    }

    /// Loads configuration from a TOML file and validates it.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::load_from_str(&raw)
    }

    /// Applies documented `ARGUS_*` environment overrides.
    ///
    /// `ARGUS_GOLDEN_IMAGE`, `ARGUS_VM_MEMORY_MB` and `ARGUS_VM_VCPUS` apply to
    /// the profile selected by `default_profile` (after `ARGUS_DEFAULT_PROFILE`).
    pub fn apply_env(&mut self) -> Result<(), ConfigError> {
        if let Some(value) = env_value("ARGUS_DATA_DIR")? {
            self.data_dir = PathBuf::from(value);
        }
        if let Some(value) = env_value("ARGUS_DATABASE_URL")? {
            self.database_url = value;
        }
        if let Some(value) = env_value("ARGUS_API_BIND_ADDR")? {
            self.api_bind_addr = value;
        }
        if let Some(value) = env_value("ARGUS_METRICS_BIND_ADDR")? {
            self.metrics_bind_addr = value;
        }
        if let Some(value) = env_value("ARGUS_WORKER_METRICS_BIND_ADDR")? {
            self.worker_metrics_bind_addr = value;
        }
        if let Some(value) = env_parse("ARGUS_ALLOW_SAMPLE_DOWNLOAD")? {
            self.allow_sample_download = value;
        }
        if let Some(value) = env_value("ARGUS_WEB_DIR")? {
            self.web_dir = PathBuf::from(value);
        }
        if let Some(value) = env_value("ARGUS_AUTH_MODE")? {
            self.auth.mode = value;
        }
        if let Some(value) = env_parse("ARGUS_RATE_LIMIT_PER_MINUTE")? {
            self.auth.rate_limit_per_minute = value;
        }
        if let Some(value) = env_parse("ARGUS_RETENTION_ARTIFACT_DAYS")? {
            self.retention.artifact_days = value;
        }
        if let Some(value) = env_parse("ARGUS_RETENTION_ANALYSIS_DAYS")? {
            self.retention.analysis_days = value;
        }
        if let Some(value) = env_parse("ARGUS_MAX_SAMPLE_BYTES")? {
            self.max_sample_bytes = value;
        }
        if let Some(value) = env_parse("ARGUS_ANALYSIS_DURATION_SECONDS")? {
            self.analysis_duration_seconds = value;
        }
        if let Some(value) = env_parse("ARGUS_MAX_CONCURRENT_VMS")? {
            self.max_concurrent_vms = value;
        }
        if let Some(value) = env_parse("ARGUS_WORKER_LEASE_SECONDS")? {
            self.worker_lease_seconds = value;
        }
        if let Some(value) = env_parse("ARGUS_WORKER_HEARTBEAT_SECONDS")? {
            self.worker_heartbeat_seconds = value;
        }
        if let Some(value) = env_parse("ARGUS_WORKER_POLL_INTERVAL_MS")? {
            self.worker_poll_interval_ms = value;
        }
        if let Some(value) = env_parse("ARGUS_BOOT_TIMEOUT_SECONDS")? {
            self.boot_timeout_seconds = value;
        }
        if let Some(value) = env_parse("ARGUS_COLLECT_TIMEOUT_SECONDS")? {
            self.collect_timeout_seconds = value;
        }
        if let Some(value) = env_value("ARGUS_DEFAULT_PROFILE")? {
            self.default_profile = value;
        }
        if let Some(value) = env_parse("ARGUS_FRIDA_ENABLED")? {
            self.frida.enabled = value;
        }
        if let Some(value) = env_value("ARGUS_FRIDA_MODE")? {
            self.frida.mode = value;
        }
        if let Some(value) = env_value("ARGUS_FRIDA_API_LIST")? {
            self.frida.api_list_path = if value.is_empty() {
                None
            } else {
                Some(PathBuf::from(value))
            };
        }
        if let Some(value) = env_value("ARGUS_QEMU_BINARY")? {
            self.qemu.binary = PathBuf::from(value);
        }
        if let Some(value) = env_value("ARGUS_QEMU_IMG_BINARY")? {
            self.qemu.img_binary = PathBuf::from(value);
        }

        let profile_override = env_value("ARGUS_GOLDEN_IMAGE")?;
        let memory_override = env_parse::<u32>("ARGUS_VM_MEMORY_MB")?;
        let vcpu_override = env_parse::<u8>("ARGUS_VM_VCPUS")?;
        if profile_override.is_some() || memory_override.is_some() || vcpu_override.is_some() {
            let profile_name = self.default_profile.clone();
            let profile = self.qemu.profiles.get_mut(&profile_name).ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "default_profile '{profile_name}' is not defined in qemu.profiles"
                ))
            })?;
            if let Some(value) = profile_override {
                profile.golden_image = PathBuf::from(value);
            }
            if let Some(value) = memory_override {
                profile.memory_mb = value;
            }
            if let Some(value) = vcpu_override {
                profile.vcpus = value;
            }
        }
        Ok(())
    }

    /// Validates invariants that must hold before the service starts.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("data_dir must not be empty".into()));
        }
        if self.database_url.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "database_url must not be empty".into(),
            ));
        }
        if self.api_bind_addr.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "api_bind_addr must not be empty".into(),
            ));
        }
        if self.api_bind_addr.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Invalid(
                "api_bind_addr must be a valid socket address".into(),
            ));
        }
        if !self.metrics_bind_addr.is_empty()
            && self
                .metrics_bind_addr
                .parse::<std::net::SocketAddr>()
                .is_err()
        {
            return Err(ConfigError::Invalid(
                "metrics_bind_addr must be empty or a valid socket address".into(),
            ));
        }
        if self.max_sample_bytes == 0 {
            return Err(ConfigError::Invalid(
                "max_sample_bytes must be greater than zero".into(),
            ));
        }
        self.auth.validate()?;
        self.retention.validate()?;
        if self.analysis_duration_seconds == 0 {
            return Err(ConfigError::Invalid(
                "analysis_duration_seconds must be greater than zero".into(),
            ));
        }
        if self.max_concurrent_vms == 0 {
            return Err(ConfigError::Invalid(
                "max_concurrent_vms must be greater than zero".into(),
            ));
        }
        if self.worker_lease_seconds == 0 {
            return Err(ConfigError::Invalid(
                "worker_lease_seconds must be greater than zero".into(),
            ));
        }
        if self.worker_heartbeat_seconds == 0
            || self.worker_heartbeat_seconds >= self.worker_lease_seconds
        {
            return Err(ConfigError::Invalid(
                "worker_heartbeat_seconds must be greater than zero and less than worker_lease_seconds"
                    .into(),
            ));
        }
        if self.worker_poll_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "worker_poll_interval_ms must be greater than zero".into(),
            ));
        }
        if self.boot_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "boot_timeout_seconds must be greater than zero".into(),
            ));
        }
        self.frida.validate()?;
        if self.collect_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "collect_timeout_seconds must be greater than zero".into(),
            ));
        }
        self.qemu.validate()?;
        if !self.qemu.profiles.contains_key(&self.default_profile) {
            return Err(ConfigError::Invalid(format!(
                "default_profile '{}' is not defined in qemu.profiles",
                self.default_profile
            )));
        }
        Ok(())
    }
}

fn env_value(key: &str) -> Result<Option<String>, ConfigError> {
    match env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            Err(ConfigError::Invalid(format!("{key} must be valid Unicode")))
        }
    }
}

fn env_parse<T>(key: &str) -> Result<Option<T>, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    let Some(raw) = env_value(key)? else {
        return Ok(None);
    };
    let parsed = raw
        .parse::<T>()
        .map_err(|error| ConfigError::Invalid(format!("{key} is invalid: {error}")))?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = ArgusConfig::default();
        assert!(config.validate().is_ok());
        assert_eq!(config.max_sample_bytes, DEFAULT_MAX_SAMPLE_BYTES);
        assert_eq!(config.max_concurrent_vms, DEFAULT_MAX_CONCURRENT_VMS);
        assert_eq!(config.database_url, DEFAULT_DATABASE_URL);
        assert_eq!(config.api_bind_addr, DEFAULT_API_BIND_ADDR);
        assert_eq!(config.default_profile, DEFAULT_DEFAULT_PROFILE);
        assert_eq!(config.qemu.binary, PathBuf::from(DEFAULT_QEMU_BINARY));
        assert_eq!(config.qemu.profiles.len(), 2);
        let linux = config
            .qemu
            .profile(DEFAULT_PROFILE_LINUX)
            .expect("linux profile");
        assert_eq!(linux.adapter, "linux");
        assert_eq!(linux.memory_mb, DEFAULT_LINUX_VM_MEMORY_MB);
        let windows = config
            .qemu
            .profile(DEFAULT_PROFILE_WINDOWS)
            .expect("windows profile");
        assert_eq!(windows.adapter, "windows");
        assert_eq!(windows.memory_mb, DEFAULT_WINDOWS_VM_MEMORY_MB);
    }

    #[test]
    fn partial_toml_overrides_defaults() {
        let config = ArgusConfig::load_from_str(
            "max_sample_bytes = 1024\napi_bind_addr = \"0.0.0.0:9000\"\n",
        )
        .expect("valid config");
        assert_eq!(config.max_sample_bytes, 1024);
        assert_eq!(config.api_bind_addr, "0.0.0.0:9000");
        assert_eq!(config.data_dir, PathBuf::from(DEFAULT_DATA_DIR));
        assert_eq!(
            config.analysis_duration_seconds,
            DEFAULT_ANALYSIS_DURATION_SECONDS
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let error = ArgusConfig::load_from_str("unknown_key = true\n");
        assert!(matches!(error, Err(ConfigError::Parse(_))));
    }

    #[test]
    fn invalid_values_are_rejected() {
        assert!(matches!(
            ArgusConfig::load_from_str("max_concurrent_vms = 0\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            ArgusConfig::load_from_str("worker_heartbeat_seconds = 60\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            ArgusConfig::load_from_str("database_url = \"\"\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            ArgusConfig::load_from_str(
                "[qemu.profiles.linux-debian-minimal]\nadapter = \"linux\"\ngolden_image = \"/tmp/x.qcow2\"\nmemory_mb = 64\nvcpus = 1\n"
            ),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn qemu_and_profile_section_override_defaults() {
        let config = ArgusConfig::load_from_str(
            "[qemu]\nfrida_guest_port = 27043\n\n\
             [qemu.profiles.linux-debian-minimal]\n\
             adapter = \"linux\"\ngolden_image = \"/tmp/linux.qcow2\"\nmemory_mb = 2048\nvcpus = 4\n",
        )
        .expect("valid config");
        assert_eq!(config.qemu.frida_guest_port, 27043);
        assert_eq!(config.qemu.binary, PathBuf::from(DEFAULT_QEMU_BINARY));
        let linux = config
            .qemu
            .profile(DEFAULT_PROFILE_LINUX)
            .expect("linux profile");
        assert_eq!(linux.memory_mb, 2048);
        assert_eq!(linux.vcpus, 4);
        assert_eq!(linux.golden_image, PathBuf::from("/tmp/linux.qcow2"));
        assert_eq!(config.default_profile, DEFAULT_PROFILE_LINUX);
    }

    #[test]
    fn frida_and_capture_sections_validate() {
        let defaults = ArgusConfig::default();
        assert!(defaults.frida.enabled);
        assert_eq!(defaults.frida.mode, DEFAULT_FRIDA_MODE);
        assert_eq!(defaults.qemu.capture_snaplen, DEFAULT_CAPTURE_SNAPLEN);
        assert_eq!(defaults.qemu.capture_max_bytes, DEFAULT_CAPTURE_MAX_BYTES);

        let config = ArgusConfig::load_from_str(
            "[frida]\nenabled = false\nmode = \"summary\"\nmax_total_records = 10\n\n\
             [qemu]\ncapture_snaplen = 128\ncapture_max_bytes = 4096\n",
        )
        .expect("valid config");
        assert!(!config.frida.enabled);
        assert_eq!(config.frida.mode, "summary");
        assert_eq!(config.frida.max_total_records, 10);
        assert_eq!(config.qemu.capture_snaplen, 128);
        assert_eq!(config.qemu.capture_max_bytes, 4096);

        assert!(matches!(
            ArgusConfig::load_from_str("[frida]\nmode = \"verbose\"\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            ArgusConfig::load_from_str("[qemu]\ncapture_snaplen = 32\n"),
            Err(ConfigError::Invalid(_))
        ));
    }

    #[test]
    fn default_profile_must_exist() {
        let error = ArgusConfig::load_from_str("default_profile = \"missing\"\n");
        assert!(matches!(error, Err(ConfigError::Invalid(_))));
    }
    #[test]
    fn m7_auth_metrics_and_retention_validate() {
        let config = ArgusConfig::load_from_str(
            "auth = { mode = \"api_key\", rate_limit_per_minute = 5 }\nmetrics_bind_addr = \"127.0.0.1:9191\"\nallow_sample_download = true\nretention = { artifact_days = 7, analysis_days = 30 }\n",
        )
        .expect("valid m7 config");
        assert_eq!(config.auth.mode, "api_key");
        assert_eq!(config.auth.rate_limit_per_minute, 5);
        assert_eq!(config.metrics_bind_addr, "127.0.0.1:9191");
        assert!(config.allow_sample_download);
        assert_eq!(config.retention.artifact_days, 7);
        assert!(matches!(
            ArgusConfig::load_from_str("[auth]\nmode = \"none\"\n"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            ArgusConfig::load_from_str("[retention]\nartifact_days = 40\nanalysis_days = 30\n"),
            Err(ConfigError::Invalid(_))
        ));
    }
}
