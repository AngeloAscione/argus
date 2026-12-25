//! Typed configuration for ARGUS.
//!
//! Configuration is loaded from TOML and validated before any service starts.
//! Secrets are deliberately not part of this crate; API keys are supplied via
//! environment variables by the service entrypoint.

use serde::{Deserialize, Serialize};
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
            worker_lease_seconds: DEFAULT_WORKER_LEASE_SECONDS,
            worker_heartbeat_seconds: DEFAULT_WORKER_HEARTBEAT_SECONDS,
            worker_poll_interval_ms: DEFAULT_WORKER_POLL_INTERVAL_MS,
            boot_timeout_seconds: DEFAULT_BOOT_TIMEOUT_SECONDS,
            collect_timeout_seconds: DEFAULT_COLLECT_TIMEOUT_SECONDS,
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
        if self.max_sample_bytes == 0 {
            return Err(ConfigError::Invalid(
                "max_sample_bytes must be greater than zero".into(),
            ));
        }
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
        if self.collect_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "collect_timeout_seconds must be greater than zero".into(),
            ));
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
    }
}
