//! Typed configuration for ARGUS.
//!
//! Configuration is loaded from TOML and validated before any service starts.
//! Secrets are deliberately not part of this crate.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Default directory for local runtime data.
pub const DEFAULT_DATA_DIR: &str = "./.argus";
/// Default maximum accepted sample size (100 MiB).
pub const DEFAULT_MAX_SAMPLE_BYTES: u64 = 100 * 1024 * 1024;
/// Default maximum sample execution window.
pub const DEFAULT_ANALYSIS_DURATION_SECONDS: u64 = 120;
/// Default number of VMs a single worker may run concurrently.
pub const DEFAULT_MAX_CONCURRENT_VMS: u32 = 1;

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
}

impl Default for ArgusConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(DEFAULT_DATA_DIR),
            max_sample_bytes: DEFAULT_MAX_SAMPLE_BYTES,
            analysis_duration_seconds: DEFAULT_ANALYSIS_DURATION_SECONDS,
            max_concurrent_vms: DEFAULT_MAX_CONCURRENT_VMS,
        }
    }
}

impl ArgusConfig {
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

    /// Validates invariants that must hold before the service starts.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.data_dir.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("data_dir must not be empty".into()));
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
        Ok(())
    }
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
    }

    #[test]
    fn partial_toml_overrides_defaults() {
        let config = ArgusConfig::load_from_str("max_sample_bytes = 1024\n").expect("valid config");
        assert_eq!(config.max_sample_bytes, 1024);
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
        let error = ArgusConfig::load_from_str("max_concurrent_vms = 0\n");
        assert!(matches!(error, Err(ConfigError::Invalid(_))));
    }
}
