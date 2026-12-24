//! Versioned report schema and validation for ARGUS.
//!
//! The top-level report is intentionally bounded: full event streams and packet
//! captures are stored as separate artifacts referenced from this document.

use argus_domain::{AnalysisId, AnalysisStatus, SampleSha256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Current report schema version (SemVer major.minor).
pub const REPORT_SCHEMA_VERSION: &str = "1.0";

/// Validation errors for a report document.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReportError {
    /// The report declares a schema version this crate does not support.
    #[error("unsupported report schema version: {0}")]
    UnsupportedSchemaVersion(String),

    /// A summary counter does not match the corresponding collection.
    #[error("summary counter {field} is {actual}, expected {expected}")]
    CounterMismatch {
        /// Name of the inconsistent field.
        field: &'static str,
        /// Value recorded in the summary.
        actual: usize,
        /// Value derived from the collection.
        expected: usize,
    },
}

/// Top-level analysis report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Report schema version.
    pub schema_version: String,
    /// Analysis identity and execution metadata.
    pub analysis: AnalysisInfo,
    /// Bounded counters and aggregate flags.
    pub summary: ReportSummary,
    /// Deduplicated indicators extracted from the analysis.
    pub iocs: Vec<Ioc>,
    /// Rule-based findings with evidence references.
    pub findings: Vec<Finding>,
    /// Artifact references with hashes and sizes.
    pub artifacts: Vec<Artifact>,
    /// Versions, hashes, and configuration provenance.
    pub provenance: Provenance,
}

/// Identity and execution metadata for an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisInfo {
    /// Analysis identifier.
    pub id: AnalysisId,
    /// SHA-256 of the analyzed sample.
    pub sample_sha256: SampleSha256,
    /// Final or current analysis status.
    pub status: AnalysisStatus,
    /// Guest image profile or identifier.
    pub image_id: Option<String>,
    /// Network isolation mode used for the run.
    pub network_mode: String,
    /// UTC start timestamp, if the run started.
    #[serde(with = "rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    /// UTC completion timestamp, if the run ended.
    #[serde(with = "rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

/// Bounded aggregate counters for the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportSummary {
    /// Number of normalized behavior events.
    pub event_count: u64,
    /// Number of observed API calls.
    pub api_call_count: u64,
    /// Number of processes in the traced process tree.
    pub process_count: u64,
    /// Number of IOCs in `Report::iocs`.
    pub ioc_count: usize,
    /// Number of findings in `Report::findings`.
    pub finding_count: usize,
    /// True if any collector hit its configured limit.
    pub truncated: bool,
}

/// Type of indicator of compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    /// SHA-256 digest.
    Sha256,
    /// Domain name.
    Domain,
    /// IPv4 address.
    Ipv4,
    /// URL.
    Url,
    /// File system path.
    FilePath,
    /// Windows registry key or value.
    RegistryKey,
    /// Named mutex.
    Mutex,
}

/// A deduplicated indicator of compromise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ioc {
    /// Indicator type.
    pub kind: IocKind,
    /// Normalized indicator value.
    pub value: String,
    /// Collector or rule that produced the indicator.
    pub source: String,
    /// Confidence in the range 0..=100.
    pub confidence: u8,
}

/// Severity assigned by a detection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low severity.
    Low,
    /// Medium severity.
    Medium,
    /// High severity.
    High,
    /// Critical severity.
    Critical,
}

/// A rule-based finding backed by evidence references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Rule version.
    pub rule_version: u32,
    /// Human-readable title.
    pub title: String,
    /// Rule severity.
    pub severity: Severity,
    /// Confidence in the range 0..=100.
    pub confidence: u8,
    /// MITRE ATT&CK technique identifiers.
    pub attack_techniques: Vec<String>,
    /// References to supporting events or artifacts.
    pub evidence: Vec<String>,
}

/// Reference to an immutable artifact produced by an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Artifact kind, for example `events` or `pcap`.
    pub kind: String,
    /// Lowercase SHA-256 of the artifact bytes.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// True if the collector truncated this artifact.
    pub truncated: bool,
}

/// Provenance information required for reproducibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// SHA-256 of the effective redacted configuration.
    pub config_hash: String,
    /// SHA-256 of the golden image, if known.
    pub image_sha256: Option<String>,
    /// Tool and component versions keyed by component name.
    pub versions: BTreeMap<String, String>,
}

impl Report {
    /// Validates schema version and summary counter consistency.
    pub fn validate(&self) -> Result<(), ReportError> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(ReportError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.summary.ioc_count != self.iocs.len() {
            return Err(ReportError::CounterMismatch {
                field: "ioc_count",
                actual: self.summary.ioc_count,
                expected: self.iocs.len(),
            });
        }
        if self.summary.finding_count != self.findings.len() {
            return Err(ReportError::CounterMismatch {
                field: "finding_count",
                actual: self.summary.finding_count,
                expected: self.findings.len(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> Report {
        Report {
            schema_version: REPORT_SCHEMA_VERSION.to_string(),
            analysis: AnalysisInfo {
                id: AnalysisId::generate(),
                sample_sha256: SampleSha256::parse(&"c".repeat(64)).expect("valid digest"),
                status: AnalysisStatus::Completed,
                image_id: Some("windows-10-x64".into()),
                network_mode: "isolated".into(),
                started_at: Some(OffsetDateTime::now_utc()),
                finished_at: Some(OffsetDateTime::now_utc()),
            },
            summary: ReportSummary {
                event_count: 0,
                api_call_count: 0,
                process_count: 0,
                ioc_count: 1,
                finding_count: 0,
                truncated: false,
            },
            iocs: vec![Ioc {
                kind: IocKind::Sha256,
                value: "c".repeat(64),
                source: "sample".into(),
                confidence: 100,
            }],
            findings: Vec::new(),
            artifacts: Vec::new(),
            provenance: Provenance {
                config_hash: "0".repeat(64),
                image_sha256: None,
                versions: BTreeMap::from([("argus".into(), env!("CARGO_PKG_VERSION").into())]),
            },
        }
    }

    #[test]
    fn report_roundtrips_as_json() {
        let report = sample_report();
        let json = serde_json::to_string(&report).expect("serialize report");
        let decoded: Report = serde_json::from_str(&json).expect("deserialize report");
        assert_eq!(decoded, report);
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn validation_rejects_mismatched_counters() {
        let mut report = sample_report();
        report.summary.ioc_count = 2;
        assert!(matches!(
            report.validate(),
            Err(ReportError::CounterMismatch {
                field: "ioc_count",
                ..
            })
        ));
    }

    #[test]
    fn validation_rejects_unknown_schema_version() {
        let mut report = sample_report();
        report.schema_version = "2.0".into();
        assert!(matches!(
            report.validate(),
            Err(ReportError::UnsupportedSchemaVersion(_))
        ));
    }
}
