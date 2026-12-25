//! Versioned report schema and validation for ARGUS.
//!
//! The top-level report is intentionally bounded: full event streams and packet
//! captures are stored as separate artifacts referenced from this document.

use argus_analysis::{AnalysisOutput, IndicatorKind, ProcessNode};
use argus_domain::{Analysis, AnalysisId, AnalysisStatus, SampleSha256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use time::OffsetDateTime;
use time::serde::rfc3339;

mod stix;
#[cfg(test)]
mod stix_schema_assets;
pub use argus_analysis::{Finding, Severity};
pub use stix::*;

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

    /// A finding violates the report/finding contract.
    #[error("invalid finding: {0}")]
    InvalidFinding(String),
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
    /// Bounded process-tree summary (one node per observed execution).
    pub process_tree: Vec<ProcessNode>,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
        let actual_processes = usize::try_from(self.summary.process_count).unwrap_or(usize::MAX);
        if actual_processes != self.process_tree.len() {
            return Err(ReportError::CounterMismatch {
                field: "process_count",
                actual: actual_processes,
                expected: self.process_tree.len(),
            });
        }
        for finding in &self.findings {
            if finding.rule_id.trim().is_empty() {
                return Err(ReportError::InvalidFinding(
                    "rule_id must not be empty".into(),
                ));
            }
            if finding.rule_version == 0 {
                return Err(ReportError::InvalidFinding(format!(
                    "finding {} has version 0",
                    finding.rule_id
                )));
            }
            if finding.confidence > 100 {
                return Err(ReportError::InvalidFinding(format!(
                    "finding {} confidence exceeds 100",
                    finding.rule_id
                )));
            }
            if finding.evidence.is_empty() {
                return Err(ReportError::InvalidFinding(format!(
                    "finding {} has no evidence",
                    finding.rule_id
                )));
            }
            if finding
                .attack_techniques
                .iter()
                .any(|technique| !technique.starts_with('T'))
            {
                return Err(ReportError::InvalidFinding(format!(
                    "finding {} has an invalid ATT&CK technique",
                    finding.rule_id
                )));
            }
        }
        Ok(())
    }
}

/// Inputs used to build a bounded report from an analysis result.
pub struct ReportInput<'a> {
    /// Analysis metadata snapshot.
    pub analysis: &'a Analysis,
    /// Status recorded in the report (`completed` for a successful run).
    pub status: AnalysisStatus,
    /// Guest image identifier observed at runtime.
    pub image_id: Option<String>,
    /// Final completion timestamp.
    pub finished_at: Option<OffsetDateTime>,
    /// Normalized analysis output.
    pub output: &'a AnalysisOutput,
    /// Artifact manifest entries (excluding the report artifact itself).
    pub artifacts: Vec<Artifact>,
    /// Hash of the redacted effective configuration.
    pub config_hash: String,
    /// SHA-256 of the golden image, if known.
    pub image_sha256: Option<String>,
    /// Component versions for provenance.
    pub versions: BTreeMap<String, String>,
}

/// Builds a validated bounded report from analysis output and artifact refs.
pub fn build_report(input: ReportInput<'_>) -> Report {
    let mut seen = BTreeSet::new();
    let mut iocs = Vec::new();
    for indicator in &input.output.iocs {
        let kind = match indicator.kind {
            IndicatorKind::Sha256 => IocKind::Sha256,
            IndicatorKind::Domain => IocKind::Domain,
            IndicatorKind::Ipv4 => IocKind::Ipv4,
            IndicatorKind::Url => IocKind::Url,
            IndicatorKind::FilePath => IocKind::FilePath,
            IndicatorKind::RegistryKey => IocKind::RegistryKey,
            IndicatorKind::Mutex => IocKind::Mutex,
        };
        if seen.insert((kind, indicator.value.clone())) {
            iocs.push(Ioc {
                kind,
                value: indicator.value.clone(),
                source: indicator.source.clone(),
                confidence: indicator.confidence.min(100),
            });
        }
    }

    let findings = input.output.findings.clone();
    let truncated = input.output.truncated || input.artifacts.iter().any(|item| item.truncated);
    let summary = ReportSummary {
        event_count: input.output.events.len() as u64,
        api_call_count: input.output.api_call_count,
        process_count: input.output.process_tree.len() as u64,
        ioc_count: iocs.len(),
        finding_count: findings.len(),
        truncated,
    };
    Report {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        analysis: AnalysisInfo {
            id: input.analysis.id,
            sample_sha256: input.analysis.sample_sha256.clone(),
            status: input.status,
            image_id: input.image_id.or_else(|| input.analysis.image_id.clone()),
            network_mode: input.analysis.network_mode.clone(),
            started_at: input.analysis.started_at,
            finished_at: input.finished_at,
        },
        summary,
        iocs,
        findings,
        process_tree: input.output.process_tree.clone(),
        artifacts: input.artifacts,
        provenance: Provenance {
            config_hash: input.config_hash,
            image_sha256: input.image_sha256,
            versions: input.versions,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argus_analysis::Indicator;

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
            process_tree: Vec::new(),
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

    #[test]
    fn build_report_includes_process_tree_and_consistent_counters() {
        let now = OffsetDateTime::now_utc();
        let sha = SampleSha256::parse(&"d".repeat(64)).expect("digest");
        let analysis = Analysis {
            id: AnalysisId::generate(),
            sample_sha256: sha.clone(),
            status: AnalysisStatus::Reporting,
            profile: "linux-debian-minimal".into(),
            image_id: Some("image-1".into()),
            network_mode: "isolated".into(),
            attempts: 1,
            worker_id: Some("worker".into()),
            lease_expires_at: None,
            cancel_requested_at: None,
            created_at: now,
            started_at: Some(now),
            finished_at: None,
            error_code: None,
            error_message: None,
        };
        let output = AnalysisOutput {
            events: Vec::new(),
            process_tree: vec![ProcessNode {
                process_guid: "linux:20:1".into(),
                pid: 20,
                ppid: Some(10),
                name: "sh".into(),
                exe: Some("/bin/sh".into()),
                args: vec!["/bin/sh".into()],
                uid: Some(1000),
                started_at: now,
            }],
            iocs: vec![Indicator {
                kind: IndicatorKind::Sha256,
                value: sha.as_str().to_string(),
                source: "sample".into(),
                confidence: 100,
            }],
            findings: Vec::new(),
            ruleset_version: "test".into(),
            api_call_count: 0,
            network: Default::default(),
            truncated: false,
        };
        let report = build_report(ReportInput {
            analysis: &analysis,
            status: AnalysisStatus::Completed,
            image_id: Some("image-1".into()),
            finished_at: Some(now),
            output: &output,
            artifacts: vec![Artifact {
                kind: "audit_log".into(),
                sha256: sha.as_str().to_string(),
                size_bytes: 42,
                truncated: false,
            }],
            config_hash: "0".repeat(64),
            image_sha256: None,
            versions: BTreeMap::from([("argus".into(), "test".into())]),
        });
        report.validate().expect("valid report");
        assert_eq!(report.summary.process_count, 1);
        assert_eq!(report.process_tree[0].pid, 20);
        assert_eq!(report.summary.ioc_count, 1);
    }
}
