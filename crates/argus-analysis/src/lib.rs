//! Behavioral analysis for ARGUS.
//!
//! Milestone M4 implements bounded Linux auditd normalization and a process
//! tree from `execve` records. Correlating Windows `ProcessGuid` telemetry,
//! richer Frida/network correlation, rules, and IOC extraction beyond the
//! sample hash are extended in M5/M6.

use argus_collectors::audit::{
    AuditLog, AuditRecord, DEFAULT_MAX_AUDIT_BYTES, DEFAULT_MAX_AUDIT_RECORDS, parse_audit_log,
};
use argus_collectors::frida::FridaTraceSummary;
use argus_collectors::pcap::{DEFAULT_MAX_PCAP_PACKETS, PcapSummary, parse_pcap};
use argus_domain::SampleSha256;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use time::serde::rfc3339;

/// A normalized behavior event shared by all telemetry sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorEvent {
    /// Stable synthetic event identifier.
    pub id: String,
    /// Event timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Telemetry source (`auditd`, ...).
    pub source: String,
    /// Normalized category (`process`, `file`, `network`, `syscall`).
    pub category: String,
    /// Audit rule key, when present.
    pub key: Option<String>,
    /// Process identifier.
    pub pid: Option<u32>,
    /// Parent process identifier.
    pub ppid: Option<u32>,
    /// User identifier.
    pub uid: Option<u32>,
    /// Executable path when reported.
    pub exe: Option<String>,
    /// Arguments when reported.
    pub args: Vec<String>,
    /// Target path for file events when reported.
    pub path: Option<String>,
    /// Success flag when reported.
    pub success: Option<bool>,
    /// Additional normalized key/value details (network fields, ...).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

/// One process observed through an `execve`/`execveat` audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNode {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier.
    pub ppid: Option<u32>,
    /// Short process name.
    pub name: String,
    /// Executable path when reported.
    pub exe: Option<String>,
    /// Executed arguments when reported.
    pub args: Vec<String>,
    /// User identifier when reported.
    pub uid: Option<u32>,
    /// Start timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub started_at: OffsetDateTime,
}

/// Indicator kind extracted by analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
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

/// Deduplicated indicator produced by analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    /// Indicator type.
    pub kind: IndicatorKind,
    /// Normalized value.
    pub value: String,
    /// Producing collector or heuristic.
    pub source: String,
    /// Confidence in the range 0..=100.
    pub confidence: u8,
}

/// Bounded result of analyzing collected artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AnalysisOutput {
    /// Normalized behavior events.
    pub events: Vec<BehaviorEvent>,
    /// Process tree nodes in chronological order.
    pub process_tree: Vec<ProcessNode>,
    /// Deduplicated indicators.
    pub iocs: Vec<Indicator>,
    /// Number of observed API calls (from the Frida summary when present).
    pub api_call_count: u64,
    /// Parsed network flows and application records.
    pub network: PcapSummary,
    /// True if a parser hit a configured bound.
    pub truncated: bool,
}

/// One collected artifact passed to analysis.
#[derive(Debug, Clone, Copy)]
pub struct ArtifactInput<'a> {
    /// Artifact kind, for example `audit_log`.
    pub kind: &'a str,
    /// Raw artifact bytes.
    pub bytes: &'a [u8],
}

/// Analyzes available artifacts into normalized events, process tree, and IOCs.
///
/// Unknown or binary artifacts (for example PCAP or EVTX) remain canonical
/// artifacts; their specialized parsers arrive in M5/M6. Malformed audit lines
/// are skipped by the bounded collector.
pub fn analyze_artifacts(
    sample_sha256: &SampleSha256,
    artifacts: &[ArtifactInput<'_>],
) -> AnalysisOutput {
    let mut output = AnalysisOutput::default();
    output.iocs.push(Indicator {
        kind: IndicatorKind::Sha256,
        value: sample_sha256.as_str().to_string(),
        source: "sample".into(),
        confidence: 100,
    });

    for artifact in artifacts {
        match artifact.kind {
            "audit_log" => {
                let audit = parse_audit_log(
                    artifact.bytes,
                    DEFAULT_MAX_AUDIT_BYTES,
                    DEFAULT_MAX_AUDIT_RECORDS,
                );
                output.truncated |= audit.truncated;
                extend_from_audit(&audit, &mut output);
            }
            "pcap" => {
                let summary = parse_pcap(artifact.bytes, DEFAULT_MAX_PCAP_PACKETS);
                output.truncated |= summary.truncated;
                extend_from_pcap(&summary, &mut output);
                output.network = summary;
            }
            "frida_summary" => {
                if let Ok(summary) = serde_json::from_slice::<FridaTraceSummary>(artifact.bytes) {
                    output.api_call_count = output.api_call_count.max(summary.total_calls);
                    output.truncated |= summary.truncated;
                }
            }
            _ => {}
        }
    }

    output.events.sort_by(|left, right| {
        left.timestamp
            .cmp(&right.timestamp)
            .then_with(|| left.id.cmp(&right.id))
    });
    output.process_tree.sort_by(|left, right| {
        left.started_at
            .cmp(&right.started_at)
            .then_with(|| left.pid.cmp(&right.pid))
    });
    output
}

#[derive(Default)]
struct AuditGroup {
    syscall: Option<AuditRecord>,
    execve_fields: Vec<BTreeMap<String, String>>,
}

fn extend_from_audit(audit: &AuditLog, output: &mut AnalysisOutput) {
    // Audit records from one syscall share timestamp and serial.
    let mut groups: BTreeMap<(i128, u64), AuditGroup> = BTreeMap::new();
    for record in &audit.records {
        let key = (record.timestamp.unix_timestamp_nanos(), record.serial);
        let group = groups.entry(key).or_default();
        match record.record_type.as_str() {
            "SYSCALL" => {
                if group.syscall.is_none() {
                    group.syscall = Some(record.clone());
                }
            }
            "EXECVE" => group.execve_fields.push(record.fields.clone()),
            _ => {}
        }
    }

    for group in groups.into_values() {
        let Some(syscall) = group.syscall else {
            continue;
        };
        let fields = &syscall.fields;
        let args = collect_exec_args(&group.execve_fields);
        let key = fields.get("key").cloned();
        let category = classify(key.as_deref(), fields);
        let is_exec = category == "process"
            || fields
                .get("syscall")
                .and_then(|value| value.parse::<u32>().ok())
                .is_some_and(|syscall_number| is_execve(syscall_number, fields));

        let pid = parse_u32(fields.get("pid"));
        let ppid = parse_u32(fields.get("ppid"));
        let uid = parse_u32(fields.get("uid"));
        let exe = fields
            .get("exe")
            .filter(|value| !value.is_empty() && value.as_str() != "(null)")
            .cloned();
        let success = fields
            .get("success")
            .map(|value| value == "yes" || value == "1");
        let path = fields
            .get("name")
            .or_else(|| fields.get("path"))
            .filter(|value| !value.is_empty() && value.as_str() != "(null)")
            .cloned();

        let event = BehaviorEvent {
            id: format!(
                "audit:{}:{}:{}",
                syscall.timestamp.unix_timestamp_nanos(),
                syscall.serial,
                pid.map_or_else(|| "x".to_string(), |value| value.to_string())
            ),
            timestamp: syscall.timestamp,
            source: "auditd".into(),
            category: category.into(),
            key: key.clone(),
            pid,
            ppid,
            uid,
            exe: exe.clone(),
            args: args.clone(),
            path,
            success,
            details: BTreeMap::new(),
        };
        output.events.push(event);

        if is_exec && let Some(pid) = pid {
            let name = fields
                .get("comm")
                .filter(|value| !value.is_empty() && value.as_str() != "(null)")
                .cloned()
                .or_else(|| {
                    exe.as_deref()
                        .and_then(|value| value.rsplit('/').next())
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| {
                    args.first()
                        .and_then(|value| value.rsplit('/').next())
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "unknown".into());
            output.process_tree.push(ProcessNode {
                pid,
                ppid,
                name,
                exe,
                args,
                uid,
                started_at: syscall.timestamp,
            });
        }
    }
}

fn extend_from_pcap(summary: &PcapSummary, output: &mut AnalysisOutput) {
    for dns in &summary.dns {
        let mut details = BTreeMap::new();
        details.insert("domain".into(), dns.query.clone());
        details.insert("qtype".into(), dns.qtype.to_string());
        details.insert("is_response".into(), dns.is_response.to_string());
        if let Some(rcode) = dns.rcode {
            details.insert("rcode".into(), rcode.to_string());
        }
        details.insert("src_ip".into(), dns.src_ip.clone());
        details.insert("dst_ip".into(), dns.dst_ip.clone());
        output.events.push(BehaviorEvent {
            id: format!(
                "network:dns:{}:{}",
                dns.timestamp.unix_timestamp_nanos(),
                output.events.len()
            ),
            timestamp: dns.timestamp,
            source: "network".into(),
            category: "dns".into(),
            key: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(dns.query.clone()),
            success: Some(!dns.is_response || dns.rcode == Some(0)),
            details,
        });
    }
    for http in &summary.http {
        let mut details = BTreeMap::new();
        details.insert("method".into(), http.method.clone());
        details.insert("uri".into(), http.uri.clone());
        if let Some(host) = &http.host {
            details.insert("host".into(), host.clone());
        }
        if let Some(agent) = &http.user_agent {
            details.insert("user_agent".into(), agent.clone());
        }
        details.insert("src_ip".into(), http.src_ip.clone());
        details.insert("dst_ip".into(), http.dst_ip.clone());
        output.events.push(BehaviorEvent {
            id: format!(
                "network:http:{}:{}",
                http.timestamp.unix_timestamp_nanos(),
                output.events.len()
            ),
            timestamp: http.timestamp,
            source: "network".into(),
            category: "http".into(),
            key: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(http.uri.clone()),
            success: Some(true),
            details,
        });
    }
    for tls in &summary.tls {
        let mut details = BTreeMap::new();
        details.insert("sni".into(), tls.sni.clone());
        details.insert("src_ip".into(), tls.src_ip.clone());
        details.insert("dst_ip".into(), tls.dst_ip.clone());
        output.events.push(BehaviorEvent {
            id: format!(
                "network:tls:{}:{}",
                tls.timestamp.unix_timestamp_nanos(),
                output.events.len()
            ),
            timestamp: tls.timestamp,
            source: "network".into(),
            category: "tls".into(),
            key: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(tls.sni.clone()),
            success: Some(true),
            details,
        });
    }
}

fn collect_exec_args(records: &[BTreeMap<String, String>]) -> Vec<String> {
    let mut indexed: BTreeMap<u32, String> = BTreeMap::new();
    for fields in records {
        for (key, value) in fields {
            let Some(index) = key
                .strip_prefix('a')
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            indexed.entry(index).or_insert_with(|| value.clone());
        }
    }
    indexed.into_values().collect()
}

fn classify(key: Option<&str>, fields: &BTreeMap<String, String>) -> &'static str {
    if let Some(key) = key {
        if key.contains("exec") {
            return "process";
        }
        if key.contains("file") || key.contains("file_access") {
            return "file";
        }
        if key.contains("net") || key.contains("network") {
            return "network";
        }
    }
    if fields
        .get("syscall")
        .and_then(|value| value.parse::<u32>().ok())
        .is_some_and(|syscall_number| is_execve(syscall_number, fields))
    {
        "process"
    } else {
        "syscall"
    }
}

fn is_execve(syscall_number: u32, fields: &BTreeMap<String, String>) -> bool {
    let arch = fields.get("arch").map(String::as_str).unwrap_or_default();
    // x86_64: execve=59, execveat=322; i386: execve=11, execveat=358.
    match arch {
        "c000003e" => matches!(syscall_number, 59 | 322),
        "40000003" => matches!(syscall_number, 11 | 358),
        _ => matches!(syscall_number, 11 | 59 | 322 | 358),
    }
}

fn parse_u32(value: Option<&String>) -> Option<u32> {
    value.and_then(|value| value.parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUDIT: &str = "\
type=SYSCALL msg=audit(1700000000.123:100): arch=c000003e syscall=59 success=yes exit=0 ppid=10 pid=20 auid=1000 uid=1000 exe=\"/usr/bin/dash\" comm=\"sh\" key=\"argus_exec\"
type=EXECVE msg=audit(1700000000.123:100): argc=3 a0=\"/bin/sh\" a1=\"-c\" a2=\"echo hi\"
";

    #[test]
    fn builds_events_process_tree_and_sample_ioc() {
        let sample = SampleSha256::parse(&"a".repeat(64)).expect("digest");
        let output = analyze_artifacts(
            &sample,
            &[ArtifactInput {
                kind: "audit_log",
                bytes: AUDIT.as_bytes(),
            }],
        );
        assert_eq!(output.events.len(), 1);
        assert_eq!(output.events[0].category, "process");
        assert_eq!(output.events[0].args, ["/bin/sh", "-c", "echo hi"]);
        assert_eq!(output.process_tree.len(), 1);
        assert_eq!(output.process_tree[0].pid, 20);
        assert_eq!(output.process_tree[0].ppid, Some(10));
        assert_eq!(output.process_tree[0].name, "sh");
        assert_eq!(output.iocs.len(), 1);
        assert_eq!(output.iocs[0].kind, IndicatorKind::Sha256);
        assert!(!output.truncated);
    }

    #[test]
    fn unknown_artifacts_are_preserved_without_fake_events() {
        let sample = SampleSha256::parse(&"b".repeat(64)).expect("digest");
        let output = analyze_artifacts(
            &sample,
            &[ArtifactInput {
                kind: "pcap",
                bytes: &[0_u8, 1, 2, 3],
            }],
        );
        assert!(output.events.is_empty());
        assert!(output.process_tree.is_empty());
        assert_eq!(output.iocs.len(), 1);
    }
}
