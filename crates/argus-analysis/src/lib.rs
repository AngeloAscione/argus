//! Behavioral analysis for ARGUS.
//!
//! M4 normalized Linux auditd events and built a process tree. M5 added PCAP
//! and Frida summaries. M6 adds process correlation, Frida trace events,
//! bounded IOC extraction, deterministic versioned rules and rule findings.
//! The public report separates raw events, indicators and rule conclusions.

use argus_collectors::audit::{
    AuditLog, AuditRecord, DEFAULT_MAX_AUDIT_BYTES, DEFAULT_MAX_AUDIT_RECORDS, parse_audit_log,
};
use argus_collectors::frida::{FridaTraceRecord, FridaTraceSummary};
use argus_collectors::pcap::{DEFAULT_MAX_PCAP_PACKETS, PcapSummary, parse_pcap};
use argus_domain::SampleSha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Version of the embedded default rule set.
pub const RULESET_VERSION: &str = "2026.12-m6";
/// Embedded, versioned default rules.
pub const DEFAULT_RULES_TOML: &str = include_str!("../rules/linux-default.toml");
/// Maximum Frida trace records normalized into behavior events.
pub const DEFAULT_MAX_FRIDA_TRACE_RECORDS: usize = 20_000;
const MAX_IOC_VALUE_LEN: usize = 512;
const MAX_EVIDENCE_DEFAULT: usize = 25;
const MAX_EVIDENCE_LIMIT: usize = 200;

/// A normalized behavior event shared by all telemetry sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorEvent {
    /// Stable synthetic event identifier.
    pub id: String,
    /// Event timestamp in UTC.
    #[serde(with = "rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Telemetry source (`auditd`, `network`, `frida`, ...).
    pub source: String,
    /// Normalized category (`process`, `file`, `network`, `dns`, `http`, `tls`, `api`, ...).
    pub category: String,
    /// Audit rule key, when present.
    pub key: Option<String>,
    /// Correlated process identifier (ProcessGuid-like), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_guid: Option<String>,
    /// Parent correlated process identifier, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_guid: Option<String>,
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
    /// Target path for file/network events when reported.
    pub path: Option<String>,
    /// Success flag when reported.
    pub success: Option<bool>,
    /// Additional normalized key/value details.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

/// One correlated process observed through an execution event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNode {
    /// Stable synthetic ProcessGuid for correlation.
    pub process_guid: String,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    /// Producing collector, heuristic or rule.
    pub source: String,
    /// Confidence in the range 0..=100.
    pub confidence: u8,
}

/// Severity assigned by a detection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

impl Severity {
    /// Parses a rule severity string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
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

/// One rule from a versioned ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable rule identifier.
    pub id: String,
    /// Rule version.
    pub version: u32,
    /// Human-readable finding title.
    pub title: String,
    /// Rule severity.
    pub severity: Severity,
    /// Confidence in the range 0..=100.
    pub confidence: u8,
    /// MITRE ATT&CK technique identifiers.
    #[serde(default)]
    pub attack_techniques: Vec<String>,
    /// Maximum evidence event IDs retained.
    #[serde(default)]
    pub max_evidence: usize,
    /// Matching conditions.
    #[serde(rename = "match", default)]
    pub match_conditions: RuleMatch,
}

/// Conjunctive matching conditions for a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    /// Exact telemetry source.
    pub source: Option<String>,
    /// Exact normalized category.
    pub category: Option<String>,
    /// Substring required in the audit key.
    pub key_contains: Option<String>,
    /// Substring required in the executable path.
    pub exe_contains: Option<String>,
    /// Substring required in the target path.
    pub path_contains: Option<String>,
    /// Substring required in one argument.
    pub args_contains: Option<String>,
    /// Exact detail key/value pairs required on the event.
    #[serde(default)]
    pub details_contains: BTreeMap<String, String>,
}

/// Versioned collection of deterministic rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    /// Rule schema version.
    pub schema_version: u32,
    /// Ruleset version string.
    pub ruleset_version: String,
    /// Rules evaluated in order.
    #[serde(default)]
    pub rule: Vec<Rule>,
}

impl Default for RuleSet {
    fn default() -> Self {
        Self {
            schema_version: 1,
            ruleset_version: String::new(),
            rule: Vec::new(),
        }
    }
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
    /// Rule-generated findings backed by event evidence.
    pub findings: Vec<Finding>,
    /// Version of the ruleset used to produce findings.
    pub ruleset_version: String,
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

/// Loads and validates a ruleset from TOML.
pub fn load_rules_toml(source: &str) -> Result<RuleSet, String> {
    let rules: RuleSet = toml::from_str(source).map_err(|error| format!("rules parse: {error}"))?;
    validate_rule_set(&rules)?;
    Ok(rules)
}

/// Validates rule identifiers, versions, bounds and attachments.
pub fn validate_rule_set(rules: &RuleSet) -> Result<(), String> {
    if rules.schema_version != 1 {
        return Err(format!(
            "unsupported rules schema version {}",
            rules.schema_version
        ));
    }
    if rules.ruleset_version.trim().is_empty() {
        return Err("ruleset_version is required".into());
    }
    let mut ids = BTreeSet::new();
    for rule in &rules.rule {
        if rule.id.trim().is_empty() {
            return Err("rule id is required".into());
        }
        if !ids.insert(rule.id.clone()) {
            return Err(format!("duplicate rule id {}", rule.id));
        }
        if rule.version == 0 {
            return Err(format!("rule {} version must be > 0", rule.id));
        }
        if rule.title.trim().is_empty() {
            return Err(format!("rule {} title is required", rule.id));
        }
        if rule.confidence > 100 {
            return Err(format!("rule {} confidence exceeds 100", rule.id));
        }
        if rule.max_evidence > MAX_EVIDENCE_LIMIT {
            return Err(format!("rule {} max_evidence exceeds limit", rule.id));
        }
        for technique in &rule.attack_techniques {
            if !valid_attack_id(technique) {
                return Err(format!(
                    "rule {} invalid ATT&CK technique {}",
                    rule.id, technique
                ));
            }
        }
    }
    Ok(())
}

/// Returns the default embedded ruleset (falling back to empty rules only if
/// the compiled file is invalid; tests assert the embedded file is valid).
pub fn default_rules() -> RuleSet {
    static RULES: OnceLock<RuleSet> = OnceLock::new();
    RULES
        .get_or_init(|| load_rules_toml(DEFAULT_RULES_TOML).unwrap_or_default())
        .clone()
}

/// Evaluates pure deterministic rules against normalized events.
pub fn evaluate_rules(rules: &RuleSet, events: &[BehaviorEvent]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in &rules.rule {
        let cap = if rule.max_evidence == 0 {
            MAX_EVIDENCE_DEFAULT
        } else {
            rule.max_evidence.min(MAX_EVIDENCE_LIMIT)
        };
        let mut evidence = Vec::new();
        let mut seen = BTreeSet::new();
        for event in events {
            if event_matches(&rule.match_conditions, event) && seen.insert(event.id.clone()) {
                evidence.push(event.id.clone());
                if evidence.len() >= cap {
                    break;
                }
            }
        }
        if !evidence.is_empty() {
            findings.push(Finding {
                rule_id: rule.id.clone(),
                rule_version: rule.version,
                title: rule.title.clone(),
                severity: rule.severity,
                confidence: rule.confidence.min(100),
                attack_techniques: rule.attack_techniques.clone(),
                evidence,
            });
        }
    }
    findings.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    findings
}

fn event_matches(conditions: &RuleMatch, event: &BehaviorEvent) -> bool {
    if let Some(source) = &conditions.source
        && event.source != *source
    {
        return false;
    }
    if let Some(category) = &conditions.category
        && event.category != *category
    {
        return false;
    }
    if let Some(needle) = &conditions.key_contains
        && !event
            .key
            .as_deref()
            .is_some_and(|value| value.contains(needle))
    {
        return false;
    }
    if let Some(needle) = &conditions.exe_contains
        && !event
            .exe
            .as_deref()
            .is_some_and(|value| value.contains(needle))
    {
        return false;
    }
    if let Some(needle) = &conditions.path_contains
        && !event
            .path
            .as_deref()
            .is_some_and(|value| value.contains(needle))
    {
        return false;
    }
    if let Some(needle) = &conditions.args_contains
        && !event.args.iter().any(|arg| arg.contains(needle))
    {
        return false;
    }
    for (key, expected) in &conditions.details_contains {
        if event.details.get(key).map(String::as_str) != Some(expected.as_str()) {
            return false;
        }
    }
    true
}

fn valid_attack_id(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('T') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(main) = parts.next() else {
        return false;
    };
    if main.len() != 4 || !main.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(sub) => {
            sub.len() == 3
                && sub.bytes().all(|byte| byte.is_ascii_digit())
                && parts.next().is_none()
        }
    }
}

/// Analyzes available artifacts into normalized events, process tree, IOCs,
/// findings and parsed network data.
pub fn analyze_artifacts(
    sample_sha256: &SampleSha256,
    artifacts: &[ArtifactInput<'_>],
) -> AnalysisOutput {
    let mut output = AnalysisOutput::default();
    let rules = default_rules();
    output.ruleset_version = rules.ruleset_version.clone();
    let mut iocs = vec![Indicator {
        kind: IndicatorKind::Sha256,
        value: sample_sha256.as_str().to_string(),
        source: "sample".into(),
        confidence: 100,
    }];
    let mut process_starts: BTreeMap<u32, Vec<(OffsetDateTime, String)>> = BTreeMap::new();

    // Audit first so subsequent Frida events can correlate against Linux
    // synthetic ProcessGuid values.
    for artifact in artifacts {
        if artifact.kind == "audit_log" {
            let audit = parse_audit_log(
                artifact.bytes,
                DEFAULT_MAX_AUDIT_BYTES,
                DEFAULT_MAX_AUDIT_RECORDS,
            );
            output.truncated |= audit.truncated;
            extend_from_audit(&audit, &mut output, &mut process_starts, &mut iocs);
        }
    }
    for artifact in artifacts {
        match artifact.kind {
            "pcap" => {
                let summary = parse_pcap(artifact.bytes, DEFAULT_MAX_PCAP_PACKETS);
                output.truncated |= summary.truncated;
                extend_from_pcap(&summary, &mut output, &mut iocs);
                output.network = summary;
            }
            "frida_trace" => {
                extend_from_frida_trace(artifact.bytes, &mut output, &process_starts, &mut iocs);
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
            .then_with(|| left.process_guid.cmp(&right.process_guid))
    });
    output.findings = evaluate_rules(&rules, &output.events);
    output.iocs = dedupe_iocs(iocs);
    output
}

#[derive(Default)]
struct AuditGroup {
    syscall: Option<AuditRecord>,
    execve_fields: Vec<BTreeMap<String, String>>,
}

struct AuditDraft {
    timestamp: OffsetDateTime,
    serial: u64,
    key: Option<String>,
    category: String,
    is_exec: bool,
    pid: Option<u32>,
    ppid: Option<u32>,
    uid: Option<u32>,
    exe: Option<String>,
    args: Vec<String>,
    path: Option<String>,
    success: Option<bool>,
    comm: Option<String>,
    details: BTreeMap<String, String>,
}

fn extend_from_audit(
    audit: &AuditLog,
    output: &mut AnalysisOutput,
    process_starts: &mut BTreeMap<u32, Vec<(OffsetDateTime, String)>>,
    iocs: &mut Vec<Indicator>,
) {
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

    let mut drafts = Vec::new();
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
        let comm = fields
            .get("comm")
            .filter(|value| !value.is_empty() && value.as_str() != "(null)")
            .cloned();
        let timestamp = syscall.timestamp;
        if is_exec && let Some(pid) = pid {
            let guid = linux_process_guid(pid, timestamp);
            let starts = process_starts.entry(pid).or_default();
            starts.push((timestamp, guid));
            starts.sort_by_key(|entry| entry.0);
        }
        drafts.push(AuditDraft {
            timestamp,
            serial: syscall.serial,
            key,
            category: category.to_string(),
            is_exec,
            pid,
            ppid,
            uid,
            exe,
            args,
            path,
            success,
            comm,
            details: BTreeMap::new(),
        });
    }

    for draft in drafts {
        let process_guid = draft.pid.map(|pid| {
            guid_at(process_starts, pid, draft.timestamp)
                .unwrap_or_else(|| format!("linux:{pid}:unknown"))
        });
        let parent_process_guid = draft.ppid.map(|pid| {
            guid_at(process_starts, pid, draft.timestamp)
                .unwrap_or_else(|| format!("linux:{pid}:unknown"))
        });
        let event = BehaviorEvent {
            id: format!(
                "audit:{}:{}:{}",
                draft.timestamp.unix_timestamp_nanos(),
                draft.serial,
                draft
                    .pid
                    .map_or_else(|| "x".to_string(), |value| value.to_string())
            ),
            timestamp: draft.timestamp,
            source: "auditd".into(),
            category: draft.category.clone(),
            key: draft.key.clone(),
            process_guid: process_guid.clone(),
            parent_process_guid,
            pid: draft.pid,
            ppid: draft.ppid,
            uid: draft.uid,
            exe: draft.exe.clone(),
            args: draft.args.clone(),
            path: draft.path.clone(),
            success: draft.success,
            details: draft.details,
        };
        if let Some(path) = draft.path.as_deref()
            && draft.category == "file"
        {
            push_ioc(iocs, IndicatorKind::FilePath, path, "auditd", 35);
        }
        if let Some(exe) = draft.exe.as_deref()
            && exe.starts_with('/')
        {
            push_ioc(iocs, IndicatorKind::FilePath, exe, "auditd", 30);
        }
        for arg in &draft.args {
            extract_text_iocs(arg, "auditd", 35, iocs);
        }
        output.events.push(event);

        if draft.is_exec
            && let Some(pid) = draft.pid
        {
            let guid = process_guid.unwrap_or_else(|| linux_process_guid(pid, draft.timestamp));
            let name = draft
                .comm
                .clone()
                .or_else(|| {
                    draft
                        .exe
                        .as_deref()
                        .and_then(|value| value.rsplit('/').next())
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| {
                    draft
                        .args
                        .first()
                        .and_then(|value| value.rsplit('/').next())
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "unknown".into());
            output.process_tree.push(ProcessNode {
                process_guid: guid,
                pid,
                ppid: draft.ppid,
                name,
                exe: draft.exe,
                args: draft.args,
                uid: draft.uid,
                started_at: draft.timestamp,
            });
        }
    }
}

fn linux_process_guid(pid: u32, timestamp: OffsetDateTime) -> String {
    format!("linux:{pid}:{}", timestamp.unix_timestamp_nanos())
}

fn guid_at(
    process_starts: &BTreeMap<u32, Vec<(OffsetDateTime, String)>>,
    pid: u32,
    timestamp: OffsetDateTime,
) -> Option<String> {
    process_starts.get(&pid).map(|starts| {
        starts
            .iter()
            .rev()
            .find(|(started, _)| *started <= timestamp)
            .map(|(_, guid)| guid.clone())
            .unwrap_or_else(|| format!("linux:{pid}:unknown"))
    })
}

fn extend_from_pcap(summary: &PcapSummary, output: &mut AnalysisOutput, iocs: &mut Vec<Indicator>) {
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
            process_guid: None,
            parent_process_guid: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(dns.query.clone()),
            success: Some(!dns.is_response || dns.rcode == Some(0)),
            details,
        });
        push_ioc(iocs, IndicatorKind::Domain, &dns.query, "network:dns", 50);
        push_ioc(iocs, IndicatorKind::Ipv4, &dns.dst_ip, "network:dns", 35);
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
            process_guid: None,
            parent_process_guid: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(http.uri.clone()),
            success: Some(true),
            details,
        });
        if let Some(host) = &http.host {
            push_ioc(iocs, IndicatorKind::Domain, host, "network:http", 60);
            let scheme = if http.dst_port == 443 {
                "https"
            } else {
                "http"
            };
            push_ioc(
                iocs,
                IndicatorKind::Url,
                &format!("{scheme}://{host}{}", http.uri),
                "network:http",
                55,
            );
        }
        push_ioc(iocs, IndicatorKind::Ipv4, &http.dst_ip, "network:http", 35);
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
            process_guid: None,
            parent_process_guid: None,
            pid: None,
            ppid: None,
            uid: None,
            exe: None,
            args: Vec::new(),
            path: Some(tls.sni.clone()),
            success: Some(true),
            details,
        });
        push_ioc(iocs, IndicatorKind::Domain, &tls.sni, "network:tls", 60);
        push_ioc(iocs, IndicatorKind::Ipv4, &tls.dst_ip, "network:tls", 35);
    }
}

fn extend_from_frida_trace(
    bytes: &[u8],
    output: &mut AnalysisOutput,
    process_starts: &BTreeMap<u32, Vec<(OffsetDateTime, String)>>,
    iocs: &mut Vec<Indicator>,
) {
    let text = String::from_utf8_lossy(bytes);
    let mut count = 0_usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if count >= DEFAULT_MAX_FRIDA_TRACE_RECORDS {
            output.truncated = true;
            break;
        }
        let record = match serde_json::from_str::<FridaTraceRecord>(line) {
            Ok(record) => record,
            Err(_) => {
                output.truncated = true;
                continue;
            }
        };
        count += 1;
        let pid = record.pid.and_then(|value| u32::try_from(value).ok());
        let timestamp = timestamp_from_ms(record.timestamp_ms);
        let process_guid = pid.map(|pid| {
            guid_at(process_starts, pid, timestamp)
                .unwrap_or_else(|| format!("linux:{pid}:unknown"))
        });
        let mut details = BTreeMap::new();
        details.insert(
            "api".into(),
            truncate_string(&record.api, MAX_IOC_VALUE_LEN),
        );
        if let Some(module) = &record.module {
            details.insert("module".into(), truncate_string(module, MAX_IOC_VALUE_LEN));
        }
        if let Some(thread_id) = record.thread_id {
            details.insert("thread_id".into(), thread_id.to_string());
        }
        if let Some(return_value) = &record.return_value {
            details.insert(
                "return_value".into(),
                truncate_string(return_value, MAX_IOC_VALUE_LEN),
            );
        }
        if let Some(duration_ms) = record.duration_ms {
            details.insert("duration_ms".into(), format!("{duration_ms:.3}"));
        }
        if record.truncated {
            details.insert("truncated".into(), "true".into());
            output.truncated = true;
        }
        let args: Vec<String> = record
            .args
            .iter()
            .take(16)
            .map(|arg| truncate_string(arg, MAX_IOC_VALUE_LEN))
            .collect();
        for arg in &args {
            extract_text_iocs(arg, "frida", 40, iocs);
        }
        output.events.push(BehaviorEvent {
            id: format!("frida:{}:{count}:{}", record.timestamp_ms, record.api),
            timestamp,
            source: "frida".into(),
            category: "api".into(),
            key: None,
            process_guid,
            parent_process_guid: None,
            pid,
            ppid: None,
            uid: None,
            exe: None,
            args,
            path: None,
            success: record
                .return_value
                .as_deref()
                .map(|value| value != "0xffffffff"),
            details,
        });
    }
}

fn timestamp_from_ms(timestamp_ms: u64) -> OffsetDateTime {
    i128::from(timestamp_ms)
        .checked_mul(1_000_000)
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn push_ioc(
    iocs: &mut Vec<Indicator>,
    kind: IndicatorKind,
    value: &str,
    source: &str,
    confidence: u8,
) {
    let Some(value) = normalize_ioc(kind, value) else {
        return;
    };
    iocs.push(Indicator {
        kind,
        value,
        source: source.to_string(),
        confidence: confidence.min(100),
    });
}

fn normalize_ioc(kind: IndicatorKind, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match kind {
        IndicatorKind::Sha256 => {
            let lower = trimmed.to_ascii_lowercase();
            (lower.len() == 64 && lower.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some(lower)
        }
        IndicatorKind::Domain => {
            let lower = trimmed.trim_end_matches('.').to_ascii_lowercase();
            let valid = !lower.is_empty()
                && lower.len() <= 253
                && !lower.starts_with('.')
                && !lower.ends_with('.')
                && lower.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_'
                });
            valid.then_some(lower)
        }
        IndicatorKind::Ipv4 => {
            let octets: Vec<&str> = trimmed.split('.').collect();
            let valid = octets.len() == 4
                && octets.iter().all(|part| {
                    part.parse::<u8>().is_ok() && !(part.len() > 1 && part.starts_with('0'))
                });
            valid.then(|| trimmed.to_string())
        }
        IndicatorKind::Url => {
            let lower = trimmed.to_ascii_lowercase();
            (lower.starts_with("http://") || lower.starts_with("https://"))
                .then(|| truncate_string(trimmed, MAX_IOC_VALUE_LEN))
        }
        IndicatorKind::FilePath | IndicatorKind::RegistryKey | IndicatorKind::Mutex => {
            Some(truncate_string(trimmed, MAX_IOC_VALUE_LEN))
        }
    }
}

fn extract_text_iocs(text: &str, source: &str, confidence: u8, iocs: &mut Vec<Indicator>) {
    let lower = text.to_ascii_lowercase();
    for prefix in ["http://", "https://"] {
        let mut search = 0_usize;
        while let Some(offset) = lower[search..].find(prefix) {
            let start = search + offset;
            let tail = &text[start..];
            let end = tail
                .find(|character: char| {
                    character.is_whitespace() || matches!(character, '"' | '\'' | '<' | '>' | ')')
                })
                .unwrap_or(tail.len());
            let candidate = &tail[..end];
            push_ioc(iocs, IndicatorKind::Url, candidate, source, confidence);
            if let Some(host) = candidate
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
                .and_then(|host| host.split('@').next_back())
                .and_then(|host| host.split(':').next())
            {
                push_ioc(
                    iocs,
                    IndicatorKind::Domain,
                    host,
                    source,
                    confidence.saturating_sub(5),
                );
            }
            if end == 0 {
                break;
            }
            search = start + end;
        }
    }
    for token in text.split(|character: char| !(character.is_ascii_digit() || character == '.')) {
        if token.matches('.').count() == 3 && normalize_ioc(IndicatorKind::Ipv4, token).is_some() {
            push_ioc(
                iocs,
                IndicatorKind::Ipv4,
                token,
                source,
                confidence.saturating_sub(5),
            );
        }
    }
}

fn dedupe_iocs(iocs: Vec<Indicator>) -> Vec<Indicator> {
    use std::collections::btree_map::Entry;
    let mut merged: BTreeMap<(IndicatorKind, String), Indicator> = BTreeMap::new();
    for mut ioc in iocs {
        let Some(value) = normalize_ioc(ioc.kind, &ioc.value) else {
            continue;
        };
        ioc.value = value.clone();
        ioc.confidence = ioc.confidence.min(100);
        let key = (ioc.kind, value);
        match merged.entry(key) {
            Entry::Vacant(vacant) => {
                vacant.insert(ioc);
            }
            Entry::Occupied(mut occupied) => {
                let existing = occupied.get_mut();
                if ioc.confidence > existing.confidence {
                    existing.confidence = ioc.confidence;
                }
                if !existing
                    .source
                    .split(',')
                    .any(|source| source == ioc.source)
                {
                    existing.source = format!("{},{}", existing.source, ioc.source);
                    if existing.source.len() > MAX_IOC_VALUE_LEN {
                        existing.source.truncate(MAX_IOC_VALUE_LEN);
                    }
                }
            }
        }
    }
    merged.into_values().collect()
}

fn truncate_string(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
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
type=SYSCALL msg=audit(1700000001.000:101): arch=c000003e syscall=257 success=yes exit=3 ppid=20 pid=21 auid=1000 uid=1000 exe=\"/home/argus/argus-sample.bin\" comm=\"bash\" key=\"argus_file\" name=\"/home/argus/out.txt\"
";

    #[test]
    fn builds_events_process_tree_correlation_and_sample_ioc() {
        let sample = SampleSha256::parse(&"a".repeat(64)).expect("digest");
        let output = analyze_artifacts(
            &sample,
            &[ArtifactInput {
                kind: "audit_log",
                bytes: AUDIT.as_bytes(),
            }],
        );
        assert_eq!(output.events.len(), 2);
        assert_eq!(output.events[0].category, "process");
        assert_eq!(output.events[0].args, ["/bin/sh", "-c", "echo hi"]);
        assert_eq!(output.process_tree.len(), 1);
        assert_eq!(output.process_tree[0].pid, 20);
        assert_eq!(output.process_tree[0].ppid, Some(10));
        assert_eq!(output.process_tree[0].name, "sh");
        assert_eq!(
            output.process_tree[0].process_guid,
            output.events[0].process_guid.clone().unwrap()
        );
        assert_eq!(
            output.events[1].process_guid,
            Some("linux:21:unknown".into())
        );
        assert!(
            output
                .iocs
                .iter()
                .any(|ioc| ioc.kind == IndicatorKind::Sha256)
        );
        assert!(
            output.iocs.iter().any(
                |ioc| ioc.kind == IndicatorKind::FilePath && ioc.value == "/home/argus/out.txt"
            )
        );
        assert!(!output.truncated);
    }

    #[test]
    fn embedded_rules_are_valid_and_findings_have_evidence() {
        let rules = load_rules_toml(DEFAULT_RULES_TOML).expect("valid default rules");
        assert_eq!(rules.ruleset_version, RULESET_VERSION);
        assert!(!rules.rule.is_empty());
        let sample = SampleSha256::parse(&"b".repeat(64)).expect("digest");
        let home_exec = "\
type=SYSCALL msg=audit(1700000000.123:100): arch=c000003e syscall=59 success=yes exit=0 ppid=10 pid=20 auid=1000 uid=1000 exe=\"/home/argus/argus-sample.bin\" comm=\"bash\" key=\"argus_exec\"
type=EXECVE msg=audit(1700000000.123:100): argc=1 a0=\"/home/argus/argus-sample.bin\"
";
        let output = analyze_artifacts(
            &sample,
            &[ArtifactInput {
                kind: "audit_log",
                bytes: home_exec.as_bytes(),
            }],
        );
        let finding = output
            .findings
            .iter()
            .find(|finding| finding.rule_id == "ARGUS-PROC-001")
            .expect("home process finding");
        assert_eq!(finding.rule_version, 1);
        assert_eq!(finding.severity, Severity::Low);
        assert!(!finding.evidence.is_empty());
        assert!(finding.attack_techniques.contains(&"T1204.002".into()));
    }

    #[test]
    fn frida_trace_is_normalized_and_correlated_by_pid() {
        let sample = SampleSha256::parse(&"c".repeat(64)).expect("digest");
        let trace = br#"{"api":"connect","timestamp_ms":1700000002000,"thread_id":7,"pid":20,"args":["3","0x10","16"],"return_value":"0","duration_ms":1.5,"truncated":false}
{"api":"open","timestamp_ms":1700000002500,"pid":20,"args":["/tmp/x"],"return_value":"3","truncated":false,"module":"libc.so.6"}
"#;
        let output = analyze_artifacts(
            &sample,
            &[
                ArtifactInput {
                    kind: "audit_log",
                    bytes: AUDIT.as_bytes(),
                },
                ArtifactInput {
                    kind: "frida_trace",
                    bytes: trace,
                },
            ],
        );
        let frida_events: Vec<_> = output
            .events
            .iter()
            .filter(|event| event.source == "frida")
            .collect();
        assert_eq!(frida_events.len(), 2);
        assert_eq!(
            frida_events[0].details.get("api").map(String::as_str),
            Some("connect")
        );
        assert_eq!(frida_events[0].process_guid, output.events[0].process_guid);
        assert!(
            output
                .findings
                .iter()
                .any(|finding| finding.rule_id == "ARGUS-FRIDA-001")
        );
    }

    #[test]
    fn duplicate_iocs_are_deduplicated_and_merged() {
        let iocs = vec![
            Indicator {
                kind: IndicatorKind::Domain,
                value: "Example.COM.".into(),
                source: "network:dns".into(),
                confidence: 40,
            },
            Indicator {
                kind: IndicatorKind::Domain,
                value: "example.com".into(),
                source: "network:http".into(),
                confidence: 60,
            },
        ];
        let merged = dedupe_iocs(iocs);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].value, "example.com");
        assert_eq!(merged[0].confidence, 60);
        assert_eq!(merged[0].source, "network:dns,network:http");
    }

    #[test]
    fn unknown_artifacts_are_preserved_without_fake_events() {
        let sample = SampleSha256::parse(&"d".repeat(64)).expect("digest");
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

    #[test]
    fn invalid_ruleset_is_rejected() {
        let err = load_rules_toml("schema_version = 1\nruleset_version = \"x\"\n[[rule]]\nid=\"A\"\nversion=1\ntitle=\"t\"\nseverity=\"low\"\nconfidence=101\n").unwrap_err();
        assert!(err.contains("confidence"));
        let err = load_rules_toml("schema_version = 1\nruleset_version = \"x\"\n[[rule]]\nid=\"A\"\nversion=1\ntitle=\"t\"\nseverity=\"low\"\nconfidence=10\n[[rule]]\nid=\"A\"\nversion=1\ntitle=\"t\"\nseverity=\"low\"\nconfidence=10\n").unwrap_err();
        assert!(err.contains("duplicate"));
    }
}
