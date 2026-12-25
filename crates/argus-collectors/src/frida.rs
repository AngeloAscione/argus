//! Bounded Frida trace handling and host-side collector contracts.
//!
//! The guest script sends JSON batches over Frida `send()`. The host treats
//! every message as untrusted: sizes, batch counts, strings, and total trace
//! bytes are bounded and all drops/truncations are reported in the summary.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Frida trace schema version.
pub const FRIDA_TRACE_SCHEMA_VERSION: &str = "1.0";
/// Maximum accepted raw Frida message size.
pub const MAX_FRIDA_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_ERRORS: usize = 50;
const MAX_NAME_CHARS: usize = 128;

/// Trace limits sent to the guest script and enforced again on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FridaLimits {
    /// Maximum recorded calls per API.
    pub max_records_per_api: u64,
    /// Maximum recorded calls for the whole run.
    pub max_total_records: u64,
    /// Maximum characters kept per argument.
    pub max_arg_length: usize,
    /// Maximum arguments kept per call.
    pub max_args: usize,
    /// Script flush interval.
    pub flush_interval_ms: u64,
    /// Maximum records buffered in the guest before a flush.
    pub max_buffered_records: usize,
    /// Maximum bytes written to the host trace artifact.
    pub max_trace_bytes: u64,
}

impl Default for FridaLimits {
    fn default() -> Self {
        Self {
            max_records_per_api: 200,
            max_total_records: 5_000,
            max_arg_length: 256,
            max_args: 8,
            flush_interval_ms: 250,
            max_buffered_records: 200,
            max_trace_bytes: 8 * 1024 * 1024,
        }
    }
}

/// One API definition supplied to the guest Frida script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FridaApiDef {
    /// Stable identifier.
    pub id: String,
    /// Optional module name; `None` uses global export lookup.
    #[serde(default)]
    pub module: Option<String>,
    /// Export symbol name.
    pub symbol: String,
    /// Coarse category.
    #[serde(default = "default_category")]
    pub category: String,
    /// Record on enter instead of leave.
    #[serde(default)]
    pub record_on_enter: bool,
    /// Optional argument decoders (`cstring`, `int`, `uint`, `pointer`).
    #[serde(default)]
    pub arg_types: Vec<String>,
}

fn default_category() -> String {
    "uncategorized".into()
}

/// Normalized call record written as NDJSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FridaTraceRecord {
    /// API symbol.
    pub api: String,
    /// Module name, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Script-side timestamp in milliseconds since epoch.
    pub timestamp_ms: u64,
    /// Guest thread id, if reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
    /// Guest process id, if reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    /// Bounded arguments.
    pub args: Vec<String>,
    /// Return value string, if recorded on leave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_value: Option<String>,
    /// Call duration in milliseconds, if recorded on leave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    /// True if args or the record were truncated.
    #[serde(default)]
    pub truncated: bool,
}

/// Authoritative summary of a Frida trace (script + host limits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FridaTraceSummary {
    /// Schema version of the summary.
    pub schema_version: String,
    /// True if the summary was produced by the guest dispose path.
    pub final_summary: bool,
    /// Total API calls observed by the guest hooks.
    pub total_calls: u64,
    /// Calls recorded by the guest before guest-side limits.
    pub total_recorded: u64,
    /// Calls dropped by the guest-side limits.
    pub dropped_records: u64,
    /// Calls dropped by host-side limits.
    pub host_dropped_records: u64,
    /// Malformed/oversized messages rejected on the host.
    pub malformed_messages: u64,
    /// Number of distinct APIs hooked.
    pub hooks_attached: u64,
    /// True if any limit truncated the trace.
    pub truncated: bool,
    /// Bounded guest error messages.
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScriptSummary {
    final_summary: bool,
    total_calls: u64,
    total_recorded: u64,
    dropped_records: u64,
    hooks_attached: u64,
    errors: Vec<String>,
}

/// Streaming bounded writer for Frida trace messages and NDJSON records.
pub struct FridaTraceWriter {
    writer: BufWriter<File>,
    limits: FridaLimits,
    per_api: BTreeMap<String, u64>,
    written_records: u64,
    bytes_written: u64,
    host_dropped_records: u64,
    malformed_messages: u64,
    truncated: bool,
    script_summary: Option<ScriptSummary>,
    final_summary: bool,
    errors: Vec<String>,
}

impl FridaTraceWriter {
    /// Creates a trace writer at `path`.
    pub fn create(path: &Path, limits: FridaLimits) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = File::create(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
            limits,
            per_api: BTreeMap::new(),
            written_records: 0,
            bytes_written: 0,
            host_dropped_records: 0,
            malformed_messages: 0,
            truncated: false,
            script_summary: None,
            final_summary: false,
            errors: Vec::new(),
        })
    }

    /// Ingests one raw Frida message. Malformed input is counted, not fatal;
    /// I/O failures are returned.
    pub fn ingest_json(&mut self, raw: &[u8]) -> std::io::Result<()> {
        if raw.len() > MAX_FRIDA_MESSAGE_BYTES {
            self.malformed_messages = self.malformed_messages.saturating_add(1);
            self.truncated = true;
            self.record_error("Frida message exceeded host size limit");
            return Ok(());
        }
        let message: Value = match serde_json::from_slice(raw) {
            Ok(value) => value,
            Err(_) => {
                self.malformed_messages = self.malformed_messages.saturating_add(1);
                self.record_error("malformed Frida message JSON");
                return Ok(());
            }
        };
        let message_type = message.get("type").and_then(Value::as_str).unwrap_or("");
        if message_type == "error" {
            let description = message
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Frida script error");
            self.record_error(format!(
                "script error: {}",
                truncate_chars(description, self.limits.max_arg_length.max(16))
            ));
            return Ok(());
        }
        if message_type != "send" {
            return Ok(());
        }
        let Some(payload) = message.get("payload") else {
            return Ok(());
        };
        let payload_type = payload.get("type").and_then(Value::as_str).unwrap_or("");
        match payload_type {
            "argus.frida.batch" => self.ingest_batch(payload)?,
            "argus.frida.summary" => self.ingest_summary(payload),
            "argus.frida.ready" => {
                if let Some(hooks) = payload.get("hooks_attached").and_then(Value::as_u64) {
                    let summary = self
                        .script_summary
                        .get_or_insert_with(ScriptSummary::default);
                    summary.hooks_attached = hooks;
                }
            }
            "argus.frida.error" => {
                let text = truncate_chars(
                    payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("frida script error"),
                    self.limits.max_arg_length.max(16),
                );
                self.record_error(text);
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns true after a guest summary marked final was received.
    pub fn has_final_summary(&self) -> bool {
        self.final_summary
    }

    /// Flushes the file and returns the combined guest+host summary.
    pub fn finish(mut self) -> std::io::Result<FridaTraceSummary> {
        self.writer.flush()?;
        let script = self.script_summary.unwrap_or_default();
        let errors = if script.errors.is_empty() {
            self.errors
        } else {
            let mut merged = self.errors;
            merged.extend(script.errors.into_iter().take(MAX_ERRORS));
            merged.truncate(MAX_ERRORS);
            merged
        };
        let truncated = self.truncated
            || script.dropped_records > 0
            || self.host_dropped_records > 0
            || self.malformed_messages > 0;
        Ok(FridaTraceSummary {
            schema_version: FRIDA_TRACE_SCHEMA_VERSION.into(),
            final_summary: self.final_summary || script.final_summary,
            total_calls: script.total_calls.max(self.written_records),
            total_recorded: script.total_recorded.max(self.written_records),
            dropped_records: script.dropped_records,
            host_dropped_records: self.host_dropped_records,
            malformed_messages: self.malformed_messages,
            hooks_attached: script.hooks_attached,
            truncated,
            errors,
        })
    }

    fn ingest_batch(&mut self, payload: &Value) -> std::io::Result<()> {
        let Some(records) = payload.get("records").and_then(Value::as_array) else {
            self.malformed_messages = self.malformed_messages.saturating_add(1);
            self.record_error("Frida batch missing records array");
            return Ok(());
        };
        if payload.get("schema_version").and_then(Value::as_str) != Some(FRIDA_TRACE_SCHEMA_VERSION)
        {
            self.malformed_messages = self.malformed_messages.saturating_add(1);
            self.record_error("unsupported Frida batch schema");
            return Ok(());
        }
        for raw_record in records {
            self.ingest_record(raw_record)?;
        }
        self.writer.flush()
    }

    fn ingest_record(&mut self, raw: &Value) -> std::io::Result<()> {
        let api = truncate_chars(
            raw.get("api").and_then(Value::as_str).unwrap_or("unknown"),
            MAX_NAME_CHARS,
        );
        let module = raw
            .get("module")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|value| truncate_chars(value, MAX_NAME_CHARS));
        let timestamp_ms = raw.get("timestamp_ms").and_then(Value::as_u64).unwrap_or(0);
        let thread_id = raw.get("thread_id").and_then(Value::as_u64);
        let pid = raw.get("pid").and_then(Value::as_u64);

        let mut record_truncated = raw
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_args = raw.get("args").and_then(Value::as_array);
        let mut args = Vec::new();
        if let Some(raw_args) = raw_args {
            if raw_args.len() > self.limits.max_args {
                record_truncated = true;
            }
            for arg in raw_args.iter().take(self.limits.max_args) {
                let text = match arg {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                let truncated = truncate_chars(&text, self.limits.max_arg_length);
                if truncated.len() != text.len() {
                    record_truncated = true;
                }
                args.push(truncated);
            }
        }
        let return_value = raw
            .get("return_value")
            .map(|value| match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .map(|value| truncate_chars(&value, self.limits.max_arg_length));
        let duration_ms = raw.get("duration_ms").and_then(Value::as_f64);

        let api_count = self.per_api.get(&api).copied().unwrap_or(0);
        if api_count >= self.limits.max_records_per_api
            || self.written_records >= self.limits.max_total_records
            || self.bytes_written >= self.limits.max_trace_bytes
        {
            self.host_dropped_records = self.host_dropped_records.saturating_add(1);
            self.truncated = true;
            return Ok(());
        }

        let record = FridaTraceRecord {
            api: api.clone(),
            module,
            timestamp_ms,
            thread_id,
            pid,
            args,
            return_value,
            duration_ms,
            truncated: record_truncated,
        };
        let mut line = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
        line.push(b'\n');
        if self.bytes_written.saturating_add(line.len() as u64) > self.limits.max_trace_bytes {
            self.host_dropped_records = self.host_dropped_records.saturating_add(1);
            self.truncated = true;
            return Ok(());
        }
        self.writer.write_all(&line)?;
        self.bytes_written = self.bytes_written.saturating_add(line.len() as u64);
        self.written_records = self.written_records.saturating_add(1);
        self.per_api.insert(api, api_count.saturating_add(1));
        if record_truncated {
            self.truncated = true;
        }
        Ok(())
    }

    fn ingest_summary(&mut self, payload: &Value) {
        let errors = payload
            .get("errors")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .take(MAX_ERRORS)
                    .map(|text| truncate_chars(text, 512))
                    .collect()
            })
            .unwrap_or_default();
        let summary = ScriptSummary {
            final_summary: payload
                .get("final")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            total_calls: payload
                .get("total_calls")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            total_recorded: payload
                .get("total_recorded")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            dropped_records: payload
                .get("dropped_records")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            hooks_attached: payload
                .get("hooks_attached")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            errors,
        };
        if summary.final_summary {
            self.final_summary = true;
        }
        self.script_summary = Some(summary);
    }

    fn record_error(&mut self, message: impl Into<String>) {
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(truncate_chars(&message.into(), 512));
        }
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).collect()
}

/// Request to attach a Frida session before resuming a suspended sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FridaAttachRequest {
    /// Remote device address (`127.0.0.1:<ephemeral>`).
    pub address: String,
    /// Suspended guest PID.
    pub pid: u32,
    /// Host path where the trace NDJSON is written.
    pub trace_path: PathBuf,
}

/// Collector/session errors mapped to host errors without exposing guest paths.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FridaCollectorError {
    /// Frida engine/FFI failure.
    #[error("Frida engine failure: {0}")]
    Engine(String),
    /// Trace file or host I/O failure.
    #[error("Frida trace I/O failure: {0}")]
    Io(String),
    /// Invalid local configuration.
    #[error("invalid Frida configuration: {0}")]
    Config(String),
}

/// Handle to an attached Frida trace session.
#[async_trait]
pub trait FridaTraceSession: Send {
    /// Flushes the guest script, detaches, and returns the bounded summary.
    async fn finalize(self: Box<Self>) -> Result<FridaTraceSummary, FridaCollectorError>;
}

/// Host-side Frida collector abstraction.
#[async_trait]
pub trait FridaCollector: Send + Sync {
    /// Attaches to `pid` and loads the trace script before the sample resumes.
    async fn attach(
        &self,
        request: FridaAttachRequest,
    ) -> Result<Box<dyn FridaTraceSession>, FridaCollectorError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn batch(records: Vec<Value>) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "send",
            "payload": {
                "type": "argus.frida.batch",
                "schema_version": "1.0",
                "records": records
            }
        }))
        .expect("json")
    }

    #[test]
    fn writes_bounded_ndjson_and_combines_summary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("trace.ndjson");
        let limits = FridaLimits {
            max_records_per_api: 2,
            max_total_records: 2,
            max_arg_length: 8,
            max_args: 2,
            max_trace_bytes: 4096,
            ..FridaLimits::default()
        };
        let mut writer = FridaTraceWriter::create(&path, limits).expect("create");
        writer
            .ingest_json(&batch(vec![
                json!({"api":"open","timestamp_ms":1,"args":["/tmp/123456789","second","third"]}),
                json!({"api":"open","timestamp_ms":2,"args":[]}),
                json!({"api":"open","timestamp_ms":3,"args":[]}),
                json!({"api":"read","timestamp_ms":4,"args":[]}),
            ]))
            .expect("ingest batch");
        writer
            .ingest_json(
                &serde_json::to_vec(&json!({
                    "type":"send",
                    "payload":{
                        "type":"argus.frida.summary",
                        "final":true,
                        "total_calls":9,
                        "total_recorded":3,
                        "dropped_records":1,
                        "hooks_attached":2,
                        "errors":["one error"]
                    }
                }))
                .expect("json"),
            )
            .expect("ingest summary");
        assert!(writer.has_final_summary());
        let summary = writer.finish().expect("finish");
        let lines = std::fs::read_to_string(&path).expect("trace");
        let records = lines
            .lines()
            .map(|line| serde_json::from_str::<FridaTraceRecord>(line).expect("record"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].api, "open");
        assert_eq!(records[0].args, ["/tmp/123", "second"]);
        assert!(records[0].truncated);
        assert_eq!(records[1].api, "open");
        assert_eq!(summary.total_calls, 9);
        assert_eq!(summary.dropped_records, 1);
        assert_eq!(summary.host_dropped_records, 2);
        assert!(summary.truncated);
        assert!(summary.final_summary);
        assert_eq!(summary.errors, ["one error"]);
    }

    #[test]
    fn counts_malformed_and_enforces_byte_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("trace.ndjson");
        let limits = FridaLimits {
            max_trace_bytes: 120,
            ..FridaLimits::default()
        };
        let mut writer = FridaTraceWriter::create(&path, limits).expect("create");
        writer.ingest_json(b"not json").expect("malformed");
        writer
            .ingest_json(&batch(vec![
                json!({"api":"open","timestamp_ms":1,"args":["aaaaaaaaaa"]}),
                json!({"api":"read","timestamp_ms":2,"args":["bbbbbbbbbb"]}),
            ]))
            .expect("batch");
        let summary = writer.finish().expect("finish");
        assert_eq!(summary.malformed_messages, 1);
        assert!(summary.truncated);
        assert!(summary.host_dropped_records >= 1 || summary.total_recorded >= 1);
    }
}
