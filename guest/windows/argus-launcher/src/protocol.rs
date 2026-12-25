//! Job/started/result file contract shared by the Windows launcher and M2.
//!
//! Files (all under `C:\ProgramData\ARGUS\run` by default):
//!
//! `job.json` is host-written with contract JSON
//! `{"sample_path":"C:\\Users\\Public\\Downloads\\argus-sample.bin","timeout_seconds":120}`.
//! Optional extensions accepted by the launcher: `job_id`, `sample_sha256`,
//! `resume_timeout_ms`, `child_grace_ms`, `schema_version` ("1.0").
//! `started.json` is launcher-written with exact contract JSON `{"pid": 1234}`.
//! `resume.flag` is host-written after Frida attaches; bytes are `resume\n`.
//! `result.json` is launcher-written with exact contract JSON
//! `{"exit_code": 0, "timed_out": false}`; `exit_code` is null when no process
//! exit code exists.
//! `result-details.json` holds optional diagnostics (ignored by M2, never
//! required for the contract).
//!
//! Handshake:
//!   1. M2 writes `job.json` and triggers scheduled task `ArgusLauncher`
//!      (runs as the non-privileged `argus` user via Task Scheduler).
//!   2. Launcher validates `job.json` and the confined sample path, starts the
//!      sample with `CREATE_SUSPENDED` inside a Job Object with
//!      `KILL_ON_JOB_CLOSE`, writes `started.json`, and waits for `resume.flag`
//!      containing `resume`.
//!   3. M2 attaches Frida to `started.json.pid`, initializes the trace script,
//!      then writes `resume.flag` (`resume\n`).
//!   4. Launcher resumes the main thread, enforces `timeout_seconds`, waits
//!      `child_grace_ms` for children after the root exits, writes
//!      `result.json` (and diagnostics).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use crate::json::{self, Value};

pub const LAUNCHER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const JOB_SCHEMA_VERSION: &str = "1.0";
pub const DEFAULT_RUN_DIR: &str = "C:\\ProgramData\\ARGUS\\run";
pub const SAMPLE_DIR: &str = "C:\\Users\\Public\\Downloads";
pub const SAMPLE_DIR_PREFIX: &str = "C:\\Users\\Public\\Downloads\\";
pub const MAX_TIMEOUT_SECONDS: i64 = 3_600;
pub const MAX_TIMEOUT_MS: i64 = 3_600_000;
pub const DEFAULT_RESUME_TIMEOUT_MS: i64 = 120_000;
pub const MAX_RESUME_TIMEOUT_MS: i64 = 600_000;
pub const DEFAULT_CHILD_GRACE_MS: i64 = 5_000;
pub const MAX_CHILD_GRACE_MS: i64 = 60_000;
pub const MAX_JOB_ID_LEN: usize = 64;
pub const MAX_SAMPLE_NAME_LEN: usize = 64;
pub const RESUME_FLAG_CONTENT: &str = "resume";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub schema_version: String,
    pub job_id: Option<String>,
    pub sample_path: String,
    pub sample_sha256: Option<String>,
    pub timeout_ms: u64,
    pub resume_timeout_ms: u64,
    pub child_grace_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Exited {
        exit_code: i32,
        orphaned_children_terminated: bool,
    },
    TimedOut {
        exit_code: Option<i32>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub job: Job,
    pub pid: Option<u32>,
    pub launcher_pid: u32,
    pub started_at_unix: Option<u64>,
    pub ended_at_unix: u64,
    pub duration_ms: u64,
    pub sample_sha256_actual: Option<String>,
    pub outcome: RunOutcome,
}

pub fn parse_job(bytes: &[u8]) -> Result<Job, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "job.json is not valid UTF-8".to_string())?;
    let value = json::parse(text).map_err(|e| format!("job.json is not valid JSON: {e}"))?;
    let map = value
        .object()
        .ok_or_else(|| "job.json must be a JSON object".to_string())?;

    let schema_version = match map.get("schema_version") {
        None => JOB_SCHEMA_VERSION.to_string(),
        Some(Value::Str(s)) if s == JOB_SCHEMA_VERSION => s.clone(),
        Some(Value::Str(s)) => {
            return Err(format!(
                "unsupported job schema_version '{s}' (expected '{JOB_SCHEMA_VERSION}')"
            ));
        }
        Some(_) => return Err("'schema_version' must be a string".to_string()),
    };

    let job_id = match map.get("job_id") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => {
            validate_job_id(s)?;
            Some(s.clone())
        }
        Some(_) => return Err("'job_id' must be a string".to_string()),
    };

    let raw_sample_path = required_str(&map, "sample_path")?;
    let sample_path = validate_sample_path(&raw_sample_path)?;

    let sample_sha256 = match map.get("sample_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => {
            let normalized = s.to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("sample_sha256 must be 64 hexadecimal characters".to_string());
            }
            Some(normalized)
        }
        Some(_) => return Err("'sample_sha256' must be a string".to_string()),
    };

    let timeout_ms = match map.get("timeout_seconds") {
        Some(_) => {
            let secs = required_int(&map, "timeout_seconds", 1, MAX_TIMEOUT_SECONDS)?;
            (secs as u64) * 1_000
        }
        None => {
            let ms = required_int(&map, "timeout_ms", 1, MAX_TIMEOUT_MS)?;
            ms as u64
        }
    };

    let resume_timeout_ms = optional_int(
        &map,
        "resume_timeout_ms",
        DEFAULT_RESUME_TIMEOUT_MS,
        1,
        MAX_RESUME_TIMEOUT_MS,
    )? as u64;
    let child_grace_ms = optional_int(
        &map,
        "child_grace_ms",
        DEFAULT_CHILD_GRACE_MS,
        0,
        MAX_CHILD_GRACE_MS,
    )? as u64;

    Ok(Job {
        schema_version,
        job_id,
        sample_path,
        sample_sha256,
        timeout_ms,
        resume_timeout_ms,
        child_grace_ms,
    })
}

fn required_str(map: &BTreeMap<String, Value>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(Value::Str(s)) if !s.is_empty() => Ok(s.clone()),
        Some(Value::Str(_)) => Err(format!("'{key}' must not be empty")),
        Some(_) => Err(format!("'{key}' must be a string")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn required_int(
    map: &BTreeMap<String, Value>,
    key: &str,
    min: i64,
    max: i64,
) -> Result<i64, String> {
    match map.get(key) {
        Some(Value::Int(i)) => {
            if *i < min || *i > max {
                Err(format!("'{key}' must be between {min} and {max}"))
            } else {
                Ok(*i)
            }
        }
        Some(_) => Err(format!("'{key}' must be an integer")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn optional_int(
    map: &BTreeMap<String, Value>,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(_) => required_int(map, key, min, max),
    }
}

pub fn validate_job_id(job_id: &str) -> Result<(), String> {
    if job_id.is_empty() || job_id.len() > MAX_JOB_ID_LEN {
        return Err(format!("job_id must be 1..={MAX_JOB_ID_LEN} characters"));
    }
    if !job_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("job_id may only contain ASCII letters, digits, '-', '_' and '.'".to_string());
    }
    if job_id.starts_with('.') || job_id.ends_with('.') || job_id.contains("..") {
        return Err("job_id must not start/end with '.' or contain '..'".to_string());
    }
    Ok(())
}

/// Confines the sample path to `C:\Users\Public\Downloads\<safe-name>`.
///
/// The sample is untrusted input; the launcher never accepts arguments or a
/// working directory from the job file. This check is string-based so it can
/// be tested on any platform.
pub fn validate_sample_path(input: &str) -> Result<String, String> {
    if input.is_empty() || input.len() > 256 {
        return Err("sample_path has an invalid length".to_string());
    }
    if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("sample_path contains control characters".to_string());
    }
    let normalized = input.replace('/', "\\");
    if normalized.starts_with("\\\\") || normalized.starts_with('\\') {
        return Err("sample_path must be a local C: path, not UNC/root-relative".to_string());
    }
    let bytes = normalized.as_bytes();
    if bytes.len() < 2 || !matches!(bytes[0], b'C' | b'c') || bytes[1] != b':' {
        return Err("sample_path must be on drive C:".to_string());
    }
    let rest = &normalized[2..];
    if !rest.starts_with('\\') {
        return Err("sample_path must be absolute (C:\\...)".to_string());
    }
    let parts: Vec<&str> = rest[1..].split('\\').collect();
    if parts.len() != 4 {
        return Err(format!(
            "sample_path must be exactly {SAMPLE_DIR_PREFIX}<filename>"
        ));
    }
    let expected = ["Users", "Public", "Downloads"];
    for (actual, want) in parts.iter().take(3).zip(expected.iter()) {
        if !actual.eq_ignore_ascii_case(want) {
            return Err(format!(
                "sample_path must be under {SAMPLE_DIR_PREFIX} (offending component '{actual}')"
            ));
        }
    }
    let filename = parts[3];
    validate_sample_filename(filename)?;
    Ok(format!("{SAMPLE_DIR_PREFIX}{filename}"))
}

fn validate_sample_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() || filename.len() > MAX_SAMPLE_NAME_LEN {
        return Err(format!(
            "sample filename must be 1..={MAX_SAMPLE_NAME_LEN} characters"
        ));
    }
    if filename.starts_with('.') || filename.ends_with('.') {
        return Err("sample filename must not start or end with '.'".to_string());
    }
    if !filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "sample filename may only contain ASCII letters, digits, '.', '_' and '-'".to_string(),
        );
    }
    let stem = filename
        .split('.')
        .next()
        .unwrap_or(filename)
        .to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err("sample filename uses a reserved Windows device name".to_string());
    }
    Ok(())
}

/// Converts Unix seconds to an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days algorithm.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Exact M2 contract: `{"pid": <u32>}`.
pub fn render_started(pid: u32) -> String {
    let mut map = BTreeMap::new();
    map.insert("pid".into(), i64::from(pid).into());
    json::to_string_pretty(&Value::Object(map))
}

fn exit_fields(outcome: &RunOutcome) -> (Option<i32>, bool) {
    match outcome {
        RunOutcome::Exited { exit_code, .. } => (Some(*exit_code), false),
        RunOutcome::TimedOut { exit_code } => (*exit_code, true),
        RunOutcome::Error { .. } => (None, false),
    }
}

/// Exact M2 contract: `{"exit_code": <i32|null>, "timed_out": <bool>}`.
pub fn render_result_file(outcome: &RunOutcome) -> String {
    let (exit_code, timed_out) = exit_fields(outcome);
    let mut map = BTreeMap::new();
    map.insert(
        "exit_code".into(),
        exit_code.map_or(Value::Null, |c| i64::from(c).into()),
    );
    map.insert("timed_out".into(), timed_out.into());
    json::to_string_pretty(&Value::Object(map))
}

/// Exact error contract when no process was started.
pub fn render_error_result_file() -> String {
    let mut map = BTreeMap::new();
    map.insert("exit_code".into(), Value::Null);
    map.insert("timed_out".into(), false.into());
    json::to_string_pretty(&Value::Object(map))
}

struct DetailsInput<'a> {
    job_id: Option<&'a str>,
    launcher_pid: u32,
    ended_at_unix: u64,
    duration_ms: u64,
    started_at_unix: Option<u64>,
    pid: Option<u32>,
    sample_path: Option<&'a str>,
    sample_sha256_actual: Option<&'a str>,
}

fn details_map(input: &DetailsInput<'_>) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert("schema_version".into(), JOB_SCHEMA_VERSION.into());
    map.insert("type".into(), "argus.launcher.result.details".into());
    map.insert(
        "job_id".into(),
        input.job_id.map_or(Value::Null, |v| v.to_string().into()),
    );
    map.insert("launcher_pid".into(), i64::from(input.launcher_pid).into());
    map.insert("launcher_version".into(), LAUNCHER_VERSION.into());
    map.insert(
        "pid".into(),
        input.pid.map_or(Value::Null, |p| i64::from(p).into()),
    );
    map.insert(
        "started_at_utc".into(),
        input
            .started_at_unix
            .map_or(Value::Null, |t| format_utc(t).into()),
    );
    map.insert(
        "ended_at_utc".into(),
        format_utc(input.ended_at_unix).into(),
    );
    map.insert("duration_ms".into(), input.duration_ms.into());
    map.insert(
        "sample_path".into(),
        input
            .sample_path
            .map_or(Value::Null, |v| v.to_string().into()),
    );
    map.insert(
        "sample_sha256".into(),
        input
            .sample_sha256_actual
            .map_or(Value::Null, |v| v.to_string().into()),
    );
    map
}

pub fn render_result_details(report: &RunReport) -> String {
    let mut map = details_map(&DetailsInput {
        job_id: report.job.job_id.as_deref(),
        launcher_pid: report.launcher_pid,
        ended_at_unix: report.ended_at_unix,
        duration_ms: report.duration_ms,
        started_at_unix: report.started_at_unix,
        pid: report.pid,
        sample_path: Some(&report.job.sample_path),
        sample_sha256_actual: report.sample_sha256_actual.as_deref(),
    });
    let (exit_code, timed_out) = exit_fields(&report.outcome);
    let (status, terminated_by_launcher, orphaned, error) = match &report.outcome {
        RunOutcome::Exited {
            orphaned_children_terminated,
            ..
        } => ("completed", false, *orphaned_children_terminated, None),
        RunOutcome::TimedOut { .. } => ("timed_out", true, false, None),
        RunOutcome::Error { message } => ("error", false, false, Some(message.clone())),
    };
    map.insert("status".into(), status.into());
    map.insert("timed_out".into(), timed_out.into());
    map.insert(
        "exit_code".into(),
        exit_code.map_or(Value::Null, |c| i64::from(c).into()),
    );
    map.insert(
        "terminated_by_launcher".into(),
        terminated_by_launcher.into(),
    );
    map.insert("orphaned_children_terminated".into(), orphaned.into());
    map.insert("error".into(), error.map_or(Value::Null, |e| e.into()));
    json::to_string_pretty(&Value::Object(map))
}

/// Diagnostics for errors before a process could be started.
pub fn render_error_details(
    job_id: Option<&str>,
    launcher_pid: u32,
    now_unix: u64,
    message: &str,
) -> String {
    let mut map = details_map(&DetailsInput {
        job_id,
        launcher_pid,
        ended_at_unix: now_unix,
        duration_ms: 0,
        started_at_unix: None,
        pid: None,
        sample_path: None,
        sample_sha256_actual: None,
    });
    map.insert("status".into(), "error".into());
    map.insert("timed_out".into(), false.into());
    map.insert("exit_code".into(), Value::Null);
    map.insert("terminated_by_launcher".into(), false.into());
    map.insert("orphaned_children_terminated".into(), false.into());
    map.insert("error".into(), message.to_string().into());
    json::to_string_pretty(&Value::Object(map))
}

/// Writes `name` atomically inside `dir` (temp file + rename). `name` must be a
/// plain file name with no path separators.
pub fn write_json_atomic(dir: &Path, name: &str, content: &str) -> io::Result<()> {
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid output file name",
        ));
    }
    let target = dir.join(name);
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    fs::write(&tmp, content.as_bytes())?;
    if target.exists() {
        // On Windows rename does not replace an existing destination.
        fs::remove_file(&target)?;
    }
    fs::rename(&tmp, &target)?;
    Ok(())
}

/// Parses the `job_id` from an existing diagnostics file (idempotency helper).
pub fn read_details_job_id(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let value = json::parse(text).ok()?;
    let map = value.object()?;
    match map.get("job_id") {
        Some(Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m2_job_json() -> String {
        r#"{
            "sample_path": "C:\\Users\\Public\\Downloads\\argus-sample.bin",
            "timeout_seconds": 120
        }"#
        .to_string()
    }

    #[test]
    fn parses_minimal_m2_job() {
        let job = parse_job(m2_job_json().as_bytes()).expect("valid M2 job");
        assert_eq!(
            job.sample_path,
            "C:\\Users\\Public\\Downloads\\argus-sample.bin"
        );
        assert_eq!(job.timeout_ms, 120_000);
        assert_eq!(job.job_id, None);
        assert_eq!(job.sample_sha256, None);
        assert_eq!(job.resume_timeout_ms, DEFAULT_RESUME_TIMEOUT_MS as u64);
        assert_eq!(job.child_grace_ms, DEFAULT_CHILD_GRACE_MS as u64);
    }

    #[test]
    fn accepts_optional_extensions() {
        let job = parse_job(
            r#"{
                "schema_version": "1.0",
                "job_id": "01JTEST-analysis",
                "sample_path": "c:/users/public/downloads/argus-sample.bin",
                "sample_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "timeout_seconds": 30,
                "resume_timeout_ms": 5000,
                "child_grace_ms": 0
            }"#
            .as_bytes(),
        )
        .expect("valid extended job");
        assert_eq!(job.job_id.as_deref(), Some("01JTEST-analysis"));
        assert_eq!(
            job.sample_path,
            "C:\\Users\\Public\\Downloads\\argus-sample.bin"
        );
        assert_eq!(
            job.sample_sha256.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(job.timeout_ms, 30_000);
        assert_eq!(job.resume_timeout_ms, 5_000);
        assert_eq!(job.child_grace_ms, 0);
    }

    #[test]
    fn rejects_bad_jobs() {
        let base = r#"{"sample_path":"C:\\Users\\Public\\Downloads\\argus-sample.bin","timeout_seconds":10}"#;
        assert!(parse_job(base.as_bytes()).is_ok());

        let cases = [
            base.replace("timeout_seconds\":10", "timeout_seconds\":0"),
            base.replace("timeout_seconds\":10", "timeout_seconds\":99999"),
            base.replace("\"timeout_seconds\":10", "\"timeout_seconds\":\"10\""),
            base.replace("argus-sample.bin", "..\\\\argus-sample.bin"),
            base.replace(
                "C:\\\\Users\\\\Public\\\\Downloads",
                "C:\\\\Windows\\\\System32",
            ),
            base.replace(
                "\"timeout_seconds\":10",
                "\"timeout_seconds\":10,\"job_id\":\"../bad\"",
            ),
            base.replace(
                "\"timeout_seconds\":10",
                "\"timeout_seconds\":10,\"sample_sha256\":\"abc\"",
            ),
            base.replace(
                "\"timeout_seconds\":10",
                "\"timeout_seconds\":10,\"resume_timeout_ms\":0",
            ),
            base.replace(
                "\"timeout_seconds\":10",
                "\"timeout_seconds\":10,\"child_grace_ms\":999999",
            ),
            base.replace("\"timeout_seconds\":10", "\"timeout_ms\":0"),
            base.replace(
                "\"timeout_seconds\":10",
                "\"schema_version\":\"2.0\",\"timeout_seconds\":10",
            ),
        ];
        for bad in cases {
            assert!(
                parse_job(bad.as_bytes()).is_err(),
                "expected rejection: {bad}"
            );
        }
        assert!(parse_job(b"not json").is_err());
        assert!(parse_job(b"[]").is_err());
        assert!(parse_job(br#"{"sample_path":"C:\\Users\\Public\\Downloads\\a.bin"}"#).is_err());
    }

    #[test]
    fn sample_path_confinement() {
        assert_eq!(
            validate_sample_path("c:/users/public/downloads/argus-sample.bin").unwrap(),
            "C:\\Users\\Public\\Downloads\\argus-sample.bin"
        );
        assert_eq!(
            validate_sample_path("C:\\Users\\Public\\Downloads\\case-sample.exe").unwrap(),
            "C:\\Users\\Public\\Downloads\\case-sample.exe"
        );
        let bad = [
            "",
            "C:\\Users\\Public\\Downloads\\",
            "C:\\Users\\Public\\Downloads\\..\\argus-sample.bin",
            "C:\\Users\\Public\\Downloads\\sub\\argus-sample.bin",
            "C:\\Users\\Public\\Documents\\argus-sample.bin",
            "D:\\Users\\Public\\Downloads\\argus-sample.bin",
            "\\\\server\\share\\argus-sample.bin",
            "C:\\Users\\Public\\Downloads\\a b.bin",
            "C:\\Users\\Public\\Downloads\\a:b.bin",
            "C:\\Users\\Public\\Downloads\\CON.bin",
            "C:\\Users\\Public\\Downloads\\.hidden",
            "C:\\Users\\Public\\Downloads\\bad.bin.",
            "C:\\Users\\Public\\Downloads\\bad\u{0001}.bin",
        ];
        for path in bad {
            assert!(
                validate_sample_path(path).is_err(),
                "expected rejection: {path:?}"
            );
        }
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn contract_files_are_minimal_exact_fields() {
        let started = render_started(4242);
        assert_eq!(started, "{\n  \"pid\": 4242\n}\n");

        let exited = render_result_file(&RunOutcome::Exited {
            exit_code: 3,
            orphaned_children_terminated: true,
        });
        let parsed = json::parse(&exited).unwrap().object().unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("exit_code").and_then(Value::as_i64), Some(3));
        assert_eq!(
            parsed.get("timed_out").and_then(Value::as_bool),
            Some(false)
        );

        let timed_out = render_result_file(&RunOutcome::TimedOut { exit_code: Some(1) });
        let parsed = json::parse(&timed_out).unwrap().object().unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("exit_code").and_then(Value::as_i64), Some(1));
        assert_eq!(parsed.get("timed_out").and_then(Value::as_bool), Some(true));

        let error = render_error_result_file();
        let parsed = json::parse(&error).unwrap().object().unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("exit_code"), Some(&Value::Null));
        assert_eq!(
            parsed.get("timed_out").and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn diagnostics_are_rich_but_separate() {
        let job = parse_job(m2_job_json().as_bytes()).unwrap();
        let details = render_result_details(&RunReport {
            job,
            pid: Some(4242),
            launcher_pid: 77,
            started_at_unix: Some(1_700_000_000),
            ended_at_unix: 1_700_000_005,
            duration_ms: 5_432,
            sample_sha256_actual: Some("ab".repeat(32)),
            outcome: RunOutcome::Exited {
                exit_code: 0,
                orphaned_children_terminated: true,
            },
        });
        let parsed = json::parse(&details).unwrap().object().unwrap();
        assert_eq!(
            parsed.get("status").and_then(Value::as_str),
            Some("completed")
        );
        assert_eq!(
            parsed
                .get("orphaned_children_terminated")
                .and_then(Value::as_bool),
            Some(true)
        );
        let err = render_error_details(None, 77, 1_700_000_000, "bad job.json");
        let parsed = json::parse(&err).unwrap().object().unwrap();
        assert_eq!(parsed.get("status").and_then(Value::as_str), Some("error"));
        assert_eq!(
            parsed.get("error").and_then(Value::as_str),
            Some("bad job.json")
        );
    }

    #[test]
    fn atomic_write_replaces_existing() {
        let dir = std::env::temp_dir().join(format!(
            "argus-launcher-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        write_json_atomic(&dir, "result.json", "{\"a\":1}\n").unwrap();
        write_json_atomic(&dir, "result.json", "{\"a\":2}\n").unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("result.json")).unwrap(),
            "{\"a\":2}\n"
        );
        assert!(write_json_atomic(&dir, "sub/result.json", "x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
