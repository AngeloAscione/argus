//! Bounded parser for Linux auditd log files.
//!
//! The parser intentionally accepts the line-oriented auditd format without
//! trusting the guest: malformed records are skipped and input/record counts
//! are capped. Cross-record grouping (for example `SYSCALL` + `EXECVE` sharing
//! an audit message id) is performed by `argus-analysis`.

use std::collections::BTreeMap;
use time::OffsetDateTime;

/// Default maximum number of bytes read from one audit log.
pub const DEFAULT_MAX_AUDIT_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum number of audit records retained from one log.
pub const DEFAULT_MAX_AUDIT_RECORDS: usize = 50_000;

/// Bounded result of parsing an audit log.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditLog {
    /// Parsed audit records in input order.
    pub records: Vec<AuditRecord>,
    /// True if the input or record count was truncated.
    pub truncated: bool,
    /// Number of lines that could not be parsed.
    pub skipped_lines: usize,
}

/// One auditd record line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Event timestamp from `msg=audit(sec.msec:serial)`.
    pub timestamp: OffsetDateTime,
    /// Audit message serial shared by records of the same event.
    pub serial: u64,
    /// Record type (`SYSCALL`, `EXECVE`, `PROCTITLE`, ...).
    pub record_type: String,
    /// Parsed key/value fields in input order.
    pub fields: BTreeMap<String, String>,
}

/// Parses a Linux auditd log with explicit byte and record caps.
pub fn parse_audit_log(bytes: &[u8], max_bytes: usize, max_records: usize) -> AuditLog {
    let max_bytes = max_bytes.max(1);
    let max_records = max_records.max(1);
    let mut result = AuditLog::default();

    if bytes.len() > max_bytes {
        result.truncated = true;
    }
    let limited = &bytes[..bytes.len().min(max_bytes)];
    let text = String::from_utf8_lossy(limited);

    for line in text.lines() {
        if result.records.len() >= max_records {
            result.truncated = true;
            break;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_line(line) {
            Some(record) => result.records.push(record),
            None => result.skipped_lines = result.skipped_lines.saturating_add(1),
        }
    }

    result
}

fn parse_line(line: &str) -> Option<AuditRecord> {
    let mut rest = line;
    let field_type = next_key_value(&mut rest)?;
    if field_type.0 != "type" {
        return None;
    }
    let record_type = field_type.1;
    let msg = next_key_value(&mut rest)?;
    if msg.0 != "msg" {
        return None;
    }
    let (timestamp, serial) = parse_msg_id(&msg.1)?;
    let fields = parse_fields(rest);
    Some(AuditRecord {
        timestamp,
        serial,
        record_type,
        fields,
    })
}

fn parse_msg_id(raw: &str) -> Option<(OffsetDateTime, u64)> {
    let inner = raw.strip_prefix("audit(")?;
    let inner = inner.split(')').next()?;
    let (time_part, serial_part) = inner.split_once(':')?;
    let serial = serial_part.parse::<u64>().ok()?;
    let (seconds_part, millis_part) = time_part
        .split_once('.')
        .map_or((time_part, "0"), |(seconds, millis)| (seconds, millis));
    let seconds = seconds_part.parse::<i64>().ok()?;
    let millis = millis_part.parse::<i64>().ok()?;
    if !(0..1000).contains(&millis) {
        return None;
    }
    let nanos = i128::from(seconds)
        .checked_mul(1_000_000_000)?
        .checked_add(i128::from(millis).checked_mul(1_000_000)?)?;
    let timestamp = OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
    Some((timestamp, serial))
}

fn parse_fields(mut rest: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    while let Some((key, value)) = next_key_value(&mut rest) {
        fields.insert(key, value);
    }
    fields
}

/// Reads `key=value` from the start of `input` (after optional whitespace).
/// Quoted values may contain spaces and backslash escapes.
fn next_key_value(input: &mut &str) -> Option<(String, String)> {
    *input = input.trim_start();
    if input.is_empty() {
        return None;
    }
    let eq = input.find('=')?;
    let key = input[..eq].trim();
    if key.is_empty() || key.contains(char::is_whitespace) {
        return None;
    }
    let after_eq = &input[eq + 1..];
    let (value, consumed) = if let Some(quoted) = after_eq.strip_prefix('"') {
        let mut value = String::new();
        let mut chars = quoted.char_indices().peekable();
        let mut end = None;
        while let Some((index, ch)) = chars.next() {
            match ch {
                '\\' => {
                    if let Some((_, escaped)) = chars.next() {
                        match escaped {
                            'n' => value.push('\n'),
                            'r' => value.push('\r'),
                            't' => value.push('\t'),
                            other => value.push(other),
                        }
                    }
                }
                '"' => {
                    end = Some(index + 1);
                    break;
                }
                other => value.push(other),
            }
        }
        let end = end?;
        // +1 for the opening quote.
        (value, 1 + end)
    } else {
        let end = after_eq.find(char::is_whitespace).unwrap_or(after_eq.len());
        (after_eq[..end].to_string(), end)
    };

    *input = &after_eq[consumed..];
    Some((key.to_string(), value))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 success=yes exit=0 ppid=100 pid=200 auid=1000 uid=1000 exe=\"/usr/bin/sh\" key=\"argus_exec\"
type=EXECVE msg=audit(1700000000.123:456): argc=3 a0=\"/bin/sh\" a1=\"-c\" a2=\"echo hello world\"
type=PROCTITLE msg=audit(1700000000.123:456): proctitle=2F62696E2F7368002D63
";

    #[test]
    fn parses_records_and_quoted_values() {
        let log = parse_audit_log(
            SAMPLE.as_bytes(),
            DEFAULT_MAX_AUDIT_BYTES,
            DEFAULT_MAX_AUDIT_RECORDS,
        );
        assert!(!log.truncated);
        assert_eq!(log.skipped_lines, 0);
        assert_eq!(log.records.len(), 3);
        assert_eq!(log.records[0].record_type, "SYSCALL");
        assert_eq!(log.records[0].serial, 456);
        assert_eq!(log.records[0].fields["ppid"], "100");
        assert_eq!(log.records[0].fields["exe"], "/usr/bin/sh");
        assert_eq!(log.records[0].fields["key"], "argus_exec");
        assert_eq!(log.records[1].fields["a2"], "echo hello world");
        assert_eq!(
            log.records[0].timestamp,
            OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_123_000_000)
                .expect("timestamp")
        );
    }

    #[test]
    fn skips_malformed_lines() {
        let log = parse_audit_log(
            b"not-a-record\ntype=SYSCALL msg=audit(1700000000.000:1): syscall=59\n",
            DEFAULT_MAX_AUDIT_BYTES,
            DEFAULT_MAX_AUDIT_RECORDS,
        );
        assert_eq!(log.records.len(), 1);
        assert_eq!(log.skipped_lines, 1);
    }

    #[test]
    fn truncates_by_bytes_and_records() {
        let log = parse_audit_log(SAMPLE.as_bytes(), 120, DEFAULT_MAX_AUDIT_RECORDS);
        assert!(log.truncated);

        let log = parse_audit_log(SAMPLE.as_bytes(), DEFAULT_MAX_AUDIT_BYTES, 1);
        assert!(log.truncated);
        assert_eq!(log.records.len(), 1);
    }
}
