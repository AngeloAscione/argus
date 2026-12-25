//! Telemetry collectors for ARGUS.
//!
//! Linux auditd log ingestion is implemented here; Sysmon EVTX, Frida
//! session/trace collection, and PCAP parsing belong here as later milestones.
//! Collectors must enforce bounded memory and explicit truncation flags.

pub mod audit;
pub mod frida;
pub mod pcap;

pub use audit::{AuditLog, AuditRecord, parse_audit_log};
pub use frida::{
    FridaApiDef, FridaAttachRequest, FridaCollector, FridaCollectorError, FridaLimits,
    FridaTraceRecord, FridaTraceSession, FridaTraceSummary, FridaTraceWriter,
};
pub use pcap::{DnsMessage, HttpRequest, NetworkFlow, PcapSummary, TlsClientHello, parse_pcap};
