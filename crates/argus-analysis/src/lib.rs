//! Behavioral analysis for ARGUS.
//!
//! This crate will normalize events, rebuild process trees via ProcessGuid,
//! correlate Sysmon/Frida/network telemetry, extract deduplicated IOCs, and
//! apply versioned detection rules with MITRE ATT&CK mapping. Implementation
//! starts in milestone M6.
