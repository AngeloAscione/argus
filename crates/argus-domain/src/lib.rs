//! Pure domain types and ports for ARGUS.
//!
//! This crate intentionally contains no I/O, database, hypervisor, or HTTP
//! implementation. Ports are declared here so adapters can be swapped in tests
//! and production without leaking infrastructure into the domain.

mod analysis;
mod error;
mod hypervisor;
mod id;
mod m7;
mod ports;
mod status;

pub use analysis::{Analysis, ArtifactRecord, ReconcileReport, SampleRecord};
pub use error::{DomainError, StoreError};
pub use hypervisor::{
    CollectedArtifact, ExecutionReceipt, GuestIdentity, Hypervisor, HypervisorError, SampleLaunch,
    VmHandle,
};
pub use id::{AnalysisId, SampleSha256};
pub use m7::{
    ApiKeyRecord, AuditLogRecord, AuthScope, ImageRecord, RetentionDbReport, generate_api_key,
    hash_api_key,
};
pub use ports::{AnalysisRepository, BlobStore, StoredBlob};
pub use status::AnalysisStatus;

/// Version of the domain crate, inherited from the workspace SemVer version.
pub const DOMAIN_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::{Analysis, AnalysisId, AnalysisStatus, DomainError, SampleRecord, SampleSha256};
    use std::str::FromStr;
    use time::OffsetDateTime;

    #[test]
    fn analysis_id_generates_uuid_v7_and_roundtrips() {
        let id = AnalysisId::generate();
        assert_eq!(id.as_uuid().get_version_num(), 7);

        let rendered = id.to_string();
        let parsed = AnalysisId::from_str(&rendered).expect("generated id must parse");
        assert_eq!(id, parsed);
    }

    #[test]
    fn sha256_requires_64_hex_characters_and_normalizes_to_lowercase() {
        let upper = "A".repeat(64);
        let parsed = SampleSha256::parse(&upper).expect("valid digest");
        assert_eq!(parsed.as_str(), "a".repeat(64));

        assert!(matches!(
            SampleSha256::parse("abc"),
            Err(DomainError::InvalidSha256)
        ));
        assert!(matches!(
            SampleSha256::parse(&"g".repeat(64)),
            Err(DomainError::InvalidSha256)
        ));
    }

    #[test]
    fn sha256_serde_validates_on_deserialize() {
        let valid = SampleSha256::parse(&"b".repeat(64)).expect("valid digest");
        let json = serde_json::to_string(&valid).expect("serialize digest");
        let decoded: SampleSha256 = serde_json::from_str(&json).expect("deserialize digest");
        assert_eq!(decoded, valid);

        let invalid = format!("\"{}\"", "z".repeat(64));
        assert!(serde_json::from_str::<SampleSha256>(&invalid).is_err());
    }

    #[test]
    fn analysis_state_machine_accepts_happy_path() {
        let mut status = AnalysisStatus::Queued;
        for next in [
            AnalysisStatus::Provisioning,
            AnalysisStatus::Booting,
            AnalysisStatus::Transferring,
            AnalysisStatus::Running,
            AnalysisStatus::Collecting,
            AnalysisStatus::Analyzing,
            AnalysisStatus::Reporting,
            AnalysisStatus::Completed,
        ] {
            status = status
                .transition_to(next)
                .expect("valid happy-path transition");
        }
        assert_eq!(status, AnalysisStatus::Completed);
        assert!(status.is_terminal());
    }

    #[test]
    fn analysis_state_machine_rejects_skips_and_terminal_transitions() {
        let skipped = AnalysisStatus::Queued.transition_to(AnalysisStatus::Running);
        assert!(matches!(
            skipped,
            Err(DomainError::InvalidTransition { .. })
        ));

        for terminal in [
            AnalysisStatus::Completed,
            AnalysisStatus::Failed,
            AnalysisStatus::Cancelled,
        ] {
            assert!(terminal.is_terminal());
            assert!(!terminal.can_transition_to(AnalysisStatus::Provisioning));
        }
    }

    #[test]
    fn status_serializes_as_snake_case_and_parses_back() {
        for status in [
            AnalysisStatus::Queued,
            AnalysisStatus::Provisioning,
            AnalysisStatus::Booting,
            AnalysisStatus::Transferring,
            AnalysisStatus::Running,
            AnalysisStatus::Collecting,
            AnalysisStatus::Analyzing,
            AnalysisStatus::Reporting,
            AnalysisStatus::Completed,
            AnalysisStatus::Failed,
            AnalysisStatus::Cancelling,
            AnalysisStatus::Cancelled,
        ] {
            let json = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(json, format!("\"{}\"", status.as_str()));
            assert_eq!(
                AnalysisStatus::from_str(json.trim_matches('"')).expect("parse status"),
                status
            );
        }
        assert!(matches!(
            AnalysisStatus::from_str("bogus"),
            Err(DomainError::InvalidStatus(_))
        ));
    }

    #[test]
    fn analysis_transition_sets_start_and_finish_timestamps() {
        let now = OffsetDateTime::now_utc();
        let sample = SampleSha256::parse(&"d".repeat(64)).expect("valid digest");
        let mut analysis = Analysis {
            id: AnalysisId::generate(),
            sample_sha256: sample,
            status: AnalysisStatus::Queued,
            profile: "windows-10-default".into(),
            image_id: None,
            network_mode: "isolated".into(),
            attempts: 0,
            worker_id: None,
            lease_expires_at: None,
            cancel_requested_at: None,
            created_at: now,
            started_at: None,
            finished_at: None,
            error_code: None,
            error_message: None,
        };

        analysis
            .transition_to(AnalysisStatus::Provisioning, now)
            .expect("start provisioning");
        assert_eq!(analysis.started_at, Some(now));

        analysis
            .transition_to(AnalysisStatus::Failed, now)
            .expect("mark failed");
        assert_eq!(analysis.status, AnalysisStatus::Failed);
        assert_eq!(analysis.finished_at, Some(now));
        assert!(analysis.is_terminal());
    }

    #[test]
    fn sample_record_roundtrips_with_rfc3339_timestamp() {
        let record = SampleRecord {
            sha256: SampleSha256::parse(&"e".repeat(64)).expect("valid digest"),
            size_bytes: 42,
            original_filename: "sample.exe".into(),
            content_type: Some("application/octet-stream".into()),
            created_at: OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("valid time"),
        };

        let json = serde_json::to_string(&record).expect("serialize sample");
        assert!(json.contains("2023-11-14T22:13:20Z"));
        let decoded: SampleRecord = serde_json::from_str(&json).expect("deserialize sample");
        assert_eq!(decoded, record);
    }
}
