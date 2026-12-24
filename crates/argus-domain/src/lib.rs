//! Pure domain types for ARGUS.
//!
//! This crate intentionally contains no I/O, database, hypervisor, or HTTP code.
//! Everything here must be deterministic and unit-testable.

mod error;
mod id;
mod status;

pub use error::DomainError;
pub use id::{AnalysisId, SampleSha256};
pub use status::AnalysisStatus;

/// Version of the domain crate, inherited from the workspace SemVer version.
pub const DOMAIN_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::{AnalysisId, AnalysisStatus, DomainError, SampleSha256};
    use std::str::FromStr;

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
    fn status_serializes_as_snake_case() {
        let json = serde_json::to_string(&AnalysisStatus::Provisioning).expect("serialize status");
        assert_eq!(json, "\"provisioning\"");
    }
}
