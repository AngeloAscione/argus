//! M7 control-plane records: API keys, images, audit log and retention.

use crate::SampleSha256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use time::OffsetDateTime;
use time::serde::rfc3339;

/// API key authorization scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScope {
    /// Submit/cancel analyses.
    Submit,
    /// Read reports, events and artifacts.
    Read,
    /// Manage images, keys and retention.
    Admin,
}

impl AuthScope {
    /// Returns the canonical scope name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Submit => "submit",
            Self::Read => "read",
            Self::Admin => "admin",
        }
    }
}

impl std::fmt::Display for AuthScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AuthScope {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "submit" => Ok(Self::Submit),
            "read" => Ok(Self::Read),
            "admin" => Ok(Self::Admin),
            other => Err(format!("unknown auth scope '{other}'")),
        }
    }
}

/// Hashed API key metadata. The raw key is only shown once at creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    /// Stable key identifier.
    pub id: String,
    /// Human-readable key name.
    pub name: String,
    /// First characters of the raw key for display/audit.
    pub key_prefix: String,
    /// Lowercase SHA-256 of the raw key.
    pub key_hash: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Creation timestamp.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
    /// Optional expiration timestamp.
    #[serde(with = "rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Revocation timestamp.
    #[serde(with = "rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

impl ApiKeyRecord {
    /// Returns true if the key is not revoked and has not expired at `now`.
    pub fn is_active(&self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|expires| expires > now)
    }
}

/// Registered guest image metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    /// Guest profile name.
    pub profile: String,
    /// Verified image identifier.
    pub image_id: String,
    /// SHA-256 of the golden image.
    pub sha256: SampleSha256,
    /// Registration timestamp.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Audit log entry for product actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    /// Actor identifier (key id/prefix or user).
    pub actor: Option<String>,
    /// Action name (submit, cancel, download, admin_image_add, ...).
    pub action: String,
    /// Resource identifier.
    pub resource: Option<String>,
    /// Request correlation id.
    pub request_id: Option<String>,
    /// Creation timestamp.
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Result of database-side retention pruning.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionDbReport {
    /// Number of artifact rows pruned.
    pub artifacts_deleted: u64,
    /// Number of terminal analyses deleted.
    pub analyses_deleted: u64,
    /// Number of sample metadata rows deleted.
    pub samples_deleted: u64,
    /// Blob hashes that may now be eligible for physical deletion.
    pub blob_candidates: Vec<SampleSha256>,
}

/// Hashes a raw API key using SHA-256 (keys must be high-entropy random tokens).
pub fn hash_api_key(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Generates a new high-entropy API key and its stored hash.
pub fn generate_api_key() -> (String, String, String) {
    let raw = format!(
        "argus_{}_{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let prefix = raw.chars().take(12).collect::<String>();
    let hash = hash_api_key(&raw);
    (raw, prefix, hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_roundtrip_and_keys_hash() {
        for scope in [AuthScope::Submit, AuthScope::Read, AuthScope::Admin] {
            assert_eq!(AuthScope::from_str(scope.as_str()).expect("scope"), scope);
        }
        let (raw, prefix, hash) = generate_api_key();
        assert!(raw.starts_with("argus_"));
        assert_eq!(prefix.len(), 12);
        assert_eq!(hash_api_key(&raw), hash);
        let record = ApiKeyRecord {
            id: "id".into(),
            name: "n".into(),
            key_prefix: prefix,
            key_hash: hash,
            scopes: vec!["read".into()],
            created_at: OffsetDateTime::now_utc(),
            expires_at: None,
            revoked_at: None,
        };
        assert!(record.is_active(OffsetDateTime::now_utc()));
    }
}
