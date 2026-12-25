//! Persistence adapters for ARGUS.
//!
//! PostgreSQL repositories, SQL migrations, the database-backed job queue, and
//! the local content-addressed object store live here.

mod blob;
mod postgres;
mod retention;

pub use blob::LocalBlobStore;
pub use postgres::PostgresStore;
pub use retention::{PROTECTED_ARTIFACT_KINDS, RetentionPolicy, RetentionRunReport, run_retention};

#[cfg(test)]
mod tests {
    use super::LocalBlobStore;
    use argus_domain::{BlobStore, StoreError};
    use std::fs;

    #[tokio::test]
    async fn local_blob_store_roundtrips_and_deduplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalBlobStore::new(dir.path().join("objects"));
        let source = dir.path().join("sample.bin");
        fs::write(&source, b"argus-sample-bytes").expect("write source");

        store.ping().await.expect("ping");
        let stored = store.put_file(&source).await.expect("put file");
        assert_eq!(stored.size_bytes, 18);
        assert!(store.exists(&stored.sha256).await.expect("exists"));
        assert_eq!(
            store.read_bytes(&stored.sha256).await.expect("read bytes"),
            b"argus-sample-bytes"
        );

        let stored_again = store.put_file(&source).await.expect("put file again");
        assert_eq!(stored_again, stored);
        assert!(dir.path().join("objects").join("tmp").is_dir());
    }

    #[tokio::test]
    async fn local_blob_store_reports_missing_blob() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalBlobStore::new(dir.path().join("objects"));
        let missing = argus_domain::SampleSha256::parse(&"a".repeat(64)).expect("valid digest");

        assert!(!store.exists(&missing).await.expect("exists"));
        assert!(matches!(
            store.read_bytes(&missing).await,
            Err(StoreError::NotFound(_))
        ));
    }
}
