use argus_domain::{BlobStore, SampleSha256, StoreError, StoredBlob};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// Filesystem-backed content-addressed blob store.
///
/// Layout: `<root>/sha256/<aa>/<bb>/<hash>`. Temporary files are created under
/// `<root>/tmp` and atomically persisted into the final path.
#[derive(Debug, Clone)]
pub struct LocalBlobStore {
    root: PathBuf,
}

impl LocalBlobStore {
    /// Creates a store rooted at the given objects directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the objects root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path_for_hash(root: &Path, hash: &str) -> PathBuf {
        root.join("sha256")
            .join(&hash[..2])
            .join(&hash[2..4])
            .join(hash)
    }
}

#[async_trait]
impl BlobStore for LocalBlobStore {
    async fn put_file(&self, source: &Path) -> Result<StoredBlob, StoreError> {
        let root = self.root.clone();
        let source = source.to_path_buf();
        tokio::task::spawn_blocking(move || put_file_blocking(&root, &source))
            .await
            .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))?
    }

    async fn read_bytes(&self, sha256: &SampleSha256) -> Result<Vec<u8>, StoreError> {
        let path = Self::path_for_hash(&self.root, sha256.as_str());
        let sha = sha256.clone();
        tokio::task::spawn_blocking(move || {
            fs::read(&path).map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => {
                    StoreError::NotFound(format!("blob {sha} does not exist"))
                }
                _ => StoreError::Backend(format!("cannot read blob {sha}: {error}")),
            })
        })
        .await
        .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))?
    }

    async fn exists(&self, sha256: &SampleSha256) -> Result<bool, StoreError> {
        let path = Self::path_for_hash(&self.root, sha256.as_str());
        tokio::task::spawn_blocking(move || path.exists())
            .await
            .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))
    }

    async fn delete(&self, sha256: &SampleSha256) -> Result<bool, StoreError> {
        let path = Self::path_for_hash(&self.root, sha256.as_str());
        tokio::task::spawn_blocking(move || match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(StoreError::Backend(format!("cannot delete blob: {error}"))),
        })
        .await
        .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))?
    }

    async fn size(&self, sha256: &SampleSha256) -> Result<Option<u64>, StoreError> {
        let path = Self::path_for_hash(&self.root, sha256.as_str());
        tokio::task::spawn_blocking(move || match fs::metadata(path) {
            Ok(metadata) => Ok(Some(metadata.len())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StoreError::Backend(format!("cannot stat blob: {error}"))),
        })
        .await
        .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))?
    }

    async fn ping(&self) -> Result<(), StoreError> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            fs::create_dir_all(root.join("tmp"))
                .map_err(|error| StoreError::Backend(format!("cannot create blob store: {error}")))
        })
        .await
        .map_err(|error| StoreError::Backend(format!("blob task failed: {error}")))?
    }
}

fn put_file_blocking(root: &Path, source: &Path) -> Result<StoredBlob, StoreError> {
    let tmp_dir = root.join("tmp");
    fs::create_dir_all(&tmp_dir)
        .map_err(|error| StoreError::Backend(format!("cannot create blob temp dir: {error}")))?;

    let mut temp = NamedTempFile::new_in(&tmp_dir)
        .map_err(|error| StoreError::Backend(format!("cannot create blob temp file: {error}")))?;
    let mut input = fs::File::open(source)
        .map_err(|error| StoreError::Backend(format!("cannot open source file: {error}")))?;

    let mut hasher = Sha256::new();
    let mut size_bytes: u64 = 0;
    let mut buffer = [0_u8; 64 * 1024];

    loop {
        let read = input
            .read(&mut buffer)
            .map_err(|error| StoreError::Backend(format!("cannot read source file: {error}")))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        temp.write_all(&buffer[..read]).map_err(|error| {
            StoreError::Backend(format!("cannot write blob temp file: {error}"))
        })?;
        size_bytes = size_bytes
            .checked_add(read as u64)
            .ok_or_else(|| StoreError::InvalidData("blob size overflow".into()))?;
    }

    temp.as_file()
        .sync_all()
        .map_err(|error| StoreError::Backend(format!("cannot fsync blob temp file: {error}")))?;

    let hash = hex::encode(hasher.finalize());
    let sha256 =
        SampleSha256::parse(&hash).map_err(|error| StoreError::InvalidData(error.to_string()))?;
    let destination = LocalBlobStore::path_for_hash(root, &hash);
    let parent = destination
        .parent()
        .ok_or_else(|| StoreError::Backend("invalid blob destination".into()))?;
    fs::create_dir_all(parent)
        .map_err(|error| StoreError::Backend(format!("cannot create blob directory: {error}")))?;

    if destination.exists() {
        temp.close().map_err(|error| {
            StoreError::Backend(format!("cannot remove blob temp file: {error}"))
        })?;
    } else {
        temp.persist(&destination).map_err(|error| {
            StoreError::Backend(format!("cannot persist blob {}: {}", hash, error.error))
        })?;
    }

    Ok(StoredBlob { sha256, size_bytes })
}
