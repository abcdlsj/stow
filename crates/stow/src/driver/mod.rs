pub mod github;
pub mod local;
pub mod s3;

use crate::error::Result;
use crate::profile::BackendConfig;

/// Object fetched from a storage backend along with its concurrency version token
/// (ETag on S3/R2, blob SHA on GitHub, content hash on LocalDir).
#[derive(Debug, Clone)]
pub struct StoredObject {
    pub data: Vec<u8>,
    pub version: String,
}

/// Lightweight object metadata returned by `StorageDriver::list_meta` for
/// zero-download incremental sync change detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub path: String,
    /// Optional concurrency version token (ETag / Git blob SHA / SHA-256).
    /// When `Some`, callers can skip downloading unchanged objects.
    pub version: Option<String>,
}

/// Conditional write mode supported across S3/R2, GitHub, and LocalDir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition<'a> {
    /// Unconditional overwrite.
    Always,
    /// Only succeed if the object does not yet exist (`If-None-Match: *`).
    IfAbsent,
    /// Only succeed if the remote version matches (`If-Match` / GitHub `sha`).
    IfMatch(&'a str),
}

pub trait StorageDriver: Send + Sync {
    fn get(&self, path: &str) -> Result<Option<StoredObject>>;
    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String>;
    fn delete(&self, path: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<String>>;

    /// Lightweight existence/version check without downloading the object body.
    /// Defaults to `get(path)` for custom drivers that don't override it.
    fn head(&self, path: &str) -> Result<Option<String>> {
        Ok(self.get(path)?.map(|obj| obj.version))
    }

    /// Lists object paths along with optional version tokens (ETag / SHA) in a
    /// single backend round-trip. Defaults to wrapping `list(prefix)` with `version: None`.
    fn list_meta(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        Ok(self
            .list(prefix)?
            .into_iter()
            .map(|path| ObjectMeta {
                path,
                version: None,
            })
            .collect())
    }
}

pub fn build_driver(cfg: &BackendConfig) -> Result<Box<dyn StorageDriver>> {
    match cfg {
        BackendConfig::Local { root } => Ok(Box::new(local::LocalDriver::new(root)?)),
        BackendConfig::S3 {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            prefix,
            path_style,
        } => Ok(Box::new(s3::S3Driver::new(s3::S3Config {
            endpoint: endpoint.clone(),
            region: region.clone(),
            bucket: bucket.clone(),
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
            prefix: prefix.clone(),
            path_style: *path_style,
        })?)),
        BackendConfig::Github {
            owner,
            repo,
            branch,
            token,
            prefix,
        } => Ok(Box::new(github::GitHubDriver::new(github::GitHubConfig {
            owner: owner.clone(),
            repo: repo.clone(),
            branch: branch.clone(),
            token: token.clone(),
            prefix: prefix.clone(),
            api_base: None,
        })?)),
    }
}
