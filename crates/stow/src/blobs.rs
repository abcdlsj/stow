use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::driver::local::hex_lower;
use crate::driver::PutCondition;
use crate::error::{Error, Result};
use crate::scope::validate_scope_segments;
use crate::vault::VaultInner;

/// Content-addressed deduplicated binary blob store scoped to `<scope_path>/blobs/`.
#[derive(Clone)]
pub struct Blobs {
    vault: Arc<VaultInner>,
    scope_segments: Vec<String>,
}

impl Blobs {
    pub(crate) fn new(vault: Arc<VaultInner>, scope_segments: Vec<String>) -> Self {
        Self {
            vault,
            scope_segments,
        }
    }

    fn prefix(&self) -> Result<String> {
        let scope_path = validate_scope_segments(&self.scope_segments)?;
        Ok(format!("{scope_path}/blobs/"))
    }

    fn normalize_hash(hash: &str) -> Result<String> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidArgument(format!(
                "invalid sha256 blob hash: {hash}"
            )));
        }
        Ok(hash.to_ascii_lowercase())
    }

    fn blob_path(&self, normalized_hash: &str) -> Result<String> {
        let prefix = self.prefix()?;
        Ok(format!("{prefix}{normalized_hash}"))
    }

    /// Uploads `data` addressed by its plaintext SHA-256 hash.
    ///
    /// Performs a lightweight `head()` check first so already-stored blobs skip
    /// encryption and upload completely. Concurrent duplicate uploads are also
    /// deduplicated atomically via `PutCondition::IfAbsent`.
    pub fn put(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        let path = self.blob_path(&hash)?;
        if self.vault.driver.head(&path)?.is_some() {
            return Ok(hash);
        }
        let sealed = self.vault.cipher.seal(&path, data)?;
        match self
            .vault
            .driver
            .put(&path, &sealed, PutCondition::IfAbsent)
        {
            Ok(_) | Err(Error::PreconditionFailed(_)) => Ok(hash),
            Err(e) => Err(e),
        }
    }

    /// Fetches, decrypts, and verifies the SHA-256 integrity of the blob.
    pub fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        let expected = Self::normalize_hash(hash)?;
        let path = self.blob_path(&expected)?;
        let Some(obj) = self.vault.driver.get(&path)? else {
            return Ok(None);
        };
        let plain = self.vault.cipher.open(&path, &obj.data)?;
        let actual = sha256_hex(&plain);
        if actual != expected {
            return Err(Error::Crypto(format!(
                "blob integrity mismatch for {expected}: got {actual}"
            )));
        }
        Ok(Some(plain))
    }

    /// Lightweight existence check without downloading the blob payload.
    pub fn exists(&self, hash: &str) -> Result<bool> {
        let expected = Self::normalize_hash(hash)?;
        let path = self.blob_path(&expected)?;
        Ok(self.vault.driver.head(&path)?.is_some())
    }

    pub fn delete(&self, hash: &str) -> Result<()> {
        let expected = Self::normalize_hash(hash)?;
        let path = self.blob_path(&expected)?;
        self.vault.driver.delete(&path)
    }

    pub fn list(&self) -> Result<Vec<String>> {
        let prefix = self.prefix()?;
        let mut hashes = Vec::new();
        for path in self.vault.driver.list(&prefix)? {
            if let Some(hash) = path.strip_prefix(&prefix) {
                if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    hashes.push(hash.to_ascii_lowercase());
                }
            }
        }
        hashes.sort();
        Ok(hashes)
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}
