use crate::crypto::Cipher;
use crate::driver::{PutCondition, StorageDriver};
use crate::error::{Error, Result};
use crate::sync::sha256_hex;

/// Content-addressed deduplicated binary blob store scoped to `apps/<app_id>/blobs/`.
pub struct BlobStore<'a> {
    app_id: &'a str,
    driver: &'a dyn StorageDriver,
    cipher: &'a Cipher,
}

impl<'a> BlobStore<'a> {
    pub(crate) fn new(app_id: &'a str, driver: &'a dyn StorageDriver, cipher: &'a Cipher) -> Self {
        Self {
            app_id,
            driver,
            cipher,
        }
    }

    fn blob_path(&self, hash: &str) -> Result<String> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidArgument(format!(
                "invalid sha256 blob hash: {hash}"
            )));
        }
        Ok(format!(
            "apps/{}/blobs/{}",
            self.app_id,
            hash.to_ascii_lowercase()
        ))
    }

    /// Uploads `data` addressed by its plaintext SHA-256 hash.
    /// Identical blobs are deduplicated automatically (no redundant overwrite).
    pub fn put(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        let path = self.blob_path(&hash)?;
        let sealed = self.cipher.seal(&path, data)?;
        match self.driver.put(&path, &sealed, PutCondition::IfAbsent) {
            Ok(_) | Err(Error::PreconditionFailed(_)) => Ok(hash),
            Err(e) => Err(e),
        }
    }

    pub fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        let path = self.blob_path(hash)?;
        let Some(obj) = self.driver.get(&path)? else {
            return Ok(None);
        };
        let plain = self.cipher.open(&path, &obj.data)?;
        Ok(Some(plain))
    }

    pub fn exists(&self, hash: &str) -> Result<bool> {
        let path = self.blob_path(hash)?;
        Ok(self.driver.get(&path)?.is_some())
    }

    pub fn delete(&self, hash: &str) -> Result<()> {
        let path = self.blob_path(hash)?;
        self.driver.delete(&path)
    }
}
