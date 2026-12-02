use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};

use crate::crypto::Cipher;
use crate::driver::{PutCondition, StorageDriver};
use crate::error::{Error, Result};
use crate::sync::now_ms;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Document {
    pub id: String,
    pub rev: u64,
    pub updated_at_ms: u64,
    pub device_id: String,
    pub content_type: String,
    pub content_b64: String,
}

impl Document {
    pub fn content_bytes(&self) -> Result<Vec<u8>> {
        B64.decode(&self.content_b64)
            .map_err(|e| Error::Crypto(format!("invalid document base64: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocPutOutcome {
    Saved(Document),
    /// Remote had a newer revision from another device; local content was safely
    /// preserved in `conflict_doc` so zero data was lost.
    Conflict {
        remote: Document,
        conflict_doc: Document,
    },
}

/// Versioned document store scoped to `apps/<app_id>/docs/` with automatic conflict copies.
pub struct DocStore<'a> {
    app_id: &'a str,
    device_id: &'a str,
    driver: &'a dyn StorageDriver,
    cipher: &'a Cipher,
}

impl<'a> DocStore<'a> {
    pub(crate) fn new(
        app_id: &'a str,
        device_id: &'a str,
        driver: &'a dyn StorageDriver,
        cipher: &'a Cipher,
    ) -> Self {
        Self {
            app_id,
            device_id,
            driver,
            cipher,
        }
    }

    fn doc_path(&self, id: &str) -> Result<String> {
        let clean = id.trim().trim_matches('/');
        if clean.is_empty()
            || clean
                .split('/')
                .any(|s| s.is_empty() || s == ".." || s == ".")
        {
            return Err(Error::InvalidArgument(format!("invalid doc id: {id}")));
        }
        Ok(format!("apps/{}/docs/{clean}.json", self.app_id))
    }

    fn prefix(&self) -> String {
        format!("apps/{}/docs/", self.app_id)
    }

    pub fn get(&self, id: &str) -> Result<Option<Document>> {
        let path = self.doc_path(id)?;
        let Some(obj) = self.driver.get(&path)? else {
            return Ok(None);
        };
        let plain = self.cipher.open(&path, &obj.data)?;
        Ok(Some(serde_json::from_slice(&plain)?))
    }

    /// Unconditionally saves a new revision of `id` (incrementing `rev`).
    pub fn put(&self, id: &str, content: &[u8], content_type: &str) -> Result<Document> {
        let next_rev = self.get(id)?.map(|d| d.rev + 1).unwrap_or(1);
        let doc = Document {
            id: id.to_string(),
            rev: next_rev,
            updated_at_ms: now_ms(),
            device_id: self.device_id.to_string(),
            content_type: content_type.to_string(),
            content_b64: B64.encode(content),
        };
        let path = self.doc_path(id)?;
        let raw = serde_json::to_vec(&doc)?;
        let sealed = self.cipher.seal(&path, &raw)?;
        self.driver.put(&path, &sealed, PutCondition::Always)?;
        Ok(doc)
    }

    /// Saves `id` expecting remote revision `base_rev`.
    /// If another device already pushed a newer revision, writes a conflict copy
    /// `<id>.conflict.<device_id>.<ts>` instead of overwriting.
    pub fn put_checked(
        &self,
        id: &str,
        base_rev: u64,
        content: &[u8],
        content_type: &str,
    ) -> Result<DocPutOutcome> {
        let path = self.doc_path(id)?;
        if let Some(existing) = self.driver.get(&path)? {
            let plain = self.cipher.open(&path, &existing.data)?;
            let remote: Document = serde_json::from_slice(&plain)?;
            if remote.rev > base_rev && remote.device_id != self.device_id {
                let ts = now_ms();
                let conflict_id = format!("{id}.conflict.{}.{ts}", self.device_id);
                let conflict_doc = self.put(&conflict_id, content, content_type)?;
                return Ok(DocPutOutcome::Conflict {
                    remote,
                    conflict_doc,
                });
            }
            let doc = Document {
                id: id.to_string(),
                rev: remote.rev + 1,
                updated_at_ms: now_ms(),
                device_id: self.device_id.to_string(),
                content_type: content_type.to_string(),
                content_b64: B64.encode(content),
            };
            let raw = serde_json::to_vec(&doc)?;
            let sealed = self.cipher.seal(&path, &raw)?;
            self.driver
                .put(&path, &sealed, PutCondition::IfMatch(&existing.version))?;
            return Ok(DocPutOutcome::Saved(doc));
        }

        let doc = Document {
            id: id.to_string(),
            rev: 1,
            updated_at_ms: now_ms(),
            device_id: self.device_id.to_string(),
            content_type: content_type.to_string(),
            content_b64: B64.encode(content),
        };
        let raw = serde_json::to_vec(&doc)?;
        let sealed = self.cipher.seal(&path, &raw)?;
        self.driver.put(&path, &sealed, PutCondition::IfAbsent)?;
        Ok(DocPutOutcome::Saved(doc))
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let path = self.doc_path(id)?;
        self.driver.delete(&path)
    }

    pub fn list_ids(&self) -> Result<Vec<String>> {
        let prefix = self.prefix();
        let mut ids = Vec::new();
        for path in self.driver.list(&prefix)? {
            if let Some(rest) = path.strip_prefix(&prefix) {
                if let Some(id) = rest.strip_suffix(".json") {
                    ids.push(id.to_string());
                }
            }
        }
        ids.sort();
        Ok(ids)
    }
}
