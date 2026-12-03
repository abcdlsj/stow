use std::collections::BTreeMap;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::Cipher;
use crate::driver::{PutCondition, StorageDriver};
use crate::error::{Error, Result};
use crate::sync::{now_ms, sha256_hex};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KvRecord {
    pub key: String,
    pub value: Value,
    pub updated_at_ms: u64,
    pub device_id: String,
    #[serde(default)]
    pub deleted: bool,
}

impl KvRecord {
    /// Returns true if `self` wins LWW conflict resolution against `other`.
    pub fn wins_over(&self, other: &Self) -> bool {
        (self.updated_at_ms, self.device_id.as_str())
            > (other.updated_at_ms, other.device_id.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct KvSyncReport {
    pub pushed: usize,
    pub pulled: usize,
    pub merged: usize,
}

/// Per-key Last-Write-Wins (LWW) key-value store scoped to `apps/<app_id>/kv/`.
pub struct KvStore<'a> {
    app_id: &'a str,
    device_id: &'a str,
    driver: &'a dyn StorageDriver,
    cipher: &'a Cipher,
}

impl<'a> KvStore<'a> {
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

    fn key_path(&self, key: &str) -> Result<String> {
        if key.trim().is_empty() {
            return Err(Error::InvalidArgument("kv key must not be empty".into()));
        }
        Ok(format!(
            "apps/{}/kv/{}.json",
            self.app_id,
            sha256_hex(key.as_bytes())
        ))
    }

    fn prefix(&self) -> String {
        format!("apps/{}/kv/", self.app_id)
    }

    /// Writes a JSON-serializable value for `key` using LWW semantics.
    pub fn set<T: Serialize>(&self, key: &str, value: &T) -> Result<KvRecord> {
        self.set_with_timestamp(key, value, now_ms())
    }

    pub fn set_with_timestamp<T: Serialize>(
        &self,
        key: &str,
        value: &T,
        updated_at_ms: u64,
    ) -> Result<KvRecord> {
        let rec = KvRecord {
            key: key.to_string(),
            value: serde_json::to_value(value)?,
            updated_at_ms,
            device_id: self.device_id.to_string(),
            deleted: false,
        };
        self.put_record(&rec)
    }

    /// Reads and deserializes the current value for `key`. Returns `Ok(None)` if absent or deleted.
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let Some(rec) = self.get_record(key)? else {
            return Ok(None);
        };
        if rec.deleted {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(rec.value)?))
    }

    pub fn get_record(&self, key: &str) -> Result<Option<KvRecord>> {
        let path = self.key_path(key)?;
        self.read_record_at(&path)
    }

    /// Marks `key` deleted via an LWW tombstone so deletions propagate to other devices.
    pub fn delete(&self, key: &str) -> Result<KvRecord> {
        let rec = KvRecord {
            key: key.to_string(),
            value: Value::Null,
            updated_at_ms: now_ms(),
            device_id: self.device_id.to_string(),
            deleted: true,
        };
        self.put_record(&rec)
    }

    /// Lists all live (non-deleted) records in this app namespace.
    pub fn list(&self) -> Result<Vec<KvRecord>> {
        let mut out = Vec::new();
        for path in self.driver.list(&self.prefix())? {
            if let Some(rec) = self.read_record_at(&path)? {
                if !rec.deleted {
                    out.push(rec);
                }
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// Bidirectional LWW sync between a caller-provided local map and the remote vault.
    ///
    /// - Newer local records are pushed to remote.
    /// - Newer remote records update `local` in place.
    pub fn sync_map(&self, local: &mut BTreeMap<String, KvRecord>) -> Result<KvSyncReport> {
        let mut report = KvSyncReport::default();

        // 1. Pull remote records and merge into `local`.
        let mut remote_map: BTreeMap<String, KvRecord> = BTreeMap::new();
        for path in self.driver.list(&self.prefix())? {
            if let Some(rem) = self.read_record_at(&path)? {
                remote_map.insert(rem.key.clone(), rem);
            }
        }

        for (k, rem) in &remote_map {
            match local.get(k) {
                None => {
                    local.insert(k.clone(), rem.clone());
                    report.pulled += 1;
                }
                Some(loc) if rem.wins_over(loc) => {
                    local.insert(k.clone(), rem.clone());
                    report.pulled += 1;
                    report.merged += 1;
                }
                _ => {}
            }
        }

        // 2. Push local records that are absent or newer than remote.
        for (k, loc) in local.iter() {
            let should_push = match remote_map.get(k) {
                None => true,
                Some(rem) => loc.wins_over(rem),
            };
            if should_push {
                self.put_record(loc)?;
                report.pushed += 1;
            }
        }

        Ok(report)
    }

    fn read_record_at(&self, path: &str) -> Result<Option<KvRecord>> {
        let Some(obj) = self.driver.get(path)? else {
            return Ok(None);
        };
        let plain = self.cipher.open(path, &obj.data)?;
        Ok(Some(serde_json::from_slice(&plain)?))
    }

    fn put_record(&self, rec: &KvRecord) -> Result<KvRecord> {
        let path = self.key_path(&rec.key)?;
        // Respect LWW if a newer remote record already exists.
        if let Some(existing) = self.driver.get(&path)? {
            let plain = self.cipher.open(&path, &existing.data)?;
            let remote: KvRecord = serde_json::from_slice(&plain)?;
            if remote.wins_over(rec) {
                return Ok(remote);
            }
            let raw = serde_json::to_vec(rec)?;
            let sealed = self.cipher.seal(&path, &raw)?;
            self.driver
                .put(&path, &sealed, PutCondition::IfMatch(&existing.version))?;
            return Ok(rec.clone());
        }

        let raw = serde_json::to_vec(rec)?;
        let sealed = self.cipher.seal(&path, &raw)?;
        self.driver.put(&path, &sealed, PutCondition::Always)?;
        Ok(rec.clone())
    }
}
