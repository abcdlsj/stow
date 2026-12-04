use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use crate::driver::{ObjectMeta, PutCondition, StorageDriver, StoredObject};
use crate::error::{Error, Result};

/// Middleware layer that wraps a `StorageDriver` (e.g. retry, local cache,
/// compression, metrics, or sync event hooks).
pub trait Layer: Send + Sync {
    fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver>;
}

/// Exponential-backoff retry layer for transient transport and 429/5xx HTTP errors.
#[derive(Debug, Clone)]
pub struct RetryLayer {
    pub max_retries: usize,
    pub base_delay_ms: u64,
}

impl Default for RetryLayer {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay_ms: 100,
        }
    }
}

impl RetryLayer {
    pub fn new(max_retries: usize, base_delay_ms: u64) -> Self {
        Self {
            max_retries,
            base_delay_ms,
        }
    }

    fn is_retryable(err: &Error) -> bool {
        match err {
            Error::Transport(_) => true,
            Error::Http { status, .. } => *status == 429 || (500..=599).contains(status),
            _ => false,
        }
    }

    fn run<T>(&self, mut op: impl FnMut() -> Result<T>) -> Result<T> {
        let mut attempt = 0usize;
        loop {
            match op() {
                Ok(val) => return Ok(val),
                Err(err) if attempt < self.max_retries && Self::is_retryable(&err) => {
                    let delay_ms = self.base_delay_ms.saturating_mul(1u64 << attempt.min(10));
                    if delay_ms > 0 {
                        thread::sleep(Duration::from_millis(delay_ms));
                    }
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

struct RetryDriver {
    inner: Arc<dyn StorageDriver>,
    cfg: RetryLayer,
}

impl StorageDriver for RetryDriver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        self.cfg.run(|| self.inner.get(path))
    }

    fn head(&self, path: &str) -> Result<Option<String>> {
        self.cfg.run(|| self.inner.head(path))
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        self.cfg.run(|| self.inner.put(path, data, cond.clone()))
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.cfg.run(|| self.inner.delete(path))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.cfg.run(|| self.inner.list(prefix))
    }

    fn list_meta(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.cfg.run(|| self.inner.list_meta(prefix))
    }
}

impl Layer for RetryLayer {
    fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver> {
        Arc::new(RetryDriver { inner, cfg: *self })
    }
}

/// Bounded in-memory read-through / write-through object cache layer.
///
/// Ideal for single-device or `stowd` sessions where repeated reads of the same
/// encrypted objects can be served in microseconds without backend round-trips.
#[derive(Debug, Clone)]
pub struct CacheLayer {
    pub max_entries: usize,
}

impl Default for CacheLayer {
    fn default() -> Self {
        Self { max_entries: 4096 }
    }
}

impl CacheLayer {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
        }
    }
}

struct CacheDriver {
    inner: Arc<dyn StorageDriver>,
    max_entries: usize,
    entries: RwLock<HashMap<String, StoredObject>>,
}

impl CacheDriver {
    fn insert(&self, path: String, obj: StoredObject) {
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_entries && !map.contains_key(&path) {
            if let Some(evict_key) = map.keys().next().cloned() {
                map.remove(&evict_key);
            }
        }
        map.insert(path, obj);
    }
}

impl StorageDriver for CacheDriver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        if let Some(hit) = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
            .cloned()
        {
            return Ok(Some(hit));
        }
        let fetched = self.inner.get(path)?;
        if let Some(ref obj) = fetched {
            self.insert(path.to_string(), obj.clone());
        }
        Ok(fetched)
    }

    fn head(&self, path: &str) -> Result<Option<String>> {
        if let Some(hit) = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(path)
        {
            return Ok(Some(hit.version.clone()));
        }
        self.inner.head(path)
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        match self.inner.put(path, data, cond) {
            Ok(version) => {
                self.insert(
                    path.to_string(),
                    StoredObject {
                        data: data.to_vec(),
                        version: version.clone(),
                    },
                );
                Ok(version)
            }
            Err(e) => {
                // Invalidate stale entry on precondition failure so next read sees fresh remote.
                self.entries
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(path);
                Err(e)
            }
        }
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.inner.delete(path)?;
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(path);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }

    fn list_meta(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.inner.list_meta(prefix)
    }
}

impl Layer for CacheLayer {
    fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver> {
        Arc::new(CacheDriver {
            inner,
            max_entries: self.max_entries,
            entries: RwLock::new(HashMap::new()),
        })
    }
}
