use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::driver::{PutCondition, StorageDriver, StoredObject};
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

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        self.cfg.run(|| self.inner.put(path, data, cond.clone()))
    }

    fn delete(&self, path: &str) -> Result<()> {
        self.cfg.run(|| self.inner.delete(path))
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.cfg.run(|| self.inner.list(prefix))
    }
}

impl Layer for RetryLayer {
    fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver> {
        Arc::new(RetryDriver { inner, cfg: *self })
    }
}
