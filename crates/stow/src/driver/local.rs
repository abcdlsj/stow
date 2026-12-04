use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

use crate::driver::{PutCondition, StorageDriver, StoredObject};
use crate::error::{Error, Result};

static LOCAL_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn local_write_lock() -> &'static Mutex<()> {
    LOCAL_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

pub struct LocalDriver {
    root: PathBuf,
}

impl LocalDriver {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf> {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() || clean.split('/').any(|p| p == ".." || p.is_empty()) {
            return Err(Error::InvalidArgument(format!("unsafe path: {rel}")));
        }
        Ok(self.root.join(clean))
    }

    fn version_of(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex_lower(&h.finalize())
    }
}

impl StorageDriver for LocalDriver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        let full = self.resolve(path)?;
        if !full.is_file() {
            return Ok(None);
        }
        let data = fs::read(&full)?;
        let version = Self::version_of(&data);
        Ok(Some(StoredObject { data, version }))
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        let full = self.resolve(path)?;
        let _guard = local_write_lock().lock().unwrap_or_else(|e| e.into_inner());
        match cond {
            PutCondition::Always => {}
            PutCondition::IfAbsent => {
                if full.exists() {
                    return Err(Error::PreconditionFailed(path.to_string()));
                }
            }
            PutCondition::IfMatch(expected) => {
                if !full.is_file() {
                    return Err(Error::PreconditionFailed(path.to_string()));
                }
                let current = Self::version_of(&fs::read(&full)?);
                if current != expected {
                    return Err(Error::PreconditionFailed(path.to_string()));
                }
            }
        }
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = full.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &full)?;
        Ok(Self::version_of(data))
    }

    fn delete(&self, path: &str) -> Result<()> {
        let full = self.resolve(path)?;
        if full.is_file() {
            fs::remove_file(full)?;
        }
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let norm_prefix = prefix.trim_start_matches('/');
        let mut out = Vec::new();
        walk_dir(&self.root, &self.root, norm_prefix, &mut out)?;
        out.sort();
        Ok(out)
    }
}

fn walk_dir(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            walk_dir(root, &path, prefix, out)?;
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if rel_str.starts_with(prefix) && !rel_str.contains(".tmp.") {
                    out.push(rel_str);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
