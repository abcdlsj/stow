use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

use crate::driver::{ObjectMeta, PutCondition, StorageDriver, StoredObject};
use crate::error::{Error, Result};

static LOCAL_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const LOCK_FILE_NAME: &str = ".stow.lock";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn local_write_lock() -> &'static Mutex<()> {
    LOCAL_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Writes `data` to `target` atomically with `fsync` durability so power loss
/// or process crash can never leave a half-written or zero-byte file.
pub(crate) fn atomic_write_durable(target: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("stow");
    let tmp = target.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(e));
    }

    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::Io(e));
    }
    Ok(())
}

pub struct LocalDriver {
    root: PathBuf,
    lock_path: PathBuf,
}

impl LocalDriver {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        let lock_path = root.join(LOCK_FILE_NAME);
        Ok(Self { root, lock_path })
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf> {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty()
            || clean.contains('\0')
            || clean
                .split('/')
                .any(|p| p == ".." || p == "." || p.is_empty() || p == LOCK_FILE_NAME)
        {
            return Err(Error::InvalidArgument(format!("unsafe path: {rel}")));
        }
        Ok(self.root.join(clean))
    }

    fn version_of(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex_lower(&h.finalize())
    }

    /// Acquires both an in-process mutex and an OS-level advisory exclusive file lock
    /// (`File::lock`) so concurrent threads AND concurrent processes (`stowd`, Rust, Go)
    /// targeting the same local vault directory enjoy strict serializable CAS.
    fn acquire_exclusive_lock(&self) -> Result<(std::sync::MutexGuard<'static, ()>, File)> {
        let mem_guard = local_write_lock().lock().unwrap_or_else(|e| e.into_inner());
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        lock_file.lock()?;
        Ok((mem_guard, lock_file))
    }

    fn walk_start_dir(&self, norm_prefix: &str) -> PathBuf {
        if norm_prefix.is_empty() {
            return self.root.clone();
        }
        let trimmed = norm_prefix.trim_end_matches('/');
        let direct = self.root.join(trimmed);
        if direct.is_dir() {
            return direct;
        }
        if let Some((parent, _)) = trimmed.rsplit_once('/') {
            let p = self.root.join(parent);
            if p.is_dir() {
                return p;
            }
        }
        self.root.clone()
    }
}

impl StorageDriver for LocalDriver {
    fn get(&self, path: &str) -> Result<Option<StoredObject>> {
        let full = self.resolve(path)?;
        let data = match fs::read(&full) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        let version = Self::version_of(&data);
        Ok(Some(StoredObject { data, version }))
    }

    fn head(&self, path: &str) -> Result<Option<String>> {
        let full = self.resolve(path)?;
        let data = match fs::read(&full) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        Ok(Some(Self::version_of(&data)))
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
        let full = self.resolve(path)?;
        let (_mem_guard, _file_lock) = self.acquire_exclusive_lock()?;
        match cond {
            PutCondition::Always => {}
            PutCondition::IfAbsent => {
                if full.exists() {
                    return Err(Error::PreconditionFailed(path.to_string()));
                }
            }
            PutCondition::IfMatch(expected) => {
                let current_bytes = match fs::read(&full) {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Error::PreconditionFailed(path.to_string()));
                    }
                    Err(e) => return Err(Error::Io(e)),
                };
                if Self::version_of(&current_bytes) != expected {
                    return Err(Error::PreconditionFailed(path.to_string()));
                }
            }
        }
        atomic_write_durable(&full, data)?;
        Ok(Self::version_of(data))
    }

    fn delete(&self, path: &str) -> Result<()> {
        let full = self.resolve(path)?;
        let (_mem_guard, _file_lock) = self.acquire_exclusive_lock()?;
        match fs::remove_file(&full) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(e)),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let norm_prefix = prefix.trim_start_matches('/');
        let start = self.walk_start_dir(norm_prefix);
        let mut out = Vec::new();
        walk_dir(&self.root, &start, norm_prefix, &mut out)?;
        out.sort();
        Ok(out)
    }

    fn list_meta(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let paths = self.list(prefix)?;
        let mut out = Vec::with_capacity(paths.len());
        for rel in paths {
            let full = self.root.join(&rel);
            if let Ok(bytes) = fs::read(&full) {
                out.push(ObjectMeta {
                    path: rel,
                    version: Some(Self::version_of(&bytes)),
                });
            }
        }
        Ok(out)
    }
}

fn walk_dir(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        if name_str == LOCK_FILE_NAME || name_str.contains(".tmp.") {
            continue;
        }
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            walk_dir(root, &path, prefix, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if rel_str.starts_with(prefix) {
                    out.push(rel_str);
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = vec![0u8; bytes.len() * 2];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_LOWER[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
    }
    // SAFETY: `HEX_LOWER` only contains ASCII hex digits.
    unsafe { String::from_utf8_unchecked(out) }
}
