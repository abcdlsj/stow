use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::collection::Entry;
use crate::driver::local::atomic_write_durable;
use crate::error::Result;

/// Opaque sync cursor storing per-key remote version tokens (ETag / SHA) for
/// zero-download incremental sync.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cursor(pub String);

/// Minimal local persistence adapter for `Collection::sync(&mut local)`.
///
/// Apps can implement this trait over SQLite, RocksDB, or custom stores, or use
/// the built-in `MemoryStore<T>` and `JsonFileStore<T>` adapters.
pub trait LocalStore<T> {
    fn get(&self, key: &str) -> Result<Option<Entry<T>>>;
    fn put(&mut self, entry: Entry<T>) -> Result<()>;
    fn remove(&mut self, key: &str) -> Result<()>;
    fn list(&self) -> Result<Vec<Entry<T>>>;

    fn cursor(&self) -> Result<Option<Cursor>> {
        Ok(None)
    }

    fn set_cursor(&mut self, _cursor: Cursor) -> Result<()> {
        Ok(())
    }

    /// Optional batching hook called by `Collection::sync` before applying
    /// multiple local updates. Stores that flush on every write (e.g.
    /// `JsonFileStore`) defer disk I/O until `commit_batch()` to eliminate
    /// O(N^2) write amplification.
    fn begin_batch(&mut self) -> Result<()> {
        Ok(())
    }

    /// Flushes any deferred mutations started by `begin_batch()`.
    fn commit_batch(&mut self) -> Result<()> {
        Ok(())
    }
}

/// In-memory `LocalStore<T>` implementation.
#[derive(Debug, Clone)]
pub struct MemoryStore<T> {
    entries: BTreeMap<String, Entry<T>>,
    cursor: Option<Cursor>,
}

impl<T> Default for MemoryStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> MemoryStore<T> {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            cursor: None,
        }
    }

    pub fn insert(&mut self, entry: Entry<T>) {
        self.entries.insert(entry.key.clone(), entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<T: Clone> LocalStore<T> for MemoryStore<T> {
    fn get(&self, key: &str) -> Result<Option<Entry<T>>> {
        Ok(self.entries.get(key).cloned())
    }

    fn put(&mut self, entry: Entry<T>) -> Result<()> {
        self.entries.insert(entry.key.clone(), entry);
        Ok(())
    }

    fn remove(&mut self, key: &str) -> Result<()> {
        self.entries.remove(key);
        Ok(())
    }

    fn list(&self) -> Result<Vec<Entry<T>>> {
        Ok(self.entries.values().cloned().collect())
    }

    fn cursor(&self) -> Result<Option<Cursor>> {
        Ok(self.cursor.clone())
    }

    fn set_cursor(&mut self, cursor: Cursor) -> Result<()> {
        self.cursor = Some(cursor);
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonStoreSnapshot<T> {
    #[serde(default)]
    cursor: Option<Cursor>,
    entries: BTreeMap<String, Entry<T>>,
}

#[derive(Serialize)]
struct JsonStoreSnapshotRef<'a, T> {
    cursor: &'a Option<Cursor>,
    entries: &'a BTreeMap<String, Entry<T>>,
}

/// JSON-file-backed `LocalStore<T>` with cross-process lock, `fsync` atomic
/// persistence, and batched flush during `Collection::sync`.
#[derive(Debug)]
pub struct JsonFileStore<T> {
    path: PathBuf,
    entries: BTreeMap<String, Entry<T>>,
    cursor: Option<Cursor>,
    in_batch: bool,
    dirty: bool,
}

impl<T> JsonFileStore<T>
where
    T: Serialize + DeserializeOwned + Clone,
{
    /// Opens an existing JSON store file or initializes an empty one at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.is_file() {
            let raw = fs::read(&path)?;
            let snap: JsonStoreSnapshot<T> = serde_json::from_slice(&raw)?;
            Ok(Self {
                path,
                entries: snap.entries,
                cursor: snap.cursor,
                in_batch: false,
                dirty: false,
            })
        } else {
            Ok(Self {
                path,
                entries: BTreeMap::new(),
                cursor: None,
                in_batch: false,
                dirty: false,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn flush_now(&mut self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = self.path.with_extension("lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.lock()?;

        let snap = JsonStoreSnapshotRef {
            cursor: &self.cursor,
            entries: &self.entries,
        };
        let body = serde_json::to_vec(&snap)?;
        atomic_write_durable(&self.path, &body)?;
        self.dirty = false;
        Ok(())
    }

    fn mark_dirty(&mut self) -> Result<()> {
        if self.in_batch {
            self.dirty = true;
            Ok(())
        } else {
            self.flush_now()
        }
    }
}

impl<T> LocalStore<T> for JsonFileStore<T>
where
    T: Serialize + DeserializeOwned + Clone,
{
    fn get(&self, key: &str) -> Result<Option<Entry<T>>> {
        Ok(self.entries.get(key).cloned())
    }

    fn put(&mut self, entry: Entry<T>) -> Result<()> {
        self.entries.insert(entry.key.clone(), entry);
        self.mark_dirty()
    }

    fn remove(&mut self, key: &str) -> Result<()> {
        self.entries.remove(key);
        self.mark_dirty()
    }

    fn list(&self) -> Result<Vec<Entry<T>>> {
        Ok(self.entries.values().cloned().collect())
    }

    fn cursor(&self) -> Result<Option<Cursor>> {
        Ok(self.cursor.clone())
    }

    fn set_cursor(&mut self, cursor: Cursor) -> Result<()> {
        self.cursor = Some(cursor);
        self.mark_dirty()
    }

    fn begin_batch(&mut self) -> Result<()> {
        self.in_batch = true;
        Ok(())
    }

    fn commit_batch(&mut self) -> Result<()> {
        self.in_batch = false;
        if self.dirty {
            self.flush_now()?;
        }
        Ok(())
    }
}
