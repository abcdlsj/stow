use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::collection::Entry;
use crate::error::Result;

/// Opaque sync cursor reserved for incremental sync adapters.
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

/// JSON-file-backed `LocalStore<T>` with atomic write-and-rename persistence.
#[derive(Debug)]
pub struct JsonFileStore<T> {
    path: PathBuf,
    entries: BTreeMap<String, Entry<T>>,
    cursor: Option<Cursor>,
}

impl<T> JsonFileStore<T>
where
    T: Serialize + DeserializeOwned + Clone,
{
    /// Opens an existing JSON store file or initializes an empty one at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.is_file() {
            let raw = fs::read_to_string(&path)?;
            let snap: JsonStoreSnapshot<T> = serde_json::from_str(&raw)?;
            Ok(Self {
                path,
                entries: snap.entries,
                cursor: snap.cursor,
            })
        } else {
            Ok(Self {
                path,
                entries: BTreeMap::new(),
                cursor: None,
            })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn flush(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let snap = JsonStoreSnapshot {
            cursor: self.cursor.clone(),
            entries: self.entries.clone(),
        };
        let body = serde_json::to_vec_pretty(&snap)?;
        let tmp = self
            .path
            .with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp, body)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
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
        self.flush()
    }

    fn remove(&mut self, key: &str) -> Result<()> {
        self.entries.remove(key);
        self.flush()
    }

    fn list(&self) -> Result<Vec<Entry<T>>> {
        Ok(self.entries.values().cloned().collect())
    }

    fn cursor(&self) -> Result<Option<Cursor>> {
        Ok(self.cursor.clone())
    }

    fn set_cursor(&mut self, cursor: Cursor) -> Result<()> {
        self.cursor = Some(cursor);
        self.flush()
    }
}
