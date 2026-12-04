use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::driver::{PutCondition, StoredObject};
use crate::error::{Error, Result};
use crate::local_store::{Cursor, LocalStore};
use crate::policy::Policy;
use crate::scope::{validate_scope_segments, validate_segment};
use crate::vault::VaultInner;

const DEFAULT_CONCURRENCY: usize = 16;
const MAX_CAS_ATTEMPTS: usize = 64;
const MAX_CONFLICT_SUFFIX_ATTEMPTS: usize = 64;

fn cas_backoff(attempt: usize) {
    if attempt == 0 {
        std::thread::yield_now();
    } else {
        let jitter = (now_ms().wrapping_mul(6364136223846793005) >> 56) & 0x3f;
        let us = (attempt as u64).min(16) * 150 + jitter * 10;
        std::thread::sleep(std::time::Duration::from_micros(us));
    }
}

/// A typed entry stored inside a `Collection<T>` with revision and LWW metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry<T> {
    pub key: String,
    pub value: T,
    #[serde(default)]
    pub rev: u64,
    pub updated_at_ms: u64,
    pub device_id: String,
    #[serde(default)]
    pub deleted: bool,
}

impl<T> Entry<T> {
    /// Creates a new local entry stamped with the current wall-clock time.
    pub fn new(key: impl Into<String>, value: T, device_id: impl Into<String>) -> Self {
        Self::with_timestamp(key, value, device_id, now_ms())
    }

    /// Creates a new local entry with an explicit timestamp in milliseconds.
    pub fn with_timestamp(
        key: impl Into<String>,
        value: T,
        device_id: impl Into<String>,
        updated_at_ms: u64,
    ) -> Self {
        Self {
            key: key.into(),
            value,
            rev: 0,
            updated_at_ms,
            device_id: device_id.into(),
            deleted: false,
        }
    }

    /// Returns `true` if `self` wins Last-Write-Wins resolution against `other`.
    pub fn wins_over(&self, other: &Self) -> bool {
        (self.updated_at_ms, self.device_id.as_str())
            > (other.updated_at_ms, other.device_id.as_str())
    }
}

/// Result of `Collection::put(...).send()`.
#[derive(Debug, Clone, PartialEq)]
pub enum PutOutcome<T> {
    /// Entry was written (or merged and written) as the primary key.
    Saved(Entry<T>),
    /// Under `Policy::Lww`, a newer remote entry won so the local write was skipped.
    Skipped { remote: Entry<T> },
    /// Under `Policy::KeepBoth`, remote diverged so the local payload was safely
    /// preserved under `<key>.conflict.<device_id>.<ts_ms>` (with collision suffix if needed).
    Conflict {
        remote: Entry<T>,
        conflict_entry: Entry<T>,
    },
}

impl<T> PutOutcome<T> {
    pub fn is_saved(&self) -> bool {
        matches!(self, Self::Saved(_))
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }

    /// Returns the resulting primary entry (`Saved` or `remote` for `Skipped`/`Conflict`).
    pub fn entry(&self) -> &Entry<T> {
        match self {
            Self::Saved(e) => e,
            Self::Skipped { remote } => remote,
            Self::Conflict { remote, .. } => remote,
        }
    }
}

/// Summary returned by `Collection::sync(&mut local)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncReport {
    pub pushed: usize,
    pub pulled: usize,
    pub merged: usize,
    pub conflicts: usize,
    /// Number of unchanged keys skipped via remote version token (ETag / SHA) without downloading.
    #[serde(default)]
    pub skipped: usize,
}

#[derive(Serialize)]
struct EntryRef<'a, T: Serialize> {
    key: &'a str,
    value: &'a T,
    rev: u64,
    updated_at_ms: u64,
    device_id: &'a str,
    deleted: bool,
}

#[derive(Serialize)]
struct TombstoneRef<'a> {
    key: &'a str,
    value: Option<()>,
    rev: u64,
    updated_at_ms: u64,
    device_id: &'a str,
    deleted: bool,
}

#[derive(Deserialize)]
struct RecordMeta {
    key: String,
    #[serde(default)]
    rev: u64,
    updated_at_ms: u64,
    device_id: String,
}

impl RecordMeta {
    fn wins_over_ts(&self, ts: u64, device_id: &str) -> bool {
        (self.updated_at_ms, self.device_id.as_str()) > (ts, device_id)
    }
}

fn default_none<T>() -> Option<T> {
    None
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct DecodedRecord<T> {
    key: String,
    #[serde(default = "default_none")]
    value: Option<T>,
    #[serde(default)]
    rev: u64,
    updated_at_ms: u64,
    device_id: String,
    #[serde(default)]
    deleted: bool,
}

enum RemoteRecord<T> {
    Live(Entry<T>),
    Tombstone(RecordMeta),
}

impl<T> RemoteRecord<T> {
    fn key(&self) -> &str {
        match self {
            Self::Live(e) => &e.key,
            Self::Tombstone(m) => &m.key,
        }
    }

    fn rev(&self) -> u64 {
        match self {
            Self::Live(e) => e.rev,
            Self::Tombstone(m) => m.rev,
        }
    }

    fn updated_at_ms(&self) -> u64 {
        match self {
            Self::Live(e) => e.updated_at_ms,
            Self::Tombstone(m) => m.updated_at_ms,
        }
    }

    fn device_id(&self) -> &str {
        match self {
            Self::Live(e) => &e.device_id,
            Self::Tombstone(m) => &m.device_id,
        }
    }

    fn is_deleted(&self) -> bool {
        matches!(self, Self::Tombstone(_))
    }

    fn wins_over_ts(&self, ts: u64, device_id: &str) -> bool {
        (self.updated_at_ms(), self.device_id()) > (ts, device_id)
    }

    fn into_live(self) -> Option<Entry<T>> {
        match self {
            Self::Live(e) => Some(e),
            Self::Tombstone(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SyncCursorState {
    v: u8,
    versions: BTreeMap<String, KeySyncState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct KeySyncState {
    remote_ver: String,
    rev: u64,
    updated_at_ms: u64,
    device_id: String,
    deleted: bool,
}

impl KeySyncState {
    fn matches_local<T>(&self, loc: &Entry<T>) -> bool {
        self.rev == loc.rev
            && self.updated_at_ms == loc.updated_at_ms
            && self.device_id == loc.device_id
            && self.deleted == loc.deleted
    }
}

/// Typed, policy-driven collection scoped to `<scope_path>/<collection_name>/`.
///
/// Unifies KV, versioned documents, and custom-merged records behind 5 verbs:
/// `get`, `put`, `delete`, `list`, and `sync`.
pub struct Collection<T> {
    vault: Arc<VaultInner>,
    scope_segments: Vec<String>,
    name: String,
    policy: Policy<T>,
    concurrency: usize,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Collection<T> {
    fn clone(&self) -> Self {
        Self {
            vault: Arc::clone(&self.vault),
            scope_segments: self.scope_segments.clone(),
            name: self.name.clone(),
            policy: self.policy.clone(),
            concurrency: self.concurrency,
            _marker: PhantomData,
        }
    }
}

impl<T> Collection<T> {
    pub(crate) fn new(vault: Arc<VaultInner>, scope_segments: Vec<String>, name: String) -> Self {
        Self {
            vault,
            scope_segments,
            name,
            policy: Policy::Lww,
            concurrency: DEFAULT_CONCURRENCY,
            _marker: PhantomData,
        }
    }

    /// Sets the conflict-resolution policy for this collection handle.
    pub fn with_policy(mut self, policy: Policy<T>) -> Self {
        self.policy = policy;
        self
    }

    /// Alias for `with_policy` for fluent readability (`collection.on_conflict(Policy::KeepBoth)`).
    pub fn on_conflict(self, policy: Policy<T>) -> Self {
        self.with_policy(policy)
    }

    /// Sets the maximum parallel worker count used by `list()` and `sync()`.
    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Uses Last-Write-Wins policy (default).
    pub fn lww(self) -> Self {
        self.with_policy(Policy::Lww)
    }

    /// Uses optimistic concurrency with automatic `.conflict.<device_id>.<ts_ms>` copies.
    pub fn keep_both(self) -> Self {
        self.with_policy(Policy::KeepBoth)
    }

    /// Uses strict CAS: conflicts return `Err(Error::PreconditionFailed)`.
    pub fn fail_on_conflict(self) -> Self {
        self.with_policy(Policy::Fail)
    }

    /// Uses a custom value merge function `(local, remote) -> merged`.
    pub fn merge(self, f: impl Fn(&T, &T) -> T + Send + Sync + 'static) -> Self {
        self.with_policy(Policy::Custom(Arc::new(move |local, remote| {
            f(&local.value, &remote.value)
        })))
    }

    /// Uses a custom entry merge function `(local_entry, remote_entry) -> merged_value`.
    pub fn merge_entries(
        self,
        f: impl Fn(&Entry<T>, &Entry<T>) -> T + Send + Sync + 'static,
    ) -> Self {
        self.with_policy(Policy::Custom(Arc::new(f)))
    }

    /// Returns the current conflict policy.
    pub fn policy(&self) -> &Policy<T> {
        &self.policy
    }

    fn prefix(&self) -> Result<String> {
        let scope_path = validate_scope_segments(&self.scope_segments)?;
        let col = validate_segment(&self.name)?;
        Ok(format!("{scope_path}/{col}/"))
    }

    fn key_path(&self, key: &str) -> Result<String> {
        let clean = clean_key(key)?;
        let prefix = self.prefix()?;
        Ok(format!("{prefix}{clean}.json"))
    }

    fn read_meta_at(&self, path: &str) -> Result<Option<(StoredObject, RecordMeta)>> {
        let Some(obj) = self.vault.driver.get(path)? else {
            return Ok(None);
        };
        let plain = self.vault.cipher.open(path, &obj.data)?;
        let meta: RecordMeta = serde_json::from_slice(&plain)?;
        Ok(Some((obj, meta)))
    }

    /// Marks `key` deleted via an LWW tombstone so deletions propagate across devices.
    /// Uses conditional CAS retries so concurrent updates are never silently clobbered.
    pub fn delete(&self, key: &str) -> Result<()> {
        self.delete_at(key, now_ms())
    }

    /// Marks `key` deleted with an explicit timestamp in milliseconds.
    pub fn delete_at(&self, key: &str, updated_at_ms: u64) -> Result<()> {
        let clean = clean_key(key)?;
        let path = self.key_path(clean)?;
        for attempt in 0..MAX_CAS_ATTEMPTS {
            let existing = self.read_meta_at(&path)?;
            let (next_rev, cond_ver) = match &existing {
                Some((obj, meta)) => {
                    if meta.wins_over_ts(updated_at_ms, &self.vault.device_id) {
                        return Ok(());
                    }
                    (meta.rev + 1, Some(obj.version.clone()))
                }
                None => (1, None),
            };
            let rec = TombstoneRef {
                key: clean,
                value: None,
                rev: next_rev,
                updated_at_ms,
                device_id: &self.vault.device_id,
                deleted: true,
            };
            let raw = serde_json::to_vec(&rec)?;
            let sealed = self.vault.cipher.seal(&path, &raw)?;
            let cond = match cond_ver.as_deref() {
                Some(v) => PutCondition::IfMatch(v),
                None => PutCondition::IfAbsent,
            };
            match self.vault.driver.put(&path, &sealed, cond) {
                Ok(_) => return Ok(()),
                Err(Error::PreconditionFailed(_)) => {
                    cas_backoff(attempt);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::PreconditionFailed(format!(
            "exceeded CAS retry limit deleting key {clean}"
        )))
    }
}

impl<T: DeserializeOwned> Collection<T> {
    fn read_record_at(&self, path: &str) -> Result<Option<(StoredObject, RemoteRecord<T>)>> {
        let Some(obj) = self.vault.driver.get(path)? else {
            return Ok(None);
        };
        let plain = self.vault.cipher.open(path, &obj.data)?;
        let rec = parse_remote_record::<T>(&plain)?;
        Ok(Some((obj, rec)))
    }

    /// Reads and deserializes the entry for `key`. Returns `Ok(None)` if absent or deleted.
    pub fn get(&self, key: &str) -> Result<Option<Entry<T>>> {
        let clean = clean_key(key)?;
        let path = self.key_path(clean)?;
        let Some((_, rec)) = self.read_record_at(&path)? else {
            return Ok(None);
        };
        if rec.key() != clean {
            return Err(Error::Crypto(format!(
                "record key mismatch at {path}: expected {clean}, got {}",
                rec.key()
            )));
        }
        Ok(rec.into_live())
    }
}

impl<T: DeserializeOwned + Send> Collection<T> {
    /// Lists all live (non-deleted) entries in this collection, sorted by `key`.
    /// Fetches and decrypts objects in parallel up to `concurrency`.
    pub fn list(&self) -> Result<Vec<Entry<T>>> {
        let prefix = self.prefix()?;
        let paths: Vec<String> = self
            .vault
            .driver
            .list(&prefix)?
            .into_iter()
            .filter(|p| p.ends_with(".json"))
            .collect();

        let fetched = parallel_map(paths, self.concurrency, |path| self.read_record_at(&path))?;

        let mut out = Vec::with_capacity(fetched.len());
        for item in fetched.into_iter().flatten() {
            if let Some(entry) = item.1.into_live() {
                out.push(entry);
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
}

impl<T: Serialize + DeserializeOwned + Clone + Send + Sync> Collection<T> {
    /// Starts building a write request for `key`. Call `.send()` to execute.
    pub fn put<'a>(&'a self, key: impl Into<String>, value: &'a T) -> PutRequest<'a, T> {
        PutRequest {
            collection: self,
            key: key.into(),
            value,
            expected_rev: None,
            updated_at_ms: None,
            policy_override: None,
        }
    }

    /// Bidirectional sync between a caller-provided `LocalStore<T>` and this remote collection.
    ///
    /// Uses remote version tokens (`list_meta` ETag / SHA) stored in `LocalStore::cursor()`
    /// to skip unchanged keys with zero downloads, and parallelizes fetches & pushes up to
    /// `concurrency`. Local mutations are batched via `begin_batch()` / `commit_batch()`.
    pub fn sync(&self, local: &mut dyn LocalStore<T>) -> Result<SyncReport> {
        let prefix = self.prefix()?;
        let mut report = SyncReport::default();

        // 1. Load previous sync cursor (remote ETag/SHA -> last synced state).
        let prev_cursor = local
            .cursor()?
            .and_then(|c| serde_json::from_str::<SyncCursorState>(&c.0).ok())
            .filter(|s| s.v == 1)
            .unwrap_or_else(|| SyncCursorState {
                v: 1,
                versions: BTreeMap::new(),
            });

        // 2. Snapshot local entries.
        let mut local_map: BTreeMap<String, Entry<T>> = BTreeMap::new();
        for entry in local.list()? {
            local_map.insert(entry.key.clone(), entry);
        }

        // 3. Single round-trip metadata listing of remote collection.
        let metas = self.vault.driver.list_meta(&prefix)?;
        let mut remote_meta_by_key: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
        for m in metas {
            if let Some(key) = key_from_path(&prefix, &m.path) {
                remote_meta_by_key.insert(key.to_string(), (m.path, m.version));
            }
        }

        let mut next_cursor = SyncCursorState {
            v: 1,
            versions: BTreeMap::new(),
        };

        // 4. Partition remote keys into unchanged-skip vs needs-fetch.
        let mut to_fetch: Vec<(String, String)> = Vec::new();
        let mut skipped_keys: BTreeSet<String> = BTreeSet::new();

        for (key, (path, version)) in &remote_meta_by_key {
            let can_skip = match (version.as_deref(), prev_cursor.versions.get(key)) {
                (Some(rem_ver), Some(prev_state)) if prev_state.remote_ver == rem_ver => {
                    match local_map.get(key) {
                        Some(loc) => prev_state.matches_local(loc),
                        None => prev_state.deleted,
                    }
                }
                _ => false,
            };

            if can_skip {
                if let Some(prev_state) = prev_cursor.versions.get(key) {
                    next_cursor.versions.insert(key.clone(), prev_state.clone());
                }
                skipped_keys.insert(key.clone());
                report.skipped += 1;
            } else {
                to_fetch.push((key.clone(), path.clone()));
            }
        }

        // 5. Fetch & decrypt only changed/new remote objects in parallel.
        let fetched_results = parallel_map(to_fetch, self.concurrency, |(key, path)| {
            let rec = self.read_record_at(&path)?;
            Ok((key, path, rec))
        })?;

        let mut remote_map: BTreeMap<String, (String, StoredObject, RemoteRecord<T>)> =
            BTreeMap::new();
        for (key, path, rec_opt) in fetched_results {
            if let Some((obj, rec)) = rec_opt {
                remote_map.insert(key, (path, obj, rec));
            }
        }

        // 6. Build work items for all non-skipped keys.
        let mut work_keys: BTreeSet<String> = BTreeSet::new();
        for k in remote_map.keys() {
            work_keys.insert(k.clone());
        }
        for k in local_map.keys() {
            if !skipped_keys.contains(k) {
                work_keys.insert(k.clone());
            }
        }

        enum LocalOp<T> {
            Put(Entry<T>),
            Remove(String),
        }

        struct KeySyncOutcome<T> {
            key: String,
            local_op: Option<LocalOp<T>>,
            cursor_state: Option<KeySyncState>,
            pushed: usize,
            pulled: usize,
            merged: usize,
            conflicts: usize,
        }

        type RemoteTriple<U> = (String, StoredObject, RemoteRecord<U>);
        type SyncWorkItem<U> = (String, Option<Entry<U>>, Option<RemoteTriple<U>>);

        let work_items: Vec<SyncWorkItem<T>> = work_keys
            .into_iter()
            .map(|k| {
                let loc = local_map.remove(&k);
                let rem = remote_map.remove(&k);
                (k, loc, rem)
            })
            .collect();

        // 7. Execute resolution & remote pushes in parallel (bounded concurrency).
        let outcomes = parallel_map(work_items, self.concurrency, |(key, loc, rem)| {
            match (loc, rem) {
                // Only on remote -> pull to local (unless tombstoned).
                (None, Some((_, rem_obj, rem_rec))) => {
                    let cursor_state = KeySyncState {
                        remote_ver: rem_obj.version,
                        rev: rem_rec.rev(),
                        updated_at_ms: rem_rec.updated_at_ms(),
                        device_id: rem_rec.device_id().to_string(),
                        deleted: rem_rec.is_deleted(),
                    };
                    let (local_op, pulled) = match rem_rec.into_live() {
                        Some(entry) => (Some(LocalOp::Put(entry)), 1),
                        None => (None, 0),
                    };
                    Ok(KeySyncOutcome {
                        key,
                        local_op,
                        cursor_state: Some(cursor_state),
                        pushed: 0,
                        pulled,
                        merged: 0,
                        conflicts: 0,
                    })
                }

                // Only in local -> push to remote (with CAS retry if raced).
                (Some(loc), None) => {
                    if loc.deleted {
                        self.delete_at(&loc.key, loc.updated_at_ms)?;
                        let path = self.key_path(&loc.key)?;
                        let ver = self.vault.driver.head(&path)?.unwrap_or_default();
                        Ok(KeySyncOutcome {
                            key,
                            local_op: None,
                            cursor_state: Some(KeySyncState {
                                remote_ver: ver,
                                rev: loc.rev.max(1),
                                updated_at_ms: loc.updated_at_ms,
                                device_id: self.vault.device_id.clone(),
                                deleted: true,
                            }),
                            pushed: 1,
                            pulled: 0,
                            merged: 0,
                            conflicts: 0,
                        })
                    } else {
                        let path = self.key_path(&loc.key)?;
                        let write_res = self.write_entry_raw(
                            &path,
                            &loc.key,
                            &loc.value,
                            loc.rev.max(1),
                            loc.updated_at_ms,
                            &loc.device_id,
                            PutCondition::IfAbsent,
                        );
                        match write_res {
                            Ok((saved, ver)) => {
                                let cursor_state = KeySyncState {
                                    remote_ver: ver,
                                    rev: saved.rev,
                                    updated_at_ms: saved.updated_at_ms,
                                    device_id: saved.device_id.clone(),
                                    deleted: false,
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: Some(LocalOp::Put(saved)),
                                    cursor_state: Some(cursor_state),
                                    pushed: 1,
                                    pulled: 0,
                                    merged: 0,
                                    conflicts: 0,
                                })
                            }
                            Err(Error::PreconditionFailed(_)) => {
                                // Remote key appeared concurrently; resolve via standard policy put.
                                let outcome = self.execute_put(
                                    &loc.key,
                                    &loc.value,
                                    None,
                                    loc.updated_at_ms,
                                    &self.policy,
                                )?;
                                let ver = self.vault.driver.head(&path)?.unwrap_or_default();
                                let entry = outcome.entry().clone();
                                let cursor_state = KeySyncState {
                                    remote_ver: ver,
                                    rev: entry.rev,
                                    updated_at_ms: entry.updated_at_ms,
                                    device_id: entry.device_id.clone(),
                                    deleted: entry.deleted,
                                };
                                let (pushed, pulled, conflicts) = match &outcome {
                                    PutOutcome::Saved(_) => (1, 0, 0),
                                    PutOutcome::Skipped { .. } => (0, 1, 0),
                                    PutOutcome::Conflict { .. } => (0, 1, 1),
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: Some(LocalOp::Put(entry)),
                                    cursor_state: Some(cursor_state),
                                    pushed,
                                    pulled,
                                    merged: 0,
                                    conflicts,
                                })
                            }
                            Err(e) => Err(e),
                        }
                    }
                }

                // Present on both sides -> resolve according to Policy.
                (Some(loc), Some((rem_path, rem_obj, rem_rec))) => {
                    if loc.rev == rem_rec.rev()
                        && loc.updated_at_ms == rem_rec.updated_at_ms()
                        && loc.device_id == rem_rec.device_id()
                        && loc.deleted == rem_rec.is_deleted()
                    {
                        return Ok(KeySyncOutcome {
                            key,
                            local_op: None,
                            cursor_state: Some(KeySyncState {
                                remote_ver: rem_obj.version,
                                rev: rem_rec.rev(),
                                updated_at_ms: rem_rec.updated_at_ms(),
                                device_id: rem_rec.device_id().to_string(),
                                deleted: rem_rec.is_deleted(),
                            }),
                            pushed: 0,
                            pulled: 0,
                            merged: 0,
                            conflicts: 0,
                        });
                    }

                    match &self.policy {
                        Policy::Lww => {
                            if rem_rec.wins_over_ts(loc.updated_at_ms, &loc.device_id) {
                                let cursor_state = KeySyncState {
                                    remote_ver: rem_obj.version,
                                    rev: rem_rec.rev(),
                                    updated_at_ms: rem_rec.updated_at_ms(),
                                    device_id: rem_rec.device_id().to_string(),
                                    deleted: rem_rec.is_deleted(),
                                };
                                let local_op = match rem_rec.into_live() {
                                    Some(entry) => Some(LocalOp::Put(entry)),
                                    None => Some(LocalOp::Remove(key.clone())),
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op,
                                    cursor_state: Some(cursor_state),
                                    pushed: 0,
                                    pulled: 1,
                                    merged: 1,
                                    conflicts: 0,
                                })
                            } else if (loc.updated_at_ms, loc.device_id.as_str())
                                > (rem_rec.updated_at_ms(), rem_rec.device_id())
                            {
                                if loc.deleted {
                                    self.delete_at(&loc.key, loc.updated_at_ms)?;
                                    let ver =
                                        self.vault.driver.head(&rem_path)?.unwrap_or_default();
                                    Ok(KeySyncOutcome {
                                        key,
                                        local_op: None,
                                        cursor_state: Some(KeySyncState {
                                            remote_ver: ver,
                                            rev: rem_rec.rev() + 1,
                                            updated_at_ms: loc.updated_at_ms,
                                            device_id: self.vault.device_id.clone(),
                                            deleted: true,
                                        }),
                                        pushed: 1,
                                        pulled: 0,
                                        merged: 0,
                                        conflicts: 0,
                                    })
                                } else {
                                    let (saved, ver) = match self.write_entry_raw(
                                        &rem_path,
                                        &loc.key,
                                        &loc.value,
                                        rem_rec.rev() + 1,
                                        loc.updated_at_ms,
                                        &loc.device_id,
                                        PutCondition::IfMatch(&rem_obj.version),
                                    ) {
                                        Ok(pair) => pair,
                                        Err(Error::PreconditionFailed(_)) => {
                                            let out = self.execute_put(
                                                &loc.key,
                                                &loc.value,
                                                None,
                                                loc.updated_at_ms,
                                                &Policy::Lww,
                                            )?;
                                            let v = self
                                                .vault
                                                .driver
                                                .head(&rem_path)?
                                                .unwrap_or_default();
                                            (out.entry().clone(), v)
                                        }
                                        Err(e) => return Err(e),
                                    };
                                    let cursor_state = KeySyncState {
                                        remote_ver: ver,
                                        rev: saved.rev,
                                        updated_at_ms: saved.updated_at_ms,
                                        device_id: saved.device_id.clone(),
                                        deleted: false,
                                    };
                                    Ok(KeySyncOutcome {
                                        key,
                                        local_op: Some(LocalOp::Put(saved)),
                                        cursor_state: Some(cursor_state),
                                        pushed: 1,
                                        pulled: 0,
                                        merged: 0,
                                        conflicts: 0,
                                    })
                                }
                            } else {
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: None,
                                    cursor_state: Some(KeySyncState {
                                        remote_ver: rem_obj.version,
                                        rev: rem_rec.rev(),
                                        updated_at_ms: rem_rec.updated_at_ms(),
                                        device_id: rem_rec.device_id().to_string(),
                                        deleted: rem_rec.is_deleted(),
                                    }),
                                    pushed: 0,
                                    pulled: 0,
                                    merged: 0,
                                    conflicts: 0,
                                })
                            }
                        }

                        Policy::KeepBoth => {
                            if rem_rec.is_deleted() {
                                if !loc.deleted && loc.updated_at_ms > rem_rec.updated_at_ms() {
                                    // Preserve unsaved local edits as a conflict copy instead of
                                    // silently destroying them when remote deleted the key.
                                    self.write_conflict_copy(&key, &loc.value)?;
                                    return Ok(KeySyncOutcome {
                                        key: key.clone(),
                                        local_op: Some(LocalOp::Remove(key)),
                                        cursor_state: Some(KeySyncState {
                                            remote_ver: rem_obj.version,
                                            rev: rem_rec.rev(),
                                            updated_at_ms: rem_rec.updated_at_ms(),
                                            device_id: rem_rec.device_id().to_string(),
                                            deleted: true,
                                        }),
                                        pushed: 0,
                                        pulled: 1,
                                        merged: 0,
                                        conflicts: 1,
                                    });
                                }
                                return Ok(KeySyncOutcome {
                                    key: key.clone(),
                                    local_op: Some(LocalOp::Remove(key)),
                                    cursor_state: Some(KeySyncState {
                                        remote_ver: rem_obj.version,
                                        rev: rem_rec.rev(),
                                        updated_at_ms: rem_rec.updated_at_ms(),
                                        device_id: rem_rec.device_id().to_string(),
                                        deleted: true,
                                    }),
                                    pushed: 0,
                                    pulled: 1,
                                    merged: 0,
                                    conflicts: 0,
                                });
                            }

                            let rem_entry = rem_rec.into_live().expect("non-deleted remote");
                            if rem_entry.rev > loc.rev
                                && loc.updated_at_ms <= rem_entry.updated_at_ms
                            {
                                let cursor_state = KeySyncState {
                                    remote_ver: rem_obj.version,
                                    rev: rem_entry.rev,
                                    updated_at_ms: rem_entry.updated_at_ms,
                                    device_id: rem_entry.device_id.clone(),
                                    deleted: false,
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: Some(LocalOp::Put(rem_entry)),
                                    cursor_state: Some(cursor_state),
                                    pushed: 0,
                                    pulled: 1,
                                    merged: 0,
                                    conflicts: 0,
                                })
                            } else if loc.rev >= rem_entry.rev
                                && loc.device_id == rem_entry.device_id
                                && loc.updated_at_ms > rem_entry.updated_at_ms
                            {
                                let (saved, ver) = self.write_entry_raw(
                                    &rem_path,
                                    &loc.key,
                                    &loc.value,
                                    rem_entry.rev + 1,
                                    loc.updated_at_ms,
                                    &loc.device_id,
                                    PutCondition::IfMatch(&rem_obj.version),
                                )?;
                                let cursor_state = KeySyncState {
                                    remote_ver: ver,
                                    rev: saved.rev,
                                    updated_at_ms: saved.updated_at_ms,
                                    device_id: saved.device_id.clone(),
                                    deleted: false,
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: Some(LocalOp::Put(saved)),
                                    cursor_state: Some(cursor_state),
                                    pushed: 1,
                                    pulled: 0,
                                    merged: 0,
                                    conflicts: 0,
                                })
                            } else {
                                self.write_conflict_copy(&key, &loc.value)?;
                                let cursor_state = KeySyncState {
                                    remote_ver: rem_obj.version,
                                    rev: rem_entry.rev,
                                    updated_at_ms: rem_entry.updated_at_ms,
                                    device_id: rem_entry.device_id.clone(),
                                    deleted: false,
                                };
                                Ok(KeySyncOutcome {
                                    key,
                                    local_op: Some(LocalOp::Put(rem_entry)),
                                    cursor_state: Some(cursor_state),
                                    pushed: 0,
                                    pulled: 1,
                                    merged: 0,
                                    conflicts: 1,
                                })
                            }
                        }

                        Policy::Fail => Err(Error::PreconditionFailed(format!(
                            "sync conflict on key {key}"
                        ))),

                        Policy::Custom(merge_fn) => {
                            if rem_rec.is_deleted() || loc.deleted {
                                if rem_rec.wins_over_ts(loc.updated_at_ms, &loc.device_id) {
                                    let cursor_state = KeySyncState {
                                        remote_ver: rem_obj.version,
                                        rev: rem_rec.rev(),
                                        updated_at_ms: rem_rec.updated_at_ms(),
                                        device_id: rem_rec.device_id().to_string(),
                                        deleted: rem_rec.is_deleted(),
                                    };
                                    let local_op = match rem_rec.into_live() {
                                        Some(entry) => Some(LocalOp::Put(entry)),
                                        None => Some(LocalOp::Remove(key.clone())),
                                    };
                                    return Ok(KeySyncOutcome {
                                        key,
                                        local_op,
                                        cursor_state: Some(cursor_state),
                                        pushed: 0,
                                        pulled: 1,
                                        merged: 0,
                                        conflicts: 0,
                                    });
                                } else {
                                    if loc.deleted {
                                        self.delete_at(&loc.key, loc.updated_at_ms)?;
                                        let ver =
                                            self.vault.driver.head(&rem_path)?.unwrap_or_default();
                                        return Ok(KeySyncOutcome {
                                            key,
                                            local_op: None,
                                            cursor_state: Some(KeySyncState {
                                                remote_ver: ver,
                                                rev: rem_rec.rev() + 1,
                                                updated_at_ms: loc.updated_at_ms,
                                                device_id: self.vault.device_id.clone(),
                                                deleted: true,
                                            }),
                                            pushed: 1,
                                            pulled: 0,
                                            merged: 0,
                                            conflicts: 0,
                                        });
                                    } else {
                                        let (saved, ver) = self.write_entry_raw(
                                            &rem_path,
                                            &loc.key,
                                            &loc.value,
                                            rem_rec.rev() + 1,
                                            loc.updated_at_ms,
                                            &loc.device_id,
                                            PutCondition::IfMatch(&rem_obj.version),
                                        )?;
                                        let cursor_state = KeySyncState {
                                            remote_ver: ver,
                                            rev: saved.rev,
                                            updated_at_ms: saved.updated_at_ms,
                                            device_id: saved.device_id.clone(),
                                            deleted: false,
                                        };
                                        return Ok(KeySyncOutcome {
                                            key,
                                            local_op: Some(LocalOp::Put(saved)),
                                            cursor_state: Some(cursor_state),
                                            pushed: 1,
                                            pulled: 0,
                                            merged: 0,
                                            conflicts: 0,
                                        });
                                    }
                                }
                            }

                            let rem_entry = rem_rec.into_live().expect("non-deleted remote");
                            let merged_val = merge_fn(&loc, &rem_entry);
                            let ts = loc.updated_at_ms.max(rem_entry.updated_at_ms).max(now_ms());
                            let next_rev = rem_entry.rev.max(loc.rev) + 1;
                            let (saved, ver) = self.write_entry_raw(
                                &rem_path,
                                &key,
                                &merged_val,
                                next_rev,
                                ts,
                                &self.vault.device_id,
                                PutCondition::IfMatch(&rem_obj.version),
                            )?;
                            let cursor_state = KeySyncState {
                                remote_ver: ver,
                                rev: saved.rev,
                                updated_at_ms: saved.updated_at_ms,
                                device_id: saved.device_id.clone(),
                                deleted: false,
                            };
                            Ok(KeySyncOutcome {
                                key,
                                local_op: Some(LocalOp::Put(saved)),
                                cursor_state: Some(cursor_state),
                                pushed: 1,
                                pulled: 0,
                                merged: 1,
                                conflicts: 0,
                            })
                        }
                    }
                }

                (None, None) => Ok(KeySyncOutcome {
                    key,
                    local_op: None,
                    cursor_state: None,
                    pushed: 0,
                    pulled: 0,
                    merged: 0,
                    conflicts: 0,
                }),
            }
        })?;

        // 8. Commit all local mutations and cursor in a single atomic batch.
        local.begin_batch()?;
        for outcome in outcomes {
            report.pushed += outcome.pushed;
            report.pulled += outcome.pulled;
            report.merged += outcome.merged;
            report.conflicts += outcome.conflicts;
            if let Some(op) = outcome.local_op {
                match op {
                    LocalOp::Put(e) => local.put(e)?,
                    LocalOp::Remove(k) => local.remove(&k)?,
                }
            }
            if let Some(cs) = outcome.cursor_state {
                next_cursor.versions.insert(outcome.key, cs);
            }
        }
        let cursor_json = serde_json::to_string(&next_cursor)?;
        local.set_cursor(Cursor(cursor_json))?;
        local.commit_batch()?;

        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_entry_raw(
        &self,
        path: &str,
        key: &str,
        value: &T,
        rev: u64,
        updated_at_ms: u64,
        device_id: &str,
        cond: PutCondition<'_>,
    ) -> Result<(Entry<T>, String)> {
        let rec = EntryRef {
            key,
            value,
            rev,
            updated_at_ms,
            device_id,
            deleted: false,
        };
        let raw = serde_json::to_vec(&rec)?;
        let sealed = self.vault.cipher.seal(path, &raw)?;
        let version = self.vault.driver.put(path, &sealed, cond)?;
        Ok((
            Entry {
                key: key.to_string(),
                value: value.clone(),
                rev,
                updated_at_ms,
                device_id: device_id.to_string(),
                deleted: false,
            },
            version,
        ))
    }

    /// Writes a guaranteed-unique conflict copy using `PutCondition::IfAbsent` so
    /// multiple conflicts within the same millisecond can never overwrite each other.
    fn write_conflict_copy(&self, base_key: &str, value: &T) -> Result<Entry<T>> {
        let ts = now_ms();
        for suffix in 0..MAX_CONFLICT_SUFFIX_ATTEMPTS {
            let conflict_key = if suffix == 0 {
                format!("{base_key}.conflict.{}.{ts}", self.vault.device_id)
            } else {
                format!("{base_key}.conflict.{}.{ts}.{suffix}", self.vault.device_id)
            };
            let conflict_path = self.key_path(&conflict_key)?;
            match self.write_entry_raw(
                &conflict_path,
                &conflict_key,
                value,
                1,
                ts,
                &self.vault.device_id,
                PutCondition::IfAbsent,
            ) {
                Ok((entry, _)) => return Ok(entry),
                Err(Error::PreconditionFailed(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(Error::PreconditionFailed(format!(
            "failed to allocate unique conflict copy key for {base_key}"
        )))
    }

    fn execute_put(
        &self,
        key: &str,
        value: &T,
        expected_rev: Option<u64>,
        updated_at_ms: u64,
        policy: &Policy<T>,
    ) -> Result<PutOutcome<T>> {
        let clean = clean_key(key)?;
        let path = self.key_path(clean)?;

        for attempt in 0..MAX_CAS_ATTEMPTS {
            let existing = self.read_record_at(&path)?;

            // 1. Explicit `if_rev` CAS precondition.
            if let Some(base_rev) = expected_rev {
                match existing {
                    None => {
                        if base_rev != 0 {
                            return Err(Error::PreconditionFailed(format!(
                                "expected rev {base_rev} on absent key {clean}"
                            )));
                        }
                        match self.write_entry_raw(
                            &path,
                            clean,
                            value,
                            1,
                            updated_at_ms,
                            &self.vault.device_id,
                            PutCondition::IfAbsent,
                        ) {
                            Ok((entry, _)) => return Ok(PutOutcome::Saved(entry)),
                            Err(Error::PreconditionFailed(msg)) => {
                                if matches!(policy, Policy::Fail) {
                                    return Err(Error::PreconditionFailed(msg));
                                }
                                cas_backoff(attempt);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Some((obj, rec)) => {
                        let effective_rev = if rec.is_deleted() { 0 } else { rec.rev() };
                        if effective_rev != base_rev {
                            return self.resolve_diverged(
                                &path,
                                &obj,
                                rec,
                                clean,
                                value,
                                updated_at_ms,
                                policy,
                                true,
                            );
                        }
                        let next_rev = rec.rev() + 1;
                        match self.write_entry_raw(
                            &path,
                            clean,
                            value,
                            next_rev,
                            updated_at_ms,
                            &self.vault.device_id,
                            PutCondition::IfMatch(&obj.version),
                        ) {
                            Ok((entry, _)) => return Ok(PutOutcome::Saved(entry)),
                            Err(Error::PreconditionFailed(msg)) => {
                                if matches!(policy, Policy::Fail) {
                                    return Err(Error::PreconditionFailed(msg));
                                }
                                cas_backoff(attempt);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
            }

            // 2. Unchecked write (no explicit `if_rev`) — always uses conditional CAS
            //    so concurrent writers never silently overwrite each other.
            match existing {
                None => {
                    match self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        1,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfAbsent,
                    ) {
                        Ok((entry, _)) => return Ok(PutOutcome::Saved(entry)),
                        Err(Error::PreconditionFailed(msg)) => {
                            if matches!(policy, Policy::Fail) {
                                return Err(Error::PreconditionFailed(msg));
                            }
                            cas_backoff(attempt);
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Some((obj, rec)) => match policy {
                    Policy::Lww => {
                        if rec.wins_over_ts(updated_at_ms, &self.vault.device_id) {
                            if let Some(remote) = rec.into_live() {
                                return Ok(PutOutcome::Skipped { remote });
                            }
                            // Remote tombstone won over older local write.
                            return Err(Error::PreconditionFailed(format!(
                                "remote tombstone is newer than write for {clean}"
                            )));
                        }
                        let next_rev = rec.rev() + 1;
                        match self.write_entry_raw(
                            &path,
                            clean,
                            value,
                            next_rev,
                            updated_at_ms,
                            &self.vault.device_id,
                            PutCondition::IfMatch(&obj.version),
                        ) {
                            Ok((entry, _)) => return Ok(PutOutcome::Saved(entry)),
                            Err(Error::PreconditionFailed(_)) => {
                                cas_backoff(attempt);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Policy::KeepBoth => {
                        let next_rev = rec.rev() + 1;
                        match self.write_entry_raw(
                            &path,
                            clean,
                            value,
                            next_rev,
                            updated_at_ms,
                            &self.vault.device_id,
                            PutCondition::IfMatch(&obj.version),
                        ) {
                            Ok((entry, _)) => return Ok(PutOutcome::Saved(entry)),
                            Err(Error::PreconditionFailed(_)) => {
                                return self.handle_keep_both_race(&path, clean, value);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Policy::Fail => {
                        let next_rev = rec.rev() + 1;
                        let (saved, _) = self.write_entry_raw(
                            &path,
                            clean,
                            value,
                            next_rev,
                            updated_at_ms,
                            &self.vault.device_id,
                            PutCondition::IfMatch(&obj.version),
                        )?;
                        return Ok(PutOutcome::Saved(saved));
                    }
                    Policy::Custom(_) => {
                        match self.resolve_diverged(
                            &path,
                            &obj,
                            rec,
                            clean,
                            value,
                            updated_at_ms,
                            policy,
                            false,
                        ) {
                            Ok(outcome) => return Ok(outcome),
                            Err(Error::PreconditionFailed(_)) => {
                                cas_backoff(attempt);
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                },
            }
        }

        Err(Error::PreconditionFailed(format!(
            "exceeded CAS retry limit writing key {clean}"
        )))
    }

    fn handle_keep_both_race(
        &self,
        path: &str,
        clean_key: &str,
        value: &T,
    ) -> Result<PutOutcome<T>> {
        let Some((_, rec)) = self.read_record_at(path)? else {
            return Err(Error::PreconditionFailed(clean_key.to_string()));
        };
        let conflict_entry = self.write_conflict_copy(clean_key, value)?;
        match rec.into_live() {
            Some(remote) => Ok(PutOutcome::Conflict {
                remote,
                conflict_entry,
            }),
            None => Ok(PutOutcome::Saved(conflict_entry)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_diverged(
        &self,
        path: &str,
        obj: &StoredObject,
        rec: RemoteRecord<T>,
        clean_key: &str,
        value: &T,
        updated_at_ms: u64,
        policy: &Policy<T>,
        from_explicit_if_rev: bool,
    ) -> Result<PutOutcome<T>> {
        match policy {
            Policy::Fail => Err(Error::PreconditionFailed(format!(
                "rev mismatch on key {clean_key} (remote rev {})",
                rec.rev()
            ))),
            Policy::KeepBoth => {
                let conflict_entry = self.write_conflict_copy(clean_key, value)?;
                match rec.into_live() {
                    Some(remote) => Ok(PutOutcome::Conflict {
                        remote,
                        conflict_entry,
                    }),
                    None => Ok(PutOutcome::Saved(conflict_entry)),
                }
            }
            Policy::Lww => {
                if from_explicit_if_rev {
                    return Err(Error::PreconditionFailed(format!(
                        "rev mismatch on key {clean_key} (remote rev {})",
                        rec.rev()
                    )));
                }
                if rec.wins_over_ts(updated_at_ms, &self.vault.device_id) {
                    if let Some(remote) = rec.into_live() {
                        return Ok(PutOutcome::Skipped { remote });
                    }
                    return Err(Error::PreconditionFailed(format!(
                        "remote tombstone is newer than write for {clean_key}"
                    )));
                }
                let next_rev = rec.rev() + 1;
                let (saved, _) = self.write_entry_raw(
                    path,
                    clean_key,
                    value,
                    next_rev,
                    updated_at_ms,
                    &self.vault.device_id,
                    PutCondition::IfMatch(&obj.version),
                )?;
                Ok(PutOutcome::Saved(saved))
            }
            Policy::Custom(merge_fn) => {
                let next_rev = rec.rev() + 1;
                let merged_val = match rec.into_live() {
                    Some(remote_entry) => {
                        let local_entry = Entry {
                            key: clean_key.to_string(),
                            value: value.clone(),
                            rev: remote_entry.rev,
                            updated_at_ms,
                            device_id: self.vault.device_id.clone(),
                            deleted: false,
                        };
                        merge_fn(&local_entry, &remote_entry)
                    }
                    None => value.clone(),
                };
                let (saved, _) = self.write_entry_raw(
                    path,
                    clean_key,
                    &merged_val,
                    next_rev,
                    updated_at_ms,
                    &self.vault.device_id,
                    PutCondition::IfMatch(&obj.version),
                )?;
                Ok(PutOutcome::Saved(saved))
            }
        }
    }
}

/// Fluent write builder returned by `Collection::put(key, &value)`.
pub struct PutRequest<'a, T> {
    collection: &'a Collection<T>,
    key: String,
    value: &'a T,
    expected_rev: Option<u64>,
    updated_at_ms: Option<u64>,
    policy_override: Option<Policy<T>>,
}

impl<'a, T: Serialize + DeserializeOwned + Clone + Send + Sync> PutRequest<'a, T> {
    /// Requires the remote entry to currently be at `rev` (`0` means absent/deleted).
    pub fn if_rev(mut self, rev: u64) -> Self {
        self.expected_rev = Some(rev);
        self
    }

    /// Overrides the write timestamp (milliseconds since UNIX epoch).
    pub fn timestamp(mut self, updated_at_ms: u64) -> Self {
        self.updated_at_ms = Some(updated_at_ms);
        self
    }

    /// Overrides the collection's default conflict policy for this single write.
    pub fn with_policy(mut self, policy: Policy<T>) -> Self {
        self.policy_override = Some(policy);
        self
    }

    /// Executes the write against the vault backend.
    pub fn send(self) -> Result<PutOutcome<T>> {
        let ts = self.updated_at_ms.unwrap_or_else(now_ms);
        let policy = self
            .policy_override
            .as_ref()
            .unwrap_or(&self.collection.policy);
        self.collection
            .execute_put(&self.key, self.value, self.expected_rev, ts, policy)
    }
}

fn parse_remote_record<T: DeserializeOwned>(plain: &[u8]) -> Result<RemoteRecord<T>> {
    let decoded: DecodedRecord<T> = serde_json::from_slice(plain)?;
    if decoded.deleted {
        return Ok(RemoteRecord::Tombstone(RecordMeta {
            key: decoded.key,
            rev: decoded.rev,
            updated_at_ms: decoded.updated_at_ms,
            device_id: decoded.device_id,
        }));
    }
    if let Some(value) = decoded.value {
        return Ok(RemoteRecord::Live(Entry {
            key: decoded.key,
            value,
            rev: decoded.rev,
            updated_at_ms: decoded.updated_at_ms,
            device_id: decoded.device_id,
            deleted: false,
        }));
    }
    // Only reached when `T` itself can deserialize JSON `null` (e.g. `serde_json::Value`).
    let entry: Entry<T> = serde_json::from_slice(plain)?;
    Ok(RemoteRecord::Live(entry))
}

fn key_from_path<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    let key = rest.strip_suffix(".json")?;
    if key.is_empty() {
        None
    } else {
        Some(key)
    }
}

/// Bounded parallel map using `std::thread::scope` (zero external async runtime).
/// Runs inline for 0..=1 items or concurrency == 1; preserves deterministic order.
fn parallel_map<I, O, F>(items: Vec<I>, concurrency: usize, f: F) -> Result<Vec<O>>
where
    I: Send,
    O: Send,
    F: Fn(I) -> Result<O> + Sync,
{
    let len = items.len();
    if len == 0 {
        return Ok(Vec::new());
    }
    if len == 1 || concurrency <= 1 {
        let mut out = Vec::with_capacity(len);
        for item in items {
            out.push(f(item)?);
        }
        return Ok(out);
    }

    let workers = len.min(concurrency);
    let slots: Vec<Mutex<Option<I>>> = items.into_iter().map(|i| Mutex::new(Some(i))).collect();
    let results: Vec<Mutex<Option<O>>> = (0..len).map(|_| Mutex::new(None)).collect();
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<Error>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if failed.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= len {
                    break;
                }
                let item = slots[idx]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .expect("slot taken once");
                match f(item) {
                    Ok(val) => {
                        *results[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(val);
                    }
                    Err(e) => {
                        failed.store(true, Ordering::Relaxed);
                        let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }

    let mut out = Vec::with_capacity(len);
    for slot in results {
        out.push(
            slot.into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .expect("every item completed"),
        );
    }
    Ok(out)
}

pub(crate) fn clean_key(key: &str) -> Result<&str> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\0')
        || trimmed.contains(".tmp.")
        || trimmed.bytes().any(|b| b < 0x20)
        || trimmed
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(Error::InvalidArgument(format!("invalid key: {key}")));
    }
    Ok(trimmed)
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
