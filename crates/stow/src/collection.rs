use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use crate::blobs::sha256_hex;
use crate::driver::{PutCondition, StoredObject};
use crate::error::{Error, Result};
use crate::local_store::{Cursor, LocalStore};
use crate::policy::Policy;
use crate::scope::{validate_scope_segments, validate_segment};
use crate::vault::VaultInner;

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
    /// preserved under `<key>.conflict.<device_id>.<ts_ms>`.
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawRecord {
    key: String,
    value: Value,
    #[serde(default)]
    rev: u64,
    updated_at_ms: u64,
    device_id: String,
    #[serde(default)]
    deleted: bool,
}

impl RawRecord {
    fn wins_over_ts(&self, ts: u64, device_id: &str) -> bool {
        (self.updated_at_ms, self.device_id.as_str()) > (ts, device_id)
    }

    fn wins_over(&self, other: &Self) -> bool {
        (self.updated_at_ms, self.device_id.as_str())
            > (other.updated_at_ms, other.device_id.as_str())
    }
}

/// Legacy v0.1.0 `Document` wire shape (`apps/<app>/docs/<id>.json`).
#[derive(Debug, Deserialize)]
struct LegacyDocument {
    id: String,
    rev: u64,
    updated_at_ms: u64,
    device_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    content_type: String,
    content_b64: String,
}

struct ParsedRecord {
    raw: RawRecord,
    legacy_bytes: Option<Vec<u8>>,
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
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Collection<T> {
    fn clone(&self) -> Self {
        Self {
            vault: Arc::clone(&self.vault),
            scope_segments: self.scope_segments.clone(),
            name: self.name.clone(),
            policy: self.policy.clone(),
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

    fn legacy_hashed_path(&self, key: &str) -> Result<String> {
        let prefix = self.prefix()?;
        Ok(format!("{prefix}{}.json", sha256_hex(key.as_bytes())))
    }

    fn read_parsed_at(&self, path: &str) -> Result<Option<(StoredObject, ParsedRecord)>> {
        let Some(obj) = self.vault.driver.get(path)? else {
            return Ok(None);
        };
        let plain = self.vault.cipher.open(path, &obj.data)?;
        let parsed = parse_record(&plain)?;
        Ok(Some((obj, parsed)))
    }

    fn find_existing(&self, key: &str) -> Result<Option<(String, StoredObject, ParsedRecord)>> {
        let primary = self.key_path(key)?;
        if let Some((obj, parsed)) = self.read_parsed_at(&primary)? {
            return Ok(Some((primary, obj, parsed)));
        }
        // Fallback to legacy v0.1.0 hashed KV path (`apps/<app>/kv/<sha256(key)>.json`).
        let legacy = self.legacy_hashed_path(key)?;
        if legacy != primary {
            if let Some((obj, parsed)) = self.read_parsed_at(&legacy)? {
                if parsed.raw.key == key {
                    return Ok(Some((legacy, obj, parsed)));
                }
            }
        }
        Ok(None)
    }

    /// Marks `key` deleted via an LWW tombstone so deletions propagate across devices.
    pub fn delete(&self, key: &str) -> Result<()> {
        self.delete_at(key, now_ms())
    }

    /// Marks `key` deleted with an explicit timestamp in milliseconds.
    pub fn delete_at(&self, key: &str, updated_at_ms: u64) -> Result<()> {
        let clean = clean_key(key)?;
        let existing = self.find_existing(clean)?;
        let (path, next_rev, cond_ver) = match &existing {
            Some((p, obj, parsed)) => (p.clone(), parsed.raw.rev + 1, Some(obj.version.as_str())),
            None => (self.key_path(clean)?, 1, None),
        };
        let rec = RawRecord {
            key: clean.to_string(),
            value: Value::Null,
            rev: next_rev,
            updated_at_ms,
            device_id: self.vault.device_id.clone(),
            deleted: true,
        };
        let raw = serde_json::to_vec(&rec)?;
        let sealed = self.vault.cipher.seal(&path, &raw)?;
        let cond = match cond_ver {
            Some(v) => PutCondition::IfMatch(v),
            None => PutCondition::Always,
        };
        self.vault.driver.put(&path, &sealed, cond)?;
        Ok(())
    }
}

impl<T: DeserializeOwned> Collection<T> {
    /// Reads and deserializes the entry for `key`. Returns `Ok(None)` if absent or deleted.
    pub fn get(&self, key: &str) -> Result<Option<Entry<T>>> {
        let Some((_, _, parsed)) = self.find_existing(key)? else {
            return Ok(None);
        };
        if parsed.raw.deleted {
            return Ok(None);
        }
        Ok(Some(decode_entry(parsed)?))
    }

    /// Lists all live (non-deleted) entries in this collection, sorted by `key`.
    pub fn list(&self) -> Result<Vec<Entry<T>>> {
        let prefix = self.prefix()?;
        let mut by_key: BTreeMap<String, ParsedRecord> = BTreeMap::new();
        for path in self.vault.driver.list(&prefix)? {
            if !path.ends_with(".json") {
                continue;
            }
            if let Some((_, parsed)) = self.read_parsed_at(&path)? {
                let k = parsed.raw.key.clone();
                let replace = match by_key.get(&k) {
                    None => true,
                    Some(prev) => {
                        (
                            parsed.raw.rev,
                            parsed.raw.updated_at_ms,
                            parsed.raw.device_id.as_str(),
                        ) > (
                            prev.raw.rev,
                            prev.raw.updated_at_ms,
                            prev.raw.device_id.as_str(),
                        )
                    }
                };
                if replace {
                    by_key.insert(k, parsed);
                }
            }
        }
        let mut out = Vec::new();
        for parsed in by_key.into_values() {
            if !parsed.raw.deleted {
                out.push(decode_entry(parsed)?);
            }
        }
        Ok(out)
    }
}

impl<T: Serialize + DeserializeOwned + Clone> Collection<T> {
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
    pub fn sync(&self, local: &mut dyn LocalStore<T>) -> Result<SyncReport> {
        let prefix = self.prefix()?;
        let mut report = SyncReport::default();

        // 1. Snapshot all remote records (including tombstones so deletes propagate).
        let mut remote_map: BTreeMap<String, (String, StoredObject, ParsedRecord)> =
            BTreeMap::new();
        for path in self.vault.driver.list(&prefix)? {
            if !path.ends_with(".json") {
                continue;
            }
            if let Some((obj, parsed)) = self.read_parsed_at(&path)? {
                let k = parsed.raw.key.clone();
                let replace = match remote_map.get(&k) {
                    None => true,
                    Some((_, _, prev)) => {
                        (
                            parsed.raw.rev,
                            parsed.raw.updated_at_ms,
                            parsed.raw.device_id.as_str(),
                        ) > (
                            prev.raw.rev,
                            prev.raw.updated_at_ms,
                            prev.raw.device_id.as_str(),
                        )
                    }
                };
                if replace {
                    remote_map.insert(k, (path, obj, parsed));
                }
            }
        }

        // 2. Snapshot local entries.
        let mut local_map: BTreeMap<String, Entry<T>> = BTreeMap::new();
        for entry in local.list()? {
            local_map.insert(entry.key.clone(), entry);
        }

        let mut all_keys: BTreeSet<String> = BTreeSet::new();
        all_keys.extend(remote_map.keys().cloned());
        all_keys.extend(local_map.keys().cloned());

        for key in all_keys {
            match (local_map.get(&key), remote_map.get(&key)) {
                // Only on remote -> pull to local (unless tombstoned).
                (None, Some((_, _, rem_parsed))) => {
                    if !rem_parsed.raw.deleted {
                        let rem_entry = decode_entry(ParsedRecord {
                            raw: rem_parsed.raw.clone(),
                            legacy_bytes: rem_parsed.legacy_bytes.clone(),
                        })?;
                        local.put(rem_entry)?;
                        report.pulled += 1;
                    }
                }

                // Only in local -> push to remote.
                (Some(loc), None) => {
                    if loc.deleted {
                        self.delete_at(&loc.key, loc.updated_at_ms)?;
                        report.pushed += 1;
                    } else {
                        let saved = self.write_entry_raw(
                            &self.key_path(&loc.key)?,
                            &loc.key,
                            &loc.value,
                            loc.rev.max(1),
                            loc.updated_at_ms,
                            &loc.device_id,
                            PutCondition::IfAbsent,
                        )?;
                        local.put(saved)?;
                        report.pushed += 1;
                    }
                }

                // Present on both sides -> resolve according to Policy.
                (Some(loc), Some((rem_path, rem_obj, rem_parsed))) => {
                    let rem_raw = &rem_parsed.raw;
                    if loc.rev == rem_raw.rev
                        && loc.updated_at_ms == rem_raw.updated_at_ms
                        && loc.device_id == rem_raw.device_id
                        && loc.deleted == rem_raw.deleted
                    {
                        continue;
                    }

                    match &self.policy {
                        Policy::Lww => {
                            let loc_raw = RawRecord {
                                key: loc.key.clone(),
                                value: serde_json::to_value(&loc.value)?,
                                rev: loc.rev,
                                updated_at_ms: loc.updated_at_ms,
                                device_id: loc.device_id.clone(),
                                deleted: loc.deleted,
                            };
                            if rem_raw.wins_over(&loc_raw) {
                                if rem_raw.deleted {
                                    local.remove(&key)?;
                                } else {
                                    let rem_entry = decode_entry(ParsedRecord {
                                        raw: rem_raw.clone(),
                                        legacy_bytes: rem_parsed.legacy_bytes.clone(),
                                    })?;
                                    local.put(rem_entry)?;
                                }
                                report.pulled += 1;
                                report.merged += 1;
                            } else if loc_raw.wins_over(rem_raw) {
                                if loc.deleted {
                                    self.delete_at(&loc.key, loc.updated_at_ms)?;
                                } else {
                                    let saved = self.write_entry_raw(
                                        rem_path,
                                        &loc.key,
                                        &loc.value,
                                        rem_raw.rev + 1,
                                        loc.updated_at_ms,
                                        &loc.device_id,
                                        PutCondition::IfMatch(&rem_obj.version),
                                    )?;
                                    local.put(saved)?;
                                }
                                report.pushed += 1;
                            }
                        }

                        Policy::KeepBoth => {
                            if rem_raw.deleted {
                                local.remove(&key)?;
                                report.pulled += 1;
                                continue;
                            }
                            let rem_entry = decode_entry(ParsedRecord {
                                raw: rem_raw.clone(),
                                legacy_bytes: rem_parsed.legacy_bytes.clone(),
                            })?;
                            if rem_raw.rev > loc.rev && loc.updated_at_ms <= rem_raw.updated_at_ms {
                                local.put(rem_entry)?;
                                report.pulled += 1;
                            } else if loc.rev >= rem_raw.rev
                                && loc.device_id == rem_raw.device_id
                                && loc.updated_at_ms > rem_raw.updated_at_ms
                            {
                                let saved = self.write_entry_raw(
                                    rem_path,
                                    &loc.key,
                                    &loc.value,
                                    rem_raw.rev + 1,
                                    loc.updated_at_ms,
                                    &loc.device_id,
                                    PutCondition::IfMatch(&rem_obj.version),
                                )?;
                                local.put(saved)?;
                                report.pushed += 1;
                            } else {
                                let ts = now_ms();
                                let conflict_key =
                                    format!("{key}.conflict.{}.{ts}", self.vault.device_id);
                                let conflict_path = self.key_path(&conflict_key)?;
                                self.write_entry_raw(
                                    &conflict_path,
                                    &conflict_key,
                                    &loc.value,
                                    1,
                                    ts,
                                    &self.vault.device_id,
                                    PutCondition::Always,
                                )?;
                                local.put(rem_entry)?;
                                report.conflicts += 1;
                                report.pulled += 1;
                            }
                        }

                        Policy::Fail => {
                            return Err(Error::PreconditionFailed(format!(
                                "sync conflict on key {key}"
                            )));
                        }

                        Policy::Custom(merge_fn) => {
                            if rem_raw.deleted || loc.deleted {
                                if rem_raw.wins_over_ts(loc.updated_at_ms, &loc.device_id) {
                                    if rem_raw.deleted {
                                        local.remove(&key)?;
                                    } else {
                                        let rem_entry = decode_entry(ParsedRecord {
                                            raw: rem_raw.clone(),
                                            legacy_bytes: rem_parsed.legacy_bytes.clone(),
                                        })?;
                                        local.put(rem_entry)?;
                                    }
                                    report.pulled += 1;
                                } else {
                                    if loc.deleted {
                                        self.delete_at(&loc.key, loc.updated_at_ms)?;
                                    } else {
                                        let saved = self.write_entry_raw(
                                            rem_path,
                                            &loc.key,
                                            &loc.value,
                                            rem_raw.rev + 1,
                                            loc.updated_at_ms,
                                            &loc.device_id,
                                            PutCondition::IfMatch(&rem_obj.version),
                                        )?;
                                        local.put(saved)?;
                                    }
                                    report.pushed += 1;
                                }
                                continue;
                            }
                            let rem_entry = decode_entry(ParsedRecord {
                                raw: rem_raw.clone(),
                                legacy_bytes: rem_parsed.legacy_bytes.clone(),
                            })?;
                            let merged_val = merge_fn(loc, &rem_entry);
                            let ts = loc.updated_at_ms.max(rem_entry.updated_at_ms).max(now_ms());
                            let next_rev = rem_entry.rev.max(loc.rev) + 1;
                            let saved = self.write_entry_raw(
                                rem_path,
                                &key,
                                &merged_val,
                                next_rev,
                                ts,
                                &self.vault.device_id,
                                PutCondition::IfMatch(&rem_obj.version),
                            )?;
                            local.put(saved)?;
                            report.merged += 1;
                            report.pushed += 1;
                        }
                    }
                }

                (None, None) => {}
            }
        }

        local.set_cursor(Cursor(now_ms().to_string()))?;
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
    ) -> Result<Entry<T>> {
        let rec = RawRecord {
            key: key.to_string(),
            value: serde_json::to_value(value)?,
            rev,
            updated_at_ms,
            device_id: device_id.to_string(),
            deleted: false,
        };
        let raw = serde_json::to_vec(&rec)?;
        let sealed = self.vault.cipher.seal(path, &raw)?;
        self.vault.driver.put(path, &sealed, cond)?;
        Ok(Entry {
            key: key.to_string(),
            value: value.clone(),
            rev,
            updated_at_ms,
            device_id: device_id.to_string(),
            deleted: false,
        })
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
        let existing = self.find_existing(clean)?;

        // 1. Check explicit `if_rev` CAS precondition first.
        if let Some(base_rev) = expected_rev {
            match existing {
                None => {
                    if base_rev != 0 {
                        return Err(Error::PreconditionFailed(format!(
                            "expected rev {base_rev} on absent key {clean}"
                        )));
                    }
                    let path = self.key_path(clean)?;
                    let write_res = self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        1,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfAbsent,
                    );
                    return match write_res {
                        Ok(entry) => Ok(PutOutcome::Saved(entry)),
                        Err(Error::PreconditionFailed(msg)) => self.handle_race_conflict(
                            clean,
                            value,
                            updated_at_ms,
                            policy,
                            Error::PreconditionFailed(msg),
                        ),
                        Err(e) => Err(e),
                    };
                }
                Some((path, obj, parsed)) => {
                    let effective_rev = if parsed.raw.deleted {
                        0
                    } else {
                        parsed.raw.rev
                    };
                    if effective_rev != base_rev {
                        return self.resolve_diverged(
                            &path,
                            &obj,
                            parsed,
                            clean,
                            value,
                            updated_at_ms,
                            policy,
                            true,
                        );
                    }
                    let next_rev = parsed.raw.rev + 1;
                    let write_res = self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        next_rev,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfMatch(&obj.version),
                    );
                    return match write_res {
                        Ok(entry) => Ok(PutOutcome::Saved(entry)),
                        Err(Error::PreconditionFailed(msg)) => self.handle_race_conflict(
                            clean,
                            value,
                            updated_at_ms,
                            policy,
                            Error::PreconditionFailed(msg),
                        ),
                        Err(e) => Err(e),
                    };
                }
            }
        }

        // 2. Unchecked write (no explicit `if_rev`) — behavior governed by `policy`.
        match existing {
            None => {
                let path = self.key_path(clean)?;
                let cond = match policy {
                    Policy::Fail => PutCondition::IfAbsent,
                    _ => PutCondition::Always,
                };
                let saved = self.write_entry_raw(
                    &path,
                    clean,
                    value,
                    1,
                    updated_at_ms,
                    &self.vault.device_id,
                    cond,
                )?;
                Ok(PutOutcome::Saved(saved))
            }
            Some((path, obj, parsed)) => match policy {
                Policy::Lww => {
                    if parsed
                        .raw
                        .wins_over_ts(updated_at_ms, &self.vault.device_id)
                    {
                        let remote = decode_entry(parsed)?;
                        return Ok(PutOutcome::Skipped { remote });
                    }
                    let next_rev = parsed.raw.rev + 1;
                    let saved = self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        next_rev,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfMatch(&obj.version),
                    )?;
                    Ok(PutOutcome::Saved(saved))
                }
                Policy::KeepBoth => {
                    let next_rev = parsed.raw.rev + 1;
                    let write_res = self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        next_rev,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfMatch(&obj.version),
                    );
                    match write_res {
                        Ok(entry) => Ok(PutOutcome::Saved(entry)),
                        Err(Error::PreconditionFailed(msg)) => self.handle_race_conflict(
                            clean,
                            value,
                            updated_at_ms,
                            policy,
                            Error::PreconditionFailed(msg),
                        ),
                        Err(e) => Err(e),
                    }
                }
                Policy::Fail => {
                    let next_rev = parsed.raw.rev + 1;
                    let saved = self.write_entry_raw(
                        &path,
                        clean,
                        value,
                        next_rev,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfMatch(&obj.version),
                    )?;
                    Ok(PutOutcome::Saved(saved))
                }
                Policy::Custom(_) => self.resolve_diverged(
                    &path,
                    &obj,
                    parsed,
                    clean,
                    value,
                    updated_at_ms,
                    policy,
                    false,
                ),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_diverged(
        &self,
        path: &str,
        obj: &StoredObject,
        parsed: ParsedRecord,
        clean_key: &str,
        value: &T,
        updated_at_ms: u64,
        policy: &Policy<T>,
        explicit_cas: bool,
    ) -> Result<PutOutcome<T>> {
        match policy {
            Policy::Fail => Err(Error::PreconditionFailed(format!(
                "revision mismatch on {clean_key} (remote rev {})",
                parsed.raw.rev
            ))),
            Policy::Lww if explicit_cas => Err(Error::PreconditionFailed(format!(
                "revision mismatch on {clean_key} (remote rev {})",
                parsed.raw.rev
            ))),
            Policy::Lww => {
                let next_rev = parsed.raw.rev + 1;
                let saved = self.write_entry_raw(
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
            Policy::KeepBoth => {
                let remote = decode_entry(parsed)?;
                let conflict_key = format!(
                    "{clean_key}.conflict.{}.{updated_at_ms}",
                    self.vault.device_id
                );
                let conflict_path = self.key_path(&conflict_key)?;
                let conflict_entry = self.write_entry_raw(
                    &conflict_path,
                    &conflict_key,
                    value,
                    1,
                    updated_at_ms,
                    &self.vault.device_id,
                    PutCondition::Always,
                )?;
                Ok(PutOutcome::Conflict {
                    remote,
                    conflict_entry,
                })
            }
            Policy::Custom(merge_fn) => {
                if parsed.raw.deleted {
                    let next_rev = parsed.raw.rev + 1;
                    let saved = self.write_entry_raw(
                        path,
                        clean_key,
                        value,
                        next_rev,
                        updated_at_ms,
                        &self.vault.device_id,
                        PutCondition::IfMatch(&obj.version),
                    )?;
                    return Ok(PutOutcome::Saved(saved));
                }
                let remote = decode_entry(parsed)?;
                let local_entry = Entry {
                    key: clean_key.to_string(),
                    value: value.clone(),
                    rev: remote.rev,
                    updated_at_ms,
                    device_id: self.vault.device_id.clone(),
                    deleted: false,
                };
                let merged = merge_fn(&local_entry, &remote);
                let next_rev = remote.rev + 1;
                let saved = self.write_entry_raw(
                    path,
                    clean_key,
                    &merged,
                    next_rev,
                    updated_at_ms,
                    &self.vault.device_id,
                    PutCondition::IfMatch(&obj.version),
                )?;
                Ok(PutOutcome::Saved(saved))
            }
        }
    }

    fn handle_race_conflict(
        &self,
        clean_key: &str,
        value: &T,
        updated_at_ms: u64,
        policy: &Policy<T>,
        original_err: Error,
    ) -> Result<PutOutcome<T>> {
        match policy {
            Policy::Fail | Policy::Lww => Err(original_err),
            Policy::KeepBoth | Policy::Custom(_) => {
                let Some((path, obj, parsed)) = self.find_existing(clean_key)? else {
                    return Err(original_err);
                };
                self.resolve_diverged(
                    &path,
                    &obj,
                    parsed,
                    clean_key,
                    value,
                    updated_at_ms,
                    policy,
                    true,
                )
            }
        }
    }
}

/// Fluent builder for `Collection::put(key, &value)`.
pub struct PutRequest<'a, T> {
    collection: &'a Collection<T>,
    key: String,
    value: &'a T,
    expected_rev: Option<u64>,
    updated_at_ms: Option<u64>,
    policy_override: Option<Policy<T>>,
}

impl<'a, T: Serialize + DeserializeOwned + Clone> PutRequest<'a, T> {
    /// Enforces Compare-And-Swap expecting the remote entry to be at `rev`
    /// (`if_rev(0)` requires the key to be absent or deleted).
    pub fn if_rev(mut self, rev: u64) -> Self {
        self.expected_rev = Some(rev);
        self
    }

    /// Sets an explicit `updated_at_ms` timestamp (useful for deterministic LWW tests).
    pub fn timestamp(mut self, updated_at_ms: u64) -> Self {
        self.updated_at_ms = Some(updated_at_ms);
        self
    }

    /// Overrides the collection's default conflict policy for this write only.
    pub fn policy(mut self, policy: Policy<T>) -> Self {
        self.policy_override = Some(policy);
        self
    }

    /// Executes the write request.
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

fn clean_key(key: &str) -> Result<&str> {
    let clean = key.trim().trim_matches('/');
    if clean.is_empty()
        || clean.contains('\\')
        || clean
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(Error::InvalidArgument(format!("invalid key: {key}")));
    }
    Ok(clean)
}

fn parse_record(plain: &[u8]) -> Result<ParsedRecord> {
    if let Ok(raw) = serde_json::from_slice::<RawRecord>(plain) {
        return Ok(ParsedRecord {
            raw,
            legacy_bytes: None,
        });
    }
    // Fallback: legacy v0.1.0 Document format (`{id, rev, updated_at_ms, device_id, content_type, content_b64}`).
    let legacy: LegacyDocument = serde_json::from_slice(plain)?;
    let bytes = B64
        .decode(&legacy.content_b64)
        .map_err(|e| Error::Crypto(format!("invalid legacy document base64: {e}")))?;
    let value = match String::from_utf8(bytes.clone()) {
        Ok(s) => Value::String(s),
        Err(_) => serde_json::to_value(&bytes)?,
    };
    Ok(ParsedRecord {
        raw: RawRecord {
            key: legacy.id,
            value,
            rev: legacy.rev,
            updated_at_ms: legacy.updated_at_ms,
            device_id: legacy.device_id,
            deleted: false,
        },
        legacy_bytes: Some(bytes),
    })
}

fn decode_entry<T: DeserializeOwned>(parsed: ParsedRecord) -> Result<Entry<T>> {
    let value = match serde_json::from_value::<T>(parsed.raw.value.clone()) {
        Ok(v) => v,
        Err(first_err) => {
            if let Some(bytes) = parsed.legacy_bytes {
                // Allow reading legacy binary docs as `Vec<u8>` or JSON structs.
                if let Ok(v) = serde_json::from_slice::<T>(&bytes) {
                    v
                } else if let Ok(v) = serde_json::from_value::<T>(serde_json::to_value(&bytes)?) {
                    v
                } else {
                    return Err(first_err.into());
                }
            } else {
                return Err(first_err.into());
            }
        }
    };
    Ok(Entry {
        key: parsed.raw.key,
        value,
        rev: parsed.raw.rev,
        updated_at_ms: parsed.raw.updated_at_ms,
        device_id: parsed.raw.device_id,
        deleted: parsed.raw.deleted,
    })
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
