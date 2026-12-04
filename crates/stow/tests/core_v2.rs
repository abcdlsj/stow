use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::json;
use sha2::{Digest, Sha256};
use stow::driver::{PutCondition, StorageDriver, StoredObject};
use stow::{
    Entry, Error, JsonFileStore, Layer, LocalStore, MemoryStore, Policy, PutOutcome, Result,
    RetryLayer, Vault,
};
use tempfile::TempDir;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn shared_vault_isolation_nested_scopes_and_stow1_encryption() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");

    let vault = Vault::onboard()
        .local(root.to_string_lossy())
        .passphrase("my-secret-pass")
        .device_id("dev_main")
        .open()
        .unwrap();

    let zoet = vault.scope("zoet");
    let beck = vault.scope("beck");
    let playlists = zoet.scope("playlists");

    let z_prefs = zoet.collection::<f64>("prefs").lww();
    let b_prefs = beck.collection::<f64>("prefs").lww();
    let p_items = playlists.collection::<Vec<String>>("favorites").lww();

    z_prefs.put("volume", &0.85).send().unwrap();
    b_prefs.put("volume", &0.25).send().unwrap();
    p_items
        .put("chill", &vec!["track1.mp4".into(), "track2.mp4".into()])
        .send()
        .unwrap();

    assert_eq!(z_prefs.get("volume").unwrap().unwrap().value, 0.85);
    assert_eq!(b_prefs.get("volume").unwrap().unwrap().value, 0.25);
    assert_eq!(
        p_items.get("chill").unwrap().unwrap().value,
        vec!["track1.mp4".to_string(), "track2.mp4".to_string()]
    );

    // Verify raw files on disk are STOW1 ciphertext under expected nested layout.
    let raw_zoet = std::fs::read(root.join("apps/zoet/prefs/volume.json")).unwrap();
    assert!(raw_zoet.starts_with(b"STOW1"));
    let raw_nested = std::fs::read(root.join("apps/zoet/playlists/favorites/chill.json")).unwrap();
    assert!(raw_nested.starts_with(b"STOW1"));
}

#[test]
fn legacy_v01_stow1_vault_is_directly_readable() {
    // Construct an exact v0.1.0 STOW1 disk layout:
    // - apps/legacy/kv/<sha256(key)>.json        ({key, value, updated_at_ms, device_id, deleted})
    // - apps/legacy/docs/notes/hello.json        ({id, rev, updated_at_ms, device_id, content_type, content_b64})
    // - apps/legacy/docs/notes/hello.conflict.dev_b.1733160000000.json
    // - apps/legacy/blobs/<sha256(plaintext)>
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");
    let profile = Vault::onboard()
        .local(root.to_string_lossy())
        .passphrase("legacy-pass")
        .device_id("dev_a")
        .build_profile()
        .unwrap();
    let cipher = profile.encryption.unlock(Some("legacy-pass")).unwrap();

    // 1. Write legacy v0.1.0 KV record at hashed filename.
    let kv_rel = format!("apps/legacy/kv/{}.json", sha256_hex(b"playback.volume"));
    let kv_plain = serde_json::to_vec(&json!({
        "key": "playback.volume",
        "value": 0.72,
        "updated_at_ms": 1733160000000u64,
        "device_id": "dev_a",
        "deleted": false
    }))
    .unwrap();
    let kv_full = root.join(&kv_rel);
    std::fs::create_dir_all(kv_full.parent().unwrap()).unwrap();
    std::fs::write(&kv_full, cipher.seal(&kv_rel, &kv_plain).unwrap()).unwrap();

    // 2. Write legacy v0.1.0 Document + conflict copy.
    let doc_rel = "apps/legacy/docs/notes/hello.json";
    let doc_plain = serde_json::to_vec(&json!({
        "id": "notes/hello",
        "rev": 3,
        "updated_at_ms": 1733160000100u64,
        "device_id": "dev_a",
        "content_type": "text/markdown",
        "content_b64": B64.encode(b"# Hello from v0.1")
    }))
    .unwrap();
    let doc_full = root.join(doc_rel);
    std::fs::create_dir_all(doc_full.parent().unwrap()).unwrap();
    std::fs::write(&doc_full, cipher.seal(doc_rel, &doc_plain).unwrap()).unwrap();

    let conflict_rel = "apps/legacy/docs/notes/hello.conflict.dev_b.1733160000000.json";
    let conflict_plain = serde_json::to_vec(&json!({
        "id": "notes/hello.conflict.dev_b.1733160000000",
        "rev": 1,
        "updated_at_ms": 1733160000000u64,
        "device_id": "dev_b",
        "content_type": "text/markdown",
        "content_b64": B64.encode(b"# Conflicting draft")
    }))
    .unwrap();
    std::fs::write(
        root.join(conflict_rel),
        cipher.seal(conflict_rel, &conflict_plain).unwrap(),
    )
    .unwrap();

    // 3. Write legacy v0.1.0 Blob.
    let blob_data = b"legacy-blob-bytes";
    let blob_hash = sha256_hex(blob_data);
    let blob_rel = format!("apps/legacy/blobs/{blob_hash}");
    let blob_full = root.join(&blob_rel);
    std::fs::create_dir_all(blob_full.parent().unwrap()).unwrap();
    std::fs::write(&blob_full, cipher.seal(&blob_rel, blob_data).unwrap()).unwrap();

    // Now open with v0.2 Vault API and verify zero-migration direct reads!
    let vault = Vault::builder()
        .profile(profile)
        .passphrase("legacy-pass")
        .open()
        .unwrap();
    let legacy = vault.scope("legacy");

    let kv = legacy.collection::<f64>("kv");
    let vol = kv
        .get("playback.volume")
        .unwrap()
        .expect("legacy kv readable");
    assert_eq!(vol.key, "playback.volume");
    assert_eq!(vol.value, 0.72);
    assert_eq!(vol.device_id, "dev_a");
    assert_eq!(kv.list().unwrap().len(), 1);

    let docs = legacy.collection::<String>("docs");
    let doc = docs
        .get("notes/hello")
        .unwrap()
        .expect("legacy doc readable");
    assert_eq!(doc.value, "# Hello from v0.1");
    assert_eq!(doc.rev, 3);
    assert_eq!(doc.device_id, "dev_a");

    let conflict = docs
        .get("notes/hello.conflict.dev_b.1733160000000")
        .unwrap()
        .expect("legacy conflict copy readable");
    assert_eq!(conflict.value, "# Conflicting draft");
    assert_eq!(conflict.device_id, "dev_b");

    // Legacy doc also readable as raw Vec<u8>.
    let docs_bin = legacy.collection::<Vec<u8>>("docs");
    assert_eq!(
        docs_bin.get("notes/hello").unwrap().unwrap().value,
        b"# Hello from v0.1"
    );

    // Legacy blob directly readable.
    assert_eq!(
        legacy.blobs().get(&blob_hash).unwrap().as_deref(),
        Some(blob_data.as_slice())
    );
}

#[test]
fn cas_if_rev_and_policy_fail_positive_and_negative() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");
    let profile = Vault::onboard()
        .local(root.to_string_lossy())
        .passphrase("cas-pass")
        .build_profile()
        .unwrap();

    let v_a = Vault::builder()
        .profile(profile.clone())
        .passphrase("cas-pass")
        .device_id("dev_a")
        .open()
        .unwrap();
    let v_b = Vault::builder()
        .profile(profile)
        .passphrase("cas-pass")
        .device_id("dev_b")
        .open()
        .unwrap();

    let col_a = v_a
        .scope("app")
        .collection::<String>("locks")
        .fail_on_conflict();
    let col_b = v_b
        .scope("app")
        .collection::<String>("locks")
        .fail_on_conflict();

    // Negative: expecting rev 1 on absent key must fail.
    let err = col_a.put("item", &"x".into()).if_rev(1).send().unwrap_err();
    assert!(matches!(err, Error::PreconditionFailed(_)));

    // Positive: if_rev(0) creates rev 1.
    let created = col_a.put("item", &"v1".into()).if_rev(0).send().unwrap();
    assert_eq!(created.entry().rev, 1);

    // Negative: second if_rev(0) on existing key must fail.
    let err = col_b
        .put("item", &"v1-b".into())
        .if_rev(0)
        .send()
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionFailed(_)));

    // Positive: sequential CAS from rev 1 -> rev 2 succeeds, then stale rev 1 fails.
    let saved2 = col_a.put("item", &"v2-a".into()).if_rev(1).send().unwrap();
    assert_eq!(saved2.entry().rev, 2);
    let err = col_b
        .put("item", &"v2-b".into())
        .if_rev(1)
        .send()
        .unwrap_err();
    assert!(matches!(err, Error::PreconditionFailed(_)));

    // Real multi-threaded concurrent two-writer CAS race on rev 2 -> exactly 1 succeeds, 1 MUST fail.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let c1 = col_a.clone();
    let c2 = col_b.clone();

    let t1 = thread::spawn(move || {
        b1.wait();
        c1.put("item", &"v3-from-a".into()).if_rev(2).send()
    });
    let t2 = thread::spawn(move || {
        b2.wait();
        c2.put("item", &"v3-from-b".into()).if_rev(2).send()
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    let outcomes = [r1, r2];
    let ok_count = outcomes.iter().filter(|r| r.is_ok()).count();
    let fail_count = outcomes
        .iter()
        .filter(|r| matches!(r, Err(Error::PreconditionFailed(_))))
        .count();
    assert_eq!(
        ok_count, 1,
        "exactly one concurrent CAS writer must succeed"
    );
    assert_eq!(
        fail_count, 1,
        "second concurrent CAS writer must fail with PreconditionFailed"
    );
    assert_eq!(col_a.get("item").unwrap().unwrap().rev, 3);

    // Also test concurrent create race with if_rev(0).
    let barrier_create = Arc::new(Barrier::new(2));
    let bc1 = Arc::clone(&barrier_create);
    let bc2 = Arc::clone(&barrier_create);
    let cc1 = col_a.clone();
    let cc2 = col_b.clone();

    let tc1 = thread::spawn(move || {
        bc1.wait();
        cc1.put("race-create", &"a".into()).if_rev(0).send()
    });
    let tc2 = thread::spawn(move || {
        bc2.wait();
        cc2.put("race-create", &"b".into()).if_rev(0).send()
    });
    let cr1 = tc1.join().unwrap();
    let cr2 = tc2.join().unwrap();
    let create_ok = [&cr1, &cr2].iter().filter(|r| r.is_ok()).count();
    let create_fail = [&cr1, &cr2]
        .iter()
        .filter(|r| matches!(r, Err(Error::PreconditionFailed(_))))
        .count();
    assert_eq!(create_ok, 1);
    assert_eq!(create_fail, 1);
}

#[test]
fn policy_lww_tie_breaking_skip_and_tombstone_delete() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");
    let profile = Vault::onboard()
        .local(root.to_string_lossy())
        .build_profile()
        .unwrap();

    let v_a = Vault::builder()
        .profile(profile.clone())
        .device_id("dev_a")
        .open()
        .unwrap();
    let v_b = Vault::builder()
        .profile(profile)
        .device_id("dev_b")
        .open()
        .unwrap();

    let col_a = v_a.scope("quiet").collection::<String>("prefs").lww();
    let col_b = v_b.scope("quiet").collection::<String>("prefs").lww();

    col_a
        .put("theme", &"dark".into())
        .timestamp(2000)
        .send()
        .unwrap();

    // Older write is skipped under LWW.
    let stale = col_b
        .put("theme", &"light".into())
        .timestamp(1000)
        .send()
        .unwrap();
    assert!(matches!(stale, PutOutcome::Skipped { remote } if remote.value == "dark"));

    // Equal timestamp: higher device_id ("dev_b" > "dev_a") wins.
    let tie = col_b
        .put("theme", &"solarized".into())
        .timestamp(2000)
        .send()
        .unwrap();
    assert!(matches!(tie, PutOutcome::Saved(e) if e.value == "solarized"));
    assert_eq!(col_a.get("theme").unwrap().unwrap().value, "solarized");

    // Tombstone delete hides key from get & list.
    col_a.delete("theme").unwrap();
    assert!(col_b.get("theme").unwrap().is_none());
    assert!(col_b.list().unwrap().is_empty());
}

#[test]
fn policy_keep_both_preserves_conflict_copy_naming_and_metadata() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");
    let profile = Vault::onboard()
        .local(root.to_string_lossy())
        .passphrase("doc-pass")
        .build_profile()
        .unwrap();

    let v_a = Vault::builder()
        .profile(profile.clone())
        .passphrase("doc-pass")
        .device_id("dev_a")
        .open()
        .unwrap();
    let v_b = Vault::builder()
        .profile(profile)
        .passphrase("doc-pass")
        .device_id("dev_b")
        .open()
        .unwrap();

    let notes_a = v_a
        .scope("quiet")
        .collection::<String>("notes")
        .on_conflict(Policy::KeepBoth);
    let notes_b = v_b.scope("quiet").collection::<String>("notes").keep_both();

    let s1 = notes_a.put("folder/welcome", &"v1".into()).send().unwrap();
    assert_eq!(s1.entry().rev, 1);

    let s2 = notes_a
        .put("folder/welcome", &"v2 from A".into())
        .if_rev(1)
        .send()
        .unwrap();
    assert!(matches!(s2, PutOutcome::Saved(e) if e.rev == 2));

    let conflict = notes_b
        .put("folder/welcome", &"v2 from B".into())
        .if_rev(1)
        .timestamp(1733160000999)
        .send()
        .unwrap();
    match conflict {
        PutOutcome::Conflict {
            remote,
            conflict_entry,
        } => {
            assert_eq!(remote.value, "v2 from A");
            assert_eq!(remote.rev, 2);
            assert_eq!(remote.device_id, "dev_a");
            assert_eq!(
                conflict_entry.key,
                "folder/welcome.conflict.dev_b.1733160000999"
            );
            assert_eq!(conflict_entry.value, "v2 from B");
            assert_eq!(conflict_entry.device_id, "dev_b");
            assert_eq!(conflict_entry.rev, 1);
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    // Both primary and conflict copy are listed.
    let listed = notes_a.list().unwrap();
    assert_eq!(listed.len(), 2);
}

#[test]
fn policy_custom_merge_and_local_stores_sync() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("vault-data");
    let local_json = dir.path().join("local-progress.json");

    let profile = Vault::onboard()
        .local(root.to_string_lossy())
        .passphrase("sync-pass")
        .build_profile()
        .unwrap();

    let v_a = Vault::builder()
        .profile(profile.clone())
        .passphrase("sync-pass")
        .device_id("dev_a")
        .open()
        .unwrap();
    let v_b = Vault::builder()
        .profile(profile)
        .passphrase("sync-pass")
        .device_id("dev_b")
        .open()
        .unwrap();

    // Custom merge: always keep max watch progress.
    let prog_a = v_a
        .scope("zoet")
        .collection::<u64>("progress")
        .merge(|local, remote| (*local).max(*remote));
    let prog_b = v_b
        .scope("zoet")
        .collection::<u64>("progress")
        .merge(|local, remote| (*local).max(*remote));

    prog_a.put("ep1", &300).send().unwrap();
    // Putting a smaller value merges with remote and preserves 300.
    let merged = prog_b.put("ep1", &120).send().unwrap();
    assert_eq!(merged.entry().value, 300);

    // MemoryStore bidirectional sync.
    let mut mem = MemoryStore::new();
    mem.insert(Entry::with_timestamp("ep1", 450u64, "dev_b", 5000));
    mem.insert(Entry::with_timestamp("ep2", 90u64, "dev_b", 5000));
    let rep = prog_b.sync(&mut mem).unwrap();
    assert_eq!(rep.merged, 1);
    assert_eq!(rep.pushed, 2);
    assert_eq!(prog_a.get("ep1").unwrap().unwrap().value, 450);
    assert_eq!(prog_a.get("ep2").unwrap().unwrap().value, 90);
    assert!(mem.cursor().unwrap().is_some());

    // JsonFileStore persistence & reload.
    {
        let mut file_store = JsonFileStore::<u64>::open(&local_json).unwrap();
        let rep2 = prog_a.sync(&mut file_store).unwrap();
        assert_eq!(rep2.pulled, 2);
        assert_eq!(file_store.get("ep1").unwrap().unwrap().value, 450);
    }
    let reopened = JsonFileStore::<u64>::open(&local_json).unwrap();
    assert_eq!(reopened.get("ep1").unwrap().unwrap().value, 450);
    assert_eq!(reopened.get("ep2").unwrap().unwrap().value, 90);
    assert!(reopened.cursor().unwrap().is_some());
}

#[test]
fn layer_pipeline_custom_observer_and_retry_layer_recovery() {
    struct FlakyLayer {
        failures_remaining: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    struct FlakyDriver {
        inner: Arc<dyn StorageDriver>,
        failures_remaining: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }

    impl StorageDriver for FlakyDriver {
        fn get(&self, path: &str) -> Result<Option<StoredObject>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self
                .failures_remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(Error::Http {
                    status: 503,
                    message: "transient outage".into(),
                });
            }
            self.inner.get(path)
        }

        fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> Result<String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.put(path, data, cond)
        }

        fn delete(&self, path: &str) -> Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.delete(path)
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.list(prefix)
        }
    }

    impl Layer for FlakyLayer {
        fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver> {
            Arc::new(FlakyDriver {
                inner,
                failures_remaining: self.failures_remaining,
                calls: self.calls,
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let profile = Vault::onboard()
        .local(dir.path().join("vault").to_string_lossy())
        .build_profile()
        .unwrap();

    let failures = Arc::new(AtomicUsize::new(2));
    let calls = Arc::new(AtomicUsize::new(0));

    let vault = Vault::builder()
        .profile(profile)
        .layer(FlakyLayer {
            failures_remaining: Arc::clone(&failures),
            calls: Arc::clone(&calls),
        })
        .layer(RetryLayer::new(3, 1))
        .open()
        .unwrap();

    let col = vault.scope("test").collection::<String>("cfg");
    // 2 transient 503 failures during put's initial get are transparently retried.
    col.put("k", &"v".into()).send().unwrap();
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    assert!(calls.load(Ordering::SeqCst) >= 4);
    assert_eq!(col.get("k").unwrap().unwrap().value, "v");
}

#[test]
fn blobs_dedup_exists_list_and_delete() {
    let dir = TempDir::new().unwrap();
    let vault = Vault::onboard()
        .local(dir.path().join("vault").to_string_lossy())
        .passphrase("blob-pass")
        .open()
        .unwrap();

    let blobs = vault.scope("zoet").blobs();
    let h1 = blobs.put(b"cover-image-bytes").unwrap();
    let h2 = blobs.put(b"cover-image-bytes").unwrap();
    assert_eq!(h1, h2);
    assert!(blobs.exists(&h1).unwrap());
    assert_eq!(
        blobs.get(&h1).unwrap().as_deref(),
        Some(b"cover-image-bytes".as_slice())
    );
    assert_eq!(blobs.list().unwrap(), vec![h1.clone()]);

    blobs.delete(&h1).unwrap();
    assert!(!blobs.exists(&h1).unwrap());
    assert!(blobs.get(&h1).unwrap().is_none());
}

#[test]
fn invalid_scope_and_key_are_rejected() {
    let dir = TempDir::new().unwrap();
    let vault = Vault::onboard()
        .local(dir.path().join("vault").to_string_lossy())
        .open()
        .unwrap();

    let bad_scope = vault.scope("../escape").collection::<String>("prefs");
    assert!(matches!(bad_scope.get("a"), Err(Error::InvalidScope(_))));

    let ok_scope = vault.scope("ok").collection::<String>("prefs");
    assert!(matches!(
        ok_scope.get("../bad"),
        Err(Error::InvalidArgument(_))
    ));
}
