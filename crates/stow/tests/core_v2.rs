use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use stow::driver::{ObjectMeta, PutCondition, StorageDriver, StoredObject};
use stow::{
    CacheLayer, Entry, Error, JsonFileStore, Layer, LocalStore, MemoryStore, PutOutcome,
    RetryLayer, Vault,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Playlist {
    title: String,
    tracks: Vec<String>,
}

/// Counting & latency-injecting driver wrapper for verifying zero-download
/// incremental sync and parallel I/O throughput.
struct MetricsDriver {
    inner: Arc<dyn StorageDriver>,
    gets: Arc<AtomicUsize>,
    heads: Arc<AtomicUsize>,
    puts: Arc<AtomicUsize>,
    lists: Arc<AtomicUsize>,
    get_delay: Duration,
}

impl StorageDriver for MetricsDriver {
    fn get(&self, path: &str) -> stow::Result<Option<StoredObject>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        if !self.get_delay.is_zero() {
            thread::sleep(self.get_delay);
        }
        self.inner.get(path)
    }

    fn head(&self, path: &str) -> stow::Result<Option<String>> {
        self.heads.fetch_add(1, Ordering::SeqCst);
        self.inner.head(path)
    }

    fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> stow::Result<String> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.put(path, data, cond)
    }

    fn delete(&self, path: &str) -> stow::Result<()> {
        self.inner.delete(path)
    }

    fn list(&self, prefix: &str) -> stow::Result<Vec<String>> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.list(prefix)
    }

    fn list_meta(&self, prefix: &str) -> stow::Result<Vec<ObjectMeta>> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        self.inner.list_meta(prefix)
    }
}

struct MetricsLayer {
    gets: Arc<AtomicUsize>,
    heads: Arc<AtomicUsize>,
    puts: Arc<AtomicUsize>,
    lists: Arc<AtomicUsize>,
    get_delay: Duration,
}

impl Layer for MetricsLayer {
    fn wrap(self: Box<Self>, inner: Arc<dyn StorageDriver>) -> Arc<dyn StorageDriver> {
        Arc::new(MetricsDriver {
            inner,
            gets: self.gets,
            heads: self.heads,
            puts: self.puts,
            lists: self.lists,
            get_delay: self.get_delay,
        })
    }
}

#[test]
fn nested_scopes_and_policies_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::onboard()
        .local(dir.path())
        .passphrase("vault-pass")
        .open()
        .unwrap();

    let zoet = vault.scope("zoet");
    let playlists = zoet
        .scope("media")
        .collection::<Playlist>("playlists")
        .keep_both();
    let other_app = vault
        .scope("beck")
        .collection::<Playlist>("playlists")
        .keep_both();

    assert_eq!(zoet.scope("media").path().unwrap(), "apps/zoet/media");

    let p1 = Playlist {
        title: "Focus".into(),
        tracks: vec!["a.mp3".into()],
    };
    let out = playlists.put("daily", &p1).if_rev(0).send().unwrap();
    let saved = match out {
        PutOutcome::Saved(e) => e,
        other => panic!("expected Saved, got {other:?}"),
    };
    assert_eq!(saved.rev, 1);

    // Scope isolation.
    assert!(other_app.get("daily").unwrap().is_none());

    // KeepBoth creates a conflict copy on stale rev instead of overwriting.
    let p2 = Playlist {
        title: "Focus v2".into(),
        tracks: vec!["a.mp3".into(), "b.mp3".into()],
    };
    playlists.put("daily", &p2).if_rev(1).send().unwrap();

    let p_stale = Playlist {
        title: "Stale edit".into(),
        tracks: vec!["x.mp3".into()],
    };
    let conflict = playlists.put("daily", &p_stale).if_rev(1).send().unwrap();
    match conflict {
        PutOutcome::Conflict {
            remote,
            conflict_entry,
        } => {
            assert_eq!(remote.rev, 2);
            assert_eq!(remote.value.title, "Focus v2");
            assert!(conflict_entry.key.starts_with("daily.conflict."));
            assert_eq!(conflict_entry.value.title, "Stale edit");
        }
        other => panic!("expected Conflict, got {other:?}"),
    }
}

#[test]
fn keep_both_never_overwrites_conflict_copies_in_same_millisecond() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::onboard().local(dir.path()).open().unwrap();
    let col = vault
        .scope("quiet")
        .collection::<String>("notes")
        .keep_both();

    col.put("doc1", &"v1".to_string()).if_rev(0).send().unwrap();
    col.put("doc1", &"v2".to_string()).if_rev(1).send().unwrap();

    let mut conflict_keys = BTreeSet::new();
    for i in 0..10 {
        let out = col
            .put("doc1", &format!("diverged-{i}"))
            .if_rev(1)
            .send()
            .unwrap();
        match out {
            PutOutcome::Conflict { conflict_entry, .. } => {
                assert!(
                    conflict_keys.insert(conflict_entry.key.clone()),
                    "duplicate conflict key generated!"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }
    assert_eq!(conflict_keys.len(), 10);
    // Primary + 10 distinct conflict copies = 11 live entries.
    assert_eq!(col.list().unwrap().len(), 11);
}

#[test]
fn concurrent_cas_race_and_custom_merge_zero_lost_updates() {
    let dir = tempfile::tempdir().unwrap();
    let profile = Vault::onboard()
        .local(dir.path())
        .passphrase("race-pass")
        .build_profile()
        .unwrap();

    let vault = Vault::builder()
        .profile(profile.clone())
        .passphrase("race-pass")
        .open()
        .unwrap();

    // 1. Strict Fail policy under Barrier race: exactly 1 succeeds, 1 fails.
    let strict_col = vault
        .scope("race")
        .collection::<u64>("strict")
        .fail_on_conflict();
    strict_col.put("k", &1).if_rev(0).send().unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for val in [10u64, 20u64] {
        let col = strict_col.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            col.put("k", &val).if_rev(1).send()
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let err_count = results
        .iter()
        .filter(|r| matches!(r, Err(Error::PreconditionFailed(_))))
        .count();
    assert_eq!(ok_count, 1);
    assert_eq!(err_count, 1);

    // 2. High-contention Custom merge across 6 threads x 10 unique items = 60 items, ZERO lost!
    let merge_col = vault
        .scope("race")
        .collection::<BTreeSet<String>>("tags")
        .merge(|local, remote| local.union(remote).cloned().collect());

    let b6 = Arc::new(Barrier::new(6));
    let mut workers = Vec::new();
    for tid in 0..6usize {
        let col = merge_col.clone();
        let b = Arc::clone(&b6);
        workers.push(thread::spawn(move || {
            b.wait();
            for i in 0..10usize {
                let mut set = BTreeSet::new();
                set.insert(format!("t{tid}-{i}"));
                col.put("shared", &set).send().unwrap();
            }
        }));
    }
    for w in workers {
        w.join().unwrap();
    }

    let final_entry = merge_col.get("shared").unwrap().unwrap();
    assert_eq!(final_entry.value.len(), 60, "zero updates may be lost");
}

#[test]
fn incremental_sync_skips_unchanged_keys_with_zero_downloads() {
    let dir = tempfile::tempdir().unwrap();
    let gets = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(AtomicUsize::new(0));
    let puts = Arc::new(AtomicUsize::new(0));
    let lists = Arc::new(AtomicUsize::new(0));

    let profile = Vault::onboard()
        .local(dir.path())
        .passphrase("sync-pass")
        .build_profile()
        .unwrap();

    let vault = Vault::builder()
        .profile(profile)
        .passphrase("sync-pass")
        .layer(MetricsLayer {
            gets: Arc::clone(&gets),
            heads: Arc::clone(&heads),
            puts: Arc::clone(&puts),
            lists: Arc::clone(&lists),
            get_delay: Duration::ZERO,
        })
        .open()
        .unwrap();

    let col = vault.scope("zoet").collection::<u64>("items").lww();

    // Seed 100 keys on remote via a first sync from local.
    let mut local = MemoryStore::new();
    for i in 0..100u64 {
        local.insert(Entry::with_timestamp(format!("k{i:03}"), i, "dev_a", 1000));
    }
    let r1 = col.sync(&mut local).unwrap();
    assert_eq!(r1.pushed, 100);
    assert_eq!(r1.skipped, 0);

    // Reset counters and run a 2nd sync with ZERO changes.
    gets.store(0, Ordering::SeqCst);
    puts.store(0, Ordering::SeqCst);
    let r2 = col.sync(&mut local).unwrap();
    assert_eq!(r2.pushed, 0);
    assert_eq!(r2.pulled, 0);
    assert_eq!(r2.skipped, 100);
    assert_eq!(
        gets.load(Ordering::SeqCst),
        0,
        "unchanged keys must trigger ZERO driver.get() calls"
    );
    assert_eq!(puts.load(Ordering::SeqCst), 0);

    // Mutate 2 keys on remote directly, then sync again -> only 2 GETs!
    col.put("k010", &999).timestamp(2000).send().unwrap();
    col.put("k050", &888).timestamp(2000).send().unwrap();
    gets.store(0, Ordering::SeqCst);

    let r3 = col.sync(&mut local).unwrap();
    assert_eq!(r3.pulled, 2);
    assert_eq!(r3.skipped, 98);
    assert_eq!(gets.load(Ordering::SeqCst), 2);
    assert_eq!(local.get("k010").unwrap().unwrap().value, 999);
    assert_eq!(local.get("k050").unwrap().unwrap().value, 888);
}

#[test]
fn parallel_list_outperforms_sequential_latency() {
    let dir = tempfile::tempdir().unwrap();
    let profile = Vault::onboard().local(dir.path()).build_profile().unwrap();

    // Seed 48 keys without delay.
    let seed_vault = Vault::builder().profile(profile.clone()).open().unwrap();
    let seed_col = seed_vault.scope("bench").collection::<u64>("kv");
    for i in 0..48u64 {
        seed_col.put(format!("key-{i:03}"), &i).send().unwrap();
    }

    // Read with 5ms simulated network RTT per GET.
    // Sequential would take >= 48 * 5ms = 240ms; parallel(16) takes ~15-40ms.
    let slow_vault = Vault::builder()
        .profile(profile)
        .layer(MetricsLayer {
            gets: Arc::new(AtomicUsize::new(0)),
            heads: Arc::new(AtomicUsize::new(0)),
            puts: Arc::new(AtomicUsize::new(0)),
            lists: Arc::new(AtomicUsize::new(0)),
            get_delay: Duration::from_millis(5),
        })
        .open()
        .unwrap();

    let t0 = Instant::now();
    let items = slow_vault
        .scope("bench")
        .collection::<u64>("kv")
        .with_concurrency(16)
        .list()
        .unwrap();
    let elapsed = t0.elapsed();

    assert_eq!(items.len(), 48);
    assert!(
        elapsed < Duration::from_millis(160),
        "expected parallel list to finish well under sequential 240ms, took {elapsed:?}"
    );
}

#[test]
fn blobs_dedup_via_head_and_detect_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let puts = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(AtomicUsize::new(0));

    let profile = Vault::onboard().local(dir.path()).build_profile().unwrap();
    let vault = Vault::builder()
        .profile(profile)
        .layer(MetricsLayer {
            gets: Arc::new(AtomicUsize::new(0)),
            heads: Arc::clone(&heads),
            puts: Arc::clone(&puts),
            lists: Arc::new(AtomicUsize::new(0)),
            get_delay: Duration::ZERO,
        })
        .open()
        .unwrap();

    let blobs = vault.scope("zoet").blobs();
    let h1 = blobs.put(b"hello-blob").unwrap();
    let h2 = blobs.put(b"hello-blob").unwrap();
    assert_eq!(h1, h2);
    assert_eq!(puts.load(Ordering::SeqCst), 1, "2nd put skipped via head()");
    assert!(blobs.exists(&h1).unwrap());
    assert_eq!(blobs.get(&h1).unwrap().unwrap(), b"hello-blob");

    // Tamper with stored unencrypted blob on disk -> SHA-256 verification MUST reject it!
    let blob_file = dir.path().join("apps/zoet/blobs").join(&h1);
    std::fs::write(&blob_file, b"corrupted-bytes").unwrap();
    let err = blobs.get(&h1).unwrap_err();
    assert!(matches!(err, Error::Crypto(_)));
}

#[test]
fn json_file_store_batches_and_persists_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join("local_cache.json");
    let vault = Vault::onboard()
        .local(dir.path().join("remote"))
        .passphrase("persist-pass")
        .open()
        .unwrap();

    let col = vault.scope("beck").collection::<Value>("prefs").lww();
    {
        let mut store = JsonFileStore::<Value>::open(&store_path).unwrap();
        for i in 0..50 {
            store
                .put(Entry::with_timestamp(
                    format!("k{i:02}"),
                    json!(i),
                    "dev_a",
                    1000,
                ))
                .unwrap();
        }
        let r = col.sync(&mut store).unwrap();
        assert_eq!(r.pushed, 50);
    }

    // Reopen store from disk -> cursor preserved -> 2nd sync skips all 50!
    let mut reopened = JsonFileStore::<Value>::open(&store_path).unwrap();
    assert_eq!(reopened.list().unwrap().len(), 50);
    let r2 = col.sync(&mut reopened).unwrap();
    assert_eq!(r2.skipped, 50);
    assert_eq!(r2.pushed, 0);
    assert_eq!(r2.pulled, 0);
}

#[test]
fn retry_and_cache_layers_compose_cleanly() {
    struct FlakyDriver {
        inner: Arc<dyn StorageDriver>,
        remaining_failures: AtomicUsize,
        get_calls: Arc<AtomicUsize>,
    }

    impl StorageDriver for FlakyDriver {
        fn get(&self, path: &str) -> stow::Result<Option<StoredObject>> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            let prev = self.remaining_failures.load(Ordering::SeqCst);
            if prev > 0
                && self
                    .remaining_failures
                    .compare_exchange(prev, prev - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Err(Error::Http {
                    status: 503,
                    message: "transient".into(),
                });
            }
            self.inner.get(path)
        }
        fn put(&self, path: &str, data: &[u8], cond: PutCondition<'_>) -> stow::Result<String> {
            self.inner.put(path, data, cond)
        }
        fn delete(&self, path: &str) -> stow::Result<()> {
            self.inner.delete(path)
        }
        fn list(&self, prefix: &str) -> stow::Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let get_calls = Arc::new(AtomicUsize::new(0));
    let base = Arc::new(stow::driver::local::LocalDriver::new(dir.path()).unwrap());
    let flaky = Arc::new(FlakyDriver {
        inner: base,
        remaining_failures: AtomicUsize::new(2),
        get_calls: Arc::clone(&get_calls),
    });

    let profile = Vault::onboard().local(dir.path()).build_profile().unwrap();
    let vault = Vault::builder()
        .profile(profile)
        .driver(flaky)
        .layer(RetryLayer::new(3, 1))
        .layer(CacheLayer::new(64))
        .open()
        .unwrap();

    let col = vault.scope("app").collection::<String>("kv");
    col.put("a", &"hello".to_string()).send().unwrap();

    // CacheLayer serves subsequent gets with ZERO underlying driver.get calls!
    let before = get_calls.load(Ordering::SeqCst);
    for _ in 0..10 {
        assert_eq!(col.get("a").unwrap().unwrap().value, "hello");
    }
    assert_eq!(get_calls.load(Ordering::SeqCst), before);
}
