# Stow

Zero-config **S3 / Cloudflare R2 & GitHub** sync SDK for local-first apps — available in **Rust** (`crates/stow`), **Go** (`github.com/abcdlsj/stow`), and as a single-binary JSON-RPC 2.0 sidecar daemon (`crates/stowd`) over a single wire-compatible encrypted format (`STOW1`).

## Architecture (v0.2)

Stow is organized around **3 orthogonal layers**:

1. **`Vault`** — Unlocked once via `Vault::builder()` / `Vault::onboard()` (or `stow.Open(...)` in Go) with composable **`Layer`** middleware (`RetryLayer`, `CacheLayer`, or custom layers).
2. **`Scope`** — Composable nested namespaces (`vault.scope("zoet").scope("playlists")` → `apps/zoet/playlists/`).
3. **`Collection<T>` & `Blobs`** — Unified 5-verb typed collections (`get`, `put`, `delete`, `list`, `sync`) with pluggable conflict **`Policy`** (`Lww`, `KeepBoth`, `Fail`, `Custom`) and **`LocalStore<T>`** adapters (`MemoryStore`, `JsonFileStore`, or custom SQLite/RocksDB), plus content-addressed SHA-256 deduplicated **`Blobs`**.

## Performance & Data-Safety Guarantees

- **Zero-download incremental `sync()`**: `StorageDriver::list_meta()` reuses S3 `ETag`, GitHub Tree `sha`, and LocalDir content hashes stored in `LocalStore::cursor()` — unchanged keys are skipped with **0 GETs, 0 decryptions, 0 JSON parses, and 0 PUTs**.
- **Bounded parallel I/O**: `list()` and `sync()` parallelize fetches and pushes across bounded worker pools (`std::thread::scope` in Rust, goroutine pool in Go, default concurrency 16).
- **Batched crash-safe durability**: `LocalDriver` and `JsonFileStore` use cross-process advisory file locking (`File::lock()` / `syscall.Flock`) + `fsync` + atomic rename, and `sync()` batches local writes via `begin_batch()` / `commit_batch()`.
- **Zero lost updates / zero silent corruption**:
  - Conditional CAS (`IfAbsent` / `IfMatch`) with bounded jittered retry loops on every write and tombstone delete.
  - `Policy::KeepBoth` conflict copies use `IfAbsent` with monotonic suffix allocation so same-millisecond conflicts never overwrite each other.
  - `Blobs::put` checks `head()` before encrypting/uploading; `Blobs::get` verifies SHA-256 integrity on every read.
  - `Collection::get` verifies `record.key == requested_key` and path-bound XChaCha20-Poly1305 AAD prevents key-swap attacks.

## Quickstart

### Rust

```rust
use stow::{CacheLayer, JsonFileStore, RetryLayer, Vault};

let vault = Vault::builder()
    .passphrase("user-passphrase")
    .layer(RetryLayer::default())
    .layer(CacheLayer::default())
    .open()?;

let zoet = vault.scope("zoet");
let settings = zoet.collection::<f64>("settings").lww();
settings.put("playback.volume", &0.85).send()?;

let notes = zoet.scope("workspace").collection::<String>("notes").keep_both();
notes.put("welcome", &"# Hello".to_string()).if_rev(0).send()?;

let mut local = JsonFileStore::<f64>::open("/tmp/zoet-settings.json")?;
let report = settings.sync(&mut local)?;

let hash = zoet.blobs().put(b"cover-image-bytes")?;
```

### Go

```go
import "github.com/abcdlsj/stow"

vault, err := stow.Open(
    stow.WithPassphrase("user-passphrase"),
    stow.WithLayer(stow.RetryLayer(3, 100*time.Millisecond)),
    stow.WithLayer(stow.CacheLayer(4096)),
)
zoet := vault.Scope("zoet")
settings := stow.NewCollection[float64](zoet, "settings")
_, err = settings.Put(ctx, "playback.volume", 0.85)

notes := stow.NewCollection[string](zoet.Scope("workspace"), "notes", stow.WithPolicy(stow.KeepBoth[string]()))
_, err = notes.Put(ctx, "welcome", "# Hello", stow.WithIfRev[string](0))

local, err := stow.OpenJsonFileStore[float64]("/tmp/zoet-settings.json")
report, err := settings.Sync(ctx, local)

hash, err := zoet.Blobs().Put(ctx, []byte("cover-image-bytes"))
```

### Sidecar Daemon (`stowd`, JSON-RPC 2.0 v2)

See [`docs/SIDECAR.md`](docs/SIDECAR.md) for `--stdio`, `--http`, and `--socket` usage.

## Documentation & Verification

- Wire & Vault Specification: [`docs/SPEC.md`](docs/SPEC.md)
- Sidecar Protocol v2: [`docs/SIDECAR.md`](docs/SIDECAR.md)

```bash
# Rust
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Go (includes Rust <-> Go encrypted cross-language interop + race detector)
gofmt -l .
go vet ./...
go test -v -race ./...
```
