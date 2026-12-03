# Stow

Zero-config **S3 / Cloudflare R2 & GitHub** sync SDK for local-first apps — available in **Rust** (`crates/stow`) and **Go** (`github.com/abcdlsj/stow`) with a single wire-compatible encrypted format (`STOW1`).

## Why Stow

- **Configure once, share across every app**: Users connect their GitHub repo or Cloudflare R2 / S3 bucket once; Stow writes a shared Vault profile (`~/.config/stow/vault.json`, `0600`). Every app calls `Stow::open("my-app")` / `stow.Open("my-app")` and automatically gets an isolated namespace (`apps/<app_id>/`).
- **Zero-friction onboarding helpers**:
  - **GitHub Device Flow** (`start_github_device_flow` → `provision_github_vault`): browser login + automatic private repo creation, zero manual PAT/repo setup.
  - **Cloudflare R2 Provisioner** (`cloudflare_r2_token_url` → `provision_cloudflare_r2`): pre-filled token link + automatic `account_id` discovery and bucket creation.
- **High-level sync primitives** (apps never touch S3/Git APIs directly):
  - **KV (`kv()`)**: Per-key LWW (Last-Write-Wins) with tombstones and bidirectional `sync_map` / `SyncMap`.
  - **Docs (`docs()`)**: Revisioned documents with optimistic concurrency and automatic `.conflict.<device>.<ts>` copies so edits are never silently overwritten.
  - **Blobs (`blobs()`)**: Content-addressed SHA-256 deduplicated binary storage.
- **Client-side E2EE built in**: Argon2id (`t=2, m=19456 KiB, p=1`) + XChaCha20-Poly1305 with path-bound AAD (`STOW1` envelope). Storage backends only ever see ciphertext.

## Quickstart

### Rust

```rust
use stow::Stow;

let s = Stow::open_encrypted("zoet", "user-passphrase")?;
s.kv().set("playback.volume", &0.85f64)?;
let vol: Option<f64> = s.kv().get("playback.volume")?;

s.docs().put("notes/welcome", b"# Hello", "text/markdown")?;
let hash = s.blobs().put(b"cover-image-bytes")?;
```

### Go

```go
import "github.com/abcdlsj/stow"

s, err := stow.OpenEncrypted("zoet", "user-passphrase")
_, err = s.KV().Set(ctx, "playback.volume", 0.85)
var vol float64
found, err := s.KV().Get(ctx, "playback.volume", &vol)

_, err = s.Docs().Put(ctx, "notes/welcome", []byte("# Hello"), "text/markdown")
hash, err := s.Blobs().Put(ctx, []byte("cover-image-bytes"))
```

## Sidecar Daemon (`stowd`)

For non-Rust/Go apps (Swift, Tauri, Electron, Flutter, Python, Node), build and spawn the single-binary `stowd` sidecar (`crates/stowd`):

```bash
cargo build --release -p stowd
stowd --stdio --app zoet            # NDJSON JSON-RPC 2.0 over stdin/stdout (default)
stowd --http 127.0.0.1:0 --app zoet # HTTP/1.1 + Bearer token (prints ready JSON on stdout)
stowd --socket /tmp/stowd.sock      # Unix Domain Socket + Bearer token
```

See [docs/SIDECAR.md](docs/SIDECAR.md) for the full JSON-RPC 2.0 protocol and CLI flags.

## Wire Specification

See [docs/SPEC.md](docs/SPEC.md) for the `STOW1` envelope format, Vault Profile schema, and storage layout shared identically by the Rust and Go SDKs.

## Development & Tests

```bash
# Rust SDK
cargo test --workspace

# Go SDK
go test -v ./...
```
