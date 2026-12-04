# Stow Wire & Vault Specification (v0.2)

Stow defines a single cross-language sync protocol implemented identically by the **Rust SDK** (`crates/stow`), **Go SDK** (`github.com/abcdlsj/stow`), and **Sidecar Daemon** (`crates/stowd`).

## 1. Shared Vault Profile

Stored locally with `0600` permissions using `fsync` + atomic rename:

- Default path: `~/.config/stow/vault.json` (override with `STOW_VAULT_PATH`)
- Shared across apps on the same machine; each app isolates its data under nested `Scope` prefixes (`apps/<seg1>/<seg2>/...`).

```json
{
  "version": 1,
  "vault_id": "vlt_01...",
  "device_id": "dev_01...",
  "backend": {
    "type": "s3",
    "endpoint": "https://<account_id>.r2.cloudflarestorage.com",
    "region": "auto",
    "bucket": "my-stow-vault",
    "access_key_id": "...",
    "secret_access_key": "...",
    "prefix": "",
    "path_style": true
  },
  "encryption": {
    "mode": "xchacha20poly1305",
    "salt": "<base64 16 bytes>",
    "key_check": "<base64 STOW1 envelope of 'stow-key-check-v1'>"
  }
}
```

Supported `backend.type` values:
- `"s3"` — S3-compatible object storage (Cloudflare R2, AWS S3, Backblaze B2, MinIO, Tigris) using AWS SigV4, `HEAD`, `ListObjectsV2` (with `ETag`), and conditional `If-Match` / `If-None-Match`.
- `"github"` — GitHub private repository via REST Contents API + Git Trees API (with blob `sha`, no local `git` binary).
- `"local"` — Local directory driver with cross-process advisory file locking (`<root>/.stow.lock`) + `fsync` atomic rename.

## 2. Client-Side E2EE (`STOW1` Envelope)

- **KDF**: Argon2id (`version = 0x13`, `t = 2`, `m = 19456 KiB`, `p = 1`, `output = 32 bytes`, `salt = 16 random bytes`).
- **AEAD**: XChaCha20-Poly1305 (`24-byte` random nonce, `16-byte` Poly1305 tag).
- **Wire layout**: `b"STOW1" || nonce[24] || ciphertext || tag[16]`.
- **AAD**: Exact logical object path (e.g. `apps/zoet/settings/playback.volume.json`), preventing cross-key ciphertext swapping.
- **Key check**: `encryption.key_check` seals `b"stow-key-check-v1"` with AAD `"_stow/key_check"` so wrong passphrases fail fast at unlock time.

## 3. Storage Layout

All paths are relative to the optional backend `prefix`:

- **Collection entry**: `apps/<scope...>/<collection>/<key>.json`
  ```json
  {
    "key": "playback.volume",
    "value": 0.85,
    "rev": 3,
    "updated_at_ms": 1735689600000,
    "device_id": "dev_a1b2c3d4e5f60718",
    "deleted": false
  }
  ```
  - Tombstones set `"deleted": true`, `"value": null`, and increment `rev` so deletions propagate reliably across devices.
  - On `get(key)`, readers verify `record.key == key`.
  - Conflict copies under `Policy::KeepBoth` are written with `PutCondition::IfAbsent` under `<key>.conflict.<device_id>.<ts_ms>` (appending `.1`, `.2`, ... on same-millisecond collision).
- **Blobs**: `apps/<scope...>/blobs/<sha256_hex_lowercase>`
  - Content-addressed by plaintext SHA-256.
  - `put` checks `head()` first to skip redundant encryption/upload, then writes with `IfAbsent`.
  - `get` verifies `sha256(plaintext) == hash` on every read.

## 4. Concurrency, Conflict Policies & Incremental Sync

- Every mutation uses conditional CAS (`IfAbsent` or `IfMatch(version)`) with bounded jittered retry loops (`Lww`, `Custom`, `delete`).
- **Policies**:
  - `Lww`: total order on `(updated_at_ms, device_id)`.
  - `KeepBoth`: never overwrites diverged edits; preserves local copy under a guaranteed-unique `.conflict.` key.
  - `Fail`: returns `PreconditionFailed` immediately on any revision or CAS mismatch (note: in `sync()`, a `Fail` error aborts without rolling back previously pushed independent keys, and does not advance the cursor).
  - `Custom(merge_fn)`: merges `(local, remote)` deterministically and commits via `IfMatch` CAS retry.
- **Incremental Sync Cursor**: `LocalStore::cursor()` persists `{"v":1,"versions":{"<key>":{"remote_ver":"...","rev":...,"updated_at_ms":...,"device_id":"...","deleted":...}}}`. On subsequent `sync()`, any key whose `list_meta()` version token and local metadata match the cursor is skipped with zero downloads.
