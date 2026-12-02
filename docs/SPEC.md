# Stow Wire & Vault Specification (v1)

Stow provides a single, cross-language sync protocol implemented identically by the **Rust SDK** (`crates/stow`) and **Go SDK** (`github.com/abcdlsj/stow`). Any app written in Rust or Go can read and write the same shared Vault seamlessly.

## 1. Shared Vault Profile

Stored locally with `0600` permissions so multiple apps on the same machine discover and reuse a single configured sync backend without asking the user to configure S3/R2/GitHub twice:

- Default path: `~/.config/stow/vault.json` (override with `STOW_VAULT_PATH`)
- Per-app isolation: every app opens its own namespace via `Stow::open("zoet")` / `stow.Open("zoet")`, writing strictly under `apps/<app_id>/`.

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
- `"s3"` — S3-compatible object storage (Cloudflare R2, AWS S3, Backblaze B2, MinIO, Tigris) using AWS SigV4 + conditional `If-Match` / `If-None-Match`.
- `"github"` — GitHub private repository via REST Contents API + Git Trees API (no local `git` binary required).
- `"local"` — Local directory driver (useful for local-folder sync, iCloud/Dropbox bridges, and offline tests).

## 2. Client-Side E2EE (`STOW1` Envelope)

When `encryption.mode == "xchacha20poly1305"`:
- **Key derivation**: Argon2id (`t=2`, `m=19456` KiB, `p=1`, `output=32` bytes) over UTF-8 passphrase + 16-byte random `salt`.
- **Cipher**: XChaCha20-Poly1305 with a fresh 24-byte random nonce per write.
- **AAD**: UTF-8 bytes of the logical object path (e.g. `apps/zoet/kv/...`), binding ciphertext to its path to prevent key-swapping attacks.
- **Binary layout**:
  ```
  [0..5]   ASCII magic "STOW1"
  [5..29]  24-byte random nonce
  [29..]   XChaCha20-Poly1305 ciphertext || 16-byte Poly1305 tag
  ```

## 3. Object Path Layout

```
apps/<app_id>/kv/<sha256(key)>.json        # Per-key LWW record (encrypted)
apps/<app_id>/docs/<encoded_id>.json       # Versioned document record (encrypted)
apps/<app_id>/docs/<encoded_id>.conflict.<device_id>.<ts_ms>.json
apps/<app_id>/blobs/<sha256(plaintext)>    # Content-addressed deduplicated blob (encrypted)
```

### KV Record (`LWW`)
```json
{
  "key": "playback.volume",
  "value": 0.85,
  "updated_at_ms": 1733160000000,
  "device_id": "dev_a1b2c3",
  "deleted": false
}
```
Tie-breaking rule: higher `updated_at_ms` wins; on equal timestamp, lexicographically higher `device_id` wins.

### Document Record (Rev + Conflict Copy)
```json
{
  "id": "notes/welcome.md",
  "rev": 3,
  "updated_at_ms": 1733160000000,
  "device_id": "dev_a1b2c3",
  "content_type": "text/markdown",
  "content_b64": "<base64>"
}
```
When writing with an expected base revision `base_rev`:
- If remote has `rev > base_rev` from another device, Stow preserves the local payload under a `.conflict.<device_id>.<ts_ms>` document and returns `Conflict` so no edit is ever lost.

### Content-Addressed Blobs
- Hash is `hex(SHA-256(plaintext))`.
- Upload uses `put_if_absent` (`If-None-Match: *` on S3/R2, existence check on GitHub/Local) so identical blobs are never re-uploaded.
