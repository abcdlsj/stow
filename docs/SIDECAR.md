# Stow Sidecar (`stowd`) — JSON-RPC 2.0 Protocol v2

`stowd` is a single-binary persistent sidecar daemon built directly on `crates/stow` (`protocol_version: 2`). It exposes Stow's encrypted S3/R2 & GitHub sync over `--stdio`, `--http`, or `--socket` without FFI bindings.

## Key Properties

- **Single Argon2id unlock per session**: Unlock once via `vault.open` (or `--passphrase-env`), then serve any number of nested scopes concurrently (session lock is released before storage/network I/O).
- **Automatic fault tolerance**: Opened vaults automatically wrap the backend driver with `RetryLayer::default()`.
- **Cross-process safety**: LocalDir vaults enforce OS-level advisory file locking (`<root>/.stow.lock`) + `fsync` atomic writes, safe for concurrent access from `stowd`, Rust, and Go processes.
- **Transports**:
  - `--stdio` (default): NDJSON over `stdin`/`stdout`.
  - `--http 127.0.0.1:0` or `--socket /path/to/stowd.sock`: HTTP/1.1 `POST /rpc` + `GET /healthz`, protected by constant-time `Authorization: Bearer <token>` and an automatic `stdin` EOF watchdog.

## Quickstart

```bash
cargo build --release -p stowd
stowd --stdio --app zoet
```

```json
{"jsonrpc":"2.0","id":1,"method":"ping"}
{"jsonrpc":"2.0","id":2,"method":"vault.open","params":{"passphrase":"user-passphrase"}}
{"jsonrpc":"2.0","id":3,"method":"collection.put","params":{"scope":["zoet","playlists"],"collection":"items","key":"chill","value":{"tracks":["a.mp3"]},"policy":"keep_both","if_rev":0}}
{"jsonrpc":"2.0","id":4,"method":"collection.sync","params":{"scope":"zoet/playlists","collection":"items","policy":"lww","local":{}}}
```

## Protocol v2 Methods

`scope` accepts either a string (`"zoet"`, `"zoet/playlists"`), an array (`["zoet", "playlists"]`), or may be omitted when `--app` / `default_scope` is set.

| Category | Method | Params | Result |
| :--- | :--- | :--- | :--- |
| Lifecycle | `ping` | `{}` | `{ pong, protocol_version: 2, version, pid }` |
| Lifecycle | `status` | `{}` | `{ protocol_version: 2, vault_configured, vault_path, unlocked, default_scope, open_scopes, profile }` |
| Lifecycle | `shutdown` | `{}` | `{ shutting_down: true }` |
| Vault | `vault.discover` | `{ vault_path? }` | `{ configured, path, profile }` |
| Vault | `vault.open` / `vault.unlock` | `{ passphrase?, vault_path?, default_scope? }` | `{ protocol_version: 2, unlocked: true, vault_path, default_scope, profile }` |
| Vault | `vault.lock` | `{}` | `{ locked: true }` |
| Onboard | `onboard.local` | `{ root, passphrase?, save_as_default?, auto_unlock? }` | `{ saved_path, unlocked, profile }` |
| Onboard | `onboard.github.start` | `{ client_id }` | `GitHubDeviceChallenge` |
| Onboard | `onboard.github.poll` | `{ client_id, device_code }` | `{ status: "pending"|"slow_down"|"authorized", access_token? }` |
| Onboard | `onboard.github.provision` | `{ token, repo_name, passphrase?, save_as_default?, auto_unlock? }` | `{ saved_path, unlocked, profile }` |
| Onboard | `onboard.r2.token_url` | `{}` | `{ url }` |
| Onboard | `onboard.r2.provision` | `{ cf_api_token, bucket_name, r2_access_key_id, r2_secret_access_key, passphrase?, save_as_default?, auto_unlock? }` | `{ saved_path, unlocked, profile }` |
| Collection | `collection.get` | `{ scope?, collection, key }` | `{ found, entry }` |
| Collection | `collection.put` | `{ scope?, collection, key, value, policy?: "lww"|"keep_both"|"fail", if_rev?, updated_at_ms? }` | `{ outcome: "saved"|"skipped"|"conflict", entry?, remote?, conflict_entry? }` |
| Collection | `collection.delete` | `{ scope?, collection, key, updated_at_ms? }` | `{ key, deleted: true }` |
| Collection | `collection.list` | `{ scope?, collection }` | `{ entries: Entry[] }` |
| Collection | `collection.sync` | `{ scope?, collection, policy?, local: {key: Entry}, cursor? }` | `{ report, merged, cursor }` |
| Blobs | `blobs.put` | `{ scope?, data_b64 }` | `{ hash }` |
| Blobs | `blobs.get` | `{ scope?, hash }` | `{ found, data_b64 }` |
| Blobs | `blobs.exists` | `{ scope?, hash }` | `{ exists }` |
| Blobs | `blobs.delete` | `{ scope?, hash }` | `{ deleted: true }` |
| Blobs | `blobs.list` | `{ scope? }` | `{ hashes: string[] }` |

## Error Codes

| Code | `data.code_name` | Meaning |
| :--- | :--- | :--- |
| `-32001` | `VAULT_NOT_CONFIGURED` | No `vault.json` found |
| `-32002` | `VAULT_LOCKED` / `KEY_REQUIRED` | Vault not unlocked or passphrase required |
| `-32003` | `INVALID_KEY` | Wrong passphrase / recovery key |
| `-32004` | `NOT_FOUND` | Object not found |
| `-32005` | `PRECONDITION_FAILED` | Concurrent write / CAS `if_rev` mismatch |
| `-32006` | `INVALID_SCOPE` / `INVALID_ARGUMENT` | Invalid scope, collection, key, or hash |
| `-32007` | `TRANSPORT_ERROR` / `HTTP_ERROR` | Network or backend HTTP error |
| `-32008` | `CRYPTO_ERROR` | Envelope header or integrity verification error |
