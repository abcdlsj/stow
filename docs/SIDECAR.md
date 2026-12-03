# Stow Sidecar (`stowd`)

`stowd` is a single-binary persistent sidecar daemon built directly on `crates/stow`. It lets any desktop/mobile/CLI app (Swift, Tauri, Electron, Flutter, Python, Node, etc.) use Stow's encrypted S3/R2 & GitHub sync without FFI bindings or re-implementing the `STOW1` protocol.

## Key Properties

- **Single Argon2id unlock per session**: Unlock once via `vault.open` (or `--passphrase-env`), then serve any number of `app_id` namespaces from memory.
- **Two transports, one JSON-RPC 2.0 protocol**:
  - `--stdio` (default): NDJSON over `stdin`/`stdout` (zero ports, zero firewall prompts, exits automatically on parent EOF).
  - `--http 127.0.0.1:0` or `--socket /path/to/stowd.sock`: HTTP/1.1 `POST /rpc` + `GET /healthz`, protected by constant-time `Authorization: Bearer <token>` and an automatic `stdin` EOF watchdog so the sidecar never leaks if the host app crashes.

## Quickstart

### 1. Build

```bash
cargo build --release -p stowd
# Binary: target/release/stowd
```

### 2. Run over stdio (default)

```bash
stowd --stdio --app zoet
```

Send one JSON-RPC 2.0 object per line on `stdin`, read one response per line on `stdout`:

```json
{"jsonrpc":"2.0","id":1,"method":"vault.open","params":{"passphrase":"user-passphrase"}}
{"jsonrpc":"2.0","id":2,"method":"kv.set","params":{"key":"playback.volume","value":0.85}}
{"jsonrpc":"2.0","id":3,"method":"kv.get","params":{"key":"playback.volume"}}
```

### 3. Run over HTTP or Unix Domain Socket

```bash
stowd --http 127.0.0.1:0 --app zoet
# or (Unix):
stowd --socket /tmp/stowd.sock --app zoet
```

On startup, `stowd` prints a single JSON ready line to `stdout`:

```json
{"ready":true,"version":"0.1.0","pid":12345,"transport":"http","addr":"127.0.0.1:54321","token":"<64-hex-token>"}
```

Call `POST /rpc` with `Authorization: Bearer <token>`:

```bash
curl -sS -X POST "http://127.0.0.1:54321/rpc" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}'
```

## CLI Options

| Flag | Description |
| --- | --- |
| `--stdio` | NDJSON JSON-RPC 2.0 over stdin/stdout (default) |
| `--http <ADDR>` | HTTP/1.1 JSON-RPC 2.0 listener (supports `127.0.0.1:0` for ephemeral port) |
| `--socket <PATH>` | Unix Domain Socket HTTP/1.1 listener (`0600`, cleaned up on exit) |
| `--token <SECRET>` | Bearer token for `--http`/`--socket` (auto-generated 256-bit hex if omitted) |
| `--vault <PATH>` | Override `vault.json` path (default: `STOW_VAULT_PATH` or `~/.config/stow/vault.json`) |
| `--app <APP_ID>` | Default `app_id` when omitted in RPC `params` |
| `--passphrase-env <VAR>` | Unlock vault at startup using passphrase from environment variable |
| `--no-stdin-watchdog` | Disable automatic exit when stdin hits EOF in `--http`/`--socket` mode |

## JSON-RPC 2.0 Methods

### Lifecycle & Vault

| Method | Params | Result |
| --- | --- | --- |
| `ping` | `{}` | `{"pong":true,"version":"...","pid":123}` |
| `status` | `{}` | Vault configured/unlocked state, `default_app_id`, `open_apps`, secret-free `profile` |
| `shutdown` | `{}` | `{"shutting_down":true}` (graceful exit) |
| `vault.discover` | `{vault_path?}` | `{"configured":bool,"path":"...","profile":...}` |
| `vault.open` / `vault.unlock` | `{passphrase?, vault_path?, default_app_id?}` | Unlocks Vault into memory; returns `profile` summary |
| `vault.lock` | `{}` | Drops decrypted key & app handles from memory |

### Onboarding

| Method | Params | Result |
| --- | --- | --- |
| `onboard.local` | `{root, passphrase?, save_as_default?, auto_unlock?}` | Initializes local directory vault |
| `onboard.github.start` | `{client_id}` | `GitHubDeviceChallenge` (`user_code`, `verification_uri`, `device_code`, ...) |
| `onboard.github.poll` | `{client_id, device_code}` | `{"status":"pending"|"slow_down"}` or `{"status":"authorized","access_token":"..."}` |
| `onboard.github.provision` | `{token, repo_name, passphrase?, save_as_default?, auto_unlock?}` | Creates private repo if absent and saves `vault.json` |
| `onboard.r2.token_url` | `{}` | `{"url":"https://dash.cloudflare.com/..."}` |
| `onboard.r2.provision` | `{cf_api_token, bucket_name, r2_access_key_id, r2_secret_access_key, passphrase?, save_as_default?, auto_unlock?}` | Discovers `account_id`, creates R2 bucket, saves `vault.json` |

### Sync Primitives

All primitive methods accept an optional `app_id` (required if `--app` / `default_app_id` was not set).

- **KV**: `kv.get` (`{key}`), `kv.set` (`{key, value, updated_at_ms?}`), `kv.delete` (`{key}`), `kv.list` (`{}`), `kv.sync_map` (`{local}`)
- **Docs**: `docs.get` (`{id}`), `docs.put` (`{id, content_utf8 | content_b64, content_type?}`), `docs.put_checked` (`{id, base_rev, content_utf8 | content_b64, content_type?}`), `docs.delete` (`{id}`), `docs.list` (`{}`)
- **Blobs**: `blobs.put` (`{data_b64}`), `blobs.get` (`{hash}`), `blobs.exists` (`{hash}`), `blobs.delete` (`{hash}`)

## Error Codes

| Code | `error.data.code_name` | Meaning |
| --- | --- | --- |
| `-32001` | `VAULT_NOT_CONFIGURED` | No `vault.json` found |
| `-32002` | `VAULT_LOCKED` / `KEY_REQUIRED` | Call `vault.open` first or supply passphrase |
| `-32003` | `INVALID_KEY` | Wrong passphrase / recovery key |
| `-32004` | `NOT_FOUND` | Object not found |
| `-32005` | `PRECONDITION_FAILED` | Concurrent write conflict |
| `-32006` | `INVALID_ARGUMENT` / `INVALID_APP_ID` | Invalid input parameter |
| `-32007` | `TRANSPORT_ERROR` / `HTTP_ERROR` | Network or backend HTTP error |
| `-32008` | `CRYPTO_ERROR` | Envelope/AEAD decryption error |
