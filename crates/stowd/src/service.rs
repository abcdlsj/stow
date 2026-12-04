use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use stow::onboard::{cloudflare_r2_token_url, DevicePollStatus, GitHubDeviceFlow};
use stow::profile::{BackendConfig, VaultProfile};
use stow::{Cursor, Entry, LocalStore, MemoryStore, Policy, PutOutcome, RetryLayer, Scope, Vault};

use crate::protocol::{RpcError, RpcRequest, RpcResponse, JSONRPC_VERSION};

pub const PROTOCOL_VERSION: u32 = 2;

/// Scope selector accepted by v2 RPC methods:
/// - string: `"zoet"` or `"zoet/playlists"`
/// - array: `["zoet", "playlists"]`
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ScopeParam {
    Single(String),
    Segments(Vec<String>),
}

impl ScopeParam {
    fn into_segments(self) -> Vec<String> {
        match self {
            Self::Single(s) => s
                .split('/')
                .map(str::trim)
                .filter(|seg| !seg.is_empty())
                .map(String::from)
                .collect(),
            Self::Segments(v) => v,
        }
    }
}

struct UnlockedSession {
    vault: Vault,
    open_scopes: BTreeSet<String>,
}

impl UnlockedSession {
    fn resolve_scope(&mut self, segments: &[String]) -> Result<Scope, RpcError> {
        let Some((first, rest)) = segments.split_first() else {
            return Err(RpcError::invalid_params("scope must not be empty"));
        };
        let mut scope = self.vault.scope(first);
        for seg in rest {
            scope = scope.scope(seg);
        }
        let path = scope.path().map_err(RpcError::from_stow)?;
        self.open_scopes.insert(path);
        Ok(scope)
    }
}

struct SessionState {
    vault_path: Option<PathBuf>,
    default_scope: Option<String>,
    unlocked: Option<UnlockedSession>,
}

pub struct SidecarService {
    state: Mutex<SessionState>,
    shutdown: Arc<AtomicBool>,
}

impl SidecarService {
    pub fn new(vault_path: Option<PathBuf>, default_scope: Option<String>) -> Self {
        Self {
            state: Mutex::new(SessionState {
                vault_path,
                default_scope,
                unlocked: None,
            }),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub fn trigger_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Attempts to unlock the configured vault at startup (e.g., via `--passphrase-env`).
    pub fn unlock_at_startup(&self, passphrase: Option<&str>) -> Result<(), RpcError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let path = resolve_vault_path(st.vault_path.as_ref());
        let profile = VaultProfile::load_from(&path).map_err(RpcError::from_stow)?;
        let vault = open_vault_with_defaults(profile, passphrase)?;
        st.unlocked = Some(UnlockedSession {
            vault,
            open_scopes: BTreeSet::new(),
        });
        Ok(())
    }

    pub fn handle_raw(&self, raw: &str) -> RpcResponse {
        let req: RpcRequest = match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(e) => return RpcResponse::err(Value::Null, RpcError::parse_error(e.to_string())),
        };
        self.handle_request(req)
    }

    pub fn handle_request(&self, req: RpcRequest) -> RpcResponse {
        if let Some(ref v) = req.jsonrpc {
            if v != JSONRPC_VERSION {
                return RpcResponse::err(
                    req.id,
                    RpcError::invalid_request(format!("unsupported jsonrpc version: {v}")),
                );
            }
        }
        let id = req.id;
        match self.dispatch(&req.method, req.params) {
            Ok(result) => RpcResponse::ok(id, result),
            Err(err) => RpcResponse::err(id, err),
        }
    }

    fn dispatch(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        match method {
            // Lifecycle
            "ping" => Ok(json!({
                "pong": true,
                "protocol_version": PROTOCOL_VERSION,
                "version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
            })),
            "status" => self.handle_status(),
            "shutdown" => {
                self.trigger_shutdown();
                Ok(json!({ "shutting_down": true }))
            }

            // Vault / Session
            "vault.discover" => self.handle_vault_discover(params),
            "vault.open" | "vault.unlock" => self.handle_vault_open(params),
            "vault.lock" => {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.unlocked = None;
                Ok(json!({ "locked": true }))
            }

            // Onboarding
            "onboard.local" => self.handle_onboard_local(params),
            "onboard.github.start" => self.handle_onboard_github_start(params),
            "onboard.github.poll" => self.handle_onboard_github_poll(params),
            "onboard.github.provision" => self.handle_onboard_github_provision(params),
            "onboard.r2.token_url" => Ok(json!({ "url": cloudflare_r2_token_url() })),
            "onboard.r2.provision" => self.handle_onboard_r2_provision(params),

            // Unified Collection verbs
            "collection.get" => self.handle_collection_get(params),
            "collection.put" => self.handle_collection_put(params),
            "collection.delete" => self.handle_collection_delete(params),
            "collection.list" => self.handle_collection_list(params),
            "collection.sync" => self.handle_collection_sync(params),

            // Content-addressed Blobs
            "blobs.put" => self.handle_blobs_put(params),
            "blobs.get" => self.handle_blobs_get(params),
            "blobs.exists" => self.handle_blobs_exists(params),
            "blobs.delete" => self.handle_blobs_delete(params),
            "blobs.list" => self.handle_blobs_list(params),

            other => Err(RpcError::method_not_found(other)),
        }
    }

    fn handle_status(&self) -> Result<Value, RpcError> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let path = resolve_vault_path(st.vault_path.as_ref());
        let configured = path.is_file();
        if let Some(ref sess) = st.unlocked {
            let open_scopes: Vec<&str> = sess.open_scopes.iter().map(String::as_str).collect();
            Ok(json!({
                "protocol_version": PROTOCOL_VERSION,
                "vault_configured": configured,
                "vault_path": path.display().to_string(),
                "unlocked": true,
                "default_scope": st.default_scope,
                "open_scopes": open_scopes,
                "profile": summarize_profile(sess.vault.profile()),
            }))
        } else {
            Ok(json!({
                "protocol_version": PROTOCOL_VERSION,
                "vault_configured": configured,
                "vault_path": path.display().to_string(),
                "unlocked": false,
                "default_scope": st.default_scope,
                "open_scopes": [],
                "profile": Value::Null,
            }))
        }
    }

    fn handle_vault_discover(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            vault_path: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let path = p
            .vault_path
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_vault_path(st.vault_path.as_ref()));
        drop(st);
        if !path.is_file() {
            return Ok(json!({
                "configured": false,
                "path": path.display().to_string(),
                "profile": Value::Null,
            }));
        }
        let profile = VaultProfile::load_from(&path).map_err(RpcError::from_stow)?;
        Ok(json!({
            "configured": true,
            "path": path.display().to_string(),
            "profile": summarize_profile(&profile),
        }))
    }

    fn handle_vault_open(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            passphrase: Option<String>,
            vault_path: Option<String>,
            default_scope: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        let (path, default_scope) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(vp) = p.vault_path {
                st.vault_path = Some(PathBuf::from(vp));
            }
            if let Some(scope) = p.default_scope {
                st.default_scope = Some(scope);
            }
            (
                resolve_vault_path(st.vault_path.as_ref()),
                st.default_scope.clone(),
            )
        };

        if !path.is_file() {
            return Err(RpcError::from_stow(stow::error::Error::VaultNotConfigured(
                path.display().to_string(),
            )));
        }
        let profile = VaultProfile::load_from(&path).map_err(RpcError::from_stow)?;
        let vault = open_vault_with_defaults(profile.clone(), p.passphrase.as_deref())?;

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.unlocked = Some(UnlockedSession {
            vault,
            open_scopes: BTreeSet::new(),
        });
        Ok(json!({
            "protocol_version": PROTOCOL_VERSION,
            "unlocked": true,
            "vault_path": path.display().to_string(),
            "default_scope": default_scope,
            "profile": summarize_profile(&profile),
        }))
    }

    fn handle_onboard_local(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            root: String,
            passphrase: Option<String>,
            #[serde(default = "default_true")]
            save_as_default: bool,
            #[serde(default = "default_true")]
            auto_unlock: bool,
        }
        let p: Params = parse_params(params)?;
        let mut builder = Vault::onboard().local(p.root);
        if let Some(ref pass) = p.passphrase {
            builder = builder.passphrase(pass);
        }
        let profile = builder.build_profile().map_err(RpcError::from_stow)?;
        self.finalize_provisioned_profile(
            profile,
            p.passphrase.as_deref(),
            p.save_as_default,
            p.auto_unlock,
        )
    }

    fn handle_onboard_github_start(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            client_id: String,
        }
        let p: Params = parse_params(params)?;
        let challenge = GitHubDeviceFlow::start(&p.client_id).map_err(RpcError::from_stow)?;
        serde_json::to_value(challenge).map_err(|e| RpcError::invalid_params(e.to_string()))
    }

    fn handle_onboard_github_poll(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            client_id: String,
            device_code: String,
        }
        let p: Params = parse_params(params)?;
        let status =
            GitHubDeviceFlow::poll(&p.client_id, &p.device_code).map_err(RpcError::from_stow)?;
        match status {
            DevicePollStatus::Pending => Ok(json!({ "status": "pending" })),
            DevicePollStatus::SlowDown => Ok(json!({ "status": "slow_down" })),
            DevicePollStatus::Authorized { access_token } => {
                Ok(json!({ "status": "authorized", "access_token": access_token }))
            }
        }
    }

    fn handle_onboard_github_provision(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            token: String,
            repo_name: String,
            passphrase: Option<String>,
            #[serde(default = "default_true")]
            save_as_default: bool,
            #[serde(default = "default_true")]
            auto_unlock: bool,
        }
        let p: Params = parse_params(params)?;
        let mut builder = Vault::onboard().github(&p.token).repo(&p.repo_name);
        if let Some(ref pass) = p.passphrase {
            builder = builder.passphrase(pass);
        }
        let profile = builder.build_profile().map_err(RpcError::from_stow)?;
        self.finalize_provisioned_profile(
            profile,
            p.passphrase.as_deref(),
            p.save_as_default,
            p.auto_unlock,
        )
    }

    fn handle_onboard_r2_provision(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            cf_api_token: String,
            bucket_name: String,
            r2_access_key_id: String,
            r2_secret_access_key: String,
            passphrase: Option<String>,
            #[serde(default = "default_true")]
            save_as_default: bool,
            #[serde(default = "default_true")]
            auto_unlock: bool,
        }
        let p: Params = parse_params(params)?;
        let mut builder = Vault::onboard()
            .cloudflare_r2(
                &p.cf_api_token,
                &p.r2_access_key_id,
                &p.r2_secret_access_key,
            )
            .bucket(&p.bucket_name);
        if let Some(ref pass) = p.passphrase {
            builder = builder.passphrase(pass);
        }
        let profile = builder.build_profile().map_err(RpcError::from_stow)?;
        self.finalize_provisioned_profile(
            profile,
            p.passphrase.as_deref(),
            p.save_as_default,
            p.auto_unlock,
        )
    }

    fn finalize_provisioned_profile(
        &self,
        profile: VaultProfile,
        passphrase: Option<&str>,
        save_as_default: bool,
        auto_unlock: bool,
    ) -> Result<Value, RpcError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let saved_path = if save_as_default {
            let path = resolve_vault_path(st.vault_path.as_ref());
            profile.save_to(&path).map_err(RpcError::from_stow)?;
            Some(path.display().to_string())
        } else {
            None
        };
        let mut unlocked = false;
        if auto_unlock {
            let vault = open_vault_with_defaults(profile.clone(), passphrase)?;
            st.unlocked = Some(UnlockedSession {
                vault,
                open_scopes: BTreeSet::new(),
            });
            unlocked = true;
        }
        Ok(json!({
            "saved_path": saved_path,
            "unlocked": unlocked,
            "profile": summarize_profile(&profile),
        }))
    }

    /// Resolves a `Scope` and releases the session `Mutex` immediately so all
    /// subsequent storage / network I/O executes concurrently across requests.
    fn acquire_scope(&self, scope_param: Option<ScopeParam>) -> Result<Scope, RpcError> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let segments = match scope_param {
            Some(sp) => sp.into_segments(),
            None => match st.default_scope.as_deref() {
                Some(s) => ScopeParam::Single(s.to_string()).into_segments(),
                None => {
                    return Err(RpcError::invalid_params(
                        "missing scope (pass params.scope or start with --app)",
                    ));
                }
            },
        };
        let sess = st.unlocked.as_mut().ok_or_else(RpcError::vault_locked)?;
        sess.resolve_scope(&segments)
    }

    // ---- Collection (v2) ----

    fn handle_collection_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            collection: String,
            key: String,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let entry = scope
            .collection::<Value>(&p.collection)
            .get(&p.key)
            .map_err(RpcError::from_stow)?;
        match entry {
            Some(e) => Ok(json!({
                "found": true,
                "entry": e,
            })),
            None => Ok(json!({
                "found": false,
                "entry": Value::Null,
            })),
        }
    }

    fn handle_collection_put(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            collection: String,
            key: String,
            value: Value,
            policy: Option<String>,
            if_rev: Option<u64>,
            updated_at_ms: Option<u64>,
        }
        let p: Params = parse_params(params)?;
        let policy = parse_policy(p.policy.as_deref())?;
        let scope = self.acquire_scope(p.scope)?;
        let col = scope.collection::<Value>(&p.collection).with_policy(policy);
        let mut req = col.put(&p.key, &p.value);
        if let Some(rev) = p.if_rev {
            req = req.if_rev(rev);
        }
        if let Some(ts) = p.updated_at_ms {
            req = req.timestamp(ts);
        }
        let outcome = req.send().map_err(RpcError::from_stow)?;
        match outcome {
            PutOutcome::Saved(entry) => Ok(json!({
                "outcome": "saved",
                "entry": entry,
            })),
            PutOutcome::Skipped { remote } => Ok(json!({
                "outcome": "skipped",
                "remote": remote,
            })),
            PutOutcome::Conflict {
                remote,
                conflict_entry,
            } => Ok(json!({
                "outcome": "conflict",
                "remote": remote,
                "conflict_entry": conflict_entry,
            })),
        }
    }

    fn handle_collection_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            collection: String,
            key: String,
            updated_at_ms: Option<u64>,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let col = scope.collection::<Value>(&p.collection);
        match p.updated_at_ms {
            Some(ts) => col.delete_at(&p.key, ts).map_err(RpcError::from_stow)?,
            None => col.delete(&p.key).map_err(RpcError::from_stow)?,
        }
        Ok(json!({ "key": p.key, "deleted": true }))
    }

    fn handle_collection_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            collection: String,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let entries = scope
            .collection::<Value>(&p.collection)
            .list()
            .map_err(RpcError::from_stow)?;
        Ok(json!({ "entries": entries }))
    }

    fn handle_collection_sync(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            collection: String,
            policy: Option<String>,
            #[serde(default)]
            local: BTreeMap<String, Entry<Value>>,
            cursor: Option<String>,
        }
        let p: Params = parse_params(params)?;
        let policy = parse_policy(p.policy.as_deref())?;
        let scope = self.acquire_scope(p.scope)?;
        let mut store = MemoryStore::new();
        for entry in p.local.into_values() {
            store.insert(entry);
        }
        if let Some(cur) = p.cursor {
            store.set_cursor(Cursor(cur)).map_err(RpcError::from_stow)?;
        }
        let report = scope
            .collection::<Value>(&p.collection)
            .with_policy(policy)
            .sync(&mut store)
            .map_err(RpcError::from_stow)?;
        let merged: BTreeMap<String, Entry<Value>> = store
            .list()
            .map_err(RpcError::from_stow)?
            .into_iter()
            .map(|e| (e.key.clone(), e))
            .collect();
        let next_cursor = store.cursor().map_err(RpcError::from_stow)?.map(|c| c.0);
        Ok(json!({
            "report": report,
            "merged": merged,
            "cursor": next_cursor,
        }))
    }

    // ---- Blobs ----

    fn handle_blobs_put(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            data_b64: String,
        }
        let p: Params = parse_params(params)?;
        let data = B64
            .decode(&p.data_b64)
            .map_err(|e| RpcError::invalid_params(format!("invalid data_b64: {e}")))?;
        let scope = self.acquire_scope(p.scope)?;
        let hash = scope.blobs().put(&data).map_err(RpcError::from_stow)?;
        Ok(json!({ "hash": hash }))
    }

    fn handle_blobs_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let data = scope.blobs().get(&p.hash).map_err(RpcError::from_stow)?;
        Ok(json!({
            "found": data.is_some(),
            "data_b64": data.map(|b| B64.encode(b)),
        }))
    }

    fn handle_blobs_exists(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let exists = scope.blobs().exists(&p.hash).map_err(RpcError::from_stow)?;
        Ok(json!({ "exists": exists }))
    }

    fn handle_blobs_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        scope.blobs().delete(&p.hash).map_err(RpcError::from_stow)?;
        Ok(json!({ "deleted": true }))
    }

    fn handle_blobs_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            scope: Option<ScopeParam>,
        }
        let p: Params = parse_optional_params(params)?;
        let scope = self.acquire_scope(p.scope)?;
        let hashes = scope.blobs().list().map_err(RpcError::from_stow)?;
        Ok(json!({ "hashes": hashes }))
    }
}

fn open_vault_with_defaults(
    profile: VaultProfile,
    passphrase: Option<&str>,
) -> Result<Vault, RpcError> {
    let mut builder = Vault::builder()
        .profile(profile)
        .layer(RetryLayer::default());
    if let Some(pass) = passphrase {
        builder = builder.passphrase(pass);
    }
    builder.open().map_err(RpcError::from_stow)
}

fn parse_policy(raw: Option<&str>) -> Result<Policy<Value>, RpcError> {
    match raw.unwrap_or("lww") {
        "lww" => Ok(Policy::Lww),
        "keep_both" => Ok(Policy::KeepBoth),
        "fail" => Ok(Policy::Fail),
        other => Err(RpcError::invalid_params(format!(
            "unsupported policy: {other} (expected lww, keep_both, or fail)"
        ))),
    }
}

fn default_true() -> bool {
    true
}

fn resolve_vault_path(override_path: Option<&PathBuf>) -> PathBuf {
    override_path
        .cloned()
        .unwrap_or_else(VaultProfile::default_path)
}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, RpcError> {
    serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))
}

fn parse_optional_params<T: Default + for<'de> Deserialize<'de>>(
    params: Value,
) -> Result<T, RpcError> {
    if params.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))
}

/// Returns a secret-free summary of a `VaultProfile` safe to expose over RPC.
fn summarize_profile(profile: &VaultProfile) -> Value {
    let (backend_type, backend_target) = match &profile.backend {
        BackendConfig::S3 {
            endpoint, bucket, ..
        } => ("s3", format!("{endpoint}/{bucket}")),
        BackendConfig::Github {
            owner,
            repo,
            branch,
            ..
        } => ("github", format!("{owner}/{repo}@{branch}")),
        BackendConfig::Local { root } => ("local", root.clone()),
    };
    json!({
        "version": profile.version,
        "vault_id": profile.vault_id,
        "device_id": profile.device_id,
        "backend_type": backend_type,
        "backend_target": backend_target,
        "encrypted": profile.encryption.mode != "none",
    })
}
