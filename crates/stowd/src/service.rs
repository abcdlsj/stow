use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use stow::onboard::{cloudflare_r2_token_url, DevicePollStatus, GitHubDeviceFlow};
use stow::profile::{BackendConfig, VaultProfile};
use stow::{Entry, LocalStore, MemoryStore, PutOutcome, Scope, Vault};

use crate::protocol::{RpcError, RpcRequest, RpcResponse, JSONRPC_VERSION};

struct UnlockedSession {
    vault: Vault,
    open_apps: BTreeSet<String>,
}

impl UnlockedSession {
    fn scope(&mut self, app_id: &str) -> Result<Scope, RpcError> {
        let scope = self.vault.scope(app_id);
        // Validate app_id eagerly so invalid scope names fail immediately.
        scope.path().map_err(RpcError::from_stow)?;
        self.open_apps.insert(app_id.to_string());
        Ok(scope)
    }
}

struct SessionState {
    vault_path: Option<PathBuf>,
    default_app_id: Option<String>,
    unlocked: Option<UnlockedSession>,
}

pub struct SidecarService {
    state: Mutex<SessionState>,
    shutdown: Arc<AtomicBool>,
}

impl SidecarService {
    pub fn new(vault_path: Option<PathBuf>, default_app_id: Option<String>) -> Self {
        Self {
            state: Mutex::new(SessionState {
                vault_path,
                default_app_id,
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
        let mut st = self.state.lock().unwrap();
        let path = resolve_vault_path(st.vault_path.as_ref());
        let profile = VaultProfile::load_from(&path).map_err(RpcError::from_stow)?;
        let mut builder = Vault::builder().profile(profile);
        if let Some(pass) = passphrase {
            builder = builder.passphrase(pass);
        }
        let vault = builder.open().map_err(RpcError::from_stow)?;
        st.unlocked = Some(UnlockedSession {
            vault,
            open_apps: BTreeSet::new(),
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
                let mut st = self.state.lock().unwrap();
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

            // KV
            "kv.get" => self.handle_kv_get(params),
            "kv.set" => self.handle_kv_set(params),
            "kv.delete" => self.handle_kv_delete(params),
            "kv.list" => self.handle_kv_list(params),
            "kv.sync_map" => self.handle_kv_sync_map(params),

            // Docs
            "docs.get" => self.handle_docs_get(params),
            "docs.put" => self.handle_docs_put(params),
            "docs.put_checked" => self.handle_docs_put_checked(params),
            "docs.delete" => self.handle_docs_delete(params),
            "docs.list" => self.handle_docs_list(params),

            // Blobs
            "blobs.put" => self.handle_blobs_put(params),
            "blobs.get" => self.handle_blobs_get(params),
            "blobs.exists" => self.handle_blobs_exists(params),
            "blobs.delete" => self.handle_blobs_delete(params),

            other => Err(RpcError::method_not_found(other)),
        }
    }

    fn handle_status(&self) -> Result<Value, RpcError> {
        let st = self.state.lock().unwrap();
        let path = resolve_vault_path(st.vault_path.as_ref());
        let configured = path.is_file();
        if let Some(ref sess) = st.unlocked {
            let open_apps: Vec<&str> = sess.open_apps.iter().map(String::as_str).collect();
            Ok(json!({
                "vault_configured": configured,
                "vault_path": path.display().to_string(),
                "unlocked": true,
                "default_app_id": st.default_app_id,
                "open_apps": open_apps,
                "profile": summarize_profile(sess.vault.profile()),
            }))
        } else {
            Ok(json!({
                "vault_configured": configured,
                "vault_path": path.display().to_string(),
                "unlocked": false,
                "default_app_id": st.default_app_id,
                "open_apps": [],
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
        let st = self.state.lock().unwrap();
        let path = p
            .vault_path
            .map(PathBuf::from)
            .unwrap_or_else(|| resolve_vault_path(st.vault_path.as_ref()));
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
            default_app_id: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        let mut st = self.state.lock().unwrap();
        if let Some(vp) = p.vault_path {
            st.vault_path = Some(PathBuf::from(vp));
        }
        if let Some(app_id) = p.default_app_id {
            st.default_app_id = Some(app_id);
        }
        let path = resolve_vault_path(st.vault_path.as_ref());
        if !path.is_file() {
            return Err(RpcError::from_stow(stow::error::Error::VaultNotConfigured(
                path.display().to_string(),
            )));
        }
        let profile = VaultProfile::load_from(&path).map_err(RpcError::from_stow)?;
        let mut builder = Vault::builder().profile(profile.clone());
        if let Some(pass) = p.passphrase {
            builder = builder.passphrase(pass);
        }
        let vault = builder.open().map_err(RpcError::from_stow)?;
        st.unlocked = Some(UnlockedSession {
            vault,
            open_apps: BTreeSet::new(),
        });
        Ok(json!({
            "unlocked": true,
            "vault_path": path.display().to_string(),
            "default_app_id": st.default_app_id,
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
        let mut st = self.state.lock().unwrap();
        let saved_path = if save_as_default {
            let path = resolve_vault_path(st.vault_path.as_ref());
            profile.save_to(&path).map_err(RpcError::from_stow)?;
            Some(path.display().to_string())
        } else {
            None
        };
        let mut unlocked = false;
        if auto_unlock {
            let mut builder = Vault::builder().profile(profile.clone());
            if let Some(pass) = passphrase {
                builder = builder.passphrase(pass);
            }
            let vault = builder.open().map_err(RpcError::from_stow)?;
            st.unlocked = Some(UnlockedSession {
                vault,
                open_apps: BTreeSet::new(),
            });
            unlocked = true;
        }
        Ok(json!({
            "saved_path": saved_path,
            "unlocked": unlocked,
            "profile": summarize_profile(&profile),
        }))
    }

    fn with_scope<F, T>(&self, app_id_param: Option<String>, f: F) -> Result<T, RpcError>
    where
        F: FnOnce(&Scope) -> Result<T, RpcError>,
    {
        let mut st = self.state.lock().unwrap();
        let app_id = app_id_param
            .or_else(|| st.default_app_id.clone())
            .ok_or_else(|| {
                RpcError::invalid_params("missing app_id (pass params.app_id or start with --app)")
            })?;
        let sess = st.unlocked.as_mut().ok_or_else(RpcError::vault_locked)?;
        let scope = sess.scope(&app_id)?;
        f(&scope)
    }

    // ---- KV (bridged onto Collection<Value>("kv") until Step 2 RPC v2) ----

    fn handle_kv_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            key: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let rec = s
                .collection::<Value>("kv")
                .lww()
                .get(&p.key)
                .map_err(RpcError::from_stow)?;
            match rec {
                Some(r) => Ok(json!({
                    "found": true,
                    "value": r.value,
                    "record": r,
                })),
                None => Ok(json!({
                    "found": false,
                    "value": Value::Null,
                    "record": Value::Null,
                })),
            }
        })
    }

    fn handle_kv_set(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            key: String,
            value: Value,
            updated_at_ms: Option<u64>,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let col = s.collection::<Value>("kv").lww();
            let mut req = col.put(&p.key, &p.value);
            if let Some(ts) = p.updated_at_ms {
                req = req.timestamp(ts);
            }
            let outcome = req.send().map_err(RpcError::from_stow)?;
            serde_json::to_value(outcome.entry())
                .map_err(|e| RpcError::invalid_params(e.to_string()))
        })
    }

    fn handle_kv_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            key: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            s.collection::<Value>("kv")
                .delete(&p.key)
                .map_err(RpcError::from_stow)?;
            Ok(json!({ "key": p.key, "deleted": true }))
        })
    }

    fn handle_kv_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            app_id: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        self.with_scope(p.app_id, |s| {
            let records = s
                .collection::<Value>("kv")
                .list()
                .map_err(RpcError::from_stow)?;
            Ok(json!({ "records": records }))
        })
    }

    fn handle_kv_sync_map(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            #[serde(default)]
            local: BTreeMap<String, Entry<Value>>,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let mut store = MemoryStore::new();
            for entry in p.local.into_values() {
                store.insert(entry);
            }
            let report = s
                .collection::<Value>("kv")
                .lww()
                .sync(&mut store)
                .map_err(RpcError::from_stow)?;
            let merged: BTreeMap<String, Entry<Value>> = store
                .list()
                .map_err(RpcError::from_stow)?
                .into_iter()
                .map(|e| (e.key.clone(), e))
                .collect();
            Ok(json!({
                "report": report,
                "merged": merged,
            }))
        })
    }

    // ---- Docs (bridged onto Collection<Value>("docs").keep_both() until Step 2 RPC v2) ----

    fn handle_docs_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            id: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let entry = s
                .collection::<Value>("docs")
                .get(&p.id)
                .map_err(RpcError::from_stow)?;
            let doc = entry.map(entry_to_legacy_doc_json);
            Ok(json!({
                "found": doc.is_some(),
                "doc": doc,
            }))
        })
    }

    fn handle_docs_put(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            id: String,
            content_b64: Option<String>,
            content_utf8: Option<String>,
            content_type: Option<String>,
        }
        let p: Params = parse_params(params)?;
        let (bytes, ct) = decode_doc_content(p.content_b64, p.content_utf8, p.content_type)?;
        let payload = json!({
            "content_type": ct,
            "content_b64": B64.encode(&bytes),
        });
        self.with_scope(p.app_id, |s| {
            let outcome = s
                .collection::<Value>("docs")
                .keep_both()
                .put(&p.id, &payload)
                .send()
                .map_err(RpcError::from_stow)?;
            Ok(entry_to_legacy_doc_json(outcome.entry().clone()))
        })
    }

    fn handle_docs_put_checked(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            id: String,
            base_rev: u64,
            content_b64: Option<String>,
            content_utf8: Option<String>,
            content_type: Option<String>,
        }
        let p: Params = parse_params(params)?;
        let (bytes, ct) = decode_doc_content(p.content_b64, p.content_utf8, p.content_type)?;
        let payload = json!({
            "content_type": ct,
            "content_b64": B64.encode(&bytes),
        });
        self.with_scope(p.app_id, |s| {
            let outcome = s
                .collection::<Value>("docs")
                .keep_both()
                .put(&p.id, &payload)
                .if_rev(p.base_rev)
                .send()
                .map_err(RpcError::from_stow)?;
            match outcome {
                PutOutcome::Saved(entry) | PutOutcome::Skipped { remote: entry } => Ok(json!({
                    "outcome": "saved",
                    "doc": entry_to_legacy_doc_json(entry),
                })),
                PutOutcome::Conflict {
                    remote,
                    conflict_entry,
                } => Ok(json!({
                    "outcome": "conflict",
                    "remote": entry_to_legacy_doc_json(remote),
                    "conflict_doc": entry_to_legacy_doc_json(conflict_entry),
                })),
            }
        })
    }

    fn handle_docs_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            id: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            s.collection::<Value>("docs")
                .delete(&p.id)
                .map_err(RpcError::from_stow)?;
            Ok(json!({ "deleted": true }))
        })
    }

    fn handle_docs_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            app_id: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        self.with_scope(p.app_id, |s| {
            let ids: Vec<String> = s
                .collection::<Value>("docs")
                .list()
                .map_err(RpcError::from_stow)?
                .into_iter()
                .map(|e| e.key)
                .collect();
            Ok(json!({ "ids": ids }))
        })
    }

    // ---- Blobs ----

    fn handle_blobs_put(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            data_b64: String,
        }
        let p: Params = parse_params(params)?;
        let data = B64
            .decode(&p.data_b64)
            .map_err(|e| RpcError::invalid_params(format!("invalid data_b64: {e}")))?;
        self.with_scope(p.app_id, |s| {
            let hash = s.blobs().put(&data).map_err(RpcError::from_stow)?;
            Ok(json!({ "hash": hash }))
        })
    }

    fn handle_blobs_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let data = s.blobs().get(&p.hash).map_err(RpcError::from_stow)?;
            Ok(json!({
                "found": data.is_some(),
                "data_b64": data.map(|b| B64.encode(b)),
            }))
        })
    }

    fn handle_blobs_exists(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            let exists = s.blobs().exists(&p.hash).map_err(RpcError::from_stow)?;
            Ok(json!({ "exists": exists }))
        })
    }

    fn handle_blobs_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            hash: String,
        }
        let p: Params = parse_params(params)?;
        self.with_scope(p.app_id, |s| {
            s.blobs().delete(&p.hash).map_err(RpcError::from_stow)?;
            Ok(json!({ "deleted": true }))
        })
    }
}

fn entry_to_legacy_doc_json(entry: Entry<Value>) -> Value {
    let content_type = entry
        .value
        .get("content_type")
        .and_then(Value::as_str)
        .unwrap_or("text/plain; charset=utf-8")
        .to_string();
    let content_b64 = entry
        .value
        .get("content_b64")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| match &entry.value {
            Value::String(s) => B64.encode(s.as_bytes()),
            other => B64.encode(other.to_string().as_bytes()),
        });
    json!({
        "id": entry.key,
        "rev": entry.rev,
        "updated_at_ms": entry.updated_at_ms,
        "device_id": entry.device_id,
        "content_type": content_type,
        "content_b64": content_b64,
    })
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

fn decode_doc_content(
    content_b64: Option<String>,
    content_utf8: Option<String>,
    content_type: Option<String>,
) -> Result<(Vec<u8>, String), RpcError> {
    match (content_b64, content_utf8) {
        (Some(b64), None) => {
            let bytes = B64
                .decode(&b64)
                .map_err(|e| RpcError::invalid_params(format!("invalid content_b64: {e}")))?;
            let ct = content_type.unwrap_or_else(|| "application/octet-stream".to_string());
            Ok((bytes, ct))
        }
        (None, Some(utf8)) => {
            let ct = content_type.unwrap_or_else(|| "text/plain; charset=utf-8".to_string());
            Ok((utf8.into_bytes(), ct))
        }
        (Some(_), Some(_)) => Err(RpcError::invalid_params(
            "provide either content_b64 or content_utf8, not both",
        )),
        (None, None) => Err(RpcError::invalid_params(
            "missing document content (provide content_b64 or content_utf8)",
        )),
    }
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
        "encrypted": profile.encryption.mode != "none" && !profile.encryption.mode.is_empty(),
        "encryption_mode": profile.encryption.mode,
    })
}
