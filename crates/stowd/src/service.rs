use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use stow::crypto::Cipher;
use stow::onboard::{
    cloudflare_r2_token_url, init_local_vault, poll_github_device_token, provision_cloudflare_r2,
    provision_github_vault, start_github_device_flow, DevicePollStatus,
};
use stow::profile::{BackendConfig, VaultProfile};
use stow::sync::doc::DocPutOutcome;
use stow::sync::kv::KvRecord;
use stow::Stow;

use crate::protocol::{RpcError, RpcRequest, RpcResponse, JSONRPC_VERSION};

struct UnlockedSession {
    profile: VaultProfile,
    cipher: Cipher,
    apps: HashMap<String, Stow>,
}

impl UnlockedSession {
    fn app(&mut self, app_id: &str) -> Result<&Stow, RpcError> {
        if !self.apps.contains_key(app_id) {
            let instance =
                Stow::open_with_cipher(app_id, self.profile.clone(), self.cipher.clone())
                    .map_err(RpcError::from_stow)?;
            self.apps.insert(app_id.to_string(), instance);
        }
        Ok(self.apps.get(app_id).expect("app just inserted"))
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
        let cipher = profile
            .encryption
            .unlock(passphrase)
            .map_err(RpcError::from_stow)?;
        st.unlocked = Some(UnlockedSession {
            profile,
            cipher,
            apps: HashMap::new(),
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
            let mut open_apps: Vec<&str> = sess.apps.keys().map(String::as_str).collect();
            open_apps.sort_unstable();
            Ok(json!({
                "vault_configured": configured,
                "vault_path": path.display().to_string(),
                "unlocked": true,
                "default_app_id": st.default_app_id,
                "open_apps": open_apps,
                "profile": summarize_profile(&sess.profile),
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
        let cipher = profile
            .encryption
            .unlock(p.passphrase.as_deref())
            .map_err(RpcError::from_stow)?;
        st.unlocked = Some(UnlockedSession {
            profile: profile.clone(),
            cipher,
            apps: HashMap::new(),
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
        let profile = init_local_vault(p.root, p.passphrase.as_deref(), false)
            .map_err(RpcError::from_stow)?;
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
        let challenge = start_github_device_flow(&p.client_id).map_err(RpcError::from_stow)?;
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
            poll_github_device_token(&p.client_id, &p.device_code).map_err(RpcError::from_stow)?;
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
        let profile =
            provision_github_vault(&p.token, &p.repo_name, p.passphrase.as_deref(), false)
                .map_err(RpcError::from_stow)?;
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
        let profile = provision_cloudflare_r2(
            &p.cf_api_token,
            &p.bucket_name,
            &p.r2_access_key_id,
            &p.r2_secret_access_key,
            p.passphrase.as_deref(),
            false,
        )
        .map_err(RpcError::from_stow)?;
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
            let cipher = profile
                .encryption
                .unlock(passphrase)
                .map_err(RpcError::from_stow)?;
            st.unlocked = Some(UnlockedSession {
                profile: profile.clone(),
                cipher,
                apps: HashMap::new(),
            });
            unlocked = true;
        }
        Ok(json!({
            "saved_path": saved_path,
            "unlocked": unlocked,
            "profile": summarize_profile(&profile),
        }))
    }

    fn with_app<F, T>(&self, app_id_param: Option<String>, f: F) -> Result<T, RpcError>
    where
        F: FnOnce(&Stow) -> Result<T, RpcError>,
    {
        let mut st = self.state.lock().unwrap();
        let app_id = app_id_param
            .or_else(|| st.default_app_id.clone())
            .ok_or_else(|| {
                RpcError::invalid_params("missing app_id (pass params.app_id or start with --app)")
            })?;
        let sess = st.unlocked.as_mut().ok_or_else(RpcError::vault_locked)?;
        let instance = sess.app(&app_id)?;
        f(instance)
    }

    // ---- KV ----

    fn handle_kv_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            key: String,
        }
        let p: Params = parse_params(params)?;
        self.with_app(p.app_id, |s| {
            let rec = s.kv().get_record(&p.key).map_err(RpcError::from_stow)?;
            match rec {
                Some(r) if !r.deleted => Ok(json!({
                    "found": true,
                    "value": r.value,
                    "record": r,
                })),
                Some(r) => Ok(json!({
                    "found": false,
                    "value": Value::Null,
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
        self.with_app(p.app_id, |s| {
            let rec = match p.updated_at_ms {
                Some(ts) => s.kv().set_with_timestamp(&p.key, &p.value, ts),
                None => s.kv().set(&p.key, &p.value),
            }
            .map_err(RpcError::from_stow)?;
            serde_json::to_value(rec).map_err(|e| RpcError::invalid_params(e.to_string()))
        })
    }

    fn handle_kv_delete(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            key: String,
        }
        let p: Params = parse_params(params)?;
        self.with_app(p.app_id, |s| {
            let rec = s.kv().delete(&p.key).map_err(RpcError::from_stow)?;
            serde_json::to_value(rec).map_err(|e| RpcError::invalid_params(e.to_string()))
        })
    }

    fn handle_kv_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            app_id: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        self.with_app(p.app_id, |s| {
            let records = s.kv().list().map_err(RpcError::from_stow)?;
            Ok(json!({ "records": records }))
        })
    }

    fn handle_kv_sync_map(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            #[serde(default)]
            local: BTreeMap<String, KvRecord>,
        }
        let mut p: Params = parse_params(params)?;
        self.with_app(p.app_id, |s| {
            let report = s.kv().sync_map(&mut p.local).map_err(RpcError::from_stow)?;
            Ok(json!({
                "report": report,
                "merged": p.local,
            }))
        })
    }

    // ---- Docs ----

    fn handle_docs_get(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Params {
            app_id: Option<String>,
            id: String,
        }
        let p: Params = parse_params(params)?;
        self.with_app(p.app_id, |s| {
            let doc = s.docs().get(&p.id).map_err(RpcError::from_stow)?;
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
        self.with_app(p.app_id, |s| {
            let doc = s
                .docs()
                .put(&p.id, &bytes, &ct)
                .map_err(RpcError::from_stow)?;
            serde_json::to_value(doc).map_err(|e| RpcError::invalid_params(e.to_string()))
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
        self.with_app(p.app_id, |s| {
            let outcome = s
                .docs()
                .put_checked(&p.id, p.base_rev, &bytes, &ct)
                .map_err(RpcError::from_stow)?;
            match outcome {
                DocPutOutcome::Saved(doc) => Ok(json!({
                    "outcome": "saved",
                    "doc": doc,
                })),
                DocPutOutcome::Conflict {
                    remote,
                    conflict_doc,
                } => Ok(json!({
                    "outcome": "conflict",
                    "remote": remote,
                    "conflict_doc": conflict_doc,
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
        self.with_app(p.app_id, |s| {
            s.docs().delete(&p.id).map_err(RpcError::from_stow)?;
            Ok(json!({ "deleted": true }))
        })
    }

    fn handle_docs_list(&self, params: Value) -> Result<Value, RpcError> {
        #[derive(Default, Deserialize)]
        struct Params {
            app_id: Option<String>,
        }
        let p: Params = parse_optional_params(params)?;
        self.with_app(p.app_id, |s| {
            let ids = s.docs().list_ids().map_err(RpcError::from_stow)?;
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
        self.with_app(p.app_id, |s| {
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
        self.with_app(p.app_id, |s| {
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
        self.with_app(p.app_id, |s| {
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
        self.with_app(p.app_id, |s| {
            s.blobs().delete(&p.hash).map_err(RpcError::from_stow)?;
            Ok(json!({ "deleted": true }))
        })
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
