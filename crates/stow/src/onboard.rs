use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{Error, Result};
use crate::profile::{BackendConfig, EncryptionConfig, VaultProfile};
use crate::vault::Vault;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubDeviceChallenge {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePollStatus {
    Pending,
    SlowDown,
    Authorized { access_token: String },
}

/// Entry point for zero-config vault provisioning (`Vault::onboard()`).
#[derive(Debug, Default)]
pub struct OnboardBuilder;

impl OnboardBuilder {
    pub fn new() -> Self {
        Self
    }

    /// Provisions a local-directory vault (useful for local-folder sync or tests).
    pub fn local(self, root: impl AsRef<std::path::Path>) -> LocalOnboardBuilder {
        LocalOnboardBuilder {
            root: root.as_ref().to_string_lossy().into_owned(),
            passphrase: None,
            device_id: None,
        }
    }

    /// Provisions a GitHub private repository vault using an OAuth or PAT token.
    pub fn github(self, token: impl Into<String>) -> GitHubOnboardBuilder {
        GitHubOnboardBuilder {
            token: token.into(),
            repo: "stow-vault".to_string(),
            passphrase: None,
            device_id: None,
        }
    }

    /// Provisions a Cloudflare R2 vault (auto-discovers account_id & creates bucket).
    pub fn cloudflare_r2(
        self,
        cf_api_token: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> R2OnboardBuilder {
        R2OnboardBuilder {
            cf_api_token: cf_api_token.into(),
            bucket: "stow-vault".to_string(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            passphrase: None,
            device_id: None,
        }
    }

    /// Starts GitHub OAuth Device Flow (`repo` scope).
    pub fn start_github_device_flow(&self, client_id: &str) -> Result<GitHubDeviceChallenge> {
        GitHubDeviceFlow::start(client_id)
    }

    /// Polls GitHub once for completion of a device flow challenge.
    pub fn poll_github_device_token(
        &self,
        client_id: &str,
        device_code: &str,
    ) -> Result<DevicePollStatus> {
        GitHubDeviceFlow::poll(client_id, device_code)
    }

    /// Returns a pre-filled Cloudflare dashboard link for creating an R2 API token.
    pub fn cloudflare_r2_token_url(&self) -> &'static str {
        cloudflare_r2_token_url()
    }
}

/// Builder for onboarding a local-directory vault.
pub struct LocalOnboardBuilder {
    root: String,
    passphrase: Option<String>,
    device_id: Option<String>,
}

impl LocalOnboardBuilder {
    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        let p = passphrase.into();
        if !p.is_empty() {
            self.passphrase = Some(p);
        }
        self
    }

    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    /// Builds the `VaultProfile` without saving it to disk.
    pub fn build_profile(self) -> Result<VaultProfile> {
        let encryption = build_encryption(self.passphrase.as_deref())?;
        let mut profile = VaultProfile::new(BackendConfig::Local { root: self.root }, encryption);
        if let Some(dev) = self.device_id {
            profile.device_id = dev;
        }
        Ok(profile)
    }

    /// Builds the profile in memory and immediately opens a `Vault`.
    pub fn open(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        open_from_onboard(profile, pass)
    }

    /// Saves the profile to the default vault path and opens a `Vault`.
    pub fn save_default(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_default()?;
        open_from_onboard(profile, pass)
    }

    /// Saves the profile to `path` and opens a `Vault`.
    pub fn save_to(self, path: impl AsRef<Path>) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_to(path.as_ref())?;
        open_from_onboard(profile, pass)
    }
}

/// Builder for onboarding a GitHub private repository vault.
pub struct GitHubOnboardBuilder {
    token: String,
    repo: String,
    passphrase: Option<String>,
    device_id: Option<String>,
}

impl GitHubOnboardBuilder {
    pub fn repo(mut self, repo_name: impl Into<String>) -> Self {
        self.repo = repo_name.into();
        self
    }

    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        let p = passphrase.into();
        if !p.is_empty() {
            self.passphrase = Some(p);
        }
        self
    }

    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    /// Auto-discovers GitHub username, creates the private repo if absent, and returns `VaultProfile`.
    pub fn build_profile(self) -> Result<VaultProfile> {
        #[derive(Deserialize)]
        struct GhUser {
            login: String,
        }
        #[derive(Deserialize)]
        struct GhRepo {
            default_branch: Option<String>,
        }

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("Bearer {}", self.token);

        let mut user_resp = agent
            .get("https://api.github.com/user")
            .header("Authorization", &auth)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let u_status = user_resp.status().as_u16();
        let u_body = user_resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&u_status) {
            return Err(Error::Http {
                status: u_status,
                message: u_body,
            });
        }
        let user: GhUser = serde_json::from_str(&u_body)?;

        let repo_url = format!("https://api.github.com/repos/{}/{}", user.login, self.repo);
        let mut check_resp = agent
            .get(&repo_url)
            .header("Authorization", &auth)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "stow-sdk")
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;

        let branch = if check_resp.status().as_u16() == 404 {
            let mut create_resp = agent
                .post("https://api.github.com/user/repos")
                .header("Authorization", &auth)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "stow-sdk")
                .send_json(json!({
                    "name": self.repo,
                    "private": true,
                    "auto_init": true,
                    "description": "Private Stow sync vault (auto-provisioned)",
                }))
                .map_err(|e| Error::Transport(e.to_string()))?;
            let c_status = create_resp.status().as_u16();
            let c_body = create_resp.body_mut().read_to_string().unwrap_or_default();
            if !(200..300).contains(&c_status) {
                return Err(Error::Http {
                    status: c_status,
                    message: c_body,
                });
            }
            let created: GhRepo = serde_json::from_str(&c_body)?;
            created.default_branch.unwrap_or_else(|| "main".to_string())
        } else {
            let body = check_resp.body_mut().read_to_string().unwrap_or_default();
            serde_json::from_str::<GhRepo>(&body)
                .ok()
                .and_then(|r| r.default_branch)
                .unwrap_or_else(|| "main".to_string())
        };

        let encryption = build_encryption(self.passphrase.as_deref())?;
        let mut profile = VaultProfile::new(
            BackendConfig::Github {
                owner: user.login,
                repo: self.repo,
                branch,
                token: self.token,
                prefix: String::new(),
            },
            encryption,
        );
        if let Some(dev) = self.device_id {
            profile.device_id = dev;
        }
        Ok(profile)
    }

    pub fn open(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        open_from_onboard(profile, pass)
    }

    pub fn save_default(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_default()?;
        open_from_onboard(profile, pass)
    }

    pub fn save_to(self, path: impl AsRef<Path>) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_to(path.as_ref())?;
        open_from_onboard(profile, pass)
    }
}

/// Builder for onboarding a Cloudflare R2 vault.
pub struct R2OnboardBuilder {
    cf_api_token: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
    passphrase: Option<String>,
    device_id: Option<String>,
}

impl R2OnboardBuilder {
    pub fn bucket(mut self, bucket_name: impl Into<String>) -> Self {
        self.bucket = bucket_name.into();
        self
    }

    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        let p = passphrase.into();
        if !p.is_empty() {
            self.passphrase = Some(p);
        }
        self
    }

    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    /// Auto-discovers Cloudflare `account_id`, creates the bucket if absent, and returns `VaultProfile`.
    pub fn build_profile(self) -> Result<VaultProfile> {
        #[derive(Deserialize)]
        struct CfAccountsResp {
            success: bool,
            result: Vec<CfAccount>,
        }
        #[derive(Deserialize)]
        struct CfAccount {
            id: String,
        }

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("Bearer {}", self.cf_api_token);

        let mut acc_resp = agent
            .get("https://api.cloudflare.com/client/v4/accounts?per_page=1")
            .header("Authorization", &auth)
            .call()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let a_status = acc_resp.status().as_u16();
        let a_body = acc_resp.body_mut().read_to_string().unwrap_or_default();
        if !(200..300).contains(&a_status) {
            return Err(Error::Http {
                status: a_status,
                message: a_body,
            });
        }
        let parsed: CfAccountsResp = serde_json::from_str(&a_body)?;
        if !parsed.success || parsed.result.is_empty() {
            return Err(Error::Transport(
                "cloudflare API token did not return any accessible account".into(),
            ));
        }
        let account_id = &parsed.result[0].id;

        let bucket_url =
            format!("https://api.cloudflare.com/client/v4/accounts/{account_id}/r2/buckets");
        let mut b_resp = agent
            .post(&bucket_url)
            .header("Authorization", &auth)
            .send_json(json!({ "name": self.bucket }))
            .map_err(|e| Error::Transport(e.to_string()))?;
        let b_status = b_resp.status().as_u16();
        if b_status != 409 && !(200..300).contains(&b_status) {
            let body = b_resp.body_mut().read_to_string().unwrap_or_default();
            return Err(Error::Http {
                status: b_status,
                message: body,
            });
        }

        let encryption = build_encryption(self.passphrase.as_deref())?;
        let mut profile = VaultProfile::new(
            BackendConfig::S3 {
                endpoint: format!("https://{account_id}.r2.cloudflarestorage.com"),
                region: "auto".to_string(),
                bucket: self.bucket,
                access_key_id: self.access_key_id,
                secret_access_key: self.secret_access_key,
                prefix: String::new(),
                path_style: true,
            },
            encryption,
        );
        if let Some(dev) = self.device_id {
            profile.device_id = dev;
        }
        Ok(profile)
    }

    pub fn open(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        open_from_onboard(profile, pass)
    }

    pub fn save_default(self) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_default()?;
        open_from_onboard(profile, pass)
    }

    pub fn save_to(self, path: impl AsRef<Path>) -> Result<Vault> {
        let pass = self.passphrase.clone();
        let profile = self.build_profile()?;
        profile.save_to(path.as_ref())?;
        open_from_onboard(profile, pass)
    }
}

/// GitHub OAuth Device Flow helper (`repo` scope).
pub struct GitHubDeviceFlow;

impl GitHubDeviceFlow {
    pub fn start(client_id: &str) -> Result<GitHubDeviceChallenge> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp = agent
            .post("https://github.com/login/device/code")
            .header("Accept", "application/json")
            .header("User-Agent", "stow-sdk")
            .send_json(json!({
                "client_id": client_id,
                "scope": "repo",
            }))
            .map_err(|e| Error::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        Ok(serde_json::from_str(&body)?)
    }

    pub fn poll(client_id: &str, device_code: &str) -> Result<DevicePollStatus> {
        #[derive(Deserialize)]
        struct TokenResp {
            access_token: Option<String>,
            error: Option<String>,
        }

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp = agent
            .post("https://github.com/login/oauth/access_token")
            .header("Accept", "application/json")
            .header("User-Agent", "stow-sdk")
            .send_json(json!({
                "client_id": client_id,
                "device_code": device_code,
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            }))
            .map_err(|e| Error::Transport(e.to_string()))?;

        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(Error::Http {
                status,
                message: body,
            });
        }
        let parsed: TokenResp = serde_json::from_str(&body)?;
        if let Some(tok) = parsed.access_token {
            return Ok(DevicePollStatus::Authorized { access_token: tok });
        }
        match parsed.error.as_deref() {
            Some("authorization_pending") => Ok(DevicePollStatus::Pending),
            Some("slow_down") => Ok(DevicePollStatus::SlowDown),
            Some(err) => Err(Error::Transport(format!("github device flow error: {err}"))),
            None => Err(Error::Transport(
                "unexpected empty github token response".into(),
            )),
        }
    }
}

/// Returns a pre-filled Cloudflare dashboard link so users can create an R2 API token in one click.
pub fn cloudflare_r2_token_url() -> &'static str {
    "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_r2%22%2C%22type%22%3A%22edit%22%7D%5D&name=Stow+Sync+Vault"
}

fn build_encryption(passphrase: Option<&str>) -> Result<EncryptionConfig> {
    match passphrase {
        Some(p) if !p.is_empty() => Ok(EncryptionConfig::from_passphrase(p)?.0),
        _ => Ok(EncryptionConfig::none()),
    }
}

fn open_from_onboard(profile: VaultProfile, passphrase: Option<String>) -> Result<Vault> {
    let mut b = Vault::builder().profile(profile);
    if let Some(p) = passphrase {
        b = b.passphrase(p);
    }
    b.open()
}
