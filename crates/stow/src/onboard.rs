use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{Error, Result};
use crate::profile::{BackendConfig, EncryptionConfig, VaultProfile};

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

/// Starts GitHub OAuth Device Flow (`repo` scope) so users sign in via browser
/// without manually generating a PAT or creating a repository.
pub fn start_github_device_flow(client_id: &str) -> Result<GitHubDeviceChallenge> {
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

/// Polls GitHub once for completion of a device flow challenge.
pub fn poll_github_device_token(client_id: &str, device_code: &str) -> Result<DevicePollStatus> {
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

/// Automatically resolves the GitHub username, creates a private vault repository
/// if it does not already exist, and saves the shared `VaultProfile`.
pub fn provision_github_vault(
    token: &str,
    repo_name: &str,
    passphrase: Option<&str>,
    save_as_default: bool,
) -> Result<VaultProfile> {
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
    let auth = format!("Bearer {token}");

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

    // Check if repo already exists; otherwise create private repo automatically.
    let repo_url = format!("https://api.github.com/repos/{}/{}", user.login, repo_name);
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
                "name": repo_name,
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

    let encryption = match passphrase {
        Some(p) if !p.is_empty() => EncryptionConfig::from_passphrase(p)?.0,
        _ => EncryptionConfig::none(),
    };
    let profile = VaultProfile::new(
        BackendConfig::Github {
            owner: user.login,
            repo: repo_name.to_string(),
            branch,
            token: token.to_string(),
            prefix: String::new(),
        },
        encryption,
    );
    if save_as_default {
        profile.save_default()?;
    }
    Ok(profile)
}

/// Returns a pre-filled Cloudflare dashboard link so users can create an R2 API token
/// in one click without manually hunting through Cloudflare permission menus.
pub fn cloudflare_r2_token_url() -> &'static str {
    "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_r2%22%2C%22type%22%3A%22edit%22%7D%5D&name=Stow+Sync+Vault"
}

/// Auto-discovers the user's Cloudflare `account_id`, creates the R2 bucket if absent,
/// and saves a ready-to-use `VaultProfile` for S3/R2 sync.
///
/// `r2_access_key_id` and `r2_secret_access_key` are the S3-compatible R2 credentials
/// (or pass the same Cloudflare R2 token ID + SHA-256 secret pair).
pub fn provision_cloudflare_r2(
    cf_api_token: &str,
    bucket_name: &str,
    r2_access_key_id: &str,
    r2_secret_access_key: &str,
    passphrase: Option<&str>,
    save_as_default: bool,
) -> Result<VaultProfile> {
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
    let auth = format!("Bearer {cf_api_token}");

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

    // Create bucket (409 means it already exists — treat as success).
    let bucket_url =
        format!("https://api.cloudflare.com/client/v4/accounts/{account_id}/r2/buckets");
    let mut b_resp = agent
        .post(&bucket_url)
        .header("Authorization", &auth)
        .send_json(json!({ "name": bucket_name }))
        .map_err(|e| Error::Transport(e.to_string()))?;
    let b_status = b_resp.status().as_u16();
    if b_status != 409 && !(200..300).contains(&b_status) {
        let body = b_resp.body_mut().read_to_string().unwrap_or_default();
        return Err(Error::Http {
            status: b_status,
            message: body,
        });
    }

    let encryption = match passphrase {
        Some(p) if !p.is_empty() => EncryptionConfig::from_passphrase(p)?.0,
        _ => EncryptionConfig::none(),
    };
    let profile = VaultProfile::new(
        BackendConfig::S3 {
            endpoint: format!("https://{account_id}.r2.cloudflarestorage.com"),
            region: "auto".to_string(),
            bucket: bucket_name.to_string(),
            access_key_id: r2_access_key_id.to_string(),
            secret_access_key: r2_secret_access_key.to_string(),
            prefix: String::new(),
            path_style: true,
        },
        encryption,
    );
    if save_as_default {
        profile.save_default()?;
    }
    Ok(profile)
}

/// Initializes a local-directory VaultProfile (useful for local-folder sync or tests).
pub fn init_local_vault(
    root: impl Into<String>,
    passphrase: Option<&str>,
    save_as_default: bool,
) -> Result<VaultProfile> {
    let encryption = match passphrase {
        Some(p) if !p.is_empty() => EncryptionConfig::from_passphrase(p)?.0,
        _ => EncryptionConfig::none(),
    };
    let profile = VaultProfile::new(BackendConfig::Local { root: root.into() }, encryption);
    if save_as_default {
        profile.save_default()?;
    }
    Ok(profile)
}
