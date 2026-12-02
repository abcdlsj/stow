use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};

use crate::crypto::{generate_id, random_salt, Cipher};
use crate::error::{Error, Result};

pub const PROFILE_VERSION: u32 = 1;
pub const ENV_VAULT_PATH: &str = "STOW_VAULT_PATH";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultProfile {
    pub version: u32,
    pub vault_id: String,
    pub device_id: String,
    pub backend: BackendConfig,
    pub encryption: EncryptionConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum BackendConfig {
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key_id: String,
        secret_access_key: String,
        #[serde(default)]
        prefix: String,
        #[serde(default = "default_true")]
        path_style: bool,
    },
    Github {
        owner: String,
        repo: String,
        #[serde(default = "default_main")]
        branch: String,
        token: String,
        #[serde(default)]
        prefix: String,
    },
    Local {
        root: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_main() -> String {
    "main".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptionConfig {
    /// `"none"` or `"xchacha20poly1305"`.
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub salt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_check: String,
}

impl EncryptionConfig {
    pub fn none() -> Self {
        Self {
            mode: "none".to_string(),
            salt: String::new(),
            key_check: String::new(),
        }
    }

    pub fn from_passphrase(passphrase: &str) -> Result<(Self, Cipher)> {
        let salt = random_salt();
        let cipher = Cipher::from_passphrase(passphrase, &salt)?;
        let key_check = cipher.make_key_check()?;
        Ok((
            Self {
                mode: "xchacha20poly1305".to_string(),
                salt: B64.encode(salt),
                key_check,
            },
            cipher,
        ))
    }

    pub fn unlock(&self, passphrase: Option<&str>) -> Result<Cipher> {
        match self.mode.as_str() {
            "none" | "" => Ok(Cipher::None),
            "xchacha20poly1305" => {
                let pass = passphrase.ok_or(Error::KeyRequired)?;
                let salt = B64
                    .decode(&self.salt)
                    .map_err(|e| Error::Crypto(format!("invalid salt base64: {e}")))?;
                let cipher = Cipher::from_passphrase(pass, &salt)?;
                if !self.key_check.is_empty() {
                    cipher.verify_key_check(&self.key_check)?;
                }
                Ok(cipher)
            }
            other => Err(Error::Crypto(format!(
                "unsupported encryption mode: {other}"
            ))),
        }
    }
}

impl VaultProfile {
    pub fn new(backend: BackendConfig, encryption: EncryptionConfig) -> Self {
        Self {
            version: PROFILE_VERSION,
            vault_id: generate_id("vlt"),
            device_id: generate_id("dev"),
            backend,
            encryption,
        }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(override_path) = env::var(ENV_VAULT_PATH) {
            if !override_path.trim().is_empty() {
                return PathBuf::from(override_path);
            }
        }
        if let Ok(home) = env::var("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("stow")
                .join("vault.json");
        }
        if let Ok(appdata) = env::var("APPDATA") {
            return PathBuf::from(appdata).join("stow").join("vault.json");
        }
        PathBuf::from(".stow-vault.json")
    }

    /// Discovers the shared vault profile on the current machine, if configured.
    pub fn discover() -> Result<Option<Self>> {
        let path = Self::default_path();
        if !path.is_file() {
            return Ok(None);
        }
        Self::load_from(&path).map(Some)
    }

    pub fn load_default() -> Result<Self> {
        let path = Self::default_path();
        if !path.is_file() {
            return Err(Error::VaultNotConfigured(path.display().to_string()));
        }
        Self::load_from(&path)
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_default(&self) -> Result<PathBuf> {
        let path = Self::default_path();
        self.save_to(&path)?;
        Ok(path)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        fs::write(path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}
