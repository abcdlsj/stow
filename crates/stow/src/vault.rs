use std::path::PathBuf;
use std::sync::Arc;

use crate::crypto::Cipher;
use crate::driver::{build_driver, StorageDriver};
use crate::error::Result;
use crate::layer::Layer;
use crate::onboard::OnboardBuilder;
use crate::profile::VaultProfile;
use crate::scope::Scope;

pub(crate) struct VaultInner {
    pub(crate) profile: VaultProfile,
    pub(crate) device_id: String,
    pub(crate) driver: Arc<dyn StorageDriver>,
    pub(crate) cipher: Cipher,
}

/// Shared encrypted sync vault unlocked once and shared across `Scope`s.
#[derive(Clone)]
pub struct Vault {
    inner: Arc<VaultInner>,
}

impl Vault {
    /// Starts configuring how to open a `Vault`.
    pub fn builder() -> VaultBuilder {
        VaultBuilder::default()
    }

    /// Starts the zero-config onboarding builder for provisioning a new `Vault`.
    pub fn onboard() -> OnboardBuilder {
        OnboardBuilder::new()
    }

    /// Opens an unencrypted shared Vault discovered at `~/.config/stow/vault.json`
    /// (or `STOW_VAULT_PATH`).
    pub fn open() -> Result<Self> {
        Self::builder().open()
    }

    /// Checks whether a shared Stow Vault profile already exists on this machine.
    pub fn discover() -> Result<Option<VaultProfile>> {
        VaultProfile::discover()
    }

    /// Opens a top-level namespace scope (e.g. `vault.scope("zoet")` -> `apps/zoet`).
    pub fn scope(&self, name: impl Into<String>) -> Scope {
        Scope::new(Arc::clone(&self.inner), name.into())
    }

    pub fn vault_id(&self) -> &str {
        &self.inner.profile.vault_id
    }

    pub fn device_id(&self) -> &str {
        &self.inner.device_id
    }

    pub fn profile(&self) -> &VaultProfile {
        &self.inner.profile
    }

    pub fn cipher(&self) -> &Cipher {
        &self.inner.cipher
    }
}

/// Fluent builder for opening a `Vault` with optional passphrase, pre-unlocked
/// `Cipher`, explicit `VaultProfile`, custom `StorageDriver`, and `Layer` middleware.
#[derive(Default)]
pub struct VaultBuilder {
    profile: Option<VaultProfile>,
    profile_path: Option<PathBuf>,
    passphrase: Option<String>,
    cipher: Option<Cipher>,
    device_id: Option<String>,
    driver: Option<Arc<dyn StorageDriver>>,
    layers: Vec<Box<dyn Layer>>,
}

impl VaultBuilder {
    pub fn profile(mut self, profile: VaultProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    pub fn profile_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile_path = Some(path.into());
        self
    }

    pub fn passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.passphrase = Some(passphrase.into());
        self
    }

    /// Uses an already-unlocked `Cipher` (avoids re-running Argon2id when serving
    /// multiple scopes or sessions).
    pub fn cipher(mut self, cipher: Cipher) -> Self {
        self.cipher = Some(cipher);
        self
    }

    /// Overrides the `device_id` from the profile (useful for multi-device testing).
    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    /// Injects a custom `StorageDriver` instead of building one from `profile.backend`.
    pub fn driver(mut self, driver: Arc<dyn StorageDriver>) -> Self {
        self.driver = Some(driver);
        self
    }

    /// Adds a middleware `Layer` around the underlying `StorageDriver`.
    /// Layers are applied in registration order (later layers wrap earlier ones).
    pub fn layer(mut self, layer: impl Layer + 'static) -> Self {
        self.layers.push(Box::new(layer));
        self
    }

    /// Opens and unlocks the `Vault`.
    pub fn open(self) -> Result<Vault> {
        let profile = match (self.profile, self.profile_path) {
            (Some(p), _) => p,
            (None, Some(path)) => VaultProfile::load_from(&path)?,
            (None, None) => VaultProfile::load_default()?,
        };

        let cipher = match self.cipher {
            Some(c) => c,
            None => profile.encryption.unlock(self.passphrase.as_deref())?,
        };

        let mut driver: Arc<dyn StorageDriver> = match self.driver {
            Some(d) => d,
            None => Arc::from(build_driver(&profile.backend)?),
        };
        for layer in self.layers {
            driver = layer.wrap(driver);
        }

        let device_id = self.device_id.unwrap_or_else(|| profile.device_id.clone());

        Ok(Vault {
            inner: Arc::new(VaultInner {
                profile,
                device_id,
                driver,
                cipher,
            }),
        })
    }
}
