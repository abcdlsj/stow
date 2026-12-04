//! **Stow** — Zero-config S3/R2 & GitHub sync SDK for local-first apps.
//!
//! Organized around 3 orthogonal layers over a single `STOW1` encrypted wire format:
//! - [`Vault`]: unlocked once via [`Vault::builder()`] or [`Vault::onboard()`], with composable [`Layer`] middleware.
//! - [`Scope`]: nested per-app / sub-module namespaces (`vault.scope("zoet").scope("playlists")`).
//! - [`Collection<T>`] & [`Blobs`]: unified `get` / `put` / `delete` / `list` / `sync` verbs with
//!   pluggable [`Policy`] (`Lww`, `KeepBoth`, `Fail`, `Custom`) and [`LocalStore<T>`] adapters.
//!
//! # Quick Start
//!
//! ```
//! use stow::{MemoryStore, Vault};
//!
//! let dir = tempfile::tempdir().unwrap();
//! let vault = Vault::onboard()
//!     .local(dir.path())
//!     .passphrase("correct-horse-battery")
//!     .open()
//!     .unwrap();
//!
//! let settings = vault.scope("zoet").collection::<f64>("settings").lww();
//! settings.put("volume", &0.85).send().unwrap();
//! assert_eq!(settings.get("volume").unwrap().unwrap().value, 0.85);
//!
//! let mut local = MemoryStore::new();
//! let report = settings.sync(&mut local).unwrap();
//! assert_eq!(report.pulled, 1);
//! ```

pub mod blobs;
pub mod collection;
pub mod crypto;
pub mod driver;
pub mod error;
pub mod layer;
pub mod local_store;
pub mod onboard;
pub mod policy;
pub mod profile;
pub mod scope;
pub mod vault;

pub use blobs::Blobs;
pub use collection::{Collection, Entry, PutOutcome, PutRequest, SyncReport};
pub use driver::ObjectMeta;
pub use error::{Error, Result};
pub use layer::{CacheLayer, Layer, RetryLayer};
pub use local_store::{Cursor, JsonFileStore, LocalStore, MemoryStore};
pub use onboard::{
    cloudflare_r2_token_url, DevicePollStatus, GitHubDeviceChallenge, GitHubDeviceFlow,
    GitHubOnboardBuilder, LocalOnboardBuilder, OnboardBuilder, R2OnboardBuilder,
};
pub use policy::{MergeFn, Policy};
pub use profile::{BackendConfig, EncryptionConfig, VaultProfile};
pub use scope::Scope;
pub use vault::{Vault, VaultBuilder};
