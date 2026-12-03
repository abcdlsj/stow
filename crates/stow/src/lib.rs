//! **Stow** — Zero-config S3/R2 & GitHub sync SDK for local-first apps.
//!
//! Apps call `Stow::open("my-app")` to automatically discover the shared Vault
//! configured on the machine (`~/.config/stow/vault.json`), then read/write via
//! high-level `kv()`, `docs()`, and `blobs()` primitives with built-in client-side
//! E2EE (`STOW1` / Argon2id + XChaCha20-Poly1305) and conflict protection.

pub mod crypto;
pub mod driver;
pub mod error;
pub mod onboard;
pub mod profile;
pub mod sync;

use crypto::Cipher;
use driver::{build_driver, StorageDriver};
use error::{Error, Result};
use profile::VaultProfile;
use sync::{blob::BlobStore, doc::DocStore, kv::KvStore};

pub struct Stow {
    app_id: String,
    profile: VaultProfile,
    driver: Box<dyn StorageDriver>,
    cipher: Cipher,
}

impl Stow {
    /// Opens an unencrypted shared Vault discovered at `~/.config/stow/vault.json`
    /// (or `STOW_VAULT_PATH`), isolated under `apps/<app_id>/`.
    pub fn open(app_id: impl Into<String>) -> Result<Self> {
        let profile = VaultProfile::load_default()?;
        Self::open_with_profile(app_id, profile, None)
    }

    /// Opens an encrypted shared Vault using the user's passphrase / recovery key.
    pub fn open_encrypted(app_id: impl Into<String>, passphrase: &str) -> Result<Self> {
        let profile = VaultProfile::load_default()?;
        Self::open_with_profile(app_id, profile, Some(passphrase))
    }

    /// Opens Stow with an explicit `VaultProfile` (e.g. freshly provisioned or in-memory).
    pub fn open_with_profile(
        app_id: impl Into<String>,
        profile: VaultProfile,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        let cipher = profile.encryption.unlock(passphrase)?;
        Self::open_with_cipher(app_id, profile, cipher)
    }

    /// Opens Stow with an already-unlocked `Cipher` (avoids re-running Argon2id
    /// when serving multiple `app_id` namespaces from a single sidecar session).
    pub fn open_with_cipher(
        app_id: impl Into<String>,
        profile: VaultProfile,
        cipher: Cipher,
    ) -> Result<Self> {
        let app_id = validate_app_id(app_id.into())?;
        let driver = build_driver(&profile.backend)?;
        Ok(Self {
            app_id,
            profile,
            driver,
            cipher,
        })
    }

    /// Checks whether a shared Stow Vault already exists on this machine.
    pub fn discover_vault() -> Result<Option<VaultProfile>> {
        VaultProfile::discover()
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    pub fn device_id(&self) -> &str {
        &self.profile.device_id
    }

    pub fn profile(&self) -> &VaultProfile {
        &self.profile
    }

    pub fn kv(&self) -> KvStore<'_> {
        KvStore::new(
            &self.app_id,
            &self.profile.device_id,
            self.driver.as_ref(),
            &self.cipher,
        )
    }

    pub fn docs(&self) -> DocStore<'_> {
        DocStore::new(
            &self.app_id,
            &self.profile.device_id,
            self.driver.as_ref(),
            &self.cipher,
        )
    }

    pub fn blobs(&self) -> BlobStore<'_> {
        BlobStore::new(&self.app_id, self.driver.as_ref(), &self.cipher)
    }
}

fn validate_app_id(app_id: String) -> Result<String> {
    let trimmed = app_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidAppId(app_id));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tempfile::TempDir;

    use super::*;
    use crate::onboard::init_local_vault;
    use crate::sync::doc::DocPutOutcome;
    use crate::sync::kv::KvRecord;

    #[test]
    fn shared_vault_isolates_apps_and_encrypts_at_rest() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("vault-data");
        let profile =
            init_local_vault(root.to_string_lossy(), Some("my-secret-pass"), false).unwrap();

        let zoet =
            Stow::open_with_profile("zoet", profile.clone(), Some("my-secret-pass")).unwrap();
        let beck =
            Stow::open_with_profile("beck", profile.clone(), Some("my-secret-pass")).unwrap();

        zoet.kv().set("volume", &0.85f64).unwrap();
        beck.kv().set("volume", &0.25f64).unwrap();

        assert_eq!(zoet.kv().get::<f64>("volume").unwrap(), Some(0.85));
        assert_eq!(beck.kv().get::<f64>("volume").unwrap(), Some(0.25));

        // Verify raw file on disk is STOW1 ciphertext, not plaintext.
        let kv_files: Vec<_> = std::fs::read_dir(root.join("apps/zoet/kv"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(kv_files.len(), 1);
        let raw = std::fs::read(&kv_files[0]).unwrap();
        assert!(raw.starts_with(b"STOW1"));
    }

    #[test]
    fn multi_device_kv_sync_and_doc_conflict_copy_and_blob_dedup() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("vault-data");
        let mut p_a = init_local_vault(root.to_string_lossy(), Some("pass"), false).unwrap();
        p_a.device_id = "dev_a".into();
        let mut p_b = p_a.clone();
        p_b.device_id = "dev_b".into();

        let dev_a = Stow::open_with_profile("quiet", p_a, Some("pass")).unwrap();
        let dev_b = Stow::open_with_profile("quiet", p_b, Some("pass")).unwrap();

        // KV bidirectional LWW merge.
        dev_a
            .kv()
            .set_with_timestamp("theme", &"dark", 1000)
            .unwrap();
        let mut local_b: BTreeMap<String, KvRecord> = BTreeMap::new();
        local_b.insert(
            "theme".into(),
            KvRecord {
                key: "theme".into(),
                value: serde_json::json!("light"),
                updated_at_ms: 2000,
                device_id: "dev_b".into(),
                deleted: false,
            },
        );
        let report = dev_b.kv().sync_map(&mut local_b).unwrap();
        assert_eq!(report.pushed, 1);
        assert_eq!(
            dev_a.kv().get::<String>("theme").unwrap(),
            Some("light".into())
        );

        // Doc conflict detection creates conflict copy without losing edits.
        let doc1 = dev_a
            .docs()
            .put("notes/hello", b"v1", "text/markdown")
            .unwrap();
        assert_eq!(doc1.rev, 1);
        let saved2 = dev_a
            .docs()
            .put_checked("notes/hello", 1, b"v2 from A", "text/markdown")
            .unwrap();
        assert!(matches!(saved2, DocPutOutcome::Saved(d) if d.rev == 2));

        let conflict = dev_b
            .docs()
            .put_checked("notes/hello", 1, b"v2 from B", "text/markdown")
            .unwrap();
        match conflict {
            DocPutOutcome::Conflict {
                remote,
                conflict_doc,
            } => {
                assert_eq!(remote.content_bytes().unwrap(), b"v2 from A");
                assert_eq!(conflict_doc.content_bytes().unwrap(), b"v2 from B");
                assert!(conflict_doc.id.starts_with("notes/hello.conflict.dev_b."));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // Content-addressed blob deduplication.
        let h1 = dev_a.blobs().put(b"hello-blob").unwrap();
        let h2 = dev_b.blobs().put(b"hello-blob").unwrap();
        assert_eq!(h1, h2);
        assert_eq!(
            dev_b.blobs().get(&h1).unwrap(),
            Some(b"hello-blob".to_vec())
        );
    }
}
