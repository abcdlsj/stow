use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;

use crate::error::{Error, Result};

pub const ENVELOPE_MAGIC: &[u8; 5] = b"STOW1";
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = ENVELOPE_MAGIC.len() + NONCE_LEN;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const KEY_CHECK_PLAINTEXT: &[u8] = b"stow-key-check-v1";
pub const KEY_CHECK_AAD: &str = "_stow/key_check";

/// Standardized Argon2id parameters shared identically by Rust and Go SDKs.
pub const ARGON2_TIME_COST: u32 = 2;
pub const ARGON2_MEMORY_KIB: u32 = 19_456;
pub const ARGON2_PARALLELISM: u32 = 1;

#[derive(Clone)]
pub enum Cipher {
    None,
    XChaCha20Poly1305(Box<XChaCha20Poly1305>),
}

impl Cipher {
    pub fn from_passphrase(passphrase: &str, salt: &[u8]) -> Result<Self> {
        let key = derive_key(passphrase, salt)?;
        Ok(Self::from_raw_key(key))
    }

    pub fn from_raw_key(key: [u8; KEY_LEN]) -> Self {
        Self::XChaCha20Poly1305(Box::new(XChaCha20Poly1305::new((&key).into())))
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::XChaCha20Poly1305(_))
    }

    /// Encrypts `plaintext` into a single pre-sized `STOW1` envelope buffer using
    /// in-place AEAD (zero intermediate ciphertext allocation).
    pub fn seal(&self, aad_path: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::None => Ok(plaintext.to_vec()),
            Self::XChaCha20Poly1305(cipher) => {
                let mut nonce_bytes = [0u8; NONCE_LEN];
                rand::thread_rng().fill_bytes(&mut nonce_bytes);
                let nonce = XNonce::from_slice(&nonce_bytes);

                let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
                out.extend_from_slice(ENVELOPE_MAGIC);
                out.extend_from_slice(&nonce_bytes);
                out.extend_from_slice(plaintext);

                let tag = cipher
                    .encrypt_in_place_detached(nonce, aad_path.as_bytes(), &mut out[HEADER_LEN..])
                    .map_err(|e| Error::Crypto(format!("encrypt failed: {e}")))?;
                out.extend_from_slice(&tag);
                Ok(out)
            }
        }
    }

    /// Decrypts a `STOW1` envelope in-place with path-bound AAD verification.
    pub fn open(&self, aad_path: &str, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::None => {
                if data.starts_with(ENVELOPE_MAGIC) {
                    return Err(Error::KeyRequired);
                }
                Ok(data.to_vec())
            }
            Self::XChaCha20Poly1305(cipher) => {
                if data.len() < HEADER_LEN + TAG_LEN
                    || &data[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC
                {
                    return Err(Error::Crypto("invalid STOW1 envelope header".into()));
                }
                let nonce = XNonce::from_slice(&data[ENVELOPE_MAGIC.len()..HEADER_LEN]);
                let tag_offset = data.len() - TAG_LEN;
                let mut buf = data[HEADER_LEN..tag_offset].to_vec();
                let tag = chacha20poly1305::Tag::from_slice(&data[tag_offset..]);
                cipher
                    .decrypt_in_place_detached(nonce, aad_path.as_bytes(), &mut buf, tag)
                    .map_err(|_| Error::InvalidKey)?;
                Ok(buf)
            }
        }
    }

    pub fn make_key_check(&self) -> Result<String> {
        let sealed = self.seal(KEY_CHECK_AAD, KEY_CHECK_PLAINTEXT)?;
        Ok(B64.encode(sealed))
    }

    pub fn verify_key_check(&self, key_check_b64: &str) -> Result<()> {
        let raw = B64
            .decode(key_check_b64)
            .map_err(|e| Error::Crypto(format!("invalid key_check base64: {e}")))?;
        let plain = self.open(KEY_CHECK_AAD, &raw)?;
        if plain == KEY_CHECK_PLAINTEXT {
            Ok(())
        } else {
            Err(Error::InvalidKey)
        }
    }
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

pub fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Crypto(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| Error::Crypto(format!("argon2 derive: {e}")))?;
    Ok(key)
}

pub fn generate_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(prefix.len() + 1 + 16);
    hex.push_str(prefix);
    hex.push('_');
    hex.push_str(&crate::driver::local::hex_lower(&bytes));
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let salt = random_salt();
        let cipher = Cipher::from_passphrase("correct-horse-battery", &salt).unwrap();
        let sealed = cipher.seal("apps/zoet/kv/vol", b"0.85").unwrap();
        assert!(sealed.starts_with(ENVELOPE_MAGIC));

        let plain = cipher.open("apps/zoet/kv/vol", &sealed).unwrap();
        assert_eq!(plain, b"0.85");

        // Wrong AAD path must fail decryption (prevents key swapping).
        assert!(cipher.open("apps/zoet/kv/other", &sealed).is_err());

        // Key check verification succeeds with right passphrase and fails with wrong one.
        let check = cipher.make_key_check().unwrap();
        cipher.verify_key_check(&check).unwrap();
        let wrong = Cipher::from_passphrase("wrong-passphrase", &salt).unwrap();
        assert!(wrong.verify_key_check(&check).is_err());
    }
}
