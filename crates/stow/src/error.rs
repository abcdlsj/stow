use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("no stow vault configured (expected at {0})")]
    VaultNotConfigured(String),

    #[error("invalid scope or collection name: {0}")]
    InvalidScope(String),

    #[error("invalid key or path: {0}")]
    InvalidArgument(String),

    #[error("object not found: {0}")]
    NotFound(String),

    #[error("precondition failed (concurrent write) on {0}")]
    PreconditionFailed(String),

    #[error("encryption key required for encrypted vault")]
    KeyRequired,

    #[error("invalid passphrase or recovery key")]
    InvalidKey,

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("http error ({status}): {message}")]
    Http { status: u16, message: String },

    #[error("transport error: {0}")]
    Transport(String),
}
