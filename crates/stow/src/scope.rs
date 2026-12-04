use std::sync::Arc;

use crate::blobs::Blobs;
use crate::collection::Collection;
use crate::error::{Error, Result};
use crate::vault::VaultInner;

/// A composable namespace inside a `Vault`, mapped to `apps/<seg1>/<seg2>/...`.
///
/// Scopes can be nested freely, e.g. `vault.scope("zoet").scope("playlists")`.
#[derive(Clone)]
pub struct Scope {
    vault: Arc<VaultInner>,
    segments: Vec<String>,
}

impl Scope {
    pub(crate) fn new(vault: Arc<VaultInner>, name: String) -> Self {
        Self {
            vault,
            segments: vec![name],
        }
    }

    /// Creates a nested child scope under this scope.
    pub fn scope(&self, name: impl Into<String>) -> Self {
        let mut segments = self.segments.clone();
        segments.push(name.into());
        Self {
            vault: Arc::clone(&self.vault),
            segments,
        }
    }

    /// Returns the logical storage prefix for this scope (e.g. `"apps/zoet"` or `"apps/zoet/playlists"`).
    pub fn path(&self) -> Result<String> {
        validate_scope_segments(&self.segments)
    }

    /// Opens a typed `Collection<T>` inside this scope (default policy: `Policy::Lww`).
    pub fn collection<T>(&self, name: impl Into<String>) -> Collection<T> {
        Collection::new(Arc::clone(&self.vault), self.segments.clone(), name.into())
    }

    /// Opens the content-addressed `Blobs` store for this scope (`<scope>/blobs/`).
    pub fn blobs(&self) -> Blobs {
        Blobs::new(Arc::clone(&self.vault), self.segments.clone())
    }
}

pub(crate) fn validate_segment(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidScope(raw.to_string()));
    }
    Ok(trimmed)
}

pub(crate) fn validate_scope_segments(segments: &[String]) -> Result<String> {
    if segments.is_empty() {
        return Err(Error::InvalidScope("empty scope".into()));
    }
    let mut parts = Vec::with_capacity(segments.len() + 1);
    parts.push("apps");
    for seg in segments {
        parts.push(validate_segment(seg)?);
    }
    Ok(parts.join("/"))
}
