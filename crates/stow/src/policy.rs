use std::fmt;
use std::sync::Arc;

use crate::collection::Entry;

/// Custom conflict-resolution / merge callback: `(local, remote) -> merged_value`.
pub type MergeFn<T> = Arc<dyn Fn(&Entry<T>, &Entry<T>) -> T + Send + Sync>;

/// Pluggable conflict-resolution policy for a `Collection<T>`.
pub enum Policy<T> {
    /// Last-Write-Wins ordered by `(updated_at_ms, device_id)`.
    Lww,
    /// Optimistic concurrency: preserves remote on conflict and writes the local
    /// payload to `<key>.conflict.<device_id>.<ts_ms>`.
    KeepBoth,
    /// Strict CAS: returns `Err(Error::PreconditionFailed)` on conflict.
    Fail,
    /// Custom application-level merge function `(local, remote) -> T`.
    Custom(MergeFn<T>),
}

impl<T> Clone for Policy<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Lww => Self::Lww,
            Self::KeepBoth => Self::KeepBoth,
            Self::Fail => Self::Fail,
            Self::Custom(f) => Self::Custom(Arc::clone(f)),
        }
    }
}

impl<T> fmt::Debug for Policy<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lww => f.write_str("Policy::Lww"),
            Self::KeepBoth => f.write_str("Policy::KeepBoth"),
            Self::Fail => f.write_str("Policy::Fail"),
            Self::Custom(_) => f.write_str("Policy::Custom(<fn>)"),
        }
    }
}
