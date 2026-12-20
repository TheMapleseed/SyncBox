//! Error types for discovery, verification, and download.

use std::path::PathBuf;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Failures produced by `SyncBox` operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// I/O failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// KDL config could not be parsed or was incomplete.
    #[error("config error: {0}")]
    Config(String),

    /// Release metadata was malformed or exceeded BEP 44 size limits.
    #[error("metadata error: {0}")]
    Metadata(String),

    /// Bencode encoding or decoding failed.
    #[error("bencode error: {0}")]
    Bencode(String),

    /// A publisher key could not be loaded or generated.
    #[error("key error: {0}")]
    Key(String),

    /// DHT bootstrap, lookup, or publish failed.
    #[error("dht error: {0}")]
    Dht(String),

    /// The discovered item failed signature, key, or rollback checks.
    #[error("verification error: {0}")]
    Verify(String),

    /// A download URL was rejected.
    #[error("url error: {0}")]
    Url(String),

    /// HTTP/3 or HTTPS download failed.
    #[error("download error: {0}")]
    Download(String),

    /// The downloaded bytes did not match the signed digest or size.
    #[error("integrity error: {0}")]
    Integrity(String),

    /// The DHT lookup found no current release metadata.
    #[error("no release metadata found on the DHT")]
    NotFound,

    /// A rollback to an older signed sequence number was rejected.
    #[error("rollback rejected: seen seq {seen}, received seq {received}")]
    Rollback {
        /// Highest sequence number previously accepted.
        seen: i64,
        /// Sequence number returned by the DHT.
        received: i64,
    },

    /// Destination path was rejected.
    #[error("invalid path: {0}")]
    Path(PathBuf),
}

impl Error {
    /// Return true when a later retry can keep the checkpoint and try again.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Io(_) | Self::Dht(_) | Self::Download(_) | Self::NotFound | Self::Integrity(_)
        )
    }
}
