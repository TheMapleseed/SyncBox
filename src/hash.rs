//! SHA-256 helpers for release artifacts.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read};
use std::path::Path;
use subtle::ConstantTimeEq;

/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;

/// Compute the SHA-256 digest and size of a file.
///
/// # Errors
///
/// Returns [`Error::Io`] when the file cannot be read, or [`Error::Path`] when it is a symlink or not a regular file.
pub fn hash_file(path: impl AsRef<Path>) -> Result<([u8; SHA256_LEN], u64)> {
    let path = path.as_ref();
    let file = crate::fsutil::open_read_regular(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 16 * 1024];
    let mut size = 0_u64;
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| Error::Integrity("file size overflow".into()))?;
    }
    let digest: [u8; SHA256_LEN] = hasher.finalize().into();
    Ok((digest, size))
}

/// Hash a file and return the running hasher plus byte count.
///
/// # Errors
///
/// Returns [`Error::Io`] when the file cannot be read, or [`Error::Path`] when it is a symlink or not a regular file.
pub fn hash_file_hasher(path: impl AsRef<Path>) -> Result<(Sha256, u64)> {
    let path = path.as_ref();
    let file = crate::fsutil::open_read_regular(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 16 * 1024];
    let mut size = 0_u64;
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| Error::Integrity("file size overflow".into()))?;
    }
    Ok((hasher, size))
}

/// Parse a SHA-256 digest from hex.
///
/// # Errors
///
/// Returns [`Error::Integrity`] when the hex is invalid or the wrong length.
pub fn sha256_from_hex(hex_str: &str) -> Result<[u8; SHA256_LEN]> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|err| Error::Integrity(format!("invalid sha256 hex: {err}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Integrity("sha256 must be 32 bytes".into()))
}

/// Constant-time comparison of two SHA-256 digests.
#[must_use]
pub fn sha256_eq(left: &[u8; SHA256_LEN], right: &[u8; SHA256_LEN]) -> bool {
    bool::from(left.ct_eq(right))
}

/// Lowercase hex encoding of a SHA-256 digest.
#[must_use]
pub fn sha256_hex(digest: &[u8; SHA256_LEN]) -> String {
    hex::encode(digest)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let started = std::time::Instant::now();
        let err = hash_file(&path).unwrap_err();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(matches!(err, Error::Path(_)));
    }
}
