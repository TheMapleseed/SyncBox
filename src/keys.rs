//! Ed25519 publisher keys.

use crate::error::{Error, Result};
use ed25519_dalek::SigningKey;
use std::fs;
use std::path::Path;
use zeroize::Zeroize;

/// Length of an Ed25519 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 secret seed in bytes.
pub const SECRET_KEY_LEN: usize = 32;
/// Maximum BEP 44 salt length.
pub const MAX_SALT_LEN: usize = 64;

/// 32-byte Ed25519 public key hardcoded into client applications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PublicKey(pub [u8; PUBLIC_KEY_LEN]);

impl PublicKey {
    /// Parse a public key from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Key`] when the slice is not 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let array: [u8; PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Key("public key must be 32 bytes".into()))?;
        Ok(Self(array))
    }

    /// Parse a public key from lowercase or uppercase hex.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Key`] when the hex is invalid or the wrong length.
    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|err| Error::Key(format!("invalid public key hex: {err}")))?;
        Self::from_bytes(&bytes)
    }

    /// Return the raw public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Return the lowercase hex encoding of this key.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Publisher signing key. Keep this offline or in release CI.
#[derive(Clone)]
pub struct PublisherKey {
    signing: SigningKey,
}

impl PublisherKey {
    /// Generate a new random publisher key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Key`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self> {
        let mut seed = [0_u8; SECRET_KEY_LEN];
        getrandom::fill(&mut seed).map_err(|err| Error::Key(format!("csprng failed: {err}")))?;
        let key = Self::from_seed(&seed)?;
        seed.zeroize();
        Ok(key)
    }

    /// Restore a publisher key from a 32-byte seed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Key`] when the seed is the wrong length.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let mut array: [u8; SECRET_KEY_LEN] = seed
            .try_into()
            .map_err(|_| Error::Key("secret key must be 32 bytes".into()))?;
        let key = Self {
            signing: SigningKey::from_bytes(&array),
        };
        array.zeroize();
        Ok(key)
    }

    /// Load a publisher key from disk.
    ///
    /// Accepts a raw 32-byte seed or 64 hex characters. On Unix the file must
    /// not be accessible by group or other users.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Key`] or [`Error::Io`] when the file cannot be read or is insecure.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = crate::fsutil::open_limited(path, 4096)?;
        crate::fsutil::reject_shared_inode(path, &file.metadata()?)?;
        reject_insecure_permissions(&file, path)?;
        let mut bytes = crate::fsutil::read_capped(file, path, 4096).map_err(|err| match err {
            Error::Config(_) => Error::Key("secret key file is too large".into()),
            other => other,
        })?;
        let parsed = parse_secret_bytes(&bytes);
        bytes.zeroize();
        parsed
    }

    /// Write this key to disk with owner-only permissions.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the file cannot be created.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        crate::fsutil::reject_symlink(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut seed = self.signing.to_bytes();
        let written = crate::fsutil::atomic_write(path, &seed);
        seed.zeroize();
        written?;
        crate::fsutil::restrict_owner_only(path)?;
        Ok(())
    }

    /// Return the matching public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key().to_bytes())
    }

    pub(crate) fn signing_key(&self) -> SigningKey {
        self.signing.clone()
    }
}

fn parse_secret_bytes(bytes: &[u8]) -> Result<PublisherKey> {
    if bytes.len() == SECRET_KEY_LEN {
        return PublisherKey::from_seed(bytes);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::Key("secret key file must be 32 raw bytes or 64 hex chars".into()))?
        .trim();
    if text.len() == SECRET_KEY_LEN * 2 {
        let mut decoded = hex::decode(text)
            .map_err(|err| Error::Key(format!("invalid secret key hex: {err}")))?;
        let key = PublisherKey::from_seed(&decoded);
        decoded.zeroize();
        return key;
    }
    Err(Error::Key(
        "secret key file must be 32 raw bytes or 64 hex chars".into(),
    ))
}

fn reject_insecure_permissions(file: &fs::File, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(Error::Key(format!(
                "secret key {} must not be group- or world-accessible",
                path.display()
            )));
        }
    }
    let _ = (file, path);
    Ok(())
}

/// Normalize an optional BEP 44 salt.
///
/// Empty salts are treated as absent, matching BEP 44.
///
/// # Errors
///
/// Returns [`Error::Key`] when the salt is longer than 64 bytes.
pub fn normalize_salt(salt: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    match salt {
        None | Some([]) => Ok(None),
        Some(bytes) if bytes.len() > MAX_SALT_LEN => Err(Error::Key(format!(
            "salt must be at most {MAX_SALT_LEN} bytes"
        ))),
        Some(bytes) => Ok(Some(bytes.to_vec())),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn generate_roundtrip_hex() {
        let key = PublisherKey::generate().unwrap();
        let public = key.public_key();
        assert_eq!(PublicKey::from_hex(&public.to_hex()).unwrap(), public);
    }

    #[test]
    fn signing_key_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SigningKey>();
    }
}
