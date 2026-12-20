//! Update client: DHT discovery, rollback checks, and verified download.

use crate::dht::{DhtConfig, DhtNode};
use crate::download::{DownloadOptions, VerifiedArtifact, download_release};
use crate::error::{Error, Result};
use crate::keys::PublicKey;
use crate::metadata::Release;
use crate::state::{enforce_rollback, load_state, save_state};
use std::path::{Path, PathBuf};

/// Result of an update check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    /// The DHT record is not newer than the installed sequence.
    UpToDate {
        /// Release currently recorded as installed.
        current: Release,
    },
    /// A newer signed release is available.
    Available {
        /// Newly discovered release metadata.
        latest: Release,
    },
}

/// Discovers signed releases on the DHT and downloads them over HTTPS/HTTP3.
pub struct Client {
    dht: DhtNode,
    public_key: PublicKey,
    salt: Option<Vec<u8>>,
    installed_seq: i64,
    state_path: Option<PathBuf>,
    download: DownloadOptions,
    expected_name: Option<String>,
    expected_channel: Option<String>,
}

/// Builder for [`Client`].
#[derive(Debug, Clone, Default)]
pub struct ClientBuilder {
    public_key: Option<PublicKey>,
    salt: Option<Vec<u8>>,
    installed_seq: i64,
    state_path: Option<PathBuf>,
    dht: DhtConfig,
    download: DownloadOptions,
    expected_name: Option<String>,
    expected_channel: Option<String>,
}

impl ClientBuilder {
    /// Create a builder with default network settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin the publisher public key. This is the 32-byte value hardcoded in the app.
    #[must_use]
    pub fn publisher_key(mut self, key: PublicKey) -> Self {
        self.public_key = Some(key);
        self
    }

    /// Set the optional BEP 44 salt, typically the channel name.
    #[must_use]
    pub fn salt(mut self, salt: impl AsRef<[u8]>) -> Self {
        self.salt = Some(salt.as_ref().to_vec());
        self
    }

    /// Set the currently installed sequence number.
    #[must_use]
    pub fn installed_seq(mut self, seq: i64) -> Self {
        self.installed_seq = seq;
        self
    }

    /// Persist accepted sequence numbers to this KDL state file.
    #[must_use]
    pub fn state_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_path = Some(path.into());
        self
    }

    /// Override DHT bootstrap and bind settings.
    #[must_use]
    pub fn dht(mut self, config: DhtConfig) -> Self {
        self.dht = config;
        self
    }

    /// Override download policy.
    #[must_use]
    pub fn download(mut self, options: DownloadOptions) -> Self {
        self.download = options;
        self
    }

    /// Require discovered metadata to use this product name.
    #[must_use]
    pub fn expected_name(mut self, name: impl Into<String>) -> Self {
        self.expected_name = Some(name.into());
        self
    }

    /// Require discovered metadata to use this channel.
    #[must_use]
    pub fn expected_channel(mut self, channel: impl Into<String>) -> Self {
        self.expected_channel = Some(channel.into());
        self
    }

    /// Start the DHT client.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the publisher key is missing, or [`Error::Dht`] on bootstrap failure.
    pub async fn build(self) -> Result<Client> {
        let public_key = self
            .public_key
            .ok_or_else(|| Error::Config("publisher public key is required".into()))?;
        let mut installed_seq = self.installed_seq;
        if let Some(path) = &self.state_path
            && let Some(state) = load_state(path)?
        {
            installed_seq = installed_seq.max(state.seq);
        }
        let dht = DhtNode::start(&self.dht).await?;
        Ok(Client {
            dht,
            public_key,
            salt: self.salt,
            installed_seq,
            state_path: self.state_path,
            download: self.download,
            expected_name: self.expected_name,
            expected_channel: self.expected_channel,
        })
    }
}

impl Client {
    /// Query the DHT for the latest signed release metadata.
    ///
    /// Verifies the Ed25519 signature via BEP 44, checks the pinned public key,
    /// and rejects sequence numbers older than the installed release.
    ///
    /// # Errors
    ///
    /// Returns lookup, verification, or rollback errors.
    pub async fn discover(&self) -> Result<Release> {
        let (release, _) = self
            .dht
            .get_release(&self.public_key, self.salt.as_deref())
            .await?;
        if release.seq < self.installed_seq {
            return Err(Error::Rollback {
                seen: self.installed_seq,
                received: release.seq,
            });
        }
        if let Some(path) = &self.state_path {
            let state = load_state(path)?;
            enforce_rollback(state.as_ref(), &release)?;
        }
        self.enforce_identity(&release)?;
        Ok(release)
    }

    /// Compare the latest signed DHT record with the installed sequence number.
    ///
    /// # Errors
    ///
    /// Returns lookup, verification, or rollback errors.
    pub async fn check(&self) -> Result<UpdateCheck> {
        let latest = self.discover().await?;
        if latest.seq > self.installed_seq {
            Ok(UpdateCheck::Available { latest })
        } else {
            Ok(UpdateCheck::UpToDate { current: latest })
        }
    }

    /// Download a discovered release and verify its SHA-256 digest.
    ///
    /// On success the accepted sequence is persisted when a state path is configured.
    ///
    /// # Errors
    ///
    /// Returns download or integrity errors.
    pub async fn download(
        &mut self,
        release: &Release,
        dest: impl AsRef<Path>,
    ) -> Result<VerifiedArtifact> {
        release.validate()?;
        if release.seq < self.installed_seq {
            return Err(Error::Rollback {
                seen: self.installed_seq,
                received: release.seq,
            });
        }
        self.enforce_identity(release)?;
        let latest = self.discover().await?;
        if latest.seq != release.seq || latest.sha256 != release.sha256 {
            return Err(Error::Verify(
                "release no longer matches the current signed DHT record".into(),
            ));
        }
        let artifact = download_release(&latest, dest, &self.download).await?;
        self.installed_seq = self.installed_seq.max(latest.seq);
        if let Some(path) = &self.state_path {
            save_state(path, &latest)?;
        }
        Ok(artifact)
    }

    /// Check for an update and download it when the signed sequence is newer.
    ///
    /// # Errors
    ///
    /// Returns discovery, download, or integrity errors.
    pub async fn update(&mut self, dest: impl AsRef<Path>) -> Result<Option<VerifiedArtifact>> {
        match self.check().await? {
            UpdateCheck::UpToDate { .. } => Ok(None),
            UpdateCheck::Available { latest } => {
                let artifact = self.download(&latest, dest).await?;
                Ok(Some(artifact))
            }
        }
    }

    /// Return the currently installed sequence number.
    #[must_use]
    pub const fn installed_seq(&self) -> i64 {
        self.installed_seq
    }

    fn enforce_identity(&self, release: &Release) -> Result<()> {
        if let Some(name) = &self.expected_name
            && release.name != *name
        {
            return Err(Error::Verify(format!(
                "release name {} does not match expected {name}",
                release.name
            )));
        }
        if let Some(channel) = &self.expected_channel
            && release.channel != *channel
        {
            return Err(Error::Verify(format!(
                "release channel {} does not match expected {channel}",
                release.channel
            )));
        }
        Ok(())
    }
}
