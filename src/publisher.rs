//! Release publisher: sign metadata and put it on the Mainline DHT.

use crate::dht::{DhtConfig, DhtNode};
use crate::error::{Error, Result};
use crate::keys::PublisherKey;
use crate::metadata::{Release, ReleaseSpec};
use mainline::MutableItem;
use std::time::Duration;

/// Publishes signed release metadata to the DHT.
pub struct Publisher {
    dht: DhtNode,
    key: PublisherKey,
    salt: Option<Vec<u8>>,
    last_item: Option<MutableItem>,
}

/// Builder for [`Publisher`].
#[derive(Clone, Default)]
pub struct PublisherBuilder {
    key: Option<PublisherKey>,
    salt: Option<Vec<u8>>,
    dht: DhtConfig,
}

impl std::fmt::Debug for PublisherBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherBuilder")
            .field("key", &self.key.as_ref().map(|_| "PublisherKey(..)"))
            .field("salt", &self.salt)
            .field("dht", &self.dht)
            .finish()
    }
}

impl PublisherBuilder {
    /// Create a builder with default network settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the publisher signing key.
    #[must_use]
    pub fn signing_key(mut self, key: PublisherKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Set the optional BEP 44 salt.
    #[must_use]
    pub fn salt(mut self, salt: impl AsRef<[u8]>) -> Self {
        self.salt = Some(salt.as_ref().to_vec());
        self
    }

    /// Override DHT bootstrap and bind settings.
    #[must_use]
    pub fn dht(mut self, config: DhtConfig) -> Self {
        self.dht = config;
        self
    }

    /// Start the DHT node used for puts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the signing key is missing.
    pub async fn build(self) -> Result<Publisher> {
        let Some(key) = self.key else {
            return Err(Error::Config("publisher signing key is required".into()));
        };
        let salt = crate::keys::normalize_salt(self.salt.as_deref())?;
        let dht = DhtNode::start(&self.dht).await?;
        Ok(Publisher {
            dht,
            key,
            salt,
            last_item: None,
        })
    }
}

/// Outcome of a successful publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    /// Metadata stored on the DHT.
    pub release: Release,
    /// Hex-encoded DHT target SHA-1(public_key + salt).
    pub target_hex: String,
}

impl Publisher {
    /// Pack, sign, and publish release metadata. Sequence numbers increase automatically.
    ///
    /// # Errors
    ///
    /// Returns metadata or DHT errors.
    pub async fn publish(&mut self, spec: &ReleaseSpec) -> Result<PublishOutcome> {
        let (release, item) = self
            .dht
            .publish_release(&self.key, self.salt.as_deref(), spec)
            .await?;
        let target_hex = hex::encode(item.target().as_bytes());
        self.last_item = Some(item);
        Ok(PublishOutcome {
            release,
            target_hex,
        })
    }

    /// Re-announce the last published item, or the current DHT item if needed.
    ///
    /// DHT records expire after about two hours without a refresh.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when nothing has been published.
    pub async fn republish(&mut self) -> Result<()> {
        let public = self.key.public_key();
        let item = if let Some(item) = &self.last_item {
            item.clone()
        } else {
            let (_, item) = self.dht.get_release(&public, self.salt.as_deref()).await?;
            self.last_item = Some(item.clone());
            item
        };
        self.dht
            .republish(&public, self.salt.as_deref(), &item)
            .await
    }

    /// Keep the current record alive until the future is cancelled.
    ///
    /// # Errors
    ///
    /// Returns the first republish error.
    pub async fn republish_loop(&mut self, interval: Duration) -> Result<()> {
        if interval.is_zero() {
            return Err(Error::Config(
                "republish interval must be greater than 0".into(),
            ));
        }
        let mut consecutive_failures = 0_u32;
        loop {
            match self.republish().await {
                Ok(()) => consecutive_failures = 0,
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if consecutive_failures >= 5 {
                        return Err(err);
                    }
                }
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Return the publisher public key that clients must pin.
    #[must_use]
    pub fn public_key(&self) -> crate::keys::PublicKey {
        self.key.public_key()
    }
}
