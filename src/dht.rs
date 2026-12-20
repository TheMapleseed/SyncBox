//! Mainline DHT access used only for BEP 44 metadata discovery and publish.

use crate::error::{Error, Result};
use crate::keys::{PublicKey, PublisherKey, normalize_salt};
use crate::metadata::{Release, ReleaseSpec, decode_release, encode_release, now_unix};
use mainline::{Dht, MutableItem, RequestFilter, RequestSpecific, ServerSettings};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// DHT bootstrap and bind settings.
#[derive(Debug, Clone)]
pub struct DhtConfig {
    /// Optional bootstrap host:port list. `None` uses the public Mainline routers.
    pub bootstrap: Option<Vec<String>>,
    /// Local IPv4 bind address.
    pub bind_address: Ipv4Addr,
    /// How long to wait for bootstrap before failing.
    pub bootstrap_timeout: Duration,
    /// How long a single mutable get or put may take.
    pub lookup_timeout: Duration,
    /// Number of attempts for lookup and publish operations.
    pub retries: u32,
    /// When true, answer and store DHT requests after the node is reachable.
    ///
    /// The default keeps the node query-only so update clients do not store
    /// other peers' records or announce torrents.
    pub serve: bool,
}

impl Default for DhtConfig {
    fn default() -> Self {
        Self {
            bootstrap: None,
            bind_address: Ipv4Addr::UNSPECIFIED,
            bootstrap_timeout: Duration::from_secs(45),
            lookup_timeout: Duration::from_secs(30),
            retries: 3,
            serve: false,
        }
    }
}

#[derive(Debug, Clone)]
struct QueryOnlyFilter;

impl RequestFilter for QueryOnlyFilter {
    fn allow_request(&self, _request: &RequestSpecific, _from: SocketAddrV4) -> bool {
        false
    }
}

/// Shared DHT handle. Clients query; publishers put signed mutable items.
pub struct DhtNode {
    dht: mainline::async_dht::AsyncDht,
    lookup_timeout: Duration,
    retries: u32,
}

impl DhtNode {
    /// Start a DHT node in client mode and wait until it is bootstrapped.
    ///
    /// Customer nodes never announce torrents or join a swarm. The DHT is used
    /// only for BEP 44 get/put of signed release metadata.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dht`] when the socket cannot bind or bootstrap fails.
    pub async fn start(config: &DhtConfig) -> Result<Self> {
        if config.bootstrap_timeout.is_zero() || config.lookup_timeout.is_zero() {
            return Err(Error::Config(
                "DHT bootstrap and lookup timeouts must be greater than 0".into(),
            ));
        }
        let mut builder = Dht::builder();
        builder.bind_address(config.bind_address);
        if config.serve {
            builder.server_mode();
        } else {
            builder.server_settings(ServerSettings {
                filter: Box::new(QueryOnlyFilter),
                ..ServerSettings::default()
            });
        }
        if let Some(bootstrap) = &config.bootstrap {
            let refs: Vec<&str> = bootstrap.iter().map(String::as_str).collect();
            builder.bootstrap(&refs);
        }
        let dht = builder
            .build()
            .map_err(|err| Error::Dht(format!("failed to start DHT node: {err}")))?
            .as_async();
        let ready = tokio::time::timeout(config.bootstrap_timeout, dht.bootstrapped())
            .await
            .map_err(|_| Error::Dht("DHT bootstrap timed out".into()))?;
        if !ready {
            return Err(Error::Dht("DHT bootstrap found no nodes".into()));
        }
        Ok(Self {
            dht,
            lookup_timeout: config.lookup_timeout,
            retries: config.retries.max(1),
        })
    }

    /// Look up the most recent signed release for a publisher key and salt.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when no item is present, or a verification error
    /// when the item does not belong to `public_key`.
    pub async fn get_release(
        &self,
        public_key: &PublicKey,
        salt: Option<&[u8]>,
    ) -> Result<(Release, MutableItem)> {
        let salt = normalize_salt(salt)?;
        let mut last_err = Error::NotFound;
        for attempt in 1..=self.retries {
            match self.lookup_once(public_key, salt.as_deref()).await {
                Ok(found) => return Ok(found),
                Err(Error::NotFound) if attempt < self.retries => {
                    last_err = Error::NotFound;
                    tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
                }
                Err(err) if attempt < self.retries && is_retryable(&err) => {
                    last_err = err;
                    tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    /// Sign and publish release metadata, incrementing `seq` only when the artifact changes.
    ///
    /// Publishing the same name, version, channel, URLs, hash, and size re-announces
    /// the current sequence instead of creating a new one.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Dht`] or [`Error::Metadata`] when the put fails.
    pub async fn publish_release(
        &self,
        key: &PublisherKey,
        salt: Option<&[u8]>,
        spec: &ReleaseSpec,
    ) -> Result<(Release, MutableItem)> {
        spec.validate()?;
        let salt = normalize_salt(salt)?;
        let public = key.public_key();
        let mut last_err = Error::Dht("publish failed".into());
        for attempt in 1..=self.retries {
            match self.publish_once(key, &public, salt.as_deref(), spec).await {
                Ok(result) => return Ok(result),
                Err(err) if attempt < self.retries && is_retryable(&err) => {
                    last_err = err;
                    tokio::time::sleep(Duration::from_millis(300 * u64::from(attempt))).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    /// Re-announce the current signed item so DHT nodes refresh the two-hour timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when nothing is published, or [`Error::Dht`] on put failure.
    pub async fn republish(
        &self,
        public_key: &PublicKey,
        salt: Option<&[u8]>,
        item: &MutableItem,
    ) -> Result<()> {
        let salt = normalize_salt(salt)?;
        if item.key() != public_key.as_bytes() {
            return Err(Error::Verify(
                "cannot republish an item for a different publisher key".into(),
            ));
        }
        if item.salt() != salt.as_deref() {
            return Err(Error::Verify(
                "cannot republish an item with a different salt".into(),
            ));
        }
        let mut last_err = Error::Dht("republish failed".into());
        for attempt in 1..=self.retries {
            match self.put_item(item.clone(), Some(item.seq())).await {
                Ok(()) => return Ok(()),
                Err(err) if attempt < self.retries && is_retryable(&err) => {
                    last_err = err;
                    tokio::time::sleep(Duration::from_millis(300 * u64::from(attempt))).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err)
    }

    async fn lookup_once(
        &self,
        public_key: &PublicKey,
        salt: Option<&[u8]>,
    ) -> Result<(Release, MutableItem)> {
        let item = tokio::time::timeout(
            self.lookup_timeout,
            self.dht
                .get_mutable_most_recent(public_key.as_bytes(), salt),
        )
        .await
        .map_err(|_| Error::Dht("DHT lookup timed out".into()))?
        .ok_or(Error::NotFound)?;
        if item.key() != public_key.as_bytes() {
            return Err(Error::Verify(
                "DHT item public key does not match the pinned publisher key".into(),
            ));
        }
        if item.salt() != salt {
            return Err(Error::Verify(
                "DHT item salt does not match the requested salt".into(),
            ));
        }
        let release = decode_release(item.value(), item.seq())?;
        Ok((release, item))
    }

    async fn publish_once(
        &self,
        key: &PublisherKey,
        public: &PublicKey,
        salt: Option<&[u8]>,
        spec: &ReleaseSpec,
    ) -> Result<(Release, MutableItem)> {
        let current = match self.lookup_once(public, salt).await {
            Ok(found) => Some(found),
            Err(Error::NotFound) => None,
            Err(err) => return Err(err),
        };
        if let Some((existing, item)) = &current
            && existing.matches_spec(spec)
        {
            self.put_item(item.clone(), Some(item.seq())).await?;
            return Ok((existing.clone(), item.clone()));
        }
        let payload = encode_release(spec, now_unix()?)?;
        let (seq, cas) = match &current {
            Some((_, item)) => {
                let next = item
                    .seq()
                    .checked_add(1)
                    .ok_or_else(|| Error::Dht("sequence number overflow".into()))?;
                (next, Some(item.seq()))
            }
            None => (1, None),
        };
        let item = MutableItem::new(key.signing_key(), &payload, seq, salt);
        self.put_item(item.clone(), cas).await?;
        let release = decode_release(item.value(), item.seq())?;
        Ok((release, item))
    }

    async fn put_item(&self, item: MutableItem, cas: Option<i64>) -> Result<()> {
        tokio::time::timeout(self.lookup_timeout, self.dht.put_mutable(item, cas))
            .await
            .map_err(|_| Error::Dht("DHT put timed out".into()))?
            .map_err(|err| Error::Dht(format!("mutable put failed: {err}")))?;
        Ok(())
    }
}

fn is_retryable(err: &Error) -> bool {
    matches!(err, Error::Dht(_) | Error::NotFound)
}
