//! KDL configuration for publishers and clients.

use crate::dht::DhtConfig;
use crate::download::DownloadOptions;
use crate::error::{Error, Result};
use crate::hash::sha256_from_hex;
use crate::keys::PublicKey;
use crate::metadata::ReleaseSpec;
use kdl::{KdlDocument, KdlNode, KdlValue};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Client-side configuration loaded from KDL.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Pinned publisher public key.
    pub publisher_key: PublicKey,
    /// Optional BEP 44 salt, typically the release channel.
    pub salt: Option<Vec<u8>>,
    /// Path used to persist the last accepted sequence number.
    pub state_path: PathBuf,
    /// Directory or file path for downloaded artifacts.
    pub download_path: PathBuf,
    /// Currently installed sequence number. When `None`, state is loaded from disk.
    pub installed_seq: Option<i64>,
    /// Optional product name that discovered metadata must match.
    pub expected_name: Option<String>,
    /// Optional channel that discovered metadata must match.
    pub expected_channel: Option<String>,
    /// DHT settings.
    pub dht: DhtConfig,
    /// Download settings.
    pub download: DownloadOptions,
}

/// Publisher-side configuration loaded from KDL.
#[derive(Debug, Clone)]
pub struct PublisherConfig {
    /// Path to the Ed25519 secret seed.
    pub key_path: PathBuf,
    /// Optional BEP 44 salt.
    pub salt: Option<Vec<u8>>,
    /// How often to re-announce the current DHT item.
    pub republish_interval: Duration,
    /// DHT settings.
    pub dht: DhtConfig,
    /// Release to publish.
    pub release: ReleaseSpec,
}

/// Load a client config from a KDL file.
///
/// # Errors
///
/// Returns [`Error::Config`] when required fields are missing or invalid.
pub fn load_client_config(path: impl AsRef<Path>) -> Result<ClientConfig> {
    let doc = read_doc(path)?;
    let client = child_or_root(&doc, "client")?;
    let publisher_key = PublicKey::from_hex(&required_string(client, "publisher-key")?)?;
    let salt = optional_salt(client)?;
    let state_path = optional_string(client, "state-path")?
        .map_or_else(|| PathBuf::from("syncbox-state.kdl"), PathBuf::from);
    let download_path = optional_string(client, "download-path")?
        .map_or_else(|| PathBuf::from("updates"), PathBuf::from);
    let installed_seq = optional_i64(client, "installed-seq")?;
    let expected_name = optional_string(client, "expected-name")?;
    let expected_channel = optional_string(client, "expected-channel")?;
    let mut download = DownloadOptions::default();
    if let Some(flag) = optional_bool(client, "http3-fallback")? {
        download.http3_fallback = flag;
    }
    if let Some(max_bytes) = optional_u64(client, "max-bytes")? {
        download.max_bytes = max_bytes;
    }
    if let Some(timeout) = optional_u64(client, "timeout-secs")? {
        download.timeout = Duration::from_secs(timeout);
    }
    Ok(ClientConfig {
        publisher_key,
        salt,
        state_path,
        download_path,
        installed_seq,
        expected_name,
        expected_channel,
        dht: load_dht(&doc)?,
        download,
    })
}

/// Load a publisher config from a KDL file.
///
/// # Errors
///
/// Returns [`Error::Config`] when required fields are missing or invalid.
pub fn load_publisher_config(path: impl AsRef<Path>) -> Result<PublisherConfig> {
    let doc = read_doc(path)?;
    let publisher = child_or_root(&doc, "publisher")?;
    let key_path = PathBuf::from(required_string(publisher, "key-path")?);
    let salt = optional_salt(publisher)?;
    let republish_interval =
        Duration::from_secs(optional_u64(publisher, "republish-interval-secs")?.unwrap_or(3600));
    let release_node = doc
        .get("release")
        .ok_or_else(|| Error::Config("publisher config missing release node".into()))?;
    let mut urls = Vec::new();
    if let Some(children) = release_node.children() {
        for node in children.nodes() {
            if node.name().value() == "url" {
                urls.push(arg_string(node)?);
            }
        }
    }
    if urls.is_empty()
        && let Some(url) = optional_string(release_node, "url")?
    {
        urls.push(url);
    }
    let spec = ReleaseSpec {
        name: required_string(release_node, "name")?,
        version: required_string(release_node, "version")?,
        channel: required_string(release_node, "channel")?,
        urls,
        sha256: sha256_from_hex(&required_string(release_node, "sha256")?)?,
        size: required_u64(release_node, "size")?,
    };
    spec.validate()?;
    Ok(PublisherConfig {
        key_path,
        salt,
        republish_interval,
        dht: load_dht(&doc)?,
        release: spec,
    })
}

fn read_doc(path: impl AsRef<Path>) -> Result<KdlDocument> {
    let text = fs::read_to_string(path)?;
    KdlDocument::parse(&text).map_err(|err| Error::Config(format!("invalid KDL: {err}")))
}

fn load_dht(doc: &KdlDocument) -> Result<DhtConfig> {
    let mut config = DhtConfig::default();
    let Some(node) = doc.get("dht") else {
        return Ok(config);
    };
    if let Some(children) = node.children() {
        let mut bootstrap = Vec::new();
        for child in children.nodes() {
            if child.name().value() == "bootstrap" {
                bootstrap.push(arg_string(child)?);
            }
        }
        if !bootstrap.is_empty() {
            config.bootstrap = Some(bootstrap);
        }
    }
    if let Some(bind) = optional_string(node, "bind")? {
        config.bind_address = bind
            .parse::<Ipv4Addr>()
            .map_err(|err| Error::Config(format!("invalid dht bind address: {err}")))?;
    }
    if let Some(timeout) = optional_u64(node, "bootstrap-timeout-secs")? {
        config.bootstrap_timeout = Duration::from_secs(timeout);
    }
    Ok(config)
}

fn child_or_root<'a>(doc: &'a KdlDocument, name: &str) -> Result<&'a KdlNode> {
    doc.get(name)
        .ok_or_else(|| Error::Config(format!("config missing {name} node")))
}

fn required_string(node: &KdlNode, key: &str) -> Result<String> {
    optional_string(node, key)?.ok_or_else(|| Error::Config(format!("missing {key}")))
}

fn optional_string(node: &KdlNode, key: &str) -> Result<Option<String>> {
    match node.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_string()
            .map(|text| Some(text.to_owned()))
            .ok_or_else(|| Error::Config(format!("{key} must be a string"))),
    }
}

fn optional_bool(node: &KdlNode, key: &str) -> Result<Option<bool>> {
    match node.get(key) {
        None => Ok(None),
        Some(KdlValue::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(Error::Config(format!("{key} must be a boolean"))),
    }
}

fn optional_i64(node: &KdlNode, key: &str) -> Result<Option<i64>> {
    match node.get(key) {
        None => Ok(None),
        Some(value) => {
            let number = value
                .as_integer()
                .ok_or_else(|| Error::Config(format!("{key} must be an integer")))?;
            Ok(Some(i64::try_from(number).map_err(|_| {
                Error::Config(format!("{key} is out of range"))
            })?))
        }
    }
}

fn optional_u64(node: &KdlNode, key: &str) -> Result<Option<u64>> {
    match optional_i64(node, key)? {
        None => Ok(None),
        Some(value) => {
            Ok(Some(u64::try_from(value).map_err(|_| {
                Error::Config(format!("{key} must be non-negative"))
            })?))
        }
    }
}

fn required_u64(node: &KdlNode, key: &str) -> Result<u64> {
    optional_u64(node, key)?.ok_or_else(|| Error::Config(format!("missing {key}")))
}

fn optional_salt(node: &KdlNode) -> Result<Option<Vec<u8>>> {
    Ok(optional_string(node, "salt")?.map(String::into_bytes))
}

fn arg_string(node: &KdlNode) -> Result<String> {
    node.get(0)
        .and_then(KdlValue::as_string)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            Error::Config(format!(
                "{} requires a string argument",
                node.name().value()
            ))
        })
}
