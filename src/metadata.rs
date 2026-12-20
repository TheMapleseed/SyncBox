//! Signed release metadata stored in BEP 44 mutable DHT items.

use crate::bencode::{MAX_BENCODE_VALUE, Value, dict};
use crate::error::{Error, Result};
use crate::hash::{SHA256_LEN, sha256_hex};
use crate::keys::PublicKey;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

/// Current metadata schema version.
pub const SCHEMA_VERSION: i64 = 1;
/// Maximum number of mirror URLs packed into one DHT payload.
pub const MAX_URLS: usize = 4;
/// Maximum product, channel, or version field length.
pub const MAX_FIELD_LEN: usize = 32;
/// Maximum URL length.
pub const MAX_URL_LEN: usize = 256;

/// Release metadata published to the DHT. The binary itself stays on HTTPS hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Product name.
    pub name: String,
    /// Version string such as `1.4.2`.
    pub version: String,
    /// Release channel such as `stable`.
    pub channel: String,
    /// HTTPS download URLs, tried in order.
    pub urls: Vec<String>,
    /// SHA-256 digest of the binary.
    pub sha256: [u8; SHA256_LEN],
    /// Exact size of the binary in bytes.
    pub size: u64,
    /// Unix timestamp when the release was published.
    pub published_at: u64,
    /// BEP 44 sequence number of the DHT item that carried this metadata.
    pub seq: i64,
}

/// Inputs required to publish a new release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSpec {
    /// Product name.
    pub name: String,
    /// Version string such as `1.4.2`.
    pub version: String,
    /// Release channel such as `stable`.
    pub channel: String,
    /// HTTPS download URLs, tried in order.
    pub urls: Vec<String>,
    /// SHA-256 digest of the binary.
    pub sha256: [u8; SHA256_LEN],
    /// Exact size of the binary in bytes.
    pub size: u64,
}

impl ReleaseSpec {
    /// Build a spec by hashing a local artifact.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be hashed or the spec is invalid.
    pub fn from_file(
        name: impl Into<String>,
        version: impl Into<String>,
        channel: impl Into<String>,
        urls: Vec<String>,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        let (sha256, size) = crate::hash::hash_file(path)?;
        let spec = Self {
            name: name.into(),
            version: version.into(),
            channel: channel.into(),
            urls,
            sha256,
            size,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validate field lengths, URLs, and payload size.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Metadata`] or [`Error::Url`] when the spec cannot be published.
    pub fn validate(&self) -> Result<()> {
        validate_field("name", &self.name)?;
        validate_field("version", &self.version)?;
        validate_field("channel", &self.channel)?;
        if self.size == 0 {
            return Err(Error::Metadata(
                "release size must be greater than 0".into(),
            ));
        }
        if self.urls.is_empty() || self.urls.len() > MAX_URLS {
            return Err(Error::Metadata(format!(
                "release must include 1 to {MAX_URLS} download URLs"
            )));
        }
        for url in &self.urls {
            validate_https_url(url)?;
        }
        let encoded = encode_payload(self, now_unix()?)?;
        ensure_fits(&encoded)?;
        Ok(())
    }
}

impl Release {
    /// Return the SHA-256 digest as lowercase hex.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        sha256_hex(&self.sha256)
    }

    /// Return true when this signed record describes the same artifact as `spec`.
    #[must_use]
    pub fn matches_spec(&self, spec: &ReleaseSpec) -> bool {
        self.name == spec.name
            && self.version == spec.version
            && self.channel == spec.channel
            && self.urls == spec.urls
            && self.sha256 == spec.sha256
            && self.size == spec.size
    }

    /// Re-validate a decoded release before download.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Metadata`] or [`Error::Url`] when the record is not downloadable.
    pub fn validate(&self) -> Result<()> {
        ReleaseSpec {
            name: self.name.clone(),
            version: self.version.clone(),
            channel: self.channel.clone(),
            urls: self.urls.clone(),
            sha256: self.sha256,
            size: self.size,
        }
        .validate()?;
        if self.seq < 1 {
            return Err(Error::Metadata("sequence number must be positive".into()));
        }
        Ok(())
    }
}

/// Encode release metadata as a bencode dictionary.
///
/// # Errors
///
/// Returns [`Error::Metadata`] when the payload cannot be encoded or exceeds BEP 44 limits.
pub fn encode_release(spec: &ReleaseSpec, published_at: u64) -> Result<Vec<u8>> {
    spec.validate()?;
    let encoded = encode_payload(spec, published_at)?;
    ensure_fits(&encoded)?;
    Ok(encoded)
}

/// Decode and validate a DHT payload.
///
/// # Errors
///
/// Returns [`Error::Metadata`] when the payload is malformed or fails policy checks.
pub fn decode_release(bytes: &[u8], seq: i64) -> Result<Release> {
    if seq < 1 {
        return Err(Error::Metadata("sequence number must be positive".into()));
    }
    let value = Value::decode(bytes)?;
    let map = value.as_dict()?;
    reject_unknown_keys(map)?;
    let schema = required(map, b"v")?.as_int()?;
    if schema != SCHEMA_VERSION {
        return Err(Error::Metadata(format!(
            "unsupported metadata schema {schema}"
        )));
    }
    let name = required(map, b"name")?.as_str()?.to_owned();
    let version = required(map, b"ver")?.as_str()?.to_owned();
    let channel = required(map, b"ch")?.as_str()?.to_owned();
    validate_field("name", &name)?;
    validate_field("version", &version)?;
    validate_field("channel", &channel)?;
    let size_i = required(map, b"sz")?.as_int()?;
    let size = u64::try_from(size_i)
        .map_err(|_| Error::Metadata("release size must be a positive integer".into()))?;
    if size == 0 {
        return Err(Error::Metadata(
            "release size must be greater than 0".into(),
        ));
    }
    let published_i = required(map, b"t")?.as_int()?;
    let published_at = u64::try_from(published_i)
        .map_err(|_| Error::Metadata("published timestamp must be non-negative".into()))?;
    let sha_bytes = required(map, b"sha")?.as_bytes()?;
    let sha256: [u8; SHA256_LEN] = sha_bytes
        .try_into()
        .map_err(|_| Error::Metadata("sha256 must be 32 bytes".into()))?;
    let urls = required(map, b"url")?
        .as_list()?
        .iter()
        .map(|item| {
            let url = item.as_str()?.to_owned();
            validate_https_url(&url)?;
            Ok(url)
        })
        .collect::<Result<Vec<_>>>()?;
    if urls.is_empty() || urls.len() > MAX_URLS {
        return Err(Error::Metadata(format!(
            "release must include 1 to {MAX_URLS} download URLs"
        )));
    }
    Ok(Release {
        name,
        version,
        channel,
        urls,
        sha256,
        size,
        published_at,
        seq,
    })
}

/// DHT target for a publisher key and optional salt: SHA-1(public_key + salt).
#[must_use]
pub fn dht_target(public_key: &PublicKey, salt: Option<&[u8]>) -> [u8; 20] {
    *mainline::MutableItem::target_from_key(public_key.as_bytes(), salt).as_bytes()
}

fn encode_payload(spec: &ReleaseSpec, published_at: u64) -> Result<Vec<u8>> {
    let size = i64::try_from(spec.size)
        .map_err(|_| Error::Metadata("release size exceeds signed 64-bit range".into()))?;
    let published = i64::try_from(published_at)
        .map_err(|_| Error::Metadata("timestamp exceeds signed 64-bit range".into()))?;
    let urls = spec
        .urls
        .iter()
        .map(|url| Value::Bytes(url.as_bytes().to_vec()))
        .collect();
    Ok(dict([
        ("ch", Value::Bytes(spec.channel.as_bytes().to_vec())),
        ("name", Value::Bytes(spec.name.as_bytes().to_vec())),
        ("sha", Value::Bytes(spec.sha256.to_vec())),
        ("sz", Value::Int(size)),
        ("t", Value::Int(published)),
        ("url", Value::List(urls)),
        ("v", Value::Int(SCHEMA_VERSION)),
        ("ver", Value::Bytes(spec.version.as_bytes().to_vec())),
    ])
    .encode())
}

fn ensure_fits(payload: &[u8]) -> Result<()> {
    // mainline stores `v` as a bencode byte string: "<len>:<payload>".
    let encoded_len = payload.len().to_string().len() + 1 + payload.len();
    if encoded_len > MAX_BENCODE_VALUE {
        return Err(Error::Metadata(format!(
            "encoded DHT payload is {encoded_len} bytes; BEP 44 allows at most {MAX_BENCODE_VALUE}"
        )));
    }
    Ok(())
}

fn required<'a>(
    map: &'a std::collections::BTreeMap<Vec<u8>, Value>,
    key: &[u8],
) -> Result<&'a Value> {
    map.get(key)
        .ok_or_else(|| Error::Metadata(format!("missing field {}", String::from_utf8_lossy(key))))
}

fn reject_unknown_keys(map: &std::collections::BTreeMap<Vec<u8>, Value>) -> Result<()> {
    const ALLOWED: [&[u8]; 8] = [b"ch", b"name", b"sha", b"sz", b"t", b"url", b"v", b"ver"];
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_slice()) {
            return Err(Error::Metadata(format!(
                "unknown metadata field {}",
                String::from_utf8_lossy(key)
            )));
        }
    }
    Ok(())
}

fn url_host_name(url: &Url) -> Result<String> {
    match url.host() {
        Some(url::Host::Domain(host)) => {
            validate_download_host(host)?;
            Ok(host.to_owned())
        }
        Some(url::Host::Ipv4(addr)) => Ok(addr.to_string()),
        Some(url::Host::Ipv6(addr)) => Ok(addr.to_string()),
        None => Err(Error::Url("download URLs must include a host".into())),
    }
}

fn strip_host_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn normalize_match_host(host: &str) -> String {
    let host = strip_host_brackets(host).trim_end_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    host.to_ascii_lowercase()
}

fn validate_field(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_FIELD_LEN {
        return Err(Error::Metadata(format!(
            "{label} must be 1 to {MAX_FIELD_LEN} characters"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(Error::Metadata(format!(
            "{label} may contain only ASCII letters, digits, '.', '_', '+', and '-'"
        )));
    }
    Ok(())
}

/// Validate that a download URL is HTTPS and well-formed.
///
/// # Errors
///
/// Returns [`Error::Url`] when the URL is not an acceptable HTTPS download target.
pub fn validate_https_url(raw: &str) -> Result<Url> {
    if raw.len() > MAX_URL_LEN {
        return Err(Error::Url(format!("URL exceeds {MAX_URL_LEN} characters")));
    }
    let url = Url::parse(raw).map_err(|err| Error::Url(format!("invalid URL: {err}")))?;
    if url.scheme() != "https" {
        return Err(Error::Url("download URLs must use https".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::Url(
            "download URLs must not include credentials".into(),
        ));
    }
    url_host_name(&url)?;
    if url.fragment().is_some() {
        return Err(Error::Url(
            "download URLs must not include fragments".into(),
        ));
    }
    Ok(url)
}

/// Validate a DNS name, subdomain, or IP address used as a download host.
///
/// # Errors
///
/// Returns [`Error::Url`] when the host is not a usable download name.
pub fn validate_download_host(host: &str) -> Result<()> {
    let host = strip_host_brackets(host);
    if host.is_empty() || host.len() > 253 {
        return Err(Error::Url(
            "download host must be 1 to 253 characters".into(),
        ));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(Error::Url("download host is not a valid DNS name".into()));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::Url(
                "download host labels must be 1 to 63 characters".into(),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Error::Url(
                "download host labels must not start or end with '-'".into(),
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Error::Url(
                "download host may contain only ASCII letters, digits, '.', and '-'".into(),
            ));
        }
    }
    Ok(())
}

/// Return true when `host` is exactly `allowed` or a subdomain of `allowed`.
#[must_use]
pub fn host_matches_allowed(host: &str, allowed: &str) -> bool {
    let host = normalize_match_host(host);
    let allowed = normalize_match_host(allowed);
    if let (Ok(left), Ok(right)) = (
        host.parse::<std::net::IpAddr>(),
        allowed.parse::<std::net::IpAddr>(),
    ) {
        return left == right;
    }
    host == allowed || host.ends_with(&format!(".{allowed}"))
}

/// Require every download URL host to match an assigned host or subdomain.
///
/// An empty allow-list accepts any validated HTTPS host.
///
/// # Errors
///
/// Returns [`Error::Url`] when a URL host is outside the assigned names.
pub fn enforce_allowed_hosts(urls: &[String], allowed_hosts: &[String]) -> Result<()> {
    if allowed_hosts.is_empty() {
        return Ok(());
    }
    for allowed in allowed_hosts {
        validate_download_host(allowed)?;
    }
    for raw in urls {
        let url = validate_https_url(raw)?;
        let host = url_host_name(&url)?;
        if !allowed_hosts
            .iter()
            .any(|allowed| host_matches_allowed(&host, allowed))
        {
            return Err(Error::Url(format!(
                "download host {host} is not an assigned subdomain"
            )));
        }
    }
    Ok(())
}

pub(crate) fn now_unix() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::Metadata("system clock is before Unix epoch".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_spec() -> ReleaseSpec {
        ReleaseSpec {
            name: "syncbox".into(),
            version: "1.2.3".into(),
            channel: "stable".into(),
            urls: vec!["https://cdn.example/syncbox-1.2.3.zip".into()],
            sha256: [0x11; 32],
            size: 4096,
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let spec = sample_spec();
        let encoded = encode_release(&spec, 1_700_000_000).unwrap();
        let release = decode_release(&encoded, 7).unwrap();
        assert_eq!(release.version, "1.2.3");
        assert_eq!(release.seq, 7);
        assert_eq!(release.size, 4096);
        assert_eq!(release.urls, spec.urls);
    }

    #[test]
    fn rejects_http_url() {
        let mut spec = sample_spec();
        spec.urls = vec!["http://cdn.example/app.zip".into()];
        assert!(spec.validate().is_err());
    }

    #[test]
    fn accepts_assigned_subdomain_url() {
        let mut spec = sample_spec();
        spec.urls = vec!["https://updates.cdn.example/syncbox-1.2.3.zip".into()];
        spec.validate().unwrap();
        enforce_allowed_hosts(&spec.urls, &["cdn.example".into()]).unwrap();
        enforce_allowed_hosts(&spec.urls, &["updates.cdn.example".into()]).unwrap();
        assert!(enforce_allowed_hosts(&spec.urls, &["other.example".into()]).is_err());
    }

    #[test]
    fn accepts_ipv6_download_url() {
        let mut spec = sample_spec();
        spec.urls = vec!["https://[::1]/syncbox-1.2.3.zip".into()];
        spec.validate().unwrap();
        enforce_allowed_hosts(&spec.urls, &["::1".into()]).unwrap();
        enforce_allowed_hosts(&spec.urls, &["[::1]".into()]).unwrap();
        assert!(enforce_allowed_hosts(&spec.urls, &["127.0.0.1".into()]).is_err());
        assert!(host_matches_allowed("::1", "[::1]"));
    }
}
