//! HTTPS and HTTP/3 download of signed release artifacts.

use crate::error::{Error, Result};
use crate::hash::{SHA256_LEN, sha256_eq, sha256_hex};
use crate::metadata::{Release, validate_https_url};
use crate::tls::{TlsConfig, quinn_client_config};
use bytes::Buf;
use reqwest::redirect;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

const MAX_REDIRECTS: usize = 5;

/// Download policy.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// TLS trust settings.
    pub tls: TlsConfig,
    /// Prefer HTTP/3, then fall back to HTTPS over HTTP/2 or HTTP/1.1.
    pub http3_fallback: bool,
    /// Whole-request timeout.
    pub timeout: Duration,
    /// Hard cap on downloaded bytes, independent of the signed size.
    pub max_bytes: u64,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            tls: TlsConfig::default(),
            http3_fallback: true,
            timeout: Duration::from_secs(120),
            max_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}

/// A verified artifact written to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedArtifact {
    /// Destination path of the verified file.
    pub path: PathBuf,
    /// SHA-256 digest of the file.
    pub sha256: [u8; SHA256_LEN],
    /// Size of the file in bytes.
    pub size: u64,
    /// URL that successfully served the artifact.
    pub url: String,
    /// HTTP version used for the successful transfer.
    pub http_version: String,
}

/// Download a release from its signed URLs and verify size plus SHA-256.
///
/// # Errors
///
/// Returns [`Error::Download`] or [`Error::Integrity`] when every mirror fails.
pub async fn download_release(
    release: &Release,
    dest: impl AsRef<Path>,
    options: &DownloadOptions,
) -> Result<VerifiedArtifact> {
    release.validate()?;
    if release.size > options.max_bytes {
        return Err(Error::Download(format!(
            "signed size {} exceeds max download size {}",
            release.size, options.max_bytes
        )));
    }
    let dest = dest.as_ref();
    if dest.as_os_str().is_empty() {
        return Err(Error::Path(dest.to_path_buf()));
    }
    if dest.exists() && dest.is_dir() {
        return Err(Error::Path(dest.to_path_buf()));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut errors = Vec::new();
    for url in &release.urls {
        match download_one(url, dest, release, options).await {
            Ok(artifact) => return Ok(artifact),
            Err(err) => errors.push(format!("{url}: {err}")),
        }
    }
    Err(Error::Download(format!(
        "all download URLs failed: {}",
        errors.join("; ")
    )))
}

async fn download_one(
    url: &str,
    dest: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<VerifiedArtifact> {
    validate_https_url(url)?;
    let tmp = partial_path(dest);
    let http3_budget = http3_attempt_timeout(options);
    let result = if let Ok(Ok(version)) =
        tokio::time::timeout(http3_budget, download_http3(url, &tmp, release, options)).await
    {
        Ok(version)
    } else {
        let _ = fs::remove_file(&tmp);
        if options.http3_fallback {
            tokio::time::timeout(options.timeout, download_https(url, &tmp, release, options))
                .await
                .map_err(|_| Error::Download("https download timed out".into()))?
                .map_err(|https_err| {
                    Error::Download(format!("http3 failed; https fallback failed ({https_err})"))
                })
        } else {
            Err(Error::Download("http3 download failed or timed out".into()))
        }
    };

    match result {
        Ok(http_version) => finish_verified(&tmp, dest, release, url, http_version),
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(err)
        }
    }
}

async fn download_http3(
    start_url: &str,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<String> {
    let mut current = validate_https_url(start_url)?;
    for _ in 0..=MAX_REDIRECTS {
        match fetch_http3_once(&current, tmp, release, options).await? {
            FetchResult::Done => return Ok("HTTP/3".into()),
            FetchResult::Redirect(next) => current = next,
        }
    }
    Err(Error::Download("too many HTTP/3 redirects".into()))
}

enum FetchResult {
    Done,
    Redirect(Url),
}

async fn fetch_http3_once(
    url: &Url,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<FetchResult> {
    let host = url
        .host_str()
        .ok_or_else(|| Error::Url("download URL missing host".into()))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = resolve_all(host, port).await?;
    let mut last_err = Error::Download("quic connect failed".into());
    let mut connected = None;
    for addr in addrs {
        match connect_http3(addr, host, options).await {
            Ok(pair) => {
                connected = Some(pair);
                break;
            }
            Err(err) => last_err = err,
        }
    }
    let Some((endpoint, connection)) = connected else {
        return Err(last_err);
    };
    let quinn_conn = h3_quinn::Connection::new(connection);
    let (mut driver, mut sender) = h3::client::new(quinn_conn)
        .await
        .map_err(|err| Error::Download(format!("http3 client failed: {err}")))?;
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(url.as_str())
        .header(http::header::USER_AGENT, "syncbox/0.1")
        .body(())
        .map_err(|err| Error::Download(format!("invalid http3 request: {err}")))?;
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|err| Error::Download(format!("http3 request failed: {err}")))?;
    stream
        .finish()
        .await
        .map_err(|err| Error::Download(format!("http3 finish failed: {err}")))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|err| Error::Download(format!("http3 response failed: {err}")))?;
    let status = response.status();
    if status.is_redirection() {
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .ok_or_else(|| Error::Download("redirect missing Location".into()))?
            .to_str()
            .map_err(|_| Error::Download("redirect Location is not valid UTF-8".into()))?;
        let next = url
            .join(location)
            .map_err(|err| Error::Download(format!("invalid redirect: {err}")))?;
        drive.abort();
        endpoint.close(0_u32.into(), b"done");
        return Ok(FetchResult::Redirect(validate_https_url(next.as_str())?));
    }
    if !status.is_success() {
        drive.abort();
        endpoint.close(0_u32.into(), b"done");
        return Err(Error::Download(format!("http3 status {status}")));
    }
    if let Some(length) = content_length(response.headers())? {
        reject_length(length, release, options.max_bytes)?;
    }

    let mut file = File::create(tmp)?;
    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|err| Error::Download(format!("http3 body failed: {err}")))?
    {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            written = append_checked(&mut file, &mut hasher, bytes, written, release, options)?;
            chunk.advance(bytes.len());
        }
    }
    file.sync_all()?;
    drive.abort();
    endpoint.close(0_u32.into(), b"done");
    verify_written(written, &hasher.finalize().into(), release)?;
    Ok(FetchResult::Done)
}

async fn download_https(
    start_url: &str,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<String> {
    validate_https_url(start_url)?;
    crate::tls::install_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .timeout(options.timeout)
        .redirect(redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if attempt.url().scheme() != "https" {
                attempt.error("redirected away from https")
            } else {
                attempt.follow()
            }
        }));
    for der in &options.tls.extra_roots {
        let cert = reqwest::Certificate::from_der(der)
            .map_err(|err| Error::Download(format!("invalid extra CA certificate: {err}")))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder
        .build()
        .map_err(|err| Error::Download(format!("https client failed: {err}")))?;
    let mut response = client
        .get(start_url)
        .header(reqwest::header::USER_AGENT, "syncbox/0.1")
        .send()
        .await
        .map_err(|err| Error::Download(format!("https request failed: {err}")))?;
    if !response.status().is_success() {
        return Err(Error::Download(format!(
            "https status {}",
            response.status()
        )));
    }
    if let Some(length) = response.content_length() {
        reject_length(length, release, options.max_bytes)?;
    }
    let version = format!("{:?}", response.version());
    let mut file = File::create(tmp)?;
    let mut hasher = Sha256::new();
    let mut written = 0_u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| Error::Download(format!("https body failed: {err}")))?
    {
        written = append_checked(&mut file, &mut hasher, &chunk, written, release, options)?;
    }
    file.sync_all()?;
    verify_written(written, &hasher.finalize().into(), release)?;
    Ok(version)
}

fn append_checked(
    file: &mut File,
    hasher: &mut Sha256,
    bytes: &[u8],
    written: u64,
    release: &Release,
    options: &DownloadOptions,
) -> Result<u64> {
    let next = written
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| Error::Download("download size overflow".into()))?;
    if next > release.size || next > options.max_bytes {
        return Err(Error::Integrity(
            "download exceeded the signed artifact size".into(),
        ));
    }
    file.write_all(bytes)?;
    hasher.update(bytes);
    Ok(next)
}

fn verify_written(written: u64, digest: &[u8; SHA256_LEN], release: &Release) -> Result<()> {
    if written != release.size {
        return Err(Error::Integrity(format!(
            "downloaded {written} bytes, signed size is {}",
            release.size
        )));
    }
    if !sha256_eq(digest, &release.sha256) {
        return Err(Error::Integrity(format!(
            "sha256 mismatch: got {}, expected {}",
            sha256_hex(digest),
            release.sha256_hex()
        )));
    }
    Ok(())
}

fn finish_verified(
    tmp: &Path,
    dest: &Path,
    release: &Release,
    url: &str,
    http_version: String,
) -> Result<VerifiedArtifact> {
    crate::fsutil::sync_path(tmp)?;
    fs::rename(tmp, dest)?;
    crate::fsutil::sync_path(dest)?;
    let (digest, size) = crate::hash::hash_file(dest)?;
    if size != release.size || !sha256_eq(&digest, &release.sha256) {
        let _ = fs::remove_file(dest);
        return Err(Error::Integrity(
            "verified rename did not match the signed artifact".into(),
        ));
    }
    Ok(VerifiedArtifact {
        path: dest.to_path_buf(),
        sha256: release.sha256,
        size: release.size,
        url: url.to_owned(),
        http_version,
    })
}

fn http3_attempt_timeout(options: &DownloadOptions) -> Duration {
    let half = options.timeout / 2;
    let cap = Duration::from_secs(8);
    half.min(cap).max(Duration::from_secs(2))
}

fn partial_path(dest: &Path) -> PathBuf {
    let mut tmp = dest.as_os_str().to_os_string();
    tmp.push(".syncbox-partial");
    PathBuf::from(tmp)
}

fn reject_length(length: u64, release: &Release, max_bytes: u64) -> Result<()> {
    if length != release.size {
        return Err(Error::Integrity(format!(
            "Content-Length {length} does not match signed size {}",
            release.size
        )));
    }
    if length > max_bytes {
        return Err(Error::Download(
            "Content-Length exceeds max download size".into(),
        ));
    }
    Ok(())
}

fn content_length(headers: &http::HeaderMap) -> Result<Option<u64>> {
    match headers.get(http::header::CONTENT_LENGTH) {
        None => Ok(None),
        Some(value) => {
            let text = value
                .to_str()
                .map_err(|_| Error::Download("invalid Content-Length".into()))?;
            let length = text
                .parse::<u64>()
                .map_err(|_| Error::Download("invalid Content-Length".into()))?;
            Ok(Some(length))
        }
    }
}

async fn resolve_all(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| Error::Download(format!("dns lookup failed: {err}")))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(Error::Download(format!(
            "dns lookup returned no addresses for {host}"
        )));
    }
    Ok(addrs)
}

async fn connect_http3(
    addr: SocketAddr,
    host: &str,
    options: &DownloadOptions,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let bind: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = quinn::Endpoint::client(bind)
        .map_err(|err| Error::Download(format!("quic endpoint failed: {err}")))?;
    let mut client_config = quinn_client_config(&options.tls)?;
    let mut transport = quinn::TransportConfig::default();
    let idle = quinn::IdleTimeout::try_from(Duration::from_secs(5))
        .map_err(|err| Error::Download(format!("quic idle timeout invalid: {err}")))?;
    transport.max_idle_timeout(Some(idle));
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);
    let connecting = endpoint
        .connect(addr, host)
        .map_err(|err| Error::Download(format!("quic connect failed: {err}")))?;
    let connection = connecting
        .await
        .map_err(|err| Error::Download(format!("quic handshake failed: {err}")))?;
    Ok((endpoint, connection))
}
