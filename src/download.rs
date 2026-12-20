//! HTTP/3 download of signed release artifacts.

use crate::error::{Error, Result};
use crate::hash::{SHA256_LEN, sha256_eq, sha256_hex};
use crate::metadata::{Release, enforce_allowed_hosts, validate_https_url};
use crate::tls::{TlsConfig, quinn_client_config};
use bytes::Buf;
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

const MAX_REDIRECTS: usize = 5;
const USER_AGENT: &str = concat!("syncbox/", env!("CARGO_PKG_VERSION"));

/// Download policy.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// TLS trust settings.
    pub tls: TlsConfig,
    /// Whole-request timeout.
    pub timeout: Duration,
    /// Hard cap on downloaded bytes, independent of the signed size.
    pub max_bytes: u64,
    /// Assigned download hosts and parent domains. Empty accepts any valid host.
    ///
    /// A host matches when it equals an entry or is a subdomain of that entry,
    /// so `cdn.example` allows `updates.cdn.example`.
    pub allowed_hosts: Vec<String>,
    /// How long to wait before retrying a failed update.
    pub retry_interval: Duration,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            tls: TlsConfig::default(),
            timeout: Duration::from_secs(120),
            max_bytes: 2 * 1024 * 1024 * 1024,
            allowed_hosts: Vec::new(),
            retry_interval: Duration::from_secs(60),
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

/// Download a release over HTTP/3 from its signed URLs and verify size plus SHA-256.
///
/// Interrupted transfers keep a partial file and KDL checkpoint so the next
/// attempt can resume with an HTTP/3 `Range` request.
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
    enforce_allowed_hosts(&release.urls, &options.allowed_hosts)?;
    if options.timeout.is_zero() {
        return Err(Error::Download(
            "download timeout must be greater than 0".into(),
        ));
    }
    if options.max_bytes == 0 {
        return Err(Error::Download(
            "max download size must be greater than 0".into(),
        ));
    }
    if options.retry_interval.is_zero() {
        return Err(Error::Download(
            "retry interval must be greater than 0".into(),
        ));
    }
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
    crate::fsutil::reject_non_file_dest(dest)?;
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut errors = Vec::new();
    let mut last_error = None;
    let mut retryable_failure = false;
    for url in &release.urls {
        match download_one(url, dest, release, options).await {
            Ok(artifact) => return Ok(artifact),
            Err(err) => {
                if err.is_retryable() {
                    retryable_failure = true;
                }
                errors.push(format!("{url}: {err}"));
                last_error = Some(err);
            }
        }
    }
    if (!retryable_failure || release.urls.len() == 1)
        && let Some(err) = last_error
    {
        return Err(err);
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
    enforce_allowed_hosts(&[url.to_owned()], &options.allowed_hosts)?;
    let tmp = partial_path(dest);
    let result = match tokio::time::timeout(
        options.timeout,
        download_http3(url, dest, &tmp, release, options),
    )
    .await
    {
        Ok(Ok(version)) => Ok(version),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(Error::Download("http3 download timed out".into())),
    };

    match result {
        Ok(http_version) => finish_verified(&tmp, dest, release, url, http_version),
        Err(err) => {
            if matches!(err, Error::Integrity(_)) {
                discard_partial(dest, &tmp);
            }
            Err(err)
        }
    }
}

fn discard_partial(dest: &Path, tmp: &Path) {
    let _ = fs::remove_file(tmp);
    crate::checkpoint::clear_checkpoint(dest);
}

async fn download_http3(
    start_url: &str,
    dest: &Path,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<String> {
    let mut current = validate_https_url(start_url)?;
    enforce_allowed_hosts(&[current.as_str().to_owned()], &options.allowed_hosts)?;
    for _ in 0..=MAX_REDIRECTS {
        match fetch_http3_once(&current, dest, tmp, release, options).await? {
            FetchResult::Done => return Ok("HTTP/3".into()),
            FetchResult::Redirect(next) => {
                enforce_allowed_hosts(&[next.as_str().to_owned()], &options.allowed_hosts)?;
                current = next;
            }
        }
    }
    Err(Error::Download("too many HTTP/3 redirects".into()))
}

enum FetchResult {
    Done,
    Redirect(Url),
}

struct PartialDownload {
    file: File,
    written: u64,
}

struct DownloadTarget<'a> {
    dest: &'a Path,
    tmp: &'a Path,
    release: &'a Release,
}

async fn fetch_http3_once(
    url: &Url,
    dest: &Path,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
) -> Result<FetchResult> {
    let mut partial = prepare_partial(dest, tmp, release)?;
    if partial.written == release.size {
        verify_partial_file(tmp, release)?;
        return Ok(FetchResult::Done);
    }

    let (session, mut sender) = match open_http3(url, options).await {
        Ok(pair) => pair,
        Err(err) => {
            persist_progress(dest, tmp, release, &mut partial)?;
            return Err(err);
        }
    };
    let _session = session;

    let requested_range = partial.written;
    let mut stream = send_download_request(&mut sender, url, requested_range).await?;
    let response = stream
        .recv_response()
        .await
        .map_err(|err| Error::Download(format!("http3 response failed: {err}")))?;
    let target = DownloadTarget { dest, tmp, release };
    if let Some(result) = handle_preamble(
        url,
        &target,
        &mut partial,
        requested_range,
        &response,
        options,
    )? {
        return Ok(result);
    }

    let body_result = read_body(stream, dest, tmp, release, options, &mut partial).await;
    persist_progress(dest, tmp, release, &mut partial)?;
    body_result?;
    if partial.written < release.size {
        return Err(Error::Download(format!(
            "downloaded {} bytes, signed size is {}",
            partial.written, release.size
        )));
    }
    verify_partial_file(tmp, release)?;
    Ok(FetchResult::Done)
}

async fn open_http3(
    url: &Url,
    options: &DownloadOptions,
) -> Result<(
    Http3Session,
    h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
)> {
    let host = download_host(url)?;
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = resolve_all(&host, port).await?;
    let mut last_err = Error::Download("quic connect failed".into());
    let mut connected = None;
    for addr in addrs {
        match connect_http3(addr, &host, options).await {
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
    let (mut driver, sender) = h3::client::new(quinn_conn)
        .await
        .map_err(|err| Error::Download(format!("http3 client failed: {err}")))?;
    let session = Http3Session {
        drive: tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }),
        endpoint,
    };
    Ok((session, sender))
}

async fn send_download_request(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
    url: &Url,
    requested_range: u64,
) -> Result<h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>> {
    let mut request = http::Request::builder()
        .method(http::Method::GET)
        .uri(url.as_str())
        .header(http::header::USER_AGENT, USER_AGENT)
        .header(http::header::ACCEPT_ENCODING, "identity");
    if requested_range > 0 {
        request = request.header(http::header::RANGE, format!("bytes={requested_range}-"));
    }
    let request = request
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
    Ok(stream)
}

fn handle_preamble(
    url: &Url,
    target: &DownloadTarget<'_>,
    partial: &mut PartialDownload,
    requested_range: u64,
    response: &http::Response<()>,
    options: &DownloadOptions,
) -> Result<Option<FetchResult>> {
    let status = response.status();
    if status.is_redirection() {
        persist_progress(target.dest, target.tmp, target.release, partial)?;
        let location = response
            .headers()
            .get(http::header::LOCATION)
            .ok_or_else(|| Error::Download("redirect missing Location".into()))?
            .to_str()
            .map_err(|_| Error::Download("redirect Location is not valid UTF-8".into()))?;
        let next = url
            .join(location)
            .map_err(|err| Error::Download(format!("invalid redirect: {err}")))?;
        return Ok(Some(FetchResult::Redirect(validate_https_url(
            next.as_str(),
        )?)));
    }
    if status == http::StatusCode::RANGE_NOT_SATISFIABLE {
        persist_progress(target.dest, target.tmp, target.release, partial)?;
        if partial.written == target.release.size {
            verify_partial_file(target.tmp, target.release)?;
            return Ok(Some(FetchResult::Done));
        }
        reset_partial(target.dest, target.tmp, target.release, partial)?;
        return Err(Error::Download(
            "http3 range was not satisfiable; checkpoint reset".into(),
        ));
    }
    if !status.is_success() {
        persist_progress(target.dest, target.tmp, target.release, partial)?;
        return Err(Error::Download(format!("http3 status {status}")));
    }
    reject_encoded(response.headers())?;
    accept_resume_status(target, partial, requested_range, status, response.headers())?;
    let remaining = target.release.size.saturating_sub(partial.written);
    if let Some(length) = content_length(response.headers())? {
        reject_length(length, remaining, options.max_bytes)?;
    }
    Ok(None)
}

fn accept_resume_status(
    target: &DownloadTarget<'_>,
    partial: &mut PartialDownload,
    requested_range: u64,
    status: http::StatusCode,
    headers: &http::HeaderMap,
) -> Result<()> {
    if requested_range > 0 && status == http::StatusCode::OK {
        if let Some(length) = content_length(headers)?
            && length != target.release.size
        {
            persist_progress(target.dest, target.tmp, target.release, partial)?;
            return Err(Error::Download(
                "resume response ignored Range without a full body".into(),
            ));
        }
        reset_partial(target.dest, target.tmp, target.release, partial)?;
        return Ok(());
    }
    if requested_range > 0 {
        if status != http::StatusCode::PARTIAL_CONTENT {
            persist_progress(target.dest, target.tmp, target.release, partial)?;
            return Err(Error::Download(format!(
                "http3 resume expected 206, got {status}"
            )));
        }
        validate_content_range(headers, requested_range, target.release.size)?;
        return Ok(());
    }
    if status != http::StatusCode::OK {
        persist_progress(target.dest, target.tmp, target.release, partial)?;
        return Err(Error::Download(format!("http3 expected 200, got {status}")));
    }
    Ok(())
}

async fn read_body(
    mut stream: h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    dest: &Path,
    tmp: &Path,
    release: &Release,
    options: &DownloadOptions,
    partial: &mut PartialDownload,
) -> Result<()> {
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|err| Error::Download(format!("http3 body failed: {err}")))?
    {
        while chunk.has_remaining() {
            let bytes = chunk.chunk();
            let remaining = release.size.saturating_sub(partial.written);
            let take = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            if take == 0 {
                break;
            }
            partial.written = append_checked(
                &mut partial.file,
                &bytes[..take],
                partial.written,
                release,
                options,
            )?;
            chunk.advance(take);
        }
        persist_progress(dest, tmp, release, partial)?;
        if partial.written == release.size {
            break;
        }
    }
    Ok(())
}

fn prepare_partial(dest: &Path, tmp: &Path, release: &Release) -> Result<PartialDownload> {
    crate::fsutil::reject_symlink(tmp)?;
    let checkpoint = if let Ok(value) = crate::checkpoint::load_checkpoint(dest, release) {
        value
    } else {
        crate::checkpoint::clear_checkpoint(dest);
        None
    };
    if let Some(checkpoint) = checkpoint
        && checkpoint.written > 0
    {
        match fs::symlink_metadata(tmp) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(Error::Path(tmp.to_path_buf()));
            }
            Ok(meta)
                if meta.len() >= checkpoint.written
                    && checkpoint.written <= release.size
                    && crate::fsutil::reject_shared_inode(tmp, &meta).is_ok() =>
            {
                if meta.len() > checkpoint.written {
                    crate::fsutil::truncate_partial(tmp, checkpoint.written)?;
                }
                let (_hasher, size) = crate::hash::hash_file_hasher(tmp)?;
                if size == checkpoint.written {
                    let file = crate::fsutil::open_partial_append(tmp)?;
                    return Ok(PartialDownload {
                        file,
                        written: size,
                    });
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    reset_partial_files(dest, tmp)?;
    let file = crate::fsutil::create_download_file(tmp)?;
    crate::checkpoint::save_checkpoint(dest, release, 0)?;
    Ok(PartialDownload { file, written: 0 })
}

fn persist_progress(
    dest: &Path,
    tmp: &Path,
    release: &Release,
    partial: &mut PartialDownload,
) -> Result<()> {
    partial.file.sync_all()?;
    crate::fsutil::sync_path(tmp)?;
    crate::checkpoint::save_checkpoint(dest, release, partial.written)?;
    Ok(())
}

fn reset_partial(
    dest: &Path,
    tmp: &Path,
    release: &Release,
    partial: &mut PartialDownload,
) -> Result<()> {
    reset_partial_files(dest, tmp)?;
    partial.file = crate::fsutil::create_download_file(tmp)?;
    partial.written = 0;
    crate::checkpoint::save_checkpoint(dest, release, 0)?;
    Ok(())
}

fn reset_partial_files(dest: &Path, tmp: &Path) -> Result<()> {
    crate::checkpoint::clear_checkpoint(dest);
    match fs::symlink_metadata(tmp) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(Error::Path(tmp.to_path_buf()))
        }
        Ok(_) => {
            fs::remove_file(tmp)?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

struct Http3Session {
    drive: tokio::task::JoinHandle<()>,
    endpoint: quinn::Endpoint,
}

impl Drop for Http3Session {
    fn drop(&mut self) {
        self.drive.abort();
        self.endpoint.close(0_u32.into(), b"done");
    }
}

fn append_checked(
    file: &mut File,
    bytes: &[u8],
    written: u64,
    release: &Release,
    options: &DownloadOptions,
) -> Result<u64> {
    let next = written
        .checked_add(bytes.len() as u64)
        .ok_or_else(|| Error::Download("download size overflow".into()))?;
    if next > release.size || next > options.max_bytes {
        return Err(Error::Download(
            "download exceeded the signed artifact size".into(),
        ));
    }
    file.write_all(bytes)?;
    Ok(next)
}

fn verify_partial_file(tmp: &Path, release: &Release) -> Result<()> {
    let (digest, size) = crate::hash::hash_file(tmp)?;
    if size != release.size {
        return Err(Error::Download(format!(
            "downloaded {size} bytes, signed size is {}",
            release.size
        )));
    }
    if !sha256_eq(&digest, &release.sha256) {
        return Err(Error::Integrity(format!(
            "sha256 mismatch: got {}, expected {}",
            sha256_hex(&digest),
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
    verify_partial_file(tmp, release)?;
    crate::fsutil::sync_path(tmp)?;
    crate::fsutil::replace_file(tmp, dest)?;
    crate::fsutil::sync_path(dest)?;
    let (digest, size) = crate::hash::hash_file(dest)?;
    if size != release.size || !sha256_eq(&digest, &release.sha256) {
        let _ = fs::remove_file(dest);
        crate::checkpoint::clear_checkpoint(dest);
        return Err(Error::Integrity(
            "verified rename did not match the signed artifact".into(),
        ));
    }
    crate::checkpoint::clear_checkpoint(dest);
    Ok(VerifiedArtifact {
        path: dest.to_path_buf(),
        sha256: release.sha256,
        size: release.size,
        url: url.to_owned(),
        http_version,
    })
}

fn handshake_timeout(options: &DownloadOptions) -> Duration {
    options.timeout.min(Duration::from_secs(8))
}

fn download_host(url: &Url) -> Result<String> {
    match url.host() {
        Some(url::Host::Domain(host)) => Ok(host.to_owned()),
        Some(url::Host::Ipv4(addr)) => Ok(addr.to_string()),
        Some(url::Host::Ipv6(addr)) => Ok(addr.to_string()),
        None => Err(Error::Url("download URL missing host".into())),
    }
}

fn partial_path(dest: &Path) -> PathBuf {
    let mut tmp = dest.as_os_str().to_os_string();
    tmp.push(".syncbox-partial");
    PathBuf::from(tmp)
}

fn reject_length(length: u64, remaining: u64, max_bytes: u64) -> Result<()> {
    if length > remaining {
        return Err(Error::Download(format!(
            "Content-Length {length} exceeds remaining signed size {remaining}"
        )));
    }
    if length > max_bytes {
        return Err(Error::Download(
            "Content-Length exceeds max download size".into(),
        ));
    }
    if length != remaining {
        return Err(Error::Download(format!(
            "Content-Length {length} does not match remaining size {remaining}"
        )));
    }
    Ok(())
}

fn validate_content_range(headers: &http::HeaderMap, start: u64, total: u64) -> Result<()> {
    let value = headers
        .get(http::header::CONTENT_RANGE)
        .ok_or_else(|| Error::Download("partial response missing Content-Range".into()))?
        .to_str()
        .map_err(|_| Error::Download("invalid Content-Range".into()))?;
    let rest = value
        .strip_prefix("bytes ")
        .ok_or_else(|| Error::Download("invalid Content-Range".into()))?;
    let (range, total_text) = rest
        .split_once('/')
        .ok_or_else(|| Error::Download("invalid Content-Range".into()))?;
    let parsed_total = total_text
        .parse::<u64>()
        .map_err(|_| Error::Download("invalid Content-Range total".into()))?;
    let (start_text, end_text) = range
        .split_once('-')
        .ok_or_else(|| Error::Download("invalid Content-Range".into()))?;
    let parsed_start = start_text
        .parse::<u64>()
        .map_err(|_| Error::Download("invalid Content-Range start".into()))?;
    let parsed_end = end_text
        .parse::<u64>()
        .map_err(|_| Error::Download("invalid Content-Range end".into()))?;
    if parsed_start != start
        || parsed_total != total
        || parsed_end != total.saturating_sub(1)
        || parsed_end < parsed_start
    {
        return Err(Error::Download(
            "Content-Range does not match the checkpoint".into(),
        ));
    }
    if let Some(length) = content_length(headers)? {
        let expected = total.saturating_sub(start);
        if length != expected {
            return Err(Error::Download(
                "Content-Length does not match Content-Range".into(),
            ));
        }
    }
    Ok(())
}

fn reject_encoded(headers: &http::HeaderMap) -> Result<()> {
    match headers.get(http::header::CONTENT_ENCODING) {
        None => Ok(()),
        Some(value) => {
            let encoding = value
                .to_str()
                .map_err(|_| Error::Download("invalid Content-Encoding".into()))?;
            if encoding.eq_ignore_ascii_case("identity") {
                Ok(())
            } else {
                Err(Error::Download(format!(
                    "encoded download responses are rejected: {encoding}"
                )))
            }
        }
    }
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
    let idle = quinn::IdleTimeout::try_from(options.timeout)
        .map_err(|err| Error::Download(format!("quic idle timeout invalid: {err}")))?;
    transport.max_idle_timeout(Some(idle));
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);
    let connecting = endpoint
        .connect(addr, host)
        .map_err(|err| Error::Download(format!("quic connect failed: {err}")))?;
    let connection = tokio::time::timeout(handshake_timeout(options), connecting)
        .await
        .map_err(|_| Error::Download("quic handshake timed out".into()))?
        .map_err(|err| Error::Download(format!("quic handshake failed: {err}")))?;
    Ok((endpoint, connection))
}
