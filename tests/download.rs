//! Local HTTP/3 download and SHA-256 verification.

#![allow(clippy::expect_used)]

mod common;

use sha2::{Digest, Sha256};
use std::time::Duration;
use syncbox::{DownloadOptions, Release, TlsConfig, download_release};

fn artifact() -> Vec<u8> {
    b"syncbox-release-bytes".to_vec()
}

fn release_for(url: String, body: &[u8]) -> Release {
    let digest: [u8; 32] = Sha256::digest(body).into();
    Release {
        name: "syncbox".into(),
        version: "1.0.0".into(),
        channel: "stable".into(),
        urls: vec![url],
        sha256: digest,
        size: body.len() as u64,
        published_at: 1,
        seq: 1,
    }
}

fn options(cert_der: Vec<u8>) -> DownloadOptions {
    DownloadOptions {
        tls: TlsConfig {
            extra_roots: vec![cert_der],
        },
        timeout: Duration::from_secs(10),
        max_bytes: 1024,
        allowed_hosts: vec!["localhost".into()],
        retry_interval: Duration::from_secs(60),
    }
}

#[tokio::test]
async fn downloads_over_http3_and_verifies_hash() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let artifact = download_release(&release, dest.path(), &options(cert_der))
        .await
        .expect("download");
    let written = std::fs::read(dest.path()).expect("read");
    assert_eq!(written, body);
    assert_eq!(artifact.size, body.len() as u64);
    assert_eq!(artifact.http_version, "HTTP/3");
}

#[tokio::test]
async fn rejects_hash_mismatch() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let mut release = release_for(url, &body);
    release.sha256 = [0xFF; 32];
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let err = download_release(&release, dest.path(), &options(cert_der))
        .await
        .expect_err("mismatch");
    assert!(matches!(err, syncbox::Error::Integrity(_)));
}

#[tokio::test]
async fn rejects_http_redirect() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3_redirect("http://example.invalid/app.zip");
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let err = download_release(&release, dest.path(), &options(cert_der))
        .await
        .expect_err("http redirect");
    assert!(matches!(err, syncbox::Error::Url(_)));
}

#[tokio::test]
async fn rejects_unassigned_host() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let mut opts = options(cert_der);
    opts.allowed_hosts = vec!["updates.example".into()];
    let err = download_release(&release, dest.path(), &opts)
        .await
        .expect_err("unassigned host");
    assert!(matches!(err, syncbox::Error::Url(_)));
}

fn partial_path(dest: &std::path::Path) -> std::path::PathBuf {
    let mut tmp = dest.as_os_str().to_os_string();
    tmp.push(".syncbox-partial");
    std::path::PathBuf::from(tmp)
}

fn checkpoint_path(dest: &std::path::Path) -> std::path::PathBuf {
    let mut path = dest.as_os_str().to_os_string();
    path.push(".syncbox-checkpoint.kdl");
    std::path::PathBuf::from(path)
}

#[tokio::test]
async fn interrupted_download_keeps_checkpoint_and_resumes() {
    let body = b"syncbox-release-bytes-resume-checkpoint".to_vec();
    let (port, cert_der) = common::spawn_http3_interrupt_then_range(body.clone(), 12);
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let opts = options(cert_der);
    let err = download_release(&release, dest.path(), &opts)
        .await
        .expect_err("interrupted");
    assert!(matches!(err, syncbox::Error::Download(_)));
    assert!(err.is_retryable());
    let partial = std::fs::read(partial_path(dest.path())).expect("partial kept");
    assert_eq!(partial, body[..12]);
    assert!(checkpoint_path(dest.path()).exists());

    let artifact = download_release(&release, dest.path(), &opts)
        .await
        .expect("resume");
    assert_eq!(std::fs::read(dest.path()).expect("read"), body);
    assert_eq!(artifact.size, body.len() as u64);
    assert!(!partial_path(dest.path()).exists());
    assert!(!checkpoint_path(dest.path()).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn hardlinked_partial_does_not_mutate_the_other_name() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let other = dest.path().with_extension("other");
    std::fs::write(&other, b"keep-me").expect("other");
    std::fs::hard_link(&other, partial_path(dest.path())).expect("hard link");

    let artifact = download_release(&release, dest.path(), &options(cert_der))
        .await
        .expect("download");
    assert_eq!(std::fs::read(&other).expect("other read"), b"keep-me");
    assert_eq!(std::fs::read(dest.path()).expect("read"), body);
    assert_eq!(artifact.size, body.len() as u64);
}

#[cfg(unix)]
#[tokio::test]
async fn downloads_into_a_symlinked_parent_directory() {
    let body = artifact();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let release = release_for(url, &body);
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("real");
    std::fs::create_dir(&real).expect("real");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let dest = link.join("app.zip");

    let artifact = download_release(&release, &dest, &options(cert_der))
        .await
        .expect("download");
    assert_eq!(std::fs::read(real.join("app.zip")).expect("read"), body);
    assert_eq!(artifact.size, body.len() as u64);
}
