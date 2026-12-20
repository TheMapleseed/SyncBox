//! Local HTTP/3 download verification.

#![allow(clippy::expect_used)]

mod common;

use sha2::{Digest, Sha256};
use std::time::Duration;
use syncbox::{DownloadOptions, Release, TlsConfig, download_release};

#[tokio::test]
async fn downloads_over_http3_and_verifies_hash() {
    let body = b"syncbox-http3-release".to_vec();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let url = format!("https://localhost:{port}/app.zip");
    let digest: [u8; 32] = Sha256::digest(&body).into();
    let release = Release {
        name: "syncbox".into(),
        version: "1.0.0".into(),
        channel: "stable".into(),
        urls: vec![url],
        sha256: digest,
        size: body.len() as u64,
        published_at: 1,
        seq: 1,
    };
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let options = DownloadOptions {
        tls: TlsConfig {
            extra_roots: vec![cert_der],
        },
        timeout: Duration::from_secs(15),
        max_bytes: 1024,
        allowed_hosts: vec!["localhost".into()],
        retry_interval: Duration::from_secs(60),
    };
    let artifact = download_release(&release, dest.path(), &options)
        .await
        .expect("http3 download");
    assert_eq!(artifact.http_version, "HTTP/3");
    assert_eq!(std::fs::read(dest.path()).expect("read"), body);
}
