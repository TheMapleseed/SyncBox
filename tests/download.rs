//! Local HTTPS download and SHA-256 verification.

#![allow(clippy::expect_used, deprecated)]

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use syncbox::{DownloadOptions, Release, TlsConfig, download_release};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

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

async fn spawn_https(body: Vec<u8>) -> (u16, Vec<u8>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).expect("cert");
    let cert_der = cert.der().to_vec();
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let mut server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocols")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key))
            .expect("server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = vec![0_u8; 1024];
                let _ = tls.read(&mut buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(header.as_bytes()).await;
                let _ = tls.write_all(&body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, cert_der)
}

#[tokio::test]
async fn downloads_over_https_fallback_and_verifies_hash() {
    let body = artifact();
    let (port, cert_der) = spawn_https(body.clone()).await;
    let url = format!("https://127.0.0.1:{port}/app.zip");
    let release = release_for(url, &body);
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let options = DownloadOptions {
        tls: TlsConfig {
            extra_roots: vec![cert_der],
        },
        http3_fallback: true,
        timeout: Duration::from_secs(10),
        max_bytes: 1024,
    };
    let artifact = download_release(&release, dest.path(), &options)
        .await
        .expect("download");
    let written = std::fs::read(dest.path()).expect("read");
    assert_eq!(written, body);
    assert_eq!(artifact.size, body.len() as u64);
}

#[tokio::test]
async fn rejects_hash_mismatch() {
    let body = artifact();
    let (port, cert_der) = spawn_https(body.clone()).await;
    let url = format!("https://127.0.0.1:{port}/app.zip");
    let mut release = release_for(url, &body);
    release.sha256 = [0xFF; 32];
    let dest = tempfile::NamedTempFile::new().expect("temp");
    let options = DownloadOptions {
        tls: TlsConfig {
            extra_roots: vec![cert_der],
        },
        http3_fallback: true,
        timeout: Duration::from_secs(10),
        max_bytes: 1024,
    };
    let err = download_release(&release, dest.path(), &options)
        .await
        .expect_err("mismatch");
    assert!(matches!(
        err,
        syncbox::Error::Download(_) | syncbox::Error::Integrity(_)
    ));
}
