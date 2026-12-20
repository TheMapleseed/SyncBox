//! Local HTTP/3 download verification.

#![allow(clippy::expect_used, deprecated)]

use bytes::Bytes;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use syncbox::{DownloadOptions, Release, TlsConfig, download_release};

fn artifact() -> Vec<u8> {
    b"syncbox-http3-release".to_vec()
}

fn spawn_http3(body: Vec<u8>) -> (u16, Vec<u8>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).expect("cert");
    let cert_der = cert.der().to_vec();
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    let mut tls =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocols")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key))
            .expect("tls");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic");
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().expect("bind"),
    )
    .expect("endpoint");
    let port = endpoint.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) = h3::server::builder()
                    .build(h3_quinn::Connection::new(conn))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let body = body.clone();
                    tokio::spawn(async move {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let response = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header(http::header::CONTENT_LENGTH, body.len())
                            .body(())
                            .expect("response");
                        if stream.send_response(response).await.is_err() {
                            return;
                        }
                        if stream.send_data(Bytes::from(body)).await.is_err() {
                            return;
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });
    (port, cert_der)
}

#[tokio::test]
async fn downloads_over_http3_and_verifies_hash() {
    let body = artifact();
    let (port, cert_der) = spawn_http3(body.clone());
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
        http3_fallback: false,
        timeout: Duration::from_secs(15),
        max_bytes: 1024,
    };
    let artifact = download_release(&release, dest.path(), &options)
        .await
        .expect("http3 download");
    assert_eq!(artifact.http_version, "HTTP/3");
    assert_eq!(std::fs::read(dest.path()).expect("read"), body);
}
