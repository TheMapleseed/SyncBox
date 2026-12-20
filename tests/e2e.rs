//! End-to-end publish, discover, download, and rollback protection.

#![allow(clippy::expect_used, deprecated)]

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use syncbox::{
    ClientBuilder, DhtConfig, DownloadOptions, PublisherBuilder, PublisherKey, ReleaseSpec,
    TlsConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn test_dht(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        bootstrap: Some(bootstrap),
        bind_address: Ipv4Addr::LOCALHOST,
        bootstrap_timeout: Duration::from_secs(10),
        lookup_timeout: Duration::from_secs(15),
        retries: 3,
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
async fn publish_discover_download_and_persist_seq() {
    let body = b"e2e-syncbox-artifact".to_vec();
    let (port, cert_der) = spawn_https(body.clone()).await;
    let testnet = mainline::Testnet::builder(8).build().expect("testnet");
    let key = PublisherKey::from_seed(&[9_u8; 32]).expect("seed");
    let public = key.public_key();
    let dht = test_dht(testnet.bootstrap.clone());
    let url = format!("https://127.0.0.1:{port}/app.zip");
    let digest: [u8; 32] = Sha256::digest(&body).into();
    let spec = ReleaseSpec {
        name: "syncbox".into(),
        version: "2.0.0".into(),
        channel: "stable".into(),
        urls: vec![url],
        sha256: digest,
        size: body.len() as u64,
    };

    let mut publisher = PublisherBuilder::new()
        .signing_key(key)
        .salt("stable")
        .dht(dht.clone())
        .build()
        .await
        .expect("publisher");
    publisher.publish(&spec).await.expect("publish");

    let state = tempfile::NamedTempFile::new().expect("state");
    std::fs::remove_file(state.path()).ok();
    let dest = tempfile::NamedTempFile::new().expect("dest");
    let mut client = ClientBuilder::new()
        .publisher_key(public)
        .salt("stable")
        .expected_name("syncbox")
        .expected_channel("stable")
        .installed_seq(0)
        .state_path(state.path())
        .dht(dht)
        .download(DownloadOptions {
            tls: TlsConfig {
                extra_roots: vec![cert_der],
            },
            http3_fallback: true,
            timeout: Duration::from_secs(12),
            max_bytes: 1024,
        })
        .build()
        .await
        .expect("client");

    let artifact = client
        .update(dest.path())
        .await
        .expect("update")
        .expect("artifact");
    assert_eq!(std::fs::read(dest.path()).expect("read"), body);
    assert_eq!(artifact.sha256, digest);
    assert_eq!(client.installed_seq(), 1);
    assert!(client.update(dest.path()).await.expect("second").is_none());
}
