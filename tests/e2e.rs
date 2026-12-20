//! End-to-end publish, discover, download, and rollback protection.

#![allow(clippy::expect_used)]

mod common;

use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
use std::time::Duration;
use syncbox::{
    ClientBuilder, DhtConfig, DownloadOptions, PublisherBuilder, PublisherKey, ReleaseSpec,
    TlsConfig,
};

fn test_dht(bootstrap: Vec<String>) -> DhtConfig {
    DhtConfig {
        bootstrap: Some(bootstrap),
        bind_address: Ipv4Addr::LOCALHOST,
        bootstrap_timeout: Duration::from_secs(10),
        lookup_timeout: Duration::from_secs(15),
        retries: 3,
        serve: false,
    }
}

#[tokio::test]
async fn publish_discover_download_and_persist_seq() {
    let body = b"e2e-syncbox-artifact".to_vec();
    let (port, cert_der) = common::spawn_http3(body.clone());
    let testnet = mainline::Testnet::builder(8).build().expect("testnet");
    let key = PublisherKey::from_seed(&[9_u8; 32]).expect("seed");
    let public = key.public_key();
    let dht = test_dht(testnet.bootstrap.clone());
    let url = format!("https://localhost:{port}/app.zip");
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
            timeout: Duration::from_secs(12),
            max_bytes: 1024,
            allowed_hosts: vec!["localhost".into()],
            retry_interval: Duration::from_secs(60),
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
    assert_eq!(artifact.http_version, "HTTP/3");
    assert_eq!(client.installed_seq(), 1);
    assert!(client.update(dest.path()).await.expect("second").is_none());
}
