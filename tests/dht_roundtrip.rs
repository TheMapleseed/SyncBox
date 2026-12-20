//! Local Mainline testnet publish and discovery.

#![allow(clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::time::Duration;
use syncbox::{ClientBuilder, DhtConfig, PublisherBuilder, PublisherKey, ReleaseSpec, UpdateCheck};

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
async fn publish_then_discover_and_reject_rollback() {
    let testnet = mainline::Testnet::builder(8).build().expect("testnet");
    let key = PublisherKey::from_seed(&[7_u8; 32]).expect("seed");
    let public = key.public_key();
    let dht = test_dht(testnet.bootstrap.clone());

    let mut publisher = PublisherBuilder::new()
        .signing_key(key)
        .salt("stable")
        .dht(dht.clone())
        .build()
        .await
        .expect("publisher");

    let spec = ReleaseSpec {
        name: "syncbox".into(),
        version: "1.0.0".into(),
        channel: "stable".into(),
        urls: vec!["https://cdn.example/syncbox-1.0.0.zip".into()],
        sha256: [0xAB; 32],
        size: 128,
    };
    let first = publisher.publish(&spec).await.expect("publish");
    assert_eq!(first.release.seq, 1);
    let republished = publisher.publish(&spec).await.expect("idempotent publish");
    assert_eq!(republished.release.seq, 1);

    let client = ClientBuilder::new()
        .publisher_key(public)
        .salt("stable")
        .installed_seq(0)
        .dht(dht.clone())
        .build()
        .await
        .expect("client");
    match client.check().await.expect("check") {
        UpdateCheck::Available { latest } => {
            assert_eq!(latest.version, "1.0.0");
            assert_eq!(latest.seq, 1);
        }
        UpdateCheck::UpToDate { .. } => panic!("expected an available update"),
    }

    let mut spec2 = spec.clone();
    spec2.version = "1.1.0".into();
    spec2.sha256 = [0xCD; 32];
    let second = publisher.publish(&spec2).await.expect("publish 2");
    assert_eq!(second.release.seq, 2);

    let stale = ClientBuilder::new()
        .publisher_key(public)
        .salt("stable")
        .installed_seq(3)
        .dht(dht)
        .build()
        .await
        .expect("stale client");
    let err = stale.check().await.expect_err("rollback");
    assert!(matches!(
        err,
        syncbox::Error::Rollback {
            seen: 3,
            received: 2
        }
    ));
}
