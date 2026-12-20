//! Optional live Mainline DHT smoke test.

#![allow(clippy::expect_used, clippy::panic, clippy::similar_names)]

use std::time::Duration;
use syncbox::{ClientBuilder, DhtConfig, PublisherBuilder, PublisherKey, ReleaseSpec, UpdateCheck};

#[tokio::test]
#[ignore = "requires the public Mainline DHT"]
async fn public_dht_publish_and_discover() {
    let key = PublisherKey::generate().expect("key");
    let public = key.public_key();
    let salt = public.to_hex().into_bytes();
    let dht = DhtConfig {
        bootstrap_timeout: Duration::from_secs(45),
        lookup_timeout: Duration::from_secs(30),
        retries: 4,
        ..DhtConfig::default()
    };

    let mut publisher = PublisherBuilder::new()
        .signing_key(key)
        .salt(&salt)
        .dht(dht.clone())
        .build()
        .await
        .expect("publisher bootstrap");

    let spec = ReleaseSpec {
        name: "syncbox".into(),
        version: "0.0.1".into(),
        channel: "smoke".into(),
        urls: vec!["https://cdn.example/syncbox-smoke.zip".into()],
        sha256: [0x42; 32],
        size: 64,
    };
    let published = publisher.publish(&spec).await.expect("public publish");
    assert_eq!(published.release.seq, 1);
    publisher.republish().await.expect("republish");

    let client = ClientBuilder::new()
        .publisher_key(public)
        .salt(&salt)
        .expected_name("syncbox")
        .expected_channel("smoke")
        .installed_seq(0)
        .dht(dht)
        .build()
        .await
        .expect("client bootstrap");
    match client.check().await.expect("discover") {
        UpdateCheck::Available { latest } => {
            assert_eq!(latest.seq, 1);
            assert_eq!(latest.sha256, spec.sha256);
        }
        UpdateCheck::UpToDate { .. } => panic!("expected smoke release"),
    }
}
