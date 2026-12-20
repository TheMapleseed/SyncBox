# SyncBox

Rust 2024 library for hybrid software updates.

Discovery is decentralized. Delivery stays on ordinary HTTPS.

1. Generate an Ed25519 keypair. Keep the private key offline or in release CI, and hardcode the 32-byte public key into the app.
2. Upload the signed `.dmg` or `.zip` to any HTTPS host: S3, Cloudflare R2, GitHub Releases, or mirrors.
3. Pack the version, download URL(s), and SHA-256 hash into a tiny BEP 44 payload, increment `seq`, sign it, and put it on the BitTorrent Mainline DHT under `SHA-1(public_key + optional_salt)`.
4. The client queries that DHT target, verifies the Ed25519 signature, and requires `seq` to be higher than the installed sequence. Older records are rejected as downgrades or replays.
5. If a newer release exists, the app downloads the binary over HTTPS with HTTP/3 from the signed URL, checks SHA-256 against the DHT record, and writes the verified file.

Customers never join a public swarm. The DHT is used only for signed metadata lookup. Artifact bytes travel over standard HTTPS, so downloader IPs are not published to other peers.

## Library

```rust
use syncbox::{ClientBuilder, PublicKey, PublisherBuilder, PublisherKey, ReleaseSpec};

# async fn demo() -> syncbox::Result<()> {
let key = PublisherKey::generate()?;
let public: PublicKey = key.public_key(); // hardcode these 32 bytes in the app

let mut publisher = PublisherBuilder::new()
    .signing_key(key)
    .salt("stable")
    .build()
    .await?;

let spec = ReleaseSpec::from_file(
    "syncbox",
    "1.2.3",
    "stable",
    vec!["https://cdn.example/syncbox-1.2.3.zip".into()],
    "dist/syncbox-1.2.3.zip",
)?;
publisher.publish(&spec).await?;

let mut client = ClientBuilder::new()
    .publisher_key(public)
    .salt("stable")
    .installed_seq(1)
    .state_path("syncbox-state.kdl")
    .build()
    .await?;

if let Some(artifact) = client.update("updates/syncbox.zip").await? {
    println!("verified {}", artifact.path.display());
}
# Ok(())
# }
```

Publishing the same artifact again re-announces the current sequence instead of bumping `seq`. DHT items expire after about two hours. Publishers should call `republish` at least hourly.

Clients can pin `expected_name` and `expected_channel`. Before download, the client re-reads the DHT and rejects a release that no longer matches the signed record. After the file is written, SHA-256 is checked again.

## CLI

```bash
cargo run -- keygen --out publisher.key
cargo run -- hash dist/app.zip
cargo run -- publish --config publisher.kdl
cargo run -- check --config client.kdl
cargo run -- update --config client.kdl --out updates/app.zip
```

Configuration files use KDL. See `examples/publisher.kdl` and `examples/client.kdl`.

```bash
cargo test
cargo test --test live_dht -- --ignored
```

## Security notes

- Only HTTPS download URLs are accepted. Credentials, fragments, and non-HTTPS redirects are rejected.
- Sequence numbers are the anti-rollback control. Clients persist the last accepted `seq` and digest.
- SHA-256 comparison is constant-time.
- Publisher key files are written with owner-only permissions on Unix.
- The DHT node does not announce torrents or fetch peers for the binary.
