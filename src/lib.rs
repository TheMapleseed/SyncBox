//! Hybrid software updates: BEP 44 DHT discovery, then HTTPS/HTTP3 download.
//!
//! Customers never join a public torrent swarm. The Mainline DHT is used only
//! to look up the latest signed release metadata. The binary itself is fetched
//! from ordinary HTTPS hosts such as a CDN or object store, then checked
//! against the SHA-256 digest in the signed record.
//!
//! # Flow
//!
//! 1. Generate an Ed25519 keypair. Keep the private key offline or in release CI,
//!    and hardcode the 32-byte public key into the application.
//! 2. Upload the `.dmg` or `.zip` to one or more HTTPS hosts.
//! 3. Publish a tiny signed payload containing the version, URL(s), and hash.
//! 4. The client queries `SHA-1(public_key + optional_salt)`, verifies the
//!    signature, and rejects sequence numbers older than the installed release.
//! 5. If a newer sequence exists, download over HTTPS/HTTP3 and verify SHA-256.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod bencode;
mod client;
mod config;
mod dht;
mod download;
mod error;
mod fsutil;
mod hash;
mod keys;
mod metadata;
mod publisher;
mod state;
mod tls;

pub use client::{Client, ClientBuilder, UpdateCheck};
pub use config::{ClientConfig, PublisherConfig, load_client_config, load_publisher_config};
pub use dht::DhtConfig;
pub use download::{DownloadOptions, VerifiedArtifact, download_release};
pub use error::{Error, Result};
pub use hash::{hash_file, sha256_eq, sha256_from_hex, sha256_hex};
pub use keys::{PublicKey, PublisherKey, normalize_salt};
pub use metadata::{
    Release, ReleaseSpec, SCHEMA_VERSION, decode_release, dht_target, encode_release,
    validate_https_url,
};
pub use publisher::{PublishOutcome, Publisher, PublisherBuilder};
pub use state::{SeenState, load_state, save_state};
pub use tls::{TlsConfig, install_crypto_provider};
