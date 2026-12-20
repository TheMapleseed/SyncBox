//! Command-line interface for `SyncBox` publishers and clients.

#![forbid(unsafe_code)]
#![allow(missing_docs)]
#![allow(clippy::print_stdout)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use syncbox::{
    Client, ClientBuilder, PublisherBuilder, PublisherKey, UpdateCheck, hash_file,
    load_client_config, load_publisher_config, sha256_hex,
};

#[derive(Parser)]
#[command(name = "syncbox", about = "DHT discovery and HTTP/3 update downloads")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate an Ed25519 publisher key.
    Keygen {
        /// Destination path for the 32-byte secret seed.
        #[arg(long, default_value = "publisher.key")]
        out: PathBuf,
    },
    /// Print the public key for a secret seed.
    Pubkey {
        /// Path to the publisher secret seed.
        #[arg(long, default_value = "publisher.key")]
        key: PathBuf,
    },
    /// Hash a release artifact.
    Hash {
        /// File to hash.
        file: PathBuf,
    },
    /// Sign and publish release metadata to the DHT.
    Publish {
        /// Publisher KDL config.
        #[arg(long, default_value = "publisher.kdl")]
        config: PathBuf,
    },
    /// Keep republishing the current DHT record.
    Republish {
        /// Publisher KDL config.
        #[arg(long, default_value = "publisher.kdl")]
        config: PathBuf,
    },
    /// Check the DHT for a newer signed release.
    Check {
        /// Client KDL config.
        #[arg(long, default_value = "client.kdl")]
        config: PathBuf,
    },
    /// Check for an update and download it when the signed sequence is newer.
    Update {
        /// Client KDL config.
        #[arg(long, default_value = "client.kdl")]
        config: PathBuf,
        /// Destination file. Defaults to the config download path.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("syncbox: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> syncbox::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen { out } => {
            let key = PublisherKey::generate()?;
            key.save(&out)?;
            println!("wrote {}", out.display());
            println!("public-key {}", key.public_key().to_hex());
        }
        Command::Pubkey { key } => {
            let key = PublisherKey::load(key)?;
            println!("{}", key.public_key().to_hex());
        }
        Command::Hash { file } => {
            let (digest, size) = hash_file(file)?;
            println!("sha256 {}", sha256_hex(&digest));
            println!("size {size}");
        }
        Command::Publish { config } => {
            let cfg = load_publisher_config(config)?;
            let key = PublisherKey::load(&cfg.key_path)?;
            let mut builder = PublisherBuilder::new().signing_key(key).dht(cfg.dht);
            if let Some(salt) = cfg.salt {
                builder = builder.salt(salt);
            }
            let mut publisher = builder.build().await?;
            let outcome = publisher.publish(&cfg.release).await?;
            println!("published seq {}", outcome.release.seq);
            println!("version {}", outcome.release.version);
            println!("target {}", outcome.target_hex);
            println!("public-key {}", publisher.public_key().to_hex());
        }
        Command::Republish { config } => {
            let cfg = load_publisher_config(config)?;
            let key = PublisherKey::load(&cfg.key_path)?;
            let mut builder = PublisherBuilder::new().signing_key(key).dht(cfg.dht);
            if let Some(salt) = cfg.salt {
                builder = builder.salt(salt);
            }
            let mut publisher = builder.build().await?;
            publisher.republish_loop(cfg.republish_interval).await?;
        }
        Command::Check { config } => {
            let cfg = load_client_config(config)?;
            let client = build_client(&cfg).await?;
            match client.check().await? {
                UpdateCheck::UpToDate { current } => {
                    println!("up to date seq {} version {}", current.seq, current.version);
                }
                UpdateCheck::Available { latest } => {
                    println!("available seq {} version {}", latest.seq, latest.version);
                    println!("sha256 {}", latest.sha256_hex());
                    for url in latest.urls {
                        println!("url {url}");
                    }
                }
            }
        }
        Command::Update { config, out } => {
            let cfg = load_client_config(config)?;
            let dest = out.unwrap_or_else(|| cfg.download_path.clone());
            loop {
                match run_update(&cfg, &dest).await {
                    Ok(None) => {
                        println!("up to date");
                        break;
                    }
                    Ok(Some(artifact)) => {
                        println!("downloaded {}", artifact.path.display());
                        println!("sha256 {}", sha256_hex(&artifact.sha256));
                        println!("via {}", artifact.http_version);
                        break;
                    }
                    Err(err) if err.is_retryable() => {
                        eprintln!(
                            "syncbox: {err}; retrying in {}s",
                            cfg.download.retry_interval.as_secs()
                        );
                        tokio::time::sleep(cfg.download.retry_interval).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(())
}

async fn run_update(
    cfg: &syncbox::ClientConfig,
    dest: &std::path::Path,
) -> syncbox::Result<Option<syncbox::VerifiedArtifact>> {
    let mut client = build_client(cfg).await?;
    client.update(dest).await
}

async fn build_client(cfg: &syncbox::ClientConfig) -> syncbox::Result<Client> {
    let mut builder = ClientBuilder::new()
        .publisher_key(cfg.publisher_key)
        .state_path(cfg.state_path.clone())
        .dht(cfg.dht.clone())
        .download(cfg.download.clone());
    if let Some(salt) = &cfg.salt {
        builder = builder.salt(salt);
    }
    if let Some(seq) = cfg.installed_seq {
        builder = builder.installed_seq(seq);
    }
    if let Some(name) = &cfg.expected_name {
        builder = builder.expected_name(name.clone());
    }
    if let Some(channel) = &cfg.expected_channel {
        builder = builder.expected_channel(channel.clone());
    }
    builder.build().await
}
