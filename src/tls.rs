//! Shared TLS configuration for HTTP/3 and HTTPS downloads.

use crate::error::{Error, Result};
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use std::sync::{Arc, Once};

static INSTALL_PROVIDER: Once = Once::new();

/// Extra trust anchors and download policy.
#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    /// Additional DER-encoded CA certificates, for private PKI.
    pub extra_roots: Vec<Vec<u8>>,
}

impl TlsConfig {
    /// Build a rustls client config that speaks HTTP/1.1 and HTTP/2.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Download`] when a trust anchor cannot be parsed.
    pub fn rustls_client_config(&self) -> Result<ClientConfig> {
        install_crypto_provider();
        client_config(
            &self.extra_roots,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        )
    }

    /// Build a rustls client config that speaks HTTP/3 only.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Download`] when a trust anchor cannot be parsed.
    pub fn rustls_http3_config(&self) -> Result<ClientConfig> {
        install_crypto_provider();
        client_config(&self.extra_roots, vec![b"h3".to_vec()])
    }
}

fn crypto_provider() -> Arc<CryptoProvider> {
    // Ring remains the portable provider for this crate; rustls marks it
    // deprecated only because it does not offer post-quantum algorithms.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Install the process-wide rustls provider used by reqwest.
pub fn install_crypto_provider() {
    INSTALL_PROVIDER.call_once(|| {
        let _ = CryptoProvider::clone(&crypto_provider()).install_default();
    });
}

fn client_config(extra_roots: &[Vec<u8>], alpn: Vec<Vec<u8>>) -> Result<ClientConfig> {
    let roots = root_store(extra_roots)?;
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Download(format!("tls protocol versions unavailable: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn;
    Ok(config)
}

fn root_store(extra_roots: &[Vec<u8>]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_roots {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|err| Error::Download(format!("invalid extra CA certificate: {err}")))?;
    }
    Ok(roots)
}

/// Shared rustls config wrapped for Quinn.
///
/// # Errors
///
/// Returns [`Error::Download`] when the QUIC crypto config cannot be built.
pub fn quinn_client_config(tls: &TlsConfig) -> Result<quinn::ClientConfig> {
    let crypto = tls.rustls_http3_config()?;
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|err| Error::Download(format!("quic tls config failed: {err}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}
