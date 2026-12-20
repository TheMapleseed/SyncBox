//! Shared HTTP/3 test server helpers.

#![allow(clippy::expect_used, dead_code, deprecated)]

use bytes::Bytes;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub fn spawn_http3(body: Vec<u8>) -> (u16, Vec<u8>) {
    spawn_http3_handler(move |_req| Http3Reply::Body {
        body: body.clone(),
        honor_range: false,
        drop_after: None,
    })
}

pub fn spawn_http3_redirect(location: &'static str) -> (u16, Vec<u8>) {
    spawn_http3_handler(move |_req| Http3Reply::Redirect(location))
}

pub fn spawn_http3_interrupt_then_range(body: Vec<u8>, drop_after: usize) -> (u16, Vec<u8>) {
    let dropped = Arc::new(AtomicBool::new(false));
    spawn_http3_handler(move |_req| {
        let drop_after = if dropped.swap(true, Ordering::SeqCst) {
            None
        } else {
            Some(drop_after)
        };
        Http3Reply::Body {
            body: body.clone(),
            honor_range: true,
            drop_after,
        }
    })
}

enum Http3Reply {
    Body {
        body: Vec<u8>,
        honor_range: bool,
        drop_after: Option<usize>,
    },
    Redirect(&'static str),
}

fn spawn_http3_handler(
    reply: impl Fn(&http::Request<()>) -> Http3Reply + Send + Sync + 'static,
) -> (u16, Vec<u8>) {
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
    let reply = Arc::new(reply);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let reply = Arc::clone(&reply);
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
                    let reply = Arc::clone(&reply);
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        match reply(&req) {
                            Http3Reply::Redirect(location) => {
                                let response = http::Response::builder()
                                    .status(http::StatusCode::FOUND)
                                    .header(http::header::LOCATION, location)
                                    .header(http::header::CONTENT_LENGTH, 0)
                                    .body(())
                                    .expect("response");
                                let _ = stream.send_response(response).await;
                                let _ = stream.finish().await;
                            }
                            Http3Reply::Body {
                                body,
                                honor_range,
                                drop_after,
                            } => {
                                let start = if honor_range {
                                    range_start(&req).unwrap_or(0)
                                } else {
                                    0
                                };
                                let start =
                                    usize::try_from(start).unwrap_or(body.len()).min(body.len());
                                let mut payload = body[start..].to_vec();
                                if let Some(limit) = drop_after {
                                    payload.truncate(limit.min(payload.len()));
                                }
                                let mut builder = http::Response::builder();
                                if honor_range && start > 0 {
                                    let end = body.len().saturating_sub(1);
                                    builder = builder
                                        .status(http::StatusCode::PARTIAL_CONTENT)
                                        .header(
                                            http::header::CONTENT_RANGE,
                                            format!("bytes {start}-{end}/{}", body.len()),
                                        )
                                        .header(http::header::CONTENT_LENGTH, payload.len());
                                } else {
                                    builder = builder
                                        .status(http::StatusCode::OK)
                                        .header(http::header::CONTENT_LENGTH, body.len());
                                }
                                let response = builder.body(()).expect("response");
                                if stream.send_response(response).await.is_err() {
                                    return;
                                }
                                if stream.send_data(Bytes::from(payload)).await.is_err() {
                                    return;
                                }
                                let _ = stream.finish().await;
                            }
                        }
                    });
                }
            });
        }
    });
    (port, cert_der)
}

fn range_start(req: &http::Request<()>) -> Option<u64> {
    let value = req.headers().get(http::header::RANGE)?.to_str().ok()?;
    let rest = value.strip_prefix("bytes=")?;
    let start = rest.strip_suffix('-')?;
    start.parse().ok()
}
