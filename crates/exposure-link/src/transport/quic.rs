use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use exposure_core::{ExposureError, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex};

use super::{
    build_tls_client_config, build_tls_server_config, BoxedStream, ParsedEndpoint, Transport,
    TransportListener, CONNECT_TIMEOUT,
};

const DEFAULT_QUIC_ALPNS: &[&[u8]] = &[b"h3", b"exposure-quic"];

/// QUIC/UDP outer transport backed by `quinn`, wrapping a bidirectional QUIC stream into `BoxedStream`.
#[derive(Debug, Default, Clone)]
pub struct QuicTransport;

struct QuicBiStream {
    // Keep the QUIC connection and client endpoint alive for the lifetime of the stream.
    _endpoint: Option<quinn::Endpoint>,
    _conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

struct QuicTransportListener {
    local_addr: SocketAddr,
    endpoint: Option<quinn::Endpoint>,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for QuicTransportListener {
    fn drop(&mut self) {
        if let Some(ep) = self.endpoint.take() {
            ep.close(0u32.into(), b"listener shutdown");
        }
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

#[async_trait]
impl TransportListener for QuicTransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| ExposureError::Link("quic listener closed".into()))
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    async fn close(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(ep) = self.endpoint.take() {
            ep.close(0u32.into(), b"listener shutdown");
            ep.wait_idle().await;
            drop(ep);
        }
        // Yield so quinn's internal EndpointDriver task finishes dropping its UDP socket.
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
    }
}

fn default_quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(15)));
    tc.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(90)).expect("valid idle timeout"),
    ));
    Arc::new(tc)
}

#[async_trait]
impl Transport for QuicTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        let candidates: Vec<SocketAddr> = tokio::net::lookup_host(&ep.authority)
            .await
            .map_err(|e| ExposureError::Link(format!("quic resolve {}: {e}", ep.authority)))?
            .collect();
        if candidates.is_empty() {
            return Err(ExposureError::Link(format!(
                "quic resolve {}: no addresses returned",
                ep.authority
            )));
        }

        let tls_cfg = build_tls_client_config(&ep, DEFAULT_QUIC_ALPNS)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ExposureError::Link(format!("quic client crypto config: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(default_quic_transport_config());

        let sni = ep.sni();
        let mut last_err: Option<ExposureError> = None;
        for resolved in candidates {
            let bind_addr = match resolved {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let mut endpoint = match quinn::Endpoint::client(bind_addr) {
                Ok(e) => e,
                Err(e) => {
                    last_err = Some(ExposureError::Link(format!("quic client bind: {e}")));
                    continue;
                }
            };
            endpoint.set_default_client_config(client_cfg.clone());

            let connecting = match endpoint.connect(resolved, &sni) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(ExposureError::Link(format!(
                        "quic connect {} ({resolved}): {e}",
                        ep.authority
                    )));
                    continue;
                }
            };
            let conn = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    last_err = Some(ExposureError::Link(format!(
                        "quic handshake {} ({resolved}): {e}",
                        ep.authority
                    )));
                    continue;
                }
                Err(_) => {
                    last_err = Some(ExposureError::Link(format!(
                        "quic connect {} ({resolved}): timed out",
                        ep.authority
                    )));
                    continue;
                }
            };

            let (send, recv) = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_bi())
                .await
                .map_err(|_| ExposureError::Link(format!("quic open_bi {}: timed out", ep.authority)))?
                .map_err(|e| ExposureError::Link(format!("quic open_bi {}: {e}", ep.authority)))?;

            return Ok(Box::pin(QuicBiStream {
                _endpoint: Some(endpoint),
                _conn: conn,
                send,
                recv,
            }));
        }

        Err(last_err.unwrap_or_else(|| {
            ExposureError::Link(format!("quic connect {}: all candidates failed", ep.authority))
        }))
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        let listen_addr: SocketAddr = match ep.authority.parse() {
            Ok(sa) => sa,
            Err(_) => tokio::net::lookup_host(&ep.authority)
                .await
                .map_err(|e| ExposureError::Link(format!("invalid quic bind addr '{}': {e}", ep.authority)))?
                .next()
                .ok_or_else(|| {
                    ExposureError::Link(format!(
                        "quic bind addr '{}' resolved to no addresses",
                        ep.authority
                    ))
                })?,
        };

        let tls_cfg = build_tls_server_config(&ep, DEFAULT_QUIC_ALPNS)?;
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| ExposureError::Link(format!("quic server crypto config: {e}")))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(default_quic_transport_config());

        let endpoint = quinn::Endpoint::server(server_cfg, listen_addr)
            .map_err(|e| ExposureError::Link(format!("quic bind {listen_addr}: {e}")))?;
        let local_addr = endpoint.local_addr()?;

        let (tx, rx) = mpsc::channel(128);
        let ep_bg = endpoint.clone();
        let accept_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(super::MAX_CONCURRENT_ACCEPT_TASKS));
        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = ep_bg.accept().await {
                if tx.is_closed() {
                    break;
                }
                let Ok(permit) = std::sync::Arc::clone(&accept_sem).try_acquire_owned() else {
                    continue;
                };
                let tx_c = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(CONNECT_TIMEOUT, incoming).await {
                        Ok(Ok(conn)) => {
                            let peer = conn.remote_address();
                            match tokio::time::timeout(CONNECT_TIMEOUT, conn.accept_bi()).await {
                                Ok(Ok((send, recv))) => {
                                    let stream = QuicBiStream {
                                        _endpoint: None,
                                        _conn: conn,
                                        send,
                                        recv,
                                    };
                                    if tx_c.send((Box::pin(stream) as BoxedStream, peer)).await.is_err() {
                                        tracing::debug!(%peer, "quic listener dropped before queuing connection");
                                    }
                                }
                                Ok(Err(e)) => {
                                    tracing::debug!(%peer, error = %e, "quic accept_bi failed");
                                }
                                Err(_) => {
                                    tracing::debug!(%peer, "quic accept_bi timed out");
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(error = %e, "quic incoming handshake failed");
                        }
                        Err(_) => {
                            tracing::debug!("quic incoming handshake timed out");
                        }
                    }
                });
            }
        });

        Ok(Box::new(QuicTransportListener {
            local_addr,
            endpoint: Some(endpoint),
            rx: Mutex::new(rx),
            accept_task: Some(accept_task),
        }))
    }
}
