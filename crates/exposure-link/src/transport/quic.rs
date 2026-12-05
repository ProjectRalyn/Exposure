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
    _endpoint: quinn::Endpoint,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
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
        let resolved: SocketAddr = tokio::net::lookup_host(&ep.authority)
            .await
            .map_err(|e| ExposureError::Link(format!("quic resolve {}: {e}", ep.authority)))?
            .next()
            .ok_or_else(|| {
                ExposureError::Link(format!("quic resolve {}: no addresses returned", ep.authority))
            })?;

        let tls_cfg = build_tls_client_config(&ep, DEFAULT_QUIC_ALPNS)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ExposureError::Link(format!("quic client crypto config: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(default_quic_transport_config());

        let bind_addr = match resolved {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| ExposureError::Link(format!("quic client bind: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(resolved, &ep.sni())
            .map_err(|e| ExposureError::Link(format!("quic connect {}: {e}", ep.authority)))?;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| ExposureError::Link(format!("quic connect {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("quic handshake {}: {e}", ep.authority)))?;

        let (send, recv) = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| ExposureError::Link(format!("quic open_bi {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("quic open_bi {}: {e}", ep.authority)))?;

        Ok(Box::pin(QuicBiStream {
            _endpoint: Some(endpoint),
            _conn: conn,
            send,
            recv,
        }))
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        let listen_addr: SocketAddr = ep
            .authority
            .parse()
            .map_err(|e| ExposureError::Link(format!("invalid quic bind addr '{}': {e}", ep.authority)))?;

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
        tokio::spawn(async move {
            while let Some(incoming) = ep_bg.accept().await {
                let tx_c = tx.clone();
                tokio::spawn(async move {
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
                                    let _ = tx_c.send((Box::pin(stream) as BoxedStream, peer)).await;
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
            _endpoint: endpoint,
            rx: Mutex::new(rx),
        }))
    }
}
