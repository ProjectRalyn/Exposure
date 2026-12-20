use std::net::SocketAddr;

use async_trait::async_trait;
use exposure_core::{ExposureError, Result};
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    build_tls_client_config, build_tls_server_config, BoxedStream, ParsedEndpoint, Transport,
    TransportListener, CONNECT_TIMEOUT,
};

const DEFAULT_TLS_ALPNS: &[&[u8]] = &[b"h2", b"http/1.1"];

/// TLS 1.3 outer transport (supports custom SNI, ALPN, and ephemeral self-signed or PEM certs).
#[derive(Debug, Default, Clone)]
pub struct TlsTransport;

struct TlsTransportListener {
    local_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TlsTransportListener {
    fn drop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

#[async_trait]
impl TransportListener for TlsTransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| ExposureError::Link("tls listener closed".into()))
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local_addr)
    }

    async fn close(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

#[async_trait]
impl Transport for TlsTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        let cfg = build_tls_client_config(&ep, DEFAULT_TLS_ALPNS)?;
        let connector = TlsConnector::from(cfg);
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&ep.authority))
            .await
            .map_err(|_| ExposureError::Link(format!("tls tcp connect {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("tls tcp connect {}: {e}", ep.authority)))?;
        let _ = tcp.set_nodelay(true);

        let sni = ServerName::try_from(ep.sni())
            .map_err(|e| ExposureError::Link(format!("invalid tls sni '{}': {e}", ep.sni())))?;
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
            .await
            .map_err(|_| ExposureError::Link(format!("tls handshake {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("tls handshake {}: {e}", ep.authority)))?;
        Ok(Box::pin(tls))
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        let cfg = build_tls_server_config(&ep, DEFAULT_TLS_ALPNS)?;
        let acceptor = TlsAcceptor::from(cfg);
        let tcp_listener = TcpListener::bind(&ep.authority)
            .await
            .map_err(|e| ExposureError::Link(format!("tls bind {}: {e}", ep.authority)))?;
        let local_addr = tcp_listener.local_addr()?;

        let (tx, rx) = mpsc::channel(128);
        let accept_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(super::MAX_CONCURRENT_ACCEPT_TASKS));
        let accept_task = tokio::spawn(async move {
            loop {
                if tx.is_closed() {
                    break;
                }
                match tcp_listener.accept().await {
                    Ok((tcp, peer)) => {
                        let Ok(permit) = std::sync::Arc::clone(&accept_sem).try_acquire_owned() else {
                            tracing::debug!(%peer, "tls listener accept limit reached; dropping connection");
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let tx_c = tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match tokio::time::timeout(CONNECT_TIMEOUT, acc.accept(tcp)).await {
                                Ok(Ok(tls)) => {
                                    if tx_c.send((Box::pin(tls) as BoxedStream, peer)).await.is_err() {
                                        tracing::debug!(%peer, "tls listener dropped before queuing connection");
                                    }
                                }
                                Ok(Err(e)) => {
                                    tracing::debug!(%peer, error = %e, "tls tunnel accept handshake failed");
                                }
                                Err(_) => {
                                    tracing::debug!(%peer, "tls tunnel accept handshake timed out");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "tls listener accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(Box::new(TlsTransportListener {
            local_addr,
            rx: Mutex::new(rx),
            accept_task: Some(accept_task),
        }))
    }
}
