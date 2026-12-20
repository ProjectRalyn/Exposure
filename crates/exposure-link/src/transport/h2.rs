use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use exposure_core::{ExposureError, Result};
use futures::StreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::io::ReaderStream;

use super::{
    build_tls_client_config, build_tls_server_config, BoxedStream, ParsedEndpoint, Transport,
    TransportListener, TransportScheme, CONNECT_TIMEOUT,
};

const H2_ALPNS: &[&[u8]] = &[b"h2"];
const DUPLEX_BUF: usize = 256 * 1024;

type TunnelBody = StreamBody<
    futures::stream::Map<
        ReaderStream<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        fn(std::io::Result<Bytes>) -> std::result::Result<Frame<Bytes>, std::io::Error>,
    >,
>;

fn map_frame(res: std::io::Result<Bytes>) -> std::result::Result<Frame<Bytes>, std::io::Error> {
    res.map(Frame::data)
}

fn reader_to_body(rd: tokio::io::ReadHalf<tokio::io::DuplexStream>) -> TunnelBody {
    let stream = ReaderStream::with_capacity(rd, 32 * 1024);
    StreamBody::new(stream.map(map_frame as fn(_) -> _))
}

/// HTTP/2 bidirectional streaming `POST` tunnel (`h2c://` over TCP, `h2://` over TLS 1.3).
#[derive(Debug, Default, Clone)]
pub struct H2Transport;

struct H2TransportListener {
    local_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for H2TransportListener {
    fn drop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

#[async_trait]
impl TransportListener for H2TransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| ExposureError::Link("h2 listener closed".into()))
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

async fn connect_h2_over<S>(stream: S, ep: &ParsedEndpoint) -> Result<BoxedStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let mut client_builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    client_builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .keep_alive_interval(Some(std::time::Duration::from_secs(20)))
        .keep_alive_timeout(std::time::Duration::from_secs(10));
    let (mut sender, conn) = client_builder
        .handshake(io)
        .await
        .map_err(|e| ExposureError::Link(format!("h2 client handshake: {e}")))?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "h2 tunnel client connection closed");
        }
    });

    let (app_end, bridge_end) = tokio::io::duplex(DUPLEX_BUF);
    let (bridge_rd, mut bridge_wr) = tokio::io::split(bridge_end);

    let scheme = if ep.scheme == TransportScheme::H2 {
        "https"
    } else {
        "http"
    };
    let uri = format!("{scheme}://{}{}", ep.host_header(), ep.path);
    let req = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header("content-type", "application/octet-stream")
        .body(reader_to_body(bridge_rd))
        .map_err(|e| ExposureError::Link(format!("h2 build tunnel request: {e}")))?;

    let resp = tokio::time::timeout(CONNECT_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| ExposureError::Link(format!("h2 tunnel request {}: timed out", ep.authority)))?
        .map_err(|e| ExposureError::Link(format!("h2 tunnel request {}: {e}", ep.authority)))?;

    if resp.status() != StatusCode::OK {
        return Err(ExposureError::Link(format!(
            "h2 tunnel server rejected request with status {}",
            resp.status()
        )));
    }

    tokio::spawn(async move {
        let mut body = resp.into_body();
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        if !data.is_empty() && bridge_wr.write_all(data).await.is_err() {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = bridge_wr.shutdown().await;
    });

    Ok(Box::pin(app_end))
}

async fn serve_h2_conn<S>(
    stream: S,
    peer: SocketAddr,
    expected_path: Arc<String>,
    tx: mpsc::Sender<(BoxedStream, SocketAddr)>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let expected_path = expected_path.clone();
        let tx = tx.clone();
        async move {
            if req.method() != Method::POST || req.uri().path() != expected_path.as_str() {
                let empty_rd = tokio::io::split(tokio::io::duplex(64).0).0;
                return Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(reader_to_body(empty_rd))
                        .unwrap(),
                );
            }

            let (app_end, bridge_end) = tokio::io::duplex(DUPLEX_BUF);
            // Admit the stream before spawning body-reading work. If the listener queue is
            // full, fail fast instead of blocking the HTTP/2 service handler indefinitely.
            if tx.try_send((Box::pin(app_end) as BoxedStream, peer)).is_err() {
                let empty_rd = tokio::io::split(tokio::io::duplex(64).0).0;
                return Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(reader_to_body(empty_rd))
                        .unwrap(),
                );
            }
            let (bridge_rd, mut bridge_wr) = tokio::io::split(bridge_end);

            let mut req_body = req.into_body();
            tokio::spawn(async move {
                while let Some(frame_res) = req_body.frame().await {
                    match frame_res {
                        Ok(frame) => {
                            if let Some(data) = frame.data_ref() {
                                if !data.is_empty() && bridge_wr.write_all(data).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = bridge_wr.shutdown().await;
            });

            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/octet-stream")
                    .body(reader_to_body(bridge_rd))
                    .unwrap(),
            )
        }
    });

    let mut server_builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    server_builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .max_concurrent_streams(64)
        .keep_alive_interval(Some(std::time::Duration::from_secs(20)))
        .keep_alive_timeout(std::time::Duration::from_secs(10));
    if let Err(e) = server_builder.serve_connection(io, svc).await {
        tracing::debug!(%peer, error = %e, "h2 tunnel server connection closed");
    }
}

#[async_trait]
impl Transport for H2Transport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&ep.authority))
            .await
            .map_err(|_| ExposureError::Link(format!("h2 tcp connect {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("h2 tcp connect {}: {e}", ep.authority)))?;
        let _ = tcp.set_nodelay(true);

        if ep.scheme == TransportScheme::H2 {
            let tls_cfg = build_tls_client_config(&ep, H2_ALPNS)?;
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(ep.sni())
                .map_err(|e| ExposureError::Link(format!("invalid h2 sni '{}': {e}", ep.sni())))?;
            let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
                .await
                .map_err(|_| ExposureError::Link(format!("h2 tls handshake {}: timed out", ep.authority)))?
                .map_err(|e| ExposureError::Link(format!("h2 tls handshake {}: {e}", ep.authority)))?;
            connect_h2_over(tls, &ep).await
        } else {
            connect_h2_over(tcp, &ep).await
        }
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        let acceptor = if ep.scheme == TransportScheme::H2 {
            Some(TlsAcceptor::from(build_tls_server_config(&ep, H2_ALPNS)?))
        } else {
            None
        };
        let tcp_listener = TcpListener::bind(&ep.authority)
            .await
            .map_err(|e| ExposureError::Link(format!("h2 bind {}: {e}", ep.authority)))?;
        let local_addr = tcp_listener.local_addr()?;
        let expected_path = Arc::new(ep.path.clone());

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
                            tracing::debug!(%peer, "h2 listener accept limit reached; dropping connection");
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let path = expected_path.clone();
                        let tx_c = tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(a) = acc {
                                match tokio::time::timeout(CONNECT_TIMEOUT, a.accept(tcp)).await {
                                    Ok(Ok(tls)) => serve_h2_conn(tls, peer, path, tx_c).await,
                                    Ok(Err(e)) => {
                                        tracing::debug!(%peer, error = %e, "h2 tls accept handshake failed");
                                    }
                                    Err(_) => {
                                        tracing::debug!(%peer, "h2 tls accept handshake timed out");
                                    }
                                }
                            } else {
                                serve_h2_conn(tcp, peer, path, tx_c).await;
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "h2 listener accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(Box::new(H2TransportListener {
            local_addr,
            rx: Mutex::new(rx),
            accept_task: Some(accept_task),
        }))
    }
}
