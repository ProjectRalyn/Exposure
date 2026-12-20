use std::net::SocketAddr;

use async_trait::async_trait;
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use exposure_core::{ExposureError, Result};
use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{
    build_tls_client_config, build_tls_server_config, BoxedStream, ParsedEndpoint, Transport,
    TransportListener, TransportScheme, CONNECT_TIMEOUT,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_ALPNS: &[&[u8]] = &[b"http/1.1"];
const MAX_WS_FRAME: usize = 64 * 1024;
const DUPLEX_BUF: usize = 256 * 1024;
const MAX_WS_HEADER_LINES: usize = 64;
const MAX_WS_HEADER_LINE_BYTES: usize = 8192;

/// RFC 6455 WebSocket binary tunnel transport (`ws://` over TCP, `wss://` over TLS 1.3).
#[derive(Debug, Default, Clone)]
pub struct WsTransport;

struct WsTransportListener {
    local_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<(BoxedStream, SocketAddr)>>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for WsTransportListener {
    fn drop(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

#[async_trait]
impl TransportListener for WsTransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| ExposureError::Link("ws listener closed".into()))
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

fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(digest.as_ref())
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_outgoing: bool,
) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask_outgoing { 0x80 } else { 0x00 };
    let len = payload.len();
    if len < 126 {
        header.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask_outgoing {
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        header.extend_from_slice(&mask);
        wr.write_all(&header).await?;
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        wr.write_all(&masked).await?;
    } else {
        wr.write_all(&header).await?;
        wr.write_all(payload).await?;
    }
    wr.flush().await
}

async fn read_ws_frame<R: AsyncRead + Unpin>(rd: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    rd.read_exact(&mut head).await?;
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let len7 = head[1] & 0x7F;
    let len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            let mut ext = [0u8; 2];
            rd.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            rd.read_exact(&mut ext).await?;
            let l = u64::from_be_bytes(ext);
            if l > MAX_WS_FRAME as u64 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "websocket frame exceeds maximum frame size",
                ));
            }
            l as usize
        }
        _ => unreachable!(),
    };
    if len > MAX_WS_FRAME || (opcode & 0x08 != 0 && len > 125) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket frame exceeds maximum allowed length",
        ));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        rd.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        rd.read_exact(&mut payload).await?;
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
    }
    Ok((opcode, payload))
}

fn spawn_ws_bridge<S>(stream: S, is_client: bool) -> BoxedStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (app_end, bridge_end) = tokio::io::duplex(DUPLEX_BUF);
    let (mut app_rd, mut app_wr) = tokio::io::split(bridge_end);
    let (mut ws_rd, ws_wr) = tokio::io::split(stream);
    let ws_wr = std::sync::Arc::new(Mutex::new(ws_wr));

    let ws_wr_tx = ws_wr.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_WS_FRAME];
        loop {
            match app_rd.read(&mut buf).await {
                Ok(0) => {
                    let mut w = ws_wr_tx.lock().await;
                    let _ = write_ws_frame(&mut *w, 0x8, &[], is_client).await;
                    let _ = w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let mut w = ws_wr_tx.lock().await;
                    if write_ws_frame(&mut *w, 0x2, &buf[..n], is_client)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    tokio::spawn(async move {
        loop {
            match read_ws_frame(&mut ws_rd).await {
                Ok((0x0 | 0x1 | 0x2, payload)) => {
                    if !payload.is_empty() && app_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                Ok((0x9, payload)) => {
                    // Ping -> Pong
                    let mut w = ws_wr.lock().await;
                    let _ = write_ws_frame(&mut *w, 0xA, &payload, is_client).await;
                }
                Ok((0xA, _)) => {}
                Ok((0x8, _)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = app_wr.shutdown().await;
    });

    Box::pin(app_end)
}

async fn read_http_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| ExposureError::Link(format!("ws handshake read: {e}")))?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > MAX_WS_HEADER_LINE_BYTES {
                return Err(ExposureError::Link(
                    "ws handshake header line exceeds maximum length".into(),
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        } else {
            let len = available.len();
            if buf.len() + len > MAX_WS_HEADER_LINE_BYTES {
                return Err(ExposureError::Link(
                    "ws handshake header line exceeds maximum length".into(),
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    String::from_utf8(buf)
        .map_err(|_| ExposureError::Link("ws handshake header contains invalid UTF-8".into()))
}

async fn client_ws_handshake<S>(stream: S, ep: &ParsedEndpoint) -> Result<BoxedStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let key_b64 = BASE64.encode(key_raw);
    let expected_accept = compute_ws_accept(&key_b64);

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        ep.path,
        ep.host_header(),
        key_b64
    );

    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(req.as_bytes())
        .await
        .map_err(|e| ExposureError::Link(format!("ws client handshake write: {e}")))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| ExposureError::Link(format!("ws client handshake flush: {e}")))?;

    let status_line = read_http_line(&mut reader).await?;
    if !status_line.contains(" 101 ") {
        return Err(ExposureError::Link(format!(
            "ws server rejected upgrade: {}",
            status_line.trim()
        )));
    }

    let mut accept_ok = false;
    let mut header_count = 0usize;
    loop {
        let line = read_http_line(&mut reader).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_WS_HEADER_LINES {
            return Err(ExposureError::Link(
                "ws server response exceeded maximum header count".into(),
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && v.trim() == expected_accept
            {
                accept_ok = true;
            }
        }
    }
    if !accept_ok {
        return Err(ExposureError::Link(
            "ws server returned invalid Sec-WebSocket-Accept".into(),
        ));
    }

    // Preserve any already-buffered bytes by keeping the BufReader as the stream wrapper.
    Ok(spawn_ws_bridge(reader, true))
}

async fn server_ws_handshake<S>(stream: S, expected_path: &str) -> Result<BoxedStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::new(stream);
    let req_line = read_http_line(&mut reader).await?;
    if req_line.is_empty() {
        return Err(ExposureError::Link("ws client closed before upgrade".into()));
    }
    let req_path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    if req_path != expected_path {
        let _ = reader
            .get_mut()
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(ExposureError::Link(format!(
            "ws request path '{req_path}' did not match '{expected_path}'"
        )));
    }

    let mut ws_key: Option<String> = None;
    let mut header_count = 0usize;
    loop {
        let line = read_http_line(&mut reader).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_WS_HEADER_LINES {
            let _ = reader
                .get_mut()
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(ExposureError::Link(
                "ws client request exceeded maximum header count".into(),
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_string());
            }
        }
    }

    let Some(key) = ws_key else {
        let _ = reader
            .get_mut()
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(ExposureError::Link("missing Sec-WebSocket-Key".into()));
    };

    let accept = compute_ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    reader
        .get_mut()
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| ExposureError::Link(format!("ws server upgrade write: {e}")))?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|e| ExposureError::Link(format!("ws server upgrade flush: {e}")))?;

    Ok(spawn_ws_bridge(reader, false))
}

#[async_trait]
impl Transport for WsTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&ep.authority))
            .await
            .map_err(|_| ExposureError::Link(format!("ws tcp connect {}: timed out", ep.authority)))?
            .map_err(|e| ExposureError::Link(format!("ws tcp connect {}: {e}", ep.authority)))?;
        let _ = tcp.set_nodelay(true);

        if ep.scheme == TransportScheme::Wss {
            let tls_cfg = build_tls_client_config(&ep, WS_ALPNS)?;
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(ep.sni())
                .map_err(|e| ExposureError::Link(format!("invalid wss sni '{}': {e}", ep.sni())))?;
            let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
                .await
                .map_err(|_| ExposureError::Link(format!("wss tls handshake {}: timed out", ep.authority)))?
                .map_err(|e| ExposureError::Link(format!("wss tls handshake {}: {e}", ep.authority)))?;
            tokio::time::timeout(CONNECT_TIMEOUT, client_ws_handshake(tls, &ep))
                .await
                .map_err(|_| ExposureError::Link(format!("wss upgrade {}: timed out", ep.authority)))?
        } else {
            tokio::time::timeout(CONNECT_TIMEOUT, client_ws_handshake(tcp, &ep))
                .await
                .map_err(|_| ExposureError::Link(format!("ws upgrade {}: timed out", ep.authority)))?
        }
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        let use_tls = ep.scheme == TransportScheme::Wss;
        let acceptor = if use_tls {
            Some(TlsAcceptor::from(build_tls_server_config(&ep, WS_ALPNS)?))
        } else {
            None
        };
        let tcp_listener = TcpListener::bind(&ep.authority)
            .await
            .map_err(|e| ExposureError::Link(format!("ws bind {}: {e}", ep.authority)))?;
        let local_addr = tcp_listener.local_addr()?;
        let expected_path = ep.path.clone();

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
                            tracing::debug!(%peer, "ws listener accept limit reached; dropping connection");
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let path = expected_path.clone();
                        let tx_c = tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let upgraded = if let Some(a) = acc {
                                match tokio::time::timeout(CONNECT_TIMEOUT, a.accept(tcp)).await {
                                    Ok(Ok(tls)) => {
                                        tokio::time::timeout(
                                            CONNECT_TIMEOUT,
                                            server_ws_handshake(tls, &path),
                                        )
                                        .await
                                    }
                                    Ok(Err(e)) => {
                                        tracing::debug!(%peer, error = %e, "wss tls accept handshake failed");
                                        return;
                                    }
                                    Err(_) => {
                                        tracing::debug!(%peer, "wss tls accept handshake timed out");
                                        return;
                                    }
                                }
                            } else {
                                tokio::time::timeout(
                                    CONNECT_TIMEOUT,
                                    server_ws_handshake(tcp, &path),
                                )
                                .await
                            };
                            match upgraded {
                                Ok(Ok(stream)) => {
                                    if tx_c.send((stream, peer)).await.is_err() {
                                        tracing::debug!(%peer, "ws listener dropped before queuing connection");
                                    }
                                }
                                Ok(Err(e)) => {
                                    tracing::debug!(%peer, error = %e, "ws upgrade handshake failed");
                                }
                                Err(_) => {
                                    tracing::debug!(%peer, "ws upgrade handshake timed out");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "ws listener accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(Box::new(WsTransportListener {
            local_addr,
            rx: Mutex::new(rx),
            accept_task: Some(accept_task),
        }))
    }
}
