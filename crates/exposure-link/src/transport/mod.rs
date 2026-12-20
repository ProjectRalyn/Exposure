use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use exposure_core::{ExposureError, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

pub mod h2;
pub mod quic;
pub mod tls;
#[cfg(unix)]
pub mod unix;
pub mod ws;

pub use h2::H2Transport;
pub use quic::QuicTransport;
pub use tls::TlsTransport;
#[cfg(unix)]
pub use unix::UnixTransport;
pub use ws::WsTransport;

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-listener cap on concurrent pre-auth transport accept/handshake tasks.
pub(crate) const MAX_CONCURRENT_ACCEPT_TASKS: usize = 256;

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> TransportStream for T {}

pub type BoxedStream = Pin<Box<dyn TransportStream>>;

#[async_trait]
pub trait TransportListener: Send + Sync {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)>;
    fn local_addr(&self) -> Result<SocketAddr>;
    /// Stops the listener and awaits release of its underlying socket.
    async fn close(&mut self) {}
}

/// Pluggable transport abstraction for node-to-node links and tunnels.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn connect(&self, addr: &str) -> Result<BoxedStream>;
    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportScheme {
    Tcp,
    Tls,
    Quic,
    Ws,
    Wss,
    H2c,
    H2,
    Unix,
}

#[derive(Debug, Clone)]
pub struct ParsedEndpoint {
    pub scheme: TransportScheme,
    /// Network `host:port` (or socket filesystem path for `unix://`).
    pub authority: String,
    /// Path component for HTTP-based transports (`ws`, `wss`, `h2`, `h2c`), defaults to `/exposure-tunnel`.
    pub path: String,
    /// Optional query parameters (`sni`, `host`, `alpn`, `cert`, `key`, `verify`).
    pub params: HashMap<String, String>,
}

impl ParsedEndpoint {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ExposureError::Link("empty transport address".into()));
        }

        let (scheme, rest) = match trimmed.split_once("://") {
            Some((s, r)) => {
                let scheme = match s.to_ascii_lowercase().as_str() {
                    "tcp" => TransportScheme::Tcp,
                    "tls" => TransportScheme::Tls,
                    "quic" => TransportScheme::Quic,
                    "ws" => TransportScheme::Ws,
                    "wss" => TransportScheme::Wss,
                    "h2c" => TransportScheme::H2c,
                    "h2" => TransportScheme::H2,
                    "unix" => TransportScheme::Unix,
                    other => {
                        return Err(ExposureError::Link(format!(
                            "unsupported transport scheme '{other}' in '{raw}'"
                        )));
                    }
                };
                (scheme, r)
            }
            None => (TransportScheme::Tcp, trimmed),
        };

        let (main_part, query_part) = match rest.split_once('?') {
            Some((m, q)) => (m, Some(q)),
            None => (rest, None),
        };

        let mut params = HashMap::new();
        if let Some(q) = query_part {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    params.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                } else {
                    params.insert(pair.trim().to_ascii_lowercase(), "1".to_string());
                }
            }
        }

        if scheme == TransportScheme::Unix {
            if main_part.is_empty() {
                return Err(ExposureError::Link("unix:// address missing socket path".into()));
            }
            return Ok(Self {
                scheme,
                authority: main_part.to_string(),
                path: String::new(),
                params,
            });
        }

        let (authority, path) = match main_part.find('/') {
            Some(idx) => {
                let p = &main_part[idx..];
                let p = if p.is_empty() {
                    "/exposure-tunnel".to_string()
                } else {
                    p.to_string()
                };
                (main_part[..idx].to_string(), p)
            }
            None => (main_part.to_string(), "/exposure-tunnel".to_string()),
        };

        if authority.is_empty() {
            return Err(ExposureError::Link(format!(
                "transport address missing host:port in '{raw}'"
            )));
        }

        Ok(Self {
            scheme,
            authority,
            path,
            params,
        })
    }

    pub fn sni(&self) -> String {
        if let Some(s) = self.params.get("sni").filter(|v| !v.is_empty()) {
            return s.clone();
        }
        if let Some(h) = self.params.get("host").filter(|v| !v.is_empty()) {
            return h.clone();
        }
        // Extract host without port (supporting [ipv6]:port)
        let host = if let Some(rest) = self.authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or("exposure.mesh")
        } else {
            self.authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(&self.authority)
        };
        if host.parse::<std::net::IpAddr>().is_ok() || host.is_empty() {
            "exposure.mesh".to_string()
        } else {
            host.to_string()
        }
    }

    pub fn host_header(&self) -> String {
        if let Some(h) = self.params.get("host").filter(|v| !v.is_empty()) {
            return h.clone();
        }
        if let Some(s) = self.params.get("sni").filter(|v| !v.is_empty()) {
            return s.clone();
        }
        self.authority.clone()
    }

    pub fn alpn_protocols(&self, default_alpns: &[&[u8]]) -> Vec<Vec<u8>> {
        if let Some(raw) = self.params.get("alpn").filter(|v| !v.is_empty()) {
            let list: Vec<Vec<u8>> = raw
                .split(',')
                .map(|s| s.trim().as_bytes().to_vec())
                .filter(|v| !v.is_empty())
                .collect();
            if !list.is_empty() {
                return list;
            }
        }
        default_alpns.iter().map(|p| p.to_vec()).collect()
    }
}

/// Ensures the process-wide `aws-lc-rs` rustls crypto provider is installed.
pub(crate) fn ensure_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Loads a PEM cert+key pair from query parameters (`cert` & `key`), or generates
/// an ephemeral self-signed ECDSA certificate for the endpoint's SNI.
pub(crate) fn load_or_generate_cert(
    ep: &ParsedEndpoint,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    match (ep.params.get("cert"), ep.params.get("key")) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read(cert_path)
                .map_err(|e| ExposureError::Link(format!("read tls cert '{cert_path}': {e}")))?;
            let key_pem = std::fs::read(key_path)
                .map_err(|e| ExposureError::Link(format!("read tls key '{key_path}': {e}")))?;
            let mut cert_rd = std::io::BufReader::new(cert_pem.as_slice());
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_rd)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| ExposureError::Link(format!("parse tls cert '{cert_path}': {e}")))?;
            let mut key_rd = std::io::BufReader::new(key_pem.as_slice());
            let key = rustls_pemfile::private_key(&mut key_rd)
                .map_err(|e| ExposureError::Link(format!("parse tls key '{key_path}': {e}")))?
                .ok_or_else(|| ExposureError::Link(format!("no private key found in '{key_path}'")))?;
            if certs.is_empty() {
                return Err(ExposureError::Link(format!(
                    "no certificates found in '{cert_path}'"
                )));
            }
            return Ok((certs, key));
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(ExposureError::Link(
                "both 'cert' and 'key' query parameters must be provided together".into(),
            ));
        }
        (None, None) => {}
    }

    let sni = ep.sni();
    let certified = rcgen::generate_simple_self_signed(vec![sni])
        .map_err(|e| ExposureError::Link(format!("generate self-signed tunnel cert: {e}")))?;
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der())
        .map_err(|e| ExposureError::Link(format!("encode self-signed tunnel key: {e}")))?;
    Ok((vec![cert_der], key_der))
}

/// Outer-layer TLS verifier for mesh tunnels.
/// Exposure authenticates every peer inside the tunnel with ML-KEM-768 + Noise XXpsk0 + ML-DSA-65,
/// so self-signed outer TLS certificates can be accepted without relying on public CAs.
#[derive(Debug)]
pub(crate) struct MeshNoCertVerify;

impl ServerCertVerifier for MeshNoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn build_tls_server_config(
    ep: &ParsedEndpoint,
    default_alpns: &[&[u8]],
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    let (certs, key) = load_or_generate_cert(ep)?;
    let mut cfg = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ExposureError::Link(format!("build tls server config: {e}")))?;
    cfg.alpn_protocols = ep.alpn_protocols(default_alpns);
    Ok(Arc::new(cfg))
}

pub(crate) fn build_tls_client_config(
    ep: &ParsedEndpoint,
    default_alpns: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>> {
    ensure_crypto_provider();
    let mut cfg = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(MeshNoCertVerify))
        .with_no_client_auth();
    cfg.alpn_protocols = ep.alpn_protocols(default_alpns);
    Ok(Arc::new(cfg))
}

#[derive(Debug, Default, Clone)]
pub struct TcpTransport;

struct TcpTransportListener {
    inner: TcpListener,
}

#[async_trait]
impl TransportListener for TcpTransportListener {
    async fn accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let (stream, addr) = self.inner.accept().await?;
        let _ = stream.set_nodelay(true);
        Ok((Box::pin(stream), addr))
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.inner.local_addr()?)
    }
}

#[async_trait]
impl Transport for TcpTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let target = ParsedEndpoint::parse(addr)?.authority;
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target))
            .await
            .map_err(|_| ExposureError::Link(format!("tcp connect {target}: timed out")))?
            .map_err(|e| ExposureError::Link(format!("tcp connect {target}: {e}")))?;
        let _ = stream.set_nodelay(true);
        Ok(Box::pin(stream))
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let target = ParsedEndpoint::parse(addr)?.authority;
        let listener = TcpListener::bind(&target)
            .await
            .map_err(|e| ExposureError::Link(format!("tcp bind {target}: {e}")))?;
        Ok(Box::new(TcpTransportListener { inner: listener }))
    }
}

/// Scheme-routing multi-protocol transport supporting `tcp://`, `tls://`, `quic://`,
/// `ws://`, `wss://`, `h2c://`, `h2://`, and `unix://` (bare `host:port` defaults to TCP).
#[derive(Debug, Default, Clone)]
pub struct MultiTransport;

#[async_trait]
impl Transport for MultiTransport {
    async fn connect(&self, addr: &str) -> Result<BoxedStream> {
        let ep = ParsedEndpoint::parse(addr)?;
        match ep.scheme {
            TransportScheme::Tcp => TcpTransport.connect(addr).await,
            TransportScheme::Tls => TlsTransport.connect(addr).await,
            TransportScheme::Quic => QuicTransport.connect(addr).await,
            TransportScheme::Ws | TransportScheme::Wss => WsTransport.connect(addr).await,
            TransportScheme::H2c | TransportScheme::H2 => H2Transport.connect(addr).await,
            TransportScheme::Unix => {
                #[cfg(unix)]
                {
                    UnixTransport.connect(addr).await
                }
                #[cfg(not(unix))]
                {
                    Err(ExposureError::Link(
                        "unix:// transport is only supported on Unix platforms".into(),
                    ))
                }
            }
        }
    }

    async fn bind(&self, addr: &str) -> Result<Box<dyn TransportListener>> {
        let ep = ParsedEndpoint::parse(addr)?;
        match ep.scheme {
            TransportScheme::Tcp => TcpTransport.bind(addr).await,
            TransportScheme::Tls => TlsTransport.bind(addr).await,
            TransportScheme::Quic => QuicTransport.bind(addr).await,
            TransportScheme::Ws | TransportScheme::Wss => WsTransport.bind(addr).await,
            TransportScheme::H2c | TransportScheme::H2 => H2Transport.bind(addr).await,
            TransportScheme::Unix => {
                #[cfg(unix)]
                {
                    UnixTransport.bind(addr).await
                }
                #[cfg(not(unix))]
                {
                    Err(ExposureError::Link(
                        "unix:// transport is only supported on Unix platforms".into(),
                    ))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn roundtrip_transport(bind_addr: &str, client_scheme: &str, suffix: &str) {
        let transport = MultiTransport;
        let listener = transport.bind(bind_addr).await.expect("bind");
        let local = listener.local_addr().expect("local_addr");
        let connect_addr = if client_scheme == "unix" {
            bind_addr.to_string()
        } else {
            format!("{client_scheme}://{local}{suffix}")
        };

        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 32];
            stream.read_exact(&mut buf).await.expect("server read");
            stream.write_all(&buf).await.expect("server write");
            stream.flush().await.expect("server flush");
            let _ = done_rx.await;
        });

        let mut client = transport.connect(&connect_addr).await.expect("connect");
        let payload = *b"exposure-multi-transport-test-01";
        client.write_all(&payload).await.expect("client write");
        client.flush().await.expect("client flush");
        let mut echoed = [0u8; 32];
        client.read_exact(&mut echoed).await.expect("client read");
        assert_eq!(echoed, payload);
        let _ = done_tx.send(());
        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn tcp_transport_roundtrip() {
        roundtrip_transport("127.0.0.1:0", "tcp", "").await;
    }

    #[tokio::test]
    async fn tls_transport_roundtrip() {
        roundtrip_transport("tls://127.0.0.1:0?sni=edge.local", "tls", "?sni=edge.local").await;
    }

    #[tokio::test]
    async fn quic_transport_roundtrip() {
        roundtrip_transport("quic://127.0.0.1:0?sni=edge.local", "quic", "?sni=edge.local").await;
    }

    #[tokio::test]
    async fn ws_and_wss_transport_roundtrip() {
        roundtrip_transport("ws://127.0.0.1:0/tunnel", "ws", "/tunnel").await;
        roundtrip_transport("wss://127.0.0.1:0/tunnel?sni=cdn.local", "wss", "/tunnel?sni=cdn.local").await;
    }

    #[tokio::test]
    async fn h2c_and_h2_transport_roundtrip() {
        roundtrip_transport("h2c://127.0.0.1:0/mesh", "h2c", "/mesh").await;
        roundtrip_transport("h2://127.0.0.1:0/mesh?sni=edge.local", "h2", "/mesh?sni=edge.local").await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_transport_roundtrip() {
        let sock = std::env::temp_dir().join(format!(
            "exposure-unix-test-{}-{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ));
        let uri = format!("unix://{}", sock.display());
        roundtrip_transport(&uri, "unix", "").await;
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn endpoint_uri_parsing() {
        let bare = ParsedEndpoint::parse("10.0.0.1:10802").unwrap();
        assert_eq!(bare.scheme, TransportScheme::Tcp);
        assert_eq!(bare.authority, "10.0.0.1:10802");

        let wss = ParsedEndpoint::parse("wss://edge.example.com:443/ws-mesh?sni=cdn.example.com").unwrap();
        assert_eq!(wss.scheme, TransportScheme::Wss);
        assert_eq!(wss.authority, "edge.example.com:443");
        assert_eq!(wss.path, "/ws-mesh");
        assert_eq!(wss.sni(), "cdn.example.com");

        let root_ws = ParsedEndpoint::parse("ws://edge.example.com:80/").unwrap();
        assert_eq!(root_ws.path, "/");

        let default_ws = ParsedEndpoint::parse("ws://edge.example.com:80").unwrap();
        assert_eq!(default_ws.path, "/exposure-tunnel");
    }

    #[test]
    fn partial_cert_key_rejected() {
        let ep_cert_only = ParsedEndpoint::parse("tls://127.0.0.1:10802?cert=/tmp/cert.pem").unwrap();
        assert!(load_or_generate_cert(&ep_cert_only).is_err());

        let ep_key_only = ParsedEndpoint::parse("tls://127.0.0.1:10802?key=/tmp/key.pem").unwrap();
        assert!(load_or_generate_cert(&ep_key_only).is_err());
    }

    #[tokio::test]
    async fn listener_close_and_rebind_same_port() {
        let transport = MultiTransport;
        for scheme in ["tls", "ws", "h2c", "quic"] {
            let bind_ep = if scheme == "ws" || scheme == "h2c" {
                format!("{scheme}://127.0.0.1:0/rebind")
            } else {
                format!("{scheme}://127.0.0.1:0")
            };
            let mut l1 = transport.bind(&bind_ep).await.expect("bind 1");
            let addr = l1.local_addr().expect("local_addr");
            l1.close().await;
            drop(l1);

            let rebind_ep = if scheme == "ws" || scheme == "h2c" {
                format!("{scheme}://{addr}/rebind")
            } else {
                format!("{scheme}://{addr}")
            };
            let mut l2 = transport
                .bind(&rebind_ep)
                .await
                .unwrap_or_else(|e| panic!("rebind {scheme} on {addr} failed: {e}"));
            l2.close().await;
        }
    }
}
