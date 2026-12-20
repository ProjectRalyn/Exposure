use std::collections::{HashMap, VecDeque};
use std::io::BufReader;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use exposure_core::config::{BackendProtocol, EgressConfig, EgressServiceConfig, TrustedOrigin};
use exposure_core::crypto::verify_signature_b64;
use exposure_core::protocol::{ServiceStreamHeader, ServiceStreamProtocol};
use exposure_core::{ExposureError, Result};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::logger::{AccessLogMeta, NodeLogger};

const ORIGIN_SIG_MAX_SKEW_SECS: u64 = 120;
const MAX_ORIGIN_REPLAY_ENTRIES: usize = 65_536;
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
const ERROR_SNIPPET_MAX_BYTES: usize = 4096;
const ERROR_SNIPPET_READ_TIMEOUT: Duration = Duration::from_millis(500);
const ERROR_SUMMARY_MAX_CHARS: usize = 240;
const BACKEND_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const BACKEND_H1_POOL_MAX_IDLE: usize = 512;
/// How long a backend hostname resolution is reused before re-resolving.
const BACKEND_DNS_TTL: Duration = Duration::from_secs(60);

/// Try each resolved address in order; returns the first successful connection.
async fn try_connect_addrs(addrs: &[SocketAddr]) -> Option<TcpStream> {
    for addr in addrs {
        if let Ok(stream) = TcpStream::connect(*addr).await {
            return Some(stream);
        }
    }
    None
}
/// HTTP/2 flow-control and concurrency tuning for high-BDP mesh/backend links.
/// hyper/h2 defaults (64 KiB windows) cap a single stream at ~640 KiB/s on a 100 ms RTT path.
/// 512 KiB stream / 2 MiB connection windows with adaptive sizing raise that while keeping the
/// worst-case per-connection receive buffer bounded for public ingress traffic.
pub(crate) const H2_INITIAL_STREAM_WINDOW: u32 = 512 * 1024;
pub(crate) const H2_INITIAL_CONN_WINDOW: u32 = 2 * 1024 * 1024;
pub(crate) const H2_MAX_CONCURRENT_STREAMS: u32 = 2048;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct BackendPoolKey {
    backend: String,
    use_tls: bool,
    protocol_kind: u8,
    insecure_skip_verify: Option<bool>,
    ca_cert_path: Option<String>,
}

impl BackendPoolKey {
    fn from_svc(svc: &EgressServiceConfig, use_tls: bool) -> Self {
        let protocol_kind = match svc.protocol {
            BackendProtocol::Auto => 0,
            BackendProtocol::Http1 => 1,
            BackendProtocol::H2 => 2,
            BackendProtocol::RawTcp => 3,
        };
        Self {
            backend: svc.backend.clone(),
            use_tls,
            protocol_kind,
            insecure_skip_verify: svc.insecure_skip_verify,
            ca_cert_path: svc.ca_cert_path.clone(),
        }
    }
}

struct PooledH1Sender {
    sender: hyper::client::conn::http1::SendRequest<ProxyBody>,
    last_used: Instant,
}

type H1Pool =
    Arc<DashMap<BackendPoolKey, Arc<std::sync::Mutex<VecDeque<PooledH1Sender>>>>>;

/// Response body wrapper that returns an HTTP/1.1 keep-alive connection to the pool only after the
/// body has been fully consumed.
///
/// Returning the `SendRequest` immediately after response headers (the previous behavior) is
/// unsafe under concurrency: the connection is still occupied by the body, so another request can
/// block behind a slow/large response, and an eviction/drop of that sender can abort the in-flight
/// body. Completion-driven return keeps one in-flight request per connection and makes the pool
/// contain only genuinely idle connections.
struct PooledH1Body {
    inner: ProxyBody,
    ret: Option<(
        H1Pool,
        BackendPoolKey,
        hyper::client::conn::http1::SendRequest<ProxyBody>,
    )>,
}

impl PooledH1Body {
    fn finish(&mut self) {
        if let Some((pool, key, sender)) = self.ret.take() {
            push_h1_pool_raw(&pool, &key, sender);
        }
    }
}

impl Body for PooledH1Body {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                // Broken/aborted body: the connection may be poisoned, never reuse it.
                self.ret = None;
                Poll::Ready(Some(Err(e)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for PooledH1Body {
    fn drop(&mut self) {
        // Only safe to reuse when the body reached EOF; a dropped partial body leaves unread bytes.
        if self.inner.is_end_stream() {
            self.finish();
        }
    }
}

fn push_h1_pool_raw(
    pool: &H1Pool,
    key: &BackendPoolKey,
    sender: hyper::client::conn::http1::SendRequest<ProxyBody>,
) {
    if sender.is_closed() {
        return;
    }
    let bucket = pool
        .entry(key.clone())
        .or_insert_with(|| Arc::new(std::sync::Mutex::new(VecDeque::new())))
        .clone();
    let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
    while let Some(front) = guard.front() {
        if front.sender.is_closed() || front.last_used.elapsed() >= BACKEND_POOL_IDLE_TTL {
            guard.pop_front();
        } else {
            break;
        }
    }
    if guard.len() < BACKEND_H1_POOL_MAX_IDLE {
        guard.push_back(PooledH1Sender {
            sender,
            last_used: Instant::now(),
        });
    }
}

#[derive(Clone)]
struct PooledH2Sender {
    sender: hyper::client::conn::http2::SendRequest<ProxyBody>,
    last_used: Instant,
}

pub(crate) const RAY_ID_HEADER: &str = "x-ray-id";
pub(crate) const INTERNAL_UPSTREAM_ERR_HEADER: &str = "x-edge-upstream-error";

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub fn full_body(data: impl Into<Bytes>) -> ProxyBody {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Pass-through body wrapper that counts actual `Frame::data` bytes yielded.
pub(crate) struct CountingBody {
    inner: ProxyBody,
    bytes: Arc<AtomicU64>,
}

impl CountingBody {
    pub(crate) fn new(inner: ProxyBody) -> (Self, Arc<AtomicU64>) {
        let bytes = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                bytes: Arc::clone(&bytes),
            },
            bytes,
        )
    }
}

impl Body for CountingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(ref frame))) = res {
            if let Some(data) = frame.data_ref() {
                self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Owned counterpart to `AccessLogMeta<'_>` so deferred body-completion loggers can move
/// metadata into `LoggedResponseBody` and emit `record_access_log` when streaming finishes.
#[derive(Default)]
pub(crate) struct OwnedAccessLogMeta {
    pub(crate) ray_id: Option<String>,
    pub(crate) method: Option<String>,
    pub(crate) host: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) query: Option<String>,
    pub(crate) protocol: Option<String>,
    pub(crate) scheme: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) referer: Option<String>,
    pub(crate) action: Option<String>,
    pub(crate) cache_status: Option<String>,
    pub(crate) tls_ja3: Option<String>,
    pub(crate) waf_rule_id: Option<u32>,
    pub(crate) waf_category: Option<String>,
    pub(crate) suspicion_score: Option<u8>,
    pub(crate) abuse_score: Option<u8>,
    pub(crate) block_reason: Option<String>,
    pub(crate) client_country: Option<String>,
    pub(crate) proc_ms: Option<f64>,
    pub(crate) hop_path: Option<Arc<str>>,
}

impl OwnedAccessLogMeta {
    pub(crate) fn from_meta(m: AccessLogMeta<'_>) -> Self {
        Self {
            ray_id: m.ray_id.map(str::to_string),
            method: m.method.map(str::to_string),
            host: m.host.map(str::to_string),
            path: m.path.map(str::to_string),
            query: m.query.map(str::to_string),
            protocol: m.protocol.map(str::to_string),
            scheme: m.scheme.map(str::to_string),
            user_agent: m.user_agent.map(str::to_string),
            referer: m.referer.map(str::to_string),
            action: m.action.map(str::to_string),
            cache_status: m.cache_status.map(str::to_string),
            tls_ja3: m.tls_ja3.map(str::to_string),
            waf_rule_id: m.waf_rule_id,
            waf_category: m.waf_category.map(str::to_string),
            suspicion_score: m.suspicion_score,
            abuse_score: m.abuse_score,
            block_reason: m.block_reason.map(str::to_string),
            client_country: m.client_country.map(str::to_string),
            proc_ms: m.proc_ms,
            hop_path: m.hop_path.map(Arc::from),
        }
    }

    pub(crate) fn as_meta(&self) -> AccessLogMeta<'_> {
        AccessLogMeta {
            ray_id: self.ray_id.as_deref(),
            method: self.method.as_deref(),
            host: self.host.as_deref(),
            path: self.path.as_deref(),
            query: self.query.as_deref(),
            protocol: self.protocol.as_deref(),
            scheme: self.scheme.as_deref(),
            user_agent: self.user_agent.as_deref(),
            referer: self.referer.as_deref(),
            action: self.action.as_deref(),
            cache_status: self.cache_status.as_deref(),
            tls_ja3: self.tls_ja3.as_deref(),
            waf_rule_id: self.waf_rule_id,
            waf_category: self.waf_category.as_deref(),
            suspicion_score: self.suspicion_score,
            abuse_score: self.abuse_score,
            block_reason: self.block_reason.as_deref(),
            client_country: self.client_country.as_deref(),
            proc_ms: self.proc_ms,
            hop_path: self.hop_path.as_deref(),
        }
    }
}

pub(crate) struct DeferredAccessLog {
    pub(crate) logger: Arc<NodeLogger>,
    pub(crate) role: &'static str,
    pub(crate) service_tag: String,
    pub(crate) client_ip: String,
    pub(crate) status: u16,
    pub(crate) latency_ms: f64,
    pub(crate) bytes_in: Arc<AtomicU64>,
    pub(crate) rate_limited: bool,
    pub(crate) challenged: bool,
    pub(crate) challenge_passed: bool,
    pub(crate) error: Option<String>,
    pub(crate) device_type: Option<String>,
    pub(crate) browser_family: Option<String>,
    pub(crate) os_family: Option<String>,
    pub(crate) client_fp_verified: bool,
    pub(crate) meta: OwnedAccessLogMeta,
}

/// Response body wrapper that counts actual `Frame::data` bytes yielded and emits
/// `NodeLogger::record_access_log` exactly once on `Poll::Ready(None)`, `Err`, or `Drop`.
pub(crate) struct LoggedResponseBody {
    inner: ProxyBody,
    bytes_out: u64,
    finalize: Option<DeferredAccessLog>,
}

impl LoggedResponseBody {
    pub(crate) fn wrap(inner: ProxyBody, finalize: DeferredAccessLog) -> ProxyBody {
        Self {
            inner,
            bytes_out: 0,
            finalize: Some(finalize),
        }
        .boxed()
    }

    fn emit_once(&mut self) {
        let Some(ctx) = self.finalize.take() else {
            return;
        };
        let bytes_out = self.bytes_out;
        let bytes_in = ctx.bytes_in.load(Ordering::Relaxed);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ctx.logger
                    .record_access_log(
                        ctx.role,
                        &ctx.service_tag,
                        &ctx.client_ip,
                        ctx.status,
                        ctx.latency_ms,
                        bytes_in,
                        bytes_out,
                        ctx.rate_limited,
                        ctx.challenged,
                        ctx.challenge_passed,
                        ctx.error,
                        ctx.device_type,
                        ctx.browser_family,
                        ctx.os_family,
                        ctx.client_fp_verified,
                        ctx.meta.as_meta(),
                    )
                    .await;
            });
        }
    }
}

impl Body for LoggedResponseBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.bytes_out = self.bytes_out.saturating_add(data.len() as u64);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.emit_once();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                self.emit_once();
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for LoggedResponseBody {
    fn drop(&mut self) {
        self.emit_once();
    }
}

/// Pass-through body wrapper prepending already-buffered bytes ahead of an unconsumed stream.
pub(crate) struct PrefixBody {
    pub(crate) prefix: Option<Bytes>,
    pub(crate) rest: ProxyBody,
}

impl Body for PrefixBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(buf) = self.prefix.take() {
            if !buf.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(buf))));
            }
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }
}

pub(crate) fn status_title_and_detail(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::NOT_IMPLEMENTED => (
            "Not Implemented",
            "The upstream server does not support this request.",
        ),
        StatusCode::BAD_GATEWAY => (
            "Bad Gateway",
            "The upstream server returned an invalid response.",
        ),
        StatusCode::SERVICE_UNAVAILABLE => (
            "Service Unavailable",
            "The upstream server is temporarily unavailable.",
        ),
        StatusCode::GATEWAY_TIMEOUT => (
            "Gateway Timeout",
            "The upstream server did not respond in time.",
        ),
        _ => (
            "Internal Server Error",
            "The upstream server encountered an unexpected error.",
        ),
    }
}

pub(crate) fn sanitize_single_line_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut prev_ws = false;
    let mut count = 0usize;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !out.is_empty() && !prev_ws {
                if count >= max_chars {
                    break;
                }
                out.push(' ');
                count += 1;
                prev_ws = true;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
        prev_ws = false;
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

pub(crate) fn attach_ray_id_header(resp: &mut Response<ProxyBody>, ray_id: &str) {
    if let Ok(hv) = HeaderValue::from_str(ray_id) {
        resp.headers_mut().insert(RAY_ID_HEADER, hv);
    }
}

pub(crate) fn attach_internal_upstream_error(resp: &mut Response<ProxyBody>, msg: &str) {
    let clean = sanitize_single_line_text(msg, ERROR_SUMMARY_MAX_CHARS);
    if !clean.is_empty() {
        if let Ok(hv) = HeaderValue::from_str(&clean) {
            resp.headers_mut().insert(INTERNAL_UPSTREAM_ERR_HEADER, hv);
        }
    }
}

fn extract_json_error_text(v: &serde_json::Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        let t = s.trim();
        return (!t.is_empty()).then(|| t.to_string());
    }
    if let Some(obj) = v.as_object() {
        for key in [
            "error",
            "message",
            "detail",
            "msg",
            "err",
            "title",
            "reason",
            "error_description",
        ] {
            if let Some(val) = obj.get(key) {
                if let Some(s) = extract_json_error_text(val) {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn strip_html_tags(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let mut out = String::with_capacity(raw.len().min(512));
    let mut i = 0usize;
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if lower[i..].starts_with("<script") {
                if let Some(end) = lower[i..].find("</script>") {
                    i += end + 9;
                    continue;
                }
            } else if lower[i..].starts_with("<style") {
                if let Some(end) = lower[i..].find("</style>") {
                    i += end + 8;
                    continue;
                }
            }
            if let Some(rel_end) = raw[i..].find('>') {
                i += rel_end + 1;
                out.push(' ');
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(crate) fn summarize_backend_error_body(
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
) -> String {
    let is_compressed = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|ce| {
            let t = ce.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("identity")
        })
        .unwrap_or(false);
    if body.is_empty() || is_compressed {
        return format!("backend status {status}");
    }
    // Reject binary payloads containing NUL or excessive non-printable bytes.
    let non_text = body
        .iter()
        .take(256)
        .filter(|&&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
        .count();
    if non_text > 4 {
        return format!("backend status {status}");
    }

    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return format!("backend status {status}");
    }

    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let extracted = if ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| extract_json_error_text(&v))
            .unwrap_or_else(|| trimmed.to_string())
    } else if ct.contains("html") || trimmed.starts_with('<') {
        strip_html_tags(trimmed)
    } else {
        trimmed.to_string()
    };

    let prefix = format!("backend {status}: ");
    let avail = ERROR_SUMMARY_MAX_CHARS.saturating_sub(prefix.len());
    let clean = sanitize_single_line_text(&extracted, avail);
    if clean.is_empty() {
        format!("backend status {status}")
    } else {
        format!("{prefix}{clean}")
    }
}

pub(crate) async fn capture_5xx_response_error(
    resp: Response<ProxyBody>,
) -> (Response<ProxyBody>, String) {
    let status = resp.status().as_u16();
    let (parts, mut body) = resp.into_parts();
    let mut collected = Vec::new();
    let mut hit_limit = false;
    let mut io_err: Option<String> = None;

    let read_res = tokio::time::timeout(ERROR_SNIPPET_READ_TIMEOUT, async {
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        collected.extend_from_slice(data);
                        if collected.len() >= ERROR_SNIPPET_MAX_BYTES {
                            hit_limit = true;
                            break;
                        }
                    }
                }
                Err(e) => {
                    io_err = Some(e.to_string());
                    break;
                }
            }
        }
    })
    .await;

    let snippet_slice = &collected[..collected.len().min(ERROR_SNIPPET_MAX_BYTES)];
    let summary = if snippet_slice.is_empty() {
        if let Some(ref e) = io_err {
            let prefix = format!("backend {status} (body error): ");
            let clean =
                sanitize_single_line_text(e, ERROR_SUMMARY_MAX_CHARS.saturating_sub(prefix.len()));
            format!("{prefix}{clean}")
        } else {
            format!("backend status {status}")
        }
    } else {
        summarize_backend_error_body(status, &parts.headers, snippet_slice)
    };

    let rebuilt_body = if hit_limit || read_res.is_err() {
        PrefixBody {
            prefix: Some(Bytes::from(collected)),
            rest: body,
        }
        .boxed()
    } else {
        full_body(collected)
    };
    (Response::from_parts(parts, rebuilt_body), summary)
}

/// Headers the proxy authoritatively sets; these must never be removed via `Connection` tokens,
/// otherwise a client could strip `Host`/`X-Forwarded-*` and bypass origin IP policies or vhost routing.
fn is_protected_proxy_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-forwarded-port"
            | "x-real-ip"
    )
}

/// Strip RFC 9110 static + dynamic `Connection`-listed hop-by-hop headers (and invalid `TE` for H2).
pub fn strip_hop_by_hop_headers(headers: &mut HeaderMap, for_h2: bool, preserve_upgrade: bool) {
    let mut dynamic_names: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if preserve_upgrade && t.eq_ignore_ascii_case("upgrade") {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(t.as_bytes()) {
                    if !is_protected_proxy_header(&name) {
                        dynamic_names.push(name);
                    }
                }
            }
        }
    }
    for name in dynamic_names {
        headers.remove(&name);
    }
    if !preserve_upgrade {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    headers.remove(header::PROXY_AUTHENTICATE);
    headers.remove(header::PROXY_AUTHORIZATION);
    if for_h2 {
        headers.remove(header::TRANSFER_ENCODING);
        let valid_te = headers
            .get(header::TE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().eq_ignore_ascii_case("trailers"))
            .unwrap_or(false);
        if !valid_te {
            headers.remove(header::TE);
        }
    }
}

/// Egress role runtime (DESIGN.md §3.3 & §8):
/// - Resolves `ServiceTag -> backend`
/// - Enforces cryptographically authenticated `allow_from` ACL against `origin_node_tag` (default deny)
/// - Verifies backend TLS certificates by default (with optional custom CA or explicit `insecure_skip_verify`)
/// - Proxies HTTP/1.1, HTTP/2 (`h2c`/`h2`), and WebSocket upgrades
/// - Runs optional active TCP/HTTP health checks strictly for local backends
pub struct EgressHandler {
    node_tag: String,
    cfg: Arc<RwLock<EgressConfig>>,
    trusted_origins: Arc<RwLock<HashMap<String, String>>>,
    logger: Arc<NodeLogger>,
    /// Local backend health status (true = healthy, false = unhealthy).
    local_health: Arc<DashMap<String, bool>>,
    last_hc_run: Arc<DashMap<String, Instant>>,
    /// Cached backend TLS ClientConfigs keyed by `(insecure_skip_verify, ca_cert_path, offer_h2)`.
    tls_client_configs: Arc<DashMap<(bool, Option<String>, bool), Arc<ClientConfig>>>,
    /// Multi-hop origin signature replay guard keyed by `(origin_node_tag, request_id) -> expires_at`.
    origin_replay_cache: Arc<DashMap<(String, String), i64>>,
    /// Keepalive connection pools for upstream backends.
    h1_pool: H1Pool,
    h2_pool: Arc<DashMap<BackendPoolKey, PooledH2Sender>>,
    /// Per-key single-flight lock for explicit H2/H2C cold starts, so a burst of requests creates
    /// one multiplexed connection instead of one connection per in-flight request.
    h2_locks: Arc<DashMap<BackendPoolKey, Arc<AsyncMutex<()>>>>,
    /// In-process DNS cache for backend dials (`backend -> (addrs, resolved_at)`), so a request
    /// that misses the keep-alive pool does not pay a resolver round-trip on the hot path.
    backend_dns: Arc<DashMap<String, (Vec<SocketAddr>, Instant)>>,
}

impl EgressHandler {
    pub fn new(
        node_tag: impl Into<String>,
        cfg: EgressConfig,
        trusted_origins: Vec<TrustedOrigin>,
        logger: Arc<NodeLogger>,
    ) -> Arc<Self> {
        let origin_map = trusted_origins
            .into_iter()
            .map(|o| (o.node_tag, o.public_key))
            .collect();
        // Read the configured single-file error page into memory once, up front.
        let mut cfg = cfg;
        cfg.resolved_pages = cfg.pages.resolve();
        Arc::new(Self {
            node_tag: node_tag.into(),
            cfg: Arc::new(RwLock::new(cfg)),
            trusted_origins: Arc::new(RwLock::new(origin_map)),
            logger,
            local_health: Arc::new(DashMap::new()),
            last_hc_run: Arc::new(DashMap::new()),
            tls_client_configs: Arc::new(DashMap::new()),
            origin_replay_cache: Arc::new(DashMap::new()),
            h1_pool: Arc::new(DashMap::new()),
            h2_pool: Arc::new(DashMap::new()),
            h2_locks: Arc::new(DashMap::new()),
            backend_dns: Arc::new(DashMap::new()),
        })
    }

    /// Dial a backend address, caching DNS results.
    ///
    /// `backend` is normally `host:port`; IP literals (including `[::1]:port`) connect directly
    /// with no resolver involvement. Cached addresses are reused for `BACKEND_DNS_TTL`; if a
    /// cached address fails to connect we fall through to a fresh resolution.
    async fn connect_backend(&self, backend: &str) -> std::io::Result<TcpStream> {
        if let Ok(addr) = backend.parse::<SocketAddr>() {
            return TcpStream::connect(addr).await;
        }
        let cached = self
            .backend_dns
            .get(backend)
            .filter(|e| e.1.elapsed() < BACKEND_DNS_TTL)
            .map(|e| e.0.clone());
        if let Some(addrs) = cached {
            if let Some(stream) = try_connect_addrs(&addrs).await {
                return Ok(stream);
            }
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(backend).await?.collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "backend resolved to no addresses",
            ));
        }
        // Remember the resolution (even if the connect below fails: the addresses are valid).
        self.backend_dns
            .insert(backend.to_string(), (addrs.clone(), Instant::now()));
        if let Some(stream) = try_connect_addrs(&addrs).await {
            return Ok(stream);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "backend unreachable",
        ))
    }

    pub async fn update_config(&self, cfg: EgressConfig, trusted_origins: Vec<TrustedOrigin>) {
        let mut cfg = cfg;
        cfg.resolved_pages = cfg.pages.resolve();
        *self.cfg.write().await = cfg;
        *self.trusted_origins.write().await = trusted_origins
            .into_iter()
            .map(|o| (o.node_tag, o.public_key))
            .collect();
        self.tls_client_configs.clear();
        self.local_health.clear();
        self.last_hc_run.clear();
        self.h1_pool.clear();
        self.h2_pool.clear();
        self.backend_dns.clear();
        self.h2_locks.clear();
    }

    pub(crate) async fn get_tls_client_config(
        &self,
        svc: &EgressServiceConfig,
        offer_h2: bool,
    ) -> std::result::Result<Arc<ClientConfig>, String> {
        let insecure = svc.effective_insecure_skip_verify();
        let ca_path = svc
            .ca_cert_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let key = (insecure, ca_path.clone(), offer_h2);
        if let Some(cached) = self.tls_client_configs.get(&key) {
            return Ok(Arc::clone(&cached));
        }
        let cfg = tokio::task::spawn_blocking(move || {
            build_backend_tls_client_config(insecure, ca_path.as_deref(), offer_h2)
        })
        .await
        .map_err(|e| format!("backend TLS config task failed: {e}"))??;
        let arc_cfg = Arc::new(cfg);
        if self.tls_client_configs.len() >= 1024 {
            self.tls_client_configs.clear();
        }
        self.tls_client_configs.insert(key, Arc::clone(&arc_cfg));
        Ok(arc_cfg)
    }

    pub async fn has_service(&self, service_tag: &str) -> bool {
        self.cfg.read().await.services.contains_key(service_tag)
    }

    pub fn is_local_backend_healthy(&self, service_tag: &str) -> bool {
        self.local_health
            .get(service_tag)
            .map(|v| *v)
            .unwrap_or(true)
    }

    /// Spawn local active health check loop for services configured with `local_health_check`.
    pub fn spawn_local_health_checks(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let services = this.cfg.read().await.services.clone();
                let now = Instant::now();
                for (tag, svc) in services {
                    if let Some(ref hc) = svc.local_health_check {
                        if !hc.enabled {
                            continue;
                        }
                        let interval = Duration::from_secs(hc.interval_secs.max(1));
                        let due = this
                            .last_hc_run
                            .get(&tag)
                            .map(|last| now.duration_since(*last) >= interval)
                            .unwrap_or(true);
                        if !due {
                            continue;
                        }
                        this.last_hc_run.insert(tag.clone(), now);

                        let timeout = Duration::from_millis(hc.timeout_ms.max(200));
                        let healthy = if let Some(ref http_path) = hc.http_path {
                            this.check_http_health(&svc, http_path, timeout).await
                        } else {
                            matches!(
                                tokio::time::timeout(timeout, this.connect_backend(&svc.backend))
                                    .await,
                                Ok(Ok(_))
                            )
                        };
                        let prev = this.local_health.insert(tag.clone(), healthy);
                        if !healthy && prev != Some(false) {
                            let msg = format!(
                                "local egress backend unhealthy: service={} backend={}",
                                tag, svc.backend
                            );
                            warn!("{msg}");
                            this.logger.emit_alert("warn", msg).await;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    async fn check_http_health(
        &self,
        svc: &EgressServiceConfig,
        http_path: &str,
        timeout: Duration,
    ) -> bool {
        let path = if http_path.starts_with('/') {
            http_path
        } else {
            "/"
        };
        let backend_tls = svc.effective_tls();
        let offer_h2 = svc.protocol != BackendProtocol::Http1;
        if svc.protocol == BackendProtocol::RawTcp {
            return tokio::time::timeout(timeout, self.connect_backend(&svc.backend))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
        }
        let fut = async {
            let tcp = self.connect_backend(&svc.backend).await.ok()?;
            if backend_tls {
                let tls_cfg = self.get_tls_client_config(svc, offer_h2).await.ok()?;
                let tls_stream = connect_backend_tls(tcp, svc, &tls_cfg).await.ok()?;
                let negotiated_h2 =
                    tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let use_h2 = if svc.protocol == BackendProtocol::H2 {
                    // Explicit h2 service: an http/1.1-only backend is a misconfiguration, and the
                    // proxy hop would fail too, so report it as unhealthy instead of probing H1.
                    if !negotiated_h2 {
                        return None;
                    }
                    true
                } else {
                    negotiated_h2
                };
                health_probe(tls_stream, use_h2, "https", &svc.backend, path).await
            } else {
                // Plaintext: h2c prior-knowledge only when `protocol: h2` is explicit.
                let use_h2 = svc.protocol == BackendProtocol::H2;
                health_probe(tcp, use_h2, "http", &svc.backend, path).await
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    /// Verify cryptographic origin authenticity for `ServiceStreamHeader`.
    async fn verify_origin_authenticity(
        &self,
        header: &ServiceStreamHeader,
        authenticated_peer_tag: Option<&str>,
    ) -> Result<()> {
        // Co-located local duplex pipe from this same node
        if authenticated_peer_tag == Some(self.node_tag.as_str())
            && header.origin_node_tag == self.node_tag
        {
            return Ok(());
        }
        // Direct 1-hop stream: the authenticated Noise+Ed25519 link peer MUST equal origin_node_tag
        if header.hop_count == 0 {
            match authenticated_peer_tag {
                Some(peer) if peer == header.origin_node_tag => return Ok(()),
                other => {
                    return Err(ExposureError::AccessDenied(format!(
                        "egress {} rejected spoofed direct origin_node_tag={} from authenticated peer {:?}",
                        self.node_tag, header.origin_node_tag, other
                    )));
                }
            }
        }
        // Multi-hop stream via relays: verify origin's Ed25519 signature against trusted_origins
        let origins = self.trusted_origins.read().await;
        let origin_pk = origins.get(&header.origin_node_tag).ok_or_else(|| {
            ExposureError::AccessDenied(format!(
                "egress {} has no trusted public key for multi-hop origin {}",
                self.node_tag, header.origin_node_tag
            ))
        })?;
        let sig = header.origin_signature.as_deref().ok_or_else(|| {
            ExposureError::AccessDenied(format!(
                "egress {} rejected unsigned multi-hop stream from origin {}",
                self.node_tag, header.origin_node_tag
            ))
        })?;
        let now = Utc::now().timestamp();
        if now.abs_diff(header.timestamp) > ORIGIN_SIG_MAX_SKEW_SECS {
            return Err(ExposureError::AccessDenied(format!(
                "egress {} rejected stale origin signature from {}",
                self.node_tag, header.origin_node_tag
            )));
        }
        let signing = ServiceStreamHeader::origin_signing_bytes(
            &header.service_tag,
            &header.origin_node_tag,
            &header.request_id,
            header.timestamp,
            header.client_ip.as_deref(),
            header.is_tls,
            header.sni.as_deref(),
            header.protocol,
        );
        verify_signature_b64(origin_pk, &signing, sig).map_err(|_| {
            ExposureError::AccessDenied(format!(
                "egress {} invalid origin signature for origin {}",
                self.node_tag, header.origin_node_tag
            ))
        })?;

        // Check replay cache ONLY after signature verification so forged traffic cannot poison it
        let replay_key = (header.origin_node_tag.clone(), header.request_id.clone());
        let exp = header
            .timestamp
            .saturating_add(ORIGIN_SIG_MAX_SKEW_SECS as i64);
        if self.origin_replay_cache.len() >= MAX_ORIGIN_REPLAY_ENTRIES {
            self.origin_replay_cache.retain(|_, v| *v > now);
            if self.origin_replay_cache.len() >= MAX_ORIGIN_REPLAY_ENTRIES {
                crate::ban::evict_half(&self.origin_replay_cache);
            }
        }
        if let Some(prev_exp) = self.origin_replay_cache.get(&replay_key) {
            if *prev_exp > now {
                return Err(ExposureError::AccessDenied(format!(
                    "egress {} rejected replayed origin request {} from {}",
                    self.node_tag, header.request_id, header.origin_node_tag
                )));
            }
        }
        self.origin_replay_cache.insert(replay_key, exp);
        Ok(())
    }

    /// Handle an incoming L7 service stream (from remote Yamux OR local duplex pipe).
    async fn proxy_raw_tcp_stream<S>(
        self: &Arc<Self>,
        mut stream: S,
        svc: &EgressServiceConfig,
        header: &ServiceStreamHeader,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use tokio::io::AsyncWriteExt;

        let connect_timeout = Duration::from_millis(svc.timeout_ms.max(1000));
        let mut backend = match tokio::time::timeout(
            connect_timeout,
            self.connect_backend(&svc.backend),
        )
        .await
        {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(e)) => {
                let msg = format!("egress {} raw-tcp connect {} failed: {e}", self.node_tag, svc.backend);
                warn!("{msg}");
                self.record_stream_rejection(header, 502, "upstream_error", msg.clone())
                    .await;
                return Err(ExposureError::Link(msg));
            }
            Err(_) => {
                let msg = format!("egress {} raw-tcp connect {} timed out", self.node_tag, svc.backend);
                warn!("{msg}");
                self.record_stream_rejection(header, 504, "upstream_error", msg.clone())
                    .await;
                return Err(ExposureError::Link(msg));
            }
        };

        if svc.effective_proxy_protocol_v2() {
            let ppv2 = encode_proxy_protocol_v2(
                header.client_ip.as_deref(),
                backend.peer_addr().ok(),
            );
            backend.write_all(&ppv2).await.map_err(|e| {
                ExposureError::Link(format!("write PROXY protocol v2 header: {e}"))
            })?;
        }

        let _ = tokio::io::copy_bidirectional(&mut stream, &mut backend).await;
        Ok(())
    }

    pub async fn handle_stream<S>(
        self: &Arc<Self>,
        header: ServiceStreamHeader,
        authenticated_peer_tag: Option<String>,
        stream: S,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (svc, error_html_tpl) = {
            let cfg = self.cfg.read().await;
            (
                cfg.services.get(&header.service_tag).cloned(),
                cfg.resolved_pages.error.clone(),
            )
        };

        let svc = match svc {
            Some(s) => s,
            None => {
                let msg = format!(
                    "egress {} unknown service_tag {}",
                    self.node_tag, header.service_tag
                );
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(&header, 502, "upstream_error", msg.clone())
                    .await;
                return Err(ExposureError::Routing(msg));
            }
        };

        // Enforce origin Node Tag ACL (default deny unless explicitly allowed or allow_any_origin)
        if !svc.effective_allow_any_origin() {
            if !svc
                .allow_from
                .iter()
                .any(|allowed| allowed == &header.origin_node_tag)
            {
                let msg = format!(
                    "egress {} ACL denied service={} from origin={}",
                    self.node_tag, header.service_tag, header.origin_node_tag
                );
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(&header, 403, "guard_reject", msg.clone())
                    .await;
                return Err(ExposureError::AccessDenied(msg));
            }
            if let Err(e) = self
                .verify_origin_authenticity(&header, authenticated_peer_tag.as_deref())
                .await
            {
                let msg = e.to_string();
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(&header, 403, "guard_reject", msg)
                    .await;
                return Err(e);
            }
        }

        if header.protocol == ServiceStreamProtocol::RawTcp
            || svc.protocol == BackendProtocol::RawTcp
        {
            return self.proxy_raw_tcp_stream(stream, &svc, &header).await;
        }

        let hop_path_arc: Option<Arc<str>> =
            (header.visited.len() >= 2).then(|| Arc::from(header.visited.join(",")));
        let this = Arc::clone(self);
        let svc_arc = Arc::new(svc);
        let hdr_arc = Arc::new(header);
        let tpl_arc = Arc::new(error_html_tpl);

        let service = service_fn(move |req: Request<Incoming>| {
            let this2 = Arc::clone(&this);
            let svc2 = Arc::clone(&svc_arc);
            let hdr2 = Arc::clone(&hdr_arc);
            let tpl2 = Arc::clone(&tpl_arc);
            let hop_path2 = hop_path_arc.clone();
            async move {
                Ok::<_, hyper::Error>(
                    this2
                        .proxy_http_request(req.map(|b| b.boxed()), &svc2, &hdr2, tpl2.as_deref(), hop_path2)
                        .await,
                )
            }
        });

        let io = TokioIo::new(stream);
        let mut builder = AutoServerBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .max_headers(100);
        builder
            .http2()
            .timer(TokioTimer::new())
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .adaptive_window(true)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(15));
        if let Err(e) = builder.serve_connection_with_upgrades(io, service).await {
            debug!(error = %e, "egress stream connection closed");
        }
        Ok(())
    }

    /// Fast in-process path for co-located Ingress -> Egress HTTP requests (bypasses duplex + H2 re-framing).
    pub async fn handle_local_http_request(
        self: &Arc<Self>,
        header: &ServiceStreamHeader,
        req: Request<ProxyBody>,
    ) -> std::result::Result<Response<ProxyBody>, (StatusCode, String)> {
        let (svc, error_html_tpl) = {
            let cfg = self.cfg.read().await;
            (
                cfg.services.get(&header.service_tag).cloned(),
                cfg.resolved_pages.error.clone(),
            )
        };
        let svc = match svc {
            Some(s) => s,
            None => {
                let msg = format!(
                    "egress {} unknown service_tag {}",
                    self.node_tag, header.service_tag
                );
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(header, 502, "upstream_error", msg.clone())
                    .await;
                return Err((StatusCode::BAD_GATEWAY, msg));
            }
        };
        if !svc.effective_allow_any_origin() {
            if !svc
                .allow_from
                .iter()
                .any(|allowed| allowed == &header.origin_node_tag)
            {
                let msg = format!(
                    "egress {} ACL denied service={} from origin={}",
                    self.node_tag, header.service_tag, header.origin_node_tag
                );
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(header, 403, "guard_reject", msg.clone())
                    .await;
                return Err((StatusCode::FORBIDDEN, msg));
            }
            if let Err(e) = self
                .verify_origin_authenticity(header, Some(self.node_tag.as_str()))
                .await
            {
                let msg = e.to_string();
                warn!("{msg}");
                self.logger.emit_alert("warn", msg.clone()).await;
                self.record_stream_rejection(header, 403, "guard_reject", msg.clone())
                    .await;
                return Err((StatusCode::FORBIDDEN, msg));
            }
        }
        Ok(self
            .proxy_http_request(req, &svc, header, error_html_tpl.as_deref(), None)
            .await)
    }

    async fn proxy_http_request(
        &self,
        req: Request<ProxyBody>,
        svc: &EgressServiceConfig,
        hdr: &ServiceStreamHeader,
        error_html_tpl: Option<&str>,
        hop_path: Option<Arc<str>>,
    ) -> Response<ProxyBody> {
        let start = Instant::now();
        let ray_id = req
            .headers()
            .get(RAY_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| hdr.request_id.clone());
        let client_ip_owned = req
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| hdr.client_ip.clone())
            .unwrap_or_else(|| "0.0.0.0".to_string());
        let client_ip = client_ip_owned.as_str();
        let method_str = req.method().as_str().to_string();
        let host_str = req
            .headers()
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                req.headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| req.uri().authority().map(|a| a.to_string()))
            .or_else(|| hdr.sni.clone())
            .unwrap_or_default();
        let path_str = req.uri().path().to_string();
        let query_opt = req.uri().query().map(str::to_string);
        let is_upgrade = req.headers().get(header::UPGRADE).is_some();
        // The upstream HTTP version is a property of the *backend*, never of the client request.
        // Plaintext backends cannot negotiate h2 (there is no ALPN on a bare TCP hop), so `auto`
        // means HTTP/1.1 there and h2c prior-knowledge is used only when `protocol: h2` is set
        // explicitly. TLS backends negotiate through ALPN (`auto`/`h2` both offer h2) and the
        // negotiated protocol is the one actually used.
        let backend_tls = svc.effective_tls();
        let h2c_upstream = !is_upgrade && !backend_tls && svc.protocol == BackendProtocol::H2;
        let offer_h2_alpn = !is_upgrade && svc.protocol != BackendProtocol::Http1;
        let proto_hint: &'static str = if is_upgrade {
            "WS"
        } else if h2c_upstream || (backend_tls && svc.protocol != BackendProtocol::Http1) {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        };
        let scheme_str = if backend_tls { "https" } else { "http" };
        let ua_str = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // Captured before `req` is handed to the forwarder; used to gzip locally rendered pages.
        let accept_enc = req
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let referer_opt = req
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let make_meta = |action: &'static str, protocol: &'static str| AccessLogMeta {
            ray_id: Some(&ray_id),
            method: Some(&method_str),
            host: (!host_str.is_empty()).then_some(host_str.as_str()),
            path: Some(&path_str),
            query: query_opt.as_deref(),
            protocol: Some(protocol),
            scheme: Some(scheme_str),
            user_agent: (!ua_str.is_empty()).then_some(ua_str.as_str()),
            referer: referer_opt.as_deref(),
            action: Some(action),
            cache_status: None,
            tls_ja3: None,
            waf_rule_id: None,
            waf_category: None,
            suspicion_score: None,
            ..Default::default()
        };

        if !self.is_local_backend_healthy(&hdr.service_tag) {
            let msg = "backend unhealthy";
            let mut unhealthy_meta = make_meta("upstream_error", proto_hint);
            unhealthy_meta.hop_path = hop_path.as_deref();
            self.logger
                .record_access_log(
                    "egress",
                    &hdr.service_tag,
                    client_ip,
                    503,
                    start.elapsed().as_secs_f64() * 1000.0,
                    0,
                    0,
                    false,
                    false,
                    false,
                    Some(msg.into()),
                    None,
                    None,
                    None,
                    false,
                    unhealthy_meta,
                )
                .await;
            return self.build_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Service Unavailable",
                "The upstream backend failed local health checks.",
                svc.effective_intercept_errors(),
                error_html_tpl,
                &ray_id,
                &accept_enc,
                Some(msg),
            );
        }

        let upstream_start = Instant::now();
        #[cfg(feature = "bench-timing")]
        let bench_trace = req.headers().contains_key(exposure_core::bench_timing::BENCH_TRACE_HEADER);
        #[cfg(feature = "bench-timing")]
        let bench_prep_us: u32 = if bench_trace {
            start.elapsed().as_micros().min(u32::MAX as u128) as u32
        } else { 0 };
        #[cfg(feature = "bench-timing")]
        let bench_up_start = Instant::now();
        let timeout = Duration::from_millis(svc.timeout_ms.max(1000));
        let mut upstream_proto: &'static str = proto_hint;
        let pool_key = BackendPoolKey::from_svc(svc, backend_tls);

        let (req_parts, req_body) = req.into_parts();
        let (counted_req_body, req_bytes_in) = CountingBody::new(req_body);
        let mut req_opt = Some(Request::from_parts(req_parts, counted_req_body.boxed()));
        let mut pooled_res: Option<std::result::Result<Response<ProxyBody>, (StatusCode, String)>> =
            None;

        if !is_upgrade {
            if backend_tls || h2c_upstream {
                match self
                    .try_send_pooled_h2(
                        &pool_key,
                        req_opt.take().unwrap(),
                        backend_tls,
                        &svc.backend,
                        timeout,
                    )
                    .await
                {
                    Ok(res) => {
                        upstream_proto = "HTTP/2";
                        pooled_res = Some(res);
                    }
                    Err(returned_req) => {
                        req_opt = Some(returned_req);
                    }
                }
            }
            if pooled_res.is_none() && !h2c_upstream && svc.protocol != BackendProtocol::H2 {
                match self
                    .try_send_pooled_h1(
                        &pool_key,
                        req_opt.take().unwrap(),
                        &svc.backend,
                        timeout,
                    )
                    .await
                {
                    Ok(res) => {
                        upstream_proto = "HTTP/1.1";
                        pooled_res = Some(res);
                    }
                    Err(returned_req) => {
                        req_opt = Some(returned_req);
                    }
                }
            }
        }

        // Explicit H2/H2C cold-start single-flight: serialize the first dial and let the burst
        // multiplex onto the inserted sender. TLS `auto` is excluded because it may negotiate
        // HTTP/1.1, where per-request connections are required for concurrency.
        let expect_h2 = (h2c_upstream || svc.protocol == BackendProtocol::H2)
            && (backend_tls || h2c_upstream);
        let mut h2_dial_guard = if !is_upgrade && pooled_res.is_none() && expect_h2 {
            let lock = self
                .h2_locks
                .entry(pool_key.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone();
            let guard = lock.lock_owned().await;
            if let Some(sender) = self.take_live_pooled_h2_sender(&pool_key) {
                // Drop the single-flight dial lock before awaiting ready()/send_request()
                // so concurrent requests can multiplex onto this H2 connection immediately.
                drop(guard);
                match self
                    .send_with_pooled_h2_sender(
                        &pool_key,
                        sender,
                        req_opt.take().unwrap(),
                        backend_tls,
                        &svc.backend,
                        timeout,
                    )
                    .await
                {
                    Ok(res) => {
                        upstream_proto = "HTTP/2";
                        pooled_res = Some(res);
                    }
                    Err(returned_req) => req_opt = Some(returned_req),
                }
                None
            } else {
                Some(guard)
            }
        } else {
            None
        };

        #[cfg(feature = "bench-timing")]
        let bench_pool_hit: u8 = u8::from(pooled_res.is_some());
        let resp_res: std::result::Result<Response<ProxyBody>, (StatusCode, String)> =
            if let Some(res) = pooled_res {
                res
            } else {
                let req = req_opt.take().unwrap();
                let tcp = match tokio::time::timeout(timeout, self.connect_backend(&svc.backend))
                    .await
                {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Ok(Err(e)) => {
                        let msg = format!(
                            "egress backend connect failed service={} backend={}: {}",
                            hdr.service_tag, svc.backend, e
                        );
                        if let Some(suppressed) = self
                            .logger
                            .should_log_warn(&format!("egress:conn_err:{}", hdr.service_tag))
                        {
                            warn!(suppressed, "{msg}");
                        }
                        self.logger.emit_alert("error", msg.clone()).await;
                        self.logger
                            .record_access_log(
                                "egress",
                                &hdr.service_tag,
                                client_ip,
                                502,
                                start.elapsed().as_secs_f64() * 1000.0,
                                req_bytes_in.load(Ordering::Relaxed),
                                0,
                                false,
                                false,
                                false,
                                Some(msg.clone()),
                                None,
                                None,
                                None,
                                false,
                                make_meta("upstream_error", proto_hint),
                            )
                            .await;
                        return self.build_error_response(
                            StatusCode::BAD_GATEWAY,
                            "Bad Gateway",
                            "Could not connect to the upstream server.",
                            svc.effective_intercept_errors(),
                            error_html_tpl,
                            &ray_id,
                            &accept_enc,
                            Some(&msg),
                        );
                    }
                    Err(_) => {
                        let msg = format!(
                            "egress backend connect timeout service={} backend={}",
                            hdr.service_tag, svc.backend
                        );
                        if let Some(suppressed) = self
                            .logger
                            .should_log_warn(&format!("egress:conn_to:{}", hdr.service_tag))
                        {
                            warn!(suppressed, "{msg}");
                        }
                        self.logger.emit_alert("error", msg.clone()).await;
                        self.logger
                            .record_access_log(
                                "egress",
                                &hdr.service_tag,
                                client_ip,
                                504,
                                start.elapsed().as_secs_f64() * 1000.0,
                                req_bytes_in.load(Ordering::Relaxed),
                                0,
                                false,
                                false,
                                false,
                                Some(msg.clone()),
                                None,
                                None,
                                None,
                                false,
                                make_meta("upstream_error", proto_hint),
                            )
                            .await;
                        return self.build_error_response(
                            StatusCode::GATEWAY_TIMEOUT,
                            "Gateway Timeout",
                            "The upstream server did not respond in time.",
                            svc.effective_intercept_errors(),
                            error_html_tpl,
                            &ray_id,
                            &accept_enc,
                            Some(&msg),
                        );
                    }
                };

                if backend_tls {
                    match self.get_tls_client_config(svc, offer_h2_alpn).await {
                        Ok(tls_cfg) => {
                            match tokio::time::timeout(
                                timeout,
                                connect_backend_tls(tcp, svc, &tls_cfg),
                            )
                            .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol()
                                        == Some(b"h2".as_slice());
                                    let actual_use_h2 = negotiated_h2 && !is_upgrade;
                                    upstream_proto = if is_upgrade {
                                        "WS"
                                    } else if actual_use_h2 {
                                        "HTTP/2"
                                    } else {
                                        "HTTP/1.1"
                                    };
                                    if svc.protocol == BackendProtocol::H2
                                        && !is_upgrade
                                        && !negotiated_h2
                                    {
                                        // `protocol: h2` is an explicit requirement; never downgrade it
                                        // silently (the pre-fix code sent h2 frames over an http/1.1
                                        // connection, which surfaced as an opaque upstream error).
                                        Err((
                                            StatusCode::BAD_GATEWAY,
                                            format!(
                                                "backend {} did not negotiate h2 via ALPN although service protocol is h2",
                                                svc.backend
                                            ),
                                        ))
                                    } else {
                                        self.forward_http_stream_pooled(
                                            tls_stream,
                                            req,
                                            &pool_key,
                                            actual_use_h2,
                                            is_upgrade,
                                            true,
                                            &svc.backend,
                                            timeout,
                                            h2_dial_guard.take(),
                                        )
                                        .await
                                    }
                                }
                                Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, e)),
                                Err(_) => Err((
                                    StatusCode::GATEWAY_TIMEOUT,
                                    format!("tls handshake timeout with backend {}", svc.backend),
                                )),
                            }
                        }
                        Err(e) => Err((StatusCode::BAD_GATEWAY, e)),
                    }
                } else {
                    self.forward_http_stream_pooled(
                        tcp,
                        req,
                        &pool_key,
                        h2c_upstream,
                        is_upgrade,
                        false,
                        &svc.backend,
                        timeout,
                        h2_dial_guard.take(),
                    )
                    .await
                }
            };

        drop(h2_dial_guard);

        let upstream_elapsed_us = upstream_start.elapsed().as_micros().min(u32::MAX as u128) as u32;
        let total_elapsed_us = start.elapsed().as_micros().min(u32::MAX as u128) as u32;
        let elapsed_ms = (total_elapsed_us as f64) / 1000.0;
        let egress_proc_ms = Some((total_elapsed_us.saturating_sub(upstream_elapsed_us) as f64) / 1000.0);
        #[cfg(feature = "bench-timing")]
        let bench_up_us: u32 = if bench_trace {
            bench_up_start.elapsed().as_micros().min(u32::MAX as u128) as u32
        } else { 0 };
        match resp_res {
            Ok(mut resp) => {
                #[cfg(feature = "bench-timing")]
                if bench_trace {
                    let hdr_val = format!("prep={bench_prep_us},up={bench_up_us},pool={bench_pool_hit}");
                    if let Ok(hv) = HeaderValue::from_str(&hdr_val) {
                        resp.headers_mut().insert(exposure_core::bench_timing::EGRESS_TIMING_HEADER, hv);
                    }
                }
                // Never allow an origin response to forge the internal mesh upstream-error header.
                resp.headers_mut().remove(INTERNAL_UPSTREAM_ERR_HEADER);
                let status = resp.status().as_u16();
                let (final_resp, logged_err) = if status >= 500 {
                    let (mut rebuilt_resp, err_summary) = capture_5xx_response_error(resp).await;
                    if svc.effective_intercept_errors() {
                        let st = rebuilt_resp.status();
                        let (title, detail) = status_title_and_detail(st);
                        rebuilt_resp = self.build_error_response(
                            st,
                            title,
                            detail,
                            true,
                            error_html_tpl,
                            &ray_id,
                            &accept_enc,
                            Some(&err_summary),
                        );
                    } else {
                        attach_ray_id_header(&mut rebuilt_resp, &ray_id);
                        attach_internal_upstream_error(&mut rebuilt_resp, &err_summary);
                    }
                    (rebuilt_resp, Some(err_summary))
                } else {
                    (resp, None)
                };
                let mut meta = OwnedAccessLogMeta::from_meta(make_meta(
                    if status >= 500 {
                        "upstream_error"
                    } else {
                        "allow"
                    },
                    upstream_proto,
                ));
                meta.proc_ms = egress_proc_ms;
                meta.hop_path = hop_path;
                let (resp_parts, resp_body) = final_resp.into_parts();
                let logged_body = LoggedResponseBody::wrap(
                    resp_body,
                    DeferredAccessLog {
                        logger: Arc::clone(&self.logger),
                        role: "egress",
                        service_tag: hdr.service_tag.clone(),
                        client_ip: client_ip.to_string(),
                        status,
                        latency_ms: elapsed_ms,
                        bytes_in: Arc::clone(&req_bytes_in),
                        rate_limited: false,
                        challenged: false,
                        challenge_passed: false,
                        error: logged_err,
                        device_type: None,
                        browser_family: None,
                        os_family: None,
                        client_fp_verified: false,
                        meta,
                    },
                );
                Response::from_parts(resp_parts, logged_body)
            }
            Err((err_status, err_msg)) => {
                if let Some(suppressed) = self
                    .logger
                    .should_log_warn(&format!("egress:req_err:{}", hdr.service_tag))
                {
                    warn!(service = %hdr.service_tag, backend = %svc.backend, error = %err_msg, suppressed, "egress request failed");
                }
                self.logger.emit_alert("error", err_msg.clone()).await;
                let mut err_meta = make_meta("upstream_error", upstream_proto);
                err_meta.proc_ms = egress_proc_ms;
                err_meta.hop_path = hop_path.as_deref();
                self.logger
                    .record_access_log(
                        "egress",
                        &hdr.service_tag,
                        client_ip,
                        err_status.as_u16(),
                        elapsed_ms,
                        req_bytes_in.load(Ordering::Relaxed),
                        0,
                        false,
                        false,
                        false,
                        Some(err_msg.clone()),
                        None,
                        None,
                        None,
                        false,
                        err_meta,
                    )
                    .await;
                let (title, detail) = status_title_and_detail(err_status);
                self.build_error_response(
                    err_status,
                    title,
                    detail,
                    svc.effective_intercept_errors(),
                    error_html_tpl,
                    &ray_id,
                    &accept_enc,
                    Some(&err_msg),
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_error_response(
        &self,
        status: StatusCode,
        title: &str,
        detail: &str,
        intercept: bool,
        error_html_tpl: Option<&str>,
        ray_id: &str,
        accept_enc: &str,
        internal_error: Option<&str>,
    ) -> Response<ProxyBody> {
        let mut resp = if intercept {
            let html = exposure_core::assets::render_exposure_error_html_with_template(
                error_html_tpl,
                status.as_u16(),
                title,
                detail,
                ray_id,
                None,
            );
            // The built-in page inlines a ~64 KiB SVG; gzip keeps the intercept path cheap in
            // bytes without buffering anything that is not already buffered here.
            let (body, encoding) =
                exposure_core::assets::maybe_gzip_body(html.into_bytes(), accept_enc);
            let mut builder = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-store")
                .header(RAY_ID_HEADER, ray_id)
                .header(header::VARY, "Accept-Encoding");
            if let Some(encoding) = encoding {
                builder = builder.header(header::CONTENT_ENCODING, encoding);
            }
            builder.body(full_body(body)).unwrap()
        } else {
            Response::builder()
                .status(status)
                .header(RAY_ID_HEADER, ray_id)
                .body(full_body(format!("{} {title}", status.as_u16())))
                .unwrap()
        };
        if let Some(err) = internal_error {
            attach_internal_upstream_error(&mut resp, err);
        }
        resp
    }

    async fn record_stream_rejection(
        &self,
        header: &ServiceStreamHeader,
        status: u16,
        action: &'static str,
        msg: String,
    ) {
        let client_ip = header.client_ip.as_deref().unwrap_or("0.0.0.0");
        self.logger
            .record_access_log(
                "egress",
                &header.service_tag,
                client_ip,
                status,
                0.0,
                0,
                0,
                false,
                false,
                false,
                Some(msg),
                None,
                None,
                None,
                false,
                AccessLogMeta {
                    ray_id: Some(&header.request_id),
                    host: header.sni.as_deref(),
                    action: Some(action),
                    ..Default::default()
                },
            )
            .await;
    }
}

/// Normalize an HTTP/2 or absolute-form request for HTTP/1.1 origin servers:
/// - Merge multiple `cookie` header fields into a single `Cookie` header joined by `"; "` (RFC 9113 §8.2.3).
/// - Ensure `Host` header is populated from URI authority if absent, and rewrite URI to origin-form (`/path?query`).
pub(crate) fn normalize_request_for_http1<B>(req: &mut Request<B>) {
    let cookie_vals: Vec<String> = req
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if cookie_vals.len() > 1 {
        let merged = cookie_vals.join("; ");
        if let Ok(hv) = header::HeaderValue::from_str(&merged) {
            req.headers_mut().insert(header::COOKIE, hv);
        }
    }

    if req.uri().scheme().is_some() || req.uri().authority().is_some() {
        if !req.headers().contains_key(header::HOST) {
            if let Some(auth) = req.uri().authority() {
                if let Ok(hv) = header::HeaderValue::from_str(auth.as_str()) {
                    req.headers_mut().insert(header::HOST, hv);
                }
            }
        }
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        if let Ok(origin_uri) = pq.parse() {
            *req.uri_mut() = origin_uri;
        }
    }
}

fn prepare_h2_request<B>(req: &mut Request<B>, use_tls: bool, backend_addr: &str) {
    *req.version_mut() = http::Version::HTTP_2;
    strip_hop_by_hop_headers(req.headers_mut(), true, false);
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| backend_addr.to_string());
    let path_q = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let scheme = if use_tls { "https" } else { "http" };
    if let Ok(new_uri) = format!("{scheme}://{authority}{path_q}").parse() {
        *req.uri_mut() = new_uri;
    }
    req.headers_mut().remove(header::HOST);
}

fn prepare_h1_request<B>(req: &mut Request<B>, backend_addr: &str, is_upgrade: bool) {
    *req.version_mut() = http::Version::HTTP_11;
    normalize_request_for_http1(req);
    if !req.headers().contains_key(header::HOST) {
        if let Ok(hv) = backend_addr.parse() {
            req.headers_mut().insert(header::HOST, hv);
        }
    }
    strip_hop_by_hop_headers(req.headers_mut(), false, is_upgrade);
}

fn response_requests_close(resp: &Response<Incoming>) -> bool {
    if resp.version() == http::Version::HTTP_10 {
        return true;
    }
    resp.headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
}

impl EgressHandler {
    fn take_live_pooled_h2_sender(
        &self,
        key: &BackendPoolKey,
    ) -> Option<hyper::client::conn::http2::SendRequest<ProxyBody>> {
        // Drop the DashMap shard read guard (`Ref`) before calling `remove` on the same key
        // to avoid a guaranteed same-thread read->write shard self-deadlock.
        let (sender_opt, evict_stale) = match self.h2_pool.get(key) {
            Some(entry)
                if !entry.sender.is_closed()
                    && entry.last_used.elapsed() < BACKEND_POOL_IDLE_TTL =>
            {
                (Some(entry.sender.clone()), false)
            }
            Some(_) => (None, true),
            None => (None, false),
        };
        if evict_stale {
            self.h2_pool.remove(key);
        }
        sender_opt
    }

    async fn send_with_pooled_h2_sender(
        &self,
        key: &BackendPoolKey,
        mut sender: hyper::client::conn::http2::SendRequest<ProxyBody>,
        mut req: Request<ProxyBody>,
        use_tls: bool,
        backend_addr: &str,
        timeout: Duration,
    ) -> std::result::Result<
        std::result::Result<Response<ProxyBody>, (StatusCode, String)>,
        Request<ProxyBody>,
    > {
        match tokio::time::timeout(timeout, sender.ready()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                // Connection actually closed/broken: drop it from the pool.
                self.h2_pool.remove(key);
                return Err(req);
            }
            Err(_) => {
                // Temporarily saturated (stream concurrency), not broken. Keep it for later reuse;
                // the caller may open another connection for this request.
                return Err(req);
            }
        }

        prepare_h2_request(&mut req, use_tls, backend_addr);
        match tokio::time::timeout(timeout, sender.send_request(req)).await {
            Ok(Ok(mut resp)) => {
                strip_hop_by_hop_headers(resp.headers_mut(), true, false);
                if let Some(mut entry) = self.h2_pool.get_mut(key) {
                    entry.last_used = Instant::now();
                }
                Ok(Ok(resp.map(|b| b.boxed())))
            }
            Ok(Err(e)) => {
                self.h2_pool.remove(key);
                Ok(Err((StatusCode::BAD_GATEWAY, format!("h2 upstream error: {e}"))))
            }
            Err(_) => Ok(Err((
                StatusCode::GATEWAY_TIMEOUT,
                "h2 upstream timeout".into(),
            ))),
        }
    }

    async fn try_send_pooled_h2(
        &self,
        key: &BackendPoolKey,
        req: Request<ProxyBody>,
        use_tls: bool,
        backend_addr: &str,
        timeout: Duration,
    ) -> std::result::Result<
        std::result::Result<Response<ProxyBody>, (StatusCode, String)>,
        Request<ProxyBody>,
    > {
        let Some(sender) = self.take_live_pooled_h2_sender(key) else {
            return Err(req);
        };
        self.send_with_pooled_h2_sender(key, sender, req, use_tls, backend_addr, timeout)
            .await
    }

    async fn try_send_pooled_h1(
        &self,
        key: &BackendPoolKey,
        mut req: Request<ProxyBody>,
        backend_addr: &str,
        timeout: Duration,
    ) -> std::result::Result<
        std::result::Result<Response<ProxyBody>, (StatusCode, String)>,
        Request<ProxyBody>,
    > {
        // Only take a connection that is immediately ready. A connection whose previous response
        // body is still being streamed is NOT idle: waiting on it (the old `ready().await` loop)
        // caused cross-request head-of-line blocking behind large/slow downloads. Busy senders are
        // returned to the pool and will be picked up once hyper marks them ready again.
        let sender = {
            let Some(bucket) = self.h1_pool.get(key) else {
                return Err(req);
            };
            let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
            let mut ready = None;
            let mut busy = Vec::new();
            while let Some(item) = guard.pop_back() {
                if item.sender.is_closed() || item.last_used.elapsed() >= BACKEND_POOL_IDLE_TTL {
                    continue;
                }
                if item.sender.is_ready() {
                    ready = Some(item.sender);
                    break;
                }
                busy.push(item);
            }
            for item in busy {
                if guard.len() < BACKEND_H1_POOL_MAX_IDLE {
                    guard.push_back(item);
                }
            }
            ready
        };

        let Some(mut sender) = sender else {
            // No idle connection: let the caller dial a fresh one. This preserves HTTP/1.1
            // concurrency instead of serializing requests through a busy keep-alive connection.
            return Err(req);
        };

        prepare_h1_request(&mut req, backend_addr, false);
        match tokio::time::timeout(timeout, sender.send_request(req)).await {
            Ok(Ok(mut resp)) => {
                let close = response_requests_close(&resp);
                strip_hop_by_hop_headers(resp.headers_mut(), false, false);
                if close || sender.is_closed() {
                    return Ok(Ok(resp.map(|b| b.boxed())));
                }
                // Return the connection to the pool only after the body reaches EOF.
                let (parts, body) = resp.into_parts();
                let pooled = PooledH1Body {
                    inner: body.boxed(),
                    ret: Some((Arc::clone(&self.h1_pool), key.clone(), sender)),
                };
                Ok(Ok(Response::from_parts(parts, pooled.boxed())))
            }
            Ok(Err(e)) => Ok(Err((
                StatusCode::BAD_GATEWAY,
                format!("http1 upstream error: {e}"),
            ))),
            Err(_) => Ok(Err((
                StatusCode::GATEWAY_TIMEOUT,
                "http1 upstream timeout".into(),
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_http_stream_pooled<S>(
        &self,
        stream: S,
        mut req: Request<ProxyBody>,
        pool_key: &BackendPoolKey,
        use_h2: bool,
        is_upgrade: bool,
        use_tls: bool,
        backend_addr: &str,
        timeout: Duration,
        h2_dial_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> std::result::Result<Response<ProxyBody>, (StatusCode, String)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if use_h2 {
            prepare_h2_request(&mut req, use_tls, backend_addr);
            let hs = tokio::time::timeout(
                timeout,
                hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
                    .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                    .adaptive_window(true)
                    .keep_alive_interval(Duration::from_secs(30))
                    .keep_alive_timeout(Duration::from_secs(15))
                    .handshake(TokioIo::new(stream)),
            )
            .await;
            match hs {
                Ok(Ok((mut sender, conn))) => {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    self.h2_pool.insert(
                        pool_key.clone(),
                        PooledH2Sender {
                            sender: sender.clone(),
                            last_used: Instant::now(),
                        },
                    );
                    // Release the cold-start single-flight lock before awaiting upstream response
                    // headers so concurrent requests can multiplex onto this H2 connection.
                    drop(h2_dial_guard);
                    match tokio::time::timeout(timeout, sender.send_request(req)).await {
                        Ok(Ok(mut resp)) => {
                            strip_hop_by_hop_headers(resp.headers_mut(), true, false);
                            Ok(resp.map(|b| b.boxed()))
                        }
                        Ok(Err(e)) => {
                            self.h2_pool.remove(pool_key);
                            Err((StatusCode::BAD_GATEWAY, format!("h2 upstream error: {e}")))
                        }
                        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "h2 upstream timeout".into())),
                    }
                }
                Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, format!("h2 handshake failed: {e}"))),
                Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "h2 handshake timeout".into())),
            }
        } else {
            prepare_h1_request(&mut req, backend_addr, is_upgrade);
            let client_upgrade = if is_upgrade {
                Some(hyper::upgrade::on(&mut req))
            } else {
                None
            };
            let hs = tokio::time::timeout(
                timeout,
                hyper::client::conn::http1::Builder::new()
                    .preserve_header_case(true)
                    .handshake(TokioIo::new(stream)),
            )
            .await;
            match hs {
                Ok(Ok((mut sender, conn))) => {
                    tokio::spawn(async move {
                        let _ = conn.with_upgrades().await;
                    });
                    match tokio::time::timeout(timeout, sender.send_request(req)).await {
                        Ok(Ok(mut resp)) => {
                            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                                if let Some(in_upg) = client_upgrade {
                                    let out_upg = hyper::upgrade::on(&mut resp);
                                    tokio::spawn(async move {
                                        if let Ok((u_in, u_out)) =
                                            tokio::try_join!(in_upg, out_upg)
                                        {
                                            let mut io_in = TokioIo::new(u_in);
                                            let mut io_out = TokioIo::new(u_out);
                                            let _ = tokio::time::timeout(
                                                WS_IDLE_TIMEOUT,
                                                tokio::io::copy_bidirectional(
                                                    &mut io_in,
                                                    &mut io_out,
                                                ),
                                            )
                                            .await;
                                        }
                                    });
                                }
                                Ok(resp.map(|b| b.boxed()))
                            } else {
                                let close = response_requests_close(&resp);
                                strip_hop_by_hop_headers(resp.headers_mut(), false, false);
                                if !is_upgrade && !close && !sender.is_closed() {
                                    let (parts, body) = resp.into_parts();
                                    let pooled = PooledH1Body {
                                        inner: body.boxed(),
                                        ret: Some((
                                            Arc::clone(&self.h1_pool),
                                            pool_key.clone(),
                                            sender,
                                        )),
                                    };
                                    Ok(Response::from_parts(parts, pooled.boxed()))
                                } else {
                                    Ok(resp.map(|b| b.boxed()))
                                }
                            }
                        }
                        Ok(Err(e)) => Err((
                            StatusCode::BAD_GATEWAY,
                            format!("http1 upstream error: {e}"),
                        )),
                        Err(_) => Err((
                            StatusCode::GATEWAY_TIMEOUT,
                            "http1 upstream timeout".into(),
                        )),
                    }
                }
                Ok(Err(e)) => Err((
                    StatusCode::BAD_GATEWAY,
                    format!("http1 handshake failed: {e}"),
                )),
                Err(_) => Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    "http1 handshake timeout".into(),
                )),
            }
        }
    }
}

/// Encodes a HAProxy PROXY Protocol v2 binary header carrying the client IP address.
/// Falls back to a `LOCAL` command header (16 bytes) when no valid client IP is present.
pub fn encode_proxy_protocol_v2(
    client_ip: Option<&str>,
    backend_addr: Option<SocketAddr>,
) -> Vec<u8> {
    const SIG: [u8; 12] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    let parsed_client = client_ip.and_then(|s| s.parse::<std::net::IpAddr>().ok());
    let mut out = Vec::with_capacity(52);
    out.extend_from_slice(&SIG);

    match parsed_client {
        Some(std::net::IpAddr::V4(src)) => {
            let (dst, dst_port) = match backend_addr {
                Some(SocketAddr::V4(d)) => (*d.ip(), d.port()),
                _ => (std::net::Ipv4Addr::LOCALHOST, 0),
            };
            out.push(0x21); // v2 + PROXY
            out.push(0x11); // AF_INET + STREAM (TCP)
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&dst_port.to_be_bytes());
        }
        Some(std::net::IpAddr::V6(src)) => {
            let (dst, dst_port) = match backend_addr {
                Some(SocketAddr::V6(d)) => (*d.ip(), d.port()),
                _ => (std::net::Ipv6Addr::LOCALHOST, 0),
            };
            out.push(0x21); // v2 + PROXY
            out.push(0x21); // AF_INET6 + STREAM (TCP)
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&src.octets());
            out.extend_from_slice(&dst.octets());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&dst_port.to_be_bytes());
        }
        None => {
            out.push(0x20); // v2 + LOCAL
            out.push(0x00); // UNSPEC
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
async fn forward_http_stream<S, B>(
    stream: S,
    mut req: Request<B>,
    use_h2: bool,
    is_upgrade: bool,
    use_tls: bool,
    backend_addr: &str,
    timeout: Duration,
) -> std::result::Result<Response<ProxyBody>, (StatusCode, String)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if use_h2 {
        *req.version_mut() = http::Version::HTTP_2;
        strip_hop_by_hop_headers(req.headers_mut(), true, false);
        // Build absolute-form with the scheme/authority actually used for this hop (hyper's H2
        // client derives `:scheme`/`:authority` from the URI), then drop `Host` so the pseudo-header
        // is authoritative. The client-facing authority (vhost) is preserved for the backend.
        let authority = req
            .uri()
            .authority()
            .map(|a| a.to_string())
            .or_else(|| {
                req.headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| backend_addr.to_string());
        let path_q = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let scheme = if use_tls { "https" } else { "http" };
        if let Ok(new_uri) = format!("{scheme}://{authority}{path_q}").parse() {
            *req.uri_mut() = new_uri;
        }
        req.headers_mut().remove(header::HOST);

        let hs = tokio::time::timeout(
            timeout,
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                .adaptive_window(true)
                .handshake(TokioIo::new(stream)),
        )
        .await;
        match hs {
            Ok(Ok((mut sender, conn))) => {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                match tokio::time::timeout(timeout, sender.send_request(req)).await {
                    Ok(Ok(mut resp)) => {
                        strip_hop_by_hop_headers(resp.headers_mut(), true, false);
                        Ok(resp.map(|b| b.boxed()))
                    }
                    Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, format!("h2 upstream error: {e}"))),
                    Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "h2 upstream timeout".into())),
                }
            }
            Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, format!("h2 handshake failed: {e}"))),
            Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "h2 handshake timeout".into())),
        }
    } else {
        *req.version_mut() = http::Version::HTTP_11;
        normalize_request_for_http1(&mut req);
        // `normalize_request_for_http1` derives Host from the URI authority (HTTP/2 :authority);
        // only a request with no authority at all falls back to the backend address.
        if !req.headers().contains_key(header::HOST) {
            if let Ok(hv) = backend_addr.parse() {
                req.headers_mut().insert(header::HOST, hv);
            }
        }
        strip_hop_by_hop_headers(req.headers_mut(), false, is_upgrade);
        let client_upgrade = if is_upgrade {
            Some(hyper::upgrade::on(&mut req))
        } else {
            None
        };

        let hs = tokio::time::timeout(
            timeout,
            hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(stream)),
        )
        .await;
        match hs {
            Ok(Ok((mut sender, conn))) => {
                tokio::spawn(async move {
                    let _ = conn.with_upgrades().await;
                });
                match tokio::time::timeout(timeout, sender.send_request(req)).await {
                    Ok(Ok(mut resp)) => {
                        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                            if let Some(in_upg) = client_upgrade {
                                let out_upg = hyper::upgrade::on(&mut resp);
                                tokio::spawn(async move {
                                    if let Ok((u_in, u_out)) = tokio::try_join!(in_upg, out_upg) {
                                        let mut io_in = TokioIo::new(u_in);
                                        let mut io_out = TokioIo::new(u_out);
                                        let _ = tokio::time::timeout(
                                            WS_IDLE_TIMEOUT,
                                            tokio::io::copy_bidirectional(&mut io_in, &mut io_out),
                                        )
                                        .await;
                                    }
                                });
                            }
                        } else {
                            strip_hop_by_hop_headers(resp.headers_mut(), false, false);
                        }
                        Ok(resp.map(|b| b.boxed()))
                    }
                    Ok(Err(e)) => Err((
                        StatusCode::BAD_GATEWAY,
                        format!("http1 upstream error: {e}"),
                    )),
                    Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "http1 upstream timeout".into())),
                }
            }
            Ok(Err(e)) => Err((
                StatusCode::BAD_GATEWAY,
                format!("http1 handshake failed: {e}"),
            )),
            Err(_) => Err((
                StatusCode::GATEWAY_TIMEOUT,
                "http1 handshake timeout".into(),
            )),
        }
    }
}

/// One-shot backend health probe that honours the configured upstream protocol (`h2c`/`h2`/HTTP1).
async fn health_probe<S>(
    stream: S,
    use_h2: bool,
    scheme: &str,
    authority: &str,
    path: &str,
) -> Option<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let uri = if use_h2 {
        format!("{scheme}://{authority}{path}")
    } else {
        path.to_string()
    };
    let mut builder = Request::builder()
        .method(http::Method::GET)
        .uri(uri)
        .header(header::USER_AGENT, "Exposure-HealthCheck/1.0");
    if !use_h2 {
        builder = builder
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close");
    }
    let req = builder.body(Empty::<Bytes>::new()).ok()?;
    if use_h2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                .adaptive_window(true)
                .handshake(TokioIo::new(stream))
                .await
                .ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.ok()?;
        Some(resp.status().as_u16() < 500)
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.ok()?;
        Some(resp.status().as_u16() < 500)
    }
}

fn build_backend_tls_client_config(
    insecure_skip_verify: bool,
    ca_cert_path: Option<&str>,
    offer_h2: bool,
) -> std::result::Result<ClientConfig, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut cfg = if insecure_skip_verify {
        let algos = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureBackendCertVerifier { algos }))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(ca_path) = ca_cert_path {
            if !ca_path.trim().is_empty() {
                let ca_bytes = std::fs::read(ca_path)
                    .map_err(|e| format!("read backend ca_cert_path '{ca_path}': {e}"))?;
                let mut reader = BufReader::new(&ca_bytes[..]);
                let mut added = 0usize;
                for cert in rustls_pemfile::certs(&mut reader) {
                    let cert =
                        cert.map_err(|e| format!("parse backend CA cert '{ca_path}': {e}"))?;
                    root_store
                        .add(cert)
                        .map_err(|e| format!("add backend CA cert '{ca_path}': {e}"))?;
                    added += 1;
                }
                if added == 0 {
                    return Err(format!("no valid CA certificates found in '{ca_path}'"));
                }
            }
        }
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    cfg.alpn_protocols = if offer_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(cfg)
}

pub(crate) async fn connect_backend_tls(
    tcp: TcpStream,
    svc: &EgressServiceConfig,
    cfg: &Arc<ClientConfig>,
) -> std::result::Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let host = svc
        .backend
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(&svc.backend)
        .trim_matches(|c| c == '[' || c == ']');
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid backend TLS server name '{host}': {e}"))?;

    TlsConnector::from(Arc::clone(cfg))
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("tls handshake with backend {} failed: {e}", svc.backend))
}

/// Explicit opt-in verifier for `insecure_skip_verify: true`:
/// Skips server certificate chain/hostname validation ONLY, while STILL cryptographically verifying
/// TLS 1.2 & TLS 1.3 handshake signatures against the presented certificate's public key!
#[derive(Debug)]
struct InsecureBackendCertVerifier {
    algos: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureBackendCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algos)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algos.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_backend_error_body_extracts_json_html_and_skips_binary() {
        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert_eq!(
            summarize_backend_error_body(
                500,
                &json_hdrs,
                br#"{"code":500,"error":"database deadlock on orders"}"#,
            ),
            "backend 500: database deadlock on orders"
        );

        let mut html_hdrs = HeaderMap::new();
        html_hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(
            summarize_backend_error_body(
                502,
                &html_hdrs,
                b"<html><head><style>body{}</style></head><body><h1>Bad Gateway</h1><p>worker exited</p></body></html>",
            ),
            "backend 502: Bad Gateway worker exited"
        );

        let mut gzip_hdrs = HeaderMap::new();
        gzip_hdrs.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            summarize_backend_error_body(500, &gzip_hdrs, b"\x1f\x8b\x08\x00"),
            "backend status 500"
        );
    }

    #[tokio::test]
    async fn capture_5xx_response_error_preserves_streaming_body_beyond_prefix() {
        let payload = "A".repeat(6000);
        let resp = Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(full_body(payload.clone()))
            .unwrap();
        let (rebuilt, summary) = capture_5xx_response_error(resp).await;
        assert!(summary.starts_with("backend 500: AAAA"), "{summary}");
        let body = rebuilt.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), 6000);
        assert_eq!(body, payload.as_bytes());
    }

    /// Spawn a local echo backend. `h2` selects an h2c-capable (auto) server, otherwise an
    /// HTTP/1.1-only server that fails every h2c prior-knowledge connection.
    async fn spawn_echo_backend(h2: bool) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let host = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Ok::<_, std::convert::Infallible>(Response::new(full_body(format!(
                        "{:?} {} host={host}",
                        req.version(),
                        req.uri()
                    ))))
                });
                tokio::spawn(async move {
                    if h2 {
                        use hyper_util::server::conn::auto::Builder as Auto;
                        let _ = Auto::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tcp), svc)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tcp), svc)
                            .await;
                    }
                });
            }
        });
        addr
    }

    /// Regression: an HTTP/2 client request must NOT force h2c to a plaintext `auto` backend —
    /// the upstream hop has to be downgraded to HTTP/1.1 while preserving the client's
    /// `:authority` as `Host` (previously this produced an `upstream error` for every request).
    #[tokio::test]
    async fn http2_client_request_is_forwarded_to_http1_only_backend() {
        let addr = spawn_echo_backend(false).await;
        let req = Request::builder()
            .uri("http://vhost.test/from-h2-client")
            .header(header::HOST, "vhost.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let resp = forward_http_stream(
            tcp,
            req,
            false,
            false,
            false,
            &addr.to_string(),
            Duration::from_secs(5),
        )
        .await
        .expect("HTTP/1.1 upstream hop must succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("HTTP/1.1"), "expected HTTP/1.1 upstream: {body}");
        // Origin-form request-target for an HTTP/1.1 origin server.
        assert!(
            body.contains(" /from-h2-client host=vhost.test"),
            "expected origin-form path and vhost Host: {body}"
        );
        // The backend address must not leak into Host.
        assert!(!body.contains(&addr.to_string()), "backend addr leaked: {body}");
    }

    /// Explicit `protocol: h2` uses h2c prior-knowledge and advertises the client authority.
    #[tokio::test]
    async fn http1_client_request_is_forwarded_to_h2c_backend() {
        let addr = spawn_echo_backend(true).await;
        let req = Request::builder()
            .uri("/to-h2c-backend")
            .header(header::HOST, "vhost.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let resp = forward_http_stream(
            tcp,
            req,
            true,
            false,
            false,
            &addr.to_string(),
            Duration::from_secs(5),
        )
        .await
        .expect("h2c upstream hop must succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("HTTP/2.0"), "expected HTTP/2 upstream: {body}");
        assert!(body.contains("/to-h2c-backend"), "{body}");
        assert!(body.contains("vhost.test"), "expected :authority vhost: {body}");
    }

    async fn spawn_counting_echo_backend(
        h2: bool,
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                accepts_bg.fetch_add(1, Ordering::Relaxed);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(Response::new(full_body(format!(
                        "{:?} {}",
                        req.version(),
                        req.uri()
                    ))))
                });
                tokio::spawn(async move {
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tcp), svc)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tcp), svc)
                            .await;
                    }
                });
            }
        });
        (addr, accepts)
    }

    fn test_egress_handler(addr: std::net::SocketAddr, protocol: BackendProtocol) -> Arc<EgressHandler> {
        let mut services = std::collections::BTreeMap::new();
        services.insert(
            "svc".to_string(),
            EgressServiceConfig {
                backend: addr.to_string(),
                protocol,
                tls: Some(false),
                ca_cert_path: None,
                insecure_skip_verify: None,
                allow_from: vec!["ing".into()],
                allow_any_origin: Some(true),
                timeout_ms: 5000,
                local_health_check: None,
                intercept_errors: Some(false),
                proxy_protocol_v2: None,
},
        );
        let dir = std::env::temp_dir().join(format!("exp-eg-pool-{}", uuid::Uuid::new_v4()));
        let logger = NodeLogger::new(
            "eg",
            exposure_core::config::LoggerConfig {
                hmac_key: exposure_core::crypto::generate_random_secret_hex(32),
                sample_rate: 1.0,
                segment: exposure_core::config::SegmentConfig {
                    dir: dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        EgressHandler::new(
            "eg",
            EgressConfig {
                services,
                ..Default::default()
            },
            vec![],
            logger,
        )
    }

    #[tokio::test]
    async fn backend_h1_pool_reuses_tcp_connection() {
        use std::sync::atomic::Ordering;
        let (addr, accepts) = spawn_counting_echo_backend(false).await;
        let handler = test_egress_handler(addr, BackendProtocol::Http1);
        let svc = handler.cfg.read().await.services.get("svc").unwrap().clone();
        let key = BackendPoolKey::from_svc(&svc, false);
        let timeout = Duration::from_secs(5);

        // First request dials TCP and populates h1_pool.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let req1 = Request::builder()
            .uri("/one")
            .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
            .unwrap();
        let resp1 = handler
            .forward_http_stream_pooled(
                tcp,
                req1,
                &key,
                false,
                false,
                false,
                &svc.backend,
                timeout,
                None,
            )
            .await
            .expect("first pooled h1 request");
        assert_eq!(resp1.status(), StatusCode::OK);
        let _ = resp1.into_body().collect().await.unwrap();

        // Subsequent requests hit h1_pool without dialing a new TCP connection.
        for path in ["/two", "/three"] {
            let req = Request::builder()
                .uri(path)
                .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
                .unwrap();
            let res = handler
                .try_send_pooled_h1(&key, req, &svc.backend, timeout)
                .await
                .expect("expected h1_pool hit");
            let resp = res.expect("pooled h1 response");
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected exactly 1 backend TCP accept");
    }

    #[tokio::test]
    async fn backend_h2_pool_reuses_tcp_connection() {
        use std::sync::atomic::Ordering;
        let (addr, accepts) = spawn_counting_echo_backend(true).await;
        let handler = test_egress_handler(addr, BackendProtocol::H2);
        let svc = handler.cfg.read().await.services.get("svc").unwrap().clone();
        let key = BackendPoolKey::from_svc(&svc, false);
        let timeout = Duration::from_secs(5);

        let tcp = TcpStream::connect(addr).await.unwrap();
        let req1 = Request::builder()
            .uri("/one")
            .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
            .unwrap();
        let resp1 = handler
            .forward_http_stream_pooled(
                tcp,
                req1,
                &key,
                true,
                false,
                false,
                &svc.backend,
                timeout,
                None,
            )
            .await
            .expect("first pooled h2 request");
        assert_eq!(resp1.status(), StatusCode::OK);
        let _ = resp1.into_body().collect().await.unwrap();

        for path in ["/two", "/three"] {
            let req = Request::builder()
                .uri(path)
                .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
                .unwrap();
            let res = handler
                .try_send_pooled_h2(&key, req, false, &svc.backend, timeout)
                .await
                .expect("expected h2_pool hit");
            let resp = res.expect("pooled h2 response");
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected exactly 1 backend TCP accept");

        // Bug #1 regression test: evicting an expired pooled H2 sender must not DashMap self-deadlock.
        if let Some(mut entry) = handler.h2_pool.get_mut(&key) {
            entry.last_used = Instant::now() - BACKEND_POOL_IDLE_TTL - Duration::from_secs(1);
        }
        let stale_req = Request::builder()
            .uri("/after-ttl")
            .body(Empty::<Bytes>::new().map_err(|never| match never {}).boxed())
            .unwrap();
        let evicted = tokio::time::timeout(
            Duration::from_secs(2),
            handler.try_send_pooled_h2(&key, stale_req, false, &svc.backend, timeout),
        )
        .await
        .expect("try_send_pooled_h2 must not deadlock on stale entry eviction");
        assert!(evicted.is_err(), "stale entry should be evicted and return Err(req)");
        assert!(handler.h2_pool.get(&key).is_none(), "stale entry must be removed from h2_pool");
    }

    struct ChunkVecBody {
        chunks: std::collections::VecDeque<Bytes>,
    }

    impl Body for ChunkVecBody {
        type Data = Bytes;
        type Error = hyper::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
            match self.chunks.pop_front() {
                Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                None => Poll::Ready(None),
            }
        }
    }

    #[tokio::test]
    async fn logged_response_body_counts_actual_bytes_on_early_drop_and_full_stream() {
        let dir = std::env::temp_dir().join(format!("exp-log-body-{}", uuid::Uuid::new_v4()));
        let logger = NodeLogger::new(
            "eg",
            exposure_core::config::LoggerConfig {
                hmac_key: exposure_core::crypto::generate_random_secret_hex(32),
                sample_rate: 1.0,
                segment: exposure_core::config::SegmentConfig {
                    dir: dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        // Simulate a request body of 123 bytes counted via CountingBody.
        let (mut counted_req, req_bytes_in) = CountingBody::new(full_body(vec![b'a'; 123]));
        while counted_req.frame().await.is_some() {}
        assert_eq!(req_bytes_in.load(Ordering::Relaxed), 123);

        // 1. Early drop (aborted 206 Partial Content stream): 5 chunks of 1024B total, client reads 2 then aborts.
        let early_inner = ChunkVecBody {
            chunks: std::collections::VecDeque::from(vec![
                Bytes::from(vec![0u8; 1024]),
                Bytes::from(vec![0u8; 1024]),
                Bytes::from(vec![0u8; 1024]),
                Bytes::from(vec![0u8; 1024]),
                Bytes::from(vec![0u8; 1024]),
            ]),
        }
        .boxed();
        let mut early_body = LoggedResponseBody::wrap(
            early_inner,
            DeferredAccessLog {
                logger: Arc::clone(&logger),
                role: "ingress",
                service_tag: "video".into(),
                client_ip: "1.2.3.4".into(),
                status: 206,
                latency_ms: 12.5,
                bytes_in: Arc::clone(&req_bytes_in),
                rate_limited: false,
                challenged: false,
                challenge_passed: false,
                error: None,
                device_type: None,
                browser_family: None,
                os_family: None,
                client_fp_verified: false,
                meta: OwnedAccessLogMeta::from_meta(AccessLogMeta {
                    action: Some("allow"),
                    ..Default::default()
                }),
            },
        );
        assert!(early_body.frame().await.is_some());
        assert!(early_body.frame().await.is_some());
        drop(early_body);

        // Give the spawned finalization task a moment to run.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let batch1 = logger.drain_batch_for_maintainer().await;
        assert_eq!(
            batch1.records.len(),
            1,
            "early drop must emit exactly one access log"
        );
        assert_eq!(batch1.records[0].bytes_in, 123);
        assert_eq!(batch1.records[0].bytes_out, 2048);
        assert_eq!(batch1.summaries.len(), 1);
        assert_eq!(batch1.summaries[0].bytes_in, 123);
        assert_eq!(batch1.summaries[0].bytes_out, 2048);

        // 2. Full stream completion + subsequent drop: must emit exactly once with full 3072B.
        let full_inner = ChunkVecBody {
            chunks: std::collections::VecDeque::from(vec![
                Bytes::from(vec![1u8; 1024]),
                Bytes::from(vec![1u8; 1024]),
                Bytes::from(vec![1u8; 1024]),
            ]),
        }
        .boxed();
        let full_body_logged = LoggedResponseBody::wrap(
            full_inner,
            DeferredAccessLog {
                logger: Arc::clone(&logger),
                role: "ingress",
                service_tag: "video".into(),
                client_ip: "1.2.3.4".into(),
                status: 200,
                latency_ms: 8.0,
                bytes_in: Arc::new(AtomicU64::new(0)),
                rate_limited: false,
                challenged: false,
                challenge_passed: false,
                error: None,
                device_type: None,
                browser_family: None,
                os_family: None,
                client_fp_verified: false,
                meta: OwnedAccessLogMeta::from_meta(AccessLogMeta {
                    action: Some("allow"),
                    ..Default::default()
                }),
            },
        );
        let collected = full_body_logged.collect().await.unwrap().to_bytes();
        assert_eq!(collected.len(), 3072);

        tokio::time::sleep(Duration::from_millis(50)).await;
        let batch2 = logger.drain_batch_for_maintainer().await;
        assert_eq!(
            batch2.records.len(),
            1,
            "full stream + drop must emit exactly one access log"
        );
        assert_eq!(batch2.records[0].bytes_out, 3072);
        assert_eq!(batch2.summaries.len(), 1);
        assert_eq!(batch2.summaries[0].bytes_out, 3072);

        let _ = std::fs::remove_dir_all(dir);
    }
}
