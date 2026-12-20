use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use chrono::Utc;
use dashmap::DashMap;
use evilpot::ExploitVerificationStatus;
use exposure_core::Result;
use exposure_core::config::{
    AbuseIpDbAction, AntibotMode, AntibotProfile, GeoRuleAction, IngressConfig, IngressListener,
    WafConfig, WafMode,
};
use exposure_core::crypto::{
    NodeKeyPair, generate_random_secret_hex, is_weak_secret, short_sha256_hex,
};
use exposure_core::geoip::{GeoDecision, evaluate_geo_policy};
use exposure_core::protocol::{ServiceStreamHeader, ServiceStreamProtocol};
use exposure_core::routing::{
    IpMatcher, any_rule_matches_host, canonical_ip, is_public_routable_ip, match_ingress_rule,
    normalize_host, parse_valid_host,
};
use exposure_core::telemetry::EvilpotNodeReport;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
#[cfg(test)]
use uuid::Uuid;

use crate::abuseipdb::{AbuseIpDbClient, AbuseReportFacts, ReportOutcome};
use crate::antibot::{
    AntibotDecision, AntibotEngine, ClientFingerprint, compute_server_suspicion_score_for_mode,
    compute_suspicion_score, sanitize_redirect,
};
use crate::ban::{AutoBanManager, OffenseContext, OffenseKind};
use crate::cache::{
    CACHE_STATUS_HEADER, CacheLookup, CachedEntry, EdgeCache, EffectiveCachePolicy,
    build_response_from_cache,
};
use crate::egress::{
    CountingBody, DeferredAccessLog, H2_INITIAL_CONN_WINDOW, H2_INITIAL_STREAM_WINDOW,
    H2_MAX_CONCURRENT_STREAMS, INTERNAL_UPSTREAM_ERR_HEADER, LoggedResponseBody,
    OwnedAccessLogMeta, PrefixBody, ProxyBody, RAY_ID_HEADER, attach_ray_id_header,
    capture_5xx_response_error, full_body, status_title_and_detail, strip_hop_by_hop_headers,
};
use crate::forwarder::Forwarder;
use crate::geoip::GeoIpManager;
use crate::honeypot::{
    EVILPOT_HANDLE_TIMEOUT, EvilpotManager, MAX_EVILPOT_PATH_CHARS, MAX_EVILPOT_QUERY_CHARS,
    PayloadRepeatVerdict, TarpitBanHook, build_attack_signal, clamp_input_slice,
    into_proxy_response_with_ban_hook, session_report_to_info, trap_outcome_to_event_info,
    verification_status_label,
};
use crate::logger::{AccessLogMeta, FpServerExtras, NodeLogger};
use crate::quic_fp::{QuicInitialFpCache, QuicSniffUdpSocket};
use crate::ratelimit::{RateLimitDecision, RateLimiter};
use crate::tls::{ClientHelloSignal, DynamicCertResolver, peek_client_hello};
use crate::waf::{CompiledCrsEngine, WafFinding, WafVerdict, is_path_exempt, should_inspect_body};

const MAX_CONCURRENT_INGRESS_CONNS: usize = 4096;
const MAX_CONNS_PER_IP: usize = 128;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP1_MAX_HEADERS: usize = 100;
const HTTP1_MAX_BUF_SIZE: usize = 32 * 1024;
const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 32 * 1024;
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);
const MESH_PROXY_TIMEOUT: Duration = Duration::from_secs(30);
const WAF_BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CDN_CGI_BODY_BYTES: usize = 8192;
const MAX_HTML_INJECT_BYTES: usize = 2 * 1024 * 1024;
/// Global cap on concurrently buffered cacheable responses & HTML beacon injections.
/// Each buffer may hold up to `cache.max_object_bytes` (default 4 MiB), so this bounds worst-case
/// transient memory instead of letting it scale with `MAX_CONCURRENT_INGRESS_CONNS`.
const MAX_CONCURRENT_RESPONSE_BUFFERS: usize = 256;
/// Global cap on concurrently buffered WAF request body prefixes (default 32 KiB each -> <= 16 MiB).
const MAX_CONCURRENT_WAF_BODY_BUFFERS: usize = 512;
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
const L4_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

fn safe_node_file_stem(node_tag: &str) -> String {
    let safe: String = node_tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if safe.is_empty() || safe.contains("..") {
        "node".to_string()
    } else {
        safe
    }
}

pub fn node_bans_path(dir: &Path, node_tag: &str) -> PathBuf {
    dir.join(format!("node-bans-{}.json", safe_node_file_stem(node_tag)))
}

/// On-disk ledger of AbuseIPDB report submissions (`ip -> last reported at`).
/// Persisted so a restart cannot re-report every currently banned attacker.
pub fn node_reports_path(dir: &Path, node_tag: &str) -> PathBuf {
    dir.join(format!(
        "node-abuseipdb-reports-{}.json",
        safe_node_file_stem(node_tag)
    ))
}

/// Compile `ingress.exempt_ips` into a matcher and warn loudly when entries are malformed —
/// a silently ignored entry means an operator believes an address is exempt when it is not
/// (or vice versa, depending on which side of the list they were aiming for).
fn build_exempt_matcher(node_tag: &str, entries: &[String]) -> Arc<IpMatcher> {
    let matcher = IpMatcher::parse(entries);
    let configured = entries.iter().filter(|e| !e.trim().is_empty()).count();
    if matcher.len() < configured {
        warn!(
            node = %node_tag,
            configured,
            parsed = matcher.len(),
            "ingress.exempt_ips contains invalid IP/CIDR entries; they were ignored"
        );
    }
    Arc::new(matcher)
}

struct PerIpConnGuard {
    map: Arc<DashMap<IpAddr, usize>>,
    ip: IpAddr,
}

impl PerIpConnGuard {
    fn try_acquire(map: &Arc<DashMap<IpAddr, usize>>, ip: IpAddr) -> Option<Self> {
        let mut entry = map.entry(ip).or_insert(0);
        if *entry >= MAX_CONNS_PER_IP {
            return None;
        }
        *entry += 1;
        drop(entry);
        Some(Self {
            map: Arc::clone(map),
            ip,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut e) = self.map.entry(self.ip) {
            let val = *e.get();
            if val <= 1 {
                e.remove();
            } else {
                *e.get_mut() = val - 1;
            }
        }
    }
}

struct ConnPermits {
    _conn: OwnedSemaphorePermit,
    _ip: PerIpConnGuard,
}

struct StartedListener {
    tcp_handle: JoinHandle<()>,
    h3: Option<(JoinHandle<()>, quinn::Endpoint)>,
}

/// Streaming adapter bridging `h3::server::RequestStream` receive frames into `ProxyBody`.
struct H3BodyState {
    received_data: AtomicBool,
    ended: AtomicBool,
    has_trailers: AtomicBool,
}

struct H3RecvBody {
    rx: tokio::sync::mpsc::Receiver<std::result::Result<Frame<Bytes>, hyper::Error>>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// Explicit Content-Length from the H3 headers, when present and valid.
    content_length: Option<u64>,
    state: Arc<H3BodyState>,
}

impl Body for H3RecvBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn is_end_stream(&self) -> bool {
        if matches!(self.content_length, Some(n) if n > 0) {
            return false;
        }
        self.state.ended.load(Ordering::Acquire)
            && !self.state.received_data.load(Ordering::Acquire)
            && self.rx.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        if let Some(n) = self.content_length {
            if n > 0 {
                return hyper::body::SizeHint::with_exact(n);
            }
        }
        if self.state.ended.load(Ordering::Acquire)
            && !self.state.received_data.load(Ordering::Acquire)
            && !self.state.has_trailers.load(Ordering::Acquire)
        {
            hyper::body::SizeHint::with_exact(0)
        } else {
            hyper::body::SizeHint::default()
        }
    }
}

impl Drop for H3RecvBody {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

const H3_EMPTY_BODY_PROBE_TIMEOUT: Duration = Duration::from_millis(50);

enum H3BodyProbe {
    NotProbed,
    Data(Bytes),
    End(Option<HeaderMap>),
    Unknown,
}

trait H3BodyProbeSource {
    fn probe_data<'a>(
        &'a mut self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<Option<Bytes>, ()>,
                > + Send
                + 'a,
        >,
    >;

    fn probe_trailers<'a>(
        &'a mut self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<Option<HeaderMap>, ()>,
                > + Send
                + 'a,
        >,
    >;
}

fn buf_to_bytes(mut chunk: impl Buf) -> Bytes {
    let mut buf = BytesMut::with_capacity(chunk.remaining());
    while chunk.has_remaining() {
        let s = chunk.chunk();
        buf.put_slice(s);
        let n = s.len();
        chunk.advance(n);
    }
    buf.freeze()
}

impl H3BodyProbeSource for h3::server::RequestStream<h3_quinn::RecvStream, Bytes> {
    fn probe_data<'a>(
        &'a mut self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<Option<Bytes>, ()>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            match self.recv_data().await {
                Ok(Some(chunk)) => Ok(Some(buf_to_bytes(chunk))),
                Ok(None) => Ok(None),
                Err(_) => Err(()),
            }
        })
    }

    fn probe_trailers<'a>(
        &'a mut self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<Option<HeaderMap>, ()>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.recv_trailers().await.map_err(|_| ()) })
    }
}

/// Await a bounded first-event probe for retry-eligible H3 requests so emptiness is
/// known synchronously before `MeshRequestRetry::capture` runs (no background-task race).
async fn probe_h3_body<S: H3BodyProbeSource>(recv: &mut S) -> H3BodyProbe {
    match tokio::time::timeout(H3_EMPTY_BODY_PROBE_TIMEOUT, async {
        match recv.probe_data().await {
            Ok(Some(chunk)) => H3BodyProbe::Data(chunk),
            Ok(None) => H3BodyProbe::End(recv.probe_trailers().await.ok().flatten()),
            Err(()) => H3BodyProbe::Unknown,
        }
    })
    .await
    {
        Ok(probe) => probe,
        Err(_) => H3BodyProbe::Unknown,
    }
}

fn h3_declared_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn strip_h3_forbidden_response_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::HeaderName::from_static("keep-alive"),
        header::HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(&name);
    }
    if let Some(te) = headers.get(header::TE).and_then(|v| v.to_str().ok()) {
        if !te.eq_ignore_ascii_case("trailers") {
            headers.remove(header::TE);
        }
    }
}

fn ensure_strong_clearance_secret(
    mut cfg: IngressConfig,
    node_tag: &str,
    prev_secret: Option<&str>,
) -> IngressConfig {
    if is_weak_secret(&cfg.clearance_secret) {
        if let Some(prev) = prev_secret.filter(|s| !is_weak_secret(s)) {
            cfg.clearance_secret = prev.to_string();
        } else {
            warn!(
                node = %node_tag,
                "ingress clearance_secret missing or weak; generating ephemeral random secret"
            );
            cfg.clearance_secret = generate_random_secret_hex(32);
        }
    }
    cfg
}

struct RequestLogCtx<'a> {
    ray_id: &'a str,
    method: &'a str,
    host: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    protocol: &'a str,
    scheme: &'a str,
    user_agent: &'a str,
    referer: Option<&'a str>,
    tls_ja3: Option<&'a str>,
    suspicion_score: Option<u8>,
    abuse_score: Option<u8>,
    client_country: Option<&'a str>,
}

impl<'a> RequestLogCtx<'a> {
    fn meta(
        &self,
        action: &'static str,
        cache_status: Option<&'a str>,
        waf_rule_id: Option<u32>,
        waf_category: Option<&'a str>,
    ) -> AccessLogMeta<'_> {
        AccessLogMeta {
            ray_id: Some(self.ray_id),
            method: Some(self.method),
            host: Some(self.host),
            path: Some(self.path),
            query: self.query,
            protocol: Some(self.protocol),
            scheme: Some(self.scheme),
            user_agent: Some(self.user_agent),
            referer: self.referer,
            action: Some(action),
            cache_status,
            tls_ja3: self.tls_ja3,
            waf_rule_id,
            waf_category,
            suspicion_score: self.suspicion_score,
            abuse_score: self.abuse_score,
            client_country: self.client_country,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct MeshPoolKey {
    next_peer: String,
    service_tag: String,
    qos_class: u8,
    shard: u8,
}

/// Replayable subset of a mesh HTTP request used to retry once when a pooled H2
/// connection turns out to be stale (e.g. after the underlying Yamux stream died).
/// Streaming request bodies are intentionally not replayable; the common 502 case
/// is an empty-body idempotent request.
#[derive(Debug, Clone)]
struct MeshRequestRetry {
    method: http::Method,
    uri: http::Uri,
    version: Version,
    headers: HeaderMap,
}

impl MeshRequestRetry {
    fn capture(req: &Request<ProxyBody>) -> Option<Self> {
        if req.body().size_hint().exact() != Some(0) {
            return None;
        }
        if !matches!(
            *req.method(),
            http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
        ) {
            return None;
        }
        Some(Self {
            method: req.method().clone(),
            uri: req.uri().clone(),
            version: req.version(),
            headers: req.headers().clone(),
        })
    }

    fn rebuild(&self) -> Request<ProxyBody> {
        let mut req = Request::new(full_body(Bytes::new()));
        *req.method_mut() = self.method.clone();
        *req.uri_mut() = self.uri.clone();
        *req.version_mut() = self.version;
        *req.headers_mut() = self.headers.clone();
        req
    }
}

const MESH_H2_POOL_SHARDS: u64 = 4;
static MESH_SHARD_SEQ: AtomicU64 = AtomicU64::new(0);
static RAY_ID_SEQ: AtomicU64 = AtomicU64::new(1);

static RAY_ID_BOOT_PREFIX: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

#[inline]
fn fast_ray_id() -> String {
    let boot = *RAY_ID_BOOT_PREFIX.get_or_init(rand::random::<u32>);
    let seq = RAY_ID_SEQ.fetch_add(1, Ordering::Relaxed) as u32;
    format!("{boot:08x}{seq:08x}")
}

/// Method + path of the request that triggered an offense.
///
/// Borrowed into the fire-and-forget AbuseIPDB report so its comment can name the URL that was
/// attacked. The query string is deliberately not part of it — it routinely carries tokens,
/// emails or session IDs, and AbuseIPDB reports are public and permanent.
#[derive(Clone, Copy)]
pub(crate) struct OffenseRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
}

/// Trim an evidence field and drop it when empty; length bounds are applied when the comment is
/// assembled, so this only keeps obviously oversized values (e.g. absurd UA strings) out of the
/// report task.
pub(crate) fn clean_evidence(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(512).collect())
}

#[inline]
fn is_local_mesh_peer(next_peer: &str, node_tag: &str) -> bool {
    next_peer == node_tag || next_peer.eq_ignore_ascii_case("local")
}

/// Pre-handshake TLS/QUIC ClientHello fingerprinting is only consumed by edge security features:
/// Guard antibot scoring, WAF/Geo policies, and auto-ban fingerprint matching. When none of those
/// are configured (plain reverse proxy / cache node), skip the `MSG_PEEK` poll loop entirely so
/// every TLS connection avoids an extra syscall and the bounded slow-client poll budget.
fn listener_key(l: &IngressListener) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        l.listen_addr,
        l.tls,
        l.redirect_https,
        l.http3,
        l.effective_tls12(),
        l.effective_tls13(),
        l.l4_tcp,
        l.tls_passthrough,
        l.default_service.as_deref().unwrap_or("")
    )
}

fn needs_client_hello_fp(cfg: &IngressConfig) -> bool {
    let policy_needs = cfg.antibot_sets.values().any(|a| a.antibot != AntibotMode::Off)
        || cfg.waf_sets.values().any(|w| w.mode != WafMode::Off)
        || cfg.geo_sets.values().any(|g| g.enabled)
        || !cfg.rate_limit_buckets.is_empty();
    let autoban_fp = cfg.auto_ban.enabled && cfg.auto_ban.ban_fingerprints;
    policy_needs || autoban_fp
}

pub struct IngressServer {
    node_tag: String,
    keypair: NodeKeyPair,
    cfg: Arc<RwLock<Arc<IngressConfig>>>,
    default_ttl: AtomicU8,
    forwarder: Arc<Forwarder>,
    rate_limiter: Arc<RateLimiter>,
    antibot: Arc<AntibotEngine>,
    cache: Arc<EdgeCache>,
    // Read/write with cfg lock so in-flight old requests cannot address new cache entries.
    cache_generation: AtomicU64,
    evilpot: Arc<EvilpotManager>,
    auto_ban: Arc<AutoBanManager>,
    abuseipdb: Arc<AbuseIpDbClient>,
    geoip: Arc<GeoIpManager>,
    crs: Arc<RwLock<Arc<CompiledCrsEngine>>>,
    cert_resolver: Arc<DynamicCertResolver>,
    logger: Arc<NodeLogger>,
    started_listeners: DashMap<String, StartedListener>,
    conn_sem: Arc<Semaphore>,
    buffer_sem: Arc<Semaphore>,
    waf_body_sem: Arc<Semaphore>,
    per_ip_conns: Arc<DashMap<IpAddr, usize>>,
    mesh_h2_pool: Arc<DashMap<MeshPoolKey, hyper::client::conn::http2::SendRequest<ProxyBody>>>,
    /// Per-key single-flight locks so a cold-start burst creates ONE mesh H2 connection and the
    /// remaining requests multiplex onto it instead of each opening their own Yamux stream.
    mesh_h2_locks: Arc<DashMap<MeshPoolKey, Arc<Mutex<()>>>>,
    /// Whether pre-handshake ClientHello fingerprinting is consumed by any enabled security
    /// feature. Recomputed on hot reload; shared with the QUIC Initial sniffer.
    tls_signal_needed: Arc<AtomicBool>,
}

impl IngressServer {
    pub fn new(
        node_tag: impl Into<String>,
        keypair: NodeKeyPair,
        cfg: IngressConfig,
        default_ttl: u8,
        forwarder: Arc<Forwarder>,
        cert_resolver: Arc<DynamicCertResolver>,
        logger: Arc<NodeLogger>,
    ) -> Arc<Self> {
        let tag = node_tag.into();
        let cfg = ensure_strong_clearance_secret(cfg, &tag, None);
        let abuseipdb = AbuseIpDbClient::new(cfg.abuseipdb.clone());
        Self::new_with_abuseipdb(
            tag,
            keypair,
            cfg,
            default_ttl,
            forwarder,
            cert_resolver,
            logger,
            abuseipdb,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_abuseipdb(
        node_tag: impl Into<String>,
        keypair: NodeKeyPair,
        cfg: IngressConfig,
        default_ttl: u8,
        forwarder: Arc<Forwarder>,
        cert_resolver: Arc<DynamicCertResolver>,
        logger: Arc<NodeLogger>,
        abuseipdb: Arc<AbuseIpDbClient>,
    ) -> Arc<Self> {
        let tag = node_tag.into();
        let cache = Arc::new(EdgeCache::new(
            cfg.cache.max_memory_bytes,
            cfg.cache.max_entries,
        ));
        let evilpot = Arc::new(EvilpotManager::new(tag.clone()));
        let auto_ban = Arc::new(AutoBanManager::new(&cfg.auto_ban));
        auto_ban.set_exempt_ips(build_exempt_matcher(&tag, &cfg.exempt_ips));
        let bans_path = node_bans_path(&logger.segment_dir(), &tag);
        match auto_ban.load_from_file(&bans_path) {
            Ok(n) if n > 0 => {
                info!(node = %tag, loaded_bans = n, path = %bans_path.display(), "restored persisted auto-ban entries from disk")
            }
            Ok(_) => {}
            Err(e) => {
                warn!(node = %tag, error = %e, path = %bans_path.display(), "failed to restore persisted auto-ban entries")
            }
        }
        // Restore the AbuseIPDB report ledger unconditionally, so enabling reporting later via a
        // hot config reload does not start with an empty dedupe window.
        abuseipdb.attach_report_state_file(node_reports_path(&logger.segment_dir(), &tag));
        let geoip = GeoIpManager::new(cfg.geoip.clone(), logger.segment_dir().join("geoip"));
        let mut combined_waf_rules = cfg.crs_rules.clone();
        combined_waf_rules.extend(cfg.crs.custom_rules.iter().cloned());
        let crs = Arc::new(CompiledCrsEngine::compile(
            &combined_waf_rules,
            &cfg.crs.disabled_rule_ids,
        ));
        // Read the configured single-file pages into memory once, up front.
        let mut cfg = cfg;
        cfg.resolved_pages = cfg.pages.resolve();
        let tls_signal_needed = Arc::new(AtomicBool::new(needs_client_hello_fp(&cfg)));
        Arc::new(Self {
            node_tag: tag,
            keypair,
            cfg: Arc::new(RwLock::new(Arc::new(cfg))),
            default_ttl: AtomicU8::new(default_ttl),
            forwarder,
            rate_limiter: Arc::new(RateLimiter::new()),
            antibot: Arc::new(AntibotEngine::new()),
            cache,
            cache_generation: AtomicU64::new(0),
            evilpot,
            auto_ban,
            abuseipdb,
            geoip,
            crs: Arc::new(RwLock::new(crs)),
            cert_resolver,
            logger,
            started_listeners: DashMap::new(),
            conn_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_INGRESS_CONNS)),
            buffer_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_RESPONSE_BUFFERS)),
            waf_body_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_WAF_BODY_BUFFERS)),
            per_ip_conns: Arc::new(DashMap::new()),
            mesh_h2_pool: Arc::new(DashMap::new()),
            mesh_h2_locks: Arc::new(DashMap::new()),
            tls_signal_needed,
        })
    }

    pub fn update_default_ttl(&self, ttl: u8) {
        self.default_ttl.store(ttl.max(1), Ordering::Relaxed);
    }

    pub fn auto_ban(&self) -> &Arc<AutoBanManager> {
        &self.auto_ban
    }

    pub fn bans_file_path(&self) -> PathBuf {
        node_bans_path(&self.logger.segment_dir(), &self.node_tag)
    }

    pub fn persist_active_bans_async(&self) {
        let ab = Arc::clone(&self.auto_ban);
        let path = self.bans_file_path();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn_blocking(move || {
                if let Err(e) = ab.save_to_file(&path) {
                    warn!(error = %e, path = %path.display(), "failed to persist auto-ban snapshot");
                }
            });
        }
    }

    pub fn persist_active_bans_blocking(&self) -> Result<()> {
        self.auto_ban.save_to_file(&self.bans_file_path())
    }

    pub fn geoip(&self) -> &Arc<GeoIpManager> {
        &self.geoip
    }

    pub async fn evilpot_report(&self) -> Option<EvilpotNodeReport> {
        self.evilpot
            .build_report_with_bans(Some(&self.auto_ban))
            .await
    }

    pub(crate) async fn effective_clearance_secret(&self) -> String {
        self.cfg.read().await.clearance_secret.clone()
    }

    pub async fn update_config(
        self: &Arc<Self>,
        cfg: IngressConfig,
        ingress_enabled: bool,
    ) -> Result<()> {
        // Reserve newly added TCP addresses before removing the existing listeners.
        // A mode change on the same address must be rebound after the old one is closed;
        // any failure is propagated so Runtime can restore the previous configuration.
        let desired_listeners = if ingress_enabled { cfg.listeners.clone() } else { Vec::new() };
        let existing_addrs: HashSet<String> = self.started_listeners.iter()
            .filter_map(|entry| entry.key().split('|').next().map(ToString::to_string))
            .collect();
        let mut prebound = HashMap::new();
        for listener in &desired_listeners {
            let key = listener_key(listener);
            if !self.started_listeners.contains_key(&key) && !existing_addrs.contains(&listener.listen_addr) {
                prebound.insert(key, TcpListener::bind(&listener.listen_addr).await?);
            }
        }
        let cert_resolver = Arc::clone(&self.cert_resolver);
        let tls_certs = cfg.tls_certs.clone();
        tokio::task::spawn_blocking(move || cert_resolver.load_from_files(&tls_certs))
            .await
            .map_err(|e| {
                exposure_core::ExposureError::Config(format!("tls file reload join: {e}"))
            })??;
        let prev_secret = self.cfg.read().await.clearance_secret.clone();
        let mut cfg = ensure_strong_clearance_secret(cfg, &self.node_tag, Some(&prev_secret));
        let pages = cfg.pages.clone();
        cfg.resolved_pages = tokio::task::spawn_blocking(move || pages.resolve())
            .await
            .map_err(|e| {
                exposure_core::ExposureError::Config(format!("page resolve join: {e}"))
            })?;
        self.cache.reconfigure(cfg.cache.max_memory_bytes, cfg.cache.max_entries, true);
        let any_evilpot_enabled = ingress_enabled
            && (cfg.waf_sets.values().any(|w| w.mode == WafMode::Evilpot)
                || cfg.geo_sets.values().any(|gp| {
                    gp.enabled
                        && (gp.deny_action == GeoRuleAction::Evilpot
                            || gp.default_action == GeoRuleAction::Evilpot
                            || gp.unknown_action == GeoRuleAction::Evilpot
                            || gp.rules.iter().any(|r| r.action == GeoRuleAction::Evilpot))
                })
                || (cfg.abuseipdb.enabled
                    && cfg.abuseipdb.high_risk_action == AbuseIpDbAction::Evilpot));
        self.evilpot
            .reconfigure(&cfg.evilpot, &cfg.server_header, any_evilpot_enabled)
            .await;
        self.auto_ban.reconfigure(&cfg.auto_ban);
        self.auto_ban
            .set_exempt_ips(build_exempt_matcher(&self.node_tag, &cfg.exempt_ips));
        self.abuseipdb.reconfigure(cfg.abuseipdb.clone()).await;
        self.mesh_h2_pool.clear();
        self.mesh_h2_locks.clear();
        self.geoip
            .update_config(cfg.geoip.clone(), self.logger.segment_dir().join("geoip"))
            .await;
        let mut rules_for_compile = cfg.crs_rules.clone();
        rules_for_compile.extend(cfg.crs.custom_rules.iter().cloned());
        let disabled_for_compile = cfg.crs.disabled_rule_ids.clone();
        let compiled_crs = tokio::task::spawn_blocking(move || {
            Arc::new(CompiledCrsEngine::compile(
                &rules_for_compile,
                &disabled_for_compile,
            ))
        })
        .await
        .map_err(|e| {
            exposure_core::ExposureError::Config(format!("compile CRS join failed: {e}"))
        })?;
        *self.crs.write().await = compiled_crs;
        let next_tls_signal = needs_client_hello_fp(&cfg);
        // Fail safe across the config swap: never downgrade fingerprinting to `false` while the
        // previous config (which may still require JA3 for in-flight connections) is active.
        self.tls_signal_needed.store(true, Ordering::Relaxed);
        {
            let mut current = self.cfg.write().await;
            self.cache_generation.store(self.cache.rotate_generation(), Ordering::Relaxed);
            *current = Arc::new(cfg);
        }
        self.tls_signal_needed
            .store(next_tls_signal, Ordering::Relaxed);

        // Stop listeners that were removed or when ingress role is disabled, awaiting handle shutdown
        // so quick port re-binds on hot reload do not race into EADDRINUSE.
        let desired_keys: HashSet<String> = desired_listeners
            .iter()
            .map(listener_key)
            .collect();
        let existing_keys: Vec<String> = self
            .started_listeners
            .iter()
            .map(|e| e.key().clone())
            .collect();
        let mut stopped_handles = Vec::new();
        for k in existing_keys {
            if !desired_keys.contains(&k) {
                if let Some((_, started)) = self.started_listeners.remove(&k) {
                    started.tcp_handle.abort();
                    stopped_handles.push(started.tcp_handle);
                    if let Some((h3_handle, ep)) = started.h3 {
                        ep.close(0u32.into(), b"listener stopped");
                        h3_handle.abort();
                        stopped_handles.push(h3_handle);
                    }
                    info!(node = %self.node_tag, listener = %k, "stopped removed ingress listener");
                }
            }
        }
        for h in stopped_handles {
            let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
        }

        // Start newly added listeners
        for l in desired_listeners {
            let key = listener_key(&l);
            if !self.started_listeners.contains_key(&key) {
                match prebound.remove(&key) {
                    Some(socket) => { self.start_listener_bound(l, socket).await?; }
                    None => { self.start_listener(l).await?; }
                }
            }
        }
        Ok(())
    }

    pub async fn start_listener(
        self: &Arc<Self>,
        listener_cfg: IngressListener,
    ) -> Result<SocketAddr> {
        let tcp_listener = TcpListener::bind(&listener_cfg.listen_addr).await?;
        self.start_listener_bound(listener_cfg, tcp_listener).await
    }

    async fn start_listener_bound(
        self: &Arc<Self>,
        listener_cfg: IngressListener,
        tcp_listener: TcpListener,
    ) -> Result<SocketAddr> {
        let key = listener_key(&listener_cfg);
        let bound = tcp_listener.local_addr()?;

        if listener_cfg.l4_tcp {
            info!(
                node = %self.node_tag,
                addr = %bound,
                tls_passthrough = listener_cfg.tls_passthrough,
                default_service = ?listener_cfg.default_service,
                "ingress L4 TCP listener started"
            );
            let this = Arc::clone(self);
            let lcfg = listener_cfg.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let (tcp, peer_addr) = match tcp_listener.accept().await {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "ingress L4 accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let canon_ip = canonical_ip(peer_addr.ip());
                    if this.auto_ban.is_ip_banned_for_tcp(canon_ip) {
                        debug!(peer = %peer_addr, "ingress L4 dropped confirmed-banned IP at TCP accept");
                        continue;
                    }
                    let ip_guard = match PerIpConnGuard::try_acquire(&this.per_ip_conns, canon_ip) {
                        Some(g) => g,
                        None => {
                            debug!(peer = %peer_addr, "ingress L4 per-IP max connection limit reached");
                            continue;
                        }
                    };
                    let permit = match Arc::clone(&this.conn_sem).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            debug!(peer = %peer_addr, "ingress L4 max connection limit reached");
                            continue;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let this2 = Arc::clone(&this);
                    let lcfg2 = lcfg.clone();
                    tokio::spawn(async move {
                        let _guards = (ip_guard, permit);
                        this2.handle_l4_tcp_conn(tcp, canon_ip, &lcfg2).await;
                    });
                }
            });
            self.started_listeners.insert(
                key,
                StartedListener {
                    tcp_handle: handle,
                    h3: None,
                },
            );
            return Ok(bound);
        }

        let tls_acceptor = if listener_cfg.tls {
            let server_cfg = self.cert_resolver.build_server_config_with_versions(
                listener_cfg.effective_tls12(),
                listener_cfg.effective_tls13(),
            )?;
            Some(TlsAcceptor::from(server_cfg))
        } else {
            None
        };

        let mut alt_svc_hdr: Option<HeaderValue> = None;
        let mut h3_started: Option<(JoinHandle<()>, quinn::Endpoint)> = None;
        if listener_cfg.tls && listener_cfg.http3 && listener_cfg.effective_tls13() {
            let quic_cfg = self.cert_resolver.build_quic_server_config()?;
            let fp_cache = QuicInitialFpCache::new_with_flag(Arc::clone(&self.tls_signal_needed));
            let std_udp = std::net::UdpSocket::bind(bound).map_err(|e| {
                exposure_core::ExposureError::Config(format!(
                    "bind QUIC UDP listener on {bound}: {e}"
                ))
            })?;
            let quic_runtime = quinn::default_runtime().ok_or_else(|| {
                exposure_core::ExposureError::Config(
                    "no async runtime found for QUIC endpoint".into(),
                )
            })?;
            let raw_udp = quic_runtime.wrap_udp_socket(std_udp).map_err(|e| {
                exposure_core::ExposureError::Config(format!(
                    "wrap QUIC UDP socket on {bound}: {e}"
                ))
            })?;
            let sniff_udp = QuicSniffUdpSocket::new(raw_udp, Arc::clone(&fp_cache));
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(quic_cfg),
                sniff_udp,
                quic_runtime,
            )
            .map_err(|e| {
                exposure_core::ExposureError::Config(format!(
                    "create QUIC endpoint on {bound}: {e}"
                ))
            })?;
            let alt_val = format!("h3=\":{}\"; ma=86400", bound.port());
            alt_svc_hdr = HeaderValue::from_str(&alt_val).ok();
            let this_h3 = Arc::clone(self);
            let ep_loop = endpoint.clone();
            let h3_handle = tokio::spawn(async move {
                this_h3.serve_h3_endpoint(ep_loop, fp_cache).await;
            });
            h3_started = Some((h3_handle, endpoint));
        } else if listener_cfg.http3 && (!listener_cfg.tls || !listener_cfg.effective_tls13()) {
            warn!(
                node = %self.node_tag,
                addr = %bound,
                "ingress listener configured http3=true without tls=true and tls13=true; HTTP/3 requires TLS 1.3 and was skipped"
            );
        }

        info!(
            node = %self.node_tag,
            addr = %bound,
            tls = listener_cfg.tls,
            tls12 = listener_cfg.tls && listener_cfg.effective_tls12(),
            tls13 = listener_cfg.tls && listener_cfg.effective_tls13(),
            http3 = h3_started.is_some(),
            "ingress L7 listener started"
        );

        let this = Arc::clone(self);
        let alt_svc_tcp = alt_svc_hdr;
        let handle = tokio::spawn(async move {
            loop {
                let (tcp, peer_addr) = match tcp_listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "ingress accept error");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let canon_ip = canonical_ip(peer_addr.ip());
                if this.auto_ban.is_ip_banned_for_tcp(canon_ip) {
                    debug!(peer = %peer_addr, "ingress dropped confirmed-banned IP at TCP accept");
                    continue;
                }
                let ip_guard = match PerIpConnGuard::try_acquire(&this.per_ip_conns, canon_ip) {
                    Some(g) => g,
                    None => {
                        debug!(peer = %peer_addr, "ingress per-IP max connection limit reached, dropping");
                        continue;
                    }
                };
                let permit = match Arc::clone(&this.conn_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        debug!(peer = %peer_addr, "ingress max connection limit reached, dropping");
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let canon_addr = SocketAddr::new(canon_ip, peer_addr.port());
                let this2 = Arc::clone(&this);
                let acceptor2 = tls_acceptor.clone();
                let alt_svc2 = alt_svc_tcp.clone();
                let redirect_https = !listener_cfg.tls && listener_cfg.redirect_https;
                let conn_permits = Arc::new(ConnPermits {
                    _conn: permit,
                    _ip: ip_guard,
                });

                tokio::spawn(async move {
                    if let Some(acceptor) = acceptor2 {
                        let mut hello_sig = if this2.tls_signal_needed.load(Ordering::Relaxed) {
                            peek_client_hello(&tcp).await
                        } else {
                            ClientHelloSignal::default()
                        };
                        match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
                            .await
                        {
                            Ok(Ok(tls_stream)) => {
                                // Always use authoritative rustls-negotiated SNI (never fragmented peek bytes!)
                                let auth_sni =
                                    tls_stream.get_ref().1.server_name().map(normalize_host);
                                hello_sig.sni = auth_sni.clone();
                                this2
                                    .serve_conn_with_permits(
                                        tls_stream,
                                        canon_addr,
                                        true,
                                        false,
                                        auth_sni,
                                        Some(hello_sig),
                                        Some(conn_permits),
                                        alt_svc2,
                                    )
                                    .await;
                            }
                            Ok(Err(e)) => {
                                debug!(peer = %canon_addr, error = %e, "ingress TLS handshake failed");
                            }
                            Err(_) => {
                                debug!(peer = %canon_addr, "ingress TLS handshake timed out");
                            }
                        }
                    } else {
                        this2
                            .serve_conn_with_permits(
                                tcp,
                                canon_addr,
                                false,
                                redirect_https,
                                None,
                                None,
                                Some(conn_permits),
                                None,
                            )
                            .await;
                    }
                });
            }
        });

        self.started_listeners.insert(
            key,
            StartedListener {
                tcp_handle: handle,
                h3: h3_started,
            },
        );
        Ok(bound)
    }

    async fn handle_l4_tcp_conn(
        self: &Arc<Self>,
        mut tcp: tokio::net::TcpStream,
        client_ip: IpAddr,
        listener_cfg: &IngressListener,
    ) {
        let sni = if listener_cfg.tls_passthrough {
            peek_client_hello(&tcp).await.sni.map(|s| normalize_host(&s))
        } else {
            None
        };

        let cfg = self.cfg.read().await.clone();
        let cidr_ok = |cidrs: &[String]| -> bool {
            cidrs.is_empty() || exposure_core::routing::ip_matches_cidrs(client_ip, cidrs)
        };
        let matched_rule = if listener_cfg.tls_passthrough {
            let Some(ref sni_host) = sni else {
                debug!(peer = %client_ip, "ingress L4 TLS passthrough connection missing SNI");
                return;
            };
            // Prefer exact/specific host rules over catch-all '*' wildcards.
            cfg.rules
                .iter()
                .filter(|r| {
                    r.r#match
                        .host
                        .as_deref()
                        .map(|pat| exposure_core::routing::host_matches(pat, sni_host))
                        .unwrap_or(false)
                        && cidr_ok(&r.r#match.source_cidrs)
                })
                .max_by_key(|r| {
                    let pat = r.r#match.host.as_deref().unwrap_or("").trim();
                    if pat == "*" || pat.is_empty() {
                        0usize
                    } else if pat.starts_with("*.") {
                        100 + pat.len()
                    } else {
                        10_000 + pat.len()
                    }
                })
        } else if let Some(ref default_svc) = listener_cfg.default_service {
            cfg.rules.iter().find(|r| {
                &r.service_tag == default_svc && cidr_ok(&r.r#match.source_cidrs)
            })
        } else {
            cfg.rules.iter().find(|r| {
                let h = r.r#match.host.as_deref().unwrap_or("");
                (h.is_empty() || h == "*") && cidr_ok(&r.r#match.source_cidrs)
            })
        };

        let Some(rule) = matched_rule.cloned() else {
            debug!(
                peer = %client_ip,
                sni = ?sni,
                default_service = ?listener_cfg.default_service,
                "ingress L4 no matching rule"
            );
            return;
        };

        let request_id = format!("l4-{}", uuid::Uuid::new_v4().simple());
        let now_ts = Utc::now().timestamp();
        let client_ip_str = client_ip.to_string();
        let origin_signature = if is_local_mesh_peer(&rule.next_peer, &self.node_tag) {
            None
        } else {
            let origin_signing = ServiceStreamHeader::origin_signing_bytes(
                &rule.service_tag,
                &self.node_tag,
                &request_id,
                now_ts,
                Some(client_ip_str.as_str()),
                listener_cfg.tls_passthrough,
                sni.as_deref(),
                ServiceStreamProtocol::RawTcp,
            );
            Some(self.keypair.sign_b64(&origin_signing))
        };

        let stream_hdr = ServiceStreamHeader {
            service_tag: rule.service_tag.clone(),
            origin_node_tag: self.node_tag.clone(),
            ttl: self.default_ttl.load(Ordering::Relaxed),
            hop_count: 0,
            request_id,
            client_ip: Some(client_ip_str),
            is_tls: listener_cfg.tls_passthrough,
            sni,
            protocol: ServiceStreamProtocol::RawTcp,
            visited: vec![self.node_tag.clone()],
            timestamp: now_ts,
            origin_signature,
            qos: rule.qos,
        };

        let mut mesh_stream = match tokio::time::timeout(
            MESH_PROXY_TIMEOUT,
            self.forwarder.open_service_stream_with_fallbacks(
                &rule.next_peer,
                &rule.fallback_peers,
                stream_hdr,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!(peer = %client_ip, service = %rule.service_tag, error = %e, "ingress L4 failed to open service stream");
                return;
            }
            Err(_) => {
                debug!(peer = %client_ip, service = %rule.service_tag, "ingress L4 open service stream timed out");
                return;
            }
        };

        let _ = crate::forwarder::copy_bidirectional_with_idle_timeout(
            &mut tcp,
            &mut mesh_stream,
            L4_IDLE_TIMEOUT,
        )
        .await;
    }

    async fn serve_h3_endpoint(
        self: Arc<Self>,
        endpoint: quinn::Endpoint,
        fp_cache: Arc<QuicInitialFpCache>,
    ) {
        while let Some(incoming) = endpoint.accept().await {
            let peer_addr = incoming.remote_address();
            let canon_ip = canonical_ip(peer_addr.ip());
            if self.auto_ban.is_ip_banned_for_tcp(canon_ip) {
                debug!(peer = %peer_addr, "ingress dropped confirmed-banned IP at QUIC accept");
                incoming.refuse();
                continue;
            }
            let Some(ip_guard) = PerIpConnGuard::try_acquire(&self.per_ip_conns, canon_ip) else {
                debug!(peer = %peer_addr, "ingress per-IP max connection limit reached on QUIC, refusing");
                incoming.refuse();
                continue;
            };
            let Ok(permit) = Arc::clone(&self.conn_sem).try_acquire_owned() else {
                debug!(peer = %peer_addr, "ingress max connection limit reached on QUIC, refusing");
                incoming.refuse();
                continue;
            };
            let canon_addr = SocketAddr::new(canon_ip, peer_addr.port());
            let conn_permits = Arc::new(ConnPermits {
                _conn: permit,
                _ip: ip_guard,
            });
            let this = Arc::clone(&self);
            let fp_cache2 = Arc::clone(&fp_cache);
            tokio::spawn(async move {
                this.serve_h3_connection(incoming, canon_addr, conn_permits, fp_cache2)
                    .await;
            });
        }
    }

    async fn serve_h3_connection(
        self: Arc<Self>,
        incoming: quinn::Incoming,
        canon_addr: SocketAddr,
        conn_permits: Arc<ConnPermits>,
        fp_cache: Arc<QuicInitialFpCache>,
    ) {
        let orig_dcid = incoming.orig_dst_cid();
        let Ok(connecting) = incoming.accept() else {
            return;
        };
        let conn = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                debug!(peer = %canon_addr, error = %e, "ingress QUIC handshake failed");
                return;
            }
            Err(_) => {
                debug!(peer = %canon_addr, "ingress QUIC handshake timed out");
                return;
            }
        };

        let auth_sni = conn
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|hd| hd.server_name.as_deref().map(normalize_host));

        let mut tls_signal = fp_cache.take(&orig_dcid).unwrap_or_default();
        tls_signal.sni = auth_sni.clone();
        if tls_signal.tls_version == 0 {
            tls_signal.tls_version = 0x0304;
        }
        tls_signal.has_alpn = true;
        tls_signal.alpn_h3 = true;

        let mut h3_builder = h3::server::builder();
        h3_builder.max_field_section_size(HTTP2_MAX_HEADER_LIST_SIZE as u64);
        let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
            match h3_builder.build(h3_quinn::Connection::new(conn)).await {
                Ok(c) => c,
                Err(e) => {
                    debug!(peer = %canon_addr, error = %e, "ingress H3 connection init failed");
                    return;
                }
            };

        loop {
            match h3_conn.accept().await {
                Ok(Some(resolver)) => {
                    let this = Arc::clone(&self);
                    let sni = auth_sni.clone();
                    let sig = tls_signal.clone();
                    let permits = Arc::clone(&conn_permits);
                    tokio::spawn(async move {
                        this.serve_h3_request(resolver, canon_addr, sni, sig, permits)
                            .await;
                    });
                }
                Ok(None) => break,
                Err(e) => {
                    debug!(peer = %canon_addr, error = %e, "ingress H3 connection closed");
                    break;
                }
            }
        }
    }

    async fn serve_h3_request(
        self: Arc<Self>,
        resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
        peer_addr: SocketAddr,
        auth_sni: Option<String>,
        tls_signal: ClientHelloSignal,
        conn_permits: Arc<ConnPermits>,
    ) {
        let (head_req, stream) =
            match tokio::time::timeout(HTTP1_HEADER_READ_TIMEOUT, resolver.resolve_request()).await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    debug!(peer = %peer_addr, error = %e, "ingress H3 resolve_request failed");
                    return;
                }
                Err(_) => {
                    debug!(peer = %peer_addr, "ingress H3 request header read timed out");
                    return;
                }
            };

        let (mut send_stream, mut recv_stream) = stream.split();
        let content_length = h3_declared_content_length(head_req.headers());
        let retry_eligible_method = matches!(
            *head_req.method(),
            http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
        );
        let probe = if retry_eligible_method && content_length.is_none_or(|n| n == 0) {
            probe_h3_body(&mut recv_stream).await
        } else {
            H3BodyProbe::NotProbed
        };
        let (initial_chunk, probed_ended, probed_trailers, received_data) = match probe {
            H3BodyProbe::Data(chunk) => {
                let has_data = chunk.has_remaining();
                (Some(chunk), false, None, has_data)
            }
            H3BodyProbe::End(trailers) => (None, true, trailers, false),
            H3BodyProbe::Unknown | H3BodyProbe::NotProbed => (None, false, None, false),
        };
        let body_state = Arc::new(H3BodyState {
            received_data: AtomicBool::new(received_data),
            ended: AtomicBool::new(probed_ended),
            has_trailers: AtomicBool::new(probed_trailers.is_some()),
        });
        let (tx, rx) =
            tokio::sync::mpsc::channel::<std::result::Result<Frame<Bytes>, hyper::Error>>(16);
        let stop_tx = if probed_ended {
            if let Some(trailers) = probed_trailers {
                let _ = tx.try_send(Ok(Frame::trailers(trailers)));
            }
            drop(tx);
            None
        } else {
            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
            let recv_state = Arc::clone(&body_state);
            tokio::spawn(async move {
                if let Some(chunk) = initial_chunk {
                    if chunk.has_remaining()
                        && tx.send(Ok(Frame::data(chunk))).await.is_err()
                    {
                        return;
                    }
                }
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => {
                            recv_stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                            return;
                        }
                        res = recv_stream.recv_data() => {
                            match res {
                                Ok(Some(chunk)) => {
                                    let bytes = buf_to_bytes(chunk);
                                    if !bytes.is_empty() {
                                        recv_state.received_data.store(true, Ordering::Release);
                                        if tx.send(Ok(Frame::data(bytes))).await.is_err() {
                                            recv_stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                                            return;
                                        }
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    return;
                                }
                            }
                        }
                    }
                }
                if let Ok(Some(trailers)) = recv_stream.recv_trailers().await {
                    recv_state.has_trailers.store(true, Ordering::Release);
                    let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                }
                recv_state.ended.store(true, Ordering::Release);
            });
            Some(stop_tx)
        };

        let body: ProxyBody = H3RecvBody {
            rx,
            stop_tx,
            content_length,
            state: body_state,
        }
        .boxed();
        let (mut parts, _) = head_req.into_parts();
        parts.version = Version::HTTP_3;
        let req = Request::from_parts(parts, body);

        let mut resp = self
            .handle_http_request(
                req,
                peer_addr,
                true,
                false,
                auth_sni.as_deref(),
                Some(&tls_signal),
                Some(conn_permits),
                None,
            )
            .await;

        strip_h3_forbidden_response_headers(resp.headers_mut());
        let (resp_parts, mut resp_body) = resp.into_parts();
        let head_resp = Response::from_parts(resp_parts, ());
        if let Err(e) = send_stream.send_response(head_resp).await {
            debug!(peer = %peer_addr, error = %e, "ingress H3 send_response failed");
            return;
        }

        while let Some(frame_res) = resp_body.frame().await {
            match frame_res {
                Ok(frame) => match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() && send_stream.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            if send_stream.send_trailers(trailers).await.is_err() {
                                return;
                            }
                        }
                    }
                },
                Err(_) => {
                    send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                    return;
                }
            }
        }
        let _ = send_stream.finish().await;
    }

    #[cfg(test)]
    async fn serve_conn<S>(
        self: Arc<Self>,
        io_stream: S,
        peer_addr: SocketAddr,
        is_tls: bool,
        redirect_https: bool,
        auth_sni: Option<String>,
        tls_signal: Option<ClientHelloSignal>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_conn_with_permits(
            io_stream,
            peer_addr,
            is_tls,
            redirect_https,
            auth_sni,
            tls_signal,
            None,
            None,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_conn_with_permits<S>(
        self: Arc<Self>,
        io_stream: S,
        peer_addr: SocketAddr,
        is_tls: bool,
        redirect_https: bool,
        auth_sni: Option<String>,
        tls_signal: Option<ClientHelloSignal>,
        conn_permits: Option<Arc<ConnPermits>>,
        alt_svc: Option<HeaderValue>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let tls_sig_arc = Arc::new(tls_signal);
        let auth_sni_arc = Arc::new(auth_sni);
        let alt_svc_arc = Arc::new(alt_svc);
        let service = service_fn(move |req: Request<Incoming>| {
            let this2 = Arc::clone(&self);
            let sig2 = Arc::clone(&tls_sig_arc);
            let sni2 = Arc::clone(&auth_sni_arc);
            let alt2 = Arc::clone(&alt_svc_arc);
            let permits2 = conn_permits.clone();
            async move {
                Ok::<_, hyper::Error>(
                    this2
                        .handle_http_request(
                            req.map(|b| b.boxed()),
                            peer_addr,
                            is_tls,
                            redirect_https,
                            sni2.as_deref(),
                            sig2.as_ref().as_ref(),
                            permits2,
                            alt2.as_ref().as_ref(),
                        )
                        .await,
                )
            }
        });

        let io = TokioIo::new(io_stream);
        let mut builder = AutoServerBuilder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT)
            .max_headers(HTTP1_MAX_HEADERS)
            .max_buf_size(HTTP1_MAX_BUF_SIZE)
            .keep_alive(true);
        builder
            .http2()
            .timer(TokioTimer::new())
            .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE)
            .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
            .adaptive_window(true)
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
            .keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT);
        if let Err(e) = builder.serve_connection_with_upgrades(io, service).await {
            debug!(peer = %peer_addr, error = %e, "ingress connection closed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_request(
        &self,
        req: Request<ProxyBody>,
        peer_addr: SocketAddr,
        is_tls: bool,
        redirect_https: bool,
        auth_sni: Option<&str>,
        tls_signal: Option<&ClientHelloSignal>,
        conn_permits: Option<Arc<ConnPermits>>,
        alt_svc: Option<&HeaderValue>,
    ) -> Response<ProxyBody> {
        let (cfg, cache_generation) = {
            let snapshot = self.cfg.read().await;
            (Arc::clone(&*snapshot), self.cache_generation.load(Ordering::Relaxed))
        };
        let h3_enabled = alt_svc.is_some() || tls_signal.map(|s| s.alpn_h3).unwrap_or(false);
        let mut resp = self
            .handle_http_request_inner(
                req,
                peer_addr,
                is_tls,
                redirect_https,
                auth_sni,
                tls_signal,
                &cfg,
                cache_generation,
                conn_permits,
                h3_enabled,
            )
            .await;
        if !cfg.server_header.trim().is_empty() {
            if let Ok(hv) = HeaderValue::from_str(cfg.server_header.trim()) {
                resp.headers_mut().insert(header::SERVER, hv);
            }
        }
        if let Some(hv) = alt_svc {
            if !resp.headers().contains_key(header::ALT_SVC) {
                resp.headers_mut().insert(header::ALT_SVC, hv.clone());
            }
        }
        resp
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_offense_and_maybe_alert(
        &self,
        service_tag: &str,
        host: &str,
        client_ip: IpAddr,
        tls_ja3: Option<&str>,
        ua_str: &str,
        js_fp_hash: Option<&str>,
        kind: OffenseKind,
        reason: &str,
        payload_hash: Option<u64>,
        req: Option<OffenseRequest<'_>>,
    ) {
        let mut out = self.auto_ban.record_offense(OffenseContext {
            client_ip,
            tls_ja3,
            user_agent: ua_str,
            js_fp_hash,
            service_tag: Some(service_tag),
            host: Some(host),
            kind,
            reason,
            payload_hash,
        });
        let any_banned = out.any_banned();
        if !out.created_bans.is_empty() {
            for b in &mut out.created_bans {
                b.node_tag = self.node_tag.clone();
            }
            self.logger.record_ban_records(out.created_bans).await;
            self.persist_active_bans_async();
        }
        if any_banned {
            if let Some(suppressed) = self.logger.should_log_warn(&format!("autoban:{client_ip}")) {
                warn!(
                    node = %self.node_tag,
                    service = %service_tag,
                    host = %host,
                    client = %client_ip,
                    reason = %reason,
                    ttl_secs = out.ban_ttl_secs,
                    level = out.offense_level,
                    banned_ip = out.newly_banned_ip,
                    banned_js_fp = out.newly_banned_js_fp,
                    banned_comp_fp = out.newly_banned_composite_fp,
                    suppressed,
                    "auto-banned confirmed attacker IP/fingerprint"
                );
            }
            self.logger
                .emit_alert(
                    "warning",
                    format!(
                        "AutoBan triggered for {} on {} [service={}, reason={}, ttl={}s, ip={}, js_fp={}, comp_fp={}]",
                        client_ip,
                        host,
                        service_tag,
                        reason,
                        out.ban_ttl_secs,
                        out.newly_banned_ip,
                        out.newly_banned_js_fp,
                        out.newly_banned_composite_fp,
                    ),
                )
                .await;
        }

        // Publish honeypot-confirmed attackers to AbuseIPDB. Opt-in (`report_enabled`, default
        // off) and strictly limited to Evilpot-verified offenses that produced a *new* IP ban —
        // never heuristic WAF probe counts, and never an IP that is already banned.
        if any_banned
            && out.newly_banned_ip
            && kind.is_honeypot_confirmed()
            && self.abuseipdb.is_report_active()
        {
            self.spawn_abuse_report(
                client_ip,
                reason,
                out.offense_level,
                Some(ua_str),
                req,
            );
        }
    }

    /// Fire-and-forget AbuseIPDB report so the attacker's request latency is never affected.
    fn spawn_abuse_report(
        &self,
        client_ip: IpAddr,
        reason: &str,
        offense_level: u8,
        user_agent: Option<&str>,
        req: Option<OffenseRequest<'_>>,
    ) {
        // Belt-and-braces: exempt clients are never banned, so this should already be
        // unreachable, but never publish an exempt address even if that invariant changes.
        if self.auto_ban.is_ip_exempt(client_ip) {
            return;
        }
        let client = Arc::clone(&self.abuseipdb);
        let facts = AbuseReportFacts {
            ip: client_ip,
            reason: reason.to_string(),
            offense_level,
            method: req.map(|r| r.method.to_string()),
            path: req.map(|r| r.path.to_string()),
            user_agent: clean_evidence(user_agent),
            manual: false,
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            match client.report(facts).await {
                // Common/expected outcomes are already logged by the client (or are silent).
                ReportOutcome::Sent | ReportOutcome::Duplicate | ReportOutcome::Disabled => {}
                outcome => {
                    debug!(ip = %client_ip, outcome = ?outcome, "AbuseIPDB honeypot report skipped")
                }
            }
        });
    }

    /// Operator-initiated AbuseIPDB report (dashboard "Ban + Report").
    ///
    /// Runs inside the node so a manual report shares the automatic path's API key, daily quota
    /// and 24h dedupe ledger. The `manual` flag bypasses `report_min_offense_level` — an explicit
    /// human decision outranks the heuristic escalation gate — and changes the published comment
    /// to state that an operator filed it. The evidence arguments carry the request line the
    /// operator picked from the access log: only method / path / UA are published (target host
    /// is omitted and query strings are stripped by the comment builder).
    pub(crate) async fn report_abuse_manual(
        &self,
        client_ip: IpAddr,
        reason: &str,
        method: Option<&str>,
        path: Option<&str>,
        user_agent: Option<&str>,
    ) -> ReportOutcome {
        let facts = AbuseReportFacts {
            ip: client_ip,
            reason: reason.to_string(),
            offense_level: 1,
            method: clean_evidence(method),
            path: clean_evidence(path),
            user_agent: clean_evidence(user_agent),
            manual: true,
        };
        self.abuseipdb.report(facts).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_handle_evilpot_canary(
        &self,
        waf_cfg: &WafConfig,
        service_tag: &str,
        host: &str,
        path: &str,
        query: Option<&str>,
        method_str: &str,
        headers: &HeaderMap,
        client_ip: IpAddr,
        ray_id: &str,
        start: Instant,
        client_fp: &ClientFingerprint,
        fallback_fp_hash: &str,
        req_js_fp_hash: Option<&str>,
        ua_str: &str,
        al_str: &str,
        protocol_str: &str,
        scheme_str: &str,
        referer_opt: Option<&str>,
        suspicion_score: u8,
        tls_signal: Option<&ClientHelloSignal>,
        fp_extras: &FpServerExtras<'_>,
    ) -> Option<Response<ProxyBody>> {
        if waf_cfg.mode != WafMode::Evilpot || is_path_exempt(path, &waf_cfg.exempt_paths) {
            return None;
        }
        let ep_engine = self.evilpot.engine().await?;
        if !EvilpotManager::has_triggered_traps(&ep_engine) {
            return None;
        }
        let ep_path = clamp_input_slice(path, MAX_EVILPOT_PATH_CHARS);
        let ep_query = query.map(|q| clamp_input_slice(q, MAX_EVILPOT_QUERY_CHARS));
        ep_engine.check_canary_trigger(client_ip, ep_path, ep_query, headers)?;

        let Some(permit) = self.evilpot.try_admit(client_ip) else {
            self.record_offense_and_maybe_alert(
                service_tag,
                host,
                client_ip,
                tls_signal.and_then(|s| s.fingerprint.as_deref()),
                ua_str,
                req_js_fp_hash,
                OffenseKind::VerifiedExploit,
                "evilpot:canary_flood",
                None,
                Some(OffenseRequest {
                    method: method_str,
                    path,
                }),
            )
            .await;
            return Some(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body("Forbidden"))
                    .unwrap(),
            );
        };
        let outcome = match tokio::time::timeout(
            EVILPOT_HANDLE_TIMEOUT,
            ep_engine.handle_canary_if_present(client_ip, method_str, ep_path, ep_query, headers),
        )
        .await
        {
            Ok(Some(o)) => o,
            _ => return None,
        };

        let status_lbl = verification_status_label(outcome.session.status);
        if let Some(suppressed) = self
            .logger
            .should_log_warn(&format!("ep:canary:{client_ip}"))
        {
            warn!(
                node = %self.node_tag,
                service = %service_tag,
                host = %host,
                client = %client_ip,
                ray_id = %ray_id,
                status = status_lbl,
                canary_triggers = outcome.session.canary_triggers,
                persona = %outcome.session.persona_hostname,
                suppressed,
                "evilpot canary triggered — verified active exploit"
            );
        }
        if self
            .evilpot
            .should_emit_alert(client_ip, outcome.session.status)
        {
            self.logger
                .emit_alert(
                    "critical",
                    format!(
                        "Evilpot VerifiedExploit (canary replay) from {} on {} [service={}, triggers={}]",
                        client_ip, host, service_tag, outcome.session.canary_triggers
                    ),
                )
                .await;
        }
        // Canary replay is 100% confirmed active exploitation: let this final trap response
        // return to waste attacker time, while immediately banning IP & fingerprints for all
        // subsequent requests!
        self.record_offense_and_maybe_alert(
            service_tag,
            host,
            client_ip,
            tls_signal.and_then(|s| s.fingerprint.as_deref()),
            ua_str,
            req_js_fp_hash,
            OffenseKind::VerifiedExploit,
            "evilpot:verified_exploit:canary",
            None,
            Some(OffenseRequest {
                method: method_str,
                path,
            }),
        )
        .await;
        let resp_status = outcome.response.status().as_u16();
        let tls_ja3 = tls_signal.and_then(|s| s.fingerprint.as_deref());
        self.logger
            .record_access_log(
                "ingress",
                service_tag,
                &client_ip.to_string(),
                resp_status,
                start.elapsed().as_secs_f64() * 1000.0,
                0,
                0,
                false,
                false,
                false,
                Some(format!("evilpot:{status_lbl}:canary")),
                Some(client_fp.device_type.to_string()),
                Some(client_fp.browser_family.to_string()),
                Some(client_fp.os_family.to_string()),
                false,
                AccessLogMeta {
                    ray_id: Some(ray_id),
                    method: Some(method_str),
                    host: Some(host),
                    path: Some(path),
                    query,
                    protocol: Some(protocol_str),
                    scheme: Some(scheme_str),
                    user_agent: Some(ua_str),
                    referer: referer_opt,
                    action: Some("evilpot_canary"),
                    cache_status: None,
                    tls_ja3,
                    waf_rule_id: None,
                    waf_category: Some("canary"),
                    suspicion_score: Some(suspicion_score),
                    client_country: fp_extras.geo_country,
                    ..Default::default()
                },
            )
            .await;
        self.logger
            .record_fingerprint_with_extras(
                service_tag,
                host,
                &client_ip.to_string(),
                fallback_fp_hash,
                false,
                "none",
                ua_str,
                al_str,
                client_fp.device_type,
                client_fp.browser_family,
                client_fp.os_family,
                client_fp.is_bot,
                false,
                suspicion_score,
                tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                fp_extras.clone(),
                None,
                1,
                1,
                0,
            )
            .await;
        let sess_info = session_report_to_info(&self.node_tag, &outcome.session);
        let ev_info = trap_outcome_to_event_info(
            &self.node_tag,
            &outcome.session,
            &outcome.verdict,
            &format!("{method_str} {path}"),
        );
        self.logger
            .record_evilpot_interaction(sess_info, ev_info)
            .await;
        let ban_hook = TarpitBanHook {
            engine: ep_engine,
            auto_ban: Arc::clone(&self.auto_ban),
            abuseipdb: Arc::clone(&self.abuseipdb),
            logger: Arc::clone(&self.logger),
            node_tag: self.node_tag.clone(),
            service_tag: service_tag.to_string(),
            host: host.to_string(),
            method: method_str.to_string(),
            path: path.to_string(),
            ban_file: self.bans_file_path(),
            client_ip,
            tls_ja3: tls_signal.and_then(|s| s.fingerprint.clone()),
            user_agent: ua_str.to_string(),
            js_fp_hash: req_js_fp_hash.map(str::to_string),
        };
        Some(into_proxy_response_with_ban_hook(
            outcome.response,
            Some(permit),
            Some(ban_hook),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn divert_to_evilpot(
        &self,
        cfg: &IngressConfig,
        service_tag: &str,
        host: &str,
        path: &str,
        query: Option<&str>,
        method_str: &str,
        headers: &HeaderMap,
        client_ip: IpAddr,
        ray_id: &str,
        start: Instant,
        client_fp: &ClientFingerprint,
        fallback_fp_hash: &str,
        req_js_fp_hash: Option<&str>,
        ua_str: &str,
        al_str: &str,
        suspicion_score: u8,
        tls_signal: Option<&ClientHelloSignal>,
        fp_extras: &FpServerExtras<'_>,
        log_ctx: &RequestLogCtx<'_>,
        action: &'static str,
        finding: WafFinding,
        intercept_errors: bool,
        browser_nav: bool,
    ) -> Response<ProxyBody> {
        let payload_sig = waf_payload_signature(&finding);
        if action == "evilpot" && finding.location != "abuseipdb" {
            let verdict = self.evilpot.classify_payload_repeat(
                client_ip,
                payload_sig,
                cfg.evilpot.identical_payload_decoy_hits,
                cfg.evilpot.multi_step_min_distinct_requests,
            );
            // A client that was already told "blocked, here is your Ray ID" and came back with a
            // different payload read the decoy: ban it before answering.
            if let PayloadRepeatVerdict::PayloadSwitched { switches } = verdict {
                let reason = format!("evilpot:payload_switch:{}", finding.category);
                if let Some(suppressed) = self
                    .logger
                    .should_log_warn(&format!("ep:switch:{}:{}", client_ip, finding.category))
                {
                    warn!(
                        node = %self.node_tag,
                        service = %service_tag,
                        host = %host,
                        client = %client_ip,
                        ray_id = %ray_id,
                        category = finding.category,
                        location = finding.location,
                        switches,
                        suppressed,
                        "client switched payload after a Ray-ID 403 in evilpot mode — banning"
                    );
                }
                self.record_offense_and_maybe_alert(
                    service_tag,
                    host,
                    client_ip,
                    log_ctx.tls_ja3,
                    ua_str,
                    req_js_fp_hash,
                    OffenseKind::PayloadSwitchAfterDecoy { switches },
                    &reason,
                    Some(payload_sig),
                    Some(OffenseRequest {
                        method: method_str,
                        path,
                    }),
                )
                .await;
            }
            if verdict != PayloadRepeatVerdict::ServeDecoy {
                // Same payload over and over, or too many distinct payloads: stop feeding the
                // decoy and answer 403 + Ray ID so a user who tripped a false positive can quote
                // it to an administrator.
                let reason = match verdict {
                    PayloadRepeatVerdict::PayloadSwitched { .. } => {
                        format!("evilpot:payload_switch:{}", finding.category)
                    }
                    _ => format!("evilpot:repeat_ray_403:{}", finding.category),
                };
                if let Some(suppressed) = self
                    .logger
                    .should_log_warn(&format!("ep:ray403:{}:{}", client_ip, finding.category))
                {
                    warn!(
                        node = %self.node_tag,
                        service = %service_tag,
                        host = %host,
                        client = %client_ip,
                        ray_id = %ray_id,
                        category = finding.category,
                        location = finding.location,
                        verdict = ?verdict,
                        suppressed,
                        "blocked payload repeat in evilpot mode — returning 403 with ray_id instead of the decoy"
                    );
                }
                self.logger
                    .record_access_log(
                        "ingress",
                        service_tag,
                        &client_ip.to_string(),
                        403,
                        start.elapsed().as_secs_f64() * 1000.0,
                        0,
                        0,
                        false,
                        false,
                        false,
                        Some(reason),
                        Some(client_fp.device_type.to_string()),
                        Some(client_fp.browser_family.to_string()),
                        Some(client_fp.os_family.to_string()),
                        false,
                        log_ctx.meta("waf_block", None, finding.rule_id, Some(finding.category)),
                    )
                    .await;
                return build_waf_block_response(
                    &finding,
                    intercept_errors,
                    browser_nav,
                    ray_id,
                    cfg.resolved_pages.error.as_deref(),
                    accept_encoding(headers),
                );
            }
        }
        let Some(permit) = self.evilpot.try_admit(client_ip) else {
            let reason = format!("evilpot:flood:{}", finding.category);
            self.record_offense_and_maybe_alert(
                service_tag,
                host,
                client_ip,
                log_ctx.tls_ja3,
                ua_str,
                req_js_fp_hash,
                OffenseKind::EvilpotFlood,
                &reason,
                None,
                Some(OffenseRequest {
                    method: method_str,
                    path,
                }),
            )
            .await;
            self.logger
                .record_access_log(
                    "ingress",
                    service_tag,
                    &client_ip.to_string(),
                    403,
                    start.elapsed().as_secs_f64() * 1000.0,
                    0,
                    0,
                    false,
                    false,
                    false,
                    Some(reason),
                    Some(client_fp.device_type.to_string()),
                    Some(client_fp.browser_family.to_string()),
                    Some(client_fp.os_family.to_string()),
                    false,
                    log_ctx.meta("waf_block", None, finding.rule_id, Some(finding.category)),
                )
                .await;
            return build_waf_block_response(
                &finding,
                false,
                false,
                ray_id,
                None,
                accept_encoding(headers),
            );
        };
        let ep_engine = self
            .evilpot
            .get_or_init(&cfg.evilpot, &cfg.server_header)
            .await;
        let ep_path = clamp_input_slice(path, MAX_EVILPOT_PATH_CHARS);
        let ep_query = query.map(|q| clamp_input_slice(q, MAX_EVILPOT_QUERY_CHARS));
        let signal = build_attack_signal(&finding, ep_query.or(Some(ep_path)));
        let Ok(outcome) = tokio::time::timeout(
            EVILPOT_HANDLE_TIMEOUT,
            ep_engine.handle_attack(client_ip, method_str, ep_path, ep_query, headers, signal),
        )
        .await
        else {
            self.logger
                .record_access_log(
                    "ingress",
                    service_tag,
                    &client_ip.to_string(),
                    403,
                    start.elapsed().as_secs_f64() * 1000.0,
                    0,
                    0,
                    false,
                    false,
                    false,
                    Some(format!("evilpot:timeout:{}", finding.category)),
                    Some(client_fp.device_type.to_string()),
                    Some(client_fp.browser_family.to_string()),
                    Some(client_fp.os_family.to_string()),
                    false,
                    log_ctx.meta("waf_block", None, finding.rule_id, Some(finding.category)),
                )
                .await;
            return build_waf_block_response(
                &finding,
                false,
                false,
                ray_id,
                None,
                accept_encoding(headers),
            );
        };
        let status_lbl = verification_status_label(outcome.session.status);
        if let Some(suppressed) = self
            .logger
            .should_log_warn(&format!("ep:divert:{}:{}", client_ip, finding.category))
        {
            warn!(
                node = %self.node_tag,
                service = %service_tag,
                host = %host,
                client = %client_ip,
                ray_id = %ray_id,
                mode = action,
                category = finding.category,
                location = finding.location,
                confidence = finding.confidence,
                verification_status = status_lbl,
                persona = %outcome.session.persona_hostname,
                trapped_reqs = outcome.session.total_trapped_requests,
                sqli_probes = outcome.session.sqli_probes,
                rce_cmds = outcome.session.rce_commands_executed.len(),
                iocs = ?outcome.session.captured_iocs,
                suppressed,
                "security diverted request into evilpot honeypot"
            );
        }
        if self
            .evilpot
            .should_emit_alert(client_ip, outcome.session.status)
        {
            match outcome.session.status {
                ExploitVerificationStatus::VerifiedExploit => {
                    self.logger
                        .emit_alert(
                            "critical",
                            format!(
                                "Evilpot VerifiedExploit ({}) from {} on {} [service={}, reqs={}, iocs={}]",
                                finding.category,
                                client_ip,
                                host,
                                service_tag,
                                outcome.session.total_trapped_requests,
                                outcome.session.captured_iocs.len(),
                            ),
                        )
                        .await;
                }
                ExploitVerificationStatus::MultiStepExploitation => {
                    self.logger
                        .emit_alert(
                            "warning",
                            format!(
                                "Evilpot MultiStepExploitation ({}) from {} on {} [service={}, reqs={}, sqli_pos={}]",
                                finding.category,
                                client_ip,
                                host,
                                service_tag,
                                outcome.session.total_trapped_requests,
                                outcome.session.sqli_distinct_positions,
                            ),
                        )
                        .await;
                }
                ExploitVerificationStatus::Probing => {}
            }
        }
        let (offense_kind, offense_payload_hash) = match outcome.session.status {
            ExploitVerificationStatus::VerifiedExploit => (OffenseKind::VerifiedExploit, None),
            ExploitVerificationStatus::MultiStepExploitation => (
                OffenseKind::MultiStepExploitation {
                    trapped_requests: outcome.session.total_trapped_requests,
                },
                None,
            ),
            ExploitVerificationStatus::Probing => {
                let kind = if finding.category == "scanner" || client_fp.is_scanner {
                    OffenseKind::AttackScannerProbe
                } else {
                    OffenseKind::WafAttackProbe
                };
                (kind, Some(payload_sig))
            }
        };
        let ban_reason = format!("evilpot:{status_lbl}:{}", finding.category);
        self.record_offense_and_maybe_alert(
            service_tag,
            host,
            client_ip,
            log_ctx.tls_ja3,
            ua_str,
            req_js_fp_hash,
            offense_kind,
            &ban_reason,
            offense_payload_hash,
            Some(OffenseRequest {
                method: method_str,
                path,
            }),
        )
        .await;
        let resp_status = outcome.response.status().as_u16();
        self.logger
            .record_access_log(
                "ingress",
                service_tag,
                &client_ip.to_string(),
                resp_status,
                start.elapsed().as_secs_f64() * 1000.0,
                0,
                0,
                false,
                false,
                false,
                Some(ban_reason),
                Some(client_fp.device_type.to_string()),
                Some(client_fp.browser_family.to_string()),
                Some(client_fp.os_family.to_string()),
                false,
                log_ctx.meta(action, None, finding.rule_id, Some(finding.category)),
            )
            .await;
        self.logger
            .record_fingerprint_with_extras(
                service_tag,
                host,
                &client_ip.to_string(),
                fallback_fp_hash,
                false,
                "none",
                ua_str,
                al_str,
                client_fp.device_type,
                client_fp.browser_family,
                client_fp.os_family,
                client_fp.is_bot,
                false,
                suspicion_score,
                tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                fp_extras.clone(),
                None,
                1,
                1,
                0,
            )
            .await;
        let sess_info = session_report_to_info(&self.node_tag, &outcome.session);
        let ev_info = trap_outcome_to_event_info(
            &self.node_tag,
            &outcome.session,
            &outcome.verdict,
            &format!("{method_str} {path}"),
        );
        self.logger
            .record_evilpot_interaction(sess_info, ev_info)
            .await;
        let ban_hook = if outcome.session.status == ExploitVerificationStatus::VerifiedExploit {
            None
        } else {
            Some(TarpitBanHook {
                engine: ep_engine,
                auto_ban: Arc::clone(&self.auto_ban),
                abuseipdb: Arc::clone(&self.abuseipdb),
                logger: Arc::clone(&self.logger),
                node_tag: self.node_tag.clone(),
                service_tag: service_tag.to_string(),
                host: host.to_string(),
                method: method_str.to_string(),
                path: path.to_string(),
                ban_file: self.bans_file_path(),
                client_ip,
                tls_ja3: log_ctx.tls_ja3.map(str::to_string),
                user_agent: ua_str.to_string(),
                js_fp_hash: req_js_fp_hash.map(str::to_string),
            })
        };
        into_proxy_response_with_ban_hook(outcome.response, Some(permit), ban_hook)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_request_inner(
        &self,
        req: Request<ProxyBody>,
        peer_addr: SocketAddr,
        is_tls: bool,
        redirect_https: bool,
        auth_sni: Option<&str>,
        tls_signal: Option<&ClientHelloSignal>,
        cfg: &IngressConfig,
        cache_generation: u64,
        conn_permits: Option<Arc<ConnPermits>>,
        h3_enabled: bool,
    ) -> Response<ProxyBody> {
        let start = Instant::now();
        #[cfg(feature = "bench-timing")]
        let bench_trace = req.headers().contains_key(exposure_core::bench_timing::BENCH_TRACE_HEADER);
        #[cfg(feature = "bench-timing")]
        let mut bench_timer = exposure_core::bench_timing::StageTimer::new(bench_trace);
        let ray_id: String = fast_ray_id();

        // Reject requests where HTTP Host header and URI :authority disagree (prevents vhost confusion)
        let host = match extract_and_validate_host(&req, auth_sni) {
            Ok(h) => h,
            Err(msg) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(full_body(msg))
                    .unwrap();
            }
        };
        // Prevent TLS domain fronting / vhost confusion: when SNI is present, the HTTP Host
        // must identify the same host that the TLS certificate was selected for.
        if is_tls {
            if let Some(sni) = auth_sni {
                let h = normalize_host(&host);
                let s = normalize_host(sni);
                if !h.is_empty() && !s.is_empty() && h != s {
                    return Response::builder()
                        .status(StatusCode::MISDIRECTED_REQUEST)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(full_body("421 Misdirected Request"))
                        .unwrap();
                }
            }
        }

        let path = req.uri().path().to_string();
        let query_opt = req.uri().query().map(str::to_string);
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        let method_str = req.method().as_str().to_string();
        let is_upgrade_hdr =
            req.version() != Version::HTTP_3 && req.headers().contains_key(header::UPGRADE);
        let protocol_str = if is_upgrade_hdr {
            "WS"
        } else if req.version() == Version::HTTP_3 {
            "HTTP/3"
        } else if req.version() == Version::HTTP_2 {
            "HTTP/2"
        } else {
            "HTTP/1.1"
        };
        let scheme_str = if is_tls { "https" } else { "http" };
        let client_ip = canonical_ip(peer_addr.ip());
        // Fully exempt client (own NAT / office / monitoring range): bypass every edge security
        // subsystem — WAF, Evilpot, antibot challenge, rate limiting, GeoIP, auto-ban and
        // AbuseIPDB lookup/reporting. Ordinary access logging is still emitted.
        let is_exempt = self.auto_ban.is_ip_exempt(client_ip);
        let tls_ja3 = tls_signal.and_then(|s| s.fingerprint.as_deref());
        // Captured once, before `req` is moved into a forwarder, so intercept pages can be gzipped.
        let accept_enc = req
            .headers()
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let ua_str = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let al_str = req
            .headers()
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let referer_opt = req
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let is_cdn_cgi = path == "/cdn-cgi" || path.starts_with("/cdn-cgi/");

        // Resolve matched route early (pure in-memory O(rules)) so we can check AutoBan
        // BEFORE spending AbuseIPDB API quota, WAF CPU, or Evilpot slots.
        let pre_matched_rule = if is_cdn_cgi {
            None
        } else {
            match_ingress_rule(&cfg.rules, &host, &path, client_ip, auth_sni).cloned()
        };
        let pre_antibot = pre_matched_rule
            .as_ref()
            .and_then(|r| r.antibot.as_deref())
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .and_then(|a| cfg.antibot_sets.get(a));
        let pre_verified_fp = self.antibot.verified_fp_info(
            pre_antibot,
            &cfg.clearance_secret,
            &host,
            client_ip,
            req.headers(),
        );
        let req_js_fp_hash = pre_verified_fp.as_ref().map(|(h, _, _)| h.clone());

        #[cfg(feature = "bench-timing")]
        { bench_timer.data.route_us = bench_timer.step_us(); }
        // Zero-cost early rejection for confirmed-banned IPs, JS fingerprints, and attacker-exclusive
        // composite TLS+UA fingerprints (catches keep-alive connections and rotating-IP attackers).
        if !is_exempt {
            if let Some(ban_hit) =
                self.auto_ban
                    .check_request(client_ip, tls_ja3, &ua_str, req_js_fp_hash.as_deref())
            {
                let svc_tag = pre_matched_rule
                    .as_ref()
                    .map(|r| r.service_tag.as_str())
                    .unwrap_or(if is_cdn_cgi { "_cdn_cgi" } else { "_banned" });
                self.logger
                    .record_access_log(
                        "ingress",
                        svc_tag,
                        &client_ip.to_string(),
                        403,
                        start.elapsed().as_secs_f64() * 1000.0,
                        0,
                        0,
                        false,
                        false,
                        false,
                        Some(format!(
                            "autoban:{}:{}",
                            ban_hit.kind.as_str(),
                            ban_hit.reason
                        )),
                        None,
                        None,
                        None,
                        false,
                        AccessLogMeta {
                            ray_id: Some(&ray_id),
                            method: Some(&method_str),
                            host: Some(&host),
                            path: Some(&path),
                            query: query_opt.as_deref(),
                            protocol: Some(protocol_str),
                            scheme: Some(scheme_str),
                            user_agent: Some(&ua_str),
                            referer: referer_opt.as_deref(),
                            action: Some("autoban"),
                            cache_status: None,
                            tls_ja3,
                            waf_rule_id: None,
                            waf_category: None,
                            suspicion_score: None,
                            client_country: None,
                            ..Default::default()
                        },
                    )
                    .await;
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONNECTION, "close")
                    .header(RAY_ID_HEADER, &ray_id)
                    .body(full_body("Forbidden"))
                    .unwrap();
            }
        }

        if redirect_https && !is_tls && !host.is_empty() {
            if !cfg.rules.is_empty() && !any_rule_matches_host(&cfg.rules, &host) {
                return Response::builder()
                    .status(StatusCode::MISDIRECTED_REQUEST)
                    .body(full_body("421 Misdirected Request"))
                    .unwrap();
            }
            let clean_host = host.strip_suffix(":80").unwrap_or(&host);
            let location = format!("https://{clean_host}{path_and_query}");
            if let Ok(hv) = HeaderValue::from_str(&location) {
                return Response::builder()
                    .status(StatusCode::PERMANENT_REDIRECT)
                    .header(header::LOCATION, hv)
                    .body(full_body(""))
                    .unwrap();
            }
        }

        // Local synchronous O(log N) GeoIP resolution (~50ns, zero network call)
        let local_geo = self.geoip.lookup(client_ip);
        let local_country = local_geo.as_ref().map(|g| g.country_str().to_string());
        let local_continent = local_geo.as_ref().map(|g| g.continent);

        // Proactively look up client IP reputation (cache hit -> immediate, miss -> AbuseIPDB v2 API)
        // for non-banned public IPs, with background backfill when upstream API exceeds wait budget.
        // When `lookup_wait_ms == 0` and `high_risk_action` is enforcing, apply a bounded smart wait
        // (500ms) only when the request already looks suspicious (`pre_abuse_score >= 25`) so
        // suspicious cold-cache IPs are enforced on request #1 while clean browsers pay 0ms.
        let abuse_enabled =
            !is_exempt && cfg.abuseipdb.enabled && !cfg.abuseipdb.api_key.trim().is_empty();
        let abuse_rep = if abuse_enabled {
            let wait_override_ms = if cfg.abuseipdb.lookup_wait_ms > 0 {
                Some(cfg.abuseipdb.lookup_wait_ms)
            } else if matches!(
                cfg.abuseipdb.high_risk_action,
                AbuseIpDbAction::Block | AbuseIpDbAction::Challenge | AbuseIpDbAction::Evilpot
            ) {
                let pre_abuse_score = compute_server_suspicion_score_for_mode(
                    req.headers(),
                    tls_signal,
                    None,
                    false,
                );
                Some(if pre_abuse_score >= 25 { 500 } else { 0 })
            } else {
                Some(0)
            };
            let logger_bf = Arc::clone(&self.logger);
            let ip_str_bf = client_ip.to_string();
            self.abuseipdb
                .lookup_with_backfill_wait(client_ip, wait_override_ms, move |rep| async move {
                    logger_bf
                        .backfill_abuse_report(
                            &ip_str_bf,
                            rep.abuse_confidence_score,
                            rep.country_code.as_deref(),
                            rep.isp.as_deref(),
                            rep.is_tor,
                        )
                        .await;
                })
                .await
        } else {
            None
        };
        let abuse_score = abuse_rep.as_ref().map(|r| r.abuse_confidence_score);
        let abuse_lookup_pending = abuse_enabled && abuse_score.is_none();
        let fp_extras = FpServerExtras {
            tls_ja3,
            tls_grease: tls_signal.map(|s| s.has_grease).unwrap_or(false),
            quic_fp: tls_signal.and_then(|s| s.quic_fingerprint.as_deref()),
            tls_alpn_h3: tls_signal.map(|s| s.alpn_h3).unwrap_or(false),
            abuse_score,
            abuse_country: abuse_rep.as_ref().and_then(|r| r.country_code.as_deref()),
            abuse_isp: abuse_rep.as_ref().and_then(|r| r.isp.as_deref()),
            abuse_is_tor: abuse_rep.as_ref().map(|r| r.is_tor).unwrap_or(false),
            geo_country: local_country.as_deref(),
            geo_continent: local_continent,
        };

        // Built-in `/cdn-cgi` or `/cdn-cgi/*` PoW challenge endpoints (never matches `/cdn-cgi-foo`).
        // ALWAYS handled locally, including for exempt clients: `/cdn-cgi/` is a reserved edge-only
        // prefix that no origin implements, so forwarding it upstream (the previous behaviour for
        // exempt IPs) returned 404 for `/cdn-cgi/fp.js` and silently disabled passive fingerprinting
        // for exactly the networks we operate. Exemption only suppresses mitigation below.
        if is_cdn_cgi {
            let method = req.method().clone();
            // Only configured trusted upstream proxies may supply forwarding headers for the
            // antibot transport-consistency checks; untrusted client values are stripped.
            let mut headers = req.headers().clone();
            let trusted_proxy = cfg
                .trusted_proxy_ips
                .iter()
                .any(|ip| canonical_ip(*ip) == client_ip);
            if !trusted_proxy {
                for h in [
                    "x-forwarded-for",
                    "x-real-ip",
                    "forwarded",
                    "true-client-ip",
                    "cf-connecting-ip",
                    "x-forwarded-host",
                    "x-forwarded-port",
                    "x-original-url",
                    "x-rewrite-url",
                    "cf-ray",
                    "via",
                ] {
                    headers.remove(h);
                }
            }
            let query_redirect = req
                .uri()
                .query()
                .and_then(|q| extract_query_param(q, "redirect"))
                .map(|r| sanitize_redirect(&r));

            // Only read a body for the two JSON POST endpoints, with a bounded timeout.
            let needs_body = method == http::Method::POST
                && matches!(path.as_str(), "/cdn-cgi/verify" | "/cdn-cgi/fp-report");
            let body_bytes = if needs_body {
                match tokio::time::timeout(
                    Duration::from_secs(5),
                    Limited::new(req.into_body(), MAX_CDN_CGI_BODY_BYTES).collect(),
                )
                .await
                {
                    Ok(Ok(c)) => c.to_bytes(),
                    Ok(Err(_)) => {
                        return Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .body(full_body("Payload Too Large"))
                            .unwrap();
                    }
                    Err(_) => {
                        return Response::builder()
                            .status(StatusCode::REQUEST_TIMEOUT)
                            .header(header::CACHE_CONTROL, "no-store")
                            .body(full_body("Request Timeout"))
                            .unwrap();
                    }
                }
            } else {
                Bytes::new()
            };

            // Resolve the target route's decoupled policies (respects `url_prefix`-scoped rules!)
            let body_redirect = if method == http::Method::POST && path == "/cdn-cgi/verify" {
                serde_json::from_slice::<serde_json::Value>(&body_bytes)
                    .ok()
                    .and_then(|v| {
                        v.get("redirect")
                            .and_then(|r| r.as_str())
                            .map(sanitize_redirect)
                    })
            } else {
                None
            };
            let target_path = body_redirect
                .or(query_redirect)
                .unwrap_or_else(|| "/".to_string());
            let target_path_only = target_path.split('?').next().unwrap_or("/");

            let matched_rule =
                match_ingress_rule(&cfg.rules, &host, target_path_only, client_ip, auth_sni)
                    .or_else(|| match_ingress_rule(&cfg.rules, &host, "/", client_ip, auth_sni));
            if matched_rule.is_none()
                && !cfg.rules.is_empty()
                && !any_rule_matches_host(&cfg.rules, &host)
            {
                return Response::builder()
                    .status(StatusCode::MISDIRECTED_REQUEST)
                    .body(full_body("421 Misdirected Request"))
                    .unwrap();
            }
            let cdn_antibot = matched_rule
                .and_then(|r| r.antibot.as_deref())
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .and_then(|k| cfg.antibot_sets.get(k));
            let cdn_geo = matched_rule
                .and_then(|r| r.geo.as_deref())
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .and_then(|k| cfg.geo_sets.get(k));
            let cdn_bucket = matched_rule
                .and_then(|r| r.bucket.as_deref())
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .and_then(|k| cfg.rate_limit_buckets.get(k).map(|b| (k, b)));

            // Enforce Geo block policy on `/cdn-cgi/*`, and block PoW endpoints once the route bucket enters degraded mode.
            // Exempt clients are only ever served the built-in assets/PoW payloads here — never blocked, geo-fenced or throttled.
            if !is_exempt {
                if let Some(gp) = cdn_geo.filter(|gp| gp.enabled) {
                    if let GeoDecision::Block { .. } = evaluate_geo_policy(
                        gp,
                        local_geo.as_ref(),
                        !is_public_routable_ip(client_ip),
                    ) {
                        return Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(RAY_ID_HEADER, &ray_id)
                            .body(full_body("Access Denied by Region Policy"))
                            .unwrap();
                    }
                }
                if let Some((bname, bdef)) = cdn_bucket {
                    if let Some(retry_after_secs) =
                        self.rate_limiter.is_bucket_degraded(bname, bdef, client_ip)
                    {
                        return build_rate_limit_response(
                            retry_after_secs,
                            false,
                            false,
                            &ray_id,
                            cfg.resolved_pages.error.as_deref(),
                            accept_encoding(&headers),
                        );
                    }
                }
            }

            let (g_resp, verified_fp_sub) = self.antibot.handle_cdn_cgi_with_pages(
                &method,
                &path,
                &body_bytes,
                &headers,
                &host,
                client_ip,
                is_tls,
                h3_enabled,
                tls_signal,
                cdn_antibot,
                &cfg.clearance_secret,
                cfg.effective_js_fp_ttl_secs(),
                Some(&cfg.resolved_pages),
                is_exempt,
            );

            let passed = path == "/cdn-cgi/verify" && g_resp.status == StatusCode::OK;
            let verify_rejected = path == "/cdn-cgi/verify" && g_resp.record_verify_offense;
            let cfp_cls = crate::antibot::classify_client(&headers);
            let score = compute_suspicion_score(&headers, tls_signal);

            if verify_rejected && !is_exempt {
                let svc_tag = matched_rule
                    .map(|r| r.service_tag.as_str())
                    .unwrap_or("_cdn_cgi");
                self.record_offense_and_maybe_alert(
                    svc_tag,
                    &host,
                    client_ip,
                    tls_ja3,
                    &ua_str,
                    req_js_fp_hash.as_deref(),
                    OffenseKind::HeadlessOrVerifyAbuse,
                    "guard:pow_verify_rejected",
                    None,
                    Some(OffenseRequest {
                        method: &method_str,
                        path: &path,
                    }),
                )
                .await;
            }

            if let Some(sub) = verified_fp_sub {
                let svc_tag = sub
                    .service_tag
                    .as_deref()
                    .or_else(|| matched_rule.map(|r| r.service_tag.as_str()))
                    .unwrap_or("_cdn_cgi");
                if sub.is_headless && !is_exempt {
                    self.record_offense_and_maybe_alert(
                        svc_tag,
                        &host,
                        client_ip,
                        tls_ja3,
                        &ua_str,
                        Some(&sub.fp_hash),
                        OffenseKind::HeadlessOrVerifyAbuse,
                        "guard:headless_fp_detected",
                        None,
                        Some(OffenseRequest {
                            method: &method_str,
                            path: &path,
                        }),
                    )
                    .await;
                }
                self.logger
                    .record_fingerprint_with_extras(
                        svc_tag,
                        &host,
                        &client_ip.to_string(),
                        &sub.fp_hash,
                        true,
                        sub.fp_source,
                        &ua_str,
                        &al_str,
                        cfp_cls.device_type,
                        cfp_cls.browser_family,
                        cfp_cls.os_family,
                        cfp_cls.is_bot,
                        sub.is_headless,
                        score,
                        tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                        tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                        fp_extras.clone(),
                        Some(sub.js_fp),
                        if sub.fp_source == "pow" { 1 } else { 0 },
                        0,
                        0,
                    )
                    .await;
            }

            if passed {
                let svc_tag = matched_rule
                    .map(|r| r.service_tag.as_str())
                    .unwrap_or("_cdn_cgi");
                self.logger
                    .record_access_log(
                        "ingress",
                        svc_tag,
                        &client_ip.to_string(),
                        200,
                        start.elapsed().as_secs_f64() * 1000.0,
                        0,
                        g_resp.body.len() as u64,
                        false,
                        false,
                        true,
                        None,
                        Some(cfp_cls.device_type.to_string()),
                        Some(cfp_cls.browser_family.to_string()),
                        Some(cfp_cls.os_family.to_string()),
                        true,
                        AccessLogMeta {
                            ray_id: Some(&ray_id),
                            method: Some(&method_str),
                            host: Some(&host),
                            path: Some(&path),
                            query: query_opt.as_deref(),
                            protocol: Some(protocol_str),
                            scheme: Some(scheme_str),
                            user_agent: Some(&ua_str),
                            referer: referer_opt.as_deref(),
                            action: Some("challenge_pass"),
                            cache_status: None,
                            tls_ja3,
                            waf_rule_id: None,
                            waf_category: None,
                            suspicion_score: Some(score),
                            client_country: local_country.as_deref(),
                            ..Default::default()
                        },
                    )
                    .await;
            }

            let mut rb = Response::builder()
                .status(g_resp.status)
                .header(header::CONTENT_TYPE, g_resp.content_type)
                .header(RAY_ID_HEADER, &ray_id);
            for (k, v) in g_resp.extra_headers {
                rb = rb.header(k, v);
            }
            return rb.body(full_body(g_resp.body)).unwrap();
        }

        // Identify service and next hop via local rules (reusing early match)
        let rule = match pre_matched_rule {
            Some(r) => r,
            None => {
                let cfp = crate::antibot::classify_client(req.headers());
                let susp = compute_server_suspicion_score_for_mode(
                    req.headers(),
                    tls_signal,
                    abuse_score,
                    false,
                );
                let unmatched_status =
                    if !cfg.rules.is_empty() && !any_rule_matches_host(&cfg.rules, &host) {
                        StatusCode::MISDIRECTED_REQUEST
                    } else {
                        StatusCode::NOT_FOUND
                    };
                self.logger
                    .record_access_log(
                        "ingress",
                        "_unmatched",
                        &client_ip.to_string(),
                        unmatched_status.as_u16(),
                        start.elapsed().as_secs_f64() * 1000.0,
                        0,
                        0,
                        false,
                        false,
                        false,
                        None,
                        Some(cfp.device_type.to_string()),
                        Some(cfp.browser_family.to_string()),
                        Some(cfp.os_family.to_string()),
                        false,
                        AccessLogMeta {
                            ray_id: Some(&ray_id),
                            method: Some(&method_str),
                            host: Some(&host),
                            path: Some(&path),
                            query: query_opt.as_deref(),
                            protocol: Some(protocol_str),
                            scheme: Some(scheme_str),
                            user_agent: Some(&ua_str),
                            referer: referer_opt.as_deref(),
                            action: Some("unmatched"),
                            cache_status: None,
                            tls_ja3,
                            waf_rule_id: None,
                            waf_category: None,
                            suspicion_score: Some(susp),
                            client_country: local_country.as_deref(),
                            ..Default::default()
                        },
                    )
                    .await;
                if abuse_rep.is_some() {
                    let fph = short_sha256_hex(&format!("ua|{ua_str}|{al_str}"));
                    self.logger
                        .record_fingerprint_with_extras(
                            "_unmatched",
                            &host,
                            &client_ip.to_string(),
                            &fph,
                            false,
                            "none",
                            &ua_str,
                            &al_str,
                            cfp.device_type,
                            cfp.browser_family,
                            cfp.os_family,
                            cfp.is_bot,
                            false,
                            susp,
                            tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                            tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                            fp_extras.clone(),
                            None,
                            1,
                            0,
                            0,
                        )
                        .await;
                }
                if unmatched_status == StatusCode::MISDIRECTED_REQUEST {
                    return Response::builder()
                        .status(StatusCode::MISDIRECTED_REQUEST)
                        .header(RAY_ID_HEADER, &ray_id)
                        .body(full_body("421 Misdirected Request"))
                        .unwrap();
                }
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(RAY_ID_HEADER, &ray_id)
                    .body(full_body("404 Not Found"))
                    .unwrap();
            }
        };

        let client_fp = crate::antibot::classify_client(req.headers());
        let fallback_fp_hash = short_sha256_hex(&format!("ua|{ua_str}|{al_str}"));

        // Helper closure to fail closed (503) if any rule references an undefined policy set.
        let mut config_error: Option<String> = None;
        let active_bucket = rule
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| match cfg.rate_limit_buckets.get(name) {
                Some(b) => Some((name, b)),
                None => {
                    config_error.get_or_insert_with(|| format!("undefined bucket: {name}"));
                    None
                }
            });
        let active_antibot = rule
            .antibot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| match cfg.antibot_sets.get(name) {
                Some(a) => Some(a),
                None => {
                    config_error.get_or_insert_with(|| format!("undefined antibot set: {name}"));
                    None
                }
            });
        let active_waf = rule
            .waf
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| match cfg.waf_sets.get(name) {
                Some(w) => Some(w),
                None => {
                    config_error.get_or_insert_with(|| format!("undefined waf set: {name}"));
                    None
                }
            });
        let active_geo = rule
            .geo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|name| match cfg.geo_sets.get(name) {
                Some(g) => Some(g),
                None => {
                    config_error.get_or_insert_with(|| format!("undefined geo set: {name}"));
                    None
                }
            });

        if let Some(err_msg) = config_error {
            warn!(
                node = %self.node_tag,
                service = %rule.service_tag,
                error = %err_msg,
                ray_id = %ray_id,
                "ingress rule references undefined security policy; failing closed"
            );
            self.logger
                .record_access_log(
                    "ingress",
                    &rule.service_tag,
                    &client_ip.to_string(),
                    503,
                    start.elapsed().as_secs_f64() * 1000.0,
                    0,
                    0,
                    false,
                    false,
                    false,
                    Some(err_msg),
                    Some(client_fp.device_type.to_string()),
                    Some(client_fp.browser_family.to_string()),
                    Some(client_fp.os_family.to_string()),
                    false,
                    AccessLogMeta {
                        ray_id: Some(&ray_id),
                        method: Some(&method_str),
                        host: Some(&host),
                        path: Some(&path),
                        query: query_opt.as_deref(),
                        protocol: Some(protocol_str),
                        scheme: Some(scheme_str),
                        user_agent: Some(&ua_str),
                        referer: referer_opt.as_deref(),
                        action: Some("config_error"),
                        cache_status: None,
                        tls_ja3,
                        waf_rule_id: None,
                        waf_category: None,
                        suspicion_score: None,
                        client_country: local_country.as_deref(),
                        ..Default::default()
                    },
                )
                .await;
            return build_ingress_5xx_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &ray_id,
                rule.effective_intercept_errors(),
                cfg.resolved_pages.error.as_deref(),
                &accept_enc,
            );
        }

        let mut suspicion_score = compute_server_suspicion_score_for_mode(
            req.headers(),
            tls_signal,
            abuse_score,
            active_antibot
                .map(|a| a.effective_browser_only())
                .unwrap_or(false),
        );
        let mut geo_score_boost: i16 = 0;
        let geo_eval = active_geo.filter(|gp| gp.enabled).and_then(|gp| {
            if is_exempt {
                return None;
            }
            Some(evaluate_geo_policy(
                gp,
                local_geo.as_ref(),
                !is_public_routable_ip(client_ip),
            ))
        });
        if let Some(ref gd) = geo_eval {
            let b = match gd {
                GeoDecision::Allow { suspicion_boost }
                | GeoDecision::Monitor {
                    suspicion_boost, ..
                }
                | GeoDecision::Challenge {
                    suspicion_boost, ..
                } => *suspicion_boost,
                GeoDecision::Block { .. } | GeoDecision::Evilpot { .. } => 0,
            };
            geo_score_boost = b;
            suspicion_score = (i32::from(suspicion_score) + i32::from(b)).clamp(0, 100) as u8;
        }
        let log_ctx = RequestLogCtx {
            ray_id: &ray_id,
            method: &method_str,
            host: &host,
            path: &path,
            query: query_opt.as_deref(),
            protocol: protocol_str,
            scheme: scheme_str,
            user_agent: &ua_str,
            referer: referer_opt.as_deref(),
            tls_ja3,
            suspicion_score: Some(suspicion_score),
            abuse_score,
            client_country: local_country.as_deref(),
        };

        // Phase A: Token-Bucket Rate Limiting (stops volumetric floods BEFORE Geo, WAF body buffering, or Antibot).
        if let Some((bucket_name, bucket_def)) = active_bucket.filter(|_| !is_exempt) {
            match self.rate_limiter.check(bucket_name, bucket_def, client_ip) {
                RateLimitDecision::Allow => {}
                RateLimitDecision::RateLimited {
                    retry_after_secs,
                    show_error_page,
                } => {
                    self.logger
                        .record_access_log(
                            "ingress",
                            &rule.service_tag,
                            &client_ip.to_string(),
                            429,
                            start.elapsed().as_secs_f64() * 1000.0,
                            0,
                            0,
                            true,
                            false,
                            false,
                            None,
                            Some(client_fp.device_type.to_string()),
                            Some(client_fp.browser_family.to_string()),
                            Some(client_fp.os_family.to_string()),
                            false,
                            log_ctx.meta("rate_limit", None, None, None),
                        )
                        .await;
                    self.logger
                        .record_fingerprint_with_extras(
                            &rule.service_tag,
                            &host,
                            &client_ip.to_string(),
                            &fallback_fp_hash,
                            false,
                            "none",
                            &ua_str,
                            &al_str,
                            client_fp.device_type,
                            client_fp.browser_family,
                            client_fp.os_family,
                            client_fp.is_bot,
                            false,
                            suspicion_score,
                            tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                            tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                            fp_extras.clone(),
                            None,
                            1,
                            0,
                            1,
                        )
                        .await;
                    return build_rate_limit_response(
                        retry_after_secs,
                        show_error_page,
                        rule.effective_intercept_errors(),
                        &ray_id,
                        cfg.resolved_pages.error.as_deref(),
                        &accept_enc,
                    );
                }
            }
        }

        // Phase A.5: Local Zero-Network GeoIP Region-Targeting Enforcement
        if let Some(gd) = geo_eval {
            match gd {
                GeoDecision::Allow { .. } => {}
                GeoDecision::Monitor { reason, .. } => {
                    if let Some(suppressed) = self
                        .logger
                        .should_log_warn(&format!("geo:mon:{}:{}", rule.service_tag, reason))
                    {
                        warn!(
                            node = %self.node_tag,
                            service = %rule.service_tag,
                            host = %host,
                            client = %client_ip,
                            country = local_country.as_deref().unwrap_or("XX"),
                            reason = %reason,
                            suppressed,
                            "geoip policy matched (monitor)"
                        );
                    }
                }
                GeoDecision::Block { reason } => {
                    self.logger
                        .record_access_log(
                            "ingress",
                            &rule.service_tag,
                            &client_ip.to_string(),
                            403,
                            start.elapsed().as_secs_f64() * 1000.0,
                            0,
                            0,
                            false,
                            false,
                            false,
                            Some(reason),
                            Some(client_fp.device_type.to_string()),
                            Some(client_fp.browser_family.to_string()),
                            Some(client_fp.os_family.to_string()),
                            false,
                            log_ctx.meta("geo_block", None, None, Some("geo-policy")),
                        )
                        .await;
                    self.logger
                        .record_fingerprint_with_extras(
                            &rule.service_tag,
                            &host,
                            &client_ip.to_string(),
                            &fallback_fp_hash,
                            false,
                            "none",
                            &ua_str,
                            &al_str,
                            client_fp.device_type,
                            client_fp.browser_family,
                            client_fp.os_family,
                            client_fp.is_bot,
                            false,
                            suspicion_score,
                            tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                            tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                            fp_extras.clone(),
                            None,
                            1,
                            1,
                            0,
                        )
                        .await;
                    return Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(RAY_ID_HEADER, &ray_id)
                        .body(full_body("Access Denied by Region Policy"))
                        .unwrap();
                }
                GeoDecision::Challenge { reason, .. } => {
                    let default_antibot = AntibotProfile::default();
                    let eff_antibot = active_antibot.unwrap_or(&default_antibot);
                    if !self.antibot.has_valid_clearance(
                        eff_antibot,
                        &cfg.clearance_secret,
                        &host,
                        client_ip,
                        req.headers(),
                    ) {
                        let is_nav = is_browser_navigation(req.method(), req.headers());
                        let challenge_status = if is_nav { 302 } else { 403 };
                        self.logger
                            .record_access_log(
                                "ingress",
                                &rule.service_tag,
                                &client_ip.to_string(),
                                challenge_status,
                                start.elapsed().as_secs_f64() * 1000.0,
                                0,
                                0,
                                false,
                                true,
                                false,
                                Some(reason),
                                Some(client_fp.device_type.to_string()),
                                Some(client_fp.browser_family.to_string()),
                                Some(client_fp.os_family.to_string()),
                                false,
                                log_ctx.meta("geo_challenge", None, None, Some("geo-policy")),
                            )
                            .await;
                        self.logger
                            .record_fingerprint_with_extras(
                                &rule.service_tag,
                                &host,
                                &client_ip.to_string(),
                                &fallback_fp_hash,
                                false,
                                "none",
                                &ua_str,
                                &al_str,
                                client_fp.device_type,
                                client_fp.browser_family,
                                client_fp.os_family,
                                client_fp.is_bot,
                                false,
                                suspicion_score,
                                tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                fp_extras.clone(),
                                None,
                                1,
                                1,
                                0,
                            )
                            .await;
                        if is_nav {
                            let location = format!(
                                "/cdn-cgi/?redirect={}",
                                crate::antibot::url_encode(&path_and_query)
                            );
                            return Response::builder()
                                .status(StatusCode::FOUND)
                                .header(header::LOCATION, location)
                                .header(header::CACHE_CONTROL, "no-store")
                                .header(RAY_ID_HEADER, &ray_id)
                                .body(full_body(""))
                                .unwrap();
                        }
                        return Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(RAY_ID_HEADER, &ray_id)
                            .body(full_body(
                                r#"{"error":"verification_required","reason":"geo_challenge"}"#,
                            ))
                            .unwrap();
                    }
                }
                GeoDecision::Evilpot { reason } => {
                    let finding = WafFinding {
                        category: "geo-policy",
                        location: "geoip",
                        confidence: 0.90,
                        reasons: vec!["geo-region-evilpot"],
                        matched_payload: Some(reason),
                        rule_id: None,
                        rule_msg: Some("Region Policy diverted request to Evilpot".into()),
                    };
                    return self
                        .divert_to_evilpot(
                            cfg,
                            &rule.service_tag,
                            &host,
                            &path,
                            query_opt.as_deref(),
                            &method_str,
                            req.headers(),
                            client_ip,
                            &ray_id,
                            start,
                            &client_fp,
                            &fallback_fp_hash,
                            req_js_fp_hash.as_deref(),
                            &ua_str,
                            &al_str,
                            suspicion_score,
                            tls_signal,
                            &fp_extras,
                            &log_ctx,
                            "geo_evilpot",
                            finding,
                            rule.effective_intercept_errors(),
                            is_browser_navigation(req.method(), req.headers()),
                        )
                        .await;
                }
            }
        }

        let is_upgrade =
            req.version() != Version::HTTP_3 && req.headers().contains_key(header::UPGRADE);
        let mut req = req;

        let mut waf_monitor_hit: Option<(Option<u32>, &'static str)> = None;

        // Phase B: Attack Identification -> Evilpot Time-Wasting -> Behavior Confirmation -> Auto-Ban!
        // Runs BEFORE Antibot Challenge/Reject so attack payloads & offensive scanners (including
        // non-browser tools like sqlmap/curl/python) are diverted into Evilpot to waste attacker time,
        // verify exploit intent, and auto-ban IP + fingerprints instead of getting an instant 403.
        if let Some(waf_cfg) = active_waf.filter(|w| !is_exempt && w.mode != WafMode::Off) {
            // 1. O(1) Canary Replay check (0-ns skip before any trap has fired)
                    if let Some(canary_resp) = self
                        .try_handle_evilpot_canary(
                            waf_cfg,
                            &rule.service_tag,
                            &host,
                            &path,
                            query_opt.as_deref(),
                            &method_str,
                            req.headers(),
                            client_ip,
                            &ray_id,
                            start,
                            &client_fp,
                            &fallback_fp_hash,
                            req_js_fp_hash.as_deref(),
                            &ua_str,
                            &al_str,
                            protocol_str,
                            scheme_str,
                            referer_opt.as_deref(),
                            suspicion_score,
                            tls_signal,
                            &fp_extras,
                        )
                        .await
                    {
                        return canary_resp;
                    }

                    #[cfg(feature = "bench-timing")]
                    { bench_timer.data.guard_us = bench_timer.step_us(); }
                    // 2. WAF inspection (pure linear-time OWASP CRS ruleset)
                    let crs_engine = Arc::clone(&*self.crs.read().await);
                    let mut verdict =
                        crs_engine.inspect_head(waf_cfg, &path, req.uri().query(), req.headers());
                    // 3. Unambiguous offensive vulnerability scanner UA (e.g. sqlmap, nikto, nuclei, ffuf)
                    if matches!(verdict, WafVerdict::Allow)
                        && client_fp.is_scanner
                        && !is_path_exempt(&path, &waf_cfg.exempt_paths)
                    {
                        let scanner_finding = WafFinding {
                            category: "scanner",
                            location: "header:user-agent",
                            confidence: 0.95,
                            reasons: vec!["offensive-scanner-user-agent"],
                            matched_payload: Some(ua_str.chars().take(256).collect()),
                            rule_id: None,
                            rule_msg: Some("Offensive vulnerability scanner User-Agent".into()),
                        };
                        verdict = match waf_cfg.mode {
                            WafMode::Off => WafVerdict::Allow,
                            WafMode::Monitor => WafVerdict::Monitor(scanner_finding),
                            WafMode::Block => WafVerdict::Block(scanner_finding),
                            WafMode::Evilpot => WafVerdict::Evilpot(scanner_finding),
                        };
                    }
                    // 4. Bounded request body inspection (concurrency-capped by `waf_body_sem`)
                    if matches!(verdict, WafVerdict::Allow)
                        && !is_path_exempt(&path, &waf_cfg.exempt_paths)
                    {
                        if let Some(body_limit) =
                            should_inspect_body(waf_cfg, req.method(), req.headers(), is_upgrade)
                        {
                            let ct = req
                                .headers()
                                .get(header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let Ok(_waf_buf_permit) = tokio::time::timeout(
                                Duration::from_secs(2),
                                self.waf_body_sem.clone().acquire_owned(),
                            )
                            .await
                            .map_err(|_| ())
                            .and_then(|res| res.map_err(|_| ())) else {
                                self.logger
                                    .record_access_log(
                                        "ingress",
                                        &rule.service_tag,
                                        &client_ip.to_string(),
                                        503,
                                        start.elapsed().as_secs_f64() * 1000.0,
                                        0,
                                        0,
                                        false,
                                        false,
                                        false,
                                        Some("waf:body_buffer_busy".into()),
                                        Some(client_fp.device_type.to_string()),
                                        Some(client_fp.browser_family.to_string()),
                                        Some(client_fp.os_family.to_string()),
                                        false,
                                        log_ctx.meta(
                                            "waf_overload",
                                            None,
                                            None,
                                            Some("waf-overload"),
                                        ),
                                    )
                                    .await;
                                return build_ingress_5xx_response(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    &ray_id,
                                    rule.effective_intercept_errors(),
                                    cfg.resolved_pages.error.as_deref(),
                                    &accept_enc,
                                );
                            };
                            match buffer_prefix_for_waf(req, body_limit).await {
                                Ok((rebuilt_req, inspected_bytes)) => {
                                    req = rebuilt_req;
                                    if !inspected_bytes.is_empty() {
                                        verdict = crs_engine.inspect_body(
                                            waf_cfg,
                                            ct.as_deref(),
                                            &inspected_bytes,
                                        );
                                    }
                                }
                                Err(WafBodyReadError::Timeout) => {
                                    // Slow-POST / R.U.D.Y. timeout while reading request body prefix
                                    self.logger
                                        .record_access_log(
                                            "ingress",
                                            &rule.service_tag,
                                            &client_ip.to_string(),
                                            408,
                                            start.elapsed().as_secs_f64() * 1000.0,
                                            0,
                                            0,
                                            false,
                                            false,
                                            false,
                                            Some("waf:slow_post_timeout".into()),
                                            Some(client_fp.device_type.to_string()),
                                            Some(client_fp.browser_family.to_string()),
                                            Some(client_fp.os_family.to_string()),
                                            false,
                                            log_ctx.meta(
                                                "waf_block",
                                                None,
                                                None,
                                                Some("slow-post"),
                                            ),
                                        )
                                        .await;
                                    return Response::builder()
                                        .status(StatusCode::REQUEST_TIMEOUT)
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .header(RAY_ID_HEADER, &ray_id)
                                        .body(full_body("408 Request Timeout"))
                                        .unwrap();
                                }
                                Err(WafBodyReadError::Io) => {
                                    self.logger
                                        .record_access_log(
                                            "ingress",
                                            &rule.service_tag,
                                            &client_ip.to_string(),
                                            400,
                                            start.elapsed().as_secs_f64() * 1000.0,
                                            0,
                                            0,
                                            false,
                                            false,
                                            false,
                                            Some("waf:body_read_error".into()),
                                            Some(client_fp.device_type.to_string()),
                                            Some(client_fp.browser_family.to_string()),
                                            Some(client_fp.os_family.to_string()),
                                            false,
                                            log_ctx.meta(
                                                "waf_block",
                                                None,
                                                None,
                                                Some("protocol-attack"),
                                            ),
                                        )
                                        .await;
                                    return Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .header(RAY_ID_HEADER, &ray_id)
                                        .body(full_body("400 Bad Request"))
                                        .unwrap();
                                }
                            }
                        }
                    }

                    match verdict {
                        WafVerdict::Allow => {}
                        WafVerdict::Monitor(finding) => {
                            waf_monitor_hit = Some((finding.rule_id, finding.category));
                            if let Some(suppressed) = self.logger.should_log_warn(&format!(
                                "waf:mon:{}:{}",
                                rule.service_tag, finding.category
                            )) {
                                warn!(
                                    node = %self.node_tag,
                                    service = %rule.service_tag,
                                    host = %host,
                                    client = %client_ip,
                                    ray_id = %ray_id,
                                    mode = "monitor",
                                    category = finding.category,
                                    location = finding.location,
                                    confidence = finding.confidence,
                                    reasons = ?finding.reasons,
                                    suppressed,
                                    "waf matched suspicious payload (monitor mode)"
                                );
                            }
                        }
                        WafVerdict::Block(finding) => {
                            if let Some(suppressed) = self.logger.should_log_warn(&format!(
                                "waf:blk:{}:{}",
                                client_ip, finding.category
                            )) {
                                warn!(
                                    node = %self.node_tag,
                                    service = %rule.service_tag,
                                    host = %host,
                                    client = %client_ip,
                                    ray_id = %ray_id,
                                    mode = "block",
                                    category = finding.category,
                                    location = finding.location,
                                    confidence = finding.confidence,
                                    reasons = ?finding.reasons,
                                    suppressed,
                                    "waf blocked malicious request"
                                );
                            }
                            let reason = finding.telemetry_reason();
                            let offense_kind =
                                if finding.category == "scanner" || client_fp.is_scanner {
                                    OffenseKind::AttackScannerProbe
                                } else {
                                    OffenseKind::WafAttackProbe
                                };
                            let payload_sig = waf_request_signature(
                                &method_str,
                                &path,
                                query_opt.as_deref(),
                                &finding,
                            );
                            self.record_offense_and_maybe_alert(
                                &rule.service_tag,
                                &host,
                                client_ip,
                                tls_ja3,
                                &ua_str,
                                req_js_fp_hash.as_deref(),
                                offense_kind,
                                &reason,
                                Some(payload_sig),
                                Some(OffenseRequest {
                                    method: &method_str,
                                    path: &path,
                                }),
                            )
                            .await;
                            self.logger
                                .record_access_log(
                                    "ingress",
                                    &rule.service_tag,
                                    &client_ip.to_string(),
                                    403,
                                    start.elapsed().as_secs_f64() * 1000.0,
                                    0,
                                    0,
                                    false,
                                    false,
                                    false,
                                    Some(reason),
                                    Some(client_fp.device_type.to_string()),
                                    Some(client_fp.browser_family.to_string()),
                                    Some(client_fp.os_family.to_string()),
                                    false,
                                    log_ctx.meta(
                                        "waf_block",
                                        None,
                                        finding.rule_id,
                                        Some(finding.category),
                                    ),
                                )
                                .await;
                            self.logger
                                .record_fingerprint_with_extras(
                                    &rule.service_tag,
                                    &host,
                                    &client_ip.to_string(),
                                    &fallback_fp_hash,
                                    false,
                                    "none",
                                    &ua_str,
                                    &al_str,
                                    client_fp.device_type,
                                    client_fp.browser_family,
                                    client_fp.os_family,
                                    client_fp.is_bot,
                                    false,
                                    suspicion_score,
                                    tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                    tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                    fp_extras.clone(),
                                    None,
                                    1,
                                    1,
                                    0,
                                )
                                .await;
                            return build_waf_block_response(
                                &finding,
                                rule.effective_intercept_errors(),
                                is_browser_navigation(req.method(), req.headers()),
                                &ray_id,
                                cfg.resolved_pages.error.as_deref(),
                                accept_encoding(req.headers()),
                            );
                        }
                        WafVerdict::Evilpot(finding) => {
                            return self
                                .divert_to_evilpot(
                                    cfg,
                                    &rule.service_tag,
                                    &host,
                                    &path,
                                    query_opt.as_deref(),
                                    &method_str,
                                    req.headers(),
                                    client_ip,
                                    &ray_id,
                                    start,
                                    &client_fp,
                                    &fallback_fp_hash,
                                    req_js_fp_hash.as_deref(),
                                    &ua_str,
                                    &al_str,
                                    suspicion_score,
                                    tls_signal,
                                    &fp_extras,
                                    &log_ctx,
                                    "evilpot",
                                    finding,
                                    rule.effective_intercept_errors(),
                                    is_browser_navigation(req.method(), req.headers()),
                                )
                                .await;
                        }
                    }
        }

        // Phase C: Antibot / Suspicion Scoring (non-browser-safe unless `browser_only: true`).
        if let Some(ab_profile) = active_antibot.filter(|_| !is_exempt) {
            match self.antibot.evaluate_with_boost(
                ab_profile,
                &cfg.clearance_secret,
                client_ip,
                &host,
                &path_and_query,
                req.headers(),
                tls_signal,
                abuse_score,
                geo_score_boost,
            ) {
                AntibotDecision::Allow => {}
                AntibotDecision::Reject { status, reason } => {
                    if reason.contains("headless") {
                        self.record_offense_and_maybe_alert(
                            &rule.service_tag,
                            &host,
                            client_ip,
                            tls_ja3,
                            &ua_str,
                            req_js_fp_hash.as_deref(),
                            OffenseKind::HeadlessOrVerifyAbuse,
                            "guard:headless_blocked",
                            None,
                            Some(OffenseRequest {
                                method: &method_str,
                                path: &path,
                            }),
                        )
                        .await;
                    }
                    self.logger
                        .record_access_log(
                            "ingress",
                            &rule.service_tag,
                            &client_ip.to_string(),
                            status.as_u16(),
                            start.elapsed().as_secs_f64() * 1000.0,
                            0,
                            0,
                            false,
                            true,
                            false,
                            Some(reason),
                            Some(client_fp.device_type.to_string()),
                            Some(client_fp.browser_family.to_string()),
                            Some(client_fp.os_family.to_string()),
                            false,
                            log_ctx.meta("guard_reject", None, None, None),
                        )
                        .await;
                    self.logger
                        .record_fingerprint_with_extras(
                            &rule.service_tag,
                            &host,
                            &client_ip.to_string(),
                            &fallback_fp_hash,
                            false,
                            "none",
                            &ua_str,
                            &al_str,
                            client_fp.device_type,
                            client_fp.browser_family,
                            client_fp.os_family,
                            client_fp.is_bot,
                            false,
                            suspicion_score,
                            tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                            tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                            fp_extras.clone(),
                            None,
                            1,
                            1,
                            0,
                        )
                        .await;
                    return Response::builder()
                        .status(status)
                        .body(full_body("Access Denied"))
                        .unwrap();
                }
                AntibotDecision::ChallengeRedirect { location } => {
                    if !is_browser_navigation(req.method(), req.headers()) {
                        self.logger
                            .record_access_log(
                                "ingress",
                                &rule.service_tag,
                                &client_ip.to_string(),
                                403,
                                start.elapsed().as_secs_f64() * 1000.0,
                                0,
                                0,
                                false,
                                true,
                                false,
                                Some("verification_required".into()),
                                Some(client_fp.device_type.to_string()),
                                Some(client_fp.browser_family.to_string()),
                                Some(client_fp.os_family.to_string()),
                                false,
                                log_ctx.meta("challenge", None, None, None),
                            )
                            .await;
                        self.logger
                            .record_fingerprint_with_extras(
                                &rule.service_tag,
                                &host,
                                &client_ip.to_string(),
                                &fallback_fp_hash,
                                false,
                                "none",
                                &ua_str,
                                &al_str,
                                client_fp.device_type,
                                client_fp.browser_family,
                                client_fp.os_family,
                                client_fp.is_bot,
                                false,
                                suspicion_score,
                                tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                fp_extras.clone(),
                                None,
                                1,
                                1,
                                0,
                            )
                            .await;
                        return Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(RAY_ID_HEADER, &ray_id)
                            .body(full_body(r#"{"error":"verification_required"}"#))
                            .unwrap();
                    }
                    self.logger
                        .record_access_log(
                            "ingress",
                            &rule.service_tag,
                            &client_ip.to_string(),
                            302,
                            start.elapsed().as_secs_f64() * 1000.0,
                            0,
                            0,
                            false,
                            true,
                            false,
                            None,
                            Some(client_fp.device_type.to_string()),
                            Some(client_fp.browser_family.to_string()),
                            Some(client_fp.os_family.to_string()),
                            false,
                            log_ctx.meta("challenge", None, None, None),
                        )
                        .await;
                    self.logger
                        .record_fingerprint_with_extras(
                            &rule.service_tag,
                            &host,
                            &client_ip.to_string(),
                            &fallback_fp_hash,
                            false,
                            "none",
                            &ua_str,
                            &al_str,
                            client_fp.device_type,
                            client_fp.browser_family,
                            client_fp.os_family,
                            client_fp.is_bot,
                            false,
                            suspicion_score,
                            tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                            tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                            fp_extras.clone(),
                            None,
                            1,
                            1,
                            0,
                        )
                        .await;
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, location)
                        .header(header::CACHE_CONTROL, "no-store")
                        .header(RAY_ID_HEADER, &ray_id)
                        .body(full_body(""))
                        .unwrap();
                }
            }
        }

        // Phase D: Enforce AbuseIPDB automatic high-risk IP mitigation (before Edge Cache & upstream)
        if let Some(ab_score) = abuse_score {
            if !is_exempt
                && cfg.abuseipdb.enabled
                && cfg.abuseipdb.high_risk_action != AbuseIpDbAction::Off
            {
                let eff_action = if ab_score >= cfg.abuseipdb.block_threshold {
                    Some(cfg.abuseipdb.high_risk_action)
                } else if cfg.abuseipdb.challenge_threshold > 0
                    && ab_score >= cfg.abuseipdb.challenge_threshold
                    && cfg.abuseipdb.high_risk_action != AbuseIpDbAction::Monitor
                {
                    Some(AbuseIpDbAction::Challenge)
                } else {
                    None
                };
                if let Some(eff_action) = eff_action {
                    match eff_action {
                        AbuseIpDbAction::Off => {}
                        AbuseIpDbAction::Monitor => {
                            if let Some(suppressed) = self
                                .logger
                                .should_log_warn(&format!("abuse:mon:{client_ip}"))
                            {
                                warn!(
                                    node = %self.node_tag,
                                    service = %rule.service_tag,
                                    client = %client_ip,
                                    abuse_score = ab_score,
                                    suppressed,
                                    "abuseipdb high-risk IP detected (monitor mode)"
                                );
                            }
                        }
                        AbuseIpDbAction::Challenge => {
                            let default_antibot = AntibotProfile::default();
                            let eff_profile = active_antibot.unwrap_or(&default_antibot);
                            if !self.antibot.has_valid_clearance(
                                eff_profile,
                                &cfg.clearance_secret,
                                &host,
                                client_ip,
                                req.headers(),
                            ) {
                                self.logger
                                    .record_fingerprint_with_extras(
                                        &rule.service_tag,
                                        &host,
                                        &client_ip.to_string(),
                                        &fallback_fp_hash,
                                        false,
                                        "none",
                                        &ua_str,
                                        &al_str,
                                        client_fp.device_type,
                                        client_fp.browser_family,
                                        client_fp.os_family,
                                        client_fp.is_bot,
                                        false,
                                        suspicion_score,
                                        tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                        tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                        fp_extras.clone(),
                                        None,
                                        1,
                                        1,
                                        0,
                                    )
                                    .await;
                                let is_nav = is_browser_navigation(req.method(), req.headers());
                                let challenge_status = if is_nav { 302 } else { 403 };
                                self.logger
                                    .record_access_log(
                                        "ingress",
                                        &rule.service_tag,
                                        &client_ip.to_string(),
                                        challenge_status,
                                        start.elapsed().as_secs_f64() * 1000.0,
                                        0,
                                        0,
                                        false,
                                        true,
                                        false,
                                        Some(format!("abuseipdb:challenge:score={ab_score}")),
                                        Some(client_fp.device_type.to_string()),
                                        Some(client_fp.browser_family.to_string()),
                                        Some(client_fp.os_family.to_string()),
                                        false,
                                        log_ctx.meta(
                                            "abuse_challenge",
                                            None,
                                            None,
                                            Some("ip-reputation"),
                                        ),
                                    )
                                    .await;
                                if !is_nav {
                                    return Response::builder()
                                        .status(StatusCode::FORBIDDEN)
                                        .header(
                                            header::CONTENT_TYPE,
                                            "application/json; charset=utf-8",
                                        )
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .header(RAY_ID_HEADER, &ray_id)
                                        .body(full_body(
                                            serde_json::json!({
                                                "error": "abuseipdb_verification_required",
                                                "abuse_score": ab_score,
                                                "ray_id": ray_id,
                                            })
                                            .to_string(),
                                        ))
                                        .unwrap();
                                }
                                let location = format!(
                                    "/cdn-cgi/?redirect={}",
                                    crate::antibot::url_encode(&path_and_query)
                                );
                                return Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header(header::LOCATION, location)
                                    .header(header::CACHE_CONTROL, "no-store")
                                    .header(RAY_ID_HEADER, &ray_id)
                                    .body(full_body(""))
                                    .unwrap();
                            }
                        }
                        AbuseIpDbAction::Evilpot => {
                            let finding = WafFinding {
                                category: "ip-reputation",
                                location: "abuseipdb",
                                confidence: (ab_score as f32 / 100.0).clamp(0.5, 1.0),
                                reasons: vec!["abuseipdb-high-risk"],
                                matched_payload: Some(format!("abuseipdb_score={ab_score}")),
                                rule_id: None,
                                rule_msg: Some("AbuseIPDB high-risk IP diverted to Evilpot".into()),
                            };
                            return self
                                .divert_to_evilpot(
                                    cfg,
                                    &rule.service_tag,
                                    &host,
                                    &path,
                                    query_opt.as_deref(),
                                    &method_str,
                                    req.headers(),
                                    client_ip,
                                    &ray_id,
                                    start,
                                    &client_fp,
                                    &fallback_fp_hash,
                                    req_js_fp_hash.as_deref(),
                                    &ua_str,
                                    &al_str,
                                    suspicion_score,
                                    tls_signal,
                                    &fp_extras,
                                    &log_ctx,
                                    "abuse_evilpot",
                                    finding,
                                    rule.effective_intercept_errors(),
                                    is_browser_navigation(req.method(), req.headers()),
                                )
                                .await;
                        }
                        AbuseIpDbAction::Block => {
                            if let Some(suppressed) = self
                                .logger
                                .should_log_warn(&format!("abuse:blk:{client_ip}"))
                            {
                                warn!(
                                    node = %self.node_tag,
                                    service = %rule.service_tag,
                                    client = %client_ip,
                                    abuse_score = ab_score,
                                    suppressed,
                                    "abuseipdb blocked high-risk IP"
                                );
                            }
                            self.logger
                                .record_access_log(
                                    "ingress",
                                    &rule.service_tag,
                                    &client_ip.to_string(),
                                    403,
                                    start.elapsed().as_secs_f64() * 1000.0,
                                    0,
                                    0,
                                    false,
                                    false,
                                    false,
                                    Some(format!("abuseipdb:score={ab_score}")),
                                    Some(client_fp.device_type.to_string()),
                                    Some(client_fp.browser_family.to_string()),
                                    Some(client_fp.os_family.to_string()),
                                    false,
                                    log_ctx.meta("abuse_block", None, None, Some("ip-reputation")),
                                )
                                .await;
                            self.logger
                                .record_fingerprint_with_extras(
                                    &rule.service_tag,
                                    &host,
                                    &client_ip.to_string(),
                                    &fallback_fp_hash,
                                    false,
                                    "none",
                                    &ua_str,
                                    &al_str,
                                    client_fp.device_type,
                                    client_fp.browser_family,
                                    client_fp.os_family,
                                    client_fp.is_bot,
                                    false,
                                    suspicion_score,
                                    tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                    tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                    fp_extras.clone(),
                                    None,
                                    1,
                                    1,
                                    0,
                                )
                                .await;
                            return Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
                                .header(header::CACHE_CONTROL, "no-store")
                                .header(RAY_ID_HEADER, &ray_id)
                                .body(full_body(
                                    serde_json::json!({
                                        "error": "abuseipdb_blocked",
                                        "abuse_score": ab_score,
                                        "ray_id": ray_id,
                                    })
                                    .to_string(),
                                ))
                                .unwrap();
                        }
                    }
                }
            }
        }

        let fp_verified = pre_verified_fp.is_some();
        let (obs_fp_hash, obs_fp_source, obs_is_headless) = match pre_verified_fp {
            Some((h, src, hl)) => (h, src, hl),
            None => (fallback_fp_hash, "none", false),
        };

        // Decide BEFORE upstream forwarding whether this single HTML navigation needs passive JS FP beacon injection
        let fp_inject_token = if self.antibot.should_inject_fp_beacon(
            req.method(),
            is_upgrade,
            client_ip,
            &host,
            req.headers(),
            &cfg.clearance_secret,
            active_antibot,
            cfg.effective_js_fp_beacon(),
            rule.js_fp_beacon,
        ) {
            Some(self.antibot.mint_fp_token(
                &cfg.clearance_secret,
                &host,
                client_ip,
                req.headers(),
                &rule.service_tag,
            ))
        } else {
            None
        };

        #[cfg(feature = "bench-timing")]
        if bench_timer.data.guard_us == 0 {
            bench_timer.data.guard_us = bench_timer.step_us();
        } else {
            bench_timer.data.waf_us = bench_timer.step_us();
        }
        // Evaluate Edge HTTP Cache AFTER Entry Guard (so ACL/RateLimit/PoW/WAF are never bypassed)
        let cache_policy = EffectiveCachePolicy::resolve(&cfg.cache, rule.cache.as_ref());
        // A stale response can populate only its original generation, never a new route.
        let cache_namespace = format!("@generation:{cache_generation}|{}", rule.service_tag);
        let orig_method = req.method().clone();
        let orig_req_headers = if cache_policy.enabled {
            Some(req.headers().clone())
        } else {
            None
        };
        let mut cache_store_key: Option<String> = None;
        let mut stale_fallback: Option<(String, Arc<CachedEntry>)> = None;
        let mut ingress_injected_conditional = false;

        if cache_policy.enabled {
            let lookup_headers = orig_req_headers.as_ref().unwrap();
            match self.cache.lookup(
                &cache_policy,
                &cache_namespace,
                scheme_str,
                &orig_method,
                &host,
                &path_and_query,
                lookup_headers,
            ) {
                CacheLookup::Hit { entry, .. } => {
                    // If this single probe needs passive FP beacon injection and the cached HTML is compressed,
                    // bypass cache once so upstream serves uncompressed HTML; otherwise serve straight from RAM!
                    let is_compressed_html = entry
                        .headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .map(|ct| ct.to_ascii_lowercase().starts_with("text/html"))
                        .unwrap_or(false)
                        && entry
                            .headers
                            .get(header::CONTENT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .map(|ce| !ce.trim().is_empty() && !ce.eq_ignore_ascii_case("identity"))
                            .unwrap_or(false);

                    if fp_inject_token.is_none() || !is_compressed_html {
                        self.cache.record_hit();
                        let mut resp =
                            build_response_from_cache(&entry, &orig_method, lookup_headers, "HIT");
                        if let Some(ref fp_token) = fp_inject_token {
                            resp = maybe_inject_fp_beacon(resp, fp_token, &self.buffer_sem).await;
                        }
                        if !is_exempt
                            && !abuse_lookup_pending
                            && !client_fp.is_scanner
                            && suspicion_score < 50
                            && resp.status().as_u16() < 400
                        {
                            self.auto_ban.record_benign_request_with_js_fp(
                                client_ip,
                                tls_ja3,
                                &ua_str,
                                req_js_fp_hash.as_deref(),
                            );
                        }
                        let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
                        let status = resp.status().as_u16();
                        let meta = OwnedAccessLogMeta::from_meta(log_ctx.meta(
                            "cache_hit",
                            Some("HIT"),
                            None,
                            None,
                        ));
                        let (resp_parts, resp_body) = resp.into_parts();
                        let logged_body = LoggedResponseBody::wrap(
                            resp_body,
                            DeferredAccessLog {
                                logger: Arc::clone(&self.logger),
                                role: "ingress",
                                service_tag: rule.service_tag.clone(),
                                client_ip: client_ip.to_string(),
                                status,
                                latency_ms,
                                bytes_in: Arc::new(AtomicU64::new(0)),
                                rate_limited: false,
                                challenged: false,
                                challenge_passed: false,
                                error: None,
                                device_type: Some(client_fp.device_type.to_string()),
                                browser_family: Some(client_fp.browser_family.to_string()),
                                os_family: Some(client_fp.os_family.to_string()),
                                client_fp_verified: fp_verified,
                                meta,
                            },
                        );
                        let mut resp = Response::from_parts(resp_parts, logged_body);
                        #[cfg(feature = "bench-timing")]
                        if bench_timer.enabled {
                            bench_timer.data.cache_hit = true;
                            #[cfg(feature = "bench-timing")]
        { bench_timer.data.cache_us = bench_timer.step_us(); }
                            let b = bench_timer.finish();
                            if let Ok(hv) = HeaderValue::from_str(&b.to_server_timing()) {
                                resp.headers_mut().insert(exposure_core::bench_timing::SERVER_TIMING_HEADER, hv);
                            }
                        }
                        self.logger
                            .record_fingerprint_with_extras(
                                &rule.service_tag,
                                &host,
                                &client_ip.to_string(),
                                &obs_fp_hash,
                                fp_verified,
                                obs_fp_source,
                                &ua_str,
                                &al_str,
                                client_fp.device_type,
                                client_fp.browser_family,
                                client_fp.os_family,
                                client_fp.is_bot,
                                obs_is_headless,
                                suspicion_score,
                                tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                                tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                                fp_extras.clone(),
                                None,
                                1,
                                0,
                                0,
                            )
                            .await;
                        attach_ray_id_header(&mut resp, &ray_id);
                        return resp;
                    }
                }
                CacheLookup::Stale { base_key, entry } => {
                    // Attach conditional revalidation headers if client didn't send its own
                    if fp_inject_token.is_none()
                        && !req.headers().contains_key(header::IF_NONE_MATCH)
                        && !req.headers().contains_key(header::IF_MODIFIED_SINCE)
                    {
                        if let Some(ref etag) = entry.etag {
                            if let Ok(hv) = HeaderValue::from_str(etag) {
                                req.headers_mut().insert(header::IF_NONE_MATCH, hv);
                                ingress_injected_conditional = true;
                            }
                        }
                        if let Some(ref lm) = entry.last_modified {
                            if let Ok(hv) = HeaderValue::from_str(lm) {
                                req.headers_mut().insert(header::IF_MODIFIED_SINCE, hv);
                                ingress_injected_conditional = true;
                            }
                        }
                    }
                    cache_store_key = Some(base_key.clone());
                    stale_fallback = Some((base_key, entry));
                }
                CacheLookup::Miss { base_key } => {
                    cache_store_key = Some(base_key);
                }
                CacheLookup::Bypass => {}
            }
        }

        if fp_inject_token.is_some() {
            // Request fresh uncompressed HTML from upstream for this single probe request only (once per TTL per browser)
            // and never store the uncompressed/probe response in edge cache.
            cache_store_key = None;
            stale_fallback = None;
            req.headers_mut().remove(header::ACCEPT_ENCODING);
            req.headers_mut().remove(header::IF_NONE_MATCH);
            req.headers_mut().remove(header::IF_MODIFIED_SINCE);
        }

        let use_h2_mesh = !is_upgrade;

        // Strip untrusted client-supplied forwarding headers BEFORE injecting authoritative values.
        for h in [
            "x-real-ip",
            "forwarded",
            "true-client-ip",
            "cf-connecting-ip",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-original-url",
            "x-rewrite-url",
        ] {
            req.headers_mut().remove(h);
        }
        // Strip hop-by-hop (incl. dynamic `Connection` tokens) BEFORE injecting authoritative
        // headers, so a client `Connection: host, x-forwarded-for` can never delete the
        // proxy-injected Host / X-Forwarded-* headers (gateway integrity bypass).
        strip_hop_by_hop_headers(req.headers_mut(), use_h2_mesh, is_upgrade);

        if let Ok(hv) = HeaderValue::from_str(&client_ip.to_string()) {
            req.headers_mut().insert("x-forwarded-for", hv.clone());
            req.headers_mut().insert("x-real-ip", hv);
        }
        req.headers_mut().insert(
            "x-forwarded-proto",
            HeaderValue::from_static(if is_tls { "https" } else { "http" }),
        );
        if let Ok(hv) = HeaderValue::from_str(&ray_id) {
            req.headers_mut()
                .insert(crate::egress::RAY_ID_HEADER, hv);
        }
        if let Some(sni) = auth_sni {
            if let Ok(hv) = HeaderValue::from_str(sni) {
                req.headers_mut().insert("x-forwarded-host", hv);
            }
        }
        if let Ok(hv) = HeaderValue::from_str(&host) {
            req.headers_mut().insert(header::HOST, hv);
        }
        if use_h2_mesh {
            *req.version_mut() = Version::HTTP_2;
            if req.uri().authority().is_none() {
                let authority = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(host.as_str());
                let path_q = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/");
                let scheme = if is_tls { "https" } else { "http" };
                if let Ok(new_uri) = format!("{scheme}://{authority}{path_q}").parse() {
                    *req.uri_mut() = new_uri;
                }
            }
        }

        let (req_parts, req_body) = req.into_parts();
        let (counted_req_body, req_bytes_in) = CountingBody::new(req_body);
        let req = Request::from_parts(req_parts, counted_req_body.boxed());

        let mesh_key = MeshPoolKey {
            next_peer: rule.next_peer.clone(),
            service_tag: rule.service_tag.clone(),
            qos_class: rule.qos as u8,
            shard: (MESH_SHARD_SEQ.fetch_add(1, Ordering::Relaxed) % MESH_H2_POOL_SHARDS) as u8,
        };

        let mut req_opt = Some(req);
        #[cfg(feature = "bench-timing")]
        { bench_timer.data.cache_us = bench_timer.step_us(); }
        let mesh_start = Instant::now();
        let ingress_proc_ms =
            Some((mesh_start.duration_since(start).as_micros().min(u32::MAX as u128) as f64) / 1000.0);
        let mut pooled_mesh_res: Option<
            std::result::Result<Response<ProxyBody>, (StatusCode, String)>,
        > = None;

        // Direct in-process fast path for co-located local Egress (avoids duplex + H2 re-framing bottleneck)
        if !is_upgrade && is_local_mesh_peer(&rule.next_peer, &self.node_tag) {
            let local_hdr = ServiceStreamHeader {
                service_tag: rule.service_tag.clone(),
                origin_node_tag: self.node_tag.clone(),
                ttl: self.default_ttl.load(Ordering::Relaxed),
                hop_count: 0,
                request_id: ray_id.clone(),
                client_ip: Some(client_ip.to_string()),
                is_tls,
                sni: auth_sni.map(|s| s.to_string()),
                protocol: ServiceStreamProtocol::Http1,
                visited: vec![self.node_tag.clone()],
                timestamp: Utc::now().timestamp(),
                origin_signature: None,
                qos: rule.qos,
            };
            let local_req = req_opt.take().unwrap();
            if let Some(res) = self
                .forwarder
                .handle_local_http(&rule.next_peer, &local_hdr, local_req)
                .await
            {
                pooled_mesh_res = Some(res);
            }
        }

        let mut req_retry: Option<MeshRequestRetry> = None;

        if use_h2_mesh && pooled_mesh_res.is_none() {
            let pooled_sender = self
                .mesh_h2_pool
                .get(&mesh_key)
                .filter(|s| !s.is_closed())
                .map(|s| s.clone());
            if let Some(mut sender) = pooled_sender {
                match tokio::time::timeout(MESH_PROXY_TIMEOUT, sender.ready()).await {
                    Ok(Ok(())) => {
                        if req_retry.is_none() {
                            req_retry =
                                req_opt.as_ref().and_then(MeshRequestRetry::capture);
                        }
                        let req = req_opt.take().unwrap();
                        match tokio::time::timeout(
                            MESH_PROXY_TIMEOUT,
                            sender.send_request(req),
                        )
                        .await
                        {
                            Ok(Ok(resp)) => {
                                pooled_mesh_res = Some(Ok(resp.map(|b| b.boxed())))
                            }
                            Ok(Err(e)) => {
                                self.mesh_h2_pool
                                    .remove_if(&mesh_key, |_, s| s.is_closed());
                                if let Some(bp) = req_retry.as_ref() {
                                    debug!(
                                        error = %e,
                                        peer = %rule.next_peer,
                                        service = %rule.service_tag,
                                        "stale pooled mesh H2 connection; retrying on a fresh connection"
                                    );
                                    req_opt = Some(bp.rebuild());
                                } else {
                                    pooled_mesh_res = Some(Err((
                                        StatusCode::BAD_GATEWAY,
                                        format!("mesh h2 send: {e}"),
                                    )));
                                }
                            }
                            Err(_) => {
                                pooled_mesh_res = Some(Err((
                                    StatusCode::GATEWAY_TIMEOUT,
                                    "mesh h2 request timed out".into(),
                                )))
                            }
                        }
                    }
                    Ok(Err(_)) => {
                        // Broken connection: evict so the next request reconnects.
                        self.mesh_h2_pool
                            .remove_if(&mesh_key, |_, s| s.is_closed());
                    }
                    Err(_) => {
                        // Temporarily saturated (stream concurrency): keep it for later reuse and
                        // let this request open a new connection via the single-flight path.
                    }
                }
            }
        }

        // Cold-start single-flight: serialize mesh H2 connection creation per key, then re-check.
        // Without this, N concurrent requests all miss the empty pool and each open its own Yamux
        // stream + H2 handshake before the first sender is inserted.
        let mut mesh_dial_guard = if use_h2_mesh && pooled_mesh_res.is_none() {
            let lock = self
                .mesh_h2_locks
                .entry(mesh_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone();
            let guard = lock.lock_owned().await;
            let pooled_sender = self
                .mesh_h2_pool
                .get(&mesh_key)
                .filter(|s| !s.is_closed())
                .map(|s| s.clone());
            if let Some(mut sender) = pooled_sender {
                // Release the single-flight dial lock before awaiting ready()/send_request()
                // so concurrent requests multiplex onto this mesh H2 connection immediately.
                drop(guard);
                match tokio::time::timeout(MESH_PROXY_TIMEOUT, sender.ready()).await {
                    Ok(Ok(())) => {
                        if req_retry.is_none() {
                            req_retry =
                                req_opt.as_ref().and_then(MeshRequestRetry::capture);
                        }
                        let req = req_opt.take().unwrap();
                        match tokio::time::timeout(
                            MESH_PROXY_TIMEOUT,
                            sender.send_request(req),
                        )
                        .await
                        {
                            Ok(Ok(resp)) => {
                                pooled_mesh_res = Some(Ok(resp.map(|b| b.boxed())))
                            }
                            Ok(Err(e)) => {
                                self.mesh_h2_pool
                                    .remove_if(&mesh_key, |_, s| s.is_closed());
                                if let Some(bp) = req_retry.as_ref() {
                                    debug!(
                                        error = %e,
                                        peer = %rule.next_peer,
                                        service = %rule.service_tag,
                                        "stale pooled mesh H2 connection; retrying on a fresh connection"
                                    );
                                    req_opt = Some(bp.rebuild());
                                } else {
                                    pooled_mesh_res = Some(Err((
                                        StatusCode::BAD_GATEWAY,
                                        format!("mesh h2 send: {e}"),
                                    )));
                                }
                            }
                            Err(_) => {
                                pooled_mesh_res = Some(Err((
                                    StatusCode::GATEWAY_TIMEOUT,
                                    "mesh h2 request timed out".into(),
                                )))
                            }
                        }
                    }
                    Ok(Err(_)) => {
                        self.mesh_h2_pool
                            .remove_if(&mesh_key, |_, s| s.is_closed());
                    }
                    Err(_) => {
                        // Still saturated; the leader below will open another connection.
                    }
                }
                None
            } else {
                Some(guard)
            }
        } else {
            None
        };

        let proxy_res: std::result::Result<Response<ProxyBody>, (StatusCode, String)> =
            if let Some(res) = pooled_mesh_res {
                res
            } else {
                let mut req = req_opt.take().unwrap();
                let request_id = ray_id.clone();
                let now_ts = Utc::now().timestamp();
                let client_ip_str = client_ip.to_string();
                let stream_protocol = if use_h2_mesh {
                    ServiceStreamProtocol::H2
                } else {
                    ServiceStreamProtocol::Http1
                };
                let origin_signature = if is_local_mesh_peer(&rule.next_peer, &self.node_tag) {
                    None
                } else {
                    let origin_signing = ServiceStreamHeader::origin_signing_bytes(
                        &rule.service_tag,
                        &self.node_tag,
                        &request_id,
                        now_ts,
                        Some(client_ip_str.as_str()),
                        is_tls,
                        auth_sni,
                        stream_protocol,
                    );
                    Some(self.keypair.sign_b64(&origin_signing))
                };

        let stream_hdr = ServiceStreamHeader {
            service_tag: rule.service_tag.clone(),
            origin_node_tag: self.node_tag.clone(),
            ttl: self.default_ttl.load(Ordering::Relaxed),
            hop_count: 0,
            request_id,
            client_ip: Some(client_ip_str),
            is_tls,
            sni: auth_sni.map(|s| s.to_string()),
            protocol: stream_protocol,
            visited: vec![self.node_tag.clone()],
            timestamp: now_ts,
            origin_signature,
            qos: rule.qos,
        };

        let mesh_stream = match tokio::time::timeout(
            MESH_PROXY_TIMEOUT,
            self.forwarder.open_service_stream_with_fallbacks(
                &rule.next_peer,
                &rule.fallback_peers,
                stream_hdr,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if let Some((_, ref stale_entry)) = stale_fallback {
                    if stale_entry.is_servable(Instant::now()) {
                        self.cache.record_stale();
                        let lookup_h = orig_req_headers.as_ref().unwrap();
                        let mut stale_resp =
                            build_response_from_cache(stale_entry, &orig_method, lookup_h, "STALE");
                        attach_ray_id_header(&mut stale_resp, &ray_id);
                        let status = stale_resp.status().as_u16();
                        let mut meta = OwnedAccessLogMeta::from_meta(log_ctx.meta(
                            "cache_stale",
                            Some("STALE"),
                            None,
                            None,
                        ));
                        meta.proc_ms = ingress_proc_ms;
                        let (resp_parts, resp_body) = stale_resp.into_parts();
                        let logged_body = LoggedResponseBody::wrap(
                            resp_body,
                            DeferredAccessLog {
                                logger: Arc::clone(&self.logger),
                                role: "ingress",
                                service_tag: rule.service_tag.clone(),
                                client_ip: client_ip.to_string(),
                                status,
                                latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                                bytes_in: Arc::clone(&req_bytes_in),
                                rate_limited: false,
                                challenged: false,
                                challenge_passed: false,
                                error: None,
                                device_type: Some(client_fp.device_type.to_string()),
                                browser_family: Some(client_fp.browser_family.to_string()),
                                os_family: Some(client_fp.os_family.to_string()),
                                client_fp_verified: fp_verified,
                                meta,
                            },
                        );
                        return Response::from_parts(resp_parts, logged_body);
                    }
                }
                let msg = format!(
                    "ingress forward to peer={} service={} failed: {}",
                    rule.next_peer, rule.service_tag, e
                );
                if let Some(suppressed) = self
                    .logger
                    .should_log_warn(&format!("mesh:fwd_err:{}", rule.service_tag))
                {
                    warn!(suppressed, "{msg}");
                }
                self.logger
                    .record_access_log(
                        "ingress",
                        &rule.service_tag,
                        &client_ip.to_string(),
                        502,
                        start.elapsed().as_secs_f64() * 1000.0,
                        req_bytes_in.load(Ordering::Relaxed),
                        0,
                        false,
                        false,
                        false,
                        Some(msg),
                        Some(client_fp.device_type.to_string()),
                        Some(client_fp.browser_family.to_string()),
                        Some(client_fp.os_family.to_string()),
                        fp_verified,
                        {
                            let mut err_meta = log_ctx.meta("upstream_error", None, None, None);
                            err_meta.proc_ms = ingress_proc_ms;
                            err_meta
                        },
                    )
                    .await;
                return build_ingress_5xx_response(
                    StatusCode::BAD_GATEWAY,
                    &ray_id,
                    rule.effective_intercept_errors(),
                    cfg.resolved_pages.error.as_deref(),
                    &accept_enc,
                );
            }
            Err(_) => {
                if let Some((_, ref stale_entry)) = stale_fallback {
                    if stale_entry.is_servable(Instant::now()) {
                        self.cache.record_stale();
                        let lookup_h = orig_req_headers.as_ref().unwrap();
                        let mut stale_resp =
                            build_response_from_cache(stale_entry, &orig_method, lookup_h, "STALE");
                        attach_ray_id_header(&mut stale_resp, &ray_id);
                        let status = stale_resp.status().as_u16();
                        let mut meta = OwnedAccessLogMeta::from_meta(log_ctx.meta(
                            "cache_stale",
                            Some("STALE"),
                            None,
                            None,
                        ));
                        meta.proc_ms = ingress_proc_ms;
                        let (resp_parts, resp_body) = stale_resp.into_parts();
                        let logged_body = LoggedResponseBody::wrap(
                            resp_body,
                            DeferredAccessLog {
                                logger: Arc::clone(&self.logger),
                                role: "ingress",
                                service_tag: rule.service_tag.clone(),
                                client_ip: client_ip.to_string(),
                                status,
                                latency_ms: start.elapsed().as_secs_f64() * 1000.0,
                                bytes_in: Arc::clone(&req_bytes_in),
                                rate_limited: false,
                                challenged: false,
                                challenge_passed: false,
                                error: None,
                                device_type: Some(client_fp.device_type.to_string()),
                                browser_family: Some(client_fp.browser_family.to_string()),
                                os_family: Some(client_fp.os_family.to_string()),
                                client_fp_verified: fp_verified,
                                meta,
                            },
                        );
                        return Response::from_parts(resp_parts, logged_body);
                    }
                }
                self.logger
                    .record_access_log(
                        "ingress",
                        &rule.service_tag,
                        &client_ip.to_string(),
                        504,
                        start.elapsed().as_secs_f64() * 1000.0,
                        req_bytes_in.load(Ordering::Relaxed),
                        0,
                        false,
                        false,
                        false,
                        Some("mesh forward timeout".into()),
                        Some(client_fp.device_type.to_string()),
                        Some(client_fp.browser_family.to_string()),
                        Some(client_fp.os_family.to_string()),
                        fp_verified,
                        {
                            let mut err_meta = log_ctx.meta("upstream_error", None, None, None);
                            err_meta.proc_ms = ingress_proc_ms;
                            err_meta
                        },
                    )
                    .await;
                return build_ingress_5xx_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    &ray_id,
                    rule.effective_intercept_errors(),
                    cfg.resolved_pages.error.as_deref(),
                    &accept_enc,
                );
            }
        };

            if use_h2_mesh {
                *req.version_mut() = Version::HTTP_2;
                match tokio::time::timeout(
                    MESH_PROXY_TIMEOUT,
                    hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                        .timer(TokioTimer::new())
                        .initial_stream_window_size(H2_INITIAL_STREAM_WINDOW)
                        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
                        .adaptive_window(true)
                        .keep_alive_interval(Duration::from_secs(30))
                        .keep_alive_timeout(Duration::from_secs(15))
                        .handshake(TokioIo::new(mesh_stream)),
                )
                .await
                {
                    Ok(Ok((mut sender, conn))) => {
                        let pool = Arc::clone(&self.mesh_h2_pool);
                        let cleanup_key = mesh_key.clone();
                        tokio::spawn(async move {
                            let _ = conn.await;
                            pool.remove_if(&cleanup_key, |_, sender| sender.is_closed());
                        });
                        self.mesh_h2_pool.insert(mesh_key.clone(), sender.clone());
                        // Drop single-flight dial guard immediately after publishing the sender
                        // so waiting requests multiplex onto it without waiting for upstream headers.
                        drop(mesh_dial_guard.take());
                        match tokio::time::timeout(MESH_PROXY_TIMEOUT, sender.send_request(req))
                            .await
                        {
                            Ok(Ok(resp)) => Ok(resp.map(|b| b.boxed())),
                            Ok(Err(e)) => {
                                self.mesh_h2_pool
                                    .remove_if(&mesh_key, |_, s| s.is_closed());
                                Err((StatusCode::BAD_GATEWAY, format!("mesh h2 send: {e}")))
                            }
                            Err(_) => Err((
                                StatusCode::GATEWAY_TIMEOUT,
                                "mesh h2 request timed out".into(),
                            )),
                        }
                    }
                    Ok(Err(e)) => Err((StatusCode::BAD_GATEWAY, format!("mesh h2 handshake: {e}"))),
                    Err(_) => Err((
                        StatusCode::GATEWAY_TIMEOUT,
                        "mesh h2 handshake timed out".into(),
                    )),
                }
            } else {
                *req.version_mut() = Version::HTTP_11;
                crate::egress::normalize_request_for_http1(&mut req);
                let client_upg = if is_upgrade {
                    Some(hyper::upgrade::on(&mut req))
                } else {
                    None
                };
                match tokio::time::timeout(
                    MESH_PROXY_TIMEOUT,
                    hyper::client::conn::http1::Builder::new()
                        .preserve_header_case(true)
                        .handshake(TokioIo::new(mesh_stream)),
                )
                .await
                {
                    Ok(Ok((mut sender, conn))) => {
                        tokio::spawn(async move {
                            let _ = conn.with_upgrades().await;
                        });
                        match tokio::time::timeout(MESH_PROXY_TIMEOUT, sender.send_request(req))
                            .await
                        {
                            Ok(Ok(mut resp)) => {
                                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                                    if let Some(in_upg) = client_upg {
                                        let out_upg = hyper::upgrade::on(&mut resp);
                                        let ws_permits = conn_permits.clone();
                                        tokio::spawn(async move {
                                            let _ws_permits = ws_permits;
                                            if let Ok((u_in, u_out)) =
                                                tokio::try_join!(in_upg, out_upg)
                                            {
                                                let mut io_in = TokioIo::new(u_in);
                                                let mut io_out = TokioIo::new(u_out);
                                                let _ = crate::forwarder::copy_bidirectional_with_idle_timeout(
                                                    &mut io_in,
                                                    &mut io_out,
                                                    WS_IDLE_TIMEOUT,
                                                )
                                                .await;
                                            }
                                        });
                                    }
                                }
                                Ok(resp.map(|b| b.boxed()))
                            }
                            Ok(Err(e)) => {
                                Err((StatusCode::BAD_GATEWAY, format!("mesh http1 send: {e}")))
                            }
                            Err(_) => Err((
                                StatusCode::GATEWAY_TIMEOUT,
                                "mesh http1 request timed out".into(),
                            )),
                        }
                    }
                    Ok(Err(e)) => Err((
                        StatusCode::BAD_GATEWAY,
                        format!("mesh http1 handshake: {e}"),
                    )),
                    Err(_) => Err((
                        StatusCode::GATEWAY_TIMEOUT,
                        "mesh http1 handshake timed out".into(),
                    )),
                }
            }
        };

        drop(mesh_dial_guard);

        let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
        match proxy_res {
            Ok(mut resp) => {
                #[cfg(feature = "bench-timing")]
                if bench_timer.enabled {
                    bench_timer.data.mesh_total_us = bench_timer.step_us();
                    if let Some(ev) = resp.headers_mut().remove(exposure_core::bench_timing::EGRESS_TIMING_HEADER) {
                        if let Ok(s) = ev.to_str() {
                            bench_timer.data.merge_egress_header(s);
                        }
                    }
                }
                // Always strip internal mesh header and spoofable edge headers before caching or returning to external clients.
                resp.headers_mut().remove(CACHE_STATUS_HEADER);
                resp.headers_mut().remove("x-waf");
                let upstream_err_hdr = resp
                    .headers_mut()
                    .remove(INTERNAL_UPSTREAM_ERR_HEADER)
                    .as_ref()
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if cache_policy.enabled {
                    let lookup_h = orig_req_headers.as_ref().unwrap();
                    let mut cache_handled = false;
                    // Any `304 Not Modified` confirms our stored body is current — refresh the
                    // entry regardless of whether *we* injected the conditional headers or the
                    // client brought its own `If-None-Match`/`If-Modified-Since`. Skipping the
                    // refresh for client-driven validations left the entry permanently stale and
                    // made every subsequent request revalidate the origin again.
                    if resp.status() == StatusCode::NOT_MODIFIED {
                        if let Some((ref base_key, ref stale_entry)) = stale_fallback {
                            cache_handled = true;
                            if crate::cache::can_revalidate_304(
                                stale_entry,
                                lookup_h,
                                resp.headers(),
                                ingress_injected_conditional,
                            ) {
                                match self.cache.revalidate_304(
                                    &cache_policy,
                                    base_key,
                                    stale_entry,
                                    resp.headers(),
                                ) {
                                    Some(refreshed) => {
                                        self.cache.record_revalidated();
                                        resp = build_response_from_cache(
                                            &refreshed,
                                            &orig_method,
                                            lookup_h,
                                            "REVALIDATED",
                                        );
                                    }
                                    None => {
                                        self.cache.record_bypass();
                                        if resp.headers().contains_key(header::SET_COOKIE)
                                            || lookup_h.contains_key(header::IF_NONE_MATCH)
                                            || lookup_h.contains_key(header::IF_MODIFIED_SINCE)
                                        {
                                            resp.headers_mut().insert(
                                                CACHE_STATUS_HEADER,
                                                HeaderValue::from_static("BYPASS"),
                                            );
                                        } else {
                                            resp = build_response_from_cache(
                                                stale_entry,
                                                &orig_method,
                                                lookup_h,
                                                "BYPASS",
                                            );
                                            resp.headers_mut().insert(
                                                header::CACHE_CONTROL,
                                                HeaderValue::from_static("no-store"),
                                            );
                                        }
                                    }
                                }
                            } else {
                                // Client supplied a conditional validator for a different entity
                                // than our stale cached entry: pass the 304 through without
                                // mutating or poisoning the cached body/ETag.
                                self.cache.record_bypass();
                                resp.headers_mut().insert(
                                    CACHE_STATUS_HEADER,
                                    HeaderValue::from_static("BYPASS"),
                                );
                            }
                        }
                    } else if resp.status().is_server_error() {
                        if let Some((_, ref stale_entry)) = stale_fallback {
                            if stale_entry.is_servable(Instant::now()) {
                                self.cache.record_stale();
                                resp = build_response_from_cache(
                                    stale_entry,
                                    &orig_method,
                                    lookup_h,
                                    "STALE",
                                );
                                cache_handled = true;
                            }
                        }
                    } else if orig_method == http::Method::GET
                        && cache_store_key.is_some()
                        && EdgeCache::response_headers_cacheable(
                            &cache_policy,
                            resp.status(),
                            resp.headers(),
                        )
                    {
                        cache_handled = true;
                        let base_key = cache_store_key.as_ref().unwrap();
                        match maybe_store_in_cache(
                            &self.cache,
                            &cache_policy,
                            base_key,
                            lookup_h,
                            Arc::clone(&self.buffer_sem),
                            resp,
                        )
                        .await
                        {
                            CacheStoreOutcome::Ready(stored) => resp = stored,
                            CacheStoreOutcome::UpstreamStreamError => {
                                // A truncated origin body is an *upstream* failure, not a cache
                                // failure: never turn it into a synthetic 502 while we still hold
                                // a servable copy.
                                if let Some((_, ref stale_entry)) = stale_fallback {
                                    self.cache.record_stale();
                                    resp = build_response_from_cache(
                                        stale_entry,
                                        &orig_method,
                                        lookup_h,
                                        "STALE",
                                    );
                                } else {
                                    resp = Response::builder()
                                        .status(StatusCode::BAD_GATEWAY)
                                        .header(header::CACHE_CONTROL, "no-store")
                                        .body(full_body(
                                            "502 Bad Gateway: upstream body stream truncated",
                                        ))
                                        .unwrap();
                                }
                            }
                        }
                    }
                    if !cache_handled {
                        self.cache.record_bypass();
                        resp.headers_mut()
                            .insert(CACHE_STATUS_HEADER, HeaderValue::from_static("BYPASS"));
                    }
                }
                if let Some(ref fp_token) = fp_inject_token {
                    resp = maybe_inject_fp_beacon(resp, fp_token, &self.buffer_sem).await;
                }
                if !is_exempt
                    && !abuse_lookup_pending
                    && !client_fp.is_scanner
                    && suspicion_score < 50
                    && resp.status().as_u16() < 400
                {
                    self.auto_ban.record_benign_request_with_js_fp(
                        client_ip,
                        tls_ja3,
                        &ua_str,
                        req_js_fp_hash.as_deref(),
                    );
                }
                let cache_hdr = resp
                    .headers()
                    .get(CACHE_STATUS_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                // Make "cache not enabled for this rule" explicit in the access log instead of
                // leaving the badge empty (empty is reserved for requests that never reached the
                // cache stage: guard blocks, redirects, unmatched hosts, …). The `x-cache`
                // response header is intentionally left untouched so clients see nothing.
                let cache_log = cache_hdr
                    .clone()
                    .or_else(|| (!cache_policy.enabled).then(|| "OFF".to_string()));
                let logged_err = if resp.status().is_server_error() {
                    let err_msg = match upstream_err_hdr {
                        Some(msg) => msg,
                        None => {
                            let (rebuilt_resp, summary) = capture_5xx_response_error(resp).await;
                            resp = rebuilt_resp;
                            summary
                        }
                    };
                    if rule.effective_intercept_errors() {
                        resp = build_ingress_5xx_response(
                            resp.status(),
                            &ray_id,
                            true,
                            cfg.resolved_pages.error.as_deref(),
                            &accept_enc,
                        );
                    }
                    Some(err_msg)
                } else {
                    None
                };
                if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
                    attach_ray_id_header(&mut resp, &ray_id);
                }
                let (log_action, w_rule_id, w_category) = match waf_monitor_hit {
                    Some((rid, cat)) => ("waf_monitor", rid, Some(cat)),
                    None if cache_hdr.as_deref() == Some("STALE") => ("cache_stale", None, None),
                    None if resp.status().is_server_error() => ("upstream_error", None, None),
                    // Exempt clients are forwarded without any inspection; tag the log so the
                    // absence of WAF/ban evidence is explainable during incident review.
                    None if is_exempt => ("exempt", None, None),
                    None => ("allow", None, None),
                };
                let status = resp.status().as_u16();
                let mut meta = OwnedAccessLogMeta::from_meta(log_ctx.meta(
                    log_action,
                    cache_log.as_deref(),
                    w_rule_id,
                    w_category,
                ));
                meta.proc_ms = ingress_proc_ms;
                let (resp_parts, resp_body) = resp.into_parts();
                let logged_body = LoggedResponseBody::wrap(
                    resp_body,
                    DeferredAccessLog {
                        logger: Arc::clone(&self.logger),
                        role: "ingress",
                        service_tag: rule.service_tag.clone(),
                        client_ip: client_ip.to_string(),
                        status,
                        latency_ms,
                        bytes_in: Arc::clone(&req_bytes_in),
                        rate_limited: false,
                        challenged: false,
                        challenge_passed: false,
                        error: logged_err,
                        device_type: Some(client_fp.device_type.to_string()),
                        browser_family: Some(client_fp.browser_family.to_string()),
                        os_family: Some(client_fp.os_family.to_string()),
                        client_fp_verified: fp_verified,
                        meta,
                    },
                );
                #[allow(unused_mut)]
                let mut resp = Response::from_parts(resp_parts, logged_body);
                #[cfg(feature = "bench-timing")]
                if bench_timer.enabled {
                    bench_timer.data.resp_post_us = bench_timer.step_us();
                    let b = bench_timer.finish();
                    if let Ok(hv) = HeaderValue::from_str(&b.to_server_timing()) {
                        resp.headers_mut().insert(exposure_core::bench_timing::SERVER_TIMING_HEADER, hv);
                    }
                }
                self.logger
                    .record_fingerprint_with_extras(
                        &rule.service_tag,
                        &host,
                        &client_ip.to_string(),
                        &obs_fp_hash,
                        fp_verified,
                        obs_fp_source,
                        &ua_str,
                        &al_str,
                        client_fp.device_type,
                        client_fp.browser_family,
                        client_fp.os_family,
                        client_fp.is_bot,
                        obs_is_headless,
                        suspicion_score,
                        tls_signal.map(|s| s.cipher_count as u16).unwrap_or(0),
                        tls_signal.map(|s| s.has_alpn).unwrap_or(false),
                        fp_extras.clone(),
                        None,
                        1,
                        0,
                        0,
                    )
                    .await;
                resp
            }
            Err((err_status, err)) => {
                if let Some((_, stale_entry)) = stale_fallback.as_ref().filter(|_| err_status.is_server_error()) {
                    if stale_entry.is_servable(Instant::now()) {
                        self.cache.record_stale();
                        let lookup_h = orig_req_headers.as_ref().unwrap();
                        let mut stale_resp =
                            build_response_from_cache(stale_entry, &orig_method, lookup_h, "STALE");
                        attach_ray_id_header(&mut stale_resp, &ray_id);
                        let status = stale_resp.status().as_u16();
                        let mut meta = OwnedAccessLogMeta::from_meta(log_ctx.meta(
                            "cache_stale",
                            Some("STALE"),
                            None,
                            None,
                        ));
                        meta.proc_ms = ingress_proc_ms;
                        let (resp_parts, resp_body) = stale_resp.into_parts();
                        let logged_body = LoggedResponseBody::wrap(
                            resp_body,
                            DeferredAccessLog {
                                logger: Arc::clone(&self.logger),
                                role: "ingress",
                                service_tag: rule.service_tag.clone(),
                                client_ip: client_ip.to_string(),
                                status,
                                latency_ms,
                                bytes_in: Arc::clone(&req_bytes_in),
                                rate_limited: false,
                                challenged: false,
                                challenge_passed: false,
                                error: None,
                                device_type: Some(client_fp.device_type.to_string()),
                                browser_family: Some(client_fp.browser_family.to_string()),
                                os_family: Some(client_fp.os_family.to_string()),
                                client_fp_verified: fp_verified,
                                meta,
                            },
                        );
                        return Response::from_parts(resp_parts, logged_body);
                    }
                }
                if let Some(suppressed) = self
                    .logger
                    .should_log_warn(&format!("ingress:proxy_err:{}", rule.service_tag))
                {
                    warn!(ray_id = %ray_id, service = %rule.service_tag, error = %err, suppressed, "ingress proxy error");
                }
                self.logger
                    .record_access_log(
                        "ingress",
                        &rule.service_tag,
                        &client_ip.to_string(),
                        err_status.as_u16(),
                        latency_ms,
                        req_bytes_in.load(Ordering::Relaxed),
                        0,
                        false,
                        false,
                        false,
                        Some(err),
                        Some(client_fp.device_type.to_string()),
                        Some(client_fp.browser_family.to_string()),
                        Some(client_fp.os_family.to_string()),
                        fp_verified,
                        {
                            let mut err_meta = log_ctx.meta("upstream_error", None, None, None);
                            err_meta.proc_ms = ingress_proc_ms;
                            err_meta
                        },
                    )
                    .await;
                build_ingress_5xx_response(
                    err_status,
                    &ray_id,
                    rule.effective_intercept_errors(),
                    cfg.resolved_pages.error.as_deref(),
                    &accept_enc,
                )
            }
        }
    }
}

/// Client `Accept-Encoding`, used to gzip locally rendered intercept pages.
fn accept_encoding(headers: &HeaderMap) -> &str {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn build_ingress_5xx_response(
    status: StatusCode,
    ray_id: &str,
    intercept_errors: bool,
    error_html_template: Option<&str>,
    accept_enc: &str,
) -> Response<ProxyBody> {
    let (title, detail) = status_title_and_detail(status);
    if intercept_errors {
        let html = exposure_core::assets::render_exposure_error_html_with_template(
            error_html_template,
            status.as_u16(),
            title,
            detail,
            ray_id,
            None,
        );
        // The built-in page inlines a ~64 KiB SVG; gzip keeps the intercept path cheap in bytes.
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
        return builder.body(full_body(body)).unwrap();
    }
    Response::builder()
        .status(status)
        .header(RAY_ID_HEADER, ray_id)
        .body(full_body(format!("{} {title}", status.as_u16())))
        .unwrap()
}

/// Result of buffering an upstream response in order to store it in the edge cache.
enum CacheStoreOutcome {
    /// Body fully buffered; response is ready to be sent (cached or explicitly bypassed).
    Ready(Response<ProxyBody>),
    /// The upstream body stream failed mid-way. The caller decides how to degrade (serve a
    /// stored copy, or synthesise a 502 when nothing usable is available).
    UpstreamStreamError,
}

/// Collect up to `policy.max_object_bytes` from an eligible upstream response to store in `EdgeCache`.
/// If the response exceeds the single-object limit mid-stream, transparently falls back to streaming via `PrefixBody`.
async fn maybe_store_in_cache(
    cache: &EdgeCache,
    policy: &EffectiveCachePolicy,
    base_key: &str,
    req_headers: &http::HeaderMap,
    buffer_sem: Arc<Semaphore>,
    resp: Response<ProxyBody>,
) -> CacheStoreOutcome {
    let limit = policy.max_object_bytes as usize;
    // Bound concurrent in-flight buffering globally (memory-amplification DoS protection).
    // Under heavy buffering load, bypass cache instead of blocking upstream response streaming.
    let Ok(_buffer_permit) = buffer_sem.try_acquire_owned() else {
        cache.record_bypass();
        let mut resp = resp;
        resp.headers_mut()
            .insert(CACHE_STATUS_HEADER, HeaderValue::from_static("BYPASS"));
        return CacheStoreOutcome::Ready(resp);
    };
    let (mut parts, mut body) = resp.into_parts();
    let mut collected = Vec::new();
    let mut exceeded = false;
    let mut stream_err = false;

    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if collected.len().saturating_add(data.len()) > limit {
                        collected.extend_from_slice(data);
                        exceeded = true;
                        break;
                    }
                    collected.extend_from_slice(data);
                }
            }
            Err(_) => {
                stream_err = true;
                break;
            }
        }
    }

    if stream_err {
        return CacheStoreOutcome::UpstreamStreamError;
    }

    if exceeded {
        cache.record_bypass();
        parts
            .headers
            .insert(CACHE_STATUS_HEADER, HeaderValue::from_static("BYPASS"));
        let chained = PrefixBody {
            prefix: Some(Bytes::from(collected)),
            rest: body,
        };
        return CacheStoreOutcome::Ready(Response::from_parts(parts, chained.boxed()));
    }

    let bytes = Bytes::from(collected);
    let stored = cache.store(
        policy,
        base_key,
        req_headers,
        parts.status,
        &parts.headers,
        bytes.clone(),
    );
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(hv) = HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, hv);
    }
    if stored {
        cache.record_miss();
    } else {
        cache.record_bypass();
    }
    // Only report MISS when the object actually entered the cache; otherwise the response was
    // streamed but rejected by the cacheability guards (Vary/cookie/TTL), which is a BYPASS.
    parts.headers.insert(
        CACHE_STATUS_HEADER,
        HeaderValue::from_static(if stored { "MISS" } else { "BYPASS" }),
    );
    CacheStoreOutcome::Ready(Response::from_parts(parts, full_body(bytes)))
}

/// Inject `<script defer src="/cdn-cgi/fp.js" data-t="..."></script>` into eligible uncompressed 2xx HTML responses.
/// Safely passes through oversized, non-HTML, or high-load responses untouched without stalling normal traffic.
async fn maybe_inject_fp_beacon(
    resp: Response<ProxyBody>,
    fp_token: &str,
    buffer_sem: &Arc<Semaphore>,
) -> Response<ProxyBody> {
    // Non-blocking memory pressure guard: under heavy load, skip passive beacon injection and stream directly!
    let Ok(_buf_permit) = Arc::clone(buffer_sem).try_acquire_owned() else {
        return resp;
    };
    if !resp.status().is_success()
        || resp.status() == StatusCode::NO_CONTENT
        || resp.status() == StatusCode::RESET_CONTENT
        || resp.status() == StatusCode::PARTIAL_CONTENT
    {
        return resp;
    }
    let is_safe_html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let ct_l = ct.to_ascii_lowercase();
            ct_l.starts_with("text/html") && !ct_l.contains("utf-16") && !ct_l.contains("utf-32")
        })
        .unwrap_or(false);
    if !is_safe_html {
        return resp;
    }
    let is_uncompressed = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|ce| ce.trim().is_empty() || ce.eq_ignore_ascii_case("identity"))
        .unwrap_or(true);
    if !is_uncompressed {
        return resp;
    }
    if let Some(cl) = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if cl > MAX_HTML_INJECT_BYTES {
            return resp;
        }
    }

    let (mut parts, mut body) = resp.into_parts();
    let mut collected = Vec::new();
    let mut exceeded = false;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    collected.extend_from_slice(data);
                    if collected.len() > MAX_HTML_INJECT_BYTES {
                        exceeded = true;
                        break;
                    }
                }
            }
            Err(_) => {
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(full_body("502 Bad Gateway: upstream body stream truncated"))
                    .unwrap();
            }
        }
    }

    if exceeded {
        let chained = PrefixBody {
            prefix: Some(Bytes::from(collected)),
            rest: body,
        };
        return Response::from_parts(parts, chained.boxed());
    }

    let snippet = format!(r#"<script defer src="/cdn-cgi/fp.js" data-t="{fp_token}"></script>"#);
    let injected = inject_script_into_html(&collected, snippet.as_bytes());
    parts.headers.remove(header::ETAG);
    parts.headers.remove(header::LAST_MODIFIED);
    parts.headers.remove(header::EXPIRES);
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(hv) = HeaderValue::from_str(&injected.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, hv);
    }
    // Use `no-store` so browsers NEVER cache HTML containing a single-use `data-t` token
    // (otherwise reload -> 304 Not Modified replays the spent token and triggers 403).
    parts
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Response::from_parts(parts, full_body(injected))
}

fn rfind_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    haystack.windows(needle_lower.len()).rposition(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
    })
}

fn inject_script_into_html(html: &[u8], snippet: &[u8]) -> Vec<u8> {
    // Search backwards for the FINAL `</body>` (or `</head>`) so literal `"</body>"` inside
    // inline `<script>` blocks or HTML comments earlier in the document is never corrupted.
    let pos = rfind_ascii_case_insensitive(html, b"</body>")
        .or_else(|| rfind_ascii_case_insensitive(html, b"</head>"))
        .unwrap_or(html.len());
    let mut out = Vec::with_capacity(html.len() + snippet.len());
    out.extend_from_slice(&html[..pos]);
    out.extend_from_slice(snippet);
    out.extend_from_slice(&html[pos..]);
    out
}

fn extract_and_validate_host<B>(
    req: &Request<B>,
    sni: Option<&str>,
) -> std::result::Result<String, &'static str> {
    let mut host_iter = req.headers().get_all(header::HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return Err("400 Bad Request: Multiple Host headers");
    }
    let hdr_host = match first_host {
        Some(v) => {
            let Some(s) = v.to_str().ok().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err("400 Bad Request: Invalid Host header");
            };
            Some(s)
        }
        None => None,
    };
    let uri_auth = req.uri().authority().map(|a| a.as_str());

    if let (Some(h), Some(a)) = (hdr_host, uri_auth) {
        let Some(nh) = parse_valid_host(h) else {
            return Err("400 Bad Request: Invalid Host header");
        };
        let Some(na) = parse_valid_host(a) else {
            return Err("400 Bad Request: Invalid authority");
        };
        if nh != na {
            return Err("400 Bad Request: Host and authority mismatch");
        }
        return Ok(nh);
    }
    if let Some(h) = hdr_host {
        let Some(nh) = parse_valid_host(h) else {
            return Err("400 Bad Request: Invalid Host header");
        };
        return Ok(nh);
    }
    if let Some(a) = uri_auth {
        let Some(na) = parse_valid_host(a) else {
            return Err("400 Bad Request: Invalid authority");
        };
        return Ok(na);
    }
    Ok(sni.unwrap_or("").to_string())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode_simple(v));
            }
        }
    }
    None
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WafBodyReadError {
    Timeout,
    Io,
}

async fn buffer_prefix_for_waf(
    req: Request<ProxyBody>,
    limit: usize,
) -> std::result::Result<(Request<ProxyBody>, Bytes), WafBodyReadError> {
    let (parts, mut body) = req.into_parts();
    let mut collected = Vec::new();
    let mut exceeded = false;
    let mut io_failed = false;
    let read_res = tokio::time::timeout(WAF_BODY_READ_TIMEOUT, async {
        while let Some(frame_res) = body.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        collected.extend_from_slice(data);
                        if collected.len() >= limit {
                            exceeded = true;
                            break;
                        }
                    }
                }
                Err(_) => {
                    io_failed = true;
                    break;
                }
            }
        }
    })
    .await;
    if read_res.is_err() {
        return Err(WafBodyReadError::Timeout);
    }
    if io_failed {
        return Err(WafBodyReadError::Io);
    }
    let inspected_len = collected.len().min(limit);
    let prefix = Bytes::from(collected);
    let inspected = prefix.slice(..inspected_len);
    let rebuilt_body = if exceeded {
        PrefixBody {
            prefix: Some(prefix),
            rest: body,
        }
        .boxed()
    } else {
        full_body(prefix)
    };
    Ok((Request::from_parts(parts, rebuilt_body), inspected))
}

fn waf_request_signature(
    method: &str,
    path: &str,
    query: Option<&str>,
    finding: &WafFinding,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    method.hash(&mut h);
    path.hash(&mut h);
    query.hash(&mut h);
    finding.category.hash(&mut h);
    finding.location.hash(&mut h);
    finding.matched_payload.as_deref().hash(&mut h);
    h.finish()
}

/// Fingerprint of the *offending payload itself*, deliberately ignoring the request form
/// (method, path, query, field name, header name). The same payload resent under a different URL
/// or encoding must still count as a repeat, while a genuinely different payload gets its own
/// budget. The WAF matcher hands us already-decoded field values, so only case folding and
/// whitespace collapsing are applied before hashing.
fn waf_payload_signature(finding: &WafFinding) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match finding
        .matched_payload
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(payload) => {
            1u8.hash(&mut h);
            let mut last_space = false;
            for ch in payload.chars() {
                for lc in ch.to_lowercase() {
                    if lc.is_whitespace() {
                        if !last_space {
                            ' '.hash(&mut h);
                            last_space = true;
                        }
                    } else {
                        lc.hash(&mut h);
                        last_space = false;
                    }
                }
            }
        }
        // No sampled payload (e.g. scanner UA rules): fall back to the rule that fired.
        None => {
            0u8.hash(&mut h);
            finding.category.hash(&mut h);
            finding.rule_id.hash(&mut h);
        }
    }
    h.finish()
}

fn build_waf_block_response(
    finding: &WafFinding,
    intercept_errors: bool,
    browser_nav: bool,
    ray_id: &str,
    error_html_template: Option<&str>,
    accept_enc: &str,
) -> Response<ProxyBody> {
    if intercept_errors && browser_nav {
        let html = exposure_core::assets::render_exposure_error_html_with_template(
            error_html_template,
            403,
            "Request Blocked",
            "Your request was blocked by the edge web application firewall.",
            ray_id,
            None,
        );
        let (body, encoding) =
            exposure_core::assets::maybe_gzip_body(html.into_bytes(), accept_enc);
        let mut builder = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-waf", "BLOCK")
            .header(RAY_ID_HEADER, ray_id)
            .header(header::VARY, "Accept-Encoding");
        if let Some(encoding) = encoding {
            builder = builder.header(header::CONTENT_ENCODING, encoding);
        }
        return builder.body(full_body(body)).unwrap();
    }
    let body = serde_json::json!({
        "error": "waf_blocked",
        "category": finding.category,
        "rule_id": finding.rule_id,
        "ray_id": ray_id,
    })
    .to_string();
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-waf", "BLOCK")
        .header(RAY_ID_HEADER, ray_id)
        .body(full_body(body))
        .unwrap()
}

fn build_rate_limit_response(
    retry_after_secs: u64,
    show_error_page: bool,
    intercept_errors: bool,
    ray_id: &str,
    error_html_template: Option<&str>,
    accept_enc: &str,
) -> Response<ProxyBody> {
    if intercept_errors && show_error_page {
        let html = exposure_core::assets::render_exposure_error_html_with_template(
            error_html_template,
            429,
            "Too Many Requests",
            "Rate limit exceeded. Please try again shortly.",
            ray_id,
            Some(retry_after_secs),
        );
        let (body, encoding) =
            exposure_core::assets::maybe_gzip_body(html.into_bytes(), accept_enc);
        let mut builder = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, retry_after_secs.to_string())
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(RAY_ID_HEADER, ray_id)
            .header(header::VARY, "Accept-Encoding");
        if let Some(encoding) = encoding {
            builder = builder.header(header::CONTENT_ENCODING, encoding);
        }
        return builder.body(full_body(body)).unwrap();
    }
    let body = if show_error_page {
        "Too Many Requests"
    } else {
        "429"
    };
    Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(header::RETRY_AFTER, retry_after_secs.to_string())
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(RAY_ID_HEADER, ray_id)
        .body(full_body(body))
        .unwrap()
}

fn is_browser_navigation(method: &http::Method, headers: &http::HeaderMap) -> bool {
    if method != http::Method::GET && method != http::Method::HEAD {
        return false;
    }
    if let Some(xrw) = headers
        .get("x-requested-with")
        .and_then(|v| v.to_str().ok())
    {
        if xrw.eq_ignore_ascii_case("xmlhttprequest") {
            return false;
        }
    }
    if let Some(mode) = headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()) {
        return mode.eq_ignore_ascii_case("navigate");
    }
    if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        return dest.eq_ignore_ascii_case("document");
    }
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    accept.contains("text/html") || accept.is_empty() || accept == "*/*"
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Frame;

    #[test]
    fn html_injection_targets_last_closing_body_tag() {
        let html = b"<html><body><script>var s = '</body>';</script><p>ok</p></body></html>";
        let out = inject_script_into_html(html, b"<script src=\"/cdn-cgi/fp.js\"></script>");
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("<script>var s = '</body>';</script>"));
        assert!(s.ends_with("<p>ok</p><script src=\"/cdn-cgi/fp.js\"></script></body></html>"));
    }

    #[test]
    fn mesh_request_retry_only_captures_empty_idempotent_requests() {
        let get_req = Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/path?q=1")
            .header("x-test", "1")
            .version(Version::HTTP_2)
            .body(full_body(Bytes::new()))
            .unwrap();
        let bp = MeshRequestRetry::capture(&get_req).expect("empty GET should be retryable");
        let rebuilt = bp.rebuild();
        assert_eq!(rebuilt.method(), http::Method::GET);
        assert_eq!(rebuilt.uri(), get_req.uri());
        assert_eq!(rebuilt.headers().get("x-test").unwrap(), "1");

        let post_req = Request::builder()
            .method(http::Method::POST)
            .uri("https://example.test/submit")
            .body(full_body(Bytes::new()))
            .unwrap();
        assert!(MeshRequestRetry::capture(&post_req).is_none());

        let get_with_body = Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/path")
            .body(full_body(Bytes::from_static(b"payload")))
            .unwrap();
        assert!(MeshRequestRetry::capture(&get_with_body).is_none());

        // HTTP/3 request bodies must expose an accurate size hint so bodyless H3 GETs
        // are retried just like H1/H2 ones. Emptiness is only proven after the H3 stream
        // has ended without any DATA frames.
        let make_h3 = |content_length, received_data, ended, has_trailers| {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let (stop_tx, _stop_rx) = tokio::sync::oneshot::channel();
            drop(tx);
            Request::builder()
                .method(http::Method::GET)
                .uri("https://example.test/h3")
                .version(Version::HTTP_3)
                .body(
                    H3RecvBody {
                        rx,
                        stop_tx: Some(stop_tx),
                        content_length,
                        state: Arc::new(H3BodyState {
                            received_data: AtomicBool::new(received_data),
                            ended: AtomicBool::new(ended),
                            has_trailers: AtomicBool::new(has_trailers),
                        }),
                    }
                    .boxed(),
                )
                .unwrap()
        };
        assert!(MeshRequestRetry::capture(&make_h3(None, false, true, false)).is_some());
        assert!(MeshRequestRetry::capture(&make_h3(None, true, true, false)).is_none());
        assert!(MeshRequestRetry::capture(&make_h3(None, false, false, false)).is_none());
        assert!(MeshRequestRetry::capture(&make_h3(None, false, true, true)).is_none());
        assert!(MeshRequestRetry::capture(&make_h3(Some(0), false, true, false)).is_some());
        assert!(MeshRequestRetry::capture(&make_h3(Some(0), false, false, false)).is_none());
        assert!(MeshRequestRetry::capture(&make_h3(Some(0), false, true, true)).is_none());
        assert!(MeshRequestRetry::capture(&make_h3(Some(5), false, true, false)).is_none());

        let mut no_cl = HeaderMap::new();
        assert_eq!(h3_declared_content_length(&no_cl), None);
        no_cl.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert_eq!(h3_declared_content_length(&no_cl), Some(5));
    }

    struct MockH3ProbeSource {
        data_rx: tokio::sync::mpsc::Receiver<Bytes>,
        trailers: Option<HeaderMap>,
    }

    impl H3BodyProbeSource for MockH3ProbeSource {
        fn probe_data<'a>(
            &'a mut self,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = std::result::Result<Option<Bytes>, ()>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move { Ok(self.data_rx.recv().await) })
        }

        fn probe_trailers<'a>(
            &'a mut self,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = std::result::Result<Option<HeaderMap>, ()>,
                    > + Send
                    + 'a,
            >,
        > {
            let trailers = self.trailers.take();
            Box::pin(async move { Ok(trailers) })
        }
    }

    fn h3_request_from_probe(probe: H3BodyProbe) -> Request<ProxyBody> {
        let (initial_chunk, ended, trailers, received_data) = match probe {
            H3BodyProbe::Data(chunk) => {
                let has_data = chunk.has_remaining();
                (Some(chunk), false, None, has_data)
            }
            H3BodyProbe::End(trailers) => (None, true, trailers, false),
            H3BodyProbe::Unknown | H3BodyProbe::NotProbed => (None, false, None, false),
        };
        let state = Arc::new(H3BodyState {
            received_data: AtomicBool::new(received_data),
            ended: AtomicBool::new(ended),
            has_trailers: AtomicBool::new(trailers.is_some()),
        });
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let stop_tx = if ended {
            if let Some(trailers) = trailers {
                let _ = tx.try_send(Ok(Frame::trailers(trailers)));
            }
            drop(tx);
            None
        } else {
            let (stop_tx, _stop_rx) = tokio::sync::oneshot::channel();
            if let Some(chunk) = initial_chunk {
                if chunk.has_remaining() {
                    let _ = tx.try_send(Ok(Frame::data(chunk)));
                }
            }
            drop(tx);
            Some(stop_tx)
        };
        Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/h3")
            .version(Version::HTTP_3)
            .body(
                H3RecvBody {
                    rx,
                    stop_tx,
                    content_length: None,
                    state,
                }
                .boxed(),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn h3_body_probe_settles_emptiness_before_retry_capture() {
        // Bodyless H3 GET: FIN arrives asynchronously shortly after the receive task would
        // have been spawned. The probe must await it so capture immediately sees exact(0).
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut src = MockH3ProbeSource {
            data_rx: rx,
            trailers: None,
        };
        let fin_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(tx);
        });
        let probe = probe_h3_body(&mut src).await;
        fin_task.await.unwrap();
        assert!(matches!(probe, H3BodyProbe::End(None)));
        let req = h3_request_from_probe(probe);
        assert!(MeshRequestRetry::capture(&req).is_some());

        // DATA frame means the body is not empty, even with no Content-Length.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let mut src = MockH3ProbeSource {
            data_rx: rx,
            trailers: None,
        };
        tx.send(Bytes::from_static(b"x")).await.unwrap();
        let probe = probe_h3_body(&mut src).await;
        assert!(matches!(probe, H3BodyProbe::Data(_)));
        let req = h3_request_from_probe(probe);
        assert!(MeshRequestRetry::capture(&req).is_none());

        // Stream not yet ended within the bounded probe: unknown, so no risky retry.
        let (_tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1);
        let mut src = MockH3ProbeSource {
            data_rx: rx,
            trailers: None,
        };
        let probe = probe_h3_body(&mut src).await;
        assert!(matches!(probe, H3BodyProbe::Unknown));
        let req = h3_request_from_probe(probe);
        assert!(MeshRequestRetry::capture(&req).is_none());

        // Trailers-only end is not treated as a retryable empty body.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", HeaderValue::from_static("1"));
        let mut src = MockH3ProbeSource {
            data_rx: rx,
            trailers: Some(trailers),
        };
        let probe = probe_h3_body(&mut src).await;
        assert!(matches!(probe, H3BodyProbe::End(Some(_))));
        let req = h3_request_from_probe(probe);
        assert!(MeshRequestRetry::capture(&req).is_none());
    }

    #[tokio::test]
    async fn rate_limit_response_degrades_after_initial_error_pages() {
        let html_resp = build_rate_limit_response(5, true, true, "ray1", None, "");
        assert_eq!(html_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            html_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let html_bytes = html_resp.into_body().collect().await.unwrap().to_bytes();
        let html_str = String::from_utf8(html_bytes.to_vec()).unwrap();
        assert!(html_str.contains("<!DOCTYPE html>"));

        let custom_resp = build_rate_limit_response(
            5,
            true,
            true,
            "rayc",
            Some("<html>custom {{status}} {{ray_id}}</html>"),
            "",
        );
        let custom_bytes = custom_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            String::from_utf8(custom_bytes.to_vec()).unwrap(),
            "<html>custom 429 rayc</html>"
        );

        let degraded_resp = build_rate_limit_response(5, false, true, "ray2", None, "");
        assert_eq!(degraded_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            degraded_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        let degraded_bytes = degraded_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&degraded_bytes[..], b"429");
    }

    #[tokio::test]
    async fn intercept_page_is_gzipped_only_when_client_accepts_it() {
        let plain = build_rate_limit_response(5, true, true, "ray-gz", None, "");
        assert!(plain.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            plain.headers().get(header::VARY).unwrap(),
            "Accept-Encoding"
        );

        let gz = build_rate_limit_response(5, true, true, "ray-gz", None, "gzip, deflate");
        assert_eq!(gz.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
        let body = gz.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..2], &[0x1f, 0x8b]);

        let refused = build_rate_limit_response(5, true, true, "ray-gz", None, "gzip;q=0");
        assert!(refused.headers().get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn waf_block_response_renders_json_or_custom_html() {
        let finding = WafFinding {
            category: "sql-injection",
            location: "query",
            confidence: 0.96,
            reasons: vec!["SQL boolean tautology"],
            matched_payload: None,
            rule_id: None,
            rule_msg: None,
        };
        let api_resp = build_waf_block_response(&finding, true, false, "raywaf1", None, "");
        assert_eq!(api_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(api_resp.headers().get("x-waf").unwrap(), "BLOCK");
        assert_eq!(
            api_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );
        let api_bytes = api_resp.into_body().collect().await.unwrap().to_bytes();
        let api_str = String::from_utf8(api_bytes.to_vec()).unwrap();
        assert!(api_str.contains("\"waf_blocked\""));
        assert!(api_str.contains("\"sql-injection\""));
        assert!(api_str.contains("\"raywaf1\""));

        let html_resp = build_waf_block_response(
            &finding,
            true,
            true,
            "raywaf2",
            Some("<html>blocked {{status}} {{ray_id}}</html>"),
            "",
        );
        assert_eq!(html_resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            html_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        let html_bytes = html_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            String::from_utf8(html_bytes.to_vec()).unwrap(),
            "<html>blocked 403 raywaf2</html>"
        );
    }

    #[tokio::test]
    async fn buffer_prefix_for_waf_preserves_full_streaming_body() {
        use futures::stream::iter;
        use http_body_util::StreamBody;

        let chunks = vec![
            Ok::<_, hyper::Error>(Frame::data(Bytes::from_static(b"hello-"))),
            Ok(Frame::data(Bytes::from_static(b"world-"))),
            Ok(Frame::data(Bytes::from_static(b"1234567890"))),
        ];
        let body: ProxyBody = StreamBody::new(iter(chunks)).boxed();
        let req = Request::builder()
            .method("POST")
            .uri("/submit")
            .body(body)
            .unwrap();

        // Limit smaller than total body -> inspects first 10 bytes, preserves entire 22 bytes on rebuilt req
        let (rebuilt, inspected) = buffer_prefix_for_waf(req, 10).await.unwrap();
        assert_eq!(&inspected[..], b"hello-worl");
        let full = rebuilt.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&full[..], b"hello-world-1234567890");
    }

    /// Regression: an ingress-exempt IP (office NAT / our own monitoring range) must still be served
    /// the built-in `/cdn-cgi/*` resources from the edge. These paths have no origin behind them, so
    /// forwarding them upstream (the previous behaviour for exempt clients) turned `/cdn-cgi/fp.js`
    /// into a 404 and silently disabled passive fingerprinting for exactly the networks we exempt.
    #[tokio::test]
    async fn exempt_client_gets_local_cdn_cgi_assets_and_is_never_challenged() {
        use exposure_core::config::{
            AntibotMode, AntibotProfile, EgressConfig, IngressRule, LoggerConfig, NodeRoles,
            RelayConfig, RuleMatch, SegmentConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;

        let tmp_dir = std::env::temp_dir().join(format!("exp-exempt-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-exempt",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                sample_rate: 1.0,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-exempt", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-exempt",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-exempt",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut antibot_sets = BTreeMap::new();
        antibot_sets.insert(
            "always-antibot".to_string(),
            AntibotProfile {
                antibot: AntibotMode::Always,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            rules: vec![IngressRule {
                name: Some("main".into()),
                r#match: RuleMatch {
                    host: Some("exempt.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-web".into(),
                next_peer: "missing-peer".into(),
                antibot: Some("always-antibot".into()),
                js_fp_beacon: Some(false),
                intercept_errors: Some(false),
                cache: None,
                ..Default::default()
            }],
            antibot_sets,
            // Test client is 127.0.0.1: exempting it must not strip edge-owned `/cdn-cgi/*` serving.
            exempt_ips: vec!["127.0.0.1".into()],
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-exempt",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );
        let bound = server
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                tls: false,
                redirect_https: false,
                http3: false,
                tls12: None,
                tls13: None,
                l4_tcp: false,
    tls_passthrough: false,
    default_service: None,
})
            .await
            .unwrap();
        let client = reqwest::Client::new();
        let base = format!("http://{bound}");

        // Passive FP beacon asset is served locally instead of 404'ing through a nonexistent origin.
        let fpjs = client
            .get(format!("{base}/cdn-cgi/fp.js"))
            .header("Host", "exempt.test")
            .send()
            .await
            .unwrap();
        assert_eq!(
            fpjs.status(),
            200,
            "exempt client must receive /cdn-cgi/fp.js from the edge"
        );
        assert!(
            fpjs.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("javascript"),
            "fp.js must be served with a JS content type"
        );
        assert!(fpjs.text().await.unwrap().contains("/cdn-cgi/fp-report"));

        // The PoW challenge page is edge-owned too and must resolve even for exempt clients.
        let pow_page = client
            .get(format!("{base}/cdn-cgi/"))
            .header("Host", "exempt.test")
            .send()
            .await
            .unwrap();
        assert_eq!(pow_page.status(), 200);

        // Exempt clients bypass mitigation entirely: never redirected to /cdn-cgi/.
        let home = client
            .get(format!("{base}/"))
            .header("Host", "exempt.test")
            .send()
            .await
            .unwrap();
        assert!(
            home.headers().get(header::LOCATION).is_none(),
            "exempt client must never be PoW-challenged"
        );
    }

    #[tokio::test]
    async fn live_ingress_waf_evilpot_diverts_verifies_canary_and_caps_cc_flood() {
        use exposure_core::config::{
            EgressConfig, IngressRule, LoggerConfig, NodeRoles, RelayConfig, RuleMatch,
            SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;

        let tmp_dir = std::env::temp_dir().join(format!("exp-ep-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-ep",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-ep", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-ep",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-ep",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "ep-waf".to_string(),
            WafConfig {
                mode: WafMode::Evilpot,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            crs_rules: exposure_core::crs::parse_crs_conf(
                "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
                r#"SecRule REQUEST_URI|ARGS "@rx (?i)(?:\.\./|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal',tag:'attack-lfi',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:union\s+select|or\s+1=1|<script)" "id:942100,phase:2,block,msg:'SQLi/XSS',tag:'attack-sqli',severity:'CRITICAL'""#,
            ).0,
            rules: vec![IngressRule {
                name: Some("main".into()),
                r#match: RuleMatch {
                    host: Some("victim.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-web".into(),
                next_peer: "missing-peer".into(),
                waf: Some("ep-waf".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                cache: None,
                ..Default::default()
            }],
            waf_sets,
            server_header: "exposure-custom-sentinel".into(),
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-ep",
            kp,
            cfg.clone(),
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );
        let bound = server
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                tls: false,
                redirect_https: false,
                http3: false,
                tls12: None,
                tls13: None,
                l4_tcp: false,
    tls_passthrough: false,
    default_service: None,
})
            .await
            .unwrap();

        let client = reqwest::Client::new();
        let base = format!("http://{bound}");

        // 1. Attack triggers WAF -> diverted to Evilpot (stealthy: no X-Exposure-Waf, exact proxy Server header preserved, no backend leak headers)
        let r1 = client
            .get(format!("{base}/download?file=../../../../.env"))
            .header("Host", "victim.test")
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        assert!(r1.headers().get("x-waf").is_none());
        assert!(r1.headers().get("x-powered-by").is_none());
        assert!(r1.headers().get("x-backend-node").is_none());
        assert_eq!(
            r1.headers()
                .get("server")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
            "exposure-custom-sentinel",
            "evilpot response must match proxy Server header to avoid single-request fingerprinting"
        );
        let env_body = r1.text().await.unwrap();
        let canary_key = env_body
            .lines()
            .find_map(|l| l.strip_prefix("ADMIN_BYPASS_TOKEN="))
            .expect("decoy .env must embed canary token")
            .trim()
            .to_string();
        assert!(canary_key.len() >= 16);
        assert!(!canary_key.starts_with("epk_"));

        // 2. Follow-up benign-looking request replaying stolen canary token -> caught & VerifiedExploit!
        let r2 = client
            .get(format!("{base}/api/v1/users"))
            .header("Host", "victim.test")
            .header("Authorization", format!("Bearer {canary_key}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 200);

        let report = server
            .evilpot_report()
            .await
            .expect("evilpot report active");
        assert_eq!(report.canary_verifications, 1);
        assert_eq!(report.verified_attack_sessions, 1);
        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.sessions[0].status, "verified_exploit");

        let alerts = logger.recent_alerts().await;
        assert!(
            alerts
                .iter()
                .any(|a| a.severity == "critical" && a.message.contains("VerifiedExploit")),
            "expected critical alert for VerifiedExploit, got: {alerts:?}"
        );

        // 3. CC flood (>45 requests/min from same IP) degrades cleanly to fast 403
        let mut saw_403 = false;
        for i in 0..50 {
            let r = client
                .get(format!("{base}/search?q=admin'+OR+'1'='1'+--&i={i}"))
                .header("Host", "victim.test")
                .send()
                .await
                .unwrap();
            if r.status() == 403 {
                saw_403 = true;
                break;
            }
        }
        assert!(saw_403, "CC flood against evilpot must degrade to fast 403");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_ingress_evilpot_closes_rule_gaps_and_preserves_xss_session_chain() {
        use exposure_core::config::{
            AntibotMode, AntibotProfile, EgressConfig, IngressRule, LoggerConfig, NodeRoles,
            RelayConfig, RuleMatch, SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;

        let tmp_dir = std::env::temp_dir().join(format!("exp-ep-chain-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-ep2",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-ep2", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-ep2",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-ep2",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut antibot_sets = BTreeMap::new();
        antibot_sets.insert(
            "ep-challenge".to_string(),
            AntibotProfile {
                antibot: AntibotMode::Challenge,
                challenge_threshold: 50,
                ..Default::default()
            },
        );
        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "ep-waf".to_string(),
            WafConfig {
                mode: WafMode::Evilpot,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            crs_rules: exposure_core::crs::parse_crs_conf(
                "REQUEST-930-942-TEST.conf",
                r#"SecRule REQUEST_URI|ARGS "@rx (?i)(?:\.\./|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal',tag:'attack-lfi',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:;|\|)\s*(?:id|ls|echo)\b" "id:932100,phase:2,block,msg:'OS Command Injection',tag:'attack-rce',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)<script" "id:941100,phase:2,block,msg:'XSS',tag:'attack-xss',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:union\s+select|or\s+1=1)" "id:942100,phase:2,block,msg:'SQLi',tag:'attack-sqli',severity:'CRITICAL'""#,
            ).0,
            rules: vec![IngressRule {
                name: Some("main".into()),
                r#match: RuleMatch {
                    host: Some("victim.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-web".into(),
                next_peer: "missing-peer".into(),
                antibot: Some("ep-challenge".into()),
                waf: Some("ep-waf".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                cache: None,
                ..Default::default()
            }],
            antibot_sets,
            waf_sets,
            server_header: "nginx".into(),
            // Disable auto-ban in this multi-payload rule-coverage test so one loopback client
            // can exercise all 6 sequential SQLi/CMDi/XSS/canary traps in a row. The whole point
            // is that distinct payloads keep reaching the honeypot, so the decoy/403 cycle must
            // stay enabled here.
            auto_ban: exposure_core::config::AutoBanConfig {
                inherit: true,
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-ep2",
            kp,
            cfg.clone(),
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );
        let bound = server
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                tls: false,
                redirect_https: false,
                http3: false,
                tls12: None,
                tls13: None,
                l4_tcp: false,
    tls_passthrough: false,
    default_service: None,
})
            .await
            .unwrap();

        // Client that will NOT auto-follow 302 redirects so we verify no 302 is returned
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{bound}");

        // Browser headers that pass default Guard challenge threshold (0 + 0 + 0 = 0 < 50)
        let browser_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36";

        // 1. SQLi tautology `1 OR 1=1`, CMDi `;id;#`, `;ls`, `;echo ok` must ALL hit Evilpot (200), not fall through to missing-peer (502)
        for (q, expected_sub) in [
            ("client_id=1%20OR%201%3D1", "FOUND"),
            ("client_id=%3Bid%3B%23", "uid=1000"),
            ("client_id=%3Bls", "deploy_notes.txt"),
            ("client_id=%3Becho%20ok_rce", "ok_rce"),
        ] {
            let r = client
                .get(format!("{base}/oauth/authorize?{q}"))
                .header("Host", "victim.test")
                .header("User-Agent", browser_ua)
                .header("Accept", "text/html")
                .header("Accept-Language", "en-US,en;q=0.9")
                .header("Sec-Fetch-Mode", "navigate")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200, "query `{q}` must hit evilpot");
            assert_eq!(r.headers().get("server").unwrap(), "nginx");
            let body = r.text().await.unwrap();
            assert!(
                body.contains(expected_sub),
                "query `{q}` expected `{expected_sub}`, got `{body}`"
            );
        }

        // 2. XSS reflects payload and sets admin_session_id; replaying admin_session_id even WITHOUT
        // Accept-Language / Sec-Fetch-Mode (which would normally trigger Guard 302 /cdn-cgi/) returns 200 Admin Console!
        let xss_r = client
            .get(format!(
                "{base}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
            ))
            .header("Host", "victim.test")
            .header("User-Agent", browser_ua)
            .header("Accept", "text/html")
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("Sec-Fetch-Mode", "navigate")
            .send()
            .await
            .unwrap();
        assert_eq!(xss_r.status(), 200);
        let set_cookie = xss_r
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert!(set_cookie.starts_with("admin_session_id="));
        let xss_body = xss_r.text().await.unwrap();
        assert!(xss_body.contains("<script>alert(1)</script>"));

        // Replay admin_session_id without Accept-Language / Sec-Fetch-Mode (score=50 >= challenge_threshold)
        let replay_r = client
            .get(format!("{base}/admin"))
            .header("Host", "victim.test")
            .header("User-Agent", browser_ua)
            .header("Accept", "text/html")
            .header("Cookie", &set_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            replay_r.status(),
            200,
            "replayed admin_session_id must not 302 to /cdn-cgi/"
        );
        let admin_html = replay_r.text().await.unwrap();
        assert!(admin_html.contains("Admin Console"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn abuseipdb_proactively_queries_on_any_request_and_records_in_fingerprints() {
        use exposure_core::config::{
            AbuseIpDbConfig, AntibotMode, AntibotProfile, EgressConfig, IngressRule, LoggerConfig,
            NodeRoles, RelayConfig, RuleMatch, SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicU32;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let abuse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let abuse_addr = abuse_listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = abuse_listener.accept().await else {
                    break;
                };
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"data":{"ipAddress":"118.25.6.39","abuseConfidenceScore":88,"countryCode":"US","isp":"ScannerNet","usageType":"Data Center","isTor":true,"totalReports":25}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!("exp-ab-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-ab",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-ab", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-ab",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-ab",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let abuse_cfg = AbuseIpDbConfig {
            enabled: true,
            api_key: "mock-key".into(),
            lookup_wait_ms: 500,
            challenge_threshold: 25,
            block_threshold: 95, // allow reaching Guard/WAF/404 with score 88 so we test all non-HTML paths
            high_risk_action: AbuseIpDbAction::Monitor,
            cache_ttl_secs: 3600,
            ..Default::default()
        };
        let abuse_client = AbuseIpDbClient::with_endpoint(
            abuse_cfg.clone(),
            format!("http://{abuse_addr}/api/v2/check"),
        );

        let mut antibot_sets = BTreeMap::new();
        antibot_sets.insert(
            "bot-ab".to_string(),
            AntibotProfile {
                antibot: AntibotMode::Challenge,
                block_bots: Some(true),
                ..Default::default()
            },
        );
        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "ep-waf".to_string(),
            WafConfig {
                mode: WafMode::Evilpot,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            rules: vec![IngressRule {
                name: Some("main".into()),
                r#match: RuleMatch {
                    host: Some("victim.test".into()),
                    url_prefix: Some("/api".into()),
                    ..Default::default()
                },
                service_tag: "svc-api".into(),
                next_peer: "missing-peer".into(),
                antibot: Some("bot-ab".into()),
                waf: Some("ep-waf".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                cache: None,
                ..Default::default()
            }],
            antibot_sets,
            waf_sets,
            abuseipdb: abuse_cfg,
            ..Default::default()
        };

        let server = IngressServer::new_with_abuseipdb(
            "ing-ab",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
            abuse_client,
        );

        let public_peer: SocketAddr = "118.25.6.39:54321".parse().unwrap();

        // 1. Unmatched 404 request (no HTML, no matched route) STILL queries AbuseIPDB immediately!
        let (client_io1, server_io1) = tokio::io::duplex(8192);
        let srv1 = Arc::clone(&server);
        tokio::spawn(async move {
            srv1.serve_conn(server_io1, public_peer, false, false, None, None)
                .await;
        });
        let (mut r1, mut w1) = tokio::io::split(client_io1);
        w1.write_all(b"GET /does-not-exist HTTP/1.1\r\nHost: victim.test\r\nUser-Agent: custom-probe/1.0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw_resp1 = Vec::new();
        r1.read_to_end(&mut raw_resp1).await.unwrap();
        let resp1_str = String::from_utf8_lossy(&raw_resp1);
        assert!(
            resp1_str.starts_with("HTTP/1.1 404"),
            "expected 404, got: {resp1_str}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "first appearance must query AbuseIPDB"
        );

        // 2. Second request (Guard 403 on curl) uses cache (hits stays 1) and keeps abuse_score=88 in fingerprint
        let (client_io2, server_io2) = tokio::io::duplex(8192);
        let srv2 = Arc::clone(&server);
        tokio::spawn(async move {
            srv2.serve_conn(server_io2, public_peer, false, false, None, None)
                .await;
        });
        let (mut r2, mut w2) = tokio::io::split(client_io2);
        w2.write_all(b"GET /api/v1/users HTTP/1.1\r\nHost: victim.test\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw_resp2 = Vec::new();
        r2.read_to_end(&mut raw_resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&raw_resp2);
        assert!(
            resp2_str.starts_with("HTTP/1.1 403"),
            "expected 403, got: {resp2_str}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "second request must hit AbuseIPDB cache"
        );

        let (_, _, fps) = logger.drain_for_maintainer().await;
        assert_eq!(
            fps.len(),
            2,
            "expected fingerprints for both 404 and Guard 403"
        );
        for fp in &fps {
            assert_eq!(fp.abuse_score, Some(88));
            assert_eq!(fp.abuse_country.as_deref(), Some("US"));
            assert_eq!(fp.abuse_isp.as_deref(), Some("ScannerNet"));
            assert!(fp.abuse_is_tor);
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn non_browser_clients_pass_while_attacks_tarpit_confirm_and_autoban_ip_and_fingerprint()
    {
        use exposure_core::config::{
            AntibotMode, AntibotProfile, AutoBanConfig, EgressConfig, IngressRule, LoggerConfig,
            NodeRoles, RelayConfig, RuleMatch, SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp_dir = std::env::temp_dir().join(format!("exp-autoban-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-ab-flow",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-ab-flow", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-ab-flow",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-ab-flow",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut antibot_sets = BTreeMap::new();
        antibot_sets.insert(
            "api-antibot".to_string(),
            AntibotProfile {
                antibot: AntibotMode::Challenge,
                // browser_only defaults to false: non-browser API/CLI clients MUST NOT be blindly blocked!
                ..Default::default()
            },
        );
        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "api-waf".to_string(),
            WafConfig {
                mode: WafMode::Evilpot,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            crs_rules: exposure_core::crs::parse_crs_conf(
                "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
                r#"SecRule REQUEST_URI|ARGS "@rx (?i)(?:\.\./|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal',tag:'attack-lfi',severity:'CRITICAL'""#,
            ).0,
            rules: vec![IngressRule {
                name: Some("api".into()),
                r#match: RuleMatch {
                    host: Some("api.example.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-api".into(),
                next_peer: "missing-peer".into(),
                antibot: Some("api-antibot".into()),
                waf: Some("api-waf".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                cache: None,
                ..Default::default()
            }],
            antibot_sets,
            waf_sets,
            auto_ban: AutoBanConfig {
                inherit: true,
                enabled: true,
                ban_ttl_secs: 600,
                max_ban_ttl_secs: 3600,
                confirm_hits: 3,
                ban_fingerprints: true,
                drop_at_tcp: true,
            },
            exempt_ips: vec!["198.51.100.99".to_string()],
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-ab-flow",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );

        let send_raw = |srv: Arc<IngressServer>,
                        peer: SocketAddr,
                        tls_sig: Option<ClientHelloSignal>,
                        raw_req: String| async move {
            let (client_io, server_io) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                srv.serve_conn(server_io, peer, tls_sig.is_some(), false, None, tls_sig)
                    .await;
            });
            let (mut r, mut w) = tokio::io::split(client_io);
            w.write_all(raw_req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };

        let benign_api_peer: SocketAddr = "198.51.100.11:40001".parse().unwrap();
        let attacker_peer: SocketAddr = "198.51.100.66:40002".parse().unwrap();
        let attacker_rotated_peer: SocketAddr = "203.0.113.88:40003".parse().unwrap();

        let attacker_tls = ClientHelloSignal {
            sni: Some("api.example.test".into()),
            tls_version: 0x0303,
            cipher_count: 6,
            extension_count: 5,
            has_alpn: true,
            alpn_h2: false,
            alpn_h3: false,
            has_grease: false,
            supported_groups_count: 2,
            fingerprint: Some("beef00112233445566778899".into()),
            ..Default::default()
        };

        // 1. Honest non-browser API client (`curl/8.5.0`) passes Guard & WAF cleanly (reaches mesh forward -> 502 missing-peer, NOT 403/302!)
        let benign_resp = send_raw(
            Arc::clone(&server),
            benign_api_peer,
            None,
            "GET /v1/health HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: curl/8.5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            benign_resp.starts_with("HTTP/1.1 502"),
            "honest curl API client must pass Guard+WAF and reach forwarder, got: {benign_resp}"
        );

        // 2. Non-browser attacker sends path traversal -> diverted to Evilpot FIRST (200 fake .env with canary, NOT instant 403!)
        let probe_resp = send_raw(
            Arc::clone(&server),
            attacker_peer,
            Some(attacker_tls.clone()),
            "GET /download?file=../../../../.env HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: ExploitKit/9.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            probe_resp.starts_with("HTTP/1.1 200"),
            "initial attack must be diverted to evilpot to waste time, got: {probe_resp}"
        );
        let canary_key = probe_resp
            .lines()
            .find_map(|l| l.strip_prefix("ADMIN_BYPASS_TOKEN="))
            .expect("decoy .env must embed canary token")
            .trim()
            .to_string();
        assert!(
            !server.auto_ban().is_ip_banned_for_tcp(attacker_peer.ip()),
            "single probe must not ban yet before behavior confirmation"
        );

        // 3. Attacker replays stolen canary token -> Evilpot confirms VerifiedExploit and AUTO-BANS IP + composite TLS+UA fingerprint!
        let canary_resp = send_raw(
            Arc::clone(&server),
            attacker_peer,
            Some(attacker_tls.clone()),
            format!(
                "GET /v1/admin/keys HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: ExploitKit/9.0\r\nAuthorization: Bearer {canary_key}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            canary_resp.starts_with("HTTP/1.1 200"),
            "confirming canary replay returns trap response while registering ban, got: {canary_resp}"
        );
        assert!(
            server.auto_ban().is_ip_banned_for_tcp(attacker_peer.ip()),
            "confirmed attacker IP must now be auto-banned at TCP layer"
        );

        // 4. Subsequent benign-looking request from banned attacker IP -> immediately 403 Forbidden (zero upstream / Evilpot cost)!
        let blocked_ip_resp = send_raw(
            Arc::clone(&server),
            attacker_peer,
            Some(attacker_tls.clone()),
            "GET /v1/health HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            blocked_ip_resp.starts_with("HTTP/1.1 403"),
            "banned attacker IP must be immediately blocked on all routes, got: {blocked_ip_resp}"
        );

        // 5. Attacker rotates to a BRAND-NEW IP with the same custom TLS+UA fingerprint -> immediately 403 Forbidden!
        let blocked_fp_resp = send_raw(
            Arc::clone(&server),
            attacker_rotated_peer,
            Some(attacker_tls.clone()),
            "GET /v1/health HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: ExploitKit/9.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            blocked_fp_resp.starts_with("HTTP/1.1 403"),
            "rotating-IP attacker matching banned composite TLS+UA fingerprint must be blocked, got: {blocked_fp_resp}"
        );

        // 6. Legitimate API client remains 100% unaffected!
        let still_ok = send_raw(
            Arc::clone(&server),
            benign_api_peer,
            None,
            "GET /v1/health HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            still_ok.starts_with("HTTP/1.1 502"),
            "legitimate non-browser client must remain unaffected, got: {still_ok}"
        );

        // 7. Evilpot report surfaces active IP & fingerprint bans + drops
        let report = server.evilpot_report().await.expect("report active");
        assert!(report.active_ip_bans >= 1);
        assert!(report.active_fp_bans >= 1);
        assert!(report.total_ban_drops >= 3);
        assert!(!report.active_bans.is_empty());

        // 8. Exempt IP bypasses everything: same banned TLS+UA fingerprint AND an attack payload,
        //    yet the request is forwarded (502 missing peer) instead of 403 / Evilpot diversion.
        let exempt_peer: SocketAddr = "198.51.100.99:40004".parse().unwrap();
        let exempt_resp = send_raw(
            Arc::clone(&server),
            exempt_peer,
            Some(attacker_tls.clone()),
            "GET /download?file=../../../../.env HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: ExploitKit/9.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            exempt_resp.starts_with("HTTP/1.1 502"),
            "exempt IP must bypass ban + WAF + Evilpot and reach the forwarder, got: {exempt_resp}"
        );
        assert!(
            !server.auto_ban().is_ip_banned_for_tcp(exempt_peer.ip()),
            "exempt IP must never be auto-banned"
        );
        assert!(
            !server
                .evilpot_report()
                .await
                .expect("report active")
                .active_bans
                .iter()
                .any(|b| b.target == "198.51.100.99"),
            "exempt IP must not appear in any ban record"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn ingress_access_logs_record_urls_redacted_query_and_security_actions() {
        use exposure_core::config::{
            AntibotMode, AntibotProfile, EgressConfig, IngressRule, LoggerConfig, NodeRoles,
            RelayConfig, RuleMatch, SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp_dir = std::env::temp_dir().join(format!("exp-url-log-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-url-log",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-url-log", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-url-log",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-url-log",
            NodeRoles {
                ingress: true,
                egress: false,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut antibot_sets = BTreeMap::new();
        antibot_sets.insert(
            "api-antibot".to_string(),
            AntibotProfile {
                antibot: AntibotMode::Challenge,
                ..Default::default()
            },
        );
        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "api-waf".to_string(),
            WafConfig {
                mode: WafMode::Evilpot,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            rules: vec![IngressRule {
                name: Some("api".into()),
                r#match: RuleMatch {
                    host: Some("api.example.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-api".into(),
                next_peer: "missing-peer".into(),
                antibot: Some("api-antibot".into()),
                waf: Some("api-waf".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                cache: None,
                ..Default::default()
            }],
            antibot_sets,
            waf_sets,
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-url-log",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );

        let send_raw = |srv: Arc<IngressServer>, peer: SocketAddr, raw_req: String| async move {
            let (client_io, server_io) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                srv.serve_conn(server_io, peer, false, false, None, None)
                    .await;
            });
            let (mut r, mut w) = tokio::io::split(client_io);
            w.write_all(raw_req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };

        // 1. Matched host request carrying sensitive query params & referer query
        let _ = send_raw(
            Arc::clone(&server),
            "198.51.100.21:41001".parse().unwrap(),
            "GET /v1/orders?token=supersecret999&page=2 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: curl/8.5.0\r\nReferer: https://app.example.test/checkout?api_key=leak123\r\nConnection: close\r\n\r\n".into(),
        )
        .await;

        // 2. Unmatched host -> 421 Misdirected Request logged under `_unmatched` with `action = "unmatched"`
        let unmatched_resp = send_raw(
            Arc::clone(&server),
            "198.51.100.22:41002".parse().unwrap(),
            "GET /unknown-route?foo=bar HTTP/1.1\r\nHost: unknown.example.test\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(
            unmatched_resp.starts_with("HTTP/1.1 421"),
            "{unmatched_resp}"
        );

        // 3. Attack payload -> Evilpot diversion logged with `action = "evilpot"` & `waf_category`
        let _ = send_raw(
            Arc::clone(&server),
            "198.51.100.23:41003".parse().unwrap(),
            "GET /.env?id=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: sqlmap/1.8\r\nConnection: close\r\n\r\n".into(),
        )
        .await;

        let (records, _summaries, _fps) = logger.drain_for_maintainer().await;
        assert!(
            records.len() >= 3,
            "expected >=3 URL log records, got {}",
            records.len()
        );

        let r_orders = records
            .iter()
            .find(|r| r.path.as_deref() == Some("/v1/orders"))
            .expect("missing /v1/orders log record");
        assert_eq!(r_orders.method.as_deref(), Some("GET"));
        assert_eq!(r_orders.host.as_deref(), Some("api.example.test"));
        assert_eq!(r_orders.scheme.as_deref(), Some("http"));
        assert_eq!(r_orders.protocol.as_deref(), Some("HTTP/1.1"));
        assert_eq!(r_orders.query.as_deref(), Some("token=[REDACTED]&page=2"));
        assert_eq!(
            r_orders.referer.as_deref(),
            Some("https://app.example.test/checkout")
        );
        assert!(
            r_orders
                .ray_id
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
        );

        let r_unmatched = records
            .iter()
            .find(|r| r.path.as_deref() == Some("/unknown-route"))
            .expect("missing /unknown-route unmatched record");
        assert_eq!(r_unmatched.status, 421);
        assert_eq!(r_unmatched.service_tag, "_unmatched");
        assert_eq!(r_unmatched.action.as_deref(), Some("unmatched"));
        assert_eq!(r_unmatched.host.as_deref(), Some("unknown.example.test"));

        let r_evilpot = records
            .iter()
            .find(|r| r.path.as_deref() == Some("/.env"))
            .expect("missing /.env evilpot record");
        assert_eq!(r_evilpot.action.as_deref(), Some("evilpot"));
        assert!(r_evilpot.waf_category.is_some());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn ingress_local_geoip_enforces_region_block_challenge_evilpot_and_logs_country() {
        use exposure_core::config::{
            AutoBanConfig, EgressConfig, GeoPolicyConfig, GeoRule, GeoRuleAction, IngressRule,
            LoggerConfig, NodeRoles, RelayConfig, RuleMatch, SegmentConfig,
        };
        use exposure_core::geoip::GeoIpDatabase;
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp_dir = std::env::temp_dir().join(format!("exp-geo-ing-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-geo",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: true,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-geo", kp.clone(), false, vec![], Default::default());
        let egress = crate::egress::EgressHandler::new(
            "ing-geo",
            EgressConfig::default(),
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-geo",
            NodeRoles {
                ingress: true,
                ..Default::default()
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut geo_sets = BTreeMap::new();
        geo_sets.insert(
            "geo-policy".to_string(),
            GeoPolicyConfig {
                enabled: true,
                deny_regions: vec!["AU".into()],
                deny_action: GeoRuleAction::Block,
                rules: vec![
                    GeoRule {
                        regions: vec!["US".into()],
                        action: GeoRuleAction::Challenge,
                        suspicion_boost: 0,
                        note: Some("verify-us".into()),
                    },
                    GeoRule {
                        regions: vec!["CH".into()],
                        action: GeoRuleAction::Evilpot,
                        suspicion_boost: 0,
                        note: Some("trap-ch".into()),
                    },
                    GeoRule {
                        regions: vec!["CN".into()],
                        action: GeoRuleAction::Allow,
                        suspicion_boost: 0,
                        note: None,
                    },
                ],
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            clearance_secret: "super-secret-geo-clearance-key-0123456789abcdef".into(),
            rules: vec![IngressRule {
                name: Some("web".into()),
                r#match: RuleMatch {
                    host: Some("geo.example.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-geo".into(),
                next_peer: "missing-peer".into(),
                geo: Some("geo-policy".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                ..Default::default()
            }],
            geo_sets,
            auto_ban: AutoBanConfig {
                inherit: true,
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-geo",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );
        let v4_csv = "\
1.1.1.0,1.1.1.255,AU
8.8.8.0,8.8.8.255,US
9.9.9.0,9.9.9.255,CH
114.114.114.0,114.114.115.255,CN
";
        server
            .geoip()
            .set_database_for_test(GeoIpDatabase::parse_csv_ranges(
                Some(v4_csv),
                None,
                "test",
                1_700_000_000,
            ));

        let send_browser = |srv: Arc<IngressServer>, ip: &str| {
            let addr: SocketAddr = format!("{ip}:42000").parse().unwrap();
            async move {
                let (client_io, server_io) = tokio::io::duplex(16384);
                tokio::spawn(async move {
                    srv.serve_conn(server_io, addr, false, false, None, None)
                        .await;
                });
                let (mut r, mut w) = tokio::io::split(client_io);
                w.write_all(b"GET /.env HTTP/1.1\r\nHost: geo.example.test\r\nUser-Agent: Mozilla/5.0 Chrome/126\r\nAccept: text/html\r\nSec-Fetch-Mode: navigate\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                r.read_to_end(&mut buf).await.unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            }
        };

        // 1. AU (1.1.1.1) -> geo_block (403)
        let r_au = send_browser(Arc::clone(&server), "1.1.1.1").await;
        assert!(
            r_au.starts_with("HTTP/1.1 403"),
            "expected AU 403, got: {r_au}"
        );

        // 2. US (8.8.8.8) -> geo_challenge (302 /cdn-cgi/)
        let r_us = send_browser(Arc::clone(&server), "8.8.8.8").await;
        assert!(
            r_us.starts_with("HTTP/1.1 302"),
            "expected US 302 challenge, got: {r_us}"
        );

        // 3. CH (9.9.9.9) -> geo_evilpot (200 decoy)
        let r_ch = send_browser(Arc::clone(&server), "9.9.9.9").await;
        assert!(
            r_ch.starts_with("HTTP/1.1 200"),
            "expected CH evilpot 200, got: {r_ch}"
        );

        // 4. CN (114.114.114.114) -> Allowed past GeoIP -> misses peer -> 502 with CN country logged
        let r_cn = send_browser(Arc::clone(&server), "114.114.114.114").await;
        assert!(
            r_cn.starts_with("HTTP/1.1 502"),
            "expected CN 502 past Geo, got: {r_cn}"
        );

        let (recs, _, fps) = logger.drain_for_maintainer().await;
        assert!(
            recs.iter()
                .any(|r| r.client_country.as_deref() == Some("AU")
                    && r.action.as_deref() == Some("geo_block"))
        );
        assert!(
            recs.iter()
                .any(|r| r.client_country.as_deref() == Some("US")
                    && r.action.as_deref() == Some("geo_challenge"))
        );
        assert!(
            recs.iter()
                .any(|r| r.client_country.as_deref() == Some("CH")
                    && r.action.as_deref() == Some("geo_evilpot"))
        );
        assert!(
            recs.iter()
                .any(|r| r.client_country.as_deref() == Some("CN"))
        );
        assert!(
            fps.iter().any(|f| f.geo_country.as_deref() == Some("AU")
                && f.geo_continent.as_deref() == Some("OC"))
        );
        assert!(
            fps.iter().any(|f| f.geo_country.as_deref() == Some("US")
                && f.geo_continent.as_deref() == Some("NA"))
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn waf_block_is_not_5xx_or_pow_and_backend_5xx_logs_error_and_unified_ray_id() {
        use exposure_core::config::{
            EgressConfig, EgressServiceConfig, IngressRule, LoggerConfig, NodeRoles, RelayConfig,
            RuleMatch, SegmentConfig, TrustedOrigin, WafConfig,
        };
        use exposure_link::LinkManager;
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = backend_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        if req.uri().path() == "/boom" {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .header(INTERNAL_UPSTREAM_ERR_HEADER, "spoofed-by-origin")
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"error":"database deadlock on orders"}"#,
                                    )))
                                    .unwrap(),
                            );
                        }
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!("exp-ray-5xx-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "node-ray",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("node-ray", kp.clone(), false, vec![], Default::default());
        let mut services = BTreeMap::new();
        services.insert(
            "svc-pass".to_string(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: Default::default(),
                tls: Some(false),
                ca_cert_path: None,
                insecure_skip_verify: Some(false),
                allow_from: vec!["node-ray".into()],
                allow_any_origin: Some(false),
                timeout_ms: 5000,
                intercept_errors: Some(false),
                local_health_check: None,
                proxy_protocol_v2: None,
},
        );
        services.insert(
            "svc-intercept".to_string(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: Default::default(),
                tls: Some(false),
                ca_cert_path: None,
                insecure_skip_verify: Some(false),
                allow_from: vec!["node-ray".into()],
                allow_any_origin: Some(false),
                timeout_ms: 5000,
                intercept_errors: Some(true),
                local_health_check: None,
                proxy_protocol_v2: None,
},
        );
        let egress = crate::egress::EgressHandler::new(
            "node-ray",
            EgressConfig {
                services,
                ..Default::default()
            },
            vec![TrustedOrigin {
                node_tag: "node-ray".into(),
                public_key: kp.public_key_b64(),
            }],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "node-ray",
            NodeRoles {
                ingress: true,
                egress: true,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "waf-blk".to_string(),
            WafConfig {
                mode: WafMode::Block,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            crs_rules: exposure_core::crs::parse_crs_conf(
                "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
                r#"SecRule REQUEST_URI|ARGS "@rx (?i)(?:\.\./|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal',tag:'attack-lfi',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:union\s+select|or\s+1=1|<script)" "id:942100,phase:2,block,msg:'SQLi/XSS',tag:'attack-sqli',severity:'CRITICAL'""#,
            ).0,
            rules: vec![
                IngressRule {
                    name: Some("pass".into()),
                    r#match: RuleMatch {
                        host: Some("pass.example.test".into()),
                        ..Default::default()
                    },
                    service_tag: "svc-pass".into(),
                    next_peer: "node-ray".into(),
                    waf: Some("waf-blk".into()),
                    intercept_errors: Some(false),
                    js_fp_beacon: Some(false),
                    ..Default::default()
                },
                IngressRule {
                    name: Some("intercept".into()),
                    r#match: RuleMatch {
                        host: Some("intercept.example.test".into()),
                        ..Default::default()
                    },
                    service_tag: "svc-intercept".into(),
                    next_peer: "node-ray".into(),
                    waf: Some("waf-blk".into()),
                    intercept_errors: Some(true),
                    js_fp_beacon: Some(false),
                    ..Default::default()
                },
            ],
            waf_sets,
            ..Default::default()
        };

        let server = IngressServer::new(
            "node-ray",
            kp,
            cfg,
            8,
            fwd,
            DynamicCertResolver::new(),
            Arc::clone(&logger),
        );

        let send_raw = |srv: Arc<IngressServer>, raw_req: String| async move {
            let (client_io, server_io) = tokio::io::duplex(16384);
            tokio::spawn(async move {
                srv.serve_conn(
                    server_io,
                    "198.51.100.77:43001".parse().unwrap(),
                    false,
                    false,
                    None,
                    None,
                )
                .await;
            });
            let (mut r, mut w) = tokio::io::split(client_io);
            w.write_all(raw_req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            r.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        };
        let extract_header = |raw_resp: &str, name: &str| -> Option<String> {
            raw_resp
                .split("\r\n\r\n")
                .next()
                .unwrap_or("")
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case(name) {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
        };

        // 1. WAF block -> 403, NOT counted as 5xx or PoW challenge
        let waf_resp = send_raw(
            Arc::clone(&server),
            "GET /search?q=1%20UNION%20SELECT%201 HTTP/1.1\r\nHost: pass.example.test\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(waf_resp.starts_with("HTTP/1.1 403"), "{waf_resp}");
        let waf_ray =
            extract_header(&waf_resp, RAY_ID_HEADER).expect("missing ray header on waf 403");

        let (waf_recs, waf_sums, _) = logger.drain_for_maintainer().await;
        assert!(
            waf_sums.iter().all(|s| s.errors == 0),
            "WAF 403 must never increment 5xx errors"
        );
        assert!(
            waf_sums.iter().all(|s| s.challenges_issued == 0),
            "WAF 403 must not increment PoW challenges_issued"
        );
        assert_eq!(
            waf_sums.iter().map(|s| s.blocked).sum::<u64>(),
            1,
            "WAF 403 must increment blocked"
        );
        let waf_rec = waf_recs
            .iter()
            .find(|r| r.ray_id.as_deref() == Some(waf_ray.as_str()))
            .expect("missing WAF log record by ray_id");
        assert_eq!(waf_rec.status, 403);
        assert_eq!(waf_rec.action.as_deref(), Some("waf_block"));
        assert!(!waf_rec.challenged);

        // 2. Backend 500 with intercept_errors = false -> raw body passed through, x-exposure-ray present, both ingress & egress log backend error + shared ray_id
        let pass_500 = send_raw(
            Arc::clone(&server),
            "GET /boom HTTP/1.1\r\nHost: pass.example.test\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(pass_500.starts_with("HTTP/1.1 500"), "{pass_500}");
        assert!(
            pass_500.contains("database deadlock on orders"),
            "{pass_500}"
        );
        assert!(
            extract_header(&pass_500, INTERNAL_UPSTREAM_ERR_HEADER).is_none(),
            "internal header leaked"
        );
        let pass_ray =
            extract_header(&pass_500, RAY_ID_HEADER).expect("missing x-ray-id on 500");

        let (pass_recs, _, _) = logger.drain_for_maintainer().await;
        let ing_pass = pass_recs
            .iter()
            .find(|r| r.role == "ingress" && r.ray_id.as_deref() == Some(pass_ray.as_str()))
            .expect("missing ingress 500 log for ray_id");
        let eg_pass = pass_recs
            .iter()
            .find(|r| r.role == "egress" && r.ray_id.as_deref() == Some(pass_ray.as_str()))
            .expect("missing egress 500 log for ray_id");
        assert_eq!(ing_pass.action.as_deref(), Some("upstream_error"));
        assert_eq!(eg_pass.action.as_deref(), Some("upstream_error"));
        assert!(
            ing_pass
                .error
                .as_deref()
                .unwrap_or("")
                .contains("database deadlock on orders"),
            "ingress error: {:?}",
            ing_pass.error
        );
        assert!(
            eg_pass
                .error
                .as_deref()
                .unwrap_or("")
                .contains("database deadlock on orders"),
            "egress error: {:?}",
            eg_pass.error
        );

        // 3. Backend 500 with intercept_errors = true -> client gets generic HTML error page with Ray ID (no backend error leak), logs STILL capture backend error
        let int_500 = send_raw(
            Arc::clone(&server),
            "GET /boom HTTP/1.1\r\nHost: intercept.example.test\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".into(),
        )
        .await;
        assert!(int_500.starts_with("HTTP/1.1 500"), "{int_500}");
        let int_ray = extract_header(&int_500, RAY_ID_HEADER)
            .expect("missing x-ray-id on intercepted 500");
        assert!(
            int_500.contains(&int_ray),
            "HTML error page must include ray_id: {int_500}"
        );
        assert!(
            !int_500.contains("database deadlock on orders"),
            "intercepted response must not leak backend error"
        );
        assert!(
            extract_header(&int_500, INTERNAL_UPSTREAM_ERR_HEADER).is_none(),
            "internal header leaked"
        );

        let (int_recs, _, _) = logger.drain_for_maintainer().await;
        let ing_int = int_recs
            .iter()
            .find(|r| r.role == "ingress" && r.ray_id.as_deref() == Some(int_ray.as_str()))
            .expect("missing ingress intercepted 500 log for ray_id");
        let eg_int = int_recs
            .iter()
            .find(|r| r.role == "egress" && r.ray_id.as_deref() == Some(int_ray.as_str()))
            .expect("missing egress intercepted 500 log for ray_id");
        assert_eq!(ing_int.action.as_deref(), Some("upstream_error"));
        assert_eq!(eg_int.action.as_deref(), Some("upstream_error"));
        assert!(
            ing_int
                .error
                .as_deref()
                .unwrap_or("")
                .contains("database deadlock on orders"),
            "ingress intercepted error: {:?}",
            ing_int.error
        );
        assert!(
            eg_int
                .error
                .as_deref()
                .unwrap_or("")
                .contains("database deadlock on orders"),
            "egress intercepted error: {:?}",
            eg_int.error
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_ingress_http3_quic_alt_svc_post_and_autoban() {
        use exposure_core::config::{
            AutoBanConfig, BackendProtocol, EgressConfig, EgressServiceConfig, IngressRule,
            LoggerConfig, NodeRoles, RelayConfig, RuleMatch, SegmentConfig, WafConfig,
        };
        use exposure_link::LinkManager;
        use http_body_util::Full;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use std::collections::BTreeMap;

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ED25519,
                    SignatureScheme::RSA_PSS_SHA256,
                ]
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // 1. Local HTTP/1.1 echo backend
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = backend_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_string();
                        if path == "/upload-h3" {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let msg = format!("post:{}", String::from_utf8_lossy(&body));
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(msg)))
                                    .unwrap(),
                            );
                        }
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from("h3-ok")))
                                .unwrap(),
                        )
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // 2. Ingress + co-located Egress node with TLS + HTTP/3 listener
        let tmp_dir = std::env::temp_dir().join(format!("exp-h3-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-h3",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-h3", kp.clone(), false, vec![], Default::default());
        let mut eg_services = BTreeMap::new();
        eg_services.insert(
            "svc-h3".into(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: BackendProtocol::Http1,
                tls: Some(false),
                ca_cert_path: None,
                insecure_skip_verify: Some(false),
                allow_from: vec!["ing-h3".into()],
                allow_any_origin: Some(false),
                timeout_ms: 5000,
                intercept_errors: Some(false),
                local_health_check: None,
                proxy_protocol_v2: None,
},
        );
        let egress = crate::egress::EgressHandler::new(
            "ing-h3",
            EgressConfig {
                services: eg_services,
                ..Default::default()
            },
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-h3",
            NodeRoles {
                ingress: true,
                egress: true,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let cert_resolver = DynamicCertResolver::new();
        let (cert_pem, key_pem) = crate::tls::generate_self_signed_pem("h3.example.test").unwrap();
        cert_resolver
            .load_from_pem("h3.example.test", &cert_pem, &key_pem)
            .unwrap();

        let mut waf_sets = BTreeMap::new();
        waf_sets.insert(
            "waf-blk".into(),
            WafConfig {
                mode: WafMode::Block,
                ..Default::default()
            },
        );
        let cfg = IngressConfig {
            crs_rules: exposure_core::crs::parse_crs_conf(
                "REQUEST-930-942-H3.conf",
                r#"SecRule REQUEST_URI|ARGS "@rx (?i)(?:\.\./|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal',tag:'attack-lfi',severity:'CRITICAL'"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:union\s+select|or\s+1=1)" "id:942100,phase:2,block,msg:'SQLi',tag:'attack-sqli',severity:'CRITICAL'""#,
            ).0,
            rules: vec![IngressRule {
                name: Some("h3-rule".into()),
                r#match: RuleMatch {
                    host: Some("h3.example.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-h3".into(),
                next_peer: "local".into(),
                waf: Some("waf-blk".into()),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                ..Default::default()
            }],
            waf_sets,
            auto_ban: AutoBanConfig {
                inherit: true,
                enabled: true,
                confirm_hits: 2,
                ..Default::default()
            },
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-h3",
            kp,
            cfg,
            8,
            fwd,
            cert_resolver,
            Arc::clone(&logger),
        );
        let bound = server
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                tls: true,
                redirect_https: false,
                http3: true,
                tls12: None,
                tls13: None,
                l4_tcp: false,
    tls_passthrough: false,
    default_service: None,
})
            .await
            .unwrap();

        // 3. Verify TCP HTTPS advertises Alt-Svc for HTTP/3 on the same port
        let tcp_client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("h3.example.test", bound)
            .build()
            .unwrap();
        let tcp_resp = tcp_client
            .get(format!("https://h3.example.test:{}/hello-h3", bound.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(tcp_resp.status(), 200);
        assert_eq!(
            tcp_resp
                .headers()
                .get(header::ALT_SVC)
                .and_then(|v| v.to_str().ok()),
            Some(format!("h3=\":{}\"; ma=86400", bound.port()).as_str())
        );

        // 4. Connect a real QUIC + HTTP/3 client to the exact same UDP port
        let mut tls_client_cfg =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_no_client_auth();
        tls_client_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let quic_client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_cfg).unwrap(),
        ));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quic_client_cfg);

        let conn = endpoint
            .connect(bound, "h3.example.test")
            .unwrap()
            .await
            .expect("QUIC handshake should succeed");
        let (mut driver, mut send_req) =
            h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // 4a. GET over HTTP/3
        let mut get_stream = send_req
            .send_request(
                Request::get(format!("https://h3.example.test:{}/hello-h3", bound.port()))
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        get_stream.finish().await.unwrap();
        let get_resp = get_stream.recv_response().await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        assert!(get_resp.headers().contains_key(RAY_ID_HEADER));
        let mut get_body = Vec::new();
        while let Some(mut chunk) = get_stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let s = chunk.chunk();
                get_body.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        assert_eq!(String::from_utf8_lossy(&get_body), "h3-ok");

        // 4b. Streaming POST body over HTTP/3
        let mut post_stream = send_req
            .send_request(
                Request::post(format!("https://h3.example.test:{}/upload-h3", bound.port()))
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        post_stream
            .send_data(Bytes::from_static(b"hello-quic-body"))
            .await
            .unwrap();
        post_stream.finish().await.unwrap();
        let post_resp = post_stream.recv_response().await.unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let mut post_body = Vec::new();
        while let Some(mut chunk) = post_stream.recv_data().await.unwrap() {
            while chunk.has_remaining() {
                let s = chunk.chunk();
                post_body.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        assert_eq!(String::from_utf8_lossy(&post_body), "post:hello-quic-body");

        // 4c. Two distinct WAF attacks over HTTP/3 -> 403 + triggers AutoBan (confirm_hits = 2)
        for path in [
            "/search?q=1%20UNION%20SELECT%201",
            "/cmd?x=cat%20/etc/passwd",
        ] {
            let mut atk_stream = send_req
                .send_request(
                    Request::get(format!("https://h3.example.test:{}{path}", bound.port()))
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            atk_stream.finish().await.unwrap();
            let atk_resp = atk_stream.recv_response().await.unwrap();
            assert_eq!(atk_resp.status(), StatusCode::FORBIDDEN);
        }

        // 4d. Access log recorded HTTP/3 protocol
        let (recs, _, _) = logger.drain_for_maintainer().await;
        assert!(
            recs.iter()
                .any(|r| r.protocol.as_deref() == Some("HTTP/3") && r.status == 200),
            "expected HTTP/3 access log record, got: {recs:?}"
        );

        // 5. AutoBan must refuse subsequent QUIC connections from banned 127.0.0.1 at accept
        let banned_conn = endpoint
            .connect(bound, "h3.example.test")
            .unwrap()
            .await;
        assert!(
            banned_conn.is_err(),
            "banned IP must be refused at QUIC accept"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn live_ingress_http3_quic_and_tls_fingerprinting() {
        use exposure_core::config::{
            AutoBanConfig, BackendProtocol, EgressConfig, EgressServiceConfig, IngressRule,
            LoggerConfig, NodeRoles, RelayConfig, RuleMatch, SegmentConfig,
        };
        use exposure_link::LinkManager;
        use http_body_util::Full;
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use std::collections::BTreeMap;

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ED25519,
                    SignatureScheme::RSA_PSS_SHA256,
                ]
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = backend_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from("fp-ok")))
                                .unwrap(),
                        )
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!("exp-h3-fp-test-{}", Uuid::new_v4()));
        let logger = NodeLogger::new(
            "ing-h3-fp",
            LoggerConfig {
                hmac_key: generate_random_secret_hex(32),
                store_raw_ip: false,
                sample_rate: 1.0,
                hll_precision: 10,
                segment: SegmentConfig {
                    dir: tmp_dir.to_string_lossy().to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

        let kp = NodeKeyPair::generate();
        let lm = LinkManager::new("ing-h3-fp", kp.clone(), false, vec![], Default::default());
        let mut eg_services = BTreeMap::new();
        eg_services.insert(
            "svc-h3-fp".into(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: BackendProtocol::Http1,
                tls: Some(false),
                ca_cert_path: None,
                insecure_skip_verify: Some(false),
                allow_from: vec!["ing-h3-fp".into()],
                allow_any_origin: Some(false),
                timeout_ms: 5000,
                intercept_errors: Some(false),
                local_health_check: None,
                proxy_protocol_v2: None,
},
        );
        let egress = crate::egress::EgressHandler::new(
            "ing-h3-fp",
            EgressConfig {
                services: eg_services,
                ..Default::default()
            },
            vec![],
            Arc::clone(&logger),
        );
        let (fwd, _rx) = Forwarder::new(
            "ing-h3-fp",
            NodeRoles {
                ingress: true,
                egress: true,
                relay: false,
                maintainer: false,
            },
            RelayConfig::default(),
            lm,
            egress,
            Arc::clone(&logger),
        );

        let cert_resolver = DynamicCertResolver::new();
        let (cert_pem, key_pem) = crate::tls::generate_self_signed_pem("fp.h3.test").unwrap();
        cert_resolver
            .load_from_pem("fp.h3.test", &cert_pem, &key_pem)
            .unwrap();

        let cfg = IngressConfig {
            rules: vec![IngressRule {
                name: Some("h3-fp-rule".into()),
                r#match: RuleMatch {
                    host: Some("fp.h3.test".into()),
                    ..Default::default()
                },
                service_tag: "svc-h3-fp".into(),
                next_peer: "local".into(),
                intercept_errors: Some(false),
                js_fp_beacon: Some(false),
                ..Default::default()
            }],
            auto_ban: AutoBanConfig::default(),
            ..Default::default()
        };

        let server = IngressServer::new(
            "ing-h3-fp",
            kp,
            cfg,
            8,
            fwd,
            cert_resolver,
            Arc::clone(&logger),
        );
        let bound = server
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                tls: true,
                redirect_https: false,
                http3: true,
                tls12: None,
                tls13: None,
                l4_tcp: false,
    tls_passthrough: false,
    default_service: None,
})
            .await
            .unwrap();

        let send_h3_once = |transport: quinn::TransportConfig, ua: &'static str| async move {
            let mut tls_client_cfg =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerify))
                    .with_no_client_auth();
            tls_client_cfg.alpn_protocols = vec![b"h3".to_vec()];
            let mut quic_client_cfg = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls_client_cfg).unwrap(),
            ));
            quic_client_cfg.transport_config(Arc::new(transport));

            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(quic_client_cfg);
            let conn = endpoint
                .connect(bound, "fp.h3.test")
                .unwrap()
                .await
                .unwrap();
            let (mut driver, mut send_req) =
                h3::client::new(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let mut stream = send_req
                .send_request(
                    Request::get(format!("https://fp.h3.test:{}/ping", bound.port()))
                        .header(header::USER_AGENT, ua)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let resp = stream.recv_response().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        };

        // Connection A (default transport config)
        let mut t1 = quinn::TransportConfig::default();
        t1.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        t1.max_concurrent_bidi_streams(128u32.into());
        send_h3_once(t1, "ExposureTestAgent/1.0").await;
        let (_, _, fps_a) = logger.drain_for_maintainer().await;
        let obs_a = fps_a
            .iter()
            .find(|o| o.user_agent == "ExposureTestAgent/1.0")
            .expect("expected FingerprintObservation for client A");
        assert!(obs_a.tls_ja3.is_some(), "expected embedded TLS JA3 from QUIC Initial");
        assert!(obs_a.tls_cipher_count > 0);
        assert!(obs_a.tls_alpn);
        assert!(obs_a.tls_alpn_h3);
        let qfp_a = obs_a.quic_fp.as_deref().expect("expected quic_fp for client A");
        assert!(qfp_a.starts_with("q1_"), "unexpected quic_fp: {qfp_a}");

        // Connection B (identical transport config -> deterministic identical quic_fp and tls_ja3)
        let mut t2 = quinn::TransportConfig::default();
        t2.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        t2.max_concurrent_bidi_streams(128u32.into());
        send_h3_once(t2, "ExposureTestAgent/2.0").await;
        let (_, _, fps_b) = logger.drain_for_maintainer().await;
        let obs_b = fps_b
            .iter()
            .find(|o| o.user_agent == "ExposureTestAgent/2.0")
            .expect("expected FingerprintObservation for client B");
        assert_eq!(obs_b.quic_fp.as_deref(), Some(qfp_a));
        assert_eq!(obs_b.tls_ja3, obs_a.tls_ja3);

        // Connection C (different TransportConfig -> distinct quic_fp)
        let mut t3 = quinn::TransportConfig::default();
        t3.max_idle_timeout(Some(Duration::from_secs(45).try_into().unwrap()));
        t3.max_concurrent_bidi_streams(64u32.into());
        send_h3_once(t3, "ExposureTestAgent/3.0").await;
        let (_, _, fps_c) = logger.drain_for_maintainer().await;
        let obs_c = fps_c
            .iter()
            .find(|o| o.user_agent == "ExposureTestAgent/3.0")
            .expect("expected FingerprintObservation for client C");
        let qfp_c = obs_c.quic_fp.as_deref().expect("expected quic_fp for client C");
        assert!(qfp_c.starts_with("q1_"), "unexpected quic_fp: {qfp_c}");
        assert_ne!(qfp_c, qfp_a, "distinct TransportConfig should yield distinct quic_fp");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn local_peer_detection_covers_self_tag_and_local_literal() {
        assert!(is_local_mesh_peer("local", "edge-1"));
        assert!(is_local_mesh_peer("LOCAL", "edge-1"));
        assert!(is_local_mesh_peer("edge-1", "edge-1"));
        assert!(!is_local_mesh_peer("relay-1", "edge-1"));
    }

    #[tokio::test]
    async fn l4_raw_tcp_and_proxy_protocol_v2_and_sni_passthrough() {
        use crate::egress::EgressHandler;
        use exposure_core::config::{
            BackendProtocol, EgressConfig, EgressServiceConfig, IngressRule, LoggerConfig,
            NodeRoles, RelayConfig, RuleMatch,
        };
        use exposure_link::LinkManager;
        use std::collections::BTreeMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let tmp_dir = std::env::temp_dir().join(format!(
            "exp-l4-test-{}",
            Uuid::new_v4().simple()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // 1. Start a local TCP echo backend
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = backend_listener.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = sock.read(&mut buf).await {
                        if n > 0 {
                            let _ = sock.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let kp = NodeKeyPair::generate();
        let mut log_cfg = LoggerConfig::default();
        log_cfg.segment.dir = tmp_dir.to_string_lossy().to_string();
        let logger = NodeLogger::new("l4-node", log_cfg).unwrap();

        let mut services = BTreeMap::new();
        services.insert(
            "ssh-svc".into(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: BackendProtocol::RawTcp,
                tls: None,
                ca_cert_path: None,
                insecure_skip_verify: None,
                allow_from: vec!["l4-node".into()],
                allow_any_origin: Some(true),
                timeout_ms: 5000,
                intercept_errors: None,
                local_health_check: None,
                proxy_protocol_v2: Some(true),
            },
        );
        services.insert(
            "sni-svc".into(),
            EgressServiceConfig {
                backend: backend_addr.to_string(),
                protocol: BackendProtocol::RawTcp,
                tls: None,
                ca_cert_path: None,
                insecure_skip_verify: None,
                allow_from: vec!["l4-node".into()],
                allow_any_origin: Some(true),
                timeout_ms: 5000,
                intercept_errors: None,
                local_health_check: None,
                proxy_protocol_v2: Some(false),
            },
        );
        let egress = Arc::new(EgressHandler::new(
            "l4-node",
            EgressConfig {
                services,
                ..Default::default()
            },
            vec![],
            Arc::clone(&logger),
        ));
        let link_mgr = LinkManager::new(
            "l4-node",
            kp.clone(),
            false,
            vec![],
            Default::default(),
        );
        let roles = NodeRoles {
            ingress: true,
            relay: false,
            egress: true,
            maintainer: false,
        };
        let (forwarder, _special_rx) = Forwarder::new(
            "l4-node",
            roles,
            RelayConfig::default(),
            Arc::clone(&link_mgr),
            Arc::clone(&egress),
            Arc::clone(&logger),
        );
        let cert_resolver = DynamicCertResolver::new();

        let ing_cfg = IngressConfig {
            listeners: vec![],
            rules: vec![
                IngressRule {
                    r#match: RuleMatch {
                        host: Some("*".into()),
                        ..Default::default()
                    },
                    service_tag: "ssh-svc".into(),
                    next_peer: "l4-node".into(),
                    fallback_peers: vec![],
                    bucket: None,
                    antibot: None,
                    waf: None,
                    geo: None,
                    qos: Default::default(),
                    cache: None,
                    name: None,
                    intercept_errors: None,
                    js_fp_beacon: None,
                },
                IngressRule {
                    r#match: RuleMatch {
                        host: Some("db.internal.local".into()),
                        ..Default::default()
                    },
                    service_tag: "sni-svc".into(),
                    next_peer: "l4-node".into(),
                    fallback_peers: vec![],
                    bucket: None,
                    antibot: None,
                    waf: None,
                    geo: None,
                    qos: Default::default(),
                    cache: None,
                    name: None,
                    intercept_errors: None,
                    js_fp_beacon: None,
                },
            ],
            ..Default::default()
        };

        let ingress = Arc::new(IngressServer::new(
            "l4-node",
            kp,
            ing_cfg,
            16,
            Arc::clone(&forwarder),
            cert_resolver,
            logger,
        ));

        // Test A: Raw TCP + PROXY Protocol v2
        let raw_bound = ingress
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                l4_tcp: true,
                tls_passthrough: false,
                default_service: Some("ssh-svc".into()),
                ..Default::default()
            })
            .await
            .unwrap();

        let mut c1 = TcpStream::connect(raw_bound).await.unwrap();
        c1.write_all(b"SSH-2.0-Test").await.unwrap();
        let mut resp1 = [0u8; 64];
        let n1 = c1.read(&mut resp1).await.unwrap();
        assert_eq!(&resp1[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(resp1[12], 0x21); // v2 PROXY
        assert_eq!(resp1[13], 0x11); // IPv4 TCP
        assert_eq!(&resp1[16..20], &[127, 0, 0, 1]);
        assert_eq!(&resp1[28..n1], b"SSH-2.0-Test");

        // Test B: TLS SNI Passthrough (raw ClientHello with SNI = db.internal.local forwarded intact)
        let sni_bound = ingress
            .start_listener(IngressListener {
                listen_addr: "127.0.0.1:0".into(),
                l4_tcp: true,
                tls_passthrough: true,
                default_service: None,
                ..Default::default()
            })
            .await
            .unwrap();

        let host = b"db.internal.local";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = vec![0x01]; // ClientHello
        let bl = body.len();
        hs.extend_from_slice(&[((bl >> 16) & 0xff) as u8, ((bl >> 8) & 0xff) as u8, (bl & 0xff) as u8]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);

        let mut c2 = TcpStream::connect(sni_bound).await.unwrap();
        c2.write_all(&record).await.unwrap();
        let mut resp2 = vec![0u8; record.len()];
        c2.read_exact(&mut resp2).await.unwrap();
        assert_eq!(resp2, record);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
