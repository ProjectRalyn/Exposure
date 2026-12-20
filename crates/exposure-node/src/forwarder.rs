use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use exposure_core::config::{NodeRoles, RelayConfig};
use exposure_core::protocol::{
    MAX_HEADER_FRAME_BYTES, MAX_SPECIAL_FRAME_BYTES, MAX_TTL, ServiceStreamHeader, SpecialFrame,
    SpecialPayload, StreamKind, read_json_frame_bounded, write_json_frame,
};
use exposure_core::routing::LinkHealthState;
use exposure_core::{ExposureError, Result};
use exposure_link::{IncomingMuxStream, LinkManager};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{RwLock, Semaphore, mpsc, oneshot};
use tracing::{debug, warn};

use crate::egress::EgressHandler;
use crate::logger::NodeLogger;

const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BOOTSTRAP_FRAME_BYTES: usize = 64 * 1024;
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
const MAX_CONCURRENT_SERVICE_STREAMS: usize = 2048;
const MAX_CONCURRENT_SPECIAL_STREAMS: usize = 64;
const MAX_CONCURRENT_BOOTSTRAP_STREAMS: usize = 64;
const OFFLOAD_WARN_COOLDOWN: Duration = Duration::from_secs(10);

pub trait ServiceIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ServiceIo for T {}
pub type BoxedServiceIo = Pin<Box<dyn ServiceIo>>;

/// Incoming `SpecialFrame` paired with verified link-layer authentication metadata.
struct PendingReply {
    tx: oneshot::Sender<SpecialFrame>,
    expected_hops: Vec<String>,
    expected_final: String,
}

#[derive(Debug, Clone)]
pub struct IncomingSpecialFrame {
    pub frame: SpecialFrame,
    pub authenticated: bool,
    pub is_control: bool,
    pub remote_node_tag: String,
    pub remote_public_key: String,
    pub stream_kind: StreamKind,
}

/// Decoupled Forwarding Layer (DESIGN.md §6.4 & §7):
/// - Routes normal service frames by `ServiceTag` (local egress OR remote Peer Tag via LinkManager)
/// - Enforces authentication, hop validation, and loop prevention on all `Service` and `Special` streams
/// - Routes special data frames by explicit `Hop Table` (`Node Tag` sequence) with TTL & cycle protection
pub struct Forwarder {
    node_tag: String,
    roles: Arc<RwLock<NodeRoles>>,
    relay_cfg: Arc<RwLock<RelayConfig>>,
    link_manager: Arc<LinkManager>,
    egress: Arc<EgressHandler>,
    logger: Arc<NodeLogger>,
    special_tx: mpsc::Sender<IncomingSpecialFrame>,
    pending_replies: Arc<DashMap<(StreamKind, String), PendingReply>>,
    service_sem: Arc<Semaphore>,
    special_sem: Arc<Semaphore>,
    bootstrap_sem: Arc<Semaphore>,
    warn_cooldowns: Arc<DashMap<String, Instant>>,
}

impl Forwarder {
    pub fn new(
        node_tag: impl Into<String>,
        roles: NodeRoles,
        relay_cfg: RelayConfig,
        link_manager: Arc<LinkManager>,
        egress: Arc<EgressHandler>,
        logger: Arc<NodeLogger>,
    ) -> (Arc<Self>, mpsc::Receiver<IncomingSpecialFrame>) {
        let (special_tx, special_rx) = mpsc::channel(256);
        let fwd = Arc::new(Self {
            node_tag: node_tag.into(),
            roles: Arc::new(RwLock::new(roles)),
            relay_cfg: Arc::new(RwLock::new(relay_cfg)),
            link_manager,
            egress,
            logger,
            special_tx,
            pending_replies: Arc::new(DashMap::new()),
            service_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SERVICE_STREAMS)),
            special_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SPECIAL_STREAMS)),
            bootstrap_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BOOTSTRAP_STREAMS)),
            warn_cooldowns: Arc::new(DashMap::new()),
        });
        (fwd, special_rx)
    }

    pub async fn update_config(&self, roles: NodeRoles, relay_cfg: RelayConfig) {
        *self.roles.write().await = roles;
        *self.relay_cfg.write().await = relay_cfg;
    }

    async fn emit_offload_warn(&self, key: &str, msg: String) {
        let now = Instant::now();
        let should_emit = match self.warn_cooldowns.get(key) {
            Some(prev) => now.duration_since(*prev) >= OFFLOAD_WARN_COOLDOWN,
            None => true,
        };
        if !should_emit {
            return;
        }
        self.warn_cooldowns.insert(key.to_string(), now);
        warn!("{msg}");
        self.logger.emit_alert("warning", msg).await;
    }

    /// Open a service stream to `next_peer`.
    /// If `next_peer` equals this node's own `node_tag` (or `"local"`), dispatches directly into
    /// local `EgressHandler` via an in-memory duplex pipe using the exact same ServiceTag + ACL path.
    /// Open a service stream to `next_peer` with optional `fallback_peers` for automatic
    /// congestion/degraded offload across alternate mesh paths.
    /// Fast-path direct in-process HTTP handoff when `next_peer` resolves to local Egress.
    pub async fn handle_local_http(
        &self,
        next_peer: &str,
        header: &ServiceStreamHeader,
        req: http::Request<crate::egress::ProxyBody>,
    ) -> Option<std::result::Result<http::Response<crate::egress::ProxyBody>, (http::StatusCode, String)>> {
        if next_peer == self.node_tag || next_peer.eq_ignore_ascii_case("local") {
            if !self.roles.read().await.egress {
                return Some(Err((
                    http::StatusCode::BAD_GATEWAY,
                    format!(
                        "node {} does not have egress role enabled for local service {}",
                        self.node_tag, header.service_tag
                    ),
                )));
            }
            return Some(self.egress.handle_local_http_request(header, req).await);
        }
        None
    }

    pub async fn open_service_stream_with_fallbacks(
        &self,
        next_peer: &str,
        fallback_peers: &[String],
        header: ServiceStreamHeader,
    ) -> Result<BoxedServiceIo> {
        if next_peer == self.node_tag || next_peer.eq_ignore_ascii_case("local") {
            if !self.roles.read().await.egress {
                return Err(ExposureError::Routing(format!(
                    "node {} does not have egress role enabled for local service {}",
                    self.node_tag, header.service_tag
                )));
            }
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let egress = Arc::clone(&self.egress);
            let self_tag = self.node_tag.clone();
            tokio::spawn(async move {
                if let Err(e) = egress
                    .handle_stream(header, Some(self_tag), server_io)
                    .await
                {
                    debug!(error = %e, "local egress service stream ended");
                }
            });
            return Ok(Box::pin(client_io));
        }

        let mut candidates = Vec::with_capacity(1 + fallback_peers.len());
        candidates.push(next_peer.to_string());
        for fb in fallback_peers {
            if !fb.is_empty()
                && !candidates.iter().any(|c| c == fb)
                && !header.visited.iter().any(|v| v == fb)
            {
                candidates.push(fb.clone());
            }
        }

        let ordered: Vec<String> = if candidates.len() <= 1 {
            candidates
        } else {
            let mut scored = Vec::with_capacity(candidates.len());
            for (idx, cand) in candidates.into_iter().enumerate() {
                let (st, load) = self.link_manager.peer_health_and_load(&cand).await;
                let st_rank = match st {
                    LinkHealthState::Up => 0u8,
                    LinkHealthState::Degraded => 1u8,
                    LinkHealthState::Down => 2u8,
                };
                scored.push((idx, cand, st, st_rank, load));
            }
            let primary_status = scored[0].2;
            let primary_congested = scored[0].4.congested;
            let primary_tag = scored[0].1.clone();

            scored.sort_by_key(|(idx, _, _, st_rank, load)| {
                let util_milli = (load.utilization * 1000.0) as u64;
                (*st_rank, load.queued_requests, util_milli, *idx)
            });

            if scored[0].1 != primary_tag && primary_status != LinkHealthState::Up {
                let reason = if primary_congested {
                    "bandwidth congestion"
                } else {
                    "degraded/down health"
                };
                self.emit_offload_warn(
                    &format!("path_offload:{}:{}:{}->{}", self.node_tag, header.service_tag, primary_tag, scored[0].1),
                    format!(
                        "node {} service={} primary path peer={} is {} ({}); automatically offloading to fallback peer={}",
                        self.node_tag, header.service_tag, primary_tag, primary_status, reason, scored[0].1
                    ),
                )
                .await;
            }
            scored.into_iter().map(|(_, cand, _, _, _)| cand).collect()
        };

        let mut last_err = None;
        for peer in ordered {
            match self
                .link_manager
                .open_stream_to_peer_with_qos(&peer, StreamKind::Service, header.qos)
                .await
            {
                Ok(mut stream) => {
                    write_json_frame(&mut stream, &header).await?;
                    return Ok(Box::pin(stream));
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ExposureError::Link(format!(
                "all candidate peers failed for service {}",
                header.service_tag
            ))
        }))
    }

    /// Send a `SpecialFrame` along its Hop Table using `StreamKind::Special` (authenticated links only).
    pub async fn send_special(&self, frame: SpecialFrame) -> Result<()> {
        self.send_special_with_kind(frame, StreamKind::Special)
            .await
    }

    /// Send a bootstrap frame (`BootstrapForward` / `BootstrapReply`) using `StreamKind::Bootstrap`.
    pub async fn send_bootstrap(&self, frame: SpecialFrame) -> Result<()> {
        self.send_special_with_kind(frame, StreamKind::Bootstrap)
            .await
    }

    async fn send_special_with_kind(
        &self,
        mut frame: SpecialFrame,
        kind: StreamKind,
    ) -> Result<()> {
        frame.validate_hops()?;
        if frame.is_final_hop(&self.node_tag) {
            // Locally-originated request terminating here: enqueue as an *incoming request*
            // (never match our own pending RPC waiter, whose id equals this request's id).
            self.deliver_local_special(
                IncomingSpecialFrame {
                    frame,
                    authenticated: true,
                    is_control: false,
                    remote_node_tag: self.node_tag.clone(),
                    remote_public_key: self.link_manager.keypair().public_key_b64(),
                    stream_kind: kind,
                },
                false,
            )
            .await;
            return Ok(());
        }

        if frame.current_target() == Some(self.node_tag.as_str()) {
            frame.advance()?;
        }

        let next_node = frame
            .current_target()
            .ok_or_else(|| ExposureError::Routing("special frame has no next hop".into()))?
            .to_string();

        let mut stream = self
            .link_manager
            .open_stream_to_node(&next_node, kind)
            .await?;
        write_json_frame(&mut stream, &frame).await?;
        Ok(())
    }

    /// Send a `SpecialFrame` and wait for a symmetric reversed-hop reply matching `frame.id`.
    pub async fn send_special_rpc(
        &self,
        frame: SpecialFrame,
        timeout: Duration,
    ) -> Result<SpecialFrame> {
        self.send_rpc_with_kind(frame, StreamKind::Special, timeout)
            .await
    }

    /// Send a `BootstrapForward` frame over `StreamKind::Bootstrap` and await `BootstrapReply`.
    pub async fn send_bootstrap_rpc(
        &self,
        frame: SpecialFrame,
        timeout: Duration,
    ) -> Result<SpecialFrame> {
        self.send_rpc_with_kind(frame, StreamKind::Bootstrap, timeout)
            .await
    }

    async fn send_rpc_with_kind(
        &self,
        frame: SpecialFrame,
        kind: StreamKind,
        timeout: Duration,
    ) -> Result<SpecialFrame> {
        let key = (kind, frame.id.clone());
        let (tx, rx) = oneshot::channel();
        let expected_hops: Vec<String> = frame.hops.iter().rev().cloned().collect();
        let expected_final = frame.hops.last().cloned().unwrap_or_default();
        self.pending_replies.insert(
            key.clone(),
            PendingReply {
                tx,
                expected_hops,
                expected_final,
            },
        );

        struct PendingGuard {
            map: Arc<DashMap<(StreamKind, String), PendingReply>>,
            key: (StreamKind, String),
        }
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                self.map.remove(&self.key);
            }
        }
        let _guard = PendingGuard {
            map: Arc::clone(&self.pending_replies),
            key: key.clone(),
        };

        self.send_special_with_kind(frame, kind).await?;

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(ExposureError::Link("special RPC waiter cancelled".into())),
            Err(_) => Err(ExposureError::Link(format!(
                "special RPC {} timed out after {:?}",
                key.1, timeout
            ))),
        }
    }

    /// Deliver a locally-terminated special frame.
    ///
    /// `match_pending` must be `false` for frames **originated by this node** (e.g. a request whose
    /// final hop is this node). Otherwise the request id collides with our own pending RPC waiter
    /// (replies reuse the request id) and the waiter would receive the request as its "reply".
    async fn deliver_local_special(&self, incoming: IncomingSpecialFrame, match_pending: bool) {
        if match_pending {
            let key = (incoming.stream_kind, incoming.frame.id.clone());
            let matches = {
                self.pending_replies
                    .get(&key)
                    .map(|pending| {
                        incoming.frame.hops == pending.expected_hops
                            && incoming.frame.hop_index.saturating_add(1)
                                == pending.expected_hops.len()
                            && incoming.frame.current_target() == Some(self.node_tag.as_str())
                            && incoming.frame.hops.first().map(String::as_str)
                                == Some(pending.expected_final.as_str())
                    })
                    .unwrap_or(false)
            };
            if matches {
                if let Some((_, waiter)) = self.pending_replies.remove(&key) {
                    let _ = waiter.tx.send(incoming.frame);
                    return;
                }
            } else if self.pending_replies.contains_key(&key) {
                warn!(
                    id = %incoming.frame.id,
                    remote = %incoming.remote_node_tag,
                    "ignored special RPC reply with unexpected hop path"
                );
                return;
            }
        }
        if let Err(e) = self.special_tx.send(incoming).await {
            warn!(error = %e, "dropped incoming special frame (local receiver closed)");
        }
    }

    /// Dispatch an incoming multiplexed stream from `LinkManager`.
    pub async fn handle_incoming_stream(self: &Arc<Self>, incoming: IncomingMuxStream) {
        match incoming.kind {
            StreamKind::Service => {
                if !incoming.authenticated {
                    warn!(
                        remote = %incoming.remote_node_tag,
                        "rejected service stream on unauthenticated link"
                    );
                    return;
                }
                let roles = self.roles.read().await.clone();
                if roles.maintainer && !roles.egress && !roles.relay {
                    warn!(
                        node = %self.node_tag,
                        "maintainer node rejected user service stream"
                    );
                    return;
                }
                let Ok(permit) = Arc::clone(&self.service_sem).try_acquire_owned() else {
                    warn!(
                        node = %self.node_tag,
                        remote = %incoming.remote_node_tag,
                        "dropped service stream: concurrent stream limit reached"
                    );
                    return;
                };
                let fwd = Arc::clone(self);
                let remote_tag = incoming.remote_node_tag;
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = fwd
                        .process_service_stream(remote_tag, incoming.stream)
                        .await
                    {
                        debug!(error = %e, "service stream ended");
                    }
                });
            }
            StreamKind::Special => {
                if !incoming.authenticated {
                    warn!(
                        remote = %incoming.remote_node_tag,
                        "rejected special stream on unauthenticated link"
                    );
                    return;
                }
                let Ok(permit) = Arc::clone(&self.special_sem).try_acquire_owned() else {
                    warn!(
                        node = %self.node_tag,
                        remote = %incoming.remote_node_tag,
                        "dropped special stream: concurrent stream limit reached"
                    );
                    return;
                };
                let fwd = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = fwd.process_special_stream(incoming).await {
                        warn!(error = %e, "special frame processing failed");
                    }
                });
            }
            StreamKind::Bootstrap => {
                let Ok(permit) = Arc::clone(&self.bootstrap_sem).try_acquire_owned() else {
                    warn!(
                        node = %self.node_tag,
                        remote = %incoming.remote_node_tag,
                        "dropped bootstrap stream: concurrent stream limit reached"
                    );
                    return;
                };
                let fwd = Arc::clone(self);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = fwd.process_bootstrap_stream(incoming).await {
                        warn!(error = %e, "bootstrap stream processing failed");
                    }
                });
            }
            StreamKind::Probe => {}
        }
    }

    async fn process_service_stream(
        &self,
        remote_node_tag: String,
        mut stream: exposure_link::MuxStream,
    ) -> Result<()> {
        let mut header: ServiceStreamHeader = tokio::time::timeout(
            FRAME_READ_TIMEOUT,
            read_json_frame_bounded(&mut stream, MAX_HEADER_FRAME_BYTES),
        )
        .await
        .map_err(|_| ExposureError::Protocol("service stream header read timed out".into()))??;

        // Apply service QoS to the inbound stream so response bytes follow the same QoS scheduling.
        stream.set_qos(header.qos);

        header.ttl = header.ttl.min(MAX_TTL);
        if header.ttl == 0 {
            let msg = format!(
                "TTL exhausted for service={} origin={} at node={} (possible routing loop)",
                header.service_tag, header.origin_node_tag, self.node_tag
            );
            warn!("{msg}");
            self.logger.emit_alert("error", msg.clone()).await;
            return Err(ExposureError::Routing(msg));
        }

        if header.visited.len() >= MAX_TTL as usize || header.visited.contains(&self.node_tag) {
            let msg = format!(
                "routing loop detected for service={} origin={} at node={}",
                header.service_tag, header.origin_node_tag, self.node_tag
            );
            warn!("{msg}");
            self.logger.emit_alert("error", msg.clone()).await;
            return Err(ExposureError::Routing(msg));
        }
        header.visited.push(self.node_tag.clone());

        let roles = self.roles.read().await.clone();

        // If this node is egress and owns the Service Tag, handle it directly.
        if roles.egress && self.egress.has_service(&header.service_tag).await {
            return self
                .egress
                .handle_stream(header, Some(remote_node_tag), stream)
                .await;
        }

        // Otherwise relay according to local relay rules (`ServiceTag -> next_peer`).
        if roles.relay {
            let relay_target = {
                let relay = self.relay_cfg.read().await;
                relay
                    .rules
                    .iter()
                    .find(|r| r.service_tag == header.service_tag)
                    .map(|r| (r.next_peer.clone(), r.fallback_peers.clone(), r.qos))
            };

            if let Some((peer, fallbacks, rule_qos)) = relay_target {
                header.ttl -= 1;
                header.hop_count = header.hop_count.saturating_add(1);
                header.qos = header.qos.max(rule_qos);
                let mut outbound = self
                    .open_service_stream_with_fallbacks(&peer, &fallbacks, header)
                    .await?;
                let _ = copy_bidirectional_with_idle_timeout(
                    &mut stream,
                    &mut outbound,
                    RELAY_IDLE_TIMEOUT,
                )
                .await;
                return Ok(());
            }
        }

        Err(ExposureError::Routing(format!(
            "node {} has no egress service or relay rule for service_tag={}",
            self.node_tag, header.service_tag
        )))
    }

    async fn process_bootstrap_stream(&self, mut incoming: IncomingMuxStream) -> Result<()> {
        let frame: SpecialFrame = tokio::time::timeout(
            FRAME_READ_TIMEOUT,
            read_json_frame_bounded(&mut incoming.stream, MAX_BOOTSTRAP_FRAME_BYTES),
        )
        .await
        .map_err(|_| ExposureError::Protocol("bootstrap frame read timed out".into()))??;

        frame.validate_hops()?;

        // Bootstrap streams may ONLY carry BootstrapForward or BootstrapReply and NEVER relay arbitrary hops!
        if !matches!(
            frame.payload,
            SpecialPayload::BootstrapForward { .. } | SpecialPayload::BootstrapReply { .. }
        ) {
            return Err(ExposureError::Auth(
                "non-bootstrap payload rejected on StreamKind::Bootstrap".into(),
            ));
        }

        if frame.hops.len() != 2 || frame.hop_index != 1 || !frame.is_final_hop(&self.node_tag) {
            return Err(ExposureError::Auth(
                "bootstrap stream may only target the directly connected node".into(),
            ));
        }
        if incoming.authenticated && frame.prev_hop() != Some(incoming.remote_node_tag.as_str()) {
            return Err(ExposureError::Auth(format!(
                "bootstrap frame {} prev_hop {:?} != authenticated link peer '{}'",
                frame.id,
                frame.prev_hop(),
                incoming.remote_node_tag
            )));
        }

        self.deliver_local_special(
            IncomingSpecialFrame {
                frame,
                authenticated: incoming.authenticated,
                is_control: incoming.is_control,
                remote_node_tag: incoming.remote_node_tag,
                remote_public_key: incoming.remote_public_key,
                stream_kind: StreamKind::Bootstrap,
            },
            true,
        )
        .await;
        Ok(())
    }

    async fn process_special_stream(&self, mut incoming: IncomingMuxStream) -> Result<()> {
        let mut frame: SpecialFrame = tokio::time::timeout(
            FRAME_READ_TIMEOUT,
            read_json_frame_bounded(&mut incoming.stream, MAX_SPECIAL_FRAME_BYTES),
        )
        .await
        .map_err(|_| ExposureError::Protocol("special frame read timed out".into()))??;

        frame.validate_hops()?;

        // Verify this node is the expected hop (`hop_index >= 1`) and the previous hop matches the authenticated peer
        if frame.hop_index == 0 {
            return Err(ExposureError::Routing(format!(
                "special frame {} received with hop_index=0 at node {}",
                frame.id, self.node_tag
            )));
        }
        if frame.current_target() != Some(self.node_tag.as_str()) {
            return Err(ExposureError::Routing(format!(
                "special frame {} target {:?} != local node {}",
                frame.id,
                frame.current_target(),
                self.node_tag
            )));
        }
        if frame.prev_hop() != Some(incoming.remote_node_tag.as_str()) {
            return Err(ExposureError::Auth(format!(
                "special frame {} prev_hop {:?} != authenticated link peer '{}'",
                frame.id,
                frame.prev_hop(),
                incoming.remote_node_tag
            )));
        }

        if frame.is_final_hop(&self.node_tag) {
            self.deliver_local_special(
                IncomingSpecialFrame {
                    frame,
                    authenticated: incoming.authenticated,
                    is_control: incoming.is_control,
                    remote_node_tag: incoming.remote_node_tag,
                    remote_public_key: incoming.remote_public_key,
                    stream_kind: StreamKind::Special,
                },
                true,
            )
            .await;
            return Ok(());
        }

        if frame.ttl == 0 {
            let msg = format!(
                "special frame {} TTL exhausted at node={} (hops={:?})",
                frame.id, self.node_tag, frame.hops
            );
            warn!("{msg}");
            self.logger.emit_alert("error", msg.clone()).await;
            return Err(ExposureError::Routing(msg));
        }

        frame.advance()?;
        let next_node = frame
            .current_target()
            .ok_or_else(|| ExposureError::Routing("special frame missing next hop".into()))?
            .to_string();

        let mut next_stream = self
            .link_manager
            .open_stream_to_node(&next_node, StreamKind::Special)
            .await?;
        write_json_frame(&mut next_stream, &frame).await?;
        Ok(())
    }
}

/// Transparent I/O wrapper that stamps an atomic activity clock on every non-zero read or write.
struct ActivityTrackingIo<'a, S: Unpin> {
    inner: &'a mut S,
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackingIo<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.last_activity_ms
                .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackingIo<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            if n > 0 {
                self.last_activity_ms
                    .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// Bidirectional stream relay that stays open as long as data flows in either direction and
/// only terminates after `idle_timeout` of continuous inactivity.
pub(crate) async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut tracked_a = ActivityTrackingIo {
        inner: a,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };
    let mut tracked_b = ActivityTrackingIo {
        inner: b,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };
    let idle_ms = idle_timeout.as_millis().max(1) as u64;

    tokio::select! {
        res = tokio::io::copy_bidirectional(&mut tracked_a, &mut tracked_b) => res,
        _ = async {
            loop {
                let now_ms = start.elapsed().as_millis() as u64;
                let last_ms = last_activity_ms.load(Ordering::Relaxed);
                let since_last = now_ms.saturating_sub(last_ms);
                if since_last >= idle_ms {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(idle_ms - since_last)).await;
            }
        } => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "relay stream idle timeout",
        )),
    }
}
