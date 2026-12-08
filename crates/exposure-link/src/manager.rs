use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use exposure_core::config::{
    LinkListenConfig, LinkMode, PeerConfig, ProbeConfig, ServiceQos, TunnelDirection,
};
use exposure_core::crypto::{NodeKeyPair, pubkey_fingerprint_b64};
use exposure_core::protocol::StreamKind;
use exposure_core::routing::{LinkHealthState, select_endpoint};
use exposure_core::telemetry::LinkStatusSnapshot;
use exposure_core::{ExposureError, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc};
use tracing::{debug, info, warn};

use crate::handshake::{
    BootstrapAuthState, HandshakeOutcome, NonceReplayCache, client_hello, server_hello,
};
use crate::mux::{IncomingMuxStream, MuxSession};
use crate::noise::NoiseStream;
use crate::probe::EndpointProbeTracker;
use crate::qos::{LinkLoadSnapshot, MuxStream, default_qos_for_stream_kind};
use crate::transport::{MultiTransport, Transport};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_HANDSHAKES: usize = 256;
const MAX_BOOTSTRAP_SESSIONS: usize = 128;
const INBOUND_TUNNEL_TRACKER_KEY: &str = "inbound-tunnel";
const WARN_COOLDOWN: Duration = Duration::from_secs(10);

pub type LinkAlertSink = Arc<dyn Fn(String) + Send + Sync>;

#[derive(Clone)]
struct ActiveSession {
    session: MuxSession,
    authenticated: bool,
    is_control: bool,
    remote_public_key: String,
    endpoint: String,
}

struct ActiveListener {
    listen_addr: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

async fn stop_active_listener(mut old: ActiveListener) {
    if let Some(tx) = old.shutdown_tx.take() {
        let _ = tx.send(());
    }
    if tokio::time::timeout(Duration::from_secs(2), &mut old.task)
        .await
        .is_err()
    {
        old.task.abort();
        let _ = old.task.await;
    }
}

/// Link layer manager (DESIGN.md §6):
/// Owns transport, channel-bound Noise+Ed25519 handshakes, Yamux sessions, active probes, and tunnel/on-demand lifecycles.
pub struct LinkManager {
    local_tag: String,
    is_control: bool,
    keypair: NodeKeyPair,
    transport: Arc<dyn Transport>,
    peers: Arc<RwLock<Vec<PeerConfig>>>,
    trusted_control_pubkeys: Arc<RwLock<Vec<String>>>,
    bootstrap_state: Arc<BootstrapAuthState>,
    nonce_cache: Arc<NonceReplayCache>,
    probe_cfg: Arc<RwLock<ProbeConfig>>,
    listen_policy: Arc<RwLock<LinkListenConfig>>,
    active_listener: Mutex<Option<ActiveListener>>,
    /// Keyed by endpoint address (for authenticated outbound sessions).
    outbound_sessions: Arc<DashMap<String, ActiveSession>>,
    /// Keyed by remote `node_tag` (ONLY authenticated inbound / control / registered outbound sessions).
    inbound_sessions: Arc<DashMap<String, ActiveSession>>,
    /// Isolated bounded map for unauthenticated pending bootstrap sessions (ONLY StreamKind::Bootstrap).
    bootstrap_sessions: Arc<DashMap<String, ActiveSession>>,
    /// Per-endpoint singleflight lock to prevent thundering-herd lazy dials.
    dial_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    /// Concurrency limit for inbound Noise+Hello handshakes.
    handshake_sem: Arc<Semaphore>,
    /// Keyed by `(peer_tag, endpoint_key)`.
    probe_trackers: Arc<DashMap<(String, String), EndpointProbeTracker>>,
    incoming_tx: mpsc::Sender<IncomingMuxStream>,
    incoming_rx: Arc<Mutex<Option<mpsc::Receiver<IncomingMuxStream>>>>,
    rr_ticket: AtomicU64,
    /// Generation counter to stop old outbound tunnel tasks on reload.
    tunnel_gen: Arc<AtomicU64>,
    /// Optional alert callback (connected by `NodeRuntime` to `NodeLogger::emit_alert`).
    alert_sink: Arc<RwLock<Option<LinkAlertSink>>>,
    /// Per-key cooldown map to prevent warning/alert flooding on sustained congestion.
    warn_cooldowns: Arc<DashMap<String, Instant>>,
}

fn is_inbound_tunnel(peer: &PeerConfig) -> bool {
    peer.mode == LinkMode::Tunnel && peer.tunnel_direction == Some(TunnelDirection::Inbound)
}

fn peer_matches_pubkey(peer: &PeerConfig, pubkey_b64: &str) -> bool {
    let has_pk = peer
        .public_key
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_fp = peer
        .pubkey_fingerprint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_pk && !has_fp {
        return false;
    }
    if let Some(exp_pk) = peer
        .public_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if exp_pk != pubkey_b64.trim() {
            return false;
        }
    }
    if let Some(exp_fp) = peer
        .pubkey_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Ok(actual) = pubkey_fingerprint_b64(pubkey_b64) else {
            return false;
        };
        if !actual.eq_ignore_ascii_case(exp_fp) {
            return false;
        }
    }
    true
}

impl LinkManager {
    pub fn new(
        local_tag: impl Into<String>,
        keypair: NodeKeyPair,
        is_control: bool,
        peers: Vec<PeerConfig>,
        probe_cfg: ProbeConfig,
    ) -> Arc<Self> {
        Self::with_transport(
            local_tag,
            keypair,
            is_control,
            peers,
            probe_cfg,
            Arc::new(MultiTransport),
        )
    }

    pub fn with_transport(
        local_tag: impl Into<String>,
        keypair: NodeKeyPair,
        is_control: bool,
        peers: Vec<PeerConfig>,
        probe_cfg: ProbeConfig,
        transport: Arc<dyn Transport>,
    ) -> Arc<Self> {
        let (incoming_tx, incoming_rx) = mpsc::channel(512);
        Arc::new(Self {
            local_tag: local_tag.into(),
            is_control,
            keypair,
            transport,
            peers: Arc::new(RwLock::new(peers)),
            trusted_control_pubkeys: Arc::new(RwLock::new(Vec::new())),
            bootstrap_state: Arc::new(BootstrapAuthState::new()),
            nonce_cache: Arc::new(NonceReplayCache::new()),
            probe_cfg: Arc::new(RwLock::new(probe_cfg)),
            listen_policy: Arc::new(RwLock::new(LinkListenConfig {
                listen_addr: String::new(),
                allow_on_demand: None,
                allow_tunnel: None,
                allow_bootstrap: None,
            })),
            active_listener: Mutex::new(None),
            outbound_sessions: Arc::new(DashMap::new()),
            inbound_sessions: Arc::new(DashMap::new()),
            bootstrap_sessions: Arc::new(DashMap::new()),
            dial_locks: Arc::new(DashMap::new()),
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            probe_trackers: Arc::new(DashMap::new()),
            incoming_tx,
            incoming_rx: Arc::new(Mutex::new(Some(incoming_rx))),
            rr_ticket: AtomicU64::new(0),
            tunnel_gen: Arc::new(AtomicU64::new(0)),
            alert_sink: Arc::new(RwLock::new(None)),
            warn_cooldowns: Arc::new(DashMap::new()),
        })
    }

    pub async fn set_alert_sink(&self, sink: LinkAlertSink) {
        *self.alert_sink.write().await = Some(sink);
    }

    async fn emit_rate_limited_warn(&self, key: &str, msg: String) {
        let now = Instant::now();
        let should_emit = match self.warn_cooldowns.get(key) {
            Some(prev) => now.duration_since(*prev) >= WARN_COOLDOWN,
            None => true,
        };
        if !should_emit {
            return;
        }
        self.warn_cooldowns.insert(key.to_string(), now);
        warn!("{msg}");
        if let Some(sink) = self.alert_sink.read().await.clone() {
            sink(msg);
        }
    }

    pub fn local_tag(&self) -> &str {
        &self.local_tag
    }

    pub fn keypair(&self) -> &NodeKeyPair {
        &self.keypair
    }

    pub async fn take_incoming_receiver(&self) -> Option<mpsc::Receiver<IncomingMuxStream>> {
        self.incoming_rx.lock().await.take()
    }

    pub async fn set_trusted_control_pubkeys(&self, keys: Vec<String>) {
        let cleaned: Vec<String> = keys
            .into_iter()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        *self.trusted_control_pubkeys.write().await = cleaned.clone();

        // Immediately evict and close any active Control sessions whose key is no longer trusted
        let mut to_close = Vec::new();
        self.inbound_sessions.retain(|_, v| {
            if v.is_control && !cleaned.iter().any(|k| k == v.remote_public_key.trim()) {
                to_close.push(v.session.clone());
                false
            } else {
                true
            }
        });
        for sess in to_close {
            sess.close().await;
        }
    }

    pub async fn set_bootstrap_passphrase(&self, pass: Option<String>) {
        self.bootstrap_state.set(pass).await;
    }

    pub async fn update_peers(self: &Arc<Self>, peers: Vec<PeerConfig>, probe_cfg: ProbeConfig) {
        let ctrl_keys = self.trusted_control_pubkeys.read().await.clone();
        *self.peers.write().await = peers.clone();
        *self.probe_cfg.write().await = probe_cfg;

        // Close & evict revoked or key-rotated inbound and outbound sessions immediately!
        let mut to_close = Vec::new();
        self.inbound_sessions.retain(|node_tag, sess| {
            if sess.session.is_closed() {
                return false;
            }
            if sess.is_control {
                if ctrl_keys
                    .iter()
                    .any(|k| k.trim() == sess.remote_public_key.trim())
                {
                    return true;
                }
                to_close.push(sess.session.clone());
                return false;
            }
            let valid = peers.iter().any(|p| {
                p.node_tag == *node_tag && peer_matches_pubkey(p, &sess.remote_public_key)
            });
            if !valid {
                to_close.push(sess.session.clone());
            }
            valid
        });

        let valid_endpoints: HashSet<String> = peers
            .iter()
            .flat_map(|p| p.endpoints.iter().map(|e| e.address.clone()))
            .collect();
        self.outbound_sessions.retain(|addr, sess| {
            if sess.session.is_closed() {
                return false;
            }
            let valid = valid_endpoints.contains(addr)
                && peers.iter().any(|p| {
                    p.endpoints.iter().any(|e| e.address == *addr)
                        && peer_matches_pubkey(p, &sess.remote_public_key)
                });
            if !valid {
                to_close.push(sess.session.clone());
            }
            valid
        });

        // Prune stale probe trackers and dial locks for removed peers/endpoints
        let valid_peer_tags: HashSet<String> = peers.iter().map(|p| p.peer_tag.clone()).collect();
        self.probe_trackers
            .retain(|(pt, _), _| valid_peer_tags.contains(pt));
        self.dial_locks
            .retain(|addr, _| valid_endpoints.contains(addr));

        for sess in to_close {
            sess.close().await;
        }

        // Hot-update bandwidth caps and congestion thresholds on surviving sessions
        let probe_now = self.probe_cfg.read().await.clone();
        for entry in self.inbound_sessions.iter() {
            let node_tag = entry.key();
            let cap = peers
                .iter()
                .find(|p| p.node_tag == *node_tag)
                .and_then(|p| p.effective_max_bandwidth_bps(None));
            entry.session.set_max_bandwidth_bps(cap);
            entry.session.update_probe_cfg(&probe_now);
        }
        for entry in self.outbound_sessions.iter() {
            let addr = entry.key();
            let cap = peers.iter().find_map(|p| {
                p.endpoints
                    .iter()
                    .find(|e| e.address == *addr)
                    .and_then(|ep| p.effective_max_bandwidth_bps(Some(ep)))
            });
            entry.session.set_max_bandwidth_bps(cap);
            entry.session.update_probe_cfg(&probe_now);
        }

        self.spawn_outbound_tunnels();
    }

    pub async fn update_listener_policy(&self, policy: LinkListenConfig) {
        *self.listen_policy.write().await = policy;
    }

    async fn start_listener_unlocked(
        self: &Arc<Self>,
        cfg: LinkListenConfig,
    ) -> Result<(SocketAddr, ActiveListener)> {
        let mut listener = self.transport.bind(&cfg.listen_addr).await?;
        let bound = listener.local_addr()?;
        info!(
            node = %self.local_tag,
            addr = %bound,
            raw_addr = %cfg.listen_addr,
            allow_on_demand = cfg.effective_allow_on_demand(),
            allow_tunnel = cfg.effective_allow_tunnel(),
            allow_bootstrap = cfg.effective_allow_bootstrap(),
            "link listener started"
        );

        let listen_addr = cfg.listen_addr.trim().to_string();
        *self.listen_policy.write().await = cfg;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let mgr = Arc::clone(self);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    res = listener.accept() => {
                        match res {
                            Ok((stream, remote_addr)) => {
                                let permit = match Arc::clone(&mgr.handshake_sem).try_acquire_owned() {
                                    Ok(p) => p,
                                    Err(_) => {
                                        warn!(remote = %remote_addr, "inbound link handshake concurrency limit reached, dropping connection");
                                        continue;
                                    }
                                };
                                let mgr2 = Arc::clone(&mgr);
                                tokio::spawn(async move {
                                    let res = tokio::time::timeout(
                                        HANDSHAKE_TIMEOUT,
                                        mgr2.handle_inbound_connection(stream, remote_addr),
                                    )
                                    .await;
                                    drop(permit);
                                    match res {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => {
                                            debug!(remote = %remote_addr, error = %e, "inbound link handshake ended");
                                        }
                                        Err(_) => {
                                            debug!(remote = %remote_addr, "inbound link handshake timed out");
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "link listener accept error");
                                tokio::select! {
                                    _ = &mut shutdown_rx => break,
                                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                                }
                            }
                        }
                    }
                }
            }
            listener.close().await;
        });

        Ok((
            bound,
            ActiveListener {
                listen_addr,
                shutdown_tx: Some(shutdown_tx),
                task,
            },
        ))
    }

    /// Start listening for inbound on-demand, tunnel, and (when permitted) bootstrap connections.
    pub async fn start_listener(self: &Arc<Self>, cfg: LinkListenConfig) -> Result<SocketAddr> {
        let mut guard = self.active_listener.lock().await;
        if let Some(old) = guard.take() {
            stop_active_listener(old).await;
        }
        let (bound, active) = self.start_listener_unlocked(cfg).await?;
        *guard = Some(active);
        Ok(bound)
    }

    /// Reconcile the live link listener against an updated `LinkListenConfig` on hot-reload:
    /// updates policy in place if `listen_addr` is unchanged, or cleanly closes and rebinds
    /// when `listen_addr` (scheme, host, port, path, or query params) changed or was disabled.
    pub async fn reconcile_listener(
        self: &Arc<Self>,
        cfg: Option<&LinkListenConfig>,
    ) -> Result<()> {
        let mut guard = self.active_listener.lock().await;
        let desired_addr = cfg
            .map(|c| c.listen_addr.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        match (guard.as_ref().map(|a| a.listen_addr.as_str()), desired_addr) {
            (Some(cur), Some(ref des)) if cur == des => {
                if let Some(c) = cfg {
                    *self.listen_policy.write().await = c.clone();
                }
                Ok(())
            }
            (_, Some(_)) => {
                let desired_cfg = cfg.expect("cfg is Some when desired_addr is Some").clone();
                if let Some(old) = guard.take() {
                    stop_active_listener(old).await;
                }
                let (_bound, active) = self.start_listener_unlocked(desired_cfg).await?;
                *guard = Some(active);
                Ok(())
            }
            (_, None) => {
                if let Some(old) = guard.take() {
                    stop_active_listener(old).await;
                }
                *self.listen_policy.write().await = LinkListenConfig {
                    listen_addr: String::new(),
                    allow_on_demand: None,
                    allow_tunnel: None,
                    allow_bootstrap: None,
                };
                Ok(())
            }
        }
    }

    async fn handle_inbound_connection(
        self: &Arc<Self>,
        stream: crate::transport::BoxedStream,
        remote_addr: SocketAddr,
    ) -> Result<()> {
        let mut noise = NoiseStream::handshake_responder(stream).await?;
        let hs_hash = noise.handshake_hash().to_vec();
        let peers = self.peers.read().await.clone();
        let ctrl_keys = self.trusted_control_pubkeys.read().await.clone();
        let listen_policy = self.listen_policy.read().await.clone();

        let outcome = server_hello(
            &mut noise,
            &hs_hash,
            remote_addr,
            &self.local_tag,
            &self.keypair,
            &listen_policy,
            &peers,
            &ctrl_keys,
            &self.bootstrap_state,
            &self.nonce_cache,
        )
        .await?;

        info!(
            local = %self.local_tag,
            remote = %outcome.remote_node_tag,
            addr = %remote_addr,
            authenticated = outcome.authenticated,
            bootstrap_pending = outcome.bootstrap_pending,
            is_control = outcome.is_control,
            "inbound link established"
        );

        let inbound_cap = peers
            .iter()
            .find(|p| p.node_tag == outcome.remote_node_tag)
            .and_then(|p| p.effective_max_bandwidth_bps(None));
        let probe_cfg = self.probe_cfg.read().await.clone();

        let session = MuxSession::spawn(
            noise,
            yamux::Mode::Server,
            outcome.remote_node_tag.clone(),
            outcome.remote_public_key.clone(),
            Some(remote_addr),
            outcome.authenticated,
            outcome.bootstrap_pending,
            outcome.is_control,
            self.incoming_tx.clone(),
            inbound_cap,
            probe_cfg,
        );

        let active = ActiveSession {
            session,
            authenticated: outcome.authenticated,
            is_control: outcome.is_control,
            remote_public_key: outcome.remote_public_key.clone(),
            endpoint: remote_addr.to_string(),
        };

        if outcome.authenticated {
            if let Some(old) = self
                .inbound_sessions
                .insert(outcome.remote_node_tag.clone(), active)
            {
                old.session.close().await;
            }
        } else if outcome.bootstrap_pending && listen_policy.effective_allow_bootstrap() {
            // Strictly isolate unauthenticated bootstrap sessions so they can NEVER overwrite inbound_sessions
            self.bootstrap_sessions
                .retain(|_, v| !v.session.is_closed());
            if self.bootstrap_sessions.len() >= MAX_BOOTSTRAP_SESSIONS {
                active.session.close().await;
                return Err(ExposureError::Link("bootstrap session pool full".into()));
            }
            if let Some(old) = self
                .bootstrap_sessions
                .insert(outcome.remote_node_tag.clone(), active)
            {
                old.session.close().await;
            }
        } else {
            active.session.close().await;
            return Err(ExposureError::Auth("unauthenticated link rejected".into()));
        }

        Ok(())
    }

    /// Spawn persistent outbound tunnel connectors for all configured outbound tunnel peers.
    pub fn spawn_outbound_tunnels(self: &Arc<Self>) {
        let generation = self.tunnel_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let peers = mgr.peers.read().await.clone();
            for peer in peers {
                if peer.mode == LinkMode::Tunnel
                    && peer.tunnel_direction != Some(TunnelDirection::Inbound)
                {
                    for ep in peer.endpoints.clone() {
                        let mgr2 = Arc::clone(&mgr);
                        let peer_clone = peer.clone();
                        tokio::spawn(async move {
                            mgr2.maintain_outbound_tunnel(peer_clone, ep.address, generation)
                                .await;
                        });
                    }
                }
            }
        });
    }

    async fn maintain_outbound_tunnel(
        self: &Arc<Self>,
        peer: PeerConfig,
        addr: String,
        generation: u64,
    ) {
        let mut backoff_ms = 250u64;
        let mut last_probe_recycle: Option<Instant> = None;
        loop {
            if self.tunnel_gen.load(Ordering::SeqCst) != generation {
                return;
            }
            // Half-open TCP sessions may stay "not closed" while probes fail. Recycle the session
            // after several consecutive probe failures (with a cooldown) so the tunnel redials.
            let probe_state = self
                .probe_trackers
                .get(&(peer.peer_tag.clone(), addr.clone()))
                .map(|t| (t.state, t.consecutive_failures))
                .unwrap_or((LinkHealthState::Up, 0));
            let cooldown_ok = last_probe_recycle
                .map(|t| t.elapsed() >= Duration::from_secs(10))
                .unwrap_or(true);
            if probe_state.0 == LinkHealthState::Down && probe_state.1 >= 3 && cooldown_ok {
                if let Some((_, sess)) = self.outbound_sessions.remove(&addr) {
                    warn!(
                        peer = %peer.node_tag,
                        addr = %addr,
                        failures = probe_state.1,
                        "recycling outbound tunnel after consecutive probe failures"
                    );
                    sess.session.close().await;
                    last_probe_recycle = Some(Instant::now());
                }
            }
            let existing_alive = self
                .outbound_sessions
                .get(&addr)
                .map(|s| s.authenticated && !s.session.is_closed())
                .unwrap_or(false);

            if !existing_alive {
                let cap = peer
                    .endpoints
                    .iter()
                    .find(|e| e.address == addr)
                    .and_then(|ep| peer.effective_max_bandwidth_bps(Some(ep)))
                    .or_else(|| peer.effective_max_bandwidth_bps(None));
                match self
                    .dial_endpoint_with_limit(
                        &addr,
                        Some(&peer.node_tag),
                        peer.public_key.as_deref(),
                        peer.pubkey_fingerprint.as_deref(),
                        None,
                        false,
                        cap,
                    )
                    .await
                {
                    Ok((session, outcome)) => {
                        // Re-check generation after async dial so stale tasks never clobber new config
                        if self.tunnel_gen.load(Ordering::SeqCst) != generation {
                            session.close().await;
                            return;
                        }
                        info!(
                            local = %self.local_tag,
                            peer = %peer.node_tag,
                            addr = %addr,
                            "outbound tunnel established"
                        );
                        if let Some(old) = self.outbound_sessions.insert(
                            addr.clone(),
                            ActiveSession {
                                session,
                                authenticated: outcome.authenticated,
                                is_control: false,
                                remote_public_key: outcome.remote_public_key,
                                endpoint: addr.clone(),
                            },
                        ) {
                            old.session.close().await;
                        }
                        let cfg = self.probe_cfg.read().await.clone();
                        self.probe_trackers
                            .entry((peer.peer_tag.clone(), addr.clone()))
                            .or_default()
                            .record_success(0, &cfg);
                        backoff_ms = 250;
                    }
                    Err(e) => {
                        warn!(peer = %peer.node_tag, addr = %addr, error = %e, "outbound tunnel dial failed");
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(10_000);
                        continue;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Count how many links a manual reconnect would touch without mutating anything.
    ///
    /// The dashboard RPC replies before the reconnect actually runs (closing the link that
    /// carried the request would otherwise drop the reply), so this provides the counts shown
    /// in the acknowledgement.
    pub async fn reconnect_plan(&self, peer_tag: &str) -> Result<(usize, usize)> {
        let peers = self.peers.read().await.clone();
        let matched: Vec<&PeerConfig> = peers
            .iter()
            .filter(|p| p.peer_tag == peer_tag || p.node_tag == peer_tag)
            .collect();
        if matched.is_empty() {
            if self.inbound_sessions.contains_key(peer_tag) {
                return Ok((0, 1));
            }
            return Err(ExposureError::Routing(format!(
                "unknown peer_tag: {peer_tag}"
            )));
        }
        Ok(matched.iter().fold((0usize, 0usize), |(r, c), peer| {
            let (pr, pc) = self.peer_reconnect_plan(peer);
            (r + pr, c + pc)
        }))
    }

    /// Aggregate plan for a node-wide reconnect.
    pub async fn reconnect_plan_all(&self) -> (usize, usize) {
        let peers = self.peers.read().await.clone();
        peers.iter().fold((0usize, 0usize), |(r, c), peer| {
            let (pr, pc) = self.peer_reconnect_plan(peer);
            (r + pr, c + pc)
        })
    }

    fn peer_reconnect_plan(&self, peer: &PeerConfig) -> (usize, usize) {
        let mut closed = 0usize;
        for ep in &peer.endpoints {
            if self.outbound_sessions.contains_key(&ep.address) {
                closed += 1;
            }
        }
        if self.inbound_sessions.contains_key(&peer.node_tag) {
            closed += 1;
        }
        if self.bootstrap_sessions.contains_key(&peer.node_tag) {
            closed += 1;
        }
        let reconnected = if is_inbound_tunnel(peer) {
            0
        } else {
            peer.endpoints.len()
        };
        (reconnected, closed)
    }

    /// Force-close and immediately re-create this peer's outbound links.
    ///
    /// - Outbound sessions are dropped and each configured endpoint is dialed immediately.
    /// - Inbound-tunnel sessions are closed; the remote side's tunnel maintainer redials us.
    /// - Bootstrap sessions for the peer are closed.
    ///
    /// Returns `(reconnected_outbound, closed_sessions)`. Used by the dashboard "Reconnect"
    /// action; automatic tunnel recovery is handled by `maintain_outbound_tunnel`.
    pub async fn reconnect_peer(&self, peer_tag: &str) -> Result<(usize, usize)> {
        let peers = self.peers.read().await.clone();
        let matched: Vec<PeerConfig> = peers
            .iter()
            .filter(|p| p.peer_tag == peer_tag || p.node_tag == peer_tag)
            .cloned()
            .collect();
        if matched.is_empty() {
            // Still allow closing a direct inbound/control session keyed by node tag.
            if let Some((_, sess)) = self.inbound_sessions.remove(peer_tag) {
                sess.session.close().await;
                return Ok((0, 1));
            }
            return Err(ExposureError::Routing(format!(
                "unknown peer_tag: {peer_tag}"
            )));
        }

        let mut reconnected = 0usize;
        let mut closed = 0usize;
        for peer in &matched {
            for ep in &peer.endpoints {
                if let Some((_, sess)) = self.outbound_sessions.remove(&ep.address) {
                    closed += 1;
                    sess.session.close().await;
                }
                self.probe_trackers
                    .remove(&(peer.peer_tag.clone(), ep.address.clone()));
            }
            if let Some((_, sess)) = self.inbound_sessions.remove(&peer.node_tag) {
                closed += 1;
                sess.session.close().await;
            }
            if let Some((_, sess)) = self.bootstrap_sessions.remove(&peer.node_tag) {
                closed += 1;
                sess.session.close().await;
            }

            // Inbound tunnels are dialed by the remote side; closing is enough to trigger its
            // maintainer. On-demand/tunnel peers are dialed proactively here.
            if is_inbound_tunnel(peer) {
                continue;
            }
            for ep in &peer.endpoints {
                let cap = peer
                    .effective_max_bandwidth_bps(Some(ep))
                    .or_else(|| peer.effective_max_bandwidth_bps(None));
                match self
                    .dial_endpoint_with_limit(
                        &ep.address,
                        Some(&peer.node_tag),
                        peer.public_key.as_deref(),
                        peer.pubkey_fingerprint.as_deref(),
                        None,
                        false,
                        cap,
                    )
                    .await
                {
                    Ok((session, outcome)) => {
                        if let Some(old) = self.outbound_sessions.insert(
                            ep.address.clone(),
                            ActiveSession {
                                session,
                                authenticated: outcome.authenticated,
                                is_control: false,
                                remote_public_key: outcome.remote_public_key,
                                endpoint: ep.address.clone(),
                            },
                        ) {
                            old.session.close().await;
                        }
                        let cfg = self.probe_cfg.read().await.clone();
                        self.probe_trackers
                            .entry((peer.peer_tag.clone(), ep.address.clone()))
                            .or_default()
                            .record_success(0, &cfg);
                        reconnected += 1;
                    }
                    Err(e) => {
                        warn!(
                            peer = %peer.node_tag,
                            addr = %ep.address,
                            error = %e,
                            "manual reconnect dial failed; automatic tunnel reconnect will retry"
                        );
                        let cfg = self.probe_cfg.read().await.clone();
                        self.probe_trackers
                            .entry((peer.peer_tag.clone(), ep.address.clone()))
                            .or_default()
                            .record_failure(&cfg);
                    }
                }
            }
        }
        Ok((reconnected, closed))
    }

    /// Reconnect every configured peer (used for a node-wide manual reconnect).
    pub async fn reconnect_all(&self) -> (usize, usize) {
        let tags: Vec<String> = self
            .peers
            .read()
            .await
            .iter()
            .map(|p| p.peer_tag.clone())
            .collect();
        let mut reconnected = 0usize;
        let mut closed = 0usize;
        for tag in tags {
            if let Ok((r, c)) = self.reconnect_peer(&tag).await {
                reconnected += r;
                closed += c;
            }
        }
        (reconnected, closed)
    }

    /// Spawn background concurrent active probing loop updating UP / DEGRADED / DOWN states
    /// and reaping closed sessions.
    pub fn spawn_probe_loop(self: &Arc<Self>) {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // Reap dead sessions to prevent unbounded DashMap growth
                mgr.inbound_sessions.retain(|_, v| !v.session.is_closed());
                mgr.outbound_sessions.retain(|_, v| !v.session.is_closed());
                mgr.bootstrap_sessions.retain(|_, v| !v.session.is_closed());

                let cfg = mgr.probe_cfg.read().await.clone();
                let peers = mgr.peers.read().await.clone();

                let mut tasks = FuturesUnordered::new();

                for peer in peers {
                    if is_inbound_tunnel(&peer) {
                        let mgr2 = Arc::clone(&mgr);
                        let cfg2 = cfg.clone();
                        tasks.push(tokio::spawn(async move {
                            let sess_opt = mgr2
                                .inbound_sessions
                                .get(&peer.node_tag)
                                .filter(|s| s.authenticated && !s.session.is_closed())
                                .map(|s| s.session.clone());
                            let res = match sess_opt.as_ref() {
                                Some(session) => session.probe_rtt_ms(cfg2.timeout_ms).await,
                                None => Err(ExposureError::Link("inbound tunnel disconnected".into())),
                            };
                            let load = sess_opt.as_ref().map(|s| s.load_snapshot());
                            let is_congested = load.as_ref().map(|l| l.congested).unwrap_or(false);
                            if let Some(ref l) = load {
                                if l.congested {
                                    mgr2.emit_rate_limited_warn(
                                        &format!("congestion:{}:{}", peer.peer_tag, INBOUND_TUNNEL_TRACKER_KEY),
                                        format!(
                                            "link peer={} endpoint=inbound-tunnel degraded due to bandwidth congestion (tx_bps={}, cap_bps={:?}, queued_requests={})",
                                            peer.peer_tag, l.tx_bps, l.max_bandwidth_bps, l.queued_requests
                                        ),
                                    ).await;
                                }
                            }
                            let should_evict = {
                                let mut tr = mgr2
                                    .probe_trackers
                                    .entry((peer.peer_tag.clone(), INBOUND_TUNNEL_TRACKER_KEY.to_string()))
                                    .or_default();
                                tr.set_congested(is_congested);
                                match res {
                                    Ok(rtt) => {
                                        tr.record_success(rtt, &cfg2);
                                        false
                                    }
                                    Err(_) => {
                                        tr.record_failure(&cfg2);
                                        tr.state == exposure_core::routing::LinkHealthState::Down
                                            && tr.consecutive_failures >= cfg2.down_failures
                                    }
                                }
                            };
                            if should_evict {
                                if let Some(session) = sess_opt {
                                    warn!(peer = %peer.node_tag, "evicting dead inbound tunnel session after probe failures");
                                    session.close().await;
                                    mgr2.inbound_sessions
                                        .remove_if(&peer.node_tag, |_, v| v.session.is_closed());
                                }
                            }
                        }));
                        continue;
                    }

                    for ep in peer.endpoints.clone() {
                        let mgr2 = Arc::clone(&mgr);
                        let cfg2 = cfg.clone();
                        let peer_tag = peer.peer_tag.clone();
                        let mode = peer.mode;
                        tasks.push(tokio::spawn(async move {
                            let maybe_sess = mgr2
                                .outbound_sessions
                                .get(&ep.address)
                                .filter(|s| s.authenticated && !s.session.is_closed())
                                .map(|s| s.session.clone());

                            let mut probed_sess = None;
                            let res = if let Some(sess) = maybe_sess {
                                let r = sess.probe_rtt_ms(cfg2.timeout_ms).await;
                                probed_sess = Some(sess);
                                r
                            } else if mode == LinkMode::OnDemand {
                                // Only probe idle on-demand links via lightweight TCP connect
                                let start = std::time::Instant::now();
                                match tokio::time::timeout(
                                    Duration::from_millis(cfg2.timeout_ms),
                                    mgr2.transport.connect(&ep.address),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => Ok(start.elapsed().as_millis() as u64),
                                    _ => Err(ExposureError::Link("on-demand probe failed".into())),
                                }
                            } else {
                                Err(ExposureError::Link("tunnel disconnected".into()))
                            };

                            let load = probed_sess.as_ref().map(|s| s.load_snapshot());
                            let is_congested = load.as_ref().map(|l| l.congested).unwrap_or(false);
                            if let Some(ref l) = load {
                                if l.congested {
                                    mgr2.emit_rate_limited_warn(
                                        &format!("congestion:{}:{}", peer_tag, ep.address),
                                        format!(
                                            "link peer={} endpoint={} degraded due to bandwidth congestion (tx_bps={}, cap_bps={:?}, queued_requests={})",
                                            peer_tag, ep.address, l.tx_bps, l.max_bandwidth_bps, l.queued_requests
                                        ),
                                    ).await;
                                }
                            }
                            let should_evict = {
                                let mut tr = mgr2
                                    .probe_trackers
                                    .entry((peer_tag.clone(), ep.address.clone()))
                                    .or_default();
                                tr.set_congested(is_congested);
                                match res {
                                    Ok(rtt) => {
                                        tr.record_success(rtt, &cfg2);
                                        false
                                    }
                                    Err(_) => {
                                        tr.record_failure(&cfg2);
                                        tr.state == exposure_core::routing::LinkHealthState::Down
                                            && tr.consecutive_failures >= cfg2.down_failures
                                    }
                                }
                            };
                            if should_evict {
                                if let Some(sess) = probed_sess {
                                    warn!(peer = %peer_tag, addr = %ep.address, "evicting dead outbound session after probe failures");
                                    sess.close().await;
                                    mgr2.outbound_sessions
                                        .remove_if(&ep.address, |_, v| v.session.is_closed());
                                }
                            }
                        }));
                    }
                }

                while tasks.next().await.is_some() {}
                tokio::time::sleep(Duration::from_millis(cfg.interval_ms.max(200))).await;
            }
        });
    }

    /// Dial a specific address with channel-bound Noise + Ed25519 Hello and return a live MuxSession.
    pub async fn dial_endpoint(
        &self,
        addr: &str,
        expected_node_tag: Option<&str>,
        expected_pubkey: Option<&str>,
        expected_fp: Option<&str>,
        bootstrap_proof: Option<(Vec<u8>, String)>,
        allow_unauthenticated: bool,
    ) -> Result<(MuxSession, HandshakeOutcome)> {
        self.dial_endpoint_with_limit(
            addr,
            expected_node_tag,
            expected_pubkey,
            expected_fp,
            bootstrap_proof,
            allow_unauthenticated,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn dial_endpoint_with_limit(
        &self,
        addr: &str,
        expected_node_tag: Option<&str>,
        expected_pubkey: Option<&str>,
        expected_fp: Option<&str>,
        bootstrap_proof: Option<(Vec<u8>, String)>,
        allow_unauthenticated: bool,
        max_bandwidth_bps: Option<u64>,
    ) -> Result<(MuxSession, HandshakeOutcome)> {
        let probe_cfg = self.probe_cfg.read().await.clone();
        let fut = async {
            let raw = self.transport.connect(addr).await?;
            let mut noise = NoiseStream::handshake_initiator(raw).await?;
            let hs_hash = noise.handshake_hash().to_vec();
            let outcome = client_hello(
                &mut noise,
                &hs_hash,
                &self.local_tag,
                &self.keypair,
                self.is_control,
                bootstrap_proof,
                expected_node_tag,
                expected_pubkey,
                expected_fp,
                allow_unauthenticated,
            )
            .await?;

            let session = MuxSession::spawn(
                noise,
                yamux::Mode::Client,
                outcome.remote_node_tag.clone(),
                outcome.remote_public_key.clone(),
                None,
                outcome.authenticated,
                outcome.bootstrap_pending,
                false,
                self.incoming_tx.clone(),
                max_bandwidth_bps,
                probe_cfg,
            );
            Ok((session, outcome))
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, fut)
            .await
            .map_err(|_| ExposureError::Link(format!("dial {addr} handshake timed out")))?
    }

    /// Register an already-dialed outbound session for a target address/node (used by Control bootstrap).
    pub async fn register_outbound_session(
        &self,
        addr: String,
        node_tag: String,
        remote_public_key: String,
        session: MuxSession,
        authenticated: bool,
    ) {
        let active = ActiveSession {
            session: session.clone(),
            authenticated,
            is_control: false,
            remote_public_key: remote_public_key.clone(),
            endpoint: addr.clone(),
        };
        if authenticated {
            if let Some(old) = self.outbound_sessions.insert(addr.clone(), active.clone()) {
                old.session.close().await;
            }
            if let Some(old) = self.inbound_sessions.insert(node_tag, active) {
                old.session.close().await;
            }
        } else {
            if let Some(old) = self.bootstrap_sessions.insert(node_tag, active) {
                old.session.close().await;
            }
        }
    }

    /// Live health + load snapshot for an outbound endpoint combining probe tracker and active session congestion.
    pub fn effective_endpoint_load(
        &self,
        peer_tag: &str,
        addr: &str,
    ) -> (LinkHealthState, LinkLoadSnapshot) {
        let tracker = self
            .probe_trackers
            .get(&(peer_tag.to_string(), addr.to_string()))
            .map(|t| (t.state, t.congested));
        let (probe_state, tracker_congested) = tracker.unwrap_or((LinkHealthState::Up, false));
        let live_load = self
            .outbound_sessions
            .get(addr)
            .filter(|s| s.authenticated && !s.session.is_closed())
            .map(|s| s.session.load_snapshot());
        let load = live_load.unwrap_or_default();
        let congested = load.congested || tracker_congested;
        let state = if probe_state == LinkHealthState::Down {
            LinkHealthState::Down
        } else if congested || probe_state == LinkHealthState::Degraded {
            LinkHealthState::Degraded
        } else {
            LinkHealthState::Up
        };
        (state, load)
    }

    /// Aggregate health + load snapshot for a peer (used by Forwarder for multi-path offload decisions).
    pub async fn peer_health_and_load(&self, peer_tag: &str) -> (LinkHealthState, LinkLoadSnapshot) {
        let peers = self.peers.read().await.clone();
        let Some(peer) = peers
            .iter()
            .find(|p| p.peer_tag == peer_tag)
            .or_else(|| peers.iter().find(|p| p.node_tag == peer_tag))
            .cloned()
        else {
            return (LinkHealthState::Down, LinkLoadSnapshot::default());
        };

        if is_inbound_tunnel(&peer) {
            let Some(sess) = self
                .inbound_sessions
                .get(&peer.node_tag)
                .filter(|s| s.authenticated && !s.session.is_closed())
                .map(|s| s.session.clone())
            else {
                return (LinkHealthState::Down, LinkLoadSnapshot::default());
            };
            let load = sess.load_snapshot();
            let (probe_state, tracker_congested) = self
                .probe_trackers
                .get(&(
                    peer.peer_tag.clone(),
                    INBOUND_TUNNEL_TRACKER_KEY.to_string(),
                ))
                .map(|t| (t.state, t.congested))
                .unwrap_or((LinkHealthState::Up, false));
            let congested = load.congested || tracker_congested;
            let state = if probe_state == LinkHealthState::Down {
                LinkHealthState::Down
            } else if congested || probe_state == LinkHealthState::Degraded {
                LinkHealthState::Degraded
            } else {
                LinkHealthState::Up
            };
            return (state, load);
        }

        if peer.endpoints.is_empty() {
            return (LinkHealthState::Down, LinkLoadSnapshot::default());
        }

        let mut best_state = LinkHealthState::Down;
        let mut best_load: Option<LinkLoadSnapshot> = None;
        for ep in &peer.endpoints {
            let (st, ld) = self.effective_endpoint_load(&peer.peer_tag, &ep.address);
            let rank_new = match st {
                LinkHealthState::Up => 0,
                LinkHealthState::Degraded => 1,
                LinkHealthState::Down => 2,
            };
            let rank_old = match best_state {
                LinkHealthState::Up => 0,
                LinkHealthState::Degraded => 1,
                LinkHealthState::Down => 2,
            };
            if best_load.is_none()
                || rank_new < rank_old
                || (rank_new == rank_old
                    && (ld.queued_requests, (ld.utilization * 1000.0) as u64)
                        < best_load
                            .as_ref()
                            .map(|b| (b.queued_requests, (b.utilization * 1000.0) as u64))
                            .unwrap_or((usize::MAX, u64::MAX)))
            {
                best_state = st;
                best_load = Some(ld);
            }
        }
        (best_state, best_load.unwrap_or_default())
    }

    /// Open a stream to a Peer Tag using default QoS for `StreamKind`.
    /// Open a stream to a Peer Tag with explicit QoS scheduling class.
    /// Applies priority, weight, weight-0 backup, live probe + congestion health states,
    /// automatic offload from degraded/congested endpoints, and multi-endpoint failover.
    pub async fn open_stream_to_peer_with_qos(
        &self,
        peer_tag: &str,
        kind: StreamKind,
        qos: ServiceQos,
    ) -> Result<MuxStream> {
        // Hold the peer-registry read lock only for the lookup; never clone the whole registry
        // (or hold it across an await) on the per-request hot path.
        let peer = {
            let peers = self.peers.read().await;
            peers
                .iter()
                .find(|p| p.peer_tag == peer_tag)
                .or_else(|| peers.iter().find(|p| p.node_tag == peer_tag))
                .cloned()
        }
        .ok_or_else(|| ExposureError::Routing(format!("unknown peer_tag: {peer_tag}")))?;

        if is_inbound_tunnel(&peer) || (peer.mode == LinkMode::OnDemand && peer.endpoints.is_empty()) {
            if let Some(entry) = self.inbound_sessions.get(&peer.node_tag) {
                if !entry.session.is_closed() {
                    if !entry.authenticated {
                        return Err(ExposureError::Auth(format!(
                            "inbound session {} is not authenticated",
                            peer.node_tag
                        )));
                    }
                    let sess = entry.session.clone();
                    drop(entry);
                    let load = sess.load_snapshot();
                    if load.congested {
                        self.emit_rate_limited_warn(
                            &format!("congestion:{}:{}", peer.peer_tag, INBOUND_TUNNEL_TRACKER_KEY),
                            format!(
                                "link peer={} endpoint=inbound-tunnel degraded due to bandwidth congestion (tx_bps={}, cap_bps={:?}, queued_requests={})",
                                peer.peer_tag, load.tx_bps, load.max_bandwidth_bps, load.queued_requests
                            ),
                        )
                        .await;
                    }
                    return sess.open_stream_with_qos(kind, qos).await;
                }
            }
            return Err(ExposureError::Link(format!(
                "no active inbound session from peer {}",
                peer.node_tag
            )));
        }

        if peer.endpoints.is_empty() {
            return Err(ExposureError::Link(format!(
                "peer {} has no configured endpoints",
                peer.peer_tag
            )));
        }

        // Fast path for the overwhelmingly common single-endpoint peer: no HashMaps, no sorting,
        // no endpoint clones on the per-request hot path.
        if peer.endpoints.len() == 1 {
            let ep = &peer.endpoints[0];
            let (_, load) = self.effective_endpoint_load(&peer.peer_tag, &ep.address);
            if load.congested {
                self.emit_rate_limited_warn(
                    &format!("congestion:{}:{}", peer.peer_tag, ep.address),
                    format!(
                        "link peer={} endpoint={} degraded due to bandwidth congestion (tx_bps={}, cap_bps={:?}, queued_requests={})",
                        peer.peer_tag, ep.address, load.tx_bps, load.max_bandwidth_bps, load.queued_requests
                    ),
                )
                .await;
            }
            return match self
                .open_stream_to_endpoint(&peer, &ep.address, kind, qos)
                .await
            {
                Ok(stream) => Ok(stream),
                Err(e) => {
                    let cfg = self.probe_cfg.read().await.clone();
                    self.probe_trackers
                        .entry((peer.peer_tag.clone(), ep.address.clone()))
                        .or_default()
                        .record_failure(&cfg);
                    Err(e)
                }
            };
        }

        // Build health + load map for this peer's endpoints
        let mut health_map = HashMap::new();
        let mut load_map: HashMap<String, LinkLoadSnapshot> = HashMap::new();
        for ep in &peer.endpoints {
            let (st, ld) = self.effective_endpoint_load(&peer.peer_tag, &ep.address);
            if ld.congested {
                self.emit_rate_limited_warn(
                    &format!("congestion:{}:{}", peer.peer_tag, ep.address),
                    format!(
                        "link peer={} endpoint={} degraded due to bandwidth congestion (tx_bps={}, cap_bps={:?}, queued_requests={})",
                        peer.peer_tag, ep.address, ld.tx_bps, ld.max_bandwidth_bps, ld.queued_requests
                    ),
                )
                .await;
            }
            health_map.insert(ep.address.clone(), st);
            load_map.insert(ep.address.clone(), ld);
        }

        let ticket = self.rr_ticket.fetch_add(1, Ordering::Relaxed);
        let mut ordered_addrs: Vec<String> = Vec::with_capacity(peer.endpoints.len());
        let all_degraded_or_down = health_map.values().all(|&s| s != LinkHealthState::Up);

        if all_degraded_or_down {
            // When no UP endpoint remains, spread load across the least congested DEGRADED endpoints first.
            let mut ranked = peer.endpoints.clone();
            ranked.sort_by_key(|e| {
                let st = health_map
                    .get(&e.address)
                    .copied()
                    .unwrap_or(LinkHealthState::Up);
                let ld = load_map.get(&e.address);
                let down_rank = if st == LinkHealthState::Down { 1u8 } else { 0u8 };
                let queued = ld.map(|l| l.queued_requests).unwrap_or(0);
                let util = ld.map(|l| (l.utilization * 1000.0) as u64).unwrap_or(0);
                (down_rank, queued, util, e.weight == 0, e.priority)
            });
            for ep in ranked {
                if !ordered_addrs.contains(&ep.address) {
                    ordered_addrs.push(ep.address);
                }
            }
        } else if let Some(primary) = select_endpoint(&peer.endpoints, &health_map, ticket) {
            if let Some(congested_ep) = peer.endpoints.iter().find(|e| {
                e.address != primary.address
                    && load_map.get(&e.address).map(|l| l.congested).unwrap_or(false)
            }) {
                self.emit_rate_limited_warn(
                    &format!("offload:{}:{}->{}", peer.peer_tag, congested_ep.address, primary.address),
                    format!(
                        "link peer={} endpoint={} degraded due to bandwidth congestion; automatically offloading traffic to endpoint={}",
                        peer.peer_tag, congested_ep.address, primary.address
                    ),
                )
                .await;
            }
            ordered_addrs.push(primary.address.clone());
            let mut remaining = peer.endpoints.clone();
            remaining.sort_by_key(|e| {
                let st = health_map
                    .get(&e.address)
                    .copied()
                    .unwrap_or(LinkHealthState::Up);
                let st_rank = match st {
                    LinkHealthState::Up => 0u8,
                    LinkHealthState::Degraded => 1u8,
                    LinkHealthState::Down => 2u8,
                };
                (st_rank, e.weight == 0, e.priority)
            });
            for ep in remaining {
                if !ordered_addrs.contains(&ep.address) {
                    ordered_addrs.push(ep.address);
                }
            }
        }

        let mut last_err = None;
        for addr in ordered_addrs {
            match self.open_stream_to_endpoint(&peer, &addr, kind, qos).await {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    let cfg = self.probe_cfg.read().await.clone();
                    self.probe_trackers
                        .entry((peer.peer_tag.clone(), addr))
                        .or_default()
                        .record_failure(&cfg);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ExposureError::Link(format!("all endpoints failed for peer {}", peer.peer_tag))
        }))
    }

    async fn open_stream_to_endpoint(
        &self,
        peer: &PeerConfig,
        addr: &str,
        kind: StreamKind,
        qos: ServiceQos,
    ) -> Result<MuxStream> {
        if let Some(entry) = self.outbound_sessions.get(addr) {
            if entry.authenticated && !entry.session.is_closed() {
                let sess = entry.session.clone();
                drop(entry);
                if let Ok(stream) = sess.open_stream_with_qos(kind, qos).await {
                    return Ok(stream);
                }
            }
        }

        // Singleflight per-endpoint lock to avoid thundering-herd parallel dials
        let lock = self
            .dial_locks
            .entry(addr.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        // Re-check after acquiring lock
        if let Some(entry) = self.outbound_sessions.get(addr) {
            if entry.authenticated && !entry.session.is_closed() {
                let sess = entry.session.clone();
                drop(entry);
                if let Ok(stream) = sess.open_stream_with_qos(kind, qos).await {
                    return Ok(stream);
                }
            }
        }

        let ep = peer.endpoints.iter().find(|e| e.address == addr);
        let cap = peer.effective_max_bandwidth_bps(ep);
        let (session, outcome) = self
            .dial_endpoint_with_limit(
                addr,
                Some(&peer.node_tag),
                peer.public_key.as_deref(),
                peer.pubkey_fingerprint.as_deref(),
                None,
                false,
                cap,
            )
            .await?;

        if let Some(old) = self.outbound_sessions.insert(
            addr.to_string(),
            ActiveSession {
                session: session.clone(),
                authenticated: outcome.authenticated,
                is_control: false,
                remote_public_key: outcome.remote_public_key,
                endpoint: addr.to_string(),
            },
        ) {
            old.session.close().await;
        }
        session.open_stream_with_qos(kind, qos).await
    }

    /// Open a stream to a target `node_tag` (used for Hop Table routing, including Control replies).
    pub async fn open_stream_to_node(&self, node_tag: &str, kind: StreamKind) -> Result<MuxStream> {
        let qos = default_qos_for_stream_kind(kind);
        // Check authenticated inbound/registered sessions first
        if let Some(entry) = self.inbound_sessions.get(node_tag) {
            if entry.authenticated && !entry.session.is_closed() {
                let sess = entry.session.clone();
                drop(entry);
                if let Ok(stream) = sess.open_stream_with_qos(kind, qos).await {
                    return Ok(stream);
                }
            }
        }
        // Only Bootstrap streams may use the isolated unauthenticated bootstrap session pool
        if kind == StreamKind::Bootstrap {
            if let Some(entry) = self.bootstrap_sessions.get(node_tag) {
                if !entry.session.is_closed() {
                    let sess = entry.session.clone();
                    drop(entry);
                    if let Ok(stream) = sess.open_stream_with_qos(StreamKind::Bootstrap, qos).await {
                        return Ok(stream);
                    }
                }
            }
        }
        self.open_stream_to_peer_with_qos(node_tag, kind, qos).await
    }

    /// Returns true if an active authenticated session exists directly for `node_tag` (even when `peers` is empty, e.g. Control).
    pub fn has_active_session_for_node(&self, node_tag: &str) -> bool {
        self.inbound_sessions
            .get(node_tag)
            .map(|s| s.authenticated && !s.session.is_closed())
            .unwrap_or(false)
    }

    /// Returns true if an active authenticated outbound or inbound session exists for `peer_tag`.
    pub async fn has_connected_peer(&self, peer_tag: &str) -> bool {
        if self.has_active_session_for_node(peer_tag) {
            return true;
        }
        let peers = self.peers.read().await.clone();
        for peer in peers
            .into_iter()
            .filter(|p| p.peer_tag == peer_tag || p.node_tag == peer_tag)
        {
            if let Some(sess) = self.inbound_sessions.get(&peer.node_tag) {
                if sess.authenticated && !sess.session.is_closed() {
                    return true;
                }
            }
            for ep in &peer.endpoints {
                if let Some(sess) = self.outbound_sessions.get(&ep.address) {
                    if sess.authenticated && !sess.session.is_closed() {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Returns true if any active authenticated inbound or outbound link session exists.
    pub fn has_any_connected_session(&self) -> bool {
        self.inbound_sessions
            .iter()
            .any(|s| s.authenticated && !s.session.is_closed())
            || self
                .outbound_sessions
                .iter()
                .any(|s| s.authenticated && !s.session.is_closed())
    }

    pub async fn link_snapshots(&self) -> Vec<LinkStatusSnapshot> {
        let peers = self.peers.read().await.clone();
        let mut out = Vec::new();
        for peer in peers {
            if is_inbound_tunnel(&peer) {
                let mut load = LinkLoadSnapshot {
                    max_bandwidth_bps: peer.effective_max_bandwidth_bps(None),
                    ..Default::default()
                };
                let (state, ep, rtt, loss, probe_state, tracker_congested) =
                    if let Some(sess) = self.inbound_sessions.get(&peer.node_tag) {
                        let ep = sess.endpoint.clone();
                        let alive = sess.authenticated && !sess.session.is_closed();
                        if alive {
                            load = sess.session.load_snapshot();
                        }
                        let tr = self
                            .probe_trackers
                            .get(&(
                                peer.peer_tag.clone(),
                                INBOUND_TUNNEL_TRACKER_KEY.to_string(),
                            ))
                            .map(|t| (t.state, t.congested, t.last_rtt_ms, t.loss_rate()));
                        match tr {
                            Some((st, t_cong, r, l)) => {
                                let eff = if !alive || st == LinkHealthState::Down {
                                    LinkHealthState::Down
                                } else if load.congested || t_cong || st == LinkHealthState::Degraded {
                                    LinkHealthState::Degraded
                                } else {
                                    LinkHealthState::Up
                                };
                                (eff, ep, r, l, st, t_cong)
                            }
                            None => {
                                let eff = if !alive {
                                    LinkHealthState::Down
                                } else if load.congested {
                                    LinkHealthState::Degraded
                                } else {
                                    LinkHealthState::Up
                                };
                                (eff, ep, None, 0.0, LinkHealthState::Up, false)
                            }
                        }
                    } else {
                        (
                            LinkHealthState::Down,
                            INBOUND_TUNNEL_TRACKER_KEY.into(),
                            None,
                            1.0,
                            LinkHealthState::Down,
                            false,
                        )
                    };
                let congested = load.congested || tracker_congested;
                let degraded_reason = if state == LinkHealthState::Degraded {
                    if congested {
                        Some("bandwidth_congested".to_string())
                    } else if probe_state == LinkHealthState::Degraded {
                        Some("high_rtt_or_loss".to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };
                let default_cap = peer.effective_max_bandwidth_bps(None);
                out.push(LinkStatusSnapshot {
                    node_tag: self.local_tag.clone(),
                    peer_tag: peer.peer_tag,
                    endpoint: ep,
                    state,
                    rtt_ms: rtt,
                    loss_rate: loss,
                    max_bandwidth_bps: load.max_bandwidth_bps.or(default_cap),
                    tx_bps: load.tx_bps,
                    rx_bps: load.rx_bps,
                    active_streams: load.active_streams,
                    queued_requests: load.queued_requests,
                    congested,
                    degraded_reason,
                });
            } else {
                for ep in &peer.endpoints {
                    let cap = peer.effective_max_bandwidth_bps(Some(ep));
                    let mut load = LinkLoadSnapshot {
                        max_bandwidth_bps: cap,
                        ..Default::default()
                    };
                    if let Some(sess) = self.outbound_sessions.get(&ep.address) {
                        if sess.authenticated && !sess.session.is_closed() {
                            load = sess.session.load_snapshot();
                        }
                    }
                    let tr = self
                        .probe_trackers
                        .get(&(peer.peer_tag.clone(), ep.address.clone()))
                        .map(|t| (t.state, t.congested, t.last_rtt_ms, t.loss_rate()));
                    let (probe_state, tracker_congested, rtt_ms, loss_rate) =
                        tr.unwrap_or((LinkHealthState::Up, false, None, 0.0));
                    let congested = load.congested || tracker_congested;
                    let state = if probe_state == LinkHealthState::Down {
                        LinkHealthState::Down
                    } else if congested || probe_state == LinkHealthState::Degraded {
                        LinkHealthState::Degraded
                    } else {
                        LinkHealthState::Up
                    };
                    let degraded_reason = if state == LinkHealthState::Degraded {
                        if congested {
                            Some("bandwidth_congested".to_string())
                        } else if probe_state == LinkHealthState::Degraded {
                            Some("high_rtt_or_loss".to_string())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    out.push(LinkStatusSnapshot {
                        node_tag: self.local_tag.clone(),
                        peer_tag: peer.peer_tag.clone(),
                        endpoint: ep.address.clone(),
                        state,
                        rtt_ms,
                        loss_rate,
                        max_bandwidth_bps: load.max_bandwidth_bps.or(cap),
                        tx_bps: load.tx_bps,
                        rx_bps: load.rx_bps,
                        active_streams: load.active_streams,
                        queued_requests: load.queued_requests,
                        congested,
                        degraded_reason,
                    });
                }
            }
        }
        out
    }
}
