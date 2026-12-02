use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use exposure_core::config::{ProbeConfig, ServiceQos};
use exposure_core::protocol::StreamKind;
use exposure_core::{ExposureError, Result};
use futures::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tracing::debug;

use crate::noise::NoiseStream;
use crate::qos::{
    LinkBandwidthController, LinkLoadSnapshot, MuxStream, default_qos_for_stream_kind,
};
use crate::transport::BoxedStream;

const STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_ECHO_TIMEOUT: Duration = Duration::from_secs(5);
const MUX_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const UNAUTH_SESSION_TTL: Duration = Duration::from_secs(30);

pub struct IncomingMuxStream {
    pub remote_node_tag: String,
    pub remote_public_key: String,
    pub remote_addr: Option<SocketAddr>,
    pub authenticated: bool,
    pub bootstrap_pending: bool,
    pub is_control: bool,
    pub kind: StreamKind,
    pub stream: MuxStream,
}

enum MuxCommand {
    OpenStream {
        kind: StreamKind,
        qos: ServiceQos,
        reply: oneshot::Sender<Result<MuxStream>>,
    },
    Close,
}

#[derive(Default)]
struct PendingOpenQueue {
    queues: [VecDeque<(StreamKind, ServiceQos, oneshot::Sender<Result<MuxStream>>)>; 4],
}

impl PendingOpenQueue {
    fn push(
        &mut self,
        kind: StreamKind,
        qos: ServiceQos,
        reply: oneshot::Sender<Result<MuxStream>>,
    ) {
        self.queues[qos.as_index()].push_back((kind, qos, reply));
    }

    fn pop(&mut self) -> Option<(StreamKind, ServiceQos, oneshot::Sender<Result<MuxStream>>)> {
        for q in self.queues.iter_mut().rev() {
            if let Some(item) = q.pop_front() {
                return Some(item);
            }
        }
        None
    }

    fn len(&self) -> usize {
        self.queues.iter().map(|q| q.len()).sum()
    }

    fn is_empty(&self) -> bool {
        self.queues.iter().all(|q| q.is_empty())
    }
}

#[derive(Clone)]
pub struct MuxSession {
    remote_node_tag: String,
    cmd_tx: mpsc::Sender<MuxCommand>,
    closed: Arc<AtomicBool>,
    bandwidth: Arc<LinkBandwidthController>,
}

impl MuxSession {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        noise_stream: NoiseStream<BoxedStream>,
        mode: yamux::Mode,
        remote_node_tag: String,
        remote_public_key: String,
        remote_addr: Option<SocketAddr>,
        authenticated: bool,
        bootstrap_pending: bool,
        is_control: bool,
        incoming_tx: mpsc::Sender<IncomingMuxStream>,
        max_bandwidth_bps: Option<u64>,
        probe_cfg: ProbeConfig,
    ) -> Self {
        let mut cfg = yamux::Config::default();
        // Keep 1 GiB connection receive window and bound authenticated sessions to 1024 streams
        // (H2 already multiplexes 2048 streams per Yamux stream). With yamux's 256 KiB default
        // stream credit, 1024 * 256 KiB = 256 MiB, leaving 768 MiB headroom for RTT-based BDP
        // auto-tuning (4096 * 256 KiB == 1 GiB left 0 headroom and pinned streams to 256 KiB).
        cfg.set_max_connection_receive_window(Some(1024 * 1024 * 1024));
        // Severely bound stream count on unauthenticated bootstrap sessions
        cfg.set_max_num_streams(if authenticated { 1024 } else { 8 });
        let mut conn = yamux::Connection::new(noise_stream.compat(), cfg, mode);

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<MuxCommand>(128);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_flag = closed.clone();
        let peer_tag = remote_node_tag.clone();
        let bandwidth = LinkBandwidthController::new(max_bandwidth_bps, &probe_cfg);
        let bw_task = Arc::clone(&bandwidth);

        tokio::spawn(async move {
            let mut pending_opens = PendingOpenQueue::default();
            let mut prefer_inbound = true;
            let unauth_deadline = if !authenticated {
                Some(tokio::time::Instant::now() + UNAUTH_SESSION_TTL)
            } else {
                None
            };

            loop {
                bw_task.set_pending_opens(pending_opens.len());
                let has_pending_open = !pending_opens.is_empty();
                let deadline_fut = async {
                    match unauth_deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                };

                tokio::select! {
                    _ = deadline_fut => {
                        debug!(peer = %peer_tag, "unauthenticated bootstrap session TTL expired");
                        let _ = tokio::time::timeout(
                            MUX_CLOSE_TIMEOUT,
                            poll_fn(|cx| conn.poll_close(cx)),
                        )
                        .await;
                        break;
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(MuxCommand::OpenStream { kind, qos, reply }) => {
                                pending_opens.push(kind, qos, reply);
                            }
                            Some(MuxCommand::Close) | None => {
                                let _ = tokio::time::timeout(
                                    MUX_CLOSE_TIMEOUT,
                                    poll_fn(|cx| conn.poll_close(cx)),
                                )
                                .await;
                                break;
                            }
                        }
                    }
                    res = poll_fn(|cx| {
                        // Alternate polling order so sustained outbound opens never starve inbound I/O & window updates
                        let check_inbound = |conn: &mut yamux::Connection<tokio_util::compat::Compat<NoiseStream<BoxedStream>>>, cx: &mut std::task::Context<'_>| {
                            match conn.poll_next_inbound(cx) {
                                std::task::Poll::Ready(Some(Ok(stream))) => {
                                    Some(Ok(Some(Either::Inbound(stream))))
                                }
                                std::task::Poll::Ready(Some(Err(e))) => Some(Err(e)),
                                std::task::Poll::Ready(None) => Some(Ok(None)),
                                std::task::Poll::Pending => None,
                            }
                        };
                        let check_outbound = |conn: &mut yamux::Connection<tokio_util::compat::Compat<NoiseStream<BoxedStream>>>, cx: &mut std::task::Context<'_>| {
                            if has_pending_open {
                                if let std::task::Poll::Ready(out) = conn.poll_new_outbound(cx) {
                                    return Some(Ok(Some(Either::Outbound(out))));
                                }
                            }
                            None
                        };

                        if prefer_inbound {
                            if let Some(r) = check_inbound(&mut conn, cx) {
                                return std::task::Poll::Ready(r);
                            }
                            if let Some(r) = check_outbound(&mut conn, cx) {
                                return std::task::Poll::Ready(r);
                            }
                        } else {
                            if let Some(r) = check_outbound(&mut conn, cx) {
                                return std::task::Poll::Ready(r);
                            }
                            if let Some(r) = check_inbound(&mut conn, cx) {
                                return std::task::Poll::Ready(r);
                            }
                        }
                        std::task::Poll::Pending
                    }) => {
                        prefer_inbound = !prefer_inbound;
                        match res {
                            Ok(Some(Either::Outbound(Ok(stream)))) => {
                                if let Some((kind, qos, reply)) = pending_opens.pop() {
                                    let bw_stream = Arc::clone(&bw_task);
                                    tokio::spawn(async move {
                                        let mut compat = stream.compat();
                                        let write_res = tokio::time::timeout(
                                            STREAM_HEADER_TIMEOUT,
                                            async {
                                                compat.write_u8(kind as u8).await?;
                                                compat.flush().await
                                            },
                                        )
                                        .await;
                                        match write_res {
                                            Ok(Ok(())) => {
                                                let _ = reply.send(Ok(MuxStream::new(
                                                    compat, bw_stream, qos,
                                                )));
                                            }
                                            Ok(Err(e)) => {
                                                let _ = reply.send(Err(ExposureError::Link(format!(
                                                    "write stream kind: {e}"
                                                ))));
                                            }
                                            Err(_) => {
                                                let _ = reply.send(Err(ExposureError::Link(
                                                    "write stream kind timed out".into(),
                                                )));
                                            }
                                        }
                                    });
                                }
                            }
                            Ok(Some(Either::Outbound(Err(e)))) => {
                                if let Some((_, _, reply)) = pending_opens.pop() {
                                    let _ = reply.send(Err(ExposureError::Link(format!(
                                        "yamux open: {e}"
                                    ))));
                                }
                                break;
                            }
                            Ok(Some(Either::Inbound(stream))) => {
                                let tx = incoming_tx.clone();
                                let tag = peer_tag.clone();
                                let pk = remote_public_key.clone();
                                let bw_in = Arc::clone(&bw_task);
                                tokio::spawn(async move {
                                    let mut compat = stream.compat();
                                    let kind_byte = match tokio::time::timeout(
                                        STREAM_HEADER_TIMEOUT,
                                        compat.read_u8(),
                                    )
                                    .await
                                    {
                                        Ok(Ok(b)) => b,
                                        _ => return,
                                    };
                                    let kind = match StreamKind::from_byte(kind_byte) {
                                        Ok(k) => k,
                                        Err(_) => return,
                                    };
                                    // Unauthenticated sessions may ONLY send StreamKind::Bootstrap!
                                    if !authenticated && kind != StreamKind::Bootstrap {
                                        debug!(
                                            peer = %tag,
                                            ?kind,
                                            "dropped non-bootstrap stream on unauthenticated mux session"
                                        );
                                        return;
                                    }
                                    // Handle Probe pings directly inside link layer
                                    if kind == StreamKind::Probe {
                                        let mut buf = [0u8; 8];
                                        let _ = tokio::time::timeout(PROBE_ECHO_TIMEOUT, async {
                                            compat.read_exact(&mut buf).await?;
                                            compat.write_all(&buf).await?;
                                            compat.flush().await
                                        })
                                        .await;
                                        return;
                                    }
                                    let qos = default_qos_for_stream_kind(kind);
                                    let mux_stream = MuxStream::new(compat, bw_in, qos);
                                    let _ = tx
                                        .send(IncomingMuxStream {
                                            remote_node_tag: tag,
                                            remote_public_key: pk,
                                            remote_addr,
                                            authenticated,
                                            bootstrap_pending,
                                            is_control,
                                            kind,
                                            stream: mux_stream,
                                        })
                                        .await;
                                });
                            }
                            Ok(None) => {
                                break;
                            }
                            Err(e) => {
                                debug!(peer = %peer_tag, error = %e, "yamux connection ended");
                                break;
                            }
                        }
                    }
                }
            }

            closed_flag.store(true, Ordering::SeqCst);
            bw_task.set_pending_opens(0);
            while let Some((_, _, reply)) = pending_opens.pop() {
                let _ = reply.send(Err(ExposureError::Link("yamux session closed".into())));
            }
        });

        Self {
            remote_node_tag,
            cmd_tx,
            closed,
            bandwidth,
        }
    }

    pub fn remote_node_tag(&self) -> &str {
        &self.remote_node_tag
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.cmd_tx.is_closed()
    }

    pub fn set_max_bandwidth_bps(&self, bps: Option<u64>) {
        self.bandwidth.set_max_bandwidth_bps(bps);
    }

    pub fn update_probe_cfg(&self, cfg: &ProbeConfig) {
        self.bandwidth.update_probe_cfg(cfg);
    }

    pub fn load_snapshot(&self) -> LinkLoadSnapshot {
        self.bandwidth.load_snapshot()
    }

    pub async fn open_stream(&self, kind: StreamKind) -> Result<MuxStream> {
        self.open_stream_with_qos(kind, default_qos_for_stream_kind(kind))
            .await
    }

    pub async fn open_stream_with_qos(&self, kind: StreamKind, qos: ServiceQos) -> Result<MuxStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(MuxCommand::OpenStream { kind, qos, reply: tx })
            .await
            .map_err(|_| ExposureError::Link("mux session closed".into()))?;
        rx.await
            .map_err(|_| ExposureError::Link("mux open stream cancelled".into()))?
    }

    /// Execute an active link probe ping/pong over Yamux and measure RTT in ms.
    pub async fn probe_rtt_ms(&self, timeout_ms: u64) -> Result<u64> {
        let fut = async {
            let start = Instant::now();
            let mut s = self.open_stream(StreamKind::Probe).await?;
            let token: [u8; 8] = start.elapsed().as_nanos().to_be_bytes()[8..16]
                .try_into()
                .unwrap();
            s.write_all(&token).await?;
            s.flush().await?;
            let mut resp = [0u8; 8];
            s.read_exact(&mut resp).await?;
            if resp != token {
                return Err(ExposureError::Link("probe echo mismatch".into()));
            }
            Ok(start.elapsed().as_millis() as u64)
        };
        tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
            .await
            .map_err(|_| ExposureError::Link("probe timeout".into()))?
    }

    pub async fn close(&self) {
        // Mark the session closed immediately so callers stop scheduling new streams.
        self.closed.store(true, Ordering::SeqCst);
        // `try_send` can fail when the bounded command channel is momentarily full (e.g. many
        // concurrent `open_stream` calls). Dropping `Close` here would leave revoked/evicted
        // peers' authenticated streams alive, so fall back to a blocking send on a task.
        if self.cmd_tx.try_send(MuxCommand::Close).is_err() {
            let tx = self.cmd_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(MuxCommand::Close).await;
            });
        }
    }
}

enum Either {
    Outbound(std::result::Result<yamux::Stream, yamux::ConnectionError>),
    Inbound(yamux::Stream),
}
