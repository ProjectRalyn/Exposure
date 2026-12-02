use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use exposure_core::config::{ProbeConfig, ServiceQos};
use exposure_core::protocol::StreamKind;
use futures::FutureExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use tokio_util::compat::Compat;

const MAX_WRITE_QUANTUM: usize = 16 * 1024;
const RATE_WINDOW_BUCKETS: usize = 10;
const RATE_BUCKET: Duration = Duration::from_millis(100);

/// Fixed-size sliding-window byte counter.
///
/// The previous implementation pushed one `(Instant, bytes)` sample per `poll_read`/`poll_write`
/// chunk and pruned them one-by-one. Under a busy link that queue grows to tens of thousands of
/// entries per second, making every chunk an O(n) operation and a memory amplifier. A 10-bucket
/// ring gives the same 1s window with O(1) memory and O(1) updates.
struct RateWindow {
    buckets: [u64; RATE_WINDOW_BUCKETS],
    slot: usize,
    slot_start: Instant,
    total: u64,
}

impl RateWindow {
    fn new(now: Instant) -> Self {
        Self {
            buckets: [0; RATE_WINDOW_BUCKETS],
            slot: 0,
            slot_start: now,
            total: 0,
        }
    }

    fn advance(&mut self, now: Instant) {
        let steps = (now.saturating_duration_since(self.slot_start).as_millis()
            / RATE_BUCKET.as_millis()) as usize;
        if steps == 0 {
            return;
        }
        if steps >= RATE_WINDOW_BUCKETS {
            self.buckets = [0; RATE_WINDOW_BUCKETS];
            self.slot = 0;
            self.slot_start = now;
            self.total = 0;
            return;
        }
        for _ in 0..steps {
            self.slot = (self.slot + 1) % RATE_WINDOW_BUCKETS;
            self.total = self.total.saturating_sub(self.buckets[self.slot]);
            self.buckets[self.slot] = 0;
            self.slot_start += RATE_BUCKET;
        }
    }

    fn record(&mut self, now: Instant, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.advance(now);
        let bytes = bytes as u64;
        self.buckets[self.slot] = self.buckets[self.slot].saturating_add(bytes);
        self.total = self.total.saturating_add(bytes);
    }

    fn total(&mut self, now: Instant) -> u64 {
        self.advance(now);
        self.total
    }
}

/// Default QoS class by `StreamKind`:
/// control commands (`Special`), link probes (`Probe`), and onboarding (`Bootstrap`)
/// default to `Critical` (highest QoS) so control plane & log batches are never starved.
pub fn default_qos_for_stream_kind(kind: StreamKind) -> ServiceQos {
    match kind {
        StreamKind::Special | StreamKind::Probe | StreamKind::Bootstrap => ServiceQos::Critical,
        StreamKind::Service => ServiceQos::Normal,
    }
}

#[derive(Debug, Clone, Default)]
pub struct LinkLoadSnapshot {
    pub max_bandwidth_bps: Option<u64>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub utilization: f64,
    pub active_streams: usize,
    pub queued_requests: usize,
    pub queued_bytes: u64,
    pub congested: bool,
    pub congestion_events: u64,
}

#[derive(Debug)]
struct WaiterEntry {
    id: u64,
    bytes: usize,
    waker: Waker,
}

struct ShaperState {
    tokens: f64,
    last_refill: Instant,
    last_congested_at: Option<Instant>,
    next_waiter_id: u64,
    waiters: [VecDeque<WaiterEntry>; 4],
    tx: RateWindow,
    rx: RateWindow,
}

impl ShaperState {
    fn new(initial_cap: u64) -> Self {
        let now = Instant::now();
        Self {
            tokens: burst_for_cap(initial_cap),
            last_refill: now,
            last_congested_at: None,
            next_waiter_id: 1,
            waiters: Default::default(),
            tx: RateWindow::new(now),
            rx: RateWindow::new(now),
        }
    }

    fn refill(&mut self, cap: u64, now: Instant) {
        if cap == 0 {
            self.last_refill = now;
            return;
        }
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        if elapsed <= 0.0 {
            return;
        }
        let burst = burst_for_cap(cap);
        self.tokens = (self.tokens + elapsed * (cap as f64)).min(burst);
    }

    fn has_higher_prio_waiter(&self, qos: ServiceQos) -> bool {
        let idx = qos.as_index();
        ((idx + 1)..4).any(|p| !self.waiters[p].is_empty())
    }

    fn remove_waiter(&mut self, qos: ServiceQos, id: u64) -> Option<usize> {
        let q = &mut self.waiters[qos.as_index()];
        if let Some(pos) = q.iter().position(|w| w.id == id) {
            return q.remove(pos).map(|w| w.bytes);
        }
        None
    }

    fn wake_highest_waiter(&mut self) {
        for q in self.waiters.iter().rev() {
            if let Some(front) = q.front() {
                front.waker.wake_by_ref();
                return;
            }
        }
    }
}

fn burst_for_cap(cap: u64) -> f64 {
    if cap == 0 {
        return 0.0;
    }
    ((cap as f64) * 0.20).clamp(1024.0, 262_144.0).min(cap as f64)
}

/// Per-link bandwidth shaper, priority QoS scheduler, and load/congestion monitor.
pub struct LinkBandwidthController {
    /// Configured bandwidth cap in bytes/sec (`0` = unlimited).
    max_bandwidth_bps: AtomicU64,
    degraded_utilization_milli: AtomicU64,
    degraded_queued_threshold: AtomicUsize,
    congestion_hold_ms: AtomicU64,
    active_streams: AtomicUsize,
    pending_opens: AtomicUsize,
    queued_writers: AtomicUsize,
    queued_bytes: AtomicU64,
    congestion_events: AtomicU64,
    pending_tx_bytes: AtomicU64,
    pending_rx_bytes: AtomicU64,
    state: std::sync::Mutex<ShaperState>,
}

impl LinkBandwidthController {
    pub fn new(max_bandwidth_bps: Option<u64>, probe_cfg: &ProbeConfig) -> Arc<Self> {
        let cap = max_bandwidth_bps.unwrap_or(0);
        let util_milli = (probe_cfg.degraded_bandwidth_utilization.clamp(0.1, 1.0) * 1000.0) as u64;
        Arc::new(Self {
            max_bandwidth_bps: AtomicU64::new(cap),
            degraded_utilization_milli: AtomicU64::new(util_milli),
            degraded_queued_threshold: AtomicUsize::new(probe_cfg.degraded_queued_requests.max(1)),
            congestion_hold_ms: AtomicU64::new(probe_cfg.congestion_hold_ms.max(100)),
            active_streams: AtomicUsize::new(0),
            pending_opens: AtomicUsize::new(0),
            queued_writers: AtomicUsize::new(0),
            queued_bytes: AtomicU64::new(0),
            congestion_events: AtomicU64::new(0),
            pending_tx_bytes: AtomicU64::new(0),
            pending_rx_bytes: AtomicU64::new(0),
            state: std::sync::Mutex::new(ShaperState::new(cap)),
        })
    }

    pub fn max_bandwidth_bps(&self) -> Option<u64> {
        let v = self.max_bandwidth_bps.load(Ordering::Relaxed);
        if v == 0 { None } else { Some(v) }
    }

    pub fn set_max_bandwidth_bps(&self, bps: Option<u64>) {
        let cap = bps.unwrap_or(0);
        let prev = self.max_bandwidth_bps.swap(cap, Ordering::Relaxed);
        if prev != cap {
            let mut st = self.state.lock().unwrap();
            st.last_refill = Instant::now();
            if cap == 0 {
                st.last_congested_at = None;
                for q in st.waiters.iter_mut() {
                    while let Some(w) = q.pop_front() {
                        w.waker.wake();
                    }
                }
            } else {
                st.tokens = st.tokens.min(burst_for_cap(cap)).max(burst_for_cap(cap));
            }
        }
    }

    pub fn update_probe_cfg(&self, cfg: &ProbeConfig) {
        let util_milli = (cfg.degraded_bandwidth_utilization.clamp(0.1, 1.0) * 1000.0) as u64;
        self.degraded_utilization_milli
            .store(util_milli, Ordering::Relaxed);
        self.degraded_queued_threshold
            .store(cfg.degraded_queued_requests.max(1), Ordering::Relaxed);
        self.congestion_hold_ms
            .store(cfg.congestion_hold_ms.max(100), Ordering::Relaxed);
    }

    pub fn set_pending_opens(&self, count: usize) {
        self.pending_opens.store(count, Ordering::Relaxed);
    }

    pub fn inc_active_streams(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active_streams(&self) {
        let _ = self
            .active_streams
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn record_tx(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.pending_tx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_rx(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.pending_rx_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn refund_tokens(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let cap = self.max_bandwidth_bps.load(Ordering::Relaxed);
        if cap == 0 {
            return;
        }
        let mut st = self.state.lock().unwrap();
        let burst = burst_for_cap(cap);
        st.tokens = (st.tokens + bytes as f64).min(burst);
        st.wake_highest_waiter();
    }

    pub fn load_snapshot(&self) -> LinkLoadSnapshot {
        let cap = self.max_bandwidth_bps.load(Ordering::Relaxed);
        let now = Instant::now();
        let tx_delta = self.pending_tx_bytes.swap(0, Ordering::Relaxed);
        let rx_delta = self.pending_rx_bytes.swap(0, Ordering::Relaxed);
        let mut st = self.state.lock().unwrap();
        if tx_delta > 0 {
            st.tx.record(now, tx_delta as usize);
        }
        if rx_delta > 0 {
            st.rx.record(now, rx_delta as usize);
        }
        let tx_bps = st.tx.total(now);
        let rx_bps = st.rx.total(now);
        let active_streams = self.active_streams.load(Ordering::Relaxed);
        let queued_writers = self.queued_writers.load(Ordering::Relaxed);
        let pending_opens = self.pending_opens.load(Ordering::Relaxed);
        let queued_requests = queued_writers.saturating_add(pending_opens);
        let queued_bytes = self.queued_bytes.load(Ordering::Relaxed);
        let congestion_events = self.congestion_events.load(Ordering::Relaxed);

        if cap == 0 {
            return LinkLoadSnapshot {
                max_bandwidth_bps: None,
                tx_bps,
                rx_bps,
                utilization: 0.0,
                active_streams,
                queued_requests,
                queued_bytes,
                congested: false,
                congestion_events,
            };
        }

        let utilization = (tx_bps as f64 / cap as f64).min(1.0);
        let threshold = self.degraded_queued_threshold.load(Ordering::Relaxed).max(1);
        let hold = Duration::from_millis(self.congestion_hold_ms.load(Ordering::Relaxed));
        let util_thresh = self.degraded_utilization_milli.load(Ordering::Relaxed) as f64 / 1000.0;
        let recent_congestion = st
            .last_congested_at
            .map(|t| now.duration_since(t) <= hold)
            .unwrap_or(false);

        let congested = queued_requests >= threshold
            || (recent_congestion && (queued_requests > 0 || utilization >= util_thresh));

        LinkLoadSnapshot {
            max_bandwidth_bps: Some(cap),
            tx_bps,
            rx_bps,
            utilization,
            active_streams,
            queued_requests,
            queued_bytes,
            congested,
            congestion_events,
        }
    }

    fn clear_waiter_locked(&self, st: &mut ShaperState, qos: ServiceQos, waiter: &mut Option<WriteWaiter>) {
        if let Some(w) = waiter.take() {
            let removed = st.remove_waiter(qos, w.id).unwrap_or(w.queued_bytes);
            let _ = self
                .queued_writers
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
            let _ = self
                .queued_bytes
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(removed as u64))
                });
        }
    }

    fn poll_acquire_write_budget(
        &self,
        cx: &mut Context<'_>,
        qos: ServiceQos,
        wanted: usize,
        waiter: &mut Option<WriteWaiter>,
    ) -> Poll<usize> {
        let cap = self.max_bandwidth_bps.load(Ordering::Relaxed);
        if cap == 0 {
            if waiter.is_some() {
                let mut st = self.state.lock().unwrap();
                self.clear_waiter_locked(&mut st, qos, waiter);
            }
            return Poll::Ready(wanted);
        }

        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        st.refill(cap, now);

        let max_chunk = wanted.min(MAX_WRITE_QUANTUM).min(cap.max(1) as usize).max(1);
        let burst = burst_for_cap(cap);

        // Critical QoS (control frames, logs, probes, critical services) uses fast-lane:
        // never delayed behind saturated service queues, while still debiting tokens so
        // lower-QoS streams yield bandwidth accordingly.
        if qos == ServiceQos::Critical {
            self.clear_waiter_locked(&mut st, qos, waiter);
            st.tokens = (st.tokens - max_chunk as f64).max(-burst);
            return Poll::Ready(max_chunk);
        }

        let higher_waiting = st.has_higher_prio_waiter(qos);
        if !higher_waiting && st.tokens >= 1.0 {
            self.clear_waiter_locked(&mut st, qos, waiter);
            let avail = (st.tokens.floor() as usize).max(1);
            let grant = max_chunk.min(avail);
            st.tokens -= grant as f64;
            return Poll::Ready(grant);
        }

        // Bandwidth insufficient or preempted by higher QoS: mark congestion & enqueue waiter.
        st.last_congested_at = Some(now);
        let deficit = if st.tokens < 1.0 {
            (1.0 - st.tokens).max(1.0)
        } else {
            // Higher QoS is currently holding priority; re-check shortly.
            (cap as f64 * 0.005).max(1.0)
        };
        let wait_secs = (deficit / cap as f64).clamp(0.002, 0.25);
        let wait_dur = Duration::from_secs_f64(wait_secs);

        if let Some(w) = waiter.as_mut() {
            let q = &mut st.waiters[qos.as_index()];
            if let Some(existing) = q.iter_mut().find(|e| e.id == w.id) {
                existing.waker = cx.waker().clone();
                if existing.bytes != wanted {
                    let old = existing.bytes;
                    existing.bytes = wanted;
                    w.queued_bytes = wanted;
                    if wanted > old {
                        self.queued_bytes
                            .fetch_add((wanted - old) as u64, Ordering::Relaxed);
                    } else {
                        let diff = (old - wanted) as u64;
                        let _ = self.queued_bytes.try_update(
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                            |v| Some(v.saturating_sub(diff)),
                        );
                    }
                }
            } else {
                q.push_back(WaiterEntry {
                    id: w.id,
                    bytes: wanted,
                    waker: cx.waker().clone(),
                });
            }
            w.sleep.as_mut().reset(tokio::time::Instant::now() + wait_dur);
            let _ = w.sleep.poll_unpin(cx);
        } else {
            let id = st.next_waiter_id;
            st.next_waiter_id = st.next_waiter_id.wrapping_add(1).max(1);
            st.waiters[qos.as_index()].push_back(WaiterEntry {
                id,
                bytes: wanted,
                waker: cx.waker().clone(),
            });
            self.queued_writers.fetch_add(1, Ordering::Relaxed);
            self.queued_bytes.fetch_add(wanted as u64, Ordering::Relaxed);
            self.congestion_events.fetch_add(1, Ordering::Relaxed);
            let mut sleep = Box::pin(tokio::time::sleep(wait_dur));
            let _ = sleep.poll_unpin(cx);
            *waiter = Some(WriteWaiter {
                id,
                queued_bytes: wanted,
                sleep,
            });
        }
        Poll::Pending
    }

    fn cancel_waiter(&self, qos: ServiceQos, waiter: &mut Option<WriteWaiter>) {
        if waiter.is_some() {
            let mut st = self.state.lock().unwrap();
            self.clear_waiter_locked(&mut st, qos, waiter);
        }
    }
}

struct WriteWaiter {
    id: u64,
    queued_bytes: usize,
    sleep: Pin<Box<Sleep>>,
}

/// Bandwidth-aware and QoS-scheduled multiplexed stream wrapping Yamux.
pub struct MuxStream {
    inner: Compat<yamux::Stream>,
    controller: Arc<LinkBandwidthController>,
    qos: ServiceQos,
    waiter: Option<WriteWaiter>,
}

impl MuxStream {
    pub(crate) fn new(
        inner: Compat<yamux::Stream>,
        controller: Arc<LinkBandwidthController>,
        qos: ServiceQos,
    ) -> Self {
        controller.inc_active_streams();
        Self {
            inner,
            controller,
            qos,
            waiter: None,
        }
    }

    pub fn qos(&self) -> ServiceQos {
        self.qos
    }

    /// Update the QoS class of this stream (used when Relay/Egress parses `ServiceStreamHeader.qos`).
    pub fn set_qos(&mut self, qos: ServiceQos) {
        if self.qos != qos {
            self.controller.cancel_waiter(self.qos, &mut self.waiter);
            self.qos = qos;
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.controller.cancel_waiter(self.qos, &mut self.waiter);
        self.controller.dec_active_streams();
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let after = buf.filled().len();
            if after > before {
                self.controller.record_rx(after - before);
            }
        }
        res
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        let grant = match this.controller.poll_acquire_write_budget(
            cx,
            this.qos,
            buf.len(),
            &mut this.waiter,
        ) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(g) => g,
        };
        let res = Pin::new(&mut this.inner).poll_write(cx, &buf[..grant]);
        match &res {
            Poll::Ready(Ok(n)) => {
                if *n > 0 {
                    this.controller.record_tx(*n);
                }
                if *n < grant {
                    this.controller.refund_tokens(grant - *n);
                }
            }
            Poll::Ready(Err(_)) | Poll::Pending => {
                this.controller.refund_tokens(grant);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn wake(_: *const ()) {}
        unsafe fn wake_by_ref(_: *const ()) {}
        unsafe fn drop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }

    #[test]
    fn default_qos_assigns_critical_to_control_and_logs() {
        assert_eq!(default_qos_for_stream_kind(StreamKind::Special), ServiceQos::Critical);
        assert_eq!(default_qos_for_stream_kind(StreamKind::Probe), ServiceQos::Critical);
        assert_eq!(default_qos_for_stream_kind(StreamKind::Bootstrap), ServiceQos::Critical);
        assert_eq!(default_qos_for_stream_kind(StreamKind::Service), ServiceQos::Normal);
    }

    #[tokio::test]
    async fn unlimited_bandwidth_never_throttles_or_congests() {
        let ctrl = LinkBandwidthController::new(None, &ProbeConfig::default());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut waiter = None;

        let g = ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Low, 1024 * 1024, &mut waiter);
        assert_eq!(g, Poll::Ready(1024 * 1024));
        ctrl.record_tx(1024 * 1024);
        let snap = ctrl.load_snapshot();
        assert_eq!(snap.max_bandwidth_bps, None);
        assert!(!snap.congested);
        assert_eq!(snap.tx_bps, 1024 * 1024);
    }

    #[tokio::test]
    async fn capped_bandwidth_congests_on_backlog_and_critical_bypasses() {
        let cfg = ProbeConfig {
            degraded_queued_requests: 1,
            congestion_hold_ms: 2000,
            ..Default::default()
        };
        // 10 KB/s cap -> burst = 2000 B
        let ctrl = LinkBandwidthController::new(Some(10_000), &cfg);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut low_waiter = None;

        // First write consumes burst (2000 B)
        let g1 = ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Low, 4096, &mut low_waiter);
        assert!(matches!(g1, Poll::Ready(n) if n <= 2000 && n > 0));

        // Drain remaining tokens
        loop {
            match ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Low, 4096, &mut low_waiter) {
                Poll::Ready(_) => continue,
                Poll::Pending => break,
            }
        }

        // Low QoS is now queued -> link must report congested & queued_requests >= 1
        let snap = ctrl.load_snapshot();
        assert!(snap.congested);
        assert_eq!(snap.queued_requests, 1);

        // Critical QoS (control/log/probe) MUST still pass immediately without waiting!
        let mut crit_waiter = None;
        let g_crit = ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Critical, 512, &mut crit_waiter);
        assert_eq!(g_crit, Poll::Ready(512));

        ctrl.cancel_waiter(ServiceQos::Low, &mut low_waiter);
    }

    #[tokio::test]
    async fn high_qos_preempts_low_qos_when_both_wait() {
        let ctrl = LinkBandwidthController::new(Some(10_000), &ProbeConfig::default());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut low_w = None;
        let mut high_w = None;

        // Drain initial burst
        while let Poll::Ready(_) =
            ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Low, 4096, &mut low_w)
        {}
        // Register High waiter while tokens are empty
        assert_eq!(
            ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::High, 512, &mut high_w),
            Poll::Pending
        );

        // Refund enough tokens for High; Low must STILL stay Pending while High waiter is present
        ctrl.refund_tokens(1000);
        assert_eq!(
            ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::Low, 512, &mut low_w),
            Poll::Pending
        );
        assert!(matches!(
            ctrl.poll_acquire_write_budget(&mut cx, ServiceQos::High, 512, &mut high_w),
            Poll::Ready(512)
        ));

        ctrl.cancel_waiter(ServiceQos::Low, &mut low_w);
        ctrl.cancel_waiter(ServiceQos::High, &mut high_w);
    }
}
