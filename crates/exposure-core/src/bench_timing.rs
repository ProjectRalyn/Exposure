use std::fmt::Write as _;
use std::time::Instant;

pub const BENCH_TRACE_HEADER: &str = "x-exposure-bench-trace";
pub const EGRESS_TIMING_HEADER: &str = "x-exposure-egress-timing";
pub const SERVER_TIMING_HEADER: &str = "server-timing";

#[derive(Debug, Default, Clone, Copy)]
pub struct StageBreakdown {
    pub route_us: u32,
    pub guard_us: u32,
    pub waf_us: u32,
    pub cache_us: u32,
    pub mesh_total_us: u32,
    pub egress_prep_us: u32,
    pub upstream_us: u32,
    pub resp_post_us: u32,
    pub total_us: u32,
    pub cache_hit: bool,
    pub pool_hit: bool,
}

impl StageBreakdown {
    pub fn mesh_overhead_us(&self) -> u32 {
        self.mesh_total_us
            .saturating_sub(self.egress_prep_us.saturating_add(self.upstream_us))
    }

    pub fn merge_egress_header(&mut self, val: &str) {
        for part in val.split(',') {
            if let Some((k, v)) = part.trim().split_once('=') {
                match k {
                    "prep" => { if let Ok(n) = v.parse() { self.egress_prep_us = n; } }
                    "up" => { if let Ok(n) = v.parse() { self.upstream_us = n; } }
                    "pool" => { self.pool_hit = v == "1"; }
                    _ => {}
                }
            }
        }
    }

    pub fn to_server_timing(&self) -> String {
        let mut out = String::with_capacity(220);
        let mesh_oh = self.mesh_overhead_us();
        let accounted = self.route_us
            .saturating_add(self.guard_us)
            .saturating_add(self.waf_us)
            .saturating_add(self.cache_us)
            .saturating_add(mesh_oh)
            .saturating_add(self.egress_prep_us)
            .saturating_add(self.upstream_us)
            .saturating_add(self.resp_post_us);
        let gap = self.total_us.saturating_sub(accounted);

        let items = [
            ("route", self.route_us),
            ("guard", self.guard_us),
            ("waf", self.waf_us),
            ("cache", self.cache_us),
            ("mesh", mesh_oh),
            ("egress", self.egress_prep_us),
            ("upstream", self.upstream_us),
            ("post", self.resp_post_us),
            ("gap", gap),
            ("total", self.total_us),
        ];
        for (i, (name, us)) in items.iter().enumerate() {
            if i > 0 { out.push_str(", "); }
            let _ = write!(out, "{name};dur={}.{:03}", us / 1000, us % 1000);
        }
        out
    }
}

pub struct StageTimer {
    pub enabled: bool,
    start: Instant,
    last: Instant,
    pub data: StageBreakdown,
}

impl StageTimer {
    #[inline]
    pub fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Self { enabled, start: now, last: now, data: StageBreakdown::default() }
    }

    #[inline]
    pub fn step_us(&mut self) -> u32 {
        if !self.enabled { return 0; }
        let now = Instant::now();
        let us = now.duration_since(self.last).as_micros().min(u32::MAX as u128) as u32;
        self.last = now;
        us
    }

    #[inline]
    pub fn finish(&mut self) -> StageBreakdown {
        if self.enabled {
            self.data.total_us = self.start.elapsed().as_micros().min(u32::MAX as u128) as u32;
        }
        self.data
    }
}
