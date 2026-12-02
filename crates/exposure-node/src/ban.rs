use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use exposure_core::Result;
use exposure_core::config::AutoBanConfig;
use exposure_core::crypto::short_sha256_hex;
use exposure_core::routing::{IpMatcher, canonical_ip};
use exposure_core::segment::{read_json_snapshot, write_json_snapshot_atomic};
use exposure_core::telemetry::{ActiveBanInfo, BanRecord};
use serde::{Deserialize, Serialize};

const MAX_BANNED_IPS: usize = 65_536;
const MAX_BANNED_FPS: usize = 32_768;
const MAX_OFFENSE_ENTRIES: usize = 32_768;
const MAX_TRACKED_PAYLOAD_HASHES: usize = 32;
const MAX_BENIGN_FPS: usize = 32_768;
const MAX_REPORT_BANS: usize = 64;
const OFFENSE_WINDOW: Duration = Duration::from_secs(300);
const ESCALATION_MEMORY: Duration = Duration::from_secs(86_400);
const BENIGN_FP_IDLE_TTL: Duration = Duration::from_secs(3600);
const MAX_REASON_CHARS: usize = 128;

pub(crate) fn evict_half<K, V>(map: &DashMap<K, V>)
where
    K: Eq + std::hash::Hash,
{
    let to_remove = map.len() / 2;
    if to_remove == 0 {
        return;
    }
    let mut removed = 0usize;
    map.retain(|_, _| {
        if removed < to_remove {
            removed += 1;
            false
        } else {
            true
        }
    });
}

fn evict_oldest_benign_half(map: &DashMap<String, BenignFpEntry>) {
    if map.len() < 2 {
        return;
    }
    let mut entries: Vec<(bool, Instant)> = map
        .iter()
        .map(|e| (e.value().distinct_ips.len() >= 2, e.value().last_seen))
        .collect();
    // Re-check after collecting: a concurrent `retain` may have drained `map` between
    // `map.len()` and `map.iter()`, which would otherwise panic in `select_nth_unstable`.
    if entries.len() < 2 {
        return;
    }
    let mid = entries.len() / 2;
    let (_, mid_val, _) = entries.select_nth_unstable(mid);
    let (cutoff_multi, cutoff_ts) = *mid_val;
    let mut budget = entries.len() / 2;
    map.retain(|_, v| {
        if budget == 0 {
            return true;
        }
        let multi = v.distinct_ips.len() >= 2;
        if (multi, v.last_seen) <= (cutoff_multi, cutoff_ts) {
            budget -= 1;
            false
        } else {
            true
        }
    });
}

fn clean_reason(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_REASON_CHARS)
        .collect()
}

fn now_unix_secs() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

/// Build an unforgeable composite server-side client fingerprint combining TLS ClientHello JA3
/// with the client's User-Agent hash. Returns `None` when TLS JA3 is unavailable (plain HTTP)
/// so bare User-Agent strings are never mistakenly banned across unrelated clients.
pub fn build_composite_fp(tls_ja3: Option<&str>, ua: &str) -> Option<String> {
    let ja3 = tls_ja3.map(str::trim).filter(|s| !s.is_empty())?;
    let ua_h = short_sha256_hex(ua.trim());
    Some(format!("{ja3}:{ua_h}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanKind {
    Ip,
    JsFingerprint,
    CompositeFingerprint,
}

impl BanKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::JsFingerprint => "js_fp",
            Self::CompositeFingerprint => "composite_fp",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BanMatch {
    pub kind: BanKind,
    pub target: String,
    pub reason: String,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffenseKind {
    /// Confirmed exploit behavior (Evilpot canary replay, RCE command/IOC, sustained tarpit read).
    VerifiedExploit,
    /// Multi-step exploitation observed by Evilpot (e.g. SQLi extraction, multi-path recon).
    MultiStepExploitation { trapped_requests: u64 },
    /// Attacker exhausted Evilpot per-IP admission quota / concurrency cap while attacking.
    EvilpotFlood,
    /// Unambiguous offensive vulnerability scanner UA (`sqlmap`, `nikto`, `nuclei`, etc.).
    AttackScannerProbe,
    /// Single WAF/CRS/Evilpot probing hit (requires repeated hits to confirm & ban).
    WafAttackProbe,
    /// Repeated PoW verification failures or tampered headless browser rejection.
    HeadlessOrVerifyAbuse,
    /// The client was served the Evilpot decoy, kept resubmitting the same payload until it was
    /// dropped to a Ray-ID `403`, then came back with a *different* payload. Only a client that
    /// read the decoy does that; a confused legitimate user retries the same request.
    PayloadSwitchAfterDecoy { switches: u32 },
}

impl OffenseKind {
    /// True only when the honeypot (Evilpot) engine itself confirmed the abuse — a verified
    /// exploit, multi-step exploitation, or exhaustion of the per-IP honeypot admission quota.
    ///
    /// Heuristic-only offenses (repeated WAF probes, scanner UA, PoW failures) are deliberately
    /// excluded: they are far too weak an evidence base to publish against a third-party IP.
    pub fn is_honeypot_confirmed(&self) -> bool {
        matches!(
            self,
            Self::VerifiedExploit | Self::MultiStepExploitation { .. } | Self::EvilpotFlood
        )
    }
}

#[derive(Debug, Clone)]
pub struct OffenseContext<'a> {
    pub client_ip: IpAddr,
    pub tls_ja3: Option<&'a str>,
    pub user_agent: &'a str,
    pub js_fp_hash: Option<&'a str>,
    pub service_tag: Option<&'a str>,
    pub host: Option<&'a str>,
    pub kind: OffenseKind,
    pub reason: &'a str,
    /// Optional content signature for probe deduplication: repeated identical
    /// payloads within `OFFENSE_WINDOW` do not accumulate offense points.
    pub payload_hash: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct OffenseOutcome {
    pub newly_banned_ip: bool,
    pub newly_banned_js_fp: bool,
    pub newly_banned_composite_fp: bool,
    pub ban_ttl_secs: u64,
    pub offense_level: u8,
    pub created_bans: Vec<BanRecord>,
}

impl OffenseOutcome {
    pub fn any_banned(&self) -> bool {
        self.newly_banned_ip || self.newly_banned_js_fp || self.newly_banned_composite_fp
    }
}

struct BanEntry {
    reason: String,
    service_tag: Option<String>,
    host: Option<String>,
    banned_at_unix: u64,
    expires_at: Instant,
    expires_at_unix: u64,
    offense_level: u8,
    hits_blocked: AtomicU64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedBanState {
    #[serde(default)]
    total_auto_bans: u64,
    #[serde(default)]
    total_ban_drops: u64,
    #[serde(default)]
    bans: Vec<BanRecord>,
}

fn clean_opt_meta(v: Option<&str>, max_chars: usize) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(|s| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(max_chars)
            .collect()
    })
}

fn ban_entry_to_record(node_tag: &str, kind: BanKind, target: String, e: &BanEntry) -> BanRecord {
    BanRecord {
        id: 0,
        node_tag: node_tag.to_string(),
        kind: kind.as_str().to_string(),
        target,
        reason: e.reason.clone(),
        service_tag: e.service_tag.clone(),
        host: e.host.clone(),
        offense_level: e.offense_level,
        banned_at_unix: e.banned_at_unix,
        expires_at_unix: e.expires_at_unix,
        unbanned_at_unix: None,
        unbanned_by: None,
        hits_blocked: e.hits_blocked.load(Ordering::Relaxed),
        status: "active".to_string(),
    }
}

/// Insert or update a ban entry, merging with any still-active ban for the same target.
///
/// - A still-active ban keeps its original `banned_at_unix` (Maintainer upserts one row instead of
///   accumulating duplicate "active" rows) and its accumulated `hits_blocked` counter.
/// - Expiry only ever moves forward (`max(old, now + ttl)`), so an automatic offense can never
///   shorten an explicit dashboard ban, and a short manual re-ban cannot shorten a longer one.
/// - `offense_level` takes the maximum; `service_tag`/`host` are updated only when provided.
///
/// Returns the resulting record and `true` when the target was not actively banned before.
#[allow(clippy::too_many_arguments)]
fn upsert_ban<K>(
    map: &DashMap<K, BanEntry>,
    key: K,
    display_target: String,
    kind: BanKind,
    node_tag: &str,
    reason: &str,
    service_tag: Option<&str>,
    host: Option<&str>,
    offense_level: u8,
    ttl: u64,
    now: Instant,
    now_unix: u64,
) -> (BanRecord, bool)
where
    K: Eq + std::hash::Hash,
{
    let service_tag = service_tag.map(str::to_string);
    let host = host.map(str::to_string);
    let new_expires = now + Duration::from_secs(ttl);
    let new_expires_unix = now_unix.saturating_add(ttl);
    let make = || BanEntry {
        reason: reason.to_string(),
        service_tag: service_tag.clone(),
        host: host.clone(),
        banned_at_unix: now_unix,
        expires_at: new_expires,
        expires_at_unix: new_expires_unix,
        offense_level,
        hits_blocked: AtomicU64::new(0),
    };
    match map.entry(key) {
        Entry::Occupied(mut occupied) => {
            let cur = occupied.get_mut();
            if now < cur.expires_at {
                cur.reason = reason.to_string();
                if let Some(st) = service_tag.as_ref() {
                    cur.service_tag = Some(st.clone());
                }
                if let Some(h) = host.as_ref() {
                    cur.host = Some(h.clone());
                }
                cur.offense_level = cur.offense_level.max(offense_level);
                cur.expires_at = cur.expires_at.max(new_expires);
                cur.expires_at_unix = cur.expires_at_unix.max(new_expires_unix);
                let rec = ban_entry_to_record(node_tag, kind, display_target, cur);
                (rec, false)
            } else {
                *cur = make();
                let rec = ban_entry_to_record(node_tag, kind, display_target, cur);
                (rec, true)
            }
        }
        Entry::Vacant(vacant) => {
            let e = make();
            let rec = ban_entry_to_record(node_tag, kind, display_target, &e);
            vacant.insert(e);
            (rec, true)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn upsert_manual_ban<K>(
    map: &DashMap<K, BanEntry>,
    key: K,
    display_target: String,
    kind: BanKind,
    node_tag: &str,
    reason: &str,
    ttl: u64,
    now: Instant,
    now_unix: u64,
) -> (BanRecord, bool)
where
    K: Eq + std::hash::Hash,
{
    upsert_ban(
        map,
        key,
        display_target,
        kind,
        node_tag,
        reason,
        None,
        None,
        1,
        ttl,
        now,
        now_unix,
    )
}

struct OffenseTrackerEntry {
    window_start: Instant,
    points: u32,
    seen_payload_hashes: Vec<u64>,
}

struct BenignFpEntry {
    last_seen: Instant,
    hits: u64,
    distinct_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct AutoBanSnapshot {
    pub active_ip_bans: usize,
    pub active_fp_bans: usize,
    pub total_auto_bans: u64,
    pub total_ban_drops: u64,
    pub active_bans: Vec<ActiveBanInfo>,
}

/// Lock-free, strictly memory-bounded automatic IP and fingerprint ban engine.
///
/// Design goals:
/// 1. Only ban AFTER attack behavior is confirmed (avoiding false-positive lockouts on a single probe).
/// 2. Drop banned IPs at TCP accept (O(1) DashMap lookup, zero TLS handshake / WAF / AbuseIPDB cost).
/// 3. Ban attacker fingerprints (verified JS FP + attacker-exclusive composite TLS+UA FP) while
///    explicitly protecting fingerprints seen on legitimate benign traffic so shared browsers / SDKs
///    are never collateral-damaged.
pub struct AutoBanManager {
    enabled: AtomicBool,
    ban_fingerprints: AtomicBool,
    drop_at_tcp: AtomicBool,
    ban_ttl_secs: AtomicU64,
    max_ban_ttl_secs: AtomicU64,
    confirm_hits: AtomicU32,

    banned_ips: DashMap<IpAddr, BanEntry>,
    banned_js_fps: DashMap<String, BanEntry>,
    banned_composite_fps: DashMap<String, BanEntry>,

    offenses: DashMap<IpAddr, OffenseTrackerEntry>,
    escalation_history: DashMap<IpAddr, (Instant, u8)>,
    benign_composite_fps: DashMap<String, BenignFpEntry>,
    benign_js_fps: DashMap<String, BenignFpEntry>,

    total_auto_bans: AtomicU64,
    total_ban_drops: AtomicU64,

    /// Fully exempt client addresses (`ingress.exempt_ips`). Shared with the Ingress server so a
    /// single matcher drives both the TCP fast-drop path and every HTTP inspection gate.
    exempt: StdRwLock<Arc<IpMatcher>>,
    exempt_active: AtomicBool,
    /// Serializes on-disk snapshots so two concurrent saves cannot rename out of order and drop
    /// the newest ban on restart.
    persist_lock: StdMutex<()>,
}

impl AutoBanManager {
    pub fn new(cfg: &AutoBanConfig) -> Self {
        let mgr = Self {
            enabled: AtomicBool::new(cfg.enabled),
            ban_fingerprints: AtomicBool::new(cfg.ban_fingerprints),
            drop_at_tcp: AtomicBool::new(cfg.drop_at_tcp),
            ban_ttl_secs: AtomicU64::new(cfg.ban_ttl_secs.clamp(60, 86_400)),
            max_ban_ttl_secs: AtomicU64::new(
                cfg.max_ban_ttl_secs
                    .max(cfg.ban_ttl_secs)
                    .clamp(60, 7 * 86_400),
            ),
            confirm_hits: AtomicU32::new(cfg.confirm_hits.clamp(1, 50)),
            banned_ips: DashMap::new(),
            banned_js_fps: DashMap::new(),
            banned_composite_fps: DashMap::new(),
            offenses: DashMap::new(),
            escalation_history: DashMap::new(),
            benign_composite_fps: DashMap::new(),
            benign_js_fps: DashMap::new(),
            total_auto_bans: AtomicU64::new(0),
            total_ban_drops: AtomicU64::new(0),
            exempt: StdRwLock::new(Arc::new(IpMatcher::default())),
            exempt_active: AtomicBool::new(false),
            persist_lock: StdMutex::new(()),
        };
        mgr
    }

    /// Replace the fully-exempt client address set (called whenever `ingress.exempt_ips` changes).
    pub fn set_exempt_ips(&self, matcher: Arc<IpMatcher>) {
        self.exempt_active
            .store(!matcher.is_empty(), Ordering::Relaxed);
        *self.exempt.write().unwrap_or_else(|e| e.into_inner()) = matcher;
    }

    /// True when the client address is fully exempt from edge security. Cheap when the list is
    /// empty (single atomic load), which is the default configuration.
    #[inline]
    pub fn is_ip_exempt(&self, ip: IpAddr) -> bool {
        if !self.exempt_active.load(Ordering::Relaxed) {
            return false;
        }
        self.exempt
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(ip)
    }

    pub fn reconfigure(&self, cfg: &AutoBanConfig) {
        self.enabled.store(cfg.enabled, Ordering::Relaxed);
        self.ban_fingerprints
            .store(cfg.ban_fingerprints, Ordering::Relaxed);
        self.drop_at_tcp.store(cfg.drop_at_tcp, Ordering::Relaxed);
        let base_ttl = cfg.ban_ttl_secs.clamp(60, 86_400);
        let max_ttl = cfg.max_ban_ttl_secs.max(base_ttl).clamp(60, 7 * 86_400);
        self.ban_ttl_secs.store(base_ttl, Ordering::Relaxed);
        self.max_ban_ttl_secs.store(max_ttl, Ordering::Relaxed);
        self.confirm_hits
            .store(cfg.confirm_hits.clamp(1, 50), Ordering::Relaxed);
        if !cfg.enabled {
            self.banned_ips.clear();
            self.banned_js_fps.clear();
            self.banned_composite_fps.clear();
            self.offenses.clear();
        }
    }

    /// Ultra-fast O(1) check called at TCP `accept()` before TLS handshake or task spawn.
    #[inline]
    pub fn is_ip_banned_for_tcp(&self, ip: IpAddr) -> bool {
        if !self.enabled.load(Ordering::Relaxed) || !self.drop_at_tcp.load(Ordering::Relaxed) {
            return false;
        }
        // Exempt addresses are never dropped, even if they carry a ban from before they were
        // exempted (otherwise adding an office NAT range would lock it out until ban expiry).
        if self.is_ip_exempt(ip) {
            return false;
        }
        let canon = canonical_ip(ip);
        let now = Instant::now();
        let expired = match self.banned_ips.get(&canon) {
            Some(entry) => {
                if now < entry.expires_at {
                    entry.hits_blocked.fetch_add(1, Ordering::Relaxed);
                    self.total_ban_drops.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                true
            }
            None => false,
        };
        if expired {
            self.banned_ips
                .remove_if(&canon, |_, e| now >= e.expires_at);
        }
        false
    }

    /// Check whether a request matches an active IP, verified JS FP, or composite TLS+UA FP ban.
    pub fn check_request(
        &self,
        ip: IpAddr,
        tls_ja3: Option<&str>,
        ua: &str,
        js_fp_hash: Option<&str>,
    ) -> Option<BanMatch> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        if self.is_ip_exempt(ip) {
            return None;
        }
        let canon = canonical_ip(ip);
        let now = Instant::now();

        // 1. Exact IP ban
        if let Some(m) = self.check_map_ip(&canon, now) {
            return Some(m);
        }

        if !self.ban_fingerprints.load(Ordering::Relaxed) {
            return None;
        }

        // 2. Verified JS fingerprint ban (high-entropy device hash; catches rotating IPs)
        if let Some(js_h) = js_fp_hash.filter(|s| !s.is_empty()) {
            if let Some(m) =
                self.check_map_str(&self.banned_js_fps, BanKind::JsFingerprint, js_h, now)
            {
                return Some(m);
            }
        }

        // 3. Attacker-exclusive composite TLS+UA fingerprint ban (catches rotating botnet/tool IPs)
        if let Some(comp) = build_composite_fp(tls_ja3, ua) {
            if let Some(m) = self.check_map_str(
                &self.banned_composite_fps,
                BanKind::CompositeFingerprint,
                &comp,
                now,
            ) {
                return Some(m);
            }
        }

        None
    }

    fn check_map_ip(&self, ip: &IpAddr, now: Instant) -> Option<BanMatch> {
        let mut expired = false;
        let hit = if let Some(entry) = self.banned_ips.get(ip) {
            if now < entry.expires_at {
                entry.hits_blocked.fetch_add(1, Ordering::Relaxed);
                self.total_ban_drops.fetch_add(1, Ordering::Relaxed);
                Some(BanMatch {
                    kind: BanKind::Ip,
                    target: ip.to_string(),
                    reason: entry.reason.clone(),
                    remaining_secs: entry.expires_at.saturating_duration_since(now).as_secs(),
                })
            } else {
                expired = true;
                None
            }
        } else {
            None
        };
        if expired {
            self.banned_ips.remove_if(ip, |_, e| now >= e.expires_at);
        }
        hit
    }

    fn check_map_str(
        &self,
        map: &DashMap<String, BanEntry>,
        kind: BanKind,
        key: &str,
        now: Instant,
    ) -> Option<BanMatch> {
        let mut expired = false;
        let hit = if let Some(entry) = map.get(key) {
            if now < entry.expires_at {
                entry.hits_blocked.fetch_add(1, Ordering::Relaxed);
                self.total_ban_drops.fetch_add(1, Ordering::Relaxed);
                Some(BanMatch {
                    kind,
                    target: key.to_string(),
                    reason: entry.reason.clone(),
                    remaining_secs: entry.expires_at.saturating_duration_since(now).as_secs(),
                })
            } else {
                expired = true;
                None
            }
        } else {
            None
        };
        if expired {
            map.remove_if(key, |_, e| now >= e.expires_at);
        }
        hit
    }

    fn record_benign_fp_entry(
        map: &DashMap<String, BenignFpEntry>,
        key: String,
        canon_ip: IpAddr,
        now: Instant,
    ) {
        if map.len() >= MAX_BENIGN_FPS && !map.contains_key(&key) {
            map.retain(|_, v| now.duration_since(v.last_seen) < BENIGN_FP_IDLE_TTL);
            if map.len() >= MAX_BENIGN_FPS {
                evict_oldest_benign_half(map);
            }
        }
        let mut entry = map.entry(key).or_insert_with(|| BenignFpEntry {
            last_seen: now,
            hits: 0,
            distinct_ips: Vec::new(),
        });
        entry.last_seen = now;
        entry.hits = entry.hits.saturating_add(1);
        if entry.distinct_ips.len() < 8 && !entry.distinct_ips.contains(&canon_ip) {
            entry.distinct_ips.push(canon_ip);
        }
    }

    fn is_fp_shared_benign(
        map: &DashMap<String, BenignFpEntry>,
        key: &str,
        attacker_ip: IpAddr,
        min_other_ips: usize,
    ) -> bool {
        let Some(entry) = map.get(key) else {
            return false;
        };
        if Instant::now().duration_since(entry.last_seen) >= BENIGN_FP_IDLE_TTL {
            return false;
        }
        // Require at least `min_other_ips` distinct benign IPs (different from the attacker)
        // so a single attacker IP can NEVER self-seed benign immunity for its own fingerprint.
        let other_ips = entry
            .distinct_ips
            .iter()
            .filter(|ip| **ip != attacker_ip)
            .count();
        other_ips >= min_other_ips
    }

    /// Record a clean, legitimate request so popular shared browser/SDK TLS+UA and JS fingerprints
    /// are protected from ever being auto-banned globally.
    pub fn record_benign_request_with_js_fp(
        &self,
        ip: IpAddr,
        tls_ja3: Option<&str>,
        ua: &str,
        js_fp_hash: Option<&str>,
    ) {
        if !self.enabled.load(Ordering::Relaxed) || !self.ban_fingerprints.load(Ordering::Relaxed) {
            return;
        }
        if self.is_ip_exempt(ip) {
            return;
        }
        let canon = canonical_ip(ip);
        let now = Instant::now();
        if let Some(comp) = build_composite_fp(tls_ja3, ua) {
            Self::record_benign_fp_entry(&self.benign_composite_fps, comp, canon, now);
        }
        if let Some(js_h) = js_fp_hash.map(str::trim).filter(|s| !s.is_empty()) {
            Self::record_benign_fp_entry(&self.benign_js_fps, js_h.to_string(), canon, now);
        }
    }

    pub fn record_benign_request(&self, ip: IpAddr, tls_ja3: Option<&str>, ua: &str) {
        self.record_benign_request_with_js_fp(ip, tls_ja3, ua, None);
    }

    fn is_composite_fp_shared_benign(&self, comp: &str, attacker_ip: IpAddr) -> bool {
        Self::is_fp_shared_benign(&self.benign_composite_fps, comp, attacker_ip, 1)
    }

    fn is_js_fp_shared_benign(&self, js_h: &str, attacker_ip: IpAddr) -> bool {
        Self::is_fp_shared_benign(&self.benign_js_fps, js_h, attacker_ip, 2)
    }

    /// Record an observed attack/abuse offense and auto-ban IP + safe fingerprints once confirmed.
    pub fn record_offense(&self, ctx: OffenseContext<'_>) -> OffenseOutcome {
        let mut outcome = OffenseOutcome::default();
        if !self.enabled.load(Ordering::Relaxed) {
            return outcome;
        }
        // Exempt clients are never banned and never accumulate offense points, so a false
        // positive from a WAF/scanner heuristic can never escalate against them.
        if self.is_ip_exempt(ctx.client_ip) {
            return outcome;
        }

        let ip = canonical_ip(ctx.client_ip);
        let now = Instant::now();
        let confirm_threshold = self.confirm_hits.load(Ordering::Relaxed).max(1);

        let confirmed = match ctx.kind {
            OffenseKind::VerifiedExploit | OffenseKind::EvilpotFlood => true,
            // Decoy served -> identical repeats got a Ray-ID 403 -> payload changed. Nothing but a
            // client that inspected the honeypot behaves like that, so it is confirmed on the spot.
            OffenseKind::PayloadSwitchAfterDecoy { .. } => true,
            OffenseKind::MultiStepExploitation { trapped_requests } => {
                // Distinct-payload counting already happened inside the Evilpot session before it
                // was upgraded to multi-step, so any trapped interaction is enough here. A single
                // request can never be "multi-step".
                trapped_requests >= 2
            }
            OffenseKind::AttackScannerProbe => {
                self.add_offense_points(ip, 2, ctx.payload_hash, now) >= confirm_threshold
            }
            OffenseKind::WafAttackProbe | OffenseKind::HeadlessOrVerifyAbuse => {
                self.add_offense_points(ip, 1, ctx.payload_hash, now) >= confirm_threshold
            }
        };

        if !confirmed {
            return outcome;
        }

        // Compute escalating ban TTL for repeat offenders
        let level = self.next_escalation_level(ip, now);
        let base_ttl = self.ban_ttl_secs.load(Ordering::Relaxed).max(60);
        let max_ttl = self.max_ban_ttl_secs.load(Ordering::Relaxed).max(base_ttl);
        let shift = (level.saturating_sub(1)).min(6) as u32;
        let ttl_secs = base_ttl.saturating_mul(1u64 << shift).min(max_ttl);

        let now_unix = now_unix_secs();
        let reason = clean_reason(ctx.reason);
        let service_tag = clean_opt_meta(ctx.service_tag, 64);
        let host = clean_opt_meta(ctx.host, 128);

        // 1. Ban exact attacker IP
        self.prune_if_needed(&self.banned_ips, MAX_BANNED_IPS, now);
        let (ip_rec, ip_new) = upsert_ban(
            &self.banned_ips,
            ip,
            ip.to_string(),
            BanKind::Ip,
            "",
            &reason,
            service_tag.as_deref(),
            host.as_deref(),
            level,
            ttl_secs,
            now,
            now_unix,
        );
        outcome.created_bans.push(ip_rec);
        self.offenses.remove(&ip);
        if ip_new {
            outcome.newly_banned_ip = true;
            self.total_auto_bans.fetch_add(1, Ordering::Relaxed);
        }
        outcome.ban_ttl_secs = ttl_secs;
        outcome.offense_level = level;

        // 2. Ban attacker fingerprints (strictly safeguarding benign shared fingerprints)
        if self.ban_fingerprints.load(Ordering::Relaxed) {
            if let Some(js_h) = ctx.js_fp_hash.filter(|s| !s.is_empty()) {
                if !self.is_js_fp_shared_benign(js_h, ip) {
                    self.prune_if_needed(&self.banned_js_fps, MAX_BANNED_FPS, now);
                    let (rec, newly) = upsert_ban(
                        &self.banned_js_fps,
                        js_h.to_string(),
                        js_h.to_string(),
                        BanKind::JsFingerprint,
                        "",
                        &reason,
                        service_tag.as_deref(),
                        host.as_deref(),
                        level,
                        ttl_secs,
                        now,
                        now_unix,
                    );
                    outcome.created_bans.push(rec);
                    if newly {
                        outcome.newly_banned_js_fp = true;
                        self.total_auto_bans.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }

            if let Some(comp) = build_composite_fp(ctx.tls_ja3, ctx.user_agent) {
                if !self.is_composite_fp_shared_benign(&comp, ip) {
                    self.prune_if_needed(&self.banned_composite_fps, MAX_BANNED_FPS, now);
                    let (rec, newly) = upsert_ban(
                        &self.banned_composite_fps,
                        comp.clone(),
                        comp,
                        BanKind::CompositeFingerprint,
                        "",
                        &reason,
                        service_tag.as_deref(),
                        host.as_deref(),
                        level,
                        ttl_secs,
                        now,
                        now_unix,
                    );
                    outcome.created_bans.push(rec);
                    if newly {
                        outcome.newly_banned_composite_fp = true;
                        self.total_auto_bans.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        outcome
    }

    fn add_offense_points(
        &self,
        ip: IpAddr,
        delta: u32,
        payload_hash: Option<u64>,
        now: Instant,
    ) -> u32 {
        if self.offenses.len() >= MAX_OFFENSE_ENTRIES && !self.offenses.contains_key(&ip) {
            self.offenses
                .retain(|_, v| now.duration_since(v.window_start) < OFFENSE_WINDOW);
            if self.offenses.len() >= MAX_OFFENSE_ENTRIES {
                evict_half(&self.offenses);
            }
        }
        let mut entry = self.offenses.entry(ip).or_insert(OffenseTrackerEntry {
            window_start: now,
            points: 0,
            seen_payload_hashes: Vec::new(),
        });
        if now.duration_since(entry.window_start) >= OFFENSE_WINDOW {
            entry.window_start = now;
            entry.points = delta;
            entry.seen_payload_hashes.clear();
            if let Some(h) = payload_hash {
                entry.seen_payload_hashes.push(h);
            }
        } else if let Some(h) = payload_hash {
            if !entry.seen_payload_hashes.contains(&h) {
                if entry.seen_payload_hashes.len() < MAX_TRACKED_PAYLOAD_HASHES {
                    entry.seen_payload_hashes.push(h);
                }
                entry.points = entry.points.saturating_add(delta);
            }
        } else {
            entry.points = entry.points.saturating_add(delta);
        }
        entry.points
    }

    fn next_escalation_level(&self, ip: IpAddr, now: Instant) -> u8 {
        if self.escalation_history.len() >= MAX_OFFENSE_ENTRIES
            && !self.escalation_history.contains_key(&ip)
        {
            self.escalation_history
                .retain(|_, (ts, _)| now.duration_since(*ts) < ESCALATION_MEMORY);
            if self.escalation_history.len() >= MAX_OFFENSE_ENTRIES {
                evict_half(&self.escalation_history);
            }
        }
        let mut entry = self.escalation_history.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= ESCALATION_MEMORY {
            *entry = (now, 1);
            1
        } else {
            entry.0 = now;
            entry.1 = entry.1.saturating_add(1).min(8);
            entry.1
        }
    }

    fn prune_if_needed<K>(&self, map: &DashMap<K, BanEntry>, max_entries: usize, now: Instant)
    where
        K: Eq + std::hash::Hash,
    {
        if map.len() >= max_entries {
            map.retain(|_, e| now < e.expires_at);
            if map.len() >= max_entries {
                evict_half(map);
            }
        }
    }

    /// Manually ban an IP, JS fingerprint, or composite TLS+UA fingerprint from the dashboard.
    ///
    /// Returns the persisted `BanRecord` plus a `created` flag (false when an existing active ban
    /// was extended). Manual bans are only honored while the auto-ban engine is enabled, and
    /// fingerprint bans additionally require `ban_fingerprints`; otherwise an explicit error is
    /// returned instead of silently installing a ban that would never be enforced.
    pub fn ban_manual(
        &self,
        node_tag: &str,
        kind: &str,
        target: &str,
        reason: &str,
        ttl_secs: u64,
    ) -> std::result::Result<(BanRecord, bool), String> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Err("auto-ban engine is disabled on this ingress node".into());
        }
        let kind_norm = kind.trim().to_ascii_lowercase();
        let t = target.trim();
        if t.is_empty() {
            return Err("target must not be empty".into());
        }
        if t.len() > 512 {
            return Err("target is too long".into());
        }
        let now = Instant::now();
        let now_unix = now_unix_secs();
        let base_ttl = self.ban_ttl_secs.load(Ordering::Relaxed).max(60);
        let max_ttl = self.max_ban_ttl_secs.load(Ordering::Relaxed).max(base_ttl);
        let ttl = ttl_secs.clamp(60, max_ttl);
        let reason = clean_reason(if reason.trim().is_empty() {
            "manual dashboard ban"
        } else {
            reason
        });

        let (record, created) = match kind_norm.as_str() {
            "ip" => {
                let ip: IpAddr = t.parse().map_err(|_| format!("invalid IP address '{t}'"))?;
                let canon = canonical_ip(ip);
                if self.is_ip_exempt(canon) {
                    return Err(format!(
                        "IP {canon} is in the ingress exempt list; remove it there before banning"
                    ));
                }
                self.prune_if_needed(&self.banned_ips, MAX_BANNED_IPS, now);
                self.offenses.remove(&canon);
                upsert_manual_ban(
                    &self.banned_ips,
                    canon,
                    canon.to_string(),
                    BanKind::Ip,
                    node_tag,
                    &reason,
                    ttl,
                    now,
                    now_unix,
                )
            }
            "js_fp" => {
                if !self.ban_fingerprints.load(Ordering::Relaxed) {
                    return Err(
                        "fingerprint bans are disabled (auto_ban.ban_fingerprints=false)".into(),
                    );
                }
                self.prune_if_needed(&self.banned_js_fps, MAX_BANNED_FPS, now);
                upsert_manual_ban(
                    &self.banned_js_fps,
                    t.to_string(),
                    t.to_string(),
                    BanKind::JsFingerprint,
                    node_tag,
                    &reason,
                    ttl,
                    now,
                    now_unix,
                )
            }
            "composite_fp" => {
                if !self.ban_fingerprints.load(Ordering::Relaxed) {
                    return Err(
                        "fingerprint bans are disabled (auto_ban.ban_fingerprints=false)".into(),
                    );
                }
                self.prune_if_needed(&self.banned_composite_fps, MAX_BANNED_FPS, now);
                upsert_manual_ban(
                    &self.banned_composite_fps,
                    t.to_string(),
                    t.to_string(),
                    BanKind::CompositeFingerprint,
                    node_tag,
                    &reason,
                    ttl,
                    now,
                    now_unix,
                )
            }
            _ => {
                return Err(format!(
                    "unsupported ban kind '{kind}' (expected ip, js_fp, composite_fp)"
                ));
            }
        };

        Ok((record, created))
    }

    /// Manually unban an IP, JS fingerprint, composite TLS+UA fingerprint, or `"all"`.
    /// Also resets accumulated offense points & escalation history for an unbanned IP so a
    /// cleared legitimate user does not immediately inherit escalated TTLs.
    pub fn unban(&self, kind: &str, target: &str) -> bool {
        let t = target.trim();
        match kind.trim().to_ascii_lowercase().as_str() {
            "ip" => {
                let Ok(ip) = t.parse::<IpAddr>() else {
                    return false;
                };
                let canon = canonical_ip(ip);
                let removed_ban = self.banned_ips.remove(&canon).is_some();
                let removed_off = self.offenses.remove(&canon).is_some();
                self.escalation_history.remove(&canon);
                removed_ban || removed_off
            }
            "js_fp" => !t.is_empty() && self.banned_js_fps.remove(t).is_some(),
            "composite_fp" => !t.is_empty() && self.banned_composite_fps.remove(t).is_some(),
            "all" => {
                let had_any = !self.banned_ips.is_empty()
                    || !self.banned_js_fps.is_empty()
                    || !self.banned_composite_fps.is_empty()
                    || !self.offenses.is_empty();
                self.banned_ips.clear();
                self.banned_js_fps.clear();
                self.banned_composite_fps.clear();
                self.offenses.clear();
                self.escalation_history.clear();
                had_any
            }
            _ => false,
        }
    }

    pub fn snapshot(&self) -> AutoBanSnapshot {
        let now = Instant::now();
        self.banned_ips.retain(|_, e| now < e.expires_at);
        self.banned_js_fps.retain(|_, e| now < e.expires_at);
        self.banned_composite_fps.retain(|_, e| now < e.expires_at);

        let active_ip_bans = self.banned_ips.len();
        let active_fp_bans = self.banned_js_fps.len() + self.banned_composite_fps.len();

        let mut list: Vec<ActiveBanInfo> = Vec::new();
        for e in self.banned_ips.iter() {
            list.push(ActiveBanInfo {
                kind: BanKind::Ip.as_str().to_string(),
                target: e.key().to_string(),
                reason: e.value().reason.clone(),
                banned_at_unix: e.value().banned_at_unix,
                expires_at_unix: e.value().expires_at_unix,
                offense_level: e.value().offense_level,
                hits_blocked: e.value().hits_blocked.load(Ordering::Relaxed),
            });
        }
        for e in self.banned_js_fps.iter() {
            list.push(ActiveBanInfo {
                kind: BanKind::JsFingerprint.as_str().to_string(),
                target: e.key().clone(),
                reason: e.value().reason.clone(),
                banned_at_unix: e.value().banned_at_unix,
                expires_at_unix: e.value().expires_at_unix,
                offense_level: e.value().offense_level,
                hits_blocked: e.value().hits_blocked.load(Ordering::Relaxed),
            });
        }
        for e in self.banned_composite_fps.iter() {
            list.push(ActiveBanInfo {
                kind: BanKind::CompositeFingerprint.as_str().to_string(),
                target: e.key().clone(),
                reason: e.value().reason.clone(),
                banned_at_unix: e.value().banned_at_unix,
                expires_at_unix: e.value().expires_at_unix,
                offense_level: e.value().offense_level,
                hits_blocked: e.value().hits_blocked.load(Ordering::Relaxed),
            });
        }
        list.sort_by(|a, b| {
            b.hits_blocked
                .cmp(&a.hits_blocked)
                .then_with(|| b.banned_at_unix.cmp(&a.banned_at_unix))
        });
        list.truncate(MAX_REPORT_BANS);

        AutoBanSnapshot {
            active_ip_bans,
            active_fp_bans,
            total_auto_bans: self.total_auto_bans.load(Ordering::Relaxed),
            total_ban_drops: self.total_ban_drops.load(Ordering::Relaxed),
            active_bans: list,
        }
    }

    pub fn active_ban_records(&self, node_tag: &str) -> Vec<BanRecord> {
        let now = Instant::now();
        self.banned_ips.retain(|_, e| now < e.expires_at);
        self.banned_js_fps.retain(|_, e| now < e.expires_at);
        self.banned_composite_fps.retain(|_, e| now < e.expires_at);

        let mut out = Vec::with_capacity(
            self.banned_ips.len() + self.banned_js_fps.len() + self.banned_composite_fps.len(),
        );
        for e in self.banned_ips.iter() {
            out.push(ban_entry_to_record(
                node_tag,
                BanKind::Ip,
                e.key().to_string(),
                e.value(),
            ));
        }
        for e in self.banned_js_fps.iter() {
            out.push(ban_entry_to_record(
                node_tag,
                BanKind::JsFingerprint,
                e.key().clone(),
                e.value(),
            ));
        }
        for e in self.banned_composite_fps.iter() {
            out.push(ban_entry_to_record(
                node_tag,
                BanKind::CompositeFingerprint,
                e.key().clone(),
                e.value(),
            ));
        }
        out
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        // Hold the lock across snapshot + atomic rename: a later save therefore always observes
        // every mutation that happened before it, and the final file reflects the newest state.
        let _persist_guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state = PersistedBanState {
            total_auto_bans: self.total_auto_bans.load(Ordering::Relaxed),
            total_ban_drops: self.total_ban_drops.load(Ordering::Relaxed),
            bans: self.active_ban_records(""),
        };
        write_json_snapshot_atomic(path, &state)
    }

    pub fn load_from_file(&self, path: &Path) -> Result<usize> {
        let Some(state) = read_json_snapshot::<PersistedBanState>(path)? else {
            return Ok(0);
        };
        if state.total_auto_bans > 0 {
            self.total_auto_bans
                .fetch_max(state.total_auto_bans, Ordering::Relaxed);
        }
        if state.total_ban_drops > 0 {
            self.total_ban_drops
                .fetch_max(state.total_ban_drops, Ordering::Relaxed);
        }
        let now = Instant::now();
        let now_unix = now_unix_secs();
        let mut loaded = 0usize;
        for b in state.bans {
            if b.expires_at_unix <= now_unix {
                continue;
            }
            let remaining_secs = (b.expires_at_unix - now_unix).min(7 * 86_400);
            let entry = BanEntry {
                reason: clean_reason(&b.reason),
                service_tag: b.service_tag,
                host: b.host,
                banned_at_unix: b.banned_at_unix,
                expires_at: now + Duration::from_secs(remaining_secs),
                expires_at_unix: b.expires_at_unix,
                offense_level: b.offense_level.max(1),
                hits_blocked: AtomicU64::new(b.hits_blocked),
            };
            match b.kind.as_str() {
                "ip" => {
                    if let Ok(ip) = b.target.parse::<IpAddr>() {
                        self.banned_ips.insert(canonical_ip(ip), entry);
                        loaded += 1;
                    }
                }
                "js_fp" if !b.target.is_empty() => {
                    self.banned_js_fps.insert(b.target, entry);
                    loaded += 1;
                }
                "composite_fp" if !b.target.is_empty() => {
                    self.banned_composite_fps.insert(b.target, entry);
                    loaded += 1;
                }
                _ => {}
            }
        }
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exempt_ips_are_never_dropped_banned_or_scored() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 3600,
            confirm_hits: 1,
            ban_fingerprints: true,
            drop_at_tcp: true,
        });
        let attacker: IpAddr = "198.51.100.77".parse().unwrap();
        let ctx = |ip: IpAddr| OffenseContext {
            client_ip: ip,
            tls_ja3: Some("ja3bad"),
            user_agent: "BadBot/1.0",
            js_fp_hash: Some("jsfp-exempt-test"),
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "evilpot:verified_exploit:canary",
            payload_hash: None,
        };

        // Ban first, exempt afterwards: an office NAT range must not stay locked out.
        assert!(mgr.record_offense(ctx(attacker)).newly_banned_ip);
        assert!(mgr.is_ip_banned_for_tcp(attacker));

        mgr.set_exempt_ips(Arc::new(IpMatcher::parse(&["198.51.100.0/24".to_string()])));
        assert!(mgr.is_ip_exempt(attacker));
        assert!(!mgr.is_ip_banned_for_tcp(attacker));
        assert!(
            mgr.check_request(
                attacker,
                Some("ja3bad"),
                "BadBot/1.0",
                Some("jsfp-exempt-test")
            )
            .is_none()
        );

        // Further "offenses" from an exempt address never ban or accumulate points.
        for _ in 0..5 {
            let out = mgr.record_offense(ctx(attacker));
            assert!(!out.any_banned());
            assert!(out.created_bans.is_empty());
        }
        assert!(!mgr.is_ip_banned_for_tcp(attacker));

        // Clearing the list restores normal behavior for the still-active ban record.
        mgr.set_exempt_ips(Arc::new(IpMatcher::default()));
        assert!(mgr.is_ip_banned_for_tcp(attacker));
    }

    #[test]
    fn only_evilpot_verdicts_qualify_for_upstream_reporting() {
        assert!(OffenseKind::VerifiedExploit.is_honeypot_confirmed());
        assert!(
            OffenseKind::MultiStepExploitation {
                trapped_requests: 3
            }
            .is_honeypot_confirmed()
        );
        assert!(OffenseKind::EvilpotFlood.is_honeypot_confirmed());
        // Heuristic signals must never be published against a third-party IP.
        assert!(!OffenseKind::WafAttackProbe.is_honeypot_confirmed());
        assert!(!OffenseKind::AttackScannerProbe.is_honeypot_confirmed());
        assert!(!OffenseKind::HeadlessOrVerifyAbuse.is_honeypot_confirmed());
        // Strong enough to ban, but still behavior-based rather than a verified exploit: no
        // third-party publication.
        assert!(!OffenseKind::PayloadSwitchAfterDecoy { switches: 1 }.is_honeypot_confirmed());
    }

    #[test]
    fn payload_switch_after_decoy_bans_on_the_spot() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 900,
            max_ban_ttl_secs: 3600,
            // A large confirm-hits threshold must not delay a payload-switch ban: the decoy +
            // Ray-403 cycle already proved the client is reading honeypot content.
            confirm_hits: 20,
            ban_fingerprints: false,
            drop_at_tcp: true,
        });
        let ip: IpAddr = "203.0.113.66".parse().unwrap();
        let out = mgr.record_offense(OffenseContext {
            client_ip: ip,
            tls_ja3: None,
            user_agent: "Mozilla/5.0",
            js_fp_hash: None,
            service_tag: Some("www"),
            host: Some("example.test"),
            kind: OffenseKind::PayloadSwitchAfterDecoy { switches: 1 },
            reason: "evilpot:payload_switch:sqli",
            payload_hash: Some(0x1234_5678),
        });
        assert!(out.newly_banned_ip);
        assert!(mgr.is_ip_banned_for_tcp(ip));
    }

    #[test]
    fn confirms_before_banning_and_protects_benign_shared_fingerprints() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 7200,
            confirm_hits: 3,
            ban_fingerprints: true,
            drop_at_tcp: true,
        });

        let normal_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let attacker_ip: IpAddr = "198.51.100.99".parse().unwrap();
        let rotated_ip: IpAddr = "203.0.113.50".parse().unwrap();
        let chrome_ja3 = "aabbccddeeff001122334455";
        let chrome_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36";

        // 1. Legitimate Chrome user establishes benign composite fingerprint
        mgr.record_benign_request(normal_ip, Some(chrome_ja3), chrome_ua);

        // 2. Single WAF probe does NOT ban immediately (lets Evilpot waste attacker's time first)
        let o1 = mgr.record_offense(OffenseContext {
            client_ip: attacker_ip,
            tls_ja3: Some(chrome_ja3),
            user_agent: chrome_ua,
            js_fp_hash: Some("jsfp-attacker-1"),
            service_tag: None,
            host: None,
            kind: OffenseKind::WafAttackProbe,
            reason: "waf:sqli",
            payload_hash: None,
        });
        assert!(!o1.any_banned());
        assert!(!mgr.is_ip_banned_for_tcp(attacker_ip));

        // 3. VerifiedExploit (e.g. canary replay) immediately bans IP + JS FP,
        //    but MUST NOT ban the shared Chrome TLS+UA composite fingerprint!
        let o2 = mgr.record_offense(OffenseContext {
            client_ip: attacker_ip,
            tls_ja3: Some(chrome_ja3),
            user_agent: chrome_ua,
            js_fp_hash: Some("jsfp-attacker-1"),
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "evilpot:verified_exploit:canary",
            payload_hash: None,
        });
        assert!(o2.newly_banned_ip);
        assert!(o2.newly_banned_js_fp);
        assert!(
            !o2.newly_banned_composite_fp,
            "shared benign Chrome TLS+UA must not be globally banned"
        );

        // Attacker IP is now dropped at TCP & HTTP
        assert!(mgr.is_ip_banned_for_tcp(attacker_ip));
        assert!(
            mgr.check_request(attacker_ip, Some(chrome_ja3), chrome_ua, None)
                .is_some()
        );

        // Normal Chrome user is 100% unaffected!
        assert!(!mgr.is_ip_banned_for_tcp(normal_ip));
        assert!(
            mgr.check_request(
                normal_ip,
                Some(chrome_ja3),
                chrome_ua,
                Some("jsfp-normal-user")
            )
            .is_none()
        );

        // Attacker rotating to a new IP with same JS FP is STILL blocked!
        let js_hit = mgr
            .check_request(
                rotated_ip,
                Some(chrome_ja3),
                chrome_ua,
                Some("jsfp-attacker-1"),
            )
            .expect("banned JS fingerprint must catch rotated IP");
        assert_eq!(js_hit.kind, BanKind::JsFingerprint);

        // 4. Custom exploit tool (never seen cleanly) rotating IPs IS banned by composite TLS+UA FP!
        let bot_ip1: IpAddr = "203.0.113.71".parse().unwrap();
        let bot_ip2: IpAddr = "203.0.113.72".parse().unwrap();
        let bot_ja3 = "deadbeefcafebabe00112233";
        let bot_ua = "CustomExploitBot/2.1";
        let ob = mgr.record_offense(OffenseContext {
            client_ip: bot_ip1,
            tls_ja3: Some(bot_ja3),
            user_agent: bot_ua,
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "evilpot:verified_exploit:rce",
            payload_hash: None,
        });
        assert!(ob.newly_banned_ip);
        assert!(ob.newly_banned_composite_fp);

        let comp_hit = mgr
            .check_request(bot_ip2, Some(bot_ja3), bot_ua, None)
            .expect("attacker-exclusive composite TLS+UA FP must catch rotating bot IP");
        assert_eq!(comp_hit.kind, BanKind::CompositeFingerprint);

        let snap = mgr.snapshot();
        assert_eq!(snap.active_ip_bans, 2);
        assert_eq!(snap.active_fp_bans, 2);
        assert!(snap.total_ban_drops >= 3);
    }

    #[test]
    fn escalating_ttl_grows_for_repeat_offenders() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 300,
            max_ban_ttl_secs: 2400,
            confirm_hits: 2,
            ban_fingerprints: false,
            drop_at_tcp: true,
        });
        let ip: IpAddr = "198.51.100.22".parse().unwrap();
        let o1 = mgr.record_offense(OffenseContext {
            client_ip: ip,
            tls_ja3: None,
            user_agent: "scanner",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce",
            payload_hash: None,
        });
        assert_eq!(o1.offense_level, 1);
        assert_eq!(o1.ban_ttl_secs, 300);
        let first_rec = o1
            .created_bans
            .iter()
            .find(|b| b.kind == "ip")
            .cloned()
            .expect("first ip ban record");

        let o2 = mgr.record_offense(OffenseContext {
            client_ip: ip,
            tls_ja3: None,
            user_agent: "scanner",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce-again",
            payload_hash: None,
        });
        assert_eq!(o2.offense_level, 2);
        assert_eq!(o2.ban_ttl_secs, 600);
        assert!(
            !o2.newly_banned_ip,
            "an already-active ban must not be reported as newly created"
        );
        let second_rec = o2
            .created_bans
            .iter()
            .find(|b| b.kind == "ip")
            .cloned()
            .expect("second ip ban record");
        assert_eq!(
            second_rec.banned_at_unix, first_rec.banned_at_unix,
            "repeat offenses must update the same ban row, not create duplicates"
        );
        assert_eq!(second_rec.offense_level, 2);
        assert!(second_rec.expires_at_unix > first_rec.expires_at_unix);
    }

    #[test]
    fn unban_removes_ip_js_fp_composite_and_resets_escalation() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 300,
            max_ban_ttl_secs: 2400,
            confirm_hits: 2,
            ban_fingerprints: true,
            drop_at_tcp: true,
        });
        let ip: IpAddr = "198.51.100.44".parse().unwrap();
        let o1 = mgr.record_offense(OffenseContext {
            client_ip: ip,
            tls_ja3: Some("ja3bad"),
            user_agent: "BadBot/1.0",
            js_fp_hash: Some("jsfpdeadbeef"),
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce",
            payload_hash: None,
        });
        assert!(o1.newly_banned_ip);
        assert!(o1.newly_banned_js_fp);
        assert!(o1.newly_banned_composite_fp);
        assert!(mgr.is_ip_banned_for_tcp(ip));
        assert!(mgr.unban("ip", "::ffff:198.51.100.44"));
        assert!(!mgr.is_ip_banned_for_tcp(ip));

        // Next offense starts back at level 1 (escalation history was reset)
        let o2 = mgr.record_offense(OffenseContext {
            client_ip: ip,
            tls_ja3: None,
            user_agent: "BadBot/1.0",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce-2",
            payload_hash: None,
        });
        assert_eq!(o2.offense_level, 1);

        assert!(mgr.unban("js_fp", "jsfpdeadbeef"));
        assert!(
            mgr.check_request(
                "198.51.100.99".parse().unwrap(),
                None,
                "Mozilla",
                Some("jsfpdeadbeef")
            )
            .is_none()
        );

        let snap = mgr.snapshot();
        let comp_target = snap
            .active_bans
            .iter()
            .find(|b| b.kind == "composite_fp")
            .map(|b| b.target.clone())
            .expect("composite ban present");
        assert!(mgr.unban("composite_fp", &comp_target));
        assert!(mgr.unban("all", "*"));
        assert_eq!(mgr.snapshot().active_bans.len(), 0);
    }

    #[test]
    fn manual_ban_enforces_ip_and_fp_and_rejects_exempt_or_disabled() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 3600,
            confirm_hits: 2,
            ban_fingerprints: true,
            drop_at_tcp: true,
        });
        let ip: IpAddr = "198.51.100.123".parse().unwrap();
        let (rec, created) = mgr
            .ban_manual("edge-1", "ip", "198.51.100.123", "dashboard test", 120)
            .expect("manual ip ban");
        assert!(created);
        assert_eq!(rec.kind, "ip");
        assert_eq!(rec.node_tag, "edge-1");
        assert_eq!(rec.expires_at_unix - rec.banned_at_unix, 120);
        assert!(mgr.is_ip_banned_for_tcp(ip));
        assert!(
            mgr.check_request(ip, None, "curl/8", None)
                .is_some_and(|m| m.kind == BanKind::Ip)
        );

        // Re-banning an active target reuses the same ban identity (so Maintainer upserts one row
        // instead of accumulating duplicate "active" rows), extends expiry, and keeps hit counts.
        let expected_hits = mgr
            .snapshot()
            .active_bans
            .iter()
            .find(|b| b.target == "198.51.100.123")
            .map(|b| b.hits_blocked)
            .unwrap_or(0);
        let (rec_again, created_again) = mgr
            .ban_manual("edge-1", "ip", "198.51.100.123", "again", 600)
            .expect("manual ip re-ban");
        assert!(!created_again);
        assert_eq!(rec_again.banned_at_unix, rec.banned_at_unix);
        assert!(rec_again.expires_at_unix > rec.expires_at_unix);
        assert_eq!(rec_again.hits_blocked, expected_hits);
        assert_eq!(rec_again.reason, "again");

        // A later shorter re-ban must never shorten the active ban.
        let (rec_short, _) = mgr
            .ban_manual("edge-1", "ip", "198.51.100.123", "short", 60)
            .expect("manual ip short re-ban");
        assert_eq!(rec_short.expires_at_unix, rec_again.expires_at_unix);

        // Existing auto-ban rows are updated in place too (no duplicate active row per target).
        let auto_ip: IpAddr = "198.51.100.124".parse().unwrap();
        let out = mgr.record_offense(OffenseContext {
            client_ip: auto_ip,
            tls_ja3: None,
            user_agent: "curl/8",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "auto",
            payload_hash: None,
        });
        let auto_rec = out
            .created_bans
            .iter()
            .find(|b| b.kind == "ip")
            .cloned()
            .expect("auto ip ban record");
        let (merged, created2) = mgr
            .ban_manual("edge-1", "ip", "198.51.100.124", "manual override", 600)
            .expect("manual override of auto ban");
        assert!(!created2);
        assert_eq!(merged.banned_at_unix, auto_rec.banned_at_unix);
        assert_eq!(merged.reason, "manual override");

        // An automatic offense must never shorten a longer manual ban for the same IP.
        let long_ip: IpAddr = "198.51.100.125".parse().unwrap();
        let (long_rec, _) = mgr
            .ban_manual("edge-1", "ip", "198.51.100.125", "long manual", 3600)
            .expect("long manual ban");
        let auto_out = mgr.record_offense(OffenseContext {
            client_ip: long_ip,
            tls_ja3: None,
            user_agent: "curl/8",
            js_fp_hash: None,
            service_tag: Some("web"),
            host: Some("example.test"),
            kind: OffenseKind::VerifiedExploit,
            reason: "auto offense",
            payload_hash: None,
        });
        assert!(!auto_out.newly_banned_ip);
        let auto_merged = auto_out
            .created_bans
            .iter()
            .find(|b| b.kind == "ip")
            .cloned()
            .expect("merged ip record");
        assert_eq!(auto_merged.banned_at_unix, long_rec.banned_at_unix);
        assert_eq!(
            auto_merged.expires_at_unix, long_rec.expires_at_unix,
            "auto-ban TTL must not shorten an existing manual ban"
        );

        let (fp_rec, fp_created) = mgr
            .ban_manual("edge-1", "js_fp", "jsfp-manual", "bad js", 600)
            .expect("manual js fp ban");
        assert!(fp_created);
        assert_eq!(fp_rec.kind, "js_fp");
        assert!(
            mgr.check_request(
                "203.0.113.9".parse().unwrap(),
                None,
                "curl/8",
                Some("jsfp-manual")
            )
            .is_some_and(|m| m.kind == BanKind::JsFingerprint)
        );

        // Exempt IPs and unsupported kinds are rejected explicitly instead of no-oping.
        mgr.set_exempt_ips(Arc::new(IpMatcher::parse(&["198.51.100.0/24".to_string()])));
        assert!(
            mgr.ban_manual("edge-1", "ip", "198.51.100.123", "exempt", 600)
                .is_err()
        );
        assert!(mgr.ban_manual("edge-1", "all", "*", "nope", 600).is_err());

        // Manual fingerprint bans require the fingerprint sub-switch.
        let no_fp = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 3600,
            confirm_hits: 2,
            ban_fingerprints: false,
            drop_at_tcp: true,
        });
        assert!(
            no_fp
                .ban_manual("edge-1", "js_fp", "jsfp-manual", "bad js", 600)
                .is_err()
        );
    }

    #[test]
    fn single_attacker_cannot_self_seed_immunity_and_shared_js_fp_is_protected() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 3600,
            confirm_hits: 2,
            ban_fingerprints: true,
            drop_at_tcp: true,
        });
        let attacker: IpAddr = "198.51.100.200".parse().unwrap();
        let ja3 = "cafebabe00112233";
        let ua = "CustomAttackerUA/1.0";

        // Same IP sends 10 benign hits first — must NOT immunize its composite FP against itself
        for _ in 0..10 {
            mgr.record_benign_request(attacker, Some(ja3), ua);
        }
        let o1 = mgr.record_offense(OffenseContext {
            client_ip: attacker,
            tls_ja3: Some(ja3),
            user_agent: ua,
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce",
            payload_hash: None,
        });
        assert!(o1.newly_banned_ip);
        assert!(o1.newly_banned_composite_fp);

        // Popular shared JS FP across >= 2 distinct legitimate IPs is protected from global FP ban
        let benign_a: IpAddr = "203.0.113.10".parse().unwrap();
        let benign_b: IpAddr = "203.0.113.11".parse().unwrap();
        mgr.record_benign_request_with_js_fp(benign_a, None, "Chrome", Some("shared-js-fp"));
        mgr.record_benign_request_with_js_fp(benign_b, None, "Chrome", Some("shared-js-fp"));
        let o2 = mgr.record_offense(OffenseContext {
            client_ip: "198.51.100.201".parse().unwrap(),
            tls_ja3: None,
            user_agent: "Chrome",
            js_fp_hash: Some("shared-js-fp"),
            service_tag: None,
            host: None,
            kind: OffenseKind::VerifiedExploit,
            reason: "rce",
            payload_hash: None,
        });
        assert!(o2.newly_banned_ip);
        assert!(!o2.newly_banned_js_fp);
    }

    #[test]
    fn persists_active_bans_to_disk_and_reloads_across_restart() {
        let dir = std::env::temp_dir().join(format!("exp-ban-persist-{}", uuid::Uuid::new_v4()));
        let path = dir.join("node-bans-edge1.json");
        let cfg = AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 900,
            max_ban_ttl_secs: 3600,
            confirm_hits: 2,
            ban_fingerprints: true,
            drop_at_tcp: true,
        };
        let mgr1 = AutoBanManager::new(&cfg);
        let attacker: IpAddr = "64.227.75.77".parse().unwrap();
        let out = mgr1.record_offense(OffenseContext {
            client_ip: attacker,
            tls_ja3: Some("deadbeef1234"),
            user_agent: "BadScanner/1.0",
            js_fp_hash: Some("js-evil-1"),
            service_tag: Some("www-static"),
            host: Some("jincaituanwei.com"),
            kind: OffenseKind::VerifiedExploit,
            reason: "evilpot:verified_exploit:rce",
            payload_hash: None,
        });
        assert_eq!(out.created_bans.len(), 3);
        assert_eq!(
            out.created_bans[0].service_tag.as_deref(),
            Some("www-static")
        );
        mgr1.save_to_file(&path).unwrap();

        let mgr2 = AutoBanManager::new(&cfg);
        let loaded = mgr2.load_from_file(&path).unwrap();
        assert_eq!(loaded, 3);
        assert!(mgr2.is_ip_banned_for_tcp(attacker));
        let active = mgr2.active_ban_records("edge-1");
        assert_eq!(active.len(), 3);
        assert!(
            active
                .iter()
                .all(|b| b.node_tag == "edge-1" && b.service_tag.as_deref() == Some("www-static"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_identical_payload_does_not_confirm_ban_but_distinct_payloads_do() {
        let mgr = AutoBanManager::new(&AutoBanConfig {
            inherit: true,
            enabled: true,
            ban_ttl_secs: 600,
            max_ban_ttl_secs: 3600,
            confirm_hits: 3,
            ban_fingerprints: false,
            drop_at_tcp: true,
        });
        let user_ip: IpAddr = "198.51.100.88".parse().unwrap();

        // Retrying the exact same payload 6 times (e.g. legitimate user hitting a WAF false
        // positive) must only count as 1 offense point and must NEVER ban the IP.
        for _ in 0..6 {
            let out = mgr.record_offense(OffenseContext {
                client_ip: user_ip,
                tls_ja3: None,
                user_agent: "Mozilla/5.0",
                js_fp_hash: None,
                service_tag: None,
                host: None,
                kind: OffenseKind::WafAttackProbe,
                reason: "waf:sqli:query",
                payload_hash: Some(0x1111_2222_3333_4444),
            });
            assert!(!out.any_banned());
        }
        assert!(!mgr.is_ip_banned_for_tcp(user_ip));

        // Sending 2 more DISTINCT payloads brings distinct count to 3 (confirm_hits = 3) -> banned!
        let o2 = mgr.record_offense(OffenseContext {
            client_ip: user_ip,
            tls_ja3: None,
            user_agent: "Mozilla/5.0",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::WafAttackProbe,
            reason: "waf:sqli:query",
            payload_hash: Some(0x5555_6666_7777_8888),
        });
        assert!(!o2.any_banned());

        let o3 = mgr.record_offense(OffenseContext {
            client_ip: user_ip,
            tls_ja3: None,
            user_agent: "Mozilla/5.0",
            js_fp_hash: None,
            service_tag: None,
            host: None,
            kind: OffenseKind::WafAttackProbe,
            reason: "waf:xss:query",
            payload_hash: Some(0x9999_aaaa_bbbb_cccc),
        });
        assert!(o3.newly_banned_ip);
        assert!(mgr.is_ip_banned_for_tcp(user_ip));
    }
}
