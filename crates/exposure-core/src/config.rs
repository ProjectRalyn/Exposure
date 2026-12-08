use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crs::WafRuleDescriptor;

fn default_ttl() -> u8 {
    16
}
fn default_true() -> bool {
    true
}
fn default_weight() -> u32 {
    100
}
fn default_priority() -> u32 {
    10
}
fn default_probe_interval_ms() -> u64 {
    5000
}
fn default_probe_timeout_ms() -> u64 {
    2000
}
fn default_degraded_rtt_ms() -> u64 {
    250
}
fn default_degraded_loss_rate() -> f64 {
    0.05
}
fn default_down_failures() -> u32 {
    3
}
fn default_recover_successes() -> u32 {
    2
}
fn default_pow_difficulty() -> u8 {
    16
}
fn default_clearance_ttl_secs() -> u64 {
    600
}
fn default_hll_precision() -> u8 {
    12
}
fn default_hll_seed() -> u64 {
    0x517c_c1b7_2722_0a95
}
fn default_histogram_buckets() -> Vec<f64> {
    vec![
        1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0,
    ]
}
fn default_sample_rate() -> f64 {
    // Production-safe default: exact minute summaries are always updated, and security events
    // (WAF/autoban/evilpot/5xx) bypass sampling entirely, so only benign detailed access logs are
    // downsampled. This keeps Maintainer SQLite write amplification bounded under high RPS.
    0.1
}
fn default_flush_interval_secs() -> u64 {
    10
}
fn default_max_batch_records() -> usize {
    512
}
fn default_max_batch_bytes() -> usize {
    1024 * 1024
}
fn default_max_summaries() -> usize {
    50_000
}
fn default_max_fingerprints() -> usize {
    20_000
}
fn default_max_recent_logs() -> usize {
    2_000
}
fn default_max_log_records_per_sec() -> u32 {
    500
}
fn default_max_log_per_ip_per_sec() -> u32 {
    20
}
fn default_max_log_bytes_per_min() -> u64 {
    8 * 1024 * 1024
}
fn default_log_dedup_window_secs() -> u64 {
    10
}
fn default_warn_rate_per_sec() -> u32 {
    20
}
fn default_max_segment_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_max_disk_bytes() -> u64 {
    256 * 1024 * 1024
}
fn default_retention_hours() -> u64 {
    72
}
fn default_renew_before_days() -> u32 {
    30
}
fn default_cache_max_memory_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_cache_max_object_bytes() -> u64 {
    4 * 1024 * 1024
}
fn default_cache_max_entries() -> usize {
    10_000
}
fn default_cache_ttl_secs() -> u64 {
    60
}
fn default_cache_stale_if_error_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeCacheConfig {
    /// Per-field inheritance from `defaults.ingress.cache` (default true).
    ///
    /// Node blocks are usually *full* copies written by the Control UI, so a field that still
    /// equals its struct default is treated as "not configured on this node" and the global
    /// value wins. Set `inherit: false` to use this block verbatim (full opt-out).
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Master switch for Ingress edge HTTP response caching (default false).
    #[serde(default)]
    pub enabled: bool,
    /// Total in-memory cache byte budget (default 64 MiB).
    #[serde(default = "default_cache_max_memory_bytes")]
    pub max_memory_bytes: u64,
    /// Maximum size of a single cacheable response body (default 4 MiB).
    #[serde(default = "default_cache_max_object_bytes")]
    pub max_object_bytes: u64,
    /// Maximum number of cached objects (default 10,000).
    #[serde(default = "default_cache_max_entries")]
    pub max_entries: usize,
    /// Forced TTL in seconds used ONLY when `respect_cache_control` is `false` (default 60s).
    #[serde(default = "default_cache_ttl_secs")]
    pub override_ttl_secs: u64,
    /// Serve stale cached content for up to N seconds if upstream fails with 5xx / timeout (default 300s).
    #[serde(default = "default_cache_stale_if_error_secs")]
    pub stale_if_error_secs: u64,
    /// Respect upstream Cache-Control/Expires/Pragma headers (default true). When true, responses without explicit freshness headers are NOT cached.
    #[serde(default = "default_true")]
    pub respect_cache_control: bool,
    /// Ignore URL query string when computing cache keys (default false).
    #[serde(default)]
    pub ignore_query_string: bool,
    /// Cacheable HTTP status codes (empty = [200, 203, 204, 301, 308, 404, 410]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cacheable_statuses: Vec<u16>,
    /// Bypass cache when request Cookie header contains a cookie starting with any of these prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_cookie_prefixes: Vec<String>,
}

impl Default for NodeCacheConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            enabled: false,
            max_memory_bytes: default_cache_max_memory_bytes(),
            max_object_bytes: default_cache_max_object_bytes(),
            max_entries: default_cache_max_entries(),
            override_ttl_secs: default_cache_ttl_secs(),
            stale_if_error_secs: default_cache_stale_if_error_secs(),
            respect_cache_control: true,
            ignore_query_string: false,
            cacheable_statuses: Vec::new(),
            bypass_cookie_prefixes: Vec::new(),
        }
    }
}

/// Per-rule / per-service edge cache override (inherits from `IngressConfig.cache` when fields are None/empty).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RuleCacheConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_if_error_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respect_cache_control: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_query_string: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_cookie_prefixes: Vec<String>,
}

impl RuleCacheConfig {
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.override_ttl_secs.is_none()
            && self.stale_if_error_secs.is_none()
            && self.respect_cache_control.is_none()
            && self.ignore_query_string.is_none()
            && self.bypass_cookie_prefixes.is_empty()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRoles {
    #[serde(default)]
    pub ingress: bool,
    #[serde(default)]
    pub egress: bool,
    #[serde(default)]
    pub relay: bool,
    #[serde(default)]
    pub maintainer: bool,
}

impl NodeRoles {
    pub fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.ingress {
            v.push("ingress".into());
        }
        if self.egress {
            v.push("egress".into());
        }
        if self.relay {
            v.push("relay".into());
        }
        if self.maintainer {
            v.push("maintainer".into());
        }
        v
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LinkMode {
    OnDemand,
    Tunnel,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelDirection {
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceQos {
    Low = 0,
    #[default]
    Normal = 1,
    High = 2,
    Critical = 3,
}

impl ServiceQos {
    pub fn as_index(self) -> usize {
        match self {
            ServiceQos::Low => 0,
            ServiceQos::Normal => 1,
            ServiceQos::High => 2,
            ServiceQos::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEndpoint {
    pub address: String,
    #[serde(default = "default_priority")]
    pub priority: u32,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Optional per-endpoint maximum bandwidth cap in bytes/sec (`None` or `Some(0)` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth_bps: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConfig {
    /// Logical peer tag used in local rules (defaults to node_tag when omitted by compiler).
    pub peer_tag: String,
    /// Target peer's unique Node Tag (used for Hop Table routing).
    pub node_tag: String,
    /// Expected ML-DSA-65 public key (base64) or SHA-256 fingerprint hex.
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub pubkey_fingerprint: Option<String>,
    pub mode: LinkMode,
    #[serde(default)]
    pub tunnel_direction: Option<TunnelDirection>,
    /// Optional auxiliary expected client IP/CIDR for inbound tunnels (mismatch logs WARN, keeps conn).
    #[serde(default)]
    pub expected_client_addr: Option<String>,
    #[serde(default)]
    pub endpoints: Vec<PeerEndpoint>,
    /// Optional peer-level maximum bandwidth cap in bytes/sec (`None` or `Some(0)` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth_bps: Option<u64>,
}

impl PeerConfig {
    /// Resolve effective maximum bandwidth in bytes/sec for an endpoint (or peer-level fallback).
    /// Returns `None` when unconfigured or `0` (unlimited).
    pub fn effective_max_bandwidth_bps(&self, ep: Option<&PeerEndpoint>) -> Option<u64> {
        ep.and_then(|e| e.max_bandwidth_bps)
            .filter(|&v| v > 0)
            .or_else(|| self.max_bandwidth_bps.filter(|&v| v > 0))
    }
}

fn default_degraded_bandwidth_utilization() -> f64 {
    0.85
}
fn default_degraded_queued_requests() -> usize {
    1
}
fn default_congestion_hold_ms() -> u64 {
    3000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeConfig {
    #[serde(default = "default_probe_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_probe_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_degraded_rtt_ms")]
    pub degraded_rtt_ms: u64,
    #[serde(default = "default_degraded_loss_rate")]
    pub degraded_loss_rate: f64,
    #[serde(default = "default_down_failures")]
    pub down_failures: u32,
    #[serde(default = "default_recover_successes")]
    pub recover_successes: u32,
    /// Bandwidth utilization ratio (0.0..=1.0) at which a sustained congested link stays degraded.
    #[serde(default = "default_degraded_bandwidth_utilization")]
    pub degraded_bandwidth_utilization: f64,
    /// Minimum number of queued/backlogged requests/writers on a capped link to mark it degraded.
    #[serde(default = "default_degraded_queued_requests")]
    pub degraded_queued_requests: usize,
    /// Hold duration in ms after a bandwidth backlog event before clearing degraded state.
    #[serde(default = "default_congestion_hold_ms")]
    pub congestion_hold_ms: u64,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            interval_ms: default_probe_interval_ms(),
            timeout_ms: default_probe_timeout_ms(),
            degraded_rtt_ms: default_degraded_rtt_ms(),
            degraded_loss_rate: default_degraded_loss_rate(),
            down_failures: default_down_failures(),
            recover_successes: default_recover_successes(),
            degraded_bandwidth_utilization: default_degraded_bandwidth_utilization(),
            degraded_queued_requests: default_degraded_queued_requests(),
            congestion_hold_ms: default_congestion_hold_ms(),
        }
    }
}

fn default_js_fp_ttl_secs() -> u64 {
    3600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkListenConfig {
    pub listen_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_on_demand: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tunnel: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_bootstrap: Option<bool>,
}

impl LinkListenConfig {
    pub fn effective_allow_on_demand(&self) -> bool {
        self.allow_on_demand.unwrap_or(true)
    }
    pub fn effective_allow_tunnel(&self) -> bool {
        self.allow_tunnel.unwrap_or(true)
    }
    pub fn effective_allow_bootstrap(&self) -> bool {
        self.allow_bootstrap.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WafMode {
    /// WAF inspection disabled (default).
    #[default]
    Off,
    /// Inspect and log matched attack signatures without blocking traffic.
    Monitor,
    /// Block matched attack payloads with HTTP 403 Forbidden.
    Block,
    /// Divert matched attacks into the embedded `evilpot` honeypot, tarpit & exploit behavior analysis engine.
    Evilpot,
}

fn default_evilpot_rotation_secs() -> u64 {
    300
}
fn default_evilpot_persona_slots() -> usize {
    16
}
fn default_evilpot_max_tarpit_conns() -> usize {
    256
}
fn default_evilpot_drip_bps() -> usize {
    256
}
fn default_evilpot_sqli_delay_ms() -> u64 {
    2500
}
fn default_evilpot_canary_url() -> String {
    "https://sso-auth.internal.corp/v1/introspect".to_string()
}
fn default_evilpot_max_sessions() -> usize {
    2048
}
fn default_evilpot_decoy_hits() -> Option<u32> {
    Some(3)
}
fn default_evilpot_multi_step_min_distinct_requests() -> usize {
    2
}

/// Node-level configuration for the embedded `evilpot` deception, tarpit & exploit verification engine.
/// Instantiated lazily only when at least one Ingress GuardProfile selects `waf.mode = evilpot`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvilpotNodeConfig {
    /// Per-field inheritance from `defaults.ingress.evilpot` (default true). Set `false` to use
    /// this block verbatim instead of inheriting unset fields from the global defaults.
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Persona snapshot rotation interval in seconds (default 300).
    #[serde(default = "default_evilpot_rotation_secs")]
    pub rotation_interval_secs: u64,
    /// Number of distinct pre-baked server personas per rotation epoch (default 16).
    #[serde(default = "default_evilpot_persona_slots")]
    pub persona_slots: usize,
    /// Maximum concurrent slow-drip tarpit streams per Ingress node (default 256).
    #[serde(default = "default_evilpot_max_tarpit_conns")]
    pub max_tarpit_connections: usize,
    /// Drip speed in bytes/sec for fake archive tarpit streams (default 256).
    #[serde(default = "default_evilpot_drip_bps")]
    pub tarpit_drip_bytes_per_sec: usize,
    /// Default delay in ms for time-blind SQL injection traps (default 2500).
    #[serde(default = "default_evilpot_sqli_delay_ms")]
    pub sqli_time_delay_ms: u64,
    /// Canary webhook base URL embedded into fake `.env`, Git configs, and debug leaks.
    #[serde(default = "default_evilpot_canary_url")]
    pub canary_webhook_url: String,
    /// Maximum attacker verification sessions retained in RAM (LRU-bounded, default 2048).
    #[serde(default = "default_evilpot_max_sessions")]
    pub max_tracked_sessions: usize,
    /// How many identical submissions of the *same offending payload* (independent of method,
    /// path, query string or field name) are still answered with an Evilpot decoy. From the next
    /// identical submission on, every request returns a plain `403` carrying the Ray ID instead,
    /// so a user who tripped a WAF false positive can quote it to an administrator.
    ///
    /// `Some(0)` answers even the first submission with a `403`; `null` always serves the decoy and
    /// disables payload-switch escalation. Distinct payloads keep independent counters, so a
    /// genuine multi-vector attack is still diverted into the honeypot.
    ///
    /// Once a client has been answered with that Ray-ID `403`, switching to a *different* payload
    /// is treated as a decoy-aware attacker and auto-banned (see
    /// `multi_step_min_distinct_requests` for how many switches are tolerated).
    #[serde(
        default = "default_evilpot_decoy_hits",
        skip_serializing_if = "Option::is_none"
    )]
    pub identical_payload_decoy_hits: Option<u32>,
    /// How many *distinct* attack requests (different payload / path / method) one client must
    /// submit before Evilpot escalates its session to multi-step exploitation and Exposure bans it.
    /// Identical retries never count. Minimum 2 (default 2).
    ///
    /// The same value also bounds payload-switch escalation in Evilpot mode: once a client has
    /// been answered with the Ray-ID `403` above, coming back with a *different* payload bans it
    /// after `multi_step_min_distinct_requests - 1` switches (so the default `2` bans on the first
    /// switch after the block page, `3` tolerates one and so on). Payloads that arrive before any
    /// `403` keep their own decoy budget and are still escalated by Evilpot itself.
    #[serde(default = "default_evilpot_multi_step_min_distinct_requests")]
    pub multi_step_min_distinct_requests: usize,
}

impl Default for EvilpotNodeConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            rotation_interval_secs: default_evilpot_rotation_secs(),
            persona_slots: default_evilpot_persona_slots(),
            max_tarpit_connections: default_evilpot_max_tarpit_conns(),
            tarpit_drip_bytes_per_sec: default_evilpot_drip_bps(),
            sqli_time_delay_ms: default_evilpot_sqli_delay_ms(),
            canary_webhook_url: default_evilpot_canary_url(),
            max_tracked_sessions: default_evilpot_max_sessions(),
            identical_payload_decoy_hits: default_evilpot_decoy_hits(),
            multi_step_min_distinct_requests: default_evilpot_multi_step_min_distinct_requests(),
        }
    }
}

fn default_autoban_ttl_secs() -> u64 {
    1800
}
fn default_autoban_max_ttl_secs() -> u64 {
    86_400
}
fn default_autoban_confirm_hits() -> u32 {
    4
}

/// Node-level automatic IP & fingerprint ban policy triggered after attack behavior is confirmed
/// (e.g. Evilpot canary replay / RCE / sustained tarpit / multi-step exploit, or repeated WAF hits).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoBanConfig {
    /// Per-field inheritance from `defaults.ingress.auto_ban` (default true). Set `false` to use
    /// this block verbatim (for example to keep auto-banning off while the global default is on).
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Automatically ban IPs and attacker fingerprints once attack behavior is confirmed (default true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Initial ban duration in seconds (default 1800s = 30m); escalates exponentially on repeat offenses.
    #[serde(default = "default_autoban_ttl_secs")]
    pub ban_ttl_secs: u64,
    /// Maximum escalated ban duration in seconds for repeat offenders (default 86400s = 24h).
    #[serde(default = "default_autoban_max_ttl_secs")]
    pub max_ban_ttl_secs: u64,
    /// Number of probing WAF/Evilpot hits within the 5-minute window before confirming & banning
    /// when Evilpot has not yet verified an exploit directly (default 4).
    #[serde(default = "default_autoban_confirm_hits")]
    pub confirm_hits: u32,
    /// Also ban high-confidence attacker fingerprints (verified JS FP hash and attacker-exclusive
    /// composite TLS+UA fingerprint; never bans fingerprints observed on benign traffic).
    #[serde(default = "default_true")]
    pub ban_fingerprints: bool,
    /// Drop confirmed-banned IPs at TCP accept before TLS handshake for near-zero CPU/RAM overhead (default true).
    #[serde(default = "default_true")]
    pub drop_at_tcp: bool,
}

impl Default for AutoBanConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            enabled: true,
            ban_ttl_secs: default_autoban_ttl_secs(),
            max_ban_ttl_secs: default_autoban_max_ttl_secs(),
            confirm_hits: default_autoban_confirm_hits(),
            ban_fingerprints: true,
            drop_at_tcp: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum WafCategory {
    SqlInjection,
    Xss,
    PathTraversal,
    CommandInjection,
    NoSqlInjection,
    Ssrf,
    Ssti,
    Xxe,
    LdapInjection,
    CrlfInjection,
    Deserialization,
    BufferOverflow,
    /// Known CMS / admin-tool probing (WordPress installer, `wp-config.php` backups,
    /// phpMyAdmin, exposed SQL dumps, Spring `actuator/*`, Tomcat manager …).
    Scanner,
}

pub fn default_waf_max_body_bytes() -> usize {
    32 * 1024
}

fn default_waf_paranoia_level() -> u8 {
    1
}

fn default_crs_update_interval_hours() -> u64 {
    24
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AbuseIpDbAction {
    Off,
    Monitor,
    Challenge,
    #[default]
    Block,
    Evilpot,
}

fn default_abuse_max_age_days() -> u16 {
    90
}
fn default_abuse_challenge_threshold() -> u8 {
    25
}
fn default_abuse_block_threshold() -> u8 {
    75
}
fn default_abuse_cache_ttl_secs() -> u64 {
    21_600
}
fn default_abuse_max_daily_lookups() -> u32 {
    900
}
fn default_abuse_report_daily_quota() -> u32 {
    100
}
fn default_abuse_report_min_offense_level() -> u8 {
    1
}

/// Optional AbuseIPDB IP reputation integration (uses the operator's own API key).
/// AbuseIPDB returns `abuseConfidenceScore` in 0..=100 (higher = more abusive / lower reputation).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbuseIpDbConfig {
    /// Per-field inheritance from `defaults.ingress.abuseipdb` (default true). Set `false` to use
    /// this block verbatim — e.g. to keep lookups off on a node while the global default is on
    /// (the daily lookup quota is per node).
    #[serde(default = "default_true")]
    pub inherit: bool,
    #[serde(default)]
    pub enabled: bool,
    /// User's AbuseIPDB v2 API key (redacted in Control GET responses).
    #[serde(default)]
    pub api_key: String,
    /// Maximum time (ms) an Ingress request may block on a *cold* AbuseIPDB lookup before the
    /// answer is deferred to background enrichment. Default `0` uses smart auto-wait: clean
    /// browser requests pay 0 ms, while already-suspicious requests (`pre_abuse_score >= 25`)
    /// wait up to 500 ms when `high_risk_action` is enforcing (`block` / `challenge` / `evilpot`).
    /// Setting a non-zero value applies that explicit budget to all cold-cache requests.
    #[serde(default)]
    pub lookup_wait_ms: u16,
    /// Lookback window in days (1..=365, default 90).
    #[serde(default = "default_abuse_max_age_days")]
    pub max_age_days: u16,
    /// Abuse confidence score >= this value raises server suspicion score & triggers PoW challenge (default 25).
    #[serde(default = "default_abuse_challenge_threshold")]
    pub challenge_threshold: u8,
    /// Abuse confidence score >= this value triggers `high_risk_action` automatically (default 75).
    #[serde(default = "default_abuse_block_threshold")]
    pub block_threshold: u8,
    /// Automatic action when an IP's abuse score >= `block_threshold` (`monitor` | `challenge` | `block` | `evilpot`).
    #[serde(default)]
    pub high_risk_action: AbuseIpDbAction,
    /// In-memory per-IP cache TTL in seconds for successful lookups (default 21600s = 6h,
    /// preserves daily API quota). Effective range is clamped to 300..=86400; transient failures
    /// are cached separately for a fixed 300s.
    #[serde(default = "default_abuse_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// Hard daily API lookup budget per node (default 900, safe for 1000/day free keys).
    #[serde(default = "default_abuse_max_daily_lookups")]
    pub max_daily_lookups: u32,
    /// Automatically report honeypot-confirmed attackers back to AbuseIPDB (default false).
    /// Opt-in only: every submission publishes data about a third-party IP, and AbuseIPDB
    /// forbids SYN-flood / unverifiable-UDP reports. Enabled here, reports are only emitted
    /// after Evilpot has *verified* exploitation and the auto-ban actually fired.
    #[serde(default)]
    pub report_enabled: bool,
    /// Maximum automated report submissions per UTC day per node (default 100).
    /// Free API keys are limited to 1,000/day shared with `check`, so this stays well below it.
    #[serde(default = "default_abuse_report_daily_quota")]
    pub report_daily_quota: u32,
    /// Only report once the ban escalation level reaches this value (1..=8, default 1).
    #[serde(default = "default_abuse_report_min_offense_level")]
    pub report_min_offense_level: u8,
    /// Explicit AbuseIPDB category IDs to attach to auto-reports. Empty = derive from the
    /// offense reason (always includes 21 "Web App Attack", plus SQLi / Hacking / Brute-Force).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub report_categories: Vec<u16>,
}

impl Default for AbuseIpDbConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            enabled: false,
            api_key: String::new(),
            lookup_wait_ms: 0,
            max_age_days: default_abuse_max_age_days(),
            challenge_threshold: default_abuse_challenge_threshold(),
            block_threshold: default_abuse_block_threshold(),
            high_risk_action: AbuseIpDbAction::Block,
            cache_ttl_secs: default_abuse_cache_ttl_secs(),
            max_daily_lookups: default_abuse_max_daily_lookups(),
            report_enabled: false,
            report_daily_quota: default_abuse_report_daily_quota(),
            report_min_offense_level: default_abuse_report_min_offense_level(),
            report_categories: Vec::new(),
        }
    }
}

/// Cluster-wide OWASP Core Rule Set (https://coreruleset.org/) automatic sync & rule tuning settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrsUpdateConfig {
    /// Per-field inheritance from `defaults.ingress.crs` (default true). Set `false` to use this
    /// block verbatim.
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Automatically sync latest OWASP CRS release from GitHub on schedule (default true).
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// Sync check interval in hours (default 24h).
    #[serde(default = "default_crs_update_interval_hours")]
    pub update_interval_hours: u64,
    /// Default OWASP CRS Paranoia Level (1..=4, default 1).
    #[serde(default = "default_waf_paranoia_level")]
    pub paranoia_level: u8,
    /// Globally disabled WAF / CRS rule IDs (applies across all guards).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_rule_ids: Vec<u32>,
    /// User-defined custom WAF rules pushed from Control to Ingress nodes alongside OWASP CRS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<crate::crs::WafRuleDescriptor>,
}

impl Default for CrsUpdateConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            auto_update: true,
            update_interval_hours: default_crs_update_interval_hours(),
            paranoia_level: default_waf_paranoia_level(),
            disabled_rule_ids: Vec::new(),
            custom_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WafConfig {
    /// WAF evaluation mode (`off | monitor | block | evilpot`).
    #[serde(default)]
    pub mode: WafMode,
    /// Enabled attack categories; empty means all OWASP CRS categories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<WafCategory>,
    /// Inspect HTTP headers (`User-Agent`, `Referer`, `Cookie`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `X-Forwarded-*`).
    #[serde(default = "default_true")]
    pub inspect_headers: bool,
    /// Inspect small text/JSON/form/XML request bodies (`POST`/`PUT`/`PATCH`) up to `max_body_bytes`.
    #[serde(default = "default_true")]
    pub inspect_body: bool,
    /// Maximum request body bytes buffered for WAF inspection (default 32 KiB, hard cap 256 KiB).
    #[serde(default = "default_waf_max_body_bytes")]
    pub max_body_bytes: usize,
    /// URL path prefixes exempt from WAF inspection (e.g. `"/api/webhooks/"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_paths: Vec<String>,
    /// OWASP CRS Paranoia Level for this WAF set (1..=4, default 1).
    #[serde(default = "default_waf_paranoia_level")]
    pub crs_paranoia_level: u8,
    /// Rule IDs disabled for this WAF set (in addition to global disabled IDs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_rule_ids: Vec<u32>,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Off,
            categories: Vec::new(),
            inspect_headers: true,
            inspect_body: true,
            max_body_bytes: default_waf_max_body_bytes(),
            exempt_paths: Vec::new(),
            crs_paranoia_level: default_waf_paranoia_level(),
            disabled_rule_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AntibotMode {
    #[default]
    Off,
    Silent,
    Challenge,
    /// Always require PoW clearance cookie regardless of browser fingerprint score (Under Attack mode).
    Always,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitBucket {
    pub capacity: f64,
    pub refill_per_sec: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_ip: Option<bool>,
}

impl RateLimitBucket {
    pub fn effective_per_ip(&self) -> bool {
        self.per_ip.unwrap_or(true)
    }
}

fn default_geoip_update_interval_hours() -> u64 {
    168
}

/// Automatic free CC0 GeoIP database sync & local lookup configuration per Ingress node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoIpConfig {
    /// Per-field inheritance from `defaults.ingress.geoip` (default true). Set `false` to use this
    /// block verbatim.
    #[serde(default = "default_true")]
    pub inherit: bool,
    /// Enable local IP-to-country/continent GeoIP lookup & enforcement (default true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Periodically download free CC0 IPv4/IPv6 CSV databases in the background (default true).
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// Refresh interval in hours (default 168h = 7 days, clamped 6..=720).
    #[serde(default = "default_geoip_update_interval_hours")]
    pub update_interval_hours: u64,
    /// Optional custom HTTPS URL for IPv4 range/CIDR CSV (`None` = built-in free CC0 mirrors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4_url: Option<String>,
    /// Optional custom HTTPS URL for IPv6 range/CIDR CSV (`None` = built-in free CC0 mirrors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_url: Option<String>,
    /// Optional local directory for persisted binary cache `geoip.bin` (`None` = `<segment_dir>/geoip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            inherit: true,
            enabled: true,
            auto_update: true,
            update_interval_hours: default_geoip_update_interval_hours(),
            ipv4_url: None,
            ipv6_url: None,
            cache_dir: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum GeoRuleAction {
    #[default]
    Allow,
    Off,
    Monitor,
    Challenge,
    Block,
    Evilpot,
}

fn default_geo_deny_action() -> GeoRuleAction {
    GeoRuleAction::Block
}
fn default_geo_unknown_action() -> GeoRuleAction {
    GeoRuleAction::Off
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoRule {
    /// Region tokens (`"CN"`, `"US"`, `"CONTINENT:AS"`, `"*"`).
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub action: GeoRuleAction,
    /// Signed adjustment (-50..=100) added to the server suspicion score when this rule matches.
    #[serde(default)]
    pub suspicion_boost: i16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Per-policy GeoIP region-targeting ruleset attached to an `AntibotProfile` or `GuardProfile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoPolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Explicit allowlist (when non-empty, regions NOT matching trigger `deny_action`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_regions: Vec<String>,
    /// Explicit denylist triggering `deny_action`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_regions: Vec<String>,
    #[serde(default = "default_geo_deny_action")]
    pub deny_action: GeoRuleAction,
    #[serde(default)]
    pub default_action: GeoRuleAction,
    /// Action when GeoIP DB is not loaded or IP is unallocated (defaults fail-open to `off`).
    #[serde(default = "default_geo_unknown_action")]
    pub unknown_action: GeoRuleAction,
    /// Ordered per-region override rules evaluated first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<GeoRule>,
}

impl Default for GeoPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_regions: Vec::new(),
            deny_regions: Vec::new(),
            deny_action: GeoRuleAction::Block,
            default_action: GeoRuleAction::Allow,
            unknown_action: GeoRuleAction::Off,
            rules: Vec::new(),
        }
    }
}

/// Reusable Antibot / Edge Access / GeoIP Region-Targeting policy set (decoupled from Buckets and WAF).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntibotProfile {
    #[serde(default)]
    pub antibot: AntibotMode,
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    #[serde(default = "default_challenge_threshold")]
    pub challenge_threshold: u8,
    #[serde(default = "default_reject_threshold")]
    pub reject_threshold: u8,
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    #[serde(default = "default_clearance_ttl_secs")]
    pub clearance_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ua: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ip_prefix: Option<bool>,
    #[serde(default)]
    pub api_bypass_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_bots: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_headless: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_client_fp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoPolicyConfig>,
}

impl Default for AntibotProfile {
    fn default() -> Self {
        Self {
            antibot: AntibotMode::Off,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            challenge_threshold: default_challenge_threshold(),
            reject_threshold: default_reject_threshold(),
            pow_difficulty: default_pow_difficulty(),
            clearance_ttl_secs: default_clearance_ttl_secs(),
            bind_ua: None,
            bind_ip_prefix: None,
            api_bypass_headers: Vec::new(),
            block_bots: None,
            browser_only: None,
            block_headless: None,
            require_client_fp: None,
            js_fp_beacon: None,
            js_fp_ttl_secs: None,
            geo: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardProfile {
    #[serde(default)]
    pub antibot: AntibotMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_bucket: Option<String>,
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    /// Minimum suspicion score (0..100) to trigger PoW challenge or silent reject.
    #[serde(default = "default_challenge_threshold")]
    pub challenge_threshold: u8,
    /// Minimum suspicion score (0..100) to reject immediately (403).
    #[serde(default = "default_reject_threshold")]
    pub reject_threshold: u8,
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    #[serde(default = "default_clearance_ttl_secs")]
    pub clearance_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ua: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_ip_prefix: Option<bool>,
    /// Authenticated API bypass rules formatted as `"Header-Name: expected-secret-value"`.
    #[serde(default)]
    pub api_bypass_headers: Vec<String>,
    /// Block known bot/scraper User-Agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_bots: Option<bool>,
    /// Enforce strict browser-only scoring (penalizes non-browser HTTP clients like curl/SDKs).
    /// Defaults to `false` so non-browser services behind Egress (APIs, CLIs, webhooks, mobile apps)
    /// are not blindly blocked while browser impersonators & attack payloads are still caught.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_only: Option<bool>,
    /// Reject headless/automated browsers detected via JS WebGL/webdriver/platform cross-check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_headless: Option<bool>,
    /// Require a verified browser JS fingerprint bound to the clearance cookie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_client_fp: Option<bool>,
    /// Inject passive JS fingerprint beacon into unverified HTML document responses (tri-state: Default/On/Off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    /// Cooldown TTL in seconds before re-collecting passive JS fingerprint from the same browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_ttl_secs: Option<u64>,
    /// Optional OWASP CRS WAF configuration (`None` inherits `GuardDefaults.waf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<WafConfig>,
    /// Optional GeoIP region-targeting policy (`None` = disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoPolicyConfig>,
}

impl GuardProfile {
    pub fn effective_bind_ua(&self) -> bool {
        self.bind_ua.unwrap_or(true)
    }
    pub fn effective_bind_ip_prefix(&self) -> bool {
        self.bind_ip_prefix.unwrap_or(true)
    }
    pub fn effective_block_bots(&self) -> bool {
        self.block_bots.unwrap_or(false)
    }
    pub fn effective_browser_only(&self) -> bool {
        self.browser_only.unwrap_or(false)
    }
    pub fn effective_block_headless(&self) -> bool {
        self.block_headless.unwrap_or(true)
    }
    pub fn effective_require_client_fp(&self) -> bool {
        self.require_client_fp.unwrap_or(false)
    }
    pub fn effective_js_fp_beacon(&self) -> bool {
        self.js_fp_beacon.unwrap_or(true)
    }
    pub fn effective_js_fp_ttl_secs(&self) -> u64 {
        self.js_fp_ttl_secs
            .unwrap_or_else(default_js_fp_ttl_secs)
            .max(60)
    }
    pub fn effective_waf(&self) -> Option<&WafConfig> {
        self.waf.as_ref().filter(|w| w.mode != WafMode::Off)
    }
}

impl Default for GuardProfile {
    fn default() -> Self {
        Self {
            antibot: AntibotMode::Off,
            rate_limit_bucket: None,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            challenge_threshold: default_challenge_threshold(),
            reject_threshold: default_reject_threshold(),
            pow_difficulty: default_pow_difficulty(),
            clearance_ttl_secs: default_clearance_ttl_secs(),
            bind_ua: None,
            bind_ip_prefix: None,
            api_bypass_headers: Vec::new(),
            block_bots: None,
            browser_only: None,
            block_headless: None,
            require_client_fp: None,
            js_fp_beacon: None,
            js_fp_ttl_secs: None,
            waf: None,
            geo: None,
        }
    }
}

fn default_challenge_threshold() -> u8 {
    50
}
fn default_reject_threshold() -> u8 {
    85
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleMatch {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub url_prefix: Option<String>,
    #[serde(default)]
    pub source_cidrs: Vec<String>,
    #[serde(default)]
    pub sni: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IngressRule {
    #[serde(default)]
    pub name: Option<String>,
    pub r#match: RuleMatch,
    pub service_tag: String,
    /// Next hop Peer Tag, or this node's own `node_tag` / `"local"` for co-located egress.
    pub next_peer: String,
    /// Optional ordered alternate next-hop Peer Tags for automatic offload when primary is degraded/down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_peers: Vec<String>,
    /// Service QoS scheduling class (defaults to `Normal`).
    #[serde(default)]
    pub qos: ServiceQos,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    /// Optional per-rule edge HTTP cache policy override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<RuleCacheConfig>,
}

impl IngressRule {
    pub fn effective_intercept_errors(&self) -> bool {
        self.intercept_errors.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertEntry {
    pub domain: String,
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IngressListener {
    pub listen_addr: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub redirect_https: bool,
    /// Enable HTTP/3 (QUIC over UDP) on the same `listen_addr` (effective only when `tls: true`).
    /// Binds a QUIC UDP listener alongside TCP TLS and advertises `Alt-Svc: h3=":<port>"; ma=86400`.
    #[serde(default)]
    pub http3: bool,
    /// Enable TLS 1.2 on this listener when `tls: true` (defaults to `false` for post-quantum safety).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12: Option<bool>,
    /// Enable TLS 1.3 on this listener when `tls: true` (defaults to `true`, supporting `X25519MLKEM768`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13: Option<bool>,
    /// Layer 4 raw TCP forwarding mode (skips HTTP parsing and TLS termination).
    #[serde(default)]
    pub l4_tcp: bool,
    /// When `l4_tcp: true`, peek TLS ClientHello SNI without decrypting and route by `IngressRule.host`.
    #[serde(default)]
    pub tls_passthrough: bool,
    /// Optional default `service_tag` for `l4_tcp: true` listeners when not routing by SNI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_service: Option<String>,
}

impl IngressListener {
    pub fn effective_tls12(&self) -> bool {
        self.tls12.unwrap_or(false)
    }

    pub fn effective_tls13(&self) -> bool {
        self.tls13.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomPagesConfig {
    /// Path (on the node's own filesystem) to a complete single-file HTML document that replaces
    /// the built-in intercept page (403 / 429 / 5xx). Supports the `{{status}}`, `{{title}}`,
    /// `{{detail}}`, `{{ray_id}}`, `{{retry_after}}`, `{{retry_note}}` and `{{accent}}`
    /// placeholders. Missing or unreadable files fall back to the built-in template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Path to a complete single-file HTML document that replaces the built-in PoW challenge page
    /// served at `/cdn-cgi/`. Styles and scripts must be inlined — it is served as-is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow: Option<String>,
}

impl CustomPagesConfig {
    pub fn is_empty(&self) -> bool {
        is_blank(self.error.as_deref()) && is_blank(self.pow.as_deref())
    }

    /// Read the configured page files into memory. Called once per node when a config is applied.
    ///
    /// A blank path, a missing file or an unreadable/oversized document leaves the built-in
    /// template in place and logs a warning, so a bad path can never take the challenge or error
    /// path down.
    pub fn resolve(&self) -> ResolvedPages {
        ResolvedPages {
            error: load_page_file("error", self.error.as_deref()),
            pow: load_page_file("pow", self.pow.as_deref()),
        }
    }
}

/// Upper bound for a provisioned single-file page: it is held in memory for the node's lifetime
/// and cloned into responses, so an accidental multi-megabyte file must not be accepted.
const MAX_PAGE_FILE_BYTES: usize = 512 * 1024;

fn is_blank(s: Option<&str>) -> bool {
    s.map(str::trim).unwrap_or("").is_empty()
}

fn load_page_file(kind: &'static str, path: Option<&str>) -> Option<Arc<str>> {
    let path = path.map(str::trim).filter(|p| !p.is_empty())?;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(page = kind, path, error = %e, "custom page file unavailable; using built-in page");
            return None;
        }
    };
    if !meta.is_file() {
        tracing::warn!(page = kind, path, "custom page path is not a regular file; using built-in page");
        return None;
    }
    if meta.len() as usize > MAX_PAGE_FILE_BYTES {
        tracing::warn!(
            page = kind,
            path,
            size = meta.len(),
            limit = MAX_PAGE_FILE_BYTES,
            "custom page file too large; using built-in page"
        );
        return None;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(page = kind, path, error = %e, "custom page file unreadable; using built-in page");
            return None;
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            tracing::warn!(page = kind, path, "custom page file is not valid UTF-8; using built-in page");
            return None;
        }
    };
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        tracing::warn!(page = kind, path, "custom page file is empty; using built-in page");
        return None;
    }
    tracing::info!(page = kind, path, bytes = text.len(), "loaded custom page");
    Some(Arc::from(text))
}

/// Operator-provisioned pages after being read into memory when the node applies its config.
///
/// These fully replace the compile-time built-in templates (they are complete documents, not
/// fragments), so serving one is a lookup — no HTML/CSS assembly per request.
#[derive(Debug, Clone, Default)]
pub struct ResolvedPages {
    pub error: Option<Arc<str>>,
    pub pow: Option<Arc<str>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressConfig {
    #[serde(default)]
    pub listeners: Vec<IngressListener>,
    #[serde(default)]
    pub rules: Vec<IngressRule>,
    #[serde(default)]
    pub guards: BTreeMap<String, GuardProfile>,
    #[serde(default)]
    pub rate_limit_buckets: BTreeMap<String, RateLimitBucket>,
    /// Per-Ingress reusable Antibot / Access / GeoIP profile sets (overrides/extends `antibot_templates`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub antibot_sets: BTreeMap<String, AntibotProfile>,
    /// Per-Ingress reusable OWASP CRS WAF sets (overrides/extends `waf_templates`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub waf_sets: BTreeMap<String, WafConfig>,
    /// Per-Ingress reusable GeoBlock policy sets (overrides/extends `geo_templates`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub geo_sets: BTreeMap<String, GeoPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_waf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_geo: Option<String>,
    #[serde(default)]
    pub tls_certs: Vec<TlsCertEntry>,
    /// HMAC signing secret for Entry Guard challenges & clearance cookies (must be high-entropy random).
    #[serde(default)]
    pub clearance_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_store_dir: Option<String>,
    #[serde(default = "default_server_header")]
    pub server_header: String,
    /// Node-level default for passive HTML JS fingerprint beacon injection (tri-state: Default/On/Off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    /// Cooldown TTL in seconds before re-injecting passive JS fingerprint beacon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_ttl_secs: Option<u64>,
    /// Optional custom single-file pages provisioned from Control (`error`, `pow`).
    #[serde(default, skip_serializing_if = "CustomPagesConfig::is_empty")]
    pub pages: CustomPagesConfig,
    /// `pages` resolved into memory when the config is applied (never serialized; replaces the
    /// compile-time built-in templates when set).
    #[serde(skip)]
    pub resolved_pages: ResolvedPages,
    /// Node-level HTTP edge cache defaults & memory limits.
    #[serde(default)]
    pub cache: NodeCacheConfig,
    /// Node-level embedded `evilpot` honeypot engine settings (used when a Guard enables `waf.mode = evilpot`).
    #[serde(default)]
    pub evilpot: EvilpotNodeConfig,
    /// Automatic IP & fingerprint banning upon confirmed attack behavior.
    #[serde(default)]
    pub auto_ban: AutoBanConfig,
    /// Optional AbuseIPDB IP reputation integration.
    #[serde(default)]
    pub abuseipdb: AbuseIpDbConfig,
    /// Client IPs / CIDRs fully exempt from edge security (exact IP or CIDR, e.g. `203.0.113.7`,
    /// `10.0.0.0/8`, `2001:db8::/32`). Exempt clients bypass WAF inspection, Evilpot diversion,
    /// antibot challenge, rate limiting, GeoIP rules, auto-ban (including an already-active ban)
    /// and AbuseIPDB lookup/reporting. Only ordinary traffic logging (access log + client
    /// fingerprint) is kept — no WAF findings, no ban records, no Evilpot sessions, no threat-intel
    /// lookups. Meant for your own NAT / office / monitoring ranges; adding a public range here
    /// disables protection for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_ips: Vec<String>,
    /// Free CC0 GeoIP auto-sync and local country/continent database config.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub geoip: GeoIpConfig,
    /// OWASP CRS global settings (auto-update, paranoia level, globally disabled rule IDs).
    #[serde(default)]
    pub crs: CrsUpdateConfig,
    /// Compiled/synced OWASP CRS rule descriptors distributed from Control (falls back to built-in baseline when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crs_rules: Vec<WafRuleDescriptor>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl IngressConfig {
    pub fn effective_js_fp_beacon(&self) -> bool {
        self.js_fp_beacon.unwrap_or(true)
    }
    pub fn effective_js_fp_ttl_secs(&self) -> u64 {
        self.js_fp_ttl_secs
            .unwrap_or_else(default_js_fp_ttl_secs)
            .max(60)
    }
}

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            listeners: Vec::new(),
            rules: Vec::new(),
            guards: BTreeMap::new(),
            rate_limit_buckets: BTreeMap::new(),
            antibot_sets: BTreeMap::new(),
            waf_sets: BTreeMap::new(),
            geo_sets: BTreeMap::new(),
            default_bucket: None,
            default_antibot: None,
            default_waf: None,
            default_geo: None,
            tls_certs: Vec::new(),
            clearance_secret: String::new(),
            cert_store_dir: None,
            server_header: default_server_header(),
            js_fp_beacon: None,
            js_fp_ttl_secs: None,
            pages: CustomPagesConfig::default(),
            resolved_pages: ResolvedPages::default(),
            cache: NodeCacheConfig::default(),
            evilpot: EvilpotNodeConfig::default(),
            auto_ban: AutoBanConfig::default(),
            abuseipdb: AbuseIpDbConfig::default(),
            exempt_ips: Vec::new(),
            geoip: GeoIpConfig::default(),
            crs: CrsUpdateConfig::default(),
            crs_rules: Vec::new(),
        }
    }
}

fn default_server_header() -> String {
    "nginx".into()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BackendProtocol {
    #[default]
    Http1,
    H2,
    Auto,
    RawTcp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalHealthCheckConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_hc_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub http_path: Option<String>,
}

fn default_hc_interval() -> u64 {
    10
}
fn default_hc_timeout() -> u64 {
    2000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressServiceConfig {
    pub backend: String,
    #[serde(default)]
    pub protocol: BackendProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    /// Optional path to custom PEM root CA certificate bundle for verifying `tls: true` backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    /// Explicitly skip backend server certificate chain verification (still verifies TLS handshake signatures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_skip_verify: Option<bool>,
    /// Allowed origin ingress Node Tags. Empty => deny unless `allow_any_origin: true`.
    #[serde(default)]
    pub allow_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_any_origin: Option<bool>,
    #[serde(default = "default_backend_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_health_check: Option<LocalHealthCheckConfig>,
    /// Prepend a HAProxy PROXY Protocol v2 header on `RawTcp` backend connections to pass the real client IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol_v2: Option<bool>,
}

impl EgressServiceConfig {
    pub fn effective_proxy_protocol_v2(&self) -> bool {
        self.proxy_protocol_v2.unwrap_or(false)
    }
    pub fn effective_tls(&self) -> bool {
        self.tls.unwrap_or(false)
    }
    pub fn effective_insecure_skip_verify(&self) -> bool {
        self.insecure_skip_verify.unwrap_or(false)
    }
    pub fn effective_allow_any_origin(&self) -> bool {
        self.allow_any_origin.unwrap_or(false)
    }
    pub fn effective_intercept_errors(&self) -> bool {
        self.intercept_errors.unwrap_or(false)
    }
}

fn default_backend_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EgressConfig {
    #[serde(default)]
    pub services: BTreeMap<String, EgressServiceConfig>,
    /// Optional custom single-file error page provisioned from Control.
    #[serde(default, skip_serializing_if = "CustomPagesConfig::is_empty")]
    pub pages: CustomPagesConfig,
    /// `pages` resolved into memory when the config is applied (never serialized).
    #[serde(skip)]
    pub resolved_pages: ResolvedPages,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelayRule {
    pub service_tag: String,
    pub next_peer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_peers: Vec<String>,
    #[serde(default)]
    pub qos: ServiceQos,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelayConfig {
    #[serde(default)]
    pub rules: Vec<RelayRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentConfig {
    #[serde(default = "default_segment_dir")]
    pub dir: String,
    #[serde(default = "default_flush_interval_secs")]
    pub flush_interval_secs: u64,
    #[serde(default = "default_max_batch_records")]
    pub max_batch_records: usize,
    /// Trigger an immediate flush & Maintainer push when buffered JSONL bytes hit this threshold (default 1 MiB).
    #[serde(default = "default_max_batch_bytes")]
    pub max_batch_bytes: usize,
    #[serde(default = "default_max_segment_bytes")]
    pub max_segment_bytes: u64,
    #[serde(default = "default_max_disk_bytes")]
    pub max_disk_bytes: u64,
    #[serde(default = "default_retention_hours")]
    pub retention_hours: u64,
    /// Maximum aggregated minute summaries retained on Maintainer (prevents unbounded RAM/disk growth, default 50,000).
    #[serde(default = "default_max_summaries")]
    pub max_summaries: usize,
    /// Maximum visitor fingerprint records retained on Maintainer (default 20,000).
    #[serde(default = "default_max_fingerprints")]
    pub max_fingerprints: usize,
    /// Maximum recent detailed access logs retained in memory on Maintainer (default 2,000).
    #[serde(default = "default_max_recent_logs")]
    pub max_recent_logs: usize,
}

fn default_segment_dir() -> String {
    "./data/segments".into()
}

impl Default for SegmentConfig {
    fn default() -> Self {
        Self {
            dir: default_segment_dir(),
            flush_interval_secs: default_flush_interval_secs(),
            max_batch_records: default_max_batch_records(),
            max_batch_bytes: default_max_batch_bytes(),
            max_segment_bytes: default_max_segment_bytes(),
            max_disk_bytes: default_max_disk_bytes(),
            retention_hours: default_retention_hours(),
            max_summaries: default_max_summaries(),
            max_fingerprints: default_max_fingerprints(),
            max_recent_logs: default_max_recent_logs(),
        }
    }
}

/// Anti-DoS log protection & privacy sanitization settings for node access/warning logs.
/// Note: aggregated `MinuteSummary` metrics (requests, UV, 429, 5xx, latency) ALWAYS remain
/// 100% exact even when detailed per-request logs are folded or rate-limited.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogProtectionConfig {
    /// Enable multi-layer DoS log explosion protection (rate caps, byte budget, flood folding).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum detailed access log records persisted per second globally (burst = 2x, default 500).
    #[serde(default = "default_max_log_records_per_sec")]
    pub max_records_per_sec: u32,
    /// Maximum detailed access log records persisted per second per client IP (burst = 2x, default 20).
    #[serde(default = "default_max_log_per_ip_per_sec")]
    pub max_per_ip_per_sec: u32,
    /// Hard per-minute byte budget for persisted/forwarded access logs (default 8 MiB/min).
    #[serde(default = "default_max_log_bytes_per_min")]
    pub max_bytes_per_min: u64,
    /// Coalescing window in seconds for repeated low-priority/flood records (default 10s).
    #[serde(default = "default_log_dedup_window_secs")]
    pub dedup_window_secs: u64,
    /// Include secret-redacted URL query string in access logs (default true).
    #[serde(default = "default_true")]
    pub log_query_string: bool,
    /// Emit structured per-request access logs via `tracing::info!` (subject to DoS rate limits, default false).
    #[serde(default)]
    pub access_log_stdout: bool,
    /// Maximum per-request security/error `tracing::warn!` stdout messages per second (default 20).
    #[serde(default = "default_warn_rate_per_sec")]
    pub warn_rate_per_sec: u32,
}

impl Default for LogProtectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_records_per_sec: default_max_log_records_per_sec(),
            max_per_ip_per_sec: default_max_log_per_ip_per_sec(),
            max_bytes_per_min: default_max_log_bytes_per_min(),
            dedup_window_secs: default_log_dedup_window_secs(),
            log_query_string: true,
            access_log_stdout: false,
            warn_rate_per_sec: default_warn_rate_per_sec(),
        }
    }
}

fn default_ret_access_hours() -> u64 {
    72
}
fn default_ret_access_rows() -> usize {
    500_000
}
fn default_ret_stats_days() -> u64 {
    30
}
fn default_ret_max_summaries() -> usize {
    200_000
}
fn default_ret_fp_days() -> u64 {
    14
}
fn default_ret_max_fps() -> usize {
    100_000
}
fn default_ret_evilpot_days() -> u64 {
    30
}
fn default_ret_evilpot_events() -> usize {
    100_000
}
fn default_ret_evilpot_sessions() -> usize {
    20_000
}
fn default_ret_bans_days() -> u64 {
    30
}
fn default_ret_bans_rows() -> usize {
    100_000
}
fn default_ret_alerts_days() -> u64 {
    30
}
fn default_ret_alerts_rows() -> usize {
    50_000
}
fn default_ret_max_db_bytes() -> u64 {
    1024 * 1024 * 1024
}
fn default_ret_cleanup_mins() -> u64 {
    30
}

/// Maintainer SQLite WAL storage retention & periodic cleanup policy (hot-reloaded via Topology).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaintainerRetentionConfig {
    #[serde(default = "default_ret_access_hours")]
    pub access_logs_retention_hours: u64,
    #[serde(default = "default_ret_access_rows")]
    pub access_logs_max_rows: usize,
    #[serde(default = "default_ret_stats_days")]
    pub stats_retention_days: u64,
    #[serde(default = "default_ret_max_summaries")]
    pub max_summaries: usize,
    #[serde(default = "default_ret_fp_days")]
    pub fingerprints_retention_days: u64,
    #[serde(default = "default_ret_max_fps")]
    pub max_fingerprints: usize,
    #[serde(default = "default_ret_evilpot_days")]
    pub evilpot_retention_days: u64,
    #[serde(default = "default_ret_evilpot_events")]
    pub evilpot_max_events: usize,
    #[serde(default = "default_ret_evilpot_sessions")]
    pub evilpot_max_sessions: usize,
    #[serde(default = "default_ret_bans_days")]
    pub bans_retention_days: u64,
    #[serde(default = "default_ret_bans_rows")]
    pub bans_max_rows: usize,
    #[serde(default = "default_ret_alerts_days")]
    pub alerts_retention_days: u64,
    #[serde(default = "default_ret_alerts_rows")]
    pub alerts_max_rows: usize,
    #[serde(default = "default_ret_max_db_bytes")]
    pub max_db_bytes: u64,
    #[serde(default = "default_ret_cleanup_mins")]
    pub cleanup_interval_mins: u64,
}

impl Default for MaintainerRetentionConfig {
    fn default() -> Self {
        Self {
            access_logs_retention_hours: default_ret_access_hours(),
            access_logs_max_rows: default_ret_access_rows(),
            stats_retention_days: default_ret_stats_days(),
            max_summaries: default_ret_max_summaries(),
            fingerprints_retention_days: default_ret_fp_days(),
            max_fingerprints: default_ret_max_fps(),
            evilpot_retention_days: default_ret_evilpot_days(),
            evilpot_max_events: default_ret_evilpot_events(),
            evilpot_max_sessions: default_ret_evilpot_sessions(),
            bans_retention_days: default_ret_bans_days(),
            bans_max_rows: default_ret_bans_rows(),
            alerts_retention_days: default_ret_alerts_days(),
            alerts_max_rows: default_ret_alerts_rows(),
            max_db_bytes: default_ret_max_db_bytes(),
            cleanup_interval_mins: default_ret_cleanup_mins(),
        }
    }
}

fn default_ctrl_rel_days() -> u64 {
    90
}
fn default_ctrl_rel_max() -> usize {
    200
}
fn default_ctrl_audit_days() -> u64 {
    90
}
fn default_ctrl_audit_rows() -> usize {
    50_000
}
fn default_ctrl_pass_hours() -> u64 {
    24
}
fn default_ctrl_cleanup_mins() -> u64 {
    60
}

/// Control SQLite retention & cleanup policy (persisted in Control DB, configurable from Web UI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlRetentionConfig {
    #[serde(default = "default_ctrl_rel_days")]
    pub config_releases_retention_days: u64,
    #[serde(default = "default_ctrl_rel_max")]
    pub config_releases_max_count: usize,
    #[serde(default = "default_ctrl_audit_days")]
    pub audit_logs_retention_days: u64,
    #[serde(default = "default_ctrl_audit_rows")]
    pub audit_logs_max_rows: usize,
    #[serde(default = "default_ctrl_pass_hours")]
    pub expired_passphrases_retention_hours: u64,
    #[serde(default = "default_ctrl_cleanup_mins")]
    pub control_cleanup_interval_mins: u64,
}

impl Default for ControlRetentionConfig {
    fn default() -> Self {
        Self {
            config_releases_retention_days: default_ctrl_rel_days(),
            config_releases_max_count: default_ctrl_rel_max(),
            audit_logs_retention_days: default_ctrl_audit_days(),
            audit_logs_max_rows: default_ctrl_audit_rows(),
            expired_passphrases_retention_hours: default_ctrl_pass_hours(),
            control_cleanup_interval_mins: default_ctrl_cleanup_mins(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggerConfig {
    /// HMAC key for pseudonymizing client IPs (auto-generated randomly if left empty on standalone nodes).
    #[serde(default)]
    pub hmac_key: String,
    #[serde(default)]
    pub store_raw_ip: bool,
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,
    #[serde(default = "default_hll_precision")]
    pub hll_precision: u8,
    #[serde(default = "default_hll_seed")]
    pub hll_seed: u64,
    #[serde(default = "default_histogram_buckets")]
    pub histogram_buckets_ms: Vec<f64>,
    #[serde(default)]
    pub segment: SegmentConfig,
    /// Anti-DoS protection & URL/query redaction settings for detailed access logs.
    #[serde(default)]
    pub protection: LogProtectionConfig,
    /// Maintainer SQLite retention & cleanup policy.
    #[serde(default)]
    pub retention: MaintainerRetentionConfig,
}

impl Default for LoggerConfig {
    fn default() -> Self {
        Self {
            hmac_key: String::new(),
            store_raw_ip: false,
            sample_rate: default_sample_rate(),
            hll_precision: default_hll_precision(),
            hll_seed: default_hll_seed(),
            histogram_buckets_ms: default_histogram_buckets(),
            segment: SegmentConfig::default(),
            protection: LogProtectionConfig::default(),
            retention: MaintainerRetentionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum DnsProviderAccountConfig {
    Cloudflare {
        api_token: String,
    },
    Aliyun {
        access_key_id: String,
        access_key_secret: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        region_id: Option<String>,
    },
    Webhook {
        present_url: String,
        cleanup_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sync_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_header: Option<String>,
    },
    Exec {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
}

fn default_dns_ttl() -> u32 {
    600
}

fn default_dns_line() -> String {
    "default".into()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DomainLineRecordType {
    /// Automatically expands `target_nodes` `external_ips` (or manual IP `values`) into A/AAAA records.
    #[default]
    Auto,
    /// Syncs CNAME record(s) from `values`.
    Cname,
}

/// Per-line split-horizon DNS routing entry (e.g. Aliyun ISP / geo lines such as `default`, `telecom`, `unicom`, `mobile`, `oversea`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainLineRoute {
    #[serde(default = "default_dns_line")]
    pub line: String,
    /// Target node tags whose configured `external_ips` are synced for this line.
    #[serde(default)]
    pub target_nodes: Vec<String>,
    /// Optional explicit IP addresses (for `auto`) or target hostname (for `cname`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default)]
    pub record_type: DomainLineRecordType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for DomainLineRoute {
    fn default() -> Self {
        Self {
            line: default_dns_line(),
            target_nodes: Vec::new(),
            values: Vec::new(),
            record_type: DomainLineRecordType::Auto,
            ttl: None,
            proxied: None,
            enabled: true,
        }
    }
}

/// Binding between a domain (apex, subdomain, or wildcard) and a named DNS provider account,
/// optionally carrying zone metadata or split-horizon `line_routes` for declarative DNS sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainBindingConfig {
    /// Named account key in `dns_providers`.
    pub provider: String,
    /// Optional Cloudflare Zone ID (auto-queried via Cloudflare API when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// Optional hosted root/apex domain name (auto-detected when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_domain: Option<String>,
    /// Split-horizon per-line routing rules (e.g. Aliyun ISP/geo lines).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_routes: Vec<DomainLineRoute>,
    /// DNS record TTL in seconds (default 600).
    #[serde(default = "default_dns_ttl")]
    pub ttl: u32,
    /// Cloudflare proxy flag (ignored by non-Cloudflare providers).
    #[serde(default)]
    pub proxied: bool,
}

impl Default for DomainBindingConfig {
    fn default() -> Self {
        Self {
            provider: String::new(),
            zone_id: None,
            root_domain: None,
            line_routes: Vec::new(),
            ttl: default_dns_ttl(),
            proxied: false,
        }
    }
}

/// Resolve a domain (e.g. `*.api.sub.example.com` or `api.sub.example.com`) against
/// `domains` using exact match first, then longest-suffix parent domain match.
pub fn resolve_domain_binding<'a>(
    domains: &'a BTreeMap<String, DomainBindingConfig>,
    target_domain: &str,
) -> Option<(&'a str, &'a DomainBindingConfig)> {
    let raw = target_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if raw.is_empty() {
        return None;
    }
    let norm = raw.strip_prefix("*.").unwrap_or(&raw).to_string();

    // 1. Exact key match (including wildcard key if explicitly configured)
    for (k, v) in domains {
        let k_raw = k.trim().trim_end_matches('.').to_ascii_lowercase();
        if k_raw == raw {
            return Some((k.as_str(), v));
        }
    }

    // 2. Exact match after stripping `*.` on target_domain (against non-wildcard key)
    for (k, v) in domains {
        let k_raw = k.trim().trim_end_matches('.').to_ascii_lowercase();
        if !k_raw.starts_with("*.") && k_raw == norm {
            return Some((k.as_str(), v));
        }
    }

    // 3. Wildcard-key match: a configured `*.example.com` binding matches concrete subdomains
    //    such as `api.example.com` / `a.b.example.com` (longest suffix wins).
    let mut best_wild: Option<(&'a str, &'a DomainBindingConfig, usize)> = None;
    for (k, v) in domains {
        let k_raw = k.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(suffix) = k_raw.strip_prefix("*.") else {
            continue;
        };
        if suffix.is_empty() {
            continue;
        }
        if norm.len() > suffix.len() && norm.ends_with(&format!(".{suffix}")) {
            let len = suffix.len();
            if best_wild.map(|(_, _, blen)| len > blen).unwrap_or(true) {
                best_wild = Some((k.as_str(), v, len));
            }
        }
    }
    if let Some((k, v, _)) = best_wild {
        return Some((k, v));
    }

    // 4. Longest-suffix parent domain match (e.g. `a.b.example.com` -> `b.example.com` -> `example.com`)
    let mut best: Option<(&'a str, &'a DomainBindingConfig, usize)> = None;
    for (k, v) in domains {
        let k_raw = k.trim().trim_end_matches('.').to_ascii_lowercase();
        if k_raw.starts_with("*.") || k_raw.is_empty() {
            continue;
        }
        if norm.ends_with(&format!(".{k_raw}")) {
            let len = k_raw.len();
            if best.map(|(_, _, blen)| len > blen).unwrap_or(true) {
                best = Some((k.as_str(), v, len));
            }
        }
    }
    best.map(|(k, v, _)| (k, v))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertOrderConfig {
    pub domain: String,
    /// Optional DNS provider account override; when omitted, resolved via `domains` binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default)]
    pub target_nodes: Vec<String>,
    /// Explicit Hop Table from Maintainer to each target node (keyed by target node_tag).
    #[serde(default)]
    pub target_hops: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AcmeConfig {
    #[serde(default)]
    pub directory_url: String,
    #[serde(default)]
    pub contact_email: String,
    #[serde(default)]
    pub orders: Vec<CertOrderConfig>,
    #[serde(default = "default_cert_dir")]
    pub storage_dir: String,
}

fn default_cert_dir() -> String {
    "./data/certs".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MaintainerConfig {
    /// Ed25519 private key (base64) generated and provisioned by Control for signing cert bundles.
    #[serde(default)]
    pub cert_signing_secret_key: Option<String>,
    #[serde(default)]
    pub is_primary_cert_manager: bool,
    #[serde(default)]
    pub logger: LoggerConfig,
    #[serde(default)]
    pub acme: AcmeConfig,
    /// Separated DNS provider credentials (multiple accounts per provider supported).
    #[serde(default)]
    pub dns_providers: BTreeMap<String, DnsProviderAccountConfig>,
    /// Separated domain bindings (used by DNS-01 cert orders and Control-authorized DNS sync).
    #[serde(default)]
    pub domains: BTreeMap<String, DomainBindingConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedMaintainer {
    pub node_tag: String,
    pub public_key: String,
}

/// Alias for trusted origin Ingress public keys provisioned onto Egress nodes for multi-hop ACL verification.
pub type TrustedOrigin = TrustedMaintainer;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_tag: String,
    /// Ed25519 link identity secret key (base64).
    pub identity_secret_key: String,
    /// Control's Ed25519 config-signing public key (installed during onboarding or pre-configured).
    #[serde(default)]
    pub control_public_key: Option<String>,
    /// Control's Ed25519 link-authentication public key (falls back to `control_public_key` when omitted).
    #[serde(default)]
    pub control_link_public_key: Option<String>,
    #[serde(default)]
    pub roles: NodeRoles,
    #[serde(default)]
    pub link_listener: Option<LinkListenConfig>,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default = "default_ttl")]
    pub default_ttl: u8,
    /// Explicit Hop Table from this node to Maintainer for log & telemetry delivery.
    #[serde(default)]
    pub maintainer_hops: Vec<String>,
    #[serde(default)]
    pub trusted_maintainers: Vec<TrustedMaintainer>,
    /// Trusted origin Ingress public keys for verifying multi-hop `ServiceStreamHeader` signatures on Egress.
    #[serde(default)]
    pub trusted_origins: Vec<TrustedOrigin>,
    #[serde(default)]
    pub logger: LoggerConfig,
    #[serde(default)]
    pub ingress: IngressConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub maintainer: Option<MaintainerConfig>,
    /// Bootstrap node address for initial active onboarding (cleared once enrolled).
    #[serde(default)]
    pub bootstrap_tunnel_addr: Option<String>,
    /// Config sequence currently applied (monotonic anti-rollback).
    #[serde(default)]
    pub config_sequence: u64,
    /// Git-style short revision hash shared across all nodes in the same cluster release.
    #[serde(default)]
    pub config_revision: String,
}

/// Compute Git-style `(short_8_hex, full_64_hex)` SHA-256 release hash for a cluster deploy/rollback.
pub fn compute_release_revision(
    topology_yaml: &str,
    crs_version: &str,
    parent_revision: Option<&str>,
    release_seq: u64,
    created_at_ms: i64,
) -> (String, String) {
    let mut h = Sha256::new();
    h.update(b"exposure-release-v1\n");
    h.update(topology_yaml.as_bytes());
    h.update(b"\n");
    h.update(crs_version.as_bytes());
    h.update(b"\n");
    h.update(parent_revision.unwrap_or("").as_bytes());
    h.update(b"\n");
    h.update(release_seq.to_string().as_bytes());
    h.update(b"\n");
    h.update(created_at_ms.to_string().as_bytes());
    let full = hex::encode(h.finalize());
    let short = full[..8].to_string();
    (short, full)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigBundlePurpose {
    #[default]
    Apply,
    Preflight,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedConfigBundle {
    #[serde(default)]
    pub purpose: ConfigBundlePurpose,
    pub node_tag: String,
    pub sequence: u64,
    pub min_sequence: u64,
    #[serde(default)]
    pub config_revision: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub config: NodeConfig,
    pub signature: String,
}

impl SignedConfigBundle {
    pub fn canonical_bytes(&self) -> crate::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct SigningPayload<'a> {
            purpose: ConfigBundlePurpose,
            node_tag: &'a str,
            sequence: u64,
            min_sequence: u64,
            #[serde(skip_serializing_if = "str::is_empty")]
            config_revision: &'a str,
            issued_at: i64,
            expires_at: i64,
            config: &'a NodeConfig,
        }
        let prefix: &[u8] = match self.purpose {
            ConfigBundlePurpose::Apply => b"exposure-config-apply-v2:",
            ConfigBundlePurpose::Preflight => b"exposure-config-preflight-v2:",
        };
        let body = serde_json::to_vec(&SigningPayload {
            purpose: self.purpose,
            node_tag: &self.node_tag,
            sequence: self.sequence,
            min_sequence: self.min_sequence,
            config_revision: &self.config_revision,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            config: &self.config,
        })
        .map_err(|e| crate::ExposureError::Config(format!("canonical config encode: {e}")))?;
        let mut out = Vec::with_capacity(prefix.len() + body.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn verify(
        &self,
        control_pubkey_b64: &str,
        expected_node_tag: &str,
        expected_purpose: ConfigBundlePurpose,
        current_seq: u64,
        now_ts: i64,
    ) -> crate::Result<()> {
        if self.purpose != expected_purpose {
            return Err(crate::ExposureError::Auth(format!(
                "config bundle purpose mismatch: got {:?}, expected {:?}",
                self.purpose, expected_purpose
            )));
        }
        if self.node_tag != expected_node_tag || self.config.node_tag != expected_node_tag {
            return Err(crate::ExposureError::Auth(format!(
                "config bundle target mismatch: bundle={} config={} expected={}",
                self.node_tag, self.config.node_tag, expected_node_tag
            )));
        }
        if self.sequence <= current_seq {
            return Err(crate::ExposureError::Auth(format!(
                "config rollback rejected: incoming seq {} <= current {}",
                self.sequence, current_seq
            )));
        }
        if self.sequence < self.min_sequence {
            return Err(crate::ExposureError::Auth(format!(
                "config seq {} below min_sequence {}",
                self.sequence, self.min_sequence
            )));
        }
        if now_ts > self.expires_at {
            return Err(crate::ExposureError::Auth(format!(
                "config bundle expired at {} (now {})",
                self.expires_at, now_ts
            )));
        }
        if self.issued_at > now_ts + 300 {
            return Err(crate::ExposureError::Auth(format!(
                "config bundle issued_at {} is too far in the future",
                self.issued_at
            )));
        }
        let payload = self.canonical_bytes()?;
        crate::crypto::verify_signature_b64(control_pubkey_b64, &payload, &self.signature)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ControlRole {
    #[default]
    Active,
    Standby,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuthConfig {
    pub username: String,
    /// PHC Argon2id password hash (`$argon2id$...`).
    pub password_hash: String,
    /// High-entropy session signing/derivation secret (>= 32 chars, no weak default).
    pub token_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlTlsConfig {
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapNodeTarget {
    pub node_tag: String,
    pub address: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlConfig {
    pub control_id: String,
    #[serde(default)]
    pub role: ControlRole,
    pub panel_listen_addr: String,
    /// Optional TLS configuration for the Control Admin Panel & API.
    #[serde(default)]
    pub tls: Option<ControlTlsConfig>,
    pub sqlite_path: String,
    /// Ed25519 config-signing secret key (base64).
    pub signing_secret_key: String,
    /// Ed25519 link client secret key (base64).
    pub link_secret_key: String,
    pub admin: AdminAuthConfig,
    /// Bootstrap tunnel-listening nodes (supports primary + backups).
    #[serde(default)]
    pub bootstrap_nodes: Vec<BootstrapNodeTarget>,
    #[serde(default = "default_pull_interval")]
    pub telemetry_pull_interval_secs: u64,
    #[serde(default)]
    pub initial_topology_path: Option<String>,
}

fn default_pull_interval() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressDefaults {
    #[serde(default = "default_server_header")]
    pub server_header: String,
    #[serde(default)]
    pub clearance_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_store_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_waf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_geo: Option<String>,
    #[serde(default)]
    pub intercept_errors: bool,
    #[serde(default = "default_true")]
    pub js_fp_beacon: bool,
    #[serde(default = "default_js_fp_ttl_secs")]
    pub js_fp_ttl_secs: u64,
    #[serde(default)]
    pub cache: NodeCacheConfig,
    #[serde(default)]
    pub evilpot: EvilpotNodeConfig,
    #[serde(default)]
    pub auto_ban: AutoBanConfig,
    #[serde(default)]
    pub abuseipdb: AbuseIpDbConfig,
    /// Client IPs / CIDRs fully exempt from edge security (see `IngressConfig::exempt_ips`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_ips: Vec<String>,
    #[serde(default)]
    pub geoip: GeoIpConfig,
    #[serde(default)]
    pub crs: CrsUpdateConfig,
}

impl Default for IngressDefaults {
    fn default() -> Self {
        Self {
            server_header: default_server_header(),
            clearance_secret: String::new(),
            cert_store_dir: None,
            default_bucket: None,
            default_antibot: None,
            default_waf: None,
            default_geo: None,
            intercept_errors: false,
            js_fp_beacon: true,
            js_fp_ttl_secs: default_js_fp_ttl_secs(),
            cache: NodeCacheConfig::default(),
            evilpot: EvilpotNodeConfig::default(),
            auto_ban: AutoBanConfig::default(),
            abuseipdb: AbuseIpDbConfig::default(),
            exempt_ips: Vec::new(),
            geoip: GeoIpConfig::default(),
            crs: CrsUpdateConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardDefaults {
    #[serde(default)]
    pub antibot: AntibotMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_bucket: Option<String>,
    #[serde(default = "default_challenge_threshold")]
    pub challenge_threshold: u8,
    #[serde(default = "default_reject_threshold")]
    pub reject_threshold: u8,
    #[serde(default = "default_pow_difficulty")]
    pub pow_difficulty: u8,
    #[serde(default = "default_clearance_ttl_secs")]
    pub clearance_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub bind_ua: bool,
    #[serde(default = "default_true")]
    pub bind_ip_prefix: bool,
    #[serde(default)]
    pub block_bots: bool,
    #[serde(default)]
    pub browser_only: bool,
    #[serde(default = "default_true")]
    pub block_headless: bool,
    #[serde(default)]
    pub require_client_fp: bool,
    #[serde(default = "default_true")]
    pub js_fp_beacon: bool,
    #[serde(default = "default_js_fp_ttl_secs")]
    pub js_fp_ttl_secs: u64,
    #[serde(default)]
    pub waf: WafConfig,
}

impl Default for GuardDefaults {
    fn default() -> Self {
        Self {
            antibot: AntibotMode::Challenge,
            rate_limit_bucket: None,
            challenge_threshold: default_challenge_threshold(),
            reject_threshold: default_reject_threshold(),
            pow_difficulty: default_pow_difficulty(),
            clearance_ttl_secs: default_clearance_ttl_secs(),
            bind_ua: true,
            bind_ip_prefix: true,
            block_bots: false,
            browser_only: false,
            block_headless: true,
            require_client_fp: false,
            js_fp_beacon: true,
            js_fp_ttl_secs: default_js_fp_ttl_secs(),
            waf: WafConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressDefaults {
    #[serde(default)]
    pub protocol: BackendProtocol,
    #[serde(default = "default_backend_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default)]
    pub allow_any_origin: bool,
    #[serde(default)]
    pub intercept_errors: bool,
}

impl Default for EgressDefaults {
    fn default() -> Self {
        Self {
            protocol: BackendProtocol::Auto,
            timeout_ms: default_backend_timeout_ms(),
            tls: false,
            ca_cert_path: None,
            insecure_skip_verify: false,
            allow_any_origin: false,
            intercept_errors: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkListenerDefaults {
    #[serde(default = "default_true")]
    pub allow_on_demand: bool,
    #[serde(default = "default_true")]
    pub allow_tunnel: bool,
    #[serde(default)]
    pub allow_bootstrap: bool,
}

impl Default for LinkListenerDefaults {
    fn default() -> Self {
        Self {
            allow_on_demand: true,
            allow_tunnel: true,
            allow_bootstrap: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologyDefaults {
    #[serde(default)]
    pub ingress: IngressDefaults,
    #[serde(default)]
    pub guard: GuardDefaults,
    #[serde(default)]
    pub egress: EgressDefaults,
    #[serde(default)]
    pub link_listener: LinkListenerDefaults,
    #[serde(default, skip_serializing_if = "CustomPagesConfig::is_empty")]
    pub pages: CustomPagesConfig,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceIngressMode {
    /// Automatically expose on every Ingress node in the topology.
    #[default]
    All,
    /// Expose only on the Ingress nodes listed in `nodes`.
    Selected,
    /// Expose on every Ingress node EXCEPT those listed in `nodes`.
    Exclude,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceIngressOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos: Option<ServiceQos>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    /// Optional per-rule edge HTTP cache policy override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<RuleCacheConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceIngressScope {
    #[serde(default)]
    pub mode: ServiceIngressMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, ServiceIngressOverride>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceEgressTarget {
    pub node: String,
    pub backend: String,
    #[serde(default)]
    pub protocol: BackendProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_skip_verify: Option<bool>,
    #[serde(default)]
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_health_check: Option<LocalHealthCheckConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol_v2: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceRoutingMode {
    /// Shortest reachable path through Relay nodes (or `"local"` for co-located Ingress+Egress).
    #[default]
    Auto,
    /// Use explicit `pinned_paths[ingress_node]`, falling back to shortest path if omitted.
    Pinned,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceRoutingSpec {
    #[serde(default)]
    pub mode: ServiceRoutingMode,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pinned_paths: BTreeMap<String, Vec<String>>,
}

/// Service-centric declarative specification: define once, compile to all selected Ingress/Relay/Egress nodes.
/// Per-URL path rule within a single `ServiceSpec`, supporting template refs or inline overrides.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServicePathRule {
    pub url_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_bucket: Option<RateLimitBucket>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_antibot: Option<AntibotProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_waf: Option<WafConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_geo: Option<GeoPolicyConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<RuleCacheConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSpec {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_cidrs: Vec<String>,
    #[serde(default)]
    pub ingress: ServiceIngressScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub antibot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<String>,
    /// Optional inline rate-limit bucket for this service without creating a named template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_bucket: Option<RateLimitBucket>,
    /// Optional inline antibot profile for this service without creating a named template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_antibot: Option<AntibotProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<String>,
    /// Optional inline WAF config for this service without creating a named template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_waf: Option<WafConfig>,
    /// Optional inline GeoBlock policy for this service without creating a named template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_geo: Option<GeoPolicyConfig>,
    /// Optional URL path-specific rules (matched by longest prefix before the base service rule).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_rules: Vec<ServicePathRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intercept_errors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_fp_beacon: Option<bool>,
    /// Optional per-service edge HTTP response caching override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<RuleCacheConfig>,
    pub egress: ServiceEgressTarget,
    #[serde(default)]
    pub routing: ServiceRoutingSpec,
    /// When true, compiler ensures ACME cert coverage on Primary Maintainer for this service's hosts.
    #[serde(default)]
    pub auto_tls: bool,
    /// Service QoS scheduling class (`low | normal | high | critical`, default `normal`).
    #[serde(default)]
    pub qos: ServiceQos,
    /// Disabled services remain saved in topology but are skipped during compilation.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for ServiceSpec {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            url_prefix: None,
            sni: None,
            source_cidrs: Vec::new(),
            ingress: ServiceIngressScope::default(),
            bucket: None,
            antibot: None,
            waf: None,
            inline_bucket: None,
            inline_antibot: None,
            geo: None,
            inline_waf: None,
            inline_geo: None,
            path_rules: Vec::new(),
            intercept_errors: None,
            js_fp_beacon: None,
            cache: None,
            egress: ServiceEgressTarget::default(),
            routing: ServiceRoutingSpec::default(),
            auto_tls: false,
            qos: ServiceQos::Normal,
            enabled: true,
        }
    }
}

/// High-level topology table edited in Control and compiled into per-node configs.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologySpec {
    #[serde(default)]
    pub defaults: TopologyDefaults,
    /// Globally reusable Rate-Limit bucket templates selectable per Ingress or Service.
    #[serde(default)]
    pub bucket_templates: BTreeMap<String, RateLimitBucket>,
    /// Globally reusable Antibot / Access / GeoIP templates selectable per Ingress or Service.
    #[serde(default)]
    pub antibot_templates: BTreeMap<String, AntibotProfile>,
    /// Globally reusable OWASP CRS WAF templates selectable per Ingress or Service.
    #[serde(default)]
    pub waf_templates: BTreeMap<String, WafConfig>,
    #[serde(default)]
    pub geo_templates: BTreeMap<String, GeoPolicyConfig>,
    /// Separated DNS provider credentials (supports multiple accounts per provider).
    #[serde(default)]
    pub dns_providers: BTreeMap<String, DnsProviderAccountConfig>,
    /// Separated domain bindings (1st/multi-level domains -> DNS provider account, zone metadata, & target nodes / split-horizon line routes).
    #[serde(default)]
    pub domains: BTreeMap<String, DomainBindingConfig>,
    /// Service-centric declarative exposure specs (automatically compiled to Ingress rules, Relay rules, Egress services & ACLs).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, ServiceSpec>,
    #[serde(default)]
    pub nodes: BTreeMap<String, TopologyNodeSpec>,
    #[serde(default)]
    pub links: Vec<TopologyLinkSpec>,
    #[serde(default)]
    pub maintainer_templates: BTreeMap<String, MaintainerConfig>,
    #[serde(default)]
    pub global_logger: Option<LoggerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologyNodeSpec {
    #[serde(default)]
    pub roles: NodeRoles,
    /// Public/external IPv4 or IPv6 addresses advertised by this node for automatic DNS A/AAAA sync.
    #[serde(default)]
    pub external_ips: Vec<String>,
    #[serde(default)]
    pub link_listener: Option<LinkListenConfig>,
    #[serde(default)]
    pub ingress: IngressConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub maintainer_template: Option<String>,
    #[serde(default)]
    pub maintainer_hops: Vec<String>,
    #[serde(default)]
    pub probe: Option<ProbeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyLinkSpec {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub peer_tag: Option<String>,
    pub mode: LinkMode,
    #[serde(default)]
    pub tunnel_direction: Option<TunnelDirection>,
    /// For `on-demand` links: defaults to `true` (bidirectional single-line link).
    #[serde(default = "default_true")]
    pub bidirectional: bool,
    #[serde(default)]
    pub endpoints: Vec<PeerEndpoint>,
    /// Optional reverse endpoints (`to -> from`) when `bidirectional: true` on `on-demand` links.
    #[serde(default)]
    pub reverse_endpoints: Vec<PeerEndpoint>,
    #[serde(default)]
    pub expected_client_addr: Option<String>,
    /// Optional maximum tunnel/link bandwidth cap in bytes/sec (`None` or `Some(0)` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth_bps: Option<u64>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        CertOrderConfig, CustomPagesConfig, DnsProviderAccountConfig, DomainBindingConfig,
        resolve_domain_binding,
    };

    #[test]
    fn custom_pages_are_loaded_from_files_with_builtin_fallback() {
        let dir = std::env::temp_dir().join(format!("exposure-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pow = dir.join("pow.html");
        std::fs::write(&pow, "<html>custom pow</html>").unwrap();

        let pages = CustomPagesConfig {
            error: Some(dir.join("missing.html").to_string_lossy().into_owned()),
            pow: Some(pow.to_string_lossy().into_owned()),
        };
        let resolved = pages.resolve();
        // A missing file silently falls back to the built-in page.
        assert!(resolved.error.is_none());
        assert_eq!(resolved.pow.as_deref(), Some("<html>custom pow</html>"));

        // Blank entries resolve to the built-ins too.
        let empty = CustomPagesConfig {
            error: Some("   ".into()),
            pow: None,
        };
        let resolved = empty.resolve();
        assert!(resolved.error.is_none() && resolved.pow.is_none());
        assert!(empty.is_empty());
        assert!(!pages.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aliyun_dns_provider_account_serde_yaml() {
        let yaml = r#"
type: aliyun
access_key_id: LTAI5tExampleKeyId
access_key_secret: ExampleSecretValue
region_id: cn-hangzhou
"#;
        let parsed: DnsProviderAccountConfig =
            serde_yaml::from_str(yaml).expect("parse aliyun yaml");
        match &parsed {
            DnsProviderAccountConfig::Aliyun {
                access_key_id,
                access_key_secret,
                region_id,
            } => {
                assert_eq!(access_key_id, "LTAI5tExampleKeyId");
                assert_eq!(access_key_secret, "ExampleSecretValue");
                assert_eq!(region_id.as_deref(), Some("cn-hangzhou"));
            }
            other => panic!("unexpected variant: {other:?}"),
        }

        let json_val = serde_json::to_value(&parsed).expect("serialize aliyun json");
        assert_eq!(json_val["type"], "aliyun");
    }

    #[test]
    fn domain_binding_longest_suffix_and_cert_order_optional_provider() {
        let mut domains = BTreeMap::new();
        domains.insert(
            "example.com".to_string(),
            DomainBindingConfig {
                provider: "aliyun-main".to_string(),
                ..Default::default()
            },
        );
        domains.insert(
            "sub.example.com".to_string(),
            DomainBindingConfig {
                provider: "cf-sub".to_string(),
                zone_id: Some("zone-sub".to_string()),
                ..Default::default()
            },
        );

        let (k1, b1) = resolve_domain_binding(&domains, "example.com").unwrap();
        assert_eq!(k1, "example.com");
        assert_eq!(b1.provider, "aliyun-main");

        let (k2, b2) = resolve_domain_binding(&domains, "*.api.example.com").unwrap();
        assert_eq!(k2, "example.com");
        assert_eq!(b2.provider, "aliyun-main");

        let (k3, b3) = resolve_domain_binding(&domains, "*.v2.sub.example.com").unwrap();
        assert_eq!(k3, "sub.example.com");
        assert_eq!(b3.provider, "cf-sub");
        assert_eq!(b3.zone_id.as_deref(), Some("zone-sub"));

        assert!(resolve_domain_binding(&domains, "other.org").is_none());

        let order_yaml = r#"
domain: "*.v2.sub.example.com"
target_nodes: ["ingress-hk"]
"#;
        let order: CertOrderConfig = serde_yaml::from_str(order_yaml).unwrap();
        assert!(order.provider.is_none());
        assert_eq!(order.renew_before_days, 30);
    }

    #[test]
    fn ingress_config_accepts_null_geoip() {
        let parsed: super::IngressConfig = serde_json::from_str(r#"{"geoip": null}"#).unwrap();
        assert_eq!(parsed.geoip, super::GeoIpConfig::default());
    }
}
