use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use dashmap::DashMap;
use exposure_core::assets::{
    WebApp, embedded_page_script_hash, load_web_asset_negotiated, maybe_gzip_body,
};
use exposure_core::config::{AntibotMode, GuardProfile, RateLimitBucket, ResolvedPages};
use exposure_core::crypto::{
    ClearanceClaims, FpCookieClaims, ct_eq_hashed, keyed_short_hmac_hex, short_sha256_hex,
    sign_challenge_token, sign_clearance_cookie, sign_fp_cookie, sign_fp_token,
    verify_challenge_token, verify_clearance_cookie, verify_fp_cookie, verify_fp_token,
    verify_pow_solution,
};
use exposure_core::routing::{canonical_ip, ip_matches_cidrs, normalize_host};
use exposure_core::telemetry::ClientJsFingerprint;
use http::{HeaderMap, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ban::evict_half;
use crate::tls::ClientHelloSignal;

pub const CLEARANCE_COOKIE_NAME: &str = "exposure_clearance";
pub const FP_COOKIE_NAME: &str = "exposure_fp";
const MAX_RATE_LIMIT_BUCKETS: usize = 100_000;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(600);
const MAX_SPENT_CHALLENGES: usize = 50_000;
const MAX_SPENT_FP_TOKENS: usize = 50_000;
const MAX_FP_COOLDOWNS: usize = 50_000;
const CHALLENGE_TTL_SECS: i64 = 300;
const FP_TOKEN_TTL_SECS: i64 = 60;
const FP_INJECT_COOLDOWN: Duration = Duration::from_secs(15);
const ADAPTIVE_WINDOW: Duration = Duration::from_secs(60);
const VERIFY_FAILURE_WINDOW: Duration = Duration::from_secs(300);
const MAX_RATE_LIMIT_HTML_RESPONSES: u32 = 3;

/// CSP for `/cdn-cgi/*` responses.
///
/// The built-in PoW page inlines its script, so `script-src` must allow it by **hash** (the build
/// records the digest of the exact bytes it inlined) — never by blanket `'unsafe-inline'`.
/// Operator-provisioned single-file pages are arbitrary documents, so they get `'unsafe-inline'`
/// instead; note CSP ignores `'unsafe-inline'` when a hash is also present, so the two modes are
/// mutually exclusive.
fn challenge_csp(inline_scripts_allowed: bool) -> String {
    let script_src = if inline_scripts_allowed {
        "script-src 'self' 'unsafe-inline'".to_string()
    } else {
        match embedded_page_script_hash("challenge") {
            Some(hash) => format!("script-src 'self' '{hash}'"),
            None => "script-src 'self'".to_string(),
        }
    };
    format!("default-src 'self'; style-src 'self' 'unsafe-inline'; {script_src}; frame-ancestors 'self'")
}

fn profile_binding_hash(profile: Option<&GuardProfile>) -> String {
    let def = GuardProfile::default();
    let p = profile.unwrap_or(&def);
    let raw = format!(
        "{:?}|{}|{}|{}|{}|{}",
        p.antibot,
        p.pow_difficulty.clamp(1, 28),
        p.effective_block_headless(),
        p.effective_require_client_fp(),
        p.effective_block_bots(),
        p.effective_browser_only(),
    );
    short_sha256_hex(&raw)
}

#[derive(Debug, Clone)]
pub struct VerifiedFpSubmission {
    pub service_tag: Option<String>,
    pub fp_hash: String,
    pub fp_source: &'static str, // "pow" | "beacon"
    pub is_headless: bool,
    pub js_fp: ClientJsFingerprint,
}

struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
    blocked_hits: u32,
}

#[derive(Debug, Clone)]
struct ChallengeActivity {
    window_start: Instant,
    challenges_issued: u32,
    failure_window_start: Instant,
    verify_failures: u32,
}

pub enum GuardDecision {
    Allow,
    RateLimited {
        retry_after_secs: u64,
        show_error_page: bool,
    },
    Reject {
        status: StatusCode,
        reason: String,
    },
    ChallengeRedirect {
        location: String,
    },
}

pub struct GuardHttpResponse {
    pub status: StatusCode,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
    /// True only when `POST /cdn-cgi/verify` rejected an actual PoW/signature/headless abuse
    /// attempt (never set on pure CSRF header/content-type rejections).
    pub(crate) record_verify_offense: bool,
}

fn c_sec_headers() -> Vec<(String, String)> {
    vec![
        ("X-Content-Type-Options".into(), "nosniff".into()),
        ("X-Frame-Options".into(), "SAMEORIGIN".into()),
        ("Content-Security-Policy".into(), challenge_csp(false)),
    ]
}

fn check_same_origin_json_post(
    headers: &HeaderMap,
    host_clean: &str,
    allow_same_site: bool,
    non_json_status: StatusCode,
) -> Option<GuardHttpResponse> {
    if let Some(site_hv) = headers.get("sec-fetch-site") {
        let Ok(site) = site_hv.to_str() else {
            return Some(GuardHttpResponse {
                status: StatusCode::FORBIDDEN,
                content_type: "text/plain; charset=utf-8",
                body: b"forbidden".to_vec(),
                extra_headers: c_sec_headers(),
                record_verify_offense: false,
            });
        };
        let ok = site.eq_ignore_ascii_case("same-origin")
            || (allow_same_site
                && (site.eq_ignore_ascii_case("same-site") || site.eq_ignore_ascii_case("none")));
        if !ok {
            return Some(GuardHttpResponse {
                status: StatusCode::FORBIDDEN,
                content_type: "text/plain; charset=utf-8",
                body: b"forbidden".to_vec(),
                extra_headers: c_sec_headers(),
                record_verify_offense: false,
            });
        }
    }
    if let Some(origin_hv) = headers.get(header::ORIGIN) {
        let origin_host = origin_hv
            .to_str()
            .ok()
            .and_then(|o| o.parse::<http::Uri>().ok())
            .and_then(|u| u.authority().map(|a| normalize_host(a.as_str())));
        if origin_host.as_deref() != Some(host_clean) || host_clean.is_empty() {
            return Some(GuardHttpResponse {
                status: StatusCode::FORBIDDEN,
                content_type: "text/plain; charset=utf-8",
                body: b"forbidden".to_vec(),
                extra_headers: c_sec_headers(),
                record_verify_offense: false,
            });
        }
    }
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct
        .trim()
        .to_ascii_lowercase()
        .starts_with("application/json")
    {
        return Some(GuardHttpResponse {
            status: non_json_status,
            content_type: "text/plain; charset=utf-8",
            body: b"application/json required".to_vec(),
            extra_headers: c_sec_headers(),
            record_verify_offense: false,
        });
    }
    None
}

/// Constant-time check for authenticated API bypass headers (`"Header-Name: expected-secret"`).
pub fn matches_api_bypass(profile: &GuardProfile, headers: &HeaderMap) -> bool {
    for bypass_rule in &profile.api_bypass_headers {
        if let Some((h_name, expected_val)) = bypass_rule.split_once(':') {
            let h_name = h_name.trim();
            let expected_val = expected_val.trim();
            if !h_name.is_empty() && !expected_val.is_empty() {
                for hv in headers.get_all(h_name) {
                    if let Ok(actual) = hv.to_str() {
                        if ct_eq_hashed(actual.trim().as_bytes(), expected_val.as_bytes()) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Ingress Entry Guard Engine (DESIGN.md §11):
/// - CIDR allow/deny (canonicalized IPv4/IPv6)
/// - Bounded named token-bucket rate limiting (429 + Retry-After)
/// - TLS + HTTP browser fingerprint scoring
/// - Built-in `/cdn-cgi/` single-use host+exact-IP-bound adaptive PoW challenge & signed clearance cookies
/// - Adaptive passive JS fingerprint beacon (`/cdn-cgi/fp.js` + `/cdn-cgi/fp-report`)
pub struct GuardEngine {
    buckets: DashMap<(String, String), TokenBucketState>,
    /// Dedicated per-IP rate limiter for `/cdn-cgi/challenge` and `/cdn-cgi/verify` (isolated from app buckets).
    cdn_cgi_challenge_limiter: DashMap<String, TokenBucketState>,
    /// Dedicated per-IP rate limiter for static `/cdn-cgi/*` challenge UI assets.
    cdn_cgi_asset_limiter: DashMap<String, TokenBucketState>,
    /// Single-use spent PoW challenge tokens mapped to their expiration timestamp.
    spent_challenges: DashMap<String, i64>,
    /// Single-use spent passive FP report tokens mapped to their expiration timestamp.
    spent_fp_tokens: DashMap<String, i64>,
    /// Dedicated per-IP rate limiter for `/cdn-cgi/fp-report` (prevents telemetry/CPU flooding).
    fp_report_limiter: DashMap<String, TokenBucketState>,
    /// Per-(exact_ip, host) injection cooldown so parallel HTML fetches don't re-inject beacons.
    fp_inject_cooldown: DashMap<(String, String), Instant>,
    /// Per-IP challenge issuance & verify-failure tracking for adaptive PoW difficulty scaling.
    challenge_activity: DashMap<String, ChallengeActivity>,
    /// Rolling 60s global challenge issuance counter for burst-attack adaptive PoW escalation.
    global_challenge_window: Mutex<(Instant, u32)>,
}

impl Default for GuardEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardEngine {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            cdn_cgi_challenge_limiter: DashMap::new(),
            cdn_cgi_asset_limiter: DashMap::new(),
            spent_challenges: DashMap::new(),
            spent_fp_tokens: DashMap::new(),
            fp_report_limiter: DashMap::new(),
            fp_inject_cooldown: DashMap::new(),
            challenge_activity: DashMap::new(),
            global_challenge_window: Mutex::new((Instant::now(), 0)),
        }
    }

    /// Evaluate ONLY CIDR allow/deny rules (used on `/cdn-cgi/*` before isolated `/cdn-cgi/` rate limits).
    pub fn evaluate_access_cidrs(
        &self,
        profile: &GuardProfile,
        client_ip: IpAddr,
    ) -> GuardDecision {
        let client_ip = canonical_ip(client_ip);
        if !profile.deny_cidrs.is_empty() && ip_matches_cidrs(client_ip, &profile.deny_cidrs) {
            return GuardDecision::Reject {
                status: StatusCode::FORBIDDEN,
                reason: "source CIDR denied".into(),
            };
        }
        if !profile.allow_cidrs.is_empty() && !ip_matches_cidrs(client_ip, &profile.allow_cidrs) {
            return GuardDecision::Reject {
                status: StatusCode::FORBIDDEN,
                reason: "source CIDR not in allowlist".into(),
            };
        }
        GuardDecision::Allow
    }

    /// Evaluate CIDR + Named token-bucket rate limiting.
    pub fn evaluate_access_and_rate_limit(
        &self,
        profile: &GuardProfile,
        bucket_defs: &BTreeMap<String, RateLimitBucket>,
        client_ip: IpAddr,
    ) -> GuardDecision {
        let client_ip = canonical_ip(client_ip);
        match self.evaluate_access_cidrs(profile, client_ip) {
            GuardDecision::Allow => {}
            other => return other,
        }
        if let Some(ref bucket_name) = profile.rate_limit_bucket {
            if let Some(def) = bucket_defs.get(bucket_name) {
                if let Err((retry_after, show_error_page)) =
                    self.consume_token(bucket_name, def, client_ip)
                {
                    return GuardDecision::RateLimited {
                        retry_after_secs: retry_after,
                        show_error_page,
                    };
                }
            }
        }
        GuardDecision::Allow
    }

    /// Check without consuming tokens whether this client's rate-limit bucket has already
    /// entered degraded mode (`blocked_hits >= MAX_RATE_LIMIT_HTML_RESPONSES` while still
    /// depleted). Used on `/cdn-cgi/*` so legitimate PoW users and initial un-degraded
    /// requests are never disrupted, while active flooders are blocked everywhere.
    pub fn is_bucket_degraded(
        &self,
        profile: &GuardProfile,
        bucket_defs: &BTreeMap<String, RateLimitBucket>,
        client_ip: IpAddr,
    ) -> Option<u64> {
        let bucket_name = profile.rate_limit_bucket.as_deref()?;
        let def = bucket_defs.get(bucket_name)?;
        let key = (
            bucket_name.to_string(),
            if def.effective_per_ip() {
                canonical_ip(client_ip).to_string()
            } else {
                "*".to_string()
            },
        );
        let entry = self.buckets.get(&key)?;
        if entry.blocked_hits < MAX_RATE_LIMIT_HTML_RESPONSES {
            return None;
        }
        let elapsed = Instant::now()
            .duration_since(entry.last_refill)
            .as_secs_f64();
        let effective_tokens = (entry.tokens + elapsed * def.refill_per_sec).min(def.capacity);
        if effective_tokens >= 1.0 {
            return None;
        }
        let needed = 1.0 - effective_tokens;
        let wait = if def.refill_per_sec > 0.0 {
            (needed / def.refill_per_sec).ceil().max(1.0) as u64
        } else {
            60
        };
        Some(wait)
    }

    fn consume_per_ip_limiter(
        map: &DashMap<String, TokenBucketState>,
        client_ip: IpAddr,
        capacity: f64,
        refill_per_sec: f64,
        max_entries: usize,
    ) -> Result<(), u64> {
        let now = Instant::now();
        if map.len() >= max_entries {
            map.retain(|_, v| now.duration_since(v.last_refill) < BUCKET_IDLE_TTL);
            if map.len() >= max_entries {
                evict_half(map);
            }
        }
        let key = canonical_ip(client_ip).to_string();
        let mut entry = map.entry(key).or_insert_with(|| TokenBucketState {
            tokens: capacity,
            last_refill: now,
            blocked_hits: 0,
        });
        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * refill_per_sec).min(capacity);
        entry.last_refill = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - entry.tokens;
            let wait = if refill_per_sec > 0.0 {
                (needed / refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(wait)
        }
    }

    fn record_challenge_and_compute_difficulty(
        &self,
        base_difficulty: u8,
        client_ip: IpAddr,
        headers: &HeaderMap,
        tls_signal: Option<&ClientHelloSignal>,
    ) -> u8 {
        let base = base_difficulty.clamp(1, 28);
        let now = Instant::now();

        // 1. Update global rolling 60s challenge counter
        let global_rate = {
            let mut g = self
                .global_challenge_window
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if now.duration_since(g.0) >= ADAPTIVE_WINDOW {
                *g = (now, 1);
            } else {
                g.1 = g.1.saturating_add(1);
            }
            g.1
        };

        // 2. Update per-IP rolling challenge & failure counters
        if self.challenge_activity.len() >= MAX_SPENT_CHALLENGES {
            self.challenge_activity.retain(|_, v| {
                now.duration_since(v.window_start) < ADAPTIVE_WINDOW
                    || now.duration_since(v.failure_window_start) < VERIFY_FAILURE_WINDOW
            });
            if self.challenge_activity.len() >= MAX_SPENT_CHALLENGES {
                evict_half(&self.challenge_activity);
            }
        }
        let ip_key = client_ip_binding_key(client_ip);
        let (ip_challenges, ip_failures) = {
            let mut entry =
                self.challenge_activity
                    .entry(ip_key)
                    .or_insert_with(|| ChallengeActivity {
                        window_start: now,
                        challenges_issued: 0,
                        failure_window_start: now,
                        verify_failures: 0,
                    });
            if now.duration_since(entry.window_start) >= ADAPTIVE_WINDOW {
                entry.window_start = now;
                entry.challenges_issued = 1;
            } else {
                entry.challenges_issued = entry.challenges_issued.saturating_add(1);
            }
            if now.duration_since(entry.failure_window_start) >= VERIFY_FAILURE_WINDOW {
                entry.failure_window_start = now;
                entry.verify_failures = 0;
            }
            (entry.challenges_issued, entry.verify_failures)
        };

        // 3. Adaptive difficulty bump based on IP burst, failures, global load, and HTTP/TLS suspicion
        let mut bump: u8 = 0;
        if ip_failures >= 5 {
            bump = bump.saturating_add(4);
        } else if ip_failures >= 2 {
            bump = bump.saturating_add(2);
        }
        if ip_challenges >= 25 {
            bump = bump.saturating_add(4);
        } else if ip_challenges >= 10 {
            bump = bump.saturating_add(2);
        } else if ip_challenges >= 4 {
            bump = bump.saturating_add(1);
        }
        if global_rate >= 500 {
            bump = bump.saturating_add(3);
        } else if global_rate >= 200 {
            bump = bump.saturating_add(2);
        } else if global_rate >= 60 {
            bump = bump.saturating_add(1);
        }
        let score = compute_suspicion_score(headers, tls_signal);
        if score >= 80 {
            bump = bump.saturating_add(2);
        } else if score >= 60 {
            bump = bump.saturating_add(1);
        }

        let max_adaptive = base.max(24).min(28);
        base.saturating_add(bump).min(max_adaptive)
    }

    fn record_verify_failure(&self, client_ip: IpAddr) {
        let now = Instant::now();
        if self.challenge_activity.len() >= MAX_SPENT_CHALLENGES {
            self.challenge_activity.retain(|_, v| {
                now.duration_since(v.window_start) < ADAPTIVE_WINDOW
                    || now.duration_since(v.failure_window_start) < VERIFY_FAILURE_WINDOW
            });
            if self.challenge_activity.len() >= MAX_SPENT_CHALLENGES {
                evict_half(&self.challenge_activity);
            }
        }
        let ip_key = client_ip_binding_key(client_ip);
        self.challenge_activity
            .entry(ip_key)
            .and_modify(|e| {
                if now.duration_since(e.failure_window_start) >= VERIFY_FAILURE_WINDOW {
                    e.failure_window_start = now;
                    e.verify_failures = 1;
                } else {
                    e.verify_failures = e.verify_failures.saturating_add(1);
                }
            })
            .or_insert_with(|| ChallengeActivity {
                window_start: now,
                challenges_issued: 0,
                failure_window_start: now,
                verify_failures: 1,
            });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        profile: &GuardProfile,
        bucket_defs: &BTreeMap<String, RateLimitBucket>,
        clearance_secret: &str,
        client_ip: IpAddr,
        host: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        tls_signal: Option<&ClientHelloSignal>,
    ) -> GuardDecision {
        self.evaluate_with_reputation(
            profile,
            bucket_defs,
            clearance_secret,
            client_ip,
            host,
            path_and_query,
            headers,
            tls_signal,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_reputation(
        &self,
        profile: &GuardProfile,
        bucket_defs: &BTreeMap<String, RateLimitBucket>,
        clearance_secret: &str,
        client_ip: IpAddr,
        host: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        tls_signal: Option<&ClientHelloSignal>,
        abuse_score: Option<u8>,
    ) -> GuardDecision {
        let client_ip = canonical_ip(client_ip);

        // 1 & 2. Source CIDR restrictions + Named token bucket rate limiting
        match self.evaluate_access_and_rate_limit(profile, bucket_defs, client_ip) {
            GuardDecision::Allow => {}
            other => return other,
        }

        self.evaluate_antibot_only(
            profile,
            clearance_secret,
            client_ip,
            host,
            path_and_query,
            headers,
            tls_signal,
            abuse_score,
        )
    }

    /// Evaluate ONLY antibot / suspicion / PoW clearance policy (after CIDR, rate-limit, GeoIP, and WAF/Evilpot).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_antibot_only(
        &self,
        profile: &GuardProfile,
        clearance_secret: &str,
        client_ip: IpAddr,
        host: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        tls_signal: Option<&ClientHelloSignal>,
        abuse_score: Option<u8>,
    ) -> GuardDecision {
        self.evaluate_antibot_only_with_boost(
            profile,
            clearance_secret,
            client_ip,
            host,
            path_and_query,
            headers,
            tls_signal,
            abuse_score,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_antibot_only_with_boost(
        &self,
        profile: &GuardProfile,
        clearance_secret: &str,
        client_ip: IpAddr,
        host: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        tls_signal: Option<&ClientHelloSignal>,
        abuse_score: Option<u8>,
        score_boost: i16,
    ) -> GuardDecision {
        let client_ip = canonical_ip(client_ip);

        // 3. `antibot: off` completely skips challenge/fingerprint logic
        if profile.antibot == AntibotMode::Off
            && !profile.effective_block_bots()
            && !profile.effective_require_client_fp()
        {
            return GuardDecision::Allow;
        }

        // 4. Authenticated API bypass headers (`Header-Name: secret-value`, constant-time compare)
        if matches_api_bypass(profile, headers) {
            return GuardDecision::Allow;
        }

        // 4b. Block known bot/scraper UAs if explicitly enabled
        let client_fp = classify_client(headers);
        if profile.effective_block_bots() && client_fp.is_bot {
            return GuardDecision::Reject {
                status: StatusCode::FORBIDDEN,
                reason: "bot User-Agent blocked".into(),
            };
        }

        // 4c. Block headless browsers previously caught by passive FP cookie if block_headless is enabled
        if profile.effective_block_headless() {
            if let Some(fp_claims) =
                self.valid_fp_cookie(clearance_secret, host, client_ip, headers)
            {
                if fp_claims.is_headless {
                    return GuardDecision::Reject {
                        status: StatusCode::FORBIDDEN,
                        reason: "headless browser fingerprint blocked".into(),
                    };
                }
            }
        }

        // 5. Require a cryptographically signed clearance cookie (never bypass via cookie-less IP+UA cache!)
        if let Some(claims) =
            self.valid_clearance_claims(profile, clearance_secret, host, client_ip, headers)
        {
            if !profile.effective_require_client_fp() || claims.fp_hash.is_some() {
                return GuardDecision::Allow;
            }
        }

        // 5b. `antibot: always`, or `antibot: challenge` with `require_client_fp`:
        // challenge every client without valid FP clearance. Never redirect to PoW in `silent`/`off` mode.
        if profile.antibot == AntibotMode::Always
            || (profile.antibot == AntibotMode::Challenge && profile.effective_require_client_fp())
        {
            let encoded = url_encode(path_and_query);
            return GuardDecision::ChallengeRedirect {
                location: format!("/cdn-cgi/?redirect={encoded}"),
            };
        }

        if profile.antibot == AntibotMode::Off {
            return GuardDecision::Allow;
        }

        // 6. Authoritative server-side suspicion scoring.
        // Defaults to non-browser-safe mode (`browser_only = false`) so APIs/CLIs/SDKs behind Egress
        // are not blindly blocked; browser impersonators, offensive scanners, headless browsers, and
        // high AbuseIPDB IPs still score high.
        let base_score = compute_server_suspicion_score_for_mode(
            headers,
            tls_signal,
            abuse_score,
            profile.effective_browser_only(),
        );
        let score = (i32::from(base_score) + i32::from(score_boost)).clamp(0, 100) as u8;

        if profile.reject_threshold > 0 && score >= profile.reject_threshold {
            return GuardDecision::Reject {
                status: StatusCode::FORBIDDEN,
                reason: format!("bot fingerprint score {score}"),
            };
        }

        if score >= profile.challenge_threshold {
            match profile.antibot {
                AntibotMode::Silent => {
                    return GuardDecision::Reject {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        reason: format!("silent guard blocked (score {score})"),
                    };
                }
                AntibotMode::Challenge | AntibotMode::Always => {
                    let encoded = url_encode(path_and_query);
                    return GuardDecision::ChallengeRedirect {
                        location: format!("/cdn-cgi/?redirect={encoded}"),
                    };
                }
                AntibotMode::Off => {}
            }
        }

        GuardDecision::Allow
    }

    fn consume_token(
        &self,
        bucket_name: &str,
        def: &RateLimitBucket,
        client_ip: IpAddr,
    ) -> Result<(), (u64, bool)> {
        let now = Instant::now();
        if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            self.buckets
                .retain(|_, v| now.duration_since(v.last_refill) < BUCKET_IDLE_TTL);
            if self.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Shed a bounded subset rather than wiping all limiter state (fail-open)
                evict_half(&self.buckets);
            }
        }

        let key = (
            bucket_name.to_string(),
            if def.effective_per_ip() {
                canonical_ip(client_ip).to_string()
            } else {
                "*".to_string()
            },
        );
        let mut entry = self.buckets.entry(key).or_insert_with(|| TokenBucketState {
            tokens: def.capacity,
            last_refill: now,
            blocked_hits: 0,
        });
        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * def.refill_per_sec).min(def.capacity);
        entry.last_refill = now;

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            entry.blocked_hits = 0;
            Ok(())
        } else {
            entry.blocked_hits = entry.blocked_hits.saturating_add(1);
            let show_error_page = entry.blocked_hits <= MAX_RATE_LIMIT_HTML_RESPONSES;
            let needed = 1.0 - entry.tokens;
            let wait = if def.refill_per_sec > 0.0 {
                (needed / def.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err((wait, show_error_page))
        }
    }

    fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
        headers.get_all(header::COOKIE).iter().find_map(|hv| {
            let s = hv.to_str().ok()?;
            s.split(';').find_map(|pair| {
                let (k, v) = pair.trim().split_once('=')?;
                if k == name && !v.trim().is_empty() {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
        })
    }

    pub fn valid_fp_cookie(
        &self,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Option<FpCookieClaims> {
        let token = Self::extract_cookie(headers, FP_COOKIE_NAME)?;
        let claims = verify_fp_cookie(secret, &token).ok()?;
        let now = Utc::now().timestamp();
        if claims.expires_at < now {
            return None;
        }
        if normalize_host(&claims.host) != normalize_host(host) {
            return None;
        }
        let ua = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if claims.ua_hash != keyed_short_hmac_hex(secret, "exposure-ua", ua) {
            return None;
        }
        if claims.ip_prefix != client_ip_binding_key(client_ip) {
            return None;
        }
        Some(claims)
    }

    /// Return verified JS fingerprint hash & source (`"pow"` or `"beacon"`) if client carries either
    /// a valid PoW clearance cookie with `fp_hash` or a valid passive `exposure_fp` cookie.
    pub fn verified_fp_info(
        &self,
        profile: Option<&GuardProfile>,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Option<(String, &'static str, bool)> {
        let fallback = GuardProfile::default();
        let eff = profile.unwrap_or(&fallback);
        let canon = canonical_ip(client_ip);
        if let Some(claims) = self.valid_clearance_claims(eff, secret, host, canon, headers) {
            if let Some(fp_hash) = claims.fp_hash {
                return Some((fp_hash, "pow", false));
            }
        }
        if let Some(fp_claims) = self.valid_fp_cookie(secret, host, canon, headers) {
            return Some((fp_claims.fp_hash, "beacon", fp_claims.is_headless));
        }
        None
    }

    pub fn has_valid_fp_clearance(
        &self,
        profile: Option<&GuardProfile>,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> bool {
        self.verified_fp_info(profile, secret, host, client_ip, headers)
            .is_some()
    }

    /// Adaptive passive JS fingerprint injection policy:
    /// Injects ONLY on `GET` HTML document navigations from browsers without a valid JS FP cookie,
    /// subject to a per-(ip_prefix, host) 15s cooldown to avoid flooding parallel tabs or cookie-less clients.
    #[allow(clippy::too_many_arguments)]
    pub fn should_inject_fp_beacon(
        &self,
        method: &Method,
        is_upgrade: bool,
        client_ip: IpAddr,
        host: &str,
        headers: &HeaderMap,
        secret: &str,
        profile: Option<&GuardProfile>,
        node_beacon_default: bool,
        rule_beacon_override: Option<bool>,
    ) -> bool {
        let enabled = rule_beacon_override
            .or_else(|| profile.and_then(|p| p.js_fp_beacon))
            .unwrap_or(node_beacon_default);
        if !enabled || method != Method::GET || is_upgrade {
            return false;
        }
        // Only target browser HTML document navigations (never API JSON/XHR/subresources)
        let accept = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !accept.to_ascii_lowercase().contains("text/html") {
            return false;
        }
        if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
            if !dest.eq_ignore_ascii_case("document") {
                return false;
            }
        }
        // Already have a valid unexpired JS fingerprint (via PoW clearance or passive FP cookie)? Skip!
        if self.has_valid_fp_clearance(profile, secret, host, client_ip, headers) {
            return false;
        }
        // Enforce short cooldown per (ip_prefix, host) to balance report frequency vs effectiveness
        let now = Instant::now();
        if self.fp_inject_cooldown.len() >= MAX_FP_COOLDOWNS {
            self.fp_inject_cooldown
                .retain(|_, ts| now.duration_since(*ts) < FP_INJECT_COOLDOWN);
            if self.fp_inject_cooldown.len() >= MAX_FP_COOLDOWNS {
                evict_half(&self.fp_inject_cooldown);
            }
        }
        let cd_key = (client_ip_binding_key(client_ip), normalize_host(host));
        if let Some(last) = self.fp_inject_cooldown.get(&cd_key) {
            if now.duration_since(*last) < FP_INJECT_COOLDOWN {
                return false;
            }
        }
        self.fp_inject_cooldown.insert(cd_key, now);
        true
    }

    /// Mint a short-lived (60s), single-use, host+exact-IP+keyed-UA+service-bound token for `/cdn-cgi/fp.js`.
    pub fn mint_fp_token(
        &self,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
        service_tag: &str,
    ) -> String {
        let host_clean = normalize_host(host);
        let ip_key = client_ip_binding_key(client_ip);
        let ua = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ua_hash = keyed_short_hmac_hex(secret, "exposure-ua", ua);
        let token_id = Uuid::new_v4().simple().to_string();
        let expires_at = Utc::now().timestamp() + FP_TOKEN_TTL_SECS;
        let svc_b64 = URL_SAFE_NO_PAD.encode(service_tag.as_bytes());
        let sig = sign_fp_token(
            secret,
            &host_clean,
            &ip_key,
            &ua_hash,
            service_tag,
            &token_id,
            expires_at,
        );
        format!("{token_id}.{expires_at}.{svc_b64}.{sig}")
    }

    fn consume_fp_report_rate_limit(&self, client_ip: IpAddr) -> Result<(), u64> {
        Self::consume_per_ip_limiter(
            &self.fp_report_limiter,
            client_ip,
            12.0,
            0.2, // 12 burst, 12/min sustained per IP
            MAX_SPENT_FP_TOKENS,
        )
    }

    fn consume_fp_token(&self, token_id: &str, expires_at: i64, now: i64) -> bool {
        if self.spent_fp_tokens.len() >= MAX_SPENT_FP_TOKENS {
            self.spent_fp_tokens.retain(|_, exp| *exp >= now);
            if self.spent_fp_tokens.len() >= MAX_SPENT_FP_TOKENS {
                evict_half(&self.spent_fp_tokens);
            }
        }
        let mut inserted = false;
        self.spent_fp_tokens
            .entry(token_id.to_string())
            .or_insert_with(|| {
                inserted = true;
                expires_at
            });
        inserted
    }

    /// Returns `true` if the client presents a valid, non-expired clearance cookie matching policy binding rules.
    pub fn has_valid_clearance(
        &self,
        profile: &GuardProfile,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> bool {
        self.valid_clearance_claims(profile, secret, host, canonical_ip(client_ip), headers)
            .map(|claims| !profile.effective_require_client_fp() || claims.fp_hash.is_some())
            .unwrap_or(false)
    }

    fn valid_clearance_claims(
        &self,
        profile: &GuardProfile,
        secret: &str,
        host: &str,
        client_ip: IpAddr,
        headers: &HeaderMap,
    ) -> Option<ClearanceClaims> {
        let token = Self::extract_cookie(headers, CLEARANCE_COOKIE_NAME)?;
        let claims = verify_clearance_cookie(secret, &token).ok()?;
        let now = Utc::now().timestamp();
        if claims.expires_at < now {
            return None;
        }
        let host_clean = normalize_host(host);
        if normalize_host(&claims.host) != host_clean {
            return None;
        }
        if profile.effective_bind_ua() {
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if claims.ua_hash.as_deref() != Some(&keyed_short_hmac_hex(secret, "exposure-ua", ua)) {
                return None;
            }
        }
        if profile.effective_bind_ip_prefix() {
            if claims.ip_prefix.as_deref() != Some(&client_ip_binding_key(client_ip)) {
                return None;
            }
        }
        if let Some(solved_diff) = claims.difficulty {
            if solved_diff < profile.pow_difficulty.clamp(1, 28) {
                return None;
            }
            if profile.effective_block_headless()
                && !(claims.headless_checked.unwrap_or(false) || claims.fp_hash.is_some())
            {
                return None;
            }
            if profile.effective_require_client_fp() && claims.fp_hash.is_none() {
                return None;
            }
        } else {
            // Backward compatibility for legacy clearance cookies minted without capability fields
            let expected_profile_hash = profile_binding_hash(Some(profile));
            if claims.profile_hash.as_deref() != Some(expected_profile_hash.as_str()) {
                return None;
            }
        }
        Some(claims)
    }

    fn consume_challenge_token(&self, token: &str, expires_at: i64, now: i64) -> bool {
        if self.spent_challenges.len() >= MAX_SPENT_CHALLENGES {
            self.spent_challenges.retain(|_, exp| *exp >= now);
            if self.spent_challenges.len() >= MAX_SPENT_CHALLENGES {
                evict_half(&self.spent_challenges);
            }
        }
        let mut inserted = false;
        self.spent_challenges
            .entry(token.to_string())
            .or_insert_with(|| {
                inserted = true;
                expires_at
            });
        inserted
    }

    /// Handle built-in `/cdn-cgi/*` challenge, passive FP beacon report, and static asset endpoints.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_cdn_cgi(
        &self,
        method: &Method,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
        host: &str,
        client_ip: IpAddr,
        is_tls: bool,
        tls_signal: Option<&ClientHelloSignal>,
        profile: Option<&GuardProfile>,
        clearance_secret: &str,
        fp_ttl_secs: u64,
    ) -> (GuardHttpResponse, Option<VerifiedFpSubmission>) {
        self.handle_cdn_cgi_with_pages(
            method,
            path,
            body,
            headers,
            host,
            client_ip,
            is_tls,
            tls_signal.map(|s| s.alpn_h3).unwrap_or(false),
            tls_signal,
            profile,
            clearance_secret,
            fp_ttl_secs,
            None,
            false,
        )
    }

    /// `exempt` suppresses every per-IP limiter / offense path for clients on the ingress
    /// exemption list while still serving the built-in `/cdn-cgi/*` resources to them.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_cdn_cgi_with_pages(
        &self,
        method: &Method,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
        host: &str,
        client_ip: IpAddr,
        is_tls: bool,
        h3_enabled: bool,
        tls_signal: Option<&ClientHelloSignal>,
        profile: Option<&GuardProfile>,
        clearance_secret: &str,
        fp_ttl_secs: u64,
        custom_pages: Option<&ResolvedPages>,
        exempt: bool,
    ) -> (GuardHttpResponse, Option<VerifiedFpSubmission>) {
        let client_ip = canonical_ip(client_ip);
        let host_clean = normalize_host(host);
        let ip_key = client_ip_binding_key(client_ip);
        let sub = path.strip_prefix("/cdn-cgi").unwrap_or("");

        let sec_headers = || -> Vec<(String, String)> {
            vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("X-Frame-Options".into(), "SAMEORIGIN".into()),
                ("Content-Security-Policy".into(), challenge_csp(false)),
            ]
        };
        // A provisioned single-file page may carry its own inline script/style, which the strict
        // hash-based policy above would block.
        let custom_page_headers = || -> Vec<(String, String)> {
            let mut extra = sec_headers();
            for (name, value) in extra.iter_mut() {
                if name.eq_ignore_ascii_case("content-security-policy") {
                    *value = challenge_csp(true);
                }
            }
            extra
        };

        let rate_limit_resp =
            |retry_after: u64, msg: &[u8]| -> (GuardHttpResponse, Option<VerifiedFpSubmission>) {
                let mut extra = sec_headers();
                extra.push(("Retry-After".into(), retry_after.to_string()));
                extra.push(("Cache-Control".into(), "no-store".into()));
                (
                    GuardHttpResponse {
                        status: StatusCode::TOO_MANY_REQUESTS,
                        content_type: "text/plain; charset=utf-8",
                        body: msg.to_vec(),
                        extra_headers: extra,
                        record_verify_offense: false,
                    },
                    None,
                )
            };

        if method == Method::GET && sub == "/challenge" {
            if !exempt {
                if let Err(retry_after) = Self::consume_per_ip_limiter(
                    &self.cdn_cgi_challenge_limiter,
                    client_ip,
                    30.0,
                    1.0,
                    MAX_RATE_LIMIT_BUCKETS,
                ) {
                    return rate_limit_resp(retry_after, b"challenge rate limited");
                }
            }
            let base_difficulty = profile.map(|p| p.pow_difficulty).unwrap_or(16).clamp(1, 28);
            let difficulty = self.record_challenge_and_compute_difficulty(
                base_difficulty,
                client_ip,
                headers,
                tls_signal,
            );
            let token = Uuid::new_v4().to_string();
            let expires_at = Utc::now().timestamp() + CHALLENGE_TTL_SECS;
            let signature = sign_challenge_token(
                clearance_secret,
                &host_clean,
                &ip_key,
                &token,
                expires_at,
                difficulty,
            );
            let payload = serde_json::json!({
                "token": token,
                "difficulty": difficulty,
                "expires_at": expires_at,
                "signature": signature,
            });
            let mut extra = sec_headers();
            extra.push(("Cache-Control".into(), "no-store".into()));
            return (
                GuardHttpResponse {
                    status: StatusCode::OK,
                    content_type: "application/json; charset=utf-8",
                    body: serde_json::to_vec(&payload).unwrap_or_default(),
                    extra_headers: extra,
                    record_verify_offense: false,
                },
                None,
            );
        }

        // Passive JS fingerprint beacon ingestion endpoint (authenticated via short-lived single-use HMAC nonce)
        if method == Method::POST && sub == "/fp-report" {
            let fp_forbidden = || -> (GuardHttpResponse, Option<VerifiedFpSubmission>) {
                (
                    GuardHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "text/plain; charset=utf-8",
                        body: b"forbidden".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: false,
                    },
                    None,
                )
            };
            if !exempt {
                if let Err(retry_after) = self.consume_fp_report_rate_limit(client_ip) {
                    return rate_limit_resp(retry_after, b"rate limited");
                }
            }
            if body.len() > 8192 {
                return (
                    GuardHttpResponse {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        content_type: "text/plain; charset=utf-8",
                        body: b"payload too large".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: false,
                    },
                    None,
                );
            }
            if let Some(rej) = check_same_origin_json_post(
                headers,
                &host_clean,
                false,
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ) {
                return (rej, None);
            }

            #[derive(Deserialize)]
            struct FpReportReq {
                token: String,
                fp: ClientJsFingerprint,
            }

            let mut req: FpReportReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(_) => {
                    return (
                        GuardHttpResponse {
                            status: StatusCode::BAD_REQUEST,
                            content_type: "text/plain; charset=utf-8",
                            body: b"bad request".to_vec(),
                            extra_headers: sec_headers(),
                            record_verify_offense: false,
                        },
                        None,
                    );
                }
            };

            let parts: Vec<&str> = req.token.split('.').collect();
            if parts.len() != 4 {
                return fp_forbidden();
            }
            let (token_id, exp_s, svc_b64, sig) = (parts[0], parts[1], parts[2], parts[3]);
            let Ok(expires_at) = exp_s.parse::<i64>() else {
                return fp_forbidden();
            };
            let service_tag = match URL_SAFE_NO_PAD
                .decode(svc_b64)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
            {
                Some(s) if !s.is_empty() && s.len() <= 128 => s,
                _ => return fp_forbidden(),
            };

            let now = Utc::now().timestamp();
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let ua_hash = keyed_short_hmac_hex(clearance_secret, "exposure-ua", ua);

            if expires_at < now
                || expires_at > now + FP_TOKEN_TTL_SECS + 15
                || !verify_fp_token(
                    clearance_secret,
                    &host_clean,
                    &ip_key,
                    &ua_hash,
                    &service_tag,
                    token_id,
                    expires_at,
                    sig,
                )
            {
                return fp_forbidden();
            }

            if !self.consume_fp_token(token_id, expires_at, now) {
                return fp_forbidden();
            }

            req.fp.sanitize();
            req.fp.evaluate_webrtc_against_client_ip(client_ip);
            let behind_proxy = headers.contains_key("x-forwarded-for")
                || headers.contains_key("cf-ray")
                || headers.contains_key("via");
            req.fp
                .evaluate_transport_consistency(is_tls, h3_enabled, behind_proxy);
            let is_headless = req.fp.detect_headless(ua);
            let fp_hash = req.fp.canonical_hash();
            let ttl = profile
                .and_then(|p| p.js_fp_ttl_secs)
                .unwrap_or(fp_ttl_secs)
                .max(60);

            // Passive FP cookie records fingerprint telemetry only (NEVER grants PoW clearance!).
            let claims = FpCookieClaims {
                host: host_clean,
                expires_at: now.saturating_add(ttl as i64),
                ua_hash,
                ip_prefix: ip_key,
                fp_hash: fp_hash.clone(),
                is_headless,
            };
            let cookie_val = match sign_fp_cookie(clearance_secret, &claims) {
                Ok(v) => v,
                Err(_) => {
                    return (
                        GuardHttpResponse {
                            status: StatusCode::INTERNAL_SERVER_ERROR,
                            content_type: "text/plain; charset=utf-8",
                            body: b"failed to sign fp cookie".to_vec(),
                            extra_headers: sec_headers(),
                            record_verify_offense: false,
                        },
                        None,
                    );
                }
            };

            let secure_attr = if is_tls { "; Secure" } else { "" };
            let cookie = format!(
                "{FP_COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; SameSite=Lax{secure_attr}; Max-Age={ttl}"
            );
            let mut extra = sec_headers();
            extra.push(("Set-Cookie".into(), cookie));
            extra.push(("Cache-Control".into(), "no-store".into()));
            return (
                GuardHttpResponse {
                    status: StatusCode::NO_CONTENT,
                    content_type: "text/plain; charset=utf-8",
                    body: Vec::new(),
                    extra_headers: extra,
                    record_verify_offense: false,
                },
                Some(VerifiedFpSubmission {
                    service_tag: Some(service_tag),
                    fp_hash,
                    fp_source: "beacon",
                    is_headless,
                    js_fp: req.fp,
                }),
            );
        }

        if method == Method::POST && sub == "/verify" {
            if !exempt {
                if let Err(retry_after) = Self::consume_per_ip_limiter(
                    &self.cdn_cgi_challenge_limiter,
                    client_ip,
                    30.0,
                    1.0,
                    MAX_RATE_LIMIT_BUCKETS,
                ) {
                    return rate_limit_resp(retry_after, b"verify rate limited");
                }
            }
            // Enforce CSRF & Content-Type checks BEFORE JSON parsing or failure-counter accounting
            // so cross-site attackers cannot trigger victim verify failures or AutoBan DoS.
            if let Some(rej) =
                check_same_origin_json_post(headers, &host_clean, true, StatusCode::FORBIDDEN)
            {
                return (rej, None);
            }
            if body.len() > 8192 {
                return (
                    GuardHttpResponse {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        content_type: "text/plain; charset=utf-8",
                        body: b"verify payload too large".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: false,
                    },
                    None,
                );
            }
            #[derive(Deserialize)]
            struct VerifyReq {
                token: String,
                nonce: u64,
                signature: String,
                expires_at: i64,
                difficulty: u8,
                #[serde(default)]
                redirect: Option<String>,
                #[serde(default)]
                client_fp: Option<ClientJsFingerprint>,
            }
            #[derive(Serialize)]
            struct VerifyResp {
                ok: bool,
                redirect: String,
            }

            let mut req: VerifyReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(_) => {
                    if !exempt {
                        self.record_verify_failure(client_ip);
                    }
                    return (
                        GuardHttpResponse {
                            status: StatusCode::BAD_REQUEST,
                            content_type: "text/plain; charset=utf-8",
                            body: b"invalid verify payload".to_vec(),
                            extra_headers: sec_headers(),
                            record_verify_offense: false,
                        },
                        None,
                    );
                }
            };

            let required_difficulty = profile.map(|p| p.pow_difficulty).unwrap_or(16).clamp(1, 28);
            let now = Utc::now().timestamp();
            if req.difficulty < required_difficulty
                || req.expires_at < now
                || req.expires_at > now + CHALLENGE_TTL_SECS + 60
                || !verify_challenge_token(
                    clearance_secret,
                    &host_clean,
                    &ip_key,
                    &req.token,
                    req.expires_at,
                    req.difficulty,
                    &req.signature,
                )
            {
                if !exempt {
                    self.record_verify_failure(client_ip);
                }
                return (
                    GuardHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "text/plain; charset=utf-8",
                        body: b"challenge expired, downgraded, or invalid signature".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: !exempt,
                    },
                    None,
                );
            }

            if !verify_pow_solution(&req.token, req.nonce, req.difficulty) {
                if !exempt {
                    self.record_verify_failure(client_ip);
                }
                return (
                    GuardHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "text/plain; charset=utf-8",
                        body: b"invalid proof-of-work solution".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: !exempt,
                    },
                    None,
                );
            }

            if !self.consume_challenge_token(&req.token, req.expires_at, now) {
                if !exempt {
                    self.record_verify_failure(client_ip);
                }
                return (
                    GuardHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "text/plain; charset=utf-8",
                        body: b"challenge token already used".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: !exempt,
                    },
                    None,
                );
            }

            let ttl = profile.map(|p| p.clearance_ttl_secs).unwrap_or(600);
            let bind_ua = profile.map(|p| p.effective_bind_ua()).unwrap_or(true);
            let bind_ip = profile
                .map(|p| p.effective_bind_ip_prefix())
                .unwrap_or(true);
            let ua = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let block_headless = profile
                .map(|p| p.effective_block_headless())
                .unwrap_or(true);

            let mut verified_fp_sub: Option<VerifiedFpSubmission> = None;
            let fp_hash = if let Some(ref mut cfp) = req.client_fp {
                cfp.sanitize();
                cfp.evaluate_webrtc_against_client_ip(client_ip);
                let behind_proxy = headers.contains_key("x-forwarded-for")
                    || headers.contains_key("cf-ray")
                    || headers.contains_key("via");
                cfp.evaluate_transport_consistency(is_tls, h3_enabled, behind_proxy);
                let is_headless = cfp.detect_headless(ua);
                if block_headless && is_headless {
                    if !exempt {
                        self.record_verify_failure(client_ip);
                    }
                    return (
                        GuardHttpResponse {
                            status: StatusCode::FORBIDDEN,
                            content_type: "text/plain; charset=utf-8",
                            body: b"headless or tampered browser fingerprint rejected".to_vec(),
                            extra_headers: sec_headers(),
                            record_verify_offense: !exempt,
                        },
                        None,
                    );
                }
                let h = cfp.canonical_hash();
                verified_fp_sub = Some(VerifiedFpSubmission {
                    service_tag: None,
                    fp_hash: h.clone(),
                    fp_source: "pow",
                    is_headless,
                    js_fp: cfp.clone(),
                });
                Some(h)
            } else if block_headless {
                if !exempt {
                    self.record_verify_failure(client_ip);
                }
                return (
                    GuardHttpResponse {
                        status: StatusCode::FORBIDDEN,
                        content_type: "text/plain; charset=utf-8",
                        body: b"client browser fingerprint required".to_vec(),
                        extra_headers: sec_headers(),
                        record_verify_offense: !exempt,
                    },
                    None,
                );
            } else {
                None
            };

            let claims = ClearanceClaims {
                host: host_clean,
                expires_at: now.saturating_add(ttl as i64),
                jti: Some(Uuid::new_v4().simple().to_string()[..16].to_string()),
                ua_hash: if bind_ua {
                    Some(keyed_short_hmac_hex(clearance_secret, "exposure-ua", ua))
                } else {
                    None
                },
                ip_prefix: if bind_ip { Some(ip_key) } else { None },
                fp_hash,
                profile_hash: Some(profile_binding_hash(profile)),
                difficulty: Some(req.difficulty),
                headless_checked: Some(verified_fp_sub.is_some()),
            };

            let cookie_val = match sign_clearance_cookie(clearance_secret, &claims) {
                Ok(v) => v,
                Err(_) => {
                    return (
                        GuardHttpResponse {
                            status: StatusCode::INTERNAL_SERVER_ERROR,
                            content_type: "text/plain",
                            body: b"failed to sign clearance".to_vec(),
                            extra_headers: sec_headers(),
                            record_verify_offense: false,
                        },
                        None,
                    );
                }
            };

            let redirect = sanitize_redirect(req.redirect.as_deref().unwrap_or("/"));
            let secure_attr = if is_tls { "; Secure" } else { "" };
            let cookie = format!(
                "{CLEARANCE_COOKIE_NAME}={cookie_val}; Path=/; HttpOnly; SameSite=Lax{secure_attr}; Max-Age={ttl}"
            );
            let mut extra = sec_headers();
            extra.push(("Set-Cookie".into(), cookie));
            extra.push(("Cache-Control".into(), "no-store".into()));
            return (
                GuardHttpResponse {
                    status: StatusCode::OK,
                    content_type: "application/json; charset=utf-8",
                    body: serde_json::to_vec(&VerifyResp { ok: true, redirect })
                        .unwrap_or_default(),
                    extra_headers: extra,
                    record_verify_offense: false,
                },
                verified_fp_sub,
            );
        }

        if !exempt {
            if let Err(retry_after) = Self::consume_per_ip_limiter(
                &self.cdn_cgi_asset_limiter,
                client_ip,
                60.0,
                5.0,
                MAX_RATE_LIMIT_BUCKETS,
            ) {
                return rate_limit_resp(retry_after, b"too many requests");
            }
        }

        let asset_path = sub.trim_start_matches('/');
        let accept_enc = headers
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        // A configured single-file PoW page replaces the built-in one wholesale.
        if asset_path.is_empty() || asset_path == "index.html" {
            if let Some(pow) = custom_pages.and_then(|p| p.pow.as_deref()) {
                let (body, encoding) = maybe_gzip_body(pow.as_bytes().to_vec(), accept_enc);
                let mut extra = custom_page_headers();
                extra.push(("Cache-Control".into(), "no-cache".into()));
                extra.push(("Vary".into(), "Accept-Encoding".into()));
                if let Some(encoding) = encoding {
                    extra.push(("Content-Encoding".into(), encoding.into()));
                }
                return (
                    GuardHttpResponse {
                        status: StatusCode::OK,
                        content_type: "text/html; charset=utf-8",
                        body,
                        extra_headers: extra,
                        record_verify_offense: false,
                    },
                    None,
                );
            }
        }
        if let Some(asset) = load_web_asset_negotiated(WebApp::Challenge, asset_path, accept_enc) {
            let mut extra = sec_headers();
            let cc = if asset_path == "fp.js" {
                "public, max-age=300"
            } else {
                "no-cache"
            };
            extra.push(("Cache-Control".into(), cc.into()));
            extra.push(("Vary".into(), "Accept-Encoding".into()));
            // Every `/cdn-cgi/*` resource is gzip'd for clients that accept it: build-time
            // pre-compressed variants are used as-is, text assets are compressed on the spot.
            // Already-compressed binaries (png/ico) are never re-compressed.
            let (body, encoding) = match asset.encoding {
                Some(encoding) => (asset.bytes.into_owned(), Some(encoding)),
                None if is_compressible_mime(asset.mime) => {
                    maybe_gzip_body(asset.bytes.into_owned(), accept_enc)
                }
                None => (asset.bytes.into_owned(), None),
            };
            if let Some(encoding) = encoding {
                extra.push(("Content-Encoding".into(), encoding.into()));
            }
            return (
                GuardHttpResponse {
                    status: StatusCode::OK,
                    content_type: asset.mime,
                    body,
                    extra_headers: extra,
                    record_verify_offense: false,
                },
                None,
            );
        }

        (
            GuardHttpResponse {
                status: StatusCode::NOT_FOUND,
                content_type: "text/plain; charset=utf-8",
                body: b"not found".to_vec(),
                extra_headers: sec_headers(),
                record_verify_offense: false,
            },
            None,
        )
    }
}

/// Asset types worth gzip'ing on the fly (build-time variants cover release builds; this matters
/// for dev builds and for anything staged without a pre-compressed twin).
fn is_compressible_mime(mime: &str) -> bool {
    mime.starts_with("text/")
        || mime.contains("javascript")
        || mime.contains("json")
        || mime.contains("svg")
        || mime.contains("wasm")
}

/// Returns `true` for unambiguous offensive vulnerability scanners and exploit frameworks.
/// Legitimate non-browser HTTP clients (`curl`, `Go-http-client`, `okhttp`, `axios`, `python-requests`,
/// custom SDKs) are explicitly NOT matched here.
pub fn is_attack_scanner_ua(ua: &str) -> bool {
    let u = ua.trim().to_ascii_lowercase();
    if u.is_empty() {
        return false;
    }
    const SCANNERS: &[&str] = &[
        "sqlmap",
        "nikto",
        "nuclei",
        "acunetix",
        "nessus",
        "openvas",
        "masscan",
        "zgrab",
        "dirbuster",
        "gobuster",
        "ffuf",
        "wfuzz",
        "feroxbuster",
        "dirsearch",
        "wpscan",
        "havij",
        "commix",
        "xsstrike",
        "dalfox",
        "jaeles",
        "netsparker",
        "appscan",
        "qualys",
        "burpsuite",
        "zaproxy",
        "metasploit",
        "whatweb",
        "hydra",
        "medusa",
        "nmap scripting engine",
    ];
    SCANNERS.iter().any(|s| u.contains(s))
}

fn is_headless_ua(ua_l: &str) -> bool {
    ua_l.contains("headless")
        || ua_l.contains("phantomjs")
        || ua_l.contains("selenium")
        || ua_l.contains("playwright")
        || ua_l.contains("puppeteer")
        || ua_l.contains("webdriver")
}

/// Server-side suspicion score (0 = clean, 100 = clearly automated/abusive).
/// Defaults to non-browser-safe mode (`browser_only = false`) so APIs/CLIs/SDKs are not blindly blocked.
pub fn compute_suspicion_score(headers: &HeaderMap, tls: Option<&ClientHelloSignal>) -> u8 {
    compute_server_suspicion_score_for_mode(headers, tls, None, false)
}

/// Full server-side suspicion score combining TLS ClientHello, HTTP wire headers, and AbuseIPDB score
/// in default non-browser-safe mode (`browser_only = false`).
pub fn compute_server_suspicion_score(
    headers: &HeaderMap,
    tls: Option<&ClientHelloSignal>,
    abuse_score: Option<u8>,
) -> u8 {
    compute_server_suspicion_score_for_mode(headers, tls, abuse_score, false)
}

/// Full server-side suspicion score with explicit `browser_only` mode control:
/// - `browser_only = false` (default): Honest non-browser clients (APIs, CLIs, mobile apps, webhooks)
///   are NOT penalized for omitting browser headers. Only offensive scanners, headless UAs,
///   **browser impersonation contradictions** (claiming `Mozilla/5.0`/`Chrome` while missing browser
///   headers or contradicting TLS/Client-Hints), and AbuseIPDB scores contribute.
/// - `browser_only = true`: Strict pure-browser portal mode; CLI/library and non-Mozilla UAs are
///   also scored suspicious.
pub fn compute_server_suspicion_score_for_mode(
    headers: &HeaderMap,
    tls: Option<&ClientHelloSignal>,
    abuse_score: Option<u8>,
    browser_only: bool,
) -> u8 {
    let mut score: u32 = 0;

    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let ua_l = ua.to_ascii_lowercase();

    let is_scanner = is_attack_scanner_ua(ua);
    let is_headless = is_headless_ua(&ua_l);
    let is_cli_or_generic_bot = ua_l.contains("curl")
        || ua_l.contains("wget")
        || ua_l.contains("python")
        || ua_l.contains("scrapy")
        || ua_l.contains("go-http-client")
        || ua_l.contains("bot")
        || ua_l.contains("spider")
        || ua_l.contains("crawler")
        || ua_l.contains("libwww")
        || ua_l.contains("httpclient")
        || ua_l.contains("okhttp")
        || ua_l.contains("aiohttp")
        || ua_l.contains("httpx")
        || ua_l.contains("urllib")
        || ua_l.contains("axios")
        || ua_l.contains("node-fetch")
        || ua_l.contains("undici")
        || ua_l.contains("postman")
        || ua_l.contains("insomnia");

    let claims_browser = ua_l.contains("mozilla/") && !is_scanner && !is_cli_or_generic_bot;

    if is_scanner {
        score += 80;
    } else if is_headless {
        score += 60;
    } else if browser_only {
        if ua.is_empty() {
            score += 55;
        } else if is_cli_or_generic_bot {
            score += 50;
        } else if !ua_l.contains("mozilla/") {
            score += 35;
        }
    } else if ua.is_empty() {
        // Mild signal only in mixed mode so minimal health checks/probes aren't blindly rejected.
        score += 20;
    }

    // Browser-header checks apply ONLY when the client claims to be a browser OR in `browser_only` mode.
    if claims_browser || browser_only {
        let has_accept = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_accept {
            score += 15;
        }

        let has_accept_lang = headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_accept_lang {
            score += 25;
        }

        let has_sec_fetch = headers
            .get("sec-fetch-mode")
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !is_cli_or_generic_bot && !has_sec_fetch {
            // Real browsers on plain HTTP still stay at 25 (< 50), while spoofed Mozilla UAs
            // lacking Accept-Language cross the 50-point challenge threshold.
            score += 25;
        }
    }

    // Server-side Sec-Ch-Ua-Platform vs User-Agent OS contradiction check (always active: catches impersonation)
    if let Some(ch_plat) = headers
        .get("sec-ch-ua-platform")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_matches('"').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        let contradiction = (ua_l.contains("windows nt")
            && (ch_plat.contains("linux") || ch_plat.contains("mac")))
            || ((ua_l.contains("macintosh") || ua_l.contains("mac os x"))
                && !ua_l.contains("iphone")
                && !ua_l.contains("ipad")
                && (ch_plat.contains("win") || ch_plat.contains("linux")))
            || (ua_l.contains("linux")
                && !ua_l.contains("android")
                && (ch_plat.contains("win") || ch_plat.contains("mac")));
        if contradiction {
            score += 30;
        }
    }

    // Unforgeable TLS ClientHello / QUIC Initial consistency signals:
    // Applied when the client claims to be a browser (catching TLS-impersonating bots) or in `browser_only` mode.
    if let Some(sig) = tls {
        let is_quic_or_h3 = sig.alpn_h3 || sig.quic_version.is_some();
        if claims_browser || browser_only {
            if is_quic_or_h3 {
                // TLS 1.3 over QUIC only defines 3 standard cipher suites (0x1301..0x1303).
                if sig.cipher_count > 0 && sig.cipher_count < 2 {
                    score += 20;
                }
            } else if sig.cipher_count > 0 && sig.cipher_count < 4 {
                score += 20;
            }
            if !sig.has_alpn {
                score += 15;
            }
        }
        let claims_chromium = ua_l.contains("chrome/1") || ua_l.contains("edg/1");
        if claims_chromium {
            if sig.extension_count > 0 && !sig.has_grease && sig.extension_count < 8 {
                score += 15;
            }
            if sig.quic_version.is_some()
                && sig.quic_tp_count > 0
                && sig.quic_tp_count < 4
                && !sig.quic_has_grease_tp
            {
                score += 15;
            }
            if sig.has_alpn && !sig.alpn_h2 && !sig.alpn_h3 {
                score += 10;
            }
            let has_sec_ch_ua = headers
                .get("sec-ch-ua")
                .and_then(|v| v.to_str().ok())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !has_sec_ch_ua {
                score += 15;
            }
        }
    }

    // Server-side AbuseIPDB IP reputation contribution (always active for both browser & non-browser)
    if let Some(ab) = abuse_score {
        if ab >= 75 {
            score += 55;
        } else if ab >= 50 {
            score += 40;
        } else if ab >= 25 {
            score += 25;
        } else if ab >= 10 {
            score += 10;
        }
    }

    score.min(100) as u8
}

/// Exact canonical IP binding key (IPv4 `/32`, IPv6 `/128`) so LAN/NAT peers in the same `/24`
/// cannot share or replay challenge tokens or IP-bound clearance cookies.
fn client_ip_binding_key(ip: IpAddr) -> String {
    canonical_ip(ip).to_string()
}

/// Strict same-origin relative redirect sanitizer (blocks `//`, `/\`, `/cdn-cgi` loops,
/// backslashes, control chars, scheme URIs).
pub fn sanitize_redirect(raw: &str) -> String {
    if !raw.starts_with('/') {
        return "/".to_string();
    }
    if raw.len() >= 2 && matches!(raw.as_bytes()[1], b'/' | b'\\') {
        return "/".to_string();
    }
    if raw.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f) {
        return "/".to_string();
    }
    let path_only = raw.split(['?', '#']).next().unwrap_or(raw);
    if path_only.eq_ignore_ascii_case("/cdn-cgi")
        || path_only.to_ascii_lowercase().starts_with("/cdn-cgi/")
    {
        return "/".to_string();
    }
    match raw.parse::<http::Uri>() {
        Ok(uri) if uri.scheme().is_none() && uri.authority().is_none() => raw.to_string(),
        _ => "/".to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct ClientFingerprint {
    pub device_type: &'static str,
    pub browser_family: &'static str,
    pub os_family: &'static str,
    pub is_bot: bool,
    pub is_scanner: bool,
}

/// Classify client device, browser family, OS, and bot/scanner status from HTTP headers (server-side).
pub fn classify_client(headers: &HeaderMap) -> ClientFingerprint {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ua_l = ua.to_ascii_lowercase();
    let ch_mobile = headers
        .get("sec-ch-ua-mobile")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ch_plat = headers
        .get("sec-ch-ua-platform")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_scanner = is_attack_scanner_ua(ua);
    let is_bot = is_scanner
        || ua.is_empty()
        || ua_l.contains("bot")
        || ua_l.contains("spider")
        || ua_l.contains("crawler")
        || ua_l.contains("scrapy")
        || ua_l.contains("curl")
        || ua_l.contains("wget")
        || ua_l.contains("python-requests")
        || ua_l.contains("go-http-client")
        || is_headless_ua(&ua_l);

    let device_type = if is_scanner {
        "Scanner"
    } else if is_bot {
        if ua_l.contains("curl")
            || ua_l.contains("wget")
            || ua_l.contains("python")
            || ua_l.contains("go-http")
        {
            "API/CLI"
        } else {
            "Bot"
        }
    } else if ch_mobile == "?1"
        || ua_l.contains("iphone")
        || (ua_l.contains("android") && ua_l.contains("mobile"))
    {
        "Mobile"
    } else if ua_l.contains("ipad") || ua_l.contains("tablet") {
        "Tablet"
    } else {
        "Desktop"
    };

    let browser_family = if is_scanner {
        "Scanner"
    } else if ua_l.contains("edg/") || ua_l.contains("edge/") {
        "Edge"
    } else if ua_l.contains("opr/") || ua_l.contains("opera") {
        "Opera"
    } else if ua_l.contains("firefox/") {
        "Firefox"
    } else if ua_l.contains("chrome/") || ua_l.contains("crios/") {
        "Chrome"
    } else if ua_l.contains("safari/") {
        "Safari"
    } else if ua_l.contains("curl") || ua_l.contains("wget") || ua_l.contains("python") {
        "CLI/Script"
    } else if is_bot {
        "Bot"
    } else {
        "Other"
    };

    let os_family = if ch_plat.contains("windows") || ua_l.contains("windows") {
        "Windows"
    } else if ch_plat.contains("android") || ua_l.contains("android") {
        "Android"
    } else if ua_l.contains("iphone") || ua_l.contains("ipad") || ch_plat.contains("ios") {
        "iOS"
    } else if ch_plat.contains("mac") || ua_l.contains("mac os x") || ua_l.contains("macintosh") {
        "macOS"
    } else if ch_plat.contains("linux") || ua_l.contains("linux") {
        "Linux"
    } else {
        "Other"
    };

    ClientFingerprint {
        device_type,
        browser_family,
        os_family,
        is_bot,
        is_scanner,
    }
}

pub(crate) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_rate_limit_and_antibot_modes() {
        let engine = GuardEngine::new();
        let mut buckets = BTreeMap::new();
        buckets.insert(
            "api".into(),
            RateLimitBucket {
                capacity: 2.0,
                refill_per_sec: 0.1,
                per_ip: Some(true),
            },
        );
        let profile = GuardProfile {
            antibot: AntibotMode::Off,
            rate_limit_bucket: Some("api".into()),
            ..Default::default()
        };
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let headers = HeaderMap::new();
        assert!(matches!(
            engine.evaluate(
                &profile,
                &buckets,
                "sec",
                ip,
                "example.com",
                "/",
                &headers,
                None
            ),
            GuardDecision::Allow
        ));
        assert!(matches!(
            engine.evaluate(
                &profile,
                &buckets,
                "sec",
                ip,
                "example.com",
                "/",
                &headers,
                None
            ),
            GuardDecision::Allow
        ));
        assert!(engine.is_bucket_degraded(&profile, &buckets, ip).is_none());
        for hit in 1..=5 {
            match engine.evaluate(
                &profile,
                &buckets,
                "sec",
                ip,
                "example.com",
                "/",
                &headers,
                None,
            ) {
                GuardDecision::RateLimited {
                    show_error_page, ..
                } => {
                    assert_eq!(
                        show_error_page,
                        hit <= MAX_RATE_LIMIT_HTML_RESPONSES,
                        "hit {hit} show_error_page mismatch"
                    );
                    assert_eq!(
                        engine.is_bucket_degraded(&profile, &buckets, ip).is_some(),
                        hit >= MAX_RATE_LIMIT_HTML_RESPONSES,
                        "hit {hit} degraded state mismatch"
                    );
                }
                _ => panic!("expected RateLimited on hit {hit}"),
            }
        }
    }

    #[test]
    fn csp_allows_inline_scripts_only_for_custom_pages() {
        let custom = challenge_csp(true);
        assert!(custom.contains("script-src 'self' 'unsafe-inline'"), "{custom}");
        let builtin = challenge_csp(false);
        assert!(
            !builtin.contains("script-src 'self' 'unsafe-inline'"),
            "{builtin}"
        );
        assert!(builtin.contains("script-src 'self'"), "{builtin}");
        // The inlined built-in script must be allowed by hash, never by blanket inline scripts.
        if let Some(hash) = exposure_core::assets::embedded_page_script_hash("challenge") {
            assert!(builtin.contains(&format!("'{hash}'")), "{builtin}");
        }
    }

    #[test]
    fn custom_single_file_pow_page_replaces_builtin() {
        let engine = GuardEngine::new();
        let pow_html = format!("<html><body>Custom PoW {}</body></html>", "x".repeat(4096));
        let pages = ResolvedPages {
            error: None,
            pow: Some(pow_html.clone().into()),
        };
        let ip: IpAddr = "203.0.113.55".parse().unwrap();
        let headers = HeaderMap::new();

        let (html_resp, _) = engine.handle_cdn_cgi_with_pages(
            &Method::GET,
            "/cdn-cgi/",
            &[],
            &headers,
            "example.com",
            ip,
            true,
            false,
            None,
            None,
            "sec",
            3600,
            Some(&pages),
            false,
        );
        assert_eq!(html_resp.status, StatusCode::OK);
        assert_eq!(html_resp.content_type, "text/html; charset=utf-8");
        assert_eq!(html_resp.body, pow_html.as_bytes());

        // `/cdn-cgi/index.html` is the same page, and it is gzip'd for clients that accept it.
        let mut gz_headers = HeaderMap::new();
        gz_headers.insert(header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        let (gz_resp, _) = engine.handle_cdn_cgi_with_pages(
            &Method::GET,
            "/cdn-cgi/index.html",
            &[],
            &gz_headers,
            "example.com",
            ip,
            true,
            false,
            None,
            None,
            "sec",
            3600,
            Some(&pages),
            false,
        );
        assert_eq!(gz_resp.status, StatusCode::OK);
        assert_eq!(
            gz_resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                .map(|(_, v)| v.as_str()),
            Some("gzip")
        );
    }

    #[test]
    fn guard_pow_challenge_clearance_replay_and_redirect_sanitization() {
        assert_eq!(sanitize_redirect("/\\evil.example"), "/");
        assert_eq!(sanitize_redirect("//evil.example"), "/");
        assert_eq!(sanitize_redirect("/cdn-cgi/?redirect=%2F"), "/");
        assert_eq!(sanitize_redirect("/cdn-cgi"), "/");
        assert_eq!(sanitize_redirect("/ok?a=1"), "/ok?a=1");

        let engine = GuardEngine::new();
        let profile = GuardProfile {
            antibot: AntibotMode::Challenge,
            challenge_threshold: 40,
            reject_threshold: 95,
            pow_difficulty: 8,
            clearance_ttl_secs: 600,
            bind_ua: Some(true),
            bind_ip_prefix: Some(false),
            browser_only: Some(true),
            ..Default::default()
        };
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, "curl/8.0".parse().unwrap());
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());

        let dec = engine.evaluate(
            &profile,
            &BTreeMap::new(),
            "my-secret-key-for-testing-123456",
            ip,
            "example.com",
            "/hello",
            &headers,
            None,
        );
        assert!(matches!(dec, GuardDecision::ChallengeRedirect { .. }));

        let (ch, _) = engine.handle_cdn_cgi(
            &Method::GET,
            "/cdn-cgi/challenge",
            &[],
            &headers,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(ch.status, StatusCode::OK);
        let val: serde_json::Value = serde_json::from_slice(&ch.body).unwrap();
        let token = val["token"].as_str().unwrap().to_string();
        let diff = val["difficulty"].as_u64().unwrap() as u8;
        let mut nonce = 0u64;
        while !verify_pow_solution(&token, nonce, diff) {
            nonce += 1;
        }
        // Omitting client_fp when block_headless is true must be rejected!
        let missing_fp_body = serde_json::to_vec(&serde_json::json!({
            "token": token,
            "nonce": nonce,
            "signature": val["signature"],
            "expires_at": val["expires_at"],
            "difficulty": diff,
            "redirect": "/hello"
        }))
        .unwrap();
        let (no_fp_resp, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &missing_fp_body,
            &headers,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(no_fp_resp.status, StatusCode::FORBIDDEN);
        assert!(no_fp_resp.record_verify_offense);

        // Fresh challenge for full roundtrip with valid non-headless client_fp
        let (ch2, _) = engine.handle_cdn_cgi(
            &Method::GET,
            "/cdn-cgi/challenge",
            &[],
            &headers,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        let val: serde_json::Value = serde_json::from_slice(&ch2.body).unwrap();
        let token = val["token"].as_str().unwrap().to_string();
        let diff = val["difficulty"].as_u64().unwrap() as u8;
        let mut nonce = 0u64;
        while !verify_pow_solution(&token, nonce, diff) {
            nonce += 1;
        }
        let verify_body = serde_json::to_vec(&serde_json::json!({
            "token": token,
            "nonce": nonce,
            "signature": val["signature"],
            "expires_at": val["expires_at"],
            "difficulty": diff,
            "redirect": "/hello",
            "client_fp": {
                "webdriver": false,
                "platform": "Linux x86_64",
                "screen": "1920x1080x24",
                "tz": "UTC",
                "cores": 8,
                "canvas_hash": "a1b2c3d4"
            }
        }))
        .unwrap();

        // Cross-origin CSRF submission must return 403 WITHOUT marking verify offense!
        let mut csrf_hdrs = headers.clone();
        csrf_hdrs.insert("sec-fetch-site", "cross-site".parse().unwrap());
        let (csrf_resp, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &verify_body,
            &csrf_hdrs,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(csrf_resp.status, StatusCode::FORBIDDEN);
        assert!(!csrf_resp.record_verify_offense);

        // Cross-host submission must fail
        let (cross_host, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &verify_body,
            &headers,
            "other.example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(cross_host.status, StatusCode::FORBIDDEN);

        // Same /24 neighbor IP must NOT be allowed to submit this IP's challenge token!
        let neighbor_ip: IpAddr = "198.51.100.8".parse().unwrap();
        let (cross_ip, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &verify_body,
            &headers,
            "example.com",
            neighbor_ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(cross_ip.status, StatusCode::FORBIDDEN);

        // Legitimate submission succeeds and sets Secure flag on TLS
        let (ver, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &verify_body,
            &headers,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(ver.status, StatusCode::OK);
        let set_cookie = ver
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .clone();
        assert!(set_cookie.contains("; Secure"));

        // Cookie-less request after PoW MUST still be challenged (no IP+UA server-side bypass!)
        let dec_no_cookie = engine.evaluate(
            &profile,
            &BTreeMap::new(),
            "my-secret-key-for-testing-123456",
            ip,
            "example.com",
            "/hello",
            &headers,
            None,
        );
        assert!(matches!(
            dec_no_cookie,
            GuardDecision::ChallengeRedirect { .. }
        ));

        // Replaying the same solved challenge token must fail!
        let (replay, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/verify",
            &verify_body,
            &headers,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(replay.status, StatusCode::FORBIDDEN);

        // Passive JS FP beacon token mint, report, cookie verification, and replay rejection
        let mut browser_hdrs = HeaderMap::new();
        browser_hdrs.insert(
            header::USER_AGENT,
            "Mozilla/5.0 Chrome/130".parse().unwrap(),
        );
        browser_hdrs.insert(header::ACCEPT, "text/html".parse().unwrap());
        browser_hdrs.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        browser_hdrs.insert("sec-fetch-site", "same-origin".parse().unwrap());
        browser_hdrs.insert("sec-fetch-dest", "document".parse().unwrap());
        assert!(engine.should_inject_fp_beacon(
            &Method::GET,
            false,
            ip,
            "example.com",
            &browser_hdrs,
            "my-secret-key-for-testing-123456",
            Some(&profile),
            true,
            None,
        ));
        let fp_tok = engine.mint_fp_token(
            "my-secret-key-for-testing-123456",
            "example.com",
            ip,
            &browser_hdrs,
            "web@default",
        );
        let fp_body = serde_json::to_vec(&serde_json::json!({
            "token": fp_tok,
            "fp": {
                "webdriver": false,
                "webgl": "ANGLE (Apple M2)",
                "platform": "MacIntel",
                "screen": "1440x900x24",
                "tz": "Asia/Shanghai",
                "lang": "zh-CN",
                "cores": 8,
                "mem": 8,
                "touch": 0,
                "canvas_hash": "deadbeef"
            }
        }))
        .unwrap();
        let (fp_resp, fp_sub) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/fp-report",
            &fp_body,
            &browser_hdrs,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(fp_resp.status, StatusCode::NO_CONTENT);
        assert!(fp_sub.is_some());
        // Passive FP report MUST NOT bypass an `antibot: always` route!
        let strict_profile = GuardProfile {
            antibot: AntibotMode::Always,
            ..Default::default()
        };
        let dec_after_beacon = engine.evaluate(
            &strict_profile,
            &BTreeMap::new(),
            "my-secret-key-for-testing-123456",
            ip,
            "example.com",
            "/admin",
            &browser_hdrs,
            None,
        );
        assert!(matches!(
            dec_after_beacon,
            GuardDecision::ChallengeRedirect { .. }
        ));
        // Replay must be rejected
        let (fp_replay, _) = engine.handle_cdn_cgi(
            &Method::POST,
            "/cdn-cgi/fp-report",
            &fp_body,
            &browser_hdrs,
            "example.com",
            ip,
            true,
            None,
            Some(&profile),
            "my-secret-key-for-testing-123456",
            3600,
        );
        assert_eq!(fp_replay.status, StatusCode::FORBIDDEN);

        let cookie_pair = set_cookie.split(';').next().unwrap();
        // Also test HTTP/2 multi-Cookie header support
        headers.append(header::COOKIE, "other=1".parse().unwrap());
        headers.append(header::COOKIE, cookie_pair.parse().unwrap());

        let dec2 = engine.evaluate(
            &profile,
            &BTreeMap::new(),
            "my-secret-key-for-testing-123456",
            ip,
            "example.com",
            "/hello",
            &headers,
            None,
        );
        assert!(matches!(dec2, GuardDecision::Allow));
    }

    #[test]
    fn guard_pentest_hardening_exact_ip_headless_adaptive_pow_and_retry_after() {
        let engine = GuardEngine::new();
        let secret = "my-secret-key-for-testing-123456";
        let profile = GuardProfile {
            antibot: AntibotMode::Always,
            pow_difficulty: 8,
            ..Default::default() // defaults: bind_ip_prefix=true (/32), block_headless=true
        };
        let ip1: IpAddr = "172.16.36.36".parse().unwrap();
        let ip2_same_24: IpAddr = "172.16.36.37".parse().unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        hdrs.insert(header::ACCEPT, "text/html".parse().unwrap());
        hdrs.insert(header::ACCEPT_LANGUAGE, "en-US".parse().unwrap());
        hdrs.insert("sec-fetch-mode", "navigate".parse().unwrap());
        hdrs.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());

        let solve = |ip: IpAddr, fp: serde_json::Value| {
            let (ch, _) = engine.handle_cdn_cgi(
                &Method::GET,
                "/cdn-cgi/challenge",
                &[],
                &hdrs,
                "app.local",
                ip,
                true,
                None,
                Some(&profile),
                secret,
                3600,
            );
            assert_eq!(ch.status, StatusCode::OK);
            let val: serde_json::Value = serde_json::from_slice(&ch.body).unwrap();
            let token = val["token"].as_str().unwrap().to_string();
            let diff = val["difficulty"].as_u64().unwrap() as u8;
            let mut nonce = 0u64;
            while !verify_pow_solution(&token, nonce, diff) {
                nonce += 1;
            }
            let body = serde_json::to_vec(&serde_json::json!({
                "token": token,
                "nonce": nonce,
                "signature": val["signature"],
                "expires_at": val["expires_at"],
                "difficulty": diff,
                "client_fp": fp,
            }))
            .unwrap();
            (
                diff,
                engine.handle_cdn_cgi(
                    &Method::POST,
                    "/cdn-cgi/verify",
                    &body,
                    &hdrs,
                    "app.local",
                    ip,
                    true,
                    None,
                    Some(&profile),
                    secret,
                    3600,
                ),
            )
        };

        // 1. Headless / tampered fingerprints MUST be rejected by default (F2)
        let (_, (r_wd, _)) = solve(
            ip1,
            serde_json::json!({
                "webdriver": true, "platform": "Win32", "screen": "1920x1080x24",
                "tz": "UTC", "cores": 8, "canvas_hash": "deadbeef"
            }),
        );
        assert_eq!(r_wd.status, StatusCode::FORBIDDEN);

        let (_, (r_os, _)) = solve(
            ip1,
            serde_json::json!({
                "webdriver": false, "platform": "Linux x86_64", "screen": "1920x1080x24",
                "tz": "UTC", "cores": 8, "canvas_hash": "deadbeef"
            }),
        );
        assert_eq!(r_os.status, StatusCode::FORBIDDEN);

        let (_, (r_canvas, _)) = solve(
            ip1,
            serde_json::json!({
                "webdriver": false, "platform": "Win32", "screen": "1920x1080x24",
                "tz": "UTC", "cores": 8, "canvas_hash": "abc"
            }),
        );
        assert_eq!(r_canvas.status, StatusCode::FORBIDDEN);

        // 2. Adaptive PoW difficulty MUST have escalated after failures & repeated requests (F2)
        let (escalated_diff, (r_ok, _)) = solve(
            ip1,
            serde_json::json!({
                "webdriver": false, "platform": "Win32", "screen": "1920x1080x24",
                "tz": "UTC", "cores": 8, "canvas_hash": "a1b2c3d4"
            }),
        );
        assert!(
            escalated_diff > profile.pow_difficulty,
            "expected adaptive difficulty > {}, got {}",
            profile.pow_difficulty,
            escalated_diff
        );
        assert_eq!(r_ok.status, StatusCode::OK);
        let cookie_pair = r_ok
            .extra_headers
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 3. Exact /32 IP binding: works for ip1 WITH cookie, rejected for ip1 WITHOUT cookie, rejected for ip2 in same /24 even WITH cookie! (F1)
        let mut with_cookie = hdrs.clone();
        with_cookie.insert(header::COOKIE, cookie_pair.parse().unwrap());
        assert!(matches!(
            engine.evaluate(
                &profile,
                &BTreeMap::new(),
                secret,
                ip1,
                "app.local",
                "/",
                &with_cookie,
                None
            ),
            GuardDecision::Allow
        ));
        assert!(matches!(
            engine.evaluate(
                &profile,
                &BTreeMap::new(),
                secret,
                ip1,
                "app.local",
                "/",
                &hdrs,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));
        assert!(matches!(
            engine.evaluate(
                &profile,
                &BTreeMap::new(),
                secret,
                ip2_same_24,
                "app.local",
                "/",
                &with_cookie,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));

        // 4. Isolated /cdn-cgi/challenge rate limiter returns 429 + Retry-After for abusive IP while not blocking other IPs (F4)
        let flood_ip: IpAddr = "172.16.36.99".parse().unwrap();
        let mut got_429 = false;
        for _ in 0..40 {
            let (resp, _) = engine.handle_cdn_cgi(
                &Method::GET,
                "/cdn-cgi/challenge",
                &[],
                &hdrs,
                "app.local",
                flood_ip,
                true,
                None,
                Some(&profile),
                secret,
                3600,
            );
            if resp.status == StatusCode::TOO_MANY_REQUESTS {
                assert!(
                    resp.extra_headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("retry-after")),
                    "429 must include Retry-After header"
                );
                got_429 = true;
                break;
            }
        }
        assert!(got_429, "expected /cdn-cgi/challenge burst to trigger 429");
        // Different IP is completely unaffected
        let (other_ok, _) = engine.handle_cdn_cgi(
            &Method::GET,
            "/cdn-cgi/challenge",
            &[],
            &hdrs,
            "app.local",
            ip2_same_24,
            true,
            None,
            Some(&profile),
            secret,
            3600,
        );
        assert_eq!(other_ok.status, StatusCode::OK);
    }

    #[test]
    fn guard_always_mode_challenges_normal_browser() {
        let engine = GuardEngine::new();
        let profile = GuardProfile {
            antibot: AntibotMode::Always,
            challenge_threshold: 50,
            reject_threshold: 85,
            pow_difficulty: 8,
            ..Default::default()
        };
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let mut browser_headers = HeaderMap::new();
        browser_headers.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        browser_headers.insert(header::ACCEPT, "text/html".parse().unwrap());
        browser_headers.insert(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9".parse().unwrap());
        browser_headers.insert("sec-fetch-mode", "navigate".parse().unwrap());

        assert_eq!(compute_suspicion_score(&browser_headers, None), 0);
        let dec = engine.evaluate(
            &profile,
            &BTreeMap::new(),
            "my-secret",
            ip,
            "example.com",
            "/app",
            &browser_headers,
            None,
        );
        assert!(matches!(dec, GuardDecision::ChallengeRedirect { .. }));
    }

    #[test]
    fn guard_blocks_poc_accept_and_custom_ua_bypasses() {
        let engine = GuardEngine::new();
        let default_profile = GuardProfile {
            antibot: AntibotMode::Challenge,
            challenge_threshold: 50,
            reject_threshold: 85,
            ..Default::default() // browser_only = false (non-browser-safe!)
        };
        let strict_profile = GuardProfile {
            browser_only: Some(true),
            ..default_profile.clone()
        };
        let ip: IpAddr = "172.16.36.36".parse().unwrap();

        // 1. Browser impersonation (Mozilla UA + Accept: */*, no Accept-Language, no Sec-Fetch-Mode)
        //    MUST be challenged even in default mixed mode!
        let mut poc_accept = HeaderMap::new();
        poc_accept.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0 Safari/537.36 poc"
                .parse()
                .unwrap(),
        );
        poc_accept.insert(header::ACCEPT, "*/*".parse().unwrap());
        assert!(compute_suspicion_score(&poc_accept, None) >= 50);
        assert!(matches!(
            engine.evaluate(
                &default_profile,
                &BTreeMap::new(),
                "sec",
                ip,
                "app.local",
                "/index.html",
                &poc_accept,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));

        // 2. Empty Accept header on spoofed browser UA must NOT count as valid Accept
        let mut poc_empty_accept = poc_accept.clone();
        poc_empty_accept.insert(header::ACCEPT, "".parse().unwrap());
        assert!(compute_suspicion_score(&poc_empty_accept, None) >= 65);

        // 3. Honest non-browser clients (APIs, CLIs, mobile SDKs) MUST NOT be blindly blocked in default mode!
        for api_ua in [
            "curl/8.5.0",
            "Go-http-client/2.0",
            "okhttp/4.12.0",
            "MyServiceSDK/1.0",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::USER_AGENT, api_ua.parse().unwrap());
            h.insert(header::ACCEPT, "application/json".parse().unwrap());
            assert_eq!(
                compute_suspicion_score(&h, None),
                0,
                "honest non-browser `{api_ua}` must score 0"
            );
            assert!(matches!(
                engine.evaluate(
                    &default_profile,
                    &BTreeMap::new(),
                    "sec",
                    ip,
                    "api.local",
                    "/v1/items",
                    &h,
                    None
                ),
                GuardDecision::Allow
            ));
        }

        // 3b. Offensive attack scanners MUST still score high even in default non-browser-safe mode!
        for scanner_ua in [
            "sqlmap/1.8.2",
            "Nikto/2.1.6",
            "Nuclei - Open-source project",
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::USER_AGENT, scanner_ua.parse().unwrap());
            assert!(classify_client(&h).is_scanner);
            assert!(compute_suspicion_score(&h, None) >= 80);
            assert!(!matches!(
                engine.evaluate(
                    &default_profile,
                    &BTreeMap::new(),
                    "sec",
                    ip,
                    "api.local",
                    "/v1/items",
                    &h,
                    None
                ),
                GuardDecision::Allow
            ));
        }

        // 3c. Explicit `browser_only: true` routes STILL block non-Mozilla / custom UAs!
        for custom_ua in ["notnginx-123", "Xkube-probeXX", "ZabbixX", "abc"] {
            let mut h = HeaderMap::new();
            h.insert(header::USER_AGENT, custom_ua.parse().unwrap());
            assert!(compute_server_suspicion_score_for_mode(&h, None, None, true) >= 85);
            assert!(!matches!(
                engine.evaluate(
                    &strict_profile,
                    &BTreeMap::new(),
                    "sec",
                    ip,
                    "app.local",
                    "/index.html",
                    &h,
                    None
                ),
                GuardDecision::Allow
            ));
            // Even with Accept + Accept-Language, missing Sec-Fetch-Mode + non-Mozilla UA still >= 50
            h.insert(header::ACCEPT, "*/*".parse().unwrap());
            h.insert(header::ACCEPT_LANGUAGE, "en-US".parse().unwrap());
            assert!(compute_server_suspicion_score_for_mode(&h, None, None, true) >= 50);
            assert!(!matches!(
                engine.evaluate(
                    &strict_profile,
                    &BTreeMap::new(),
                    "sec",
                    ip,
                    "app.local",
                    "/index.html",
                    &h,
                    None
                ),
                GuardDecision::Allow
            ));
        }

        // 4. Genuine browser on plain HTTP (Mozilla + Accept + Accept-Language, no Sec-Fetch-Mode) still passes challenge mode
        let mut real_http_browser = HeaderMap::new();
        real_http_browser.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        real_http_browser.insert(
            header::ACCEPT,
            "text/html,application/xhtml+xml".parse().unwrap(),
        );
        real_http_browser.insert(header::ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9".parse().unwrap());
        assert!(compute_suspicion_score(&real_http_browser, None) < 50);
        assert!(matches!(
            engine.evaluate(
                &default_profile,
                &BTreeMap::new(),
                "sec",
                ip,
                "app.local",
                "/index.html",
                &real_http_browser,
                None
            ),
            GuardDecision::Allow
        ));
    }

    #[test]
    fn server_first_scoring_weighs_tls_grease_sec_ch_ua_and_abuseipdb() {
        let mut h = HeaderMap::new();
        h.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        h.insert(
            header::ACCEPT,
            "text/html,application/xhtml+xml".parse().unwrap(),
        );
        h.insert(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9".parse().unwrap());
        h.insert("sec-fetch-mode", "navigate".parse().unwrap());
        h.insert("sec-ch-ua", "\"Chromium\";v=\"130\"".parse().unwrap());
        h.insert("sec-ch-ua-platform", "\"Windows\"".parse().unwrap());

        let genuine_tls = crate::tls::ClientHelloSignal {
            sni: Some("app.example.com".into()),
            tls_version: 0x0303,
            cipher_count: 16,
            extension_count: 14,
            has_alpn: true,
            alpn_h2: true,
            alpn_h3: false,
            has_grease: true,
            supported_groups_count: 4,
            fingerprint: Some("deadbeef".into()),
            ..Default::default()
        };
        let clean_score = compute_server_suspicion_score(&h, Some(&genuine_tls), Some(0));
        assert!(
            clean_score < 20,
            "genuine browser TLS + clean IP scored {clean_score}"
        );

        // Impersonated TLS without GREASE/ALPN h2 + contradictory Sec-Ch-Ua-Platform + high AbuseIPDB score
        let fake_tls = crate::tls::ClientHelloSignal {
            sni: Some("app.example.com".into()),
            tls_version: 0x0303,
            cipher_count: 3,
            extension_count: 4,
            has_alpn: false,
            alpn_h2: false,
            alpn_h3: false,
            has_grease: false,
            supported_groups_count: 1,
            fingerprint: Some("cafebabe".into()),
            ..Default::default()
        };
        let mut spoof_h = h.clone();
        spoof_h.insert("sec-ch-ua-platform", "\"Linux\"".parse().unwrap());
        let high_score = compute_server_suspicion_score(&spoof_h, Some(&fake_tls), Some(85));
        assert!(
            high_score >= 70,
            "spoofed TLS + AbuseIPDB 85 scored only {high_score}"
        );
    }

    #[test]
    fn h3_quic_scoring_does_not_penalize_three_tls13_ciphers_and_flags_minimal_quic_bot() {
        let mut h = HeaderMap::new();
        h.insert(
            header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
                .parse()
                .unwrap(),
        );
        h.insert(
            header::ACCEPT,
            "text/html,application/xhtml+xml".parse().unwrap(),
        );
        h.insert(header::ACCEPT_LANGUAGE, "en-US,en;q=0.9".parse().unwrap());
        h.insert("sec-fetch-mode", "navigate".parse().unwrap());
        h.insert("sec-ch-ua", "\"Chromium\";v=\"130\"".parse().unwrap());
        h.insert("sec-ch-ua-platform", "\"Windows\"".parse().unwrap());

        // Real Chrome/Firefox over QUIC/H3 only advertises the 3 standard TLS 1.3 cipher suites.
        let genuine_h3 = crate::tls::ClientHelloSignal {
            sni: Some("app.example.com".into()),
            tls_version: 0x0304,
            cipher_count: 3,
            extension_count: 14,
            has_alpn: true,
            alpn_h2: false,
            alpn_h3: true,
            has_grease: true,
            supported_groups_count: 4,
            fingerprint: Some("deadbeefh3".into()),
            quic_version: Some(0x0000_0001),
            quic_fingerprint: Some("q1_abcdef123456".into()),
            quic_tp_count: 9,
            quic_has_grease_tp: true,
        };
        assert_eq!(
            compute_server_suspicion_score(&h, Some(&genuine_h3), Some(0)),
            0,
            "genuine H3 Chrome with 3 TLS 1.3 ciphers must score 0"
        );

        // Minimal QUIC bot impersonating Chrome/130 without QUIC GREASE TPs and tiny TP count.
        let bot_h3 = crate::tls::ClientHelloSignal {
            sni: Some("app.example.com".into()),
            tls_version: 0x0304,
            cipher_count: 1,
            extension_count: 6,
            has_alpn: true,
            alpn_h2: false,
            alpn_h3: true,
            has_grease: false,
            supported_groups_count: 2,
            fingerprint: Some("botbeefh3".into()),
            quic_version: Some(0x0000_0001),
            quic_fingerprint: Some("q1_000000111111".into()),
            quic_tp_count: 3,
            quic_has_grease_tp: false,
        };
        let bot_score = compute_server_suspicion_score(&h, Some(&bot_h3), Some(0));
        assert!(
            bot_score >= 50,
            "minimal QUIC bot impersonating Chrome should cross challenge threshold, got {bot_score}"
        );
    }

    #[test]
    fn clearance_capability_cross_path_rules_and_downgrade_checks() {
        let engine = GuardEngine::new();
        let secret = "my-secret-key-for-testing-123456";
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        let mut base_hdrs = HeaderMap::new();
        base_hdrs.insert(header::USER_AGENT, "Mozilla/5.0 Chrome/130".parse().unwrap());
        base_hdrs.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());

        let solve_with_profile = |profile: &GuardProfile, with_fp: bool| -> String {
            let (ch, _) = engine.handle_cdn_cgi(
                &Method::GET,
                "/cdn-cgi/challenge",
                &[],
                &base_hdrs,
                "example.com",
                ip,
                true,
                None,
                Some(profile),
                secret,
                3600,
            );
            assert_eq!(ch.status, StatusCode::OK);
            let val: serde_json::Value = serde_json::from_slice(&ch.body).unwrap();
            let token = val["token"].as_str().unwrap().to_string();
            let diff = val["difficulty"].as_u64().unwrap() as u8;
            let mut nonce = 0u64;
            while !verify_pow_solution(&token, nonce, diff) {
                nonce += 1;
            }
            let mut payload = serde_json::json!({
                "token": token,
                "nonce": nonce,
                "signature": val["signature"],
                "expires_at": val["expires_at"],
                "difficulty": diff,
                "redirect": "/",
            });
            if with_fp {
                payload["client_fp"] = serde_json::json!({
                    "webdriver": false,
                    "platform": "Linux x86_64",
                    "screen": "1920x1080x24",
                    "tz": "UTC",
                    "cores": 8,
                    "canvas_hash": "a1b2c3d4"
                });
            }
            let body = serde_json::to_vec(&payload).unwrap();
            let (ver, _) = engine.handle_cdn_cgi(
                &Method::POST,
                "/cdn-cgi/verify",
                &body,
                &base_hdrs,
                "example.com",
                ip,
                true,
                None,
                Some(profile),
                secret,
                3600,
            );
            assert_eq!(ver.status, StatusCode::OK);
            let sc = ver
                .extra_headers
                .iter()
                .find(|(k, _)| k == "Set-Cookie")
                .unwrap()
                .1
                .clone();
            sc.split(';').next().unwrap().to_string()
        };

        let strict_always = GuardProfile {
            antibot: AntibotMode::Always,
            pow_difficulty: 10,
            clearance_ttl_secs: 600,
            bind_ua: Some(true),
            bind_ip_prefix: Some(true),
            block_headless: Some(true),
            require_client_fp: Some(true),
            ..Default::default()
        };
        let relaxed_sibling = GuardProfile {
            antibot: AntibotMode::Challenge,
            pow_difficulty: 8,
            clearance_ttl_secs: 600,
            bind_ua: Some(true),
            bind_ip_prefix: Some(true),
            block_headless: Some(true),
            require_client_fp: Some(false),
            browser_only: Some(true),
            ..Default::default()
        };
        let very_strict = GuardProfile {
            antibot: AntibotMode::Always,
            pow_difficulty: 12,
            clearance_ttl_secs: 600,
            bind_ua: Some(true),
            bind_ip_prefix: Some(true),
            block_headless: Some(true),
            ..Default::default()
        };

        // 1. Clearance solved at 10 bits (Always + FP) is accepted on sibling 8-bit Challenge path
        let cookie_10 = solve_with_profile(&strict_always, true);
        let mut h_with_10 = base_hdrs.clone();
        h_with_10.insert(header::COOKIE, cookie_10.parse().unwrap());
        assert!(matches!(
            engine.evaluate(
                &relaxed_sibling,
                &BTreeMap::new(),
                secret,
                ip,
                "example.com",
                "/api/v1",
                &h_with_10,
                None
            ),
            GuardDecision::Allow
        ));

        // 2. Clearance solved at 10 bits is rejected by a stricter 12-bit path
        assert!(matches!(
            engine.evaluate(
                &very_strict,
                &BTreeMap::new(),
                secret,
                ip,
                "example.com",
                "/admin",
                &h_with_10,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));

        // 3. Clearance minted with block_headless=false & no client_fp is rejected when
        //    block_headless=true or require_client_fp=true
        let no_fp_profile = GuardProfile {
            antibot: AntibotMode::Always,
            pow_difficulty: 8,
            clearance_ttl_secs: 600,
            block_headless: Some(false),
            require_client_fp: Some(false),
            ..Default::default()
        };
        let cookie_no_fp = solve_with_profile(&no_fp_profile, false);
        let mut h_no_fp = base_hdrs.clone();
        h_no_fp.insert(header::COOKIE, cookie_no_fp.parse().unwrap());
        assert!(matches!(
            engine.evaluate(
                &relaxed_sibling,
                &BTreeMap::new(),
                secret,
                ip,
                "example.com",
                "/sub",
                &h_no_fp,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));
        let require_fp_only = GuardProfile {
            antibot: AntibotMode::Challenge,
            pow_difficulty: 8,
            block_headless: Some(false),
            require_client_fp: Some(true),
            ..Default::default()
        };
        assert!(matches!(
            engine.evaluate(
                &require_fp_only,
                &BTreeMap::new(),
                secret,
                ip,
                "example.com",
                "/sub",
                &h_no_fp,
                None
            ),
            GuardDecision::ChallengeRedirect { .. }
        ));
    }
}
