use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use exposure_core::config::RateLimitBucket;
use exposure_core::routing::canonical_ip;

use crate::ban::evict_half;

pub(crate) const MAX_RATE_LIMIT_BUCKETS: usize = 100_000;
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(600);
pub(crate) const MAX_RATE_LIMIT_HTML_RESPONSES: u32 = 3;

pub(crate) struct TokenBucketState {
    tokens: f64,
    last_refill: Instant,
    blocked_hits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    RateLimited {
        retry_after_secs: u64,
        show_error_page: bool,
    },
}

/// Bounded named token-bucket rate limiter (429 + Retry-After, with degraded fast-reject mode).
pub struct RateLimiter {
    buckets: DashMap<(String, String), TokenBucketState>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    /// Consume 1 token from the named rate-limit bucket for `client_ip` (or global `"*"`).
    pub fn check(
        &self,
        bucket_name: &str,
        bucket_def: &RateLimitBucket,
        client_ip: IpAddr,
    ) -> RateLimitDecision {
        match self.consume_token(bucket_name, bucket_def, client_ip) {
            Ok(()) => RateLimitDecision::Allow,
            Err((retry_after_secs, show_error_page)) => RateLimitDecision::RateLimited {
                retry_after_secs,
                show_error_page,
            },
        }
    }

    /// Check without consuming tokens whether this client's rate-limit bucket has already
    /// entered degraded mode (`blocked_hits >= MAX_RATE_LIMIT_HTML_RESPONSES` while still
    /// depleted). Used on `/cdn-cgi/*` so legitimate PoW users and initial un-degraded
    /// requests are never disrupted, while active flooders are blocked everywhere.
    pub fn is_bucket_degraded(
        &self,
        bucket_name: &str,
        bucket_def: &RateLimitBucket,
        client_ip: IpAddr,
    ) -> Option<u64> {
        let key = (
            bucket_name.to_string(),
            if bucket_def.effective_per_ip() {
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
        let effective_tokens =
            (entry.tokens + elapsed * bucket_def.refill_per_sec).min(bucket_def.capacity);
        if effective_tokens >= 1.0 {
            return None;
        }
        let needed = 1.0 - effective_tokens;
        let wait = if bucket_def.refill_per_sec > 0.0 {
            (needed / bucket_def.refill_per_sec).ceil().max(1.0) as u64
        } else {
            60
        };
        Some(wait)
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
}

/// Shared bounded per-IP token bucket helper used by `/cdn-cgi/*` self-protection limiters.
pub(crate) fn consume_per_ip_limiter(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_degrades_after_repeated_hits_and_respects_per_ip_scope() {
        let limiter = RateLimiter::new();
        let per_ip_bucket = RateLimitBucket {
            capacity: 2.0,
            refill_per_sec: 0.1,
            per_ip: Some(true),
        };
        let ip1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip2: IpAddr = "203.0.113.11".parse().unwrap();

        assert_eq!(
            limiter.check("api", &per_ip_bucket, ip1),
            RateLimitDecision::Allow
        );
        assert_eq!(
            limiter.check("api", &per_ip_bucket, ip1),
            RateLimitDecision::Allow
        );
        assert!(
            limiter
                .is_bucket_degraded("api", &per_ip_bucket, ip1)
                .is_none()
        );

        for hit in 1..=5 {
            match limiter.check("api", &per_ip_bucket, ip1) {
                RateLimitDecision::RateLimited {
                    show_error_page, ..
                } => {
                    assert_eq!(
                        show_error_page,
                        hit <= MAX_RATE_LIMIT_HTML_RESPONSES,
                        "hit {hit} show_error_page mismatch"
                    );
                    assert_eq!(
                        limiter
                            .is_bucket_degraded("api", &per_ip_bucket, ip1)
                            .is_some(),
                        hit >= MAX_RATE_LIMIT_HTML_RESPONSES,
                        "hit {hit} degraded state mismatch"
                    );
                }
                _ => panic!("expected RateLimited on hit {hit}"),
            }
        }

        // Another IP has its own bucket
        assert_eq!(
            limiter.check("api", &per_ip_bucket, ip2),
            RateLimitDecision::Allow
        );

        // Global bucket (`per_ip: false`) shares quota across IPs
        let global_bucket = RateLimitBucket {
            capacity: 1.0,
            refill_per_sec: 0.1,
            per_ip: Some(false),
        };
        assert_eq!(
            limiter.check("global", &global_bucket, ip1),
            RateLimitDecision::Allow
        );
        assert!(matches!(
            limiter.check("global", &global_bucket, ip2),
            RateLimitDecision::RateLimited { .. }
        ));
    }
}
