use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use exposure_core::config::{
    AbuseIpDbConfig, AntibotMode, AntibotProfile, AutoBanConfig, CertOrderConfig, CrsUpdateConfig,
    CustomPagesConfig, DomainLineRecordType, EgressConfig, EgressDefaults, EgressServiceConfig,
    EvilpotNodeConfig, GeoIpConfig, GeoPolicyConfig, GuardDefaults, GuardProfile, IngressConfig,
    IngressDefaults, IngressRule, LinkListenConfig, LinkListenerDefaults, LinkMode, LoggerConfig,
    MaintainerRetentionConfig, NodeCacheConfig, NodeConfig, PeerConfig, ProbeConfig,
    RateLimitBucket, RelayConfig, RelayRule, RuleMatch, ServiceIngressMode, ServiceRoutingMode,
    TopologySpec, TrustedMaintainer, TrustedOrigin, TunnelDirection, WafConfig, WafMode,
    resolve_domain_binding,
};
use exposure_core::crs::WafRuleDescriptor;
use exposure_core::crypto::{is_weak_secret, validate_dns_domain, validate_identifier};
use exposure_core::geoip::is_valid_region_token;
use exposure_core::routing::{canonical_ip, is_public_routable_ip};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const MAX_HOP_PATH_LEN: usize = 16;
/// Custom pages are node-local file paths, not documents.
const MAX_PAGE_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRouteTrace {
    pub ingress: String,
    #[serde(default)]
    pub rule_name: Option<String>,
    pub service_tag: String,
    pub hops: Vec<String>,
    #[serde(default)]
    pub backend: Option<String>,
    pub valid: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileReport {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub compiled_nodes: Vec<String>,
    #[serde(default)]
    pub paths: Vec<ServiceRouteTrace>,
}

fn endpoint_scheme(raw: &str) -> String {
    match raw.trim().split_once("://") {
        Some((s, _)) => s.to_ascii_lowercase(),
        None => "tcp".to_string(),
    }
}

fn validate_transport_address(
    raw: &str,
    label: &str,
    allow_bind_wildcard: bool,
    errors: &mut Vec<String>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        errors.push(format!("{label} has empty endpoint"));
        return;
    }
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((s, r)) => {
            let lower = s.to_ascii_lowercase();
            if !matches!(
                lower.as_str(),
                "tcp" | "tls" | "quic" | "ws" | "wss" | "h2c" | "h2" | "unix"
            ) {
                errors.push(format!(
                    "{label} uses unsupported transport scheme '{s}' in '{raw}' (supported: tcp, tls, quic, ws, wss, h2c, h2, unix)"
                ));
                return;
            }
            (lower, r)
        }
        None => ("tcp".to_string(), trimmed),
    };
    let main_part = rest.split_once('?').map(|(m, _)| m).unwrap_or(rest);
    if scheme == "unix" {
        if main_part.trim().is_empty() {
            errors.push(format!(
                "{label} has invalid unix endpoint '{raw}' (expected unix:///path/to/socket.sock)"
            ));
        }
        return;
    }
    let authority = if matches!(scheme.as_str(), "ws" | "wss" | "h2c" | "h2") {
        main_part.split_once('/').map(|(a, _)| a).unwrap_or(main_part)
    } else {
        main_part.trim_end_matches('/')
    };
    match authority.rsplit_once(':') {
        Some((host, port_str))
            if !host.is_empty() && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false) =>
        {
            if !allow_bind_wildcard {
                let clean = host
                    .trim_matches(|c| c == '[' || c == ']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let is_local_name = clean == "localhost" || clean.ends_with(".localhost");
                let is_local_ip = clean
                    .parse::<IpAddr>()
                    .map(|ip| {
                        let c = canonical_ip(ip);
                        c.is_loopback() || c.is_unspecified()
                    })
                    .unwrap_or(false);
                if is_local_name || is_local_ip {
                    errors.push(format!(
                        "{label} uses local/wildcard endpoint '{raw}' — specify a reachable LAN/WAN IP"
                    ));
                }
            }
        }
        _ => {
            errors.push(format!(
                "{label} has invalid endpoint '{raw}' (expected [scheme://]host:port[/path])"
            ));
        }
    }
}

fn validate_endpoint_address(raw: &str, label: &str, errors: &mut Vec<String>) {
    validate_transport_address(raw, label, false, errors);
}

fn validate_cidr_list(cidrs: &[String], label: &str, errors: &mut Vec<String>) {
    for raw in cidrs {
        let s = raw.trim();
        if s.parse::<IpNet>().is_err() && s.parse::<IpAddr>().is_err() {
            errors.push(format!("{label} contains invalid CIDR/IP '{raw}'"));
        }
    }
}

fn resolve_link_listener(ll: &LinkListenConfig, defs: &LinkListenerDefaults) -> LinkListenConfig {
    LinkListenConfig {
        listen_addr: ll.listen_addr.clone(),
        allow_on_demand: Some(ll.allow_on_demand.unwrap_or(defs.allow_on_demand)),
        allow_tunnel: Some(ll.allow_tunnel.unwrap_or(defs.allow_tunnel)),
        allow_bootstrap: Some(ll.allow_bootstrap.unwrap_or(defs.allow_bootstrap)),
    }
}

fn opt_non_empty(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn normalize_waf_config(mut waf: WafConfig) -> WafConfig {
    waf.max_body_bytes = waf.max_body_bytes.min(256 * 1024);
    waf.crs_paranoia_level = waf.crs_paranoia_level.clamp(1, 4);
    waf
}

fn resolve_antibot_profile(ab: &AntibotProfile, defs: &GuardDefaults) -> AntibotProfile {
    let mut out = ab.clone();
    out.bind_ua = Some(out.bind_ua.unwrap_or(defs.bind_ua));
    out.bind_ip_prefix = Some(out.bind_ip_prefix.unwrap_or(defs.bind_ip_prefix));
    out.block_bots = Some(out.block_bots.unwrap_or(defs.block_bots));
    out.browser_only = Some(out.browser_only.unwrap_or(defs.browser_only));
    out.block_headless = Some(out.block_headless.unwrap_or(defs.block_headless));
    out.require_client_fp = Some(out.require_client_fp.unwrap_or(defs.require_client_fp));
    out.js_fp_beacon = Some(out.js_fp_beacon.unwrap_or(defs.js_fp_beacon));
    out.js_fp_ttl_secs = Some(out.js_fp_ttl_secs.unwrap_or(defs.js_fp_ttl_secs).max(60));
    out
}

fn synthesize_guard_from_sets(
    antibot_set: Option<&AntibotProfile>,
    eff_bucket: Option<&str>,
    waf_set: Option<&WafConfig>,
    geo_set: Option<&GeoPolicyConfig>,
    defs: &GuardDefaults,
) -> GuardProfile {
    let mut out = if let Some(ab) = antibot_set {
        let ab = resolve_antibot_profile(ab, defs);
        GuardProfile {
            antibot: ab.antibot,
            rate_limit_bucket: None,
            allow_cidrs: ab.allow_cidrs,
            deny_cidrs: ab.deny_cidrs,
            challenge_threshold: ab.challenge_threshold,
            reject_threshold: ab.reject_threshold,
            pow_difficulty: ab.pow_difficulty,
            clearance_ttl_secs: ab.clearance_ttl_secs,
            bind_ua: ab.bind_ua,
            bind_ip_prefix: ab.bind_ip_prefix,
            api_bypass_headers: ab.api_bypass_headers,
            block_bots: ab.block_bots,
            browser_only: ab.browser_only,
            block_headless: ab.block_headless,
            require_client_fp: ab.require_client_fp,
            js_fp_beacon: ab.js_fp_beacon,
            js_fp_ttl_secs: ab.js_fp_ttl_secs,
            waf: Some(WafConfig {
                mode: WafMode::Off,
                ..Default::default()
            }),
            geo: ab.geo,
        }
    } else {
        // Pure bucket and/or WAF binding without an antibot set must keep antibot and all
        // bot/browser/beacon flags strictly disabled so `GuardDefaults` cannot leak into them.
        GuardProfile {
            antibot: AntibotMode::Off,
            rate_limit_bucket: None,
            allow_cidrs: Vec::new(),
            deny_cidrs: Vec::new(),
            challenge_threshold: defs.challenge_threshold,
            reject_threshold: defs.reject_threshold,
            pow_difficulty: defs.pow_difficulty,
            clearance_ttl_secs: defs.clearance_ttl_secs,
            bind_ua: Some(false),
            bind_ip_prefix: Some(false),
            api_bypass_headers: Vec::new(),
            block_bots: Some(false),
            browser_only: Some(false),
            block_headless: Some(false),
            require_client_fp: Some(false),
            js_fp_beacon: None,
            js_fp_ttl_secs: None,
            waf: Some(WafConfig {
                mode: WafMode::Off,
                ..Default::default()
            }),
            geo: None,
        }
    };
    if let Some(b) = eff_bucket {
        out.rate_limit_bucket = Some(b.to_string());
    }
    if let Some(w) = waf_set {
        out.waf = Some(normalize_waf_config(w.clone()));
    } else {
        out.waf = Some(WafConfig {
            mode: WafMode::Off,
            ..Default::default()
        });
    }
    if let Some(g) = geo_set {
        out.geo = Some(g.clone());
    }
    out
}

fn validate_set_name(name: &str, kind: &str, errors: &mut Vec<String>) {
    if name.starts_with("__sec:") {
        errors.push(format!(
            "{kind} name '{name}' uses reserved '__sec:' prefix"
        ));
    } else if let Err(e) = validate_identifier(name, kind) {
        errors.push(e.to_string());
    }
}

fn validate_rate_limit_bucket(bucket: &RateLimitBucket, label: &str, errors: &mut Vec<String>) {
    if !bucket.capacity.is_finite() || bucket.capacity < 1.0 {
        errors.push(format!(
            "{label}.capacity ({}) must be a finite number >= 1",
            bucket.capacity
        ));
    }
    if !bucket.refill_per_sec.is_finite() || bucket.refill_per_sec <= 0.0 {
        errors.push(format!(
            "{label}.refill_per_sec ({}) must be a finite number > 0",
            bucket.refill_per_sec
        ));
    }
}

fn validate_geo_policy_cfg(geo: &GeoPolicyConfig, label: &str, errors: &mut Vec<String>) {
    for tok in &geo.allow_regions {
        if !is_valid_region_token(tok) {
            errors.push(format!(
                "{label}.allow_regions contains invalid Geo region token '{tok}' (use 2-letter ISO country code, CONTINENT:AS|EU|NA|SA|AF|OC|AN, or *)"
            ));
        }
    }
    for tok in &geo.deny_regions {
        if !is_valid_region_token(tok) {
            errors.push(format!(
                "{label}.deny_regions contains invalid Geo region token '{tok}'"
            ));
        }
    }
    for (ri, r) in geo.rules.iter().enumerate() {
        for tok in &r.regions {
            if !is_valid_region_token(tok) {
                errors.push(format!(
                    "{label}.rules[{ri}].regions contains invalid Geo region token '{tok}'"
                ));
            }
        }
        if !(-100..=100).contains(&r.suspicion_boost) {
            errors.push(format!(
                "{label}.rules[{ri}].suspicion_boost ({}) must be within -100..=100",
                r.suspicion_boost
            ));
        }
    }
}

fn validate_geoip_config(cfg: &GeoIpConfig, label: &str, errors: &mut Vec<String>) {
    if let Some(ref raw_dir) = cfg.cache_dir {
        let dir = raw_dir.trim();
        if !dir.is_empty() && (dir.contains('\0') || dir.split(['/', '\\']).any(|seg| seg == ".."))
        {
            errors.push(format!(
                "{label}.cache_dir ('{raw_dir}') must not contain NUL or '..' traversal segments"
            ));
        }
    }
    for (field, url_opt) in [("ipv4_url", &cfg.ipv4_url), ("ipv6_url", &cfg.ipv6_url)] {
        if let Some(raw) = url_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(after_scheme) = raw.strip_prefix("https://") else {
                errors.push(format!("{label}.{field} ('{raw}') must use https://"));
                continue;
            };
            let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') {
                errors.push(format!(
                    "{label}.{field} ('{raw}') has invalid URL authority"
                ));
                continue;
            }
            let host = if let Some(rest) = authority.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                authority.split(':').next().unwrap_or("")
            };
            let clean = host.trim_end_matches('.').to_ascii_lowercase();
            let is_local_name = clean == "localhost" || clean.ends_with(".localhost");
            let non_public_ip = clean
                .parse::<IpAddr>()
                .map(|ip| !is_public_routable_ip(ip))
                .unwrap_or(false);
            if clean.is_empty() || is_local_name || non_public_ip {
                errors.push(format!(
                    "{label}.{field} ('{raw}') must reference a public HTTPS host"
                ));
            }
        }
    }
}

fn resolve_bucket(b: &RateLimitBucket) -> RateLimitBucket {
    RateLimitBucket {
        capacity: b.capacity,
        refill_per_sec: b.refill_per_sec,
        per_ip: Some(b.effective_per_ip()),
    }
}

fn inherit_opt_page(node_val: &mut Option<String>, default_val: &Option<String>) {
    let empty = node_val.as_deref().map(str::trim).unwrap_or("").is_empty();
    if empty {
        *node_val = default_val
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);
    }
}

fn validate_custom_pages(pages: &CustomPagesConfig, label: &str, errors: &mut Vec<String>) {
    for (field, val) in [("error", &pages.error), ("pow", &pages.pow)] {
        let Some(path) = val.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if path.len() > MAX_PAGE_PATH_BYTES {
            errors.push(format!(
                "{label}.pages.{field} exceeds {MAX_PAGE_PATH_BYTES} byte path limit"
            ));
        }
        if path.chars().any(|c| c.is_control()) {
            errors.push(format!(
                "{label}.pages.{field} contains control characters"
            ));
        }
    }
}

/// Per-field inheritance of the global `defaults.ingress.cache` block into a node's own block.
///
/// Control writes a *full* cache block on every node, so "field still equals the struct
/// default" has to be read as "not configured here" and the global value wins. Previously the
/// whole block was only inherited when it matched `NodeCacheConfig::default()` exactly, so a
/// single legacy field (e.g. `override_ttl_secs: 0`) silently disabled cache inheritance for
/// every node.
///
/// A node that wants its block used verbatim (for example keeping caching off while the global
/// default is on) sets `inherit: false`.
fn merge_cache_config(node: &NodeCacheConfig, defaults: &NodeCacheConfig) -> NodeCacheConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = NodeCacheConfig::default();
    NodeCacheConfig {
        inherit: node.inherit,
        enabled: if node.enabled == d.enabled {
            defaults.enabled
        } else {
            node.enabled
        },
        max_memory_bytes: if node.max_memory_bytes == d.max_memory_bytes {
            defaults.max_memory_bytes
        } else {
            node.max_memory_bytes
        },
        max_object_bytes: if node.max_object_bytes == d.max_object_bytes {
            defaults.max_object_bytes
        } else {
            node.max_object_bytes
        },
        max_entries: if node.max_entries == d.max_entries {
            defaults.max_entries
        } else {
            node.max_entries
        },
        // `0` is the legacy "no override" sentinel, so it inherits instead of pinning zero.
        override_ttl_secs: if node.override_ttl_secs == 0
            || node.override_ttl_secs == d.override_ttl_secs
        {
            defaults.override_ttl_secs
        } else {
            node.override_ttl_secs
        },
        stale_if_error_secs: if node.stale_if_error_secs == d.stale_if_error_secs {
            defaults.stale_if_error_secs
        } else {
            node.stale_if_error_secs
        },
        respect_cache_control: if node.respect_cache_control == d.respect_cache_control {
            defaults.respect_cache_control
        } else {
            node.respect_cache_control
        },
        ignore_query_string: if node.ignore_query_string == d.ignore_query_string {
            defaults.ignore_query_string
        } else {
            node.ignore_query_string
        },
        cacheable_statuses: if node.cacheable_statuses.is_empty() {
            defaults.cacheable_statuses.clone()
        } else {
            node.cacheable_statuses.clone()
        },
        bypass_cookie_prefixes: if node.bypass_cookie_prefixes.is_empty() {
            defaults.bypass_cookie_prefixes.clone()
        } else {
            node.bypass_cookie_prefixes.clone()
        },
    }
}

/// Pick the global value when the node still carries the struct default (i.e. "not set here").
macro_rules! inherit_eq {
    ($node:expr, $def:expr, $fallback:expr) => {
        if $node == $def {
            $fallback
        } else {
            $node
        }
    };
}

/// Per-field inheritance of `defaults.ingress.evilpot` into a node's own evilpot block.
fn merge_evilpot_config(
    node: &EvilpotNodeConfig,
    defaults: &EvilpotNodeConfig,
) -> EvilpotNodeConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = EvilpotNodeConfig::default();
    EvilpotNodeConfig {
        inherit: node.inherit,
        rotation_interval_secs: inherit_eq!(
            node.rotation_interval_secs,
            d.rotation_interval_secs,
            defaults.rotation_interval_secs
        ),
        persona_slots: inherit_eq!(node.persona_slots, d.persona_slots, defaults.persona_slots),
        max_tarpit_connections: inherit_eq!(
            node.max_tarpit_connections,
            d.max_tarpit_connections,
            defaults.max_tarpit_connections
        ),
        tarpit_drip_bytes_per_sec: inherit_eq!(
            node.tarpit_drip_bytes_per_sec,
            d.tarpit_drip_bytes_per_sec,
            defaults.tarpit_drip_bytes_per_sec
        ),
        sqli_time_delay_ms: inherit_eq!(
            node.sqli_time_delay_ms,
            d.sqli_time_delay_ms,
            defaults.sqli_time_delay_ms
        ),
        canary_webhook_url: if node.canary_webhook_url.trim().is_empty()
            || node.canary_webhook_url == d.canary_webhook_url
        {
            defaults.canary_webhook_url.clone()
        } else {
            node.canary_webhook_url.clone()
        },
        max_tracked_sessions: inherit_eq!(
            node.max_tracked_sessions,
            d.max_tracked_sessions,
            defaults.max_tracked_sessions
        ),
        identical_payload_decoy_hits: node
            .identical_payload_decoy_hits
            .or(defaults.identical_payload_decoy_hits),
        multi_step_min_distinct_requests: inherit_eq!(
            node.multi_step_min_distinct_requests,
            d.multi_step_min_distinct_requests,
            defaults.multi_step_min_distinct_requests
        ),
    }
}

/// Per-field inheritance of `defaults.ingress.auto_ban` into a node's own ban policy.
fn merge_auto_ban_config(node: &AutoBanConfig, defaults: &AutoBanConfig) -> AutoBanConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = AutoBanConfig::default();
    AutoBanConfig {
        inherit: node.inherit,
        enabled: inherit_eq!(node.enabled, d.enabled, defaults.enabled),
        ban_ttl_secs: inherit_eq!(node.ban_ttl_secs, d.ban_ttl_secs, defaults.ban_ttl_secs),
        max_ban_ttl_secs: inherit_eq!(
            node.max_ban_ttl_secs,
            d.max_ban_ttl_secs,
            defaults.max_ban_ttl_secs
        ),
        confirm_hits: inherit_eq!(node.confirm_hits, d.confirm_hits, defaults.confirm_hits),
        ban_fingerprints: inherit_eq!(
            node.ban_fingerprints,
            d.ban_fingerprints,
            defaults.ban_fingerprints
        ),
        drop_at_tcp: inherit_eq!(node.drop_at_tcp, d.drop_at_tcp, defaults.drop_at_tcp),
    }
}

/// Per-field inheritance of `defaults.ingress.geoip` into a node's own GeoIP settings.
fn merge_geoip_config(node: &GeoIpConfig, defaults: &GeoIpConfig) -> GeoIpConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = GeoIpConfig::default();
    GeoIpConfig {
        inherit: node.inherit,
        enabled: inherit_eq!(node.enabled, d.enabled, defaults.enabled),
        auto_update: inherit_eq!(node.auto_update, d.auto_update, defaults.auto_update),
        update_interval_hours: inherit_eq!(
            node.update_interval_hours,
            d.update_interval_hours,
            defaults.update_interval_hours
        ),
        ipv4_url: node.ipv4_url.clone().or_else(|| defaults.ipv4_url.clone()),
        ipv6_url: node.ipv6_url.clone().or_else(|| defaults.ipv6_url.clone()),
        cache_dir: node.cache_dir.clone().or_else(|| defaults.cache_dir.clone()),
    }
}

/// Per-field inheritance of `defaults.ingress.crs` into a node's own CRS sync settings.
fn merge_crs_config(node: &CrsUpdateConfig, defaults: &CrsUpdateConfig) -> CrsUpdateConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = CrsUpdateConfig::default();
    CrsUpdateConfig {
        inherit: node.inherit,
        auto_update: inherit_eq!(node.auto_update, d.auto_update, defaults.auto_update),
        update_interval_hours: inherit_eq!(
            node.update_interval_hours,
            d.update_interval_hours,
            defaults.update_interval_hours
        ),
        paranoia_level: inherit_eq!(
            node.paranoia_level,
            d.paranoia_level,
            defaults.paranoia_level
        ),
        disabled_rule_ids: if node.disabled_rule_ids.is_empty() {
            defaults.disabled_rule_ids.clone()
        } else {
            node.disabled_rule_ids.clone()
        },
        custom_rules: {
            let mut merged = defaults.custom_rules.clone();
            for nr in &node.custom_rules {
                if let Some(pos) = merged.iter().position(|r| r.id == nr.id) {
                    merged[pos] = nr.clone();
                } else {
                    merged.push(nr.clone());
                }
            }
            merged
        },
    }
}

/// Per-field inheritance of `defaults.ingress.abuseipdb` into a node's own reputation settings.
/// An empty API key always inherits: a per-node key is meaningless without the global key.
fn merge_abuseipdb_config(
    node: &AbuseIpDbConfig,
    defaults: &AbuseIpDbConfig,
) -> AbuseIpDbConfig {
    if !node.inherit {
        return node.clone();
    }
    let d = AbuseIpDbConfig::default();
    AbuseIpDbConfig {
        inherit: node.inherit,
        enabled: inherit_eq!(node.enabled, d.enabled, defaults.enabled),
        api_key: if node.api_key.trim().is_empty() {
            defaults.api_key.clone()
        } else {
            node.api_key.clone()
        },
        lookup_wait_ms: inherit_eq!(
            node.lookup_wait_ms,
            d.lookup_wait_ms,
            defaults.lookup_wait_ms
        ),
        max_age_days: inherit_eq!(node.max_age_days, d.max_age_days, defaults.max_age_days),
        challenge_threshold: inherit_eq!(
            node.challenge_threshold,
            d.challenge_threshold,
            defaults.challenge_threshold
        ),
        block_threshold: inherit_eq!(
            node.block_threshold,
            d.block_threshold,
            defaults.block_threshold
        ),
        high_risk_action: inherit_eq!(
            node.high_risk_action,
            d.high_risk_action,
            defaults.high_risk_action
        ),
        cache_ttl_secs: inherit_eq!(
            node.cache_ttl_secs,
            d.cache_ttl_secs,
            defaults.cache_ttl_secs
        ),
        max_daily_lookups: inherit_eq!(
            node.max_daily_lookups,
            d.max_daily_lookups,
            defaults.max_daily_lookups
        ),
        report_enabled: inherit_eq!(
            node.report_enabled,
            d.report_enabled,
            defaults.report_enabled
        ),
        report_daily_quota: inherit_eq!(
            node.report_daily_quota,
            d.report_daily_quota,
            defaults.report_daily_quota
        ),
        report_min_offense_level: inherit_eq!(
            node.report_min_offense_level,
            d.report_min_offense_level,
            defaults.report_min_offense_level
        ),
        report_categories: if node.report_categories.is_empty() {
            defaults.report_categories.clone()
        } else {
            node.report_categories.clone()
        },
    }
}

/// Per-field inheritance of the cluster-wide Maintainer retention policy.
fn merge_maintainer_retention(
    node: &MaintainerRetentionConfig,
    defaults: &MaintainerRetentionConfig,
) -> MaintainerRetentionConfig {
    let d = MaintainerRetentionConfig::default();
    MaintainerRetentionConfig {
        access_logs_retention_hours: inherit_eq!(
            node.access_logs_retention_hours,
            d.access_logs_retention_hours,
            defaults.access_logs_retention_hours
        ),
        access_logs_max_rows: inherit_eq!(
            node.access_logs_max_rows,
            d.access_logs_max_rows,
            defaults.access_logs_max_rows
        ),
        stats_retention_days: inherit_eq!(
            node.stats_retention_days,
            d.stats_retention_days,
            defaults.stats_retention_days
        ),
        max_summaries: inherit_eq!(node.max_summaries, d.max_summaries, defaults.max_summaries),
        fingerprints_retention_days: inherit_eq!(
            node.fingerprints_retention_days,
            d.fingerprints_retention_days,
            defaults.fingerprints_retention_days
        ),
        max_fingerprints: inherit_eq!(
            node.max_fingerprints,
            d.max_fingerprints,
            defaults.max_fingerprints
        ),
        evilpot_retention_days: inherit_eq!(
            node.evilpot_retention_days,
            d.evilpot_retention_days,
            defaults.evilpot_retention_days
        ),
        evilpot_max_events: inherit_eq!(
            node.evilpot_max_events,
            d.evilpot_max_events,
            defaults.evilpot_max_events
        ),
        evilpot_max_sessions: inherit_eq!(
            node.evilpot_max_sessions,
            d.evilpot_max_sessions,
            defaults.evilpot_max_sessions
        ),
        bans_retention_days: inherit_eq!(
            node.bans_retention_days,
            d.bans_retention_days,
            defaults.bans_retention_days
        ),
        bans_max_rows: inherit_eq!(node.bans_max_rows, d.bans_max_rows, defaults.bans_max_rows),
        alerts_retention_days: inherit_eq!(
            node.alerts_retention_days,
            d.alerts_retention_days,
            defaults.alerts_retention_days
        ),
        alerts_max_rows: inherit_eq!(
            node.alerts_max_rows,
            d.alerts_max_rows,
            defaults.alerts_max_rows
        ),
        max_db_bytes: inherit_eq!(node.max_db_bytes, d.max_db_bytes, defaults.max_db_bytes),
        cleanup_interval_mins: inherit_eq!(
            node.cleanup_interval_mins,
            d.cleanup_interval_mins,
            defaults.cleanup_interval_mins
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_ingress_config(
    src: &IngressConfig,
    ingress_defs: &IngressDefaults,
    guard_defs: &GuardDefaults,
    page_defs: &CustomPagesConfig,
    global_buckets: &BTreeMap<String, RateLimitBucket>,
    global_antibots: &BTreeMap<String, AntibotProfile>,
    global_wafs: &BTreeMap<String, WafConfig>,
    global_geos: &BTreeMap<String, GeoPolicyConfig>,
) -> IngressConfig {
    let mut out = src.clone();

    // Merge global bucket templates + node-local overrides
    let mut eff_buckets: BTreeMap<String, RateLimitBucket> = global_buckets
        .iter()
        .map(|(k, v)| (k.clone(), resolve_bucket(v)))
        .collect();
    for (k, v) in &src.rate_limit_buckets {
        eff_buckets.insert(k.clone(), resolve_bucket(v));
    }
    out.rate_limit_buckets = eff_buckets;

    // Merge global antibot sets + node-local overrides
    let mut eff_antibots: BTreeMap<String, AntibotProfile> = global_antibots
        .iter()
        .map(|(k, v)| (k.clone(), resolve_antibot_profile(v, guard_defs)))
        .collect();
    for (k, v) in &src.antibot_sets {
        eff_antibots.insert(k.clone(), resolve_antibot_profile(v, guard_defs));
    }
    out.antibot_sets = eff_antibots;

    // Merge global WAF sets + node-local overrides
    let mut eff_wafs: BTreeMap<String, WafConfig> = global_wafs
        .iter()
        .map(|(k, v)| (k.clone(), normalize_waf_config(v.clone())))
        .collect();
    for (k, v) in &src.waf_sets {
        eff_wafs.insert(k.clone(), normalize_waf_config(v.clone()));
    }
    out.waf_sets = eff_wafs;

    // Merge global GeoBlock templates + node-local overrides
    let mut eff_geos: BTreeMap<String, GeoPolicyConfig> = global_geos.clone();
    for (k, v) in &src.geo_sets {
        eff_geos.insert(k.clone(), v.clone());
    }
    out.geo_sets = eff_geos;
    out.guards = BTreeMap::new();

    if out
        .default_bucket
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        out.default_bucket = opt_non_empty(&ingress_defs.default_bucket);
    } else {
        out.default_bucket = opt_non_empty(&out.default_bucket);
    }
    if out
        .default_antibot
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        out.default_antibot = opt_non_empty(&ingress_defs.default_antibot);
    } else {
        out.default_antibot = opt_non_empty(&out.default_antibot);
    }
    if out
        .default_waf
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        out.default_waf = opt_non_empty(&ingress_defs.default_waf);
    } else {
        out.default_waf = opt_non_empty(&out.default_waf);
    }
    if out
        .default_geo
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        out.default_geo = opt_non_empty(&ingress_defs.default_geo);
    } else {
        out.default_geo = opt_non_empty(&out.default_geo);
    }

    if out.clearance_secret.trim().is_empty() && !ingress_defs.clearance_secret.trim().is_empty() {
        out.clearance_secret = ingress_defs.clearance_secret.clone();
    }
    if out.server_header.trim().is_empty() && !ingress_defs.server_header.trim().is_empty() {
        out.server_header = ingress_defs.server_header.clone();
    }
    if out
        .cert_store_dir
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        out.cert_store_dir = ingress_defs.cert_store_dir.clone();
    }
    out.js_fp_beacon = Some(out.js_fp_beacon.unwrap_or(ingress_defs.js_fp_beacon));
    out.js_fp_ttl_secs = Some(
        out.js_fp_ttl_secs
            .unwrap_or(ingress_defs.js_fp_ttl_secs)
            .max(60),
    );

    out.geoip = merge_geoip_config(&out.geoip, &ingress_defs.geoip);
    out.geoip.update_interval_hours = out.geoip.update_interval_hours.clamp(6, 720);

    out.crs = merge_crs_config(&out.crs, &ingress_defs.crs);
    out.crs.paranoia_level = out.crs.paranoia_level.clamp(1, 4);
    out.crs.update_interval_hours = out.crs.update_interval_hours.clamp(1, 720);
    // Merge cluster-wide disabled rule IDs into modular WAF sets.
    if !out.crs.disabled_rule_ids.is_empty() {
        for waf in out.waf_sets.values_mut() {
            for &id in &out.crs.disabled_rule_ids {
                if !waf.disabled_rule_ids.contains(&id) {
                    waf.disabled_rule_ids.push(id);
                }
            }
        }
    }

    for rule in &mut out.rules {
        let eff_bucket = opt_non_empty(&rule.bucket).or_else(|| out.default_bucket.clone());
        let eff_antibot = opt_non_empty(&rule.antibot).or_else(|| out.default_antibot.clone());
        let eff_waf = opt_non_empty(&rule.waf).or_else(|| out.default_waf.clone());
        let eff_geo = opt_non_empty(&rule.geo).or_else(|| out.default_geo.clone());

        if eff_bucket.is_some() || eff_antibot.is_some() || eff_waf.is_some() || eff_geo.is_some() {
            rule.bucket = eff_bucket.clone();
            rule.antibot = eff_antibot.clone();
            rule.waf = eff_waf.clone();
            rule.geo = eff_geo.clone();

            let ab_ok = eff_antibot
                .as_deref()
                .map(|k| out.antibot_sets.contains_key(k))
                .unwrap_or(true);
            let waf_ok = eff_waf
                .as_deref()
                .map(|k| out.waf_sets.contains_key(k))
                .unwrap_or(true);
            let bk_ok = eff_bucket
                .as_deref()
                .map(|k| out.rate_limit_buckets.contains_key(k))
                .unwrap_or(true);
            let geo_ok = eff_geo
                .as_deref()
                .map(|k| out.geo_sets.contains_key(k))
                .unwrap_or(true);

            if ab_ok && waf_ok && bk_ok && geo_ok {
                let synth_key = format!(
                    "__sec:b={}|a={}|w={}|g={}",
                    eff_bucket.as_deref().unwrap_or("-"),
                    eff_antibot.as_deref().unwrap_or("-"),
                    eff_waf.as_deref().unwrap_or("-"),
                    eff_geo.as_deref().unwrap_or("-")
                );
                if !out.guards.contains_key(&synth_key) {
                    let ab_ref = eff_antibot.as_deref().and_then(|k| out.antibot_sets.get(k));
                    let waf_ref = eff_waf.as_deref().and_then(|k| out.waf_sets.get(k));
                    let geo_ref = eff_geo.as_deref().and_then(|k| out.geo_sets.get(k));
                    let synth = synthesize_guard_from_sets(
                        ab_ref,
                        eff_bucket.as_deref(),
                        waf_ref,
                        geo_ref,
                        guard_defs,
                    );
                    out.guards.insert(synth_key.clone(), synth);
                }
                rule.guard = Some(synth_key);
            }
        } else {
            rule.guard = None;
        }

        rule.intercept_errors = Some(
            rule.intercept_errors
                .unwrap_or(ingress_defs.intercept_errors),
        );
        // Rule js_fp_beacon: preserve explicit override, else let guard/node default apply
        if rule.js_fp_beacon.is_none() && rule.guard.is_none() {
            rule.js_fp_beacon = out.js_fp_beacon;
        }
    }
    inherit_opt_page(&mut out.pages.error, &page_defs.error);
    inherit_opt_page(&mut out.pages.pow, &page_defs.pow);
    out.cache = merge_cache_config(&out.cache, &ingress_defs.cache);
    out.evilpot = merge_evilpot_config(&out.evilpot, &ingress_defs.evilpot);
    out.auto_ban = merge_auto_ban_config(&out.auto_ban, &ingress_defs.auto_ban);
    out.auto_ban.ban_ttl_secs = out.auto_ban.ban_ttl_secs.clamp(60, 86_400);
    out.auto_ban.max_ban_ttl_secs = out
        .auto_ban
        .max_ban_ttl_secs
        .max(out.auto_ban.ban_ttl_secs)
        .clamp(60, 7 * 86_400);
    out.auto_ban.confirm_hits = out.auto_ban.confirm_hits.clamp(1, 50);
    out.abuseipdb = merge_abuseipdb_config(&out.abuseipdb, &ingress_defs.abuseipdb);
    if out.exempt_ips.is_empty() {
        out.exempt_ips = ingress_defs.exempt_ips.clone();
    }
    out
}

/// Inject active OWASP CRS ruleset descriptors into every compiled Ingress node config.
pub fn inject_crs_rules(compiled: &mut BTreeMap<String, NodeConfig>, rules: &[WafRuleDescriptor]) {
    for cfg in compiled.values_mut() {
        if cfg.roles.ingress {
            cfg.ingress.crs_rules = rules.to_vec();
        } else {
            cfg.ingress.crs_rules.clear();
        }
    }
}

fn resolve_backend_protocol(
    svc_proto: exposure_core::config::BackendProtocol,
    default_proto: exposure_core::config::BackendProtocol,
) -> exposure_core::config::BackendProtocol {
    match svc_proto {
        exposure_core::config::BackendProtocol::Auto => default_proto,
        other => other,
    }
}

fn resolve_egress_config(
    src: &EgressConfig,
    defs: &EgressDefaults,
    page_defs: &CustomPagesConfig,
) -> EgressConfig {
    let mut out = src.clone();
    for svc in out.services.values_mut() {
        svc.protocol = resolve_backend_protocol(svc.protocol, defs.protocol);
        svc.tls = Some(svc.tls.unwrap_or(defs.tls));
        if svc
            .ca_cert_path
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            svc.ca_cert_path = defs.ca_cert_path.clone();
        }
        svc.insecure_skip_verify = Some(
            svc.insecure_skip_verify
                .unwrap_or(defs.insecure_skip_verify),
        );
        svc.allow_any_origin = Some(svc.allow_any_origin.unwrap_or(defs.allow_any_origin));
        svc.intercept_errors = Some(svc.intercept_errors.unwrap_or(defs.intercept_errors));
        if svc.timeout_ms == 0 {
            svc.timeout_ms = defs.timeout_ms;
        }
    }
    inherit_opt_page(&mut out.pages.error, &page_defs.error);
    // Egress never serves the PoW challenge page.
    out.pages.pow = None;
    out
}

/// Compile a `TopologySpec` into complete per-node `NodeConfig` maps.
/// Enforces pinned node public keys (`require_pinned_pubkeys = true` for production push).
pub fn compile_topology(
    topo: &TopologySpec,
    control_public_key: &str,
    node_pubkeys: &HashMap<String, String>,
    maintainer_keys: &HashMap<String, (String, String)>,
) -> (CompileReport, BTreeMap<String, NodeConfig>) {
    compile_topology_with_options(
        topo,
        control_public_key,
        control_public_key,
        node_pubkeys,
        maintainer_keys,
        true,
    )
}

/// Compile a `TopologySpec` with explicit control link key and pinned-key enforcement option.
pub fn compile_topology_with_options(
    topo: &TopologySpec,
    control_signing_public_key: &str,
    control_link_public_key: &str,
    node_pubkeys: &HashMap<String, String>,
    maintainer_keys: &HashMap<String, (String, String)>,
    require_pinned_pubkeys: bool,
) -> (CompileReport, BTreeMap<String, NodeConfig>) {
    compile_topology_full(
        topo,
        control_signing_public_key,
        control_link_public_key,
        node_pubkeys,
        maintainer_keys,
        require_pinned_pubkeys,
        None,
    )
}

fn cert_covers_host(cert_domain: &str, host: &str) -> bool {
    let cert = cert_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if cert.is_empty() || h.is_empty() {
        return false;
    }
    if cert == h {
        return true;
    }
    if let Some(suffix) = cert.strip_prefix("*.") {
        if let Some(prefix) = h.strip_suffix(&format!(".{suffix}")) {
            return !prefix.is_empty() && !prefix.contains('.');
        }
    }
    false
}

fn build_mesh_adj(topo: &TopologySpec) -> HashMap<String, Vec<String>> {
    let mut adj: HashMap<String, HashSet<String>> = HashMap::new();
    for link in &topo.links {
        if !topo.nodes.contains_key(&link.from)
            || !topo.nodes.contains_key(&link.to)
            || link.from == link.to
        {
            continue;
        }
        if link.mode == LinkMode::Tunnel && link.tunnel_direction == Some(TunnelDirection::Inbound)
        {
            continue;
        }
        adj.entry(link.from.clone())
            .or_default()
            .insert(link.to.clone());
        if link.mode == LinkMode::Tunnel
            || (link.mode == LinkMode::OnDemand
                && link.bidirectional
                && !link.reverse_endpoints.is_empty())
        {
            adj.entry(link.to.clone())
                .or_default()
                .insert(link.from.clone());
        }
    }
    adj.into_iter()
        .map(|(k, v)| {
            let mut list: Vec<String> = v.into_iter().collect();
            list.sort();
            (k, list)
        })
        .collect()
}

fn find_mesh_path_bfs(
    start: &str,
    goal: &str,
    topo: &TopologySpec,
    adj: &HashMap<String, Vec<String>>,
    require_relay_intermediate: bool,
) -> Option<Vec<String>> {
    if start == goal {
        return Some(vec![start.to_string()]);
    }
    let mut visited: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    visited.insert(start);
    queue.push_back(vec![start.to_string()]);
    while let Some(path) = queue.pop_front() {
        if path.len() >= MAX_HOP_PATH_LEN {
            continue;
        }
        let last = path.last().unwrap().as_str();
        if let Some(nbs) = adj.get(last) {
            for nb in nbs {
                if !visited.insert(nb.as_str()) {
                    continue;
                }
                if nb != goal && require_relay_intermediate {
                    let is_relay = topo.nodes.get(nb).map(|n| n.roles.relay).unwrap_or(false);
                    if !is_relay {
                        continue;
                    }
                }
                let mut next = path.clone();
                next.push(nb.clone());
                if nb == goal {
                    return Some(next);
                }
                queue.push_back(next);
            }
        }
    }
    None
}

/// Discover up to `max_alts` alternate simple paths from `start` to `goal` using
/// distinct first-hop neighbors from `primary_hops`.
fn find_alternate_mesh_paths(
    start: &str,
    goal: &str,
    primary_hops: &[String],
    topo: &TopologySpec,
    adj: &HashMap<String, Vec<String>>,
    max_alts: usize,
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    if start == goal || primary_hops.len() < 2 {
        return out;
    }
    let primary_first = &primary_hops[1];
    let Some(first_neighbors) = adj.get(start) else {
        return out;
    };

    for nb in first_neighbors {
        if out.len() >= max_alts {
            break;
        }
        if nb == primary_first {
            continue;
        }
        if nb == goal {
            out.push(vec![start.to_string(), goal.to_string()]);
            continue;
        }
        let is_relay = topo.nodes.get(nb).map(|n| n.roles.relay).unwrap_or(false);
        if !is_relay {
            continue;
        }
        // Run BFS from `nb` to `goal` while forbidding `start` so paths remain simple.
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(start);
        visited.insert(nb.as_str());
        let mut queue: VecDeque<Vec<String>> = VecDeque::new();
        queue.push_back(vec![start.to_string(), nb.clone()]);
        while let Some(path) = queue.pop_front() {
            if path.len() >= MAX_HOP_PATH_LEN {
                continue;
            }
            let last = path.last().unwrap().as_str();
            if let Some(nbs) = adj.get(last) {
                for next_nb in nbs {
                    if !visited.insert(next_nb.as_str()) {
                        continue;
                    }
                    if next_nb != goal {
                        let ok_relay = topo
                            .nodes
                            .get(next_nb)
                            .map(|n| n.roles.relay)
                            .unwrap_or(false);
                        if !ok_relay {
                            continue;
                        }
                    }
                    let mut next = path.clone();
                    next.push(next_nb.clone());
                    if next_nb == goal {
                        out.push(next);
                        queue.clear();
                        break;
                    }
                    queue.push_back(next);
                }
            }
        }
    }
    out
}

fn resolve_link_peer_tag(topo: &TopologySpec, from: &str, to: &str) -> String {
    for link in &topo.links {
        if link.from == from && link.to == to {
            if let Some(ref pt) = link.peer_tag {
                if !pt.trim().is_empty() {
                    return pt.clone();
                }
            }
            return to.to_string();
        }
    }
    to.to_string()
}

/// Expand top-level declarative `TopologySpec.services` into per-node Ingress rules,
/// intermediate Relay rules, Egress service entries (with automatic `allow_from` ACLs),
/// and optional Primary Maintainer ACME cert orders.
fn expand_declarative_services(
    src: &TopologySpec,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> TopologySpec {
    if src.services.is_empty() {
        return src.clone();
    }

    let mut out = src.clone();
    let adj = build_mesh_adj(src);
    let all_ingress_nodes: Vec<String> = src
        .nodes
        .iter()
        .filter(|(_, n)| n.roles.ingress)
        .map(|(tag, _)| tag.clone())
        .collect();

    // Locate primary maintainer (for auto_tls)
    let primary_maint: Option<(String, String)> = src.nodes.iter().find_map(|(tag, n)| {
        if !n.roles.maintainer {
            return None;
        }
        let tpl_name = n.maintainer_template.as_deref()?;
        let tpl = src.maintainer_templates.get(tpl_name)?;
        if tpl.is_primary_cert_manager {
            Some((tag.clone(), tpl_name.to_string()))
        } else {
            None
        }
    });

    for (svc_name, svc) in &src.services {
        if let Err(e) = validate_identifier(svc_name, "service") {
            errors.push(e.to_string());
            continue;
        }
        if !svc.enabled {
            continue;
        }
        let hosts: Vec<String> = svc
            .hosts
            .iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        let is_l4_default_svc = svc.egress.protocol == exposure_core::config::BackendProtocol::RawTcp
            && src.nodes.values().any(|n| {
                n.roles.ingress
                    && n.ingress.listeners.iter().any(|l| {
                        l.l4_tcp && l.default_service.as_deref() == Some(svc_name.as_str())
                    })
            });
        if hosts.is_empty() && !is_l4_default_svc {
            errors.push(format!(
                "service '{svc_name}' must specify at least one host (use '*' explicitly for wildcard, or attach as default_service on an L4 TCP listener)"
            ));
            continue;
        }
        validate_cidr_list(
            &svc.source_cidrs,
            &format!("service '{svc_name}'.source_cidrs"),
            errors,
        );
        for (ov_node, ov) in &svc.ingress.overrides {
            if !src.nodes.contains_key(ov_node) {
                errors.push(format!(
                    "service '{svc_name}' ingress override references unknown node '{ov_node}'"
                ));
            }
            validate_cidr_list(
                &ov.source_cidrs,
                &format!("service '{svc_name}'.ingress.overrides['{ov_node}'].source_cidrs"),
                errors,
            );
        }

        let egress_node = svc.egress.node.trim();
        if egress_node.is_empty() {
            errors.push(format!("service '{svc_name}' is missing egress.node"));
            continue;
        }
        match src.nodes.get(egress_node) {
            None => {
                errors.push(format!(
                    "service '{svc_name}' references unknown egress node '{egress_node}'"
                ));
                continue;
            }
            Some(n) if !n.roles.egress => {
                errors.push(format!(
                    "service '{svc_name}' targets node '{egress_node}' which does not have egress role enabled"
                ));
                continue;
            }
            _ => {}
        }
        if svc.egress.backend.trim().is_empty() {
            errors.push(format!("service '{svc_name}' is missing egress.backend"));
            continue;
        }

        // Resolve target ingress nodes according to ingress.mode
        let target_ingresses: Vec<String> = match svc.ingress.mode {
            ServiceIngressMode::All => all_ingress_nodes.clone(),
            ServiceIngressMode::Selected => {
                let mut list = Vec::new();
                for tag in &svc.ingress.nodes {
                    match src.nodes.get(tag) {
                        None => errors.push(format!(
                            "service '{svc_name}' ingress.nodes references unknown node '{tag}'"
                        )),
                        Some(n) if !n.roles.ingress => errors.push(format!(
                            "service '{svc_name}' ingress.nodes references '{tag}' which does not have ingress role enabled"
                        )),
                        Some(_) => {
                            if !list.contains(tag) {
                                list.push(tag.clone());
                            }
                        }
                    }
                }
                list
            }
            ServiceIngressMode::Exclude => {
                let excl: HashSet<&str> = svc.ingress.nodes.iter().map(|s| s.as_str()).collect();
                for tag in &svc.ingress.nodes {
                    if !src.nodes.contains_key(tag) {
                        warnings.push(format!(
                            "service '{svc_name}' excludes unknown ingress node '{tag}'"
                        ));
                    }
                }
                all_ingress_nodes
                    .iter()
                    .filter(|t| !excl.contains(t.as_str()))
                    .cloned()
                    .collect()
            }
        };

        if target_ingresses.is_empty() {
            warnings.push(format!(
                "service '{svc_name}' matches zero ingress nodes and will not receive external traffic"
            ));
        }

        // Register egress service on target egress node (reject collision with manual egress.services)
        if let Some(eg_spec) = out.nodes.get_mut(egress_node) {
            if eg_spec.egress.services.contains_key(svc_name) {
                errors.push(format!(
                    "service '{svc_name}' conflicts with existing node-level egress service '{svc_name}' on '{egress_node}'"
                ));
                continue;
            }
            eg_spec.egress.services.insert(
                svc_name.clone(),
                EgressServiceConfig {
                    backend: svc.egress.backend.trim().to_string(),
                    protocol: resolve_backend_protocol(svc.egress.protocol, src.defaults.egress.protocol),
                    tls: svc.egress.tls,
                    ca_cert_path: svc.egress.ca_cert_path.clone(),
                    insecure_skip_verify: svc.egress.insecure_skip_verify,
                    allow_from: target_ingresses.clone(),
                    allow_any_origin: Some(false),
                    timeout_ms: svc.egress.timeout_ms,
                    intercept_errors: svc.egress.intercept_errors,
                    local_health_check: svc.egress.local_health_check.clone(),
                    proxy_protocol_v2: svc.egress.proxy_protocol_v2,
},
            );
        }

        // Expand ingress rules & intermediate relay rules for every targeted ingress node
        for ig_tag in &target_ingresses {
            let hops: Option<Vec<String>> = if ig_tag == egress_node {
                Some(vec![ig_tag.clone()])
            } else if svc.routing.mode == ServiceRoutingMode::Pinned {
                if let Some(pinned) = svc.routing.pinned_paths.get(ig_tag) {
                    if !pinned.is_empty() {
                        Some(pinned.clone())
                    } else {
                        find_mesh_path_bfs(ig_tag, egress_node, src, &adj, true)
                    }
                } else {
                    find_mesh_path_bfs(ig_tag, egress_node, src, &adj, true)
                }
            } else {
                find_mesh_path_bfs(ig_tag, egress_node, src, &adj, true)
            };

            let Some(hops) = hops else {
                errors.push(format!(
                    "service '{svc_name}': no reachable mesh route from ingress '{ig_tag}' to egress '{egress_node}'"
                ));
                continue;
            };

            // Validate pinned path shape if >1 hop
            if hops.len() >= 2 {
                if hops.first().map(String::as_str) != Some(ig_tag.as_str())
                    || hops.last().map(String::as_str) != Some(egress_node)
                {
                    errors.push(format!(
                        "service '{svc_name}' pinned path for '{ig_tag}' must start at '{ig_tag}' and end at '{egress_node}'"
                    ));
                    continue;
                }
                let mut path_ok = true;
                for win in hops.windows(2) {
                    let linked = adj
                        .get(&win[0])
                        .map(|nbs| nbs.iter().any(|x| x == &win[1]))
                        .unwrap_or(false);
                    if !linked {
                        errors.push(format!(
                            "service '{svc_name}' route from '{ig_tag}': no link from '{}' to '{}'",
                            win[0], win[1]
                        ));
                        path_ok = false;
                    }
                }
                for mid in &hops[1..hops.len() - 1] {
                    if !src.nodes.get(mid).map(|n| n.roles.relay).unwrap_or(false) {
                        errors.push(format!(
                            "service '{svc_name}' route from '{ig_tag}': intermediate hop '{mid}' does not enable relay role"
                        ));
                        path_ok = false;
                    }
                }
                if !path_ok {
                    continue;
                }
            }

            let next_peer = if hops.len() <= 1 {
                "local".to_string()
            } else {
                resolve_link_peer_tag(src, ig_tag, &hops[1])
            };

            let ov = svc.ingress.overrides.get(ig_tag);
            let eff_qos = ov.and_then(|o| o.qos).unwrap_or(svc.qos);
            let mut fallback_peers: Vec<String> = Vec::new();
            let mut alt_paths: Vec<Vec<String>> = Vec::new();
            if hops.len() > 1 && svc.routing.mode == ServiceRoutingMode::Auto {
                alt_paths = find_alternate_mesh_paths(ig_tag, egress_node, &hops, src, &adj, 3);
                for alt in &alt_paths {
                    if alt.len() >= 2 {
                        let fb_peer = resolve_link_peer_tag(src, ig_tag, &alt[1]);
                        if fb_peer != next_peer && !fallback_peers.contains(&fb_peer) {
                            fallback_peers.push(fb_peer);
                        }
                    }
                }
            }

            let eff_bucket = ov
                .and_then(|o| o.bucket.clone())
                .or_else(|| svc.bucket.clone());
            let eff_antibot = ov
                .and_then(|o| o.antibot.clone())
                .or_else(|| svc.antibot.clone());
            let eff_waf = ov.and_then(|o| o.waf.clone()).or_else(|| svc.waf.clone());
            let eff_geo = ov.and_then(|o| o.geo.clone()).or_else(|| svc.geo.clone());
            let eff_cidrs = ov
                .filter(|o| !o.source_cidrs.is_empty())
                .map(|o| o.source_cidrs.clone())
                .unwrap_or_else(|| svc.source_cidrs.clone());
            let eff_intercept = ov.and_then(|o| o.intercept_errors).or(svc.intercept_errors);
            let eff_beacon = ov.and_then(|o| o.js_fp_beacon).or(svc.js_fp_beacon);
            let eff_cache = ov
                .and_then(|o| o.cache.clone())
                .or_else(|| svc.cache.clone());

            if let Some(ig_spec) = out.nodes.get_mut(ig_tag) {
                // Materialize service-level inline overrides into per-ingress local sets
                let mut svc_eff_bucket = eff_bucket.clone();
                if ov.and_then(|o| o.bucket.as_ref()).is_none() {
                    if let Some(ib) = svc.inline_bucket.clone() {
                        let key = format!("__inline-svc-{svc_name}");
                        ig_spec.ingress.rate_limit_buckets.insert(key.clone(), ib);
                        svc_eff_bucket = Some(key);
                    }
                }
                let mut svc_eff_antibot = eff_antibot.clone();
                if ov.and_then(|o| o.antibot.as_ref()).is_none() {
                    if let Some(ia) = svc.inline_antibot.clone() {
                        let key = format!("__inline-svc-{svc_name}");
                        ig_spec.ingress.antibot_sets.insert(key.clone(), ia);
                        svc_eff_antibot = Some(key);
                    }
                }
                let mut svc_eff_waf = eff_waf.clone();
                if ov.and_then(|o| o.waf.as_ref()).is_none() {
                    if let Some(iw) = svc.inline_waf.clone() {
                        let key = format!("__inline-svc-{svc_name}");
                        ig_spec.ingress.waf_sets.insert(key.clone(), iw);
                        svc_eff_waf = Some(key);
                    }
                }
                let mut svc_eff_geo = eff_geo.clone();
                if ov.and_then(|o| o.geo.as_ref()).is_none() {
                    if let Some(ig) = svc.inline_geo.clone() {
                        let key = format!("__inline-svc-{svc_name}");
                        ig_spec.ingress.geo_sets.insert(key.clone(), ig);
                        svc_eff_geo = Some(key);
                    }
                }

                // Emit URL path_rules sorted by longest prefix first so specific paths win
                let mut sorted_paths: Vec<(usize, &exposure_core::config::ServicePathRule)> = svc
                    .path_rules
                    .iter()
                    .enumerate()
                    .filter(|(_, pr)| !pr.url_prefix.trim().is_empty())
                    .collect();
                sorted_paths.sort_by(|a, b| b.1.url_prefix.trim().len().cmp(&a.1.url_prefix.trim().len()));

                for (pi, pr) in sorted_paths {
                    let pr_bucket = if let Some(ib) = pr.inline_bucket.clone() {
                        let key = format!("__inline-svc-{svc_name}-p{pi}");
                        ig_spec.ingress.rate_limit_buckets.insert(key.clone(), ib);
                        Some(key)
                    } else {
                        pr.bucket.clone().or_else(|| svc_eff_bucket.clone())
                    };
                    let pr_antibot = if let Some(ia) = pr.inline_antibot.clone() {
                        let key = format!("__inline-svc-{svc_name}-p{pi}");
                        ig_spec.ingress.antibot_sets.insert(key.clone(), ia);
                        Some(key)
                    } else {
                        pr.antibot.clone().or_else(|| svc_eff_antibot.clone())
                    };
                    let pr_waf = if let Some(iw) = pr.inline_waf.clone() {
                        let key = format!("__inline-svc-{svc_name}-p{pi}");
                        ig_spec.ingress.waf_sets.insert(key.clone(), iw);
                        Some(key)
                    } else {
                        pr.waf.clone().or_else(|| svc_eff_waf.clone())
                    };
                    let pr_geo = if let Some(ig) = pr.inline_geo.clone() {
                        let key = format!("__inline-svc-{svc_name}-p{pi}");
                        ig_spec.ingress.geo_sets.insert(key.clone(), ig);
                        Some(key)
                    } else {
                        pr.geo.clone().or_else(|| svc_eff_geo.clone())
                    };
                    let pr_cidrs = if !pr.source_cidrs.is_empty() {
                        pr.source_cidrs.clone()
                    } else {
                        eff_cidrs.clone()
                    };
                    let pr_cache = pr.cache.clone().or_else(|| eff_cache.clone());
                    let pr_intercept = pr.intercept_errors.or(eff_intercept);
                    let pr_beacon = pr.js_fp_beacon.or(eff_beacon);
                    let prefix = pr.url_prefix.trim().to_string();

                    for (hi, host) in hosts.iter().enumerate() {
                        let rule_name = if hosts.len() == 1 {
                            format!("svc:{svc_name}:path:{}", pi + 1)
                        } else {
                            format!("svc:{svc_name}#{}:path:{}", hi + 1, pi + 1)
                        };
                        ig_spec.ingress.rules.push(IngressRule {
                            name: Some(rule_name),
                            r#match: RuleMatch {
                                host: Some(host.clone()),
                                url_prefix: Some(prefix.clone()),
                                source_cidrs: pr_cidrs.clone(),
                                sni: svc.sni.clone().filter(|s| !s.trim().is_empty()),
                            },
                            service_tag: svc_name.clone(),
                            next_peer: next_peer.clone(),
                            fallback_peers: fallback_peers.clone(),
                            qos: eff_qos,
                            guard: None,
                            bucket: pr_bucket.clone(),
                            antibot: pr_antibot.clone(),
                            waf: pr_waf.clone(),
                            geo: pr_geo.clone(),
                            intercept_errors: pr_intercept,
                            js_fp_beacon: pr_beacon,
                            cache: pr_cache.clone(),
                        });
                    }
                }

                for (hi, host) in hosts.iter().enumerate() {
                    let rule_name = if hosts.len() == 1 {
                        format!("svc:{svc_name}")
                    } else {
                        format!("svc:{svc_name}#{}", hi + 1)
                    };
                    ig_spec.ingress.rules.push(IngressRule {
                        name: Some(rule_name),
                        r#match: RuleMatch {
                            host: Some(host.clone()),
                            url_prefix: svc.url_prefix.clone().filter(|s| !s.trim().is_empty()),
                            source_cidrs: eff_cidrs.clone(),
                            sni: svc.sni.clone().filter(|s| !s.trim().is_empty()),
                        },
                        service_tag: svc_name.clone(),
                        next_peer: next_peer.clone(),
                        fallback_peers: fallback_peers.clone(),
                        qos: eff_qos,
                        guard: None,
                        bucket: svc_eff_bucket.clone(),
                        antibot: svc_eff_antibot.clone(),
                        waf: svc_eff_waf.clone(),
                        geo: svc_eff_geo.clone(),
                        intercept_errors: eff_intercept,
                        js_fp_beacon: eff_beacon,
                        cache: eff_cache.clone(),
                    });
                }
            }

            // Inject intermediate relay rules (deduplicated; detect conflicting next_peer)
            for idx in 1..hops.len().saturating_sub(1) {
                let relay_tag = &hops[idx];
                let hop_next = resolve_link_peer_tag(src, relay_tag, &hops[idx + 1]);
                if let Some(r_spec) = out.nodes.get_mut(relay_tag) {
                    if let Some(existing) = r_spec
                        .relay
                        .rules
                        .iter_mut()
                        .find(|r| r.service_tag == *svc_name)
                    {
                        existing.qos = existing.qos.max(eff_qos);
                        if existing.next_peer != hop_next {
                            errors.push(format!(
                                "service '{svc_name}' has conflicting relay next_peer on '{relay_tag}' ('{}' vs '{}')",
                                existing.next_peer, hop_next
                            ));
                        }
                    } else {
                        r_spec.relay.rules.push(RelayRule {
                            service_tag: svc_name.clone(),
                            next_peer: hop_next,
                            fallback_peers: Vec::new(),
                            qos: eff_qos,
                        });
                    }
                }
            }

            // Register intermediate relay rules for discovered alternate offload paths
            for alt in &alt_paths {
                for idx in 1..alt.len().saturating_sub(1) {
                    let relay_tag = &alt[idx];
                    let hop_next = resolve_link_peer_tag(src, relay_tag, &alt[idx + 1]);
                    if let Some(r_spec) = out.nodes.get_mut(relay_tag) {
                        if let Some(existing) = r_spec
                            .relay
                            .rules
                            .iter_mut()
                            .find(|r| r.service_tag == *svc_name)
                        {
                            existing.qos = existing.qos.max(eff_qos);
                            if existing.next_peer != hop_next
                                && !existing.fallback_peers.contains(&hop_next)
                            {
                                existing.fallback_peers.push(hop_next);
                            }
                        } else {
                            r_spec.relay.rules.push(RelayRule {
                                service_tag: svc_name.clone(),
                                next_peer: hop_next,
                                fallback_peers: Vec::new(),
                                qos: eff_qos,
                            });
                        }
                    }
                }
            }
        }

        // Auto-TLS: ensure Primary Maintainer has cert coverage & target_hops for every non-wildcard host
        if svc.auto_tls && !target_ingresses.is_empty() {
            if let Some((ref maint_tag, ref tpl_name)) = primary_maint {
                if let Some(tpl) = out.maintainer_templates.get_mut(tpl_name) {
                    for host in &hosts {
                        if host == "*" {
                            continue;
                        }
                        let covered_idx = tpl
                            .acme
                            .orders
                            .iter()
                            .position(|ord| cert_covers_host(&ord.domain, host));
                        let order = match covered_idx {
                            Some(i) => &mut tpl.acme.orders[i],
                            None => {
                                tpl.acme.orders.push(CertOrderConfig {
                                    domain: host.clone(),
                                    provider: None,
                                    target_nodes: Vec::new(),
                                    target_hops: BTreeMap::new(),
                                    renew_before_days: 30,
                                });
                                tpl.acme.orders.last_mut().unwrap()
                            }
                        };
                        for ig_tag in &target_ingresses {
                            if !order.target_nodes.contains(ig_tag) {
                                order.target_nodes.push(ig_tag.clone());
                            }
                            if ig_tag != maint_tag && !order.target_hops.contains_key(ig_tag) {
                                if let Some(m_hops) =
                                    find_mesh_path_bfs(maint_tag, ig_tag, src, &adj, false)
                                {
                                    order.target_hops.insert(ig_tag.clone(), m_hops);
                                }
                            }
                        }
                    }
                }
            } else {
                warnings.push(format!(
                    "service '{svc_name}' enables auto_tls, but no primary maintainer node is configured"
                ));
            }
        }
    }

    out
}

/// Full topology compiler supporting cluster-wide logger HMAC key injection for accurate cross-node UV.
pub fn compile_topology_full(
    topo: &TopologySpec,
    control_signing_public_key: &str,
    control_link_public_key: &str,
    node_pubkeys: &HashMap<String, String>,
    maintainer_keys: &HashMap<String, (String, String)>,
    require_pinned_pubkeys: bool,
    cluster_hmac_key: Option<&str>,
) -> (CompileReport, BTreeMap<String, NodeConfig>) {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let expanded_topo = expand_declarative_services(topo, &mut errors, &mut warnings);
    let topo = &expanded_topo;
    let mut peer_map: HashMap<String, Vec<PeerConfig>> = HashMap::new();
    let mut adj: HashMap<String, HashSet<String>> = HashMap::new();

    // Pre-resolve effective link listeners, ingress configs (with global templates/defaults), and egress configs
    let resolved_listeners: HashMap<String, LinkListenConfig> = topo
        .nodes
        .iter()
        .filter_map(|(tag, spec)| {
            spec.link_listener.as_ref().map(|ll| {
                (
                    tag.clone(),
                    resolve_link_listener(ll, &topo.defaults.link_listener),
                )
            })
        })
        .collect();

    let resolved_ingress: HashMap<String, IngressConfig> = topo
        .nodes
        .iter()
        .filter(|(_, spec)| spec.roles.ingress)
        .map(|(tag, spec)| {
            (
                tag.clone(),
                resolve_ingress_config(
                    &spec.ingress,
                    &topo.defaults.ingress,
                    &topo.defaults.guard,
                    &topo.defaults.pages,
                    &topo.bucket_templates,
                    &topo.antibot_templates,
                    &topo.waf_templates,
                    &topo.geo_templates,
                ),
            )
        })
        .collect();

    let resolved_egress: HashMap<String, EgressConfig> = topo
        .nodes
        .iter()
        .filter(|(_, spec)| spec.roles.egress)
        .map(|(tag, spec)| {
            (
                tag.clone(),
                resolve_egress_config(&spec.egress, &topo.defaults.egress, &topo.defaults.pages),
            )
        })
        .collect();

    // 0. Validate global logger, global templates, custom pages, node tags, guards, buckets, CIDRs, and maintainer templates
    validate_custom_pages(&topo.defaults.pages, "defaults", &mut errors);
    if let Some(ref gl) = topo.global_logger {
        if !gl.hmac_key.is_empty() && is_weak_secret(&gl.hmac_key) {
            errors.push(
                "global_logger.hmac_key uses a weak or default secret; provide >=16 random chars or leave empty to auto-generate".into(),
            );
        }
    }
    if !topo.defaults.ingress.clearance_secret.is_empty()
        && is_weak_secret(&topo.defaults.ingress.clearance_secret)
    {
        warnings.push(
            "defaults.ingress.clearance_secret uses a weak or default secret; set a high-entropy random secret (>=16 chars)".into(),
        );
    }
    validate_geoip_config(
        &topo.defaults.ingress.geoip,
        "defaults.ingress.geoip",
        &mut errors,
    );
    if let Some(ref bname) = opt_non_empty(&topo.defaults.ingress.default_bucket) {
        if !topo.bucket_templates.contains_key(bname) {
            warnings.push(format!(
                "defaults.ingress.default_bucket '{bname}' not found in bucket_templates (must exist on each ingress node)"
            ));
        }
    }
    if let Some(ref aname) = opt_non_empty(&topo.defaults.ingress.default_antibot) {
        if !topo.antibot_templates.contains_key(aname) {
            warnings.push(format!(
                "defaults.ingress.default_antibot '{aname}' not found in antibot_templates (must exist on each ingress node)"
            ));
        }
    }
    if let Some(ref wname) = opt_non_empty(&topo.defaults.ingress.default_waf) {
        if !topo.waf_templates.contains_key(wname) {
            warnings.push(format!(
                "defaults.ingress.default_waf '{wname}' not found in waf_templates (must exist on each ingress node)"
            ));
        }
    }
    if let Some(ref gname) = opt_non_empty(&topo.defaults.ingress.default_geo) {
        if !topo.geo_templates.contains_key(gname) {
            warnings.push(format!(
                "defaults.ingress.default_geo '{gname}' not found in geo_templates (must exist on each ingress node)"
            ));
        }
    }
    for (b_name, b) in &topo.bucket_templates {
        validate_set_name(b_name, "bucket_template", &mut errors);
        validate_rate_limit_bucket(b, &format!("bucket_templates '{b_name}'"), &mut errors);
    }
    for (w_name, _) in &topo.waf_templates {
        validate_set_name(w_name, "waf_template", &mut errors);
    }
    for (g_name, geo) in &topo.geo_templates {
        validate_set_name(g_name, "geo_template", &mut errors);
        validate_geo_policy_cfg(
            geo,
            &format!("geo_templates '{g_name}'"),
            &mut errors,
        );
    }
    for (a_name, ab) in &topo.antibot_templates {
        validate_set_name(a_name, "antibot_template", &mut errors);
        validate_cidr_list(
            &ab.allow_cidrs,
            &format!("antibot_templates '{a_name}'.allow_cidrs"),
            &mut errors,
        );
        validate_cidr_list(
            &ab.deny_cidrs,
            &format!("antibot_templates '{a_name}'.deny_cidrs"),
            &mut errors,
        );
        if let Some(ref geo) = ab.geo {
            validate_geo_policy_cfg(
                geo,
                &format!("antibot_templates '{a_name}'.geo"),
                &mut errors,
            );
        }
    }

    for (dom_key, binding) in &topo.domains {
        if let Err(e) = validate_dns_domain(dom_key) {
            errors.push(format!("domains '{dom_key}': {e}"));
        } else if dom_key.trim() == "*" {
            errors.push("domains key '*' is not a valid DNS domain".into());
        }
        let prov = binding.provider.trim();
        if prov.is_empty() {
            errors.push(format!(
                "domain '{dom_key}' is missing DNS provider account"
            ));
        } else if !topo.dns_providers.contains_key(prov) {
            errors.push(format!(
                "domain '{dom_key}' references unknown dns_provider '{prov}'"
            ));
        }
        if let Some(ref root) = binding.root_domain {
            let rt = root.trim().trim_end_matches('.');
            if !rt.is_empty() {
                if rt.contains('*') {
                    errors.push(format!(
                        "domain '{dom_key}' root_domain '{root}' must not be a wildcard"
                    ));
                } else if let Err(e) = validate_dns_domain(rt) {
                    errors.push(format!("domain '{dom_key}' root_domain: {e}"));
                } else {
                    let dom_norm = dom_key
                        .trim()
                        .trim_start_matches("*.")
                        .trim_end_matches('.')
                        .to_ascii_lowercase();
                    let rt_lower = rt.to_ascii_lowercase();
                    if dom_norm != rt_lower && !dom_norm.ends_with(&format!(".{rt_lower}")) {
                        errors.push(format!(
                            "domain '{dom_key}' does not belong to configured root_domain '{root}'"
                        ));
                    }
                }
            }
        }
        let mut seen_lines = HashSet::new();
        for (ri, lr) in binding.line_routes.iter().enumerate() {
            let line = lr.line.trim();
            if line.is_empty()
                || line.len() > 64
                || !line
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                errors.push(format!(
                    "domain '{dom_key}' line_routes[{ri}] has invalid line code '{}'",
                    lr.line
                ));
            } else if !seen_lines.insert(line.to_ascii_lowercase()) {
                warnings.push(format!(
                    "domain '{dom_key}' defines multiple line_routes entries for line '{line}'"
                ));
            }
            if !lr.enabled {
                continue;
            }
            if lr.target_nodes.is_empty() && lr.values.is_empty() {
                warnings.push(format!(
                    "domain '{dom_key}' line '{line}' has no target_nodes or explicit values"
                ));
            }
            for target in &lr.target_nodes {
                match topo.nodes.get(target) {
                    None => errors.push(format!(
                        "domain '{dom_key}' line '{line}' references unknown node '{target}'"
                    )),
                    Some(n) if n.external_ips.is_empty() && lr.values.is_empty() => warnings.push(
                        format!(
                            "domain '{dom_key}' line '{line}' targets node '{target}' which has no external_ips configured"
                        ),
                    ),
                    _ => {}
                }
            }
            for raw_val in &lr.values {
                let v = raw_val.trim();
                match lr.record_type {
                    DomainLineRecordType::Auto => match v.parse::<IpAddr>() {
                        Ok(ip) => {
                            let c = canonical_ip(ip);
                            if c.is_unspecified() || c.is_multicast() {
                                errors.push(format!(
                                    "domain '{dom_key}' line '{line}' value '{raw_val}' must be a valid unicast IP"
                                ));
                            }
                        }
                        Err(_) => errors.push(format!(
                            "domain '{dom_key}' line '{line}' value '{raw_val}' is not a valid IP address"
                        )),
                    },
                    DomainLineRecordType::Cname => {
                        let clean = v.trim_end_matches('.');
                        if clean.contains('*') || validate_dns_domain(clean).is_err() {
                            errors.push(format!(
                                "domain '{dom_key}' line '{line}' CNAME target '{raw_val}' is not a valid DNS domain"
                            ));
                        }
                    }
                }
            }
        }
    }

    for (node_tag, spec) in &topo.nodes {
        if let Err(e) = validate_identifier(node_tag, "node_tag") {
            errors.push(e.to_string());
        }
        if let Some(ref ll) = spec.link_listener {
            if ll.listen_addr.trim().is_empty() {
                errors.push(format!("node '{node_tag}' link_listener has empty listen_addr"));
            } else {
                validate_transport_address(
                    &ll.listen_addr,
                    &format!("node '{node_tag}' link_listener"),
                    true,
                    &mut errors,
                );
            }
        }
        validate_custom_pages(
            &spec.ingress.pages,
            &format!("node '{node_tag}'.ingress"),
            &mut errors,
        );
        validate_custom_pages(
            &spec.egress.pages,
            &format!("node '{node_tag}'.egress"),
            &mut errors,
        );
        for raw_ip in &spec.external_ips {
            let trimmed = raw_ip.trim();
            match trimmed.parse::<IpAddr>() {
                Ok(ip) => {
                    let canon = canonical_ip(ip);
                    if canon.is_unspecified() || canon.is_multicast() {
                        errors.push(format!(
                            "node '{node_tag}' external_ip '{raw_ip}' must be a valid unicast IP"
                        ));
                    } else if canon.is_loopback() {
                        warnings.push(format!(
                            "node '{node_tag}' external_ip '{raw_ip}' is a loopback address"
                        ));
                    }
                }
                Err(_) => {
                    errors.push(format!(
                        "node '{node_tag}' has invalid external_ip '{raw_ip}'"
                    ));
                }
            }
        }
        if let Some(ing) = resolved_ingress.get(node_tag) {
            for listener in &ing.listeners {
                if listener.tls && !listener.effective_tls12() && !listener.effective_tls13() {
                    errors.push(format!(
                        "ingress '{}' listener '{}' has tls: true but both tls12 and tls13 are disabled",
                        node_tag, listener.listen_addr
                    ));
                }
                if listener.http3 && !listener.tls {
                    warnings.push(format!(
                        "ingress '{}' listener '{}' sets http3: true without tls: true; HTTP/3 requires TLS 1.3 and will not start",
                        node_tag, listener.listen_addr
                    ));
                } else if listener.http3 && listener.tls && !listener.effective_tls13() {
                    warnings.push(format!(
                        "ingress '{}' listener '{}' sets http3: true with tls13: false; HTTP/3 requires TLS 1.3 and will not start",
                        node_tag, listener.listen_addr
                    ));
                }
            }
            validate_geoip_config(
                &ing.geoip,
                &format!("ingress '{node_tag}'.geoip"),
                &mut errors,
            );
            for (b_name, b) in &spec.ingress.rate_limit_buckets {
                validate_set_name(
                    b_name,
                    &format!("ingress '{node_tag}'.rate_limit_buckets"),
                    &mut errors,
                );
                validate_rate_limit_bucket(
                    b,
                    &format!("ingress '{node_tag}' rate_limit_bucket '{b_name}'"),
                    &mut errors,
                );
            }
            for a_name in spec.ingress.antibot_sets.keys() {
                validate_set_name(
                    a_name,
                    &format!("ingress '{node_tag}'.antibot_sets"),
                    &mut errors,
                );
            }
            for w_name in spec.ingress.waf_sets.keys() {
                validate_set_name(
                    w_name,
                    &format!("ingress '{node_tag}'.waf_sets"),
                    &mut errors,
                );
            }
            for (g_name, geo) in &spec.ingress.geo_sets {
                validate_set_name(
                    g_name,
                    &format!("ingress '{node_tag}'.geo_sets"),
                    &mut errors,
                );
                validate_geo_policy_cfg(
                    geo,
                    &format!("ingress '{node_tag}'.geo_sets '{g_name}'"),
                    &mut errors,
                );
            }
            if let Some(ref bname) = ing.default_bucket {
                if !ing.rate_limit_buckets.contains_key(bname) {
                    errors.push(format!(
                        "ingress '{node_tag}' default_bucket references undefined bucket '{bname}'"
                    ));
                }
            }
            if let Some(ref aname) = ing.default_antibot {
                if !ing.antibot_sets.contains_key(aname) {
                    errors.push(format!(
                        "ingress '{node_tag}' default_antibot references undefined antibot set '{aname}'"
                    ));
                }
            }
            if let Some(ref wname) = ing.default_waf {
                if !ing.waf_sets.contains_key(wname) {
                    errors.push(format!(
                        "ingress '{node_tag}' default_waf references undefined waf set '{wname}'"
                    ));
                }
            }
            if let Some(ref gname) = ing.default_geo {
                if !ing.geo_sets.contains_key(gname) {
                    errors.push(format!(
                        "ingress '{node_tag}' default_geo references undefined geoblock set '{gname}'"
                    ));
                }
            }
            let uses_any_guard = ing.rules.iter().any(|r| {
                r.guard
                    .as_deref()
                    .map(|g| !g.trim().is_empty())
                    .unwrap_or(false)
                    || r.antibot
                        .as_deref()
                        .map(|a| !a.trim().is_empty())
                        .unwrap_or(false)
            });
            if (uses_any_guard || !spec.ingress.guards.is_empty() || !ing.antibot_sets.is_empty())
                && is_weak_secret(&ing.clearance_secret)
            {
                warnings.push(format!(
                    "ingress node '{node_tag}' uses a weak or default clearance_secret; set a high-entropy random secret (>=16 chars) on the node or in defaults.ingress"
                ));
            }
            for (a_name, ab) in &ing.antibot_sets {
                validate_cidr_list(
                    &ab.allow_cidrs,
                    &format!("ingress '{node_tag}' antibot_set '{a_name}'.allow_cidrs"),
                    &mut errors,
                );
                validate_cidr_list(
                    &ab.deny_cidrs,
                    &format!("ingress '{node_tag}' antibot_set '{a_name}'.deny_cidrs"),
                    &mut errors,
                );
                if let Some(ref geo) = ab.geo {
                    validate_geo_policy_cfg(
                        geo,
                        &format!("ingress '{node_tag}' antibot_set '{a_name}'.geo"),
                        &mut errors,
                    );
                }
            }
            for (g_name, g) in &ing.guards {
                validate_cidr_list(
                    &g.allow_cidrs,
                    &format!("ingress '{node_tag}' guard '{g_name}'.allow_cidrs"),
                    &mut errors,
                );
                validate_cidr_list(
                    &g.deny_cidrs,
                    &format!("ingress '{node_tag}' guard '{g_name}'.deny_cidrs"),
                    &mut errors,
                );
                if let Some(ref geo) = g.geo {
                    validate_geo_policy_cfg(
                        geo,
                        &format!("ingress '{node_tag}' guard '{g_name}'.geo"),
                        &mut errors,
                    );
                }
                if let Some(ref bname) = g.rate_limit_bucket {
                    if !bname.trim().is_empty() && !ing.rate_limit_buckets.contains_key(bname) {
                        errors.push(format!(
                            "ingress '{node_tag}' guard '{g_name}' references undefined rate_limit_bucket '{bname}'"
                        ));
                    }
                }
            }
            for rule in &ing.rules {
                let rule_label = rule.name.as_deref().unwrap_or(&rule.service_tag);
                let host_pat = rule.r#match.host.as_deref().map(str::trim).unwrap_or("");
                if host_pat.is_empty() {
                    errors.push(format!(
                        "ingress '{node_tag}' rule '{rule_label}' must specify match.host (enter '*' explicitly to accept all hosts)"
                    ));
                } else if host_pat == "*" {
                    warnings.push(format!(
                        "ingress '{node_tag}' rule '{rule_label}' uses wildcard host '*' (accepts all Host headers)"
                    ));
                }
                validate_cidr_list(
                    &rule.r#match.source_cidrs,
                    &format!(
                        "ingress '{node_tag}' rule '{}' source_cidrs",
                        rule.service_tag
                    ),
                    &mut errors,
                );
                if let Some(ref bname) = rule.bucket {
                    if !bname.trim().is_empty() && !ing.rate_limit_buckets.contains_key(bname) {
                        errors.push(format!(
                            "ingress '{node_tag}' rule '{}' references undefined bucket '{bname}'",
                            rule.service_tag
                        ));
                    }
                }
                if let Some(ref aname) = rule.antibot {
                    if !aname.trim().is_empty() && !ing.antibot_sets.contains_key(aname) {
                        errors.push(format!(
                            "ingress '{node_tag}' rule '{}' references undefined antibot set '{aname}'",
                            rule.service_tag
                        ));
                    }
                }
                if let Some(ref wname) = rule.waf {
                    if !wname.trim().is_empty() && !ing.waf_sets.contains_key(wname) {
                        errors.push(format!(
                            "ingress '{node_tag}' rule '{}' references undefined waf set '{wname}'",
                            rule.service_tag
                        ));
                    }
                }
                if let Some(ref gname) = rule.guard {
                    if !gname.trim().is_empty() && !ing.guards.contains_key(gname) {
                        errors.push(format!(
                            "ingress '{node_tag}' rule '{}' references undefined guard '{gname}'",
                            rule.service_tag
                        ));
                    }
                }
            }
        }
        if spec.roles.maintainer {
            if let Some(ref tpl) = spec.maintainer_template {
                if !tpl.trim().is_empty() && !topo.maintainer_templates.contains_key(tpl) {
                    errors.push(format!(
                        "maintainer '{node_tag}' references undefined maintainer_template '{tpl}'"
                    ));
                }
            }
        }
    }

    // 1. Validate links and build per-node Peer lists
    for link in &topo.links {
        if !topo.nodes.contains_key(&link.from) {
            errors.push(format!(
                "link references unknown source node '{}'",
                link.from
            ));
            continue;
        }
        if !topo.nodes.contains_key(&link.to) {
            errors.push(format!("link references unknown target node '{}'", link.to));
            continue;
        }
        if link.from == link.to {
            errors.push(format!("self-link on node '{}' is not allowed", link.from));
            continue;
        }

        let target_pk = node_pubkeys
            .get(&link.to)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let source_pk = node_pubkeys
            .get(&link.from)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if target_pk.is_none() {
            let msg = format!(
                "link '{} -> {}' target node '{}' is not enrolled (missing pinned public_key)",
                link.from, link.to, link.to
            );
            if require_pinned_pubkeys {
                errors.push(msg);
            } else {
                warnings.push(msg);
            }
        }
        if source_pk.is_none() && matches!(link.mode, LinkMode::Tunnel | LinkMode::OnDemand) {
            let msg = format!(
                "link '{} -> {}' source node '{}' is not enrolled (missing pinned public_key)",
                link.from, link.to, link.from
            );
            if require_pinned_pubkeys {
                errors.push(msg);
            } else {
                warnings.push(msg);
            }
        }

        for ep in &link.endpoints {
            validate_endpoint_address(
                &ep.address,
                &format!("link '{} -> {}'", link.from, link.to),
                &mut errors,
            );
            if let Some(target_ll) = resolved_listeners.get(&link.to) {
                let listener_scheme = endpoint_scheme(&target_ll.listen_addr);
                let ep_scheme = endpoint_scheme(&ep.address);
                if !target_ll.listen_addr.trim().is_empty() && ep_scheme != listener_scheme {
                    warnings.push(format!(
                        "link '{} -> {}' endpoint '{}' uses '{ep_scheme}' transport while target '{}' link_listener listens on '{listener_scheme}'",
                        link.from, link.to, ep.address, link.to
                    ));
                }
            }
        }

        let mut link_direction_valid = true;
        match link.mode {
            LinkMode::OnDemand => {
                if link.endpoints.is_empty() {
                    errors.push(format!(
                        "on-demand link '{} -> {}' must specify at least one endpoint",
                        link.from, link.to
                    ));
                }
                let target_listener = resolved_listeners.get(&link.to);
                if !target_listener
                    .map(|l| l.effective_allow_on_demand())
                    .unwrap_or(false)
                {
                    errors.push(format!(
                        "on-demand link '{} -> {}' target '{}' does not enable link_listener.allow_on_demand",
                        link.from, link.to, link.to
                    ));
                }
            }
            LinkMode::Tunnel => match link.tunnel_direction {
                Some(TunnelDirection::Outbound) | None => {
                    if link.endpoints.is_empty() {
                        errors.push(format!(
                            "tunnel outbound link '{} -> {}' must specify at least one endpoint",
                            link.from, link.to
                        ));
                    }
                    let target_listener = resolved_listeners.get(&link.to);
                    if !target_listener
                        .map(|l| l.effective_allow_tunnel())
                        .unwrap_or(false)
                    {
                        errors.push(format!(
                            "tunnel outbound link '{} -> {}' target '{}' does not enable link_listener.allow_tunnel",
                            link.from, link.to, link.to
                        ));
                    }
                }
                Some(TunnelDirection::Inbound) => {
                    link_direction_valid = false;
                    errors.push(format!(
                        "tunnel link '{} -> {}' cannot use 'inbound' in topology; tunnel links always dial 'from -> to' (outbound) — swap 'from' and 'to' instead",
                        link.from, link.to
                    ));
                }
            },
        }
        let peer_tag = link.peer_tag.clone().unwrap_or_else(|| link.to.clone());

        let list = peer_map.entry(link.from.clone()).or_default();
        if list.iter().any(|p| p.peer_tag == peer_tag) {
            errors.push(format!(
                "duplicate peer_tag '{}' on node '{}'",
                peer_tag, link.from
            ));
            continue;
        }
        list.push(PeerConfig {
            peer_tag,
            node_tag: link.to.clone(),
            public_key: target_pk,
            pubkey_fingerprint: None,
            mode: link.mode,
            tunnel_direction: link.tunnel_direction,
            expected_client_addr: link.expected_client_addr.clone(),
            endpoints: link.endpoints.clone(),
            max_bandwidth_bps: link.max_bandwidth_bps,
        });
        if link_direction_valid {
            adj.entry(link.from.clone())
                .or_default()
                .insert(link.to.clone());
        }

        if link.mode == LinkMode::OnDemand && !link.bidirectional && link_direction_valid {
            let rev_list = peer_map.entry(link.to.clone()).or_default();
            if !rev_list.iter().any(|p| p.node_tag == link.from) {
                let rev_peer_tag = if rev_list.iter().any(|p| p.peer_tag == link.from) {
                    format!("{}-inbound", link.from)
                } else {
                    link.from.clone()
                };
                rev_list.push(PeerConfig {
                    peer_tag: rev_peer_tag,
                    node_tag: link.from.clone(),
                    public_key: source_pk.clone(),
                    pubkey_fingerprint: None,
                    mode: LinkMode::OnDemand,
                    tunnel_direction: None,
                    expected_client_addr: link.expected_client_addr.clone(),
                    endpoints: vec![],
                    max_bandwidth_bps: link.max_bandwidth_bps,
                });
            }
        }

        if link.mode == LinkMode::OnDemand && link.bidirectional {
            if link.reverse_endpoints.is_empty() {
                if link_direction_valid {
                    let rev_list = peer_map.entry(link.to.clone()).or_default();
                    if !rev_list.iter().any(|p| p.node_tag == link.from) {
                        let rev_peer_tag = if rev_list.iter().any(|p| p.peer_tag == link.from) {
                            format!("{}-inbound", link.from)
                        } else {
                            link.from.clone()
                        };
                        rev_list.push(PeerConfig {
                            peer_tag: rev_peer_tag,
                            node_tag: link.from.clone(),
                            public_key: source_pk.clone(),
                            pubkey_fingerprint: None,
                            mode: LinkMode::OnDemand,
                            tunnel_direction: None,
                            expected_client_addr: link.expected_client_addr.clone(),
                            endpoints: vec![],
                            max_bandwidth_bps: link.max_bandwidth_bps,
                        });
                    }
                }
            } else {
                let source_listener = resolved_listeners.get(&link.from);
                if !source_listener
                    .map(|l| l.effective_allow_on_demand())
                    .unwrap_or(false)
                {
                    errors.push(format!(
                        "bidirectional on-demand link '{} -> {}' source '{}' does not enable link_listener.allow_on_demand",
                        link.from, link.to, link.from
                    ));
                }
                for ep in &link.reverse_endpoints {
                    validate_endpoint_address(
                        &ep.address,
                        &format!("link '{} -> {}' reverse", link.from, link.to),
                        &mut errors,
                    );
                    if let Some(src_ll) = resolved_listeners.get(&link.from) {
                        let listener_scheme = endpoint_scheme(&src_ll.listen_addr);
                        let ep_scheme = endpoint_scheme(&ep.address);
                        if !src_ll.listen_addr.trim().is_empty() && ep_scheme != listener_scheme {
                            warnings.push(format!(
                                "link '{} -> {}' reverse endpoint '{}' uses '{ep_scheme}' transport while source '{}' link_listener listens on '{listener_scheme}'",
                                link.from, link.to, ep.address, link.from
                            ));
                        }
                    }
                }
                let rev_list = peer_map.entry(link.to.clone()).or_default();
                if !rev_list.iter().any(|p| p.peer_tag == link.from) {
                    adj.entry(link.to.clone())
                        .or_default()
                        .insert(link.from.clone());
                    rev_list.push(PeerConfig {
                        peer_tag: link.from.clone(),
                        node_tag: link.from.clone(),
                        public_key: source_pk.clone(),
                        pubkey_fingerprint: None,
                        mode: LinkMode::OnDemand,
                        tunnel_direction: None,
                        expected_client_addr: None,
                        endpoints: link.reverse_endpoints.clone(),
                        max_bandwidth_bps: link.max_bandwidth_bps,
                    });
                } else {
                    adj.entry(link.to.clone())
                        .or_default()
                        .insert(link.from.clone());
                }
            }
        }

        if link.mode == LinkMode::Tunnel && link_direction_valid {
            adj.entry(link.to.clone())
                .or_default()
                .insert(link.from.clone());
            let rev_list = peer_map.entry(link.to.clone()).or_default();
            if !rev_list
                .iter()
                .any(|p| p.node_tag == link.from && p.mode == LinkMode::Tunnel)
            {
                let rev_peer_tag = if rev_list.iter().any(|p| p.peer_tag == link.from) {
                    format!("{}-tunnel", link.from)
                } else {
                    link.from.clone()
                };
                rev_list.push(PeerConfig {
                    peer_tag: rev_peer_tag,
                    node_tag: link.from.clone(),
                    public_key: source_pk,
                    pubkey_fingerprint: None,
                    mode: LinkMode::Tunnel,
                    tunnel_direction: Some(TunnelDirection::Inbound),
                    expected_client_addr: link.expected_client_addr.clone(),
                    endpoints: vec![],
                    max_bandwidth_bps: link.max_bandwidth_bps,
                });
            }
        }
    }

    // 2. Collect trusted Maintainer public keys for ingress nodes
    let mut trusted_maintainers = Vec::new();
    for (tag, spec) in &topo.nodes {
        if spec.roles.maintainer {
            if spec.roles.ingress || spec.roles.egress || spec.roles.relay {
                warnings.push(format!(
                    "node '{}' enables maintainer alongside user-traffic roles; maintainer should not carry user traffic",
                    tag
                ));
            }
            if let Some((_, pubk)) = maintainer_keys.get(tag) {
                trusted_maintainers.push(TrustedMaintainer {
                    node_tag: tag.clone(),
                    public_key: pubk.clone(),
                });
            }
        }
    }

    // 3. Validate egress ACL references and duplicate backend warnings
    let mut backend_owners: HashMap<String, Vec<String>> = HashMap::new();
    for (node_tag, spec) in &topo.nodes {
        for (svc_tag, svc) in &spec.egress.services {
            backend_owners
                .entry(format!("{node_tag}:{}", svc.backend))
                .or_default()
                .push(svc_tag.clone());
            for allowed in &svc.allow_from {
                if !topo.nodes.contains_key(allowed) {
                    errors.push(format!(
                        "egress '{}' service '{}' allow_from references unknown node '{}'",
                        node_tag, svc_tag, allowed
                    ));
                }
            }
        }
    }
    for (backend, tags) in backend_owners {
        if tags.len() > 1 {
            warnings.push(format!(
                "duplicate backend '{}' shared by service tags {:?}",
                backend, tags
            ));
        }
    }

    // Helper: resolve peer_tag prioritizing exact peer_tag match over node_tag fallback
    let resolve_peer = |node: &str, next_peer_tag: &str| -> Option<String> {
        let list = peer_map.get(node)?;
        list.iter()
            .find(|p| p.peer_tag == next_peer_tag)
            .or_else(|| list.iter().find(|p| p.node_tag == next_peer_tag))
            .map(|p| p.node_tag.clone())
    };

    // 4. Cross-node path tracing for every ingress rule (loop & reachability verification)
    let mut paths: Vec<ServiceRouteTrace> = Vec::new();
    for (ingress_tag, spec) in &topo.nodes {
        if !spec.roles.ingress {
            continue;
        }
        for rule in &spec.ingress.rules {
            let mut visited = HashSet::new();
            visited.insert(ingress_tag.clone());
            let mut cur_node = ingress_tag.clone();
            let mut next_peer_tag = rule.next_peer.clone();
            let mut trace_hops = vec![ingress_tag.clone()];
            let mut trace_backend = None;
            let mut trace_err: Option<String> = None;

            loop {
                if next_peer_tag == cur_node || next_peer_tag.eq_ignore_ascii_case("local") {
                    let node_spec = &topo.nodes[&cur_node];
                    if !node_spec.roles.egress
                        || !node_spec.egress.services.contains_key(&rule.service_tag)
                    {
                        let msg = format!(
                            "ingress '{}' rule '{}' targets local egress '{}' which does not define service '{}'",
                            ingress_tag, rule.service_tag, cur_node, rule.service_tag
                        );
                        errors.push(msg.clone());
                        trace_err = Some(msg);
                    } else {
                        let svc = &resolved_egress[&cur_node].services[&rule.service_tag];
                        trace_backend = Some(svc.backend.clone());
                        if !svc.effective_allow_any_origin()
                            && !svc.allow_from.contains(ingress_tag)
                        {
                            let msg = format!(
                                "ACL mismatch: egress '{}' service '{}' does not allow origin '{}'",
                                cur_node, rule.service_tag, ingress_tag
                            );
                            errors.push(msg.clone());
                            trace_err = Some(msg);
                        }
                    }
                    break;
                }

                let Some(next_node) = resolve_peer(&cur_node, &next_peer_tag) else {
                    let msg = format!(
                        "unreachable route for service '{}' from '{}': node '{}' has no peer '{}'",
                        rule.service_tag, ingress_tag, cur_node, next_peer_tag
                    );
                    errors.push(msg.clone());
                    trace_err = Some(msg);
                    break;
                };

                trace_hops.push(next_node.clone());
                if !visited.insert(next_node.clone()) {
                    let msg = format!(
                        "routing loop detected for service '{}' starting at '{}' hitting '{}'",
                        rule.service_tag, ingress_tag, next_node
                    );
                    errors.push(msg.clone());
                    trace_err = Some(msg);
                    break;
                }

                let next_spec = &topo.nodes[&next_node];
                if next_spec.roles.egress
                    && next_spec.egress.services.contains_key(&rule.service_tag)
                {
                    let svc = &resolved_egress[&next_node].services[&rule.service_tag];
                    trace_backend = Some(svc.backend.clone());
                    if !svc.effective_allow_any_origin() && !svc.allow_from.contains(ingress_tag) {
                        let msg = format!(
                            "ACL mismatch: egress '{}' service '{}' does not allow origin '{}'",
                            next_node, rule.service_tag, ingress_tag
                        );
                        errors.push(msg.clone());
                        trace_err = Some(msg);
                    }
                    break;
                }

                if next_spec.roles.relay {
                    if let Some(rr) = next_spec
                        .relay
                        .rules
                        .iter()
                        .find(|r| r.service_tag == rule.service_tag)
                    {
                        cur_node = next_node;
                        next_peer_tag = rr.next_peer.clone();
                        continue;
                    }
                }

                let msg = format!(
                    "dead-end route for service '{}' from '{}': reached '{}' which has neither egress service nor relay rule",
                    rule.service_tag, ingress_tag, next_node
                );
                errors.push(msg.clone());
                trace_err = Some(msg);
                break;
            }

            for fb in &rule.fallback_peers {
                if resolve_peer(ingress_tag, fb).is_none() {
                    errors.push(format!(
                        "ingress '{}' service '{}' fallback_peer '{}' is not a configured peer",
                        ingress_tag, rule.service_tag, fb
                    ));
                }
            }

            paths.push(ServiceRouteTrace {
                ingress: ingress_tag.clone(),
                rule_name: rule.name.clone(),
                service_tag: rule.service_tag.clone(),
                hops: trace_hops,
                backend: trace_backend,
                valid: trace_err.is_none(),
                error: trace_err,
            });
        }
    }

    // 4b. Validate standalone/orphan relay rules (duplicates, missing peers, and relay-only loops)
    for (relay_tag, spec) in &topo.nodes {
        if !spec.roles.relay {
            continue;
        }
        let mut seen_tags = HashSet::new();
        for rr in &spec.relay.rules {
            if !seen_tags.insert(rr.service_tag.as_str()) {
                errors.push(format!(
                    "relay '{}' has duplicate rule for service_tag '{}'",
                    relay_tag, rr.service_tag
                ));
            }
            for fb in &rr.fallback_peers {
                if resolve_peer(relay_tag, fb).is_none() {
                    errors.push(format!(
                        "relay '{}' rule for '{}' references unknown fallback_peer '{}'",
                        relay_tag, rr.service_tag, fb
                    ));
                }
            }
            let mut visited = HashSet::new();
            visited.insert(relay_tag.clone());
            let mut cur = relay_tag.clone();
            let mut np = rr.next_peer.clone();
            loop {
                let Some(next) = resolve_peer(&cur, &np) else {
                    errors.push(format!(
                        "relay '{}' rule for '{}' references unknown peer '{}'",
                        cur, rr.service_tag, np
                    ));
                    break;
                };
                if !visited.insert(next.clone()) {
                    errors.push(format!(
                        "relay routing loop detected for service '{}' starting at '{}' hitting '{}'",
                        rr.service_tag, relay_tag, next
                    ));
                    break;
                }
                let next_spec = &topo.nodes[&next];
                if next_spec.roles.egress && next_spec.egress.services.contains_key(&rr.service_tag)
                {
                    break;
                }
                if next_spec.roles.relay {
                    if let Some(next_rr) = next_spec
                        .relay
                        .rules
                        .iter()
                        .find(|r| r.service_tag == rr.service_tag)
                    {
                        cur = next;
                        np = next_rr.next_peer.clone();
                        continue;
                    }
                }
                break;
            }
        }
    }

    // 5. Validate Hop Tables (maintainer_hops)
    for (node_tag, spec) in &topo.nodes {
        let is_self_maintainer_hop = spec.roles.maintainer
            && spec.maintainer_hops.len() == 1
            && spec.maintainer_hops[0] == *node_tag;
        if !spec.maintainer_hops.is_empty() && !is_self_maintainer_hop {
            validate_hop_path(
                &spec.maintainer_hops,
                node_tag,
                None,
                true,
                &adj,
                topo,
                &mut errors,
                &format!("node '{node_tag}' maintainer_hops"),
            );
        }
    }

    // Build consistent cluster-wide LoggerConfig (so all nodes share the exact same IP HMAC key for UV!)
    let mut effective_logger: LoggerConfig = topo.global_logger.clone().unwrap_or_default();
    effective_logger.segment.max_recent_logs =
        effective_logger.segment.max_recent_logs.clamp(100, 10_000);
    effective_logger.protection.max_records_per_sec = effective_logger
        .protection
        .max_records_per_sec
        .clamp(10, 100_000);
    effective_logger.protection.max_per_ip_per_sec = effective_logger
        .protection
        .max_per_ip_per_sec
        .clamp(1, 50_000);
    effective_logger.protection.max_bytes_per_min = effective_logger
        .protection
        .max_bytes_per_min
        .clamp(64 * 1024, 512 * 1024 * 1024);
    effective_logger.protection.dedup_window_secs =
        effective_logger.protection.dedup_window_secs.clamp(0, 300);
    effective_logger.protection.warn_rate_per_sec =
        effective_logger.protection.warn_rate_per_sec.clamp(1, 1000);
    clamp_maintainer_retention(&mut effective_logger.retention);
    if effective_logger.hmac_key.trim().is_empty() {
        if let Some(ck) = cluster_hmac_key.filter(|k| !k.trim().is_empty()) {
            effective_logger.hmac_key = ck.to_string();
        }
    }

    // 6. Emit compiled NodeConfig for each node (with least-privilege role secret scoping!)
    let mut compiled = BTreeMap::new();
    for (node_tag, spec) in &topo.nodes {
        let mut maint_cfg = if spec.roles.maintainer {
            let mut mc = spec
                .maintainer_template
                .as_ref()
                .and_then(|t| topo.maintainer_templates.get(t))
                .cloned()
                .unwrap_or_default();
            // Propagate cluster logger settings (hmac_key, store_raw_ip, DoS protection, recent log & retention policies) into Maintainer unless explicitly set
            if mc.logger.hmac_key.trim().is_empty() {
                mc.logger.hmac_key = effective_logger.hmac_key.clone();
            }
            if effective_logger.store_raw_ip {
                mc.logger.store_raw_ip = true;
            }
            let default_recent = exposure_core::config::SegmentConfig::default().max_recent_logs;
            if mc.logger.segment.max_recent_logs == default_recent {
                mc.logger.segment.max_recent_logs = effective_logger.segment.max_recent_logs;
            } else {
                mc.logger.segment.max_recent_logs =
                    mc.logger.segment.max_recent_logs.clamp(100, 10_000);
            }
            mc.logger.retention =
                merge_maintainer_retention(&mc.logger.retention, &effective_logger.retention);
            clamp_maintainer_retention(&mut mc.logger.retention);
            mc.logger.protection = effective_logger.protection.clone();
            if mc.is_primary_cert_manager {
                if let Some((sec, _)) = maintainer_keys.get(node_tag) {
                    mc.cert_signing_secret_key = Some(sec.clone());
                }
                mc.dns_providers = topo.dns_providers.clone();
                mc.domains = topo.domains.clone();
            } else {
                // Least privilege: non-primary maintainers do NOT receive DNS provider secrets, domain bindings, or cert signing private keys
                mc.cert_signing_secret_key = None;
                mc.dns_providers.clear();
                mc.domains.clear();
                mc.acme.orders.clear();
            }
            Some(mc)
        } else {
            None
        };

        if let Some(ref mut mc) = maint_cfg {
            let is_self_signed = mc.acme.directory_url.trim().is_empty()
                || mc.acme.directory_url.eq_ignore_ascii_case("self-signed");
            for order in &mc.acme.orders {
                if let Err(e) = validate_dns_domain(&order.domain) {
                    errors.push(format!("maintainer '{node_tag}' ACME order: {e}"));
                }
                let explicit_prov = order
                    .provider
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match explicit_prov {
                    Some(p) if p.eq_ignore_ascii_case("none") => {}
                    Some(p) => {
                        if !topo.dns_providers.contains_key(p) {
                            errors.push(format!(
                                "maintainer '{node_tag}' cert order '{}' references unknown dns_provider '{}'",
                                order.domain, p
                            ));
                        }
                    }
                    None => {
                        if let Some((_, binding)) =
                            resolve_domain_binding(&topo.domains, &order.domain)
                        {
                            if !topo.dns_providers.contains_key(binding.provider.trim()) {
                                errors.push(format!(
                                    "maintainer '{node_tag}' cert order '{}' resolved domain binding with unknown dns_provider '{}'",
                                    order.domain, binding.provider
                                ));
                            }
                        } else if !is_self_signed {
                            errors.push(format!(
                                "maintainer '{node_tag}' cert order '{}' has no matching entry in `domains` and no explicit `provider`",
                                order.domain
                            ));
                        }
                    }
                }
                for target in &order.target_nodes {
                    if !topo.nodes.contains_key(target) {
                        errors.push(format!(
                            "maintainer '{node_tag}' cert order '{}' references unknown target node '{target}'",
                            order.domain
                        ));
                    }
                }
                for (target, hops) in &order.target_hops {
                    validate_hop_path(
                        hops,
                        node_tag,
                        Some(target.as_str()),
                        false,
                        &adj,
                        topo,
                        &mut errors,
                        &format!(
                            "maintainer '{node_tag}' cert '{}' hop to '{target}'",
                            order.domain
                        ),
                    );
                }
            }
        }

        // Collect trusted origin Ingress public keys for this Egress node's `allow_from` ACLs
        let mut trusted_origins: Vec<TrustedOrigin> = Vec::new();
        if spec.roles.egress {
            let mut seen_origins = HashSet::new();
            for svc in spec.egress.services.values() {
                for origin in &svc.allow_from {
                    if seen_origins.insert(origin.clone()) {
                        if let Some(pk) = node_pubkeys
                            .get(origin)
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                        {
                            trusted_origins.push(TrustedOrigin {
                                node_tag: origin.clone(),
                                public_key: pk.to_string(),
                            });
                        }
                    }
                }
            }
        }

        // Only emit config sections for enabled roles (prevents distributing ingress secrets to non-ingress nodes!)
        let ingress_cfg = resolved_ingress.get(node_tag).cloned().unwrap_or_default();
        let egress_cfg = resolved_egress.get(node_tag).cloned().unwrap_or_default();
        let relay_cfg = if spec.roles.relay {
            spec.relay.clone()
        } else {
            RelayConfig::default()
        };

        let resolved_maintainer_hops = if spec.maintainer_hops.is_empty() && !spec.roles.maintainer
        {
            find_nearest_maintainer_hops(node_tag, &adj, topo).unwrap_or_default()
        } else {
            spec.maintainer_hops.clone()
        };

        let node_cfg = NodeConfig {
            node_tag: node_tag.clone(),
            identity_secret_key: String::new(),
            control_public_key: Some(control_signing_public_key.to_string()),
            control_link_public_key: Some(control_link_public_key.to_string()),
            roles: spec.roles.clone(),
            link_listener: resolved_listeners.get(node_tag).cloned(),
            peers: peer_map.get(node_tag).cloned().unwrap_or_default(),
            probe: spec.probe.clone().unwrap_or_else(ProbeConfig::default),
            default_ttl: 16,
            maintainer_hops: resolved_maintainer_hops,
            trusted_maintainers: if spec.roles.ingress {
                trusted_maintainers.clone()
            } else {
                Vec::new()
            },
            trusted_origins,
            logger: effective_logger.clone(),
            ingress: ingress_cfg,
            egress: egress_cfg,
            relay: relay_cfg,
            maintainer: maint_cfg,
            bootstrap_tunnel_addr: None,
            config_sequence: 0,
            config_revision: String::new(),
        };
        compiled.insert(node_tag.clone(), node_cfg);
    }

    let report = CompileReport {
        valid: errors.is_empty(),
        errors,
        warnings,
        compiled_nodes: compiled.keys().cloned().collect(),
        paths,
    };
    (report, compiled)
}

fn clamp_maintainer_retention(r: &mut MaintainerRetentionConfig) {
    r.cleanup_interval_mins = r.cleanup_interval_mins.clamp(5, 10_080);
    r.access_logs_retention_hours = r.access_logs_retention_hours.min(87_600);
    r.access_logs_max_rows = r.access_logs_max_rows.min(100_000_000);
    r.stats_retention_days = r.stats_retention_days.min(3_650);
    r.max_summaries = r.max_summaries.min(50_000_000);
    r.fingerprints_retention_days = r.fingerprints_retention_days.min(3_650);
    r.max_fingerprints = r.max_fingerprints.min(50_000_000);
    r.evilpot_retention_days = r.evilpot_retention_days.min(3_650);
    r.evilpot_max_sessions = r.evilpot_max_sessions.min(10_000_000);
    r.evilpot_max_events = r.evilpot_max_events.min(50_000_000);
    r.bans_retention_days = r.bans_retention_days.min(3_650);
    r.bans_max_rows = r.bans_max_rows.min(10_000_000);
    r.alerts_retention_days = r.alerts_retention_days.min(3_650);
    r.alerts_max_rows = r.alerts_max_rows.min(10_000_000);
}

fn find_nearest_maintainer_hops(
    start: &str,
    adj: &HashMap<String, HashSet<String>>,
    topo: &TopologySpec,
) -> Option<Vec<String>> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start.to_string());
    queue.push_back(vec![start.to_string()]);
    while let Some(path) = queue.pop_front() {
        if path.len() >= MAX_HOP_PATH_LEN {
            continue;
        }
        let cur = path.last()?;
        let Some(nbs) = adj.get(cur) else {
            continue;
        };
        let mut sorted: Vec<&String> = nbs.iter().collect();
        sorted.sort();
        for nb in sorted {
            if !visited.insert(nb.clone()) {
                continue;
            }
            let mut next_path = path.clone();
            next_path.push(nb.clone());
            if topo
                .nodes
                .get(nb)
                .map(|n| n.roles.maintainer)
                .unwrap_or(false)
            {
                return Some(next_path);
            }
            queue.push_back(next_path);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn validate_hop_path(
    hops: &[String],
    expected_start: &str,
    expected_end: Option<&str>,
    end_must_be_maintainer: bool,
    adj: &HashMap<String, HashSet<String>>,
    topo: &TopologySpec,
    errors: &mut Vec<String>,
    label: &str,
) {
    if hops.len() < 2 {
        errors.push(format!("{label}: hop path must contain at least 2 nodes"));
        return;
    }
    if hops.len() > MAX_HOP_PATH_LEN {
        errors.push(format!(
            "{label}: hop path length {} exceeds max TTL {MAX_HOP_PATH_LEN}",
            hops.len()
        ));
    }
    if hops.first().map(|s| s.as_str()) != Some(expected_start) {
        errors.push(format!(
            "{label}: hop path must start at '{expected_start}' (got '{:?}')",
            hops.first()
        ));
    }
    if let Some(end) = expected_end {
        if hops.last().map(|s| s.as_str()) != Some(end) {
            errors.push(format!(
                "{label}: hop path must end at '{end}' (got '{:?}')",
                hops.last()
            ));
        }
    }
    if end_must_be_maintainer {
        if let Some(last) = hops.last() {
            if !topo
                .nodes
                .get(last)
                .map(|n| n.roles.maintainer)
                .unwrap_or(false)
            {
                errors.push(format!(
                    "{label}: hop path target '{last}' is not a maintainer node"
                ));
            }
        }
    }
    let mut seen = HashSet::new();
    for h in hops {
        if !topo.nodes.contains_key(h) {
            errors.push(format!("{label}: unknown node '{h}' in hop table"));
        }
        if !seen.insert(h.as_str()) {
            errors.push(format!("{label}: cycle/duplicate node '{h}' in hop table"));
        }
    }
    for win in hops.windows(2) {
        let (a, b) = (&win[0], &win[1]);
        let linked = adj.get(a).map(|s| s.contains(b)).unwrap_or(false);
        if !linked {
            errors.push(format!("{label}: no link from '{a}' to '{b}'"));
        }
    }
}

/// Compute shortest Hop Table `[control_id, bootstrap_node, ..., target_node]` via BFS.
pub fn compute_control_hops(
    control_id: &str,
    bootstrap_node: &str,
    target_node: &str,
    topo: &TopologySpec,
) -> Option<Vec<String>> {
    if bootstrap_node == target_node {
        return Some(vec![control_id.to_string(), bootstrap_node.to_string()]);
    }
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for link in &topo.links {
        if link.mode == LinkMode::Tunnel && link.tunnel_direction == Some(TunnelDirection::Inbound)
        {
            continue;
        }
        adj.entry(link.from.as_str())
            .or_default()
            .push(link.to.as_str());
        if link.mode == LinkMode::Tunnel
            || (link.mode == LinkMode::OnDemand
                && link.bidirectional
                && !link.reverse_endpoints.is_empty())
        {
            adj.entry(link.to.as_str())
                .or_default()
                .push(link.from.as_str());
        }
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(bootstrap_node);
    queue.push_back(vec![control_id.to_string(), bootstrap_node.to_string()]);

    while let Some(path) = queue.pop_front() {
        if path.len() >= MAX_HOP_PATH_LEN {
            continue;
        }
        let last = path.last().unwrap().as_str();
        if let Some(neighbors) = adj.get(last) {
            for &nb in neighbors {
                if !visited.insert(nb) {
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(nb.to_string());
                if nb == target_node {
                    return Some(next_path);
                }
                queue.push_back(next_path);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use exposure_core::config::{
        EgressConfig, EgressServiceConfig, IngressConfig, IngressRule, LinkListenConfig, NodeRoles,
        PeerEndpoint, RelayConfig, RelayRule, RuleMatch, TopologyLinkSpec, TopologyNodeSpec,
    };
    use exposure_core::crypto::NodeKeyPair;

    #[test]
    fn compiler_detects_loop_unpinned_keys_and_validates_happy_path() {
        let kp_in = NodeKeyPair::generate();
        let kp_re = NodeKeyPair::generate();
        let kp_eg = NodeKeyPair::generate();
        let mut pubkeys = HashMap::new();
        pubkeys.insert("ingress-a".into(), kp_in.public_key_b64());
        pubkeys.insert("relay-1".into(), kp_re.public_key_b64());
        pubkeys.insert("egress-1".into(), kp_eg.public_key_b64());

        let mut topo = TopologySpec::default();
        topo.defaults.ingress.clearance_secret =
            "super-secret-global-clearance-key-0123456789".into();
        topo.defaults.guard.block_bots = true;
        topo.bucket_templates.insert(
            "global-std".into(),
            RateLimitBucket {
                capacity: 60.0,
                refill_per_sec: 10.0,
                per_ip: None,
            },
        );
        topo.antibot_templates.insert(
            "global-web".into(),
            AntibotProfile::default(),
        );
        topo.nodes.insert(
            "ingress-a".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:9443".into(),
                    allow_on_demand: None,
                    allow_tunnel: None,
                    allow_bootstrap: None,
                }),
                ingress: IngressConfig {
                    rules: vec![IngressRule {
                        name: None,
                        r#match: RuleMatch {
                            host: Some("example.com".into()),
                            ..Default::default()
                        },
                        service_tag: "web".into(),
                        next_peer: "relay-1".into(),
                        bucket: Some("global-std".into()),
                        antibot: Some("global-web".into()),
                        intercept_errors: None,
                        js_fp_beacon: None,
                        cache: None,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "relay-1".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    relay: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:9443".into(),
                    allow_on_demand: Some(true),
                    allow_tunnel: Some(true),
                    allow_bootstrap: Some(false),
                }),
                relay: RelayConfig {
                    rules: vec![RelayRule {
                        service_tag: "web".into(),
                        next_peer: "egress-1".into(),
                        ..Default::default()
                    }],
                },
                ..Default::default()
            },
        );
        let mut services = BTreeMap::new();
        services.insert(
            "web".into(),
            EgressServiceConfig {
                backend: "127.0.0.1:8080".into(),
                protocol: Default::default(),
                tls: None,
                ca_cert_path: None,
                insecure_skip_verify: None,
                allow_from: vec!["ingress-a".into()],
                allow_any_origin: None,
                timeout_ms: 5000,
                intercept_errors: None,
                local_health_check: None,
                proxy_protocol_v2: None,
},
        );
        topo.nodes.insert(
            "egress-1".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    egress: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:9443".into(),
                    allow_on_demand: Some(true),
                    allow_tunnel: Some(true),
                    allow_bootstrap: Some(false),
                }),
                egress: EgressConfig {
                    services,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.links.push(TopologyLinkSpec {
            from: "ingress-a".into(),
            to: "relay-1".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.1:9001".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        topo.links.push(TopologyLinkSpec {
            from: "relay-1".into(),
            to: "egress-1".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.2:9002".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });

        // Missing pubkeys MUST fail compilation by default
        let (unpinned_report, _) =
            compile_topology(&topo, "ctrl-pk", &HashMap::new(), &HashMap::new());
        assert!(!unpinned_report.valid);

        // With pinned pubkeys, compiles cleanly, resolves global templates/defaults, and injects trusted_origins into egress-1
        let (report, compiled) = compile_topology_full(
            &topo,
            "ctrl-pk",
            "ctrl-pk",
            &pubkeys,
            &HashMap::new(),
            true,
            Some("cluster-hmac-secret-key-0123456789abcdef"),
        );
        assert!(report.valid, "errors: {:?}", report.errors);
        assert_eq!(compiled.len(), 3);
        assert_eq!(compiled["egress-1"].trusted_origins.len(), 1);
        assert_eq!(
            compiled["egress-1"].trusted_origins[0].node_tag,
            "ingress-a"
        );
        // Verify global templates + defaults inheritance + cluster hmac key consistency
        assert_eq!(
            compiled["ingress-a"].ingress.clearance_secret,
            "super-secret-global-clearance-key-0123456789"
        );
        let synth_guard_key = compiled["ingress-a"].ingress.rules[0]
            .guard
            .as_ref()
            .expect("synthesized guard key");
        assert!(compiled["ingress-a"].ingress.guards[synth_guard_key].effective_block_bots());
        assert!(
            compiled["ingress-a"]
                .ingress
                .rate_limit_buckets
                .contains_key("global-std")
        );
        assert_eq!(
            compiled["ingress-a"].logger.hmac_key,
            "cluster-hmac-secret-key-0123456789abcdef"
        );
        assert_eq!(
            compiled["egress-1"].logger.hmac_key,
            "cluster-hmac-secret-key-0123456789abcdef"
        );

        // Missing match.host MUST fail compilation unless explicitly '*'
        let mut topo_no_host = topo.clone();
        topo_no_host
            .nodes
            .get_mut("ingress-a")
            .unwrap()
            .ingress
            .rules[0]
            .r#match
            .host = None;
        let (no_host_report, _) =
            compile_topology(&topo_no_host, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!no_host_report.valid);
        assert!(
            no_host_report
                .errors
                .iter()
                .any(|e| e.contains("match.host"))
        );

        // Introduce loop: relay-1 -> ingress-a
        topo.nodes.get_mut("relay-1").unwrap().relay.rules[0].next_peer = "ingress-a".into();
        topo.links.push(TopologyLinkSpec {
            from: "relay-1".into(),
            to: "ingress-a".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.3:9003".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        let (loop_report, _) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!loop_report.valid);
        assert!(loop_report.errors.iter().any(|e| e.contains("loop")));
    }

    #[test]
    fn compiler_provisions_separated_dns_providers_and_domains() {
        use exposure_core::config::{
            AcmeConfig, CertOrderConfig, DnsProviderAccountConfig, DomainBindingConfig,
            MaintainerConfig,
        };

        let mut topo = TopologySpec::default();
        topo.dns_providers.insert(
            "ali-acct1".into(),
            DnsProviderAccountConfig::Aliyun {
                access_key_id: "LTAI5t1".into(),
                access_key_secret: "secret1".into(),
                region_id: None,
            },
        );
        topo.dns_providers.insert(
            "cf-acct2".into(),
            DnsProviderAccountConfig::Cloudflare {
                api_token: "cf-tok".into(),
            },
        );
        topo.domains.insert(
            "example.com".into(),
            DomainBindingConfig {
                provider: "ali-acct1".into(),
                ..Default::default()
            },
        );
        topo.maintainer_templates.insert(
            "primary".into(),
            MaintainerConfig {
                is_primary_cert_manager: true,
                acme: AcmeConfig {
                    directory_url: "https://acme-v02.api.letsencrypt.org/directory".into(),
                    orders: vec![CertOrderConfig {
                        domain: "*.api.example.com".into(),
                        provider: None, // auto-resolved via `domains` longest-suffix match
                        target_nodes: vec!["ingress-a".into()],
                        target_hops: BTreeMap::new(),
                        renew_before_days: 30,
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.maintainer_templates.insert(
            "backup".into(),
            MaintainerConfig {
                is_primary_cert_manager: false,
                ..Default::default()
            },
        );

        topo.nodes.insert(
            "ingress-a".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
                external_ips: vec!["203.0.113.10".into(), "2001:db8::10".into()],
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "maint-primary".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    maintainer: true,
                    ..Default::default()
                },
                maintainer_template: Some("primary".into()),
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "maint-backup".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    maintainer: true,
                    ..Default::default()
                },
                maintainer_template: Some("backup".into()),
                ..Default::default()
            },
        );

        let mut pubkeys = HashMap::new();
        pubkeys.insert("ingress-a".into(), "pk-ing".into());
        pubkeys.insert("maint-primary".into(), "pk-mp".into());
        pubkeys.insert("maint-backup".into(), "pk-mb".into());

        let (report, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(report.valid, "errors: {:?}", report.errors);

        let mp = compiled["maint-primary"].maintainer.as_ref().unwrap();
        assert_eq!(mp.dns_providers.len(), 2);
        assert!(mp.domains.contains_key("example.com"));

        // Least privilege: backup maintainer does NOT receive dns_providers or domains
        let mb = compiled["maint-backup"].maintainer.as_ref().unwrap();
        assert!(mb.dns_providers.is_empty());
        assert!(mb.domains.is_empty());

        // Invalid external IP fails validation
        let mut bad_ip = topo.clone();
        bad_ip
            .nodes
            .get_mut("ingress-a")
            .unwrap()
            .external_ips
            .push("not-an-ip".into());
        let (bad_ip_rep, _) = compile_topology(&bad_ip, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!bad_ip_rep.valid);
        assert!(bad_ip_rep.errors.iter().any(|e| e.contains("external_ip")));

        // Unknown provider on domain fails validation
        let mut bad_dom = topo.clone();
        bad_dom.domains.get_mut("example.com").unwrap().provider = "missing".into();
        let (bad_dom_rep, _) = compile_topology(&bad_dom, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!bad_dom_rep.valid);
        assert!(
            bad_dom_rep
                .errors
                .iter()
                .any(|e| e.contains("dns_provider"))
        );
    }

    #[test]
    fn compiler_expands_declarative_services_across_all_ingresses_and_relays() {
        use exposure_core::config::{
            DomainLineRecordType, DomainLineRoute, ServiceEgressTarget, ServiceIngressMode,
            ServiceIngressOverride, ServiceIngressScope, ServiceSpec,
        };

        let mut topo = TopologySpec::default();
        topo.defaults.ingress.clearance_secret =
            "super-secret-global-clearance-key-0123456789".into();
        topo.antibot_templates
            .insert("std".into(), AntibotProfile::default());
        topo.antibot_templates
            .insert("strict".into(), AntibotProfile::default());

        for (tag, roles) in [
            (
                "ingress-hk",
                NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
            ),
            (
                "ingress-jp",
                NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
            ),
            (
                "relay-sg",
                NodeRoles {
                    relay: true,
                    ..Default::default()
                },
            ),
            (
                "egress-home",
                NodeRoles {
                    egress: true,
                    ..Default::default()
                },
            ),
        ] {
            topo.nodes.insert(
                tag.into(),
                TopologyNodeSpec {
                    roles,
                    external_ips: vec!["203.0.113.10".into()],
                    link_listener: Some(LinkListenConfig {
                        listen_addr: "0.0.0.0:9443".into(),
                        allow_on_demand: Some(true),
                        allow_tunnel: Some(true),
                        allow_bootstrap: Some(false),
                    }),
                    ..Default::default()
                },
            );
        }

        topo.links.push(TopologyLinkSpec {
            from: "ingress-hk".into(),
            to: "relay-sg".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.1:9443".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        topo.links.push(TopologyLinkSpec {
            from: "ingress-jp".into(),
            to: "relay-sg".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.1:9443".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        topo.links.push(TopologyLinkSpec {
            from: "egress-home".into(),
            to: "relay-sg".into(),
            peer_tag: None,
            mode: LinkMode::Tunnel,
            tunnel_direction: Some(TunnelDirection::Outbound),
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "198.51.100.1:9443".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });

        let mut overrides = BTreeMap::new();
        overrides.insert(
            "ingress-jp".into(),
            ServiceIngressOverride {
                antibot: Some("strict".into()),
                ..Default::default()
            },
        );
        topo.services.insert(
            "web-app".into(),
            ServiceSpec {
                hosts: vec!["app.example.com".into(), "www.example.com".into()],
                ingress: ServiceIngressScope {
                    mode: ServiceIngressMode::All,
                    nodes: vec![],
                    overrides,
                },
                antibot: Some("std".into()),
                egress: ServiceEgressTarget {
                    node: "egress-home".into(),
                    backend: "127.0.0.1:8080".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        topo.dns_providers.insert(
            "ali".into(),
            exposure_core::config::DnsProviderAccountConfig::Aliyun {
                access_key_id: "LTAI5t1".into(),
                access_key_secret: "secret".into(),
                region_id: None,
            },
        );
        topo.domains.insert(
            "app.example.com".into(),
            exposure_core::config::DomainBindingConfig {
                provider: "ali".into(),
                line_routes: vec![
                    DomainLineRoute {
                        line: "default".into(),
                        target_nodes: vec!["ingress-hk".into()],
                        ..Default::default()
                    },
                    DomainLineRoute {
                        line: "telecom".into(),
                        record_type: DomainLineRecordType::Cname,
                        values: vec!["cdn.example.net".into()],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
        );

        let mut pubkeys = HashMap::new();
        for tag in ["ingress-hk", "ingress-jp", "relay-sg", "egress-home"] {
            pubkeys.insert(tag.into(), format!("pk-{tag}"));
        }

        let (report, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(report.valid, "errors: {:?}", report.errors);
        // Both ingress nodes receive 2 rules (one per host)
        assert_eq!(compiled["ingress-hk"].ingress.rules.len(), 2);
        assert_eq!(compiled["ingress-jp"].ingress.rules.len(), 2);
        assert_eq!(
            compiled["ingress-hk"].ingress.rules[0].antibot.as_deref(),
            Some("std")
        );
        assert_eq!(
            compiled["ingress-jp"].ingress.rules[0].antibot.as_deref(),
            Some("strict")
        );
        // Relay receives deduplicated relay rule
        assert_eq!(compiled["relay-sg"].relay.rules.len(), 1);
        assert_eq!(compiled["relay-sg"].relay.rules[0].next_peer, "egress-home");
        // Egress receives service with automatic allow_from covering both ingresses
        let esvc = &compiled["egress-home"].egress.services["web-app"];
        assert_eq!(esvc.backend, "127.0.0.1:8080");
        assert!(esvc.allow_from.contains(&"ingress-hk".to_string()));
        assert!(esvc.allow_from.contains(&"ingress-jp".to_string()));
        // 4 valid service route traces (2 ingresses x 2 hosts)
        assert_eq!(report.paths.len(), 4);
        assert!(report.paths.iter().all(|p| p.valid));
    }

    #[test]
    fn modular_bucket_antibot_waf_sets_compile_per_ingress_without_accidental_pow() {
        use exposure_core::config::{GeoPolicyConfig, GeoRule, GeoRuleAction};

        let mut topo = TopologySpec::default();
        topo.defaults.ingress.clearance_secret =
            "super-secret-global-clearance-key-0123456789".into();
        topo.defaults.ingress.default_bucket = Some("std-rate".into());
        topo.defaults.ingress.default_waf = Some("strict-crs".into());

        topo.bucket_templates.insert(
            "std-rate".into(),
            RateLimitBucket {
                capacity: 120.0,
                refill_per_sec: 20.0,
                per_ip: Some(true),
            },
        );
        topo.bucket_templates.insert(
            "tight-rate".into(),
            RateLimitBucket {
                capacity: 20.0,
                refill_per_sec: 2.0,
                per_ip: Some(true),
            },
        );
        topo.antibot_templates.insert(
            "cn-challenge".into(),
            AntibotProfile {
                antibot: AntibotMode::Challenge,
                geo: Some(GeoPolicyConfig {
                    enabled: true,
                    deny_regions: vec!["CONTINENT:AF".into()],
                    rules: vec![GeoRule {
                        regions: vec!["CN".into()],
                        action: GeoRuleAction::Allow,
                        suspicion_boost: 0,
                        note: None,
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        topo.waf_templates.insert(
            "strict-crs".into(),
            WafConfig {
                mode: WafMode::Evilpot,
                crs_paranoia_level: 2,
                ..Default::default()
            },
        );

        topo.nodes.insert(
            "ingress-cn".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
                ingress: IngressConfig {
                    // ingress-cn leaves default_antibot unset (should stay AntibotMode::Off!)
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "ingress-us".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
                ingress: IngressConfig {
                    default_bucket: Some("tight-rate".into()),
                    default_antibot: Some("cn-challenge".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "egress-us".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    egress: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:9443".into(),
                    allow_on_demand: Some(true),
                    allow_tunnel: Some(true),
                    allow_bootstrap: Some(false),
                }),
                ..Default::default()
            },
        );
        for from in ["ingress-cn", "ingress-us"] {
            topo.links.push(TopologyLinkSpec {
                from: from.into(),
                to: "egress-us".into(),
                peer_tag: None,
                mode: LinkMode::OnDemand,
                tunnel_direction: None,
                bidirectional: false,
                endpoints: vec![PeerEndpoint {
                    address: "198.51.100.2:9443".into(),
                    priority: 10,
                    weight: 100,
                    max_bandwidth_bps: None,
                }],
                reverse_endpoints: vec![],
                expected_client_addr: None,
                max_bandwidth_bps: None,
            });
        }
        topo.services.insert(
            "api".into(),
            exposure_core::config::ServiceSpec {
                hosts: vec!["api.example.com".into()],
                egress: exposure_core::config::ServiceEgressTarget {
                    node: "egress-us".into(),
                    backend: "127.0.0.1:3000".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let mut pubkeys = HashMap::new();
        for tag in ["ingress-cn", "ingress-us", "egress-us"] {
            pubkeys.insert(tag.into(), format!("pk-{tag}"));
        }
        let (rep, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(rep.valid, "errors: {:?}", rep.errors);

        // ingress-cn gets std-rate + Evilpot WAF, with antibot and bot/browser/beacon flags strictly disabled!
        let cn_ing = &compiled["ingress-cn"].ingress;
        let cn_g = cn_ing
            .guards
            .get(cn_ing.rules[0].guard.as_ref().unwrap())
            .unwrap();
        assert_eq!(cn_g.antibot, AntibotMode::Off);
        assert_eq!(cn_g.block_bots, Some(false));
        assert_eq!(cn_g.browser_only, Some(false));
        assert_eq!(cn_g.block_headless, Some(false));
        assert_eq!(cn_g.require_client_fp, Some(false));
        assert_eq!(cn_g.js_fp_beacon, None);
        assert_eq!(cn_g.rate_limit_bucket.as_deref(), Some("std-rate"));
        assert_eq!(cn_g.waf.as_ref().unwrap().mode, WafMode::Evilpot);

        // ingress-us gets per-ingress tight-rate + cn-challenge + cluster strict-crs WAF
        let us_ing = &compiled["ingress-us"].ingress;
        let us_g = us_ing
            .guards
            .get(us_ing.rules[0].guard.as_ref().unwrap())
            .unwrap();
        assert_eq!(us_g.antibot, AntibotMode::Challenge);
        assert_eq!(us_g.rate_limit_bucket.as_deref(), Some("tight-rate"));
        assert_eq!(us_g.waf.as_ref().unwrap().mode, WafMode::Evilpot);
        assert!(us_g.geo.as_ref().unwrap().enabled);

        // compute_control_hops treats LinkMode::Tunnel with tunnel_direction: None as Outbound
        let mut tun_topo = TopologySpec::default();
        tun_topo
            .nodes
            .insert("ing-a".into(), TopologyNodeSpec::default());
        tun_topo
            .nodes
            .insert("eg-b".into(), TopologyNodeSpec::default());
        tun_topo.links.push(TopologyLinkSpec {
            from: "ing-a".into(),
            to: "eg-b".into(),
            peer_tag: None,
            mode: LinkMode::Tunnel,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        assert_eq!(
            compute_control_hops("ctrl", "ing-a", "eg-b", &tun_topo),
            Some(vec!["ctrl".into(), "ing-a".into(), "eg-b".into()])
        );

        // Invalid GeoIP cache_dir, non-public GeoIP URL, and non-positive bucket fail validation
        let mut bad_geoip = topo.clone();
        bad_geoip.defaults.ingress.geoip.cache_dir = Some("../escape".into());
        bad_geoip.defaults.ingress.geoip.ipv4_url = Some("https://127.0.0.1/geo.csv".into());
        bad_geoip.bucket_templates.insert(
            "bad-bkt".into(),
            RateLimitBucket {
                capacity: 0.0,
                refill_per_sec: -1.0,
                per_ip: None,
            },
        );
        let (bad_gip_rep, _) = compile_topology(&bad_geoip, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!bad_gip_rep.valid);
        assert!(bad_gip_rep.errors.iter().any(|e| e.contains("cache_dir")));
        assert!(
            bad_gip_rep
                .errors
                .iter()
                .any(|e| e.contains("public HTTPS host"))
        );
        assert!(bad_gip_rep.errors.iter().any(|e| e.contains("bad-bkt")));

        // Invalid Geo region token fails validation
        let mut bad_geo = topo.clone();
        bad_geo
            .antibot_templates
            .get_mut("cn-challenge")
            .unwrap()
            .geo
            .as_mut()
            .unwrap()
            .deny_regions
            .push("INVALID_REGION".into());
        let (bad_rep, _) = compile_topology(&bad_geo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!bad_rep.valid);
        assert!(
            bad_rep
                .errors
                .iter()
                .any(|e| e.contains("Geo region token"))
        );

        // Unknown WAF set reference fails validation
        let mut bad_waf = topo;
        bad_waf
            .nodes
            .get_mut("ingress-cn")
            .unwrap()
            .ingress
            .default_waf = Some("missing-waf".into());
        let (bad_waf_rep, _) = compile_topology(&bad_waf, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!bad_waf_rep.valid);
        assert!(bad_waf_rep.errors.iter().any(|e| e.contains("missing-waf")));
    }

    #[test]
    fn compiler_propagates_bandwidth_qos_and_multipath_fallbacks() {
        use exposure_core::config::{
            ServiceEgressTarget, ServiceIngressOverride, ServiceIngressScope, ServiceQos,
            ServiceSpec,
        };

        let mut topo = TopologySpec::default();
        topo.defaults.ingress.clearance_secret =
            "super-secret-global-clearance-key-0123456789".into();

        for (tag, roles) in [
            (
                "ing-1",
                NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
            ),
            (
                "relay-a",
                NodeRoles {
                    relay: true,
                    ..Default::default()
                },
            ),
            (
                "relay-b",
                NodeRoles {
                    relay: true,
                    ..Default::default()
                },
            ),
            (
                "eg-1",
                NodeRoles {
                    egress: true,
                    ..Default::default()
                },
            ),
        ] {
            topo.nodes.insert(
                tag.into(),
                TopologyNodeSpec {
                    roles,
                    link_listener: Some(LinkListenConfig {
                        listen_addr: "0.0.0.0:9443".into(),
                        allow_on_demand: Some(true),
                        allow_tunnel: Some(true),
                        allow_bootstrap: Some(false),
                    }),
                    ..Default::default()
                },
            );
        }

        // Two distinct paths from ing-1 to eg-1: ing-1 -> relay-a -> eg-1 and ing-1 -> relay-b -> eg-1
        for (from, to, bw) in [
            ("ing-1", "relay-a", Some(1_000_000)),
            ("relay-a", "eg-1", None),
            ("ing-1", "relay-b", Some(5_000_000)),
            ("relay-b", "eg-1", None),
        ] {
            topo.links.push(TopologyLinkSpec {
                from: from.into(),
                to: to.into(),
                peer_tag: None,
                mode: LinkMode::Tunnel,
                tunnel_direction: Some(TunnelDirection::Outbound),
                bidirectional: false,
                endpoints: vec![PeerEndpoint {
                    address: "198.51.100.10:9443".into(),
                    priority: 10,
                    weight: 100,
                    max_bandwidth_bps: bw,
                }],
                reverse_endpoints: vec![],
                expected_client_addr: None,
                max_bandwidth_bps: bw,
            });
        }

        let mut overrides = BTreeMap::new();
        overrides.insert(
            "ing-1".into(),
            ServiceIngressOverride {
                qos: Some(ServiceQos::High),
                ..Default::default()
            },
        );
        topo.services.insert(
            "multi-svc".into(),
            ServiceSpec {
                hosts: vec!["multi.example.com".into()],
                ingress: ServiceIngressScope {
                    overrides,
                    ..Default::default()
                },
                qos: ServiceQos::Low,
                egress: ServiceEgressTarget {
                    node: "eg-1".into(),
                    backend: "127.0.0.1:8080".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let mut pubkeys = HashMap::new();
        for tag in ["ing-1", "relay-a", "relay-b", "eg-1"] {
            pubkeys.insert(tag.into(), format!("pk-{tag}"));
        }

        let (rep, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(rep.valid, "errors: {:?}", rep.errors);

        let ing_rule = &compiled["ing-1"].ingress.rules[0];
        assert_eq!(ing_rule.qos, ServiceQos::High);
        assert_eq!(ing_rule.next_peer, "relay-a");
        assert_eq!(ing_rule.fallback_peers, vec!["relay-b".to_string()]);

        // Both relay-a and relay-b receive relay rules for multi-svc
        assert_eq!(compiled["relay-a"].relay.rules[0].next_peer, "eg-1");
        assert_eq!(compiled["relay-b"].relay.rules[0].next_peer, "eg-1");

        // Bandwidth caps propagated symmetrically to outbound and inbound tunnel peers
        let ing_ra = compiled["ing-1"]
            .peers
            .iter()
            .find(|p| p.peer_tag == "relay-a")
            .unwrap();
        assert_eq!(ing_ra.max_bandwidth_bps, Some(1_000_000));
        let ra_ing = compiled["relay-a"]
            .peers
            .iter()
            .find(|p| p.node_tag == "ing-1")
            .unwrap();
        assert_eq!(ra_ing.max_bandwidth_bps, Some(1_000_000));
    }

    /// A node cache block that Control auto-filled with legacy defaults (`enabled: false`,
    /// `override_ttl_secs: 0`, …) must still inherit every unset field from
    /// `defaults.ingress.cache` — and `inherit: false` must keep the block verbatim.
    #[test]
    fn node_cache_block_inherits_global_defaults_per_field() {
        fn compile_with(node_cache: NodeCacheConfig) -> NodeCacheConfig {
            let mut topo = TopologySpec::default();
            topo.defaults.ingress.clearance_secret =
                "super-secret-global-clearance-key-0123456789".into();
            topo.defaults.ingress.cache = NodeCacheConfig {
                enabled: true,
                max_memory_bytes: 128 * 1024 * 1024,
                override_ttl_secs: 30,
                ..Default::default()
            };
            topo.nodes.insert(
                "ing-1".into(),
                TopologyNodeSpec {
                    roles: NodeRoles {
                        ingress: true,
                        ..Default::default()
                    },
                    ingress: IngressConfig {
                        cache: node_cache,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            let (report, compiled) = compile_topology_full(
                &topo,
                "ctl",
                "ctl",
                &HashMap::new(),
                &HashMap::new(),
                false,
                None,
            );
            assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
            compiled["ing-1"].ingress.cache.clone()
        }

        // Shape written by older Control versions: explicit `false` + legacy `0` TTL.
        let legacy = NodeCacheConfig {
            enabled: false,
            override_ttl_secs: 0,
            ..Default::default()
        };
        let merged = compile_with(legacy.clone());
        assert!(merged.enabled, "node must inherit defaults.ingress.cache.enabled");
        assert_eq!(merged.override_ttl_secs, 30);
        assert_eq!(merged.max_memory_bytes, 128 * 1024 * 1024);

        // Full opt-out keeps the block verbatim.
        let opted_out = compile_with(NodeCacheConfig {
            inherit: false,
            ..legacy.clone()
        });
        assert!(!opted_out.enabled);
        assert_eq!(opted_out.override_ttl_secs, 0);
    }

    /// The same per-field inheritance applies to the other node-level blocks that Control writes
    /// as full copies (evilpot / auto_ban / geoip / crs / abuseipdb), and `inherit: false` still
    /// opts out block by block.
    #[test]
    fn node_security_blocks_inherit_global_defaults_per_field() {
        fn compile_with(mut node_ingress: IngressConfig) -> IngressConfig {
            let mut topo = TopologySpec::default();
            topo.defaults.ingress.clearance_secret =
                "super-secret-global-clearance-key-0123456789".into();
            topo.defaults.ingress.evilpot = EvilpotNodeConfig {
                rotation_interval_secs: 900,
                canary_webhook_url: "https://global.example/t".into(),
                ..Default::default()
            };
            topo.defaults.ingress.auto_ban = AutoBanConfig {
                ban_ttl_secs: 7200,
                confirm_hits: 9,
                ..Default::default()
            };
            topo.defaults.ingress.geoip = GeoIpConfig {
                update_interval_hours: 720,
                ipv4_url: Some("https://global.example/ipv4.csv".into()),
                ..Default::default()
            };
            topo.defaults.ingress.crs = CrsUpdateConfig {
                paranoia_level: 3,
                custom_rules: vec![],
                disabled_rule_ids: vec![942100],
                ..Default::default()
            };
            topo.defaults.ingress.abuseipdb = AbuseIpDbConfig {
                enabled: true,
                api_key: "global-key".into(),
                ..Default::default()
            };
            node_ingress.pages = Default::default();
            topo.nodes.insert(
                "ing-1".into(),
                TopologyNodeSpec {
                    roles: NodeRoles {
                        ingress: true,
                        ..Default::default()
                    },
                    ingress: node_ingress,
                    ..Default::default()
                },
            );
            let (report, compiled) = compile_topology_full(
                &topo,
                "ctl",
                "ctl",
                &HashMap::new(),
                &HashMap::new(),
                false,
                None,
            );
            assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
            compiled["ing-1"].ingress.clone()
        }

        // Control's legacy full-copy shape: every field still at its struct default.
        let merged = compile_with(IngressConfig::default());
        assert_eq!(merged.evilpot.rotation_interval_secs, 900);
        assert_eq!(merged.evilpot.canary_webhook_url, "https://global.example/t");
        assert_eq!(merged.auto_ban.ban_ttl_secs, 7200);
        assert_eq!(merged.auto_ban.confirm_hits, 9);
        assert_eq!(merged.geoip.update_interval_hours, 720);
        assert_eq!(
            merged.geoip.ipv4_url.as_deref(),
            Some("https://global.example/ipv4.csv")
        );
        assert_eq!(merged.crs.paranoia_level, 3);
        assert_eq!(merged.crs.disabled_rule_ids, vec![942100]);
        assert!(merged.abuseipdb.enabled);
        assert_eq!(merged.abuseipdb.api_key, "global-key");

        // Explicit non-default values on the node still win.
        let explicit = compile_with(IngressConfig {
            evilpot: EvilpotNodeConfig {
                rotation_interval_secs: 120,
                ..Default::default()
            },
            ..Default::default()
        });
        assert_eq!(explicit.evilpot.rotation_interval_secs, 120);
        assert_eq!(explicit.evilpot.canary_webhook_url, "https://global.example/t");

        // `inherit: false` keeps the whole block verbatim (e.g. no AbuseIPDB quota on this node).
        let opted_out = compile_with(IngressConfig {
            abuseipdb: AbuseIpDbConfig {
                inherit: false,
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(!opted_out.abuseipdb.enabled);
        assert!(opted_out.abuseipdb.api_key.is_empty());
    }

    #[test]
    fn unidirectional_on_demand_link_registers_inbound_peer_for_auth() {
        let mut topo = TopologySpec::default();
        topo.nodes.insert(
            "boot".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    maintainer: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:10802".into(),
                    allow_on_demand: None,
                    allow_tunnel: None,
                    allow_bootstrap: None,
                }),
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "edge".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    ..Default::default()
                },
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:11010".into(),
                    allow_on_demand: None,
                    allow_tunnel: None,
                    allow_bootstrap: None,
                }),
                ..Default::default()
            },
        );
        topo.links.push(TopologyLinkSpec {
            from: "boot".into(),
            to: "edge".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "203.0.113.5:11010".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        let mut pubkeys = HashMap::new();
        pubkeys.insert("boot".into(), "pk-boot".into());
        pubkeys.insert("edge".into(), "pk-edge".into());
        let (rep, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(rep.valid, "errors: {:?}", rep.errors);
        let edge_peers = &compiled["edge"].peers;
        assert!(
            edge_peers
                .iter()
                .any(|p| p.node_tag == "boot" && p.mode == LinkMode::OnDemand && p.endpoints.is_empty()),
            "edge must accept authenticated inbound on-demand sessions from boot"
        );
    }

    #[test]
    fn link_listener_validation_and_scheme_mismatch_warning() {
        let mut topo = TopologySpec::default();
        topo.nodes.insert(
            "a".into(),
            TopologyNodeSpec {
                link_listener: Some(LinkListenConfig {
                    listen_addr: "invalid-no-port".into(),
                    allow_on_demand: Some(true),
                    allow_tunnel: Some(true),
                    allow_bootstrap: None,
                }),
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "b".into(),
            TopologyNodeSpec {
                link_listener: Some(LinkListenConfig {
                    listen_addr: "0.0.0.0:10802".into(),
                    allow_on_demand: Some(true),
                    allow_tunnel: Some(true),
                    allow_bootstrap: None,
                }),
                ..Default::default()
            },
        );
        topo.links.push(TopologyLinkSpec {
            from: "a".into(),
            to: "b".into(),
            peer_tag: None,
            mode: LinkMode::OnDemand,
            tunnel_direction: None,
            bidirectional: false,
            endpoints: vec![PeerEndpoint {
                address: "wss://203.0.113.5:10802/tunnel".into(),
                priority: 10,
                weight: 100,
                max_bandwidth_bps: None,
            }],
            reverse_endpoints: vec![],
            expected_client_addr: None,
            max_bandwidth_bps: None,
        });
        let mut pubkeys = HashMap::new();
        pubkeys.insert("a".into(), "pk-a".into());
        pubkeys.insert("b".into(), "pk-b".into());

        let (rep, _) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(!rep.valid);
        assert!(
            rep.errors.iter().any(|e| e.contains("node 'a' link_listener")),
            "expected link_listener validation error, got: {:?}",
            rep.errors
        );
        assert!(
            rep.warnings.iter().any(|w| w.contains("uses 'wss' transport while target 'b' link_listener listens on 'tcp'")),
            "expected scheme mismatch warning, got: {:?}",
            rep.warnings
        );
    }

    #[test]
    fn default_geo_and_egress_protocol_inheritance() {
        use exposure_core::config::{
            BackendProtocol, IngressListener, ServiceEgressTarget, ServiceSpec,
        };
        let mut topo = TopologySpec::default();
        topo.defaults.ingress.default_geo = Some("block-cn".into());
        topo.defaults.egress.protocol = BackendProtocol::H2;
        topo.geo_templates.insert(
            "block-cn".into(),
            GeoPolicyConfig {
                enabled: true,
                deny_regions: vec!["CN".into()],
                ..Default::default()
            },
        );
        topo.nodes.insert(
            "edge".into(),
            TopologyNodeSpec {
                roles: NodeRoles {
                    ingress: true,
                    egress: true,
                    ..Default::default()
                },
                ingress: IngressConfig {
                    listeners: vec![IngressListener {
                        listen_addr: "0.0.0.0:80".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        topo.services.insert(
            "app".into(),
            ServiceSpec {
                hosts: vec!["app.example.com".into()],
                egress: ServiceEgressTarget {
                    node: "edge".into(),
                    backend: "127.0.0.1:8080".into(),
                    protocol: BackendProtocol::Auto,
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let mut pubkeys = HashMap::new();
        pubkeys.insert("edge".into(), "pk-edge".into());
        let (rep, compiled) = compile_topology(&topo, "ctrl-pk", &pubkeys, &HashMap::new());
        assert!(rep.valid, "errors: {:?}", rep.errors);
        assert_eq!(compiled["edge"].ingress.default_geo.as_deref(), Some("block-cn"));
        assert!(compiled["edge"].ingress.geo_sets.contains_key("block-cn"));
        assert_eq!(
            compiled["edge"].egress.services["app"].protocol,
            BackendProtocol::H2
        );
    }
}
