use std::borrow::Cow;
use std::collections::HashSet;

use exposure_core::config::{WafCategory, WafConfig, WafMode};
use exposure_core::crs::{
    CRS_REGEX_SIZE_LIMIT, MAX_CRS_RULES, WafRuleDescriptor,
};
use exposure_core::routing::normalize_path_for_match;
use http::{HeaderMap, Method, header};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

/// Hard ceiling on request body bytes buffered for WAF inspection (prevents OOM DoS).
pub const WAF_HARD_MAX_BODY_BYTES: usize = 256 * 1024;
/// Hard ceiling on total bytes scanned per header/URI/query field with sliding windows.
const MAX_HEAD_SCAN_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes evaluated per regex window by the linear-time OWASP CRS engine.
const MAX_CRS_SCAN_BYTES: usize = 8192;
/// Overlap between adjacent scan windows so multi-KiB bodies cannot split a signature across chunks.
const CRS_SCAN_OVERLAP_BYTES: usize = 512;
/// Iteration caps preventing CPU-amplification DoS via thousands of tiny query/cookie/form items.
const MAX_WAF_QUERY_PARAMS: usize = 128;
const MAX_WAF_COOKIE_ITEMS: usize = 64;
const MAX_WAF_FORM_PARAMS: usize = 256;
const MAX_CAPTURED_PAYLOAD_CHARS: usize = 512;

#[derive(Debug, Clone)]
pub struct WafFinding {
    pub category: &'static str,
    pub location: &'static str,
    pub confidence: f32,
    pub reasons: Vec<&'static str>,
    /// Bounded snippet (<= 512 chars) of the matched input, used by `evilpot` deception/analysis.
    pub matched_payload: Option<String>,
    /// Matched OWASP CRS rule ID (e.g. `942140`).
    pub rule_id: Option<u32>,
    /// Human-readable OWASP CRS rule message.
    pub rule_msg: Option<String>,
}

impl WafFinding {
    pub fn telemetry_reason(&self) -> String {
        if let Some(id) = self.rule_id {
            format!("waf:crs:{}:{}:{}", id, self.category, self.location)
        } else {
            format!("waf:{}:{}", self.category, self.location)
        }
    }
}

#[derive(Debug, Clone)]
pub enum WafVerdict {
    Allow,
    Monitor(WafFinding),
    Block(WafFinding),
    Evilpot(WafFinding),
}

impl WafVerdict {
    pub fn is_block(&self) -> bool {
        matches!(self, WafVerdict::Block(_))
    }

}

/// Checks whether a request path is exempt from WAF inspection.
/// Normalizes percent-encoding, backslashes, and dot segments before prefix matching at `/` boundaries
/// so traversal attempts like `/api/webhooks/../../login` cannot bypass WAF inspection.
pub fn is_path_exempt(path: &str, exempt_paths: &[String]) -> bool {
    if exempt_paths.is_empty() {
        return false;
    }
    let norm_path = normalize_path_for_match(path);
    for raw in exempt_paths {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        let norm_p = normalize_path_for_match(p);
        if norm_p == "/" {
            return true;
        }
        if norm_path == norm_p
            || (norm_path.starts_with(&norm_p)
                && norm_path.as_bytes().get(norm_p.len()) == Some(&b'/'))
        {
            return true;
        }
    }
    false
}

/// Returns `Some(max_body_bytes)` when the request body should be buffered & inspected by WAF.
/// All body-bearing HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`) are inspected regardless of
/// `Upgrade` or `Content-Type` headers so attackers cannot bypass body inspection.
pub fn should_inspect_body(
    cfg: &WafConfig,
    method: &Method,
    _headers: &HeaderMap,
    _is_upgrade: bool,
) -> Option<usize> {
    if cfg.mode == WafMode::Off || !cfg.inspect_body {
        return None;
    }
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return None;
    }
    let limit = cfg.max_body_bytes.min(WAF_HARD_MAX_BODY_BYTES);
    if limit == 0 {
        return None;
    }
    // SECURITY: Do NOT skip inspection based on the client-controlled `Content-Type` or `Upgrade`
    // headers. A client could otherwise spoof them on a `POST` request to bypass body inspection.
    Some(limit)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') && !bytes.contains(&b'+') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Decode percent-encoding repeatedly (bounded) so double/triple-encoded payloads such as
/// `%2527%2520OR%25201%253D1` are still normalised before matching. Stops as soon as a pass
/// makes no further change or no `%` remains, keeping the cost linear in the input size.
fn percent_decode_lossy(input: &str) -> Cow<'_, str> {
    const MAX_DECODE_PASSES: usize = 3;
    let mut cur = percent_decode_once(input);
    for _ in 0..MAX_DECODE_PASSES {
        if !cur.contains('%') {
            break;
        }
        let next = percent_decode_once(cur.as_ref());
        if next.as_ref() == cur.as_ref() {
            break;
        }
        cur = Cow::Owned(next.into_owned());
    }
    cur
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_multipart_boundary(content_type: &str) -> Option<&str> {
    let mut parts = content_type.split(';');
    let mime = parts.next()?.trim();
    if !mime.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let raw = v.trim();
                let unquoted = raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw)
                    .trim();
                if !unquoted.is_empty() && unquoted.len() <= 128 {
                    return Some(unquoted);
                }
            }
        }
    }
    None
}

fn starts_with_ascii_icase(haystack: &str, prefix_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let pb = prefix_lower.as_bytes();
    hb.len() >= pb.len() && hb[..pb.len()].eq_ignore_ascii_case(pb)
}

fn ends_with_ascii_icase(haystack: &str, suffix_lower: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix_lower.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if hb.len() < nb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

fn is_binary_part_mime(ct: Option<&str>) -> bool {
    let Some(raw) = ct else {
        return false;
    };
    let mime = raw.split(';').next().unwrap_or("").trim();
    starts_with_ascii_icase(mime, "image/")
        || starts_with_ascii_icase(mime, "video/")
        || starts_with_ascii_icase(mime, "audio/")
        || starts_with_ascii_icase(mime, "font/")
        || mime.eq_ignore_ascii_case("application/octet-stream")
        || mime.eq_ignore_ascii_case("application/pdf")
        || mime.eq_ignore_ascii_case("application/zip")
        || mime.eq_ignore_ascii_case("application/gzip")
        || mime.eq_ignore_ascii_case("application/x-gzip")
        || mime.eq_ignore_ascii_case("application/x-tar")
        || mime.eq_ignore_ascii_case("application/x-bzip2")
        || mime.eq_ignore_ascii_case("application/x-7z-compressed")
        || mime.eq_ignore_ascii_case("application/wasm")
}

fn extract_disposition_attr(disp_val: &str, key: &str) -> Option<String> {
    for param in disp_val.split(';').skip(1) {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                let raw = v.trim();
                let clean = raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw);
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_rfc5987_filename(disp_val: &str) -> Option<String> {
    let raw = extract_disposition_attr(disp_val, "filename*")?;
    // Strip `charset'lang'` prefix when present (e.g. `UTF-8''..%2fetc%2fpasswd`)
    let val = if let Some((_, rest)) = raw.split_once("''") {
        rest.to_string()
    } else {
        raw
    };
    Some(percent_decode_lossy(&val).into_owned())
}

struct MultipartPart<'a> {
    name: Option<String>,
    filename: Option<String>,
    filename_ext: Option<String>,
    content_type: Option<String>,
    body: &'a [u8],
}

struct ParsedMultipart<'a> {
    parts: Vec<MultipartPart<'a>>,
    epilogue: &'a [u8],
}

/// Parse validated RFC 7578 `multipart/form-data` parts strictly.
/// Returns `None` if `body` does not actually start with `--<boundary>`, preventing
/// attackers from spoofing `Content-Type: multipart/form-data` on raw SQLi/CMDi payloads.
fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Option<ParsedMultipart<'a>> {
    let mut dash_boundary = Vec::with_capacity(boundary.len() + 2);
    dash_boundary.extend_from_slice(b"--");
    dash_boundary.extend_from_slice(boundary.as_bytes());

    if !body.starts_with(&dash_boundary) {
        return None;
    }
    let after_first = &body[dash_boundary.len()..];
    let mut pos = dash_boundary.len();
    if after_first.starts_with(b"\r\n") {
        pos += 2;
    } else if after_first.starts_with(b"\n") {
        pos += 1;
    } else if after_first.starts_with(b"--") {
        let tail = &after_first[2..];
        if !tail.trim_ascii().is_empty() {
            // Attacker stuffed SQLi/CMDi payload right after an immediate `--boundary--` close marker.
            return Some(ParsedMultipart {
                parts: Vec::new(),
                epilogue: tail,
            });
        }
        return Some(ParsedMultipart {
            parts: Vec::new(),
            epilogue: &[],
        });
    } else {
        return None;
    }

    let mut lf_boundary = Vec::with_capacity(dash_boundary.len() + 1);
    lf_boundary.push(b'\n');
    lf_boundary.extend_from_slice(&dash_boundary);

    let mut parts = Vec::new();
    let mut epilogue: &'a [u8] = &[];
    while pos < body.len() && parts.len() < MAX_WAF_FORM_PARAMS {
        let rest = &body[pos..];
        let (part_raw, next_pos, is_last) = if let Some(idx) = find_bytes(rest, &lf_boundary) {
            let mut end = idx;
            if end > 0 && rest[end - 1] == b'\r' {
                end -= 1;
            }
            let after_marker = pos + idx + lf_boundary.len();
            let tail = &body[after_marker..];
            if let Some(after_close) = tail.strip_prefix(b"--") {
                epilogue = after_close;
                (&rest[..end], body.len(), true)
            } else if tail.starts_with(b"\r\n") {
                (&rest[..end], after_marker + 2, false)
            } else if tail.starts_with(b"\n") {
                (&rest[..end], after_marker + 1, false)
            } else {
                // Unexpected trailing delimiter noise: treat rest of buffer as opaque so payloads aren't hidden
                return None;
            }
        } else {
            (rest, body.len(), true)
        };

        let sep_crlf = find_bytes(part_raw, b"\r\n\r\n");
        let sep_lf = find_bytes(part_raw, b"\n\n");
        let (hdr_bytes, part_body) = match (sep_crlf, sep_lf) {
            (Some(c), Some(l)) => {
                if c <= l {
                    (&part_raw[..c], &part_raw[c + 4..])
                } else {
                    (&part_raw[..l], &part_raw[l + 2..])
                }
            }
            (Some(c), None) => (&part_raw[..c], &part_raw[c + 4..]),
            (None, Some(l)) => (&part_raw[..l], &part_raw[l + 2..]),
            (None, None) => (&b""[..], part_raw),
        };

        let mut name = None;
        let mut filename = None;
        let mut filename_ext = None;
        let mut content_type = None;
        let hdr_str = String::from_utf8_lossy(hdr_bytes);
        for line in hdr_str.lines() {
            let l = line.trim_end_matches('\r');
            if let Some((hk, hv)) = l.split_once(':') {
                let k = hk.trim();
                let v = hv.trim();
                if k.eq_ignore_ascii_case("content-disposition") {
                    name = extract_disposition_attr(v, "name");
                    filename = extract_disposition_attr(v, "filename");
                    filename_ext = extract_rfc5987_filename(v);
                } else if k.eq_ignore_ascii_case("content-type") {
                    content_type = Some(v.to_string());
                }
            }
        }

        parts.push(MultipartPart {
            name,
            filename,
            filename_ext,
            content_type,
            body: part_body,
        });

        pos = next_pos;
        if is_last {
            break;
        }
    }
    if pos < body.len() && epilogue.is_empty() {
        epilogue = &body[pos..];
    }

    Some(ParsedMultipart { parts, epilogue })
}

/* ==================== Compiled OWASP CRS Runtime Engine ==================== */

#[derive(Debug, Clone)]
struct CrsTargetFlags {
    uri: bool,
    args: bool,
    body: bool,
    cookies: bool,
    all_headers: bool,
    user_agent: bool,
    referer: bool,
    specific_headers: Vec<String>,
}

impl CrsTargetFlags {
    fn from_targets(targets: &[String]) -> Self {
        let mut f = Self {
            uri: false,
            args: false,
            body: false,
            cookies: false,
            all_headers: false,
            user_agent: false,
            referer: false,
            specific_headers: Vec::new(),
        };
        for t in targets {
            let u = t.to_ascii_uppercase();
            match u.as_str() {
                "REQUEST_URI" | "REQUEST_URI_RAW" | "REQUEST_FILENAME" | "REQUEST_BASENAME"
                | "REQUEST_LINE" => {
                    f.uri = true;
                }
                "ARGS" | "ARGS_NAMES" | "ARGS_GET" | "ARGS_POST" | "QUERY_STRING" => {
                    f.args = true;
                }
                "REQUEST_BODY" => {
                    f.body = true;
                }
                "REQUEST_COOKIES" | "REQUEST_COOKIES_NAMES" => {
                    f.cookies = true;
                }
                "REQUEST_HEADERS" => {
                    f.all_headers = true;
                }
                "REQUEST_HEADERS:USER-AGENT" => {
                    f.user_agent = true;
                }
                "REQUEST_HEADERS:REFERER" => {
                    f.referer = true;
                }
                _ if u.starts_with("REQUEST_HEADERS:") => {
                    let hname = t["REQUEST_HEADERS:".len()..].trim().to_ascii_lowercase();
                    if !hname.is_empty() && !f.specific_headers.contains(&hname) {
                        f.specific_headers.push(hname);
                    }
                }
                _ => {}
            }
        }
        f
    }
}

enum CompiledCrsMatcher {
    Regex(Regex),
    PhraseMatch(Vec<String>),
    Contains(String),
    BeginsWith(String),
    EndsWith(String),
}

impl CompiledCrsMatcher {
    fn is_match(&self, text: &str) -> bool {
        let slice = clamp_utf8_bytes(text, MAX_CRS_SCAN_BYTES);
        match self {
            Self::Regex(re) => re.is_match(slice),
            Self::PhraseMatch(phrases) => phrases.iter().any(|p| contains_ascii_icase(slice, p)),
            Self::Contains(needle) => contains_ascii_icase(slice, needle),
            Self::BeginsWith(prefix) => starts_with_ascii_icase(slice, prefix),
            Self::EndsWith(suffix) => ends_with_ascii_icase(slice, suffix),
        }
    }
}

fn clamp_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn snap_char_boundary_down(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn crs_category_static(cat: &str) -> &'static str {
    match cat {
        "sql-injection" => "sql-injection",
        "xss" => "xss",
        "path-traversal" => "path-traversal",
        "command-injection" => "command-injection",
        "nosql-injection" => "nosql-injection",
        "ssrf" => "ssrf",
        "ssti" => "ssti",
        "xxe" => "xxe",
        "ldap-injection" => "ldap-injection",
        "crlf-injection" => "crlf-injection",
        "deserialization" => "deserialization",
        "buffer-overflow" => "buffer-overflow",
        "scanner-detection" => "scanner",
        "php-attack" => "php-attack",
        "protocol-attack" | "protocol-enforcement" => "protocol-attack",
        _ => "crs-rule",
    }
}

fn crs_category_enabled(rule_cat: &'static str, enabled: &[WafCategory]) -> bool {
    if enabled.is_empty() {
        return true;
    }
    enabled.iter().any(|c| match c {
        WafCategory::SqlInjection => rule_cat == "sql-injection",
        WafCategory::Xss => rule_cat == "xss",
        WafCategory::PathTraversal => rule_cat == "path-traversal",
        WafCategory::CommandInjection => {
            rule_cat == "command-injection" || rule_cat == "php-attack"
        }
        WafCategory::NoSqlInjection => rule_cat == "nosql-injection",
        WafCategory::Ssrf => rule_cat == "ssrf",
        WafCategory::Ssti => rule_cat == "ssti" || rule_cat == "deserialization",
        WafCategory::Xxe => rule_cat == "xxe",
        WafCategory::LdapInjection => rule_cat == "ldap-injection",
        WafCategory::CrlfInjection => rule_cat == "crlf-injection" || rule_cat == "protocol-attack",
        WafCategory::Deserialization => rule_cat == "deserialization",
        WafCategory::BufferOverflow => rule_cat == "buffer-overflow",
        WafCategory::Scanner => rule_cat == "scanner",
    })
}

struct CompiledCrsRule {
    id: u32,
    paranoia_level: u8,
    category: &'static str,
    msg: String,
    targets: CrsTargetFlags,
    matcher: CompiledCrsMatcher,
}

struct TargetRegexIndex {
    set: Option<RegexSet>,
    set_rule_indices: Vec<usize>,
    fallback_rule_indices: Vec<usize>,
}

impl TargetRegexIndex {
    fn build(rules: &[CompiledCrsRule], patterns: &[Option<String>], pred: impl Fn(&CrsTargetFlags) -> bool) -> Self {
        let mut set_patterns = Vec::new();
        let mut set_rule_indices = Vec::new();
        let mut fallback_rule_indices = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            if !pred(&r.targets) {
                continue;
            }
            if let Some(ref pat) = patterns[i] {
                set_patterns.push(pat.as_str());
                set_rule_indices.push(i);
            } else {
                fallback_rule_indices.push(i);
            }
        }
        if set_patterns.is_empty() {
            return Self {
                set: None,
                set_rule_indices,
                fallback_rule_indices,
            };
        }
        match RegexSetBuilder::new(&set_patterns)
            .size_limit(8 * 1024 * 1024)
            .dfa_size_limit(8 * 1024 * 1024)
            .build()
        {
            Ok(set) => Self {
                set: Some(set),
                set_rule_indices,
                fallback_rule_indices,
            },
            Err(_) => {
                fallback_rule_indices.extend(set_rule_indices);
                fallback_rule_indices.sort_unstable();
                Self {
                    set: None,
                    set_rule_indices: Vec::new(),
                    fallback_rule_indices,
                }
            }
        }
    }
}

/// Linear-time, ReDoS-safe compiled OWASP CRS rule engine shared across Ingress workers.
pub struct CompiledCrsEngine {
    rules: Vec<CompiledCrsRule>,
    uri_idx: TargetRegexIndex,
    args_idx: TargetRegexIndex,
    cookies_idx: TargetRegexIndex,
    ua_idx: TargetRegexIndex,
    referer_idx: TargetRegexIndex,
    all_headers_idx: TargetRegexIndex,
    body_idx: TargetRegexIndex,
    specific_header_rules: Vec<usize>,
}

impl CompiledCrsEngine {
    /// Compile rules by always starting from the upgraded built-in CRS baseline first and appending
    /// non-overlapping external `descriptors` up to `MAX_CRS_RULES`.
    /// This guarantees upgraded built-in signatures (e.g. `942100`) remain active even when a node
    /// loads older `crs_rules` persisted in `node.yaml`, while still honoring `global_disabled` and
    /// any `!d.enabled` descriptor overrides.
    pub fn compile(descriptors: &[WafRuleDescriptor], global_disabled: &[u32]) -> Self {
        let mut disabled: HashSet<u32> = global_disabled.iter().copied().collect();
        for d in descriptors {
            if !d.enabled {
                disabled.insert(d.id);
            }
        }

        let mut seen_ids = HashSet::with_capacity(descriptors.len());
        let mut ordered = Vec::with_capacity(descriptors.len().min(MAX_CRS_RULES));
        for d in descriptors {
            if ordered.len() >= MAX_CRS_RULES {
                break;
            }
            if seen_ids.insert(d.id) {
                ordered.push(d.clone());
            }
        }

        let mut compiled = Vec::new();
        let mut regex_patterns: Vec<Option<String>> = Vec::new();
        for d in ordered.into_iter().take(MAX_CRS_RULES) {
            if !d.enabled || disabled.contains(&d.id) {
                continue;
            }
            let (matcher, re_pat) = match d.operator.as_str() {
                "rx" => match RegexBuilder::new(&d.pattern)
                    .size_limit(CRS_REGEX_SIZE_LIMIT)
                    .dfa_size_limit(CRS_REGEX_SIZE_LIMIT)
                    .build()
                {
                    Ok(re) => (CompiledCrsMatcher::Regex(re), Some(d.pattern.clone())),
                    Err(e) => {
                        // Never fail silently: a dropped rule means lost attack coverage.
                        tracing::warn!(
                            rule_id = d.id,
                            category = %d.category,
                            error = %e,
                            "skipping WAF rule whose regex failed to compile"
                        );
                        continue;
                    }
                },
                "pm" => {
                    let phrases: Vec<String> = d
                        .pattern
                        .split_whitespace()
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if phrases.is_empty() {
                        continue;
                    }
                    // Compile phrase alternation as an ASCII case-insensitive regex so `regex`
                    // uses SIMD Aho-Corasick / Teddy instead of O(P*H*N) byte-window loops.
                    let alt = format!(
                        "(?i-u)(?:{})",
                        phrases
                            .iter()
                            .map(|p| regex::escape(p))
                            .collect::<Vec<_>>()
                            .join("|")
                    );
                    match RegexBuilder::new(&alt)
                        .size_limit(CRS_REGEX_SIZE_LIMIT)
                        .dfa_size_limit(CRS_REGEX_SIZE_LIMIT)
                        .build()
                    {
                        Ok(re) => (CompiledCrsMatcher::Regex(re), Some(alt)),
                        Err(_) => (CompiledCrsMatcher::PhraseMatch(phrases), None),
                    }
                }
                "contains" => {
                    let n = d.pattern.to_ascii_lowercase();
                    if n.is_empty() {
                        continue;
                    }
                    (CompiledCrsMatcher::Contains(n), None)
                }
                "beginsWith" => {
                    let n = d.pattern.to_ascii_lowercase();
                    if n.is_empty() {
                        continue;
                    }
                    (CompiledCrsMatcher::BeginsWith(n), None)
                }
                "endsWith" => {
                    let n = d.pattern.to_ascii_lowercase();
                    if n.is_empty() {
                        continue;
                    }
                    (CompiledCrsMatcher::EndsWith(n), None)
                }
                _ => continue,
            };
            compiled.push(CompiledCrsRule {
                id: d.id,
                paranoia_level: d.paranoia_level.clamp(1, 4),
                category: crs_category_static(&d.category),
                msg: d.msg,
                targets: CrsTargetFlags::from_targets(&d.targets),
                matcher,
            });
            regex_patterns.push(re_pat);
        }
        let uri_idx = TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.uri);
        let args_idx = TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.args);
        let cookies_idx = TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.cookies);
        let ua_idx =
            TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.user_agent || t.all_headers);
        let referer_idx =
            TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.referer || t.all_headers);
        let all_headers_idx =
            TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.all_headers);
        let specific_header_rules: Vec<usize> = compiled
            .iter()
            .enumerate()
            .filter_map(|(i, r)| (!r.targets.specific_headers.is_empty()).then_some(i))
            .collect();
        let body_idx = TargetRegexIndex::build(&compiled, &regex_patterns, |t| t.body || t.args);
        Self {
            rules: compiled,
            uri_idx,
            args_idx,
            cookies_idx,
            ua_idx,
            referer_idx,
            all_headers_idx,
            body_idx,
            specific_header_rules,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    fn rule_active(&self, cfg: &WafConfig, rule: &CompiledCrsRule, max_pl: u8) -> bool {
        rule.paranoia_level <= max_pl
            && !cfg.disabled_rule_ids.contains(&rule.id)
            && crs_category_enabled(rule.category, &cfg.categories)
    }

    fn make_verdict(
        mode: WafMode,
        rule: &CompiledCrsRule,
        location: &'static str,
        sample: &str,
    ) -> WafVerdict {
        let finding = WafFinding {
            category: rule.category,
            location,
            confidence: 0.95,
            reasons: vec!["owasp-crs-rule"],
            matched_payload: if sample.is_empty() {
                None
            } else {
                Some(sample.chars().take(MAX_CAPTURED_PAYLOAD_CHARS).collect())
            },
            rule_id: Some(rule.id),
            rule_msg: Some(rule.msg.clone()),
        };
        match mode {
            WafMode::Off => WafVerdict::Allow,
            WafMode::Monitor => WafVerdict::Monitor(finding),
            WafMode::Block => WafVerdict::Block(finding),
            WafMode::Evilpot => WafVerdict::Evilpot(finding),
        }
    }

    fn match_text_against_body_rules(
        &self,
        cfg: &WafConfig,
        max_pl: u8,
        location: &'static str,
        raw: &str,
    ) -> Option<WafVerdict> {
        if raw.is_empty() {
            return None;
        }
        let mut offset = 0usize;
        loop {
            let start = snap_char_boundary_down(raw, offset);
            let slice = clamp_utf8_bytes(&raw[start..], MAX_CRS_SCAN_BYTES);
            if slice.is_empty() {
                break;
            }
            let decoded = percent_decode_lossy(slice);
            if let Some(rule) = self.match_target_slice(&self.body_idx, cfg, max_pl, slice) {
                return Some(Self::make_verdict(cfg.mode, rule, location, slice));
            }
            if decoded.as_ref() != slice {
                if let Some(rule) =
                    self.match_target_slice(&self.body_idx, cfg, max_pl, decoded.as_ref())
                {
                    return Some(Self::make_verdict(
                        cfg.mode,
                        rule,
                        location,
                        decoded.as_ref(),
                    ));
                }
            }
            let consumed_end = start + slice.len();
            if consumed_end >= raw.len() {
                break;
            }
            let advance = slice.len().saturating_sub(CRS_SCAN_OVERLAP_BYTES).max(1);
            offset = start + advance;
        }
        None
    }

    fn match_target_slice(
        &self,
        idx: &TargetRegexIndex,
        cfg: &WafConfig,
        max_pl: u8,
        slice: &str,
    ) -> Option<&CompiledCrsRule> {
        if let Some(ref set) = idx.set {
            for m in set.matches(slice) {
                let rule = &self.rules[idx.set_rule_indices[m]];
                if self.rule_active(cfg, rule, max_pl) {
                    return Some(rule);
                }
            }
        }
        for &rule_i in &idx.fallback_rule_indices {
            let rule = &self.rules[rule_i];
            if self.rule_active(cfg, rule, max_pl) && rule.matcher.is_match(slice) {
                return Some(rule);
            }
        }
        None
    }

    fn match_target_windowed(
        &self,
        idx: &TargetRegexIndex,
        cfg: &WafConfig,
        max_pl: u8,
        text: &str,
    ) -> Option<&CompiledCrsRule> {
        if text.is_empty() {
            return None;
        }
        let capped = clamp_utf8_bytes(text, MAX_HEAD_SCAN_BYTES);
        if capped.len() <= MAX_CRS_SCAN_BYTES {
            return self.match_target_slice(idx, cfg, max_pl, capped);
        }
        let mut offset = 0usize;
        while offset < capped.len() {
            let start = snap_char_boundary_down(capped, offset);
            let slice = clamp_utf8_bytes(&capped[start..], MAX_CRS_SCAN_BYTES);
            if slice.is_empty() {
                break;
            }
            if let Some(rule) = self.match_target_slice(idx, cfg, max_pl, slice) {
                return Some(rule);
            }
            if start + slice.len() >= capped.len() {
                break;
            }
            let advance = slice.len().saturating_sub(CRS_SCAN_OVERLAP_BYTES).max(1);
            offset = start + advance;
        }
        None
    }

    pub fn inspect_head(
        &self,
        cfg: &WafConfig,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
    ) -> WafVerdict {
        if cfg.mode == WafMode::Off
            || is_path_exempt(path, &cfg.exempt_paths)
            || self.rules.is_empty()
        {
            return WafVerdict::Allow;
        }
        let max_pl = cfg.crs_paranoia_level.clamp(1, 4);

        // 1. URI / Path (skip duplicate decoded scan when decoded == raw; use sliding windows for >8 KiB)
        if !path.is_empty() && path != "/" {
            if let Some(rule) = self.match_target_windowed(&self.uri_idx, cfg, max_pl, path) {
                return Self::make_verdict(cfg.mode, rule, "path", path);
            }
            let decoded_path = percent_decode_lossy(path);
            if decoded_path.as_ref() != path {
                if let Some(rule) =
                    self.match_target_windowed(&self.uri_idx, cfg, max_pl, decoded_path.as_ref())
                {
                    return Self::make_verdict(cfg.mode, rule, "path", decoded_path.as_ref());
                }
            }
        }

        // 2. Query parameters + full decoded query (sliding windows + tail scan past MAX_WAF_QUERY_PARAMS)
        if let Some(q) = query.filter(|q| !q.is_empty()) {
            let mut query_tail: Option<String> = None;
            for (idx_p, p) in q.split('&').enumerate() {
                if idx_p >= MAX_WAF_QUERY_PARAMS {
                    let tail = query_tail.get_or_insert_with(String::new);
                    if tail.len() < MAX_HEAD_SCAN_BYTES {
                        if !tail.is_empty() {
                            tail.push('&');
                        }
                        tail.push_str(p);
                    }
                    continue;
                }
                if let Some((k, v)) = p.split_once('=') {
                    if !k.is_empty() {
                        let dk = percent_decode_lossy(k);
                        if let Some(rule) =
                            self.match_target_windowed(&self.args_idx, cfg, max_pl, dk.as_ref())
                        {
                            return Self::make_verdict(cfg.mode, rule, "query", dk.as_ref());
                        }
                    }
                    if !v.is_empty() {
                        let dv = percent_decode_lossy(v);
                        if let Some(rule) =
                            self.match_target_windowed(&self.args_idx, cfg, max_pl, dv.as_ref())
                        {
                            return Self::make_verdict(cfg.mode, rule, "query", dv.as_ref());
                        }
                    }
                } else if !p.is_empty() {
                    let dp = percent_decode_lossy(p);
                    if let Some(rule) =
                        self.match_target_windowed(&self.args_idx, cfg, max_pl, dp.as_ref())
                    {
                        return Self::make_verdict(cfg.mode, rule, "query", dp.as_ref());
                    }
                }
            }
            if let Some(ref raw_tail) = query_tail {
                let decoded_tail = percent_decode_lossy(raw_tail);
                if let Some(rule) =
                    self.match_target_windowed(&self.args_idx, cfg, max_pl, decoded_tail.as_ref())
                {
                    return Self::make_verdict(cfg.mode, rule, "query", decoded_tail.as_ref());
                }
            }
            let decoded_query = percent_decode_lossy(q);
            if let Some(rule) =
                self.match_target_windowed(&self.args_idx, cfg, max_pl, decoded_query.as_ref())
            {
                return Self::make_verdict(cfg.mode, rule, "query", decoded_query.as_ref());
            }
        }

        // 3. Headers & Cookies (single lookup per header, RegexSet pre-filter, cookie tail scan)
        if cfg.inspect_headers {
            for hv in headers.get_all(header::USER_AGENT) {
                if let Ok(ua) = hv.to_str() {
                    if !ua.is_empty() {
                        if let Some(rule) = self.match_target_windowed(&self.ua_idx, cfg, max_pl, ua)
                        {
                            return Self::make_verdict(cfg.mode, rule, "header:user-agent", ua);
                        }
                    }
                }
            }
            for hv in headers.get_all(header::REFERER) {
                if let Ok(referer) = hv.to_str() {
                    if !referer.is_empty() {
                        if let Some(rule) =
                            self.match_target_windowed(&self.referer_idx, cfg, max_pl, referer)
                        {
                            return Self::make_verdict(cfg.mode, rule, "header:referer", referer);
                        }
                    }
                }
            }

            let mut cookie_count = 0usize;
            let mut cookie_tail: Option<String> = None;
            for hv in headers.get_all(header::COOKIE) {
                let Ok(raw) = hv.to_str() else { continue };
                for item in raw.split(';') {
                    let t = item.trim();
                    if t.is_empty() {
                        continue;
                    }
                    if cookie_count >= MAX_WAF_COOKIE_ITEMS {
                        let tail = cookie_tail.get_or_insert_with(String::new);
                        if tail.len() < MAX_HEAD_SCAN_BYTES {
                            if !tail.is_empty() {
                                tail.push(';');
                            }
                            tail.push_str(t);
                        }
                        continue;
                    }
                    cookie_count += 1;
                    if let Some((ck, cv)) = t.split_once('=') {
                        let ck = ck.trim();
                        let cv = cv.trim();
                        if !ck.is_empty() {
                            let dck = percent_decode_lossy(ck);
                            if let Some(rule) = self.match_target_windowed(
                                &self.cookies_idx,
                                cfg,
                                max_pl,
                                dck.as_ref(),
                            ) {
                                return Self::make_verdict(
                                    cfg.mode,
                                    rule,
                                    "header:cookie",
                                    dck.as_ref(),
                                );
                            }
                        }
                        if !cv.is_empty() {
                            let dcv = percent_decode_lossy(cv);
                            if let Some(rule) = self.match_target_windowed(
                                &self.cookies_idx,
                                cfg,
                                max_pl,
                                dcv.as_ref(),
                            ) {
                                return Self::make_verdict(
                                    cfg.mode,
                                    rule,
                                    "header:cookie",
                                    dcv.as_ref(),
                                );
                            }
                        }
                    } else {
                        let dt = percent_decode_lossy(t);
                        if let Some(rule) = self.match_target_windowed(
                            &self.cookies_idx,
                            cfg,
                            max_pl,
                            dt.as_ref(),
                        ) {
                            return Self::make_verdict(cfg.mode, rule, "header:cookie", dt.as_ref());
                        }
                    }
                }
            }
            if let Some(ref raw_tail) = cookie_tail {
                let decoded_tail = percent_decode_lossy(raw_tail);
                if let Some(rule) = self.match_target_windowed(
                    &self.cookies_idx,
                    cfg,
                    max_pl,
                    decoded_tail.as_ref(),
                ) {
                    return Self::make_verdict(
                        cfg.mode,
                        rule,
                        "header:cookie",
                        decoded_tail.as_ref(),
                    );
                }
            }

            for (h_name, loc) in [
                ("x-original-url", "header:x-original-url"),
                ("x-rewrite-url", "header:x-rewrite-url"),
                ("x-forwarded-for", "header:x-forwarded-for"),
                ("x-forwarded-host", "header:x-forwarded-host"),
                ("forwarded", "header:forwarded"),
                ("origin", "header:origin"),
                ("content-type", "header:content-type"),
                ("x-requested-with", "header:x-requested-with"),
                ("host", "header:host"),
            ] {
                for hv in headers.get_all(h_name) {
                    if let Ok(s) = hv.to_str() {
                        if let Some(rule) =
                            self.match_target_windowed(&self.all_headers_idx, cfg, max_pl, s)
                        {
                            return Self::make_verdict(cfg.mode, rule, loc, s);
                        }
                    }
                }
            }

            for &rule_i in &self.specific_header_rules {
                let rule = &self.rules[rule_i];
                if !self.rule_active(cfg, rule, max_pl) {
                    continue;
                }
                for h_name in &rule.targets.specific_headers {
                    for hv in headers.get_all(h_name.as_str()) {
                        if let Ok(s) = hv.to_str() {
                            if rule.matcher.is_match(s) {
                                return Self::make_verdict(cfg.mode, rule, "header:custom", s);
                            }
                        }
                    }
                }
            }
        }
        WafVerdict::Allow
    }

    /// Inspect buffered HTTP request body (`POST`/`PUT`/`PATCH`/`DELETE`) with Content-Type-aware
    /// form/multipart parsing so MIME boundary framing never causes SQLi/XSS false positives.
    pub fn inspect_body(
        &self,
        cfg: &WafConfig,
        content_type: Option<&str>,
        body: &[u8],
    ) -> WafVerdict {
        if cfg.mode == WafMode::Off || !cfg.inspect_body || body.is_empty() || self.rules.is_empty()
        {
            return WafVerdict::Allow;
        }
        let max_bytes = cfg.max_body_bytes.min(WAF_HARD_MAX_BODY_BYTES);
        if max_bytes == 0 {
            return WafVerdict::Allow;
        }
        let bounded = &body[..body.len().min(max_bytes)];
        let max_pl = cfg.crs_paranoia_level.clamp(1, 4);

        // 1. Strict `multipart/form-data` inspection:
        //    Only activate when Content-Type specifies a boundary AND body starts with `--<boundary>`.
        if let Some(boundary) = content_type.and_then(extract_multipart_boundary) {
            if let Some(parsed) = parse_multipart_parts(boundary, bounded) {
                for part in parsed.parts {
                    if let Some(ref name) = part.name {
                        if let Some(v) = self.match_text_against_body_rules(
                            cfg,
                            max_pl,
                            "body:multipart-name",
                            name,
                        ) {
                            return v;
                        }
                    }
                    if let Some(ref filename) = part.filename {
                        if let Some(v) = self.match_text_against_body_rules(
                            cfg,
                            max_pl,
                            "body:multipart-filename",
                            filename,
                        ) {
                            return v;
                        }
                    }
                    if let Some(ref filename_ext) = part.filename_ext {
                        if let Some(v) = self.match_text_against_body_rules(
                            cfg,
                            max_pl,
                            "body:multipart-filename",
                            filename_ext,
                        ) {
                            return v;
                        }
                    }
                    // Skip raw binary payload ONLY when a real file upload (`filename` present)
                    // carries binary MIME or binary NUL bytes. Plain form fields cannot exempt
                    // themselves by spoofing `Content-Type: image/png` or injecting `\x00`.
                    let has_active_text_ext = part
                        .filename
                        .as_deref()
                        .or(part.filename_ext.as_deref())
                        .and_then(|name| name.rsplit('.').next())
                        .map(|ext| {
                            matches!(
                                ext.to_ascii_lowercase().as_str(),
                                "svg" | "html" | "htm" | "xhtml" | "xml" | "xsl" | "xslt"
                                    | "php" | "phtml" | "jsp" | "jspx" | "asp" | "aspx"
                                    | "js" | "mjs" | "cjs" | "sh" | "bash" | "py" | "rb" | "pl"
                            )
                        })
                        .unwrap_or(false);
                    let is_binary_upload = (part.filename.is_some() || part.filename_ext.is_some())
                        && !has_active_text_ext
                        && (is_binary_part_mime(part.content_type.as_deref())
                            || part.body.contains(&0));
                    if is_binary_upload {
                        continue;
                    }
                    if !part.body.is_empty() {
                        let part_text = String::from_utf8_lossy(part.body);
                        if let Some(v) = self.match_text_against_body_rules(
                            cfg,
                            max_pl,
                            "body:multipart-field",
                            part_text.as_ref(),
                        ) {
                            return v;
                        }
                    }
                }
                if !parsed.epilogue.trim_ascii().is_empty() {
                    let ep_text = String::from_utf8_lossy(parsed.epilogue);
                    if let Some(v) =
                        self.match_text_against_body_rules(cfg, max_pl, "body", ep_text.as_ref())
                    {
                        return v;
                    }
                }
                return WafVerdict::Allow;
            }
        }

        // 2. `application/x-www-form-urlencoded`: inspect each parameter key and value individually.
        let is_urlencoded = content_type
            .map(|ct| {
                ct.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
            .unwrap_or(false);
        if is_urlencoded {
            let text = String::from_utf8_lossy(bounded);
            let mut inspected_pairs = 0usize;
            let mut consumed_bytes = 0usize;
            for pair in text.split('&') {
                if inspected_pairs >= MAX_WAF_FORM_PARAMS {
                    // Do NOT drop trailing form parameters silently: scan remaining tail slice.
                    if let Some(tail) = text.get(consumed_bytes..) {
                        if let Some(verdict) =
                            self.match_text_against_body_rules(cfg, max_pl, "body:form", tail)
                        {
                            return verdict;
                        }
                    }
                    return WafVerdict::Allow;
                }
                inspected_pairs += 1;
                consumed_bytes = consumed_bytes.saturating_add(pair.len()).saturating_add(1);
                if pair.is_empty() {
                    continue;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    if let Some(verdict) =
                        self.match_text_against_body_rules(cfg, max_pl, "body:form", k)
                    {
                        return verdict;
                    }
                    if let Some(verdict) =
                        self.match_text_against_body_rules(cfg, max_pl, "body:form", v)
                    {
                        return verdict;
                    }
                } else if let Some(verdict) =
                    self.match_text_against_body_rules(cfg, max_pl, "body:form", pair)
                {
                    return verdict;
                }
            }
            return WafVerdict::Allow;
        }

        // 3. Generic text/JSON/XML/fallback raw body inspection (lossy UTF-8 so non-UTF8 bytes
        //    never truncate inspection of trailing attack payloads).
        let text = String::from_utf8_lossy(bounded);
        self.match_text_against_body_rules(cfg, max_pl, "body", text.as_ref())
            .unwrap_or(WafVerdict::Allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exposure_core::crs::parse_crs_conf;

    fn sample_owasp_rules() -> Vec<WafRuleDescriptor> {
        let conf = r#"
SecRule REQUEST_URI|ARGS "@rx (?i)(?:union\s+select|or\s+1=1|sleep\s*\()" "id:942100,phase:2,block,msg:'SQL Injection Attack Detected',tag:'attack-sqli',severity:'CRITICAL',ver:'OWASP_CRS/4.0.0'"
SecRule REQUEST_URI|ARGS|REQUEST_BODY "@rx (?i)(?:<script[^>]*>|javascript:|onerror\s*=)" "id:941100,phase:2,block,msg:'XSS Attack Detected',tag:'attack-xss',severity:'CRITICAL',ver:'OWASP_CRS/4.0.0'"
SecRule REQUEST_URI|ARGS "@rx (?:\.\./|%2e%2e/|/etc/passwd)" "id:930100,phase:2,block,msg:'Path Traversal Attack',tag:'attack-lfi',severity:'CRITICAL',ver:'OWASP_CRS/4.0.0'"
SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(?:sqlmap|nikto|nmap)" "id:913100,phase:1,block,msg:'Security Scanner Detected',tag:'attack-reputation-scanner',severity:'CRITICAL',ver:'OWASP_CRS/4.0.0'"
"#;
        let (rules, _) = parse_crs_conf("REQUEST-942-APPLICATION-ATTACK-SQLI.conf", conf);
        rules
    }

    #[test]
    fn empty_descriptors_compile_zero_hardcoded_rules() {
        let engine = CompiledCrsEngine::compile(&[], &[]);
        assert_eq!(engine.rule_count(), 0);
        let cfg = WafConfig {
            mode: WafMode::Block,
            ..Default::default()
        };
        let headers = HeaderMap::new();
        assert!(matches!(
            engine.inspect_head(&cfg, "/search", Some("q=1 UNION SELECT 1,2--"), &headers),
            WafVerdict::Allow
        ));
    }

    #[test]
    fn owasp_crs_rules_block_sqli_xss_lfi_and_scanner() {
        let engine = CompiledCrsEngine::compile(&sample_owasp_rules(), &[]);
        assert_eq!(engine.rule_count(), 4);
        let cfg = WafConfig {
            mode: WafMode::Block,
            ..Default::default()
        };
        let headers = HeaderMap::new();
        assert!(matches!(
            engine.inspect_head(&cfg, "/api", Some("id=1 UNION SELECT 1,2"), &headers),
            WafVerdict::Block(_)
        ));
        assert!(matches!(
            engine.inspect_head(&cfg, "/../../etc/passwd", None, &headers),
            WafVerdict::Block(_)
        ));
        assert!(matches!(
            engine.inspect_body(&cfg, Some("application/json"), br#"{"html":"<script>alert(1)</script>"}"#),
            WafVerdict::Block(_)
        ));
        assert!(matches!(
            engine.inspect_head(&cfg, "/api/v1/items", Some("page=2"), &headers),
            WafVerdict::Allow
        ));
    }

    #[test]
    fn custom_pushed_rules_match_uri_headers_and_body() {
        let custom = vec![WafRuleDescriptor {
            id: 100001,
            source: "custom".into(),
            file: "custom".into(),
            category: "custom".into(),
            paranoia_level: 1,
            severity: "CRITICAL".into(),
            msg: "Block secret token leak".into(),
            targets: vec!["REQUEST_URI".into(), "REQUEST_BODY".into()],
            operator: "rx".into(),
            pattern: r"(?i)internal-secret-token".into(),
            tags: vec![],
            enabled: true,
        }];
        let engine = CompiledCrsEngine::compile(&custom, &[]);
        assert_eq!(engine.rule_count(), 1);
        let cfg = WafConfig {
            mode: WafMode::Block,
            ..Default::default()
        };
        let headers = HeaderMap::new();
        assert!(matches!(
            engine.inspect_head(&cfg, "/v1/internal-secret-token", None, &headers),
            WafVerdict::Block(_)
        ));
        assert!(matches!(
            engine.inspect_body(&cfg, Some("text/plain"), b"leak=internal-secret-token"),
            WafVerdict::Block(_)
        ));
        assert!(matches!(
            engine.inspect_head(&cfg, "/v1/public", None, &headers),
            WafVerdict::Allow
        ));
    }

    #[test]
    fn multipart_polyglot_svg_with_spoofed_image_mime_is_not_skipped() {
        let engine = CompiledCrsEngine::compile(&sample_owasp_rules(), &[]);
        let cfg = WafConfig {
            mode: WafMode::Block,
            ..Default::default()
        };
        let boundary = "----ExpoBoundary";
        let ct = format!("multipart/form-data; boundary={boundary}");
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"avatar.svg\"\r\nContent-Type: image/png\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR<svg onload=alert(1)><script>alert(1)</script></svg>\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        assert!(
            matches!(engine.inspect_body(&cfg, Some(&ct), &body), WafVerdict::Block(_)),
            "SVG polyglot with spoofed image/png MIME and NUL bytes must still be inspected by WAF"
        );
    }
}
