use std::collections::{BTreeMap, HashSet};
use std::io::BufReader;
use std::sync::Arc;

use dashmap::DashMap;
use exposure_core::config::TlsCertEntry;
use exposure_core::routing::normalize_host;
use exposure_core::{ExposureError, Result};
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tracing::{info, warn};

/// Dynamic SNI certificate resolver supporting exact & wildcard domain hot-reloading,
/// keeping ACME/pushed certs (`dynamic_certs`) isolated from config file certs (`file_certs`).
#[derive(Debug, Default)]
pub struct DynamicCertResolver {
    dynamic_certs: DashMap<String, Arc<CertifiedKey>>,
    file_certs: DashMap<String, Arc<CertifiedKey>>,
}

fn parse_certified_key_pem(
    domain: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertifiedKey>> {
    let mut cert_reader = BufReader::new(cert_pem.as_bytes());
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| ExposureError::Crypto(format!("parse cert PEM for {domain}: {e}")))?;
    if certs.is_empty() {
        return Err(ExposureError::Crypto(format!(
            "no certificates found in PEM for {domain}"
        )));
    }

    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| ExposureError::Crypto(format!("parse private key PEM for {domain}: {e}")))?
        .ok_or_else(|| ExposureError::Crypto(format!("no private key found for {domain}")))?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| ExposureError::Crypto(format!("unsupported private key for {domain}: {e}")))?;

    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match().map_err(|e| {
        ExposureError::Crypto(format!(
            "certificate and private key mismatch for {domain}: {e}"
        ))
    })?;
    Ok(Arc::new(ck))
}

impl DynamicCertResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            dynamic_certs: DashMap::new(),
            file_certs: DashMap::new(),
        })
    }

    pub fn load_from_pem(&self, domain: &str, cert_pem: &str, key_pem: &str) -> Result<()> {
        let ck = parse_certified_key_pem(domain, cert_pem, key_pem)?;
        let key_domain = normalize_host(domain);
        self.dynamic_certs.insert(key_domain, ck);
        info!(domain = %domain, "loaded TLS certificate into dynamic resolver");
        Ok(())
    }

    /// Replace file-based certificates atomically (validating all files before updating, and pruning removed ones)
    /// without touching ACME/pushed certificates in `dynamic_certs`.
    pub fn load_from_files(&self, entries: &[TlsCertEntry]) -> Result<()> {
        let mut parsed: Vec<(String, Arc<CertifiedKey>)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let cert_pem = std::fs::read_to_string(&entry.cert_path).map_err(|e| {
                ExposureError::Config(format!("read cert file {}: {e}", entry.cert_path))
            })?;
            let key_pem = std::fs::read_to_string(&entry.key_path).map_err(|e| {
                ExposureError::Config(format!("read key file {}: {e}", entry.key_path))
            })?;
            let ck = parse_certified_key_pem(&entry.domain, &cert_pem, &key_pem)?;
            parsed.push((normalize_host(&entry.domain), ck));
        }

        let new_set: HashSet<&str> = parsed.iter().map(|(d, _)| d.as_str()).collect();
        let old_domains: Vec<String> = self.file_certs.iter().map(|e| e.key().clone()).collect();
        for old in old_domains {
            if !new_set.contains(old.as_str()) {
                self.file_certs.remove(&old);
            }
        }
        for (domain, ck) in parsed {
            self.file_certs.insert(domain, ck);
        }
        Ok(())
    }

    pub fn build_server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>> {
        self.build_server_config_with_versions(false, true)
    }

    pub fn build_server_config_with_versions(
        self: &Arc<Self>,
        tls12: bool,
        tls13: bool,
    ) -> Result<Arc<ServerConfig>> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::with_capacity(2);
        if tls13 {
            versions.push(&rustls::version::TLS13);
        }
        if tls12 {
            versions.push(&rustls::version::TLS12);
        }
        if versions.is_empty() {
            return Err(ExposureError::Config(
                "at least one TLS version (tls12 or tls13) must be enabled when tls=true".into(),
            ));
        }
        let resolver: Arc<dyn ResolvesServerCert> = self.clone();
        let mut cfg = ServerConfig::builder_with_protocol_versions(&versions)
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    pub fn build_quic_server_config(self: &Arc<Self>) -> Result<quinn::ServerConfig> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let resolver: Arc<dyn ResolvesServerCert> = self.clone();
        let mut tls_cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        tls_cfg.max_early_data_size = 0;

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| ExposureError::Crypto(format!("quic server crypto: {e}")))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            std::time::Duration::from_secs(30)
                .try_into()
                .map_err(|e| ExposureError::Config(format!("quic idle timeout: {e}")))?,
        ));
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
        transport.max_concurrent_bidi_streams(128u32.into());
        transport.max_concurrent_uni_streams(32u32.into());
        server_cfg.transport_config(Arc::new(transport));
        Ok(server_cfg)
    }

    pub fn cert_count(&self) -> usize {
        let mut domains: HashSet<String> =
            HashSet::with_capacity(self.dynamic_certs.len() + self.file_certs.len());
        for entry in self.dynamic_certs.iter() {
            domains.insert(entry.key().clone());
        }
        for entry in self.file_certs.iter() {
            domains.insert(entry.key().clone());
        }
        domains.len()
    }

    fn resolve_exact_or_wildcard(&self, key: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(c) = self.dynamic_certs.get(key) {
            return Some(Arc::clone(&c));
        }
        self.file_certs.get(key).map(|c| Arc::clone(&c))
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let lower = normalize_host(sni);
            if let Some(exact) = self.resolve_exact_or_wildcard(&lower) {
                return Some(exact);
            }
            if let Some((_, rest)) = lower.split_once('.') {
                let wildcard = format!("*.{rest}");
                if let Some(wc) = self.resolve_exact_or_wildcard(&wildcard) {
                    return Some(wc);
                }
            }
        }
        // Only serve explicit wildcard default "*" certificate; never leak another tenant's certificate
        self.resolve_exact_or_wildcard("*")
    }
}

/// Metadata extracted from the outer QUIC Initial long-header packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicInitialMeta {
    pub version: u32,
    pub dcid_len: u8,
    pub scid_len: u8,
}

/// Extracted pre-TLS ClientHello metadata for unforgeable server-side JA3/GREASE/ALPN/QUIC scoring.
#[derive(Debug, Clone, Default)]
pub struct ClientHelloSignal {
    pub sni: Option<String>,
    pub tls_version: u16,
    pub cipher_count: usize,
    pub extension_count: usize,
    pub has_alpn: bool,
    pub alpn_h2: bool,
    pub alpn_h3: bool,
    pub has_grease: bool,
    pub supported_groups_count: usize,
    pub fingerprint: Option<String>,
    pub quic_version: Option<u32>,
    pub quic_fingerprint: Option<String>,
    pub quic_tp_count: usize,
    pub quic_has_grease_tp: bool,
}

/// Check RFC 8701 GREASE codepoint: both bytes identical and `(byte & 0x0f) == 0x0a`.
#[inline]
fn is_grease_value(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

/// Check RFC 9000 §18.1 QUIC GREASE transport parameter ID (`31 * N + 27`).
#[inline]
fn is_quic_grease_tp(id: u64) -> bool {
    id >= 27 && (id - 27) % 31 == 0
}

/// Check whether a QUIC transport parameter carries a stable stack-defining numeric value
/// (excludes per-connection IDs, stateless reset tokens, and GREASE values).
#[inline]
fn is_stable_numeric_quic_tp(id: u64) -> bool {
    matches!(
        id,
        0x01 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0b | 0x0e
    )
}

/// Parse RFC 9001 §8.2 `quic_transport_parameters` TLS extension (`0x0039`) into a stable,
/// permutation-resistant JA4Q-style fingerprint `(fingerprint, non_grease_tp_count, has_grease_tp)`.
pub(crate) fn parse_quic_transport_parameters(
    ext_data: &[u8],
    quic_version: u32,
) -> (Option<String>, usize, bool) {
    let mut pos = 0usize;
    let mut tp_ids: Vec<u64> = Vec::new();
    let mut stable_vals: BTreeMap<u64, u64> = BTreeMap::new();
    let mut has_grease_tp = false;

    while pos < ext_data.len() {
        let Some(id) = crate::quic_fp::read_quic_varint(ext_data, &mut pos) else {
            break;
        };
        let Some(val_len) = crate::quic_fp::read_quic_varint(ext_data, &mut pos) else {
            break;
        };
        let Ok(val_len_usize) = usize::try_from(val_len) else {
            break;
        };
        if pos.saturating_add(val_len_usize) > ext_data.len() {
            break;
        }
        let val = &ext_data[pos..pos + val_len_usize];
        pos += val_len_usize;

        if is_quic_grease_tp(id) {
            has_grease_tp = true;
            continue;
        }
        if id == 0x2ab2 {
            // RFC 9287 grease_quic_bit is a fixed, stack-identifying parameter.
            has_grease_tp = true;
        }
        tp_ids.push(id);

        if is_stable_numeric_quic_tp(id) {
            let mut vpos = 0usize;
            if let Some(num) = crate::quic_fp::read_quic_varint(val, &mut vpos) {
                if vpos == val.len() {
                    stable_vals.insert(id, num);
                }
            }
        }
    }

    if tp_ids.is_empty() && !has_grease_tp {
        return (None, 0, false);
    }

    let tp_count = tp_ids.len();
    tp_ids.sort_unstable();
    tp_ids.dedup();

    let ver_tag = match quic_version {
        0x0000_0001 => "q1".to_string(),
        0x6b33_43cf => "q2".to_string(),
        v => format!("q{v:08x}"),
    };
    let ids_str = tp_ids
        .iter()
        .map(|id| format!("{id:x}"))
        .collect::<Vec<_>>()
        .join("-");
    let vals_str = stable_vals
        .iter()
        .map(|(k, v)| format!("{k:x}={v}"))
        .collect::<Vec<_>>()
        .join(",");

    let preimage = format!("{ver_tag}|{ids_str}|{vals_str}");
    let mut hasher = Sha256::new();
    hasher.update(preimage.as_bytes());
    let fp_hex = hex::encode(&hasher.finalize()[..6]);
    let quic_fp = format!("{ver_tag}_{fp_hex}");

    (Some(quic_fp), tp_count, has_grease_tp)
}

/// Non-destructively peek at the TCP stream's TLS ClientHello before rustls consumes it.
/// The caller skips this entirely when no guard/WAF/auto-ban feature consumes the fingerprint.
/// A well-behaved client sends its ClientHello immediately, so the polling budget only exists for
/// TCP-segmented Hello records; it is deliberately short (100 ms, 1 ms poll) to bound any added
/// pre-handshake latency.
pub async fn peek_client_hello(stream: &TcpStream) -> ClientHelloSignal {
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
    let mut last_n = 0usize;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, stream.peek(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                last_n = n;
                if buf[0] != 0x16 {
                    return ClientHelloSignal::default();
                }
                if n >= 5 {
                    let rec_len = 5usize + u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if n >= rec_len.min(buf.len()) {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            _ => break,
        }
    }
    if last_n < 43 {
        return ClientHelloSignal::default();
    }
    parse_client_hello_bytes(&buf[..last_n]).unwrap_or_default()
}

pub fn parse_client_hello_bytes(data: &[u8]) -> Option<ClientHelloSignal> {
    if data.len() < 9 || data[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let rec_end = (5usize.saturating_add(rec_len)).min(data.len());
    parse_client_hello_handshake(&data[5..rec_end], None)
}

/// Parse a raw TLS Handshake `ClientHello` message (starting directly at handshake type `0x01`,
/// without a 5-byte TLS record header). Used directly for QUIC `CRYPTO` frames and via
/// [`parse_client_hello_bytes`] for TCP TLS records.
pub fn parse_client_hello_handshake(
    hs: &[u8],
    quic_meta: Option<QuicInitialMeta>,
) -> Option<ClientHelloSignal> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let data = &hs[..4usize.saturating_add(hs_len).min(hs.len())];

    let mut pos = 4;
    if pos + 2 + 32 + 1 > data.len() {
        return None;
    }
    let tls_version = u16::from_be_bytes([data[pos], data[pos + 1]]);
    pos += 2 + 32;

    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > data.len() {
        return None;
    }

    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > data.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    let mut has_grease = false;
    for chunk in data[pos..pos + cs_len].chunks_exact(2) {
        let c = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease_value(c) {
            has_grease = true;
        } else {
            ciphers.push(c);
        }
    }
    pos += cs_len;

    if pos + 1 > data.len() {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;

    let mut extensions = Vec::new();
    let mut supported_groups = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut sni = None;
    let mut has_alpn = false;
    let mut alpn_h2 = false;
    let mut alpn_h3 = false;
    let mut supports_tls13 = false;
    let mut quic_fingerprint = None;
    let mut quic_tp_count = 0usize;
    let mut quic_has_grease_tp = false;

    if pos + 2 <= data.len() {
        let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        let ext_end = (pos + ext_total).min(data.len());
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            let ext_data = &data[pos..pos + ext_len];
            if is_grease_value(ext_type) {
                has_grease = true;
            } else {
                extensions.push(ext_type);
            }
            if ext_type == 0x0000 && ext_data.len() >= 5 {
                let name_type = ext_data[2];
                let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                if name_type == 0 && 5 + name_len <= ext_data.len() {
                    if let Ok(host) = std::str::from_utf8(&ext_data[5..5 + name_len]) {
                        sni = Some(normalize_host(host));
                    }
                }
            } else if ext_type == 0x0010 && ext_data.len() >= 2 {
                has_alpn = true;
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                let mut ap = 2;
                let ap_end = (2 + list_len).min(ext_data.len());
                while ap < ap_end {
                    let plen = ext_data[ap] as usize;
                    ap += 1;
                    if ap + plen > ap_end {
                        break;
                    }
                    if &ext_data[ap..ap + plen] == b"h2" {
                        alpn_h2 = true;
                    } else if &ext_data[ap..ap + plen] == b"h3" {
                        alpn_h3 = true;
                    }
                    ap += plen;
                }
            } else if ext_type == 0x000a && ext_data.len() >= 2 {
                // supported_groups (elliptic curves)
                let g_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                let g_end = (2 + g_len).min(ext_data.len());
                for chunk in ext_data[2..g_end].chunks_exact(2) {
                    let g = u16::from_be_bytes([chunk[0], chunk[1]]);
                    if is_grease_value(g) {
                        has_grease = true;
                    } else {
                        supported_groups.push(g);
                    }
                }
            } else if ext_type == 0x000b && !ext_data.is_empty() {
                // ec_point_formats
                let f_len = ext_data[0] as usize;
                let f_end = (1 + f_len).min(ext_data.len());
                ec_point_formats.extend_from_slice(&ext_data[1..f_end]);
            } else if ext_type == 0x002b && ext_data.len() >= 3 {
                // supported_versions (ClientHello: 1-byte list length followed by u16 versions)
                let v_len = ext_data[0] as usize;
                let v_end = (1 + v_len).min(ext_data.len());
                for chunk in ext_data[1..v_end].chunks_exact(2) {
                    if u16::from_be_bytes([chunk[0], chunk[1]]) == 0x0304 {
                        supports_tls13 = true;
                    }
                }
            } else if ext_type == 0x0039 {
                // quic_transport_parameters (RFC 9001 §8.2)
                if let Some(meta) = quic_meta {
                    let (qfp, tp_cnt, grease_tp) =
                        parse_quic_transport_parameters(ext_data, meta.version);
                    quic_fingerprint = qfp;
                    quic_tp_count = tp_cnt;
                    quic_has_grease_tp = grease_tp;
                }
            }
            pos += ext_len;
        }
    }

    // Sort non-GREASE extensions (JA4-style permutation resistance) so Chrome/Firefox/rustls
    // per-connection extension shuffling produces a stable fingerprint.
    let mut sorted_exts = extensions.clone();
    sorted_exts.sort_unstable();

    let raw_fp = format!(
        "{},{},{},{},{}",
        tls_version,
        ciphers
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join("-"),
        sorted_exts
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("-"),
        supported_groups
            .iter()
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join("-"),
        ec_point_formats
            .iter()
            .map(|f| f.to_string())
            .collect::<Vec<_>>()
            .join("-")
    );
    let mut hasher = Sha256::new();
    hasher.update(raw_fp.as_bytes());
    let fp = hex::encode(&hasher.finalize()[..12]);

    let reported_tls_version = if quic_meta.is_some() && supports_tls13 {
        0x0304
    } else {
        tls_version
    };

    Some(ClientHelloSignal {
        sni,
        tls_version: reported_tls_version,
        cipher_count: ciphers.len(),
        extension_count: extensions.len(),
        has_alpn,
        alpn_h2,
        alpn_h3,
        has_grease,
        supported_groups_count: supported_groups.len(),
        fingerprint: Some(fp),
        quic_version: quic_meta.map(|m| m.version),
        quic_fingerprint,
        quic_tp_count,
        quic_has_grease_tp,
    })
}

/// Generate a self-signed certificate for local testing / dev mode.
pub fn generate_self_signed_pem(domain: &str) -> Result<(String, String)> {
    let cert = rcgen::generate_simple_self_signed(vec![domain.to_string()])
        .map_err(|e| ExposureError::Crypto(format!("rcgen self-signed cert: {e}")))?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    warn!(domain = %domain, "generated self-signed certificate");
    Ok((cert_pem, key_pem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_mask_matches_rfc8701_only() {
        assert!(is_grease_value(0x0a0a));
        assert!(is_grease_value(0xfafa));
        assert!(!is_grease_value(0x0a1a));
        assert!(!is_grease_value(0x1301));
    }

    #[test]
    fn file_reload_does_not_overwrite_dynamic_certs() {
        let store = DynamicCertResolver::new();
        let (cert_a, key_a) = generate_self_signed_pem("dyn.example.com").unwrap();
        let (cert_b, key_b) = generate_self_signed_pem("file.example.com").unwrap();
        store
            .load_from_pem("dyn.example.com", &cert_a, &key_a)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("exp-tls-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cp = tmp.join("f.crt");
        let kp = tmp.join("f.key");
        std::fs::write(&cp, &cert_b).unwrap();
        std::fs::write(&kp, &key_b).unwrap();
        store
            .load_from_files(&[TlsCertEntry {
                domain: "file.example.com".into(),
                cert_path: cp.to_string_lossy().into_owned(),
                key_path: kp.to_string_lossy().into_owned(),
            }])
            .unwrap();
        assert_eq!(store.cert_count(), 2);
        // Empty file reload prunes file_certs but keeps dynamic_certs intact.
        store.load_from_files(&[]).unwrap();
        assert_eq!(store.cert_count(), 1);
        assert!(store.resolve_exact_or_wildcard("dyn.example.com").is_some());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            let b = ((v as u16) | 0x4000).to_be_bytes();
            out.extend_from_slice(&b);
        } else if v < (1 << 30) {
            let b = ((v as u32) | 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&b);
        } else {
            let b = (v | 0xc000_0000_0000_0000).to_be_bytes();
            out.extend_from_slice(&b);
        }
    }

    fn build_synthetic_quic_client_hello(
        sni: &str,
        tp_entries: &[(u64, Vec<u8>)],
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI (0x0000)
        let mut sni_body = Vec::new();
        let list_len = (3 + sni.len()) as u16;
        sni_body.extend_from_slice(&list_len.to_be_bytes());
        sni_body.push(0x00);
        sni_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_body.extend_from_slice(sni.as_bytes());
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_body);

        // ALPN (0x0010): "h3"
        let alpn_body = [0x00u8, 0x03, 0x02, b'h', b'3'];
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_body);

        // supported_versions (0x002b): TLS 1.3 (0x0304)
        let sv_body = [0x02u8, 0x03, 0x04];
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(sv_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv_body);

        // quic_transport_parameters (0x0039)
        let mut tp_body = Vec::new();
        for (id, val) in tp_entries {
            encode_quic_varint(*id, &mut tp_body);
            encode_quic_varint(val.len() as u64, &mut tp_body);
            tp_body.extend_from_slice(val);
        }
        exts.extend_from_slice(&0x0039u16.to_be_bytes());
        exts.extend_from_slice(&(tp_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&tp_body);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session_id len
        // Ciphers: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&0x1302u16.to_be_bytes());
        body.extend_from_slice(&0x1303u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // compression_methods
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let len_bytes = (body.len() as u32).to_be_bytes();
        hs.extend_from_slice(&len_bytes[1..4]);
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn quic_transport_parameters_fingerprint_ignores_grease_and_volatile_ids_and_order() {
        let mut varint_max_data_a = Vec::new();
        encode_quic_varint(1_048_576, &mut varint_max_data_a);
        let mut varint_idle = Vec::new();
        encode_quic_varint(30_000, &mut varint_idle);

        let meta = QuicInitialMeta {
            version: 0x0000_0001,
            dcid_len: 8,
            scid_len: 8,
        };

        let ch_a = build_synthetic_quic_client_hello(
            "App.Example.com",
            &[
                (0x01, varint_idle.clone()),
                (0x04, varint_max_data_a.clone()),
                (0x0f, vec![1, 2, 3, 4]), // volatile initial_scid
                (27, vec![0xaa]),         // QUIC GREASE TP (31*0 + 27)
                (0x2ab2, vec![]),         // grease_quic_bit
            ],
        );
        // Same stack in a different connection: permuted TP order, different random SCID and different GREASE TP (31*5 + 27 = 182)
        let ch_b = build_synthetic_quic_client_hello(
            "App.Example.com",
            &[
                (0x2ab2, vec![]),
                (182, vec![0xbb, 0xcc]),
                (0x04, varint_max_data_a),
                (0x0f, vec![9, 8, 7, 6, 5]),
                (0x01, varint_idle.clone()),
            ],
        );

        let sig_a = parse_client_hello_handshake(&ch_a, Some(meta)).unwrap();
        let sig_b = parse_client_hello_handshake(&ch_b, Some(meta)).unwrap();

        assert_eq!(sig_a.sni.as_deref(), Some("app.example.com"));
        assert_eq!(sig_a.tls_version, 0x0304);
        assert_eq!(sig_a.cipher_count, 3);
        assert!(sig_a.alpn_h3);
        assert!(sig_a.quic_has_grease_tp);
        assert_eq!(sig_a.quic_tp_count, 4); // excludes 31*N+27 GREASE, keeps 0x2ab2
        assert!(
            sig_a
                .quic_fingerprint
                .as_deref()
                .map(|s| s.starts_with("q1_"))
                .unwrap_or(false)
        );
        assert_eq!(sig_a.quic_fingerprint, sig_b.quic_fingerprint);
        assert_eq!(sig_a.fingerprint, sig_b.fingerprint);

        // Changing a stable numeric TP (initial_max_data) must change the QUIC fingerprint
        let mut varint_max_data_diff = Vec::new();
        encode_quic_varint(2_097_152, &mut varint_max_data_diff);
        let ch_diff = build_synthetic_quic_client_hello(
            "app.example.com",
            &[
                (0x01, varint_idle),
                (0x04, varint_max_data_diff),
                (0x0f, vec![1, 2, 3, 4]),
            ],
        );
        let sig_diff = parse_client_hello_handshake(&ch_diff, Some(meta)).unwrap();
        assert!(!sig_diff.quic_has_grease_tp);
        assert_ne!(sig_a.quic_fingerprint, sig_diff.quic_fingerprint);
    }

    #[test]
    fn tls_fingerprint_ignores_extension_order_permutation() {
        let build_ch_with_exts = |ordered_exts: &[(u16, Vec<u8>)]| {
            let mut exts = Vec::new();
            for (ty, body) in ordered_exts {
                exts.extend_from_slice(&ty.to_be_bytes());
                exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
                exts.extend_from_slice(body);
            }
            let mut body = Vec::new();
            body.extend_from_slice(&0x0303u16.to_be_bytes());
            body.extend_from_slice(&[0x33u8; 32]);
            body.push(0);
            body.extend_from_slice(&4u16.to_be_bytes());
            body.extend_from_slice(&0x1301u16.to_be_bytes());
            body.extend_from_slice(&0x1302u16.to_be_bytes());
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);

            let mut hs = Vec::with_capacity(4 + body.len());
            hs.push(0x01);
            let len_b = (body.len() as u32).to_be_bytes();
            hs.extend_from_slice(&len_b[1..4]);
            hs.extend_from_slice(&body);
            hs
        };

        let sni = vec![0, 14, 0, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'];
        let alpn = vec![0, 3, 2, b'h', b'3'];
        let sv = vec![2, 3, 4];

        let ch1 = build_ch_with_exts(&[(0x0000, sni.clone()), (0x0010, alpn.clone()), (0x002b, sv.clone())]);
        let ch2 = build_ch_with_exts(&[(0x002b, sv), (0x0000, sni), (0x0010, alpn)]);

        let sig1 = parse_client_hello_handshake(&ch1, None).unwrap();
        let sig2 = parse_client_hello_handshake(&ch2, None).unwrap();
        assert_eq!(sig1.extension_count, 3);
        assert_eq!(sig1.fingerprint, sig2.fingerprint);
    }

    #[test]
    fn server_config_respects_tls_version_toggles_and_pqc_kx() {
        let store = DynamicCertResolver::new();
        let (cert, key) = generate_self_signed_pem("example.com").unwrap();
        store.load_from_pem("example.com", &cert, &key).unwrap();

        assert!(store.build_server_config_with_versions(false, true).is_ok());
        assert!(store.build_server_config_with_versions(true, false).is_ok());
        assert!(store.build_server_config_with_versions(true, true).is_ok());
        assert!(store.build_server_config_with_versions(false, false).is_err());

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768),
            "aws-lc-rs provider must include X25519MLKEM768 post-quantum hybrid key exchange"
        );
    }
}
