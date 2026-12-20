use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use aws_lc_rs::aead::quic::{AES_128, HeaderProtectionKey};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use crate::tls::{ClientHelloSignal, QuicInitialMeta, parse_client_hello_handshake};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const MAX_TRACKED_INITIALS: usize = 4096;
const INITIAL_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_CRYPTO_REASSEMBLY_BYTES: usize = 8192;
const MAX_COALESCED_PACKETS_PER_DGRAM: usize = 4;

/// Decode a QUIC variable-length integer (RFC 9000 §16) advancing `pos`.
pub(crate) fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if pos.saturating_add(len) > buf.len() {
        return None;
    }
    let val = match len {
        1 => (first & 0x3f) as u64,
        2 => u16::from_be_bytes([buf[*pos] & 0x3f, buf[*pos + 1]]) as u64,
        4 => {
            let b = [
                buf[*pos] & 0x3f,
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
            ];
            u32::from_be_bytes(b) as u64
        }
        8 => {
            let b = [
                buf[*pos] & 0x3f,
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
                buf[*pos + 4],
                buf[*pos + 5],
                buf[*pos + 6],
                buf[*pos + 7],
            ];
            u64::from_be_bytes(b)
        }
        _ => return None,
    };
    *pos += len;
    Some(val)
}

#[inline]
fn skip_quic_varints(buf: &[u8], pos: &mut usize, count: usize) -> Option<()> {
    for _ in 0..count {
        read_quic_varint(buf, pos)?;
    }
    Some(())
}

struct OkmLen(usize);

impl KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn build_tls13_hkdf_label(len: u16, label: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    out.extend_from_slice(&len.to_be_bytes());
    out.push((6 + label.len()) as u8);
    out.extend_from_slice(b"tls13 ");
    out.extend_from_slice(label);
    out.push(0); // zero-length context
    out
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let info = build_tls13_hkdf_label(out.len() as u16, label);
    let slices = [info.as_slice()];
    let okm = prk.expand(&slices, OkmLen(out.len())).ok()?;
    okm.fill(out).ok()
}

struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V1 => (
            &QUIC_V1_INITIAL_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        ),
        QUIC_V2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        ),
        _ => return None,
    };

    let initial_prk = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let client_in_info = build_tls13_hkdf_label(32, b"client in");
    let client_in_slices = [client_in_info.as_slice()];
    let client_prk: Prk = initial_prk
        .expand(&client_in_slices, HKDF_SHA256)
        .ok()?
        .into();

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp)?;
    Some(InitialKeys { key, iv, hp })
}

struct DecryptedInitialPacket {
    meta: QuicInitialMeta,
    dcid: Vec<u8>,
    crypto_frames: Vec<(usize, Vec<u8>)>,
    next_packet_offset: usize,
}

fn decrypt_client_initial_packet(packet: &[u8]) -> Option<DecryptedInitialPacket> {
    // Long header packets require at least first byte + version(4) + dcid_len(1) + dcid(1..20)
    // + scid_len(1) + length + 4-byte PN offset + 16-byte sample.
    if packet.len() < 28 {
        return None;
    }
    let first_byte = packet[0];
    // Must be a Long Header packet (bit 7 = 1, fixed bit 6 = 1).
    if (first_byte & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let long_type = (first_byte & 0x30) >> 4;
    let is_initial = match version {
        QUIC_V1 => long_type == 0x00,
        QUIC_V2 => long_type == 0x01,
        _ => return None,
    };
    if !is_initial {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = *packet.get(pos)? as usize;
    pos += 1;
    if dcid_len == 0 || dcid_len > 20 || pos + dcid_len > packet.len() {
        return None;
    }
    let dcid = packet[pos..pos + dcid_len].to_vec();
    pos += dcid_len;

    let scid_len = *packet.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > packet.len() {
        return None;
    }
    pos += scid_len;

    let token_len = usize::try_from(read_quic_varint(packet, &mut pos)?).ok()?;
    if pos.saturating_add(token_len) > packet.len() {
        return None;
    }
    pos += token_len;

    let payload_and_pn_len = usize::try_from(read_quic_varint(packet, &mut pos)?).ok()?;
    let pn_offset = pos;
    let pkt_end = pn_offset.checked_add(payload_and_pn_len)?;
    if pkt_end > packet.len() {
        return None;
    }
    // Sample starts 4 bytes into packet number field and is 16 bytes long (RFC 9001 §5.4.2).
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > pkt_end {
        return None;
    }

    let keys = derive_client_initial_keys(version, &dcid)?;
    let hpk = HeaderProtectionKey::new(&AES_128, &keys.hp).ok()?;
    let mask = hpk.new_mask(&packet[sample_start..sample_end]).ok()?;

    let unprotected_first = first_byte ^ (mask[0] & 0x0f);
    let pn_len = ((unprotected_first & 0x03) as usize) + 1;
    let ct_start = pn_offset.checked_add(pn_len)?;
    // Ciphertext must contain at least a 16-byte AEAD tag.
    if ct_start.checked_add(16)? > pkt_end {
        return None;
    }

    // Reconstruct unprotected header AAD without mutating the caller's UDP receive buffer.
    let mut header = packet[..ct_start].to_vec();
    header[0] = unprotected_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | (b as u64);
    }

    let mut nonce = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let mut ciphertext = packet[ct_start..pkt_end].to_vec();
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(header.as_slice()),
            &mut ciphertext,
        )
        .ok()?;

    let crypto_frames = extract_crypto_frames(plaintext);
    Some(DecryptedInitialPacket {
        meta: QuicInitialMeta {
            version,
            dcid_len: dcid_len as u8,
            scid_len: scid_len as u8,
        },
        dcid,
        crypto_frames,
        next_packet_offset: pkt_end,
    })
}

fn extract_crypto_frames(plaintext: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let frame_type = plaintext[pos];
        pos += 1;
        match frame_type {
            0x00 => {
                // PADDING: skip contiguous zeroes quickly
                while pos < plaintext.len() && plaintext[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {} // PING
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                if skip_quic_varints(plaintext, &mut pos, 2).is_none() {
                    break;
                }
                let Some(range_count) = read_quic_varint(plaintext, &mut pos) else {
                    break;
                };
                if read_quic_varint(plaintext, &mut pos).is_none() {
                    break;
                }
                let pairs = usize::try_from(range_count).unwrap_or(usize::MAX);
                if pairs > plaintext.len() || skip_quic_varints(plaintext, &mut pos, pairs * 2).is_none() {
                    break;
                }
                if frame_type == 0x03 && skip_quic_varints(plaintext, &mut pos, 3).is_none() {
                    break;
                }
            }
            0x06 => {
                // CRYPTO frame
                let Some(offset_u64) = read_quic_varint(plaintext, &mut pos) else {
                    break;
                };
                let Some(len_u64) = read_quic_varint(plaintext, &mut pos) else {
                    break;
                };
                let (Ok(offset), Ok(len)) = (usize::try_from(offset_u64), usize::try_from(len_u64))
                else {
                    break;
                };
                if pos.saturating_add(len) > plaintext.len() {
                    break;
                }
                if offset.saturating_add(len) <= MAX_CRYPTO_REASSEMBLY_BYTES && len > 0 {
                    frames.push((offset, plaintext[pos..pos + len].to_vec()));
                }
                pos += len;
            }
            _ => break,
        }
    }
    frames
}

const MAX_CRYPTO_CHUNKS_PER_ENTRY: usize = 64;
const MAX_CRYPTO_STORED_BYTES: usize = MAX_CRYPTO_REASSEMBLY_BYTES * 2;
const MIN_PRUNE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct InitialEntry {
    created_at: Instant,
    meta: QuicInitialMeta,
    chunks: BTreeMap<usize, Vec<u8>>,
    stored_bytes: usize,
    parsed: Option<ClientHelloSignal>,
}

impl InitialEntry {
    fn assemble_contiguous_prefix(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cursor = 0usize;
        for (&offset, data) in &self.chunks {
            if offset > cursor {
                break;
            }
            let overlap = cursor - offset;
            if overlap < data.len() {
                let take = (MAX_CRYPTO_REASSEMBLY_BYTES - out.len()).min(data.len() - overlap);
                out.extend_from_slice(&data[overlap..overlap + take]);
                cursor += take;
            }
            if out.len() >= MAX_CRYPTO_REASSEMBLY_BYTES {
                break;
            }
        }
        out
    }

    fn try_complete(&mut self) {
        if self.parsed.is_some() {
            return;
        }
        // Cheap rejection: the handshake message must start at offset 0 with ClientHello (0x01).
        // Avoids re-assembling/copying on every junk or out-of-order fragment.
        if self
            .chunks
            .get(&0)
            .and_then(|d| d.first())
            .copied()
            != Some(0x01)
        {
            return;
        }
        let contiguous = self.assemble_contiguous_prefix();
        if contiguous.len() < 4 || contiguous[0] != 0x01 {
            return;
        }
        let hs_len =
            ((contiguous[1] as usize) << 16) | ((contiguous[2] as usize) << 8) | (contiguous[3] as usize);
        let needed = 4usize.saturating_add(hs_len);
        if contiguous.len() >= needed.min(MAX_CRYPTO_REASSEMBLY_BYTES) {
            if let Some(sig) =
                parse_client_hello_handshake(&contiguous[..needed.min(contiguous.len())], Some(self.meta))
            {
                self.parsed = Some(sig);
                self.chunks.clear();
            }
        }
    }

    fn take_signal(self) -> Option<ClientHelloSignal> {
        if let Some(sig) = self.parsed {
            return Some(sig);
        }
        let contiguous = self.assemble_contiguous_prefix();
        parse_client_hello_handshake(&contiguous, Some(self.meta))
    }
}

/// DoS-bounded cache of passive pre-handshake QUIC Initial ClientHello + Transport Parameter
/// fingerprints, keyed by the client's original Destination Connection ID (`orig_dst_cid`).
#[derive(Debug)]
pub struct QuicInitialFpCache {
    entries: DashMap<Vec<u8>, InitialEntry>,
    /// Shared with `IngressServer`: when no guard/WAF/auto-ban feature consumes fingerprints we
    /// skip Initial decryption entirely in the UDP receive hot path.
    enabled: Arc<AtomicBool>,
    last_prune: std::sync::Mutex<Option<Instant>>,
}

impl Default for QuicInitialFpCache {
    fn default() -> Self {
        Self {
            entries: DashMap::new(),
            enabled: Arc::new(AtomicBool::new(true)),
            last_prune: std::sync::Mutex::new(None),
        }
    }
}

impl QuicInitialFpCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Create a cache gated by a shared enable flag (owned by `IngressServer` and updated on hot
    /// reload whenever Guard / WAF / auto-ban fingerprinting is toggled).
    pub fn new_with_flag(enabled: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            entries: DashMap::new(),
            enabled,
            last_prune: std::sync::Mutex::new(None),
        })
    }

    fn prune_if_needed(&self) {
        if self.entries.len() < MAX_TRACKED_INITIALS {
            return;
        }
        let now = Instant::now();
        {
            let mut last = self
                .last_prune
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| now.duration_since(t) < MIN_PRUNE_INTERVAL) {
                return;
            }
            *last = Some(now);
        }
        self.entries
            .retain(|_, v| now.duration_since(v.created_at) < INITIAL_CACHE_TTL);
    }

    /// Extract the visible DCID from a QUIC long-header Initial packet without decrypting.
    fn peek_dcid(packet: &[u8]) -> Option<&[u8]> {
        if packet.len() < 7 {
            return None;
        }
        let dcid_len = packet[5] as usize;
        if dcid_len == 0 || dcid_len > 20 || 6 + dcid_len > packet.len() {
            return None;
        }
        Some(&packet[6..6 + dcid_len])
    }

    /// Inspect a single incoming UDP datagram (which may hold multiple coalesced QUIC packets).
    pub fn ingest_datagram(&self, datagram: &[u8]) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        if datagram.len() < 28 || (datagram[0] & 0xc0) != 0xc0 {
            return;
        }
        let mut cursor = 0usize;
        for _ in 0..MAX_COALESCED_PACKETS_PER_DGRAM {
            if cursor + 28 > datagram.len() || (datagram[cursor] & 0xc0) != 0xc0 {
                break;
            }
            // When the cache is full, reject unknown DCIDs before doing expensive Initial
            // decryption. This keeps a unique-DCID flood off the AES/HKDF path.
            if let Some(dcid) = Self::peek_dcid(&datagram[cursor..]) {
                if !self.entries.contains_key(dcid) && self.entries.len() >= MAX_TRACKED_INITIALS {
                    self.prune_if_needed();
                    if self.entries.len() >= MAX_TRACKED_INITIALS {
                        break;
                    }
                }
            }
            let Some(pkt) = decrypt_client_initial_packet(&datagram[cursor..]) else {
                break;
            };
            cursor += pkt.next_packet_offset;

            if pkt.crypto_frames.is_empty() {
                continue;
            }
            if !self.entries.contains_key(&pkt.dcid) {
                self.prune_if_needed();
                if self.entries.len() >= MAX_TRACKED_INITIALS {
                    continue;
                }
            }
            let mut entry = self.entries.entry(pkt.dcid).or_insert_with(|| InitialEntry {
                created_at: Instant::now(),
                meta: pkt.meta,
                chunks: BTreeMap::new(),
                stored_bytes: 0,
                parsed: None,
            });
            if entry.parsed.is_some() {
                continue;
            }
            for (offset, data) in pkt.crypto_frames {
                if entry.chunks.len() >= MAX_CRYPTO_CHUNKS_PER_ENTRY
                    || entry.stored_bytes.saturating_add(data.len()) > MAX_CRYPTO_STORED_BYTES
                    || entry.chunks.contains_key(&offset)
                {
                    continue;
                }
                entry.stored_bytes = entry.stored_bytes.saturating_add(data.len());
                entry.chunks.insert(offset, data);
            }
            entry.try_complete();
        }
    }

    /// Consume and remove the cached fingerprint once `quinn` completes the handshake.
    pub fn take(&self, orig_dst_cid: &[u8]) -> Option<ClientHelloSignal> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        self.entries
            .remove(orig_dst_cid)
            .and_then(|(_, entry)| entry.take_signal())
    }
}

/// Transparent `quinn::AsyncUdpSocket` wrapper that passively inspects incoming QUIC Initial
/// packets before handing the unmodified receive buffers to `quinn`.
pub struct QuicSniffUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    cache: Arc<QuicInitialFpCache>,
}

impl QuicSniffUdpSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, cache: Arc<QuicInitialFpCache>) -> Arc<Self> {
        Arc::new(Self { inner, cache })
    }
}

impl fmt::Debug for QuicSniffUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicSniffUdpSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

impl AsyncUdpSocket for QuicSniffUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &poll {
            let count = (*n).min(bufs.len()).min(meta.len());
            for i in 0..count {
                let total = meta[i].len.min(bufs[i].len());
                if total == 0 {
                    continue;
                }
                let stride = meta[i].stride.max(1);
                for dgram in bufs[i][..total].chunks(stride) {
                    self.cache.ingest_datagram(dgram);
                }
            }
        }
        poll
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::aead::LessSafeKey;

    fn encode_varint(v: u64, out: &mut Vec<u8>) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&(((v as u16) | 0x4000).to_be_bytes()));
        } else if v < (1 << 30) {
            out.extend_from_slice(&(((v as u32) | 0x8000_0000).to_be_bytes()));
        } else {
            out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
        }
    }

    fn build_synthetic_client_initial_packet(
        dcid: &[u8],
        pn: u32,
        crypto_offset: usize,
        crypto_slice: &[u8],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(0x06); // CRYPTO
        encode_varint(crypto_offset as u64, &mut payload);
        encode_varint(crypto_slice.len() as u64, &mut payload);
        payload.extend_from_slice(crypto_slice);
        while payload.len() < 40 {
            payload.push(0x00); // PADDING so sample at pn_offset+4 fits comfortably
        }

        let pn_bytes = pn.to_be_bytes(); // 4-byte PN
        let pn_len = 4usize;

        let mut hdr = Vec::new();
        hdr.push(0xc0 | ((pn_len - 1) as u8)); // v1 Initial, 4-byte PN
        hdr.extend_from_slice(&QUIC_V1.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0x04);
        hdr.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]); // SCID
        encode_varint(0, &mut hdr); // zero token len
        encode_varint((pn_len + payload.len() + 16) as u64, &mut hdr);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let keys = derive_client_initial_keys(QUIC_V1, dcid).unwrap();
        let mut nonce = keys.iv;
        let pn_be = (pn as u64).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }

        let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
        let mut ct = payload;
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(hdr.as_slice()),
                &mut ct,
            )
            .unwrap();

        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);

        let sample_start = pn_offset + 4;
        let hpk = HeaderProtectionKey::new(&AES_128, &keys.hp).unwrap();
        let mask = hpk.new_mask(&pkt[sample_start..sample_start + 16]).unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    #[test]
    fn rfc9001_appendix_a1_client_initial_key_derivation_vector() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let keys = derive_client_initial_keys(QUIC_V1, &dcid).unwrap();
        assert_eq!(hex::encode(keys.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(keys.hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn multi_packet_out_of_order_crypto_reassembly_yields_tls_and_quic_fp() {
        // Minimal valid TLS 1.3 ClientHello with SNI, ALPN(h3), supported_versions(0x0304), and 0x0039 TP
        let mut tp = Vec::new();
        encode_varint(0x04, &mut tp);
        let mut max_data = Vec::new();
        encode_varint(65_536, &mut max_data);
        encode_varint(max_data.len() as u64, &mut tp);
        tp.extend_from_slice(&max_data);
        encode_varint(0x2ab2, &mut tp);
        encode_varint(0, &mut tp);

        let mut exts = Vec::new();
        let sni = b"quic.example.test";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let alpn_ext = [0x00u8, 0x03, 0x02, b'h', b'3'];
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);

        let sv_ext = [0x02u8, 0x03, 0x04];
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&(sv_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sv_ext);

        exts.extend_from_slice(&0x0039u16.to_be_bytes());
        exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
        exts.extend_from_slice(&tp);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut ch = Vec::with_capacity(4 + body.len());
        ch.push(0x01);
        let len_b = (body.len() as u32).to_be_bytes();
        ch.extend_from_slice(&len_b[1..4]);
        ch.extend_from_slice(&body);

        let dcid = [0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let split = ch.len() / 2;
        let pkt_second = build_synthetic_client_initial_packet(&dcid, 1, split, &ch[split..]);
        let pkt_first = build_synthetic_client_initial_packet(&dcid, 0, 0, &ch[..split]);

        let cache = QuicInitialFpCache::new();
        // Ingest second chunk first (out of order), then first chunk
        cache.ingest_datagram(&pkt_second);
        cache.ingest_datagram(&pkt_first);

        let sig = cache.take(&dcid).expect("reassembled ClientHelloSignal");
        assert_eq!(sig.sni.as_deref(), Some("quic.example.test"));
        assert_eq!(sig.tls_version, 0x0304);
        assert!(sig.alpn_h3);
        assert!(sig.fingerprint.is_some());
        assert!(
            sig.quic_fingerprint
                .as_deref()
                .map(|s| s.starts_with("q1_"))
                .unwrap_or(false)
        );
        assert!(sig.quic_has_grease_tp);
        assert_eq!(sig.quic_tp_count, 2);
        // Consumed once
        assert!(cache.take(&dcid).is_none());
    }

    #[test]
    fn garbage_and_truncated_udp_datagrams_fail_safely() {
        let cache = QuicInitialFpCache::new();
        cache.ingest_datagram(&[]);
        cache.ingest_datagram(&[0xff; 10]);
        cache.ingest_datagram(&[0x40; 64]); // short header
        cache.ingest_datagram(&[0xc0; 64]); // invalid long header
        assert_eq!(cache.entries.len(), 0);
    }
}
