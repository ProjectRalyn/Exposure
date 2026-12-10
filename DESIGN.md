# Exposure Architecture & Design

**English** | [简体中文](DESIGN.zh-CN.md)

This document describes the architecture, wire protocols, security model, and subsystem design of **Exposure**.

---

## 1. Design Goals

Exposure publishes internal and NAT-bound services across untrusted networks without requiring public IPs on origin servers, while keeping configuration declarative and verifiable:

1. **Zero-Trust Mesh Links**: Every inter-node connection uses hybrid post-quantum **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`** encryption and mutual **ML-DSA-65** identity authentication.
2. **Composable Node Roles**: A single `exposure` binary can run any combination of **Ingress**, **Relay**, **Egress**, and **Maintainer** roles.
3. **NAT-Friendly Multi-Transport Connectivity**: Nodes behind NAT or firewalls establish persistent outbound tunnels (over TCP, TLS, HTTP/2, WebSocket, QUIC, or Unix sockets) to public Relays, while public nodes connect on demand.
4. **Declarative, Verified Topology**: A centralized **Control** plane compiles `TopologySpec` into per-node signed configuration bundles, catching routing loops, unreachable nodes, and missing ACLs before deployment.
5. **Defense at the Edge**: Ingress nodes integrate Entry Guard (CIDR, GeoBlock, rate limiting, TLS/QUIC fingerprint scoring, `/cdn-cgi/` SHA-256 PoW), OWASP CRS WAF, and an embedded **EvilPot** honeypot/tarpit.
6. **Privacy-Preserving Telemetry**: Session logs hash client IPs via HMAC by default and persist in atomic disk segments.

---

## 2. System Topology & Roles

Exposure separates the **Data Plane** (Nodes) from the **Control Plane** (Control), with **Maintainer** nodes bridging certificate lifecycle and telemetry collection across the mesh.

<p align="center">
  <img src="assets/architecture.svg" alt="Exposure System Architecture" width="100%" />
</p>

### Node Roles

| Role | Responsibility |
| :--- | :--- |
| **Ingress** | Terminates external HTTP/1.1, HTTP/2, optional HTTP/3 (QUIC/UDP with `Alt-Svc`), and **L4 TCP/SNI** (`l4_tcp: true`, optional PROXYv2) traffic; enforces AutoBan at TCP/QUIC accept, runs the Entry Guard and WAF pipeline, matches rules (`host`, `source_cidrs`), and opens a `Service` stream (`ServiceTag`, `ServiceQos`) toward `next_peer` (with automatic offload across `fallback_peers` when links degrade). |
| **Relay** | Forwards `Service` streams across hops according to `ServiceTag -> next_peer` rules and relays `SpecialFrame` control/telemetry messages along explicit hop tables. |
| **Egress** | Terminates `Service` streams, enforces `allow_from` ACLs against `origin_node_tag` (default deny unless `allow_any_origin` is set), proxies HTTP/1.1, HTTP/2 (`h2`/`h2c`), WebSocket upgrades, and L4 TCP to local backends, and runs active health checks. Upstream HTTP protocol is governed by backend config (`http1`, `h2`/`h2c`, or `auto` ALPN), independent of client request version. |
| **Maintainer** | Manages ACME DNS-01 certificate orders and renewals (Cloudflare, Aliyun DNS, Webhook, Exec Hook, or `self-signed`), executes Control-signed DNS A/AAAA syncs, distributes signed certificate bundles, and aggregates node telemetry. |

---

## 3. Link Layer (`exposure-link`)

All node-to-node and control-to-node communication runs over `exposure-link`:

<p align="center">
  <img src="assets/link-stack.svg" alt="exposure-link Protocol Stack" width="100%" />
</p>

1. **Multi-Transport & NAT Tunnels (`transport/`)**: Supports `tcp`, `tls`, `h2` (HTTP/2), `ws` (WebSocket), `quic`, and `unix` transports, configurable per peer in `on-demand`, `tunnel` (persistent outbound/inbound for NAT traversal), or `bootstrap` mode.
2. **Encrypted Transport (`noise.rs`)**: Hybrid post-quantum **ML-KEM-768 + `Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`** (`snow`), providing forward secrecy, integrity, and monotonic-nonce replay protection in chunks up to 65,535 bytes (`MAX_NOISE_PAYLOAD = 65000`).
3. **Identity Handshake (`handshake.rs`, `protocol.rs`)**: Both sides exchange a `HelloFrame` (`node_tag`, ML-DSA-65 `public_key`, `nonce`, `timestamp`, `is_control`, optional `bootstrap_proof`) signed with ML-DSA-65 over `"exposure-hello-v1:{node_tag}:{public_key}:{nonce}:{timestamp}:{is_control}"` and bound to the Noise handshake hash, receiving `HelloAck` in return.
4. **Stream Multiplexing & QoS (`mux.rs`, `qos.rs`, `manager.rs`)**: Runs **Yamux** over `NoiseStream`, multiplexing four `StreamKind` types:
   - `1` (`Service`): Proxied data-plane traffic prefixed with `ServiceStreamHeader`.
   - `2` (`Special`): Hop-routed control, config push, cert sync, and telemetry (`SpecialFrame`).
   - `3` (`Probe`): Active link health and RTT probes (`probe.rs`).
   - `4` (`Bootstrap`): Initial node onboarding over one-time passphrase links.
   - Supports token-bucket `max_bandwidth_bps` pacing, 4-tier `ServiceQos` (`low` / `normal` / `high` / `critical`, with `Special`/`Probe`/`Bootstrap` defaulting to `critical`), and automatic `DEGRADED` congestion offload across multi-endpoint connections and `fallback_peers`.

---

## 4. Routing & Hop-Table Forwarding

- **Data Plane (`ServiceTag` Routing)**: Ingress maps incoming requests to a `service_tag` and `next_peer`. `ServiceStreamHeader` carries `service_tag`, `origin_node_tag`, `ttl` (default `16`), `hop_count`, `request_id`, `client_ip`, `is_tls`, `sni`, and `protocol`. Each Relay decrements `ttl`, increments `hop_count`, and forwards to its `next_peer`. Egress validates `allow_from` against `origin_node_tag` so intermediate Relays cannot spoof origin identity.
- **Control & Maintenance Plane (`SpecialFrame` Hop Tables)**: `SpecialFrame` carries an explicit `hops: Vec<String>`, `hop_index`, `ttl`, and `SpecialPayload`. Replies reverse `hops` along the symmetric path, allowing Control or Maintainer to reach NAT-bound nodes through Relays without direct IP reachability.

---

## 5. Security, Entry Guard & WAF

<p align="center">
  <img src="assets/request-pipeline.svg" alt="Ingress Security & Routing Pipeline" width="100%" />
</p>

### Cryptographic Identity & Onboarding
- **Keys**: ML-DSA-65 keypairs (`aws-lc-rs`, NIST FIPS 204) identify every Node and Control instance.
- **5-Word Onboarding Passphrase**: `exposure init-node` generates a one-time 5-word passphrase (valid for 10 minutes). Control derives an HMAC `bootstrap_proof` to authenticate on first contact and push the signed `NodeConfig`.
- **Signed Config Bundles**: Control signs `SignedConfigBundle` payloads with ML-DSA-65 and embeds a monotonically increasing `config_sequence` to prevent downgrade or unauthorized injection.

### Ingress Entry Guard (`guard.rs`, `tls.rs`, `quic_fp.rs`, `collector.js`)
1. **CIDR & GeoBlock Filtering**: Evaluates source IP against rule/guard allow/deny CIDRs and reusable **GeoBlock** policies.
2. **Token-Bucket Rate Limiting**: Named `rate_limit_buckets` return `429 Too Many Requests` with `Retry-After` when exhausted.
3. **AbuseIPDB Reputation Cache (`abuseipdb.rs`)**: Caches IP reputation lookups (including negative/clean entries) in a bounded local TTL store and can trigger `monitor`, `challenge`, `block`, or `evilpot` actions.
4. **TLS & QUIC Fingerprint Scoring**: TCP listeners peek raw ClientHello (`tls_ja3`, sorting non-GREASE extensions for permutation invariance); HTTP/3 UDP listeners wrap `quinn` with `QuicSniffUdpSocket` to passively inspect RFC 9001/9369 QUIC Initial packets (`quic_fp`). Together with `collector.js` signals (`next_hop_protocol`, `WebTransport`, canvas/WebGL/WebRTC), `GuardEngine` scores requests (`0..100`).
5. **Anti-Bot & PoW Clearance**: Modes `off`, `silent` (reject above `reject_threshold`), and `challenge` (redirect to `/cdn-cgi/` for a SHA-256 Proof-of-Work puzzle, issuing an HMAC-SHA256 `exposure_clearance` cookie optionally bound to User-Agent/IP prefix).

### OWASP CRS WAF, EvilPot & Edge Cache (`waf.rs`, `honeypot.rs`, `cache.rs`)
- **OWASP CRS WAF**: Compiles header, query, and body rules into precompiled `RegexSet` indexes for single-pass candidate filtering and anomaly scoring. Multipart upload hardening rejects active script/markup extensions even with spoofed binary MIME types.
- **EvilPot Honeypot (`honeypot.rs`)**: When `waf.mode: evilpot` (or AbuseIPDB `evilpot` action) is selected, matched attacks are diverted into an embedded deception, tarpit, and exploit behavior analysis engine.
- **Edge HTTP Cache & Local Fast Path**: Serves cacheable `GET`/`HEAD` responses from a lock-free in-memory cache with stale-while-revalidate. Colocated Ingress + Egress services bypass Noise/Yamux framing via a direct local fast path.

---

## 6. Certificate & DNS Lifecycle (Maintainer)

`Maintainer` (`maintainer.rs`, `acme.rs`) separates **DNS Provider Accounts** (`dns_providers`) from **Domain Bindings** (`domains`, with longest-suffix inheritance):
- Supported providers: **Cloudflare**, **Aliyun DNS** (with split-horizon `line_routes`), **Generic Webhook**, **Exec Hook**, and **`self-signed`** (`rcgen`).
- **Declarative DNS A/AAAA Sync (`POST /api/dns/sync`)**: Control computes desired IPv4/IPv6 sets from `target_nodes` and `external_ips` and sends an ML-DSA-65-signed, replay-protected `DnsSyncReq` to the primary Maintainer.
- Updated certificates are stored in `acme.storage_dir` and pushed to Ingress nodes over `SpecialFrame`.

---

## 7. Control Plane & Telemetry (`exposure-control`, `logger.rs`)

- **Topology Compiler (`compiler.rs`)**: Parses `TopologySpec` YAML, validates reachability, detects forwarding loops, verifies `allow_from` ACLs, and expands links and `maintainer_hops` into per-node `NodeConfig` bundles.
- **SQLite Persistence & Web UI (`db.rs`, `api.rs`, `web/`)**: Stores registrations, passphrases, topology drafts, versioned config snapshots with rollback (`/api/config-versions/{id}/rollback`), audit logs, and `active`/`standby` role state; serves the embedded Web Admin Panel with HMAC-SHA256 Bearer auth.
- **Privacy-Aware Telemetry (`logger.rs`, `segment.rs`)**: `NodeLogger` applies `sample_rate` (bypassed for security/5xx events) and HMAC-hashes client IPs by default (`store_raw_ip: false`), flushing `SessionSummary` batches (with per-hop latency breakdown) to atomic disk segments and aggregating minute summaries and `FingerprintObservation` records in Maintainer SQLite.
