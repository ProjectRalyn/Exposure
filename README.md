<p align="center">
  <img src="assets/banner.svg" alt="Exposure" width="100%" />
</p>

**English** | [简体中文](README.zh-CN.md)

**A zero-trust, multi-hop reverse proxy, post-quantum encrypted service mesh, edge WAF/guard, and telemetry platform written in Rust.**

Exposure lets you securely publish internal or NAT-bound services across untrusted networks through composable **Ingress**, **Relay**, **Egress**, and **Maintainer** nodes—coordinated by a centralized **Control** plane with a built-in Web Admin Panel.

---

## Quick Start

### 1. One-Line Install (Linux systemd, Recommended)

Run the installer to automatically download the latest release binary (with `SHA256SUMS.txt` verification), interactively configure `node` or `control` initialization settings, register the hardened `systemd` service, and print the **Onboarding** details (including the one-time 5-word passphrase and node public key):

```bash
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash
```

Non-interactive examples:

```bash
# Install and start an Ingress + Relay node
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash -s -- \
  --role node -y --tag ingress-hk --listen 0.0.0.0:10802 --ingress --relay

# Install and start the Control plane
curl -fsSL https://raw.githubusercontent.com/ProjectRalyn/Exposure/main/install.sh | sudo bash -s -- \
  --role control -y --panel 127.0.0.1:8090

# Uninstall (add --purge to also remove /etc/exposure and /var/lib/exposure)
sudo ./install.sh --uninstall
```

> Pass `--bin /path/to/exposure` to install a locally compiled binary instead of downloading from GitHub Releases, or `--version <tag>` to pin a specific release.

### 2. Build from Source (Manual)

Prerequisites:
- Rust toolchain (`rustc` / `cargo`, 2024 edition)
- Node.js & `pnpm` — release builds embed the web UI and run `pnpm --dir web build` automatically
  (set `EXPOSURE_USE_PREBUILT_WEB=1` to reuse an existing `web/dist` instead)

```bash
# Optional: build the web UI directly, e.g. to inspect web/dist
cd web && pnpm install --frozen-lockfile && pnpm build && cd ..

# Build the release binary
cargo build --release --bin exposure
```

The compiled binary will be at `target/release/exposure`.

### 3. Initialize a Control Plane & First Node

Generate a node configuration (which emits a one-time 5-word onboarding passphrase valid for 10 minutes on first start):

```bash
./target/release/exposure init-node \
  --tag edge-1 \
  --output ./node.yaml \
  --listen 0.0.0.0:10802 \
  --ingress --egress
```

Initialize the Control plane configuration:

```bash
./target/release/exposure init-control \
  --id control-1 \
  --output ./control.yaml \
  --panel 127.0.0.1:8090 \
  --admin-user admin \
  --admin-password "change-me-now" \
  --bootstrap-tag edge-1 \
  --bootstrap-addr 127.0.0.1:10802 \
  --bootstrap-passphrase "<five-word-passphrase>"
```

Start the Node and Control plane in separate terminals:

```bash
./target/release/exposure node --config ./node.yaml
./target/release/exposure control --config ./control.yaml
```

Open `http://127.0.0.1:8090` in your browser to access the Control Web Admin Panel.

### 4. Validate a Topology File

Before applying a declarative topology (see [`examples/topology.yaml`](examples/topology.yaml)), validate it with the Control compiler:

```bash
./target/release/exposure validate-topology --file examples/topology.yaml
```

---

## Features

- **Post-Quantum Encrypted & Multiplexed Mesh Links (`exposure-link`)**
  - All inter-node links use hybrid post-quantum **ML-KEM-768 + Noise (`Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`)** transport encryption and **Yamux** stream multiplexing with 4-shard HTTP/2 connection pooling.
  - Mutual **ML-DSA-65** (NIST FIPS 204 via `aws-lc-rs`) identity authentication with signed `HelloFrame` nonces, timestamps, and Noise channel binding.
  - Supports **on-demand** connections, persistent **outbound/inbound tunnels** (for NAT traversal), and **bootstrap** onboarding links.
  - Optional per-link/tunnel **bandwidth caps** (`max_bandwidth_bps`), per-service **QoS scheduling** (`low` / `normal` / `high` / `critical`), and live congestion monitoring that marks backlogged links `DEGRADED` and offloads new traffic across healthy multi-path peers.
- **Composable Node Roles (`exposure-node`)**
  - **Ingress**: Terminates HTTP/1.1, HTTP/2, and optional **HTTP/3 (QUIC over UDP)** traffic (with `Alt-Svc` advertisement, SNI, dynamic TLS certs, and AutoBan refusal at TCP/QUIC accept), enforces Entry Guard and WAF policies, serves the lock-free **Edge HTTP Cache**, and routes traffic via a direct local fast path when Ingress and Egress share a node.
  - **Relay**: Forwards streams across multi-hop paths with loop prevention (`TTL` & hop tracking) and health/congestion-aware multi-path peer selection.
  - **Egress**: Enforces `allow_from` origin ACLs (default deny), proxies HTTP/1.1, HTTP/2 (`h2`/`h2c`), and WebSockets to local backends with pooled connections, and runs local backend health checks.
  - **Maintainer**: Manages **ACME DNS-01** certificate issuance/renewal (Cloudflare, Aliyun DNS, Webhook, Exec Hook, or self-signed), aggregates node telemetry (including TLS/QUIC fingerprints and link load), and distributes signed config/cert bundles.
- **Edge Entry Guard, OWASP CRS WAF & Reputation**
  - CIDR allow/deny filtering, named **token-bucket rate limiting** (`429 Too Many Requests` + `Retry-After`), and optional **AbuseIPDB** reputation checks with local TTL and negative-entry caching.
  - Built-in **OWASP CRS WAF** with precompiled `RegexSet` indexing across headers, query strings, and request bodies, paranoia-level anomaly scoring, and multipart upload hardening against spoofed binary MIME types.
  - Server-side fingerprinting combining permutation-resistant TLS `ClientHello` (`tls_ja3`), passive RFC 9001/9369 QUIC Initial / Transport Parameters (`quic_fp`), and HTTP header heuristics (`off`, `silent`, and `challenge` modes), backed by a `/cdn-cgi/` **SHA-256 Proof-of-Work (PoW)** challenge page and HMAC-signed `exposure_clearance` cookies.
- **Centralized Control Plane & Web UI (`exposure-control` + `web/`)**
  - Compiles declarative `Topology` YAML into per-node **ML-DSA-65** signed bundles, validating against routing loops, missing ACLs, and unreachable nodes.
  - SQLite-backed state (`rusqlite`), versioned configs with diff/rollback, audit logs, active/standby role support, and an embedded dependency-free Web Admin Panel with light/dark themes and multi-language support.
- **Privacy-Aware Telemetry**
  - Sampled session logging with HMAC-hashed client IPs by default (`store_raw_ip: false`), atomic disk segments, and periodic per-minute service summaries (HyperLogLog unique estimates + latency histograms).

---

## Benchmarks

Measured on a **2 vCPU (`Intel Xeon Platinum 8481C`), 7.8 GiB RAM, Linux 6.12** host (`rustc 1.100.1`, `nginx 1.22.1`, HTTP/1.1 Keep-Alive, 1 KiB payload, 0 errors across all runs). Exposure Full enables Entry Guard, OWASP CRS WAF, EdgeCache, and telemetry (without external AbuseIPDB API calls).

| Scenario | nginx 1.22.1 | Exposure Pure | Exposure Full | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **OneReq (`c=1`)** | 20,018 RPS (`0.048 ms`) | 11,201 RPS (`0.087 ms`) | 8,994 RPS (`0.106 ms`) | Single-request `p50` |
| **GET (`c=64`)** | 64,390 RPS (`0.966 ms`) | 22,714 RPS (`2.813 ms`) | 18,713 RPS (`3.398 ms`) | 0ms loopback backend |
| **POST 1 KiB + WAF (`c=64`)** | 62,871 RPS (no WAF) | 22,008 RPS (no WAF) | 17,262 RPS (`3.694 ms`) | WAF body scan `p50 = 7 µs` |
| **20ms Slow Backend (`c=128`)** | 5,892 RPS (`21.55 ms`) | 5,767 RPS (`22.02 ms`) | 5,750 RPS (`22.12 ms`) | **97.6%–97.9%** of nginx |
| **EdgeCache Hit (`c=64`)** | — | — | **33,740 RPS** (`1.891 ms`) | Server-side `p50 = 10 µs` |
| **16 MiB Streaming (`c=8`)** | 988 MB/s | 1,614 MB/s | **1,624 MB/s** | Peak RSS `35.9 MB` |
| **Cross-Process Mesh (`c=64`)** | — | 14,397 RPS (0-hop) | 12,249 RPS (1-hop) / 11,182 RPS (2-hop) | ML-KEM-768 + Noise + Yamux |

See [`bench/README.md`](bench/README.md) to reproduce these benchmarks or generate the interactive HTML dashboard.

---

## Architecture Overview

```text
  Client (HTTP/1.1, H2, H3/QUIC, WS)
         │
         ▼
  ┌─────────────┐  ML-KEM + Noise/Yamux  ┌─────────────┐  ML-KEM + Noise/Yamux  ┌─────────────┐
  │   Ingress   │ ─────────────────────► │    Relay    │ ◄───────────────────── │   Egress    │
  │ (WAF+Cache) │                        │  (Forward)  │   (Outbound Tunnel)    │ (ACL+Proxy) │
  └─────────────┘                        └─────────────┘                        └──────┬──────┘
         ▲                                      ▲                                      │
         │          SpecialFrame / Hop Table    │                                      ▼
         └───────────────────┬──────────────────┘                               Local Backend
                             │
                      ┌──────┴──────┐        Config Push & Pull       ┌─────────────┐
                      │ Maintainer  │ ◄─────────────────────────────► │   Control   │
                      │ (ACME+Logs) │   (Noise + ML-DSA-65 Bundles)   │ (SQLite+UI) │
                      └─────────────┘                                 └─────────────┘
```

For a deep dive into the protocol, security model, routing, and subsystem internals, see [DESIGN.md](DESIGN.md).

---

## Workspace Layout

| Crate / Directory | Responsibility |
| :--- | :--- |
| [`crates/exposure-core`](crates/exposure-core) | Shared config schemas, ML-DSA-65/HMAC/PoW crypto, wire protocol frames, routing helpers, segmented storage, telemetry types, and embedded web assets. |
| [`crates/exposure-link`](crates/exposure-link) | Hybrid ML-KEM-768 + Noise XXpsk0 transport encryption, Yamux stream multiplexing, `HelloFrame` identity handshake, QoS priority scheduling & congestion monitoring, and active link probing. |
| [`crates/exposure-node`](crates/exposure-node) | Node runtime implementing Ingress (HTTP/1.1, H2, & HTTP/3 QUIC), Relay, Egress, Maintainer (ACME DNS-01 + telemetry), OWASP CRS WAF, Edge HTTP Cache, Entry Guard, AbuseIPDB cache, and local logging. |
| [`crates/exposure-control`](crates/exposure-control) | Control plane runtime, Topology YAML compiler, SQLite persistence, signed bundle distribution, and Axum HTTP API + Web UI server. |
| [`crates/exposure-cli`](crates/exposure-cli) | `exposure` CLI binary (`init-node`, `init-control`, `node`, `control`, `keygen`, `validate-topology`) and end-to-end mesh integration tests. |
| [`web`](web) | Vanilla HTML/CSS/JS frontend assets for the Control Admin Panel (`web/control`) and `/cdn-cgi/` PoW Challenge page (`web/challenge`). |
| [`bench`](bench) | Standalone Rust load generator (`bench/driver`), proxy/mesh/streaming benchmark scripts, and interactive HTML dashboard builder. |
| [`examples`](examples) | Sample multi-node [`topology.yaml`](examples/topology.yaml) configuration. |

---

## Testing

Run the full unit and end-to-end mesh test suite:

```bash
cargo test --workspace
```

---

## License

**MIT**
