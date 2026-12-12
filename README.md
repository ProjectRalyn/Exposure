<p align="center">
  <img src="assets/banner.svg" alt="Exposure" width="100%" />
</p>

**English** | [简体中文](README.zh-CN.md)

**A zero-trust, multi-hop reverse proxy, post-quantum encrypted service mesh, edge WAF/guard, and telemetry platform written in Rust.**

Exposure publishes internal or NAT-bound services across untrusted networks through composable **Ingress**, **Relay**, **Egress**, and **Maintainer** nodes—orchestrated by a centralized **Control** plane with a built-in Web Admin Panel.

---

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="Exposure System Architecture" width="100%" />
</p>

For protocol internals, security model, and subsystem details, see [DESIGN.md](DESIGN.md).

---

## Key Features

- **Post-Quantum Multi-Transport Mesh (`exposure-link`)**
  - Hybrid **ML-KEM-768 + Noise (`Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s`)** transport encryption over **TCP, TLS, HTTP/2, WebSocket, QUIC, or Unix sockets**, multiplexed via **Yamux**.
  - Mutual **ML-DSA-65** (NIST FIPS 204 via `aws-lc-rs`) identity authentication with signed `HelloFrame` nonces, timestamps, and Noise channel binding.
  - Supports **on-demand** links, persistent **outbound/inbound tunnels** (for NAT traversal), and **bootstrap** onboarding links.
  - Per-link **bandwidth caps** (`max_bandwidth_bps`), 4-tier **QoS scheduling** (`low` / `normal` / `high` / `critical`), and congestion offload that marks backlogged links `DEGRADED` and shifts traffic to healthy peers.
- **Composable Node Roles (`exposure-node`)**
  - **Ingress**: Terminates HTTP/1.1, HTTP/2, **HTTP/3 (QUIC/UDP)** with `Alt-Svc`, and **L4 TCP/SNI/PROXYv2**; enforces AutoBan at accept, runs Entry Guard and WAF, serves the lock-free **Edge HTTP Cache**, and uses a zero-copy local fast path when Ingress and Egress share a node.
  - **Relay**: Multi-hop stream forwarding with loop prevention (`TTL` & hop tracking) and health/congestion-aware peer selection.
  - **Egress**: Enforces `allow_from` origin ACLs (default deny), proxies HTTP/1.1, HTTP/2 (`h2`/`h2c`), WebSockets, and L4 TCP to local backends with connection pooling and active health checks.
  - **Maintainer**: Automates **ACME DNS-01** certificates (Cloudflare, Aliyun DNS, Webhook, Exec Hook, or `self-signed`), executes Control-signed DNS A/AAAA syncs, and aggregates node telemetry.
- **Edge Entry Guard, OWASP CRS WAF & EvilPot**
  - CIDR filtering, **GeoBlock** policies, named **token-bucket rate limiting** (`429` + `Retry-After`), and **AbuseIPDB** reputation caching.
  - Precompiled `RegexSet` **OWASP CRS WAF** (`off` / `monitor` / `block` / `evilpot`) with multipart upload hardening and an embedded **EvilPot** honeypot/tarpit engine for attack diversion and exploit analysis.
  - Permutation-resistant TLS `ClientHello` (`tls_ja3`) and passive RFC 9001/9369 QUIC (`quic_fp`) fingerprinting, backed by `/cdn-cgi/` **SHA-256 Proof-of-Work (PoW)** challenges and HMAC-signed clearance cookies.
- **Centralized Control Plane & Web UI (`exposure-control` + `web/`)**
  - Compiles declarative `Topology` YAML into per-node **ML-DSA-65** signed bundles, validating against routing loops, missing ACLs, and unreachable nodes.
  - SQLite persistence (`rusqlite`), versioned config diff/rollback, audit logs, active/standby roles, and an embedded dependency-free Web Admin Panel with multiple themes and i18n.
- **Privacy-Aware Telemetry**
  - Sampled session logging with HMAC-hashed client IPs by default (`store_raw_ip: false`), atomic disk segments, per-hop latency breakdowns, and minute-level service summaries.

---

## Quick Start

### 1. One-Line Install (Linux systemd, Recommended)

Downloads the latest release binary (verified via `SHA256SUMS.txt`), configures `node` or `control`, registers a hardened `systemd` service, and prints the **Onboarding** details:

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

# Uninstall (add --purge to remove /etc/exposure and /var/lib/exposure)
sudo ./install.sh --uninstall
```

> Pass `--bin /path/to/exposure` to install a local binary, or `--version <tag>` to pin a release.

### 2. Build from Source

Prerequisites: Rust toolchain (2024 edition), Node.js & `pnpm` (set `EXPOSURE_USE_PREBUILT_WEB=1` to reuse an existing `web/dist`).

```bash
cargo build --release --bin exposure
```

Binary output: `target/release/exposure`.

### 3. Initialize Control Plane & First Node

```bash
# 1. Generate Node config (prints a 10-minute one-time 5-word passphrase on first start)
./target/release/exposure init-node \
  --tag edge-1 \
  --output ./node.yaml \
  --listen 0.0.0.0:10802 \
  --ingress --egress

# 2. Initialize Control plane config
./target/release/exposure init-control \
  --id control-1 \
  --output ./control.yaml \
  --panel 127.0.0.1:8090 \
  --admin-user admin \
  --admin-password "change-me-now" \
  --bootstrap-tag edge-1 \
  --bootstrap-addr 127.0.0.1:10802 \
  --bootstrap-passphrase "<five-word-passphrase>"

# 3. Start Node and Control in separate terminals
./target/release/exposure node --config ./node.yaml
./target/release/exposure control --config ./control.yaml
```

Open `http://127.0.0.1:8090` to access the Control Web Admin Panel.

When Control is behind a reverse proxy, set `panel_public_origin: https://control.example.com` in Control YAML. To use proxy-provided client addresses, also set `trusted_proxy_ips: [127.0.0.1]` (replace with the actual direct proxy IP). The trusted proxy must replace rather than append X-Forwarded-* headers. Untrusted forwarded headers are ignored. Browser cookie-authenticated mutations require same-origin requests; CLI Bearer authentication remains supported.

### 4. Validate a Topology File

```bash
./target/release/exposure validate-topology --file examples/topology.yaml
```

---

## Benchmarks

Measured on a **2 vCPU (`Intel Xeon Platinum 8481C`), 7.8 GiB RAM, Linux 6.12** host (`rustc 1.100.1`, `nginx 1.22.1`, HTTP/1.1 Keep-Alive, 1 KiB payload, 0 errors). Exposure Full enables Entry Guard, OWASP CRS WAF, EdgeCache, and telemetry (no external AbuseIPDB calls).

| Scenario | nginx 1.22.1 | Exposure Pure | Exposure Full | Notes |
| :--- | ---: | ---: | ---: | :--- |
| **OneReq (`c=1`)** | 20,018 RPS (`0.048 ms`) | 11,201 RPS (`0.087 ms`) | 8,994 RPS (`0.106 ms`) | Single-request `p50` |
| **GET (`c=64`)** | 64,390 RPS (`0.966 ms`) | 22,714 RPS (`2.813 ms`) | 18,713 RPS (`3.398 ms`) | 0ms loopback backend |
| **POST 1 KiB + WAF (`c=64`)** | 62,871 RPS (no WAF) | 22,008 RPS (no WAF) | 17,262 RPS (`3.694 ms`) | WAF body scan `p50 = 7 µs` |
| **20ms Slow Backend (`c=128`)** | 5,892 RPS (`21.55 ms`) | 5,767 RPS (`22.02 ms`) | 5,750 RPS (`22.12 ms`) | **97.6%–97.9%** of nginx |
| **EdgeCache Hit (`c=64`)** | — | — | **33,740 RPS** (`1.891 ms`) | Server-side `p50 = 10 µs` |
| **16 MiB Streaming (`c=8`)** | 988 MB/s | 1,614 MB/s | **1,624 MB/s** | Peak RSS `35.9 MB` |
| **Cross-Process Mesh (`c=64`)** | — | 14,397 RPS (0-hop) | 12,249 RPS (1-hop) / 11,182 RPS (2-hop) | ML-KEM-768 + Noise + Yamux |

See [`bench/README.md`](bench/README.md) to reproduce benchmarks or generate the interactive HTML dashboard.

---

## Workspace Layout

| Crate / Directory | Responsibility |
| :--- | :--- |
| [`crates/exposure-core`](crates/exposure-core) | Config schemas, ML-DSA-65/HMAC/PoW crypto, wire protocol frames, routing helpers, segmented storage, telemetry types, and embedded web assets. |
| [`crates/exposure-link`](crates/exposure-link) | Hybrid ML-KEM-768 + Noise XXpsk0 encryption, multi-transport links (`tcp`/`tls`/`h2`/`ws`/`quic`/`unix`), Yamux multiplexing, `HelloFrame` handshake, QoS & congestion offload, and probing. |
| [`crates/exposure-node`](crates/exposure-node) | Node runtime: Ingress (HTTP/1.1, H2, H3/QUIC, L4 TCP/SNI), Relay, Egress, Maintainer (ACME DNS-01 & telemetry), OWASP CRS WAF, EvilPot, EdgeCache, Entry Guard, and logging. |
| [`crates/exposure-control`](crates/exposure-control) | Control plane runtime, Topology YAML compiler, SQLite persistence, signed bundle distribution, and Axum HTTP API + Web UI server. |
| [`crates/exposure-cli`](crates/exposure-cli) | `exposure` CLI (`init-node`, `init-control`, `node`, `control`, `keygen`, `validate-topology`) and end-to-end mesh tests. |
| [`web`](web) | Vanilla HTML/CSS/JS frontend for the Control Admin Panel (`web/control`) and `/cdn-cgi/` PoW Challenge (`web/challenge`). See [`web/I18N.md`](web/I18N.md). |
| [`bench`](bench) | Standalone Rust load generator (`bench/driver`), benchmark runners, and HTML dashboard builder. |
| [`examples`](examples) | Sample multi-node [`topology.yaml`](examples/topology.yaml). |

---

## Development & Branching

Day-to-day commits land on the **`dev`** integration branch. **`main`** is release-ready and only moves forward through reviewed `dev` → `main` pull requests on GitHub; releases are tagged from `main`.

```bash
git checkout dev
git pull --ff-only main dev
# ... commit ...
git push main dev
# open a PR on GitHub: base main <- compare dev
```

Enable the bundled pre-commit guard once per clone (`git config core.hooksPath .githooks`) to block accidental commits on `main`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

---

## Testing & License

```bash
cargo test --workspace
```

Licensed under **MIT**.
