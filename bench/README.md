# Exposure Benchmark Suite

End-to-end benchmarking tools for measuring Exposure's reverse proxy, WAF, EdgeCache, encrypted multi-hop mesh, and streaming performance alongside nginx.

## Layout

- `driver/` — Standalone Rust HTTP/1.1 load generator and mock upstream backend (`bench-driver`). Parses `X-Exposure-Timing` headers when `--trace` is enabled and writes per-request CSV and summary JSON reports.
- `scripts/run_proxy_bench.py` — Runs nginx, Exposure (pure single-node), and Exposure (full-featured with Guard, OWASP CRS WAF, EdgeCache, and Telemetry) across OneReq (`c=1`), concurrent GET (`c=64`, `c=128`), POST 1 KiB + WAF body scan (`c=64`), 20ms blocking upstream (`c=128`), and EdgeCache hit (`c=64`).
- `scripts/run_mesh_bench.py` — Benchmarks cross-process encrypted mesh topologies (0-hop direct, 1-hop relay, 2-hop relay over Noise XX + Yamux + ML-DSA-65) and Maintainer telemetry ingestion.
- `scripts/run_prod_scenarios.py` — Benchmarks 1 MiB / 16 MiB media streaming, 1 MiB uploads, 500ms chunked/SSE streams, and `Connection: close` churn (requires Node.js).
- `scripts/build_dashboard.py` — Generates an interactive HTML dashboard at `bench/results/dashboard.html` with a toggle to hide `Upstream` latency and inspect Exposure's internal microsecond pipeline.
- `configs/` — Reference nginx proxy configurations.

## Prerequisites

- Rust toolchain (`cargo`)
- Python 3.10+
- `nginx` (for baseline comparison in `run_proxy_bench.py` and `run_prod_scenarios.py`)
- `node` (only for `run_prod_scenarios.py`)

## Quick Start

1. Build Exposure with optional per-stage timing instrumentation:

```bash
cargo build --release -p exposure-cli --features exposure-node/bench-timing
```

2. Build the standalone benchmark driver:

```bash
cargo build --release --manifest-path bench/driver/Cargo.toml
```

3. Run the proxy benchmark suite:

```bash
python3 bench/scripts/run_proxy_bench.py
```

4. (Optional) Run multi-hop mesh and production streaming benchmarks:

```bash
python3 bench/scripts/run_mesh_bench.py
python3 bench/scripts/run_prod_scenarios.py
```

5. Generate the interactive HTML report:

```bash
python3 bench/scripts/build_dashboard.py
```

Open `bench/results/dashboard.html` in a browser to inspect throughput, latency percentiles, and per-stage microsecond breakdowns.
