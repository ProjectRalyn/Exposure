# Exposure Benchmark Suite

End-to-end benchmarking tools for measuring Exposure's reverse proxy, WAF, EdgeCache, encrypted multi-hop mesh, and streaming performance.

The nginx reference baseline is **optional and runs on demand** via its own script, so the main Exposure benchmarks no longer require nginx to be installed.

## Layout

- `driver/` — Standalone Rust HTTP/1.1 load generator and mock upstream backend (`bench-driver`). Parses `X-Exposure-Timing` headers when `--trace` is enabled and writes per-request CSV and summary JSON reports.
- `scripts/run_proxy_bench.py` — Runs Exposure (pure single-node) and Exposure (full-featured with Guard, OWASP CRS WAF, EdgeCache, and Telemetry) across OneReq (`c=1`), concurrent GET (`c=64`, `c=128`), POST 1 KiB + WAF body scan (`c=64`), 20ms blocking upstream (`c=128`), and EdgeCache hit (`c=64`). Writes `results/proxy/all_summary.json`.
- `scripts/run_nginx_baseline.py` — **On-demand nginx reference baseline**, measured separately from the Exposure runs. Reproduces the proxy scenarios with the Rust driver (`results/proxy/nginx_baseline.json`) and, unless skipped, the production streaming scenarios with curl (`results/prod/nginx_prod.json`).
- `scripts/run_mesh_bench.py` — Benchmarks cross-process encrypted mesh topologies (0-hop direct, 1-hop relay, 2-hop relay over Noise XX + Yamux + ML-DSA-65) and Maintainer telemetry ingestion.
- `scripts/run_prod_scenarios.py` — Benchmarks Exposure 1 MiB / 16 MiB media streaming, 1 MiB uploads, 500ms chunked/SSE streams, and `Connection: close` churn, plus the cross-process mesh media path (requires Node.js).
- `scripts/build_dashboard.py` — Generates an interactive HTML dashboard at `bench/results/dashboard.html`. It merges the nginx baseline automatically when `results/proxy/nginx_baseline.json` exists, with a toggle to hide `Upstream` latency and inspect Exposure's internal microsecond pipeline.
- `scripts/bench_common.py` — Shared paths, helpers, and service config generation used by the runner scripts.
- `configs/` — Reference nginx proxy configurations (for the standalone nginx scenarios).

## Prerequisites

- Rust toolchain (`cargo`)
- Python 3.10+
- `nginx` — **only** needed for `run_nginx_baseline.py`
- `node` — **only** needed for `run_prod_scenarios.py` and the nginx production scenarios

## Quick Start

1. Build Exposure with optional per-stage timing instrumentation:

```bash
cargo build --release -p exposure-cli --features exposure-node/bench-timing
```

2. Build the standalone benchmark driver:

```bash
cargo build --release --manifest-path bench/driver/Cargo.toml
```

3. Run the Exposure proxy benchmark suite (no nginx required):

```bash
python3 bench/scripts/run_proxy_bench.py
```

4. (Optional, on demand) Run the nginx reference baseline:

```bash
python3 bench/scripts/run_nginx_baseline.py              # proxy + production scenarios
python3 bench/scripts/run_nginx_baseline.py --skip-prod  # proxy scenarios only
python3 bench/scripts/run_nginx_baseline.py --skip-proxy # production scenarios only (needs Node.js)
```

5. (Optional) Run multi-hop mesh and production streaming benchmarks:

```bash
python3 bench/scripts/run_mesh_bench.py        # generates the mesh configs reused below
python3 bench/scripts/run_prod_scenarios.py
```

6. Generate the interactive HTML report:

```bash
python3 bench/scripts/build_dashboard.py
```

Open `bench/results/dashboard.html` in a browser to inspect throughput, latency percentiles, and per-stage microsecond breakdowns. If the nginx baseline has not been run, the nginx comparison section is hidden automatically.
