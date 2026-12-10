#!/usr/bin/env python3
"""Shared paths, helpers, and service config generation for the Exposure benchmark suite.

This module is imported by the individual runner scripts (run_proxy_bench.py,
run_nginx_baseline.py, run_prod_scenarios.py). Each script can be executed on its
own; the nginx baseline is deliberately kept out of the Exposure runs and lives in
its own script so it only runs when asked for.
"""

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BENCH_DIR = REPO / "bench"

EXPOSURE_BIN = Path(os.environ.get("EXPOSURE_BIN", REPO / "target/release/exposure"))
DRIVER_BIN = Path(os.environ.get("BENCH_DRIVER_BIN", BENCH_DIR / "driver/target/release/bench-driver"))

PROXY_RUN_DIR = BENCH_DIR / "work/proxy"
PROXY_RES_DIR = BENCH_DIR / "results/proxy"
PROD_RUN_DIR = BENCH_DIR / "work/prod"
PROD_RES_DIR = BENCH_DIR / "results/prod"
MESH_RUN_DIR = BENCH_DIR / "work/mesh"
MESH_RES_DIR = BENCH_DIR / "results/mesh"

# Fixed addresses for the single-VM harness.
BACKEND_ADDR = "127.0.0.1:9000"
NGINX_ADDR = "127.0.0.1:8081"
PURE_ADDR = "127.0.0.1:8082"
FULL_ADDR = "127.0.0.1:8083"

CLEARANCE_SECRET = "9f8e7d6c5b4a392817162534435261708f9ea0b1c2d3e4f5a6b7c8d9e0f1a2b3"


def wait_port(url: str, host: str = "bench.local", timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"Host": host, "User-Agent": "Mozilla/5.0 Chrome/130.0"})
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception as e:
            last_err = e
        time.sleep(0.2)
    raise RuntimeError(f"Service {url} not ready after {timeout}s: {last_err}")


def init_keypair_yaml(out_path: Path) -> str:
    """Use `exposure init-node` to generate a valid Ed25519 identity_secret_key."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(EXPOSURE_BIN), "init-node", "--tag", "bench-node", "--output", str(out_path), "--ingress", "--egress", "--force"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for line in out_path.read_text().splitlines():
        if line.strip().startswith("identity_secret_key:"):
            return line.split(":", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("identity_secret_key not found")


def sample_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def sample_rss_mb(pids: list[int]) -> float:
    total_kb = 0
    for pid in pids:
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    total_kb += int(line.split()[1])
                    break
        except Exception:
            pass
    return total_kb / 1024.0


def stop_procs(procs: list[subprocess.Popen], timeout: float = 5.0) -> None:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
    time.sleep(0.4)


def run_driver(label: str, addr: str, path: str, method: str, concurrency: int,
               res_dir: Path, duration: int = 8, requests: int | None = None, warmup: int = 2,
               trace: bool = False, body_bytes: int = 0) -> dict:
    """Run the standalone bench-driver against one target and return its JSON summary."""
    out_json = res_dir / f"{label}.json"
    out_csv = res_dir / f"{label}.csv"
    cmd = [
        str(DRIVER_BIN),
        "--addr", addr,
        "--host", "bench.local",
        "--path", path,
        "--method", method,
        "--concurrency", str(concurrency),
        "--warmup", str(warmup),
        "--label", label,
        "--out-json", str(out_json),
        "--out-csv", str(out_csv),
    ]
    if requests is not None:
        cmd += ["--requests", str(requests)]
    else:
        cmd += ["--duration", str(duration)]
    if trace:
        cmd.append("--trace")
    if body_bytes > 0:
        cmd += ["--body-bytes", str(body_bytes)]

    print(f"  -> Running {label} (c={concurrency}, {method} {path}, trace={trace})...", flush=True)
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    data = json.loads(out_json.read_text())
    cl = data["client_latency"]
    print(
        f"     OK={data['ok_200']} ERR={data['errors']} RPS={data['rps']:.1f} "
        f"p50={cl['p50_us']/1000:.3f}ms p95={cl['p95_us']/1000:.3f}ms p99={cl['p99_us']/1000:.3f}ms",
        flush=True,
    )
    return data


def write_nginx_config(run_dir: Path = PROXY_RUN_DIR) -> Path:
    """Write the reference nginx proxy config (2 workers, upstream keepalive 256, access_log off)."""
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "nginx-tmp").mkdir(exist_ok=True)
    nginx_conf = f"""worker_processes 2;
worker_rlimit_nofile 65535;
pid {run_dir}/nginx.pid;
error_log {run_dir}/nginx-err.log warn;

events {{
    worker_connections 4096;
    use epoll;
    multi_accept on;
}}

http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 100000;
    client_body_temp_path {run_dir}/nginx-tmp/body;
    proxy_temp_path {run_dir}/nginx-tmp/proxy;
    fastcgi_temp_path {run_dir}/nginx-tmp/fastcgi;
    uwsgi_temp_path {run_dir}/nginx-tmp/uwsgi;
    scgi_temp_path {run_dir}/nginx-tmp/scgi;

    upstream backend_pool {{
        server {BACKEND_ADDR};
        keepalive 256;
    }}

    server {{
        listen {NGINX_ADDR};
        server_name bench.local;

        location / {{
            proxy_pass http://backend_pool;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_buffering off;
        }}
    }}
}}
"""
    conf = run_dir / "nginx.conf"
    conf.write_text(nginx_conf)
    return conf


def write_exposure_configs(run_dir: Path = PROXY_RUN_DIR) -> dict[str, Path]:
    """Write the Exposure Pure and Full-Featured single-node configs."""
    run_dir.mkdir(parents=True, exist_ok=True)
    secret_key = init_keypair_yaml(run_dir / "tmp-init.yaml")

    # Exposure Pure Single-Node config (apples-to-apples with nginx)
    pure_yaml = f"""node_tag: "bench-pure"
identity_secret_key: "{secret_key}"
roles:
  ingress: true
  egress: true
  relay: false
  maintainer: false
logger:
  sample_rate: 0.0
  protection:
    access_log_stdout: false
ingress:
  clearance_secret: "{CLEARANCE_SECRET}"
  server_header: ""
  js_fp_beacon: false
  cache:
    inherit: false
    enabled: false
  listeners:
    - listen_addr: "{PURE_ADDR}"
      tls: false
  rules:
    - name: "bench-rule"
      match:
        host: "bench.local"
      service_tag: "bench-svc"
      next_peer: "local"
      js_fp_beacon: false
egress:
  services:
    bench-svc:
      backend: "{BACKEND_ADDR}"
      protocol: http1
      allow_any_origin: true
      timeout_ms: 15000
"""

    # Exposure Full-Featured config (RateLimit + Guard/Antibot silent + OWASP CRS WAF + EdgeCache + Telemetry, NO AbuseIPDB)
    full_yaml = f"""node_tag: "bench-full"
identity_secret_key: "{secret_key}"
roles:
  ingress: true
  egress: true
  relay: false
  maintainer: false
logger:
  sample_rate: 1.0
  protection:
    access_log_stdout: false
ingress:
  clearance_secret: "{CLEARANCE_SECRET}"
  server_header: "Exposure"
  js_fp_beacon: false
  cache:
    inherit: false
    enabled: true
    max_memory_bytes: 67108864
    max_object_bytes: 4194304
    max_entries: 10000
  rate_limit_buckets:
    bench-bucket:
      capacity: 1000000
      refill_per_sec: 1000000
      per_ip: true
  guards:
    bench-guard:
      antibot: silent
      rate_limit_bucket: "bench-bucket"
      challenge_threshold: 95
      reject_threshold: 99
      pow_difficulty: 16
      block_bots: false
      block_headless: false
      js_fp_beacon: false
      waf:
        mode: monitor
        inspect_headers: true
        inspect_body: true
        max_body_bytes: 32768
        crs_paranoia_level: 1
  waf_sets:
    bench-waf:
      mode: monitor
      inspect_headers: true
      inspect_body: true
      max_body_bytes: 32768
      crs_paranoia_level: 1
  listeners:
    - listen_addr: "{FULL_ADDR}"
      tls: false
  rules:
    - name: "bench-full-rule"
      match:
        host: "bench.local"
      service_tag: "bench-svc"
      next_peer: "local"
      guard: "bench-guard"
      bucket: "bench-bucket"
      waf: "bench-waf"
      js_fp_beacon: false
egress:
  services:
    bench-svc:
      backend: "{BACKEND_ADDR}"
      protocol: http1
      allow_any_origin: true
      timeout_ms: 15000
"""

    pure = run_dir / "exposure-pure.yaml"
    full = run_dir / "exposure-full.yaml"
    pure.write_text(pure_yaml)
    full.write_text(full_yaml)
    os.chmod(pure, 0o600)
    os.chmod(full, 0o600)
    return {"pure": pure, "full": full}


def ensure_exposure_configs(run_dir: Path = PROXY_RUN_DIR) -> dict[str, Path]:
    """Return existing Exposure configs, generating them when missing."""
    pure = run_dir / "exposure-pure.yaml"
    full = run_dir / "exposure-full.yaml"
    if pure.exists() and full.exists():
        return {"pure": pure, "full": full}
    return write_exposure_configs(run_dir)


# ---------------------------------------------------------------------------
# Production-scenario helpers (curl-based streaming/upload/chunked/conn-close).
# Shared by run_prod_scenarios.py (Exposure targets) and run_nginx_baseline.py.
# ---------------------------------------------------------------------------

NODE_BACKEND_JS = r"""
const http = require('http');
const CHUNK_64K = Buffer.alloc(65536, 0x41);

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (u.pathname === '/ping') {
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('ok');
    return;
  }
  if (u.pathname === '/media') {
    const kb = Math.max(64, parseInt(u.searchParams.get('kb') || '1024', 10));
    const totalBytes = kb * 1024;
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(totalBytes),
      'Cache-Control': 'no-store',
    });
    let sent = 0;
    function writeMore() {
      while (sent < totalBytes) {
        const rem = totalBytes - sent;
        const slice = rem >= 65536 ? CHUNK_64K : CHUNK_64K.subarray(0, rem);
        sent += slice.length;
        if (!res.write(slice)) {
          res.once('drain', writeMore);
          return;
        }
      }
      res.end();
    }
    writeMore();
    return;
  }
  if (u.pathname === '/chunked') {
    const chunks = parseInt(u.searchParams.get('chunks') || '10', 10);
    const ms = parseInt(u.searchParams.get('ms') || '50', 10);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-store',
      'Connection': 'keep-alive',
    });
    let i = 0;
    const timer = setInterval(() => {
      i++;
      res.write(`data: chunk-${i}-payload-0123456789abcdef\n\n`);
      if (i >= chunks) {
        clearInterval(timer);
        res.end();
      }
    }, ms);
    req.on('close', () => clearInterval(timer));
    return;
  }
  if (u.pathname === '/upload') {
    let bytes = 0;
    req.on('data', (c) => { bytes += c.length; });
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ received: bytes }));
    });
    return;
  }
  res.writeHead(404);
  res.end('not found');
});

server.keepAliveTimeout = 65000;
server.listen(9000, '127.0.0.1', () => console.error('[node-backend] ready on 127.0.0.1:9000'));
"""


def curl_once(url: str, extra_args: list[str] | None = None) -> tuple[int, float, float, int]:
    cmd = [
        "curl", "-sS", "-o", "/dev/null",
        "-H", "Host: bench.local",
        "-H", "User-Agent: Mozilla/5.0 Chrome/130.0",
        "-w", "%{http_code} %{time_starttransfer} %{time_total} %{size_download}",
    ]
    if extra_args:
        cmd += extra_args
    cmd.append(url)
    out = subprocess.check_output(cmd, timeout=30).decode().strip().split()
    return int(out[0]), float(out[1]), float(out[2]), int(float(out[3]))


def run_parallel_curl(label: str, url: str, concurrency: int, total_reqs: int,
                      extra_args: list[str] | None = None, watch_pids: list[int] | None = None,
                      payload_bytes: int | None = None) -> dict:
    from concurrent.futures import ThreadPoolExecutor

    peak_rss = 0.0
    t0 = time.perf_counter()
    results = []

    def worker(_):
        return curl_once(url, extra_args)

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(worker, i) for i in range(total_reqs)]
        while any(not f.done() for f in futs):
            if watch_pids:
                peak_rss = max(peak_rss, sample_rss_mb(watch_pids))
            time.sleep(0.1)
        for f in futs:
            results.append(f.result())

    elapsed = time.perf_counter() - t0
    if watch_pids:
        peak_rss = max(peak_rss, sample_rss_mb(watch_pids))

    ok = [r for r in results if r[0] == 200]
    errs = len(results) - len(ok)
    ttfbs = sorted([r[1] * 1000.0 for r in ok])
    totals = sorted([r[2] * 1000.0 for r in ok])
    total_bytes = sum(r[3] for r in ok) if payload_bytes is None else payload_bytes * len(ok)
    mb_per_sec = (total_bytes / (1024 * 1024)) / elapsed if elapsed > 0 else 0.0
    rps = len(ok) / elapsed if elapsed > 0 else 0.0

    def q(arr, p):
        if not arr:
            return 0.0
        return arr[min(len(arr) - 1, max(0, int(len(arr) * p) - 1))]

    res = {
        "label": label,
        "ok": len(ok),
        "errors": errs,
        "elapsed_s": round(elapsed, 3),
        "rps": round(rps, 1),
        "mb_per_sec": round(mb_per_sec, 1),
        "ttfb_p50_ms": round(q(ttfbs, 0.50), 2),
        "ttfb_p95_ms": round(q(ttfbs, 0.95), 2),
        "total_p50_ms": round(q(totals, 0.50), 2),
        "total_p95_ms": round(q(totals, 0.95), 2),
        "peak_rss_mb": round(peak_rss, 1),
    }
    print(
        f"  {label:24s}: OK={res['ok']:3d} ERR={errs} | {res['mb_per_sec']:7.1f} MB/s | "
        f"{res['rps']:6.1f} RPS | TTFB p50={res['ttfb_p50_ms']:6.2f}ms | "
        f"Total p50={res['total_p50_ms']:6.2f}ms p95={res['total_p95_ms']:6.2f}ms | PeakRSS={res['peak_rss_mb']:.1f}MB",
        flush=True,
    )
    return res


def run_suite_for_target(prefix: str, base_url: str, pids: list[int], upload_file: Path, out: dict) -> None:
    # Warmup
    curl_once(f"{base_url}/ping")
    # 1. 1 MiB Media Download (c=16, 160 reqs = 160 MB)
    out[f"{prefix}_media1m"] = run_parallel_curl(
        f"{prefix}_media1m", f"{base_url}/media?kb=1024", 16, 160, watch_pids=pids
    )
    # 2. 16 MiB Large Media Streaming (c=8, 32 reqs = 512 MB)
    out[f"{prefix}_media16m"] = run_parallel_curl(
        f"{prefix}_media16m", f"{base_url}/media?kb=16384", 8, 32, watch_pids=pids
    )
    # 3. 1 MiB Upload POST (c=8, 64 reqs = 64 MB, JSON content-type so WAF inspects prefix!)
    out[f"{prefix}_upload1m"] = run_parallel_curl(
        f"{prefix}_upload1m", f"{base_url}/upload", 8, 64,
        extra_args=["-X", "POST", "-H", "Content-Type: application/json", "--data-binary", f"@{upload_file}"],
        watch_pids=pids, payload_bytes=1024 * 1024,
    )
    # 4. Long-lived Chunked/SSE Stream (500ms, 10 chunks x 50ms, c=64, 128 streams)
    out[f"{prefix}_sse500ms"] = run_parallel_curl(
        f"{prefix}_sse500ms", f"{base_url}/chunked?chunks=10&ms=50", 64, 128, watch_pids=pids
    )
    # 5. Short-lived Connection: close (c=32, 320 reqs)
    out[f"{prefix}_connclose"] = run_parallel_curl(
        f"{prefix}_connclose", f"{base_url}/ping", 32, 320,
        extra_args=["-H", "Connection: close"], watch_pids=pids,
    )
