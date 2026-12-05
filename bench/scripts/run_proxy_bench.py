#!/usr/bin/env python3
"""Run real end-to-end benchmarks for nginx, Exposure (pure), and Exposure (full, no AbuseIPDB)."""

import json
import os
import shutil
import signal
import subprocess
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BENCH_DIR = REPO / "bench"
EXPOSURE_BIN = Path(os.environ.get("EXPOSURE_BIN", REPO / "target/release/exposure"))
DRIVER_BIN = Path(os.environ.get("BENCH_DRIVER_BIN", BENCH_DIR / "driver/target/release/bench-driver"))
RUN_DIR = BENCH_DIR / "work/proxy"
RES_DIR = BENCH_DIR / "results/proxy"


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


def write_configs() -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RES_DIR.mkdir(parents=True, exist_ok=True)

    secret_key = init_keypair_yaml(RUN_DIR / "tmp-init.yaml")

    # 1. nginx config (2 workers, upstream keepalive 256, access_log off)
    (RUN_DIR / "nginx-tmp").mkdir(exist_ok=True)
    nginx_conf = f"""worker_processes 2;
worker_rlimit_nofile 65535;
pid {RUN_DIR}/nginx.pid;
error_log {RUN_DIR}/nginx-err.log warn;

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
    client_body_temp_path {RUN_DIR}/nginx-tmp/body;
    proxy_temp_path {RUN_DIR}/nginx-tmp/proxy;
    fastcgi_temp_path {RUN_DIR}/nginx-tmp/fastcgi;
    uwsgi_temp_path {RUN_DIR}/nginx-tmp/uwsgi;
    scgi_temp_path {RUN_DIR}/nginx-tmp/scgi;

    upstream backend_pool {{
        server 127.0.0.1:9000;
        keepalive 256;
    }}

    server {{
        listen 127.0.0.1:8081;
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
    (RUN_DIR / "nginx.conf").write_text(nginx_conf)

    # 2. Exposure Pure Single-Node config (apples-to-apples with nginx)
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
  clearance_secret: "9f8e7d6c5b4a392817162534435261708f9ea0b1c2d3e4f5a6b7c8d9e0f1a2b3"
  server_header: ""
  js_fp_beacon: false
  cache:
    inherit: false
    enabled: false
  listeners:
    - listen_addr: "127.0.0.1:8082"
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
      backend: "127.0.0.1:9000"
      protocol: http1
      allow_any_origin: true
      timeout_ms: 15000
"""
    (RUN_DIR / "exposure-pure.yaml").write_text(pure_yaml)

    # 3. Exposure Full-Featured config (RateLimit + Guard/Antibot silent + OWASP CRS WAF + EdgeCache + Telemetry, NO AbuseIPDB)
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
  clearance_secret: "9f8e7d6c5b4a392817162534435261708f9ea0b1c2d3e4f5a6b7c8d9e0f1a2b3"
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
    - listen_addr: "127.0.0.1:8083"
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
      backend: "127.0.0.1:9000"
      protocol: http1
      allow_any_origin: true
      timeout_ms: 15000
"""
    (RUN_DIR / "exposure-full.yaml").write_text(full_yaml)
    os.chmod(RUN_DIR / "exposure-pure.yaml", 0o600)
    os.chmod(RUN_DIR / "exposure-full.yaml", 0o600)


def run_driver(label: str, addr: str, path: str, method: str, concurrency: int,
               duration: int = 8, requests: int | None = None, warmup: int = 2,
               trace: bool = False, body_bytes: int = 0) -> dict:
    out_json = RES_DIR / f"{label}.json"
    out_csv = RES_DIR / f"{label}.csv"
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


def sample_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def main() -> None:
    write_configs()

    # Start backend
    backend = subprocess.Popen(
        [str(DRIVER_BIN), "--serve-backend", "127.0.0.1:9000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    all_results: dict[str, dict] = {}
    rss_stats: dict[str, int] = {}

    try:
        wait_port("http://127.0.0.1:9000/fast")
        print("[Backend] Ready on 127.0.0.1:9000", flush=True)

        # ---- 1. NGINX ----
        print("\n=== Target 1: nginx (1.22.1) ===", flush=True)
        subprocess.run(["nginx", "-c", str(RUN_DIR / "nginx.conf")], check=True)
        try:
            wait_port("http://127.0.0.1:8081/fast")
            all_results["nginx_onereq"] = run_driver("nginx_onereq", "127.0.0.1:8081", "/fast", "GET", 1, requests=500, warmup=1)
            all_results["nginx_conc64"] = run_driver("nginx_conc64", "127.0.0.1:8081", "/fast", "GET", 64, duration=8, warmup=2)
            all_results["nginx_conc128"] = run_driver("nginx_conc128", "127.0.0.1:8081", "/fast", "GET", 128, duration=8, warmup=2)
            all_results["nginx_block128"] = run_driver("nginx_block128", "127.0.0.1:8081", "/slow?ms=20", "GET", 128, duration=8, warmup=2)
            all_results["nginx_post64"] = run_driver("nginx_post64", "127.0.0.1:8081", "/post", "POST", 64, duration=8, warmup=2, body_bytes=1024)
            # Sum RSS of nginx master + workers
            out = subprocess.check_output(["pgrep", "-f", str(RUN_DIR / "nginx.conf")]).decode().split()
            rss_stats["nginx_kb"] = sum(sample_rss_kb(int(p)) for p in out)
        finally:
            subprocess.run(["nginx", "-c", str(RUN_DIR / "nginx.conf"), "-s", "stop"], stderr=subprocess.DEVNULL)
            time.sleep(0.5)

        # ---- 2. EXPOSURE PURE ----
        print("\n=== Target 2: Exposure Pure Single-Node ===", flush=True)
        exp_pure = subprocess.Popen(
            [str(EXPOSURE_BIN), "node", "--config", str(RUN_DIR / "exposure-pure.yaml")],
            stdout=open(RUN_DIR / "exposure-pure.log", "w"),
            stderr=subprocess.STDOUT,
        )
        try:
            wait_port("http://127.0.0.1:8082/fast")
            all_results["pure_onereq"] = run_driver("pure_onereq", "127.0.0.1:8082", "/fast", "GET", 1, requests=500, warmup=1)
            all_results["pure_conc64"] = run_driver("pure_conc64", "127.0.0.1:8082", "/fast", "GET", 64, duration=8, warmup=2)
            all_results["pure_conc128"] = run_driver("pure_conc128", "127.0.0.1:8082", "/fast", "GET", 128, duration=8, warmup=2)
            all_results["pure_block128"] = run_driver("pure_block128", "127.0.0.1:8082", "/slow?ms=20", "GET", 128, duration=8, warmup=2)
            all_results["pure_post64"] = run_driver("pure_post64", "127.0.0.1:8082", "/post", "POST", 64, duration=8, warmup=2, body_bytes=1024)
            rss_stats["exposure_pure_kb"] = sample_rss_kb(exp_pure.pid)
        finally:
            exp_pure.terminate()
            try:
                exp_pure.wait(timeout=5)
            except subprocess.TimeoutExpired:
                exp_pure.kill()
            time.sleep(0.5)

        # ---- 3. EXPOSURE FULL (NO ABUSEIPDB) WITH STAGE TIMING ----
        print("\n=== Target 3: Exposure Full-Featured (No AbuseIPDB, Stage Tracing ON) ===", flush=True)
        exp_full = subprocess.Popen(
            [str(EXPOSURE_BIN), "node", "--config", str(RUN_DIR / "exposure-full.yaml")],
            stdout=open(RUN_DIR / "exposure-full.log", "w"),
            stderr=subprocess.STDOUT,
        )
        try:
            wait_port("http://127.0.0.1:8083/fast")
            all_results["full_onereq"] = run_driver("full_onereq", "127.0.0.1:8083", "/fast", "GET", 1, requests=500, warmup=1, trace=True)
            all_results["full_conc64"] = run_driver("full_conc64", "127.0.0.1:8083", "/fast", "GET", 64, duration=8, warmup=2, trace=True)
            all_results["full_conc128"] = run_driver("full_conc128", "127.0.0.1:8083", "/fast", "GET", 128, duration=8, warmup=2, trace=True)
            all_results["full_block128"] = run_driver("full_block128", "127.0.0.1:8083", "/slow?ms=20", "GET", 128, duration=8, warmup=2, trace=True)
            all_results["full_post64"] = run_driver("full_post64", "127.0.0.1:8083", "/post", "POST", 64, duration=8, warmup=2, trace=True, body_bytes=1024)
            all_results["full_cache64"] = run_driver("full_cache64", "127.0.0.1:8083", "/cached", "GET", 64, duration=8, warmup=2, trace=True)
            rss_stats["exposure_full_kb"] = sample_rss_kb(exp_full.pid)
        finally:
            exp_full.terminate()
            try:
                exp_full.wait(timeout=5)
            except subprocess.TimeoutExpired:
                exp_full.kill()

        (RES_DIR / "all_summary.json").write_text(
            json.dumps({"results": all_results, "rss_kb": rss_stats}, indent=2)
        )
        print("\n=== ALL BENCHMARKS COMPLETE ===", flush=True)
        print("RSS (KB):", rss_stats)
    finally:
        backend.terminate()
        try:
            backend.wait(timeout=3)
        except subprocess.TimeoutExpired:
            backend.kill()


if __name__ == "__main__":
    main()
