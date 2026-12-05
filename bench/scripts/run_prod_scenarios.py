#!/usr/bin/env python3
"""Comprehensive production-scenario benchmark:
  1. 1 MiB Media Download (c=16) -> MB/s, TTFB, p95
  2. 16 MiB Large Media Streaming (c=8) -> MB/s, TTFB, Peak RSS (checks zero-buffering streaming!)
  3. 1 MiB Upload POST (c=8) -> MB/s, WAF prefix-buffer safety check
  4. Long-lived Chunked/SSE Stream (500ms, 10 chunks x 50ms, c=64) -> concurrent streaming scalability
  5. Short-lived Connection: close (c=32) -> TCP churn overhead
  6. Cross-process Noise+Yamux 16 MiB Media Streaming (c=4) -> Encrypted mesh bandwidth
"""

import json
import os
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BENCH_DIR = REPO / "bench"
EXPOSURE_BIN = Path(os.environ.get("EXPOSURE_BIN", REPO / "target/release/exposure"))
RUN_DIR = BENCH_DIR / "work/prod"
RES_DIR = BENCH_DIR / "results/prod"
REAL_RUN = BENCH_DIR / "work/proxy"
MESH_RUN = BENCH_DIR / "work/mesh"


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


def wait_port(url: str, timeout: float = 15.0) -> None:
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            req = urllib.request.Request(url, headers={"Host": "bench.local", "User-Agent": "Mozilla/5.0 Chrome/130.0"})
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Timeout waiting for {url}")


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
        if not arr: return 0.0
        return arr[min(len(arr)-1, max(0, int(len(arr)*p)-1))]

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


def stop_procs(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        p.terminate()
    for p in procs:
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired: p.kill()
    time.sleep(0.4)


def main() -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RES_DIR.mkdir(parents=True, exist_ok=True)
    (RUN_DIR / "backend.js").write_text(NODE_BACKEND_JS)
    upload_file = RUN_DIR / "upload_1mb.json"
    upload_file.write_bytes(b'{"payload":"' + b"A" * (1024 * 1024 - 14) + b'"}')

    backend = subprocess.Popen(["node", str(RUN_DIR / "backend.js")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out: dict[str, dict] = {}
    try:
        wait_port("http://127.0.0.1:9000/ping")
        print("[Node Backend] Ready on 127.0.0.1:9000", flush=True)

        # 1. nginx
        print("\n=== Target 1: nginx (1.22.1) ===", flush=True)
        subprocess.run(["nginx", "-c", str(REAL_RUN / "nginx.conf")], check=True)
        try:
            wait_port("http://127.0.0.1:8081/ping")
            ng_pids = [int(x) for x in subprocess.check_output(["pgrep", "-f", str(REAL_RUN / "nginx.conf")]).decode().split()]
            run_suite_for_target("nginx", "http://127.0.0.1:8081", ng_pids, upload_file, out)
        finally:
            subprocess.run(["nginx", "-c", str(REAL_RUN / "nginx.conf"), "-s", "stop"], stderr=subprocess.DEVNULL)
            time.sleep(0.4)

        # 2. Exposure Pure Single-Node
        print("\n=== Target 2: Exposure Pure Single-Node ===", flush=True)
        p_pure = subprocess.Popen([str(EXPOSURE_BIN), "node", "--config", str(REAL_RUN / "exposure-pure.yaml")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port("http://127.0.0.1:8082/ping")
            run_suite_for_target("pure", "http://127.0.0.1:8082", [p_pure.pid], upload_file, out)
        finally:
            stop_procs([p_pure])

        # 3. Exposure Full-Featured (No AbuseIPDB)
        print("\n=== Target 3: Exposure Full-Featured (No AbuseIPDB) ===", flush=True)
        p_full = subprocess.Popen([str(EXPOSURE_BIN), "node", "--config", str(REAL_RUN / "exposure-full.yaml")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port("http://127.0.0.1:8083/ping")
            run_suite_for_target("full", "http://127.0.0.1:8083", [p_full.pid], upload_file, out)
        finally:
            stop_procs([p_full])

        # 4. Cross-process Noise+Yamux (T2-net) 16 MiB Media Streaming & SSE
        print("\n=== Target 4: Exposure Cross-Node Encrypted Mesh (I -> Noise+Yamux -> E) ===", flush=True)
        p_egr = subprocess.Popen([str(EXPOSURE_BIN), "node", "--config", str(MESH_RUN / "egress.yaml")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
        p_ing = subprocess.Popen([str(EXPOSURE_BIN), "node", "--config", str(MESH_RUN / "ing-t2.yaml")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port("http://127.0.0.1:18082/ping")
            pids = [p_ing.pid, p_egr.pid]
            out["mesh_media1m"] = run_parallel_curl("mesh_media1m", "http://127.0.0.1:18082/media?kb=1024", 8, 80, watch_pids=pids)
            out["mesh_media16m"] = run_parallel_curl("mesh_media16m", "http://127.0.0.1:18082/media?kb=16384", 4, 16, watch_pids=pids)
            out["mesh_sse500ms"] = run_parallel_curl("mesh_sse500ms", "http://127.0.0.1:18082/chunked?chunks=10&ms=50", 64, 128, watch_pids=pids)
        finally:
            stop_procs([p_ing, p_egr])

        (RES_DIR / "prod_summary.json").write_text(json.dumps(out, indent=2))
        print("\n=== ALL PRODUCTION SCENARIO BENCHMARKS COMPLETE ===", flush=True)
    finally:
        stop_procs([backend])


if __name__ == "__main__":
    main()
