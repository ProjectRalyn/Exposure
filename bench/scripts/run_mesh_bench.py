#!/usr/bin/env python3
"""Run real multi-node Exposure benchmarks:
  - T2-net: Cross-process Ingress -> Egress (no relay, real Noise + Yamux + ML-DSA-65 auth)
  - T3:     1-hop Relay (Ingress -> Relay1 -> Egress)
  - T4:     2-hop Relay (Ingress -> Relay1 -> Relay2 -> Egress)
  - M-Log:  Full-featured node + real Maintainer node (100% logging + Segment shipping + SQLite)
"""

import json
import os
import sqlite3
import subprocess
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BENCH_DIR = REPO / "bench"
EXPOSURE_BIN = Path(os.environ.get("EXPOSURE_BIN", REPO / "target/release/exposure"))
DRIVER_BIN = Path(os.environ.get("BENCH_DRIVER_BIN", BENCH_DIR / "driver/target/release/bench-driver"))
RUN_DIR = BENCH_DIR / "work/mesh"
RES_DIR = BENCH_DIR / "results/mesh"


def wait_port(url: str, host: str = "bench.local", timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        try:
            req = urllib.request.Request(url, headers={"Host": host, "User-Agent": "Mozilla/5.0 Chrome/130.0"})
            with urllib.request.urlopen(req, timeout=3) as r:
                if r.status == 200:
                    return
        except Exception as e:
            last_err = e
        time.sleep(0.3)
    raise RuntimeError(f"Service {url} not ready after {timeout}s: {last_err}")


def init_identity(tag: str) -> tuple[str, str]:
    tmp = RUN_DIR / f"init-{tag}.yaml"
    out = subprocess.check_output(
        [str(EXPOSURE_BIN), "init-node", "--tag", tag, "--output", str(tmp), "--ingress", "--force"],
        stderr=subprocess.STDOUT,
    ).decode()
    pubkey = ""
    for line in out.splitlines():
        if line.startswith("Public Key:"):
            pubkey = line.split(":", 1)[1].strip()
    secret = ""
    for line in tmp.read_text().splitlines():
        if line.strip().startswith("identity_secret_key:"):
            secret = line.split(":", 1)[1].strip().strip('"').strip("'")
    tmp.unlink(missing_ok=True)
    assert pubkey and secret, f"Failed to init identity for {tag}"
    return secret, pubkey


def write_yaml(name: str, content: str) -> Path:
    p = RUN_DIR / name
    p.write_text(content, encoding="utf-8")
    os.chmod(p, 0o600)
    return p


def run_driver(label: str, addr: str, path: str, concurrency: int,
               duration: int = 8, requests: int | None = None, warmup: int = 2,
               trace: bool = True) -> dict:
    out_json = RES_DIR / f"{label}.json"
    out_csv = RES_DIR / f"{label}.csv"
    cmd = [
        str(DRIVER_BIN),
        "--addr", addr,
        "--host", "bench.local",
        "--path", path,
        "--method", "GET",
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
    print(f"  -> Running {label} (c={concurrency}, {path})...", flush=True)
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    data = json.loads(out_json.read_text())
    cl = data["client_latency"]
    st = data.get("stages", {})
    mesh_p50 = st.get("mesh", {}).get("p50_us", 0)
    up_p50 = st.get("upstream", {}).get("p50_us", 0)
    print(
        f"     OK={data['ok_200']} ERR={data['errors']} RPS={data['rps']:.1f} "
        f"p50={cl['p50_us']/1000:.3f}ms p95={cl['p95_us']/1000:.3f}ms p99={cl['p99_us']/1000:.3f}ms "
        f"(mesh_p50={mesh_p50}us, up_p50={up_p50}us)",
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


def start_node(cfg_path: Path, log_name: str) -> subprocess.Popen:
    return subprocess.Popen(
        [str(EXPOSURE_BIN), "node", "--config", str(cfg_path)],
        stdout=open(RUN_DIR / log_name, "w"),
        stderr=subprocess.STDOUT,
    )


def stop_procs(procs: list[subprocess.Popen]) -> None:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    time.sleep(0.4)


def main() -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RES_DIR.mkdir(parents=True, exist_ok=True)

    # Generate 5 real ML-DSA-65 identities
    keys = {tag: init_identity(tag) for tag in ["ing", "r1", "r2", "egr", "maint"]}
    print("Generated 5 real node identities.", flush=True)

    backend = subprocess.Popen(
        [str(DRIVER_BIN), "--serve-backend", "127.0.0.1:9000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    all_res: dict[str, dict] = {}
    meta: dict[str, object] = {}

    try:
        wait_port("http://127.0.0.1:9000/fast")
        print("[Backend] Ready on 127.0.0.1:9000", flush=True)

        # Common Egress node (listens on 127.0.0.1:17004)
        egr_cfg = write_yaml("egress.yaml", f"""node_tag: "egr"
identity_secret_key: "{keys['egr'][0]}"
roles:
  ingress: false
  egress: true
  relay: false
  maintainer: false
link_listener:
  listen_addr: "127.0.0.1:17004"
  allow_on_demand: true
  allow_tunnel: true
  allow_bootstrap: false
peers:
  - peer_tag: "ing"
    node_tag: "ing"
    public_key: "{keys['ing'][1]}"
    mode: on-demand
  - peer_tag: "r1"
    node_tag: "r1"
    public_key: "{keys['r1'][1]}"
    mode: on-demand
  - peer_tag: "r2"
    node_tag: "r2"
    public_key: "{keys['r2'][1]}"
    mode: on-demand
trusted_origins:
  - node_tag: "ing"
    public_key: "{keys['ing'][1]}"
logger:
  sample_rate: 0.0
  protection:
    access_log_stdout: false
egress:
  services:
    bench-svc:
      backend: "127.0.0.1:9000"
      protocol: http1
      allow_from: ["ing"]
      allow_any_origin: false
      timeout_ms: 15000
""")

        # ======================================================================
        # T2-net: Cross-process Ingress -> Egress (No Relay)
        # ======================================================================
        print("\n=== T2-net: Cross-Process Ingress -> Egress (0 Relay, Real Noise+Yamux+Auth) ===", flush=True)
        ing_t2 = write_yaml("ing-t2.yaml", f"""node_tag: "ing"
identity_secret_key: "{keys['ing'][0]}"
roles:
  ingress: true
  egress: false
  relay: false
  maintainer: false
peers:
  - peer_tag: "egr"
    node_tag: "egr"
    public_key: "{keys['egr'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17004"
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
    - listen_addr: "127.0.0.1:18082"
      tls: false
  rules:
    - name: "t2-net"
      match:
        host: "bench.local"
      service_tag: "bench-svc"
      next_peer: "egr"
      js_fp_beacon: false
""")
        p_egr = start_node(egr_cfg, "t2-egr.log")
        time.sleep(0.6)
        p_ing = start_node(ing_t2, "t2-ing.log")
        try:
            wait_port("http://127.0.0.1:18082/fast")
            all_res["t2net_onereq"] = run_driver("t2net_onereq", "127.0.0.1:18082", "/fast", 1, requests=400, warmup=1)
            all_res["t2net_conc64"] = run_driver("t2net_conc64", "127.0.0.1:18082", "/fast", 64, duration=8, warmup=2)
            all_res["t2net_block128"] = run_driver("t2net_block128", "127.0.0.1:18082", "/slow?ms=20", 128, duration=8, warmup=2)
        finally:
            stop_procs([p_ing, p_egr])

        # ======================================================================
        # T3: 1-Hop Relay (Ingress -> Relay1 -> Egress)
        # ======================================================================
        print("\n=== T3: 1-Hop Relay (Ingress -> Relay1 -> Egress) ===", flush=True)
        r1_t3 = write_yaml("r1-t3.yaml", f"""node_tag: "r1"
identity_secret_key: "{keys['r1'][0]}"
roles:
  ingress: false
  egress: false
  relay: true
  maintainer: false
link_listener:
  listen_addr: "127.0.0.1:17002"
  allow_on_demand: true
  allow_tunnel: true
  allow_bootstrap: false
peers:
  - peer_tag: "ing"
    node_tag: "ing"
    public_key: "{keys['ing'][1]}"
    mode: on-demand
  - peer_tag: "egr"
    node_tag: "egr"
    public_key: "{keys['egr'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17004"
logger:
  sample_rate: 0.0
  protection:
    access_log_stdout: false
relay:
  rules:
    - service_tag: "bench-svc"
      next_peer: "egr"
""")
        ing_t3 = write_yaml("ing-t3.yaml", f"""node_tag: "ing"
identity_secret_key: "{keys['ing'][0]}"
roles:
  ingress: true
  egress: false
  relay: false
  maintainer: false
peers:
  - peer_tag: "r1"
    node_tag: "r1"
    public_key: "{keys['r1'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17002"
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
    - listen_addr: "127.0.0.1:18083"
      tls: false
  rules:
    - name: "t3-1hop"
      match:
        host: "bench.local"
      service_tag: "bench-svc"
      next_peer: "r1"
      js_fp_beacon: false
""")
        p_egr = start_node(egr_cfg, "t3-egr.log")
        p_r1 = start_node(r1_t3, "t3-r1.log")
        time.sleep(0.6)
        p_ing = start_node(ing_t3, "t3-ing.log")
        try:
            wait_port("http://127.0.0.1:18083/fast")
            all_res["t3_1hop_onereq"] = run_driver("t3_1hop_onereq", "127.0.0.1:18083", "/fast", 1, requests=400, warmup=1)
            all_res["t3_1hop_conc64"] = run_driver("t3_1hop_conc64", "127.0.0.1:18083", "/fast", 64, duration=8, warmup=2)
        finally:
            stop_procs([p_ing, p_r1, p_egr])

        # ======================================================================
        # T4: 2-Hop Relay (Ingress -> Relay1 -> Relay2 -> Egress)
        # ======================================================================
        print("\n=== T4: 2-Hop Relay (Ingress -> Relay1 -> Relay2 -> Egress) ===", flush=True)
        r2_t4 = write_yaml("r2-t4.yaml", f"""node_tag: "r2"
identity_secret_key: "{keys['r2'][0]}"
roles:
  ingress: false
  egress: false
  relay: true
  maintainer: false
link_listener:
  listen_addr: "127.0.0.1:17003"
  allow_on_demand: true
  allow_tunnel: true
  allow_bootstrap: false
peers:
  - peer_tag: "r1"
    node_tag: "r1"
    public_key: "{keys['r1'][1]}"
    mode: on-demand
  - peer_tag: "egr"
    node_tag: "egr"
    public_key: "{keys['egr'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17004"
logger:
  sample_rate: 0.0
  protection:
    access_log_stdout: false
relay:
  rules:
    - service_tag: "bench-svc"
      next_peer: "egr"
""")
        r1_t4 = write_yaml("r1-t4.yaml", f"""node_tag: "r1"
identity_secret_key: "{keys['r1'][0]}"
roles:
  ingress: false
  egress: false
  relay: true
  maintainer: false
link_listener:
  listen_addr: "127.0.0.1:17002"
  allow_on_demand: true
  allow_tunnel: true
  allow_bootstrap: false
peers:
  - peer_tag: "ing"
    node_tag: "ing"
    public_key: "{keys['ing'][1]}"
    mode: on-demand
  - peer_tag: "r2"
    node_tag: "r2"
    public_key: "{keys['r2'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17003"
logger:
  sample_rate: 0.0
  protection:
    access_log_stdout: false
relay:
  rules:
    - service_tag: "bench-svc"
      next_peer: "r2"
""")
        p_egr = start_node(egr_cfg, "t4-egr.log")
        p_r2 = start_node(r2_t4, "t4-r2.log")
        p_r1 = start_node(r1_t4, "t4-r1.log")
        time.sleep(0.6)
        p_ing = start_node(ing_t3, "t4-ing.log")
        try:
            wait_port("http://127.0.0.1:18083/fast")
            all_res["t4_2hop_onereq"] = run_driver("t4_2hop_onereq", "127.0.0.1:18083", "/fast", 1, requests=400, warmup=1)
            all_res["t4_2hop_conc64"] = run_driver("t4_2hop_conc64", "127.0.0.1:18083", "/fast", 64, duration=8, warmup=2)
        finally:
            stop_procs([p_ing, p_r1, p_r2, p_egr])

        # ======================================================================
        # M-Log: Full-Featured Node + Real Maintainer + 100% Logging + SQLite
        # ======================================================================
        print("\n=== M-Log: Full-Featured Node + Real Maintainer (100% Logging + Segment Push + SQLite) ===", flush=True)
        maint_dir = RUN_DIR / "maint-data"
        ing_log_dir = RUN_DIR / "ing-seg-data"
        maint_dir.mkdir(exist_ok=True)
        ing_log_dir.mkdir(exist_ok=True)

        maint_cfg = write_yaml("maint.yaml", f"""node_tag: "maint"
identity_secret_key: "{keys['maint'][0]}"
roles:
  ingress: false
  egress: false
  relay: false
  maintainer: true
link_listener:
  listen_addr: "127.0.0.1:17005"
  allow_on_demand: true
  allow_tunnel: true
  allow_bootstrap: false
peers:
  - peer_tag: "ing"
    node_tag: "ing"
    public_key: "{keys['ing'][1]}"
    mode: on-demand
logger:
  sample_rate: 1.0
  segment:
    dir: "{maint_dir}"
    flush_interval_secs: 2
maintainer:
  logger:
    sample_rate: 1.0
    segment:
      dir: "{maint_dir}"
      flush_interval_secs: 2
""")
        full_with_maint = write_yaml("full-maint.yaml", f"""node_tag: "ing"
identity_secret_key: "{keys['ing'][0]}"
roles:
  ingress: true
  egress: true
  relay: false
  maintainer: false
peers:
  - peer_tag: "maint"
    node_tag: "maint"
    public_key: "{keys['maint'][1]}"
    mode: on-demand
    endpoints:
      - address: "127.0.0.1:17005"
maintainer_hops: ["maint"]
trusted_maintainers:
  - node_tag: "maint"
    public_key: "{keys['maint'][1]}"
logger:
  sample_rate: 1.0
  segment:
    dir: "{ing_log_dir}"
    flush_interval_secs: 2
    max_batch_records: 500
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
  listeners:
    - listen_addr: "127.0.0.1:18085"
      tls: false
  rules:
    - name: "full-maint-rule"
      match:
        host: "bench.local"
      service_tag: "bench-svc"
      next_peer: "local"
      guard: "bench-guard"
      bucket: "bench-bucket"
      js_fp_beacon: false
egress:
  services:
    bench-svc:
      backend: "127.0.0.1:9000"
      protocol: http1
      allow_any_origin: true
      timeout_ms: 15000
""")
        p_maint = start_node(maint_cfg, "maint.log")
        time.sleep(0.6)
        p_full = start_node(full_with_maint, "full-maint.log")
        try:
            wait_port("http://127.0.0.1:18085/fast")
            all_res["maint_onereq"] = run_driver("maint_onereq", "127.0.0.1:18085", "/fast", 1, requests=400, warmup=1)
            all_res["maint_conc64"] = run_driver("maint_conc64", "127.0.0.1:18085", "/fast", 64, duration=10, warmup=2)
            all_res["maint_block128"] = run_driver("maint_block128", "127.0.0.1:18085", "/slow?ms=20", 128, duration=8, warmup=2)
            # Wait 3s for final segment flush to Maintainer SQLite
            time.sleep(3.0)
            meta["maint_rss_kb"] = sample_rss_kb(p_maint.pid)
            meta["full_maint_rss_kb"] = sample_rss_kb(p_full.pid)
        finally:
            stop_procs([p_full, p_maint])

        # Inspect Maintainer SQLite DB files if created
        db_files = list(maint_dir.rglob("*.db")) + list(maint_dir.rglob("*.sqlite*"))
        db_info = {}
        for dbf in db_files:
            db_info[dbf.name] = {"size_bytes": dbf.stat().st_size}
            try:
                con = sqlite3.connect(str(dbf))
                tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                counts = {}
                for tb in tables:
                    try:
                        counts[tb] = con.execute(f"SELECT COUNT(*) FROM {tb}").fetchone()[0]
                    except Exception:
                        pass
                db_info[dbf.name]["tables"] = counts
                con.close()
            except Exception as e:
                db_info[dbf.name]["err"] = str(e)
        meta["maint_db"] = db_info
        meta["maint_files"] = [str(p.relative_to(maint_dir)) for p in maint_dir.rglob("*") if p.is_file()]

        (RES_DIR / "mesh_maint_summary.json").write_text(
            json.dumps({"results": all_res, "meta": meta}, indent=2)
        )
        print("\n=== MESH & MAINTAINER BENCHMARKS COMPLETE ===", flush=True)
        print("META:", json.dumps(meta, indent=2))
    finally:
        stop_procs([backend])


if __name__ == "__main__":
    main()
