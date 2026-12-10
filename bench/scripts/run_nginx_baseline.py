#!/usr/bin/env python3
"""Run the nginx reference baseline only, on demand.

This was split out of the Exposure proxy/production suites so the main benchmark
runs no longer require nginx to be installed. It measures nginx as a proxy with
the same scenarios as the Exposure runs and writes:

  bench/results/proxy/nginx_baseline.json   (bench-driver metrics)
  bench/results/prod/nginx_prod.json        (curl streaming/upload metrics)

`build_dashboard.py` merges these files automatically whenever they exist.

Usage:
  python3 bench/scripts/run_nginx_baseline.py             # proxy + prod
  python3 bench/scripts/run_nginx_baseline.py --skip-prod  # proxy only
  python3 bench/scripts/run_nginx_baseline.py --skip-proxy # prod only
"""

import argparse
import json
import shutil
import subprocess
import time

from bench_common import (
    BACKEND_ADDR,
    DRIVER_BIN,
    NGINX_ADDR,
    NODE_BACKEND_JS,
    PROD_RES_DIR,
    PROD_RUN_DIR,
    PROXY_RES_DIR,
    PROXY_RUN_DIR,
    run_driver,
    run_suite_for_target,
    sample_rss_kb,
    stop_procs,
    wait_port,
    write_nginx_config,
)


def nginx_pids(conf_path) -> list[int]:
    try:
        out = subprocess.check_output(["pgrep", "-f", str(conf_path)]).decode().split()
        return [int(p) for p in out]
    except subprocess.CalledProcessError:
        return []


def start_nginx(conf_path) -> None:
    subprocess.run(["nginx", "-c", str(conf_path)], check=True)


def stop_nginx(conf_path) -> None:
    subprocess.run(["nginx", "-c", str(conf_path), "-s", "stop"], stderr=subprocess.DEVNULL)
    time.sleep(0.5)


def run_proxy_phase(conf_path) -> tuple[dict, dict]:
    """Run the bench-driver proxy scenarios against nginx."""
    PROXY_RES_DIR.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}
    rss: dict[str, int] = {}

    backend = subprocess.Popen(
        [str(DRIVER_BIN), "--serve-backend", BACKEND_ADDR],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_port(f"http://{BACKEND_ADDR}/fast")
        print(f"[Backend] Ready on {BACKEND_ADDR}", flush=True)
        start_nginx(conf_path)
        try:
            wait_port(f"http://{NGINX_ADDR}/fast")
            results["nginx_onereq"] = run_driver("nginx_onereq", NGINX_ADDR, "/fast", "GET", 1, PROXY_RES_DIR, requests=500, warmup=1)
            results["nginx_conc64"] = run_driver("nginx_conc64", NGINX_ADDR, "/fast", "GET", 64, PROXY_RES_DIR, duration=8, warmup=2)
            results["nginx_conc128"] = run_driver("nginx_conc128", NGINX_ADDR, "/fast", "GET", 128, PROXY_RES_DIR, duration=8, warmup=2)
            results["nginx_block128"] = run_driver("nginx_block128", NGINX_ADDR, "/slow?ms=20", "GET", 128, PROXY_RES_DIR, duration=8, warmup=2)
            results["nginx_post64"] = run_driver("nginx_post64", NGINX_ADDR, "/post", "POST", 64, PROXY_RES_DIR, duration=8, warmup=2, body_bytes=1024)
            rss["nginx_kb"] = sum(sample_rss_kb(p) for p in nginx_pids(conf_path))
        finally:
            stop_nginx(conf_path)
    finally:
        stop_procs([backend])
    return results, rss


def run_prod_phase(conf_path) -> dict | None:
    """Run the curl-based production scenarios against nginx (requires Node.js)."""
    if shutil.which("node") is None:
        print("[nginx prod] node not found; skipping production scenarios", flush=True)
        return None

    PROD_RUN_DIR.mkdir(parents=True, exist_ok=True)
    PROD_RES_DIR.mkdir(parents=True, exist_ok=True)
    (PROD_RUN_DIR / "backend.js").write_text(NODE_BACKEND_JS)
    upload_file = PROD_RUN_DIR / "upload_1mb.json"
    upload_file.write_bytes(b'{"payload":"' + b"A" * (1024 * 1024 - 14) + b'"}')

    backend = subprocess.Popen(["node", str(PROD_RUN_DIR / "backend.js")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out: dict[str, dict] = {}
    try:
        wait_port(f"http://{BACKEND_ADDR}/ping")
        print(f"[Node Backend] Ready on {BACKEND_ADDR}", flush=True)
        start_nginx(conf_path)
        try:
            wait_port(f"http://{NGINX_ADDR}/ping")
            run_suite_for_target("nginx", f"http://{NGINX_ADDR}", nginx_pids(conf_path), upload_file, out)
        finally:
            stop_nginx(conf_path)
    finally:
        stop_procs([backend])
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the nginx reference baseline (on demand).")
    parser.add_argument("--skip-proxy", action="store_true", help="skip the bench-driver proxy scenarios")
    parser.add_argument("--skip-prod", action="store_true", help="skip the curl production scenarios (needs Node.js)")
    args = parser.parse_args()

    if args.skip_proxy and args.skip_prod:
        parser.error("both --skip-proxy and --skip-prod given; nothing to run")
    if shutil.which("nginx") is None:
        raise SystemExit("nginx not found; install nginx to run the reference baseline")

    conf_path = write_nginx_config(PROXY_RUN_DIR)

    if not args.skip_proxy:
        print("\n=== nginx baseline: proxy scenarios (bench-driver) ===", flush=True)
        results, rss = run_proxy_phase(conf_path)
        (PROXY_RES_DIR / "nginx_baseline.json").write_text(
            json.dumps({"results": results, "rss_kb": rss}, indent=2)
        )
        print("nginx RSS (KB):", rss, flush=True)

    if not args.skip_prod:
        print("\n=== nginx baseline: production scenarios (curl) ===", flush=True)
        prod = run_prod_phase(conf_path)
        if prod is not None:
            (PROD_RES_DIR / "nginx_prod.json").write_text(json.dumps(prod, indent=2))

    print("\n=== NGINX BASELINE COMPLETE ===", flush=True)
    print("Run bench/scripts/build_dashboard.py to merge these results into the report.", flush=True)


if __name__ == "__main__":
    main()
