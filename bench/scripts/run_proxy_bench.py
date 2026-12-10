#!/usr/bin/env python3
"""Run end-to-end benchmarks for Exposure (pure single-node) and Exposure (full-featured).

The nginx reference baseline is measured separately; run
`bench/scripts/run_nginx_baseline.py` on demand and it will merge into the same
dashboard automatically.
"""

import json
import subprocess

from bench_common import (
    BACKEND_ADDR,
    DRIVER_BIN,
    EXPOSURE_BIN,
    FULL_ADDR,
    PROXY_RES_DIR,
    PROXY_RUN_DIR,
    PURE_ADDR,
    run_driver,
    sample_rss_kb,
    stop_procs,
    wait_port,
    write_exposure_configs,
)

RES_DIR = PROXY_RES_DIR


def _drv(label, addr, path, method, concurrency, **kwargs):
    return run_driver(label, addr, path, method, concurrency, RES_DIR, **kwargs)


def main() -> None:
    RES_DIR.mkdir(parents=True, exist_ok=True)
    configs = write_exposure_configs(PROXY_RUN_DIR)

    # Start backend
    backend = subprocess.Popen(
        [str(DRIVER_BIN), "--serve-backend", BACKEND_ADDR],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    all_results: dict[str, dict] = {}
    rss_stats: dict[str, int] = {}

    try:
        wait_port(f"http://{BACKEND_ADDR}/fast")
        print(f"[Backend] Ready on {BACKEND_ADDR}", flush=True)

        # ---- 1. EXPOSURE PURE ----
        print("\n=== Target 1: Exposure Pure Single-Node ===", flush=True)
        exp_pure = subprocess.Popen(
            [str(EXPOSURE_BIN), "node", "--config", str(configs["pure"])],
            stdout=open(PROXY_RUN_DIR / "exposure-pure.log", "w"),
            stderr=subprocess.STDOUT,
        )
        try:
            wait_port(f"http://{PURE_ADDR}/fast")
            all_results["pure_onereq"] = _drv("pure_onereq", PURE_ADDR, "/fast", "GET", 1, requests=500, warmup=1)
            all_results["pure_conc64"] = _drv("pure_conc64", PURE_ADDR, "/fast", "GET", 64, duration=8, warmup=2)
            all_results["pure_conc128"] = _drv("pure_conc128", PURE_ADDR, "/fast", "GET", 128, duration=8, warmup=2)
            all_results["pure_block128"] = _drv("pure_block128", PURE_ADDR, "/slow?ms=20", "GET", 128, duration=8, warmup=2)
            all_results["pure_post64"] = _drv("pure_post64", PURE_ADDR, "/post", "POST", 64, duration=8, warmup=2, body_bytes=1024)
            rss_stats["exposure_pure_kb"] = sample_rss_kb(exp_pure.pid)
        finally:
            stop_procs([exp_pure])

        # ---- 2. EXPOSURE FULL (NO ABUSEIPDB) WITH STAGE TIMING ----
        print("\n=== Target 2: Exposure Full-Featured (No AbuseIPDB, Stage Tracing ON) ===", flush=True)
        exp_full = subprocess.Popen(
            [str(EXPOSURE_BIN), "node", "--config", str(configs["full"])],
            stdout=open(PROXY_RUN_DIR / "exposure-full.log", "w"),
            stderr=subprocess.STDOUT,
        )
        try:
            wait_port(f"http://{FULL_ADDR}/fast")
            all_results["full_onereq"] = _drv("full_onereq", FULL_ADDR, "/fast", "GET", 1, requests=500, warmup=1, trace=True)
            all_results["full_conc64"] = _drv("full_conc64", FULL_ADDR, "/fast", "GET", 64, duration=8, warmup=2, trace=True)
            all_results["full_conc128"] = _drv("full_conc128", FULL_ADDR, "/fast", "GET", 128, duration=8, warmup=2, trace=True)
            all_results["full_block128"] = _drv("full_block128", FULL_ADDR, "/slow?ms=20", "GET", 128, duration=8, warmup=2, trace=True)
            all_results["full_post64"] = _drv("full_post64", FULL_ADDR, "/post", "POST", 64, duration=8, warmup=2, trace=True, body_bytes=1024)
            all_results["full_cache64"] = _drv("full_cache64", FULL_ADDR, "/cached", "GET", 64, duration=8, warmup=2, trace=True)
            rss_stats["exposure_full_kb"] = sample_rss_kb(exp_full.pid)
        finally:
            stop_procs([exp_full])

        (RES_DIR / "all_summary.json").write_text(
            json.dumps({"results": all_results, "rss_kb": rss_stats}, indent=2)
        )
        print("\n=== EXPOSURE BENCHMARKS COMPLETE ===", flush=True)
        print("RSS (KB):", rss_stats)
        print("Next (optional): run bench/scripts/run_nginx_baseline.py for the nginx reference.", flush=True)
    finally:
        stop_procs([backend])


if __name__ == "__main__":
    main()
