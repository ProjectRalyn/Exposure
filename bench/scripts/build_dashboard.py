#!/usr/bin/env python3
"""Build a self-contained interactive HTML benchmark dashboard from bench/results/."""

import csv
import json
import os
import platform
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BENCH_DIR = REPO / "bench"
RES_PROXY = BENCH_DIR / "results/proxy"
RES_MESH = BENCH_DIR / "results/mesh"
RES_PROD = BENCH_DIR / "results/prod"
OUT_HTML = BENCH_DIR / "results/dashboard.html"

STAGES = [
    "route_us", "guard_us", "waf_us", "cache_us",
    "mesh_us", "egress_us", "upstream_us", "post_us", "gap_us",
]


def git_short_rev() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=REPO,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "local"


def load_onereq_seq(csv_path: Path, limit: int = 120) -> dict:
    labels: list[str] = []
    stages: dict[str, list[float]] = {k: [] for k in STAGES}
    totals: list[float] = []
    if not csv_path.exists():
        return {"labels": labels, "stages": stages, "total": totals}
    with csv_path.open(newline="", encoding="utf-8") as f:
        for i, row in enumerate(csv.DictReader(f)):
            if i >= limit:
                break
            labels.append(f"#{i + 1}")
            tot = 0.0
            for k in STAGES:
                v = float(row.get(k, 0) or 0)
                stages[k].append(round(v, 2))
                tot += v
            totals.append(round(tot, 2))
    return {"labels": labels, "stages": stages, "total": totals}


def load_pct_profile(csv_path: Path, unit_div: float = 1000.0) -> dict:
    pcts = [10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 92, 94, 95, 96, 97, 98, 99]
    labels = [f"p{p}" for p in pcts]
    stages: dict[str, list[float]] = {k: [] for k in STAGES}
    totals: list[float] = []
    if not csv_path.exists():
        return {"labels": [], "stages": stages, "total": totals}
    rows = []
    with csv_path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            tot = float(row.get("server_total_us", 0) or 0)
            vals = [float(row.get(k, 0) or 0) for k in STAGES]
            rows.append((tot, vals))
    if not rows:
        return {"labels": [], "stages": stages, "total": totals}
    rows.sort(key=lambda x: x[0])
    n = len(rows)
    window = max(1, n // 400)
    for p in pcts:
        idx = min(n - 1, max(0, int(n * p / 100.0)))
        chunk = rows[max(0, idx - window):min(n, idx + window + 1)]
        cnt = len(chunk)
        tot_sum = 0.0
        for si, k in enumerate(STAGES):
            avg = sum(c[1][si] for c in chunk) / cnt / unit_div
            stages[k].append(round(avg, 4))
            tot_sum += avg
        totals.append(round(tot_sum, 4))
    return {"labels": labels, "stages": stages, "total": totals}


def collect_data() -> dict:
    proxy_summary_path = RES_PROXY / "all_summary.json"
    if not proxy_summary_path.exists():
        raise FileNotFoundError(
            f"Missing {proxy_summary_path}. Run bench/scripts/run_proxy_bench.py first."
        )
    proxy_data = json.loads(proxy_summary_path.read_text(encoding="utf-8"))

    # Merge the separately-run nginx baseline, if it exists.
    results = dict(proxy_data.get("results", {}))
    rss_kb = dict(proxy_data.get("rss_kb", {}))
    nginx_path = RES_PROXY / "nginx_baseline.json"
    if nginx_path.exists():
        nginx_data = json.loads(nginx_path.read_text(encoding="utf-8"))
        results.update(nginx_data.get("results", {}))
        rss_kb.update(nginx_data.get("rss_kb", {}))
    has_nginx = "nginx_onereq" in results and "nginx_block128" in results

    mesh_maint = None
    mesh_path = RES_MESH / "mesh_maint_summary.json"
    if mesh_path.exists():
        mesh_raw = json.loads(mesh_path.read_text(encoding="utf-8"))
        mesh_maint = mesh_raw.get("results", mesh_raw)

    prod = None
    prod_path = RES_PROD / "prod_summary.json"
    if prod_path.exists():
        prod = json.loads(prod_path.read_text(encoding="utf-8"))

    return {
        "meta": {
            "commit": git_short_rev(),
            "cpus": os.cpu_count() or 0,
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        },
        "summary": results,
        "rss_kb": rss_kb,
        "has_nginx": has_nginx,
        "mesh_maint": mesh_maint,
        "prod": prod,
        "onereq_seq": load_onereq_seq(RES_PROXY / "full_onereq.csv", 120),
        "conc64_pct": load_pct_profile(RES_PROXY / "full_conc64.csv", 1000.0),
        "post64_pct": load_pct_profile(RES_PROXY / "full_post64.csv", 1000.0),
        "block128_pct": load_pct_profile(RES_PROXY / "full_block128.csv", 1000.0),
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Exposure Benchmark Dashboard</title>
  <script src="https://cdn.tailwindcss.com/3.4.17"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <style>
    body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }
    .tab-active { background-color: #111827; color: #ffffff; }
    .tab-idle { background-color: #f3f4f6; color: #374151; }
    .tab-idle:hover { background-color: #e5e7eb; }
    .toggle-off { background-color: #ffffff; color: #334155; border: 1px solid #cbd5e1; }
    .toggle-off:hover { background-color: #f8fafc; border-color: #94a3b8; }
    .toggle-on { background-color: #2563eb; color: #ffffff; border: 1px solid #1d4ed8; }
    .toggle-on:hover { background-color: #1d4ed8; }
  </style>
</head>
<body class="bg-slate-50 text-slate-900 antialiased">
  <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
    <header class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6">
      <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 id="hdrTitle" class="text-xl sm:text-2xl font-bold tracking-tight text-slate-900">Exposure Benchmark Report</h1>
          <p class="text-sm text-slate-500 mt-1">Interactive vector charts with per-stage timing breakdown and an optional Hide Upstream view.</p>
        </div>
        <div id="envBadges" class="flex flex-wrap gap-2 text-xs font-medium"></div>
      </div>
      <div id="kpiStrip" class="grid grid-cols-2 lg:grid-cols-4 gap-3 mt-5"></div>
    </header>

    <section id="ngSection" class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6">
      <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
        <div>
          <h2 id="ngTitle" class="text-lg font-bold text-slate-900">1. nginx vs Exposure Pure Single-Node</h2>
          <p id="ngSubtitle" class="text-xs text-slate-500 mt-0.5">HTTP/1.1 Keep-Alive with 1 KiB response body (Guard / WAF / Cache disabled)</p>
        </div>
        <div class="inline-flex items-center gap-1.5 bg-slate-100 p-1 rounded-lg self-start">
          <button id="btnScaleLog" class="px-3 py-1.5 text-xs font-medium rounded-md tab-active transition">Latency: Log</button>
          <button id="btnScaleLin" class="px-3 py-1.5 text-xs font-medium rounded-md tab-idle transition">Latency: Linear</button>
        </div>
      </div>
      <div id="ngCharts" class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div>
          <div class="text-sm font-semibold text-slate-700 mb-2">Throughput (RPS)</div>
          <div class="relative h-80"><canvas id="chartNgVsPureRps"></canvas></div>
        </div>
        <div>
          <div class="text-sm font-semibold text-slate-700 mb-2">Client Latency (p50 / p99, ms)</div>
          <div class="relative h-80"><canvas id="chartNgVsPureLat"></canvas></div>
        </div>
      </div>
    </section>

    <section id="stageSection" class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6">
      <div class="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3 mb-4">
        <div>
          <h2 class="text-lg font-bold text-slate-900">2. Exposure Full-Featured Per-Stage Latency Breakdown</h2>
          <p id="stackedSubtitle" class="text-xs text-slate-500 mt-0.5"></p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <div class="flex flex-wrap gap-1.5" id="stackedTabs">
            <button data-scene="onereq" class="px-3 py-1.5 text-xs font-medium rounded-lg tab-active transition">OneReq (c=1)</button>
            <button data-scene="conc64" class="px-3 py-1.5 text-xs font-medium rounded-lg tab-idle transition">GET (c=64)</button>
            <button data-scene="post64" class="px-3 py-1.5 text-xs font-medium rounded-lg tab-idle transition">POST 1KB + WAF (c=64)</button>
            <button data-scene="block128" class="px-3 py-1.5 text-xs font-medium rounded-lg tab-idle transition">20ms Slow Backend (c=128)</button>
          </div>
          <button id="btnToggleUpstream" type="button" aria-pressed="false" class="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg toggle-off transition">
            <span id="upstreamDot" class="w-2 h-2 rounded-full bg-blue-500"></span>
            <span id="upstreamBtnText">Hide Upstream</span>
          </button>
        </div>
      </div>
      <div id="stageChartWrap" class="relative h-96"><canvas id="chartStacked"></canvas></div>
      <div id="stageUnavailable" class="hidden rounded-xl bg-amber-50 border border-amber-200 text-amber-900 p-4 text-sm"></div>
      <div id="stagePills" class="grid grid-cols-3 sm:grid-cols-5 lg:grid-cols-9 gap-2 mt-4"></div>
    </section>

    <section class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6">
      <h2 class="text-lg font-bold text-slate-900 mb-1">3. Microsecond Stage Detail &amp; Three-Way Throughput</h2>
      <p id="moduleDetailSubtitle" class="text-xs text-slate-500 mb-4"></p>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div id="stageDetailWrap">
          <div class="text-sm font-semibold text-slate-700 mb-2">Stage p50 Latency (µs)</div>
          <div id="stageDetailChart" class="relative h-80"><canvas id="chartModuleDetail"></canvas></div>
          <div id="stageDetailUnavailable" class="hidden rounded-xl bg-amber-50 border border-amber-200 text-amber-900 p-4 text-sm"></div>
        </div>
        <div>
          <div class="text-sm font-semibold text-slate-700 mb-2">Three-Way Throughput &amp; RSS</div>
          <div class="relative h-80"><canvas id="chartThreeWay"></canvas></div>
        </div>
      </div>
    </section>

    <section id="meshSection" class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6 hidden">
      <h2 class="text-lg font-bold text-slate-900 mb-1">4. Cross-Process Multi-Hop Encrypted Mesh &amp; Maintainer Logging</h2>
      <p class="text-xs text-slate-500 mb-4">Noise XX + Yamux + ML-DSA-65 across separate OS processes</p>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div>
          <div class="text-sm font-semibold text-slate-700 mb-2">Throughput (c=64, RPS)</div>
          <div class="relative h-72"><canvas id="chartMeshRps"></canvas></div>
        </div>
        <div>
          <div class="text-sm font-semibold text-slate-700 mb-2">OneReq Latency (µs)</div>
          <div class="relative h-72"><canvas id="chartMeshLat"></canvas></div>
        </div>
      </div>
    </section>

    <section class="bg-white rounded-2xl border border-slate-200 shadow-sm p-5 sm:p-6 overflow-x-auto">
      <h2 class="text-lg font-bold text-slate-900 mb-3">Summary Table</h2>
      <table class="min-w-full text-xs text-left border-collapse">
        <thead>
          <tr class="border-b border-slate-200 text-slate-500 bg-slate-50">
            <th class="py-2.5 px-3 font-semibold">Scenario</th>
            <th class="py-2.5 px-3 font-semibold text-right">Concurrency</th>
            <th class="py-2.5 px-3 font-semibold text-right">RPS</th>
            <th class="py-2.5 px-3 font-semibold text-right">p50</th>
            <th class="py-2.5 px-3 font-semibold text-right">p95</th>
            <th class="py-2.5 px-3 font-semibold text-right">p99</th>
            <th class="py-2.5 px-3 font-semibold text-right">Errors</th>
          </tr>
        </thead>
        <tbody id="summaryTableBody" class="divide-y divide-slate-100"></tbody>
      </table>
    </section>
  </div>

  <script>
    const DATA = __DATA_JSON__;
    const R = DATA.summary;
    const RSS = DATA.rss_kb || {};
    const META = DATA.meta || {};
    const HAS_NG = !!DATA.has_nginx;
    const STAGES_OK = !!(R.full_onereq && R.full_onereq.stages && R.full_onereq.stages.server_total);

    document.getElementById("hdrTitle").textContent = `Exposure Benchmark Report (commit ${META.commit || "local"})`;
    document.getElementById("envBadges").innerHTML = [
      `${META.cpus || "?"} vCPU`,
      META.platform || "Linux",
      `Exposure ${META.commit || "local"}`,
    ].map(t => `<span class="px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 border border-slate-200">${t}</span>`).join("");

    const rebuildHint = `<code class="bg-slate-100 px-1 rounded">cargo build --release -p exposure-cli --features exposure-node/bench-timing</code>`;

    // Section 1 is always visible; nginx is just an optional extra series.
    if (HAS_NG) {
      document.getElementById("ngTitle").textContent = "1. Throughput & Client Latency: nginx vs Exposure";
      document.getElementById("ngSubtitle").textContent = "HTTP/1.1 Keep-Alive, 1 KiB response body (nginx fair proxy vs Exposure Pure/Full)";
    } else {
      document.getElementById("ngTitle").textContent = "1. Throughput & Client Latency: Exposure Pure vs Full";
      document.getElementById("ngSubtitle").textContent = "No nginx baseline found — run bench/scripts/run_nginx_baseline.py to add nginx to this comparison";
    }

    // Sections 2/3 stay visible; explain inline where stage timing is missing.
    if (!STAGES_OK) {
      document.getElementById("stageChartWrap").classList.add("hidden");
      document.getElementById("stagePills").classList.add("hidden");
      document.getElementById("stackedTabs").classList.add("hidden");
      document.getElementById("btnToggleUpstream").classList.add("hidden");
      document.getElementById("stackedSubtitle").textContent = "Per-stage timing unavailable (this build has no instrumentation)";
      const su = document.getElementById("stageUnavailable");
      su.classList.remove("hidden");
      su.innerHTML = `<strong>Per-stage timing unavailable.</strong> This Exposure binary was built without instrumentation, so the per-stage breakdown cannot be shown. Rebuild with ${rebuildHint}, then rerun the benchmark.`;

      document.getElementById("stageDetailChart").classList.add("hidden");
      document.getElementById("moduleDetailSubtitle").textContent = "Stage detail unavailable; the throughput/RSS chart is still shown.";
      const du = document.getElementById("stageDetailUnavailable");
      du.classList.remove("hidden");
      du.innerHTML = `Stage detail needs per-stage timing. Rebuild with ${rebuildHint} to populate this chart.`;
    }

    const ngBlock = HAS_NG && R.nginx_block128 ? R.nginx_block128.rps : 0;
    const pureBlockPct = (HAS_NG && ngBlock && R.pure_block128) ? (R.pure_block128.rps / ngBlock * 100).toFixed(1) : "-";
    const fullBlockPct = (HAS_NG && ngBlock && R.full_block128) ? (R.full_block128.rps / ngBlock * 100).toFixed(1) : "-";
    const pureBlockSuffix = HAS_NG ? `(${pureBlockPct}% of nginx)` : "";
    const fullBlockSuffix = HAS_NG ? `(${fullBlockPct}%)` : "";
    const onereqVsNg = HAS_NG
      ? `<span class="text-xs font-normal text-slate-500">vs nginx ${(R.nginx_onereq.client_latency.p50_us/1000).toFixed(3)} ms</span>`
      : "";
    document.getElementById("kpiStrip").innerHTML = `
      <div class="rounded-xl bg-slate-50 border border-slate-200 p-3.5">
        <div class="text-xs text-slate-500">OneReq Latency (p50)</div>
        <div class="text-lg font-bold text-slate-900 mt-1">${(R.pure_onereq.client_latency.p50_us/1000).toFixed(3)} ms ${onereqVsNg}</div>
        <div class="text-xs text-slate-500 mt-0.5">Pure ${Math.round(R.pure_onereq.rps).toLocaleString()} RPS · Full ${(R.full_onereq.client_latency.p50_us/1000).toFixed(3)} ms</div>
      </div>
      <div class="rounded-xl bg-slate-50 border border-slate-200 p-3.5">
        <div class="text-xs text-slate-500">20ms Slow Upstream (c=128)</div>
        <div class="text-lg font-bold text-emerald-700 mt-1">${Math.round(R.pure_block128.rps).toLocaleString()} RPS <span class="text-xs font-normal text-slate-500">${pureBlockSuffix}</span></div>
        <div class="text-xs text-slate-500 mt-0.5">Full ${Math.round(R.full_block128.rps).toLocaleString()} RPS ${fullBlockSuffix}</div>
      </div>
      <div class="rounded-xl bg-amber-50 border border-amber-200 p-3.5">
        <div class="text-xs text-amber-800 font-medium">POST 1KB + WAF Body (c=64)</div>
        <div class="text-lg font-bold text-amber-900 mt-1">${Math.round(R.full_post64.rps).toLocaleString()} RPS ${STAGES_OK ? `<span class="text-xs font-normal text-amber-700">(WAF p50 ${R.full_post64.stages.waf.p50_us} µs)</span>` : `<span class="text-xs font-normal text-amber-700">(stage timing off)</span>`}</div>
        <div class="text-xs text-amber-800 mt-0.5">WAF p99: ${STAGES_OK ? `${R.full_post64.stages.waf.p99_us} µs` : "n/a"}</div>
      </div>
      <div class="rounded-xl bg-emerald-50 border border-emerald-200 p-3.5">
        <div class="text-xs text-emerald-800 font-medium">EdgeCache Hit (c=64)</div>
        <div class="text-lg font-bold text-emerald-900 mt-1">${Math.round(R.full_cache64.rps).toLocaleString()} RPS ${STAGES_OK ? `<span class="text-xs font-normal text-emerald-700">(server p50 ${R.full_cache64.stages.server_total.p50_us} µs)</span>` : `<span class="text-xs font-normal text-emerald-700">(stage timing off)</span>`}</div>
        <div class="text-xs text-emerald-800 mt-0.5">Full GET c=64: ${Math.round(R.full_conc64.rps).toLocaleString()} RPS</div>
      </div>`;

    const STAGE_META = [
      { key: "route_us",    short: "route",    label: "Route",    color: "#6366F1" },
      { key: "guard_us",    short: "guard",    label: "Guard",    color: "#EC4899" },
      { key: "waf_us",      short: "waf",      label: "WAF",      color: "#EF4444" },
      { key: "cache_us",    short: "cache",    label: "Cache",    color: "#14B8A6" },
      { key: "mesh_us",     short: "mesh",     label: "Mesh",     color: "#F59E0B" },
      { key: "egress_us",   short: "egress",   label: "Egress",   color: "#8B5CF6" },
      { key: "upstream_us", short: "upstream", label: "Upstream", color: "#3B82F6" },
      { key: "post_us",     short: "post",     label: "Post",     color: "#10B981" },
      { key: "gap_us",      short: "gap",      label: "Gap",      color: "#94A3B8" },
    ];

    const DIMS = [
      { label: "OneReq (c=1)", ng: "nginx_onereq", pu: "pure_onereq", fu: "full_onereq" },
      { label: "GET (c=64)", ng: "nginx_conc64", pu: "pure_conc64", fu: "full_conc64" },
      { label: "GET (c=128)", ng: "nginx_conc128", pu: "pure_conc128", fu: "full_conc128" },
      { label: "POST 1KB (c=64)", ng: "nginx_post64", pu: "pure_post64", fu: "full_post64" },
      { label: "Slow 20ms (c=128)", ng: "nginx_block128", pu: "pure_block128", fu: "full_block128" },
    ];

    const rpsDatasets = [];
    const latDatasets = [];
    if (HAS_NG) {
      rpsDatasets.push({ label: `nginx (${((RSS.nginx_kb||0)/1024).toFixed(1)} MB)`, data: DIMS.map(d => Math.round(R[d.ng].rps)), backgroundColor: "#2563EB", borderRadius: 6 });
      latDatasets.push(
        { label: "nginx p50", data: DIMS.map(d => +(R[d.ng].client_latency.p50_us/1000).toFixed(3)), backgroundColor: "#60A5FA", borderRadius: 4 },
        { label: "nginx p99", data: DIMS.map(d => +(R[d.ng].client_latency.p99_us/1000).toFixed(3)), backgroundColor: "#1D4ED8", borderRadius: 4 },
      );
    }
    rpsDatasets.push(
      { label: `Exposure Pure (${((RSS.exposure_pure_kb||0)/1024).toFixed(1)} MB)`, data: DIMS.map(d => Math.round(R[d.pu].rps)), backgroundColor: "#F97316", borderRadius: 6 },
      { label: `Exposure Full (${((RSS.exposure_full_kb||0)/1024).toFixed(1)} MB)`, data: DIMS.map(d => Math.round(R[d.fu].rps)), backgroundColor: "#10B981", borderRadius: 6 },
    );
    latDatasets.push(
      { label: "Exposure Pure p50", data: DIMS.map(d => +(R[d.pu].client_latency.p50_us/1000).toFixed(3)), backgroundColor: "#FDBA74", borderRadius: 4 },
      { label: "Exposure Pure p99", data: DIMS.map(d => +(R[d.pu].client_latency.p99_us/1000).toFixed(3)), backgroundColor: "#EA580C", borderRadius: 4 },
      { label: "Exposure Full p50", data: DIMS.map(d => +(R[d.fu].client_latency.p50_us/1000).toFixed(3)), backgroundColor: "#6EE7B7", borderRadius: 4 },
      { label: "Exposure Full p99", data: DIMS.map(d => +(R[d.fu].client_latency.p99_us/1000).toFixed(3)), backgroundColor: "#059669", borderRadius: 4 },
    );

    new Chart(document.getElementById("chartNgVsPureRps"), {
      type: "bar",
      data: { labels: DIMS.map(d => d.label), datasets: rpsDatasets },
      options: { responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false }, scales: { y: { beginAtZero: true } } }
    });

    const latChart = new Chart(document.getElementById("chartNgVsPureLat"), {
      type: "bar",
      data: { labels: DIMS.map(d => d.label), datasets: latDatasets },
      options: {
        responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
        scales: { y: { type: "logarithmic", min: 0.02, title: { display: true, text: "Latency (ms)" } } }
      }
    });
    function setLatScale(isLog) {
      latChart.options.scales.y.type = isLog ? "logarithmic" : "linear";
      latChart.options.scales.y.min = isLog ? 0.02 : 0;
      latChart.update();
      document.getElementById("btnScaleLog").className = `px-3 py-1.5 text-xs font-medium rounded-md transition ${isLog ? "tab-active" : "tab-idle"}`;
      document.getElementById("btnScaleLin").className = `px-3 py-1.5 text-xs font-medium rounded-md transition ${!isLog ? "tab-active" : "tab-idle"}`;
    }
    document.getElementById("btnScaleLog").addEventListener("click", () => setLatScale(true));
    document.getElementById("btnScaleLin").addEventListener("click", () => setLatScale(false));

    const SCENES = {
      onereq:   { title: "OneReq sequential requests (c=1)", unit: "µs", xTitle: "Request #", src: DATA.onereq_seq, sumKey: "full_onereq" },
      conc64:   { title: "GET concurrency (c=64) percentile breakdown", unit: "ms", xTitle: "Percentile", src: DATA.conc64_pct, sumKey: "full_conc64" },
      post64:   { title: "POST 1KB + WAF body scan (c=64)", unit: "ms", xTitle: "Percentile", src: DATA.post64_pct, sumKey: "full_post64" },
      block128: { title: "20ms slow upstream (c=128)", unit: "ms", xTitle: "Percentile", src: DATA.block128_pct, sumKey: "full_block128" },
    };

    let currentScene = "onereq";
    let hideUpstream = false;
    let stackedChart = null;
    let moduleDetailChart = null;

    function renderStacked(sceneKey) {
      if (!STAGES_OK) return;
      currentScene = sceneKey;
      const sc = SCENES[sceneKey];
      const activeStages = hideUpstream ? STAGE_META.filter(m => m.key !== "upstream_us") : STAGE_META;
      const displayInUs = hideUpstream && sc.unit === "ms";
      const mult = displayInUs ? 1000 : 1;
      const unit = displayInUs ? "µs" : sc.unit;

      document.getElementById("stackedSubtitle").textContent =
        `${sc.title} (${unit})` + (hideUpstream ? " — Upstream hidden (Exposure internal pipeline only)" : "");

      const datasets = activeStages.map(m => ({
        label: m.label,
        data: (sc.src.stages[m.key] || []).map(v => +(v * mult).toFixed(unit === "µs" ? 1 : 4)),
        backgroundColor: m.color + "CC", borderColor: m.color, borderWidth: 1.2,
        fill: true, pointRadius: 0, pointHoverRadius: 4, tension: 0.15, stack: "latency",
      }));
      const rowTotals = (sc.src.labels || []).map((_, idx) =>
        activeStages.reduce((acc, m) => acc + ((sc.src.stages[m.key] || [])[idx] || 0) * mult, 0)
      );

      if (stackedChart) stackedChart.destroy();
      stackedChart = new Chart(document.getElementById("chartStacked"), {
        type: "line",
        data: { labels: sc.src.labels || [], datasets },
        options: {
          responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
          plugins: {
            tooltip: {
              callbacks: {
                label: (ctx) => {
                  const tot = rowTotals[ctx.dataIndex] || 1;
                  const v = ctx.parsed.y;
                  const fmt = unit === "µs" ? `${v.toFixed(1)} µs` : `${v.toFixed(3)} ms`;
                  return `${ctx.dataset.label}: ${fmt} (${(v/tot*100).toFixed(1)}%)`;
                },
                footer: (items) => {
                  const tot = rowTotals[items[0].dataIndex] || 0;
                  return `${hideUpstream ? "Internal pipeline" : "Server total"}: ${unit === "µs" ? tot.toFixed(1) + " µs" : tot.toFixed(3) + " ms"}`;
                }
              }
            }
          },
          scales: {
            x: { title: { display: true, text: sc.xTitle }, ticks: { maxTicksLimit: 14 } },
            y: { stacked: true, beginAtZero: true, title: { display: true, text: `Stacked Latency (${unit})` } }
          }
        }
      });

      const stObj = R[sc.sumKey].stages || {};
      const denom = hideUpstream
        ? Math.max(1, activeStages.reduce((a, m) => a + ((stObj[m.short] || {}).p50_us || 0), 0))
        : ((stObj.server_total || {}).p50_us || 1);
      document.getElementById("stagePills").innerHTML = STAGE_META.map(m => {
        const hid = hideUpstream && m.key === "upstream_us";
        const p50 = (stObj[m.short] || {}).p50_us || 0;
        const p99 = (stObj[m.short] || {}).p99_us || 0;
        const fmt = v => v >= 1000 ? `${(v/1000).toFixed(2)} ms` : `${v} µs`;
        return `<div class="rounded-lg border px-2.5 py-2 ${hid ? "border-dashed border-slate-300 bg-slate-100/70 opacity-45" : "border-slate-200 bg-slate-50"}">
          <div class="flex items-center gap-1.5 text-[11px] font-medium text-slate-600"><span class="w-2 h-2 rounded-full" style="background:${m.color}"></span>${m.label}</div>
          <div class="text-xs font-bold text-slate-900 mt-1">${fmt(p50)} <span class="text-[10px] font-normal text-slate-500">(${hid ? "hidden" : (p50/denom*100).toFixed(1) + "%"})</span></div>
          <div class="text-[10px] text-slate-400">p99: ${fmt(p99)}</div>
        </div>`;
      }).join("");
    }

    const ALL_MODS = [
      { key: "route", label: "Route" }, { key: "guard", label: "Guard" },
      { key: "waf", label: "WAF" }, { key: "cache", label: "Cache" },
      { key: "mesh", label: "Mesh" }, { key: "egress", label: "Egress" },
      { key: "upstream", label: "Upstream" }, { key: "post", label: "Post" },
    ];
    function renderModuleDetail() {
      if (!STAGES_OK) return;
      const mods = hideUpstream ? ALL_MODS.filter(m => m.key !== "upstream") : ALL_MODS;
      const keys = mods.map(m => m.key);
      document.getElementById("moduleDetailSubtitle").textContent = hideUpstream
        ? "Upstream hidden — linear microsecond scale for internal proxy stages."
        : "Logarithmic scale comparing microsecond internal stages with upstream latency.";
      if (moduleDetailChart) moduleDetailChart.destroy();
      moduleDetailChart = new Chart(document.getElementById("chartModuleDetail"), {
        type: "bar",
        data: {
          labels: mods.map(m => m.label),
          datasets: [
            { label: "OneReq (c=1)", data: keys.map(k => Math.max(0.5, R.full_onereq.stages[k].p50_us)), backgroundColor: "#3B82F6", borderRadius: 4 },
            { label: "GET (c=64)", data: keys.map(k => Math.max(0.5, R.full_conc64.stages[k].p50_us)), backgroundColor: "#F59E0B", borderRadius: 4 },
            { label: "POST+WAF (c=64)", data: keys.map(k => Math.max(0.5, R.full_post64.stages[k].p50_us)), backgroundColor: "#EF4444", borderRadius: 4 },
            { label: "CacheHit (c=64)", data: keys.map(k => R.full_cache64.stages[k].p50_us || null), backgroundColor: "#10B981", borderRadius: 4 },
          ]
        },
        options: {
          responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
          scales: { y: { type: hideUpstream ? "linear" : "logarithmic", min: hideUpstream ? 0 : 0.5 } }
        }
      });
    }

    document.getElementById("btnToggleUpstream").addEventListener("click", () => {
      hideUpstream = !hideUpstream;
      const btn = document.getElementById("btnToggleUpstream");
      btn.setAttribute("aria-pressed", String(hideUpstream));
      btn.className = `inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg transition ${hideUpstream ? "toggle-on" : "toggle-off"}`;
      document.getElementById("upstreamDot").className = `w-2 h-2 rounded-full ${hideUpstream ? "bg-amber-300" : "bg-blue-500"}`;
      document.getElementById("upstreamBtnText").textContent = hideUpstream ? "Upstream Hidden (Restore)" : "Hide Upstream";
      renderStacked(currentScene);
      renderModuleDetail();
    });

    document.getElementById("stackedTabs").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-scene]");
      if (!btn) return;
      document.querySelectorAll("#stackedTabs button").forEach(b => {
        b.className = `px-3 py-1.5 text-xs font-medium rounded-lg transition ${b === btn ? "tab-active" : "tab-idle"}`;
      });
      renderStacked(btn.dataset.scene);
    });
    renderStacked("onereq");
    renderModuleDetail();

    const threeWayDatasets = [
      { label: `Exposure Pure (${((RSS.exposure_pure_kb||0)/1024).toFixed(1)} MB)`, data: [...DIMS.map(d => Math.round(R[d.pu].rps)), null], backgroundColor: "#F97316", borderRadius: 5 },
      { label: `Exposure Full (${((RSS.exposure_full_kb||0)/1024).toFixed(1)} MB)`, data: [...DIMS.map(d => Math.round(R[d.fu].rps)), Math.round(R.full_cache64.rps)], backgroundColor: "#10B981", borderRadius: 5 },
    ];
    if (HAS_NG) {
      threeWayDatasets.unshift({ label: `nginx (${((RSS.nginx_kb||0)/1024).toFixed(1)} MB)`, data: [...DIMS.map(d => Math.round(R[d.ng].rps)), null], backgroundColor: "#2563EB", borderRadius: 5 });
    }
    new Chart(document.getElementById("chartThreeWay"), {
      type: "bar",
      data: {
        labels: [...DIMS.map(d => d.label), "CacheHit (c=64)"],
        datasets: threeWayDatasets
      },
      options: { responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false }, scales: { y: { beginAtZero: true } } }
    });

    const M = DATA.mesh_maint;
    if (M && M.t2net_conc64) {
      document.getElementById("meshSection").classList.remove("hidden");
      const meshLabels = ["Local I+E", "0-Hop Mesh", "1-Hop Relay", "2-Hop Relay", "Local Full", "Full + Maintainer"];
      new Chart(document.getElementById("chartMeshRps"), {
        type: "bar",
        data: {
          labels: meshLabels,
          datasets: [{ label: "RPS (c=64)", data: [
            Math.round(R.pure_conc64.rps), Math.round(M.t2net_conc64.rps),
            Math.round(M.t3_1hop_conc64.rps), Math.round(M.t4_2hop_conc64.rps),
            Math.round(R.full_conc64.rps), Math.round(M.maint_conc64.rps),
          ], backgroundColor: ["#EA580C", "#3B82F6", "#6366F1", "#8B5CF6", "#10B981", "#0D9488"], borderRadius: 6 }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true } } }
      });
      new Chart(document.getElementById("chartMeshLat"), {
        type: "bar",
        data: {
          labels: meshLabels,
          datasets: [
            { label: "p50 (µs)", data: [R.pure_onereq.client_latency.p50_us, M.t2net_onereq.client_latency.p50_us, M.t3_1hop_onereq.client_latency.p50_us, M.t4_2hop_onereq.client_latency.p50_us, R.full_onereq.client_latency.p50_us, M.maint_onereq.client_latency.p50_us], backgroundColor: "#F59E0B", borderRadius: 5 },
            { label: "p99 (µs)", data: [R.pure_onereq.client_latency.p99_us, M.t2net_onereq.client_latency.p99_us, M.t3_1hop_onereq.client_latency.p99_us, M.t4_2hop_onereq.client_latency.p99_us, R.full_onereq.client_latency.p99_us, M.maint_onereq.client_latency.p99_us], backgroundColor: "#DC2626", borderRadius: 5 },
          ]
        },
        options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true } } }
      });
    }

    document.getElementById("summaryTableBody").innerHTML = Object.entries(R).map(([k, d]) => {
      const cl = d.client_latency;
      return `<tr class="hover:bg-slate-50">
        <td class="py-2 px-3 font-medium text-slate-800">${k}</td>
        <td class="py-2 px-3 text-right font-mono">${d.concurrency}</td>
        <td class="py-2 px-3 text-right font-mono font-semibold">${Math.round(d.rps).toLocaleString()}</td>
        <td class="py-2 px-3 text-right font-mono">${(cl.p50_us/1000).toFixed(3)} ms</td>
        <td class="py-2 px-3 text-right font-mono">${(cl.p95_us/1000).toFixed(3)} ms</td>
        <td class="py-2 px-3 text-right font-mono">${(cl.p99_us/1000).toFixed(3)} ms</td>
        <td class="py-2 px-3 text-right font-mono text-emerald-700">${d.errors}</td>
      </tr>`;
    }).join("");
  </script>
</body>
</html>
"""


def main() -> None:
    data = collect_data()
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(
        HTML_TEMPLATE.replace("__DATA_JSON__", json.dumps(data)),
        encoding="utf-8",
    )
    print(f"Wrote {OUT_HTML} ({OUT_HTML.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
