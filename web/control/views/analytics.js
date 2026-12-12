import { createLatestRequestGate } from "../request-generation.js";
// Analytics & Unified Logging (Access URL Explorer, Evilpot & Bans, Visitors & Fingerprints, Alerts, Audit) Views
import {
  formatBytes,
  formatCompact,
  formatDateTime,
  formatMinute,
  formatTimeOnly,
  getBrowserTimeZoneLabel,
  getDisplayTimeZone,
  renderAreaLineChart,
  renderBarList,
  renderDonutChart,
  renderGuardFunnel,
  setDisplayTimeZone,
  themeColors,
  TIMEZONE_OPTIONS,
} from "../charts.js";
import { t } from "../i18n.js";
import { abuseReportState, defaultBanReason, openBanIpDialog } from "../banip.js";
import {
  createViewShell,
  el,
  esc,
  openDrawer,
  openModal,
  patchAttr,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  renderKpiCard,
  showToast,
  syncInputValue,
} from "../ui.js";
import {
  actionPillCls,
  collapseConsecutiveLogs,
  computeHopLatencyBreakdown,
  flattenDisplayRows,
  groupLogsByClientBurst,
  isProblematicLog,
} from "../log-grouping.js";

/** Human-readable meaning of each edge-cache status shown in the access log. */
function cacheStatusHint(status) {
  switch (status) {
    case "HIT":
      return "Served from edge RAM cache (no origin request)";
    case "MISS":
      return "Fetched from origin and stored in the edge cache";
    case "REVALIDATED":
      return "Origin confirmed 304 Not Modified; body served from cache (freshness renewed)";
    case "STALE":
      return "Origin failed/timed out; the previously cached copy was served";
    case "BYPASS":
      return "Edge cache evaluated but this request/response was not cacheable";
    case "OFF":
      return "Edge cache is not enabled for this rule (no cache header emitted)";
    default:
      return "";
  }
}

function downloadJson(filename, payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function syncSelectOptions(selectEl, options, selectedVal) {
  if (!selectEl) return;
  const sig = JSON.stringify(options);
  if (selectEl.dataset.optSig !== sig && document.activeElement !== selectEl) {
    selectEl.dataset.optSig = sig;
    selectEl.innerHTML = options
      .map(([v, lbl]) => `<option value="${esc(v)}">${esc(lbl)}</option>`)
      .join("");
  }
  syncInputValue(selectEl, selectedVal ?? "");
}

function renderPaginationShell(prefix, limits = [25, 50, 100]) {
  return `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-top:12px;">
      <div id="${prefix}-pg-info" class="muted-sm"></div>
      <div class="btn-row">
        <label class="filter-inline">
          <span>${esc(t("Per page"))}</span>
          <select id="${prefix}-pg-limit" class="select-sm">
            ${limits.map((v) => `<option value="${v}"${v === 50 ? " selected" : ""}>${v}</option>`).join("")}
          </select>
        </label>
        <button type="button" id="${prefix}-pg-first" class="btn sm">&laquo;</button>
        <button type="button" id="${prefix}-pg-prev" class="btn sm">&lsaquo;</button>
        <span id="${prefix}-pg-page" class="muted-sm"></span>
        <button type="button" id="${prefix}-pg-next" class="btn sm">&rsaquo;</button>
        <button type="button" id="${prefix}-pg-last" class="btn sm">&raquo;</button>
      </div>
    </div>`;
}

function wirePaginationShell(prefix, getState, getTotal, onChange, getHasMore = null) {
  el(`${prefix}-pg-limit`)?.addEventListener("change", (ev) => {
    const st = getState();
    st.limit = Number(ev.target.value) || 50;
    st.offset = 0;
    onChange({ paginate: true });
  });
  el(`${prefix}-pg-first`)?.addEventListener("click", () => {
    const st = getState();
    st.offset = 0;
    onChange({ paginate: true });
  });
  el(`${prefix}-pg-prev`)?.addEventListener("click", () => {
    const st = getState();
    const lim = Math.max(1, Number(st.limit) || 50);
    st.offset = Math.max(0, (st.offset || 0) - lim);
    onChange({ paginate: true });
  });
  el(`${prefix}-pg-next`)?.addEventListener("click", () => {
    const st = getState();
    const lim = Math.max(1, Number(st.limit) || 50);
    const tot = Math.max(0, Number(getTotal()) || 0);
    if (getHasMore?.() || (st.offset || 0) + lim < tot) {
      st.offset = (st.offset || 0) + lim;
      onChange({ paginate: true });
    }
  });
  el(`${prefix}-pg-last`)?.addEventListener("click", () => {
    const st = getState();
    const lim = Math.max(1, Number(st.limit) || 50);
    const tot = Math.max(0, Number(getTotal()) || 0);
    if (getHasMore?.()) return;
    st.offset = Math.max(0, (Math.max(1, Math.ceil(tot / lim)) - 1) * lim);
    onChange({ paginate: true });
  });
}

function updatePaginationBar(prefix, { total, offset, limit, hasMore = false }) {
  const tot = Math.max(0, Number(total) || 0);
  const lim = Math.max(1, Number(limit) || 50);
  const off = Math.max(0, Number(offset) || 0);
  const page = Math.floor(off / lim) + 1;
  const totalPages = hasMore
    ? Math.max(page + 1, Math.ceil(tot / lim))
    : Math.max(1, Math.ceil(tot / lim));
  const start = tot === 0 ? 0 : Math.min(tot, off + 1);
  const end = Math.min(tot, off + lim);
  const atStart = off <= 0;
  const atEnd = !hasMore && off + lim >= tot;
  const totDisp = hasMore ? `${tot}+` : tot;

  patchText(el(`${prefix}-pg-info`), t("Showing {start}–{end} of {total}", { start, end, total: totDisp }));
  patchText(el(`${prefix}-pg-page`), t("Page {page} / {pages}", { page, pages: hasMore ? `${totalPages}+` : totalPages }));
  syncInputValue(el(`${prefix}-pg-limit`), String(lim));
  patchAttr(el(`${prefix}-pg-first`), "disabled", atStart ? "disabled" : null);
  patchAttr(el(`${prefix}-pg-prev`), "disabled", atStart ? "disabled" : null);
  patchAttr(el(`${prefix}-pg-next`), "disabled", atEnd ? "disabled" : null);
  patchAttr(el(`${prefix}-pg-last`), "disabled", atEnd || hasMore ? "disabled" : null);
}

const LOG_SUB_TABS = ["access", "evilpot", "visitors", "alerts", "audit"];

const EXACT_LOG_ACTIONS = [
  "allow",
  "abuse_block",
  "abuse_challenge",
  "abuse_evilpot",
  "abuse_monitor",
  "waf_block",
  "waf_monitor",
  "evilpot",
  "evilpot_canary",
  "autoban",
  "guard_reject",
  "rate_limit",
  "challenge",
  "challenge_pass",
  "geo_block",
  "geo_challenge",
  "geo_evilpot",
  "cache_hit",
  "cache_stale",
  "exempt",
  "unmatched",
  "upstream_error",
  "config_error",
];

const LOG_TOP_PATHS_OPEN_KEY = "exposure_log_top_paths_open";
const LOG_COLLAPSE_CONSECUTIVE_KEY = "exposure_log_collapse_consecutive";
const LOG_GROUP_MODE_KEY = "exposure_log_group_mode";
const LOG_GROUP_MODES = ["raw", "identical", "client"];
const CARET_SVG = `<svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M5.2 3.1L12.1 8l-6.9 4.9z"/></svg>`;

function readBoolPref(key, fallback) {
  try {
    const v = localStorage.getItem(key);
    if (v === "1" || v === "true") return true;
    if (v === "0" || v === "false") return false;
  } catch {}
  return fallback;
}

function writeBoolPref(key, val) {
  try {
    localStorage.setItem(key, val ? "1" : "0");
  } catch {}
}

function readLogGroupMode() {
  try {
    const v = localStorage.getItem(LOG_GROUP_MODE_KEY);
    if (LOG_GROUP_MODES.includes(v)) return v;
  } catch {}
  return readBoolPref(LOG_COLLAPSE_CONSECUTIVE_KEY, true) ? "client" : "raw";
}

function writeLogGroupMode(mode) {
  const next = LOG_GROUP_MODES.includes(mode) ? mode : "client";
  try {
    localStorage.setItem(LOG_GROUP_MODE_KEY, next);
  } catch {}
  writeBoolPref(LOG_COLLAPSE_CONSECUTIVE_KEY, next !== "raw");
}

export function createAnalyticsViews({ api, store, navigate, getTimeRangeParams }) {
  const latestRequest = createLatestRequestGate();
  let obsHeroMetric = "requests";
  let obsNode = "all";
  let obsSvc = "all";
  let obsLastRange = null;
  let bucketPageState = { offset: 0, limit: 50 };

  function applyGlobalTimeRange(qs) {
    if (typeof getTimeRangeParams === "function") {
      const range = getTimeRangeParams();
      if (range && typeof range.applyTo === "function") range.applyTo(qs);
    }
    return qs;
  }

  /**
   * Ingress node that can enforce a ban for this record, or `null` for "every ingress node".
   * Log rows exist for egress hops too, and those tags are not valid ban targets.
   */
  function banNodeTag(record) {
    const tag = String(record?.node_tag || "").trim();
    if (!tag) return null;
    const role = String(record?.role || "").toLowerCase();
    if (role && role !== "ingress") return null;
    const roles = store?.spec?.nodes?.[tag]?.roles;
    if (roles && roles.ingress === false) return null;
    return tag;
  }

  /** Open the ban (+ optional AbuseIPDB report) dialog for one access-log record. */
  function banIpFromRecord(r, extraReason = "") {
    const ip = String(r?.raw_ip || "").trim();
    if (!ip) {
      showToast(t("This record has no client IP (HMAC-only)"), true);
      return;
    }
    openBanIpDialog({
      api,
      store,
      ip,
      nodeTag: banNodeTag(r),
      reason: defaultBanReason(r, extraReason),
      context: `${r.method || "GET"} ${r.path || "/"} → ${r.status || 0}`,
      // Only these four become the AbuseIPDB comment; `path` never carries the query string.
      evidence: {
        host: r.host || "",
        method: r.method || "",
        path: r.path || "",
        user_agent: r.user_agent || "",
      },
      onDone: () => {
        refreshBans().catch(() => {});
      },
    });
  }

  let loggingSubTab = "access"; // access | evilpot | visitors | alerts | audit
  const defaultLogFilters = () => ({
    q: "",
    ip: "",
    host: "",
    node: "all",
    service: "all",
    role: "all",
    method: "all",
    status: "all",
    action: "all",
    country: "all",
    offset: 0,
    limit: 50,
  });
  let logFilters = defaultLogFilters();
  let logData = null;
  let selectedLogKey = null;
  let logGroupMode = readLogGroupMode();
  let expandedBurstKeys = new Set();
  let lastLogsFetchCollapsed = null;
  let clientLogBuf = null;
  let lastBurstKeys = [];
  let logTopPathsOpen = readBoolPref(LOG_TOP_PATHS_OPEN_KEY, false);

  const defaultFpFilters = () => ({
    q: "",
    ip: "",
    fp: "",
    node: "all",
    service: "all",
    country: "all",
    verified: "all",
    risk: "all",
    sort: "last_seen",
    offset: 0,
    limit: 50,
  });
  let fpFilters = defaultFpFilters();
  let fpData = null;

  const defaultBanFilters = () => ({
    node: "all",
    status: "all",
    kind: "all",
    q: "",
    offset: 0,
    limit: 50,
  });
  let banFilters = defaultBanFilters();
  let banData = null;
  let unbanBusy = false;

  const defaultAlertFilters = () => ({
    node: "all",
    severity: "all",
    q: "",
    offset: 0,
    limit: 50,
  });
  let alertFilters = defaultAlertFilters();
  let alertData = null;

  const defaultAuditFilters = () => ({
    actor: "",
    action: "",
    q: "",
    offset: 0,
    limit: 50,
  });
  let auditFilters = defaultAuditFilters();
  let auditData = null;
  let evilpotData = null;
  let evilpotEventPage = { offset: 0, limit: 25 };

  /* ==================== ANALYTICS TAB ==================== */

  function mountAnalytics(root) {
    if (!root) return;
    createViewShell(root, {
      key: "analytics-shell",
      html: `
        <div class="filter-bar">
          <label class="filter-inline">
            <span>Host</span>
            <select id="obs-node-filter"></select>
          </label>
          <label class="filter-inline">
            <span>Service</span>
            <select id="obs-svc-filter"></select>
          </label>
        </div>

        <div class="panel cf-hero-panel">
          <div class="cf-metric-tabs">
            <button type="button" class="cf-metric-tab" data-cf-metric="requests">
              <span class="cf-mt-label">Total Requests</span>
              <span id="cf-val-requests" class="cf-mt-val">0</span>
              <span id="cf-sub-requests" class="cf-mt-sub">-</span>
            </button>
            <button type="button" class="cf-metric-tab" data-cf-metric="uv">
              <span class="cf-mt-label">Unique Visitors</span>
              <span id="cf-val-uv" class="cf-mt-val">0</span>
              <span id="cf-sub-uv" class="cf-mt-sub">-</span>
            </button>
            <button type="button" class="cf-metric-tab" data-cf-metric="bandwidth">
              <span class="cf-mt-label">Data Served</span>
              <span id="cf-val-bandwidth" class="cf-mt-val">0 B</span>
              <span id="cf-sub-bandwidth" class="cf-mt-sub">-</span>
            </button>
            <button type="button" class="cf-metric-tab" data-cf-metric="guard">
              <span class="cf-mt-label">Guard Mitigations</span>
              <span id="cf-val-guard" class="cf-mt-val">0</span>
              <span id="cf-sub-guard" class="cf-mt-sub">-</span>
            </button>
            <button type="button" class="cf-metric-tab" data-cf-metric="latency">
              <span class="cf-mt-label">Origin Latency (p95)</span>
              <span id="cf-val-latency" class="cf-mt-val">0 ms</span>
              <span id="cf-sub-latency" class="cf-mt-sub">-</span>
            </button>
          </div>
          <div id="obs-hero-chart" class="cf-hero-chart"></div>
        </div>

        <div class="dashboard-grid-2">
          <div class="panel"><div class="panel-header"><h3>Traffic by Service</h3></div><div id="obs-service-bars"></div></div>
          <div class="panel"><div class="panel-header"><h3>Traffic by Host</h3></div><div id="obs-node-bars"></div></div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3>${esc(t("Service Latency & Performance (p50 / p95 / p99)"))}</h3>
            <span class="muted-sm">${esc(t("Click any service to filter analytics or inspect its URL logs"))}</span>
          </div>
          <div class="table-scroll">
            <table class="table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Requests</th>
                  <th>UV</th>
                  <th>5xx Err</th>
                  <th>429</th>
                  <th>Bytes (In / Out)</th>
                  <th>p50</th>
                  <th>p95</th>
                  <th>p99</th>
                  <th>Latency Spread</th>
                  <th></th>
                </tr>
              </thead>
              <tbody id="obs-svc-latency-tbody"></tbody>
            </table>
          </div>
        </div>

        <div class="dashboard-grid-2">
          <div class="panel"><div class="panel-header"><h3>Guard Funnel</h3></div><div id="obs-guard-funnel"></div></div>
          <div class="panel"><div class="panel-header"><h3>Outcome Mix</h3></div><div id="obs-outcome-donut"></div></div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3>Client Fingerprints (Devices · Browsers · OS)</h3>
            <div class="btn-row">
              <span id="obs-fp-verified-badge" class="muted-sm"></span>
              <button type="button" id="btn-open-access-logs" class="btn sm">${esc(t("Access Logs"))} →</button>
              <button type="button" id="btn-open-fp-explorer" class="btn sm">${esc(t("Open in Logging Workspace →"))}</button>
            </div>
          </div>
          <div id="obs-fp-breakdown" class="dashboard-grid-3" style="margin-bottom:0;"></div>
        </div>

        <details class="panel panel-collapsible">
          <summary class="panel-summary">
            <span class="panel-summary-lead">
              <span class="panel-summary-caret">${CARET_SVG}</span>
              <span>${esc(t("Raw Minute Buckets"))}</span>
            </span>
            <span class="panel-summary-toggle-lbl muted-sm"><span class="when-closed">${esc(t("Expand"))}</span><span class="when-open">${esc(t("Collapse"))}</span></span>
          </summary>
          <div class="table-scroll" style="margin-top:12px;">
            <table class="table">
              <thead><tr><th>Time</th><th>Host</th><th>Role</th><th>Service</th><th>Req</th><th>UV</th><th>Err</th><th>429</th><th>PoW</th><th>Bytes</th><th>p50/p95/p99</th></tr></thead>
              <tbody id="stats-tbody"></tbody>
            </table>
          </div>
          ${renderPaginationShell("stats")}
        </details>`,
      onMount: (r) => {
        el("obs-node-filter")?.addEventListener("change", (ev) => {
          obsNode = ev.target.value;
          bucketPageState.offset = 0;
          refreshAnalytics();
        });
        el("obs-svc-filter")?.addEventListener("change", (ev) => {
          obsSvc = ev.target.value;
          bucketPageState.offset = 0;
          refreshAnalytics();
        });
        el("btn-open-access-logs")?.addEventListener("click", () =>
          navigate("logging", { subTab: "access", service: obsSvc !== "all" ? obsSvc : undefined })
        );
        el("btn-open-fp-explorer")?.addEventListener("click", () =>
          navigate("logging", { subTab: "visitors", service: obsSvc !== "all" ? obsSvc : undefined })
        );
        r.querySelectorAll("[data-cf-metric]").forEach((btn) => {
          btn.addEventListener("click", () => {
            obsHeroMetric = btn.dataset.cfMetric;
            updateAnalytics("metric");
          });
        });
        wirePaginationShell(
          "stats",
          () => bucketPageState,
          () => (store.telemetry?.summaries || []).length,
          () => updateAnalytics("page")
        );
      },
    });
  }

  function updateAnalytics(reason = "update") {
    const root = el("tab-analytics");
    if (!root) return;
    if (reason === "lang") {
      root.dataset.shellKey = "";
    }
    mountAnalytics(root);

    const data = store.telemetry || {};
    const nodes = (data.available_nodes || []).slice().sort();
    const svcs = (data.available_services || []).slice().sort();

    syncSelectOptions(
      el("obs-node-filter"),
      [["all", `${t("All Hosts")} (${nodes.length})`], ...nodes.map((n) => [n, n])],
      obsNode
    );
    syncSelectOptions(
      el("obs-svc-filter"),
      [["all", `${t("All Services")} (${svcs.length})`], ...svcs.map((s) => [s, s])],
      obsSvc
    );

    root.querySelectorAll("[data-cf-metric]").forEach((btn) => {
      patchClass(btn, "active", btn.dataset.cfMetric === obsHeroMetric);
    });

    const tr = data.traffic || {};
    const totalReq = Number(tr.total_requests) || 0;
    const totalUv = Math.round(Number(tr.uv_estimate) || 0);
    const totalErr = Number(tr.total_errors) || 0;
    const totalRl = Number(tr.total_rate_limited) || 0;
    const totalChI = Number(tr.total_challenges_issued) || 0;
    const totalChP = Number(tr.total_challenges_passed) || 0;
    const totalBlocked = Number(tr.total_blocked) || 0;
    const bytesIn = Number(tr.total_bytes_in) || 0;
    const bytesOut = Number(tr.total_bytes_out) || 0;
    const cachedBytesOut = Number(tr.total_cached_bytes_out) || 0;
    const cachedPct = bytesOut > 0 ? ((cachedBytesOut / bytesOut) * 100).toFixed(1) : "0.0";
    const p50 = Number(tr.p50_ms) || 0;
    const p95 = Number(tr.p95_ms) || 0;
    const p99 = Number(tr.p99_ms) || 0;
    const errPct = totalReq > 0 ? ((totalErr / totalReq) * 100).toFixed(2) : "0.00";

    patchText(el("cf-val-requests"), formatCompact(totalReq));
    patchText(el("cf-sub-requests"), `${errPct}% errors · ${formatCompact(totalErr)} 5xx`);
    patchText(el("cf-val-uv"), formatCompact(totalUv));
    patchText(el("cf-sub-uv"), totalUv > 0 ? `${(totalReq / totalUv).toFixed(1)} req / visitor` : "HLL union");
    patchText(el("cf-val-bandwidth"), formatBytes(bytesIn + bytesOut));
    patchText(el("cf-sub-bandwidth"), `${formatBytes(cachedBytesOut)} cached (${cachedPct}%) · ${formatBytes(bytesIn)} in · ${formatBytes(bytesOut)} out`);
    patchText(el("cf-val-guard"), formatCompact(totalBlocked + totalChI + totalRl));
    patchText(el("cf-sub-guard"), `${formatCompact(totalBlocked)} blocked · ${formatCompact(totalChI)} PoW · ${formatCompact(totalRl)} 429`);
    patchText(el("cf-val-latency"), `${p95.toFixed(1)} ms`);
    patchText(el("cf-sub-latency"), `p50 ${p50.toFixed(1)}ms · p99 ${p99.toFixed(1)}ms`);

    const tc = themeColors();
    const pts = data.timeseries || [];
    const labels = pts.map((p) => formatMinute(p.minute_epoch));
    const cfgs = {
      requests: {
        unit: "",
        series: [
          { name: "Requests", color: tc.accent, values: pts.map((p) => p.requests), area: true },
          { name: "429", color: tc.warn, values: pts.map((p) => p.rate_limited) },
          { name: "5xx", color: tc.danger, values: pts.map((p) => p.errors) },
        ],
      },
      uv: {
        unit: "",
        series: [
          { name: "Unique Visitors", color: tc.ok, values: pts.map((p) => Math.round(p.uv_estimate || 0)), area: true },
          { name: "Requests", color: tc.accent, values: pts.map((p) => p.requests), dashed: true },
        ],
      },
      bandwidth: {
        unit: "bytes",
        series: [
          { name: "Out", color: tc.accent, values: pts.map((p) => p.bytes_out), area: true },
          { name: "In", color: tc.purple, values: pts.map((p) => p.bytes_in), area: true },
        ],
      },
      guard: {
        unit: "",
        series: [
          { name: "Blocked", color: tc.orange, values: pts.map((p) => p.blocked || 0), area: true },
          { name: "PoW Issued", color: tc.purple, values: pts.map((p) => p.challenges_issued), area: true },
          { name: "PoW Passed", color: tc.ok, values: pts.map((p) => p.challenges_passed) },
          { name: "429", color: tc.warn, values: pts.map((p) => p.rate_limited) },
        ],
      },
      latency: {
        unit: "ms",
        log: true,
        series: [
          { name: "p99", color: tc.danger, values: pts.map((p) => p.p99_ms), dashed: true },
          { name: "p95", color: tc.warn, values: pts.map((p) => p.p95_ms) },
          { name: "p50", color: tc.ok, values: pts.map((p) => p.p50_ms), area: true },
        ],
      },
    };
    const active = cfgs[obsHeroMetric] || cfgs.requests;
    renderAreaLineChart(el("obs-hero-chart"), {
      labels,
      timeAxis: {
        epochs: pts.map((p) => p.minute_epoch),
        fromMs: obsLastRange?.fromMs ?? null,
        toMs: obsLastRange?.toMs ?? null,
        windowSecs: obsLastRange?.windowSecs ?? null,
      },
      height: 260,
      unit: active.unit,
      series: active.series,
      logScale: true,
    });

    const svcsList = data.service_breakdown || [];
    renderBarList(el("obs-service-bars"), svcsList);
    renderBarList(el("obs-node-bars"), data.node_breakdown || []);

    const maxP99 = Math.max(1, ...svcsList.map((s) => Number(s.p99_ms) || 0));
    reconcileList(el("obs-svc-latency-tbody"), svcsList, {
      getKey: (s) => s.service_tag,
      emptyHtml: `<tr><td colspan="11" class="muted">No service telemetry recorded</td></tr>`,
      create: () => {
        const trEl = document.createElement("tr");
        trEl.innerHTML = `
          <td><button type="button" class="btn sm ghost" data-sl-filter><code data-sl-tag></code></button></td>
          <td><strong data-sl-req></strong></td>
          <td data-sl-uv></td>
          <td><span data-sl-err></span> <span class="pill" data-sl-epct></span></td>
          <td data-sl-rl></td>
          <td class="muted-sm" data-sl-bytes></td>
          <td><strong data-sl-p50></strong> ms</td>
          <td data-sl-p95></td>
          <td><span class="pill" data-sl-p99></span></td>
          <td style="min-width:110px;"><div class="bar-track"><div class="bar-fill" data-sl-bar></div></div></td>
          <td><button type="button" class="btn sm" data-sl-logs>Logs →</button></td>`;
        trEl.querySelector("[data-sl-filter]").addEventListener("click", () => {
          if (trEl._svcTag) {
            obsSvc = trEl._svcTag;
            refreshAnalytics();
          }
        });
        trEl.querySelector("[data-sl-logs]").addEventListener("click", () => {
          if (trEl._svcTag) navigate("logging", { subTab: "access", service: trEl._svcTag });
        });
        return trEl;
      },
      update: (trEl, s) => {
        trEl._svcTag = s.service_tag;
        const req = Number(s.requests) || 0;
        const err = Number(s.errors) || 0;
        const sp50 = Number(s.p50_ms) || 0;
        const sp95 = Number(s.p95_ms) || 0;
        const sp99 = Number(s.p99_ms) || 0;
        const ePct = req > 0 ? ((err / req) * 100).toFixed(1) : "0.0";
        const barW = Math.max(3, Math.round((sp99 / maxP99) * 100));
        const barColor = sp99 >= 500 ? tc.danger : sp99 >= 150 ? tc.warn : tc.ok;

        patchText(trEl.querySelector("[data-sl-tag]"), s.service_tag);
        patchText(trEl.querySelector("[data-sl-req]"), formatCompact(req));
        patchText(trEl.querySelector("[data-sl-uv]"), formatCompact(Math.round(s.uv_estimate || 0)));
        patchText(trEl.querySelector("[data-sl-err]"), formatCompact(err));
        const epEl = trEl.querySelector("[data-sl-epct]");
        if (epEl) {
          epEl.className = `pill ${err > 0 ? "err" : "ok"}`;
          patchText(epEl, `${ePct}%`);
        }
        patchText(trEl.querySelector("[data-sl-rl]"), formatCompact(s.rate_limited || 0));
        patchText(trEl.querySelector("[data-sl-bytes]"), `${formatBytes(s.bytes_in || 0)} / ${formatBytes(s.bytes_out || 0)}`);
        patchText(trEl.querySelector("[data-sl-p50]"), sp50.toFixed(1));
        patchText(trEl.querySelector("[data-sl-p95]"), `${sp95.toFixed(1)} ms`);
        const p99El = trEl.querySelector("[data-sl-p99]");
        if (p99El) {
          p99El.className = `pill ${sp99 >= 500 ? "err" : sp99 >= 150 ? "warn" : "ok"}`;
          patchText(p99El, `${sp99.toFixed(1)} ms`);
        }
        const barEl = trEl.querySelector("[data-sl-bar]");
        if (barEl) {
          barEl.style.width = `${barW}%`;
          barEl.style.background = barColor;
        }
      },
    });

    renderGuardFunnel(el("obs-guard-funnel"), tr);

    const cleanReqs = Math.max(0, totalReq - totalErr - totalRl - totalChI - totalBlocked);
    renderDonutChart(el("obs-outcome-donut"), {
      centerValue: formatCompact(totalReq),
      centerLabel: "Requests",
      slices: [
        { label: "Clean / Passed", value: Math.min(totalReq, cleanReqs + totalChP), color: tc.ok },
        { label: "Blocked", value: totalBlocked, color: tc.orange },
        { label: "PoW Pending/Drop", value: Math.max(0, totalChI - totalChP), color: tc.purple },
        { label: "429", value: totalRl, color: tc.warn },
        { label: "5xx", value: totalErr, color: tc.danger },
      ],
    });

    patchText(el("obs-fp-verified-badge"), `${formatCompact(Number(data.client_fp_verified) || 0)} JS-verified`);
    const renderFpCol = (title, obj, color) => {
      const entries = Object.entries(obj || {}).sort((a, b) => b[1] - a[1]);
      const maxVal = entries[0]?.[1] || 1;
      const tot = entries.reduce((a, [, v]) => a + v, 0) || 1;
      return `<div><div class="muted-sm" style="margin-bottom:8px;font-weight:700;">${esc(title)}</div>${
        entries.length
          ? entries
              .map(
                ([k, v]) =>
                  `<div class="bar-item" style="margin-bottom:6px;"><div class="bar-item-head"><span>${esc(k)}</span><span>${formatCompact(v)} (${((v / tot) * 100).toFixed(0)}%)</span></div><div class="bar-track"><div class="bar-fill" style="width:${((v / maxVal) * 100).toFixed(1)}%;background:${color};"></div></div></div>`
              )
              .join("")
          : '<div class="muted-sm">-</div>'
      }</div>`;
    };
    patchHtml(
      el("obs-fp-breakdown"),
      renderFpCol("Devices", data.device_counts, tc.accent) +
        renderFpCol("Browsers", data.browser_counts, tc.ok) +
        renderFpCol("OS", data.os_counts, tc.purple)
    );

    const allBuckets = (data.summaries || []).slice().reverse();
    if (bucketPageState.offset >= allBuckets.length) bucketPageState.offset = 0;
    const pagedBuckets = allBuckets.slice(bucketPageState.offset, bucketPageState.offset + bucketPageState.limit);
    reconcileList(el("stats-tbody"), pagedBuckets, {
      getKey: (s, i) => `${s.minute_epoch}:${s.node_tag}:${s.role}:${s.service_tag}:${i}`,
      emptyHtml: `<tr><td colspan="11" class="muted">No telemetry buckets</td></tr>`,
      create: () => {
        const trEl = document.createElement("tr");
        trEl.innerHTML = `
          <td data-st-t></td>
          <td data-st-n></td>
          <td><span class="role-chip" data-st-r></span></td>
          <td><code data-st-s></code></td>
          <td data-st-req></td>
          <td data-st-uv></td>
          <td data-st-err></td>
          <td data-st-rl></td>
          <td data-st-pow></td>
          <td data-st-bytes></td>
          <td data-st-lat></td>`;
        return trEl;
      },
      update: (trEl, s) => {
        patchText(trEl.querySelector("[data-st-t]"), formatDateTime(s.minute_epoch));
        patchText(trEl.querySelector("[data-st-n]"), s.node_tag);
        const role = s.role || "ingress";
        const rEl = trEl.querySelector("[data-st-r]");
        if (rEl) {
          rEl.className = `role-chip ${role}`;
          patchText(rEl, role);
        }
        patchText(trEl.querySelector("[data-st-s]"), s.service_tag);
        patchText(trEl.querySelector("[data-st-req]"), formatCompact(s.requests));
        patchText(trEl.querySelector("[data-st-uv]"), String(Math.round(s.uv_estimate || 0)));
        patchText(trEl.querySelector("[data-st-err]"), String(s.errors ?? 0));
        patchText(trEl.querySelector("[data-st-rl]"), String(s.rate_limited ?? 0));
        patchText(trEl.querySelector("[data-st-pow]"), `${s.challenges_passed || 0}/${s.challenges_issued || 0}`);
        patchText(trEl.querySelector("[data-st-bytes]"), `${formatBytes(s.bytes_in || 0)} / ${formatBytes(s.bytes_out || 0)}`);
        patchText(trEl.querySelector("[data-st-lat]"), `${(s.p50_ms || 0).toFixed(1)} / ${(s.p95_ms || 0).toFixed(1)} / ${(s.p99_ms || 0).toFixed(1)}`);
      },
    });
    updatePaginationBar("stats", {
      total: allBuckets.length,
      offset: bucketPageState.offset,
      limit: bucketPageState.limit,
    });
  }

  async function refreshAnalytics() {
    const root = el("tab-analytics");
    if (root) mountAnalytics(root);
    const qs = new URLSearchParams();
    if (obsNode !== "all") qs.set("node", obsNode);
    if (obsSvc !== "all") qs.set("service", obsSvc);
    let requestedRange = null;
    if (typeof getTimeRangeParams === "function") {
      const r = getTimeRangeParams();
      r.applyTo(qs);
      const nowMs = Date.now();
      requestedRange =
        r.mode === "custom"
          ? { fromMs: r.from_ms, toMs: r.to_ms, windowSecs: null }
          : {
              fromMs: r.window_secs > 0 ? nowMs - r.window_secs * 1000 : null,
              toMs: r.window_secs > 0 ? nowMs : null,
              windowSecs: r.window_secs,
            };
    } else {
      applyGlobalTimeRange(qs);
    }
    const result = await latestRequest("analytics", () => api(`/api/telemetry${qs.toString() ? `?${qs}` : ""}`));
    if (!result.current) return null;
    const data = result.value;
    obsLastRange = requestedRange;
    store.updateLiveData({ telemetry: data });
    updateAnalytics("live");
    return data;
  }

  function unmountAnalytics() {}

  /* ==================== UNIFIED LOGGING WORKSPACE ==================== */

  function updateLoggingSubtabsBar() {
    const root = el("tab-logging");
    if (!root) return;
    const setCnt = (id, d) => {
      const badge = el(id);
      if (!badge) return;
      if (!d) {
        patchClass(badge, "hidden", true);
      } else {
        patchClass(badge, "hidden", false);
        patchText(badge, String(Number(d.total_matched ?? (d.items || []).length ?? 0)));
      }
    };
    setCnt("log-cnt-access", logData);
    setCnt("log-cnt-evilpot", banData);
    setCnt("log-cnt-visitors", fpData);
    setCnt("log-cnt-alerts", alertData);
    setCnt("log-cnt-audit", auditData);

    root.querySelectorAll("[data-log-sub]").forEach((btn) => {
      patchClass(btn, "active", btn.dataset.logSub === loggingSubTab);
    });
    const tzSel = el("log-tz-select");
    if (tzSel && document.activeElement !== tzSel) {
      const autoOpt = tzSel.querySelector('option[value="auto"]');
      if (autoOpt) {
        const cur = getDisplayTimeZone();
        if (cur === "auto") autoOpt.textContent = `${t("Browser Local")}: ${getBrowserTimeZoneLabel()}`;
      }
      tzSel.value = getDisplayTimeZone();
    }
  }

  function openLoggingSubTab(key) {
    if (!LOG_SUB_TABS.includes(key) || key === loggingSubTab) return;
    loggingSubTab = key;
    updateLogging("subtab");
    if (key === "access") refreshLogs();
    else if (key === "evilpot") refreshBans();
    else if (key === "visitors") refreshVisitors();
    else if (key === "alerts") refreshAlerts();
    else if (key === "audit") refreshAudit();
  }

  function mountLogging(root, opts = {}) {
    if (!root) return;
    if (LOG_SUB_TABS.includes(opts?.subTab)) {
      loggingSubTab = opts.subTab;
    }
    createViewShell(root, {
      key: "logging-shell",
      html: `
        <div class="subtabs-bar">
          <div class="subtabs-list">
            <button type="button" class="subtab-btn" data-log-sub="access">
              ${esc(t("Access Logs"))} <span id="log-cnt-access" class="subtab-count hidden"></span>
            </button>
            <button type="button" class="subtab-btn" data-log-sub="evilpot">
              ${esc(t("Evilpot & Bans"))} <span id="log-cnt-evilpot" class="subtab-count hidden"></span>
            </button>
            <button type="button" class="subtab-btn" data-log-sub="visitors">
              ${esc(t("Visitors & Fingerprints"))} <span id="log-cnt-visitors" class="subtab-count hidden"></span>
            </button>
            <button type="button" class="subtab-btn" data-log-sub="alerts">
              ${esc(t("Alerts"))} <span id="log-cnt-alerts" class="subtab-count hidden"></span>
            </button>
            <button type="button" class="subtab-btn" data-log-sub="audit">
              ${esc(t("Audit"))} <span id="log-cnt-audit" class="subtab-count hidden"></span>
            </button>
          </div>
          <label class="filter-inline" title="${esc(t("Display timezone"))}">
            <select id="log-tz-select" class="select-sm">
              ${TIMEZONE_OPTIONS.map(([val, lbl]) =>
                val === "auto"
                  ? `<option value="auto">${esc(t("Browser Local"))}: ${esc(getBrowserTimeZoneLabel())}</option>`
                  : `<option value="${esc(val)}">${esc(lbl)}</option>`
              ).join("")}
            </select>
          </label>
        </div>
        <div id="log-sub-body"></div>`,
      onMount: (r) => {
        r.querySelectorAll("[data-log-sub]").forEach((btn) => {
          btn.addEventListener("click", () => openLoggingSubTab(btn.dataset.logSub));
        });
        const tzSel = el("log-tz-select");
        if (tzSel) {
          tzSel.value = getDisplayTimeZone();
          tzSel.addEventListener("change", (ev) => {
            setDisplayTimeZone(ev.target.value);
            updateLogging("tz");
            showToast(`${t("Display timezone")}: ${getBrowserTimeZoneLabel()}`);
          });
        }
      },
    });
  }

  /* ---------- Sub-tab: Access Logs ---------- */

  function formatLatency(ms) {
    const val = Number(ms) || 0;
    if (val >= 1000) return `${(val / 1000).toFixed(2)} s`;
    if (val > 0 && val < 0.005) return "<0.01 ms";
    if (val > 0 && val < 0.1) return `${val.toFixed(2)} ms`;
    return `${val.toFixed(1)} ms`;
  }

  function formatBurstDuration(spanMs) {
    const ms = Math.max(0, Number(spanMs) || 0);
    if (ms < 1000) return `${Math.round(ms)} ms`;
    const secs = ms / 1000;
    return secs < 10 ? `${secs.toFixed(1)}s` : `${Math.round(secs)}s`;
  }

  function computeLogMetrics(r) {
    const collapsedRows = Number(r.collapsed_rows ?? r._collapsedRows) || 1;
    const totalRepeats = Number(r._totalRepeats ?? r.repeat_count) || 1;
    const enteredMs = Number(r.collapsed_last_ts_ms ?? r._lastTsMs ?? r.ray_entered_ms ?? r.timestamp_ms) || 0;
    const firstTsMs = Number(r.collapsed_first_ts_ms ?? r._firstTsMs ?? r.first_timestamp_ms) || enteredMs;
    const lastTsMs = Number(r.collapsed_last_ts_ms ?? r._lastTsMs) || enteredMs;
    const tsSec = Math.floor(enteredMs / 1000);
    const hasTimeSpan = (collapsedRows > 1 || totalRepeats > 1) && firstTsMs > 0 && firstTsMs < lastTsMs;
    const timeRangeLabel = hasTimeSpan
      ? `${formatDateTime(Math.floor(firstTsMs / 1000))} → ${formatDateTime(Math.floor(lastTsMs / 1000))}`
      : formatDateTime(tsSec);
    const isIngressHop = String(r.role || "").toLowerCase() === "ingress";
    const totalMs =
      r._latSum != null && collapsedRows > 1 ? r._latSum / Math.max(1, totalRepeats) : Number(r.latency_ms) || 0;
    const backendMs =
      isIngressHop && r.egress && r.egress.latency_ms != null
        ? Number(r.egress.latency_ms) || 0
        : !isIngressHop
          ? totalMs
          : null;
    const netMs = backendMs != null && isIngressHop ? Math.max(0, totalMs - backendMs) : isIngressHop ? totalMs : null;
    const bytesIn = r._sumBytesIn != null && collapsedRows > 1 ? r._sumBytesIn : (r.bytes_in || 0);
    const bytesOut = r._sumBytesOut != null && collapsedRows > 1 ? r._sumBytesOut : (r.bytes_out || 0);
    const ipKey = r.raw_ip || r.ip_hmac || "";
    const banIp = String(r.raw_ip || "").trim();
    const reportReady = abuseReportState(store, banNodeTag(r)).ready;
    return {
      enteredMs,
      firstTsMs,
      lastTsMs,
      hasTimeSpan,
      tsSec,
      collapsedRows,
      totalRepeats,
      timeRangeLabel,
      isIngressHop,
      totalMs,
      netMs,
      backendMs,
      bytesIn,
      bytesOut,
      ipKey,
      banIp,
      reportReady,
    };
  }

  function applyWafPathExemption(r) {
    const cleanPath = String(r.path || "").split("?")[0].trim();
    if (!cleanPath || !store.spec?.services?.[r.service_tag]) return;
    store.mutate((s) => {
      const svc = s.services[r.service_tag];
      if (!svc) return;
      if (!Array.isArray(svc.path_rules)) svc.path_rules = [];
      const existing = svc.path_rules.find((pr) => pr.url_prefix === cleanPath);
      if (existing) {
        existing.waf = null;
        existing.inline_waf = { mode: "off", crs_paranoia_level: 1, inspect_headers: true, inspect_body: true, exempt_paths: [] };
      } else {
        svc.path_rules.push({
          url_prefix: cleanPath,
          bucket: null,
          antibot: null,
          waf: null,
          inline_bucket: null,
          inline_antibot: null,
          inline_waf: { mode: "off", crs_paranoia_level: 1, inspect_headers: true, inspect_body: true, exempt_paths: [] },
          source_cidrs: [],
        });
      }
    });
    showToast(t("Added WAF exemption for {path} on {svc} (deploy draft to apply)", { path: cleanPath, svc: r.service_tag }));
  }

  function formatHopNetPart(h) {
    if (h.netMs == null) return null;
    const base = `${t("Network")} ${formatLatency(h.netMs)}`;
    if (
      h.probeKnown &&
      h.probeRttMs != null &&
      h.probeRttMs > 0 &&
      h.netMs >= h.probeRttMs + 3 &&
      h.netMs >= h.probeRttMs * 1.25
    ) {
      return `${base} (${t("Base RTT")} ${formatLatency(h.probeRttMs)})`;
    }
    return base;
  }

  function renderLogInspector(r) {
    const pane = el("log-inspector-pane");
    if (!pane) return;
    if (!r) {
      patchHtml(
        pane,
        `<div class="log-inspector-empty">${esc(t("Select any access log row to inspect its lifecycle timeline and payload"))}</div>`,
        { guardFocus: false }
      );
      return;
    }
    const m = computeLogMetrics(r);
    const st = Number(r.status) || 0;
    const act = r.action || "allow";
    const evilpot = act === "evilpot" || act === "evilpot_canary" || act === "geo_evilpot" || act === "abuse_evilpot";
    const stCls = evilpot ? "warn" : st >= 500 ? "err" : st >= 400 ? "warn" : st >= 300 ? "info" : "ok";
    const actCls = actionPillCls(act, st);
    const tlTone = st >= 500 || actCls === "err" ? "err" : actCls === "warn" ? "warn" : "";
    const bd = computeHopLatencyBreakdown(r, logData?.link_rtts, store.liveLinks);
    const barTotal = bd.barSegments.reduce((acc, s) => acc + s.ms, 0) || 1;
    const latSegHtml = bd.barSegments
      .map((seg) => {
        const pct = Math.max(3, (seg.ms / barTotal) * 100);
        const errCls = seg.kind === "backend" && st >= 500 ? " err" : "";
        return `<div class="log-latency-seg ${seg.kind}${errCls}" style="flex:${pct.toFixed(2)} 1 0;" title="${esc(seg.label)}: ${esc(formatLatency(seg.ms))}"></div>`;
      })
      .join("");
    const legendItems = [];
    if (bd.codeTotalMs != null) {
      legendItems.push(`<span class="log-latency-legend-item"><span class="log-latency-dot code"></span>${esc(t("Node Proc"))} ${esc(formatLatency(bd.codeTotalMs))}</span>`);
    }
    if (bd.meshNetMs > 0.005) {
      legendItems.push(`<span class="log-latency-legend-item"><span class="log-latency-dot net"></span>${esc(t("Network"))} ${esc(formatLatency(bd.meshNetMs))}</span>`);
    }
    if (bd.originMs != null) {
      legendItems.push(`<span class="log-latency-legend-item"><span class="log-latency-dot backend ${st >= 500 ? "err" : ""}"></span>${esc(t("Upstream"))} ${esc(formatLatency(bd.originMs))}</span>`);
    }
    if (!bd.hasBackendHop && bd.isIngressHop) {
      legendItems.push(`<span class="muted-sm">${esc(t("Edge handled"))}</span>`);
    }
    const hopsHtml = bd.timelineHops
      .map((h) => {
        if (h.role === "ingress") {
          const parts = [];
          if (h.codeMs != null) parts.push(`${t("Node Proc")} ${formatLatency(h.codeMs)}`);
          if (h.edgeOnly) parts.push(t("Edge handled"));
          return `
            <div class="log-tl-node">
              <div class="log-tl-title">${esc(h.node)} <span class="pill">ingress</span>${h.edgeOnly && r.service_tag ? ` · ${esc(r.service_tag)}` : ""}</div>
              ${parts.length ? `<div class="log-tl-meta">${esc(parts.join(" · "))}</div>` : ""}
            </div>`;
        }
        if (h.role === "relay") {
          const parts = [];
          if (h.from) parts.push(`← ${h.from}`);
          const netText = formatHopNetPart(h);
          if (netText) parts.push(netText);
          return `
            <div class="log-tl-node">
              <div class="log-tl-title">${esc(h.node)} <span class="pill">relay</span></div>
              ${parts.length ? `<div class="log-tl-meta">${esc(parts.join(" · "))}</div>` : ""}
            </div>`;
        }
        const parts = [];
        if (h.from) parts.push(`← ${h.from}`);
        const netText = formatHopNetPart(h);
        if (netText) parts.push(netText);
        if (h.codeMs != null) parts.push(`${t("Node Proc")} ${formatLatency(h.codeMs)}`);
        if (h.originMs != null) parts.push(`${t("Upstream")} ${formatLatency(h.originMs)}`);
        return `
          <div class="log-tl-node">
            <div class="log-tl-title">${esc(h.node)} <span class="pill">egress</span>${r.service_tag ? ` · ${esc(r.service_tag)}` : ""}</div>
            ${parts.length ? `<div class="log-tl-meta">${esc(parts.join(" · "))}</div>` : ""}
          </div>`;
      })
      .join("");
    const reasonText =
      r.error ||
      r.block_reason ||
      (r.waf_rule_id != null ? `CRS #${r.waf_rule_id}${r.waf_category ? ` (${r.waf_category})` : ""}` : r.waf_category || "");

    const inspHtml = `
      <div class="log-inspector-inner">
        <div class="log-insp-head">
          <div style="min-width:0;">
            <div class="log-insp-title-row">
              <span class="pill ${stCls}">${st}</span>
              <strong>${esc(r.method || "HTTP")}</strong>
              <span class="pill ${actCls}">${esc(act)}</span>
              ${r.cache_status ? `<span class="pill info">${esc(r.cache_status)}</span>` : ""}
              ${m.totalRepeats > 1 ? `<span class="pill warn">&times;${m.totalRepeats}</span>` : ""}
            </div>
            <div class="log-insp-sub">${esc(m.timeRangeLabel)} · ${esc(r.scheme || "-")} ${esc(r.protocol || "-")} · ${esc(r.ray_id || "-")}</div>
          </div>
          <div class="btn-row" style="flex-shrink:0;">
            ${m.banIp ? `<button type="button" id="insp-log-ban" class="btn sm danger">${esc(m.reportReady ? t("Ban + Report IP…") : t("Ban IP…"))}</button>` : ""}
          </div>
        </div>

        <div class="log-insp-body">
          <div>
            <div class="log-insp-lbl">${esc(t("Target Endpoint"))}</div>
            <div class="log-insp-box">
              <div class="muted-sm">${esc(r.host || "-")}</div>
              <div class="log-url-path">${esc(r.path || "/")}</div>${r.query ? `<div class="log-url-query">?${esc(r.query)}</div>` : ""}
            </div>
          </div>

          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;" class="log-insp-lbl">
              <span>${esc(t("Latency Breakdown"))}</span>
              <span class="mono">${esc(formatLatency(m.totalMs))} · ${formatBytes(m.bytesIn)} / ${formatBytes(m.bytesOut)}</span>
            </div>
            <div class="log-latency-bar">
              ${latSegHtml}
            </div>
            <div class="log-latency-legend">
              ${legendItems.join("")}
            </div>
          </div>

          <div class="log-timeline">
            <div class="log-tl-node">
              <div class="log-tl-title">${esc(t("Client Ingress"))} · ${esc(r.raw_ip || "-")} ${r.client_country ? `<span class="pill info">${esc(r.client_country)}</span>` : ""}</div>
              <div class="log-tl-meta">HMAC ${esc((r.ip_hmac || "-").slice(0, 16))}${r.tls_ja3 ? ` · JA3 ${esc(r.tls_ja3)}` : ""}</div>
            </div>
            ${hopsHtml}
            <div class="log-tl-node ${tlTone}">
              <div class="log-tl-title">${esc(t("Verdict"))} · ${esc(act)}${r.abuse_score != null ? ` · Abuse ${Number(r.abuse_score)}/100` : ""}</div>
              ${reasonText ? `<div class="${st >= 500 ? "log-tl-err" : "log-tl-warn"}">${esc(reasonText)}</div>` : ""}
            </div>
          </div>
        </div>

        <div class="log-insp-actions">
          ${m.ipKey ? `<button type="button" id="insp-log-ip" class="btn sm ghost">${esc(t("Filter IP"))}</button>` : ""}
          ${r.path ? `<button type="button" id="insp-log-path" class="btn sm ghost">${esc(t("Filter Path"))}</button>` : ""}
          ${m.ipKey ? `<button type="button" id="insp-log-fp" class="btn sm ghost">${esc(t("Visitor →"))}</button>` : ""}
          ${r.service_tag && r.path && store.spec?.services?.[r.service_tag] ? `<button type="button" id="insp-log-exempt" class="btn sm accent-outline">${esc(t("Exempt WAF"))}</button>` : ""}
          <button type="button" id="insp-log-drawer" class="btn sm" style="margin-left:auto;">${esc(t("Details"))}</button>
        </div>
      </div>`;

    pane.innerHTML = inspHtml;
    el("insp-log-ban")?.addEventListener("click", () => banIpFromRecord(r));
    el("insp-log-drawer")?.addEventListener("click", () => openAccessLogDrawer(r));
    el("insp-log-ip")?.addEventListener("click", () => {
      logFilters.ip = m.ipKey;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      refreshLogs();
    });
    el("insp-log-path")?.addEventListener("click", () => {
      logFilters.q = r.path;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      refreshLogs();
    });
    el("insp-log-fp")?.addEventListener("click", () => {
      loggingSubTab = "visitors";
      fpFilters = { ...defaultFpFilters(), ip: m.ipKey };
      updateLogging("subtab");
      refreshVisitors();
    });
    el("insp-log-exempt")?.addEventListener("click", () => applyWafPathExemption(r));
  }

  function renderBurstInspector(burst) {
    const pane = el("log-inspector-pane");
    if (!pane) return;
    if (!burst) {
      renderLogInspector(null);
      return;
    }

    const firstSec = Math.floor((burst.firstTsMs || burst.lastTsMs) / 1000);
    const lastSec = Math.floor((burst.lastTsMs || burst.firstTsMs) / 1000);
    const hasSpan = burst.firstTsMs > 0 && burst.lastTsMs > burst.firstTsMs;
    const timeRangeLabel =
      hasSpan && firstSec !== lastSec
        ? `${formatDateTime(firstSec)} → ${formatDateTime(lastSec)}`
        : formatDateTime(lastSec);
    const durLabel = formatBurstDuration(Math.max(0, (burst.lastTsMs || 0) - (burst.firstTsMs || 0)));
    const ipKey = burst.raw_ip || burst.ip_hmac || "";
    const banIp = String(burst.banCandidate?.raw_ip || burst.raw_ip || "").trim();
    const reportReady = banIp ? abuseReportState(store, banNodeTag(burst.banCandidate)).ready : false;
    const fpTags = [burst.browser_family, burst.os_family, burst.device_type]
      .map((v) => String(v || "").trim())
      .filter((v) => v && v.toLowerCase() !== "unknown");
    const fpSummary = fpTags.join(" · ") || "-";
    const isExpanded = expandedBurstKeys.has(burst.key);
    const statusPillsHtml = burst.statusClasses
      .map((s) => `<span class="pill ${s.cls}">${esc(s.label)} &times;${s.count}</span>`)
      .join("");
    const childEntries = flattenDisplayRows([burst], new Set([burst.key])).filter((e) => e.kind === "child");
    const shownChildren = childEntries.slice(0, 12);
    const epListHtml = shownChildren
      .map((entry, idx) => {
        const c = entry.r;
        const st = Number(c.status) || 0;
        const stCls = st >= 300 ? "info" : "ok";
        const cm = computeLogMetrics(c);
        return `
          <button type="button" class="log-burst-ep-item" data-burst-ep="${idx}">
            <span class="pill ${stCls}">${st}</span>
            <strong class="mono">${esc(c.method || "GET")}</strong>
            <span class="log-burst-ep-path">${esc(c.path || "/")}${c.query ? `?${esc(c.query)}` : ""}</span>
            ${cm.totalRepeats > 1 ? `<span class="pill info">&times;${cm.totalRepeats}</span>` : ""}
            <span class="mono muted-sm">${esc(formatLatency(cm.totalMs))}</span>
          </button>`;
      })
      .join("");

    const inspHtml = `
      <div class="log-inspector-inner">
        <div class="log-insp-head">
          <div style="min-width:0;">
            <div class="log-insp-title-row">
              <span class="pill info">${esc(t("Client Burst"))}</span>
              <span class="pill ok">${esc(t("{count} req", { count: burst.totalRequests }))}</span>
              ${statusPillsHtml}
              ${burst.cacheHits > 0 ? `<span class="pill info">${burst.cacheHits} HIT</span>` : ""}
            </div>
            <div class="log-insp-sub">${esc(timeRangeLabel)} · ${esc(durLabel)}</div>
          </div>
          <div class="btn-row" style="flex-shrink:0;">
            ${banIp ? `<button type="button" id="insp-burst-ban" class="btn sm danger">${esc(reportReady ? t("Ban + Report IP…") : t("Ban IP…"))}</button>` : ""}
          </div>
        </div>

        <div class="log-insp-body">
          <div>
            <div class="log-insp-lbl">${esc(t("Client Fingerprint"))}</div>
            <div class="log-insp-box">
              <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                <strong class="mono">${esc(burst.raw_ip || "-")}</strong>
                ${burst.client_country ? `<span class="pill info">${esc(burst.client_country)}</span>` : ""}
                ${burst.client_fp_verified ? `<span class="pill ok">${esc(t("JS-verified"))}</span>` : ""}
              </div>
              <div class="muted-sm" style="margin-top:4px;">${esc(fpSummary)} · HMAC <code>${esc((burst.ip_hmac || "-").slice(0, 16))}</code></div>
              ${burst.tls_ja3 ? `<div class="muted-sm" style="margin-top:3px;">JA3: <code>${esc(burst.tls_ja3)}</code></div>` : ""}
              ${burst.user_agent ? `<div class="muted-sm" style="margin-top:4px;word-break:break-word;">${esc(burst.user_agent)}</div>` : ""}
            </div>
          </div>

          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;" class="log-insp-lbl">
              <span>${esc(t("Traffic"))}</span>
              <span class="mono">${formatBytes(burst.bytesIn)} / ${formatBytes(burst.bytesOut)}</span>
            </div>
            <div class="log-timeline">
              <div class="log-tl-node">
                <div class="log-tl-title">${esc(t("{count} req · {paths} paths", { count: burst.totalRequests, paths: burst.distinctRows }))}</div>
                <div class="log-tl-meta">${esc(t("avg {avg} · max {max}", { avg: formatLatency(burst.avgLatencyMs), max: formatLatency(burst.maxLatencyMs) }))}</div>
              </div>
              <div class="log-tl-node">
                <div class="log-tl-title">${esc(burst.hosts.join(", ") || "-")}</div>
                <div class="log-tl-meta">${esc(burst.services.join(", ") || "-")}${burst.nodes.length ? ` · ${esc(burst.nodes.join(", "))}` : ""}</div>
              </div>
            </div>
          </div>

          <div>
            <div class="log-insp-lbl">${esc(t("Requests"))} (${burst.children.length})</div>
            <div class="log-burst-ep-list">
              ${epListHtml}
            </div>
            ${
              burst.children.length > shownChildren.length
                ? `<div class="muted-sm" style="margin-top:6px;">${esc(t("Showing {shown} / {total}", { shown: shownChildren.length, total: burst.children.length }))}</div>`
                : ""
            }
          </div>
        </div>

        <div class="log-insp-actions">
          <button type="button" id="insp-burst-toggle" class="btn sm">${esc(isExpanded ? t("Collapse") : t("Expand"))}</button>
          ${ipKey ? `<button type="button" id="insp-burst-ip" class="btn sm ghost">${esc(t("Filter IP"))}</button>` : ""}
          ${ipKey ? `<button type="button" id="insp-burst-fp" class="btn sm ghost">${esc(t("Visitor →"))}</button>` : ""}
        </div>
      </div>`;

    pane.innerHTML = inspHtml;
    el("insp-burst-ban")?.addEventListener("click", () => {
      if (burst.banCandidate) banIpFromRecord(burst.banCandidate, "client burst");
    });
    el("insp-burst-toggle")?.addEventListener("click", () => {
      if (expandedBurstKeys.has(burst.key)) expandedBurstKeys.delete(burst.key);
      else expandedBurstKeys.add(burst.key);
      selectedLogKey = burst.key;
      updateLogsSubTab();
    });
    el("insp-burst-ip")?.addEventListener("click", () => {
      logFilters.ip = ipKey;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      refreshLogs();
    });
    el("insp-burst-fp")?.addEventListener("click", () => {
      loggingSubTab = "visitors";
      fpFilters = { ...defaultFpFilters(), ip: ipKey };
      updateLogging("subtab");
      refreshVisitors();
    });
    pane.querySelectorAll("[data-burst-ep]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.burstEp);
        const target = shownChildren[idx];
        if (!target) return;
        expandedBurstKeys.add(burst.key);
        selectedLogKey = target.key;
        updateLogsSubTab();
        const rows = el("log-items-tbody")?.querySelectorAll("tr") || [];
        for (const row of rows) {
          if (row.dataset?.key === target.key) {
            row.scrollIntoView({ block: "nearest" });
            break;
          }
        }
      });
    });
  }

  function openAccessLogDrawer(r) {
    const m = computeLogMetrics(r);
    const bd = computeHopLatencyBreakdown(r, logData?.link_rtts, store.liveLinks);
    const { collapsedRows, totalRepeats, timeRangeLabel, ipKey, banIp, reportReady } = m;
    const routeChain = bd.nodes.join(" → ") || r.node_tag || "-";
    const drawerHopLines = bd.timelineHops
      .map((h) => {
        const parts = [];
        if (h.from) parts.push(`← ${h.from}`);
        const netText = formatHopNetPart(h);
        if (netText) parts.push(netText);
        if (h.codeMs != null) parts.push(`${t("Node Proc")} ${formatLatency(h.codeMs)}`);
        if (h.originMs != null) parts.push(`${t("Upstream")} ${formatLatency(h.originMs)}`);
        if (h.edgeOnly) parts.push(t("Edge handled"));
        return `<div><strong>${esc(h.node)}</strong> (${esc(h.role)})${parts.length ? ` · <span class="muted-sm">${esc(parts.join(" · "))}</span>` : ""}</div>`;
      })
      .join("");

    const drawer = openDrawer({
      title: `${r.method || "HTTP"} ${r.path || "/"} (${r.status || 0})`,
      subtitle: `${r.host || "-"} · ${timeRangeLabel} · ${getBrowserTimeZoneLabel()}`,
      wide: true,
      bodyHtml: `
        <div class="fp-section-hd">${esc(t("Security Decision"))}</div>
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">Action · Cache · Repeat</div><div class="fp-kv-val"><span class="pill ${actionPillCls(r.action || "allow", Number(r.status) || 0)}">${esc(r.action || "allow")}</span> · cache: ${esc(r.cache_status || "-")}${r.cache_status && cacheStatusHint(r.cache_status) ? `<br/><span class="muted-sm">${esc(cacheStatusHint(r.cache_status))}</span>` : ""} · &times;${totalRepeats}${collapsedRows > 1 ? ` <span class="muted-sm">(${collapsedRows} ${esc(t("consecutive rows"))})</span>` : ""}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Block / Mitigation Reason</div><div class="fp-kv-val">${esc(r.block_reason || "-")}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">AbuseIPDB · Suspicion</div><div class="fp-kv-val">abuse: ${r.abuse_score != null ? `<strong>${Number(r.abuse_score)}/100</strong>` : "-"} · suspicion: ${r.suspicion_score != null ? `${Number(r.suspicion_score)}/100` : "-"}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">WAF · TLS JA3</div><div class="fp-kv-val">rule: ${esc(r.waf_rule_id != null ? String(r.waf_rule_id) : "-")} (${esc(r.waf_category || "-")})<br/><span class="muted-sm">JA3: <code>${esc(r.tls_ja3 || "-")}</code></span></div></div>
        </div>
        <div class="fp-section-hd">${esc(t("Request & Route"))}</div>
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">Ray ID · Time</div><div class="fp-kv-val"><code>${esc(r.ray_id || "-")}</code><br/><span class="muted-sm">${esc(timeRangeLabel)}</span></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Host · Scheme · Proto</div><div class="fp-kv-val"><strong>${esc(r.host || "-")}</strong><br/><span class="muted-sm">${esc(r.scheme || "-")} · ${esc(r.protocol || "-")}</span></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Path &amp; Query (Redacted)</div><div class="fp-kv-val" style="word-break:break-all;"><code>${esc(r.path || "/")}</code>${r.query ? `<br/><span class="muted-sm">?${esc(r.query)}</span>` : ""}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Client IP / Geo / HMAC</div><div class="fp-kv-val">${esc(r.raw_ip || "-")} ${r.client_country ? `<span class="pill info">${esc(r.client_country)}</span>` : ""}<br/><code>${esc(r.ip_hmac || "-")}</code></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Node · Service · Perf</div><div class="fp-kv-val">${esc(routeChain)} → <code>${esc(r.service_tag)}</code><br/><span class="muted-sm">${(Number(r.latency_ms) || 0).toFixed(2)} ms · in ${formatBytes(r.bytes_in || 0)} · out ${formatBytes(r.bytes_out || 0)}</span></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">${esc(t("Latency Breakdown"))}</div><div class="fp-kv-val">${drawerHopLines}<div class="muted-sm" style="margin-top:2px;">${esc(t("Total"))} · ${(Number(r.latency_ms) || 0).toFixed(2)} ms</div></div></div>
        </div>
        <div><strong>Referer:</strong> <code>${esc(r.referer || "-")}</code></div>
        <div class="fp-ua-box">${esc(r.user_agent || "(empty User-Agent)")}</div>
        ${r.error ? `<div class="fp-ua-box" style="color:${(Number(r.status) || 0) >= 500 ? "var(--danger)" : "var(--warn)"};">${(Number(r.status) || 0) >= 500 ? "Error" : "Reason"}: ${esc(r.error)}</div>` : ""}`,
      footerHtml: `
        ${banIp ? `<button type="button" id="dr-log-ban" class="btn sm danger">${esc(reportReady ? t("Ban + Report IP…") : t("Ban IP…"))}</button>` : ""}
        ${ipKey ? `<button type="button" id="dr-log-ip" class="btn sm ghost">${esc(t("Filter this IP"))}</button>` : ""}
        ${ipKey ? `<button type="button" id="dr-log-fp" class="btn sm ghost">${esc(t("Inspect Visitor & Fingerprints →"))}</button>` : ""}
        ${r.ray_id ? `<button type="button" id="dr-log-ray" class="btn sm ghost">${esc(t("Filter Ray ID"))}</button>` : ""}
        ${r.path ? `<button type="button" id="dr-log-path" class="btn sm ghost">${esc(t("Filter this Path"))}</button>` : ""}
        ${r.service_tag && r.path && store.spec?.services?.[r.service_tag] ? `<button type="button" id="dr-log-exempt-path" class="btn sm accent-outline">${esc(t("Exempt Path in WAF"))}</button>` : ""}
        <button type="button" id="dr-log-close" class="btn sm primary">${esc(t("Close"))}</button>`,
    });
    if (!drawer) return;
    el("dr-log-close")?.addEventListener("click", () => drawer.close());
    el("dr-log-ban")?.addEventListener("click", () => {
      drawer.close();
      banIpFromRecord(r);
    });
    el("dr-log-ip")?.addEventListener("click", () => {
      logFilters.ip = ipKey;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      drawer.close();
      refreshLogs();
    });
    el("dr-log-fp")?.addEventListener("click", () => {
      loggingSubTab = "visitors";
      fpFilters = { ...defaultFpFilters(), ip: ipKey };
      drawer.close();
      updateLogging("subtab");
      refreshVisitors();
    });
    el("dr-log-ray")?.addEventListener("click", () => {
      logFilters.q = r.ray_id;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      drawer.close();
      refreshLogs();
    });
    el("dr-log-path")?.addEventListener("click", () => {
      logFilters.q = r.path;
      logFilters.offset = 0;
      expandedBurstKeys.clear();
      drawer.close();
      refreshLogs();
    });
    el("dr-log-exempt-path")?.addEventListener("click", () => {
      applyWafPathExemption(r);
      drawer.close();
    });
  }

  function mountLogsShell(body) {
    const actionBuckets = [
      ["all", t("All")],
      ["allow", t("Allowed")],
      ["mitigated", t("Blocked / Mitigated")],
      ["abuseipdb", "AbuseIPDB"],
      ["challenge_all", t("Challenged")],
      ["cached", t("Cached")],
      ["errors", t("5xx Errors")],
    ];
    createViewShell(body, {
      key: "access",
      html: `
        <div class="defaults-workspace">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "log-kpi-req", label: t("Total Requests"), value: "0" })}
            ${renderKpiCard({ id: "log-kpi-blk", label: t("Blocked / Mitigated"), value: "0" })}
            ${renderKpiCard({ id: "log-kpi-5xx", label: t("5xx Errors"), value: "0" })}
            ${renderKpiCard({ id: "log-kpi-dos", label: t("Log DoS Shield"), value: "0 / 0" })}
          </div>

          <div class="panel">
            <div class="log-filter-ribbon">
              <div class="log-search-group">
                <div class="log-search-wrap">
                  <span class="log-search-ic" aria-hidden="true"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></span>
                  <input id="log-search-q" type="search" placeholder="${esc(t("Path, host, ray_id, IP/HMAC, WAF rule, UA…"))}" aria-label="${esc(t("Search Logs"))}" />
                </div>
                <button type="button" id="btn-log-search" class="btn sm primary">${esc(t("Search"))}</button>
                <button type="button" id="btn-log-clear" class="btn sm ghost">${esc(t("Reset"))}</button>
                <button type="button" id="btn-log-export" class="btn sm">${esc(t("Export JSON"))}</button>
              </div>
              <div class="log-filter-controls">
                <div class="fp-chip-group">
                  ${actionBuckets.map(([k, lbl]) => `<button type="button" class="fp-chip" data-log-act="${k}">${esc(lbl)}</button>`).join("")}
                </div>
                <select id="log-status-filter" class="select-sm" aria-label="${esc(t("Status"))}">
                  <option value="all">${esc(t("All Status"))}</option>
                  <option value="2xx">2XX</option>
                  <option value="3xx">3XX</option>
                  <option value="4xx">4XX</option>
                  <option value="5xx">5XX</option>
                </select>
              </div>
            </div>
            <details class="ef-advanced">
              <summary>${esc(t("More Filters (IP / Host / Service / Node / Method / Action)"))}</summary>
              <div class="ef-advanced-body" style="display:flex;flex-direction:column;gap:10px;">
                <div class="fp-search-bar">
                  <label style="flex:1;min-width:150px;"><span>${esc(t("IP / HMAC (HMAC when privacy mode is on)"))}</span><input id="log-search-ip" type="search" placeholder="${esc(t("IP or HMAC hash"))}" /></label>
                  <label style="flex:1;min-width:140px;"><span>${esc(t("Host"))}</span><input id="log-search-host" type="search" placeholder="${esc(t("example.com"))}" /></label>
                </div>
                <div class="btn-row" style="flex-wrap:wrap;">
                  <select id="log-svc-filter" class="select-sm"></select>
                  <select id="log-node-filter" class="select-sm"></select>
                  <select id="log-country-filter" class="select-sm"></select>
                  <select id="log-method-filter" class="select-sm">
                    <option value="all">All Methods</option>
                    ${["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"].map((m) => `<option value="${m}">${m}</option>`).join("")}
                  </select>
                  <select id="log-role-filter" class="select-sm">
                    <option value="all">All Roles</option>
                    <option value="ingress">ingress</option>
                    <option value="egress">egress</option>
                  </select>
                  <select id="log-action-filter" class="select-sm">
                    <option value="all">${esc(t("Exact Action…"))}</option>
                    ${EXACT_LOG_ACTIONS.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("")}
                  </select>
                </div>
              </div>
            </details>
          </div>

          <details id="log-top-paths-panel" class="panel panel-collapsible hidden"${logTopPathsOpen ? " open" : ""}>
            <summary class="panel-summary">
              <span class="panel-summary-lead">
                <span class="panel-summary-caret">${CARET_SVG}</span>
                <strong>${esc(t("Top Requested URLs / Paths"))}</strong>
                <span id="log-top-paths-cnt" class="pill">0</span>
              </span>
              <span class="panel-summary-meta">
                <span class="muted-sm panel-summary-open-only">${esc(t("Click a path to filter"))}</span>
                <span class="panel-summary-toggle-lbl muted-sm"><span class="when-closed">${esc(t("Expand"))}</span><span class="when-open">${esc(t("Collapse"))}</span></span>
              </span>
            </summary>
            <div class="table-scroll" style="margin-top:10px;">
              <table class="table">
                <thead><tr><th>Host</th><th>Path</th><th>Hits</th><th>Blocked</th><th>5xx</th></tr></thead>
                <tbody id="log-top-paths-tbody"></tbody>
              </table>
            </div>
          </details>

          <div class="panel log-split-panel">
            <div class="log-split-head">
              <h3 id="log-items-title">${esc(t("HTTP Access & URL Logs"))} (0)</h3>
              <div class="log-mode-controls">
                <div class="fp-chip-group" role="group" aria-label="${esc(t("Log Grouping Mode"))}">
                  <button type="button" class="fp-chip" data-log-mode="raw" title="${esc(t("Show every individual access log record"))}">${esc(t("Raw"))}</button>
                  <button type="button" class="fp-chip" data-log-mode="identical" title="${esc(t("Merge consecutive identical requests from the same IP, fingerprint, path, status, and verdict into one row"))}">${esc(t("Same Request"))}</button>
                  <button type="button" class="fp-chip" data-log-mode="client" title="${esc(t("Group short-window healthy requests from the same client fingerprint; keep errors and security events standalone"))}">${esc(t("Client Burst"))}</button>
                </div>
                <button type="button" id="btn-log-expand-all" class="btn sm ghost hidden">${esc(t("Expand all"))}</button>
                <span id="log-mode-summary" class="log-mode-summary muted-sm hidden"></span>
                <span id="log-split-hint" class="muted-sm">${esc(t("Click row to inspect lifecycle timeline"))}</span>
              </div>
            </div>
            <div class="log-split-layout">
              <div class="log-list-pane">
                <div class="table-scroll">
                  <table class="table">
                    <thead>
                      <tr>
                        <th style="width:128px;">${esc(t("Time"))}</th>
                        <th style="width:156px;">${esc(t("Status"))}</th>
                        <th>${esc(t("Host & Request"))}</th>
                        <th style="width:118px;text-align:right;">${esc(t("Latency / Verdict"))}</th>
                      </tr>
                    </thead>
                    <tbody id="log-items-tbody"></tbody>
                  </table>
                </div>
                ${renderPaginationShell("log", [25, 50, 100, 200])}
              </div>
              <aside id="log-inspector-pane" class="log-inspector-pane"></aside>
            </div>
          </div>
        </div>`,
      onMount: (r) => {
        const triggerLogSearch = () => {
          logFilters.q = el("log-search-q")?.value.trim() || "";
          logFilters.ip = el("log-search-ip")?.value.trim() || "";
          logFilters.host = el("log-search-host")?.value.trim() || "";
          logFilters.method = el("log-method-filter")?.value || "all";
          logFilters.role = el("log-role-filter")?.value || "all";
          logFilters.node = el("log-node-filter")?.value || "all";
          logFilters.service = el("log-svc-filter")?.value || "all";
          logFilters.country = el("log-country-filter")?.value || "all";
          logFilters.status = el("log-status-filter")?.value || "all";
          logFilters.offset = 0;
          expandedBurstKeys.clear();
          refreshLogs();
        };
        el("log-search-q")?.addEventListener("input", (ev) => { logFilters.q = ev.target.value; });
        el("log-search-ip")?.addEventListener("input", (ev) => { logFilters.ip = ev.target.value; });
        el("log-search-host")?.addEventListener("input", (ev) => { logFilters.host = ev.target.value; });
        el("btn-log-search")?.addEventListener("click", triggerLogSearch);
        ["log-search-q", "log-search-ip", "log-search-host"].forEach((id) => {
          el(id)?.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter") { ev.preventDefault(); triggerLogSearch(); }
          });
        });
        el("log-action-filter")?.addEventListener("change", (ev) => {
          const val = ev.target.value;
          if (val && val !== "all") {
            logFilters.action = val;
            logFilters.offset = 0;
            expandedBurstKeys.clear();
            refreshLogs();
          }
        });
        ["log-status-filter", "log-method-filter", "log-role-filter", "log-node-filter", "log-svc-filter", "log-country-filter"].forEach((id) => {
          el(id)?.addEventListener("change", triggerLogSearch);
        });
        el("btn-log-clear")?.addEventListener("click", () => {
          logFilters = defaultLogFilters();
          expandedBurstKeys.clear();
          refreshLogs();
        });
        el("btn-log-export")?.addEventListener("click", () => {
          downloadJson("exposure-access-logs.json", logData?.items || []);
        });
        r.querySelectorAll("[data-log-act]").forEach((btn) => {
          btn.addEventListener("click", () => {
            logFilters.action = btn.dataset.logAct;
            logFilters.offset = 0;
            expandedBurstKeys.clear();
            refreshLogs();
          });
        });
        el("log-top-paths-panel")?.addEventListener("toggle", (ev) => {
          logTopPathsOpen = Boolean(ev.currentTarget?.open);
          writeBoolPref(LOG_TOP_PATHS_OPEN_KEY, logTopPathsOpen);
        });
        r.querySelectorAll("[data-log-mode]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const nextMode = btn.dataset.logMode;
            if (!LOG_GROUP_MODES.includes(nextMode) || nextMode === logGroupMode) return;
            const prevMode = logGroupMode;
            const needCollapse = nextMode !== "raw";
            logGroupMode = nextMode;
            writeLogGroupMode(nextMode);
            if (logData && lastLogsFetchCollapsed === needCollapse && prevMode !== "client" && nextMode !== "client") {
              updateLogsSubTab();
            } else {
              logFilters.offset = 0;
              clientLogBuf = null;
              expandedBurstKeys.clear();
              refreshLogs();
            }
          });
        });
        el("btn-log-expand-all")?.addEventListener("click", () => {
          if (!lastBurstKeys.length) return;
          const allExpanded = lastBurstKeys.every((k) => expandedBurstKeys.has(k));
          if (allExpanded) expandedBurstKeys.clear();
          else lastBurstKeys.forEach((k) => expandedBurstKeys.add(k));
          updateLogsSubTab();
        });
        wirePaginationShell(
          "log",
          () => logFilters,
          () =>
            logGroupMode === "client" && clientLogBuf
              ? clientLogBuf.entries.length
              : Number(logData?.total_matched ?? (logData?.items || []).length) || 0,
          (opts) => {
            expandedBurstKeys.clear();
            refreshLogs(opts);
          },
          () => (logGroupMode === "client" && clientLogBuf ? clientLogBuf.hasMore : false)
        );
      },
    });
  }

  function updateLogsSubTab() {
    const data = logData || {};
    const sum = data.summary || {};
    const prot = data.log_protection || {};
    const items = data.items || [];
    const topPaths = data.top_paths || [];
    const nodes = (data.available_nodes || []).slice().sort();
    const svcs = (data.available_services || []).slice().sort();
    const countries = (data.available_countries || []).slice().sort();
    const totalMatched = Number(data.total_matched ?? items.length) || 0;

    patchText(el("log-kpi-req-val"), formatCompact(sum.total_requests || 0));
    patchText(el("log-kpi-req-sub"), `${formatCompact(sum.total_events || items.length)} events · ${formatCompact(sum.unique_ips || 0)} unique IPs`);
    patchText(el("log-kpi-blk-val"), formatCompact(sum.blocked_requests || 0));
    patchText(el("log-kpi-blk-sub"), `cache hits: ${formatCompact(sum.cache_hits || 0)} · folded: ${formatCompact(sum.folded_requests || 0)}`);
    patchText(el("log-kpi-5xx-val"), formatCompact(sum.error_5xx_requests || 0));
    patchText(el("log-kpi-5xx-sub"), `${formatCompact(sum.unique_paths || 0)} unique URLs`);
    patchText(el("log-kpi-dos-val"), `${formatCompact(prot.folded_records || 0)} / ${formatCompact(prot.dropped_records || 0)}`);
    patchText(el("log-kpi-dos-sub"), `folded / dropped · ${formatCompact(prot.warn_suppressed || 0)} warns muted`);

    syncInputValue(el("log-search-q"), logFilters.q);
    syncInputValue(el("log-search-ip"), logFilters.ip);
    syncInputValue(el("log-search-host"), logFilters.host);
    syncInputValue(el("log-status-filter"), logFilters.status);
    syncInputValue(el("log-method-filter"), logFilters.method);
    syncInputValue(el("log-role-filter"), logFilters.role);
    syncInputValue(el("log-action-filter"), EXACT_LOG_ACTIONS.includes(logFilters.action) ? logFilters.action : "all");
    syncSelectOptions(el("log-node-filter"), [["all", t("All Hosts")], ...nodes.map((n) => [n, n])], logFilters.node);
    syncSelectOptions(el("log-svc-filter"), [["all", t("All Services")], ...svcs.map((s) => [s, s])], logFilters.service);
    syncSelectOptions(el("log-country-filter"), [["all", t("All Countries")], ...countries.map((c) => [c, c])], logFilters.country);

    const body = el("log-sub-body");
    body?.querySelectorAll("[data-log-act]").forEach((btn) => patchClass(btn, "active", btn.dataset.logAct === logFilters.action));

    const topPathsPanel = el("log-top-paths-panel");
    patchClass(topPathsPanel, "hidden", !topPaths.length);
    patchText(el("log-top-paths-cnt"), String(topPaths.length));
    if (topPaths.length) {
      reconcileList(el("log-top-paths-tbody"), topPaths, {
        getKey: (tp, i) => `${tp.host || ""}:${tp.path || "/"}:${i}`,
        create: () => {
          const tr = document.createElement("tr");
          tr.className = "fp-table-row";
          tr.innerHTML = `
            <td><code data-tp-host></code></td>
            <td><span class="fp-code" data-tp-path></span></td>
            <td><strong data-tp-hits></strong></td>
            <td data-tp-blk></td>
            <td data-tp-5xx></td>`;
          tr.addEventListener("click", () => {
            if (!tr._tp) return;
            logFilters.q = tr._tp.path || "";
            if (tr._tp.host) logFilters.host = tr._tp.host;
            logFilters.offset = 0;
            expandedBurstKeys.clear();
            refreshLogs();
          });
          return tr;
        },
        update: (tr, tp) => {
          tr._tp = tp;
          patchText(tr.querySelector("[data-tp-host]"), tp.host || "-");
          patchText(tr.querySelector("[data-tp-path]"), tp.path || "/");
          patchText(tr.querySelector("[data-tp-hits]"), formatCompact(tp.hits || 0));
          patchHtml(tr.querySelector("[data-tp-blk]"), tp.blocked ? `<span class="pill warn">${formatCompact(tp.blocked)}</span>` : "0");
          patchHtml(tr.querySelector("[data-tp-5xx]"), tp.errors_5xx ? `<span class="pill err">${formatCompact(tp.errors_5xx)}</span>` : "0");
        },
      });
    }

    body?.querySelectorAll("[data-log-mode]").forEach((btn) => {
      patchClass(btn, "active", btn.dataset.logMode === logGroupMode);
    });

    const isBackendCollapsed = data.raw_matched != null || items.some((r) => r.backend_collapsed !== undefined);
    const baseItems =
      logGroupMode === "raw"
        ? items
        : isBackendCollapsed
          ? items
          : collapseConsecutiveLogs(items);

    let entries;
    let burstCount = 0;
    let flaggedCount = 0;
    let pgTotal = totalMatched;
    let pgHasMore = false;
    const lim = Math.max(1, Number(logFilters.limit) || 50);
    const off = Math.max(0, Number(logFilters.offset) || 0);
    if (logGroupMode === "client") {
      const allEntries =
        clientLogBuf && Array.isArray(clientLogBuf.entries)
          ? clientLogBuf.entries
          : groupLogsByClientBurst(baseItems).entries;
      pgTotal = allEntries.length;
      pgHasMore = Boolean(clientLogBuf?.hasMore);
      entries = clientLogBuf ? allEntries.slice(off, off + lim) : allEntries;
      for (const e of entries) {
        if (e.kind === "burst") burstCount += 1;
        else if (e.problematic) flaggedCount += 1;
      }
    } else {
      entries = baseItems.map((r, i) => ({
        kind: "single",
        r,
        order: i,
        problematic: isProblematicLog(r),
      }));
    }

    lastBurstKeys = entries.filter((e) => e.kind === "burst").map((e) => e.key);
    if (expandedBurstKeys.size > 200) {
      const activeBurstSet = new Set(lastBurstKeys);
      expandedBurstKeys = new Set([...expandedBurstKeys].filter((k) => activeBurstSet.has(k)));
    }

    const expandAllBtn = el("btn-log-expand-all");
    if (expandAllBtn) {
      const showExpandAll = logGroupMode === "client" && lastBurstKeys.length > 0;
      patchClass(expandAllBtn, "hidden", !showExpandAll);
      if (showExpandAll) {
        const allOpen = lastBurstKeys.every((k) => expandedBurstKeys.has(k));
        patchText(expandAllBtn, allOpen ? t("Collapse all") : t("Expand all"));
      }
    }

    const rawMatched = Number(data.raw_matched ?? items.length) || 0;
    let countNote = "";
    let titleTotal = String(totalMatched);
    if (logGroupMode === "client") {
      titleTotal = pgHasMore ? `${pgTotal}+` : String(pgTotal);
      if (pgTotal < baseItems.length) countNote = ` · ${baseItems.length} → ${pgTotal}`;
    } else if (logGroupMode !== "raw" && isBackendCollapsed && rawMatched > totalMatched) {
      countNote = ` · ${rawMatched} → ${totalMatched}`;
    } else if (logGroupMode !== "raw" && !isBackendCollapsed && baseItems.length < items.length) {
      countNote = ` · ${items.length} → ${baseItems.length}`;
    }
    patchText(el("log-items-title"), `${t("HTTP Access & URL Logs")} (${titleTotal}${countNote})`);

    const summaryEl = el("log-mode-summary");
    if (summaryEl) {
      if (logGroupMode === "client" && (burstCount > 0 || flaggedCount > 0)) {
        const msg =
          burstCount > 0 && flaggedCount > 0
            ? t("{bursts} bursts · {flagged} flagged", { bursts: burstCount, flagged: flaggedCount })
            : burstCount > 0
              ? t("{bursts} bursts", { bursts: burstCount })
              : t("{flagged} flagged", { flagged: flaggedCount });
        patchText(summaryEl, msg);
        patchClass(summaryEl, "hidden", false);
      } else {
        patchClass(summaryEl, "hidden", true);
      }
    }
    patchText(
      el("log-split-hint"),
      logGroupMode === "client" && lastBurstKeys.length > 0
        ? t("Click burst to expand · click row to inspect")
        : t("Click row to inspect lifecycle timeline")
    );

    const flatRows = flattenDisplayRows(entries, expandedBurstKeys);
    const activeEntry = flatRows.find((e) => e.key === selectedLogKey) || flatRows[0] || null;
    selectedLogKey = activeEntry ? activeEntry.key : null;

    reconcileList(el("log-items-tbody"), flatRows, {
      getKey: (entry) => entry.key,
      emptyHtml: `<tr><td colspan="4" class="muted">${esc(t("No access logs match current filters."))}</td></tr>`,
      create: (entry) => {
        const tr = document.createElement("tr");
        if (entry.kind === "burst") {
          tr.className = "fp-table-row log-row-group";
          tr.tabIndex = 0;
          tr.innerHTML = `
            <td data-lg-t-td style="white-space:nowrap;">
              <div class="log-group-time-row">
                <span class="log-group-caret" aria-hidden="true">${CARET_SVG}</span>
                <span class="mono" data-lg-t></span>
              </div>
              <div class="muted-sm log-time-sub" data-lg-t-sub></div>
            </td>
            <td style="white-space:nowrap;">
              <div style="display:flex;align-items:center;gap:4px;flex-wrap:nowrap;" data-lg-st-row></div>
            </td>
            <td style="max-width:360px;">
              <div class="log-endpoint-path">
                <div class="log-url" data-lg-url></div>
                <span class="pill" data-lg-rep></span>
              </div>
              <div class="log-endpoint-host" data-lg-host></div>
            </td>
            <td class="log-lat-cell">
              <div class="log-lat-val" data-lg-lat></div>
              <div class="log-verdict-sub" data-lg-verd></div>
            </td>`;
          const toggleBurst = () => {
            if (!tr._burstKey) return;
            if (expandedBurstKeys.has(tr._burstKey)) expandedBurstKeys.delete(tr._burstKey);
            else expandedBurstKeys.add(tr._burstKey);
            selectedLogKey = tr._burstKey;
            updateLogsSubTab();
          };
          tr.addEventListener("click", toggleBurst);
          tr.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              toggleBurst();
            }
          });
          return tr;
        }

        tr.className = "fp-table-row";
        tr.innerHTML = `
          <td data-lg-t-td style="white-space:nowrap;">
            <div class="mono" data-lg-t></div>
            <div class="muted-sm hidden" data-lg-t-sub></div>
          </td>
          <td style="white-space:nowrap;">
            <div style="display:flex;align-items:center;gap:6px;" data-lg-st-row></div>
          </td>
          <td style="max-width:360px;">
            <div class="log-endpoint-path">
              <div class="log-url" data-lg-url></div>
              <span class="pill warn hidden" data-lg-rep></span>
            </div>
            <div class="log-endpoint-host" data-lg-host></div>
          </td>
          <td class="log-lat-cell">
            <div class="log-lat-val" data-lg-lat></div>
            <div class="log-verdict-sub" data-lg-verd></div>
          </td>`;
        tr.addEventListener("click", () => {
          if (!tr._logRec) return;
          selectedLogKey = tr._logKey;
          el("log-items-tbody")?.querySelectorAll("tr").forEach((row) => {
            row.classList.toggle("log-row-selected", row === tr);
          });
          renderLogInspector(tr._logRec);
        });
        return tr;
      },
      update: (tr, entry) => {
        if (entry.kind === "burst") {
          const b = entry.burst;
          tr._burst = b;
          tr._burstKey = entry.key;
          const isSel = entry.key === selectedLogKey;
          tr.className = `fp-table-row log-row-group ${entry.expanded ? "is-expanded" : ""} ${isSel ? "log-row-selected" : ""}`;
          tr.setAttribute("aria-expanded", entry.expanded ? "true" : "false");

          const lastSec = Math.floor((b.lastTsMs || b.firstTsMs) / 1000);
          const firstSec = Math.floor((b.firstTsMs || b.lastTsMs) / 1000);
          const durStr = formatBurstDuration((b.lastTsMs || 0) - (b.firstTsMs || 0));
          patchAttr(
            tr.querySelector("[data-lg-t-td]"),
            "title",
            t("{total} req · {distinct} distinct · {range}", {
              total: b.totalRequests,
              distinct: b.distinctRows,
              range: `${formatDateTime(firstSec)} → ${formatDateTime(lastSec)}`,
            })
          );
          patchText(tr.querySelector("[data-lg-t]"), formatTimeOnly(lastSec));
          patchText(
            tr.querySelector("[data-lg-t-sub]"),
            firstSec !== lastSec ? `← ${formatTimeOnly(firstSec)}` : durStr
          );

          const has2xx = b.statusClasses.some((s) => s.label === "2xx");
          const statusPills = b.statusClasses.map((s) => `<span class="pill ${s.cls}">${esc(s.label)}</span>`).join("");
          patchHtml(
            tr.querySelector("[data-lg-st-row]"),
            `<span class="status-dot-sm ${has2xx ? "ok" : "info"}"></span><span class="pill info">${esc(t("{count} req", { count: b.totalRequests }))}</span>${statusPills}`
          );

          const p = b.primaryChild || {};
          const urlEl = tr.querySelector("[data-lg-url]");
          patchAttr(urlEl, "title", `${p.method || "GET"} ${p.path || "/"}${p.query ? `?${p.query}` : ""} (+${b.distinctRows - 1})`);
          patchHtml(
            urlEl,
            `<strong class="mono" style="margin-right:5px;">${esc(p.method || "GET")}</strong><span class="log-url-path">${esc(p.path || "/")}</span>${p.query ? `<span class="log-url-query">?${esc(p.query)}</span>` : ""}`
          );
          patchText(tr.querySelector("[data-lg-rep]"), `+${b.distinctRows - 1}`);

          const visitorIp = b.raw_ip || (b.ip_hmac ? `HMAC:${b.ip_hmac.slice(0, 10)}` : "");
          const geoBadge = b.client_country ? `<span class="pill info">${esc(b.client_country)}</span>` : "";
          const fpBadge = b.clientLabel ? esc(b.clientLabel) : "";
          const hostLead = b.hosts[0] || "-";
          const hostExtra = b.hosts.length > 1 ? ` (+${b.hosts.length - 1})` : "";
          const visitorPart = [visitorIp ? `<span class="mono">${esc(visitorIp)}</span>` : "", geoBadge]
            .filter(Boolean)
            .join(" ");
          const hostMeta = [fpBadge, esc(`${hostLead}${hostExtra}`)].filter(Boolean).join(" · ");
          const hostEl = tr.querySelector("[data-lg-host]");
          patchAttr(
            hostEl,
            "title",
            [b.raw_ip || b.ip_hmac, b.client_country, b.user_agent, b.tls_ja3 ? `JA3 ${b.tls_ja3}` : ""]
              .filter(Boolean)
              .join(" · ")
          );
          patchHtml(
            hostEl,
            visitorPart ? `${visitorPart}${hostMeta ? ` · ${hostMeta}` : ""}` : hostMeta
          );

          patchText(tr.querySelector("[data-lg-lat]"), t("avg {val}", { val: formatLatency(b.avgLatencyMs) }));
          const hitPart = b.cacheHits > 0 ? `${b.cacheHits} HIT · ` : "";
          patchText(tr.querySelector("[data-lg-verd]"), `${hitPart}${formatBytes(b.bytesOut)}`);
          return;
        }

        const r = entry.r;
        const key = entry.key;
        const isChild = entry.kind === "child";
        tr._logRec = r;
        tr._logKey = key;
        const st = Number(r.status) || 0;
        const act = r.action || "allow";
        const evilpot = act === "evilpot" || act === "evilpot_canary" || act === "geo_evilpot" || act === "abuse_evilpot";
        const stCls = evilpot ? "warn" : st >= 500 ? "err" : st >= 400 ? "warn" : st >= 300 ? "info" : "ok";
        const actCls = actionPillCls(act, st);
        const m = computeLogMetrics(r);
        const isMitigated = actCls === "warn" && act !== "unmatched";
        const isSel = key === selectedLogKey;
        const childCls = isChild ? `log-row-child ${entry.isLastChild ? "log-row-child-last" : ""}` : "";
        const toneCls =
          !evilpot && (st >= 500 || actCls === "err")
            ? "log-row-err"
            : isMitigated || entry.problematic
              ? "log-row-mitigated"
              : "";

        tr.className = `fp-table-row ${childCls} ${isSel ? "log-row-selected" : ""} ${toneCls}`;

        patchAttr(
          tr.querySelector("[data-lg-t-td]"),
          "title",
          m.collapsedRows > 1 || m.hasTimeSpan
            ? `Ray: ${r.ray_id || "-"} · ${m.collapsedRows > 1 ? `${m.collapsedRows} ${t("consecutive rows")} · ` : ""}${formatDateTime(Math.floor(m.firstTsMs / 1000))} → ${formatDateTime(m.tsSec)}`
            : `Ray: ${r.ray_id || "-"}`
        );
        patchText(tr.querySelector("[data-lg-t]"), formatTimeOnly(m.tsSec));
        const tSubEl = tr.querySelector("[data-lg-t-sub]");
        const showTimeSpan = m.collapsedRows > 1 || m.hasTimeSpan;
        patchClass(tSubEl, "hidden", !showTimeSpan);
        if (showTimeSpan) {
          patchText(
            tSubEl,
            `← ${formatTimeOnly(Math.floor(m.firstTsMs / 1000))}${m.collapsedRows > 1 ? ` (${m.collapsedRows})` : ""}`
          );
        }

        const cachePill = r.cache_status === "HIT" ? `<span class="pill info">HIT</span>` : "";
        patchHtml(
          tr.querySelector("[data-lg-st-row]"),
          `<span class="status-dot-sm ${stCls}"></span><span class="pill ${stCls}">${st}</span><strong class="mono">${esc(r.method || "-")}</strong>${cachePill}`
        );

        const urlEl = tr.querySelector("[data-lg-url]");
        patchAttr(urlEl, "title", `${r.method || "GET"} ${r.path || "/"}${r.query ? `?${r.query}` : ""}`);
        patchHtml(
          urlEl,
          `<span class="log-url-path">${esc(r.path || "/")}</span>${r.query ? `<span class="log-url-query">?${esc(r.query)}</span>` : ""}`
        );
        const repEl = tr.querySelector("[data-lg-rep]");
        patchClass(repEl, "hidden", m.totalRepeats <= 1);
        if (m.totalRepeats > 1) patchText(repEl, `×${m.totalRepeats}`);

        const routeShort =
          Array.isArray(r.hop_nodes) && r.hop_nodes.length >= 2
            ? r.hop_nodes.join(" → ")
            : [r.node_tag, r.egress?.node_tag].filter(Boolean).join(" → ");
        const ingressInfo = `${r.host || "-"}${routeShort ? ` · ${routeShort}` : ""}`;
        const visitorIp = r.raw_ip || "";
        const geoBadge = r.client_country ? `<span class="pill info">${esc(r.client_country)}</span>` : "";
        const visitorPart = [visitorIp ? `<span class="mono">${esc(visitorIp)}</span>` : "", geoBadge].filter(Boolean).join(" ");
        const hostEl = tr.querySelector("[data-lg-host]");
        patchAttr(
          hostEl,
          "title",
          [visitorIp, r.client_country, ingressInfo].filter(Boolean).join(" · ")
        );
        patchHtml(
          hostEl,
          !isChild && visitorPart ? `${visitorPart} · ${esc(ingressInfo)}` : esc(ingressInfo)
        );

        patchText(tr.querySelector("[data-lg-lat]"), formatLatency(m.totalMs));
        patchText(tr.querySelector("[data-lg-verd]"), act);
      },
    });
    if (activeEntry?.kind === "burst") {
      renderBurstInspector(activeEntry.burst);
    } else {
      renderLogInspector(activeEntry?.r || null);
    }
    updatePaginationBar("log", {
      total: pgTotal,
      offset: off,
      limit: lim,
      hasMore: pgHasMore,
    });
  }

  async function refreshLogs(opts = {}) {
    const baseQs = new URLSearchParams();
    if (logFilters.q) baseQs.set("q", logFilters.q);
    if (logFilters.ip) baseQs.set("ip", logFilters.ip);
    if (logFilters.host) baseQs.set("host", logFilters.host);
    if (logFilters.node !== "all") baseQs.set("node", logFilters.node);
    if (logFilters.service !== "all") baseQs.set("service", logFilters.service);
    if (logFilters.role !== "all") baseQs.set("role", logFilters.role);
    if (logFilters.method !== "all") baseQs.set("method", logFilters.method);
    if (logFilters.status !== "all") baseQs.set("status", logFilters.status);
    if (logFilters.action !== "all") baseQs.set("action", logFilters.action);
    if (logFilters.country && logFilters.country !== "all") baseQs.set("country", logFilters.country);
    applyGlobalTimeRange(baseQs);

    if (logGroupMode === "client") {
      const lim = Math.max(1, Number(logFilters.limit) || 50);
      const off = Math.max(0, Number(logFilters.offset) || 0);
      const needed = off + lim;
      const filterKey = baseQs.toString();
      const previous = opts.paginate && clientLogBuf?.filterKey === filterKey ? clientLogBuf : null;
      const result = await latestRequest("logs", async () => {
        const buf = previous
          ? { ...previous, rawItems: [...previous.rawItems], entries: [...previous.entries] }
          : { filterKey, rawItems: [], entries: [], hasMore: true, nextOffset: 0, firstPage: null };
        const batchSize = Math.min(200, Math.max(lim * 3, 100));
        let batches = 0;
        while (buf.hasMore && buf.entries.length < needed + 1 && batches < 6) {
          batches += 1;
          const qs = new URLSearchParams(baseQs);
          qs.set("offset", String(buf.nextOffset));
          qs.set("limit", String(batchSize));
          qs.set("collapse", "1");
          const batch = await api(`/api/logs?${qs}`);
          const batchItems = batch?.items || [];
          if (!buf.firstPage) buf.firstPage = batch;
          buf.rawItems.push(...batchItems);
          buf.nextOffset += batchItems.length;
          buf.hasMore = Boolean(batch?.has_more) && batchItems.length > 0;
          buf.entries = groupLogsByClientBurst(buf.rawItems).entries;
        }
        return buf;
      });
      if (!result.current) return null;
      clientLogBuf = result.value;
      logData = { ...(clientLogBuf.firstPage || {}), items: clientLogBuf.rawItems };
      lastLogsFetchCollapsed = true;
      if (loggingSubTab === "access") updateLogging("live");
      return logData;
    }

    const qs = new URLSearchParams(baseQs);
    qs.set("offset", String(logFilters.offset || 0));
    qs.set("limit", String(logFilters.limit || 50));
    const wantCollapse = logGroupMode !== "raw";
    qs.set("collapse", wantCollapse ? "1" : "0");
    const result = await latestRequest("logs", () => api(`/api/logs${qs.toString() ? `?${qs}` : ""}`));
    if (!result.current) return null;
    clientLogBuf = null;
    logData = result.value;
    lastLogsFetchCollapsed = wantCollapse;
    if (loggingSubTab === "access") updateLogging("live");
    return logData;
  }

  /* ---------- Sub-tab: Visitors & Fingerprints ---------- */

  function openVisitorDrawer(obs) {
    const js = obs.js_fp;
    const abuseHtml =
      obs.abuse_score != null
        ? `<span class="pill ${obs.abuse_score >= 75 ? "err" : obs.abuse_score >= 25 ? "warn" : "ok"}">${Number(obs.abuse_score)}/100</span>
           ${esc(obs.abuse_country || "-")} · ${esc(obs.abuse_isp || "-")}${obs.abuse_is_tor ? ` <span class="pill warn">TOR</span>` : ""}`
        : `<span class="muted">—</span>`;
    const tamperHtml = js?.tamper_flags?.length
      ? js.tamper_flags.map((f) => `<span class="pill err">${esc(f)}</span>`).join(" ")
      : `<span class="pill ok">none</span>`;

    let webrtcHtml = "";
    if (js) {
      const pubList = (js.webrtc_public_ips || []).map((ip) => `<code>${esc(ip)}</code>`).join(", ") || "-";
      const locList = (js.webrtc_local_ips || []).map((ip) => `<code>${esc(ip)}</code>`).join(", ") || "-";
      const verdictPill = js.webrtc_ip_mismatch
        ? `<span class="pill err">${esc(t("WebRTC IP Leak"))}</span>`
        : js.webrtc_local_ips?.length
          ? `<span class="pill warn">${esc(t("LAN IP Exposed"))}</span>`
          : `<span class="pill ok">${esc(t("No WebRTC IP leak detected"))}</span>`;
      webrtcHtml = `
        <div class="fp-section-hd">${esc(t("WebRTC Leak Detection"))}</div>
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">Verdict &amp; Status</div><div class="fp-kv-val">${verdictPill} <span class="muted-sm">(${esc(js.webrtc_status || "-")}${js.webrtc_mdns ? " · mDNS" : ""})</span></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Public / Local ICE IPs</div><div class="fp-kv-val">pub: ${pubList}<br/>lan: ${locList}</div></div>
        </div>`;
    }

    const ipKey = obs.client_ip || obs.ip_hmac || "";
    const drawer = openDrawer({
      title: `${obs.client_ip || obs.ip_prefix || obs.ip_hmac}`,
      subtitle: `${obs.browser_family || "Client"} · ${obs.os_family || "-"} · ${obs.device_type || "-"}`,
      wide: true,
      bodyHtml: `
        <div class="fp-section-hd">${esc(t("Server-Side Unforgeable Signals (Primary Trust Score)"))}</div>
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">IP / GeoIP / HMAC</div><div class="fp-kv-val">${esc(obs.client_ip || obs.ip_prefix || "-")} ${obs.geo_country ? `<span class="pill info">${esc(obs.geo_country)}${obs.geo_continent ? ` · ${esc(obs.geo_continent)}` : ""}</span>` : ""}<br/><code>${esc(obs.ip_hmac)}</code></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">FP Hash · Source</div><div class="fp-kv-val"><code>${esc(obs.fp_hash)}</code> · ${esc(obs.fp_source || "ua")}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">${esc(t("Server Score"))}</div><div class="fp-kv-val"><strong>${Number(obs.suspicion_score) || 0}/100</strong> · bot:${obs.is_bot ? "yes" : "no"} · headless:${obs.is_headless ? "yes" : "no"}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">${esc(t("AbuseIPDB Reputation"))}</div><div class="fp-kv-val">${abuseHtml}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">${esc(t("TLS JA3 / GREASE"))}</div><div class="fp-kv-val">JA3: <code>${esc(obs.tls_ja3 || "-")}</code>${obs.quic_fp ? `<br/>QUIC: <code>${esc(obs.quic_fp)}</code>` : ""}<br/><span class="muted-sm">ciphers: ${Number(obs.tls_cipher_count) || 0} · GREASE: ${obs.tls_grease ? "yes" : "no"}${obs.tls_alpn_h3 ? " · ALPN h3" : ""}</span></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Route · Traffic</div><div class="fp-kv-val"><code>${esc(obs.service_tag)}</code> @ ${esc(obs.node_tag)} (${esc(obs.host || "-")})<br/><span class="muted-sm">${formatCompact(obs.request_count)} req · ${obs.challenge_count || 0} PoW · ${obs.rate_limited_count || 0} 429</span></div></div>
        </div>
        <div class="fp-section-hd">${esc(t("User-Agent"))}</div>
        <div class="fp-ua-box">${esc(obs.user_agent || "(empty)")}</div>
        ${webrtcHtml}
        ${
          js
            ? `
          <details>
            <summary class="fp-section-hd" style="cursor:pointer;">${esc(t("Browser Fingerprint Signals (Client-Reported)"))}</summary>
            <div class="fp-detail-grid" style="margin-top:8px;">
              <div class="fp-kv"><div class="fp-kv-lbl">Canvas / Audio / Fonts</div><div class="fp-kv-val">cv: <code>${esc(js.canvas_hash || "-")}</code> · au: <code>${esc(js.audio_hash || "-")}</code><br/>fonts: <code>${esc(js.fonts_hash || "-")}</code> (${Number(js.fonts_count) || 0} detected)</div></div>
              <div class="fp-kv"><div class="fp-kv-lbl">WebGL GPU &amp; Extensions</div><div class="fp-kv-val">${esc(js.webgl || "-")}<br/><span class="muted-sm">vendor: ${esc(js.webgl_vendor || "-")} · ext: <code>${esc(js.webgl_ext_hash || "-")}</code> · maxTex: ${Number(js.webgl_max_tex) || 0}</span></div></div>
              <div class="fp-kv"><div class="fp-kv-lbl">Screen &amp; Media Prefs</div><div class="fp-kv-val">${esc(js.screen || "-")} (avail ${esc(js.avail_screen || "-")}) · DPR ${esc(js.dpr || "1")}<br/><span class="muted-sm">${esc(js.media_prefs || "-")}</span></div></div>
              <div class="fp-kv"><div class="fp-kv-lbl">Timezone &amp; Locale</div><div class="fp-kv-val">${esc(js.tz || "-")} (UTC offset ${Number(js.tz_offset) || 0}m)<br/><span class="muted-sm">intl: ${esc(js.intl_locale || "-")} · langs: ${esc(js.languages || js.lang || "-")}</span></div></div>
              <div class="fp-kv"><div class="fp-kv-lbl">Hardware &amp; UA-CH</div><div class="fp-kv-val">${Number(js.cores) || 0} cores · ${Number(js.mem) || 0} GB · touch:${Number(js.touch) || 0} · plugins:${Number(js.plugins_count) || 0} · voices:${Number(js.speech_voices) || 0}<br/><span class="muted-sm">${esc(js.ua_brands || js.platform || "-")}</span></div></div>
              <div class="fp-kv"><div class="fp-kv-lbl">${esc(t("Transport Protocol"))} &amp; Storage / ${esc(t("Automation & Tamper Flags"))}</div><div class="fp-kv-val">proto: <code>${esc(js.next_hop_protocol || "-")}</code> ${js.proto_mismatch ? `<span class="pill warn">${esc(t("Proto Mismatch"))}</span>` : ""} · <code>${esc(js.storage_flags || "-")}</code><br/><div style="margin-top:4px;">${tamperHtml}</div></div></div>
            </div>
          </details>`
            : ""
        }`,
      footerHtml: `
        ${obs.client_ip ? `<button type="button" id="dr-fp-ban" class="btn sm danger">${esc(abuseReportState(store, banNodeTag(obs)).ready ? t("Ban + Report IP…") : t("Ban IP…"))}</button>` : ""}
        ${ipKey ? `<button type="button" id="dr-fp-logs" class="btn sm ghost">${esc(t("View Access Logs for this IP →"))}</button>` : ""}
        <button type="button" id="dr-fp-close" class="btn sm primary">${esc(t("Close"))}</button>`,
    });
    if (!drawer) return;
    el("dr-fp-close")?.addEventListener("click", () => drawer.close());
    el("dr-fp-ban")?.addEventListener("click", () => {
      drawer.close();
      banIpFromRecord(
        {
          raw_ip: obs.client_ip,
          node_tag: obs.node_tag,
          host: obs.host,
          user_agent: obs.user_agent,
          action: "manual",
          block_reason: `visitor fp: ${obs.fp_hash || "-"}`,
        },
        "visitor profile"
      );
    });
    el("dr-fp-logs")?.addEventListener("click", () => {
      loggingSubTab = "access";
      logFilters = { ...defaultLogFilters(), ip: ipKey };
      expandedBurstKeys.clear();
      drawer.close();
      updateLogging("subtab");
      refreshLogs();
    });
  }

  function mountVisitorsShell(body) {
    const riskOptions = [
      ["all", t("All")],
      ["high_abuse", t("Abuse ≥75")],
      ["suspicious", t("Suspicious")],
      ["bot", t("Bot")],
      ["headless", t("Headless")],
      ["webrtc_leak", t("WebRTC Leak")],
      ["tor", "TOR"],
      ["clean", t("Clean")],
    ];
    const sortOptions = [
      ["last_seen", t("Sort: Last Seen")],
      ["suspicion", t("Sort: Suspicion ↓")],
      ["abuse", t("Sort: AbuseIPDB ↓")],
      ["requests", t("Sort: Requests ↓")],
      ["anomalies", t("Sort: 429 / PoW ↓")],
    ];
    createViewShell(body, {
      key: "visitors",
      html: `
        <div class="defaults-workspace">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "fp-kpi-active", label: t("Active Visitors"), value: "0" })}
            ${renderKpiCard({ id: "fp-kpi-risk", label: t("High-Risk & Threats"), value: "0" })}
            ${renderKpiCard({ id: "fp-kpi-ver", label: t("Verification Mix"), value: "0" })}
            ${renderKpiCard({ id: "fp-kpi-rtc", label: t("WebRTC Leaks"), value: "0" })}
          </div>

          <div class="panel">
            <div class="fp-search-bar" style="margin-bottom:10px;">
              <label style="flex:2;min-width:240px;"><span>${esc(t("Search Visitors"))}</span><input id="fp-search-q" type="search" placeholder="${esc(t("Browser, OS, ISP, host, IP/HMAC, JA3, FP hash…"))}" /></label>
              <label style="flex:0.8;min-width:150px;"><span>${esc(t("Sort By"))}</span>
                <select id="fp-sort-select" class="select-sm">
                  ${sortOptions.map(([k, lbl]) => `<option value="${k}">${esc(lbl)}</option>`).join("")}
                </select>
              </label>
              <div class="btn-row" style="align-self:flex-end;">
                <button type="button" id="btn-fp-search" class="btn primary">${esc(t("Search"))}</button>
                <button type="button" id="btn-fp-clear" class="btn ghost">${esc(t("Reset"))}</button>
                <button type="button" id="btn-fp-export" class="btn sm">${esc(t("Export JSON"))}</button>
              </div>
            </div>
            <div class="fp-filter-row">
              <div class="fp-chip-group">
                ${riskOptions.map(([k, lbl]) => `<button type="button" class="fp-chip" data-fp-risk="${k}">${esc(lbl)}</button>`).join("")}
              </div>
            </div>
            <details class="ef-advanced" style="margin-top:10px;">
              <summary>${esc(t("More Filters (IP / Verification Method / Service / Node / Country)"))}</summary>
              <div class="ef-advanced-body" style="display:flex;flex-direction:column;gap:10px;">
                <div class="fp-search-bar">
                  <label style="flex:1;min-width:160px;"><span>${esc(t("IP / Prefix / WebRTC"))}</span><input id="fp-search-ip" type="search" placeholder="${esc(t("IP or HMAC hash"))}" /></label>
                  <div class="fp-chip-group" style="align-self:flex-end;">
                    ${["all", "js", "pow", "beacon", "ua"].map((v) => `<button type="button" class="fp-chip" data-fp-ver="${v}">${v.toUpperCase()}</button>`).join("")}
                  </div>
                </div>
                <div class="btn-row" style="flex-wrap:wrap;">
                  <select id="fp-svc-filter" class="select-sm"></select>
                  <select id="fp-node-filter" class="select-sm"></select>
                  <select id="fp-country-filter" class="select-sm"></select>
                </div>
              </div>
            </details>
          </div>

          <div class="panel">
            <div class="panel-header">
              <h3 id="fp-items-title">${esc(t("Visitor Profile Directory"))} (0)</h3>
              <span class="muted-sm">Click any profile to inspect TLS/QUIC, AbuseIPDB, WebRTC &amp; browser signals</span>
            </div>
            <div class="table-scroll">
              <table class="table">
                <thead>
                  <tr>
                    <th>${esc(t("Visitor"))}</th>
                    <th>${esc(t("Client & Transport"))}</th>
                    <th>${esc(t("Risk & Reputation"))}</th>
                    <th>${esc(t("Target"))}</th>
                    <th>${esc(t("Activity"))}</th>
                    <th>${esc(t("Last Seen"))}</th>
                  </tr>
                </thead>
                <tbody id="fp-items-tbody"></tbody>
              </table>
            </div>
            ${renderPaginationShell("fp")}
          </div>
        </div>`,
      onMount: (r) => {
        const triggerSearch = () => {
          fpFilters.q = el("fp-search-q")?.value.trim() || "";
          fpFilters.ip = el("fp-search-ip")?.value.trim() || "";
          fpFilters.fp = "";
          fpFilters.offset = 0;
          refreshVisitors();
        };
        el("fp-search-q")?.addEventListener("input", (ev) => { fpFilters.q = ev.target.value; });
        el("fp-search-ip")?.addEventListener("input", (ev) => { fpFilters.ip = ev.target.value; });
        el("btn-fp-search")?.addEventListener("click", triggerSearch);
        el("btn-fp-clear")?.addEventListener("click", () => {
          fpFilters = defaultFpFilters();
          refreshVisitors();
        });
        el("btn-fp-export")?.addEventListener("click", () => {
          downloadJson("exposure-visitor-fingerprints.json", fpData?.items || []);
        });
        ["fp-search-q", "fp-search-ip"].forEach((id) => {
          el(id)?.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter") { ev.preventDefault(); triggerSearch(); }
          });
        });
        el("fp-sort-select")?.addEventListener("change", (ev) => { fpFilters.sort = ev.target.value || "last_seen"; fpFilters.offset = 0; refreshVisitors(); });
        el("fp-node-filter")?.addEventListener("change", (ev) => { fpFilters.node = ev.target.value; fpFilters.offset = 0; refreshVisitors(); });
        el("fp-svc-filter")?.addEventListener("change", (ev) => { fpFilters.service = ev.target.value; fpFilters.offset = 0; refreshVisitors(); });
        el("fp-country-filter")?.addEventListener("change", (ev) => { fpFilters.country = ev.target.value; fpFilters.offset = 0; refreshVisitors(); });
        r.querySelectorAll("[data-fp-ver]").forEach((b) =>
          b.addEventListener("click", () => { fpFilters.verified = b.dataset.fpVer; fpFilters.offset = 0; refreshVisitors(); })
        );
        r.querySelectorAll("[data-fp-risk]").forEach((b) =>
          b.addEventListener("click", () => { fpFilters.risk = b.dataset.fpRisk; fpFilters.offset = 0; refreshVisitors(); })
        );
        wirePaginationShell(
          "fp",
          () => fpFilters,
          () => Number(fpData?.total_matched ?? (fpData?.items || []).length) || 0,
          refreshVisitors
        );
      },
    });
  }

  function updateVisitorsSubTab() {
    const data = fpData || {};
    const sum = data.summary || {};
    const nodes = (data.available_nodes || []).slice().sort();
    const svcs = (data.available_services || []).slice().sort();
    const countries = (data.available_countries || []).slice().sort();
    const items = data.items || [];
    const totalMatched = Number(data.total_matched ?? items.length) || 0;
    const highRiskCount = (sum.bots || 0) + (sum.headless || 0) + (sum.high_abuse || 0);

    patchText(el("fp-kpi-active-val"), formatCompact(sum.total_visitors || 0));
    patchText(el("fp-kpi-active-sub"), `${formatCompact(sum.unique_ips || 0)} unique IPs · ${formatCompact(sum.unique_fps || 0)} FPs`);
    patchText(el("fp-kpi-risk-val"), formatCompact(highRiskCount));
    patchText(el("fp-kpi-risk-sub"), `${sum.bots || 0} bots · ${sum.headless || 0} headless · ${sum.high_abuse || 0} abuse≥75 · ${sum.tor_count || 0} TOR`);
    patchText(el("fp-kpi-ver-val"), formatCompact(sum.js_verified || 0));
    patchText(el("fp-kpi-ver-sub"), `${formatCompact(sum.beacon_count || 0)} beacon · ${formatCompact(sum.pow_count || 0)} PoW`);
    patchText(el("fp-kpi-rtc-val"), formatCompact(sum.webrtc_leaks || 0));
    patchText(el("fp-kpi-rtc-sub"), `${sum.webrtc_lan_leaks || 0} LAN IP exposed`);

    syncInputValue(el("fp-search-q"), fpFilters.q);
    syncInputValue(el("fp-search-ip"), fpFilters.ip);
    syncInputValue(el("fp-sort-select"), fpFilters.sort);
    syncSelectOptions(el("fp-node-filter"), [["all", t("All Hosts")], ...nodes.map((n) => [n, n])], fpFilters.node);
    syncSelectOptions(el("fp-svc-filter"), [["all", t("All Services")], ...svcs.map((s) => [s, s])], fpFilters.service);
    syncSelectOptions(el("fp-country-filter"), [["all", t("All Countries")], ...countries.map((c) => [c, c])], fpFilters.country);

    const body = el("log-sub-body");
    body?.querySelectorAll("[data-fp-ver]").forEach((b) => patchClass(b, "active", b.dataset.fpVer === fpFilters.verified));
    body?.querySelectorAll("[data-fp-risk]").forEach((b) => patchClass(b, "active", b.dataset.fpRisk === fpFilters.risk));

    patchText(el("fp-items-title"), `${t("Visitor Profile Directory")} (${totalMatched})`);
    reconcileList(el("fp-items-tbody"), items, {
      getKey: (obs, idx) => `${obs.ip_hmac || obs.client_ip || ""}:${obs.fp_hash || ""}:${obs.service_tag || ""}:${idx}`,
      emptyHtml: `<tr><td colspan="6" class="muted">${esc(t("No visitor fingerprints match."))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.className = "fp-table-row";
        tr.innerHTML = `
          <td>
            <div data-v-ip></div>
            <div class="muted-sm" data-v-sub></div>
          </td>
          <td>
            <div data-v-cli></div>
            <div class="muted-sm" style="display:flex;align-items:center;gap:4px;margin-top:2px;flex-wrap:wrap;" data-v-tr></div>
          </td>
          <td><div style="display:flex;flex-wrap:wrap;gap:4px;align-items:center;" data-v-risk></div></td>
          <td>
            <div><code data-v-svc></code></div>
            <div class="muted-sm" data-v-host></div>
          </td>
          <td>
            <div><strong data-v-req></strong> req</div>
            <div class="muted-sm" data-v-anom></div>
          </td>
          <td>
            <div data-v-last></div>
            <div class="muted-sm hidden" data-v-first></div>
          </td>`;
        tr.addEventListener("click", () => {
          if (tr._obs) openVisitorDrawer(tr._obs);
        });
        return tr;
      },
      update: (tr, obs) => {
        tr._obs = obs;
        const ipPrimary = obs.client_ip || obs.ip_prefix || "-";
        const srcBadge = obs.js_verified
          ? obs.fp_source === "pow"
            ? `<span class="pill ok">PoW</span>`
            : `<span class="pill info">Beacon</span>`
          : `<span class="pill">UA</span>`;
        const js = obs.js_fp;
        const score = Number(obs.suspicion_score) || 0;
        const riskCls = obs.is_headless || obs.is_bot || score >= 60 ? "err" : score >= 30 ? "warn" : "ok";
        const abuseBadge =
          obs.abuse_score != null
            ? `<span class="pill ${obs.abuse_score >= 75 ? "err" : obs.abuse_score >= 25 ? "warn" : "ok"}">Abuse ${Number(obs.abuse_score)}</span>`
            : "";
        const webrtcBadge = js?.webrtc_ip_mismatch
          ? `<span class="pill err">${esc(t("WebRTC IP Leak"))}</span>`
          : js?.webrtc_local_ips?.length
            ? `<span class="pill warn">${esc(t("LAN IP Exposed"))}</span>`
            : "";
        const protoBadge = js?.proto_mismatch ? `<span class="pill warn">${esc(t("Proto Mismatch"))}</span>` : "";
        const geoCode = obs.geo_country || obs.abuse_country || "";
        const geoBadge = geoCode ? `<span class="pill info">${esc(geoCode)}</span>` : "";
        const torBadge = obs.abuse_is_tor ? `<span class="pill warn">TOR</span>` : "";
        const isMitigated = obs.is_bot || obs.is_headless || score >= 60 || (obs.abuse_score ?? 0) >= 75;
        tr.className = `fp-table-row ${isMitigated ? "log-row-mitigated" : ""}`;

        const transportTags = [
          obs.tls_alpn_h3 ? `<span class="pill info">H3</span>` : "",
          obs.tls_grease ? `<span class="pill">GREASE</span>` : "",
          obs.tls_ja3 ? `<span class="pill">TLS</span>` : "",
        ]
          .filter(Boolean)
          .join(" ");
        const subIdentity = obs.abuse_isp ? esc(obs.abuse_isp) : `<span class="fp-code">${esc((obs.ip_hmac || "").slice(0, 12))}</span>`;
        const anomalyCount = (obs.challenge_count || 0) + (obs.rate_limited_count || 0);

        patchHtml(tr.querySelector("[data-v-ip]"), `<strong>${esc(ipPrimary)}</strong> ${geoBadge} ${torBadge}`);
        patchHtml(tr.querySelector("[data-v-sub]"), subIdentity);
        patchHtml(tr.querySelector("[data-v-cli]"), `<strong>${esc(obs.browser_family || "-")}</strong> · ${esc(obs.os_family || "-")} · ${esc(obs.device_type || "-")}`);
        patchHtml(tr.querySelector("[data-v-tr]"), `${srcBadge} ${transportTags}`);
        patchHtml(
          tr.querySelector("[data-v-risk]"),
          `<span class="fp-score-wrap" title="${esc(t("Server Score"))} ${score}/100">
             <span class="fp-score-bar"><span class="fp-score-fill ${riskCls}" style="width:${Math.min(100, score)}%;"></span></span>
             <span class="pill ${riskCls}">${score}</span>
           </span>
           ${abuseBadge}
           ${obs.is_headless ? `<span class="pill err">HEADLESS</span>` : ""}
           ${obs.is_bot ? `<span class="pill err">BOT</span>` : ""}
           ${webrtcBadge}
           ${protoBadge}`
        );
        patchText(tr.querySelector("[data-v-svc]"), obs.service_tag);
        patchText(tr.querySelector("[data-v-host]"), obs.host || obs.node_tag || "-");
        patchText(tr.querySelector("[data-v-req]"), formatCompact(obs.request_count));
        patchText(tr.querySelector("[data-v-anom]"), anomalyCount > 0 ? `${obs.challenge_count || 0} PoW · ${obs.rate_limited_count || 0} 429` : "clean");
        patchText(tr.querySelector("[data-v-last]"), formatDateTime(obs.last_seen_ts));
        const firstEl = tr.querySelector("[data-v-first]");
        const showFirst = Boolean(obs.first_seen_ts && obs.first_seen_ts !== obs.last_seen_ts);
        patchClass(firstEl, "hidden", !showFirst);
        if (showFirst) patchText(firstEl, `since ${formatDateTime(obs.first_seen_ts)}`);
      },
    });
    updatePaginationBar("fp", { total: totalMatched, offset: fpFilters.offset, limit: fpFilters.limit });
  }

  async function refreshVisitors() {
    const qs = new URLSearchParams();
    if (fpFilters.q) qs.set("q", fpFilters.q);
    if (fpFilters.ip) qs.set("ip", fpFilters.ip);
    if (fpFilters.fp) qs.set("fp", fpFilters.fp);
    if (fpFilters.node !== "all") qs.set("node", fpFilters.node);
    if (fpFilters.service !== "all") qs.set("service", fpFilters.service);
    if (fpFilters.country && fpFilters.country !== "all") qs.set("country", fpFilters.country);
    if (fpFilters.verified !== "all") qs.set("verified", fpFilters.verified);
    if (fpFilters.risk !== "all") qs.set("risk", fpFilters.risk);
    if (fpFilters.sort && fpFilters.sort !== "last_seen") qs.set("sort", fpFilters.sort);
    qs.set("offset", String(fpFilters.offset || 0));
    qs.set("limit", String(fpFilters.limit || 50));
    applyGlobalTimeRange(qs);
    const result = await latestRequest("visitors", () => api(`/api/fingerprints${qs.toString() ? `?${qs}` : ""}`));
    if (!result.current) return null;
    fpData = result.value;
    if (loggingSubTab === "visitors") updateLogging("live");
    return fpData;
  }

  /* ---------- Sub-tab: Evilpot & Bans ---------- */

  async function submitUnban(kind, target, nodeTag = null) {
    if (unbanBusy) return;
    unbanBusy = true;
    if (loggingSubTab === "evilpot") updateBansSubTab();
    try {
      const res = await api("/api/security/unban", {
        method: "POST",
        body: JSON.stringify({ kind, target, node_tag: nodeTag || null }),
      });
      showToast(`Unbanned ${res.kind || kind}: ${res.target || target}`);
    } catch (e) {
      showToast(e.message, true);
    } finally {
      unbanBusy = false;
      try {
        await refreshBans();
      } catch (e) {
        showToast(e.message, true);
      }
      if (loggingSubTab === "evilpot") updateBansSubTab();
    }
  }

  function mountBansShell(body) {
    createViewShell(body, {
      key: "evilpot",
      html: `
        <div class="defaults-workspace">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "ep-kpi-bans", label: "Active IP / FP Bans", value: "0 / 0" })}
            ${renderKpiCard({ id: "ep-kpi-hits", label: "Hits Blocked", value: "0" })}
            ${renderKpiCard({ id: "ep-kpi-sess", label: "Evilpot Sessions", value: "0" })}
            ${renderKpiCard({ id: "ep-kpi-evts", label: "Evilpot Events", value: "0" })}
          </div>

          <div class="panel">
            <div class="fp-search-bar" style="margin-bottom:0;">
              <label style="flex:1.4;min-width:200px;"><span>Search (target / reason)</span><input id="ban-search-q" type="search" placeholder="IP, fingerprint hash, reason…" /></label>
              <label><span>Status</span>
                <select id="ban-status-filter">
                  ${["all", "active", "expired", "unbanned"].map((s) => `<option value="${s}">${s}</option>`).join("")}
                </select>
              </label>
              <label><span>Kind</span>
                <select id="ban-kind-filter">
                  ${["all", "ip", "js_fp", "composite_fp"].map((s) => `<option value="${s}">${s}</option>`).join("")}
                </select>
              </label>
              <label><span>Host</span>
                <select id="ban-node-filter"></select>
              </label>
              <div class="btn-row" style="align-self:flex-end;">
                <button type="button" id="btn-ban-search" class="btn primary">${esc(t("Search…"))}</button>
                <button type="button" id="btn-ban-clear" class="btn ghost">${esc(t("Reset"))}</button>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>${esc(t("Bans"))}</h3><span id="ep-bans-cnt" class="pill">0</span></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Status</th><th>Kind</th><th>Target</th><th>Reason</th><th>Host</th><th>Offense</th><th>Banned</th><th>Expires</th><th>Hits</th><th>Action</th></tr></thead>
                <tbody id="ep-bans-tbody"></tbody>
              </table>
            </div>
            ${renderPaginationShell("ban")}
          </div>

          <div class="panel">
            <div class="panel-header"><h3>Evilpot Sessions</h3><span id="ep-sess-cnt" class="pill">0</span></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Status</th><th>Client</th><th>Host</th><th>Persona</th><th>Trapped</th><th>Canary</th><th>SQLi</th><th>RCE</th><th>Last Seen</th></tr></thead>
                <tbody id="ep-sess-tbody"></tbody>
              </table>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>Evilpot Events</h3><span id="ep-evts-cnt" class="pill">0</span></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Time</th><th>Host</th><th>Client</th><th>Verification</th><th>Trap</th><th>Detail</th></tr></thead>
                <tbody id="ep-evts-tbody"></tbody>
              </table>
            </div>
            ${renderPaginationShell("evt")}
          </div>
        </div>`,
      onMount: () => {
        const applyBanFilters = () => {
          banFilters.q = el("ban-search-q")?.value.trim() || "";
          banFilters.status = el("ban-status-filter")?.value || "all";
          banFilters.kind = el("ban-kind-filter")?.value || "all";
          banFilters.node = el("ban-node-filter")?.value || "all";
          banFilters.offset = 0;
          refreshBans();
        };
        el("ban-search-q")?.addEventListener("input", (ev) => { banFilters.q = ev.target.value; });
        el("btn-ban-search")?.addEventListener("click", applyBanFilters);
        el("ban-search-q")?.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") { ev.preventDefault(); applyBanFilters(); }
        });
        ["ban-status-filter", "ban-kind-filter", "ban-node-filter"].forEach((id) =>
          el(id)?.addEventListener("change", applyBanFilters)
        );
        el("btn-ban-clear")?.addEventListener("click", () => {
          banFilters = defaultBanFilters();
          evilpotEventPage.offset = 0;
          refreshBans();
        });
        wirePaginationShell(
          "ban",
          () => banFilters,
          () => Number(banData?.total_matched ?? (banData?.items || []).length) || 0,
          refreshBans
        );
        wirePaginationShell(
          "evt",
          () => evilpotEventPage,
          () => Number(evilpotData?.events_total || 0),
          refreshBans
        );
      },
    });
  }

  function updateBansSubTab() {
    const data = banData || {};
    const ep = evilpotData || {};
    const sum = data.summary || {};
    const items = data.items || [];
    const nodes = (data.available_nodes || []).slice().sort();
    const totalMatched = Number(data.total_matched ?? items.length) || 0;
    const sessions = ep.sessions || [];
    const events = ep.recent_events || [];

    patchText(el("ep-kpi-bans-val"), `${formatCompact(sum.active_ip_bans || 0)} / ${formatCompact(sum.active_fp_bans || 0)}`);
    patchText(el("ep-kpi-bans-sub"), `${formatCompact(sum.total_bans || 0)} total records`);
    patchText(el("ep-kpi-hits-val"), formatCompact(sum.total_hits_blocked || 0));
    patchText(el("ep-kpi-hits-sub"), `${formatCompact(sum.expired_bans || 0)} expired · ${formatCompact(sum.unbanned_bans || 0)} unbanned`);
    patchText(el("ep-kpi-sess-val"), formatCompact(ep.sessions_total || 0));
    patchText(el("ep-kpi-sess-sub"), `${formatCompact(ep.summary?.verified_attack_sessions || 0)} verified · ${formatCompact(ep.summary?.canary_verifications || 0)} canary`);
    patchText(el("ep-kpi-evts-val"), formatCompact(ep.events_total || 0));
    patchText(el("ep-kpi-evts-sub"), `${formatCompact(ep.summary?.traps_triggered || 0)} traps · ${formatCompact(ep.summary?.active_tarpit_connections || 0)} tarpits`);

    syncInputValue(el("ban-search-q"), banFilters.q);
    syncInputValue(el("ban-status-filter"), banFilters.status);
    syncInputValue(el("ban-kind-filter"), banFilters.kind);
    syncSelectOptions(el("ban-node-filter"), [["all", t("All Hosts")], ...nodes.map((n) => [n, n])], banFilters.node);

    const epStatusPillHtml = (s) =>
      s === "verified_exploit"
        ? `<span class="pill err">verified</span>`
        : s === "multi_step_exploitation"
          ? `<span class="pill warn">multi-step</span>`
          : `<span class="pill info">probing</span>`;

    patchText(el("ep-bans-cnt"), String(totalMatched));
    reconcileList(el("ep-bans-tbody"), items, {
      getKey: (b, i) => `${b.kind}:${b.target}:${b.node_tag || ""}:${b.banned_at_unix || i}`,
      emptyHtml: `<tr><td colspan="10" class="muted">${esc(t("No ban records in this window"))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><span class="pill" data-eb-st></span></td>
          <td><code data-eb-kind></code></td>
          <td><code data-eb-target></code></td>
          <td data-eb-reason></td>
          <td><code data-eb-node></code></td>
          <td data-eb-off></td>
          <td class="muted-sm" data-eb-at></td>
          <td class="muted-sm" data-eb-exp></td>
          <td><strong data-eb-hits></strong></td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn sm ghost hidden" data-eb-acc>Access</button>
              <button type="button" class="btn sm danger hidden" data-eb-unban>Unban</button>
              <span class="muted-sm hidden" data-eb-by></span>
            </div>
          </td>`;
        tr.querySelector("[data-eb-acc]").addEventListener("click", () => {
          const rec = tr._banRec;
          if (!rec) return;
          logFilters.ip = rec.target;
          logFilters.offset = 0;
          expandedBurstKeys.clear();
          loggingSubTab = "access";
          updateLogging("subtab");
          refreshLogs();
        });
        tr.querySelector("[data-eb-unban]").addEventListener("click", () => {
          const rec = tr._banRec;
          if (!rec) return;
          openModal({
            title: "Confirm Unban",
            bodyHtml: `<p>Lift the active <code>${esc(rec.kind)}</code> ban on <code>${esc(rec.target)}</code>?</p><p class="muted-sm">Node: ${esc(rec.node_tag)} · reason: ${esc(rec.reason || "-")}</p>`,
            actions: [
              { label: t("Cancel"), cls: "ghost" },
              { label: "Unban", cls: "danger", onClick: () => submitUnban(rec.kind, rec.target, rec.node_tag) },
            ],
          });
        });
        return tr;
      },
      update: (tr, b) => {
        tr._banRec = b;
        const stEl = tr.querySelector("[data-eb-st]");
        if (stEl) {
          stEl.className = `pill ${b.status === "active" ? "err" : b.status === "unbanned" ? "info" : ""}`;
          patchText(stEl, b.status === "active" ? "active" : b.status === "unbanned" ? "unbanned" : "expired");
        }
        patchText(tr.querySelector("[data-eb-kind]"), b.kind);
        patchText(tr.querySelector("[data-eb-target]"), b.target);
        patchText(tr.querySelector("[data-eb-reason]"), b.reason || "-");
        patchText(tr.querySelector("[data-eb-node]"), b.node_tag);
        patchText(tr.querySelector("[data-eb-off]"), String(b.offense_level ?? "-"));
        patchText(tr.querySelector("[data-eb-at]"), formatDateTime(b.banned_at_unix));
        patchText(tr.querySelector("[data-eb-exp]"), b.expires_at_unix ? formatDateTime(b.expires_at_unix) : "—");
        patchText(tr.querySelector("[data-eb-hits]"), formatCompact(b.hits_blocked || 0));
        patchClass(tr.querySelector("[data-eb-acc]"), "hidden", b.kind !== "ip");
        const uBtn = tr.querySelector("[data-eb-unban]");
        patchClass(uBtn, "hidden", b.status !== "active");
        patchAttr(uBtn, "disabled", unbanBusy ? "disabled" : null);
        const byEl = tr.querySelector("[data-eb-by]");
        const showBy = b.status === "unbanned" && Boolean(b.unbanned_by);
        patchClass(byEl, "hidden", !showBy);
        if (showBy) patchText(byEl, `by ${b.unbanned_by}`);
      },
    });
    updatePaginationBar("ban", { total: totalMatched, offset: banFilters.offset, limit: banFilters.limit });

    patchText(el("ep-sess-cnt"), formatCompact(ep.sessions_total || 0));
    reconcileList(el("ep-sess-tbody"), sessions, {
      getKey: (s, i) => `${s.client_ip}:${s.node_tag}:${i}`,
      emptyHtml: `<tr><td colspan="9" class="muted">${esc(t("No evilpot sessions in this window"))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td data-es-st></td>
          <td><code data-es-ip></code></td>
          <td><code data-es-node></code></td>
          <td class="muted-sm" data-es-per></td>
          <td data-es-trap></td>
          <td data-es-can></td>
          <td data-es-sqli></td>
          <td data-es-rce></td>
          <td class="muted-sm" data-es-last></td>`;
        return tr;
      },
      update: (tr, s) => {
        patchHtml(tr.querySelector("[data-es-st]"), epStatusPillHtml(s.status));
        patchText(tr.querySelector("[data-es-ip]"), s.client_ip);
        patchText(tr.querySelector("[data-es-node]"), s.node_tag);
        patchText(tr.querySelector("[data-es-per]"), s.persona_hostname || "-");
        patchText(tr.querySelector("[data-es-trap]"), formatCompact(s.total_trapped_requests || 0));
        patchText(tr.querySelector("[data-es-can]"), formatCompact(s.canary_triggers || 0));
        patchText(tr.querySelector("[data-es-sqli]"), formatCompact(s.sqli_probes || 0));
        patchText(tr.querySelector("[data-es-rce]"), formatCompact((s.rce_commands_executed || []).length));
        patchText(tr.querySelector("[data-es-last]"), formatDateTime(s.last_seen_unix));
      },
    });

    patchText(el("ep-evts-cnt"), formatCompact(ep.events_total || 0));
    reconcileList(el("ep-evts-tbody"), events, {
      getKey: (e, i) => `${e.timestamp_unix}:${e.node_tag}:${e.client_ip}:${i}`,
      emptyHtml: `<tr><td colspan="6" class="muted">${esc(t("No evilpot events in this window"))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="muted-sm" data-ee-t></td>
          <td><code data-ee-node></code></td>
          <td><code data-ee-ip></code></td>
          <td data-ee-ver></td>
          <td><code data-ee-trap></code></td>
          <td data-ee-det></td>`;
        return tr;
      },
      update: (tr, e) => {
        patchText(tr.querySelector("[data-ee-t]"), formatDateTime(e.timestamp_unix));
        patchText(tr.querySelector("[data-ee-node]"), e.node_tag);
        patchText(tr.querySelector("[data-ee-ip]"), e.client_ip);
        patchHtml(tr.querySelector("[data-ee-ver]"), epStatusPillHtml(e.verification_status));
        patchText(tr.querySelector("[data-ee-trap]"), e.trap_kind || "-");
        patchText(tr.querySelector("[data-ee-det]"), e.detail || "-");
      },
    });
    updatePaginationBar("evt", {
      total: ep.events_total || 0,
      offset: evilpotEventPage.offset,
      limit: evilpotEventPage.limit,
    });
  }

  async function refreshBans() {
    const qs = new URLSearchParams();
    if (banFilters.node !== "all") qs.set("node", banFilters.node);
    if (banFilters.status !== "all") qs.set("status", banFilters.status);
    if (banFilters.kind !== "all") qs.set("kind", banFilters.kind);
    if (banFilters.q) qs.set("q", banFilters.q);
    qs.set("offset", String(banFilters.offset || 0));
    qs.set("limit", String(banFilters.limit || 50));
    applyGlobalTimeRange(qs);

    const epQs = new URLSearchParams();
    if (banFilters.node !== "all") epQs.set("node", banFilters.node);
    if (banFilters.q) epQs.set("q", banFilters.q);
    epQs.set("sessions_offset", "0");
    epQs.set("sessions_limit", "50");
    epQs.set("events_offset", String(evilpotEventPage.offset || 0));
    epQs.set("events_limit", String(evilpotEventPage.limit || 25));
    applyGlobalTimeRange(epQs);

    const result = await latestRequest("bans", () => Promise.all([
      api(`/api/bans${qs.toString() ? `?${qs}` : ""}`),
      api(`/api/evilpot${epQs.toString() ? `?${epQs}` : ""}`),
    ]));
    if (!result.current) return null;
    const [b, ep] = result.value;
    banData = b;
    evilpotData = ep;
    if (loggingSubTab === "evilpot") updateLogging("live");
    return b;
  }

  /* ---------- Sub-tab: Alerts ---------- */

  function mountAlertsShell(body) {
    createViewShell(body, {
      key: "alerts",
      html: `
        <div class="defaults-workspace">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "alr-kpi-crit", label: "Critical", value: "0", tone: "err" })}
            ${renderKpiCard({ id: "alr-kpi-warn", label: "Warning", value: "0", tone: "warn" })}
            ${renderKpiCard({ id: "alr-kpi-total", label: "Matched Alerts", value: "0" })}
          </div>

          <div class="panel">
            <div class="fp-search-bar" style="margin-bottom:0;">
              <label style="flex:1.4;min-width:200px;"><span>Search</span><input id="alr-search-q" type="search" placeholder="message or source…" /></label>
              <label><span>Severity</span>
                <select id="alr-severity-filter">
                  ${["all", "info", "warning", "error", "critical"].map((s) => `<option value="${s}">${s}</option>`).join("")}
                </select>
              </label>
              <label><span>Source</span>
                <select id="alr-node-filter"></select>
              </label>
              <div class="btn-row" style="align-self:flex-end;">
                <button type="button" id="btn-alr-search" class="btn primary">${esc(t("Search…"))}</button>
                <button type="button" id="btn-alr-clear" class="btn ghost">${esc(t("Reset"))}</button>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>Alerts</h3><span id="alr-items-cnt" class="pill">0</span></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Message</th></tr></thead>
                <tbody id="alr-items-tbody"></tbody>
              </table>
            </div>
            ${renderPaginationShell("alr")}
          </div>
        </div>`,
      onMount: () => {
        const apply = () => {
          alertFilters.q = el("alr-search-q")?.value.trim() || "";
          alertFilters.severity = el("alr-severity-filter")?.value || "all";
          alertFilters.node = el("alr-node-filter")?.value || "all";
          alertFilters.offset = 0;
          refreshAlerts();
        };
        el("alr-search-q")?.addEventListener("input", (ev) => { alertFilters.q = ev.target.value; });
        el("btn-alr-search")?.addEventListener("click", apply);
        el("alr-search-q")?.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") { ev.preventDefault(); apply(); }
        });
        ["alr-severity-filter", "alr-node-filter"].forEach((id) => el(id)?.addEventListener("change", apply));
        el("btn-alr-clear")?.addEventListener("click", () => {
          alertFilters = defaultAlertFilters();
          refreshAlerts();
        });
        wirePaginationShell(
          "alr",
          () => alertFilters,
          () => Number(alertData?.total_matched ?? (alertData?.items || []).length) || 0,
          refreshAlerts
        );
      },
    });
  }

  function updateAlertsSubTab() {
    const data = alertData || {};
    const items = data.items || [];
    const counts = data.severity_counts || {};
    const sources = (data.available_sources || []).slice().sort();
    const totalMatched = Number(data.total_matched ?? items.length) || 0;

    patchText(el("alr-kpi-crit-val"), formatCompact(counts.critical || 0));
    patchText(el("alr-kpi-crit-sub"), `error: ${formatCompact(counts.error || 0)}`);
    patchText(el("alr-kpi-warn-val"), formatCompact(counts.warning || 0));
    patchText(el("alr-kpi-warn-sub"), `info: ${formatCompact(counts.info || 0)}`);
    patchText(el("alr-kpi-total-val"), formatCompact(totalMatched));
    patchText(el("alr-kpi-total-sub"), data.last_pulled_at ? formatDateTime(data.last_pulled_at) : "-");

    syncInputValue(el("alr-search-q"), alertFilters.q);
    syncInputValue(el("alr-severity-filter"), alertFilters.severity);
    syncSelectOptions(el("alr-node-filter"), [["all", "All sources"], ...sources.map((s) => [s, s])], alertFilters.node);

    patchText(el("alr-items-cnt"), formatCompact(totalMatched));
    reconcileList(el("alr-items-tbody"), items, {
      getKey: (a, i) => `${a.timestamp_ms || a.timestamp || 0}:${a.source || ""}:${i}`,
      emptyHtml: `<tr><td colspan="4" class="muted">${esc(t("No alerts in this window"))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="muted-sm" data-al-t></td>
          <td><code data-al-src></code></td>
          <td><span class="pill" data-al-sev></span></td>
          <td data-al-msg></td>`;
        return tr;
      },
      update: (tr, a) => {
        patchText(tr.querySelector("[data-al-t]"), formatDateTime(a.timestamp_ms ? Number(a.timestamp_ms) / 1000 : a.timestamp));
        patchText(tr.querySelector("[data-al-src]"), a.source);
        const s = a.severity === "warn" ? "warning" : a.severity || "info";
        const sevEl = tr.querySelector("[data-al-sev]");
        if (sevEl) {
          sevEl.className = `pill ${s === "critical" || s === "error" ? "err" : s === "warning" ? "warn" : "info"}`;
          patchText(sevEl, s);
        }
        patchText(tr.querySelector("[data-al-msg]"), a.message);
      },
    });
    updatePaginationBar("alr", { total: totalMatched, offset: alertFilters.offset, limit: alertFilters.limit });
  }

  async function refreshAlerts() {
    const qs = new URLSearchParams();
    if (alertFilters.node !== "all") qs.set("node", alertFilters.node);
    if (alertFilters.severity !== "all") qs.set("severity", alertFilters.severity);
    if (alertFilters.q) qs.set("q", alertFilters.q);
    qs.set("offset", String(alertFilters.offset || 0));
    qs.set("limit", String(alertFilters.limit || 50));
    applyGlobalTimeRange(qs);
    const result = await latestRequest("alerts", () => api(`/api/alerts${qs.toString() ? `?${qs}` : ""}`));
    if (!result.current) return null;
    alertData = result.value;
    if (loggingSubTab === "alerts") updateLogging("live");
    return alertData;
  }

  /* ---------- Sub-tab: Audit ---------- */

  function mountAuditShell(body) {
    createViewShell(body, {
      key: "audit",
      html: `
        <div class="defaults-workspace">
          <div class="panel">
            <div class="fp-search-bar" style="margin-bottom:0;">
              <label style="flex:1.2;min-width:180px;"><span>Search</span><input id="aud-search-q" type="search" placeholder="detail / target…" /></label>
              <label><span>Actor</span><input id="aud-actor" type="search" placeholder="admin" /></label>
              <label><span>Action</span><input id="aud-action" type="search" placeholder="config_apply…" /></label>
              <div class="btn-row" style="align-self:flex-end;">
                <button type="button" id="btn-aud-search" class="btn primary">${esc(t("Search…"))}</button>
                <button type="button" id="btn-aud-clear" class="btn ghost">${esc(t("Reset"))}</button>
              </div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>${esc(t("Audit"))}</h3><span id="aud-items-cnt" class="pill">0</span></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th>Detail</th></tr></thead>
                <tbody id="aud-items-tbody"></tbody>
              </table>
            </div>
            ${renderPaginationShell("aud")}
          </div>
        </div>`,
      onMount: () => {
        const apply = () => {
          auditFilters.q = el("aud-search-q")?.value.trim() || "";
          auditFilters.actor = el("aud-actor")?.value.trim() || "";
          auditFilters.action = el("aud-action")?.value.trim() || "";
          auditFilters.offset = 0;
          refreshAudit();
        };
        el("aud-search-q")?.addEventListener("input", (ev) => { auditFilters.q = ev.target.value; });
        el("aud-actor")?.addEventListener("input", (ev) => { auditFilters.actor = ev.target.value; });
        el("aud-action")?.addEventListener("input", (ev) => { auditFilters.action = ev.target.value; });
        el("btn-aud-search")?.addEventListener("click", apply);
        ["aud-search-q", "aud-actor", "aud-action"].forEach((id) =>
          el(id)?.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter") { ev.preventDefault(); apply(); }
          })
        );
        el("btn-aud-clear")?.addEventListener("click", () => {
          auditFilters = defaultAuditFilters();
          refreshAudit();
        });
        wirePaginationShell(
          "aud",
          () => auditFilters,
          () => Number(auditData?.total_matched ?? (auditData?.items || auditData?.logs || []).length) || 0,
          refreshAudit
        );
      },
    });
  }

  function updateAuditSubTab() {
    const data = auditData || {};
    const items = data.items || data.logs || [];
    const totalMatched = Number(data.total_matched ?? items.length) || 0;

    syncInputValue(el("aud-search-q"), auditFilters.q);
    syncInputValue(el("aud-actor"), auditFilters.actor);
    syncInputValue(el("aud-action"), auditFilters.action);

    patchText(el("aud-items-cnt"), formatCompact(totalMatched));
    reconcileList(el("aud-items-tbody"), items, {
      getKey: (l, i) => `${l.created_at || ""}:${l.actor || ""}:${l.action || ""}:${i}`,
      emptyHtml: `<tr><td colspan="6" class="muted">${esc(t("No audit entries in this window"))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="muted-sm" data-au-t></td>
          <td data-au-actor></td>
          <td><code data-au-act></code></td>
          <td data-au-tgt></td>
          <td><span class="pill" data-au-res></span></td>
          <td data-au-det></td>`;
        return tr;
      },
      update: (tr, l) => {
        patchText(tr.querySelector("[data-au-t]"), formatDateTime(l.created_at));
        patchText(tr.querySelector("[data-au-actor]"), l.actor);
        patchText(tr.querySelector("[data-au-act]"), l.action);
        patchText(tr.querySelector("[data-au-tgt]"), l.target);
        const resEl = tr.querySelector("[data-au-res]");
        if (resEl) {
          resEl.className = `pill ${l.success ? "ok" : "err"}`;
          patchText(resEl, l.success ? "OK" : "FAIL");
        }
        patchText(tr.querySelector("[data-au-det]"), l.detail);
      },
    });
    updatePaginationBar("aud", { total: totalMatched, offset: auditFilters.offset, limit: auditFilters.limit });
  }

  async function refreshAudit() {
    const qs = new URLSearchParams();
    if (auditFilters.actor) qs.set("actor", auditFilters.actor);
    if (auditFilters.action) qs.set("action", auditFilters.action);
    if (auditFilters.q) qs.set("q", auditFilters.q);
    qs.set("offset", String(auditFilters.offset || 0));
    qs.set("limit", String(auditFilters.limit || 50));
    applyGlobalTimeRange(qs);
    const result = await latestRequest("audit", () => api(`/api/audit${qs.toString() ? `?${qs}` : ""}`));
    if (!result.current) return null;
    auditData = result.value;
    if (loggingSubTab === "audit") updateLogging("live");
    return auditData;
  }

  /* ---------- Logging Lifecycle ---------- */

  function updateLogging(reason = "update") {
    const root = el("tab-logging");
    if (!root) return;
    if (reason === "lang") {
      root.dataset.shellKey = "";
    }
    mountLogging(root);
    updateLoggingSubtabsBar();

    const body = el("log-sub-body");
    if (!body) return;
    if (reason === "lang") {
      body.dataset.shellKey = "";
    }

    if (loggingSubTab === "evilpot") {
      mountBansShell(body);
      updateBansSubTab();
    } else if (loggingSubTab === "visitors") {
      mountVisitorsShell(body);
      updateVisitorsSubTab();
    } else if (loggingSubTab === "alerts") {
      mountAlertsShell(body);
      updateAlertsSubTab();
    } else if (loggingSubTab === "audit") {
      mountAuditShell(body);
      updateAuditSubTab();
    } else {
      mountLogsShell(body);
      updateLogsSubTab();
    }
  }

  async function refreshLogging(opts = {}) {
    if (LOG_SUB_TABS.includes(opts?.subTab)) {
      loggingSubTab = opts.subTab;
    }
    if (opts?.service) {
      if (loggingSubTab === "visitors") { fpFilters.service = opts.service; fpFilters.offset = 0; }
      else { logFilters.service = opts.service; logFilters.offset = 0; }
    }
    if (opts?.ip) {
      if (loggingSubTab === "visitors") { fpFilters.ip = opts.ip; fpFilters.offset = 0; }
      else { logFilters.ip = opts.ip; logFilters.offset = 0; }
    }
    if (opts?.q) {
      if (loggingSubTab === "visitors") { fpFilters.q = opts.q; fpFilters.offset = 0; }
      else if (loggingSubTab === "evilpot") { banFilters.q = opts.q; banFilters.offset = 0; }
      else if (loggingSubTab === "alerts") { alertFilters.q = opts.q; alertFilters.offset = 0; }
      else { logFilters.q = opts.q; logFilters.offset = 0; }
    }
    const root = el("tab-logging");
    if (root) mountLogging(root);
    if (opts?.reload === false) {
      updateLogging("render");
      return null;
    }
    updateLogging("refresh");
    if (loggingSubTab === "evilpot") return refreshBans();
    if (loggingSubTab === "visitors") return refreshVisitors();
    if (loggingSubTab === "alerts") return refreshAlerts();
    if (loggingSubTab === "audit") return refreshAudit();
    return refreshLogs();
  }

  function unmountLogging() {}

  return {
    nonDestructive: true,
    mountAnalytics,
    updateAnalytics,
    refreshAnalytics,
    renderAnalytics: () => updateAnalytics("render"),
    unmountAnalytics,
    mountLogging,
    updateLogging,
    refreshLogging,
    renderLogging: () => updateLogging("render"),
    unmountLogging,
    refreshFingerprints: refreshVisitors,
    renderFingerprints: () => updateLogging("render"),
  };
}
