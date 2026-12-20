import { createLatestRequestGate } from "../request-generation.js";
// Overview NOC Dashboard View (Non-Destructive)
import {
  formatBytes,
  formatCompact,
  formatDateTime,
  formatMinute,
  renderAreaLineChart,
  renderBarList,
  renderDonutChart,
  renderMiniTopo,
  themeColors,
} from "../charts.js";
import { t } from "../i18n.js";
import {
  createViewShell,
  el,
  esc,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  syncInputValue,
} from "../ui.js";

export function createOverviewView({ api, store, navigate, getTimeRangeParams }) {
  let alertSeverity = "all";
  let lastTimeRange = null;
  const latestRequest = createLatestRequestGate();

  function mount(root = el("tab-overview")) {
    if (!root) return;
    createViewShell(root, {
      key: "overview-v2",
      html: `
        <div class="kpi-grid">
          <div class="kpi">
            <div class="kpi-label">${esc(t("Mesh Hosts"))}</div>
            <div id="kpi-nodes" class="kpi-val" data-i18n-skip>0 / 0</div>
            <div id="kpi-nodes-sub" class="kpi-sub" data-i18n-skip>-</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">${esc(t("Link Health"))}</div>
            <div id="kpi-links" class="kpi-val" data-i18n-skip>0 / 0 / 0</div>
            <div id="kpi-links-sub" class="kpi-sub">UP / DEGRADED / DOWN</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">${esc(t("Total Requests"))}</div>
            <div id="kpi-requests" class="kpi-val" data-i18n-skip>0</div>
            <div id="kpi-requests-sub" class="kpi-sub" data-i18n-skip>-</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">${esc(t("Unique Visitors (HLL)"))}</div>
            <div id="kpi-uv" class="kpi-val" data-i18n-skip>0</div>
            <div id="kpi-uv-sub" class="kpi-sub" data-i18n-skip>-</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">${esc(t("Latency (p50 / p95)"))}</div>
            <div id="kpi-latency" class="kpi-val" data-i18n-skip>0 / 0 ms</div>
            <div id="kpi-latency-sub" class="kpi-sub" data-i18n-skip>p99: 0.0 ms</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">${esc(t("Release & Certs"))}</div>
            <div id="kpi-certs" class="kpi-val" data-i18n-skip>#0</div>
            <div id="kpi-certs-sub" class="kpi-sub" data-i18n-skip>-</div>
          </div>
        </div>

        <div class="dashboard-grid-2">
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Traffic & Protection Trend"))}</h3>
              <span class="muted-sm">${esc(t("Aggregated per minute"))}</span>
            </div>
            <div id="ov-traffic-chart" class="chart-box"></div>
          </div>
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Latency Percentiles (ms)"))}</h3>
            </div>
            <div id="ov-latency-chart" class="chart-box"></div>
          </div>
        </div>

        <div class="dashboard-grid-3">
          <div class="panel span-2">
            <div class="panel-header">
              <h3>${esc(t("Live Mesh Health Map"))}</h3>
              <span class="muted-sm">${esc(t("Click a host to inspect in Topology"))}</span>
            </div>
            <div id="ov-mini-topo" class="mini-topo-box"></div>
          </div>
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Link Status Mix"))}</h3>
            </div>
            <div id="ov-link-donut"></div>
          </div>
        </div>

        <div class="dashboard-grid-2">
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Top Services by Traffic"))}</h3>
            </div>
            <div id="ov-top-services"></div>
          </div>
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Recent Alerts"))}</h3>
              <div class="btn-row">
                <select id="ov-alert-filter" class="select-sm">
                  <option value="all">${esc(t("All"))}</option>
                  <option value="critical">Critical</option>
                  <option value="error">Error</option>
                  <option value="warning">Warning</option>
                  <option value="info">Info</option>
                </select>
                <button type="button" id="btn-ov-view-alerts" class="btn sm ghost">${esc(t("View all alerts"))} →</button>
              </div>
            </div>
            <div id="ov-maintainer-strip" class="maint-strip hidden" style="margin-bottom:10px;"></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Message</th></tr></thead>
                <tbody id="alerts-tbody"></tbody>
              </table>
            </div>
          </div>
        </div>
      `,
      onMount() {
        el("ov-alert-filter")?.addEventListener("change", (ev) => {
          alertSeverity = ev.target.value;
          patchAlerts();
        });
        el("btn-ov-view-alerts")?.addEventListener("click", () => {
          navigate("logging", { subTab: "alerts" });
        });
      },
    });
  }

  function patchAlerts() {
    const ov = store.overview;
    const tbody = el("alerts-tbody");
    if (!ov || !tbody) return;
    syncInputValue(el("ov-alert-filter"), alertSeverity);
    const normSev = (s) => (s === "warn" ? "warning" : s || "info");
    const rows = (ov.alerts || [])
      .filter((a) => alertSeverity === "all" || normSev(a.severity) === alertSeverity)
      .slice(0, 50);
    const pillCls = (sev) => (sev === "critical" || sev === "error" ? "err" : sev === "warning" ? "warn" : "info");

    reconcileList(tbody, rows, {
      getKey: (a, idx) => `${a.timestamp || ""}|${a.source || ""}|${a.severity || ""}|${idx}`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td class="mono"></td><td><code></code></td><td><span class="pill"></span></td><td></td>`;
        return tr;
      },
      update: (tr, a) => {
        const sv = normSev(a.severity);
        const tds = tr.children;
        patchText(tds[0], formatDateTime(a.timestamp));
        patchText(tds[1].firstElementChild, a.source || "-");
        const pill = tds[2].firstElementChild;
        const nextCls = `pill ${pillCls(sv)}`;
        if (pill.className !== nextCls) pill.className = nextCls;
        patchText(pill, sv);
        patchText(tds[3], a.message || "");
      },
      emptyHtml: `<tr><td colspan="4" class="muted">${esc(t("No active alerts"))}</td></tr>`,
    });
  }

  function update() {
    const root = el("tab-overview");
    if (!root) return;
    mount(root);
    const ov = store.overview;
    if (!ov) return;

    const tr = ov.traffic || {};
    const totalReq = Number(tr.total_requests) || 0;
    const totalErr = Number(tr.total_errors) || 0;
    const errPct = totalReq > 0 ? ((totalErr / totalReq) * 100).toFixed(2) : "0.00";

    patchText(el("kpi-nodes"), `${ov.online_nodes ?? 0} / ${ov.node_count ?? 0}`);
    patchText(
      el("kpi-nodes-sub"),
      `${ov.online_nodes ?? 0} online · ${(ov.node_count ?? 0) - (ov.online_nodes ?? 0)} offline`
    );

    patchText(el("kpi-links"), `${ov.links_up ?? 0} / ${ov.links_degraded ?? 0} / ${ov.links_down ?? 0}`);
    patchText(el("kpi-requests"), formatCompact(totalReq));
    patchText(
      el("kpi-requests-sub"),
      `${errPct}% 5xx · ${formatCompact(tr.total_blocked || 0)} blocked · ${formatCompact(tr.total_rate_limited || 0)} 429`
    );

    patchText(el("kpi-uv"), formatCompact(tr.uv_estimate || 0));
    patchText(
      el("kpi-uv-sub"),
      `${formatBytes(tr.total_bytes_in || 0)} in · ${formatBytes(tr.total_bytes_out || 0)} out`
    );

    patchText(el("kpi-latency"), `${(tr.p50_ms || 0).toFixed(1)} / ${(tr.p95_ms || 0).toFixed(1)} ms`);
    patchText(el("kpi-latency-sub"), `p99: ${(tr.p99_ms || 0).toFixed(1)} ms`);

    const cs = ov.certificates_summary || {};
    const rev = ov.latest_revision || "";
    const revSeq = ov.latest_release_seq ?? ov.latest_sequence ?? 0;
    const driftedCount = (ov.nodes || []).filter(
      (n) => rev && n.config_revision && n.config_revision !== rev
    ).length;
    patchText(el("kpi-certs"), rev ? `${rev}` : `#${revSeq}`);
    patchText(
      el("kpi-certs-sub"),
      `#${revSeq}${driftedCount ? ` (${driftedCount} drifted)` : ""} · ${cs.valid ?? 0}/${cs.total ?? 0} certs · ${ov.alerts_total ?? (ov.alerts || []).length} alerts`
    );

    const tc = themeColors();
    const ts = ov.timeseries || [];
    const labels = ts.map((b) => formatMinute(b.minute_epoch));
    const timeAxis = {
      epochs: ts.map((b) => b.minute_epoch),
      fromMs: lastTimeRange?.fromMs ?? null,
      toMs: lastTimeRange?.toMs ?? null,
      windowSecs: lastTimeRange?.windowSecs ?? null,
    };
    renderAreaLineChart(el("ov-traffic-chart"), {
      labels,
      timeAxis,
      logScale: true,
      series: [
        { name: "Requests", color: tc.accent, values: ts.map((b) => b.requests), area: true },
        { name: "Blocked", color: tc.orange, values: ts.map((b) => b.blocked || 0) },
        { name: "Challenged", color: tc.purple, values: ts.map((b) => b.challenges_issued) },
        { name: "Rate-Limited", color: tc.warn, values: ts.map((b) => b.rate_limited) },
        { name: "Errors", color: tc.danger, values: ts.map((b) => b.errors) },
      ],
    });

    renderAreaLineChart(el("ov-latency-chart"), {
      labels,
      timeAxis,
      unit: "ms",
      logScale: true,
      series: [
        { name: "p99", color: tc.danger, values: ts.map((b) => b.p99_ms), dashed: true },
        { name: "p95", color: tc.warn, values: ts.map((b) => b.p95_ms) },
        { name: "p50", color: tc.ok, values: ts.map((b) => b.p50_ms), area: true },
      ],
    });

    renderMiniTopo(el("ov-mini-topo"), {
      spec: ov.spec,
      liveNodes: ov.nodes || [],
      liveLinks: ov.links || [],
      onNodeClick: (tag) => navigate("topology", { focusNode: tag }),
    });

    const totalLinks = (ov.links_up || 0) + (ov.links_degraded || 0) + (ov.links_down || 0);
    renderDonutChart(el("ov-link-donut"), {
      centerValue: String(totalLinks),
      centerLabel: "Links",
      slices: [
        { label: "UP", value: ov.links_up || 0, color: tc.ok },
        { label: "DEGRADED", value: ov.links_degraded || 0, color: tc.warn },
        { label: "DOWN", value: ov.links_down || 0, color: tc.danger },
      ],
    });

    renderBarList(el("ov-top-services"), ov.service_breakdown || []);

    const mStrip = el("ov-maintainer-strip");
    const maints = ov.maintainers || [];
    if (mStrip) {
      patchClass(mStrip, "hidden", maints.length === 0);
      if (maints.length) {
        const html = maints
          .map(
            (m) =>
              `<span class="maint-chip">Maintainer <b>${esc(m.maintainer_tag)}</b> · backlog <b>${Number(m.segment_backlog) || 0}</b> · merge <b>${(Number(m.merge_latency_ms) || 0).toFixed(2)}ms</b></span>`
          )
          .join("");
        patchHtml(mStrip, html, { guardFocus: false });
      }
    }
    patchAlerts();
  }

  async function refresh() {
    const qs = new URLSearchParams();
    let requestedRange = null;
    if (getTimeRangeParams) {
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
    }
    const result = await latestRequest("overview", () => api(`/api/overview?${qs}`));
    if (!result.current) return null;
    const ov = result.value;
    lastTimeRange = requestedRange;
    store.updateLiveData({ overview: ov, liveNodes: ov.nodes, liveLinks: ov.links });
    if (!store.loaded && ov.spec) {
      store.setFromServer({ spec: ov.spec, live_nodes: ov.nodes, live_links: ov.links }, false);
    }
    update("live");
    return ov;
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount() {},
  };
}
