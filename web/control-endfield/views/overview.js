// Overview NOC Dashboard View — Endfield Console Orbit + Telemetry Workbench
import { drawDial } from "../assets/dial.js";
import { wireReadouts } from "../assets/fx.js";
import {
  formatBytes,
  formatCompact,
  formatDateTime,
  formatMinute,
  formatTimeOnly,
  renderAreaLineChart,
  renderBarList,
  renderDonutChart,
  renderMiniTopo,
  themeColors,
} from "../charts.js";
import { getLang, t } from "../i18n.js";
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
  let lastDialSig = "";
  let readoutsWired = false;

  function mount(root = el("tab-overview")) {
    if (!root) return;
    createViewShell(root, {
      key: "overview-endfield-v1",
      html: `
        <div class="board">
          <div class="orbit">
            <figure class="hub">
              <svg id="ov-dial" class="ef-dial" data-dial role="group" aria-label="Control Plane Sections"></svg>
            </figure>

            <!-- L1: Mesh Hosts & Links (cut bottom-right facing dial) -->
            <section class="ef-panel cut-br l1 ef-in-power" style="--i: 0">
              <h2>
                <span class="ef-pair"><span class="ef-eyebrow">Mesh</span><span>${esc(t("Mesh Hosts"))}</span></span>
                <a href="#hosts" data-ov-nav="hosts">${esc(t("Hosts"))}</a>
              </h2>
              <div class="ef-figs">
                <a href="#hosts" data-ov-nav="hosts"><b id="ov-fig-online" data-fx-load data-i18n-skip>0</b><span>${esc(t("Online"))}</span></a>
                <a href="#hosts" data-ov-nav="hosts" id="ov-fig-offline-wrap"><b id="ov-fig-offline" data-fx-load data-i18n-skip>0</b><span>${esc(t("Offline"))}</span></a>
                <a href="#topology" data-ov-nav="topology"><b id="ov-fig-links-up" data-fx-load data-i18n-skip>0</b><span>${esc(t("Links Up"))}</span></a>
              </div>
            </section>

            <!-- R1: Traffic & Visitors (cut bottom-left facing dial) -->
            <section class="ef-panel cut-bl tab-right r1 ef-in-power" style="--i: 0">
              <h2>
                <span class="ef-pair"><span class="ef-eyebrow">Traffic</span><span>${esc(t("Total Requests"))}</span></span>
                <a href="#analytics" data-ov-nav="analytics">${esc(t("Analytics"))}</a>
              </h2>
              <div class="ef-figs">
                <a href="#analytics" data-ov-nav="analytics"><b id="ov-fig-req" data-fx-load data-i18n-skip>0</b><span>${esc(t("Requests"))}</span></a>
                <a href="#analytics" data-ov-nav="analytics"><b id="ov-fig-uv" data-fx-load data-i18n-skip>0</b><span>${esc(t("Visitors"))}</span></a>
                <a href="#security" data-ov-nav="security" id="ov-fig-blocked-wrap"><b id="ov-fig-blocked" data-fx-load data-i18n-skip>0</b><span>${esc(t("Blocked"))}</span></a>
              </div>
            </section>

            <!-- L2: Latency & Errors (stands back with lead-right pin to dial) -->
            <section class="ef-panel lead-right l2 ef-in-power" style="--i: 1">
              <h2>
                <span class="ef-pair"><span class="ef-eyebrow">Latency</span><span>${esc(t("Latency (p50 / p95)"))}</span></span>
                <small id="ov-lat-p99" class="ef-field" data-i18n-skip>p99 0.0ms</small>
              </h2>
              <div class="ef-figs">
                <a href="#analytics" data-ov-nav="analytics"><b id="ov-fig-p50" data-i18n-skip>0.0</b><span>p50 ms</span></a>
                <a href="#analytics" data-ov-nav="analytics"><b id="ov-fig-p95" data-i18n-skip>0.0</b><span>p95 ms</span></a>
                <a href="#logging" data-ov-nav="logging" id="ov-fig-err-wrap"><b id="ov-fig-err" data-i18n-skip>0</b><span>5xx</span></a>
              </div>
            </section>

            <!-- R2: Release & Certs (stands back with lead-left pin to dial) -->
            <section class="ef-panel lead-left tab-right r2 ef-in-power" style="--i: 1">
              <h2>
                <span class="ef-pair"><span class="ef-eyebrow">Release</span><span>${esc(t("Release & Certs"))}</span></span>
                <small id="ov-rev-tag" class="ef-field" data-i18n-skip>#0</small>
              </h2>
              <div class="ef-figs">
                <a href="#domains" data-ov-nav="domains"><b id="ov-fig-certs" data-i18n-skip>0/0</b><span>${esc(t("Certs"))}</span></a>
                <a href="#services" data-ov-nav="services"><b id="ov-fig-svcs" data-i18n-skip>0</b><span>${esc(t("Services"))}</span></a>
                <a href="#logging" data-ov-nav="logging" id="ov-fig-alerts-wrap"><b id="ov-fig-alerts" data-i18n-skip>0</b><span>${esc(t("Alerts"))}</span></a>
              </div>
            </section>

            <!-- L3: Throughput Ledger (cut top-right facing dial) -->
            <section class="ef-panel cut-tr l3 ef-in-power" style="--i: 2">
              <h2><span class="ef-pair"><span class="ef-eyebrow">Throughput</span><span>${esc(t("Traffic Breakdown"))}</span></span></h2>
              <ul class="ef-ledger">
                <li><span>${esc(t("Inbound / Outbound"))}</span><span id="ov-led-bytes" class="ef-field" data-i18n-skip>0 B / 0 B</span></li>
                <li><span>${esc(t("Rate-Limited (429)"))}</span><span id="ov-led-429" class="ef-field" data-i18n-skip>0</span></li>
                <li><span>${esc(t("PoW Challenged / Cleared"))}</span><span id="ov-led-pow" class="ef-field" data-i18n-skip>0 / 0</span></li>
              </ul>
            </section>

            <!-- R3: Control Plane Ledger (cut top-left facing dial) -->
            <section class="ef-panel cut-tl tab-right r3 ef-in-power" style="--i: 2">
              <h2><span class="ef-pair"><span class="ef-eyebrow">Control</span><span>${esc(t("Cluster State"))}</span></span></h2>
              <ul class="ef-ledger">
                <li><span>${esc(t("Active Revision"))}</span><span id="ov-led-rev" class="ef-field" data-i18n-skip>-</span></li>
                <li><span>${esc(t("Drifted Hosts"))}</span><span id="ov-led-drift" class="ef-field" data-i18n-skip>0</span></li>
                <li><span>${esc(t("Degraded / Down Links"))}</span><span id="ov-led-links" class="ef-field" data-i18n-skip>0 / 0</span></li>
              </ul>
            </section>
          </div>
        </div>

        <div class="dashboard-grid-2" style="margin-top: 1.5rem;">
          <section class="ef-panel">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Telemetry</span><span>${esc(t("Traffic & Protection Trend"))}</span></span>
              <small>${esc(t("Aggregated per minute"))}</small>
            </h2>
            <div id="ov-traffic-chart" class="chart-box"></div>
          </section>
          <section class="ef-panel">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Percentiles</span><span>${esc(t("Latency Percentiles (ms)"))}</span></span>
              <small>p50 │ p95 │ p99</small>
            </h2>
            <div id="ov-latency-chart" class="chart-box"></div>
          </section>
        </div>

        <div class="dashboard-grid-3">
          <section class="ef-panel span-2">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Topology</span><span>${esc(t("Live Mesh Health Map"))}</span></span>
              <small>${esc(t("Click a host to inspect in Topology"))}</small>
            </h2>
            <div id="ov-mini-topo" class="mini-topo-box"></div>
          </section>
          <section class="ef-panel">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Links</span><span>${esc(t("Link Status Mix"))}</span></span>
              <small>UP │ DEG │ DOWN</small>
            </h2>
            <div id="ov-link-donut"></div>
          </section>
        </div>

        <div class="dashboard-grid-2">
          <section class="ef-panel">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Ranking</span><span>${esc(t("Top Services by Traffic"))}</span></span>
              <a href="#services" data-ov-nav="services">${esc(t("Services"))}</a>
            </h2>
            <div id="ov-top-services"></div>
          </section>
          <section class="ef-panel">
            <h2>
              <span class="ef-pair"><span class="ef-eyebrow">Alerts</span><span>${esc(t("Recent Alerts"))}</span></span>
              <div class="btn-row" style="margin-left:auto;">
                <select id="ov-alert-filter" class="select-sm">
                  <option value="all">${esc(t("All"))}</option>
                  <option value="critical">Critical</option>
                  <option value="error">Error</option>
                  <option value="warning">Warning</option>
                  <option value="info">Info</option>
                </select>
                <button type="button" id="btn-ov-view-alerts" class="ef-btn small">${esc(t("View all alerts"))}</button>
              </div>
            </h2>
            <div id="ov-maintainer-strip" class="maint-strip hidden" style="margin-bottom:10px;"></div>
            <div class="ef-table-wrap">
              <table class="ef-table">
                <thead><tr><th>Time</th><th>Source</th><th>Severity</th><th>Message</th></tr></thead>
                <tbody id="alerts-tbody"></tbody>
              </table>
            </div>
          </section>
        </div>
      `,
      onMount(container) {
        container.querySelectorAll("[data-ov-nav]").forEach((a) => {
          a.addEventListener("click", (ev) => {
            ev.preventDefault();
            navigate(a.dataset.ovNav);
          });
        });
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
    const stateCls = (sev) => (sev === "critical" || sev === "error" || sev === "warning" ? "ef-state is-alert" : "ef-state");

    reconcileList(tbody, rows, {
      getKey: (a, idx) => `${a.timestamp || ""}|${a.source || ""}|${a.severity || ""}|${idx}`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td class="ef-field"></td><td><code></code></td><td><span class="ef-state"></span></td><td></td>`;
        return tr;
      },
      update: (tr, a) => {
        const sv = normSev(a.severity);
        const tds = tr.children;
        patchText(tds[0], formatDateTime(a.timestamp));
        patchText(tds[1].firstElementChild, a.source || "-");
        const pill = tds[2].firstElementChild;
        const nextCls = stateCls(sv);
        if (pill.className !== nextCls) pill.className = nextCls;
        patchText(pill, sv.toUpperCase());
        patchText(tds[3], a.message || "");
      },
      emptyHtml: `<tr><td colspan="4" class="ef-empty">${esc(t("No active alerts"))}</td></tr>`,
    });
  }

  function updateDial(ov) {
    const svg = el("ov-dial");
    if (!svg) return;
    const tr = ov.traffic || {};
    const cs = ov.certificates_summary || {};
    const online = Number(ov.online_nodes) || 0;
    const totalNodes = Number(ov.node_count) || 0;
    const linksUp = Number(ov.links_up) || 0;
    const linksDeg = Number(ov.links_degraded) || 0;
    const linksDown = Number(ov.links_down) || 0;
    const totalLinks = linksUp + linksDeg + linksDown;
    const certsValid = Number(cs.valid) || 0;
    const certsTotal = Number(cs.total) || 0;
    const totalReq = Number(tr.total_requests) || 0;
    const alertsCount = Number(ov.alerts_total ?? (ov.alerts || []).length) || 0;
    const svcCount = Object.keys((ov.spec || store.spec)?.services || {}).length;
    const domCount = Object.keys((ov.spec || store.spec)?.domains || {}).length;
    const revSeq = ov.latest_release_seq ?? ov.latest_sequence ?? 0;

    const sig = JSON.stringify([
      getLang(),
      online, totalNodes, linksUp, totalLinks, certsValid, certsTotal,
      totalReq, alertsCount, svcCount, domCount, revSeq,
      ov.last_pulled_at || "",
    ]);
    if (sig === lastDialSig) return;
    lastDialSig = sig;

    const nodeShare = totalNodes > 0 ? online / totalNodes : 0;
    const linkShare = totalLinks > 0 ? linksUp / totalLinks : 1;
    const certShare = certsTotal > 0 ? certsValid / certsTotal : 1;

    const readStamp = ov.last_pulled_at ? formatTimeOnly(ov.last_pulled_at) : `REV #${revSeq}`;

    drawDial(svg, {
      idle: {
        label: t("Online Hosts"),
        big: totalNodes > 0 ? `${online}/${totalNodes}` : "0",
        unit: "",
        sub: `${readStamp} │ #${revSeq}`,
      },
      gauges: [
        { label: "NODES", share: nodeShare, alert: totalNodes > 0 && online < totalNodes },
        { label: "LINKS", share: linkShare, alert: totalLinks > 0 && linksUp < totalLinks },
        { label: "CERTS", share: certShare, alert: certsTotal > 0 && certsValid < certsTotal },
      ],
      sections: [
        {
          zh: t("Overview"),
          en: "OVERVIEW",
          big: totalNodes > 0 ? `${online}/${totalNodes}` : "0",
          unit: "HOSTS",
          sub: `#${revSeq}`,
          here: true,
          onClick: () => navigate("overview"),
        },
        {
          zh: t("Analytics"),
          en: "ANALYTICS",
          big: formatCompact(totalReq),
          unit: "REQ",
          sub: `${(tr.p50_ms || 0).toFixed(1)} ms p50`,
          onClick: () => navigate("analytics"),
        },
        {
          zh: t("Logging"),
          en: "LOGGING",
          big: alertsCount,
          unit: "ALERTS",
          sub: `${Number(tr.total_errors) || 0} 5xx`,
          alert: alertsCount > 0,
          onClick: () => navigate("logging"),
        },
        {
          zh: t("Hosts"),
          en: "HOSTS",
          big: online,
          unit: `/ ${totalNodes}`,
          sub: totalNodes - online > 0 ? `${totalNodes - online} offline` : "ALL ONLINE",
          alert: totalNodes > online,
          onClick: () => navigate("hosts"),
        },
        {
          zh: t("Services"),
          en: "SERVICES",
          big: svcCount,
          unit: "ROUTES",
          onClick: () => navigate("services"),
        },
        {
          zh: t("Domains"),
          en: "DOMAINS",
          big: domCount,
          unit: "ZONES",
          sub: `${certsValid}/${certsTotal} certs`,
          alert: certsTotal > 0 && certsValid < certsTotal,
          onClick: () => navigate("domains"),
        },
        {
          zh: t("Security"),
          en: "SECURITY",
          big: formatCompact(Number(tr.total_blocked) || 0),
          unit: "BLOCKED",
          sub: `${formatCompact(Number(tr.total_rate_limited) || 0)} 429`,
          onClick: () => navigate("security"),
        },
        {
          zh: t("Topology"),
          en: "TOPOLOGY",
          big: linksUp,
          unit: `/ ${totalLinks}`,
          sub: linksDeg + linksDown > 0 ? `${linksDeg} deg · ${linksDown} down` : "MESH UP",
          alert: linksDeg + linksDown > 0,
          onClick: () => navigate("topology"),
        },
      ],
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
    const online = Number(ov.online_nodes) || 0;
    const totalNodes = Number(ov.node_count) || 0;
    const offline = Math.max(0, totalNodes - online);
    const linksUp = Number(ov.links_up) || 0;
    const linksDeg = Number(ov.links_degraded) || 0;
    const linksDown = Number(ov.links_down) || 0;
    const blocked = Number(tr.total_blocked) || 0;
    const rl = Number(tr.total_rate_limited) || 0;
    const cs = ov.certificates_summary || {};
    const rev = ov.latest_revision || "";
    const revSeq = ov.latest_release_seq ?? ov.latest_sequence ?? 0;
    const driftedCount = (ov.nodes || []).filter(
      (n) => rev && n.config_revision && n.config_revision !== rev
    ).length;
    const alertsTotal = Number(ov.alerts_total ?? (ov.alerts || []).length) || 0;
    const svcCount = Object.keys((ov.spec || store.spec)?.services || {}).length;

    updateDial(ov);

    patchText(el("ov-fig-online"), String(online));
    patchText(el("ov-fig-offline"), String(offline));
    patchClass(el("ov-fig-offline-wrap"), "is-alert", offline > 0);
    patchText(el("ov-fig-links-up"), String(linksUp));

    patchText(el("ov-fig-req"), formatCompact(totalReq));
    patchText(el("ov-fig-uv"), formatCompact(tr.uv_estimate || 0));
    patchText(el("ov-fig-blocked"), formatCompact(blocked + rl));
    patchClass(el("ov-fig-blocked-wrap"), "is-alert", blocked + rl > 0);

    patchText(el("ov-fig-p50"), (tr.p50_ms || 0).toFixed(1));
    patchText(el("ov-fig-p95"), (tr.p95_ms || 0).toFixed(1));
    patchText(el("ov-fig-err"), formatCompact(totalErr));
    patchClass(el("ov-fig-err-wrap"), "is-alert", totalErr > 0);
    patchText(el("ov-lat-p99"), `p99 ${(tr.p99_ms || 0).toFixed(1)} ms`);

    patchText(el("ov-rev-tag"), rev ? `${rev} (#${revSeq})` : `#${revSeq}`);
    patchText(el("ov-fig-certs"), `${cs.valid ?? 0}/${cs.total ?? 0}`);
    patchText(el("ov-fig-svcs"), String(svcCount));
    patchText(el("ov-fig-alerts"), String(alertsTotal));
    patchClass(el("ov-fig-alerts-wrap"), "is-alert", alertsTotal > 0);

    patchText(el("ov-led-bytes"), `${formatBytes(tr.total_bytes_in || 0)} / ${formatBytes(tr.total_bytes_out || 0)}`);
    patchText(el("ov-led-429"), formatCompact(rl));
    patchClass(el("ov-led-429"), "warn", rl > 0);
    patchText(el("ov-led-pow"), `${formatCompact(tr.total_challenges_issued || 0)} / ${formatCompact(tr.total_challenges_passed || 0)}`);

    patchText(el("ov-led-rev"), rev ? `${rev} (#${revSeq})` : `#${revSeq}`);
    patchText(el("ov-led-drift"), String(driftedCount));
    patchClass(el("ov-led-drift"), "warn", driftedCount > 0);
    patchText(el("ov-led-links"), `${linksDeg} / ${linksDown}`);
    patchClass(el("ov-led-links"), "warn", linksDeg + linksDown > 0);

    if (!readoutsWired) {
      readoutsWired = true;
      wireReadouts(root);
    }

    const tc = themeColors();
    const ts = ov.timeseries || [];
    const labels = ts.map((b) => formatMinute(b.minute_epoch));
    renderAreaLineChart(el("ov-traffic-chart"), {
      labels,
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

    const totalLinks = linksUp + linksDeg + linksDown;
    renderDonutChart(el("ov-link-donut"), {
      centerValue: String(totalLinks),
      centerLabel: "LINKS",
      slices: [
        { label: "UP", value: linksUp, color: tc.ok },
        { label: "DEGRADED", value: linksDeg, color: tc.warn },
        { label: "DOWN", value: linksDown, color: tc.danger },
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
              `<span class="ef-kv"><span>${esc(m.maintainer_tag)}</span><span>backlog ${Number(m.segment_backlog) || 0} │ ${(Number(m.merge_latency_ms) || 0).toFixed(2)}ms</span></span>`
          )
          .join("");
        patchHtml(mStrip, html, { guardFocus: false });
      }
    }
    patchAlerts();
  }

  async function refresh() {
    const qs = new URLSearchParams();
    if (getTimeRangeParams) getTimeRangeParams().applyTo(qs);
    const ov = await api(`/api/overview?${qs}`);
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
