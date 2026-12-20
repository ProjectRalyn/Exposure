// Hosts Management View (Nodes + Observed Links + Onboarding + Slide-Over Host Config Drawer) — Non-Destructive
import { formatDateTime, formatUptime } from "../charts.js";
import { t } from "../i18n.js";
import {
  defaultMaintainerTemplate,
  defaultNodeSpec,
  defaultTopologyDefaults,
  isReservedKey,
  resolveServiceTargetIngresses,
  rolesFromAny,
  shortestPathBFS,
} from "../store.js";
import {
  closeDrawer,
  copyToClipboard,
  createViewShell,
  el,
  esc,
  generateRandomSecretHex,
  openDrawer,
  openModal,
  parseNum,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  renderBinSlider,
  renderTriSlider,
  shellQuote,
  showToast,
  syncInputValue,
  wireBinSliders,
  wireTriSliders,
} from "../ui.js";

const HOST_LINK_SCHEMES = [
  ["tcp", "TCP (default)"],
  ["tls", "TLS"],
  ["quic", "QUIC (UDP)"],
  ["ws", "WebSocket (ws://)"],
  ["wss", "WebSocket TLS (wss://)"],
  ["h2c", "HTTP/2 Clear (h2c://)"],
  ["h2", "HTTP/2 TLS (h2://)"],
  ["unix", "Unix Socket (unix://)"],
];

function splitListenScheme(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^([a-z0-9]+):\/\/(.*)$/i);
  if (m && HOST_LINK_SCHEMES.some(([k]) => k === m[1].toLowerCase())) {
    return { scheme: m[1].toLowerCase(), rest: m[2] };
  }
  return { scheme: "tcp", rest: s };
}

function joinListenScheme(scheme, rest) {
  const clean = String(rest || "").trim();
  if (!clean) return "";
  return !scheme || scheme === "tcp" ? clean : `${scheme}://${clean}`;
}

export function createHostsView({ api, store, navigate }) {
  let subTab = "nodes"; // nodes | links | onboarding
  let searchQ = "";
  let roleFilter = "all";
  let linkSearchQ = "";
  let linkStateFilter = "all";
  let passphrases = [];
  let hostDrawerTag = null;
  let hostDrawerTab = "general";

  function computeHostStats() {
    const specNodes = store.spec.nodes || {};
    const liveMap = store.liveNodeMap();
    const allTags = new Set([...Object.keys(specNodes), ...liveMap.keys()]);
    const totalCount = allTags.size;
    let onlineCount = 0;
    let ingCount = 0;
    let relCount = 0;
    let egCount = 0;
    let mCount = 0;
    for (const tag of allTags) {
      const live = liveMap.get(tag);
      if (live?.online) onlineCount++;
      const r = specNodes[tag]?.roles || rolesFromAny(live?.roles);
      if (r.ingress) ingCount++;
      if (r.relay) relCount++;
      if (r.egress) egCount++;
      if (r.maintainer) mCount++;
    }
    return { totalCount, onlineCount, ingCount, relCount, egCount, mCount, allTags, liveMap };
  }

  function mount(root = el("tab-hosts")) {
    if (!root) return;
    createViewShell(root, {
      key: "hosts-shell",
      html: `
        <div class="subtabs-bar">
          <div class="subtabs-list">
            <button type="button" class="subtab-btn active" data-hosts-sub="nodes">
              ${esc(t("Hosts"))} <span id="hosts-cnt-nodes" class="subtab-count" data-i18n-skip>0</span>
            </button>
            <button type="button" class="subtab-btn" data-hosts-sub="links">
              ${esc(t("Observed Links"))} <span id="hosts-cnt-links" class="subtab-count" data-i18n-skip>0</span>
            </button>
            <button type="button" class="subtab-btn" data-hosts-sub="onboarding">
              ${esc(t("Node Onboarding"))}
            </button>
          </div>
          <div id="hosts-nodes-actions" class="btn-row">
            <button type="button" id="btn-hosts-sync-live" class="btn sm">${esc(t("Import Live Hosts"))}</button>
            <button type="button" id="btn-hosts-add" class="btn sm primary">${esc(t("+ Add Host"))}</button>
          </div>
        </div>
        <div id="hosts-sub-body"></div>
      `,
      onMount(r) {
        r.querySelectorAll("[data-hosts-sub]").forEach((btn) => {
          btn.addEventListener("click", () => {
            subTab = btn.dataset.hostsSub;
            update("subtab");
            if (subTab === "onboarding") loadPassphrases();
          });
        });
        el("btn-hosts-add")?.addEventListener("click", openAddHostModal);
        el("btn-hosts-sync-live")?.addEventListener("click", importLiveHosts);
      },
    });
  }

  function update() {
    const root = el("tab-hosts");
    if (!root) return;
    mount(root);

    const stats = computeHostStats();
    patchText(el("hosts-cnt-nodes"), String(stats.totalCount));
    patchText(el("hosts-cnt-links"), String((store.liveLinks || []).length));
    patchClass(el("hosts-nodes-actions"), "hidden", subTab !== "nodes");

    root.querySelectorAll("[data-hosts-sub]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.hostsSub === subTab);
    });

    const body = el("hosts-sub-body");
    if (subTab === "nodes") updateNodesSubTab(body, stats);
    else if (subTab === "links") updateLinksSubTab(body);
    else updateOnboardingSubTab(body);
  }

  function updateNodesSubTab(container, stats) {
    createViewShell(container, {
      key: "nodes",
      html: `
        <div class="kpi-grid" style="margin-bottom:16px;">
          <div class="kpi"><div class="kpi-label">${esc(t("Hosts"))}</div><div id="hk-total" class="kpi-val" data-i18n-skip>0 / 0</div><div class="kpi-sub">Online / Total</div></div>
          <div class="kpi"><div class="kpi-label">Ingress</div><div id="hk-ing" class="kpi-val" data-i18n-skip>0</div><div class="kpi-sub">Edge entry hosts</div></div>
          <div class="kpi"><div class="kpi-label">Relay</div><div id="hk-rel" class="kpi-val" data-i18n-skip>0</div><div class="kpi-sub">Mesh forwarders</div></div>
          <div class="kpi"><div class="kpi-label">Egress</div><div id="hk-eg" class="kpi-val" data-i18n-skip>0</div><div class="kpi-sub">Origin connectors</div></div>
          <div class="kpi"><div class="kpi-label">Maintainer</div><div id="hk-maint" class="kpi-val" data-i18n-skip>0</div><div class="kpi-sub">ACME &amp; Telemetry</div></div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3 id="hosts-table-title">${esc(t("Hosts"))}</h3>
            <div class="btn-row">
              <input id="hosts-search-inp" class="input-sm" type="search" placeholder="${esc(t("Filter by host tag or IP…"))}" />
              <select id="hosts-role-sel" class="select-sm">
                <option value="all">${esc(t("All Roles"))}</option>
                <option value="ingress">Ingress</option>
                <option value="relay">Relay</option>
                <option value="egress">Egress</option>
                <option value="maintainer">Maintainer</option>
              </select>
            </div>
          </div>
          <div class="table-scroll">
            <table class="table">
              <thead>
                <tr>
                  <th>${esc(t("Host Tag"))}</th>
                  <th>${esc(t("Roles"))}</th>
                  <th>${esc(t("External IPs"))}</th>
                  <th>${esc(t("Uptime"))}</th>
                  <th>${esc(t("Seq"))}</th>
                  <th>${esc(t("Status"))}</th>
                  <th>${esc(t("Actions"))}</th>
                </tr>
              </thead>
              <tbody id="hosts-nodes-tbody"></tbody>
            </table>
          </div>
        </div>
      `,
      onMount() {
        el("hosts-search-inp")?.addEventListener("input", (ev) => {
          searchQ = ev.target.value;
          patchNodesRows(computeHostStats());
        });
        el("hosts-role-sel")?.addEventListener("change", (ev) => {
          roleFilter = ev.target.value;
          patchNodesRows(computeHostStats());
        });
      },
    });

    syncInputValue(el("hosts-search-inp"), searchQ);
    syncInputValue(el("hosts-role-sel"), roleFilter);

    patchText(el("hk-total"), `${stats.onlineCount} / ${stats.totalCount}`);
    patchText(el("hk-ing"), String(stats.ingCount));
    patchText(el("hk-rel"), String(stats.relCount));
    patchText(el("hk-eg"), String(stats.egCount));
    patchText(el("hk-maint"), String(stats.mCount));

    patchNodesRows(stats);
  }

  function patchNodesRows(stats) {
    const specNodes = store.spec.nodes || {};
    const rows = [...stats.allTags]
      .sort()
      .map((tag) => {
        const spec = specNodes[tag] || null;
        const live = stats.liveMap.get(tag) || null;
        const roles = spec?.roles || rolesFromAny(live?.roles);
        return { tag, spec, live, roles };
      })
      .filter((item) => {
        if (roleFilter !== "all" && !item.roles[roleFilter]) return false;
        if (searchQ) {
          const hay = `${item.tag} ${(item.spec?.external_ips || []).join(" ")}`.toLowerCase();
          if (!hay.includes(searchQ.toLowerCase())) return false;
        }
        return true;
      });

    patchText(el("hosts-table-title"), `${t("Hosts")} (${rows.length})`);

    reconcileList(el("hosts-nodes-tbody"), rows, {
      getKey: (item) => item.tag,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td></td><td></td><td></td><td class="mono"></td><td></td><td></td><td></td>`;
        return tr;
      },
      update: (tr, { tag, spec, live, roles }) => {
        const tds = tr.children;
        const roleChips = ["ingress", "relay", "egress", "maintainer"]
          .filter((r) => roles[r])
          .map((r) => `<span class="role-chip ${r}">${r}</span>`)
          .join(" ");
        const ips = spec?.external_ips || [];
        const ipHtml = ips.length
          ? ips.map((ip) => `<span class="host-pill">${esc(ip)}</span>`).join(" ")
          : `<span class="muted-sm">-</span>`;
        const statusBadge = live
          ? `<span class="pill ${live.online ? "ok" : "err"}">${esc(live.online ? t("ONLINE") : t("OFFLINE"))}</span>`
          : `<span class="pill warn">${esc(t("DRAFT"))}</span>`;
        const inDraft = Boolean(spec);

        patchHtml(
          tds[0],
          `<div><strong>${esc(tag)}</strong></div>${
            live?.pubkey_fingerprint ? `<div class="muted-sm"><code>${esc(live.pubkey_fingerprint.slice(0, 14))}</code></div>` : ""
          }`,
          { guardFocus: false }
        );
        patchHtml(tds[1], `<div class="tag-list">${roleChips || '<span class="muted-sm">-</span>'}</div>`, { guardFocus: false });
        patchHtml(tds[2], `<div class="tag-list">${ipHtml}</div>`, { guardFocus: false });
        patchText(tds[3], live ? formatUptime(live.uptime_secs) : "-");
        patchHtml(
          tds[4],
          live
            ? `<div><code>#${esc(live.config_seq)}</code></div>${
                live.config_revision
                  ? `<div style="margin-top:3px;"><span class="rev-badge ${store.latestRevision && live.config_revision !== store.latestRevision ? "drift" : ""}">${esc(live.config_revision)}</span></div>`
                  : store.latestRevision
                  ? `<div style="margin-top:3px;"><span class="rev-badge drift">outdated</span></div>`
                  : ""
              }`
            : "-",
          { guardFocus: false }
        );
        patchHtml(tds[5], statusBadge, { guardFocus: false });

        const actSig = `${tag}|${inDraft ? 1 : 0}|${live ? 1 : 0}`;
        if (tds[6].dataset.actSig !== actSig) {
          tds[6].dataset.actSig = actSig;
          tds[6].innerHTML = `
            <div class="btn-row">
              <button type="button" class="btn sm primary" data-cfg-host="${esc(tag)}">${esc(t("Configure"))}</button>
              ${inDraft ? `<button type="button" class="btn sm" data-topo-host="${esc(tag)}">${esc(t("Topology"))}</button>` : ""}
              ${live ? `<button type="button" class="btn sm" data-push-host="${esc(tag)}">${esc(t("Push"))}</button>` : ""}
              ${live ? `<button type="button" class="btn sm" data-reconnect-host="${esc(tag)}" title="${esc(t("Drop and re-establish this node's mesh links"))}">${esc(t("Reconnect"))}</button>` : ""}
            </div>`;
          tds[6].querySelector("[data-cfg-host]")?.addEventListener("click", () => {
            if (!store.spec.nodes[tag]) {
              const curLive = store.liveNodeMap().get(tag);
              store.mutate((s) => {
                const n = defaultNodeSpec();
                n.roles = rolesFromAny(curLive?.roles);
                s.nodes[tag] = n;
              });
            }
            openHostDrawer(tag);
          });
          tds[6].querySelector("[data-topo-host]")?.addEventListener("click", () => navigate("topology", { focusNode: tag }));
          tds[6].querySelector("[data-push-host]")?.addEventListener("click", async () => {
            try {
              await api(`/api/nodes/${encodeURIComponent(tag)}/push`, { method: "POST" });
              showToast(`Pushed signed config to ${tag}`);
              refresh();
            } catch (e) {
              showToast(e.message, true);
            }
          });
          const recBtn = tds[6].querySelector("[data-reconnect-host]");
          recBtn?.addEventListener("click", async () => {
            recBtn.disabled = true;
            try {
              const res = await api(`/api/nodes/${encodeURIComponent(tag)}/reconnect`, {
                method: "POST",
                body: JSON.stringify({}),
              });
              const nodes = Array.isArray(res?.nodes) ? res.nodes : [];
              const failed = nodes.filter((n) => !n.ok);
              if (failed.length) {
                const detail = failed.map((n) => n.error).filter(Boolean).join("; ");
                throw new Error(detail || t("Reconnect failed"));
              }
              const reconnected = nodes.reduce((a, n) => a + (n.reconnected || 0), 0);
              showToast(`${t("Reconnected")} ${tag} (${reconnected})`);
              refresh();
            } catch (e) {
              showToast(e.message, true);
            } finally {
              recBtn.disabled = false;
            }
          });
        }
      },
      emptyHtml: `<tr><td colspan="7" class="muted">${esc(t("No hosts configured or discovered yet."))}</td></tr>`,
    });
  }

  function openAddHostModal() {
    openModal({
      title: t("+ Add Host"),
      bodyHtml: `
        <div class="form-grid">
          <label><span>${esc(t("Host Tag"))}</span>
            <input id="new-host-tag" type="text" placeholder="e.g. ingress-jp" autofocus />
          </label>
          <label><span>${esc(t("External Public IPs (IPv4 / IPv6, one per line or CSV — used for DNS sync)"))}</span>
            <input id="new-host-ips" type="text" placeholder="203.0.113.20" />
          </label>
          <div class="acl-chips-row span-2">
            <label class="check-inline"><input type="checkbox" id="nh-r-ingress" checked /> Ingress</label>
            <label class="check-inline"><input type="checkbox" id="nh-r-relay" /> Relay</label>
            <label class="check-inline"><input type="checkbox" id="nh-r-egress" /> Egress</label>
            <label class="check-inline"><input type="checkbox" id="nh-r-maintainer" /> Maintainer</label>
          </div>
        </div>`,
      actions: [
        { label: t("Cancel"), cls: "ghost" },
        {
          label: t("Create"),
          cls: "primary",
          close: false,
          onClick: () => {
            const tag = (el("new-host-tag")?.value || "").trim();
            if (!tag || isReservedKey(tag) || !/^[A-Za-z0-9._-]+$/.test(tag)) {
              showToast("Invalid host tag (use letters, digits, ., _, -)", true);
              return;
            }
            if (store.spec.nodes[tag]) {
              showToast(`Host '${tag}' already exists`, true);
              return;
            }
            const ips = (el("new-host-ips")?.value || "")
              .split(/[,\s]+/)
              .map((s) => s.trim())
              .filter(Boolean);
            store.mutate((s) => {
              const n = defaultNodeSpec();
              n.roles = {
                ingress: Boolean(el("nh-r-ingress")?.checked),
                relay: Boolean(el("nh-r-relay")?.checked),
                egress: Boolean(el("nh-r-egress")?.checked),
                maintainer: Boolean(el("nh-r-maintainer")?.checked),
              };
              n.external_ips = ips;
              if (n.roles.ingress) {
                n.ingress.listeners = [
                  { listen_addr: "0.0.0.0:80", tls: false, redirect_https: true, http3: false, tls12: false, tls13: true },
                  { listen_addr: "0.0.0.0:443", tls: true, redirect_https: false, http3: false, tls12: false, tls13: true },
                ];
              }
              if (n.roles.maintainer) {
                if (!s.maintainer_templates["default-maint"]) {
                  s.maintainer_templates["default-maint"] = defaultMaintainerTemplate();
                }
                n.maintainer_template = "default-maint";
              }
              s.nodes[tag] = n;
            });
            el("modal-backdrop")?.classList.add("hidden");
            update("mutate");
            openHostDrawer(tag);
          },
        },
      ],
    });
  }

  function importLiveHosts() {
    let added = 0;
    store.mutate((s) => {
      for (const ln of store.liveNodes || []) {
        if (!ln.node_tag || s.nodes[ln.node_tag]) continue;
        const n = defaultNodeSpec();
        n.roles = rolesFromAny(ln.roles);
        s.nodes[ln.node_tag] = n;
        added++;
      }
    });
    showToast(added ? `Imported ${added} live host(s) into draft` : "All live hosts are already in draft");
    update("mutate");
  }

  function openHostDrawer(tag, { preserveScroll = false, onCloseExtra = null } = {}) {
    const node = store.spec.nodes[tag];
    if (!node) return;
    if (hostDrawerTag !== tag) {
      hostDrawerTag = tag;
      hostDrawerTab = "general";
      preserveScroll = false;
    }
    store.beginLocalDraft("hosts:drawer");

    const defs = store.spec.defaults || defaultTopologyDefaults();
    const llDefs = defs.link_listener;
    const igDefs = defs.ingress;
    const maintainerNodes = Object.entries(store.spec.nodes || {})
      .filter(([, n]) => n.roles?.maintainer)
      .map(([k]) => k);

    const hostedServices = [];
    for (const [sName, svc] of Object.entries(store.spec.services || {})) {
      const asIng = node.roles.ingress && resolveServiceTargetIngresses(store.spec, svc).includes(tag);
      const asEg = node.roles.egress && svc.egress?.node === tag;
      if (asIng || asEg) {
        hostedServices.push({
          name: sName,
          role: asIng && asEg ? "Ingress + Egress" : asIng ? "Ingress" : "Egress",
          hosts: svc.hosts || [],
        });
      }
    }

    const tabs = [
      { id: "general", label: t("General") },
      { id: "mesh", label: t("Mesh") },
    ];
    if (node.roles.ingress) {
      tabs.push({ id: "ingress", label: t("Ingress"), count: (node.ingress.listeners || []).length });
    }
    if (node.roles.maintainer) {
      tabs.push({ id: "maintainer", label: t("Maintainer") });
    }
    if (!tabs.some((tab) => tab.id === hostDrawerTab)) {
      hostDrawerTab = "general";
    }

    const allServiceNames = Object.keys(store.spec.services || {}).sort();
    const listenersHtml = (node.ingress.listeners || [])
      .map(
        (l, i) => `
      <div class="subcard">
        <div class="subcard-head">
          <span>Listener #${i + 1} ${l.l4_tcp ? `<span class="pill info">L4 TCP${l.tls_passthrough ? " · SNI" : ""}</span>` : `<span class="pill">${l.tls ? "HTTPS" : "HTTP"}</span>`}</span>
          <button type="button" class="btn sm danger" data-hd-del-lis="${i}">${esc(t("Remove"))}</button>
        </div>
        <div class="inspector-row">
          <label><span>${esc(t("Listen Address (host:port)"))}</span>
            <input data-hd-lis-addr="${i}" value="${esc(l.listen_addr || "")}" placeholder="${l.l4_tcp ? "0.0.0.0:2222" : "0.0.0.0:443"}" />
          </label>
          <label><span>${esc(t("Listener Mode"))}</span>
            <select data-hd-lis-mode="${i}">
              <option value="l7" ${!l.l4_tcp ? "selected" : ""}>${esc(t("L7 HTTP / HTTPS"))}</option>
              <option value="l4" ${l.l4_tcp ? "selected" : ""}>${esc(t("L4 Raw TCP"))}</option>
            </select>
          </label>
        </div>
        ${
          l.l4_tcp
            ? `<div style="display:flex;flex-direction:column;gap:8px;margin-top:8px;">
                ${renderBinSlider({ attrName: "data-hd-lis-sni", attrVal: String(i), label: t("TLS SNI Passthrough (route by SNI without decrypting)"), val: Boolean(l.tls_passthrough) })}
                <label><span>${esc(t("Default L4 Service"))}</span>
                  <select data-hd-lis-defsvc="${i}">
                    <option value="">${esc(l.tls_passthrough ? t("(None — match by SNI host)") : t("(Select target service)"))}</option>
                    ${allServiceNames.map((sn) => `<option value="${esc(sn)}" ${l.default_service === sn ? "selected" : ""}>${esc(sn)}</option>`).join("")}
                  </select>
                </label>
              </div>`
            : `<div style="display:flex;flex-direction:column;gap:6px;margin-top:8px;">
                ${renderBinSlider({ attrName: "data-hd-lis-tls", attrVal: String(i), label: "TLS (HTTPS + h2)", val: l.tls })}
                ${
                  l.tls
                    ? `${renderBinSlider({ attrName: "data-hd-lis-tls13", attrVal: String(i), label: "TLS 1.3 (PQC)", val: l.tls13 !== false })}
                       ${renderBinSlider({ attrName: "data-hd-lis-tls12", attrVal: String(i), label: "TLS 1.2 (Legacy)", val: Boolean(l.tls12) })}
                       ${renderBinSlider({ attrName: "data-hd-lis-h3", attrVal: String(i), label: "HTTP/3 (QUIC)", val: Boolean(l.http3) })}`
                    : renderBinSlider({ attrName: "data-hd-lis-redir", attrVal: String(i), label: "Redirect HTTP → HTTPS", val: l.redirect_https })
                }
              </div>`
        }
      </div>`
      )
      .join("");

    const renderGeneralTab = () => `
      <div class="step-card">
        <div class="step-card-head"><span>${esc(t("Node Roles & Identity"))}</span></div>
        <div class="acl-chips-row" style="margin-bottom:10px;">
          ${["ingress", "relay", "egress", "maintainer"]
            .map((r) => `<button type="button" class="acl-chip ${node.roles[r] ? "active" : ""}" data-hd-role="${r}">${r.toUpperCase()}</button>`)
            .join("")}
        </div>
        <label><span>${esc(t("External Public IPs (IPv4 / IPv6, one per line or CSV — used for DNS sync)"))}</span>
          <input id="hd-ext-ips" value="${esc((node.external_ips || []).join(", "))}" placeholder="203.0.113.10, 2001:db8::10" />
        </label>
      </div>

      <div class="step-card">
        <div class="step-card-head">
          <span>${esc(t("Services on this Host"))} (${hostedServices.length})</span>
          <button type="button" id="hd-go-svcs" class="btn sm">${esc(t("Manage Services →"))}</button>
        </div>
        <div class="diff-list">
          ${
            hostedServices.length
              ? hostedServices
                  .map((hs) => `<div class="diff-row"><div><strong>${esc(hs.name)}</strong> <span class="muted-sm">${esc(hs.hosts.join(", "))}</span></div><span class="pill">${esc(hs.role)}</span></div>`)
                  .join("")
              : `<div class="muted-sm">${esc(t("No declarative services bound to this host yet."))}</div>`
          }
        </div>
      </div>
    `;

    const renderMeshTab = () => {
      const ll = node.link_listener;
      const llOverrideCount = ll
        ? [ll.allow_on_demand, ll.allow_tunnel, ll.allow_bootstrap].filter((v) => v !== null && v !== undefined).length
        : 0;
      const llParsed = ll ? splitListenScheme(ll.listen_addr || "") : null;
      const llPh = llParsed
        ? llParsed.scheme === "unix"
          ? "/run/exposure/link.sock"
          : ["ws", "wss", "h2", "h2c"].includes(llParsed.scheme)
            ? "0.0.0.0:10802/exposure-tunnel"
            : "0.0.0.0:10802"
        : "";
      return `
        <div class="step-card">
          <div class="step-card-head">
            <span>${esc(t("Mesh Link Listener"))}</span>
            <label class="check-inline"><input type="checkbox" id="hd-ll-en" ${ll ? "checked" : ""} /> ${esc(t("Enabled"))}</label>
          </div>
          ${
            ll
              ? `<div class="inspector-row">
                  <label style="flex:0.85;"><span>${esc(t("Transport"))}</span>
                    <select id="hd-ll-scheme">
                      ${HOST_LINK_SCHEMES.map(([k, lbl]) => `<option value="${k}" ${llParsed.scheme === k ? "selected" : ""}>${esc(lbl)}</option>`).join("")}
                    </select>
                  </label>
                  <label style="flex:1.4;"><span>${esc(t("Listen Address"))}</span>
                    <input id="hd-ll-addr" value="${esc(llParsed.rest)}" placeholder="${esc(llPh)}" />
                  </label>
                </div>
                <div class="muted-sm" style="margin-top:4px;">${esc(t("Optional params: ?cert=/path/cert.pem&key=/path/key.pem (TLS/QUIC/WSS/H2 auto-generates self-signed if omitted)"))}</div>
                <details class="ef-advanced" ${llOverrideCount > 0 ? "open" : ""}>
                  <summary>
                    <span>${esc(t("Link Access Overrides"))}</span>
                    <span class="ef-adv-badge ${llOverrideCount > 0 ? "is-override" : ""}">${esc(llOverrideCount > 0 ? t("{n} overrides", { n: llOverrideCount }) : t("Inherited"))}</span>
                  </summary>
                  <div class="ef-advanced-body tri-list">
                    ${renderTriSlider({ attrName: "data-hd-ll-tri", attrVal: "allow_on_demand", label: "Allow On-Demand", val: ll.allow_on_demand, inherited: llDefs.allow_on_demand })}
                    ${renderTriSlider({ attrName: "data-hd-ll-tri", attrVal: "allow_tunnel", label: "Allow Reverse Tunnel", val: ll.allow_tunnel, inherited: llDefs.allow_tunnel })}
                    ${renderTriSlider({ attrName: "data-hd-ll-tri", attrVal: "allow_bootstrap", label: "Allow Bootstrap", val: ll.allow_bootstrap, inherited: llDefs.allow_bootstrap })}
                  </div>
                </details>`
              : `<div class="muted-sm">${esc(t("Outbound-only mesh host (dials relays via reverse tunnel)."))}</div>`
          }
        </div>

        <div class="step-card">
          <div class="step-card-head">
            <span>${esc(t("Telemetry Hop Path to Maintainer"))}</span>
            ${maintainerNodes.length ? `<button type="button" id="hd-auto-mhops" class="btn sm">${esc(t("Auto Hops"))}</button>` : ""}
          </div>
          <input id="hd-mhops" value="${esc((node.maintainer_hops || []).join(", "))}" placeholder="${esc(tag)}, relay-1, maintainer-1" />
        </div>
      `;
    };

    const renderIngressTab = () => {
      const secOverrideCount = [
        node.ingress.default_bucket,
        node.ingress.default_antibot,
        node.ingress.default_waf,
        node.ingress.default_geo,
      ].filter(Boolean).length;
      const advOverrideCount = [
        Boolean(node.ingress.server_header),
        Boolean(node.ingress.cert_store_dir),
        Boolean(node.ingress.clearance_secret),
        node.ingress.js_fp_ttl_secs != null,
        node.ingress.js_fp_beacon != null,
      ].filter(Boolean).length;
      return `
        <div class="step-card">
          <div class="step-card-head">
            <span>${esc(t("Ingress Listeners (L7 HTTP/HTTPS & L4 TCP)"))} (${node.ingress.listeners.length})</span>
            <button type="button" id="hd-add-lis" class="btn sm">+ Listener</button>
          </div>
          <div style="display:flex;flex-direction:column;gap:8px;">
            ${listenersHtml || `<div class="muted-sm">${esc(t("No HTTP/HTTPS listeners yet."))}</div>`}
          </div>
        </div>

        <details class="ef-advanced" ${secOverrideCount > 0 ? "open" : ""}>
          <summary>
            <span>${esc(t("Default Security Policy Overrides"))}</span>
            <span class="ef-adv-badge ${secOverrideCount > 0 ? "is-override" : ""}">${esc(secOverrideCount > 0 ? t("{n} overrides", { n: secOverrideCount }) : t("Inherited"))}</span>
          </summary>
          <div class="ef-advanced-body" style="display:flex;flex-direction:column;gap:10px;">
            <div class="inspector-row">
              <label><span>${esc(t("Default Bucket Set"))}</span>
                <select id="hd-ig-def-bucket">
                  <option value="">(Inherit: ${esc(igDefs.default_bucket || "none")})</option>
                  ${[...new Set([...Object.keys(store.spec.bucket_templates || {}), ...Object.keys(node.ingress.rate_limit_buckets || {})])].sort().map((k) => `<option value="${esc(k)}" ${node.ingress.default_bucket === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                </select>
              </label>
              <label><span>${esc(t("Default Antibot Set"))}</span>
                <select id="hd-ig-def-antibot">
                  <option value="">(Inherit: ${esc(igDefs.default_antibot || "none")})</option>
                  ${[...new Set([...Object.keys(store.spec.antibot_templates || {}), ...Object.keys(node.ingress.antibot_sets || {})])].sort().map((k) => `<option value="${esc(k)}" ${node.ingress.default_antibot === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                </select>
              </label>
            </div>
            <div class="inspector-row">
              <label><span>${esc(t("Default WAF Set"))}</span>
                <select id="hd-ig-def-waf">
                  <option value="">(Inherit: ${esc(igDefs.default_waf || "none")})</option>
                  ${[...new Set([...Object.keys(store.spec.waf_templates || {}), ...Object.keys(node.ingress.waf_sets || {})])].sort().map((k) => `<option value="${esc(k)}" ${node.ingress.default_waf === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                </select>
              </label>
              <label><span>${esc(t("Default GeoBlock Set"))}</span>
                <select id="hd-ig-def-geo">
                  <option value="">(Inherit: ${esc(igDefs.default_geo || "none")})</option>
                  ${[...new Set([...Object.keys(store.spec.geo_templates || {}), ...Object.keys(node.ingress.geo_sets || {})])].sort().map((k) => `<option value="${esc(k)}" ${node.ingress.default_geo === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                </select>
              </label>
            </div>
          </div>
        </details>

        <details class="ef-advanced" ${advOverrideCount > 0 ? "open" : ""}>
          <summary>
            <span>${esc(t("Advanced Ingress Runtime"))}</span>
            <span class="ef-adv-badge ${advOverrideCount > 0 ? "is-override" : ""}">${esc(advOverrideCount > 0 ? t("{n} overrides", { n: advOverrideCount }) : t("Inherited"))}</span>
          </summary>
          <div class="ef-advanced-body" style="display:flex;flex-direction:column;gap:10px;">
            <div class="inspector-row">
              <label><span>Server Header</span>
                <select id="hd-ig-server">
                  <option value="" ${!node.ingress.server_header ? "selected" : ""}>(Default: ${esc(igDefs.server_header || "nginx")})</option>
                  <option value="nginx" ${node.ingress.server_header === "nginx" ? "selected" : ""}>nginx</option>
                  <option value="exposure" ${node.ingress.server_header === "exposure" ? "selected" : ""}>exposure</option>
                </select>
              </label>
              <label><span>Cert Store Dir</span>
                <input id="hd-ig-certdir" value="${esc(node.ingress.cert_store_dir || "")}" placeholder="${esc(igDefs.cert_store_dir || "./data/ingress-certs")}" />
              </label>
            </div>
            <div class="inspector-row">
              <label><span>Clearance Secret (empty = Default)</span>
                <div style="display:flex;gap:6px;">
                  <input id="hd-ig-secret" type="password" autocomplete="off" value="${esc(node.ingress.clearance_secret || "")}" placeholder="Inherited from Defaults" />
                  <button type="button" id="hd-gen-secret" class="btn sm">${esc(t("Generate"))}</button>
                </div>
              </label>
              <label><span>JS FP Cooldown TTL (s)</span>
                <input id="hd-ig-fpttl" type="number" min="60" value="${node.ingress.js_fp_ttl_secs ?? ""}" placeholder="Default (${igDefs.js_fp_ttl_secs ?? 3600})" />
              </label>
            </div>
            <div>
              ${renderTriSlider({
                attrName: "data-hd-ig-tri",
                attrVal: "js_fp_beacon",
                label: "Passive JS FP Beacon (Node Default)",
                val: node.ingress.js_fp_beacon,
                inherited: igDefs.js_fp_beacon,
              })}
            </div>
          </div>
        </details>
      `;
    };

    const renderMaintainerTab = () => {
      const curTpl = node.maintainer_template || "default-maint";
      const tplNames = [...new Set([...Object.keys(store.spec.maintainer_templates || {}), curTpl])].sort();
      const sharedBy = Object.entries(store.spec.nodes || {})
        .filter(([, n]) => n.roles?.maintainer && (n.maintainer_template || "default-maint") === curTpl)
        .map(([k]) => k);
      return `
        <div class="step-card">
          <div class="step-card-head">
            <span>${esc(t("Maintainer Template & ACME"))}</span>
            <button type="button" id="hd-open-certs" class="btn sm">${esc(t("Manage Certs & DNS →"))}</button>
          </div>
          <div class="inspector-row">
            <label><span>${esc(t("Maintainer Template"))}</span>
              <div style="display:flex;gap:6px;">
                <select id="hd-maint-tpl">
                  ${tplNames.map((name) => `<option value="${esc(name)}" ${curTpl === name ? "selected" : ""}>${esc(name)}</option>`).join("")}
                </select>
                <button type="button" id="hd-maint-new-tpl" class="btn sm">${esc(t("+ New"))}</button>
              </div>
            </label>
            <label class="check-inline" style="align-self:end;padding-bottom:8px;">
              <input type="checkbox" id="hd-maint-primary" ${store.spec.maintainer_templates?.[curTpl]?.is_primary_cert_manager ? "checked" : ""} /> ${esc(t("Primary Cert Manager"))}
            </label>
          </div>
          ${sharedBy.length > 1 ? `<div class="muted-sm" style="margin-top:8px;">${esc(t("Shared by: {nodes}", { nodes: sharedBy.join(", ") }))}</div>` : ""}
        </div>
      `;
    };

    const tabContent =
      hostDrawerTab === "mesh"
        ? renderMeshTab()
        : hostDrawerTab === "ingress"
          ? renderIngressTab()
          : hostDrawerTab === "maintainer"
            ? renderMaintainerTab()
            : renderGeneralTab();

    const bodyHtml = `
      <div class="subtabs-bar drawer-subtabs">
        <div class="subtabs-list">
          ${tabs
            .map(
              (tab) => `<button type="button" class="subtab-btn ${hostDrawerTab === tab.id ? "active" : ""}" data-hd-tab="${tab.id}">
                ${esc(tab.label)}${tab.count != null ? ` <span class="subtab-count">${tab.count}</span>` : ""}
              </button>`
            )
            .join("")}
        </div>
      </div>
      ${tabContent}
    `;

    const prevScroll = preserveScroll ? (el("drawer-body")?.scrollTop || 0) : 0;

    const drawer = openDrawer({
      title: t("Configure Host: {tag}", { tag }),
      subtitle: ["ingress", "relay", "egress", "maintainer"].filter((r) => node.roles[r]).join(" · ") || "No roles",
      bodyHtml,
      footerHtml: `
        <button type="button" id="hd-del-host" class="btn sm danger">${esc(t("Delete Host from Draft"))}</button>
        <button type="button" id="hd-done" class="btn sm primary">${esc(t("Close"))}</button>
      `,
      onClose: () => {
        hostDrawerTag = null;
        store.endLocalDraft("hosts:drawer");
        update("mutate");
        if (onCloseExtra) onCloseExtra();
      },
    });
    if (!drawer) return;
    if (preserveScroll) drawer.body.scrollTop = prevScroll;

    drawer.body.querySelectorAll("[data-hd-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        hostDrawerTab = btn.dataset.hdTab;
        openHostDrawer(tag);
      });
    });

    drawer.body.querySelectorAll("[data-hd-role]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const r = btn.dataset.hdRole;
        store.mutate((s) => {
          const cur = s.nodes[tag];
          cur.roles[r] = !cur.roles[r];
          if (r === "ingress" && cur.roles.ingress && cur.ingress.listeners.length === 0) {
            cur.ingress.listeners.push({ listen_addr: "0.0.0.0:443", tls: true, redirect_https: false, http3: false, tls12: false, tls13: true });
          }
          if (r === "maintainer" && cur.roles.maintainer && !cur.maintainer_template) {
            if (!s.maintainer_templates["default-maint"]) {
              s.maintainer_templates["default-maint"] = defaultMaintainerTemplate();
            }
            cur.maintainer_template = "default-maint";
          }
        });
        update("mutate");
        openHostDrawer(tag, { preserveScroll: true });
      });
    });

    el("hd-ext-ips")?.addEventListener("input", (ev) => {
      store.mutate((s) => {
        s.nodes[tag].external_ips = ev.target.value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
      }, false);
    });
    el("hd-ll-en")?.addEventListener("change", (ev) => {
      store.mutate((s) => {
        s.nodes[tag].link_listener = ev.target.checked
          ? { listen_addr: "0.0.0.0:10802", allow_on_demand: null, allow_tunnel: null, allow_bootstrap: null }
          : null;
      });
      openHostDrawer(tag, { preserveScroll: true });
    });
    const syncHostListenAddr = () => {
      const schEl = el("hd-ll-scheme");
      const addrEl = el("hd-ll-addr");
      const raw = addrEl?.value.trim() || "";
      let scheme = schEl?.value || "tcp";
      let rest = raw;
      if (/^[a-z0-9]+:\/\//i.test(raw)) {
        const parsed = splitListenScheme(raw);
        scheme = parsed.scheme;
        rest = parsed.rest;
        if (schEl) schEl.value = scheme;
        if (addrEl) addrEl.value = rest;
      }
      store.mutate((s) => {
        if (s.nodes[tag].link_listener) s.nodes[tag].link_listener.listen_addr = joinListenScheme(scheme, rest);
      }, false);
    };
    el("hd-ll-scheme")?.addEventListener("change", syncHostListenAddr);
    el("hd-ll-addr")?.addEventListener("input", syncHostListenAddr);
    wireTriSliders(drawer.body, "data-hd-ll-tri", (field, val) => {
      store.mutate((s) => { if (s.nodes[tag].link_listener) s.nodes[tag].link_listener[field] = val; }, false);
    });

    el("hd-add-lis")?.addEventListener("click", () => {
      store.mutate((s) => {
        s.nodes[tag].ingress.listeners.push({ listen_addr: "0.0.0.0:443", tls: true, redirect_https: false, http3: false, tls12: false, tls13: true });
      });
      openHostDrawer(tag, { preserveScroll: true });
    });
    drawer.body.querySelectorAll("[data-hd-del-lis]").forEach((btn) => {
      btn.addEventListener("click", () => {
        store.mutate((s) => { s.nodes[tag].ingress.listeners.splice(Number(btn.dataset.hdDelLis), 1); });
        openHostDrawer(tag, { preserveScroll: true });
      });
    });
    drawer.body.querySelectorAll("[data-hd-lis-addr]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => { s.nodes[tag].ingress.listeners[Number(inp.dataset.hdLisAddr)].listen_addr = inp.value.trim(); }, false);
      });
    });
    drawer.body.querySelectorAll("[data-hd-lis-mode]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const idx = Number(sel.dataset.hdLisMode);
        const isL4 = sel.value === "l4";
        store.mutate((s) => {
          const l = s.nodes[tag].ingress.listeners[idx];
          if (!l) return;
          l.l4_tcp = isL4;
          if (isL4) {
            l.tls = false;
            l.http3 = false;
            l.redirect_https = false;
          } else {
            l.tls_passthrough = false;
            l.default_service = null;
          }
        });
        openHostDrawer(tag, { preserveScroll: true });
      });
    });
    wireBinSliders(drawer.body, "data-hd-lis-sni", (idx, val) => {
      store.mutate((s) => { s.nodes[tag].ingress.listeners[Number(idx)].tls_passthrough = val; });
      openHostDrawer(tag, { preserveScroll: true });
    });
    drawer.body.querySelectorAll("[data-hd-lis-defsvc]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const idx = Number(sel.dataset.hdLisDefsvc);
        store.mutate((s) => {
          s.nodes[tag].ingress.listeners[idx].default_service = sel.value || null;
        }, false);
      });
    });
    wireBinSliders(drawer.body, "data-hd-lis-tls", (idx, val) => {
      store.mutate((s) => {
        s.nodes[tag].ingress.listeners[Number(idx)].tls = val;
        if (val) s.nodes[tag].ingress.listeners[Number(idx)].redirect_https = false;
        else s.nodes[tag].ingress.listeners[Number(idx)].http3 = false;
      });
      openHostDrawer(tag, { preserveScroll: true });
    });
    wireBinSliders(drawer.body, "data-hd-lis-tls13", (idx, val) => {
      store.mutate((s) => {
        s.nodes[tag].ingress.listeners[Number(idx)].tls13 = val;
        if (!val) s.nodes[tag].ingress.listeners[Number(idx)].http3 = false;
      }, false);
      if (!val) openHostDrawer(tag, { preserveScroll: true });
    });
    wireBinSliders(drawer.body, "data-hd-lis-tls12", (idx, val) => {
      store.mutate((s) => { s.nodes[tag].ingress.listeners[Number(idx)].tls12 = val; }, false);
    });
    wireBinSliders(drawer.body, "data-hd-lis-h3", (idx, val) => {
      store.mutate((s) => { s.nodes[tag].ingress.listeners[Number(idx)].http3 = val; }, false);
    });
    wireBinSliders(drawer.body, "data-hd-lis-redir", (idx, val) => {
      store.mutate((s) => { s.nodes[tag].ingress.listeners[Number(idx)].redirect_https = val; }, false);
    });

    el("hd-ig-server")?.addEventListener("change", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.server_header = ev.target.value; }, false); });
    el("hd-ig-certdir")?.addEventListener("input", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.cert_store_dir = ev.target.value.trim() || null; }, false); });
    el("hd-ig-secret")?.addEventListener("input", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.clearance_secret = ev.target.value.trim(); }, false); });
    el("hd-gen-secret")?.addEventListener("click", () => {
      let secret;
      try { secret = generateRandomSecretHex(32); } catch (err) { showToast(err.message, true); return; }
      store.mutate((s) => { s.nodes[tag].ingress.clearance_secret = secret; });
      if (el("hd-ig-secret")) el("hd-ig-secret").value = secret;
    });
    el("hd-ig-fpttl")?.addEventListener("input", (ev) => {
      store.mutate((s) => { s.nodes[tag].ingress.js_fp_ttl_secs = ev.target.value.trim() ? parseNum(ev.target.value, 3600, 60) : null; }, false);
    });
    el("hd-ig-def-bucket")?.addEventListener("change", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.default_bucket = ev.target.value || null; }, false); });
    el("hd-ig-def-antibot")?.addEventListener("change", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.default_antibot = ev.target.value || null; }, false); });
    el("hd-ig-def-waf")?.addEventListener("change", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.default_waf = ev.target.value || null; }, false); });
    el("hd-ig-def-geo")?.addEventListener("change", (ev) => { store.mutate((s) => { s.nodes[tag].ingress.default_geo = ev.target.value || null; }, false); });
    wireTriSliders(drawer.body, "data-hd-ig-tri", (field, val) => { store.mutate((s) => { s.nodes[tag].ingress[field] = val; }, false); });

    el("hd-maint-tpl")?.addEventListener("change", (ev) => {
      const next = ev.target.value.trim() || "default-maint";
      store.mutate((s) => {
        if (!s.maintainer_templates[next]) s.maintainer_templates[next] = defaultMaintainerTemplate();
        s.nodes[tag].maintainer_template = next;
      });
      openHostDrawer(tag, { preserveScroll: true });
    });
    el("hd-maint-new-tpl")?.addEventListener("click", () => {
      openModal({
        title: t("New Maintainer Template"),
        bodyHtml: `<label><span>${esc(t("Template Name"))}</span>
          <input id="hd-new-maint-name" type="text" placeholder="e.g. standby-maint" autofocus />
        </label>`,
        actions: [
          { label: t("Cancel"), cls: "ghost" },
          {
            label: t("Create"),
            cls: "primary",
            close: false,
            onClick: () => {
              const name = (el("hd-new-maint-name")?.value || "").trim();
              if (!name || isReservedKey(name) || !/^[A-Za-z0-9._-]+$/.test(name)) {
                showToast("Invalid template name (use letters, digits, ., _, -)", true);
                return;
              }
              store.mutate((s) => {
                if (!s.maintainer_templates[name]) {
                  s.maintainer_templates[name] = defaultMaintainerTemplate();
                }
                s.nodes[tag].maintainer_template = name;
              });
              el("modal-backdrop")?.classList.add("hidden");
              openHostDrawer(tag, { preserveScroll: true });
            },
          },
        ],
      });
    });
    el("hd-maint-primary")?.addEventListener("change", (ev) => {
      store.mutate((s) => {
        const tn = s.nodes[tag].maintainer_template || "default-maint";
        if (!s.maintainer_templates[tn]) s.maintainer_templates[tn] = defaultMaintainerTemplate();
        s.maintainer_templates[tn].is_primary_cert_manager = ev.target.checked;
      });
    });
    el("hd-open-certs")?.addEventListener("click", () => {
      closeDrawer();
      navigate("domains", { subTab: "certs" });
    });

    el("hd-mhops")?.addEventListener("input", (ev) => {
      store.mutate((s) => {
        s.nodes[tag].maintainer_hops = ev.target.value.split(",").map((x) => x.trim()).filter(Boolean);
      }, false);
    });
    el("hd-auto-mhops")?.addEventListener("click", () => {
      const target = maintainerNodes[0];
      const path = shortestPathBFS(store.spec.links, tag, target);
      if (!path) {
        showToast(`No mesh path found from ${tag} to ${target}`, true);
        return;
      }
      store.mutate((s) => { s.nodes[tag].maintainer_hops = path; });
      if (el("hd-mhops")) el("hd-mhops").value = path.join(", ");
      showToast(`Auto hops: ${path.join(" → ")}`);
    });

    el("hd-go-svcs")?.addEventListener("click", () => {
      closeDrawer();
      navigate("services");
    });

    el("hd-done")?.addEventListener("click", () => closeDrawer());

    el("hd-del-host")?.addEventListener("click", () => {
      store.mutate((s) => {
        delete s.nodes[tag];
        s.links = (s.links || []).filter((l) => l.from !== tag && l.to !== tag);
        for (const d of Object.values(s.domains || {})) {
          d.target_nodes = (d.target_nodes || []).filter((x) => x !== tag);
          for (const lr of d.line_routes || []) {
            lr.target_nodes = (lr.target_nodes || []).filter((x) => x !== tag);
          }
        }
        for (const svc of Object.values(s.services || {})) {
          if (svc.ingress) {
            if (Array.isArray(svc.ingress.selected)) {
              svc.ingress.selected = svc.ingress.selected.filter((x) => x !== tag);
            }
            if (Array.isArray(svc.ingress.exclude)) {
              svc.ingress.exclude = svc.ingress.exclude.filter((x) => x !== tag);
            }
          }
          if (svc.egress?.node === tag) {
            svc.egress.node = "";
          }
        }
      });
      closeDrawer();
      showToast(`Removed host '${tag}' from draft`);
    });
  }

  function updateLinksSubTab(container) {
    createViewShell(container, {
      key: "links",
      html: `
        <div class="panel">
          <div class="panel-header">
            <h3 id="hl-title">${esc(t("Observed Links"))}</h3>
            <div class="btn-row">
              <input id="hl-search" class="input-sm" type="search" placeholder="Filter host / peer…" />
              <select id="hl-state" class="select-sm">
                <option value="all">${esc(t("All"))}</option>
                <option value="UP">UP</option>
                <option value="DEGRADED">DEGRADED</option>
                <option value="DOWN">DOWN</option>
              </select>
            </div>
          </div>
          <div class="table-scroll">
            <table class="table">
              <thead><tr><th>Host</th><th>Peer</th><th>Endpoint</th><th>State</th><th>RTT</th><th>Loss</th></tr></thead>
              <tbody id="hl-tbody"></tbody>
            </table>
          </div>
        </div>
      `,
      onMount() {
        el("hl-search")?.addEventListener("input", (ev) => {
          linkSearchQ = ev.target.value;
          patchLinksRows();
        });
        el("hl-state")?.addEventListener("change", (ev) => {
          linkStateFilter = ev.target.value;
          patchLinksRows();
        });
      },
    });
    syncInputValue(el("hl-search"), linkSearchQ);
    syncInputValue(el("hl-state"), linkStateFilter);
    patchLinksRows();
  }

  function patchLinksRows() {
    const links = (store.liveLinks || []).filter((l) => {
      if (linkStateFilter !== "all" && l.state !== linkStateFilter) return false;
      if (linkSearchQ && !`${l.node_tag} ${l.peer_tag} ${l.endpoint}`.toLowerCase().includes(linkSearchQ.toLowerCase())) {
        return false;
      }
      return true;
    });
    patchText(el("hl-title"), `${t("Observed Links")} (${links.length})`);

    reconcileList(el("hl-tbody"), links, {
      getKey: (l, idx) => `${l.node_tag}|${l.peer_tag}|${l.endpoint || idx}`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td><strong></strong></td><td></td><td><code></code></td><td><span class="pill"></span></td><td></td><td></td>`;
        return tr;
      },
      update: (tr, l) => {
        const tds = tr.children;
        const cls = l.state === "UP" ? "ok" : l.state === "DEGRADED" ? "warn" : "err";
        const rtt = l.rtt_ms != null ? Number(l.rtt_ms) : null;
        const rttPct = rtt != null ? Math.min(100, Math.round((rtt / 300) * 100)) : 0;
        const rttColor = rtt == null ? "var(--muted)" : rtt < 80 ? "var(--ok)" : rtt < 200 ? "var(--warn)" : "var(--danger)";
        const lossPct = Math.min(100, (l.loss_rate || 0) * 100);
        const lossColor = lossPct < 1 ? "var(--ok)" : lossPct < 5 ? "var(--warn)" : "var(--danger)";

        patchText(tds[0].firstElementChild, l.node_tag || "-");
        patchText(tds[1], l.peer_tag || "-");
        patchText(tds[2].firstElementChild, l.endpoint || "-");
        const pill = tds[3].firstElementChild;
        const nextCls = `pill ${cls}`;
        if (pill.className !== nextCls) pill.className = nextCls;
        patchText(pill, l.state || "UNKNOWN");
        patchHtml(
          tds[4],
          `<div class="meter-cell"><div class="meter-bar"><div class="meter-fill" style="width:${rttPct}%;background:${rttColor}"></div></div><span>${rtt != null ? `${rtt} ms` : "-"}</span></div>`,
          { guardFocus: false }
        );
        patchHtml(
          tds[5],
          `<div class="meter-cell"><div class="meter-bar"><div class="meter-fill" style="width:${lossPct.toFixed(0)}%;background:${lossColor}"></div></div><span>${lossPct.toFixed(1)}%</span></div>`,
          { guardFocus: false }
        );
      },
      emptyHtml: `<tr><td colspan="6" class="muted">No observed link telemetry yet</td></tr>`,
    });
  }

  async function loadPassphrases() {
    try {
      const data = await api("/api/passphrases");
      passphrases = data.items || [];
      if (subTab === "onboarding") patchPassphrasesTable();
    } catch (e) {
      showToast(e.message, true);
    }
  }

  function updateOnboardingSubTab(container) {
    createViewShell(container, {
      key: "onboarding",
      html: `
        <div class="dashboard-grid-2">
          <div class="panel">
            <div class="panel-header"><h3>${esc(t("Register One-Time Onboarding Passphrase"))}</h3></div>
            <form id="enroll-form" class="form-grid">
              <label><span>${esc(t("Target Host Tag"))}</span>
                <input id="enroll-tag" type="text" placeholder="e.g. ingress-hk-1" required />
              </label>
              <label><span>${esc(t("One-Time Passphrase"))}</span>
                <input id="enroll-passphrase" type="text" placeholder="amber-beacon-cedar-delta-echo-0123456789abcdef" required />
              </label>
              <label><span>${esc(t("Onboarding Mode"))}</span>
                <select id="enroll-mode">
                  <option value="listening" selected>${esc(t("Listening (mesh dials host)"))}</option>
                  <option value="active">${esc(t("Active (host dials bootstrap tunnel)"))}</option>
                </select>
              </label>
              <label id="enroll-addr-wrap"><span>${esc(t("Target Address (Listening mode)"))}</span>
                <input id="enroll-addr" type="text" placeholder="198.51.100.10:10802" />
              </label>
              <label class="span-2"><span>${esc(t("Via Hop Path (CSV, optional)"))}</span>
                <input id="enroll-hops" type="text" placeholder="Leave blank to dial directly from bootstrap node" />
              </label>
              <div class="form-actions span-2">
                <button type="submit" class="btn primary">${esc(t("Register & Enroll"))}</button>
              </div>
            </form>
          </div>
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Quick CLI Helper"))}</h3>
              <button type="button" id="btn-copy-cli" class="btn sm">${esc(t("Copy"))}</button>
            </div>
            <pre id="enroll-cli-preview" class="output-box"></pre>
          </div>
        </div>
        <div class="panel">
          <div class="panel-header"><h3>${esc(t("Passphrase Registry"))}</h3></div>
          <div class="table-scroll">
            <table class="table">
              <thead><tr><th>Host Tag</th><th>Mode</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead>
              <tbody id="pp-tbody"></tbody>
            </table>
          </div>
        </div>
      `,
      onMount() {
        const updateCli = () => {
          const pre = el("enroll-cli-preview");
          if (!pre) return;
          const tag = el("enroll-tag")?.value.trim() || "node-new-1";
          const pass = el("enroll-passphrase")?.value.trim() || "<one-time-passphrase>";
          const mode = el("enroll-mode")?.value || "listening";
          const addrWrap = el("enroll-addr-wrap");
          const addrInp = el("enroll-addr");
          if (addrWrap) addrWrap.style.display = mode === "listening" ? "" : "none";
          if (addrInp) addrInp.required = mode === "listening";
          const addr = addrInp?.value.trim() || "0.0.0.0:10802";
          const cfgPath = `./${tag.replace(/[^A-Za-z0-9._-]/g, "_")}.yaml`;
          patchText(
            pre,
            mode === "listening"
              ? `# 1. Initialize listening host\nexposure init-node --tag ${shellQuote(tag)} --output ${shellQuote(cfgPath)} --listen ${shellQuote(addr)} --ingress\n\n# 2. Start host with one-time passphrase\nEXPOSURE_PASSPHRASE=${shellQuote(pass)} exposure node --config ${shellQuote(cfgPath)}`
              : `# 1. Initialize active host pointing to bootstrap tunnel\nexposure init-node --tag ${shellQuote(tag)} --output ${shellQuote(cfgPath)} --bootstrap '<bootstrap-ip:10802>' --egress\n\n# 2. Start host\nEXPOSURE_PASSPHRASE=${shellQuote(pass)} exposure node --config ${shellQuote(cfgPath)}`
          );
        };
        updateCli();
        ["enroll-tag", "enroll-passphrase", "enroll-mode", "enroll-addr", "enroll-hops"].forEach((id) => {
          el(id)?.addEventListener("input", () => {
            store.beginLocalDraft("hosts:onboarding");
            updateCli();
          });
          el(id)?.addEventListener("change", updateCli);
        });
        el("btn-copy-cli")?.addEventListener("click", () => copyToClipboard(el("enroll-cli-preview")?.textContent || ""));
        el("enroll-form")?.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            const tag = el("enroll-tag").value.trim();
            const mode = el("enroll-mode").value;
            const hops = (el("enroll-hops")?.value || "").split(",").map((s) => s.trim()).filter(Boolean);
            await api("/api/passphrases", {
              method: "POST",
              body: JSON.stringify({
                node_tag: tag,
                passphrase: el("enroll-passphrase").value.trim(),
                mode,
                address: mode === "listening" ? el("enroll-addr").value.trim() || null : null,
                via_hops: hops,
              }),
            });
            showToast(
              mode === "listening"
                ? `Enrolled ${tag} and added to topology`
                : `Passphrase registered — waiting for ${tag} to connect`
            );
            el("enroll-form").reset();
            store.endLocalDraft("hosts:onboarding");
            updateCli();
            await store.loadTopology(false);
            refresh();
            loadPassphrases();
          } catch (e) {
            showToast(e.message, true);
          }
        });
      },
    });
    patchPassphrasesTable();
  }

  function patchPassphrasesTable() {
    const nowSec = Math.floor(Date.now() / 1000);
    reconcileList(el("pp-tbody"), passphrases, {
      getKey: (p, idx) => `${p.node_tag}|${p.expires_ts || idx}`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td><strong></strong></td><td></td><td></td><td><span class="pill"></span></td><td></td>`;
        return tr;
      },
      update: (tr, p) => {
        const tds = tr.children;
        const rem = (p.expires_ts || 0) - nowSec;
        const expText = p.revoked ? "Revoked" : rem > 0 ? `${Math.floor(rem / 60)}m ${rem % 60}s` : "Expired";
        patchText(tds[0].firstElementChild, p.node_tag || "-");
        patchText(tds[1], p.mode || "-");
        patchHtml(tds[2], `${esc(formatDateTime(p.expires_at))} <small class="muted">(${esc(expText)})</small>`, { guardFocus: false });
        const pill = tds[3].firstElementChild;
        const expiredOrRevoked = Boolean(p.revoked || rem <= 0);
        const nextCls = `pill ${expiredOrRevoked ? "err" : "ok"}`;
        if (pill.className !== nextCls) pill.className = nextCls;
        patchText(pill, p.revoked ? "REVOKED" : rem <= 0 ? "EXPIRED" : "ACTIVE");

        const sig = `${p.node_tag}|${p.revoked ? 1 : 0}`;
        if (tds[4].dataset.sig !== sig) {
          tds[4].dataset.sig = sig;
          if (p.revoked) {
            tds[4].textContent = "-";
          } else {
            tds[4].innerHTML = `<button type="button" class="btn sm danger">Revoke</button>`;
            tds[4].firstElementChild.addEventListener("click", async () => {
              try {
                await api(`/api/passphrases/${encodeURIComponent(p.node_tag)}/revoke`, { method: "POST" });
                showToast(`Revoked passphrase for ${p.node_tag}`);
                loadPassphrases();
              } catch (e) {
                showToast(e.message, true);
              }
            });
          }
        }
      },
      emptyHtml: `<tr><td colspan="5" class="muted">No passphrases registered</td></tr>`,
    });
  }

  async function refresh(opts = {}) {
    if (opts.subTab) subTab = opts.subTab;
    const [nodesData] = await Promise.all([
      api("/api/nodes"),
      store.loaded ? Promise.resolve() : store.loadTopology(false),
    ]);
    store.updateLiveData({ liveNodes: nodesData.nodes || [], liveLinks: nodesData.links || [] });
    store.latestRevision = nodesData.latest_revision || "";
    store.latestReleaseSeq = Number(nodesData.latest_release_seq) || 0;
    if (subTab === "onboarding") await loadPassphrases();
    update("live");
    if (opts.editHost && store.spec.nodes[opts.editHost]) {
      openHostDrawer(opts.editHost);
    }
    return nodesData;
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount() {
      store.endLocalDraft("hosts:onboarding");
      store.endLocalDraft("hosts:drawer");
    },
    openHostDrawer,
  };
}
