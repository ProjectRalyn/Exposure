// Domains & Smart DNS View (Split-Horizon Line Routing + Live Remote A/AAAA/CNAME Editor + TLS Certs + Providers) — Non-Destructive
import { formatDateTime } from "../charts.js";
import { COMMON_ALIYUN_LINES, formatLineLabel, getLang, t } from "../i18n.js";
import {
  defaultMaintainerTemplate,
  isReservedKey,
  resolveDomainBindingJS,
  shortestPathBFS,
} from "../store.js";
import {
  closeDrawer,
  containsActiveFocus,
  createViewShell,
  el,
  esc,
  openDrawer,
  openModal,
  parseNum,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  showToast,
  syncInputValue,
} from "../ui.js";

export function createDomainsView({ api, store }) {
  let subTab = "domains"; // domains | certs | providers
  let selectedDomain = null;
  let remoteLoading = false;
  let lastProvidersSig = "";
  let lastAcmeSig = "";
  let lastDomainFormSig = "";

  function getProviderType(provName) {
    const p = store.spec.dns_providers?.[provName];
    return p?.type || "";
  }

  function isAliyunProvider(provName) {
    const tp = getProviderType(provName);
    return tp === "aliyun" || tp === "alidns";
  }

  function isCloudflareProvider(provName) {
    return getProviderType(provName) === "cloudflare";
  }

  function resolveDesiredSet(domCfg) {
    const desired = [];
    const routes = domCfg.line_routes || [];
    for (const lr of routes) {
      if (lr.enabled === false) continue;
      const line = (lr.line || "default").trim() || "default";
      const ttl = lr.ttl || domCfg.ttl || 600;
      if (lr.record_type === "cname") {
        for (const v of lr.values || []) {
          const c = v.trim().replace(/\.+$/, "");
          if (c) desired.push({ line, record_type: "CNAME", value: c, ttl });
        }
      } else {
        const vals = new Set();
        for (const nt of lr.target_nodes || []) {
          for (const ip of store.spec.nodes?.[nt]?.external_ips || []) {
            if (ip.trim()) vals.add(ip.trim());
          }
        }
        for (const v of lr.values || []) {
          if (v.trim()) vals.add(v.trim());
        }
        for (const ip of vals) {
          desired.push({
            line,
            record_type: ip.includes(":") ? "AAAA" : "A",
            value: ip,
            ttl,
          });
        }
      }
    }
    return desired;
  }

  async function inspectRemote(domain, includeLines = true) {
    remoteLoading = true;
    const btn = el("btn-dom-inspect");
    if (btn) { btn.disabled = true; patchText(btn, t("Loading…")); }
    try {
      const qs = new URLSearchParams({ include_lines: includeLines ? "true" : "false" });
      const res = await api(`/api/dns/domains/${encodeURIComponent(domain)}/inspect?${qs}`);
      store.dnsRemoteCache[domain] = {
        capabilities: res.capabilities || {},
        lines: res.lines || [],
        records: res.records || [],
        maintainer_tag: res.maintainer_tag || "",
        fetchedAt: new Date().toISOString(),
      };
      showToast(`Fetched ${(res.records || []).length} remote record(s) for ${domain}`);
    } catch (e) {
      showToast(e.message, true);
    } finally {
      remoteLoading = false;
      const b = el("btn-dom-inspect");
      if (b) { b.disabled = false; patchText(b, t("Fetch Remote Records")); }
      if (subTab === "domains" && selectedDomain === domain) {
        patchRemoteSection(domain);
        // Only rebuild line dropdowns if lines list changed and no line input is focused
        const lineWrap = el("dw-lines-wrap");
        if (lineWrap && !containsActiveFocus(lineWrap)) {
          renderLineRoutesInto(lineWrap, domain);
        }
      }
    }
  }

  async function syncDnsDomains(domains = null) {
    try {
      const body = domains ? { domains } : {};
      const resp = await api("/api/dns/sync", { method: "POST", body: JSON.stringify(body) });
      const summary = (resp.results || [])
        .map((r) =>
          r.ok
            ? `${r.domain}: +${r.created}/~${r.updated}/-${r.deleted}`
            : `${r.domain}: ERR (${r.error})`
        )
        .join("; ");
      showToast(`DNS sync via ${resp.maintainer_tag}: ${summary || "done"}`, !resp.ok);
      if (selectedDomain && (!domains || domains.includes(selectedDomain))) {
        await inspectRemote(selectedDomain, false);
      }
    } catch (e) {
      showToast(e.message, true);
    }
  }

  function mount(root = el("tab-domains")) {
    if (!root) return;
    createViewShell(root, {
      key: "domains-shell",
      html: `
        <div class="subtabs-bar">
          <div class="subtabs-list">
            <button type="button" class="subtab-btn active" data-dns-sub="domains">
              ${esc(t("Domains & Smart DNS"))} <span id="dns-cnt-domains" class="subtab-count" data-i18n-skip>0</span>
            </button>
            <button type="button" class="subtab-btn" data-dns-sub="certs">
              ${esc(t("TLS Certificates"))} <span id="dns-cnt-certs" class="subtab-count" data-i18n-skip>0</span>
            </button>
            <button type="button" class="subtab-btn" data-dns-sub="providers">
              ${esc(t("DNS Providers"))} <span id="dns-cnt-providers" class="subtab-count" data-i18n-skip>0</span>
            </button>
          </div>
          <div id="dns-domain-actions" class="btn-row">
            <button type="button" id="btn-dns-sync-all" class="btn sm">${esc(t("Sync All DNS"))}</button>
            <button type="button" id="btn-dns-add-dom" class="btn sm primary">${esc(t("+ Bind Domain"))}</button>
          </div>
        </div>
        <div id="dns-sub-body"></div>
      `,
      onMount(r) {
        r.querySelectorAll("[data-dns-sub]").forEach((btn) => {
          btn.addEventListener("click", () => {
            subTab = btn.dataset.dnsSub;
            lastProvidersSig = "";
            lastAcmeSig = "";
            lastDomainFormSig = "";
            update("subtab");
          });
        });
        el("btn-dns-sync-all")?.addEventListener("click", () => syncDnsDomains(null));
        el("btn-dns-add-dom")?.addEventListener("click", openAddDomainModal);
      },
    });
  }

  function update(reason = "update") {
    const root = el("tab-domains");
    if (!root) return;
    mount(root);

    const domainKeys = Object.keys(store.spec.domains || {});
    const provKeys = Object.keys(store.spec.dns_providers || {});
    if (selectedDomain && !store.spec.domains[selectedDomain]) selectedDomain = null;
    if (!selectedDomain && domainKeys.length) selectedDomain = domainKeys[0];

    const liveCerts = store.telemetry?.certificates || [];

    patchText(el("dns-cnt-domains"), String(domainKeys.length));
    patchText(el("dns-cnt-certs"), String(liveCerts.length));
    patchText(el("dns-cnt-providers"), String(provKeys.length));
    patchClass(el("dns-domain-actions"), "hidden", subTab !== "domains");

    root.querySelectorAll("[data-dns-sub]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.dnsSub === subTab);
    });

    if (reason === "undo" || reason === "redo" || reason === "discard" || reason === "lang") {
      lastProvidersSig = "";
      lastAcmeSig = "";
      lastDomainFormSig = "";
    }

    const body = el("dns-sub-body");
    if (subTab === "domains") updateDomainsSubTab(body, domainKeys, provKeys, reason);
    else if (subTab === "certs") updateCertsSubTab(body, liveCerts, reason);
    else updateProvidersSubTab(body, provKeys, reason);
  }

  function openAddDomainModal() {
    const provKeys = Object.keys(store.spec.dns_providers || {});
    openModal({
      title: t("+ Bind Domain"),
      bodyHtml: `
        <div class="form-grid">
          <label><span>Domain (e.g. app.example.com or example.com)</span>
            <input id="nd-name" type="text" placeholder="app.example.com" />
          </label>
          <label><span>DNS Provider Account</span>
            <select id="nd-prov">
              <option value="">(select provider)</option>
              ${provKeys.map((p) => `<option value="${esc(p)}">${esc(p)} (${esc(getProviderType(p))})</option>`).join("")}
            </select>
          </label>
          <label class="span-2"><span>Root / Apex Domain (optional, auto-detected)</span>
            <input id="nd-root" type="text" placeholder="example.com" />
          </label>
        </div>`,
      actions: [
        { label: t("Cancel"), cls: "ghost" },
        {
          label: t("Create"),
          cls: "primary",
          close: false,
          onClick: () => {
            const name = (el("nd-name")?.value || "").trim().replace(/\.+$/, "");
            if (!name || isReservedKey(name)) {
              showToast("Enter a valid domain name", true);
              return;
            }
            if (store.spec.domains[name]) {
              showToast(`Domain '${name}' already exists`, true);
              return;
            }
            const prov = el("nd-prov")?.value || provKeys[0] || "";
            store.mutate((s) => {
              s.domains[name] = {
                provider: prov,
                zone_id: null,
                root_domain: el("nd-root")?.value.trim() || null,
                line_routes: [
                  { line: "default", target_nodes: [], values: [], record_type: "auto", ttl: null, proxied: null, enabled: true },
                ],
                ttl: 600,
                proxied: false,
              };
            });
            selectedDomain = name;
            lastDomainFormSig = "";
            el("modal-backdrop")?.classList.add("hidden");
            update("mutate");
          },
        },
      ],
    });
  }

  function lineOptionsHtml(selectedCode, fetchedLines) {
    const merged = [];
    const seen = new Set();
    if (fetchedLines.length) {
      for (const l of fetchedLines) {
        if (seen.has(l.code)) continue;
        seen.add(l.code);
        merged.push({ code: l.code, label: `${l.name} (${l.code})` });
      }
    } else {
      for (const l of COMMON_ALIYUN_LINES) {
        seen.add(l.code);
        merged.push({ code: l.code, label: getLang() === "zh-CN" ? `${l.zh} (${l.code})` : `${l.en} (${l.code})` });
      }
    }
    if (selectedCode && !seen.has(selectedCode)) {
      merged.unshift({ code: selectedCode, label: selectedCode });
    }
    return merged
      .map((m) => `<option value="${esc(m.code)}" ${m.code === selectedCode ? "selected" : ""}>${esc(m.label)}</option>`)
      .join("");
  }

  function renderLineRoutesInto(wrap, dom) {
    const cfg = store.spec.domains?.[dom];
    if (!wrap || !cfg) return;
    const supportsLines = isAliyunProvider(cfg.provider);
    const remote = store.dnsRemoteCache[dom] || null;
    const fetchedLines = remote?.lines || [];
    const lineRoutes = cfg.line_routes || [];
    const ingressNodes = Object.entries(store.spec.nodes || {})
      .filter(([, n]) => n.roles?.ingress || (n.external_ips || []).length > 0)
      .map(([k]) => k)
      .sort();

    if (!lineRoutes.length) {
      wrap.innerHTML = `<div class="muted-sm">No line routes configured yet (domain currently serves as ACME DNS-01 / parent-zone binding only).</div>`;
      return;
    }

    wrap.innerHTML = lineRoutes
      .map((lr, idx) => {
        const resolvedIps = [];
        if (lr.record_type === "cname") {
          for (const v of lr.values || []) resolvedIps.push(`CNAME ${v}`);
        } else {
          for (const nt of lr.target_nodes || []) {
            for (const ip of store.spec.nodes?.[nt]?.external_ips || []) {
              resolvedIps.push(`${ip.includes(":") ? "AAAA" : "A"} ${ip}`);
            }
          }
          for (const v of lr.values || []) resolvedIps.push(`${v.includes(":") ? "AAAA" : "A"} ${v}`);
        }
        const hostChips = ingressNodes
          .map((hn) => {
            const on = (lr.target_nodes || []).includes(hn);
            const ips = store.spec.nodes?.[hn]?.external_ips || [];
            return `<button type="button" class="acl-chip ${on ? "active" : ""}" data-lr-node="${idx}" data-lr-host="${esc(hn)}" title="${esc(ips.join(", ") || "No external_ips")}">${esc(hn)}</button>`;
          })
          .join("");
        return `
          <div class="subcard" style="${lr.enabled === false ? "opacity:0.55;" : ""}">
            <div class="subcard-head">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                ${
                  supportsLines
                    ? `<select class="select-sm" data-lr-line="${idx}">${lineOptionsHtml(lr.line || "default", fetchedLines)}</select>`
                    : `<span class="pill">default</span>`
                }
                <select class="select-sm" data-lr-rtype="${idx}">
                  <option value="auto" ${lr.record_type !== "cname" ? "selected" : ""}>A / AAAA (Host IPs)</option>
                  <option value="cname" ${lr.record_type === "cname" ? "selected" : ""}>CNAME</option>
                </select>
                <label class="check-inline"><input type="checkbox" data-lr-en="${idx}" ${lr.enabled !== false ? "checked" : ""} /> ${esc(t("Enabled"))}</label>
              </div>
              <div class="btn-row">
                <input class="input-sm" type="number" min="1" style="width:82px;" data-lr-ttl="${idx}" value="${lr.ttl ?? ""}" placeholder="TTL ${cfg.ttl ?? 600}" title="TTL override (s)" />
                <button type="button" class="btn sm danger" data-lr-del="${idx}">${esc(t("Remove"))}</button>
              </div>
            </div>
            ${
              lr.record_type !== "cname"
                ? `<div>
                    <div class="muted-sm" style="margin-bottom:4px;">Target Hosts:</div>
                    <div class="acl-chips-row">${hostChips || '<span class="muted-sm">Add external_ips on Hosts first</span>'}</div>
                  </div>`
                : ""
            }
            <label><span>${lr.record_type === "cname" ? "CNAME Target Hostname" : "Extra Manual IPs (optional CSV)"}</span>
              <input data-lr-vals="${idx}" value="${esc((lr.values || []).join(", "))}" placeholder="${lr.record_type === "cname" ? "cdn.example.net" : "203.0.113.50"}" />
            </label>
            <div class="tag-list">
              ${resolvedIps.length ? resolvedIps.map((x) => `<span class="host-pill">${esc(x)}</span>`).join("") : `<span class="muted-sm">No resolved values yet</span>`}
            </div>
          </div>`;
      })
      .join("");

    wrap.querySelectorAll("[data-lr-line]").forEach((sel) => {
      sel.addEventListener("change", () => {
        store.mutate((s) => { s.domains[dom].line_routes[Number(sel.dataset.lrLine)].line = sel.value; });
        patchRemoteSection(dom);
      });
    });
    wrap.querySelectorAll("[data-lr-rtype]").forEach((sel) => {
      sel.addEventListener("change", () => {
        store.mutate((s) => { s.domains[dom].line_routes[Number(sel.dataset.lrRtype)].record_type = sel.value; });
        renderLineRoutesInto(wrap, dom);
        patchRemoteSection(dom);
      });
    });
    wrap.querySelectorAll("[data-lr-en]").forEach((chk) => {
      chk.addEventListener("change", () => {
        store.mutate((s) => { s.domains[dom].line_routes[Number(chk.dataset.lrEn)].enabled = chk.checked; });
        renderLineRoutesInto(wrap, dom);
        patchRemoteSection(dom);
      });
    });
    wrap.querySelectorAll("[data-lr-ttl]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          s.domains[dom].line_routes[Number(inp.dataset.lrTtl)].ttl = inp.value.trim() ? parseNum(inp.value, 600, 1, 86400) : null;
        }, false);
      });
    });
    wrap.querySelectorAll("[data-lr-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        store.mutate((s) => { s.domains[dom].line_routes.splice(Number(btn.dataset.lrDel), 1); });
        renderLineRoutesInto(wrap, dom);
        patchRemoteSection(dom);
      });
    });
    wrap.querySelectorAll("[data-lr-node]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const i = Number(btn.dataset.lrNode);
        const hn = btn.dataset.lrHost;
        store.mutate((s) => {
          const list = s.domains[dom].line_routes[i].target_nodes;
          const pos = list.indexOf(hn);
          if (pos >= 0) list.splice(pos, 1);
          else list.push(hn);
        });
        renderLineRoutesInto(wrap, dom);
        patchRemoteSection(dom);
      });
    });
    wrap.querySelectorAll("[data-lr-vals]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          s.domains[dom].line_routes[Number(inp.dataset.lrVals)].values = inp.value
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
        }, false);
      });
    });
  }

  function patchRemoteSection(dom) {
    const cfg = store.spec.domains?.[dom];
    const tbody = el("dw-remote-tbody");
    if (!cfg || !tbody) return;

    const supportsLines = isAliyunProvider(cfg.provider);
    const isCf = isCloudflareProvider(cfg.provider);
    const remote = store.dnsRemoteCache[dom] || null;
    const fetchedLines = remote?.lines || [];
    const caps = remote?.capabilities || {
      supports_lines: supportsLines,
      supports_proxied: isCf,
      supports_status_toggle: supportsLines,
      supports_remote_edit: supportsLines || isCf,
    };

    patchClass(el("btn-rem-add"), "hidden", !caps.supports_remote_edit);
    patchClass(el("dw-dirty-note"), "hidden", !store.dirty);
    patchClass(el("dw-proxy-th"), "hidden", !caps.supports_proxied);

    const metaEl = el("dw-remote-meta");
    if (metaEl) {
      patchClass(metaEl, "hidden", !remote);
      if (remote) {
        patchHtml(
          metaEl,
          `Maintainer: <code>${esc(remote.maintainer_tag)}</code> · Fetched: ${esc(formatDateTime(remote.fetchedAt))}${
            fetchedLines.length ? ` · ${fetchedLines.length} lines loaded from provider` : ""
          }`,
          { guardFocus: false }
        );
      }
    }

    const desiredRecords = resolveDesiredSet(cfg);
    const desiredKeySet = new Set(
      desiredRecords.map((d) => `${d.record_type}|${d.line.toLowerCase()}|${d.value.toLowerCase()}`)
    );
    const remoteRecords = remote?.records || [];

    reconcileList(tbody, remoteRecords, {
      getKey: (rec, idx) => rec.record_id || `${rec.record_type}|${rec.line}|${rec.value}|${idx}`,
      create: () => document.createElement("tr"),
      update: (tr, rec) => {
        const key = `${rec.record_type}|${(rec.line || "default").toLowerCase()}|${rec.value.replace(/\.+$/, "").toLowerCase()}`;
        const inDesired = desiredKeySet.has(key);
        const sameLineDesired = desiredRecords.some(
          (d) => d.record_type === rec.record_type && d.line.toLowerCase() === (rec.line || "default").toLowerCase()
        );
        let statePill = "";
        if (!rec.enabled) statePill = `<span class="pill warn">${esc(t("Paused"))}</span>`;
        else if (inDesired) statePill = `<span class="pill ok">${esc(t("Synced"))}</span>`;
        else if (sameLineDesired) statePill = `<span class="pill err">${esc(t("Drift"))}</span>`;
        else statePill = `<span class="pill">${esc(t("Remote Only"))}</span>`;

        const html = `
          <td><code>${esc(rec.record_type)}</code></td>
          <td>${esc(formatLineLabel(rec.line, fetchedLines))}</td>
          <td><code>${esc(rec.value)}</code></td>
          <td>${esc(rec.ttl)}s</td>
          ${caps.supports_proxied ? `<td><span class="pill ${rec.proxied ? "warn" : ""}">${rec.proxied ? "Proxied" : "DNS Only"}</span></td>` : ""}
          <td>${statePill}</td>
          <td>
            <div class="btn-row">
              ${caps.supports_remote_edit ? `<button type="button" class="btn sm" data-rem-edit="1">${esc(t("Edit"))}</button>` : ""}
              ${caps.supports_status_toggle ? `<button type="button" class="btn sm" data-rem-toggle="1">${esc(rec.enabled ? t("Disable") : t("Enable"))}</button>` : ""}
              ${caps.supports_remote_edit ? `<button type="button" class="btn sm danger" data-rem-del="1">${esc(t("Delete"))}</button>` : ""}
            </div>
          </td>`;
        if (patchHtml(tr, html, { guardFocus: false })) {
          tr.querySelector("[data-rem-edit]")?.addEventListener("click", () => openRemoteRecordDrawer(dom, rec, caps, fetchedLines));
          tr.querySelector("[data-rem-toggle]")?.addEventListener("click", async () => {
            try {
              await api(`/api/dns/domains/${encodeURIComponent(dom)}/records/${encodeURIComponent(rec.record_id)}/status`, {
                method: "POST",
                body: JSON.stringify({ enabled: !rec.enabled }),
              });
              showToast(rec.enabled ? "Record paused on remote DNS" : "Record enabled on remote DNS");
              await inspectRemote(dom, false);
            } catch (e) {
              showToast(e.message, true);
            }
          });
          tr.querySelector("[data-rem-del]")?.addEventListener("click", () => {
            openModal({
              title: "Delete Remote DNS Record",
              bodyHtml: `<p>Delete <code>${esc(rec.record_type || "")} ${esc(rec.value || rec.record_id)}</code> (line: <code>${esc(rec.line || "default")}</code>) from remote DNS provider?</p>`,
              actions: [
                { label: t("Cancel"), cls: "ghost" },
                {
                  label: t("Delete"),
                  cls: "danger",
                  onClick: async () => {
                    try {
                      await api(`/api/dns/domains/${encodeURIComponent(dom)}/records/${encodeURIComponent(rec.record_id)}`, {
                        method: "DELETE",
                      });
                      showToast("Deleted remote DNS record");
                      await inspectRemote(dom, false);
                    } catch (e) {
                      showToast(e.message, true);
                    }
                  },
                },
              ],
            });
          });
        }
      },
      emptyHtml: `<tr><td colspan="${caps.supports_proxied ? 7 : 6}" class="muted">${esc(t("No A / AAAA / CNAME records found on remote provider for this domain (or click Fetch Remote Records)."))}</td></tr>`,
    });
  }

  function updateDomainsSubTab(container, domainKeys, provKeys) {
    if (!domainKeys.length) {
      createViewShell(container, {
        key: "domains-empty",
        html: `
          <div class="empty-state-box">
            <p>${esc(t("No domains bound yet. Add a DNS provider account first, then bind domains for smart DNS sync and ACME DNS-01 certificates."))}</p>
            <div class="btn-row" style="justify-content:center;">
              <button type="button" id="btn-go-prov" class="btn ${provKeys.length ? "hidden" : ""}">Configure DNS Provider →</button>
              <button type="button" id="btn-empty-add-dom" class="btn primary">${esc(t("+ Bind Domain"))}</button>
            </div>
          </div>`,
        onMount() {
          el("btn-go-prov")?.addEventListener("click", () => { subTab = "providers"; update("subtab"); });
          el("btn-empty-add-dom")?.addEventListener("click", openAddDomainModal);
        },
      });
      return;
    }

    const dom = selectedDomain;
    const cfg = store.spec.domains[dom];
    const provType = getProviderType(cfg.provider);
    const isCf = isCloudflareProvider(cfg.provider);

    createViewShell(container, {
      key: "domains-workbench",
      html: `
        <div class="domain-workbench">
          <div class="domain-list-panel">
            <div class="panel-header" style="margin-bottom:4px;">
              <h3 id="dw-list-title">Domains</h3>
            </div>
            <div id="dw-domain-list" style="display:flex;flex-direction:column;gap:4px;"></div>
          </div>

          <div style="display:flex;flex-direction:column;gap:14px;">
            <div class="panel" id="dw-meta-panel">
              <div class="panel-header">
                <div>
                  <h3 id="dw-dom-title" style="margin-bottom:4px;"></h3>
                  <div class="tag-list"><span id="dw-dom-prov-pill" class="pill"></span></div>
                </div>
                <div class="btn-row">
                  <button type="button" id="btn-dom-inspect" class="btn sm">${esc(t("Fetch Remote Records"))}</button>
                  <button type="button" id="btn-dom-sync-one" class="btn sm primary">${esc(t("Sync This Domain"))}</button>
                  <button type="button" id="btn-dom-delete" class="btn sm danger">${esc(t("Delete"))}</button>
                </div>
              </div>
              <div class="inspector-row">
                <label><span>Provider Account</span><select id="dw-prov"></select></label>
                <label><span>Root Domain (optional)</span><input id="dw-root" placeholder="auto" /></label>
                <label><span>Default TTL (s)</span><input id="dw-ttl" type="number" min="1" /></label>
                <label id="dw-zone-wrap" class="hidden"><span>Cloudflare Zone ID</span><input id="dw-zone" placeholder="auto-queried" /></label>
              </div>
              <label id="dw-proxied-wrap" class="check-inline hidden" style="margin-top:8px;">
                <input type="checkbox" id="dw-proxied" /> Cloudflare Proxied (Orange Cloud)
              </label>
            </div>

            <div class="panel">
              <div class="panel-header">
                <div>
                  <h3>${esc(t("Declarative Split-Horizon Routing (Bound to Exposure Hosts)"))}</h3>
                  <div class="muted-sm">${esc(t("Map provider resolution lines (e.g., Aliyun Default / Telecom / Unicom / Mobile / Overseas) to Exposure Ingress hosts or manual CNAME/IP values."))}</div>
                </div>
                <button type="button" id="btn-add-line-route" class="btn sm primary">${esc(t("+ Add Line Route"))}</button>
              </div>
              <div id="dw-lines-wrap" style="display:flex;flex-direction:column;gap:10px;"></div>
            </div>

            <div class="panel">
              <div class="panel-header">
                <h3>${esc(t("Live Remote Exposure Records (A / AAAA / CNAME)"))}</h3>
                <div class="btn-row">
                  <button type="button" id="btn-rem-add" class="btn sm primary hidden">${esc(t("+ Add Remote Record"))}</button>
                </div>
              </div>
              <div id="dw-dirty-note" class="muted-sm hidden" style="margin-bottom:8px;">${esc(t("Note: Save/Deploy DNS provider & domain bindings to Maintainer before querying remote records."))}</div>
              <div id="dw-remote-meta" class="muted-sm hidden" style="margin-bottom:8px;"></div>
              <div class="table-scroll">
                <table class="table">
                  <thead>
                    <tr>
                      <th>${esc(t("Type"))}</th>
                      <th>${esc(t("Resolution Line"))}</th>
                      <th>${esc(t("Value"))}</th>
                      <th>${esc(t("TTL"))}</th>
                      <th id="dw-proxy-th" class="hidden">Proxy</th>
                      <th>${esc(t("Sync Status"))}</th>
                      <th>${esc(t("Actions"))}</th>
                    </tr>
                  </thead>
                  <tbody id="dw-remote-tbody"></tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      `,
      onMount() {
        el("btn-dom-inspect")?.addEventListener("click", () => selectedDomain && inspectRemote(selectedDomain, true));
        el("btn-dom-sync-one")?.addEventListener("click", () => selectedDomain && syncDnsDomains([selectedDomain]));
        el("btn-dom-delete")?.addEventListener("click", () => {
          if (!selectedDomain) return;
          const d = selectedDomain;
          store.mutate((s) => { delete s.domains[d]; });
          selectedDomain = null;
          lastDomainFormSig = "";
          update("mutate");
        });
        el("dw-prov")?.addEventListener("change", (ev) => {
          if (!selectedDomain) return;
          store.mutate((s) => { s.domains[selectedDomain].provider = ev.target.value; });
          lastDomainFormSig = "";
          update("mutate");
        });
        el("dw-root")?.addEventListener("input", (ev) => {
          if (!selectedDomain) return;
          store.mutate((s) => { s.domains[selectedDomain].root_domain = ev.target.value.trim() || null; }, false);
        });
        el("dw-zone")?.addEventListener("input", (ev) => {
          if (!selectedDomain) return;
          store.mutate((s) => { s.domains[selectedDomain].zone_id = ev.target.value.trim() || null; }, false);
        });
        el("dw-ttl")?.addEventListener("input", (ev) => {
          if (!selectedDomain) return;
          store.mutate((s) => { s.domains[selectedDomain].ttl = parseNum(ev.target.value, 600, 1, 86400); }, false);
        });
        el("dw-proxied")?.addEventListener("change", (ev) => {
          if (!selectedDomain) return;
          store.mutate((s) => { s.domains[selectedDomain].proxied = ev.target.checked; }, false);
        });
        el("btn-add-line-route")?.addEventListener("click", () => {
          if (!selectedDomain) return;
          const dName = selectedDomain;
          const supLines = isAliyunProvider(store.spec.domains[dName]?.provider);
          store.mutate((s) => {
            const d = s.domains[dName];
            if (!Array.isArray(d.line_routes)) d.line_routes = [];
            const used = new Set(d.line_routes.map((r) => r.line));
            const nextLine = ["default", "telecom", "unicom", "mobile", "oversea"].find((l) => !used.has(l)) || "default";
            d.line_routes.push({
              line: supLines ? nextLine : "default",
              target_nodes: [],
              values: [],
              record_type: "auto",
              ttl: null,
              proxied: null,
              enabled: true,
            });
          });
          renderLineRoutesInto(el("dw-lines-wrap"), dName);
          patchRemoteSection(dName);
        });
        el("btn-rem-add")?.addEventListener("click", () => {
          if (!selectedDomain) return;
          const dName = selectedDomain;
          const c = store.spec.domains[dName];
          const rem = store.dnsRemoteCache[dName] || null;
          const caps = rem?.capabilities || {
            supports_lines: isAliyunProvider(c.provider),
            supports_proxied: isCloudflareProvider(c.provider),
            supports_status_toggle: isAliyunProvider(c.provider),
            supports_remote_edit: isAliyunProvider(c.provider) || isCloudflareProvider(c.provider),
          };
          openRemoteRecordDrawer(dName, null, caps, rem?.lines || []);
        });
      },
    });

    // Update left domain list via reconcileList
    patchText(el("dw-list-title"), `Domains (${domainKeys.length})`);
    reconcileList(el("dw-domain-list"), domainKeys, {
      getKey: (dk) => dk,
      create: () => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "domain-list-item";
        btn.innerHTML = `<div class="domain-list-name"></div><div class="domain-list-meta"></div>`;
        return btn;
      },
      update: (btn, dk) => {
        const dc = store.spec.domains[dk];
        const pType = getProviderType(dc.provider) || "?";
        const routeCnt = (dc.line_routes || []).length;
        btn.classList.toggle("active", dk === dom);
        patchText(btn.children[0], dk);
        patchHtml(
          btn.children[1],
          `<span>${esc(dc.provider || "-")} (${esc(pType)})</span> <span class="pill">${routeCnt} ${pType === "aliyun" || pType === "alidns" ? "line(s)" : "route(s)"}</span>`,
          { guardFocus: false }
        );
        if (btn.dataset.wiredDom !== dk) {
          btn.dataset.wiredDom = dk;
          btn.onclick = () => {
            selectedDomain = dk;
            lastDomainFormSig = "";
            update("select");
          };
        }
      },
    });

    // Patch domain metadata panel without clobbering focused inputs
    patchText(el("dw-dom-title"), dom);
    patchText(el("dw-dom-prov-pill"), `${cfg.provider || "(no provider)"} · ${provType || "?"}`);
    const provSel = el("dw-prov");
    if (provSel) {
      const provSig = provKeys.map((p) => `${p}:${getProviderType(p)}`).join("|");
      if (provSel.dataset.sig !== provSig) {
        provSel.dataset.sig = provSig;
        provSel.innerHTML =
          `<option value="">(select)</option>` +
          provKeys.map((p) => `<option value="${esc(p)}">${esc(p)} (${esc(getProviderType(p))})</option>`).join("");
      }
      syncInputValue(provSel, cfg.provider || "");
    }
    syncInputValue(el("dw-root"), cfg.root_domain || "");
    syncInputValue(el("dw-ttl"), cfg.ttl ?? 600);
    patchClass(el("dw-zone-wrap"), "hidden", !isCf);
    patchClass(el("dw-proxied-wrap"), "hidden", !isCf);
    if (isCf) {
      syncInputValue(el("dw-zone"), cfg.zone_id || "");
      syncInputValue(el("dw-proxied"), Boolean(cfg.proxied));
    }

    const formSig = `${dom}|${cfg.provider}|${(cfg.line_routes || []).length}`;
    const lineWrap = el("dw-lines-wrap");
    if (lineWrap && formSig !== lastDomainFormSig && !containsActiveFocus(lineWrap)) {
      lastDomainFormSig = formSig;
      renderLineRoutesInto(lineWrap, dom);
    }

    patchRemoteSection(dom);
  }

  function openRemoteRecordDrawer(dom, existingRec, caps, fetchedLines) {
    const isNew = !existingRec;
    store.beginLocalDraft("domains:remote-drawer");
    const lineOpts = (
      fetchedLines.length
        ? fetchedLines
        : COMMON_ALIYUN_LINES.map((l) => ({ code: l.code, name: getLang() === "zh-CN" ? l.zh : l.en }))
    )
      .map((l) => `<option value="${esc(l.code)}" ${(existingRec?.line || "default") === l.code ? "selected" : ""}>${esc(l.name)} (${esc(l.code)})</option>`)
      .join("");

    const hostQuickPicks = Object.entries(store.spec.nodes || {})
      .filter(([, n]) => (n.external_ips || []).length > 0)
      .flatMap(([tag, n]) => n.external_ips.map((ip) => ({ tag, ip })));

    const bodyHtml = `
      <div class="step-card">
        <div class="step-card-head"><span>${esc(dom)} · Exposure DNS Record</span></div>
        <div class="inspector-row">
          <label><span>${esc(t("Type"))} (A / AAAA / CNAME)</span>
            <select id="rr-type">
              <option value="A" ${(existingRec?.record_type || "A") === "A" ? "selected" : ""}>A (IPv4)</option>
              <option value="AAAA" ${existingRec?.record_type === "AAAA" ? "selected" : ""}>AAAA (IPv6)</option>
              <option value="CNAME" ${existingRec?.record_type === "CNAME" ? "selected" : ""}>CNAME</option>
            </select>
          </label>
          <label><span>${esc(t("TTL"))} (s)</span>
            <input id="rr-ttl" type="number" min="1" value="${existingRec?.ttl ?? 600}" />
          </label>
        </div>
        ${
          caps.supports_lines
            ? `<div class="inspector-row" style="margin-top:10px;">
                <label><span>${esc(t("Resolution Line"))}</span>
                  <select id="rr-line">${lineOpts}</select>
                </label>
                <label><span>Or Custom Line Code</span>
                  <input id="rr-line-custom" placeholder="optional override" />
                </label>
              </div>`
            : ""
        }
        <label style="margin-top:10px;"><span>${esc(t("Value"))} *</span>
          <input id="rr-value" value="${esc(existingRec?.value || "")}" placeholder="203.0.113.10 or target.example.net" />
        </label>
        ${
          hostQuickPicks.length
            ? `<div style="margin-top:10px;">
                <div class="muted-sm" style="margin-bottom:4px;">Quick-fill from Exposure Host IP:</div>
                <div class="acl-chips-row">
                  ${hostQuickPicks.map((h) => `<button type="button" class="acl-chip" data-rr-pick="${esc(h.ip)}">${esc(h.tag)}: ${esc(h.ip)}</button>`).join("")}
                </div>
              </div>`
            : ""
        }
        ${
          caps.supports_proxied
            ? `<label class="check-inline" style="margin-top:10px;"><input type="checkbox" id="rr-proxied" ${existingRec?.proxied ? "checked" : ""} /> Cloudflare Proxied</label>`
            : ""
        }
      </div>
    `;

    const drawer = openDrawer({
      title: isNew ? t("+ Add Remote Record") : "Edit Remote Record",
      subtitle: dom,
      bodyHtml,
      footerHtml: `
        <button type="button" id="rr-cancel" class="btn sm ghost">${esc(t("Cancel"))}</button>
        <button type="button" id="rr-submit" class="btn sm primary">${esc(t("Save"))}</button>
      `,
      onClose: () => store.endLocalDraft("domains:remote-drawer"),
    });
    if (!drawer) return;

    drawer.body.querySelectorAll("[data-rr-pick]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ip = btn.dataset.rrPick;
        if (el("rr-value")) el("rr-value").value = ip;
        if (el("rr-type")) el("rr-type").value = ip.includes(":") ? "AAAA" : "A";
      });
    });

    el("rr-cancel")?.addEventListener("click", closeDrawer);
    el("rr-submit")?.addEventListener("click", async () => {
      const payload = {
        record_type: el("rr-type").value,
        value: el("rr-value").value.trim(),
        ttl: parseNum(el("rr-ttl").value, 600, 1, 86400),
        line: caps.supports_lines
          ? el("rr-line-custom")?.value.trim() || el("rr-line")?.value || "default"
          : null,
        proxied: caps.supports_proxied ? Boolean(el("rr-proxied")?.checked) : null,
      };
      if (!payload.value) {
        showToast("Enter a record value", true);
        return;
      }
      try {
        if (isNew) {
          await api(`/api/dns/domains/${encodeURIComponent(dom)}/records`, {
            method: "POST",
            body: JSON.stringify(payload),
          });
          showToast("Created remote DNS record");
        } else {
          await api(`/api/dns/domains/${encodeURIComponent(dom)}/records/${encodeURIComponent(existingRec.record_id)}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          showToast("Updated remote DNS record");
        }
        closeDrawer();
        await inspectRemote(dom, false);
      } catch (e) {
        showToast(e.message, true);
      }
    });
  }

  function updateCertsSubTab(container, liveCerts) {
    createViewShell(container, {
      key: "certs",
      html: `
        <div class="panel">
          <div id="certs-live-grid" class="certs-grid"></div>
        </div>
        <div class="panel" id="certs-acme-panel"></div>
      `,
    });

    // Live certs grid updates cleanly on every telemetry poll without touching ACME form
    const nowMs = Date.now();
    const liveCardsHtml = liveCerts.length
      ? liveCerts
          .map((c) => {
            let daysLeft = null;
            if (c.expires_at) {
              const expMs = new Date(c.expires_at).getTime();
              if (!Number.isNaN(expMs)) daysLeft = Math.max(0, Math.round((expMs - nowMs) / 86_400_000));
            }
            const pct = daysLeft != null ? Math.min(100, Math.round((daysLeft / 90) * 100)) : 0;
            const barColor = daysLeft == null ? "var(--muted)" : daysLeft > 30 ? "var(--ok)" : daysLeft > 10 ? "var(--warn)" : "var(--danger)";
            const targets = (c.targets || []).map((tg) => `<span class="role-chip ingress">${esc(tg)}</span>`).join(" ");
            return `
              <div class="cert-card">
                <div class="cert-card-head">
                  <span class="cert-domain">${esc(c.domain)}</span>
                  <span class="pill ${c.status === "valid" ? "ok" : "warn"}">${esc(c.status)}</span>
                </div>
                <div class="cert-bar-track"><div class="cert-bar-fill" style="width:${pct}%;background:${barColor}"></div></div>
                <div class="muted-sm">${daysLeft != null ? `<b>${daysLeft}d</b> left · ` : ""}Expires: ${esc(formatDateTime(c.expires_at))}</div>
                <div class="tag-list">${targets || '<span class="muted-sm">No targets</span>'}</div>
              </div>`;
          })
          .join("")
      : `<div class="muted-sm">No live certificates reported by Maintainer yet.</div>`;
    patchHtml(el("certs-live-grid"), liveCardsHtml, { guardFocus: false });

    const acmePanel = el("certs-acme-panel");
    if (!acmePanel || containsActiveFocus(acmePanel)) return;

    const primEntry = Object.entries(store.spec.nodes || {}).find(([, n]) => n.roles?.maintainer);
    const maintTag = primEntry?.[0] || null;
    const tplName = primEntry?.[1]?.maintainer_template || "default-maint";
    const tpl = maintTag ? store.spec.maintainer_templates?.[tplName] : null;
    const provKeys = Object.keys(store.spec.dns_providers || {});
    const orders = tpl?.acme?.orders || [];
    const acmeSig = JSON.stringify([maintTag, tplName, Boolean(tpl), orders.length, provKeys, orders.map((o) => o.provider)]);
    if (acmeSig === lastAcmeSig) {
      syncInputValue(el("acme-dir-url"), tpl?.acme?.directory_url || "");
      syncInputValue(el("acme-email"), tpl?.acme?.contact_email || "");
      return;
    }
    lastAcmeSig = acmeSig;

    const ordersHtml = orders
      .map((o, i) => {
        const matched = resolveDomainBindingJS(store.spec.domains, o.domain);
        const hint = o.provider
          ? `Provider override: ${o.provider}`
          : matched
          ? `Auto provider: ${matched[1].provider} (via ${matched[0]})`
          : "No domain binding matched (self-signed only)";
        return `
          <div class="subcard">
            <div class="subcard-head">
              <span>Order #${i + 1}: <strong>${esc(o.domain || "(unset)")}</strong></span>
              <div class="btn-row">
                <button type="button" class="btn sm" data-cert-hops="${i}">Auto Hops</button>
                <button type="button" class="btn sm danger" data-cert-del="${i}">${esc(t("Remove"))}</button>
              </div>
            </div>
            <div class="inspector-row">
              <label><span>Domain</span><input data-cert-dom="${i}" value="${esc(o.domain || "")}" placeholder="*.example.com" /></label>
              <label><span>Provider Override (optional)</span>
                <select data-cert-prov="${i}">
                  <option value="">(auto from domain binding)</option>
                  <option value="none" ${o.provider === "none" ? "selected" : ""}>none (self-signed)</option>
                  ${provKeys.map((p) => `<option value="${esc(p)}" ${o.provider === p ? "selected" : ""}>${esc(p)}</option>`).join("")}
                </select>
              </label>
            </div>
            <div class="inspector-row">
              <label><span>Target Ingress Hosts (CSV)</span><input data-cert-targets="${i}" value="${esc((o.target_nodes || []).join(", "))}" /></label>
              <label><span>Renew Before (days)</span><input type="number" data-cert-renew="${i}" value="${o.renew_before_days ?? 30}" /></label>
            </div>
            <div class="muted-sm">${esc(hint)}</div>
          </div>`;
      })
      .join("");

    acmePanel.innerHTML = `
      <div class="panel-header">
        <div>
          <h3>${esc(t("ACME Certificate Orders"))}</h3>
          ${maintTag ? `<div class="muted-sm">Maintainer: <code>${esc(maintTag)}</code> · Template: <code>${esc(tplName)}</code></div>` : ""}
        </div>
        ${maintTag ? `<button type="button" id="btn-cert-add" class="btn sm primary">${esc(t("+ Add Cert Order"))}</button>` : ""}
      </div>
      ${
        !maintTag
          ? `<div class="muted-sm">${esc(t("No Primary Maintainer configured yet. Enable the Maintainer role on a host in Hosts first."))}</div>`
          : !tpl
          ? `<button type="button" id="btn-cert-init-tpl" class="btn sm primary">Initialize ACME Template</button>`
          : `<div class="inspector-row" style="margin-bottom:12px;">
              <label><span>ACME Directory URL</span>
                <input id="acme-dir-url" value="${esc(tpl.acme?.directory_url || "")}" placeholder="self-signed or https://acme-v02.api.letsencrypt.org/directory" />
              </label>
              <label><span>Contact Email</span>
                <input id="acme-email" value="${esc(tpl.acme?.contact_email || "")}" placeholder="ops@example.com" />
              </label>
            </div>
            <div style="display:flex;flex-direction:column;gap:10px;">
              ${ordersHtml || '<div class="muted-sm">No ACME orders yet</div>'}
            </div>`
      }
    `;

    el("btn-cert-init-tpl")?.addEventListener("click", () => {
      store.mutate((s) => {
        s.maintainer_templates[tplName] = defaultMaintainerTemplate();
        s.nodes[maintTag].maintainer_template = tplName;
      });
      lastAcmeSig = "";
      update("mutate");
    });
    el("acme-dir-url")?.addEventListener("input", (ev) => {
      store.mutate((s) => { s.maintainer_templates[tplName].acme.directory_url = ev.target.value.trim(); }, false);
    });
    el("acme-email")?.addEventListener("input", (ev) => {
      store.mutate((s) => { s.maintainer_templates[tplName].acme.contact_email = ev.target.value.trim(); }, false);
    });
    el("btn-cert-add")?.addEventListener("click", () => {
      store.mutate((s) => {
        if (!s.maintainer_templates[tplName]) s.maintainer_templates[tplName] = defaultMaintainerTemplate();
        const ing = Object.entries(s.nodes || {}).filter(([, n]) => n.roles?.ingress).map(([k]) => k);
        s.maintainer_templates[tplName].acme.orders.push({
          domain: Object.keys(s.domains || {})[0] || "example.com",
          provider: null,
          target_nodes: ing,
          target_hops: {},
          renew_before_days: 30,
        });
      });
      lastAcmeSig = "";
      update("mutate");
    });
    acmePanel.querySelectorAll("[data-cert-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        store.mutate((s) => { s.maintainer_templates[tplName].acme.orders.splice(Number(btn.dataset.certDel), 1); });
        lastAcmeSig = "";
        update("mutate");
      });
    });
    acmePanel.querySelectorAll("[data-cert-dom]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => { s.maintainer_templates[tplName].acme.orders[Number(inp.dataset.certDom)].domain = inp.value.trim(); }, false);
      });
    });
    acmePanel.querySelectorAll("[data-cert-prov]").forEach((sel) => {
      sel.addEventListener("change", () => {
        store.mutate((s) => { s.maintainer_templates[tplName].acme.orders[Number(sel.dataset.certProv)].provider = sel.value || null; });
        lastAcmeSig = "";
        update("mutate");
      });
    });
    acmePanel.querySelectorAll("[data-cert-targets]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          s.maintainer_templates[tplName].acme.orders[Number(inp.dataset.certTargets)].target_nodes = inp.value.split(",").map((x) => x.trim()).filter(Boolean);
        }, false);
      });
    });
    acmePanel.querySelectorAll("[data-cert-renew]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          s.maintainer_templates[tplName].acme.orders[Number(inp.dataset.certRenew)].renew_before_days = parseNum(inp.value, 30, 1, 89);
        }, false);
      });
    });
    acmePanel.querySelectorAll("[data-cert-hops]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const i = Number(btn.dataset.certHops);
        store.mutate((s) => {
          const ord = s.maintainer_templates[tplName].acme.orders[i];
          ord.target_hops = {};
          for (const tgt of ord.target_nodes || []) {
            if (tgt === maintTag) continue;
            const path = shortestPathBFS(s.links, maintTag, tgt);
            if (path) ord.target_hops[tgt] = path;
          }
        });
        showToast("Auto-computed Maintainer → Target cert hop tables");
      });
    });
  }

  function updateProvidersSubTab(container, provKeys) {
    createViewShell(container, {
      key: "providers",
      html: `
        <div class="panel">
          <div class="panel-header">
            <h3 id="dp-title">${esc(t("DNS Providers"))}</h3>
            <div class="btn-row">
              <button type="button" id="btn-dp-ali" class="btn sm primary">+ Aliyun DNS</button>
              <button type="button" id="btn-dp-cf" class="btn sm">+ Cloudflare</button>
              <button type="button" id="btn-dp-wh" class="btn sm">+ Webhook</button>
              <button type="button" id="btn-dp-ex" class="btn sm">+ Exec</button>
            </div>
          </div>
          <div id="dp-cards-host"></div>
        </div>
      `,
      onMount() {
        const addProv = (prefix, payload) => {
          store.mutate((s) => {
            let n = prefix, k = 1;
            while (s.dns_providers[n]) n = `${prefix}-${k++}`;
            s.dns_providers[n] = payload;
          });
          lastProvidersSig = "";
          update("mutate");
        };
        el("btn-dp-ali")?.addEventListener("click", () => addProv("aliyun", { type: "aliyun", access_key_id: "", access_key_secret: "", region_id: null }));
        el("btn-dp-cf")?.addEventListener("click", () => addProv("cf", { type: "cloudflare", api_token: "" }));
        el("btn-dp-wh")?.addEventListener("click", () => addProv("webhook", { type: "webhook", present_url: "", cleanup_url: "", sync_url: null, auth_header: null }));
        el("btn-dp-ex")?.addEventListener("click", () => addProv("exec", { type: "exec", command: "", args: [] }));
      },
    });

    patchText(el("dp-title"), `${t("DNS Providers")} (${provKeys.length})`);
    const host = el("dp-cards-host");
    if (!host || containsActiveFocus(host)) return;

    const sig = provKeys.map((k) => `${k}:${store.spec.dns_providers[k]?.type}`).join("|");
    if (sig === lastProvidersSig) return;
    lastProvidersSig = sig;

    const cardsHtml = Object.entries(store.spec.dns_providers || {})
      .map(
        ([pName, p]) => `
        <div class="subcard">
          <div class="subcard-head">
            <div style="display:flex;gap:8px;align-items:center;flex:1;">
              <input class="input-sm" data-dp-rename="${esc(pName)}" value="${esc(pName)}" />
              <span class="pill">${esc(p.type)}</span>
            </div>
            <button type="button" class="btn sm danger" data-dp-del="${esc(pName)}">${esc(t("Remove"))}</button>
          </div>
          ${
            p.type === "cloudflare"
              ? `<label><span>API Token</span><input type="password" autocomplete="off" data-dp-f="${esc(pName)}" data-dp-k="api_token" value="${esc(p.api_token || "")}" /></label>`
              : p.type === "aliyun" || p.type === "alidns"
              ? `<div class="inspector-row">
                  <label><span>AccessKey ID</span><input data-dp-f="${esc(pName)}" data-dp-k="access_key_id" value="${esc(p.access_key_id || "")}" placeholder="LTAI..." /></label>
                  <label><span>AccessKey Secret</span><input type="password" autocomplete="off" data-dp-f="${esc(pName)}" data-dp-k="access_key_secret" value="${esc(p.access_key_secret || "")}" /></label>
                </div>
                <label><span>Region ID (optional)</span><input data-dp-f="${esc(pName)}" data-dp-k="region_id" value="${esc(p.region_id || "")}" placeholder="alidns.aliyuncs.com (default)" /></label>`
              : p.type === "webhook"
              ? `<div class="inspector-row">
                  <label><span>Present URL</span><input data-dp-f="${esc(pName)}" data-dp-k="present_url" value="${esc(p.present_url || "")}" /></label>
                  <label><span>Cleanup URL</span><input data-dp-f="${esc(pName)}" data-dp-k="cleanup_url" value="${esc(p.cleanup_url || "")}" /></label>
                </div>
                <div class="inspector-row">
                  <label><span>Sync URL (optional)</span><input data-dp-f="${esc(pName)}" data-dp-k="sync_url" value="${esc(p.sync_url || "")}" /></label>
                  <label><span>Auth Header (optional)</span><input type="password" autocomplete="off" data-dp-f="${esc(pName)}" data-dp-k="auth_header" value="${esc(p.auth_header || "")}" /></label>
                </div>`
              : `<label><span>Exec Command</span><input data-dp-f="${esc(pName)}" data-dp-k="command" value="${esc(p.command || "")}" /></label>`
          }
        </div>`
      )
      .join("");

    host.innerHTML = cardsHtml
      ? `<div class="tpl-card-grid">${cardsHtml}</div>`
      : `<div class="empty-state-box"><p>${esc(t("No DNS provider accounts configured yet."))}</p></div>`;

    host.querySelectorAll("[data-dp-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        store.mutate((s) => { delete s.dns_providers[btn.dataset.dpDel]; });
        lastProvidersSig = "";
        update("mutate");
      });
    });
    host.querySelectorAll("[data-dp-rename]").forEach((inp) => {
      inp.addEventListener("change", () => {
        const oldN = inp.dataset.dpRename, newN = inp.value.trim();
        if (!newN || newN === oldN || isReservedKey(newN) || store.spec.dns_providers[newN]) {
          inp.value = oldN;
          return;
        }
        store.mutate((s) => {
          s.dns_providers[newN] = s.dns_providers[oldN];
          delete s.dns_providers[oldN];
          for (const d of Object.values(s.domains || {})) if (d.provider === oldN) d.provider = newN;
          for (const tpl of Object.values(s.maintainer_templates || {})) {
            for (const o of tpl?.acme?.orders || []) if (o.provider === oldN) o.provider = newN;
          }
        });
        lastProvidersSig = "";
        update("mutate");
      });
    });
    host.querySelectorAll("[data-dp-f]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const pn = inp.dataset.dpF, k = inp.dataset.dpK;
        const nullable = k === "region_id" || k === "sync_url" || k === "auth_header";
        store.mutate((s) => {
          s.dns_providers[pn][k] = nullable ? inp.value.trim() || null : inp.value.trim();
        }, false);
      });
    });
  }

  async function refresh(opts = {}) {
    if (opts.subTab) subTab = opts.subTab;
    if (!store.loaded) await store.loadTopology(false);
    try {
      const tel = await api("/api/telemetry");
      store.updateLiveData({ telemetry: tel });
    } catch {}
    update("live");
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount() {
      store.endLocalDraft("domains:remote-drawer");
    },
  };
}
