// Services View — Service-Centric Declarative Exposure (Non-Destructive)
import { t } from "../i18n.js";
import {
  certCoversHost,
  defaultServiceSpec,
  defaultTopologyDefaults,
  isReservedKey,
  resolveDomainBindingJS,
  resolveServiceTargetIngresses,
  shortestPathBFS,
} from "../store.js";
import {
  closeDrawer,
  createViewShell,
  el,
  esc,
  openDrawer,
  parseNum,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  renderBinSlider,
  renderEmptyState,
  renderTriSlider,
  showToast,
  syncInputValue,
  wireBinSliders,
  wireTriSliders,
} from "../ui.js";

export function createServicesView({ store, navigate }) {
  let subTab = "catalog"; // catalog | matrix
  let searchQ = "";

  function findCertCoverage(host) {
    for (const tpl of Object.values(store.spec.maintainer_templates || {})) {
      if (!tpl?.is_primary_cert_manager) continue;
      for (const ord of tpl.acme?.orders || []) {
        if (certCoversHost(ord.domain, host)) return ord.domain;
      }
    }
    return null;
  }

  function computeServicePaths(svc) {
    const ingresses = resolveServiceTargetIngresses(store.spec, svc);
    const eg = svc.egress?.node || "";
    return ingresses.map((ig) => {
      if (!eg) return { ingress: ig, hops: null, mode: "invalid" };
      if (ig === eg) return { ingress: ig, hops: [ig], mode: "local" };
      if (svc.routing?.mode === "pinned" && svc.routing?.pinned_paths?.[ig]?.length) {
        return { ingress: ig, hops: svc.routing.pinned_paths[ig], mode: "pinned" };
      }
      const hops = shortestPathBFS(store.spec.links, ig, eg, {
        nodes: store.spec.nodes,
        requireRelay: true,
      });
      return { ingress: ig, hops, mode: "auto" };
    });
  }

  function mount(root = el("tab-services")) {
    if (!root) return;
    createViewShell(root, {
      key: "services-shell",
      html: `
        <div class="subtabs-bar">
          <div class="subtabs-list">
            <button type="button" class="subtab-btn active" data-svc-sub="catalog">
              ${esc(t("Service Catalog"))} <span id="svc-cnt-catalog" class="subtab-count" data-i18n-skip>0</span>
            </button>
            <button type="button" class="subtab-btn" data-svc-sub="matrix">
              ${esc(t("Compiled Routes"))} <span id="svc-cnt-matrix" class="subtab-count" data-i18n-skip>0</span>
            </button>
          </div>
          <div class="btn-row">
            <button type="button" id="btn-svc-new" class="btn sm primary">${esc(t("+ New Service"))}</button>
          </div>
        </div>

        <div id="svc-sub-body"></div>
      `,
      onMount(r) {
        r.querySelectorAll("[data-svc-sub]").forEach((btn) => {
          btn.addEventListener("click", () => {
            subTab = btn.dataset.svcSub;
            update("subtab");
          });
        });
        el("btn-svc-new")?.addEventListener("click", () => openServiceDrawer(null));
      },
    });
  }

  function update() {
    const root = el("tab-services");
    if (!root) return;
    mount(root);

    const svcEntries = Object.entries(store.spec.services || {});
    const compiledCount = (store.compiledPaths || []).length;

    patchText(el("svc-cnt-catalog"), String(svcEntries.length));
    patchText(el("svc-cnt-matrix"), String(compiledCount));

    root.querySelectorAll("[data-svc-sub]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.svcSub === subTab);
    });

    const body = el("svc-sub-body");
    if (subTab === "catalog") updateCatalog(body, svcEntries);
    else updateMatrix(body);
  }

  function updateCatalog(container, svcEntries) {
    createViewShell(container, {
      key: "catalog",
      html: `
        <div class="panel">
          <div class="panel-header">
            <h3 id="svc-catalog-title">${esc(t("Service Catalog"))}</h3>
            <input id="svc-search-inp" class="input-sm" type="search" placeholder="${esc(t("Search service name, host, or backend…"))}" style="min-width:260px;" />
          </div>
          <div id="svc-catalog-table-wrap" class="table-scroll">
            <table class="table">
              <thead>
                <tr>
                  <th>${esc(t("Service & Hosts"))}</th>
                  <th>${esc(t("Ingress Scope"))}</th>
                  <th>${esc(t("Mesh Route & Egress Backend"))}</th>
                  <th>${esc(t("Guard & TLS"))}</th>
                  <th>${esc(t("Actions"))}</th>
                </tr>
              </thead>
              <tbody id="svc-catalog-tbody"></tbody>
            </table>
          </div>
          <div id="svc-catalog-empty" class="hidden">
            ${renderEmptyState({
              title: t("Service Catalog"),
              actionHtml: `<button type="button" id="btn-svc-empty-new" class="btn primary">${esc(t("+ New Service"))}</button>`,
            })}
          </div>
        </div>
      `,
      onMount() {
        el("svc-search-inp")?.addEventListener("input", (ev) => {
          searchQ = ev.target.value;
          patchCatalogRows(Object.entries(store.spec.services || {}));
        });
        el("btn-svc-empty-new")?.addEventListener("click", () => openServiceDrawer(null));
      },
    });
    syncInputValue(el("svc-search-inp"), searchQ);
    patchCatalogRows(svcEntries);
  }

  function patchCatalogRows(svcEntries) {
    const filtered = svcEntries.filter(([name, svc]) => {
      if (!searchQ) return true;
      const hay = `${name} ${(svc.hosts || []).join(" ")} ${svc.egress?.node || ""} ${svc.egress?.backend || ""}`.toLowerCase();
      return hay.includes(searchQ.toLowerCase());
    });
    const igDefs = store.spec.defaults?.ingress || defaultTopologyDefaults().ingress;

    patchText(el("svc-catalog-title"), `${t("Service Catalog")} (${filtered.length})`);
    const hasRows = filtered.length > 0;
    patchClass(el("svc-catalog-table-wrap"), "hidden", !hasRows);
    patchClass(el("svc-catalog-empty"), "hidden", hasRows);
    if (!hasRows) return;

    reconcileList(el("svc-catalog-tbody"), filtered, {
      getKey: ([name]) => name,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td></td><td></td><td></td><td></td><td></td>`;
        return tr;
      },
      update: (tr, [name, svc]) => {
        const targetIngs = resolveServiceTargetIngresses(store.spec, svc);
        const paths = computeServicePaths(svc);
        const allReachable = paths.length > 0 && paths.every((p) => p.hops);
        const scopeLbl =
          svc.ingress?.mode === "selected"
            ? t("Selected ({count})", { count: targetIngs.length })
            : svc.ingress?.mode === "exclude"
            ? t("All Except ({count})", { count: (svc.ingress?.nodes || []).length })
            : t("All Ingress ({count})", { count: targetIngs.length });
        const effBucket = svc.bucket || igDefs.default_bucket || "";
        const effAntibot = svc.antibot || igDefs.default_antibot || "";
        const effWaf = svc.waf || igDefs.default_waf || "";
        const hostPills = (svc.hosts || [])
          .map((h) => {
            const cov = findCertCoverage(h);
            const dns = resolveDomainBindingJS(store.spec.domains, h);
            return `<span class="host-pill">${esc(h)}${cov ? " 🔒" : ""}${dns ? " 🌐" : ""}</span>`;
          })
          .join(" ");
        const samplePath = paths[0]?.hops
          ? `<div class="hop-chain">${paths[0].hops.map((h) => `<span class="hop-node">${esc(h)}</span>`).join('<span class="hop-arrow">→</span>')}</div>`
          : `<span class="pill err">${esc(t("Unreachable (no mesh link path)"))}</span>`;

        tr.style.opacity = svc.enabled === false ? "0.55" : "";
        const tds = tr.children;

        patchHtml(
          tds[0],
          `<div style="display:flex;align-items:center;gap:6px;margin-bottom:4px;">
            <span class="live-dot ${svc.enabled === false ? "draft" : allReachable ? "online" : "offline"}"></span>
            <strong>${esc(name)}</strong>
            ${svc.url_prefix ? `<code>${esc(svc.url_prefix)}</code>` : ""}
            ${svc.enabled === false ? `<span class="pill">${esc(t("Disabled"))}</span>` : ""}
          </div>
          <div class="tag-list">${hostPills || '<span class="muted-sm">-</span>'}</div>`,
          { guardFocus: false }
        );

        patchHtml(
          tds[1],
          `<div><span class="pill ${targetIngs.length ? "ok" : "warn"}">${esc(scopeLbl)}</span></div>
          <div class="muted-sm" style="margin-top:4px;">${esc(targetIngs.join(", ") || "-")}</div>`,
          { guardFocus: false }
        );

        patchHtml(
          tds[2],
          `<div>${samplePath}${paths.length > 1 ? ` <span class="muted-sm">+${paths.length - 1}</span>` : ""}</div>
          <div class="muted-sm" style="margin-top:4px;"><code>${esc(svc.egress?.node || "?")}</code> → <code>${esc(svc.egress?.backend || "-")}</code></div>`,
          { guardFocus: false }
        );

        patchHtml(
          tds[3],
          `<div class="tag-list">
            ${effBucket ? `<span class="pill">B: ${esc(effBucket)}</span>` : ""}
            ${effAntibot ? `<span class="pill info">A: ${esc(effAntibot)}</span>` : ""}
            ${effWaf ? `<span class="pill warn">W: ${esc(effWaf)}</span>` : ""}
            ${!effBucket && !effAntibot && !effWaf ? `<span class="pill">${esc(t("(none)"))}</span>` : ""}
            ${svc.qos && svc.qos !== "normal" ? `<span class="pill info">QoS: ${esc(svc.qos)}</span>` : ""}
            ${svc.auto_tls ? `<span class="pill ok">Auto-TLS</span>` : ""}
            ${(svc.cache?.enabled ?? igDefs.cache?.enabled) ? `<span class="pill info">Cache</span>` : ""}
          </div>`,
          { guardFocus: false }
        );

        if (tds[4].dataset.wired !== name) {
          tds[4].dataset.wired = name;
          tds[4].innerHTML = `
            <div class="btn-row">
              <button type="button" class="btn sm primary" data-edit-svc="${esc(name)}">${esc(t("Edit"))}</button>
              <button type="button" class="btn sm" data-trace-svc="${esc(name)}">${esc(t("Trace"))}</button>
              <button type="button" class="btn sm danger" data-del-svc="${esc(name)}">${esc(t("Delete"))}</button>
            </div>`;
          tds[4].querySelector("[data-edit-svc]")?.addEventListener("click", () => openServiceDrawer(name));
          tds[4].querySelector("[data-trace-svc]")?.addEventListener("click", () => navigate("topology", { traceService: name }));
          tds[4].querySelector("[data-del-svc]")?.addEventListener("click", () => {
            draft.path_rules = (draft.path_rules || []).filter((pr) => pr && (pr.url_prefix || "").trim().length > 0);
      store.mutate((s) => { delete s.services[name]; });
            update("mutate");
            showToast(`Deleted service '${name}' from draft`);
          });
        }
      },
    });
  }

  function updateMatrix(container) {
    const paths = store.compiledPaths || [];
    createViewShell(container, {
      key: "matrix",
      html: `
        <div class="panel">
          <div class="panel-header">
            <h3 id="svc-matrix-title">${esc(t("Compiled Routes"))}</h3>
          </div>
          <div class="table-scroll">
            <table class="table">
              <thead><tr><th>Service</th><th>Ingress</th><th>Compiled Hop Chain</th><th>Backend</th><th>Status</th></tr></thead>
              <tbody id="svc-matrix-tbody"></tbody>
            </table>
          </div>
        </div>
      `,
    });
    patchText(el("svc-matrix-title"), `${t("Compiled Routes")} (${paths.length})`);
    reconcileList(el("svc-matrix-tbody"), paths, {
      getKey: (p, idx) => `${p.service_tag}|${p.ingress}|${p.rule_name || idx}`,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `<td></td><td><code></code></td><td></td><td><code></code></td><td></td>`;
        return tr;
      },
      update: (tr, p) => {
        const tds = tr.children;
        patchHtml(
          tds[0],
          `<strong>${esc(p.service_tag)}</strong> ${p.rule_name ? `<div class="muted-sm">${esc(p.rule_name)}</div>` : ""}`,
          { guardFocus: false }
        );
        patchText(tds[1].firstElementChild, p.ingress || "-");
        patchHtml(
          tds[2],
          `<div class="hop-chain">${(p.hops || []).map((h) => `<span class="hop-node">${esc(h)}</span>`).join('<span class="hop-arrow">→</span>')}</div>`,
          { guardFocus: false }
        );
        patchText(tds[3].firstElementChild, p.backend || "-");
        patchHtml(
          tds[4],
          p.valid ? `<span class="pill ok">VALID</span>` : `<span class="pill err">${esc(p.error || "INVALID")}</span>`,
          { guardFocus: false }
        );
      },
      emptyHtml: `<tr><td colspan="5" class="muted">—</td></tr>`,
    });
  }

  function openServiceDrawer(existingName) {
    const isNew = !existingName;
    const allIngress = Object.entries(store.spec.nodes || {})
      .filter(([, n]) => n.roles?.ingress)
      .map(([k]) => k)
      .sort();
    const allEgress = Object.entries(store.spec.nodes || {})
      .filter(([, n]) => n.roles?.egress)
      .map(([k]) => k)
      .sort();
    const bucketNames = Object.keys(store.spec.bucket_templates || {}).sort();
    const antibotNames = Object.keys(store.spec.antibot_templates || {}).sort();
    const wafNames = Object.keys(store.spec.waf_templates || {}).sort();
    const geoNames = Object.keys(store.spec.geo_templates || {}).sort();
    const defs = store.spec.defaults || defaultTopologyDefaults();

    let workingName = existingName || "";
    const draft = isNew
      ? defaultServiceSpec(allEgress[0] || "")
      : JSON.parse(JSON.stringify(store.spec.services[existingName]));

    store.beginLocalDraft("services:drawer");

    const ensureOv = (ig) => {
      if (!draft.ingress.overrides[ig]) {
        draft.ingress.overrides[ig] = {
          guard: null,
          bucket: null,
          antibot: null,
          waf: null,
          geo: null,
          inline_bucket: null,
          inline_antibot: null,
          inline_waf: null,
          inline_geo: null,
          path_rules: [],
          source_cidrs: [],
          intercept_errors: null,
          js_fp_beacon: null,
        };
      }
      return draft.ingress.overrides[ig];
    };

    const ensureDraftCache = () => {
      if (!draft.cache) {
        draft.cache = {
          enabled: null,
          override_ttl_secs: null,
          stale_if_error_secs: null,
          respect_cache_control: null,
          ignore_query_string: null,
          bypass_cookie_prefixes: [],
        };
      }
      return draft.cache;
    };

    const bodyHtml = `
      <div class="step-card">
        <div class="step-card-head">
          <span>${esc(t("1. Entry & Domains"))}</span>
          ${renderBinSlider({ attrName: "data-sd-bin", attrVal: "enabled", label: t("Enabled"), val: draft.enabled })}
        </div>
        <div class="inspector-row">
          <label><span>${esc(t("Service ID / Tag"))} *</span>
            <input id="sd-name" value="${esc(workingName)}" placeholder="web-app" />
          </label>
          <label><span>${esc(t("URL Prefix (optional)"))}</span>
            <input id="sd-prefix" value="${esc(draft.url_prefix || "")}" placeholder="/api" />
          </label>
        </div>
        <label style="margin-top:10px;"><span>${esc(t("Match Hosts (comma or newline separated, e.g. app.example.com)"))} *</span>
          <input id="sd-hosts" value="${esc((draft.hosts || []).join(", "))}" placeholder="app.example.com, www.example.com" />
        </label>
        <div class="inspector-row" style="margin-top:10px;">
          <label><span>${esc(t("TLS SNI Override (optional)"))}</span>
            <input id="sd-sni" value="${esc(draft.sni || "")}" placeholder="app.example.com" />
          </label>
          <label><span>${esc(t("Allowed Source CIDRs (optional CSV)"))}</span>
            <input id="sd-cidrs" value="${esc((draft.source_cidrs || []).join(", "))}" placeholder="optional CSV" />
          </label>
        </div>
      </div>

      <div class="step-card">
        <div class="step-card-head">
          <span>${esc(t("2. Ingress Exposure Scope"))}</span>
          <span id="sd-ingress-badge" class="pill ok">0 Ingress</span>
        </div>
        <label><span>${esc(t("Expose On"))}</span>
          <select id="sd-scope-mode">
            <option value="all" ${(draft.ingress.mode || "all") === "all" ? "selected" : ""}>${esc(t("All Ingress Hosts (auto-applies to future Ingress hosts)"))}</option>
            <option value="selected" ${draft.ingress.mode === "selected" ? "selected" : ""}>${esc(t("Selected Ingress Hosts Only"))}</option>
            <option value="exclude" ${draft.ingress.mode === "exclude" ? "selected" : ""}>${esc(t("All Ingress Hosts Except Selected"))}</option>
          </select>
        </label>
        <div id="sd-ingress-chips" class="acl-chips-row" style="margin-top:10px;"></div>
        <div id="sd-overrides-wrap" style="margin-top:10px;"></div>
      </div>

      <div class="step-card">
        <div class="step-card-head"><span>${esc(t("3. Egress Origin Backend"))}</span></div>
        <div class="inspector-row">
          <label><span>${esc(t("Egress Host"))} *</span>
            <select id="sd-eg-node">
              <option value="">(select egress host)</option>
              ${allEgress.map((n) => `<option value="${esc(n)}" ${draft.egress.node === n ? "selected" : ""}>${esc(n)}</option>`).join("")}
            </select>
          </label>
          <label><span>${esc(t("Backend Address (IP:Port)"))} *</span>
            <input id="sd-eg-backend" value="${esc(draft.egress.backend || "")}" placeholder="192.168.1.3:10808" />
          </label>
        </div>
        <div class="inspector-row" style="margin-top:10px;">
          <label><span>${esc(t("Backend Protocol"))}</span>
            <select id="sd-eg-proto">
              <option value="auto" ${draft.egress.protocol === "auto" ? "selected" : ""}>auto (TLS: ALPN h2/h1; plaintext: h1)</option>
              <option value="http1" ${draft.egress.protocol === "http1" ? "selected" : ""}>http1</option>
              <option value="h2" ${draft.egress.protocol === "h2" ? "selected" : ""}>h2</option>
              <option value="raw_tcp" ${draft.egress.protocol === "raw_tcp" ? "selected" : ""}>raw_tcp (L4 Raw TCP / TLS SNI Passthrough)</option>
            </select>
          </label>
          <label><span>${esc(t("Timeout (ms, 0 = default)"))}</span>
            <input id="sd-eg-timeout" type="number" min="0" value="${draft.egress.timeout_ms ?? 0}" />
          </label>
        </div>
        <div class="tri-list" style="margin-top:10px;">
          ${renderTriSlider({ attrName: "data-sd-eg-tri", attrVal: "tls", label: "Backend TLS (HTTPS)", val: draft.egress.tls, inherited: defs.egress.tls })}
          <div id="sd-tls-skip-wrap">
            ${renderTriSlider({ attrName: "data-sd-eg-tri", attrVal: "insecure_skip_verify", label: "Skip Backend Cert Verify", val: draft.egress.insecure_skip_verify, inherited: defs.egress.insecure_skip_verify })}
          </div>
          ${renderTriSlider({ attrName: "data-sd-eg-tri", attrVal: "intercept_errors", label: "Egress Error Page (5xx)", val: draft.egress.intercept_errors, inherited: defs.egress.intercept_errors })}
          <div id="sd-ppv2-wrap" class="${draft.egress.protocol === "raw_tcp" ? "" : "hidden"}">
            ${renderTriSlider({ attrName: "data-sd-eg-tri", attrVal: "proxy_protocol_v2", label: t("PROXY Protocol v2 (pass real client IP to L4 backend)"), val: draft.egress.proxy_protocol_v2, inherited: false })}
          </div>
        </div>
      </div>

      <div class="step-card">
        <div class="step-card-head"><span>${esc(t("4. Routing, Guard & Auto-TLS"))}</span></div>
        <div class="inspector-row">
          <label><span>${esc(t("Rate Limit"))}</span>
            <select id="sd-bucket">
              <option value="">(Default: ${esc(defs.ingress.default_bucket || "none")})</option>
              <option value="__inline__" ${draft.inline_bucket ? "selected" : ""}>★ Custom Inline (this service)</option>
              ${bucketNames.map((b) => `<option value="${esc(b)}" ${!draft.inline_bucket && draft.bucket === b ? "selected" : ""}>Template: ${esc(b)}</option>`).join("")}
            </select>
          </label>
          <label><span>${esc(t("Antibot"))}</span>
            <select id="sd-antibot">
              <option value="">(Default: ${esc(defs.ingress.default_antibot || "none")})</option>
              <option value="__inline__" ${draft.inline_antibot ? "selected" : ""}>★ Custom Inline (this service)</option>
              ${antibotNames.map((a) => `<option value="${esc(a)}" ${!draft.inline_antibot && draft.antibot === a ? "selected" : ""}>Template: ${esc(a)}</option>`).join("")}
            </select>
          </label>
        </div>
        <div id="sd-inline-bucket-box" class="inspector-row ${draft.inline_bucket ? "" : "hidden"}" style="margin-top:8px;padding:8px 10px;border:1px solid var(--border);background:var(--surface-2);">
          <label><span>Burst Capacity</span><input id="sd-ib-cap" type="number" min="1" value="${draft.inline_bucket?.capacity ?? 60}" /></label>
          <label><span>Refill / sec</span><input id="sd-ib-refill" type="number" min="0.1" step="0.5" value="${draft.inline_bucket?.refill_per_sec ?? 10}" /></label>
        </div>
        <div id="sd-inline-antibot-box" class="inspector-row ${draft.inline_antibot ? "" : "hidden"}" style="margin-top:8px;padding:8px 10px;border:1px solid var(--border);background:var(--surface-2);">
          <label><span>Antibot Mode</span>
            <select id="sd-ia-mode">
              ${["off", "silent", "challenge", "always"].map((m) => `<option value="${m}" ${(draft.inline_antibot?.antibot || "challenge") === m ? "selected" : ""}>${m}</option>`).join("")}
            </select>
          </label>
          <label><span>PoW Difficulty (bits)</span><input id="sd-ia-pow" type="number" min="8" max="24" value="${draft.inline_antibot?.pow_difficulty ?? 16}" /></label>
        </div>
        <div class="inspector-row" style="margin-top:10px;">
          <label><span>${esc(t("WAF"))}</span>
            <select id="sd-waf">
              <option value="">(Default: ${esc(defs.ingress.default_waf || "none")})</option>
              <option value="__inline__" ${draft.inline_waf ? "selected" : ""}>★ Custom Inline (this service)</option>
              ${wafNames.map((w) => `<option value="${esc(w)}" ${!draft.inline_waf && draft.waf === w ? "selected" : ""}>Template: ${esc(w)}</option>`).join("")}
            </select>
          </label>
          <label><span>${esc(t("GeoBlock"))}</span>
            <select id="sd-geo">
              <option value="">(Default: ${esc(defs.ingress.default_geo || "none")})</option>
              <option value="__inline__" ${draft.inline_geo ? "selected" : ""}>★ Custom Inline (this service)</option>
              ${geoNames.map((g) => `<option value="${esc(g)}" ${!draft.inline_geo && draft.geo === g ? "selected" : ""}>Template: ${esc(g)}</option>`).join("")}
            </select>
          </label>
        </div>
        <div id="sd-inline-geo-box" class="${draft.inline_geo ? "" : "hidden"}" style="margin-top:8px;padding:8px 10px;border:1px solid var(--border);background:var(--surface-2);">
          <div class="inspector-row">
            <label><span>Allow Regions (CSV)</span><input id="sd-ig-allow" type="text" placeholder="US, JP" value="${esc((draft.inline_geo?.allow_regions || []).join(", "))}" /></label>
            <label><span>Deny Regions (CSV)</span><input id="sd-ig-deny" type="text" placeholder="CN, RU" value="${esc((draft.inline_geo?.deny_regions || []).join(", "))}" /></label>
            <label><span>Action</span>
              <select id="sd-ig-act">
                ${["block", "challenge", "evilpot", "off"].map((a) => `<option value="${a}" ${(draft.inline_geo?.deny_action || "block") === a ? "selected" : ""}>${a}</option>`).join("")}
              </select>
            </label>
          </div>
        </div>
        <div class="inspector-row" style="margin-top:10px;">
          <label><span>Service QoS</span>
            <select id="sd-qos">
              <option value="low" ${draft.qos === "low" ? "selected" : ""}>low</option>
              <option value="normal" ${!draft.qos || draft.qos === "normal" ? "selected" : ""}>normal</option>
              <option value="high" ${draft.qos === "high" ? "selected" : ""}>high</option>
              <option value="critical" ${draft.qos === "critical" ? "selected" : ""}>critical</option>
            </select>
          </label>
        </div>
        <div id="sd-inline-waf-box" class="${draft.inline_waf ? "" : "hidden"}" style="margin-top:8px;padding:8px 10px;border:1px solid var(--border);background:var(--surface-2);">
          <div class="inspector-row">
            <label><span>WAF Mode</span>
              <select id="sd-iw-mode">
                ${["off", "monitor", "block", "evilpot"].map((m) => `<option value="${m}" ${(draft.inline_waf?.mode || "block") === m ? "selected" : ""}>${m}</option>`).join("")}
              </select>
            </label>
            <label><span>Paranoia Level</span>
              <select id="sd-iw-pl">
                ${[1, 2, 3, 4].map((pl) => `<option value="${pl}" ${(draft.inline_waf?.crs_paranoia_level ?? 1) === pl ? "selected" : ""}>PL${pl}</option>`).join("")}
              </select>
            </label>
          </div>
          <label style="margin-top:8px;"><span>Exempt Path Prefixes (CSV)</span>
            <input id="sd-iw-exempt" type="text" placeholder="/api/upload, /webhooks/" value="${esc((draft.inline_waf?.exempt_paths || []).join(", "))}" />
          </label>
        </div>
        <div class="inspector-row" style="margin-top:10px;">
          <label><span>${esc(t("Mesh Routing Mode"))}</span>
            <select id="sd-route-mode">
              <option value="auto" ${draft.routing.mode !== "pinned" ? "selected" : ""}>${esc(t("Auto Shortest Path (recommended)"))}</option>
              <option value="pinned" ${draft.routing.mode === "pinned" ? "selected" : ""}>${esc(t("Pinned Custom Hop Paths"))}</option>
            </select>
          </label>
        </div>
        <div class="tri-list" style="margin-top:10px;">
          ${renderBinSlider({ attrName: "data-sd-bin", attrVal: "auto_tls", label: t("Auto-TLS Certificate Coverage"), sub: t("Ensure Primary Maintainer issues & distributes TLS certs for these hosts"), val: draft.auto_tls })}
          ${renderTriSlider({ attrName: "data-sd-tri", attrVal: "intercept_errors", label: "Ingress Intercept Errors (403/429/5xx)", val: draft.intercept_errors, inherited: defs.ingress.intercept_errors })}
          ${renderTriSlider({ attrName: "data-sd-tri", attrVal: "js_fp_beacon", label: "Passive JS FP Beacon", val: draft.js_fp_beacon, inherited: defs.ingress.js_fp_beacon })}
          ${renderTriSlider({ attrName: "data-sd-ca-tri", attrVal: "enabled", label: "Edge HTTP Cache", sub: "Cache GET/HEAD responses in RAM on Ingress hosts", val: draft.cache?.enabled ?? null, inherited: Boolean(defs.ingress.cache?.enabled) })}
        </div>
        <div id="sd-cache-extra" style="margin-top:10px;">
          <div class="inspector-row">
            <label><span>Cache TTL Override (s)</span><input id="sd-ca-ttl" type="number" min="0" value="${draft.cache?.override_ttl_secs ?? ""}" placeholder="Default (${defs.ingress.cache?.override_ttl_secs ?? 60}s)" /></label>
            <label><span>Stale-if-Error (s)</span><input id="sd-ca-stale" type="number" min="0" value="${draft.cache?.stale_if_error_secs ?? ""}" placeholder="Default (${defs.ingress.cache?.stale_if_error_secs ?? 300}s)" /></label>
          </div>
          <div class="tri-list" style="margin-top:8px;">
            ${renderTriSlider({ attrName: "data-sd-ca-tri", attrVal: "respect_cache_control", label: "Respect Cache-Control", val: draft.cache?.respect_cache_control ?? null, inherited: defs.ingress.cache?.respect_cache_control !== false })}
            ${renderTriSlider({ attrName: "data-sd-ca-tri", attrVal: "ignore_query_string", label: "Ignore Query String", val: draft.cache?.ignore_query_string ?? null, inherited: Boolean(defs.ingress.cache?.ignore_query_string) })}
          </div>
        </div>
        <div style="margin-top:14px;padding-top:12px;border-top:1px solid var(--border);">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
            <div>
              <div style="font-size:12px;font-weight:800;text-transform:uppercase;letter-spacing:.04em;">${esc(t("URL Path Rules"))}</div>
              <div class="muted-sm">${esc(t("Override rate limit, WAF, antibot, or cache for specific URL prefixes without creating extra services or templates."))}</div>
            </div>
            <button type="button" id="sd-add-path-rule" class="btn sm primary">+ ${esc(t("Add URL Rule"))}</button>
          </div>
          <div id="sd-path-rules-list" style="display:flex;flex-direction:column;gap:8px;"></div>
        </div>
        <div style="margin-top:12px;">
          <div class="muted-sm" style="margin-bottom:6px;font-weight:700;">${esc(t("Compiled Route Preview"))}</div>
          <div id="sd-route-preview" class="diff-list"></div>
        </div>
      </div>
    `;

    const drawer = openDrawer({
      title: isNew ? t("Create Service") : t("Edit Service: {name}", { name: existingName }),
      subtitle: "",
      bodyHtml,
      wide: true,
      footerHtml: `
        <button type="button" id="sd-cancel" class="btn sm ghost">${esc(t("Cancel"))}</button>
        <button type="button" id="sd-save" class="btn sm primary">${esc(t("Apply"))}</button>
      `,
      onClose: () => store.endLocalDraft("services:drawer"),
    });
    if (!drawer) return;

    function syncDynamicSections() {
      const targetIngs = resolveServiceTargetIngresses(store.spec, draft);
      const previewPaths = computeServicePaths(draft);
      const effTls = draft.egress.tls != null ? draft.egress.tls : defs.egress.tls;
      const effCache = draft.cache?.enabled ?? defs.ingress.cache?.enabled;
      const scopeMode = draft.ingress.mode || "all";

      patchText(el("drawer-subtitle"), `${targetIngs.length} Ingress → ${draft.egress.node || "?"} (${draft.egress.backend || "?"})`);
      patchClass(el("drawer-subtitle"), "hidden", false);
      patchText(el("sd-ingress-badge"), `${targetIngs.length} Ingress`);
      patchClass(el("sd-tls-skip-wrap"), "hidden", !effTls);
      patchClass(el("sd-cache-extra"), "hidden", !effCache);

      // Ingress chips
      const chipsWrap = el("sd-ingress-chips");
      patchClass(chipsWrap, "hidden", scopeMode === "all");
      if (scopeMode !== "all" && chipsWrap) {
        const chipsHtml = allIngress
          .map((ig) => {
            const sel = (draft.ingress.nodes || []).includes(ig);
            return `<button type="button" class="acl-chip ${sel ? "active" : ""}" data-sd-ing-chip="${esc(ig)}">${esc(ig)}</button>`;
          })
          .join("");
        chipsWrap.innerHTML = chipsHtml || '<span class="muted-sm">No Ingress hosts found</span>';
        chipsWrap.querySelectorAll("[data-sd-ing-chip]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const ig = btn.dataset.sdIngChip;
            const idx = draft.ingress.nodes.indexOf(ig);
            if (idx >= 0) draft.ingress.nodes.splice(idx, 1);
            else draft.ingress.nodes.push(ig);
            syncDynamicSections();
          });
        });
      }

      // Per-ingress overrides
      const ovWrap = el("sd-overrides-wrap");
      if (ovWrap) {
        const ovSig = targetIngs.join(",");
        if (ovWrap.dataset.sig !== ovSig) {
          ovWrap.dataset.sig = ovSig;
          if (!targetIngs.length) {
            ovWrap.innerHTML = "";
          } else {
            const overridesHtml = targetIngs
              .map((ig) => {
                const ov = draft.ingress.overrides?.[ig] || {};
                const igSpec = store.spec.nodes?.[ig]?.ingress || {};
                const igBuckets = [...new Set([...bucketNames, ...Object.keys(igSpec.rate_limit_buckets || {})])].sort();
                const igAntibots = [...new Set([...antibotNames, ...Object.keys(igSpec.antibot_sets || {})])].sort();
                const igWafs = [...new Set([...wafNames, ...Object.keys(igSpec.waf_sets || {})])].sort();
                const hasOv = Boolean(
                  ov.bucket || ov.antibot || ov.waf || (ov.source_cidrs && ov.source_cidrs.length) || ov.intercept_errors != null || ov.js_fp_beacon != null
                );
                return `
                  <details class="subcard" ${hasOv ? "open" : ""}>
                    <summary style="cursor:pointer;font-weight:600;font-size:12.5px;">
                      <code>${esc(ig)}</code> ${hasOv ? `<span class="pill warn">Overridden</span>` : `<span class="muted-sm">(inherits service defaults)</span>`}
                    </summary>
                    <div class="inspector-row" style="margin-top:8px;">
                      <label><span>Bucket Override</span>
                        <select data-sd-ov-set="bucket" data-ig="${esc(ig)}">
                          <option value="">(Inherit)</option>
                          ${igBuckets.map((k) => `<option value="${esc(k)}" ${ov.bucket === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                        </select>
                      </label>
                      <label><span>Antibot Override</span>
                        <select data-sd-ov-set="antibot" data-ig="${esc(ig)}">
                          <option value="">(Inherit)</option>
                          ${igAntibots.map((k) => `<option value="${esc(k)}" ${ov.antibot === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                        </select>
                      </label>
                      <label><span>WAF Override</span>
                        <select data-sd-ov-set="waf" data-ig="${esc(ig)}">
                          <option value="">(Inherit)</option>
                          ${igWafs.map((k) => `<option value="${esc(k)}" ${ov.waf === k ? "selected" : ""}>${esc(k)}</option>`).join("")}
                        </select>
                      </label>
                    </div>
                    <div class="inspector-row" style="margin-top:6px;">
                      <label><span>Source CIDRs Override</span>
                        <input data-sd-ov-cidrs="${esc(ig)}" value="${esc((ov.source_cidrs || []).join(", "))}" placeholder="203.0.113.0/24" />
                      </label>
                    </div>
                  </details>`;
              })
              .join("");
            ovWrap.innerHTML = `<details><summary class="muted-sm" style="cursor:pointer;font-weight:600;">${esc(t("Per-Ingress Overrides (optional)"))}</summary><div style="display:flex;flex-direction:column;gap:8px;margin-top:8px;">${overridesHtml}</div></details>`;
            ovWrap.querySelectorAll("[data-sd-ov-set]").forEach((sel) => {
              sel.addEventListener("change", () => { ensureOv(sel.dataset.ig)[sel.dataset.sdOvSet] = sel.value || null; });
            });
            ovWrap.querySelectorAll("[data-sd-ov-cidrs]").forEach((inp) => {
              inp.addEventListener("input", () => {
                ensureOv(inp.dataset.sdOvCidrs).source_cidrs = inp.value.split(",").map((s) => s.trim()).filter(Boolean);
              });
            });
          }
        }
      }

      // Route preview
      const previewEl = el("sd-route-preview");
      if (previewEl) {
        const routePreviewHtml = previewPaths
          .map((p) => {
            if (!p.hops) {
              return `<div class="diff-row"><code>${esc(p.ingress)}</code><span class="pill err">${esc(t("Unreachable (no mesh link path)"))}</span></div>`;
            }
            const chain =
              p.mode === "local"
                ? `<span class="pill ok">${esc(t("Local (co-located Ingress & Egress)"))}</span>`
                : `<div class="hop-chain">${p.hops.map((h) => `<span class="hop-node">${esc(h)}</span>`).join('<span class="hop-arrow">→</span>')}</div>`;
            return `
              <div class="diff-row" style="flex-direction:column;align-items:stretch;gap:6px;">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
                  <div><code>${esc(p.ingress)}</code> → <code>${esc(draft.egress.node)}</code></div>
                  ${chain}
                </div>
                ${
                  draft.routing.mode === "pinned" && p.mode !== "local"
                    ? `<input class="input-sm" data-sd-pin="${esc(p.ingress)}" value="${esc((draft.routing.pinned_paths[p.ingress] || p.hops).join(", "))}" placeholder="${esc(p.hops.join(", "))}" />`
                    : ""
                }
              </div>`;
          })
          .join("");
        previewEl.innerHTML = routePreviewHtml || '<div class="muted-sm">Select an Egress host and at least one Ingress host.</div>';
        previewEl.querySelectorAll("[data-sd-pin]").forEach((inp) => {
          inp.addEventListener("input", () => {
            draft.routing.pinned_paths[inp.dataset.sdPin] = inp.value.split(",").map((s) => s.trim()).filter(Boolean);
          });
        });
      }
    }

    el("sd-name")?.addEventListener("input", (ev) => { workingName = ev.target.value.trim(); });
    el("sd-prefix")?.addEventListener("input", (ev) => { draft.url_prefix = ev.target.value.trim() || null; });
    el("sd-hosts")?.addEventListener("input", (ev) => {
      draft.hosts = ev.target.value.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
    });
    el("sd-sni")?.addEventListener("input", (ev) => { draft.sni = ev.target.value.trim() || null; });
    el("sd-cidrs")?.addEventListener("input", (ev) => {
      draft.source_cidrs = ev.target.value.split(",").map((s) => s.trim()).filter(Boolean);
    });
    el("sd-scope-mode")?.addEventListener("change", (ev) => {
      draft.ingress.mode = ev.target.value;
      syncDynamicSections();
    });
    el("sd-eg-node")?.addEventListener("change", (ev) => {
      draft.egress.node = ev.target.value;
      syncDynamicSections();
    });
    el("sd-eg-backend")?.addEventListener("input", (ev) => {
      draft.egress.backend = ev.target.value.trim();
      patchText(el("drawer-subtitle"), `${resolveServiceTargetIngresses(store.spec, draft).length} Ingress → ${draft.egress.node || "?"} (${draft.egress.backend || "?"})`);
    });
    el("sd-eg-proto")?.addEventListener("change", (ev) => {
      draft.egress.protocol = ev.target.value;
      el("sd-ppv2-wrap")?.classList.toggle("hidden", draft.egress.protocol !== "raw_tcp");
    });
    el("sd-eg-timeout")?.addEventListener("input", (ev) => { draft.egress.timeout_ms = parseNum(ev.target.value, 0, 0); });
    wireTriSliders(drawer.body, "data-sd-eg-tri", (f, val) => {
      draft.egress[f] = val;
      if (f === "tls") syncDynamicSections();
    });

    function syncInlineBoxes() {
      el("sd-inline-bucket-box")?.classList.toggle("hidden", !draft.inline_bucket);
      el("sd-inline-antibot-box")?.classList.toggle("hidden", !draft.inline_antibot);
      el("sd-inline-waf-box")?.classList.toggle("hidden", !draft.inline_waf);
      el("sd-inline-geo-box")?.classList.toggle("hidden", !draft.inline_geo);
    }
    el("sd-bucket")?.addEventListener("change", (ev) => {
      if (ev.target.value === "__inline__") {
        draft.bucket = null;
        draft.inline_bucket = draft.inline_bucket || { capacity: 60, refill_per_sec: 10, per_ip: true };
      } else {
        draft.inline_bucket = null;
        draft.bucket = ev.target.value || null;
      }
      syncInlineBoxes();
    });
    el("sd-ib-cap")?.addEventListener("input", (ev) => {
      if (draft.inline_bucket) draft.inline_bucket.capacity = parseNum(ev.target.value, 60, 1);
    });
    el("sd-ib-refill")?.addEventListener("input", (ev) => {
      if (draft.inline_bucket) draft.inline_bucket.refill_per_sec = Math.max(0.1, Number(ev.target.value) || 10);
    });

    el("sd-antibot")?.addEventListener("change", (ev) => {
      if (ev.target.value === "__inline__") {
        draft.antibot = null;
        draft.inline_antibot = draft.inline_antibot || { antibot: "challenge", pow_difficulty: 16 };
      } else {
        draft.inline_antibot = null;
        draft.antibot = ev.target.value || null;
      }
      syncInlineBoxes();
    });
    el("sd-ia-mode")?.addEventListener("change", (ev) => {
      if (draft.inline_antibot) draft.inline_antibot.antibot = ev.target.value;
    });
    el("sd-ia-pow")?.addEventListener("input", (ev) => {
      if (draft.inline_antibot) draft.inline_antibot.pow_difficulty = parseNum(ev.target.value, 16, 8, 24);
    });

    el("sd-waf")?.addEventListener("change", (ev) => {
      if (ev.target.value === "__inline__") {
        draft.waf = null;
        draft.inline_waf = draft.inline_waf || { mode: "block", crs_paranoia_level: 1, inspect_headers: true, inspect_body: true, exempt_paths: [] };
      } else {
        draft.inline_waf = null;
        draft.waf = ev.target.value || null;
      }
      syncInlineBoxes();
    });
    el("sd-iw-mode")?.addEventListener("change", (ev) => {
      if (draft.inline_waf) draft.inline_waf.mode = ev.target.value;
    });
    el("sd-iw-pl")?.addEventListener("change", (ev) => {
      if (draft.inline_waf) draft.inline_waf.crs_paranoia_level = parseNum(ev.target.value, 1, 1, 4);
    });
    el("sd-iw-exempt")?.addEventListener("input", (ev) => {
      if (draft.inline_waf) draft.inline_waf.exempt_paths = parseCsv(ev.target.value);
    });
    el("sd-geo")?.addEventListener("change", (ev) => {
      if (ev.target.value === "__inline__") {
        draft.geo = null;
        draft.inline_geo = draft.inline_geo || { enabled: true, allow_regions: [], deny_regions: [], deny_action: "block", default_action: "off", unknown_action: "off", rules: [] };
      } else {
        draft.inline_geo = null;
        draft.geo = ev.target.value || null;
      }
      syncInlineBoxes();
    });
    el("sd-ig-allow")?.addEventListener("input", (ev) => {
      if (draft.inline_geo) draft.inline_geo.allow_regions = parseCsv(ev.target.value).map((v) => v.toUpperCase());
    });
    el("sd-ig-deny")?.addEventListener("input", (ev) => {
      if (draft.inline_geo) draft.inline_geo.deny_regions = parseCsv(ev.target.value).map((v) => v.toUpperCase());
    });
    el("sd-ig-act")?.addEventListener("change", (ev) => {
      if (draft.inline_geo) draft.inline_geo.deny_action = ev.target.value;
    });

    function renderPathRules() {
      const box = el("sd-path-rules-list");
      if (!box) return;
      if (!draft.path_rules.length) {
        box.innerHTML = `<div class="muted-sm" style="padding:8px 10px;border:1px dashed var(--border);">No path-specific rules yet. All paths inherit the service-level settings above.</div>`;
        return;
      }
      box.innerHTML = draft.path_rules.map((pr, idx) => {
        const wafMode = pr.inline_waf ? pr.inline_waf.mode : (pr.waf ? `tpl:${pr.waf}` : "");
        const abMode = pr.inline_antibot ? pr.inline_antibot.antibot : (pr.antibot ? `tpl:${pr.antibot}` : "");
        const capVal = pr.inline_bucket ? pr.inline_bucket.capacity : "";
        const refVal = pr.inline_bucket ? pr.inline_bucket.refill_per_sec : "";
        return `
          <div class="pr-card" data-pr-idx="${idx}" style="padding:10px;border:1px solid var(--border);background:var(--surface-2);">
            <div style="display:flex;gap:8px;align-items:flex-end;margin-bottom:8px;">
              <label style="flex:1;"><span>URL Prefix</span>
                <input type="text" data-pr-prefix="${idx}" placeholder="/api/login" value="${esc(pr.url_prefix || "")}" />
              </label>
              <button type="button" class="btn sm danger" data-pr-del="${idx}">Remove</button>
            </div>
            <div class="inspector-row">
              <label><span>WAF Override</span>
                <select data-pr-waf="${idx}">
                  <option value="" ${wafMode === "" ? "selected" : ""}>(Inherit service)</option>
                  <option value="off" ${wafMode === "off" ? "selected" : ""}>Inline: off</option>
                  <option value="monitor" ${wafMode === "monitor" ? "selected" : ""}>Inline: monitor</option>
                  <option value="block" ${wafMode === "block" ? "selected" : ""}>Inline: block</option>
                  <option value="evilpot" ${wafMode === "evilpot" ? "selected" : ""}>Inline: evilpot</option>
                  ${wafNames.map((w) => `<option value="tpl:${esc(w)}" ${wafMode === `tpl:${w}` ? "selected" : ""}>Template: ${esc(w)}</option>`).join("")}
                </select>
              </label>
              <label><span>Antibot Override</span>
                <select data-pr-ab="${idx}">
                  <option value="" ${abMode === "" ? "selected" : ""}>(Inherit service)</option>
                  <option value="off" ${abMode === "off" ? "selected" : ""}>Inline: off</option>
                  <option value="silent" ${abMode === "silent" ? "selected" : ""}>Inline: silent</option>
                  <option value="challenge" ${abMode === "challenge" ? "selected" : ""}>Inline: challenge</option>
                  <option value="always" ${abMode === "always" ? "selected" : ""}>Inline: always (Under Attack)</option>
                  ${antibotNames.map((a) => `<option value="tpl:${esc(a)}" ${abMode === `tpl:${a}` ? "selected" : ""}>Template: ${esc(a)}</option>`).join("")}
                </select>
              </label>
            </div>
            <div class="inspector-row" style="margin-top:8px;">
              <label><span>Inline Burst Cap (empty = inherit)</span>
                <input type="number" min="1" data-pr-cap="${idx}" placeholder="e.g. 20" value="${capVal}" />
              </label>
              <label><span>Inline Refill / sec</span>
                <input type="number" min="0.1" step="0.5" data-pr-ref="${idx}" placeholder="e.g. 2" value="${refVal}" />
              </label>
            </div>
          </div>`;
      }).join("");

      box.querySelectorAll("[data-pr-del]").forEach((btn) => {
        btn.addEventListener("click", () => {
          draft.path_rules.splice(Number(btn.dataset.prDel), 1);
          renderPathRules();
        });
      });
      box.querySelectorAll("[data-pr-prefix]").forEach((inp) => {
        inp.addEventListener("input", () => {
          draft.path_rules[Number(inp.dataset.prPrefix)].url_prefix = inp.value.trim();
        });
      });
      box.querySelectorAll("[data-pr-waf]").forEach((sel) => {
        sel.addEventListener("change", () => {
          const pr = draft.path_rules[Number(sel.dataset.prWaf)];
          const v = sel.value;
          if (!v) { pr.waf = null; pr.inline_waf = null; }
          else if (v.startsWith("tpl:")) { pr.waf = v.slice(4); pr.inline_waf = null; }
          else { pr.waf = null; pr.inline_waf = { mode: v, crs_paranoia_level: 1, inspect_headers: true, inspect_body: true, exempt_paths: [] }; }
        });
      });
      box.querySelectorAll("[data-pr-ab]").forEach((sel) => {
        sel.addEventListener("change", () => {
          const pr = draft.path_rules[Number(sel.dataset.prAb)];
          const v = sel.value;
          if (!v) { pr.antibot = null; pr.inline_antibot = null; }
          else if (v.startsWith("tpl:")) { pr.antibot = v.slice(4); pr.inline_antibot = null; }
          else { pr.antibot = null; pr.inline_antibot = { antibot: v, pow_difficulty: 16 }; }
        });
      });
      box.querySelectorAll("[data-pr-cap], [data-pr-ref]").forEach((inp) => {
        inp.addEventListener("input", () => {
          const idx = Number(inp.dataset.prCap ?? inp.dataset.prRef);
          const card = box.querySelector(`.pr-card[data-pr-idx="${idx}"]`);
          const cRaw = card.querySelector(`[data-pr-cap="${idx}"]`).value.trim();
          const rRaw = card.querySelector(`[data-pr-ref="${idx}"]`).value.trim();
          const pr = draft.path_rules[idx];
          if (!cRaw && !rRaw) {
            pr.inline_bucket = null;
          } else {
            pr.bucket = null;
            pr.inline_bucket = {
              capacity: parseNum(cRaw, 20, 1),
              refill_per_sec: Math.max(0.1, Number(rRaw) || 2),
              per_ip: true,
            };
          }
        });
      });
    }
    el("sd-add-path-rule")?.addEventListener("click", () => {
      draft.path_rules.push({ url_prefix: "/api/", bucket: null, antibot: null, waf: null, inline_bucket: null, inline_antibot: null, inline_waf: null, source_cidrs: [] });
      renderPathRules();
    });
    renderPathRules();
    el("sd-qos")?.addEventListener("change", (ev) => { draft.qos = ev.target.value || "normal"; });
    el("sd-route-mode")?.addEventListener("change", (ev) => {
      draft.routing.mode = ev.target.value;
      syncDynamicSections();
    });
    wireBinSliders(drawer.body, "data-sd-bin", (f, val) => { draft[f] = val; });
    wireTriSliders(drawer.body, "data-sd-tri", (f, val) => { draft[f] = val; });
    wireTriSliders(drawer.body, "data-sd-ca-tri", (f, val) => {
      ensureDraftCache()[f] = val;
      if (f === "enabled") syncDynamicSections();
    });
    el("sd-ca-ttl")?.addEventListener("input", (ev) => {
      ensureDraftCache().override_ttl_secs = ev.target.value.trim() ? parseNum(ev.target.value, 60, 0) : null;
    });
    el("sd-ca-stale")?.addEventListener("input", (ev) => {
      ensureDraftCache().stale_if_error_secs = ev.target.value.trim() ? parseNum(ev.target.value, 300, 0) : null;
    });

    el("sd-cancel")?.addEventListener("click", closeDrawer);
    el("sd-save")?.addEventListener("click", () => {
      if (!workingName || isReservedKey(workingName) || !/^[A-Za-z0-9._@-]+$/.test(workingName)) {
        showToast("Invalid service tag", true);
        return;
      }
      if (!draft.hosts.length && draft.egress.protocol !== "raw_tcp") {
        showToast("Enter at least one Host (e.g. app.example.com or *)", true);
        return;
      }
      if (!draft.egress.node || !draft.egress.backend) {
        showToast("Select an Egress host and enter backend address", true);
        return;
      }
      if ((isNew || workingName !== existingName) && store.spec.services[workingName]) {
        showToast(`Service '${workingName}' already exists`, true);
        return;
      }
      for (const [k, ov] of Object.entries(draft.ingress.overrides)) {
        if (!ov.bucket && !ov.antibot && !ov.waf && !ov.qos && !ov.cache && !(ov.source_cidrs || []).length && ov.intercept_errors == null && ov.js_fp_beacon == null) {
          delete draft.ingress.overrides[k];
        }
      }
      store.mutate((s) => {
        if (!isNew && existingName !== workingName) delete s.services[existingName];
        s.services[workingName] = draft;
      });
      closeDrawer();
      update("mutate");
      showToast(isNew ? `Created service '${workingName}' in draft` : `Updated service '${workingName}'`);
    });

    syncDynamicSections();
  }

  async function refresh() {
    if (!store.loaded) await store.loadTopology(false);
    update("live");
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount() {},
    openServiceDrawer,
  };
}
