// Security View — Non-Destructive Buckets, Antibot & GeoIP, OWASP CRS WAF, Threat Intel, Bans, GeoIP DB, Pages
import { formatDateTime } from "../charts.js";
import { t } from "../i18n.js";
import {
  defaultAbuseIpDbConfig,
  defaultAntibotProfile,
  defaultAutoBanConfig,
  defaultEvilpotConfig,
  defaultGeoIpConfig,
  defaultGeoPolicyConfig,
  defaultTopologyDefaults,
  defaultWafConfig,
  GEO_RULE_ACTIONS,
  isReservedKey,
  normalizeCrsUpdateConfig,
  WAF_CATEGORIES,
} from "../store.js";
import {
  createViewShell,
  debounce,
  el,
  esc,
  openDrawer,
  openModal,
  parseNum,
  patchAttr,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  renderBinSlider,
  renderEmptyState,
  renderKpiCard,
  renderTriSlider,
  showToast,
  syncInputValue,
  wireBinSliders,
  wireTriSliders,
} from "../ui.js";

// Literal t() calls (instead of `t(\`waf.cat.${c}\`)`) so `pnpm i18n:extract` can see them.
function wafCategoryLabel(cat) {
  switch (cat) {
    case "sql-injection": return t("SQLi");
    case "xss": return t("XSS");
    case "path-traversal": return t("Path Traversal");
    case "command-injection": return t("Cmd Injection");
    case "nosql-injection": return t("NoSQLi");
    case "ssrf": return t("SSRF");
    case "ssti": return t("SSTI / Code");
    case "xxe": return t("XXE / XML");
    case "ldap-injection": return t("LDAPi");
    case "crlf-injection": return t("CRLF");
    case "deserialization": return t("JNDI / Deser");
    case "buffer-overflow": return t("Overflow");
    case "scanner": return t("Scanner / CMS Probes");
    default: return cat;
  }
}

const QUICK_GEO_TOKENS = [
  "CN",
  "HK",
  "TW",
  "JP",
  "SG",
  "US",
  "GB",
  "DE",
  "FR",
  "RU",
  "BR",
  "IN",
  "CONTINENT:AS",
  "CONTINENT:EU",
  "CONTINENT:NA",
  "CONTINENT:SA",
  "CONTINENT:AF",
  "CONTINENT:OC",
];

const SUB_TABS = ["buckets", "antibot", "geoblock", "waf", "intel", "exempt", "bans", "geoip", "pages"];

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

function syncTriSliderUI(container, attrName, attrVal, val) {
  const group = container?.querySelector(`.tri-slider[${attrName}="${attrVal}"]`);
  if (!group) return;
  const cur = val === true ? "on" : val === false ? "off" : "default";
  group.querySelectorAll(".tri-opt").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.triVal === cur);
  });
}

function syncBinSliderUI(container, attrName, attrVal, val) {
  const group = container?.querySelector(`.bin-slider[${attrName}="${attrVal}"]`);
  if (!group) return;
  const cur = Boolean(val) ? "on" : "off";
  group.querySelectorAll(".bin-opt").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.binVal === cur);
  });
}

export function createSecurityView({ api, store }) {
  let subTab = "buckets"; // buckets | antibot | waf | intel | exempt | bans | geoip | pages
  let setScope = "cluster"; // "cluster" | <ingress-node-tag>
  let previewMode = "error"; // error | challenge

  let wafRulesData = null;
  let wafRulesLoading = false;
  let wafSyncing = false;
  let wafSearch = "";
  let wafPlFilter = "all"; // all | 1 | 2 | 3 | 4
  let wafStatusFilter = "all"; // all | on | off

  let geoipData = null;
  let geoipLoading = false;
  let geoipSyncing = false;
  let geoLookupIp = "";
  let geoLookupNode = "all";
  let geoLookupResult = null;
  let geoQuickTargetBySet = {}; // scope:setName -> "deny" | "allow"
  let geoPanelOpenBySet = {}; // scope:setName -> boolean

  let abuseTestIp = "118.25.6.39";
  let abuseTestResult = null;
  let abuseTesting = false;

  let bansData = null;
  let bansLoading = false;
  let bansBusy = false;
  let bansStatus = "all"; // all | active | expired | unbanned
  let bansQuery = "";
  let banForm = { kind: "ip", target: "", reason: "", ttl_hours: 24, node_tag: "" };

  const debouncedWafFilter = debounce(() => updateWafRulesTable(), 120);
  const debouncedBanSearch = debounce(() => loadBans(), 280);

  /* ==================== HELPERS ==================== */

  function syncBanDraftFlag() {
    if (banForm.target.trim() || banForm.reason.trim()) {
      store.beginLocalDraft("sec:manual-ban");
    } else {
      store.endLocalDraft("sec:manual-ban");
    }
  }

  function syncGeoLookupDraftFlag() {
    if (geoLookupIp.trim()) {
      store.beginLocalDraft("sec:geoip-lookup");
    } else {
      store.endLocalDraft("sec:geoip-lookup");
    }
  }

  function ingressNodes() {
    return Object.entries(store.spec.nodes || {})
      .filter(([, n]) => n.roles?.ingress)
      .sort(([a], [b]) => a.localeCompare(b));
  }

  function validateScope() {
    if (setScope !== "cluster") {
      const n = store.spec.nodes?.[setScope];
      if (!n || !n.roles?.ingress) setScope = "cluster";
    }
  }

  function getSetConfig(kind) {
    validateScope();
    const mapKey = kind === "bucket" ? "rate_limit_buckets" : kind === "antibot" ? "antibot_sets" : kind === "geo" ? "geo_sets" : "waf_sets";
    const tplKey = kind === "bucket" ? "bucket_templates" : kind === "antibot" ? "antibot_templates" : kind === "geo" ? "geo_templates" : "waf_templates";
    const defField = kind === "bucket" ? "default_bucket" : kind === "antibot" ? "default_antibot" : kind === "geo" ? "default_geo" : "default_waf";
    const isNodeScope = setScope !== "cluster";

    const getMap = (spec) => {
      if (!isNodeScope) {
        if (!spec[tplKey]) spec[tplKey] = {};
        return spec[tplKey];
      }
      const ig = spec.nodes?.[setScope]?.ingress;
      if (!ig) return {};
      if (!ig[mapKey]) ig[mapKey] = {};
      return ig[mapKey];
    };

    return { mapKey, tplKey, defField, isNodeScope, getMap };
  }

  function listKeysForNode(kind, nodeTag = null) {
    const tplKey = kind === "bucket" ? "bucket_templates" : kind === "antibot" ? "antibot_templates" : kind === "geo" ? "geo_templates" : "waf_templates";
    const mapKey = kind === "bucket" ? "rate_limit_buckets" : kind === "antibot" ? "antibot_sets" : kind === "geo" ? "geo_sets" : "waf_sets";
    const clusterKeys = Object.keys(store.spec[tplKey] || {});
    if (!nodeTag) return clusterKeys.sort();
    const nodeKeys = Object.keys(store.spec.nodes?.[nodeTag]?.ingress?.[mapKey] || {});
    return [...new Set([...clusterKeys, ...nodeKeys])].sort();
  }

  function countSetUsage(kind) {
    const field = kind;
    const defField = `default_${kind}`;
    const counts = {};
    const clusterDef = store.spec.defaults?.ingress?.[defField];

    for (const svc of Object.values(store.spec.services || {})) {
      if (svc.enabled === false) continue;
      if (svc[field]) counts[svc[field]] = (counts[svc[field]] || 0) + 1;
      for (const ov of Object.values(svc.ingress?.overrides || {})) {
        if (ov?.[field]) counts[ov[field]] = (counts[ov[field]] || 0) + 1;
      }
    }
    if (clusterDef) counts[clusterDef] = (counts[clusterDef] || 0) + 1;
    for (const [, n] of ingressNodes()) {
      const nd = n.ingress?.[defField];
      if (nd) counts[nd] = (counts[nd] || 0) + 1;
      for (const r of n.ingress?.rules || []) {
        if (r[field]) counts[r[field]] = (counts[r[field]] || 0) + 1;
      }
    }
    return counts;
  }

  function isValidSetName(name) {
    return typeof name === "string" && /^[A-Za-z0-9._-]{1,64}$/.test(name) && !isReservedKey(name);
  }

  function renameSetReferences(s, kind, oldN, newN) {
    const defField = `default_${kind}`;
    if (s.defaults?.ingress?.[defField] === oldN) s.defaults.ingress[defField] = newN;
    for (const svc of Object.values(s.services || {})) {
      if (svc[kind] === oldN) svc[kind] = newN;
      for (const ov of Object.values(svc.ingress?.overrides || {})) {
        if (ov?.[kind] === oldN) ov[kind] = newN;
      }
    }
    for (const n of Object.values(s.nodes || {})) {
      if (!n.ingress) continue;
      if (n.ingress[defField] === oldN) n.ingress[defField] = newN;
      for (const r of n.ingress.rules || []) {
        if (r[kind] === oldN) r[kind] = newN;
      }
    }
  }

  function tryRenameSet(inp, cfg, kind, oldN) {
    const newN = inp.value.trim();
    const cur = cfg.getMap(store.spec);
    if (!newN || newN === oldN) {
      inp.value = oldN;
      return;
    }
    if (!isValidSetName(newN)) {
      inp.value = oldN;
      showToast(t("Invalid name (use 1-64 letters, digits, ., _, -)"), true);
      return;
    }
    if (cur[newN]) {
      inp.value = oldN;
      return;
    }
    store.mutate((s) => {
      const m = cfg.getMap(s);
      m[newN] = m[oldN];
      delete m[oldN];
      renameSetReferences(s, kind, oldN, newN);
    });
    update("mutate");
  }

  /* ==================== SHARED SCOPE CARD ==================== */

  function renderScopeCardHtml(kind, titleKey) {
    return `
      <div class="panel" style="padding:12px 14px;">
        <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;">
          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
            <label class="filter-inline">
              <span>${esc(t("Cluster Default"))}</span>
              <select id="sec-def-cluster-${kind}" class="select-sm"></select>
            </label>
            <span class="muted-sm">${esc(t("You can also configure inline or per-URL rules directly inside any Service."))}</span>
          </div>
          <label class="filter-inline">
            <span>${esc(t("Edit Scope"))}</span>
            <select id="sec-scope-${kind}" class="select-sm"></select>
          </label>
        </div>
        <details class="ef-advanced" style="margin-top:10px;">
          <summary>${esc(t(titleKey))} (${esc(t("Per-Ingress Overrides"))})</summary>
          <div class="ef-advanced-body">
            <div id="sec-node-defs-${kind}" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px;"></div>
          </div>
        </details>
      </div>`;
  }

  function wireScopeCard(kind) {
    const defField = `default_${kind}`;
    el(`sec-scope-${kind}`)?.addEventListener("change", (ev) => {
      setScope = ev.target.value || "cluster";
      update("scope");
    });
    el(`sec-def-cluster-${kind}`)?.addEventListener("change", (ev) => {
      store.mutate((s) => {
        if (!s.defaults) s.defaults = defaultTopologyDefaults();
        if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
        s.defaults.ingress[defField] = ev.target.value || null;
      });
      update("mutate");
    });
  }

  function updateScopeCard(kind) {
    validateScope();
    const ingNodes = ingressNodes();
    const defField = `default_${kind}`;
    const mapKey = kind === "bucket" ? "rate_limit_buckets" : kind === "antibot" ? "antibot_sets" : kind === "geo" ? "geo_sets" : "waf_sets";
    const clusterOpts = listKeysForNode(kind, null);
    const clusterDef = store.spec.defaults?.ingress?.[defField] || "";

    const scopeOptions = [
      ["cluster", t("Cluster Templates")],
      ...ingNodes.map(([tag, n]) => [tag, `${tag} (${Object.keys(n.ingress?.[mapKey] || {}).length})`]),
    ];
    syncSelectOptions(el(`sec-scope-${kind}`), scopeOptions, setScope);

    const clusterDefOptions = [
      ["", t("(none)")],
      ...clusterOpts.map((k) => [k, k]),
    ];
    syncSelectOptions(el(`sec-def-cluster-${kind}`), clusterDefOptions, clusterDef);

    const grid = el(`sec-node-defs-${kind}`);
    if (!grid) return;
    reconcileList(grid, ingNodes, {
      getKey: ([tag]) => tag,
      emptyHtml: `<div class="muted-sm">${esc(t("No Ingress nodes defined yet."))}</div>`,
      create: ([tag]) => {
        const lbl = document.createElement("label");
        lbl.style.cssText = "background:var(--bg-subtle);border:1px solid var(--border);border-radius:var(--r-md);padding:10px 12px;";
        lbl.innerHTML = `
          <span style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <code data-nd-tag></code>
            <span data-nd-badge class="muted-sm"></span>
          </span>
          <select data-nd-sel></select>`;
        const sel = lbl.querySelector("[data-nd-sel]");
        sel.addEventListener("change", () => {
          store.mutate((s) => {
            if (s.nodes?.[tag]?.ingress) s.nodes[tag].ingress[defField] = sel.value || null;
          }, false);
        });
        return lbl;
      },
      update: (lbl, [tag, n]) => {
        patchText(lbl.querySelector("[data-nd-tag]"), tag);
        const localCnt = Object.keys(n.ingress?.[mapKey] || {}).length;
        const badge = lbl.querySelector("[data-nd-badge]");
        if (badge) {
          badge.className = localCnt ? "pill info" : "muted-sm";
          patchText(badge, localCnt ? `${localCnt} local` : "cluster");
        }
        const opts = [
          ["", `(${t("Inherit Cluster")}: ${clusterDef || t("(none)")})`],
          ...listKeysForNode(kind, tag).map((k) => [k, k]),
        ];
        syncSelectOptions(lbl.querySelector("[data-nd-sel]"), opts, n.ingress?.[defField] || "");
      },
    });
  }

  /* ==================== SUB-TAB: BUCKETS ==================== */

  function mountBucketsShell(body) {
    createViewShell(body, {
      key: "buckets",
      html: `
        <div class="defaults-workspace">
          ${renderScopeCardHtml("bucket", "Per-Ingress Bucket Set Assignment")}
          <div id="sec-buckets-grid" class="tpl-card-grid"></div>
        </div>`,
      onMount: () => {
        wireScopeCard("bucket");
      },
    });
  }

  function updateBucketsSubTab() {
    updateScopeCard("bucket");
    const grid = el("sec-buckets-grid");
    if (!grid) return;

    const cfg = getSetConfig("bucket");
    const bucketMap = cfg.getMap(store.spec);
    const bucketKeys = Object.keys(bucketMap).sort();
    const usage = countSetUsage("bucket");

    reconcileList(grid, bucketKeys, {
      getKey: (bName) => `${setScope}:${bName}`,
      emptyHtml: `<div style="grid-column:1/-1;">${renderEmptyState({
        title: t("No rate-limit bucket sets in this scope yet."),
      })}</div>`,
      create: (bName) => {
        const card = document.createElement("div");
        card.className = "subcard";
        card.innerHTML = `
          <div class="subcard-head">
            <div style="display:flex;gap:8px;align-items:center;flex:1;flex-wrap:wrap;min-width:0;">
              <input class="inline-name" data-bk-rename value="${esc(bName)}" />
              <span class="pill" data-bk-used></span>
            </div>
            <button type="button" class="btn sm danger" data-bk-del>${esc(t("Remove"))}</button>
          </div>
          <div class="inspector-row">
            <label><span>Burst Capacity (tokens)</span><input type="number" min="1" data-bk-cap /></label>
            <label><span>Refill Rate (req/sec)</span><input type="number" step="0.5" min="0.1" data-bk-refill /></label>
          </div>
          ${renderTriSlider({ attrName: "data-bk-tri", attrVal: "per_ip", label: "Per-IP Bucket Isolation", val: null, inherited: true })}`;

        const renameInp = card.querySelector("[data-bk-rename]");
        renameInp.addEventListener("change", () => tryRenameSet(renameInp, getSetConfig("bucket"), "bucket", bName));

        card.querySelector("[data-bk-del]").addEventListener("click", () => {
          store.mutate((s) => {
            delete getSetConfig("bucket").getMap(s)[bName];
            renameSetReferences(s, "bucket", bName, null);
          });
          update("mutate");
        });

        card.querySelector("[data-bk-cap]").addEventListener("input", (ev) => {
          store.mutate((s) => {
            const m = getSetConfig("bucket").getMap(s);
            if (m[bName]) m[bName].capacity = parseNum(ev.target.value, 60, 1);
          }, false);
        });

        card.querySelector("[data-bk-refill]").addEventListener("input", (ev) => {
          store.mutate((s) => {
            const m = getSetConfig("bucket").getMap(s);
            if (m[bName]) m[bName].refill_per_sec = parseNum(ev.target.value, 10, 0.1);
          }, false);
        });

        wireTriSliders(card, "data-bk-tri", (field, val) => {
          store.mutate((s) => {
            const m = getSetConfig("bucket").getMap(s);
            if (m[bName]) m[bName][field] = val;
          }, false);
        });

        return card;
      },
      update: (card, bName) => {
        const b = bucketMap[bName];
        if (!b) return;
        const used = usage[bName] || 0;
        syncInputValue(card.querySelector("[data-bk-rename]"), bName);
        const usedEl = card.querySelector("[data-bk-used]");
        if (usedEl) {
          usedEl.className = `pill ${used > 0 ? "ok" : ""}`;
          patchText(usedEl, `Used: ${used}`);
        }
        syncInputValue(card.querySelector("[data-bk-cap]"), b.capacity ?? 60);
        syncInputValue(card.querySelector("[data-bk-refill]"), b.refill_per_sec ?? 10);
        syncTriSliderUI(card, "data-bk-tri", "per_ip", b.per_ip);
      },
    });
  }

  /* ==================== SUB-TAB: ANTIBOT & GEO ==================== */

  function mountAntibotShell(body) {
    createViewShell(body, {
      key: "antibot",
      html: `
        <div class="defaults-workspace">
          ${renderScopeCardHtml("antibot", "Per-Ingress Antibot Set Assignment")}
          <div id="sec-antibot-grid" class="tpl-card-grid"></div>
        </div>`,
      onMount: () => {
        wireScopeCard("antibot");
      },
    });
  }

  function createAntibotCard(abName, gDefs) {
    const card = document.createElement("div");
    card.className = "subcard";

    const ensureGeo = (s) => {
      const ab = getSetConfig("antibot").getMap(s)[abName];
      if (!ab) return null;
      if (!ab.geo) ab.geo = defaultGeoPolicyConfig();
      return ab.geo;
    };

    card.innerHTML = `
      <div class="subcard-head">
        <div style="display:flex;gap:8px;align-items:center;flex:1;flex-wrap:wrap;min-width:0;">
          <input class="inline-name" data-ab-rename value="${esc(abName)}" />
          <span class="pill" data-ab-used></span>
          <span class="pill" data-ab-mode-pill></span>
          <span class="pill info hidden" data-ab-geo-pill>GeoIP</span>
        </div>
        <div class="btn-row">
          <button type="button" class="btn sm" data-ab-ua></button>
          <button type="button" class="btn sm danger" data-ab-del>${esc(t("Remove"))}</button>
        </div>
      </div>
      <div class="inspector-row">
        <label><span>Antibot Mode</span>
          <select data-ab-mode>
            <option value="off">off</option>
            <option value="silent">silent</option>
            <option value="challenge">challenge</option>
            <option value="always">always (Under Attack)</option>
          </select>
        </label>
        <label><span>JS FP TTL (s, optional)</span><input type="number" min="30" data-ab-optnum="js_fp_ttl_secs" /></label>
      </div>
      <div class="inspector-row">
        <label><span>Challenge Score</span><input type="number" min="0" max="100" data-ab-num="challenge_threshold" /></label>
        <label><span>Reject Score</span><input type="number" min="0" max="100" data-ab-num="reject_threshold" /></label>
        <label><span>PoW Bits</span><input type="number" min="4" max="28" data-ab-num="pow_difficulty" /></label>
        <label><span>Clearance TTL (s)</span><input type="number" min="10" data-ab-num="clearance_ttl_secs" /></label>
      </div>
      <div class="inspector-row">
        <label><span>Allow CIDRs (CSV)</span><input data-ab-csv="allow_cidrs" placeholder="10.0.0.0/8" /></label>
        <label><span>Deny CIDRs (CSV)</span><input data-ab-csv="deny_cidrs" placeholder="198.51.100.0/24" /></label>
      </div>
      <label><span>API Bypass Headers (one per line: <code>X-Api-Key: secret</code>)</span>
        <textarea rows="2" data-ab-lines placeholder="X-Api-Key: secret"></textarea>
      </label>
      <div class="tri-list">
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "bind_ua", label: "Bind User-Agent", val: null, inherited: gDefs.bind_ua })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "bind_ip_prefix", label: "Bind Client IP", val: null, inherited: gDefs.bind_ip_prefix })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "block_bots", label: "Block Known Bots", val: null, inherited: gDefs.block_bots })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "browser_only", label: "Browser-Only Strict Mode", val: null, inherited: gDefs.browser_only })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "block_headless", label: "Block Headless Browsers", val: null, inherited: gDefs.block_headless })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "require_client_fp", label: "Require Verified JS FP", val: null, inherited: gDefs.require_client_fp })}
        ${renderTriSlider({ attrName: "data-ab-tri", attrVal: "js_fp_beacon", label: "Passive JS FP Beacon", val: null, inherited: gDefs.js_fp_beacon })}
      </div>

`;

    // Wire events once per card
    const renameInp = card.querySelector("[data-ab-rename]");
    renameInp.addEventListener("change", () => tryRenameSet(renameInp, getSetConfig("antibot"), "antibot", abName));

    card.querySelector("[data-ab-ua]").addEventListener("click", () => {
      store.mutate((s) => {
        const ab = getSetConfig("antibot").getMap(s)[abName];
        if (ab) ab.antibot = ab.antibot === "always" ? "challenge" : "always";
      });
      update("mutate");
    });

    card.querySelector("[data-ab-del]").addEventListener("click", () => {
      store.mutate((s) => {
        delete getSetConfig("antibot").getMap(s)[abName];
        renameSetReferences(s, "antibot", abName, null);
      });
      update("mutate");
    });

    card.querySelector("[data-ab-mode]").addEventListener("change", (ev) => {
      store.mutate((s) => {
        const ab = getSetConfig("antibot").getMap(s)[abName];
        if (ab) ab.antibot = ev.target.value;
      });
      update("mutate");
    });

    card.querySelectorAll("[data-ab-num]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          const ab = getSetConfig("antibot").getMap(s)[abName];
          if (ab) ab[inp.dataset.abNum] = parseNum(inp.value, 0, 0);
        }, false);
      });
    });

    card.querySelectorAll("[data-ab-optnum]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const raw = inp.value.trim();
        store.mutate((s) => {
          const ab = getSetConfig("antibot").getMap(s)[abName];
          if (ab) ab[inp.dataset.abOptnum] = raw ? parseNum(raw, 3600, 30) : null;
        }, false);
      });
    });

    card.querySelectorAll("[data-ab-csv]").forEach((inp) => {
      inp.addEventListener("input", () => {
        store.mutate((s) => {
          const ab = getSetConfig("antibot").getMap(s)[abName];
          if (ab) {
            ab[inp.dataset.abCsv] = inp.value
              .split(",")
              .map((x) => x.trim())
              .filter(Boolean);
          }
        }, false);
      });
    });

    card.querySelector("[data-ab-lines]").addEventListener("input", (ev) => {
      store.mutate((s) => {
        const ab = getSetConfig("antibot").getMap(s)[abName];
        if (ab) {
          ab.api_bypass_headers = ev.target.value
            .split("\n")
            .map((x) => x.trim())
            .filter(Boolean);
        }
      }, false);
    });

    wireTriSliders(card, "data-ab-tri", (field, val) => {
      store.mutate((s) => {
        const ab = getSetConfig("antibot").getMap(s)[abName];
        if (ab) ab[field] = val;
      }, false);
    });

    wireBinSliders(card, "data-ab-geo-bin", (field, val) => {
      store.mutate((s) => {
        const g = ensureGeo(s);
        if (g) g[field] = val;
      });
      update("mutate");
    });

    card.querySelector("[data-geo-toggle]").addEventListener("click", () => {
      const k = `${setScope}:${abName}`;
      const curGeo = getSetConfig("antibot").getMap(store.spec)[abName]?.geo;
      const curOpen =
        geoPanelOpenBySet[k] ??
        Boolean(curGeo?.enabled || curGeo?.allow_regions?.length || curGeo?.deny_regions?.length || curGeo?.rules?.length);
      geoPanelOpenBySet[k] = !curOpen;
      updateAntibotSubTab();
    });

    card.querySelectorAll("[data-geo-qtarget]").forEach((btn) => {
      btn.addEventListener("click", () => {
        geoQuickTargetBySet[`${setScope}:${abName}`] = btn.dataset.geoQtarget;
        updateAntibotSubTab();
      });
    });

    card.querySelectorAll("[data-geo-chip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tok = btn.dataset.geoChip;
        const mode = geoQuickTargetBySet[`${setScope}:${abName}`] || "deny";
        const field = mode === "allow" ? "allow_regions" : "deny_regions";
        store.mutate((s) => {
          const g = ensureGeo(s);
          if (!g) return;
          const arr = Array.isArray(g[field]) ? [...g[field]] : [];
          const idx = arr.indexOf(tok);
          if (idx >= 0) arr.splice(idx, 1);
          else arr.push(tok);
          g[field] = arr;
        });
        updateAntibotSubTab();
      });
    });

    card.querySelectorAll("[data-geo-csv]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const gk = inp.dataset.geoCsv;
        store.mutate((s) => {
          const g = ensureGeo(s);
          if (!g) return;
          g[gk] = [
            ...new Set(
              inp.value
                .split(",")
                .map((x) => x.trim().toUpperCase())
                .filter(Boolean)
            ),
          ];
        }, false);
        updateAntibotGeoChips(card, abName);
      });
    });

    card.querySelectorAll("[data-geo-act]").forEach((sel) => {
      sel.addEventListener("change", () => {
        store.mutate((s) => {
          const g = ensureGeo(s);
          if (g) g[sel.dataset.geoAct] = sel.value;
        }, false);
      });
    });

    card.querySelector("[data-geo-add-rule]").addEventListener("click", () => {
      geoPanelOpenBySet[`${setScope}:${abName}`] = true;
      store.mutate((s) => {
        const g = ensureGeo(s);
        if (!g) return;
        if (!Array.isArray(g.rules)) g.rules = [];
        g.rules.push({ regions: ["CN"], action: "allow", suspicion_boost: 0, note: null });
      });
      updateAntibotSubTab();
    });

    return card;
  }

  function updateAntibotGeoChips(card, abName) {
    const ab = getSetConfig("antibot").getMap(store.spec)[abName];
    const g = ab?.geo || defaultGeoPolicyConfig();
    const stateKey = `${setScope}:${abName}`;
    const quickMode = geoQuickTargetBySet[stateKey] || "deny";
    const activeDeny = new Set(g.deny_regions || []);
    const activeAllow = new Set(g.allow_regions || []);

    card.querySelectorAll("[data-geo-qtarget]").forEach((btn) => {
      const isAct = btn.dataset.geoQtarget === quickMode;
      btn.className = `btn sm ${isAct ? "primary" : "ghost"}`;
    });

    card.querySelectorAll("[data-geo-chip]").forEach((btn) => {
      const tok = btn.dataset.geoChip;
      const inTarget = quickMode === "deny" ? activeDeny.has(tok) : activeAllow.has(tok);
      btn.className = `btn sm ${inTarget ? (quickMode === "deny" ? "danger" : "primary") : "ghost"}`;
    });
  }

  function updateAntibotSubTab() {
    updateScopeCard("antibot");
    const grid = el("sec-antibot-grid");
    if (!grid) return;

    const gDefs = store.spec.defaults?.guard || defaultTopologyDefaults().guard;
    const cfg = getSetConfig("antibot");
    const abMap = cfg.getMap(store.spec);
    const abKeys = Object.keys(abMap).sort();
    const usage = countSetUsage("antibot");

    reconcileList(grid, abKeys, {
      getKey: (abName) => `${setScope}:${abName}`,
      emptyHtml: `<div style="grid-column:1/-1;">${renderEmptyState({
        title: t("No Antibot / Geo policy sets in this scope yet."),
      })}</div>`,
      create: (abName) => createAntibotCard(abName, gDefs),
      update: (card, abName) => {
        const ab = abMap[abName];
        if (!ab) return;
        const used = usage[abName] || 0;
        const isUnderAttack = ab.antibot === "always";

        syncInputValue(card.querySelector("[data-ab-rename]"), abName);
        const usedEl = card.querySelector("[data-ab-used]");
        if (usedEl) {
          usedEl.className = `pill ${used > 0 ? "ok" : ""}`;
          patchText(usedEl, `Used: ${used}`);
        }
        const modePill = card.querySelector("[data-ab-mode-pill]");
        if (modePill) {
          modePill.className = `pill ${isUnderAttack ? "err" : ""}`;
          patchText(modePill, isUnderAttack ? "UNDER ATTACK" : ab.antibot || "off");
        }
        patchClass(card.querySelector("[data-ab-geo-pill]"), "hidden", !ab.geo?.enabled);

        const uaBtn = card.querySelector("[data-ab-ua]");
        if (uaBtn) {
          uaBtn.className = `btn sm ${isUnderAttack ? "danger" : ""}`;
          patchText(uaBtn, `⚡ ${isUnderAttack ? "Exit Attack" : "Under Attack"}`);
        }

        syncInputValue(card.querySelector("[data-ab-mode]"), ab.antibot || "off");
        const ttlInp = card.querySelector('[data-ab-optnum="js_fp_ttl_secs"]');
        if (ttlInp) {
          patchAttr(ttlInp, "placeholder", String(store.spec.defaults?.ingress?.js_fp_ttl_secs ?? 3600));
          syncInputValue(ttlInp, ab.js_fp_ttl_secs ?? "");
        }
        syncInputValue(card.querySelector('[data-ab-num="challenge_threshold"]'), ab.challenge_threshold ?? 35);
        syncInputValue(card.querySelector('[data-ab-num="reject_threshold"]'), ab.reject_threshold ?? 80);
        syncInputValue(card.querySelector('[data-ab-num="pow_difficulty"]'), ab.pow_difficulty ?? 18);
        syncInputValue(card.querySelector('[data-ab-num="clearance_ttl_secs"]'), ab.clearance_ttl_secs ?? 3600);
        syncInputValue(card.querySelector('[data-ab-csv="allow_cidrs"]'), (ab.allow_cidrs || []).join(", "));
        syncInputValue(card.querySelector('[data-ab-csv="deny_cidrs"]'), (ab.deny_cidrs || []).join(", "));
        syncInputValue(card.querySelector("[data-ab-lines]"), (ab.api_bypass_headers || []).join("\n"));

        for (const f of ["bind_ua", "bind_ip_prefix", "block_bots", "browser_only", "block_headless", "require_client_fp", "js_fp_beacon"]) {
          syncTriSliderUI(card, "data-ab-tri", f, ab[f]);
        }

        // GeoIP section
        const g = ab.geo || defaultGeoPolicyConfig();
        const rules = g.rules || [];
        const stateKey = `${setScope}:${abName}`;
        const isOpen =
          geoPanelOpenBySet[stateKey] ??
          Boolean(g.enabled || g.allow_regions?.length || g.deny_regions?.length || rules.length);

        const statePill = card.querySelector("[data-geo-state-pill]");
        if (statePill) {
          statePill.className = `pill ${g.enabled ? "ok" : ""}`;
          patchText(statePill, g.enabled ? t("Enabled") : t("Disabled"));
        }
        const rulesPill = card.querySelector("[data-geo-rules-pill]");
        if (rulesPill) {
          patchClass(rulesPill, "hidden", !rules.length);
          patchText(rulesPill, `${rules.length} rules`);
        }
        patchText(card.querySelector("[data-geo-toggle]"), `${isOpen ? "▾" : "▸"} ${t("Regions & Rules")}`);
        patchClass(card.querySelector("[data-geo-body]"), "hidden", !isOpen);

        if (isOpen) {
          syncBinSliderUI(card, "data-ab-geo-bin", "enabled", Boolean(g.enabled));
          updateAntibotGeoChips(card, abName);
          syncInputValue(card.querySelector('[data-geo-csv="allow_regions"]'), (g.allow_regions || []).join(", "));
          syncInputValue(card.querySelector('[data-geo-csv="deny_regions"]'), (g.deny_regions || []).join(", "));
          syncInputValue(card.querySelector('[data-geo-act="deny_action"]'), g.deny_action || "block");
          syncInputValue(card.querySelector('[data-geo-act="default_action"]'), g.default_action || "allow");
          syncInputValue(card.querySelector('[data-geo-act="unknown_action"]'), g.unknown_action || "off");
          patchText(card.querySelector("[data-geo-rules-cnt]"), String(rules.length));

          const rulesList = card.querySelector("[data-geo-rules-list]");
          reconcileList(rulesList, rules, {
            getKey: (_, idx) => `r-${idx}`,
            emptyHtml: `<div class="muted-sm">${esc(t("No per-region override rules yet."))}</div>`,
            create: (_, idx) => {
              const row = document.createElement("div");
              row.style.cssText = "display:grid;grid-template-columns:1.5fr 1fr 0.7fr 1.2fr auto;gap:6px;align-items:center;";
              row.innerHTML = `
                <input data-geor-reg placeholder="CN, US, CONTINENT:EU" />
                <select data-geor-act>${GEO_RULE_ACTIONS.map((a) => `<option value="${a}">${a}</option>`).join("")}</select>
                <input type="number" min="-50" max="100" title="Suspicion boost (-50..100)" data-geor-boost />
                <input data-geor-note placeholder="note" />
                <button type="button" class="btn sm danger" data-geor-del>×</button>`;

              const getRule = (s) => {
                const abObj = getSetConfig("antibot").getMap(s)[abName];
                if (!abObj) return null;
                if (!abObj.geo) abObj.geo = defaultGeoPolicyConfig();
                return abObj.geo.rules?.[idx] || null;
              };

              row.querySelector("[data-geor-reg]").addEventListener("input", (ev) => {
                store.mutate((s) => {
                  const r = getRule(s);
                  if (r) r.regions = ev.target.value.split(",").map((x) => x.trim().toUpperCase()).filter(Boolean);
                }, false);
              });
              row.querySelector("[data-geor-act]").addEventListener("change", (ev) => {
                store.mutate((s) => {
                  const r = getRule(s);
                  if (r) r.action = ev.target.value;
                }, false);
              });
              row.querySelector("[data-geor-boost]").addEventListener("input", (ev) => {
                store.mutate((s) => {
                  const r = getRule(s);
                  if (r) r.suspicion_boost = parseNum(ev.target.value, 0, -50, 100);
                }, false);
              });
              row.querySelector("[data-geor-note]").addEventListener("input", (ev) => {
                store.mutate((s) => {
                  const r = getRule(s);
                  if (r) r.note = ev.target.value.trim() || null;
                }, false);
              });
              row.querySelector("[data-geor-del]").addEventListener("click", () => {
                store.mutate((s) => {
                  const abObj = getSetConfig("antibot").getMap(s)[abName];
                  if (Array.isArray(abObj?.geo?.rules)) abObj.geo.rules.splice(idx, 1);
                });
                updateAntibotSubTab();
              });
              return row;
            },
            update: (row, r) => {
              syncInputValue(row.querySelector("[data-geor-reg]"), (r.regions || []).join(", "));
              syncInputValue(row.querySelector("[data-geor-act]"), r.action || "allow");
              syncInputValue(row.querySelector("[data-geor-boost]"), r.suspicion_boost ?? 0);
              syncInputValue(row.querySelector("[data-geor-note]"), r.note || "");
            },
          });
        }
      },
    });
  }

  /* ==================== SUB-TAB: WAF (OWASP CRS) ==================== */

  function ensureCrs(s) {
    if (!s.defaults) s.defaults = defaultTopologyDefaults();
    if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
    if (!s.defaults.ingress.crs) s.defaults.ingress.crs = normalizeCrsUpdateConfig();
    return s.defaults.ingress.crs;
  }

  async function loadWafRules() {
    if (wafRulesLoading) return;
    wafRulesLoading = true;
    try {
      wafRulesData = await api("/api/waf/rules");
    } catch (e) {
      showToast(e.message, true);
    } finally {
      wafRulesLoading = false;
      if (subTab === "waf") updateWafLiveSection();
    }
  }

  async function triggerCrsSync() {
    if (wafSyncing) return;
    wafSyncing = true;
    updateSubtabBar();
    try {
      const res = await api("/api/waf/crs/sync", { method: "POST" });
      showToast(t("Synced OWASP CRS {version} ({count} active rules)", { version: res.version || "latest", count: res.rules_count ?? 0 }));
      await loadWafRules();
    } catch (e) {
      showToast(e.message, true);
    } finally {
      wafSyncing = false;
      updateSubtabBar();
      if (subTab === "waf") updateWafLiveSection();
    }
  }

  // Standalone GeoBlock Policy Sets
  function mountGeoBlockShell(body) {
    createViewShell(body, {
      key: "geoblock",
      html: `
        <div class="defaults-workspace">
          <div id="sec-geoblock-db-warn" class="panel hidden" style="border-left:3px solid var(--warn);padding:10px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;">
            <span class="muted-sm">${esc(t("Local GeoIP database is currently disabled. Enable it in GeoIP DB for region rules to take effect."))}</span>
            <button type="button" id="btn-geoblock-open-db" class="btn sm ghost">${esc(t("Open GeoIP DB →"))}</button>
          </div>
          ${renderScopeCardHtml("geo", "Per-Ingress GeoBlock Set Assignment")}
          <div id="sec-geoblock-grid" class="tpl-card-grid"></div>
        </div>`,
      onMount: () => {
        wireScopeCard("geo");
        el("btn-geoblock-open-db")?.addEventListener("click", () => switchSubTab("geoip"));
      },
    });
  }

  function createGeoBlockCard(gName) {
    const card = document.createElement("div");
    card.className = "tpl-card";
    card.dataset.geoCard = gName;
    card.innerHTML = `
      <div class="tpl-card-head">
        <div class="tpl-card-title-row">
          <input class="tpl-rename-input mono" data-gb-rename type="text" value="${esc(gName)}" />
          <span class="pill" data-gb-state-pill>OFF</span>
          <span class="pill info" data-gb-usage>0 svc</span>
        </div>
        <button type="button" class="btn sm danger" data-gb-del>${esc(t("Delete"))}</button>
      </div>
      <div>
        ${renderBinSlider({ attrName: "data-gb-bin", attrVal: "enabled", label: t("Enable GeoBlock Policy"), val: true })}
      </div>
      <div style="margin-top:8px;">
        <div class="muted-sm" style="margin-bottom:4px;">${esc(t("Quick-Pick Country / Continent Codes (click to toggle in Deny List)"))}</div>
        <div style="display:flex;flex-wrap:wrap;gap:4px;">
          ${QUICK_GEO_TOKENS.map((tok) => `<button type="button" class="btn sm ghost" data-gb-chip="${esc(tok)}">${esc(tok)}</button>`).join("")}
        </div>
      </div>
      <div class="inspector-row" style="margin-top:8px;">
        <label><span>${esc(t("Allow Regions CSV (if set, others trigger Deny Action)"))}</span><input data-gb-csv="allow_regions" placeholder="US, JP, CONTINENT:EU" /></label>
        <label><span>${esc(t("Deny Regions CSV"))}</span><input data-gb-csv="deny_regions" placeholder="CN, RU, KP" /></label>
      </div>
      <div class="inspector-row" style="margin-top:8px;">
        <label><span>${esc(t("Deny Action"))}</span>
          <select data-gb-act="deny_action">
            ${GEO_RULE_ACTIONS.map((a) => `<option value="${a}">${a}</option>`).join("")}
          </select>
        </label>
        <label><span>${esc(t("Default Action"))}</span>
          <select data-gb-act="default_action">
            ${GEO_RULE_ACTIONS.map((a) => `<option value="${a}">${a}</option>`).join("")}
          </select>
        </label>
        <label><span>${esc(t("Unknown IP Action"))}</span>
          <select data-gb-act="unknown_action">
            ${GEO_RULE_ACTIONS.map((a) => `<option value="${a}">${a}</option>`).join("")}
          </select>
        </label>
      </div>`;

    const renameInp = card.querySelector("[data-gb-rename]");
    renameInp.addEventListener("change", () => tryRenameSet(renameInp, getSetConfig("geo"), "geo", gName));
    card.querySelector("[data-gb-del]").addEventListener("click", () => {
      store.mutate((s) => {
        delete getSetConfig("geo").getMap(s)[gName];
        renameSetReferences(s, "geo", gName, null);
      });
      update("mutate");
    });
    wireBinSliders(card, "data-gb-bin", (f, val) => {
      store.mutate((s) => {
        const g = getSetConfig("geo").getMap(s)[gName];
        if (g) g[f] = val;
      });
      update("mutate");
    });
    card.querySelectorAll("[data-gb-chip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tok = btn.dataset.gbChip;
        store.mutate((s) => {
          const g = getSetConfig("geo").getMap(s)[gName];
          if (!g) return;
          if (!Array.isArray(g.deny_regions)) g.deny_regions = [];
          const idx = g.deny_regions.indexOf(tok);
          if (idx >= 0) g.deny_regions.splice(idx, 1);
          else g.deny_regions.push(tok);
          g.enabled = true;
        });
        update("mutate");
      });
    });
    card.querySelectorAll("[data-gb-csv]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const field = inp.dataset.gbCsv;
        const vals = parseCsv(inp.value).map((v) => v.toUpperCase());
        store.mutate((s) => {
          const g = getSetConfig("geo").getMap(s)[gName];
          if (g) g[field] = vals;
        }, false);
      });
    });
    card.querySelectorAll("[data-gb-act]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const field = sel.dataset.gbAct;
        store.mutate((s) => {
          const g = getSetConfig("geo").getMap(s)[gName];
          if (g) g[field] = sel.value;
        }, false);
      });
    });
    return card;
  }

  function updateGeoBlockSubTab() {
    const dbEnabled = store.spec.defaults?.ingress?.geoip?.enabled !== false;
    patchClass(el("sec-geoblock-db-warn"), "hidden", dbEnabled);
    updateScopeCard("geo");
    const grid = el("sec-geoblock-grid");
    if (!grid) return;
    const cfg = getSetConfig("geo");
    const geoMap = cfg.getMap(store.spec);
    const geoKeys = Object.keys(geoMap).sort();
    const usage = countSetUsage("geo");

    reconcileList(grid, geoKeys, {
      emptyHtml: renderEmptyState({
        icon: "◎",
        title: t("No GeoBlock policy sets in this scope yet."),
        desc: t("Create a GeoBlock set to allow or block countries/continents independently from Antibot."),
      }),
      create: (k) => createGeoBlockCard(k),
      update: (card, k) => {
        const g = geoMap[k] || {};
        const pill = card.querySelector("[data-gb-state-pill]");
        if (pill) {
          patchText(pill, g.enabled ? "ACTIVE" : "OFF");
          pill.className = `pill ${g.enabled ? "ok" : ""}`;
        }
        patchText(card.querySelector("[data-gb-usage]"), `${usage[k] || 0} svc`);
        syncBinSliderUI(card, "data-gb-bin", "enabled", Boolean(g.enabled));
        syncInputValue(card.querySelector('[data-gb-csv="allow_regions"]'), (g.allow_regions || []).join(", "));
        syncInputValue(card.querySelector('[data-gb-csv="deny_regions"]'), (g.deny_regions || []).join(", "));
        syncInputValue(card.querySelector('[data-gb-act="deny_action"]'), g.deny_action || "block");
        syncInputValue(card.querySelector('[data-gb-act="default_action"]'), g.default_action || "off");
        syncInputValue(card.querySelector('[data-gb-act="unknown_action"]'), g.unknown_action || "off");
        const denySet = new Set((g.deny_regions || []).map((v) => String(v).toUpperCase()));
        card.querySelectorAll("[data-gb-chip]").forEach((btn) => {
          btn.className = `btn sm ${denySet.has(btn.dataset.gbChip) ? "primary" : "ghost"}`;
        });
      },
    });
  }

  function mountWafShell(body) {
    createViewShell(body, {
      key: "waf",
      html: `
        <div class="defaults-workspace">
          ${renderScopeCardHtml("waf", "Per-Ingress WAF Set Assignment")}
          <div id="sec-waf-grid" class="tpl-card-grid"></div>

          <div class="panel">
            <div class="panel-header">
              <div>
                <h3>${esc(t("Custom WAF Rules (Pushed to Nodes)"))}</h3>
                <span class="muted-sm">${esc(t("Regex rules compiled alongside OWASP CRS and pushed to every Ingress node on Deploy."))}</span>
              </div>
              <button type="button" id="btn-waf-add-custom" class="btn sm primary">+ ${esc(t("Add Custom Rule"))}</button>
            </div>
            <div id="waf-custom-rules-list" style="display:flex;flex-direction:column;gap:8px;"></div>
          </div>

          <details class="ef-advanced" style="margin-top:4px;">
            <summary>${esc(t("Cluster OWASP CRS Rule Library & Global Exclusions"))}</summary>
            <div class="ef-advanced-body" style="display:flex;flex-direction:column;gap:12px;">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "waf-kpi-ver", label: t("Active CRS Version"), value: "…", sub: "coreruleset.org" })}
            ${renderKpiCard({ id: "waf-kpi-active", label: t("Active Rules"), value: "0 / 0" })}
            ${renderKpiCard({ id: "waf-kpi-pcre", label: t("PCRE-only Skipped"), value: "0" })}
            ${renderKpiCard({ id: "waf-kpi-synced", label: t("Last Synced"), value: "—", sub: "0 globally disabled" })}
          </div>

          <div class="panel">
            <div class="inspector-row" style="align-items:end;">
              <div style="flex:1.4;">
                ${renderBinSlider({ attrName: "data-crs-bin", attrVal: "auto_update", label: t("Auto-Update OWASP CRS"), val: true })}
              </div>
              <label><span>${esc(t("Update Interval (hours)"))}</span>
                <input id="crs-interval-h" type="number" min="1" max="720" value="24" />
              </label>
              <label><span>${esc(t("CRS Paranoia Level"))}</span>
                <select id="crs-default-pl">
                  ${[1, 2, 3, 4].map((pl) => `<option value="${pl}">PL${pl}</option>`).join("")}
                </select>
              </label>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("WAF (OWASP CRS)"))}</h3>
              <span id="waf-rules-count-note" class="muted-sm"></span>
            </div>
            <div class="fp-search-bar" style="margin-bottom:12px;">
              <label style="flex:2;min-width:220px;"><span>${esc(t("Search…"))}</span>
                <input id="waf-rule-search" type="search" value="${esc(wafSearch)}" placeholder="${esc(t("Search rule ID, message, category, regex…"))}" />
              </label>
              <label><span>${esc(t("PL"))}</span>
                <select id="waf-rule-pl">
                  <option value="all">${esc(t("All"))}</option>
                  ${[1, 2, 3, 4].map((pl) => `<option value="${pl}">PL${pl}</option>`).join("")}
                </select>
              </label>
              <label><span>${esc(t("Enabled"))}</span>
                <select id="waf-rule-status">
                  <option value="all">${esc(t("All Status"))}</option>
                  <option value="on">${esc(t("Enabled"))}</option>
                  <option value="off">${esc(t("Disabled"))}</option>
                </select>
              </label>
            </div>
            <div class="table-scroll">
              <table class="table">
                <thead>
                  <tr>
                    <th>${esc(t("Rule ID"))}</th>
                    <th>${esc(t("PL"))}</th>
                    <th>${esc(t("Category"))}</th>
                    <th>${esc(t("Severity"))}</th>
                    <th>${esc(t("Description / Pattern"))}</th>
                    <th>${esc(t("Enabled"))}</th>
                  </tr>
                </thead>
                <tbody id="waf-rules-tbody"></tbody>
              </table>
            </div>
            <div id="waf-rules-trunc" class="muted-sm hidden" style="margin-top:8px;"></div>
          </div>
            </div>
          </details>
        </div>`,
      onMount: (root) => {
        wireScopeCard("waf");
        el("btn-waf-add-custom")?.addEventListener("click", () => {
          store.mutate((s) => {
            const crs = ensureCrs(s);
            if (!Array.isArray(crs.custom_rules)) crs.custom_rules = [];
            const maxId = crs.custom_rules.reduce((m, r) => Math.max(m, Number(r.id) || 100000), 100000);
            crs.custom_rules.push({
              id: maxId + 1,
              source: "custom",
              file: "custom",
              category: "custom",
              paranoia_level: 1,
              severity: "CRITICAL",
              msg: "Custom block rule",
              targets: ["REQUEST_URI", "ARGS", "REQUEST_BODY"],
              operator: "rx",
              pattern: "",
              enabled: true,
            });
          });
          renderCustomWafRules();
        });
        wireBinSliders(root, "data-crs-bin", (f, v) => {
          store.mutate((s) => { ensureCrs(s)[f] = v; }, false);
        });
        el("crs-interval-h")?.addEventListener("input", (ev) => {
          store.mutate((s) => { ensureCrs(s).update_interval_hours = parseNum(ev.target.value, 24, 1, 720); }, false);
        });
        el("crs-default-pl")?.addEventListener("change", (ev) => {
          store.mutate((s) => { ensureCrs(s).paranoia_level = parseNum(ev.target.value, 1, 1, 4); }, false);
        });
        el("waf-rule-search")?.addEventListener("input", (ev) => {
          wafSearch = ev.target.value;
          debouncedWafFilter();
        });
        el("waf-rule-pl")?.addEventListener("change", (ev) => {
          wafPlFilter = ev.target.value;
          updateWafRulesTable();
        });
        el("waf-rule-status")?.addEventListener("change", (ev) => {
          wafStatusFilter = ev.target.value;
          updateWafRulesTable();
        });
      },
    });
  }

  function createWafCard(wName) {
    const card = document.createElement("div");
    card.className = "subcard";
    card.innerHTML = `
      <div class="subcard-head">
        <div style="display:flex;gap:8px;align-items:center;flex:1;flex-wrap:wrap;min-width:0;">
          <input class="inline-name" data-ws-rename value="${esc(wName)}" />
          <span class="pill" data-ws-used></span>
          <span class="pill" data-ws-mode-pill></span>
        </div>
        <button type="button" class="btn sm danger" data-ws-del>${esc(t("Remove"))}</button>
      </div>
      <div class="inspector-row">
        <label><span>${esc(t("WAF Mode"))}</span>
          <select data-ws-mode>
            <option value="off">${esc(t("Off"))}</option>
            <option value="monitor">${esc(t("Monitor (Log Only)"))}</option>
            <option value="block">${esc(t("Block (403 Forbidden)"))}</option>
            <option value="evilpot">${esc(t("Evilpot (Honeypot & Behavior Analysis)"))}</option>
          </select>
        </label>
        <label><span>${esc(t("CRS Paranoia Level"))}</span>
          <select data-ws-pl>
            ${[1, 2, 3, 4].map((pl) => `<option value="${pl}">PL${pl}</option>`).join("")}
          </select>
        </label>
        <label><span>${esc(t("Max Body Inspection (KiB)"))}</span>
          <input type="number" min="0" max="256" data-ws-bodykb />
        </label>
      </div>
      <div class="tri-list">
        ${renderBinSlider({ attrName: "data-ws-bin", attrVal: "inspect_headers", label: t("Inspect Headers (UA / Referer / Cookie)"), val: true })}
        ${renderBinSlider({ attrName: "data-ws-bin", attrVal: "inspect_body", label: t("Inspect Text / JSON / Form Bodies"), val: true })}
      </div>
      <div class="inspector-row">
        <label><span>${esc(t("Exempt Path Prefixes (CSV)"))}</span>
          <input data-ws-exempt placeholder="/api/webhooks/, /cms/" />
        </label>
        <label><span>${esc(t("Disabled CRS Rule IDs (CSV)"))}</span>
          <input data-ws-disids placeholder="942100, 932100" />
        </label>
      </div>
      <div>
        <div class="muted-sm" data-ws-cat-lbl style="margin-bottom:6px;"></div>
        <div style="display:flex;flex-wrap:wrap;gap:4px;">
          <button type="button" class="btn sm" data-ws-cat-all>${esc(t("All"))}</button>
          ${WAF_CATEGORIES.map((c) => `<button type="button" class="btn sm ghost" data-ws-cat="${esc(c)}">${esc(wafCategoryLabel(c))}</button>`).join("")}
        </div>
      </div>`;

    const renameInp = card.querySelector("[data-ws-rename]");
    renameInp.addEventListener("change", () => tryRenameSet(renameInp, getSetConfig("waf"), "waf", wName));

    card.querySelector("[data-ws-del]").addEventListener("click", () => {
      store.mutate((s) => {
        delete getSetConfig("waf").getMap(s)[wName];
        renameSetReferences(s, "waf", wName, null);
      });
      update("mutate");
    });

    card.querySelector("[data-ws-mode]").addEventListener("change", (ev) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w.mode = ev.target.value;
      });
      updateWafSetsGrid();
    });

    card.querySelector("[data-ws-pl]").addEventListener("change", (ev) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w.crs_paranoia_level = parseNum(ev.target.value, 1, 1, 4);
      }, false);
    });

    card.querySelector("[data-ws-bodykb]").addEventListener("input", (ev) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w.max_body_bytes = parseNum(ev.target.value, 32, 0, 256) * 1024;
      }, false);
    });

    wireBinSliders(card, "data-ws-bin", (field, val) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w[field] = val;
      }, false);
    });

    card.querySelector("[data-ws-exempt]").addEventListener("input", (ev) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w.exempt_paths = ev.target.value.split(",").map((x) => x.trim()).filter(Boolean);
      }, false);
    });

    card.querySelector("[data-ws-disids]").addEventListener("input", (ev) => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) {
          w.disabled_rule_ids = [
            ...new Set(
              ev.target.value
                .split(",")
                .map((x) => Number(x.trim()))
                .filter((n) => Number.isInteger(n) && n > 0)
            ),
          ];
        }
      }, false);
    });

    card.querySelector("[data-ws-cat-all]").addEventListener("click", () => {
      store.mutate((s) => {
        const w = getSetConfig("waf").getMap(s)[wName];
        if (w) w.categories = [];
      });
      updateWafSetsGrid();
    });

    card.querySelectorAll("[data-ws-cat]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cat = btn.dataset.wsCat;
        store.mutate((s) => {
          const w = getSetConfig("waf").getMap(s)[wName];
          if (!w) return;
          const list = Array.isArray(w.categories) ? [...w.categories] : [];
          const idx = list.indexOf(cat);
          if (idx >= 0) list.splice(idx, 1);
          else list.push(cat);
          w.categories = list;
        });
        updateWafSetsGrid();
      });
    });

    return card;
  }

  function updateWafSetsGrid() {
    const grid = el("sec-waf-grid");
    if (!grid) return;
    const cfg = getSetConfig("waf");
    const wafMap = cfg.getMap(store.spec);
    const wafKeys = Object.keys(wafMap).sort();
    const usage = countSetUsage("waf");

    reconcileList(grid, wafKeys, {
      getKey: (wName) => `${setScope}:${wName}`,
      emptyHtml: `<div style="grid-column:1/-1;">${renderEmptyState({
        title: t("No OWASP CRS WAF sets in this scope yet."),
      })}</div>`,
      create: (wName) => createWafCard(wName),
      update: (card, wName) => {
        const w = wafMap[wName];
        if (!w) return;
        const used = usage[wName] || 0;
        const activeCats = w.categories || [];
        syncInputValue(card.querySelector("[data-ws-rename]"), wName);
        const usedEl = card.querySelector("[data-ws-used]");
        if (usedEl) {
          usedEl.className = `pill ${used > 0 ? "ok" : ""}`;
          patchText(usedEl, `Used: ${used}`);
        }
        const modePill = card.querySelector("[data-ws-mode-pill]");
        if (modePill) {
          modePill.className = `pill ${w.mode === "block" ? "err" : w.mode === "evilpot" ? "warn" : w.mode === "monitor" ? "info" : ""}`;
          patchText(modePill, (w.mode || "off").toUpperCase());
        }
        syncInputValue(card.querySelector("[data-ws-mode]"), w.mode || "off");
        syncInputValue(card.querySelector("[data-ws-pl]"), String(w.crs_paranoia_level || 1));
        syncInputValue(card.querySelector("[data-ws-bodykb]"), Math.round((w.max_body_bytes ?? 32768) / 1024));
        syncBinSliderUI(card, "data-ws-bin", "inspect_headers", w.inspect_headers !== false);
        syncBinSliderUI(card, "data-ws-bin", "inspect_body", w.inspect_body !== false);
        syncInputValue(card.querySelector("[data-ws-exempt]"), (w.exempt_paths || []).join(", "));
        syncInputValue(card.querySelector("[data-ws-disids]"), (w.disabled_rule_ids || []).join(", "));

        patchText(
          card.querySelector("[data-ws-cat-lbl]"),
          activeCats.length
            ? t("Attack Categories (empty = all {count})", { count: WAF_CATEGORIES.length })
            : t("All {count} OWASP CRS Categories", { count: WAF_CATEGORIES.length })
        );
        const allBtn = card.querySelector("[data-ws-cat-all]");
        if (allBtn) allBtn.className = `btn sm ${activeCats.length === 0 ? "primary" : "ghost"}`;
        card.querySelectorAll("[data-ws-cat]").forEach((btn) => {
          btn.className = `btn sm ${activeCats.includes(btn.dataset.wsCat) ? "primary" : "ghost"}`;
        });
      },
    });
  }

  function toggleGlobalCrsRule(ruleId) {
    const id = Number(ruleId);
    store.mutate((s) => {
      const c = ensureCrs(s);
      const list = Array.isArray(c.disabled_rule_ids) ? c.disabled_rule_ids.map(Number) : [];
      const idx = list.indexOf(id);
      if (idx >= 0) list.splice(idx, 1);
      else list.push(id);
      c.disabled_rule_ids = list.sort((a, b) => a - b);
    });
    updateWafLiveSection();
  }

  function openWafRuleDrawer(r) {
    const crsCfg = store.spec.defaults?.ingress?.crs || normalizeCrsUpdateConfig();
    const isEnabled = !(crsCfg.disabled_rule_ids || []).map(Number).includes(Number(r.id));
    const drawer = openDrawer({
      title: `OWASP CRS Rule #${r.id}`,
      subtitle: `${r.category || "-"} · PL${Number(r.paranoia_level) || 1} · ${r.severity || "CRITICAL"}`,
      wide: true,
      bodyHtml: `
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">Category / PL / Severity</div><div class="fp-kv-val"><code>${esc(r.category || "-")}</code> · PL${Number(r.paranoia_level) || 1} · ${esc(r.severity || "CRITICAL")}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Source File</div><div class="fp-kv-val"><code>${esc(r.file || "-")}</code></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Operator</div><div class="fp-kv-val"><code>@${esc(r.operator || "rx")}</code></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Targets</div><div class="fp-kv-val"><code>${esc((r.targets || []).join(", ") || "-")}</code></div></div>
        </div>
        <div style="margin-top:4px;"><strong>${esc(r.msg || "(unnamed rule)")}</strong></div>
        <div>
          <div class="muted-sm">Pattern</div>
          <pre class="output-box" style="margin-top:6px;max-height:240px;overflow:auto;">${esc(r.pattern || "")}</pre>
        </div>
        ${r.tags?.length ? `<div class="tag-list">${r.tags.map((tg) => `<span class="pill">${esc(tg)}</span>`).join("")}</div>` : ""}`,
      footerHtml: `
        <button type="button" id="btn-drawer-waf-toggle" class="btn ${isEnabled ? "danger" : "primary"}">${esc(isEnabled ? t("Disabled") : t("Enabled"))}</button>
        <button type="button" id="btn-drawer-waf-close" class="btn ghost">${esc(t("Close"))}</button>`,
    });
    if (!drawer) return;
    el("btn-drawer-waf-close")?.addEventListener("click", () => drawer.close());
    el("btn-drawer-waf-toggle")?.addEventListener("click", () => {
      toggleGlobalCrsRule(r.id);
      drawer.close();
    });
  }

  function updateWafRulesTable() {
    const tbody = el("waf-rules-tbody");
    if (!tbody) return;
    const crsCfg = store.spec.defaults?.ingress?.crs || normalizeCrsUpdateConfig();
    const disabledSet = new Set((crsCfg.disabled_rule_ids || []).map(Number));
    const allRules = wafRulesData?.crs_rules || wafRulesData?.rules || [];

    const q = wafSearch.trim().toLowerCase();
    const filtered = allRules.filter((r) => {
      if (wafPlFilter !== "all" && Number(r.paranoia_level || 1) !== Number(wafPlFilter)) return false;
      const isOff = disabledSet.has(Number(r.id));
      if (wafStatusFilter === "on" && isOff) return false;
      if (wafStatusFilter === "off" && !isOff) return false;
      if (q) {
        const hay = `${r.id} ${r.category || ""} ${r.msg || ""} ${r.pattern || ""} ${r.file || ""} ${(r.tags || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    patchText(el("waf-rules-count-note"), `${filtered.length} / ${allRules.length}`);
    const truncEl = el("waf-rules-trunc");
    if (truncEl) {
      patchClass(truncEl, "hidden", filtered.length <= 300);
      if (filtered.length > 300) {
        patchText(truncEl, `Showing first 300 of ${filtered.length} matching rules — refine search to inspect others.`);
      }
    }

    reconcileList(tbody, filtered.slice(0, 300), {
      getKey: (r) => r.id,
      emptyHtml: `<tr><td colspan="6" class="muted">${wafRulesLoading ? "Loading…" : "No OWASP CRS rules match filter."}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.className = "fp-table-row";
        tr.innerHTML = `
          <td><code data-wr-id></code></td>
          <td><span class="pill" data-wr-pl></span></td>
          <td><code data-wr-cat></code></td>
          <td><span class="pill" data-wr-sev></span></td>
          <td style="max-width:440px;">
            <div><strong data-wr-msg></strong></div>
            <div class="muted-sm" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"><code data-wr-pat></code></div>
          </td>
          <td data-waf-toggle-cell="1">
            <button type="button" class="btn sm" data-wr-toggle></button>
          </td>`;
        tr.addEventListener("click", (ev) => {
          if (ev.target.closest("[data-waf-toggle-cell]")) return;
          if (tr._ruleData) openWafRuleDrawer(tr._ruleData);
        });
        tr.querySelector("[data-wr-toggle]").addEventListener("click", (ev) => {
          ev.stopPropagation();
          if (tr._ruleData) toggleGlobalCrsRule(tr._ruleData.id);
        });
        return tr;
      },
      update: (tr, r) => {
        tr._ruleData = r;
        const isEnabled = !disabledSet.has(Number(r.id));
        tr.style.opacity = isEnabled ? "" : "0.55";
        patchText(tr.querySelector("[data-wr-id]"), r.id);
        patchText(tr.querySelector("[data-wr-pl]"), `PL${Number(r.paranoia_level) || 1}`);
        patchText(tr.querySelector("[data-wr-cat]"), r.category || "-");
        const sev = String(r.severity || "CRITICAL").toUpperCase();
        const sevEl = tr.querySelector("[data-wr-sev]");
        if (sevEl) {
          sevEl.className = `pill ${sev === "CRITICAL" ? "err" : sev === "ERROR" ? "warn" : "info"}`;
          patchText(sevEl, sev);
        }
        patchText(tr.querySelector("[data-wr-msg]"), r.msg || "(unnamed rule)");
        patchText(tr.querySelector("[data-wr-pat]"), (r.pattern || "").slice(0, 120));
        const btn = tr.querySelector("[data-wr-toggle]");
        if (btn) {
          btn.className = `btn sm ${isEnabled ? "primary" : "ghost"}`;
          patchText(btn, isEnabled ? t("Enabled") : t("Disabled"));
        }
      },
    });
  }

  function renderCustomWafRules() {
    const box = el("waf-custom-rules-list");
    if (!box) return;
    const crs = store.spec.defaults?.ingress?.crs || {};
    const list = Array.isArray(crs.custom_rules) ? crs.custom_rules : [];
    if (!list.length) {
      box.innerHTML = `<div class="muted-sm" style="padding:8px 10px;border:1px dashed var(--border);">${esc(t("No custom WAF rules yet. Click '+ Add Custom Rule' to create regex rules pushed to all Ingress nodes."))}</div>`;
      return;
    }
    box.innerHTML = list.map((r, idx) => {
      const targets = Array.isArray(r.targets) ? r.targets : ["REQUEST_URI", "ARGS"];
      const tStr = targets.join(",");
      return `
        <div class="pr-card" data-cw-idx="${idx}" style="padding:10px;border:1px solid var(--border);background:var(--surface-2);">
          <div style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin-bottom:8px;">
            <label style="width:100px;"><span>Rule ID</span><input type="number" min="100000" data-cw-id="${idx}" value="${Number(r.id) || (100001 + idx)}" /></label>
            <label style="flex:1;min-width:160px;"><span>Message</span><input type="text" data-cw-msg="${idx}" value="${esc(r.msg || "")}" placeholder="Block custom pattern" /></label>
            <label style="width:170px;"><span>Targets</span>
              <select data-cw-targets="${idx}">
                <option value="REQUEST_URI,ARGS" ${tStr === "REQUEST_URI,ARGS" ? "selected" : ""}>URI + Query</option>
                <option value="REQUEST_URI,ARGS,REQUEST_BODY" ${tStr === "REQUEST_URI,ARGS,REQUEST_BODY" ? "selected" : ""}>URI + Query + Body</option>
                <option value="REQUEST_HEADERS" ${tStr === "REQUEST_HEADERS" ? "selected" : ""}>Headers Only</option>
                <option value="REQUEST_BODY" ${tStr === "REQUEST_BODY" ? "selected" : ""}>Body Only</option>
                <option value="REQUEST_URI,ARGS,REQUEST_HEADERS,REQUEST_BODY" ${tStr === "REQUEST_URI,ARGS,REQUEST_HEADERS,REQUEST_BODY" ? "selected" : ""}>All Targets</option>
              </select>
            </label>
            <label style="width:76px;"><span>PL</span>
              <select data-cw-pl="${idx}">
                ${[1, 2, 3, 4].map((pl) => `<option value="${pl}" ${(r.paranoia_level || 1) === pl ? "selected" : ""}>PL${pl}</option>`).join("")}
              </select>
            </label>
            <button type="button" class="btn sm ${r.enabled !== false ? "primary" : "ghost"}" data-cw-toggle="${idx}">${r.enabled !== false ? "ON" : "OFF"}</button>
            <button type="button" class="btn sm danger" data-cw-del="${idx}">Delete</button>
          </div>
          <label><span>Regex Pattern (Rust regex syntax)</span>
            <input type="text" class="mono" data-cw-pat="${idx}" value="${esc(r.pattern || "")}" placeholder="(?i)(?:evil-token|bad-agent)" />
          </label>
        </div>`;
    }).join("");

    box.querySelectorAll("[data-cw-id]").forEach((inp) => inp.addEventListener("input", () => {
      const i = Number(inp.dataset.cwId);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].id = parseNum(inp.value, 100001 + i, 1); }, false);
    }));
    box.querySelectorAll("[data-cw-msg]").forEach((inp) => inp.addEventListener("input", () => {
      const i = Number(inp.dataset.cwMsg);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].msg = inp.value; }, false);
    }));
    box.querySelectorAll("[data-cw-targets]").forEach((sel) => sel.addEventListener("change", () => {
      const i = Number(sel.dataset.cwTargets);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].targets = sel.value.split(","); }, false);
    }));
    box.querySelectorAll("[data-cw-pl]").forEach((sel) => sel.addEventListener("change", () => {
      const i = Number(sel.dataset.cwPl);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].paranoia_level = parseNum(sel.value, 1, 1, 4); }, false);
    }));
    box.querySelectorAll("[data-cw-pat]").forEach((inp) => inp.addEventListener("input", () => {
      const i = Number(inp.dataset.cwPat);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].pattern = inp.value; }, false);
    }));
    box.querySelectorAll("[data-cw-toggle]").forEach((btn) => btn.addEventListener("click", () => {
      const i = Number(btn.dataset.cwToggle);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l && l[i]) l[i].enabled = l[i].enabled === false; });
      renderCustomWafRules();
    }));
    box.querySelectorAll("[data-cw-del]").forEach((btn) => btn.addEventListener("click", () => {
      const i = Number(btn.dataset.cwDel);
      store.mutate((s) => { const l = ensureCrs(s).custom_rules; if (l) l.splice(i, 1); });
      renderCustomWafRules();
    }));
  }

  function updateWafLiveSection() {
    const crsCfg = store.spec.defaults?.ingress?.crs || normalizeCrsUpdateConfig();
    const disabledSet = new Set((crsCfg.disabled_rule_ids || []).map(Number));
    const meta = wafRulesData?.crs_meta || {};
    const allRules = wafRulesData?.crs_rules || wafRulesData?.rules || [];

    patchText(el("waf-kpi-ver-val"), meta.version || (wafRulesLoading ? "…" : "builtin"));
    patchText(el("waf-kpi-active-val"), `${Math.max(0, allRules.length - disabledSet.size)} / ${allRules.length}`);
    patchText(el("waf-kpi-pcre-val"), String(meta.skipped_pcre ?? 0));
    patchText(el("waf-kpi-synced-val"), meta.updated_at ? formatDateTime(meta.updated_at) : "—");
    patchText(el("waf-kpi-synced-sub"), `${disabledSet.size} globally disabled`);

    const subBody = el("sec-sub-body");
    syncBinSliderUI(subBody, "data-crs-bin", "auto_update", crsCfg.auto_update !== false);
    syncInputValue(el("crs-interval-h"), crsCfg.update_interval_hours ?? 24);
    syncInputValue(el("crs-default-pl"), String(crsCfg.paranoia_level || 1));
    syncInputValue(el("waf-rule-search"), wafSearch);
    syncInputValue(el("waf-rule-pl"), wafPlFilter);
    syncInputValue(el("waf-rule-status"), wafStatusFilter);

    updateWafRulesTable();
  }

  function updateWafSubTab() {
    updateScopeCard("waf");
    renderCustomWafRules();
    updateWafSetsGrid();
    updateWafLiveSection();
  }

  /* ==================== SUB-TAB: THREAT INTEL & HONEYPOT ==================== */

  function ensureAb(s) {
    if (!s.defaults) s.defaults = defaultTopologyDefaults();
    if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
    if (!s.defaults.ingress.abuseipdb) s.defaults.ingress.abuseipdb = defaultAbuseIpDbConfig();
    return s.defaults.ingress.abuseipdb;
  }

  function ensureEp(s) {
    if (!s.defaults) s.defaults = defaultTopologyDefaults();
    if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
    if (!s.defaults.ingress.evilpot) s.defaults.ingress.evilpot = defaultEvilpotConfig();
    return s.defaults.ingress.evilpot;
  }

  function mountIntelShell(body) {
    createViewShell(body, {
      key: "intel",
      html: `
        <div class="defaults-grid">
          <div class="panel">
            <div class="panel-header"><h3>${esc(t("AbuseIPDB IP Reputation"))}</h3></div>
            <div class="tri-list" style="margin-bottom:10px;">
              ${renderBinSlider({
                attrName: "data-sd-ab-bin",
                attrVal: "enabled",
                label: t("Enable AbuseIPDB Automatic IP Scoring"),
                sub: t("Queries AbuseIPDB v2 with your own API key; high abuse scores raise server suspicion or trigger automatic mitigation"),
                val: false,
              })}
            </div>
            <div class="inspector-row">
              <label><span>${esc(t("AbuseIPDB API Key"))}</span>
                <input id="sd-ab-key" type="password" autocomplete="off" placeholder="AbuseIPDB v2 API Key" />
              </label>
              <label><span>${esc(t("Test IP Address"))}</span>
                <div style="display:flex;gap:6px;">
                  <input id="sd-ab-test-ip" placeholder="118.25.6.39" />
                  <button type="button" id="sd-ab-test-btn" class="btn sm primary">${esc(t("Test Key"))}</button>
                </div>
              </label>
            </div>
            <div id="sd-ab-test-result" class="hidden" style="margin-top:8px;padding:8px 10px;border-radius:var(--r-sm);background:var(--bg-subtle);border:1px solid var(--border);font-size:12px;"></div>
            <div class="inspector-row" style="margin-top:10px;">
              <label><span>${esc(t("High-Risk Action (≥ Block Score)"))}</span>
                <select id="sd-ab-act">
                  <option value="off">${esc(t("off — Score Only"))}</option>
                  <option value="monitor">${esc(t("monitor — Log Only"))}</option>
                  <option value="challenge">${esc(t("challenge — Force PoW"))}</option>
                  <option value="block">${esc(t("block — HTTP 403"))}</option>
                  <option value="evilpot">${esc(t("evilpot — Divert to Honeypot"))}</option>
                </select>
              </label>
              <label><span>${esc(t("Challenge Score (0-100)"))}</span><input id="sd-ab-ch" type="number" min="0" max="100" /></label>
              <label><span>${esc(t("Block Score (0-100)"))}</span><input id="sd-ab-blk" type="number" min="0" max="100" /></label>
              <label><span>${esc(t("Lookup Wait (ms)"))}</span><input id="sd-ab-wait" type="number" min="0" max="2000" /></label>
            </div>
            <div class="inspector-row" style="margin-top:10px;">
              <label><span>${esc(t("Max Age (days)"))}</span><input id="sd-ab-age" type="number" min="1" max="365" /></label>
              <label><span>${esc(t("Cache TTL (s)"))}</span><input id="sd-ab-ttl" type="number" min="300" max="86400" /></label>
              <label><span>${esc(t("Daily Quota Cap / Node"))}</span><input id="sd-ab-cap" type="number" min="10" /></label>
            </div>
            <div class="tri-list" style="margin-top:12px;">
              ${renderBinSlider({
                attrName: "data-sd-abrep-bin",
                attrVal: "report_enabled",
                label: t("Report Confirmed Attackers to AbuseIPDB"),
                sub: t("Off by default. Only honeypot-verified exploits that produced a new ban are submitted — at most one per IP per 24h, per AbuseIPDB's 15-minute per-IP rule"),
                val: false,
              })}
            </div>
            <div class="inspector-row" style="margin-top:10px;">
              <label><span>${esc(t("Daily Report Quota / Node"))}</span><input id="sd-abrep-q" type="number" min="1" max="1000" /></label>
              <label><span>${esc(t("Min Ban Level (1-8)"))}</span><input id="sd-abrep-lvl" type="number" min="1" max="8" /></label>
              <label><span>${esc(t("Category IDs (blank = auto)"))}</span><input id="sd-abrep-cats" placeholder="21,15" /></label>
            </div>
          </div>


        </div>`,
      onMount: (root) => {
        wireBinSliders(root, "data-sd-ab-bin", (f, v) => store.mutate((s) => { ensureAb(s)[f] = v; }, false));
        el("sd-ab-key")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).api_key = ev.target.value.trim(); }, false));
        el("sd-ab-test-ip")?.addEventListener("input", (ev) => { abuseTestIp = ev.target.value.trim(); });
        el("sd-ab-act")?.addEventListener("change", (ev) => store.mutate((s) => { ensureAb(s).high_risk_action = ev.target.value; }, false));
        el("sd-ab-ch")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).challenge_threshold = parseNum(ev.target.value, 25, 0, 100); }, false));
        el("sd-ab-blk")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).block_threshold = parseNum(ev.target.value, 75, 0, 100); }, false));
        el("sd-ab-age")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).max_age_days = parseNum(ev.target.value, 90, 1, 365); }, false));
        el("sd-ab-ttl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).cache_ttl_secs = parseNum(ev.target.value, 21600, 300, 86400); }, false));
        el("sd-ab-cap")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).max_daily_lookups = parseNum(ev.target.value, 900, 10); }, false));
        el("sd-ab-wait")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).lookup_wait_ms = parseNum(ev.target.value, 0, 0, 2000); }, false));
        wireBinSliders(root, "data-sd-abrep-bin", (f, v) => store.mutate((s) => { ensureAb(s)[f] = v; }, false));
        el("sd-abrep-q")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).report_daily_quota = parseNum(ev.target.value, 100, 1, 1000); }, false));
        el("sd-abrep-lvl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).report_min_offense_level = parseNum(ev.target.value, 1, 1, 8); }, false));
        el("sd-abrep-cats")?.addEventListener("input", (ev) => {
          const ids = ev.target.value
            .split(/[^0-9]+/)
            .map((v) => Number(v))
            .filter((v) => Number.isInteger(v) && v >= 1 && v <= 23);
          store.mutate((s) => { ensureAb(s).report_categories = [...new Set(ids)]; }, false);
        });
        el("sd-ab-test-btn")?.addEventListener("click", async () => {
          if (abuseTesting) return;
          abuseTesting = true;
          abuseTestResult = null;
          updateAbuseTestResultUI();
          try {
            const curAb = store.spec.defaults?.ingress?.abuseipdb || defaultAbuseIpDbConfig();
            abuseTestResult = await api("/api/security/abuseipdb/test", {
              method: "POST",
              body: JSON.stringify({
                api_key: curAb.api_key || "",
                ip: abuseTestIp || "118.25.6.39",
                max_age_days: curAb.max_age_days || 90,
              }),
            });
          } catch (e) {
            abuseTestResult = { error: e.message };
          } finally {
            abuseTesting = false;
            if (subTab === "intel") updateAbuseTestResultUI();
          }
        });


      },
    });
  }

  function updateAbuseTestResultUI() {
    const btn = el("sd-ab-test-btn");
    if (btn) {
      patchAttr(btn, "disabled", abuseTesting ? "disabled" : null);
      patchText(btn, abuseTesting ? t("Testing…") : t("Test Key"));
    }
    const box = el("sd-ab-test-result");
    if (!box) return;
    patchClass(box, "hidden", !abuseTestResult);
    if (!abuseTestResult) return;
    const html = abuseTestResult.error
      ? `<span class="pill err">ERR</span> ${esc(abuseTestResult.error)}`
      : `<span class="pill ${abuseTestResult.abuse_confidence_score >= 50 ? "err" : abuseTestResult.abuse_confidence_score >= 25 ? "warn" : "ok"}">Score ${esc(abuseTestResult.abuse_confidence_score)}/100</span>
         <code>${esc(abuseTestResult.ip_address)}</code> · ${esc(abuseTestResult.country_code || "-")} · ${esc(abuseTestResult.isp || "-")} · reports: ${esc(abuseTestResult.total_reports)}${abuseTestResult.is_tor ? ` <span class="pill warn">TOR</span>` : ""}`;
    patchHtml(box, html);
  }

  function updateIntelSubTab() {
    const defs = store.spec.defaults || defaultTopologyDefaults();
    const ig = defs.ingress || defaultTopologyDefaults().ingress;
    const ab = ig.abuseipdb || defaultAbuseIpDbConfig();
    const ep = ig.evilpot || defaultEvilpotConfig();
    const body = el("sec-sub-body");

    syncBinSliderUI(body, "data-sd-ab-bin", "enabled", ab.enabled);
    syncInputValue(el("sd-ab-key"), ab.api_key || "");
    syncInputValue(el("sd-ab-test-ip"), abuseTestIp);
    syncInputValue(el("sd-ab-act"), ab.high_risk_action || "block");
    syncInputValue(el("sd-ab-ch"), ab.challenge_threshold ?? 25);
    syncInputValue(el("sd-ab-blk"), ab.block_threshold ?? 75);
    syncInputValue(el("sd-ab-age"), ab.max_age_days ?? 90);
    syncInputValue(el("sd-ab-ttl"), ab.cache_ttl_secs ?? 21600);
    syncInputValue(el("sd-ab-cap"), ab.max_daily_lookups ?? 900);
    syncInputValue(el("sd-ab-wait"), ab.lookup_wait_ms ?? 0);
    syncBinSliderUI(body, "data-sd-abrep-bin", "report_enabled", ab.report_enabled);
    syncInputValue(el("sd-abrep-q"), ab.report_daily_quota ?? 100);
    syncInputValue(el("sd-abrep-lvl"), ab.report_min_offense_level ?? 1);
    syncInputValue(el("sd-abrep-cats"), (ab.report_categories || []).join(","));
    updateAbuseTestResultUI();

    syncInputValue(el("sd-ep-rot"), ep.rotation_interval_secs ?? 300);
    syncInputValue(el("sd-ep-slots"), ep.persona_slots ?? 16);
    syncInputValue(el("sd-ep-tconns"), ep.max_tarpit_connections ?? 256);
    syncInputValue(el("sd-ep-drip"), ep.tarpit_drip_bytes_per_sec ?? 256);
    syncInputValue(el("sd-ep-sqli"), ep.sqli_time_delay_ms ?? 2500);
    syncInputValue(el("sd-ep-maxs"), ep.max_tracked_sessions ?? 2048);
    syncInputValue(el("sd-ep-curl"), ep.canary_webhook_url || "");
    syncInputValue(el("sd-ep-decoys"), ep.identical_payload_decoy_hits ?? 3);
    syncInputValue(el("sd-ep-distinct"), ep.multi_step_min_distinct_requests ?? 2);
  }

  /* ==================== SUB-TAB: IP EXEMPTION LIST ==================== */

  function mountExemptShell(body) {
    createViewShell(body, {
      key: "exempt",
      html: `
        <div class="panel">
          <div class="panel-header"><h3>${esc(t("IP Exemption List"))}</h3></div>
          <textarea id="sd-exempt-ips" rows="9" spellcheck="false" placeholder="203.0.113.7&#10;10.0.0.0/8&#10;2001:db8::/32"></textarea>
          <p class="muted-sm" style="margin-top:8px;">
            ${esc(t("Warning: an address here is never intercepted, even if it is actively attacking. Only add ranges you control."))}
          </p>
        </div>`,
      onMount: () => {
        el("sd-exempt-ips")?.addEventListener("input", (ev) => {
          const list = ev.target.value
            .split(/[\s,]+/)
            .map((v) => v.trim())
            .filter(Boolean)
            .slice(0, 4096);
          store.mutate((s) => {
            if (!s.defaults) s.defaults = defaultTopologyDefaults();
            if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
            s.defaults.ingress.exempt_ips = list;
          }, false);
        });
      },
    });
  }

  function updateExemptSubTab() {
    const ig = store.spec.defaults?.ingress || defaultTopologyDefaults().ingress;
    syncInputValue(el("sd-exempt-ips"), (ig.exempt_ips || []).join("\n"));
  }

  /* ==================== SUB-TAB: BANS ==================== */

  function maxBanTtlHours() {
    const secs = Number(store.spec.defaults?.ingress?.auto_ban?.max_ban_ttl_secs ?? 86400);
    const hours = (Number.isFinite(secs) ? secs : 86400) / 3600;
    return Math.max(0.017, Math.round(hours * 1000) / 1000);
  }

  function ensureAutoBan(s) {
    if (!s.defaults) s.defaults = defaultTopologyDefaults();
    if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
    if (!s.defaults.ingress.auto_ban) s.defaults.ingress.auto_ban = defaultAutoBanConfig();
    return s.defaults.ingress.auto_ban;
  }

  function currentAutoBan() {
    const raw = store.spec.defaults?.ingress?.auto_ban;
    return { ...defaultAutoBanConfig(), ...(raw && typeof raw === "object" ? raw : {}) };
  }

  function autoBanTtlMinutes(ab) {
    return Math.min(1440, Math.max(1, Math.round(Number(ab.ban_ttl_secs ?? 1800) / 60)));
  }

  function autoBanMaxMinutes(ab) {
    const ttl = autoBanTtlMinutes(ab);
    return Math.min(10080, Math.max(ttl, Math.round(Number(ab.max_ban_ttl_secs ?? 86400) / 60)));
  }

  async function loadBans() {
    if (!api) return;
    bansLoading = true;
    updateBansLiveSection();
    try {
      const qs = new URLSearchParams({ limit: "200" });
      if (bansStatus !== "all") qs.set("status", bansStatus);
      if (bansQuery.trim()) qs.set("q", bansQuery.trim());
      bansData = await api(`/api/bans?${qs.toString()}`);
    } catch (e) {
      showToast(e.message, true);
    } finally {
      bansLoading = false;
      if (subTab === "bans") updateBansLiveSection();
    }
  }

  async function submitBan() {
    if (!api || bansBusy) return;
    const target = banForm.target.trim();
    if (!target) {
      showToast(t("Enter a ban target first"), true);
      return;
    }
    bansBusy = true;
    updateBansLiveSection();
    try {
      const ttl_secs = Math.round(parseNum(banForm.ttl_hours, 24, 0.017, maxBanTtlHours()) * 3600);
      const res = await api("/api/security/ban", {
        method: "POST",
        body: JSON.stringify({
          kind: banForm.kind,
          target,
          reason: banForm.reason,
          ttl_secs,
          node_tag: banForm.node_tag || null,
        }),
      });
      const nodes = res.nodes || [];
      const okCnt = nodes.filter((n) => n.ok).length;
      if (okCnt === 0) {
        const err = nodes.map((n) => n.error).filter(Boolean)[0];
        throw new Error(err || t("Ban failed on all Ingress nodes"));
      }
      showToast(t("Ban applied on {ok}/{total} Ingress node(s)", { ok: okCnt, total: nodes.length }));
      banForm.target = "";
      banForm.reason = "";
      syncBanDraftFlag();
      syncInputValue(el("ban-target"), "");
      syncInputValue(el("ban-reason"), "");
      await loadBans();
    } catch (e) {
      showToast(e.message, true);
    } finally {
      bansBusy = false;
      if (subTab === "bans") updateBansLiveSection();
    }
  }

  async function unbanTarget(kind, target, nodeTag) {
    if (!api || bansBusy) return;
    openModal({
      title: t("Unban"),
      bodyHtml: `<p>${esc(t("Remove this ban? The target can reach the edge again immediately."))}</p>
        <p class="muted-sm" style="margin-top:8px;"><code>${esc(kind)}</code> · <code>${esc(target)}</code>${nodeTag ? ` · ${esc(nodeTag)}` : ""}</p>`,
      actions: [
        { label: t("Cancel"), cls: "ghost" },
        {
          label: t("Unban"),
          cls: "danger",
          onClick: async () => {
            bansBusy = true;
            updateBansLiveSection();
            try {
              const res = await api("/api/security/unban", {
                method: "POST",
                body: JSON.stringify({ kind, target, node_tag: nodeTag || null }),
              });
              showToast(t("Unban dispatched to {n} Ingress node(s)", { n: (res.nodes || []).length }));
              await loadBans();
            } catch (e) {
              showToast(e.message, true);
            } finally {
              bansBusy = false;
              if (subTab === "bans") updateBansLiveSection();
            }
          },
        },
      ],
    });
  }

  function mountBansShell(body) {
    createViewShell(body, {
      key: "bans",
      html: `
        <div class="defaults-workspace">
          <div class="panel">
            <div class="panel-header">
              <h3>${esc(t("Evilpot Honeypot Engine"))}</h3>
              <span class="muted-sm">${esc(t("Active when a WAF or AbuseIPDB policy routes traffic to evilpot"))}</span>
            </div>
            <div class="inspector-row">
              <label><span>${esc(t("Identical-Payload Decoy Hits"))}</span><input id="sd-ep-decoys" type="number" min="0" max="100" /></label>
              <label><span>${esc(t("Distinct Attacks Before Ban"))}</span><input id="sd-ep-distinct" type="number" min="2" max="64" /></label>
              <label><span>${esc(t("Canary Webhook Base URL"))}</span><input id="sd-ep-curl" placeholder="https://canary.internal.example.com/t" /></label>
            </div>
            <p class="muted-sm" style="margin-top:6px;">
              ${esc(t("Repeated identical payloads receive a decoy up to the decoy limit, then return a real 403 with Ray ID for false-positive review. Distinct attack payloads escalate to an automatic ban."))}
            </p>
            <details class="ef-advanced" style="margin-top:10px;">
              <summary>${esc(t("Advanced Honeypot Persona & Tarpit Tuning"))}</summary>
              <div class="ef-advanced-body">
                <div class="inspector-row">
                  <label><span>${esc(t("Persona Rotation (s)"))}</span><input id="sd-ep-rot" type="number" min="60" /></label>
                  <label><span>${esc(t("Persona Slots"))}</span><input id="sd-ep-slots" type="number" min="1" max="32" /></label>
                  <label><span>${esc(t("Max Tarpit Conns"))}</span><input id="sd-ep-tconns" type="number" min="1" max="256" /></label>
                  <label><span>${esc(t("Tarpit Drip (B/s)"))}</span><input id="sd-ep-drip" type="number" min="16" max="16384" /></label>
                </div>
                <div class="inspector-row" style="margin-top:10px;">
                  <label><span>${esc(t("SQLi Blind Delay (ms)"))}</span><input id="sd-ep-sqli" type="number" min="100" max="5000" /></label>
                  <label><span>${esc(t("Max Tracked Sessions"))}</span><input id="sd-ep-maxs" type="number" min="16" max="4096" /></label>
                </div>
              </div>
            </details>
          </div>

          <div class="dashboard-grid-2">
            <div class="panel">
              <div class="panel-header"><h3>${esc(t("Automatic Ban Policy"))}</h3></div>
              <div class="inspector-row" style="margin-bottom:10px;">
                <label><span>${esc(t("Initial Ban TTL (minutes)"))}</span>
                  <input id="ab-policy-ttl-min" type="number" min="1" max="1440" step="1" />
                </label>
                <label><span>${esc(t("Max Ban TTL (minutes)"))}</span>
                  <input id="ab-policy-max-min" type="number" min="1" max="10080" step="1" />
                </label>
                <label><span>${esc(t("Confirm Hits"))}</span>
                  <input id="ab-policy-hits" type="number" min="1" max="50" step="1" />
                </label>
              </div>
              <p class="muted-sm" style="margin-bottom:10px;">
                ${esc(t("Confirm Hits counts distinct WAF or scanner payloads per IP within 5 minutes before banning. Honeypot-confirmed exploits ban immediately."))}
              </p>
              <div class="tri-list">
                ${renderBinSlider({ attrName: "data-ban-policy-bin", attrVal: "enabled", label: t("Enable Automatic Banning"), val: true })}
                ${renderBinSlider({ attrName: "data-ban-policy-bin", attrVal: "ban_fingerprints", label: t("Ban Attacker Fingerprints (JS / TLS+UA)"), val: true })}
                ${renderBinSlider({ attrName: "data-ban-policy-bin", attrVal: "drop_at_tcp", label: "TCP Drop", val: true })}
              </div>
            </div>

            <div class="panel">
              <div class="panel-header"><h3>${esc(t("Manual Ban"))}</h3></div>
              <div class="inspector-row">
                <label><span>${esc(t("Kind"))}</span>
                  <select id="ban-kind">
                    <option value="ip">${esc(t("IP Address"))}</option>
                    <option value="js_fp">${esc(t("JS Fingerprint"))}</option>
                    <option value="composite_fp">${esc(t("Composite TLS+UA FP"))}</option>
                  </select>
                </label>
                <label><span>${esc(t("Ingress Node"))}</span>
                  <select id="ban-node"></select>
                </label>
              </div>
              <div class="inspector-row" style="margin-top:10px;">
                <label><span>${esc(t("Target"))}</span>
                  <input id="ban-target" spellcheck="false" placeholder="${esc(t("198.51.100.7 or 2001:db8::7"))}" />
                </label>
                <label><span>${esc(t("TTL (hours)"))}</span>
                  <input id="ban-ttl" type="number" min="0.017" step="0.5" />
                </label>
              </div>
              <div style="display:flex;gap:10px;align-items:flex-end;margin-top:10px;">
                <label style="flex:1;"><span>${esc(t("Reason (optional)"))}</span>
                  <input id="ban-reason" maxlength="128" placeholder="${esc(t("manual dashboard ban"))}" />
                </label>
                <button type="button" id="btn-ban-submit" class="btn primary">${esc(t("Ban"))}</button>
              </div>
            </div>
          </div>

          <div class="kpi-grid">
            ${renderKpiCard({ id: "ban-kpi-ip", label: t("Active IP Bans"), value: "0" })}
            ${renderKpiCard({ id: "ban-kpi-fp", label: t("Active FP Bans"), value: "0", sub: t("JS / composite fingerprints") })}
            ${renderKpiCard({ id: "ban-kpi-total", label: t("Total Bans"), value: "0" })}
            ${renderKpiCard({ id: "ban-kpi-hits", label: t("Blocked Hits"), value: "0" })}
          </div>

          <div class="panel">
            <div class="fp-search-bar" style="margin-bottom:12px;">
              <label style="flex:2;min-width:200px;"><span>${esc(t("Search…"))}</span>
                <input id="ban-search" type="search" value="${esc(bansQuery)}" placeholder="${esc(t("Target, reason, node…"))}" />
              </label>
              <label><span>${esc(t("Status"))}</span>
                <select id="ban-status">
                  <option value="all">${esc(t("All Status"))}</option>
                  <option value="active">${esc(t("Active"))}</option>
                  <option value="expired">${esc(t("Expired"))}</option>
                  <option value="unbanned">${esc(t("Unbanned"))}</option>
                </select>
              </label>
              <button type="button" id="btn-bans-refresh" class="btn sm">${esc(t("Refresh"))}</button>
            </div>
            <div class="table-scroll">
              <table class="table">
                <thead>
                  <tr>
                    <th>${esc(t("Status"))}</th>
                    <th>${esc(t("Kind"))}</th>
                    <th>${esc(t("Target"))}</th>
                    <th>${esc(t("Node"))}</th>
                    <th>${esc(t("Reason"))}</th>
                    <th>${esc(t("Banned"))}</th>
                    <th>${esc(t("Expires"))}</th>
                    <th>${esc(t("Hits"))}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody id="sec-bans-tbody"></tbody>
              </table>
            </div>
          </div>
        </div>`,
      onMount: (root) => {
        el("ban-kind")?.addEventListener("change", (ev) => {
          banForm.kind = ev.target.value;
          patchAttr(
            el("ban-target"),
            "placeholder",
            banForm.kind === "ip" ? t("198.51.100.7 or 2001:db8::7") : t("Exact fingerprint hash")
          );
        });
        el("ban-target")?.addEventListener("input", (ev) => {
          banForm.target = ev.target.value;
          syncBanDraftFlag();
        });
        el("ban-reason")?.addEventListener("input", (ev) => {
          banForm.reason = ev.target.value;
          syncBanDraftFlag();
        });
        el("ban-ttl")?.addEventListener("input", (ev) => {
          banForm.ttl_hours = parseNum(ev.target.value, 24, 0.017, maxBanTtlHours());
        });
        el("ban-node")?.addEventListener("change", (ev) => {
          banForm.node_tag = ev.target.value;
        });
        el("btn-ban-submit")?.addEventListener("click", submitBan);
        el("btn-bans-refresh")?.addEventListener("click", () => loadBans());
        el("ban-status")?.addEventListener("change", (ev) => {
          bansStatus = ev.target.value;
          loadBans();
        });
        el("ban-search")?.addEventListener("input", (ev) => {
          bansQuery = ev.target.value;
          debouncedBanSearch();
        });
        el("ban-search")?.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") {
            ev.preventDefault();
            debouncedBanSearch.cancel();
            bansQuery = ev.target.value;
            loadBans();
          }
        });
        el("ab-policy-ttl-min")?.addEventListener("input", (ev) => {
          const mins = parseNum(ev.target.value, 30, 1, 1440);
          store.mutate((s) => {
            const a = ensureAutoBan(s);
            a.ban_ttl_secs = mins * 60;
            a.max_ban_ttl_secs = Math.max(Number(a.max_ban_ttl_secs) || 0, mins * 60);
          }, false);
          patchAttr(el("ab-policy-max-min"), "min", String(mins));
        });
        el("ab-policy-max-min")?.addEventListener("input", (ev) => {
          const mins = parseNum(ev.target.value, autoBanTtlMinutes(currentAutoBan()), 1, 10080);
          store.mutate((s) => {
            const a = ensureAutoBan(s);
            a.max_ban_ttl_secs = Math.max(mins, Math.round(Number(a.ban_ttl_secs || 1800) / 60)) * 60;
          }, false);
        });
        el("ab-policy-max-min")?.addEventListener("blur", (ev) => {
          const mins = autoBanMaxMinutes(currentAutoBan());
          ev.target.value = String(mins);
        });
        el("sd-ep-rot")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).rotation_interval_secs = parseNum(ev.target.value, 300, 60); }, false));
        el("sd-ep-slots")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).persona_slots = parseNum(ev.target.value, 16, 1, 32); }, false));
        el("sd-ep-tconns")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).max_tarpit_connections = parseNum(ev.target.value, 256, 1, 256); }, false));
        el("sd-ep-drip")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).tarpit_drip_bytes_per_sec = parseNum(ev.target.value, 256, 16, 16384); }, false));
        el("sd-ep-sqli")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).sqli_time_delay_ms = parseNum(ev.target.value, 2500, 100, 5000); }, false));
        el("sd-ep-maxs")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).max_tracked_sessions = parseNum(ev.target.value, 2048, 16, 4096); }, false));
        el("sd-ep-curl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).canary_webhook_url = ev.target.value.trim().slice(0, 256); }, false));
        el("sd-ep-decoys")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).identical_payload_decoy_hits = parseNum(ev.target.value, 3, 0, 100); }, false));
        el("sd-ep-distinct")?.addEventListener("input", (ev) => store.mutate((s) => { ensureEp(s).multi_step_min_distinct_requests = parseNum(ev.target.value, 2, 2, 64); }, false));
        el("ab-policy-hits")?.addEventListener("input", (ev) => {
          const hits = parseNum(ev.target.value, 4, 1, 50);
          store.mutate((s) => { ensureAutoBan(s).confirm_hits = hits; }, false);
        });
        wireBinSliders(root, "data-ban-policy-bin", (key, val) => {
          store.mutate((s) => { ensureAutoBan(s)[key] = val; }, false);
        });
      },
    });
  }

  function updateBansLiveSection() {
    const sum = bansData?.summary || {};
    const items = bansData?.items || [];

    patchText(el("ban-kpi-ip-val"), String(sum.active_ip_bans ?? 0));
    patchText(el("ban-kpi-fp-val"), String(sum.active_fp_bans ?? 0));
    patchText(el("ban-kpi-total-val"), String(sum.total_bans ?? bansData?.total_matched ?? 0));
    patchText(el("ban-kpi-total-sub"), t("Expired {e} · Unbanned {u}", { e: sum.expired_bans ?? 0, u: sum.unbanned_bans ?? 0 }));
    patchText(el("ban-kpi-hits-val"), (sum.total_hits_blocked ?? 0).toLocaleString());
    patchText(
      el("ban-kpi-hits-sub"),
      bansData?.last_pulled_at ? t("Updated {t}", { t: formatDateTime(bansData.last_pulled_at) }) : t("No telemetry yet")
    );

    patchAttr(el("btn-ban-submit"), "disabled", bansBusy ? "disabled" : null);
    const refBtn = el("btn-bans-refresh");
    if (refBtn) {
      patchAttr(refBtn, "disabled", bansLoading ? "disabled" : null);
      patchText(refBtn, bansLoading ? t("Refreshing…") : t("Refresh"));
    }

    const tbody = el("sec-bans-tbody");
    if (!tbody) return;
    reconcileList(tbody, items, {
      getKey: (b, idx) => `${b.kind}:${b.target}:${b.node_tag || ""}:${b.banned_at_unix || idx}`,
      emptyHtml: `<tr><td colspan="9" class="muted">${bansLoading ? esc(t("Loading…")) : esc(t("No bans match the current filter."))}</td></tr>`,
      create: () => {
        const tr = document.createElement("tr");
        tr.className = "fp-table-row";
        tr.innerHTML = `
          <td><span class="pill" data-b-st></span></td>
          <td><span class="pill" data-b-kind></span></td>
          <td style="max-width:260px;"><code data-b-target style="word-break:break-all;"></code></td>
          <td data-b-node></td>
          <td data-b-reason style="max-width:260px;"></td>
          <td class="muted-sm" data-b-at></td>
          <td class="muted-sm" data-b-exp></td>
          <td data-b-hits></td>
          <td><button type="button" class="btn sm ghost hidden" data-b-unban>${esc(t("Unban"))}</button></td>`;
        tr.querySelector("[data-b-unban]").addEventListener("click", () => {
          if (tr._banRec) unbanTarget(tr._banRec.kind, tr._banRec.target, tr._banRec.node_tag || "");
        });
        return tr;
      },
      update: (tr, b) => {
        tr._banRec = b;
        const status = b.status || "active";
        const stEl = tr.querySelector("[data-b-st]");
        if (stEl) {
          stEl.className = `pill ${status === "active" ? "ok" : status === "unbanned" ? "warn" : ""}`;
          patchText(stEl, status === "active" ? t("Active") : status === "unbanned" ? t("Unbanned") : t("Expired"));
        }
        patchText(tr.querySelector("[data-b-kind]"), b.kind);
        patchText(tr.querySelector("[data-b-target]"), b.target);
        patchText(tr.querySelector("[data-b-node]"), b.node_tag || "-");
        patchText(tr.querySelector("[data-b-reason]"), b.reason || "-");
        patchText(tr.querySelector("[data-b-at]"), formatDateTime(b.banned_at_unix));
        patchText(tr.querySelector("[data-b-exp]"), formatDateTime(b.expires_at_unix));
        patchText(tr.querySelector("[data-b-hits]"), (b.hits_blocked ?? 0).toLocaleString());
        const uBtn = tr.querySelector("[data-b-unban]");
        patchClass(uBtn, "hidden", status !== "active");
        patchAttr(uBtn, "disabled", bansBusy ? "disabled" : null);
      },
    });
  }

  function updateBansSubTab() {
    const ig = store.spec.defaults?.ingress || defaultTopologyDefaults().ingress;
    const ep = ig.evilpot || defaultEvilpotConfig();
    syncInputValue(el("sd-ep-rot"), ep.rotation_interval_secs ?? 300);
    syncInputValue(el("sd-ep-slots"), ep.persona_slots ?? 16);
    syncInputValue(el("sd-ep-tconns"), ep.max_tarpit_connections ?? 256);
    syncInputValue(el("sd-ep-drip"), ep.tarpit_drip_bytes_per_sec ?? 256);
    syncInputValue(el("sd-ep-sqli"), ep.sqli_time_delay_ms ?? 2500);
    syncInputValue(el("sd-ep-maxs"), ep.max_tracked_sessions ?? 2048);
    syncInputValue(el("sd-ep-curl"), ep.canary_webhook_url || "");
    syncInputValue(el("sd-ep-decoys"), ep.identical_payload_decoy_hits ?? 3);
    syncInputValue(el("sd-ep-distinct"), ep.multi_step_min_distinct_requests ?? 2);
    const ab = currentAutoBan();
    const nodes = ingressNodes();
    const body = el("sec-sub-body");

    syncInputValue(el("ab-policy-ttl-min"), autoBanTtlMinutes(ab));
    patchAttr(el("ab-policy-max-min"), "min", String(autoBanTtlMinutes(ab)));
    syncInputValue(el("ab-policy-max-min"), autoBanMaxMinutes(ab));
    syncInputValue(el("ab-policy-hits"), Math.min(50, Math.max(1, Number(ab.confirm_hits ?? 4))));
    syncBinSliderUI(body, "data-ban-policy-bin", "enabled", ab.enabled !== false);
    syncBinSliderUI(body, "data-ban-policy-bin", "ban_fingerprints", ab.ban_fingerprints !== false);
    syncBinSliderUI(body, "data-ban-policy-bin", "drop_at_tcp", ab.drop_at_tcp !== false);

    syncInputValue(el("ban-kind"), banForm.kind);
    patchAttr(
      el("ban-target"),
      "placeholder",
      banForm.kind === "ip" ? t("198.51.100.7 or 2001:db8::7") : t("Exact fingerprint hash")
    );
    syncInputValue(el("ban-target"), banForm.target);
    syncInputValue(el("ban-reason"), banForm.reason);
    patchAttr(el("ban-ttl"), "max", String(maxBanTtlHours()));
    syncInputValue(el("ban-ttl"), Math.min(banForm.ttl_hours, maxBanTtlHours()));
    syncSelectOptions(
      el("ban-node"),
      [["", t("All Ingress Nodes")], ...nodes.map(([tag]) => [tag, tag])],
      banForm.node_tag
    );
    syncInputValue(el("ban-search"), bansQuery);
    syncInputValue(el("ban-status"), bansStatus);

    updateBansLiveSection();
  }

  /* ==================== SUB-TAB: GEOIP DB ==================== */

  function ensureGeoIp(s) {
    if (!s.defaults) s.defaults = defaultTopologyDefaults();
    if (!s.defaults.ingress) s.defaults.ingress = defaultTopologyDefaults().ingress;
    if (!s.defaults.ingress.geoip) s.defaults.ingress.geoip = defaultGeoIpConfig();
    return s.defaults.ingress.geoip;
  }

  async function loadGeoIpStatus() {
    if (!api) return;
    geoipLoading = true;
    try {
      geoipData = await api("/api/security/geoip/status");
    } catch (e) {
      showToast(e.message, true);
    } finally {
      geoipLoading = false;
      if (subTab === "geoip") updateGeoIpLiveSection();
    }
  }

  async function syncGeoIp(nodeTag = null, force = true) {
    if (!api || geoipSyncing) return;
    geoipSyncing = true;
    updateSubtabBar();
    updateGeoIpLiveSection();
    try {
      const res = await api("/api/security/geoip/sync", {
        method: "POST",
        body: JSON.stringify({ node_tag: nodeTag || null, force }),
      });
      const okCnt = (res.nodes || []).filter((n) => n.ok).length;
      showToast(t("GeoIP synced on {ok}/{total} Ingress node(s)", { ok: okCnt, total: (res.nodes || []).length }));
      await loadGeoIpStatus();
    } catch (e) {
      showToast(e.message, true);
    } finally {
      geoipSyncing = false;
      updateSubtabBar();
      if (subTab === "geoip") updateGeoIpLiveSection();
    }
  }

  function mountGeoIpShell(body) {
    createViewShell(body, {
      key: "geoip",
      html: `
        <div class="defaults-workspace">
          <div class="kpi-grid">
            ${renderKpiCard({ id: "geo-kpi-nodes", label: t("Nodes Loaded"), value: "0 / 0" })}
            ${renderKpiCard({ id: "geo-kpi-v4", label: "IPv4 Ranges", value: "0" })}
            ${renderKpiCard({ id: "geo-kpi-v6", label: "IPv6 Ranges", value: "0" })}
            ${renderKpiCard({ id: "geo-kpi-upd", label: t("Telemetry Updated"), value: "—" })}
          </div>

          <div class="dashboard-grid-2">
            <div class="panel">
              <div class="panel-header"><h3>${esc(t("Cluster GeoIP Auto-Pull Settings (CC0 Free DB)"))}</h3></div>
              <div class="tri-list" style="margin-bottom:10px;">
                ${renderBinSlider({ attrName: "data-geoip-bin", attrVal: "enabled", label: t("Enable Local GeoIP Engine on Ingress Nodes"), val: true })}
                ${renderBinSlider({ attrName: "data-geoip-bin", attrVal: "auto_update", label: t("Background Auto-Update"), val: true })}
              </div>
              <div class="inspector-row">
                <label><span>${esc(t("Refresh Interval (hours, 6–720)"))}</span><input id="geoip-interval" type="number" min="6" max="720" /></label>
                <label><span>${esc(t("Optional Cache Dir Override"))}</span><input id="geoip-cache-dir" placeholder="(default: <segment_dir>/geoip)" /></label>
              </div>
              <div class="inspector-row" style="margin-top:10px;">
                <label><span>Custom IPv4 CSV HTTPS URL</span><input id="geoip-v4-url" placeholder="(default built-in CC0 mirrors)" /></label>
                <label><span>Custom IPv6 CSV HTTPS URL</span><input id="geoip-v6-url" placeholder="(default built-in CC0 mirrors)" /></label>
              </div>
            </div>

            <div class="panel">
              <div class="panel-header"><h3>${esc(t("Live Node GeoIP Lookup Tester"))}</h3></div>
              <div class="inspector-row">
                <label><span>IP Address</span><input id="geoip-test-ip" placeholder="1.1.1.1 / 114.114.114.114 / 2001:4860:4860::8888" /></label>
                <label><span>Ingress Node</span>
                  <select id="geoip-test-node"></select>
                </label>
              </div>
              <div class="btn-row" style="margin-top:12px;">
                <button type="button" id="btn-geoip-lookup" class="btn primary">${esc(t("Lookup IP"))}</button>
              </div>
              <div id="geoip-lookup-result" class="hidden" style="margin-top:12px;padding:10px 12px;border-radius:var(--r-md);background:var(--bg-subtle);border:1px solid var(--border);display:flex;gap:8px;align-items:center;flex-wrap:wrap;"></div>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>${esc(t("Per-Ingress GeoIP Database Status"))}</h3></div>
            <div class="table-scroll">
              <table class="table">
                <thead><tr><th>Node</th><th>State</th><th>IPv4</th><th>IPv6</th><th>Updated</th><th>Source / Error</th><th>Action</th></tr></thead>
                <tbody id="geoip-nodes-tbody"></tbody>
              </table>
            </div>
          </div>
        </div>`,
      onMount: (root) => {
        wireBinSliders(root, "data-geoip-bin", (f, v) => {
          store.mutate((s) => { ensureGeoIp(s)[f] = v; }, false);
        });
        el("geoip-interval")?.addEventListener("input", (ev) => {
          store.mutate((s) => { ensureGeoIp(s).update_interval_hours = parseNum(ev.target.value, 168, 6, 720); }, false);
        });
        el("geoip-cache-dir")?.addEventListener("input", (ev) => {
          store.mutate((s) => { ensureGeoIp(s).cache_dir = ev.target.value.trim() || null; }, false);
        });
        el("geoip-v4-url")?.addEventListener("input", (ev) => {
          store.mutate((s) => { ensureGeoIp(s).ipv4_url = ev.target.value.trim() || null; }, false);
        });
        el("geoip-v6-url")?.addEventListener("input", (ev) => {
          store.mutate((s) => { ensureGeoIp(s).ipv6_url = ev.target.value.trim() || null; }, false);
        });
        el("geoip-test-ip")?.addEventListener("input", (ev) => {
          geoLookupIp = ev.target.value;
          syncGeoLookupDraftFlag();
        });
        el("geoip-test-node")?.addEventListener("change", (ev) => {
          geoLookupNode = ev.target.value || "all";
        });
        const runLookup = async () => {
          const ip = (el("geoip-test-ip")?.value || geoLookupIp).trim();
          const node = el("geoip-test-node")?.value || geoLookupNode || "all";
          if (!ip) {
            showToast("Enter an IP address first", true);
            return;
          }
          try {
            geoLookupResult = await api(`/api/security/geoip/lookup?ip=${encodeURIComponent(ip)}&node=${encodeURIComponent(node)}`);
            updateGeoLookupResultUI();
          } catch (e) {
            showToast(e.message, true);
          }
        };
        el("btn-geoip-lookup")?.addEventListener("click", runLookup);
        el("geoip-test-ip")?.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter") { ev.preventDefault(); runLookup(); }
        });
      },
    });
  }

  function updateGeoLookupResultUI() {
    const box = el("geoip-lookup-result");
    if (!box) return;
    patchClass(box, "hidden", !geoLookupResult);
    if (!geoLookupResult) return;
    const html = `
      <span class="pill ${geoLookupResult.ok ? "ok" : "err"}">${esc(geoLookupResult.node_tag || "-")}</span>
      <code>${esc(geoLookupResult.ip)}</code>
      ${
        geoLookupResult.country
          ? `<span class="pill info">${esc(geoLookupResult.country)} · ${esc(geoLookupResult.continent || "-")}</span>`
          : `<span class="pill warn">${geoLookupResult.is_private ? "Private / Loopback" : "Unknown / Unloaded"}</span>`
      }
      ${geoLookupResult.error ? `<span class="pill err">${esc(geoLookupResult.error)}</span>` : ""}`;
    patchHtml(box, html);
  }

  function updateGeoIpLiveSection() {
    const sum = geoipData?.summary || { total_ingress_nodes: 0, loaded_nodes: 0, max_ipv4_ranges: 0, max_ipv6_ranges: 0 };
    const nodes = geoipData?.nodes || [];

    patchText(el("geo-kpi-nodes-val"), `${sum.loaded_nodes} / ${sum.total_ingress_nodes}`);
    patchText(el("geo-kpi-v4-val"), (sum.max_ipv4_ranges || 0).toLocaleString());
    patchText(el("geo-kpi-v6-val"), (sum.max_ipv6_ranges || 0).toLocaleString());
    patchText(el("geo-kpi-upd-val"), geoipData?.last_pulled_at ? formatDateTime(geoipData.last_pulled_at) : geoipLoading ? "…" : "—");

    const tbody = el("geoip-nodes-tbody");
    if (!tbody) return;
    reconcileList(tbody, nodes, {
      getKey: (n) => n.node_tag,
      emptyHtml: `<tr><td colspan="7" class="muted">${geoipLoading ? "Loading…" : "No ingress GeoIP status reported yet."}</td></tr>`,
      create: (n) => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><code data-gn-tag></code></td>
          <td><span class="pill" data-gn-st></span></td>
          <td data-gn-v4></td>
          <td data-gn-v6></td>
          <td style="white-space:nowrap;" data-gn-upd></td>
          <td style="max-width:300px;word-break:break-all;" data-gn-src></td>
          <td><button type="button" class="btn sm" data-gn-sync>Sync</button></td>`;
        tr.querySelector("[data-gn-sync]").addEventListener("click", () => syncGeoIp(n.node_tag, true));
        return tr;
      },
      update: (tr, n) => {
        patchText(tr.querySelector("[data-gn-tag]"), n.node_tag);
        const stEl = tr.querySelector("[data-gn-st]");
        if (stEl) {
          stEl.className = `pill ${n.loaded ? "ok" : n.enabled ? "warn" : ""}`;
          patchText(stEl, n.loaded ? "Loaded" : n.enabled ? "Pending" : "Disabled");
        }
        patchText(tr.querySelector("[data-gn-v4]"), (n.ipv4_ranges || 0).toLocaleString());
        patchText(tr.querySelector("[data-gn-v6]"), (n.ipv6_ranges || 0).toLocaleString());
        patchText(tr.querySelector("[data-gn-upd]"), n.updated_at ? formatDateTime(n.updated_at) : "—");
        const srcHtml =
          (n.source ? `<div class="muted-sm"><code>${esc(n.source)}</code></div>` : "") +
          (n.last_error ? `<div class="error" style="font-size:11.5px;">${esc(n.last_error)}</div>` : "");
        patchHtml(tr.querySelector("[data-gn-src]"), srcHtml || `<span class="muted-sm">—</span>`);
        patchAttr(tr.querySelector("[data-gn-sync]"), "disabled", geoipSyncing ? "disabled" : null);
      },
    });
  }

  function updateGeoIpSubTab() {
    const gcfg = store.spec.defaults?.ingress?.geoip || defaultGeoIpConfig();
    const ingNodes = ingressNodes();
    const body = el("sec-sub-body");

    syncBinSliderUI(body, "data-geoip-bin", "enabled", gcfg.enabled !== false);
    syncBinSliderUI(body, "data-geoip-bin", "auto_update", gcfg.auto_update !== false);
    syncInputValue(el("geoip-interval"), gcfg.update_interval_hours ?? 168);
    syncInputValue(el("geoip-cache-dir"), gcfg.cache_dir || "");
    syncInputValue(el("geoip-v4-url"), gcfg.ipv4_url || "");
    syncInputValue(el("geoip-v6-url"), gcfg.ipv6_url || "");
    syncInputValue(el("geoip-test-ip"), geoLookupIp);
    syncSelectOptions(
      el("geoip-test-node"),
      [["all", t("Auto (First Loaded Ingress)")], ...ingNodes.map(([tag]) => [tag, tag])],
      geoLookupNode
    );
    updateGeoLookupResultUI();
    updateGeoIpLiveSection();
  }

  /* ==================== SUB-TAB: CUSTOM PAGES ==================== */

  const BUILTIN_PAGE_CSS =
    ":root{color-scheme:light dark;--bg:#ffffff;--text:#1a1a1a;--line:#1a1a1a;--muted:#6a6a6a;--soft:#f2f2f2;--track:#e4e4e4;--accent:#C40233;--accent-ink:#ffffff;--danger:#c40233}" +
    "@media (prefers-color-scheme:dark){:root{--bg:#121212;--text:#ededed;--line:#5a5a5a;--muted:#8c8c8c;--soft:#1e1e1e;--track:#2b2b2b;--danger:#e0737c}}" +
    ".page.is-429{--accent:#9A6A00;--accent-ink:#ffffff}" +
    ".page.is-4xx{--accent:#C40233;--accent-ink:#ffffff}" +
    ".page.is-5xx{--accent:#7E0C1A;--accent-ink:#ffffff}" +
    "@media (prefers-color-scheme:dark){.page.is-429{--accent:#DCA93F;--accent-ink:#121212}.page.is-4xx{--accent:#E4595F;--accent-ink:#121212}.page.is-5xx{--accent:#C2606A;--accent-ink:#121212}}" +
    "*{box-sizing:border-box}" +
    "body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font-family:ui-monospace,'Sarasa Mono SC','Cascadia Code',Menlo,Consolas,monospace;font-size:14px;line-height:1.5}" +
    ".page{position:relative;min-height:100vh;display:flex;align-items:center;padding:64px min(9vw,120px)}" +
    ".col{position:relative;z-index:1;width:min(520px,100%)}" +
    ".tag{display:inline-block;padding:4px 9px;background:var(--accent);color:var(--accent-ink);font-size:10px;font-weight:900;letter-spacing:.2em;text-transform:uppercase}" +
    "h1{margin:12px 0 0;font-size:clamp(22px,4.6vw,40px);line-height:1.05;font-weight:900;text-transform:uppercase;letter-spacing:.01em}" +
    ".rule{height:1px;margin:22px 0 0;background:var(--line);opacity:.5}" +
    ".detail{margin:20px 0 0;max-width:42ch;color:var(--muted);font-size:15px;line-height:1.7}" +
    ".meta{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 28px;margin:32px 0 0;padding:0}" +
    ".meta div{display:flex;flex-direction:column;gap:3px}" +
    ".meta dt{margin:0;font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}" +
    ".meta dd{margin:0;font-size:13px;font-weight:900}" +
    ".retry{display:flex;align-items:center;gap:14px;margin:26px 0 0}" +
    ".retry span{font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);white-space:nowrap}" +
    ".retry i{position:relative;flex:1;height:6px;background:var(--track);overflow:hidden}" +
    ".retry i::after{content:'';position:absolute;top:0;bottom:0;left:0;background:var(--accent);animation:load var(--d,12s) linear forwards}" +
    "@keyframes load{from{width:0}to{width:100%}}" +
    ".foot{display:flex;justify-content:space-between;gap:16px;margin:52px 0 0;font-size:10px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);opacity:.75}" +
    ".track{position:relative;height:6px;margin:26px 0 0;background:var(--track);overflow:hidden}" +
    ".bar{width:15%;height:100%;background:var(--accent)}" +
    ".error{margin:20px 0 0;max-width:42ch;color:var(--danger);font-size:12px;line-height:1.6;word-break:break-word}" +
    ".hidden{display:none}" +
    "@media (max-width:980px){.page{align-items:flex-start;padding:52px 24px 0}.foot{margin-top:36px}}";

  function buildPreviewHtml() {
    if (previewMode === "error") {
      const tpl = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="color-scheme" content="light dark"/><title>{{status}} {{title}}</title><style>${BUILTIN_PAGE_CSS}</style></head><body><main class="page is-429"><section class="col"><div class="tag">HTTP {{status}}</div><h1>{{title}}</h1><div class="rule"></div><p class="detail">{{detail}}</p>{{retry_note}}<div class="foot"><span>Exposure Edge</span><span>Ray {{ray_id}}</span></div></section></main></body></html>`;
      return tpl
        .replaceAll("{{status}}", "429")
        .replaceAll("{{title}}", "Too Many Requests")
        .replaceAll("{{detail}}", "Rate limit exceeded on edge guard. Please wait a moment and retry.")
        .replaceAll("{{ray_id}}", "exp-preview-8f91c2a0")
        .replaceAll("{{retry_after}}", "12")
        .replaceAll("{{accent}}", "#9A6A00")
        .replaceAll(
          "{{retry_note}}",
          `<dl class="meta"><div><dt>Status</dt><dd>429</dd></div><div><dt>Retry after</dt><dd>12s</dd></div></dl><div class="retry"><span>Auto-retry</span><i style="--d:12000ms"></i></div>`
        );
    }
    const css =
      BUILTIN_PAGE_CSS.replace(
        "--accent:#C40233;--accent-ink:#ffffff;--danger:#c40233}",
        "--accent:#3c7499;--accent-ink:#ffffff;--danger:#c40233}"
      ) + "@media (prefers-color-scheme:dark){:root{--accent:#8fb9d6;--accent-ink:#121212}}";
    return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="color-scheme" content="light dark"/><title>Security Check</title><style>${css}</style></head><body><main class="page"><section class="col"><div class="tag">Security Check</div><h1>Verifying your browser</h1><div class="rule"></div><p id="status-text" class="detail">Running a lightweight proof-of-work check before forwarding your request.</p><div class="track"><div id="progress-bar" class="bar" style="width:62%"></div></div><dl class="meta"><div><dt>Difficulty</dt><dd id="meta-difficulty">18 bits</dd></div><div><dt>Hashes</dt><dd id="meta-hashes">131072</dd></div></dl><p id="error-text" class="error hidden"></p><div class="foot"><span>Exposure Edge</span><span>PoW / SHA-256</span></div></section></main></body></html>`;
  }

  function mountPagesShell(body) {
    createViewShell(body, {
      key: "pages",
      html: `
        <div class="page-editor-grid">
          <div class="panel" style="display:flex;flex-direction:column;gap:14px;">
            <div class="panel-header" style="margin-bottom:0;"><h3>${esc(t("Custom Error & PoW Pages"))}</h3></div>
            <label><span>${esc(t("Custom Intercept Error Page (single-file HTML path)"))}</span>
              <input id="pg-err-path" type="text" spellcheck="false" placeholder="/etc/exposure/pages/error.html" />
            </label>
            <label><span>${esc(t("Custom PoW Challenge Page (single-file HTML path)"))}</span>
              <input id="pg-pow-path" type="text" spellcheck="false" placeholder="/etc/exposure/pages/pow.html" />
            </label>
          </div>
          <div class="panel" style="display:flex;flex-direction:column;gap:12px;">
            <div class="panel-header" style="margin-bottom:0;">
              <h3>${esc(t("Live Preview (Sandboxed)"))}</h3>
              <div class="seg-group">
                <button type="button" class="btn sm" data-pg-prev="error">429 Error</button>
                <button type="button" class="btn sm" data-pg-prev="challenge">PoW Page</button>
              </div>
            </div>
            <iframe id="pg-preview-iframe" class="page-preview-frame" sandbox="" title="Custom Page Preview"></iframe>
          </div>
        </div>`,
      onMount: (root) => {
        root.querySelectorAll("[data-pg-prev]").forEach((btn) => {
          btn.addEventListener("click", () => {
            previewMode = btn.dataset.pgPrev;
            updatePagesPreview();
          });
        });
        el("pg-err-path")?.addEventListener("input", (ev) => {
          const v = ev.target.value.trim();
          store.mutate((s) => {
            if (!s.defaults) s.defaults = defaultTopologyDefaults();
            if (!s.defaults.pages) s.defaults.pages = { error: null, pow: null };
            s.defaults.pages.error = v ? v : null;
          }, false);
        });
        el("pg-pow-path")?.addEventListener("input", (ev) => {
          const v = ev.target.value.trim();
          store.mutate((s) => {
            if (!s.defaults) s.defaults = defaultTopologyDefaults();
            if (!s.defaults.pages) s.defaults.pages = { error: null, pow: null };
            s.defaults.pages.pow = v ? v : null;
          }, false);
        });
      },
    });
  }

  function updatePagesPreview() {
    const body = el("sec-sub-body");
    body?.querySelectorAll("[data-pg-prev]").forEach((btn) => {
      btn.className = `btn sm ${btn.dataset.pgPrev === previewMode ? "primary" : "ghost"}`;
    });
    const fr = el("pg-preview-iframe");
    if (fr && fr.dataset.mode !== previewMode) {
      fr.dataset.mode = previewMode;
      fr.srcdoc = buildPreviewHtml();
    }
  }

  function updatePagesSubTab() {
    const pages = store.spec.defaults?.pages || { error: null, pow: null };
    syncInputValue(el("pg-err-path"), pages.error || "");
    syncInputValue(el("pg-pow-path"), pages.pow || "");
    updatePagesPreview();
  }

  /* ==================== TOP-LEVEL SHELL & LIFECYCLE ==================== */

  function updateSubtabBar() {
    const root = el("tab-security");
    if (!root) return;
    patchText(el("sec-cnt-buckets"), String(Object.keys(store.spec.bucket_templates || {}).length));
    patchText(el("sec-cnt-antibot"), String(Object.keys(store.spec.antibot_templates || {}).length));
    patchText(el("sec-cnt-waf"), String(Object.keys(store.spec.waf_templates || {}).length));

    root.querySelectorAll("[data-sec-sub]").forEach((btn) => {
      patchClass(btn, "active", btn.dataset.secSub === subTab);
    });

    patchClass(el("btn-sec-add-bucket"), "hidden", subTab !== "buckets");
    patchClass(el("btn-sec-add-antibot"), "hidden", subTab !== "antibot");
    patchClass(el("btn-sec-add-geo"), "hidden", subTab !== "geoblock");
    patchClass(el("btn-sec-add-waf"), "hidden", subTab !== "waf");
    patchClass(el("btn-sec-crs-sync"), "hidden", subTab !== "waf");
    patchClass(el("btn-sec-geoip-sync"), "hidden", subTab !== "geoip");
    patchClass(el("btn-sec-reset-pages"), "hidden", subTab !== "pages");

    const crsBtn = el("btn-sec-crs-sync");
    if (crsBtn) {
      patchAttr(crsBtn, "disabled", wafSyncing ? "disabled" : null);
      patchText(crsBtn, wafSyncing ? t("Syncing from coreruleset.org…") : t("Sync OWASP CRS Now"));
    }
    const geoBtn = el("btn-sec-geoip-sync");
    if (geoBtn) {
      patchAttr(geoBtn, "disabled", geoipSyncing ? "disabled" : null);
      patchText(geoBtn, geoipSyncing ? t("Syncing GeoIP…") : t("Sync GeoIP DB Now"));
    }
  }

  function switchSubTab(nextTab) {
    if (!SUB_TABS.includes(nextTab)) return;
    subTab = nextTab;
    update("subtab");
    if (subTab === "waf" && !wafRulesData) loadWafRules();
    else if (subTab === "geoip" && !geoipData) loadGeoIpStatus();
    else if (subTab === "bans") loadBans();
  }

  function mount(root, opts = {}) {
    if (!root) return;
    if (opts.subTab) {
      if (SUB_TABS.includes(opts.subTab)) subTab = opts.subTab;
    }

    createViewShell(root, {
      key: "security-shell",
      html: `
        <div class="subtabs-bar">
          <div class="ef-subtab-groups">
            <div class="ef-subtab-group">
              <span class="ef-group-tag">01 // ${esc(t("Policies"))}</span>
              <button type="button" class="subtab-btn" data-sec-sub="buckets">
                ${esc(t("Buckets"))} <span id="sec-cnt-buckets" class="subtab-count">0</span>
              </button>
              <button type="button" class="subtab-btn" data-sec-sub="antibot">
                ${esc(t("Antibot"))} <span id="sec-cnt-antibot" class="subtab-count">0</span>
              </button>
              <button type="button" class="subtab-btn" data-sec-sub="geoblock">
                ${esc(t("GeoBlock"))} <span id="sec-cnt-geoblock" class="subtab-count">0</span>
              </button>
              <button type="button" class="subtab-btn" data-sec-sub="waf">
                ${esc(t("WAF (OWASP CRS)"))} <span id="sec-cnt-waf" class="subtab-count">0</span>
              </button>
            </div>
            <div class="ef-subtab-group">
              <span class="ef-group-tag">02 // ${esc(t("Engines"))}</span>
              <button type="button" class="subtab-btn" data-sec-sub="intel">
                ${esc(t("AbuseIPDB"))}
              </button>
              <button type="button" class="subtab-btn" data-sec-sub="geoip">
                ${esc(t("GeoIP DB"))}
              </button>
            </div>
            <div class="ef-subtab-group">
              <span class="ef-group-tag">03 // ${esc(t("Enforcement"))}</span>
              <button type="button" class="subtab-btn" data-sec-sub="bans">
                ${esc(t("Honeypot & Bans"))}
              </button>
              <button type="button" class="subtab-btn" data-sec-sub="exempt">
                ${esc(t("IP Exemption List"))}
              </button>
            </div>
            <div class="ef-subtab-group">
              <span class="ef-group-tag">04 // ${esc(t("Appearance"))}</span>
              <button type="button" class="subtab-btn" data-sec-sub="pages">
                ${esc(t("Custom Pages"))}
              </button>
            </div>
          </div>
          <div class="btn-row">
            <button type="button" id="btn-sec-add-bucket" class="btn sm primary hidden">${esc(t("+ New Bucket Set"))}</button>
            <button type="button" id="btn-sec-add-antibot" class="btn sm primary hidden">${esc(t("+ New Antibot Set"))}</button>
            <button type="button" id="btn-sec-add-geo" class="btn sm primary hidden">${esc(t("+ New GeoBlock Set"))}</button>
            <button type="button" id="btn-sec-add-waf" class="btn sm primary hidden">${esc(t("+ New WAF Set"))}</button>
            <button type="button" id="btn-sec-crs-sync" class="btn sm hidden">${esc(t("Sync OWASP CRS Now"))}</button>
            <button type="button" id="btn-sec-geoip-sync" class="btn sm primary hidden">${esc(t("Sync GeoIP DB Now"))}</button>
            <button type="button" id="btn-sec-reset-pages" class="btn sm hidden">${esc(t("Reset to Built-in Defaults"))}</button>
          </div>
        </div>
        <div id="sec-sub-body"></div>`,
      onMount: (r) => {
        r.querySelectorAll("[data-sec-sub]").forEach((btn) => {
          btn.addEventListener("click", () => switchSubTab(btn.dataset.secSub));
        });

        el("btn-sec-add-bucket")?.addEventListener("click", () => {
          const cfg = getSetConfig("bucket");
          store.mutate((s) => {
            const m = cfg.getMap(s);
            let name = "web-default";
            let k = 1;
            while (m[name]) name = `bucket-${k++}`;
            m[name] = { capacity: 120, refill_per_sec: 20, per_ip: null };
          });
          update("mutate");
        });

        el("btn-sec-add-geo")?.addEventListener("click", () => {
          const cfg = getSetConfig("geo");
          const existing = cfg.getMap(store.spec);
          let idx = Object.keys(existing).length + 1;
          while (existing[`geoblock-${idx}`]) idx++;
          const name = `geoblock-${idx}`;
          store.mutate((s) => {
            cfg.getMap(s)[name] = {
              enabled: true,
              allow_regions: [],
              deny_regions: [],
              deny_action: "block",
              default_action: "off",
              unknown_action: "off",
              rules: [],
            };
          });
          update("mutate");
          showToast(t("Created GeoBlock set '{name}'", { name }));
        });
        el("btn-sec-add-antibot")?.addEventListener("click", () => {
          const cfg = getSetConfig("antibot");
          const gDefs = store.spec.defaults?.guard || defaultTopologyDefaults().guard;
          store.mutate((s) => {
            const m = cfg.getMap(s);
            let name = "web-challenge";
            let k = 1;
            while (m[name]) name = `antibot-${k++}`;
            m[name] = defaultAntibotProfile(gDefs);
          });
          update("mutate");
        });

        el("btn-sec-add-waf")?.addEventListener("click", () => {
          const cfg = getSetConfig("waf");
          store.mutate((s) => {
            const m = cfg.getMap(s);
            let name = "web-crs";
            let k = 1;
            while (m[name]) name = `waf-${k++}`;
            const w = defaultWafConfig();
            w.mode = "block";
            m[name] = w;
          });
          update("mutate");
        });

        el("btn-sec-crs-sync")?.addEventListener("click", triggerCrsSync);
        el("btn-sec-geoip-sync")?.addEventListener("click", () => syncGeoIp(null, true));
        el("btn-sec-reset-pages")?.addEventListener("click", () => {
          store.mutate((s) => {
            if (!s.defaults) s.defaults = defaultTopologyDefaults();
            s.defaults.pages = { error: null, pow: null };
          });
          update("mutate");
          showToast("Reset custom pages to built-in defaults");
        });
      },
    });
  }

  function update(reason = "update") {
    const root = el("tab-security");
    if (!root) return;

    // On language switch, rebuild static shells inside app.js's preserveFocusDuring
    if (reason === "lang") {
      root.dataset.shellKey = "";
    }
    mount(root);
    updateSubtabBar();

    const body = el("sec-sub-body");
    if (!body) return;
    if (reason === "lang") {
      body.dataset.shellKey = "";
    }

    if (subTab === "buckets") {
      mountBucketsShell(body);
      updateBucketsSubTab();
    } else if (subTab === "antibot") {
      mountAntibotShell(body);
      updateAntibotSubTab();
    } else if (subTab === "geoblock") {
      mountGeoBlockShell(body);
      updateGeoBlockSubTab();
    } else if (subTab === "waf") {
      mountWafShell(body);
      updateWafSubTab();
    } else if (subTab === "intel") {
      mountIntelShell(body);
      updateIntelSubTab();
    } else if (subTab === "exempt") {
      mountExemptShell(body);
      updateExemptSubTab();
    } else if (subTab === "bans") {
      mountBansShell(body);
      updateBansSubTab();
    } else if (subTab === "geoip") {
      mountGeoIpShell(body);
      updateGeoIpSubTab();
    } else {
      mountPagesShell(body);
      updatePagesSubTab();
    }
  }

  async function refresh(opts = {}) {
    if (opts.subTab) {
      if (SUB_TABS.includes(opts.subTab)) subTab = opts.subTab;
    }
    const root = el("tab-security");
    if (root) mount(root);
    if (!store.loaded) await store.loadTopology(false);
    update("refresh");

    if (subTab === "waf") {
      await loadWafRules();
      return wafRulesData;
    }
    if (subTab === "geoip") {
      await loadGeoIpStatus();
      return geoipData;
    }
    if (subTab === "bans") {
      await loadBans();
      return bansData;
    }
    return null;
  }

  function unmount() {
    debouncedWafFilter.cancel();
    debouncedBanSearch.cancel();
    store.endLocalDraft("sec:manual-ban");
    store.endLocalDraft("sec:geoip-lookup");
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount,
  };
}
