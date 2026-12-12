// System View — Cluster Defaults, Storage & Retention, Git-style Releases, Raw YAML Source (Non-Destructive)
import { formatBytes, formatCompact, formatDateTime } from "../charts.js";
import { t } from "../i18n.js";
import {
  defaultLogProtectionConfig,
  defaultNodeCacheConfig,
  defaultTopologyDefaults,
} from "../store.js";
import {
  createViewShell,
  el,
  esc,
  generateRandomSecretHex,
  openModal,
  parseNum,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  renderBinSlider,
  renderKpiCard,
  showToast,
  syncInputValue,
  wireBinSliders,
} from "../ui.js";

function syncBinSlider(container, attrName, attrVal, val) {
  if (!container) return;
  const group = container.querySelector(`.bin-slider[${attrName}="${CSS.escape(attrVal)}"]`);
  if (!group) return;
  const on = Boolean(val);
  group.querySelectorAll(".bin-opt").forEach((btn) => {
    const isOn = btn.dataset.binVal === "on";
    btn.classList.toggle("active", isOn === on);
  });
}

export function createSystemView({ api, store, navigate = null }) {
  let subTab = "defaults"; // defaults | storage | releases | yaml

  let storageData = null;
  let storageDraft = null;
  let storageDirty = false;
  let storageBusy = false;
  let storageLoading = false;

  let releasesData = null;
  let releasesBusy = false;
  let releasesLoading = false;

  let yamlDirty = false;

  function runWithDraftGuard(actionTitle, proceed) {
    if (!store.dirty) return proceed();
    openModal({
      title: actionTitle,
      bodyHtml: `<p>${esc(t("You have unsaved topology draft changes. Proceeding will reload from the server and discard those draft changes. Continue?"))}</p>`,
      actions: [
        { label: t("Cancel"), cls: "ghost" },
        { label: t("Continue"), cls: "danger", onClick: proceed },
      ],
    });
  }

  function releasesCount() {
    if (!releasesData) return 0;
    return releasesData?.total ?? (releasesData?.releases || []).length;
  }

  function updateSubtabBar(reason) {
    const root = el("tab-system");
    if (!root) return;
    root.querySelectorAll("[data-sys-sub]").forEach((btn) => {
      patchClass(btn, "active", btn.dataset.sysSub === subTab);
    });
    patchText(el("sys-releases-count"), String(releasesCount()));
    if (reason === "lang") {
      patchText(el("sys-sub-lbl-defaults"), t("Cluster Defaults"));
      patchText(el("sys-sub-lbl-storage"), t("Storage & Retention"));
      patchText(el("sys-sub-lbl-releases"), t("Releases"));
      patchText(el("sys-sub-lbl-yaml"), t("YAML Source"));
    }
  }

  /* ==================== CLUSTER DEFAULTS ==================== */

  function ensureGl(s) {
    if (!s.global_logger) {
      s.global_logger = {
        hmac_key: "",
        store_raw_ip: false,
        sample_rate: 0.1,
        hll_precision: 12,
        segment: {
          flush_interval_secs: 10,
          max_batch_records: 512,
          max_batch_bytes: 1024 * 1024,
          max_disk_bytes: 256 * 1024 * 1024,
          retention_hours: 72,
          max_recent_logs: 2000,
        },
        protection: defaultLogProtectionConfig(),
      };
    }
    if (!s.global_logger.segment) s.global_logger.segment = { retention_hours: 72, max_recent_logs: 2000 };
    if (!s.global_logger.protection) s.global_logger.protection = defaultLogProtectionConfig();
    return s.global_logger;
  }

  function ensureCa(s) {
    if (!s.defaults.ingress.cache) s.defaults.ingress.cache = defaultNodeCacheConfig();
    return s.defaults.ingress.cache;
  }

  function ensureAb(s) {
    if (!s.defaults.antibot) s.defaults.antibot = defaultTopologyDefaults().antibot;
    return s.defaults.antibot;
  }

  function mountDefaults(body) {
    createViewShell(body, {
      key: "defaults",
      html: `
        <div class="defaults-grid">
          <div class="panel">
            <div class="panel-header">
              <h3>Ingress Defaults</h3>
              ${navigate ? `<button type="button" id="sd-go-security" class="btn sm ghost">${esc(t("Security Policy Defaults →"))}</button>` : ""}
            </div>
            <div class="form-grid">
              <label><span>Server Header</span>
                <select id="sd-ig-srv">
                  <option value="nginx">nginx (Disguised)</option>
                  <option value="exposure">exposure</option>
                </select>
              </label>
              <label><span>JS FP TTL (s)</span>
                <input id="sd-ig-ttl" type="number" min="60" />
              </label>
              <label class="span-2"><span>Cert Store Dir</span>
                <input id="sd-ig-cdir" type="text" placeholder="./data/ingress-certs" />
              </label>
              <label class="span-2"><span>Shared Clearance Secret</span>
                <div style="display:flex;gap:8px;align-items:center;">
                  <input id="sd-ig-sec" type="password" autocomplete="off" style="flex:1;" />
                  <button type="button" id="sd-gen-sec" class="btn sm">${esc(t("Generate"))}</button>
                </div>
              </label>
            </div>
            <div class="tri-list" style="margin-top:12px;">
              ${renderBinSlider({ attrName: "data-sd-ig-bin", attrVal: "intercept_errors", label: "Intercept Errors (403 / 429 / 5xx)", val: false })}
              ${renderBinSlider({ attrName: "data-sd-ig-bin", attrVal: "js_fp_beacon", label: "Passive JS FP Beacon", val: true })}
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>Egress Defaults</h3></div>
            <div class="form-grid">
              <label><span>Protocol</span>
                <select id="sd-eg-proto">
                  <option value="auto">auto (TLS: ALPN h2/h1; plaintext: h1)</option>
                  <option value="http1">http1</option>
                  <option value="h2">h2</option>
                </select>
              </label>
              <label><span>Timeout (ms)</span>
                <input id="sd-eg-to" type="number" min="100" />
              </label>
              <label class="span-2"><span>${esc(t("Default CA Cert Path"))}</span>
                <input id="sd-eg-ca" type="text" placeholder="/etc/ssl/certs/backend-ca.pem" />
              </label>
            </div>
            <div class="tri-list" style="margin-top:12px;">
              ${renderBinSlider({ attrName: "data-sd-eg-bin", attrVal: "tls", label: "Backend TLS", val: false })}
              ${renderBinSlider({ attrName: "data-sd-eg-bin", attrVal: "insecure_skip_verify", label: "Skip Backend Cert Verify", val: false })}
              ${renderBinSlider({ attrName: "data-sd-eg-bin", attrVal: "intercept_errors", label: "Intercept 5xx Errors", val: false })}
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>Edge HTTP Response Cache Defaults</h3></div>
            <div class="tri-list" style="margin-bottom:12px;">
              ${renderBinSlider({ attrName: "data-sd-ca-bin", attrVal: "enabled", label: "Enable Edge Cache by Default", sub: "In-memory LRU cache on Ingress hosts (RFC 9111 Vary + ETag 304 + Stale-if-Error)", val: false })}
              ${renderBinSlider({ attrName: "data-sd-ca-bin", attrVal: "respect_cache_control", label: "Respect Cache-Control Headers", sub: "Honor upstream freshness headers; private, no-store, no-cache and Set-Cookie are always excluded", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ca-bin", attrVal: "ignore_query_string", label: "Ignore Query String in Cache Key", val: false })}
            </div>
            <div class="form-grid">
              <label><span>Memory Budget (MiB)</span><input id="sd-ca-mem" type="number" min="1" /></label>
              <label><span>Max Object (MiB)</span><input id="sd-ca-obj" type="number" min="1" /></label>
              <label><span>${esc(t("Max Cache Entries"))}</span><input id="sd-ca-entries" type="number" min="100" /></label>
              <label><span>${esc(t("Cache TTL Override (s)"))}</span><input id="sd-ca-ttl" type="number" min="0" /></label>
              <label><span>Stale-if-Error (s)</span><input id="sd-ca-stale" type="number" min="0" /></label>
              <label><span>${esc(t("Cacheable Statuses (CSV)"))}</span>
                <input id="sd-ca-statuses" type="text" placeholder="200, 203, 204, 301, 404" />
              </label>
              <label class="span-2"><span>Bypass Cookie Prefixes (CSV)</span>
                <input id="sd-ca-ck" type="text" placeholder="session=, auth_" />
              </label>
            </div>
          </div>

          <div class="panel">
            <div class="panel-header"><h3>${esc(t("Antibot Defaults"))}</h3></div>
            <p class="muted-sm" style="margin-bottom:10px;">${esc(t("7 toggles & JS FP TTL are inherited by Antibot sets set to Default; numeric thresholds set initial values when creating new sets."))}</p>
            <div class="tri-list" style="margin-bottom:12px;">
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "bind_ua", label: "Bind Clearance to User-Agent", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "bind_ip_prefix", label: "Bind Clearance to IP /24 Prefix", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "block_bots", label: "Block Known Bot User-Agents", val: false })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "browser_only", label: "Browser-Only Mode", val: false })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "block_headless", label: "Block Headless Browsers", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "require_client_fp", label: "Require Client JS Fingerprint", val: false })}
              ${renderBinSlider({ attrName: "data-sd-ab-bin", attrVal: "js_fp_beacon", label: "Inject Passive JS FP Beacon", val: true })}
            </div>
            <div class="form-grid">
              <label><span>${esc(t("Default Challenge Score"))}</span><input id="sd-ab-ch" type="number" min="0" max="100" /></label>
              <label><span>${esc(t("Default Reject Score"))}</span><input id="sd-ab-rej" type="number" min="0" max="100" /></label>
              <label><span>${esc(t("Default PoW Bits"))}</span><input id="sd-ab-pow" type="number" min="4" max="28" /></label>
              <label><span>${esc(t("Default Clearance TTL (s)"))}</span><input id="sd-ab-ttl" type="number" min="10" /></label>
              <label class="span-2"><span>${esc(t("Antibot JS FP TTL (s)"))}</span><input id="sd-ab-fpttl" type="number" min="60" /></label>
            </div>
          </div>

          <div class="panel span-2">
            <div class="panel-header"><h3>${esc(t("Mesh Listener Defaults"))}</h3></div>
            <div class="tri-list-cols-3">
              ${renderBinSlider({ attrName: "data-sd-ll-bin", attrVal: "allow_on_demand", label: "Allow On-Demand Links", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ll-bin", attrVal: "allow_tunnel", label: "Allow Reverse Tunnels", val: true })}
              ${renderBinSlider({ attrName: "data-sd-ll-bin", attrVal: "allow_bootstrap", label: "Allow Bootstrap Onboarding", val: false })}
            </div>
          </div>

          <div class="panel span-2">
            <div class="panel-header"><h3>${esc(t("Privacy Logger & Telemetry"))}</h3></div>
            <div class="tri-list-cols-2" style="margin-bottom:12px;">
              ${renderBinSlider({ attrName: "data-sd-log-bin", attrVal: "store_raw_ip", label: "Store Raw Client IP in Fingerprints & Logs", val: false })}
              ${renderBinSlider({ attrName: "data-sd-logp-bin", attrVal: "enabled", label: t("Enable Log DoS Protection"), val: true })}
              ${renderBinSlider({ attrName: "data-sd-logp-bin", attrVal: "log_query_string", label: t("Log Redacted URL Query Strings"), val: true })}
              ${renderBinSlider({ attrName: "data-sd-logp-bin", attrVal: "access_log_stdout", label: t("Emit Stdout Access Logs"), val: false })}
            </div>
            <div class="form-grid">
              <label><span>Sample Rate</span><input id="sd-log-sr" type="number" step="0.05" min="0.01" max="1" /></label>
              <label><span>${esc(t("Node Push Interval (s)"))}</span><input id="sd-log-flush" type="number" min="5" /></label>
              <label><span>${esc(t("Node Segment Buffer Retention (h)"))}</span><input id="sd-log-ret" type="number" min="1" /></label>
              <label><span>${esc(t("Node Segment Max Disk (MiB)"))}</span><input id="sd-log-disk" type="number" min="16" /></label>
            </div>
            <details class="ef-advanced">
              <summary>${esc(t("Advanced Logger & Flood Limits"))}</summary>
              <div class="ef-advanced-body form-grid">
                <label><span>${esc(t("Early Flush Records"))}</span><input id="sd-log-brec" type="number" min="50" /></label>
                <label><span>${esc(t("Early Flush Size (KiB)"))}</span><input id="sd-log-bkb" type="number" min="16" /></label>
                <label><span>${esc(t("Recent URL Logs Cap"))}</span><input id="sd-log-maxrec" type="number" min="100" max="10000" /></label>
                <label><span>${esc(t("Global Log Cap (rec/s)"))}</span><input id="sd-logp-rps" type="number" min="10" max="100000" /></label>
                <label><span>${esc(t("Per-IP Log Cap (rec/s)"))}</span><input id="sd-logp-iprps" type="number" min="1" max="50000" /></label>
                <label><span>${esc(t("Log Byte Cap (MiB/min)"))}</span><input id="sd-logp-mbmin" type="number" min="1" max="512" /></label>
                <label><span>${esc(t("Flood Fold Window (s)"))}</span><input id="sd-logp-dedup" type="number" min="0" max="300" /></label>
                <label><span>${esc(t("Warn Log Cap (/s)"))}</span><input id="sd-logp-warn" type="number" min="1" max="1000" /></label>
              </div>
            </details>
          </div>
        </div>
      `,
      onMount: (container) => {
        el("sd-go-security")?.addEventListener("click", () => navigate?.("security"));
        el("sd-ig-srv")?.addEventListener("change", (ev) => store.mutate((s) => { s.defaults.ingress.server_header = ev.target.value; }));
        el("sd-ig-cdir")?.addEventListener("input", (ev) => store.mutate((s) => { s.defaults.ingress.cert_store_dir = ev.target.value.trim() || null; }, false));
        el("sd-ig-ttl")?.addEventListener("input", (ev) => store.mutate((s) => { s.defaults.ingress.js_fp_ttl_secs = parseNum(ev.target.value, 3600, 60); }, false));
        el("sd-ig-sec")?.addEventListener("input", (ev) => store.mutate((s) => { s.defaults.ingress.clearance_secret = ev.target.value.trim(); }, false));
        el("sd-gen-sec")?.addEventListener("click", () => {
          let next;
      try { next = generateRandomSecretHex(32); } catch (err) { showToast(err.message, true); return; }
          store.mutate((s) => { s.defaults.ingress.clearance_secret = next; });
          const inp = el("sd-ig-sec");
          if (inp) inp.value = next;
          showToast("Generated cluster clearance secret");
        });
        wireBinSliders(container, "data-sd-ig-bin", (f, v) => store.mutate((s) => { s.defaults.ingress[f] = v; }));

        el("sd-eg-proto")?.addEventListener("change", (ev) => store.mutate((s) => { s.defaults.egress.protocol = ev.target.value; }));
        el("sd-eg-to")?.addEventListener("input", (ev) => store.mutate((s) => { s.defaults.egress.timeout_ms = parseNum(ev.target.value, 30000, 100); }, false));
        el("sd-eg-ca")?.addEventListener("input", (ev) => store.mutate((s) => { s.defaults.egress.ca_cert_path = ev.target.value.trim() || null; }, false));
        wireBinSliders(container, "data-sd-eg-bin", (f, v) => store.mutate((s) => { s.defaults.egress[f] = v; }));

        wireBinSliders(container, "data-sd-ll-bin", (f, v) => store.mutate((s) => { s.defaults.link_listener[f] = v; }));
        wireBinSliders(container, "data-sd-log-bin", (f, v) => store.mutate((s) => { ensureGl(s)[f] = v; }));
        wireBinSliders(container, "data-sd-logp-bin", (f, v) => store.mutate((s) => { ensureGl(s).protection[f] = v; }));

        el("sd-log-sr")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).sample_rate = parseNum(ev.target.value, 0.1, 0.01, 1.0); }, false));
        el("sd-log-flush")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.flush_interval_secs = parseNum(ev.target.value, 10, 5); }, false));
        el("sd-log-brec")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.max_batch_records = parseNum(ev.target.value, 512, 50); }, false));
        el("sd-log-bkb")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.max_batch_bytes = parseNum(ev.target.value, 1024, 16) * 1024; }, false));
        el("sd-log-ret")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.retention_hours = parseNum(ev.target.value, 72, 1); }, false));
        el("sd-log-disk")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.max_disk_bytes = parseNum(ev.target.value, 256, 16) * 1048576; }, false));
        el("sd-log-maxrec")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).segment.max_recent_logs = parseNum(ev.target.value, 2000, 100, 10000); }, false));
        el("sd-logp-rps")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).protection.max_records_per_sec = parseNum(ev.target.value, 500, 10, 100000); }, false));
        el("sd-logp-iprps")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).protection.max_per_ip_per_sec = parseNum(ev.target.value, 20, 1, 50000); }, false));
        el("sd-logp-mbmin")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).protection.max_bytes_per_min = parseNum(ev.target.value, 8, 1, 512) * 1048576; }, false));
        el("sd-logp-dedup")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).protection.dedup_window_secs = parseNum(ev.target.value, 10, 0, 300); }, false));
        el("sd-logp-warn")?.addEventListener("input", (ev) => store.mutate((s) => { ensureGl(s).protection.warn_rate_per_sec = parseNum(ev.target.value, 20, 1, 1000); }, false));

        wireBinSliders(container, "data-sd-ca-bin", (f, v) => store.mutate((s) => { ensureCa(s)[f] = v; }));
        el("sd-ca-mem")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).max_memory_bytes = parseNum(ev.target.value, 64, 1, 16384) * 1048576; }, false));
        el("sd-ca-obj")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).max_object_bytes = parseNum(ev.target.value, 4, 1, 512) * 1048576; }, false));
        el("sd-ca-entries")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).max_entries = parseNum(ev.target.value, 10000, 100); }, false));
        el("sd-ca-ttl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).override_ttl_secs = parseNum(ev.target.value, 60, 0); }, false));
        el("sd-ca-stale")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).stale_if_error_secs = parseNum(ev.target.value, 300, 0); }, false));
        el("sd-ca-statuses")?.addEventListener("input", (ev) => store.mutate((s) => {
          ensureCa(s).cacheable_statuses = ev.target.value
            .split(",")
            .map((x) => Number(x.trim()))
            .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
        }, false));
        el("sd-ca-ck")?.addEventListener("input", (ev) => store.mutate((s) => { ensureCa(s).bypass_cookie_prefixes = ev.target.value.split(",").map((x) => x.trim()).filter(Boolean); }, false));

        wireBinSliders(container, "data-sd-ab-bin", (f, v) => store.mutate((s) => { ensureAb(s)[f] = v; }));
        el("sd-ab-ch")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).challenge_threshold = parseNum(ev.target.value, 50, 0, 100); }, false));
        el("sd-ab-rej")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).reject_threshold = parseNum(ev.target.value, 85, 0, 100); }, false));
        el("sd-ab-pow")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).pow_difficulty = parseNum(ev.target.value, 16, 4, 28); }, false));
        el("sd-ab-ttl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).clearance_ttl_secs = parseNum(ev.target.value, 600, 10); }, false));
        el("sd-ab-fpttl")?.addEventListener("input", (ev) => store.mutate((s) => { ensureAb(s).js_fp_ttl_secs = parseNum(ev.target.value, 3600, 60); }, false));
      },
    });
  }

  function syncDefaults(body) {
    mountDefaults(body);
    const defs = store.spec.defaults || defaultTopologyDefaults();
    const ig = defs.ingress;
    const ca = ig.cache || defaultNodeCacheConfig();
    const eg = defs.egress;
    const ll = defs.link_listener;
    const gl = store.spec.global_logger || {
      store_raw_ip: false,
      sample_rate: 0.1,
      segment: {
        flush_interval_secs: 10,
        max_batch_records: 512,
        max_batch_bytes: 1024 * 1024,
        max_disk_bytes: 256 * 1024 * 1024,
        retention_hours: 72,
        max_recent_logs: 2000,
      },
      protection: defaultLogProtectionConfig(),
    };
    const seg = gl.segment || {};
    const prot = { ...defaultLogProtectionConfig(), ...(gl.protection || {}) };

    syncInputValue(el("sd-ig-srv"), ig.server_header || "nginx");
    syncInputValue(el("sd-ig-cdir"), ig.cert_store_dir || "");
    syncInputValue(el("sd-ig-ttl"), ig.js_fp_ttl_secs ?? 3600);
    syncInputValue(el("sd-ig-sec"), ig.clearance_secret || "");
    syncBinSlider(body, "data-sd-ig-bin", "intercept_errors", ig.intercept_errors);
    syncBinSlider(body, "data-sd-ig-bin", "js_fp_beacon", ig.js_fp_beacon);

    syncInputValue(el("sd-eg-proto"), eg.protocol || "auto");
    syncInputValue(el("sd-eg-to"), eg.timeout_ms ?? 30000);
    syncInputValue(el("sd-eg-ca"), eg.ca_cert_path || "");
    syncBinSlider(body, "data-sd-eg-bin", "tls", eg.tls);
    syncBinSlider(body, "data-sd-eg-bin", "insecure_skip_verify", eg.insecure_skip_verify);
    syncBinSlider(body, "data-sd-eg-bin", "intercept_errors", eg.intercept_errors);

    syncBinSlider(body, "data-sd-ca-bin", "enabled", ca.enabled);
    syncBinSlider(body, "data-sd-ca-bin", "respect_cache_control", ca.respect_cache_control);
    syncBinSlider(body, "data-sd-ca-bin", "ignore_query_string", ca.ignore_query_string);
    syncInputValue(el("sd-ca-mem"), Math.round((ca.max_memory_bytes || 67108864) / 1048576));
    syncInputValue(el("sd-ca-obj"), Math.max(1, Math.round((ca.max_object_bytes || 4194304) / 1048576)));
    syncInputValue(el("sd-ca-entries"), ca.max_entries ?? 10000);
    syncInputValue(el("sd-ca-ttl"), ca.override_ttl_secs ?? 60);
    syncInputValue(el("sd-ca-stale"), ca.stale_if_error_secs ?? 300);
    syncInputValue(el("sd-ca-statuses"), (ca.cacheable_statuses || []).join(", "));
    syncInputValue(el("sd-ca-ck"), (ca.bypass_cookie_prefixes || []).join(", "));

    const ab = defs.antibot || defaultTopologyDefaults().antibot;
    syncBinSlider(body, "data-sd-ab-bin", "bind_ua", ab.bind_ua);
    syncBinSlider(body, "data-sd-ab-bin", "bind_ip_prefix", ab.bind_ip_prefix);
    syncBinSlider(body, "data-sd-ab-bin", "block_bots", ab.block_bots);
    syncBinSlider(body, "data-sd-ab-bin", "browser_only", ab.browser_only);
    syncBinSlider(body, "data-sd-ab-bin", "block_headless", ab.block_headless);
    syncBinSlider(body, "data-sd-ab-bin", "require_client_fp", ab.require_client_fp);
    syncBinSlider(body, "data-sd-ab-bin", "js_fp_beacon", ab.js_fp_beacon);
    syncInputValue(el("sd-ab-ch"), ab.challenge_threshold ?? 50);
    syncInputValue(el("sd-ab-rej"), ab.reject_threshold ?? 85);
    syncInputValue(el("sd-ab-pow"), ab.pow_difficulty ?? 16);
    syncInputValue(el("sd-ab-ttl"), ab.clearance_ttl_secs ?? 600);
    syncInputValue(el("sd-ab-fpttl"), ab.js_fp_ttl_secs ?? 3600);

    syncBinSlider(body, "data-sd-ll-bin", "allow_on_demand", ll.allow_on_demand);
    syncBinSlider(body, "data-sd-ll-bin", "allow_tunnel", ll.allow_tunnel);
    syncBinSlider(body, "data-sd-ll-bin", "allow_bootstrap", ll.allow_bootstrap);
    syncBinSlider(body, "data-sd-log-bin", "store_raw_ip", Boolean(gl.store_raw_ip));
    syncBinSlider(body, "data-sd-logp-bin", "enabled", prot.enabled);
    syncBinSlider(body, "data-sd-logp-bin", "log_query_string", prot.log_query_string);
    syncBinSlider(body, "data-sd-logp-bin", "access_log_stdout", prot.access_log_stdout);

    syncInputValue(el("sd-log-sr"), gl.sample_rate ?? 0.1);
    syncInputValue(el("sd-log-flush"), seg.flush_interval_secs ?? 10);
    syncInputValue(el("sd-log-brec"), seg.max_batch_records ?? 512);
    syncInputValue(el("sd-log-bkb"), Math.max(16, Math.round((seg.max_batch_bytes ?? 1048576) / 1024)));
    syncInputValue(el("sd-log-ret"), seg.retention_hours ?? 72);
    syncInputValue(el("sd-log-disk"), Math.max(16, Math.round((seg.max_disk_bytes ?? 268435456) / 1048576)));
    syncInputValue(el("sd-log-maxrec"), seg.max_recent_logs ?? 2000);
    syncInputValue(el("sd-logp-rps"), prot.max_records_per_sec ?? 500);
    syncInputValue(el("sd-logp-iprps"), prot.max_per_ip_per_sec ?? 20);
    syncInputValue(el("sd-logp-mbmin"), Math.max(1, Math.round((prot.max_bytes_per_min ?? 8388608) / 1048576)));
    syncInputValue(el("sd-logp-dedup"), prot.dedup_window_secs ?? 10);
    syncInputValue(el("sd-logp-warn"), prot.warn_rate_per_sec ?? 20);
  }

  /* ==================== STORAGE & RETENTION ==================== */

  function resetStorageDraftFromServer() {
    storageDraft = {
      control: JSON.parse(JSON.stringify(storageData?.control_retention || {})),
      maintainer: JSON.parse(JSON.stringify(storageData?.maintainer_retention || {})),
    };
    storageDirty = false;
    store.endLocalDraft("system:storage");
  }

  async function loadStorage({ forceDraft = false } = {}) {
    if (storageLoading) return;
    storageLoading = true;
    try {
      storageData = await api("/api/storage/retention");
      if (!storageDirty || !storageDraft || forceDraft) {
        resetStorageDraftFromServer();
      }
      if (subTab === "storage") update("live");
    } catch (e) {
      showToast(e.message, true);
    } finally {
      storageLoading = false;
    }
  }

  function collectStoragePayload(container) {
    const nextControl = {};
    container.querySelectorAll("[data-cret]").forEach((inp) => {
      nextControl[inp.dataset.cret] = parseNum(inp.value, 0, 0);
    });
    const nextMaint = {};
    container.querySelectorAll("[data-mret]").forEach((inp) => {
      nextMaint[inp.dataset.mret] = parseNum(inp.value, 0, 0);
    });
    const mib = container.querySelector("[data-mret-mib]");
    if (mib) nextMaint.max_db_bytes = parseNum(mib.value, 1024, 16) * 1048576;
    return { control_retention: nextControl, maintainer_retention: nextMaint };
  }

  function mountStorage(body) {
    const numField = (label, attr, key, min = 0) =>
      `<label><span>${esc(label)}</span><input type="number" min="${min}" ${attr}="${key}" /></label>`;

    createViewShell(body, {
      key: "storage",
      html: `
        <div class="panel">
          <div class="panel-header" style="margin-bottom:0;">
            <div>
              <h3>${esc(t("Retention Policy Controls"))}</h3>
              <span class="muted-sm">${esc(t("Applies immediately to both Control Plane and Maintainer nodes (independent of Cluster Defaults draft)."))}</span>
            </div>
            <div class="btn-row">
              <span id="st-dirty-pill" class="pill warn hidden">DRAFT</span>
              <button type="button" id="btn-storage-reset" class="btn sm ghost hidden">${esc(t("Reset"))}</button>
              <button type="button" id="btn-storage-cleanup" class="btn sm">${esc(t("Run Cleanup Now"))}</button>
              <button type="button" id="btn-storage-save" class="btn sm primary">${esc(t("Save & Push"))}</button>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div>
              <h3>Control Plane Storage</h3>
              <span class="muted-sm" id="st-cp-usage">Loading storage stats…</span>
            </div>
          </div>
          <div class="kpi-grid" style="margin-bottom:16px;">
            ${renderKpiCard({ id: "st-kpi-db", label: "DB", value: "—", sub: "WAL —" })}
            ${renderKpiCard({ id: "st-kpi-rel", label: "Releases", value: "0", sub: "cluster history" })}
            ${renderKpiCard({ id: "st-kpi-aud", label: "Audit Logs", value: "0", sub: "Nodes: 0" })}
            ${renderKpiCard({ id: "st-kpi-cln", label: "Last Cleanup", value: "never", sub: "interval: 60m" })}
          </div>
          <div class="form-grid">
            ${numField("Releases retention (days, 0 = off)", "data-cret", "config_releases_retention_days", 0)}
            ${numField("Releases max count", "data-cret", "config_releases_max_count", 1)}
            ${numField("Audit logs retention (days)", "data-cret", "audit_logs_retention_days", 0)}
            ${numField("Audit logs max rows", "data-cret", "audit_logs_max_rows", 1)}
            ${numField("Expired passphrase retention (hours)", "data-cret", "expired_passphrases_retention_hours", 0)}
            ${numField("Cleanup interval (mins)", "data-cret", "control_cleanup_interval_mins", 1)}
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3>Maintainer Storage &amp; Retention</h3>
          </div>
          <div class="table-scroll" style="margin-bottom:16px;">
            <table class="table">
              <thead><tr><th>Maintainer</th><th>DB</th><th>WAL</th><th>Access</th><th>Summaries</th><th>Fingerprints</th><th>Evilpot</th><th>Bans</th><th>Alerts</th></tr></thead>
              <tbody id="st-maint-tbody"></tbody>
            </table>
          </div>
          <div class="storage-section" style="margin-top:0;padding-top:0;border-top:none;">
            <div class="storage-section-title">${esc(t("Traffic, Stats & Fingerprints"))}</div>
            <div class="form-grid">
              ${numField("Access logs retention (hours)", "data-mret", "access_logs_retention_hours", 0)}
              ${numField("Access logs max rows", "data-mret", "access_logs_max_rows", 1)}
              ${numField("Stats retention (days)", "data-mret", "stats_retention_days", 0)}
              ${numField("Max minute summaries", "data-mret", "max_summaries", 1)}
              ${numField("Fingerprint retention (days)", "data-mret", "fingerprints_retention_days", 0)}
              ${numField("Max fingerprints", "data-mret", "max_fingerprints", 1)}
            </div>
          </div>
          <div class="storage-section">
            <div class="storage-section-title">${esc(t("Evilpot Honeypot"))}</div>
            <div class="form-grid-3">
              ${numField("Evilpot retention (days)", "data-mret", "evilpot_retention_days", 0)}
              ${numField("Max evilpot events", "data-mret", "evilpot_max_events", 1)}
              ${numField("Max evilpot sessions", "data-mret", "evilpot_max_sessions", 1)}
            </div>
          </div>
          <div class="storage-section">
            <div class="storage-section-title">${esc(t("Bans, Alerts & DB Limits"))}</div>
            <div class="form-grid">
              ${numField("Ban history retention (days)", "data-mret", "bans_retention_days", 0)}
              ${numField("Max ban rows", "data-mret", "bans_max_rows", 1)}
              ${numField("Alert retention (days)", "data-mret", "alerts_retention_days", 0)}
              ${numField("Max alert rows", "data-mret", "alerts_max_rows", 1)}
              ${numField("Max DB size (MiB)", "data-mret-mib", "max_db_bytes", 16)}
              ${numField("Cleanup interval (mins)", "data-mret", "cleanup_interval_mins", 5)}
            </div>
          </div>
        </div>
      `,
      onMount: (container) => {
        const markDirty = () => {
          if (!storageDraft) {
            storageDraft = { control: {}, maintainer: {} };
          }
          storageDirty = true;
          store.beginLocalDraft("system:storage");
          patchClass(el("st-dirty-pill"), "hidden", false);
          patchClass(el("btn-storage-reset"), "hidden", false);
        };

        container.querySelectorAll("[data-cret]").forEach((inp) => {
          inp.addEventListener("input", () => {
            markDirty();
            storageDraft.control[inp.dataset.cret] = parseNum(inp.value, 0, 0);
          });
        });
        container.querySelectorAll("[data-mret]").forEach((inp) => {
          inp.addEventListener("input", () => {
            markDirty();
            storageDraft.maintainer[inp.dataset.mret] = parseNum(inp.value, 0, 0);
          });
        });
        container.querySelectorAll("[data-mret-mib]").forEach((inp) => {
          inp.addEventListener("input", () => {
            markDirty();
            storageDraft.maintainer.max_db_bytes = parseNum(inp.value, 1024, 16) * 1048576;
          });
        });

        el("btn-storage-reset")?.addEventListener("click", () => {
          resetStorageDraftFromServer();
          syncStorage(container);
        });

        const executeStorageSave = async () => {
          if (storageBusy) return;
          storageBusy = true;
          syncStorageButtons();
          try {
            const payload = { ...collectStoragePayload(container), push: true };
            const res = await api("/api/storage/retention", { method: "PUT", body: JSON.stringify(payload) });
            if ((res.push_errors || []).length) {
              showToast(`Saved, but ${res.push_errors.length} node(s) failed to apply`, true);
            } else {
              showToast(res.release?.revision ? `Saved · release ${res.release.revision}` : "Retention policy saved");
            }
            storageDirty = false;
            store.endLocalDraft("system:storage");
            await store.loadTopology(true);
            await loadStorage({ forceDraft: true });
          } catch (e) {
            showToast(e.message, true);
          } finally {
            storageBusy = false;
            syncStorageButtons();
          }
        };

        el("btn-storage-save")?.addEventListener("click", () => {
          if (storageBusy) return;
          runWithDraftGuard(t("Save & Push Retention"), executeStorageSave);
        });

        el("btn-storage-cleanup")?.addEventListener("click", async () => {
          if (storageBusy) return;
          storageBusy = true;
          syncStorageButtons();
          try {
            const res = await api("/api/storage/cleanup", { method: "POST" });
            const cc = res.control_cleanup || {};
            const maint = (res.maintainer_cleanups || []).filter((x) => x.ok).length;
            showToast(
              `Cleanup done · ${cc.deleted_audit_logs ?? 0} audit rows, ${cc.deleted_releases ?? 0} releases, ${maint} maintainer(s)`
            );
            await loadStorage({ forceDraft: false });
          } catch (e) {
            showToast(e.message, true);
          } finally {
            storageBusy = false;
            syncStorageButtons();
          }
        });
      },
    });
  }

  function syncStorageButtons() {
    if (el("btn-storage-save")) el("btn-storage-save").disabled = storageBusy;
    if (el("btn-storage-cleanup")) el("btn-storage-cleanup").disabled = storageBusy;
    patchClass(el("st-dirty-pill"), "hidden", !storageDirty);
    patchClass(el("btn-storage-reset"), "hidden", !storageDirty);
  }

  function syncStorage(body) {
    mountStorage(body);
    syncStorageButtons();
    if (!storageData) {
      loadStorage();
      return;
    }

    const cs = storageData.control_stats || {};
    const c = storageDraft?.control || storageData.control_retention || {};
    const m = storageDraft?.maintainer || storageData.maintainer_retention || {};

    patchText(el("st-cp-usage"), `SQLite live usage · ${formatBytes((cs.db_bytes || 0) + (cs.wal_bytes || 0))}`);
    patchText(el("st-kpi-db-val"), formatBytes(cs.db_bytes || 0));
    patchText(el("st-kpi-db-sub"), `WAL ${formatBytes(cs.wal_bytes || 0)}`);
    patchText(el("st-kpi-rel-val"), formatCompact(cs.config_releases_rows || 0));
    patchText(el("st-kpi-aud-val"), formatCompact(cs.audit_logs_rows || 0));
    patchText(el("st-kpi-aud-sub"), `Nodes: ${formatCompact(cs.nodes_rows || 0)}`);
    const clnVal = el("st-kpi-cln-val");
    if (clnVal) {
      clnVal.style.fontSize = "15px";
      patchText(clnVal, cs.last_cleanup_at ? formatDateTime(cs.last_cleanup_at) : "never");
    }
    patchText(el("st-kpi-cln-sub"), `interval: ${c.control_cleanup_interval_mins ?? 60}m`);

    // Only sync retention inputs when the user does not have unsaved local edits
    if (!storageDirty) {
      body.querySelectorAll("[data-cret]").forEach((inp) => {
        syncInputValue(inp, c[inp.dataset.cret] ?? "");
      });
      body.querySelectorAll("[data-mret]").forEach((inp) => {
        syncInputValue(inp, m[inp.dataset.mret] ?? "");
      });
      const mib = body.querySelector("[data-mret-mib]");
      if (mib) {
        syncInputValue(mib, m.max_db_bytes ? Math.round(m.max_db_bytes / 1048576) : 1024);
      }
    }

    reconcileList(el("st-maint-tbody"), storageData.maintainer_stats || [], {
      getKey: (s, idx) => s.maintainer_tag || String(idx),
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><code data-ms-tag></code></td>
          <td data-ms-db></td>
          <td data-ms-wal></td>
          <td data-ms-acc></td>
          <td data-ms-sum></td>
          <td data-ms-fp></td>
          <td data-ms-ep></td>
          <td data-ms-ban></td>
          <td data-ms-al></td>
        `;
        return tr;
      },
      update: (tr, s) => {
        patchText(tr.querySelector("[data-ms-tag]"), s.maintainer_tag || "-");
        patchText(tr.querySelector("[data-ms-db]"), formatBytes(s.db_bytes || 0));
        patchText(tr.querySelector("[data-ms-wal]"), formatBytes(s.wal_bytes || 0));
        patchText(tr.querySelector("[data-ms-acc]"), formatCompact(s.access_logs_rows || 0));
        patchText(tr.querySelector("[data-ms-sum]"), formatCompact(s.minute_summaries_rows || 0));
        patchText(tr.querySelector("[data-ms-fp]"), formatCompact(s.fingerprints_rows || 0));
        patchText(
          tr.querySelector("[data-ms-ep]"),
          `${formatCompact(s.evilpot_sessions_rows || 0)} / ${formatCompact(s.evilpot_events_rows || 0)}`
        );
        patchText(tr.querySelector("[data-ms-ban]"), formatCompact(s.ban_records_rows || 0));
        patchText(tr.querySelector("[data-ms-al]"), formatCompact(s.alerts_rows || 0));
      },
      emptyHtml: `<tr><td colspan="9" class="muted">${esc(t("No Maintainer storage stats reported yet"))}</td></tr>`,
    });
  }

  /* ==================== GIT-STYLE RELEASES ==================== */

  async function loadReleases() {
    if (releasesLoading) return;
    releasesLoading = true;
    try {
      releasesData = await api("/api/config-releases?limit=100");
      patchText(el("sys-releases-count"), String(releasesCount()));
      if (subTab === "releases") update("live");
    } catch (e) {
      showToast(e.message, true);
    } finally {
      releasesLoading = false;
    }
  }

  function openReleaseDetails(rec) {
    const rows = (rec.nodes || [])
      .map(
        (n) =>
          `<tr><td><code>${esc(n.node_tag)}</code></td><td><span class="pill ${
            n.status === "applied" ? "ok" : n.status === "failed" ? "err" : "warn"
          }">${esc(n.status)}</span></td><td class="muted-sm">${esc(
            n.updated_at ? formatDateTime(n.updated_at) : "-"
          )}</td><td>${esc(n.error || "-")}</td></tr>`
      )
      .join("");
    openModal({
      title: `Release ${rec.revision}`,
      bodyHtml: `
        <div class="fp-detail-grid">
          <div class="fp-kv"><div class="fp-kv-lbl">Full Hash</div><div class="fp-kv-val"><code style="word-break:break-all;">${esc(rec.revision_full)}</code></div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Parent / Trigger</div><div class="fp-kv-val">${esc(rec.parent_revision || "—")} · ${esc(rec.trigger_kind || "-")}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">Actor / Time</div><div class="fp-kv-val">${esc(rec.pushed_by || "-")} · ${esc(formatDateTime(rec.created_at))}</div></div>
          <div class="fp-kv"><div class="fp-kv-lbl">CRS Version</div><div class="fp-kv-val"><code>${esc(rec.crs_version || "-")}</code></div></div>
        </div>
        ${rec.message ? `<p class="muted-sm" style="margin-top:10px;">${esc(rec.message)}</p>` : ""}
        <div class="table-scroll" style="margin-top:10px;">
          <table class="table">
            <thead><tr><th>Node</th><th>Status</th><th>Updated</th><th>Error</th></tr></thead>
            <tbody>${rows || `<tr><td colspan="4" class="muted">no per-node records</td></tr>`}</tbody>
          </table>
        </div>`,
      actions: [{ label: t("Close"), cls: "primary" }],
    });
  }

  function confirmRollback(rev) {
    const dirtyNote = store.dirty
      ? `<p class="muted-sm" style="margin-top:8px;color:var(--warn);">${esc(t("Warning: you have unsaved topology draft changes that will be discarded after rollback."))}</p>`
      : "";
    openModal({
      title: `Rollback to ${rev}`,
      bodyHtml: `<p>Create a new forward release that reverts the cluster to <span class="rev-badge">${esc(rev)}</span>?</p>${dirtyNote}`,
      actions: [
        { label: t("Cancel"), cls: "ghost" },
        {
          label: "Rollback",
          cls: "danger",
          onClick: async () => {
            releasesBusy = true;
            syncReleases(el("sys-sub-body"));
            try {
              const res = await api(`/api/config-releases/${encodeURIComponent(rev)}/rollback`, { method: "POST" });
              showToast(`Rolled back as ${res.revision}`);
              await store.loadTopology(true);
              await loadReleases();
            } catch (e) {
              showToast(e.message, true);
            } finally {
              releasesBusy = false;
              if (subTab === "releases") syncReleases(el("sys-sub-body"));
            }
          },
        },
      ],
    });
  }

  function mountReleases(body) {
    createViewShell(body, {
      key: "releases",
      html: `
        <div class="panel">
          <div class="panel-header">
            <h3 id="rel-title"></h3>
            <div class="btn-row">
              <span class="muted-sm">Latest <code id="rel-latest">-</code></span>
              <button type="button" id="btn-releases-refresh" class="btn sm">${esc(t("Refresh"))}</button>
            </div>
          </div>
          <div class="table-scroll">
            <table class="table">
              <thead><tr><th>Revision</th><th>Parent</th><th>Time</th><th>Actor</th><th>Trigger</th><th>Nodes</th><th>Actions</th></tr></thead>
              <tbody id="rel-tbody"></tbody>
            </table>
          </div>
        </div>
      `,
      onMount: () => {
        el("btn-releases-refresh")?.addEventListener("click", loadReleases);
        el("rel-tbody")?.addEventListener("click", (ev) => {
          const detBtn = ev.target.closest("[data-rel-details]");
          if (detBtn) {
            const list = releasesData?.releases || [];
            const rec = list.find((r) => r.revision === detBtn.dataset.relDetails);
            if (rec) openReleaseDetails(rec);
            return;
          }
          const rbBtn = ev.target.closest("[data-rel-rb]");
          if (rbBtn && !rbBtn.disabled) {
            confirmRollback(rbBtn.dataset.relRb);
          }
        });
      },
    });
  }

  function syncReleases(body) {
    if (!body) return;
    mountReleases(body);
    if (!releasesData) {
      patchHtml(el("rel-tbody"), `<tr><td colspan="7" class="muted">Loading releases…</td></tr>`, { guardFocus: false });
      loadReleases();
      return;
    }

    const list = releasesData.releases || [];
    const latestRev = releasesData.latest_revision || "";
    const total = releasesCount();
    patchText(el("rel-title"), `Global Releases (${total})`);
    patchText(el("rel-latest"), latestRev || "-");
    patchText(el("sys-releases-count"), String(total));

    reconcileList(el("rel-tbody"), list, {
      getKey: (r) => r.revision,
      create: () => {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><span class="rev-badge" data-r-rev></span> <span class="pill ok hidden" data-r-latest>latest</span></td>
          <td data-r-parent></td>
          <td class="muted-sm" data-r-time></td>
          <td data-r-actor></td>
          <td class="muted-sm" data-r-trig></td>
          <td><span data-r-sum></span></td>
          <td>
            <div class="btn-row">
              <button type="button" class="btn sm" data-rel-details="">Details</button>
              <button type="button" class="btn sm danger" data-rel-rb="">Rollback</button>
            </div>
          </td>
        `;
        return tr;
      },
      update: (tr, r) => {
        patchText(tr.querySelector("[data-r-rev]"), r.revision);
        patchClass(tr.querySelector("[data-r-latest]"), "hidden", r.revision !== latestRev);
        patchHtml(
          tr.querySelector("[data-r-parent]"),
          r.parent_revision ? `<span class="rev-badge">${esc(r.parent_revision)}</span>` : "—",
          { guardFocus: false }
        );
        patchText(tr.querySelector("[data-r-time]"), formatDateTime(r.created_at));
        patchText(tr.querySelector("[data-r-actor]"), r.pushed_by || "-");
        patchText(tr.querySelector("[data-r-trig]"), r.trigger_kind || "-");

        const nodes = r.nodes || [];
        const applied = nodes.filter((n) => n.status === "applied").length;
        const failed = nodes.filter((n) => n.status === "failed").length;
        const pillCls = failed ? "err" : applied === nodes.length && nodes.length ? "ok" : "warn";
        patchHtml(tr.querySelector("[data-r-sum]"), `<span class="pill ${pillCls}">${applied}/${nodes.length} applied</span>`, {
          guardFocus: false,
        });

        const detBtn = tr.querySelector("[data-rel-details]");
        if (detBtn) detBtn.dataset.relDetails = r.revision;
        const rbBtn = tr.querySelector("[data-rel-rb]");
        if (rbBtn) {
          rbBtn.dataset.relRb = r.revision;
          rbBtn.disabled = releasesBusy || r.revision === latestRev;
        }
      },
      emptyHtml: `<tr><td colspan="7" class="muted">${esc(t("No releases yet — deploy a topology to create the first one"))}</td></tr>`,
    });
  }

  /* ==================== YAML SOURCE ==================== */

  function mountYaml(body) {
    createViewShell(body, {
      key: "yaml",
      html: `
        <div class="panel">
          <div class="panel-header">
            <div style="display:flex;align-items:center;gap:10px;">
              <h3>${esc(t("YAML Source"))}</h3>
              <span id="sys-yaml-dirty-pill" class="pill warn hidden">DRAFT</span>
            </div>
            <div class="btn-row">
              <button type="button" id="btn-yaml-sync-from-draft" class="btn sm">Refresh from Draft</button>
              <button type="button" id="btn-yaml-apply" class="btn sm primary">${esc(t("Parse & Apply YAML to Draft"))}</button>
            </div>
          </div>
          <p class="muted-sm" style="margin-bottom:10px;">${esc(t('Note: Secret fields are shown redacted as "********" and preserved on apply unless replaced.'))}</p>
          <textarea id="sys-yaml-editor" class="code-editor yaml-editor" spellcheck="false"></textarea>
        </div>
      `,
      onMount: () => {
        el("sys-yaml-editor")?.addEventListener("input", () => {
          yamlDirty = true;
          store.beginLocalDraft("system:yaml");
          patchClass(el("sys-yaml-dirty-pill"), "hidden", false);
        });
        el("btn-yaml-sync-from-draft")?.addEventListener("click", async () => {
          try {
            const res = await store.validate(null);
            yamlDirty = false;
            store.endLocalDraft("system:yaml");
            patchClass(el("sys-yaml-dirty-pill"), "hidden", true);
            const editor = el("sys-yaml-editor");
            if (editor) editor.value = res.yaml || store.yaml || "";
            showToast("Synced YAML from current draft");
          } catch (e) {
            showToast(e.message, true);
          }
        });
        el("btn-yaml-apply")?.addEventListener("click", async () => {
          try {
            const raw = el("sys-yaml-editor")?.value || "";
            const res = await store.validate(raw);
            if (res.valid) {
              yamlDirty = false;
              store.endLocalDraft("system:yaml");
              patchClass(el("sys-yaml-dirty-pill"), "hidden", true);
            }
            showToast(
              res.valid ? "Parsed YAML & applied to draft" : `Parsed with ${(res.errors || []).length} error(s)`,
              !res.valid
            );
          } catch (e) {
            showToast(e.message, true);
          }
        });
      },
    });
  }

  function syncYaml(body) {
    mountYaml(body);
    patchClass(el("sys-yaml-dirty-pill"), "hidden", !yamlDirty);
    if (!yamlDirty) {
      syncInputValue(el("sys-yaml-editor"), store.yaml || "");
    }
  }

  /* ==================== LIFECYCLE ==================== */

  function mount(root, opts = {}) {
    if (opts?.subTab) subTab = opts.subTab;
    const target = root || el("tab-system");
    if (!target) return;

    if (storageDirty) store.beginLocalDraft("system:storage");
    if (yamlDirty) store.beginLocalDraft("system:yaml");

    createViewShell(target, {
      key: "system",
      html: `
        <div class="subtabs-bar">
          <div class="subtabs-list">
            <button type="button" class="subtab-btn" data-sys-sub="defaults">
              <span id="sys-sub-lbl-defaults">${esc(t("Cluster Defaults"))}</span>
            </button>
            <button type="button" class="subtab-btn" data-sys-sub="storage">
              <span id="sys-sub-lbl-storage">${esc(t("Storage & Retention"))}</span>
            </button>
            <button type="button" class="subtab-btn" data-sys-sub="releases">
              <span id="sys-sub-lbl-releases">${esc(t("Releases"))}</span>
              <span id="sys-releases-count" class="subtab-count">0</span>
            </button>
            <button type="button" class="subtab-btn" data-sys-sub="yaml">
              <span id="sys-sub-lbl-yaml">${esc(t("YAML Source"))}</span>
            </button>
          </div>
        </div>
        <div id="sys-sub-body" class="defaults-workspace"></div>
      `,
      onMount: (r) => {
        r.querySelectorAll("[data-sys-sub]").forEach((btn) => {
          btn.addEventListener("click", () => {
            subTab = btn.dataset.sysSub;
            if (subTab === "storage") loadStorage();
            else if (subTab === "releases") loadReleases();
            else if (subTab === "yaml" && store.dirty && !yamlDirty) {
              store.validate(null).then(() => {
                if (subTab === "yaml") update("live");
              }).catch(() => {});
            }
            update("subtab");
          });
        });
      },
    });
  }

  function update(reason = "update") {
    mount();
    updateSubtabBar(reason);
    const body = el("sys-sub-body");
    if (!body) return;
    if (reason === "lang") body.dataset.shellKey = "";
    if (subTab === "defaults") syncDefaults(body);
    else if (subTab === "storage") syncStorage(body);
    else if (subTab === "releases") syncReleases(body);
    else syncYaml(body);
  }

  async function refresh(opts = {}) {
    if (opts.subTab) subTab = opts.subTab;
    mount(null, opts);
    if (!store.loaded) await store.loadTopology(false);
    if (subTab === "storage") {
      await loadStorage({ forceDraft: false });
    } else if (subTab === "releases") {
      await loadReleases();
    } else if (subTab === "yaml" && store.dirty && !yamlDirty) {
      try {
        await store.validate(null);
      } catch {}
    } else if (!releasesData && !opts.background) {
      // Populate Releases subtab badge count on initial System visit
      loadReleases();
    }
    update(opts.background ? "live" : "refresh");
  }

  function unmount() {
    store.endLocalDraft("system:storage");
    store.endLocalDraft("system:yaml");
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
