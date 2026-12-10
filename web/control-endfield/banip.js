// One-click "ban this IP" (and optional AbuseIPDB report) shared by the logging views.
//
// Banning is dispatched to the Ingress node that observed the traffic, so the node keeps owning
// the ban table. Reporting is *also* delegated to that node (`/api/security/abuseipdb/report`),
// which is the only component holding the AbuseIPDB key, daily quota and 24h dedupe ledger —
// Control merely signs and forwards the request.
import { t } from "./i18n.js";
import { closeModal, el, esc, openModal, showToast } from "./ui.js";

const TTL_CHOICES = [
  [1800, "30 min"],
  [3600, "1 hour"],
  [21600, "6 hours"],
  [86400, "24 hours"],
  [604800, "7 days"],
];

/**
 * Effective AbuseIPDB reporting state for `nodeTag`.
 *
 * Mirrors `merge_abuseipdb_config` in the Control compiler: an `inherit: false` node block wins
 * verbatim, otherwise the global `defaults.ingress.abuseipdb` block applies (the node block can
 * only *raise* the setting, an untouched field serializes as its default and therefore inherits).
 * A redacted (`********`) key is non-empty, so it still counts as "configured" — the node holds
 * the real secret and is the final authority on whether a report is accepted.
 */
export function abuseReportState(store, nodeTag) {
  const defs = store?.spec?.defaults?.ingress?.abuseipdb || {};
  const nodeAb = nodeTag ? store?.spec?.nodes?.[nodeTag]?.ingress?.abuseipdb : null;
  const own = nodeAb && nodeAb.inherit === false;
  const enabled = Boolean(own ? nodeAb.report_enabled : defs.report_enabled);
  const hasKey = String((own ? nodeAb.api_key : nodeAb?.api_key || defs.api_key) || "").trim().length > 0;
  return { enabled, hasKey, ready: enabled && hasKey };
}

/** Compact reason that fits the 128-char cap the ban/report endpoints enforce. */
export function defaultBanReason(record, extra = "") {
  const act = String(record?.action || "").toLowerCase();
  const verdict = extra || (act && act !== "allow" && act !== "manual" ? act : "");
  const detail = record?.block_reason || record?.waf_category || "";
  return ["manual ban", verdict, detail]
    .filter(Boolean)
    .join(" · ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
}

/**
 * Open the ban confirmation dialog.
 *
 * @param {object}   opts
 * @param {Function} opts.api       Control API helper (`app.js#api`).
 * @param {object}   opts.store     Control store (used to detect AbuseIPDB report readiness).
 * @param {string}   opts.ip        Client IP to ban.
 * @param {string}  [opts.nodeTag]  Ingress node that observed the traffic.
 * @param {string}  [opts.reason]   Pre-filled reason.
 * @param {string}  [opts.context]  Short human context shown in the dialog (e.g. the request line).
 * @param {object}  [opts.evidence] Request facts published with an AbuseIPDB report:
 *                                  `{ host, method, path, user_agent }` (query string is dropped
 *                                  server-side; missing fields are simply omitted).
 * @param {Function}[opts.onDone]   Called after the ban request settles.
 */
export function openBanIpDialog({
  api,
  store,
  ip,
  nodeTag,
  reason,
  context = "",
  evidence = null,
  onDone,
}) {
  const target = String(ip || "").trim();
  if (!target) {
    showToast(t("This record has no client IP (HMAC-only)"), true);
    return;
  }
  const report = abuseReportState(store, nodeTag);
  let busy = false;

  const reportNote = report.ready
    ? t("Also files an AbuseIPDB report (requires report_enabled + API key).")
    : t("AbuseIPDB reporting is off or has no API key — enable it under Security → Threat Intel → AbuseIPDB.");

  // Show exactly what a public report would contain, so the operator can see the evidence
  // (and that the query string is dropped) before pressing the button.
  const ev = evidence || {};
  const evidenceLine = report.ready
    ? t('Published evidence: {host} · {method} {path} · UA "{ua}" (query string stripped)', {
        host: ev.host || "-",
        method: ev.method || "-",
        path: ev.path || "-",
        ua: String(ev.user_agent || "").slice(0, 60) || "-",
      })
    : "";

  openModal({
    title: t("Ban IP"),
    bodyHtml: `
      <div class="fp-detail-grid" style="margin-bottom:12px;">
        <div class="fp-kv">
          <div class="fp-kv-lbl">${esc(t("Client IP"))}</div>
          <div class="fp-kv-val"><strong>${esc(target)}</strong></div>
        </div>
        <div class="fp-kv">
          <div class="fp-kv-lbl">${esc(t("Ingress Node"))}</div>
          <div class="fp-kv-val">${esc(nodeTag || t("any ingress node"))}</div>
        </div>
      </div>
      ${context ? `<p class="muted-sm" style="word-break:break-all;margin:0 0 10px;">${esc(context)}</p>` : ""}
      <div style="display:flex;flex-direction:column;gap:12px;">
        <label>
          <span>${esc(t("Reason"))}</span>
          <input id="bi-reason" type="text" maxlength="128" value="${esc(reason || "manual dashboard ban")}" />
        </label>
        <label>
          <span>${esc(t("Ban Duration"))}</span>
          <select id="bi-ttl">
            ${TTL_CHOICES.map(([secs, label], i) => `<option value="${secs}"${i === 3 ? " selected" : ""}>${esc(label)}</option>`).join("")}
          </select>
        </label>
      </div>
      <p class="muted-sm" style="margin:12px 0 0;">${esc(reportNote)}</p>
      ${evidenceLine ? `<p class="muted-sm" style="margin:6px 0 0;word-break:break-all;">${esc(evidenceLine)}</p>` : ""}`,
    actions: [
      { label: t("Cancel"), cls: "ghost" },
      {
        label: t("Ban IP"),
        cls: report.ready ? "" : "primary",
        onClick: () => {
          submit({ report: false });
        },
      },
      report.ready
        ? {
            label: t("Ban + Report"),
            cls: "primary",
            onClick: () => {
              submit({ report: true });
            },
          }
        : null,
    ].filter(Boolean),
  });

  async function submit({ report: alsoReport }) {
    if (busy) return;
    busy = true;
    const reasonVal = (el("bi-reason")?.value || "").trim().slice(0, 128) || "manual dashboard ban";
    const ttlSecs = Number(el("bi-ttl")?.value) || 86400;
    closeModal();

    let banned = false;
    try {
      await api("/api/security/ban", {
        method: "POST",
        body: JSON.stringify({
          kind: "ip",
          target,
          reason: reasonVal,
          ttl_secs: ttlSecs,
          node_tag: nodeTag || null,
        }),
      });
      banned = true;
      showToast(t("Banned {ip} on {node}", { ip: target, node: nodeTag || t("all ingress nodes") }));
    } catch (e) {
      showToast(t("Ban failed: {err}", { err: e.message }), true);
    }

    if (alsoReport) {
      try {
        const res = await api("/api/security/abuseipdb/report", {
          method: "POST",
          body: JSON.stringify({
            ip: target,
            reason: reasonVal,
            node_tag: nodeTag || null,
            // Evidence, not bookkeeping: the URL/host/UA the operator picked from the log.
            host: evidence?.host || null,
            method: evidence?.method || null,
            path: evidence?.path || null,
            user_agent: evidence?.user_agent || null,
          }),
        });
        if (res?.ok) {
          showToast(t("Reported {ip} to AbuseIPDB", { ip: target }));
        } else {
          // Not an error dialog: `duplicate` / `quota_exhausted` are normal answers.
          const why = res?.detail || res?.error || res?.outcome || "unknown";
          showToast(t("AbuseIPDB report skipped: {why}", { why }), true);
        }
      } catch (e) {
        showToast(
          banned
            ? t("Ban applied, but the report failed: {err}", { err: e.message })
            : t("Report failed: {err}", { err: e.message }),
          true
        );
      }
    }

    busy = false;
    if (typeof onDone === "function") {
      try {
        onDone();
      } catch {}
    }
  }
}
