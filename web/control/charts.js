// Native SVG & HTML5 Visualization Engine for Exposure Control (Zero external deps)

export function formatCompact(n) {
  const num = Number(n) || 0;
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(2)}M`;
  if (num >= 1_000) return `${(num / 1_000).toFixed(1)}K`;
  return String(Math.round(num));
}

export function formatBytes(bytes) {
  const b = Number(bytes) || 0;
  if (b >= 1024 ** 3) return `${(b / 1024 ** 3).toFixed(2)} GB`;
  if (b >= 1024 ** 2) return `${(b / 1024 ** 2).toFixed(2)} MB`;
  if (b >= 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${b} B`;
}

const TZ_STORAGE_KEY = "exposure_display_tz";

export const TIMEZONE_OPTIONS = [
  ["auto", "Browser Local"],
  ["UTC", "UTC (UTC+0)"],
  ["Asia/Shanghai", "Asia/Shanghai (UTC+8)"],
  ["Asia/Hong_Kong", "Asia/Hong_Kong (UTC+8)"],
  ["Asia/Taipei", "Asia/Taipei (UTC+8)"],
  ["Asia/Singapore", "Asia/Singapore (UTC+8)"],
  ["Asia/Tokyo", "Asia/Tokyo (UTC+9)"],
  ["Europe/London", "Europe/London"],
  ["Europe/Berlin", "Europe/Berlin"],
  ["America/New_York", "America/New_York"],
  ["America/Chicago", "America/Chicago"],
  ["America/Los_Angeles", "America/Los_Angeles"],
  ["Australia/Sydney", "Australia/Sydney"],
];

let _cachedFmtTz = null;
let _cachedDateTimeFmt = null;

export function getDisplayTimeZone() {
  try {
    const saved = localStorage.getItem(TZ_STORAGE_KEY);
    if (saved && saved.trim()) return saved.trim();
  } catch {}
  return "auto";
}

export function setDisplayTimeZone(tz) {
  const clean = String(tz || "auto").trim() || "auto";
  try {
    if (clean === "auto") localStorage.removeItem(TZ_STORAGE_KEY);
    else localStorage.setItem(TZ_STORAGE_KEY, clean);
  } catch {}
  _cachedFmtTz = null;
  _cachedDateTimeFmt = null;
  return clean;
}

export function resolveActiveTimeZone() {
  const pref = getDisplayTimeZone();
  if (pref && pref !== "auto") return pref;
  try {
    const browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (browserTz) return browserTz;
  } catch {}
  return undefined;
}

function getDateTimeFormatter(tz) {
  const key = tz || "__browser__";
  if (_cachedDateTimeFmt && _cachedFmtTz === key) return _cachedDateTimeFmt;
  try {
    const opts = {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    };
    if (tz) opts.timeZone = tz;
    _cachedDateTimeFmt = new Intl.DateTimeFormat("en-GB", opts);
    _cachedFmtTz = key;
    return _cachedDateTimeFmt;
  } catch {
    return null;
  }
}

function extractParts(d) {
  const tz = resolveActiveTimeZone();
  const fmt = getDateTimeFormatter(tz);
  if (fmt) {
    try {
      const parts = fmt.formatToParts(d);
      const map = Object.create(null);
      for (const p of parts) map[p.type] = p.value;
      const hh = map.hour === "24" ? "00" : map.hour;
      if (map.month && map.day && hh && map.minute && map.second) {
        return { mo: map.month, da: map.day, hh, mm: map.minute, ss: map.second };
      }
    } catch {}
  }
  return {
    mo: String(d.getMonth() + 1).padStart(2, "0"),
    da: String(d.getDate()).padStart(2, "0"),
    hh: String(d.getHours()).padStart(2, "0"),
    mm: String(d.getMinutes()).padStart(2, "0"),
    ss: String(d.getSeconds()).padStart(2, "0"),
  };
}

export function parseTimestamp(isoOrEpoch) {
  if (isoOrEpoch == null || isoOrEpoch === "") return null;
  if (isoOrEpoch instanceof Date) {
    return Number.isNaN(isoOrEpoch.getTime()) ? null : isoOrEpoch;
  }
  if (typeof isoOrEpoch === "number") {
    if (!Number.isFinite(isoOrEpoch) || isoOrEpoch <= 0) return null;
    const ms = isoOrEpoch >= 1e12 ? isoOrEpoch : isoOrEpoch * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  let s = String(isoOrEpoch).trim();
  if (!s) return null;
  if (/^\d+(\.\d+)?$/.test(s)) {
    const n = Number(s);
    if (!Number.isFinite(n) || n <= 0) return null;
    const ms = n >= 1e12 ? n : n * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  // Truncate sub-millisecond fractional digits (e.g. RFC3339 nanoseconds) so Safari/WebKit parses cleanly.
  s = s.replace(/(\.\d{3})\d+/, "$1");
  // Normalize "YYYY-MM-DD HH:MM:SS(.mmm) UTC" or "+00:00" into strict ISO-8601.
  s = s.replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+UTC$/i, "$1T$2Z");
  s = s.replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*([+-]\d{2}:?\d{2})$/, "$1T$2$3");
  // Treat naive "YYYY-MM-DD HH:MM:SS" or "YYYY-MM-DDTHH:MM:SS" without offset as UTC.
  if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(s)) {
    s = `${s.replace(" ", "T")}Z`;
  }
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function getBrowserTimeZoneLabel() {
  const tz = resolveActiveTimeZone();
  try {
    const offsetPart = new Intl.DateTimeFormat("en-US", {
      timeZone: tz,
      timeZoneName: "shortOffset",
    })
      .formatToParts(new Date())
      .find((p) => p.type === "timeZoneName")?.value;
    const cleanOffset = offsetPart ? offsetPart.replace("GMT", "UTC") : "";
    if (tz && cleanOffset && cleanOffset !== tz) return `${tz} (${cleanOffset})`;
    if (tz) return tz;
  } catch {}
  const offsetMins = -new Date().getTimezoneOffset();
  const sign = offsetMins >= 0 ? "+" : "-";
  const absMins = Math.abs(offsetMins);
  const hh = Math.floor(absMins / 60);
  const mm = absMins % 60;
  return mm ? `UTC${sign}${hh}:${String(mm).padStart(2, "0")}` : `UTC${sign}${hh}`;
}

export function formatMinute(epochSec) {
  const d = parseTimestamp(epochSec);
  if (!d) return "-";
  const { hh, mm } = extractParts(d);
  return `${hh}:${mm}`;
}

export function formatAxisTime(epochSec, spanSec, prevEpochSec = null) {
  const d = parseTimestamp(epochSec);
  if (!d) return "-";
  const { mo, da, hh, mm } = extractParts(d);
  if (spanSec > 14 * 86400) return `${mo}-${da}`;
  if (spanSec > 18 * 3600) return `${mo}-${da} ${hh}:${mm}`;
  if (prevEpochSec != null) {
    const pd = parseTimestamp(prevEpochSec);
    if (pd) {
      const p = extractParts(pd);
      if (p.mo !== mo || p.da !== da) return `${mo}-${da} ${hh}:${mm}`;
    }
  }
  return `${hh}:${mm}`;
}

export function formatTooltipTime(epochSec, spanSec) {
  const d = parseTimestamp(epochSec);
  if (!d) return "-";
  const { mo, da, hh, mm } = extractParts(d);
  return spanSec > 18 * 3600 ? `${mo}-${da} ${hh}:${mm}` : `${hh}:${mm}`;
}

export function formatTimeOnly(isoOrEpoch) {
  if (!isoOrEpoch) return "-";
  const d = parseTimestamp(isoOrEpoch);
  if (!d) return String(isoOrEpoch);
  const { hh, mm, ss } = extractParts(d);
  return `${hh}:${mm}:${ss}`;
}

export function formatDateTime(isoOrEpoch) {
  if (!isoOrEpoch) return "-";
  const d = parseTimestamp(isoOrEpoch);
  if (!d) return String(isoOrEpoch);
  const { mo, da, hh, mm, ss } = extractParts(d);
  return `${mo}-${da} ${hh}:${mm}:${ss}`;
}

export function formatUptime(secs) {
  if (secs == null) return "-";
  const s = Number(secs);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

function esc(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function cssVar(name, fallback) {
  if (typeof document === "undefined") return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

export function themeColors() {
  return {
    accent: cssVar("--accent", "#0d9488"),
    accentHi: cssVar("--accent-hi", "#34d399"),
    ok: cssVar("--ok", "#34d399"),
    warn: cssVar("--warn", "#fbbf24"),
    danger: cssVar("--danger", "#fb7185"),
    purple: cssVar("--purple", "#a78bfa"),
    cyan: cssVar("--cyan", "#2dd4bf"),
    orange: cssVar("--orange", "#fb923c"),
    muted: cssVar("--muted", "#71717a"),
    text: cssVar("--text", "#fafafa"),
  };
}

function safeColor(c, fallback = "#2dd4bf") {
  return typeof c === "string" && /^#[0-9a-fA-F]{3,8}$/.test(c) ? c : fallback;
}

function finiteVal(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function smoothPath(pts, minY = -Infinity, maxY = Infinity) {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  const clampY = (y) => Math.max(minY, Math.min(maxY, y));
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    const segMinY = Math.min(p1.y, p2.y);
    const segMaxY = Math.max(p1.y, p2.y);
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampY(Math.max(segMinY, Math.min(segMaxY, p1.y + (p2.y - p0.y) / 6)));
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampY(Math.max(segMinY, Math.min(segMaxY, p2.y - (p3.y - p1.y) / 6)));
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

function currentThemeKey() {
  return typeof document !== "undefined" ? (document.documentElement.dataset.theme || "dark") : "dark";
}

function shouldSkipChartRender(container, sig) {
  if (!container) return true;
  if (container._chartSig === sig && container.childElementCount > 0) return true;
  container._chartSig = sig;
  return false;
}

/**
 * Interactive multi-series smooth SVG area/line/column chart with hover crosshair & tooltip.
 * Automatically renders clean rounded bars when there are <= 2 time buckets so sparse data
 * never degrades into an invisible single dot.
 * series: [{ name, color, values: number[], area?: boolean, dashed?: boolean }]
 */
export function renderAreaLineChart(
  container,
  { labels = [], series = [], unit = "", height = 220, emptyText = "No telemetry data yet", logScale = false, timeAxis = null }
) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), labels, series, unit, height, emptyText, logScale, timeAxis]);
  if (shouldSkipChartRender(container, sig)) return;
  const pointCount = timeAxis?.epochs?.length || labels.length;
  if (!pointCount || !series.length || series.every((s) => s.values.length === 0)) {
    container.innerHTML = `<div class="chart-empty">${esc(emptyText)}</div>`;
    return;
  }

  const W = Math.max(640, Math.round(container.clientWidth || 840));
  const H = Math.max(height, 260);
  const padL = 54;
  const padR = 24;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let epochs = Array.isArray(timeAxis?.epochs) && timeAxis.epochs.length === pointCount
    ? timeAxis.epochs.map(Number)
    : null;

  let domainStart = 0;
  let domainEnd = 0;
  let spanSec = 0;
  let bucketStepSec = 60;
  let activeSeries = series;
  let activeCount = pointCount;
  if (epochs) {
    let dataMin = Infinity;
    let dataMax = -Infinity;
    let minPosDiff = Infinity;
    for (let i = 0; i < epochs.length; i++) {
      if (epochs[i] < dataMin) dataMin = epochs[i];
      if (epochs[i] > dataMax) dataMax = epochs[i];
      if (i > 0) {
        const diff = epochs[i] - epochs[i - 1];
        if (diff > 0 && diff < minPosDiff) minPosDiff = diff;
      }
    }
    const winSecs = Number(timeAxis?.windowSecs);
    const reqStart = timeAxis?.fromMs != null ? Math.floor(Number(timeAxis.fromMs) / 1000) : null;
    const reqEnd = timeAxis?.toMs != null ? Math.floor(Number(timeAxis.toMs) / 1000) : null;
    if (reqStart != null && reqEnd != null && reqEnd > reqStart) {
      domainStart = Math.min(reqStart, dataMin);
      domainEnd = Math.max(reqEnd, dataMax);
    } else if (Number.isFinite(winSecs) && winSecs > 0 && reqEnd != null) {
      domainEnd = Math.max(reqEnd, dataMax);
      domainStart = Math.min(domainEnd - winSecs, dataMin);
    } else {
      domainStart = dataMin;
      domainEnd = dataMax;
    }
    spanSec = Math.max(60, domainEnd - domainStart);
    bucketStepSec = spanSec <= 6 * 3600 ? 60 : spanSec <= 24 * 3600 ? 300 : spanSec <= 7 * 86400 ? 3600 : 21600;
    if (Number.isFinite(minPosDiff)) bucketStepSec = Math.max(60, Math.min(bucketStepSec, minPosDiff));
    while (spanSec / bucketStepSec > 360) bucketStepSec *= 2;

    const gridStart = Math.floor(domainStart / bucketStepSec) * bucketStepSec;
    const gridEnd = Math.floor(domainEnd / bucketStepSec) * bucketStepSec;
    const slotCount = Math.max(1, Math.floor((gridEnd - gridStart) / bucketStepSec) + 1);
    if (slotCount >= 3 && slotCount <= 400) {
      const filledEpochs = new Array(slotCount);
      for (let k = 0; k < slotCount; k++) filledEpochs[k] = gridStart + k * bucketStepSec;
      activeSeries = series.map((s) => {
        const vals = new Array(slotCount).fill(0);
        for (let i = 0; i < epochs.length; i++) {
          const slot = Math.max(0, Math.min(slotCount - 1, Math.round((epochs[i] - gridStart) / bucketStepSec)));
          vals[slot] = finiteVal(s.values[i]);
        }
        return { ...s, values: vals };
      });
      epochs = filledEpochs;
      activeCount = slotCount;
      domainStart = filledEpochs[0];
      domainEnd = filledEpochs[slotCount - 1];
      spanSec = Math.max(60, domainEnd - domainStart);
    }
  }

  let rawMax = 1;
  let rawMinPos = Infinity;
  for (const s of activeSeries) {
    for (const v of s.values) {
      const fv = finiteVal(v);
      if (fv > rawMax) rawMax = fv;
      if (fv > 0 && fv < rawMinPos) rawMinPos = fv;
    }
  }
  const isSparse = activeCount <= 2 && (!epochs || spanSec <= bucketStepSec * 3);
  const useLog = logScale === true && !isSparse && activeCount > 2 && Number.isFinite(rawMinPos) && rawMax > 0;
  let yMax = 1;
  let step = 1;
  let tickValues = [];
  if (useLog) {
    const lg = logScaleInfo(rawMinPos, rawMax);
    yMax = lg.yMax;
    tickValues = lg.ticks;
  } else {
    const ns = niceScale(rawMax, 4);
    yMax = ns.yMax;
    step = ns.step;
    const count = Math.max(1, Math.round(yMax / step));
    for (let t = 0; t <= count; t++) tickValues.push(step * t);
  }
  const logFloor = useLog ? tickValues[0] : 0;

  const xAtEpoch = (ep) => padL + ((ep - domainStart) / spanSec) * plotW;
  const xAt = (i) => {
    if (isSparse) return padL + ((i + 0.5) / activeCount) * plotW;
    if (epochs) return xAtEpoch(epochs[i]);
    return padL + (i / (activeCount - 1)) * plotW;
  };
  const yAt = (v) => {
    const fv = finiteVal(v);
    if (useLog) {
      const lo = Math.log10(Math.max(logFloor, 1e-6));
      const hi = Math.log10(yMax);
      const clamped = Math.max(fv, logFloor, 1e-6);
      return padT + plotH - ((Math.log10(clamped) - lo) / Math.max(hi - lo, 1e-6)) * plotH;
    }
    return padT + plotH - (fv / yMax) * plotH;
  };

  const uid = `cg_${Math.random().toString(36).slice(2, 8)}`;

  let defs = "";
  let gridSvg = "";
  for (const val of tickValues) {
    const y = yAt(val);
    gridSvg += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" class="chart-grid" />`;
    const lbl = useLog
      ? fmtAxisValue(val, unit)
      : unit === "ms"
        ? `${val.toFixed(step < 1 ? 1 : 0)}`
        : unit === "bytes"
          ? formatBytes(val)
          : formatCompact(val);
    gridSvg += `<text x="${padL - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end" class="chart-axis-text">${esc(lbl)}</text>`;
  }

  let xLabelsSvg = "";
  if (epochs && !isSparse) {
    const tickCount = Math.min(7, Math.max(4, Math.floor(plotW / 105)));
    let prevTickEp = null;
    for (let t = 0; t <= tickCount; t++) {
      const ep = Math.round(domainStart + (spanSec * t) / tickCount);
      const x = xAtEpoch(ep);
      const lbl = formatAxisTime(ep, spanSec, prevTickEp);
      prevTickEp = ep;
      const anchor = t === 0 ? "start" : t === tickCount ? "end" : "middle";
      xLabelsSvg += `<text x="${x.toFixed(1)}" y="${H - 8}" text-anchor="${anchor}" class="chart-axis-text">${esc(lbl)}</text>`;
    }
  } else {
    const labelStep = Math.max(1, Math.ceil(labels.length / 8));
    const lastX = xAt(labels.length - 1);
    labels.forEach((lbl, i) => {
      const isLast = i === labels.length - 1;
      if (isLast || (i % labelStep === 0 && lastX - xAt(i) >= 48)) {
        xLabelsSvg += `<text x="${xAt(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="chart-axis-text">${esc(lbl)}</text>`;
      }
    });
  }

  let pathsSvg = "";
  if (isSparse) {
    // Render crisp grouped rounded bars for 1-2 minute buckets
    const groupW = Math.min(180, (plotW / activeCount) * 0.52);
    const barW = Math.max(16, Math.min(44, (groupW - (activeSeries.length - 1) * 6) / activeSeries.length));
    const totalGroup = barW * activeSeries.length + (activeSeries.length - 1) * 6;
    for (let li = 0; li < activeCount; li++) {
      const centerX = xAt(li);
      const startX = centerX - totalGroup / 2;
      activeSeries.forEach((s, si) => {
        const color = safeColor(s.color);
        const v = finiteVal(s.values[li]);
        const bx = startX + si * (barW + 6);
        const by = yAt(v);
        const bh = Math.max(v > 0 ? 4 : 0, padT + plotH - by);
        const gid = `${uid}_b_${si}`;
        if (li === 0) {
          defs += `
            <linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="${color}" stop-opacity="0.92" />
              <stop offset="100%" stop-color="${color}" stop-opacity="0.35" />
            </linearGradient>`;
        }
        pathsSvg += `<rect class="chart-bar-rect" style="animation-delay:${(li * 40 + si * 30)}ms" x="${bx.toFixed(1)}" y="${(padT + plotH - bh).toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="5" fill="url(#${gid})" />`;
        if (v > 0) {
          const fv =
            unit === "ms"
              ? `${v.toFixed(1)}`
              : unit === "bytes"
              ? formatBytes(v)
              : formatCompact(v);
          pathsSvg += `<text x="${(bx + barW / 2).toFixed(1)}" y="${(padT + plotH - bh - 5).toFixed(1)}" text-anchor="middle" class="chart-axis-text" fill="${color}">${esc(fv)}</text>`;
        }
      });
    }
  } else {
    activeSeries.forEach((s, si) => {
      const color = safeColor(s.color);
      const pts = s.values.map((v, i) => ({ x: xAt(i), y: yAt(v) }));
      const lineD = smoothPath(pts, padT, padT + plotH);
      const gid = `${uid}_${si}`;
      if (s.area) {
        defs += `
          <linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${color}" stop-opacity="0.22" />
            <stop offset="100%" stop-color="${color}" stop-opacity="0.0" />
          </linearGradient>`;
        const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
        pathsSvg += `<path class="chart-area-path" d="${areaD}" fill="url(#${gid})" />`;
      }
      pathsSvg += `<path class="chart-line-path${s.dashed ? " is-dashed" : ""}" ${s.dashed ? "" : 'pathLength="1"'} d="${lineD}" fill="none" stroke="${color}" stroke-width="2.2" ${s.dashed ? 'stroke-dasharray="5 4"' : ""} stroke-linecap="round" stroke-linejoin="round" />`;
      if (pts.length <= 28) {
        pts.forEach((p, i) => {
          if (finiteVal(s.values[i]) > 0) {
            pathsSvg += `<circle class="chart-point" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="2.4" fill="${color}" />`;
          }
        });
      }
    });
  }

  const legendHtml =
    activeSeries
      .map(
        (s) =>
          `<span class="chart-legend-item"><i style="background:${safeColor(s.color)}"></i>${esc(s.name)}</span>`
      )
      .join("") + (useLog ? `<span class="chart-legend-item muted-sm">log scale</span>` : "");

  container.innerHTML = `
    <div class="chart-legend">${legendHtml}</div>
    <div class="chart-svg-wrap" style="height:${H}px">
      <svg viewBox="0 0 ${W} ${H}" class="chart-svg" preserveAspectRatio="none">
        <defs>${defs}</defs>
        ${gridSvg}
        ${pathsSvg}
        ${xLabelsSvg}
        <line class="chart-crosshair hidden" x1="0" y1="${padT}" x2="0" y2="${padT + plotH}" />
        <rect class="chart-hit" x="${padL}" y="${padT}" width="${plotW}" height="${plotH}" fill="transparent" />
      </svg>
      <div class="chart-tooltip hidden"></div>
    </div>
  `;

  const wrap = container.querySelector(".chart-svg-wrap");
  const svg = container.querySelector(".chart-svg");
  const hit = container.querySelector(".chart-hit");
  const crosshair = container.querySelector(".chart-crosshair");
  const tooltip = container.querySelector(".chart-tooltip");

  let hoverRaf = null;
  let lastEv = null;
  let lastIdx = -1;
  let cachedSvgRect = null;
  let cachedWrapRect = null;
  let cachedTipWidth = 170;

  const paintHover = () => {
    hoverRaf = null;
    const ev = lastEv;
    if (!ev || !svg.isConnected) return;
    if (!cachedSvgRect) cachedSvgRect = svg.getBoundingClientRect();
    if (!cachedWrapRect) cachedWrapRect = wrap.getBoundingClientRect();
    if (!cachedSvgRect.width) return;

    const relX = ((ev.clientX - cachedSvgRect.left) / cachedSvgRect.width) * W;
    const ratio = Math.max(0, Math.min(1, (relX - padL) / plotW));
    let idx = 0;
    if (isSparse) {
      idx = Math.min(activeCount - 1, Math.floor(ratio * activeCount));
    } else if (epochs) {
      idx = Math.max(0, Math.min(activeCount - 1, Math.round(ratio * (activeCount - 1))));
    } else {
      idx = Math.round(ratio * (activeCount - 1));
    }

    if (idx !== lastIdx) {
      lastIdx = idx;
      const cx = xAt(idx);
      crosshair.setAttribute("x1", cx.toFixed(1));
      crosshair.setAttribute("x2", cx.toFixed(1));
      crosshair.classList.remove("hidden");

      const rows = activeSeries
        .map((s) => {
          const v = finiteVal(s.values[idx]);
          const fv =
            unit === "ms"
              ? `${v.toFixed(1)} ms`
              : unit === "bytes"
              ? formatBytes(v)
              : formatCompact(v);
          return `<div class="tt-row"><span><i style="background:${safeColor(s.color)}"></i>${esc(s.name)}</span><strong>${esc(fv)}</strong></div>`;
        })
        .join("");
      const tipTitle = epochs ? formatTooltipTime(epochs[idx], spanSec) : (labels[idx] || "-");
      tooltip.innerHTML = `<div class="tt-title">${esc(tipTitle)}</div>${rows}`;
      tooltip.classList.remove("hidden");
      cachedTipWidth = tooltip.offsetWidth || cachedTipWidth;
    }

    const px = ev.clientX - cachedWrapRect.left;
    const left = px > cachedWrapRect.width * 0.62 ? Math.max(6, px - cachedTipWidth - 12) : px + 12;
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `12px`;
  };

  hit.addEventListener("mouseenter", () => {
    cachedSvgRect = svg.getBoundingClientRect();
    cachedWrapRect = wrap.getBoundingClientRect();
  });

  hit.addEventListener("mousemove", (ev) => {
    lastEv = ev;
    if (!hoverRaf) hoverRaf = requestAnimationFrame(paintHover);
  });

  hit.addEventListener("mouseleave", () => {
    if (hoverRaf) { cancelAnimationFrame(hoverRaf); hoverRaf = null; }
    lastEv = null;
    lastIdx = -1;
    cachedSvgRect = null;
    cachedWrapRect = null;
    crosshair.classList.add("hidden");
    tooltip.classList.add("hidden");
  });
}

/**
 * Pick a human-friendly axis step (1 / 2 / 2.5 / 5 / 10 × 10^n) so tick labels are
 * uniform rounded values instead of arbitrary fractions like 12.5 / 37.5 (a common
 * source of "the Y axis looks wrong" reports on latency charts).
 */
function niceScale(maxVal, targetTicks = 4) {
  const raw = Number.isFinite(maxVal) && maxVal > 0 ? maxVal : 1;
  const rough = raw / Math.max(1, targetTicks);
  const exp = Math.pow(10, Math.floor(Math.log10(rough)));
  const norm = rough / exp;
  let mult;
  if (norm <= 1) mult = 1;
  else if (norm <= 2) mult = 2;
  else if (norm <= 2.5) mult = 2.5;
  else if (norm <= 5) mult = 5;
  else mult = 10;
  const step = mult * exp;
  const yMax = Math.ceil(raw / step) * step;
  return { yMax: Math.max(yMax, step), step };
}

/**
 * Build a logarithmic axis covering `[minPositive, maxVal]` with 1/2/5 × 10^n grid lines.
 * Bounds snap to the nearest ladder value so a 14 s p99 does not stretch the axis to 100 s.
 * Falls back to a power-of-ten-only ladder when the 1/2/5 ladder would be too dense.
 */
function logScaleInfo(minPositive, maxVal) {
  const lo = Math.max(minPositive, 1e-3);
  const hi = Math.max(maxVal, lo);
  const ladder = [];
  for (let e = Math.floor(Math.log10(lo)) - 1; e <= Math.ceil(Math.log10(hi)) + 1; e++) {
    for (const m of [1, 2, 5]) {
      ladder.push(Number((m * Math.pow(10, e)).toPrecision(6)));
    }
  }
  ladder.sort((a, b) => a - b);

  let yMin = ladder[0];
  for (const v of ladder) if (v <= lo) yMin = v;
  let yMax = ladder[ladder.length - 1];
  for (const v of ladder) {
    if (v >= hi) {
      yMax = v;
      break;
    }
  }
  if (!(yMax > yMin)) yMax = yMin * 10;

  const inRange = ladder.filter((v) => v >= yMin && v <= yMax);
  let ticks = [...new Set(inRange)];
  if (ticks.length > 7) ticks = ticks.filter((v) => String(v).match(/^[125]0*$/));
  if (ticks.length > 7) ticks = ticks.filter((_, i) => i % 2 === 0);
  if (ticks.length < 2) ticks = [yMin, yMax];
  return { yMax, ticks };
}

/** Axis tick label formatter shared by linear/log axes. */
function fmtAxisValue(val, unit) {
  if (unit === "bytes") return formatBytes(val);
  if (unit === "ms") {
    if (val >= 1) return Number.isInteger(val) ? val.toFixed(0) : val.toFixed(1);
    return String(Number(val.toFixed(3)));
  }
  return formatCompact(val);
}

/**
 * Interactive SVG Donut Chart with legend.
 */
export function renderDonutChart(container, { slices = [], centerValue = "0", centerLabel = "Total" }) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), slices, centerValue, centerLabel]);
  if (shouldSkipChartRender(container, sig)) return;
  const total = slices.reduce((a, s) => a + (Number(s.value) || 0), 0);
  const r = 46;
  const c = 2 * Math.PI * r;
  let offset = 0;

  let rings = "";
  if (total === 0) {
    rings = `<circle cx="64" cy="64" r="${r}" fill="none" stroke="var(--border)" stroke-width="12" />`;
  } else {
    for (const s of slices) {
      const val = Number(s.value) || 0;
      if (val <= 0) continue;
      const frac = val / total;
      const dash = frac * c;
      rings += `<circle class="donut-ring" cx="64" cy="64" r="${r}" fill="none" stroke="${safeColor(s.color)}" stroke-width="11"
        stroke-dasharray="${dash.toFixed(2)} ${(c - dash).toFixed(2)}"
        stroke-dashoffset="${(-offset).toFixed(2)}"
        transform="rotate(-90 64 64)" />`;
      offset += dash;
    }
  }

  const legend = slices
    .map((s) => {
      const pct = total > 0 ? Math.round(((Number(s.value) || 0) / total) * 100) : 0;
      return `
        <div class="donut-legend-row">
          <span class="donut-legend-name"><i style="background:${safeColor(s.color)}"></i>${esc(s.label)}</span>
          <span class="donut-legend-val">${esc(s.value)} <small>(${pct}%)</small></span>
        </div>`;
    })
    .join("");

  container.innerHTML = `
    <div class="donut-wrap">
      <svg viewBox="0 0 128 128" class="donut-svg">
        ${rings}
        <text x="64" y="61" text-anchor="middle" class="donut-center-val">${esc(centerValue)}</text>
        <text x="64" y="77" text-anchor="middle" class="donut-center-lbl">${esc(centerLabel)}</text>
      </svg>
      <div class="donut-legend">${legend}</div>
    </div>
  `;
}

/**
 * Ranked horizontal bar breakdown (e.g., Top Services or Top Nodes).
 */
export function renderBarList(container, items = [], emptyText = "No traffic recorded") {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), items, emptyText]);
  if (shouldSkipChartRender(container, sig)) return;
  if (!items.length) {
    container.innerHTML = `<div class="chart-empty">${esc(emptyText)}</div>`;
    return;
  }
  const totalReqs = Math.max(1, items.reduce((a, i) => a + finiteVal(i.requests), 0));
  let maxVal = 1;
  for (const it of items) {
    const r = finiteVal(it.requests);
    if (r > maxVal) maxVal = r;
  }
  container.innerHTML = `<div class="bar-list">${items
    .slice(0, 8)
    .map((it) => {
      const label = it.service_tag || it.node_tag || it.label || "-";
      const req = finiteVal(it.requests);
      const err = finiteVal(it.errors);
      const p50 = finiteVal(it.p50_ms);
      const p95 = finiteVal(it.p95_ms);
      const p99 = finiteVal(it.p99_ms);
      const pct = Math.max(4, Math.round((req / maxVal) * 100));
      const share = ((req / totalReqs) * 100).toFixed(1);
      const errRate = req > 0 ? ((err / req) * 100).toFixed(1) : "0.0";
      const errCls = err > 0 ? "err" : "ok";
      return `
        <div class="bar-item">
          <div class="bar-item-head">
            <span class="bar-item-title"><code>${esc(label)}</code> <small class="muted">${share}%</small></span>
            <span class="bar-item-metrics">
              <strong>${formatCompact(req)}</strong> req
              · <span class="pill ${errCls}">${errRate}% err</span>
              · <span class="muted">p50 ${p50.toFixed(1)} · p95 ${p95.toFixed(1)} · p99 ${p99.toFixed(1)}ms</span>
            </span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>`;
    })
    .join("")}</div>`;
}

/**
 * Visual Guard Protection Funnel.
 */
export function renderGuardFunnel(container, traffic) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), traffic]);
  if (shouldSkipChartRender(container, sig)) return;
  const total = finiteVal(traffic?.total_requests);
  const rl = finiteVal(traffic?.total_rate_limited);
  const chIssued = finiteVal(traffic?.total_challenges_issued);
  const chPassed = finiteVal(traffic?.total_challenges_passed);
  const blocked = finiteVal(traffic?.total_blocked);
  const errors = finiteVal(traffic?.total_errors);
  const clean = Math.max(0, total - rl - chIssued - blocked - errors);
  const cleanOrPassed = Math.min(total, clean + chPassed);

  const stages = [
    { label: "Total Requests", val: total, color: cssVar("--accent-hi", "#34d399") },
    { label: "Clean / Passed", val: cleanOrPassed, color: cssVar("--ok", "#10b981") },
    { label: "Blocked (WAF / Guard / Evilpot)", val: blocked, color: cssVar("--orange", "#e07a3c") },
    { label: "PoW Challenged", val: chIssued, color: cssVar("--purple", "#8b5cf6") },
    { label: "PoW Cleared", val: chPassed, color: cssVar("--cyan", "#2dd4bf") },
    { label: "Rate-Limited (429)", val: rl, color: cssVar("--warn", "#f59e0b") },
    { label: "5xx / Backend Errors", val: errors, color: cssVar("--danger", "#ef4444") },
  ];

  const denom = Math.max(1, total);
  container.innerHTML = `<div class="funnel-list">${stages
    .map((s) => {
      const pct = total > 0 ? Math.min(100, (s.val / denom) * 100) : 0;
      return `
        <div class="funnel-row">
          <div class="funnel-lbl">${esc(s.label)}</div>
          <div class="funnel-track">
            <div class="funnel-bar" style="width:${Math.max(s.val > 0 ? 3 : 0, pct).toFixed(1)}%;background:${safeColor(s.color)}"></div>
          </div>
          <div class="funnel-val">${formatCompact(s.val)} <small>${pct.toFixed(1)}%</small></div>
        </div>`;
    })
    .join("")}</div>`;
}

/**
 * Interactive Live Mesh Health Mini-Map for Overview Dashboard.
 */
export function renderMiniTopo(container, { spec, liveNodes = [], liveLinks = [], onNodeClick }) {
  if (!container) return;
  const sig = JSON.stringify([
    currentThemeKey(),
    Object.keys(spec?.nodes || {}),
    (spec?.links || []).map((l) => [l.from, l.to, l.mode]),
    (liveNodes || []).map((n) => [n.node_tag, n.online, n.roles]),
    (liveLinks || []).map((l) => [l.node_tag, l.peer_tag, l.state, l.rtt_ms]),
  ]);
  if (shouldSkipChartRender(container, sig)) return;
  const nodeMap = spec?.nodes && Object.keys(spec.nodes).length ? spec.nodes : {};
  const tags = Object.keys(nodeMap).length
    ? Object.keys(nodeMap)
    : liveNodes.map((n) => n.node_tag);

  if (!tags.length) {
    container.innerHTML = `<div class="chart-empty">No topology or registered nodes yet. Add nodes in Topology or run Discovery.</div>`;
    return;
  }

  const onlineByTag = new Map(liveNodes.map((n) => [n.node_tag, n]));
  const linkHealthByPair = new Map();
  for (const l of liveLinks) {
    linkHealthByPair.set(`${l.node_tag}->${l.peer_tag}`, l);
  }

  // Group into columns by role
  const cols = { ingress: [], relay: [], egress: [], maintainer: [], other: [] };
  for (const tag of tags) {
    const r = nodeMap[tag]?.roles || {};
    const liveRoles = onlineByTag.get(tag)?.roles || [];
    const has = (name) => Boolean(r[name] || liveRoles.includes(name));
    if (has("ingress")) cols.ingress.push(tag);
    else if (has("relay")) cols.relay.push(tag);
    else if (has("egress")) cols.egress.push(tag);
    else if (has("maintainer")) cols.maintainer.push(tag);
    else cols.other.push(tag);
  }
  const activeCols = [cols.ingress, cols.relay, cols.egress, cols.maintainer, cols.other].filter(
    (c) => c.length > 0
  );

  const W = 620;
  const H = 240;
  const colStep = W / (activeCols.length + 1);
  const pos = new Map();
  activeCols.forEach((col, ci) => {
    const rowStep = H / (col.length + 1);
    col.forEach((tag, ri) => {
      pos.set(tag, { x: colStep * (ci + 1), y: rowStep * (ri + 1) });
    });
  });

  const links = Array.isArray(spec?.links) ? spec.links : [];
  const cOk = cssVar("--ok", "#10b981");
  const cWarn = cssVar("--warn", "#f59e0b");
  const cErr = cssVar("--danger", "#ef4444");
  const cAcc = cssVar("--accent-hi", "#34d399");
  const cMuted = cssVar("--muted", "#71717a");
  const cSurf = cssVar("--surface", "#0c0c0e");
  const cBorderHi = cssVar("--border-hi", "#2e2e36");

  let edgesSvg = "";
  links.forEach((lk) => {
    const a = pos.get(lk.from);
    const b = pos.get(lk.to);
    if (!a || !b) return;
    const h = linkHealthByPair.get(`${lk.from}->${lk.peer_tag || lk.to}`) || linkHealthByPair.get(`${lk.to}->${lk.from}`);
    const st = h?.state || "UNKNOWN";
    const stroke =
      st === "UP" ? cOk : st === "DEGRADED" ? cWarn : st === "DOWN" ? cErr : cAcc;
    const dash = lk.mode === "tunnel" ? 'stroke-dasharray="5 4"' : "";
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2 - 12;
    edgesSvg += `<path class="mini-edge${lk.mode === "tunnel" ? " is-tunnel" : ""}" d="M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}" fill="none" stroke="${stroke}" stroke-width="1.75" ${dash} opacity="0.88" />`;
    if (h?.rtt_ms != null && Number.isFinite(Number(h.rtt_ms))) {
      edgesSvg += `<text x="${mx}" y="${my - 2}" text-anchor="middle" class="mini-edge-lbl">${esc(Math.round(Number(h.rtt_ms)))}ms</text>`;
    }
  });

  let nodesSvg = "";
  for (const tag of tags) {
    const p = pos.get(tag);
    if (!p) continue;
    const live = onlineByTag.get(tag);
    const online = live?.online ?? false;
    const dotColor = online ? cOk : live ? cErr : cMuted;
    const r = nodeMap[tag]?.roles || {};
    const liveRoles = live?.roles || [];
    const roleLabel = ["ingress", "relay", "egress", "maintainer"]
      .filter((k) => r[k] || liveRoles.includes(k))
      .map((k) => k[0].toUpperCase())
      .join("/") || "N";
    nodesSvg += `
      <g class="mini-node" data-mini-node="${esc(tag)}" transform="translate(${p.x - 56}, ${p.y - 20})">
        <rect width="112" height="40" rx="8" fill="${cSurf}" stroke="${online ? cAcc : cBorderHi}" stroke-width="1.25" />
        <circle cx="13" cy="14" r="3.5" fill="${dotColor}" />
        <text x="23" y="17" class="mini-node-title">${esc(tag.slice(0, 12))}</text>
        <text x="13" y="31" class="mini-node-sub">${esc(roleLabel)} · ${online ? "ONLINE" : live ? "OFFLINE" : "DRAFT"}</text>
      </g>`;
  }

  container.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="mini-topo-svg">${edgesSvg}${nodesSvg}</svg>`;
  container.querySelectorAll("[data-mini-node]").forEach((g) => {
    g.addEventListener("click", () => {
      if (onNodeClick) onNodeClick(g.dataset.miniNode);
    });
  });
}
