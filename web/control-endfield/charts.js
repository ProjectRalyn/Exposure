// Native SVG & HTML5 Visualization Engine for Exposure Control (Endfield Edition)
// Follows Endfield rules: monochrome ink/grey geometry, --ef-trace for active series,
// --ef-signal (#FFFA00) for flagged/threshold markers, 0px radius, no gradients, no red/green.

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
  s = s.replace(/(\.\d{3})\d+/, "$1");
  s = s.replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+UTC$/i, "$1T$2Z");
  s = s.replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*([+-]\d{2}:?\d{2})$/, "$1T$2$3");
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
  return `${mo}.${da} ${hh}:${mm}:${ss}`;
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
  const isDark = typeof document !== "undefined" && document.documentElement.dataset.theme === "dark";
  const ink = cssVar("--ef-ink", isDark ? "#ededed" : "#161616");
  const ink2 = cssVar("--ef-ink-2", isDark ? "#a3a3a3" : "#5c5c5c");
  const signal = cssVar("--ef-signal", "#fffa00");
  const panel = cssVar("--ef-panel", isDark ? "#222222" : "#ffffff");
  const rule = cssVar("--ef-rule", isDark ? "#353535" : "#d9d9d6");
  const trace = cssVar("--ef-trace", isDark ? signal : ink);

  // Strictly monochrome ink/neutral palette + signal yellow for alerts/markers.
  // Red and green are NEVER used in charts.
  return {
    accent: trace,
    accentHi: ink,
    ok: ink,
    warn: signal,
    danger: ink2,
    purple: isDark ? "#787874" : "#787874",
    cyan: isDark ? "#c4c4bf" : "#3b3b38",
    orange: isDark ? "#b8b8b2" : "#8e8e88",
    muted: ink2,
    text: ink,
    panel,
    rule,
    signal,
  };
}

function safeColor(c, fallback = "#5c5c5c") {
  return typeof c === "string" && /^#[0-9a-fA-F]{3,8}$/.test(c) ? c : fallback;
}

function finiteVal(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function polylinePath(pts) {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  return pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
}

function currentThemeKey() {
  return typeof document !== "undefined" ? (document.documentElement.dataset.theme || "light") : "light";
}

function shouldSkipChartRender(container, sig) {
  if (!container) return true;
  if (container._chartSig === sig && container.childElementCount > 0) return true;
  container._chartSig = sig;
  return false;
}

/**
 * Monochrome Endfield SVG line/bar chart with hover crosshair & tooltip.
 * No gradients, no rounded bar corners, no red/green.
 */
export function renderAreaLineChart(
  container,
  { labels = [], series = [], unit = "", height = 220, emptyText = "No telemetry data yet", logScale = false }
) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), labels, series, unit, height, emptyText, logScale]);
  if (shouldSkipChartRender(container, sig)) return;
  if (!labels.length || !series.length || series.every((s) => s.values.length === 0)) {
    container.innerHTML = `<div class="chart-empty">${esc(emptyText)}</div>`;
    return;
  }

  const tc = themeColors();
  const isDark = currentThemeKey() === "dark";
  // Map arbitrary incoming colors onto strict Endfield monochrome/trace/signal strokes
  const seriesColors = isDark
    ? [tc.signal, "#ededed", "#a3a3a3", "#787874", "#c8c8c2"]
    : ["#161616", "#5c5c5c", "#8f8f8a", "#3a3a37", "#b0b0aa"];

  const W = Math.max(640, Math.round(container.clientWidth || 840));
  const H = Math.max(height, 260);
  const padL = 54;
  const padR = 18;
  const padT = 18;
  const padB = 30;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let rawMax = 1;
  let rawMinPos = Infinity;
  for (const s of series) {
    for (const v of s.values) {
      const fv = finiteVal(v);
      if (fv > rawMax) rawMax = fv;
      if (fv > 0 && fv < rawMinPos) rawMinPos = fv;
    }
  }
  const useLog = logScale === true && labels.length > 2 && Number.isFinite(rawMinPos) && rawMax > 0;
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

  const isSparse = labels.length <= 2;
  const xAt = (i) =>
    isSparse
      ? padL + ((i + 0.5) / labels.length) * plotW
      : padL + (i / (labels.length - 1)) * plotW;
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

  const labelStep = Math.max(1, Math.ceil(labels.length / 8));
  const lastX = xAt(labels.length - 1);
  let xLabelsSvg = "";
  labels.forEach((lbl, i) => {
    const isLast = i === labels.length - 1;
    if (isLast || (i % labelStep === 0 && lastX - xAt(i) >= 48)) {
      xLabelsSvg += `<text x="${xAt(i).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="chart-axis-text">${esc(lbl)}</text>`;
    }
  });

  const resolvedSeries = series.map((s, si) => {
    const isSignalBar = !isDark && s.color === tc.signal;
    const stroke = isSignalBar ? tc.text : seriesColors[si % seriesColors.length];
    return { ...s, _color: stroke };
  });

  let pathsSvg = "";
  if (isSparse) {
    const groupW = Math.min(180, (plotW / labels.length) * 0.52);
    const barW = Math.max(16, Math.min(44, (groupW - (resolvedSeries.length - 1) * 6) / resolvedSeries.length));
    const totalGroup = barW * resolvedSeries.length + (resolvedSeries.length - 1) * 6;
    labels.forEach((_, li) => {
      const centerX = xAt(li);
      const startX = centerX - totalGroup / 2;
      resolvedSeries.forEach((s, si) => {
        const color = safeColor(s._color);
        const v = finiteVal(s.values[li]);
        const bx = startX + si * (barW + 6);
        const by = yAt(v);
        const bh = Math.max(v > 0 ? 4 : 0, padT + plotH - by);
        // Sharp 0px radius architectural columns, flat fill (no gradients)
        pathsSvg += `<rect class="chart-bar-rect" style="animation-delay:${(li * 40 + si * 30)}ms" x="${bx.toFixed(1)}" y="${(padT + plotH - bh).toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="0" fill="${color}" fill-opacity="${si === 0 ? "0.9" : "0.55"}" />`;
        if (v > 0) {
          const fv = unit === "ms" ? `${v.toFixed(1)}` : unit === "bytes" ? formatBytes(v) : formatCompact(v);
          pathsSvg += `<text x="${(bx + barW / 2).toFixed(1)}" y="${(padT + plotH - bh - 5).toFixed(1)}" text-anchor="middle" class="chart-axis-text">${esc(fv)}</text>`;
        }
      });
    });
  } else {
    resolvedSeries.forEach((s, si) => {
      const color = safeColor(s._color);
      const pts = s.values.map((v, i) => ({ x: xAt(i), y: yAt(v) }));
      const lineD = polylinePath(pts);
      if (s.area) {
        const areaD = `${lineD} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;
        pathsSvg += `<path class="chart-area-path" d="${areaD}" fill="${color}" fill-opacity="0.06" />`;
      }
      pathsSvg += `<path class="chart-line-path${s.dashed ? " is-dashed" : ""}" ${s.dashed ? "" : 'pathLength="1"'} d="${lineD}" fill="none" stroke="${color}" stroke-width="${si === 0 ? "2" : "1.5"}" ${s.dashed ? 'stroke-dasharray="5 4"' : ""} stroke-linecap="square" stroke-linejoin="miter" />`;
      if (pts.length <= 28) {
        pts.forEach((p, pi) => {
          const isPeak = finiteVal(s.values[pi]) >= rawMax * 0.85 && rawMax > 0 && si === 0;
          if (isPeak) {
            // Threshold/peak marker: yellow square
            pathsSvg += `<rect class="chart-point" x="${(p.x - 3.5).toFixed(1)}" y="${(p.y - 3.5).toFixed(1)}" width="7" height="7" fill="${tc.signal}" stroke="#161616" stroke-width="1" />`;
          } else {
            pathsSvg += `<rect class="chart-point" x="${(p.x - 2).toFixed(1)}" y="${(p.y - 2).toFixed(1)}" width="4" height="4" fill="${color}" />`;
          }
        });
      }
    });
  }

  const legendHtml =
    resolvedSeries
      .map(
        (s) =>
          `<span class="chart-legend-item"><i style="background:${safeColor(s._color)}"></i>${esc(s.name)}</span>`
      )
      .join("") + (useLog ? `<span class="chart-legend-item muted-sm">LOG SCALE</span>` : "");

  container.innerHTML = `
    <div class="chart-legend">${legendHtml}</div>
    <div class="chart-svg-wrap" style="height:${H}px">
      <svg viewBox="0 0 ${W} ${H}" class="chart-svg" preserveAspectRatio="none">
        <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="${tc.text}" stroke-width="1" />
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
    const idx = isSparse
      ? Math.min(labels.length - 1, Math.floor(ratio * labels.length))
      : Math.round(ratio * (labels.length - 1));

    if (idx !== lastIdx) {
      lastIdx = idx;
      const cx = xAt(idx);
      crosshair.setAttribute("x1", cx.toFixed(1));
      crosshair.setAttribute("x2", cx.toFixed(1));
      crosshair.classList.remove("hidden");

      const rows = resolvedSeries
        .map((s) => {
          const v = finiteVal(s.values[idx]);
          const fv =
            unit === "ms"
              ? `${v.toFixed(1)} ms`
              : unit === "bytes"
              ? formatBytes(v)
              : formatCompact(v);
          return `<div class="tt-row"><span><i style="background:${safeColor(s._color)}"></i>${esc(s.name)}</span><strong>${esc(fv)}</strong></div>`;
        })
        .join("");
      tooltip.innerHTML = `<div class="tt-title">${esc(labels[idx])}</div>${rows}`;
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

function fmtAxisValue(val, unit) {
  if (unit === "bytes") return formatBytes(val);
  if (unit === "ms") {
    if (val >= 1) return Number.isInteger(val) ? val.toFixed(0) : val.toFixed(1);
    return String(Number(val.toFixed(3)));
  }
  return formatCompact(val);
}

/**
 * Monochrome + signal SVG Donut Chart with tabular legend.
 */
export function renderDonutChart(container, { slices = [], centerValue = "0", centerLabel = "Total" }) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), slices, centerValue, centerLabel]);
  if (shouldSkipChartRender(container, sig)) return;
  const tc = themeColors();
  const isDark = currentThemeKey() === "dark";
  const palette = isDark
    ? ["#ededed", "#fffa00", "#70706c", "#a3a3a3", "#464642"]
    : ["#161616", "#fffa00", "#8c8c88", "#5c5c5c", "#c8c8c4"];

  const mappedSlices = slices.map((s, idx) => ({
    ...s,
    _color: palette[idx % palette.length],
  }));

  const total = mappedSlices.reduce((a, s) => a + (Number(s.value) || 0), 0);
  const r = 46;
  const c = 2 * Math.PI * r;
  let offset = 0;

  let rings = "";
  if (total === 0) {
    rings = `<circle cx="64" cy="64" r="${r}" fill="none" stroke="${tc.rule}" stroke-width="11" />`;
  } else {
    for (const s of mappedSlices) {
      const val = Number(s.value) || 0;
      if (val <= 0) continue;
      const frac = val / total;
      const dash = frac * c;
      rings += `<circle class="donut-ring" cx="64" cy="64" r="${r}" fill="none" stroke="${safeColor(s._color)}" stroke-width="11"
        stroke-dasharray="${dash.toFixed(2)} ${(c - dash).toFixed(2)}"
        stroke-dashoffset="${(-offset).toFixed(2)}"
        transform="rotate(-90 64 64)" />`;
      offset += dash;
    }
  }

  const legend = mappedSlices
    .map((s) => {
      const pct = total > 0 ? Math.round(((Number(s.value) || 0) / total) * 100) : 0;
      const isYellow = s._color.toLowerCase() === "#fffa00";
      return `
        <div class="donut-legend-row">
          <span class="donut-legend-name"><i style="background:${safeColor(s._color)};${isYellow ? "outline:1px solid #161616" : ""}"></i>${esc(s.label)}</span>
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
 * Ranked horizontal bar breakdown (Monochrome + trace + alert state).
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
      const errCls = err > 0 ? "ef-state is-alert" : "ef-state";
      return `
        <div class="bar-item">
          <div class="bar-item-head">
            <span class="bar-item-title"><code>${esc(label)}</code> <small class="ef-field">${share}%</small></span>
            <span class="bar-item-metrics ef-field">
              <strong>${formatCompact(req)}</strong> req
              │ <span class="${errCls}">${errRate}% err</span>
              │ p50 ${p50.toFixed(1)} · p95 ${p95.toFixed(1)} · p99 ${p99.toFixed(1)}ms
            </span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>`;
    })
    .join("")}</div>`;
}

/**
 * Visual Guard Protection Funnel (Endfield monochrome + yellow signal for blocked/challenged).
 */
export function renderGuardFunnel(container, traffic) {
  if (!container) return;
  const sig = JSON.stringify([currentThemeKey(), traffic]);
  if (shouldSkipChartRender(container, sig)) return;
  const tc = themeColors();
  const isDark = currentThemeKey() === "dark";
  const total = finiteVal(traffic?.total_requests);
  const rl = finiteVal(traffic?.total_rate_limited);
  const chIssued = finiteVal(traffic?.total_challenges_issued);
  const chPassed = finiteVal(traffic?.total_challenges_passed);
  const blocked = finiteVal(traffic?.total_blocked);
  const errors = finiteVal(traffic?.total_errors);
  const clean = Math.max(0, total - rl - chIssued - blocked - errors);
  const cleanOrPassed = Math.min(total, clean + chPassed);

  const stages = [
    { label: "Total Requests", val: total, color: tc.accentHi },
    { label: "Clean / Passed", val: cleanOrPassed, color: isDark ? "#c4c4bf" : "#3b3b38" },
    { label: "Blocked (WAF / Guard / Evilpot)", val: blocked, color: tc.signal, outline: true },
    { label: "PoW Challenged", val: chIssued, color: tc.muted },
    { label: "PoW Cleared", val: chPassed, color: isDark ? "#8c8c88" : "#787874" },
    { label: "Rate-Limited (429)", val: rl, color: tc.signal, outline: true },
    { label: "5xx / Backend Errors", val: errors, color: tc.signal, outline: true },
  ];

  const denom = Math.max(1, total);
  container.innerHTML = `<div class="funnel-list">${stages
    .map((s) => {
      const pct = total > 0 ? Math.min(100, (s.val / denom) * 100) : 0;
      const w = Math.max(s.val > 0 ? 3 : 0, pct).toFixed(1);
      return `
        <div class="funnel-row">
          <div class="funnel-lbl">${esc(s.label)}</div>
          <div class="funnel-track">
            <div class="funnel-bar" style="width:${w}%;background:${safeColor(s.color)};${s.outline ? "outline:1px solid #161616" : ""}"></div>
          </div>
          <div class="funnel-val ef-field">${formatCompact(s.val)} <small>${pct.toFixed(1)}%</small></div>
        </div>`;
    })
    .join("")}</div>`;
}

/**
 * Interactive Live Mesh Health Mini-Map for Overview Dashboard.
 * Sharp cut-corner node plates, ink/dashed/signal edges (no rounded boxes, no red/green).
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
  const tc = themeColors();

  let edgesSvg = "";
  links.forEach((lk) => {
    const a = pos.get(lk.from);
    const b = pos.get(lk.to);
    if (!a || !b) return;
    const h = linkHealthByPair.get(`${lk.from}->${lk.peer_tag || lk.to}`) || linkHealthByPair.get(`${lk.to}->${lk.from}`);
    const st = h?.state || "UNKNOWN";
    const isDegraded = st === "DEGRADED" || st === "DOWN";
    const stroke = isDegraded ? tc.signal : st === "UP" ? tc.accentHi : tc.muted;
    const dash = lk.mode === "tunnel" || st === "DOWN" ? 'stroke-dasharray="5 4"' : "";
    const mx = (a.x + b.x) / 2;
    const my = (a.y + b.y) / 2 - 18;
    edgesSvg += `<path class="mini-edge${lk.mode === "tunnel" ? " is-tunnel" : ""}" d="M ${a.x} ${a.y} Q ${mx} ${my} ${b.x} ${b.y}" fill="none" stroke="${stroke}" stroke-width="${isDegraded ? "2.25" : "1.5"}" ${dash} />`;
    if (h?.rtt_ms != null && Number.isFinite(Number(h.rtt_ms))) {
      edgesSvg += `<text x="${mx}" y="${my - 4}" text-anchor="middle" class="mini-edge-lbl">${esc(Math.round(Number(h.rtt_ms)))}ms</text>`;
    }
  });

  let nodesSvg = "";
  for (const tag of tags) {
    const p = pos.get(tag);
    if (!p) continue;
    const live = onlineByTag.get(tag);
    const online = live?.online ?? false;
    const r = nodeMap[tag]?.roles || {};
    const liveRoles = live?.roles || [];
    const roleLabel = ["ingress", "relay", "egress", "maintainer"]
      .filter((k) => r[k] || liveRoles.includes(k))
      .map((k) => k[0].toUpperCase())
      .join("/") || "N";
    // Cut-corner plate polygon (bottom-right cut 8px)
    const cutPoly = "0,0 112,0 112,32 104,40 0,40";
    const statusSquareColor = online ? tc.accentHi : live ? tc.signal : tc.muted;
    const strokeColor = online ? tc.accentHi : tc.rule;
    const dashAttr = online ? "" : 'stroke-dasharray="4 3"';
    nodesSvg += `
      <g class="mini-node" data-mini-node="${esc(tag)}" transform="translate(${p.x - 56}, ${p.y - 20})">
        <polygon points="${cutPoly}" fill="${tc.panel}" stroke="${strokeColor}" stroke-width="1.25" ${dashAttr} />
        <rect x="10" y="10" width="7" height="7" fill="${statusSquareColor}" ${!online && live ? 'stroke="#161616" stroke-width="1"' : ""} />
        <text x="23" y="17" class="mini-node-title">${esc(tag.slice(0, 12))}</text>
        <text x="10" y="31" class="mini-node-sub">${esc(roleLabel)} │ ${online ? "ONLINE" : live ? "OFFLINE" : "DRAFT"}</text>
      </g>`;
  }

  container.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="mini-topo-svg">${edgesSvg}${nodesSvg}</svg>`;
  container.querySelectorAll("[data-mini-node]").forEach((g) => {
    g.addEventListener("click", () => {
      if (onNodeClick) onNodeClick(g.dataset.miniNode);
    });
  });
}
