// Pure display-side grouping & classification helpers for Access Logs.
// Zero DOM dependencies so this module can be unit-tested directly under Node.

export const CLIENT_BURST_GAP_MS = 30_000;
export const CLIENT_BURST_MAX_SPAN_MS = 120_000;

const STATIC_ASSET_EXT_RE =
  /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|wasm)$/i;

export function actionPillCls(act, status) {
  if (act === "evilpot" || act === "evilpot_canary" || act === "geo_evilpot" || act === "abuse_evilpot") return "warn";
  if (status >= 500 || act === "upstream_error" || act === "config_error" || act === "waf_overload") return "err";
  if (
    act === "autoban" ||
    act === "waf_block" ||
    act === "guard_reject" ||
    act === "abuse_block" ||
    act === "abuse_challenge" ||
    act === "abuse_monitor" ||
    act === "geo_block" ||
    act === "rate_limit" ||
    act === "challenge" ||
    act === "geo_challenge" ||
    act === "waf_monitor" ||
    act === "unmatched" ||
    status >= 400
  ) {
    return "warn";
  }
  if (act === "cache_hit" || act === "cache_stale" || act === "challenge_pass" || act === "exempt") return "info";
  return "ok";
}

/**
 * Returns true for any error, mitigation, challenge, or security-flagged log record
 * that must surface standalone rather than being tucked inside a healthy client burst.
 */
export function isProblematicLog(r) {
  const st = Number(r?.status) || 0;
  const act = r?.action || "allow";
  const cls = actionPillCls(act, st >= 500 ? st : 200);
  if (cls === "err" || cls === "warn") return true;
  if (st <= 0 || st >= 500) return true;
  if (r?.error || r?.block_reason || r?.waf_rule_id != null || r?.rate_limited) return true;
  if (r?.challenged && !r?.challenge_passed && act !== "challenge_pass") return true;
  return false;
}

export function recordTimeBounds(r) {
  const rawLast = Number(r?.collapsed_last_ts_ms ?? r?._lastTsMs ?? r?.ray_entered_ms ?? r?.timestamp_ms) || 0;
  const rawFirst = Number(r?.collapsed_first_ts_ms ?? r?._firstTsMs ?? r?.first_timestamp_ms) || rawLast;
  if (rawFirst > 0 && rawLast > 0) {
    return {
      firstMs: Math.min(rawFirst, rawLast),
      lastMs: Math.max(rawFirst, rawLast),
    };
  }
  const ts = Math.max(rawFirst, rawLast, 0);
  return { firstMs: ts, lastMs: ts };
}

export function consecutiveLogKey(r) {
  return [
    r.raw_ip || "",
    r.ip_hmac || "",
    r.tls_ja3 || "",
    r.user_agent || "",
    r.host || "",
    r.method || "",
    r.path || "",
    r.query || "",
    r.status ?? "",
    r.action || "allow",
    r.cache_status || "",
    r.waf_rule_id ?? "",
    r.block_reason || "",
    r.service_tag || "",
    r.node_tag || "",
    r.role || "",
    r.egress?.node_tag || "",
    Array.isArray(r.hop_nodes) ? r.hop_nodes.join(",") : (r.hop_path || ""),
  ].join("\u001f");
}

/**
 * Collapses adjacent identical access-log records (and merges already-collapsed rows
 * when removing interleaved traffic brings identical entries next to each other).
 */
export function collapseConsecutiveLogs(items) {
  if (!Array.isArray(items) || items.length === 0) return [];
  if (items.length === 1) return items.slice();
  const out = [];
  let prevKey = null;
  let cur = null;
  for (const r of items) {
    const key = consecutiveLogKey(r);
    const { firstMs, lastMs } = recordTimeBounds(r);
    const rows = Math.max(1, Number(r.collapsed_rows ?? r._collapsedRows) || 1);
    const rep = Math.max(1, Number(r._totalRepeats ?? r.repeat_count) || 1);
    const lat = Number(r.latency_ms) || 0;
    const latSumItem =
      r._latSum != null && (r._collapsedRows > 1 || r.collapsed_rows > 1)
        ? Number(r._latSum) || lat * rep
        : lat * rep;
    const bIn = Number(r._sumBytesIn ?? r.bytes_in) || 0;
    const bOut = Number(r._sumBytesOut ?? r.bytes_out) || 0;

    if (cur && key === prevKey) {
      cur._collapsedRows += rows;
      cur._totalRepeats += rep;
      if (firstMs > 0) {
        cur._firstTsMs = cur._firstTsMs > 0 ? Math.min(cur._firstTsMs, firstMs) : firstMs;
      }
      if (lastMs > 0) {
        cur._lastTsMs = Math.max(cur._lastTsMs, lastMs);
      }
      cur._latSum += latSumItem;
      cur._sumBytesIn += bIn;
      cur._sumBytesOut += bOut;
      cur.collapsed_rows = cur._collapsedRows;
      cur.collapsed_first_ts_ms = cur._firstTsMs;
      cur.collapsed_last_ts_ms = cur._lastTsMs;
      cur.ray_entered_ms = cur._lastTsMs || cur.ray_entered_ms;
      cur.repeat_count = cur._totalRepeats;
      cur.bytes_in = cur._sumBytesIn;
      cur.bytes_out = cur._sumBytesOut;
      cur.latency_ms = cur._latSum / Math.max(1, cur._totalRepeats);
    } else {
      cur = {
        ...r,
        _collapsedRows: rows,
        _totalRepeats: rep,
        _firstTsMs: firstMs,
        _lastTsMs: lastMs,
        _latSum: latSumItem,
        _sumBytesIn: bIn,
        _sumBytesOut: bOut,
      };
      out.push(cur);
      prevKey = key;
    }
  }
  return out;
}

/**
 * Strict client fingerprint key: same user/IP with a different browser, User-Agent,
 * TLS JA3, OS, or device produces a distinct key so different clients never merge.
 */
export function clientFingerprintKey(r) {
  const rawIp = String(r?.raw_ip || "").trim();
  const ipHmac = String(r?.ip_hmac || "").trim();
  const ja3 = String(r?.tls_ja3 || "").trim();
  const ua = String(r?.user_agent || "").trim();
  const browser = String(r?.browser_family || "").trim();
  const os = String(r?.os_family || "").trim();
  const dev = String(r?.device_type || "").trim();
  if (!rawIp && !ipHmac && !ja3 && !ua) return null;
  return [rawIp, ipHmac, ja3, ua, browser, os, dev].join("\u001f");
}

export function formatClientFingerprintLabel(r) {
  const clean = (s) => {
    const v = String(s || "").trim();
    return v && v.toLowerCase() !== "unknown" ? v : "";
  };
  const parts = [clean(r?.browser_family), clean(r?.os_family)].filter(Boolean);
  if (parts.length) return parts.join(" · ");
  const dev = clean(r?.device_type);
  if (dev) return dev;
  const ua = String(r?.user_agent || "").trim();
  if (ua) {
    const token = ua.split(/\s+/)[0] || ua;
    return token.length > 28 ? `${token.slice(0, 27)}…` : token;
  }
  const ja3 = String(r?.tls_ja3 || "").trim();
  if (ja3) return `JA3 ${ja3.slice(0, 8)}`;
  return "";
}

export function fnv1a32(str) {
  let h = 0x811c9dc5;
  const s = String(str ?? "");
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
}

export function stableRecordKey(r) {
  return [
    r?.ray_id || "",
    r?.timestamp_ms || 0,
    r?.node_tag || "",
    r?.role || "",
    r?.method || "",
    r?.path || "",
    r?.status ?? "",
    r?.action || "allow",
    r?.raw_ip || r?.ip_hmac || "",
  ].join(":");
}

export function isStaticAssetPath(path) {
  const clean = String(path || "").split("?")[0].trim();
  if (!clean) return false;
  return STATIC_ASSET_EXT_RE.test(clean);
}

function choosePrimaryChild(children) {
  for (let i = children.length - 1; i >= 0; i -= 1) {
    const c = children[i];
    if (String(c.method || "").toUpperCase() === "GET" && !isStaticAssetPath(c.path)) return c;
  }
  for (let i = children.length - 1; i >= 0; i -= 1) {
    const c = children[i];
    if (!isStaticAssetPath(c.path)) return c;
  }
  return children[children.length - 1];
}

function chooseBanCandidate(children, fallback) {
  for (const c of children) {
    if (String(c.raw_ip || "").trim() && String(c.role || "").toLowerCase() === "ingress") return c;
  }
  for (const c of children) {
    if (String(c.raw_ip || "").trim()) return c;
  }
  return fallback;
}

function finalizeBurst(rawBurst) {
  const sortedRaw = rawBurst.rawChildren
    .slice()
    .sort((a, b) => b.lastMs - a.lastMs || a.order - b.order);
  const children = collapseConsecutiveLogs(sortedRaw.map((c) => c.r));
  if (children.length <= 1) {
    const only = children[0];
    const bounds = recordTimeBounds(only);
    return {
      kind: "single",
      r: only,
      sortTs: bounds.lastMs,
      order: rawBurst.order,
      problematic: false,
    };
  }

  let firstTsMs = 0;
  let lastTsMs = 0;
  let totalRequests = 0;
  let bytesIn = 0;
  let bytesOut = 0;
  let latSum = 0;
  let maxLatencyMs = 0;
  let cacheHits = 0;

  const hostsSet = new Set();
  const servicesSet = new Set();
  const nodesSet = new Set();
  const statusMap = new Map();

  const primaryChild = choosePrimaryChild(children);
  if (primaryChild?.host) hostsSet.add(primaryChild.host);

  for (const c of children) {
    const b = recordTimeBounds(c);
    if (b.firstMs > 0) firstTsMs = firstTsMs > 0 ? Math.min(firstTsMs, b.firstMs) : b.firstMs;
    if (b.lastMs > 0) lastTsMs = Math.max(lastTsMs, b.lastMs);

    const rep = Math.max(1, Number(c._totalRepeats ?? c.repeat_count) || 1);
    const lat = Number(c.latency_ms) || 0;
    const childLatSum =
      c._latSum != null && (c._collapsedRows > 1 || c.collapsed_rows > 1)
        ? Number(c._latSum) || lat * rep
        : lat * rep;

    totalRequests += rep;
    bytesIn += Number(c._sumBytesIn ?? c.bytes_in) || 0;
    bytesOut += Number(c._sumBytesOut ?? c.bytes_out) || 0;
    latSum += childLatSum;
    if (lat > maxLatencyMs) maxLatencyMs = lat;
    if (c.cache_status === "HIT") cacheHits += rep;

    if (c.host) hostsSet.add(c.host);
    if (c.service_tag) servicesSet.add(c.service_tag);
    if (c.node_tag) nodesSet.add(c.node_tag);

    const st = Number(c.status) || 0;
    const stBucket = st >= 100 ? `${Math.floor(st / 100)}xx` : "0";
    statusMap.set(stBucket, (statusMap.get(stBucket) || 0) + rep);
  }

  const statusClasses = Array.from(statusMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([label, count]) => ({
      cls: label === "2xx" ? "ok" : "info",
      label,
      count,
    }));

  const banCandidate = chooseBanCandidate(children, primaryChild);
  const firstWithIp = children.find((c) => c.raw_ip || c.ip_hmac) || primaryChild;
  const firstWithGeo = children.find((c) => c.client_country) || firstWithIp;
  const firstVerified = children.some((c) => Boolean(c.client_fp_verified));

  return {
    kind: "burst",
    fpKey: rawBurst.fpKey,
    baseKey: `grp:${fnv1a32(rawBurst.fpKey)}:${firstTsMs}`,
    key: "",
    sortTs: lastTsMs,
    order: rawBurst.order,
    firstTsMs,
    lastTsMs,
    children,
    primaryChild,
    banCandidate,
    totalRequests,
    distinctRows: children.length,
    bytesIn,
    bytesOut,
    avgLatencyMs: latSum / Math.max(1, totalRequests),
    maxLatencyMs,
    cacheHits,
    hosts: Array.from(hostsSet),
    services: Array.from(servicesSet),
    nodes: Array.from(nodesSet),
    statusClasses,
    raw_ip: banCandidate?.raw_ip || firstWithIp?.raw_ip || "",
    ip_hmac: firstWithIp?.ip_hmac || "",
    client_country: firstWithGeo?.client_country || "",
    tls_ja3: primaryChild?.tls_ja3 || firstWithIp?.tls_ja3 || "",
    user_agent: primaryChild?.user_agent || firstWithIp?.user_agent || "",
    browser_family: primaryChild?.browser_family || firstWithIp?.browser_family || "",
    os_family: primaryChild?.os_family || firstWithIp?.os_family || "",
    device_type: primaryChild?.device_type || firstWithIp?.device_type || "",
    client_fp_verified: firstVerified,
    clientLabel: formatClientFingerprintLabel(primaryChild || firstWithIp),
  };
}

/**
 * Groups short-window healthy requests from identical client fingerprints into
 * collapsible Client Bursts while keeping errors/mitigations as standalone rows.
 */
export function groupLogsByClientBurst(
  items,
  { gapMs = CLIENT_BURST_GAP_MS, maxSpanMs = CLIENT_BURST_MAX_SPAN_MS } = {},
) {
  const list = Array.isArray(items) ? items : [];
  const activeByClient = new Map();
  const rawEntries = [];
  let flaggedCount = 0;

  for (let idx = 0; idx < list.length; idx += 1) {
    const r = list[idx];
    const { firstMs, lastMs } = recordTimeBounds(r);

    if (isProblematicLog(r)) {
      flaggedCount += 1;
      rawEntries.push({
        kind: "single",
        r,
        sortTs: lastMs,
        order: idx,
        problematic: true,
      });
      continue;
    }

    const fpKey = clientFingerprintKey(r);
    if (!fpKey) {
      rawEntries.push({
        kind: "single",
        r,
        sortTs: lastMs,
        order: idx,
        problematic: false,
      });
      continue;
    }

    const cur = activeByClient.get(fpKey);
    const hasTs =
      firstMs > 0 && lastMs > 0 && cur && cur.firstTsMs > 0 && cur.lastTsMs > 0;
    const gap = hasTs
      ? lastMs < cur.firstTsMs
        ? cur.firstTsMs - lastMs
        : firstMs > cur.lastTsMs
          ? firstMs - cur.lastTsMs
          : 0
      : Infinity;
    const mergedFirst = hasTs ? Math.min(cur.firstTsMs, firstMs) : 0;
    const mergedLast = hasTs ? Math.max(cur.lastTsMs, lastMs) : 0;
    const mergedSpan = mergedLast - mergedFirst;

    if (hasTs && gap <= gapMs && mergedSpan <= maxSpanMs) {
      cur.rawChildren.push({ r, firstMs, lastMs, order: idx });
      cur.firstTsMs = mergedFirst;
      cur.lastTsMs = mergedLast;
    } else {
      const burst = {
        kind: "burst",
        fpKey,
        firstTsMs: firstMs,
        lastTsMs: lastMs,
        order: idx,
        rawChildren: [{ r, firstMs, lastMs, order: idx }],
      };
      activeByClient.set(fpKey, burst);
      rawEntries.push(burst);
    }
  }

  let burstCount = 0;
  const entries = rawEntries.map((entry) => {
    if (entry.kind !== "burst") return entry;
    const finalized = finalizeBurst(entry);
    if (finalized.kind === "burst") burstCount += 1;
    return finalized;
  });

  entries.sort((a, b) => b.sortTs - a.sortTs || a.order - b.order);

  const usedBurstKeys = new Map();
  for (const entry of entries) {
    if (entry.kind !== "burst") continue;
    const n = (usedBurstKeys.get(entry.baseKey) || 0) + 1;
    usedBurstKeys.set(entry.baseKey, n);
    entry.key = n === 1 ? entry.baseKey : `${entry.baseKey}:${n}`;
  }

  return {
    entries,
    burstCount,
    flaggedCount,
    inputCount: list.length,
  };
}

/**
 * Flattens grouped entries into table rows, inserting expanded burst children directly
 * under their parent burst with disjoint key prefixes (`grp:`, `ch:`, `row:`).
 */
export function flattenDisplayRows(entries, expandedBurstKeys) {
  const list = Array.isArray(entries) ? entries : [];
  const expandedSet =
    expandedBurstKeys instanceof Set
      ? expandedBurstKeys
      : new Set(expandedBurstKeys || []);
  const flat = [];
  const usedSingleKeys = new Map();

  for (const entry of list) {
    if (entry.kind === "burst") {
      const expanded = expandedSet.has(entry.key);
      flat.push({
        kind: "burst",
        key: entry.key,
        burst: entry,
        expanded,
      });
      if (expanded) {
        const usedChildKeys = new Map();
        const total = entry.children.length;
        for (let i = 0; i < total; i += 1) {
          const child = entry.children[i];
          const base = stableRecordKey(child);
          const n = (usedChildKeys.get(base) || 0) + 1;
          usedChildKeys.set(base, n);
          const key = `ch:${entry.key}:${base}${n > 1 ? `#${n}` : ""}`;
          flat.push({
            kind: "child",
            key,
            r: child,
            parentKey: entry.key,
            isLastChild: i === total - 1,
          });
        }
      }
    } else {
      const base = stableRecordKey(entry.r);
      const n = (usedSingleKeys.get(base) || 0) + 1;
      usedSingleKeys.set(base, n);
      const key = `row:${base}${n > 1 ? `#${n}` : ""}`;
      flat.push({
        kind: "single",
        key,
        r: entry.r,
        problematic: Boolean(entry.problematic),
      });
    }
  }
  return flat;
}

function lookupLinkProbeRtt(a, b, linkRtts, liveLinks) {
  if (!a || !b || a === b) return null;
  if (linkRtts && typeof linkRtts === "object") {
    const fwd = linkRtts[`${a}->${b}`];
    if (fwd != null && Number.isFinite(Number(fwd)) && Number(fwd) >= 0) return Number(fwd);
    const rev = linkRtts[`${b}->${a}`];
    if (rev != null && Number.isFinite(Number(rev)) && Number(rev) >= 0) return Number(rev);
  }
  if (Array.isArray(liveLinks)) {
    let best = null;
    for (const l of liveLinks) {
      if (!l || l.rtt_ms == null) continue;
      const match =
        (l.node_tag === a && l.peer_tag === b) || (l.node_tag === b && l.peer_tag === a);
      if (!match) continue;
      const v = Number(l.rtt_ms);
      if (Number.isFinite(v) && v >= 0 && (best == null || v < best)) {
        best = v;
      }
    }
    if (best != null) return best;
  }
  return null;
}

function extractOrderedHopNodes(r) {
  if (Array.isArray(r?.hop_nodes) && r.hop_nodes.length >= 2) {
    const cleaned = r.hop_nodes.map((s) => String(s || "").trim()).filter(Boolean);
    if (cleaned.length >= 2) return cleaned;
  }
  if (typeof r?.hop_path === "string" && r.hop_path.trim()) {
    const cleaned = r.hop_path
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (cleaned.length >= 2) return cleaned;
  }
  const ing = String(r?.node_tag || "").trim();
  const egr = String(r?.egress?.node_tag || "").trim();
  if (ing && egr) return ing === egr ? [ing] : [ing, egr];
  return [ing || egr].filter(Boolean);
}

/**
 * Splits request latency into chronological per-hop segments separating local node
 * code execution (`proc_ms`), physical link RTTs (`link_rtts`), mesh queuing/handshake
 * overhead, and origin backend processing.
 */
export function computeHopLatencyBreakdown(r, linkRtts = {}, liveLinks = []) {
  const collapsedRows = Number(r?.collapsed_rows ?? r?._collapsedRows) || 1;
  const totalRepeats = Number(r?._totalRepeats ?? r?.repeat_count) || 1;
  const totalMs = Math.max(
    0,
    r?._latSum != null && collapsedRows > 1
      ? r._latSum / Math.max(1, totalRepeats)
      : Number(r?.latency_ms) || 0,
  );
  const role = String(r?.role || "").toLowerCase();
  const isIngressHop = role === "" || role === "ingress";
  const hasBackendHop = isIngressHop && r?.egress != null && r.egress.latency_ms != null;
  const nodes = extractOrderedHopNodes(r);

  let ingressProcMs = null;
  let egressProcMs = null;
  let originMs = null;
  let meshTotalMs = 0;
  let meshNetMs = 0;
  let meshOverheadMs = 0;
  let codeTotalMs = null;
  const legs = [];

  if (hasBackendHop) {
    const egressTotalMs = Math.max(0, Number(r.egress.latency_ms) || 0);
    if (r?.proc_ms != null && Number.isFinite(Number(r.proc_ms))) {
      ingressProcMs = Math.max(
        0,
        Math.min(Number(r.proc_ms), Math.max(0, totalMs - egressTotalMs)),
      );
    }
    if (r.egress.proc_ms != null && Number.isFinite(Number(r.egress.proc_ms))) {
      egressProcMs = Math.max(0, Math.min(Number(r.egress.proc_ms), egressTotalMs));
    }
    originMs = egressProcMs != null ? Math.max(0, egressTotalMs - egressProcMs) : egressTotalMs;
    meshTotalMs = Math.max(0, totalMs - egressTotalMs - (ingressProcMs ?? 0));

    for (let i = 0; i < nodes.length - 1; i += 1) {
      legs.push({
        from: nodes[i],
        to: nodes[i + 1],
        probeRttMs: lookupLinkProbeRtt(nodes[i], nodes[i + 1], linkRtts, liveLinks),
        netMs: null,
        probeKnown: false,
      });
    }

    meshOverheadMs = 0;
    if (legs.length === 0) {
      meshNetMs = 0;
      ingressProcMs = (ingressProcMs ?? 0) + meshTotalMs;
    } else if (legs.length === 1) {
      legs[0].netMs = meshTotalMs;
      legs[0].probeKnown = legs[0].probeRttMs != null && Number.isFinite(legs[0].probeRttMs);
      meshNetMs = meshTotalMs;
    } else {
      const knownLegs = legs.filter((l) => l.probeRttMs != null && Number.isFinite(l.probeRttMs));
      const unknownLegs = legs.filter((l) => l.probeRttMs == null || !Number.isFinite(l.probeRttMs));
      meshNetMs = meshTotalMs;

      if (knownLegs.length === legs.length) {
        const sumProbe = knownLegs.reduce((acc, l) => acc + l.probeRttMs, 0);
        if (sumProbe > 0) {
          for (const l of legs) {
            l.netMs = meshTotalMs * (l.probeRttMs / sumProbe);
            l.probeKnown = true;
          }
        } else {
          const perLeg = meshTotalMs / legs.length;
          for (const l of legs) {
            l.netMs = perLeg;
            l.probeKnown = true;
          }
        }
      } else if (knownLegs.length > 0) {
        const sumKnown = knownLegs.reduce((acc, l) => acc + l.probeRttMs, 0);
        const scale = sumKnown > meshTotalMs && sumKnown > 0 ? meshTotalMs / sumKnown : 1;
        let used = 0;
        for (const l of knownLegs) {
          l.netMs = l.probeRttMs * scale;
          l.probeKnown = true;
          used += l.netMs;
        }
        const rem = Math.max(0, meshTotalMs - used);
        const perUnknown = rem / unknownLegs.length;
        for (const l of unknownLegs) {
          l.netMs = perUnknown;
          l.probeKnown = false;
        }
      }
    }

    if (ingressProcMs != null || egressProcMs != null) {
      codeTotalMs = (ingressProcMs ?? 0) + (egressProcMs ?? 0);
    }
  } else if (!isIngressHop) {
    if (r?.proc_ms != null && Number.isFinite(Number(r.proc_ms))) {
      egressProcMs = Math.max(0, Math.min(Number(r.proc_ms), totalMs));
    }
    originMs = egressProcMs != null ? Math.max(0, totalMs - egressProcMs) : totalMs;
    codeTotalMs = egressProcMs;
  } else {
    if (r?.proc_ms != null && Number.isFinite(Number(r.proc_ms))) {
      ingressProcMs = Math.max(0, Math.min(Number(r.proc_ms), totalMs));
    } else {
      ingressProcMs = totalMs;
    }
    codeTotalMs = ingressProcMs;
  }

  const barSegments = [];
  const pushSeg = (kind, ms, label) => {
    if (ms == null || !Number.isFinite(ms) || ms <= 0.001) return;
    const prev = barSegments[barSegments.length - 1];
    if (prev && kind !== "net" && prev.kind === kind) {
      prev.ms += ms;
      return;
    }
    barSegments.push({ kind, ms, label });
  };

  if (legs.length === 0) {
    if (codeTotalMs != null) {
      pushSeg("code", codeTotalMs, `${nodes[0] || "node"} processing`);
    }
  } else {
    if (ingressProcMs != null) {
      pushSeg("code", ingressProcMs, `${nodes[0] || "ingress"} processing`);
    }
    if (legs.every((l) => l.netMs != null)) {
      for (const l of legs) {
        pushSeg("net", l.netMs, `${l.from} → ${l.to}`);
      }
    } else if (meshNetMs > 0.005) {
      pushSeg("net", meshNetMs, nodes.join(" → "));
    }
    if (
      egressProcMs != null &&
      (egressProcMs >= 0.05 || (totalMs > 0 && egressProcMs / totalMs >= 0.02))
    ) {
      pushSeg("code", egressProcMs, `${nodes[nodes.length - 1] || "egress"} processing`);
    }
  }
  if (originMs != null) {
    pushSeg("backend", originMs, "upstream");
  }

  if (barSegments.length === 0) {
    if (!hasBackendHop && isIngressHop) {
      barSegments.push({ kind: "code", ms: Math.max(totalMs, 0.02), label: nodes[0] || "edge" });
    } else if (!isIngressHop) {
      barSegments.push({ kind: "backend", ms: Math.max(originMs ?? totalMs, 0.02), label: "upstream" });
    } else {
      barSegments.push({ kind: "net", ms: Math.max(totalMs, 0.02), label: nodes.join(" → ") });
    }
  }

  const timelineHops = [];
  if (isIngressHop) {
    timelineHops.push({
      node: nodes[0] || String(r?.node_tag || "-"),
      role: "ingress",
      codeMs: ingressProcMs,
      edgeOnly: !hasBackendHop,
    });
    for (let i = 1; i < nodes.length - 1; i += 1) {
      const leg = legs[i - 1];
      timelineHops.push({
        node: nodes[i],
        role: "relay",
        from: nodes[i - 1],
        netMs: leg?.netMs ?? null,
        probeRttMs: leg?.probeRttMs ?? null,
        probeKnown: Boolean(leg?.probeKnown),
      });
    }
    if (hasBackendHop) {
      const lastLeg = legs.length ? legs[legs.length - 1] : null;
      timelineHops.push({
        node: nodes[nodes.length - 1] || String(r?.egress?.node_tag || "-"),
        role: "egress",
        from: nodes.length >= 2 ? nodes[nodes.length - 2] : nodes[0] || null,
        netMs: lastLeg?.netMs ?? null,
        probeRttMs: lastLeg?.probeRttMs ?? null,
        probeKnown: Boolean(lastLeg?.probeKnown),
        overheadMs: null,
        codeMs: egressProcMs,
        originMs,
        status: r?.egress?.status ?? null,
        protocol: r?.egress?.protocol ?? null,
      });
    }
  } else {
    for (let i = 0; i < nodes.length - 1; i += 1) {
      timelineHops.push({
        node: nodes[i],
        role: i === 0 ? "ingress" : "relay",
        from: i > 0 ? nodes[i - 1] : null,
        netMs: null,
        codeMs: null,
      });
    }
    timelineHops.push({
      node: nodes[nodes.length - 1] || String(r?.node_tag || "-"),
      role: "egress",
      from: nodes.length >= 2 ? nodes[nodes.length - 2] : null,
      netMs: null,
      overheadMs: null,
      codeMs: egressProcMs,
      originMs,
      status: r?.status ?? null,
      protocol: r?.protocol ?? null,
    });
  }

  return {
    totalMs,
    isIngressHop,
    hasBackendHop,
    nodes,
    legs,
    ingressProcMs,
    egressProcMs,
    originMs,
    meshTotalMs,
    meshNetMs,
    meshOverheadMs,
    codeTotalMs,
    barSegments,
    timelineHops,
  };
}
