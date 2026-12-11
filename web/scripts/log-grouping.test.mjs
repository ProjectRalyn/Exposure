import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLIENT_BURST_GAP_MS,
  CLIENT_BURST_MAX_SPAN_MS,
  clientFingerprintKey,
  collapseConsecutiveLogs,
  computeHopLatencyBreakdown,
  flattenDisplayRows,
  groupLogsByClientBurst,
  isProblematicLog,
  isStaticAssetPath,
} from "../control/log-grouping.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");

let raySeq = 1;
function makeRec(overrides = {}) {
  const seq = raySeq++;
  return {
    ray_id: `ray-${seq}`,
    timestamp_ms: 1_700_000_000_000,
    ray_entered_ms: 1_700_000_000_000,
    raw_ip: "203.0.113.10",
    ip_hmac: "hmac-a",
    client_country: "CN",
    tls_ja3: "ja3-chrome",
    user_agent: "Mozilla/5.0 Chrome/130.0",
    browser_family: "Chrome",
    os_family: "macOS",
    device_type: "Desktop",
    host: "app.example.com",
    method: "GET",
    path: "/",
    query: "",
    status: 200,
    action: "allow",
    cache_status: "MISS",
    service_tag: "web",
    node_tag: "edge-hk",
    role: "ingress",
    latency_ms: 18,
    bytes_in: 420,
    bytes_out: 2400,
    repeat_count: 1,
    ...overrides,
  };
}

test("strict client fingerprint isolation prevents merging different clients on same IP", () => {
  const baseTs = 1_700_000_100_000;
  // Same IP, different UA
  const sameIpDiffUa = [
    makeRec({ timestamp_ms: baseTs + 300, ray_entered_ms: baseTs + 300, path: "/api/a", user_agent: "curl/8.5", tls_ja3: "ja3-curl", browser_family: "curl" }),
    makeRec({ timestamp_ms: baseTs + 200, ray_entered_ms: baseTs + 200, path: "/app.js" }),
    makeRec({ timestamp_ms: baseTs + 100, ray_entered_ms: baseTs + 100, path: "/index.html" }),
  ];
  const res1 = groupLogsByClientBurst(sameIpDiffUa);
  assert.equal(res1.burstCount, 1);
  assert.equal(res1.entries.length, 2);
  assert.equal(res1.entries[0].kind, "single");
  assert.equal(res1.entries[0].r.path, "/api/a");
  assert.equal(res1.entries[1].kind, "burst");
  assert.equal(res1.entries[1].children.length, 2);

  // Same IP & UA, different TLS JA3
  const sameUaDiffJa3 = [
    makeRec({ timestamp_ms: baseTs + 200, ray_entered_ms: baseTs + 200, path: "/b", tls_ja3: "ja3-spoof" }),
    makeRec({ timestamp_ms: baseTs + 100, ray_entered_ms: baseTs + 100, path: "/a", tls_ja3: "ja3-chrome" }),
  ];
  const res2 = groupLogsByClientBurst(sameUaDiffJa3);
  assert.equal(res2.burstCount, 0);
  assert.equal(res2.entries.length, 2);

  // Same IP, UA, JA3, different browser/OS metadata
  const diffOs = [
    makeRec({ timestamp_ms: baseTs + 200, ray_entered_ms: baseTs + 200, path: "/b", os_family: "Windows" }),
    makeRec({ timestamp_ms: baseTs + 100, ray_entered_ms: baseTs + 100, path: "/a", os_family: "macOS" }),
  ];
  assert.equal(groupLogsByClientBurst(diffOs).burstCount, 0);

  // Privacy mode (raw_ip null, matching ip_hmac + JA3 + UA) DOES merge
  const privacyMode = [
    makeRec({ raw_ip: null, ip_hmac: "hmac-priv", timestamp_ms: baseTs + 200, ray_entered_ms: baseTs + 200, path: "/style.css" }),
    makeRec({ raw_ip: null, ip_hmac: "hmac-priv", timestamp_ms: baseTs + 100, ray_entered_ms: baseTs + 100, path: "/home" }),
  ];
  const resPriv = groupLogsByClientBurst(privacyMode);
  assert.equal(resPriv.burstCount, 1);
  assert.equal(resPriv.entries[0].totalRequests, 2);

  // Empty identity records never merge
  assert.equal(clientFingerprintKey({ raw_ip: "", ip_hmac: "", tls_ja3: "", user_agent: "" }), null);
  const anon = [
    makeRec({ raw_ip: "", ip_hmac: "", tls_ja3: "", user_agent: "", timestamp_ms: baseTs + 200, ray_entered_ms: baseTs + 200, path: "/b" }),
    makeRec({ raw_ip: "", ip_hmac: "", tls_ja3: "", user_agent: "", timestamp_ms: baseTs + 100, ray_entered_ms: baseTs + 100, path: "/a" }),
  ];
  assert.equal(groupLogsByClientBurst(anon).burstCount, 0);
});

test("short-window clustering coalesces interleaved clients and splits across gap and max span", () => {
  const t0 = 1_700_000_200_000;
  // Interleaved Client A (Chrome) and Client B (Safari) within 30s
  const interleaved = [
    makeRec({ raw_ip: "198.51.100.2", ip_hmac: "hb", tls_ja3: "ja3-b", user_agent: "Safari/17", browser_family: "Safari", timestamp_ms: t0 + 900, ray_entered_ms: t0 + 900, path: "/b.css" }),
    makeRec({ raw_ip: "198.51.100.1", ip_hmac: "ha", timestamp_ms: t0 + 700, ray_entered_ms: t0 + 700, path: "/a.js" }),
    makeRec({ raw_ip: "198.51.100.2", ip_hmac: "hb", tls_ja3: "ja3-b", user_agent: "Safari/17", browser_family: "Safari", timestamp_ms: t0 + 400, ray_entered_ms: t0 + 400, path: "/landing" }),
    makeRec({ raw_ip: "198.51.100.1", ip_hmac: "ha", timestamp_ms: t0 + 100, ray_entered_ms: t0 + 100, path: "/dashboard" }),
  ];
  const resInter = groupLogsByClientBurst(interleaved);
  assert.equal(resInter.burstCount, 2);
  assert.equal(resInter.entries.length, 2);
  assert.equal(resInter.entries[0].raw_ip, "198.51.100.2");
  assert.equal(resInter.entries[1].raw_ip, "198.51.100.1");

  // Gap > 30s splits into separate bursts
  const withGap = [
    makeRec({ timestamp_ms: t0 + 51_000, ray_entered_ms: t0 + 51_000, path: "/p2-b.js" }),
    makeRec({ timestamp_ms: t0 + 50_000, ray_entered_ms: t0 + 50_000, path: "/p2" }),
    makeRec({ timestamp_ms: t0 + 1_000, ray_entered_ms: t0 + 1_000, path: "/p1-a.js" }),
    makeRec({ timestamp_ms: t0, ray_entered_ms: t0, path: "/p1" }),
  ];
  const resGap = groupLogsByClientBurst(withGap);
  assert.equal(resGap.burstCount, 2);
  assert.equal(resGap.entries.length, 2);

  // Continuous 20s ticks exceeding 120s max span split into multiple bursts
  const longStream = [];
  for (let i = 8; i >= 0; i -= 1) {
    const ts = t0 + i * 20_000;
    longStream.push(makeRec({ timestamp_ms: ts, ray_entered_ms: ts, path: `/step-${i}` }));
  }
  const resSpan = groupLogsByClientBurst(longStream);
  assert.ok(resSpan.burstCount >= 2);
  for (const e of resSpan.entries) {
    if (e.kind === "burst") {
      assert.ok(e.lastTsMs - e.firstTsMs <= CLIENT_BURST_MAX_SPAN_MS);
    }
  }
  assert.equal(CLIENT_BURST_GAP_MS, 30_000);
});

test("nested identical collapsing merges interleaved identical rows and downgrades 1-child bursts", () => {
  const t0 = 1_700_000_300_000;
  // Two identical /poll rows from Client A separated by Client B's request in the raw list
  const items = [
    makeRec({ raw_ip: "198.51.100.1", ip_hmac: "ha", timestamp_ms: t0 + 3000, ray_entered_ms: t0 + 3000, path: "/poll", latency_ms: 10, bytes_out: 100 }),
    makeRec({ raw_ip: "198.51.100.2", ip_hmac: "hb", tls_ja3: "ja3-b", user_agent: "curl/8", browser_family: "curl", timestamp_ms: t0 + 2000, ray_entered_ms: t0 + 2000, path: "/other" }),
    makeRec({ raw_ip: "198.51.100.1", ip_hmac: "ha", timestamp_ms: t0 + 1000, ray_entered_ms: t0 + 1000, path: "/poll", latency_ms: 20, bytes_out: 200 }),
  ];
  const resOnlyIdentical = groupLogsByClientBurst(items);
  // Client A's 2 identical /poll rows collapse into 1 child -> downgraded to single row!
  assert.equal(resOnlyIdentical.burstCount, 0);
  assert.equal(resOnlyIdentical.entries.length, 2);
  const mergedA = resOnlyIdentical.entries.find((e) => e.r.raw_ip === "198.51.100.1");
  assert.equal(mergedA.kind, "single");
  assert.equal(mergedA.r.repeat_count, 2);
  assert.equal(mergedA.r.bytes_out, 300);

  // When Client A also has another distinct path, /poll stays folded inside the burst
  const withDistinct = [
    ...items,
    makeRec({ raw_ip: "198.51.100.1", ip_hmac: "ha", timestamp_ms: t0 + 500, ray_entered_ms: t0 + 500, path: "/home", latency_ms: 30, bytes_out: 500 }),
  ];
  const resBurst = groupLogsByClientBurst(withDistinct);
  assert.equal(resBurst.burstCount, 1);
  const burstA = resBurst.entries.find((e) => e.kind === "burst");
  assert.equal(burstA.children.length, 2);
  assert.equal(burstA.totalRequests, 3);
  assert.equal(burstA.children[0].path, "/poll");
  assert.equal(burstA.children[0].repeat_count, 2);
  assert.equal(burstA.children[0].collapsed_rows, 2);

  // Merging already-backend-collapsed rows preserves accurate counts
  const backendCollapsedPair = collapseConsecutiveLogs([
    makeRec({ backend_collapsed: true, collapsed_rows: 3, repeat_count: 3, collapsed_first_ts_ms: t0 + 2000, collapsed_last_ts_ms: t0 + 4000, timestamp_ms: t0 + 4000, ray_entered_ms: t0 + 4000, path: "/ping", latency_ms: 10 }),
    makeRec({ backend_collapsed: true, collapsed_rows: 2, repeat_count: 2, collapsed_first_ts_ms: t0, collapsed_last_ts_ms: t0 + 1000, timestamp_ms: t0 + 1000, ray_entered_ms: t0 + 1000, path: "/ping", latency_ms: 20 }),
  ]);
  assert.equal(backendCollapsedPair.length, 1);
  assert.equal(backendCollapsedPair[0].collapsed_rows, 5);
  assert.equal(backendCollapsedPair[0].repeat_count, 5);
  assert.equal(backendCollapsedPair[0].collapsed_first_ts_ms, t0);
  assert.equal(backendCollapsedPair[0].collapsed_last_ts_ms, t0 + 4000);
  assert.equal(backendCollapsedPair[0].latency_ms, 14);
});

test("problematic requests surface standalone without splitting surrounding healthy burst", () => {
  const t0 = 1_700_000_400_000;
  const problematicCases = [
    { status: 500, action: "allow" },
    { status: 421, action: "unmatched" },
    { status: 0, action: "allow" },
    { status: 403, action: "waf_block" },
    { status: 200, action: "waf_monitor", waf_rule_id: 942100 },
    { status: 200, action: "evilpot" },
    { status: 200, action: "abuse_monitor" },
    { status: 403, action: "challenge", challenged: true, challenge_passed: false },
    { status: 429, action: "rate_limit", rate_limited: true },
    { status: 403, action: "autoban" },
    { status: 200, action: "allow", error: "upstream reset" },
    { status: 200, action: "allow", block_reason: "manual rule" },
    { status: 200, action: "allow", waf_rule_id: 1001 },
  ];
  for (const c of problematicCases) {
    assert.equal(isProblematicLog(makeRec(c)), true, `expected problematic for ${JSON.stringify(c)}`);
  }

  const healthyCases = [
    { status: 200, action: "allow" },
    { status: 304, action: "allow" },
    { status: 400, action: "allow" },
    { status: 401, action: "allow" },
    { status: 404, action: "allow" },
    { status: 200, action: "cache_hit", cache_status: "HIT" },
    { status: 200, action: "cache_stale", cache_status: "STALE" },
    { status: 200, action: "challenge_pass", challenged: true, challenge_passed: true },
    { status: 200, action: "exempt" },
  ];
  for (const c of healthyCases) {
    assert.equal(isProblematicLog(makeRec(c)), false, `expected healthy for ${JSON.stringify(c)}`);
  }

  // Healthy -> 500 -> Healthy within 30s keeps healthy rows in 1 burst and surfaces 500 standalone
  const stream = [
    makeRec({ timestamp_ms: t0 + 3000, ray_entered_ms: t0 + 3000, path: "/logo.png", status: 200, action: "cache_hit", cache_status: "HIT" }),
    makeRec({ timestamp_ms: t0 + 2000, ray_entered_ms: t0 + 2000, path: "/api/broken", status: 500, action: "upstream_error" }),
    makeRec({ timestamp_ms: t0 + 1500, ray_entered_ms: t0 + 1500, path: "/exploit", status: 200, action: "evilpot" }),
    makeRec({ timestamp_ms: t0 + 1000, ray_entered_ms: t0 + 1000, path: "/app.js", status: 200, action: "allow" }),
    makeRec({ timestamp_ms: t0, ray_entered_ms: t0, path: "/dashboard", status: 200, action: "allow" }),
  ];
  const res = groupLogsByClientBurst(stream);
  assert.equal(res.burstCount, 1);
  assert.equal(res.flaggedCount, 2);
  assert.equal(res.entries.length, 3);
  assert.equal(res.entries[0].kind, "burst");
  assert.equal(res.entries[0].totalRequests, 3);
  assert.equal(res.entries[1].kind, "single");
  assert.equal(res.entries[1].problematic, true);
  assert.equal(res.entries[1].r.path, "/api/broken");
  assert.equal(res.entries[2].kind, "single");
  assert.equal(res.entries[2].problematic, true);
  assert.equal(res.entries[2].r.path, "/exploit");
});

test("representative path picks earliest non-static GET entry and preserves burst key on live prepend", () => {
  const t0 = 1_700_000_500_000;
  assert.equal(isStaticAssetPath("/assets/app.js?v=123"), true);
  assert.equal(isStaticAssetPath("/favicon.ico"), true);
  assert.equal(isStaticAssetPath("/dashboard"), false);

  const initial = [
    makeRec({ timestamp_ms: t0 + 400, ray_entered_ms: t0 + 400, path: "/app.js?v=1" }),
    makeRec({ timestamp_ms: t0 + 300, ray_entered_ms: t0 + 300, path: "/main.css" }),
    makeRec({ timestamp_ms: t0 + 200, ray_entered_ms: t0 + 200, method: "POST", path: "/api/init" }),
    makeRec({ timestamp_ms: t0 + 100, ray_entered_ms: t0 + 100, method: "GET", path: "/dashboard" }),
    makeRec({ timestamp_ms: t0, ray_entered_ms: t0, method: "GET", path: "/favicon.ico" }),
  ];
  const resA = groupLogsByClientBurst(initial);
  const burstA = resA.entries[0];
  assert.equal(burstA.primaryChild.path, "/dashboard");

  // Live refresh prepends newer asset request into the same burst -> key stays identical
  const updated = [
    makeRec({ timestamp_ms: t0 + 900, ray_entered_ms: t0 + 900, path: "/avatar.png" }),
    ...initial,
  ];
  const resB = groupLogsByClientBurst(updated);
  assert.equal(resB.entries[0].key, burstA.key);

  // flattenDisplayRows emits parent burst followed by children with disjoint key prefixes
  const expanded = flattenDisplayRows(resB.entries, new Set([burstA.key]));
  assert.equal(expanded[0].kind, "burst");
  assert.ok(expanded[0].key.startsWith("grp:"));
  assert.equal(expanded.length, 1 + resB.entries[0].children.length);
  for (let i = 1; i < expanded.length; i += 1) {
    assert.equal(expanded[i].kind, "child");
    assert.ok(expanded[i].key.startsWith(`ch:${burstA.key}:`));
    assert.equal(expanded[i].isLastChild, i === expanded.length - 1);
  }
});

test("control locale covers new grouping and latency keys", () => {
  const requiredKeys = [
    "Raw",
    "Same Request",
    "Client Burst",
    "Expand all",
    "Collapse all",
    "Expand",
    "Collapse",
    "Client Fingerprint",
    "Traffic",
    "Requests",
  ];
  const locale = JSON.parse(
    fs.readFileSync(path.join(webDir, "control", "i18n", "locales", "zh-CN.json"), "utf8"),
  );
  for (const key of requiredKeys) {
    assert.ok(typeof locale[key] === "string" && locale[key].trim().length > 0, `missing ${key} in control`);
  }
  assert.equal(locale["ACTIVE"], "已启用");
  assert.equal(locale["Node Proc"], "节点处理");
  assert.equal(locale["Network"], "网络");
  assert.equal(locale["Base RTT"], "基准 RTT");
  assert.equal(locale["Upstream"], "上游");
});

test("computeHopLatencyBreakdown handles edge, 2-hop, microsecond suppression, 4-hop chronological, scaling, missing RTT, and co-located", () => {
  // 1. Edge-handled (cache hit)
  const edgeRec = makeRec({ node_tag: "aliyun-sh", latency_ms: 1.8, action: "cache_hit", cache_status: "HIT" });
  const bdEdge = computeHopLatencyBreakdown(edgeRec, {});
  assert.equal(bdEdge.hasBackendHop, false);
  assert.ok(Math.abs(bdEdge.codeTotalMs - 1.8) < 1e-6);
  assert.equal(bdEdge.meshNetMs, 0);
  assert.equal(bdEdge.timelineHops.length, 1);
  assert.equal(bdEdge.timelineHops[0].role, "ingress");
  assert.equal(bdEdge.timelineHops[0].edgeOnly, true);

  // 2. 2-hop merges ingress -> egress transit + queue/handshake overhead into Network
  const twoHop = makeRec({
    node_tag: "aliyun-sh",
    latency_ms: 40.0,
    proc_ms: 1.5,
    egress: { node_tag: "jcservices", status: 200, latency_ms: 10.0, proc_ms: 0.5, protocol: "HTTP/2" },
  });
  const bd2 = computeHopLatencyBreakdown(twoHop, { "aliyun-sh->jcservices": 18.0 });
  assert.equal(bd2.nodes.join(","), "aliyun-sh,jcservices");
  assert.ok(Math.abs(bd2.ingressProcMs - 1.5) < 1e-6);
  assert.ok(Math.abs(bd2.egressProcMs - 0.5) < 1e-6);
  assert.ok(Math.abs(bd2.codeTotalMs - 2.0) < 1e-6);
  assert.ok(Math.abs(bd2.originMs - 9.5) < 1e-6);
  assert.ok(Math.abs(bd2.meshNetMs - 28.5) < 1e-6);
  assert.equal(bd2.meshOverheadMs, 0);
  assert.ok(Math.abs(bd2.legs[0].netMs - 28.5) < 1e-6);
  assert.equal(bd2.legs[0].probeRttMs, 18.0);
  assert.deepEqual(
    bd2.barSegments.map((s) => s.kind),
    ["code", "net", "code", "backend"],
  );
  assert.deepEqual(
    bd2.timelineHops.map((h) => `${h.role}:${h.node}`),
    ["ingress:aliyun-sh", "egress:jcservices"],
  );

  // 2b. Microsecond egress proc does not inflate a 3% purple sliver in barSegments, but stays in timeline & codeTotalMs
  const microEgress = makeRec({
    node_tag: "aliyun-sh",
    latency_ms: 12.0,
    proc_ms: 0.1,
    egress: { node_tag: "jcservices", status: 200, latency_ms: 0.6, proc_ms: 0.005, protocol: "HTTP/2" },
  });
  const bdMicro = computeHopLatencyBreakdown(microEgress, { "aliyun-sh->jcservices": 10.0 });
  assert.deepEqual(
    bdMicro.barSegments.map((s) => s.kind),
    ["code", "net", "backend"],
  );
  assert.equal(bdMicro.timelineHops[1].codeMs, 0.005);
  assert.ok(Math.abs(bdMicro.codeTotalMs - 0.105) < 1e-6);

  // 3. 4-hop chronological path: ingress -> relay1 -> relay2 -> egress
  const fourHop = makeRec({
    node_tag: "edge-hk",
    latency_ms: 60.0,
    proc_ms: 2.0,
    hop_nodes: ["edge-hk", "relay-sg", "relay-jp", "origin-tyo"],
    egress: { node_tag: "origin-tyo", status: 200, latency_ms: 8.0, proc_ms: 1.0, protocol: "HTTP/2" },
  });
  const bd4 = computeHopLatencyBreakdown(fourHop, {
    "edge-hk->relay-sg": 12.0,
    "relay-sg->relay-jp": 15.0,
    "relay-jp->origin-tyo": 18.0,
  });
  assert.deepEqual(
    bd4.timelineHops.map((h) => `${h.role}:${h.node}`),
    ["ingress:edge-hk", "relay:relay-sg", "relay:relay-jp", "egress:origin-tyo"],
  );
  assert.equal(bd4.timelineHops[1].from, "edge-hk");
  assert.ok(Math.abs(bd4.timelineHops[1].netMs - (50.0 * 12.0) / 45.0) < 1e-6);
  assert.equal(bd4.timelineHops[1].probeRttMs, 12.0);
  assert.equal(bd4.timelineHops[2].from, "relay-sg");
  assert.ok(Math.abs(bd4.timelineHops[2].netMs - (50.0 * 15.0) / 45.0) < 1e-6);
  assert.equal(bd4.timelineHops[2].probeRttMs, 15.0);
  assert.equal(bd4.timelineHops[3].from, "relay-jp");
  assert.ok(Math.abs(bd4.timelineHops[3].netMs - (50.0 * 18.0) / 45.0) < 1e-6);
  assert.equal(bd4.timelineHops[3].probeRttMs, 18.0);
  assert.equal(bd4.timelineHops[3].overheadMs, null);
  assert.deepEqual(
    bd4.barSegments.map((s) => `${s.kind}:${s.label}`),
    [
      "code:edge-hk processing",
      "net:edge-hk → relay-sg",
      "net:relay-sg → relay-jp",
      "net:relay-jp → origin-tyo",
      "code:origin-tyo processing",
      "backend:upstream",
    ],
  );

  // 4. Probe RTT sum > meshTotalMs scales proportionally
  const overProbe = makeRec({
    node_tag: "a",
    latency_ms: 20.0,
    proc_ms: 2.0,
    hop_nodes: ["a", "b", "c"],
    egress: { node_tag: "c", status: 200, latency_ms: 6.0, proc_ms: 1.0 },
  });
  const bdScaled = computeHopLatencyBreakdown(overProbe, { "a->b": 10.0, "b->c": 14.0 });
  assert.equal(bdScaled.meshOverheadMs, 0);
  assert.ok(Math.abs(bdScaled.meshNetMs - 12.0) < 1e-6);
  assert.ok(Math.abs(bdScaled.legs[0].netMs - 5.0) < 1e-6);
  assert.ok(Math.abs(bdScaled.legs[1].netMs - 7.0) < 1e-6);

  // 5. Missing probe RTTs on multi-hop does not fabricate per-leg RTTs
  const bdNoRtt = computeHopLatencyBreakdown(fourHop, {});
  assert.equal(bdNoRtt.timelineHops[1].netMs, null);
  assert.equal(bdNoRtt.timelineHops[2].netMs, null);
  assert.equal(bdNoRtt.timelineHops[3].netMs, null);
  assert.ok(Math.abs(bdNoRtt.meshNetMs - 50.0) < 1e-6);

  // 6. Co-located same-node ingress + egress collapses into single code segment + backend
  const colocated = makeRec({
    node_tag: "local-1",
    latency_ms: 5.0,
    proc_ms: 1.0,
    egress: { node_tag: "local-1", status: 200, latency_ms: 3.0, proc_ms: 0.5 },
  });
  const bdLocal = computeHopLatencyBreakdown(colocated, { "local-1->local-1": 99 });
  assert.equal(bdLocal.nodes.length, 1);
  assert.equal(bdLocal.meshNetMs, 0);
  assert.equal(bdLocal.meshOverheadMs, 0);
  assert.ok(Math.abs(bdLocal.codeTotalMs - 2.5) < 1e-6);
  assert.ok(Math.abs(bdLocal.originMs - 2.5) < 1e-6);
  assert.deepEqual(
    bdLocal.barSegments.map((s) => s.kind),
    ["code", "backend"],
  );

  // Sub-millisecond co-located local dispatch (e.g. 0.5 ms) folds cleanly into single node processing segment
  const colocatedFast = makeRec({
    node_tag: "local-1",
    latency_ms: 0.5,
    egress: { node_tag: "local-1", status: 200, latency_ms: 0.2 },
  });
  const bdLocalFast = computeHopLatencyBreakdown(colocatedFast, {});
  assert.equal(bdLocalFast.meshNetMs, 0);
  assert.equal(bdLocalFast.meshOverheadMs, 0);
  assert.ok(Math.abs(bdLocalFast.codeTotalMs - 0.3) < 1e-6);
  assert.deepEqual(
    bdLocalFast.barSegments.map((s) => s.kind),
    ["code", "backend"],
  );
});
