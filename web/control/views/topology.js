// Physical Mesh Topology Canvas & Service Route Tracer (Non-Destructive, rAF-Throttled)
import { themeColors } from "../charts.js";
import { t } from "../i18n.js";
import { defaultNodeSpec, resolveServiceTargetIngresses, rolesFromAny, shortestPathBFS } from "../store.js";
import {
  createViewShell,
  el,
  esc,
  parseNum,
  patchAttr,
  patchClass,
  patchHtml,
  patchText,
  reconcileList,
  showToast,
  syncInputValue,
} from "../ui.js";

const POS_STORAGE_KEY = "exposure_topo_positions_v2";
const NODE_W = 188;
const NODE_DEFAULT_H = 98;
const GRID_STEP = 20;
const MM_W = 140;
const MM_H = 90;
const SVG_NS = "http://www.w3.org/2000/svg";

function loadPositions() {
  try {
    return JSON.parse(localStorage.getItem(POS_STORAGE_KEY) || "{}");
  } catch {
    return {};
  }
}

function savePositions(pos) {
  try {
    localStorage.setItem(POS_STORAGE_KEY, JSON.stringify(pos));
  } catch {}
}

function rectAnchor(rect, target) {
  const cx = rect.x + rect.w / 2;
  const cy = rect.y + rect.h / 2;
  const dx = target.x - cx;
  const dy = target.y - cy;
  if (Math.abs(dx) < 0.001 && Math.abs(dy) < 0.001) return { x: cx, y: cy };
  const hw = rect.w / 2 + 4;
  const hh = rect.h / 2 + 4;
  const sx = Math.abs(dx) > 0.001 ? hw / Math.abs(dx) : Infinity;
  const sy = Math.abs(dy) > 0.001 ? hh / Math.abs(dy) : Infinity;
  const k = Math.min(sx, sy);
  return { x: cx + dx * k, y: cy + dy * k };
}

const LINK_TRANSPORT_SCHEMES = [
  ["tcp", "TCP (default)"],
  ["tls", "TLS"],
  ["quic", "QUIC (UDP)"],
  ["ws", "WebSocket (ws://)"],
  ["wss", "WebSocket TLS (wss://)"],
  ["h2c", "HTTP/2 Clear (h2c://)"],
  ["h2", "HTTP/2 TLS (h2://)"],
  ["unix", "Unix Socket (unix://)"],
];

function splitTransportAddr(raw) {
  const s = String(raw || "").trim();
  const m = s.match(/^([a-z0-9]+):\/\/(.*)$/i);
  if (m) {
    const scheme = m[1].toLowerCase();
    if (LINK_TRANSPORT_SCHEMES.some(([k]) => k === scheme)) {
      return { scheme, rest: m[2] };
    }
  }
  return { scheme: "tcp", rest: s };
}

function joinTransportAddr(scheme, rest) {
  const cleanRest = String(rest || "").trim();
  if (!cleanRest) return "";
  if (!scheme || scheme === "tcp") return cleanRest;
  return `${scheme}://${cleanRest}`;
}

export function createTopologyView({ api, store, navigate, openHostDrawer = null }) {
  const state = {
    positions: loadPositions(),
    nodeHeights: {},
    selected: null, // { type: 'node', tag } | { type: 'ghost', tag } | { type: 'link', index }
    connectMode: false,
    connectSource: null,
    view: { tx: 30, ty: 30, scale: 1 },
    snapGrid: true,
    showLiveOverlay: true,
    tracedService: "",
    dragNode: null,
    panDrag: null,
    wireDrag: null,
    suppressCanvasClick: false,
    hasFittedOnce: false,
    mounted: false,
    rafId: null,
    pendingPointer: null,
    edgePool: new Map(), // idx -> { g, hit, vis, pill, txt }
    mmTransform: null, // { ox, oy, sc }
  };

  /* ==================== GEOMETRY & COORDINATES ==================== */

  function screenToWorld(clientX, clientY, cachedRect = null) {
    const rect = cachedRect || el("topo-canvas")?.getBoundingClientRect();
    if (!rect) return { x: 0, y: 0 };
    return {
      x: (clientX - rect.left - state.view.tx) / state.view.scale,
      y: (clientY - rect.top - state.view.ty) / state.view.scale,
    };
  }

  function getUnmanagedLiveNodes() {
    const specNodes = store.spec.nodes || {};
    return (store.liveNodes || []).filter((ln) => ln.node_tag && !specNodes[ln.node_tag]);
  }

  function getAllVisibleTags() {
    return [
      ...Object.keys(store.spec.nodes || {}),
      ...getUnmanagedLiveNodes().map((ln) => ln.node_tag),
    ];
  }

  function importUnmanagedHost(tag) {
    const live = (store.liveNodes || []).find((ln) => ln.node_tag === tag);
    if (!live || store.spec.nodes?.[tag]) return;
    store.mutate((s) => {
      const n = defaultNodeSpec();
      n.roles = rolesFromAny(live.roles);
      s.nodes[tag] = n;
    });
    state.selected = { type: "node", tag };
    showToast(t("Added host '{tag}' to draft", { tag }));
    update("mutate");
  }

  function nodeRect(tag) {
    const p = state.positions[tag] || { x: 40, y: 40 };
    return { x: p.x, y: p.y, w: NODE_W, h: state.nodeHeights[tag] || NODE_DEFAULT_H };
  }

  function ensurePositions() {
    const tags = getAllVisibleTags();
    const tagSet = new Set(tags);
    let changed = false;
    for (const k of Object.keys(state.positions)) {
      if (!tagSet.has(k)) {
        delete state.positions[k];
        changed = true;
      }
    }
    tags.forEach((tag, idx) => {
      if (!state.positions[tag]) {
        state.positions[tag] = { x: 40 + (idx % 3) * 260, y: 40 + Math.floor(idx / 3) * 170 };
        changed = true;
      }
    });
    if (changed) savePositions(state.positions);
  }

  function applyViewportTransform({ skipMinimapFull = false } = {}) {
    const vp = el("topo-viewport");
    if (vp) {
      vp.style.transform = `translate(${state.view.tx}px, ${state.view.ty}px) scale(${state.view.scale})`;
    }
    const canvas = el("topo-canvas");
    if (canvas) {
      const sz = Math.max(10, GRID_STEP * state.view.scale);
      canvas.style.backgroundSize = `${sz}px ${sz}px`;
      canvas.style.backgroundPosition = `${state.view.tx}px ${state.view.ty}px`;
    }
    patchText(el("topo-zoom-label"), `${Math.round(state.view.scale * 100)}%`);
    if (skipMinimapFull) {
      updateMinimapViewportRect();
    } else {
      syncMinimap();
    }
  }

  function autoLayout() {
    const tags = Object.keys(store.spec.nodes || {});
    const cols = { ingress: [], relay: [], egress: [], maintainer: [], other: [] };
    for (const tag of tags) {
      const r = store.spec.nodes[tag].roles || {};
      if (r.ingress) cols.ingress.push(tag);
      else if (r.relay) cols.relay.push(tag);
      else if (r.egress) cols.egress.push(tag);
      else if (r.maintainer) cols.maintainer.push(tag);
      else cols.other.push(tag);
    }
    const ghostTags = getUnmanagedLiveNodes().map((ln) => ln.node_tag);
    if (ghostTags.length) cols.other.push(...ghostTags);
    const ordered = [cols.ingress, cols.relay, cols.egress, cols.maintainer, cols.other].filter((c) => c.length > 0);
    ordered.forEach((colTags, ci) => {
      colTags.forEach((tag, ri) => {
        state.positions[tag] = { x: 40 + ci * 280, y: 40 + ri * 170 };
      });
    });
    savePositions(state.positions);
    update("layout");
    fitToView();
  }

  function fitToView() {
    const tags = getAllVisibleTags();
    const canvas = el("topo-canvas");
    if (!canvas) return;
    if (!tags.length) {
      state.view = { tx: 30, ty: 30, scale: 1 };
      applyViewportTransform();
      return;
    }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const tag of tags) {
      const p = state.positions[tag] || { x: 40, y: 40 };
      const h = state.nodeHeights[tag] || NODE_DEFAULT_H;
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x + NODE_W);
      maxY = Math.max(maxY, p.y + h);
    }
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 50 || rect.height < 50) return;
    const availW = Math.max(140, rect.width - 210);
    const availH = Math.max(140, rect.height - 130);
    const scale = Math.max(
      0.4,
      Math.min(
        1.25,
        Math.min(
          availW / Math.max(100, maxX - minX),
          availH / Math.max(100, maxY - minY)
        )
      )
    );
    state.view.scale = scale;
    state.view.tx = rect.width * 0.46 - ((minX + maxX) / 2) * scale;
    state.view.ty = rect.height * 0.46 - ((minY + maxY) / 2) * scale;
    applyViewportTransform();
  }

  function focusNode(tag) {
    if (!store.spec.nodes?.[tag] && !getUnmanagedLiveNodes().some((ln) => ln.node_tag === tag)) return;
    const p = state.positions[tag] || { x: 40, y: 40 };
    const h = state.nodeHeights[tag] || NODE_DEFAULT_H;
    const canvas = el("topo-canvas");
    if (canvas) {
      const rect = canvas.getBoundingClientRect();
      state.view.tx = rect.width / 2 - (p.x + NODE_W / 2) * state.view.scale;
      state.view.ty = rect.height / 2 - (p.y + h / 2) * state.view.scale;
      applyViewportTransform();
    }
    state.selected = store.spec.nodes?.[tag] ? { type: "node", tag } : { type: "ghost", tag };
    update("select");
  }

  /* ==================== HELPERS ==================== */

  function findLiveLinkHealth(link) {
    const peerName = link.peer_tag || link.to;
    const live = store.liveLinks || [];
    return (
      live.find((l) => l.node_tag === link.from && l.peer_tag === peerName) ||
      live.find((l) => l.node_tag === link.from && l.peer_tag === link.to) ||
      (link.mode === "tunnel" ? live.find((l) => l.node_tag === link.to && l.peer_tag === link.from) : null)
    );
  }

  function getTracedSets() {
    if (!state.tracedService) return null;
    const nodes = new Set();
    const edgePairs = new Set();
    let hasErr = false;

    if (!store.dirty) {
      const matching = (store.compiledPaths || []).filter((p) => p.service_tag === state.tracedService);
      if (matching.length > 0) {
        for (const p of matching) {
          if (!p.valid) hasErr = true;
          (p.hops || []).forEach((h, i) => {
            nodes.add(h);
            if (i + 1 < p.hops.length) {
              edgePairs.add(`${h}->${p.hops[i + 1]}`);
              edgePairs.add(`${p.hops[i + 1]}->${h}`);
            }
          });
        }
        return { nodes, edgePairs, hasErr };
      }
    }

    const svc = store.spec.services?.[state.tracedService];
    if (svc) {
      const ingresses = resolveServiceTargetIngresses(store.spec, svc);
      const egressTag = svc.egress?.node || "";
      for (const ing of ingresses) {
        const hops = egressTag ? shortestPathBFS(store.spec.links || [], ing, egressTag) : null;
        if (hops && hops.length) {
          hops.forEach((h, i) => {
            nodes.add(h);
            if (i + 1 < hops.length) {
              edgePairs.add(`${h}->${hops[i + 1]}`);
              edgePairs.add(`${hops[i + 1]}->${h}`);
            }
          });
        } else {
          nodes.add(ing);
          if (egressTag) nodes.add(egressTag);
          hasErr = true;
        }
      }
    }
    return { nodes, edgePairs, hasErr };
  }

  function rewriteListenAddrForDial(listenAddr, targetIp) {
    const raw = String(listenAddr || "").trim();
    if (!raw) return `${targetIp}:10802`;
    const parsed = splitTransportAddr(raw);
    if (parsed.scheme === "unix") return raw;
    const [mainPart, queryPart] = parsed.rest.split("?");
    const slashIdx = mainPart.indexOf("/");
    const authority = slashIdx >= 0 ? mainPart.slice(0, slashIdx) : mainPart;
    const path = slashIdx >= 0 ? mainPart.slice(slashIdx) : "";
    const port = authority.includes(":") ? authority.split(":").pop() : "10802";
    const hp = targetIp.includes(":") && !targetIp.startsWith("[") ? `[${targetIp}]:${port}` : `${targetIp}:${port}`;
    const keptQuery = queryPart
      ? queryPart
          .split("&")
          .filter((pair) => {
            const k = pair.split("=")[0].trim().toLowerCase();
            return pair && k !== "cert" && k !== "key";
          })
          .join("&")
      : "";
    const fullRest = `${hp}${path}${keptQuery ? `?${keptQuery}` : ""}`;
    return joinTransportAddr(parsed.scheme, fullRest);
  }

  function createLinkBetween(fromTag, toTag) {
    if (!fromTag || !toTag || fromTag === toTag) return;
    const toNode = store.spec.nodes[toTag];
    const fromNode = store.spec.nodes[fromTag];
    if (!fromNode || !toNode) return;
    const targetListen = toNode?.link_listener?.listen_addr || "0.0.0.0:10802";
    const targetIp = toNode?.external_ips?.[0] || `${toTag}.internal`;
    const dialAddr = rewriteListenAddrForDial(targetListen, targetIp);
    const isTunnel = fromNode?.roles?.egress && !fromNode?.link_listener;
    let newIdx = 0;
    let peerTag = null;
    store.mutate((s) => {
      const existingCount = (s.links || []).filter((l) => l.from === fromTag && (l.peer_tag || l.to) === toTag).length;
      if (existingCount > 0) peerTag = `${toTag}-${existingCount + 1}`;
      s.links.push({
        from: fromTag,
        to: toTag,
        peer_tag: peerTag,
        mode: isTunnel ? "tunnel" : "on-demand",
        tunnel_direction: isTunnel ? "outbound" : null,
        bidirectional: !isTunnel,
        expected_client_addr: null,
        max_bandwidth_bps: null,
        endpoints: [{ address: dialAddr, priority: 10, weight: 100 }],
        reverse_endpoints: [],
      });
      newIdx = s.links.length - 1;
    });
    state.selected = { type: "link", index: newIdx };
    if (!toNode.link_listener) {
      showToast(t("Target '{tag}' has no link listener enabled — configure its Mesh Listener to dial it.", { tag: toTag }), true);
    } else {
      showToast(
        t("Created {mode} link: {from} → {to}", {
          mode: isTunnel ? t("tunnel") : t("on-demand"),
          from: fromTag,
          to: toTag,
        })
      );
    }
    update("mutate");
  }

  /* ==================== TOOLBAR & TRACER ==================== */

  function updateToolbarLabels() {
    patchText(el("btn-topo-connect"), t("Connect"));
    patchText(el("btn-topo-auto-layout"), t("Auto Layout"));
    patchText(el("btn-zoom-fit"), t("Fit"));
    patchText(el("btn-toggle-grid"), t("Grid"));
    patchText(el("btn-toggle-live"), t("Live"));
    patchText(
      el("topo-connect-hint"),
      t("Click source host, then click target host to create a mesh link (Esc to cancel)")
    );
  }

  function syncTracerDropdown() {
    const sel = el("topo-trace-select");
    if (!sel) return;
    const svcs = new Set(Object.keys(store.spec.services || {}));
    for (const n of Object.values(store.spec.nodes || {})) {
      for (const r of n.ingress?.rules || []) if (r.service_tag) svcs.add(r.service_tag);
      for (const s of Object.keys(n.egress?.services || {})) svcs.add(s);
    }
    const sorted = [...svcs].sort();
    const offLabel = t("Trace Service: Off");
    const sig = `${offLabel}|${sorted.join("|")}`;
    if (sel.dataset.sig !== sig) {
      sel.dataset.sig = sig;
      sel.innerHTML =
        `<option value="">${esc(offLabel)}</option>` +
        sorted.map((s) => `<option value="${esc(s)}">${esc(t("Trace: {name}", { name: s }))}</option>`).join("");
    }
    syncInputValue(sel, state.tracedService);
  }

  /* ==================== NON-DESTRUCTIVE SVG EDGES ==================== */

  function buildPairGroups(links) {
    const pairGroups = new Map();
    links.forEach((l, i) => {
      const key = [l.from, l.to].sort().join("|");
      if (!pairGroups.has(key)) pairGroups.set(key, []);
      pairGroups.get(key).push(i);
    });
    return pairGroups;
  }

  function computeEdgeGeometry(link, idx, pairGroups) {
    const rA = nodeRect(link.from);
    const rB = nodeRect(link.to);
    const cA = { x: rA.x + rA.w / 2, y: rA.y + rA.h / 2 };
    const cB = { x: rB.x + rB.w / 2, y: rB.y + rB.h / 2 };

    const siblings = pairGroups.get([link.from, link.to].sort().join("|")) || [idx];
    const sibPos = siblings.indexOf(idx);
    const curveOffset = siblings.length > 1 ? (sibPos - (siblings.length - 1) / 2) * 58 : 0;

    const dx = cB.x - cA.x;
    const dy = cB.y - cA.y;
    const len = Math.hypot(dx, dy) || 1;
    const nx = -dy / len;
    const ny = dx / len;
    const midCtrl = { x: (cA.x + cB.x) / 2 + nx * curveOffset, y: (cA.y + cB.y) / 2 + ny * curveOffset };
    const start = rectAnchor(rA, curveOffset ? midCtrl : cB);
    const end = rectAnchor(rB, curveOffset ? midCtrl : cA);
    const d = `M ${start.x.toFixed(1)} ${start.y.toFixed(1)} Q ${midCtrl.x.toFixed(1)} ${midCtrl.y.toFixed(1)} ${end.x.toFixed(1)} ${end.y.toFixed(1)}`;
    const labelPos = {
      x: 0.25 * start.x + 0.5 * midCtrl.x + 0.25 * end.x,
      y: 0.25 * start.y + 0.5 * midCtrl.y + 0.25 * end.y,
    };
    return { d, labelPos };
  }

  function getOrCreateEdgeDom(group, idx) {
    let entry = state.edgePool.get(idx);
    if (entry && entry.g.parentNode === group) return entry;

    const g = document.createElementNS(SVG_NS, "g");
    const hit = document.createElementNS(SVG_NS, "path");
    hit.setAttribute("class", "topo-edge-hit");
    hit.setAttribute("stroke", "transparent");
    hit.setAttribute("stroke-width", "18");
    hit.setAttribute("fill", "none");

    const vis = document.createElementNS(SVG_NS, "path");
    vis.setAttribute("class", "topo-edge");
    vis.setAttribute("fill", "none");

    const pill = document.createElementNS(SVG_NS, "rect");
    pill.setAttribute("class", "topo-edge-pill");
    pill.setAttribute("height", "20");
    pill.setAttribute("rx", "10");
    pill.style.cursor = "pointer";
    pill.style.pointerEvents = "all";

    const txt = document.createElementNS(SVG_NS, "text");
    txt.setAttribute("class", "topo-edge-label");
    txt.setAttribute("text-anchor", "middle");
    txt.setAttribute("font-weight", "600");
    txt.style.pointerEvents = "none";

    const onSelect = (ev) => {
      ev.stopPropagation();
      const targetIdx = Number(g.dataset.linkIdx);
      if (Number.isFinite(targetIdx)) {
        state.selected = { type: "link", index: targetIdx };
        update("select");
      }
    };
    hit.addEventListener("click", onSelect);
    pill.addEventListener("click", onSelect);

    g.appendChild(hit);
    g.appendChild(vis);
    g.appendChild(pill);
    g.appendChild(txt);
    group.appendChild(g);

    entry = { g, hit, vis, pill, txt, badgeW: 72 };
    state.edgePool.set(idx, entry);
    return entry;
  }

  function syncEdges() {
    const group = el("topo-edges-group");
    if (!group) return;
    const links = store.spec.links || [];
    const nodes = store.spec.nodes || {};
    const traced = getTracedSets();
    const pairGroups = buildPairGroups(links);
    const tc = themeColors();
    const activeIndices = new Set();

    links.forEach((link, idx) => {
      if (!nodes[link.from] || !nodes[link.to]) return;
      activeIndices.add(idx);
      const entry = getOrCreateEdgeDom(group, idx);
      entry.g.dataset.linkIdx = String(idx);

      const { d, labelPos } = computeEdgeGeometry(link, idx, pairGroups);
      const isSelected = state.selected?.type === "link" && state.selected.index === idx;
      const isTraced = traced ? traced.edgePairs.has(`${link.from}->${link.to}`) : false;
      const isDimmed = Boolean(traced && !isTraced && !isSelected);
      const liveH = state.showLiveOverlay ? findLiveLinkHealth(link) : null;

      let stroke = link.mode === "tunnel" ? tc.ok : tc.accent;
      let marker = link.mode === "tunnel" ? "url(#arrow-tunnel)" : "url(#arrow-ondemand)";
      if (liveH?.state === "DOWN") {
        stroke = tc.danger;
        marker = "url(#arrow-danger)";
      } else if (liveH?.state === "DEGRADED") {
        stroke = tc.warn;
        marker = "url(#arrow-selected)";
      }
      if (isSelected) {
        stroke = tc.warn;
        marker = "url(#arrow-selected)";
      }
      if (isTraced) {
        stroke = traced.hasErr ? tc.danger : tc.accent;
      }

      const isBidi = link.mode === "on-demand" && link.bidirectional !== false;

      patchAttr(entry.g, "opacity", isDimmed ? "0.22" : null);
      patchAttr(entry.hit, "d", d);
      patchAttr(entry.vis, "d", d);
      patchAttr(entry.vis, "stroke", stroke);
      patchAttr(entry.vis, "stroke-width", isSelected || isTraced ? "3.2" : "2.2");
      patchAttr(entry.vis, "stroke-dasharray", link.mode === "tunnel" ? "7 5" : null);
      patchAttr(entry.vis, "marker-end", marker);
      patchAttr(entry.vis, "marker-start", isBidi ? marker : null);

      const baseLbl =
        link.mode === "tunnel"
          ? "tunnel"
          : isBidi
          ? "on-demand ⇄"
          : "on-demand →";
      let lblText = baseLbl;
      if (liveH) {
        const rtt = liveH.rtt_ms != null ? `${liveH.rtt_ms}ms` : "";
        const q = liveH.queued_requests > 0 ? ` · Q:${liveH.queued_requests}` : "";
        lblText = `${baseLbl} · ${liveH.state}${rtt ? ` ${rtt}` : ""}${q}`;
      }
      const badgeW = Math.max(66, lblText.length * 6.4 + 14);
      entry.badgeW = badgeW;

      patchAttr(entry.pill, "x", (labelPos.x - badgeW / 2).toFixed(1));
      patchAttr(entry.pill, "y", (labelPos.y - 10).toFixed(1));
      patchAttr(entry.pill, "width", badgeW.toFixed(1));
      patchAttr(entry.pill, "fill", isSelected ? "var(--surface-2)" : "var(--surface)");
      patchAttr(entry.pill, "stroke", stroke);
      patchAttr(entry.pill, "stroke-width", isSelected ? "1.6" : "1");

      patchAttr(entry.txt, "x", labelPos.x.toFixed(1));
      patchAttr(entry.txt, "y", (labelPos.y + 3.5).toFixed(1));
      patchAttr(entry.txt, "fill", isSelected ? tc.warn : tc.text);
      patchText(entry.txt, lblText);
    });

    // Remove stale SVG edge groups
    for (const [idx, entry] of state.edgePool.entries()) {
      if (!activeIndices.has(idx)) {
        entry.g.remove();
        state.edgePool.delete(idx);
      }
    }

    syncWirePreview();
  }

  /** Fast path during node drag: only updates SVG path/label coordinates for edges touching `draggedTag`. */
  function updateEdgeGeometryForNode(draggedTag) {
    const links = store.spec.links || [];
    const nodes = store.spec.nodes || {};
    const pairGroups = buildPairGroups(links);
    links.forEach((link, idx) => {
      if (link.from !== draggedTag && link.to !== draggedTag) return;
      if (!nodes[link.from] || !nodes[link.to]) return;
      const entry = state.edgePool.get(idx);
      if (!entry) return;
      const { d, labelPos } = computeEdgeGeometry(link, idx, pairGroups);
      patchAttr(entry.hit, "d", d);
      patchAttr(entry.vis, "d", d);
      patchAttr(entry.pill, "x", (labelPos.x - entry.badgeW / 2).toFixed(1));
      patchAttr(entry.pill, "y", (labelPos.y - 10).toFixed(1));
      patchAttr(entry.txt, "x", labelPos.x.toFixed(1));
      patchAttr(entry.txt, "y", (labelPos.y + 3.5).toFixed(1));
    });
  }

  function syncWirePreview() {
    const line = el("topo-wire-preview");
    if (!line) return;
    if (!state.wireDrag) {
      patchClass(line, "hidden", true);
      return;
    }
    const fromR = nodeRect(state.wireDrag.fromTag);
    const start = { x: fromR.x + fromR.w, y: fromR.y + fromR.h / 2 };
    patchAttr(line, "x1", start.x.toFixed(1));
    patchAttr(line, "y1", start.y.toFixed(1));
    patchAttr(line, "x2", state.wireDrag.curX.toFixed(1));
    patchAttr(line, "y2", state.wireDrag.curY.toFixed(1));
    patchClass(line, "hidden", false);
  }

  /* ==================== NON-DESTRUCTIVE NODE CARDS ==================== */

  function createNodeCard([tag]) {
    const card = document.createElement("div");
    card.className = "topo-node";
    card.dataset.nodeTag = tag;
    card.innerHTML = `
      <div class="topo-node-head">
        <div class="topo-node-title-wrap">
          <span class="live-dot draft" data-n-dot></span>
          <span class="topo-node-title" data-n-title></span>
        </div>
        <span class="rev-badge" data-n-rev></span>
      </div>
      <div class="topo-roles" data-n-roles></div>
      <div class="topo-node-meta" style="display:flex;justify-content:space-between;gap:6px;margin-top:6px;">
        <span data-n-ip style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"></span>
        <span data-n-state></span>
      </div>
      <div class="node-port port-e" title="${esc(t("Drag to link"))}"></div>
    `;

    card.querySelector(".node-port.port-e").addEventListener("mousedown", (ev) => {
      if (card.dataset.ghost === "1") return;
      ev.stopPropagation();
      ev.preventDefault();
      const canvasRect = el("topo-canvas")?.getBoundingClientRect() || null;
      const pt = screenToWorld(ev.clientX, ev.clientY, canvasRect);
      state.wireDrag = { fromTag: card.dataset.nodeTag, curX: pt.x, curY: pt.y, canvasRect };
      syncWirePreview();
    });

    card.addEventListener("mousedown", (ev) => {
      if (ev.button !== 0 || ev.target.closest(".node-port")) return;
      ev.stopPropagation();
      const nodeTag = card.dataset.nodeTag;
      if (state.connectMode) {
        if (card.dataset.ghost === "1") {
          showToast(t("Import host '{tag}' into draft before linking", { tag: nodeTag }), true);
          return;
        }
        if (!state.connectSource) {
          state.connectSource = nodeTag;
          syncNodes();
        } else if (state.connectSource === nodeTag) {
          state.connectSource = null;
          syncNodes();
        } else {
          const src = state.connectSource;
          state.connectSource = null;
          state.connectMode = false;
          patchClass(el("btn-topo-connect"), "primary", false);
          patchClass(el("topo-connect-hint"), "hidden", true);
          createLinkBetween(src, nodeTag);
        }
        return;
      }
      const canvasRect = el("topo-canvas")?.getBoundingClientRect() || null;
      const pt = screenToWorld(ev.clientX, ev.clientY, canvasRect);
      const pos = state.positions[nodeTag] || { x: 40, y: 40 };
      state.dragNode = {
        tag: nodeTag,
        card,
        startWorldX: pt.x,
        startWorldY: pt.y,
        origX: pos.x,
        origY: pos.y,
        canvasRect,
        moved: false,
      };
    });

    card.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (state.connectMode || state.suppressCanvasClick) return;
      const tag = card.dataset.nodeTag;
      state.selected = card.dataset.ghost === "1" ? { type: "ghost", tag } : { type: "node", tag };
      update("select");
    });

    return card;
  }

  function syncNodes() {
    const layer = el("topo-nodes-layer");
    if (!layer) return;
    ensurePositions();
    const liveMap = store.liveNodeMap();
    const traced = getTracedSets();
    const entries = [
      ...Object.entries(store.spec.nodes || {}).map(([tag, node]) => [tag, { node, isGhost: false }]),
      ...getUnmanagedLiveNodes().map((ln) => [ln.node_tag, { node: { roles: rolesFromAny(ln.roles), external_ips: [], link_listener: null }, isGhost: true, live: ln }]),
    ];

    reconcileList(layer, entries, {
      getKey: ([tag]) => tag,
      create: createNodeCard,
      update: (card, [tag, item]) => {
        const { node, isGhost } = item;
        const pos = state.positions[tag] || { x: 40, y: 40 };
        const live = item.live || liveMap.get(tag);
        const isSelected =
          (isGhost ? state.selected?.type === "ghost" : state.selected?.type === "node") && state.selected.tag === tag;
        const isConnSrc = state.connectMode && state.connectSource === tag;
        const isTraced = traced ? traced.nodes.has(tag) : false;
        const isDimmed = Boolean(traced && !isTraced && !isSelected);

        card.dataset.nodeTag = tag;
        card.dataset.ghost = isGhost ? "1" : "0";
        patchClass(card, "selected", isSelected);
        patchClass(card, "ghost", isGhost);
        card.style.left = `${pos.x}px`;
        card.style.top = `${pos.y}px`;
        card.style.opacity = isDimmed ? "0.32" : "";
        card.style.borderColor = isConnSrc ? "var(--warn)" : isTraced && !isSelected ? "var(--accent-hi)" : "";

        const portEl = card.querySelector(".node-port.port-e");
        if (portEl) {
          patchClass(portEl, "hidden", isGhost);
          patchAttr(portEl, "title", t("Drag to link"));
        }

        const dot = card.querySelector("[data-n-dot]");
        const dotCls = !live ? "draft" : live.online ? "online" : "offline";
        if (dot) dot.className = `live-dot ${dotCls}`;

        patchText(card.querySelector("[data-n-title]"), tag);

        const revEl = card.querySelector("[data-n-rev]");
        if (revEl) {
          const drift = Boolean(!isGhost && live && store.latestRevision && live.config_revision !== store.latestRevision);
          patchText(revEl, isGhost ? t("UNMANAGED") : live ? live.config_revision || "—" : t("DRAFT"));
          revEl.style.color = drift ? "var(--warn)" : "";
          revEl.style.borderColor = drift ? "var(--warn)" : "";
        }

        const rolesEl = card.querySelector("[data-n-roles]");
        const rolesHtml =
          ["ingress", "relay", "egress", "maintainer"]
            .filter((r) => node.roles?.[r])
            .map((r) => `<span class="role-chip ${r}">${r}</span>`)
            .join("") || `<span class="muted-sm">${esc(t("no roles"))}</span>`;
        patchHtml(rolesEl, rolesHtml, { guardFocus: false });

        const ipMeta = isGhost
          ? t("Click to import")
          : node.external_ips?.length
            ? node.external_ips[0]
            : node.link_listener?.listen_addr || t("outbound");
        patchText(card.querySelector("[data-n-ip]"), ipMeta);
        patchText(
          card.querySelector("[data-n-state]"),
          isGhost ? (live?.online ? t("ONLINE") : t("OFFLINE")) : live ? (live.online ? t("ONLINE") : t("OFFLINE")) : t("DRAFT")
        );

        if (card.offsetHeight > 0) state.nodeHeights[tag] = card.offsetHeight;
      },
    });
  }

  /* ==================== NON-DESTRUCTIVE MINIMAP ==================== */

  function syncMinimap() {
    const edgesG = el("topo-mm-edges");
    const nodesG = el("topo-mm-nodes");
    if (!edgesG || !nodesG) return;
    const tags = getAllVisibleTags();
    if (!tags.length) {
      edgesG.textContent = "";
      nodesG.textContent = "";
      state.mmTransform = null;
      patchClass(el("topo-mm-vp"), "hidden", true);
      return;
    }

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const tag of tags) {
      const r = nodeRect(tag);
      minX = Math.min(minX, r.x);
      minY = Math.min(minY, r.y);
      maxX = Math.max(maxX, r.x + r.w);
      maxY = Math.max(maxY, r.y + r.h);
    }
    const pad = 60;
    const w = Math.max(300, maxX - minX + pad * 2);
    const h = Math.max(200, maxY - minY + pad * 2);
    const ox = minX - pad;
    const oy = minY - pad;
    const sc = Math.min(MM_W / w, MM_H / h);
    state.mmTransform = { ox, oy, sc };

    const mx = (x) => ((x - ox) * sc).toFixed(1);
    const my = (y) => ((y - oy) * sc).toFixed(1);
    const tc = themeColors();
    const nodes = store.spec.nodes || {};

    const validLinks = (store.spec.links || []).filter((l) => nodes[l.from] && nodes[l.to]);
    const edgesHtml = validLinks
      .map((l) => {
        const a = nodeRect(l.from);
        const b = nodeRect(l.to);
        return `<line x1="${mx(a.x + a.w / 2)}" y1="${my(a.y + a.h / 2)}" x2="${mx(b.x + b.w / 2)}" y2="${my(b.y + b.h / 2)}" stroke="${l.mode === "tunnel" ? tc.ok : tc.accent}" stroke-width="1" opacity="0.65" />`;
      })
      .join("");
    const nodesHtml = tags
      .map((tag) => {
        const r = nodeRect(tag);
        const sel = (state.selected?.type === "node" || state.selected?.type === "ghost") && state.selected.tag === tag;
        const isGhost = !nodes[tag];
        return `<rect x="${mx(r.x)}" y="${my(r.y)}" width="${Math.max(4, r.w * sc).toFixed(1)}" height="${Math.max(3, r.h * sc).toFixed(1)}" rx="1.5" fill="${sel ? tc.warn : isGhost ? tc.muted : tc.accent}" opacity="${isGhost ? "0.65" : "1"}" />`;
      })
      .join("");

    patchHtml(edgesG, edgesHtml, { guardFocus: false });
    patchHtml(nodesG, nodesHtml, { guardFocus: false });
    updateMinimapViewportRect();
  }

  function updateMinimapViewportRect() {
    const vpRect = el("topo-mm-vp");
    const canvas = el("topo-canvas");
    if (!vpRect || !canvas || !state.mmTransform) return;
    const { ox, oy, sc } = state.mmTransform;
    const cw = canvas.clientWidth;
    const ch = canvas.clientHeight;
    if (cw < 20 || ch < 20) return;
    const worldX = -state.view.tx / state.view.scale;
    const worldY = -state.view.ty / state.view.scale;
    const worldW = cw / state.view.scale;
    const worldH = ch / state.view.scale;
    patchAttr(vpRect, "x", ((worldX - ox) * sc).toFixed(1));
    patchAttr(vpRect, "y", ((worldY - oy) * sc).toFixed(1));
    patchAttr(vpRect, "width", Math.max(6, worldW * sc).toFixed(1));
    patchAttr(vpRect, "height", Math.max(6, worldH * sc).toFixed(1));
    patchClass(vpRect, "hidden", false);
  }

  /* ==================== NON-DESTRUCTIVE INSPECTOR ==================== */

  function computeInspectorKey() {
    if (!state.selected) return "empty";
    if (state.selected.type === "ghost") {
      if (store.spec.nodes?.[state.selected.tag]) return `node:${state.selected.tag}`;
      const exists = getUnmanagedLiveNodes().some((ln) => ln.node_tag === state.selected.tag);
      return exists ? `ghost:${state.selected.tag}` : "empty";
    }
    if (state.selected.type === "node") {
      if (!store.spec.nodes?.[state.selected.tag]) return "empty";
      return `node:${state.selected.tag}`;
    }
    const idx = state.selected.index;
    const link = store.spec.links?.[idx];
    if (!link) return "empty";
    return `link:${idx}:${link.mode}:${link.bidirectional !== false}:${(link.endpoints || []).length}:${(link.reverse_endpoints || []).length}`;
  }

  function mountGhostInspector(box, tag) {
    const live = getUnmanagedLiveNodes().find((ln) => ln.node_tag === tag);
    const roles = rolesFromAny(live?.roles);
    const rolesHtml =
      ["ingress", "relay", "egress", "maintainer"]
        .filter((r) => roles[r])
        .map((r) => `<span class="role-chip ${r}">${r}</span>`)
        .join("") || `<span class="muted-sm">${esc(t("no roles"))}</span>`;
    box.innerHTML = `
      <div class="topo-insp-head">
        <div class="topo-insp-head-meta">
          <div class="topo-insp-title-row">
            <div class="inspector-title mono">${esc(tag)}</div>
            <span class="pill warn">${esc(t("UNMANAGED"))}</span>
          </div>
          <div class="tag-list">${rolesHtml}</div>
        </div>
        <button type="button" id="ins-import-host" class="btn sm primary">${esc(t("Add to Draft"))}</button>
      </div>
      <div class="insp-body">
        <p class="muted-sm">${esc(t("This live host is connected to Control but not yet declared in your topology draft. Import it to edit listeners, roles, and mesh links."))}</p>
      </div>
    `;
    el("ins-import-host")?.addEventListener("click", () => importUnmanagedHost(tag));
  }

  function mountEmptyInspector(box) {
    box.innerHTML = `
      <div class="inspector-empty">
        <div class="inspector-empty-title">${esc(t("Mesh Topology"))}</div>
        <p class="muted-sm">${esc(t("Select a host or mesh link on the canvas to inspect its connections. Use Hosts & Services tabs for detailed configuration."))}</p>
        <div class="kpi-grid" style="grid-template-columns:repeat(3,minmax(0,1fr));margin-top:16px;">
          <div class="kpi" style="padding:10px 8px;align-items:center;"><div class="kpi-val" style="font-size:18px;" id="ins-stat-hosts">0</div><div class="kpi-label">${esc(t("Hosts"))}</div></div>
          <div class="kpi" style="padding:10px 8px;align-items:center;"><div class="kpi-val" style="font-size:18px;" id="ins-stat-links">0</div><div class="kpi-label">Links</div></div>
          <div class="kpi" style="padding:10px 8px;align-items:center;"><div class="kpi-val" style="font-size:18px;" id="ins-stat-svcs">0</div><div class="kpi-label">${esc(t("Services"))}</div></div>
        </div>
        <div class="btn-row" style="justify-content:center;margin-top:16px;">
          <button type="button" id="ins-go-hosts" class="btn sm">${esc(t("Configure Host →"))}</button>
          <button type="button" id="ins-go-svcs" class="btn sm primary">${esc(t("Manage Services →"))}</button>
        </div>
      </div>`;
    el("ins-go-hosts")?.addEventListener("click", () => navigate("hosts"));
    el("ins-go-svcs")?.addEventListener("click", () => navigate("services"));
  }

  function patchEmptyInspector() {
    patchText(el("ins-stat-hosts"), String(Object.keys(store.spec.nodes || {}).length));
    patchText(el("ins-stat-links"), String((store.spec.links || []).length));
    patchText(el("ins-stat-svcs"), String(Object.keys(store.spec.services || {}).length));
  }

  function mountNodeInspector(box, tag) {
    box.innerHTML = `
      <div class="topo-insp-head">
        <div class="topo-insp-head-meta">
          <div class="topo-insp-title-row">
            <div class="inspector-title mono" id="ins-node-tag" style="overflow:hidden;text-overflow:ellipsis;">${esc(tag)}</div>
            <span id="ins-node-status" class="pill warn">${esc(t("DRAFT"))}</span>
          </div>
          <div class="tag-list" id="ins-node-roles"></div>
        </div>
        <button type="button" id="ins-edit-host" class="btn sm primary">${esc(t("Configure Host →"))}</button>
      </div>
      <div class="insp-body">
        <div class="inspector-sec">
          <div class="inspector-sec-head"><span>${esc(t("Host Summary"))}</span></div>
          <div class="topo-kv-grid">
            <div class="topo-kv topo-kv-full">
              <span class="topo-kv-lbl">${esc(t("External IPs"))}</span>
              <span class="topo-kv-val" id="ins-node-ips">-</span>
            </div>
            <div class="topo-kv topo-kv-full">
              <span class="topo-kv-lbl">${esc(t("Mesh Listener"))}</span>
              <span class="topo-kv-val">
                <span id="ins-node-listener">-</span>
                <span id="ins-node-listener-scheme" class="topo-scheme-badge hidden">TCP</span>
              </span>
            </div>
          </div>
        </div>

        <div class="inspector-sec">
          <div class="inspector-sec-head">
            <span id="ins-node-links-title"></span>
          </div>
          <div id="ins-node-links" class="diff-list"></div>
        </div>

        <div class="inspector-sec">
          <div class="inspector-sec-head">
            <span id="ins-node-svcs-title"></span>
            <button type="button" id="ins-edit-svcs" class="btn sm ghost">${esc(t("Manage Services →"))}</button>
          </div>
          <div class="tag-list" id="ins-node-svcs"></div>
          <div class="muted-sm" id="ins-node-svcs-hint">${esc(t("Click any service chip to trace its mesh path on the canvas."))}</div>
        </div>
      </div>
    `;

    el("ins-edit-host")?.addEventListener("click", () => {
      if (openHostDrawer) openHostDrawer(tag);
      else navigate("hosts", { editHost: tag });
    });
    el("ins-edit-svcs")?.addEventListener("click", () => navigate("services"));
    el("ins-node-links")?.addEventListener("click", (ev) => {
      const row = ev.target.closest("[data-ins-sel-link]");
      if (!row) return;
      state.selected = { type: "link", index: Number(row.dataset.insSelLink) };
      update("select");
    });
    el("ins-node-svcs")?.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-ins-trace]");
      if (!btn) return;
      const sName = btn.dataset.insTrace;
      state.tracedService = state.tracedService === sName ? "" : sName;
      update("trace");
    });
  }

  function patchNodeInspector(tag) {
    const node = store.spec.nodes?.[tag];
    if (!node) return;
    const live = store.liveNodeMap().get(tag);
    const statusEl = el("ins-node-status");
    if (statusEl) {
      statusEl.className = `pill ${live?.online ? "ok" : live ? "err" : "warn"}`;
      patchText(statusEl, live ? (live.online ? t("Online") : t("Offline")) : t("DRAFT"));
    }

    const rolesHtml =
      ["ingress", "relay", "egress", "maintainer"]
        .filter((r) => node.roles?.[r])
        .map((r) => `<span class="role-chip ${r}">${r}</span>`)
        .join("") || `<span class="muted-sm">${esc(t("No roles"))}</span>`;
    patchHtml(el("ins-node-roles"), rolesHtml, { guardFocus: false });
    patchText(el("ins-node-ips"), (node.external_ips || []).join(", ") || "—");

    const rawListen = node.link_listener?.listen_addr?.trim() || "";
    const parsedListen = rawListen ? splitTransportAddr(rawListen) : null;
    patchText(el("ins-node-listener"), rawListen || t("Outbound Only"));
    const schemeBadge = el("ins-node-listener-scheme");
    if (schemeBadge) {
      patchClass(schemeBadge, "hidden", !parsedListen);
      if (parsedListen) patchText(schemeBadge, parsedListen.scheme.toUpperCase());
    }

    const adjLinks = (store.spec.links || [])
      .map((l, idx) => ({ l, idx }))
      .filter(({ l }) => l.from === tag || l.to === tag);
    patchText(el("ins-node-links-title"), `${t("Connected Mesh Links")} (${adjLinks.length})`);
    reconcileList(el("ins-node-links"), adjLinks, {
      getKey: ({ idx }) => String(idx),
      create: () => {
        const div = document.createElement("div");
        div.className = "topo-link-row";
        div.innerHTML = `
          <div class="topo-link-row-pair" data-lk-pair></div>
          <div class="topo-link-row-meta">
            <span class="pill" data-lk-mode></span>
            <span class="topo-link-chevron">›</span>
          </div>`;
        return div;
      },
      update: (div, { l, idx }) => {
        div.dataset.insSelLink = String(idx);
        const arrow = l.mode === "on-demand" && l.bidirectional !== false ? "↔" : "→";
        patchHtml(
          div.querySelector("[data-lk-pair]"),
          `<span>${esc(l.from)}</span><span class="muted-sm">${arrow}</span><span>${esc(l.to)}</span>`,
          { guardFocus: false }
        );
        const modeEl = div.querySelector("[data-lk-mode]");
        if (modeEl) {
          modeEl.className = `pill ${l.mode === "tunnel" ? "info" : ""}`;
          patchText(modeEl, l.mode);
        }
      },
      emptyHtml: `<div class="muted-sm">${esc(t("No mesh links connected. Use Connect mode or drag the right port to link."))}</div>`,
    });

    const svcs = Object.entries(store.spec.services || {})
      .filter(
        ([, s]) =>
          s.egress?.node === tag || (node.roles?.ingress && resolveServiceTargetIngresses(store.spec, s).includes(tag))
      )
      .map(([n]) => n);
    patchText(el("ins-node-svcs-title"), `${t("Services")} (${svcs.length})`);
    patchClass(el("ins-node-svcs-hint"), "hidden", svcs.length === 0);
    reconcileList(el("ins-node-svcs"), svcs, {
      getKey: (s) => s,
      create: (s) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "topo-svc-chip";
        btn.dataset.insTrace = s;
        btn.textContent = s;
        return btn;
      },
      update: (btn, s) => {
        btn.dataset.insTrace = s;
        patchClass(btn, "active", state.tracedService === s);
        patchText(btn, s);
      },
      emptyHtml: `<span class="muted-sm">${esc(t("None"))}</span>`,
    });
  }

  function renderEpCardsHtml(eps, kind) {
    if (!eps || !eps.length) {
      return `<div class="muted-sm">${
        kind === "fwd"
          ? esc(t("At least one dial endpoint required."))
          : esc(t("Optional: add address for target node to initiate dialing back."))
      }</div>`;
    }
    return eps
      .map((ep, i) => {
        const parsed = splitTransportAddr(ep.address || "");
        const placeholder =
          parsed.scheme === "unix"
            ? "/run/exposure/link.sock"
            : ["ws", "wss", "h2", "h2c"].includes(parsed.scheme)
              ? "host:10802/exposure-tunnel"
              : "host:10802";
        const title = kind === "fwd" ? t("Endpoint") : t("Reverse Endpoint");
        return `
      <div class="topo-ep-card">
        <div class="topo-ep-head">
          <span class="topo-ep-title">
            <span>${esc(title)} #${i + 1}</span>
            <span class="topo-scheme-badge" data-lk-ep-badge="${kind}:${i}">${esc(parsed.scheme.toUpperCase())}</span>
          </span>
          <button type="button" class="btn sm danger icon-only" data-lk-del-ep="${kind}:${i}" aria-label="${esc(t("Remove"))}">×</button>
        </div>
        <label><span>${esc(t("Transport"))}</span>
          <select data-lk-ep-scheme="${kind}:${i}">
            ${LINK_TRANSPORT_SCHEMES.map(([k, lbl]) => `<option value="${k}" ${parsed.scheme === k ? "selected" : ""}>${esc(t(lbl))}</option>`).join("")}
          </select>
        </label>
        <label><span>${esc(t("Endpoint Address"))}</span>
          <input type="text" class="mono" data-lk-ep-addr="${kind}:${i}" value="${esc(parsed.rest)}" placeholder="${esc(placeholder)}" />
        </label>
        <div class="inspector-row">
          <label><span>${esc(t("Priority"))}</span><input type="number" data-lk-ep-prio="${kind}:${i}" value="${ep.priority ?? 10}" /></label>
          <label><span>${esc(t("Weight"))}</span><input type="number" data-lk-ep-wt="${kind}:${i}" value="${ep.weight ?? 100}" /></label>
        </div>
      </div>`;
      })
      .join("");
  }

  function mountLinkInspector(box, idx) {
    const link = store.spec.links?.[idx];
    if (!link) return;
    const maxMbps = link.max_bandwidth_bps ? (link.max_bandwidth_bps / 125000).toFixed(2).replace(/\.?0+$/, "") : "";
    const isOnDemand = link.mode === "on-demand";
    const isBidi = isOnDemand && link.bidirectional !== false;

    box.innerHTML = `
      <div class="topo-insp-head">
        <div class="topo-insp-head-meta">
          <div class="inspector-title">${esc(t("Mesh Link"))}</div>
          <div class="topo-insp-route" id="lk-pair-sub">
            <span class="topo-insp-node-pill">${esc(link.from)}</span>
            <span>${isBidi ? "↔" : "→"}</span>
            <span class="topo-insp-node-pill">${esc(link.to)}</span>
          </div>
        </div>
        <button type="button" id="lk-del" class="btn sm danger">${esc(t("Delete Link"))}</button>
      </div>
      <div class="insp-body">
        <div id="lk-live-health" class="topo-live-strip hidden"></div>

        <div class="inspector-sec">
          <div class="inspector-sec-head"><span>${esc(t("Link Mode"))}</span></div>
          <div class="topo-mode-seg" role="group" aria-label="${esc(t("Link Mode"))}">
            <button type="button" class="topo-mode-btn ${isOnDemand ? "active" : ""}" data-lk-mode-btn="on-demand">${esc(t("On-Demand"))}</button>
            <button type="button" class="topo-mode-btn ${!isOnDemand ? "active" : ""}" data-lk-mode-btn="tunnel">${esc(t("Reverse Tunnel (NAT)"))}</button>
          </div>
        </div>

        <div class="topo-settings-card">
          <div class="inspector-row">
            <label><span>${esc(t("Peer Tag (optional)"))}</span>
              <input id="lk-ptag" type="text" class="mono" value="${esc(link.peer_tag || "")}" placeholder="${esc(link.to)}" />
            </label>
            <label><span>${esc(t("Max Bandwidth (Mbps)"))}</span>
              <input id="lk-max-bw" type="number" min="0" step="0.1" value="${esc(maxMbps)}" placeholder="${esc(t("Unlimited"))}" />
            </label>
          </div>
          ${
            isOnDemand
              ? `<label class="check-inline" style="margin-top:4px;">
                  <input type="checkbox" id="lk-bidi" ${isBidi ? "checked" : ""} />
                  <span>${esc(t("Bidirectional (peer can also initiate dialing back)"))}</span>
                </label>`
              : ""
          }
          ${
            !isBidi
              ? `<label><span>${esc(t("Expected Client IP/CIDR (optional)"))}</span>
                  <input id="lk-exp-ip" type="text" class="mono" value="${esc(link.expected_client_addr || "")}" placeholder="203.0.113.5" />
                </label>
                <div class="btn-row">
                  <button type="button" id="lk-swap" class="btn sm" style="width:100%;">⇄ ${esc(t("Swap Dialer / Target"))}</button>
                </div>`
              : `<div class="muted-sm">${esc(t("Supports tcp, tls, quic, ws, wss, h2c, h2, and unix transports."))}</div>`
          }
        </div>

        <div class="inspector-sec">
          <div class="inspector-sec-head">
            <span id="lk-fwd-head" class="mono" style="font-size:11.5px;">${esc(link.from)} → ${esc(link.to)} · ${esc(t("Endpoints"))} (${(link.endpoints || []).length})</span>
            <button type="button" id="lk-add-fwd" class="btn sm primary">+ ${esc(t("Endpoint"))}</button>
          </div>
          ${renderEpCardsHtml(link.endpoints, "fwd")}
        </div>

        ${
          isBidi
            ? `<div class="inspector-sec">
                <div class="inspector-sec-head">
                  <span id="lk-rev-head" class="mono" style="font-size:11.5px;">${esc(link.to)} → ${esc(link.from)} · ${esc(t("Reverse Endpoints"))} (${(link.reverse_endpoints || []).length})</span>
                  <button type="button" id="lk-add-rev" class="btn sm">+ ${esc(t("Reverse EP"))}</button>
                </div>
                ${renderEpCardsHtml(link.reverse_endpoints, "rev")}
              </div>`
            : ""
        }
      </div>
    `;

    const epListFor = (s, kind) => (kind === "fwd" ? s.links[idx].endpoints : s.links[idx].reverse_endpoints);

    el("lk-del")?.addEventListener("click", () => {
      store.mutate((s) => {
        s.links.splice(idx, 1);
      });
      state.selected = null;
      update("mutate");
    });
    el("lk-swap")?.addEventListener("click", () => {
      store.mutate((s) => {
        const l = s.links[idx];
        if (!l) return;
        [l.from, l.to] = [l.to, l.from];
        if (l.mode === "on-demand") {
          [l.endpoints, l.reverse_endpoints] = [l.reverse_endpoints || [], l.endpoints || []];
        }
      });
      update("mutate");
    });
    el("lk-bidi")?.addEventListener("change", (ev) => {
      store.mutate((s) => {
        if (s.links[idx]) s.links[idx].bidirectional = ev.target.checked;
      });
      update("mutate");
    });
    box.querySelectorAll("[data-lk-mode-btn]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextMode = btn.dataset.lkModeBtn;
        if (store.spec.links?.[idx]?.mode === nextMode) return;
        store.mutate((s) => {
          s.links[idx].mode = nextMode;
          s.links[idx].tunnel_direction = nextMode === "tunnel" ? "outbound" : null;
          s.links[idx].bidirectional = nextMode === "on-demand";
        });
        update("mutate");
      });
    });
    el("lk-ptag")?.addEventListener("input", (ev) => {
      store.mutate((s) => {
        s.links[idx].peer_tag = ev.target.value.trim() || null;
      }, false);
    });
    el("lk-exp-ip")?.addEventListener("input", (ev) => {
      store.mutate((s) => {
        s.links[idx].expected_client_addr = ev.target.value.trim() || null;
      }, false);
    });
    el("lk-max-bw")?.addEventListener("input", (ev) => {
      const mbps = Number(ev.target.value);
      store.mutate((s) => {
        s.links[idx].max_bandwidth_bps =
          ev.target.value.trim() && Number.isFinite(mbps) && mbps > 0 ? Math.round(mbps * 125000) : null;
      }, false);
    });
    el("lk-add-fwd")?.addEventListener("click", () => {
      const cur = store.spec.links?.[idx];
      if (!cur) return;
      const toNode = store.spec.nodes?.[cur.to];
      const targetListen = toNode?.link_listener?.listen_addr || "0.0.0.0:10802";
      const targetIp = toNode?.external_ips?.[0] || `${cur.to}.internal`;
      store.mutate((s) => {
        s.links[idx].endpoints.push({
          address: rewriteListenAddrForDial(targetListen, targetIp),
          priority: 10,
          weight: 100,
        });
      });
      update("mutate");
    });
    el("lk-add-rev")?.addEventListener("click", () => {
      const cur = store.spec.links?.[idx];
      if (!cur) return;
      const fromNode = store.spec.nodes?.[cur.from];
      const srcListen = fromNode?.link_listener?.listen_addr || "0.0.0.0:10802";
      const srcIp = fromNode?.external_ips?.[0] || `${cur.from}.internal`;
      store.mutate((s) => {
        if (!s.links[idx].reverse_endpoints) s.links[idx].reverse_endpoints = [];
        s.links[idx].reverse_endpoints.push({
          address: rewriteListenAddrForDial(srcListen, srcIp),
          priority: 10,
          weight: 100,
        });
      });
      update("mutate");
    });

    box.querySelectorAll("[data-lk-del-ep]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [kind, i] = btn.dataset.lkDelEp.split(":");
        store.mutate((s) => {
          epListFor(s, kind).splice(Number(i), 1);
        });
        update("mutate");
      });
    });
    const syncEpAddr = (kind, i) => {
      const schEl = box.querySelector(`[data-lk-ep-scheme="${kind}:${i}"]`);
      const addrEl = box.querySelector(`[data-lk-ep-addr="${kind}:${i}"]`);
      const badgeEl = box.querySelector(`[data-lk-ep-badge="${kind}:${i}"]`);
      const raw = addrEl?.value.trim() || "";
      // If user pasted a full URI with scheme:// into the address box, extract its scheme automatically.
      const parsed = splitTransportAddr(raw);
      let scheme = schEl?.value || "tcp";
      let rest = raw;
      if (/^[a-z0-9]+:\/\//i.test(raw)) {
        scheme = parsed.scheme;
        rest = parsed.rest;
        if (schEl) schEl.value = scheme;
        if (addrEl) addrEl.value = rest;
      }
      if (badgeEl) patchText(badgeEl, scheme.toUpperCase());
      store.mutate((s) => {
        epListFor(s, kind)[Number(i)].address = joinTransportAddr(scheme, rest);
      }, false);
    };
    box.querySelectorAll("[data-lk-ep-scheme]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const [kind, i] = sel.dataset.lkEpScheme.split(":");
        syncEpAddr(kind, i);
      });
    });
    box.querySelectorAll("[data-lk-ep-addr]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const [kind, i] = inp.dataset.lkEpAddr.split(":");
        syncEpAddr(kind, i);
      });
    });
    box.querySelectorAll("[data-lk-ep-prio]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const [kind, i] = inp.dataset.lkEpPrio.split(":");
        store.mutate((s) => {
          epListFor(s, kind)[Number(i)].priority = parseNum(inp.value, 10, 0);
        }, false);
      });
    });
    box.querySelectorAll("[data-lk-ep-wt]").forEach((inp) => {
      inp.addEventListener("input", () => {
        const [kind, i] = inp.dataset.lkEpWt.split(":");
        store.mutate((s) => {
          epListFor(s, kind)[Number(i)].weight = parseNum(inp.value, 100, 0);
        }, false);
      });
    });
  }

  function patchLinkInspector(idx) {
    const link = store.spec.links?.[idx];
    if (!link) return;
    const isBidi = link.mode === "on-demand" && link.bidirectional !== false;
    patchHtml(
      el("lk-pair-sub"),
      `<span class="topo-insp-node-pill">${esc(link.from)}</span><span>${isBidi ? "↔" : "→"}</span><span class="topo-insp-node-pill">${esc(link.to)}</span>`,
      { guardFocus: false }
    );
    const box = el("topo-inspector");
    if (box) {
      box.querySelectorAll("[data-lk-mode-btn]").forEach((btn) => {
        patchClass(btn, "active", btn.dataset.lkModeBtn === link.mode);
      });
    }
    syncInputValue(el("lk-ptag"), link.peer_tag || "");
    if (!isBidi) {
      syncInputValue(el("lk-exp-ip"), link.expected_client_addr || "");
    }
    const maxMbps = link.max_bandwidth_bps ? (link.max_bandwidth_bps / 125000).toFixed(2).replace(/\.?0+$/, "") : "";
    syncInputValue(el("lk-max-bw"), maxMbps);

    const liveLink = findLiveLinkHealth(link);
    const liveEl = el("lk-live-health");
    if (liveEl) {
      if (liveLink) {
        const dotCls = liveLink.state === "UP" ? "online" : liveLink.state === "DEGRADED" ? "draft" : "offline";
        const rttText = liveLink.rtt_ms != null ? `${liveLink.rtt_ms}ms` : "—";
        const lossText = liveLink.loss_rate != null ? `${(liveLink.loss_rate * 100).toFixed(1)}%` : "0%";
        patchClass(liveEl, "hidden", false);
        patchHtml(
          liveEl,
          `<span class="topo-live-state"><span class="live-dot ${dotCls}"></span><span>${esc(liveLink.state)}${liveLink.degraded_reason ? ` (${esc(liveLink.degraded_reason)})` : ""}</span></span>
           <span>RTT ${esc(rttText)} · Loss ${esc(lossText)} · TX ${(liveLink.tx_bps / 125000).toFixed(2)} Mbps · ${esc(t("Queued"))} ${liveLink.queued_requests || 0}</span>`,
          { guardFocus: false }
        );
      } else {
        patchClass(liveEl, "hidden", true);
      }
    }

    if (!box) return;
    for (const kind of ["fwd", "rev"]) {
      const eps = kind === "fwd" ? link.endpoints || [] : link.reverse_endpoints || [];
      eps.forEach((ep, i) => {
        const parsed = splitTransportAddr(ep.address || "");
        syncInputValue(box.querySelector(`[data-lk-ep-scheme="${kind}:${i}"]`), parsed.scheme);
        syncInputValue(box.querySelector(`[data-lk-ep-addr="${kind}:${i}"]`), parsed.rest);
        patchText(box.querySelector(`[data-lk-ep-badge="${kind}:${i}"]`), parsed.scheme.toUpperCase());
        syncInputValue(box.querySelector(`[data-lk-ep-prio="${kind}:${i}"]`), ep.priority ?? 10);
        syncInputValue(box.querySelector(`[data-lk-ep-wt="${kind}:${i}"]`), ep.weight ?? 100);
      });
    }
  }

  function syncInspector(reason) {
    const box = el("topo-inspector");
    if (!box) return;
    const key = computeInspectorKey();
    if (key === "empty" && state.selected) state.selected = null;
    if (key.startsWith("node:") && state.selected?.type === "ghost") {
      state.selected = { type: "node", tag: state.selected.tag };
    }

    if (box.dataset.inspectorKey !== key || reason === "lang") {
      box.dataset.inspectorKey = key;
      if (key === "empty") mountEmptyInspector(box);
      else if (key.startsWith("ghost:")) mountGhostInspector(box, state.selected.tag);
      else if (key.startsWith("node:")) mountNodeInspector(box, state.selected.tag);
      else if (key.startsWith("link:")) mountLinkInspector(box, state.selected.index);
    }

    if (key === "empty") patchEmptyInspector();
    else if (key.startsWith("node:")) patchNodeInspector(state.selected.tag);
    else if (key.startsWith("link:")) patchLinkInspector(state.selected.index);
  }

  /* ==================== rAF-THROTTLED POINTER HANDLERS ==================== */

  function flushPointerFrame() {
    state.rafId = null;
    const ev = state.pendingPointer;
    state.pendingPointer = null;
    if (!ev) return;

    if (state.dragNode) {
      const pt = screenToWorld(ev.clientX, ev.clientY, state.dragNode.canvasRect);
      const dx = pt.x - state.dragNode.startWorldX;
      const dy = pt.y - state.dragNode.startWorldY;
      if (Math.hypot(dx, dy) > 3) state.dragNode.moved = true;
      let nx = state.dragNode.origX + dx;
      let ny = state.dragNode.origY + dy;
      if (state.snapGrid) {
        nx = Math.round(nx / GRID_STEP) * GRID_STEP;
        ny = Math.round(ny / GRID_STEP) * GRID_STEP;
      }
      const prev = state.positions[state.dragNode.tag];
      if (!prev || prev.x !== nx || prev.y !== ny) {
        state.positions[state.dragNode.tag] = { x: nx, y: ny };
        if (state.dragNode.card) {
          state.dragNode.card.style.left = `${nx}px`;
          state.dragNode.card.style.top = `${ny}px`;
        }
        updateEdgeGeometryForNode(state.dragNode.tag);
        syncMinimap();
      }
    } else if (state.panDrag) {
      const dx = ev.clientX - state.panDrag.startX;
      const dy = ev.clientY - state.panDrag.startY;
      if (Math.hypot(dx, dy) > 3) state.panDrag.moved = true;
      state.view.tx = state.panDrag.origTx + dx;
      state.view.ty = state.panDrag.origTy + dy;
      applyViewportTransform({ skipMinimapFull: true });
    } else if (state.wireDrag) {
      const pt = screenToWorld(ev.clientX, ev.clientY, state.wireDrag.canvasRect);
      state.wireDrag.curX = pt.x;
      state.wireDrag.curY = pt.y;
      syncWirePreview();
    }
  }

  function onWindowMouseMove(ev) {
    if (!state.dragNode && !state.panDrag && !state.wireDrag) return;
    state.pendingPointer = { clientX: ev.clientX, clientY: ev.clientY };
    if (!state.rafId) {
      state.rafId = requestAnimationFrame(flushPointerFrame);
    }
  }

  function onWindowMouseUp(ev) {
    if (state.rafId) {
      cancelAnimationFrame(state.rafId);
      state.rafId = null;
    }
    if (state.pendingPointer) {
      flushPointerFrame();
    }
    if (state.dragNode) {
      if (state.dragNode.moved) {
        savePositions(state.positions);
        state.suppressCanvasClick = true;
        setTimeout(() => {
          state.suppressCanvasClick = false;
        }, 0);
      }
      state.dragNode = null;
    }
    if (state.panDrag) {
      if (state.panDrag.moved) {
        state.suppressCanvasClick = true;
        setTimeout(() => {
          state.suppressCanvasClick = false;
        }, 0);
      }
      state.panDrag = null;
    }
    if (state.wireDrag) {
      const hit = document.elementFromPoint(ev.clientX, ev.clientY)?.closest?.(".topo-node");
      const from = state.wireDrag.fromTag;
      state.wireDrag = null;
      syncWirePreview();
      if (hit?.dataset?.nodeTag && hit.dataset.ghost !== "1" && hit.dataset.nodeTag !== from) {
        createLinkBetween(from, hit.dataset.nodeTag);
      }
    }
  }

  function onWindowKeyDown(ev) {
    if (ev.key === "Escape" && state.connectMode) {
      state.connectMode = false;
      state.connectSource = null;
      patchClass(el("btn-topo-connect"), "primary", false);
      patchClass(el("topo-connect-hint"), "hidden", true);
      syncNodes();
    }
  }

  /* ==================== SHELL & LIFECYCLE ==================== */

  function mount(root) {
    const target = root || el("tab-topology");
    if (!target) return;
    if (!state.mounted) {
      state.mounted = true;
      window.addEventListener("mousemove", onWindowMouseMove);
      window.addEventListener("mouseup", onWindowMouseUp);
      window.addEventListener("keydown", onWindowKeyDown);
    }

    createViewShell(target, {
      key: "topology",
      html: `
        <div class="topo-workspace">
          <div class="topo-panel">
            <div class="topo-toolbar">
              <div class="btn-row">
                <button type="button" id="btn-topo-connect" class="btn sm">${esc(t("Connect"))}</button>
                <button type="button" id="btn-topo-auto-layout" class="btn sm">${esc(t("Auto Layout"))}</button>
                <div class="toolbar-sep"></div>
                <select id="topo-trace-select" class="select-sm" title="${esc(t("Highlight service mesh path"))}">
                  <option value="">${esc(t("Trace Service: Off"))}</option>
                </select>
              </div>
              <div class="btn-row">
                <span class="muted-sm">${esc(t("Drag right port to link · Click node or edge to inspect"))}</span>
              </div>
            </div>

            <div id="topo-canvas" class="topo-canvas">
              <div id="topo-viewport" class="topo-viewport">
                <!-- No viewBox on purpose: this SVG is stretched over the viewport (inset:0) and its
                     edge coordinates are the same CSS-pixel space as the absolutely positioned node
                     cards. A viewBox here would rescale that space and squash every edge into a few
                     pixels at the canvas centre. -->
                <svg id="topo-svg" class="topo-svg">
                  <defs>
                    <marker id="arrow-ondemand" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--accent)"></path>
                    </marker>
                    <marker id="arrow-tunnel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--ok)"></path>
                    </marker>
                    <marker id="arrow-selected" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--warn)"></path>
                    </marker>
                    <marker id="arrow-danger" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" style="fill:var(--danger)"></path>
                    </marker>
                  </defs>
                  <g id="topo-edges-group"></g>
                  <line id="topo-wire-preview" class="topo-wire-preview hidden"></line>
                </svg>
                <div id="topo-nodes-layer" class="topo-nodes-layer"></div>
              </div>

              <div class="topo-float-bar">
                <button type="button" id="btn-zoom-out" class="btn sm icon-only" aria-label="Zoom out">−</button>
                <span id="topo-zoom-label" class="zoom-lbl">100%</span>
                <button type="button" id="btn-zoom-in" class="btn sm icon-only" aria-label="Zoom in">+</button>
                <button type="button" id="btn-zoom-fit" class="btn sm">${esc(t("Fit"))}</button>
                <button type="button" id="btn-toggle-grid" class="btn sm accent-outline">${esc(t("Grid"))}</button>
                <button type="button" id="btn-toggle-live" class="btn sm accent-outline">${esc(t("Live"))}</button>
              </div>
              <div id="topo-minimap" class="topo-minimap">
                <svg id="topo-minimap-svg" width="${MM_W}" height="${MM_H}" viewBox="0 0 ${MM_W} ${MM_H}">
                  <g id="topo-mm-edges"></g>
                  <g id="topo-mm-nodes"></g>
                  <rect id="topo-mm-vp" fill="none" stroke="var(--accent-hi)" stroke-width="1" stroke-dasharray="2 2" opacity="0.75" class="hidden"></rect>
                </svg>
              </div>
              <div id="topo-connect-hint" class="topo-hint hidden">${esc(t("Click source host, then click target host to create a mesh link (Esc to cancel)"))}</div>
            </div>
          </div>

          <aside id="topo-inspector" class="topo-inspector"></aside>
        </div>
      `,
      onMount: () => {
        state.edgePool.clear();
        el("btn-topo-connect")?.addEventListener("click", () => {
          state.connectMode = !state.connectMode;
          state.connectSource = null;
          patchClass(el("btn-topo-connect"), "primary", state.connectMode);
          patchClass(el("topo-connect-hint"), "hidden", !state.connectMode);
          syncNodes();
        });
        el("btn-topo-auto-layout")?.addEventListener("click", autoLayout);
        el("topo-trace-select")?.addEventListener("change", (ev) => {
          state.tracedService = ev.target.value;
          update("trace");
        });

        const zoomBy = (factor) => {
          const canvas = el("topo-canvas");
          const rect = canvas?.getBoundingClientRect();
          const cx = rect ? rect.width / 2 : 0;
          const cy = rect ? rect.height / 2 : 0;
          const nextScale = Math.max(0.35, Math.min(2.0, state.view.scale * factor));
          const ratio = nextScale / state.view.scale;
          if (rect) {
            state.view.tx = cx - (cx - state.view.tx) * ratio;
            state.view.ty = cy - (cy - state.view.ty) * ratio;
          }
          state.view.scale = nextScale;
          applyViewportTransform({ skipMinimapFull: true });
        };
        el("btn-zoom-in")?.addEventListener("click", () => zoomBy(1.15));
        el("btn-zoom-out")?.addEventListener("click", () => zoomBy(1 / 1.15));
        el("btn-zoom-fit")?.addEventListener("click", fitToView);
        el("btn-toggle-grid")?.addEventListener("click", () => {
          state.snapGrid = !state.snapGrid;
          patchClass(el("btn-toggle-grid"), "accent-outline", state.snapGrid);
        });
        el("btn-toggle-live")?.addEventListener("click", () => {
          state.showLiveOverlay = !state.showLiveOverlay;
          patchClass(el("btn-toggle-live"), "accent-outline", state.showLiveOverlay);
          syncEdges();
        });

        el("topo-minimap")?.addEventListener("mousedown", (ev) => {
          ev.stopPropagation();
          if (ev.button !== 0 || !state.mmTransform) return;
          const mm = el("topo-minimap");
          const canvas = el("topo-canvas");
          if (!mm || !canvas) return;
          const mmRect = mm.getBoundingClientRect();
          const cRect = canvas.getBoundingClientRect();
          const { ox, oy, sc } = state.mmTransform;
          const worldX = ox + (ev.clientX - mmRect.left) / sc;
          const worldY = oy + (ev.clientY - mmRect.top) / sc;
          state.view.tx = cRect.width / 2 - worldX * state.view.scale;
          state.view.ty = cRect.height / 2 - worldY * state.view.scale;
          applyViewportTransform({ skipMinimapFull: true });
        });

        const canvas = el("topo-canvas");
        canvas?.addEventListener("mousedown", (ev) => {
          if (
            ev.button !== 0 ||
            ev.target.closest(".topo-node") ||
            ev.target.closest(".topo-float-bar") ||
            ev.target.closest(".topo-minimap") ||
            ev.target.closest(".topo-hint") ||
            ev.target.closest(".topo-edge-pill")
          ) {
            return;
          }
          state.panDrag = {
            startX: ev.clientX,
            startY: ev.clientY,
            origTx: state.view.tx,
            origTy: state.view.ty,
            moved: false,
          };
        });
        canvas?.addEventListener("click", () => {
          if (state.suppressCanvasClick) {
            state.suppressCanvasClick = false;
            return;
          }
          if (state.connectMode) return;
          if (state.selected) {
            state.selected = null;
            update("select");
          }
        });
        canvas?.addEventListener(
          "wheel",
          (ev) => {
            ev.preventDefault();
            const rect = canvas.getBoundingClientRect();
            const mx = ev.clientX - rect.left;
            const my = ev.clientY - rect.top;
            const factor = ev.deltaY < 0 ? 1.1 : 0.9;
            const nextScale = Math.max(0.35, Math.min(2.0, state.view.scale * factor));
            const ratio = nextScale / state.view.scale;
            state.view.tx = mx - (mx - state.view.tx) * ratio;
            state.view.ty = my - (my - state.view.ty) * ratio;
            state.view.scale = nextScale;
            applyViewportTransform({ skipMinimapFull: true });
          },
          { passive: false }
        );
      },
    });
  }

  function update(reason = "update") {
    mount();
    if (reason === "live" && (state.dragNode || state.panDrag || state.wireDrag)) return;
    if (reason === "lang") updateToolbarLabels();
    syncTracerDropdown();
    syncNodes();
    syncEdges();
    syncInspector(reason);
    applyViewportTransform();
  }

  async function refresh(opts = {}) {
    mount();
    if (!store.loaded || !opts.background) await store.loadTopology(false);
    if (!(store.liveNodes || []).length || opts.background || !opts.skipLiveFetch) {
      try {
        const nd = await api("/api/nodes");
        store.latestRevision = nd.latest_revision || "";
        store.updateLiveData({
          liveNodes: nd.nodes || [],
          liveLinks: nd.links || [],
        });
      } catch {
        /* topology still renders the saved draft without live state */
      }
    }
    if (opts.traceService != null) state.tracedService = opts.traceService;
    update(opts.background ? "live" : "refresh");
    if (opts.focusNode) {
      focusNode(opts.focusNode);
    } else if (!opts.skipFit && !state.hasFittedOnce) {
      state.hasFittedOnce = true;
      requestAnimationFrame(() => fitToView());
    }
  }

  function unmount() {
    if (state.rafId) {
      cancelAnimationFrame(state.rafId);
      state.rafId = null;
    }
    state.pendingPointer = null;
    state.dragNode = null;
    state.panDrag = null;
    state.wireDrag = null;
    if (state.mounted) {
      state.mounted = false;
      window.removeEventListener("mousemove", onWindowMouseMove);
      window.removeEventListener("mouseup", onWindowMouseUp);
      window.removeEventListener("keydown", onWindowKeyDown);
    }
  }

  return {
    nonDestructive: true,
    mount,
    update,
    refresh,
    render: () => update("render"),
    unmount,
    focusNode,
  };
}
