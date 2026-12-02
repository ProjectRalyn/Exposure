// Reusable Non-Destructive DOM, Focus-Guard, Drawer, Modal, Slider & UI Primitives
import { t } from "./i18n.js";

export const el = (id) => document.getElementById(id);

export function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function parseNum(raw, fallback, min = -Infinity, max = Infinity) {
  if (raw === "" || raw == null) return fallback;
  const n = Number(raw);
  if (Number.isNaN(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

export function shellQuote(v) {
  return `'${String(v ?? "").replace(/'/g, `'\\''`)}'`;
}

export function generateRandomSecretHex(bytes = 32) {
  const buf = new Uint8Array(bytes);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < bytes; i++) buf[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function debounce(fn, wait = 180) {
  let timer = null;
  const debounced = (...args) => {
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      fn(...args);
    }, wait);
  };
  debounced.cancel = () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  };
  return debounced;
}

/* ==================== FOCUS & IME COMPOSITION GUARD ==================== */

let imeComposing = false;
if (typeof document !== "undefined") {
  document.addEventListener("compositionstart", () => { imeComposing = true; }, true);
  document.addEventListener("compositionend", () => { imeComposing = false; }, true);
}

function isEditableElement(node) {
  if (!node || node.nodeType !== 1) return false;
  const tag = node.tagName;
  if (tag === "TEXTAREA" || tag === "SELECT") return true;
  if (tag === "INPUT") {
    const type = (node.type || "text").toLowerCase();
    return type !== "button" && type !== "submit" && type !== "reset";
  }
  return Boolean(node.isContentEditable);
}

export function hasOpenOverlay() {
  const modalOpen = el("modal-backdrop") && !el("modal-backdrop").classList.contains("hidden");
  const drawerOpen = el("drawer-backdrop") && !el("drawer-backdrop").classList.contains("hidden");
  return Boolean(modalOpen || drawerOpen);
}

/**
 * Returns true if the user is actively typing/editing inside `scope` (default: document)
 * or composing IME input.
 */
export function isUserEditing(scope = null) {
  if (imeComposing) return true;
  const active = document.activeElement;
  if (!isEditableElement(active)) return false;
  if (scope && !scope.contains(active)) return false;
  return true;
}

/** Returns true if `container` currently holds keyboard focus inside an editable control. */
export function containsActiveFocus(container) {
  if (!container) return false;
  const active = document.activeElement;
  if (!active || active === document.body) return false;
  return container.contains(active) && isEditableElement(active);
}

/**
 * Safety net for structural re-renders (e.g. undo/redo/lang switch):
 * captures focused element id + caret selection and restores them if not composing IME.
 */
export function preserveFocusDuring(fn) {
  if (imeComposing) return fn();
  const active = document.activeElement;
  const id = active?.id || null;
  const canSelect = active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA");
  let selStart = null;
  let selEnd = null;
  if (canSelect) {
    try {
      selStart = active.selectionStart;
      selEnd = active.selectionEnd;
    } catch {}
  }
  const result = fn();
  if (id) {
    const next = document.getElementById(id);
    if (next && next !== document.activeElement) {
      next.focus({ preventScroll: true });
      if (canSelect && selStart != null && selEnd != null) {
        try {
          next.setSelectionRange(selStart, selEnd);
        } catch {}
      }
    }
  }
  return result;
}

/* ==================== NON-DESTRUCTIVE DOM PATCHING ==================== */

export function patchText(node, text) {
  if (!node) return false;
  const str = String(text ?? "");
  if (node.textContent !== str) {
    node.textContent = str;
    return true;
  }
  return false;
}

export function patchAttr(node, name, value) {
  if (!node) return false;
  if (value === null || value === undefined || value === false) {
    if (node.hasAttribute(name)) {
      node.removeAttribute(name);
      return true;
    }
    return false;
  }
  const str = value === true ? "" : String(value);
  if (node.getAttribute(name) !== str) {
    node.setAttribute(name, str);
    return true;
  }
  return false;
}

export function patchClass(node, className, active) {
  if (!node) return;
  node.classList.toggle(className, Boolean(active));
}

/**
 * Updates `node.innerHTML` only when content actually changed and (by default)
 * never while the user has active editable focus inside `node`.
 */
export function patchHtml(node, html, { force = false, guardFocus = true } = {}) {
  if (!node) return false;
  if (!force && guardFocus && containsActiveFocus(node)) return false;
  const next = String(html ?? "");
  if (!force && node._lastPatchedHtml === next) return false;
  node._lastPatchedHtml = next;
  node.innerHTML = next;
  return true;
}

/**
 * Sync a form input's value/checked state from model ONLY when the user is not
 * actively focused on that control.
 */
export function syncInputValue(inputEl, value) {
  if (!inputEl) return false;
  if (document.activeElement === inputEl || imeComposing) return false;
  if (inputEl.type === "checkbox" || inputEl.type === "radio") {
    const next = Boolean(value);
    if (inputEl.checked !== next) {
      inputEl.checked = next;
      return true;
    }
    return false;
  }
  const next = value == null ? "" : String(value);
  if (inputEl.value !== next) {
    inputEl.value = next;
    return true;
  }
  return false;
}

/**
 * Mounts a structural shell inside `root` ONCE per `key` (e.g. view or sub-tab key).
 * Subsequent calls with the same `key` are no-ops, preserving all inputs, focus,
 * scroll positions, and event listeners.
 */
export function createViewShell(root, { key, html, onMount }) {
  if (!root) return false;
  const k = String(key ?? "default");
  if (root.dataset.shellKey === k) return false;
  root.dataset.shellKey = k;
  root.innerHTML = html;
  if (typeof onMount === "function") onMount(root);
  return true;
}

/**
 * Keyed DOM list reconciliation for <tbody> rows, card grids, or lists.
 * Reuses existing DOM nodes by `getKey(item)`, updates them in place via `update(el, item, idx)`,
 * preserves scroll position and sibling focus, and removes stale nodes.
 */
export function reconcileList(container, items, { getKey, create, update, emptyHtml = "" }) {
  if (!container) return;
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) {
    if (emptyHtml) {
      if (container.dataset.emptyState !== "1" || container._lastEmptyHtml !== emptyHtml) {
        container.innerHTML = emptyHtml;
        container.dataset.emptyState = "1";
        container._lastEmptyHtml = emptyHtml;
      }
    } else if (container.childNodes.length > 0) {
      container.innerHTML = "";
      container.dataset.emptyState = "1";
    }
    return;
  }

  if (container.dataset.emptyState === "1") {
    container.innerHTML = "";
    delete container.dataset.emptyState;
  }

  const existing = new Map();
  for (const child of Array.from(container.children)) {
    const k = child.dataset?.key;
    if (k !== undefined) existing.set(k, child);
  }

  const keepKeys = new Set();
  const orderedNodes = [];
  list.forEach((item, idx) => {
    const key = String(getKey(item, idx));
    keepKeys.add(key);
    let node = existing.get(key);
    if (!node) {
      node = create(item, idx);
      node.dataset.key = key;
    }
    if (typeof update === "function") update(node, item, idx);
    orderedNodes.push(node);
  });

  // Remove stale nodes
  for (const child of Array.from(container.children)) {
    const k = child.dataset?.key;
    if (k === undefined || !keepKeys.has(k)) {
      child.remove();
    }
  }

  // Reorder minimally without touching already-ordered focused nodes
  let cursor = container.firstElementChild;
  for (const node of orderedNodes) {
    if (node === cursor) {
      cursor = cursor.nextElementSibling;
    } else {
      container.insertBefore(node, cursor);
    }
  }
}

/* ==================== COMMON UI SNIPPETS ==================== */

export function renderEmptyState({ title, description = "", actionHtml = "" }) {
  return `
    <div class="empty-state">
      <div class="empty-state-title">${esc(title)}</div>
      ${description ? `<p class="empty-state-desc">${esc(description)}</p>` : ""}
      ${actionHtml ? `<div class="empty-state-actions">${actionHtml}</div>` : ""}
    </div>`;
}

export function renderKpiCard({ id = "", label, value = "0", sub = "", tone = "" }) {
  const idAttr = id ? ` id="${esc(id)}"` : "";
  const valId = id ? ` id="${esc(id)}-val"` : "";
  const subId = id ? ` id="${esc(id)}-sub"` : "";
  return `
    <div class="kpi ${tone ? `tone-${esc(tone)}` : ""}"${idAttr}>
      <div class="kpi-label">${esc(label)}</div>
      <div class="kpi-val"${valId}>${esc(value)}</div>
      ${sub ? `<div class="kpi-sub"${subId}>${esc(sub)}</div>` : `<div class="kpi-sub"${subId}></div>`}
    </div>`;
}

/* ==================== CLIPBOARD & TOAST ==================== */

export async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(t("Copied to clipboard"));
    return true;
  } catch {
    showToast("Clipboard unavailable", true);
    return false;
  }
}

export function showToast(msg, isError = false) {
  const stack = el("toast-stack");
  if (!stack) return;
  const item = document.createElement("div");
  const err = isError === true || isError === "error";
  item.className = `toast-item ${err ? "error" : ""}`;
  item.textContent = msg;
  stack.appendChild(item);
  setTimeout(() => {
    item.classList.add("leaving");
    setTimeout(() => item.remove(), 220);
  }, 4000);
}

/* ==================== MODAL ==================== */

export function openModal({ title, bodyHtml, actions = [] }) {
  el("modal-title").textContent = title;
  el("modal-body").innerHTML = bodyHtml;
  const foot = el("modal-footer");
  foot.innerHTML = "";
  for (const act of actions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn ${act.cls || ""}`;
    btn.textContent = act.label;
    btn.addEventListener("click", () => {
      if (act.onClick) act.onClick();
      if (act.close !== false) closeModal();
    });
    foot.appendChild(btn);
  }
  el("modal-backdrop").classList.remove("hidden");
}

export function closeModal() {
  el("modal-backdrop")?.classList.add("hidden");
}

/* ==================== SLIDE-OVER DRAWER ==================== */

let drawerOnClose = null;

export function openDrawer({ title, subtitle = "", bodyHtml = "", footerHtml = "", wide = false, onClose = null }) {
  const backdrop = el("drawer-backdrop");
  const panel = el("drawer-panel");
  if (!backdrop || !panel) return;
  drawerOnClose = onClose;
  panel.classList.toggle("wide", Boolean(wide));
  el("drawer-title").textContent = title;
  const subEl = el("drawer-subtitle");
  if (subEl) {
    subEl.textContent = subtitle;
    subEl.classList.toggle("hidden", !subtitle);
  }
  el("drawer-body").innerHTML = bodyHtml;
  const foot = el("drawer-footer");
  if (foot) {
    foot.innerHTML = footerHtml;
    foot.classList.toggle("hidden", !footerHtml);
  }
  backdrop.classList.remove("hidden");
  return {
    body: el("drawer-body"),
    footer: foot,
    close: closeDrawer,
  };
}

export function closeDrawer() {
  const backdrop = el("drawer-backdrop");
  if (backdrop) backdrop.classList.add("hidden");
  const cb = drawerOnClose;
  drawerOnClose = null;
  if (cb) cb();
}

export function initOverlayControls() {
  el("btn-modal-close")?.addEventListener("click", closeModal);
  el("modal-backdrop")?.addEventListener("click", (ev) => {
    if (ev.target === el("modal-backdrop")) closeModal();
  });
  el("btn-drawer-close")?.addEventListener("click", closeDrawer);
  el("drawer-backdrop")?.addEventListener("click", (ev) => {
    if (ev.target === el("drawer-backdrop")) closeDrawer();
  });
  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (!el("modal-backdrop")?.classList.contains("hidden")) {
        closeModal();
      } else if (!el("drawer-backdrop")?.classList.contains("hidden")) {
        closeDrawer();
      }
    }
  });
}

/* ==================== TRI-STATE & BINARY SLIDERS ==================== */

export function renderTriSlider({ attrName, attrVal, label, sub = "", val = null, inherited = false }) {
  const cur = val === true ? "on" : val === false ? "off" : "default";
  const inhText = inherited ? t("On") : t("Off");
  const defText = `${t("Default")} (${inhText})`;
  return `
    <div class="tri-row">
      <div class="tri-label-wrap">
        <span class="tri-label">${esc(label)}</span>
        ${sub ? `<span class="tri-sub">${esc(sub)}</span>` : ""}
      </div>
      <div class="tri-slider" role="radiogroup" aria-label="${esc(label)}" ${attrName}="${esc(attrVal)}">
        <button type="button" class="tri-opt ${cur === "default" ? "active" : ""}" data-tri-val="default">${esc(defText)}</button>
        <button type="button" class="tri-opt ${cur === "off" ? "active" : ""}" data-tri-val="off">${esc(t("Off"))}</button>
        <button type="button" class="tri-opt ${cur === "on" ? "active" : ""}" data-tri-val="on">${esc(t("On"))}</button>
      </div>
    </div>`;
}

export function renderBinSlider({ attrName, attrVal, label, sub = "", val = false }) {
  const on = Boolean(val);
  return `
    <div class="tri-row">
      <div class="tri-label-wrap">
        <span class="tri-label">${esc(label)}</span>
        ${sub ? `<span class="tri-sub">${esc(sub)}</span>` : ""}
      </div>
      <div class="bin-slider" role="radiogroup" aria-label="${esc(label)}" ${attrName}="${esc(attrVal)}">
        <button type="button" class="bin-opt ${!on ? "active" : ""}" data-bin-val="off">${esc(t("Off"))}</button>
        <button type="button" class="bin-opt ${on ? "active" : ""}" data-bin-val="on">${esc(t("On"))}</button>
      </div>
    </div>`;
}

export function wireTriSliders(root, attrName, onChange) {
  root.querySelectorAll(`.tri-slider[${attrName}]`).forEach((group) => {
    const key = group.getAttribute(attrName);
    group.querySelectorAll(".tri-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const raw = btn.dataset.triVal;
        const next = raw === "on" ? true : raw === "off" ? false : null;
        group.querySelectorAll(".tri-opt").forEach((b) => b.classList.toggle("active", b === btn));
        onChange(key, next);
      });
    });
  });
}

export function wireBinSliders(root, attrName, onChange) {
  root.querySelectorAll(`.bin-slider[${attrName}]`).forEach((group) => {
    const key = group.getAttribute(attrName);
    group.querySelectorAll(".bin-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = btn.dataset.binVal === "on";
        group.querySelectorAll(".bin-opt").forEach((b) => b.classList.toggle("active", b === btn));
        onChange(key, next);
      });
    });
  });
}
