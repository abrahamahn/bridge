// Pure per-app session list ordering and visibility helpers for Bridge Control Center.

const ORDER_KEY_PREFIX = 'bridge_session_order_';
const HIDDEN_KEY_PREFIX = 'bridge_session_hidden_';

function normalizeApp(app) {
  return app === 'aside' ? 'aside' : 'antigravity';
}

function dedupeStrings(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function readJsonArray(key, storage) {
  if (!storage || typeof storage.getItem !== 'function') return [];
  try {
    const raw = storage.getItem(key);
    if (!raw) return [];
    return dedupeStrings(JSON.parse(raw));
  } catch {
    return [];
  }
}

function writeJsonArray(key, values, storage) {
  const clean = dedupeStrings(values);
  if (storage && typeof storage.setItem === 'function') {
    try {
      storage.setItem(key, JSON.stringify(clean));
    } catch {
      // Ignore quota / private-mode storage errors
    }
  }
  return clean;
}

export function loadSessionOrder(app, storage = globalThis.localStorage) {
  return readJsonArray(`${ORDER_KEY_PREFIX}${normalizeApp(app)}`, storage);
}

export function saveSessionOrder(app, ids, storage = globalThis.localStorage) {
  return writeJsonArray(`${ORDER_KEY_PREFIX}${normalizeApp(app)}`, ids, storage);
}

export function loadHiddenSessions(app, storage = globalThis.localStorage) {
  return readJsonArray(`${HIDDEN_KEY_PREFIX}${normalizeApp(app)}`, storage);
}

export function saveHiddenSessions(app, ids, storage = globalThis.localStorage) {
  return writeJsonArray(`${HIDDEN_KEY_PREFIX}${normalizeApp(app)}`, ids, storage);
}

export function mergeKnownOrder(currentLiveIds, savedOrder = []) {
  const saved = dedupeStrings(savedOrder);
  const live = dedupeStrings(currentLiveIds);
  const seen = new Set(saved);
  const out = [...saved];
  for (const id of live) {
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * Applies saved order and hidden set to live session items (`{ id, ... }`).
 * Items in `savedOrder` appear first in saved order, followed by newly discovered
 * items in their live order. Splits into `{ ordered, visible, hidden }`.
 */
export function partitionAndOrderSessions(items, savedOrder = [], hiddenIds = []) {
  const safeItems = Array.isArray(items) ? items : [];
  const order = dedupeStrings(savedOrder);
  const hiddenSet = new Set(dedupeStrings(hiddenIds));

  const byId = new Map();
  for (const item of safeItems) {
    if (item && typeof item.id === 'string' && !byId.has(item.id)) {
      byId.set(item.id, item);
    }
  }

  const ordered = [];
  const placed = new Set();
  for (const id of order) {
    const found = byId.get(id);
    if (found) {
      ordered.push(found);
      placed.add(id);
    }
  }
  for (const item of safeItems) {
    if (item && typeof item.id === 'string' && !placed.has(item.id)) {
      ordered.push(item);
      placed.add(item.id);
    }
  }

  const visible = [];
  const hidden = [];
  for (const item of ordered) {
    if (hiddenSet.has(item.id)) {
      hidden.push(item);
    } else {
      visible.push(item);
    }
  }

  return { ordered, visible, hidden };
}

/**
 * Moves `draggedId` before or after `targetId` (or to the end when `targetId` is null/empty).
 * Preserves relative positions of offline/hidden IDs from `savedOrder`.
 */
export function reorderSessionIds(
  currentLiveIds,
  savedOrder,
  draggedId,
  targetId,
  position = 'before',
) {
  const combined = mergeKnownOrder(currentLiveIds, savedOrder);
  if (typeof draggedId !== 'string' || !draggedId || draggedId === targetId) {
    return combined;
  }
  if (!combined.includes(draggedId)) {
    return combined;
  }

  const withoutDragged = combined.filter((id) => id !== draggedId);
  if (typeof targetId !== 'string' || !targetId) {
    withoutDragged.push(draggedId);
    return withoutDragged;
  }
  const targetIdx = withoutDragged.indexOf(targetId);
  if (targetIdx === -1) {
    withoutDragged.push(draggedId);
    return withoutDragged;
  }
  const insertAt = position === 'after' ? targetIdx + 1 : targetIdx;
  withoutDragged.splice(insertAt, 0, draggedId);
  return withoutDragged;
}

/**
 * Moves `sessionId` one slot up (`delta < 0`) or down (`delta > 0`) among `visibleIds`.
 */
export function nudgeSessionId(visibleIds, currentLiveIds, savedOrder, sessionId, delta) {
  const vis = dedupeStrings(visibleIds);
  const idx = vis.indexOf(sessionId);
  if (idx === -1) return mergeKnownOrder(currentLiveIds, savedOrder);
  const nextIdx = idx + (delta < 0 ? -1 : 1);
  if (nextIdx < 0 || nextIdx >= vis.length) {
    return mergeKnownOrder(currentLiveIds, savedOrder);
  }
  return reorderSessionIds(
    currentLiveIds,
    savedOrder,
    sessionId,
    vis[nextIdx],
    delta < 0 ? 'before' : 'after',
  );
}

export function addHiddenSessionId(hiddenIds, sessionId) {
  if (typeof sessionId !== 'string' || !sessionId.trim()) {
    return dedupeStrings(hiddenIds);
  }
  return dedupeStrings([...(Array.isArray(hiddenIds) ? hiddenIds : []), sessionId]);
}

export function removeHiddenSessionId(hiddenIds, sessionId) {
  return dedupeStrings(hiddenIds).filter((id) => id !== sessionId);
}
