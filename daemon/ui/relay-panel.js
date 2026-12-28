// Unified Relay Workspace inside Bridge Core Control Center
// Covers Monitor (Summary/Brief/Full + /commands), Bindings (same-app + pointer drag-reorder + hide/unhide, zero raw IDs),
// and Mobile Verification (6 presets: GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook, Instagram).

import { renderSafeMarkdown } from '/markdown.js';
import {
  addHiddenSessionId,
  loadHiddenSessions,
  loadSessionOrder,
  nudgeSessionId,
  partitionAndOrderSessions,
  removeHiddenSessionId,
  reorderSessionIds,
  saveHiddenSessions,
  saveSessionOrder,
} from '/session-list-prefs.js';

const VIEW_MODE_PREFIX = 'bridge_view_mode_';

const GRIP_ICON_SVG = `<svg width="10" height="14" viewBox="0 0 10 14" fill="currentColor" aria-hidden="true"><circle cx="3" cy="3" r="1.15"/><circle cx="7" cy="3" r="1.15"/><circle cx="3" cy="7" r="1.15"/><circle cx="7" cy="7" r="1.15"/><circle cx="3" cy="11" r="1.15"/><circle cx="7" cy="11" r="1.15"/></svg>`;
const HIDE_ICON_SVG = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;

const FEATURED_VERIFIER_KEYS = [
  'github_mobile',
  'google_prompt',
  'apple_verify',
  'google_authenticator',
  'facebook_verify',
  'instagram_verify',
];

function getChannelViewMode(bindingId) {
  const scope = bindingId || 'all';
  const saved = localStorage.getItem(`${VIEW_MODE_PREFIX}${scope}`);
  if (saved === 'summary' || saved === 'brief' || saved === 'full') return saved;
  return scope === 'all' ? 'summary' : 'brief';
}

function setChannelViewMode(bindingId, mode) {
  const scope = bindingId || 'all';
  const valid = mode === 'full' || mode === 'brief' || mode === 'summary' ? mode : 'brief';
  localStorage.setItem(`${VIEW_MODE_PREFIX}${scope}`, valid);
}

function formatTime(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return '';
  }
}

function appShortLabel(app) {
  return app === 'aside' ? 'Aside' : 'Antigravity';
}

function bindingEndpoints(b) {
  const leftApp = b.leftApp || 'antigravity';
  const rightApp = b.rightApp || 'aside';
  const leftTitle =
    (b.leftTitle || b.antigravityTitle || '').trim() || appShortLabel(leftApp);
  const rightTitle =
    (b.rightTitle || b.asideTitle || '').trim() || appShortLabel(rightApp);
  return {
    leftApp,
    rightApp,
    leftTitle,
    rightTitle,
    sameApp: leftApp === rightApp,
  };
}

function stripSummaryPrefixAndMd(raw) {
  return String(raw ?? '')
    .replace(/^\[(?:Darii|Bridge)\s*\|\s*Channel:[^\]]*\]\s*/i, '')
    .replace(/\[Cross-Communication (?:Instructions|Notice):[\s\S]*?\]\s*$/i, '')
    .replace(/^(?:\*\*)?Summary:(?:\*\*)?\s*/im, '')
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/\[BRIDGE_DONE\]/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function truncateCleanWord(text, max = 140) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  const win = clean.slice(0, max - 1);
  const sent = Math.max(win.lastIndexOf('. '), win.lastIndexOf('! '), win.lastIndexOf('? '));
  if (sent >= Math.floor(max * 0.45)) return win.slice(0, sent + 1).trimEnd();
  const space = win.lastIndexOf(' ');
  const cut = space >= Math.floor(max * 0.5) ? win.slice(0, space) : win;
  return `${cut.replace(/[,;:\-–—\s]+$/, '')}…`;
}

function deriveFallbackSummary(m) {
  const raw = String(m.body || '');
  const firstLine =
    raw
      .replace(/```[\s\S]*?```/g, ' ')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l && !/^[-=_*]{3,}$/.test(l)) || raw;
  const cleaned = stripSummaryPrefixAndMd(firstLine);
  let messageType = 'status';
  if (m.sender === 'operator' || m.sender === 'mobile') messageType = 'directive';
  else if (/\[BRIDGE_DONE\]/i.test(raw)) messageType = 'done';
  else if (/^(?:\*\*)?Decision:/im.test(raw) || /\b(?:DECIDED|decided D\d+)\b/i.test(raw))
    messageType = 'decision';
  else if (/^(?:\*\*)?Block(?:ed|er):/im.test(raw) || /\bP0\b|\bblocker\b/i.test(raw))
    messageType = 'blocker';
  else if (/^(?:\*\*)?Proposal:/im.test(raw)) messageType = 'proposal';
  else if (/^(?:\*\*)?Critique:/im.test(raw)) messageType = 'critique';
  else if (raw.trim().endsWith('?')) messageType = 'question';
  return {
    headline: truncateCleanWord(cleaned || '(empty message)', 140),
    messageType,
    chips: /\[BRIDGE_DONE\]/i.test(raw) ? [{ kind: 'done', label: 'DONE', value: '[BRIDGE_DONE]' }] : [],
  };
}

export function initRelayPanel({ $, api, esc, toast, confirmAction, onSwitchToRelayTab }) {
  const rs = {
    online: false,
    loadedOnce: false,
    subview: 'monitor', // 'monitor' | 'bindings' | 'verify'
    status: null,
    presets: {},
    bindings: [],
    handoffs: [],
    liveAgy: [],
    liveAside: [],
    leftApp: 'antigravity',
    rightApp: 'aside',
    selectedLeftId: '',
    selectedLeftTitle: '',
    selectedRightId: '',
    selectedRightTitle: '',
    showHiddenLeft: false,
    showHiddenRight: false,
    activeBindingId: '',
    feedScope: 'selected', // 'selected' | 'all'
    dashboardBridges: [],
    globalFeed: [],
    messages: [],
    activeContext: null,
    showContextStrip: false,
    msgFilter: 'all',
    expandedMsgIds: new Set(),
    justDraggedUntil: 0,
  };

  async function rApi(subpath, opts = {}) {
    const clean = subpath.startsWith('/') ? subpath : `/${subpath}`;
    const body =
      opts.body !== undefined
        ? typeof opts.body === 'string'
          ? opts.body
          : JSON.stringify(opts.body)
        : undefined;
    return api(`/relay${clean}`, { ...opts, body });
  }

  function setOnlineState(online) {
    rs.online = online;
    $('relay-offline-state')?.classList.toggle('hidden', online);
    $('relay-online-shell')?.classList.toggle('hidden', !online);
  }

  function updateRelayBadge() {
    const pendingVerify = rs.handoffs.filter((h) => h.status === 'pending').length;
    const heldCount = rs.status?.heldDeliveries?.length || 0;
    const failedCount = rs.status?.failedDeliveries?.length || 0;
    const totalAlert = pendingVerify + heldCount + failedCount;

    const topBadge = $('relay-badge');
    if (topBadge) {
      topBadge.textContent = String(totalAlert);
      topBadge.classList.toggle('hidden', totalAlert === 0);
    }
    const vBadge = $('r-verify-badge');
    if (vBadge) {
      vBadge.textContent = String(pendingVerify);
      vBadge.classList.toggle('hidden', pendingVerify === 0);
    }
    const bCount = $('r-bindings-count');
    if (bCount) {
      const activeCnt = rs.bindings.filter((b) => b.status === 'active').length;
      bCount.textContent = String(activeCnt);
    }
  }

  function switchSubview(next) {
    rs.subview = next;
    document.querySelectorAll('[data-relay-subview]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.relaySubview === next);
    });
    document.querySelectorAll('.relay-subpanel').forEach((p) => {
      p.classList.toggle('active', p.id === `relay-sub-${next}`);
    });
    if (next === 'bindings' && rs.liveAgy.length === 0 && rs.liveAside.length === 0) {
      void loadLiveSessions();
    } else if (next === 'monitor') {
      void loadDashboard();
    }
  }

  // ---------- Inline Rename Helper ----------

  function startInlineRename(targetEl, currentValue, onSave, maxLen = 80) {
    if (!targetEl || targetEl.dataset.renaming === '1') return;
    targetEl.dataset.renaming = '1';
    const origText = targetEl.textContent;
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'inline-rename-input';
    input.value = currentValue || '';
    input.maxLength = maxLen;
    input.setAttribute('aria-label', 'Rename');
    targetEl.textContent = '';
    targetEl.appendChild(input);
    input.focus();
    input.select();

    let finished = false;
    const finish = async (save) => {
      if (finished) return;
      finished = true;
      delete targetEl.dataset.renaming;
      const next = input.value.trim();
      if (!save || !next || next === String(currentValue || '').trim()) {
        targetEl.textContent = origText;
        return;
      }
      targetEl.textContent = next;
      try {
        await onSave(next);
      } catch (err) {
        targetEl.textContent = origText;
        toast(err?.message || 'Rename failed');
      }
    };

    for (const evt of ['click', 'dblclick', 'mousedown', 'pointerdown']) {
      input.addEventListener(evt, (ev) => ev.stopPropagation());
    }
    input.addEventListener('keydown', (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === 'Enter') {
        ev.preventDefault();
        ev.stopPropagation();
        void finish(true);
      } else if (ev.key === 'Escape') {
        ev.preventDefault();
        ev.stopPropagation();
        void finish(false);
      }
    });
    input.addEventListener('blur', () => void finish(true));
  }

  // ---------- Data Loaders ----------

  async function refreshRelay() {
    try {
      // Fetch fast SQLite-backed Relay routes first (< 20ms) so channels, messages, and verify cards
      // render instantaneously without blocking on `/api/status` CLI probes.
      const [bindingsRes, dashRes, handoffsRes, verifiersRes] = await Promise.all([
        rApi('/api/bindings'),
        rApi('/api/dashboard').catch(() => ({ bridges: [], recentMessages: [] })),
        rApi('/api/handoffs').catch(() => ({ handoffs: [] })),
        rApi('/api/verifiers').catch(() => ({ presets: {} })),
      ]);
      rs.bindings = bindingsRes.bindings || [];
      rs.dashboardBridges = dashRes.bridges || [];
      rs.globalFeed = dashRes.recentMessages || [];
      rs.handoffs = handoffsRes.handoffs || [];
      if (verifiersRes?.presets && Object.keys(verifiersRes.presets).length) {
        rs.presets = verifiersRes.presets;
      }
      rs.loadedOnce = true;
      setOnlineState(true);

      if (rs.activeBindingId && !rs.bindings.some((b) => b.id === rs.activeBindingId)) {
        rs.activeBindingId = '';
      }
      if (!rs.activeBindingId && rs.bindings.length > 0) {
        const pick = rs.bindings.find((b) => b.status === 'active') || rs.bindings[0];
        rs.activeBindingId = pick.id;
      }

      updateRelayBadge();
      renderBindingsList();
      renderVerifiers();
      renderHandoffs();
      renderMonitor();
      if (rs.feedScope === 'selected' && rs.activeBindingId) {
        await loadMessagesOnly(rs.activeBindingId);
      }

      // Enrich with `/api/status` (failed/held delivery queues) asynchronously in background
      void rApi('/api/status')
        .then((st) => {
          rs.status = st;
          updateRelayBadge();
          renderStream();
        })
        .catch(() => {});
    } catch {
      rs.loadedOnce = true;
      setOnlineState(false);
      updateRelayBadge();
    }
  }

  async function loadDashboard() {
    if (!rs.online) return;
    try {
      const data = await rApi('/api/dashboard');
      rs.dashboardBridges = data.bridges || [];
      rs.globalFeed = data.recentMessages || [];
      if (!rs.activeBindingId && rs.dashboardBridges.length > 0) {
        const pick =
          rs.dashboardBridges.find((b) => b.status === 'active') || rs.dashboardBridges[0];
        rs.activeBindingId = pick.id;
      }
      if (rs.feedScope === 'selected' && rs.activeBindingId) {
        await loadMessagesOnly(rs.activeBindingId);
      }
      renderMonitor();
    } catch {
      // ignore transient dashboard errors
    }
  }

  async function loadMessagesOnly(bindingId) {
    if (!bindingId || !rs.online) return;
    try {
      const res = await rApi(`/api/bindings/${encodeURIComponent(bindingId)}/messages?limit=120`);
      if (rs.activeBindingId === bindingId) {
        rs.messages = res.messages || [];
        renderStream();
      }
    } catch {
      // ignore
    }
  }

  async function loadBridgeContext(bindingId, openStrip = false) {
    if (!bindingId || !rs.online) return;
    try {
      const ctx = await rApi(`/api/bindings/${encodeURIComponent(bindingId)}/context`);
      rs.activeContext = ctx;
      if (openStrip) rs.showContextStrip = true;
      renderCanvasHeader();
    } catch {
      // ignore
    }
  }

  async function loadLiveSessions() {
    if (!rs.online) return;
    const leftSt = $('r-left-live-status');
    const rightSt = $('r-right-live-status');
    if (leftSt) leftSt.textContent = 'Loading…';
    if (rightSt) rightSt.textContent = 'Loading…';
    try {
      const res = await rApi('/api/sessions/live');
      rs.liveAgy = res.antigravity?.conversations || [];
      rs.liveAside = res.aside?.sessions || [];
      renderLiveSessions();
    } catch (err) {
      if (leftSt) leftSt.textContent = 'Error';
      if (rightSt) rightSt.textContent = 'Error';
      toast(err.message);
    }
  }

  // ---------- Actions ----------

  async function renameBindingById(id, nextName) {
    await rApi(`/api/bindings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: { name: nextName },
    });
    await refreshRelay();
  }

  async function renameLiveSession(app, id, nextTitle) {
    await rApi(`/api/sessions/${encodeURIComponent(app)}/${encodeURIComponent(id)}/rename`, {
      method: 'PATCH',
      body: { title: nextTitle },
    });
    await Promise.all([loadLiveSessions(), refreshRelay()]);
  }

  async function deleteBindingById(id) {
    const b = rs.bindings.find((x) => x.id === id);
    const ok = await confirmAction(
      `Delete channel "${b?.name || 'this channel'}"? Its channel token will stop working and messages will no longer relay.`,
      'Delete channel',
    );
    if (!ok) return;
    try {
      await rApi(`/api/bindings/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (rs.activeBindingId === id) {
        rs.activeBindingId = '';
        rs.messages = [];
        rs.activeContext = null;
        rs.showContextStrip = false;
      }
      await refreshRelay();
    } catch (err) {
      toast(err.message);
    }
  }

  async function runBridgeCommand(bindingId, payload) {
    try {
      const res = await rApi(`/api/bindings/${encodeURIComponent(bindingId)}/command`, {
        method: 'POST',
        body: payload,
      });
      if (payload.action === 'inspect' || (payload.command || '').startsWith('/inspect')) {
        await loadBridgeContext(bindingId, true);
      } else {
        if (res?.summary) toast(res.summary);
        await refreshRelay();
      }
    } catch (err) {
      toast(err.message);
    }
  }

  // ---------- Monitor Rendering ----------

  function renderMonitor() {
    renderMonitorRail();
    renderCanvasHeader();
    renderStream();
  }

  function renderMonitorRail() {
    const allBtn = $('r-feed-scope-all');
    if (allBtn) {
      allBtn.classList.toggle('selected', rs.feedScope === 'all');
    }

    const listEl = $('r-monitor-channels');
    if (!listEl) return;
    const list = rs.dashboardBridges.length ? rs.dashboardBridges : rs.bindings;
    if (!list.length) {
      listEl.innerHTML = '<div class="subtle" style="padding:8px 6px">No channels yet.</div>';
      return;
    }

    listEl.innerHTML = list
      .map((b) => {
        const selected = rs.feedScope === 'selected' && rs.activeBindingId === b.id;
        const dot =
          b.status === 'active'
            ? 'green'
            : b.status === 'paused'
              ? 'amber'
              : b.status === 'invalid'
                ? 'red'
                : '';
        const ep = bindingEndpoints(b);
        const sub = ep.sameApp
          ? `${appShortLabel(ep.leftApp)}: ${ep.leftTitle} ⇄ ${ep.rightTitle}`
          : `${ep.leftTitle} ⇄ ${ep.rightTitle}`;
        const unread = (b.unreadForAside || 0) + (b.unreadForAntigravity || 0);
        const held = (b.heldCount || 0) > 0;
        return `
          <div role="button" tabindex="0" class="rail-item r-channel-item ${selected ? 'selected' : ''}" data-r-select-channel="${esc(b.id)}">
            <div class="r-channel-top">
              <span class="r-channel-name-wrap">
                <i class="dot ${dot}"></i>
                <span class="rail-title">${esc(b.name)}</span>
              </span>
              <span class="r-channel-badges">
                ${held ? '<span class="r-pill-held">Held</span>' : ''}
                ${unread > 0 ? `<span class="r-pill-count">${unread}</span>` : ''}
                <button type="button" class="r-rail-del" data-r-rail-del="${esc(b.id)}" aria-label="Delete ${esc(b.name)}">×</button>
              </span>
            </div>
            <span class="rail-url">${esc(sub)}</span>
          </div>`;
      })
      .join('');

    listEl.querySelectorAll('[data-r-select-channel]').forEach((row) => {
      const select = () => {
        rs.feedScope = 'selected';
        rs.activeBindingId = row.dataset.rSelectChannel;
        rs.showContextStrip = false;
        renderMonitor();
        void loadMessagesOnly(rs.activeBindingId);
        void loadBridgeContext(rs.activeBindingId, false);
      };
      row.addEventListener('click', (ev) => {
        if (ev.target.closest('[data-r-rail-del]')) return;
        select();
      });
      row.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          select();
        }
      });
    });

    listEl.querySelectorAll('[data-r-rail-del]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        void deleteBindingById(btn.dataset.rRailDel);
      });
    });

    // Keep mobile channel dropdown synced
    const mobSel = $('r-mobile-channel-select');
    if (mobSel) {
      mobSel.innerHTML =
        `<option value="__all__">All activity</option>` +
        list.map((b) => `<option value="${esc(b.id)}">${esc(b.name)}</option>`).join('');
      mobSel.value = rs.feedScope === 'all' ? '__all__' : rs.activeBindingId || '__all__';
    }
  }

  function renderCanvasHeader() {
    const isGlobal = rs.feedScope === 'all';
    const titleEl = $('r-canvas-title');
    const metaEl = $('r-canvas-meta');
    const actionsEl = $('r-canvas-actions');
    const toolbarEl = $('r-stream-toolbar');
    const ctxPanel = $('r-context-strip');
    const composerWrap = $('r-composer-wrap');
    const b = !isGlobal
      ? rs.dashboardBridges.find((x) => x.id === rs.activeBindingId) ||
        rs.bindings.find((x) => x.id === rs.activeBindingId)
      : null;

    if (isGlobal) {
      if (titleEl) titleEl.textContent = 'All activity';
      if (metaEl) metaEl.textContent = `${rs.bindings.length} channels`;
      actionsEl?.classList.add('hidden');
      ctxPanel?.classList.add('hidden');
      composerWrap?.classList.add('hidden');
      toolbarEl?.classList.toggle('hidden', rs.globalFeed.length === 0);
    } else if (!b) {
      if (titleEl) titleEl.textContent = 'Relay';
      if (metaEl) metaEl.textContent = '';
      actionsEl?.classList.add('hidden');
      ctxPanel?.classList.add('hidden');
      composerWrap?.classList.add('hidden');
      toolbarEl?.classList.add('hidden');
    } else {
      const ep = bindingEndpoints(b);
      if (titleEl) titleEl.textContent = b.name;
      if (metaEl) {
        const pairStr = ep.sameApp
          ? `${appShortLabel(ep.leftApp)}: ${ep.leftTitle} ⇄ ${ep.rightTitle}`
          : `${ep.leftTitle} ⇄ ${ep.rightTitle}`;
        metaEl.textContent =
          b.status === 'invalid' && b.invalidReason
            ? `${pairStr} · ${b.invalidReason}`
            : `${pairStr} · ${b.status}`;
      }
      actionsEl?.classList.remove('hidden');
      toolbarEl?.classList.remove('hidden');
      composerWrap?.classList.remove('hidden');

      const hopsEl = $('r-hops-pill');
      if (hopsEl) hopsEl.textContent = `${b.autoHopsUsed ?? 0}/${b.maxAutoHops ?? 6}`;
      const pauseBtn = $('r-pause-btn');
      if (pauseBtn) {
        pauseBtn.textContent =
          b.status === 'active'
            ? 'Pause'
            : b.status === 'revoked' || b.status === 'invalid'
              ? 'Reconnect'
              : 'Resume';
      }

      // Sync target select labels (supports same-app bindings cleanly)
      const targetSel = $('r-recipient');
      if (targetSel) {
        const prev = targetSel.value;
        if (ep.sameApp) {
          targetSel.innerHTML = `
            <option value="send_right">${esc(ep.rightTitle)}</option>
            <option value="send_left">${esc(ep.leftTitle)}</option>
            <option value="send_both">Both</option>
          `;
        } else {
          targetSel.innerHTML = `
            <option value="send_aside">Aside</option>
            <option value="send_agy">Antigravity</option>
            <option value="send_both">Both</option>
            <option value="steer">Steer</option>
            <option value="queue">Queue</option>
          `;
        }
        if ([...targetSel.options].some((o) => o.value === prev)) {
          targetSel.value = prev;
        }
      }

      // Context strip (on Inspect)
      const showCtx = rs.showContextStrip && rs.activeContext?.binding?.id === b.id;
      ctxPanel?.classList.toggle('hidden', !showCtx);
      if (showCtx) {
        const agy = rs.activeContext.antigravity || {};
        const aside = rs.activeContext.aside || {};
        if ($('r-ctx-left-title')) $('r-ctx-left-title').textContent = ep.leftTitle;
        if ($('r-ctx-right-title')) $('r-ctx-right-title').textContent = ep.rightTitle;
        if ($('r-ctx-left-state')) $('r-ctx-left-state').textContent = agy.runState || (agy.connected ? 'connected' : 'idle');
        if ($('r-ctx-right-state')) $('r-ctx-right-state').textContent = aside.running ? 'running' : 'idle';
        if ($('r-ctx-left-text')) $('r-ctx-left-text').textContent = agy.summary || 'No live summary.';
        if ($('r-ctx-right-text')) $('r-ctx-right-text').textContent = aside.lastAnswer || aside.summary || 'No recent output.';
      }
    }

    // Highlight active filter & view mode pills
    const mode = getChannelViewMode(isGlobal ? 'all' : rs.activeBindingId);
    document.querySelectorAll('[data-r-msg-filter]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.rMsgFilter === rs.msgFilter);
    });
    document.querySelectorAll('[data-r-view-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.rViewMode === mode);
    });
  }

  function matchesFilter(m) {
    if (rs.msgFilter === 'all') return true;
    const info = m.summaryInfo || deriveFallbackSummary(m);
    if (rs.msgFilter === 'decisions') return info.messageType === 'decision';
    if (rs.msgFilter === 'blockers') return info.messageType === 'blocker';
    if (rs.msgFilter === 'operator') return m.sender === 'operator' || m.sender === 'mobile';
    return true;
  }

  function renderStream() {
    const el = $('r-messages');
    if (!el) return;
    const isGlobal = rs.feedScope === 'all';
    const rawList = isGlobal ? rs.globalFeed : rs.messages;

    renderCanvasHeader();

    if (!isGlobal && !rs.activeBindingId) {
      el.innerHTML =
        '<div class="r-empty"><span>No channel selected.</span><button type="button" class="btn btn-primary btn-sm" id="r-empty-bind-btn">New binding</button></div>';
      $('r-empty-bind-btn')?.addEventListener('click', () => switchSubview('bindings'));
      return;
    }

    const banner = $('r-failed-banner');
    if (banner) {
      const failedList = rs.status?.failedDeliveries || [];
      const globalHeld = rs.status?.heldDeliveries || [];
      const heldList = isGlobal
        ? globalHeld
        : rawList.filter((m) => m.metadata?.heldReason && m.deliveryState === null);
      if (heldList.length > 0) {
        banner.classList.remove('hidden');
        const reasonCode = heldList[0].heldReason || heldList[0].metadata?.heldReason;
        const reasonTxt =
          reasonCode === 'auto_hop_cap'
            ? 'Automatic relay limit reached.'
            : 'Hourly send limit reached.';
        const heldIds = isGlobal
          ? Array.from(new Set(heldList.map((m) => m.bindingId).filter(Boolean)))
          : [rs.activeBindingId].filter(Boolean);
        banner.innerHTML = `
          <span><strong>${heldList.length}</strong> held — ${esc(reasonTxt)}</span>
          <div class="r-banner-actions">
            ${heldIds
              .slice(0, 3)
              .map((bid) => {
                const ch = rs.bindings.find((x) => x.id === bid);
                const lbl = isGlobal && ch ? `Continue (${ch.name})` : 'Continue';
                return `<button type="button" class="btn btn-primary btn-xs" data-r-continue="${esc(bid)}">${esc(lbl)}</button>`;
              })
              .join('')}
          </div>`;
        banner.querySelectorAll('[data-r-continue]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await rApi(`/api/bindings/${encodeURIComponent(btn.dataset.rContinue)}/continue`, {
                method: 'POST',
                body: {},
              });
              await refreshRelay();
            } catch (err) {
              toast(err.message);
            }
          });
        });
      } else if (failedList.length > 0) {
        banner.classList.remove('hidden');
        banner.innerHTML = `
          <span><strong>${failedList.length}</strong> delivery failed.</span>
          <div class="r-banner-actions">
            ${failedList
              .slice(0, 3)
              .map(
                (f) =>
                  `<button type="button" class="btn btn-xs" data-r-retry="${esc(f.id)}">Retry</button>`,
              )
              .join('')}
          </div>`;
        banner.querySelectorAll('[data-r-retry]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await rApi(`/api/messages/${encodeURIComponent(btn.dataset.rRetry)}/retry`, {
                method: 'POST',
                body: {},
              });
              toast('Re-queued');
              await refreshRelay();
            } catch (err) {
              toast(err.message);
            }
          });
        });
      } else {
        banner.classList.add('hidden');
        banner.innerHTML = '';
      }
    }

    if (rawList.length === 0) {
      el.innerHTML = '<div class="r-empty"><span>No messages yet.</span></div>';
      return;
    }
    const list = rawList.filter(matchesFilter);
    if (list.length === 0) {
      el.innerHTML = '<div class="r-empty"><span>No matching messages.</span></div>';
      return;
    }

    const viewMode = getChannelViewMode(isGlobal ? 'all' : rs.activeBindingId);
    const labelFor = (s) =>
      s === 'antigravity'
        ? 'Antigravity'
        : s === 'aside'
          ? 'Aside'
          : s === 'mobile'
            ? 'Mobile'
            : s === 'operator'
              ? 'Operator'
              : 'System';

    el.innerHTML = list
      .map((m) => {
        const isHeld = Boolean(m.metadata?.heldReason) && !m.deliveryState;
        const st = isHeld ? 'held' : m.deliveryState || m.deliveryStatus;
        const statusShort =
          st === 'held'
            ? 'held'
            : st === 'delivered_push' || st === 'delivered'
              ? 'delivered'
              : st === 'handed_off'
                ? 'handed off'
                : st === 'started'
                  ? 'started'
                  : st === 'failed'
                    ? 'failed'
                    : st === 'read'
                      ? 'read'
                      : 'queued';
        const info = m.summaryInfo || deriveFallbackSummary(m);
        const effectiveType =
          m.sender === 'operator' || m.sender === 'mobile'
            ? info.messageType === 'note' || info.messageType === 'status'
              ? 'directive'
              : info.messageType
            : info.messageType;
        const cleanBodyText = stripSummaryPrefixAndMd(m.body);
        const isExpanded = viewMode === 'full' || rs.expandedMsgIds.has(m.id);
        const briefText = info.brief || info.headline;
        const briefHidden = Number(info.briefHidden ?? 0);
        const isLongBody =
          viewMode === 'brief'
            ? briefHidden > 0 || cleanBodyText.length > briefText.length + 24 || /```|\|.+\|/.test(String(m.body || ''))
            : cleanBodyText.length > info.headline.length + 12 ||
              String(m.body || '').includes('\n') ||
              /```|\|.+\|/.test(String(m.body || ''));
        const showSummaryHeader = viewMode === 'summary';
        const showBriefBlock = viewMode === 'brief' && !isExpanded;
        const retryBtn =
          st === 'failed'
            ? `<button type="button" class="btn btn-xs" data-r-retry="${esc(m.id)}">Retry</button>`
            : '';
        const toggleBtn =
          (showSummaryHeader || viewMode === 'brief') && isLongBody
            ? `<button type="button" class="btn btn-xs" data-r-toggle-msg="${esc(m.id)}">${isExpanded ? 'Collapse' : 'Show full'}</button>`
            : '';
        const renderedBody = isExpanded
          ? `<div class="md-body">${renderSafeMarkdown(m.body)}</div>`
          : showBriefBlock
            ? `<pre class="r-msg-brief">${esc(briefText)}</pre>`
            : '';
        return `
          <article class="r-msg r-msg-${esc(m.sender)}" data-r-msg-id="${esc(m.id)}">
            <div class="r-msg-head">
              <span class="r-msg-head-left">
                ${isGlobal && m.bindingName ? `<span class="r-tag">${esc(m.bindingName)}</span>` : ''}
                <strong>${esc(labelFor(m.sender))}</strong>
                <span class="subtle">→ ${esc(labelFor(m.recipient))}</span>
                <span class="r-type-pill r-type-${esc(effectiveType)}">${esc(effectiveType)}</span>
              </span>
              <span class="subtle">${esc(statusShort)} · ${esc(formatTime(m.createdAt))}</span>
            </div>
            ${showSummaryHeader ? `<div class="r-msg-headline">${esc(info.headline)}</div>` : ''}
            ${renderedBody}
            ${
              toggleBtn || retryBtn
                ? `<div class="r-msg-foot">${retryBtn}${toggleBtn}</div>`
                : ''
            }
          </article>`;
      })
      .join('');

    el.querySelectorAll('[data-r-toggle-msg]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.dataset.rToggleMsg;
        if (rs.expandedMsgIds.has(id)) rs.expandedMsgIds.delete(id);
        else rs.expandedMsgIds.add(id);
        renderStream();
      });
    });

    el.querySelectorAll('[data-r-retry]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await rApi(`/api/messages/${encodeURIComponent(btn.dataset.rRetry)}/retry`, {
            method: 'POST',
            body: {},
          });
          toast('Re-queued');
          await refreshRelay();
        } catch (err) {
          toast(err.message);
        }
      });
    });

    el.querySelectorAll('.md-copy-code').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const code = btn.closest('.md-code-box')?.querySelector('pre code')?.textContent || '';
        await navigator.clipboard.writeText(code).catch(() => {});
        toast('Code copied');
      });
    });

    el.querySelectorAll('[data-copy-path]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await navigator.clipboard.writeText(btn.dataset.copyPath || '').catch(() => {});
        toast('Path copied');
      });
    });

    el.scrollTop = el.scrollHeight;
  }

  // ---------- Bindings & Pointer Drag-to-Reorder Pickers ----------

  function buildLiveItems(app) {
    return app === 'antigravity'
      ? rs.liveAgy.map((c) => {
          const realTitle = (c.title || '').trim();
          const fallback = (c.summary || '').trim().slice(0, 48);
          const displayTitle = realTitle || fallback || 'Untitled';
          return {
            id: c.id,
            running: c.runState === 'RUN_STATE_RUNNING',
            displayTitle,
            persistTitle: realTitle || fallback || '',
          };
        })
      : rs.liveAside.map((s) => {
          const title = (s.title || '').trim() || 'Untitled';
          return {
            id: s.id,
            running: Boolean(s.running),
            displayTitle: title,
            persistTitle: title,
          };
        });
  }

  function getPartitioned(app) {
    const rawItems = buildLiveItems(app);
    const savedOrder = loadSessionOrder(app);
    const hiddenIds = loadHiddenSessions(app);
    const { ordered, visible, hidden } = partitionAndOrderSessions(rawItems, savedOrder, hiddenIds);
    return { rawItems, savedOrder, hiddenIds, ordered, visible, hidden };
  }

  function hideSessionForApp(app, id) {
    const next = addHiddenSessionId(loadHiddenSessions(app), id);
    saveHiddenSessions(app, next);
    if (rs.leftApp === app && rs.selectedLeftId === id) {
      rs.selectedLeftId = '';
      rs.selectedLeftTitle = '';
    }
    if (rs.rightApp === app && rs.selectedRightId === id) {
      rs.selectedRightId = '';
      rs.selectedRightTitle = '';
    }
    renderLiveSessions();
  }

  function unhideSessionForApp(app, id) {
    saveHiddenSessions(app, removeHiddenSessionId(loadHiddenSessions(app), id));
    renderLiveSessions();
  }

  function unhideAllForApp(app) {
    saveHiddenSessions(app, []);
    if (rs.leftApp === app) rs.showHiddenLeft = false;
    if (rs.rightApp === app) rs.showHiddenRight = false;
    renderLiveSessions();
  }

  function syncBindFormMeta() {
    const leftName = appShortLabel(rs.leftApp);
    const rightName = appShortLabel(rs.rightApp);
    const leftPart = getPartitioned(rs.leftApp);
    const rightPart = getPartitioned(rs.rightApp);

    const updateSideMeta = (side, part) => {
      const statusEl = $(side === 'left' ? 'r-left-live-status' : 'r-right-live-status');
      const toggleEl = $(side === 'left' ? 'r-left-hidden-toggle' : 'r-right-hidden-toggle');
      const showHidden = side === 'left' ? rs.showHiddenLeft : rs.showHiddenRight;
      if (statusEl) statusEl.textContent = String(part.visible.length);
      if (toggleEl) {
        toggleEl.classList.toggle('hidden', part.hidden.length === 0);
        toggleEl.setAttribute('aria-expanded', showHidden ? 'true' : 'false');
        toggleEl.textContent = showHidden ? `Hide (${part.hidden.length})` : `Hidden (${part.hidden.length})`;
      }
    };
    updateSideMeta('left', leftPart);
    updateSideMeta('right', rightPart);

    const dirSel = $('r-bind-direction');
    if (dirSel) {
      const prev = dirSel.value;
      dirSel.innerHTML = `
        <option value="bidirectional">⇄ Bidirectional</option>
        <option value="left_to_right">→ ${esc(leftName)} to ${esc(rightName)}</option>
        <option value="right_to_left">← ${esc(rightName)} to ${esc(leftName)}</option>
      `;
      if (['bidirectional', 'left_to_right', 'right_to_left'].includes(prev)) {
        dirSel.value = prev;
      }
    }
    const leftIsAgy = rs.leftApp === 'antigravity';
    const rightIsAgy = rs.rightApp === 'antigravity';
    $('r-bind-agy-mode-field')?.classList.toggle('hidden', !leftIsAgy && !rightIsAgy);
    $('r-bind-aside-mode-field')?.classList.toggle('hidden', leftIsAgy && rightIsAgy);
  }

  function renderPickerColumn(side) {
    const isLeft = side === 'left';
    const app = isLeft ? rs.leftApp : rs.rightApp;
    const listEl = $(isLeft ? 'r-left-session-list' : 'r-right-session-list');
    if (!listEl) return;

    const selectedId = isLeft ? rs.selectedLeftId : rs.selectedRightId;
    const oppositeApp = isLeft ? rs.rightApp : rs.leftApp;
    const oppositeSelectedId = isLeft ? rs.selectedRightId : rs.selectedLeftId;
    const sameApp = app === oppositeApp;
    const showHidden = isLeft ? rs.showHiddenLeft : rs.showHiddenRight;

    const { rawItems, savedOrder, visible, hidden } = getPartitioned(app);
    const allLiveIds = rawItems.map((it) => it.id);
    const visibleIds = visible.map((it) => it.id);

    if (rawItems.length === 0) {
      listEl.innerHTML = '<div class="subtle" style="padding:10px 6px">No live sessions found.</div>';
      return;
    }

    const visibleHtml =
      visible.length > 0
        ? visible
            .map((it) => {
              const blockedSelf = sameApp && oppositeSelectedId === it.id;
              const isSelected = selectedId === it.id;
              return `
                <div role="button" tabindex="${blockedSelf ? '-1' : '0'}" class="r-pick-row ${isSelected ? 'selected' : ''} ${blockedSelf ? 'disabled' : ''}" data-r-pick-side="${side}" data-r-pick-app="${app}" data-r-pick-id="${esc(it.id)}" data-r-pick-title="${esc(it.persistTitle)}" data-r-pick-blocked="${blockedSelf ? '1' : '0'}">
                  <span class="r-pick-main">
                    <span class="r-drag-grip" aria-hidden="true">${GRIP_ICON_SVG}</span>
                    <i class="dot ${it.running ? 'green' : ''}"></i>
                    <span class="r-pick-name" data-r-pick-name="${esc(it.id)}">${esc(it.displayTitle)}</span>
                  </span>
                  <span class="r-pick-actions">
                    <button type="button" class="r-icon-action" data-r-rename-pick="${esc(it.id)}" aria-label="Rename ${esc(it.displayTitle)}">✎</button>
                    <button type="button" class="r-icon-action r-hide-action" data-r-hide-pick="${esc(it.id)}" aria-label="Hide ${esc(it.displayTitle)}">${HIDE_ICON_SVG}</button>
                  </span>
                </div>`;
            })
            .join('')
        : !showHidden
          ? `<div class="r-empty-hidden"><span class="subtle">All sessions hidden</span><button type="button" class="btn btn-xs" data-r-unhide-all="${app}">Show all</button></div>`
          : '';

    const hiddenHtml =
      showHidden && hidden.length > 0
        ? `
          <div class="r-hidden-section">
            <div class="r-hidden-head">
              <span class="subtle">Hidden</span>
              <button type="button" class="link-btn" data-r-unhide-all="${app}">Show all</button>
            </div>
            ${hidden
              .map(
                (it) => `
                <div class="r-pick-row is-hidden-row" data-r-hidden-id="${esc(it.id)}">
                  <span class="r-pick-main">
                    <i class="dot ${it.running ? 'green' : ''}"></i>
                    <span class="r-pick-name">${esc(it.displayTitle)}</span>
                  </span>
                  <button type="button" class="btn btn-xs" data-r-unhide-pick="${esc(it.id)}">Show</button>
                </div>`,
              )
              .join('')}
          </div>`
        : '';

    listEl.innerHTML = visibleHtml + hiddenHtml;

    const selectRow = (row) => {
      if (row.dataset.rPickBlocked === '1') {
        toast('Pick two different sessions');
        return;
      }
      if (isLeft) {
        rs.selectedLeftId = row.dataset.rPickId;
        rs.selectedLeftTitle = row.dataset.rPickTitle;
      } else {
        rs.selectedRightId = row.dataset.rPickId;
        rs.selectedRightTitle = row.dataset.rPickTitle;
      }
      renderLiveSessions();
    };

    const clearDropMarks = () => {
      listEl.querySelectorAll('.drop-before, .drop-after, .is-dragging').forEach((el) => {
        el.classList.remove('drop-before', 'drop-after', 'is-dragging');
      });
    };

    const findDropTarget = (clientY, draggedId) => {
      const rows = Array.from(listEl.querySelectorAll('[data-r-pick-id]')).filter(
        (r) => r.dataset.rPickId !== draggedId,
      );
      if (rows.length === 0) return null;
      for (const r of rows) {
        const rect = r.getBoundingClientRect();
        if (clientY < rect.top + rect.height / 2) {
          return { row: r, id: r.dataset.rPickId, pos: 'before' };
        }
      }
      const last = rows[rows.length - 1];
      return { row: last, id: last.dataset.rPickId, pos: 'after' };
    };

    const triggerRename = (id) => {
      const it = rawItems.find((x) => x.id === id);
      const labelEl = listEl.querySelector(`[data-r-pick-name="${CSS.escape(id)}"]`);
      if (!it || !labelEl) return;
      startInlineRename(labelEl, it.persistTitle, (next) => renameLiveSession(app, id, next), 80);
    };

    listEl.querySelectorAll('[data-r-pick-id]').forEach((row) => {
      const rowId = row.dataset.rPickId;

      row.addEventListener('click', (ev) => {
        if (Date.now() < rs.justDraggedUntil) return;
        if (
          ev.target.closest('[data-r-rename-pick]') ||
          ev.target.closest('[data-r-hide-pick]') ||
          ev.target.closest('.inline-rename-input')
        ) {
          return;
        }
        selectRow(row);
      });

      row.addEventListener('keydown', (ev) => {
        if (ev.target.closest('.inline-rename-input') || ev.target.closest('button')) return;
        if (ev.altKey && (ev.key === 'ArrowUp' || ev.key === 'ArrowDown')) {
          ev.preventDefault();
          const nextOrder = nudgeSessionId(
            visibleIds,
            allLiveIds,
            savedOrder,
            rowId,
            ev.key === 'ArrowUp' ? -1 : 1,
          );
          saveSessionOrder(app, nextOrder);
          renderLiveSessions();
          listEl.querySelector(`[data-r-pick-id="${CSS.escape(rowId)}"]`)?.focus();
          return;
        }
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          selectRow(row);
        }
      });

      // Unified Pointer Events drag-to-reorder (works on real desktop mouse, touch, and headless Chromium)
      row.addEventListener('pointerdown', (ev) => {
        if (ev.button !== 0) return;
        if (
          row.querySelector('.inline-rename-input') ||
          ev.target.closest('button, input')
        ) {
          return;
        }
        const startX = ev.clientX;
        const startY = ev.clientY;
        let dragging = false;
        let lastTarget = null;

        const onMove = (mv) => {
          const dist = Math.hypot(mv.clientX - startX, mv.clientY - startY);
          if (!dragging && dist >= 5) {
            dragging = true;
            row.classList.add('is-dragging');
            document.body.classList.add('is-reordering');
            try {
              row.setPointerCapture(ev.pointerId);
            } catch {}
          }
          if (!dragging) return;
          mv.preventDefault();
          clearDropMarks();
          row.classList.add('is-dragging');
          const target = findDropTarget(mv.clientY, rowId);
          lastTarget = target;
          if (target) {
            target.row.classList.add(target.pos === 'before' ? 'drop-before' : 'drop-after');
          }
        };

        const onEnd = () => {
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onEnd);
          window.removeEventListener('pointercancel', onEnd);
          document.body.classList.remove('is-reordering');
          try {
            if (row.hasPointerCapture?.(ev.pointerId)) {
              row.releasePointerCapture(ev.pointerId);
            }
          } catch {}
          clearDropMarks();
          if (dragging) {
            rs.justDraggedUntil = Date.now() + 180;
            if (lastTarget && lastTarget.id !== rowId) {
              const nextOrder = reorderSessionIds(
                allLiveIds,
                savedOrder,
                rowId,
                lastTarget.id,
                lastTarget.pos,
              );
              saveSessionOrder(app, nextOrder);
              renderLiveSessions();
            }
          }
        };

        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onEnd);
        window.addEventListener('pointercancel', onEnd);
      });
    });

    listEl.querySelectorAll('[data-r-rename-pick]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        triggerRename(btn.dataset.rRenamePick);
      });
    });
    listEl.querySelectorAll('[data-r-pick-name]').forEach((span) => {
      span.addEventListener('dblclick', (ev) => {
        ev.stopPropagation();
        triggerRename(span.dataset.rPickName);
      });
    });
    listEl.querySelectorAll('[data-r-hide-pick]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        hideSessionForApp(app, btn.dataset.rHidePick);
      });
    });
    listEl.querySelectorAll('[data-r-unhide-pick]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        unhideSessionForApp(app, btn.dataset.rUnhidePick);
      });
    });
    listEl.querySelectorAll('[data-r-unhide-all]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        unhideAllForApp(btn.dataset.rUnhideAll);
      });
    });
  }

  function renderLiveSessions() {
    syncBindFormMeta();
    renderPickerColumn('left');
    renderPickerColumn('right');
  }

  function renderBindingsList() {
    const hfSel = $('r-hf-binding');
    if (hfSel) {
      const prev = hfSel.value;
      hfSel.innerHTML =
        '<option value="">None</option>' +
        rs.bindings
          .filter((b) => b.status === 'active')
          .map((b) => `<option value="${esc(b.id)}">${esc(b.name)}</option>`)
          .join('');
      if (prev && [...hfSel.options].some((o) => o.value === prev)) hfSel.value = prev;
    }

    const listEl = $('r-bindings-list');
    if (!listEl) return;
    if (!rs.bindings.length) {
      listEl.innerHTML = '<div class="empty-row"><span>No channels yet. Pick two sessions above to bind them.</span></div>';
      return;
    }

    listEl.innerHTML = rs.bindings
      .map((b) => {
        const dot =
          b.status === 'active'
            ? 'green'
            : b.status === 'paused'
              ? 'amber'
              : b.status === 'invalid'
                ? 'red'
                : '';
        const ep = bindingEndpoints(b);
        const pairMeta = ep.sameApp
          ? `${appShortLabel(ep.leftApp)}: ${ep.leftTitle} ⇄ ${ep.rightTitle}`
          : `${ep.leftTitle} ⇄ ${ep.rightTitle}`;
        const subMeta =
          b.status === 'invalid' && b.invalidReason ? `${pairMeta} · ${b.invalidReason}` : pairMeta;
        return `
          <div class="row-item">
            <div>
              <div class="row-title-line">
                <i class="dot ${dot}"></i>
                <strong class="ses-name-label" data-r-binding-name="${esc(b.id)}">${esc(b.name)}</strong>
                <span class="subtle">${esc(b.status)}</span>
              </div>
              <div class="row-sub">${esc(subMeta)}</div>
            </div>
            <div class="row-actions">
              <button type="button" class="btn btn-xs" data-r-open-binding="${esc(b.id)}">Open</button>
              <button type="button" class="btn btn-xs" data-r-rename-binding="${esc(b.id)}">Rename</button>
              ${b.status === 'invalid' ? '' : `<button type="button" class="btn btn-xs" data-r-copy-token="${esc(b.id)}">Token</button>`}
              ${
                b.status === 'active'
                  ? `<button type="button" class="btn btn-xs" data-r-status="${esc(b.id)}" data-r-next="paused">Pause</button>`
                  : b.status === 'revoked' || b.status === 'invalid'
                    ? `<button type="button" class="btn btn-xs" data-r-reconnect="${esc(b.id)}">Reconnect</button>`
                    : `<button type="button" class="btn btn-xs" data-r-status="${esc(b.id)}" data-r-next="active">Resume</button>`
              }
              <button type="button" class="btn btn-danger btn-xs" data-r-del-binding="${esc(b.id)}" aria-label="Delete ${esc(b.name)}">×</button>
            </div>
          </div>`;
      })
      .join('');

    const triggerRename = (id) => {
      const b = rs.bindings.find((x) => x.id === id);
      const labelEl = listEl.querySelector(`[data-r-binding-name="${CSS.escape(id)}"]`);
      if (!b || !labelEl) return;
      startInlineRename(labelEl, b.name, (next) => renameBindingById(id, next), 48);
    };

    listEl.querySelectorAll('[data-r-open-binding]').forEach((btn) => {
      btn.addEventListener('click', () => {
        rs.feedScope = 'selected';
        rs.activeBindingId = btn.dataset.rOpenBinding;
        switchSubview('monitor');
        void loadMessagesOnly(rs.activeBindingId);
      });
    });
    listEl.querySelectorAll('[data-r-rename-binding]').forEach((btn) => {
      btn.addEventListener('click', () => triggerRename(btn.dataset.rRenameBinding));
    });
    listEl.querySelectorAll('[data-r-binding-name]').forEach((el) => {
      el.addEventListener('dblclick', () => triggerRename(el.dataset.rBindingName));
    });
    listEl.querySelectorAll('[data-r-copy-token]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        try {
          const res = await rApi(`/api/bindings/${encodeURIComponent(btn.dataset.rCopyToken)}/reveal-token`, {
            method: 'POST',
            body: {},
          });
          await navigator.clipboard.writeText(res.channelToken || '');
          toast('Token copied');
        } catch (err) {
          toast(err.message);
        }
      });
    });
    listEl.querySelectorAll('[data-r-reconnect]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        try {
          await rApi(`/api/bindings/${encodeURIComponent(btn.dataset.rReconnect)}/reconnect`, {
            method: 'POST',
            body: { notifyAside: true },
          });
          toast('Reconnected');
          await refreshRelay();
        } catch (err) {
          toast(err.message);
        } finally {
          btn.disabled = false;
        }
      });
    });
    listEl.querySelectorAll('[data-r-status]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await rApi(`/api/bindings/${encodeURIComponent(btn.dataset.rStatus)}`, {
            method: 'PATCH',
            body: { status: btn.dataset.rNext },
          });
          await refreshRelay();
        } catch (err) {
          toast(err.message);
        }
      });
    });
    listEl.querySelectorAll('[data-r-del-binding]').forEach((btn) => {
      btn.addEventListener('click', () => void deleteBindingById(btn.dataset.rDelBinding));
    });
  }

  // ---------- Verify Rendering (6 Mobile Verification Presets) ----------

  function renderVerifiers() {
    const entries = Object.values(rs.presets || {});
    const sel = $('r-hf-category');
    const chipsEl = $('r-provider-chips');
    if (!entries.length || !sel || !chipsEl) return;

    const prev = sel.value;
    sel.innerHTML = entries
      .map((p) => `<option value="${esc(p.category)}">${esc(p.label)}</option>`)
      .join('');
    if (prev && entries.some((p) => p.category === prev)) sel.value = prev;

    chipsEl.innerHTML = FEATURED_VERIFIER_KEYS.map((k) => rs.presets[k])
      .filter(Boolean)
      .map(
        (p) =>
          `<button type="button" class="chip" data-r-preset="${esc(p.category)}">${esc(p.shortLabel)}</button>`,
      )
      .join('');

    chipsEl.querySelectorAll('[data-r-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = rs.presets[btn.dataset.rPreset];
        if (!p) return;
        sel.value = p.category;
        const titleInput = $('r-hf-title');
        if (titleInput) titleInput.value = p.label;
      });
    });
  }

  function renderHandoffs() {
    const pending = rs.handoffs.filter((h) => h.status === 'pending');
    const resolved = rs.handoffs.filter((h) => h.status !== 'pending').slice(0, 10);

    const pendingEl = $('r-pending-handoffs');
    if (pendingEl) {
      if (!pending.length) {
        pendingEl.innerHTML =
          '<div class="empty-row"><span>No pending verifications.</span></div>';
      } else {
        pendingEl.innerHTML = pending
          .map((h) => {
            const preset = rs.presets[h.category] || { label: h.category, badgeColor: '#a1a1aa' };
            const isCode = h.responseMode === 'code_entry';
            return `
              <div class="r-verify-card">
                <div class="r-verify-head">
                  <span class="row-title-line"><i class="dot" style="background:${esc(preset.badgeColor)}"></i><strong>${esc(preset.label)}</strong></span>
                  <span class="subtle">${esc(h.requester)} · ${esc(formatTime(h.createdAt))}</span>
                </div>
                <div class="row-title-line"><strong>${esc(h.title)}</strong>${h.accountHint ? `<span class="subtle">${esc(h.accountHint)}</span>` : ''}</div>
                ${
                  h.challengeCode
                    ? `<div class="r-challenge-pill"><span class="subtle">Match number</span><span class="r-challenge-num">${esc(h.challengeCode)}</span></div>`
                    : ''
                }
                ${
                  isCode
                    ? `<div class="inline-mini"><label class="sr-only" for="r-hf-code-${esc(h.id)}">Verification code</label><input id="r-hf-code-${esc(h.id)}" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" /><button type="button" class="btn btn-sm" data-r-paste="${esc(h.id)}">Paste</button></div>`
                    : `<label class="sr-only" for="r-hf-code-${esc(h.id)}">Note</label><input id="r-hf-code-${esc(h.id)}" type="text" placeholder="Note (optional)" />`
                }
                <div class="row-end">
                  ${h.deepLink ? `<a class="btn btn-sm" href="${esc(h.deepLink)}" target="_blank" rel="noopener noreferrer">Open ↗</a>` : ''}
                  <button type="button" class="btn btn-danger btn-sm" data-r-resolve="${esc(h.id)}" data-r-res-status="rejected">Reject</button>
                  <button type="button" class="btn btn-primary btn-sm" data-r-resolve="${esc(h.id)}" data-r-res-status="completed">Done</button>
                </div>
              </div>`;
          })
          .join('');

        pendingEl.querySelectorAll('[data-r-paste]').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              const txt = await navigator.clipboard.readText();
              const inp = $(`r-hf-code-${btn.dataset.rPaste}`);
              if (inp) inp.value = txt.trim();
            } catch {
              toast('Paste manually');
            }
          });
        });

        pendingEl.querySelectorAll('[data-r-resolve]').forEach((btn) => {
          btn.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            const id = btn.dataset.rResolve;
            const status = btn.dataset.rResStatus;
            const note = $(`r-hf-code-${id}`)?.value.trim() || null;
            try {
              await rApi(`/api/handoffs/${encodeURIComponent(id)}/resolve`, {
                method: 'POST',
                body: { status, responseNote: note },
              });
              toast(status === 'rejected' ? 'Rejected' : 'Resumed');
              await refreshRelay();
            } catch (err) {
              toast(err.message);
            }
          });
        });
      }
    }

    const resolvedEl = $('r-resolved-handoffs');
    if (resolvedEl) {
      resolvedEl.innerHTML = resolved.length
        ? resolved
            .map(
              (h) => `
                <div class="row-item">
                  <div class="row-title-line">
                    <i class="dot ${h.status === 'rejected' || h.status === 'expired' ? 'red' : 'green'}"></i>
                    <span>${esc(h.title)}</span>
                  </div>
                  <span class="subtle">${esc(h.status)} · ${esc(formatTime(h.resolvedAt || h.createdAt))}</span>
                </div>`,
            )
            .join('')
        : '<div class="empty-row"><span>None yet.</span></div>';
    }
  }

  // ---------- Event Wiring ----------

  function wire() {
    $('relay-retry-btn')?.addEventListener('click', () => void refreshRelay());

    document.querySelectorAll('[data-relay-subview]').forEach((btn) => {
      btn.addEventListener('click', () => switchSubview(btn.dataset.relaySubview));
    });

    $('r-rail-new-btn')?.addEventListener('click', () => switchSubview('bindings'));
    $('r-feed-scope-all')?.addEventListener('click', () => {
      rs.feedScope = 'all';
      renderMonitor();
      void loadDashboard();
    });
    $('r-mobile-channel-select')?.addEventListener('change', (ev) => {
      const val = ev.target.value;
      if (val === '__all__') {
        rs.feedScope = 'all';
      } else {
        rs.feedScope = 'selected';
        rs.activeBindingId = val;
        void loadMessagesOnly(val);
      }
      renderMonitor();
    });

    document.querySelectorAll('[data-r-msg-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        rs.msgFilter = btn.dataset.rMsgFilter || 'all';
        renderStream();
      });
    });

    document.querySelectorAll('[data-r-view-mode]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = rs.feedScope === 'all' ? 'all' : rs.activeBindingId;
        setChannelViewMode(key, btn.dataset.rViewMode || 'brief');
        renderStream();
      });
    });

    const triggerCanvasRename = () => {
      if (rs.feedScope === 'all' || !rs.activeBindingId) return;
      const b = rs.bindings.find((x) => x.id === rs.activeBindingId);
      const titleEl = $('r-canvas-title');
      if (!b || !titleEl) return;
      startInlineRename(titleEl, b.name, (next) => renameBindingById(b.id, next), 48);
    };
    $('r-rename-btn')?.addEventListener('click', triggerCanvasRename);
    $('r-canvas-title')?.addEventListener('dblclick', triggerCanvasRename);

    $('r-inspect-btn')?.addEventListener('click', () => {
      if (!rs.activeBindingId) return;
      if (rs.showContextStrip && rs.activeContext?.binding?.id === rs.activeBindingId) {
        rs.showContextStrip = false;
        renderCanvasHeader();
        return;
      }
      void runBridgeCommand(rs.activeBindingId, { action: 'inspect' });
    });

    $('r-stop-btn')?.addEventListener('click', () => {
      if (!rs.activeBindingId) return;
      void runBridgeCommand(rs.activeBindingId, { action: 'stop_aside' });
    });

    $('r-pause-btn')?.addEventListener('click', async () => {
      if (!rs.activeBindingId) return;
      const b = rs.bindings.find((x) => x.id === rs.activeBindingId);
      if (!b) return;
      if (b.status === 'revoked' || b.status === 'invalid') {
        try {
          await rApi(`/api/bindings/${encodeURIComponent(b.id)}/reconnect`, {
            method: 'POST',
            body: { notifyAside: true },
          });
          toast('Reconnected');
          await refreshRelay();
        } catch (err) {
          toast(err.message);
        }
        return;
      }
      void runBridgeCommand(b.id, { action: b.status === 'active' ? 'pause' : 'resume' });
    });

    $('r-delete-btn')?.addEventListener('click', () => {
      if (rs.feedScope === 'all' || !rs.activeBindingId) return;
      void deleteBindingById(rs.activeBindingId);
    });

    document.querySelectorAll('[data-r-fill-cmd]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const inp = $('r-input');
        if (!inp) return;
        inp.value = btn.dataset.rFillCmd;
        inp.focus();
      });
    });

    document.querySelectorAll('[data-r-quick-cmd]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!rs.activeBindingId) return;
        void runBridgeCommand(rs.activeBindingId, { action: btn.dataset.rQuickCmd });
      });
    });

    $('r-input')?.addEventListener('keydown', (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        $('r-send-form')?.requestSubmit();
      }
    });

    $('r-send-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!rs.activeBindingId) {
        toast('Select a channel');
        return;
      }
      const inp = $('r-input');
      const text = inp?.value.trim() || '';
      if (!text) return;
      inp.value = '';
      const payload = text.startsWith('/')
        ? { command: text }
        : { action: $('r-recipient')?.value || 'send_aside', arg: text };
      await runBridgeCommand(rs.activeBindingId, payload);
    });

    // Bindings pickers
    $('r-reload-live-btn')?.addEventListener('click', () => void loadLiveSessions());
    $('r-pick-left-app')?.addEventListener('change', (ev) => {
      rs.leftApp = ev.target.value === 'aside' ? 'aside' : 'antigravity';
      rs.selectedLeftId = '';
      rs.selectedLeftTitle = '';
      rs.showHiddenLeft = false;
      renderLiveSessions();
    });
    $('r-pick-right-app')?.addEventListener('change', (ev) => {
      rs.rightApp = ev.target.value === 'antigravity' ? 'antigravity' : 'aside';
      rs.selectedRightId = '';
      rs.selectedRightTitle = '';
      rs.showHiddenRight = false;
      renderLiveSessions();
    });
    $('r-left-hidden-toggle')?.addEventListener('click', () => {
      rs.showHiddenLeft = !rs.showHiddenLeft;
      renderLiveSessions();
    });
    $('r-right-hidden-toggle')?.addEventListener('click', () => {
      rs.showHiddenRight = !rs.showHiddenRight;
      renderLiveSessions();
    });

    $('r-create-binding-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!rs.selectedLeftId || !rs.selectedRightId) {
        toast('Pick both sessions');
        return;
      }
      if (rs.leftApp === rs.rightApp && rs.selectedLeftId === rs.selectedRightId) {
        toast('Pick two different sessions');
        return;
      }
      const btn = ev.target.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const ttlRaw = $('r-bind-ttl')?.value.trim();
        const ttlMinutes = ttlRaw ? Number(ttlRaw) : null;
        const res = await rApi('/api/bindings', {
          method: 'POST',
          body: {
            name: $('r-bind-name')?.value.trim() || undefined,
            leftApp: rs.leftApp,
            leftSessionId: rs.selectedLeftId,
            leftTitle: rs.selectedLeftTitle || undefined,
            rightApp: rs.rightApp,
            rightSessionId: rs.selectedRightId,
            rightTitle: rs.selectedRightTitle || undefined,
            direction: $('r-bind-direction')?.value || 'bidirectional',
            antigravityDeliveryMode: $('r-bind-agy-mode')?.value || 'hybrid',
            asideDeliveryMode: $('r-bind-aside-mode')?.value || 'push_resume',
            ttlMinutes: Number.isFinite(ttlMinutes) && ttlMinutes > 0 ? ttlMinutes : null,
          },
        });
        if ($('r-bind-name')) $('r-bind-name').value = '';
        if ($('r-bind-ttl')) $('r-bind-ttl').value = '';
        if (res?.binding?.id) {
          rs.activeBindingId = res.binding.id;
          rs.feedScope = 'selected';
        }
        await refreshRelay();
        switchSubview('monitor');
      } catch (err) {
        toast(err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // Manual Verify trigger
    $('r-create-handoff-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await rApi('/api/handoffs', {
          method: 'POST',
          body: {
            category: $('r-hf-category')?.value || 'github_mobile',
            bindingId: $('r-hf-binding')?.value || undefined,
            title: $('r-hf-title')?.value.trim(),
            accountHint: $('r-hf-account')?.value.trim() || undefined,
            challengeCode: $('r-hf-challenge')?.value.trim() || undefined,
            resumeTarget: $('r-hf-resume')?.value || 'requester',
            instructions: $('r-hf-instructions')?.value.trim() || undefined,
          },
        });
        ev.target.reset();
        toast('Verification requested');
        await refreshRelay();
      } catch (err) {
        toast(err.message);
      }
    });
  }

  function onRelayEvent(evType, payload) {
    if (!rs.online) {
      void refreshRelay();
      return;
    }
    if (
      evType === 'relay:message:created' ||
      evType === 'relay:message:updated'
    ) {
      void loadDashboard();
      if (payload?.bindingId && payload.bindingId === rs.activeBindingId) {
        void loadMessagesOnly(rs.activeBindingId);
      }
    } else if (
      evType === 'relay:binding:created' ||
      evType === 'relay:binding:updated' ||
      evType === 'relay:binding:deleted' ||
      evType === 'relay:handoff:created' ||
      evType === 'relay:handoff:resolved' ||
      evType === 'relay:delivery:failed' ||
      evType === 'relay:session:renamed'
    ) {
      void refreshRelay();
      if (evType === 'relay:session:renamed' && rs.subview === 'bindings') {
        void loadLiveSessions();
      }
    }
  }

  function openRelayBindings() {
    if (typeof onSwitchToRelayTab === 'function') onSwitchToRelayTab();
    switchSubview('bindings');
  }

  wire();
  return {
    refreshRelay,
    loadLiveSessions,
    onRelayEvent,
    switchSubview,
    openRelayBindings,
  };
}
