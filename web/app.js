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

const TOKEN_KEY = 'agaside_auth_token';
const VIEW_MODE_PREFIX = 'bridge_view_mode_';

function getChannelViewMode(bindingId) {
  const scope = bindingId || 'all';
  const key = `${VIEW_MODE_PREFIX}${scope}`;
  const saved = localStorage.getItem(key);
  if (saved === 'summary' || saved === 'brief' || saved === 'full') return saved;
  // UX-3: Default per-channel view to Brief; global "all" feed defaults to Summary.
  return scope === 'all' ? 'summary' : 'brief';
}

function setChannelViewMode(bindingId, mode) {
  const scope = bindingId || 'all';
  const key = `${VIEW_MODE_PREFIX}${scope}`;
  const valid = mode === 'full' || mode === 'brief' || mode === 'summary' ? mode : 'brief';
  localStorage.setItem(key, valid);
}

// M1: Operator desktop auth uses HttpOnly SameSite=Strict cookie; mobile uses paired device bearer token.
const state = {
  token: localStorage.getItem(TOKEN_KEY) || '',
  status: null,
  presets: {},
  bindings: [],
  handoffs: [],
  audit: [],
  devices: [],
  liveAgy: [],
  liveAside: [],
  liveAgyCached: false,
  leftApp: 'antigravity',
  rightApp: 'aside',
  selectedLeftId: '',
  selectedLeftTitle: '',
  selectedRightId: '',
  selectedRightTitle: '',
  showHiddenLeft: false,
  showHiddenRight: false,
  activeRelayBindingId: '',
  relayMessages: [],
  activeDigest: null,
  editingDigest: false,
  msgFilter: 'all',
  expandedMsgIds: new Set(),
  dashboardBridges: [],
  globalFeed: [],
  feedScope: 'selected',
  activeContext: null,
  showContextStrip: false,
  ws: null,
  wsReconnectTimer: null,
  wsOfflineTimer: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 2600);
}

function formatTime(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (state.token) {
    headers['Authorization'] = `Bearer ${state.token}`;
  }
  const res = await fetch(path, {
    ...opts,
    credentials: 'same-origin',
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    $('pair-gate').classList.remove('hidden');
    throw new Error(data.error || 'Auth required');
  }
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function switchTab(tabName) {
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
  if (tabName === 'relay') {
    void loadDashboard();
    if (state.activeRelayBindingId) {
      void loadBridgeContext(state.activeRelayBindingId, false);
    }
  } else if (tabName === 'bindings' && state.liveAgy.length === 0) {
    void loadLiveSessions();
  }
}

function notifyMobile(title, body) {
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(title, { body, icon: '/icon.svg', tag: 'bridge-verify' });
  }
  if (navigator.vibrate) navigator.vibrate([100, 50, 100]);
}

// ---------- Inline Rename Helpers ----------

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
      showToast(err?.message || 'Rename failed');
    }
  };

  for (const evt of ['click', 'dblclick', 'mousedown']) {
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

async function renameBindingById(bindingId, nextName) {
  const res = await api(`/api/bindings/${encodeURIComponent(bindingId)}`, {
    method: 'PATCH',
    body: { name: nextName },
  });
  showToast(`Renamed → ${res.binding?.name || nextName}`);
  await Promise.all([refreshAll(), loadDashboard()]);
}

function openConfirmDialog({ title, message, confirmLabel = 'Delete' }) {
  const modal = $('confirm-modal');
  const titleEl = $('confirm-modal-title');
  const bodyEl = $('confirm-modal-body');
  const cancelBtn = $('confirm-modal-cancel');
  const okBtn = $('confirm-modal-ok');
  if (!modal || !titleEl || !bodyEl || !cancelBtn || !okBtn) {
    return Promise.resolve(false);
  }
  titleEl.textContent = title;
  bodyEl.textContent = message;
  okBtn.textContent = confirmLabel;
  modal.classList.remove('hidden');
  cancelBtn.focus();

  return new Promise((resolve) => {
    const cleanup = (result) => {
      modal.classList.add('hidden');
      cancelBtn.removeEventListener('click', onCancel);
      okBtn.removeEventListener('click', onOk);
      modal.removeEventListener('click', onBackdrop);
      document.removeEventListener('keydown', onKey);
      resolve(result);
    };
    const onCancel = () => cleanup(false);
    const onOk = () => cleanup(true);
    const onBackdrop = (ev) => {
      if (ev.target === modal) cleanup(false);
    };
    const onKey = (ev) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        cleanup(false);
      }
    };
    cancelBtn.addEventListener('click', onCancel);
    okBtn.addEventListener('click', onOk);
    modal.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKey);
  });
}

async function deleteBindingById(bindingId) {
  if (!bindingId) return;
  const binding =
    state.dashboardBridges.find((x) => x.id === bindingId) ||
    state.bindings.find((x) => x.id === bindingId);
  const label = binding?.name || bindingId.slice(0, 8);
  const confirmed = await openConfirmDialog({
    title: 'Delete channel',
    message: `Delete "${label}"? Its channel token will be revoked and its relay messages deleted.`,
    confirmLabel: 'Delete',
  });
  if (!confirmed) return;

  try {
    await api(`/api/bindings/${encodeURIComponent(bindingId)}`, {
      method: 'DELETE',
    });
    const wasSelected = state.activeRelayBindingId === bindingId;
    if (wasSelected) {
      state.activeRelayBindingId = '';
      state.activeContext = null;
      state.activeDigest = null;
      state.relayMessages = [];
      state.editingDigest = false;
      state.showContextStrip = false;
    }
    await Promise.all([refreshAll(), loadDashboard()]);
    if (wasSelected && state.activeRelayBindingId) {
      await loadBridgeContext(state.activeRelayBindingId, false);
    }
  } catch (err) {
    showToast(err?.message || 'Delete failed');
  }
}

function bindingEndpoints(b) {
  const leftApp = b.leftApp || 'antigravity';
  const rightApp = b.rightApp || 'aside';
  const leftSessionId = b.leftSessionId || b.antigravityConversationId || '';
  const rightSessionId = b.rightSessionId || b.asideSessionId || '';
  const leftTitle =
    b.leftTitle ||
    b.antigravityTitle ||
    b.leftLive?.title ||
    (leftApp === 'antigravity' ? b.antigravityLive?.title : b.asideLive?.title) ||
    'Untitled';
  const rightTitle =
    b.rightTitle ||
    b.asideTitle ||
    b.rightLive?.title ||
    (rightApp === 'aside' ? b.asideLive?.title : b.antigravityLive?.title) ||
    'Untitled';
  return {
    leftApp,
    leftSessionId,
    leftTitle,
    rightApp,
    rightSessionId,
    rightTitle,
    sameApp: leftApp === rightApp,
    hasAside: leftApp === 'aside' || rightApp === 'aside',
    hasAgy: leftApp === 'antigravity' || rightApp === 'antigravity',
  };
}

function appShortLabel(app) {
  return app === 'antigravity' ? 'Antigravity' : 'Aside';
}

async function renameLiveSession(app, sessionId, nextTitle) {
  const res = await api(
    `/api/sessions/${encodeURIComponent(app)}/${encodeURIComponent(sessionId)}`,
    {
      method: 'PATCH',
      body: { title: nextTitle },
    },
  );
  if (state.leftApp === app && state.selectedLeftId === sessionId) {
    state.selectedLeftTitle = res.title || nextTitle;
  }
  if (state.rightApp === app && state.selectedRightId === sessionId) {
    state.selectedRightTitle = res.title || nextTitle;
  }
  showToast(`Renamed → ${res.title || nextTitle}`);
  await Promise.all([refreshAll(), loadDashboard()]);
}

// ---------- Monitor ----------

function renderMonitor() {
  const listEl = $('monitor-bridge-cards');
  const allBtn = $('feed-scope-all');
  if (allBtn) allBtn.classList.toggle('selected', state.feedScope === 'all');

  const bridges = state.dashboardBridges.length
    ? state.dashboardBridges
    : state.bindings;

  if (!listEl) return;
  if (bridges.length === 0) {
    listEl.innerHTML = '<div class="muted" style="padding:8px">No channels</div>';
    $('canvas-title').textContent = 'No channels';
    $('canvas-meta').textContent = '';
    $('canvas-actions').classList.add('hidden');
    $('bridge-context-panel').classList.add('hidden');
    renderStream();
    return;
  }

  listEl.innerHTML = bridges
    .map((b) => {
      const selected =
        state.feedScope === 'selected' && b.id === state.activeRelayBindingId;
      const dotClass =
        b.status === 'active'
          ? 'green'
          : b.status === 'paused'
            ? 'amber'
            : b.status === 'invalid'
              ? 'red'
              : '';
      const ep = bindingEndpoints(b);
      const subLine =
        b.status === 'invalid'
          ? `Invalid · ${b.invalidReason || 'Session archived or deleted'}`
          : ep.sameApp
            ? `${appShortLabel(ep.leftApp)}: ${ep.leftTitle} ⇄ ${ep.rightTitle}`
            : `${ep.leftTitle} ⇄ ${ep.rightTitle}`;

      return `
        <div role="button" tabindex="0" class="rail-item ${selected ? 'selected' : ''}" data-select-bridge="${escapeHtml(b.id)}">
          <div class="rail-item-top">
            <span class="rail-item-title"><i class="dot ${dotClass}" style="margin-right:6px;flex-shrink:0"></i><span class="rail-item-title-text renameable-text" data-rail-bridge-name="${escapeHtml(b.id)}" title="${escapeHtml(b.name)} (double-click to rename)">${escapeHtml(b.name)}</span></span>
            <span class="rail-item-right">
              <button type="button" class="icon-rename-btn" data-rail-rename-bridge="${escapeHtml(b.id)}" title="Rename channel" aria-label="Rename ${escapeHtml(b.name)}">✎</button>
              <button type="button" class="icon-rename-btn icon-delete-btn" data-rail-delete-bridge="${escapeHtml(b.id)}" title="Delete channel" aria-label="Delete ${escapeHtml(b.name)}">×</button>
              ${b.pendingHandoffs ? `<span class="count-dot">${b.pendingHandoffs}</span>` : `<span class="muted">${b.lastMessage ? formatTime(b.lastMessage.createdAt) : ''}</span>`}
            </span>
          </div>
          <div class="rail-item-sub">${escapeHtml(subLine)}</div>
        </div>`;
    })
    .join('');

  const triggerRailBridgeRename = (id) => {
    const b =
      state.dashboardBridges.find((x) => x.id === id) ||
      state.bindings.find((x) => x.id === id);
    const titleEl = listEl.querySelector(`[data-rail-bridge-name="${CSS.escape(id)}"]`);
    if (!b || !titleEl) return;
    startInlineRename(titleEl, b.name, (next) => renameBindingById(id, next), 48);
  };

  listEl.querySelectorAll('[data-select-bridge]').forEach((row) => {
    row.addEventListener('click', (ev) => {
      if (
        ev.target.closest('[data-rail-rename-bridge]') ||
        ev.target.closest('[data-rail-delete-bridge]') ||
        ev.target.closest('.inline-rename-input')
      ) {
        return;
      }
      state.feedScope = 'selected';
      state.activeRelayBindingId = row.dataset.selectBridge;
      $('relay-binding-select').value = state.activeRelayBindingId;
      renderMonitor();
      void loadBridgeContext(state.activeRelayBindingId, false);
    });
    row.addEventListener('keydown', (ev) => {
      if (ev.target.closest('.inline-rename-input')) return;
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        state.feedScope = 'selected';
        state.activeRelayBindingId = row.dataset.selectBridge;
        $('relay-binding-select').value = state.activeRelayBindingId;
        renderMonitor();
        void loadBridgeContext(state.activeRelayBindingId, false);
      }
    });
  });

  listEl.querySelectorAll('[data-rail-rename-bridge]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      triggerRailBridgeRename(btn.dataset.railRenameBridge);
    });
  });

  listEl.querySelectorAll('[data-rail-delete-bridge]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      void deleteBindingById(btn.dataset.railDeleteBridge);
    });
  });

  listEl.querySelectorAll('[data-rail-bridge-name]').forEach((span) => {
    span.addEventListener('dblclick', (ev) => {
      ev.stopPropagation();
      triggerRailBridgeRename(span.dataset.railBridgeName);
    });
  });

  renderCanvasHeader();
  renderStream();
}

function renderCanvasHeader() {
  const actionsEl = $('canvas-actions');
  const stripEl = $('bridge-context-panel');

  if (state.feedScope === 'all') {
    $('canvas-title').textContent = 'All activity';
    $('canvas-meta').textContent = `${state.bindings.filter((b) => b.status === 'active').length} active`;
    actionsEl.classList.add('hidden');
    stripEl.classList.add('hidden');
    return;
  }

  const bridge =
    state.dashboardBridges.find((b) => b.id === state.activeRelayBindingId) ||
    state.bindings.find((b) => b.id === state.activeRelayBindingId);

  if (!bridge) {
    $('canvas-title').textContent = 'Select a channel';
    $('canvas-meta').textContent = '';
    actionsEl.classList.add('hidden');
    stripEl.classList.add('hidden');
    return;
  }

  const ctx =
    state.activeContext && state.activeContext.binding?.id === bridge.id
      ? state.activeContext
      : null;
  const ep = bindingEndpoints(bridge);
  const hops = ctx?.hops || bridge.hops || { used: 0, max: 6 };

  const leftTitle = ctx?.left?.title || ep.leftTitle;
  const rightTitle = ctx?.right?.title || ep.rightTitle;

  $('canvas-title').textContent = bridge.name;
  $('canvas-meta').textContent =
    bridge.status === 'invalid'
      ? `Invalid · ${bridge.invalidReason || 'Session archived or deleted'}`
      : ep.sameApp
        ? `${appShortLabel(ep.leftApp)}: ${leftTitle} ⇄ ${rightTitle}`
        : `${leftTitle} ⇄ ${rightTitle}`;
  actionsEl.classList.remove('hidden');

  $('ctx-hops-pill').textContent = `${hops.used}/${hops.max}`;
  $('ctx-stop-btn')?.classList.toggle('hidden', !ep.hasAside || bridge.status === 'invalid');
  $('ctx-pause-btn').textContent =
    bridge.status === 'active'
      ? 'Pause'
      : bridge.status === 'revoked' || bridge.status === 'invalid'
        ? 'Reconnect'
        : 'Resume';

  // Sync composer target select & Aside-only quick chips to the selected channel's endpoints
  const recSel = $('relay-recipient');
  if (recSel) {
    const prevVal = recSel.value;
    const opts = ep.sameApp
      ? [
          { value: 'send_left', label: leftTitle },
          { value: 'send_right', label: rightTitle },
          { value: 'send_both', label: 'Both' },
          ...(ep.hasAside
            ? [
                { value: 'steer', label: 'Steer' },
                { value: 'queue', label: 'Queue' },
              ]
            : []),
        ]
      : [
          { value: 'send_aside', label: 'Aside' },
          { value: 'send_agy', label: 'Antigravity' },
          { value: 'send_both', label: 'Both' },
          { value: 'steer', label: 'Steer' },
          { value: 'queue', label: 'Queue' },
        ];
    recSel.innerHTML = opts
      .map((o) => `<option value="${escapeHtml(o.value)}">${escapeHtml(o.label)}</option>`)
      .join('');
    recSel.value = opts.some((o) => o.value === prevVal) ? prevVal : opts[0].value;
  }
  document.querySelectorAll('[data-fill-cmd="/steer "], [data-fill-cmd="/queue "]').forEach((chip) => {
    chip.classList.toggle('hidden', !ep.hasAside);
  });

  stripEl.classList.toggle('hidden', !state.showContextStrip);
  if (state.showContextStrip) {
    const renderCell = (side, dotId, titleId, stateId, bodyId) => {
      const sideCtx = side === 'left' ? ctx?.left : ctx?.right;
      const sideApp = side === 'left' ? ep.leftApp : ep.rightApp;
      const sideLive = side === 'left' ? bridge.leftLive : bridge.rightLive;
      const rawState =
        sideApp === 'antigravity'
          ? sideCtx?.runState || sideCtx?.state || sideLive?.runState || 'idle'
          : sideCtx?.status || sideCtx?.state || sideLive?.status || 'idle';
      const normState = String(rawState).replace('RUN_STATE_', '').toLowerCase();
      const label = sideCtx?.title || (side === 'left' ? leftTitle : rightTitle) || appShortLabel(sideApp);
      const summary =
        sideCtx?.summary ||
        (sideApp === 'antigravity'
          ? sideLive?.summary || 'No summary'
          : 'No summary');
      $(dotId).className = `dot ${normState === 'running' ? 'green' : ''}`;
      $(titleId).textContent = `${appShortLabel(sideApp)} · ${label}`;
      $(stateId).textContent = normState;
      $(bodyId).textContent = summary;
    };
    renderCell('left', 'ctx-agy-dot', 'ctx-agy-title', 'ctx-agy-state', 'ctx-agy-summary');
    renderCell('right', 'ctx-aside-dot', 'ctx-aside-title', 'ctx-aside-state', 'ctx-aside-answer');
  }
}

function renderThreadDigest() {
  const panel = $('thread-digest-panel');
  const toolbar = $('stream-toolbar');
  if (!panel || !toolbar) return;

  const isGlobal = state.feedScope === 'all';
  const hasScope = isGlobal || Boolean(state.activeRelayBindingId);
  toolbar.classList.toggle('hidden', !hasScope);

  if (hasScope) {
    const mode = getChannelViewMode(isGlobal ? 'all' : state.activeRelayBindingId);
    toolbar.querySelectorAll('[data-view-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.viewMode === mode);
    });
    toolbar.querySelectorAll('[data-msg-filter]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.msgFilter === state.msgFilter);
    });
  }

  if (isGlobal || !state.activeRelayBindingId) {
    panel.classList.add('hidden');
    return;
  }

  // U7: If digest hasn't loaded or older relay has no /digest route, show clean empty state with Generate action
  if (!state.activeDigest) {
    panel.classList.remove('hidden');
    panel.innerHTML = `
      <div class="digest-inner">
        <div class="digest-head">
          <div class="digest-goal">
            <span class="type-chip">Digest</span>
            <span class="muted">No thread digest yet for this channel.</span>
          </div>
          <button type="button" class="btn btn-xs" id="digest-generate-btn">Generate</button>
        </div>
      </div>`;
    $('digest-generate-btn')?.addEventListener('click', async () => {
      try {
        const res = await api(
          `/api/bindings/${encodeURIComponent(state.activeRelayBindingId)}/digest`,
        );
        state.activeDigest = res.digest || buildClientFallbackDigest();
      } catch {
        state.activeDigest = buildClientFallbackDigest();
      }
      renderThreadDigest();
    });
    return;
  }

  const d = state.activeDigest;
  panel.classList.remove('hidden');

  const renderEntryList = (items, emptyText) => {
    if (!items || items.length === 0) {
      return `<div class="muted">${escapeHtml(emptyText)}</div>`;
    }
    return `<ul class="digest-list">${items
      .map(
        (it) =>
          `<li>${escapeHtml(it.text)} ${it.who || it.when ? `<span class="digest-who">(${escapeHtml([it.who, it.when].filter(Boolean).join(', '))})</span>` : ''}</li>`,
      )
      .join('')}</ul>`;
  };

  const nextLines = [
    ...(d.nextActions?.antigravity || []).map((t) => ({ who: 'Antigravity', text: t })),
    ...(d.nextActions?.aside || []).map((t) => ({ who: 'Aside', text: t })),
    ...(d.nextActions?.operator || []).map((t) => ({ who: 'Abe', text: t })),
  ];

  const editFormHtml = state.editingDigest
    ? `
      <form id="digest-edit-form" class="digest-edit-form">
        <label class="field">
          <span>Goal</span>
          <input id="digest-goal-input" type="text" value="${escapeHtml(d.goal || '')}" />
        </label>
        <div class="grid-2">
          <label class="field">
            <span>Decisions (one per line)</span>
            <textarea id="digest-decisions-input">${escapeHtml((d.decisions || []).map((x) => x.text).join('\n'))}</textarea>
          </label>
          <label class="field">
            <span>Open questions (one per line)</span>
            <textarea id="digest-open-input">${escapeHtml((d.openQuestions || []).map((x) => x.text).join('\n'))}</textarea>
          </label>
        </div>
        <div class="row-end">
          ${d.pinned ? '<button type="button" class="btn btn-xs" id="digest-reset-btn">Reset to auto</button>' : ''}
          <button type="button" class="btn btn-xs" id="digest-cancel-btn">Cancel</button>
          <button type="submit" class="btn btn-primary btn-xs">Pin digest</button>
        </div>
      </form>`
    : '';

  panel.innerHTML = `
    <div class="digest-inner">
      <div class="digest-head">
        <div class="digest-goal" title="${escapeHtml(d.goal || '')}">
          <span class="type-chip">${d.pinned ? 'Pinned' : 'Digest'}</span>
          <span class="digest-goal-text">${escapeHtml(d.goal || 'Channel digest')}</span>
        </div>
        <div class="msg-head-right">
          <span class="muted">${d.lastActivityAt ? `Updated ${formatTime(d.lastActivityAt)}` : ''}</span>
          <button type="button" class="btn btn-xs" id="digest-edit-toggle">${state.editingDigest ? 'Close' : 'Edit'}</button>
        </div>
      </div>
      ${
        state.editingDigest
          ? editFormHtml
          : `
      <div class="digest-grid">
        <div class="digest-col">
          <div class="digest-label">Decisions</div>
          ${renderEntryList(d.decisions, 'None yet')}
        </div>
        <div class="digest-col">
          <div class="digest-label">Open / Blockers</div>
          ${renderEntryList([...(d.blockers || []), ...(d.openQuestions || [])], 'None')}
        </div>
        <div class="digest-col">
          <div class="digest-label">Next actions</div>
          ${
            nextLines.length === 0
              ? '<div class="muted">None</div>'
              : `<ul class="digest-list">${nextLines
                  .map(
                    (n) =>
                      `<li><span class="digest-who">${escapeHtml(n.who)}:</span> ${escapeHtml(n.text)}</li>`,
                  )
                  .join('')}</ul>`
          }
        </div>
      </div>`
      }
    </div>`;

  $('digest-edit-toggle')?.addEventListener('click', () => {
    state.editingDigest = !state.editingDigest;
    renderThreadDigest();
  });
  $('digest-cancel-btn')?.addEventListener('click', () => {
    state.editingDigest = false;
    renderThreadDigest();
  });
  $('digest-reset-btn')?.addEventListener('click', async () => {
    try {
      const res = await api(
        `/api/bindings/${encodeURIComponent(state.activeRelayBindingId)}/digest`,
        { method: 'PATCH', body: { reset: true } },
      );
      state.activeDigest = res.digest;
      state.editingDigest = false;
      renderThreadDigest();
      showToast('Digest reset to auto');
    } catch (err) {
      showToast(err.message);
    }
  });
  $('digest-edit-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const parseLines = (val) =>
      String(val || '')
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
        .map((text) => ({
          text,
          who: 'Abe',
          when: new Date().toLocaleDateString('en-US', {
            month: 'short',
            day: 'numeric',
          }),
        }));
    try {
      const res = await api(
        `/api/bindings/${encodeURIComponent(state.activeRelayBindingId)}/digest`,
        {
          method: 'PATCH',
          body: {
            goal: $('digest-goal-input')?.value.trim() || d.goal,
            decisions: parseLines($('digest-decisions-input')?.value),
            openQuestions: parseLines($('digest-open-input')?.value),
            pinned: true,
          },
        },
      );
      state.activeDigest = res.digest;
      state.editingDigest = false;
      renderThreadDigest();
      showToast('Digest pinned');
    } catch (err) {
      showToast(err.message);
    }
  });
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

// U1/U3: Client-side fallback summary when talking to an older relay that omits summaryInfo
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

function buildClientFallbackDigest() {
  const msgs = state.relayMessages || [];
  const decisions = [];
  const blockers = [];
  for (const m of msgs) {
    const info = m.summaryInfo || deriveFallbackSummary(m);
    if (info.messageType === 'decision') {
      decisions.push({ text: info.headline, who: m.sender, when: formatTime(m.createdAt) });
    } else if (info.messageType === 'blocker') {
      blockers.push({ text: info.headline, who: m.sender, when: formatTime(m.createdAt) });
    }
  }
  const latestDirective = [...msgs].reverse().find((m) => m.sender === 'operator' || m.sender === 'mobile');
  const firstSubstantive = msgs.find((m) => (m.body || '').trim().length > 8);
  const goal = latestDirective
    ? deriveFallbackSummary(latestDirective).headline
    : firstSubstantive
      ? deriveFallbackSummary(firstSubstantive).headline
      : 'Channel digest';
  return {
    bindingId: state.activeRelayBindingId,
    goal,
    decisions: decisions.slice(-4),
    openQuestions: [],
    blockers: blockers.slice(-4),
    nextActions: { antigravity: [], aside: [], operator: [] },
    lastActivityAt: msgs.at(-1)?.createdAt || new Date().toISOString(),
    pinned: false,
  };
}

function matchesMessageFilter(m) {
  const f = state.msgFilter;
  if (f === 'all') return true;
  const info = m.summaryInfo || deriveFallbackSummary(m);
  const type = info.messageType || 'status';
  if (f === 'decisions') return type === 'decision';
  if (f === 'blockers') return type === 'blocker';
  if (f === 'abe') return m.sender === 'operator' || m.sender === 'mobile';
  return true;
}

function renderStream() {
  renderThreadDigest();
  const el = $('relay-messages');
  const isGlobal = state.feedScope === 'all';
  const rawList = isGlobal ? state.globalFeed : state.relayMessages;

  if (!isGlobal && !state.activeRelayBindingId) {
    el.innerHTML =
      '<div class="empty-state"><div>Bind two sessions to start.</div><button type="button" class="btn btn-primary btn-sm" id="empty-go-bindings" style="margin-top:10px">New binding</button></div>';
    $('empty-go-bindings')?.addEventListener('click', () => switchTab('bindings'));
    return;
  }
  if (rawList.length === 0) {
    el.innerHTML = '<div class="empty-state">No messages yet.</div>';
    return;
  }

  const list = rawList.filter(matchesMessageFilter);
  if (list.length === 0) {
    el.innerHTML = '<div class="empty-state">No messages match this filter.</div>';
    return;
  }

  const viewMode = getChannelViewMode(isGlobal ? 'all' : state.activeRelayBindingId);

  const labelFor = (s) =>
    s === 'antigravity'
      ? 'Antigravity'
      : s === 'aside'
        ? 'Aside'
        : s === 'mobile'
          ? 'Mobile'
          : s === 'operator'
            ? 'Abe'
            : 'System';

  const activeBinding = !isGlobal
    ? state.dashboardBridges.find((b) => b.id === state.activeRelayBindingId) ||
      state.bindings.find((b) => b.id === state.activeRelayBindingId)
    : null;

  const endpointNameForSide = (b, side) => {
    if (!b) return null;
    const ep = bindingEndpoints(b);
    if (side === 'left') return `${appShortLabel(ep.leftApp)} (${ep.leftTitle})`;
    if (side === 'right') return `${appShortLabel(ep.rightApp)} (${ep.rightTitle})`;
    return null;
  };

  const senderLabelFor = (m) => {
    const b = activeBinding || state.bindings.find((x) => x.id === m.bindingId);
    if (b && bindingEndpoints(b).sameApp && (m.metadata?.senderSide === 'left' || m.metadata?.senderSide === 'right')) {
      return endpointNameForSide(b, m.metadata.senderSide) || labelFor(m.sender);
    }
    return labelFor(m.sender);
  };

  const recipientLabelFor = (m) => {
    const b = activeBinding || state.bindings.find((x) => x.id === m.bindingId);
    if (
      (m.sender === 'operator' || m.sender === 'mobile') &&
      (!m.recipient || m.recipient === 'system' || m.recipient === 'both')
    ) {
      if (b) {
        const ep = bindingEndpoints(b);
        return ep.sameApp
          ? `${ep.leftTitle} + ${ep.rightTitle}`
          : 'Aside + Antigravity';
      }
      return 'Aside + Antigravity';
    }
    if (b && bindingEndpoints(b).sameApp && (m.metadata?.targetSide === 'left' || m.metadata?.targetSide === 'right')) {
      return endpointNameForSide(b, m.metadata.targetSide) || labelFor(m.recipient);
    }
    return labelFor(m.recipient);
  };

  // U3: Pin Abe's latest active directive until a subsequent message carries [BRIDGE_DONE]
  let pinnedDirectiveHtml = '';
  const lastDirIdx = [...rawList]
    .map((x, idx) => ({ x, idx }))
    .reverse()
    .find(({ x }) => x.sender === 'operator' || x.sender === 'mobile')?.idx;
  if (typeof lastDirIdx === 'number') {
    const resolvedAfter = rawList
      .slice(lastDirIdx + 1)
      .some((x) => /\[BRIDGE_DONE\]/i.test(String(x.body || '')));
    if (!resolvedAfter) {
      const dirMsg = rawList[lastDirIdx];
      const dirInfo = dirMsg.summaryInfo || deriveFallbackSummary(dirMsg);
      pinnedDirectiveHtml = `
        <div class="pinned-directive">
          <span class="type-chip type-directive">Directive</span>
          <span class="pinned-directive-text">${escapeHtml(dirInfo.headline)}</span>
          <span class="muted">Abe → ${escapeHtml(recipientLabelFor(dirMsg))} · ${formatTime(dirMsg.createdAt)}</span>
        </div>`;
    }
  }

  const failedBanner = $('failed-delivery-banner');
  if (failedBanner) {
    const failedList = state.status?.failedDeliveries || [];
    const globalHeld = state.status?.heldDeliveries || [];
    const heldList = isGlobal
      ? globalHeld
      : rawList.filter((m) => m.metadata?.heldReason && m.deliveryState === null);
    if (heldList.length > 0) {
      failedBanner.classList.remove('hidden');
      const reasonCode = heldList[0].heldReason || heldList[0].metadata?.heldReason;
      const reasonTxt =
        reasonCode === 'auto_hop_cap'
          ? 'Automatic relay limit reached.'
          : 'Hourly send limit reached.';
      const heldBindingIds = isGlobal
        ? Array.from(new Set(heldList.map((m) => m.bindingId).filter(Boolean)))
        : [state.activeRelayBindingId].filter(Boolean);
      const actionButtons = heldBindingIds
        .slice(0, 3)
        .map((bid) => {
          const b = state.bindings.find((item) => item.id === bid);
          const label = isGlobal && b ? `Continue (${b.name})` : 'Continue';
          return `<button type="button" class="btn btn-primary btn-xs" data-continue-binding="${escapeHtml(bid)}">${escapeHtml(label)}</button>`;
        })
        .join('');
      failedBanner.innerHTML = `
        <span><strong>${heldList.length}</strong> message(s) held (${escapeHtml(reasonTxt)})</span>
        <div class="failed-banner-actions">${actionButtons}</div>`;
      failedBanner.querySelectorAll('[data-continue-binding]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          try {
            await api(
              `/api/bindings/${encodeURIComponent(btn.dataset.continueBinding)}/continue`,
              { method: 'POST', body: {} },
            );
            await Promise.all([refreshAll(), loadDashboard()]);
          } catch (err) {
            showToast(err.message);
          }
        });
      });
    } else if (failedList.length > 0) {
      failedBanner.classList.remove('hidden');
      failedBanner.innerHTML = `
        <span><strong>${failedList.length}</strong> message(s) failed delivery after 10 min retries.</span>
        <div class="failed-banner-actions">
          ${failedList
            .slice(0, 3)
            .map(
              (f) =>
                `<button type="button" class="btn btn-xs" data-retry-msg="${escapeHtml(f.id)}" title="${escapeHtml(f.deliveryDetail || '')}">Retry now (${escapeHtml(f.id.slice(-6))})</button>`,
            )
            .join('')}
        </div>`;
      failedBanner.querySelectorAll('[data-retry-msg]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          try {
            await api(`/api/messages/${encodeURIComponent(btn.dataset.retryMsg)}/retry`, {
              method: 'POST',
              body: '{}',
            });
            showToast('Re-queued for delivery');
            await Promise.all([refreshAll(), loadDashboard()]);
          } catch (err) {
            showToast(err.message);
          }
        });
      });
    } else {
      failedBanner.classList.add('hidden');
      failedBanner.innerHTML = '';
    }
  }

  el.innerHTML =
    pinnedDirectiveHtml +
    list
      .map((m) => {
        const isHeld = Boolean(m.metadata?.heldReason) && !m.deliveryState;
        const st = isHeld ? 'held' : (m.deliveryState || m.deliveryStatus);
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
        const retryBtn =
          st === 'failed'
            ? `<button type="button" class="btn btn-xs" data-retry-msg="${escapeHtml(m.id)}">Retry now</button>`
            : '';
        const info = m.summaryInfo || deriveFallbackSummary(m);
        const effectiveType =
          m.sender === 'operator' || m.sender === 'mobile'
            ? info.messageType === 'note' || info.messageType === 'status'
              ? 'directive'
              : info.messageType
            : info.messageType;
        const cleanBodyText = stripSummaryPrefixAndMd(m.body);
        const isExpanded = viewMode === 'full' || state.expandedMsgIds.has(m.id);
        const briefText = info.brief || info.headline;
        const briefHidden = Number(info.briefHidden ?? 0);
        // U2 / UX-3: Show "Show full" in Summary when body exceeds headline, or in Brief when anything was trimmed
        const isLongBody =
          viewMode === 'brief'
            ? briefHidden > 0 || cleanBodyText.length > briefText.length + 24 || /```|\|.+\|/.test(String(m.body || ''))
            : cleanBodyText.length > info.headline.length + 12 ||
              String(m.body || '').includes('\n') ||
              /```|\|.+\|/.test(String(m.body || ''));
        const showSummaryHeader = viewMode === 'summary';
        const showBriefBlock = viewMode === 'brief' && !isExpanded;

        const chipsHtml = (info.chips || [])
          .filter((c) => !(c.kind === 'done' && effectiveType === 'done'))
          .map((c) => {
            if (c.kind === 'done') {
              return `<span class="detail-chip detail-chip-done" title="Exchange complete">DONE</span>`;
            }
            if (c.kind === 'meta') {
              return `<span class="detail-chip detail-chip-meta">${escapeHtml(c.label)}</span>`;
            }
            return `<button type="button" class="detail-chip" data-copy-chip="${escapeHtml(c.value)}" title="Copy ${escapeHtml(c.value)}">${escapeHtml(c.label)}</button>`;
          })
          .join('');

        const toggleBtn =
          (showSummaryHeader || viewMode === 'brief') && isLongBody
            ? `<button type="button" class="btn btn-xs" data-toggle-msg="${escapeHtml(m.id)}">${isExpanded ? 'Collapse' : 'Show full'}</button>`
            : '';

        const renderedBody = isExpanded
          ? `<div class="md-body ${showSummaryHeader ? '' : 'md-direct'}">${renderSafeMarkdown(m.body)}</div>`
          : showBriefBlock
            ? `<pre class="msg-brief">${escapeHtml(briefText)}</pre>`
            : '';

        return `
        <article class="msg msg-${escapeHtml(m.sender)}" data-msg-id="${escapeHtml(m.id)}">
          <div class="msg-head">
            <span class="msg-head-left">
              ${isGlobal && m.bindingName ? `<span class="mono-tag">${escapeHtml(m.bindingName)}</span>` : ''}
              <span class="msg-sender">${escapeHtml(senderLabelFor(m))}</span>
              <span>→ ${escapeHtml(recipientLabelFor(m))}</span>
              <span class="type-chip type-${escapeHtml(effectiveType)}">${escapeHtml(effectiveType)}</span>
            </span>
            <span class="msg-head-right" title="${escapeHtml(m.deliveryDetail || '')}">
              <span>${escapeHtml(statusShort)} · ${formatTime(m.createdAt)}</span>
            </span>
          </div>
          ${
            showSummaryHeader
              ? `<div class="msg-headline">${escapeHtml(info.headline)}</div>`
              : ''
          }
          ${
            chipsHtml || toggleBtn || retryBtn
              ? `<div class="msg-meta-row">
                   <div class="msg-chips">${chipsHtml}</div>
                   <div style="display:flex;gap:6px;align-items:center">${retryBtn}${toggleBtn}</div>
                 </div>`
              : ''
          }
          ${renderedBody}
        </article>`;
      })
      .join('');

  el.querySelectorAll('[data-toggle-msg]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.toggleMsg;
      if (state.expandedMsgIds.has(id)) {
        state.expandedMsgIds.delete(id);
      } else {
        state.expandedMsgIds.add(id);
      }
      renderStream();
    });
  });

  el.querySelectorAll('[data-retry-msg]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await api(`/api/messages/${encodeURIComponent(btn.dataset.retryMsg)}/retry`, {
          method: 'POST',
          body: '{}',
        });
        showToast('Re-queued for delivery');
        await Promise.all([refreshAll(), loadDashboard()]);
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  el.querySelectorAll('[data-copy-chip]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await navigator.clipboard
        .writeText(btn.dataset.copyChip || '')
        .catch(() => undefined);
      showToast('Copied');
    });
  });

  el.querySelectorAll('[data-copy-path]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await navigator.clipboard
        .writeText(btn.dataset.copyPath || '')
        .catch(() => undefined);
      showToast('Path copied');
    });
  });

  el.querySelectorAll('.md-copy-code').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const code = btn.closest('.md-code-box')?.querySelector('pre code')?.textContent || '';
      await navigator.clipboard.writeText(code).catch(() => undefined);
      showToast('Code copied');
    });
  });

  el.scrollTop = el.scrollHeight;
}

// ---------- Verify ----------

function renderVerifiers() {
  const entries = Object.values(state.presets);
  if (!entries.length) return;
  const select = $('hf-category');
  const prev = select.value;
  select.innerHTML = entries
    .map((p) => `<option value="${escapeHtml(p.category)}">${escapeHtml(p.label)}</option>`)
    .join('');
  if (prev) select.value = prev;

  const featured = [
    'github_mobile',
    'google_prompt',
    'apple_verify',
    'google_authenticator',
    'facebook_verify',
    'instagram_verify',
  ];
  $('provider-chips').innerHTML = featured
    .map((k) => state.presets[k])
    .filter(Boolean)
    .map(
      (p) =>
        `<button type="button" class="chip" data-preset="${escapeHtml(p.category)}">${escapeHtml(p.shortLabel)}</button>`,
    )
    .join('');

  $('provider-chips')
    .querySelectorAll('.chip')
    .forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = state.presets[btn.dataset.preset];
        if (!p) return;
        $('hf-category').value = p.category;
        $('hf-title').value = p.label;
      });
    });
}

function renderHandoffs() {
  const pending = state.handoffs.filter((h) => h.status === 'pending');
  const resolved = state.handoffs.filter((h) => h.status !== 'pending').slice(0, 10);

  const badge = $('verify-badge');
  badge.textContent = String(pending.length);
  badge.classList.toggle('hidden', pending.length === 0);

  const pendingEl = $('pending-handoffs-list');
  if (pending.length === 0) {
    pendingEl.innerHTML =
      '<div class="surface" style="text-align:center;color:var(--muted);padding:26px">No pending verifications</div>';
  } else {
    pendingEl.innerHTML = pending
      .map((h) => {
        const preset = state.presets[h.category] || {
          label: h.category,
          badgeColor: '#e4e4e7',
          codePlaceholder: 'Code',
        };
        const isCode = h.responseMode === 'code_entry';
        return `
          <div class="verify-card">
            <div class="verify-head">
              <span class="verify-provider"><i class="dot" style="background:${escapeHtml(preset.badgeColor)}"></i>${escapeHtml(preset.label)}</span>
              <span class="muted">${escapeHtml(h.requester)} · ${formatTime(h.createdAt)}</span>
            </div>
            <div>
              <div style="font-weight:600">${escapeHtml(h.title)}</div>
              ${h.accountHint ? `<div class="muted">${escapeHtml(h.accountHint)}</div>` : ''}
            </div>
            ${
              h.challengeCode
                ? `<div class="challenge-pill">
                     <span class="muted">Match number</span>
                     <span class="challenge-num">${escapeHtml(h.challengeCode)}</span>
                   </div>`
                : ''
            }
            ${
              isCode
                ? `<div class="code-row">
                     <input id="code-${escapeHtml(h.id)}" type="text" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" />
                     <button type="button" class="btn btn-sm" data-paste="${escapeHtml(h.id)}">Paste</button>
                   </div>`
                : `<input id="code-${escapeHtml(h.id)}" type="text" placeholder="Note (optional)" />`
            }
            <div class="verify-actions">
              <button type="button" class="btn btn-primary btn-sm" data-resolve="${escapeHtml(h.id)}" data-status="completed">Done</button>
              <button type="button" class="btn btn-danger btn-sm" data-resolve="${escapeHtml(h.id)}" data-status="rejected">Reject</button>
              ${h.deepLink ? `<a class="btn btn-sm" href="${escapeHtml(h.deepLink)}" target="_blank" rel="noopener">Open ↗</a>` : ''}
            </div>
          </div>`;
      })
      .join('');

    pendingEl.querySelectorAll('[data-paste]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const text = await navigator.clipboard.readText();
          const input = $(`code-${btn.dataset.paste}`);
          if (input) input.value = text.trim();
        } catch {
          showToast('Paste manually');
        }
      });
    });

    pendingEl.querySelectorAll('[data-resolve]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        const id = btn.dataset.resolve;
        const status = btn.dataset.status;
        const input = $(`code-${id}`);
        try {
          await api(`/api/handoffs/${encodeURIComponent(id)}/resolve`, {
            method: 'POST',
            body: { status, responseNote: input?.value.trim() || null },
          });
          showToast(status === 'rejected' ? 'Rejected' : 'Resumed');
          await refreshAll();
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  }

  $('resolved-handoffs-list').innerHTML =
    resolved.length === 0
      ? '<div class="muted">None</div>'
      : resolved
          .map(
            (h) => `
              <div class="row-item">
                <div class="row-main">
                  <i class="dot ${h.status === 'rejected' || h.status === 'expired' ? 'red' : 'green'}"></i>
                  <span class="row-title">${escapeHtml(h.title)}</span>
                </div>
                <span class="muted">${escapeHtml(h.status)} · ${formatTime(h.resolvedAt || h.createdAt)}</span>
              </div>`,
          )
          .join('');
}

// ---------- Bindings ----------

let sessionDragCtx = null;

function buildLiveSessionItems(app) {
  return app === 'antigravity'
    ? state.liveAgy.map((c) => {
        const realTitle = (c.title || '').trim();
        const fallbackSummary = (c.summary || '').trim().slice(0, 40);
        const displayTitle = realTitle || fallbackSummary || 'Untitled';
        return {
          id: c.id,
          running: c.runState === 'RUN_STATE_RUNNING',
          displayTitle,
          persistTitle: realTitle || fallbackSummary || '',
          tooltip: c.summary || displayTitle,
        };
      })
    : state.liveAside.map((s) => {
        const title = (s.title || '').trim() || 'Untitled';
        return {
          id: s.id,
          running: s.status === 'running',
          displayTitle: title,
          persistTitle: s.title || '',
          tooltip: title,
        };
      });
}

function getPartitionedSessions(app) {
  const rawItems = buildLiveSessionItems(app);
  const savedOrder = loadSessionOrder(app);
  const hiddenIds = loadHiddenSessions(app);
  return {
    rawItems,
    savedOrder,
    hiddenIds,
    ...partitionAndOrderSessions(rawItems, savedOrder, hiddenIds),
  };
}

function hideSessionForApp(app, sessionId) {
  const nextHidden = addHiddenSessionId(loadHiddenSessions(app), sessionId);
  saveHiddenSessions(app, nextHidden);
  if (state.leftApp === app && state.selectedLeftId === sessionId) {
    state.selectedLeftId = '';
    state.selectedLeftTitle = '';
  }
  if (state.rightApp === app && state.selectedRightId === sessionId) {
    state.selectedRightId = '';
    state.selectedRightTitle = '';
  }
  renderLiveSessions();
}

function unhideSessionForApp(app, sessionId) {
  const nextHidden = removeHiddenSessionId(loadHiddenSessions(app), sessionId);
  saveHiddenSessions(app, nextHidden);
  const { hidden } = getPartitionedSessions(app);
  if (hidden.length === 0) {
    if (state.leftApp === app) state.showHiddenLeft = false;
    if (state.rightApp === app) state.showHiddenRight = false;
  }
  renderLiveSessions();
}

function unhideAllSessionsForApp(app) {
  saveHiddenSessions(app, []);
  if (state.leftApp === app) state.showHiddenLeft = false;
  if (state.rightApp === app) state.showHiddenRight = false;
  renderLiveSessions();
}

function syncBindFormMetadata() {
  const leftIsAgy = state.leftApp === 'antigravity';
  const rightIsAgy = state.rightApp === 'antigravity';
  const sameApp = state.leftApp === state.rightApp;

  if ($('pick-left-app')) $('pick-left-app').value = state.leftApp;
  if ($('pick-right-app')) $('pick-right-app').value = state.rightApp;

  const updateColumnHead = (side, app) => {
    const { visible, hidden } = getPartitionedSessions(app);
    const statusEl = $(side === 'left' ? 'left-live-status' : 'right-live-status');
    const toggleBtn = $(side === 'left' ? 'left-hidden-toggle' : 'right-hidden-toggle');
    const isExpanded = side === 'left' ? state.showHiddenLeft : state.showHiddenRight;
    if (statusEl) {
      statusEl.textContent =
        app === 'antigravity' && state.liveAgyCached
          ? `${visible.length} · cached`
          : String(visible.length);
    }
    if (toggleBtn) {
      const hasHidden = hidden.length > 0;
      toggleBtn.classList.toggle('hidden', !hasHidden);
      toggleBtn.classList.toggle('active', hasHidden && isExpanded);
      toggleBtn.setAttribute('aria-expanded', String(hasHidden && isExpanded));
      toggleBtn.textContent = `${hidden.length} hidden`;
    }
  };

  updateColumnHead('left', state.leftApp);
  updateColumnHead('right', state.rightApp);

  const dirSel = $('bind-direction');
  if (dirSel) {
    const prev = dirSel.value || 'bidirectional';
    const leftName = sameApp ? 'First' : appShortLabel(state.leftApp);
    const rightName = sameApp ? 'Second' : appShortLabel(state.rightApp);
    dirSel.innerHTML = `
      <option value="bidirectional">⇄ Bidirectional</option>
      <option value="left_to_right">→ ${escapeHtml(leftName)} to ${escapeHtml(rightName)}</option>
      <option value="right_to_left">← ${escapeHtml(rightName)} to ${escapeHtml(leftName)}</option>
    `;
    if (prev === 'agy_to_aside') dirSel.value = 'left_to_right';
    else if (prev === 'aside_to_agy') dirSel.value = 'right_to_left';
    else if (['bidirectional', 'left_to_right', 'right_to_left'].includes(prev)) {
      dirSel.value = prev;
    }
  }

  $('bind-agy-mode-field')?.classList.toggle('hidden', !leftIsAgy && !rightIsAgy);
  $('bind-aside-mode-field')?.classList.toggle('hidden', leftIsAgy && rightIsAgy);
}

const GRIP_ICON_SVG = `<svg width="10" height="14" viewBox="0 0 10 14" fill="currentColor" aria-hidden="true"><circle cx="3" cy="3" r="1.15"/><circle cx="7" cy="3" r="1.15"/><circle cx="3" cy="7" r="1.15"/><circle cx="7" cy="7" r="1.15"/><circle cx="3" cy="11" r="1.15"/><circle cx="7" cy="11" r="1.15"/></svg>`;
const HIDE_ICON_SVG = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`;

function renderPickerColumn(side) {
  const isLeft = side === 'left';
  const app = isLeft ? state.leftApp : state.rightApp;
  const listEl = $(isLeft ? 'left-session-list' : 'right-session-list');
  if (!listEl) return;

  const selectedId = isLeft ? state.selectedLeftId : state.selectedRightId;
  const oppositeApp = isLeft ? state.rightApp : state.leftApp;
  const oppositeSelectedId = isLeft ? state.selectedRightId : state.selectedLeftId;
  const sameApp = app === oppositeApp;
  const showHidden = isLeft ? state.showHiddenLeft : state.showHiddenRight;

  const { rawItems, savedOrder, visible, hidden } = getPartitionedSessions(app);
  const allLiveIds = rawItems.map((it) => it.id);
  const visibleIds = visible.map((it) => it.id);

  if (rawItems.length === 0) {
    listEl.innerHTML = '<div class="muted">None</div>';
    return;
  }

  const visibleHtml =
    visible.length > 0
      ? visible
          .map((it) => {
            const blockedSelf = sameApp && oppositeSelectedId === it.id;
            const isSelected = selectedId === it.id;
            return `
              <div role="button" tabindex="${blockedSelf ? '-1' : '0'}" class="pick-btn ${isSelected ? 'selected' : ''} ${blockedSelf ? 'disabled' : ''}" data-pick-side="${side}" data-pick-app="${app}" data-pick-id="${escapeHtml(it.id)}" data-pick-title="${escapeHtml(it.persistTitle)}" data-pick-blocked="${blockedSelf ? '1' : '0'}" title="${escapeHtml(blockedSelf ? 'Already picked on the other side' : it.tooltip)}">
                <span class="pick-title">
                  <span class="drag-grip" aria-hidden="true">${GRIP_ICON_SVG}</span>
                  <i class="dot ${it.running ? 'green' : ''}" style="flex-shrink:0"></i>
                  <span class="pick-title-text renameable-text" data-pick-name="${escapeHtml(it.id)}" title="Double-click to rename">${escapeHtml(it.displayTitle)}</span>
                </span>
                <span class="pick-right">
                  <button type="button" class="icon-rename-btn" data-rename-pick="${escapeHtml(it.id)}" title="Rename" aria-label="Rename ${escapeHtml(it.displayTitle)}">✎</button>
                  <button type="button" class="icon-rename-btn icon-hide-btn" data-hide-pick="${escapeHtml(it.id)}" title="Hide" aria-label="Hide ${escapeHtml(it.displayTitle)}">${HIDE_ICON_SVG}</button>
                </span>
              </div>`;
          })
          .join('')
      : !showHidden
        ? `<div class="picker-empty-hidden">
             <span class="muted">All sessions hidden</span>
             <button type="button" class="btn btn-xs" data-unhide-all="${app}">Show all</button>
           </div>`
        : '';

  const hiddenHtml =
    showHidden && hidden.length > 0
      ? `
        <div class="picker-hidden-section">
          <div class="picker-hidden-bar">
            <span class="muted">Hidden</span>
            <button type="button" class="link-btn" data-unhide-all="${app}">Show all</button>
          </div>
          ${hidden
            .map(
              (it) => `
              <div class="pick-btn is-hidden-row" data-hidden-id="${escapeHtml(it.id)}">
                <span class="pick-title">
                  <i class="dot ${it.running ? 'green' : ''}" style="flex-shrink:0"></i>
                  <span class="pick-title-text">${escapeHtml(it.displayTitle)}</span>
                </span>
                <span class="pick-right">
                  <button type="button" class="btn btn-xs" data-unhide-pick="${escapeHtml(it.id)}" aria-label="Show ${escapeHtml(it.displayTitle)}">Show</button>
                </span>
              </div>`,
            )
            .join('')}
        </div>`
      : '';

  listEl.innerHTML = visibleHtml + hiddenHtml;

  const selectItem = (row) => {
    if (row.dataset.pickBlocked === '1') {
      showToast('Pick two different sessions');
      return;
    }
    if (isLeft) {
      state.selectedLeftId = row.dataset.pickId;
      state.selectedLeftTitle = row.dataset.pickTitle;
    } else {
      state.selectedRightId = row.dataset.pickId;
      state.selectedRightTitle = row.dataset.pickTitle;
    }
    renderLiveSessions();
  };

  const triggerRename = (id) => {
    const it = rawItems.find((x) => x.id === id);
    const labelEl = listEl.querySelector(`[data-pick-name="${CSS.escape(id)}"]`);
    if (!it || !labelEl) return;
    const rowEl = labelEl.closest('[data-pick-id]');
    if (rowEl) rowEl.draggable = false;
    startInlineRename(labelEl, it.persistTitle, (next) => renameLiveSession(app, id, next), 80);
    const inputEl = labelEl.querySelector('.inline-rename-input');
    if (inputEl && rowEl) {
      inputEl.addEventListener('blur', () => {
        rowEl.draggable = true;
      });
    }
  };

  const clearDropMarks = () => {
    listEl.querySelectorAll('.drop-before, .drop-after, .is-dragging').forEach((el) => {
      el.classList.remove('drop-before', 'drop-after', 'is-dragging');
    });
  };

  const commitReorder = (draggedId, targetId, position) => {
    const nextOrder = reorderSessionIds(allLiveIds, savedOrder, draggedId, targetId, position);
    saveSessionOrder(app, nextOrder);
    renderLiveSessions();
  };

  const findDropTarget = (clientY, draggedId) => {
    const rows = Array.from(listEl.querySelectorAll('[data-pick-id]')).filter(
      (r) => r.dataset.pickId !== draggedId,
    );
    if (rows.length === 0) return null;
    for (const r of rows) {
      const rect = r.getBoundingClientRect();
      if (clientY < rect.top + rect.height / 2) {
        return { row: r, id: r.dataset.pickId, pos: 'before' };
      }
    }
    const last = rows[rows.length - 1];
    return { row: last, id: last.dataset.pickId, pos: 'after' };
  };

  let justDraggedUntil = 0;

  listEl.querySelectorAll('[data-pick-id]').forEach((row) => {
    const rowId = row.dataset.pickId;

    row.addEventListener('click', (ev) => {
      if (Date.now() < justDraggedUntil) return;
      if (
        ev.target.closest('[data-rename-pick]') ||
        ev.target.closest('[data-hide-pick]') ||
        ev.target.closest('.inline-rename-input')
      ) {
        return;
      }
      selectItem(row);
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
        listEl.querySelector(`[data-pick-id="${CSS.escape(rowId)}"]`)?.focus();
        return;
      }
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        selectItem(row);
      }
    });

    // Unified Pointer Events drag-to-reorder (desktop mouse, touch, and headless Chromium)
    row.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0) return;
      if (row.querySelector('.inline-rename-input') || ev.target.closest('button, input')) {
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
          sessionDragCtx = { app, id: rowId };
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
        sessionDragCtx = null;
        if (dragging) {
          justDraggedUntil = Date.now() + 180;
          if (lastTarget && lastTarget.id !== rowId) {
            commitReorder(rowId, lastTarget.id, lastTarget.pos);
          }
        }
      };

      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onEnd);
      window.addEventListener('pointercancel', onEnd);
    });
  });

  listEl.querySelectorAll('[data-rename-pick]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      triggerRename(btn.dataset.renamePick);
    });
  });

  listEl.querySelectorAll('[data-hide-pick]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      hideSessionForApp(app, btn.dataset.hidePick);
    });
  });

  listEl.querySelectorAll('[data-unhide-pick]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      unhideSessionForApp(app, btn.dataset.unhidePick);
    });
  });

  listEl.querySelectorAll('[data-unhide-all]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      unhideAllSessionsForApp(btn.dataset.unhideAll);
    });
  });

  listEl.querySelectorAll('[data-pick-name]').forEach((span) => {
    span.addEventListener('dblclick', (ev) => {
      ev.stopPropagation();
      triggerRename(span.dataset.pickName);
    });
  });
}

function renderLiveSessions() {
  syncBindFormMetadata();
  renderPickerColumn('left');
  renderPickerColumn('right');
}

function renderBindings() {
  const activeCount = state.bindings.filter((b) => b.status === 'active').length;
  $('bindings-badge').textContent = String(activeCount);

  $('hf-binding').innerHTML =
    '<option value="">None</option>' +
    state.bindings
      .filter((b) => b.status === 'active')
      .map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`)
      .join('');

  const relaySel = $('relay-binding-select');
  const prev = state.activeRelayBindingId;
  relaySel.innerHTML =
    state.bindings.length === 0
      ? '<option value="">No channels</option>'
      : state.bindings
          .map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`)
          .join('');

  if (prev && state.bindings.some((b) => b.id === prev)) {
    relaySel.value = prev;
  } else if (state.bindings.length > 0) {
    const pick =
      state.bindings.find((b) => b.status === 'active') || state.bindings[0];
    state.activeRelayBindingId = pick.id;
    relaySel.value = pick.id;
  } else {
    state.activeRelayBindingId = '';
  }

  const listEl = $('bindings-list');
  if (state.bindings.length === 0) {
    listEl.innerHTML = '<div class="muted">No channels yet.</div>';
    return;
  }

  listEl.innerHTML = state.bindings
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
        b.status === 'invalid' && b.invalidReason
          ? `${pairMeta} · ${b.invalidReason}`
          : pairMeta;
      return `
        <div class="row-item">
          <div class="row-main">
            <i class="dot ${dot}"></i>
            <div>
              <div class="row-title"><span class="renameable-text" data-binding-name="${escapeHtml(b.id)}" title="Double-click to rename">${escapeHtml(b.name)}</span> <span class="muted">· ${escapeHtml(b.status)}</span></div>
              <div class="row-sub">${escapeHtml(subMeta)}</div>
            </div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-xs" data-open-relay="${escapeHtml(b.id)}">Open</button>
            <button type="button" class="btn btn-xs" data-rename-binding="${escapeHtml(b.id)}">Rename</button>
            ${
              b.status === 'invalid'
                ? ''
                : `<button type="button" class="btn btn-xs" data-copy-token="${escapeHtml(b.id)}">Token</button>`
            }
            ${
              b.status === 'active'
                ? `<button type="button" class="btn btn-xs" data-set-status="${escapeHtml(b.id)}" data-status="paused">Pause</button>`
                : b.status === 'revoked' || b.status === 'invalid'
                  ? `<button type="button" class="btn btn-xs" data-reconnect-binding="${escapeHtml(b.id)}">Reconnect</button>`
                  : `<button type="button" class="btn btn-xs" data-set-status="${escapeHtml(b.id)}" data-status="active">Resume</button>`
            }
            <button type="button" class="btn btn-xs btn-danger" data-delete-binding="${escapeHtml(b.id)}" title="Delete" aria-label="Delete ${escapeHtml(b.name)}">×</button>
          </div>
        </div>`;
    })
    .join('');

  const triggerBindingCardRename = (id) => {
    const b = state.bindings.find((x) => x.id === id);
    const labelEl = listEl.querySelector(`[data-binding-name="${CSS.escape(id)}"]`);
    if (!b || !labelEl) return;
    startInlineRename(labelEl, b.name, (next) => renameBindingById(id, next), 48);
  };

  listEl.querySelectorAll('[data-rename-binding]').forEach((btn) => {
    btn.addEventListener('click', () => triggerBindingCardRename(btn.dataset.renameBinding));
  });

  listEl.querySelectorAll('[data-binding-name]').forEach((span) => {
    span.addEventListener('dblclick', () => triggerBindingCardRename(span.dataset.bindingName));
  });

  listEl.querySelectorAll('[data-open-relay]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.feedScope = 'selected';
      state.activeRelayBindingId = btn.dataset.openRelay;
      $('relay-binding-select').value = state.activeRelayBindingId;
      switchTab('relay');
    });
  });

  listEl.querySelectorAll('[data-copy-token]').forEach((btn) => {
    btn.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        const res = await api(
          `/api/bindings/${encodeURIComponent(btn.dataset.copyToken)}/reveal-token`,
          { method: 'POST', body: {} },
        );
        await navigator.clipboard
          .writeText(res.channelToken || '')
          .catch(() => undefined);
        showToast('Token copied');
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  listEl.querySelectorAll('[data-reconnect-binding]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await api(`/api/bindings/${encodeURIComponent(btn.dataset.reconnectBinding)}/reconnect`, {
          method: 'POST',
          body: { notifyAside: true },
        });
        showToast('Reconnected & sent fresh token to Aside');
        await Promise.all([refreshAll(), loadDashboard()]);
      } catch (err) {
        showToast(err.message);
      } finally {
        btn.disabled = false;
      }
    });
  });

  listEl.querySelectorAll('[data-set-status]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/bindings/${encodeURIComponent(btn.dataset.setStatus)}`, {
        method: 'PATCH',
        body: { status: btn.dataset.status },
      });
      await Promise.all([refreshAll(), loadDashboard()]);
    });
  });

  listEl.querySelectorAll('[data-delete-binding]').forEach((btn) => {
    btn.addEventListener('click', () => {
      void deleteBindingById(btn.dataset.deleteBinding);
    });
  });
}

// ---------- Setup ----------

function renderSetup() {
  const s = state.status;
  if (s) {
    const agySetup = s.setup?.antigravity;
    const ts = s.setup?.tailscale;

    $('setup-nudge').classList.toggle(
      'hidden',
      !s.isAdmin || Boolean(agySetup?.allCoreInstalled),
    );

    $('health-cards').innerHTML = `
      <div class="health-item">
        <span>Aside CLI</span>
        <span class="status-chip"><i class="dot ${s.aside.available ? 'green' : 'amber'}"></i>${s.aside.available ? 'OK' : 'Off'}</span>
      </div>
      <div class="health-item">
        <span>Antigravity API</span>
        <span class="status-chip"><i class="dot ${s.antigravity.conversationServiceConnected ? 'green' : s.antigravity.antigravityRunning === false ? 'red' : 'amber'}"></i>${s.antigravity.conversationServiceConnected ? 'OK' : esc(s.antigravity.statusNotice || (s.antigravity.antigravityRunning === false ? 'Antigravity is not running' : 'Fallback'))}</span>
      </div>
      <div class="health-item">
        <span>Push Wake</span>
        <span class="status-chip"><i class="dot ${s.antigravity.agentApiAvailable ? 'green' : 'amber'}"></i>${s.antigravity.agentApiAvailable ? 'Active' : 'Inbox'}</span>
      </div>
      <div class="health-item">
        <span>HTTPS</span>
        <span class="status-chip"><i class="dot ${s.server.scheme === 'https' || ts?.httpsUrl ? 'green' : ''}"></i>${ts?.httpsUrl ? 'Tailscale' : s.server.scheme.toUpperCase()}</span>
      </div>
    `;

    if (s.isAdmin && s.configs) {
      const agyReady = Boolean(agySetup?.allCoreInstalled);
      $('quickstart-steps').innerHTML = `
        <div class="row-item">
          <div class="row-main">
            <i class="dot ${agyReady ? 'green' : 'amber'}"></i>
            <div>
              <div class="row-title">Antigravity</div>
              <div class="row-sub">MCP · Hooks · Skill · Sidecar</div>
            </div>
          </div>
          <button type="button" class="btn btn-primary btn-xs" id="qs-install-agy-btn">${agyReady ? 'Re-sync' : 'Install'}</button>
        </div>

        <div class="row-item">
          <div style="width:100%;display:flex;flex-direction:column;gap:6px">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <span class="row-title">Aside Connector (Command)</span>
              <span class="muted">Settings → Connectors → Add → Command</span>
            </div>
            <div class="copy-row">
              <input type="text" readonly value="${escapeHtml(s.configs.asideCommandLine)}" id="qs-aside-cmd" />
              <button type="button" class="btn btn-xs" id="qs-copy-aside-cmd">Copy</button>
            </div>
          </div>
        </div>

        ${
          ts?.httpsUrl
            ? `<div class="row-item">
                 <div style="width:100%;display:flex;flex-direction:column;gap:6px">
                   <div style="display:flex;justify-content:space-between;align-items:center">
                     <span class="row-title">Aside Connector (Remote HTTPS)</span>
                     <span class="muted">${escapeHtml(ts.serveCommand)}</span>
                   </div>
                   <div class="copy-row">
                     <input type="text" readonly value="${escapeHtml(s.configs.asideRemoteHttpsUrl || '')}" id="qs-aside-https" />
                     <button type="button" class="btn btn-xs" id="qs-copy-aside-https">Copy</button>
                   </div>
                 </div>
               </div>`
            : ''
        }
      `;

      $('qs-install-agy-btn')?.addEventListener('click', () =>
        void runOneClickAntigravityInstall(),
      );
      $('qs-copy-aside-cmd')?.addEventListener('click', async () => {
        await navigator.clipboard
          .writeText($('qs-aside-cmd')?.value || '')
          .catch(() => undefined);
        showToast('Copied');
      });
      $('qs-copy-aside-https')?.addEventListener('click', async () => {
        await navigator.clipboard
          .writeText($('qs-aside-https')?.value || '')
          .catch(() => undefined);
        showToast('Copied');
      });

      const items = [
        { id: 'agy-mcp', title: 'mcp_config.json', body: JSON.stringify(s.configs.antigravityMcp, null, 2) },
        { id: 'agy-hooks', title: 'hooks.json', body: JSON.stringify(s.configs.antigravityHooks, null, 2) },
        { id: 'agy-sidecar', title: 'sidecar.json', body: JSON.stringify(s.configs.antigravitySidecar, null, 2) },
      ];
      $('copy-config-cards').innerHTML = items
        .map(
          (it) => `
            <div>
              <div class="surface-head" style="margin-bottom:6px">
                <span>${escapeHtml(it.title)}</span>
                <button type="button" class="btn btn-xs" data-copy-raw="${escapeHtml(it.id)}">Copy</button>
              </div>
              <pre class="code-block" id="raw-${escapeHtml(it.id)}">${escapeHtml(it.body)}</pre>
            </div>`,
        )
        .join('');
      $('copy-config-cards')
        .querySelectorAll('[data-copy-raw]')
        .forEach((btn) => {
          btn.addEventListener('click', async () => {
            await navigator.clipboard
              .writeText($(`raw-${btn.dataset.copyRaw}`)?.textContent || '')
              .catch(() => undefined);
            showToast('Copied');
          });
        });
    }

    if (!$('qr-base-url').value) {
      const preferred =
        ts?.httpsUrl ||
        (s.server.reachableUrls || []).find((u) => !u.includes('127.0.0.1'));
      $('qr-base-url').value =
        preferred || `${s.server.scheme}://127.0.0.1:${s.server.port}`;
    }
  }

  $('mobile-devices-list').innerHTML =
    state.devices.length === 0
      ? ''
      : state.devices
          .map(
            (d) => `
              <div class="row-item">
                <div class="row-main">
                  <i class="dot ${d.revokedAt ? 'red' : 'green'}"></i>
                  <span class="row-title">${escapeHtml(d.label)}</span>
                  <span class="row-sub">${escapeHtml(d.tokenPrefix)}…</span>
                </div>
                ${
                  d.revokedAt
                    ? '<span class="muted">revoked</span>'
                    : `<button type="button" class="btn btn-xs btn-danger" data-revoke-dev="${escapeHtml(d.id)}">Revoke</button>`
                }
              </div>`,
          )
          .join('');

  $('mobile-devices-list')
    .querySelectorAll('[data-revoke-dev]')
    .forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/mobile/devices/${encodeURIComponent(btn.dataset.revokeDev)}`, {
          method: 'DELETE',
        });
        await refreshAll();
      });
    });

  $('audit-list').innerHTML =
    state.audit.length === 0
      ? '<div class="muted">Empty</div>'
      : state.audit
          .slice(0, 40)
          .map(
            (ev) => `
              <div class="row-item">
                <div class="row-main">
                  <i class="dot ${ev.allowed ? 'green' : 'red'}"></i>
                  <span class="row-title">${escapeHtml(ev.eventType)}</span>
                  <span class="muted" style="overflow:hidden;text-overflow:ellipsis">${escapeHtml(ev.reason)}</span>
                </div>
                <span class="muted">${formatTime(ev.createdAt)}</span>
              </div>`,
          )
          .join('');
}

// ---------- Data ----------

async function loadLiveSessions() {
  try {
    const data = await api('/api/sessions/live');
    state.liveAgy = data.antigravity?.conversations || [];
    state.liveAside = data.aside?.sessions || [];
    state.liveAgyCached = Boolean(data.antigravity?.error);
    renderLiveSessions();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadDashboard() {
  try {
    const data = await api('/api/dashboard');
    state.dashboardBridges = data.bridges || [];
    state.globalFeed = data.globalFeed || [];
    if (!state.activeRelayBindingId && state.dashboardBridges.length > 0) {
      const pick =
        state.dashboardBridges.find((b) => b.status === 'active') ||
        state.dashboardBridges[0];
      state.activeRelayBindingId = pick.id;
      if ($('relay-binding-select')) {
        $('relay-binding-select').value = pick.id;
      }
    }
    renderMonitor();
  } catch {
    // ignore
  }
}

async function loadBridgeContext(bindingId, openStrip = false) {
  if (!bindingId) return;
  try {
    const data = await api(
      `/api/bindings/${encodeURIComponent(bindingId)}/context`,
    );
    state.activeContext = data;
    state.activeDigest = data.digest || null;
    state.relayMessages = data.messages || [];
    if (openStrip) state.showContextStrip = true;
    renderCanvasHeader();
    renderStream();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadMessagesOnly(bindingId) {
  if (!bindingId) return;
  try {
    const data = await api(`/api/bindings/${encodeURIComponent(bindingId)}/messages`);
    state.relayMessages = data.messages || [];
    if (data.digest) state.activeDigest = data.digest;
    renderStream();
  } catch {
    // ignore
  }
}

async function runBridgeCommand(bindingId, payload) {
  if (!bindingId) {
    showToast('Select a channel');
    return;
  }
  try {
    const res = await api(
      `/api/bindings/${encodeURIComponent(bindingId)}/command`,
      { method: 'POST', body: payload },
    );
    if (res.action === 'inspect' && res.data) {
      state.activeContext = {
        binding: state.bindings.find((b) => b.id === bindingId),
        left: res.data.left,
        right: res.data.right,
        antigravity: res.data.antigravity,
        aside: res.data.aside,
        hops: res.data.hops,
      };
      state.showContextStrip = true;
      renderCanvasHeader();
      showToast('Context updated');
    } else {
      showToast(res.summary || 'Done');
      await Promise.all([
        refreshAll(),
        loadDashboard(),
        loadMessagesOnly(bindingId),
      ]);
    }
  } catch (err) {
    showToast(err.message);
  }
}

async function runOneClickAntigravityInstall() {
  try {
    await api('/api/setup/antigravity', {
      method: 'POST',
      body: { installSidecar: true },
    });
    showToast('Antigravity configured');
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
}

async function refreshAll() {
  try {
    const [statusRes, verRes, bindRes, handoffRes, auditRes, devRes] =
      await Promise.all([
        api('/api/status'),
        api('/api/verifiers'),
        api('/api/bindings'),
        api('/api/handoffs'),
        api('/api/audit'),
        api('/api/mobile/devices'),
      ]);
    state.status = statusRes;
    state.presets = verRes.presets || {};
    state.bindings = bindRes.bindings || [];
    state.handoffs = handoffRes.handoffs || [];
    state.audit = auditRes.events || [];
    state.devices = devRes.devices || [];

    $('pair-gate').classList.add('hidden');
    renderVerifiers();
    renderHandoffs();
    renderBindings();
    renderSetup();
    renderMonitor();
    if (state.activeRelayBindingId) {
      await loadMessagesOnly(state.activeRelayBindingId);
    }
  } catch {
    // 401 handled by pair-gate
  }
}

// ---------- WebSocket ----------

function setWsPill(mode) {
  const el = $('ws-pill');
  if (!el) return;
  if (mode === 'live') {
    el.innerHTML = '<i class="dot green"></i><span>Live</span>';
  } else if (mode === 'outdated') {
    el.innerHTML =
      '<i class="dot amber"></i><span title="Restart the Bridge relay process to enable single-use WS tickets and security headers">Relay out of date (Polling)</span>';
  } else if (mode === 'connecting') {
    el.innerHTML = '<i class="dot amber"></i><span>Connecting</span>';
  } else {
    el.innerHTML = '<i class="dot amber"></i><span>Offline</span>';
  }
}

async function connectWs() {
  if (state.ws && (state.ws.readyState === WebSocket.OPEN || state.ws.readyState === WebSocket.CONNECTING)) {
    return;
  }
  clearTimeout(state.wsReconnectTimer);
  // M2: Obtain single-use 30-second WebSocket ticket via authenticated POST (zero tokens in WS URL!)
  let ticket = '';
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    const rawRes = await fetch('/api/ws-ticket', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: '{}',
    });
    // U4: Old pre-M2 relay returns 404 for /api/ws-ticket -> show clear outdated/polling status
    if (rawRes.status === 404) {
      setWsPill('outdated');
      state.wsReconnectTimer = setTimeout(() => {
        void refreshAll();
        void connectWs();
      }, 6000);
      return;
    }
    if (rawRes.status === 401) {
      $('pair-gate').classList.remove('hidden');
      setWsPill('offline');
      return;
    }
    if (!rawRes.ok) throw new Error(`HTTP ${rawRes.status}`);
    const res = await rawRes.json();
    ticket = res.ticket || '';
  } catch {
    setWsPill('offline');
    state.wsReconnectTimer = setTimeout(() => void connectWs(), 3000);
    return;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const query = ticket ? `?ticket=${encodeURIComponent(ticket)}` : '';
  const ws = new WebSocket(`${proto}//${location.host}/ws${query}`);
  state.ws = ws;

  ws.onopen = () => {
    if (state.ws !== ws) return;
    clearTimeout(state.wsOfflineTimer);
    setWsPill('live');
  };
  ws.onclose = () => {
    if (state.ws !== ws) return;
    state.ws = null;
    clearTimeout(state.wsOfflineTimer);
    // Debounce Offline pill so transient reconnects don't flicker
    state.wsOfflineTimer = setTimeout(() => {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
        setWsPill('offline');
      }
    }, 900);
    clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = setTimeout(connectWs, 2500);
  };
  ws.onerror = () => {
    // onclose will handle reconnect cleanly
  };
  ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'handoff:created') {
        const h = msg.payload;
        notifyMobile(h.title, h.challengeCode ? `Number ${h.challengeCode}` : h.targetApp);
        showToast(h.title);
        void refreshAll();
      } else if (
        msg.type === 'handoff:resolved' ||
        msg.type === 'binding:created' ||
        msg.type === 'binding:updated' ||
        msg.type === 'binding:deleted' ||
        msg.type === 'session:renamed'
      ) {
        void Promise.all([refreshAll(), loadDashboard()]);
      } else if (msg.type === 'delivery:failed') {
        showToast('Delivery failed after retries — use Retry now');
        void Promise.all([refreshAll(), loadDashboard()]);
      } else if (msg.type === 'message:created' || msg.type === 'message:updated') {
        void loadDashboard();
        if (msg.payload?.bindingId === state.activeRelayBindingId) {
          void loadMessagesOnly(state.activeRelayBindingId);
        }
      }
    } catch {
      // ignore
    }
  };
}

// ---------- Events ----------

async function handleAutoPairFromUrl() {
  // M2-Note3: Prefer #pairCode= fragment (never sent to server/proxy logs), fallback to legacy ?pairCode=
  const hashParams = new URLSearchParams(location.hash.replace(/^#/, ''));
  const queryParams = new URLSearchParams(location.search);
  const code = hashParams.get('pairCode') || queryParams.get('pairCode');
  if (!code) return;
  // Strip pairing code from address bar immediately
  history.replaceState({}, '', location.pathname);
  try {
    const res = await fetch('/api/mobile/pair/redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        code,
        label: navigator.userAgent.includes('iPhone')
          ? 'iPhone'
          : navigator.userAgent.includes('Android')
            ? 'Android'
            : 'Phone',
      }),
    });
    const data = await res.json();
    if (res.ok && data.token) {
      state.token = data.token;
      localStorage.setItem(TOKEN_KEY, data.token);
      history.replaceState({}, '', location.pathname + location.hash);
      showToast('Paired');
    } else {
      $('pair-code-input').value = code;
      $('pair-gate').classList.remove('hidden');
      $('pair-error').textContent = data.error || 'Expired code';
      $('pair-error').classList.remove('hidden');
    }
  } catch (err) {
    showToast(err.message);
  }
}

function wireEvents() {
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('nudge-install-btn')?.addEventListener('click', () =>
    void runOneClickAntigravityInstall(),
  );

  $('rail-new-binding')?.addEventListener('click', () => switchTab('bindings'));

  $('feed-scope-all')?.addEventListener('click', () => {
    state.feedScope = 'all';
    state.editingDigest = false;
    renderMonitor();
    void loadDashboard();
  });

  document.querySelectorAll('[data-msg-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.msgFilter = btn.dataset.msgFilter || 'all';
      renderStream();
    });
  });

  document.querySelectorAll('[data-view-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const scopeKey = state.feedScope === 'all' ? 'all' : state.activeRelayBindingId;
      setChannelViewMode(scopeKey, btn.dataset.viewMode || 'summary');
      renderStream();
    });
  });

  $('refresh-btn').addEventListener('click', () => {
    void Promise.all([refreshAll(), loadLiveSessions(), loadDashboard()]);
  });

  $('reload-live-btn').addEventListener('click', () => void loadLiveSessions());

  $('notify-btn').addEventListener('click', async () => {
    if (!('Notification' in window)) {
      showToast('Unsupported');
      return;
    }
    const perm = await Notification.requestPermission();
    showToast(perm === 'granted' ? 'Alerts on' : perm);
  });

  const triggerCanvasRename = () => {
    if (state.feedScope === 'all' || !state.activeRelayBindingId) return;
    const bridge =
      state.dashboardBridges.find((b) => b.id === state.activeRelayBindingId) ||
      state.bindings.find((b) => b.id === state.activeRelayBindingId);
    const titleEl = $('canvas-title');
    if (!bridge || !titleEl) return;
    startInlineRename(titleEl, bridge.name, (next) => renameBindingById(bridge.id, next), 48);
  };
  $('rename-canvas-btn')?.addEventListener('click', triggerCanvasRename);
  $('canvas-title')?.addEventListener('dblclick', triggerCanvasRename);

  $('delete-canvas-btn')?.addEventListener('click', () => {
    if (state.feedScope === 'all' || !state.activeRelayBindingId) return;
    void deleteBindingById(state.activeRelayBindingId);
  });

  $('inspect-context-btn')?.addEventListener('click', () => {
    if (!state.activeRelayBindingId) return;
    if (state.showContextStrip && state.activeContext?.binding?.id === state.activeRelayBindingId) {
      state.showContextStrip = false;
      renderCanvasHeader();
      return;
    }
    void runBridgeCommand(state.activeRelayBindingId, { action: 'inspect' });
  });

  document.querySelectorAll('[data-quick-cmd]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.activeRelayBindingId) return;
      let action = btn.dataset.quickCmd;
      if (action === 'toggle_pause') {
        const b = state.bindings.find((x) => x.id === state.activeRelayBindingId);
        if (b?.status === 'revoked' || b?.status === 'invalid') {
          try {
            await api(`/api/bindings/${encodeURIComponent(b.id)}/reconnect`, {
              method: 'POST',
              body: { notifyAside: true },
            });
            showToast('Reconnected & sent fresh token to Aside');
            await Promise.all([refreshAll(), loadDashboard()]);
          } catch (err) {
            showToast(err.message);
          }
          return;
        }
        action = b?.status === 'active' ? 'pause' : 'resume';
      }
      void runBridgeCommand(state.activeRelayBindingId, { action });
    });
  });

  document.querySelectorAll('[data-fill-cmd]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = $('relay-input');
      if (!input) return;
      input.value = btn.dataset.fillCmd;
      input.focus();
    });
  });

  $('relay-binding-select').addEventListener('change', (e) => {
    state.feedScope = 'selected';
    state.activeRelayBindingId = e.target.value;
    renderMonitor();
    void loadBridgeContext(state.activeRelayBindingId, false);
  });

  $('relay-send-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.activeRelayBindingId) {
      showToast('Select a channel');
      return;
    }
    const text = $('relay-input').value.trim();
    if (!text) return;
    $('relay-input').value = '';
    const payload = text.startsWith('/')
      ? { command: text }
      : { action: $('relay-recipient').value, arg: text };
    await runBridgeCommand(state.activeRelayBindingId, payload);
  });

  $('pick-left-app')?.addEventListener('change', (ev) => {
    state.leftApp = ev.target.value === 'aside' ? 'aside' : 'antigravity';
    state.selectedLeftId = '';
    state.selectedLeftTitle = '';
    state.showHiddenLeft = false;
    renderLiveSessions();
  });

  $('pick-right-app')?.addEventListener('change', (ev) => {
    state.rightApp = ev.target.value === 'antigravity' ? 'antigravity' : 'aside';
    state.selectedRightId = '';
    state.selectedRightTitle = '';
    state.showHiddenRight = false;
    renderLiveSessions();
  });

  $('left-hidden-toggle')?.addEventListener('click', () => {
    state.showHiddenLeft = !state.showHiddenLeft;
    renderLiveSessions();
  });

  $('right-hidden-toggle')?.addEventListener('click', () => {
    state.showHiddenRight = !state.showHiddenRight;
    renderLiveSessions();
  });

  $('create-binding-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const submitBtn = $('create-binding-form').querySelector('button[type="submit"]');
    const leftId = state.selectedLeftId;
    const rightId = state.selectedRightId;
    if (!leftId || !rightId) {
      showToast('Pick both sessions');
      return;
    }
    if (state.leftApp === state.rightApp && leftId === rightId) {
      showToast('Pick two different sessions');
      return;
    }
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await api('/api/bindings', {
        method: 'POST',
        body: {
          name: $('bind-name').value.trim() || undefined,
          leftApp: state.leftApp,
          leftSessionId: leftId,
          leftTitle: state.selectedLeftTitle || undefined,
          rightApp: state.rightApp,
          rightSessionId: rightId,
          rightTitle: state.selectedRightTitle || undefined,
          direction: $('bind-direction').value,
          agyDeliveryMode: $('bind-agy-mode').value,
          asideDeliveryMode: $('bind-aside-mode').value,
          expiresInMinutes: $('bind-ttl').value ? Number($('bind-ttl').value) : null,
        },
      });
      $('bind-name').value = '';
      $('bind-ttl').value = '';
      showToast(`Bound ${res.binding?.name || ''}`);
      await Promise.all([refreshAll(), loadDashboard()]);
    } catch (err) {
      showToast(err.message);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  $('create-handoff-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/handoffs', {
        method: 'POST',
        body: {
          category: $('hf-category').value,
          bindingId: $('hf-binding').value || null,
          title: $('hf-title').value.trim(),
          accountHint: $('hf-account').value.trim() || null,
          challengeCode: $('hf-challenge').value.trim() || null,
          instructions: $('hf-instructions').value.trim() || undefined,
          autoResumeTarget: $('hf-resume').value,
        },
      });
      $('hf-title').value = '';
      $('hf-challenge').value = '';
      $('hf-instructions').value = '';
      showToast('Sent');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('pair-redeem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('pair-error').classList.add('hidden');
    const code = $('pair-code-input').value.trim();
    const label = $('pair-label-input').value.trim() || 'Phone';

    // 1. Try operator session cookie login first (one-time startup code OR admin.token)
    const loginPayload = code.length >= 24 ? { adminToken: code } : { code };
    const loginRes = await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(loginPayload),
    });
    if (loginRes.ok) {
      $('pair-code-input').value = '';
      $('pair-gate').classList.add('hidden');
      await Promise.all([refreshAll(), loadDashboard()]);
      void connectWs();
      return;
    }

    // 2. Fallback: redeem mobile device pairing code
    const res = await fetch('/api/mobile/pair/redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, label }),
    });
    const data = await res.json();
    if (!res.ok) {
      $('pair-error').textContent = data.error || 'Invalid code or operator token';
      $('pair-error').classList.remove('hidden');
      return;
    }
    state.token = data.token;
    localStorage.setItem(TOKEN_KEY, data.token);
    $('pair-code-input').value = '';
    $('pair-gate').classList.add('hidden');
    await Promise.all([refreshAll(), loadDashboard()]);
    void connectWs();
  });

  $('pair-start-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/mobile/pair/start', {
        method: 'POST',
        body: {
          label: $('qr-device-label').value.trim() || 'Phone',
          baseUrl: $('qr-base-url').value.trim() || undefined,
        },
      });
      const box = $('qr-result');
      box.classList.remove('hidden');
      box.innerHTML = `
        <img src="${escapeHtml(res.qrDataUrl)}" alt="QR" />
        <div>
          <div style="font-family:var(--mono);font-size:18px;font-weight:700;letter-spacing:0.12em">${escapeHtml(res.code)}</div>
          <div class="row-sub" style="margin-top:6px">${escapeHtml(res.pairUrl)}</div>
        </div>
      `;
    } catch (err) {
      showToast(err.message);
    }
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => undefined);
    navigator.serviceWorker.addEventListener('message', (ev) => {
      if (ev.data?.type === 'open_tab') switchTab(ev.data.tab);
    });
  }
}

async function boot() {
  wireEvents();
  await handleAutoPairFromUrl();
  // Connect WebSocket immediately so status stabilizes cleanly without flickering
  connectWs();
  const initialHash = location.hash.replace('#', '');
  if (['relay', 'verify', 'bindings', 'setup'].includes(initialHash)) {
    switchTab(initialHash);
  }
  await Promise.all([refreshAll(), loadLiveSessions(), loadDashboard()]);
  if (state.activeRelayBindingId) {
    await loadMessagesOnly(state.activeRelayBindingId);
  }
}

void boot();
