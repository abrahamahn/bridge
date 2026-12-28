import { initChatAndSettings } from '/chat-settings.js';
import { initRelayPanel } from '/relay-panel.js';

const $ = (id) => document.getElementById(id);

const savedTheme = localStorage.getItem('bridge_theme');
if (savedTheme === 'light' || savedTheme === 'dark') {
  document.documentElement.dataset.theme = savedTheme;
}

// M1: Operator auth uses HttpOnly SameSite=Strict cookie (never embedded in HTML meta tags).
const state = {
  status: null,
  tabs: [],
  leases: [],
  selectedTabId: null,
  sessions: [],
  activeSessionId: null,
  connectors: [],
  tools: [],
  approvals: [],
  audit: [],
  tasks: [],
  selectedTaskId: null,
  vaultCreds: [],
  nodes: [],
  localNodeId: null,
  mobileDevices: [],
  ide: null,
  osWinLockedUntil: 0,
  lastFocusedConsequentialApprovalId: null,
};

function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

let toastTimer;
function toast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2400);
}

function confirmAction(message, confirmLabel) {
  return new Promise((resolve) => {
    const backdrop = $('confirm-dialog-backdrop');
    const msgEl = $('confirm-dialog-message');
    const okBtn = $('confirm-ok-btn');
    const cancelBtn = $('confirm-cancel-btn');
    if (!backdrop || !msgEl || !okBtn || !cancelBtn) {
      resolve(true);
      return;
    }
    msgEl.textContent = message;
    okBtn.textContent = confirmLabel;
    backdrop.classList.remove('hidden');
    cancelBtn.focus();

    const cleanup = (val) => {
      backdrop.classList.add('hidden');
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onCancel);
      backdrop.removeEventListener('click', onBackdrop);
      document.removeEventListener('keydown', onKey);
      resolve(val);
    };
    const onOk = () => cleanup(true);
    const onCancel = () => cleanup(false);
    const onBackdrop = (ev) => {
      if (ev.target === backdrop) cleanup(false);
    };
    const onKey = (ev) => {
      if (ev.key === 'Escape') cleanup(false);
    };
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onCancel);
    backdrop.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKey);
  });
}

function setDrawerOpen(formEl, triggerBtn, open, focusEl) {
  if (!formEl) return;
  formEl.classList.toggle('hidden', !open);
  if (triggerBtn) triggerBtn.classList.toggle('hidden', open);
  if (open && focusEl) focusEl.focus();
}

let activeSignInPromise = null;

function openSignInModal() {
  if (activeSignInPromise) return activeSignInPromise;
  const backdrop = $('signin-modal-backdrop');
  const form = $('signin-form');
  const input = $('signin-code');
  const errEl = $('signin-error');
  const cancelBtn = $('signin-cancel-btn');
  const closeBtn = $('signin-close-btn');
  const submitBtn = $('signin-submit-btn');
  if (!backdrop || !form || !input) {
    return Promise.resolve(false);
  }
  activeSignInPromise = new Promise((resolve) => {
    input.value = '';
    if (errEl) {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
    backdrop.classList.remove('hidden');
    input.focus();

    const finish = (ok) => {
      backdrop.classList.add('hidden');
      form.removeEventListener('submit', onSubmit);
      cancelBtn?.removeEventListener('click', onCancel);
      closeBtn?.removeEventListener('click', onCancel);
      backdrop.removeEventListener('click', onBackdrop);
      document.removeEventListener('keydown', onKey);
      activeSignInPromise = null;
      resolve(ok);
    };
    const onCancel = () => finish(false);
    const onBackdrop = (ev) => {
      if (ev.target === backdrop) finish(false);
    };
    const onKey = (ev) => {
      if (ev.key === 'Escape') finish(false);
    };
    const onSubmit = async (ev) => {
      ev.preventDefault();
      const trimmed = input.value.trim();
      if (!trimmed) return;
      if (submitBtn) submitBtn.disabled = true;
      if (errEl) {
        errEl.textContent = '';
        errEl.classList.add('hidden');
      }
      try {
        const loginPayload = trimmed.length >= 24 ? { adminToken: trimmed } : { code: trimmed };
        const lr = await fetch('/api/auth/login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(loginPayload),
        });
        const ldata = await lr.json().catch(() => ({}));
        if (lr.ok) {
          finish(true);
          location.reload();
          return;
        }
        if (errEl) {
          errEl.textContent = ldata.error || 'Invalid login code or token';
          errEl.classList.remove('hidden');
        }
        input.select();
      } catch (err) {
        if (errEl) {
          errEl.textContent = err?.message || 'Sign-in failed';
          errEl.classList.remove('hidden');
        }
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    };
    form.addEventListener('submit', onSubmit);
    cancelBtn?.addEventListener('click', onCancel);
    closeBtn?.addEventListener('click', onCancel);
    backdrop.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKey);
  });
  return activeSignInPromise;
}

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const res = await fetch(path, {
    ...opts,
    credentials: 'same-origin',
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    const signedIn = await openSignInModal();
    if (signedIn) return {};
    throw new Error(data.error || 'Authentication required');
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function switchMainTab(tabName) {
  document.querySelectorAll('.tab').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === tabName);
  });
  document.querySelectorAll('.panel').forEach((p) => {
    p.classList.toggle('active', p.id === `tab-${tabName}`);
  });
  if (tabName === 'relay') {
    void relayCtrl?.refreshRelay();
  }
}

function setupTabs() {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.tab));
  });
}

async function refreshAll() {
  try {
    const [status, sesRes, connRes, tabsRes, aprRes, audRes, leaseRes, taskRes, vaultRes, nodeRes, mobRes, ideRes] =
      await Promise.all([
        api('/api/status'),
        api('/api/sessions'),
        api('/api/connectors'),
        api('/api/browser/tabs'),
        api('/api/approvals'),
        api('/api/audit'),
        api('/api/leases').catch(() => ({ leases: [] })),
        api('/api/tasks').catch(() => ({ tasks: [] })),
        api('/api/vault').catch(() => ({ credentials: [] })),
        api('/api/nodes').catch(() => ({ nodes: [], localNodeId: null })),
        api('/api/mobile/devices').catch(() => ({ devices: [] })),
        api('/api/ide/status').catch(() => null),
      ]);

    state.status = status;
    state.sessions = sesRes.sessions || [];
    state.connectors = connRes.connectors || [];
    state.tabs = tabsRes.tabs || [];
    state.approvals = aprRes.approvals || [];
    state.audit = audRes.events || [];
    state.leases = leaseRes.leases || [];
    state.tasks = taskRes.tasks || [];
    state.vaultCreds = vaultRes.credentials || [];
    state.nodes = nodeRes.nodes || [];
    state.localNodeId = nodeRes.localNodeId || null;
    state.mobileDevices = mobRes.devices || [];
    state.ide = ideRes?.ide || null;

    if (!state.activeSessionId && state.sessions.length) {
      state.activeSessionId = state.sessions[0].id;
    }
    if (state.selectedTabId && !state.tabs.some((t) => t.id === state.selectedTabId)) {
      state.selectedTabId = null;
    }
    if (!state.selectedTabId && state.tabs.length) {
      state.selectedTabId = state.tabs[0].id;
    }

    renderStatus();
    renderTabs();
    renderIde();
    renderLeases();
    renderMissionControl();
    renderMeshNodes();
    renderSessions();
    renderVault();
    renderConnectors();
    renderMobileDevices();
    renderApprovalsAndAudit();
    await refreshTools();
    chatSettingsCtrl?.refreshChatAndSettings();
    void relayCtrl?.refreshRelay();
  } catch (err) {
    toast(err.message);
  }
}

async function refreshTools() {
  const q = state.activeSessionId ? `?sessionId=${encodeURIComponent(state.activeSessionId)}` : '';
  const data = await api(`/api/tools/list${q}`);
  state.tools = data.tools || [];
  const sel = $('tool-select');
  const prev = sel.value;
  sel.innerHTML = state.tools
    .map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`)
    .join('');
  if (prev && state.tools.some((t) => t.name === prev)) sel.value = prev;
}

function renderStatus() {
  const s = state.status;
  if (!s) return;
  $('mcp-hub-url').value = s.mcpUrl;
  $('mcp-count').textContent = s.counts.connectors;
  $('ses-count').textContent = s.counts.sessions;
  if ($('task-count')) $('task-count').textContent = state.tasks.length;

  const pill = $('browser-pill');
  const mode = s.browser?.mode || 'disconnected';
  const isDevMode = Boolean(s.devInsecureCdp || s.devEvalJs || mode === 'cdp_dev_insecure');
  $('launch-browser-btn')?.classList.toggle('hidden', !isDevMode);
  $('dev-mcp-console')?.classList.toggle('hidden', !isDevMode);
  if (mode === 'extension') {
    const attached = s.browser.extension?.attachedTabs?.length || 0;
    const label = attached > 0 ? `Ext (${attached} dbg)` : 'Extension';
    pill.innerHTML = `<i class="dot green"></i><span>${label}</span>`;
  } else if (mode === 'cdp') {
    pill.innerHTML = '<i class="dot amber"></i><span>CDP</span>';
  } else {
    pill.innerHTML = '<i class="dot"></i><span>Offline</span>';
  }

  // G111: Only show "Connect the extension" hint when no browser transport is connected
  const emptyHint = $('browser-empty-hint');
  if (emptyHint) {
    if (mode === 'extension' || mode === 'cdp') {
      emptyHint.textContent = state.tabs.length
        ? 'Select a tab to snapshot or capture.'
        : 'Open a tab to inspect it.';
    } else {
      emptyHint.textContent = 'Connect the Bridge Chrome extension to control tabs.';
    }
  }

  const killBtn = $('kill-btn');
  if (s.killSwitch?.tripped) {
    killBtn.classList.add('active-kill');
    killBtn.textContent = 'Resume';
  } else {
    killBtn.classList.remove('active-kill');
    killBtn.textContent = 'Kill switch';
  }

  const pending = s.counts.pendingApprovals || 0;
  const badge = $('apr-badge');
  badge.textContent = pending;
  badge.classList.toggle('hidden', pending === 0);
}

function renderTabs() {
  const el = $('tab-list');
  if (!state.tabs.length) {
    el.innerHTML = '<div class="subtle" style="padding:8px 4px">No tabs</div>';
    return;
  }
  el.innerHTML = state.tabs
    .map(
      (t) => `
      <button class="rail-item ${t.id === state.selectedTabId ? 'selected' : ''}" data-tab-id="${esc(t.id)}">
        <span class="rail-title">${esc(t.title || 'Untitled')}</span>
        <span class="rail-url">${esc(t.url)}</span>
      </button>`
    )
    .join('');

  el.querySelectorAll('[data-tab-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedTabId = btn.dataset.tabId;
      const tab = state.tabs.find((t) => t.id === state.selectedTabId);
      if (tab) $('nav-url').value = tab.url;
      renderTabs();
    });
  });

  const cur = state.tabs.find((t) => t.id === state.selectedTabId);
  if (cur && document.activeElement !== $('nav-url')) {
    $('nav-url').value = cur.url;
  }
}

function startInlineRename(targetEl, currentValue, onSave, maxLen = 48) {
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
    } catch (e) {
      targetEl.textContent = origText;
      toast(e?.message || 'Rename failed');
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

function renderSessions() {
  const activeSel = $('active-session-select');
  activeSel.innerHTML = state.sessions
    .map(
      (s) =>
        `<option value="${esc(s.id)}" ${s.id === state.activeSessionId ? 'selected' : ''}>${esc(s.name)} (${esc(s.permissionMode)})</option>`
    )
    .join('');

  const opts = state.sessions
    .map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`)
    .join('');
  $('pair-a').innerHTML = opts;
  $('pair-b').innerHTML = opts;
  if (state.sessions.length >= 2) {
    $('pair-a').value = state.sessions[0].id;
    $('pair-b').value = state.sessions[1].id;
  }

  const pairBtn = $('toggle-pair-sessions-btn');
  const pairForm = $('pair-sessions-form');
  if (pairBtn) {
    const canPair = state.sessions.length >= 2;
    const pairOpen = pairForm && !pairForm.classList.contains('hidden');
    pairBtn.classList.toggle('hidden', !canPair || pairOpen);
    if (!canPair && pairForm) pairForm.classList.add('hidden');
  }

  const list = $('session-list');
  const newSesBtn = $('toggle-new-session-btn');
  const sesFormOpen = !$('create-session-form')?.classList.contains('hidden');
  if (newSesBtn) {
    newSesBtn.classList.toggle('hidden', sesFormOpen || !state.sessions.length);
  }
  if (!state.sessions.length) {
    list.innerHTML = sesFormOpen
      ? ''
      : `<div class="empty-row"><span>No sessions yet. Create one to isolate permissions and tokens.</span><button type="button" class="btn btn-primary btn-sm" id="empty-new-session-btn">New session</button></div>`;
    $('empty-new-session-btn')?.addEventListener('click', () => {
      setDrawerOpen($('create-session-form'), $('toggle-new-session-btn'), true, $('ses-name'));
      renderSessions();
    });
    return;
  }
  const formatCaps = (s) => {
    const caps = [
      s.allowBrowser ? 'Browser' : null,
      s.allowOsFs ? 'Files' : null,
      s.allowOsShell ? 'Shell' : null,
      s.allowOsWindows ? 'Windows' : null,
      s.allowBridge ? 'Bridge' : null,
    ].filter(Boolean);
    const sitesRaw = s.allowedSites || ['*'];
    const sitesText = sitesRaw.length === 1 && sitesRaw[0] === '*' ? 'All sites' : sitesRaw.join(', ');
    const parts = [caps.join(', ') || 'No tools', sitesText];
    if (s.peerSessionIds.length > 0) {
      parts.push(`${s.peerSessionIds.length} ${s.peerSessionIds.length === 1 ? 'peer' : 'peers'}`);
    }
    return parts.join(' · ');
  };

  list.innerHTML = state.sessions
    .map((s) => {
      const dot = s.status === 'active' ? 'green' : s.status === 'paused' ? 'amber' : 'red';
      const statusLabel = s.status.charAt(0).toUpperCase() + s.status.slice(1);
      return `
        <div class="row-item" data-ses-row="${esc(s.id)}">
          <div>
            <div class="row-title-line"><i class="dot ${dot}"></i><strong class="ses-name-label" data-ses-name="${esc(s.id)}">${esc(s.name)}</strong><span class="subtle">${esc(statusLabel)}</span></div>
            <div class="row-sub">${esc(formatCaps(s))}</div>
          </div>
          <div class="row-actions">
            <select class="select-xs" aria-label="Permission mode for ${esc(s.name)}" data-mode-ses="${esc(s.id)}">
              <option value="guard" ${s.permissionMode === 'guard' ? 'selected' : ''}>Guard</option>
              <option value="ask" ${s.permissionMode === 'ask' ? 'selected' : ''}>Ask</option>
              <option value="auto" ${s.permissionMode === 'auto' ? 'selected' : ''}>Auto</option>
            </select>
            <button type="button" class="btn btn-xs" data-rename-ses="${esc(s.id)}">Rename</button>
            <button type="button" class="btn btn-xs" data-copy-token="${esc(s.id)}">Token</button>
            <button type="button" class="btn btn-xs" data-toggle-ses="${esc(s.id)}" data-next-status="${s.status === 'active' ? 'paused' : 'active'}">${s.status === 'active' ? 'Pause' : 'Resume'}</button>
            <button type="button" class="btn btn-danger btn-xs" data-del-ses="${esc(s.id)}" aria-label="Delete ${esc(s.name)}">×</button>
          </div>
        </div>`;
    })
    .join('');

  const triggerRenameSession = (id) => {
    const ses = state.sessions.find((x) => x.id === id);
    const labelEl = list.querySelector(`[data-ses-name="${CSS.escape(id)}"]`);
    if (!ses || !labelEl) return;
    startInlineRename(labelEl, ses.name, async (nextName) => {
      await api(`/api/sessions/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: nextName }),
      });
      await refreshAll();
    });
  };

  list.querySelectorAll('[data-rename-ses]').forEach((b) => {
    b.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      triggerRenameSession(b.dataset.renameSes);
    });
  });

  list.querySelectorAll('[data-ses-name]').forEach((el) => {
    el.addEventListener('dblclick', (ev) => {
      if (!ev.isTrusted) return;
      triggerRenameSession(el.dataset.sesName);
    });
  });

  list.querySelectorAll('[data-mode-ses]').forEach((sel) => {
    sel.addEventListener('change', async (ev) => {
      if (!ev.isTrusted) return;
      await api(`/api/sessions/${encodeURIComponent(sel.dataset.modeSes)}`, {
        method: 'PATCH',
        body: JSON.stringify({ permissionMode: sel.value }),
      });
      refreshAll();
    });
  });

  list.querySelectorAll('[data-copy-token]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        const res = await api(
          `/api/sessions/${encodeURIComponent(b.dataset.copyToken)}/reveal-token`,
          { method: 'POST', body: '{}' },
        );
        await navigator.clipboard.writeText(res.token || '');
        toast('Token copied');
      } catch (e) {
        toast(e.message);
      }
    });
  });

  list.querySelectorAll('[data-toggle-ses]').forEach((b) => {
    b.addEventListener('click', async () => {
      await api(`/api/sessions/${encodeURIComponent(b.dataset.toggleSes)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: b.dataset.nextStatus }),
      });
      refreshAll();
    });
  });

  list.querySelectorAll('[data-del-ses]').forEach((b) => {
    b.addEventListener('click', async () => {
      const ses = state.sessions.find((x) => x.id === b.dataset.delSes);
      const ok = await confirmAction(
        `Delete "${ses?.name || 'this session'}"? Its token will stop working right away.`,
        'Delete session',
      );
      if (!ok) return;
      await api(`/api/sessions/${encodeURIComponent(b.dataset.delSes)}`, { method: 'DELETE' });
      refreshAll();
    });
  });
}

function renderConnectors() {
  const list = $('connector-list');
  const addBtn = $('open-conn-dialog-btn');
  if (addBtn) addBtn.classList.toggle('hidden', !state.connectors.length);
  if (!state.connectors.length) {
    list.innerHTML =
      '<div class="empty-row"><span>No connectors yet. Add a remote HTTPS or local command MCP server.</span><button type="button" class="btn btn-primary btn-sm" id="empty-add-conn-btn">Add connector</button></div>';
    $('empty-add-conn-btn')?.addEventListener('click', () => {
      $('conn-modal-backdrop')?.classList.remove('hidden');
      $('conn-name')?.focus();
    });
    return;
  }
  list.innerHTML = state.connectors
    .map(({ connector: c, toolCount, pins }) => {
      const target = c.transport === 'http' ? c.url : `${c.command} ${(c.args || []).join(' ')}`;
      const unapprovedCount = (pins || []).filter((p) => !p.approved).length;
      const statusSuffix = unapprovedCount
        ? ` · ${unapprovedCount} ${unapprovedCount === 1 ? 'pin needs approval' : 'pins need approval'}`
        : '';
      const pinRows = (pins || [])
        .map(
          (p) => `
          <div class="row-item" style="padding-left:20px;border-top:1px dashed var(--border)">
            <div>
              <div class="row-title-line">
                <strong>${esc(p.toolName)}</strong>
                <span class="subtle">${esc((p.schemaHash || '').slice(0, 8))} · ${p.approved ? (p.readOnly ? 'Read-only' : 'Consequential') : 'Needs approval'}</span>
              </div>
              ${!p.approved && p.description ? `<div class="row-sub">${esc(p.description.slice(0, 160))}</div>` : ''}
            </div>
            <div class="row-actions">
              ${
                !p.approved
                  ? `<button type="button" class="btn btn-primary btn-xs" data-c-pin-approve="${esc(c.id)}" data-c-pin-tool="${esc(p.toolName)}" data-c-pin-hash="${esc(p.schemaHash)}">Approve</button>`
                  : `<button type="button" class="btn btn-xs" data-c-pin-ro="${esc(c.id)}" data-c-pin-tool="${esc(p.toolName)}" data-c-pin-hash="${esc(p.schemaHash)}" data-c-pin-next-ro="${p.readOnly ? '0' : '1'}">${p.readOnly ? 'Mark write' : 'Mark read-only'}</button>`
              }
            </div>
          </div>`,
        )
        .join('');
      return `
        <div class="row-item">
          <div>
            <div class="row-title-line"><strong>${esc(c.name)}</strong><span class="subtle">${esc(c.transport)} · ${toolCount} ${toolCount === 1 ? 'tool' : 'tools'}${esc(statusSuffix)}</span></div>
            <div class="row-sub">${esc(target)}</div>
          </div>
          <div class="row-actions">
            <button type="button" class="btn btn-xs" data-disc="${esc(c.id)}">Refresh</button>
            <button type="button" class="btn btn-danger btn-xs" data-del-conn="${esc(c.id)}" aria-label="Delete ${esc(c.name)}">×</button>
          </div>
        </div>${pinRows}`;
    })
    .join('');

  list.querySelectorAll('[data-c-pin-approve]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        await api(
          `/api/connectors/${encodeURIComponent(b.dataset.cPinApprove)}/pins/${encodeURIComponent(b.dataset.cPinTool)}/approve`,
          {
            method: 'POST',
            body: JSON.stringify({ expectedHash: b.dataset.cPinHash }),
          },
        );
        toast('Pin approved');
        refreshAll();
      } catch (e) {
        toast(e.message, true);
      }
    });
  });

  list.querySelectorAll('[data-c-pin-ro]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        await api(
          `/api/connectors/${encodeURIComponent(b.dataset.cPinRo)}/pins/${encodeURIComponent(b.dataset.cPinTool)}/approve`,
          {
            method: 'POST',
            body: JSON.stringify({
              expectedHash: b.dataset.cPinHash,
              readOnly: b.dataset.cPinNextRo === '1',
            }),
          },
        );
        toast(b.dataset.cPinNextRo === '1' ? 'Marked read-only' : 'Marked consequential');
        refreshAll();
      } catch (e) {
        toast(e.message, true);
      }
    });
  });

  list.querySelectorAll('[data-disc]').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        const res = await api(`/api/connectors/${encodeURIComponent(b.dataset.disc)}/discover`, {
          method: 'POST',
        });
        if (res?.rugPullAlerts?.length) {
          toast(`Blocked ${res.rugPullAlerts.length} changed or new tool(s) — review pins`, true);
        } else {
          toast('Tools refreshed');
        }
        refreshAll();
      } catch (e) {
        toast(e.message, true);
      }
    });
  });

  list.querySelectorAll('[data-del-conn]').forEach((b) => {
    b.addEventListener('click', async () => {
      const item = state.connectors.find((x) => x.connector.id === b.dataset.delConn);
      const ok = await confirmAction(
        `Delete "${item?.connector?.name || 'this connector'}"? Its tools will be disconnected.`,
        'Delete connector',
      );
      if (!ok) return;
      await api(`/api/connectors/${encodeURIComponent(b.dataset.delConn)}`, { method: 'DELETE' });
      refreshAll();
    });
  });
}

function renderIde() {
  const ide = state.ide;
  const chip = $('ide-status-chip');
  const startBtn = $('ide-start-btn');
  const stopBtn = $('ide-stop-btn');
  const openBtn = $('ide-open-btn');
  const copyPwBtn = $('ide-copy-pw-btn');
  const metaEl = $('ide-meta');
  const wsInput = $('ide-workspace');
  if (!chip || !startBtn || !stopBtn || !openBtn || !copyPwBtn || !metaEl) return;

  const running = Boolean(ide?.running);
  chip.classList.toggle('online', running);
  chip.querySelector('span').textContent = running
    ? `ide.localhost:${ide.port}`
    : ide?.binaryFound
      ? 'Stopped'
      : 'Unavailable';

  startBtn.classList.toggle('hidden', running);
  startBtn.disabled = Boolean(ide && !ide.versionOk);
  stopBtn.classList.toggle('hidden', !running);
  openBtn.classList.toggle('hidden', !running || !ide?.url);
  copyPwBtn.classList.toggle('hidden', !running || !ide?.hasPassword);
  if (wsInput && !wsInput.value && ide?.workspace) {
    wsInput.value = ide.workspace;
  }

  const rows = [];
  if (running && ide?.workspace) {
    rows.push(`<div class="row-item"><div class="row-main"><div class="row-title">${esc(ide.workspace)}</div><div class="row-sub">code-server ${esc(ide.version || '')} · ${esc(ide.extensionGallery || 'Open VSX')} · Agents blocked</div></div></div>`);
  } else if (ide?.note) {
    rows.push(`<div class="row-item"><div class="row-main"><div class="row-sub">${esc(ide.note)}</div></div></div>`);
  } else if (ide?.binaryFound) {
    rows.push(`<div class="row-item"><div class="row-main"><div class="row-sub">code-server ${esc(ide.version || '')} · ${esc(ide.extensionGallery || 'Open VSX')}</div></div></div>`);
  }
  metaEl.innerHTML = rows.join('');
}

function renderLeases() {
  const el = $('lease-list');
  if (!el) return;
  if (!state.leases.length) {
    el.innerHTML = '<div class="subtle" style="padding:4px">No leased tabs</div>';
    return;
  }
  el.innerHTML = state.leases
    .map(
      (l) => `
      <div class="row-item" style="padding:6px 8px">
        <div>
          <div style="font-size:12px"><strong>Tab ${esc(l.tabId)}</strong> · ${esc(l.sessionName || 'agent')}</div>
          <div class="row-sub">${l.humanTakeover ? 'Human takeover active' : 'Agent driving'}</div>
        </div>
        <button class="btn btn-xs" data-lease-tab="${esc(l.tabId)}" data-takeover="${l.humanTakeover ? '0' : '1'}">
          ${l.humanTakeover ? 'Hand Back' : 'Take Over'}
        </button>
      </div>`,
    )
    .join('');

  el.querySelectorAll('[data-lease-tab]').forEach((btn) => {
    btn.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      const tabId = btn.dataset.leaseTab;
      const take = btn.dataset.takeover === '1';
      await api(`/api/browser/tabs/${encodeURIComponent(tabId)}/${take ? 'takeover' : 'handback'}`, {
        method: 'POST',
        headers: { 'X-Bridge-User-Gesture': 'trusted' },
        body: '{}',
      });
      toast(take ? `Took over tab ${tabId}` : `Handed back tab ${tabId}`);
      refreshAll();
    });
  });
}

function renderMissionControl() {
  const el = $('task-list');
  if (!el) return;
  const newTaskBtn = $('toggle-new-task-btn');
  const formOpen = !$('launch-task-form')?.classList.contains('hidden');
  if (newTaskBtn) {
    newTaskBtn.classList.toggle('hidden', formOpen || !state.tasks.length);
  }
  if (!state.tasks.length) {
    el.innerHTML = formOpen
      ? ''
      : `<div class="empty-row"><span>No tasks yet. Start a budgeted browser or OS task.</span><button type="button" class="btn btn-primary btn-sm" id="empty-new-task-btn">New task</button></div>`;
    $('empty-new-task-btn')?.addEventListener('click', () => {
      setDrawerOpen($('launch-task-form'), $('toggle-new-task-btn'), true, $('task-goal'));
      renderMissionControl();
    });
    return;
  }
  const statusLabel = (t) => {
    const s = t.status;
    if (t.autonomous === false) {
      if (s === 'running' || s === 'queued') return 'Tracked record';
      if (s === 'paused') return 'Tracked · paused';
      return s ? `Tracked · ${s}` : 'Tracked record';
    }
    return s === 'waiting_human'
      ? 'Waiting approval'
      : s
        ? s.charAt(0).toUpperCase() + s.slice(1)
        : '';
  };
  const capWord = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : '');
  el.innerHTML = state.tasks
    .map((t) => {
      const dot =
        t.autonomous === false
          ? t.status === 'failed'
            ? 'red'
            : ''
          : t.status === 'running'
            ? 'green'
            : t.status === 'failed'
              ? 'red'
              : t.status === 'paused' || t.status === 'waiting_human' || t.status === 'queued'
                ? 'amber'
                : '';
      const isTerminal = t.status === 'completed' || t.status === 'failed';
      const spentVal = Number(t.spentUsd || 0);
      const capLabel = `$${Number(t.costCapUsd || 1).toFixed(2)}`;
      const costText = t.costUnknown
        ? spentVal > 0
          ? `$${spentVal.toFixed(2)} + unknown / ${capLabel}`
          : `Cost unknown / ${capLabel}`
        : `$${spentVal.toFixed(2)} / ${capLabel}`;
      const meta = [`${t.stepCount}/${t.maxSteps} steps`, costText];
      if (t.recordReplay) meta.push('Recording');
      if (t.steerNote) meta.push(t.steerNote);
      return `
      <div class="row-item">
        <div>
          <div class="row-title-line">
            <i class="dot ${dot}"></i>
            <strong>${esc(t.goal)}</strong>
            <span class="subtle">${esc(statusLabel(t))} · ${esc(capWord(t.autonomyMode || 'ask'))}</span>
          </div>
          <div class="row-sub">${esc(meta.join(' · '))}</div>
        </div>
        <div class="row-actions">
          <button type="button" class="btn btn-xs" data-inspect-task="${esc(t.id)}">Steps</button>
          ${
            !isTerminal
              ? `<button type="button" class="btn btn-xs" data-steer-task="${esc(t.id)}" data-steer-st="${t.status === 'paused' ? 'running' : 'paused'}">${t.status === 'paused' ? 'Resume' : 'Pause'}</button>
                 <button type="button" class="btn btn-xs" data-steer-task="${esc(t.id)}" data-steer-st="completed">Finish</button>`
              : ''
          }
        </div>
      </div>`;
    })
    .join('');

  el.querySelectorAll('[data-inspect-task]').forEach((b) => {
    b.addEventListener('click', () => void loadTaskReplay(b.dataset.inspectTask));
  });
  el.querySelectorAll('[data-steer-task]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      await api(`/api/tasks/${encodeURIComponent(b.dataset.steerTask)}/steer`, {
        method: 'POST',
        body: JSON.stringify({ status: b.dataset.steerSt }),
      });
      refreshAll();
    });
  });
}

async function loadTaskReplay(taskId) {
  state.selectedTaskId = taskId;
  const surface = $('replay-surface');
  const el = $('replay-list');
  if (!el) return;
  try {
    const [stepsRes, replayRes] = await Promise.all([
      api(`/api/tasks/${encodeURIComponent(taskId)}/steps`),
      api(`/api/replays/${encodeURIComponent(taskId)}`),
    ]);
    const steps = stepsRes.steps || [];
    const frames = replayRes.frames || [];
    const task = state.tasks.find((t) => t.id === taskId);
    surface?.classList.remove('hidden');
    if ($('replay-title')) {
      const count = steps.length + frames.length;
      $('replay-title').textContent = task
        ? `Steps · ${task.goal} (${count})`
        : `Steps (${count})`;
    }
    if (!steps.length && !frames.length) {
      el.innerHTML = '<div class="empty-row"><span>No steps recorded yet.</span></div>';
      return;
    }
    el.innerHTML = [
      ...steps.map(
        (s) => `
        <div class="row-item">
          <div>
            <div class="row-title-line"><strong>#${s.stepIndex} ${esc(s.tool)}</strong><span class="subtle">${esc(s.gateDecision)}</span></div>
            <div class="row-sub">${esc(s.origin)}${esc(s.pathShape)} · $${Number(s.costUsd || 0).toFixed(2)}</div>
          </div>
          <span class="row-sub">${esc(s.resultCode)}</span>
        </div>`,
      ),
      ...frames.map(
        (f) => `
        <div class="row-item">
          <div>
            <div class="row-title-line"><strong>Replay #${f.stepIndex}</strong><span class="subtle">${esc(f.origin)}${esc(f.pathShape)}</span></div>
            <div class="row-sub">${esc(f.actionSummary)}</div>
          </div>
        </div>`,
      ),
    ].join('');
  } catch (e) {
    toast(e.message);
  }
}

function renderMeshNodes() {
  const surface = $('devices-surface');
  const el = $('mesh-node-list');
  if (!el) return;
  const nodeField = $('task-node-field');
  const nodeSelect = $('task-node');
  const multiNode = state.nodes.length > 1;
  if (surface) surface.classList.toggle('hidden', !multiNode);
  if (nodeField) {
    nodeField.classList.toggle('hidden', !multiNode);
  }
  if (nodeSelect && state.nodes.length) {
    const prev = nodeSelect.value || 'local';
    nodeSelect.innerHTML = state.nodes
      .map((n) => `<option value="${esc(n.isLocal ? 'local' : n.name)}">${esc(n.name)} (${esc(n.platform)})</option>`)
      .join('');
    if ([...nodeSelect.options].some((o) => o.value === prev)) {
      nodeSelect.value = prev;
    }
  }
  if (!state.nodes.length) {
    el.innerHTML = '<div class="empty-row"><span>No devices connected.</span></div>';
    return;
  }
  const capLabel = (c) => {
    const map = {
      'browser.chrome': 'Chrome',
      'browser.shell': 'Browser',
      'os.linux': 'Linux',
      'os.windows': 'Windows',
      'os.macos': 'macOS',
      vault: 'Vault',
    };
    return map[c] || c;
  };
  el.innerHTML = state.nodes
    .map((n) => {
      const caps = (n.capabilities || []).map(capLabel).join(' · ');
      const plat = n.platform ? n.platform.charAt(0).toUpperCase() + n.platform.slice(1) : '';
      return `
      <div class="row-item">
        <div>
          <div class="row-title-line"><i class="dot ${n.online ? 'green' : 'amber'}"></i><strong>${esc(n.name)}</strong><span class="subtle">${esc(plat)}${n.isLocal ? ' · This device' : ''}</span></div>
          ${caps ? `<div class="row-sub">${esc(caps)}</div>` : ''}
        </div>
      </div>`;
    })
    .join('');
}

function renderVault() {
  const el = $('vault-list');
  if (!el) return;
  const addBtn = $('toggle-add-vault-btn');
  const formOpen = !$('vault-add-form')?.classList.contains('hidden');
  if (addBtn) {
    addBtn.classList.toggle('hidden', formOpen || !state.vaultCreds.length);
  }
  if (!state.vaultCreds.length) {
    el.innerHTML = formOpen
      ? ''
      : `<div class="empty-row"><span>No credentials yet.</span><button type="button" class="btn btn-sm" id="empty-add-vault-btn">Add credential</button></div>`;
    $('empty-add-vault-btn')?.addEventListener('click', () => {
      setDrawerOpen($('vault-add-form'), $('toggle-add-vault-btn'), true, $('vault-name'));
      renderVault();
    });
    return;
  }
  el.innerHTML = state.vaultCreds
    .map(
      (c) => `
      <div class="row-item">
        <div>
          <div class="row-title-line"><strong>${esc(c.name)}</strong><span class="subtle">${esc(c.origin)}</span></div>
          <div class="row-sub">${esc(c.username)}</div>
        </div>
        <div class="row-actions">
          <button type="button" class="btn btn-danger btn-xs" data-del-vault="${esc(c.id)}" aria-label="Delete ${esc(c.name)}">×</button>
        </div>
      </div>`,
    )
    .join('');
  el.querySelectorAll('[data-del-vault]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      const cred = state.vaultCreds.find((x) => x.id === b.dataset.delVault);
      const ok = await confirmAction(
        `Delete "${cred?.name || 'this credential'}"? Agents will stop signing in to ${cred?.origin || 'that site'} with it.`,
        'Delete credential',
      );
      if (!ok) return;
      await api(`/api/vault/${encodeURIComponent(b.dataset.delVault)}`, { method: 'DELETE' });
      refreshAll();
    });
  });
}

function renderMobileDevices() {
  const el = $('b1-device-list');
  const pairBtn = $('b1-pair-start-btn');
  if (!el) return;
  const codeShown = !$('b1-pair-box')?.classList.contains('hidden');
  if (pairBtn) {
    pairBtn.classList.toggle('hidden', !state.mobileDevices.length && !codeShown);
  }
  if (!state.mobileDevices.length) {
    el.innerHTML = codeShown
      ? ''
      : '<div class="empty-row"><span>Phones can approve actions and take over tabs, not change settings.</span><button type="button" class="btn btn-primary btn-sm" id="empty-pair-phone-btn">Pair phone</button></div>';
    $('empty-pair-phone-btn')?.addEventListener('click', () => {
      $('b1-pair-start-btn')?.click();
    });
    return;
  }
  el.innerHTML = state.mobileDevices
    .map(
      (d) => `
      <div class="row-item">
        <div>
          <div class="row-title-line">
            <i class="dot ${d.desktopConfirmed ? 'green' : 'amber'}"></i>
            <strong>${esc(d.deviceName)}</strong>
            ${d.sas ? `<span class="subtle">Code ${esc(String(d.sas).slice(0, 3))} ${esc(String(d.sas).slice(3))}</span>` : ''}
          </div>
          <div class="row-sub">${d.desktopConfirmed ? 'Confirmed' : 'Match this code on your phone before confirming.'}</div>
        </div>
        <div class="row-actions">
          ${
            !d.desktopConfirmed
              ? `<button type="button" class="btn btn-primary btn-xs" data-confirm-mob="${esc(d.deviceId)}" data-confirm-sas="${esc(d.sas || '')}">Confirm</button>`
              : ''
          }
          <button type="button" class="btn btn-danger btn-xs" data-revoke-mob="${esc(d.deviceId)}">Revoke</button>
        </div>
      </div>`,
    )
    .join('');

  el.querySelectorAll('[data-confirm-mob]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        await api('/api/mobile/pair/b1/confirm', {
          method: 'POST',
          body: JSON.stringify({
            deviceId: b.dataset.confirmMob,
            sas: b.dataset.confirmSas || '',
          }),
        });
        const box = $('b1-pair-box');
        if (box) {
          box.classList.add('hidden');
          box.innerHTML = '';
        }
        refreshAll();
      } catch (e) {
        toast(e.message, true);
      }
    });
  });

  el.querySelectorAll('[data-revoke-mob]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      const dev = state.mobileDevices.find((x) => x.deviceId === b.dataset.revokeMob);
      const ok = await confirmAction(
        `Revoke "${dev?.deviceName || 'this phone'}"? It will no longer receive approval requests.`,
        'Revoke phone',
      );
      if (!ok) return;
      try {
        await api(`/api/mobile/devices/${encodeURIComponent(b.dataset.revokeMob)}`, { method: 'DELETE' });
        refreshAll();
      } catch (e) {
        toast(e.message, true);
      }
    });
  });
}

const APPROVAL_TTL_MS = 900 * 1000;

function formatApprovalTimeLeft(createdAt) {
  if (!createdAt) return '';
  const createdMs = Date.parse(createdAt);
  if (!Number.isFinite(createdMs)) return '';
  const remSec = Math.max(0, Math.floor((createdMs + APPROVAL_TTL_MS - Date.now()) / 1000));
  if (remSec <= 0) return 'Expired';
  const m = Math.floor(remSec / 60);
  const s = remSec % 60;
  return m > 0 ? `${m}m ${String(s).padStart(2, '0')}s left` : `${s}s left`;
}

function sessionNameById(sessionId) {
  if (!sessionId) return '';
  const found = (state.sessions || []).find((s) => s.id === sessionId);
  return found?.name || sessionId;
}

function highlightInlineDiffPair(oldStr, newStr) {
  const a = String(oldStr ?? '');
  const b = String(newStr ?? '');
  if (a === b) {
    return { oldHtml: esc(a), newHtml: esc(b), changed: false };
  }
  const aChars = Array.from(a);
  const bChars = Array.from(b);
  let prefix = 0;
  const minLen = Math.min(aChars.length, bChars.length);
  while (prefix < minLen && aChars[prefix] === bChars[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    aChars[aChars.length - 1 - suffix] === bChars[bChars.length - 1 - suffix]
  ) {
    suffix++;
  }
  const wrap = (chars, cls) => {
    const pre = esc(chars.slice(0, prefix).join(''));
    const mid = esc(chars.slice(prefix, chars.length - suffix).join(''));
    const post = esc(suffix > 0 ? chars.slice(chars.length - suffix).join('') : '');
    return mid ? `${pre}<mark class="${cls}">${mid}</mark>${post}` : `${pre}${post}`;
  };
  return {
    oldHtml: wrap(aChars, 'apr-diff-hl apr-diff-hl-old'),
    newHtml: wrap(bChars, 'apr-diff-hl apr-diff-hl-new'),
    changed: true,
  };
}

function renderApprovalCardHtml(a, isPending) {
  const rawFields = Array.isArray(a.fields) ? a.fields : [];
  const fieldMap = new Map();
  const extraFields = [];
  const hiddenDetailKeys = new Set(['target', 'tabId', 'argsHash', 'pin', 'copySourceOrigin', 'copyDestOrigin']);
  let copySourceOrigin = '';
  let copyDestOrigin = '';

  for (const f of rawFields) {
    if (!f || !f.key) continue;
    if (f.key === 'copySourceOrigin' && f.value) {
      copySourceOrigin = String(f.value).trim();
      continue;
    }
    if (f.key === 'copyDestOrigin' && f.value) {
      copyDestOrigin = String(f.value).trim();
      continue;
    }
    if (f.key === 'critic' && /^Action class\s+/i.test(String(f.value || '').trim())) {
      continue;
    }
    if (hiddenDetailKeys.has(f.key)) continue;
    if (
      [
        'action',
        'label',
        'context',
        'position',
        'amount',
        'channel',
        'recipient',
        'message',
        'attachments',
        'form',
        'origin',
        'session',
        'critic',
        'oldDescription',
        'newDescription',
        'oldInputs',
        'newInputs',
      ].includes(f.key) &&
      !fieldMap.has(f.key)
    ) {
      fieldMap.set(f.key, f);
    } else {
      extraFields.push(f);
    }
  }

  // G61 + G126 human-first card order:
  // 1. What will happen  2. Item  3. Diffs (for changed/new MCP tools) / Price / Recipient / Full message / Attachments / Form
  // 4. Site  5. Agent / session  6. Time left  7. Real critic warning (only if present)
  const rows = [];
  const actionF = fieldMap.get('action');
  const labelF = fieldMap.get('label');
  if (actionF || labelF) {
    const kindWord = actionF?.value
      ? actionF.value.charAt(0).toUpperCase() + actionF.value.slice(1).replace(/_/g, ' ')
      : '';
    const whatVal =
      kindWord && labelF?.value && !kindWord.toLowerCase().includes(labelF.value.toLowerCase())
        ? `${kindWord} · ${labelF.value}`
        : labelF?.value || kindWord;
    rows.push({ label: 'Action', value: whatVal });
  }
  const ctxF = fieldMap.get('context');
  const posF = fieldMap.get('position');
  if (ctxF || posF) {
    const itemVal = [ctxF?.value, posF?.value].filter(Boolean).join(' · ');
    rows.push({ label: 'Item', value: itemVal });
  }
  const oldDescF = fieldMap.get('oldDescription');
  const newDescF = fieldMap.get('newDescription');
  if (oldDescF || newDescF) {
    const oldVal = String(oldDescF?.value || '');
    const newVal = String(newDescF?.value || '');
    const isNewlyAdded = !oldVal || oldVal.startsWith('(newly added');
    rows.push({
      label: 'Description',
      isDiff: true,
      oldText: isNewlyAdded ? '' : oldVal,
      newText: newVal,
    });
  }
  const oldInpF = fieldMap.get('oldInputs');
  const newInpF = fieldMap.get('newInputs');
  if (oldInpF || newInpF) {
    const oldVal = String(oldInpF?.value || '');
    const newVal = String(newInpF?.value || '');
    const isNewlyAdded = !oldVal || oldVal === '(none)' && (oldDescF?.value || '').startsWith('(newly added');
    if (!isNewlyAdded && oldVal === newVal) {
      rows.push({ label: 'Inputs', value: newVal || '(none)' });
    } else {
      rows.push({
        label: 'Inputs',
        isDiff: true,
        oldText: isNewlyAdded ? '' : oldVal,
        newText: newVal || '(none)',
      });
    }
  }
  if (fieldMap.has('amount')) {
    rows.push({ label: 'Price', value: fieldMap.get('amount').value, strong: true });
  }
  if (fieldMap.has('channel')) {
    rows.push({ label: 'Channel', value: fieldMap.get('channel').value });
  }
  if (fieldMap.has('recipient')) {
    rows.push({ label: 'Recipient', value: fieldMap.get('recipient').value });
  }
  if (fieldMap.has('message')) {
    const mf = fieldMap.get('message');
    const lenNote = mf.totalChars ? ` (${mf.totalChars} chars)` : '';
    rows.push({ label: `Message${lenNote}`, value: mf.value, isMessage: true });
  }
  if (fieldMap.has('attachments')) {
    rows.push({ label: 'Attachments', value: fieldMap.get('attachments').value });
  }
  if (fieldMap.has('form')) {
    rows.push({ label: 'Form', value: fieldMap.get('form').value });
  }
  let copySourceHost = '';
  let copyDestHost = '';
  if (copySourceOrigin) {
    try {
      copySourceHost = new URL(copySourceOrigin).host || copySourceOrigin;
    } catch {
      copySourceHost = copySourceOrigin;
    }
    rows.push({ label: 'Copied from', value: copySourceHost });
  }
  if (copyDestOrigin) {
    try {
      copyDestHost = new URL(copyDestOrigin).host || copyDestOrigin;
    } catch {
      copyDestHost = copyDestOrigin;
    }
  }
  for (const ef of extraFields) {
    rows.push({ label: ef.key, value: ef.value });
  }
  if (fieldMap.has('origin')) {
    rows.push({ label: 'Site', value: fieldMap.get('origin').value });
  }
  const sessVal = fieldMap.get('session')?.value || sessionNameById(a.sessionId);
  if (sessVal) {
    rows.push({ label: 'Session', value: sessVal });
  }
  if (isPending) {
    const left = formatApprovalTimeLeft(a.createdAt);
    if (left) rows.push({ label: 'Expires', value: left });
  }
  if (fieldMap.has('critic')) {
    rows.push({ label: 'Warning', value: fieldMap.get('critic').value, isWarn: true });
  }

  const fieldsHtml = rows.length
    ? `<div class="apr-fields">${rows
        .map((r) => {
          if (r.isDiff) {
            if (!r.oldText) {
              return `<div class="apr-field apr-field-block"><span class="apr-field-key">${esc(r.label)}</span><div class="apr-diff-block"><div class="apr-diff-line apr-diff-new"><span class="apr-diff-tag" aria-label="New">+</span><span class="apr-diff-text"><mark class="apr-diff-hl apr-diff-hl-new">${esc(r.newText)}</mark></span></div></div></div>`;
            }
            const diff = highlightInlineDiffPair(r.oldText, r.newText);
            return `<div class="apr-field apr-field-block"><span class="apr-field-key">${esc(r.label)}</span><div class="apr-diff-block"><div class="apr-diff-line apr-diff-old"><span class="apr-diff-tag" aria-label="Before">−</span><span class="apr-diff-text">${diff.oldHtml}</span></div><div class="apr-diff-line apr-diff-new"><span class="apr-diff-tag" aria-label="After">+</span><span class="apr-diff-text">${diff.newHtml}</span></div></div></div>`;
          }
          if (r.isMessage) {
            return `<div class="apr-field apr-field-block"><span class="apr-field-key">${esc(r.label)}</span><div class="apr-message-box">${esc(r.value)}</div></div>`;
          }
          return `<div class="apr-field ${r.isWarn ? 'apr-field-warn' : ''}"><span class="apr-field-key">${esc(r.label)}</span><span class="apr-field-val ${r.strong ? 'apr-field-strong' : ''}">${esc(r.value)}</span></div>`;
        })
        .join('')}</div>`
    : `<div class="row-sub">${esc(a.detail || '')}</div>`;

  const fullArgsText = typeof a.fullArgs === 'string' && a.fullArgs.length ? a.fullArgs : '';
  const statusTag = isPending ? '' : `<span class="subtle">${esc(a.status)}</span>`;

  return `
    <div class="row-item apr-card ${isPending ? 'apr-card-pending' : 'apr-card-done'}">
      <div class="apr-card-body">
        <div class="row-title-line"><strong>${esc(a.title)}</strong>${statusTag}</div>
        ${fieldsHtml}
        ${
          fullArgsText
            ? `<details class="apr-details"><summary class="subtle">Details</summary><pre class="apr-details-pre">${esc(fullArgsText)}</pre></details>`
            : ''
        }
      </div>
      ${
        isPending
          ? `<div class="row-actions apr-actions">
              <button type="button" class="btn btn-danger btn-xs" data-apr="${esc(a.id)}" data-st="rejected">Deny</button>
              ${
                copySourceHost && copyDestHost
                  ? `<button type="button" class="btn btn-xs" data-apr="${esc(a.id)}" data-st="approved" data-allow-origin="1" data-arm-delay="1" data-arm-label="Allow ${esc(copySourceHost)} → ${esc(copyDestHost)}" aria-label="Allow copied text from ${esc(copySourceHost)} to ${esc(copyDestHost)} for this session" disabled>Allow ${esc(copySourceHost)} → ${esc(copyDestHost)} (1s)</button>`
                  : ''
              }
              <button type="button" class="btn btn-primary btn-xs" data-apr="${esc(a.id)}" data-st="approved" data-arm-delay="1" data-arm-label="Approve" disabled>Approve (1s)</button>
            </div>`
          : ''
      }
    </div>`;
}

function renderApprovalsAndAudit() {
  const aprEl = $('approval-list');
  const histWrap = $('approval-history-wrap');
  const histList = $('approval-history-list');
  const histCount = $('approval-history-count');

  const pendingApprovals = state.approvals.filter((a) => a.status === 'pending');
  const finishedApprovals = state.approvals.filter((a) => a.status !== 'pending');

  if (!pendingApprovals.length) {
    aprEl.innerHTML = '<div class="empty-row"><span>No pending approvals.</span></div>';
  } else {
    aprEl.innerHTML = pendingApprovals.map((a) => renderApprovalCardHtml(a, true)).join('');

    // 7 Card Rules: 1-second Approve arming delay + ev.isTrusted verification
    aprEl.querySelectorAll('[data-arm-delay]').forEach((btn) => {
      setTimeout(() => {
        if (!btn.isConnected) return;
        btn.disabled = false;
        btn.textContent = btn.dataset.armLabel || 'Approve';
      }, 1000);
    });

    aprEl.querySelectorAll('[data-apr]').forEach((b) => {
      b.addEventListener('click', async (ev) => {
        if (!ev.isTrusted || b.disabled) return;
        const card = b.closest('.apr-card');
        const cardBtns = card ? Array.from(card.querySelectorAll('[data-apr]')) : [b];
        const origLabel = b.textContent;
        cardBtns.forEach((btn) => { btn.disabled = true; });
        b.textContent = b.dataset.st === 'rejected' ? 'Denying…' : 'Approving…';
        const payload = { status: b.dataset.st };
        if (b.dataset.allowOrigin === '1') {
          payload.allowCopiedFromOrigin = true;
        }
        try {
          await api(`/api/approvals/${encodeURIComponent(b.dataset.apr)}/resolve`, {
            method: 'POST',
            headers: { 'X-Bridge-User-Gesture': 'trusted' },
            body: JSON.stringify(payload),
          });
        } catch (e) {
          toast(e?.message || 'Approval update failed', true);
          b.textContent = origLabel;
          cardBtns.forEach((btn) => { btn.disabled = false; });
        }
        refreshAll();
      });
    });

    // 7 Card Rules: focus Deny by default when a new consequential approval appears on the active Approvals tab.
    const CONSEQUENTIAL_CATS = new Set([
      'payment',
      'send',
      'delete',
      'calendar_save',
      'price_change',
      'shell_command',
      'authority',
      'code_exec_write',
      'mcp_rugpull',
      'mcp_new_tool',
    ]);
    const firstConseq = pendingApprovals.find((a) => CONSEQUENTIAL_CATS.has(a.category));
    const osTabActive = document.getElementById('tab-os')?.classList.contains('active');
    const activeTag = document.activeElement?.tagName;
    const userTyping = activeTag === 'INPUT' || activeTag === 'TEXTAREA' || activeTag === 'SELECT';
    if (osTabActive && firstConseq && !userTyping && state.lastFocusedConsequentialApprovalId !== firstConseq.id) {
      const denyBtn = aprEl.querySelector(
        `button[data-apr="${CSS.escape(firstConseq.id)}"][data-st="rejected"]`,
      );
      if (denyBtn) {
        state.lastFocusedConsequentialApprovalId = firstConseq.id;
        denyBtn.focus({ preventScroll: true });
      }
    }
  }

  if (histWrap && histList) {
    if (!finishedApprovals.length) {
      histWrap.classList.add('hidden');
      histList.innerHTML = '';
    } else {
      histWrap.classList.remove('hidden');
      if (histCount) histCount.textContent = String(finishedApprovals.length);
      histList.innerHTML = finishedApprovals
        .slice(0, 30)
        .map((a) => renderApprovalCardHtml(a, false))
        .join('');
    }
  }

  const audEl = $('audit-list');
  if (!state.audit.length) {
    audEl.innerHTML = '<div class="empty-row"><span>No activity yet.</span></div>';
  } else {
    audEl.innerHTML = state.audit
      .slice(0, 50)
      .map(
        (e) => `
        <div class="row-item">
          <div class="row-title-line">
            <i class="dot ${e.allowed ? 'green' : 'red'}"></i>
            <strong>${esc(e.toolName || e.eventType)}</strong>
            <span class="subtle">${esc(e.reason)}</span>
          </div>
          <span class="row-sub">${esc(e.createdAt.slice(11, 19))}</span>
        </div>`
      )
      .join('');
  }
}

async function runTool(toolName, argsObj) {
  if (!state.activeSessionId) {
    toast('Create or select a session first');
    return;
  }
  $('tool-output').textContent = `Running ${toolName}...`;
  try {
    const res = await api('/api/tools/call', {
      method: 'POST',
      body: JSON.stringify({
        sessionId: state.activeSessionId,
        toolName,
        arguments: argsObj,
      }),
    });
    const text = res.result?.content?.[0]?.text || JSON.stringify(res.result, null, 2);
    $('tool-output').textContent = text;
    refreshAll();
  } catch (e) {
    $('tool-output').textContent = `Error: ${e.message}`;
  }
}

function wireEvents() {
  $('refresh-btn').addEventListener('click', refreshAll);

  $('b1-pair-start-btn')?.addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    try {
      const res = await api('/api/mobile/pair/b1/start', { method: 'POST', body: '{}' });
      const p = res.pairing || {};
      const box = $('b1-pair-box');
      if (box) {
        box.classList.remove('hidden');
        box.innerHTML = `
          <div class="row-item" style="margin-bottom:8px">
            <div>
              <div class="row-title-line"><strong>Pairing code</strong><span class="subtle">Expires in 5 minutes</span></div>
              <div class="row-sub"><code>${esc(p.code || '')}</code></div>
              <div class="row-sub">${esc(res.pairUri || '')}</div>
            </div>
            <button type="button" class="btn btn-xs" id="copy-b1-code-btn">Copy code</button>
          </div>`;
        $('copy-b1-code-btn')?.addEventListener('click', async () => {
          await navigator.clipboard.writeText(p.code || '').catch(() => {});
          toast('Code copied');
        });
      }
      renderMobileDevices();
    } catch (e) {
      toast(e.message);
    }
  });

  // Inline drawer toggles for Mission Control & Sessions/Vault
  $('toggle-new-task-btn')?.addEventListener('click', () => {
    setDrawerOpen($('launch-task-form'), $('toggle-new-task-btn'), true, $('task-goal'));
    renderMissionControl();
  });
  $('cancel-new-task-btn')?.addEventListener('click', () => {
    setDrawerOpen($('launch-task-form'), $('toggle-new-task-btn'), false);
    renderMissionControl();
  });
  $('close-replay-btn')?.addEventListener('click', () => {
    state.selectedTaskId = null;
    $('replay-surface')?.classList.add('hidden');
  });

  $('toggle-new-session-btn')?.addEventListener('click', () => {
    setDrawerOpen($('pair-sessions-form'), $('toggle-pair-sessions-btn'), false);
    setDrawerOpen($('create-session-form'), $('toggle-new-session-btn'), true, $('ses-name'));
    renderSessions();
  });
  $('cancel-new-session-btn')?.addEventListener('click', () => {
    setDrawerOpen($('create-session-form'), $('toggle-new-session-btn'), false);
    renderSessions();
  });
  $('toggle-pair-sessions-btn')?.addEventListener('click', () => {
    setDrawerOpen($('create-session-form'), $('toggle-new-session-btn'), false);
    setDrawerOpen($('pair-sessions-form'), $('toggle-pair-sessions-btn'), true, $('pair-a'));
    renderSessions();
  });
  $('cancel-pair-sessions-btn')?.addEventListener('click', () => {
    setDrawerOpen($('pair-sessions-form'), $('toggle-pair-sessions-btn'), false);
    renderSessions();
  });

  $('toggle-add-vault-btn')?.addEventListener('click', () => {
    setDrawerOpen($('vault-add-form'), $('toggle-add-vault-btn'), true, $('vault-name'));
    renderVault();
  });
  $('cancel-add-vault-btn')?.addEventListener('click', () => {
    setDrawerOpen($('vault-add-form'), $('toggle-add-vault-btn'), false);
    renderVault();
  });

  $('vault-add-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!ev.isTrusted) return;
    const name = $('vault-name').value.trim();
    const origin = $('vault-origin').value.trim();
    const username = $('vault-user').value.trim();
    const secret = $('vault-secret').value;
    const existing = (state.vaultCreds || []).find(
      (c) => (c.name || '').toLowerCase() === name.toLowerCase(),
    );
    let overwrite = false;
    if (existing) {
      const ok = await confirmAction(
        `Replace saved login "${existing.name}" (currently for ${existing.origin}) with this login for ${origin || 'the new site'}?`,
        'Replace login',
      );
      if (!ok) return;
      overwrite = true;
    }
    const submitVault = async (allowOverwrite) =>
      api('/api/vault', {
        method: 'POST',
        body: JSON.stringify({ name, origin, username, secret, overwrite: allowOverwrite }),
      });
    try {
      await submitVault(overwrite);
      $('vault-name').value = '';
      $('vault-origin').value = '';
      $('vault-user').value = '';
      $('vault-secret').value = '';
      setDrawerOpen($('vault-add-form'), $('toggle-add-vault-btn'), false);
      refreshAll();
    } catch (e) {
      if (!overwrite && /VAULT_DUPLICATE_NAME/i.test(e.message || '')) {
        const ok = await confirmAction(
          `A login named "${name}" already exists. Replace it with this login for ${origin || 'the new site'}?`,
          'Replace login',
        );
        if (!ok) return;
        try {
          await submitVault(true);
          $('vault-name').value = '';
          $('vault-origin').value = '';
          $('vault-user').value = '';
          $('vault-secret').value = '';
          setDrawerOpen($('vault-add-form'), $('toggle-add-vault-btn'), false);
          refreshAll();
          return;
        } catch (e2) {
          toast(e2.message, true);
          return;
        }
      }
      toast(e.message, true);
    }
  });

  $('detach-btn').addEventListener('click', async () => {
    const res = await api('/api/browser/detach', { method: 'POST', body: '{}' });
    toast(res.detachSent ? 'Detached debugger targets' : 'No extension connected');
  });

  $('kill-btn').addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    const tripped = state.status?.killSwitch?.tripped;
    if (tripped) {
      await api('/api/kill-switch/reset', { method: 'POST', body: '{}' });
      toast('Kill switch reset');
    } else {
      await api('/api/kill-switch/trip', {
        method: 'POST',
        body: JSON.stringify({ reason: 'Tripped from Control Center' }),
      });
      toast('Kill switch active — all sessions paused & CDP detached');
    }
    refreshAll();
  });

  $('launch-browser-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/browser/launch', { method: 'POST', body: '{}' });
      toast(res.detail || 'Browser launched');
      setTimeout(refreshAll, 1400);
    } catch (e) {
      toast(e.message);
    }
  });

  $('open-tab-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const url = $('open-tab-url').value.trim() || 'https://example.com';
    try {
      const res = await api('/api/browser/tabs/open', {
        method: 'POST',
        body: JSON.stringify({ url }),
      });
      state.selectedTabId = res.tab?.id || state.selectedTabId;
      $('open-tab-url').value = '';
      refreshAll();
    } catch (e) {
      toast(e.message);
    }
  });

  $('nav-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.selectedTabId) return;
    let url = $('nav-url').value.trim();
    if (url && !/^https?:\/\//i.test(url)) url = `https://${url}`;
    try {
      await api(`/api/browser/tabs/${encodeURIComponent(state.selectedTabId)}/navigate`, {
        method: 'POST',
        body: JSON.stringify({ url }),
      });
      setTimeout(refreshAll, 600);
    } catch (e) {
      toast(e.message);
    }
  });

  $('snap-btn').addEventListener('click', async () => {
    if (!state.selectedTabId) return;
    const view = $('browser-view');
    view.innerHTML = '<div class="empty">Reading AXTree &amp; DOM refs...</div>';
    try {
      const res = await api(
        `/api/browser/tabs/${encodeURIComponent(state.selectedTabId)}/snapshot`,
        { method: 'POST', body: '{}' }
      );
      const snap = res.snapshot || {};
      const els = snap.elements || [];
      view.innerHTML = `
        <div class="surface">
          <div class="surface-head">
            <span>${esc(snap.title || snap.url)}</span>
            <span class="subtle">${els.length} refs · ${(snap.axTree || []).length} AX nodes</span>
          </div>
          <div class="list-rows">
            ${els
              .slice(0, 50)
              .map(
                (el) => `
                <div class="el-row">
                  <span><code>${esc(el.ref)}</code> <strong>${esc(el.tag)}</strong> ${esc(el.label || el.href || '')}</span>
                  <button class="btn btn-xs" data-click-ref="${esc(el.ref)}">Click</button>
                </div>`
              )
              .join('')}
          </div>
        </div>`;
      view.querySelectorAll('[data-click-ref]').forEach((b) => {
        b.addEventListener('click', () =>
          runTool('browser_click', { tabId: state.selectedTabId, target: b.dataset.clickRef })
        );
      });
    } catch (e) {
      view.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    }
  });

  $('shot-btn').addEventListener('click', async () => {
    if (!state.selectedTabId || !state.activeSessionId) return;
    const view = $('browser-view');
    view.innerHTML = '<div class="empty">Capturing screenshot...</div>';
    try {
      const res = await api('/api/tools/call', {
        method: 'POST',
        body: JSON.stringify({
          sessionId: state.activeSessionId,
          toolName: 'browser_screenshot',
          arguments: { tabId: state.selectedTabId, fullPage: false },
        }),
      });
      const parsed = JSON.parse(res.result.content[0].text);
      view.innerHTML = `<img class="shot-img" src="data:image/png;base64,${parsed.data}" alt="Tab screenshot" />`;
    } catch (e) {
      view.innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    }
  });

  $('close-tab-btn').addEventListener('click', async () => {
    if (!state.selectedTabId) return;
    await api(`/api/browser/tabs/${encodeURIComponent(state.selectedTabId)}/close`, {
      method: 'POST',
      body: '{}',
    });
    state.selectedTabId = null;
    refreshAll();
  });

  $('active-session-select').addEventListener('change', (ev) => {
    state.activeSessionId = ev.target.value;
    refreshTools();
  });

  $('run-tool-btn').addEventListener('click', () => {
    let args = {};
    try {
      args = JSON.parse($('tool-args').value || '{}');
    } catch {
      toast('Invalid JSON arguments');
      return;
    }
    runTool($('tool-select').value, args);
  });

  document.querySelectorAll('[data-quick-tool]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('tool-select').value = btn.dataset.quickTool;
      $('tool-args').value = btn.dataset.quickArgs;
      runTool(btn.dataset.quickTool, JSON.parse(btn.dataset.quickArgs));
    });
  });

  $('copy-mcp-url').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('mcp-hub-url').value);
    toast('MCP URL copied');
  });

  document.querySelectorAll('[data-copy-connect]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const agent = btn.dataset.copyConnect;
      const cmd = `bridge connect ${agent} --port ${state.status?.port || 4890}`;
      await navigator.clipboard.writeText(cmd).catch(() => {});
      toast(`Copied: ${cmd}`);
    });
  });

  $('launch-task-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!ev.isTrusted) return;
    const errEl = $('task-form-error');
    const setTaskErr = (msg) => {
      if (errEl) {
        errEl.textContent = msg || '';
        errEl.classList.toggle('hidden', !msg);
      }
      if (msg) toast(msg, true);
    };
    setTaskErr('');
    const goal = $('task-goal').value.trim();
    if (!goal) {
      setTaskErr('Enter a task goal.');
      $('task-goal')?.focus();
      return;
    }
    const mode = $('task-mode').value || 'ask';
    const nodeName = $('task-node').value || 'local';
    const costCapUsd = Number($('task-cap').value) || 2.0;
    const recordReplay = Boolean($('task-replay').checked);
    const seedUrl = $('task-seed-url').value.trim();
    // G106: Validate Start URL BEFORE creating or starting the task (reject javascript:, file:, invalid URLs)
    if (seedUrl) {
      let parsedUrl = null;
      try {
        parsedUrl = new URL(seedUrl);
      } catch {
        setTaskErr('Start URL must be a valid http:// or https:// URL.');
        $('task-seed-url')?.focus();
        return;
      }
      if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
        setTaskErr('Start URL must use http:// or https://.');
        $('task-seed-url')?.focus();
        return;
      }
    }
    const sessionId = $('active-session-select')?.value || state.sessions[0]?.id || '';
    if (!sessionId) {
      setTaskErr('Create or select an active session first.');
      return;
    }
    try {
      const res = await api('/api/tasks', {
        method: 'POST',
        body: JSON.stringify({
          sessionId,
          goal: seedUrl ? `${goal} (${seedUrl})` : goal,
          startUrl: seedUrl || undefined,
          autonomyMode: mode,
          nodeName,
          costCapUsd,
          recordReplay,
        }),
      });
      if (!res.ok) throw new Error(res.error || 'Failed to start task');
      $('task-goal').value = '';
      $('task-seed-url').value = '';
      $('task-replay').checked = false;
      setTaskErr('');
      setDrawerOpen($('launch-task-form'), $('toggle-new-task-btn'), false);
      refreshAll();
    } catch (e) {
      setTaskErr(e.message || 'Failed to start task');
    }
  });

  $('run-doctor-btn')?.addEventListener('click', async () => {
    const box = $('doctor-box');
    try {
      const doc = await api('/api/doctor');
      const c = doc.checks || {};
      const items = [
        ['0600 admin.token', c.adminTokenPermissions0600],
        [`Vault backend: ${c.vaultKeyBackend || 'file_0600'}`, c.vaultKeyExists],
        [`Blind Critic: ${c.llmCriticModel || 'deterministic'}`, true],
        [':9222 CDP disabled', c.cdp9222DisabledByDefault],
        ['eval_js disabled', c.evalJsDisabledByDefault],
        ['S1 shell Class-X', c.s1ShellClassXAlwaysOn],
        ['S2 fs denylist', c.s2FsHardDenylistAlwaysOn],
        ['E4 Core nav gate', c.e4SingleCoreNavGate],
        ['RP1 ChaCha20 replay', c.rp1EncryptedReplays],
      ];
      if (box) {
        box.innerHTML = `<div class="list-rows" style="margin-top:6px">${items
          .map(
            ([label, ok]) =>
              `<div class="row-item" style="padding:4px 8px"><span><i class="dot ${ok ? 'green' : 'red'}"></i> ${esc(label)}</span><span class="subtle">${ok ? 'OK' : 'WARN'}</span></div>`,
          )
          .join('')}</div>`;
      }
      toast(doc.ok ? 'Doctor: all checks green' : 'Doctor: warnings found');
    } catch (e) {
      toast(e.message);
    }
  });

  let connType = 'stdio';
  const setConnType = (t) => {
    connType = t;
    $('conn-type-seg')
      .querySelectorAll('.seg')
      .forEach((b) => b.classList.toggle('active', b.dataset.type === t));
    const isHttp = t === 'http';
    $('conn-url-wrap').classList.toggle('hidden', !isHttp);
    $('conn-cmd-wrap').classList.toggle('hidden', isHttp);
    $('conn-note').textContent = isHttp
      ? 'Sends MCP requests to this remote endpoint using optional headers below.'
      : 'The command runs on this computer with your permissions.';
  };
  const setConnErr = (msg) => {
    const errEl = $('conn-form-error');
    if (errEl) {
      errEl.textContent = msg || '';
      errEl.classList.toggle('hidden', !msg);
    }
  };
  const closeConnDialog = () => {
    $('conn-modal-backdrop').classList.add('hidden');
    $('add-connector-form').reset();
    setConnErr('');
  };
  $('open-conn-dialog-btn').addEventListener('click', () => {
    $('conn-modal-backdrop').classList.remove('hidden');
    setConnType('stdio');
    setConnErr('');
    $('conn-name').focus();
  });
  $('close-conn-dialog-btn').addEventListener('click', closeConnDialog);
  $('cancel-conn-dialog-btn').addEventListener('click', closeConnDialog);
  $('conn-modal-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('conn-modal-backdrop')) closeConnDialog();
  });
  $('conn-type-seg')
    .querySelectorAll('.seg')
    .forEach((b) =>
      b.addEventListener('click', () => {
        setConnType(b.dataset.type);
        setConnErr('');
      }),
    );

  $('add-connector-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    setConnErr('');
    const name = $('conn-name').value.trim();
    if (!name) {
      setConnErr('Enter a connector name.');
      $('conn-name')?.focus();
      return;
    }
    const kv = {};
    for (const line of ($('conn-env').value || '').split('\n')) {
      const s = line.trim();
      const eq = s.indexOf('=');
      if (eq > 0 && !s.startsWith('#')) kv[s.slice(0, eq).trim()] = s.slice(eq + 1).trim();
    }
    const tokens = [];
    const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
    let m;
    while ((m = re.exec($('conn-cmd').value.trim())) !== null) tokens.push(m[1] ?? m[2] ?? m[3]);
    if (connType === 'http') {
      const rawUrl = $('conn-url').value.trim();
      if (!/^https?:\/\//i.test(rawUrl)) {
        setConnErr('Connector URL must start with http:// or https://.');
        $('conn-url')?.focus();
        return;
      }
    } else if (!tokens[0]) {
      setConnErr('Enter a command to launch this MCP server.');
      $('conn-cmd')?.focus();
      return;
    }
    const slugifyConnector = (s) =>
      String(s || '')
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '_')
        .replace(/^_+|_+$/g, '');
    const candSlug = slugifyConnector(name);
    const existingConn = (state.connectors || []).find(
      (x) => slugifyConnector(x.connector?.name) === candSlug,
    );
    let overwrite = false;
    if (existingConn) {
      const ok = await confirmAction(
        `Replace existing connector "${existingConn.connector.name}"? Its saved configuration and tool settings will be overwritten.`,
        'Replace connector',
      );
      if (!ok) return;
      overwrite = true;
    }
    const submitBtn = $('conn-submit-btn');
    if (submitBtn?.disabled) return;
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'Connecting…';
    }
    const buildPayload = (allowOverwrite) =>
      connType === 'http'
        ? {
            name,
            transport: 'http',
            url: $('conn-url').value.trim(),
            headers: kv,
            overwrite: allowOverwrite,
          }
        : {
            name,
            transport: 'stdio',
            command: tokens[0] || '',
            args: tokens.slice(1),
            env: kv,
            overwrite: allowOverwrite,
          };
    try {
      const res = await api('/api/connectors', {
        method: 'POST',
        body: JSON.stringify(buildPayload(overwrite)),
      });
      toast(`Connected (${res.discoveredTools || 0} tools)`);
      closeConnDialog();
      refreshAll();
    } catch (e) {
      if (!overwrite && /CONNECTOR_DUPLICATE_NAME/i.test(e.message || '')) {
        const ok = await confirmAction(
          `A connector named "${name}" already exists. Replace its configuration and tool settings?`,
          'Replace connector',
        );
        if (ok) {
          try {
            const res = await api('/api/connectors', {
              method: 'POST',
              body: JSON.stringify(buildPayload(true)),
            });
            toast(`Connected (${res.discoveredTools || 0} tools)`);
            closeConnDialog();
            refreshAll();
            return;
          } catch (e2) {
            setConnErr(e2.message || 'Could not connect to MCP server.');
            toast(e2.message, true);
            return;
          }
        }
        return;
      }
      setConnErr(e.message || 'Could not connect to MCP server.');
      toast(e.message, true);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Add connector';
      }
    }
  });

  $('create-session-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const splitCsv = (v) =>
      v
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
    const paths = splitCsv($('ses-paths').value);
    if (paths.some((p) => p === '*')) {
      toast('Wildcard "*" is not allowed for OS filesystem paths; specify a real folder (S2).');
      return;
    }
    try {
      await api('/api/sessions', {
        method: 'POST',
        body: JSON.stringify({
          name: $('ses-name').value.trim(),
          permissionMode: $('ses-perm').value,
          allowedSites: splitCsv($('ses-sites').value),
          allowedPaths: paths,
          allowedMcps: splitCsv($('ses-mcps').value),
          allowBrowser: $('ses-browser').checked,
          allowOsFs: $('ses-fs').checked,
          allowOsShell: $('ses-shell').checked,
          allowOsWindows: $('ses-win').checked,
          allowBridge: $('ses-bridge').checked,
        }),
      });
      ev.target.reset();
      $('ses-sites').value = '*';
      $('ses-mcps').value = '*';
      $('ses-browser').checked = true;
      $('ses-bridge').checked = true;
      setDrawerOpen($('create-session-form'), $('toggle-new-session-btn'), false);
      refreshAll();
    } catch (e) {
      toast(e.message);
    }
  });

  $('ide-start-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const workspace = $('ide-workspace')?.value?.trim() || '';
    if (!workspace) return;
    const startBtn = $('ide-start-btn');
    if (startBtn?.disabled) return;
    if (startBtn) {
      startBtn.disabled = true;
      startBtn.textContent = 'Starting…';
    }
    try {
      const res = await api('/api/ide/start', {
        method: 'POST',
        body: JSON.stringify({ workspace }),
      });
      state.ide = res.ide || null;
      renderIde();
    } catch (e) {
      toast(e.message, true);
    } finally {
      if (startBtn) {
        startBtn.textContent = 'Start IDE';
        startBtn.disabled = Boolean(state.ide && !state.ide.versionOk);
      }
    }
  });

  $('ide-stop-btn')?.addEventListener('click', async () => {
    const stopBtn = $('ide-stop-btn');
    if (stopBtn?.disabled) return;
    if (stopBtn) {
      stopBtn.disabled = true;
      stopBtn.textContent = 'Stopping…';
    }
    try {
      const res = await api('/api/ide/stop', { method: 'POST', body: '{}' });
      state.ide = res.ide || null;
      renderIde();
    } catch (e) {
      toast(e.message, true);
    } finally {
      if (stopBtn) {
        stopBtn.disabled = false;
        stopBtn.textContent = 'Stop IDE';
      }
    }
  });

  $('ide-open-btn')?.addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    const win = window.open('', '_blank');
    if (win) {
      try {
        win.opener = null;
      } catch {}
    }
    try {
      const res = await api('/api/ide/launch-ticket', {
        method: 'POST',
        headers: { 'X-Bridge-User-Gesture': 'trusted' },
        body: '{}',
      });
      if (res?.launchUrl) {
        if (win) {
          win.location.replace(res.launchUrl);
        } else {
          window.open(res.launchUrl, '_blank', 'noopener,noreferrer');
        }
      } else if (win) {
        win.close();
      }
    } catch (e) {
      if (win) win.close();
      toast(e.message);
    }
  });

  $('ide-copy-pw-btn')?.addEventListener('click', async () => {
    try {
      const res = await api('/api/ide/reveal-password', {
        method: 'POST',
        headers: { 'X-Bridge-User-Gesture': 'trusted' },
        body: '{}',
      });
      if (res?.password && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(res.password);
        toast('Password copied.');
      } else if (res?.password) {
        toast('Clipboard unavailable.');
      }
    } catch (e) {
      toast(e.message);
    }
  });

  $('pair-sessions-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const a = $('pair-a').value;
    const b = $('pair-b').value;
    if (!a || !b || a === b) {
      toast('Choose two different sessions.');
      return;
    }
    await api('/api/sessions/pair', {
      method: 'POST',
      body: JSON.stringify({ sessionA: a, sessionB: b }),
    });
    setDrawerOpen($('pair-sessions-form'), $('toggle-pair-sessions-btn'), false);
    refreshAll();
  });
}

async function connectWs() {
  let ticket = '';
  try {
    const r = await fetch('/api/ws-ticket', {
      method: 'POST',
      credentials: 'same-origin',
    });
    if (!r.ok) {
      setTimeout(() => void connectWs(), 3000);
      return;
    }
    const d = await r.json();
    ticket = d.ticket || '';
  } catch {
    setTimeout(() => void connectWs(), 3000);
    return;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const query = ticket ? `?ticket=${encodeURIComponent(ticket)}` : '';
  const ws = new WebSocket(`${proto}//${location.host}/ws${query}`);
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      const evType = msg?.eventType || msg?.event_type || '';
      if (typeof evType === 'string' && evType.startsWith('relay:')) {
        relayCtrl?.onRelayEvent(evType, msg.payload);
        return;
      }
    } catch {
      // fall through to full refresh
    }
    refreshAll();
  };
  ws.onclose = () => setTimeout(() => void connectWs(), 2500);
}

let chatSettingsCtrl = null;
let relayCtrl = null;

setupTabs();
wireEvents();
relayCtrl = initRelayPanel({
  $,
  api,
  esc,
  toast,
  confirmAction,
  onSwitchToRelayTab: () => switchMainTab('relay'),
});
chatSettingsCtrl = initChatAndSettings({
  $,
  api,
  esc,
  toast,
  state,
  refreshAll,
  confirmAction,
  openRelayTab: () => switchMainTab('relay'),
});
connectWs();
refreshAll().then(() => chatSettingsCtrl?.refreshChatAndSettings());
