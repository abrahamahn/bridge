// R4 security invariant: NEVER read privilege flags (skipPermissions/mode/autoApprove) from URL query/hash,
// and ONLY process privileged actions on genuine human input (ev.isTrusted === true).
const $ = (id) => document.getElementById(id);

const ui = {
  ext: {
    daemonUrl: 'http://127.0.0.1:4890',
    adminToken: '',
    transportMode: 'auto',
    activeTransport: null,
    connected: false,
    attachedTabs: [],
  },
  status: null,
  sessions: [],
  approvals: [],
  connectors: [],
  agentsCatalog: [],
  modelProviders: [],
  chatMessages: [],
  chatThreadId: null,
  chatBusy: false,
  audit: [],
  eventsWs: null,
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
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2200);
}

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (ui.ext.adminToken) {
    headers['Authorization'] = `Bearer ${ui.ext.adminToken}`;
  }
  const res = await fetch(`${ui.ext.daemonUrl}${path}`, {
    ...opts,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function setupTabs() {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  });
}

function renderExtState() {
  const pill = $('ext-pill');
  if (ui.ext.connected) {
    const label = ui.ext.activeTransport === 'native' ? 'Native' : 'WS';
    pill.innerHTML = `<i class="dot green"></i><span>${label}</span>`;
  } else {
    pill.innerHTML = `<i class="dot"></i><span>Offline</span>`;
  }

  const count = (ui.ext.attachedTabs || []).length;
  const detBtn = $('detach-btn');
  detBtn.classList.toggle('hidden', count === 0);
  detBtn.textContent = `Detach (${count})`;

  $('cfg-url').value = ui.ext.daemonUrl;
  if ($('cfg-token')) $('cfg-token').value = ui.ext.adminToken || '';
  $('cfg-transport').value = ui.ext.transportMode;
  $('conn-mode-label').textContent = ui.ext.activeTransport || ui.ext.transportMode;
  renderPendingTakeovers();
}

function renderPendingTakeovers() {
  const el = $('takeover-list');
  if (!el) return;
  const items = ui.ext.pendingTakeovers || [];
  if (!items.length) {
    el.innerHTML = '';
    return;
  }
  el.innerHTML = items
    .map(
      (p) => `
      <div class="item">
        <div class="item-top"><span class="item-title">Blocked navigation in an agent tab</span></div>
        <div class="item-sub">The page tried to open ${esc(p.host || 'another site')}. Bridge blocked it.</div>
        <button class="btn btn-xs" data-takeover="${esc(p.tabId)}">Take over this tab</button>
      </div>`,
    )
    .join('');
  el.querySelectorAll('[data-takeover]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      await chrome.runtime.sendMessage({ type: 'bridge:takeover-tab', tabId: b.dataset.takeover });
    });
  });
}

function renderDaemonState() {
  const s = ui.status;
  if (s) {
    $('mcp-url').value = s.mcpUrl || `${ui.ext.daemonUrl}/mcp`;
    $('ses-count').textContent = s.counts?.sessions ?? 0;
    $('mcp-count').textContent = s.counts?.connectors ?? 0;

    const pending = s.counts?.pendingApprovals ?? 0;
    const badge = $('apr-badge');
    badge.textContent = pending;
    badge.classList.toggle('hidden', pending === 0);

    const killBtn = $('kill-btn');
    if (s.killSwitch?.tripped) {
      killBtn.classList.add('active-kill');
      killBtn.textContent = 'Resume';
    } else {
      killBtn.classList.remove('active-kill');
      killBtn.textContent = 'Kill';
    }
  }

  renderAudit();
  renderSessions();
  renderApprovals();
  renderConnectors();
  renderExtAgentsAndModels();
}

function renderExtAgentsAndModels() {
  const sel = $('ext-provider-select');
  if (sel && ui.modelProviders.length) {
    const prev = sel.value;
    const groups = [
      ['subscription_cli', 'Subscription CLIs (MCP)'],
      ['mcp_connector', 'MCP Brains'],
      ['byo_api', 'BYO API / Local'],
    ];
    sel.innerHTML = groups
      .map(([kind, label]) => {
        const items = ui.modelProviders.filter((p) => p.backendKind === kind);
        if (!items.length) return '';
        return `<optgroup label="${esc(label)}">${items
          .map((p) => `<option value="${esc(p.id)}">${p.available ? '● ' : '○ '}${esc(p.name)}</option>`)
          .join('')}</optgroup>`;
      })
      .join('');
    if (prev && ui.modelProviders.some((p) => p.id === prev)) {
      sel.value = prev;
    } else {
      const first = ui.modelProviders.find((p) => p.backendKind === 'subscription_cli' && p.available)
        || ui.modelProviders[0];
      if (first) sel.value = first.id;
    }
  }

  const catEl = $('ext-agent-catalog');
  if ($('ext-agent-count')) $('ext-agent-count').textContent = String(ui.agentsCatalog.length);
  if (catEl) {
    if (!ui.agentsCatalog.length) {
      catEl.innerHTML = '<div class="subtle">Connect daemon to detect agent programs.</div>';
    } else {
      catEl.innerHTML = ui.agentsCatalog
        .map((a) => `
          <div class="item">
            <div class="item-top">
              <span class="item-title"><i class="dot ${a.connected ? 'green' : a.installed ? 'amber' : ''}"></i> ${esc(a.name)}</span>
              <button class="btn btn-xs" data-ext-connect="${esc(a.id)}">${a.connected ? 'Reconnect' : 'Connect'}</button>
            </div>
            <div class="item-sub">${esc(a.vendor)}${a.supportsSubscriptionCli ? ' · Subscription CLI' : ''}</div>
          </div>`)
        .join('');
      catEl.querySelectorAll('[data-ext-connect]').forEach((btn) => {
        btn.addEventListener('click', async (ev) => {
          if (!ev.isTrusted) return;
          btn.disabled = true;
          try {
            const res = await api('/api/agents/connect', {
              method: 'POST',
              body: JSON.stringify({ agent: btn.dataset.extConnect, dryRun: false }),
            });
            toast(`Connected ${res.displayName || btn.dataset.extConnect}`);
            refreshDaemon();
          } catch (e) {
            toast(e.message);
          } finally {
            btn.disabled = false;
          }
        });
      });
    }
  }
}

function renderExtChat() {
  const el = $('ext-chat-list');
  if (!el) return;
  if (!ui.chatMessages.length) {
    el.innerHTML = '<div class="subtle">Run Claude, Codex (ChatGPT), Grok, Gemini, MCP brains, or BYO API with Bridge MCP attached.</div>';
    return;
  }
  el.innerHTML = ui.chatMessages
    .map((m) => `
      <div class="item">
        <div class="item-top">
          <span class="item-title">${esc(m.label)}</span>
          <span class="subtle">${esc(m.meta || '')}</span>
        </div>
        <div class="item-sub" style="white-space:pre-wrap;color:inherit">${esc(m.content)}</div>
      </div>`)
    .join('');
}

function renderAudit() {
  const el = $('audit-list');
  $('log-count').textContent = ui.audit.length;
  if (!ui.audit.length) {
    el.innerHTML = '<div class="subtle">No actions recorded yet.</div>';
    return;
  }
  el.innerHTML = ui.audit
    .slice(0, 35)
    .map(
      (e) => `
      <div class="item">
        <div class="item-top">
          <span class="item-title"><i class="dot ${e.allowed ? 'green' : 'red'}"></i> ${esc(e.toolName || e.eventType)}</span>
          <span class="subtle mono">${esc((e.createdAt || '').slice(11, 19))}</span>
        </div>
        <div class="item-sub">${esc(e.reason)}</div>
      </div>`
    )
    .join('');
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
  input.setAttribute('aria-label', 'Rename session');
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
  const el = $('session-list');
  if (!ui.sessions.length) {
    el.innerHTML = '<div class="subtle">No sessions yet.</div>';
    return;
  }
  el.innerHTML = ui.sessions
    .map((s) => {
      const dot = s.status === 'active' ? 'green' : s.status === 'paused' ? 'amber' : 'red';
      const sites = (s.allowedSites || ['*']).join(',');
      return `
        <div class="item">
          <div class="item-top">
            <span class="item-title"><i class="dot ${dot}"></i> <span class="ses-name-text" data-ses-name="${esc(s.id)}" title="Double-click to rename">${esc(s.name)}</span></span>
            <span class="subtle">${esc(s.status)}</span>
          </div>
          <div class="item-sub">sites:${esc(sites)} · peers:${s.peerSessionIds.length}</div>
          <div class="item-actions">
            <select class="select-xs" data-mode="${esc(s.id)}">
              <option value="guard" ${s.permissionMode === 'guard' ? 'selected' : ''}>Guard</option>
              <option value="ask" ${s.permissionMode === 'ask' ? 'selected' : ''}>Ask</option>
              <option value="auto" ${s.permissionMode === 'auto' ? 'selected' : ''}>Auto</option>
            </select>
            <button class="btn btn-xs" data-rename-ses="${esc(s.id)}">Rename</button>
            <button class="btn btn-xs" data-token="${esc(s.id)}">Token</button>
            <button class="btn btn-xs" data-toggle="${esc(s.id)}" data-next="${s.status === 'active' ? 'paused' : 'active'}">${s.status === 'active' ? 'Pause' : 'Resume'}</button>
            <button class="btn btn-danger btn-xs" data-del-ses="${esc(s.id)}">×</button>
          </div>
        </div>`;
    })
    .join('');

  const triggerRename = (id) => {
    const ses = ui.sessions.find((x) => x.id === id);
    const labelEl = el.querySelector(`[data-ses-name="${CSS.escape(id)}"]`);
    if (!ses || !labelEl) return;
    startInlineRename(labelEl, ses.name, async (nextName) => {
      await api(`/api/sessions/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: nextName }),
      });
      toast(`Renamed → ${nextName}`);
      refreshDaemon();
    });
  };

  el.querySelectorAll('[data-rename-ses]').forEach((b) => {
    b.addEventListener('click', (ev) => {
      if (!ev.isTrusted) return;
      triggerRename(b.dataset.renameSes);
    });
  });

  el.querySelectorAll('[data-ses-name]').forEach((span) => {
    span.addEventListener('dblclick', (ev) => {
      if (!ev.isTrusted) return;
      triggerRename(span.dataset.sesName);
    });
  });

  el.querySelectorAll('[data-mode]').forEach((sel) => {
    sel.addEventListener('change', async (ev) => {
      if (!ev.isTrusted) return;
      await api(`/api/sessions/${encodeURIComponent(sel.dataset.mode)}`, {
        method: 'PATCH',
        body: JSON.stringify({ permissionMode: sel.value }),
      });
      toast(`Mode → ${sel.value}`);
      refreshDaemon();
    });
  });

  el.querySelectorAll('[data-token]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      try {
        const res = await api(
          `/api/sessions/${encodeURIComponent(b.dataset.token)}/reveal-token`,
          { method: 'POST', body: '{}' },
        );
        await navigator.clipboard.writeText(res.token || '');
        toast('Token copied');
      } catch (e) {
        toast(e.message);
      }
    });
  });

  el.querySelectorAll('[data-toggle]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      await api(`/api/sessions/${encodeURIComponent(b.dataset.toggle)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: b.dataset.next }),
      });
      refreshDaemon();
    });
  });

  el.querySelectorAll('[data-del-ses]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted) return;
      await api(`/api/sessions/${encodeURIComponent(b.dataset.delSes)}`, { method: 'DELETE' });
      refreshDaemon();
    });
  });
}

function renderApprovals() {
  const el = $('approval-list');
  if (!ui.approvals.length) {
    el.innerHTML = '<div class="subtle">No approval requests.</div>';
    return;
  }
  el.innerHTML = ui.approvals
    .map(
      (a) => `
      <div class="item">
        <div class="item-top">
          <span class="item-title">${esc(a.title)}</span>
          <span class="subtle">${esc(a.category || 'approve')} · ${esc(a.status)}</span>
        </div>
        <div class="item-sub">${esc(a.detail)}</div>
        ${
          a.status === 'pending'
            ? `<div class="item-actions">
                <button class="btn btn-danger btn-xs" data-apr="${esc(a.id)}" data-st="rejected" data-default-deny="1">Deny</button>
                <button class="btn btn-primary btn-xs" data-apr="${esc(a.id)}" data-st="approved" data-arm-delay="1" disabled>Approve (1s)</button>
              </div>`
            : ''
        }
      </div>`
    )
    .join('');

  // 7 Card Rules: default focus on Deny + 1-second arming delay on Approve + ev.isTrusted check
  el.querySelectorAll('[data-arm-delay]').forEach((btn) => {
    setTimeout(() => {
      if (!btn.isConnected) return;
      btn.disabled = false;
      btn.textContent = 'Approve';
    }, 1000);
  });

  el.querySelectorAll('[data-apr]').forEach((b) => {
    b.addEventListener('click', async (ev) => {
      if (!ev.isTrusted || b.disabled) return;
      await api(`/api/approvals/${encodeURIComponent(b.dataset.apr)}/resolve`, {
        method: 'POST',
        headers: { 'X-Bridge-User-Gesture': 'trusted' },
        body: JSON.stringify({ status: b.dataset.st }),
      });
      toast(b.dataset.st === 'approved' ? 'Approved' : 'Denied');
      refreshDaemon();
    });
  });
}

function renderConnectors() {
  const el = $('connector-list');
  if (!ui.connectors.length) {
    el.innerHTML = '<div class="subtle">No external MCP servers connected.</div>';
    return;
  }
  el.innerHTML = ui.connectors
    .map(
      ({ connector: c, toolCount }) => `
      <div class="item">
        <div class="item-top">
          <span class="item-title">${esc(c.name)}</span>
          <span class="subtle">${esc(c.transport)} · ${toolCount}</span>
        </div>
        <div class="item-sub">${esc(c.transport === 'http' ? c.url : `${c.command} ${(c.args || []).join(' ')}`)}</div>
        <div class="item-actions">
          <button class="btn btn-xs" data-disc="${esc(c.id)}">Discover</button>
          <button class="btn btn-danger btn-xs" data-del-mcp="${esc(c.id)}">×</button>
        </div>
      </div>`
    )
    .join('');

  el.querySelectorAll('[data-disc]').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        const res = await api(`/api/connectors/${encodeURIComponent(b.dataset.disc)}/discover`, {
          method: 'POST',
        });
        toast(`${(res.tools || []).length} tools discovered`);
        refreshDaemon();
      } catch (e) {
        toast(e.message);
      }
    });
  });

  el.querySelectorAll('[data-del-mcp]').forEach((b) => {
    b.addEventListener('click', async () => {
      await api(`/api/connectors/${encodeURIComponent(b.dataset.delMcp)}`, { method: 'DELETE' });
      refreshDaemon();
    });
  });
}

async function refreshDaemon() {
  try {
    const [status, sesRes, aprRes, connRes, audRes, catRes, modRes] = await Promise.all([
      api('/api/status'),
      api('/api/sessions'),
      api('/api/approvals'),
      api('/api/connectors'),
      api('/api/audit'),
      api('/api/agents/catalog').catch(() => ({ agents: [] })),
      api('/api/models/providers').catch(() => ({ providers: [] })),
    ]);
    ui.status = status;
    ui.sessions = sesRes.sessions || [];
    ui.approvals = aprRes.approvals || [];
    ui.connectors = connRes.connectors || [];
    ui.audit = audRes.events || [];
    ui.agentsCatalog = catRes.agents || [];
    ui.modelProviders = modRes.providers || [];
    renderDaemonState();
  } catch {
    // Daemon offline; UI stays responsive
  }
}

async function connectEventsWs() {
  if (ui.eventsWs) {
    try {
      ui.eventsWs.close();
    } catch {}
    ui.eventsWs = null;
  }
  let ticket = '';
  try {
    const res = await api('/api/ws-ticket', { method: 'POST', body: '{}' });
    ticket = res.ticket || '';
  } catch {
    setTimeout(() => void connectEventsWs(), 3000);
    return;
  }
  const ticketQ = ticket ? `?ticket=${encodeURIComponent(ticket)}` : '';
  const wsUrl = ui.ext.daemonUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:') + '/ws' + ticketQ;
  try {
    const sock = new WebSocket(wsUrl);
    ui.eventsWs = sock;
    sock.onmessage = () => refreshDaemon();
    sock.onclose = () => {
      if (ui.eventsWs === sock) {
        ui.eventsWs = null;
        setTimeout(() => void connectEventsWs(), 3000);
      }
    };
  } catch {
    setTimeout(() => void connectEventsWs(), 3000);
  }
}

function wireEvents() {
  $('open-options-btn')?.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });

  $('ext-agent-new-btn')?.addEventListener('click', () => {
    ui.chatMessages = [];
    ui.chatThreadId = null;
    renderExtChat();
  });

  $('ext-chat-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!ev.isTrusted || ui.chatBusy) return;
    const input = $('ext-chat-input');
    const prompt = (input?.value || '').trim();
    if (!prompt) return;
    const providerId = $('ext-provider-select')?.value || 'claude-code';
    const provider = ui.modelProviders.find((p) => p.id === providerId);
    const model = ($('ext-model-input')?.value || '').trim() || undefined;
    const attachActiveTab = Boolean($('ext-attach-tab')?.checked);

    ui.chatMessages.push({ role: 'user', label: 'You', content: prompt, meta: attachActiveTab ? '+tab' : '' });
    input.value = '';
    ui.chatBusy = true;
    $('ext-chat-send').disabled = true;
    $('ext-chat-send').textContent = '...';
    renderExtChat();
    try {
      const res = await api('/api/agent/chat', {
        method: 'POST',
        body: JSON.stringify({
          providerId,
          backendKind: provider?.backendKind,
          model,
          prompt,
          threadId: ui.chatThreadId || undefined,
          attachActiveTab,
          mcpConnector: provider?.connectorName || undefined,
          mcpTool: provider?.toolName || undefined,
        }),
      });
      if (res.threadId) ui.chatThreadId = res.threadId;
      ui.chatMessages.push({
        role: 'assistant',
        label: provider?.name || res.providerId,
        content: res.reply || '(empty)',
        meta: `${Math.round((res.latencyMs || 0) / 100) / 10}s${res.mcpAttached ? ' · MCP' : ''}`,
      });
      refreshDaemon();
    } catch (e) {
      ui.chatMessages.push({ role: 'assistant', label: 'Error', content: e.message, meta: 'failed' });
    } finally {
      ui.chatBusy = false;
      $('ext-chat-send').disabled = false;
      $('ext-chat-send').textContent = 'Send';
      renderExtChat();
    }
  });

  $('refresh-btn').addEventListener('click', refreshDaemon);

  $('detach-btn').addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'uab:detachAll' });
    toast('Detached chrome.debugger');
  });

  $('kill-btn').addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    const tripped = ui.status?.killSwitch?.tripped;
    if (tripped) {
      await api('/api/kill-switch/reset', { method: 'POST', body: '{}' });
      toast('Kill switch reset');
    } else {
      await chrome.runtime.sendMessage({ type: 'uab:detachAll' });
      await api('/api/kill-switch/trip', {
        method: 'POST',
        body: JSON.stringify({ reason: 'Tripped from Side Panel' }),
      });
      toast('Kill switch active — sessions paused & CDP detached');
    }
    refreshDaemon();
  });

  $('snap-active-btn').addEventListener('click', async () => {
    const box = $('snap-preview');
    box.textContent = 'Reading AXTree & DOM refs...';
    const res = await chrome.runtime.sendMessage({ type: 'uab:snapshotActiveTab' });
    if (!res?.ok) {
      box.textContent = `Error: ${res?.error || 'Failed to snapshot'}`;
      return;
    }
    const snap = res.snapshot;
    const lines = [
      `${snap.title || '(untitled)'} — ${snap.url || ''}`,
      `${snap.elementCount || 0} interactive refs · ${snap.axNodeCount || 0} AX nodes`,
      '---',
      ...(snap.elements || []).slice(0, 25).map((e) => `${e.ref} <${e.tag}> ${e.label || e.href || ''}`),
    ];
    box.textContent = lines.join('\n');
  });

  $('cfg-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!ev.isTrusted) return;
    const res = await chrome.runtime.sendMessage({
      type: 'uab:setConfig',
      daemonUrl: $('cfg-url').value.trim(),
      adminToken: $('cfg-token')?.value.trim() || '',
      transportMode: $('cfg-transport').value,
    });
    if (res?.state) {
      ui.ext = res.state;
      renderExtState();
      connectEventsWs();
      refreshDaemon();
      toast('Reconnecting...');
    }
  });

  $('new-ses-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const csv = (v) =>
      v
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
    try {
      await api('/api/sessions', {
        method: 'POST',
        body: JSON.stringify({
          name: $('ses-name').value.trim(),
          permissionMode: $('ses-mode').value,
          allowedSites: csv($('ses-sites').value),
          allowedPaths: csv($('ses-paths').value),
          allowedMcps: ['*'],
          allowBrowser: $('ses-browser').checked,
          allowOsFs: $('ses-fs').checked,
          allowOsShell: $('ses-shell').checked,
          allowOsWindows: $('ses-win').checked,
          allowBridge: $('ses-bridge').checked,
        }),
      });
      ev.target.reset();
      $('ses-sites').value = '*';
      $('ses-browser').checked = true;
      $('ses-bridge').checked = true;
      toast('Session created');
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });

  $('copy-mcp-btn').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('mcp-url').value);
    toast('MCP URL copied');
  });

  $('mcp-transport').addEventListener('change', (ev) => {
    const isStdio = ev.target.value === 'stdio';
    $('mcp-target-url').classList.toggle('hidden', isStdio);
    $('mcp-cmd').classList.toggle('hidden', !isStdio);
    $('mcp-args').classList.toggle('hidden', !isStdio);
  });

  $('add-mcp-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const transport = $('mcp-transport').value;
    let args = [];
    if (transport === 'stdio' && $('mcp-args').value.trim()) {
      try {
        args = JSON.parse($('mcp-args').value.trim());
      } catch {
        toast('Args must be a JSON array');
        return;
      }
    }
    try {
      const res = await api('/api/connectors', {
        method: 'POST',
        body: JSON.stringify({
          name: $('mcp-name').value.trim(),
          transport,
          url: transport === 'http' ? $('mcp-target-url').value.trim() : null,
          command: transport === 'stdio' ? $('mcp-cmd').value.trim() : null,
          args,
        }),
      });
      ev.target.reset();
      $('mcp-transport').dispatchEvent(new Event('change'));
      toast(`Connected (${res.discoveredTools || 0} tools)`);
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === 'uab:state' && msg.state) {
      ui.ext = msg.state;
      renderExtState();
    }
  });
}

async function boot() {
  setupTabs();
  wireEvents();
  const res = await chrome.runtime.sendMessage({ type: 'uab:getState' }).catch(() => null);
  if (res?.state) {
    ui.ext = res.state;
  }
  renderExtState();
  connectEventsWs();
  refreshDaemon();
}

boot();
