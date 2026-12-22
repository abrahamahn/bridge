const $ = (id) => document.getElementById(id);
const apiBridge = window.bridgeBrowser;

const state = {
  meta: null,
  settings: {
    daemonUrl: 'http://127.0.0.1:4890',
    bridgeRelayUrl: 'http://127.0.0.1:4789',
    searchEngine: 'google',
    defaultShellTarget: 'wsl',
    autoDisconnectOnQuit: true,
  },
  tabs: [],
  activeTabId: null,
  bookmarks: [],
  history: [],
  daemonConnected: false,
  attachedTabs: [],
  daemonStatus: null,
  sessions: [],
  activeSessionId: null,
  connectors: [],
  agentsCatalog: [],
  modelProviders: [],
  chatMessages: [],
  chatThreadId: null,
  chatAttachTab: false,
  chatBusy: false,
  tools: [],
  approvals: [],
  audit: [],
  eventsWs: null,
  connType: 'stdio',
  newSesMode: 'guard',
  settingsOpen: false,
  connectorModalOpen: false,
  sessionModalOpen: false,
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

async function daemonApi(path, opts = {}) {
  const base = state.settings.daemonUrl.replace(/\/+$/, '');
  const res = await fetch(`${base}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// ---------- Viewport Bounds & Modal Overlay Layering ----------

function syncViewportBounds() {
  const host = $('viewport-host');
  if (!host) return;
  const r = host.getBoundingClientRect();
  apiBridge.setViewportBounds({
    x: Math.round(r.left),
    y: Math.round(r.top),
    width: Math.round(r.width),
    height: Math.round(r.height),
  });
}

function updateOverlayVisibility() {
  const anyOpen = state.settingsOpen || state.connectorModalOpen || state.sessionModalOpen;
  apiBridge.setOverlayOpen(anyOpen);
}

// ---------- Rendering: Browser Chrome ----------

function getActiveTab() {
  return state.tabs.find((t) => t.id === state.activeTabId) || null;
}

function renderTabs() {
  const strip = $('tabstrip');
  strip.innerHTML = state.tabs
    .map((t) => {
      const fav = t.favicon
        ? `<img class="btab-fav" src="${esc(t.favicon)}" alt="" />`
        : `<span style="font-size:11px;opacity:.65">${t.isNewTab ? '◈' : '○'}</span>`;
      const dbg = t.debuggerAttached ? '<span class="btab-dbg" title="Agent debugger attached"></span>' : '';
      return `
        <div class="btab ${t.id === state.activeTabId ? 'active' : ''}" data-select-tab="${esc(t.id)}" title="${esc(t.url)}">
          ${fav}
          <span class="btab-title">${esc(t.title || 'New Tab')}</span>
          ${dbg}
          <button class="btab-close" data-close-tab="${esc(t.id)}" title="Close tab">×</button>
        </div>`;
    })
    .join('');

  strip.querySelectorAll('[data-select-tab]').forEach((el) => {
    el.addEventListener('click', (ev) => {
      if (ev.target.closest('[data-close-tab]')) return;
      apiBridge.selectTab(el.dataset.selectTab);
    });
  });

  strip.querySelectorAll('[data-close-tab]').forEach((btn) => {
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      apiBridge.closeTab(btn.dataset.closeTab);
    });
  });

  const active = getActiveTab();
  $('nav-back').disabled = !active?.canGoBack;
  $('nav-fwd').disabled = !active?.canGoForward;
  $('nav-reload').disabled = !active || active.isNewTab;
  $('nav-reload').textContent = active?.loading ? '✕' : '↻';

  const omni = $('omnibox-input');
  if (active && document.activeElement !== omni) {
    omni.value = active.isNewTab ? '' : active.url || '';
  }

  const lock = $('omni-lock');
  if (!active || active.isNewTab) lock.textContent = '◎';
  else if (active.url.startsWith('https://')) lock.textContent = '🔒';
  else lock.textContent = '○';

  const isBm = active && !active.isNewTab && state.bookmarks.some((b) => b.url === active.url);
  const star = $('bookmark-btn');
  star.textContent = isBm ? '★' : '☆';
  star.classList.toggle('bookmarked', Boolean(isBm));

  $('newtab-page').classList.toggle('hidden', !active?.isNewTab);

  const detCount = state.attachedTabs.length;
  const detBtn = $('panel-detach-btn');
  detBtn.classList.toggle('hidden', detCount === 0);
  detBtn.textContent = `Detach (${detCount})`;
  $('settings-attached-desc').textContent = `${detCount} tab(s) attached via CDP`;
}

function renderBookmarks() {
  const rail = $('rail-bookmarks');
  rail.innerHTML = state.bookmarks
    .map(
      (b) => `
      <button class="rail-row" data-open-bm="${esc(b.url)}" title="${esc(b.url)}">
        <span class="rail-row-main">
          <span style="opacity:.6">★</span>
          <span class="rail-row-name">${esc(b.title)}</span>
        </span>
      </button>`
    )
    .join('');

  rail.querySelectorAll('[data-open-bm]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (state.activeTabId) apiBridge.navigate(state.activeTabId, btn.dataset.openBm);
    });
  });

  const pins = $('newtab-pins');
  pins.innerHTML = state.bookmarks
    .slice(0, 8)
    .map((b) => {
      let host = b.url;
      try {
        host = new URL(b.url).host;
      } catch {}
      return `
        <button class="pin-card" data-pin-url="${esc(b.url)}">
          <span class="pin-title">${esc(b.title)}</span>
          <span class="pin-host">${esc(host)}</span>
        </button>`;
    })
    .join('');

  pins.querySelectorAll('[data-pin-url]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (state.activeTabId) apiBridge.navigate(state.activeTabId, btn.dataset.pinUrl);
    });
  });
}

function renderDaemonStatus() {
  const pill = $('daemon-pill');
  const online = Boolean(state.daemonStatus?.ok);
  const cdpLinked = state.daemonConnected;
  if (online && cdpLinked) {
    pill.innerHTML = `<i class="dot green"></i><span>Live</span>`;
  } else if (online) {
    pill.innerHTML = `<i class="dot amber"></i><span>HTTP</span>`;
  } else {
    pill.innerHTML = `<i class="dot"></i><span>Offline</span>`;
  }

  $('newtab-status-line').textContent = online
    ? `Daemon connected · ${state.sessions.length} session(s) · ${state.connectors.length} MCP connector(s)`
    : `Daemon offline at ${state.settings.daemonUrl} — start with pnpm daemon:dev`;

  const tripped = Boolean(state.daemonStatus?.killSwitch?.tripped);
  const killBtn = $('kill-btn');
  killBtn.classList.toggle('active-kill', tripped);
  killBtn.textContent = tripped ? 'Resume' : 'Kill';

  const setKillBtn = $('settings-kill-btn');
  setKillBtn.classList.toggle('active-kill', tripped);
  setKillBtn.textContent = tripped ? 'Reset Kill Switch' : 'Trip Kill Switch';

  const pending = state.daemonStatus?.counts?.pendingApprovals || 0;
  const badge = $('apr-badge');
  badge.textContent = pending;
  badge.classList.toggle('hidden', pending === 0);

  $('set-mcp-url').textContent = state.daemonStatus?.mcpUrl || `${state.settings.daemonUrl}/mcp`;

  // Health Grid in Settings -> General
  const healthEl = $('health-grid');
  healthEl.innerHTML = [
    ['Rust Daemon', online ? 'Connected' : 'Offline'],
    ['Browser CDP Bridge', cdpLinked ? 'Attached (WebSocket)' : 'Reconnecting'],
    ['Active Sessions', `${state.daemonStatus?.counts?.activeSessions ?? 0} / ${state.sessions.length}`],
    ['External MCP Tools', String(state.daemonStatus?.counts?.externalTools ?? 0)],
  ]
    .map(
      ([k, v]) => `
      <div class="health-card">
        <span class="health-k">${esc(k)}</span>
        <span class="health-v">${esc(v)}</span>
      </div>`
    )
    .join('');

  // About Grid
  if (state.meta) {
    $('about-grid').innerHTML = [
      ['Bridge Browser', `v${state.meta.appVersion}`],
      ['Chromium Engine', state.meta.chromium],
      ['Electron Shell', state.meta.electron],
      ['Node Runtime', state.meta.node],
    ]
      .map(
        ([k, v]) => `
        <div class="health-card">
          <span class="health-k">${esc(k)}</span>
          <span class="health-v">${esc(v)}</span>
        </div>`
      )
      .join('');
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
  if (!state.activeSessionId && state.sessions.length) {
    state.activeSessionId = state.sessions[0].id;
  }
  const activeSes = state.sessions.find((s) => s.id === state.activeSessionId) || state.sessions[0];
  $('omni-mode-tag').textContent = activeSes ? activeSes.permissionMode : 'Guard';
  $('console-ses-pill').textContent = activeSes ? `${activeSes.name} (${activeSes.permissionMode})` : 'none';

  const commitSessionRename = async (id, nextName) => {
    await daemonApi(`/api/sessions/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ name: nextName }),
    });
    toast(`Renamed → ${nextName}`);
    await refreshDaemon();
  };

  // Left rail sessions
  const rail = $('rail-sessions');
  if (!state.sessions.length) {
    rail.innerHTML = '<div class="empty-sm" style="padding:4px 8px">No sessions</div>';
  } else {
    rail.innerHTML = state.sessions
      .map((s) => {
        const dot = s.status === 'active' ? 'green' : s.status === 'paused' ? 'amber' : 'red';
        return `
          <div class="rail-row ${s.id === state.activeSessionId ? 'selected' : ''}" role="button" tabindex="0" data-pick-ses="${esc(s.id)}">
            <span class="rail-row-main">
              <i class="dot ${dot}"></i>
              <span class="rail-row-name" data-rail-ses-name="${esc(s.id)}" title="${esc(s.name)} (double-click to rename)">${esc(s.name)}</span>
            </span>
            <span class="rail-row-end">
              <button type="button" class="rail-rename-btn" data-rail-rename-ses="${esc(s.id)}" title="Rename session">✎</button>
              <span class="rail-pill">${esc(s.permissionMode)}</span>
            </span>
          </div>`;
      })
      .join('');

    const triggerRailRename = (id) => {
      const ses = state.sessions.find((x) => x.id === id);
      const nameEl = rail.querySelector(`[data-rail-ses-name="${CSS.escape(id)}"]`);
      if (!ses || !nameEl) return;
      startInlineRename(nameEl, ses.name, (next) => commitSessionRename(id, next));
    };

    rail.querySelectorAll('[data-pick-ses]').forEach((row) => {
      row.addEventListener('click', (ev) => {
        if (ev.target.closest('[data-rail-rename-ses]') || ev.target.closest('.inline-rename-input')) return;
        state.activeSessionId = row.dataset.pickSes;
        renderSessions();
        refreshTools();
      });
      row.addEventListener('keydown', (ev) => {
        if (ev.target.closest('.inline-rename-input')) return;
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          state.activeSessionId = row.dataset.pickSes;
          renderSessions();
          refreshTools();
        }
      });
    });

    rail.querySelectorAll('[data-rail-rename-ses]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        triggerRailRename(btn.dataset.railRenameSes);
      });
    });

    rail.querySelectorAll('[data-rail-ses-name]').forEach((el) => {
      el.addEventListener('dblclick', (ev) => {
        ev.stopPropagation();
        triggerRailRename(el.dataset.railSesName);
      });
    });
  }

  // Pair dropdowns
  const opts = state.sessions
    .map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`)
    .join('');
  $('pair-a').innerHTML = opts;
  $('pair-b').innerHTML = opts;

  // Settings -> Sessions list
  const list = $('settings-sessions-list');
  if (!state.sessions.length) {
    list.innerHTML = '<div class="empty-sm">No isolated sessions yet.</div>';
    return;
  }
  list.innerHTML = state.sessions
    .map((s) => {
      const dot = s.status === 'active' ? 'green' : s.status === 'paused' ? 'amber' : 'red';
      const caps = [
        s.allowBrowser ? 'browser' : null,
        s.allowOsFs ? 'fs' : null,
        s.allowOsShell ? 'shell' : null,
        s.allowOsWindows ? 'win' : null,
        s.allowBridge ? 'bridge' : null,
      ]
        .filter(Boolean)
        .join(' · ');
      return `
        <div class="item-card">
          <div class="item-card-top">
            <div>
              <i class="dot ${dot}"></i> <strong class="ses-name-label" data-card-ses-name="${esc(s.id)}" title="Double-click to rename">${esc(s.name)}</strong>
              <span class="muted"> ${esc(s.status)} · peers:${s.peerSessionIds.length}</span>
              <div class="feed-sub">${esc(caps)} · sites:${esc((s.allowedSites || ['*']).join(','))}</div>
            </div>
            <div class="row-gap">
              <div class="segmented" style="width:168px">
                ${['guard', 'ask', 'auto']
                  .map(
                    (m) =>
                      `<button type="button" class="seg ${s.permissionMode === m ? 'active' : ''}" data-ses-mode="${esc(s.id)}" data-mode="${m}" style="padding:3px 6px;font-size:11px;text-transform:capitalize">${m}</button>`
                  )
                  .join('')}
              </div>
              <button class="btn btn-xs" data-rename-ses-card="${esc(s.id)}">Rename</button>
              <button class="btn btn-xs" data-copy-tok="${esc(s.token)}">Token</button>
              <button class="btn btn-xs" data-toggle-ses="${esc(s.id)}" data-next="${s.status === 'active' ? 'paused' : 'active'}">${s.status === 'active' ? 'Pause' : 'Resume'}</button>
              <button class="btn btn-danger btn-xs" data-del-ses="${esc(s.id)}">×</button>
            </div>
          </div>
        </div>`;
    })
    .join('');

  const triggerCardRename = (id) => {
    const ses = state.sessions.find((x) => x.id === id);
    const nameEl = list.querySelector(`[data-card-ses-name="${CSS.escape(id)}"]`);
    if (!ses || !nameEl) return;
    startInlineRename(nameEl, ses.name, (next) => commitSessionRename(id, next));
  };

  list.querySelectorAll('[data-rename-ses-card]').forEach((b) => {
    b.addEventListener('click', () => triggerCardRename(b.dataset.renameSesCard));
  });

  list.querySelectorAll('[data-card-ses-name]').forEach((el) => {
    el.addEventListener('dblclick', () => triggerCardRename(el.dataset.cardSesName));
  });

  list.querySelectorAll('[data-ses-mode]').forEach((b) => {
    b.addEventListener('click', async () => {
      await daemonApi(`/api/sessions/${encodeURIComponent(b.dataset.sesMode)}`, {
        method: 'PATCH',
        body: JSON.stringify({ permissionMode: b.dataset.mode }),
      });
      toast(`Mode → ${b.dataset.mode}`);
      refreshDaemon();
    });
  });

  list.querySelectorAll('[data-copy-tok]').forEach((b) => {
    b.addEventListener('click', async () => {
      await apiBridge.copyText(b.dataset.copyTok);
      toast('Session token copied');
    });
  });

  list.querySelectorAll('[data-toggle-ses]').forEach((b) => {
    b.addEventListener('click', async () => {
      await daemonApi(`/api/sessions/${encodeURIComponent(b.dataset.toggleSes)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: b.dataset.next }),
      });
      refreshDaemon();
    });
  });

  list.querySelectorAll('[data-del-ses]').forEach((b) => {
    b.addEventListener('click', async () => {
      await daemonApi(`/api/sessions/${encodeURIComponent(b.dataset.delSes)}`, { method: 'DELETE' });
      refreshDaemon();
    });
  });
}

function renderConnectors() {
  const list = $('settings-connectors-list');
  if (!state.connectors.length) {
    list.innerHTML = '<div class="empty-sm">No custom connectors configured yet.</div>';
    return;
  }
  list.innerHTML = state.connectors
    .map(({ connector: c, toolCount }) => {
      const typeLabel = c.transport === 'http' ? 'Remote HTTPS' : 'Command';
      const target = c.transport === 'http' ? c.url : `${c.command} ${(c.args || []).join(' ')}`.trim();
      return `
        <div class="item-card">
          <div class="item-card-top">
            <div>
              <strong>${esc(c.name)}</strong>
              <span class="muted"> · ${typeLabel} · ${toolCount} tool(s)</span>
              <div class="feed-sub">${esc(target)}</div>
            </div>
            <div class="row-gap">
              <button class="btn btn-xs" data-disc-conn="${esc(c.id)}">Discover</button>
              <button class="btn btn-danger btn-xs" data-del-conn="${esc(c.id)}">Remove</button>
            </div>
          </div>
        </div>`;
    })
    .join('');

  list.querySelectorAll('[data-disc-conn]').forEach((b) => {
    b.addEventListener('click', async () => {
      try {
        const res = await daemonApi(`/api/connectors/${encodeURIComponent(b.dataset.discConn)}/discover`, {
          method: 'POST',
        });
        toast(`Discovered ${(res.tools || []).length} tool(s)`);
        refreshDaemon();
      } catch (e) {
        toast(e.message);
      }
    });
  });

  list.querySelectorAll('[data-del-conn]').forEach((b) => {
    b.addEventListener('click', async () => {
      await daemonApi(`/api/connectors/${encodeURIComponent(b.dataset.delConn)}`, { method: 'DELETE' });
      refreshDaemon();
    });
  });
}

function renderAgentsCatalog() {
  const el = $('settings-agents-list');
  if (!el) return;
  if (!state.agentsCatalog.length) {
    el.innerHTML = '<div class="empty-sm">Start Bridge Core (:4890) to detect installed agent programs.</div>';
    return;
  }
  el.innerHTML = state.agentsCatalog
    .map((a) => {
      const dot = a.connected ? 'green' : a.installed ? 'amber' : '';
      const statusText = a.connected ? 'Connected' : a.installed ? 'Installed' : 'Not detected';
      const subBadge = a.supportsSubscriptionCli ? ' · Subscription CLI' : '';
      return `
        <div class="item-card">
          <div class="item-card-top">
            <div>
              <i class="dot ${dot}"></i> <strong>${esc(a.name)}</strong>
              <span class="muted"> · ${esc(a.vendor)} · ${statusText}${subBadge}</span>
              <div class="feed-sub">${esc(a.setupHint)}</div>
            </div>
            <div class="row-gap">
              <button class="btn btn-primary btn-xs" data-connect-agent="${esc(a.id)}">${a.connected ? 'Reconnect' : 'Connect'}</button>
              <button class="btn btn-xs" data-copy-agent="${esc(a.id)}">Copy</button>
            </div>
          </div>
        </div>`;
    })
    .join('');

  el.querySelectorAll('[data-connect-agent]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.connectAgent;
      btn.disabled = true;
      try {
        const res = await daemonApi('/api/agents/connect', {
          method: 'POST',
          body: JSON.stringify({ agent: id, dryRun: false }),
        });
        toast(`Connected ${res.displayName || id}`);
        refreshDaemon();
      } catch (e) {
        toast(e.message);
      } finally {
        btn.disabled = false;
      }
    });
  });

  el.querySelectorAll('[data-copy-agent]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.copyAgent;
      try {
        const res = await daemonApi('/api/agents/connect', {
          method: 'POST',
          body: JSON.stringify({ agent: id, dryRun: true }),
        });
        const text = res.cliCommandHint || JSON.stringify(res.stdioSnippet || res.httpSnippet, null, 2);
        await apiBridge.copyText(text);
        toast(`Copied ${res.displayName || id} config`);
      } catch (e) {
        toast(e.message);
      }
    });
  });
}

function renderModelProviders() {
  const sel = $('agent-provider-select');
  if (!sel) return;
  const prev = sel.value;
  if (!state.modelProviders.length) {
    sel.innerHTML = '<option value="claude-code">Claude Code (connect daemon)</option>';
    return;
  }
  const groups = [
    ['subscription_cli', 'Subscription CLIs (via MCP)'],
    ['local', 'Local Models (Ollama / LM Studio)'],
    ['mcp_connector', 'External MCP Brains'],
    ['byo_api', 'BYO API'],
  ];
  sel.innerHTML = groups
    .map(([kind, label]) => {
      const items = state.modelProviders.filter((p) => p.backendKind === kind);
      if (!items.length) return '';
      const opts = items
        .flatMap((p) => {
          const models = p.suggestedModels?.length ? p.suggestedModels : [p.defaultModel || 'default'];
          return models.map((m) => {
            const mark = p.available ? '● ' : '○ ';
            const val = `${p.id}||${m}`;
            const txt = p.backendKind === 'mcp_connector' ? p.name : `${p.name} · ${m}`;
            return `<option value="${esc(val)}">${mark}${esc(txt)}</option>`;
          });
        })
        .join('');
      return `<optgroup label="${esc(label)}">${opts}</optgroup>`;
    })
    .join('');

  if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
    sel.value = prev;
  } else {
    const firstAvail =
      state.modelProviders.find((p) => p.backendKind === 'subscription_cli' && p.available) ||
      state.modelProviders.find((p) => p.backendKind === 'local' && p.available) ||
      state.modelProviders[0];
    if (firstAvail) {
      sel.value = `${firstAvail.id}||${firstAvail.defaultModel || 'default'}`;
    }
  }
  syncAgentProviderMeta();
  renderShellModelsSettings();
}

function renderShellModelsSettings() {
  const el = $('shell-models-providers-list');
  if (!el) return;
  el.innerHTML = state.modelProviders
    .filter((p) => p.connected || p.available || p.backendKind === 'local')
    .map(
      (p) => `
      <div class="item-card">
        <div class="item-card-top">
          <div>
            <i class="dot ${p.available ? 'green' : ''}"></i> <strong>${esc(p.icon || '◈')} ${esc(p.name)}</strong>
            <span class="muted"> · ${esc(p.vendor)}</span>
            <div class="feed-sub">${esc(p.accountLabel || p.detail)}</div>
          </div>
          <div class="row-gap">
            <button class="btn btn-xs" data-shell-pick="${esc(p.id)}||${esc(p.defaultModel || 'default')}">Use</button>
            ${p.savedId ? `<button class="btn btn-danger btn-xs" data-shell-del-mp="${esc(p.savedId)}">Remove</button>` : ''}
          </div>
        </div>
      </div>`,
    )
    .join('');
  el.querySelectorAll('[data-shell-pick]').forEach((b) => {
    b.addEventListener('click', () => {
      if ($('agent-provider-select')) $('agent-provider-select').value = b.dataset.shellPick;
      syncAgentProviderMeta();
      closeSettings();
      toast('Model selected');
    });
  });
  el.querySelectorAll('[data-shell-del-mp]').forEach((b) => {
    b.addEventListener('click', async () => {
      await daemonApi(`/api/models/providers/${encodeURIComponent(b.dataset.shellDelMp)}`, { method: 'DELETE' });
      toast('Provider removed');
      refreshDaemon();
    });
  });
}

function syncAgentProviderMeta() {
  const sel = $('agent-provider-select');
  if (!sel) return;
  const [pid, mod] = (sel.value || '').split('||');
  const p = state.modelProviders.find((x) => x.id === pid);
  const badge = $('agent-mcp-badge');
  if (badge) badge.classList.toggle('hidden', !p?.mcpAttached);
  if ($('agent-active-label')) {
    $('agent-active-label').textContent = p ? `${p.icon || '◈'} ${p.name} · ${mod || p.defaultModel}` : 'Model';
  }
}

function renderChatFeed() {
  const feed = $('agent-chat-feed');
  if (!feed) return;
  if (!state.chatMessages.length) {
    feed.innerHTML =
      '<div class="empty-sm">Pick a subscription CLI (Claude, Codex/ChatGPT, Grok, Gemini), an MCP brain, or BYO API and ask anything.</div>';
    return;
  }
  feed.innerHTML = state.chatMessages
    .map((m) => {
      const metaRight = m.meta || '';
      return `
        <div class="chat-bubble ${m.role === 'user' ? 'user' : 'assistant'}">
          <div class="chat-bubble-meta">
            <span>${esc(m.label || (m.role === 'user' ? 'You' : 'Agent'))}</span>
            <span>${esc(metaRight)}</span>
          </div>
          <div>${esc(m.content)}</div>
        </div>`;
    })
    .join('');
  feed.scrollTop = feed.scrollHeight;
}

async function sendAgentChat() {
  if (state.chatBusy) return;
  const input = $('agent-chat-input');
  const prompt = (input?.value || '').trim();
  if (!prompt) return;

  const sel = $('agent-provider-select');
  const [providerId, pickedModel] = (sel?.value || 'claude-code||sonnet').split('||');
  const provider = state.modelProviders.find((p) => p.id === providerId);
  const model = pickedModel || undefined;
  const effort = $('agent-effort-select')?.value || 'high';
  const attachActiveTab = state.chatAttachTab || /@tab\b/i.test(prompt);

  state.chatMessages.push({ role: 'user', label: 'You', content: prompt, meta: attachActiveTab ? '+tab' : '' });
  input.value = '';
  state.chatBusy = true;
  $('agent-send-btn').disabled = true;
  $('agent-send-btn').textContent = '■';
  renderChatFeed();

  try {
    const history = state.chatMessages
      .slice(-8, -1)
      .map((m) => ({ role: m.role === 'user' ? 'user' : 'assistant', content: m.content }));
    const res = await daemonApi('/api/agent/chat', {
      method: 'POST',
      body: JSON.stringify({
        providerId,
        backendKind: provider?.backendKind,
        model,
        effort,
        prompt,
        history,
        sessionId: state.activeSessionId || undefined,
        threadId: state.chatThreadId || undefined,
        attachActiveTab,
        enableMcpTools: true,
        mcpConnector: provider?.connectorName || undefined,
        mcpTool: provider?.toolName || undefined,
      }),
    });
    if (res.threadId) state.chatThreadId = res.threadId;
    const costStr = res.usage?.estimatedUsd ? ` · $${res.usage.estimatedUsd.toFixed(4)}` : '';
    const mcpStr = res.mcpAttached ? ' · MCP' : '';
    const toolsStr = res.toolTrace?.length ? ` · ${res.toolTrace.map((t) => t.tool).join(', ')}` : '';
    state.chatMessages.push({
      role: 'assistant',
      label: `${provider?.name || res.providerId} (${res.model})`,
      content: res.reply || '(empty reply)',
      meta: `${Math.round((res.latencyMs || 0) / 100) / 10}s${mcpStr}${toolsStr}${costStr}`,
    });
    refreshDaemon();
  } catch (e) {
    state.chatMessages.push({
      role: 'assistant',
      label: 'Error',
      content: e.message || 'Agent request failed',
      meta: 'failed',
    });
  } finally {
    state.chatBusy = false;
    $('agent-send-btn').disabled = false;
    $('agent-send-btn').textContent = '↑';
    renderChatFeed();
  }
}

function renderAuditAndApprovals() {
  $('audit-count').textContent = state.audit.length;
  const audEl = $('live-audit-list');
  if (!state.audit.length) {
    audEl.innerHTML = '<div class="empty-sm">No tool calls recorded yet.</div>';
  } else {
    audEl.innerHTML = state.audit
      .slice(0, 40)
      .map(
        (e) => `
        <div class="feed-item">
          <div class="feed-top">
            <span><i class="dot ${e.allowed ? 'green' : 'red'}"></i> <strong>${esc(e.toolName || e.eventType)}</strong></span>
            <span class="muted">${esc((e.createdAt || '').slice(11, 19))}</span>
          </div>
          <div class="feed-sub">${esc(e.reason)}</div>
        </div>`
      )
      .join('');
  }

  const aprEl = $('approvals-list');
  if (!state.approvals.length) {
    aprEl.innerHTML = '<div class="empty-sm">No pending approvals. Actions in Ask mode appear here.</div>';
  } else {
    aprEl.innerHTML = state.approvals
      .map(
        (a) => `
        <div class="feed-item">
          <div class="feed-top">
            <strong>${esc(a.title)}</strong>
            <span class="muted">${esc(a.status)}</span>
          </div>
          <div class="feed-sub">${esc(a.detail)}</div>
          ${
            a.status === 'pending'
              ? `<div class="row-gap" style="margin-top:4px">
                  <button class="btn btn-primary btn-xs" data-apr="${esc(a.id)}" data-st="approved">Approve</button>
                  <button class="btn btn-danger btn-xs" data-apr="${esc(a.id)}" data-st="rejected">Reject</button>
                </div>`
              : ''
          }
        </div>`
      )
      .join('');

    aprEl.querySelectorAll('[data-apr]').forEach((b) => {
      b.addEventListener('click', async () => {
        await daemonApi(`/api/approvals/${encodeURIComponent(b.dataset.apr)}/resolve`, {
          method: 'POST',
          body: JSON.stringify({ status: b.dataset.st }),
        });
        toast(b.dataset.st === 'approved' ? 'Approved' : 'Rejected');
        refreshDaemon();
      });
    });
  }
}

// ---------- Daemon Data & Live WebSocket ----------

async function refreshTools() {
  try {
    const q = state.activeSessionId ? `?sessionId=${encodeURIComponent(state.activeSessionId)}` : '';
    const data = await daemonApi(`/api/tools/list${q}`);
    state.tools = data.tools || [];
    const sel = $('tool-select');
    const prev = sel.value;
    sel.innerHTML = state.tools
      .map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`)
      .join('');
    if (prev && state.tools.some((t) => t.name === prev)) sel.value = prev;
  } catch {}
}

async function refreshDaemon() {
  try {
    const [status, sesRes, connRes, aprRes, audRes, catRes, modRes] = await Promise.all([
      daemonApi('/api/status'),
      daemonApi('/api/sessions'),
      daemonApi('/api/connectors'),
      daemonApi('/api/approvals'),
      daemonApi('/api/audit'),
      daemonApi('/api/agents/catalog').catch(() => ({ agents: [] })),
      daemonApi('/api/models/providers').catch(() => ({ providers: [] })),
    ]);
    state.daemonStatus = status;
    state.sessions = sesRes.sessions || [];
    state.connectors = connRes.connectors || [];
    state.approvals = aprRes.approvals || [];
    state.audit = audRes.events || [];
    state.agentsCatalog = catRes.agents || [];
    state.modelProviders = modRes.providers || [];
    renderDaemonStatus();
    renderSessions();
    renderConnectors();
    renderAgentsCatalog();
    renderModelProviders();
    renderAuditAndApprovals();
    refreshTools();
  } catch {
    state.daemonStatus = null;
    renderDaemonStatus();
  }
}

async function checkBridgeRelay() {
  const pill = $('relay-status-pill');
  try {
    const r = await fetch(`${state.settings.bridgeRelayUrl}/api/status`);
    if (r.ok) {
      pill.textContent = 'Running (:4789)';
      return;
    }
  } catch {}
  pill.textContent = 'Offline (:4789)';
}

function connectEventsWs() {
  if (state.eventsWs) {
    try {
      state.eventsWs.close();
    } catch {}
    state.eventsWs = null;
  }
  const wsUrl = state.settings.daemonUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:') + '/ws';
  try {
    const ws = new WebSocket(wsUrl);
    state.eventsWs = ws;
    ws.onmessage = () => refreshDaemon();
    ws.onclose = () => {
      if (state.eventsWs === ws) {
        state.eventsWs = null;
        setTimeout(connectEventsWs, 2500);
      }
    };
  } catch {
    setTimeout(connectEventsWs, 2500);
  }
}

// ---------- Actions ----------

async function runTool(toolName, argsObj, outputTarget = $('tool-output')) {
  if (!state.activeSessionId) {
    toast('No active session');
    return;
  }
  outputTarget.textContent = `Running ${toolName}...`;
  try {
    const res = await daemonApi('/api/tools/call', {
      method: 'POST',
      body: JSON.stringify({
        sessionId: state.activeSessionId,
        toolName,
        arguments: argsObj,
      }),
    });
    const text = res.result?.content?.[0]?.text || JSON.stringify(res.result, null, 2);
    outputTarget.textContent = text;
    refreshDaemon();
  } catch (e) {
    outputTarget.textContent = `Error: ${e.message}`;
  }
}

async function inspectCurrentTab() {
  const active = getActiveTab();
  const box = $('inspector-box');
  if (!active || active.isNewTab) {
    box.innerHTML = '<div class="empty-sm">Navigate to a webpage first to snapshot it.</div>';
    return;
  }
  // Make sure right panel is open on Activity tab
  $('right-panel').classList.remove('collapsed');
  $('toggle-right-btn').classList.add('active');
  syncViewportBounds();
  box.innerHTML = '<div class="empty-sm">Capturing AXTree &amp; interactive DOM refs...</div>';
  try {
    const snap = await apiBridge.snapshotTab(active.id);
    const els = snap.elements || [];
    box.innerHTML = `
      <div class="muted" style="margin-bottom:4px">${esc(snap.title || snap.url)} · ${els.length} refs · ${snap.axNodeCount || 0} AX</div>
      ${els
        .slice(0, 35)
        .map(
          (el) => `
          <div class="ref-row">
            <span class="ref-label"><code>${esc(el.ref)}</code> <strong>${esc(el.tag)}</strong> ${esc(el.label || el.href || '')}</span>
            <button class="btn btn-xs" data-click-ref="${esc(el.ref)}">Click</button>
          </div>`
        )
        .join('')}`;

    box.querySelectorAll('[data-click-ref]').forEach((b) => {
      b.addEventListener('click', async () => {
        try {
          await apiBridge.clickTab(active.id, b.dataset.clickRef);
          toast(`Clicked ${b.dataset.clickRef}`);
        } catch (e) {
          toast(e.message);
        }
      });
    });
  } catch (e) {
    box.innerHTML = `<div class="empty-sm">${esc(e.message)}</div>`;
  }
}

async function toggleKillSwitch() {
  const tripped = Boolean(state.daemonStatus?.killSwitch?.tripped);
  try {
    if (tripped) {
      await daemonApi('/api/kill-switch/reset', { method: 'POST', body: '{}' });
      toast('Kill switch reset');
    } else {
      await apiBridge.detachAllDebuggers();
      await daemonApi('/api/kill-switch/trip', {
        method: 'POST',
        body: JSON.stringify({ reason: 'Tripped from Bridge Browser' }),
      });
      toast('Kill switch active — all sessions paused & CDP detached');
    }
    refreshDaemon();
  } catch (e) {
    await apiBridge.detachAllDebuggers();
    toast(e.message);
  }
}

// ---------- Modal Helpers ----------

function openSettings(section = 'general') {
  state.settingsOpen = true;
  $('settings-backdrop').classList.remove('hidden');
  updateOverlayVisibility();
  selectSettingsSection(section);
  refreshDaemon();
  checkBridgeRelay();
}

function closeSettings() {
  state.settingsOpen = false;
  $('settings-backdrop').classList.add('hidden');
  updateOverlayVisibility();
}

function selectSettingsSection(sec) {
  const titles = {
    general: 'General',
    models: 'Models & Ollama',
    connectors: 'Capabilities & Connectors',
    sessions: 'Sessions & Pairing',
    safety: 'Permissions & Safety',
    os: 'OS Agent',
    bridge: 'Bridge & Mobile',
    about: 'About',
  };
  $('settings-section-title').textContent = titles[sec] || 'Settings';
  document.querySelectorAll('.snav-item').forEach((b) => b.classList.toggle('active', b.dataset.sec === sec));
  document.querySelectorAll('.ssec').forEach((el) => el.classList.toggle('active', el.id === `sec-${sec}`));
}

function openConnectorModal() {
  state.connectorModalOpen = true;
  $('connector-backdrop').classList.remove('hidden');
  updateOverlayVisibility();
  setConnectorType('stdio');
  $('conn-name').focus();
}

function closeConnectorModal() {
  state.connectorModalOpen = false;
  $('connector-backdrop').classList.add('hidden');
  $('add-connector-modal').reset();
  updateOverlayVisibility();
}

function setConnectorType(type) {
  state.connType = type;
  $('conn-type-seg')
    .querySelectorAll('.seg')
    .forEach((b) => b.classList.toggle('active', b.dataset.type === type));
  const isHttp = type === 'http';
  $('conn-url-field').classList.toggle('hidden', !isHttp);
  $('conn-cmd-field').classList.toggle('hidden', isHttp);
  $('conn-note').textContent = isHttp
    ? 'Sends MCP requests to this remote endpoint using optional headers below.'
    : 'The command runs on this computer with your permissions.';
}

function openSessionModal() {
  state.sessionModalOpen = true;
  $('session-backdrop').classList.remove('hidden');
  updateOverlayVisibility();
  $('ns-name').focus();
}

function closeSessionModal() {
  state.sessionModalOpen = false;
  $('session-backdrop').classList.add('hidden');
  $('new-session-modal').reset();
  $('ns-sites').value = '*';
  $('ns-browser').checked = true;
  $('ns-bridge').checked = true;
  updateOverlayVisibility();
}

function parseCommandLine(cmdLine) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(cmdLine)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
  }
  return { command: tokens[0] || '', args: tokens.slice(1) };
}

function parseKeyValues(raw) {
  const out = {};
  for (const line of String(raw || '').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return out;
}

// ---------- Wiring ----------

function wireEvents() {
  // Window controls
  $('win-min').addEventListener('click', () => apiBridge.minimize());
  $('win-max').addEventListener('click', () => apiBridge.toggleMaximize());
  $('win-close').addEventListener('click', () => apiBridge.closeWindow());

  // Sidebars
  $('toggle-left-btn').addEventListener('click', () => {
    $('left-rail').classList.toggle('collapsed');
    syncViewportBounds();
  });
  $('toggle-right-btn').addEventListener('click', () => {
    const collapsed = $('right-panel').classList.toggle('collapsed');
    $('toggle-right-btn').classList.toggle('active', !collapsed);
    syncViewportBounds();
  });

  // Tabs & Navigation
  $('new-tab-btn').addEventListener('click', () => apiBridge.newTab());
  $('nav-back').addEventListener('click', () => apiBridge.goBack(state.activeTabId));
  $('nav-fwd').addEventListener('click', () => apiBridge.goForward(state.activeTabId));
  $('nav-reload').addEventListener('click', () => apiBridge.reload(state.activeTabId));
  $('devtools-btn').addEventListener('click', () => apiBridge.toggleDevTools(state.activeTabId));

  $('omnibox-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const val = $('omnibox-input').value.trim();
    if (!val || !state.activeTabId) return;
    apiBridge.navigate(state.activeTabId, val);
    $('omnibox-input').blur();
  });

  $('newtab-search-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const val = $('newtab-search-input').value.trim();
    if (!val || !state.activeTabId) return;
    apiBridge.navigate(state.activeTabId, val);
    $('newtab-search-input').value = '';
  });

  $('bookmark-btn').addEventListener('click', async () => {
    const active = getActiveTab();
    if (!active || active.isNewTab) return;
    await apiBridge.toggleBookmark(active.url, active.title);
  });

  $('inspect-btn').addEventListener('click', inspectCurrentTab);
  $('panel-snap-btn').addEventListener('click', inspectCurrentTab);
  $('panel-detach-btn').addEventListener('click', async () => {
    await apiBridge.detachAllDebuggers();
    toast('Detached all debuggers');
  });

  // Kill Switch & Settings Triggers
  $('kill-btn').addEventListener('click', toggleKillSwitch);
  $('settings-kill-btn').addEventListener('click', toggleKillSwitch);
  $('settings-detach-btn').addEventListener('click', async () => {
    await apiBridge.detachAllDebuggers();
    toast('Detached all debuggers');
  });

  $('open-settings-btn').addEventListener('click', () => openSettings('general'));
  $('rail-settings-btn').addEventListener('click', () => openSettings('general'));
  $('daemon-pill').addEventListener('click', () => openSettings('general'));
  $('newtab-open-settings').addEventListener('click', () => openSettings('connectors'));
  $('close-settings-btn').addEventListener('click', closeSettings);
  $('settings-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('settings-backdrop')) closeSettings();
  });

  $('rail-relay-btn').addEventListener('click', () => apiBridge.newTab(state.settings.bridgeRelayUrl));
  $('open-relay-tab-btn').addEventListener('click', () => {
    closeSettings();
    apiBridge.newTab(state.settings.bridgeRelayUrl);
  });

  // Settings Left Nav
  document.querySelectorAll('.snav-item').forEach((btn) => {
    btn.addEventListener('click', () => selectSettingsSection(btn.dataset.sec));
  });

  // Right Panel Tabs
  $('panel-tabs')
    .querySelectorAll('.seg')
    .forEach((btn) => {
      btn.addEventListener('click', () => {
        $('panel-tabs')
          .querySelectorAll('.seg')
          .forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.panel-body').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        $(`panel-${btn.dataset.panel}`).classList.add('active');
      });
    });

  // Console Runner
  $('agent-models-btn')?.addEventListener('click', () => openSettings('models'));
  $('agent-tab-toggle-btn')?.addEventListener('click', () => {
    state.chatAttachTab = !state.chatAttachTab;
    $('agent-tab-toggle-btn')?.classList.toggle('active', state.chatAttachTab);
    toast(state.chatAttachTab ? 'Active tab context attached' : 'Tab context detached');
  });
  $('shell-local-kind')?.addEventListener('change', (ev) => {
    if (ev.target.value === 'ollama') $('shell-local-url').value = 'http://127.0.0.1:11434';
    else if (ev.target.value === 'lmstudio') $('shell-local-url').value = 'http://127.0.0.1:1234/v1';
  });
  $('shell-scan-ollama-btn')?.addEventListener('click', async () => {
    try {
      const res = await daemonApi('/api/models/local/discover?kind=ollama');
      toast(res.reachable ? `Ollama live: ${res.models.length} model(s)` : 'Ollama offline at 127.0.0.1:11434');
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });
  $('shell-connect-local-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const kind = $('shell-local-kind').value;
    const baseUrl = $('shell-local-url').value.trim();
    const label = kind === 'ollama' ? 'Ollama' : kind === 'lmstudio' ? 'LM Studio' : 'Custom Local';
    try {
      const res = await daemonApi('/api/models/providers/connect', {
        method: 'POST',
        body: JSON.stringify({ id: kind === 'openai_compatible' ? undefined : kind, name: label, kind, baseUrl }),
      });
      toast(`Connected ${res.provider?.name || label}`);
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });
  $('agent-provider-select')?.addEventListener('change', () => {
    state.chatThreadId = null;
    syncAgentProviderMeta();
  });
  $('agent-reset-btn')?.addEventListener('click', () => {
    state.chatMessages = [];
    state.chatThreadId = null;
    renderChatFeed();
  });
  $('agent-chat-form')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    void sendAgentChat();
  });
  $('agent-chat-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault();
      void sendAgentChat();
    }
  });
  $('refresh-agents-btn')?.addEventListener('click', () => refreshDaemon());
  $('vault-llm-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const prov = $('vault-llm-provider').value;
    const key = $('vault-llm-key').value.trim();
    if (!key) {
      toast('Enter an API key');
      return;
    }
    const origins = {
      grok: 'https://api.x.ai',
      openai: 'https://api.openai.com',
      anthropic: 'https://api.anthropic.com',
      gemini: 'https://generativelanguage.googleapis.com',
      openrouter: 'https://openrouter.ai',
    };
    try {
      await daemonApi('/api/vault', {
        method: 'POST',
        body: JSON.stringify({
          name: `llm:${prov}`,
          origin: origins[prov],
          username: prov,
          secret: key,
        }),
      });
      $('vault-llm-key').value = '';
      toast(`Saved ${prov} key in Blind Vault`);
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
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

  // Settings -> General save
  $('save-general-btn').addEventListener('click', async () => {
    const next = await apiBridge.updateSettings({
      searchEngine: $('set-search-engine').value,
      daemonUrl: $('set-daemon-url').value.trim() || 'http://127.0.0.1:4890',
      autoDisconnectOnQuit: $('set-auto-disconnect').checked,
    });
    state.settings = next;
    connectEventsWs();
    refreshDaemon();
    toast('Settings saved');
  });

  // Settings -> MCP Copy buttons
  $('copy-mcp-endpoint-btn').addEventListener('click', async () => {
    await apiBridge.copyText($('set-mcp-url').textContent);
    toast('MCP endpoint copied');
  });

  $('copy-stdio-json-btn').addEventListener('click', async () => {
    const ses = state.sessions.find((s) => s.id === state.activeSessionId) || state.sessions[0];
    const snippet = JSON.stringify(
      {
        mcpServers: {
          bridge: {
            command: 'uab-daemon',
            args: ['--mcp-stdio'],
            env: { UAB_SESSION_TOKEN: ses?.token || '<paste-session-token>' },
          },
        },
      },
      null,
      2
    );
    await apiBridge.copyText(snippet);
    toast('Stdio MCP JSON copied');
  });

  // Settings -> Add a custom connector (Aside modal)
  $('open-add-connector-btn').addEventListener('click', openConnectorModal);
  $('close-connector-btn').addEventListener('click', closeConnectorModal);
  $('cancel-connector-btn').addEventListener('click', closeConnectorModal);
  $('connector-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('connector-backdrop')) closeConnectorModal();
  });
  $('conn-type-seg')
    .querySelectorAll('.seg')
    .forEach((b) => b.addEventListener('click', () => setConnectorType(b.dataset.type)));

  $('add-connector-modal').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = $('conn-name').value.trim();
    if (!name) return;
    const kv = parseKeyValues($('conn-env').value);
    try {
      let payload;
      if (state.connType === 'http') {
        const url = $('conn-url').value.trim();
        if (!url) {
          toast('URL is required');
          return;
        }
        payload = { name, transport: 'http', url, headers: kv };
      } else {
        const parsed = parseCommandLine($('conn-cmd').value.trim());
        if (!parsed.command) {
          toast('Command is required');
          return;
        }
        payload = { name, transport: 'stdio', command: parsed.command, args: parsed.args, env: kv };
      }
      const res = await daemonApi('/api/connectors', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      toast(`Added "${name}" (${res.discoveredTools || 0} tools)`);
      closeConnectorModal();
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });

  // New Session modal
  $('quick-new-session-btn').addEventListener('click', openSessionModal);
  $('open-new-session-btn').addEventListener('click', openSessionModal);
  $('close-session-btn').addEventListener('click', closeSessionModal);
  $('cancel-session-btn').addEventListener('click', closeSessionModal);
  $('session-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('session-backdrop')) closeSessionModal();
  });
  $('ns-mode-seg')
    .querySelectorAll('.seg')
    .forEach((b) => {
      b.addEventListener('click', () => {
        state.newSesMode = b.dataset.mode;
        $('ns-mode-seg')
          .querySelectorAll('.seg')
          .forEach((x) => x.classList.toggle('active', x.dataset.mode === state.newSesMode));
      });
    });

  $('new-session-modal').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const csv = (v) =>
      v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    try {
      const res = await daemonApi('/api/sessions', {
        method: 'POST',
        body: JSON.stringify({
          name: $('ns-name').value.trim(),
          permissionMode: state.newSesMode,
          allowedSites: csv($('ns-sites').value),
          allowedPaths: csv($('ns-paths').value),
          allowedMcps: ['*'],
          allowBrowser: $('ns-browser').checked,
          allowOsFs: $('ns-fs').checked,
          allowOsShell: $('ns-shell').checked,
          allowOsWindows: $('ns-win').checked,
          allowBridge: $('ns-bridge').checked,
        }),
      });
      state.activeSessionId = res.session?.id || state.activeSessionId;
      toast('Session created');
      closeSessionModal();
      refreshDaemon();
    } catch (e) {
      toast(e.message);
    }
  });

  // Pair two sessions
  $('settings-pair-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const a = $('pair-a').value;
    const b = $('pair-b').value;
    if (!a || !b || a === b) {
      toast('Choose two different sessions');
      return;
    }
    await daemonApi('/api/sessions/pair', {
      method: 'POST',
      body: JSON.stringify({ sessionA: a, sessionB: b }),
    });
    toast('Sessions paired ⇄');
    refreshDaemon();
  });

  // OS Agent settings
  $('shell-target-seg')
    .querySelectorAll('.seg')
    .forEach((b) => {
      b.addEventListener('click', async () => {
        const val = b.dataset.val;
        $('shell-target-seg')
          .querySelectorAll('.seg')
          .forEach((x) => x.classList.toggle('active', x.dataset.val === val));
        state.settings = await apiBridge.updateSettings({ defaultShellTarget: val });
      });
    });

  $('test-win-list-btn').addEventListener('click', () =>
    runTool('os_win_list', {}, $('os-diag-output'))
  );
  $('test-wsl-btn').addEventListener('click', () =>
    runTool('os_shell_run', { command: 'uname -a', target: state.settings.defaultShellTarget || 'wsl' }, $('os-diag-output'))
  );

  // Keyboard shortcuts
  window.addEventListener('keydown', (ev) => {
    const mod = ev.ctrlKey || ev.metaKey;
    if (ev.key === 'Escape') {
      if (state.connectorModalOpen) return closeConnectorModal();
      if (state.sessionModalOpen) return closeSessionModal();
      if (state.settingsOpen) return closeSettings();
    }
    if (mod && ev.key.toLowerCase() === 't') {
      ev.preventDefault();
      apiBridge.newTab();
    } else if (mod && ev.key.toLowerCase() === 'w') {
      ev.preventDefault();
      if (state.activeTabId) apiBridge.closeTab(state.activeTabId);
    } else if (mod && ev.key.toLowerCase() === 'l') {
      ev.preventDefault();
      $('omnibox-input').focus();
      $('omnibox-input').select();
    } else if (mod && ev.key.toLowerCase() === 'r') {
      ev.preventDefault();
      apiBridge.reload(state.activeTabId);
    } else if (mod && ev.key === ',') {
      ev.preventDefault();
      if (state.settingsOpen) closeSettings();
      else openSettings('general');
    } else if (mod && ev.key === '\\') {
      ev.preventDefault();
      $('left-rail').classList.toggle('collapsed');
      syncViewportBounds();
    } else if (mod && ev.key === '.') {
      ev.preventDefault();
      const collapsed = $('right-panel').classList.toggle('collapsed');
      $('toggle-right-btn').classList.toggle('active', !collapsed);
      syncViewportBounds();
    } else if (mod && ev.shiftKey && ev.key.toLowerCase() === 'i') {
      ev.preventDefault();
      apiBridge.toggleDevTools(state.activeTabId);
    }
  });
}

// ---------- Boot ----------

async function boot() {
  wireEvents();

  const ro = new ResizeObserver(() => syncViewportBounds());
  ro.observe($('viewport-host'));
  window.addEventListener('resize', syncViewportBounds);

  apiBridge.onTabsUpdated(({ tabs, activeTabId, attachedTabs }) => {
    state.tabs = tabs || [];
    state.activeTabId = activeTabId || null;
    state.attachedTabs = attachedTabs || [];
    renderTabs();
    renderDaemonStatus();
  });

  apiBridge.onDaemonState(({ connected, attachedTabs }) => {
    state.daemonConnected = Boolean(connected);
    if (attachedTabs) state.attachedTabs = attachedTabs;
    renderTabs();
    renderDaemonStatus();
    if (connected) refreshDaemon();
  });

  apiBridge.onBookmarksUpdated((bms) => {
    state.bookmarks = bms || [];
    renderBookmarks();
    renderTabs();
  });

  apiBridge.onKillSwitchTriggered(() => {
    toast('Kill switch triggered (Alt+Shift+K)');
    refreshDaemon();
  });

  const meta = await apiBridge.getMeta();
  state.meta = meta;
  state.settings = { ...state.settings, ...(meta.settings || {}) };
  state.bookmarks = meta.bookmarks || [];
  state.history = meta.history || [];
  state.daemonConnected = Boolean(meta.daemonConnected);
  state.attachedTabs = meta.attachedTabs || [];

  $('set-search-engine').value = state.settings.searchEngine || 'google';
  $('set-daemon-url').value = state.settings.daemonUrl;
  $('set-auto-disconnect').checked = Boolean(state.settings.autoDisconnectOnQuit);

  const tabData = await apiBridge.listTabs();
  state.tabs = tabData.tabs || [];
  state.activeTabId = tabData.activeTabId || null;

  renderBookmarks();
  renderTabs();
  syncViewportBounds();
  connectEventsWs();
  refreshDaemon();
}

boot();
