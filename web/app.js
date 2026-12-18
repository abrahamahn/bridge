const TOKEN_KEY = 'agaside_auth_token';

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
  selectedAgyId: '',
  selectedAgyTitle: '',
  selectedAsideId: '',
  selectedAsideTitle: '',
  activeRelayBindingId: '',
  relayMessages: [],
  dashboardBridges: [],
  globalFeed: [],
  feedScope: 'selected',
  activeContext: null,
  ws: null,
};

function $(id) {
  return document.getElementById(id);
}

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
  showToast._t = setTimeout(() => el.classList.add('hidden'), 3200);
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
    headers,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) {
    $('pair-gate').classList.remove('hidden');
    throw new Error(data.error || 'Authentication required');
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
      void loadBridgeContext(state.activeRelayBindingId);
    }
  }
}

function formatTime(iso) {
  if (!iso) return '';
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

function notifyMobile(title, body) {
  if ('Notification' in window && Notification.permission === 'granted') {
    new Notification(title, { body, icon: '/icon.svg', tag: 'agaside-verify' });
  }
  if (navigator.vibrate) {
    navigator.vibrate([120, 60, 120]);
  }
}

// ---------- Rendering ----------

function renderVerifiers() {
  const entries = Object.values(state.presets);
  const select = $('hf-category');
  const chips = $('provider-chips');
  if (!entries.length) return;

  const currentVal = select.value;
  select.innerHTML = entries
    .map((p) => `<option value="${escapeHtml(p.category)}">${escapeHtml(p.label)} (${escapeHtml(p.targetApp)})</option>`)
    .join('');
  if (currentVal) select.value = currentVal;

  const featured = [
    'github_mobile',
    'google_prompt',
    'apple_verify',
    'google_authenticator',
    'facebook_verify',
    'instagram_verify',
  ];
  chips.innerHTML = featured
    .map((key) => state.presets[key])
    .filter(Boolean)
    .map(
      (p) =>
        `<button type="button" class="chip" data-preset="${escapeHtml(p.category)}" style="border-color:${escapeHtml(p.badgeColor)}">${escapeHtml(p.label)}</button>`,
    )
    .join('');

  chips.querySelectorAll('.chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = state.presets[btn.dataset.preset];
      if (!preset) return;
      $('hf-category').value = preset.category;
      $('hf-title').value = `${preset.label} verification`;
      $('hf-instructions').value = preset.defaultInstructions;
      if (preset.supportsChallengeNumber) {
        $('hf-challenge').focus();
      } else {
        $('hf-account').focus();
      }
    });
  });
}

function renderHandoffs() {
  const pending = state.handoffs.filter((h) => h.status === 'pending');
  const resolved = state.handoffs.filter((h) => h.status !== 'pending').slice(0, 15);

  const badge = $('verify-badge');
  badge.textContent = String(pending.length);
  badge.classList.toggle('hidden', pending.length === 0);

  const pendingEl = $('pending-handoffs-list');
  if (pending.length === 0) {
    pendingEl.innerHTML = `
      <div class="panel">
        <strong>No pending verifications</strong>
        <p class="muted" style="margin:6px 0 0">
          When an Antigravity or Aside session hits GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook, or Instagram verification, it will appear right here and alert your phone.
        </p>
      </div>`;
  } else {
    pendingEl.innerHTML = pending
      .map((h) => {
        const preset = state.presets[h.category] || {
          label: h.category,
          badgeColor: '#38bdf8',
          codePlaceholder: 'Optional 6-digit code or note',
        };
        const isCodeEntry = h.responseMode === 'code_entry';
        return `
          <div class="handoff-card" style="border-top-color:${escapeHtml(preset.badgeColor)}">
            <div class="handoff-top">
              <span class="provider-tag" style="background:${escapeHtml(preset.badgeColor)}">${escapeHtml(preset.label)}</span>
              <span class="pill pill-amber">${escapeHtml(h.requester)} • ${formatTime(h.createdAt)}</span>
            </div>
            <div>
              <div style="font-weight:700;font-size:1.05rem">${escapeHtml(h.title)}</div>
              ${h.accountHint ? `<div class="muted">Account: <strong>${escapeHtml(h.accountHint)}</strong></div>` : ''}
              <p class="muted" style="margin:6px 0 0">${escapeHtml(h.instructions)}</p>
            </div>
            ${
              h.challengeCode
                ? `<div class="challenge-box">
                     <div>
                       <div style="font-size:0.78rem;color:#7dd3fc">MATCH NUMBER ON SCREEN</div>
                       <div class="muted">${escapeHtml(h.targetApp)}</div>
                     </div>
                     <div class="challenge-number">${escapeHtml(h.challengeCode)}</div>
                   </div>`
                : ''
            }
            ${
              isCodeEntry
                ? `<div class="code-entry-row">
                     <input
                       id="code-${escapeHtml(h.id)}"
                       type="text"
                       inputmode="numeric"
                       autocomplete="one-time-code"
                       placeholder="${escapeHtml(preset.codePlaceholder || '6-digit code')}"
                     />
                     <button type="button" class="btn btn-ghost btn-sm" data-paste="${escapeHtml(h.id)}">Paste</button>
                   </div>`
                : `<input
                     id="code-${escapeHtml(h.id)}"
                     type="text"
                     placeholder="Optional note for the waiting session (e.g. Approved)"
                   />`
            }
            <div class="handoff-actions">
              <button type="button" class="btn btn-success" data-resolve="${escapeHtml(h.id)}" data-status="completed">
                ${isCodeEntry ? 'Submit Code &amp; Resume' : 'I Approved — Resume Session'}
              </button>
              <button type="button" class="btn btn-danger" data-resolve="${escapeHtml(h.id)}" data-status="rejected">
                Reject
              </button>
            </div>
            ${
              h.deepLink
                ? `<a class="btn btn-ghost btn-sm" href="${escapeHtml(h.deepLink)}" target="_blank" rel="noopener">Open ${escapeHtml(h.targetApp || 'App')} ↗</a>`
                : ''
            }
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
          showToast('Clipboard read denied by browser — paste manually.');
        }
      });
    });

    pendingEl.querySelectorAll('[data-resolve]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.resolve;
        const status = btn.dataset.status;
        const input = $(`code-${id}`);
        const responseNote = input ? input.value.trim() : '';
        try {
          await api(`/api/handoffs/${encodeURIComponent(id)}/resolve`, {
            method: 'POST',
            body: { status, responseNote: responseNote || null },
          });
          showToast(
            status === 'rejected'
              ? 'Verification rejected — agent notified.'
              : 'Verification confirmed — waiting session resumed!',
          );
          await refreshAll();
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  }

  const resolvedEl = $('resolved-handoffs-list');
  if (resolved.length === 0) {
    resolvedEl.innerHTML = '<div class="muted">No resolved verifications yet.</div>';
  } else {
    resolvedEl.innerHTML = resolved
      .map(
        (h) => `
          <div class="audit-row">
            <div>
              <strong>${escapeHtml(h.title)}</strong>
              <span class="muted"> (${escapeHtml(h.category)} • ${escapeHtml(h.resolvedBy || 'system')})</span>
            </div>
            <span class="pill ${h.status === 'rejected' || h.status === 'expired' ? 'pill-red' : 'pill-green'}">${escapeHtml(h.status)}</span>
          </div>`,
      )
      .join('');
  }
}

function renderLiveSessions() {
  const agyEl = $('agy-session-list');
  const asideEl = $('aside-session-list');

  if (state.liveAgy.length === 0) {
    agyEl.innerHTML = '<div class="muted">No live Antigravity conversations detected — paste an ID below.</div>';
  } else {
    agyEl.innerHTML = state.liveAgy
      .map(
        (c) => `
          <button type="button" class="session-item ${state.selectedAgyId === c.id ? 'selected' : ''}" data-agy-id="${escapeHtml(c.id)}" data-agy-title="${escapeHtml(c.title || c.summary.slice(0, 40))}">
            <div class="session-item-title">
              <span>${escapeHtml(c.title || c.summary.slice(0, 48) || '(untitled)')}</span>
              <span class="pill ${c.runState === 'RUN_STATE_RUNNING' ? 'pill-green' : 'pill-muted'}">${escapeHtml(c.runState.replace('RUN_STATE_', '').toLowerCase())}</span>
            </div>
            <div class="session-item-sub">${escapeHtml(c.id)}</div>
          </button>`,
      )
      .join('');
    agyEl.querySelectorAll('[data-agy-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedAgyId = btn.dataset.agyId;
        state.selectedAgyTitle = btn.dataset.agyTitle;
        $('bind-agy-manual').value = state.selectedAgyId;
        renderLiveSessions();
      });
    });
  }

  if (state.liveAside.length === 0) {
    asideEl.innerHTML = '<div class="muted">No live Aside sessions detected — paste a session ID below.</div>';
  } else {
    asideEl.innerHTML = state.liveAside
      .map(
        (s) => `
          <button type="button" class="session-item ${state.selectedAsideId === s.id ? 'selected' : ''}" data-aside-id="${escapeHtml(s.id)}" data-aside-title="${escapeHtml(s.title)}">
            <div class="session-item-title">
              <span>${escapeHtml(s.title || '(untitled)')}</span>
              <span class="pill ${s.status === 'running' ? 'pill-green' : 'pill-muted'}">${escapeHtml(s.status)}</span>
            </div>
            <div class="session-item-sub">${escapeHtml(s.id)} ${s.source ? `• ${escapeHtml(s.source)}` : ''}</div>
          </button>`,
      )
      .join('');
    asideEl.querySelectorAll('[data-aside-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.selectedAsideId = btn.dataset.asideId;
        state.selectedAsideTitle = btn.dataset.asideTitle;
        $('bind-aside-manual').value = state.selectedAsideId;
        renderLiveSessions();
      });
    });
  }
}

function renderBindings() {
  const activeCount = state.bindings.filter((b) => b.status === 'active').length;
  $('bindings-badge').textContent = String(activeCount);

  // Update dropdowns
  const hfBind = $('hf-binding');
  hfBind.innerHTML =
    '<option value="">None (standalone)</option>' +
    state.bindings
      .filter((b) => b.status === 'active')
      .map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)} (${escapeHtml(b.antigravityTitle || b.antigravityConversationId.slice(0, 8))} ↔ ${escapeHtml(b.asideTitle || b.asideSessionId)})</option>`)
      .join('');

  const relaySel = $('relay-binding-select');
  const prevRelay = state.activeRelayBindingId;
  relaySel.innerHTML =
    state.bindings.length === 0
      ? '<option value="">No bindings yet</option>'
      : state.bindings
          .map(
            (b) =>
              `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)} [${escapeHtml(b.status)}]</option>`,
          )
          .join('');
  if (prevRelay && state.bindings.some((b) => b.id === prevRelay)) {
    relaySel.value = prevRelay;
  } else if (state.bindings[0]) {
    state.activeRelayBindingId = state.bindings[0].id;
    relaySel.value = state.activeRelayBindingId;
  }

  const listEl = $('bindings-list');
  if (state.bindings.length === 0) {
    listEl.innerHTML =
      '<div class="muted">No session pairs configured yet. Pick an Antigravity conversation and an Aside session above to create an isolated channel.</div>';
    return;
  }

  listEl.innerHTML = state.bindings
    .map((b) => {
      const statusClass =
        b.status === 'active'
          ? 'pill-green'
          : b.status === 'paused'
            ? 'pill-amber'
            : 'pill-red';
      return `
        <div class="binding-card">
          <div class="binding-head">
            <div>
              <strong>${escapeHtml(b.name)}</strong>
              <span class="pill ${statusClass}" style="margin-left:8px">${escapeHtml(b.status)}</span>
              <span class="pill pill-blue">${escapeHtml(b.direction)}</span>
            </div>
            <div class="muted">
              Agy: ${escapeHtml(b.agyDeliveryMode)} • Aside: ${escapeHtml(b.asideDeliveryMode)}
            </div>
          </div>
          <div class="binding-route">
            <div>
              <div style="font-weight:600">Antigravity: ${escapeHtml(b.antigravityTitle || '(untitled)')}</div>
              <div class="muted">${escapeHtml(b.antigravityConversationId)}</div>
            </div>
            <div style="text-align:center;font-weight:700;color:var(--accent)">⇄</div>
            <div>
              <div style="font-weight:600">Aside: ${escapeHtml(b.asideTitle || '(untitled)')}</div>
              <div class="muted">${escapeHtml(b.asideSessionId)}</div>
            </div>
          </div>
          <div class="binding-actions">
            <button type="button" class="btn btn-sm btn-primary" data-open-relay="${escapeHtml(b.id)}">Open Relay</button>
            <button type="button" class="btn btn-sm" data-copy-token="${escapeHtml(b.channelToken)}" data-copy-name="${escapeHtml(b.name)}">Copy Aside Token</button>
            ${
              b.status === 'active'
                ? `<button type="button" class="btn btn-sm" data-set-status="${escapeHtml(b.id)}" data-status="paused">Pause</button>`
                : `<button type="button" class="btn btn-sm" data-set-status="${escapeHtml(b.id)}" data-status="active">${b.status === 'revoked' ? 'Reconnect' : 'Resume'}</button>`
            }
            <button type="button" class="btn btn-sm btn-danger" data-delete-binding="${escapeHtml(b.id)}">Delete</button>
          </div>
        </div>`;
    })
    .join('');

  listEl.querySelectorAll('[data-open-relay]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeRelayBindingId = btn.dataset.openRelay;
      $('relay-binding-select').value = state.activeRelayBindingId;
      switchTab('relay');
      void loadRelayMessages(state.activeRelayBindingId);
    });
  });

  listEl.querySelectorAll('[data-copy-token]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const hint = `Use AgAside Bridge MCP channel "${btn.dataset.copyName}" with channelToken="${btn.dataset.copyToken}"`;
      await navigator.clipboard.writeText(hint).catch(() => undefined);
      showToast('Copied Aside channel prompt snippet!');
    });
  });

  listEl.querySelectorAll('[data-set-status]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/bindings/${encodeURIComponent(btn.dataset.setStatus)}`, {
        method: 'PATCH',
        body: { status: btn.dataset.status },
      });
      showToast(`Binding marked ${btn.dataset.status}.`);
      await refreshAll();
    });
  });

  listEl.querySelectorAll('[data-delete-binding]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/bindings/${encodeURIComponent(btn.dataset.deleteBinding)}`, {
        method: 'DELETE',
      });
      showToast('Binding deleted.');
      await refreshAll();
    });
  });
}

function renderMonitorOverview() {
  const cardsEl = $('monitor-bridge-cards');
  if (!cardsEl) return;

  const bridges = state.dashboardBridges.length
    ? state.dashboardBridges
    : state.bindings;

  if (bridges.length === 0) {
    cardsEl.innerHTML = `
      <div class="panel">
        <strong>No bridges paired yet</strong>
        <p class="muted" style="margin:6px 0 0">
          Open the <strong>Bindings</strong> tab to pair a specific Antigravity conversation with an Aside browser session.
        </p>
      </div>`;
    $('bridge-context-panel')?.classList.add('hidden');
    return;
  }

  cardsEl.innerHTML = bridges
    .map((b) => {
      const agyState = (b.antigravityLive?.runState || '').toLowerCase();
      const agyRunning = agyState.includes('running');
      const asideState = (b.asideLive?.status || '').toLowerCase();
      const asideRunning = asideState === 'running';
      const selected = b.id === state.activeRelayBindingId;
      const hops = b.hops ? `${b.hops.used}/${b.hops.max}` : '0/6';
      const preview = b.lastMessage
        ? `[${b.lastMessage.sender} → ${b.lastMessage.recipient}] ${b.lastMessage.body}`
        : 'No messages yet — click to inspect or send a command.';
      const statusClass =
        b.status === 'active'
          ? 'pill-green'
          : b.status === 'paused'
            ? 'pill-amber'
            : 'pill-red';

      return `
        <button type="button" class="monitor-card ${selected ? 'selected' : ''}" data-select-bridge="${escapeHtml(b.id)}">
          <div class="monitor-card-top">
            <strong>${escapeHtml(b.name)}</strong>
            <span class="pill ${statusClass}">${escapeHtml(b.status)}</span>
          </div>
          <div style="display:flex;justify-content:space-between;gap:8px;font-size:0.8rem">
            <span><span class="status-dot ${agyRunning ? 'running' : 'idle'}"></span>Agy: ${escapeHtml(b.antigravityTitle || b.antigravityLive?.title || b.antigravityConversationId.slice(0, 8))}</span>
            <span><span class="status-dot ${asideRunning ? 'running' : 'idle'}"></span>Aside: ${escapeHtml(b.asideTitle || b.asideLive?.title || b.asideSessionId.slice(0, 8))}</span>
          </div>
          <div class="monitor-preview">${escapeHtml(preview)}</div>
          <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.75rem;color:var(--muted)">
            <span>Hops: ${escapeHtml(hops)} • ${escapeHtml(b.direction)}</span>
            ${b.pendingHandoffs ? `<span class="pill pill-red">${b.pendingHandoffs} verify</span>` : `<span>${b.lastMessage ? formatTime(b.lastMessage.createdAt) : 'idle'}</span>`}
          </div>
        </button>`;
    })
    .join('');

  cardsEl.querySelectorAll('[data-select-bridge]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeRelayBindingId = btn.dataset.selectBridge;
      $('relay-binding-select').value = state.activeRelayBindingId;
      renderMonitorOverview();
      void loadBridgeContext(state.activeRelayBindingId);
    });
  });

  renderBridgeContextPanel();
}

function renderBridgeContextPanel() {
  const panel = $('bridge-context-panel');
  if (!panel) return;
  const bridge =
    state.dashboardBridges.find((b) => b.id === state.activeRelayBindingId) ||
    state.bindings.find((b) => b.id === state.activeRelayBindingId);

  if (!bridge) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');

  const ctx =
    state.activeContext && state.activeContext.binding?.id === bridge.id
      ? state.activeContext
      : null;

  const agy = ctx?.antigravity || bridge.antigravityLive;
  const asideSession = ctx?.aside?.session || bridge.asideLive;
  const asideAnswer = ctx?.aside?.latestAnswer || '';
  const hops = ctx?.hops || bridge.hops || { used: 0, max: 6 };

  const agyRunState = (agy?.runState || 'unknown')
    .replace('RUN_STATE_', '')
    .toLowerCase();
  $('ctx-agy-state').textContent = agyRunState;
  $('ctx-agy-state').className = `pill ${agyRunState === 'running' ? 'pill-green' : 'pill-muted'}`;
  $('ctx-agy-title').textContent =
    agy?.title || bridge.antigravityTitle || bridge.antigravityConversationId;
  $('ctx-agy-summary').textContent =
    agy?.summary || `Conversation ID: ${bridge.antigravityConversationId}`;

  const asideStatus = String(asideSession?.status || 'unknown').toLowerCase();
  $('ctx-aside-state').textContent = asideStatus;
  $('ctx-aside-state').className = `pill ${asideStatus === 'running' ? 'pill-green' : 'pill-muted'}`;
  $('ctx-aside-title').textContent =
    asideSession?.title || bridge.asideTitle || bridge.asideSessionId;
  $('ctx-aside-answer').textContent =
    asideAnswer ||
    'Click "Inspect Live Context" (or run /inspect) to pull the latest live answer from this Aside session.';

  $('ctx-hops-pill').textContent = `Hops: ${hops.used}/${hops.max}`;
  $('ctx-direction-pill').textContent = bridge.direction;

  const pauseBtn = $('ctx-pause-btn');
  if (pauseBtn) {
    pauseBtn.textContent =
      bridge.status === 'active'
        ? 'Pause Bridge'
        : bridge.status === 'revoked'
          ? 'Reconnect Bridge'
          : 'Resume Bridge';
  }
}

function renderRelayMessages() {
  const el = $('relay-messages');
  const isGlobal = state.feedScope === 'all';
  const heading = $('stream-heading');
  if (heading) {
    const activeBridge = state.bindings.find(
      (b) => b.id === state.activeRelayBindingId,
    );
    heading.textContent = isGlobal
      ? 'All Bridges Live Cross-Communication Stream'
      : activeBridge
        ? `Channel "${activeBridge.name}" Stream`
        : 'Cross-Communication Stream';
  }

  const list = isGlobal ? state.globalFeed : state.relayMessages;
  if (!isGlobal && !state.activeRelayBindingId) {
    el.innerHTML = '<div class="muted">Create a session binding first to open a live bridge stream.</div>';
    return;
  }
  if (list.length === 0) {
    el.innerHTML = '<div class="muted">No messages exchanged yet. Send a message or run a command below.</div>';
    return;
  }
  el.innerHTML = list
    .map(
      (m) => `
        <div class="msg-bubble msg-${escapeHtml(m.sender)}">
          <div class="msg-meta">
            <span>
              ${isGlobal && m.bindingName ? `<span class="pill pill-blue" style="margin-right:6px">${escapeHtml(m.bindingName)}</span>` : ''}
              <strong>${escapeHtml(m.sender)}</strong> → ${escapeHtml(m.recipient)} (${escapeHtml(m.kind)})
            </span>
            <span>${escapeHtml(m.deliveryStatus)} • ${formatTime(m.createdAt)}</span>
          </div>
          <div class="msg-body">${escapeHtml(m.body)}</div>
          ${m.deliveryDetail ? `<div class="muted" style="font-size:0.74rem;margin-top:4px">${escapeHtml(m.deliveryDetail)}</div>` : ''}
        </div>`,
    )
    .join('');
  el.scrollTop = el.scrollHeight;
}

function renderSetupAndAudit() {
  if (state.status) {
    const s = state.status;
    $('status-subtitle').textContent = `${s.counts.bindingsActive} active pair(s) • ${s.counts.pendingHandoffs} pending verification(s)`;

    const healthEl = $('health-cards');
    healthEl.innerHTML = `
      <div class="audit-row">
        <span>Aside CLI (${escapeHtml(s.aside.version || 'not found')})</span>
        <span class="pill ${s.aside.available ? 'pill-green' : 'pill-amber'}">${s.aside.available ? 'Connected' : 'Inbox-only'}</span>
      </div>
      <div class="audit-row">
        <span>Antigravity ConversationService</span>
        <span class="pill ${s.antigravity.conversationServiceConnected ? 'pill-green' : 'pill-amber'}">${s.antigravity.conversationServiceConnected ? 'Connected' : 'Hook fallback'}</span>
      </div>
      <div class="audit-row">
        <span>Antigravity Push Wake (agentapi)</span>
        <span class="pill ${s.antigravity.agentApiAvailable ? 'pill-green' : 'pill-amber'}">${s.antigravity.agentApiAvailable ? 'Active Push' : 'Hook / Inbox'}</span>
      </div>
      <div class="audit-row">
        <span>Transport / HTTPS</span>
        <span class="pill ${s.server.scheme === 'https' || s.setup?.tailscale?.httpsUrl ? 'pill-green' : 'pill-blue'}">${s.setup?.tailscale?.httpsUrl ? 'Tailscale HTTPS Ready' : s.server.scheme.toUpperCase()}</span>
      </div>
    `;

    // Show top setup nudge if local admin and Antigravity integration is not yet installed
    const agySetup = s.setup?.antigravity;
    const nudgeEl = $('setup-nudge');
    if (nudgeEl) {
      nudgeEl.classList.toggle(
        'hidden',
        !s.isAdmin || Boolean(agySetup?.allCoreInstalled),
      );
    }

    // Render 3-Step Interactive Quickstart Checklist
    const qsEl = $('quickstart-steps');
    if (qsEl && s.isAdmin && s.configs) {
      const ts = s.setup?.tailscale;
      const agyReady = Boolean(agySetup?.allCoreInstalled);
      const activePairs = s.counts.bindingsActive;
      qsEl.innerHTML = `
        <div class="qs-step">
          <div class="qs-step-head">
            <div>
              <strong>1. Antigravity Integration (MCP + Identity Guard Hooks + Skill + Sidecar)</strong>
              <div class="muted">Enables Antigravity sessions to call <code>bridge_send_to_aside</code> and stay strictly isolated per conversation.</div>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              <span class="pill ${agyReady ? 'pill-green' : 'pill-amber'}">${agyReady ? 'Installed ✓' : 'Not Installed'}</span>
              <button type="button" class="btn btn-sm btn-primary" id="qs-install-agy-btn">${agyReady ? 'Re-Sync Config' : '1-Click Install'}</button>
            </div>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <span class="pill ${agySetup?.mcpInstalled ? 'pill-green' : 'pill-muted'}">MCP: ${agySetup?.mcpInstalled ? 'OK' : 'missing'}</span>
            <span class="pill ${agySetup?.hooksInstalled ? 'pill-green' : 'pill-muted'}">Hooks: ${agySetup?.hooksInstalled ? 'OK' : 'missing'}</span>
            <span class="pill ${agySetup?.skillInstalled ? 'pill-green' : 'pill-muted'}">Skill: ${agySetup?.skillInstalled ? 'OK' : 'missing'}</span>
            <span class="pill ${agySetup?.sidecarInstalled ? 'pill-green' : 'pill-muted'}">Sidecar: ${agySetup?.sidecarInstalled ? 'ready' : 'optional'}</span>
          </div>
        </div>

        <div class="qs-step">
          <div class="qs-step-head">
            <div>
              <strong>2. Connect Aside (Zero-MCP Sync Already Active + Optional 1-Line Connector)</strong>
              <div class="muted">
                Aside replies already sync back every 5s automatically. To also give Aside direct MCP tools: open
                <strong>Aside → Settings → Capabilities → Connectors → Add a custom connector</strong>, set Type to <strong>Command</strong>, paste this line, leave Env blank, and click <strong>Add</strong>:
              </div>
            </div>
            <span class="pill pill-green">Auto-Sync Active</span>
          </div>
          <div class="qs-inline-copy">
            <input type="text" readonly value="${escapeHtml(s.configs.asideCommandLine)}" id="qs-aside-cmd" />
            <button type="button" class="btn btn-sm btn-primary" id="qs-copy-aside-cmd">Copy Command</button>
          </div>
          ${
            ts?.httpsUrl
              ? `<div class="muted" style="margin-top:4px">
                   <strong>Prefer Remote HTTPS (also unlocks Phone Notifications &amp; Clipboard Paste)?</strong>
                   Run <code>${escapeHtml(ts.serveCommand)}</code> once in WSL, then use Type <strong>Remote HTTPS</strong> with URL:
                 </div>
                 <div class="qs-inline-copy">
                   <input type="text" readonly value="${escapeHtml(s.configs.asideRemoteHttpsUrl || '')}" id="qs-aside-https" />
                   <button type="button" class="btn btn-sm" id="qs-copy-aside-https">Copy HTTPS URL</button>
                 </div>`
              : `<div class="muted" style="margin-top:4px">
                   <strong>Want trusted HTTPS for Remote HTTPS + Mobile PWA Notifications?</strong>
                   Install/sign in to Tailscale and run <code>tailscale serve --bg ${escapeHtml(s.server.port)}</code> (or start with <code>pnpm start:https</code> for local TLS).
                 </div>`
          }
        </div>

        <div class="qs-step">
          <div class="qs-step-head">
            <div>
              <strong>3. Pair Sessions &amp; Start Back-and-Forth Collaboration</strong>
              <div class="muted">
                Bind specific Antigravity ↔ Aside session pairs, then send a task from <strong>Relay Chat</strong> or ask Antigravity directly to collaborate with its bound Aside session.
              </div>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
              <span class="pill ${activePairs > 0 ? 'pill-green' : 'pill-amber'}">${activePairs} active pair(s)</span>
              <button type="button" class="btn btn-sm" id="qs-go-bindings">Manage Bindings</button>
              <button type="button" class="btn btn-sm btn-primary" id="qs-go-relay">Open Relay Chat</button>
            </div>
          </div>
        </div>
      `;

      $('qs-install-agy-btn')?.addEventListener('click', () =>
        void runOneClickAntigravityInstall(),
      );
      $('qs-copy-aside-cmd')?.addEventListener('click', async () => {
        await navigator.clipboard
          .writeText($('qs-aside-cmd')?.value || '')
          .catch(() => undefined);
        showToast('Copied Aside Custom Connector command!');
      });
      $('qs-copy-aside-https')?.addEventListener('click', async () => {
        await navigator.clipboard
          .writeText($('qs-aside-https')?.value || '')
          .catch(() => undefined);
        showToast('Copied Aside Remote HTTPS URL!');
      });
      $('qs-go-bindings')?.addEventListener('click', () => {
        switchTab('bindings');
        void loadLiveSessions();
      });
      $('qs-go-relay')?.addEventListener('click', () => switchTab('relay'));
    } else if (qsEl) {
      qsEl.innerHTML =
        '<div class="muted">Run <code>pnpm setup</code> on your PC or open http://localhost:4789 on desktop to run 1-click setup.</div>';
    }

    if (!$('qr-base-url').value) {
      const preferredUrl =
        s.setup?.tailscale?.httpsUrl ||
        (s.server.reachableUrls || []).find((u) => !u.includes('127.0.0.1'));
      $('qr-base-url').value =
        preferredUrl || `${s.server.scheme}://127.0.0.1:${s.server.port}`;
    }

    const cardsEl = $('copy-config-cards');
    if (cardsEl && s.configs) {
      const configItems = [
        {
          id: 'aside-cmd',
          title: 'Aside → Add a custom connector → Command (1-Line)',
          subtitle: 'Leave Environment variables blank and click Add.',
          content: s.configs.asideCommandLine,
        },
        ...(s.configs.asideRemoteHttpsUrl
          ? [
              {
                id: 'aside-https',
                title: 'Aside → Add a custom connector → Remote HTTPS',
                subtitle: 'Requires `tailscale serve --bg ' + s.server.port + '` running.',
                content: s.configs.asideRemoteHttpsUrl,
              },
            ]
          : []),
        {
          id: 'agy-mcp',
          title: 'Antigravity MCP (~/.gemini/config/mcp_config.json)',
          subtitle: 'Installed automatically by 1-Click Install / `pnpm setup`.',
          content: JSON.stringify(s.configs.antigravityMcp, null, 2),
        },
        {
          id: 'agy-hooks',
          title: 'Antigravity Identity & Auto-Inbox Hooks (~/.gemini/config/hooks.json)',
          subtitle: 'Installed automatically by 1-Click Install / `pnpm setup`.',
          content: JSON.stringify(s.configs.antigravityHooks, null, 2),
        },
        {
          id: 'agy-sidecar',
          title: 'Antigravity Auto-Start Sidecar (~/.gemini/config/sidecars/agaside-bridge/sidecar.json)',
          subtitle: 'Optional: enable in Antigravity Automations/Sidecars.',
          content: JSON.stringify(s.configs.antigravitySidecar, null, 2),
        },
      ];

      cardsEl.innerHTML = configItems
        .map(
          (item) => `
            <div class="config-card">
              <div class="config-card-head">
                <div>
                  <div class="config-card-title">${escapeHtml(item.title)}</div>
                  <div class="config-card-sub">${escapeHtml(item.subtitle)}</div>
                </div>
                <button type="button" class="btn btn-sm btn-primary" data-copy-config="${escapeHtml(item.id)}">Copy JSON</button>
              </div>
              <pre class="code-block" id="cfg-pre-${escapeHtml(item.id)}">${escapeHtml(item.content)}</pre>
            </div>`,
        )
        .join('');

      cardsEl.querySelectorAll('[data-copy-config]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const pre = $(`cfg-pre-${btn.dataset.copyConfig}`);
          if (!pre) return;
          try {
            await navigator.clipboard.writeText(pre.textContent || '');
            const prev = btn.textContent;
            btn.textContent = 'Copied!';
            showToast('Copied JSON to clipboard!');
            setTimeout(() => {
              btn.textContent = prev;
            }, 1600);
          } catch {
            showToast('Clipboard blocked — click the code block and press Ctrl+C.');
          }
        });
      });
    } else if (cardsEl) {
      cardsEl.innerHTML =
        '<div class="muted">Open the Control Center on your local PC (admin view) to copy full MCP configuration JSON blocks.</div>';
    }
  }

  const devEl = $('mobile-devices-list');
  if (state.devices.length === 0) {
    devEl.innerHTML = '<div class="muted">No mobile devices paired yet.</div>';
  } else {
    devEl.innerHTML = state.devices
      .map(
        (d) => `
          <div class="audit-row">
            <div>
              <strong>${escapeHtml(d.label)}</strong>
              <span class="muted"> (${escapeHtml(d.tokenPrefix)}...)</span>
            </div>
            ${
              d.revokedAt
                ? '<span class="pill pill-red">revoked</span>'
                : `<button type="button" class="btn btn-sm btn-danger" data-revoke-dev="${escapeHtml(d.id)}">Revoke</button>`
            }
          </div>`,
      )
      .join('');
    devEl.querySelectorAll('[data-revoke-dev]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api(`/api/mobile/devices/${encodeURIComponent(btn.dataset.revokeDev)}`, {
          method: 'DELETE',
        });
        showToast('Mobile device revoked.');
        await refreshAll();
      });
    });
  }

  const auditEl = $('audit-list');
  if (state.audit.length === 0) {
    auditEl.innerHTML = '<div class="muted">No audit events yet.</div>';
  } else {
    auditEl.innerHTML = state.audit
      .map(
        (ev) => `
          <div class="audit-row">
            <div>
              <span class="pill ${ev.allowed ? 'pill-green' : 'pill-red'}">${ev.allowed ? 'ALLOW' : 'DENY'}</span>
              <strong style="margin-left:6px">${escapeHtml(ev.eventType)}</strong>
              <span class="muted"> — ${escapeHtml(ev.reason)}</span>
            </div>
            <span class="muted">${formatTime(ev.createdAt)}</span>
          </div>`,
      )
      .join('');
  }
}

// ---------- Data Loading ----------

async function loadLiveSessions() {
  $('agy-live-status').textContent = 'loading';
  $('aside-live-status').textContent = 'loading';
  try {
    const data = await api('/api/sessions/live');
    state.liveAgy = data.antigravity?.conversations || [];
    state.liveAside = data.aside?.sessions || [];
    $('agy-live-status').textContent = `${state.liveAgy.length} live`;
    $('agy-live-status').className = 'pill pill-green';
    $('aside-live-status').textContent = `${state.liveAside.length} live`;
    $('aside-live-status').className = 'pill pill-green';
    renderLiveSessions();
  } catch (err) {
    $('agy-live-status').textContent = 'offline';
    $('aside-live-status').textContent = 'offline';
    showToast(`Live session load failed: ${err.message}`);
  }
}

async function loadDashboard() {
  try {
    const data = await api('/api/dashboard');
    state.dashboardBridges = data.bridges || [];
    state.globalFeed = data.globalFeed || [];
    if (
      !state.activeRelayBindingId &&
      state.dashboardBridges.length > 0
    ) {
      const preferred =
        state.dashboardBridges.find((b) => b.status === 'active') ||
        state.dashboardBridges[0];
      state.activeRelayBindingId = preferred.id;
      if ($('relay-binding-select')) {
        $('relay-binding-select').value = state.activeRelayBindingId;
      }
    }
    renderMonitorOverview();
    if (state.feedScope === 'all') {
      renderRelayMessages();
    }
  } catch {
    // ignore transient errors
  }
}

async function loadBridgeContext(bindingId) {
  if (!bindingId) return;
  try {
    const data = await api(
      `/api/bindings/${encodeURIComponent(bindingId)}/context`,
    );
    state.activeContext = data;
    state.relayMessages = data.messages || [];
    renderBridgeContextPanel();
    renderRelayMessages();
  } catch (err) {
    showToast(err.message);
  }
}

async function loadRelayMessages(bindingId) {
  if (!bindingId) return;
  try {
    const data = await api(`/api/bindings/${encodeURIComponent(bindingId)}/messages`);
    state.relayMessages = data.messages || [];
    renderRelayMessages();
  } catch (err) {
    showToast(err.message);
  }
}

async function runBridgeCommand(bindingId, payload) {
  if (!bindingId) {
    showToast('Select a bridge channel first.');
    return;
  }
  try {
    const res = await api(
      `/api/bindings/${encodeURIComponent(bindingId)}/command`,
      {
        method: 'POST',
        body: payload,
      },
    );
    showToast(res.summary || `Command "${res.action}" executed.`);
    if (res.action === 'inspect' && res.data) {
      state.activeContext = {
        binding: state.bindings.find((b) => b.id === bindingId),
        antigravity: res.data.antigravity,
        aside: res.data.aside,
        hops: res.data.hops,
      };
      renderBridgeContextPanel();
    } else {
      await Promise.all([
        refreshAll(),
        loadDashboard(),
        loadBridgeContext(bindingId),
      ]);
    }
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
    renderSetupAndAudit();
    renderMonitorOverview();
    if (state.activeRelayBindingId) {
      await loadRelayMessages(state.activeRelayBindingId);
    }
  } catch {
    // 401 handled by pair-gate
  }
}

// ---------- WebSocket Live Updates ----------

function connectWs() {
  if (state.ws && state.ws.readyState <= 1) return;
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const query = state.token ? `?token=${encodeURIComponent(state.token)}` : '';
  const ws = new WebSocket(`${proto}//${location.host}/ws${query}`);
  state.ws = ws;

  ws.onopen = () => {
    $('ws-pill').textContent = 'WS: live';
    $('ws-pill').className = 'pill pill-green';
  };
  ws.onclose = () => {
    $('ws-pill').textContent = 'WS: reconnecting';
    $('ws-pill').className = 'pill pill-amber';
    setTimeout(connectWs, 3000);
  };
  ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'handoff:created') {
        const h = msg.payload;
        notifyMobile(
          `Verify: ${h.title}`,
          `${h.challengeCode ? `Number: ${h.challengeCode} — ` : ''}${h.instructions}`,
        );
        showToast(`New verification: ${h.title}`);
        void refreshAll();
      } else if (
        msg.type === 'handoff:resolved' ||
        msg.type === 'binding:created' ||
        msg.type === 'binding:updated' ||
        msg.type === 'binding:deleted' ||
        msg.type === 'audit:created'
      ) {
        void refreshAll();
      } else if (msg.type === 'message:created' || msg.type === 'message:updated') {
        void loadDashboard();
        if (msg.payload?.bindingId === state.activeRelayBindingId) {
          void loadRelayMessages(state.activeRelayBindingId);
        }
      }
    } catch {
      // ignore malformed frame
    }
  };
}

// ---------- Boot & Event Listeners ----------

async function handleAutoPairFromUrl() {
  const params = new URLSearchParams(location.search);
  const code = params.get('pairCode');
  if (!code) return;
  try {
    const res = await fetch('/api/mobile/pair/redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, label: navigator.userAgent.includes('iPhone') ? 'iPhone' : navigator.userAgent.includes('Android') ? 'Android Phone' : 'Mobile Companion' }),
    });
    const data = await res.json();
    if (res.ok && data.token) {
      state.token = data.token;
      localStorage.setItem(TOKEN_KEY, data.token);
      history.replaceState({}, '', location.pathname + location.hash);
      showToast(`Paired as ${data.device.label}!`);
    } else {
      $('pair-code-input').value = code;
      $('pair-gate').classList.remove('hidden');
      $('pair-error').textContent = data.error || 'Pairing code expired.';
      $('pair-error').classList.remove('hidden');
    }
  } catch (err) {
    showToast(`Pairing failed: ${err.message}`);
  }
}

async function runOneClickAntigravityInstall() {
  try {
    const res = await api('/api/setup/antigravity', {
      method: 'POST',
      body: { installSidecar: true },
    });
    const summary = (res.changes || [])
      .map((c) => `${c.component}:${c.action}`)
      .join(', ');
    showToast(`Antigravity installed (${summary}) — start a new turn or refresh Antigravity!`);
    await refreshAll();
  } catch (err) {
    showToast(`Install failed: ${err.message}`);
  }
}

function wireEvents() {
  $('nudge-install-btn')?.addEventListener('click', () =>
    void runOneClickAntigravityInstall(),
  );
  $('nudge-open-btn')?.addEventListener('click', () => switchTab('setup'));

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchTab(btn.dataset.tab);
      if (btn.dataset.tab === 'bindings' && state.liveAgy.length === 0) {
        void loadLiveSessions();
      }
    });
  });

  $('refresh-btn').addEventListener('click', () => {
    void refreshAll();
    void loadLiveSessions();
    void loadDashboard();
    if (state.activeRelayBindingId) {
      void loadBridgeContext(state.activeRelayBindingId);
    }
  });

  $('feed-scope-selected')?.addEventListener('click', () => {
    state.feedScope = 'selected';
    $('feed-scope-selected')?.classList.add('active');
    $('feed-scope-all')?.classList.remove('active');
    renderRelayMessages();
  });

  $('feed-scope-all')?.addEventListener('click', () => {
    state.feedScope = 'all';
    $('feed-scope-all')?.classList.add('active');
    $('feed-scope-selected')?.classList.remove('active');
    void loadDashboard().then(() => renderRelayMessages());
  });

  $('inspect-context-btn')?.addEventListener('click', () => {
    if (!state.activeRelayBindingId) {
      showToast('Select a bridge first.');
      return;
    }
    void runBridgeCommand(state.activeRelayBindingId, { action: 'inspect' });
  });

  document.querySelectorAll('[data-quick-cmd]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!state.activeRelayBindingId) {
        showToast('Select a bridge first.');
        return;
      }
      let action = btn.dataset.quickCmd;
      if (action === 'toggle_pause') {
        const b = state.bindings.find((x) => x.id === state.activeRelayBindingId);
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

  $('reload-live-btn').addEventListener('click', () => void loadLiveSessions());

  $('notify-btn').addEventListener('click', async () => {
    if (!('Notification' in window)) {
      showToast('Browser notifications not supported here.');
      return;
    }
    const perm = await Notification.requestPermission();
    showToast(
      perm === 'granted'
        ? 'Verification alerts enabled!'
        : `Notification permission: ${perm}`,
    );
  });

  $('pair-redeem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('pair-error').classList.add('hidden');
    const code = $('pair-code-input').value.trim();
    const label = $('pair-label-input').value.trim() || 'My Phone';
    const res = await fetch('/api/mobile/pair/redeem', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code, label }),
    });
    const data = await res.json();
    if (!res.ok) {
      $('pair-error').textContent = data.error || 'Invalid pairing code.';
      $('pair-error').classList.remove('hidden');
      return;
    }
    state.token = data.token;
    localStorage.setItem(TOKEN_KEY, data.token);
    $('pair-gate').classList.add('hidden');
    showToast(`Paired as ${data.device.label}!`);
    await refreshAll();
    connectWs();
  });

  $('create-binding-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const submitBtn = $('create-binding-form').querySelector('button[type="submit"]');
    const agyId = $('bind-agy-manual').value.trim() || state.selectedAgyId;
    const asideId = $('bind-aside-manual').value.trim() || state.selectedAsideId;
    if (!agyId || !asideId) {
      showToast('Select or paste both an Antigravity conversation ID and an Aside session ID.');
      return;
    }
    const alreadyExists = state.bindings.some(
      (b) =>
        b.antigravityConversationId === agyId && b.asideSessionId === asideId,
    );
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await api('/api/bindings', {
        method: 'POST',
        body: {
          name: $('bind-name').value.trim() || undefined,
          antigravityConversationId: agyId,
          antigravityTitle: state.selectedAgyTitle || undefined,
          asideSessionId: asideId,
          asideTitle: state.selectedAsideTitle || undefined,
          direction: $('bind-direction').value,
          agyDeliveryMode: $('bind-agy-mode').value,
          asideDeliveryMode: $('bind-aside-mode').value,
          expiresInMinutes: $('bind-ttl').value ? Number($('bind-ttl').value) : null,
        },
      });
      $('bind-name').value = '';
      $('bind-ttl').value = '';
      showToast(
        alreadyExists
          ? `Updated & activated existing pair "${res.binding?.name || ''}" (no duplicate created).`
          : `Session pair "${res.binding?.name || ''}" created!`,
      );
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });

  $('relay-binding-select').addEventListener('change', (e) => {
    state.activeRelayBindingId = e.target.value;
    renderMonitorOverview();
    void loadBridgeContext(state.activeRelayBindingId);
  });

  $('relay-send-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.activeRelayBindingId) {
      showToast('Select a binding first.');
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
      showToast('Verification card sent!');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('pair-start-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/mobile/pair/start', {
        method: 'POST',
        body: {
          label: $('qr-device-label').value.trim() || 'My Phone',
          baseUrl: $('qr-base-url').value.trim() || undefined,
        },
      });
      const box = $('qr-result');
      box.classList.remove('hidden');
      box.innerHTML = `
        <img src="${escapeHtml(res.qrDataUrl)}" alt="Mobile Pair QR" />
        <div style="margin-top:10px;font-weight:700;font-size:1.15rem;letter-spacing:0.12em">${escapeHtml(res.code)}</div>
        <div class="muted" style="margin-top:4px;word-break:break-all">${escapeHtml(res.pairUrl)}</div>
        ${res.bindHostWarning ? `<p class="error-text" style="margin-top:8px">${escapeHtml(res.bindHostWarning)}</p>` : ''}
      `;
    } catch (err) {
      showToast(err.message);
    }
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => undefined);
    navigator.serviceWorker.addEventListener('message', (ev) => {
      if (ev.data?.type === 'open_tab') {
        switchTab(ev.data.tab);
      }
    });
  }
}

async function boot() {
  wireEvents();
  await handleAutoPairFromUrl();
  const initialHash = location.hash.replace('#', '');
  if (['verify', 'bindings', 'relay', 'setup'].includes(initialHash)) {
    switchTab(initialHash);
  }
  await refreshAll();
  await Promise.all([loadLiveSessions(), loadDashboard()]);
  if (state.activeRelayBindingId) {
    await loadBridgeContext(state.activeRelayBindingId);
  }
  connectWs();
}

void boot();
