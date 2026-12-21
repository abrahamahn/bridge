const $ = (id) => document.getElementById(id);

const state = {
  daemonUrl: 'http://127.0.0.1:4890',
  adminToken: '',
  transportMode: 'auto',
  connected: false,
  attachedTabs: [],
  status: null,
  sessions: [],
  connectors: [],
  connType: 'stdio',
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
  if (state.adminToken) {
    headers['Authorization'] = `Bearer ${state.adminToken}`;
  }
  const res = await fetch(`${state.daemonUrl}${path}`, {
    ...opts,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function parseCommandLine(cmdLine) {
  const tokens = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(cmdLine)) !== null) tokens.push(m[1] ?? m[2] ?? m[3]);
  return { command: tokens[0] || '', args: tokens.slice(1) };
}

function parseKeyValues(raw) {
  const out = {};
  for (const line of String(raw || '').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
  }
  return out;
}

function render() {
  $('opt-daemon-url').value = state.daemonUrl;
  if ($('opt-admin-token')) $('opt-admin-token').value = state.adminToken || '';
  $('opt-transport').value = state.transportMode;
  $('mcp-endpoint').textContent = state.status?.mcpUrl || `${state.daemonUrl}/mcp`;
  $('attached-desc').textContent = `${state.attachedTabs.length} tab(s) attached`;

  const pill = $('status-pill');
  if (state.status?.ok) {
    pill.innerHTML = `<i class="dot green"></i><span>Daemon Connected</span>`;
  } else {
    pill.innerHTML = `<i class="dot"></i><span>Daemon Offline</span>`;
  }

  const killBtn = $('kill-btn');
  const tripped = Boolean(state.status?.killSwitch?.tripped);
  killBtn.classList.toggle('active-kill', tripped);
  killBtn.textContent = tripped ? 'Reset Kill Switch' : 'Trip Kill Switch';

  const cList = $('connectors-list');
  if (!state.connectors.length) {
    cList.innerHTML = '<div class="desc">No custom connectors configured yet.</div>';
  } else {
    cList.innerHTML = state.connectors
      .map(({ connector: c, toolCount }) => {
        const typeLabel = c.transport === 'http' ? 'Remote HTTPS' : 'Command';
        const target = c.transport === 'http' ? c.url : `${c.command} ${(c.args || []).join(' ')}`.trim();
        return `
          <div class="card">
            <div>
              <strong>${esc(c.name)}</strong> <span class="desc">· ${typeLabel} · ${toolCount} tool(s)</span>
              <div class="sub">${esc(target)}</div>
            </div>
            <div class="row-gap">
              <button class="btn btn-xs" data-disc="${esc(c.id)}">Discover</button>
              <button class="btn btn-danger btn-xs" data-del="${esc(c.id)}">Remove</button>
            </div>
          </div>`;
      })
      .join('');

    cList.querySelectorAll('[data-disc]').forEach((b) => {
      b.addEventListener('click', async () => {
        try {
          const r = await api(`/api/connectors/${encodeURIComponent(b.dataset.disc)}/discover`, { method: 'POST' });
          toast(`Discovered ${(r.tools || []).length} tool(s)`);
          refresh();
        } catch (e) {
          toast(e.message);
        }
      });
    });

    cList.querySelectorAll('[data-del]').forEach((b) => {
      b.addEventListener('click', async () => {
        await api(`/api/connectors/${encodeURIComponent(b.dataset.del)}`, { method: 'DELETE' });
        refresh();
      });
    });
  }

  const sList = $('sessions-list');
  if (!state.sessions.length) {
    sList.innerHTML = '<div class="desc">No isolated sessions yet.</div>';
  } else {
    sList.innerHTML = state.sessions
      .map((s) => {
        const dot = s.status === 'active' ? 'green' : s.status === 'paused' ? 'amber' : 'red';
        return `
          <div class="card">
            <div>
              <i class="dot ${dot}"></i> <strong>${esc(s.name)}</strong>
              <span class="desc"> ${esc(s.status)} · ${esc(s.permissionMode)}</span>
              <div class="sub">sites:${esc((s.allowedSites || ['*']).join(','))} · peers:${s.peerSessionIds.length}</div>
            </div>
            <div class="row-gap">
              <button class="btn btn-xs" data-tok="${esc(s.id)}">Token</button>
              <button class="btn btn-xs" data-tog="${esc(s.id)}" data-next="${s.status === 'active' ? 'paused' : 'active'}">${s.status === 'active' ? 'Pause' : 'Resume'}</button>
            </div>
          </div>`;
      })
      .join('');

    sList.querySelectorAll('[data-tok]').forEach((b) => {
      b.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        try {
          const res = await api(
            `/api/sessions/${encodeURIComponent(b.dataset.tok)}/reveal-token`,
            { method: 'POST', body: '{}' },
          );
          await navigator.clipboard.writeText(res.token || '');
          toast('Token copied');
        } catch (e) {
          toast(e.message);
        }
      });
    });

    sList.querySelectorAll('[data-tog]').forEach((b) => {
      b.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        await api(`/api/sessions/${encodeURIComponent(b.dataset.tog)}`, {
          method: 'PATCH',
          body: JSON.stringify({ status: b.dataset.next }),
        });
        refresh();
      });
    });
  }
}

async function refresh() {
  try {
    const extRes = await chrome.runtime.sendMessage({ type: 'uab:getState' }).catch(() => null);
    if (extRes?.state) {
      state.daemonUrl = extRes.state.daemonUrl || state.daemonUrl;
      state.adminToken = extRes.state.adminToken || state.adminToken;
      state.transportMode = extRes.state.transportMode || state.transportMode;
      state.attachedTabs = extRes.state.attachedTabs || [];
    }
    const [status, sesRes, connRes] = await Promise.all([
      api('/api/status'),
      api('/api/sessions'),
      api('/api/connectors'),
    ]);
    state.status = status;
    state.sessions = sesRes.sessions || [];
    state.connectors = connRes.connectors || [];
  } catch {
    state.status = null;
  }
  render();
}

function setConnType(type) {
  state.connType = type;
  $('c-type-seg')
    .querySelectorAll('.seg')
    .forEach((b) => b.classList.toggle('active', b.dataset.type === type));
  const isHttp = type === 'http';
  $('c-url-wrap').classList.toggle('hidden', !isHttp);
  $('c-cmd-wrap').classList.toggle('hidden', isHttp);
  $('c-note').textContent = isHttp
    ? 'Sends MCP requests to this remote endpoint using optional headers below.'
    : 'The command runs on this computer with your permissions.';
}

function wire() {
  const titles = {
    general: 'General',
    connectors: 'Capabilities & Connectors',
    sessions: 'Sessions & Pairing',
    safety: 'Permissions & Safety',
  };
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.sec').forEach((s) => s.classList.remove('active'));
      btn.classList.add('active');
      $(`sec-${btn.dataset.sec}`).classList.add('active');
      $('sec-title').textContent = titles[btn.dataset.sec] || 'Settings';
    });
  });

  $('save-conn-btn').addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    await chrome.runtime.sendMessage({
      type: 'uab:setConfig',
      daemonUrl: $('opt-daemon-url').value.trim() || 'http://127.0.0.1:4890',
      adminToken: $('opt-admin-token')?.value.trim() || '',
      transportMode: $('opt-transport').value,
    });
    toast('Saved');
    setTimeout(refresh, 400);
  });

  $('copy-mcp-btn').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('mcp-endpoint').textContent);
    toast('MCP URL copied');
  });

  $('refresh-all-btn').addEventListener('click', refresh);

  $('detach-btn').addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'uab:detachAll' });
    toast('Detached all debuggers');
    refresh();
  });

  $('kill-btn').addEventListener('click', async (ev) => {
    if (!ev.isTrusted) return;
    const tripped = Boolean(state.status?.killSwitch?.tripped);
    if (tripped) {
      await api('/api/kill-switch/reset', { method: 'POST', body: '{}' });
      toast('Kill switch reset');
    } else {
      await chrome.runtime.sendMessage({ type: 'uab:detachAll' });
      await api('/api/kill-switch/trip', {
        method: 'POST',
        body: JSON.stringify({ reason: 'Tripped from Extension Settings' }),
      });
      toast('Kill switch active');
    }
    refresh();
  });

  $('open-conn-modal').addEventListener('click', () => {
    $('conn-backdrop').classList.remove('hidden');
    setConnType('stdio');
    $('c-name').focus();
  });
  const closeModal = () => {
    $('conn-backdrop').classList.add('hidden');
    $('conn-form').reset();
  };
  $('close-conn-modal').addEventListener('click', closeModal);
  $('cancel-conn-modal').addEventListener('click', closeModal);
  $('conn-backdrop').addEventListener('click', (ev) => {
    if (ev.target === $('conn-backdrop')) closeModal();
  });
  $('c-type-seg')
    .querySelectorAll('.seg')
    .forEach((b) => b.addEventListener('click', () => setConnType(b.dataset.type)));

  $('conn-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = $('c-name').value.trim();
    if (!name) return;
    const kv = parseKeyValues($('c-env').value);
    try {
      const payload =
        state.connType === 'http'
          ? { name, transport: 'http', url: $('c-url').value.trim(), headers: kv }
          : (() => {
              const p = parseCommandLine($('c-cmd').value.trim());
              return { name, transport: 'stdio', command: p.command, args: p.args, env: kv };
            })();
      const res = await api('/api/connectors', { method: 'POST', body: JSON.stringify(payload) });
      toast(`Added "${name}" (${res.discoveredTools || 0} tools)`);
      closeModal();
      refresh();
    } catch (e) {
      toast(e.message);
    }
  });
}

wire();
refresh();
