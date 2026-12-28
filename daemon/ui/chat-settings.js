// Antigravity / Aside-style Chat Workspace & Settings (Models, Ollama/Local, MCP, 15 Agents)
import { renderSafeMarkdown } from '/markdown.js';

export function initChatAndSettings({ $, api, esc, toast, state, refreshAll, confirmAction, openRelayTab }) {
  const cs = {
    overview: null,
    providers: [],
    savedProviders: [],
    defaults: null,
    connectCatalog: [],
    agentsCatalog: [],
    threads: [],
    activeThreadId: null,
    messages: [],
    selectedProviderId: 'claude-code',
    selectedModel: 'sonnet',
    selectedEffort: 'high',
    attachTab: false,
    permissionMode: 'ask',
    busy: false,
    abortCtrl: null,
    settingsOpen: false,
    settingsHistory: ['models'],
    settingsHistIdx: 0,
  };

  const EFFORT_LABELS = { low: 'Low', medium: 'Medium', high: 'High', xhigh: 'Extra High' };
  const PERM_META = {
    guard: { icon: '🛡', label: 'Guard' },
    ask: { icon: '▷', label: 'Ask' },
    auto: { icon: '⚡', label: 'Auto' },
  };

  function flattenModelOptions() {
    const out = [];
    for (const p of cs.providers) {
      const models = p.suggestedModels?.length ? p.suggestedModels : [p.defaultModel || 'default'];
      for (const m of models) {
        out.push({
          key: `${p.id}||${m}`,
          providerId: p.id,
          providerName: p.name,
          backendKind: p.backendKind,
          icon: p.icon || '◈',
          model: m,
          available: p.available,
          connected: p.connected,
          mcpAttached: p.mcpAttached,
          connectorName: p.connectorName,
          toolName: p.toolName,
          label: p.backendKind === 'mcp_connector' ? p.name : `${p.name} · ${m}`,
        });
      }
    }
    return out;
  }

  function currentProvider() {
    return cs.providers.find((p) => p.id === cs.selectedProviderId) || cs.providers[0] || null;
  }

  function findProviderById(id) {
    if (!id) return null;
    return (
      cs.providers.find((p) => p.id === id || p.savedId === id) ||
      cs.savedProviders.find((p) => p.id === id) ||
      null
    );
  }

  function providerDisplayName(id) {
    if (!id) return '';
    const p = findProviderById(id);
    if (p?.name) return p.name;
    return String(id).replace(/^mp_/, '').replace(/^api:/, '');
  }

  function isLocalFreeProvider(id) {
    const p = findProviderById(id);
    if (!p) return false;
    return p.backendKind === 'local' || p.kind === 'ollama' || p.kind === 'lmstudio';
  }

  // ---------- Refresh Models, Agents Catalog & Threads ----------

  async function refreshChatAndSettings() {
    try {
      const [modRes, catRes, thrRes] = await Promise.all([
        api('/api/models/providers').catch(() => null),
        api('/api/agents/catalog').catch(() => ({ agents: [] })),
        api('/api/chat/threads').catch(() => ({ threads: [] })),
      ]);
      if (modRes?.ok) {
        cs.overview = modRes;
        cs.providers = modRes.providers || [];
        cs.savedProviders = modRes.savedProviders || [];
        cs.defaults = modRes.defaults || null;
        cs.connectCatalog = modRes.connectCatalog || [];

        if (cs.defaults && !cs.activeThreadId) {
          const def = cs.defaults.defaultModel;
          if (def?.providerId && cs.providers.some((p) => p.id === def.providerId)) {
            cs.selectedProviderId = def.providerId;
            cs.selectedModel = def.model || cs.selectedModel;
            cs.selectedEffort = def.effort || 'high';
          } else {
            const firstAvail =
              cs.providers.find((p) => p.available && p.backendKind === 'subscription_cli') ||
              cs.providers.find((p) => p.available && p.backendKind === 'local') ||
              cs.providers.find((p) => p.available) ||
              cs.providers[0];
            if (firstAvail) {
              cs.selectedProviderId = firstAvail.id;
              cs.selectedModel = firstAvail.defaultModel || 'default';
            }
          }
          cs.permissionMode = cs.defaults.permissionMode || 'ask';
          if (cs.defaults.autoAttachTab) cs.attachTab = true;
        }
      }
      cs.agentsCatalog = catRes?.agents || [];
      cs.threads = thrRes?.threads || [];

      renderComposerState();
      renderThreads();
      renderModelPickerList();
      if (cs.messages.length) renderChatStream();
      if (cs.settingsOpen) renderSettingsContent();
    } catch {
      // Ignore while unauthenticated
    }
  }

  // ---------- Composer & Model Picker ----------

  function renderComposerState() {
    const p = currentProvider();
    if ($('chat-model-icon')) $('chat-model-icon').textContent = p?.icon || '◈';
    if ($('chat-model-label')) {
      const shortModel = cs.selectedModel || p?.defaultModel || 'default';
      $('chat-model-label').textContent =
        p?.backendKind === 'mcp_connector'
          ? p.name
          : `${p?.name || cs.selectedProviderId} · ${shortModel}`;
    }
    if ($('chat-effort-label')) {
      $('chat-effort-label').textContent = EFFORT_LABELS[cs.selectedEffort] || 'High';
    }
    const pm = PERM_META[cs.permissionMode] || PERM_META.ask;
    if ($('chat-perm-icon')) $('chat-perm-icon').textContent = pm.icon;
    if ($('chat-perm-label')) $('chat-perm-label').textContent = pm.label;

    $('chat-attach-btn')?.classList.toggle('active', cs.attachTab);
    const chips = $('composer-chips');
    if (chips) {
      if (cs.attachTab) {
        const activeTab = state.tabs?.find((t) => t.id === state.selectedTabId) || state.tabs?.[0];
        const tabLabel = activeTab ? activeTab.title || activeTab.url : 'Active browser tab';
        chips.classList.remove('hidden');
        chips.innerHTML = `<span class="ctx-chip">◎ ${esc(String(tabLabel).slice(0, 42))} <button type="button" id="remove-tab-chip">×</button></span>`;
        $('remove-tab-chip')?.addEventListener('click', () => {
          cs.attachTab = false;
          renderComposerState();
        });
      } else {
        chips.classList.add('hidden');
        chips.innerHTML = '';
      }
    }

    // Effort pills highlight
    $('effort-seg')
      ?.querySelectorAll('.seg')
      .forEach((b) => b.classList.toggle('active', b.dataset.effort === cs.selectedEffort));

    // Context usage ring estimate
    const totalChars = cs.messages.reduce((acc, m) => acc + (m.content?.length || 0), 0);
    const pct = Math.min(1, totalChars / 48000);
    const arc = $('chat-ctx-arc');
    if (arc) {
      arc.setAttribute('stroke-dashoffset', String(Math.round(47.1 * (1 - Math.max(0.08, pct)))));
    }

    const sendBtn = $('chat-send-btn');
    const glyph = $('chat-send-glyph');
    if (sendBtn && glyph) {
      sendBtn.classList.toggle('running', cs.busy);
      sendBtn.title = cs.busy ? 'Stop' : 'Send (Enter)';
      glyph.textContent = cs.busy ? '■' : '↑';
    }
  }

  function renderModelPickerList() {
    const list = $('model-pop-list');
    if (!list) return;
    const q = ($('model-pop-filter')?.value || '').trim().toLowerCase();
    const opts = flattenModelOptions().filter(
      (o) =>
        !q ||
        o.label.toLowerCase().includes(q) ||
        o.providerName.toLowerCase().includes(q) ||
        o.model.toLowerCase().includes(q) ||
        o.backendKind.toLowerCase().includes(q),
    );
    const groups = [
      ['subscription_cli', 'Subscription (via MCP)'],
      ['local', 'Local Models (Ollama / LM Studio)'],
      ['mcp_connector', 'External MCP Models'],
      ['byo_api', 'API & Custom Providers'],
    ];
    let html = '';
    for (const [kind, title] of groups) {
      const items = opts.filter((o) => o.backendKind === kind);
      if (!items.length) continue;
      html += `<div class="pop-group-label">${esc(title)}</div>`;
      html += items
        .map((o) => {
          const sel = o.providerId === cs.selectedProviderId && o.model === cs.selectedModel;
          const dot = o.available ? 'green' : '';
          return `
            <button type="button" class="pop-item ${sel ? 'selected' : ''}" data-pick-prov="${esc(o.providerId)}" data-pick-model="${esc(o.model)}">
              <span class="pop-item-main">
                <i class="dot ${dot}"></i>
                <span>${esc(o.icon)}</span>
                <span class="pop-item-name">${esc(o.label)}</span>
              </span>
              <span class="subtle">${sel ? '✓' : o.available ? (o.mcpAttached ? 'MCP' : '') : 'offline'}</span>
            </button>`;
        })
        .join('');
    }
    list.innerHTML = html || '<div class="subtle" style="padding:10px">No matching models. Click + Connect below.</div>';
    list.querySelectorAll('[data-pick-prov]').forEach((btn) => {
      btn.addEventListener('click', () => {
        cs.selectedProviderId = btn.dataset.pickProv;
        cs.selectedModel = btn.dataset.pickModel;
        $('model-picker-pop')?.classList.add('hidden');
        renderComposerState();
        renderModelPickerList();
      });
    });
  }

  // ---------- Chat Stream & Threads ----------

  function startInlineRename(targetEl, currentValue, onSave, maxLen = 80) {
    if (!targetEl || targetEl.dataset.renaming === '1') return;
    targetEl.dataset.renaming = '1';
    const origText = targetEl.textContent;
    const input = document.createElement('input');
    input.type = 'text';
    input.className = 'inline-rename-input';
    input.value = currentValue || '';
    input.maxLength = maxLen;
    input.setAttribute('aria-label', 'Rename chat');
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

  function renderThreads() {
    const el = $('chat-thread-list');
    if (!el) return;
    if (!cs.threads.length) {
      el.innerHTML = '<div class="subtle" style="padding:8px 6px">No chats yet</div>';
      return;
    }
    el.innerHTML = cs.threads
      .map(
        (t) => `
        <div class="thread-row ${t.id === cs.activeThreadId ? 'active' : ''}" data-open-thread="${esc(t.id)}">
          <span class="thread-title" data-thread-title="${esc(t.id)}" title="${esc(t.title)} (double-click to rename)">${esc(t.title)}</span>
          <span class="thread-actions">
            <button type="button" class="thread-rename" data-rename-thread="${esc(t.id)}" title="Rename chat">✎</button>
            <button type="button" class="thread-del" data-del-thread="${esc(t.id)}" title="Delete chat">×</button>
          </span>
        </div>`,
      )
      .join('');

    const triggerRenameThread = (id) => {
      const thr = cs.threads.find((x) => x.id === id);
      const titleEl = el.querySelector(`[data-thread-title="${CSS.escape(id)}"]`);
      if (!thr || !titleEl) return;
      startInlineRename(titleEl, thr.title, async (nextTitle) => {
        await api(`/api/chat/threads/${encodeURIComponent(id)}`, {
          method: 'PATCH',
          body: JSON.stringify({ title: nextTitle }),
        });
        toast(`Renamed → ${nextTitle}`);
        await refreshChatAndSettings();
      });
    };

    el.querySelectorAll('[data-open-thread]').forEach((row) => {
      row.addEventListener('click', async (ev) => {
        if (ev.target.closest('.thread-actions') || ev.target.closest('.inline-rename-input')) return;
        await openThread(row.dataset.openThread);
      });
    });
    el.querySelectorAll('[data-thread-title]').forEach((span) => {
      span.addEventListener('dblclick', (ev) => {
        ev.stopPropagation();
        triggerRenameThread(span.dataset.threadTitle);
      });
    });
    el.querySelectorAll('[data-rename-thread]').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        triggerRenameThread(btn.dataset.renameThread);
      });
    });
    el.querySelectorAll('[data-del-thread]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        const id = btn.dataset.delThread;
        await api(`/api/chat/threads/${encodeURIComponent(id)}`, { method: 'DELETE' });
        if (cs.activeThreadId === id) {
          cs.activeThreadId = null;
          cs.messages = [];
          renderChatStream();
        }
        await refreshChatAndSettings();
      });
    });
  }

  async function openThread(threadId) {
    try {
      const data = await api(`/api/chat/threads/${encodeURIComponent(threadId)}`);
      cs.activeThreadId = threadId;
      cs.messages = data.messages || [];
      if (data.thread?.providerId) cs.selectedProviderId = data.thread.providerId;
      if (data.thread?.model) cs.selectedModel = data.thread.model;
      if (data.thread?.effort) cs.selectedEffort = data.thread.effort;
      renderThreads();
      renderComposerState();
      renderChatStream();
    } catch (e) {
      toast(e.message);
    }
  }

  function renderChatStream() {
    const stream = $('chat-stream');
    if (!stream) return;
    if (!cs.messages.length) {
      stream.innerHTML = `
        <div class="chat-empty">
          <h2>Ask anything</h2>
        </div>`;
      return;
    }

    stream.innerHTML = cs.messages
      .map((m, idx) => {
        const isUser = m.role === 'user';
        const trace = Array.isArray(m.toolTrace) ? m.toolTrace : [];
        const traceHtml =
          !isUser && trace.length > 0
            ? `<div class="chat-trace-line">${trace
                .map(
                  (t) =>
                    `<span class="trace-chip">${t.ok ? '✓' : '✕'} ${esc(t.tool)}${t.latencyMs ? ` · ${t.latencyMs}ms` : ''}</span>`,
                )
                .join('')}</div>`
            : '';
        const meta = m.meta || {};
        const footParts = [];
        const displayProv = providerDisplayName(m.providerId);
        if (!isUser && m.model) footParts.push(displayProv ? `${displayProv} · ${m.model}` : m.model);
        if (meta.effort) footParts.push(EFFORT_LABELS[meta.effort] || meta.effort);
        if (meta.mcpAttached) footParts.push('MCP');
        if (meta.latencyMs) footParts.push(`${(meta.latencyMs / 1000).toFixed(1)}s`);
        if (meta.usage?.estimatedUsd > 0) {
          footParts.push(`$${meta.usage.estimatedUsd.toFixed(4)}`);
        } else if (meta.usageStatus === 'local' || isLocalFreeProvider(m.providerId)) {
          footParts.push('Local · $0.00');
        } else if (meta.usageStatus === 'unknown') {
          footParts.push('cost: unknown');
        }
        const footHtml =
          !isUser && footParts.length
            ? `<div class="chat-turn-foot"><span>${esc(footParts.join(' · '))}</span><button type="button" class="link-btn chat-copy-btn" data-copy-msg-idx="${idx}">Copy</button></div>`
            : '';
        const bodyHtml = isUser
          ? `<div class="chat-msg-box">${esc(m.content)}</div>`
          : `<div class="chat-msg-box md-body">${renderSafeMarkdown(m.content)}</div>`;
        return `
          <div class="chat-turn ${isUser ? 'user' : 'assistant'}">
            ${traceHtml}
            ${bodyHtml}
            ${footHtml}
          </div>`;
      })
      .join('');
    stream.querySelectorAll('[data-copy-msg-idx]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const msg = cs.messages[Number(btn.dataset.copyMsgIdx)];
        if (msg?.content) {
          await navigator.clipboard.writeText(msg.content).catch(() => {});
          toast('Copied');
        }
      });
    });
    stream.querySelectorAll('.md-copy-code').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const code = btn.closest('.md-code-box')?.querySelector('pre code')?.textContent || '';
        await navigator.clipboard.writeText(code).catch(() => {});
        toast('Code copied');
      });
    });
    stream.querySelectorAll('[data-copy-path]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await navigator.clipboard.writeText(btn.dataset.copyPath || '').catch(() => {});
        toast('Path copied');
      });
    });
    stream.scrollTop = stream.scrollHeight;
  }

  async function submitChat() {
    if (cs.busy) {
      cs.abortCtrl?.abort();
      return;
    }
    const ta = $('main-chat-input');
    const raw = (ta?.value || '').trim();
    if (!raw) return;

    // Handle quick slash commands locally
    if (raw === '/clear') {
      cs.activeThreadId = null;
      cs.messages = [];
      ta.value = '';
      renderChatStream();
      renderThreads();
      return;
    }
    if (raw === '/models' || raw === '/settings') {
      ta.value = '';
      openSettingsModal(raw === '/models' ? 'models' : 'general');
      return;
    }

    const prompt = raw.replace(/@tab\b/gi, '').trim() || raw;
    if (/@tab\b/i.test(raw)) cs.attachTab = true;

    const prov = currentProvider();
    const providerId = prov?.id || cs.selectedProviderId;
    const model = cs.selectedModel || prov?.defaultModel || 'default';

    // Ensure persisted SQLite thread exists
    if (!cs.activeThreadId) {
      try {
        const created = await api('/api/chat/threads', {
          method: 'POST',
          body: JSON.stringify({
            title: prompt.slice(0, 48),
            providerId,
            model,
            effort: cs.selectedEffort,
          }),
        });
        if (created?.thread?.id) cs.activeThreadId = created.thread.id;
      } catch {}
    }

    cs.messages.push({ role: 'user', content: prompt });
    const pendingIdx = cs.messages.length;
    cs.messages.push({
      role: 'assistant',
      content: 'Thinking…',
      providerId,
      model,
      toolTrace: [],
      meta: {},
    });
    ta.value = '';
    ta.style.height = 'auto';
    $('composer-cmd-pop')?.classList.add('hidden');
    cs.busy = true;
    cs.abortCtrl = new AbortController();
    renderComposerState();
    renderChatStream();

    try {
      const res = await api('/api/agent/chat', {
        method: 'POST',
        signal: cs.abortCtrl.signal,
        body: JSON.stringify({
          providerId,
          backendKind: prov?.backendKind,
          model,
          effort: cs.selectedEffort,
          prompt,
          sessionId: state.activeSessionId || undefined,
          chatThreadId: cs.activeThreadId || undefined,
          attachActiveTab: cs.attachTab,
          tabId: state.selectedTabId || undefined,
          enableMcpTools: true,
          mcpConnector: prov?.connectorName || undefined,
          mcpTool: prov?.toolName || undefined,
        }),
      });
      cs.messages[pendingIdx] = {
        role: 'assistant',
        content: res.reply || '(empty response)',
        providerId: res.providerId,
        model: res.model,
        toolTrace: res.toolTrace || [],
        meta: {
          effort: res.effort,
          mcpAttached: res.mcpAttached,
          latencyMs: res.latencyMs,
          usage: res.usage,
          usageStatus: res.usageStatus,
        },
      };
      await Promise.all([refreshChatAndSettings(), refreshAll()]);
    } catch (e) {
      cs.messages[pendingIdx] = {
        role: 'assistant',
        content: e.name === 'AbortError' ? 'Stopped.' : `Error: ${e.message}`,
        providerId,
        model,
        toolTrace: [],
        meta: {},
      };
    } finally {
      cs.busy = false;
      cs.abortCtrl = null;
      renderComposerState();
      renderChatStream();
    }
  }

  // ---------- Settings Modal (Aside-Style Models, Ollama, Capabilities, Vault) ----------

  function openSettingsModal(sec = 'models') {
    cs.settingsOpen = true;
    $('settings-modal-backdrop')?.classList.remove('hidden');
    selectSettingsSection(sec, true);
    void refreshChatAndSettings();
  }

  function closeSettingsModal() {
    cs.settingsOpen = false;
    $('settings-modal-backdrop')?.classList.add('hidden');
    $('connect-provider-pop')?.classList.add('hidden');
  }

  const SEC_TITLES = {
    general: 'General',
    devices: 'Devices',
    privacy: 'Privacy',
    models: 'Models',
    capabilities: 'Capabilities',
    permissions: 'Permissions',
    developers: 'Developers',
    vault: 'Vault',
    context: 'Context',
    channels: 'Channels',
  };

  function selectSettingsSection(sec, pushHistory = true) {
    if (pushHistory && cs.settingsHistory[cs.settingsHistIdx] !== sec) {
      cs.settingsHistory = cs.settingsHistory.slice(0, cs.settingsHistIdx + 1);
      cs.settingsHistory.push(sec);
      cs.settingsHistIdx = cs.settingsHistory.length - 1;
    }
    if ($('settings-body-title')) $('settings-body-title').textContent = SEC_TITLES[sec] || 'Settings';
    document.querySelectorAll('.snav-btn').forEach((b) => b.classList.toggle('active', b.dataset.ssec === sec));
    document.querySelectorAll('.ssec').forEach((el) => el.classList.toggle('active', el.id === `ssec-${sec}`));
    renderSettingsContent();
    if (sec === 'channels') {
      void refreshRelayChannels();
    }
  }

  function renderSettingsContent() {
    renderModelsSettings();
    renderCapabilitiesSettings();
    renderGeneralAndMiscSettings();
  }

  function renderModelsSettings() {
    const opts = flattenModelOptions();
    const optHtml = opts
      .map((o) => `<option value="${esc(o.key)}">${esc(o.icon)} ${esc(o.label)}</option>`)
      .join('');

    const fillSelect = (id, selObj) => {
      const el = $(id);
      if (!el) return;
      el.innerHTML = optHtml || '<option value="claude-code||sonnet">Claude · sonnet</option>';
      const want = selObj ? `${selObj.providerId}||${selObj.model}` : '';
      if (want && opts.some((o) => o.key === want)) el.value = want;
    };

    const defs = cs.defaults || {
      defaultModel: { providerId: cs.selectedProviderId, model: cs.selectedModel, effort: cs.selectedEffort },
      lightModel: { providerId: 'ollama', model: 'llama3.2', effort: 'medium' },
      imageModel: { providerId: 'codex', model: 'gpt-5.4', effort: 'medium' },
      permissionMode: cs.permissionMode,
      autoAttachTab: cs.attachTab,
    };

    fillSelect('def-default-model', defs.defaultModel);
    fillSelect('def-light-model', defs.lightModel);
    fillSelect('def-image-model', defs.imageModel);
    if ($('def-default-effort')) $('def-default-effort').value = defs.defaultModel?.effort || 'high';
    if ($('def-light-effort')) $('def-light-effort').value = defs.lightModel?.effort || 'medium';
    if ($('set-default-perm')) $('set-default-perm').value = defs.permissionMode || 'ask';
    if ($('set-auto-attach-tab')) $('set-auto-attach-tab').checked = Boolean(defs.autoAttachTab);

    // Providers card (matching Screenshot 4!)
    const card = $('settings-providers-card');
    if (card) {
      const visibleProviders = cs.providers.filter(
        (p) => p.connected || p.available || p.backendKind === 'local',
      );
      if (!visibleProviders.length) {
        card.innerHTML = '<div class="prov-row"><span class="subtle">No providers connected.</span></div>';
      } else {
        card.innerHTML = visibleProviders
          .map((p) => {
            const badge = p.available
              ? `<span class="subtle" style="color:var(--green)">Active</span>`
              : `<span class="subtle">Offline</span>`;
            const delBtn = p.savedId
              ? `<button type="button" class="btn btn-danger btn-xs" data-del-mprov="${esc(p.savedId)}">Remove</button>`
              : '';
            const scanBtn =
              p.backendKind === 'local'
                ? `<button type="button" class="btn btn-xs" data-edit-mprov="${esc(p.id)}">Configure</button>`
                : '';
            const subLine =
              p.accountLabel ||
              (p.backendKind === 'local'
                ? p.baseUrl || 'Local server'
                : p.backendKind === 'subscription_cli'
                  ? 'Subscription · MCP attached'
                  : p.backendKind === 'byo_api'
                    ? 'API key'
                    : 'MCP');
            return `
              <div class="prov-row">
                <div class="prov-left">
                  <div class="prov-icon-box" aria-hidden="true">${esc(p.icon || '◈')}</div>
                  <div>
                    <div class="prov-name">${esc(p.name)}</div>
                    ${subLine ? `<div class="prov-sub">${esc(subLine)}</div>` : ''}
                  </div>
                </div>
                <div class="prov-right">
                  ${badge}
                  <button type="button" class="btn btn-xs" data-use-mprov="${esc(p.id)}" data-use-model="${esc(p.defaultModel || 'default')}">Use</button>
                  ${scanBtn}
                  ${delBtn}
                </div>
              </div>`;
          })
          .join('');

        card.querySelectorAll('[data-use-mprov]').forEach((b) => {
          b.addEventListener('click', () => {
            cs.selectedProviderId = b.dataset.useMprov;
            cs.selectedModel = b.dataset.useModel;
            renderComposerState();
            closeSettingsModal();
          });
        });

        card.querySelectorAll('[data-edit-mprov]').forEach((b) => {
          b.addEventListener('click', () => {
            const p = cs.providers.find((x) => x.id === b.dataset.editMprov);
            const saved = (cs.savedProviders || []).find((s) => s.id === p?.savedId);
            const provKind =
              saved?.kind ||
              (['ollama', 'lmstudio', 'openai_compatible'].includes(p?.vendor) ? p.vendor : 'ollama');
            openConnectForm({
              id: p?.savedId || (provKind === 'ollama' ? 'ollama' : p?.id || ''),
              name: p?.name || (provKind === 'lmstudio' ? 'LM Studio' : 'Ollama'),
              kind: provKind,
              defaultBaseUrl:
                p?.baseUrl ||
                (provKind === 'lmstudio' ? 'http://127.0.0.1:1234/v1' : 'http://127.0.0.1:11434'),
              defaultModel: p?.defaultModel || (provKind === 'lmstudio' ? 'local-model' : 'llama3.2'),
              needsBaseUrl: true,
              needsApiKey: provKind === 'openai_compatible',
            });
          });
        });

        card.querySelectorAll('[data-del-mprov]').forEach((b) => {
          b.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            const p = cs.providers.find((x) => x.savedId === b.dataset.delMprov);
            if (typeof confirmAction === 'function') {
              const ok = await confirmAction(
                `Remove "${p?.name || 'this provider'}"? Its stored API key will also be removed from the Vault.`,
                'Remove provider',
              );
              if (!ok) return;
            }
            try {
              await api(`/api/models/providers/${encodeURIComponent(b.dataset.delMprov)}`, {
                method: 'DELETE',
              });
              toast('Provider disconnected');
              await refreshChatAndSettings();
            } catch (e) {
              toast(e.message, true);
            }
          });
        });
      }
    }

    renderConnectProviderPopover();
  }

  function renderConnectProviderPopover() {
    const list = $('connect-provider-list');
    if (!list) return;
    const q = ($('connect-provider-search')?.value || '').trim().toLowerCase();
    const groups = ['Subscription', 'Local Models', 'MCP Models', 'API'];
    let html = '';
    for (const grp of groups) {
      const items = cs.connectCatalog.filter(
        (c) =>
          c.group === grp &&
          (!q || c.name.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q) || grp.toLowerCase().includes(q)),
      );
      if (!items.length) continue;
      html += `<div class="pop-group-label">${esc(grp)}</div>`;
      html += items
        .map(
          (c) => `
          <button type="button" class="pop-item" data-connect-item="${esc(c.id)}">
            <span class="pop-item-main">
              <span>${esc(c.icon)}</span>
              <span class="pop-item-name">${esc(c.name)}</span>
            </span>
            <span class="subtle">+</span>
          </button>`,
        )
        .join('');
    }
    list.innerHTML = html || '<div class="subtle" style="padding:10px">No matching providers</div>';
    list.querySelectorAll('[data-connect-item]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const item = cs.connectCatalog.find((x) => x.id === btn.dataset.connectItem);
        if (!item) return;
        $('connect-provider-pop')?.classList.add('hidden');

        if (item.kind === 'mcp_connector') {
          closeSettingsModal();
          $('open-conn-dialog-btn')?.click();
          return;
        }
        if (item.kind === 'subscription_cli' || item.kind === 'agent_connect') {
          try {
            const res = await api('/api/agents/connect', {
              method: 'POST',
              body: JSON.stringify({ agent: item.id, dryRun: false }),
            });
            toast(`Connected ${res.displayName || item.name} via MCP`);
            await Promise.all([refreshChatAndSettings(), refreshAll()]);
          } catch (e) {
            toast(e.message);
          }
          return;
        }
        openConnectForm(item);
      });
    });
  }

  function openConnectForm(item) {
    const form = $('connect-provider-form');
    if (!form) return;
    form.classList.remove('hidden');
    $('cpf-title').textContent = `Connect ${item.name}`;
    $('cpf-id').value = item.id === 'custom-provider' ? '' : item.id || '';
    $('cpf-kind').value = item.kind || 'openai_compatible';
    $('cpf-name').value = item.id === 'custom-provider' ? '' : item.name.replace(/\s*\(.*?\)\s*/g, '');
    $('cpf-model').value = item.defaultModel || '';
    $('cpf-url').value = item.defaultBaseUrl || '';
    $('cpf-key').value = '';
    $('cpf-url-field').classList.toggle('hidden', !item.needsBaseUrl && !item.defaultBaseUrl);
    $('cpf-key-field').classList.toggle('hidden', !item.needsApiKey && item.kind === 'ollama');
    $('cpf-discovered-box').innerHTML = '';
    if (item.kind === 'ollama' || item.kind === 'lmstudio') {
      void probeLocalInForm();
    }
    $('cpf-name').focus();
  }

  async function probeLocalInForm() {
    const kind = $('cpf-kind').value || 'ollama';
    const baseUrl = $('cpf-url').value.trim();
    const box = $('cpf-discovered-box');
    box.innerHTML = '<span class="subtle">Scanning local models…</span>';
    try {
      const q = `?kind=${encodeURIComponent(kind)}${baseUrl ? `&baseUrl=${encodeURIComponent(baseUrl)}` : ''}`;
      const res = await api(`/api/models/local/discover${q}`);
      if (!res.reachable) {
        box.innerHTML = `<span class="subtle" style="color:var(--amber)">${esc(res.error || 'Not reachable yet')}</span>`;
        return;
      }
      if (!res.models?.length) {
        box.innerHTML = `<span class="subtle" style="color:var(--green)">Connected! Pull a model first (e.g. <code>ollama pull llama3.2</code>).</span>`;
        return;
      }
      if (!$('cpf-model').value.trim()) $('cpf-model').value = res.models[0].name;
      box.innerHTML = res.models
        .map(
          (m) =>
            `<button type="button" class="chip" data-pick-local-model="${esc(m.name)}">${esc(m.name)}${m.parameterSize ? ` (${esc(m.parameterSize)})` : ''}</button>`,
        )
        .join('');
      box.querySelectorAll('[data-pick-local-model]').forEach((c) => {
        c.addEventListener('click', () => {
          $('cpf-model').value = c.dataset.pickLocalModel;
        });
      });
    } catch (e) {
      box.innerHTML = `<span class="subtle">${esc(e.message)}</span>`;
    }
  }

  async function persistDefaults() {
    const parseVal = (id, fallbackProv, fallbackModel) => {
      const raw = $(id)?.value || '';
      const [providerId, model] = raw.split('||');
      return {
        providerId: providerId || fallbackProv,
        model: model || fallbackModel,
      };
    };
    const d1 = parseVal('def-default-model', cs.selectedProviderId, cs.selectedModel);
    const d2 = parseVal('def-light-model', 'ollama', 'llama3.2');
    const d3 = parseVal('def-image-model', 'codex', 'gpt-5.4');
    const next = {
      defaultModel: { ...d1, effort: $('def-default-effort')?.value || 'high' },
      lightModel: { ...d2, effort: $('def-light-effort')?.value || 'medium' },
      imageModel: { ...d3, effort: 'medium' },
      permissionMode: $('set-default-perm')?.value || cs.permissionMode,
      autoAttachTab: Boolean($('set-auto-attach-tab')?.checked),
    };
    try {
      const res = await api('/api/models/defaults', {
        method: 'PATCH',
        body: JSON.stringify(next),
      });
      if (res?.defaults) {
        cs.defaults = res.defaults;
        cs.selectedProviderId = res.defaults.defaultModel.providerId;
        cs.selectedModel = res.defaults.defaultModel.model;
        cs.selectedEffort = res.defaults.defaultModel.effort;
        cs.permissionMode = res.defaults.permissionMode;
        cs.attachTab = Boolean(res.defaults.autoAttachTab);
        renderComposerState();
      }
    } catch (e) {
      toast(e.message);
    }
  }

  function renderCapabilitiesSettings() {
    if ($('set-core-mcp-url') && state.status?.mcpUrl) {
      $('set-core-mcp-url').textContent = state.status.mcpUrl;
    }
    const agEl = $('settings-agent-catalog-list');
    if (agEl) {
      agEl.innerHTML = cs.agentsCatalog
        .map(
          (a) => `
          <div class="prov-row">
            <div class="prov-left">
              <i class="dot ${a.connected ? 'green' : a.installed ? 'amber' : ''}"></i>
              <div class="prov-name">${esc(a.name)} <span class="subtle">· ${esc(a.vendor)}</span></div>
            </div>
            <div class="prov-right">
              <button type="button" class="btn btn-xs" data-s-connect-agent="${esc(a.id)}">${a.connected ? 'Reconnect' : 'Connect'}</button>
            </div>
          </div>`,
        )
        .join('');
      agEl.querySelectorAll('[data-s-connect-agent]').forEach((b) => {
        b.addEventListener('click', async () => {
          const res = await api('/api/agents/connect', {
            method: 'POST',
            body: JSON.stringify({ agent: b.dataset.sConnectAgent, dryRun: false }),
          });
          toast(`Connected ${res.displayName}`);
          await Promise.all([refreshChatAndSettings(), refreshAll()]);
        });
      });
    }

    const connEl = $('settings-mcp-connectors-list');
    if (connEl) {
      if (!state.connectors?.length) {
        connEl.innerHTML = '<div class="prov-row"><span class="subtle">No connectors yet.</span></div>';
      } else {
        connEl.innerHTML = state.connectors
          .map(
            ({ connector: c, toolCount, pins }) => {
              const pinRows = (pins || [])
                .map(
                  (p) => `
                  <div class="prov-row" style="padding-left:20px;border-top:1px dashed var(--border)">
                    <div>
                      <div class="prov-name" style="font-size:12px">${esc(p.toolName)} <span class="subtle">· ${esc((p.schemaHash || '').slice(0, 8))} · ${p.approved ? (p.readOnly ? 'Read-only' : 'Consequential') : 'Needs approval'}</span></div>
                      ${!p.approved ? `<div class="prov-sub">${esc((p.description || '').slice(0, 160))}</div>` : ''}
                    </div>
                    <div class="prov-right">
                      ${
                        !p.approved
                          ? `<button type="button" class="btn btn-primary btn-xs" data-pin-approve="${esc(c.id)}" data-pin-tool="${esc(p.toolName)}" data-pin-hash="${esc(p.schemaHash)}">Approve</button>`
                          : `<button type="button" class="btn btn-xs" data-pin-ro="${esc(c.id)}" data-pin-tool="${esc(p.toolName)}" data-pin-hash="${esc(p.schemaHash)}" data-pin-next-ro="${p.readOnly ? '0' : '1'}">${p.readOnly ? 'Mark write' : 'Mark read-only'}</button>`
                      }
                    </div>
                  </div>`,
                )
                .join('');
              return `
            <div class="prov-row">
              <div>
                <div class="prov-name">${esc(c.name)} <span class="subtle">· ${toolCount} ${toolCount === 1 ? 'tool' : 'tools'}</span></div>
                <div class="prov-sub">${esc(c.transport === 'http' ? c.url : `${c.command} ${(c.args || []).join(' ')}`)}</div>
              </div>
              <div class="prov-right">
                <button type="button" class="btn btn-xs" data-s-disc="${esc(c.id)}">Refresh</button>
                <button type="button" class="btn btn-danger btn-xs" data-s-del="${esc(c.id)}">Remove</button>
              </div>
            </div>${pinRows}`;
            },
          )
          .join('');
        connEl.querySelectorAll('[data-pin-approve]').forEach((b) => {
          b.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            try {
              await api(
                `/api/connectors/${encodeURIComponent(b.dataset.pinApprove)}/pins/${encodeURIComponent(b.dataset.pinTool)}/approve`,
                {
                  method: 'POST',
                  body: JSON.stringify({ expectedHash: b.dataset.pinHash }),
                },
              );
              toast('Pin approved');
              await Promise.all([refreshChatAndSettings(), refreshAll()]);
            } catch (err) {
              toast(err.message);
            }
          });
        });
        connEl.querySelectorAll('[data-pin-ro]').forEach((b) => {
          b.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            try {
              await api(
                `/api/connectors/${encodeURIComponent(b.dataset.pinRo)}/pins/${encodeURIComponent(b.dataset.pinTool)}/approve`,
                {
                  method: 'POST',
                  body: JSON.stringify({
                    expectedHash: b.dataset.pinHash,
                    readOnly: b.dataset.pinNextRo === '1',
                  }),
                },
              );
              toast(b.dataset.pinNextRo === '1' ? 'Marked read-only' : 'Marked consequential');
              await Promise.all([refreshChatAndSettings(), refreshAll()]);
            } catch (err) {
              toast(err.message);
            }
          });
        });
        connEl.querySelectorAll('[data-s-disc]').forEach((b) => {
          b.addEventListener('click', async () => {
            try {
              const res = await api(`/api/connectors/${encodeURIComponent(b.dataset.sDisc)}/discover`, {
                method: 'POST',
              });
              if (res?.rugPullAlerts?.length) {
                toast(`Blocked ${res.rugPullAlerts.length} changed or new tool(s) — review pins`, true);
              } else {
                toast('Tools refreshed');
              }
              await Promise.all([refreshChatAndSettings(), refreshAll()]);
            } catch (e) {
              toast(e.message, true);
            }
          });
        });
        connEl.querySelectorAll('[data-s-del]').forEach((b) => {
          b.addEventListener('click', async (ev) => {
            if (!ev.isTrusted) return;
            const item = (state.connectors || []).find((x) => x.connector.id === b.dataset.sDel);
            if (typeof confirmAction === 'function') {
              const ok = await confirmAction(
                `Delete "${item?.connector?.name || 'this connector'}"? Its tools will be disconnected.`,
                'Delete connector',
              );
              if (!ok) return;
            }
            try {
              await api(`/api/connectors/${encodeURIComponent(b.dataset.sDel)}`, { method: 'DELETE' });
              await Promise.all([refreshChatAndSettings(), refreshAll()]);
            } catch (e) {
              toast(e.message, true);
            }
          });
        });
      }
    }
  }

  function renderGeneralAndMiscSettings() {
    const gen = $('settings-general-card');
    if (gen && state.status) {
      gen.innerHTML = `
        <div class="s-row"><div class="s-row-label">Bridge Core Endpoint</div><code>http://127.0.0.1:${esc(state.status.port)}</code></div>
        <div class="s-row"><div class="s-row-label">Browser Bridge</div><span class="subtle">${esc(state.status.browser?.mode || 'offline')}</span></div>
        <div class="s-row"><div class="s-row-label">Vault Backend</div><span class="subtle">${esc(state.status.vaultKeyBackend || 'file_0600')}</span></div>
        <div class="s-row"><div class="s-row-label">Active Sessions / External Tools</div><span class="subtle">${esc(state.status.counts?.sessions || 0)} sessions · ${esc(state.status.counts?.externalTools || 0)} tools</span></div>`;
    }
    const dev = $('settings-devices-card');
    if (dev) {
      const rows = [
        ...(state.nodes || []).map((n) => `<div class="s-row"><div class="s-row-label">${esc(n.name)}</div><span class="subtle">${esc(n.platform || 'Local')}</span></div>`),
        ...(state.mobileDevices || []).map((d) => `<div class="s-row"><div class="s-row-label">${esc(d.deviceName)}</div><span class="subtle">${d.desktopConfirmed ? 'Confirmed' : 'Pending'}</span></div>`),
      ];
      dev.innerHTML = rows.join('') || '<div class="s-row"><span class="subtle">This device only.</span></div>';
    }
    const vEl = $('settings-vault-list');
    if (vEl) {
      vEl.innerHTML = (state.vaultCreds || []).length
        ? state.vaultCreds
            .map(
              (c) => `<div class="s-row"><div><div class="s-row-label">${esc(c.name)}</div><div class="subtle">${esc(c.origin)} · ${esc(c.username)}</div></div></div>`,
            )
            .join('')
        : '<div class="s-row"><span class="subtle">No saved credentials.</span></div>';
    }
  }

  let relayChannels = [];
  async function refreshRelayChannels() {
    const statusEl = $('relay-channels-status');
    const listEl = $('relay-channels-list');
    const formEl = $('relay-quick-send-form');
    if (!listEl) return;
    if (statusEl) statusEl.textContent = 'Loading…';
    try {
      const res = await api('/relay/api/bindings');
      relayChannels = res.bindings || [];
      if (statusEl) statusEl.textContent = `Online · ${relayChannels.length}`;
      renderRelayChannels();
    } catch {
      relayChannels = [];
      if (statusEl) statusEl.textContent = 'Offline';
      if (formEl) formEl.classList.add('hidden');
      listEl.innerHTML =
        '<div class="s-row"><span class="subtle">Relay offline. Start with <code>pnpm up</code>.</span></div>';
    }
  }

  function renderRelayChannels() {
    const listEl = $('relay-channels-list');
    const formEl = $('relay-quick-send-form');
    const selEl = $('relay-send-binding');
    if (!listEl) return;
    if (!relayChannels.length) {
      if (formEl) formEl.classList.add('hidden');
      listEl.innerHTML = '<div class="s-row"><span class="subtle">No paired channels.</span></div>';
      return;
    }
    const activeChannels = relayChannels.filter((b) => b.status === 'active');
    if (formEl && selEl) {
      formEl.classList.toggle('hidden', activeChannels.length === 0);
      const prev = selEl.value;
      selEl.innerHTML = activeChannels
        .map((b) => `<option value="${esc(b.id)}">${esc(b.name)}</option>`)
        .join('');
      if (prev && activeChannels.some((b) => b.id === prev)) selEl.value = prev;
    }
    listEl.innerHTML = relayChannels
      .map((b) => {
        const pair = `${b.leftApp || 'antigravity'} ⇄ ${b.rightApp || 'aside'}`;
        const paused = b.status === 'paused';
        const toggleLabel = paused ? 'Resume' : 'Pause';
        const toggleStatus = paused ? 'active' : 'paused';
        return `<div class="prov-row">
          <div class="prov-left">
            <div>
              <div class="prov-name">${esc(b.name)}</div>
              <div class="prov-sub">${esc(pair)} · ${esc(b.status)}</div>
            </div>
          </div>
          <div class="prov-right">
            ${b.status !== 'invalid' ? `<button type="button" class="btn btn-xs" data-relay-toggle="${esc(b.id)}" data-relay-next="${toggleStatus}">${toggleLabel}</button>` : ''}
            <button type="button" class="btn btn-danger btn-xs" data-relay-del="${esc(b.id)}">Delete</button>
          </div>
        </div>`;
      })
      .join('');

    listEl.querySelectorAll('[data-relay-toggle]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        try {
          await api(`/relay/api/bindings/${encodeURIComponent(btn.dataset.relayToggle)}`, {
            method: 'PATCH',
            body: JSON.stringify({ status: btn.dataset.relayNext }),
          });
          await refreshRelayChannels();
        } catch (e) {
          toast(e.message, true);
        }
      });
    });
    listEl.querySelectorAll('[data-relay-del]').forEach((btn) => {
      btn.addEventListener('click', async (ev) => {
        if (!ev.isTrusted) return;
        const ch = relayChannels.find((x) => x.id === btn.dataset.relayDel);
        if (typeof confirmAction === 'function') {
          const ok = await confirmAction(
            `Delete channel "${ch?.name || btn.dataset.relayDel}"? Its channel token will be revoked.`,
            'Delete channel',
          );
          if (!ok) return;
        }
        try {
          await api(`/relay/api/bindings/${encodeURIComponent(btn.dataset.relayDel)}`, {
            method: 'DELETE',
          });
          await refreshRelayChannels();
        } catch (e) {
          toast(e.message, true);
        }
      });
    });
  }

  // ---------- Event Wiring ----------

  function wireChatAndSettings() {
    $('new-chat-btn')?.addEventListener('click', () => {
      cs.activeThreadId = null;
      cs.messages = [];
      renderChatStream();
      renderThreads();
      $('main-chat-input')?.focus();
    });
    $('chat-open-models-btn')?.addEventListener('click', () => openSettingsModal('models'));
    $('chat-open-caps-btn')?.addEventListener('click', () => openSettingsModal('capabilities'));
    $('chat-open-channels-btn')?.addEventListener('click', () => {
      if (typeof openRelayTab === 'function') openRelayTab();
      else openSettingsModal('channels');
    });
    $('settings-open-relay-btn')?.addEventListener('click', () => {
      closeSettingsModal();
      if (typeof openRelayTab === 'function') openRelayTab();
    });
    const themeSel = $('set-theme-select');
    if (themeSel) {
      themeSel.value = localStorage.getItem('bridge_theme') || 'system';
      themeSel.addEventListener('change', () => {
        const val = themeSel.value;
        if (val === 'light' || val === 'dark') {
          localStorage.setItem('bridge_theme', val);
          document.documentElement.dataset.theme = val;
        } else {
          localStorage.removeItem('bridge_theme');
          delete document.documentElement.dataset.theme;
        }
      });
    }
    $('refresh-relay-channels-btn')?.addEventListener('click', () => void refreshRelayChannels());
    $('relay-quick-send-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const bid = $('relay-send-binding')?.value;
      const to = $('relay-send-to')?.value || 'aside';
      const bodyEl = $('relay-send-body');
      const body = bodyEl?.value.trim() || '';
      if (!bid || !body) return;
      try {
        await api(`/relay/api/bindings/${encodeURIComponent(bid)}/send`, {
          method: 'POST',
          body: JSON.stringify({ recipient: to, body }),
        });
        if (bodyEl) bodyEl.value = '';
        toast('Sent to channel');
      } catch (e) {
        toast(e.message, true);
      }
    });
    $('open-settings-btn')?.addEventListener('click', () => openSettingsModal('models'));
    $('close-settings-modal-btn')?.addEventListener('click', closeSettingsModal);
    $('settings-modal-backdrop')?.addEventListener('click', (ev) => {
      if (ev.target === $('settings-modal-backdrop')) closeSettingsModal();
    });

    $('settings-back-btn')?.addEventListener('click', () => {
      if (cs.settingsHistIdx > 0) {
        cs.settingsHistIdx -= 1;
        selectSettingsSection(cs.settingsHistory[cs.settingsHistIdx], false);
      }
    });
    $('settings-fwd-btn')?.addEventListener('click', () => {
      if (cs.settingsHistIdx < cs.settingsHistory.length - 1) {
        cs.settingsHistIdx += 1;
        selectSettingsSection(cs.settingsHistory[cs.settingsHistIdx], false);
      }
    });
    document.querySelectorAll('.snav-btn').forEach((btn) => {
      btn.addEventListener('click', () => selectSettingsSection(btn.dataset.ssec, true));
    });
    $('settings-search-input')?.addEventListener('input', (ev) => {
      const q = ev.target.value.trim().toLowerCase();
      document.querySelectorAll('.snav-btn').forEach((btn) => {
        btn.classList.toggle('hidden', Boolean(q) && !btn.textContent.toLowerCase().includes(q));
      });
    });

    // Composer interactions
    $('chat-attach-btn')?.addEventListener('click', () => {
      cs.attachTab = !cs.attachTab;
      renderComposerState();
    });
    $('chat-perm-btn')?.addEventListener('click', async () => {
      const order = ['guard', 'ask', 'auto'];
      cs.permissionMode = order[(order.indexOf(cs.permissionMode) + 1) % order.length];
      renderComposerState();
      if (state.activeSessionId) {
        await api(`/api/sessions/${encodeURIComponent(state.activeSessionId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ permissionMode: cs.permissionMode }),
        }).catch(() => {});
      }
    });
    $('chat-model-btn')?.addEventListener('click', () => {
      const pop = $('model-picker-pop');
      pop?.classList.toggle('hidden');
      if (pop && !pop.classList.contains('hidden')) {
        renderModelPickerList();
        $('model-pop-filter')?.focus();
      }
    });
    $('model-pop-filter')?.addEventListener('input', renderModelPickerList);
    $('model-pop-connect-btn')?.addEventListener('click', () => {
      $('model-picker-pop')?.classList.add('hidden');
      openSettingsModal('models');
      $('connect-provider-pop')?.classList.remove('hidden');
      $('connect-provider-search')?.focus();
    });
    $('effort-seg')
      ?.querySelectorAll('.seg')
      .forEach((b) => {
        b.addEventListener('click', () => {
          cs.selectedEffort = b.dataset.effort;
          renderComposerState();
        });
      });

    // @mention & /action inline autocomplete + auto-grow textarea
    const ta = $('main-chat-input');
    const cmdPop = $('composer-cmd-pop');
    ta?.addEventListener('input', () => {
      ta.style.height = 'auto';
      ta.style.height = `${Math.min(180, ta.scrollHeight)}px`;
      const val = ta.value;
      if (val.endsWith('@')) {
        cmdPop.classList.remove('hidden');
        const items = [
          ['@tab', 'Attach active browser tab snapshot'],
          ...state.tools.slice(0, 6).map((t) => [`@${t.name}`, t.description?.slice(0, 60) || 'MCP tool']),
        ];
        cmdPop.innerHTML = items
          .map(
            ([tok, desc]) =>
              `<button type="button" class="pop-item" data-ins="${esc(tok)}"><span>${esc(tok)}</span><span class="subtle">${esc(desc)}</span></button>`,
          )
          .join('');
      } else if (val === '/') {
        cmdPop.classList.remove('hidden');
        const cmds = [
          ['/models', 'Open Settings -> Models & Ollama'],
          ['/settings', 'Open Settings'],
          ['/clear', 'Start a fresh chat'],
        ];
        cmdPop.innerHTML = cmds
          .map(
            ([tok, desc]) =>
              `<button type="button" class="pop-item" data-ins="${esc(tok)}"><span>${esc(tok)}</span><span class="subtle">${esc(desc)}</span></button>`,
          )
          .join('');
      } else {
        cmdPop.classList.add('hidden');
        return;
      }
      cmdPop.querySelectorAll('[data-ins]').forEach((b) => {
        b.addEventListener('click', () => {
          const ins = b.dataset.ins;
          if (ins === '@tab') {
            cs.attachTab = true;
            ta.value = ta.value.slice(0, -1);
            renderComposerState();
          } else if (ins.startsWith('/')) {
            ta.value = ins;
          } else {
            ta.value = `${ta.value.slice(0, -1)}use tool ${ins.slice(1)} `;
          }
          cmdPop.classList.add('hidden');
          ta.focus();
        });
      });
    });

    ta?.addEventListener('keydown', (ev) => {
      // G107: Never submit while an IME (Korean/Japanese/Chinese) composition is in progress!
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        void submitChat();
      }
    });
    $('main-chat-form')?.addEventListener('submit', (ev) => {
      ev.preventDefault();
      void submitChat();
    });

    // Settings -> Models actions
    ['def-default-model', 'def-default-effort', 'def-light-model', 'def-light-effort', 'def-image-model', 'set-default-perm', 'set-auto-attach-tab'].forEach((id) => {
      $(id)?.addEventListener('change', () => void persistDefaults());
    });
    $('open-connect-provider-btn')?.addEventListener('click', () => {
      const pop = $('connect-provider-pop');
      pop?.classList.toggle('hidden');
      if (pop && !pop.classList.contains('hidden')) {
        renderConnectProviderPopover();
        $('connect-provider-search')?.focus();
      }
    });
    $('connect-provider-search')?.addEventListener('input', renderConnectProviderPopover);
    $('refresh-ollama-btn')?.addEventListener('click', async () => {
      const res = await api('/api/models/local/discover?kind=ollama');
      if (res.reachable) {
        toast(`Ollama live · ${res.models.length} model(s) discovered`);
      } else {
        toast('Ollama offline at 127.0.0.1:11434 — click + Connect to set custom host');
      }
      await refreshChatAndSettings();
    });
    $('cpf-discover-btn')?.addEventListener('click', () => void probeLocalInForm());
    const hideCpf = () => $('connect-provider-form')?.classList.add('hidden');
    $('cpf-close-btn')?.addEventListener('click', hideCpf);
    $('cpf-cancel-btn')?.addEventListener('click', hideCpf);
    $('connect-provider-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('/api/models/providers/connect', {
          method: 'POST',
          body: JSON.stringify({
            id: $('cpf-id').value.trim() || undefined,
            name: $('cpf-name').value.trim(),
            kind: $('cpf-kind').value.trim(),
            baseUrl: $('cpf-url').value.trim() || undefined,
            defaultModel: $('cpf-model').value.trim() || undefined,
            apiKey: $('cpf-key').value.trim() || undefined,
          }),
        });
        hideCpf();
        const cnt = res.discovery?.models?.length;
        toast(cnt ? `Connected ${res.provider.name} (${cnt} local models)` : `Connected ${res.provider.name}`);
        await Promise.all([refreshChatAndSettings(), refreshAll()]);
      } catch (e) {
        toast(e.message, true);
      }
    });

    $('settings-add-mcp-btn')?.addEventListener('click', () => {
      closeSettingsModal();
      $('open-conn-dialog-btn')?.click();
    });
    $('set-copy-mcp-btn')?.addEventListener('click', async () => {
      await navigator.clipboard.writeText($('set-core-mcp-url')?.textContent || '');
      toast('MCP URL copied');
    });
    $('set-kill-btn')?.addEventListener('click', () => $('kill-btn')?.click());
    $('set-run-doctor-btn')?.addEventListener('click', async () => {
      const out = $('set-doctor-output');
      try {
        const doc = await api('/api/doctor');
        if (out) {
          out.classList.remove('hidden');
          out.textContent = JSON.stringify(doc, null, 2);
        }
      } catch (e) {
        if (out) {
          out.classList.remove('hidden');
          out.textContent = e.message;
        }
      }
    });

    // Global keyboard shortcuts (Ctrl+, opens Settings; Esc closes popovers/modal)
    window.addEventListener('keydown', (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === ',') {
        ev.preventDefault();
        if (cs.settingsOpen) closeSettingsModal();
        else openSettingsModal('models');
      } else if (ev.key === 'Escape') {
        $('model-picker-pop')?.classList.add('hidden');
        $('composer-cmd-pop')?.classList.add('hidden');
        $('connect-provider-pop')?.classList.add('hidden');
        if (cs.settingsOpen) closeSettingsModal();
      }
    });

    document.addEventListener('click', (ev) => {
      if (!ev.target.closest('#model-picker-pop') && !ev.target.closest('#chat-model-btn')) {
        $('model-picker-pop')?.classList.add('hidden');
      }
    });
  }

  wireChatAndSettings();
  return { refreshChatAndSettings, openSettingsModal };
}
