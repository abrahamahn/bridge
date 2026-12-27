// UAB MV3 Service Worker — chrome.debugger CDP driver + dual Native Messaging / WebSocket bridge

const EXT_VERSION = '0.1.0';
const NATIVE_HOST_NAME = 'dev.uab.host';
const CDP_VERSION = '1.3';

const state = {
  daemonUrl: 'http://127.0.0.1:4890',
  adminToken: '',
  transportMode: 'auto', // 'auto' | 'websocket' | 'native'
  activeTransport: null, // 'websocket' | 'native' | null
  connected: false,
  lastError: null,
  attachedTabs: new Set(),
};

let ws = null;
let nativePort = null;
let reconnectTimer = null;
let reconnectAttempts = 0;

// ---------- Lifecycle & Keepalive ----------

chrome.runtime.onInstalled.addListener(() => {
  setupKeepalive();
  initAndConnect();
});

chrome.runtime.onStartup.addListener(() => {
  setupKeepalive();
  initAndConnect();
});

// Headless runtime: clicking the browser action opens or focuses Core's single Control Center UI.
chrome.action?.onClicked?.addListener(async () => {
  const safeUrl = normalizeLoopbackDaemonUrl(state.daemonUrl) || 'http://127.0.0.1:4890';
  try {
    const existing = await chrome.tabs.query({ url: `${safeUrl}/*` });
    if (existing.length > 0 && typeof existing[0].id === 'number') {
      await chrome.tabs.update(existing[0].id, { active: true });
      if (typeof existing[0].windowId === 'number') {
        await chrome.windows.update(existing[0].windowId, { focused: true }).catch(() => {});
      }
      return;
    }
    await chrome.tabs.create({ url: `${safeUrl}/` });
  } catch {}
});

// React cleanly to validated loopback daemon config updates persisted in chrome.storage.local
// (used by managed native host policies and headless Chromium integration tests).
chrome.storage?.onChanged?.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  let dirty = false;
  if (changes.daemonUrl && typeof changes.daemonUrl.newValue === 'string') {
    const safeUrl = normalizeLoopbackDaemonUrl(changes.daemonUrl.newValue);
    if (safeUrl && safeUrl !== state.daemonUrl) {
      state.daemonUrl = safeUrl;
      dirty = true;
    }
  }
  if (changes.adminToken && typeof changes.adminToken.newValue === 'string') {
    const nextToken = changes.adminToken.newValue.trim();
    if (nextToken !== state.adminToken) {
      state.adminToken = nextToken;
      dirty = true;
    }
  }
  if (
    changes.transportMode &&
    ['auto', 'websocket', 'native'].includes(changes.transportMode.newValue) &&
    changes.transportMode.newValue !== state.transportMode
  ) {
    state.transportMode = changes.transportMode.newValue;
    dirty = true;
  }
  if (dirty) {
    connectDaemon();
  }
});

function setupKeepalive() {
  chrome.alarms?.create?.('uab-keepalive', { periodInMinutes: 0.4 });
}

chrome.alarms?.onAlarm?.addListener((alarm) => {
  if (alarm.name !== 'uab-keepalive') return;
  if (!state.connected) {
    connectDaemon();
  } else {
    sendToDaemon({ type: 'ping' });
  }
});

chrome.debugger.onDetach.addListener(async (source, reason) => {
  if (typeof source.tabId === 'number') {
    clearChildSessionsForTab(source.tabId);
    state.attachedTabs.delete(source.tabId);
    // CEF/Extension memo §6: treat user clicking Cancel on Chrome debugger infobar as a HARD STOP!
    if (reason === 'canceled_by_user') {
      await detachAll('User canceled chrome.debugger banner (hard stop)');
      try {
        const headers = { 'Content-Type': 'application/json' };
        if (state.adminToken) headers['Authorization'] = `Bearer ${state.adminToken}`;
        await fetch(`${state.daemonUrl}/api/kill-switch/trip`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            reason: 'Hard stop: user canceled Chrome debugger banner (canceled_by_user)',
          }),
        });
      } catch {
        // Daemon offline; all debuggers still detached
      }
    }
    publishExtensionStatus();
  }
});

// G118: In-memory per-tab set of Blind Vault secrets filled on that tab (cleared on tab close,
// origin change, or detachAll; NEVER returned to any tool, snapshot, or log). Used strictly to
// redact filled passwords/values during `browser_screenshot`, including after "Show password"!
const vaultFilledSecretsByTab = new Map();

function recordVaultFilledSecret(tabId, value) {
  const s = String(value ?? '');
  if (s.length < 2) return;
  let set = vaultFilledSecretsByTab.get(tabId);
  if (!set) {
    set = new Set();
    vaultFilledSecretsByTab.set(tabId, set);
  }
  set.add(s);
}

chrome.tabs.onRemoved.addListener((tabId) => {
  clearChildSessionsForTab(tabId);
  pendingTakeovers.delete(tabId);
  tabProvenance.delete(tabId);
  vaultFilledSecretsByTab.delete(tabId);
  // G110: Immediately notify Core so closed tabs never linger as "Agent driving" in leases
  sendToDaemon({ type: 'tab_removed', tabId: String(tabId) });
  if (state.attachedTabs.delete(tabId)) {
    publishExtensionStatus();
  }
});

// P1a: Clear in-memory Blind Vault secrets for a tab whenever its top-level origin changes
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (typeof changeInfo?.url !== 'string' || !vaultFilledSecretsByTab.has(tabId)) return;
  const nextOrigin = extractOriginSafe(changeInfo.url);
  const prevOrigin = tabProvenance.get(tabId)?.origin || null;
  if (!nextOrigin || (prevOrigin && nextOrigin !== prevOrigin)) {
    vaultFilledSecretsByTab.delete(tabId);
  }
});

// G104 + R13: Catch sibling popup tabs opened via `window.open` / `target="_blank"` from any
// leased/attached agent tab (Chrome's per-tab `Target.setAutoAttach` only attaches subframes/workers,
// NOT sibling popup tabs!). Close unprovenanced popups immediately, log `popup_provenance_denied`,
// and record `lastBlockedPopup` on the opener tab so `browser_click` returns `popupBlocked: true`!
chrome.tabs.onCreated.addListener((tab) => {
  const openerId = tab?.openerTabId;
  const newTabId = tab?.id;
  if (typeof openerId !== 'number' || typeof newTabId !== 'number') return;
  const openerProv = tabProvenance.get(openerId);
  const gateActive =
    Boolean(openerProv?.leased || state.attachedTabs.has(openerId)) && !openerProv?.humanTakeover;
  if (!gateActive) return;

  const popupUrl = String(tab.pendingUrl || tab.url || '').trim();
  let releaseGate = null;
  let gateToken = null;
  if (openerProv?.inFlightGates) {
    gateToken = new Promise((resolve) => {
      releaseGate = resolve;
    });
    openerProv.inFlightGates.add(gateToken);
  }

  (async () => {
    try {
      if (popupUrl && popupUrl !== 'about:blank') {
        const decision = await askCoreNavigationGate({
          tabId: openerId,
          pageUrl: openerProv?.origin || '',
          targetUrl: popupUrl,
          isForm: false,
          isPopup: true,
          isSubframe: false,
          isOpenerNav: false,
        });
        if (!decision.allowed) {
          const reason =
            decision.reason || `R13 blocked and closed unprovenanced popup tab ${popupUrl}`;
          if (openerProv) {
            openerProv.lastBlockedPopup = { url: popupUrl, reason, at: Date.now() };
          }
          await chrome.tabs.remove(newTabId).catch(() => {});
          sendToDaemon({
            type: 'security_event',
            eventType: 'popup_provenance_denied',
            tabId: String(openerId),
            url: popupUrl,
            reason,
          });
          return;
        }
      }
      // Allowed or `about:blank` popup: attach debugger immediately so delayed `w.location = exfil`
      // (R13a) is caught on the popup tab and attributed back to `openerId`!
      const pProv = getOrInitTabProv(newTabId);
      pProv.leased = true;
      pProv.popupOpenerTabId = openerId;
      await ensureAttached(newTabId).catch(() => {});
    } finally {
      if (gateToken) openerProv?.inFlightGates?.delete(gateToken);
      if (releaseGate) releaseGate();
    }
  })();
});

// Global Kill Switch hotkey (Alt+Shift+K)
chrome.commands?.onCommand?.addListener(async (command) => {
  if (command !== 'kill-switch') return;
  await detachAll('Global kill hotkey');
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (state.adminToken) {
      headers['Authorization'] = `Bearer ${state.adminToken}`;
    }
    await fetch(`${state.daemonUrl}/api/kill-switch/trip`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ reason: 'Global kill hotkey (Alt+Shift+K)' }),
    });
  } catch {
    // Daemon may already be offline; debuggers are still detached.
  }
  notifySidePanel();
});

// ---------- Config & Connection Management ----------

function normalizeLoopbackDaemonUrl(raw) {
  const s = String(raw || '').trim().replace(/\/+$/, '');
  if (!s) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const h = u.hostname.toLowerCase();
    if (h !== '127.0.0.1' && h !== 'localhost' && h !== '::1' && h !== '[::1]') {
      return null;
    }
    return u.origin;
  } catch {
    return null;
  }
}

async function loadConfig() {
  try {
    const saved = await chrome.storage.local.get(['daemonUrl', 'transportMode', 'adminToken']);
    const safeUrl = normalizeLoopbackDaemonUrl(saved.daemonUrl);
    if (safeUrl) {
      state.daemonUrl = safeUrl;
    }
    if (typeof saved.adminToken === 'string') {
      state.adminToken = saved.adminToken.trim();
    }
    if (['auto', 'websocket', 'native'].includes(saved.transportMode)) {
      state.transportMode = saved.transportMode;
    }
  } catch {
    // Keep defaults
  }
}

async function initAndConnect() {
  await loadConfig();
  await syncAttachedTargetsFromChrome();
  setupKeepalive();
  connectDaemon();
}

function disconnectCurrent() {
  clearTimeout(reconnectTimer);
  reconnectTimer = null;
  if (ws) {
    try {
      ws.onclose = null;
      ws.onerror = null;
      ws.close();
    } catch {}
    ws = null;
  }
  if (nativePort) {
    try {
      nativePort.disconnect();
    } catch {}
    nativePort = null;
  }
  state.connected = false;
  state.activeTransport = null;
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  const delay = Math.min(10000, 1200 * Math.pow(1.4, Math.min(reconnectAttempts, 6)));
  reconnectAttempts += 1;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectDaemon();
  }, delay);
}

function connectDaemon() {
  disconnectCurrent();
  if (state.transportMode === 'native') {
    connectNative(false);
  } else if (state.transportMode === 'websocket') {
    connectWebSocket();
  } else {
    // 'auto': try Native Messaging first; immediately fall back to WebSocket if host isn't installed
    connectNative(true);
  }
}

function connectNative(fallbackToWs) {
  if (!chrome.runtime?.connectNative) {
    if (fallbackToWs) return connectWebSocket();
    state.lastError = 'nativeMessaging API unavailable';
    notifySidePanel();
    return;
  }

  let opened = false;
  try {
    const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    nativePort = port;

    port.onMessage.addListener((msg) => {
      if (msg?.type === 'daemon_connected') {
        opened = true;
        reconnectAttempts = 0;
        state.connected = true;
        state.activeTransport = 'native';
        state.lastError = null;
        publishExtensionStatus('hello');
        notifySidePanel();
        return;
      }
      if (msg?.type === 'daemon_disconnected') {
        state.connected = false;
        state.lastError = 'uab-daemon offline';
        notifySidePanel();
        return;
      }
      handleDaemonMessage(msg);
    });

    port.onDisconnect.addListener(() => {
      const errMsg = chrome.runtime.lastError?.message || 'Native host disconnected';
      nativePort = null;
      state.connected = false;
      state.activeTransport = null;
      if (!opened && fallbackToWs) {
        connectWebSocket();
        return;
      }
      state.lastError = errMsg;
      notifySidePanel();
      scheduleReconnect();
    });

    // Send hello right away
    port.postMessage({
      type: 'hello',
      version: EXT_VERSION,
      attachedTabs: Array.from(state.attachedTabs).map(String),
    });
  } catch (err) {
    nativePort = null;
    if (fallbackToWs) {
      connectWebSocket();
    } else {
      state.lastError = String(err?.message || err);
      notifySidePanel();
      scheduleReconnect();
    }
  }
}

async function connectWebSocket() {
  // M2: Obtain single-use 30-second WS ticket via authenticated POST (never put adminToken in WS URL)
  let ticket = '';
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (state.adminToken) headers['Authorization'] = `Bearer ${state.adminToken}`;
    const res = await fetch(`${state.daemonUrl}/api/ws-ticket`, {
      method: 'POST',
      headers,
    });
    if (!res.ok) {
      throw new Error(`WS ticket HTTP ${res.status} (configure operator token or use Native Messaging)`);
    }
    const data = await res.json();
    ticket = data.ticket || '';
  } catch (err) {
    state.connected = false;
    state.activeTransport = null;
    state.lastError = String(err?.message || err);
    notifySidePanel();
    scheduleReconnect();
    return;
  }

  const wsBase = state.daemonUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
  const ticketParam = ticket ? `&ticket=${encodeURIComponent(ticket)}` : '';
  const url = `${wsBase}/ws/extension?transport=websocket${ticketParam}`;

  try {
    const socket = new WebSocket(url);
    ws = socket;

    socket.onopen = () => {
      reconnectAttempts = 0;
      state.connected = true;
      state.activeTransport = 'websocket';
      state.lastError = null;
      publishExtensionStatus('hello');
      notifySidePanel();
    };

    socket.onmessage = (ev) => {
      try {
        const msg = JSON.parse(String(ev.data));
        handleDaemonMessage(msg);
      } catch {
        // Ignore malformed messages
      }
    };

    socket.onerror = () => {
      state.lastError = `Cannot reach ${state.daemonUrl}`;
    };

    socket.onclose = () => {
      if (ws === socket) {
        ws = null;
      }
      state.connected = false;
      state.activeTransport = null;
      notifySidePanel();
      scheduleReconnect();
    };
  } catch (err) {
    state.connected = false;
    state.activeTransport = null;
    state.lastError = String(err?.message || err);
    notifySidePanel();
    scheduleReconnect();
  }
}

function sendToDaemon(payload) {
  if (state.activeTransport === 'native' && nativePort) {
    try {
      nativePort.postMessage(payload);
      return true;
    } catch {
      return false;
    }
  }
  if (state.activeTransport === 'websocket' && ws && ws.readyState === WebSocket.OPEN) {
    try {
      ws.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

function publishExtensionStatus(type = 'status') {
  sendToDaemon({
    type,
    version: EXT_VERSION,
    attachedTabs: Array.from(state.attachedTabs).map(String),
  });
  notifySidePanel();
}

function notifySidePanel() {
  chrome.runtime
    .sendMessage({
      type: 'uab:state',
      state: getPublicState(),
    })
    .catch(() => {});
}

function getPublicState() {
  return {
    daemonUrl: state.daemonUrl,
    hasAdminToken: Boolean(state.adminToken),
    adminToken: state.adminToken,
    transportMode: state.transportMode,
    activeTransport: state.activeTransport,
    connected: state.connected,
    lastError: state.lastError,
    attachedTabs: Array.from(state.attachedTabs).map(String),
    pendingTakeovers: Array.from(pendingTakeovers, ([tabId, v]) => ({
      tabId: String(tabId),
      host: v.host,
      at: v.at,
    })),
  };
}

// ---------- Incoming Daemon RPC & Events ----------

async function handleDaemonMessage(msg) {
  if (!msg || typeof msg !== 'object') return;

  // E4: Resolve single-decision Core navigation gate checks immediately
  if (msg.type === 'gate_result' && typeof msg.id === 'string') {
    const resolver = pendingGateChecks.get(msg.id);
    if (resolver) {
      pendingGateChecks.delete(msg.id);
      resolver({
        allowed: Boolean(msg.allowed),
        reason: typeof msg.reason === 'string' ? msg.reason : '',
      });
    }
    return;
  }

  if (msg.type === 'event') {
    if (msg.method === 'detach_all') {
      await detachAll(msg.params?.reason || 'daemon event');
    } else if (msg.method === 'set_takeover' && msg.params?.tabId) {
      const tid = Number(msg.params.tabId);
      if (Number.isInteger(tid) && tid > 0) {
        const prov = getOrInitTabProv(tid);
        prov.humanTakeover = Boolean(msg.params.active);
      }
    }
    return;
  }

  if (msg.type === 'rpc' && msg.id && msg.method) {
    try {
      const result = await dispatchRpc(msg.method, msg.params || {});
      sendToDaemon({ id: msg.id, result });
    } catch (err) {
      sendToDaemon({
        id: msg.id,
        error: String(err?.message || err),
      });
    }
  }
}

async function dispatchRpc(method, params) {
  switch (method) {
    case 'browser_tabs':
      return { tabs: await listTabs() };
    case 'browser_open_tab':
      return { tab: await openTab(params.url || 'about:blank') };
    case 'browser_close_tab':
      await closeTab(parseTabId(params.tabId));
      return { closed: String(params.tabId) };
    case 'browser_navigate':
      return await withAgentActionInFlight(parseTabId(params.tabId), () =>
        navigateTab(parseTabId(params.tabId), params.url)
      );
    case 'browser_snapshot':
      return await snapshotTab(parseTabId(params.tabId), {
        refStart: typeof params.refStart === 'number' ? params.refStart : 0,
        preserveRefs: Boolean(params.preserveRefs),
        textOffset: typeof params.textOffset === 'number' ? params.textOffset : undefined,
        textLimit: typeof params.textLimit === 'number' ? params.textLimit : undefined,
        elementOffset: typeof params.elementOffset === 'number' ? params.elementOffset : undefined,
        elementLimit: typeof params.elementLimit === 'number' ? params.elementLimit : undefined,
      });
    case 'browser_click':
      return await withAgentActionInFlight(parseTabId(params.tabId), () =>
        clickInTab(
          parseTabId(params.tabId),
          params.target,
          params.expectedLabel ?? null,
          params.expectedContext ?? null,
          params.expectedPayloadHash ?? null
        )
      );
    case 'browser_type':
      return await withAgentActionInFlight(parseTabId(params.tabId), () =>
        typeInTab(
          parseTabId(params.tabId),
          params.target,
          params.text || '',
          Boolean(params.pressEnter),
          typeof params.expectedOrigin === 'string' ? params.expectedOrigin : null,
          params.expectedLabel ?? null,
          params.expectedContext ?? null,
          Boolean(params.allowSelectorForVault),
          params.expectedSubmitLabel ?? null,
          params.expectedSubmitContext ?? null,
          Boolean(params.requirePasswordField)
        )
      );
    case 'browser_scroll':
      return await scrollTab(parseTabId(params.tabId), Number(params.deltaY ?? 600));
    case 'browser_get_attribute':
      return await getAttributeInTab(parseTabId(params.tabId), params.target, params.attribute);
    case 'browser_select_option':
      return await withAgentActionInFlight(parseTabId(params.tabId), () =>
        selectOptionInTab(
          parseTabId(params.tabId),
          params.target,
          params.value,
          params.expectedLabel ?? null,
          params.expectedContext ?? null
        )
      );
    case 'browser_eval_js':
      return await evalInTab(parseTabId(params.tabId), params.expression);
    case 'browser_screenshot':
      return await screenshotTab(parseTabId(params.tabId), Boolean(params.fullPage));
    case 'browser_group_tab':
      return await groupTabForAgent(
        parseTabId(params.tabId),
        String(params.title || 'Bridge Agent'),
        String(params.color || 'blue')
      );
    case 'detach_all':
      return { detached: await detachAll(params.reason || 'rpc') };
    default:
      throw new Error(`Unsupported browser RPC method: ${method}`);
  }
}

// ---------- Chrome Tabs & chrome.debugger Driver ----------

function parseTabId(raw) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`Invalid Chrome tabId: "${raw}"`);
  }
  return n;
}

function serializeTab(tab) {
  const url =
    tab.url && tab.url !== 'about:blank'
      ? tab.url
      : tab.pendingUrl || tab.url || '';
  return {
    id: String(tab.id),
    title: tab.title || 'Untitled',
    url,
    type: 'page',
    active: Boolean(tab.active),
    windowId: tab.windowId ?? null,
  };
}

async function listTabs() {
  const tabs = await chrome.tabs.query({});
  return tabs
    .filter((t) => typeof t.id === 'number' && !(t.url || '').startsWith('devtools://'))
    .map(serializeTab);
}

async function openTab(url) {
  const tab = await chrome.tabs.create({ url, active: true });
  return serializeTab(tab);
}

async function closeTab(tabId) {
  if (state.attachedTabs.has(tabId)) {
    await detachTab(tabId);
  }
  await chrome.tabs.remove(tabId);
}

async function waitForTabLoadComplete(tabId, startedAt, maxWaitMs = 5000) {
  const prov = tabProvenance.get(tabId);
  return await new Promise((resolve) => {
    let done = false;
    const finish = async () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearInterval(blockPoll);
      chrome.tabs.onUpdated.removeListener(onUpd);
      chrome.tabs.onRemoved.removeListener(onRem);
      try {
        resolve(await chrome.tabs.get(tabId));
      } catch {
        resolve(null);
      }
    };
    const onUpd = (id, info, tab) => {
      if (id !== tabId) return;
      if (info.status === 'complete' && tab?.url && tab.url !== 'about:blank') {
        setTimeout(finish, 120);
      }
    };
    const onRem = (id) => {
      if (id === tabId) void finish();
    };
    chrome.tabs.onUpdated.addListener(onUpd);
    chrome.tabs.onRemoved.addListener(onRem);
    const blockPoll = setInterval(() => {
      if (prov?.lastBlockedNav && prov.lastBlockedNav.at >= startedAt) {
        setTimeout(finish, 100);
      }
    }, 60);
    const timer = setTimeout(finish, maxWaitMs);
  });
}

async function navigateTab(tabId, url) {
  // Seed Core-approved navigation URL into tab provenance and arm lease + debugger gates (E2/E3/G100)
  const prov = getOrInitTabProv(tabId);
  prov.leased = true;
  const norm = normalizeUrlSafe(url);
  if (norm) prov.links.add(norm);
  const orig = extractOriginSafe(url);
  if (orig && prov.origin && orig !== prov.origin) {
    vaultFilledSecretsByTab.delete(tabId);
  }
  if (orig) prov.origin = orig;
  try {
    await ensureAttached(tabId);
  } catch {
    // Restricted internal pages cannot attach chrome.debugger; keep navigating cleanly
  }
  const startedAt = Date.now();
  const loadWait =
    url && !String(url).toLowerCase().startsWith('about:blank')
      ? waitForTabLoadComplete(tabId, startedAt, 5000)
      : null;
  const updated = await chrome.tabs.update(tabId, { url });
  if (loadWait) {
    const finalTab = await loadWait;
    if (finalTab) return serializeTab(finalTab);
  }
  return serializeTab(updated);
}

const VALID_GROUP_COLORS = new Set(['grey', 'blue', 'red', 'yellow', 'green', 'pink', 'purple', 'cyan', 'orange']);

async function groupTabForAgent(tabId, title, color) {
  if (!chrome.tabs?.group || !chrome.tabGroups?.update) {
    return { grouped: false, reason: 'tabGroups API unavailable' };
  }
  const safeColor = VALID_GROUP_COLORS.has(color) ? color : 'blue';
  const existingGroups = await chrome.tabGroups.query({ title }).catch(() => []);
  let groupId;
  if (existingGroups.length > 0) {
    groupId = await chrome.tabs.group({ tabIds: [tabId], groupId: existingGroups[0].id });
  } else {
    groupId = await chrome.tabs.group({ tabIds: [tabId] });
    await chrome.tabGroups.update(groupId, { title: title.slice(0, 32), color: safeColor });
  }
  return { grouped: true, groupId, title, color: safeColor };
}

const tabProvenance = new Map(); // tabId -> { origin: string|null, mainFrameId: string|null, links: Set<string>, leased: boolean, humanTakeover: boolean, agentInFlightUntil: number }
// G100: Track auto-attached child CDP sessions by type (`page`, `iframe`, `worker`, etc.) so
// embedded frames and workers are NEVER treated as popups or closed via Target.closeTarget!
const childSessions = new Map(); // sessionId -> { type: string, targetId: string, parentTabId: number }

function clearChildSessionsForTab(tabId) {
  for (const [sid, meta] of childSessions) {
    if (meta.parentTabId === tabId) childSessions.delete(sid);
  }
}

// TK-1: blocked navigations waiting for an explicit, trusted takeover decision in the side panel (never in-page!).
const pendingTakeovers = new Map(); // tabId -> { host: string, at: number }

async function withAgentActionInFlight(tabId, fn) {
  const prov = getOrInitTabProv(tabId);
  prov.agentInFlightUntil = Date.now() + 6000;
  try {
    return await fn();
  } finally {
    // Keep a short 1.5s grace window for click-triggered navigations to arrive
    prov.agentInFlightUntil = Date.now() + 1500;
  }
}

// TK-1: information-only notice in a closed shadow root (aria-hidden so R1 drops it).
// Nothing in the page can trigger a takeover — page scripts or CDP clicks (which have isTrusted===true) cannot arm it.
async function noteBlockedNavigation(tabId, blockedUrl) {
  let host = '';
  try {
    host = new URL(blockedUrl).host;
  } catch {}
  pendingTakeovers.set(tabId, { host, at: Date.now() });
  chrome.action?.setBadgeText?.({ tabId, text: '!' }).catch?.(() => {});
  chrome.action?.setBadgeBackgroundColor?.({ tabId, color: '#f59e0b' }).catch?.(() => {});
  notifySidePanel();
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        if (document.getElementById('bridge-blocked-note')) return;
        const hostEl = document.createElement('div');
        hostEl.id = 'bridge-blocked-note';
        hostEl.setAttribute('aria-hidden', 'true');
        const root = hostEl.attachShadow({ mode: 'closed' });
        const bar = document.createElement('div');
        bar.setAttribute(
          'style',
          'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111114;color:#f4f4f5;border-bottom:1px solid #3f3f46;padding:8px 14px;font:13px/1.4 system-ui,-apple-system,sans-serif;pointer-events:none;box-shadow:0 4px 16px rgba(0,0,0,0.45);'
        );
        bar.textContent =
          'Bridge blocked a navigation in this agent tab. To browse here yourself, click the Bridge toolbar icon and choose "Take over".';
        root.append(bar);
        (document.body || document.documentElement).appendChild(hostEl);
        setTimeout(() => hostEl.remove(), 8000);
      },
    });
  } catch {
    // Internal pages cannot run content scripts; the badge and side panel still show it.
  }
}

function extractOriginSafe(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol === 'http:' || u.protocol === 'https:') return u.origin.toLowerCase();
  } catch {}
  return null;
}

function normalizeUrlSafe(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    // N1: Preserve exact fragment so `#<stolen-data>` cannot bypass exact URL match
    return u.href;
  } catch {
    return null;
  }
}

function getOrInitTabProv(tabId) {
  let prov = tabProvenance.get(tabId);
  if (!prov) {
    prov = {
      origin: null,
      mainFrameId: null,
      links: new Set(),
      leased: false,
      humanTakeover: false,
      agentInFlightUntil: 0,
      lastBlockedNav: null,
      lastBlockedPopup: null,
      inFlightGates: new Set(),
    };
    tabProvenance.set(tabId, prov);
  }
  return prov;
}

// G76 + G104: Wait briefly after a click or pressEnter for any triggered Document Fetch gate or
// Target.attachedToTarget popup gate to complete so we NEVER report plain `{ clicked: true }`
// when Core blocked a navigation OR blocked/closed a `window.open` popup!
async function waitForBlockedNavigationOrPopup(tabId, startedAt, settleMs = 180) {
  const prov = getOrInitTabProv(tabId);
  const check = () => ({
    nav: prov.lastBlockedNav && prov.lastBlockedNav.at >= startedAt ? prov.lastBlockedNav : null,
    popup: prov.lastBlockedPopup && prov.lastBlockedPopup.at >= startedAt ? prov.lastBlockedPopup : null,
  });
  const deadline = Date.now() + settleMs;
  while (Date.now() < deadline) {
    const cur = check();
    if (cur.nav || cur.popup) return cur;
    if (prov.inFlightGates.size > 0) {
      await Promise.allSettled(Array.from(prov.inFlightGates));
      const after = check();
      if (after.nav || after.popup) return after;
      break;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  if (prov.inFlightGates.size > 0) {
    await Promise.allSettled(Array.from(prov.inFlightGates));
  }
  return check();
}

async function waitForBlockedNavigation(tabId, startedAt, settleMs = 150) {
  const res = await waitForBlockedNavigationOrPopup(tabId, startedAt, settleMs);
  return res.nav;
}

const pendingGateChecks = new Map(); // reqId -> resolve({ allowed, reason })
let gateReqCounter = 0;

// E4 + G79: Single decision point — ask Rust Core over the authenticated WS/Native bridge.
// Uses a 1500ms timeout per attempt and ONE safe retry of the gate check (never resubmitting any
// form) if the first check times out under tight host memory/CPU, staying strictly fail-closed!
async function askCoreNavigationGateOnce(
  { tabId, pageUrl, targetUrl, isForm, isPopup, isSubframe, isOpenerNav, postData },
  timeoutMs
) {
  const reqId = `g_${Date.now()}_${++gateReqCounter}`;
  return await new Promise((resolve) => {
    const timer = setTimeout(() => {
      pendingGateChecks.delete(reqId);
      resolve({
        allowed: false,
        timedOut: true,
        reason: `E4_CORE_GATE_TIMEOUT: Core did not respond within ${timeoutMs}ms (fail-closed)`,
      });
    }, timeoutMs);

    pendingGateChecks.set(reqId, (decision) => {
      clearTimeout(timer);
      resolve({ ...decision, timedOut: false });
    });

    const payload = {
      type: 'gate_check',
      id: reqId,
      tabId: String(tabId),
      pageUrl: pageUrl || '',
      targetUrl,
      isForm: Boolean(isForm),
      isPopup: Boolean(isPopup),
      isSubframe: Boolean(isSubframe),
      isOpenerNav: Boolean(isOpenerNav),
    };
    if (typeof postData === 'string' && postData.length > 0) {
      payload.postData = postData.slice(0, 8192);
    }
    const sent = sendToDaemon(payload);
    if (!sent) {
      clearTimeout(timer);
      pendingGateChecks.delete(reqId);
      resolve({
        allowed: false,
        timedOut: false,
        reason: 'E4_CORE_DISCONNECTED: Bridge Core unavailable (fail-closed)',
      });
    }
  });
}

async function askCoreNavigationGate(req) {
  if (!req?.targetUrl || req.targetUrl === 'about:blank' || req.targetUrl === 'about:srcdoc') {
    return { allowed: true, reason: '' };
  }
  const first = await askCoreNavigationGateOnce(req, 1500);
  if (!first.timedOut || !state.connected) {
    return { allowed: first.allowed, reason: first.reason };
  }
  // G79: One safe retry of the read-only gate check while Fetch.requestPaused holds the request
  const second = await askCoreNavigationGateOnce(req, 1500);
  return { allowed: second.allowed, reason: second.reason };
}

async function resolveChildSessionMeta(tabId, sessionId) {
  const cached = childSessions.get(sessionId);
  if (cached) return cached;
  try {
    const res = await chrome.debugger.sendCommand(
      { tabId, sessionId },
      'Target.getTargetInfo',
      {}
    );
    const info = res?.targetInfo || {};
    const meta = {
      type: String(info.type || 'unknown').toLowerCase(),
      targetId: String(info.targetId || ''),
      parentTabId: tabId,
    };
    childSessions.set(sessionId, meta);
    return meta;
  } catch {
    return { type: 'unknown', targetId: '', parentTabId: tabId };
  }
}

async function isMainSessionSubframe(tabId, frameId, prov) {
  if (!frameId) return false;
  if (prov?.mainFrameId && frameId === prov.mainFrameId) return false;
  try {
    const tree = await chrome.debugger.sendCommand({ tabId }, 'Page.getFrameTree', {});
    const mainId = tree?.frameTree?.frame?.id || null;
    if (mainId) {
      if (prov) prov.mainFrameId = mainId;
      return frameId !== mainId;
    }
  } catch {}
  return false;
}

// R11 + R13 + E1/E2/E3/E4 + G100 CDP navigation, subframe, & popup interception:
// - Gate stays armed for the ENTIRE tab lease (paused ONLY during explicit human Take Over, E2!)
// - Every decision is delegated to Rust Core over WS (E4/G79)
// - Popup rules (`Target.closeTarget` / `isPopup: true`) apply STRICTLY to `targetInfo.type === 'page'`!
//   Embedded `iframe` and worker targets are NEVER closed; subframe requests are blocked ONLY if
//   they carry a Vault secret, copied cross-origin text, or target the local IDE (leaving the host tab open!).
chrome.debugger.onEvent?.addListener(async (source, method, params) => {
  const tabId = source?.tabId;
  if (typeof tabId !== 'number') return;
  const sessionTarget = source?.sessionId ? { tabId, sessionId: source.sessionId } : { tabId };

  if (method === 'Target.detachedFromTarget') {
    if (params?.sessionId) childSessions.delete(params.sessionId);
    return;
  }

  if (method === 'Page.frameNavigated' && !source?.sessionId) {
    if (params?.frame && !params.frame.parentId && params.frame.id) {
      const prov = getOrInitTabProv(tabId);
      prov.mainFrameId = params.frame.id;
      const nextOrigin = extractOriginSafe(params.frame.url);
      if (nextOrigin && prov.origin && nextOrigin !== prov.origin) {
        vaultFilledSecretsByTab.delete(tabId);
        prov.origin = nextOrigin;
      }
    }
    return;
  }

  if (method === 'Page.windowOpen' && params) {
    // G104 + R13: Chrome emits `Page.windowOpen` on the opener tab whenever `window.open(...)`
    // fires (before or even when Chrome's own popup blocker intervenes!). Gate via Core, record
    // `lastBlockedPopup`, and log `popup_provenance_denied` so the agent and audit log always know!
    const popupUrl = String(params.url || '').trim();
    const prov = tabProvenance.get(tabId);
    const gateActive = Boolean(prov?.leased || state.attachedTabs.has(tabId)) && !prov?.humanTakeover;
    if (gateActive && popupUrl && popupUrl !== 'about:blank') {
      let releaseWinOpen = null;
      let winOpenToken = null;
      if (prov?.inFlightGates) {
        winOpenToken = new Promise((resolve) => {
          releaseWinOpen = resolve;
        });
        prov.inFlightGates.add(winOpenToken);
      }
      try {
        const decision = await askCoreNavigationGate({
          tabId,
          pageUrl: prov?.origin || '',
          targetUrl: popupUrl,
          isForm: false,
          isPopup: true,
          isSubframe: false,
          isOpenerNav: false,
        });
        if (!decision.allowed) {
          const reason =
            decision.reason || `R13 blocked unprovenanced window.open popup to ${popupUrl}`;
          if (prov) {
            prov.lastBlockedPopup = { url: popupUrl, reason, at: Date.now() };
          }
          sendToDaemon({
            type: 'security_event',
            eventType: 'popup_provenance_denied',
            tabId: String(tabId),
            url: popupUrl,
            reason,
          });
        } else if (params.userGesture === false) {
          // G104: Chrome's built-in popup blocker drops un-gestured window.open even when
          // Core provenance would allow it — report and log clearly so the agent isn't left blind!
          const reason = `Chrome popup blocker prevented un-gestured window.open to ${popupUrl}`;
          if (prov) {
            prov.lastBlockedPopup = { url: popupUrl, reason, at: Date.now() };
          }
          sendToDaemon({
            type: 'security_event',
            eventType: 'popup_blocked_by_browser',
            tabId: String(tabId),
            url: popupUrl,
            reason,
          });
        }
      } finally {
        if (winOpenToken) prov?.inFlightGates?.delete(winOpenToken);
        if (releaseWinOpen) releaseWinOpen();
      }
    }
    return;
  }

  if (method === 'Fetch.requestPaused' && params?.requestId) {
    const reqUrl = params.request?.url || '';
    const reqMethod = (params.request?.method || 'GET').toUpperCase();
    const postData =
      typeof params.request?.postData === 'string' ? params.request.postData.slice(0, 8192) : undefined;
    const isResponseStage =
      typeof params.responseStatusCode === 'number' ||
      typeof params.responseErrorReason === 'string';
    const prov = tabProvenance.get(tabId);

    // Fast-path non-redirect responses (200/204/404/etc.) at Response stage with zero extra latency
    let effectiveTargetUrl = reqUrl;
    if (isResponseStage) {
      let redirectTarget = null;
      if (
        typeof params.responseStatusCode === 'number' &&
        params.responseStatusCode >= 300 &&
        params.responseStatusCode < 400 &&
        Array.isArray(params.responseHeaders)
      ) {
        const locHeader = params.responseHeaders.find(
          (h) => String(h?.name || '').toLowerCase() === 'location'
        );
        const rawLoc = String(locHeader?.value || '').trim();
        if (rawLoc) {
          try {
            redirectTarget = new URL(rawLoc, reqUrl).href;
          } catch {
            redirectTarget = rawLoc;
          }
        }
      }
      if (!redirectTarget) {
        try {
          await chrome.debugger.sendCommand(sessionTarget, 'Fetch.continueResponse', {
            requestId: params.requestId,
          });
        } catch {}
        return;
      }
      effectiveTargetUrl = redirectTarget;
    }

    // G76 + G100 + G104: Register an in-flight gate token SYNCHRONOUSLY before any `await`,
    // and release it ONLY AFTER `prov.lastBlockedNav` / `prov.lastBlockedPopup` is recorded.
    let releaseInFlightGate = null;
    let inFlightToken = null;
    const childMetaHint = source?.sessionId ? childSessions.get(source.sessionId) : null;
    const trackInFlight = Boolean(
      prov?.inFlightGates && (!source?.sessionId || !childMetaHint || childMetaHint.type === 'page')
    );
    if (trackInFlight) {
      inFlightToken = new Promise((resolve) => {
        releaseInFlightGate = resolve;
      });
      prov.inFlightGates.add(inFlightToken);
    }
    const clearInFlightGate = () => {
      if (inFlightToken) {
        prov?.inFlightGates?.delete(inFlightToken);
        inFlightToken = null;
      }
      if (releaseInFlightGate) {
        releaseInFlightGate();
        releaseInFlightGate = null;
      }
    };

    try {
      let isPopup = Boolean(prov?.popupOpenerTabId);
      let isSubframe = false;
      let popupTargetId = '';
      if (source?.sessionId) {
        const meta = await resolveChildSessionMeta(tabId, source.sessionId);
        isPopup = isPopup || meta.type === 'page';
        popupTargetId = meta.targetId || '';
        isSubframe = !isPopup;
        if (isSubframe) {
          clearInFlightGate();
        }
      } else {
        isSubframe = await isMainSessionSubframe(tabId, params.frameId, prov);
        if (isSubframe) {
          clearInFlightGate();
        }
      }

      // E2: Gate is active for the entire leased tab (paused only when human explicitly took over)
      const gateActive = Boolean(prov?.leased || state.attachedTabs.has(tabId)) && !prov?.humanTakeover;
      let decision = { allowed: true, reason: '' };
      if (gateActive) {
        let pageUrl = prov?.origin || '';
        try {
          const tab = await chrome.tabs.get(tabId);
          if (tab?.url) pageUrl = tab.url;
        } catch {}
        decision = await askCoreNavigationGate({
          tabId,
          pageUrl: isResponseStage ? reqUrl : pageUrl,
          targetUrl: effectiveTargetUrl,
          isForm: !isResponseStage && reqMethod === 'POST',
          isPopup,
          isSubframe,
          isOpenerNav: false,
          postData: isResponseStage ? undefined : postData,
        });
      }
      try {
        if (!decision.allowed) {
          const reason =
            decision.reason ||
            (isSubframe
              ? `G100 blocked subframe exfiltration request to ${effectiveTargetUrl}`
              : isPopup
                ? `R13 blocked unprovenanced popup navigation to ${effectiveTargetUrl}`
                : `R11 blocked unprovenanced navigation to ${effectiveTargetUrl}`);
          if (isPopup && prov) {
            prov.lastBlockedPopup = { url: effectiveTargetUrl, reason, at: Date.now() };
            if (typeof prov.popupOpenerTabId === 'number') {
              const openerP = tabProvenance.get(prov.popupOpenerTabId);
              if (openerP) {
                openerP.lastBlockedPopup = { url: effectiveTargetUrl, reason, at: Date.now() };
              }
            }
          } else if (!isSubframe && prov) {
            prov.lastBlockedNav = { url: effectiveTargetUrl, reason, at: Date.now() };
          }
          // G76 + G105: Use 'Aborted' (net::ERR_ABORTED) so Chrome cancels the blocked request/redirect
          // BEFORE sending a single byte to the target AND keeps the host tab open on its existing page!
          await chrome.debugger.sendCommand(sessionTarget, 'Fetch.failRequest', {
            requestId: params.requestId,
            errorReason: 'Aborted',
          });
          // G105 + R-IDE-2: If a top-level redirect/navigation to a privileged Core/Relay/IDE origin
          // was aborted before any safe page committed, reset the tab cleanly to `about:blank`.
          if (
            !isSubframe &&
            !isPopup &&
            (reason.includes('CONTROL_ORIGIN_FORBIDDEN') || reason.includes('IDE_ORIGIN_FORBIDDEN'))
          ) {
            try {
              const curTab = await chrome.tabs.get(tabId);
              const curUrl = String(curTab?.url || '');
              if (
                !curUrl ||
                curUrl === 'about:blank' ||
                curUrl.startsWith(effectiveTargetUrl.split('?')[0]) ||
                curUrl.startsWith(reqUrl.split('?')[0])
              ) {
                await chrome.tabs.update(tabId, { url: 'about:blank' }).catch(() => {});
              }
            } catch {}
          }
          // G104: Also close blocked delayed popup targets (`about:blank` -> `w.location = exfil`)
          if (isPopup) {
            if (popupTargetId && popupTargetId !== prov?.mainFrameId) {
              try {
                await chrome.debugger.sendCommand({ tabId }, 'Target.closeTarget', {
                  targetId: popupTargetId,
                });
              } catch {}
            } else if (typeof prov?.popupOpenerTabId === 'number') {
              await chrome.tabs.remove(tabId).catch(() => {});
            }
          }
          sendToDaemon({
            type: 'security_event',
            eventType: isSubframe
              ? 'subframe_exfil_denied'
              : isPopup
                ? 'popup_provenance_denied'
                : 'click_nav_provenance_denied',
            tabId: String(tabId),
            url: effectiveTargetUrl,
            reason,
          });
          if (!isSubframe && !isPopup) {
            // TK-1: Record blocked top-level navigation for the Side Panel (never inject an in-page takeover button!)
            const agentBusy = Boolean(prov && prov.agentInFlightUntil > Date.now());
            if (!agentBusy) {
              void noteBlockedNavigation(tabId, effectiveTargetUrl);
              chrome.runtime
                .sendMessage({
                  type: 'uab:human_nav_blocked',
                  tabId: String(tabId),
                })
                .catch(() => {});
            }
          }
        } else {
          await chrome.debugger.sendCommand(
            sessionTarget,
            isResponseStage ? 'Fetch.continueResponse' : 'Fetch.continueRequest',
            {
              requestId: params.requestId,
            }
          );
        }
      } catch {
        // Tab or child session may have closed
      }
    } finally {
      clearInFlightGate();
    }
    return;
  }

  if (method === 'Target.attachedToTarget' && params?.targetInfo) {
    const info = params.targetInfo;
    const targetType = String(info.type || '').toLowerCase();
    const childSessionId = params.sessionId;
    if (childSessionId) {
      childSessions.set(childSessionId, {
        type: targetType,
        targetId: String(info.targetId || ''),
        parentTabId: tabId,
      });
    }

    // G100: NEVER apply popup rules or call Target.closeTarget on `iframe`, `worker`,
    // `service_worker`, `shared_worker`, or any non-`page` target! Calling Target.closeTarget
    // on an OOPIF iframe kills the host tab's WebContents.
    if (targetType !== 'page') {
      if (childSessionId) {
        const childTarget = { tabId, sessionId: childSessionId };
        try {
          if (targetType === 'iframe') {
            // Enable Document Fetch on OOPIF iframes (for vault-secret/copied-text exfil checks)
            // and nested Target.setAutoAttach (so real `page` popups opened from inside iframes
            // are still caught!), then ALWAYS resume the iframe so it never hangs.
            await chrome.debugger.sendCommand(childTarget, 'Fetch.enable', {
              patterns: [
                { resourceType: 'Document', requestStage: 'Request' },
                { resourceType: 'Document', requestStage: 'Response' },
              ],
            });
            await chrome.debugger.sendCommand(childTarget, 'Target.setAutoAttach', {
              autoAttach: true,
              waitForDebuggerOnStart: true,
              flatten: true,
            });
          }
        } catch {
          // Sandboxed/opaque iframes may reject Fetch/Target domains; still resume below.
        } finally {
          try {
            await chrome.debugger.sendCommand(childTarget, 'Runtime.runIfWaitingForDebugger', {});
          } catch {}
        }
      }
      return;
    }

    // Genuine `page` target (popup opened via window.open / target="_blank")
    const popupUrl = info.url || '';
    const prov = tabProvenance.get(tabId);
    // G104: Register synchronous in-flight popup gate so clickInTab waits for Core's decision
    // and surfaces `popupBlocked: true` + URL to the agent!
    let releasePopupGate = null;
    let popupGateToken = null;
    if (prov?.inFlightGates) {
      popupGateToken = new Promise((resolve) => {
        releasePopupGate = resolve;
      });
      prov.inFlightGates.add(popupGateToken);
    }
    try {
      const gateActive = Boolean(prov?.leased || state.attachedTabs.has(tabId)) && !prov?.humanTakeover;
      let decision = { allowed: true, reason: '' };
      if (gateActive && popupUrl && popupUrl !== 'about:blank') {
        decision = await askCoreNavigationGate({
          tabId,
          pageUrl: prov?.origin || '',
          targetUrl: popupUrl,
          isForm: false,
          isPopup: true,
          isSubframe: false,
          isOpenerNav: false,
        });
      }
      try {
        if (!decision.allowed && info.targetId && info.targetId !== prov?.mainFrameId) {
          const reason =
            decision.reason || `R13 blocked and closed unprovenanced popup target ${popupUrl}`;
          if (prov) {
            prov.lastBlockedPopup = { url: popupUrl, reason, at: Date.now() };
          }
          try {
            await chrome.debugger.sendCommand({ tabId }, 'Target.closeTarget', {
              targetId: info.targetId,
            });
          } catch {
            await chrome.debugger.sendCommand(sessionTarget, 'Target.closeTarget', {
              targetId: info.targetId,
            });
          }
          sendToDaemon({
            type: 'security_event',
            eventType: 'popup_provenance_denied',
            tabId: String(tabId),
            url: popupUrl,
            reason,
          });
        } else if (childSessionId) {
          // E1: Arm Fetch.enable (Document) + nested Target.setAutoAttach on the popup's child session
          // BEFORE resuming it so `about:blank` -> delayed `w.location = exfil` (R13a) is ALWAYS caught!
          const childTarget = { tabId, sessionId: childSessionId };
          try {
            await chrome.debugger.sendCommand(childTarget, 'Fetch.enable', {
              patterns: [
                { resourceType: 'Document', requestStage: 'Request' },
                { resourceType: 'Document', requestStage: 'Response' },
              ],
            });
            await chrome.debugger.sendCommand(childTarget, 'Target.setAutoAttach', {
              autoAttach: true,
              waitForDebuggerOnStart: true,
              flatten: true,
            });
          } catch {}
          await chrome.debugger.sendCommand(childTarget, 'Runtime.runIfWaitingForDebugger', {});
        }
      } catch {
        // Non-fatal if popup already closed
      }
    } finally {
      if (popupGateToken) prov?.inFlightGates?.delete(popupGateToken);
      if (releasePopupGate) releasePopupGate();
    }
  }
});

// G66: Reconcile debugger attachments on SW wake-up so Chrome restarting an idle/evicted
// MV3 service worker never leaves `state.attachedTabs` desynced from Chrome's debugger state.
async function syncAttachedTargetsFromChrome() {
  if (!chrome.debugger?.getTargets) return;
  try {
    const targets = await chrome.debugger.getTargets();
    for (const t of targets || []) {
      if (t?.attached && typeof t.tabId === 'number') {
        try {
          await chrome.debugger.sendCommand({ tabId: t.tabId }, 'Runtime.evaluate', {
            expression: '1',
            returnByValue: true,
          });
          state.attachedTabs.add(t.tabId);
        } catch {
          // Attached to a different client (e.g. external DevTools), not our extension
        }
      }
    }
  } catch {
    // Non-fatal
  }
}

async function armDebuggerGates(target) {
  // S2 spec §A3 + G100: Record mainFrameId first, then enable Document Fetch interception (R11)
  // and auto-attach paused child targets (R13 popups; G100 iframes/workers stay open).
  try {
    await chrome.debugger.sendCommand(target, 'Page.enable', {});
    try {
      const tree = await chrome.debugger.sendCommand(target, 'Page.getFrameTree', {});
      const mainId = tree?.frameTree?.frame?.id || null;
      if (mainId && typeof target?.tabId === 'number') {
        getOrInitTabProv(target.tabId).mainFrameId = mainId;
      }
    } catch {}
    await chrome.debugger.sendCommand(target, 'Fetch.enable', {
      patterns: [
        { resourceType: 'Document', requestStage: 'Request' },
        { resourceType: 'Document', requestStage: 'Response' },
      ],
    });
    await chrome.debugger.sendCommand(target, 'Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });
  } catch {
    // Some internal pages disallow Fetch/Target domains; keep debugger attached
  }
}

async function ensureAttached(tabId) {
  const target = { tabId };
  if (state.attachedTabs.has(tabId)) return;
  try {
    await chrome.debugger.attach(target, CDP_VERSION);
  } catch (err) {
    const msg = String(err?.message || err);
    if (/already attached/i.test(msg)) {
      // G66: Case-insensitive recovery when Chrome reports "Another debugger is already attached"
      // (commonly after MV3 SW eviction/restart while our own extension session stayed attached).
      let reusable = false;
      try {
        await chrome.debugger.sendCommand(target, 'Runtime.evaluate', {
          expression: '1',
          returnByValue: true,
        });
        reusable = true;
      } catch {
        // Stale session or transient lock: try a clean detach + re-attach once.
        try {
          await chrome.debugger.detach(target);
        } catch {}
        await new Promise((r) => setTimeout(r, 80));
        await chrome.debugger.attach(target, CDP_VERSION);
        reusable = true;
      }
      if (!reusable) throw err;
    } else {
      throw err;
    }
  }
  state.attachedTabs.add(tabId);
  await armDebuggerGates(target);
  publishExtensionStatus();
}

async function detachTab(tabId) {
  clearChildSessionsForTab(tabId);
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Already detached
  }
  state.attachedTabs.delete(tabId);
}

async function detachAll(reason = '') {
  const ids = Array.from(state.attachedTabs);
  vaultFilledSecretsByTab.clear();
  await Promise.all(ids.map((tabId) => detachTab(tabId)));
  publishExtensionStatus();
  return { count: ids.length, reason };
}

async function sendCdp(tabId, method, params = {}) {
  await ensureAttached(tabId);
  try {
    return await chrome.debugger.sendCommand({ tabId }, method, params);
  } catch (err) {
    const msg = String(err?.message || err);
    if (/not attached|detached/i.test(msg)) {
      // G66: Recover transparently if Chrome dropped the debugger session between calls
      state.attachedTabs.delete(tabId);
      await ensureAttached(tabId);
      return await chrome.debugger.sendCommand({ tabId }, method, params);
    }
    throw err;
  }
}

async function evalInTab(tabId, expression) {
  const res = await sendCdp(tabId, 'Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (res?.exceptionDetails) {
    throw new Error(
      res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'JavaScript evaluation exception'
    );
  }
  return res?.result?.value ?? null;
}

// G46 (H-19): Run ALL snapshots (1st, 2nd+, refStart > 0, preserveRefs), pre-action checks,
// and DOM actions inside a clean CDP isolated execution world so hostile page scripts cannot
// override window.getComputedStyle, getBoundingClientRect, or prototypes to tamper with R1/actions!
async function evalInIsolatedWorld(tabId, expression, opts = null) {
  const tree = await sendCdp(tabId, 'Page.getFrameTree', {});
  const frameId = tree?.frameTree?.frame?.id;
  if (!frameId) {
    throw new Error('ISOLATED_WORLD_UNAVAILABLE: could not resolve main frameId');
  }
  const world = await sendCdp(tabId, 'Page.createIsolatedWorld', {
    frameId,
    worldName: 'uab_bridge_isolated',
  });
  const contextId = world?.executionContextId;
  if (!contextId) {
    throw new Error('ISOLATED_WORLD_UNAVAILABLE: createIsolatedWorld returned no contextId');
  }
  const evalParams = {
    expression,
    contextId,
    returnByValue: true,
    awaitPromise: true,
  };
  if (opts?.userGesture) {
    evalParams.userGesture = true;
  }
  const res = await sendCdp(tabId, 'Runtime.evaluate', evalParams);
  if (res?.exceptionDetails) {
    throw new Error(
      res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'JavaScript evaluation exception'
    );
  }
  return res?.result?.value ?? null;
}

function compactAxTree(nodes, maxNodes = 160) {
  if (!Array.isArray(nodes)) return [];
  const skipRoles = new Set(['none', 'generic', 'InlineTextBox', 'StaticText', 'LineBreak']);
  const out = [];
  for (const node of nodes) {
    if (out.length >= maxNodes) break;
    if (node.ignored) continue;
    const role = node.role?.value || '';
    const name = String(node.name?.value || '').trim().replace(/\s+/g, ' ').slice(0, 100);
    const val = node.value?.value;
    if (skipRoles.has(role) && !name) continue;
    if (!name && role !== 'RootWebArea' && role !== 'main' && role !== 'navigation') continue;
    const entry = { role };
    if (name) entry.name = name;
    if (val !== undefined && val !== null && val !== '') {
      entry.value = String(val).slice(0, 80);
    }
    out.push(entry);
  }
  return out;
}

let cachedSnapshotScript = null;

async function snapshotTab(tabId, opts = null) {
  const refStart = opts && typeof opts.refStart === 'number' && opts.refStart > 0 ? Math.floor(opts.refStart) : 0;
  const preserveRefs = Boolean(opts && opts.preserveRefs);
  const textOffset = opts && typeof opts.textOffset === 'number' && opts.textOffset > 0 ? Math.floor(opts.textOffset) : undefined;
  const textLimit = opts && typeof opts.textLimit === 'number' && opts.textLimit > 0 ? Math.floor(opts.textLimit) : undefined;
  const elementOffset = opts && typeof opts.elementOffset === 'number' && opts.elementOffset > 0 ? Math.floor(opts.elementOffset) : undefined;
  const elementLimit = opts && typeof opts.elementLimit === 'number' && opts.elementLimit > 0 ? Math.floor(opts.elementLimit) : undefined;
  const includeAxTree = Boolean(opts && opts.includeAxTree);
  const hasCustomOpts =
    preserveRefs ||
    refStart > 0 ||
    textOffset !== undefined ||
    textLimit !== undefined ||
    elementOffset !== undefined ||
    elementLimit !== undefined;
  let domSnap = null;
  if (!hasCustomOpts && chrome.scripting?.executeScript) {
    // Inject standalone R1+R12 hardened snapshot-dom.js in Chrome's ISOLATED extension world
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId },
        world: 'ISOLATED',
        files: ['snapshot-dom.js'],
      });
      domSnap = results?.[0]?.result ?? null;
    } catch {
      // Fall back to CDP isolated world below (NEVER page main world!)
    }
  }
  if (!domSnap) {
    const src = (await loadSnapshotScript()).trim().replace(/;+\s*$/, '');
    const snapOpts = { refStart, preserveRefs };
    if (textOffset !== undefined) snapOpts.textOffset = textOffset;
    if (textLimit !== undefined) snapOpts.textLimit = textLimit;
    if (elementOffset !== undefined) snapOpts.elementOffset = elementOffset;
    if (elementLimit !== undefined) snapOpts.elementLimit = elementLimit;
    const expr = hasCustomOpts
      ? `(() => { const __BRIDGE_SNAPSHOT_OPTS__ = ${JSON.stringify(snapOpts)}; return (\n${src}\n); })()`
      : src;
    domSnap = await evalInIsolatedWorld(tabId, expr);
  }

  // G98: Only capture the CDP Accessibility tree when explicitly requested (`includeAxTree: true`, i.e.
  // `verbose: true`), eliminating wasted IPC + ~20 KB of duplicate AX nodes on default snapshots!
  let axTree = [];
  if (!preserveRefs && includeAxTree) {
    const visibleLower = String(domSnap?.textPreview || '').toLowerCase();
    const titleLower = String(domSnap?.title || '').toLowerCase();
    try {
      const axRes = await sendCdp(tabId, 'Accessibility.getFullAXTree', { depth: 8 });
      axTree = compactAxTree(axRes?.nodes || [], 160).filter((node) => {
        if (!node.name) return true;
        if (node.role === 'RootWebArea') return true;
        const nLower = node.name.toLowerCase();
        return visibleLower.includes(nLower) || titleLower.includes(nLower);
      });
    } catch {
      // Non-fatal on restricted pages
    }
  }

  // Update local R11/R13 provenance table from snapshot (exact observed URLs only, armed for full lease)
  if (domSnap?.url) {
    const prev = getOrInitTabProv(tabId);
    prev.leased = true;
    prev.origin = extractOriginSafe(domSnap.url);
    const selfNorm = normalizeUrlSafe(domSnap.url);
    if (selfNorm) prev.links.add(selfNorm);
    for (const l of domSnap.links || []) {
      const n = normalizeUrlSafe(l);
      if (n) prev.links.add(n);
    }
  }
  // G98 + G100: Always ensure chrome.debugger (Fetch + Target.setAutoAttach gates) is attached
  // even when default compact snapshots use chrome.scripting without Accessibility.getFullAXTree!
  try {
    await ensureAttached(tabId);
  } catch {
    // Non-fatal on restricted chrome:// pages
  }

  return {
    tabId: String(tabId),
    ...(domSnap || {}),
    ...(includeAxTree ? { axNodeCount: axTree.length, axTree } : {}),
  };
}

async function loadSnapshotScript() {
  if (!cachedSnapshotScript) {
    const resp = await fetch(chrome.runtime.getURL('snapshot-dom.js'));
    cachedSnapshotScript = await resp.text();
  }
  return cachedSnapshotScript;
}

// G33-G36 + G46: Execute click/type/select inside a clean CDP ISOLATED world using the EXACT
// same snapshot-dom.js label, visibility, unique-ref, and context functions (zero main-world tamper).
async function runVerifiedDomAction(tabId, action) {
  const src = (await loadSnapshotScript()).trim().replace(/;+\s*$/, '');
  // Wrap in `return (\n...\n);` so leading `//` comments in snapshot-dom.js never trigger JS ASI after `return`!
  const expr = `(() => { const __BRIDGE_ACTION__ = ${JSON.stringify(action)}; return (\n${src}\n); })()`;
  // Keep userGesture=false so Chrome's popup blocker stops window.open BEFORE any bytes leave
  // Chrome, while CDP `Page.windowOpen` still fires and reports the exact URL to Core (G104)!
  return await evalInIsolatedWorld(tabId, expr);
}

async function clickInTab(
  tabId,
  target,
  expectedLabel = null,
  expectedContext = null,
  expectedPayloadHash = null
) {
  // E2: Mark tab leased for full duration (gate stays armed until human Take Over)
  const prov = getOrInitTabProv(tabId);
  prov.leased = true;
  prov.lastBlockedNav = null;
  prov.lastBlockedPopup = null;
  const startedAt = Date.now();
  const res = await runVerifiedDomAction(tabId, {
    op: 'click',
    target: String(target ?? ''),
    expectedLabel: expectedLabel || null,
    expectedContext: expectedContext || null,
    expectedPayloadHash: expectedPayloadHash || null,
  });
  if (res && res.clicked) {
    const blocked = await waitForBlockedNavigationOrPopup(tabId, startedAt, 220);
    if (blocked.nav) {
      return {
        clicked: false,
        blocked: true,
        code: 'NAVIGATION_BLOCKED',
        blockedUrl: blocked.nav.url,
        error: `NAVIGATION_BLOCKED: ${blocked.nav.reason}`,
      };
    }
    if (blocked.popup) {
      return {
        ...res,
        popupBlocked: true,
        blockedPopupUrl: blocked.popup.url,
        popupBlockReason: blocked.popup.reason,
      };
    }
  }
  return res;
}

async function typeInTab(
  tabId,
  target,
  text,
  pressEnter,
  expectedOrigin = null,
  expectedLabel = null,
  expectedContext = null,
  allowSelectorForVault = false,
  expectedSubmitLabel = null,
  expectedSubmitContext = null,
  requirePasswordField = false
) {
  const prov = getOrInitTabProv(tabId);
  prov.leased = true;
  prov.lastBlockedNav = null;
  const startedAt = Date.now();
  const res = await runVerifiedDomAction(tabId, {
    op: 'type',
    target: String(target ?? ''),
    text: String(text ?? ''),
    pressEnter: Boolean(pressEnter),
    expectedOrigin: expectedOrigin || null,
    expectedLabel: expectedLabel || null,
    expectedContext: expectedContext || null,
    allowSelectorForVault: Boolean(allowSelectorForVault),
    expectedSubmitLabel: expectedSubmitLabel || null,
    expectedSubmitContext: expectedSubmitContext || null,
    requirePasswordField: Boolean(requirePasswordField),
  });
  if (expectedOrigin && res && res.typed) {
    recordVaultFilledSecret(tabId, text);
  }
  if (pressEnter && res && res.typed) {
    const blocked = await waitForBlockedNavigation(tabId, startedAt, 180);
    if (blocked) {
      return {
        typed: false,
        blocked: true,
        code: 'NAVIGATION_BLOCKED',
        blockedUrl: blocked.url,
        error: `NAVIGATION_BLOCKED: ${blocked.reason}`,
      };
    }
  }
  return res;
}

async function scrollTab(tabId, deltaY) {
  return await evalInIsolatedWorld(
    tabId,
    `(() => {
      window.scrollBy(0, ${Math.trunc(deltaY)});
      return { scrollY: Math.round(window.scrollY), maxScrollY: document.documentElement.scrollHeight };
    })()`
  );
}

const SAFE_READ_ATTRS = new Set([
  'href', 'src', 'alt', 'title', 'type', 'name', 'placeholder', 'role',
  'aria-expanded', 'aria-checked', 'aria-selected', 'aria-disabled',
  'disabled', 'checked', 'readonly', 'required', 'min', 'max', 'step',
  'id', 'class',
]);

async function getAttributeInTab(tabId, target, attribute) {
  const attrNorm = String(attribute ?? '').trim().toLowerCase();
  if (!SAFE_READ_ATTRS.has(attrNorm)) {
    throw new Error(`ATTRIBUTE_NOT_ALLOWED: "${attrNorm}"`);
  }
  // GA-1 + H-7 + G96: Reuse verified DOM action (traverses open ShadowRoots & same-origin iframes)
  return await runVerifiedDomAction(tabId, {
    op: 'getAttribute',
    target: String(target ?? ''),
    attribute: attrNorm,
  });
}

async function selectOptionInTab(tabId, target, value, expectedLabel = null, expectedContext = null) {
  const prov = getOrInitTabProv(tabId);
  prov.leased = true;
  return await runVerifiedDomAction(tabId, {
    op: 'select',
    target: String(target ?? ''),
    value: String(value ?? ''),
    expectedLabel: expectedLabel || null,
    expectedContext: expectedContext || null,
  });
}

// G118: Temporarily cover every `<input type="password">` AND every element currently holding
// a Blind Vault-filled secret (including after "Show password" flips `type="text"`, React remounts,
// Shadow DOM, or same-origin iframes) with an opaque solid mask during `Page.captureScreenshot`.
async function maskVaultSecretsForScreenshot(tabId, secrets, fullPage) {
  const expr = `(async (secrets, fullPage) => {
    const clean = Array.isArray(secrets) ? secrets.filter((s) => typeof s === 'string' && s.length >= 2) : [];
    const masked = [];
    const seenEls = new Set();
    const containsSecret = (val) => {
      if (!clean.length || !val) return false;
      const s = String(val);
      for (const sec of clean) {
        if (s.includes(sec)) return true;
      }
      return false;
    };
    const visitRoot = (root, frameOffsetX, frameOffsetY) => {
      if (!root) return;
      const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
      for (const el of all) {
        if (el.shadowRoot) visitRoot(el.shadowRoot, frameOffsetX, frameOffsetY);
        if (el.tagName === 'IFRAME') {
          try {
            const doc = el.contentDocument;
            if (doc && doc.body) {
              const ir = el.getBoundingClientRect();
              visitRoot(doc, frameOffsetX + ir.left, frameOffsetY + ir.top);
            }
          } catch {}
        }
        const tag = el.tagName;
        const isPw = tag === 'INPUT' && String(el.getAttribute('type') || el.type || '').toLowerCase() === 'password';
        const isVaultEl = globalThis.__uabVaultEls instanceof Set && globalThis.__uabVaultEls.has(el);
        let hasSec = false;
        if (!isPw && !isVaultEl && clean.length) {
          if (tag === 'INPUT' || tag === 'TEXTAREA') {
            hasSec = containsSecret(el.value);
          } else if (el.isContentEditable) {
            hasSec = containsSecret(el.textContent);
          } else if (el.children.length === 0) {
            hasSec = containsSecret(el.textContent);
          }
        }
        if ((isPw || isVaultEl || hasSec) && !seenEls.has(el)) {
          seenEls.add(el);
          const rect = el.getBoundingClientRect();
          if (rect.width >= 1 && rect.height >= 1) {
            masked.push({
              el,
              left: rect.left + frameOffsetX,
              top: rect.top + frameOffsetY,
              width: rect.width,
              height: rect.height,
            });
          }
        }
      }
    };
    visitRoot(document, 0, 0);
    if (!masked.length) return 0;
    const prevStyles = [];
    const overlayHost = document.createElement('div');
    overlayHost.setAttribute('data-uab-shot-mask', '1');
    overlayHost.style.cssText =
      'position:' + (fullPage ? 'absolute' : 'fixed') +
      ';left:0;top:0;width:0;height:0;overflow:visible;pointer-events:none;z-index:2147483647;';
    const sx = fullPage ? window.scrollX : 0;
    const sy = fullPage ? window.scrollY : 0;
    for (const item of masked) {
      prevStyles.push({
        el: item.el,
        color: item.el.style.getPropertyValue('color'),
        colorPrio: item.el.style.getPropertyPriority('color'),
        fill: item.el.style.getPropertyValue('-webkit-text-fill-color'),
        fillPrio: item.el.style.getPropertyPriority('-webkit-text-fill-color'),
        caret: item.el.style.getPropertyValue('caret-color'),
        caretPrio: item.el.style.getPropertyPriority('caret-color'),
      });
      item.el.style.setProperty('color', 'transparent', 'important');
      item.el.style.setProperty('-webkit-text-fill-color', 'transparent', 'important');
      item.el.style.setProperty('caret-color', 'transparent', 'important');
      const box = document.createElement('div');
      box.setAttribute('data-uab-shot-mask-box', '1');
      box.textContent = '[REDACTED]';
      box.style.cssText =
        'position:absolute;' +
        'left:' + Math.floor(item.left + sx - 2) + 'px;' +
        'top:' + Math.floor(item.top + sy - 2) + 'px;' +
        'width:' + Math.ceil(item.width + 4) + 'px;' +
        'height:' + Math.ceil(item.height + 4) + 'px;' +
        'background:#18181b;color:#a1a1aa;font:600 11px/1 system-ui,sans-serif;' +
        'display:flex;align-items:center;justify-content:center;border-radius:4px;' +
        'box-sizing:border-box;pointer-events:none;z-index:2147483647;';
      overlayHost.appendChild(box);
    }
    (document.documentElement || document.body).appendChild(overlayHost);
    globalThis.__uabShotMaskCleanup = () => {
      try { overlayHost.remove(); } catch {}
      for (const p of prevStyles) {
        try {
          if (p.color) p.el.style.setProperty('color', p.color, p.colorPrio);
          else p.el.style.removeProperty('color');
          if (p.fill) p.el.style.setProperty('-webkit-text-fill-color', p.fill, p.fillPrio);
          else p.el.style.removeProperty('-webkit-text-fill-color');
          if (p.caret) p.el.style.setProperty('caret-color', p.caret, p.caretPrio);
          else p.el.style.removeProperty('caret-color');
        } catch {}
      }
      globalThis.__uabShotMaskCleanup = null;
    };
    return await new Promise((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve(masked.length)));
    });
  })(${JSON.stringify(secrets)}, ${JSON.stringify(Boolean(fullPage))})`;
  try {
    return await evalInIsolatedWorld(tabId, expr);
  } catch (err) {
    if (Array.isArray(secrets) && secrets.length > 0) {
      throw new Error(
        `VAULT_SCREENSHOT_MASK_FAILED: refused to capture screenshot while Blind Vault secret masking failed (${String(err?.message || err)})`
      );
    }
    return 0;
  }
}

async function unmaskVaultSecretsAfterScreenshot(tabId) {
  try {
    await evalInIsolatedWorld(
      tabId,
      `(() => {
        if (typeof globalThis.__uabShotMaskCleanup === 'function') {
          globalThis.__uabShotMaskCleanup();
        }
        document.querySelectorAll('[data-uab-shot-mask]').forEach((n) => n.remove());
        return true;
      })()`
    );
  } catch {}
}

async function screenshotTab(tabId, fullPage) {
  const secrets = Array.from(vaultFilledSecretsByTab.get(tabId) || []);
  let maskedCount = 0;
  try {
    maskedCount = await maskVaultSecretsForScreenshot(tabId, secrets, fullPage);
    const res = await sendCdp(tabId, 'Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: fullPage,
    });
    return { data: res?.data || '', maskedVaultFields: maskedCount };
  } finally {
    if (maskedCount > 0) {
      await unmaskVaultSecretsAfterScreenshot(tabId);
    }
  }
}

// ---------- Side Panel Internal Messaging (R4 hardened: strictly own extension ID only) ----------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Reject any message not originating from this exact extension's own pages (blocks R4 third-party
  // extensions/pages AND content-script isolated worlds whose sender.url is http(s)://, while
  // allowing both sidepanel.html and options.html opened in a tab).
  const ownOrigin = `chrome-extension://${chrome.runtime.id}`;
  const fromExtensionPage =
    Boolean(sender) &&
    sender.id === chrome.runtime.id &&
    typeof sender.url === 'string' &&
    sender.url.startsWith(`${ownOrigin}/`) &&
    (!sender.origin || sender.origin === ownOrigin);
  if (!fromExtensionPage) {
    sendResponse({ ok: false, error: 'FORBIDDEN_SENDER' });
    return false;
  }
  (async () => {
    if (msg?.type === 'uab:getState') {
      sendResponse({ ok: true, state: getPublicState() });
      return;
    }
    if (msg?.type === 'uab:setConfig') {
      if (typeof msg.daemonUrl === 'string' && msg.daemonUrl.trim()) {
        const safeUrl = normalizeLoopbackDaemonUrl(msg.daemonUrl);
        if (!safeUrl) {
          sendResponse({
            ok: false,
            error: 'INVALID_DAEMON_URL: daemonUrl must be http(s) on 127.0.0.1, localhost, or [::1]',
          });
          return;
        }
        state.daemonUrl = safeUrl;
      }
      if (typeof msg.adminToken === 'string') {
        state.adminToken = msg.adminToken.trim();
      }
      if (['auto', 'websocket', 'native'].includes(msg.transportMode)) {
        state.transportMode = msg.transportMode;
      }
      await chrome.storage.local.set({
        daemonUrl: state.daemonUrl,
        adminToken: state.adminToken,
        transportMode: state.transportMode,
      });
      connectDaemon();
      sendResponse({ ok: true, state: getPublicState() });
      return;
    }
    if (msg?.type === 'uab:reconnect') {
      connectDaemon();
      sendResponse({ ok: true, state: getPublicState() });
      return;
    }
    if (msg?.type === 'uab:detachAll') {
      const res = await detachAll('sidepanel');
      sendResponse({ ok: true, ...res, state: getPublicState() });
      return;
    }
    if (msg?.type === 'bridge:takeover-tab') {
      const tid = Number(msg.tabId);
      if (!Number.isInteger(tid)) {
        sendResponse({ ok: false, error: 'FORBIDDEN_TAKEOVER_SOURCE' });
        return;
      }
      const prov = getOrInitTabProv(tid);
      prov.humanTakeover = true;
      pendingTakeovers.delete(tid);
      chrome.action?.setBadgeText?.({ tabId: tid, text: '' }).catch?.(() => {});
      try {
        const headers = {
          'Content-Type': 'application/json',
          'X-Bridge-User-Gesture': 'trusted',
        };
        if (state.adminToken) headers['Authorization'] = `Bearer ${state.adminToken}`;
        await fetch(`${state.daemonUrl}/api/browser/tabs/${encodeURIComponent(String(tid))}/takeover`, {
          method: 'POST',
          headers,
          body: '{}',
        });
      } catch {}
      // TK-1: NEVER navigate to the blocked URL (no resumeUrl). The user types or picks where to go.
      await chrome.tabs.update(tid, { active: true }).catch(() => {});
      notifySidePanel();
      sendResponse({ ok: true, tabId: String(tid), humanTakeover: true });
      return;
    }
    if (msg?.type === 'uab:snapshotActiveTab') {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id) throw new Error('No active tab');
      const snap = await snapshotTab(tab.id);
      sendResponse({ ok: true, snapshot: snap });
      return;
    }
    sendResponse({ ok: false, error: 'Unknown message type' });
  })().catch((err) => {
    sendResponse({ ok: false, error: String(err?.message || err) });
  });
  return true;
});

// Boot immediately when service worker loads
initAndConnect();
