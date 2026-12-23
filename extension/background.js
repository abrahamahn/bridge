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
  chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true }).catch(() => {});
  setupKeepalive();
  initAndConnect();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true }).catch(() => {});
  setupKeepalive();
  initAndConnect();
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

chrome.tabs.onRemoved.addListener((tabId) => {
  pendingTakeovers.delete(tabId);
  tabProvenance.delete(tabId);
  if (state.attachedTabs.delete(tabId)) {
    publishExtensionStatus();
  }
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

async function loadConfig() {
  try {
    const saved = await chrome.storage.local.get(['daemonUrl', 'transportMode', 'adminToken']);
    if (typeof saved.daemonUrl === 'string' && saved.daemonUrl.trim()) {
      state.daemonUrl = saved.daemonUrl.trim().replace(/\/+$/, '');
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
          params.expectedSubmitContext ?? null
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
  return {
    id: String(tab.id),
    title: tab.title || 'Untitled',
    url: tab.url || tab.pendingUrl || '',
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

async function navigateTab(tabId, url) {
  // Seed Core-approved navigation URL into tab provenance and arm lease (E2/E3)
  const prov = getOrInitTabProv(tabId);
  prov.leased = true;
  const norm = normalizeUrlSafe(url);
  if (norm) prov.links.add(norm);
  const orig = extractOriginSafe(url);
  if (orig) prov.origin = orig;
  const updated = await chrome.tabs.update(tabId, { url });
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

const tabProvenance = new Map(); // tabId -> { origin: string|null, links: Set<string>, leased: boolean, humanTakeover: boolean, agentInFlightUntil: number }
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
      links: new Set(),
      leased: false,
      humanTakeover: false,
      agentInFlightUntil: 0,
      lastBlockedNav: null,
      inFlightGates: new Set(),
    };
    tabProvenance.set(tabId, prov);
  }
  return prov;
}

// G76: Wait briefly after a click or pressEnter for any triggered Document Fetch gate check to
// complete so we NEVER report `{ typed: true }` / `{ clicked: true }` when Core blocked the navigation!
async function waitForBlockedNavigation(tabId, startedAt, settleMs = 150) {
  const prov = getOrInitTabProv(tabId);
  const deadline = Date.now() + settleMs;
  while (Date.now() < deadline) {
    if (prov.lastBlockedNav && prov.lastBlockedNav.at >= startedAt) {
      return prov.lastBlockedNav;
    }
    if (prov.inFlightGates.size > 0) {
      await Promise.allSettled(Array.from(prov.inFlightGates));
      if (prov.lastBlockedNav && prov.lastBlockedNav.at >= startedAt) {
        return prov.lastBlockedNav;
      }
      break;
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  if (prov.inFlightGates.size > 0) {
    await Promise.allSettled(Array.from(prov.inFlightGates));
  }
  if (prov.lastBlockedNav && prov.lastBlockedNav.at >= startedAt) {
    return prov.lastBlockedNav;
  }
  return null;
}

const pendingGateChecks = new Map(); // reqId -> resolve({ allowed, reason })
let gateReqCounter = 0;

// E4 + G79: Single decision point — ask Rust Core over the authenticated WS/Native bridge.
// Uses a 1500ms timeout per attempt and ONE safe retry of the gate check (never resubmitting any
// form) if the first check times out under tight host memory/CPU, staying strictly fail-closed!
async function askCoreNavigationGateOnce({ tabId, pageUrl, targetUrl, isForm, isPopup, isOpenerNav }, timeoutMs) {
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

    const sent = sendToDaemon({
      type: 'gate_check',
      id: reqId,
      tabId: String(tabId),
      pageUrl: pageUrl || '',
      targetUrl,
      isForm: Boolean(isForm),
      isPopup: Boolean(isPopup),
      isOpenerNav: Boolean(isOpenerNav),
    });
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
  if (!req?.targetUrl || req.targetUrl === 'about:blank') {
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

// R11 + R13 + E1/E2/E3/E4 CDP navigation & popup interception:
// - Gate stays armed for the ENTIRE tab lease (paused ONLY during explicit human Take Over, E2!)
// - Every decision is delegated to Rust Core over WS with a 150ms fail-closed timeout (E4!)
// - Child popup sessions (including `about:blank`, E1!) enable Fetch + Target.setAutoAttach BEFORE resuming!
chrome.debugger.onEvent?.addListener(async (source, method, params) => {
  const tabId = source?.tabId;
  if (typeof tabId !== 'number') return;
  const sessionTarget = source?.sessionId ? { tabId, sessionId: source.sessionId } : { tabId };

  if (method === 'Fetch.requestPaused' && params?.requestId) {
    const reqUrl = params.request?.url || '';
    const reqMethod = (params.request?.method || 'GET').toUpperCase();
    const prov = tabProvenance.get(tabId);
    // E2: Gate is active for the entire leased tab (paused only when human explicitly took over)
    const gateActive = Boolean(prov?.leased || state.attachedTabs.has(tabId)) && !prov?.humanTakeover;
    let decision = { allowed: true, reason: '' };
    if (gateActive) {
      let pageUrl = prov?.origin || '';
      try {
        const tab = await chrome.tabs.get(tabId);
        if (tab?.url) pageUrl = tab.url;
      } catch {}
      const gatePromise = askCoreNavigationGate({
        tabId,
        pageUrl,
        targetUrl: reqUrl,
        isForm: reqMethod === 'POST',
        isPopup: Boolean(source?.sessionId),
        isOpenerNav: false,
      });
      prov?.inFlightGates?.add(gatePromise);
      try {
        decision = await gatePromise;
      } finally {
        prov?.inFlightGates?.delete(gatePromise);
      }
    }
    try {
      if (!decision.allowed) {
        const reason = decision.reason || `R11 blocked unprovenanced navigation to ${reqUrl}`;
        if (prov) {
          prov.lastBlockedNav = { url: reqUrl, reason, at: Date.now() };
        }
        // G76: Use 'Aborted' (net::ERR_ABORTED) so Chrome cancels the blocked navigation cleanly
        // BEFORE sending any bytes AND keeps the tab on its existing page instead of stranding
        // it on chrome-error://chromewebdata/!
        await chrome.debugger.sendCommand(sessionTarget, 'Fetch.failRequest', {
          requestId: params.requestId,
          errorReason: 'Aborted',
        });
        sendToDaemon({
          type: 'security_event',
          eventType: 'click_nav_provenance_denied',
          tabId: String(tabId),
          url: reqUrl,
          reason,
        });
        // TK-1: Record blocked navigation for the Side Panel (never inject an in-page takeover button or resumeUrl!)
        const agentBusy = Boolean(prov && prov.agentInFlightUntil > Date.now());
        if (!agentBusy) {
          void noteBlockedNavigation(tabId, reqUrl);
          chrome.runtime
            .sendMessage({
              type: 'uab:human_nav_blocked',
              tabId: String(tabId),
            })
            .catch(() => {});
        }
      } else {
        await chrome.debugger.sendCommand(sessionTarget, 'Fetch.continueRequest', {
          requestId: params.requestId,
        });
      }
    } catch {
      // Tab or child session may have closed
    }
    return;
  }

  if (method === 'Target.attachedToTarget' && params?.targetInfo) {
    const info = params.targetInfo;
    const childSessionId = params.sessionId;
    const popupUrl = info.url || '';
    const prov = tabProvenance.get(tabId);
    const gateActive = Boolean(prov?.leased || state.attachedTabs.has(tabId)) && !prov?.humanTakeover;
    let decision = { allowed: true, reason: '' };
    if (gateActive && popupUrl && popupUrl !== 'about:blank') {
      decision = await askCoreNavigationGate({
        tabId,
        pageUrl: prov?.origin || '',
        targetUrl: popupUrl,
        isForm: false,
        isPopup: true,
        isOpenerNav: false,
      });
    }
    try {
      if (!decision.allowed && info.targetId) {
        await chrome.debugger.sendCommand(sessionTarget, 'Target.closeTarget', {
          targetId: info.targetId,
        });
        sendToDaemon({
          type: 'security_event',
          eventType: 'popup_provenance_denied',
          tabId: String(tabId),
          url: popupUrl,
          reason: decision.reason || `R13 blocked and closed unprovenanced popup target ${popupUrl}`,
        });
      } else if (childSessionId) {
        // E1: Arm Fetch.enable (Document) + nested Target.setAutoAttach on the popup's child session
        // BEFORE resuming it so `about:blank` -> delayed `w.location = exfil` (R13a) is ALWAYS caught!
        const childTarget = { tabId, sessionId: childSessionId };
        try {
          await chrome.debugger.sendCommand(childTarget, 'Fetch.enable', {
            patterns: [{ resourceType: 'Document', requestStage: 'Request' }],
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
  // S2 spec §A3: Enable Document Fetch interception (R11) and auto-attach paused popups (R13)
  try {
    await chrome.debugger.sendCommand(target, 'Page.enable', {});
    await chrome.debugger.sendCommand(target, 'Fetch.enable', {
      patterns: [{ resourceType: 'Document', requestStage: 'Request' }],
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
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Already detached
  }
  state.attachedTabs.delete(tabId);
}

async function detachAll(reason = '') {
  const ids = Array.from(state.attachedTabs);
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
async function evalInIsolatedWorld(tabId, expression) {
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
  const res = await sendCdp(tabId, 'Runtime.evaluate', {
    expression,
    contextId,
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

  // Filter AXTree nodes so R1 hidden/offscreen/tiny/same-color text cannot leak back via accessibility labels.
  // Skip AXTree on internal `preserveRefs` verification checks to keep pre-action latency minimal.
  let axTree = [];
  if (!preserveRefs) {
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

  return {
    tabId: String(tabId),
    ...(domSnap || {}),
    axNodeCount: axTree.length,
    axTree,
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
  const startedAt = Date.now();
  const res = await runVerifiedDomAction(tabId, {
    op: 'click',
    target: String(target ?? ''),
    expectedLabel: expectedLabel || null,
    expectedContext: expectedContext || null,
    expectedPayloadHash: expectedPayloadHash || null,
  });
  if (res && res.clicked) {
    const blocked = await waitForBlockedNavigation(tabId, startedAt, 150);
    if (blocked) {
      return {
        clicked: false,
        blocked: true,
        code: 'NAVIGATION_BLOCKED',
        blockedUrl: blocked.url,
        error: `NAVIGATION_BLOCKED: ${blocked.reason}`,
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
  expectedSubmitContext = null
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
  });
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
  const q = JSON.stringify(String(target ?? ''));
  const a = JSON.stringify(attrNorm);
  return await evalInIsolatedWorld(
    tabId,
    `(() => {
      const q = ${q};
      // GA-1 + H-7: Only accept unique snapshot refs (never arbitrary CSS selectors or ambiguous refs)
      const matches = /^e\\d{1,7}$/.test(q) ? Array.from(document.querySelectorAll('[data-uab-ref="' + q + '"]')) : [];
      if (matches.length > 1) return { found: false, blocked: true, code: 'AMBIGUOUS_REF', error: 'AMBIGUOUS_REF: ref ' + q + ' matched ' + matches.length + ' elements' };
      const el = matches[0] || null;
      if (!el) return { found: false, error: 'Snapshot ref not found: ' + q };
      return { found: true, tag: el.tagName.toLowerCase(), attribute: ${a}, value: el.getAttribute(${a}) };
    })()`
  );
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

async function screenshotTab(tabId, fullPage) {
  const res = await sendCdp(tabId, 'Page.captureScreenshot', {
    format: 'png',
    captureBeyondViewport: fullPage,
  });
  return { data: res?.data || '' };
}

// ---------- Side Panel Internal Messaging (R4 hardened: strictly own extension ID only) ----------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Reject any message not originating from this exact extension (blocks R4 third-party extensions/pages)
  if (!sender || sender.id !== chrome.runtime.id) {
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
        state.daemonUrl = msg.daemonUrl.trim().replace(/\/+$/, '');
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
      // TK-1: ONLY our own extension pages (side panel or options) may request a takeover.
      // Content scripts have sender.tab set and are unconditionally rejected!
      const fromExtensionPage =
        !sender.tab &&
        typeof sender.url === 'string' &&
        sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`);
      const tid = Number(msg.tabId);
      if (!fromExtensionPage || !Number.isInteger(tid)) {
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
