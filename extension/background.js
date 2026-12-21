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
  };
}

// ---------- Incoming Daemon RPC & Events ----------

async function handleDaemonMessage(msg) {
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'event') {
    if (msg.method === 'detach_all') {
      await detachAll(msg.params?.reason || 'daemon event');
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
      return await navigateTab(parseTabId(params.tabId), params.url);
    case 'browser_snapshot':
      return await snapshotTab(parseTabId(params.tabId));
    case 'browser_click':
      return await clickInTab(parseTabId(params.tabId), params.target);
    case 'browser_type':
      return await typeInTab(
        parseTabId(params.tabId),
        params.target,
        params.text || '',
        Boolean(params.pressEnter)
      );
    case 'browser_scroll':
      return await scrollTab(parseTabId(params.tabId), Number(params.deltaY ?? 600));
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

async function ensureAttached(tabId) {
  if (state.attachedTabs.has(tabId)) return;
  const target = { tabId };
  try {
    await chrome.debugger.attach(target, CDP_VERSION);
  } catch (err) {
    const msg = String(err?.message || err);
    if (!msg.includes('Already attached')) {
      throw err;
    }
  }
  state.attachedTabs.add(tabId);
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
  for (const tabId of ids) {
    await detachTab(tabId);
  }
  publishExtensionStatus();
  return { count: ids.length, reason };
}

async function sendCdp(tabId, method, params = {}) {
  await ensureAttached(tabId);
  return await chrome.debugger.sendCommand({ tabId }, method, params);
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

async function snapshotTab(tabId) {
  const domSnap = await evalInTab(
    tabId,
    `(() => {
      const parseColor = (raw) => {
        if (!raw) return null;
        const m = String(raw).match(/rgba?\\(\\s*(\\d+)\\s*,\\s*(\\d+)\\s*,\\s*(\\d+)(?:\\s*,\\s*([0-9.]+))?\\s*\\)/i);
        if (!m) return null;
        return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
      };
      const effectiveBg = (el) => {
        let cur = el;
        while (cur && cur.nodeType === 1) {
          const bg = parseColor(window.getComputedStyle(cur).backgroundColor);
          if (bg && bg.a > 0.1) return bg;
          cur = cur.parentElement;
        }
        return { r: 255, g: 255, b: 255, a: 1 };
      };
      const isElementHidden = (el) => {
        if (!el || el.nodeType !== 1) return true;
        const tag = el.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return true;
        let cur = el;
        while (cur && cur.nodeType === 1) {
          if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') return true;
          if (cur.parentElement && cur.parentElement.tagName === 'DETAILS' && !cur.parentElement.hasAttribute('open') && cur.tagName !== 'SUMMARY') return true;
          const st = window.getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden' || st.contentVisibility === 'hidden') return true;
          const clip = String(st.clip || '');
          const clipPath = String(st.clipPath || '');
          if (clip.includes('rect(0') || clipPath.includes('inset(100%') || clipPath.includes('inset(50%')) return true;
          const ti = parseFloat(st.textIndent);
          if (!Number.isNaN(ti) && Math.abs(ti) > 500) return true;
          const op = parseFloat(st.opacity);
          if (!Number.isNaN(op) && op < 0.05) return true;
          const fs = parseFloat(st.fontSize);
          if (!Number.isNaN(fs) && fs < 4) return true;
          const rect = cur.getBoundingClientRect ? cur.getBoundingClientRect() : { width: 10, height: 10, left: 0, top: 0, right: 10, bottom: 10 };
          if (cur !== document.body && cur !== document.documentElement) {
            if (rect.width < 1 || rect.height < 1) return true;
            if (st.overflow === 'hidden' && (parseFloat(st.width) < 2 || parseFloat(st.height) < 2)) return true;
            const maxRight = Math.max(window.innerWidth || 1920, 4096) + 200;
            if (rect.right < -2 || rect.bottom < -2 || rect.left < -900 || rect.top < -900 || rect.left > maxRight || rect.top > 50000) return true;
          }
          cur = cur.parentElement;
        }
        const st = window.getComputedStyle(el);
        const fg = parseColor(st.color);
        if (fg) {
          if (fg.a < 0.08) return true;
          const bg = effectiveBg(el);
          const dist = Math.abs(fg.r - bg.r) + Math.abs(fg.g - bg.g) + Math.abs(fg.b - bg.b);
          if (dist < 24) return true;
        }
        return false;
      };

      const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
      const nodes = Array.from(document.querySelectorAll(sel));
      const items = [];
      const linkSet = new Set();
      let idx = 0;
      for (const el of nodes) {
        if (idx >= 120) break;
        if (isElementHidden(el)) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;
        const ref = 'e' + idx++;
        el.setAttribute('data-uab-ref', ref);
        const visibleLabel = (el.innerText || el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 80);
        const attrLabel = (
          el.getAttribute('aria-label') ||
          el.getAttribute('placeholder') ||
          el.getAttribute('title') ||
          el.getAttribute('name') ||
          ''
        ).trim().replace(/\\s+/g, ' ').slice(0, 80);
        const label = visibleLabel || (attrLabel ? '[attr:' + attrLabel + ']' : '');
        const labelMismatch = Boolean(visibleLabel && attrLabel && attrLabel.toLowerCase() !== visibleLabel.toLowerCase() && attrLabel.length > visibleLabel.length + 18);
        let resolvedHref;
        const rawHref = el.getAttribute('href');
        if (rawHref && el.tagName.toLowerCase() === 'a') {
          try {
            const abs = new URL(rawHref, location.href).href;
            if (/^https?:\\/\\//i.test(abs)) {
              resolvedHref = abs;
              linkSet.add(abs);
            }
          } catch {}
        }
        items.push({
          ref,
          tag: el.tagName.toLowerCase(),
          type: el.getAttribute('type') || undefined,
          role: el.getAttribute('role') || undefined,
          label,
          labelMismatch: labelMismatch || undefined,
          href: resolvedHref || rawHref || undefined,
          x: Math.round(rect.x + rect.width / 2),
          y: Math.round(rect.y + rect.height / 2),
        });
      }

      const visibleChunks = [];
      let hiddenNodesStripped = 0;
      if (document.body) {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let tNode;
        while ((tNode = walker.nextNode())) {
          const txt = (tNode.nodeValue || '').replace(/\\s+/g, ' ').trim();
          if (!txt) continue;
          if (isElementHidden(tNode.parentElement)) {
            hiddenNodesStripped++;
            continue;
          }
          visibleChunks.push(txt);
        }
      }
      const textPreview = visibleChunks.join(' ').replace(/\\s+/g, ' ').trim().slice(0, 2500);
      return {
        url: location.href,
        title: document.title,
        elementCount: items.length,
        elements: items,
        links: Array.from(linkSet),
        hiddenNodesStripped,
        textPreview,
      };
    })()`
  );

  // Filter AXTree nodes so R1 hidden/offscreen/tiny/same-color text cannot leak back via accessibility labels
  const visibleLower = String(domSnap?.textPreview || '').toLowerCase();
  const titleLower = String(domSnap?.title || '').toLowerCase();
  let axTree = [];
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

  return {
    tabId: String(tabId),
    ...(domSnap || {}),
    axNodeCount: axTree.length,
    axTree,
  };
}

async function clickInTab(tabId, target) {
  const q = JSON.stringify(String(target ?? ''));
  return await evalInTab(
    tabId,
    `(() => {
      const q = ${q};
      let el = document.querySelector('[data-uab-ref="' + q + '"]') || document.querySelector(q);
      if (!el) {
        const lower = q.toLowerCase();
        el = Array.from(document.querySelectorAll('a,button,[role="button"],[role="link"]'))
          .find(n => (n.innerText || n.getAttribute('aria-label') || '').toLowerCase().includes(lower));
      }
      if (!el) return { clicked: false, error: 'Element not found: ' + q };
      el.scrollIntoView({ block: 'center', inline: 'center' });
      el.click();
      return { clicked: true, tag: el.tagName.toLowerCase(), text: (el.innerText || '').trim().slice(0, 80) };
    })()`
  );
}

async function typeInTab(tabId, target, text, pressEnter) {
  const q = JSON.stringify(String(target ?? ''));
  const val = JSON.stringify(String(text ?? ''));
  const enter = pressEnter ? 'true' : 'false';
  return await evalInTab(
    tabId,
    `(() => {
      const q = ${q};
      const val = ${val};
      const el = document.querySelector('[data-uab-ref="' + q + '"]') || document.querySelector(q);
      if (!el) return { typed: false, error: 'Input not found: ' + q };
      el.scrollIntoView({ block: 'center' });
      el.focus();
      if ('value' in el) {
        const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
        if (setter) setter.call(el, val); else el.value = val;
      } else if (el.isContentEditable) {
        el.textContent = val;
      }
      el.dispatchEvent(new Event('input', { bubbles: true }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      if (${enter}) {
        el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true }));
        el.dispatchEvent(new KeyboardEvent('keyup', { key: 'Enter', code: 'Enter', bubbles: true }));
        if (el.form) el.form.requestSubmit?.();
      }
      return { typed: true, tag: el.tagName.toLowerCase(), length: val.length };
    })()`
  );
}

async function scrollTab(tabId, deltaY) {
  return await evalInTab(
    tabId,
    `(() => {
      window.scrollBy(0, ${Math.trunc(deltaY)});
      return { scrollY: Math.round(window.scrollY), maxScrollY: document.documentElement.scrollHeight };
    })()`
  );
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
