const {
  app,
  BaseWindow,
  WebContentsView,
  ipcMain,
  globalShortcut,
  shell,
  clipboard,
  session,
} = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const APP_VERSION = '0.1.0';
const CDP_VERSION = '1.3';
const NEWTAB_URL = 'bridge://newtab';

const cliArgs = process.argv.slice(1);
function getFlag(name, fallback) {
  for (let i = 0; i < cliArgs.length; i++) {
    if (cliArgs[i] === name && cliArgs[i + 1]) return cliArgs[i + 1];
    if (cliArgs[i].startsWith(`${name}=`)) return cliArgs[i].slice(name.length + 1);
  }
  return fallback;
}

const DEFAULT_DAEMON_URL = (
  getFlag('--daemon-url', process.env.UAB_DAEMON_URL || 'http://127.0.0.1:4890')
).replace(/\/+$/, '');
const START_URL = getFlag('--url', '');

const stateDir = path.join(app.getPath('userData'), 'bridge-state');
const settingsFile = path.join(stateDir, 'browser-settings.json');
const bookmarksFile = path.join(stateDir, 'bookmarks.json');
const historyFile = path.join(stateDir, 'history.json');

const DEFAULT_SETTINGS = {
  daemonUrl: DEFAULT_DAEMON_URL,
  bridgeRelayUrl: 'http://127.0.0.1:4789',
  searchEngine: 'google',
  homeUrl: NEWTAB_URL,
  startupBehavior: 'newtab',
  defaultShellTarget: 'wsl',
  autoDisconnectOnQuit: true,
  compactTabs: false,
};

const DEFAULT_BOOKMARKS = [
  { id: 'bm-github', title: 'GitHub', url: 'https://github.com' },
  { id: 'bm-localhost-bridge', title: 'Bridge Relay', url: 'http://127.0.0.1:4789' },
  { id: 'bm-localhost-daemon', title: 'Daemon UI', url: 'http://127.0.0.1:4890' },
  { id: 'bm-docs', title: 'MDN Docs', url: 'https://developer.mozilla.org' },
];

let settings = { ...DEFAULT_SETTINGS };
let bookmarks = [...DEFAULT_BOOKMARKS];
let historyItems = [];

function ensureStateDir() {
  fs.mkdirSync(stateDir, { recursive: true });
}

function loadJson(file, fallback) {
  try {
    if (fs.existsSync(file)) {
      return JSON.parse(fs.readFileSync(file, 'utf8'));
    }
  } catch {
    // Use fallback on corrupted file
  }
  return fallback;
}

function saveJson(file, data) {
  try {
    ensureStateDir();
    fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf8');
  } catch {
    // Non-fatal persistence error
  }
}

function loadState() {
  settings = { ...DEFAULT_SETTINGS, ...loadJson(settingsFile, {}) };
  // Respect explicit CLI override for tests/dev
  if (getFlag('--daemon-url', '')) {
    settings.daemonUrl = DEFAULT_DAEMON_URL;
  }
  bookmarks = loadJson(bookmarksFile, DEFAULT_BOOKMARKS);
  historyItems = loadJson(historyFile, []);
}

// ---------- Window, Tabs & WebContentsView Engine ----------

let mainWindow = null;
let chromeView = null;
let nextTabSeq = 1;
const tabs = new Map(); // id -> { id, view, url, title, favicon, loading, canGoBack, canGoForward, isNewTab, debuggerAttached }
let activeTabId = null;
let viewportBounds = { x: 228, y: 78, width: 880, height: 760 };
let overlayOpen = false;
let downloads = [];

// ---------- Rust uab-daemon WebSocket RPC Bridge ----------

let daemonWs = null;
let daemonConnected = false;
let daemonReconnectTimer = null;
let daemonLastError = null;

function cleanChromeUserAgent(rawUa) {
  return String(rawUa || '')
    .replace(/\sElectron\/[^\s]+/g, '')
    .replace(/\sbridge-browser\/[^\s]+/g, '');
}

function sendToChrome(channel, payload) {
  if (chromeView && !chromeView.webContents.isDestroyed()) {
    chromeView.webContents.send(channel, payload);
  }
}

function getAttachedTabIds() {
  const out = [];
  for (const t of tabs.values()) {
    if (t.debuggerAttached) out.push(t.id);
  }
  return out;
}

function serializeTab(t) {
  return {
    id: t.id,
    title: t.title || (t.isNewTab ? 'New Tab' : 'Untitled'),
    url: t.url || NEWTAB_URL,
    favicon: t.favicon || '',
    loading: Boolean(t.loading),
    canGoBack: Boolean(t.canGoBack),
    canGoForward: Boolean(t.canGoForward),
    isNewTab: Boolean(t.isNewTab),
    debuggerAttached: Boolean(t.debuggerAttached),
    active: t.id === activeTabId,
    type: 'page',
  };
}

function broadcastTabsState() {
  sendToChrome('browser:tabs-updated', {
    tabs: Array.from(tabs.values()).map(serializeTab),
    activeTabId,
    attachedTabs: getAttachedTabIds(),
  });
}

function broadcastDaemonState() {
  sendToChrome('browser:daemon-state', {
    connected: daemonConnected,
    daemonUrl: settings.daemonUrl,
    lastError: daemonLastError,
    attachedTabs: getAttachedTabIds(),
  });
}

function syncActiveViewBounds() {
  for (const [id, tab] of tabs.entries()) {
    const shouldShow = id === activeTabId && !tab.isNewTab && !overlayOpen;
    tab.view.setVisible(shouldShow);
    if (shouldShow) {
      const x = Math.max(0, Math.round(viewportBounds.x));
      const y = Math.max(0, Math.round(viewportBounds.y));
      const width = Math.max(100, Math.round(viewportBounds.width));
      const height = Math.max(100, Math.round(viewportBounds.height));
      tab.view.setBounds({ x, y, width, height });
    }
  }
}

function normalizeUserUrl(input) {
  const raw = String(input || '').trim();
  if (!raw || raw === NEWTAB_URL) return NEWTAB_URL;
  if (/^(https?|file|about|bridge):\/\//i.test(raw) || raw === 'about:blank') {
    return raw;
  }
  if (/^localhost(:\d+)?(\/.*)?$/i.test(raw) || /^\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/.*)?$/.test(raw)) {
    return `http://${raw}`;
  }
  if (!/\s/.test(raw) && /\.[a-z]{2,}(\/|$)/i.test(raw)) {
    return `https://${raw}`;
  }
  const q = encodeURIComponent(raw);
  switch (settings.searchEngine) {
    case 'duckduckgo':
      return `https://duckduckgo.com/?q=${q}`;
    case 'perplexity':
      return `https://www.perplexity.ai/search?q=${q}`;
    case 'kagi':
      return `https://kagi.com/search?q=${q}`;
    default:
      return `https://www.google.com/search?q=${q}`;
  }
}

function recordHistory(url, title) {
  if (!url || url === NEWTAB_URL || url === 'about:blank') return;
  const now = new Date().toISOString();
  historyItems = [
    { url, title: title || url, visitedAt: now },
    ...historyItems.filter((h) => h.url !== url),
  ].slice(0, 120);
  saveJson(historyFile, historyItems);
}

function createTab(initialUrl = NEWTAB_URL, activate = true) {
  const id = String(nextTabSeq++);
  const view = new WebContentsView({
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: true,
    },
  });

  const wc = view.webContents;
  wc.setUserAgent(cleanChromeUserAgent(wc.getUserAgent()));

  const normalized = normalizeUserUrl(initialUrl);
  const isNewTab = normalized === NEWTAB_URL;
  const tab = {
    id,
    view,
    url: normalized,
    title: isNewTab ? 'New Tab' : normalized,
    favicon: '',
    loading: !isNewTab,
    canGoBack: false,
    canGoForward: false,
    isNewTab,
    debuggerAttached: false,
  };

  tabs.set(id, tab);
  mainWindow.contentView.addChildView(view);
  view.setVisible(false);

  const syncNav = () => {
    if (wc.isDestroyed()) return;
    tab.canGoBack = wc.navigationHistory.canGoBack();
    tab.canGoForward = wc.navigationHistory.canGoForward();
    broadcastTabsState();
  };

  wc.on('did-start-loading', () => {
    tab.loading = true;
    broadcastTabsState();
  });

  wc.on('did-stop-loading', () => {
    tab.loading = false;
    syncNav();
  });

  wc.on('page-title-updated', (_ev, title) => {
    if (!tab.isNewTab) {
      tab.title = title || tab.url;
      recordHistory(tab.url, tab.title);
      broadcastTabsState();
    }
  });

  wc.on('page-favicon-updated', (_ev, favicons) => {
    if (Array.isArray(favicons) && favicons[0]) {
      tab.favicon = favicons[0];
      broadcastTabsState();
    }
  });

  wc.on('did-navigate', (_ev, url) => {
    if (url !== 'about:blank' || !tab.isNewTab) {
      tab.url = url;
      tab.isNewTab = false;
      recordHistory(url, tab.title);
      syncNav();
    }
  });

  wc.on('did-navigate-in-page', (_ev, url) => {
    if (!tab.isNewTab) {
      tab.url = url;
      syncNav();
    }
  });

  wc.on('did-fail-load', (_ev, errorCode, errorDesc, validatedUrl, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return;
    tab.loading = false;
    tab.title = `Failed: ${errorDesc}`;
    if (validatedUrl) tab.url = validatedUrl;
    broadcastTabsState();
  });

  wc.setWindowOpenHandler(({ url }) => {
    if (url && /^https?:\/\//i.test(url)) {
      createTab(url, true);
    }
    return { action: 'deny' };
  });

  wc.debugger.on('detach', () => {
    tab.debuggerAttached = false;
    publishDaemonStatus();
    broadcastTabsState();
  });

  if (!isNewTab) {
    wc.loadURL(normalized).catch(() => {});
  }

  if (activate) {
    activeTabId = id;
  }
  syncActiveViewBounds();
  broadcastTabsState();
  return tab;
}

function selectTab(tabId) {
  if (!tabs.has(tabId)) return false;
  activeTabId = tabId;
  syncActiveViewBounds();
  broadcastTabsState();
  return true;
}

function navigateTab(tabId, rawUrl) {
  const tab = tabs.get(tabId);
  if (!tab) throw new Error(`Tab "${tabId}" not found`);
  const url = normalizeUserUrl(rawUrl);
  if (url === NEWTAB_URL) {
    tab.isNewTab = true;
    tab.url = NEWTAB_URL;
    tab.title = 'New Tab';
    tab.favicon = '';
    tab.loading = false;
    syncActiveViewBounds();
    broadcastTabsState();
    return serializeTab(tab);
  }
  tab.isNewTab = false;
  tab.url = url;
  tab.loading = true;
  syncActiveViewBounds();
  broadcastTabsState();
  tab.view.webContents.loadURL(url).catch(() => {});
  return serializeTab(tab);
}

function closeTab(tabId) {
  const tab = tabs.get(tabId);
  if (!tab) return;
  try {
    if (tab.debuggerAttached && !tab.view.webContents.isDestroyed()) {
      tab.view.webContents.debugger.detach();
    }
  } catch {}
  try {
    mainWindow.contentView.removeChildView(tab.view);
  } catch {}
  try {
    tab.view.webContents.close({ waitForBeforeUnload: false });
  } catch {}
  tabs.delete(tabId);

  if (activeTabId === tabId) {
    const remaining = Array.from(tabs.keys());
    if (remaining.length) {
      activeTabId = remaining[remaining.length - 1];
    } else {
      createTab(NEWTAB_URL, true);
      return;
    }
  }
  syncActiveViewBounds();
  broadcastTabsState();
  publishDaemonStatus();
}

// ---------- Direct Chromium DevTools Protocol (webContents.debugger) ----------

function getLiveTab(tabId) {
  const tab = tabs.get(String(tabId));
  if (!tab) throw new Error(`Tab "${tabId}" not found`);
  if (tab.view.webContents.isDestroyed()) throw new Error(`Tab "${tabId}" was closed`);
  if (tab.isNewTab) throw new Error('Tab is on bridge://newtab — navigate to a webpage first');
  return tab;
}

function ensureDebuggerAttached(tab) {
  const dbg = tab.view.webContents.debugger;
  if (!dbg.isAttached()) {
    dbg.attach(CDP_VERSION);
  }
  if (!tab.debuggerAttached) {
    tab.debuggerAttached = true;
    publishDaemonStatus();
    broadcastTabsState();
  }
  return dbg;
}

async function sendCdp(tabId, method, params = {}) {
  const tab = getLiveTab(tabId);
  const dbg = ensureDebuggerAttached(tab);
  return await dbg.sendCommand(method, params);
}

function detachAllDebuggers(reason = '') {
  let count = 0;
  for (const tab of tabs.values()) {
    try {
      if (!tab.view.webContents.isDestroyed() && tab.view.webContents.debugger.isAttached()) {
        tab.view.webContents.debugger.detach();
        count += 1;
      }
    } catch {}
    tab.debuggerAttached = false;
  }
  publishDaemonStatus();
  broadcastTabsState();
  return { count, reason };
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
  let axTree = [];
  try {
    const axRes = await sendCdp(tabId, 'Accessibility.getFullAXTree', { depth: 8 });
    axTree = compactAxTree(axRes?.nodes || [], 160);
  } catch {
    // Non-fatal on restricted pages
  }

  const domSnap = await evalInTab(
    tabId,
    `(() => {
      const sel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
      const nodes = Array.from(document.querySelectorAll(sel));
      const items = [];
      let idx = 0;
      for (const el of nodes) {
        if (idx >= 120) break;
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;
        const style = window.getComputedStyle(el);
        if (style.visibility === 'hidden' || style.display === 'none') continue;
        const ref = 'e' + idx++;
        el.setAttribute('data-uab-ref', ref);
        const label = (
          el.getAttribute('aria-label') ||
          el.innerText ||
          el.getAttribute('placeholder') ||
          el.getAttribute('title') ||
          el.getAttribute('name') ||
          ''
        ).trim().replace(/\\s+/g, ' ').slice(0, 80);
        items.push({
          ref,
          tag: el.tagName.toLowerCase(),
          type: el.getAttribute('type') || undefined,
          role: el.getAttribute('role') || undefined,
          label,
          href: el.getAttribute('href') || undefined,
          x: Math.round(rect.x + rect.width / 2),
          y: Math.round(rect.y + rect.height / 2),
        });
      }
      const textPreview = (document.body?.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 2500);
      return {
        url: location.href,
        title: document.title,
        elementCount: items.length,
        elements: items,
        textPreview,
      };
    })()`
  );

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
    captureBeyondViewport: Boolean(fullPage),
  });
  return { data: res?.data || '' };
}

// ---------- Daemon WebSocket RPC Client ----------

function sendDaemonMsg(payload) {
  if (daemonWs && daemonWs.readyState === WebSocket.OPEN) {
    try {
      daemonWs.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

function publishDaemonStatus(type = 'status') {
  sendDaemonMsg({
    type,
    version: `bridge-browser/${APP_VERSION}`,
    attachedTabs: getAttachedTabIds(),
  });
}

async function dispatchDaemonRpc(method, params) {
  switch (method) {
    case 'browser_tabs':
      return { tabs: Array.from(tabs.values()).map(serializeTab) };
    case 'browser_open_tab': {
      const tab = createTab(params.url || 'about:blank', true);
      return { tab: serializeTab(tab) };
    }
    case 'browser_close_tab':
      closeTab(String(params.tabId));
      return { closed: String(params.tabId) };
    case 'browser_navigate':
      return navigateTab(String(params.tabId), params.url);
    case 'browser_snapshot':
      return await snapshotTab(String(params.tabId));
    case 'browser_click':
      return await clickInTab(String(params.tabId), params.target);
    case 'browser_type':
      return await typeInTab(
        String(params.tabId),
        params.target,
        params.text || '',
        Boolean(params.pressEnter)
      );
    case 'browser_scroll':
      return await scrollTab(String(params.tabId), Number(params.deltaY ?? 600));
    case 'browser_eval_js':
      return await evalInTab(String(params.tabId), params.expression);
    case 'browser_screenshot':
      return await screenshotTab(String(params.tabId), Boolean(params.fullPage));
    case 'detach_all':
      return detachAllDebuggers(params.reason || 'rpc');
    default:
      throw new Error(`Unsupported RPC method: ${method}`);
  }
}

function connectDaemonWs() {
  clearTimeout(daemonReconnectTimer);
  daemonReconnectTimer = null;
  if (daemonWs) {
    try {
      daemonWs.onclose = null;
      daemonWs.close();
    } catch {}
    daemonWs = null;
  }

  const wsBase = settings.daemonUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
  const wsUrl = `${wsBase}/ws/extension?transport=bridge-browser`;

  try {
    const socket = new WebSocket(wsUrl);
    daemonWs = socket;

    socket.onopen = () => {
      daemonConnected = true;
      daemonLastError = null;
      publishDaemonStatus('hello');
      broadcastDaemonState();
    };

    socket.onmessage = async (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (msg.type === 'event' && msg.method === 'detach_all') {
        detachAllDebuggers(msg.params?.reason || 'kill switch');
        return;
      }
      if (msg.type === 'rpc' && msg.id && msg.method) {
        try {
          const result = await dispatchDaemonRpc(msg.method, msg.params || {});
          sendDaemonMsg({ id: msg.id, result });
        } catch (err) {
          sendDaemonMsg({ id: msg.id, error: String(err?.message || err) });
        }
      }
    };

    socket.onerror = () => {
      daemonLastError = `Daemon unreachable at ${settings.daemonUrl}`;
    };

    socket.onclose = () => {
      if (daemonWs === socket) daemonWs = null;
      daemonConnected = false;
      broadcastDaemonState();
      daemonReconnectTimer = setTimeout(connectDaemonWs, 2200);
    };
  } catch (err) {
    daemonConnected = false;
    daemonLastError = String(err?.message || err);
    broadcastDaemonState();
    daemonReconnectTimer = setTimeout(connectDaemonWs, 2500);
  }
}

async function triggerGlobalKillSwitch(reason) {
  detachAllDebuggers(reason);
  try {
    await fetch(`${settings.daemonUrl}/api/kill-switch/trip`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason }),
    });
  } catch {}
  sendToChrome('browser:kill-switch-triggered', { reason });
}

// ---------- Window Creation & Downloads ----------

function createMainWindow() {
  mainWindow = new BaseWindow({
    width: 1480,
    height: 920,
    minWidth: 960,
    minHeight: 620,
    backgroundColor: '#0b0b0d',
    frame: false,
    titleBarStyle: 'hidden',
    title: 'Bridge — Universal Agent Browser',
  });

  chromeView = new WebContentsView({
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  mainWindow.contentView.addChildView(chromeView);

  const layoutChrome = () => {
    const [w, h] = mainWindow.getContentSize();
    chromeView.setBounds({ x: 0, y: 0, width: w, height: h });
  };
  layoutChrome();
  mainWindow.on('resize', () => {
    layoutChrome();
    syncActiveViewBounds();
  });

  mainWindow.on('maximize', () => sendToChrome('window:state', { maximized: true }));
  mainWindow.on('unmaximize', () => sendToChrome('window:state', { maximized: false }));

  chromeView.webContents.loadFile(path.join(__dirname, 'renderer', 'index.html'));

  chromeView.webContents.on('did-finish-load', () => {
    broadcastTabsState();
    broadcastDaemonState();
    sendToChrome('browser:bookmarks-updated', bookmarks);
    sendToChrome('browser:history-updated', historyItems.slice(0, 30));
  });

  // Track downloads cleanly
  session.defaultSession.on('will-download', (_ev, item) => {
    const entry = {
      id: `dl_${Date.now()}`,
      filename: item.getFilename(),
      url: item.getURL(),
      totalBytes: item.getTotalBytes(),
      receivedBytes: 0,
      state: 'progressing',
    };
    downloads = [entry, ...downloads].slice(0, 20);
    sendToChrome('browser:downloads-updated', downloads);
    item.on('updated', () => {
      entry.receivedBytes = item.getReceivedBytes();
      entry.totalBytes = item.getTotalBytes();
      sendToChrome('browser:downloads-updated', downloads);
    });
    item.once('done', (_e, st) => {
      entry.state = st;
      entry.savePath = item.getSavePath();
      sendToChrome('browser:downloads-updated', downloads);
    });
  });

  // Open initial tab
  const firstUrl = START_URL || (settings.startupBehavior === 'home' ? settings.homeUrl : NEWTAB_URL);
  createTab(firstUrl, true);
}

// ---------- IPC Handlers ----------

function registerIpc() {
  ipcMain.handle('window:minimize', () => mainWindow?.minimize());
  ipcMain.handle('window:maximize-toggle', () => {
    if (!mainWindow) return false;
    if (mainWindow.isMaximized()) mainWindow.unmaximize();
    else mainWindow.maximize();
    return mainWindow.isMaximized();
  });
  ipcMain.handle('window:close', () => mainWindow?.close());

  ipcMain.handle('app:get-meta', () => ({
    appVersion: APP_VERSION,
    chromium: process.versions.chrome,
    electron: process.versions.electron,
    node: process.versions.node,
    platform: process.platform,
    settings,
    bookmarks,
    history: historyItems.slice(0, 30),
    downloads,
    daemonConnected,
    attachedTabs: getAttachedTabIds(),
  }));

  ipcMain.handle('settings:update', (_ev, patch) => {
    const prevDaemon = settings.daemonUrl;
    settings = { ...settings, ...(patch || {}) };
    if (settings.daemonUrl) {
      settings.daemonUrl = settings.daemonUrl.trim().replace(/\/+$/, '');
    }
    saveJson(settingsFile, settings);
    if (settings.daemonUrl !== prevDaemon) {
      connectDaemonWs();
    }
    return settings;
  });

  ipcMain.handle('viewport:set-bounds', (_ev, bounds) => {
    if (bounds && typeof bounds.width === 'number') {
      viewportBounds = bounds;
      syncActiveViewBounds();
    }
  });

  ipcMain.handle('viewport:set-overlay', (_ev, isOpen) => {
    overlayOpen = Boolean(isOpen);
    syncActiveViewBounds();
  });

  ipcMain.handle('tabs:list', () => ({
    tabs: Array.from(tabs.values()).map(serializeTab),
    activeTabId,
  }));
  ipcMain.handle('tabs:new', (_ev, url) => serializeTab(createTab(url || NEWTAB_URL, true)));
  ipcMain.handle('tabs:select', (_ev, id) => selectTab(String(id)));
  ipcMain.handle('tabs:close', (_ev, id) => {
    closeTab(String(id));
    return true;
  });
  ipcMain.handle('tabs:navigate', (_ev, id, url) => navigateTab(String(id), url));
  ipcMain.handle('tabs:back', (_ev, id) => {
    const t = tabs.get(String(id || activeTabId));
    if (t && t.view.webContents.navigationHistory.canGoBack()) {
      t.view.webContents.navigationHistory.goBack();
    }
  });
  ipcMain.handle('tabs:forward', (_ev, id) => {
    const t = tabs.get(String(id || activeTabId));
    if (t && t.view.webContents.navigationHistory.canGoForward()) {
      t.view.webContents.navigationHistory.goForward();
    }
  });
  ipcMain.handle('tabs:reload', (_ev, id) => {
    const t = tabs.get(String(id || activeTabId));
    if (t && !t.isNewTab) t.view.webContents.reload();
  });
  ipcMain.handle('tabs:devtools', (_ev, id) => {
    const t = tabs.get(String(id || activeTabId));
    if (!t || t.isNewTab) return;
    const wc = t.view.webContents;
    if (wc.isDevToolsOpened()) wc.closeDevTools();
    else wc.openDevTools({ mode: 'detach' });
  });
  ipcMain.handle('tabs:snapshot', async (_ev, id) => {
    const tid = String(id || activeTabId);
    return await snapshotTab(tid);
  });
  ipcMain.handle('tabs:click', async (_ev, id, target) => {
    return await clickInTab(String(id || activeTabId), target);
  });
  ipcMain.handle('debugger:detach-all', () => detachAllDebuggers('manual detach'));
  ipcMain.handle('daemon:reconnect', () => {
    connectDaemonWs();
    return true;
  });

  ipcMain.handle('bookmarks:toggle', (_ev, url, title) => {
    if (!url || url === NEWTAB_URL) return bookmarks;
    const exists = bookmarks.some((b) => b.url === url);
    if (exists) {
      bookmarks = bookmarks.filter((b) => b.url !== url);
    } else {
      bookmarks = [{ id: `bm_${Date.now()}`, title: title || url, url }, ...bookmarks];
    }
    saveJson(bookmarksFile, bookmarks);
    sendToChrome('browser:bookmarks-updated', bookmarks);
    return bookmarks;
  });

  ipcMain.handle('bookmarks:remove', (_ev, id) => {
    bookmarks = bookmarks.filter((b) => b.id !== id);
    saveJson(bookmarksFile, bookmarks);
    sendToChrome('browser:bookmarks-updated', bookmarks);
    return bookmarks;
  });

  ipcMain.handle('clipboard:write', (_ev, text) => clipboard.writeText(String(text ?? '')));
  ipcMain.handle('shell:open-external', (_ev, url) => shell.openExternal(String(url)));
}

// ---------- App Lifecycle ----------

app.whenReady().then(() => {
  loadState();
  registerIpc();
  createMainWindow();
  connectDaemonWs();

  globalShortcut.register('Alt+Shift+K', () => {
    triggerGlobalKillSwitch('Global kill hotkey (Alt+Shift+K)');
  });
});

app.on('will-quit', () => {
  globalShortcut.unregisterAll();
  detachAllDebuggers('browser quit');
  if (daemonWs) {
    try {
      daemonWs.close();
    } catch {}
  }
});

app.on('window-all-closed', () => {
  app.quit();
});
