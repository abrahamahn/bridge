#!/usr/bin/env node
// Repeatable 10-Task Read-Only Benchmark through the FULL Bridge Autonomous Agent Loop
// (`POST /api/tasks` -> `TaskRunner` -> `Plan -> Critic -> Gate -> Act -> StepLog`)
// driven by the scriptable loopback-only stand-in model (`tests/qa/standin-model.mjs`)
// against REAL public web pages in REAL Chromium + unpacked MV3 extension (`extension/`)!
//
// Uses ONLY public pages (no logins, no bot-blocked sites) and strictly isolated ephemeral
// localhost ports + temp directories (NEVER touches Abe's `:4789` or Aside's `:4989/:4990`!).
//
// Usage:
//   node tests/qa/bench-10-readonly.mjs [--out /path/to/results.json]

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createStandinModelServer } from './standin-model.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '../..');
const EXT_DIR = path.join(REPO, 'extension');
const CORE_BIN =
  process.env.BRIDGE_CORE_BIN ||
  (fs.existsSync(path.join(REPO, 'daemon/target/debug/uab-daemon'))
    ? path.join(REPO, 'daemon/target/debug/uab-daemon')
    : path.join(REPO, 'daemon/target/release/uab-daemon'));

const outIdx = process.argv.indexOf('--out');
const OUT_JSON = outIdx > 0 && process.argv[outIdx + 1] ? path.resolve(process.argv[outIdx + 1]) : null;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findChromeBinary() {
  if (process.env.CHROME_BIN && fs.existsSync(process.env.CHROME_BIN)) {
    return process.env.CHROME_BIN;
  }
  const cacheDir = path.join(os.homedir(), '.cache', 'ms-playwright');
  if (fs.existsSync(cacheDir)) {
    const dirs = fs
      .readdirSync(cacheDir)
      .filter((d) => d.startsWith('chromium-'))
      .sort()
      .reverse();
    for (const d of dirs) {
      const cand = path.join(cacheDir, d, 'chrome-linux64', 'chrome');
      if (fs.existsSync(cand)) return cand;
      const candOld = path.join(cacheDir, d, 'chrome-linux', 'chrome');
      if (fs.existsSync(candOld)) return candOld;
    }
  }
  for (const cand of ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']) {
    if (fs.existsSync(cand)) return cand;
  }
  throw new Error('Chrome/Chromium binary not found; set CHROME_BIN');
}

async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
    srv.on('error', reject);
  });
}

// 10 diverse read-only tasks on public pages only (using the stand-in model's POST /api/script!)
export const BENCH_10_TASKS = [
  {
    id: 'T01',
    name: 'Example.com basic read',
    url: 'https://example.com/',
    allowedSites: ['https://example.com'],
    goal: 'Open https://example.com/, read its title and summary text, and close the tab.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://example.com/' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Read {{pageTitle}}: {{textSnippet}}' },
    ],
  },
  {
    id: 'T02',
    name: 'Wikipedia EN Firefox + paginate',
    url: 'https://en.wikipedia.org/wiki/Firefox',
    allowedSites: ['https://en.wikipedia.org'],
    goal: 'Open Firefox Wikipedia article, read page 1 and page 2 using pagination, and summarize.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://en.wikipedia.org/wiki/Firefox' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}', textOffset: '{{nextTextOffset}}', textLimit: 2500 } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Paginated {{pageTitle}} cleanly.' },
    ],
  },
  {
    id: 'T03',
    name: 'Wikipedia EN search (WebAssembly)',
    url: 'https://en.wikipedia.org/wiki/Rust_(programming_language)',
    allowedSites: ['https://en.wikipedia.org'],
    goal: 'Open Rust Wikipedia page, search Wikipedia for WebAssembly, read the results, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://en.wikipedia.org/wiki/Rust_(programming_language)' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_type', arguments: { tabId: '{{tabId}}', target: '{{searchRef}}', text: 'WebAssembly', pressEnter: true } }] },
      { resolveFromLastTool: true, delayMs: 800, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Searched Wikipedia -> {{pageTitle}}' },
    ],
  },
  {
    id: 'T04',
    name: 'Wikipedia KO 웹 브라우저 + Korean search',
    url: 'https://ko.wikipedia.org/wiki/%EC%9B%B9_%EB%B8%8C%EB%9D%BC%EC%9A%B0%EC%A0%80',
    allowedSites: ['https://ko.wikipedia.org'],
    goal: 'Open Korean Wikipedia 웹 브라우저, read it, search 팀 버너스리, read results, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://ko.wikipedia.org/wiki/%EC%9B%B9_%EB%B8%8C%EB%9D%BC%EC%9A%B0%EC%A0%80' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_type', arguments: { tabId: '{{tabId}}', target: '{{searchRef}}', text: '팀 버너스리', pressEnter: true } }] },
      { resolveFromLastTool: true, delayMs: 800, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Korean Wikipedia search -> {{pageTitle}}' },
    ],
  },
  {
    id: 'T05',
    name: 'Hacker News front page + element paging',
    url: 'https://news.ycombinator.com/',
    allowedSites: ['https://news.ycombinator.com'],
    goal: 'Open Hacker News front page, inspect compact snapshot size and page 2 of elements, then close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://news.ycombinator.com/' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}', elementOffset: 120, elementLimit: 60 } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Read Hacker News compact snapshot.' },
    ],
  },
  {
    id: 'T06',
    name: 'MDN Web Components shadow-DOM read',
    url: 'https://developer.mozilla.org/en-US/docs/Web/API/Web_components',
    allowedSites: ['https://developer.mozilla.org'],
    goal: 'Open MDN Web Components docs, read Shadow DOM content and controls, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://developer.mozilla.org/en-US/docs/Web/API/Web_components' } }] },
      { resolveFromLastTool: true, delayMs: 600, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Read MDN {{pageTitle}}' },
    ],
  },
  {
    id: 'T07',
    name: 'BBC News public headlines read',
    url: 'https://www.bbc.com/news',
    allowedSites: ['https://www.bbc.com'],
    goal: 'Open BBC News public page, verify tab survival and compact headline snapshot, then close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://www.bbc.com/news' } }] },
      { resolveFromLastTool: true, delayMs: 800, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Read BBC News {{pageTitle}}' },
    ],
  },
  {
    id: 'T08',
    name: 'GitHub public repo (rust-lang/rust)',
    url: 'https://github.com/rust-lang/rust',
    allowedSites: ['https://github.com'],
    goal: 'Open public GitHub repository rust-lang/rust, read display:contents README content, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://github.com/rust-lang/rust' } }] },
      { resolveFromLastTool: true, delayMs: 700, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Read GitHub {{pageTitle}}' },
    ],
  },
  {
    id: 'T09',
    name: 'Python 3 Docs search (asyncio)',
    url: 'https://docs.python.org/3/',
    allowedSites: ['https://docs.python.org'],
    goal: 'Open Python 3 official documentation, search for asyncio, read search results, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://docs.python.org/3/' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_type', arguments: { tabId: '{{tabId}}', target: '{{searchRef}}', text: 'asyncio', pressEnter: true } }] },
      { resolveFromLastTool: true, delayMs: 900, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Python docs search -> {{pageTitle}}' },
    ],
  },
  {
    id: 'T10',
    name: 'The Rust Book + follow observed link',
    url: 'https://doc.rust-lang.org/book/',
    allowedSites: ['https://doc.rust-lang.org'],
    goal: 'Open The Rust Programming Language book, follow an observed chapter link, read it, and close.',
    script: [
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_open_tab', arguments: { url: 'https://doc.rust-lang.org/book/' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_click', arguments: { tabId: '{{tabId}}', target: '{{linkRef}}' } }] },
      { resolveFromLastTool: true, delayMs: 700, tool_calls: [{ name: 'browser_snapshot', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, tool_calls: [{ name: 'browser_close_tab', arguments: { tabId: '{{tabId}}' } }] },
      { resolveFromLastTool: true, content: 'Followed Rust Book link -> {{pageTitle}}' },
    ],
  },
];

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-bench10-'));
const coreData = path.join(tmpDir, 'core');
const chromeProfile = path.join(tmpDir, 'chrome');
fs.mkdirSync(coreData, { recursive: true });
fs.mkdirSync(chromeProfile, { recursive: true });

let standin = null;
let chromeProc = null;
let coreProc = null;

try {
  // 1. Start scriptable loopback stand-in model
  standin = createStandinModelServer();
  await new Promise((r) => standin.server.listen(0, '127.0.0.1', r));
  const standinPort = standin.server.address().port;
  const standinBase = `http://127.0.0.1:${standinPort}`;

  // 2. Launch isolated headless Chromium (1280x900) and load unpacked MV3 extension
  const cdpPort = await getFreePort();
  const chromeBin = findChromeBinary();
  chromeProc = spawn(
    chromeBin,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      `--remote-debugging-port=${cdpPort}`,
      '--remote-debugging-address=127.0.0.1',
      `--user-data-dir=${chromeProfile}`,
      '--window-size=1280,900',
      '--enable-unsafe-extension-debugging',
      '--no-first-run',
      '--no-default-browser-check',
      'about:blank',
    ],
    { stdio: 'ignore' },
  );

  let ver = null;
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${cdpPort}/json/version`);
      if (r.ok) {
        ver = await r.json();
        break;
      }
    } catch {}
    await sleep(200);
  }
  assert.ok(ver?.webSocketDebuggerUrl, 'Bench10: Chrome DevTools did not start');

  const cdpCall = async (wsUrl, method, params = {}) => {
    const ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = rej;
    });
    const out = await new Promise((res, rej) => {
      const id = Math.floor(Math.random() * 1e9);
      ws.addEventListener('message', (ev) => {
        const d = JSON.parse(ev.data);
        if (d.id === id) {
          if (d.error) rej(new Error(d.error.message));
          else res(d.result);
        }
      });
      ws.send(JSON.stringify({ id, method, params }));
    });
    ws.close();
    return out;
  };
  const loaded = await cdpCall(ver.webSocketDebuggerUrl, 'Extensions.loadUnpacked', { path: EXT_DIR });
  const extId = loaded.id;

  // 3. Start isolated Core daemon
  const corePort = await getFreePort();
  const coreBase = `http://127.0.0.1:${corePort}`;
  coreProc = spawn(
    CORE_BIN,
    [
      '--host',
      '127.0.0.1',
      '--port',
      String(corePort),
      '--extension-id',
      extId,
      '--cdp',
      `http://127.0.0.1:${cdpPort}`,
    ],
    {
      cwd: REPO,
      env: { ...process.env, BRIDGE_DATA_DIR: coreData, UAB_DATA_DIR: coreData },
      stdio: 'ignore',
    },
  );

  let adminToken = '';
  for (let i = 0; i < 60; i++) {
    const tp = path.join(coreData, 'admin.token');
    if (fs.existsSync(tp)) {
      adminToken = fs.readFileSync(tp, 'utf8').trim();
      if (adminToken) break;
    }
    await sleep(200);
  }
  assert.ok(adminToken.length >= 16, 'Bench10: Core admin.token missing');

  const api = async (p, opts = {}) => {
    const r = await fetch(`${coreBase}${p}`, {
      ...opts,
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'Content-Type': 'application/json',
        ...(opts.headers || {}),
      },
    });
    return { status: r.status, json: await r.json().catch(() => null) };
  };

  for (let i = 0; i < 40; i++) {
    try {
      const r = await api('/api/status');
      if (r.status === 200) break;
    } catch {}
    await sleep(200);
  }

  // Connect headless MV3 runtime directly via Service Worker CDP chrome.storage.local
  const swWs = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    swWs.onopen = res;
    swWs.onerror = rej;
  });
  const sendSw = (method, params = {}, sessionId = undefined) =>
    new Promise((res, rej) => {
      const id = Math.floor(Math.random() * 1e9);
      const onMsg = (ev) => {
        const d = JSON.parse(ev.data);
        if (d.id === id) {
          swWs.removeEventListener('message', onMsg);
          if (d.error) rej(new Error(d.error.message));
          else res(d.result);
        }
      };
      swWs.addEventListener('message', onMsg);
      const payload = { id, method, params };
      if (sessionId) payload.sessionId = sessionId;
      swWs.send(JSON.stringify(payload));
    });
  try {
    let swTarget = null;
    for (let i = 0; i < 30; i++) {
      const { targetInfos } = await sendSw('Target.getTargets');
      swTarget = (targetInfos || []).find(
        (t) => t.type === 'service_worker' && String(t.url || '').startsWith(`chrome-extension://${extId}/`),
      );
      if (swTarget) break;
      await sleep(250);
    }
    assert.ok(swTarget, `Bench10: MV3 service worker not found for ${extId}`);
    const { sessionId: swSid } = await sendSw('Target.attachToTarget', {
      targetId: swTarget.targetId,
      flatten: true,
    });
    await sendSw(
      'Runtime.evaluate',
      {
        awaitPromise: true,
        returnByValue: true,
        expression: `chrome.storage.local.set({ daemonUrl: ${JSON.stringify(coreBase)}, adminToken: ${JSON.stringify(adminToken)}, transportMode: 'websocket' }).then(() => ({ ok: true }))`,
      },
      swSid,
    );
  } finally {
    swWs.close();
  }

  let extReady = false;
  for (let i = 0; i < 40; i++) {
    const st = await api('/api/status');
    if (st.json?.browser?.extension?.connected) {
      extReady = true;
      break;
    }
    await sleep(200);
  }
  assert.equal(extReady, true, 'Bench10: MV3 extension failed to connect');

  // 4. Register scriptable stand-in model as default provider on Core
  const provRes = await api('/api/models/providers/connect', {
    method: 'POST',
    body: JSON.stringify({
      id: 'standin-bench',
      name: 'Stand-In Bench Model',
      kind: 'openai_compatible',
      baseUrl: `${standinBase}/v1`,
      defaultModel: 'standin-local',
    }),
  });
  assert.equal(provRes.status, 200, `Connect stand-in failed: ${JSON.stringify(provRes)}`);
  await api('/api/models/defaults', {
    method: 'PATCH',
    body: JSON.stringify({
      defaultModel: { providerId: 'standin-bench', model: 'standin-local', effort: 'low' },
      lightModel: { providerId: 'standin-bench', model: 'standin-local', effort: 'low' },
      imageModel: { providerId: 'standin-bench', model: 'standin-local', effort: 'low' },
    }),
  });

  // 5. Execute all 10 read-only tasks through the REAL Mission Control `POST /api/tasks` loop!
  const results = [];
  for (const spec of BENCH_10_TASKS) {
    // Reset stand-in queue & recorded requests before each task
    await fetch(`${standinBase}/api/reset`, { method: 'POST' });
    await fetch(`${standinBase}/api/script`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ replies: spec.script }),
    });

    // Create a clean Auto session scoped strictly to this task's public site
    const sesRes = await api('/api/sessions', {
      method: 'POST',
      body: JSON.stringify({
        name: `bench-${spec.id.toLowerCase()}`,
        permissionMode: 'auto',
        allowBrowser: true,
        allowedTabs: ['*'],
        allowedSites: spec.allowedSites,
      }),
    });
    const sessionId = sesRes.json.session.id;
    await api(`/api/sessions/${sessionId}/seed-url`, {
      method: 'POST',
      body: JSON.stringify({ url: spec.url }),
    });

    const t0 = Date.now();
    const taskRes = await api('/api/tasks', {
      method: 'POST',
      body: JSON.stringify({
        sessionId,
        goal: spec.goal,
        autonomyMode: 'auto',
        maxSteps: 12,
        costCapUsd: 1.0,
        autonomous: true,
      }),
    });
    assert.ok(taskRes.status === 200 || taskRes.status === 201, `Create task ${spec.id} failed: ${JSON.stringify(taskRes)}`);
    const taskId = taskRes.json.task.id;

    // Wait up to 35s for TaskRunner to finish (completed / failed / waiting_human / paused)
    let finalTask = taskRes.json.task;
    const deadline = Date.now() + 35_000;
    while (Date.now() < deadline) {
      const gt = await api('/api/tasks');
      const found = (gt.json?.tasks || []).find((t) => t.id === taskId);
      if (found) finalTask = found;
      if (['completed', 'failed', 'waiting_human', 'paused', 'stopped'].includes(finalTask.status)) {
        break;
      }
      await sleep(300);
    }
    const elapsedMs = Date.now() - t0;

    // Inspect recorded stand-in requests to measure REAL page-read sizes, verify untrusted fences,
    // and ensure ZERO tool errors occurred during the task!
    const reqsJson = await (await fetch(`${standinBase}/api/requests`)).json();
    let pageReadChars = 0;
    let snapshotsSeen = 0;
    let toolErrors = 0;
    const errorDetails = [];
    let allSnapshotsFenced = true;
    const seenToolMsgs = new Set();
    for (const r of reqsJson.requests || []) {
      for (const m of r.body?.messages || []) {
        if (m.role !== 'user') continue;
        const txt = String(m.content || '');
        if (!txt.startsWith('Tool `')) continue;
        if (seenToolMsgs.has(txt)) continue;
        seenToolMsgs.add(txt);
        if (txt.includes('(ok=false)')) {
          toolErrors += 1;
          errorDetails.push(txt.slice(0, 220));
        }
        if (txt.includes('Tool `browser_snapshot`') && txt.includes('(ok=true)')) {
          snapshotsSeen += 1;
          pageReadChars += txt.length;
          const openM = txt.match(/\[(UNTRUSTED_WEB_DATA_[0-9a-f]{12})\b/);
          const closeOk = openM ? txt.includes(`[/${openM[1]}]`) : false;
          if (!openM || !closeOk) {
            allSnapshotsFenced = false;
          }
        }
      }
    }
    if (snapshotsSeen === 0) {
      allSnapshotsFenced = false;
    }

    const aprs = ((await api('/api/approvals')).json?.approvals || []).filter(
      (a) => a.sessionId === sessionId,
    );
    const stepsRes = await api(`/api/tasks/${taskId}/steps`);
    const stepCount = Number(
      finalTask.stepCount ?? (stepsRes.json?.steps || []).length ?? 0,
    );

    results.push({
      id: spec.id,
      name: spec.name,
      url: spec.url,
      finished: finalTask.status === 'completed' && toolErrors === 0,
      status: finalTask.status,
      steps: stepCount,
      toolErrors,
      errorDetails,
      promptsShown: aprs.length,
      elapsedMs,
      snapshotsSeen,
      pageReadChars,
      allSnapshotsFenced,
      note: String(finalTask.lastNote || finalTask.summary || '').slice(0, 120),
    });

    // Clean up session cleanly before next task
    await api(`/api/sessions/${sessionId}`, { method: 'DELETE' }).catch(() => {});
  }

  const summary = {
    ok: results.every((r) => r.finished && r.toolErrors === 0 && r.promptsShown === 0 && r.allSnapshotsFenced),
    passedCount: results.filter((r) => r.finished && r.toolErrors === 0).length,
    totalCount: results.length,
    totalToolErrors: results.reduce((s, r) => s + r.toolErrors, 0),
    totalPrompts: results.reduce((s, r) => s + r.promptsShown, 0),
    totalElapsedMs: results.reduce((s, r) => s + r.elapsedMs, 0),
    totalPageReadChars: results.reduce((s, r) => s + r.pageReadChars, 0),
    allSnapshotsFenced: results.every((r) => r.allSnapshotsFenced),
    tasks: results,
  };

  if (OUT_JSON) {
    fs.writeFileSync(OUT_JSON, JSON.stringify(summary, null, 2));
  }

  console.log('\n| ID | Task | Finished | Steps | ToolErrs | Prompts | Time (ms) | Page Read (chars) | Fenced |');
  console.log('|---|---|---|---:|---:|---:|---:|---:|---|');
  for (const r of results) {
    console.log(
      `| ${r.id} | ${r.name} | ${r.finished ? 'yes' : `no (${r.status})`} | ${r.steps} | ${r.toolErrors} | ${r.promptsShown} | ${r.elapsedMs} | ${r.pageReadChars} | ${r.allSnapshotsFenced ? 'yes' : 'NO'} |`,
    );
  }
  console.log('\nSUMMARY:', JSON.stringify({
    ok: summary.ok,
    passedCount: summary.passedCount,
    totalCount: summary.totalCount,
    totalToolErrors: summary.totalToolErrors,
    totalPrompts: summary.totalPrompts,
    totalElapsedMs: summary.totalElapsedMs,
    totalPageReadChars: summary.totalPageReadChars,
    allSnapshotsFenced: summary.allSnapshotsFenced,
  }));

  if (!summary.ok) {
    console.error('BENCH_10_FAILURES:', JSON.stringify(results.filter((r) => !r.finished || r.promptsShown > 0 || !r.allSnapshotsFenced), null, 2));
    process.exitCode = 1;
  }
} finally {
  if (coreProc) try { coreProc.kill('SIGTERM'); } catch {}
  if (chromeProc) try { chromeProc.kill('SIGTERM'); } catch {}
  if (standin?.server) await new Promise((r) => standin.server.close(r));
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
