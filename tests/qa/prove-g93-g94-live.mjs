#!/usr/bin/env node
// Live End-to-End Proof of G93 (stale Antigravity lsAddress rediscovery & offline recovery)
// and G94 (multi-turn Aside inspect history preserving a tagged `[re msg_...]` reply hidden
// behind a later untagged turn) against the REAL compiled Relay daemon (`dist/cli.js serve`)!
//
// Runs completely isolated on ephemeral localhost ports (`port: 0`) and a temp data dir —
// NEVER touches Abe's `:4789` OR Aside's `:4989/:4990` QA stack!
//
// Usage:
//   node tests/qa/prove-g93-g94-live.mjs

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '../..');
const RELAY_CLI = path.join(REPO, 'dist/cli.js');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

async function startFakeAntigravityServer(csrfToken, convId) {
  const pushed = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c.toString('utf8')));
    req.on('end', () => {
      if (req.headers['x-antigravity-csrf-token'] !== csrfToken) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.url === '/product.v1.ConversationService/ListConversations') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ conversations: [{ id: convId, title: 'g93-live' }] }));
        return;
      }
      if (req.url === '/product.v1.ConversationService/GetConversation') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ conversation: { id: convId, title: 'g93-live' } }));
        return;
      }
      if (req.url === '/push') {
        const parsed = JSON.parse(raw || '{}');
        pushed.push({ ...parsed, at: new Date().toISOString() });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    port,
    address: `127.0.0.1:${port}`,
    pushed,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-g93-g94-live-'));
const dataDir = path.join(tmpDir, 'relay-data');
fs.mkdirSync(dataDir, { recursive: true });
const asideStatePath = path.join(tmpDir, 'aside-state.json');
const fakeAgentApiPath = path.join(tmpDir, 'fake-agentapi.mjs');
const fakeAsideBinPath = path.join(tmpDir, 'fake-aside.mjs');

const CSRF = 'csrf_live_g93_proof_token_9988';
const CONV_ID = 'conv_g93_live_proof';
const ASIDE_SID = 'aside_g94_live_proof';

// Executable fake `agentapi` matching AntigravityAdapter CLI invocation:
//   agentapi [flags...] <conversationId> <prompt>
// Reads ANTIGRAVITY_LS_ADDRESS and ANTIGRAVITY_CSRF_TOKEN from env set by AntigravityAdapter!
fs.writeFileSync(
  fakeAgentApiPath,
  `#!/usr/bin/env node
const args = process.argv.slice(2);
const convId = args[args.length - 2] || '';
const prompt = args[args.length - 1] || '';
const lsAddr = process.env.ANTIGRAVITY_LS_ADDRESS || '';
const csrf = process.env.ANTIGRAVITY_CSRF_TOKEN || '';
if (!lsAddr) {
  console.error('missing ANTIGRAVITY_LS_ADDRESS');
  process.exit(1);
}
try {
  const res = await fetch('http://' + lsAddr + '/push', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-antigravity-csrf-token': csrf,
    },
    body: JSON.stringify({ conversationId: convId, prompt }),
  });
  if (!res.ok) {
    console.error('HTTP ' + res.status);
    process.exit(1);
  }
  console.log('pushed ok');
  process.exit(0);
} catch (err) {
  const cause = err && err.cause ? (err.cause.code || err.cause.message || String(err.cause)) : '';
  console.error('connect ' + cause + ' ' + lsAddr + ': ' + (err && err.message ? err.message : String(err)));
  process.exit(1);
}
`,
  { mode: 0o755 },
);

// Executable fake `aside` CLI implementing `session list --json`, `session inspect --json <id>`,
// `session resume <id> <prompt>`, and `session queue <id> <prompt>`!
// When `session resume` receives a `[Bridge msg msg_...]`, it IMMEDIATELY writes TWO assistant
// turns into multi-turn history:
//   Turn 1 (older, tagged):   "[re <msgId>] G94_LIVE_VERIFIED_HIDDEN_REPLY"
//   Turn 2 (newer, untagged): "G94_UNRELATED_LATER_TURN_MUST_NOT_LEAK"
fs.writeFileSync(
  fakeAsideBinPath,
  `#!/usr/bin/env node
import fs from 'node:fs';
const statePath = process.env.FAKE_ASIDE_STATE;
const readState = () => JSON.parse(fs.readFileSync(statePath, 'utf8'));
const writeState = (s) => fs.writeFileSync(statePath, JSON.stringify(s, null, 2));
const args = process.argv.slice(2);
const sub = args[0] === 'session' ? args[1] : '';
const st = readState();

if (sub === 'list') {
  console.log(JSON.stringify({
    sessions: [{
      id: st.sessionId,
      title: 'g94-live-aside',
      status: st.status,
      revision: st.revision,
      updatedAt: st.updatedAt,
      createdAt: st.createdAt,
    }]
  }));
  process.exit(0);
}
if (sub === 'inspect') {
  console.log(JSON.stringify({
    session: {
      id: st.sessionId,
      title: 'g94-live-aside',
      status: st.status,
      revision: st.revision,
      updatedAt: st.updatedAt,
      messages: st.messages,
    },
    answer: st.latestAnswer,
    messages: st.messages,
  }));
  process.exit(0);
}
if (sub === 'resume' || sub === 'queue') {
  const prompt = args[args.length - 1] || '';
  const m = prompt.match(/\\[Bridge msg (msg_[a-zA-Z0-9_-]+)/);
  const msgId = m ? m[1] : 'msg_unknown';
  st.revision += 1;
  st.updatedAt = new Date().toISOString();
  st.messages.push({ role: 'user', content: prompt });
  // Turn 1: the tagged reply to Antigravity's message ([re msgId] alone on first line per G17!)
  st.messages.push({ role: 'assistant', content: '[re ' + msgId + ']\\nG94_LIVE_VERIFIED_HIDDEN_REPLY for ' + msgId });
  // Turn 2: a LATER untagged assistant turn that hides Turn 1 behind latestAnswer!
  const laterUntagged = 'G94_UNRELATED_LATER_TURN_MUST_NOT_LEAK';
  st.messages.push({ role: 'assistant', content: laterUntagged });
  st.latestAnswer = laterUntagged;
  st.status = 'idle';
  writeState(st);
  console.log(JSON.stringify({ ok: true, msgId }));
  process.exit(0);
}
console.error('unsupported fake-aside command: ' + args.join(' '));
process.exit(1);
`,
  { mode: 0o755 },
);

fs.writeFileSync(
  asideStatePath,
  JSON.stringify(
    {
      sessionId: ASIDE_SID,
      status: 'idle',
      revision: 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      latestAnswer: '',
      messages: [],
    },
    null,
    2,
  ),
);

let srvA = null;
let srvB = null;
let relayProc = null;

try {
  srvA = await startFakeAntigravityServer(CSRF, CONV_ID);
  const relayPort = await getFreePort();
  const relayBase = `http://127.0.0.1:${relayPort}`;

  // Seed runtime.json pointing to Fake Antigravity Server A initially
  const runtimeJsonPath = path.join(dataDir, 'runtime.json');
  fs.writeFileSync(
    runtimeJsonPath,
    JSON.stringify({
      lsAddress: srvA.address,
      csrfToken: CSRF,
      updatedAt: new Date().toISOString(),
    }),
  );

  // Start the REAL compiled Relay daemon (`dist/cli.js serve`)
  let relayLog = '';
  relayProc = spawn(
    process.execPath,
    [RELAY_CLI, 'serve', '--host', '127.0.0.1', '--port', String(relayPort)],
    {
      cwd: REPO,
      env: {
        ...process.env,
        BRIDGE_DATA_DIR: dataDir,
        ANTIGRAVITY_LS_ADDRESS: srvA.address,
        ANTIGRAVITY_CSRF_TOKEN: CSRF,
        ANTIGRAVITY_AGENTAPI_BIN: fakeAgentApiPath,
        ASIDE_BIN: fakeAsideBinPath,
        FAKE_ASIDE_STATE: asideStatePath,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  relayProc.stdout.on('data', (d) => (relayLog += d.toString('utf8')));
  relayProc.stderr.on('data', (d) => (relayLog += d.toString('utf8')));

  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${relayBase}/api/health`);
      if (r.ok) break;
    } catch {}
    await sleep(200);
  }
  const adminToken = fs.readFileSync(path.join(dataDir, 'admin.token'), 'utf8').trim();
  const api = async (p, opts = {}) => {
    const r = await fetch(`${relayBase}${p}`, {
      ...opts,
      headers: {
        Authorization: `Bearer ${adminToken}`,
        'Content-Type': 'application/json',
        ...(opts.headers || {}),
      },
    });
    return { status: r.status, json: await r.json().catch(() => null) };
  };

  // Create bidirectional binding between Fake Antigravity (CONV_ID) and Fake Aside (ASIDE_SID)
  const bindRes = await api('/api/bindings', {
    method: 'POST',
    body: JSON.stringify({
      name: 'g93-g94-live',
      leftApp: 'antigravity',
      leftSessionId: CONV_ID,
      leftTitle: 'g93-live',
      rightApp: 'aside',
      rightSessionId: ASIDE_SID,
      rightTitle: 'g94-live-aside',
      direction: 'bidirectional',
      agyDeliveryMode: 'push',
      asideDeliveryMode: 'push_resume',
    }),
  });
  assert.equal(bindRes.status, 201, `Bind failed: ${JSON.stringify(bindRes)}`);
  const bindingId = bindRes.json.binding.id;

  // =========================================================================
  // PROOF 1 — G93: Move fake Antigravity server from Port A -> dead -> Port B!
  // =========================================================================
  // Shut down Server A so port A refuses connections (ECONNREFUSED)
  await srvA.close();
  srvA = null;

  // Send message to Antigravity while Server A is dead
  const sendOffline = await api(`/api/bindings/${bindingId}/send`, {
    method: 'POST',
    body: JSON.stringify({
      recipient: 'antigravity',
      body: 'G93_LIVE_QUEUED_WHILE_PORT_MOVED',
    }),
  });
  assert.equal(sendOffline.status, 200, `Send->Agy failed: ${JSON.stringify(sendOffline)}`);
  const g93MsgId = sendOffline.json.messages?.[0]?.id || sendOffline.json.message?.id;

  // Wait for DeliveryWorker / /api/status to hit ECONNREFUSED on dead Port A
  let statusOffline = null;
  for (let i = 0; i < 25; i++) {
    const st = await api('/api/status');
    if (st.json?.antigravity?.antigravityRunning === false) {
      statusOffline = st.json;
      break;
    }
    await sleep(300);
  }
  assert.ok(
    statusOffline?.antigravity?.antigravityRunning === false &&
      /not running/i.test(statusOffline?.antigravity?.statusNotice || ''),
    `G93 FAIL: /api/status did not report Antigravity offline: ${JSON.stringify(statusOffline)}`,
  );

  // Confirm message is STILL queued (not failed!) while Antigravity is offline
  const msgsWhileOffline = (await api(`/api/bindings/${bindingId}/messages`)).json.messages;
  const g93RowOffline = msgsWhileOffline.find((m) => m.id === g93MsgId);
  assert.equal(
    g93RowOffline?.deliveryState,
    'queued',
    `G93 FAIL: offline message should stay queued, got: ${JSON.stringify(g93RowOffline)}`,
  );

  // Now start Fake Antigravity Server B on a BRAND-NEW port, update runtime.json, and check in!
  srvB = await startFakeAntigravityServer(CSRF, CONV_ID);
  fs.writeFileSync(
    runtimeJsonPath,
    JSON.stringify({
      lsAddress: srvB.address,
      csrfToken: CSRF,
      updatedAt: new Date().toISOString(),
    }),
  );

  // Wait for DeliveryWorker to rediscover Server B from runtime.json and deliver ONCE!
  let deliveredOnB = false;
  for (let i = 0; i < 40; i++) {
    if (srvB.pushed.some((p) => p.prompt.includes('G93_LIVE_QUEUED_WHILE_PORT_MOVED'))) {
      deliveredOnB = true;
      break;
    }
    await sleep(300);
  }
  assert.equal(deliveredOnB, true, `G93 FAIL: Server B (${srvB.address}) never received queued message!`);
  await sleep(2500); // wait another poll tick to prove ZERO duplicate deliveries!
  const g93HitsOnB = srvB.pushed.filter((p) => p.prompt.includes('G93_LIVE_QUEUED_WHILE_PORT_MOVED'));
  assert.equal(g93HitsOnB.length, 1, `G93 FAIL: expected exactly 1 delivery on Server B, got ${g93HitsOnB.length}`);
  const statusOnline = (await api('/api/status')).json;
  assert.equal(statusOnline?.antigravity?.antigravityRunning, true, `G93 FAIL: /api/status stayed offline after recovery: ${JSON.stringify(statusOnline?.antigravity)}`);

  // =========================================================================
  // PROOF 2 — G94: Hide a tagged `[re msg_...]` reply behind a newer untagged turn!
  // =========================================================================
  const sendToAside = await api(`/api/bindings/${bindingId}/send`, {
    method: 'POST',
    body: JSON.stringify({
      recipient: 'aside',
      body: 'G94_LIVE_TRIGGER_HIDDEN_REPLY',
    }),
  });
  assert.equal(sendToAside.status, 200, `Send->Aside failed: ${JSON.stringify(sendToAside)}`);
  const g94TriggerId = sendToAside.json.messages?.[0]?.id || sendToAside.json.message?.id;

  // Fake Aside writes Turn 1 (`[re <g94TriggerId>] G94_LIVE_VERIFIED_HIDDEN_REPLY`) AND
  // immediately hides it behind Turn 2 (`G94_UNRELATED_LATER_TURN_MUST_NOT_LEAK`).
  // Wait for VerificationAutoWatcher to extract Turn 1 and relay it to Server B!
  let g94Delivered = false;
  for (let i = 0; i < 40; i++) {
    if (srvB.pushed.some((p) => p.prompt.includes('G94_LIVE_VERIFIED_HIDDEN_REPLY'))) {
      g94Delivered = true;
      break;
    }
    await sleep(300);
  }
  assert.equal(g94Delivered, true, `G94 FAIL: hidden tagged reply for ${g94TriggerId} was never relayed to Server B!`);
  await sleep(2500); // wait another poll tick to confirm zero leakage and zero duplicates
  const g94TaggedHits = srvB.pushed.filter((p) => p.prompt.includes('G94_LIVE_VERIFIED_HIDDEN_REPLY'));
  const g94LeakedUntagged = srvB.pushed.filter((p) => p.prompt.includes('G94_UNRELATED_LATER_TURN_MUST_NOT_LEAK'));
  assert.equal(g94TaggedHits.length, 1, `G94 FAIL: expected 1 tagged relay, got ${g94TaggedHits.length}`);
  assert.equal(g94LeakedUntagged.length, 0, `G94 FAIL: untagged later turn leaked! ${JSON.stringify(g94LeakedUntagged)}`);

  const auditEvents = (await api('/api/audit?limit=40')).json.events || [];
  const offlineAudits = auditEvents.filter((e) => e.eventType === 'antigravity_offline').length;
  const onlineAudits = auditEvents.filter((e) => e.eventType === 'antigravity_online').length;

  console.log(
    JSON.stringify(
      {
        ok: true,
        relayPort,
        g93: {
          movedToPort: srvB.port,
          offlineDetected: true,
          offlineNotice: statusOffline.antigravity.statusNotice,
          stayedQueuedWhileOffline: true,
          rediscoveredAndDeliveredCount: g93HitsOnB.length,
          recoveredOnline: statusOnline.antigravity.antigravityRunning === true,
          offlineAuditRows: offlineAudits,
          onlineAuditRows: onlineAudits,
        },
        g94: {
          triggerMessageId: g94TriggerId,
          hiddenTaggedReplyDeliveredCount: g94TaggedHits.length,
          laterUntaggedTurnLeakedCount: g94LeakedUntagged.length,
        },
      },
      null,
      2,
    ),
  );
} finally {
  if (relayProc) {
    try {
      relayProc.kill('SIGTERM');
    } catch {}
  }
  if (srvA) await srvA.close().catch(() => {});
  if (srvB) await srvB.close().catch(() => {});
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
