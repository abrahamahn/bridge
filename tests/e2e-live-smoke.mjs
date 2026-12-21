#!/usr/bin/env node
/**
 * Live End-to-End Verification Suite against REAL compiled production binaries:
 *   - TypeScript Relay (`dist/cli.js serve`) on ephemeral port 4791
 *   - Rust Bridge Core (`daemon/target/release/uab-daemon`) on ephemeral port 4891
 *
 * Verifies LIVE over real localhost TCP sockets (without touching user ports 4789/4890 or ~/.uab):
 *   1. S0/R5/M1/M2/N2/N4 security headers, HttpOnly cookie login, Tailscale Serve/proxy header rejection
 *   2. Real WebCrypto ECDSA P-256 (`crypto.subtle`) <-> Rust `ring` B1–B5 mobile pairing & signed approvals
 *   3. Live S1 Class-X shell flow: blocked -> phone signs P-256 approval -> runs ONCE -> blocked on replay!
 *   4. Live S2 hard denylist & wildcard rejection + H3/R15 TOOL_DISABLED + live StepLog recording
 *   5. Authenticated `/relay/*` Rust-to-Relay reverse proxy
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const RELAY_PORT = 14791;
const CORE_PORT = 14891;
const RELAY_BASE = `http://127.0.0.1:${RELAY_PORT}`;
const CORE_BASE = `http://127.0.0.1:${CORE_PORT}`;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-live-e2e-'));
const relayDataDir = path.join(tmpDir, 'relay-data');
const coreDataDir = path.join(tmpDir, 'core-data');
const workDir = path.join(tmpDir, 'workspace');
fs.mkdirSync(relayDataDir, { recursive: true });
fs.mkdirSync(coreDataDir, { recursive: true });
fs.mkdirSync(workDir, { recursive: true });

function bytesToB64(buf) {
  return Buffer.from(buf).toString('base64');
}

async function waitForHealth(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const coreBin = fs.existsSync('daemon/target/release/uab-daemon')
  ? 'daemon/target/release/uab-daemon'
  : 'daemon/target/debug/uab-daemon';

const procs = [];
try {
  console.log(`Starting live ephemeral Relay (:${RELAY_PORT}) and Bridge Core (${coreBin} :${CORE_PORT})...`);

  const relayProc = spawn('node', ['dist/cli.js', 'serve', '--port', String(RELAY_PORT)], {
    env: { ...process.env, AGASIDE_BRIDGE_DATA_DIR: relayDataDir },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  procs.push(relayProc);

  const coreProc = spawn(
    coreBin,
    ['--port', String(CORE_PORT), '--relay-upstream', RELAY_BASE],
    {
      env: { ...process.env, BRIDGE_DATA_DIR: coreDataDir, UAB_DATA_DIR: coreDataDir },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  procs.push(coreProc);

  const [relayHealth, coreHealth] = await Promise.all([
    waitForHealth(`${RELAY_BASE}/api/health`),
    waitForHealth(`${CORE_BASE}/api/health`),
  ]);
  assert.equal(relayHealth.ok, true);
  assert.equal(coreHealth.ok, true);
  console.log('[OK] Both binaries booted cleanly');

  const coreAdminToken = fs.readFileSync(path.join(coreDataDir, 'admin.token'), 'utf8').trim();
  assert.ok(coreAdminToken.startsWith('adm_'));

  // 1. Security headers, M1 (no leaked token in HTML), N4 CSP, N2 Tailscale/proxy login rejection
  const idxRes = await fetch(`${CORE_BASE}/`);
  assert.equal(idxRes.status, 200);
  const idxHtml = await idxRes.text();
  assert.ok(!idxHtml.includes(coreAdminToken), 'index.html must never embed admin token');
  assert.equal(idxRes.headers.get('x-frame-options'), 'DENY');
  assert.equal(idxRes.headers.get('referrer-policy'), 'no-referrer');
  assert.ok(idxRes.headers.get('content-security-policy')?.includes("connect-src 'self'"));
  assert.ok(!idxRes.headers.get('content-security-policy')?.includes('ws:'));

  assert.equal((await fetch(`${CORE_BASE}/api/status`)).status, 401);
  assert.equal(
    (await fetch(`${CORE_BASE}/api/status`, {
      headers: { Authorization: `Bearer ${coreAdminToken}`, Origin: 'https://evil.example' },
    })).status,
    403,
  );
  assert.equal(
    (await fetch(`${CORE_BASE}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '100.64.0.9' },
      body: JSON.stringify({ adminToken: coreAdminToken }),
    })).status,
    403,
  );

  // M1 HttpOnly SameSite=Strict cookie login
  const loginRes = await fetch(`${CORE_BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ adminToken: coreAdminToken }),
  });
  assert.equal(loginRes.status, 200);
  const setCookie = loginRes.headers.get('set-cookie') || '';
  assert.ok(setCookie.includes('HttpOnly') && setCookie.includes('SameSite=Strict'));
  const cookiePair = setCookie.split(';')[0];

  // Mobile PWA static assets served cleanly
  for (const asset of ['/mobile.html', '/mobile.js', '/manifest.json']) {
    const r = await fetch(`${CORE_BASE}${asset}`);
    assert.equal(r.status, 200, `Expected 200 for ${asset}`);
  }
  console.log('[OK] Security headers, HttpOnly cookie auth, N2 proxy block, and Mobile PWA assets verified');

  // 2. Authenticated /relay/* reverse proxy to live TS Relay
  const proxyHealth = await fetch(`${CORE_BASE}/relay/api/health`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(proxyHealth.status, 200);
  assert.equal((await proxyHealth.json()).ok, true);
  console.log('[OK] Authenticated Rust -> Relay reverse proxy verified live');

  // 3. S2 wildcard forbidden via API + create real Auto session scoped to workDir
  const badSes = await fetch(`${CORE_BASE}/api/sessions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ name: 'bad', allowedPaths: ['*'] }),
  });
  assert.equal(badSes.status, 400);

  const createSes = await fetch(`${CORE_BASE}/api/sessions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({
      name: 'e2e-agent',
      permissionMode: 'auto',
      allowBrowser: true,
      allowOsFs: true,
      allowOsShell: true,
      allowBridge: true,
      allowedPaths: [workDir],
    }),
  });
  assert.equal(createSes.status, 201);
  const ses = (await createSes.json()).session;

  async function mcpCall(name, args) {
    const r = await fetch(`${CORE_BASE}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-UAB-Session-Token': ses.token,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: Math.floor(Math.random() * 100000),
        method: 'tools/call',
        params: { name, arguments: args },
      }),
    });
    assert.equal(r.status, 200);
    return (await r.json()).result;
  }

  // Start a tracked task so live StepLog records every action below
  const taskStart = await mcpCall('task_run', { goal: 'Live E2E shell & security check', recordReplay: true });
  assert.equal(taskStart.isError, false);
  const taskId = JSON.parse(taskStart.content[0].text).task.id;

  // H3/R15: browser_eval_js disabled by default
  const evalRes = await mcpCall('browser_eval_js', { tabId: '1', expression: '1+1' });
  assert.equal(evalRes.isError, true);
  assert.ok(evalRes.content[0].text.includes('TOOL_DISABLED'));

  // S2: reading admin.token denied even though it's in the same parent tmpDir
  const fsDeny = await mcpCall('os_fs_read', { path: path.join(coreDataDir, 'admin.token') });
  assert.equal(fsDeny.isError, true);
  assert.ok(fsDeny.content[0].text.includes('FS_HARD_DENYLIST'));
  console.log('[OK] Live MCP H3/R15 and S2 hard denylist verified');

  // 4. REAL WebCrypto ECDSA P-256 Mobile Pairing + S1 Shell Approval Flow!
  const pairStartRes = await fetch(`${CORE_BASE}/api/mobile/pair/b1/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: '{}',
  });
  const pairCode = (await pairStartRes.json()).pairing.code;

  // Generate real WebCrypto ECDSA P-256 keypair (exact same API as mobile.js in Safari/Chrome!)
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  );
  const pubRaw = await crypto.subtle.exportKey('raw', kp.publicKey);
  const pubB64 = bytesToB64(pubRaw);

  const redeemRes = await fetch(`${CORE_BASE}/api/mobile/pair/b1/redeem`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      expectedCodeId: pairCode,
      submittedCode: pairCode,
      deviceName: 'WebCrypto E2E iPhone',
      algo: 'ecdsa_p256',
      publicKeyB64: pubB64,
    }),
  });
  assert.equal(redeemRes.status, 201);
  const device = (await redeemRes.json()).device;
  assert.equal(device.desktopConfirmed, false);

  async function signP256(msg) {
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.privateKey,
      new TextEncoder().encode(msg),
    );
    return bytesToB64(sig);
  }

  // Unconfirmed phone CANNOT fetch pending cards
  const ts1 = Math.floor(Date.now() / 1000);
  const unconfPending = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts1),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts1}`),
    },
  });
  assert.equal(unconfPending.status, 403);

  // Desktop confirms phone
  const confRes = await fetch(`${CORE_BASE}/api/mobile/pair/b1/confirm`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ deviceId: device.deviceId }),
  });
  assert.equal(confRes.status, 200);

  // S1: Auto-mode os_shell_run BLOCKED and creates approval card
  const exactCmd = 'echo bridge_live_p256_ok';
  const shellBlocked = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellBlocked.isError, true);
  assert.ok(shellBlocked.content[0].text.includes('OS_SHELL_APPROVAL_REQUIRED'));

  // Confirmed phone fetches pending approval cards with signed P-256 View headers!
  const ts2 = Math.floor(Date.now() / 1000);
  const pendRes = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts2),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts2}`),
    },
  });
  assert.equal(pendRes.status, 200);
  const cards = (await pendRes.json()).cards;
  assert.equal(cards.length, 1);
  const { card, cardHash } = cards[0];

  // Phone signs canonical card approval with WebCrypto ECDSA P-256 and submits!
  const ts3 = Math.floor(Date.now() / 1000);
  const signPayload = `${card.approvalId}|${card.nonce}|approved|${cardHash}|${ts3}`;
  const sigB64 = await signP256(signPayload);
  const submitApr = await fetch(`${CORE_BASE}/api/mobile/signed-approval`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: device.deviceId,
      approvalId: card.approvalId,
      nonce: card.nonce,
      decision: 'approved',
      cardHash,
      tsUnix: ts3,
      signatureB64: sigB64,
    }),
  });
  assert.equal(submitApr.status, 200, `Signed approval failed: ${await submitApr.clone().text()}`);

  // Now the EXACT approved shell command executes ONCE!
  const shellOk = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellOk.isError, false, `Expected approved shell to run: ${shellOk.content[0].text}`);
  assert.ok(shellOk.content[0].text.includes('bridge_live_p256_ok'));

  // Repeating immediately MUST fail (single-use SH-1)!
  const shellReplay = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellReplay.isError, true);
  assert.ok(shellReplay.content[0].text.includes('OS_SHELL_APPROVAL_REQUIRED'));
  console.log('[OK] Live WebCrypto ECDSA P-256 <-> Rust ring B1-B5 + S1 single-use shell execution verified!');

  // Verify live StepLog recorded every tool call AND decrypted replay frame works via API
  const stepsRes = await fetch(`${CORE_BASE}/api/tasks/${encodeURIComponent(taskId)}/steps`, {
    headers: { Cookie: cookiePair },
  });
  const stepsData = await stepsRes.json();
  assert.ok(stepsData.steps.length >= 4, `Expected >= 4 live StepLog rows, got ${stepsData.steps.length}`);
  assert.ok(stepsData.steps.some((s) => s.tool === 'os_shell_run' && s.approvalId === card.approvalId));

  const replayRes = await fetch(`${CORE_BASE}/api/replays/${encodeURIComponent(taskId)}`, {
    headers: { Cookie: cookiePair },
  });
  const replayData = await replayRes.json();
  assert.equal(replayData.frames.length, 1);
  assert.ok(replayData.frames[0].domSummaryRedacted.includes('Live E2E shell'));

  // Verify live GET /api/doctor reflects persisted paired device and all security invariants
  const docRes = await fetch(`${CORE_BASE}/api/doctor`, { headers: { Cookie: cookiePair } });
  assert.equal(docRes.status, 200);
  const doc = await docRes.json();
  assert.equal(doc.ok, true);
  assert.equal(doc.checks.pairedMobileDevices, 1);
  assert.equal(doc.checks.e4SingleCoreNavGate, true);
  assert.equal(doc.checks.rp1EncryptedReplays, true);
  console.log(`[OK] Live StepLog (${stepsData.steps.length} steps incl. shell approvalId), encrypted Replay, & /api/doctor verified!`);

  console.log('\nALL LIVE END-TO-END CHECKS PASSED!');
} finally {
  for (const p of procs) {
    try {
      p.kill('SIGTERM');
    } catch {}
  }
  await new Promise((r) => setTimeout(r, 250));
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
