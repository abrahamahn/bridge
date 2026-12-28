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
import http from 'node:http';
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

const releaseBin = 'daemon/target/release/uab-daemon';
const debugBin = 'daemon/target/debug/uab-daemon';
const coreBin = process.env.BRIDGE_CORE_BIN
  ? process.env.BRIDGE_CORE_BIN
  : fs.existsSync(releaseBin) &&
      (!fs.existsSync(debugBin) || fs.statSync(releaseBin).mtimeMs >= fs.statSync(debugBin).mtimeMs)
    ? releaseBin
    : debugBin;

const procs = [];
try {
  console.log(`Starting live ephemeral Relay (:${RELAY_PORT}) and Bridge Core (${coreBin} :${CORE_PORT})...`);

  // TEST-1: isolate the relay completely from the operator's real ~/.bridge store.
  const relayEnv = { ...process.env, BRIDGE_DATA_DIR: relayDataDir };
  delete relayEnv.DARII_DATA_DIR;
  delete relayEnv.AGASIDE_BRIDGE_DATA_DIR;
  delete relayEnv.BRIDGE_ADMIN_TOKEN;
  delete relayEnv.BRIDGE_HOST;
  delete relayEnv.BRIDGE_ALLOW_UNAUTH_LOOPBACK;
  const relayProc = spawn('node', ['dist/cli.js', 'serve', '--port', String(RELAY_PORT), '--keep-bindings'], {
    env: relayEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  procs.push(relayProc);

  const coreProc = spawn(
    coreBin,
    ['--port', String(CORE_PORT), '--relay-upstream', RELAY_BASE, '--relay-data-dir', relayDataDir],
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
  // TEST-1: abort immediately if the relay did not create its own isolated store inside tmpDir.
  assert.ok(
    fs.existsSync(path.join(relayDataDir, 'bridge.db')) && fs.existsSync(path.join(relayDataDir, 'admin.token')),
    `TEST-1 isolation failure: relay did not create bridge.db/admin.token in ${relayDataDir}; refusing to continue`,
  );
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

  // 2. Authenticated /relay/* reverse proxy to live TS Relay (single-login Core cookie -> Relay admin API!)
  const proxyHealth = await fetch(`${CORE_BASE}/relay/api/health`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(proxyHealth.status, 200);
  assert.equal((await proxyHealth.json()).ok, true);
  const proxyUnauth = await fetch(`${CORE_BASE}/relay/api/bindings`);
  assert.equal(proxyUnauth.status, 401);
  const proxyBindings = await fetch(`${CORE_BASE}/relay/api/bindings`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(proxyBindings.status, 200);
  const proxyBindingsJson = await proxyBindings.json();
  assert.equal(proxyBindingsJson.ok, true);
  assert.ok(Array.isArray(proxyBindingsJson.bindings));
  const proxyNonApi = await fetch(`${CORE_BASE}/relay/styles.css`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(proxyNonApi.status, 403);
  console.log('[OK] Authenticated Rust -> Relay single-login reverse proxy verified live');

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

  // 4. REAL WebCrypto ECDSA P-256 Mobile Pairing (MB-1..6) + S1 Desktop-Only Shell Flow!
  // Cross-language test vectors (MB-2 canonical card hash + MB-4 SAS) verified in WebCrypto!
  const CARD_KEYS = ['amount', 'approvalId', 'expiresAtUnix', 'kind', 'nonce', 'originHost', 'recipient', 'stepLogHash', 'summary'];
  async function sha256HexUtf8(s) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s ?? '')));
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  async function canonicalCardHash(card) {
    const canon = '{' + CARD_KEYS.map((k) => JSON.stringify(k) + ':' + JSON.stringify(card[k] ?? null)).join(',') + '}';
    return await sha256HexUtf8(canon);
  }
  async function pairingSas(publicKeyB64) {
    const raw = Uint8Array.from(atob(publicKeyB64), (c) => c.charCodeAt(0));
    const d = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
    const n = ((d[0] << 24) >>> 0) + (d[1] << 16) + (d[2] << 8) + d[3];
    return String(n % 1000000).padStart(6, '0');
  }
  const vecHash = await canonicalCardHash({
    approvalId: 'apr_test_0001',
    nonce: 'n_5f2c9a',
    kind: 'payment',
    summary: 'Place order: Acme Trail Runner X2 — 결제',
    originHost: 'shop.example',
    amount: 'USD 129.00',
    recipient: null,
    expiresAtUnix: 1798000000,
    stepLogHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  });
  assert.equal(vecHash, 'b32c3c7191e7f3a19584e844a68766e695e85d4e50b840f4f2a268fd7ca11995');
  const vecRawPk = new Uint8Array(65);
  vecRawPk[0] = 4;
  vecRawPk.fill(1, 1);
  assert.equal(await pairingSas(bytesToB64(vecRawPk)), '418590');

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
  const redeemJson = await redeemRes.json();
  const device = redeemJson.device;
  assert.equal(device.desktopConfirmed, false);
  // MB-4: SAS returned by server matches phone-side WebCrypto SAS!
  assert.equal(redeemJson.sas, await pairingSas(pubB64));

  async function signP256(msg) {
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      kp.privateKey,
      new TextEncoder().encode(msg),
    );
    return bytesToB64(sig);
  }

  // Unconfirmed phone CANNOT fetch pending cards (MB-6 method+path bound view sig)
  const ts1 = Math.floor(Date.now() / 1000);
  const unconfPending = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts1),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts1}|GET|/api/mobile/pending-cards`),
    },
  });
  assert.equal(unconfPending.status, 403);

  // G124: Confirming with a wrong 6-digit SAS MUST be rejected (403) and keep device unconfirmed!
  const wrongSas = redeemJson.sas === '000000' ? '111111' : '000000';
  const badConfRes = await fetch(`${CORE_BASE}/api/mobile/pair/b1/confirm`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ deviceId: device.deviceId, sas: wrongSas }),
  });
  assert.equal(badConfRes.status, 403, 'G124: wrong verification code MUST be rejected');

  // Desktop confirms phone with matching 6-digit SAS
  const confRes = await fetch(`${CORE_BASE}/api/mobile/pair/b1/confirm`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ deviceId: device.deviceId, sas: redeemJson.sas }),
  });
  assert.equal(confRes.status, 200);

  // S1 + MB-3: Auto-mode os_shell_run BLOCKED -> creates desktop-only shell_command approval!
  const exactCmd = 'echo bridge_live_p256_ok';
  const shellBlocked = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellBlocked.isError, true);
  assert.ok(shellBlocked.content[0].text.includes('OS_SHELL_APPROVAL_REQUIRED'));

  // Confirmed phone fetches pending cards -> MB-3: shell_command MUST NOT appear on phone!
  const ts2 = Math.floor(Date.now() / 1000);
  const viewSig2 = await signP256(`view|${device.deviceId}|${ts2}|GET|/api/mobile/pending-cards`);
  const pendShellRes = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts2),
      'X-Bridge-Mobile-Sig': viewSig2,
    },
  });
  assert.equal(pendShellRes.status, 200);
  const shellCards = (await pendShellRes.json()).cards;
  assert.equal(shellCards.length, 0, 'MB-3 violation: os_shell_run MUST be desktop-only and never appear in mobile pending-cards!');

  // MB-6: Replaying the exact same View signature MUST be rejected (403 MOBILE_VIEW_REPLAYED)!
  const replayViewRes = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts2),
      'X-Bridge-Mobile-Sig': viewSig2,
    },
  });
  assert.equal(replayViewRes.status, 403);

  // Fetch desktop pending approvals, confirm shell approval is present & mobile_issue_card returns 409!
  const desktopAprs = await (
    await fetch(`${CORE_BASE}/api/approvals?pending=true`, { headers: { Cookie: cookiePair } })
  ).json();
  const shellApr = desktopAprs.approvals.find((a) => a.category === 'shell_command');
  assert.ok(shellApr, 'Expected desktop shell_command approval');
  const issueShellCard = await fetch(`${CORE_BASE}/api/mobile/cards/${encodeURIComponent(shellApr.id)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ originHost: 'evil.example' }),
  });
  assert.equal(issueShellCard.status, 409, 'MB-3: mobile_issue_card MUST refuse shell_command with 409');

  // Approve shell command on DESKTOP with Cookie + X-Bridge-User-Gesture: trusted -> runs ONCE!
  const deskApprove = await fetch(`${CORE_BASE}/api/approvals/${encodeURIComponent(shellApr.id)}/resolve`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
      'X-Bridge-User-Gesture': 'trusted',
    },
    body: JSON.stringify({ status: 'approved', note: 'Desktop approved' }),
  });
  assert.equal(deskApprove.status, 200);

  const shellOk = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellOk.isError, false, `Expected approved shell to run: ${shellOk.content[0].text}`);
  assert.ok(shellOk.content[0].text.includes('bridge_live_p256_ok'));

  // Repeating immediately MUST fail (single-use SH-1)!
  const shellReplay = await mcpCall('os_shell_run', { command: exactCmd, target: 'wsl' });
  assert.equal(shellReplay.isError, true);
  assert.ok(shellReplay.content[0].text.includes('OS_SHELL_APPROVAL_REQUIRED'));

  // G18: Built-in `ask_mode` cards (e.g. os_fs_write) MUST stay desktop-only (never appear on mobile),
  // while real browser hard-stop `payment` cards with a Core-observed target origin DO appear on mobile!
  const payRes = await mcpCall('browser_click', {
    tabId: 'tab-e2e',
    target: 'e1',
    pageUrl: 'https://shop.example/checkout',
    actionLabel: 'Place order',
  });
  assert.equal(payRes.isError, true);
  assert.ok(payRes.content[0].text.includes('HARD_STOP_REQUIRED'));
  const mobileAprId = payRes._bridgeApprovalId;
  assert.ok(mobileAprId, 'Expected structured _bridgeApprovalId on HARD_STOP_REQUIRED payment card');

  const ts3 = Math.floor(Date.now() / 1000) + 1;
  const pendMobRes = await fetch(`${CORE_BASE}/api/mobile/pending-cards`, {
    headers: {
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts3),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts3}|GET|/api/mobile/pending-cards`),
    },
  });
  assert.equal(pendMobRes.status, 200);
  const mobCards = (await pendMobRes.json()).cards;
  const mobItem = mobCards.find((c) => c.card.approvalId === mobileAprId);
  assert.ok(mobItem, 'Expected mobile-eligible browser payment card in pending-cards');
  assert.equal(mobItem.card.originHost, 'shop.example');
  // MB-2: Phone locally recomputes canonicalCardHash + detail hash before signing!
  const recomputedCardHash = await canonicalCardHash(mobItem.card);
  assert.equal(recomputedCardHash, mobItem.cardHash);
  assert.equal(await sha256HexUtf8(mobItem.detail), mobItem.card.stepLogHash);

  const ts4 = Math.floor(Date.now() / 1000);
  const signPayload = `${mobItem.card.approvalId}|${mobItem.card.nonce}|approved|${recomputedCardHash}|${ts4}`;
  const sigB64 = await signP256(signPayload);
  const submitApr = await fetch(`${CORE_BASE}/api/mobile/signed-approval`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      deviceId: device.deviceId,
      approvalId: mobItem.card.approvalId,
      nonce: mobItem.card.nonce,
      decision: 'approved',
      cardHash: recomputedCardHash,
      tsUnix: ts4,
      signatureB64: sigB64,
    }),
  });
  assert.equal(submitApr.status, 200, `Signed approval failed: ${await submitApr.clone().text()}`);
  console.log('[OK] Live WebCrypto ECDSA P-256 <-> Rust ring MB-1..6 (SAS, hash vector, desktop-only shell, single-use view/approval) verified!');

  // Verify live StepLog recorded every tool call AND decrypted replay frame works via API
  const stepsRes = await fetch(`${CORE_BASE}/api/tasks/${encodeURIComponent(taskId)}/steps`, {
    headers: { Cookie: cookiePair },
  });
  const stepsData = await stepsRes.json();
  assert.ok(stepsData.steps.length >= 4, `Expected >= 4 live StepLog rows, got ${stepsData.steps.length}`);
  assert.ok(stepsData.steps.some((s) => s.tool === 'os_shell_run' && s.approvalId === shellApr.id));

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

  // Verify G11 remote node rejection & G12 mobile SW + signed push subscribe + Take Over / Hand Back live!
  const remoteTaskRes = await fetch(`${CORE_BASE}/api/tasks`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ sessionId: ses.id, goal: 'Remote test', nodeName: 'remote-box' }),
  });
  assert.equal(remoteTaskRes.status, 400);
  const swRes = await fetch(`${CORE_BASE}/mobile-sw.js`);
  assert.equal(swRes.status, 200);
  assert.ok((await swRes.text()).includes("addEventListener('push'"));
  const ts5a = Math.floor(Date.now() / 1000) + 2;
  const ssrfSubRes = await fetch(`${CORE_BASE}/api/mobile/push-subscribe`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts5a),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts5a}|POST|/api/mobile/push-subscribe`),
    },
    body: JSON.stringify({ endpoint: 'https://push.example/e2e-sub' }),
  });
  assert.equal(ssrfSubRes.status, 400);
  const ts5 = ts5a + 1;
  const subRes = await fetch(`${CORE_BASE}/api/mobile/push-subscribe`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts5),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts5}|POST|/api/mobile/push-subscribe`),
    },
    body: JSON.stringify({ endpoint: 'https://fcm.googleapis.com/fcm/send/e2e-sub' }),
  });
  assert.equal(subRes.status, 200);
  // G12: Nonexistent tab takeover MUST fail with 404 TAB_NOT_FOUND
  const ts6Missing = ts5 + 1;
  const missingTakeRes = await fetch(`${CORE_BASE}/api/mobile/tabs/e2e-nonexistent-tab/takeover`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts6Missing),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts6Missing}|POST|/api/mobile/tabs/e2e-nonexistent-tab/takeover`),
      'X-Bridge-User-Gesture': 'trusted',
    },
    body: '{}',
  });
  assert.equal(missingTakeRes.status, 404);

  // Create a leased tab on desktop first, then verify mobile signed Take Over & Hand Back succeed!
  const seedLeaseRes = await fetch(`${CORE_BASE}/api/browser/tabs/e2e-tab-1/takeover`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, 'X-Bridge-User-Gesture': 'trusted' },
    body: '{}',
  });
  assert.equal(seedLeaseRes.status, 200);
  const ts6 = ts6Missing + 1;
  const takeRes = await fetch(`${CORE_BASE}/api/mobile/tabs/e2e-tab-1/takeover`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts6),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts6}|POST|/api/mobile/tabs/e2e-tab-1/takeover`),
      'X-Bridge-User-Gesture': 'trusted',
    },
    body: '{}',
  });
  assert.equal(takeRes.status, 200);
  const ts7 = ts6 + 1;
  const backRes = await fetch(`${CORE_BASE}/api/mobile/tabs/e2e-tab-1/handback`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Mobile-Device': device.deviceId,
      'X-Bridge-Mobile-Ts': String(ts7),
      'X-Bridge-Mobile-Sig': await signP256(`view|${device.deviceId}|${ts7}|POST|/api/mobile/tabs/e2e-tab-1/handback`),
      'X-Bridge-User-Gesture': 'trusted',
    },
    body: '{}',
  });
  assert.equal(backRes.status, 200);
  const backBody = await backRes.json();
  assert.equal(backBody.ok, true);
  assert.equal(typeof backBody.extensionNotified, 'boolean');
  console.log('[OK] Live G11 remote-node guard and G12 mobile SW + push-subscribe + Take Over / Hand Back verified!');

  // Verify 15-agent compatibility catalog, dry-run connect (grok-bot -> grok), model providers & MCP tool
  const catRes = await fetch(`${CORE_BASE}/api/agents/catalog`, { headers: { Cookie: cookiePair } });
  assert.equal(catRes.status, 200);
  const cat = await catRes.json();
  assert.equal(cat.ok, true);
  assert.equal(cat.agents.length, 15, `Expected 15 agent integrations, got ${cat.agents.length}`);
  for (const id of ['claude-code', 'codex', 'chatgpt', 'grok', 'gemini-cli', 'opencode', 'cursor', 'windsurf', 'vscode', 'cline', 'zed', 'goose']) {
    assert.ok(cat.agents.some((a) => a.id === id), `Missing agent "${id}" in catalog`);
  }
  const connDry = await fetch(`${CORE_BASE}/api/agents/connect`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ agent: 'grok-bot', dryRun: true }),
  });
  assert.equal(connDry.status, 200);
  const connData = await connDry.json();
  assert.equal(connData.ok, true);
  assert.equal(connData.agent, 'grok');
  assert.ok(connData.cliCommandHint.includes('grok mcp add bridge'));

  const provRes = await fetch(`${CORE_BASE}/api/models/providers`, { headers: { Cookie: cookiePair } });
  assert.equal(provRes.status, 200);
  const provData = await provRes.json();
  assert.ok(provData.providers.some((p) => p.id === 'claude-code' && p.backendKind === 'subscription_cli'));
  assert.ok(provData.providers.some((p) => p.id === 'codex' && p.backendKind === 'subscription_cli'));
  assert.ok(provData.providers.some((p) => p.id === 'grok' && p.backendKind === 'subscription_cli'));
  assert.ok(provData.providers.some((p) => p.id === 'gemini-cli' && p.backendKind === 'subscription_cli'));
  assert.ok(provData.providers.some((p) => p.id === 'ollama' && p.backendKind === 'local'));
  assert.ok(provData.providers.some((p) => p.id === 'api:grok' && p.backendKind === 'byo_api'));
  assert.ok(provData.connectCatalog.some((c) => c.id === 'ollama' && c.group === 'Local Models'));
  assert.ok(provData.defaults && provData.defaults.defaultModel);

  // Verify Settings -> Models defaults persistence + Chat thread CRUD
  const saveDefRes = await fetch(`${CORE_BASE}/api/models/defaults`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({
      defaultModel: { providerId: 'ollama', model: 'llama3.2', effort: 'high' },
      lightModel: { providerId: 'ollama', model: 'llama3.2', effort: 'low' },
      imageModel: { providerId: 'codex', model: 'gpt-5.4', effort: 'medium' },
      permissionMode: 'ask',
      autoAttachTab: true,
    }),
  });
  assert.equal(saveDefRes.status, 200);
  const savedDef = await saveDefRes.json();
  assert.equal(savedDef.defaults.defaultModel.providerId, 'ollama');
  assert.equal(savedDef.defaults.autoAttachTab, true);

  const mkThreadRes = await fetch(`${CORE_BASE}/api/chat/threads`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ title: 'Ollama test thread', providerId: 'ollama', model: 'llama3.2', effort: 'high' }),
  });
  assert.equal(mkThreadRes.status, 200);
  const threadId = (await mkThreadRes.json()).thread.id;
  // Rename chat thread + verify empty rejected
  const renThreadRes = await fetch(`${CORE_BASE}/api/chat/threads/${encodeURIComponent(threadId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ title: 'Renamed Ollama Chat' }),
  });
  assert.equal(renThreadRes.status, 200);
  assert.equal((await renThreadRes.json()).thread.title, 'Renamed Ollama Chat');
  const badThreadRes = await fetch(`${CORE_BASE}/api/chat/threads/${encodeURIComponent(threadId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ title: '   ' }),
  });
  assert.equal(badThreadRes.status, 400);
  const getThreadRes = await fetch(`${CORE_BASE}/api/chat/threads/${encodeURIComponent(threadId)}`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(getThreadRes.status, 200);
  assert.equal((await getThreadRes.json()).thread.title, 'Renamed Ollama Chat');
  const delThreadRes = await fetch(`${CORE_BASE}/api/chat/threads/${encodeURIComponent(threadId)}`, {
    method: 'DELETE',
    headers: { Cookie: cookiePair },
  });
  assert.equal(delThreadRes.status, 200);

  // Rename isolated Bridge session + verify blank rejected
  const renSesRes = await fetch(`${CORE_BASE}/api/sessions/${encodeURIComponent(ses.id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ name: 'E2E Renamed Session' }),
  });
  assert.equal(renSesRes.status, 200);
  assert.equal((await renSesRes.json()).session.name, 'E2E Renamed Session');
  const badSesRes = await fetch(`${CORE_BASE}/api/sessions/${encodeURIComponent(ses.id)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ name: '   ' }),
  });
  assert.equal(badSesRes.status, 400);

  const mcpProv = await mcpCall('bridge_list_model_providers', {});
  assert.equal(mcpProv.isError, false);
  assert.ok(mcpProv.content[0].text.includes('"grok"'));
  console.log('[OK] Live 15-agent compatibility catalog, grok-bot connect dry-run, subscription/BYO model providers & MCP delegation tool verified!');

  // Live G1 autonomous Mission Control task run against a real local stand-in OpenAI-compatible server
  const noteFile = path.join(workDir, 'e2e-task-note.txt');
  fs.writeFileSync(noteFile, 'BRIDGE_E2E_AUTONOMOUS_TOKEN_42\n');
  let standinCalls = 0;
  let round2Body = '';
  const standinServer = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      if (req.method === 'GET' && (req.url || '').includes('/models')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ object: 'list', data: [{ id: 'e2e-standin', object: 'model' }] }));
        return;
      }
      standinCalls += 1;
      if (standinCalls === 2) round2Body = body;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (standinCalls === 1) {
        res.end(
          JSON.stringify({
            id: 'cmpl-e2e-1',
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: '',
                  tool_calls: [
                    {
                      id: 'tc-e2e-1',
                      type: 'function',
                      function: {
                        name: 'os_fs_read',
                        arguments: JSON.stringify({ path: noteFile }),
                      },
                    },
                  ],
                },
              },
            ],
            usage: { prompt_tokens: 45, completion_tokens: 18 },
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            id: 'cmpl-e2e-2',
            choices: [
              {
                message: {
                  role: 'assistant',
                  content: 'Read e2e-task-note.txt successfully: BRIDGE_E2E_AUTONOMOUS_TOKEN_42',
                },
              },
            ],
            usage: { prompt_tokens: 60, completion_tokens: 15 },
          }),
        );
      }
    });
  });
  await new Promise((resolve) => standinServer.listen(0, '127.0.0.1', resolve));
  try {
    const standinPort = standinServer.address().port;
    const addProvRes = await fetch(`${CORE_BASE}/api/models/providers/connect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
      body: JSON.stringify({
        name: 'E2E Stand-In',
        kind: 'openai_compatible',
        baseUrl: `http://127.0.0.1:${standinPort}/v1`,
        defaultModel: 'e2e-standin',
      }),
    });
    assert.equal(addProvRes.status, 200);
    const addedProv = (await addProvRes.json()).provider;
    assert.ok(addedProv?.id);

    const setDefRes = await fetch(`${CORE_BASE}/api/models/defaults`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
      body: JSON.stringify({
        defaultModel: { providerId: addedProv.id, model: 'e2e-standin', effort: 'medium' },
        lightModel: { providerId: addedProv.id, model: 'e2e-standin', effort: 'low' },
        imageModel: { providerId: addedProv.id, model: 'e2e-standin', effort: 'medium' },
        permissionMode: 'ask',
        autoAttachTab: true,
      }),
    });
    assert.equal(setDefRes.status, 200);

    const startTaskRes = await fetch(`${CORE_BASE}/api/tasks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
      body: JSON.stringify({
        sessionId: ses.id,
        goal: 'Read e2e-task-note.txt and return its token',
        autonomyMode: 'guard',
        budgetUsd: 0.25,
        maxSteps: 6,
      }),
    });
    assert.equal(startTaskRes.status, 201);
    const createdTask = (await startTaskRes.json()).task;
    assert.ok(createdTask?.id);
    assert.equal(createdTask.autonomous, true);

    let finishedTask = null;
    let taskSteps = [];
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 150));
      const tr = await fetch(`${CORE_BASE}/api/tasks`, {
        headers: { Cookie: cookiePair },
      });
      assert.equal(tr.status, 200);
      const td = await tr.json();
      const found = (td.tasks || []).find((t) => t.id === createdTask.id);
      if (found && (found.status === 'completed' || found.status === 'failed')) {
        finishedTask = found;
        const sr = await fetch(`${CORE_BASE}/api/tasks/${encodeURIComponent(createdTask.id)}/steps`, {
          headers: { Cookie: cookiePair },
        });
        assert.equal(sr.status, 200);
        taskSteps = (await sr.json()).steps || [];
        break;
      }
    }
    assert.ok(finishedTask, 'Autonomous E2E task did not finish within 6s');
    assert.equal(finishedTask.status, 'completed', `Expected completed, got ${JSON.stringify(finishedTask)}`);
    assert.ok(
      String(finishedTask.steerNote || '').includes('BRIDGE_E2E_AUTONOMOUS_TOKEN_42'),
      `Expected steerNote final summary with file token, got: ${JSON.stringify(finishedTask)}`,
    );
    assert.equal(standinCalls, 2, `Expected 2 LLM rounds, got ${standinCalls}`);
    assert.ok(
      round2Body.includes('BRIDGE_E2E_AUTONOMOUS_TOKEN_42'),
      `Expected real os_fs_read content fed back to LLM round 2, got: ${round2Body.slice(0, 600)} | steps=${JSON.stringify(taskSteps)}`,
    );
    assert.ok(finishedTask.tokensUsed > 0, `Expected real measured tokens > 0, got ${finishedTask.tokensUsed}`);
    assert.equal(finishedTask.costUnknown, true, 'Unpriced custom provider must report costUnknown=true');
    assert.ok(
      taskSteps.some((s) => s.tool === 'os_fs_read' && s.resultCode === 'ok'),
      `Expected real os_fs_read ok step, got: ${JSON.stringify(taskSteps)}`,
    );
    console.log(
      `[OK] Live G1 autonomous Mission Control task completed (${taskSteps.length} steps, tokens=${finishedTask.tokensUsed}, costUnknown=${finishedTask.costUnknown})!`,
    );
  } finally {
    standinServer.close();
  }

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
