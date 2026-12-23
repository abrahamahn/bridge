import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AntigravityAdapter,
  isAntigravityConnectionRefusedError,
} from '../src/adapters/antigravity.js';
import {
  AsideAdapter,
  extractAssistantAnswersFromInspect,
} from '../src/adapters/aside.js';
import { readRuntimeAntigravityCredentials } from '../src/config.js';
import { DeliveryWorker } from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { VerificationAutoWatcher } from '../src/core/watcher.js';
import { BridgeStore } from '../src/store/db.js';

const tempDirs: string[] = [];
const openServers: http.Server[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startFakeAntigravityServer(csrfToken: string) {
  const pushed: Array<{ conversationId: string; prompt: string }> = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c.toString('utf8');
    });
    req.on('end', () => {
      if (req.headers['x-antigravity-csrf-token'] !== csrfToken) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      if (req.url === '/product.v1.ConversationService/ListConversations') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ conversations: [{ id: 'conv-g93' }] }));
        return;
      }
      if (req.url === '/push') {
        const parsed = JSON.parse(raw || '{}') as {
          conversationId: string;
          prompt: string;
        };
        pushed.push(parsed);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  openServers.push(server);
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  return {
    address: `127.0.0.1:${port}`,
    pushed,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

afterEach(async () => {
  while (openServers.length > 0) {
    const s = openServers.pop()!;
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
});

describe('G93: Stale Antigravity lsAddress rediscovery & offline queue recovery', () => {
  it('detects ECONNREFUSED, marks old port stale, rediscovers new server port, and delivers once with zero duplicates', async () => {
    expect(isAntigravityConnectionRefusedError('connect ECONNREFUSED 127.0.0.1:39459')).toBe(true);
    expect(isAntigravityConnectionRefusedError('HTTP 401 unauthorized')).toBe(false);

    const dir = makeTempDir('bridge-g93-');
    const store = new BridgeStore(path.join(dir, 'bridge.db'));
    const runtimePath = path.join(dir, 'runtime.json');
    const csrf = 'csrf_g93_test_token';

    // 1. Start fake Antigravity server A and save its address in runtime.json
    const srvA = await startFakeAntigravityServer(csrf);
    let liveDiscoveredAddress: string | null = null;

    const agy = new AntigravityAdapter(runtimePath, store, {
      discoverLiveServer: async (failedAddr) => {
        if (liveDiscoveredAddress && liveDiscoveredAddress !== failedAddr) {
          return { lsAddress: liveDiscoveredAddress, csrfToken: csrf };
        }
        return null;
      },
      agentApiRunner: async (args, creds) => {
        if (!creds.lsAddress) {
          return { ok: false, stdout: '', stderr: 'missing lsAddress', code: 1 };
        }
        const convId = args[args.length - 2] ?? '';
        const prompt = args[args.length - 1] ?? '';
        try {
          const res = await fetch(`http://${creds.lsAddress}/push`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'x-antigravity-csrf-token': creds.csrfToken ?? '',
            },
            body: JSON.stringify({ conversationId: convId, prompt }),
          });
          if (!res.ok) {
            return { ok: false, stdout: '', stderr: `HTTP ${res.status}`, code: 1 };
          }
          return { ok: true, stdout: 'sent', stderr: '', code: 0 };
        } catch (err) {
          const code =
            err instanceof Error && typeof (err.cause as { code?: unknown } | undefined)?.code === 'string'
              ? String((err.cause as { code: string }).code)
              : '';
          return {
            ok: false,
            stdout: '',
            stderr: `dial tcp ${creds.lsAddress}: connect: connection refused (${code || 'ECONNREFUSED'})`,
            code: 1,
          };
        }
      },
    });
    agy.refreshCredentials({ lsAddress: srvA.address, csrfToken: csrf });

    const aside = new AsideAdapter(null);
    const router = new BridgeRouter(store, aside, agy);
    const worker = new DeliveryWorker(router, 60_000);
    router.attachDeliveryWorker(worker);

    const binding = router.createBinding({
      name: 'g93-chan',
      antigravityConversationId: 'conv-g93',
      asideSessionId: 'ses-g93',
      agyDeliveryMode: 'hybrid',
    });

    // Verify server A works initially
    expect((await agy.checkHealth()).conversationServiceConnected).toBe(true);

    // 2. Stop server A and start server B on a brand new ephemeral port!
    await srvA.close();
    const srvB = await startFakeAntigravityServer(csrf);
    liveDiscoveredAddress = srvB.address;

    // 3. Send a message from Aside -> worker hits ECONNREFUSED on A, marks A stale,
    //    auto-discovers B, and delivers EXACTLY ONCE on B with zero manual step!
    const sent = await router.sendFromAside({
      asideSessionId: 'ses-g93',
      channelToken: binding.channelToken,
      body: 'Deliver after Antigravity port change',
    });
    expect(sent.ok).toBe(true);
    // Allow any background tick fired by sendFromAside to finish, then tick once
    await new Promise((r) => setTimeout(r, 80));
    await worker.tick(Date.now());

    expect(srvA.pushed).toHaveLength(0);
    expect(srvB.pushed).toHaveLength(1);
    expect(srvB.pushed[0].conversationId).toBe('conv-g93');
    expect(srvB.pushed[0].prompt).toContain('Deliver after Antigravity port change');
    expect(agy.isAddressStale(srvA.address)).toBe(true);
    expect(readRuntimeAntigravityCredentials(runtimePath).lsAddress).toBe(srvB.address);

    // Running another tick MUST NOT send a duplicate!
    await worker.tick(Date.now() + 5_000);
    expect(srvB.pushed).toHaveLength(1);

    // 4. Now stop server B with NO replacement -> surfaces "Antigravity is not running" ONCE,
    //    keeps message queued cleanly, then flushes immediately when server C checks in!
    await srvB.close();
    liveDiscoveredAddress = null;

    const queuedMsg = await router.sendFromAside({
      asideSessionId: 'ses-g93',
      channelToken: binding.channelToken,
      body: 'Wait while Antigravity is closed',
    });
    expect(queuedMsg.ok).toBe(true);

    const t0 = Date.now();
    await new Promise((r) => setTimeout(r, 80));
    await worker.tick(t0);
    await worker.tick(t0 + 10_000);

    const healthOffline = await agy.checkHealth();
    expect(healthOffline.antigravityRunning).toBe(false);
    expect(healthOffline.statusNotice).toBe('Antigravity is not running');

    // Audit logged "antigravity_offline" EXACTLY ONCE (not spammed per retry!)
    const offlineAudits = store
      .listAuditEvents(50)
      .filter((a) => a.eventType === 'antigravity_offline');
    expect(offlineAudits).toHaveLength(1);
    expect(offlineAudits[0].reason).toBe('Antigravity is not running');

    const rowQueued = store.getMessageById(queuedMsg.message!.id)!;
    expect(rowQueued.deliveryState).toBe('queued');
    expect(rowQueued.deliveryDetail).toContain('Antigravity is not running');

    // Server C comes up and checks in via handleAntigravityCheckIn -> flushes queue immediately!
    const srvC = await startFakeAntigravityServer(csrf);
    router.handleAntigravityCheckIn({ lsAddress: srvC.address, csrfToken: csrf });
    // Wait briefly for the async tick triggered by handleAntigravityCheckIn
    await new Promise((r) => setTimeout(r, 80));

    expect(srvC.pushed).toHaveLength(1);
    expect(srvC.pushed[0].prompt).toContain('Wait while Antigravity is closed');
    const rowDone = store.getMessageById(queuedMsg.message!.id)!;
    expect(rowDone.deliveryState).toBe('delivered');
    expect((await agy.checkHealth()).statusNotice).toBeNull();

    store.close();
  });
});

describe('G94: Tagged Aside reply preserved when an untagged turn lands in the same poll', () => {
  it('relays the tagged [re msg_...] answer from multi-turn history and NEVER relays the subsequent untagged turn', async () => {
    const dir = makeTempDir('bridge-g94-hist-');
    const store = new BridgeStore(path.join(dir, 'bridge.db'));
    const agy = new AntigravityAdapter(path.join(dir, 'runtime.json'), store, {
      agentApiBin: null,
    });
    agy.listActiveConversationIds = async () => null;
    agy.checkConversationLiveness = async () => ({ state: 'unknown' });
    const aside = new AsideAdapter('/fake/aside');
    const router = new BridgeRouter(store, aside, agy);
    const worker = new DeliveryWorker(router, 60_000);
    router.attachDeliveryWorker(worker);

    const binding = router.createBinding({
      name: 'fanknit-g94',
      antigravityConversationId: 'agy-fanknit',
      asideSessionId: 'ses-fanknit',
      agyDeliveryMode: 'inbox',
    });

    let messages: Array<{ role: string; content: string }> = [];
    let latestAnswer = '';
    let rev = 1;

    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'ses-fanknit',
          title: 'fanknit',
          status: 'idle',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: null,
        },
      ],
    });
    aside.inspectSession = async () => ({
      ok: true,
      session: {
        id: 'ses-fanknit',
        status: 'idle',
        transcriptRevision: rev,
        messages,
      },
      answer: latestAnswer,
      raw: {
        session: { id: 'ses-fanknit', status: 'idle', transcriptRevision: rev },
        answer: latestAnswer,
        messages,
      },
    });
    aside.run = async () => ({
      ok: true,
      exitCode: 0,
      stdout: '{"outcome":"completed"}',
      stderr: '',
      json: { outcome: 'completed' },
    });

    const watcher = new VerificationAutoWatcher(router, 60_000, {
      seedBaselinesOnFirstPoll: true,
      autoRelayReplies: true,
    });
    router.attachWatcher(watcher);
    await watcher.pollOnce();

    // Send a Bridge message to Aside
    const sent = await router.sendFromAntigravity({
      conversationId: 'agy-fanknit',
      bindingRef: binding.id,
      body: 'Please check deployment status',
    });
    const msgId = sent.message!.id;
    await worker.tick(Date.now());

    // Within a SINGLE poll window, Aside finishes BOTH:
    //  1. Its tagged reply `[re <msgId>]\nDeployment looks healthy`
    //  2. A second UNTAGGED private turn (`Private user note - must never leak!`)
    rev = 3;
    messages = [
      { role: 'user', content: `[Bridge msg ${msgId}] Please check deployment status` },
      { role: 'assistant', content: `[re ${msgId}]\nDeployment looks healthy` },
      { role: 'user', content: 'Hey Aside, check my personal inbox' },
      { role: 'assistant', content: 'Private user note - must never leak!' },
    ];
    latestAnswer = 'Private user note - must never leak!';

    const extracted = extractAssistantAnswersFromInspect(
      await aside.inspectSession('ses-fanknit'),
    );
    expect(extracted.hasMultiAnswerHistory).toBe(true);
    expect(extracted.answers).toHaveLength(2);

    const pollRes = await watcher.pollOnce();
    expect(pollRes.repliesRelayed).toBe(1);

    // Verify Antigravity received ONLY the tagged reply and ZERO untagged text!
    const received = router.receiveForAntigravity({
      conversationId: 'agy-fanknit',
      bindingRef: binding.id,
      unreadOnly: true,
    });
    expect(received.messages).toHaveLength(1);
    expect(received.messages![0].body).toBe('Deployment looks healthy');
    expect(JSON.stringify(received.messages)).not.toContain('Private user note');
    expect(store.isAsideMessageAnswered(msgId)).toBe(true);
    expect(router.getBridgeInitiatedAsideTurn('ses-fanknit')).toBeNull();

    // Second poll MUST NOT replay or leak the untagged turn!
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    store.close();
  });

  it('when Aside exposes only the latest answer, keeps owner open during grace window, notifies Aside once, and accepts resent tagged reply', async () => {
    const dir = makeTempDir('bridge-g94-grace-');
    const store = new BridgeStore(path.join(dir, 'bridge.db'));
    const agy = new AntigravityAdapter(path.join(dir, 'runtime.json'), store, {
      agentApiBin: null,
    });
    agy.listActiveConversationIds = async () => null;
    agy.checkConversationLiveness = async () => ({ state: 'unknown' });
    const aside = new AsideAdapter('/fake/aside');
    const router = new BridgeRouter(store, aside, agy);
    const worker = new DeliveryWorker(router, 60_000);
    router.attachDeliveryWorker(worker);

    const binding = router.createBinding({
      name: 'fanknit-grace',
      antigravityConversationId: 'agy-grace',
      asideSessionId: 'ses-grace',
      agyDeliveryMode: 'inbox',
    });

    let latestAnswer = 'Initial baseline';
    const cliPrompts: string[] = [];

    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'ses-grace',
          title: 'fanknit',
          status: 'idle',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: null,
        },
      ],
    });
    aside.inspectSession = async () => ({
      ok: true,
      session: { id: 'ses-grace', status: 'idle', transcriptRevision: 2 },
      answer: latestAnswer,
      raw: { session: { id: 'ses-grace', status: 'idle', transcriptRevision: 2 }, answer: latestAnswer },
    });
    aside.run = async (args) => {
      cliPrompts.push(args[args.length - 1] ?? '');
      return {
        ok: true,
        exitCode: 0,
        stdout: '{"outcome":"completed"}',
        stderr: '',
        json: { outcome: 'completed' },
      };
    };

    const watcher = new VerificationAutoWatcher(router, 60_000, {
      seedBaselinesOnFirstPoll: true,
      autoRelayReplies: true,
      unmatchedOwnerGraceTicks: 3,
      notifyAsideOnUnmatched: true,
    });
    router.attachWatcher(watcher);
    await watcher.pollOnce();

    const sent = await router.sendFromAntigravity({
      conversationId: 'agy-grace',
      bindingRef: binding.id,
      body: 'Check status please',
    });
    const msgId = sent.message!.id;
    await worker.tick(Date.now());
    expect(cliPrompts).toHaveLength(1);

    // An untagged second turn overwrote `latestAnswer` before our poll!
    latestAnswer = 'Untagged private follow-up turn';

    // Poll 1 (inside 3-tick grace window): owner stays OPEN, untagged text NOT relayed,
    // and Bridge sends ONE resend hint to Aside!
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect(router.getBridgeInitiatedAsideTurn('ses-grace')?.messageId).toBe(msgId);
    expect(cliPrompts).toHaveLength(2);
    expect(cliPrompts[1]).toContain(`[re ${msgId}]`);
    expect(cliPrompts[1]).toContain('was not matched');
    expect(
      router.receiveForAntigravity({
        conversationId: 'agy-grace',
        bindingRef: binding.id,
        unreadOnly: true,
      }).messages,
    ).toHaveLength(0);

    // Poll 2 (still inside grace window): resend hint is NOT sent a second time!
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect(cliPrompts).toHaveLength(2);
    expect(router.getBridgeInitiatedAsideTurn('ses-grace')?.messageId).toBe(msgId);

    // Aside sees the notice and resends its tagged reply before grace expires!
    latestAnswer = `[re ${msgId}]\nRecovered tagged reply!`;
    expect((await watcher.pollOnce()).repliesRelayed).toBe(1);
    const received = router.receiveForAntigravity({
      conversationId: 'agy-grace',
      bindingRef: binding.id,
      unreadOnly: true,
    });
    expect(received.messages).toHaveLength(1);
    expect(received.messages![0].body).toBe('Recovered tagged reply!');
    expect(router.getBridgeInitiatedAsideTurn('ses-grace')).toBeNull();

    store.close();
  });
});
