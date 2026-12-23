import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AntigravityAdapter } from '../src/adapters/antigravity.js';
import { AsideAdapter } from '../src/adapters/aside.js';
import type { BridgeConfig } from '../src/config.js';
import { DeliveryWorker, formatAsideDeliveryEnvelope } from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { VerificationAutoWatcher } from '../src/core/watcher.js';
import { createBridgeHttpServer } from '../src/server/http.js';
import { BridgeStore } from '../src/store/db.js';

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

function createHarness(opts?: { autoAttachWorker?: boolean }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-sameapp-'));
  const store = new BridgeStore(path.join(dir, 'bridge.db'));
  const aside = new AsideAdapter(null, 5000);
  const antigravity = new AntigravityAdapter(
    path.join(dir, 'runtime-state.json'),
    store,
  );
  // Isolate unit tests from any live developer Antigravity LS env vars
  antigravity.listActiveConversationIds = async () => null;
  antigravity.checkConversationLiveness = async () => ({ state: 'unknown' });
  const router = new BridgeRouter(store, aside, antigravity);
  const worker = new DeliveryWorker(router, 60_000);
  if (opts?.autoAttachWorker !== false) {
    router.attachDeliveryWorker(worker);
  }

  cleanups.push(() => {
    worker.stop();
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  return { dir, store, aside, antigravity, router, worker };
}

describe('Same-app session bindings (Antigravity <-> Antigravity & Aside <-> Aside)', () => {
  it('rejects self-binding, deduplicates swapped same-app pairs, and canonicalizes reversed cross-app pairs', () => {
    const { store } = createHarness();

    expect(() =>
      store.createBinding({
        leftApp: 'antigravity',
        leftSessionId: 'agy-1',
        rightApp: 'antigravity',
        rightSessionId: 'agy-1',
      }),
    ).toThrow(/itself/i);

    expect(() =>
      store.createBinding({
        leftApp: 'aside',
        leftSessionId: 'as-1',
        rightApp: 'aside',
        rightSessionId: 'as-1',
      }),
    ).toThrow(/itself/i);

    const ab = store.createBinding({
      name: 'agy-pair',
      leftApp: 'antigravity',
      leftSessionId: 'agy-A',
      leftTitle: 'Frontend',
      rightApp: 'antigravity',
      rightSessionId: 'agy-B',
      rightTitle: 'Backend',
    });
    expect(ab.leftApp).toBe('antigravity');
    expect(ab.rightApp).toBe('antigravity');
    expect(ab.leftSessionId).toBe('agy-A');
    expect(ab.rightSessionId).toBe('agy-B');

    // Swapped order reuses the exact same binding instead of duplicating
    const ba = store.createBinding({
      leftApp: 'antigravity',
      leftSessionId: 'agy-B',
      rightApp: 'antigravity',
      rightSessionId: 'agy-A',
    });
    expect(ba.id).toBe(ab.id);
    expect(store.listBindings().length).toBe(1);

    // Reversed cross-app (Aside on left, Antigravity on right) canonicalizes to Antigravity left / Aside right
    const cross = store.createBinding({
      leftApp: 'aside',
      leftSessionId: 'aside-X',
      leftTitle: 'Browser',
      rightApp: 'antigravity',
      rightSessionId: 'agy-X',
      rightTitle: 'Coder',
      direction: 'left_to_right',
    });
    expect(cross.leftApp).toBe('antigravity');
    expect(cross.leftSessionId).toBe('agy-X');
    expect(cross.rightApp).toBe('aside');
    expect(cross.rightSessionId).toBe('aside-X');
    expect(cross.direction).toBe('right_to_left');
  });

  it('routes Antigravity <-> Antigravity messages strictly to the peer with zero self-echo and respects direction & renames', async () => {
    const { store, antigravity, router, worker } = createHarness();
    const pushed: Array<{ conversationId: string; prompt: string }> = [];
    antigravity.pushMessage = async (conversationId, prompt) => {
      pushed.push({ conversationId, prompt });
      return { delivered: true, detail: `Pushed to ${conversationId}` };
    };

    const binding = router.createBinding({
      name: 'agy-duo',
      leftApp: 'antigravity',
      leftSessionId: 'agy-alpha',
      leftTitle: 'Alpha',
      rightApp: 'antigravity',
      rightSessionId: 'agy-beta',
      rightTitle: 'Beta',
    });

    // Both Alpha and Beta see this binding; Gamma is denied
    expect(router.policy.getBindingsForAntigravity('agy-alpha').map((b) => b.id)).toEqual([binding.id]);
    expect(router.policy.getBindingsForAntigravity('agy-beta').map((b) => b.id)).toEqual([binding.id]);
    const denied = await router.sendFromAntigravity({
      conversationId: 'agy-gamma',
      bindingRef: binding.name,
      body: 'intruder',
    });
    expect(denied.ok).toBe(false);
    expect(denied.policyCode).toBe('UNBOUND_SESSION');

    // Alpha sends -> queued and delivered specifically to Beta
    const sentA = await router.sendFromAntigravity({
      conversationId: 'agy-alpha',
      bindingRef: binding.name,
      body: 'Please build API endpoint',
      deliveryOverride: 'inbox',
    });
    expect(sentA.ok).toBe(true);
    expect(sentA.message?.metadata.targetSessionId).toBe('agy-beta');

    // Alpha MUST NOT receive its own outgoing message
    const alphaInbox = router.receiveForAntigravity({
      conversationId: 'agy-alpha',
      bindingRef: binding.name,
      unreadOnly: true,
    });
    expect(alphaInbox.ok).toBe(true);
    expect(alphaInbox.messages).toHaveLength(0);

    // Beta receives Alpha's message
    const betaInbox = router.receiveForAntigravity({
      conversationId: 'agy-beta',
      bindingRef: binding.name,
      unreadOnly: true,
    });
    expect(betaInbox.ok).toBe(true);
    expect(betaInbox.messages?.map((m) => m.body)).toEqual(['Please build API endpoint']);

    // Beta replies with push enabled -> DeliveryWorker pushes specifically to Alpha
    const sentB = await router.sendFromAntigravity({
      conversationId: 'agy-beta',
      bindingRef: binding.name,
      body: 'API endpoint ready',
    });
    expect(sentB.ok).toBe(true);
    await worker.tick(Date.now() + 100);
    expect(pushed).toHaveLength(1);
    expect(pushed[0].conversationId).toBe('agy-alpha');
    expect(pushed[0].prompt).toContain('API endpoint ready');
    expect(pushed[0].prompt).toContain('bridge_send_to_peer');

    // Direction left_to_right blocks Beta -> Alpha while allowing Alpha -> Beta
    router.updateBinding(binding.id, { direction: 'left_to_right' });
    const blockedB = await router.sendFromAntigravity({
      conversationId: 'agy-beta',
      bindingRef: binding.name,
      body: 'blocked reply',
    });
    expect(blockedB.ok).toBe(false);
    expect(blockedB.policyCode).toBe('DIRECTION_FORBIDDEN');

    // Renaming right-side Antigravity session updates binding rightTitle
    const renamed = store.setSessionAlias('antigravity', 'agy-beta', 'Beta Service');
    expect(renamed.updatedBindings.some((b) => b.id === binding.id)).toBe(true);
    expect(store.getBindingById(binding.id)?.rightTitle).toBe('Beta Service');
  });

  it('routes Aside <-> Aside messages strictly to the peer, enforces asideSessionId, and delivers operator both broadcasts to both sessions', async () => {
    const { aside, router, worker } = createHarness();
    const resumed: Array<{ sessionId: string; prompt: string }> = [];

    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'aside-left',
          title: 'Researcher',
          status: 'idle',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: 'mock',
        },
        {
          id: 'aside-right',
          title: 'Verifier',
          status: 'idle',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: 'mock',
        },
      ],
    });
    aside.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        resumed.push({ sessionId: args[5], prompt: args[6] });
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };

    const binding = router.createBinding({
      name: 'aside-duo',
      leftApp: 'aside',
      leftSessionId: 'aside-left',
      leftTitle: 'Researcher',
      rightApp: 'aside',
      rightSessionId: 'aside-right',
      rightTitle: 'Verifier',
    });

    // Token without asideSessionId is rejected on same-app Aside channel (ambiguous sender)
    const missingId = await router.sendFromAside({
      channelToken: binding.channelToken,
      body: 'who am i',
    });
    expect(missingId.ok).toBe(false);
    expect(missingId.policyCode).toBe('MISSING_IDENTITY');

    // Left Aside sends to Right Aside
    const sentLeft = await router.sendFromAside({
      asideSessionId: 'aside-left',
      bindingRef: binding.name,
      body: 'Check staging deploy',
    });
    expect(sentLeft.ok).toBe(true);
    await worker.tick(Date.now() + 100);
    expect(resumed).toHaveLength(1);
    expect(resumed[0].sessionId).toBe('aside-right');
    expect(resumed[0].prompt).toContain('Check staging deploy');
    expect(resumed[0].prompt).toContain('asideSessionId="aside-right"');

    // Left Aside never reads its own outgoing message
    const leftRecv = router.receiveForAside({
      asideSessionId: 'aside-left',
      bindingRef: binding.name,
      unreadOnly: true,
    });
    expect(leftRecv.ok).toBe(true);
    expect(leftRecv.messages).toHaveLength(0);

    // Operator sends `both` in inbox mode -> BOTH Aside sessions independently receive it
    const broadcast = await router.sendFromOperator({
      bindingRef: binding.id,
      sender: 'operator',
      recipient: 'both',
      body: 'Sync checkpoint',
      push: false,
    });
    expect(broadcast.ok).toBe(true);

    const recvLeft = router.receiveForAside({
      asideSessionId: 'aside-left',
      bindingRef: binding.name,
      unreadOnly: true,
    });
    expect(recvLeft.messages?.map((m) => m.body)).toContain('Sync checkpoint');

    // After Left reads it, Right STILL sees it unread!
    const recvRight = router.receiveForAside({
      asideSessionId: 'aside-right',
      bindingRef: binding.name,
      unreadOnly: true,
    });
    expect(recvRight.messages?.map((m) => m.body)).toContain('Sync checkpoint');
  });

  it('supports same-app bindings over HTTP API (/api/bindings, /command /left & /right, /hooks/inbox) and exposes pickers in web UI', async () => {
    const { dir, store, aside, antigravity, router } = createHarness();
    const adminToken = 'test_sameapp_admin_token_1234567890';
    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      https: false,
      dataDir: dir,
      dbPath: path.join(dir, 'bridge.db'),
      adminToken,
      runtimeStatePath: path.join(dir, 'runtime-state.json'),
      asideBin: null,
      asideTimeoutMs: 5000,
    };

    const srv = createBridgeHttpServer(config, router);
    const bound = await srv.start();
    cleanups.push(async () => {
      await srv.stop();
    });

    const baseUrl = `http://127.0.0.1:${bound.port}`;
    const headers = {
      Authorization: `Bearer ${adminToken}`,
      'Content-Type': 'application/json',
    };

    // Self-binding returns 400
    const selfRes = await fetch(`${baseUrl}/api/bindings`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        leftApp: 'antigravity',
        leftSessionId: 'conv-same',
        rightApp: 'antigravity',
        rightSessionId: 'conv-same',
      }),
    });
    expect(selfRes.status).toBe(400);

    // Create Antigravity <-> Antigravity binding
    const createRes = await fetch(`${baseUrl}/api/bindings`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'agy-http-pair',
        leftApp: 'antigravity',
        leftSessionId: 'conv-1',
        leftTitle: 'Planner',
        rightApp: 'antigravity',
        rightSessionId: 'conv-2',
        rightTitle: 'Builder',
        agyDeliveryMode: 'inbox',
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      binding: { id: string; leftApp: string; rightApp: string };
    };
    expect(created.binding.leftApp).toBe('antigravity');
    expect(created.binding.rightApp).toBe('antigravity');

    // /right command targets conv-2 only (conv-1 hook inbox stays empty)
    const cmdRes = await fetch(
      `${baseUrl}/api/bindings/${created.binding.id}/command`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ command: '/right Start build' }),
      },
    );
    expect(cmdRes.status).toBe(200);

    const inbox1 = (await fetch(`${baseUrl}/api/hooks/inbox/conv-1`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    }).then((r) => r.json())) as { unreadBatches: unknown[] };
    expect(inbox1.unreadBatches).toHaveLength(0);

    const inbox2 = (await fetch(`${baseUrl}/api/hooks/inbox/conv-2`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    }).then((r) => r.json())) as {
      unreadBatches: Array<{ binding: { peerApp: string; peerSessionId: string }; messages: Array<{ body: string }> }>;
    };
    expect(inbox2.unreadBatches).toHaveLength(1);
    expect(inbox2.unreadBatches[0].binding.peerApp).toBe('antigravity');
    expect(inbox2.unreadBatches[0].binding.peerSessionId).toBe('conv-1');
    expect(inbox2.unreadBatches[0].messages[0].body).toBe('Start build');

    // Web UI exposes app pickers for same-app pairing
    const indexHtml = fs.readFileSync(path.resolve(process.cwd(), 'web/index.html'), 'utf8');
    expect(indexHtml).toContain('id="pick-left-app"');
    expect(indexHtml).toContain('id="pick-right-app"');
    expect(aside).toBeTruthy();
    expect(antigravity).toBeTruthy();
    expect(store).toBeTruthy();
  });

  it('G16: enforces 6 consecutive auto-relays, holds excess without dropping, releases on Continue, and stops on [BRIDGE_DONE]', async () => {
    const { dir, store, aside, router, worker } = createHarness({ autoAttachWorker: false });
    const resumed: Array<{ sessionId: string; prompt: string }> = [];
    aside.setBinaryPath('/fake/aside.exe');
    aside.listSessions = async () => ({
      sessions: [
        { id: 'as-a', title: 'A', status: 'idle', incognito: false, ephemeral: false, createdAt: null, updatedAt: null, source: 'mock' },
        { id: 'as-b', title: 'B', status: 'idle', incognito: false, ephemeral: false, createdAt: null, updatedAt: null, source: 'mock' },
      ],
    });
    aside.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        resumed.push({ sessionId: args[5], prompt: args[6] });
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };

    const binding = router.createBinding({
      name: 'aside-loop-guard',
      leftApp: 'aside',
      leftSessionId: 'as-a',
      leftTitle: 'A',
      rightApp: 'aside',
      rightSessionId: 'as-b',
      rightTitle: 'B',
    });

    // 6 consecutive watcher_auto relays succeed
    for (let i = 1; i <= 6; i++) {
      const senderId = i % 2 === 1 ? 'as-a' : 'as-b';
      const r = await router.sendFromAside({
        asideSessionId: senderId,
        bindingRef: binding.id,
        body: `auto hop ${i}`,
        origin: 'watcher_auto',
      });
      expect(r.ok).toBe(true);
      expect(r.held).toBeFalsy();
      expect(r.message?.deliveryState).toBe('queued');
    }
    expect(router.getAutoHopStatus(binding.id)).toEqual({ used: 6, max: 6 });

    // Deliberate agent sends MUST NOT reset the auto-hop counter
    const deliberate = await router.sendFromAside({
      asideSessionId: 'as-a',
      bindingRef: binding.id,
      body: 'manual MCP status update',
      origin: 'agent',
    });
    expect(deliberate.ok).toBe(true);
    expect(deliberate.held).toBeFalsy();
    expect(router.getAutoHopStatus(binding.id).used).toBe(6);

    // 7th consecutive watcher_auto relay is HELD (never dropped)
    const seventh = await router.sendFromAside({
      asideSessionId: 'as-a',
      bindingRef: binding.id,
      body: 'auto hop 7 should hold',
      origin: 'watcher_auto',
    });
    expect(seventh.ok).toBe(true);
    expect(seventh.held).toBe(true);
    expect(seventh.heldReason).toBe('auto_hop_cap');
    expect(seventh.message?.deliveryState).toBeNull();
    expect(store.listHeldMessages(binding.id).map((m) => m.id)).toEqual([seventh.message!.id]);

    // DeliveryWorker does NOT deliver the held message
    await worker.tick(Date.now() + 100);
    expect(resumed.some((r) => r.prompt.includes('auto hop 7 should hold'))).toBe(false);

    // Admin HTTP Continue endpoint releases held message & resets hops
    const adminToken = 'test_g16_admin_token_1234567890';
    const srv = createBridgeHttpServer(
      {
        host: '127.0.0.1',
        port: 0,
        https: false,
        dataDir: dir,
        dbPath: path.join(dir, 'bridge.db'),
        adminToken,
        runtimeStatePath: path.join(dir, 'runtime-state.json'),
        asideBin: null,
        asideTimeoutMs: 5000,
      },
      router,
    );
    const bound = await srv.start();
    cleanups.push(async () => {
      await srv.stop();
    });
    const contRes = await fetch(
      `http://127.0.0.1:${bound.port}/api/bindings/${binding.id}/continue`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${adminToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({}),
      },
    );
    expect(contRes.status).toBe(200);
    const contJson = (await contRes.json()) as { releasedCount: number };
    expect(contJson.releasedCount).toBe(1);
    expect(router.getAutoHopStatus(binding.id).used).toBe(0);

    await worker.tick(Date.now() + 200);
    expect(resumed.some((r) => r.prompt.includes('auto hop 7 should hold'))).toBe(true);

    // Configurable hourly limit for deliberate sends holds without dropping & can be raised
    router.setHourlySendLimit(binding.id, 2);
    const d1 = await router.sendFromAside({ asideSessionId: 'as-a', bindingRef: binding.id, body: 'delib 1' });
    const d2 = await router.sendFromAside({ asideSessionId: 'as-a', bindingRef: binding.id, body: 'delib 2' });
    const d3 = await router.sendFromAside({ asideSessionId: 'as-a', bindingRef: binding.id, body: 'delib 3 held' });
    expect(d1.held).toBeFalsy();
    expect(d2.held).toBeFalsy();
    expect(d3.held).toBe(true);
    expect(d3.heldReason).toBe('hourly_limit');

    const raised = router.continueHeldMessages(binding.id, { raiseHourlyLimitTo: 10 });
    expect(raised.releasedCount).toBe(1);
    expect(raised.hourlyLimit).toBe(10);

    // [BRIDGE_DONE] in prose MUST NOT stop a channel; only [BRIDGE_DONE] alone on the last line of the final batch msg stops it
    const proseMsg = await router.sendFromAside({
      asideSessionId: 'as-a',
      bindingRef: binding.id,
      body: 'We checked [BRIDGE_DONE] handling and found it works.\nPlease continue.',
    });
    expect(proseMsg.ok).toBe(true);
    expect(proseMsg.message?.metadata.stopped).toBe(false);
    const proseEnv = formatAsideDeliveryEnvelope(binding, [proseMsg.message!], {
      targetSide: 'right',
    });
    expect(proseEnv).not.toContain('do NOT reply to continue cross-communication');

    const doneSend = await router.sendFromAside({
      asideSessionId: 'as-a',
      bindingRef: binding.id,
      body: 'All checks passed.\n[BRIDGE_DONE]',
    });
    expect(doneSend.ok).toBe(true);
    const envText = formatAsideDeliveryEnvelope(binding, [doneSend.message!], {
      targetSide: 'right',
    });
    expect(envText).toContain('[BRIDGE_DONE]');
    expect(envText).toContain('do NOT reply to continue cross-communication');

    // Batch where first msg had [BRIDGE_DONE] but LAST msg does NOT -> NOT stopped
    const batchEnv = formatAsideDeliveryEnvelope(
      binding,
      [doneSend.message!, proseMsg.message!],
      { targetSide: 'right' },
    );
    expect(batchEnv).not.toContain('do NOT reply to continue cross-communication');

    await worker.tick(Date.now() + 300);

    // Watcher sees as-b answer after the [BRIDGE_DONE] turn -> MUST NOT auto-relay back to as-a
    let revB = 1;
    let ansB = 'baseline';
    aside.inspectSession = async (id) => ({
      ok: true,
      session: { id, status: 'idle', transcriptRevision: id === 'as-b' ? revB : 1 },
      answer: id === 'as-b' ? ansB : 'baseline-a',
    });
    const watcher = new VerificationAutoWatcher(router, 60_000);
    await watcher.pollOnce(); // seed baseline
    revB = 2;
    ansB = 'Thanks, acknowledged.';
    const pollAfterDone = await watcher.pollOnce();
    expect(pollAfterDone.repliesRelayed).toBe(0);
  }, 15_000);

  it('G16 Pass 2: two always-replying sessions produce 6 auto-relays + 1 held message, Continue resumes, and held messages never leak to receive or hook inbox', async () => {
    const { dir, store, aside, antigravity, router, worker } = createHarness({ autoAttachWorker: false });
    aside.setBinaryPath('/fake/aside.exe');

    // Simulated two Aside sessions that always reply to every incoming resume
    const sessionState: Record<
      string,
      { rev: number; answer: string; status: string; turns: number }
    > = {
      'as-ping': { rev: 1, answer: 'init-ping', status: 'idle', turns: 0 },
      'as-pong': { rev: 1, answer: 'init-pong', status: 'idle', turns: 0 },
    };
    aside.listSessions = async () => ({
      sessions: Object.entries(sessionState).map(([id, st]) => ({
        id,
        title: id,
        status: st.status,
        incognito: false,
        ephemeral: false,
        createdAt: null,
        updatedAt: null,
        source: 'mock',
      })),
    });
    aside.inspectSession = async (id) => ({
      ok: true,
      session: {
        id,
        status: sessionState[id]?.status ?? 'idle',
        transcriptRevision: sessionState[id]?.rev ?? 1,
      },
      answer: sessionState[id]?.answer ?? '',
    });
    aside.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        const sid = args[5];
        const prompt = args[6] ?? '';
        const msgIdMatch = prompt.match(/\[Bridge msg (msg_[a-zA-Z0-9_-]+)/);
        const replyTag = msgIdMatch ? `[re ${msgIdMatch[1]}]\n` : '';
        const st = sessionState[sid];
        st.turns += 1;
        st.rev = 0; // Matches real aside.exe which always reports transcriptRevision: 0
        st.answer = `${replyTag}reply-from-${sid}-turn-${st.turns}`;
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };

    const binding = router.createBinding({
      name: 'ping-pong',
      leftApp: 'aside',
      leftSessionId: 'as-ping',
      rightApp: 'aside',
      rightSessionId: 'as-pong',
    });

    const watcher = new VerificationAutoWatcher(router, 60_000);
    await watcher.pollOnce(); // seed baselines

    // Operator sends 1 seed prompt to as-ping -> triggers real worker + watcher ping-pong loop
    await router.sendFromOperator({
      bindingRef: binding.id,
      sender: 'operator',
      recipient: 'aside',
      targetSide: 'left',
      body: 'Start ping pong',
    });

    let totalRelayed = 0;
    for (let step = 0; step < 12; step++) {
      await worker.tick(Date.now() + step * 100);
      const poll = await watcher.pollOnce();
      totalRelayed += poll.repliesRelayed;
    }

    // Must produce EXACTLY 6 automatic relays and 1 HELD message (the 7th reply)
    expect(totalRelayed).toBe(6);
    expect(router.getAutoHopStatus(binding.id)).toEqual({ used: 6, max: 6 });
    const heldBeforeContinue = store.listHeldMessages(binding.id);
    expect(heldBeforeContinue).toHaveLength(1);
    expect(heldBeforeContinue[0].metadata.heldReason).toBe('auto_hop_cap');

    // Held message MUST NOT appear in receiveForAside!
    const targetSide = heldBeforeContinue[0].metadata.targetSide as 'left' | 'right';
    const targetSid =
      targetSide === 'left' ? binding.leftSessionId : binding.rightSessionId;
    const recvWhileHeld = router.receiveForAside({
      asideSessionId: targetSid,
      bindingRef: binding.id,
      unreadOnly: true,
    });
    expect(recvWhileHeld.messages?.some((m) => m.id === heldBeforeContinue[0].id)).toBe(false);

    // Clicking Continue releases the held message (clearing `stopped`), and loop resumes!
    const cont = router.continueHeldMessages(binding.id);
    expect(cont.ok).toBe(true);
    expect(cont.releasedCount).toBe(1);
    expect(cont.messages?.[0].metadata.stopped).toBeUndefined();

    await worker.tick(Date.now() + 5000);
    const afterContinuePoll = await watcher.pollOnce();
    expect(afterContinuePoll.repliesRelayed).toBe(1);

    // Held message targeting Antigravity MUST NEVER appear in /api/hooks/inbox or receiveForAntigravity!
    const agyBinding = router.createBinding({
      name: 'agy-held-check',
      antigravityConversationId: 'agy-dest',
      asideSessionId: 'as-src',
      agyDeliveryMode: 'inbox',
    });
    router.setHourlySendLimit(agyBinding.id, 1);
    await router.sendFromAside({
      asideSessionId: 'as-src',
      bindingRef: agyBinding.id,
      body: 'allowed msg 1',
    });
    const heldAgy = await router.sendFromAside({
      asideSessionId: 'as-src',
      bindingRef: agyBinding.id,
      body: 'HELD_SECRET_MSG_2',
    });
    expect(heldAgy.held).toBe(true);

    const agyRecv = router.receiveForAntigravity({
      conversationId: 'agy-dest',
      bindingRef: agyBinding.id,
      unreadOnly: true,
    });
    expect(agyRecv.messages?.map((m) => m.body)).toEqual(['allowed msg 1']);
    expect(agyRecv.messages?.some((m) => m.body === 'HELD_SECRET_MSG_2')).toBe(false);

    const adminToken = 'test_g16p2_admin_1234567890';
    const srv = createBridgeHttpServer(
      {
        host: '127.0.0.1',
        port: 0,
        https: false,
        dataDir: dir,
        dbPath: path.join(dir, 'bridge.db'),
        adminToken,
        runtimeStatePath: path.join(dir, 'runtime-state.json'),
        asideBin: null,
        asideTimeoutMs: 5000,
      },
      router,
    );
    const bound = await srv.start();
    cleanups.push(async () => {
      await srv.stop();
    });
    const hookRes = (await fetch(
      `http://127.0.0.1:${bound.port}/api/hooks/inbox/agy-dest`,
      { headers: { Authorization: `Bearer ${adminToken}` } },
    ).then((r) => r.json())) as {
      unreadBatches: Array<{ messages: Array<{ body: string }> }>;
    };
    const hookBodies = hookRes.unreadBatches.flatMap((b) => b.messages.map((m) => m.body));
    expect(hookBodies).not.toContain('HELD_SECRET_MSG_2');

    // Global /api/status exposes heldDeliveries so global All-Channels banner renders Continue
    const statusRes = (await fetch(`http://127.0.0.1:${bound.port}/api/status`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    }).then((r) => r.json())) as { heldDeliveries: Array<{ id: string }> };
    expect(statusRes.heldDeliveries.some((h) => h.id === heldAgy.message?.id)).toBe(true);
    expect(antigravity).toBeTruthy();
  }, 15_000);

  it('G17 Pass 3: [re <msgId>] protocol works with transcriptRevision=0 always and no transcript (busy session B+A, repeated identical answers, private turns, missing/forged/reused tags, fast/long/restart)', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-g17-pass3-'));
    const dbPath = path.join(dir, 'bridge.db');
    cleanups.push(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    const store1 = new BridgeStore(dbPath);
    const aside1 = new AsideAdapter('/fake/aside.exe', 5000);
    const agy1 = new AntigravityAdapter(path.join(dir, 'rt1.json'), store1);
    agy1.listActiveConversationIds = async () => null;
    agy1.checkConversationLiveness = async () => ({ state: 'unknown' });
    const router1 = new BridgeRouter(store1, aside1, agy1);
    const worker1 = new DeliveryWorker(router1, 60_000);
    const watcher1 = new VerificationAutoWatcher(router1, 60_000, {
      unmatchedOwnerGraceTicks: 1,
      notifyAsideOnUnmatched: false,
    });
    router1.attachWatcher(watcher1);

    const aChan = router1.createBinding({
      name: 'chan-a',
      antigravityConversationId: 'agy-a',
      asideSessionId: 'as-busy',
      agyDeliveryMode: 'inbox',
    });
    const bChan = router1.createBinding({
      name: 'chan-b',
      antigravityConversationId: 'agy-b',
      asideSessionId: 'as-busy',
      agyDeliveryMode: 'inbox',
    });

    // Real aside.exe ALWAYS returns transcriptRevision: 0 and NO transcript!
    let status = 'running';
    let answer = 'old baseline';
    const resumedPrompts: string[] = [];

    aside1.listSessions = async () => ({
      sessions: [
        { id: 'as-busy', title: 'Busy', status, incognito: false, ephemeral: false, createdAt: null, updatedAt: null, source: 'mock' },
      ],
    });
    aside1.inspectSession = async (id) => ({
      ok: true,
      session: { id, status: id === 'as-busy' ? status : 'idle', transcriptRevision: 0 },
      answer: id === 'as-busy' ? answer : '',
      raw: {
        session: { id, status: id === 'as-busy' ? status : 'idle', transcriptRevision: 0 },
        answer: id === 'as-busy' ? answer : '',
      },
    });
    aside1.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        const prompt = args[6];
        resumedPrompts.push(prompt);
        const m = prompt.match(/\[Bridge msg (msg_[a-zA-Z0-9_-]+)/);
        const msgId = m?.[1] ?? 'unknown';
        // Envelope MUST instruct Aside to start with `[re <msgId>]`
        expect(prompt).toContain(`[re ${msgId}]`);
        if (prompt.includes('SAY:BRAVO1')) {
          answer = `[re ${msgId}]\nBRAVO1`;
        } else if (prompt.includes('SAY:ALPHA2')) {
          answer = `[re ${msgId}]\nALPHA2`;
        } else if (prompt.includes('SAY:ALPHA1')) {
          answer = `[re ${msgId}]\nALPHA1`;
        } else if (prompt.includes('FORGET_TAG')) {
          answer = 'Private or untagged reply with secret 999';
        }
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };

    await watcher1.pollOnce(); // seed baseline

    // --- 1. Busy session running Abe's private turn PRIVATE2 while B sends BRAVO1 and A sends ALPHA2 ---
    const bMsg = await router1.sendFromAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      body: 'SAY:BRAVO1',
    });
    const aMsg2 = await router1.sendFromAntigravity({
      conversationId: 'agy-a',
      bindingRef: aChan.id,
      body: 'SAY:ALPHA2',
    });
    await worker1.tick(Date.now());
    // Must stay in Bridge's queue while running without transcript
    expect(store1.getMessageById(bMsg.message!.id)!.deliveryState).toBe('queued');
    expect(store1.getMessageById(aMsg2.message!.id)!.deliveryState).toBe('queued');
    expect(resumedPrompts).toHaveLength(0);

    // Abe's private turn PRIVATE2 finishes -> MUST go NOWHERE!
    status = 'idle';
    answer = 'PRIVATE2';
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    expect(router1.receiveForAntigravity({ conversationId: 'agy-b', bindingRef: bChan.id, unreadOnly: false }).messages).toHaveLength(0);
    expect(router1.receiveForAntigravity({ conversationId: 'agy-a', bindingRef: aChan.id, unreadOnly: false }).messages).toHaveLength(0);

    // Back-to-back worker ticks WITHOUT an intermediate watcher.pollOnce():
    // Tick 1 resumes Channel B (BRAVO1); Tick 2 flushes watcher BEFORE starting Channel A (ALPHA2)!
    await worker1.tick(Date.now() + 100);
    await worker1.tick(Date.now() + 200);
    // Final watcher poll captures Channel A's ALPHA2
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(1);

    // B got ONLY BRAVO1 (no PRIVATE2, no ALPHA2); A got ONLY ALPHA2 (no BRAVO1, no PRIVATE2)!
    expect(
      router1.receiveForAntigravity({ conversationId: 'agy-b', bindingRef: bChan.id, unreadOnly: true }).messages?.map((m) => m.body),
    ).toEqual(['BRAVO1']);
    expect(
      router1.receiveForAntigravity({ conversationId: 'agy-a', bindingRef: aChan.id, unreadOnly: true }).messages?.map((m) => m.body),
    ).toEqual(['ALPHA2']);

    // --- 2. Repeated identical answer TWICE (SAY:ALPHA1 x2, transcriptRevision=0 always!) followed by PRIVATE1 ---
    const rep1 = await router1.sendFromAntigravity({
      conversationId: 'agy-a',
      bindingRef: aChan.id,
      body: 'SAY:ALPHA1',
    });
    await worker1.tick(Date.now() + 300);
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(1);
    // Polling again with the SAME [re rep1] MUST NOT duplicate!
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);

    const rep2 = await router1.sendFromAntigravity({
      conversationId: 'agy-a',
      bindingRef: aChan.id,
      body: 'SAY:ALPHA1',
    });
    await worker1.tick(Date.now() + 400);
    // Identical reply body "ALPHA1" with new message ID rep2 MUST STILL relay!
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(1);
    expect(
      router1.receiveForAntigravity({ conversationId: 'agy-a', bindingRef: aChan.id, unreadOnly: true }).messages?.map((m) => m.body),
    ).toEqual(['ALPHA1', 'ALPHA1']);

    // Followed immediately by Abe's private turn PRIVATE1 -> MUST NOT leak to A or B!
    answer = 'PRIVATE1';
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    expect(router1.receiveForAntigravity({ conversationId: 'agy-a', bindingRef: aChan.id, unreadOnly: true }).messages).toHaveLength(0);
    expect(router1.receiveForAntigravity({ conversationId: 'agy-b', bindingRef: bChan.id, unreadOnly: true }).messages).toHaveLength(0);

    // --- 3. Missing [re] tag on a Bridge turn -> fail-closed (no leak, records "No matched reply") ---
    const forgotMsg = await router1.sendFromAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      body: 'FORGET_TAG',
    });
    await worker1.tick(Date.now() + 500);
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    const forgotRow = store1.getMessageById(forgotMsg.message!.id)!;
    expect(forgotRow.deliveryDetail).toMatch(/No matched reply/i);
    expect(forgotRow.deliveryDetail).not.toContain('secret 999');
    expect(router1.receiveForAntigravity({ conversationId: 'agy-b', bindingRef: bChan.id, unreadOnly: true }).messages).toHaveLength(0);

    // --- 4. Forged / nonexistent / wrong-session / already-answered [re <msgId>] -> NEVER relayed ---
    // 4a. Nonexistent ID
    answer = '[re msg_nonexistent_999]\nForged body';
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    // 4b. Already-answered ID (reusing rep1)
    answer = `[re ${rep1.message!.id}]\nReplayed old id`;
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    // 4c. Valid message from a DIFFERENT Aside session
    const otherBinding = router1.createBinding({
      name: 'chan-other',
      antigravityConversationId: 'agy-other',
      asideSessionId: 'as-other',
      agyDeliveryMode: 'inbox',
    });
    const otherMsg = await router1.sendFromAntigravity({
      conversationId: 'agy-other',
      bindingRef: otherBinding.id,
      body: 'Other session task',
    });
    store1.updateDelivery(otherMsg.message!.id, { deliveryState: 'started', deliveryStatus: 'started' });
    answer = `[re ${otherMsg.message!.id}]\nCross-session spoof attempt`;
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(0);
    expect(router1.receiveForAntigravity({ conversationId: 'agy-other', bindingRef: otherBinding.id, unreadOnly: true }).messages).toHaveLength(0);
    expect(rep2.ok).toBe(true);

    // --- 5. Fast reply (<5s), progress note mid-turn, long turn (>30m), and full Relay restart (all with rev=0!) ---
    let resolveResume!: () => void;
    let fastMsgId = '';
    aside1.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        const m = args[6].match(/\[Bridge msg (msg_[a-zA-Z0-9_-]+)/);
        fastMsgId = m?.[1] ?? '';
        answer = `[re ${fastMsgId}]\nLightning fast reply under 5s`;
        await new Promise<void>((r) => {
          resolveResume = r;
        });
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };
    await router1.sendFromAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      body: 'Fast question',
    });
    const tickPromise = worker1.tick(Date.now() + 600);
    await new Promise((r) => setTimeout(r, 25));
    expect((await watcher1.pollOnce()).repliesRelayed).toBe(1);
    resolveResume();
    await tickPromise;

    // Reply across a full Relay restart (rev=0 always, answer finishes while relay is down!)
    router1.setHourlySendLimit(bChan.id, 17);
    aside1.run = async () => ({
      ok: true,
      stdout: '{"outcome":"timed_out"}',
      stderr: '',
      json: { outcome: 'timed_out' },
    });
    const restartMsg = await router1.sendFromAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      body: 'Run task across relay restart',
    });
    await worker1.tick(Date.now() + 700);
    store1.close();

    // Brand-new Relay instance opens the same SQLite DB after restart
    const store2 = new BridgeStore(dbPath);
    const aside2 = new AsideAdapter('/fake/aside.exe', 5000);
    const agy2 = new AntigravityAdapter(path.join(dir, 'rt2.json'), store2);
    agy2.listActiveConversationIds = async () => null;
    agy2.checkConversationLiveness = async () => ({ state: 'unknown' });
    const router2 = new BridgeRouter(store2, aside2, agy2);
    const watcher2 = new VerificationAutoWatcher(router2, 60_000);
    cleanups.push(() => store2.close());

    expect(router2.getHourlySendLimit(bChan.id)).toBe(17);

    // Aside finished its turn while Relay was restarting (transcriptRevision=0, NO transcript!)
    answer = `[re ${restartMsg.message!.id}]\nFinished while relay was restarting`;
    aside2.inspectSession = async () => ({
      ok: true,
      session: { id: 'as-busy', status: 'idle', transcriptRevision: 0 },
      answer,
      raw: { session: { id: 'as-busy', status: 'idle', transcriptRevision: 0 }, answer },
    });

    // Very first poll after restart MUST relay ONCE (never swallowed by baseline seeding)
    expect((await watcher2.pollOnce()).repliesRelayed).toBe(1);
    expect((await watcher2.pollOnce()).repliesRelayed).toBe(0);
    const afterRestartMsgs = router2.receiveForAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      unreadOnly: true,
    });
    expect(afterRestartMsgs.messages?.some((m) => m.body === 'Finished while relay was restarting')).toBe(true);

    // --- 6. Transcript-present fallback still works cleanly ---
    const bTranscript = await router2.sendFromAntigravity({
      conversationId: 'agy-b',
      bindingRef: bChan.id,
      body: 'Transcript check task',
    });
    store2.updateDelivery(bTranscript.message!.id, { deliveryState: 'started', deliveryStatus: 'started' });
    aside2.inspectSession = async () => ({
      ok: true,
      session: { id: 'as-busy', status: 'idle', transcriptRevision: 0 },
      answer: 'Answer to Abe in transcript mode',
      raw: {
        messages: [
          { role: 'user', content: 'Hey Aside, check my calendar' },
          { role: 'assistant', content: 'Answer to Abe in transcript mode' },
        ],
      },
    });
    expect((await watcher2.pollOnce()).repliesRelayed).toBe(0);

    aside2.inspectSession = async () => ({
      ok: true,
      session: { id: 'as-busy', status: 'idle', transcriptRevision: 0 },
      answer: 'Answer to Channel B in transcript mode',
      raw: {
        messages: [
          { role: 'user', content: `[Bridge msg ${bTranscript.message!.id} | Channel: chan-b]\nTranscript check task` },
          { role: 'assistant', content: 'Answer to Channel B in transcript mode' },
        ],
      },
    });
    expect((await watcher2.pollOnce()).repliesRelayed).toBe(1);
  }, 15_000);

  it('G17: watcher relays Aside replies ONLY to the single channel that started the turn and ignores unsolicited turns', async () => {
    const { aside, antigravity, router, worker } = createHarness();
    const pushed: Array<{ conversationId: string; prompt: string }> = [];
    antigravity.pushMessage = async (conversationId, prompt) => {
      pushed.push({ conversationId, prompt });
      return { delivered: true, detail: `pushed to ${conversationId}` };
    };
    aside.setBinaryPath('/fake/aside.exe');
    aside.listSessions = async () => ({
      sessions: [
        { id: 'as-shared', title: 'Shared Aside', status: 'idle', incognito: false, ephemeral: false, createdAt: null, updatedAt: null, source: 'mock' },
      ],
    });
    aside.run = async () => ({
      ok: true,
      stdout: '{"outcome":"completed"}',
      stderr: '',
      json: { outcome: 'completed' },
    });

    const b1 = router.createBinding({
      name: 'chan-one',
      antigravityConversationId: 'agy-1',
      asideSessionId: 'as-shared',
    });
    const b2 = router.createBinding({
      name: 'chan-two',
      antigravityConversationId: 'agy-2',
      asideSessionId: 'as-shared',
    });

    let rev = 10;
    let ans = 'initial';
    aside.inspectSession = async () => ({
      ok: true,
      session: { id: 'as-shared', status: 'idle', transcriptRevision: rev },
      answer: ans,
    });

    const watcher = new VerificationAutoWatcher(router, 60_000);
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);

    // 1. Unsolicited Aside turn (user talked directly to Aside; no Bridge message started it)
    rev = 11;
    ans = 'Private answer for Abe only';
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    await worker.tick(Date.now() + 100);
    expect(pushed).toHaveLength(0);

    // 2. Bridge message sent on b1 ONLY -> reply must relay ONLY to agy-1 (never agy-2)
    const sentB1 = await router.sendFromAntigravity({
      conversationId: 'agy-1',
      bindingRef: b1.id,
      body: 'Run check for chan-one',
    });
    await worker.tick(Date.now() + 200);

    rev = 0;
    ans = `[re ${sentB1.message!.id}]\nResult specifically for chan-one`;
    const relayed = await watcher.pollOnce();
    expect(relayed.repliesRelayed).toBe(1);
    await worker.tick(Date.now() + 300);

    expect(pushed).toHaveLength(1);
    expect(pushed[0].conversationId).toBe('agy-1');
    expect(pushed[0].prompt).toContain('Result specifically for chan-one');
    expect(pushed[0].prompt).not.toContain(`[re ${sentB1.message!.id}]`);

    // Verify b2 has zero messages from this turn
    const b2Inbox = router.receiveForAntigravity({
      conversationId: 'agy-2',
      bindingRef: b2.id,
      unreadOnly: false,
    });
    expect(b2Inbox.messages).toHaveLength(0);
  });

  it('G23: message waiting >10 min behind busy turn survives Aside offline & non-offline clock starts at first fail', async () => {
    const { store, aside, router, worker } = createHarness({ autoAttachWorker: false });
    const t0 = 1_800_000_000_000;
    const binding = router.createBinding({
      name: 'g23-long-wait',
      antigravityConversationId: 'agy-g23',
      asideSessionId: 'as-g23',
      agyDeliveryMode: 'inbox',
    });

    let asideState: 'running' | 'offline' | 'idle' = 'running';
    let resumedCount = 0;
    aside.setBinaryPath('/fake/aside.exe');
    aside.listSessions = async () => {
      if (asideState === 'offline') {
        return { sessions: [], error: 'ECONNREFUSED: Aside daemon not running' };
      }
      return {
        sessions: [
          {
            id: 'as-g23',
            title: 'Long Turn',
            status: asideState,
            incognito: false,
            ephemeral: false,
            createdAt: null,
            updatedAt: null,
            source: 'mock',
          },
        ],
      };
    };
    aside.inspectSession = async (id) => {
      if (asideState === 'offline') {
        return { ok: false, error: 'ECONNREFUSED: Aside daemon not running' };
      }
      return {
        ok: true,
        session: { id, status: asideState, transcriptRevision: 0 },
        answer: '',
      };
    };
    aside.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        resumedCount++;
        return { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };
      }
      return { ok: true, stdout: '{}', stderr: '', json: {} };
    };

    const sent = await router.sendFromAntigravity({
      conversationId: 'agy-g23',
      bindingRef: binding.id,
      body: 'Wait behind 15 min turn',
    });
    const msgId = sent.message!.id;
    // Simulate message queued at t0
    store.updateDelivery(msgId, { queuedAt: t0 });

    // 1. Waits 15 minutes behind running session (> 10 min DELIVERY_GIVE_UP_MS)
    await worker.tick(t0 + 15 * 60_000);
    expect(store.getMessageById(msgId)!.deliveryState).toBe('queued');
    expect(resumedCount).toBe(0);

    // 2. Aside goes offline for 1 minute -> MUST remain queued with "Aside offline", NEVER fail!
    asideState = 'offline';
    await worker.tick(t0 + 15 * 60_000 + 5_000);
    let row = store.getMessageById(msgId)!;
    expect(row.deliveryState).toBe('queued');
    expect(row.deliveryDetail).toMatch(/Aside offline/i);

    await worker.tick(t0 + 16 * 60_000);
    row = store.getMessageById(msgId)!;
    expect(row.deliveryState).toBe('queued');
    expect(row.deliveryDetail).toMatch(/Aside offline/i);

    // 3. Aside comes back online and idle -> delivered ONCE automatically without manual retry!
    asideState = 'idle';
    await worker.tick(t0 + 16 * 60_000 + 20_000);
    row = store.getMessageById(msgId)!;
    expect(row.deliveryState).toBe('started');
    expect(resumedCount).toBe(1);

    // 4. Non-offline resume error after 15 min wait MUST start 10-min give-up clock at FIRST fail,
    //    NOT queuedAt, and reset when reachable!
    const sent2 = await router.sendFromAntigravity({
      conversationId: 'agy-g23',
      bindingRef: binding.id,
      body: 'Wait 15 min then transient error',
    });
    const msg2Id = sent2.message!.id;
    store.updateDelivery(msg2Id, { queuedAt: t0 });
    asideState = 'idle';
    let failResume = true;
    aside.run = async () =>
      failResume
        ? { ok: false, stdout: '', stderr: 'HTTP 500 internal', error: 'HTTP 500 internal' }
        : { ok: true, stdout: '{"outcome":"completed"}', stderr: '', json: { outcome: 'completed' } };

    // First failure at t0 + 15 min -> MUST retry (queued), NOT fail immediately!
    await worker.tick(t0 + 15 * 60_000);
    expect(store.getMessageById(msg2Id)!.deliveryState).toBe('queued');

    // Recover 1 min later -> delivers once!
    failResume = false;
    await worker.tick(t0 + 16 * 60_000);
    expect(store.getMessageById(msg2Id)!.deliveryState).toBe('started');
  });

  it('G17: failed relayVerifiedAnswer retries without silent loss, untagged first/repeat reply clears started, and batch marks all delivered', async () => {
    const { store, aside, router, worker } = createHarness({ autoAttachWorker: false });
    const binding = router.createBinding({
      name: 'g17-hardening',
      antigravityConversationId: 'agy-g17',
      asideSessionId: 'as-g17',
      agyDeliveryMode: 'inbox',
    });
    aside.setBinaryPath('/fake/aside.exe');

    let status: 'idle' | 'running' = 'idle';
    let answer = '';
    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'as-g17',
          title: 'G17',
          status,
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: 'mock',
        },
      ],
    });
    aside.inspectSession = async (id) => ({
      ok: true,
      session: { id, status, transcriptRevision: 0 },
      answer,
    });
    aside.run = async () => ({
      ok: true,
      stdout: '{"outcome":"completed"}',
      stderr: '',
      json: { outcome: 'completed' },
    });

    const watcher = new VerificationAutoWatcher(router, 60_000, {
      seedBaselinesOnFirstPoll: true,
      autoRelayReplies: true,
      unmatchedOwnerGraceTicks: 1,
      notifyAsideOnUnmatched: false,
    });
    router.attachWatcher(watcher);

    // 1. First-ever reply in a fresh session (baselineAnswer === null) lacks [re] tag ->
    //    MUST mark "No matched reply" (not stay stuck at "started") and leak zero answer text!
    const firstMsg = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'First question',
    });
    await worker.tick(Date.now());
    expect(store.getMessageById(firstMsg.message!.id)!.deliveryState).toBe('started');
    answer = 'Untagged secret first reply';
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    const firstRow = store.getMessageById(firstMsg.message!.id)!;
    expect(firstRow.deliveryState).toBe('delivered');
    expect(firstRow.deliveryDetail).toMatch(/No matched reply/i);
    expect(firstRow.deliveryDetail).not.toContain('secret first reply');

    // 2. Repeated IDENTICAL untagged reply -> after 2 idle ticks, marked "No matched reply" too!
    const repUntagged = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'Second question',
    });
    await worker.tick(Date.now() + 100);
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect(store.getMessageById(repUntagged.message!.id)!.deliveryState).toBe('delivered');
    expect(store.getMessageById(repUntagged.message!.id)!.deliveryDetail).toMatch(/No matched reply/i);

    // 3. Coalesced 2-message batch + first sendFromAside FAILS -> NOT marked answered;
    //    retries on next poll, succeeds ONCE, and marks BOTH messages delivered!
    const b1 = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'Batch part 1',
    });
    const b2 = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'Batch part 2',
    });
    await worker.tick(Date.now() + 200);
    expect(store.getMessageById(b1.message!.id)!.deliveryState).toBe('started');
    expect(store.getMessageById(b2.message!.id)!.deliveryState).toBe('started');

    answer = `[re ${b2.message!.id}]\nCombined batch answer`;
    const origSendFromAside = router.sendFromAside.bind(router);
    let failFirstSend = true;
    router.sendFromAside = async (input) => {
      if (failFirstSend) {
        failFirstSend = false;
        return { ok: false, error: 'Simulated transient store failure' };
      }
      return origSendFromAside(input);
    };

    // Attempt 1 fails -> MUST NOT mark answered, failure detail recorded
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect(store.isAsideMessageAnswered(b2.message!.id)).toBe(false);
    expect(store.getMessageById(b2.message!.id)!.deliveryDetail).toMatch(/Reply relay failed/i);

    // Attempt 2 succeeds -> relayed ONCE, BOTH b1 and b2 marked delivered!
    expect((await watcher.pollOnce()).repliesRelayed).toBe(1);
    expect(store.isAsideMessageAnswered(b2.message!.id)).toBe(true);
    expect(store.getMessageById(b1.message!.id)!.deliveryState).toBe('delivered');
    expect(store.getMessageById(b2.message!.id)!.deliveryState).toBe('delivered');

    // Attempt 3 does NOT duplicate
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    const inbox = router.receiveForAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      unreadOnly: true,
    });
    expect(inbox.messages?.map((m) => m.body)).toEqual(['Combined batch answer']);

    // 4. G17 (reply persistence across subsequent turns): if sendFromAside fails on Turn 1
    //    AND Turn 2 immediately finishes with a new answer before retry, Turn 1's saved reply
    //    MUST NOT be lost — BOTH Turn 1 and Turn 2 are relayed!
    const t1 = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'Turn 1 question',
    });
    await worker.tick(Date.now() + 300);
    const t2 = await router.sendFromAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      body: 'Turn 2 question',
    });
    store.updateDelivery(t2.message!.id, { deliveryState: 'started', deliveryStatus: 'started' });

    answer = `[re ${t1.message!.id}]\nTurn 1 important answer`;
    let failOnce = true;
    router.sendFromAside = async (input) => {
      if (failOnce) {
        failOnce = false;
        return { ok: false, error: 'Temporary failure on Turn 1' };
      }
      return origSendFromAside(input);
    };
    expect((await watcher.pollOnce()).repliesRelayed).toBe(0);
    expect(store.getMessageById(t1.message!.id)!.metadata?.pendingAsideReply).toBe(
      'Turn 1 important answer',
    );

    // Turn 2 completes BEFORE the next watcher poll, overwriting inspect.answer!
    answer = `[re ${t2.message!.id}]\nTurn 2 follow-up answer`;
    expect((await watcher.pollOnce()).repliesRelayed).toBe(2);
    const bothInbox = router.receiveForAntigravity({
      conversationId: 'agy-g17',
      bindingRef: binding.id,
      unreadOnly: true,
    });
    expect(bothInbox.messages?.map((m) => m.body)).toEqual([
      'Turn 1 important answer',
      'Turn 2 follow-up answer',
    ]);
  });

  it('G23 (parts a & b): nonexistent Aside session fails immediately, and resume timeout marks outcome unknown without blind resend', async () => {
    const { store, aside, router, worker } = createHarness({ autoAttachWorker: false });
    const missingBinding = router.createBinding({
      name: 'g23-missing',
      antigravityConversationId: 'agy-missing',
      asideSessionId: 'as-does-not-exist',
      agyDeliveryMode: 'inbox',
    });
    aside.setBinaryPath('/fake/aside.exe');

    // (a) Aside daemon IS reachable (`listSessions` ok), but `inspectSession` returns "Session not found"
    aside.listSessions = async () => ({ sessions: [] });
    aside.inspectSession = async () => ({
      ok: false,
      error: 'Session not found: as-does-not-exist',
    });
    const m1 = await router.sendFromAntigravity({
      conversationId: 'agy-missing',
      bindingRef: missingBinding.id,
      body: 'Hello missing session',
    });
    await worker.tick(Date.now());
    const row1 = store.getMessageById(m1.message!.id)!;
    expect(row1.deliveryState).toBe('failed');
    expect(row1.deliveryDetail).toMatch(/Aside session not found/i);
    expect(row1.deliveryDetail).not.toMatch(/Aside offline/i);
    expect(row1.attempts).toBe(1);

    // (b) Outer 25s CLI timeout on `session resume` MUST mark outcome unknown (`failed`, no nextAttemptAt)
    //     and NEVER blindly resend on subsequent ticks!
    const timeoutBinding = router.createBinding({
      name: 'g23-timeout',
      antigravityConversationId: 'agy-timeout',
      asideSessionId: 'as-slow-cli',
      agyDeliveryMode: 'inbox',
    });
    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'as-slow-cli',
          title: 'Slow CLI',
          status: 'idle',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: 'mock',
        },
      ],
    });
    let resumeCalls = 0;
    aside.run = async () => {
      resumeCalls += 1;
      return {
        ok: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        error: 'Aside CLI timed out after 25s',
      };
    };
    const m2 = await router.sendFromAntigravity({
      conversationId: 'agy-timeout',
      bindingRef: timeoutBinding.id,
      body: 'Run once only',
    });
    const t0 = Date.now();
    await worker.tick(t0);
    await worker.tick(t0 + 20_000);
    await worker.tick(t0 + 60_000);
    const row2 = store.getMessageById(m2.message!.id)!;
    expect(resumeCalls).toBe(1);
    expect(row2.deliveryState).toBe('failed');
    expect(row2.deliveryDetail).toMatch(/Delivery result unknown/i);
    expect(row2.deliveryDetail).not.toMatch(/Aside offline/i);
    expect(row2.nextAttemptAt).toBeNull();

    // Part (c): `session queue` 20s timeout on a running session MUST ALSO mark "Delivery result unknown"
    // without calling scheduleRetry (never double-queueing the prompt!).
    const busyBinding = router.createBinding({
      name: 'g23-queue-timeout',
      antigravityConversationId: 'agy-q-timeout',
      asideSessionId: 'as-busy-q-timeout',
      agyDeliveryMode: 'inbox',
    });
    aside.listSessions = async () => ({
      sessions: [
        {
          id: 'as-busy-q-timeout',
          title: 'Busy Q Timeout',
          status: 'running',
          incognito: false,
          ephemeral: false,
          createdAt: null,
          updatedAt: null,
          source: 'mock',
        },
      ],
    });
    aside.inspectSession = async () => ({
      ok: true,
      session: {
        id: 'as-busy-q-timeout',
        status: 'running',
        transcriptRevision: 3,
        messages: [{ role: 'user', content: 'prior prompt' }],
      },
    });
    let queueCalls = 0;
    aside.run = async () => {
      queueCalls += 1;
      return {
        ok: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        error: 'Aside CLI timed out after 20s',
      };
    };
    const m3 = await router.sendFromAntigravity({
      conversationId: 'agy-q-timeout',
      bindingRef: busyBinding.id,
      body: 'Queue once only',
    });
    const tq = Date.now();
    await worker.tick(tq);
    await worker.tick(tq + 20_000);
    await worker.tick(tq + 60_000);
    const row3 = store.getMessageById(m3.message!.id)!;
    expect(queueCalls).toBe(1);
    expect(row3.deliveryState).toBe('failed');
    expect(row3.deliveryDetail).toMatch(/Delivery result unknown/i);
    expect(row3.nextAttemptAt).toBeNull();
  });
});
