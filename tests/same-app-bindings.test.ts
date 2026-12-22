import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AntigravityAdapter } from '../src/adapters/antigravity.js';
import { AsideAdapter } from '../src/adapters/aside.js';
import type { BridgeConfig } from '../src/config.js';
import { DeliveryWorker } from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { createBridgeHttpServer } from '../src/server/http.js';
import { BridgeStore } from '../src/store/db.js';

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop()!;
    await fn();
  }
});

function createHarness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-sameapp-'));
  const store = new BridgeStore(path.join(dir, 'bridge.db'));
  const aside = new AsideAdapter(null, 5000);
  const antigravity = new AntigravityAdapter(
    path.join(dir, 'runtime-state.json'),
    store,
  );
  const router = new BridgeRouter(store, aside, antigravity);
  const worker = new DeliveryWorker(router, 60_000);
  router.attachDeliveryWorker(worker);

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
});
