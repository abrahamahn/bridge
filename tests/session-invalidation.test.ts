import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AntigravityAdapter } from '../src/adapters/antigravity.js';
import { AsideAdapter } from '../src/adapters/aside.js';
import { DeliveryWorker } from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { VerificationAutoWatcher } from '../src/core/watcher.js';
import { BridgeStore } from '../src/store/db.js';

const cleanups: Array<() => void> = [];

afterEach(() => {
  while (cleanups.length > 0) {
    cleanups.pop()?.();
  }
});

function createHarness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-invalid-'));
  const store = new BridgeStore(path.join(dir, 'bridge.db'));
  const aside = new AsideAdapter(null);
  const antigravity = new AntigravityAdapter(path.join(dir, 'runtime.json'), store);
  const router = new BridgeRouter(store, aside, antigravity);
  const worker = new DeliveryWorker(router);
  router.attachDeliveryWorker(worker);
  const watcher = new VerificationAutoWatcher(router, 60_000, {
    seedBaselinesOnFirstPoll: true,
    autoRelayReplies: true,
  });
  router.attachWatcher(watcher);
  cleanups.push(() => {
    worker.stop();
    watcher.stop();
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { store, aside, antigravity, router, worker, watcher };
}

describe('Archived/deleted session invalidation', () => {
  it('marks binding invalid when an Aside session is archived or deleted, blocks traffic, and allows reconnect only after unarchive', async () => {
    const { store, aside, antigravity, router, watcher } = createHarness();
    aside.setBinaryPath('/fake/aside.exe');
    antigravity.listActiveConversationIds = async () => null;
    antigravity.checkConversationLiveness = async () => ({ state: 'unknown' });

    const b1 = router.createBinding({
      name: 'aside-arch',
      antigravityConversationId: 'agy-1',
      asideSessionId: 'as-archived',
    });
    const b2 = router.createBinding({
      name: 'aside-del',
      antigravityConversationId: 'agy-2',
      asideSessionId: 'as-deleted',
    });
    const origToken1 = b1.channelToken;

    let archivedMode: 'archived' | 'active' = 'archived';
    aside.inspectSession = async (id) => {
      if (id === 'as-archived') {
        return archivedMode === 'archived'
          ? { ok: true, session: { id, status: 'archived', archived: true } }
          : { ok: true, session: { id, status: 'idle', archived: false } };
      }
      if (id === 'as-deleted') {
        return { ok: false, error: 'Session not found: as-deleted' };
      }
      return { ok: true, session: { id, status: 'idle' } };
    };

    const res = await watcher.pollOnce();
    expect(res.bindingsInvalidated).toBe(2);

    const updated1 = store.getBindingById(b1.id)!;
    const updated2 = store.getBindingById(b2.id)!;
    expect(updated1.status).toBe('invalid');
    expect(updated1.invalidReason).toMatch(/Aside session archived/i);
    expect(updated1.channelToken).not.toBe(origToken1);

    expect(updated2.status).toBe('invalid');
    expect(updated2.invalidReason).toMatch(/Aside session deleted/i);

    // Policy denies sends over invalidated bindings
    expect(router.policy.authorizeAntigravity('agy-1', b1.id, 'send').code).toBe(
      'BINDING_INVALID',
    );
    const sendAttempt = await router.sendFromAntigravity({
      conversationId: 'agy-1',
      bindingRef: b1.id,
      body: 'Should not send',
    });
    expect(sendAttempt.ok).toBe(false);
    expect(sendAttempt.error).toMatch(/invalid/i);

    // Reconnect refuses while session is still archived
    const reconnectBlocked = await router.reconnectBinding(b1.id, 'operator', false);
    expect(reconnectBlocked.ok).toBe(false);
    expect(reconnectBlocked.error).toMatch(/Aside session archived/i);

    // Once user unarchives the session, reconnect succeeds and clears invalidReason
    archivedMode = 'active';
    const reconnectOk = await router.reconnectBinding(b1.id, 'operator', false);
    expect(reconnectOk.ok).toBe(true);
    expect(reconnectOk.binding?.status).toBe('active');
    expect(reconnectOk.binding?.invalidReason).toBeNull();
  });

  it('marks binding invalid when an Antigravity conversation is archived or deleted, without false positives when offline', async () => {
    const { store, antigravity, router, watcher } = createHarness();
    const bArchived = router.createBinding({
      name: 'agy-arch',
      antigravityConversationId: 'conv-archived',
      asideSessionId: 'as-ok-1',
    });
    const bDeleted = router.createBinding({
      name: 'agy-del',
      antigravityConversationId: 'conv-deleted',
      asideSessionId: 'as-ok-2',
    });
    const bLive = router.createBinding({
      name: 'agy-live',
      antigravityConversationId: 'conv-live',
      asideSessionId: 'as-ok-3',
    });

    // 1. Offline / unreachable Antigravity LS -> ZERO false invalidations
    antigravity.listActiveConversationIds = async () => null;
    antigravity.checkConversationLiveness = async () => ({ state: 'unknown' });
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect(store.getBindingById(bArchived.id)!.status).toBe('active');
    expect(store.getBindingById(bDeleted.id)!.status).toBe('active');
    expect(store.getBindingById(bLive.id)!.status).toBe('active');

    // 2. Online Antigravity LS reports conv-archived as archived (present in includeArchived=true only)
    //    and conv-deleted as deleted
    antigravity.listActiveConversationIds = async () => ({
      complete: true,
      ids: new Set(['conv-live']),
      archivedIds: new Set(['conv-archived']),
    });
    antigravity.checkConversationLiveness = async (convId, nonArchivedLive) => {
      if (nonArchivedLive?.archivedIds?.has(convId)) {
        return { state: 'archived', reason: 'Antigravity conversation archived' };
      }
      if (convId === 'conv-deleted') {
        return { state: 'deleted', reason: 'Antigravity conversation deleted' };
      }
      return { state: 'active' };
    };

    const res = await watcher.pollOnce();
    expect(res.bindingsInvalidated).toBe(2);

    expect(store.getBindingById(bArchived.id)!.status).toBe('invalid');
    expect(store.getBindingById(bArchived.id)!.invalidReason).toMatch(/Antigravity conversation archived/i);
    expect(store.getBindingById(bDeleted.id)!.status).toBe('invalid');
    expect(store.getBindingById(bDeleted.id)!.invalidReason).toMatch(/Antigravity conversation deleted/i);
    expect(store.getBindingById(bLive.id)!.status).toBe('active');
  });

  it('fails queued messages and marks binding invalid immediately when DeliveryWorker encounters a deleted Aside session', async () => {
    const { store, aside, router, worker } = createHarness();
    aside.setBinaryPath('/fake/aside.exe');
    const b = router.createBinding({
      name: 'del-on-send',
      antigravityConversationId: 'agy-send',
      asideSessionId: 'as-gone',
      agyDeliveryMode: 'inbox',
    });

    aside.listSessions = async () => ({ sessions: [] });
    aside.inspectSession = async () => ({
      ok: false,
      error: 'Session not found: as-gone',
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'agy-send',
      bindingRef: b.id,
      body: 'Ping gone session',
    });
    await worker.tick(Date.now());

    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('failed');
    const after = store.getBindingById(b.id)!;
    expect(after.status).toBe('invalid');
    expect(after.invalidReason).toMatch(/Aside session deleted/i);
  });
});
