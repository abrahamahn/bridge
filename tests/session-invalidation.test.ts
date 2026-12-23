import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AntigravityAdapter, isAntigravityConversationNotFoundError } from '../src/adapters/antigravity.js';
import { AsideAdapter, isAsideSessionMissingError } from '../src/adapters/aside.js';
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

describe('Archived/deleted session invalidation (G71 hardened)', () => {
  it('requires 3 consecutive confirmed checks + list corroboration for Aside archive/delete, blocks traffic, and allows reconnect only after unarchive', async () => {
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
    // Keep 2 live sessions so 2 of 4 dead does NOT trip the mass-failure circuit breaker
    const bLive1 = router.createBinding({
      name: 'aside-live-1',
      antigravityConversationId: 'agy-3',
      asideSessionId: 'as-live-1',
    });
    const bLive2 = router.createBinding({
      name: 'aside-live-2',
      antigravityConversationId: 'agy-4',
      asideSessionId: 'as-live-2',
    });
    const origToken1 = b1.channelToken;

    let archivedMode: 'archived' | 'active' = 'archived';
    aside.listSessions = async () => ({
      sessions: [
        { id: 'as-live-1', title: 'Live 1', status: 'idle', summary: '', updatedAt: null },
        { id: 'as-live-2', title: 'Live 2', status: 'idle', summary: '', updatedAt: null },
        ...(archivedMode === 'active'
          ? [{ id: 'as-archived', title: 'Restored', status: 'idle', summary: '', updatedAt: null }]
          : []),
      ],
    });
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

    // Polls 1 and 2 build streak without invalidating yet
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect(store.getBindingById(b1.id)!.status).toBe('active');
    expect(store.getBindingById(b2.id)!.status).toBe('active');

    // Poll 3 (3rd consecutive confirmed dead check) invalidates b1 & b2 while leaving live ones untouched
    const res = await watcher.pollOnce();
    expect(res.bindingsInvalidated).toBe(2);

    const updated1 = store.getBindingById(b1.id)!;
    const updated2 = store.getBindingById(b2.id)!;
    expect(updated1.status).toBe('invalid');
    expect(updated1.invalidReason).toMatch(/Aside session archived/i);
    expect(updated1.channelToken).not.toBe(origToken1);

    expect(updated2.status).toBe('invalid');
    expect(updated2.invalidReason).toMatch(/Aside session deleted/i);
    expect(store.getBindingById(bLive1.id)!.status).toBe('active');
    expect(store.getBindingById(bLive2.id)!.status).toBe('active');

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

  it('marks binding invalid after 3 confirmed checks when an Antigravity conversation is archived or deleted, without false positives when offline', async () => {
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

    // 1. Offline / unreachable Antigravity LS -> ZERO false invalidations across 5 polls
    antigravity.listActiveConversationIds = async () => null;
    for (let i = 0; i < 5; i++) {
      expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    }
    expect(store.getBindingById(bArchived.id)!.status).toBe('active');
    expect(store.getBindingById(bDeleted.id)!.status).toBe('active');
    expect(store.getBindingById(bLive.id)!.status).toBe('active');

    // 2. Online Antigravity LS reports conv-archived as archived and conv-deleted as deleted
    antigravity.listActiveConversationIds = async () => ({
      complete: true,
      ids: new Set(['conv-live']),
      archivedIds: new Set(['conv-archived']),
    });
    antigravity.checkConversationLiveness = async (convId, nonArchivedLive) => {
      if (!nonArchivedLive) return { state: 'unknown' };
      if (nonArchivedLive.archivedIds?.has(convId)) {
        return { state: 'archived', reason: 'Antigravity conversation archived' };
      }
      if (convId === 'conv-deleted') {
        return { state: 'deleted', reason: 'Antigravity conversation deleted' };
      }
      return { state: 'active' };
    };

    // 1st + 2nd check -> still active; 3rd consecutive check -> invalidates archived & deleted only
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    const res = await watcher.pollOnce();
    expect(res.bindingsInvalidated).toBe(2);

    expect(store.getBindingById(bArchived.id)!.status).toBe('invalid');
    expect(store.getBindingById(bArchived.id)!.invalidReason).toMatch(/Antigravity conversation archived/i);
    expect(store.getBindingById(bDeleted.id)!.status).toBe('invalid');
    expect(store.getBindingById(bDeleted.id)!.invalidReason).toMatch(/Antigravity conversation deleted/i);
    expect(store.getBindingById(bLive.id)!.status).toBe('active');
  });

  it('G71: GetConversation returning HTTP 404 for everything causes ZERO invalidations (specific error check + list corroboration + circuit breaker)', async () => {
    const { store, antigravity, router, watcher } = createHarness();
    const b1 = router.createBinding({
      name: 'chan-1',
      antigravityConversationId: 'conv-1',
      asideSessionId: 'as-1',
    });
    const b2 = router.createBinding({
      name: 'chan-2',
      antigravityConversationId: 'conv-2',
      asideSessionId: 'as-2',
    });

    // Strict error classifier checks
    expect(isAntigravityConversationNotFoundError('ConversationService/GetConversation HTTP 404: 404 page not found', 'conv-1')).toBe(false);
    expect(isAntigravityConversationNotFoundError('HTTP 404: Not Found', 'conv-1')).toBe(false);
    expect(isAntigravityConversationNotFoundError('{"code":"unimplemented","message":"unknown method"}', 'conv-1')).toBe(false);
    expect(
      isAntigravityConversationNotFoundError(
        'ConversationService/GetConversation HTTP 404: {"code":"not_found","message":"not_found: conversation conv-other not found"}',
        'conv-1',
      ),
    ).toBe(false);
    expect(
      isAntigravityConversationNotFoundError(
        'ConversationService/GetConversation HTTP 404: {"code":"not_found","message":"not_found: conversation conv-1 not found: file does not exist"}',
        'conv-1',
      ),
    ).toBe(true);

    // Aside classifier rejects bare 404 and generic "invalid session"
    expect(isAsideSessionMissingError('HTTP 404', 'as-1')).toBe(false);
    expect(isAsideSessionMissingError('404 page not found', 'as-1')).toBe(false);
    expect(isAsideSessionMissingError('invalid session', 'as-1')).toBe(false);
    expect(isAsideSessionMissingError('Session not found: as-other', 'as-1')).toBe(false);
    expect(isAsideSessionMissingError('Session not found: as-1', 'as-1')).toBe(true);

    // Stub internal callConversationService so GetConversation returns 404 page not found for EVERY ID
    // (simulating an Antigravity update that moved/removed GetConversation)
    const origFetch = globalThis.fetch;
    antigravity.refreshCredentials({ lsAddress: '127.0.0.1:1', csrfToken: 'test-csrf' });
    let listShouldReturnEmpty = false;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes('/ListConversations')) {
        return new Response(
          JSON.stringify({
            conversations: listShouldReturnEmpty ? [] : [{ id: 'conv-1' }, { id: 'conv-2' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      // GetConversation returns HTTP 404 for EVERYTHING!
      return new Response('404 page not found', { status: 404 });
    }) as typeof fetch;

    try {
      // Case A: ListConversations lists conv-1/conv-2 while GetConversation returns 404 -> 0 invalidations across 5 polls
      for (let i = 0; i < 5; i++) {
        expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
      }
      expect(store.getBindingById(b1.id)!.status).toBe('active');
      expect(store.getBindingById(b2.id)!.status).toBe('active');

      // Case B: Even if ListConversations ALSO returns empty while GetConversation returns 404 -> STILL 0 invalidations!
      listShouldReturnEmpty = true;
      for (let i = 0; i < 5; i++) {
        expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
      }
      expect(store.getBindingById(b1.id)!.status).toBe('active');
      expect(store.getBindingById(b2.id)!.status).toBe('active');
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it('G71: mass-invalidation circuit breaker aborts when many channels look dead simultaneously', async () => {
    const { store, antigravity, router, watcher } = createHarness();
    const b1 = router.createBinding({ name: 'm1', antigravityConversationId: 'c1', asideSessionId: 'a1' });
    const b2 = router.createBinding({ name: 'm2', antigravityConversationId: 'c2', asideSessionId: 'a2' });
    const b3 = router.createBinding({ name: 'm3', antigravityConversationId: 'c3', asideSessionId: 'a3' });
    const b4 = router.createBinding({ name: 'm4', antigravityConversationId: 'c4', asideSessionId: 'a4' });

    // 3 out of 4 channels suddenly report deleted at the same time (>=3 AND >=50%) -> treat as outage, invalidate NONE!
    antigravity.listActiveConversationIds = async () => ({
      complete: true,
      ids: new Set(['c4']),
      archivedIds: new Set(),
    });
    antigravity.checkConversationLiveness = async (convId) =>
      convId === 'c4'
        ? { state: 'active' }
        : { state: 'deleted', reason: 'Antigravity conversation deleted' };

    for (let i = 0; i < 5; i++) {
      expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    }
    expect(store.getBindingById(b1.id)!.status).toBe('active');
    expect(store.getBindingById(b2.id)!.status).toBe('active');
    expect(store.getBindingById(b3.id)!.status).toBe('active');
    expect(store.getBindingById(b4.id)!.status).toBe('active');

    const audit = store.listAuditEvents(50);
    const abortedEvents = audit.filter((e) => e.eventType === 'liveness_mass_failure_aborted');
    // G75: 5 consecutive outage polls MUST log liveness_mass_failure_aborted ONCE, not 5 times!
    expect(abortedEvents.length).toBe(1);

    // G75: Recover to healthy -> logs liveness_mass_failure_recovered ONCE (not on subsequent healthy polls)
    antigravity.listActiveConversationIds = async () => ({
      complete: true,
      ids: new Set(['c1', 'c2', 'c3', 'c4']),
      archivedIds: new Set(),
    });
    antigravity.checkConversationLiveness = async () => ({ state: 'active' });
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    const afterRecovery = store.listAuditEvents(50);
    expect(afterRecovery.filter((e) => e.eventType === 'liveness_mass_failure_recovered').length).toBe(1);
    expect(afterRecovery.filter((e) => e.eventType === 'liveness_mass_failure_aborted').length).toBe(1);

    // A brand-new subsequent outage logs a fresh liveness_mass_failure_aborted once
    antigravity.checkConversationLiveness = async () => ({
      state: 'deleted',
      reason: 'Antigravity conversation deleted',
    });
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    expect((await watcher.pollOnce()).bindingsInvalidated).toBe(0);
    const afterSecondOutage = store.listAuditEvents(50);
    expect(afterSecondOutage.filter((e) => e.eventType === 'liveness_mass_failure_aborted').length).toBe(2);
  });

  it('fails queued messages and marks binding invalid immediately when DeliveryWorker encounters a specifically confirmed deleted Aside session', async () => {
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
