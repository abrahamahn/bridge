import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AntigravityAdapter } from '../src/adapters/antigravity.js';
import { AsideAdapter } from '../src/adapters/aside.js';
import { loadConfig } from '../src/config.js';
import {
  DELIVERY_BACKOFF_MS,
  DELIVERY_GIVE_UP_MS,
  DeliveryWorker,
} from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { createBridgeHttpServer, type BridgeHttpServer } from '../src/server/http.js';
import { BridgeStore } from '../src/store/db.js';
import type { BridgeWsEvent } from '../src/types.js';

function makeQueueHarness(dbPath = ':memory:') {
  const store = new BridgeStore(dbPath);
  const aside = new AsideAdapter(null);
  const antigravity = new AntigravityAdapter(
    '/tmp/nonexistent-agaside-runtime-q1.json',
    store,
  );
  const router = new BridgeRouter(store, aside, antigravity);
  const worker = new DeliveryWorker(router, 60_000);
  // Note: intentionally do NOT auto-attach worker when tests want deterministic manual tick() timing
  return { store, aside, antigravity, router, worker };
}

function makeAsideSession(id: string, status: string) {
  return {
    id,
    title: `sess-${id}`,
    status,
    incognito: false,
    ephemeral: false,
    createdAt: null,
    updatedAt: null,
    source: 'sidepanel',
  };
}

describe('Q1 Persistent Bidirectional Delivery Queue', () => {
  const tempDirs: string[] = [];
  let activeServer: BridgeHttpServer | null = null;

  afterEach(async () => {
    if (activeServer) {
      await activeServer.stop();
      activeServer = null;
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('1. Idle Aside session: non-blocking send (<50ms) and single resume --timeout 5s -> started (no channelToken)', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-idle',
      antigravityConversationId: 'conv-idle',
      asideSessionId: 'aside-idle',
      asideDeliveryMode: 'push_queue', // even if legacy push_queue was configured, worker picks resume when idle!
    });

    vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-idle', 'idle')],
    });
    const runSpy = vi.spyOn(aside, 'run').mockImplementation(async () => {
      // Simulate slow CLI (200ms); sender must NOT block on this!
      await new Promise((r) => setTimeout(r, 150));
      return {
        ok: true,
        stdout: '{"outcome":"timed_out"}',
        stderr: '',
        json: { outcome: 'timed_out' },
      };
    });

    const tStart = Date.now();
    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-idle',
      bindingRef: binding.name,
      body: 'Verify pricing table on staging',
      deliveryOverride: 'push_queue',
    });
    const elapsedMs = Date.now() - tStart;

    expect(sent.ok).toBe(true);
    expect(elapsedMs).toBeLessThan(50);
    expect(sent.message?.deliveryState).toBe('queued');
    expect(sent.message?.deliveryStatus).toBe('queued');
    expect(runSpy).toHaveBeenCalledTimes(0);

    await worker.tick();

    expect(runSpy).toHaveBeenCalledTimes(1);
    const [args] = runSpy.mock.calls[0];
    expect(args.slice(0, 6)).toEqual([
      'session',
      'resume',
      '--json',
      '--timeout',
      '5s',
      'aside-idle',
    ]);
    const prompt = args[6];
    expect(prompt).toContain(`[Bridge msg ${sent.message!.id}`);
    expect(prompt).toContain('Verify pricing table on staging');
    expect(prompt).not.toContain(binding.channelToken);

    const updated = store.getMessageById(sent.message!.id)!;
    expect(updated.deliveryState).toBe('started');
    expect(updated.deliveryStatus).toBe('started');

    // Subsequent tick must not re-send
    await worker.tick();
    expect(runSpy).toHaveBeenCalledTimes(1);

    store.close();
  });

  it('2. Running Aside session: stays handed_off even when revision advances, marks delivered only when msg id confirmed in transcript after 2 idle ticks', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-running',
      antigravityConversationId: 'conv-run',
      asideSessionId: 'aside-run',
    });

    let currentStatus = 'running';
    let currentRev = 10;
    let transcriptText = 'Previous running turn output';
    vi.spyOn(aside, 'listSessions').mockImplementation(async () => ({
      sessions: [makeAsideSession('aside-run', currentStatus)],
    }));
    vi.spyOn(aside, 'inspectSession').mockImplementation(async () => ({
      ok: true,
      session: { id: 'aside-run', status: currentStatus, transcriptRevision: currentRev },
      raw: { transcript: transcriptText },
    }));
    const runSpy = vi.spyOn(aside, 'run').mockResolvedValue({
      ok: true,
      stdout: '{"queued":true}',
      stderr: '',
      json: { queued: true },
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-run',
      bindingRef: binding.name,
      body: 'Next check the billing page',
    });

    const t0 = Date.now();
    await worker.tick(t0);

    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(runSpy.mock.calls[0][0].slice(0, 4)).toEqual([
      'session',
      'queue',
      '--json',
      'aside-run',
    ]);
    let row = store.getMessageById(sent.message!.id)!;
    expect(row.deliveryState).toBe('handed_off');
    expect(row.deliveryStatus).toBe('handed_off');
    expect(row.handedOffRev).toBe(10);
    expect(row.handedOffAt).toBe(t0);

    // Revision advances twice while session is still running -> MUST stay handed_off!
    currentRev = 11;
    await worker.tick(t0 + 2_000);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');
    currentRev = 12;
    await worker.tick(t0 + 4_000);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');
    expect(runSpy).toHaveBeenCalledTimes(1);

    // Aside drains queue, writes [Bridge msg <id>] into transcript, and goes idle
    transcriptText = `Previous turn...\n[Bridge msg ${sent.message!.id} | Channel: q1-running]\nNext check the billing page`;
    currentStatus = 'idle';

    // Idle tick 1 -> waits (1/2)
    await worker.tick(t0 + 6_000);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');

    // Idle tick 2 -> confirms id in transcript -> marks delivered with ZERO duplicate resume!
    await worker.tick(t0 + 8_000);
    expect(runSpy).toHaveBeenCalledTimes(1);
    row = store.getMessageById(sent.message!.id)!;
    expect(row.deliveryState).toBe('delivered');
    expect(row.deliveryStatus).toBe('delivered');

    store.close();
  });

  it('3. Stuck-handoff reconciliation: queued into running session, revision advances twice, session goes idle without id in transcript -> resumes exactly once', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-stuck',
      antigravityConversationId: 'conv-stuck',
      asideSessionId: 'aside-stuck',
    });

    let currentStatus = 'running';
    let currentRev = 42;
    vi.spyOn(aside, 'listSessions').mockImplementation(async () => ({
      sessions: [makeAsideSession('aside-stuck', currentStatus)],
    }));
    vi.spyOn(aside, 'inspectSession').mockImplementation(async () => ({
      ok: true,
      session: { id: 'aside-stuck', status: currentStatus, transcriptRevision: currentRev },
      // Transcript exposed, but queued message ID never appeared in it (stuck follow-up queue)
      raw: {
        session: { id: 'aside-stuck', status: currentStatus, transcriptRevision: currentRev },
        transcript: 'Old running turn only',
        answer: 'Finished old turn',
      },
    }));
    const runSpy = vi.spyOn(aside, 'run').mockResolvedValue({
      ok: true,
      stdout: '{"outcome":"timed_out"}',
      stderr: '',
      json: { outcome: 'timed_out' },
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-stuck',
      bindingRef: binding.name,
      body: 'Landed 1c9789a — please verify',
    });

    const t0 = Date.now();
    // Tick 1: session is running -> queue -> handed_off (rev=42)
    await worker.tick(t0);
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(runSpy.mock.calls[0][0][1]).toBe('queue');
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');

    // Running turn keeps writing and bumps revision TWICE (42 -> 43 -> 44) without draining queued prompt!
    currentRev = 43;
    await worker.tick(t0 + 2_000);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');
    currentRev = 44;
    await worker.tick(t0 + 4_000);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');

    // Session turns idle WITHOUT draining follow-up queue (id not in transcript)
    currentStatus = 'idle';

    // Idle tick 1 -> waits (1/2)
    await worker.tick(t0 + 6_000);
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');

    // Idle tick 2 -> reconciles by resuming ONCE with idempotency notice
    await worker.tick(t0 + 8_000);
    expect(runSpy).toHaveBeenCalledTimes(2);
    const resumeArgs = runSpy.mock.calls[1][0];
    expect(resumeArgs.slice(0, 6)).toEqual([
      'session',
      'resume',
      '--json',
      '--timeout',
      '5s',
      'aside-stuck',
    ]);
    expect(resumeArgs[6]).toContain(`[Bridge msg ${sent.message!.id}`);
    expect(resumeArgs[6]).toContain(`If you already handled msg ${sent.message!.id}`);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('started');

    // Subsequent tick -> zero duplicate resumes
    await worker.tick(t0 + 10_000);
    expect(runSpy).toHaveBeenCalledTimes(2);

    store.close();
  });

  it('4. Resume busy race: does NOT bump attempts or backoff, next tick sees running and queues cleanly', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-race',
      antigravityConversationId: 'conv-race',
      asideSessionId: 'aside-race',
    });

    let currentStatus = 'idle';
    vi.spyOn(aside, 'listSessions').mockImplementation(async () => ({
      sessions: [makeAsideSession('aside-race', currentStatus)],
    }));
    vi.spyOn(aside, 'transcriptRevision').mockResolvedValue(7);
    vi.spyOn(aside, 'inspectSession').mockImplementation(async () => ({
      ok: true,
      session: { id: 'aside-race', status: currentStatus, transcriptRevision: 7 },
      raw: { transcript: 'Prior turn' },
    }));
    const runSpy = vi
      .spyOn(aside, 'run')
      .mockResolvedValueOnce({
        ok: false,
        stdout: '',
        stderr: 'session is currently running',
        error: 'session is currently running',
      })
      .mockResolvedValueOnce({
        ok: true,
        stdout: '{"queued":true}',
        stderr: '',
        json: { queued: true },
      });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-race',
      bindingRef: binding.name,
      body: 'Race condition message',
    });

    const t0 = Date.now();
    await worker.tick(t0);
    const afterRace = store.getMessageById(sent.message!.id)!;
    expect(afterRace.deliveryState).toBe('queued');
    expect(afterRace.attempts).toBe(0);
    expect((afterRace.nextAttemptAt ?? 0) <= t0).toBe(true);

    // Next tick immediately (even +500ms, no backoff delay): sees running -> queues
    currentStatus = 'running';
    await worker.tick(t0 + 500);
    expect(runSpy).toHaveBeenCalledTimes(2);
    expect(runSpy.mock.calls[1][0][1]).toBe('queue');
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('handed_off');

    store.close();
  });

  it('5. CLI failure backoff (2/5/15/30/60s), 10-min give-up -> failed, /api/doctor warning & POST /api/messages/:id/retry', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-q1-retry-'));
    tempDirs.push(dir);
    const cfg = loadConfig({
      host: '127.0.0.1',
      port: 0,
      dataDir: dir,
      dbPath: path.join(dir, 'bridge.db'),
    });
    const store = new BridgeStore(cfg.dbPath);
    const aside = new AsideAdapter(null);
    const antigravity = new AntigravityAdapter('/tmp/nonexistent-q1-http.json', store);
    const router = new BridgeRouter(store, aside, antigravity);
    const worker = new DeliveryWorker(router, 60_000);

    const events: BridgeWsEvent[] = [];
    router.on('bridge:event', (ev: BridgeWsEvent) => events.push(ev));

    const binding = router.createBinding({
      name: 'q1-fail',
      antigravityConversationId: 'conv-fail',
      asideSessionId: 'aside-fail',
    });

    vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-fail', 'idle')],
    });
    vi.spyOn(aside, 'checkHealth').mockResolvedValue({
      available: true,
      binPath: null,
      version: 'test',
    });
    vi.spyOn(antigravity, 'checkHealth').mockResolvedValue({
      available: true,
      mechanism: 'test',
      endpoint: null,
      detail: 'test',
    });
    const runSpy = vi.spyOn(aside, 'run').mockResolvedValue({
      ok: false,
      stdout: '',
      stderr: 'CLI pipe broken',
      error: 'CLI pipe broken',
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-fail',
      bindingRef: binding.name,
      body: 'Message encountering prolonged outage',
    });
    const createdAtMs = Date.parse(sent.message!.createdAt);

    // Verify full backoff schedule [2s, 5s, 15s, 30s, 60s, 60s]
    let cursor = createdAtMs;
    const expectedDelays = [...DELIVERY_BACKOFF_MS, DELIVERY_BACKOFF_MS[DELIVERY_BACKOFF_MS.length - 1]];
    for (let i = 0; i < expectedDelays.length; i++) {
      await worker.tick(cursor);
      const row = store.getMessageById(sent.message!.id)!;
      expect(row.deliveryState).toBe('queued');
      expect(row.attempts).toBe(i + 1);
      expect(row.nextAttemptAt).toBe(cursor + expectedDelays[i]);
      cursor = row.nextAttemptAt!;
    }

    // Advance past 10 minutes -> next failure gives up and alerts operator
    const failTime = createdAtMs + DELIVERY_GIVE_UP_MS + 1_000;
    await worker.tick(failTime);
    const failedRow = store.getMessageById(sent.message!.id)!;
    expect(failedRow.deliveryState).toBe('failed');
    expect(failedRow.deliveryStatus).toBe('failed');
    expect(failedRow.nextAttemptAt).toBeNull();
    expect(events.some((e) => e.type === 'delivery:failed')).toBe(true);
    expect(
      store.listAuditEvents(20).some((a) => a.eventType === 'delivery_failed'),
    ).toBe(true);

    // Verify /api/doctor reports the failed delivery warning and POST /api/messages/:id/retry re-queues it
    activeServer = createBridgeHttpServer(cfg, router);
    const bound = await activeServer.start();
    const adminToken = cfg.adminToken;
    const baseUrl = `http://127.0.0.1:${bound.port}`;

    const docRes = await fetch(`${baseUrl}/api/doctor`, {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(docRes.status).toBe(200);
    const docBody = (await docRes.json()) as {
      ok: boolean;
      deliveryQueue: { failed: number };
      failedDeliveries: Array<{ id: string }>;
      warnings: string[];
    };
    expect(docBody.ok).toBe(false);
    expect(docBody.deliveryQueue.failed).toBe(1);
    expect(docBody.failedDeliveries.map((m) => m.id)).toContain(sent.message!.id);
    expect(docBody.warnings.some((w) => w.includes('failed'))).toBe(true);

    // Retry now API re-queues the failed message; CLI now recovers -> started!
    runSpy.mockResolvedValue({
      ok: true,
      stdout: '{"outcome":"timed_out"}',
      stderr: '',
      json: { outcome: 'timed_out' },
    });
    const retryRes = await fetch(`${baseUrl}/api/messages/${sent.message!.id}/retry`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    expect(retryRes.status).toBe(200);
    const retryBody = (await retryRes.json()) as {
      ok: boolean;
      message: { deliveryState: string; attempts: number };
    };
    expect(retryBody.ok).toBe(true);
    expect(retryBody.message.deliveryState).toBe('queued');
    expect(retryBody.message.attempts).toBe(0);

    await worker.tick(Date.now() + 100);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('started');
    store.close();
  }, 15_000);

  it('6. Strict FIFO ordering per destination & idle coalescing up to 24 KB cap', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-fifo',
      antigravityConversationId: 'conv-fifo',
      asideSessionId: 'aside-fifo',
    });

    vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-fifo', 'idle')],
    });
    const runSpy = vi
      .spyOn(aside, 'run')
      // Attempt 1 on msg1+msg2 batch fails -> msg1 and msg2 enter 2s backoff
      .mockResolvedValueOnce({
        ok: false,
        stdout: '',
        stderr: 'transient blip',
        error: 'transient blip',
      })
      .mockResolvedValue({
        ok: true,
        stdout: '{"outcome":"timed_out"}',
        stderr: '',
        json: { outcome: 'timed_out' },
      });

    // Part A: Strict FIFO — msg1 in backoff blocks newly queued msg2 from jumping ahead
    const m1 = await router.sendFromAntigravity({
      conversationId: 'conv-fifo',
      bindingRef: binding.name,
      body: 'First ordered step',
    });
    const t0 = Date.now();
    await worker.tick(t0); // m1 fails -> nextAttemptAt = t0 + 2000
    expect(runSpy).toHaveBeenCalledTimes(1);

    const m2 = await router.sendFromAntigravity({
      conversationId: 'conv-fifo',
      bindingRef: binding.name,
      body: 'Second ordered step',
    });
    // Tick at t0 + 1000 while m1 is still in backoff: m2 MUST NOT jump ahead!
    await worker.tick(t0 + 1_000);
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(store.getMessageById(m2.message!.id)!.deliveryState).toBe('queued');

    // Add a 3rd message; at t0 + 2500 all 3 are ready and coalesce into ONE resume in FIFO order!
    const m3 = await router.sendFromAntigravity({
      conversationId: 'conv-fifo',
      bindingRef: binding.name,
      body: 'Third ordered step',
    });
    await worker.tick(t0 + 2_500);
    expect(runSpy).toHaveBeenCalledTimes(2);
    const coalescedPrompt = runSpy.mock.calls[1][0][6];
    const idx1 = coalescedPrompt.indexOf('First ordered step');
    const idx2 = coalescedPrompt.indexOf('Second ordered step');
    const idx3 = coalescedPrompt.indexOf('Third ordered step');
    expect(idx1).toBeGreaterThan(-1);
    expect(idx2).toBeGreaterThan(idx1);
    expect(idx3).toBeGreaterThan(idx2);
    expect(store.getMessageById(m1.message!.id)!.deliveryState).toBe('started');
    expect(store.getMessageById(m2.message!.id)!.deliveryState).toBe('started');
    expect(store.getMessageById(m3.message!.id)!.deliveryState).toBe('started');

    // Part B: 24 KB coalescing cap splits two 15 KB messages across 2 resumes
    const big1 = await router.sendFromAntigravity({
      conversationId: 'conv-fifo',
      bindingRef: binding.name,
      body: 'A'.repeat(15_000),
    });
    const big2 = await router.sendFromAntigravity({
      conversationId: 'conv-fifo',
      bindingRef: binding.name,
      body: 'B'.repeat(15_000),
    });
    await worker.tick(t0 + 5_000);
    expect(runSpy).toHaveBeenCalledTimes(3);
    expect(store.getMessageById(big1.message!.id)!.deliveryState).toBe('started');
    expect(store.getMessageById(big2.message!.id)!.deliveryState).toBe('queued');

    await worker.tick(t0 + 7_000);
    expect(runSpy).toHaveBeenCalledTimes(4);
    expect(store.getMessageById(big2.message!.id)!.deliveryState).toBe('started');

    store.close();
  });

  it('7. Relay restart persistence & 1h migration cap: recent row auto-queues with fresh queuedAt budget; >1h stale row marked failed silently until Retry', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-q1-migrate-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'bridge.db');

    const nowMs = Date.now();
    const thirtyMinAgo = new Date(nowMs - 30 * 60_000).toISOString();
    const threeHoursAgo = new Date(nowMs - 3 * 60 * 60_000).toISOString();

    // Phase 1: create binding + simulate legacy pre-Q1 queued rows (one recent 30m old, one stale 3h old)
    const store1 = new BridgeStore(dbPath);
    const binding = store1.createBinding({
      name: 'q1-restart',
      antigravityConversationId: 'conv-res',
      asideSessionId: 'aside-res',
    });
    const recentMsg = store1.createMessage({
      bindingId: binding.id,
      sender: 'antigravity',
      recipient: 'aside',
      body: 'Recent stuck pre-upgrade message (30m old)',
      deliveryStatus: 'queued',
      deliveryState: null,
      queuedAt: null,
      nextAttemptAt: null,
      createdAt: thirtyMinAgo,
    });
    const staleMsg = store1.createMessage({
      bindingId: binding.id,
      sender: 'antigravity',
      recipient: 'aside',
      body: 'Days-old stale message that must NOT auto-resume',
      deliveryStatus: 'queued',
      deliveryState: null,
      queuedAt: null,
      nextAttemptAt: null,
      createdAt: threeHoursAgo,
    });
    store1.close();

    // Phase 2: restart relay (new BridgeStore + DeliveryWorker on same DB)
    const { store: store2, aside, router: router2, worker } = makeQueueHarness(dbPath);
    const migratedRecent = store2.getMessageById(recentMsg.id)!;
    expect(migratedRecent.deliveryState).toBe('queued');
    expect(migratedRecent.queuedAt).not.toBeNull();
    expect(migratedRecent.nextAttemptAt).not.toBeNull();

    // Stale >1h row is marked failed silently ("stale, use Retry to send") with ZERO per-row alert audit events
    const migratedStale = store2.getMessageById(staleMsg.id)!;
    expect(migratedStale.deliveryState).toBe('failed');
    expect(migratedStale.deliveryStatus).toBe('failed');
    expect(migratedStale.deliveryDetail).toBe('stale, use Retry to send');
    expect(
      store2.listAuditEvents(50).filter((a) => a.eventType === 'delivery_failed').length,
    ).toBe(0);

    vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-res', 'idle')],
    });
    const runSpy = vi
      .spyOn(aside, 'run')
      // Transient failure on attempt 1 for 30m-old recentMsg MUST retry (give-up measured from queuedAt, NOT createdAt!)
      .mockResolvedValueOnce({
        ok: false,
        stdout: '',
        stderr: 'transient blip',
        error: 'transient blip',
      })
      .mockResolvedValue({
        ok: true,
        stdout: '{"outcome":"timed_out"}',
        stderr: '',
        json: { outcome: 'timed_out' },
      });

    const tBoot = Date.now() + 500;
    await worker.tick(tBoot);
    // Attempt 1 failed -> MUST still be queued (retrying), NOT failed!
    const afterBlip = store2.getMessageById(recentMsg.id)!;
    expect(afterBlip.deliveryState).toBe('queued');
    expect(afterBlip.attempts).toBe(1);

    // Attempt 2 after 2s backoff succeeds -> delivers ONLY recentMsg, NEVER staleMsg!
    await worker.tick(tBoot + 2_500);
    expect(runSpy).toHaveBeenCalledTimes(2);
    expect(runSpy.mock.calls[1][0][6]).toContain(
      'Recent stuck pre-upgrade message (30m old)',
    );
    expect(runSpy.mock.calls[1][0][6]).not.toContain('Days-old stale message');
    expect(store2.getMessageById(recentMsg.id)!.deliveryState).toBe('started');
    expect(store2.getMessageById(staleMsg.id)!.deliveryState).toBe('failed');

    // Manual Retry on 3h-old staleMsg resets queuedAt (keeps original createdAt) and gets a fresh 10-min retry window!
    const tRetry = tBoot + 5_000;
    const retried = router2.retryFailedMessage(staleMsg.id, 'operator', tRetry);
    expect(retried.ok).toBe(true);
    expect(retried.message!.createdAt).toBe(threeHoursAgo);
    expect(retried.message!.queuedAt).toBe(tRetry);

    runSpy.mockResolvedValueOnce({
      ok: false,
      stdout: '',
      stderr: 'first retry blip',
      error: 'first retry blip',
    });
    await worker.tick(tRetry);
    // Does NOT fail immediately despite 3h-old createdAt!
    expect(store2.getMessageById(staleMsg.id)!.deliveryState).toBe('queued');
    expect(store2.getMessageById(staleMsg.id)!.attempts).toBe(1);

    await worker.tick(tRetry + 2_500);
    expect(store2.getMessageById(staleMsg.id)!.deliveryState).toBe('started');

    store2.close();
  }, 15_000);

  it('8. Antigravity direction: retries on push failure -> delivered on 3rd attempt, and hook-inbox readAt short-circuits double-push', async () => {
    const { store, antigravity, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-agy',
      antigravityConversationId: 'conv-agy',
      asideSessionId: 'aside-agy',
    });

    const pushSpy = vi
      .spyOn(antigravity, 'pushMessage')
      .mockResolvedValueOnce({
        delivered: false,
        mechanism: 'inbox_only',
        detail: 'Sidecar temporarily offline',
      })
      .mockResolvedValueOnce({
        delivered: false,
        mechanism: 'inbox_only',
        detail: 'Sidecar still starting',
      })
      .mockResolvedValueOnce({
        delivered: true,
        mechanism: 'agentapi',
        detail: 'Delivered immediately via Sidecar agentapi.',
      });

    const sent = await router.sendFromAside({
      asideSessionId: 'aside-agy',
      body: 'Browser checks complete',
    });
    expect(sent.ok).toBe(true);
    expect(sent.message?.deliveryState).toBe('queued');

    const t0 = Date.now();
    // Attempt 1 fails -> +2s backoff
    await worker.tick(t0);
    expect(store.getMessageById(sent.message!.id)!.attempts).toBe(1);
    // Attempt 2 fails -> +5s backoff
    await worker.tick(t0 + 2_000);
    expect(store.getMessageById(sent.message!.id)!.attempts).toBe(2);
    // Attempt 3 succeeds -> delivered!
    await worker.tick(t0 + 7_000);
    const delivered = store.getMessageById(sent.message!.id)!;
    expect(delivered.deliveryState).toBe('delivered');
    expect(delivered.deliveryStatus).toBe('delivered');
    expect(pushSpy).toHaveBeenCalledTimes(3);

    // Part B: Hook inbox fallback marks readAt while message is in backoff -> worker reconciles without double-pushing
    pushSpy.mockResolvedValueOnce({
      delivered: false,
      mechanism: 'inbox_only',
      detail: 'Sidecar unavailable',
    });
    const sent2 = await router.sendFromAside({
      asideSessionId: 'aside-agy',
      body: 'Second message caught by hook inbox',
    });
    await worker.tick(t0 + 8_000); // fails attempt 1, now in 2s backoff
    expect(pushSpy).toHaveBeenCalledTimes(4);
    expect(store.getMessageById(sent2.message!.id)!.deliveryState).toBe('queued');

    // Hook inbox pulls and marks readAt!
    store.markMessagesRead([sent2.message!.id]);
    const afterRead = store.getMessageById(sent2.message!.id)!;
    expect(afterRead.deliveryState).toBe('delivered');
    expect(afterRead.readAt).not.toBeNull();

    // Next tick does NOT double-push
    await worker.tick(t0 + 15_000);
    expect(pushSpy).toHaveBeenCalledTimes(4);

    store.close();
  });

  it('9. Older Aside session outside listSessions window falls back directly to inspectSession', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-older-session',
      antigravityConversationId: 'conv-old',
      asideSessionId: 'aside-old-250',
    });

    const listSpy = vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-newer-1', 'idle')], // aside-old-250 omitted!
    });
    const inspectSpy = vi.spyOn(aside, 'inspectSession').mockResolvedValue({
      ok: true,
      session: { id: 'aside-old-250', status: 'idle', transcriptRevision: 3 },
    });
    const runSpy = vi.spyOn(aside, 'run').mockResolvedValue({
      ok: true,
      stdout: '{"outcome":"timed_out"}',
      stderr: '',
      json: { outcome: 'timed_out' },
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-old',
      bindingRef: binding.name,
      body: 'Message for older bound session',
    });

    await worker.tick();
    expect(listSpy).toHaveBeenCalledWith({ limit: 200 });
    expect(inspectSpy).toHaveBeenCalledWith('aside-old-250');
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('started');

    store.close();
  });

  it('10. Aside-bound messages short-circuit on readAt (pulled via MCP) with zero duplicate push or resume', async () => {
    const { store, aside, router, worker } = makeQueueHarness();
    const binding = router.createBinding({
      name: 'q1-aside-read',
      antigravityConversationId: 'conv-ar',
      asideSessionId: 'aside-ar',
    });

    vi.spyOn(aside, 'listSessions').mockResolvedValue({
      sessions: [makeAsideSession('aside-ar', 'idle')],
    });
    const runSpy = vi.spyOn(aside, 'run').mockResolvedValue({
      ok: true,
      stdout: '{"outcome":"timed_out"}',
      stderr: '',
      json: { outcome: 'timed_out' },
    });

    const sent = await router.sendFromAntigravity({
      conversationId: 'conv-ar',
      bindingRef: binding.name,
      body: 'Already pulled via MCP bridge_receive_from_antigravity',
    });

    // Simulate Aside pulling message via MCP (sets readAt)
    const recv = router.receiveForAside({
      asideSessionId: 'aside-ar',
      unreadOnly: true,
      markRead: true,
    });
    expect(recv.ok).toBe(true);
    expect(recv.messages?.length).toBe(1);

    // Also test a handed_off message whose readAt is set before idle tick 2 -> zero resume!
    const sent2 = await router.sendFromAntigravity({
      conversationId: 'conv-ar',
      bindingRef: binding.name,
      body: 'Handed off then pulled via MCP',
    });
    store.updateDelivery(sent2.message!.id, {
      deliveryState: 'handed_off',
      deliveryStatus: 'handed_off',
      handedOffAt: Date.now(),
    });
    store.markMessagesRead([sent2.message!.id]);

    await worker.tick();
    expect(runSpy).toHaveBeenCalledTimes(0);
    expect(store.getMessageById(sent.message!.id)!.deliveryState).toBe('delivered');
    expect(store.getMessageById(sent2.message!.id)!.deliveryState).toBe('delivered');

    store.close();
  });
});
