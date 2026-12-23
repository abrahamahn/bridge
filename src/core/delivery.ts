import { extractLastTurnPromptFromInspect } from '../adapters/aside.js';
import { hasTrailingBridgeDoneMarker, type BridgeRouter } from './router.js';
import type {
  BindingSide,
  BridgeMessage,
  SessionBinding,
} from '../types.js';
import {
  formatEndpointLabel,
  getEndpoint,
  getPeerEndpoint,
  isSameAppBinding,
  isSideDeliveryDone,
  isSidePushEnabled,
  resolveMessageTargetSides,
} from './endpoints.js';

import { isAsideSessionMissingError } from '../adapters/aside.js';

export const DELIVERY_BACKOFF_MS = [2_000, 5_000, 15_000, 30_000, 60_000];
export const DELIVERY_GIVE_UP_MS = 10 * 60_000;
export const IDLE_HANDOFF_TICKS_BEFORE_RESUME = 2;

export function isAsideSessionNotFoundError(err?: string, sessionId?: string): boolean {
  return isAsideSessionMissingError(err, sessionId);
}

export function isAsideTimeoutError(err?: string): boolean {
  if (!err) return false;
  return /timed out|etimedout/i.test(err);
}

export function isAsideOfflineError(err?: string): boolean {
  if (!err) return false;
  if (isAsideSessionNotFoundError(err) || isAsideTimeoutError(err)) {
    return false;
  }
  return /econnrefused|enoent|enotfound|econnreset|socket hang up|daemon.*not running|not running|offline|unreachable|cannot connect|failed to connect|connection refused|aside cli binary not found|ipc.*unavailable/i.test(
    err,
  );
}
export const MAX_COALESCE_BYTES = 24_000;

interface QueuedTarget {
  binding: SessionBinding;
  targetSide: BindingSide;
  msg: BridgeMessage;
}

interface DestBatch {
  kind: 'aside' | 'antigravity';
  destId: string;
  items: QueuedTarget[];
}

function formatSenderLabel(binding: SessionBinding, msg: BridgeMessage): string {
  const meta = msg.metadata ?? {};
  if (meta.senderSide === 'left' || meta.senderSide === 'right') {
    return formatEndpointLabel(getEndpoint(binding, meta.senderSide));
  }
  if (msg.sender === 'antigravity') {
    return `Antigravity (${binding.antigravityTitle || binding.antigravityConversationId.slice(0, 8)})`;
  }
  if (msg.sender === 'aside') {
    return `Aside (${binding.asideTitle || binding.asideSessionId})`;
  }
  if (msg.sender === 'mobile') return 'Mobile Companion';
  if (msg.sender === 'operator') return 'Control Center';
  return 'Bridge System';
}

export function formatAsideDeliveryEnvelope(
  binding: SessionBinding,
  batch: BridgeMessage[],
  opts?: { isReconcileRetry?: boolean; targetSide?: BindingSide },
): string {
  const targetSide: BindingSide =
    opts?.targetSide ?? (binding.rightApp === 'aside' ? 'right' : 'left');
  const targetEp = getEndpoint(binding, targetSide);
  const peerEp = getPeerEndpoint(binding, targetSide);

  const sections = batch.map((msg) => {
    const senderLabel = formatSenderLabel(binding, msg);
    const meta = msg.metadata ?? {};
    const metaSuffix = [
      typeof meta.messageType === 'string' && meta.messageType
        ? `Type: ${meta.messageType}`
        : '',
      typeof meta.summary === 'string' && meta.summary
        ? `Summary: ${meta.summary}`
        : '',
    ]
      .filter(Boolean)
      .join(' | ');

    const lines = [
      `[Bridge msg ${msg.id} | Channel: ${binding.name} | From: ${senderLabel}${metaSuffix ? ` | ${metaSuffix}` : ''}]`,
    ];
    if (opts?.isReconcileRetry) {
      lines.push(
        `[Idempotency Notice: If you already handled msg ${msg.id}, ignore it and reply [BRIDGE_DONE].]`,
      );
    }
    lines.push(msg.body);
    if (msg.attachments && msg.attachments.length > 0) {
      lines.push(
        '',
        'Attachments:',
        ...msg.attachments.map(
          (a) =>
            `- ${a.name}${a.path ? ` (${a.path})` : ''}${a.url ? ` ${a.url}` : ''}${a.note ? ` — ${a.note}` : ''}`,
        ),
      );
    }
    return lines.join('\n');
  });

  const lastMsg = batch[batch.length - 1];
  const lastMeta = lastMsg?.metadata ?? {};
  // G16: Check ONLY the last message in a batch, and only when [BRIDGE_DONE] is alone on the last line
  const stopped =
    Boolean(lastMeta.stopped) || hasTrailingBridgeDoneMarker(lastMsg?.body ?? '');
  const autoTurnsLeft =
    typeof lastMeta.autoTurnsLeft === 'number' ? lastMeta.autoTurnsLeft : undefined;
  const turnsNote =
    typeof autoTurnsLeft === 'number'
      ? ` Auto-relay hops remaining in this burst: ${autoTurnsLeft}.`
      : '';
  const idList = batch.map((m) => m.id).join(', ');
  const replyId = lastMsg?.id ?? batch[0]?.id ?? '';

  let footer: string;
  if (stopped) {
    footer = `[Cross-Communication Notice: The peer marked this exchange complete with [BRIDGE_DONE] on the final line. Summarize the outcome for the user — do NOT reply to continue cross-communication unless the user asks.]`;
  } else if (peerEp.app === 'aside') {
    const peerName = peerEp.title || peerEp.sessionId;
    footer =
      batch.length > 1
        ? `[Cross-Communication Instructions: Start your final reply with \`[re ${replyId}]\` alone on the very first line so Bridge delivers it only to channel "${binding.name}". Complete the ${batch.length} batched messages above (${idList}) in order and write your reply below that line — Bridge will automatically capture your reply and relay it back to the paired Aside session "${peerName}" (or call MCP tool \`bridge_send_to_peer\` with binding="${binding.name}", asideSessionId="${targetEp.sessionId}"; if you already handled any msg id above, ignore it). Put [BRIDGE_DONE] alone on the last line once no further back-and-forth is needed.${turnsNote}]`
        : `[Cross-Communication Instructions: Start your final reply with \`[re ${replyId}]\` alone on the very first line so Bridge delivers it only to channel "${binding.name}". Complete the task for msg ${replyId} and write your reply below that line — Bridge will automatically capture your reply and relay it back to the paired Aside session "${peerName}" (or call MCP tool \`bridge_send_to_peer\` with binding="${binding.name}", asideSessionId="${targetEp.sessionId}"; if you already handled msg ${replyId}, ignore it). Put [BRIDGE_DONE] alone on the last line once no further back-and-forth is needed.${turnsNote}]`;
  } else {
    footer =
      batch.length > 1
        ? `[Cross-Communication Instructions: Start your final reply with \`[re ${replyId}]\` alone on the very first line so Bridge delivers it only to channel "${binding.name}". Complete the ${batch.length} batched messages above (${idList}) in order and write your reply below that line — Bridge will automatically capture your reply and relay it back to the paired Antigravity conversation (or call MCP tool \`bridge_send_to_antigravity\` with asideSessionId="${targetEp.sessionId}"; if you already handled any msg id above, ignore it). Put [BRIDGE_DONE] alone on the last line once no further back-and-forth is needed.${turnsNote}]`
        : `[Cross-Communication Instructions: Start your final reply with \`[re ${replyId}]\` alone on the very first line so Bridge delivers it only to channel "${binding.name}". Complete the task for msg ${replyId} and write your reply below that line — Bridge will automatically capture your reply and relay it back to the paired Antigravity conversation (or call MCP tool \`bridge_send_to_antigravity\` with asideSessionId="${targetEp.sessionId}"; if you already handled msg ${replyId}, ignore it). Put [BRIDGE_DONE] alone on the last line once no further back-and-forth is needed.${turnsNote}]`;
  }

  // Security (Q1 #9): NEVER embed raw channelToken inside delivered chat prompts.
  return `${sections.join('\n\n---\n\n')}\n\n${footer}`;
}

export function formatAntigravityDeliveryEnvelope(
  binding: SessionBinding,
  msg: BridgeMessage,
  opts?: { targetSide?: BindingSide },
): string {
  const targetSide: BindingSide =
    opts?.targetSide ?? (binding.leftApp === 'antigravity' ? 'left' : 'right');
  const peerEp = getPeerEndpoint(binding, targetSide);

  const senderLabel = formatSenderLabel(binding, msg);
  const meta = msg.metadata ?? {};
  const metaSuffix = [
    typeof meta.messageType === 'string' && meta.messageType
      ? `Type: ${meta.messageType}`
      : '',
    typeof meta.summary === 'string' && meta.summary
      ? `Summary: ${meta.summary}`
      : '',
  ]
    .filter(Boolean)
    .join(' | ');
  const lines = [
    `[Bridge msg ${msg.id} | Channel: ${binding.name} | From: ${senderLabel}${metaSuffix ? ` | ${metaSuffix}` : ''}]`,
    msg.body,
  ];
  if (msg.attachments && msg.attachments.length > 0) {
    lines.push(
      '',
      'Attachments:',
      ...msg.attachments.map(
        (a) =>
          `- ${a.name}${a.path ? ` (${a.path})` : ''}${a.url ? ` ${a.url}` : ''}${a.note ? ` — ${a.note}` : ''}`,
      ),
    );
  }
  const stopped = Boolean(meta.stopped);
  const autoTurnsLeft =
    typeof meta.autoTurnsLeft === 'number' ? meta.autoTurnsLeft : undefined;
  if (stopped) {
    lines.push(
      '',
      peerEp.app === 'antigravity'
        ? '[Cross-Communication Notice: The paired Antigravity session marked this exchange complete (or the automatic turn cap was reached). Summarize the outcome for the user — do NOT send another message on this channel unless the user asks.]'
        : '[Cross-Communication Notice: The Aside session marked this exchange complete (or the automatic turn cap was reached). Summarize the outcome for the user — do NOT call bridge_send_to_aside again unless the user asks.]',
    );
  } else {
    const turnsNote =
      typeof autoTurnsLeft === 'number'
        ? ` (${autoTurnsLeft} automatic hop(s) remaining in this burst.)`
        : '';
    if (peerEp.app === 'antigravity') {
      const peerName = peerEp.title || peerEp.sessionId.slice(0, 8);
      lines.push(
        '',
        `[Cross-Communication Instructions: You are cross-communicating with your paired Antigravity conversation "${peerName}" on channel "${binding.name}". If you need to reply or coordinate further, call MCP tool \`bridge_send_to_peer(binding="${binding.name}", message="...")\` (or \`bridge_send_to_aside\`) automatically.${turnsNote} Once the goal is done or you need human input, summarize for the user without sending another message.]`,
      );
    } else {
      lines.push(
        '',
        `[Cross-Communication Instructions: You are cross-communicating with your paired Aside browser session on channel "${binding.name}". If more browser actions or a reply back to Aside are needed to complete the task, call MCP tool \`bridge_send_to_aside(binding="${binding.name}", message="...")\` automatically.${turnsNote} Once the goal is done or you need human input, summarize for the user without calling \`bridge_send_to_aside\`.]`,
      );
    }
  }
  return lines.join('\n');
}

export function coalesceMessages(
  ready: BridgeMessage[],
  maxBytes = MAX_COALESCE_BYTES,
): BridgeMessage[] {
  const out: BridgeMessage[] = [];
  let bytes = 0;
  for (const m of ready) {
    if (out.length > 0 && m.metadata?.requestedMode === 'push_steer') {
      break;
    }
    const sz = Buffer.byteLength(m.body || '', 'utf8') + 256;
    if (out.length > 0 && bytes + sz > maxBytes) {
      break;
    }
    out.push(m);
    bytes += sz;
    if (m.metadata?.requestedMode === 'push_steer') {
      break;
    }
  }
  return out;
}

/**
 * Q1 Persistent Bidirectional Delivery Queue Worker.
 * Runs every 2s (unref'd), survives restarts, enforces FIFO per destination,
 * supports cross-app (Antigravity <-> Aside) AND same-app (Antigravity <-> Antigravity,
 * Aside <-> Aside) channels, selects `session queue` vs `session resume --timeout 5s`
 * from live Aside status, reconciles stuck handoffs, coalesces idle queues, and retries
 * with exponential backoff up to 10m.
 */
export class DeliveryWorker {
  private timer: NodeJS.Timeout | null = null;
  private busy = false;
  /** Tracks consecutive idle ticks observed for a handed_off Aside session */
  private readonly idleHandoffTicks = new Map<string, number>();

  constructor(
    private readonly router: BridgeRouter,
    private readonly intervalMs = 2_000,
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, this.intervalMs);
    this.timer.unref?.();
    void this.tick();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(nowMs = Date.now()): Promise<{ processed: number }> {
    if (this.busy) return { processed: 0 };
    this.busy = true;
    let processed = 0;
    try {
      const pending = this.router.store.listPendingDeliveries();
      if (pending.length === 0) return { processed: 0 };

      const bindingCache = new Map<string, SessionBinding | null>();
      const getBinding = (bindingId: string): SessionBinding | null => {
        if (!bindingCache.has(bindingId)) {
          bindingCache.set(bindingId, this.router.store.getBindingById(bindingId));
        }
        return bindingCache.get(bindingId) ?? null;
      };

      const asideGroups = new Map<string, DestBatch>();
      const agyGroups = new Map<string, DestBatch>();

      for (const msg of pending) {
        const binding = getBinding(msg.bindingId);
        if (
          !binding ||
          binding.status !== 'active' ||
          this.router.policy.isExpired(binding)
        ) {
          continue;
        }
        const meta = msg.metadata ?? {};
        const reqMode = typeof meta.requestedMode === 'string' ? meta.requestedMode : '';
        const pushEnabled = meta.push !== false;
        if (!pushEnabled || reqMode === 'inbox') {
          continue;
        }

        const targetSides = resolveMessageTargetSides(binding, msg);
        for (const side of targetSides) {
          if (!isSidePushEnabled(binding, side)) continue;
          if (isSideDeliveryDone(binding, msg, side)) continue;

          const ep = getEndpoint(binding, side);
          const groupMap = ep.app === 'aside' ? asideGroups : agyGroups;
          const existing = groupMap.get(ep.sessionId);
          const item: QueuedTarget = { binding, targetSide: side, msg };
          if (existing) existing.items.push(item);
          else {
            groupMap.set(ep.sessionId, {
              kind: ep.app,
              destId: ep.sessionId,
              items: [item],
            });
          }
        }
      }

      // Single Aside `session list --json --limit 200` call per tick, with direct
      // `inspectSession` fallback for any older bound session outside the list window.
      if (asideGroups.size > 0) {
        const listed = await this.router.aside.listSessions({ limit: 200 });
        const stateOf = new Map(listed.sessions.map((s) => [s.id, s.status]));
        for (const batch of asideGroups.values()) {
          let sessionStatus = stateOf.get(batch.destId);
          let sessionError = listed.error;
          if (!sessionStatus) {
            const inspected = await this.router.aside.inspectSession(batch.destId);
            if (inspected.ok && typeof inspected.session?.status === 'string') {
              sessionStatus = inspected.session.status;
              sessionError = undefined;
            } else if (inspected.error) {
              sessionError = inspected.error;
            }
          }
          await this.deliverAside(
            batch.destId,
            batch.items,
            sessionStatus,
            sessionError,
            !listed.error,
            nowMs,
          );
          processed += 1;
        }
      }

      for (const batch of agyGroups.values()) {
        await this.deliverAntigravity(batch.destId, batch.items, nowMs);
        processed += 1;
      }
    } finally {
      this.busy = false;
    }
    return { processed };
  }

  private async deliverAside(
    sessionId: string,
    items: QueuedTarget[],
    status: string | undefined,
    listError: string | undefined,
    asideDaemonReachable: boolean,
    now: number,
  ): Promise<void> {
    // 0. Short-circuit any messages already pulled through Aside MCP (`readAt` or `readBySessions`)
    const isReadForSession = (m: BridgeMessage) => {
      if (m.readAt) return true;
      const readBy = Array.isArray(m.metadata?.readBySessions)
        ? (m.metadata.readBySessions as unknown[])
        : [];
      return readBy.includes(sessionId);
    };
    const alreadyRead = items.filter((it) => isReadForSession(it.msg));
    if (alreadyRead.length > 0) {
      this.markItemsComplete(alreadyRead, 'delivered', 'Delivered via Aside MCP inbox.');
    }
    const activeItems = items.filter((it) => !isReadForSession(it.msg));
    if (activeItems.length === 0) {
      this.idleHandoffTicks.delete(sessionId);
      return;
    }

    // G23: Reset any prior failure-window clock when:
    //  - the session is legitimately busy running a turn (`status === 'running'`), so waiting
    //    behind a long turn never burns the 10-minute retry budget on a later hiccup, OR
    //  - Aside was previously offline (`Aside offline`) and is now reachable again (`running`/`idle`).
    // Do NOT clear `firstFailedAt` on repeated `idle` resume failures (e.g. broken CLI pipe),
    // so genuine persistent resume errors still give up cleanly 10 min after the FIRST failure!
    if (status === 'running' || status === 'idle') {
      for (const it of activeItems) {
        if (it.msg.deliveryState !== 'queued') continue;
        const hasFirstFail = typeof it.msg.metadata?.firstFailedAt === 'number';
        const hadOfflineNote =
          typeof it.msg.deliveryDetail === 'string' &&
          /Aside offline/i.test(it.msg.deliveryDetail);
        if (status === 'running' || hadOfflineNote) {
          if (hasFirstFail) {
            const nextMeta = { ...(it.msg.metadata ?? {}) };
            delete nextMeta.firstFailedAt;
            this.router.store.updateMessageMetadata(it.msg.id, nextMeta);
            it.msg.metadata = nextMeta;
          }
          if (hadOfflineNote || (hasFirstFail && status === 'running')) {
            const updated = this.router.store.updateDelivery(it.msg.id, {
              attempts: 0,
              nextAttemptAt: null,
              deliveryDetail:
                status === 'running'
                  ? 'Queued: waiting for running Aside turn to finish.'
                  : 'Queued: Aside is back online.',
            });
            if (updated) {
              it.msg = updated;
              this.router.emitEvent('message:updated', updated);
            }
          }
        }
      }
    }

    // 1. Reconcile any in-flight `handed_off` messages first (strict FIFO)
    const handed = activeItems.filter((it) => it.msg.deliveryState === 'handed_off');
    if (handed.length > 0) {
      const head = handed[0];
      if (status === 'idle') {
        const ticks = (this.idleHandoffTicks.get(sessionId) ?? 0) + 1;
        this.idleHandoffTicks.set(sessionId, ticks);
        if (ticks >= IDLE_HANDOFF_TICKS_BEFORE_RESUME) {
          this.idleHandoffTicks.delete(sessionId);
          const marker = `[Bridge msg ${head.msg.id}`;
          const inTranscript = await this.router.aside.transcriptContains(
            sessionId,
            marker,
          );
          if (
            inTranscript === true ||
            this.router.store.isAsideMessageAnswered(head.msg.id)
          ) {
            this.markItemsComplete(
              handed,
              'delivered',
              inTranscript === true
                ? 'Confirmed in Aside session transcript.'
                : 'Confirmed answered via [re] reply tag.',
            );
          } else {
            const sameChannel = handed.filter((it) => it.binding.id === head.binding.id);
            await this.resumeAside(sessionId, sameChannel, now, true);
          }
        }
        return;
      }

      this.idleHandoffTicks.delete(sessionId);
      return;
    }

    // 2. Strict FIFO on `queued` rows: if the head is waiting in backoff, NEVER jump msg 2 ahead!
    const queued = activeItems.filter((it) => it.msg.deliveryState === 'queued');
    if (queued.length === 0) return;
    const head = queued[0];
    if ((head.msg.nextAttemptAt ?? 0) > now) return;

    // Collect contiguous ready items for the same channel & targetSide starting from head
    const contiguousReady: QueuedTarget[] = [];
    for (const it of queued) {
      if ((it.msg.nextAttemptAt ?? 0) > now) break;
      if (it.binding.id !== head.binding.id || it.targetSide !== head.targetSide) break;
      contiguousReady.push(it);
    }

    // Explicit `push_steer` opt-in when session is running
    if (status === 'running' && head.msg.metadata?.requestedMode === 'push_steer') {
      const inspected = await this.router.aside.inspectSession(sessionId);
      const hasTranscript = extractLastTurnPromptFromInspect(inspected).hasTranscript;
      const rev =
        inspected.ok && typeof inspected.session?.transcriptRevision === 'number'
          ? inspected.session.transcriptRevision
          : await this.router.aside.transcriptRevision(sessionId);
      const prompt = formatAsideDeliveryEnvelope(head.binding, [head.msg], {
        targetSide: head.targetSide,
      });
      const r = await this.router.aside.run(
        ['session', 'steer', '--json', sessionId, prompt],
        20_000,
      );
      if (r.ok) {
        if (hasTranscript) {
          this.markBatch([head.msg], 'handed_off', {
            handedOffRev: rev,
            handedOffAt: now,
            detail: 'Steered running Aside session (awaiting transcript confirmation).',
          });
        } else {
          // Without transcript, never leave in handed_off or idle reconciliation will double-deliver.
          this.markItemsComplete([head], 'started', 'Steered running Aside session.');
        }
      } else {
        this.scheduleRetry([head.msg], r.error ?? 'Aside steer failed', now);
      }
      return;
    }

    if (status === 'running') {
      // G17: Check whether Aside `inspect` exposes transcript text so watcher can attribute
      // each turn accurately from `[Bridge msg <id>`. If transcript is NOT exposed, keep the
      // message safely in Bridge's own queue until the session is idle — NEVER steal the
      // active running turn (e.g. Abe's own turn)!
      const inspected = await this.router.aside.inspectSession(sessionId);
      const hasTranscript = extractLastTurnPromptFromInspect(inspected).hasTranscript;
      if (!hasTranscript) {
        return;
      }
      const rev =
        typeof inspected.session?.transcriptRevision === 'number'
          ? inspected.session.transcriptRevision
          : await this.router.aside.transcriptRevision(sessionId);
      const prompt = formatAsideDeliveryEnvelope(head.binding, [head.msg], {
        targetSide: head.targetSide,
      });
      const r = await this.router.aside.run(
        ['session', 'queue', '--json', sessionId, prompt],
        20_000,
      );
      if (r.ok) {
        this.idleHandoffTicks.delete(sessionId);
        // NOTE (G17): Do NOT overwrite `aside_turn_owners` here while another turn is running;
        // watcher attributes each finished turn from `[Bridge msg <id>` in the transcript.
        this.markBatch([head.msg], 'handed_off', {
          handedOffRev: rev,
          handedOffAt: now,
          detail: 'Handed off to running Aside follow-up queue (will reconcile if session goes idle).',
        });
      } else if (isAsideTimeoutError(r.error)) {
        // G23: A 20 s `session queue` timeout may have already queued the prompt in Aside.
        // Never resend blindly — mark outcome unknown so duplicate prompts are never enqueued.
        this.failImmediately(
          [head.msg],
          `Delivery result unknown (Aside queue timed out) — not resent automatically to avoid duplicates; check Aside or click Retry: ${r.error ?? 'timeout'}`,
        );
      } else {
        this.scheduleRetry([head.msg], r.error ?? 'Aside queue failed', now);
      }
      return;
    }

    if (status === 'idle') {
      // G17: If an earlier Bridge-initiated turn on this Aside session hasn't been harvested yet,
      // flush the watcher BEFORE starting a new turn so `inspect.answer` is never overwritten!
      if (this.router.getBridgeInitiatedAsideTurn(sessionId) !== null) {
        await this.router.flushWatcherForAsideSession(sessionId);
      }
      const coalescedMsgs = coalesceMessages(
        contiguousReady.map((it) => it.msg),
        MAX_COALESCE_BYTES,
      );
      const coalescedItems = contiguousReady.slice(0, coalescedMsgs.length);
      await this.resumeAside(sessionId, coalescedItems, now, false);
      return;
    }

    const offlineErr = listError ?? `Aside session status is ${status ?? 'unknown'}`;
    // G23a + G71: A nonexistent / deleted / archived Aside session MUST fail immediately with a clear
    // error instead of retrying forever. Only invalidate the binding when explicitly archived/deleted
    // or confirmed missing for this specific sessionId while Aside daemon is reachable.
    const isDeletedOrArchived = status === 'archived' || status === 'deleted';
    const isConfirmedMissing = isAsideSessionNotFoundError(listError, sessionId);
    if (
      isDeletedOrArchived ||
      isConfirmedMissing ||
      (asideDaemonReachable && !status && !isAsideOfflineError(listError) && !isAsideTimeoutError(listError))
    ) {
      this.failImmediately(
        [head.msg],
        `Aside session not found (${sessionId}): ${offlineErr}`,
      );
      if (isDeletedOrArchived || (asideDaemonReachable && isConfirmedMissing)) {
        const invalidReason =
          status === 'archived'
            ? 'Aside session archived'
            : status === 'deleted'
              ? 'Aside session deleted'
              : 'Aside session deleted or not found';
        this.router.invalidateBinding(head.binding.id, invalidReason, 'delivery_worker');
      }
      return;
    }
    this.scheduleRetry([head.msg], offlineErr, now, {
      offline: isAsideOfflineError(listError),
    });
  }

  private async resumeAside(
    sessionId: string,
    items: QueuedTarget[],
    now: number,
    isReconcileRetry: boolean,
  ): Promise<void> {
    const first = items[0];
    if (!first) return;
    const msgs = items.map((it) => it.msg);
    const prompt = formatAsideDeliveryEnvelope(first.binding, msgs, {
      isReconcileRetry,
      targetSide: first.targetSide,
    });
    const lastMsg = msgs[msgs.length - 1];
    if (msgs.length > 1) {
      const batchIds = msgs.map((m) => m.id);
      for (const m of msgs) {
        this.router.store.updateMessageMetadata(m.id, {
          ...(m.metadata ?? {}),
          batchMessageIds: batchIds,
        });
      }
    }
    const suppressAutoRelay =
      Boolean(lastMsg.metadata?.stopped) || hasTrailingBridgeDoneMarker(lastMsg.body);

    // G17: Persist turn owner (using latest watcher baseline for restart safety) in SQLite
    // BEFORE invoking `aside session resume`, eliminating the 5s fast-reply race with zero extra CLI calls.
    this.router.recordBridgeInitiatedAsideTurn(sessionId, first.binding.id, {
      messageId: lastMsg.id,
      suppressAutoRelay,
    });

    const r = await this.router.aside.run(
      ['session', 'resume', '--json', '--timeout', '5s', sessionId, prompt],
      25_000,
    );
    const outcome =
      typeof r.json?.outcome === 'string' ? r.json.outcome : undefined;

    if (r.ok || outcome === 'timed_out') {
      const detail = isReconcileRetry
        ? 'Reconciled stuck handoff: started Aside turn via resume.'
        : msgs.length > 1
          ? `Started Aside turn with ${msgs.length} coalesced messages.`
          : 'Started Aside turn via session resume.';
      this.markItemsComplete(items, 'started', detail);
      return;
    }

    // G23b: If `aside session resume` hit the outer CLI timeout (25s), the turn may ALREADY have
    // started inside Aside. Treat it as "delivery outcome unknown": NEVER resend blindly (avoiding
    // duplicate turns!), and keep the persisted turn owner intact so if Aside replies with `[re msg_...]`
    // the watcher still relays and marks it delivered!
    const resumeErr = r.error ?? 'Aside session resume failed';
    if (isAsideTimeoutError(resumeErr)) {
      this.failImmediately(
        msgs,
        `Delivery result unknown (Aside resume timed out) — not resent automatically to avoid duplicates; check Aside or click Retry: ${resumeErr}`,
      );
      return;
    }

    // Roll back persisted owner ONLY when resume definitively failed before starting a turn
    this.router.clearBridgeInitiatedAsideTurnIfMessage(sessionId, lastMsg.id);

    const errLower = resumeErr.toLowerCase();
    if (/running|busy|active|in progress/.test(errLower)) {
      return;
    }

    if (isAsideSessionNotFoundError(resumeErr, sessionId)) {
      this.failImmediately(msgs, `Aside session not found (${sessionId}): ${resumeErr}`);
      return;
    }

    this.scheduleRetry(msgs, resumeErr, now, {
      offline: isAsideOfflineError(resumeErr),
    });
  }

  private failImmediately(batch: BridgeMessage[], detail: string): void {
    for (const m of batch) {
      const fresh = this.router.store.getMessageById(m.id) ?? m;
      const attempts = (fresh.attempts ?? 0) + 1;
      const updated = this.router.store.updateDelivery(fresh.id, {
        deliveryState: 'failed',
        deliveryStatus: 'failed',
        attempts,
        nextAttemptAt: null,
        deliveryDetail: detail,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
      this.router.store.recordAudit({
        eventType: 'delivery_failed',
        actor: 'delivery_worker',
        bindingId: fresh.bindingId,
        allowed: false,
        reason: `Delivery of ${fresh.id} failed immediately: ${detail}`,
        details: { messageId: fresh.id, attempts, detail },
      });
    }
  }

  private async deliverAntigravity(
    conversationId: string,
    items: QueuedTarget[],
    now: number,
  ): Promise<void> {
    const head = items[0];
    if (!head) return;

    const readBy = Array.isArray(head.msg.metadata?.readBySessions)
      ? (head.msg.metadata.readBySessions as unknown[])
      : [];
    if (head.msg.readAt || readBy.includes(conversationId)) {
      this.markItemsComplete([head], 'delivered', 'Delivered via Antigravity hook inbox.');
      return;
    }
    if ((head.msg.nextAttemptAt ?? 0) > now) return;

    const prompt = formatAntigravityDeliveryEnvelope(head.binding, head.msg, {
      targetSide: head.targetSide,
    });
    const push = await this.router.antigravity.pushMessage(
      conversationId,
      prompt,
    );
    if (push.delivered) {
      this.markItemsComplete([head], 'delivered', push.detail);
      return;
    }

    this.scheduleRetry([head.msg], push.detail || 'Antigravity push failed', now, {
      offline: Boolean(push.offline),
      offlineLabel: push.offline ? 'Antigravity is not running' : undefined,
    });
  }

  private markItemsComplete(
    items: QueuedTarget[],
    state: 'started' | 'delivered',
    detail: string,
  ): void {
    for (const { binding, targetSide, msg } of items) {
      // Re-read fresh metadata in case the peer side finished earlier in the same tick
      const fresh = this.router.store.getMessageById(msg.id) ?? msg;
      const otherSide: BindingSide = targetSide === 'left' ? 'right' : 'left';
      const needsOtherSide =
        fresh.recipient === 'both' &&
        isSidePushEnabled(binding, otherSide) &&
        !isSideDeliveryDone(binding, fresh, otherSide);

      const nextMeta: Record<string, unknown> = {
        ...(fresh.metadata ?? {}),
        ...(targetSide === 'left'
          ? { leftDeliveryDone: true }
          : { rightDeliveryDone: true }),
      };
      if (!isSameAppBinding(binding)) {
        const ep = getEndpoint(binding, targetSide);
        if (ep.app === 'aside') nextMeta.asideDeliveryDone = true;
        else nextMeta.agyDeliveryDone = true;
      }

      if (needsOtherSide) {
        this.router.store.updateMessageMetadata(fresh.id, nextMeta);
        const ep = getEndpoint(binding, targetSide);
        const peer = getEndpoint(binding, otherSide);
        const updated = this.router.store.updateDelivery(fresh.id, {
          deliveryDetail: `${formatEndpointLabel(ep)}: ${detail} (${formatEndpointLabel(peer)} pending)`,
        });
        if (updated) this.router.emitEvent('message:updated', updated);
        continue;
      }

      this.router.store.updateMessageMetadata(fresh.id, nextMeta);
      const effectiveState =
        state === 'started' &&
        (fresh.deliveryState === 'delivered' ||
          this.router.store.isAsideMessageAnswered(fresh.id))
          ? 'delivered'
          : state;
      const updated = this.router.store.updateDelivery(fresh.id, {
        deliveryState: effectiveState,
        deliveryStatus: effectiveState,
        deliveryDetail:
          effectiveState === 'delivered' && state === 'started'
            ? (fresh.deliveryDetail ?? detail)
            : detail,
        nextAttemptAt: null,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
    }
  }

  private markBatch(
    batch: BridgeMessage[],
    state: 'handed_off' | 'started' | 'delivered',
    opts: { handedOffRev?: number | null; handedOffAt?: number | null; detail: string },
  ): void {
    for (const m of batch) {
      const updated = this.router.store.updateDelivery(m.id, {
        deliveryState: state,
        deliveryStatus: state,
        handedOffRev: opts.handedOffRev ?? null,
        handedOffAt: opts.handedOffAt ?? null,
        deliveryDetail: opts.detail,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
    }
  }

  private scheduleRetry(
    batch: BridgeMessage[],
    err: string,
    now: number,
    opts?: { offline?: boolean; offlineLabel?: string },
  ): void {
    const isOffline = Boolean(opts?.offline);
    const offlinePrefix = opts?.offlineLabel || 'Aside offline';
    for (const m of batch) {
      const fresh = this.router.store.getMessageById(m.id) ?? m;
      const attempts = (fresh.attempts ?? 0) + 1;

      // G23 + G93: While Aside or Antigravity is offline/not running, keep messages safely queued
      // without burning the give-up clock, and surface a clear status until it reconnects.
      if (isOffline) {
        const delayMs =
          DELIVERY_BACKOFF_MS[
            Math.min(attempts - 1, Math.min(2, DELIVERY_BACKOFF_MS.length - 1))
          ];
        const detail =
          offlinePrefix === 'Antigravity is not running'
            ? `Antigravity is not running — waiting to reconnect (retry #${attempts} in ${Math.round(delayMs / 1000)}s).`
            : `${offlinePrefix} — waiting to reconnect (retry #${attempts} in ${Math.round(delayMs / 1000)}s): ${err}`;
        const updated = this.router.store.updateDelivery(fresh.id, {
          deliveryState: 'queued',
          deliveryStatus: 'queued',
          attempts,
          nextAttemptAt: now + delayMs,
          deliveryDetail: detail,
        });
        if (updated) this.router.emitEvent('message:updated', updated);
        continue;
      }

      // G23: Measure the 10-minute give-up window from the FIRST failed try, NOT `queuedAt`,
      // so messages that waited >10 min behind a busy turn get a full retry budget.
      const existingFirstFail =
        typeof fresh.metadata?.firstFailedAt === 'number'
          ? fresh.metadata.firstFailedAt
          : null;
      const firstFailedAt = existingFirstFail ?? now;
      if (existingFirstFail === null) {
        this.router.store.updateMessageMetadata(fresh.id, {
          ...(fresh.metadata ?? {}),
          firstFailedAt,
        });
      }
      const age = now - firstFailedAt;
      if (age >= DELIVERY_GIVE_UP_MS) {
        const failDetail = err || 'Delivery failed after 10 minutes of retries.';
        const updated = this.router.store.updateDelivery(fresh.id, {
          deliveryState: 'failed',
          deliveryStatus: 'failed',
          attempts,
          nextAttemptAt: null,
          deliveryDetail: failDetail,
        });
        if (updated) {
          this.router.alertOperatorFailedDelivery(updated, failDetail);
        }
        continue;
      }
      const delayMs =
        DELIVERY_BACKOFF_MS[
          Math.min(attempts - 1, DELIVERY_BACKOFF_MS.length - 1)
        ];
      const updated = this.router.store.updateDelivery(fresh.id, {
        deliveryState: 'queued',
        deliveryStatus: 'queued',
        attempts,
        nextAttemptAt: now + delayMs,
        deliveryDetail: `Retry #${attempts} in ${Math.round(delayMs / 1000)}s: ${err}`,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
    }
  }
}
