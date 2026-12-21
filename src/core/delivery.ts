import type { BridgeRouter } from './router.js';
import type { BridgeMessage, SessionBinding } from '../types.js';

export const DELIVERY_BACKOFF_MS = [2_000, 5_000, 15_000, 30_000, 60_000];
export const DELIVERY_GIVE_UP_MS = 10 * 60_000;
export const IDLE_HANDOFF_TICKS_BEFORE_RESUME = 2;
export const MAX_COALESCE_BYTES = 24_000;

interface DestBatch {
  kind: 'aside' | 'antigravity';
  destId: string;
  binding: SessionBinding;
  messages: BridgeMessage[];
}

function formatSenderLabel(binding: SessionBinding, msg: BridgeMessage): string {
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
  opts?: { isReconcileRetry?: boolean },
): string {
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

  const lastMeta = batch[batch.length - 1]?.metadata ?? {};
  const autoTurnsLeft =
    typeof lastMeta.autoTurnsLeft === 'number' ? lastMeta.autoTurnsLeft : undefined;
  const turnsNote =
    typeof autoTurnsLeft === 'number'
      ? ` Auto-relay hops remaining in this burst: ${autoTurnsLeft}.`
      : '';
  const idList = batch.map((m) => m.id).join(', ');
  const footer =
    batch.length > 1
      ? `[Cross-Communication Instructions: Complete the ${batch.length} batched messages above (${idList}) in order and reply normally here — Bridge will automatically capture your reply and relay it back to the paired Antigravity conversation (or call MCP tool \`bridge_send_to_antigravity\` with asideSessionId="${binding.asideSessionId}"; if you already handled any msg id above, ignore it). Include [BRIDGE_DONE] once no further back-and-forth is needed.${turnsNote}]`
      : `[Cross-Communication Instructions: Complete the task for msg ${batch[0].id} and reply normally here — Bridge will automatically capture your reply and relay it back to the paired Antigravity conversation (or call MCP tool \`bridge_send_to_antigravity\` with asideSessionId="${binding.asideSessionId}"; if you already handled msg ${batch[0].id}, ignore it). Include [BRIDGE_DONE] once no further back-and-forth is needed.${turnsNote}]`;

  // Security (Q1 #9): NEVER embed raw channelToken inside delivered chat prompts.
  return `${sections.join('\n\n---\n\n')}\n\n${footer}`;
}

export function formatAntigravityDeliveryEnvelope(
  binding: SessionBinding,
  msg: BridgeMessage,
): string {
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
      '[Cross-Communication Notice: The Aside session marked this exchange complete (or the automatic turn cap was reached). Summarize the outcome for the user — do NOT call bridge_send_to_aside again unless the user asks.]',
    );
  } else {
    const turnsNote =
      typeof autoTurnsLeft === 'number'
        ? ` (${autoTurnsLeft} automatic hop(s) remaining in this burst.)`
        : '';
    lines.push(
      '',
      `[Cross-Communication Instructions: You are cross-communicating with your paired Aside browser session on channel "${binding.name}". If more browser actions or a reply back to Aside are needed to complete the task, call MCP tool \`bridge_send_to_aside(binding="${binding.name}", message="...")\` automatically.${turnsNote} Once the goal is done or you need human input, summarize for the user without calling \`bridge_send_to_aside\`.]`,
    );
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
 * selects `session queue` vs `session resume --timeout 5s` from live Aside status,
 * reconciles stuck handoffs when Aside turns idle without advancing transcriptRevision,
 * coalesces queued messages for idle sessions, and retries with exponential backoff up to 10m.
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

        const needsAside =
          (msg.recipient === 'aside' || msg.recipient === 'both') &&
          binding.asideDeliveryMode !== 'inbox' &&
          !meta.asideDeliveryDone;
        const needsAgy =
          (msg.recipient === 'antigravity' || msg.recipient === 'both') &&
          binding.agyDeliveryMode !== 'inbox' &&
          !meta.agyDeliveryDone;

        if (needsAside) {
          const key = binding.asideSessionId;
          const existing = asideGroups.get(key);
          if (existing) existing.messages.push(msg);
          else {
            asideGroups.set(key, {
              kind: 'aside',
              destId: key,
              binding,
              messages: [msg],
            });
          }
        }
        if (needsAgy) {
          const key = binding.antigravityConversationId;
          const existing = agyGroups.get(key);
          if (existing) existing.messages.push(msg);
          else {
            agyGroups.set(key, {
              kind: 'antigravity',
              destId: key,
              binding,
              messages: [msg],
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
            batch.binding,
            batch.messages,
            sessionStatus,
            sessionError,
            nowMs,
          );
          processed += 1;
        }
      }

      for (const batch of agyGroups.values()) {
        await this.deliverAntigravity(batch.binding, batch.messages, nowMs);
        processed += 1;
      }
    } finally {
      this.busy = false;
    }
    return { processed };
  }

  private async deliverAside(
    sessionId: string,
    binding: SessionBinding,
    msgs: BridgeMessage[],
    status: string | undefined,
    listError: string | undefined,
    now: number,
  ): Promise<void> {
    // 0. Short-circuit any messages already pulled through Aside MCP (`readAt` set)
    // so we never double-deliver them into the session.
    const alreadyRead = msgs.filter((m) => Boolean(m.readAt));
    if (alreadyRead.length > 0) {
      this.markAsideComplete(alreadyRead, 'delivered', 'Delivered via Aside MCP inbox.');
    }
    const activeMsgs = msgs.filter((m) => !m.readAt);
    if (activeMsgs.length === 0) {
      this.idleHandoffTicks.delete(sessionId);
      return;
    }

    // 1. Reconcile any in-flight `handed_off` messages first (strict FIFO: newer queued rows wait!).
    // NEVER treat transcriptRevision advancing as proof of delivery — a running turn
    // continuously bumps revision while our queued prompt still sits un-drained.
    const handed = activeMsgs.filter((m) => m.deliveryState === 'handed_off');
    if (handed.length > 0) {
      const head = handed[0];
      if (status === 'idle') {
        const ticks = (this.idleHandoffTicks.get(sessionId) ?? 0) + 1;
        this.idleHandoffTicks.set(sessionId, ticks);
        if (ticks >= IDLE_HANDOFF_TICKS_BEFORE_RESUME) {
          this.idleHandoffTicks.delete(sessionId);
          const marker = `[Bridge msg ${head.id}`;
          const inTranscript = await this.router.aside.transcriptContains(
            sessionId,
            marker,
          );
          if (inTranscript === true) {
            this.markAsideComplete(
              handed,
              'delivered',
              'Confirmed in Aside session transcript.',
            );
          } else {
            // Either confirmed missing from transcript OR CLI cannot expose transcript text:
            // resume once with the [Bridge msg <id>] idempotency header.
            await this.resumeAside(sessionId, binding, handed, now, true);
          }
        }
        return;
      }

      // Session is still running (or temporarily unavailable): stay handed_off and reset idle counter
      this.idleHandoffTicks.delete(sessionId);
      return;
    }

    // 2. Strict FIFO on `queued` rows: if the head is waiting in backoff, NEVER jump msg 2 ahead!
    const queued = activeMsgs.filter((m) => m.deliveryState === 'queued');
    if (queued.length === 0) return;
    const head = queued[0];
    if ((head.nextAttemptAt ?? 0) > now) return;

    // Collect contiguous ready items starting from head
    const contiguousReady: BridgeMessage[] = [];
    for (const m of queued) {
      if ((m.nextAttemptAt ?? 0) > now) break;
      contiguousReady.push(m);
    }

    // Explicit `push_steer` opt-in when session is running
    if (status === 'running' && head.metadata?.requestedMode === 'push_steer') {
      const rev = await this.router.aside.transcriptRevision(sessionId);
      const prompt = formatAsideDeliveryEnvelope(binding, [head]);
      const r = await this.router.aside.run(
        ['session', 'steer', '--json', sessionId, prompt],
        20_000,
      );
      if (r.ok) {
        this.markBatch([head], 'handed_off', {
          handedOffRev: rev,
          handedOffAt: now,
          detail: 'Steered running Aside session (awaiting transcript advance).',
        });
      } else {
        this.scheduleRetry([head], r.error ?? 'Aside steer failed', now);
      }
      return;
    }

    if (status === 'running') {
      // Running session -> hand off 1 FIFO item via `session queue` & record transcriptRevision
      const rev = await this.router.aside.transcriptRevision(sessionId);
      const prompt = formatAsideDeliveryEnvelope(binding, [head]);
      const r = await this.router.aside.run(
        ['session', 'queue', '--json', sessionId, prompt],
        20_000,
      );
      if (r.ok) {
        this.idleHandoffTicks.delete(sessionId);
        this.markBatch([head], 'handed_off', {
          handedOffRev: rev,
          handedOffAt: now,
          detail: 'Handed off to running Aside follow-up queue (will reconcile if session goes idle).',
        });
      } else {
        this.scheduleRetry([head], r.error ?? 'Aside queue failed', now);
      }
      return;
    }

    if (status === 'idle') {
      // Idle session -> coalesce all contiguous ready messages up to 24 KB into ONE resume turn!
      const batch = coalesceMessages(contiguousReady, MAX_COALESCE_BYTES);
      await this.resumeAside(sessionId, binding, batch, now, false);
      return;
    }

    this.scheduleRetry(
      [head],
      listError ?? `Aside session status is ${status ?? 'unknown'}`,
      now,
    );
  }

  private async resumeAside(
    sessionId: string,
    binding: SessionBinding,
    batch: BridgeMessage[],
    now: number,
    isReconcileRetry: boolean,
  ): Promise<void> {
    const prompt = formatAsideDeliveryEnvelope(binding, batch, { isReconcileRetry });
    const r = await this.router.aside.run(
      ['session', 'resume', '--json', '--timeout', '5s', sessionId, prompt],
      25_000,
    );
    const outcome =
      typeof r.json?.outcome === 'string' ? r.json.outcome : undefined;

    if (r.ok || outcome === 'timed_out') {
      const detail = isReconcileRetry
        ? 'Reconciled stuck handoff: started Aside turn via resume.'
        : batch.length > 1
          ? `Started Aside turn with ${batch.length} coalesced messages.`
          : 'Started Aside turn via session resume.';
      this.markAsideComplete(batch, 'started', detail);
      return;
    }

    const errLower = (r.error ?? '').toLowerCase();
    // Race: session turned busy between `session list` and `session resume`.
    // Do NOT burn an attempt or add backoff; the very next tick sees `running` and queues it cleanly!
    if (/running|busy|active|in progress/.test(errLower)) {
      return;
    }

    this.scheduleRetry(batch, r.error ?? 'Aside session resume failed', now);
  }

  private async deliverAntigravity(
    binding: SessionBinding,
    msgs: BridgeMessage[],
    now: number,
  ): Promise<void> {
    const head = msgs[0];
    if (!head) return;

    // Hook inbox fallback already read & injected this message -> mark delivered immediately!
    if (head.readAt) {
      this.markAgyComplete(head, 'Delivered via Antigravity hook inbox.');
      return;
    }
    if ((head.nextAttemptAt ?? 0) > now) return;

    const prompt = formatAntigravityDeliveryEnvelope(binding, head);
    const push = await this.router.antigravity.pushMessage(
      binding.antigravityConversationId,
      prompt,
    );
    if (push.delivered) {
      this.markAgyComplete(head, push.detail);
      return;
    }

    this.scheduleRetry([head], push.detail || 'Antigravity push failed', now);
  }

  private markAsideComplete(
    batch: BridgeMessage[],
    state: 'started' | 'delivered',
    detail: string,
  ): void {
    for (const m of batch) {
      if (m.recipient === 'both' && !m.metadata?.agyDeliveryDone) {
        const updatedMeta = { ...(m.metadata ?? {}), asideDeliveryDone: true };
        this.router.store.updateMessageMetadata(m.id, updatedMeta);
        const updated = this.router.store.updateDelivery(m.id, {
          deliveryDetail: `Aside: ${detail} (Antigravity delivery pending)`,
        });
        if (updated) this.router.emitEvent('message:updated', updated);
        continue;
      }
      const updated = this.router.store.updateDelivery(m.id, {
        deliveryState: state,
        deliveryStatus: state,
        deliveryDetail: detail,
        nextAttemptAt: null,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
    }
  }

  private markAgyComplete(msg: BridgeMessage, detail: string): void {
    if (msg.recipient === 'both' && !msg.metadata?.asideDeliveryDone) {
      const updatedMeta = { ...(msg.metadata ?? {}), agyDeliveryDone: true };
      this.router.store.updateMessageMetadata(msg.id, updatedMeta);
      const updated = this.router.store.updateDelivery(msg.id, {
        deliveryDetail: `Antigravity: ${detail} (Aside delivery pending)`,
      });
      if (updated) this.router.emitEvent('message:updated', updated);
      return;
    }
    const updated = this.router.store.updateDelivery(msg.id, {
      deliveryState: 'delivered',
      deliveryStatus: 'delivered',
      deliveryDetail: detail,
      nextAttemptAt: null,
    });
    if (updated) this.router.emitEvent('message:updated', updated);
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
  ): void {
    for (const m of batch) {
      const attempts = (m.attempts ?? 0) + 1;
      const queuedSince = m.queuedAt ?? Date.parse(m.createdAt);
      const age = now - queuedSince;
      if (age >= DELIVERY_GIVE_UP_MS) {
        const failDetail = err || 'Delivery failed after 10 minutes of retries.';
        const updated = this.router.store.updateDelivery(m.id, {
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
      const updated = this.router.store.updateDelivery(m.id, {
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
