import { EventEmitter } from 'node:events';
import type { AntigravityAdapter } from '../adapters/antigravity.js';
import type { AsideAdapter } from '../adapters/aside.js';
import type { BridgeStore } from '../store/db.js';
import type {
  AttachmentRef,
  BindingSide,
  BridgeMessage,
  BridgeWsEvent,
  CreateBindingInput,
  CreateHandoffInput,
  MessageKind,
  MessageRecipient,
  SessionBinding,
  UpdateBindingInput,
  VerificationHandoff,
} from '../types.js';
import type { DeliveryWorker } from './delivery.js';
import type { VerificationAutoWatcher } from './watcher.js';
import {
  appDisplayName,
  formatEndpointLabel,
  getEndpoint,
  getEndpoints,
  getEndpointsForApp,
  isSameAppBinding,
  isSidePushEnabled,
  resolveMessageTargetSides,
} from './endpoints.js';
import { SessionPolicyEngine } from './policy.js';

export interface SendResult {
  ok: boolean;
  held?: boolean;
  heldReason?: 'auto_hop_cap' | 'hourly_limit';
  error?: string;
  policyCode?: string;
  binding?: SessionBinding;
  message?: BridgeMessage;
  replyMessage?: BridgeMessage;
  asideAnswer?: string;
}

const MAX_AUTO_HOPS_PER_BURST = 6;
const DEFAULT_HOURLY_SEND_LIMIT = Number(
  process.env.BRIDGE_HOURLY_SEND_LIMIT || 60,
);
const HOURLY_WINDOW_MS = 60 * 60_000;

export interface BridgeInitiatedTurn {
  bindingId: string;
  messageId?: string | null;
  suppressAutoRelay: boolean;
  baselineRevision?: number | null;
  baselineAnswer?: string | null;
  updatedAt?: string;
}

/**
 * G16: `[BRIDGE_DONE]` ends an automated exchange ONLY when it appears alone on
 * the last non-empty line of the message body (so mentioning it in prose never stops a channel).
 */
export function hasTrailingBridgeDoneMarker(body: string): boolean {
  const lines = body.replace(/\r\n/g, '\n').trimEnd().split('\n');
  const lastLine = (lines[lines.length - 1] ?? '').trim();
  return /^\[BRIDGE_DONE\]$/i.test(lastLine);
}

export class BridgeRouter extends EventEmitter {
  readonly policy: SessionPolicyEngine;
  private deliveryWorker: DeliveryWorker | null = null;
  private watcher: VerificationAutoWatcher | null = null;
  private readonly ephemeralHandoffPayloads = new Map<
    string,
    { value: string; expiresAt: number }
  >();
  private readonly latestAsideBaselines = new Map<
    string,
    { revision: number | null; answer: string | null }
  >();

  constructor(
    readonly store: BridgeStore,
    readonly aside: AsideAdapter,
    readonly antigravity: AntigravityAdapter,
  ) {
    super();
    this.policy = new SessionPolicyEngine(store);
  }

  attachDeliveryWorker(worker: DeliveryWorker): void {
    this.deliveryWorker = worker;
  }

  attachWatcher(watcher: VerificationAutoWatcher): void {
    this.watcher = watcher;
  }

  async flushWatcherForAsideSession(asideSessionId: string): Promise<void> {
    if (!this.watcher) return;
    await this.watcher.inspectAsideSessionById(asideSessionId);
  }

  /**
   * G93: Called whenever a hook, sidecar, or Antigravity MCP process checks in with fresh
   * `lsAddress` / `csrfToken`. Clears stale/backoff timers on queued Antigravity messages
   * and immediately flushes the DeliveryWorker with zero manual intervention.
   */
  handleAntigravityCheckIn(creds: {
    lsAddress?: string;
    csrfToken?: string;
    projectId?: string;
  }): void {
    if (creds.lsAddress || creds.csrfToken || creds.projectId) {
      this.antigravity.refreshCredentials(creds);
    }
    const pending = this.store.listPendingDeliveries();
    let released = 0;
    for (const msg of pending) {
      if (msg.deliveryState !== 'queued') continue;
      if (msg.recipient !== 'antigravity' && msg.recipient !== 'both') continue;
      const updated = this.store.updateDelivery(msg.id, {
        nextAttemptAt: null,
        deliveryDetail: 'Antigravity reconnected — delivering queued message.',
      });
      if (updated) {
        released += 1;
        this.emitEvent('message:updated', updated);
      }
    }
    if (released > 0 || pending.length > 0) {
      void this.deliveryWorker?.tick();
    }
  }

  alertOperatorFailedDelivery(msg: BridgeMessage, reason: string): void {
    const binding = this.store.getBindingById(msg.bindingId);
    const audit = this.store.recordAudit({
      eventType: 'delivery_failed',
      actor: 'delivery_worker',
      bindingId: msg.bindingId,
      allowed: false,
      reason: `Delivery failed for ${msg.id} on "${binding?.name ?? msg.bindingId}" after retries: ${reason}`,
      details: {
        messageId: msg.id,
        recipient: msg.recipient,
        attempts: msg.attempts,
        error: reason,
      },
    });
    this.emitEvent('message:updated', msg);
    this.emitEvent('delivery:failed', { message: msg, bindingName: binding?.name ?? null, reason });
    this.emitEvent('audit:created', audit);
  }

  retryFailedMessage(
    messageId: string,
    actor = 'operator',
    nowMs = Date.now(),
  ): { ok: boolean; message?: BridgeMessage; error?: string } {
    const existing = this.store.getMessageById(messageId);
    if (!existing) {
      return { ok: false, error: `Message "${messageId}" not found.` };
    }
    const requeued = this.store.retryFailedDelivery(messageId, nowMs);
    if (!requeued) {
      return { ok: false, error: `Could not re-queue message "${messageId}".` };
    }
    const audit = this.store.recordAudit({
      eventType: 'delivery_retry_requested',
      actor,
      bindingId: requeued.bindingId,
      allowed: true,
      reason: `Re-queued message ${requeued.id} for immediate delivery`,
      details: { messageId: requeued.id },
    });
    this.emitEvent('message:updated', requeued);
    this.emitEvent('audit:created', audit);
    void this.deliveryWorker?.tick();
    return { ok: true, message: requeued };
  }

  resetAutoHops(bindingId: string): void {
    const cur = this.store.getBindingRateState(bindingId);
    this.store.saveBindingRateState(bindingId, {
      ...cur,
      autoHopCount: 0,
    });
  }

  getAutoHopStatus(bindingId: string): { used: number; max: number } {
    const cur = this.store.getBindingRateState(bindingId);
    return {
      used: cur.autoHopCount,
      max: MAX_AUTO_HOPS_PER_BURST,
    };
  }

  getHourlySendLimit(bindingId: string): number {
    const cur = this.store.getBindingRateState(bindingId);
    if (cur.hourlySendLimit && cur.hourlySendLimit > 0) return cur.hourlySendLimit;
    return Number.isFinite(DEFAULT_HOURLY_SEND_LIMIT) && DEFAULT_HOURLY_SEND_LIMIT > 0
      ? DEFAULT_HOURLY_SEND_LIMIT
      : 60;
  }

  setHourlySendLimit(bindingId: string, limit: number): number {
    const clamped = Math.max(1, Math.min(Math.floor(limit), 1000));
    const cur = this.store.getBindingRateState(bindingId);
    this.store.saveBindingRateState(bindingId, {
      ...cur,
      hourlySendLimit: clamped,
    });
    return clamped;
  }

  getHourlySendStatus(bindingId: string, nowMs = Date.now()): { used: number; max: number } {
    const cutoff = nowMs - HOURLY_WINDOW_MS;
    const cur = this.store.getBindingRateState(bindingId);
    const pruned = cur.deliberateSendTimestamps.filter((ts) => ts > cutoff);
    if (pruned.length !== cur.deliberateSendTimestamps.length) {
      this.store.saveBindingRateState(bindingId, {
        ...cur,
        deliberateSendTimestamps: pruned,
      });
    }
    return { used: pruned.length, max: this.getHourlySendLimit(bindingId) };
  }

  private consumeDeliberateHourlySlot(
    bindingId: string,
    nowMs = Date.now(),
  ): { allowed: boolean; used: number; max: number } {
    const cutoff = nowMs - HOURLY_WINDOW_MS;
    const cur = this.store.getBindingRateState(bindingId);
    const pruned = cur.deliberateSendTimestamps.filter((ts) => ts > cutoff);
    const max =
      cur.hourlySendLimit && cur.hourlySendLimit > 0
        ? cur.hourlySendLimit
        : Number.isFinite(DEFAULT_HOURLY_SEND_LIMIT) && DEFAULT_HOURLY_SEND_LIMIT > 0
          ? DEFAULT_HOURLY_SEND_LIMIT
          : 60;
    if (pruned.length >= max) {
      return { allowed: false, used: pruned.length, max };
    }
    const next = [...pruned, nowMs];
    this.store.saveBindingRateState(bindingId, {
      ...cur,
      deliberateSendTimestamps: next,
    });
    return { allowed: true, used: next.length, max };
  }

  /**
   * G16: Releases all held messages on `bindingId`, resets consecutive auto-hops,
   * clears the current hourly send window (optionally raising the hourly cap),
   * and immediately ticks the delivery worker.
   */
  continueHeldMessages(
    bindingRef: string,
    opts?: { raiseHourlyLimitTo?: number; actor?: string; nowMs?: number },
  ): {
    ok: boolean;
    releasedCount: number;
    hourlyLimit?: number;
    messages?: BridgeMessage[];
    error?: string;
  } {
    const binding = this.store.getBindingByIdOrName(bindingRef);
    if (!binding) {
      return { ok: false, releasedCount: 0, error: `Binding "${bindingRef}" not found.` };
    }
    const cur = this.store.getBindingRateState(binding.id);
    const hourlyLimit =
      opts?.raiseHourlyLimitTo && opts.raiseHourlyLimitTo > 0
        ? Math.max(1, Math.min(Math.floor(opts.raiseHourlyLimitTo), 1000))
        : cur.hourlySendLimit ??
          (Number.isFinite(DEFAULT_HOURLY_SEND_LIMIT) && DEFAULT_HOURLY_SEND_LIMIT > 0
            ? DEFAULT_HOURLY_SEND_LIMIT
            : 60);
    this.store.saveBindingRateState(binding.id, {
      autoHopCount: 0,
      hourlySendLimit:
        opts?.raiseHourlyLimitTo && opts.raiseHourlyLimitTo > 0
          ? hourlyLimit
          : cur.hourlySendLimit,
      deliberateSendTimestamps: [],
    });
    const released = this.store.releaseHeldMessages(
      binding.id,
      opts?.nowMs ?? Date.now(),
    );
    for (const m of released) {
      this.emitEvent('message:updated', m);
    }
    const audit = this.store.recordAudit({
      eventType: 'delivery_continued',
      actor: opts?.actor ?? 'operator',
      bindingId: binding.id,
      allowed: true,
      reason: `Continued "${binding.name}": reset auto-hops, released ${released.length} held message(s) (hourly limit=${hourlyLimit})`,
      details: { releasedIds: released.map((m) => m.id), hourlyLimit },
    });
    this.emitEvent('audit:created', audit);
    if (released.length > 0) {
      void this.deliveryWorker?.tick();
    }
    return {
      ok: true,
      releasedCount: released.length,
      hourlyLimit,
      messages: released,
    };
  }

  /**
   * G17: Persists which channel initiated the active turn on an Aside session in SQLite
   * (no 30-min expiry; survives long turns and relay restarts).
   */
  recordAsideSessionBaseline(
    asideSessionId: string,
    revision: number | null,
    answer: string | null,
  ): void {
    this.latestAsideBaselines.set(asideSessionId, { revision, answer });
  }

  getAsideSessionBaseline(asideSessionId: string): {
    revision: number | null;
    answer: string | null;
  } | null {
    return this.latestAsideBaselines.get(asideSessionId) ?? null;
  }

  recordBridgeInitiatedAsideTurn(
    asideSessionId: string,
    bindingId: string,
    opts?: {
      messageId?: string | null;
      suppressAutoRelay?: boolean;
      baselineRevision?: number | null;
      baselineAnswer?: string | null;
    },
  ): void {
    const cachedBaseline = this.latestAsideBaselines.get(asideSessionId);
    this.store.setAsideTurnOwner({
      asideSessionId,
      bindingId,
      messageId: opts?.messageId ?? null,
      suppressAutoRelay: Boolean(opts?.suppressAutoRelay),
      baselineRevision:
        opts?.baselineRevision !== undefined
          ? opts.baselineRevision
          : (cachedBaseline?.revision ?? null),
      baselineAnswer:
        opts?.baselineAnswer !== undefined
          ? opts.baselineAnswer
          : (cachedBaseline?.answer ?? null),
    });
  }

  getBridgeInitiatedAsideTurn(asideSessionId: string): BridgeInitiatedTurn | null {
    return this.store.getAsideTurnOwner(asideSessionId);
  }

  clearBridgeInitiatedAsideTurnIfMessage(
    asideSessionId: string,
    messageId: string,
  ): void {
    this.store.clearAsideTurnOwnerIfMessage(asideSessionId, messageId);
  }

  consumeBridgeInitiatedAsideTurn(
    asideSessionId: string,
  ): BridgeInitiatedTurn | null {
    return this.store.consumeAsideTurnOwner(asideSessionId);
  }

  private consumeAutoHop(bindingId: string): { allowed: boolean; used: number; remaining: number } {
    const cur = this.store.getBindingRateState(bindingId);
    if (cur.autoHopCount >= MAX_AUTO_HOPS_PER_BURST) {
      return { allowed: false, used: cur.autoHopCount, remaining: 0 };
    }
    const next = cur.autoHopCount + 1;
    this.store.saveBindingRateState(bindingId, {
      ...cur,
      autoHopCount: next,
    });
    return { allowed: true, used: next, remaining: MAX_AUTO_HOPS_PER_BURST - next };
  }

  consumeEphemeralHandoffPayload(handoffId: string): string | null {
    const entry = this.ephemeralHandoffPayloads.get(handoffId);
    if (!entry) return null;
    this.ephemeralHandoffPayloads.delete(handoffId);
    if (entry.expiresAt < Date.now()) return null;
    return entry.value;
  }

  emitEvent(type: BridgeWsEvent['type'], payload: unknown): void {
    const event: BridgeWsEvent = {
      type,
      payload,
      timestamp: new Date().toISOString(),
    };
    this.emit('bridge:event', event);
  }

  // ---------- Bindings Management ----------

  createBinding(input: CreateBindingInput, actor = 'operator'): SessionBinding {
    const leftApp = input.leftApp === 'aside' ? 'aside' : 'antigravity';
    const rightApp = input.rightApp === 'antigravity' ? 'antigravity' : 'aside';
    const leftId = (input.leftSessionId ?? input.antigravityConversationId ?? '').trim();
    const rightId = (input.rightSessionId ?? input.asideSessionId ?? '').trim();
    const existed = Boolean(
      leftId &&
        rightId &&
        this.store.getBindingBySessionPair(leftId, rightId, leftApp, rightApp),
    );
    const binding = this.store.createBinding(input);
    const [leftEp, rightEp] = getEndpoints(binding);
    const audit = this.store.recordAudit({
      eventType: existed ? 'binding_reused' : 'binding_created',
      actor,
      bindingId: binding.id,
      allowed: true,
      reason: existed
        ? `Updated & activated existing pair "${binding.name}" (${appDisplayName(leftEp.app)} "${leftEp.sessionId}" <-> ${appDisplayName(rightEp.app)} "${rightEp.sessionId}")`
        : `Paired ${appDisplayName(leftEp.app)} "${leftEp.sessionId}" <-> ${appDisplayName(rightEp.app)} "${rightEp.sessionId}" (${binding.direction})`,
      details: {
        name: binding.name,
        leftApp: binding.leftApp,
        rightApp: binding.rightApp,
        deduplicated: existed,
        agyDeliveryMode: binding.agyDeliveryMode,
        asideDeliveryMode: binding.asideDeliveryMode,
      },
    });
    this.emitEvent(existed ? 'binding:updated' : 'binding:created', binding);
    this.emitEvent('audit:created', audit);
    return binding;
  }

  updateBinding(
    id: string,
    patch: UpdateBindingInput,
    actor = 'operator',
  ): SessionBinding | null {
    const previous = this.store.getBindingById(id);
    if (!previous) return null;
    let updated = this.store.updateBinding(id, patch);
    if (!updated) return null;
    // Rotate channel token whenever a previously revoked or invalid binding is reconnected
    if (
      (previous.status === 'revoked' || previous.status === 'invalid') &&
      updated.status === 'active'
    ) {
      updated = this.store.rotateChannelToken(id) ?? updated;
    }
    const audit = this.store.recordAudit({
      eventType: 'binding_updated',
      actor,
      bindingId: updated.id,
      allowed: true,
      reason: `Updated binding "${updated.name}" (status=${updated.status}, direction=${updated.direction})`,
      details: patch as Record<string, unknown>,
    });
    this.emitEvent('binding:updated', updated);
    this.emitEvent('audit:created', audit);
    return updated;
  }

  /**
   * Marks a binding invalid when one of its bound Aside or Antigravity sessions is
   * archived or deleted: flips status to `invalid`, records `invalidReason`, rotates the
   * channel token so stale tokens stop working, fails any pending queued deliveries, and
   * broadcasts `binding:updated` to Control Center.
   */
  invalidateBinding(
    id: string,
    reason: string,
    actor = 'system',
  ): SessionBinding | null {
    const previous = this.store.getBindingById(id);
    if (!previous) return null;
    if (previous.status === 'invalid' && previous.invalidReason === reason) {
      return previous;
    }
    let updated = this.store.updateBinding(id, {
      status: 'invalid',
      invalidReason: reason,
    });
    if (!updated) return null;
    updated = this.store.rotateChannelToken(id) ?? updated;
    this.resetAutoHops(updated.id);

    // Fail any pending queued/handed_off deliveries for this dead channel so DeliveryWorker stops retrying
    const pending = this.store
      .listPendingDeliveries()
      .filter((m) => m.bindingId === updated!.id);
    for (const m of pending) {
      const failed = this.store.updateDelivery(m.id, {
        deliveryState: 'failed',
        deliveryStatus: 'failed',
        nextAttemptAt: null,
        deliveryDetail: `Binding invalidated: ${reason}`,
      });
      if (failed) this.emitEvent('message:updated', failed);
    }

    const audit = this.store.recordAudit({
      eventType: 'binding_invalidated',
      actor,
      bindingId: updated.id,
      allowed: true,
      reason: `Marked binding "${updated.name}" invalid: ${reason}`,
      details: { previousStatus: previous.status, invalidReason: reason },
    });
    this.emitEvent('binding:updated', updated);
    this.emitEvent('audit:created', audit);
    return updated;
  }

  disconnectAllActiveBindings(
    reason = 'app_shutdown',
    targetStatus: 'revoked' | 'paused' = 'revoked',
  ): SessionBinding[] {
    const closed = this.store.disconnectAllActiveBindings(targetStatus);
    if (closed.length === 0) return [];
    for (const b of closed) {
      this.resetAutoHops(b.id);
      this.emitEvent('binding:updated', b);
    }
    const audit = this.store.recordAudit({
      eventType: 'bindings_disconnected',
      actor: 'system',
      allowed: true,
      reason: `Disconnected and closed ${closed.length} active binding(s) (${reason})`,
      details: {
        reason,
        targetStatus,
        bindingIds: closed.map((b) => b.id),
      },
    });
    this.emitEvent('audit:created', audit);
    return closed;
  }

  rotateBindingToken(id: string, actor = 'operator'): SessionBinding | null {
    const updated = this.store.rotateChannelToken(id);
    if (!updated) return null;
    const audit = this.store.recordAudit({
      eventType: 'binding_token_rotated',
      actor,
      bindingId: updated.id,
      allowed: true,
      reason: `Rotated channel token for "${updated.name}"`,
    });
    this.emitEvent('binding:updated', updated);
    this.emitEvent('audit:created', audit);
    return updated;
  }

  rotateAllChannelTokens(actor = 'operator'): SessionBinding[] {
    const bindings = this.store.listBindings();
    const rotated: SessionBinding[] = [];
    for (const b of bindings) {
      const updated = this.store.rotateChannelToken(b.id);
      if (updated) {
        rotated.push(updated);
        this.emitEvent('binding:updated', updated);
      }
    }
    if (rotated.length > 0) {
      const audit = this.store.recordAudit({
        eventType: 'bindings_tokens_rotated',
        actor,
        allowed: true,
        reason: `Rotated channel tokens for ${rotated.length} binding(s)`,
        details: { bindingIds: rotated.map((b) => b.id) },
      });
      this.emitEvent('audit:created', audit);
    }
    return rotated;
  }

  /**
   * Rotates every binding's channel token IN-PLACE without unbinding or pausing active channels,
   * invalidating all previous tokens immediately, and queues token-free notices to active Aside sessions.
   */
  async rotateAllChannelTokensAndNotify(
    actor = 'operator',
    notifyAside = true,
  ): Promise<{
    rotated: SessionBinding[];
    notified: Array<{
      bindingId: string;
      name: string;
      delivered: boolean;
      queued: boolean;
      messageId?: string;
      detail: string;
    }>;
  }> {
    const rotated = this.rotateAllChannelTokens(actor);
    const notified: Array<{
      bindingId: string;
      name: string;
      delivered: boolean;
      queued: boolean;
      messageId?: string;
      detail: string;
    }> = [];

    if (!notifyAside) {
      return { rotated, notified };
    }

    for (const b of rotated) {
      if (
        b.status !== 'active' ||
        this.policy.isExpired(b) ||
        b.asideDeliveryMode === 'inbox'
      ) {
        continue;
      }
      const asideEndpoints = getEndpointsForApp(b, 'aside');
      for (const ep of asideEndpoints) {
        const toolName = isSameAppBinding(b)
          ? 'bridge_send_to_peer'
          : 'bridge_send_to_antigravity';
        // Security (Q1 #9): NEVER include the raw channelToken in chat transcripts;
        // Aside resolves its binding by asideSessionId on MCP tool calls.
        const noticeBody = [
          `Channel token for "${b.name}" was rotated in-place (channel stayed active; previous token invalidated).`,
          `Continue calling \`${toolName}\` using asideSessionId="${ep.sessionId}" (no channelToken needed in chat). No reply is needed unless you have pending work.`,
        ].join('\n');
        const msg = this.store.createMessage({
          bindingId: b.id,
          sender: 'system',
          recipient: 'aside',
          kind: 'context_handoff',
          body: noticeBody,
          metadata: {
            asideSessionId: ep.sessionId,
            targetSide: ep.side,
            targetSessionId: ep.sessionId,
            targetApp: 'aside',
            noticeType: 'token_rotated',
          },
          deliveryStatus: 'queued',
          deliveryState: 'queued',
          nextAttemptAt: Date.now(),
          deliveryDetail: 'Queued for Aside delivery.',
        });
        this.emitEvent('message:created', msg);
        notified.push({
          bindingId: b.id,
          name: b.name,
          delivered: false,
          queued: true,
          messageId: msg.id,
          detail: 'Queued for Aside delivery.',
        });
      }
    }

    if (notified.length > 0) {
      void this.deliveryWorker?.tick();
    }

    return { rotated, notified };
  }

  /**
   * Reconnects a paused/revoked/invalid binding with a fresh channel token and queues
   * a token-free reconnect notice for the bound Aside session.
   * For previously invalid bindings, re-checks endpoint liveness first so deleted/still-archived
   * sessions fail with a clear error instead of reviving a dead channel.
   */
  async reconnectBinding(
    id: string,
    actor = 'operator',
    notifyAside = true,
  ): Promise<{
    ok: boolean;
    binding?: SessionBinding;
    handshakeDetail?: string;
    error?: string;
  }> {
    const existing = this.store.getBindingById(id);
    if (!existing) {
      return { ok: false, error: `Binding "${id}" not found.` };
    }
    if (existing.status === 'invalid') {
      const deadReason = await this.checkBindingDeadReason(existing);
      if (deadReason) {
        return {
          ok: false,
          error: `Cannot reconnect "${existing.name}": ${deadReason}.`,
        };
      }
    }
    const updated = this.updateBinding(id, { status: 'active', invalidReason: null }, actor);
    if (!updated) {
      return { ok: false, error: `Binding "${id}" not found.` };
    }
    this.resetAutoHops(updated.id);

    const asideEndpoints = getEndpointsForApp(updated, 'aside');
    if (
      !notifyAside ||
      asideEndpoints.length === 0 ||
      updated.asideDeliveryMode === 'inbox'
    ) {
      return {
        ok: true,
        binding: updated,
        handshakeDetail:
          asideEndpoints.length === 0
            ? 'Reconnected (Antigravity channel — no Aside notice needed).'
            : 'Reconnected (inbox mode — no push sent).',
      };
    }

    const toolName = isSameAppBinding(updated)
      ? 'bridge_send_to_peer'
      : 'bridge_send_to_antigravity';
    // Security (Q1 #9): omit raw channelToken from chat notice; Aside resolves by asideSessionId.
    for (const ep of asideEndpoints) {
      const msg = this.store.createMessage({
        bindingId: updated.id,
        sender: 'system',
        recipient: 'aside',
        kind: 'context_handoff',
        body: `Binding "${updated.name}" has been reconnected with a fresh scoped token. Resume calling \`${toolName}\` with asideSessionId="${ep.sessionId}" (or reply normally here). If no action is pending, no reply is required.`,
        metadata: {
          asideSessionId: ep.sessionId,
          targetSide: ep.side,
          targetSessionId: ep.sessionId,
          targetApp: 'aside',
          noticeType: 'reconnected',
        },
        deliveryStatus: 'queued',
        deliveryState: 'queued',
        nextAttemptAt: Date.now(),
        deliveryDetail: 'Queued reconnect notice for Aside delivery.',
      });
      this.emitEvent('message:created', msg);
    }
    void this.deliveryWorker?.tick();

    return {
      ok: true,
      binding: updated,
      handshakeDetail: 'Queued reconnect notice for Aside delivery.',
    };
  }

  async checkBindingDeadReason(binding: SessionBinding): Promise<string | null> {
    const { classifyAsideSessionLiveness } = await import('../adapters/aside.js');
    const asideEndpoints = getEndpointsForApp(binding, 'aside');
    if (asideEndpoints.length > 0 && this.aside.getBinaryPath()) {
      const asideList = await this.aside.listSessions({ limit: 200 });
      for (const ep of asideEndpoints) {
        const inspected = await this.aside.inspectSession(ep.sessionId);
        const live = classifyAsideSessionLiveness(inspected, ep.sessionId, asideList);
        if (live.state === 'archived' || live.state === 'deleted') {
          return live.reason ?? `Aside session ${live.state}`;
        }
      }
    }
    const agyEndpoints = getEndpointsForApp(binding, 'antigravity');
    if (agyEndpoints.length > 0) {
      const activeIds = await this.antigravity.listActiveConversationIds(200);
      for (const ep of agyEndpoints) {
        const live = await this.antigravity.checkConversationLiveness(
          ep.sessionId,
          activeIds,
        );
        if (live.state === 'archived' || live.state === 'deleted') {
          return live.reason ?? `Antigravity conversation ${live.state}`;
        }
      }
    }
    return null;
  }

  deleteBinding(id: string, actor = 'operator'): boolean {
    const existing = this.store.getBindingById(id);
    if (!existing) return false;
    const ok = this.store.deleteBinding(id);
    if (ok) {
      const audit = this.store.recordAudit({
        eventType: 'binding_deleted',
        actor,
        bindingId: id,
        allowed: true,
        reason: `Deleted binding "${existing.name}"`,
      });
      this.emitEvent('binding:deleted', { id });
      this.emitEvent('audit:created', audit);
    }
    return ok;
  }

  // ---------- Antigravity -> Peer (Aside or Antigravity) ----------

  async sendFromAntigravity(opts: {
    conversationId?: string;
    bindingRef?: string;
    body: string;
    summary?: string;
    messageType?: string;
    kind?: MessageKind;
    attachments?: AttachmentRef[];
    deliveryOverride?:
      | 'push_resume'
      | 'push_queue'
      | 'push_steer'
      | 'hybrid'
      | 'push'
      | 'inbox';
    waitSeconds?: number;
  }): Promise<SendResult> {
    const decision = this.policy.authorizeAntigravity(
      opts.conversationId,
      opts.bindingRef,
      'send',
    );
    if (!decision.allowed || !decision.binding || !decision.caller || !decision.peer) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return {
        ok: false,
        error: decision.reason,
        policyCode: decision.code,
      };
    }

    const binding = decision.binding;
    const caller = decision.caller;
    const peer = decision.peer;
    // G16: NEVER reset auto-hops on agent sends; enforce deliberate hourly send limit (hold, never drop).
    const hourly = this.consumeDeliberateHourlySlot(binding.id);

    const attachments = opts.attachments ?? [];
    const peerIsAside = peer.app === 'aside';
    const mode =
      opts.deliveryOverride ??
      (peerIsAside ? binding.asideDeliveryMode : binding.agyDeliveryMode);
    const isInbox = mode === 'inbox';
    const hasDoneMarker = hasTrailingBridgeDoneMarker(opts.body);
    const hopStatus = this.getAutoHopStatus(binding.id);

    if (!hourly.allowed) {
      const heldMsg = this.store.createMessage({
        bindingId: binding.id,
        sender: 'antigravity',
        recipient: peer.app,
        kind: opts.kind ?? 'message',
        body: opts.body,
        attachments,
        metadata: {
          antigravityConversationId: caller.sessionId,
          ...(peerIsAside ? { asideSessionId: peer.sessionId } : {}),
          senderSide: caller.side,
          senderSessionId: caller.sessionId,
          targetSide: peer.side,
          targetSessionId: peer.sessionId,
          targetApp: peer.app,
          requestedMode: mode,
          heldReason: 'hourly_limit',
          stopped: hasDoneMarker,
          ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
          ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
        },
        deliveryStatus: 'queued',
        deliveryState: null,
        nextAttemptAt: null,
        deliveryDetail: `Held: hourly send limit (${hourly.max}/hr) reached. Click Continue to release.`,
      });
      this.emitEvent('message:created', heldMsg);
      const audit = this.store.recordAudit({
        eventType: 'delivery_held',
        actor: 'antigravity',
        sessionId: caller.sessionId,
        bindingId: binding.id,
        allowed: false,
        reason: `Held message ${heldMsg.id}: deliberate hourly limit (${hourly.max}/hr) reached`,
        details: { messageId: heldMsg.id, heldReason: 'hourly_limit' },
      });
      this.emitEvent('audit:created', audit);
      return {
        ok: true,
        held: true,
        heldReason: 'hourly_limit',
        binding,
        message: heldMsg,
      };
    }

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: 'antigravity',
      recipient: peer.app,
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: {
        antigravityConversationId: caller.sessionId,
        ...(peerIsAside ? { asideSessionId: peer.sessionId } : {}),
        senderSide: caller.side,
        senderSessionId: caller.sessionId,
        targetSide: peer.side,
        targetSessionId: peer.sessionId,
        targetApp: peer.app,
        requestedMode: mode,
        autoTurnsLeft: Math.max(0, hopStatus.max - hopStatus.used),
        ...(hasDoneMarker ? { stopped: true } : {}),
        ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
        ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
      },
      deliveryStatus: 'queued',
      deliveryState: isInbox ? null : 'queued',
      nextAttemptAt: isInbox ? null : Date.now(),
      deliveryDetail: isInbox
        ? `Queued in ${appDisplayName(peer.app)} inbox.`
        : this.deliveryWorker
          ? `Queued for ${appDisplayName(peer.app)} delivery.`
          : 'Queued for delivery — the Bridge relay will deliver it once running.',
    });
    this.emitEvent('message:created', msg);

    if (!isInbox) {
      void this.deliveryWorker?.tick();
    }

    return {
      ok: true,
      binding,
      message: msg,
    };
  }

  // ---------- Aside -> Peer (Antigravity or Aside) ----------

  async sendFromAside(opts: {
    asideSessionId?: string;
    channelToken?: string;
    bindingRef?: string;
    body: string;
    summary?: string;
    messageType?: string;
    kind?: MessageKind;
    attachments?: AttachmentRef[];
    origin?: 'agent' | 'watcher_auto';
    deliveryOverride?:
      | 'hybrid'
      | 'push'
      | 'push_resume'
      | 'push_queue'
      | 'push_steer'
      | 'inbox';
  }): Promise<SendResult> {
    const decision = this.policy.authorizeAside(
      {
        asideSessionId: opts.asideSessionId,
        channelToken: opts.channelToken,
      },
      opts.bindingRef,
      'send',
    );
    if (!decision.allowed || !decision.binding || !decision.caller || !decision.peer) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return {
        ok: false,
        error: decision.reason,
        policyCode: decision.code,
      };
    }

    const binding = decision.binding;
    const caller = decision.caller;
    const peer = decision.peer;
    const isAutoRelay = opts.origin === 'watcher_auto';

    const attachments = opts.attachments ?? [];
    const peerIsAgy = peer.app === 'antigravity';
    const mode =
      opts.deliveryOverride ??
      (peerIsAgy ? binding.agyDeliveryMode : binding.asideDeliveryMode);
    const isInbox = mode === 'inbox';
    const hasDoneMarker = hasTrailingBridgeDoneMarker(opts.body);

    // G16: Automatic relays enforce the strict 6-hop cap without resetting;
    // deliberate MCP sends enforce the separate hourly limit. Both HOLD (never drop).
    let heldReason: 'auto_hop_cap' | 'hourly_limit' | null = null;
    let heldDetail = '';
    let autoTurnsLeft = Math.max(
      0,
      this.getAutoHopStatus(binding.id).max - this.getAutoHopStatus(binding.id).used,
    );
    const stopped = hasDoneMarker;

    if (isAutoRelay) {
      const hop = this.consumeAutoHop(binding.id);
      autoTurnsLeft = hop.remaining;
      if (!hop.allowed) {
        heldReason = 'auto_hop_cap';
        heldDetail = `Held: automatic relay limit (${MAX_AUTO_HOPS_PER_BURST}) reached. Click Continue to resume.`;
      }
    } else {
      const hourly = this.consumeDeliberateHourlySlot(binding.id);
      if (!hourly.allowed) {
        heldReason = 'hourly_limit';
        heldDetail = `Held: hourly send limit (${hourly.max}/hr) reached. Click Continue to release.`;
      }
    }

    if (heldReason) {
      const heldMsg = this.store.createMessage({
        bindingId: binding.id,
        sender: 'aside',
        recipient: peer.app,
        kind: opts.kind ?? 'message',
        body: opts.body,
        attachments,
        metadata: {
          asideSessionId: caller.sessionId,
          ...(peerIsAgy ? { antigravityConversationId: peer.sessionId } : {}),
          senderSide: caller.side,
          senderSessionId: caller.sessionId,
          targetSide: peer.side,
          targetSessionId: peer.sessionId,
          targetApp: peer.app,
          requestedMode: mode,
          heldReason,
          autoTurnsLeft,
          stopped: hasDoneMarker,
          ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
          ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
        },
        deliveryStatus: 'queued',
        deliveryState: null,
        nextAttemptAt: null,
        deliveryDetail: heldDetail,
      });
      this.emitEvent('message:created', heldMsg);
      const audit = this.store.recordAudit({
        eventType: 'delivery_held',
        actor: isAutoRelay ? 'watcher_auto' : 'aside',
        sessionId: caller.sessionId,
        bindingId: binding.id,
        allowed: false,
        reason: `Held message ${heldMsg.id}: ${heldDetail}`,
        details: { messageId: heldMsg.id, heldReason },
      });
      this.emitEvent('audit:created', audit);
      return {
        ok: true,
        held: true,
        heldReason,
        binding,
        message: heldMsg,
      };
    }

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: 'aside',
      recipient: peer.app,
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: {
        asideSessionId: caller.sessionId,
        ...(peerIsAgy ? { antigravityConversationId: peer.sessionId } : {}),
        senderSide: caller.side,
        senderSessionId: caller.sessionId,
        targetSide: peer.side,
        targetSessionId: peer.sessionId,
        targetApp: peer.app,
        requestedMode: mode,
        autoTurnsLeft,
        stopped,
        ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
        ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
      },
      deliveryStatus: 'queued',
      deliveryState: isInbox ? null : 'queued',
      nextAttemptAt: isInbox ? null : Date.now(),
      deliveryDetail: isInbox
        ? peerIsAgy
          ? 'Queued in Antigravity inbox (will auto-inject on next turn or MCP pull).'
          : 'Queued in Aside MCP inbox.'
        : this.deliveryWorker
          ? `Queued for ${appDisplayName(peer.app)} delivery.`
          : 'Queued for delivery — the Bridge relay will deliver it once running.',
    });
    this.emitEvent('message:created', msg);

    if (!isInbox) {
      void this.deliveryWorker?.tick();
    }

    return { ok: true, binding, message: msg };
  }

  // ---------- Operator / Mobile Direct Relay ----------

  async sendFromOperator(opts: {
    bindingRef: string;
    sender: 'operator' | 'mobile';
    recipient: MessageRecipient;
    targetSide?: BindingSide;
    body: string;
    kind?: MessageKind;
    attachments?: AttachmentRef[];
    push?: boolean;
  }): Promise<SendResult> {
    const binding = this.store.getBindingByIdOrName(opts.bindingRef);
    if (!binding) {
      return { ok: false, error: `Binding "${opts.bindingRef}" not found.` };
    }
    if (this.policy.isExpired(binding)) {
      if (binding.status === 'active') {
        this.store.updateBinding(binding.id, { status: 'paused' });
      }
      return {
        ok: false,
        policyCode: 'BINDING_EXPIRED',
        error: `Binding "${binding.name}" expired at ${binding.expiresAt}. Re-bind with a new TTL or explicit permanent option before sending.`,
      };
    }
    if (binding.status !== 'active') {
      return {
        ok: false,
        error: `Binding "${binding.name}" is ${binding.status}. Activate it before sending.`,
      };
    }

    // Human/operator message starts a fresh back-and-forth burst budget
    this.resetAutoHops(binding.id);

    const attachments = opts.attachments ?? [];
    const shouldPush = opts.push !== false;

    let effectiveRecipient: MessageRecipient = opts.recipient;
    let targetSides: BindingSide[];
    if (opts.targetSide) {
      const ep = getEndpoint(binding, opts.targetSide);
      effectiveRecipient = ep.app;
      targetSides = [opts.targetSide];
    } else if (opts.recipient === 'both') {
      targetSides = ['left', 'right'];
    } else {
      targetSides = resolveMessageTargetSides(binding, {
        recipient: opts.recipient,
        metadata: {},
      });
      if (targetSides.length === 0) {
        return {
          ok: false,
          error: `Channel "${binding.name}" does not have a ${opts.recipient} endpoint.`,
        };
      }
    }

    const pushSides = shouldPush
      ? targetSides.filter((s) => isSidePushEnabled(binding, s))
      : [];
    const needsWorker = pushSides.length > 0;

    const meta: Record<string, unknown> = { push: shouldPush };
    if (targetSides.length === 1) {
      const ep = getEndpoint(binding, targetSides[0]);
      meta.targetSide = ep.side;
      meta.targetSessionId = ep.sessionId;
      meta.targetApp = ep.app;
    } else if (effectiveRecipient === 'both') {
      if (!pushSides.includes('left')) meta.leftDeliveryDone = true;
      if (!pushSides.includes('right')) meta.rightDeliveryDone = true;
      if (!isSameAppBinding(binding)) {
        if (!pushSides.includes('left')) meta.agyDeliveryDone = true;
        if (!pushSides.includes('right')) meta.asideDeliveryDone = true;
      }
    }

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: opts.sender,
      recipient: effectiveRecipient,
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: meta,
      deliveryStatus: 'queued',
      deliveryState: needsWorker ? 'queued' : null,
      nextAttemptAt: needsWorker ? Date.now() : null,
      deliveryDetail: needsWorker
        ? 'Queued for delivery.'
        : 'Queued in session inbox.',
    });
    this.emitEvent('message:created', msg);

    if (needsWorker) {
      void this.deliveryWorker?.tick();
    }

    return { ok: true, binding, message: msg };
  }

  /**
   * Executes an in-bridge operator/mobile command (slash command or structured action)
   * on a specific bound channel: /aside, /agy, /both, /steer, /queue, /inspect,
   * /stop, /pause, /resume, /reset-hops, /verify.
   */
  async executeBridgeCommand(opts: {
    bindingRef: string;
    rawCommand?: string;
    action?:
      | 'send_aside'
      | 'send_agy'
      | 'send_left'
      | 'send_right'
      | 'send_both'
      | 'steer'
      | 'queue'
      | 'inspect'
      | 'stop_aside'
      | 'pause'
      | 'resume'
      | 'reset_hops'
      | 'continue'
      | 'verify';
    arg?: string;
    actor?: string;
    isAdmin?: boolean;
  }): Promise<{
    ok: boolean;
    forbidden?: boolean;
    action: string;
    summary: string;
    data?: Record<string, unknown>;
    error?: string;
  }> {
    const binding = this.store.getBindingByIdOrName(opts.bindingRef);
    if (!binding) {
      return {
        ok: false,
        action: opts.action ?? 'unknown',
        summary: '',
        error: `Binding "${opts.bindingRef}" not found.`,
      };
    }

    const actor = opts.actor ?? 'operator';
    const sender: 'mobile' | 'operator' = actor.startsWith('mobile:')
      ? 'mobile'
      : 'operator';

    let action = opts.action;
    let arg = (opts.arg ?? '').trim();

    if (!action && opts.rawCommand?.trim()) {
      const trimmed = opts.rawCommand.trim();
      if (trimmed.startsWith('/')) {
        const match = trimmed.match(/^\/([a-z0-9_-]+)(?:\s+([\s\S]*))?$/i);
        const cmd = (match?.[1] ?? '').toLowerCase();
        arg = (match?.[2] ?? '').trim();
        switch (cmd) {
          case 'aside':
          case 'to-aside':
            action = 'send_aside';
            break;
          case 'agy':
          case 'antigravity':
          case 'to-agy':
            action = 'send_agy';
            break;
          case 'left':
          case 'a':
            action = 'send_left';
            break;
          case 'right':
          case 'b':
            action = 'send_right';
            break;
          case 'both':
          case 'broadcast':
            action = 'send_both';
            break;
          case 'steer':
            action = 'steer';
            break;
          case 'queue':
            action = 'queue';
            break;
          case 'inspect':
          case 'status':
          case 'sync':
            action = 'inspect';
            break;
          case 'stop':
          case 'stop-aside':
            action = 'stop_aside';
            break;
          case 'pause':
            action = 'pause';
            break;
          case 'resume':
          case 'reconnect':
            action = 'resume';
            break;
          case 'reset-hops':
          case 'reset':
            action = 'reset_hops';
            break;
          case 'continue':
            action = 'continue';
            break;
          case 'verify':
            action = 'verify';
            break;
          default:
            return {
              ok: false,
              action: cmd,
              summary: '',
              error: `Unknown command "/${cmd}". Available: /aside, /agy, /both, /steer, /queue, /inspect, /stop, /pause, /resume, /reset-hops, /verify.`,
            };
        }
      } else {
        action = 'send_both';
        arg = trimmed;
      }
    }

    if (!action) {
      return {
        ok: false,
        action: 'none',
        summary: '',
        error: 'Command action or slash command is required.',
      };
    }

    // G20: Paired phones (non-admin) may only send messages, inspect, pause, or trigger verification
    const adminOnlyActions = new Set([
      'resume',
      'continue',
      'reset_hops',
      'stop_aside',
      'steer',
      'queue',
    ]);
    if (opts.isAdmin === false && adminOnlyActions.has(action)) {
      return {
        ok: false,
        forbidden: true,
        action,
        summary: '',
        error: 'Admin access required for this command.',
      };
    }

    if (action === 'pause') {
      const updated = this.updateBinding(binding.id, { status: 'paused' }, actor);
      return {
        ok: true,
        action,
        summary: `Paused binding "${binding.name}".`,
        data: { binding: updated },
      };
    }

    if (action === 'resume') {
      const updated = this.updateBinding(binding.id, { status: 'active' }, actor);
      return {
        ok: true,
        action,
        summary: `Activated binding "${binding.name}".`,
        data: { binding: updated },
      };
    }

    if (action === 'continue') {
      const parsedLimit = arg && /^\d+$/.test(arg) ? Number(arg) : undefined;
      const res = this.continueHeldMessages(binding.id, {
        raiseHourlyLimitTo: parsedLimit,
        actor,
      });
      return {
        ok: res.ok,
        action,
        summary: res.ok
          ? `Released ${res.releasedCount} held message(s) and reset limits (${res.hourlyLimit}/hr).`
          : res.error ?? 'Failed to continue.',
        error: res.error,
        data: {
          releasedCount: res.releasedCount,
          hourlyLimit: res.hourlyLimit,
          hops: this.getAutoHopStatus(binding.id),
        },
      };
    }

    if (action === 'reset_hops') {
      this.resetAutoHops(binding.id);
      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender: 'system',
        recipient: 'both',
        kind: 'context_handoff',
        body: `Reset automatic back-and-forth hop budget (${MAX_AUTO_HOPS_PER_BURST} hops available).`,
        deliveryStatus: 'read',
        deliveryDetail: `Executed by ${actor}.`,
      });
      this.emitEvent('message:created', msg);
      return {
        ok: true,
        action,
        summary: `Reset hop counter for "${binding.name}" (0/${MAX_AUTO_HOPS_PER_BURST}).`,
        data: { hops: this.getAutoHopStatus(binding.id) },
      };
    }

    if (action === 'inspect') {
      const inspectEndpoint = async (side: BindingSide) => {
        const ep = getEndpoint(binding, side);
        if (ep.app === 'antigravity') {
          const conv = await this.antigravity.getConversation(ep.sessionId);
          return {
            side,
            app: 'antigravity' as const,
            sessionId: ep.sessionId,
            title: conv?.title || ep.title || ep.sessionId.slice(0, 8),
            state: conv ? conv.runState : 'unavailable',
            summary: conv?.summary || ep.sessionId,
            conversation: conv,
          };
        }
        const inspected = await this.aside.inspectSession(ep.sessionId);
        return {
          side,
          app: 'aside' as const,
          sessionId: ep.sessionId,
          title: inspected.ok
            ? String(inspected.session?.title || ep.title || ep.sessionId)
            : ep.title || ep.sessionId,
          state: inspected.ok
            ? String(inspected.session?.status || 'unknown')
            : 'unavailable',
          summary: inspected.ok
            ? inspected.answer ?? ep.sessionId
            : inspected.error ?? 'unavailable',
          aside: inspected.ok
            ? {
                session: inspected.session,
                latestAnswer: inspected.answer ?? null,
              }
            : { error: inspected.error },
        };
      };

      const [leftInfo, rightInfo] = await Promise.all([
        inspectEndpoint('left'),
        inspectEndpoint('right'),
      ]);
      const summary = [
        `${appDisplayName(leftInfo.app)}: ${leftInfo.title} [${leftInfo.state}]`,
        `${appDisplayName(rightInfo.app)}: ${rightInfo.title} [${rightInfo.state}]`,
      ].join(' | ');
      return {
        ok: true,
        action,
        summary,
        data: {
          left: leftInfo,
          right: rightInfo,
          antigravity:
            leftInfo.app === 'antigravity'
              ? leftInfo.conversation
              : rightInfo.app === 'antigravity'
                ? rightInfo.conversation
                : null,
          aside:
            rightInfo.app === 'aside'
              ? rightInfo.aside
              : leftInfo.app === 'aside'
                ? leftInfo.aside
                : null,
          hops: this.getAutoHopStatus(binding.id),
        },
      };
    }

    if (action === 'stop_aside') {
      const asideEps = getEndpointsForApp(binding, 'aside');
      if (asideEps.length === 0) {
        return {
          ok: false,
          action,
          summary: '',
          error: `Channel "${binding.name}" has no Aside session to stop.`,
        };
      }
      const results = await Promise.all(
        asideEps.map((ep) => this.aside.stopSession(ep.sessionId)),
      );
      const allOk = results.every((r) => r.ok);
      const detail = results
        .map((r, idx) =>
          asideEps.length > 1
            ? `${formatEndpointLabel(asideEps[idx])}: ${r.detail}`
            : r.detail,
        )
        .join(' | ');
      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender,
        recipient: 'aside',
        kind: 'context_handoff',
        body: `[Command /stop] ${detail}`,
        deliveryStatus: allOk ? 'delivered_push' : 'failed',
        deliveryDetail: detail,
      });
      this.emitEvent('message:created', msg);
      return {
        ok: allOk,
        action,
        summary: detail,
        error: allOk ? undefined : detail,
        data: { message: msg },
      };
    }

    if (action === 'steer' || action === 'queue') {
      const asideEps = getEndpointsForApp(binding, 'aside');
      if (asideEps.length === 0) {
        return {
          ok: false,
          action,
          summary: '',
          error: `/${action} requires an Aside endpoint on channel "${binding.name}".`,
        };
      }
      if (!arg) {
        return {
          ok: false,
          action,
          summary: '',
          error: `Provide instructions after /${action}, e.g. "/${action} focus on .dev domains only".`,
        };
      }
      if (this.policy.isExpired(binding)) {
        if (binding.status === 'active') {
          this.store.updateBinding(binding.id, { status: 'paused' });
        }
        return {
          ok: false,
          action,
          summary: '',
          error: `Binding "${binding.name}" expired at ${binding.expiresAt}. Re-bind with a new TTL or explicit permanent option first.`,
        };
      }
      if (binding.status !== 'active') {
        return {
          ok: false,
          action,
          summary: '',
          error: `Binding "${binding.name}" is ${binding.status}. Run /resume first.`,
        };
      }
      this.resetAutoHops(binding.id);
      const mode = action === 'steer' ? 'push_steer' : 'push_queue';
      const targetEp = asideEps[asideEps.length - 1];
      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender,
        recipient: 'aside',
        kind: 'message',
        body: `[/${action}] ${arg}`,
        metadata: {
          asideSessionId: targetEp.sessionId,
          targetSide: targetEp.side,
          targetSessionId: targetEp.sessionId,
          targetApp: 'aside',
          requestedMode: mode,
          autoTurnsLeft: MAX_AUTO_HOPS_PER_BURST,
        },
        deliveryStatus: 'queued',
        deliveryState: 'queued',
        nextAttemptAt: Date.now(),
        deliveryDetail: `Queued for Aside delivery (/${action}).`,
      });
      this.emitEvent('message:created', msg);
      void this.deliveryWorker?.tick();
      return {
        ok: true,
        action,
        summary: `Queued for Aside delivery (/${action}).`,
        data: { message: msg },
      };
    }

    if (action === 'verify') {
      const parts = arg.split(/\s+/).filter(Boolean);
      const providerAlias = (parts[0] ?? 'custom').toLowerCase();
      const map: Record<string, CreateHandoffInput['category']> = {
        github: 'github_mobile',
        github_mobile: 'github_mobile',
        google: 'google_prompt',
        google_prompt: 'google_prompt',
        apple: 'apple_verify',
        apple_verify: 'apple_verify',
        gauth: 'google_authenticator',
        authenticator: 'google_authenticator',
        google_authenticator: 'google_authenticator',
        facebook: 'facebook_verify',
        fb: 'facebook_verify',
        instagram: 'instagram_verify',
        ig: 'instagram_verify',
        '2fa': '2fa_code',
      };
      const category = map[providerAlias] ?? 'custom';
      const maybeChallenge = parts[1] && /^\d{2,6}$/.test(parts[1]) ? parts[1] : null;
      const noteRest = maybeChallenge ? parts.slice(2).join(' ') : parts.slice(1).join(' ');
      const handoff = this.createVerificationHandoff({
        bindingId: binding.id,
        requester: 'operator',
        requesterSessionId: actor,
        category,
        title: noteRest || `Verification (${category}) on ${binding.name}`,
        challengeCode: maybeChallenge,
        autoResumeTarget: 'both',
      });
      return {
        ok: true,
        action,
        summary: `Triggered ${category} verification card (${handoff.id}).`,
        data: { handoff },
      };
    }

    if (
      action === 'send_aside' ||
      action === 'send_agy' ||
      action === 'send_left' ||
      action === 'send_right' ||
      action === 'send_both'
    ) {
      if (!arg) {
        return {
          ok: false,
          action,
          summary: '',
          error: 'Message text is required.',
        };
      }
      const targetSide: BindingSide | undefined =
        action === 'send_left'
          ? 'left'
          : action === 'send_right'
            ? 'right'
            : undefined;
      const recipient: MessageRecipient = targetSide
        ? getEndpoint(binding, targetSide).app
        : action === 'send_aside'
          ? 'aside'
          : action === 'send_agy'
            ? 'antigravity'
            : 'both';
      const sent = await this.sendFromOperator({
        bindingRef: binding.id,
        sender,
        recipient,
        targetSide,
        body: arg,
      });
      return {
        ok: sent.ok,
        action,
        summary: sent.ok
          ? sent.message?.deliveryDetail ?? 'Sent.'
          : sent.error ?? 'Failed to send.',
        error: sent.error,
        data: {
          message: sent.message,
          replyMessage: sent.replyMessage,
        },
      };
    }

    return {
      ok: false,
      action,
      summary: '',
      error: `Unsupported action "${action}".`,
    };
  }

  // ---------- Receive / Inspect ----------

  receiveForAntigravity(opts: {
    conversationId?: string;
    bindingRef?: string;
    unreadOnly?: boolean;
    markRead?: boolean;
    limit?: number;
  }): {
    ok: boolean;
    error?: string;
    binding?: SessionBinding;
    messages?: BridgeMessage[];
  } {
    const decision = this.policy.authorizeAntigravity(
      opts.conversationId,
      opts.bindingRef,
      'receive',
    );
    if (!decision.allowed || !decision.binding || !decision.callerSide || !decision.caller) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    const messages = this.store.listMessagesForSession({
      binding: decision.binding,
      side: decision.callerSide,
      unreadOnly: opts.unreadOnly ?? true,
      limit: opts.limit ?? 30,
    });
    if (opts.markRead !== false && messages.length > 0) {
      this.store.markMessagesReadForSession(
        messages,
        decision.binding,
        decision.caller.sessionId,
      );
      const sensitiveIds = messages
        .filter((m) => m.kind === 'verification_response' && m.metadata.redacted === true)
        .map((m) => m.id);
      if (sensitiveIds.length > 0) {
        this.store.scrubSensitiveMessageBodies(sensitiveIds);
      }
    }
    return { ok: true, binding: decision.binding, messages };
  }

  receiveForAside(opts: {
    asideSessionId?: string;
    channelToken?: string;
    bindingRef?: string;
    unreadOnly?: boolean;
    markRead?: boolean;
    limit?: number;
  }): {
    ok: boolean;
    error?: string;
    binding?: SessionBinding;
    messages?: BridgeMessage[];
  } {
    const decision = this.policy.authorizeAside(
      {
        asideSessionId: opts.asideSessionId,
        channelToken: opts.channelToken,
      },
      opts.bindingRef,
      'receive',
    );
    if (!decision.allowed || !decision.binding || !decision.callerSide || !decision.caller) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    const messages = this.store.listMessagesForSession({
      binding: decision.binding,
      side: decision.callerSide,
      unreadOnly: opts.unreadOnly ?? true,
      limit: opts.limit ?? 30,
    });
    if (opts.markRead !== false && messages.length > 0) {
      this.store.markMessagesReadForSession(
        messages,
        decision.binding,
        decision.caller.sessionId,
      );
      const sensitiveIds = messages
        .filter((m) => m.kind === 'verification_response' && m.metadata.redacted === true)
        .map((m) => m.id);
      if (sensitiveIds.length > 0) {
        this.store.scrubSensitiveMessageBodies(sensitiveIds);
      }
    }
    return { ok: true, binding: decision.binding, messages };
  }

  async inspectBoundAsideSession(opts: {
    conversationId?: string;
    bindingRef?: string;
  }): Promise<{
    ok: boolean;
    error?: string;
    binding?: SessionBinding;
    peerApp?: 'antigravity' | 'aside';
    asideSession?: Record<string, unknown>;
    antigravityConversation?: unknown;
    latestAnswer?: string;
  }> {
    const decision = this.policy.authorizeAntigravity(
      opts.conversationId,
      opts.bindingRef,
      'inspect',
    );
    if (!decision.allowed || !decision.binding || !decision.peer) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    if (decision.peer.app === 'antigravity') {
      const conv = await this.antigravity.getConversation(decision.peer.sessionId);
      return {
        ok: true,
        binding: decision.binding,
        peerApp: 'antigravity',
        antigravityConversation: conv,
      };
    }
    const inspected = await this.aside.inspectSession(decision.peer.sessionId);
    if (!inspected.ok) {
      return {
        ok: false,
        binding: decision.binding,
        peerApp: 'aside',
        error: inspected.error,
      };
    }
    return {
      ok: true,
      binding: decision.binding,
      peerApp: 'aside',
      asideSession: inspected.session,
      latestAnswer: inspected.answer,
    };
  }

  // ---------- Human-in-the-Loop Mobile Verification Handoffs ----------

  createVerificationHandoff(input: CreateHandoffInput): VerificationHandoff {
    const handoff = this.store.createHandoff(input);
    if (handoff.bindingId) {
      const msgLines = [
        `[Human Verification Requested: ${handoff.title}]`,
        `Provider: ${handoff.category} (${handoff.targetApp})`,
        handoff.accountHint ? `Account: ${handoff.accountHint}` : null,
        handoff.challengeCode ? `On-screen verification number: ${handoff.challengeCode}` : null,
        `Instructions: ${handoff.instructions}`,
      ].filter(Boolean);
      const msg = this.store.createMessage({
        bindingId: handoff.bindingId,
        sender: handoff.requester === 'operator' ? 'operator' : handoff.requester,
        recipient: 'operator',
        kind: 'verification_request',
        body: msgLines.join('\n'),
        metadata: {
          handoffId: handoff.id,
          category: handoff.category,
          challengeCode: handoff.challengeCode,
          accountHint: handoff.accountHint,
        },
        deliveryStatus: 'queued',
        deliveryState: null,
        nextAttemptAt: null,
        deliveryDetail: 'Sent to Mobile Companion & Desktop Action Center.',
      });
      this.emitEvent('message:created', msg);
    }
    const audit = this.store.recordAudit({
      eventType: 'handoff_created',
      actor: handoff.requester,
      sessionId: handoff.requesterSessionId,
      bindingId: handoff.bindingId,
      allowed: true,
      reason: `Verification handoff created: ${handoff.title} (${handoff.category})`,
      details: {
        handoffId: handoff.id,
        targetApp: handoff.targetApp,
        accountHint: handoff.accountHint,
      },
    });
    this.emitEvent('handoff:created', handoff);
    this.emitEvent('audit:created', audit);
    return handoff;
  }

  async resolveVerificationHandoff(
    handoffId: string,
    resolution: {
      status: 'approved' | 'completed' | 'rejected';
      responseNote?: string | null;
      resolvedBy?: string;
    },
  ): Promise<{
    ok: boolean;
    handoff?: VerificationHandoff;
    deliveryNotes?: string[];
    error?: string;
  }> {
    const existing = this.store.getHandoffById(handoffId);
    if (!existing) {
      return { ok: false, error: `Handoff "${handoffId}" not found.` };
    }
    if (existing.status !== 'pending') {
      return {
        ok: false,
        handoff: existing,
        error: `Handoff "${handoffId}" is already ${existing.status}.`,
      };
    }

    const rawNote = resolution.responseNote?.trim() || null;
    const storedNote =
      existing.redactResponse && rawNote ? '[REDACTED_AFTER_DELIVERY]' : rawNote;

    if (existing.redactResponse && rawNote) {
      // Allow one-time retrieval via bridge_check_handoff for up to 5 minutes
      this.ephemeralHandoffPayloads.set(handoffId, {
        value: rawNote,
        expiresAt: Date.now() + 5 * 60_000,
      });
    }

    // Keep raw note ONLY for immediate delivery to the waiting session;
    // store redacted placeholder in persistent DB/UI when redactResponse is true.
    const resolved = this.store.resolveHandoff(handoffId, {
      status: resolution.status,
      responseNote: storedNote,
      resolvedBy: resolution.resolvedBy,
    })!;
    this.emitEvent('handoff:resolved', resolved);

    const buildSummary = (noteValue: string | null) =>
      [
        `[Human Verification ${resolved.status.toUpperCase()}: ${resolved.title}]`,
        `Provider: ${resolved.category} (${resolved.targetApp})`,
        `Handoff ID: ${resolved.id}`,
        `Resolved by: ${resolved.resolvedBy ?? 'mobile'}`,
        noteValue ? `Verification code / user note: ${noteValue}` : null,
        resolved.status === 'rejected'
          ? 'The user canceled or rejected this verification step. Stop and ask how to proceed.'
          : 'The user confirmed the verification step on their device. You may now resume.',
      ]
        .filter(Boolean)
        .join('\n');

    const pushSummaryText = buildSummary(rawNote);
    // Stored channel message keeps rawNote ONLY if waiting on inbox pull (unread) or non-sensitive;
    // once pushed live, redact sensitive codes from persistent chat history too.
    const deliveryNotes: string[] = [];
    const binding = resolved.bindingId
      ? this.store.getBindingById(resolved.bindingId)
      : null;

    if (binding) {
      const endpoints = getEndpoints(binding);
      const targetEndpoints =
        resolved.autoResumeTarget === 'both'
          ? endpoints
          : resolved.autoResumeTarget === 'none'
            ? []
            : endpoints.filter(
                (ep) =>
                  ep.app === resolved.requester &&
                  (!resolved.requesterSessionId ||
                    ep.sessionId === resolved.requesterSessionId),
              );
      const finalTargets =
        targetEndpoints.length > 0
          ? targetEndpoints
          : resolved.autoResumeTarget === 'requester'
            ? endpoints.filter((ep) => ep.app === (resolved.requester === 'aside' ? 'aside' : 'antigravity')).slice(0, 1)
            : [];

      const recipient: MessageRecipient =
        resolved.autoResumeTarget === 'both'
          ? 'both'
          : finalTargets[0]?.app ??
            (resolved.requester === 'aside' ? 'aside' : 'antigravity');

      let pushed = false;
      for (const ep of finalTargets) {
        if (ep.app === 'aside' && binding.asideDeliveryMode !== 'inbox') {
          const push = await this.aside.pushToSession(
            ep.sessionId,
            pushSummaryText,
            binding.asideDeliveryMode,
            { waitSeconds: 15 },
          );
          if (push.delivered) pushed = true;
          deliveryNotes.push(`${formatEndpointLabel(ep)}: ${push.detail}`);
        } else if (
          ep.app === 'antigravity' &&
          binding.agyDeliveryMode !== 'inbox'
        ) {
          const push = await this.antigravity.pushMessage(
            ep.sessionId,
            pushSummaryText,
          );
          if (push.delivered) pushed = true;
          deliveryNotes.push(`${formatEndpointLabel(ep)}: ${push.detail}`);
        }
      }

      const persistedBody =
        pushed && existing.redactResponse
          ? buildSummary(rawNote ? '[REDACTED_AFTER_PUSH_DELIVERY]' : null)
          : pushSummaryText;

      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender: 'mobile',
        recipient,
        kind: 'verification_response',
        body: persistedBody,
        metadata: {
          handoffId: resolved.id,
          category: resolved.category,
          status: resolved.status,
          redacted: existing.redactResponse,
          ...(finalTargets.length === 1
            ? {
                targetSide: finalTargets[0].side,
                targetSessionId: finalTargets[0].sessionId,
                targetApp: finalTargets[0].app,
              }
            : {}),
        },
        deliveryStatus: pushed ? 'delivered_push' : 'queued',
        deliveryState: pushed ? 'delivered' : null,
        nextAttemptAt: null,
        deliveryDetail:
          deliveryNotes.join(' | ') || 'Queued in session inbox.',
      });
      this.emitEvent('message:created', msg);
    } else if (resolved.autoResumeTarget !== 'none') {
      if (resolved.requester === 'aside' && resolved.requesterSessionId) {
        const push = await this.aside.pushToSession(
          resolved.requesterSessionId,
          pushSummaryText,
          'push_resume',
          { waitSeconds: 15 },
        );
        deliveryNotes.push(`Aside: ${push.detail}`);
      } else if (
        resolved.requester === 'antigravity' &&
        resolved.requesterSessionId
      ) {
        const push = await this.antigravity.pushMessage(
          resolved.requesterSessionId,
          pushSummaryText,
        );
        deliveryNotes.push(`Antigravity: ${push.detail}`);
      }
    }

    const audit = this.store.recordAudit({
      eventType: 'handoff_resolved',
      actor: resolved.resolvedBy ?? 'mobile',
      sessionId: resolved.requesterSessionId,
      bindingId: resolved.bindingId,
      allowed: true,
      reason: `Verification "${resolved.title}" (${resolved.category}) marked ${resolved.status}`,
      details: {
        handoffId: resolved.id,
        category: resolved.category,
        redacted: existing.redactResponse,
        deliveryNotes,
      },
    });
    this.emitEvent('audit:created', audit);

    return { ok: true, handoff: resolved, deliveryNotes };
  }
}
