import { EventEmitter } from 'node:events';
import type { AntigravityAdapter } from '../adapters/antigravity.js';
import type { AsideAdapter } from '../adapters/aside.js';
import type { BridgeStore } from '../store/db.js';
import type {
  AttachmentRef,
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
import { SessionPolicyEngine } from './policy.js';

export interface SendResult {
  ok: boolean;
  error?: string;
  policyCode?: string;
  binding?: SessionBinding;
  message?: BridgeMessage;
  replyMessage?: BridgeMessage;
  asideAnswer?: string;
}

const MAX_AUTO_HOPS_PER_BURST = 6;

export class BridgeRouter extends EventEmitter {
  readonly policy: SessionPolicyEngine;
  private deliveryWorker: DeliveryWorker | null = null;
  private readonly ephemeralHandoffPayloads = new Map<
    string,
    { value: string; expiresAt: number }
  >();
  private readonly seenAsideAnswers = new Map<string, string>();
  private readonly autoHopCounts = new Map<string, number>();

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
    this.autoHopCounts.set(bindingId, 0);
  }

  getAutoHopStatus(bindingId: string): { used: number; max: number } {
    return {
      used: this.autoHopCounts.get(bindingId) ?? 0,
      max: MAX_AUTO_HOPS_PER_BURST,
    };
  }

  private consumeAutoHop(bindingId: string): { allowed: boolean; remaining: number } {
    const used = this.autoHopCounts.get(bindingId) ?? 0;
    if (used >= MAX_AUTO_HOPS_PER_BURST) {
      return { allowed: false, remaining: 0 };
    }
    const next = used + 1;
    this.autoHopCounts.set(bindingId, next);
    return { allowed: true, remaining: MAX_AUTO_HOPS_PER_BURST - next };
  }

  markAsideAnswerSeen(asideSessionId: string, answer: string): void {
    const normalized = answer.trim();
    if (normalized) {
      this.seenAsideAnswers.set(asideSessionId, normalized);
    }
  }

  hasSeenAsideAnswer(asideSessionId: string, answer: string): boolean {
    const normalized = answer.trim();
    if (!normalized) return true;
    return this.seenAsideAnswers.get(asideSessionId) === normalized;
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
    const existed = Boolean(
      this.store.getBindingBySessionPair(
        input.antigravityConversationId,
        input.asideSessionId,
      ),
    );
    const binding = this.store.createBinding(input);
    const audit = this.store.recordAudit({
      eventType: existed ? 'binding_reused' : 'binding_created',
      actor,
      bindingId: binding.id,
      allowed: true,
      reason: existed
        ? `Updated & activated existing pair "${binding.name}" (Antigravity "${binding.antigravityConversationId}" <-> Aside "${binding.asideSessionId}")`
        : `Paired Antigravity "${binding.antigravityConversationId}" <-> Aside "${binding.asideSessionId}" (${binding.direction})`,
      details: {
        name: binding.name,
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
    // Rotate channel token whenever a previously revoked binding is reconnected
    if (previous.status === 'revoked' && updated.status === 'active') {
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

  disconnectAllActiveBindings(
    reason = 'app_shutdown',
    targetStatus: 'revoked' | 'paused' = 'revoked',
  ): SessionBinding[] {
    const closed = this.store.disconnectAllActiveBindings(targetStatus);
    if (closed.length === 0) return [];
    for (const b of closed) {
      this.autoHopCounts.delete(b.id);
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
      // Security (Q1 #9): NEVER include the raw channelToken in chat transcripts;
      // Aside resolves its binding by asideSessionId on MCP tool calls.
      const noticeBody = [
        `Channel token for "${b.name}" was rotated in-place (channel stayed active; previous token invalidated).`,
        `Continue calling \`bridge_send_to_antigravity\` using asideSessionId="${b.asideSessionId}" (no channelToken needed in chat). No reply is needed unless you have pending work.`,
      ].join('\n');
      const msg = this.store.createMessage({
        bindingId: b.id,
        sender: 'system',
        recipient: 'aside',
        kind: 'context_handoff',
        body: noticeBody,
        metadata: {
          asideSessionId: b.asideSessionId,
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

    if (notified.length > 0) {
      void this.deliveryWorker?.tick();
    }

    return { rotated, notified };
  }

  /**
   * Reconnects a paused/revoked binding with a fresh channel token and queues
   * a token-free reconnect notice for the bound Aside session.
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
    const updated = this.updateBinding(id, { status: 'active' }, actor);
    if (!updated) {
      return { ok: false, error: `Binding "${id}" not found.` };
    }
    this.resetAutoHops(updated.id);

    if (!notifyAside || updated.asideDeliveryMode === 'inbox') {
      return {
        ok: true,
        binding: updated,
        handshakeDetail: 'Reconnected (inbox mode — no push sent).',
      };
    }

    // Security (Q1 #9): omit raw channelToken from chat notice; Aside resolves by asideSessionId.
    const msg = this.store.createMessage({
      bindingId: updated.id,
      sender: 'system',
      recipient: 'aside',
      kind: 'context_handoff',
      body: `Binding "${updated.name}" has been reconnected with a fresh scoped token. Resume calling \`bridge_send_to_antigravity\` with asideSessionId="${updated.asideSessionId}" (or reply normally here). If no action is pending, no reply is required.`,
      metadata: {
        asideSessionId: updated.asideSessionId,
        noticeType: 'reconnected',
      },
      deliveryStatus: 'queued',
      deliveryState: 'queued',
      nextAttemptAt: Date.now(),
      deliveryDetail: 'Queued reconnect notice for Aside delivery.',
    });
    this.emitEvent('message:created', msg);
    void this.deliveryWorker?.tick();

    return {
      ok: true,
      binding: updated,
      handshakeDetail: 'Queued reconnect notice for Aside delivery.',
    };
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

  // ---------- Antigravity -> Aside ----------

  async sendFromAntigravity(opts: {
    conversationId?: string;
    bindingRef?: string;
    body: string;
    summary?: string;
    messageType?: string;
    kind?: MessageKind;
    attachments?: AttachmentRef[];
    deliveryOverride?: 'push_resume' | 'push_queue' | 'push_steer' | 'inbox';
    waitSeconds?: number;
  }): Promise<SendResult> {
    const decision = this.policy.authorizeAntigravity(
      opts.conversationId,
      opts.bindingRef,
      'send',
    );
    if (!decision.allowed || !decision.binding) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return {
        ok: false,
        error: decision.reason,
        policyCode: decision.code,
      };
    }

    const binding = decision.binding;
    // Human/operator message starts a fresh back-and-forth burst budget
    this.resetAutoHops(binding.id);

    const attachments = opts.attachments ?? [];
    const mode = opts.deliveryOverride ?? binding.asideDeliveryMode;
    const isInbox = mode === 'inbox';
    const hop = isInbox ? null : this.consumeAutoHop(binding.id);

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: 'antigravity',
      recipient: 'aside',
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: {
        antigravityConversationId: binding.antigravityConversationId,
        asideSessionId: binding.asideSessionId,
        requestedMode: mode,
        ...(hop ? { autoTurnsLeft: hop.remaining } : {}),
        ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
        ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
      },
      deliveryStatus: 'queued',
      deliveryState: isInbox ? null : 'queued',
      nextAttemptAt: isInbox ? null : Date.now(),
      deliveryDetail: isInbox
        ? 'Queued in Aside MCP inbox.'
        : 'Queued for Aside delivery.',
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

  // ---------- Aside -> Antigravity ----------

  async sendFromAside(opts: {
    asideSessionId?: string;
    channelToken?: string;
    bindingRef?: string;
    body: string;
    summary?: string;
    messageType?: string;
    kind?: MessageKind;
    attachments?: AttachmentRef[];
    deliveryOverride?: 'hybrid' | 'push' | 'inbox';
  }): Promise<SendResult> {
    const decision = this.policy.authorizeAside(
      {
        asideSessionId: opts.asideSessionId,
        channelToken: opts.channelToken,
      },
      opts.bindingRef,
      'send',
    );
    if (!decision.allowed || !decision.binding) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return {
        ok: false,
        error: decision.reason,
        policyCode: decision.code,
      };
    }

    const binding = decision.binding;
    // Human/operator message starts a fresh back-and-forth burst budget
    this.resetAutoHops(binding.id);

    const attachments = opts.attachments ?? [];
    const mode = opts.deliveryOverride ?? binding.agyDeliveryMode;
    const isInbox = mode === 'inbox';
    const hasDoneMarker = /\[BRIDGE_DONE\]/i.test(opts.body);
    const hop = isInbox ? null : this.consumeAutoHop(binding.id);

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: 'aside',
      recipient: 'antigravity',
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: {
        asideSessionId: binding.asideSessionId,
        antigravityConversationId: binding.antigravityConversationId,
        requestedMode: mode,
        ...(hop
          ? {
              autoTurnsLeft: hop.remaining,
              stopped: hasDoneMarker || !hop.allowed,
            }
          : {}),
        ...(opts.summary?.trim() ? { summary: opts.summary.trim() } : {}),
        ...(opts.messageType?.trim() ? { messageType: opts.messageType.trim() } : {}),
      },
      deliveryStatus: 'queued',
      deliveryState: isInbox ? null : 'queued',
      nextAttemptAt: isInbox ? null : Date.now(),
      deliveryDetail: isInbox
        ? 'Queued in Antigravity inbox (will auto-inject on next turn or MCP pull).'
        : 'Queued for Antigravity delivery.',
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
    const wantsAsidePush =
      shouldPush &&
      (opts.recipient === 'aside' || opts.recipient === 'both') &&
      binding.asideDeliveryMode !== 'inbox';
    const wantsAgyPush =
      shouldPush &&
      (opts.recipient === 'antigravity' || opts.recipient === 'both') &&
      binding.agyDeliveryMode !== 'inbox';
    const needsWorker = wantsAsidePush || wantsAgyPush;

    const msg = this.store.createMessage({
      bindingId: binding.id,
      sender: opts.sender,
      recipient: opts.recipient,
      kind: opts.kind ?? 'message',
      body: opts.body,
      attachments,
      metadata: {
        push: shouldPush,
        ...(opts.recipient === 'both' && !wantsAsidePush
          ? { asideDeliveryDone: true }
          : {}),
        ...(opts.recipient === 'both' && !wantsAgyPush
          ? { agyDeliveryDone: true }
          : {}),
      },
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
      | 'send_both'
      | 'steer'
      | 'queue'
      | 'inspect'
      | 'stop_aside'
      | 'pause'
      | 'resume'
      | 'reset_hops'
      | 'verify';
    arg?: string;
    actor?: string;
  }): Promise<{
    ok: boolean;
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
      const [agyConv, asideInspected] = await Promise.all([
        this.antigravity.getConversation(binding.antigravityConversationId),
        this.aside.inspectSession(binding.asideSessionId),
      ]);
      const summary = [
        `Antigravity: ${agyConv ? `${agyConv.title || agyConv.id.slice(0, 8)} [${agyConv.runState}]` : 'unavailable'}`,
        `Aside: ${asideInspected.ok ? `${String(asideInspected.session?.title || binding.asideSessionId)} [${String(asideInspected.session?.status || 'unknown')}]` : asideInspected.error ?? 'unavailable'}`,
      ].join(' | ');
      return {
        ok: true,
        action,
        summary,
        data: {
          antigravity: agyConv,
          aside: asideInspected.ok
            ? {
                session: asideInspected.session,
                latestAnswer: asideInspected.answer ?? null,
              }
            : { error: asideInspected.error },
          hops: this.getAutoHopStatus(binding.id),
        },
      };
    }

    if (action === 'stop_aside') {
      const stopped = await this.aside.stopSession(binding.asideSessionId);
      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender,
        recipient: 'aside',
        kind: 'context_handoff',
        body: `[Command /stop] ${stopped.detail}`,
        deliveryStatus: stopped.ok ? 'delivered_push' : 'failed',
        deliveryDetail: stopped.detail,
      });
      this.emitEvent('message:created', msg);
      return {
        ok: stopped.ok,
        action,
        summary: stopped.detail,
        error: stopped.ok ? undefined : stopped.detail,
        data: { message: msg },
      };
    }

    if (action === 'steer' || action === 'queue') {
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
      const msg = this.store.createMessage({
        bindingId: binding.id,
        sender,
        recipient: 'aside',
        kind: 'message',
        body: `[/${action}] ${arg}`,
        metadata: {
          asideSessionId: binding.asideSessionId,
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

    if (action === 'send_aside' || action === 'send_agy' || action === 'send_both') {
      if (!arg) {
        return {
          ok: false,
          action,
          summary: '',
          error: 'Message text is required.',
        };
      }
      const recipient =
        action === 'send_aside'
          ? 'aside'
          : action === 'send_agy'
            ? 'antigravity'
            : 'both';
      const sent = await this.sendFromOperator({
        bindingRef: binding.id,
        sender,
        recipient,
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
    if (!decision.allowed || !decision.binding) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    const messages = this.store.listMessages({
      bindingId: decision.binding.id,
      recipient: 'antigravity',
      unreadOnly: opts.unreadOnly ?? true,
      limit: opts.limit ?? 30,
    });
    if (opts.markRead !== false && messages.length > 0) {
      this.store.markMessagesRead(messages.map((m) => m.id));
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
    if (!decision.allowed || !decision.binding) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    const messages = this.store.listMessages({
      bindingId: decision.binding.id,
      recipient: 'aside',
      unreadOnly: opts.unreadOnly ?? true,
      limit: opts.limit ?? 30,
    });
    if (opts.markRead !== false && messages.length > 0) {
      this.store.markMessagesRead(messages.map((m) => m.id));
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
    asideSession?: Record<string, unknown>;
    latestAnswer?: string;
  }> {
    const decision = this.policy.authorizeAntigravity(
      opts.conversationId,
      opts.bindingRef,
      'inspect',
    );
    if (!decision.allowed || !decision.binding) {
      this.emitEvent('audit:created', this.store.listAuditEvents(1)[0]);
      return { ok: false, error: decision.reason };
    }
    const inspected = await this.aside.inspectSession(
      decision.binding.asideSessionId,
    );
    if (!inspected.ok) {
      return {
        ok: false,
        binding: decision.binding,
        error: inspected.error,
      };
    }
    return {
      ok: true,
      binding: decision.binding,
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
      const recipient: MessageRecipient =
        resolved.autoResumeTarget === 'both'
          ? 'both'
          : resolved.requester === 'aside'
            ? 'aside'
            : 'antigravity';

      let pushed = false;
      if (
        resolved.autoResumeTarget !== 'none' &&
        (recipient === 'aside' || recipient === 'both') &&
        binding.asideDeliveryMode !== 'inbox'
      ) {
        const push = await this.aside.pushToSession(
          binding.asideSessionId,
          pushSummaryText,
          binding.asideDeliveryMode,
          { waitSeconds: 15 },
        );
        if (push.delivered) pushed = true;
        deliveryNotes.push(`Aside: ${push.detail}`);
      }

      if (
        resolved.autoResumeTarget !== 'none' &&
        (recipient === 'antigravity' || recipient === 'both') &&
        binding.agyDeliveryMode !== 'inbox'
      ) {
        const push = await this.antigravity.pushMessage(
          binding.antigravityConversationId,
          pushSummaryText,
        );
        if (push.delivered) pushed = true;
        deliveryNotes.push(`Antigravity: ${push.detail}`);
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
