import type { BridgeStore } from '../store/db.js';
import type {
  BindingEndpoint,
  BindingSide,
  SessionBinding,
} from '../types.js';
import {
  directionAllowsSendFromSide,
  findSessionSide,
  formatEndpointLabel,
  getEndpoint,
  getEndpointsForApp,
  getPeerEndpoint,
  isSameAppBinding,
} from './endpoints.js';

export type PolicyAction = 'send' | 'receive' | 'inspect';

export interface PolicyDecision {
  allowed: boolean;
  code:
    | 'ALLOWED'
    | 'MISSING_IDENTITY'
    | 'BINDING_NOT_FOUND'
    | 'UNBOUND_SESSION'
    | 'BINDING_PAUSED'
    | 'BINDING_REVOKED'
    | 'BINDING_INVALID'
    | 'BINDING_EXPIRED'
    | 'DIRECTION_FORBIDDEN'
    | 'AMBIGUOUS_BINDING';
  reason: string;
  binding?: SessionBinding;
  callerSide?: BindingSide;
  caller?: BindingEndpoint;
  peer?: BindingEndpoint;
}

export class SessionPolicyEngine {
  constructor(private readonly store: BridgeStore) {}

  isExpired(binding: SessionBinding): boolean {
    if (!binding.expiresAt) return false;
    return new Date(binding.expiresAt).getTime() <= Date.now();
  }

  private checkBindingState(
    binding: SessionBinding,
    callerSide: BindingSide,
    actor: 'antigravity' | 'aside',
    sessionId: string,
    action: PolicyAction,
  ): PolicyDecision {
    if (binding.status === 'invalid') {
      return this.deny(
        actor,
        sessionId,
        binding.id,
        'BINDING_INVALID',
        `Binding "${binding.name}" is invalid (${binding.invalidReason || 'a bound session was archived or deleted'}).`,
      );
    }
    if (binding.status === 'revoked') {
      return this.deny(
        actor,
        sessionId,
        binding.id,
        'BINDING_REVOKED',
        `Binding "${binding.name}" has been revoked.`,
      );
    }
    if (binding.status === 'paused') {
      return this.deny(
        actor,
        sessionId,
        binding.id,
        'BINDING_PAUSED',
        `Binding "${binding.name}" is currently paused.`,
      );
    }
    if (this.isExpired(binding)) {
      return this.deny(
        actor,
        sessionId,
        binding.id,
        'BINDING_EXPIRED',
        `Binding "${binding.name}" expired at ${binding.expiresAt}.`,
      );
    }

    const caller = getEndpoint(binding, callerSide);
    const peer = getPeerEndpoint(binding, callerSide);

    if (action === 'send' && !directionAllowsSendFromSide(binding.direction, callerSide)) {
      return this.deny(
        actor,
        sessionId,
        binding.id,
        'DIRECTION_FORBIDDEN',
        `Binding "${binding.name}" only allows ${formatEndpointLabel(peer)} → ${formatEndpointLabel(caller)} traffic.`,
      );
    }

    return {
      allowed: true,
      code: 'ALLOWED',
      reason: 'Authorized by active session binding.',
      binding,
      callerSide,
      caller,
      peer,
    };
  }

  private deny(
    actor: 'antigravity' | 'aside',
    sessionId: string | null,
    bindingId: string | null,
    code: PolicyDecision['code'],
    reason: string,
    details: Record<string, unknown> = {},
  ): PolicyDecision {
    this.store.recordAudit({
      eventType: 'policy_denied',
      actor,
      sessionId,
      bindingId,
      allowed: false,
      reason: `${code}: ${reason}`,
      details,
    });
    return { allowed: false, code, reason };
  }

  /**
   * Lists ONLY active/non-revoked bindings owned by this Antigravity conversationId
   * (whether on the left side or right side of a same-app channel).
   */
  getBindingsForAntigravity(conversationId: string): SessionBinding[] {
    if (!conversationId.trim()) return [];
    return this.store
      .listBindings({ antigravityConversationId: conversationId.trim() })
      .filter((b) => b.status !== 'revoked' && b.status !== 'invalid');
  }

  /**
   * Lists ONLY bindings matching this Aside sessionId or channelToken
   * (supporting both cross-app and Aside <-> Aside same-app bindings).
   */
  getBindingsForAside(identity: {
    asideSessionId?: string;
    channelToken?: string;
  }): SessionBinding[] {
    if (identity.channelToken?.trim()) {
      const byToken = this.store.getBindingByChannelToken(
        identity.channelToken.trim(),
      );
      if (!byToken || byToken.status === 'revoked' || byToken.status === 'invalid') return [];
      const asideEndpoints = getEndpointsForApp(byToken, 'aside');
      if (asideEndpoints.length === 0) return [];
      if (
        identity.asideSessionId?.trim() &&
        !findSessionSide(byToken, 'aside', identity.asideSessionId.trim())
      ) {
        return [];
      }
      return [byToken];
    }
    if (identity.asideSessionId?.trim()) {
      return this.store
        .listBindings({ asideSessionId: identity.asideSessionId.trim() })
        .filter((b) => b.status !== 'revoked' && b.status !== 'invalid');
    }
    return [];
  }

  authorizeAntigravity(
    conversationId: string | undefined,
    bindingRef: string | undefined,
    action: PolicyAction,
  ): PolicyDecision {
    const convId = conversationId?.trim();
    if (!convId) {
      return this.deny(
        'antigravity',
        null,
        null,
        'MISSING_IDENTITY',
        'Calling Antigravity conversationId is required. Ensure the AgAside PreToolUse hook is enabled or pass conversationId.',
      );
    }

    const owned = this.store
      .listBindings({ antigravityConversationId: convId })
      .filter((b) => b.status !== 'revoked' && b.status !== 'invalid');

    let target: SessionBinding | null = null;
    if (bindingRef?.trim()) {
      const found = this.store.getBindingByIdOrName(bindingRef.trim());
      if (!found) {
        return this.deny(
          'antigravity',
          convId,
          null,
          'BINDING_NOT_FOUND',
          `No authorized binding found matching "${bindingRef}".`,
        );
      }
      const side = findSessionSide(found, 'antigravity', convId);
      if (!side) {
        return this.deny(
          'antigravity',
          convId,
          found.id,
          'UNBOUND_SESSION',
          `Access denied: Antigravity conversation "${convId}" is NOT assigned to binding "${found.name}".`,
          { requestedBinding: bindingRef },
        );
      }
      target = found;
    } else {
      const activeOwned = owned.filter(
        (b) => b.status === 'active' && !this.isExpired(b),
      );
      if (activeOwned.length === 0) {
        return this.deny(
          'antigravity',
          convId,
          null,
          'UNBOUND_SESSION',
          `Antigravity conversation "${convId}" has no active session binding. Pair it in the Bridge Control Center first.`,
        );
      }
      if (activeOwned.length > 1) {
        return this.deny(
          'antigravity',
          convId,
          null,
          'AMBIGUOUS_BINDING',
          `This conversation has ${activeOwned.length} active bindings (${activeOwned.map((b) => b.name).join(', ')}). Specify binding name or id explicitly.`,
        );
      }
      target = activeOwned[0];
    }

    const callerSide = findSessionSide(target, 'antigravity', convId)!;
    return this.checkBindingState(target, callerSide, 'antigravity', convId, action);
  }

  authorizeAside(
    identity: { asideSessionId?: string; channelToken?: string },
    bindingRef: string | undefined,
    action: PolicyAction,
  ): PolicyDecision {
    const token = identity.channelToken?.trim();
    const sessionId = identity.asideSessionId?.trim();

    if (!token && !sessionId) {
      return this.deny(
        'aside',
        null,
        null,
        'MISSING_IDENTITY',
        'Aside callers must provide their scoped channelToken (recommended) or bound asideSessionId.',
      );
    }

    let target: SessionBinding | null = null;
    let callerSide: BindingSide | null = null;

    if (token) {
      const byToken = this.store.getBindingByChannelToken(token);
      if (!byToken) {
        return this.deny(
          'aside',
          sessionId ?? null,
          null,
          'UNBOUND_SESSION',
          'Invalid or revoked channel token.',
        );
      }
      const asideEndpoints = getEndpointsForApp(byToken, 'aside');
      if (asideEndpoints.length === 0) {
        return this.deny(
          'aside',
          sessionId ?? null,
          byToken.id,
          'UNBOUND_SESSION',
          `Binding "${byToken.name}" does not include an Aside session.`,
        );
      }
      if (sessionId) {
        callerSide = findSessionSide(byToken, 'aside', sessionId);
        if (!callerSide) {
          return this.deny(
            'aside',
            sessionId,
            byToken.id,
            'UNBOUND_SESSION',
            `Aside session "${sessionId}" does not match a session bound to this channel token.`,
          );
        }
      } else if (isSameAppBinding(byToken)) {
        return this.deny(
          'aside',
          null,
          byToken.id,
          'MISSING_IDENTITY',
          `Same-app Aside channel "${byToken.name}" requires asideSessionId so Bridge knows which Aside session is calling.`,
        );
      } else {
        callerSide = asideEndpoints[0].side;
      }

      if (
        bindingRef?.trim() &&
        byToken.id !== bindingRef.trim() &&
        byToken.name !== bindingRef.trim()
      ) {
        const effectiveId = sessionId ?? getEndpoint(byToken, callerSide).sessionId;
        return this.deny(
          'aside',
          effectiveId,
          byToken.id,
          'UNBOUND_SESSION',
          `Channel token is scoped to binding "${byToken.name}", not "${bindingRef}".`,
        );
      }
      target = byToken;
    } else if (sessionId) {
      if (bindingRef?.trim()) {
        const found = this.store.getBindingByIdOrName(bindingRef.trim());
        if (!found) {
          return this.deny(
            'aside',
            sessionId,
            null,
            'BINDING_NOT_FOUND',
            `No authorized binding found matching "${bindingRef}".`,
          );
        }
        callerSide = findSessionSide(found, 'aside', sessionId);
        if (!callerSide) {
          return this.deny(
            'aside',
            sessionId,
            found.id,
            'UNBOUND_SESSION',
            `Access denied: Aside session "${sessionId}" is NOT assigned to binding "${found.name}".`,
          );
        }
        target = found;
      } else {
        const owned = this.store
          .listBindings({ asideSessionId: sessionId })
          .filter((b) => b.status === 'active' && !this.isExpired(b));
        if (owned.length === 0) {
          return this.deny(
            'aside',
            sessionId,
            null,
            'UNBOUND_SESSION',
            `Aside session "${sessionId}" has no active session binding.`,
          );
        }
        if (owned.length > 1) {
          return this.deny(
            'aside',
            sessionId,
            null,
            'AMBIGUOUS_BINDING',
            `Aside session "${sessionId}" has ${owned.length} active bindings (${owned.map((b) => b.name).join(', ')}). Specify channelToken or binding name.`,
          );
        }
        target = owned[0];
        callerSide = findSessionSide(target, 'aside', sessionId)!;
      }
    }

    const effectiveSessionId =
      sessionId ?? getEndpoint(target!, callerSide!).sessionId;
    return this.checkBindingState(
      target!,
      callerSide!,
      'aside',
      effectiveSessionId,
      action,
    );
  }
}
