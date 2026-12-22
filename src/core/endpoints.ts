import type {
  BindingDirection,
  BindingEndpoint,
  BindingSide,
  BridgeMessage,
  SessionApp,
  SessionBinding,
} from '../types.js';

export function appDisplayName(app: SessionApp): string {
  return app === 'antigravity' ? 'Antigravity' : 'Aside';
}

export function getEndpoint(
  binding: SessionBinding,
  side: BindingSide,
): BindingEndpoint {
  if (side === 'left') {
    return {
      side: 'left',
      app: binding.leftApp,
      sessionId: binding.leftSessionId,
      title: binding.leftTitle,
    };
  }
  return {
    side: 'right',
    app: binding.rightApp,
    sessionId: binding.rightSessionId,
    title: binding.rightTitle,
  };
}

export function getEndpoints(
  binding: SessionBinding,
): [BindingEndpoint, BindingEndpoint] {
  return [getEndpoint(binding, 'left'), getEndpoint(binding, 'right')];
}

export function getPeerEndpoint(
  binding: SessionBinding,
  side: BindingSide,
): BindingEndpoint {
  return getEndpoint(binding, side === 'left' ? 'right' : 'left');
}

export function getEndpointsForApp(
  binding: SessionBinding,
  app: SessionApp,
): BindingEndpoint[] {
  return getEndpoints(binding).filter((ep) => ep.app === app);
}

export function findSessionSide(
  binding: SessionBinding,
  app: SessionApp,
  sessionId: string,
): BindingSide | null {
  const clean = sessionId.trim();
  if (!clean) return null;
  if (binding.leftApp === app && binding.leftSessionId === clean) return 'left';
  if (binding.rightApp === app && binding.rightSessionId === clean) return 'right';
  return null;
}

export function isSameAppBinding(binding: SessionBinding): boolean {
  return binding.leftApp === binding.rightApp;
}

export function formatEndpointLabel(ep: BindingEndpoint): string {
  const short = ep.title || ep.sessionId.slice(0, 8);
  return `${appDisplayName(ep.app)} (${short})`;
}

export function directionAllowsSendFromSide(
  direction: BindingDirection,
  side: BindingSide,
): boolean {
  if (direction === 'bidirectional') return true;
  if (side === 'left') {
    return direction === 'agy_to_aside' || direction === 'left_to_right';
  }
  return direction === 'aside_to_agy' || direction === 'right_to_left';
}

export function flipDirection(direction: BindingDirection): BindingDirection {
  switch (direction) {
    case 'agy_to_aside':
      return 'aside_to_agy';
    case 'aside_to_agy':
      return 'agy_to_aside';
    case 'left_to_right':
      return 'right_to_left';
    case 'right_to_left':
      return 'left_to_right';
    default:
      return 'bidirectional';
  }
}

export function isSidePushEnabled(
  binding: SessionBinding,
  side: BindingSide,
): boolean {
  const ep = getEndpoint(binding, side);
  return ep.app === 'aside'
    ? binding.asideDeliveryMode !== 'inbox'
    : binding.agyDeliveryMode !== 'inbox';
}

/**
 * Resolves which side(s) of `binding` a message targets for delivery/receipt.
 * Supports explicit `metadata.targetSide` / `metadata.targetSessionId`, `recipient === 'both'`,
 * and legacy cross-app messages without targetSide metadata.
 */
export function resolveMessageTargetSides(
  binding: SessionBinding,
  msg: Pick<BridgeMessage, 'recipient' | 'metadata'>,
): BindingSide[] {
  if (msg.recipient === 'operator') return [];
  if (msg.recipient === 'both') return ['left', 'right'];

  const meta = msg.metadata ?? {};
  if (meta.targetSide === 'left' || meta.targetSide === 'right') {
    return [meta.targetSide];
  }
  if (typeof meta.targetSessionId === 'string' && meta.targetSessionId.trim()) {
    const targetId = meta.targetSessionId.trim();
    if (binding.leftSessionId === targetId) return ['left'];
    if (binding.rightSessionId === targetId) return ['right'];
  }

  // Fallback for legacy cross-app messages or app-scoped broadcasts
  const matching = getEndpointsForApp(binding, msg.recipient).map((ep) => ep.side);
  if (matching.length > 0) {
    // If senderSide is known on a same-app binding, target the peer side only
    if (matching.length === 2 && (meta.senderSide === 'left' || meta.senderSide === 'right')) {
      return [meta.senderSide === 'left' ? 'right' : 'left'];
    }
    return matching;
  }
  return [];
}

export function isSideDeliveryDone(
  binding: SessionBinding,
  msg: Pick<BridgeMessage, 'metadata'>,
  side: BindingSide,
): boolean {
  const meta = msg.metadata ?? {};
  if (side === 'left' && meta.leftDeliveryDone === true) return true;
  if (side === 'right' && meta.rightDeliveryDone === true) return true;
  // Backward compatibility with legacy cross-app flags
  if (!isSameAppBinding(binding)) {
    const ep = getEndpoint(binding, side);
    if (ep.app === 'aside' && meta.asideDeliveryDone === true) return true;
    if (ep.app === 'antigravity' && meta.agyDeliveryDone === true) return true;
  }
  return false;
}

export function messageTargetsSession(
  binding: SessionBinding,
  msg: Pick<BridgeMessage, 'recipient' | 'metadata' | 'readAt'>,
  side: BindingSide,
  unreadOnly = false,
): boolean {
  const ep = getEndpoint(binding, side);
  const meta = msg.metadata ?? {};
  // Never deliver a session's own outgoing message back to itself
  if (
    typeof meta.senderSessionId === 'string' &&
    meta.senderSessionId === ep.sessionId &&
    meta.senderSide === side
  ) {
    return false;
  }
  const targetSides = resolveMessageTargetSides(binding, msg);
  if (!targetSides.includes(side)) return false;

  if (unreadOnly) {
    if (msg.readAt) return false;
    const readBy = Array.isArray(meta.readBySessions)
      ? (meta.readBySessions as unknown[])
      : [];
    if (readBy.includes(ep.sessionId)) return false;
  }
  return true;
}
