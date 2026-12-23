export type SessionApp = 'antigravity' | 'aside';

export type BindingSide = 'left' | 'right';

export type BindingDirection =
  | 'bidirectional'
  | 'agy_to_aside'
  | 'aside_to_agy'
  | 'left_to_right'
  | 'right_to_left';

export type BindingStatus = 'active' | 'paused' | 'revoked' | 'invalid';

export type AntigravityDeliveryMode = 'hybrid' | 'push' | 'inbox';

export type AsideDeliveryMode = 'push_resume' | 'push_queue' | 'push_steer' | 'inbox';

export type MessageSender = 'antigravity' | 'aside' | 'mobile' | 'operator' | 'system';

export type MessageRecipient = 'antigravity' | 'aside' | 'both' | 'operator';

export type MessageKind =
  | 'message'
  | 'task_result'
  | 'context_handoff'
  | 'verification_request'
  | 'verification_response';

export type DeliveryState =
  | 'queued'
  | 'handed_off'
  | 'started'
  | 'delivered'
  | 'failed';

export type DeliveryStatus =
  | 'queued'
  | 'handed_off'
  | 'started'
  | 'delivered'
  | 'delivered_push'
  | 'read'
  | 'failed';

export type HandoffCategory =
  | 'github_mobile'
  | 'google_prompt'
  | 'apple_verify'
  | 'google_authenticator'
  | 'facebook_verify'
  | 'instagram_verify'
  | '2fa_code'
  | 'oauth_login'
  | 'approval'
  | 'custom';

export type HandoffStatus = 'pending' | 'approved' | 'completed' | 'rejected' | 'expired';

export type AutoResumeTarget = 'requester' | 'both' | 'none';

export interface AttachmentRef {
  name: string;
  path?: string;
  url?: string;
  mimeType?: string;
  note?: string;
}

export interface BindingEndpoint {
  side: BindingSide;
  app: SessionApp;
  sessionId: string;
  title: string;
}

export interface SessionBinding {
  id: string;
  name: string;
  leftApp: SessionApp;
  leftSessionId: string;
  leftTitle: string;
  rightApp: SessionApp;
  rightSessionId: string;
  rightTitle: string;
  // Legacy cross-app aliases (for cross-app bindings, left=antigravity and right=aside)
  antigravityConversationId: string;
  antigravityTitle: string;
  asideSessionId: string;
  asideTitle: string;
  direction: BindingDirection;
  agyDeliveryMode: AntigravityDeliveryMode;
  asideDeliveryMode: AsideDeliveryMode;
  status: BindingStatus;
  invalidReason: string | null;
  channelToken: string;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateBindingInput {
  name?: string;
  leftApp?: SessionApp;
  leftSessionId?: string;
  leftTitle?: string;
  rightApp?: SessionApp;
  rightSessionId?: string;
  rightTitle?: string;
  antigravityConversationId?: string;
  antigravityTitle?: string;
  asideSessionId?: string;
  asideTitle?: string;
  direction?: BindingDirection;
  agyDeliveryMode?: AntigravityDeliveryMode;
  asideDeliveryMode?: AsideDeliveryMode;
  expiresInMinutes?: number | null;
}

export interface UpdateBindingInput {
  name?: string;
  leftTitle?: string;
  rightTitle?: string;
  antigravityTitle?: string;
  asideTitle?: string;
  direction?: BindingDirection;
  agyDeliveryMode?: AntigravityDeliveryMode;
  asideDeliveryMode?: AsideDeliveryMode;
  status?: BindingStatus;
  invalidReason?: string | null;
  expiresAt?: string | null;
}

export interface BridgeMessage {
  id: string;
  bindingId: string;
  sender: MessageSender;
  recipient: MessageRecipient;
  kind: MessageKind;
  body: string;
  metadata: Record<string, unknown>;
  attachments: AttachmentRef[];
  deliveryStatus: DeliveryStatus;
  deliveryDetail: string | null;
  deliveryState: DeliveryState | null;
  attempts: number;
  queuedAt: number | null;
  nextAttemptAt: number | null;
  handedOffRev: number | null;
  handedOffAt: number | null;
  createdAt: string;
  readAt: string | null;
}

export interface VerificationHandoff {
  id: string;
  bindingId: string | null;
  requester: 'antigravity' | 'aside' | 'operator';
  requesterSessionId: string;
  category: HandoffCategory;
  title: string;
  instructions: string;
  targetApp: string;
  accountHint: string | null;
  challengeCode: string | null;
  deepLink: string | null;
  responseMode: 'confirm_only' | 'code_entry' | 'note';
  redactResponse: boolean;
  status: HandoffStatus;
  responseNote: string | null;
  resolvedBy: string | null;
  autoResumeTarget: AutoResumeTarget;
  createdAt: string;
  resolvedAt: string | null;
  expiresAt: string | null;
}

export interface CreateHandoffInput {
  bindingId?: string | null;
  requester: 'antigravity' | 'aside' | 'operator';
  requesterSessionId: string;
  category?: HandoffCategory;
  title: string;
  instructions?: string;
  targetApp?: string;
  accountHint?: string | null;
  challengeCode?: string | null;
  deepLink?: string | null;
  responseMode?: 'confirm_only' | 'code_entry' | 'note';
  redactResponse?: boolean;
  autoResumeTarget?: AutoResumeTarget;
  expiresInMinutes?: number | null;
}

export interface AuditEvent {
  id: string;
  eventType: string;
  actor: string;
  sessionId: string | null;
  bindingId: string | null;
  allowed: boolean;
  reason: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface MobileDevice {
  id: string;
  label: string;
  tokenPrefix: string;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface LiveAntigravityConversation {
  id: string;
  title: string;
  summary: string;
  runState: string;
  projectId: string | null;
  updateTime: string | null;
  source: 'conversation_service' | 'hook_registry';
}

export interface LiveAsideSession {
  id: string;
  title: string;
  status: string;
  incognito: boolean;
  ephemeral: boolean;
  createdAt: string | null;
  updatedAt: string | null;
  source: string | null;
}

export interface BridgeWsEvent {
  type:
    | 'snapshot'
    | 'binding:created'
    | 'binding:updated'
    | 'binding:deleted'
    | 'session:renamed'
    | 'message:created'
    | 'message:updated'
    | 'delivery:failed'
    | 'handoff:created'
    | 'handoff:resolved'
    | 'audit:created';
  payload: unknown;
  timestamp: string;
}
