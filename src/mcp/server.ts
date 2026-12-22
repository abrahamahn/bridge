import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { BridgeRouter } from '../core/router.js';
import {
  findSessionSide,
  getPeerEndpoint,
} from '../core/endpoints.js';
import { VERIFICATION_PRESETS } from '../core/verifiers.js';
import type { HandoffCategory } from '../types.js';

export type McpRole = 'antigravity' | 'aside';

export interface McpRequestContext {
  defaultConversationId?: string;
  defaultAsideSessionId?: string;
  defaultChannelToken?: string;
}

const attachmentSchema = z.object({
  name: z.string().min(1),
  path: z.string().optional(),
  url: z.string().optional(),
  mimeType: z.string().optional(),
  note: z.string().optional(),
});

const messageTypeSchema = z.enum([
  'proposal',
  'critique',
  'status',
  'decision',
  'question',
  'blocker',
  'done',
  'note',
]);

const handoffCategorySchema = z.enum([
  'github_mobile',
  'google_prompt',
  'apple_verify',
  'google_authenticator',
  'facebook_verify',
  'instagram_verify',
  '2fa_code',
  'oauth_login',
  'approval',
  'custom',
]);

function jsonResult(data: unknown, isError = false) {
  return {
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(data, null, 2),
      },
    ],
    isError,
  };
}

export function createBridgeMcpServer(
  router: BridgeRouter,
  role: McpRole,
  ctx: McpRequestContext = {},
): McpServer {
  const server = new McpServer({
    name: `agaside-bridge-${role}`,
    version: '0.1.0',
  });

  if (role === 'antigravity') {
    const resolveConvId = (args: {
      _verifiedConversationId?: string;
      conversationId?: string;
    }): string | undefined => {
      // Hook-injected verified ID ALWAYS overrides any model-supplied ID.
      return (
        args._verifiedConversationId?.trim() ||
        ctx.defaultConversationId?.trim() ||
        args.conversationId?.trim() ||
        process.env.ANTIGRAVITY_CONVERSATION_ID?.trim()
      );
    };

    server.tool(
      'bridge_list_my_bindings',
      'List ONLY the Aside session bindings explicitly authorized for the calling Antigravity conversation.',
      {
        conversationId: z
          .string()
          .optional()
          .describe('Current Antigravity conversation ID (auto-injected when PreToolUse hook is enabled).'),
        _verifiedConversationId: z
          .string()
          .optional()
          .describe('Internal hook-verified conversation ID.'),
      },
      async (args) => {
        const convId = resolveConvId(args);
        if (!convId) {
          return jsonResult(
            {
              ok: false,
              error:
                'Missing conversationId. Enable the AgAside PreToolUse hook or pass your current conversationId.',
            },
            true,
          );
        }
        const bindings = router.policy.getBindingsForAntigravity(convId);
        return jsonResult({
          ok: true,
          conversationId: convId,
          bindings: bindings.map((b) => {
            const mySide = findSessionSide(b, 'antigravity', convId) ?? 'left';
            const peer = getPeerEndpoint(b, mySide);
            return {
              id: b.id,
              name: b.name,
              mySide,
              peerApp: peer.app,
              peerSessionId: peer.sessionId,
              peerTitle: peer.title,
              asideSessionId: b.asideSessionId,
              asideTitle: b.asideTitle,
              direction: b.direction,
              agyDeliveryMode: b.agyDeliveryMode,
              asideDeliveryMode: b.asideDeliveryMode,
              status: b.status,
              expiresAt: b.expiresAt,
              unreadForAntigravity: router.store.countUnreadForBinding(
                b.id,
                'antigravity',
                mySide,
              ),
            };
          }),
        });
      },
    );

    const agySendParams = {
      message: z.string().min(1).describe('Message or task instructions for the bound peer session (Aside or Antigravity).'),
      binding: z
        .string()
        .optional()
        .describe('Binding name or id (optional if this conversation only has one active binding).'),
      kind: z
        .enum(['message', 'task_result', 'context_handoff'])
        .optional()
        .describe('Message classification.'),
      summary: z
        .string()
        .max(140)
        .optional()
        .describe('Optional concise <=140 char summary headline for Control Center cards.'),
      type: messageTypeSchema
        .optional()
        .describe('Optional message type badge (proposal, critique, status, decision, question, blocker, done, note).'),
      attachments: z
        .array(attachmentSchema)
        .optional()
        .describe('Optional file paths, URLs, or screenshot references.'),
      deliveryMode: z
        .enum(['push_resume', 'push_queue', 'push_steer', 'hybrid', 'push', 'inbox'])
        .optional()
        .describe('Optional override for how the peer session receives this message.'),
      waitSeconds: z
        .number()
        .int()
        .min(5)
        .max(300)
        .optional()
        .describe('Optional timeout hint.'),
      conversationId: z.string().optional(),
      _verifiedConversationId: z.string().optional(),
    };

    const handleAgySend = async (args: {
      message: string;
      binding?: string;
      kind?: 'message' | 'task_result' | 'context_handoff';
      summary?: string;
      type?: z.infer<typeof messageTypeSchema>;
      attachments?: Array<z.infer<typeof attachmentSchema>>;
      deliveryMode?: 'push_resume' | 'push_queue' | 'push_steer' | 'hybrid' | 'push' | 'inbox';
      waitSeconds?: number;
      conversationId?: string;
      _verifiedConversationId?: string;
    }) => {
      const convId = resolveConvId(args);
      const result = await router.sendFromAntigravity({
        conversationId: convId,
        bindingRef: args.binding,
        body: args.message,
        summary: args.summary,
        messageType: args.type,
        kind: args.kind,
        attachments: args.attachments,
        deliveryOverride: args.deliveryMode,
        waitSeconds: args.waitSeconds,
      });
      const mySide =
        result.binding && convId
          ? (findSessionSide(result.binding, 'antigravity', convId) ?? 'left')
          : 'left';
      const peer = result.binding ? getPeerEndpoint(result.binding, mySide) : null;
      return jsonResult(
        {
          ok: result.ok,
          error: result.error,
          policyCode: result.policyCode,
          binding: result.binding
            ? {
                id: result.binding.id,
                name: result.binding.name,
                peerApp: peer?.app,
                peerSessionId: peer?.sessionId,
                peerTitle: peer?.title,
                asideSessionId: result.binding.asideSessionId,
                asideTitle: result.binding.asideTitle,
              }
            : undefined,
          messageId: result.message?.id,
          deliveryStatus: result.message?.deliveryStatus,
          deliveryState: result.message?.deliveryState,
          deliveryDetail: result.message?.deliveryDetail,
          asideAnswer: result.asideAnswer,
        },
        !result.ok,
      );
    };

    server.tool(
      'bridge_send_to_aside',
      'Send a message, task instruction, or artifact links to the session explicitly bound to this Antigravity conversation (supports both Aside and Antigravity peers).',
      agySendParams,
      handleAgySend,
    );

    server.tool(
      'bridge_send_to_peer',
      'Send a message to the paired peer session (Aside or another Antigravity conversation) explicitly bound to this Antigravity conversation.',
      agySendParams,
      handleAgySend,
    );

    const agyReceiveParams = {
      binding: z
        .string()
        .optional()
        .describe('Binding name or id (optional if only one active binding).'),
      unreadOnly: z
        .boolean()
        .optional()
        .describe('When true (default), returns only unread messages.'),
      markRead: z
        .boolean()
        .optional()
        .describe('When true (default), marks returned messages as read.'),
      limit: z.number().int().min(1).max(100).optional(),
      conversationId: z.string().optional(),
      _verifiedConversationId: z.string().optional(),
    };

    const handleAgyReceive = async (args: {
      binding?: string;
      unreadOnly?: boolean;
      markRead?: boolean;
      limit?: number;
      conversationId?: string;
      _verifiedConversationId?: string;
    }) => {
      const convId = resolveConvId(args);
      const result = router.receiveForAntigravity({
        conversationId: convId,
        bindingRef: args.binding,
        unreadOnly: args.unreadOnly,
        markRead: args.markRead,
        limit: args.limit,
      });
      return jsonResult(
        {
          ok: result.ok,
          error: result.error,
          binding: result.binding
            ? { id: result.binding.id, name: result.binding.name }
            : undefined,
          messages: result.messages ?? [],
        },
        !result.ok,
      );
    };

    server.tool(
      'bridge_receive_from_aside',
      'Read messages or results sent from the bound peer session to this Antigravity conversation.',
      agyReceiveParams,
      handleAgyReceive,
    );

    server.tool(
      'bridge_receive_from_peer',
      'Read messages sent from the paired peer session (Aside or Antigravity) to this Antigravity conversation.',
      agyReceiveParams,
      handleAgyReceive,
    );

    const agyInspectParams = {
      binding: z
        .string()
        .optional()
        .describe('Binding name or id (optional if only one active binding).'),
      conversationId: z.string().optional(),
      _verifiedConversationId: z.string().optional(),
    };

    const handleAgyInspect = async (args: {
      binding?: string;
      conversationId?: string;
      _verifiedConversationId?: string;
    }) => {
      const convId = resolveConvId(args);
      const result = await router.inspectBoundAsideSession({
        conversationId: convId,
        bindingRef: args.binding,
      });
      return jsonResult(result, !result.ok);
    };

    server.tool(
      'bridge_inspect_aside_session',
      'Inspect the live status and latest output of ONLY the session explicitly bound to this Antigravity conversation.',
      agyInspectParams,
      handleAgyInspect,
    );

    server.tool(
      'bridge_inspect_peer_session',
      'Inspect the live status of the paired peer session (Aside or Antigravity) explicitly bound to this conversation.',
      agyInspectParams,
      handleAgyInspect,
    );

    server.tool(
      'bridge_request_human_verification',
      'Send a Human-in-the-Loop verification card to the Mobile Companion PWA (GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook, Instagram, 2FA, OAuth, Approval). The user verifies on their device and taps Done to wake/unblock the session.',
      {
        category: handoffCategorySchema.describe(
          'Provider preset: github_mobile, google_prompt, apple_verify, google_authenticator, facebook_verify, instagram_verify, 2fa_code, oauth_login, approval, custom.',
        ),
        title: z
          .string()
          .min(1)
          .describe('Short title shown on the phone alert, e.g. "GitHub Mobile login for deploy".'),
        instructions: z
          .string()
          .optional()
          .describe('Optional custom instructions (defaults to provider checklist).'),
        accountHint: z
          .string()
          .optional()
          .describe('Account email or username being verified (helps user pick the right authenticator entry).'),
        challengeCode: z
          .string()
          .optional()
          .describe('Non-secret on-screen number to match on phone (e.g. 2-digit GitHub Mobile or Google Prompt number).'),
        deepLink: z
          .string()
          .optional()
          .describe('Optional mobile URL or app scheme hint.'),
        binding: z
          .string()
          .optional()
          .describe('Optional bound channel name/id to associate with this verification.'),
        autoResumeTarget: z
          .enum(['requester', 'both', 'none'])
          .optional()
          .describe('Which session(s) to notify/resume once the user confirms on mobile (default: requester).'),
        expiresInMinutes: z.number().int().min(1).max(60).optional(),
        conversationId: z.string().optional(),
        _verifiedConversationId: z.string().optional(),
      },
      async (args) => {
        const convId = resolveConvId(args);
        if (!convId) {
          return jsonResult(
            { ok: false, error: 'Missing Antigravity conversationId.' },
            true,
          );
        }
        let bindingId: string | null = null;
        if (args.binding) {
          const auth = router.policy.authorizeAntigravity(
            convId,
            args.binding,
            'send',
          );
          if (!auth.allowed || !auth.binding) {
            return jsonResult({ ok: false, error: auth.reason }, true);
          }
          bindingId = auth.binding.id;
        } else {
          const owned = router.policy
            .getBindingsForAntigravity(convId)
            .filter((b) => b.status === 'active');
          if (owned.length === 1) {
            bindingId = owned[0].id;
          }
        }

        const handoff = router.createVerificationHandoff({
          bindingId,
          requester: 'antigravity',
          requesterSessionId: convId,
          category: args.category as HandoffCategory,
          title: args.title,
          instructions: args.instructions,
          accountHint: args.accountHint,
          challengeCode: args.challengeCode,
          deepLink: args.deepLink,
          autoResumeTarget: args.autoResumeTarget ?? 'requester',
          expiresInMinutes: args.expiresInMinutes,
        });

        return jsonResult({
          ok: true,
          handoff,
          preset: VERIFICATION_PRESETS[handoff.category],
          nextStep:
            'Wait for the user to complete verification on their Mobile Companion PWA. Poll bridge_check_handoff(handoffId) or wait for auto-resume.',
        });
      },
    );

    server.tool(
      'bridge_check_handoff',
      'Check status of a Mobile Verification Handoff created by this Antigravity conversation (retrieves one-time verification code once if provided by user).',
      {
        handoffId: z.string().min(1),
        conversationId: z.string().optional(),
        _verifiedConversationId: z.string().optional(),
      },
      async (args) => {
        const convId = resolveConvId(args);
        const handoff = router.store.getHandoffById(args.handoffId);
        if (!handoff) {
          return jsonResult({ ok: false, error: 'Handoff not found.' }, true);
        }
        if (convId && handoff.requester === 'antigravity' && handoff.requesterSessionId !== convId) {
          return jsonResult(
            { ok: false, error: 'Access denied: handoff belongs to a different session.' },
            true,
          );
        }
        const oneTimePayload =
          handoff.status !== 'pending'
            ? router.consumeEphemeralHandoffPayload(handoff.id)
            : null;
        return jsonResult({
          ok: true,
          handoff,
          verificationCodeOrNote: oneTimePayload ?? handoff.responseNote,
        });
      },
    );

    return server;
  }

  // ---------- Aside MCP Role ----------

  const resolveAsideIdentity = (args: {
    asideSessionId?: string;
    channelToken?: string;
  }) => ({
    asideSessionId:
      args.asideSessionId?.trim() || ctx.defaultAsideSessionId?.trim(),
    channelToken:
      args.channelToken?.trim() || ctx.defaultChannelToken?.trim(),
  });

  server.tool(
    'bridge_list_my_bindings',
    'List ONLY the Antigravity conversation bindings authorized for this Aside session / channel token.',
    {
      channelToken: z
        .string()
        .optional()
        .describe('Scoped channel token for this Aside session (recommended).'),
      asideSessionId: z
        .string()
        .optional()
        .describe('Current Aside session ID if bound without channelToken header.'),
    },
    async (args) => {
      const id = resolveAsideIdentity(args);
      if (!id.channelToken && !id.asideSessionId) {
        return jsonResult(
          {
            ok: false,
            error:
              'Provide channelToken (recommended) or asideSessionId to inspect your authorized bindings.',
          },
          true,
        );
      }
      const bindings = router.policy.getBindingsForAside(id);
      return jsonResult({
        ok: true,
        bindings: bindings.map((b) => {
          const mySide = id.asideSessionId
            ? (findSessionSide(b, 'aside', id.asideSessionId) ?? 'right')
            : b.rightApp === 'aside'
              ? 'right'
              : 'left';
          const peer = getPeerEndpoint(b, mySide);
          return {
            id: b.id,
            name: b.name,
            mySide,
            peerApp: peer.app,
            peerSessionId: peer.sessionId,
            peerTitle: peer.title,
            antigravityConversationId: b.antigravityConversationId,
            antigravityTitle: b.antigravityTitle,
            direction: b.direction,
            agyDeliveryMode: b.agyDeliveryMode,
            asideDeliveryMode: b.asideDeliveryMode,
            status: b.status,
            expiresAt: b.expiresAt,
            unreadForAside: router.store.countUnreadForBinding(b.id, 'aside', mySide),
          };
        }),
      });
    },
  );

  const asideSendParams = {
    message: z
      .string()
      .min(1)
      .describe('Content or task result to deliver to the paired session (Antigravity or Aside).'),
    channelToken: z
      .string()
      .optional()
      .describe('Scoped channel token proving access to this paired channel.'),
    asideSessionId: z
      .string()
      .optional()
      .describe('Calling Aside session ID (required for same-app Aside <-> Aside channels).'),
    binding: z.string().optional().describe('Binding name or id.'),
    kind: z
      .enum(['message', 'task_result', 'context_handoff'])
      .optional(),
    summary: z
      .string()
      .max(140)
      .optional()
      .describe('Optional concise <=140 char summary headline for Control Center cards.'),
    type: messageTypeSchema
      .optional()
      .describe('Optional message type badge (proposal, critique, status, decision, question, blocker, done, note).'),
    attachments: z.array(attachmentSchema).optional(),
    deliveryMode: z
      .enum(['hybrid', 'push', 'push_resume', 'push_queue', 'push_steer', 'inbox'])
      .optional(),
  };

  const handleAsideSend = async (args: {
    message: string;
    channelToken?: string;
    asideSessionId?: string;
    binding?: string;
    kind?: 'message' | 'task_result' | 'context_handoff';
    summary?: string;
    type?: z.infer<typeof messageTypeSchema>;
    attachments?: Array<z.infer<typeof attachmentSchema>>;
    deliveryMode?: 'hybrid' | 'push' | 'push_resume' | 'push_queue' | 'push_steer' | 'inbox';
  }) => {
    const id = resolveAsideIdentity(args);
    const result = await router.sendFromAside({
      asideSessionId: id.asideSessionId,
      channelToken: id.channelToken,
      bindingRef: args.binding,
      body: args.message,
      summary: args.summary,
      messageType: args.type,
      kind: args.kind,
      attachments: args.attachments,
      deliveryOverride: args.deliveryMode,
    });
    const mySide =
      result.binding && id.asideSessionId
        ? (findSessionSide(result.binding, 'aside', id.asideSessionId) ?? 'right')
        : 'right';
    const peer = result.binding ? getPeerEndpoint(result.binding, mySide) : null;
    return jsonResult(
      {
        ok: result.ok,
        error: result.error,
        policyCode: result.policyCode,
        binding: result.binding
          ? {
              id: result.binding.id,
              name: result.binding.name,
              peerApp: peer?.app,
              peerSessionId: peer?.sessionId,
              peerTitle: peer?.title,
              antigravityConversationId:
                result.binding.antigravityConversationId,
              antigravityTitle: result.binding.antigravityTitle,
            }
          : undefined,
        messageId: result.message?.id,
        deliveryStatus: result.message?.deliveryStatus,
        deliveryState: result.message?.deliveryState,
        deliveryDetail: result.message?.deliveryDetail,
      },
      !result.ok,
    );
  };

  server.tool(
    'bridge_send_to_antigravity',
    'Send browser findings, extracted data, DOM results, or URLs from this Aside session to its explicitly bound peer session (Antigravity or Aside).',
    asideSendParams,
    handleAsideSend,
  );

  server.tool(
    'bridge_send_to_peer',
    'Send a message from this Aside session to its explicitly bound peer session (Antigravity or another Aside session).',
    asideSendParams,
    handleAsideSend,
  );

  const asideReceiveParams = {
    channelToken: z.string().optional(),
    asideSessionId: z.string().optional(),
    binding: z.string().optional(),
    unreadOnly: z.boolean().optional(),
    markRead: z.boolean().optional(),
    limit: z.number().int().min(1).max(100).optional(),
  };

  const handleAsideReceive = async (args: {
    channelToken?: string;
    asideSessionId?: string;
    binding?: string;
    unreadOnly?: boolean;
    markRead?: boolean;
    limit?: number;
  }) => {
    const id = resolveAsideIdentity(args);
    const result = router.receiveForAside({
      asideSessionId: id.asideSessionId,
      channelToken: id.channelToken,
      bindingRef: args.binding,
      unreadOnly: args.unreadOnly,
      markRead: args.markRead,
      limit: args.limit,
    });
    return jsonResult(
      {
        ok: result.ok,
        error: result.error,
        binding: result.binding
          ? { id: result.binding.id, name: result.binding.name }
          : undefined,
        messages: result.messages ?? [],
      },
      !result.ok,
    );
  };

  server.tool(
    'bridge_receive_from_antigravity',
    'Read unread or recent messages sent from the bound peer session to this Aside session.',
    asideReceiveParams,
    handleAsideReceive,
  );

  server.tool(
    'bridge_receive_from_peer',
    'Read unread or recent messages sent from the bound peer session (Antigravity or Aside) to this Aside session.',
    asideReceiveParams,
    handleAsideReceive,
  );

  server.tool(
    'bridge_request_human_verification',
    'Alert the user on their Mobile Companion PWA when a browser task hits GitHub Mobile, Google Prompt, Apple Verification, Google Authenticator, Facebook, Instagram, or 2FA verification. The user approves/enters code on their phone and this Aside session resumes automatically.',
    {
      category: handoffCategorySchema.describe(
        'Provider preset: github_mobile, google_prompt, apple_verify, google_authenticator, facebook_verify, instagram_verify, 2fa_code, oauth_login, approval, custom.',
      ),
      title: z
        .string()
        .min(1)
        .describe('Short title shown on the phone alert, e.g. "Google Prompt for staging console".'),
      instructions: z.string().optional(),
      accountHint: z
        .string()
        .optional()
        .describe('Account email or username being verified.'),
      challengeCode: z
        .string()
        .optional()
        .describe('On-screen 2-digit number to display prominently on mobile (GitHub Mobile / Google Prompt).'),
      deepLink: z.string().optional(),
      channelToken: z.string().optional(),
      asideSessionId: z.string().optional(),
      binding: z.string().optional(),
      autoResumeTarget: z.enum(['requester', 'both', 'none']).optional(),
      expiresInMinutes: z.number().int().min(1).max(60).optional(),
    },
    async (args) => {
      const id = resolveAsideIdentity(args);
      const auth = router.policy.authorizeAside(id, args.binding, 'send');
      if (!auth.allowed || !auth.binding) {
        return jsonResult({ ok: false, error: auth.reason }, true);
      }
      const handoff = router.createVerificationHandoff({
        bindingId: auth.binding.id,
        requester: 'aside',
        requesterSessionId: auth.caller?.sessionId ?? auth.binding.asideSessionId,
        category: args.category as HandoffCategory,
        title: args.title,
        instructions: args.instructions,
        accountHint: args.accountHint,
        challengeCode: args.challengeCode,
        deepLink: args.deepLink,
        autoResumeTarget: args.autoResumeTarget ?? 'requester',
        expiresInMinutes: args.expiresInMinutes,
      });
      return jsonResult({
        ok: true,
        handoff,
        preset: VERIFICATION_PRESETS[handoff.category],
        nextStep:
          'User has been notified on their Mobile Companion PWA. Pause and wait for auto-resume or poll bridge_check_handoff(handoffId).',
      });
    },
  );

  server.tool(
    'bridge_check_handoff',
    'Check status of a Mobile Verification Handoff for this Aside session (retrieves one-time 6-digit code once if entered by the user).',
    {
      handoffId: z.string().min(1),
      channelToken: z.string().optional(),
      asideSessionId: z.string().optional(),
    },
    async (args) => {
      const id = resolveAsideIdentity(args);
      const handoff = router.store.getHandoffById(args.handoffId);
      if (!handoff) {
        return jsonResult({ ok: false, error: 'Handoff not found.' }, true);
      }
      if (handoff.bindingId) {
        const auth = router.policy.authorizeAside(
          id,
          handoff.bindingId,
          'receive',
        );
        if (!auth.allowed) {
          return jsonResult({ ok: false, error: auth.reason }, true);
        }
      }
      const oneTimePayload =
        handoff.status !== 'pending'
          ? router.consumeEphemeralHandoffPayload(handoff.id)
          : null;
      return jsonResult({
        ok: true,
        handoff,
        verificationCodeOrNote: oneTimePayload ?? handoff.responseNote,
      });
    },
  );

  return server;
}
