import {
  classifyAsideSessionLiveness,
  extractAssistantAnswersFromInspect,
  extractLastTurnPromptFromInspect,
} from '../adapters/aside.js';
import {
  hasTrailingBridgeDoneMarker,
  type BridgeRouter,
} from './router.js';
import type { BindingSide, HandoffCategory, SessionBinding } from '../types.js';
import {
  directionAllowsSendFromSide,
  getEndpointsForApp,
  messageTargetsSession,
} from './endpoints.js';

/**
 * G17: Extracts a `[re <msgId>]` tag placed alone on the very first line of an Aside answer.
 * Returns the matched message ID and the remaining reply body with the tag line stripped.
 */
export function extractAsideReplyTag(answer: string): {
  messageId: string;
  body: string;
} | null {
  const trimmed = answer.trim();
  const match = trimmed.match(/^`?\[re\s+(msg_[a-zA-Z0-9_-]+)\]`?[ \t]*(?:\r?\n|$)/i);
  if (!match) return null;
  const messageId = match[1];
  const body = trimmed.slice(match[0].length).trim();
  return { messageId, body };
}

export interface DetectedVerification {
  category: HandoffCategory;
  title: string;
  challengeCode: string | null;
  accountHint: string | null;
  instructions: string;
  fingerprint: string;
}

interface SessionBaseline {
  revision: number | null;
  answer: string;
}

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;

const WAITING_SIGNALS = [
  /waiting for (you|user|verification|approval|2fa|two-factor|login|sign[- ]?in)/i,
  /please (approve|confirm|verify|enter|provide|complete|tap|check)/i,
  /(?:verification|approval)\s+(?:is\s+)?(?:required|needed|pending)/i,
  /requires?\s+(?:your\s+)?(?:2fa|two[- ]factor|login|sign[- ]?in|security)?\s*verification/i,
  /approve (?:the )?(?:sign[- ]?in|login|request|prompt)/i,
  /check your (?:phone|device|app|authenticator)/i,
  /tap ["']?(?:yes|allow|approve|this was me)["']?/i,
  /enter (?:the )?(?:6[- ]digit |one[- ]time |security |verification )?code/i,
];

const FALSE_POSITIVE_SIGNALS = [
  /\brejected\s+2fa\b/i,
  /\b2fa\b.{0,40}\b(?:rejected|cancell?ed|not needed|false alarm)\b/i,
  /\b(?:marked as cancell?ed|never asked for a code|nothing here needed a sign[- ]?in|didn'?t come from this)\b/i,
];

function stripFencedCodeBlocks(text: string): string {
  return text.replace(/```[\s\S]*?```/g, ' ').replace(/\s+/g, ' ').trim();
}

function extractTwoDigitChallenge(text: string): string | null {
  const patterns = [
    /(?:number|code|tap|match|select|digits?)\s*(?:is|:|#)?\s*["'`*]?(\d{2})["'`*]?\b/i,
    /\b(\d{2})\b\s*(?:on your|in (?:the )?(?:github|google))/i,
  ];
  for (const re of patterns) {
    const m = text.match(re);
    if (m?.[1]) return m[1];
  }
  return null;
}

/**
 * Inspects free-form session status/answer text from an Aside session and
 * automatically classifies human-in-the-loop authentication prompts for
 * GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook,
 * Instagram, and generic 2FA/OAuth waits.
 */
export function detectVerificationPrompt(
  text: string,
): DetectedVerification | null {
  const cleaned = stripFencedCodeBlocks(text);
  if (!cleaned) return null;

  // Never trigger on replies explaining a cancelled, rejected, or unneeded 2FA prompt
  if (FALSE_POSITIVE_SIGNALS.some((re) => re.test(cleaned))) {
    return null;
  }

  // For long research/report answers, only inspect the tail where a genuine pause/ask would appear
  const scanTarget = cleaned.length > 1600 ? cleaned.slice(-500) : cleaned;
  const isWaiting = WAITING_SIGNALS.some((re) => re.test(scanTarget));
  if (!isWaiting) return null;

  const accountHint = scanTarget.match(EMAIL_RE)?.[0] ?? null;
  const snippet = scanTarget.slice(0, 320);

  let category: HandoffCategory | null = null;
  let title = '';
  let challengeCode: string | null = null;

  if (/github\s*mobile|github\b.*(?:2fa|verify|verification|device|approve|digits?)/i.test(scanTarget)) {
    category = 'github_mobile';
    challengeCode = extractTwoDigitChallenge(scanTarget);
    title = challengeCode
      ? `GitHub Mobile sign-in (match ${challengeCode})`
      : 'GitHub Mobile verification';
  } else if (/google\s*authenticator|\bgauth\b|\btotp\b.*google/i.test(scanTarget)) {
    category = 'google_authenticator';
    title = 'Google Authenticator 6-digit code';
  } else if (/google\b.*(?:prompt|yes,?\s*it'?s\s*me|tap|phone|device|verify|2-step|sign[- ]?in)/i.test(scanTarget)) {
    category = 'google_prompt';
    challengeCode = extractTwoDigitChallenge(scanTarget);
    title = challengeCode
      ? `Google Prompt (tap ${challengeCode})`
      : 'Google Prompt verification';
  } else if (/apple\s*(?:id|account)?\b.*(?:verify|verification|trusted device|allow|code|2fa|sign[- ]?in)/i.test(scanTarget)) {
    category = 'apple_verify';
    title = 'Apple Trusted Device verification';
  } else if (/facebook\b.*(?:verify|verification|approve|login|2fa|code|notification|check)/i.test(scanTarget)) {
    category = 'facebook_verify';
    title = 'Facebook login verification';
  } else if (/instagram\b.*(?:verify|verification|this was me|approve|login|2fa|code|security)/i.test(scanTarget)) {
    category = 'instagram_verify';
    title = 'Instagram login verification';
  } else if (/authenticator|two[- ]factor|2fa|one[- ]time (code|passcode|password)|otp/i.test(scanTarget)) {
    category = '2fa_code';
    title = '2FA verification code required';
  } else {
    return null;
  }

  const fingerprint = `${category}|${challengeCode ?? ''}|${scanTarget.slice(0, 140)}`;
  return {
    category,
    title,
    challengeCode,
    accountHint,
    instructions: snippet,
    fingerprint,
  };
}

/**
 * Watches active bound Aside sessions to:
 *  1. Auto-detect human verification prompts (GitHub Mobile, Google Prompt,
 *     Apple, Google Authenticator, Facebook, Instagram) and push mobile cards.
 *  2. Auto-relay NEW finished Aside answers back to Relay Chat + the bound
 *     Antigravity conversation with ZERO MCP setup required inside Aside.
 */
export class VerificationAutoWatcher {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly seenVerificationFp = new Map<string, string>();
  private readonly baselines = new Map<string, SessionBaseline>();
  private readonly rejectedReplyTags = new Set<string>();
  private readonly unmatchedIdleTicks = new Map<string, number>();
  /** G94: Tracks message IDs for which a one-time unmatched-reply resend hint was sent to Aside. */
  private readonly unmatchedHintSentForMsgIds = new Set<string>();
  private readonly lastRelayFailureKey = new Map<string, string>();
  /** G17: Saved verified replies whose `sendFromAside` failed, so a subsequent Aside turn never overwrites them. */
  private readonly pendingFailedReplies = new Map<
    string,
    { messageId: string; asideSessionId: string; bindingId: string; replyBody: string }
  >();
  /** G71: Consecutive confirmed dead-liveness polls per `<app>:<sessionId>` before invalidating. */
  private readonly deadLivenessStreak = new Map<string, { count: number; reason: string }>();
  /** G75: Apps currently inside a mass-failure circuit-breaker outage (dedup audit logging). */
  private readonly activeMassFailureApps = new Set<'aside' | 'antigravity'>();
  private readonly minConsecutiveDeadChecks: number;
  private readonly unmatchedOwnerGraceTicks: number;
  private readonly notifyAsideOnUnmatched: boolean;

  constructor(
    private readonly router: BridgeRouter,
    private readonly intervalMs = 5000,
    private readonly options: {
      seedBaselinesOnFirstPoll?: boolean;
      autoRelayReplies?: boolean;
      minConsecutiveDeadChecks?: number;
      /** G94: Idle polls to keep turn owner open before closing as unmatched (default 3). */
      unmatchedOwnerGraceTicks?: number;
      /** G94: Notify Aside once during grace period when latest answer lacked `[re msg_...]` (default true). */
      notifyAsideOnUnmatched?: boolean;
    } = {},
  ) {
    this.minConsecutiveDeadChecks = Math.max(1, options.minConsecutiveDeadChecks ?? 3);
    this.unmatchedOwnerGraceTicks = Math.max(1, options.unmatchedOwnerGraceTicks ?? 3);
    this.notifyAsideOnUnmatched = options.notifyAsideOnUnmatched !== false;
  }

  start(): void {
    if (this.timer) return;
    // Seed initial baselines immediately so pre-existing old answers aren't replayed,
    // while any new reply arriving after daemon start relays automatically.
    void this.pollOnce();
    this.timer = setInterval(() => {
      void this.pollOnce();
    }, this.intervalMs);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async pollOnce(): Promise<{
    verificationsCreated: number;
    repliesRelayed: number;
    bindingsInvalidated: number;
  }> {
    if (this.running) {
      return { verificationsCreated: 0, repliesRelayed: 0, bindingsInvalidated: 0 };
    }

    const trackedBindings = this.router.store
      .listBindings()
      .filter(
        (b) =>
          (b.status === 'active' || b.status === 'paused') &&
          !this.router.policy.isExpired(b),
      );
    if (trackedBindings.length === 0) {
      return { verificationsCreated: 0, repliesRelayed: 0, bindingsInvalidated: 0 };
    }

    this.running = true;
    let verificationsCreated = 0;
    let repliesRelayed = 0;
    let bindingsInvalidated = 0;
    try {
      // 1. Aside liveness + verification + auto-relay (inspect each bound Aside session once)
      if (this.router.aside.getBinaryPath()) {
        const byAside = new Map<
          string,
          Array<{ binding: SessionBinding; side: BindingSide; title: string }>
        >();
        for (const b of trackedBindings) {
          for (const ep of getEndpointsForApp(b, 'aside')) {
            const list = byAside.get(ep.sessionId) ?? [];
            list.push({ binding: b, side: ep.side, title: ep.title });
            byAside.set(ep.sessionId, list);
          }
        }

        if (byAside.size > 0) {
          // G71: Corroborate Aside liveness against `aside session list` and defer invalidations
          // until all bound Aside sessions are evaluated so a service outage trips the circuit breaker.
          const asideList = await this.router.aside.listSessions({ limit: 200 });
          const asideDeadCandidates: Array<{
            sessionId: string;
            reason: string;
            entries: Array<{ binding: SessionBinding; side: BindingSide; title: string }>;
          }> = [];
          const asideHealthyIds: string[] = [];

          for (const [asideSessionId, entries] of byAside.entries()) {
            const res = await this.inspectAsideSession(asideSessionId, entries, asideList);
            verificationsCreated += res.verificationsCreated;
            repliesRelayed += res.repliesRelayed;
            if (res.deadReason) {
              asideDeadCandidates.push({
                sessionId: asideSessionId,
                reason: res.deadReason,
                entries,
              });
            } else {
              asideHealthyIds.push(asideSessionId);
            }
          }

          bindingsInvalidated += this.applyConfirmedDeadCandidates(
            'aside',
            byAside.size,
            asideHealthyIds,
            asideDeadCandidates.map((c) => ({
              sessionId: c.sessionId,
              reason: c.reason,
              bindings: c.entries.map((e) => e.binding),
            })),
          );
        }
      }

      // 2. Antigravity liveness check (invalidate bindings whose conversation was archived/deleted)
      const byAgy = new Map<string, SessionBinding[]>();
      for (const b of trackedBindings) {
        // Re-check current status in case Aside check above already invalidated this binding
        const latest = this.router.store.getBindingById(b.id);
        if (!latest || (latest.status !== 'active' && latest.status !== 'paused')) {
          continue;
        }
        for (const ep of getEndpointsForApp(latest, 'antigravity')) {
          const list = byAgy.get(ep.sessionId) ?? [];
          list.push(latest);
          byAgy.set(ep.sessionId, list);
        }
      }

      if (byAgy.size > 0) {
        const activeIds = await this.router.antigravity.listActiveConversationIds(200);
        const agyDeadCandidates: Array<{
          sessionId: string;
          reason: string;
          bindings: SessionBinding[];
        }> = [];
        const agyHealthyIds: string[] = [];

        for (const [convId, bindings] of byAgy.entries()) {
          const live = await this.router.antigravity.checkConversationLiveness(
            convId,
            activeIds,
          );
          if (live.state === 'archived' || live.state === 'deleted') {
            agyDeadCandidates.push({
              sessionId: convId,
              reason: live.reason ?? `Antigravity conversation ${live.state}`,
              bindings,
            });
          } else {
            agyHealthyIds.push(convId);
          }
        }

        bindingsInvalidated += this.applyConfirmedDeadCandidates(
          'antigravity',
          byAgy.size,
          agyHealthyIds,
          agyDeadCandidates,
        );
      }
    } finally {
      this.running = false;
    }
    return { verificationsCreated, repliesRelayed, bindingsInvalidated };
  }

  /**
   * G71: Blast-radius circuit breaker + consecutive-check confirmation.
   * - If many sessions for the same app look dead simultaneously (all of >=2 sessions, or >=3
   *   sessions representing >=50% of tracked sessions), treat it as a service/API outage: clear
   *   streaks, record an audit warning, and invalidate ZERO bindings.
   * - Otherwise require `minConsecutiveDeadChecks` (default 3) consecutive confirmed dead polls
   *   per session before marking its bindings invalid, resetting the streak on any healthy/unknown poll.
   */
  private applyConfirmedDeadCandidates(
    app: 'aside' | 'antigravity',
    totalTrackedSessions: number,
    healthySessionIds: string[],
    deadCandidates: Array<{
      sessionId: string;
      reason: string;
      bindings: SessionBinding[];
    }>,
  ): number {
    for (const sid of healthySessionIds) {
      this.deadLivenessStreak.delete(`${app}:${sid}`);
    }
    const massFailure =
      deadCandidates.length > 0 &&
      ((totalTrackedSessions >= 2 && deadCandidates.length === totalTrackedSessions) ||
        (deadCandidates.length >= 3 && deadCandidates.length * 2 >= totalTrackedSessions));
    if (massFailure) {
      for (const c of deadCandidates) {
        this.deadLivenessStreak.delete(`${app}:${c.sessionId}`);
      }
      // G75: Log mass-failure circuit breaker ONCE when entering the outage state (not every poll).
      if (!this.activeMassFailureApps.has(app)) {
        this.activeMassFailureApps.add(app);
        this.router.store.recordAudit({
          eventType: 'liveness_mass_failure_aborted',
          actor: 'watcher',
          allowed: false,
          reason: `G71 circuit breaker: ${deadCandidates.length}/${totalTrackedSessions} ${app} sessions reported dead simultaneously — treating as service/API issue and invalidating 0 bindings.`,
          details: {
            app,
            deadCount: deadCandidates.length,
            totalTrackedSessions,
            sessionIds: deadCandidates.map((c) => c.sessionId),
          },
        });
      }
      return 0;
    }

    // G75: Log recovery ONCE when an app exits mass-failure state.
    if (this.activeMassFailureApps.delete(app)) {
      this.router.store.recordAudit({
        eventType: 'liveness_mass_failure_recovered',
        actor: 'watcher',
        allowed: true,
        reason: `G71 circuit breaker recovered for ${app} (${healthySessionIds.length}/${totalTrackedSessions} sessions healthy).`,
        details: {
          app,
          healthyCount: healthySessionIds.length,
          deadCount: deadCandidates.length,
          totalTrackedSessions,
        },
      });
    }

    if (deadCandidates.length === 0) return 0;

    let invalidated = 0;
    for (const c of deadCandidates) {
      const key = `${app}:${c.sessionId}`;
      const prev = this.deadLivenessStreak.get(key);
      const nextCount = (prev?.count ?? 0) + 1;
      this.deadLivenessStreak.set(key, { count: nextCount, reason: c.reason });
      if (nextCount < this.minConsecutiveDeadChecks) {
        continue;
      }
      const seenBindingIds = new Set<string>();
      for (const b of c.bindings) {
        if (seenBindingIds.has(b.id)) continue;
        seenBindingIds.add(b.id);
        const updated = this.router.invalidateBinding(b.id, c.reason, 'watcher');
        if (updated) invalidated += 1;
      }
      this.deadLivenessStreak.delete(key);
    }
    return invalidated;
  }

  /**
   * Inspects a single Aside session immediately (used by DeliveryWorker right before
   * starting a back-to-back turn so a previous turn's `[re <msgId>]` reply is never lost).
   */
  async inspectAsideSessionById(
    asideSessionId: string,
  ): Promise<{ verificationsCreated: number; repliesRelayed: number }> {
    if (!this.router.aside.getBinaryPath()) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }
    const activeBindings = this.router.store
      .listBindings({ status: 'active' })
      .filter((b) => !this.router.policy.isExpired(b));
    const entries: Array<{ binding: SessionBinding; side: BindingSide; title: string }> = [];
    for (const b of activeBindings) {
      for (const ep of getEndpointsForApp(b, 'aside')) {
        if (ep.sessionId === asideSessionId) {
          entries.push({ binding: b, side: ep.side, title: ep.title });
        }
      }
    }
    if (entries.length === 0) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }
    const res = await this.inspectAsideSession(asideSessionId, entries, null);
    return {
      verificationsCreated: res.verificationsCreated,
      repliesRelayed: res.repliesRelayed,
    };
  }

  private async inspectAsideSession(
    asideSessionId: string,
    allEntries: Array<{ binding: SessionBinding; side: BindingSide; title: string }>,
    liveList?: { sessions: Array<{ id: string; status?: string }>; error?: string } | null,
  ): Promise<{
    verificationsCreated: number;
    repliesRelayed: number;
    deadReason?: string;
  }> {
    const inspected = await this.router.aside.inspectSession(asideSessionId);
    const liveness = classifyAsideSessionLiveness(inspected, asideSessionId, liveList);
    if (liveness.state === 'archived' || liveness.state === 'deleted') {
      return {
        verificationsCreated: 0,
        repliesRelayed: 0,
        deadReason: liveness.reason ?? `Aside session ${liveness.state}`,
      };
    }

    if (!inspected.ok) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    // Only active bindings participate in verification handoffs and reply auto-relay
    const entries = allEntries.filter((e) => e.binding.status === 'active');
    if (entries.length === 0) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    const sessionObj = inspected.session ?? {};
    const status = String(sessionObj.status ?? '').toLowerCase();

    const revision =
      typeof sessionObj.transcriptRevision === 'number'
        ? sessionObj.transcriptRevision
        : null;
    const answer = (inspected.answer ?? '').trim();
    const extraTexts = [
      typeof sessionObj.lastMessage === 'string' ? sessionObj.lastMessage : '',
      typeof sessionObj.pendingQuestion === 'string'
        ? sessionObj.pendingQuestion
        : '',
      typeof sessionObj.question === 'string' ? sessionObj.question : '',
      typeof sessionObj.prompt === 'string' ? sessionObj.prompt : '',
    ]
      .map((t) => t.trim())
      .filter(Boolean);

    const combined = [answer, ...extraTexts].filter(Boolean).join('\n');
    let verificationsCreated = 0;
    let repliesRelayed = 0;

    // 1. Always check for waiting verification prompts (even on first poll!)
    if (combined) {
      const detected = detectVerificationPrompt(combined);
      if (detected) {
        const prevFp = this.seenVerificationFp.get(asideSessionId);
        if (prevFp !== detected.fingerprint) {
          const primary = entries[0];
          const existingPending = this.router.store.listHandoffs({
            status: 'pending',
            bindingId: primary.binding.id,
            limit: 5,
          });
          if (existingPending.length === 0) {
            this.seenVerificationFp.set(asideSessionId, detected.fingerprint);
            this.router.createVerificationHandoff({
              bindingId: primary.binding.id,
              requester: 'aside',
              requesterSessionId: asideSessionId,
              category: detected.category,
              title: `${detected.title} (${primary.title || primary.binding.name})`,
              instructions: detected.instructions,
              accountHint: detected.accountHint,
              challengeCode: detected.challengeCode,
              autoResumeTarget: 'requester',
            });
            verificationsCreated++;
          }
        }
      }
    }

    // 2. Two-way automatic Aside reply sync (G17: strict `[re <msgId>]` / DB-verified attribution)
    const prev = this.baselines.get(asideSessionId);
    const seedOnFirst = this.options.seedBaselinesOnFirstPoll !== false;
    const autoRelay = this.options.autoRelayReplies !== false;
    const promptInfo = extractLastTurnPromptFromInspect(inspected);
    const persistedOwner = this.router.getBridgeInitiatedAsideTurn(asideSessionId);

    const resolveVerifiedDbMessage = (msgId: string) => {
      if (this.router.store.isAsideMessageAnswered(msgId)) {
        return { status: 'already_answered' as const };
      }
      const dbMsg = this.router.store.getMessageById(msgId);
      if (!dbMsg) {
        return { status: 'invalid' as const, reason: 'message_not_found' };
      }
      const match = entries.find((e) => e.binding.id === dbMsg.bindingId);
      if (!match) {
        return { status: 'invalid' as const, reason: 'binding_not_active_on_session' };
      }
      const targetsSession =
        dbMsg.metadata?.targetSessionId === asideSessionId ||
        messageTargetsSession(match.binding, dbMsg, match.side, false);
      if (!targetsSession) {
        return { status: 'invalid' as const, reason: 'wrong_target_session' };
      }
      const isInFlightTurn =
        persistedOwner !== null &&
        (persistedOwner.messageId === dbMsg.id ||
          (Array.isArray(dbMsg.metadata?.batchMessageIds) &&
            persistedOwner.messageId !== null &&
            (dbMsg.metadata.batchMessageIds as unknown[]).includes(
              persistedOwner.messageId,
            )));
      const wasDelivered =
        isInFlightTurn ||
        dbMsg.deliveryState === 'started' ||
        dbMsg.deliveryState === 'delivered' ||
        dbMsg.deliveryState === 'handed_off' ||
        (dbMsg.deliveryState === null &&
          dbMsg.deliveryStatus !== 'queued' &&
          !dbMsg.metadata?.heldReason);
      if (!wasDelivered) {
        return { status: 'invalid' as const, reason: 'message_not_delivered' };
      }
      return { status: 'valid' as const, dbMsg, match };
    };

    const relayVerifiedAnswer = async (
      dbMsg: NonNullable<ReturnType<BridgeRouter['store']['getMessageById']>>,
      match: { binding: SessionBinding; side: BindingSide; title: string },
      replyBody: string,
    ) => {
      const batchIdsRaw = Array.isArray(dbMsg.metadata?.batchMessageIds)
        ? (dbMsg.metadata.batchMessageIds as unknown[]).filter(
            (v): v is string => typeof v === 'string' && v.length > 0,
          )
        : [];
      const idsToMark = Array.from(new Set([dbMsg.id, ...batchIdsRaw]));

      const suppressAutoRelay =
        Boolean(dbMsg.metadata?.stopped) || hasTrailingBridgeDoneMarker(dbMsg.body);
      const shouldRelay =
        !suppressAutoRelay &&
        replyBody.length > 0 &&
        directionAllowsSendFromSide(match.binding.direction, match.side);

      // G17: Send FIRST; NEVER mark answered or consume the turn if sendFromAside fails.
      // Save the verified reply body in memory + SQLite metadata so even if a subsequent Aside turn
      // completes (or the relay restarts) before retry, the reply text is NEVER lost!
      if (shouldRelay) {
        const sent = await this.router.sendFromAside({
          asideSessionId,
          channelToken: match.binding.channelToken,
          bindingRef: match.binding.id,
          body: replyBody,
          kind: 'task_result',
          origin: 'watcher_auto',
        });
        if (!sent.ok) {
          const errReason = sent.error ?? 'Unknown relay error';
          this.pendingFailedReplies.set(dbMsg.id, {
            messageId: dbMsg.id,
            asideSessionId,
            bindingId: dbMsg.bindingId,
            replyBody,
          });
          if (dbMsg.metadata?.pendingAsideReply !== replyBody) {
            const nextMeta = {
              ...(dbMsg.metadata ?? {}),
              pendingAsideReply: replyBody,
            };
            this.router.store.updateMessageMetadata(dbMsg.id, nextMeta);
            dbMsg.metadata = nextMeta;
          }
          const failKey = `${dbMsg.id}|${errReason}`;
          if (this.lastRelayFailureKey.get(dbMsg.id) !== failKey) {
            this.lastRelayFailureKey.set(dbMsg.id, failKey);
            const updated = this.router.store.updateDelivery(dbMsg.id, {
              deliveryDetail: `Reply relay failed (saved for retry): ${errReason}`,
            });
            if (updated) this.router.emitEvent('message:updated', updated);
            this.router.store.recordAudit({
              eventType: 'aside_reply_relay_failed',
              actor: 'watcher',
              sessionId: asideSessionId,
              bindingId: dbMsg.bindingId,
              allowed: false,
              reason: `Failed to relay verified reply for ${dbMsg.id} (saved for retry): ${errReason}`,
              details: { messageId: dbMsg.id, error: errReason },
            });
          }
          return;
        }
        this.pendingFailedReplies.delete(dbMsg.id);
        if (dbMsg.metadata?.pendingAsideReply !== undefined) {
          const nextMeta = { ...(dbMsg.metadata ?? {}) };
          delete nextMeta.pendingAsideReply;
          this.router.store.updateMessageMetadata(dbMsg.id, nextMeta);
          dbMsg.metadata = nextMeta;
        }
        this.lastRelayFailureKey.delete(dbMsg.id);
        if (!sent.held) {
          repliesRelayed++;
        }
      }

      this.router.store.markAsideMessagesAnswered(
        idsToMark,
        asideSessionId,
        dbMsg.bindingId,
      );
      if (
        persistedOwner &&
        (!persistedOwner.messageId || idsToMark.includes(persistedOwner.messageId))
      ) {
        this.router.consumeBridgeInitiatedAsideTurn(asideSessionId);
      }
      this.unmatchedIdleTicks.delete(asideSessionId);
      // Mark ALL messages in the coalesced batch as `delivered` (not only the tail message!)
      for (const mid of idsToMark) {
        const row = mid === dbMsg.id ? dbMsg : this.router.store.getMessageById(mid);
        if (row && (row.deliveryState === 'started' || row.deliveryState === 'handed_off')) {
          const updated = this.router.store.updateDelivery(row.id, {
            deliveryState: 'delivered',
            deliveryStatus: 'delivered',
            deliveryDetail: 'Delivered and replied via [re] reply tag.',
          });
          if (updated) this.router.emitEvent('message:updated', updated);
        }
      }
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
    };

    // G17: Retry any previously saved verified replies for this session BEFORE inspecting
    // the latest answer, so a newer Aside turn never causes an earlier failed reply to be lost!
    if (autoRelay) {
      // Also recover any saved `pendingAsideReply` rows from SQLite after a relay restart
      for (const entry of entries) {
        const recent = this.router.store.listMessages({
          bindingId: entry.binding.id,
          limit: 25,
        });
        for (const m of recent) {
          if (
            typeof m.metadata?.pendingAsideReply === 'string' &&
            m.metadata.pendingAsideReply.length > 0 &&
            !this.router.store.isAsideMessageAnswered(m.id) &&
            !this.pendingFailedReplies.has(m.id)
          ) {
            this.pendingFailedReplies.set(m.id, {
              messageId: m.id,
              asideSessionId,
              bindingId: m.bindingId,
              replyBody: m.metadata.pendingAsideReply,
            });
          }
        }
      }
      const savedForSession = Array.from(this.pendingFailedReplies.values()).filter(
        (p) => p.asideSessionId === asideSessionId,
      );
      for (const saved of savedForSession) {
        const verified = resolveVerifiedDbMessage(saved.messageId);
        if (verified.status === 'valid') {
          await relayVerifiedAnswer(verified.dbMsg, verified.match, saved.replyBody);
        } else if (verified.status === 'already_answered') {
          this.pendingFailedReplies.delete(saved.messageId);
        }
      }
    }

    if (autoRelay && status !== 'running' && (Boolean(answer) || promptInfo.hasTranscript)) {
      // G94: When Aside exposes multi-turn transcript/messages history, scan EVERY assistant answer
      // oldest -> newest so a tagged `[re msg_...]` reply is NEVER hidden by a second untagged turn
      // finishing in the same poll window (and untagged answers are NEVER relayed!).
      const history = extractAssistantAnswersFromInspect(inspected);
      if (history.hasMultiAnswerHistory && history.answers.length > 0) {
        let matchedAnyTag = false;
        for (const histAns of history.answers) {
          const histTag = extractAsideReplyTag(histAns);
          if (!histTag) continue;
          const verified = resolveVerifiedDbMessage(histTag.messageId);
          if (verified.status === 'valid') {
            matchedAnyTag = true;
            await relayVerifiedAnswer(verified.dbMsg, verified.match, histTag.body);
          } else if (verified.status === 'invalid') {
            const rejKey = `${asideSessionId}|${histTag.messageId}`;
            if (!this.rejectedReplyTags.has(rejKey)) {
              this.rejectedReplyTags.add(rejKey);
              this.router.store.recordAudit({
                eventType: 'aside_reply_tag_rejected',
                actor: 'watcher',
                sessionId: asideSessionId,
                allowed: false,
                reason: `Rejected [re ${histTag.messageId}] reply tag (${verified.reason}); answer not relayed.`,
                details: { messageId: histTag.messageId, reason: verified.reason },
              });
            }
          }
        }
        if (matchedAnyTag) {
          this.baselines.set(asideSessionId, { revision, answer });
          this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
          return { verificationsCreated, repliesRelayed };
        }
      }

      if (answer) {
        const replyTag = extractAsideReplyTag(answer);
        if (replyTag) {
          const verified = resolveVerifiedDbMessage(replyTag.messageId);
          if (verified.status === 'valid') {
            await relayVerifiedAnswer(verified.dbMsg, verified.match, replyTag.body);
            return { verificationsCreated, repliesRelayed };
          }
          if (verified.status === 'invalid') {
            const rejKey = `${asideSessionId}|${replyTag.messageId}`;
            if (!this.rejectedReplyTags.has(rejKey)) {
              this.rejectedReplyTags.add(rejKey);
              this.router.store.recordAudit({
                eventType: 'aside_reply_tag_rejected',
                actor: 'watcher',
                sessionId: asideSessionId,
                allowed: false,
                reason: `Rejected [re ${replyTag.messageId}] reply tag (${verified.reason}); answer not relayed.`,
                details: { messageId: replyTag.messageId, reason: verified.reason },
              });
            }
          }
          this.baselines.set(asideSessionId, { revision, answer });
          this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
          return { verificationsCreated, repliesRelayed };
        }
      }

      // Transcript-present fallback (for any Aside build that includes user prompt transcript):
      // attribute strictly from `[Bridge msg <id>` at the start of the user prompt, verified in SQLite.
      if (answer && promptInfo.hasTranscript && promptInfo.bridgeMessageId) {
        const verified = resolveVerifiedDbMessage(promptInfo.bridgeMessageId);
        const answerChanged =
          !prev ||
          !seedOnFirst ||
          answer !== prev.answer ||
          (revision !== null && prev.revision !== null && revision !== prev.revision);
        if (verified.status === 'valid' && answerChanged) {
          await relayVerifiedAnswer(verified.dbMsg, verified.match, answer);
          return { verificationsCreated, repliesRelayed };
        }
        if (
          persistedOwner &&
          persistedOwner.messageId === promptInfo.bridgeMessageId
        ) {
          this.router.consumeBridgeInitiatedAsideTurn(asideSessionId);
        }
        this.baselines.set(asideSessionId, { revision, answer });
        this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
        return { verificationsCreated, repliesRelayed };
      }

      // G17 + G94 Fail-Closed with Grace Period:
      // No `[re <msgId>]` tag and no transcript match -> NEVER relay untagged text!
      // When Aside only exposes the latest answer (no multi-turn history), keep the turn owner
      // open for `unmatchedOwnerGraceTicks` polls and notify the Aside session ONCE so it can
      // resend if a second turn overwrote its tagged reply between polls.
      if (persistedOwner) {
        const ownerMsg = persistedOwner.messageId
          ? this.router.store.getMessageById(persistedOwner.messageId)
          : null;
        const turnAlreadyStarted =
          !ownerMsg || ownerMsg.deliveryState === 'started' || ownerMsg.deliveryState === 'delivered';
        const answerDiffersFromBaseline = answer !== persistedOwner.baselineAnswer;
        const ticks = turnAlreadyStarted
          ? (this.unmatchedIdleTicks.get(asideSessionId) ?? 0) + 1
          : 0;
        if (turnAlreadyStarted) {
          this.unmatchedIdleTicks.set(asideSessionId, ticks);
        }
        const effectiveGrace = answerDiffersFromBaseline
          ? this.unmatchedOwnerGraceTicks
          : Math.max(2, this.unmatchedOwnerGraceTicks);

        if (
          turnAlreadyStarted &&
          ticks < effectiveGrace &&
          answerDiffersFromBaseline &&
          persistedOwner.messageId &&
          !persistedOwner.suppressAutoRelay &&
          !this.router.store.isAsideMessageAnswered(persistedOwner.messageId) &&
          !this.unmatchedHintSentForMsgIds.has(persistedOwner.messageId)
        ) {
          this.unmatchedHintSentForMsgIds.add(persistedOwner.messageId);
          const ownerBinding = this.router.store.getBindingById(persistedOwner.bindingId);
          const channelLabel = ownerBinding?.name ?? persistedOwner.bindingId;
          const updated = this.router.store.updateDelivery(persistedOwner.messageId, {
            deliveryDetail: `Waiting in grace window: Aside answer lacked [re ${persistedOwner.messageId}] tag; notified Aside to resend if a later turn replaced it.`,
          });
          if (updated) this.router.emitEvent('message:updated', updated);
          if (this.notifyAsideOnUnmatched && this.router.aside.getBinaryPath()) {
            const resendHint =
              `[Bridge Notice: Your reply for msg ${persistedOwner.messageId} on channel "${channelLabel}" was not matched ` +
              `(either it lacked \`[re ${persistedOwner.messageId}]\` on line 1, or a later turn replaced the latest answer before Bridge polled). ` +
              `If you already replied for ${persistedOwner.messageId}, please resend it starting with \`[re ${persistedOwner.messageId}]\` alone on line 1 ` +
              `(or call bridge_send_to_antigravity). Otherwise you can ignore this notice.]`;
            await this.router.aside
              .run(
                ['session', 'resume', '--json', '--timeout', '5s', asideSessionId, resendHint],
                15_000,
              )
              .catch(() => undefined);
          }
        } else if (turnAlreadyStarted && ticks >= effectiveGrace) {
          if (
            persistedOwner.messageId &&
            !this.router.store.isAsideMessageAnswered(persistedOwner.messageId)
          ) {
            const batchIdsRaw = Array.isArray(ownerMsg?.metadata?.batchMessageIds)
              ? (ownerMsg!.metadata!.batchMessageIds as unknown[]).filter(
                  (v): v is string => typeof v === 'string' && v.length > 0,
                )
              : [];
            const idsToMark = Array.from(
              new Set([persistedOwner.messageId, ...batchIdsRaw]),
            );
            for (const mid of idsToMark) {
              const updated = this.router.store.updateDelivery(mid, {
                deliveryState: 'delivered',
                deliveryStatus: 'delivered',
                deliveryDetail:
                  'No matched reply (Aside answer lacked [re msg_...] tag; not relayed to protect private turns).',
              });
              if (updated) this.router.emitEvent('message:updated', updated);
            }
            this.router.store.recordAudit({
              eventType: 'aside_reply_unmatched',
              actor: 'watcher',
              sessionId: asideSessionId,
              bindingId: persistedOwner.bindingId,
              allowed: false,
              reason: `Aside finished without a [re ${persistedOwner.messageId}] tag after grace window; skipped relay to prevent private-turn leak.`,
              details: { messageId: persistedOwner.messageId },
            });
          }
          this.unmatchedIdleTicks.delete(asideSessionId);
          this.router.consumeBridgeInitiatedAsideTurn(asideSessionId);
        }
      } else {
        this.unmatchedIdleTicks.delete(asideSessionId);
      }
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
      return { verificationsCreated, repliesRelayed };
    }

    if (status === 'running') {
      this.unmatchedIdleTicks.delete(asideSessionId);
    }

    if (!prev || status !== 'running') {
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
    }

    return { verificationsCreated, repliesRelayed };
  }
}
