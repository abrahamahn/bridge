import { extractLastTurnPromptFromInspect } from '../adapters/aside.js';
import {
  hasTrailingBridgeDoneMarker,
  type BridgeInitiatedTurn,
  type BridgeRouter,
} from './router.js';
import type { BindingSide, HandoffCategory, SessionBinding } from '../types.js';
import {
  directionAllowsSendFromSide,
  getEndpointsForApp,
} from './endpoints.js';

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

  constructor(
    private readonly router: BridgeRouter,
    private readonly intervalMs = 5000,
    private readonly options: {
      seedBaselinesOnFirstPoll?: boolean;
      autoRelayReplies?: boolean;
    } = {},
  ) {}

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

  async pollOnce(): Promise<{ verificationsCreated: number; repliesRelayed: number }> {
    if (this.running) return { verificationsCreated: 0, repliesRelayed: 0 };
    if (!this.router.aside.getBinaryPath()) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    const activeBindings = this.router.store
      .listBindings({ status: 'active' })
      .filter((b) => !this.router.policy.isExpired(b));
    if (activeBindings.length === 0) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    this.running = true;
    let verificationsCreated = 0;
    let repliesRelayed = 0;
    try {
      // Group active bindings by every Aside endpoint so we inspect each session once per tick
      // (supports both cross-app Antigravity <-> Aside and same-app Aside <-> Aside channels)
      const byAside = new Map<
        string,
        Array<{ binding: SessionBinding; side: BindingSide; title: string }>
      >();
      for (const b of activeBindings) {
        for (const ep of getEndpointsForApp(b, 'aside')) {
          const list = byAside.get(ep.sessionId) ?? [];
          list.push({ binding: b, side: ep.side, title: ep.title });
          byAside.set(ep.sessionId, list);
        }
      }

      for (const [asideSessionId, entries] of byAside.entries()) {
        const res = await this.inspectAsideSession(asideSessionId, entries);
        verificationsCreated += res.verificationsCreated;
        repliesRelayed += res.repliesRelayed;
      }
    } finally {
      this.running = false;
    }
    return { verificationsCreated, repliesRelayed };
  }

  private async inspectAsideSession(
    asideSessionId: string,
    entries: Array<{ binding: SessionBinding; side: BindingSide; title: string }>,
  ): Promise<{ verificationsCreated: number; repliesRelayed: number }> {
    const inspected = await this.router.aside.inspectSession(asideSessionId);
    if (!inspected.ok) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    const sessionObj = inspected.session ?? {};
    const status = String(sessionObj.status ?? '').toLowerCase();
    if (status === 'archived' || status === 'deleted') {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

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

    // 2. Two-way automatic Aside reply sync (zero Aside MCP required!)
    const prev = this.baselines.get(asideSessionId);
    const seedOnFirst = this.options.seedBaselinesOnFirstPoll !== false;
    const autoRelay = this.options.autoRelayReplies !== false;
    const promptInfo = extractLastTurnPromptFromInspect(inspected);
    const persistedOwner = this.router.getBridgeInitiatedAsideTurn(asideSessionId);

    // G17: Across a relay restart (when in-memory `prev` is empty), check if a persisted
    // SQLite turn owner already exists with a different answer/revision than its pre-turn
    // baseline so an in-flight reply is NEVER silently swallowed by `seedOnFirst`!
    const restartPendingAnswer =
      !prev &&
      Boolean(answer) &&
      status !== 'running' &&
      persistedOwner !== null &&
      ((persistedOwner.baselineAnswer !== null && answer !== persistedOwner.baselineAnswer) ||
        (revision !== null &&
          persistedOwner.baselineRevision !== null &&
          revision !== persistedOwner.baselineRevision) ||
        (persistedOwner.baselineAnswer === null &&
          persistedOwner.baselineRevision === null));

    if (!prev && !restartPendingAnswer) {
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
      if (seedOnFirst) {
        // Record baseline without replaying old pre-existing answers from before startup
        return { verificationsCreated, repliesRelayed };
      }
    }

    const answerChanged =
      restartPendingAnswer ||
      (Boolean(answer) &&
        (!prev ||
          answer !== prev.answer ||
          (revision !== null && prev.revision !== null && revision !== prev.revision)));

    // Only relay finished replies (not partial text while still running)
    if (
      autoRelay &&
      answerChanged &&
      status !== 'running' &&
      !this.router.hasSeenAsideAnswer(asideSessionId, answer)
    ) {
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.recordAsideSessionBaseline(asideSessionId, revision, answer || null);
      this.router.markAsideAnswerSeen(asideSessionId, answer);

      // G17 + G16: Determine single channel owner of this answered turn.
      // 1) If Aside `inspect` includes transcript text, derive owner strictly from `[Bridge msg <id>`
      //    at the very start of the user prompt that started this turn, verified in SQLite.
      // 2) Otherwise consume the persisted SQLite turn owner recorded before `session resume`.
      let originTurn: BridgeInitiatedTurn | null = null;
      if (promptInfo.hasTranscript) {
        if (promptInfo.bridgeMessageId) {
          const dbMsg = this.router.store.getMessageById(promptInfo.bridgeMessageId);
          const matchingBinding = dbMsg
            ? entries.find((e) => e.binding.id === dbMsg.bindingId)
            : undefined;
          const targetedThisSession =
            dbMsg &&
            matchingBinding &&
            (dbMsg.metadata?.targetSessionId === asideSessionId ||
              (!dbMsg.metadata?.targetSessionId &&
                (matchingBinding.binding.leftSessionId === asideSessionId ||
                  matchingBinding.binding.rightSessionId === asideSessionId)));
          const wasDelivered =
            dbMsg &&
            (dbMsg.deliveryState === 'started' ||
              dbMsg.deliveryState === 'delivered' ||
              dbMsg.deliveryState === 'handed_off' ||
              dbMsg.deliveryStatus !== 'queued');
          if (dbMsg && targetedThisSession && wasDelivered) {
            originTurn = {
              bindingId: dbMsg.bindingId,
              messageId: dbMsg.id,
              suppressAutoRelay:
                Boolean(dbMsg.metadata?.stopped) ||
                hasTrailingBridgeDoneMarker(dbMsg.body),
            };
          }
        }
        // Clear any stale persisted fallback owner if it matches this message
        if (
          persistedOwner &&
          (!promptInfo.bridgeMessageId ||
            persistedOwner.messageId === promptInfo.bridgeMessageId)
        ) {
          this.router.consumeBridgeInitiatedAsideTurn(asideSessionId);
        }
      } else {
        originTurn = this.router.consumeBridgeInitiatedAsideTurn(asideSessionId);
      }

      if (originTurn && !originTurn.suppressAutoRelay) {
        const match = entries.find((e) => e.binding.id === originTurn.bindingId);
        if (match && directionAllowsSendFromSide(match.binding.direction, match.side)) {
          const sent = await this.router.sendFromAside({
            asideSessionId,
            channelToken: match.binding.channelToken,
            bindingRef: match.binding.id,
            body: answer,
            kind: 'task_result',
            origin: 'watcher_auto',
          });
          if (sent.ok && !sent.held) {
            repliesRelayed++;
          }
        }
      }
    } else if (answerChanged && status !== 'running') {
      // Keep baseline up to date when already captured synchronously
      this.baselines.set(asideSessionId, { revision, answer });
    }

    return { verificationsCreated, repliesRelayed };
  }
}
