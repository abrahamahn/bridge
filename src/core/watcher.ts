import type { BridgeRouter } from './router.js';
import type { HandoffCategory, SessionBinding } from '../types.js';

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
  /verification (required|code|prompt|needed|pending)/i,
  /two[- ]factor|2fa|multi[- ]factor|mfa|one[- ]time (code|passcode|password)/i,
  /approve (the )?(sign[- ]?in|login|request|prompt)/i,
  /check your (phone|device|app|authenticator)/i,
  /tap (yes|allow|approve|this was me)/i,
];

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
  const cleaned = text.trim();
  if (!cleaned) return null;

  const isWaiting = WAITING_SIGNALS.some((re) => re.test(cleaned));
  if (!isWaiting) return null;

  const accountHint = cleaned.match(EMAIL_RE)?.[0] ?? null;
  const snippet = cleaned.slice(0, 320);

  let category: HandoffCategory | null = null;
  let title = '';
  let challengeCode: string | null = null;

  if (/github\s*mobile|github\b.*(?:2fa|verify|verification|device|approve|digits?)/i.test(cleaned)) {
    category = 'github_mobile';
    challengeCode = extractTwoDigitChallenge(cleaned);
    title = challengeCode
      ? `GitHub Mobile sign-in (match ${challengeCode})`
      : 'GitHub Mobile verification';
  } else if (/google\s*authenticator|\bgauth\b|\btotp\b.*google/i.test(cleaned)) {
    category = 'google_authenticator';
    title = 'Google Authenticator 6-digit code';
  } else if (/google\b.*(?:prompt|yes,?\s*it'?s\s*me|tap|phone|device|verify|2-step|sign[- ]?in)/i.test(cleaned)) {
    category = 'google_prompt';
    challengeCode = extractTwoDigitChallenge(cleaned);
    title = challengeCode
      ? `Google Prompt (tap ${challengeCode})`
      : 'Google Prompt verification';
  } else if (/apple\s*(?:id|account)?\b.*(?:verify|verification|trusted device|allow|code|2fa|sign[- ]?in)/i.test(cleaned)) {
    category = 'apple_verify';
    title = 'Apple Trusted Device verification';
  } else if (/facebook\b.*(?:verify|verification|approve|login|2fa|code|notification|check)/i.test(cleaned)) {
    category = 'facebook_verify';
    title = 'Facebook login verification';
  } else if (/instagram\b.*(?:verify|verification|this was me|approve|login|2fa|code|security)/i.test(cleaned)) {
    category = 'instagram_verify';
    title = 'Instagram login verification';
  } else if (/authenticator|two[- ]factor|2fa|one[- ]time (code|passcode|password)|otp/i.test(cleaned)) {
    category = '2fa_code';
    title = '2FA verification code required';
  } else {
    return null;
  }

  const fingerprint = `${category}|${challengeCode ?? ''}|${cleaned.slice(0, 140)}`;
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

    const activeBindings = this.router.store.listBindings({ status: 'active' });
    if (activeBindings.length === 0) {
      return { verificationsCreated: 0, repliesRelayed: 0 };
    }

    this.running = true;
    let verificationsCreated = 0;
    let repliesRelayed = 0;
    try {
      // Group active bindings by asideSessionId so we inspect each session once per tick
      const byAside = new Map<string, SessionBinding[]>();
      for (const b of activeBindings) {
        const list = byAside.get(b.asideSessionId) ?? [];
        list.push(b);
        byAside.set(b.asideSessionId, list);
      }

      for (const [asideSessionId, bindings] of byAside.entries()) {
        const res = await this.inspectAsideSession(asideSessionId, bindings);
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
    bindings: SessionBinding[],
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
          const primaryBinding = bindings[0];
          const existingPending = this.router.store.listHandoffs({
            status: 'pending',
            bindingId: primaryBinding.id,
            limit: 5,
          });
          if (existingPending.length === 0) {
            this.seenVerificationFp.set(asideSessionId, detected.fingerprint);
            this.router.createVerificationHandoff({
              bindingId: primaryBinding.id,
              requester: 'aside',
              requesterSessionId: asideSessionId,
              category: detected.category,
              title: `${detected.title} (${primaryBinding.asideTitle || primaryBinding.name})`,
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

    if (!prev) {
      this.baselines.set(asideSessionId, { revision, answer });
      if (seedOnFirst) {
        // Record baseline without replaying old pre-existing answers from before startup
        return { verificationsCreated, repliesRelayed };
      }
    }

    const answerChanged =
      Boolean(answer) &&
      (!prev ||
        answer !== prev.answer ||
        (revision !== null && prev.revision !== null && revision !== prev.revision));

    // Only relay finished replies (not partial text while still running)
    if (
      autoRelay &&
      answerChanged &&
      status !== 'running' &&
      !this.router.hasSeenAsideAnswer(asideSessionId, answer)
    ) {
      this.baselines.set(asideSessionId, { revision, answer });
      this.router.markAsideAnswerSeen(asideSessionId, answer);

      for (const binding of bindings) {
        if (binding.direction === 'agy_to_aside') continue;
        const sent = await this.router.sendFromAside({
          channelToken: binding.channelToken,
          body: answer,
          kind: 'task_result',
        });
        if (sent.ok) {
          repliesRelayed++;
        }
      }
    } else if (answerChanged && status !== 'running') {
      // Keep baseline up to date when already captured synchronously
      this.baselines.set(asideSessionId, { revision, answer });
    }

    return { verificationsCreated, repliesRelayed };
  }
}
