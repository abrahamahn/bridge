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

export class VerificationAutoWatcher {
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private readonly seenFingerprints = new Map<string, string>();

  constructor(
    private readonly router: BridgeRouter,
    private readonly intervalMs = 6000,
  ) {}

  start(): void {
    if (this.timer) return;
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

  async pollOnce(): Promise<number> {
    if (this.running) return 0;
    if (!this.router.aside.getBinaryPath()) return 0;

    const activeBindings = this.router.store.listBindings({ status: 'active' });
    if (activeBindings.length === 0) return 0;

    this.running = true;
    let created = 0;
    try {
      const checkedAsideIds = new Set<string>();
      for (const binding of activeBindings) {
        if (checkedAsideIds.has(binding.asideSessionId)) continue;
        checkedAsideIds.add(binding.asideSessionId);

        const didCreate = await this.inspectBinding(binding);
        if (didCreate) created++;
      }
    } finally {
      this.running = false;
    }
    return created;
  }

  private async inspectBinding(binding: SessionBinding): Promise<boolean> {
    // Skip if this binding already has a pending verification card
    const existingPending = this.router.store.listHandoffs({
      status: 'pending',
      bindingId: binding.id,
      limit: 5,
    });
    if (existingPending.length > 0) return false;

    const inspected = await this.router.aside.inspectSession(
      binding.asideSessionId,
    );
    if (!inspected.ok) return false;

    const sessionObj = inspected.session ?? {};
    const status = String(sessionObj.status ?? '').toLowerCase();
    const candidateTexts = [
      inspected.answer ?? '',
      typeof sessionObj.lastMessage === 'string' ? sessionObj.lastMessage : '',
      typeof sessionObj.pendingQuestion === 'string'
        ? sessionObj.pendingQuestion
        : '',
      typeof sessionObj.question === 'string' ? sessionObj.question : '',
      typeof sessionObj.prompt === 'string' ? sessionObj.prompt : '',
    ]
      .map((t) => t.trim())
      .filter(Boolean);

    if (candidateTexts.length === 0) return false;
    const combined = candidateTexts.join('\n');

    // Only auto-trigger when session is idle/waiting/paused or explicitly asking for verification
    if (status === 'archived' || status === 'deleted') return false;

    const detected = detectVerificationPrompt(combined);
    if (!detected) return false;

    const prevFp = this.seenFingerprints.get(binding.asideSessionId);
    if (prevFp === detected.fingerprint) return false;
    this.seenFingerprints.set(binding.asideSessionId, detected.fingerprint);

    this.router.createVerificationHandoff({
      bindingId: binding.id,
      requester: 'aside',
      requesterSessionId: binding.asideSessionId,
      category: detected.category,
      title: `${detected.title} (${binding.asideTitle || binding.name})`,
      instructions: detected.instructions,
      accountHint: detected.accountHint,
      challengeCode: detected.challengeCode,
      autoResumeTarget: 'requester',
    });
    return true;
  }
}
