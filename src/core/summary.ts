import type { BridgeMessage, SessionBinding } from '../types.js';

export type MessageSummaryType =
  | 'directive'
  | 'decision'
  | 'blocker'
  | 'proposal'
  | 'critique'
  | 'question'
  | 'done'
  | 'status'
  | 'note';

export interface MessageChip {
  kind: 'path' | 'commit' | 'done' | 'meta';
  label: string;
  value: string;
}

export interface MessageSummaryInfo {
  headline: string;
  brief: string;
  briefHidden: number;
  messageType: MessageSummaryType;
  chips: MessageChip[];
  bulletCount: number;
  linkCount: number;
  hasBridgeDone: boolean;
}

export interface DigestEntry {
  text: string;
  who: string;
  when: string;
}

export interface ThreadDigestOverride {
  goal?: string;
  decisions?: DigestEntry[];
  openQuestions?: DigestEntry[];
  blockers?: DigestEntry[];
  nextActions?: {
    antigravity: string[];
    aside: string[];
    operator: string[];
  };
  pinned: boolean;
  updatedAt?: string;
}

export interface ThreadDigest {
  bindingId: string;
  goal: string;
  decisions: DigestEntry[];
  openQuestions: DigestEntry[];
  blockers: DigestEntry[];
  nextActions: {
    antigravity: string[];
    aside: string[];
    operator: string[];
  };
  lastActivityAt: string;
  pinned: boolean;
  messageCount: number;
}

const VALID_TYPES = new Set<MessageSummaryType>([
  'directive',
  'decision',
  'blocker',
  'proposal',
  'critique',
  'question',
  'done',
  'status',
  'note',
]);

function stripMarkdownSyntax(input: string): string {
  return input
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/^#{1,6}\s+/, '')
    .replace(/^\s*[-*+]\s+/, '')
    .replace(/^\s*\d+\.\s+/, '')
    .replace(/^\s*>\s*/, '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/_([^_]+)_/g, '$1')
    .replace(/\[BRIDGE_DONE\]/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function truncateHeadline(text: string, max = 140): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  // U1: Cut cleanly at a sentence or word boundary instead of mid-word
  const window = clean.slice(0, max - 1);
  const sentenceBreak = Math.max(
    window.lastIndexOf('. '),
    window.lastIndexOf('! '),
    window.lastIndexOf('? '),
  );
  if (sentenceBreak >= Math.floor(max * 0.45)) {
    return window.slice(0, sentenceBreak + 1).trimEnd();
  }
  const lastSpace = window.lastIndexOf(' ');
  const cut = lastSpace >= Math.floor(max * 0.5) ? window.slice(0, lastSpace) : window;
  return `${cut.replace(/[,;:\-–—\s]+$/, '')}…`;
}

function stripEnvelopeNoise(body: string): string {
  return body
    .replace(/^\[(?:Darii|Bridge)\s*\|\s*Channel:[^\]]*\]\s*/i, '')
    .replace(/\[Cross-Communication (?:Instructions|Notice):[\s\S]*?\]\s*$/i, '')
    .trim();
}

function extractExplicitMarker(body: string, label: string): string | null {
  const re = new RegExp(`^(?:\\*\\*)?${label}:(?:\\*\\*)?\\s*(.+)$`, 'im');
  const m = body.match(re);
  return m?.[1] ? stripMarkdownSyntax(m[1]) : null;
}

export function extractLocalPaths(text: string): string[] {
  const found = new Set<string>();
  const patterns = [
    // Windows absolute paths: C:\Users\...
    /\b[A-Za-z]:\\(?:[^\s`'"<>|)\]},;]+\\)*[^\s`'"<>|)\]},;]+/g,
    // WSL / Linux / macOS home/mnt absolute paths
    /(?:\/mnt\/[a-z]|\/home|\/Users)\/[^\s`'"<>|)\]},;]+/g,
    // Repo-relative paths with known extensions or top-level dirs
    /\b(?:docs|src|tests|web|daemon|extension|apps|scripts)\/[A-Za-z0-9._/\-]+\.[A-Za-z0-9]{1,8}\b/g,
  ];
  for (const re of patterns) {
    for (const m of text.matchAll(re)) {
      const raw = m[0].replace(/[.,:;!?)]+$/, '');
      if (raw.length >= 5) found.add(raw);
    }
  }
  return [...found];
}

export function extractCommitHashes(text: string): string[] {
  const found = new Set<string>();
  const re =
    /(?:\bcommit\s+`?|\bmain\s+`?|\(`?)([0-9a-f]{7,10})(?:`?\)|`?\b)/gi;
  for (const m of text.matchAll(re)) {
    const hash = m[1].toLowerCase();
    // Avoid pure numeric strings like timestamps or issue IDs
    if (/[a-f]/.test(hash) && /\d/.test(hash)) {
      found.add(hash.slice(0, 7));
    }
  }
  return [...found];
}

function inferMessageType(
  body: string,
  sender: string,
  explicitType?: unknown,
): MessageSummaryType {
  if (
    typeof explicitType === 'string' &&
    VALID_TYPES.has(explicitType.toLowerCase() as MessageSummaryType)
  ) {
    return explicitType.toLowerCase() as MessageSummaryType;
  }

  const markerType = extractExplicitMarker(body, 'Type');
  if (
    markerType &&
    VALID_TYPES.has(markerType.toLowerCase() as MessageSummaryType)
  ) {
    return markerType.toLowerCase() as MessageSummaryType;
  }

  if (/\[BRIDGE_DONE\]/i.test(body)) return 'done';
  if (
    /^(?:\*\*)?Decision:/im.test(body) ||
    /\b(?:DECIDED|decided D\d+|locked in|approved)\b/i.test(body)
  ) {
    return 'decision';
  }
  if (
    /^(?:\*\*)?Block(?:ed|er):/im.test(body) ||
    /\b(?:P0\b|blocker|cannot proceed|revoked|vulnerability|security hole|leaking)\b/i.test(
      body,
    )
  ) {
    return 'blocker';
  }
  if (
    /^(?:\*\*)?Proposal:/im.test(body) ||
    /\b(?:master prompt|architecture|spec v\d|proposal|sprint \d)\b/i.test(body)
  ) {
    return 'proposal';
  }
  if (
    /^(?:\*\*)?Critique:/im.test(body) ||
    /\b(?:critique|review|red-team|teardown|found what'?s causing|missing|gaps)\b/i.test(
      body,
    )
  ) {
    return 'critique';
  }
  if (
    /^(?:\*\*)?(?:Question|Open):/im.test(body) ||
    body.trim().endsWith('?')
  ) {
    return 'question';
  }
  if (sender === 'operator' || sender === 'mobile') {
    return 'directive';
  }
  return 'status';
}

/**
 * UX-3: Structured "Brief" (semi-summary) view preserving explicit markers (Summary/Decision/Next/Ask),
 * section headers, one-line top-level items, and high-priority ask items while dropping noise & capping budget.
 */
export function briefMessage(
  body: string,
  opts: { maxLines?: number; maxChars?: number } = {},
): { text: string; hidden: number; chars: number } {
  const maxLines = opts.maxLines ?? 16;
  const maxChars = opts.maxChars ?? 1100;
  const clean = stripEnvelopeNoise(String(body || ''))
    .replace(/\[BRIDGE_DONE\]/gi, '')
    .trim();
  if (!clean) return { text: '', hidden: 0, chars: 0 };

  const md = (s: string) =>
    s
      .replace(/`([^`]+)`/g, '$1')
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/\s+/g, ' ')
      .trim();

  const cut = (s: string, max: number) => {
    const plain = md(s).replace(/\*\*/g, '');
    if (plain.length <= max) return plain;
    const w = plain.slice(0, max);
    const b = Math.max(w.lastIndexOf('. '), w.lastIndexOf('; '));
    if (b > max * 0.4) return w.slice(0, b + 1);
    const sp = w.lastIndexOf(' ');
    return `${sp > max * 0.35 ? w.slice(0, sp) : w} …`;
  };

  const MARK =
    /^(?:\*\*)?(Summary|Decision|Next|Blocked|Blocker|Request|Ask|Question|Status|Result|Risk)s?:(?:\*\*)?\s*(.*)$/i;

  interface BriefEntry {
    k: 'code' | 'marker' | 'head' | 'item' | 'para';
    t: string;
    ask?: boolean;
    priority?: number;
  }

  const out: BriefEntry[] = [];
  let inCode = false;
  let codeN = 0;
  let nested = 0;

  for (const raw of clean.split('\n')) {
    const line = raw.trimEnd();
    if (/^\s*```/.test(line)) {
      inCode = !inCode;
      if (!inCode) {
        out.push({ k: 'code', t: `[code, ${codeN} lines]` });
        codeN = 0;
      }
      continue;
    }
    if (inCode) {
      codeN++;
      continue;
    }
    if (!line.trim() || /^\s*\|/.test(line)) continue;

    let m = line.match(MARK);
    if (m) {
      out.push({
        k: 'marker',
        t: `${m[1]}: ${cut(m[2], 260)}`,
        ask: /request|ask|question|next|blocked|blocker/i.test(m[1]),
      });
      continue;
    }

    const headMatch = line.match(/^#{1,6}\s+(.*)$/);
    if (headMatch || (/:\s*$/.test(line) && !/^\s*([-*+]|\d+\.)\s/.test(line))) {
      const t = md(headMatch ? headMatch[1] : line);
      out.push({
        k: 'head',
        t,
        ask: /request|ask|question|need|blocked|for (aside|abe|you)/i.test(t),
      });
      continue;
    }

    m = line.match(/^(\s*)([-*+]|\d+\.)\s+(.*)$/);
    if (m) {
      if (m[1].length >= 2) {
        nested++;
        continue;
      }
      const bold = m[3].match(/^\*\*([^*]+)\*\*/);
      out.push({
        k: 'item',
        t: `${/\d/.test(m[2]) ? m[2] : '•'} ${bold ? cut(bold[1], 120) : cut(m[3], 140)}`,
      });
      continue;
    }

    out.push({ k: 'para', t: cut(line, 200) });
  }

  let underAsk = false;
  for (const x of out) {
    if (x.k === 'head' || x.k === 'marker') {
      underAsk = Boolean(x.ask);
    } else if (x.k === 'item' && underAsk) {
      x.priority = 0;
    }
  }

  const prio = (x: BriefEntry) =>
    x.k === 'marker' ? 0 : x.priority === 0 || x.ask ? 1 : x.k === 'head' ? 2 : 3;

  const order = out
    .map((x, i) => ({ ...x, i }))
    .sort((a, b) => prio(a) - prio(b) || a.i - b.i);

  const keep = new Set<number>();
  let chars = 0;
  for (const x of order) {
    if (keep.size >= maxLines || chars + x.t.length > maxChars) continue;
    keep.add(x.i);
    chars += x.t.length;
  }

  const kept = out.filter((_, i) => keep.has(i));
  return {
    text: kept.map((x) => (x.k === 'item' ? `  ${x.t}` : x.t)).join('\n'),
    hidden: out.length - kept.length + nested,
    chars,
  };
}

export function summarizeMessage(
  msg: Pick<BridgeMessage, 'body' | 'sender' | 'metadata'>,
): MessageSummaryInfo {
  const cleanBody = stripEnvelopeNoise(msg.body || '');
  const withoutCode = cleanBody.replace(/```[\s\S]*?```/g, ' ');
  const lines = withoutCode
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const bulletCount = lines.filter((l) => /^([-*+]|\d+\.)\s+/.test(l)).length;
  const linkCount = (withoutCode.match(/https?:\/\/[^\s)]+/g) ?? []).length;
  const hasBridgeDone = /\[BRIDGE_DONE\]/i.test(cleanBody);

  // Priority 1: explicit metadata.summary or Summary: line in body
  const metaSummary =
    typeof msg.metadata?.summary === 'string' && msg.metadata.summary.trim()
      ? stripMarkdownSyntax(msg.metadata.summary)
      : null;
  const markerSummary = extractExplicitMarker(withoutCode, 'Summary');

  let headline = metaSummary || markerSummary || '';

  // Priority 2: first heading, else first clean sentence
  if (!headline) {
    const headingLine = lines.find((l) => /^#{1,6}\s+/.test(l));
    if (headingLine) {
      headline = stripMarkdownSyntax(headingLine);
    } else {
      const firstContent =
        lines.find(
          (l) =>
            !/^[-=_*]{3,}$/.test(l) &&
            !/^!\[/.test(l) &&
            stripMarkdownSyntax(l).length > 0,
        ) ?? '';
      const stripped = stripMarkdownSyntax(firstContent);
      // Extract first sentence if paragraph is long
      const sentenceMatch = stripped.match(/^(.{20,140}?[.!?])(?:\s|$)/);
      headline = sentenceMatch ? sentenceMatch[1] : stripped;
    }
  }

  headline = truncateHeadline(headline || '(empty message)', 140);

  const messageType = inferMessageType(
    withoutCode,
    msg.sender,
    msg.metadata?.messageType ?? msg.metadata?.type,
  );

  const chips: MessageChip[] = [];
  if (hasBridgeDone) {
    chips.push({ kind: 'done', label: 'DONE', value: '[BRIDGE_DONE]' });
  }
  for (const hash of extractCommitHashes(cleanBody).slice(0, 3)) {
    chips.push({ kind: 'commit', label: hash, value: hash });
  }
  for (const p of extractLocalPaths(cleanBody).slice(0, 3)) {
    const parts = p.split(/[\\/]/);
    const shortName = parts[parts.length - 1] || p;
    chips.push({ kind: 'path', label: shortName, value: p });
  }
  if (bulletCount >= 3) {
    chips.push({
      kind: 'meta',
      label: `${bulletCount} items`,
      value: `${bulletCount} bullet points`,
    });
  }
  if (linkCount >= 2) {
    chips.push({
      kind: 'meta',
      label: `${linkCount} links`,
      value: `${linkCount} links`,
    });
  }

  const metaBrief =
    typeof msg.metadata?.brief === 'string' && msg.metadata.brief.trim()
      ? msg.metadata.brief.trim()
      : null;
  const briefRes = metaBrief
    ? { text: metaBrief, hidden: 0, chars: metaBrief.length }
    : briefMessage(cleanBody);

  return {
    headline,
    brief: briefRes.text || headline,
    briefHidden: briefRes.hidden,
    messageType,
    chips,
    bulletCount,
    linkCount,
    hasBridgeDone,
  };
}

function actorDisplayName(sender: string): string {
  switch (sender) {
    case 'antigravity':
      return 'Antigravity';
    case 'aside':
      return 'Aside';
    case 'operator':
    case 'mobile':
      return 'Abe';
    default:
      return 'System';
  }
}

function formatShortDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return '';
  }
}

function pushUniqueEntry(list: DigestEntry[], entry: DigestEntry, max = 6): void {
  const norm = entry.text.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  if (!norm || norm.length < 4) return;
  const existingIdx = list.findIndex((e) => {
    const en = e.text.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    return en === norm || en.includes(norm) || norm.includes(en);
  });
  if (existingIdx >= 0) {
    // Keep the newer, more specific description
    if (entry.text.length >= list[existingIdx].text.length) {
      list[existingIdx] = entry;
    }
    return;
  }
  list.push(entry);
  if (list.length > max) list.shift();
}

function pushUniqueText(list: string[], text: string, max = 4): void {
  const clean = truncateHeadline(stripMarkdownSyntax(text), 140);
  if (!clean || clean.length < 4) return;
  const norm = clean.toLowerCase();
  if (list.some((x) => x.toLowerCase() === norm)) return;
  list.push(clean);
  if (list.length > max) list.shift();
}

export function computeThreadDigest(
  binding: Pick<
    SessionBinding,
    'id' | 'name' | 'antigravityTitle' | 'asideTitle' | 'updatedAt'
  >,
  messages: BridgeMessage[],
  override?: ThreadDigestOverride | null,
): ThreadDigest {
  let goal = '';
  const decisions: DigestEntry[] = [];
  const openQuestions: DigestEntry[] = [];
  const blockers: DigestEntry[] = [];
  const nextActions = {
    antigravity: [] as string[],
    aside: [] as string[],
    operator: [] as string[],
  };

  for (const m of messages) {
    const clean = stripEnvelopeNoise(m.body || '').replace(/```[\s\S]*?```/g, '');
    const who = actorDisplayName(m.sender);
    const when = formatShortDate(m.createdAt);
    const lines = clean
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    // Goal: first explicit Goal: marker, or earliest meaningful message headline
    if (!goal) {
      const explicitGoal = extractExplicitMarker(clean, 'Goal');
      if (explicitGoal) {
        goal = truncateHeadline(explicitGoal, 140);
      }
    }

    for (const line of lines) {
      const stripped = stripMarkdownSyntax(line);
      if (!stripped) continue;

      // Explicit Decision: or D1/D2 decision lines
      const decMarker = stripped.match(/^(?:Decision|Decided):\s*(.+)$/i);
      if (decMarker) {
        pushUniqueEntry(decisions, {
          text: truncateHeadline(decMarker[1], 120),
          who,
          when,
        });
        continue;
      }

      const dCodeMatch = stripped.match(
        /\b(?:Abe\s+(?:has\s+)?decided\s+)?(D\d+)\s*[:—-]\s*(.+)$/i,
      );
      if (dCodeMatch && /decided|locked|tauri|cef|brand|going|retired/i.test(stripped)) {
        const decider = /\bAbe\b/i.test(stripped) ? 'Abe' : who;
        pushUniqueEntry(decisions, {
          text: truncateHeadline(`${dCodeMatch[1].toUpperCase()}: ${dCodeMatch[2]}`, 120),
          who: decider,
          when,
        });
        continue;
      }

      // Open questions / O1-O3 items
      const openMarker = stripped.match(/^(?:Open(?:\s+items?)?|Question):\s*(.+)$/i);
      if (openMarker) {
        pushUniqueEntry(openQuestions, {
          text: truncateHeadline(openMarker[1], 120),
          who,
          when,
        });
        continue;
      }
      const oCodeMatch = stripped.match(/^(O\d+)\s*[:—-]\s*(.+)$/i);
      if (oCodeMatch) {
        pushUniqueEntry(openQuestions, {
          text: truncateHeadline(`${oCodeMatch[1].toUpperCase()}: ${oCodeMatch[2]}`, 120),
          who,
          when,
        });
        continue;
      }

      // Blockers / P0 security items
      const blockMarker = stripped.match(/^(?:Blocked|Blocker|P0(?:\s+fix)?):\s*(.+)$/i);
      if (blockMarker) {
        pushUniqueEntry(blockers, {
          text: truncateHeadline(blockMarker[1], 120),
          who,
          when,
        });
        continue;
      }
      if (/\bS0\b.*\bP0\b|\bP0\b.*(?:fix|relay|hole|cors|token)/i.test(stripped)) {
        pushUniqueEntry(blockers, {
          text: truncateHeadline(stripped, 120),
          who,
          when,
        });
        continue;
      }

      // Next actions
      const nextMarker = stripped.match(/^Next(?:\s+steps?)?:\s*(.+)$/i);
      if (nextMarker) {
        const body = nextMarker[1];
        if (/\bAntigravity\b/i.test(body)) {
          pushUniqueText(nextActions.antigravity, body);
        }
        if (/\bAside\b/i.test(body)) {
          pushUniqueText(nextActions.aside, body);
        }
        if (/\bAbe\b|\boperator\b|\buser\b/i.test(body)) {
          pushUniqueText(nextActions.operator, body);
        }
        if (
          !/\b(?:Antigravity|Aside|Abe|operator|user)\b/i.test(body)
        ) {
          if (m.sender === 'aside') {
            pushUniqueText(nextActions.antigravity, body);
          } else if (m.sender === 'antigravity') {
            pushUniqueText(nextActions.aside, body);
          } else {
            pushUniqueText(nextActions.antigravity, body);
          }
        }
      }
    }
  }

  if (!goal) {
    const firstSubstantive = messages.find(
      (m) => m.sender !== 'system' && m.body.trim().length > 10,
    );
    if (firstSubstantive) {
      goal = summarizeMessage(firstSubstantive).headline;
    } else {
      const left = binding.antigravityTitle || 'Antigravity';
      const right = binding.asideTitle || 'Aside';
      goal = `${binding.name} (${left} ⇄ ${right})`;
    }
  }

  const lastActivityAt =
    messages.length > 0
      ? messages[messages.length - 1].createdAt
      : binding.updatedAt;

  if (override?.pinned) {
    return {
      bindingId: binding.id,
      goal: override.goal?.trim() || goal,
      decisions:
        override.decisions && override.decisions.length > 0
          ? override.decisions
          : decisions,
      openQuestions:
        override.openQuestions && override.openQuestions.length > 0
          ? override.openQuestions
          : openQuestions,
      blockers:
        override.blockers && override.blockers.length > 0
          ? override.blockers
          : blockers,
      nextActions: override.nextActions ?? nextActions,
      lastActivityAt,
      pinned: true,
      messageCount: messages.length,
    };
  }

  return {
    bindingId: binding.id,
    goal,
    decisions,
    openQuestions,
    blockers,
    nextActions,
    lastActivityAt,
    pinned: false,
    messageCount: messages.length,
  };
}
