import { spawn } from 'node:child_process';
import type { AsideDeliveryMode, LiveAsideSession } from '../types.js';

export interface AsideCommandResult {
  ok: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  json?: Record<string, unknown>;
  error?: string;
}

export interface AsidePushResult {
  delivered: boolean;
  modeUsed: string;
  sessionId: string;
  outcome?: string;
  answer?: string;
  detail: string;
  raw?: Record<string, unknown>;
}

function tryParseJson(stdout: string): Record<string, unknown> | undefined {
  const trimmed = stdout.trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    // Sometimes CLI output has trailing lines; try the last JSON object line
    const lines = trimmed.split(/\r?\n/).reverse();
    for (const line of lines) {
      const candidate = line.trim();
      if (candidate.startsWith('{') && candidate.endsWith('}')) {
        try {
          return JSON.parse(candidate) as Record<string, unknown>;
        } catch {
          // continue
        }
      }
    }
    return undefined;
  }
}

export class AsideAdapter {
  constructor(
    private binPath: string | null,
    private readonly defaultTimeoutMs = 90_000,
  ) {}

  getBinaryPath(): string | null {
    return this.binPath;
  }

  setBinaryPath(binPath: string | null): void {
    this.binPath = binPath;
  }

  public run(
    args: string[],
    timeoutMs = 20_000,
  ): Promise<AsideCommandResult> {
    if (!this.binPath) {
      return Promise.resolve({
        ok: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        error:
          'Aside CLI binary not found. Set ASIDE_BIN or install Aside CLI.',
      });
    }

    const bin = this.binPath;
    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      let settled = false;

      const child = spawn(bin, args, {
        // CRITICAL for WSL -> Windows .exe interop: close stdin so Windows CLI never blocks
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          NO_UPDATE_NOTIFIER: '1',
          ASIDE_CLI_UPDATE_CHECK: '0',
          CI: '1',
          FORCE_COLOR: '0',
          NO_COLOR: '1',
        },
      });

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // ignore
        }
        resolve({
          ok: false,
          exitCode: null,
          stdout,
          stderr,
          json: tryParseJson(stdout),
          error: `Aside CLI timed out after ${Math.round(timeoutMs / 1000)}s`,
        });
      }, timeoutMs);

      child.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString('utf8');
      });

      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
      });

      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({
          ok: false,
          exitCode: null,
          stdout,
          stderr,
          error: err.message,
        });
      });

      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const parsed = tryParseJson(stdout);
        resolve({
          ok: code === 0,
          exitCode: code,
          stdout: stdout.trim(),
          stderr: stderr.trim(),
          json: parsed,
          error:
            code === 0
              ? undefined
              : (parsed?.error as string | undefined) ||
                stderr.trim() ||
                stdout.trim() ||
                `Aside CLI exited with code ${code}`,
        });
      });
    });
  }

  async checkHealth(): Promise<{
    available: boolean;
    binPath: string | null;
    version: string | null;
    error?: string;
  }> {
    if (!this.binPath) {
      return {
        available: false,
        binPath: null,
        version: null,
        error: 'Aside CLI not detected (set ASIDE_BIN to aside or aside.exe)',
      };
    }
    const res = await this.run(['--version'], 6000);
    return {
      available: res.ok,
      binPath: this.binPath,
      version: res.ok ? res.stdout.trim() : null,
      error: res.error,
    };
  }

  async listSessions(opts?: { limit?: number }): Promise<{
    sessions: LiveAsideSession[];
    error?: string;
  }> {
    const limit = Math.max(1, Math.min(opts?.limit ?? 200, 200));
    const res = await this.run(
      ['session', 'list', '--json', '--limit', String(limit)],
      12_000,
    );
    if (!res.ok || !res.json) {
      return {
        sessions: [],
        error: res.error ?? 'Unable to parse Aside session list JSON',
      };
    }
    const rawList = Array.isArray(res.json.sessions) ? res.json.sessions : [];
    const sessions: LiveAsideSession[] = rawList.map((item) => {
      const s = item as Record<string, unknown>;
      const trigger = s.trigger as Record<string, unknown> | undefined;
      return {
        id: String(s.id ?? ''),
        title: String(s.title ?? '(untitled)'),
        status: String(s.status ?? 'unknown'),
        incognito: Boolean(s.incognito),
        ephemeral: Boolean(s.ephemeral),
        createdAt: s.createdAt ? String(s.createdAt) : null,
        updatedAt: s.updatedAt ? String(s.updatedAt) : null,
        source: trigger?.source ? String(trigger.source) : null,
      };
    });
    return { sessions };
  }

  async inspectSession(sessionId: string): Promise<{
    ok: boolean;
    session?: Record<string, unknown>;
    answer?: string;
    raw?: Record<string, unknown>;
    error?: string;
  }> {
    const res = await this.run(
      ['session', 'inspect', '--json', sessionId],
      12_000,
    );
    if (!res.ok) {
      return { ok: false, error: res.error };
    }
    return {
      ok: true,
      session: res.json?.session as Record<string, unknown> | undefined,
      answer:
        typeof res.json?.answer === 'string' ? res.json.answer : undefined,
      raw: res.json,
    };
  }

  async transcriptRevision(sessionId: string): Promise<number | null> {
    const inspected = await this.inspectSession(sessionId);
    if (!inspected.ok) return null;
    const rev = inspected.session?.transcriptRevision;
    return typeof rev === 'number' && Number.isFinite(rev) ? rev : null;
  }

  /**
   * Checks whether the Aside session transcript already contains `marker` (e.g. `[Bridge msg <id>`).
   * Returns:
   *  - `true`  if transcript text was returned and contains `marker`,
   *  - `false` if transcript text was returned and does NOT contain `marker`, or `marker` is still pending in `queuedMessages`,
   *  - `null`  if the CLI does not expose transcript text (e.g. `session inspect` only returns `{ session, answer }`).
   */
  async transcriptContains(
    sessionId: string,
    marker: string,
  ): Promise<boolean | null> {
    const inspected = await this.inspectSession(sessionId);
    if (!inspected.ok) return null;

    const session = inspected.session;
    const raw = inspected.raw;

    // Positive proof it's still sitting un-drained in Aside's follow-up queue
    const pendingQueued = session?.queuedMessages;
    if (Array.isArray(pendingQueued) && JSON.stringify(pendingQueued).includes(marker)) {
      return false;
    }

    // Check any transcript / messages payload returned by inspect
    const candidates: unknown[] = [
      raw?.transcript,
      raw?.messages,
      session?.transcript,
      session?.messages,
    ].filter((c) => c !== undefined && c !== null);

    if (candidates.length === 0) {
      return null;
    }
    for (const c of candidates) {
      const text = typeof c === 'string' ? c : JSON.stringify(c);
      if (text.includes(marker)) return true;
    }
    return false;
  }

  async stopSession(sessionId: string): Promise<{
    ok: boolean;
    detail: string;
    raw?: Record<string, unknown>;
  }> {
    const res = await this.run(['session', 'stop', '--json', sessionId], 12_000);
    return {
      ok: res.ok,
      detail: res.ok
        ? 'Stopped running Aside session.'
        : res.error ?? 'Failed to stop Aside session.',
      raw: res.json,
    };
  }

  async createSession(
    prompt: string,
    opts?: { title?: string; waitSeconds?: number },
  ): Promise<{
    ok: boolean;
    sessionId?: string;
    outcome?: string;
    answer?: string;
    raw?: Record<string, unknown>;
    error?: string;
  }> {
    const waitSec = Math.max(5, Math.min(opts?.waitSeconds ?? 20, 600));
    const args = [
      'exec',
      '--agent',
      'antigravity',
      '--json',
      '--timeout',
      `${waitSec}s`,
    ];
    if (opts?.title) {
      args.push('--title', opts.title);
    }
    args.push(prompt);

    const res = await this.run(args, (waitSec + 15) * 1000);
    const sessionObj = res.json?.session as Record<string, unknown> | undefined;
    const sessionId = sessionObj?.id ? String(sessionObj.id) : undefined;
    const outcome =
      typeof res.json?.outcome === 'string' ? res.json.outcome : undefined;
    const answer =
      typeof res.json?.answer === 'string' ? res.json.answer : undefined;

    // Aside exits 1 when --timeout is reached, even though the session started and keeps running!
    if (res.ok || (outcome === 'timed_out' && sessionId)) {
      return {
        ok: true,
        sessionId,
        outcome: outcome ?? 'running',
        answer,
        raw: res.json,
      };
    }
    return { ok: false, sessionId, outcome, answer, raw: res.json, error: res.error };
  }

  async pushToSession(
    sessionId: string,
    prompt: string,
    mode: Exclude<AsideDeliveryMode, 'inbox'>,
    opts?: { waitSeconds?: number },
  ): Promise<AsidePushResult> {
    if (mode === 'push_queue') {
      const res = await this.run(
        ['session', 'queue', '--json', sessionId, prompt],
        20_000,
      );
      return {
        delivered: res.ok,
        modeUsed: 'push_queue',
        sessionId,
        outcome:
          typeof res.json?.outcome === 'string' ? res.json.outcome : undefined,
        detail: res.ok
          ? 'Queued follow-up prompt in Aside session.'
          : res.error ?? 'Failed to queue prompt in Aside session.',
        raw: res.json,
      };
    }

    if (mode === 'push_steer') {
      const res = await this.run(
        ['session', 'steer', '--json', sessionId, prompt],
        20_000,
      );
      return {
        delivered: res.ok,
        modeUsed: 'push_steer',
        sessionId,
        outcome:
          typeof res.json?.outcome === 'string' ? res.json.outcome : undefined,
        detail: res.ok
          ? 'Steered active Aside session with new prompt.'
          : res.error ?? 'Failed to steer Aside session.',
        raw: res.json,
      };
    }

    // mode === 'push_resume'
    const waitSec = Math.max(
      5,
      Math.min(opts?.waitSeconds ?? Math.round(this.defaultTimeoutMs / 1000), 600),
    );
    const res = await this.run(
      [
        'session',
        'resume',
        '--json',
        '--timeout',
        `${waitSec}s`,
        sessionId,
        prompt,
      ],
      (waitSec + 15) * 1000,
    );

    const outcome =
      typeof res.json?.outcome === 'string' ? res.json.outcome : undefined;
    const answer =
      typeof res.json?.answer === 'string' ? res.json.answer : undefined;

    // Exit 0 = completed, or outcome === 'timed_out' means Aside accepted the prompt and is still running it.
    if (res.ok || outcome === 'timed_out') {
      return {
        delivered: true,
        modeUsed: 'push_resume',
        sessionId,
        outcome: outcome ?? 'completed',
        answer,
        detail:
          outcome === 'timed_out'
            ? `Delivered to Aside session (still running after ${waitSec}s wait window).`
            : 'Delivered to Aside session and completed.',
        raw: res.json,
      };
    }

    // If session is currently busy/running, automatically fall back to `aside session queue`!
    const errText = (res.error ?? '').toLowerCase();
    if (
      errText.includes('running') ||
      errText.includes('busy') ||
      errText.includes('active') ||
      errText.includes('in progress')
    ) {
      const queued = await this.run(
        ['session', 'queue', '--json', sessionId, prompt],
        20_000,
      );
      if (queued.ok) {
        return {
          delivered: true,
          modeUsed: 'push_queue_fallback',
          sessionId,
          outcome:
            typeof queued.json?.outcome === 'string'
              ? queued.json.outcome
              : 'queued',
          detail:
            'Aside session was busy; automatically queued prompt via `aside session queue`.',
          raw: queued.json,
        };
      }
    }

    return {
      delivered: false,
      modeUsed: 'push_resume',
      sessionId,
      outcome,
      answer,
      detail: res.error ?? 'Failed to push prompt to Aside session.',
      raw: res.json,
    };
  }
}
