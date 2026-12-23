import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  readRuntimeAntigravityCredentials,
  writeRuntimeAntigravityCredentials,
  type RuntimeAntigravityCredentials,
} from '../config.js';
import type { BridgeStore } from '../store/db.js';
import { getEndpointsForApp } from '../core/endpoints.js';
import type { LiveAntigravityConversation } from '../types.js';

export interface AntigravityPushResult {
  delivered: boolean;
  mechanism: 'agentapi' | 'inbox_fallback';
  detail: string;
}

/**
 * G71: Accept ONLY ConversationService's specific conversation-not-found error for that ID.
 * Rejects generic HTTP 404 / "404 page not found" / "unimplemented" errors so a moved or removed
 * RPC endpoint can never invalidate live bindings.
 */
export function isAntigravityConversationNotFoundError(
  err?: string,
  conversationId?: string,
): boolean {
  if (!err) return false;
  if (/\b404\s+page\s+not\s+found\b|\bunimplemented\b|\bmethod\s+not\s+found\b/i.test(err)) {
    return false;
  }
  const hasId = Boolean(conversationId && err.includes(conversationId));
  const jsonStart = err.indexOf('{');
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(err.slice(jsonStart)) as {
        code?: unknown;
        message?: unknown;
      };
      const code = String(parsed.code ?? '').toLowerCase();
      const msg = String(parsed.message ?? '');
      if (code !== 'not_found') return false;
      const mentionsConv = /\b(?:conversation|trajectory)\b/i.test(msg);
      if (!mentionsConv) return false;
      return conversationId ? msg.includes(conversationId) : true;
    } catch {
      // Truncated JSON falls through to strict phrase + ID check below
    }
  }
  const specificPhrase =
    /\b(?:conversation|trajectory)\b[^.\n]*(?:not found|does not exist|deleted)|\bno such conversation\b/i.test(
      err,
    );
  if (!specificPhrase) return false;
  return conversationId ? hasId : true;
}

function detectAntigravityArchivedOrDeleted(
  data: Record<string, unknown>,
): { state: 'archived' | 'deleted'; reason: string } | null {
  const metadata = (data.metadata ?? {}) as Record<string, unknown>;
  const annotations = (data.annotations ?? {}) as Record<string, unknown>;
  const st = (data.state ?? {}) as Record<string, unknown>;
  const statusStr = String(st.status ?? data.status ?? '').toLowerCase();
  if (
    statusStr.includes('deleted') ||
    data.deleted === true ||
    metadata.deleted === true ||
    st.deleted === true ||
    Boolean(data.deletedAt ?? data.deleteTime ?? st.deleteTime ?? metadata.deleteTime)
  ) {
    return { state: 'deleted', reason: 'Antigravity conversation deleted' };
  }
  if (
    statusStr.includes('archived') ||
    data.archived === true ||
    data.isArchived === true ||
    metadata.archived === true ||
    annotations.archived === true ||
    st.archived === true ||
    Boolean(
      data.archivedAt ??
        data.archiveTime ??
        st.archivedTime ??
        st.archiveTime ??
        metadata.archivedTime ??
        metadata.archiveTime,
    )
  ) {
    return { state: 'archived', reason: 'Antigravity conversation archived' };
  }
  return null;
}

export class AntigravityAdapter {
  private agentApiBin: string | null;

  constructor(
    private readonly runtimeStatePath: string,
    private readonly store: BridgeStore,
  ) {
    this.agentApiBin = this.discoverAgentApi();
  }

  private discoverAgentApi(): string | null {
    const explicit = process.env.ANTIGRAVITY_AGENTAPI_BIN?.trim();
    if (explicit && fs.existsSync(explicit)) return explicit;
    try {
      const resolved = execFileSync('which', ['agentapi'], {
        stdio: ['ignore', 'pipe', 'ignore'],
        encoding: 'utf8',
        timeout: 2000,
      }).trim();
      if (resolved && fs.existsSync(resolved)) return resolved;
    } catch {
      // not on PATH; fall through to standard Antigravity install locations
    }
    const home = os.homedir();
    const candidates = [
      path.join(home, '.gemini', 'antigravity', 'bin', 'agentapi'),
      path.join(home, '.gemini', 'antigravity-cli', 'bin', 'agentapi'),
      path.join(home, '.gemini', 'antigravity-ide', 'bin', 'agentapi'),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) return candidate;
    }
    return null;
  }

  refreshCredentials(creds: RuntimeAntigravityCredentials): void {
    if (creds.lsAddress || creds.csrfToken || creds.projectId) {
      writeRuntimeAntigravityCredentials(this.runtimeStatePath, creds);
    }
  }

  getCredentials(): RuntimeAntigravityCredentials {
    return readRuntimeAntigravityCredentials(this.runtimeStatePath);
  }

  private async callConversationService<T>(
    method: string,
    body: Record<string, unknown>,
  ): Promise<{ ok: boolean; data?: T; error?: string }> {
    const creds = this.getCredentials();
    if (!creds.lsAddress || !creds.csrfToken) {
      return {
        ok: false,
        error:
          'ANTIGRAVITY_LS_ADDRESS / ANTIGRAVITY_CSRF_TOKEN unavailable. Start the bridge as an Antigravity Sidecar or let an Antigravity hook heartbeat register credentials.',
      };
    }

    try {
      const res = await fetch(
        `http://${creds.lsAddress}/product.v1.ConversationService/${method}`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Connect-Protocol-Version': '1',
            'x-antigravity-csrf-token': creds.csrfToken,
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(6000),
        },
      );
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        return {
          ok: false,
          error: `ConversationService/${method} HTTP ${res.status}: ${text.slice(0, 320)}`,
        };
      }
      const data = (await res.json()) as T;
      return { ok: true, data };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async checkHealth(): Promise<{
    conversationServiceConnected: boolean;
    agentApiAvailable: boolean;
    agentApiPath: string | null;
    lsAddress: string | null;
    error?: string;
  }> {
    this.agentApiBin = this.agentApiBin ?? this.discoverAgentApi();
    const creds = this.getCredentials();
    const ping = await this.callConversationService<{ conversations?: unknown[] }>(
      'ListConversations',
      { pageSize: 1, includeArchived: false },
    );
    return {
      conversationServiceConnected: ping.ok,
      agentApiAvailable: Boolean(this.agentApiBin),
      agentApiPath: this.agentApiBin,
      lsAddress: creds.lsAddress ?? null,
      error: ping.error,
    };
  }

  /**
   * Reads the first USER_EXPLICIT request from Antigravity's local brain transcript
   * (`~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl`)
   * as an offline fallback when ConversationService is unreachable and SQLite has no cached title.
   * Also detects ephemeral subagent conversations (which have no USER_EXPLICIT user request).
   */
  private inspectLocalTranscript(conversationId: string): {
    isSubagent: boolean;
    summary: string;
  } | null {
    const brainRoot =
      process.env.ANTIGRAVITY_BRAIN_DIR?.trim() ||
      path.join(os.homedir(), '.gemini', 'antigravity', 'brain');
    const transcriptPath = path.join(
      brainRoot,
      conversationId,
      '.system_generated',
      'logs',
      'transcript.jsonl',
    );
    if (!fs.existsSync(transcriptPath)) return null;

    try {
      const fd = fs.openSync(transcriptPath, 'r');
      try {
        const buf = Buffer.alloc(6144);
        const bytesRead = fs.readSync(fd, buf, 0, buf.length, 0);
        if (bytesRead <= 0) return null;
        const firstLine = buf.toString('utf8', 0, bytesRead).split('\n')[0]?.trim();
        if (!firstLine) return null;
        const parsed = JSON.parse(firstLine) as {
          source?: string;
          type?: string;
          content?: string;
        };
        const content = String(parsed.content ?? '');
        const isExplicitUser =
          parsed.source === 'USER_EXPLICIT' && parsed.type === 'USER_INPUT';
        const match = content.match(/<USER_REQUEST>\s*([\s\S]*?)(?:<\/USER_REQUEST>|$)/i);
        const cleaned = (match ? match[1] : content)
          .replace(/<[^>]+>/g, ' ')
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 72);

        if (!isExplicitUser) {
          return { isSubagent: true, summary: cleaned };
        }
        return { isSubagent: false, summary: cleaned };
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      return null;
    }
  }

  async listConversations(pageSize = 30): Promise<{
    conversations: LiveAntigravityConversation[];
    error?: string;
  }> {
    const live = await this.callConversationService<{
      conversations?: Array<{
        id: string;
        metadata?: { projectId?: string; parentConversationId?: string };
        annotations?: { title?: string };
        state?: { summary?: string; runState?: string; updateTime?: string };
      }>;
    }>('ListConversations', { pageSize, includeArchived: false });

    const byId = new Map<string, LiveAntigravityConversation>();

    if (live.ok && Array.isArray(live.data?.conversations)) {
      for (const c of live.data.conversations) {
        // Omit child/subagent conversations from the user-facing picker
        if (c.metadata?.parentConversationId) continue;
        byId.set(c.id, {
          id: c.id,
          title: c.annotations?.title?.trim() || '',
          summary: c.state?.summary?.trim() || '',
          runState: c.state?.runState || 'RUN_STATE_IDLE',
          projectId: c.metadata?.projectId ?? null,
          updateTime: c.state?.updateTime ?? null,
          source: 'conversation_service',
        });
      }

      const liveList = Array.from(byId.values());
      this.store.syncAntigravityConversations(liveList);

      // Overlay any user-renamed custom session aliases & cached titles
      const aliases = this.store.listSessionAliases('antigravity');
      const observedById = new Map(
        this.store.listObservedAntigravitySessions(80).map((s) => [s.id, s]),
      );
      for (const [id, conv] of byId.entries()) {
        const custom = aliases.get(id);
        const cached = observedById.get(id)?.title;
        if (custom) {
          conv.title = custom;
        } else if (!conv.title && cached) {
          conv.title = cached;
        }
      }

      // Keep any actively bound conversations visible even if archived/outside pageSize
      const boundIds = new Set<string>();
      for (const b of this.store.listBindings({ status: 'active' })) {
        for (const ep of getEndpointsForApp(b, 'antigravity')) {
          boundIds.add(ep.sessionId);
        }
      }
      for (const obs of observedById.values()) {
        if (boundIds.has(obs.id) && !byId.has(obs.id)) {
          byId.set(obs.id, obs);
        }
      }

      return {
        conversations: Array.from(byId.values()),
        error: undefined,
      };
    }

    // Offline fallback: use cached SQLite titles + local brain transcripts, filtering out subagents
    const boundIds = new Set<string>();
    for (const b of this.store.listBindings()) {
      for (const ep of getEndpointsForApp(b, 'antigravity')) {
        boundIds.add(ep.sessionId);
      }
    }
    for (const obs of this.store.listObservedAntigravitySessions(40)) {
      let enriched = obs;
      if (!obs.title && !obs.summary) {
        const local = this.inspectLocalTranscript(obs.id);
        if (local?.isSubagent && !boundIds.has(obs.id)) {
          continue;
        }
        if (local?.summary) {
          enriched = { ...obs, summary: local.summary };
          this.store.upsertObservedAntigravitySession({
            conversationId: obs.id,
            summary: local.summary,
            runState: obs.runState,
            projectId: obs.projectId,
            updateTime: obs.updateTime,
          });
        }
      }
      byId.set(enriched.id, enriched);
    }

    return {
      conversations: Array.from(byId.values()),
      error: live.error,
    };
  }

  async getConversation(
    conversationId: string,
  ): Promise<LiveAntigravityConversation | null> {
    const res = await this.callConversationService<{
      id?: string;
      metadata?: { projectId?: string };
      annotations?: { title?: string };
      state?: { summary?: string; runState?: string; updateTime?: string };
    }>('GetConversation', { conversationId });

    if (res.ok && res.data?.id) {
      const conv: LiveAntigravityConversation = {
        id: res.data.id,
        title: res.data.annotations?.title?.trim() || '',
        summary: res.data.state?.summary?.trim() || '',
        runState: res.data.state?.runState || 'RUN_STATE_IDLE',
        projectId: res.data.metadata?.projectId ?? null,
        updateTime: res.data.state?.updateTime ?? null,
        source: 'conversation_service',
      };
      this.store.upsertObservedAntigravitySession({
        conversationId: conv.id,
        title: conv.title,
        summary: conv.summary,
        runState: conv.runState,
        projectId: conv.projectId,
        updateTime: conv.updateTime,
      });
      const customAlias = this.store.getSessionAlias('antigravity', conv.id);
      if (customAlias) {
        conv.title = customAlias;
      }
      return conv;
    }

    const fallback = this.store
      .listObservedAntigravitySessions(50)
      .find((s) => s.id === conversationId);
    return fallback ?? null;
  }

  /**
   * Lists non-archived (and optionally archived) live conversation IDs directly from ConversationService.
   * Returns `null` when Antigravity is offline/unreachable so callers never falsely invalidate.
   */
  async listActiveConversationIds(
    pageSize = 200,
  ): Promise<{ complete: boolean; ids: Set<string>; archivedIds: Set<string> } | null> {
    const activeRes = await this.callConversationService<{
      conversations?: Array<{ id?: string }>;
    }>('ListConversations', { pageSize, includeArchived: false });
    if (!activeRes.ok || !Array.isArray(activeRes.data?.conversations)) {
      return null;
    }
    const ids = new Set<string>();
    for (const c of activeRes.data.conversations) {
      if (typeof c.id === 'string' && c.id) ids.add(c.id);
    }

    const archivedIds = new Set<string>();
    const allRes = await this.callConversationService<{
      conversations?: Array<{ id?: string }>;
    }>('ListConversations', { pageSize, includeArchived: true });
    if (allRes.ok && Array.isArray(allRes.data?.conversations)) {
      for (const c of allRes.data.conversations) {
        if (typeof c.id === 'string' && c.id && !ids.has(c.id)) {
          archivedIds.add(c.id);
        }
      }
    }

    return {
      complete: activeRes.data.conversations.length < pageSize,
      ids,
      archivedIds,
    };
  }

  /**
   * Checks whether an Antigravity conversation is still active or has been archived/deleted.
   * G71: Requires list corroboration (`nonArchivedLive`) and specific per-ID not-found errors:
   * - If `ListConversations` failed (`nonArchivedLive == null`), returns `'unknown'` (never invalidates).
   * - If the conversation is still present in the active `ListConversations` set, returns `'active'`
   *   even if `GetConversation` fails or returns HTTP 404.
   * - Only marks `'deleted'` when absent from active list AND `GetConversation` returns a specific
   *   conversation-not-found error for that exact `conversationId`.
   */
  async checkConversationLiveness(
    conversationId: string,
    nonArchivedLive?: { complete: boolean; ids: Set<string>; archivedIds?: Set<string> } | null,
  ): Promise<{
    state: 'active' | 'archived' | 'deleted' | 'unknown';
    reason?: string;
  }> {
    if (!nonArchivedLive) {
      return { state: 'unknown' };
    }
    if (nonArchivedLive.ids.has(conversationId)) {
      return { state: 'active' };
    }
    if (nonArchivedLive.archivedIds?.has(conversationId)) {
      return { state: 'archived', reason: 'Antigravity conversation archived' };
    }
    const res = await this.callConversationService<Record<string, unknown>>(
      'GetConversation',
      { conversationId },
    );
    if (!res.ok) {
      if (isAntigravityConversationNotFoundError(res.error, conversationId)) {
        return { state: 'deleted', reason: 'Antigravity conversation deleted' };
      }
      return { state: 'unknown' };
    }
    if (!res.data || typeof res.data !== 'object') {
      return { state: 'unknown' };
    }
    const explicit = detectAntigravityArchivedOrDeleted(res.data);
    if (explicit) {
      return explicit;
    }
    // If we have a complete non-archived list (fewer items than pageSize) and no archivedIds set
    // was supplied (e.g., direct caller), absence from the complete non-archived list proves archived.
    if (
      nonArchivedLive.complete &&
      !nonArchivedLive.archivedIds &&
      !nonArchivedLive.ids.has(conversationId)
    ) {
      return { state: 'archived', reason: 'Antigravity conversation archived' };
    }
    return { state: 'active' };
  }

  private execAgentApi(args: string[]): Promise<{
    ok: boolean;
    stdout: string;
    stderr: string;
    code?: number | null;
    signal?: NodeJS.Signals | null;
  }> {
    if (!this.agentApiBin) {
      return Promise.resolve({
        ok: false,
        stdout: '',
        stderr: 'agentapi not found',
        code: null,
        signal: null,
      });
    }
    const bin = this.agentApiBin;
    const creds = this.getCredentials();
    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      const child = spawn(bin, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          ...(creds.lsAddress ? { ANTIGRAVITY_LS_ADDRESS: creds.lsAddress } : {}),
          ...(creds.csrfToken ? { ANTIGRAVITY_CSRF_TOKEN: creds.csrfToken } : {}),
        },
      });
      const timer = setTimeout(() => {
        try {
          child.kill('SIGTERM');
        } catch {
          // ignore
        }
        resolve({ ok: false, stdout, stderr: 'agentapi timed out' });
      }, 15_000);

      child.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({ ok: false, stdout, stderr: err.message, code: null, signal: null });
      });
      child.on('close', (code, signal) => {
        clearTimeout(timer);
        resolve({
          ok: code === 0,
          stdout: stdout.trim(),
          stderr: stderr.trim(),
          code,
          signal: signal ?? null,
        });
      });
    });
  }

  private formatExecFailure(res: {
    stdout: string;
    stderr: string;
    code?: number | null;
    signal?: NodeJS.Signals | null;
  }): string {
    if (res.stderr) return res.stderr.slice(0, 200);
    if (res.stdout) return res.stdout.slice(0, 200);
    if (res.signal) return `killed by ${res.signal}`;
    if (typeof res.code === 'number') return `exit code ${res.code} (no stderr)`;
    return 'unknown error';
  }

  /**
   * Pushes a message directly into an existing Antigravity conversation using
   * `agentapi send-message`, falling back cleanly to inbox+hook delivery
   * if agentapi is unavailable.
   */
  async pushMessage(
    conversationId: string,
    prompt: string,
  ): Promise<AntigravityPushResult> {
    this.agentApiBin = this.agentApiBin ?? this.discoverAgentApi();
    if (!this.agentApiBin) {
      return {
        delivered: false,
        mechanism: 'inbox_fallback',
        detail:
          'Queued in Antigravity inbox (install/enable the AgAside Sidecar for instant push wake via agentapi, or let the PreInvocation hook inject on next turn).',
      };
    }

    // Verified syntax:
    // 1. Sidecar mode: `agentapi send-message --as-user <recipient_id> <content>` (note: --title cannot be used with --as-user)
    // 2. Standalone mode: `agentapi send-message --title=... <recipient_id> <content>` (delivers immediately as HIGH priority message)
    const attempt1 = await this.execAgentApi([
      'send-message',
      '--as-user',
      conversationId,
      prompt,
    ]);
    if (attempt1.ok) {
      return {
        delivered: true,
        mechanism: 'agentapi',
        detail: 'Delivered immediately via Antigravity Sidecar `agentapi send-message --as-user`.',
      };
    }

    const attempt2 = await this.execAgentApi([
      'send-message',
      '--title=Darii',
      conversationId,
      prompt,
    ]);
    if (attempt2.ok) {
      return {
        delivered: true,
        mechanism: 'agentapi',
        detail: 'Delivered immediately via Antigravity `agentapi send-message`.',
      };
    }

    const err1 = this.formatExecFailure(attempt1);
    const err2 = this.formatExecFailure(attempt2);
    const summary = err1 === err2 ? err2 : `sidecar: ${err1}; standalone: ${err2}`;
    return {
      delivered: false,
      mechanism: 'inbox_fallback',
      detail: `agentapi push failed (${summary}); message preserved in inbox for hook/MCP pull.`,
    };
  }
}
