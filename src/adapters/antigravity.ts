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
  offline?: boolean;
}

/**
 * G93: Detects connection-refused / unreachable errors indicating a stale or closed Antigravity
 * language server port (distinct from HTTP auth/RPC errors).
 */
export function isAntigravityConnectionRefusedError(err?: string): boolean {
  if (!err) return false;
  return /econnrefused|connection refused|connect:\s*connection refused|fetch failed|failed to connect|unable to connect|dial tcp[^\n]*refused/i.test(
    err,
  );
}

export interface AntigravityAdapterOptions {
  /** G93: Optional hook to rediscover a live Antigravity language server after `ECONNREFUSED`. */
  discoverLiveServer?: (
    failedAddress?: string,
  ) => Promise<RuntimeAntigravityCredentials | null>;
  /** Optional custom `agentapi` runner (primarily for deterministic unit testing). */
  agentApiRunner?: (
    args: string[],
    creds: RuntimeAntigravityCredentials,
  ) => Promise<{
    ok: boolean;
    stdout: string;
    stderr: string;
    code?: number | null;
    signal?: NodeJS.Signals | null;
  }>;
  /** Optional explicit agentapi path override. */
  agentApiBin?: string | null;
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
  private readonly staleAddresses = new Set<string>();
  private offlineNotified = false;
  private statusNotice: string | null = null;
  private readonly discoverLiveServerHook?: (
    failedAddress?: string,
  ) => Promise<RuntimeAntigravityCredentials | null>;
  private readonly agentApiRunner?: AntigravityAdapterOptions['agentApiRunner'];

  constructor(
    private readonly runtimeStatePath: string,
    private readonly store: BridgeStore,
    options: AntigravityAdapterOptions = {},
  ) {
    this.agentApiBin =
      options.agentApiBin !== undefined
        ? options.agentApiBin
        : this.discoverAgentApi();
    this.discoverLiveServerHook = options.discoverLiveServer;
    this.agentApiRunner = options.agentApiRunner;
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
    const cleanAddr = creds.lsAddress?.trim();
    if (cleanAddr) {
      this.staleAddresses.delete(cleanAddr);
    }
    if (cleanAddr || creds.csrfToken || creds.projectId) {
      writeRuntimeAntigravityCredentials(this.runtimeStatePath, {
        ...creds,
        lsAddress: cleanAddr,
      });
      this.markOnline(cleanAddr);
    }
  }

  getCredentials(): RuntimeAntigravityCredentials {
    return readRuntimeAntigravityCredentials(this.runtimeStatePath);
  }

  /** G93: Marks a dead `lsAddress` stale so future lookups skip it until refreshed. */
  markAddressStale(address?: string): void {
    const clean = address?.trim();
    if (clean) {
      this.staleAddresses.add(clean);
    }
  }

  isAddressStale(address?: string): boolean {
    const clean = address?.trim();
    return Boolean(clean && this.staleAddresses.has(clean));
  }

  getStatusNotice(): string | null {
    return this.statusNotice;
  }

  isOffline(): boolean {
    return this.offlineNotified;
  }

  private markOffline(failedAddress?: string): void {
    this.statusNotice = 'Antigravity is not running';
    if (!this.offlineNotified) {
      this.offlineNotified = true;
      this.store.recordAudit({
        eventType: 'antigravity_offline',
        actor: 'antigravity_adapter',
        allowed: false,
        reason: 'Antigravity is not running',
        details: {
          failedAddress: failedAddress ?? null,
        },
      });
    }
  }

  private markOnline(lsAddress?: string): void {
    this.statusNotice = null;
    if (this.offlineNotified) {
      this.offlineNotified = false;
      this.store.recordAudit({
        eventType: 'antigravity_online',
        actor: 'antigravity_adapter',
        allowed: true,
        reason: 'Antigravity reconnected',
        details: { lsAddress: lsAddress ?? null },
      });
    }
  }

  private async probeConversationEndpoint(
    lsAddress: string,
    csrfToken?: string,
  ): Promise<boolean> {
    if (!lsAddress || !csrfToken) return false;
    try {
      const res = await fetch(
        `http://${lsAddress}/product.v1.ConversationService/ListConversations`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Connect-Protocol-Version': '1',
            'x-antigravity-csrf-token': csrfToken,
          },
          body: JSON.stringify({ pageSize: 1, includeArchived: false }),
          signal: AbortSignal.timeout(2000),
        },
      );
      return res.ok;
    } catch {
      return false;
    }
  }

  /**
   * G93: Attempts to rediscover a live Antigravity language server after `ECONNREFUSED`:
   * 1. Runs any injected `discoverLiveServer` hook.
   * 2. Re-reads `runtime.json`, sibling documented Bridge data dirs (only when using the default
   *    home dir), and `process.env.ANTIGRAVITY_LS_ADDRESS` for any non-stale live candidate.
   */
  async rediscoverServer(
    failedAddress?: string,
  ): Promise<RuntimeAntigravityCredentials | null> {
    if (failedAddress) {
      this.markAddressStale(failedAddress);
    }
    const existing = this.getCredentials();

    if (this.discoverLiveServerHook) {
      try {
        const found = await this.discoverLiveServerHook(failedAddress);
        const foundAddr = found?.lsAddress?.trim();
        if (foundAddr && foundAddr !== failedAddress) {
          const merged: RuntimeAntigravityCredentials = {
            lsAddress: foundAddr,
            csrfToken: found?.csrfToken?.trim() || existing.csrfToken,
            projectId: found?.projectId?.trim() || existing.projectId,
          };
          this.refreshCredentials(merged);
          return merged;
        }
      } catch {
        // fall through to offline handling
      }
      return null;
    }

    const candidates: RuntimeAntigravityCredentials[] = [];
    // 1. Re-read own runtime.json (a hook or MCP stdio startup may have written a fresher port)
    const freshFile = readRuntimeAntigravityCredentials(this.runtimeStatePath);
    if (freshFile.lsAddress) candidates.push(freshFile);

    // 2. Check current process env in case it differs from the failed address
    if (process.env.ANTIGRAVITY_LS_ADDRESS?.trim()) {
      candidates.push({
        lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS.trim(),
        csrfToken:
          process.env.ANTIGRAVITY_CSRF_TOKEN?.trim() || existing.csrfToken,
        projectId:
          process.env.ANTIGRAVITY_PROJECT_ID?.trim() || existing.projectId,
      });
    }

    // 3. If using a default home Bridge data dir, check sibling documented data dirs
    //    (`~/.bridge`, `~/.darii`, `~/.agaside-bridge`) for fresher `runtime.json` written by hooks.
    const home = os.homedir();
    const defaultDirs = [
      path.join(home, '.bridge'),
      path.join(home, '.darii'),
      path.join(home, '.agaside-bridge'),
    ];
    const myDir = path.dirname(path.resolve(this.runtimeStatePath));
    if (defaultDirs.some((d) => path.resolve(d) === myDir)) {
      for (const dir of defaultDirs) {
        const p = path.join(dir, 'runtime.json');
        if (path.resolve(p) === path.resolve(this.runtimeStatePath)) continue;
        if (!fs.existsSync(p)) continue;
        const sib = readRuntimeAntigravityCredentials(p);
        if (sib.lsAddress) candidates.push(sib);
      }
    }

    const tried = new Set<string>();
    for (const cand of candidates) {
      const addr = cand.lsAddress?.trim();
      const token = cand.csrfToken?.trim() || existing.csrfToken;
      if (!addr || addr === failedAddress || this.staleAddresses.has(addr)) continue;
      if (tried.has(addr)) continue;
      tried.add(addr);
      if (await this.probeConversationEndpoint(addr, token)) {
        const merged: RuntimeAntigravityCredentials = {
          lsAddress: addr,
          csrfToken: token,
          projectId: cand.projectId ?? existing.projectId,
        };
        this.refreshCredentials(merged);
        return merged;
      }
    }
    return null;
  }

  private async callConversationService<T>(
    method: string,
    body: Record<string, unknown>,
    allowRediscover = true,
  ): Promise<{ ok: boolean; data?: T; error?: string; offline?: boolean }> {
    let creds = this.getCredentials();
    if (creds.lsAddress && this.isAddressStale(creds.lsAddress) && allowRediscover) {
      const found = await this.rediscoverServer(creds.lsAddress);
      if (found) creds = found;
    }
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
      this.markOnline(creds.lsAddress);
      return { ok: true, data };
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const causeCode =
        err instanceof Error && typeof (err.cause as { code?: unknown } | undefined)?.code === 'string'
          ? String((err.cause as { code: string }).code)
          : '';
      const combinedErr = causeCode ? `${errMsg} (${causeCode})` : errMsg;
      if (isAntigravityConnectionRefusedError(combinedErr)) {
        this.markAddressStale(creds.lsAddress);
        if (allowRediscover) {
          const rediscovered = await this.rediscoverServer(creds.lsAddress);
          if (rediscovered?.lsAddress) {
            return this.callConversationService<T>(method, body, false);
          }
        }
        this.markOffline(creds.lsAddress);
        return {
          ok: false,
          offline: true,
          error: `Antigravity is not running (${combinedErr})`,
        };
      }
      return {
        ok: false,
        error: combinedErr,
      };
    }
  }

  async checkHealth(): Promise<{
    conversationServiceConnected: boolean;
    antigravityRunning: boolean;
    statusNotice: string | null;
    agentApiAvailable: boolean;
    agentApiPath: string | null;
    lsAddress: string | null;
    error?: string;
  }> {
    this.agentApiBin = this.agentApiBin ?? this.discoverAgentApi();
    const ping = await this.callConversationService<{ conversations?: unknown[] }>(
      'ListConversations',
      { pageSize: 1, includeArchived: false },
    );
    const creds = this.getCredentials();
    return {
      conversationServiceConnected: ping.ok,
      antigravityRunning: !ping.offline && !this.offlineNotified,
      statusNotice: ping.ok ? null : this.statusNotice,
      agentApiAvailable: Boolean(this.agentApiBin || this.agentApiRunner),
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

  private execAgentApi(
    args: string[],
    overrideCreds?: RuntimeAntigravityCredentials,
  ): Promise<{
    ok: boolean;
    stdout: string;
    stderr: string;
    code?: number | null;
    signal?: NodeJS.Signals | null;
  }> {
    const creds = overrideCreds ?? this.getCredentials();
    if (this.agentApiRunner) {
      return this.agentApiRunner(args, creds);
    }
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
   * `agentapi send-message`, auto-rediscovering on `ECONNREFUSED` (G93) and falling
   * back cleanly to inbox+hook delivery if Antigravity is unavailable.
   */
  async pushMessage(
    conversationId: string,
    prompt: string,
    allowRediscover = true,
  ): Promise<AntigravityPushResult> {
    this.agentApiBin = this.agentApiBin ?? this.discoverAgentApi();
    if (!this.agentApiBin && !this.agentApiRunner) {
      return {
        delivered: false,
        mechanism: 'inbox_fallback',
        detail:
          'Queued in Antigravity inbox (install/enable the AgAside Sidecar for instant push wake via agentapi, or let the PreInvocation hook inject on next turn).',
      };
    }

    let creds = this.getCredentials();
    if (creds.lsAddress && this.isAddressStale(creds.lsAddress) && allowRediscover) {
      const found = await this.rediscoverServer(creds.lsAddress);
      if (found) {
        creds = found;
      }
    }

    // Verified syntax:
    // 1. Sidecar mode: `agentapi send-message --as-user <recipient_id> <content>` (note: --title cannot be used with --as-user)
    // 2. Standalone mode: `agentapi send-message --title=... <recipient_id> <content>` (delivers immediately as HIGH priority message)
    const attempt1 = await this.execAgentApi(
      ['send-message', '--as-user', conversationId, prompt],
      creds,
    );
    if (attempt1.ok) {
      this.markOnline(creds.lsAddress);
      return {
        delivered: true,
        mechanism: 'agentapi',
        detail: 'Delivered immediately via Antigravity Sidecar `agentapi send-message --as-user`.',
      };
    }

    const err1 = this.formatExecFailure(attempt1);
    // G93: If attempt 1 failed with connection refused, DO NOT waste a second doomed call on the
    // dead port — immediately mark stale, rediscover the live server, and retry ONCE on the new port!
    if (isAntigravityConnectionRefusedError(err1)) {
      this.markAddressStale(creds.lsAddress);
      if (allowRediscover) {
        const rediscovered = await this.rediscoverServer(creds.lsAddress);
        if (rediscovered?.lsAddress) {
          return this.pushMessage(conversationId, prompt, false);
        }
      }
      this.markOffline(creds.lsAddress);
      return {
        delivered: false,
        mechanism: 'inbox_fallback',
        offline: true,
        detail: 'Antigravity is not running',
      };
    }

    const attempt2 = await this.execAgentApi(
      ['send-message', '--title=Darii', conversationId, prompt],
      creds,
    );
    if (attempt2.ok) {
      this.markOnline(creds.lsAddress);
      return {
        delivered: true,
        mechanism: 'agentapi',
        detail: 'Delivered immediately via Antigravity `agentapi send-message`.',
      };
    }

    const err2 = this.formatExecFailure(attempt2);
    if (isAntigravityConnectionRefusedError(err2)) {
      this.markAddressStale(creds.lsAddress);
      if (allowRediscover) {
        const rediscovered = await this.rediscoverServer(creds.lsAddress);
        if (rediscovered?.lsAddress) {
          return this.pushMessage(conversationId, prompt, false);
        }
      }
      this.markOffline(creds.lsAddress);
      return {
        delivered: false,
        mechanism: 'inbox_fallback',
        offline: true,
        detail: 'Antigravity is not running',
      };
    }

    const summary = err1 === err2 ? err2 : `sidecar: ${err1}; standalone: ${err2}`;
    return {
      delivered: false,
      mechanism: 'inbox_fallback',
      detail: `agentapi push failed (${summary}); message preserved in inbox for hook/MCP pull.`,
    };
  }
}
