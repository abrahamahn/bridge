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
import type { LiveAntigravityConversation } from '../types.js';

export interface AntigravityPushResult {
  delivered: boolean;
  mechanism: 'agentapi' | 'inbox_fallback';
  detail: string;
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
          error: `ConversationService/${method} HTTP ${res.status}: ${text.slice(0, 200)}`,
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

  async listConversations(pageSize = 30): Promise<{
    conversations: LiveAntigravityConversation[];
    error?: string;
  }> {
    const live = await this.callConversationService<{
      conversations?: Array<{
        id: string;
        metadata?: { projectId?: string };
        annotations?: { title?: string };
        state?: { summary?: string; runState?: string; updateTime?: string };
      }>;
    }>('ListConversations', { pageSize, includeArchived: false });

    const byId = new Map<string, LiveAntigravityConversation>();

    if (live.ok && Array.isArray(live.data?.conversations)) {
      for (const c of live.data.conversations) {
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
    }

    // Merge hook-observed sessions that might not be in ConversationService response
    for (const obs of this.store.listObservedAntigravitySessions(40)) {
      if (!byId.has(obs.id)) {
        byId.set(obs.id, obs);
      }
    }

    return {
      conversations: Array.from(byId.values()),
      error: live.ok ? undefined : live.error,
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
      return {
        id: res.data.id,
        title: res.data.annotations?.title?.trim() || '',
        summary: res.data.state?.summary?.trim() || '',
        runState: res.data.state?.runState || 'RUN_STATE_IDLE',
        projectId: res.data.metadata?.projectId ?? null,
        updateTime: res.data.state?.updateTime ?? null,
        source: 'conversation_service',
      };
    }

    const fallback = this.store
      .listObservedAntigravitySessions(50)
      .find((s) => s.id === conversationId);
    return fallback ?? null;
  }

  private execAgentApi(args: string[]): Promise<{
    ok: boolean;
    stdout: string;
    stderr: string;
  }> {
    if (!this.agentApiBin) {
      return Promise.resolve({
        ok: false,
        stdout: '',
        stderr: 'agentapi not found',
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
        resolve({ ok: false, stdout, stderr: err.message });
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({ ok: code === 0, stdout: stdout.trim(), stderr: stderr.trim() });
      });
    });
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
      '--title=AgAside Bridge',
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

    return {
      delivered: false,
      mechanism: 'inbox_fallback',
      detail: `agentapi push failed (${attempt2.stderr || attempt1.stderr}); message preserved in inbox for hook/MCP pull.`,
    };
  }
}
