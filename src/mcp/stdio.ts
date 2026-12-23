import { pathToFileURL } from 'node:url';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { AntigravityAdapter } from '../adapters/antigravity.js';
import { AsideAdapter } from '../adapters/aside.js';
import {
  loadConfig,
  readAdminToken,
  writeRuntimeAntigravityCredentials,
} from '../config.js';
import { BridgeRouter } from '../core/router.js';
import { BridgeStore } from '../store/db.js';
import { createBridgeMcpServer, type McpRole } from './server.js';

function parseRole(): McpRole {
  const idx = process.argv.indexOf('--role');
  const val = idx >= 0 ? process.argv[idx + 1] : process.env.BRIDGE_MCP_ROLE;
  return val === 'aside' ? 'aside' : 'antigravity';
}

function getDaemonBaseUrl(defaultPort: number): string {
  const raw =
    process.env.AGASIDE_BRIDGE_URL?.trim() || `http://127.0.0.1:${defaultPort}`;
  return raw.replace(/\/+$/, '');
}

export async function isDaemonReachable(
  baseUrl: string,
  timeoutMs = 800,
): Promise<boolean> {
  try {
    const res = await fetch(`${baseUrl}/api/health`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export function extractSseJsonPayloads(rawText: string): JSONRPCMessage[] {
  const results: JSONRPCMessage[] = [];
  for (const line of rawText.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload) continue;
    try {
      results.push(JSON.parse(payload) as JSONRPCMessage);
    } catch {
      // ignore non-JSON SSE keepalive lines
    }
  }
  return results;
}

export interface DynamicStdioBridgeOptions {
  baseUrl: string;
  role: McpRole;
  getAdminToken: () => string;
  extraHeaders?: Record<string, string>;
  directOnly?: boolean;
  healthTimeoutMs?: number;
  createStandalone: () => {
    server: McpServer;
    close?: () => void | Promise<void>;
  };
  sendResponse: (msg: JSONRPCMessage) => Promise<void>;
}

export interface DynamicStdioBridge {
  handleMessage: (message: JSONRPCMessage) => Promise<'proxy' | 'standalone'>;
  getLastMode: () => 'proxy' | 'standalone' | null;
  close: () => Promise<void>;
}

const INTERNAL_LAZY_INIT_ID = '__bridge_lazy_standalone_init__';

/**
 * G77: Per-call dynamic stdio <-> HTTP proxy dispatcher.
 * - Rechecks `/api/health` on every incoming JSON-RPC message so a connector
 *   started before the relay (e.g. after a reboot) automatically switches to
 *   the live HTTP proxy as soon as the relay becomes reachable.
 * - Never falls back to standalone after an HTTP POST has already been sent,
 *   guaranteeing a message stored by the relay is never double-sent.
 * - When the relay is unreachable before the call, routes to a lazily
 *   initialized in-process standalone MCP server that queues the message once
 *   in SQLite for the relay's DeliveryWorker to deliver once running.
 */
export function createDynamicStdioBridge(
  opts: DynamicStdioBridgeOptions,
): DynamicStdioBridge {
  const endpoint = `${opts.baseUrl.replace(/\/+$/, '')}/mcp/${opts.role}`;
  const healthTimeoutMs = opts.healthTimeoutMs ?? 800;

  let lastMode: 'proxy' | 'standalone' | null = null;
  let savedInitParams: unknown = null;
  let standaloneReady: Promise<{
    clientTransport: InMemoryTransport;
    initialized: boolean;
    cleanup: () => Promise<void>;
  }> | null = null;
  let standaloneInitWaiter: (() => void) | null = null;
  let standaloneInitialized = false;

  const ensureStandalone = async (incomingIsInit: boolean) => {
    if (!standaloneReady) {
      standaloneReady = (async () => {
        const [clientTransport, serverTransport] =
          InMemoryTransport.createLinkedPair();
        const created = opts.createStandalone();
        clientTransport.onmessage = (msg: JSONRPCMessage) => {
          if (
            'id' in msg &&
            msg.id === INTERNAL_LAZY_INIT_ID
          ) {
            const done = standaloneInitWaiter;
            standaloneInitWaiter = null;
            done?.();
            return;
          }
          void opts.sendResponse(msg);
        };
        await created.server.connect(serverTransport);
        await clientTransport.start();
        return {
          clientTransport,
          initialized: false,
          cleanup: async () => {
            try {
              await clientTransport.close();
            } catch {}
            try {
              await created.server.close();
            } catch {}
            try {
              await created.close?.();
            } catch {}
          },
        };
      })();
    }

    const inst = await standaloneReady;
    if (incomingIsInit) {
      standaloneInitialized = true;
      return inst;
    }

    if (!standaloneInitialized) {
      standaloneInitialized = true;
      await new Promise<void>((resolve) => {
        standaloneInitWaiter = resolve;
        const initMsg: JSONRPCMessage = {
          jsonrpc: '2.0',
          id: INTERNAL_LAZY_INIT_ID,
          method: 'initialize',
          params:
            savedInitParams && typeof savedInitParams === 'object'
              ? (savedInitParams as Record<string, unknown>)
              : {
                  protocolVersion: '2025-03-26',
                  capabilities: {},
                  clientInfo: { name: 'bridge-stdio-fallback', version: '0.1.0' },
                },
        };
        void inst.clientTransport.send(initMsg);
      });
      await inst.clientTransport.send({
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      });
    }

    return inst;
  };

  const isJsonRpcResponse = (val: unknown): val is JSONRPCMessage => {
    if (!val || typeof val !== 'object') return false;
    const obj = val as Record<string, unknown>;
    return (
      obj.jsonrpc === '2.0' &&
      ('result' in obj || 'error' in obj)
    );
  };

  const emitProxyError = async (
    message: JSONRPCMessage,
    code: number,
    detail: string,
  ): Promise<void> => {
    if ('id' in message && message.id !== undefined) {
      await opts.sendResponse({
        jsonrpc: '2.0',
        id: message.id,
        error: {
          code,
          message: detail,
        },
      });
    }
  };

  const forwardHttp = async (message: JSONRPCMessage): Promise<void> => {
    const hasId = 'id' in message && message.id !== undefined;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(opts.extraHeaders ?? {}),
    };
    const token = opts.getAdminToken().trim();
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(message),
      });

      if (res.status === 202 || res.status === 204) {
        if (hasId) {
          await emitProxyError(
            message,
            -32000,
            `Bridge relay at ${opts.baseUrl} returned HTTP ${res.status} without a JSON-RPC response.`,
          );
        }
        return;
      }

      const contentType = res.headers.get('content-type') ?? '';
      const rawText = await res.text();
      if (!rawText.trim()) {
        if (hasId) {
          await emitProxyError(
            message,
            -32000,
            `Bridge relay at ${opts.baseUrl} returned HTTP ${res.status} with an empty body.`,
          );
        }
        return;
      }

      if (contentType.includes('text/event-stream')) {
        const payloads = extractSseJsonPayloads(rawText).filter(isJsonRpcResponse);
        if (payloads.length > 0) {
          for (const parsed of payloads) {
            await opts.sendResponse(parsed);
          }
          return;
        }
        if (hasId) {
          await emitProxyError(
            message,
            -32000,
            `Bridge relay at ${opts.baseUrl} returned HTTP ${res.status} SSE stream with no JSON-RPC response.`,
          );
        }
        return;
      }

      try {
        const parsed = JSON.parse(rawText) as unknown;
        if (isJsonRpcResponse(parsed)) {
          await opts.sendResponse(parsed);
          return;
        }
        // G82: Non-JSON-RPC JSON (e.g. HTTP 401 {"ok":false,"error":"unauthorized"} or 500 JSON):
        // return a proper JSON-RPC error carrying the original request id without resending!
        if (hasId) {
          const obj = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
          const errDetail =
            (typeof obj?.error === 'string' && obj.error.trim()) ||
            (typeof obj?.message === 'string' && obj.message.trim()) ||
            rawText.trim().slice(0, 200);
          await emitProxyError(
            message,
            -32000,
            `Bridge relay at ${opts.baseUrl} returned HTTP ${res.status} (${errDetail}).`,
          );
        }
      } catch {
        // G82: Non-JSON error body (HTML/text 500, proxy error, etc.): emit JSON-RPC error for requests
        if (hasId) {
          const snippet = rawText.trim().replace(/\s+/g, ' ').slice(0, 200);
          await emitProxyError(
            message,
            -32000,
            `Bridge relay at ${opts.baseUrl} returned non-JSON HTTP ${res.status} (${snippet}).`,
          );
        }
      }
    } catch (err) {
      // G77: Never re-execute in standalone after HTTP transmission started, so a
      // message already persisted by the relay is never duplicated!
      await emitProxyError(
        message,
        -32603,
        `Bridge relay at ${opts.baseUrl} interrupted mid-request (${err instanceof Error ? err.message : String(err)}). Check delivery status before retrying to avoid duplicate sends.`,
      );
    }
  };

  return {
    async handleMessage(message: JSONRPCMessage): Promise<'proxy' | 'standalone'> {
      const isInit = 'method' in message && message.method === 'initialize';
      if (isInit && 'params' in message) {
        savedInitParams = message.params;
      }

      const reachable =
        !opts.directOnly && (await isDaemonReachable(opts.baseUrl, healthTimeoutMs));
      if (reachable) {
        lastMode = 'proxy';
        await forwardHttp(message);
        return 'proxy';
      }

      lastMode = 'standalone';
      const inst = await ensureStandalone(isInit);
      await inst.clientTransport.send(message);
      return 'standalone';
    },

    getLastMode() {
      return lastMode;
    },

    async close() {
      if (standaloneReady) {
        const inst = await standaloneReady;
        await inst.cleanup();
        standaloneReady = null;
        standaloneInitialized = false;
      }
    },
  };
}

async function main() {
  const role = parseRole();
  const config = loadConfig();
  const baseUrl = getDaemonBaseUrl(config.port);

  // If Antigravity launched this stdio MCP process with live LS creds, persist them immediately
  // AND notify any running Bridge relay daemon so queued messages flush right away (G93).
  if (process.env.ANTIGRAVITY_LS_ADDRESS && process.env.ANTIGRAVITY_CSRF_TOKEN) {
    const liveCreds = {
      lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS.trim(),
      csrfToken: process.env.ANTIGRAVITY_CSRF_TOKEN.trim(),
      projectId: process.env.ANTIGRAVITY_PROJECT_ID?.trim(),
    };
    writeRuntimeAntigravityCredentials(config.runtimeStatePath, liveCreds);
    const adminTok = readAdminToken(config.dataDir);
    if (adminTok) {
      void fetch(`${baseUrl}/api/sessions/antigravity/register`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminTok}`,
        },
        body: JSON.stringify({
          conversationId: process.env.ANTIGRAVITY_CONVERSATION_ID?.trim() || undefined,
          lsAddress: liveCreds.lsAddress,
          csrfToken: liveCreds.csrfToken,
          projectId: liveCreds.projectId,
        }),
        signal: AbortSignal.timeout(1200),
      }).catch(() => undefined);
    }
  }

  const extraHeaders: Record<string, string> = {};
  if (process.env.BRIDGE_CHANNEL_TOKEN?.trim()) {
    extraHeaders['X-Bridge-Channel-Token'] =
      process.env.BRIDGE_CHANNEL_TOKEN.trim();
  }
  if (process.env.ASIDE_SESSION_ID?.trim()) {
    extraHeaders['X-Aside-Session-Id'] = process.env.ASIDE_SESSION_ID.trim();
  }
  if (process.env.ANTIGRAVITY_CONVERSATION_ID?.trim()) {
    extraHeaders['X-Antigravity-Conversation-Id'] =
      process.env.ANTIGRAVITY_CONVERSATION_ID.trim();
  }

  const transport = new StdioServerTransport();
  const bridge = createDynamicStdioBridge({
    baseUrl,
    role,
    // G82: Read ONLY the admin.token file (or env var) on each message without re-running
    // full loadConfig() / discoverAsideBinary().
    getAdminToken: () => readAdminToken(config.dataDir),
    extraHeaders,
    directOnly: process.env.AGASIDE_STDIO_DIRECT === '1',
    createStandalone: () => {
      const cfg = loadConfig();
      const store = new BridgeStore(cfg.dbPath);
      const aside = new AsideAdapter(cfg.asideBin, cfg.asideTimeoutMs);
      const antigravity = new AntigravityAdapter(cfg.runtimeStatePath, store);
      const router = new BridgeRouter(store, aside, antigravity);
      const server = createBridgeMcpServer(router, role, {
        defaultConversationId: process.env.ANTIGRAVITY_CONVERSATION_ID,
        defaultChannelToken: process.env.BRIDGE_CHANNEL_TOKEN,
        defaultAsideSessionId: process.env.ASIDE_SESSION_ID,
      });
      return {
        server,
        close: () => store.close(),
      };
    },
    sendResponse: async (msg) => {
      await transport.send(msg);
    },
  });

  // Serialize incoming messages to preserve JSON-RPC ordering across dynamic mode switches
  let queue = Promise.resolve();
  transport.onmessage = (message: JSONRPCMessage) => {
    queue = queue
      .then(() => bridge.handleMessage(message))
      .then(() => undefined)
      .catch((err) => {
        console.error('[agaside-mcp] message dispatch error:', err);
      });
  };
  transport.onclose = () => {
    void bridge.close();
  };

  await transport.start();
}

const isEntryPoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntryPoint) {
  main().catch((err) => {
    console.error('[agaside-mcp] fatal:', err);
    process.exit(1);
  });
}
