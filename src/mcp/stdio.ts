import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { AntigravityAdapter } from '../adapters/antigravity.js';
import { AsideAdapter } from '../adapters/aside.js';
import {
  loadConfig,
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

async function isDaemonReachable(baseUrl: string): Promise<boolean> {
  try {
    const res = await fetch(`${baseUrl}/api/health`, {
      signal: AbortSignal.timeout(1200),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function extractSseJsonPayloads(rawText: string): JSONRPCMessage[] {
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

/**
 * Proxies stdio JSON-RPC messages straight to the running local Bridge HTTP
 * daemon so Aside/Antigravity stdio MCP clients trigger real-time WebSocket
 * updates, Auto-Watcher coordination, and agentapi push delivery.
 */
async function runStdioHttpProxy(
  baseUrl: string,
  role: McpRole,
  adminToken: string,
): Promise<void> {
  const endpoint = `${baseUrl}/mcp/${role}`;
  const transport = new StdioServerTransport();

  const extraHeaders: Record<string, string> = {};
  if (adminToken) {
    extraHeaders['Authorization'] = `Bearer ${adminToken}`;
  }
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

  transport.onmessage = async (message: JSONRPCMessage) => {
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          ...extraHeaders,
        },
        body: JSON.stringify(message),
      });

      if (res.status === 202 || res.status === 204) {
        return;
      }

      const contentType = res.headers.get('content-type') ?? '';
      const rawText = await res.text();
      if (!rawText.trim()) return;

      if (contentType.includes('text/event-stream')) {
        for (const parsed of extractSseJsonPayloads(rawText)) {
          await transport.send(parsed);
        }
        return;
      }

      try {
        const parsed = JSON.parse(rawText) as JSONRPCMessage;
        await transport.send(parsed);
      } catch {
        // ignore unparseable response on notifications
      }
    } catch (err) {
      if ('id' in message && message.id !== undefined) {
        await transport.send({
          jsonrpc: '2.0',
          id: message.id,
          error: {
            code: -32603,
            message: `AgAside Bridge relay daemon at ${baseUrl} is unreachable (${err instanceof Error ? err.message : String(err)}). Start the relay daemon to deliver live messages.`,
          },
        });
      }
    }
  };

  await transport.start();
}

async function runDirectStandalone(role: McpRole): Promise<void> {
  const config = loadConfig();
  const store = new BridgeStore(config.dbPath);
  const aside = new AsideAdapter(config.asideBin, config.asideTimeoutMs);
  const antigravity = new AntigravityAdapter(config.runtimeStatePath, store);
  const router = new BridgeRouter(store, aside, antigravity);

  const server = createBridgeMcpServer(router, role, {
    defaultConversationId: process.env.ANTIGRAVITY_CONVERSATION_ID,
    defaultChannelToken: process.env.BRIDGE_CHANNEL_TOKEN,
    defaultAsideSessionId: process.env.ASIDE_SESSION_ID,
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

async function main() {
  const role = parseRole();
  const config = loadConfig();
  const baseUrl = getDaemonBaseUrl(config.port);

  // If Antigravity launched this stdio MCP process with live LS creds, persist them immediately
  if (process.env.ANTIGRAVITY_LS_ADDRESS && process.env.ANTIGRAVITY_CSRF_TOKEN) {
    writeRuntimeAntigravityCredentials(config.runtimeStatePath, {
      lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS.trim(),
      csrfToken: process.env.ANTIGRAVITY_CSRF_TOKEN.trim(),
      projectId: process.env.ANTIGRAVITY_PROJECT_ID?.trim(),
    });
  }

  if (
    process.env.AGASIDE_STDIO_DIRECT !== '1' &&
    (await isDaemonReachable(baseUrl))
  ) {
    await runStdioHttpProxy(baseUrl, role, config.adminToken);
    return;
  }

  await runDirectStandalone(role);
}

main().catch((err) => {
  console.error('[agaside-mcp] fatal:', err);
  process.exit(1);
});
