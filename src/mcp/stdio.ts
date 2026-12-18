import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { AntigravityAdapter } from '../adapters/antigravity.js';
import { AsideAdapter } from '../adapters/aside.js';
import { loadConfig } from '../config.js';
import { BridgeRouter } from '../core/router.js';
import { BridgeStore } from '../store/db.js';
import { createBridgeMcpServer, type McpRole } from './server.js';

function parseRole(): McpRole {
  const idx = process.argv.indexOf('--role');
  const val = idx >= 0 ? process.argv[idx + 1] : process.env.BRIDGE_MCP_ROLE;
  return val === 'aside' ? 'aside' : 'antigravity';
}

async function main() {
  const role = parseRole();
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

main().catch((err) => {
  console.error('[agaside-mcp] fatal:', err);
  process.exit(1);
});
