#!/usr/bin/env node
/**
 * Antigravity PreToolUse hook for AgAside Bridge.
 *
 * Reads Antigravity's trusted `conversationId` from stdin JSON and overwrites
 * bridge MCP tool arguments with `_verifiedConversationId`, preventing any
 * session from spoofing another session's binding.
 */
import fs from 'node:fs';

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function main() {
  const raw = readStdin().trim();
  if (!raw) {
    process.stdout.write('{}\n');
    return;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write('{}\n');
    return;
  }

  const convId =
    typeof payload.conversationId === 'string'
      ? payload.conversationId.trim()
      : '';
  const toolCall = payload.toolCall || {};
  const toolName = typeof toolCall.name === 'string' ? toolCall.name : '';
  const args =
    toolCall.args && typeof toolCall.args === 'object' ? toolCall.args : {};

  if (!convId) {
    process.stdout.write('{}\n');
    return;
  }

  // HK-3: Match exact configured Bridge MCP server names (never loose substring includes)
  const configuredServer = (process.env.BRIDGE_MCP_SERVER_NAME || '').trim();
  const allowedServers = new Set(
    ['agaside-bridge', 'bridge', 'darii-bridge', configuredServer].filter(Boolean),
  );

  // Case 1: Lazy MCP invocation via call_mcp_tool
  if (toolName === 'call_mcp_tool') {
    const serverName = String(args.ServerName || '').trim();
    const mcpToolName = String(args.ToolName || '').trim();
    if (allowedServers.has(serverName) && mcpToolName.startsWith('bridge_')) {
      const existingArgs =
        args.Arguments && typeof args.Arguments === 'object'
          ? args.Arguments
          : {};
      process.stdout.write(
        JSON.stringify({
          decision: 'allow',
          overwrite: {
            Arguments: {
              ...existingArgs,
              _verifiedConversationId: convId,
            },
          },
        }) + '\n',
      );
      return;
    }
  }

  // Case 2: Eager MCP tool invocation directly named bridge_*
  if (toolName.startsWith('bridge_')) {
    process.stdout.write(
      JSON.stringify({
        decision: 'allow',
        overwrite: {
          _verifiedConversationId: convId,
        },
      }) + '\n',
    );
    return;
  }

  process.stdout.write('{}\n');
}

main();
