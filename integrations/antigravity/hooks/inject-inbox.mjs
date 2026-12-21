#!/usr/bin/env node
/**
 * Antigravity SessionStart / PreInvocation hook for AgAside Bridge.
 *
 * 1. Registers the active conversationId + live LS credentials with the local bridge.
 * 2. On invocationNum === 0 (once per user turn), pulls unread messages from any
 *    bound Aside session or resolved Mobile Verification Handoff and injects them
 *    into the conversation context automatically.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BRIDGE_URL = (process.env.AGASIDE_BRIDGE_URL || 'http://127.0.0.1:4789').replace(
  /\/+$/,
  '',
);

function resolveDataDir() {
  const bridgeDir = path.join(os.homedir(), '.bridge');
  const dariiDir = path.join(os.homedir(), '.darii');
  const legacyDir = path.join(os.homedir(), '.agaside-bridge');
  if (process.env.BRIDGE_DATA_DIR?.trim()) return process.env.BRIDGE_DATA_DIR.trim();
  if (process.env.DARII_DATA_DIR?.trim()) return process.env.DARII_DATA_DIR.trim();
  if (fs.existsSync(bridgeDir)) return bridgeDir;
  if (fs.existsSync(dariiDir)) return dariiDir;
  if (fs.existsSync(legacyDir)) return legacyDir;
  return bridgeDir;
}

function readLocalAdminToken() {
  if (process.env.BRIDGE_ADMIN_TOKEN?.trim()) {
    return process.env.BRIDGE_ADMIN_TOKEN.trim();
  }
  try {
    const p = path.join(resolveDataDir(), 'admin.token');
    if (fs.existsSync(p)) {
      return fs.readFileSync(p, 'utf8').trim();
    }
  } catch {
    // ignore
  }
  return '';
}

function persistRuntimeCredentialsLocally() {
  const lsAddress = process.env.ANTIGRAVITY_LS_ADDRESS?.trim();
  const csrfToken = process.env.ANTIGRAVITY_CSRF_TOKEN?.trim();
  const projectId = process.env.ANTIGRAVITY_PROJECT_ID?.trim();
  if (!lsAddress || !csrfToken) return;

  const dataDir = resolveDataDir();
  const runtimePath = path.join(dataDir, 'runtime.json');
  try {
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      runtimePath,
      JSON.stringify(
        {
          lsAddress,
          csrfToken,
          ...(projectId ? { projectId } : {}),
          updatedAt: new Date().toISOString(),
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );
  } catch {
    // Non-fatal
  }
}

function readStdin() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

async function main() {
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
  const eventName = String(payload.hookEventName || '');
  const invocationNum = Number(payload.invocationNum ?? 0);

  if (!convId) {
    process.stdout.write('{}\n');
    return;
  }

  // Always keep runtime.json fresh on disk when LS credentials are in hook env
  persistRuntimeCredentialsLocally();

  // Debounce PreInvocation so we only check once at the start of a turn
  if (eventName === 'PreInvocation' && invocationNum > 0) {
    process.stdout.write('{}\n');
    return;
  }

  // Skip registering child/subagent conversations so they never pollute the Bindings picker
  const rootConvId =
    process.env.ANTIGRAVITY_ROOT_CONVERSATION_ID?.trim() ||
    (typeof payload.rootConversationId === 'string'
      ? payload.rootConversationId.trim()
      : '');
  const isChildSubagent =
    Boolean(payload.parentConversationId) ||
    Boolean(rootConvId && rootConvId !== convId);

  const adminToken = readLocalAdminToken();
  const authHeaders = adminToken ? { Authorization: `Bearer ${adminToken}` } : {};

  try {
    // 1. Lightweight heartbeat so the bridge knows active top-level conversation + LS creds
    if (!isChildSubagent) {
      await fetch(`${BRIDGE_URL}/api/sessions/antigravity/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({
          conversationId: convId,
          title: typeof payload.title === 'string' ? payload.title : undefined,
          lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS || undefined,
          csrfToken: process.env.ANTIGRAVITY_CSRF_TOKEN || undefined,
          projectId: process.env.ANTIGRAVITY_PROJECT_ID || undefined,
          runState: 'RUN_STATE_RUNNING',
        }),
        signal: AbortSignal.timeout(700),
      }).catch(() => undefined);
    }

    // 2. Pull unread messages exclusively for THIS conversationId
    const res = await fetch(
      `${BRIDGE_URL}/api/hooks/inbox/${encodeURIComponent(convId)}?markRead=true`,
      { headers: authHeaders, signal: AbortSignal.timeout(900) },
    );
    if (!res.ok) {
      process.stdout.write('{}\n');
      return;
    }
    const data = await res.json();
    const batches = Array.isArray(data.unreadBatches) ? data.unreadBatches : [];
    if (batches.length === 0) {
      process.stdout.write('{}\n');
      return;
    }

    const sections = batches.map((batch) => {
      const lines = batch.messages.map(
        (m) => `- [${m.sender} | ${m.kind} | ${m.createdAt}]:\n${m.body}`,
      );
      return `Channel "${batch.binding.name}" (Aside: ${batch.binding.asideTitle || batch.binding.asideSessionId}):\n${lines.join('\n')}`;
    });

    const output = {
      injectSteps: [
        {
          systemMessage: {
            systemMessage:
              `New unread message(s) received via AgAside Bridge for this bound conversation:\n\n` +
              sections.join('\n\n'),
          },
        },
      ],
    };
    process.stdout.write(JSON.stringify(output) + '\n');
  } catch {
    // Fail open if bridge daemon is not running
    process.stdout.write('{}\n');
  }
}

void main();
