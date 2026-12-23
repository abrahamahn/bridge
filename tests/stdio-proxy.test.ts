import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { AntigravityAdapter } from '../src/adapters/antigravity.js';
import { AsideAdapter } from '../src/adapters/aside.js';
import { loadConfig, readAdminToken } from '../src/config.js';
import { DeliveryWorker } from '../src/core/delivery.js';
import { BridgeRouter } from '../src/core/router.js';
import { createBridgeMcpServer } from '../src/mcp/server.js';
import { createDynamicStdioBridge } from '../src/mcp/stdio.js';
import { createBridgeHttpServer } from '../src/server/http.js';
import { BridgeStore } from '../src/store/db.js';

const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()?.();
  }
});

async function getFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on('error', reject);
  });
}

describe('G77: dynamic stdio MCP proxy reconnect & no double-send', () => {
  it('starts connector BEFORE relay, switches to HTTP proxy once relay starts, delivers once, and never duplicates stored messages', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-g77-'));
    const dbPath = path.join(dir, 'bridge.db');
    const runtimePath = path.join(dir, 'runtime.json');
    const port = await getFreePort();
    const adminToken = 'agb_admin_test_g77_token_1234567890';

    // Seed a binding in SQLite before starting the connector
    const seedStore = new BridgeStore(dbPath);
    const seedRouter = new BridgeRouter(
      seedStore,
      new AsideAdapter(null),
      new AntigravityAdapter(runtimePath, seedStore),
    );
    const binding = seedRouter.createBinding({
      name: 'g77-chan',
      antigravityConversationId: 'conv-g77',
      asideSessionId: 'aside-g77',
      asideDeliveryMode: 'push_resume',
    });
    seedStore.close();

    // 1. Start stdio MCP connector FIRST while NOTHING is listening on `port`!
    const responses: JSONRPCMessage[] = [];
    const waitForResponse = async (id: number): Promise<any> => {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const found = responses.find((r) => 'id' in r && r.id === id);
        if (found) return found;
        await new Promise((r) => setTimeout(r, 15));
      }
      throw new Error(`Timed out waiting for JSON-RPC response id=${id}`);
    };

    const bridge = createDynamicStdioBridge({
      baseUrl: `http://127.0.0.1:${port}`,
      role: 'antigravity',
      getAdminToken: () => adminToken,
      healthTimeoutMs: 300,
      createStandalone: () => {
        const store = new BridgeStore(dbPath);
        const router = new BridgeRouter(
          store,
          new AsideAdapter(null),
          new AntigravityAdapter(runtimePath, store),
        );
        const server = createBridgeMcpServer(router, 'antigravity', {
          defaultConversationId: 'conv-g77',
        });
        return { server, close: () => store.close() };
      },
      sendResponse: async (msg) => {
        responses.push(msg);
      },
    });
    cleanups.push(async () => {
      await bridge.close();
      fs.rmSync(dir, { recursive: true, force: true });
    });

    // Connector initializes in standalone mode while relay is down
    const initMode = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'vitest', version: '1.0.0' },
      },
    });
    expect(initMode).toBe('standalone');
    expect((await waitForResponse(1)).result).toBeTruthy();

    await bridge.handleMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });

    // Send #1 while relay is still offline -> queued cleanly with honest wording (never "offline")
    const offlineMode = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'bridge_send_to_aside',
        arguments: {
          binding: binding.id,
          message: 'Queued before relay boot',
          _verifiedConversationId: 'conv-g77',
        },
      },
    });
    expect(offlineMode).toBe('standalone');
    const offlineResp = await waitForResponse(2);
    const offlinePayload = JSON.parse(offlineResp.result.content[0].text);
    expect(offlinePayload.ok).toBe(true);
    expect(offlinePayload.deliveryState).toBe('queued');
    expect(offlinePayload.deliveryDetail).toMatch(/queued for delivery.*once running/i);
    expect(offlinePayload.deliveryDetail).not.toMatch(/offline/i);

    // 2. NOW start the HTTP Relay daemon + DeliveryWorker AFTER the connector is already running!
    const relayStore = new BridgeStore(dbPath);
    const relayAside = new AsideAdapter('/fake/aside.exe');
    const deliveredPrompts: string[] = [];
    relayAside.listSessions = async () => ({
      sessions: [
        { id: 'aside-g77', title: 'G77', status: 'idle', summary: '', updatedAt: null },
      ],
    });
    relayAside.inspectSession = async () => ({
      ok: true,
      session: { id: 'aside-g77', status: 'idle', transcriptRevision: 1 },
      answer: '',
    });
    relayAside.run = async (args) => {
      if (args[0] === 'session' && args[1] === 'resume') {
        deliveredPrompts.push(args.join(' '));
        return { ok: true, code: 0, stdout: 'started', stderr: '' };
      }
      return { ok: true, code: 0, stdout: '{}', stderr: '' };
    };
    const relayAgy = new AntigravityAdapter(runtimePath, relayStore);
    const relayRouter = new BridgeRouter(relayStore, relayAside, relayAgy);
    const worker = new DeliveryWorker(relayRouter);
    relayRouter.attachDeliveryWorker(worker);

    const baseCfg = loadConfig();
    const httpSrv = createBridgeHttpServer(
      {
        ...baseCfg,
        host: '127.0.0.1',
        port,
        dbPath,
        runtimeStatePath: runtimePath,
        adminToken,
        tls: false,
      },
      relayRouter,
    );
    await new Promise<void>((resolve) =>
      httpSrv.server.listen(port, '127.0.0.1', () => resolve()),
    );
    cleanups.push(async () => {
      worker.stop();
      await new Promise<void>((resolve) => httpSrv.server.close(() => resolve()));
      relayStore.close();
    });

    // DeliveryWorker picks up the pre-boot queued message ONCE
    await worker.tick(Date.now());
    expect(deliveredPrompts.length).toBe(1);
    expect(deliveredPrompts[0]).toContain('Queued before relay boot');
    // Simulate turn finished so next send starts cleanly
    relayStore.updateDelivery(offlinePayload.messageId, {
      deliveryState: 'delivered',
      deliveryStatus: 'delivered',
    });

    // 3. Send #2 through the SAME already-running connector -> MUST automatically switch to HTTP proxy!
    const onlineMode = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'bridge_send_to_aside',
        arguments: {
          binding: binding.id,
          message: 'Live after relay boot',
          _verifiedConversationId: 'conv-g77',
        },
      },
    });
    expect(onlineMode).toBe('proxy');
    expect(bridge.getLastMode()).toBe('proxy');
    const onlineResp = await waitForResponse(3);
    const onlinePayload = JSON.parse(onlineResp.result.content[0].text);
    expect(onlinePayload.ok).toBe(true);
    expect(onlinePayload.deliveryDetail).toMatch(/Queued for Aside delivery/i);

    // Wait briefly for DeliveryWorker's immediate tick triggered by the live HTTP proxy call
    for (let i = 0; i < 30 && deliveredPrompts.length < 2; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    // Total stored messages = 2 (1 offline + 1 online), total deliveries = 2 (EXACTLY ONE per message!)
    const allMsgs = relayStore.listMessages({ bindingId: binding.id, limit: 20 });
    expect(allMsgs.length).toBe(2);
    expect(deliveredPrompts.length).toBe(2);
    expect(deliveredPrompts[1]).toContain('Live after relay boot');
    // Pre-boot message was NEVER resent a second time
    expect(deliveredPrompts.filter((p) => p.includes('Queued before relay boot')).length).toBe(1);
  });

  it('never falls back to standalone when HTTP proxy drops mid-request (prevents duplicate sends)', async () => {
    const port = await getFreePort();
    const http = await import('node:http');
    let standaloneCreated = false;
    const flaky = http.createServer((req, res) => {
      if (req.url === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      // Simulate relay accepting the TCP request and dropping the socket mid-response!
      req.on('data', () => {});
      req.on('end', () => {
        req.socket.destroy();
      });
    });
    await new Promise<void>((resolve) => flaky.listen(port, '127.0.0.1', () => resolve()));
    cleanups.push(async () => {
      await new Promise<void>((resolve) => flaky.close(() => resolve()));
    });

    const responses: JSONRPCMessage[] = [];
    const bridge = createDynamicStdioBridge({
      baseUrl: `http://127.0.0.1:${port}`,
      role: 'antigravity',
      getAdminToken: () => 'tok',
      healthTimeoutMs: 400,
      createStandalone: () => {
        standaloneCreated = true;
        throw new Error('Standalone MUST NOT be invoked after HTTP POST started');
      },
      sendResponse: async (m) => {
        responses.push(m);
      },
    });
    cleanups.push(() => bridge.close());

    const mode = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'bridge_send_to_aside', arguments: { message: 'Do not duplicate' } },
    });
    expect(mode).toBe('proxy');
    expect(standaloneCreated).toBe(false);
    const errResp = responses.find((r) => 'id' in r && r.id === 99) as any;
    expect(errResp?.error?.message).toMatch(/interrupted mid-request|avoid duplicate/i);
  });

  it('G82: returns matching JSON-RPC error without resending on 401 JSON, 500 text, 204, or empty body, and readAdminToken reads only admin.token', async () => {
    const port = await getFreePort();
    const http = await import('node:http');
    let postCount = 0;
    const cases = [
      { status: 401, ct: 'application/json', body: JSON.stringify({ ok: false, error: 'unauthorized' }), expectMatch: /401.*unauthorized/i },
      { status: 500, ct: 'text/plain', body: 'Internal Server Error', expectMatch: /500.*Internal Server Error/i },
      { status: 200, ct: 'application/json', body: '', expectMatch: /200.*empty body/i },
      { status: 204, ct: '', body: '', expectMatch: /204.*without a JSON-RPC response/i },
    ];
    let caseIdx = 0;
    const srv = http.createServer((req, res) => {
      if (req.url === '/api/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      postCount++;
      const c = cases[caseIdx++];
      req.on('data', () => {});
      req.on('end', () => {
        res.writeHead(c.status, c.ct ? { 'Content-Type': c.ct } : undefined);
        res.end(c.body);
      });
    });
    await new Promise<void>((resolve) => srv.listen(port, '127.0.0.1', () => resolve()));
    cleanups.push(async () => {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    });

    let standaloneCreated = false;
    const responses: JSONRPCMessage[] = [];
    const bridge = createDynamicStdioBridge({
      baseUrl: `http://127.0.0.1:${port}`,
      role: 'antigravity',
      getAdminToken: () => 'tok',
      healthTimeoutMs: 400,
      createStandalone: () => {
        standaloneCreated = true;
        throw new Error('Standalone MUST NOT run after HTTP response');
      },
      sendResponse: async (m) => {
        responses.push(m);
      },
    });
    cleanups.push(() => bridge.close());

    for (let i = 0; i < cases.length; i++) {
      const reqId = 200 + i;
      const mode = await bridge.handleMessage({
        jsonrpc: '2.0',
        id: reqId,
        method: 'tools/call',
        params: { name: 'bridge_list_my_bindings', arguments: {} },
      });
      expect(mode).toBe('proxy');
      const errResp = responses.find((r) => 'id' in r && r.id === reqId) as any;
      expect(errResp?.jsonrpc).toBe('2.0');
      expect(errResp?.id).toBe(reqId);
      expect(errResp?.error?.message).toMatch(cases[i].expectMatch);
    }
    expect(postCount).toBe(cases.length);
    expect(standaloneCreated).toBe(false);

    // G82: readAdminToken reads only <dataDir>/admin.token without creating files or calling loadConfig()
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-g82-tok-'));
    cleanups.push(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
    const prevEnv = process.env.BRIDGE_ADMIN_TOKEN;
    delete process.env.BRIDGE_ADMIN_TOKEN;
    try {
      expect(readAdminToken(tmpDir)).toBe('');
      expect(fs.existsSync(path.join(tmpDir, 'admin.token'))).toBe(false);
      fs.writeFileSync(path.join(tmpDir, 'admin.token'), 'agb_admin_g82_token_1234567890\n', { mode: 0o600 });
      expect(readAdminToken(tmpDir)).toBe('agb_admin_g82_token_1234567890');
    } finally {
      if (prevEnv !== undefined) process.env.BRIDGE_ADMIN_TOKEN = prevEnv;
    }
  });
});
