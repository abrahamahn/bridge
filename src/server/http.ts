import crypto from 'node:crypto';
import fs from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import QRCode from 'qrcode';
import { WebSocketServer, type WebSocket } from 'ws';
import {
  listReachableNetworkAddresses,
  type BridgeConfig,
} from '../config.js';
import {
  buildAntigravityConfigSnippets,
  buildAsideConnectorGuides,
  buildUniversalAgentSnippets,
  detectTailscaleHttps,
  ensureLocalTlsCert,
  getAntigravityInstallStatus,
  installAntigravityIntegration,
  PROJECT_ROOT,
} from '../core/installer.js';
import type { BridgeRouter } from '../core/router.js';
import {
  findSessionSide,
  getEndpoint,
  getPeerEndpoint,
} from '../core/endpoints.js';
import { VERIFICATION_PRESETS } from '../core/verifiers.js';
import { createBridgeMcpServer, type McpRole } from '../mcp/server.js';
import { computeThreadDigest, summarizeMessage } from '../core/summary.js';
import type {
  BridgeWsEvent,
  CreateBindingInput,
  CreateHandoffInput,
  UpdateBindingInput,
} from '../types.js';

const WEB_DIR = path.resolve(PROJECT_ROOT, 'web');

function buildCopyPasteConfigs(
  port: number,
  scheme: 'http' | 'https',
  httpsBaseUrl: string | null,
) {
  const agy = buildAntigravityConfigSnippets(port, { scheme });
  const aside = buildAsideConnectorGuides(port, httpsBaseUrl);
  return {
    asideCommandLine: aside.commandLine,
    asideRemoteHttpsUrl: aside.remoteHttpsUrl,
    asideLocalHttpUrl: aside.localHttpUrl,
    asideMcpStdio: aside.mcpJsonStdio,
    asideBridgeEntry: aside.mcpJsonEntryOnly,
    asideMcpHttp: aside.mcpJsonHttp,
    antigravityMcp: agy.mcpConfigFull,
    universalAgents: buildUniversalAgentSnippets(4890, port),
    antigravityHooks: agy.hooksConfigFull,
    antigravitySidecar: agy.sidecarConfig,
  };
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function isLoopbackAddress(remoteAddress: string | undefined): boolean {
  if (!remoteAddress) return false;
  return (
    remoteAddress === '127.0.0.1' ||
    remoteAddress === '::1' ||
    remoteAddress === '::ffff:127.0.0.1'
  );
}

function extractHostnameFromHostHeader(hostHeader: string | undefined): string {
  const raw = String(hostHeader ?? '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']');
    return end > 0 ? raw.slice(1, end) : raw;
  }
  const colon = raw.lastIndexOf(':');
  return colon > 0 ? raw.slice(0, colon) : raw;
}

function getLocalLanIpv4s(): Set<string> {
  const out = new Set<string>(['127.0.0.1', 'localhost', '::1']);
  for (const url of listReachableNetworkAddresses(0, 'http')) {
    try {
      out.add(new URL(url).hostname.toLowerCase());
    } catch {
      // ignore
    }
  }
  return out;
}

function constantTimeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function generateBase32Code(len = 10): string {
  const alphabet = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function parseCookieHeader(cookieHeader: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k && v) map.set(k, v);
  }
  return map;
}

function redactUrlSecrets(raw: string): string {
  return raw.replace(
    /([?&](?:token|ticket|channelToken)=)[^&\s]+/gi,
    '$1[REDACTED]',
  );
}

function isAllowedHostHeader(
  hostHeader: string | undefined,
  bindHost: string,
  pinnedTailnetHost: string | null,
): boolean {
  const hostname = extractHostnameFromHostHeader(hostHeader);
  if (!hostname) return false;
  if (hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1') {
    return true;
  }
  // L1: pin .ts.net strictly to this machine's own tailnet DNS name (or explicit BRIDGE_TAILNET_HOST)
  if (pinnedTailnetHost && hostname === pinnedTailnetHost.toLowerCase()) {
    return true;
  }
  if (bindHost === '0.0.0.0' && getLocalLanIpv4s().has(hostname)) {
    return true;
  }
  if (bindHost !== '127.0.0.1' && bindHost !== '0.0.0.0' && hostname === bindHost.toLowerCase()) {
    return true;
  }
  return false;
}

function isAllowedOriginHeader(
  originHeader: string | undefined,
  reqHostHeader: string | undefined,
  scheme: 'http' | 'https',
  port: number,
): boolean {
  if (!originHeader) return true;
  const normalized = originHeader.trim().replace(/\/+$/, '').toLowerCase();
  if (!normalized || normalized === 'null') return false;

  const extra = (process.env.BRIDGE_ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, '').toLowerCase())
    .filter(Boolean);
  if (extra.includes(normalized)) return true;

  if (reqHostHeader) {
    const sameHttp = `http://${reqHostHeader.trim().toLowerCase()}`;
    const sameHttps = `https://${reqHostHeader.trim().toLowerCase()}`;
    if (normalized === sameHttp || normalized === sameHttps) return true;
  }

  const loopbackAllowed = new Set([
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `https://127.0.0.1:${port}`,
    `https://localhost:${port}`,
    `${scheme}://127.0.0.1:${port}`,
    `${scheme}://localhost:${port}`,
  ]);
  return loopbackAllowed.has(normalized);
}

function maskChannelToken(token: string): string {
  if (!token) return '';
  return `${token.slice(0, 10)}...`;
}

function redactBindingToken(binding: Record<string, unknown>): Record<string, unknown> {
  if (typeof binding.channelToken === 'string') {
    return { ...binding, channelToken: maskChannelToken(binding.channelToken) };
  }
  return binding;
}

function sanitizeWsEvent(event: BridgeWsEvent): BridgeWsEvent {
  if (
    event.payload &&
    typeof event.payload === 'object' &&
    'channelToken' in (event.payload as Record<string, unknown>)
  ) {
    return {
      ...event,
      payload: redactBindingToken(event.payload as Record<string, unknown>),
    };
  }
  return event;
}

// M2: HTTP Bearer tokens MUST come from headers only (never URL query strings).
function extractBearerHeaderOnly(req: IncomingMessage): string | null {
  const auth = req.headers.authorization;
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  const headerToken = req.headers['x-bridge-token'];
  if (typeof headerToken === 'string' && headerToken.trim()) {
    return headerToken.trim();
  }
  return null;
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes = 1_048_576,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  body: unknown,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

export interface BridgeHttpServer {
  server: http.Server | https.Server;
  wss: WebSocketServer;
  scheme: 'http' | 'https';
  tlsCertPath: string | null;
  issueUiLoginCode(ttlMinutes?: number): { code: string; expiresAt: string };
  start(): Promise<{ host: string; port: number; scheme: 'http' | 'https' }>;
  stop(): Promise<void>;
}

export function createBridgeHttpServer(
  config: BridgeConfig,
  router: BridgeRouter,
): BridgeHttpServer {
  const wsClients = new Set<WebSocket>();

  // L1: Resolve pinned Tailscale hostname once at startup (or BRIDGE_TAILNET_HOST override)
  const explicitTailnet = process.env.BRIDGE_TAILNET_HOST?.trim().toLowerCase() || null;
  const detectedTailnet = explicitTailnet
    ? explicitTailnet
    : detectTailscaleHttps(config.port).dnsName?.toLowerCase() || null;

  // M1: Server-side HttpOnly session cookies (24h sliding idle + hard 7-day absolute cap) & one-time UI login codes
  const uiSessions = new Map<
    string,
    { actor: string; isAdmin: boolean; expiresAt: number; absoluteExpiresAt: number }
  >();
  const uiLoginCodes = new Map<string, { expiresAt: number }>();

  // M2: Single-use 30-second WebSocket tickets (bound to originating cookie session when applicable)
  const wsTickets = new Map<
    string,
    { actor: string; isAdmin: boolean; boundSessionId: string | null; expiresAt: number }
  >();

  const isLoopbackPeer = (addr: string | undefined): boolean => {
    if (!addr) return false;
    const norm = addr.trim().toLowerCase();
    return norm === '127.0.0.1' || norm === '::1' || norm === '::ffff:127.0.0.1';
  };

  const isLoopbackHost = (hostHeader: string | undefined): boolean => {
    const hn = extractHostnameFromHostHeader(hostHeader);
    return hn === '127.0.0.1' || hn === 'localhost' || hn === '::1';
  };

  // L2: Sliding-window rate limiter + failure lockout for auth/pair endpoints
  const rateBuckets = new Map<string, number[]>();
  const failureCounts = new Map<string, { fails: number; lockedUntil: number }>();
  const checkAuthRateLimit = (
    key: string,
    maxPerMinute = 10,
  ): { allowed: boolean; retryAfterSecs?: number } => {
    const now = Date.now();
    const lock = failureCounts.get(key);
    if (lock && lock.lockedUntil > now) {
      return {
        allowed: false,
        retryAfterSecs: Math.ceil((lock.lockedUntil - now) / 1000),
      };
    }
    const recent = (rateBuckets.get(key) ?? []).filter((t) => now - t < 60_000);
    if (recent.length >= maxPerMinute) {
      rateBuckets.set(key, recent);
      return { allowed: false, retryAfterSecs: 60 };
    }
    recent.push(now);
    rateBuckets.set(key, recent);
    return { allowed: true };
  };
  const recordAuthFailure = (key: string): void => {
    const now = Date.now();
    const cur = failureCounts.get(key) ?? { fails: 0, lockedUntil: 0 };
    cur.fails += 1;
    if (cur.fails >= 10) {
      cur.lockedUntil = now + 5 * 60_000;
      cur.fails = 0;
    }
    failureCounts.set(key, cur);
  };
  const clearAuthFailure = (key: string): void => {
    failureCounts.delete(key);
  };

  const issueUiLoginCode = (ttlMinutes = 15): { code: string; expiresAt: string } => {
    const code = generateBase32Code(10);
    const expiresMs = Date.now() + ttlMinutes * 60_000;
    uiLoginCodes.set(code, { expiresAt: expiresMs });
    return { code, expiresAt: new Date(expiresMs).toISOString() };
  };

  const UI_SESSION_IDLE_MS = 24 * 60 * 60_000;
  const UI_SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60_000;
  const createUiSessionCookie = (
    actor: string,
    isAdmin: boolean,
  ): { sessionId: string; cookieHeader: string } => {
    const now = Date.now();
    const sessionId = crypto.randomBytes(32).toString('hex');
    uiSessions.set(sessionId, {
      actor,
      isAdmin,
      expiresAt: now + UI_SESSION_IDLE_MS,
      absoluteExpiresAt: now + UI_SESSION_MAX_AGE_MS,
    });
    const securePart = config.https ? '; Secure' : '';
    return {
      sessionId,
      cookieHeader: `bridge_session=${sessionId}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(UI_SESSION_MAX_AGE_MS / 1000)}${securePart}`,
    };
  };

  const authorizeRequest = (
    req: IncomingMessage,
  ): {
    authorized: boolean;
    actor: string;
    isAdmin: boolean;
    deviceId?: string;
  } => {
    const token = extractBearerHeaderOnly(req);
    // L3: Constant-time admin token verification
    if (token && constantTimeEqual(token, config.adminToken)) {
      return { authorized: true, actor: 'operator', isAdmin: true };
    }
    if (token) {
      const device = router.store.verifyMobileToken(token);
      if (device) {
        return {
          authorized: true,
          actor: `mobile:${device.label}`,
          isAdmin: false,
          deviceId: device.id,
        };
      }
    }
    // M1: HttpOnly SameSite=Strict session cookie
    const cookies = parseCookieHeader(req.headers.cookie);
    const sid = cookies.get('bridge_session');
    if (sid) {
      const sess = uiSessions.get(sid);
      const now = Date.now();
      if (sess && sess.expiresAt > now && sess.absoluteExpiresAt > now) {
        // Sliding 24h idle renewal strictly capped at 7 days absolute from login
        sess.expiresAt = Math.min(now + UI_SESSION_IDLE_MS, sess.absoluteExpiresAt);
        return {
          authorized: true,
          actor: sess.actor,
          isAdmin: sess.isAdmin,
        };
      }
      if (sess) uiSessions.delete(sid);
    }
    if (
      config.allowUnauthenticatedLoopback &&
      isLoopbackAddress(req.socket.remoteAddress)
    ) {
      return { authorized: true, actor: 'operator:local', isAdmin: true };
    }
    return { authorized: false, actor: 'anonymous', isAdmin: false };
  };

  const handleMcpRequest = async (
    req: IncomingMessage,
    res: ServerResponse,
    _url: URL,
    role: McpRole,
  ) => {
    // M2: Headers ONLY (never query strings) for channel tokens and session IDs
    const channelToken =
      typeof req.headers['x-bridge-channel-token'] === 'string'
        ? req.headers['x-bridge-channel-token'].trim() || undefined
        : undefined;
    const asideSessionId =
      typeof req.headers['x-aside-session-id'] === 'string'
        ? req.headers['x-aside-session-id'].trim() || undefined
        : undefined;
    const conversationId =
      typeof req.headers['x-antigravity-conversation-id'] === 'string'
        ? req.headers['x-antigravity-conversation-id'].trim() || undefined
        : undefined;

    // Every MCP endpoint requires valid Bearer admin/mobile auth OR a valid active channelToken header
    const auth = authorizeRequest(req);
    const validChannel = channelToken
      ? router.store.getBindingByChannelToken(channelToken)
      : null;
    if (!auth.authorized && !validChannel) {
      router.store.recordAudit({
        eventType: 'mcp_auth_denied',
        actor: 'anonymous',
        allowed: false,
        reason: `Unauthenticated MCP request to /mcp/${role} blocked`,
      });
      sendJson(res, 401, {
        error: 'Unauthorized MCP request. Provide Authorization: Bearer <token> or X-Bridge-Channel-Token.',
      });
      return;
    }

    if (req.method === 'GET' || req.method === 'DELETE') {
      // Stateless Streamable HTTP transport handles POST JSON-RPC calls cleanly.
      sendJson(res, 405, {
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Method not allowed on stateless MCP endpoint.' },
        id: null,
      });
      return;
    }

    let parsedBody: unknown;
    try {
      parsedBody = await readJsonBody(req, 2_097_152);
    } catch (err) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        error: {
          code: -32700,
          message: err instanceof Error ? err.message : 'Invalid JSON',
        },
        id: null,
      });
      return;
    }

    const mcpServer = createBridgeMcpServer(router, role, {
      defaultConversationId: conversationId,
      defaultAsideSessionId: asideSessionId,
      defaultChannelToken: channelToken,
    });
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
    });

    res.on('close', () => {
      void transport.close();
      void mcpServer.close();
    });

    await mcpServer.connect(transport);
    await transport.handleRequest(req, res, parsedBody);
  };

  const SECURITY_CSP =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

  const applySecurityHeaders = (res: ServerResponse) => {
    res.setHeader('Content-Security-Policy', SECURITY_CSP);
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
  };

  const REAL_WEB_DIR = fs.existsSync(WEB_DIR) ? fs.realpathSync(WEB_DIR) : WEB_DIR;
  const WEB_DIR_PREFIX = REAL_WEB_DIR.endsWith(path.sep)
    ? REAL_WEB_DIR
    : `${REAL_WEB_DIR}${path.sep}`;

  const safeDecodeParam = (raw: string): string | null => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return null;
    }
  };

  const clampLimit = (raw: string | null, fallback = 80, max = 200): number => {
    const n = Number(raw ?? fallback);
    if (!Number.isFinite(n) || n < 1) return fallback;
    return Math.min(max, Math.floor(n));
  };

  const validateSafePairBaseUrl = (raw: string): string | null => {
    try {
      const u = new URL(raw.trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      const host = u.hostname.toLowerCase();
      if (
        !host ||
        host === '0.0.0.0' ||
        host === '::' ||
        host === '[::]' ||
        host === '169.254.169.254' ||
        host.startsWith('169.254.') ||
        host === 'metadata.google.internal' ||
        host === 'metadata'
      ) {
        return null;
      }
      return u.toString().replace(/\/+$/, '');
    } catch {
      return null;
    }
  };

  const serveStatic = (
    urlPath: string,
    _req: IncomingMessage,
    res: ServerResponse,
  ): boolean => {
    if (urlPath.includes('\0')) {
      sendJson(res, 403, { error: 'Forbidden' });
      return true;
    }
    const decodedPath = safeDecodeParam(urlPath);
    if (decodedPath === null) {
      sendJson(res, 400, { error: 'Malformed URL path.' });
      return true;
    }
    const rel = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const resolved = path.resolve(REAL_WEB_DIR, rel);
    if (resolved !== REAL_WEB_DIR && !resolved.startsWith(WEB_DIR_PREFIX)) {
      sendJson(res, 403, { error: 'Forbidden' });
      return true;
    }
    if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      return false;
    }
    const realResolved = fs.realpathSync(resolved);
    if (realResolved !== REAL_WEB_DIR && !realResolved.startsWith(WEB_DIR_PREFIX)) {
      sendJson(res, 403, { error: 'Forbidden' });
      return true;
    }
    const ext = path.extname(realResolved).toLowerCase();
    applySecurityHeaders(res);
    // M1: NEVER embed admin token in HTML! Authentication uses HttpOnly SameSite=Strict cookies via POST /api/auth/login.
    if (rel === 'index.html') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': SECURITY_CSP,
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'X-Content-Type-Options': 'nosniff',
      });
      fs.createReadStream(realResolved).pipe(res);
      return true;
    }
    const noStoreAsset = ext === '.html' || ext === '.js' || ext === '.css';
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
      'Cache-Control': noStoreAsset ? 'no-store' : 'public, max-age=300',
    });
    fs.createReadStream(realResolved).pipe(res);
    return true;
  };

  const scheme: 'http' | 'https' = config.https ? 'https' : 'http';
  let tlsCertPath = config.tlsCertPath;
  let tlsKeyPath = config.tlsKeyPath;
  if (config.https && (!tlsCertPath || !tlsKeyPath)) {
    const generated = ensureLocalTlsCert(config.dataDir);
    tlsCertPath = generated.certPath;
    tlsKeyPath = generated.keyPath;
  }

  const requestHandler = async (req: IncomingMessage, res: ServerResponse) => {
    applySecurityHeaders(res);
    const method = req.method ?? 'GET';
    const hostHeader = req.headers.host;
    const originHeader =
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const secFetchSite = String(req.headers['sec-fetch-site'] ?? '').toLowerCase();

    // 1. Strict Host header allowlist (blocks DNS rebinding + L1 pinned tailnet)
    if (!isAllowedHostHeader(hostHeader, config.host, detectedTailnet)) {
      router.store.recordAudit({
        eventType: 'host_blocked',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked request with untrusted Host header: ${String(hostHeader ?? '(missing)')}`,
      });
      sendJson(res, 403, { ok: false, error: 'Untrusted Host header.' });
      return;
    }

    const url = new URL(
      req.url ?? '/',
      `${scheme}://${hostHeader ?? `127.0.0.1:${config.port}`}`,
    );
    const pathname = url.pathname;
    const effectivePort = Number(url.port || config.port);

    // 2. Strict Origin allowlist & cross-site CSRF rejection (NO wildcard CORS!)
    if (
      originHeader &&
      !isAllowedOriginHeader(originHeader, hostHeader, scheme, effectivePort)
    ) {
      router.store.recordAudit({
        eventType: 'origin_blocked',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked cross-origin ${method} ${pathname} from Origin: ${originHeader}`,
      });
      sendJson(res, 403, { ok: false, error: 'Cross-origin request blocked.' });
      return;
    }

    if (
      secFetchSite === 'cross-site' &&
      (!originHeader ||
        !isAllowedOriginHeader(originHeader, hostHeader, scheme, effectivePort))
    ) {
      router.store.recordAudit({
        eventType: 'csrf_blocked',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked cross-site ${method} ${pathname} (Sec-Fetch-Site: cross-site)`,
      });
      sendJson(res, 403, { ok: false, error: 'Cross-site request blocked.' });
      return;
    }

    if (originHeader) {
      res.setHeader('Access-Control-Allow-Origin', originHeader);
      res.setHeader('Vary', 'Origin');
      res.setHeader(
        'Access-Control-Allow-Methods',
        'GET, POST, PATCH, DELETE, OPTIONS',
      );
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, Authorization, X-Bridge-Token, X-Bridge-Channel-Token, X-Aside-Session-Id, X-Antigravity-Conversation-Id, Mcp-Session-Id',
      );
    }
    if (method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      // ---------- MCP Endpoints ----------
      if (pathname === '/mcp/antigravity') {
        await handleMcpRequest(req, res, url, 'antigravity');
        return;
      }
      if (pathname === '/mcp/aside' || pathname === '/mcp') {
        await handleMcpRequest(req, res, url, 'aside');
        return;
      }

      // ---------- Public Health & Mobile Pair Redeem ----------
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, { ok: true, service: 'bridge', version: '0.1.0' });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const ip = req.socket.remoteAddress || 'unknown';
        // M1-Note1 & N2: Operator login is STRICTLY direct loopback — reject Tailscale Serve / reverse-proxy headers!
        const proxyHeaderPresent =
          Boolean(req.headers['tailscale-user-login']) ||
          Boolean(req.headers['tailscale-user-name']) ||
          Boolean(req.headers['x-forwarded-for']) ||
          Boolean(req.headers['x-forwarded-host']) ||
          Boolean(req.headers['forwarded']);
        if (
          !isLoopbackPeer(req.socket.remoteAddress) ||
          !isLoopbackHost(hostHeader) ||
          proxyHeaderPresent
        ) {
          router.store.recordAudit({
            eventType: 'ui_login_remote_blocked',
            actor: 'anonymous',
            allowed: false,
            reason: `Blocked non-loopback or proxied /api/auth/login attempt from ${ip} (Host: ${String(hostHeader ?? '')}, proxied=${proxyHeaderPresent})`,
          });
          sendJson(res, 403, {
            ok: false,
            error:
              'Operator login is restricted to direct loopback (127.0.0.1/localhost). Proxied/Tailscale requests must use mobile pairing.',
          });
          return;
        }
        const ipLimit = checkAuthRateLimit(`login:${ip}`, 5);
        const globalLimit = checkAuthRateLimit('login:global', 15);
        if (!ipLimit.allowed || !globalLimit.allowed) {
          sendJson(res, 429, {
            ok: false,
            error: 'Too many login attempts. Try again shortly.',
          });
          return;
        }
        const body = await readJsonBody(req);
        const rawCode =
          typeof body.code === 'string' ? body.code.trim().toUpperCase() : '';
        const rawAdmin =
          typeof body.adminToken === 'string' ? body.adminToken.trim() : '';

        let valid = false;
        if (rawCode) {
          const entry = uiLoginCodes.get(rawCode);
          if (entry && entry.expiresAt > Date.now()) {
            uiLoginCodes.delete(rawCode);
            valid = true;
          }
        } else if (rawAdmin && constantTimeEqual(rawAdmin, config.adminToken)) {
          valid = true;
        }

        if (!valid) {
          recordAuthFailure(`login:${ip}`);
          router.store.recordAudit({
            eventType: 'ui_login_failed',
            actor: 'anonymous',
            allowed: false,
            reason: `Failed operator login attempt from ${ip}`,
          });
          sendJson(res, 401, {
            ok: false,
            error: 'Invalid login code or operator token.',
          });
          return;
        }

        clearAuthFailure(`login:${ip}`);
        const { cookieHeader } = createUiSessionCookie('operator', true);
        router.store.recordAudit({
          eventType: 'ui_login_ok',
          actor: 'operator',
          allowed: true,
          reason: 'Operator signed in to Control Center (HttpOnly session cookie)',
        });
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': cookieHeader,
        });
        res.end(JSON.stringify({ ok: true, actor: 'operator', isAdmin: true }));
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/logout') {
        const cookies = parseCookieHeader(req.headers.cookie);
        const sid = cookies.get('bridge_session');
        if (sid) uiSessions.delete(sid);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': 'bridge_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      if (method === 'POST' && pathname === '/api/mobile/pair/redeem') {
        const ip = req.socket.remoteAddress || 'unknown';
        const ipLimit = checkAuthRateLimit(`pair:${ip}`, 10);
        const globalLimit = checkAuthRateLimit('pair:global', 30);
        if (!ipLimit.allowed || !globalLimit.allowed) {
          router.store.recordAudit({
            eventType: 'mobile_pair_rate_limited',
            actor: 'mobile',
            allowed: false,
            reason: `Rate-limited mobile pair redeem from ${ip}`,
          });
          sendJson(res, 429, {
            ok: false,
            error: 'Too many pairing attempts. Try again shortly.',
          });
          return;
        }
        const body = await readJsonBody(req);
        const code = typeof body.code === 'string' ? body.code : '';
        const label =
          typeof body.label === 'string' ? body.label : 'Mobile Companion';
        if (!code.trim()) {
          sendJson(res, 400, { ok: false, error: 'Pairing code is required.' });
          return;
        }
        const redeemed = router.store.redeemMobilePairCode(code, label);
        if (!redeemed) {
          recordAuthFailure(`pair:${ip}`);
          router.store.recordAudit({
            eventType: 'mobile_pair_failed',
            actor: 'mobile',
            allowed: false,
            reason: 'Invalid or expired mobile pairing code.',
          });
          sendJson(res, 401, {
            ok: false,
            error: 'Invalid or expired pairing code.',
          });
          return;
        }
        clearAuthFailure(`pair:${ip}`);
        router.store.recordAudit({
          eventType: 'mobile_paired',
          actor: `mobile:${redeemed.device.label}`,
          allowed: true,
          reason: `Mobile device paired (${redeemed.device.label})`,
          details: { deviceId: redeemed.device.id },
        });
        sendJson(res, 200, {
          ok: true,
          token: redeemed.token,
          device: redeemed.device,
        });
        return;
      }

      // ---------- Static PWA Assets ----------
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        if (serveStatic(pathname, req, res)) return;
        // SPA fallback to index.html
        if (serveStatic('/', req, res)) return;
        sendJson(res, 404, { error: 'Not found' });
        return;
      }

      // ---------- Protected API Routes ----------
      const auth = authorizeRequest(req);
      if (!auth.authorized) {
        router.store.recordAudit({
          eventType: 'auth_denied',
          actor: 'anonymous',
          allowed: false,
          reason: `Unauthenticated ${method} ${redactUrlSecrets(pathname)} rejected`,
        });
        sendJson(res, 401, {
          ok: false,
          error:
            'Authentication required. Sign in with your operator login code/token or pass Authorization: Bearer <token>.',
        });
        return;
      }

      // M2: Single-use 30-second WebSocket ticket bound to originating session cookie
      if (method === 'POST' && pathname === '/api/ws-ticket') {
        const ticket = `wst_${crypto.randomBytes(24).toString('hex')}`;
        const now = Date.now();
        // Prune expired tickets
        for (const [k, v] of wsTickets.entries()) {
          if (v.expiresAt <= now) wsTickets.delete(k);
        }
        const callerCookieSid = parseCookieHeader(req.headers.cookie).get('bridge_session') ?? null;
        wsTickets.set(ticket, {
          actor: auth.actor,
          isAdmin: auth.isAdmin,
          boundSessionId: callerCookieSid,
          expiresAt: now + 30_000,
        });
        sendJson(res, 200, { ok: true, ticket, expiresInSeconds: 30 });
        return;
      }

      // Status / Doctor
      if (method === 'GET' && pathname === '/api/doctor') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const [asideHealth, agyHealth] = await Promise.all([
          router.aside.checkHealth(),
          router.antigravity.checkHealth(),
        ]);
        const deliveryQueue = router.store.getDeliveryQueueStats();
        const failedDeliveries = router.store.listFailedDeliveries(20);
        const warnings: string[] = [];
        if (failedDeliveries.length > 0) {
          warnings.push(
            `${failedDeliveries.length} message(s) failed delivery after 10 min retries — retry in Control Center or POST /api/messages/:id/retry.`,
          );
        }
        sendJson(res, 200, {
          ok: failedDeliveries.length === 0,
          service: 'bridge-relay',
          aside: asideHealth,
          antigravity: agyHealth,
          deliveryQueue,
          failedDeliveries: failedDeliveries.map((m) => ({
            id: m.id,
            bindingId: m.bindingId,
            recipient: m.recipient,
            attempts: m.attempts,
            deliveryDetail: m.deliveryDetail,
            createdAt: m.createdAt,
          })),
          warnings,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/status') {
        const [asideHealth, agyHealth] = await Promise.all([
          router.aside.checkHealth(),
          router.antigravity.checkHealth(),
        ]);
        const bindings = router.store.listBindings();
        const pendingHandoffs = router.store.listHandoffs({ status: 'pending' });
        const tailscale = detectTailscaleHttps(config.port);
        const installStatus = getAntigravityInstallStatus();
        const httpsBaseUrl =
          tailscale.httpsUrl ??
          (scheme === 'https' ? `https://localhost:${config.port}` : null);
        const reachableUrls = listReachableNetworkAddresses(config.port, scheme);
        if (tailscale.httpsUrl && !reachableUrls.includes(tailscale.httpsUrl)) {
          reachableUrls.unshift(tailscale.httpsUrl);
        }

        sendJson(res, 200, {
          ok: true,
          actor: auth.actor,
          isAdmin: auth.isAdmin,
          server: {
            scheme,
            host: config.host,
            port: config.port,
            tlsCertPath,
            reachableUrls,
            mcpAntigravityUrl: `${scheme}://127.0.0.1:${config.port}/mcp/antigravity`,
            mcpAsideUrl: `${scheme}://127.0.0.1:${config.port}/mcp/aside`,
          },
          aside: asideHealth,
          antigravity: agyHealth,
          setup: {
            antigravity: installStatus,
            tailscale,
          },
          configs: auth.isAdmin
            ? buildCopyPasteConfigs(config.port, scheme, httpsBaseUrl)
            : undefined,
          counts: {
            bindingsTotal: bindings.length,
            bindingsActive: bindings.filter((b) => b.status === 'active').length,
            pendingHandoffs: pendingHandoffs.length,
          },
          deliveryQueue: router.store.getDeliveryQueueStats(),
          failedDeliveries: router.store.listFailedDeliveries(15).map((m) => ({
            id: m.id,
            bindingId: m.bindingId,
            recipient: m.recipient,
            attempts: m.attempts,
            deliveryDetail: m.deliveryDetail,
            createdAt: m.createdAt,
          })),
          heldDeliveries: router.store.listHeldMessages().map((m) => ({
            id: m.id,
            bindingId: m.bindingId,
            recipient: m.recipient,
            heldReason: m.metadata?.heldReason ?? 'auto_hop_cap',
            deliveryDetail: m.deliveryDetail,
            createdAt: m.createdAt,
          })),
        });
        return;
      }

      // One-Click Antigravity Setup Installer (Admin / Loopback only)
      if (method === 'POST' && pathname === '/api/setup/antigravity') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body = await readJsonBody(req);
        const installSidecar = body.installSidecar !== false;
        const dryRun = body.dryRun === true;
        const result = installAntigravityIntegration({
          port: config.port,
          scheme,
          installSidecar,
          dryRun,
        });
        router.store.recordAudit({
          eventType: 'antigravity_setup_installed',
          actor: auth.actor,
          allowed: true,
          reason: `Antigravity integration ${dryRun ? 'dry-run checked' : 'installed'} into ${result.configDir}`,
          details: { changes: result.changes },
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === 'GET' && pathname === '/api/verifiers') {
        sendJson(res, 200, { ok: true, presets: VERIFICATION_PRESETS });
        return;
      }

      // Live sessions from both apps
      if (method === 'GET' && pathname === '/api/sessions/live') {
        const [agy, aside] = await Promise.all([
          router.antigravity.listConversations(40),
          router.aside.listSessions(),
        ]);
        const asideAliases = router.store.listSessionAliases('aside');
        const asideWithAliases = {
          ...aside,
          sessions: aside.sessions.map((s) => ({
            ...s,
            title: asideAliases.get(s.id) || s.title,
          })),
        };
        sendJson(res, 200, {
          ok: true,
          antigravity: agy,
          aside: asideWithAliases,
        });
        return;
      }

      // Rename an Antigravity or Aside session display title (persisted locally + synced to bindings)
      const sessionRenameMatch = pathname.match(
        /^\/api\/sessions\/(antigravity|aside)\/([^/]+)$/,
      );
      if (method === 'PATCH' && sessionRenameMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const app = sessionRenameMatch[1] as 'antigravity' | 'aside';
        const sessionId = decodeURIComponent(sessionRenameMatch[2]);
        const body = await readJsonBody(req);
        const rawTitle =
          typeof body.title === 'string'
            ? body.title
            : typeof body.name === 'string'
              ? body.name
              : '';
        try {
          const renamed = router.store.setSessionAlias(app, sessionId, rawTitle);
          const audit = router.store.recordAudit({
            eventType: 'session_renamed',
            actor: auth.actor,
            allowed: true,
            reason: `Renamed ${app} session "${sessionId.slice(0, 12)}" to "${renamed.title}"`,
            details: { app, sessionId, title: renamed.title },
          });
          router.emitEvent('session:renamed', {
            app: renamed.app,
            sessionId: renamed.sessionId,
            title: renamed.title,
          });
          for (const b of renamed.updatedBindings) {
            router.emitEvent('binding:updated', b);
          }
          router.emitEvent('audit:created', audit);
          sendJson(res, 200, {
            ok: true,
            app: renamed.app,
            sessionId: renamed.sessionId,
            title: renamed.title,
            updatedBindingsCount: renamed.updatedBindings.length,
          });
        } catch (err) {
          sendJson(res, 400, {
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          });
        }
        return;
      }

      // Live Monitor Dashboard Snapshot (all bridges + live session states + global feed)
      if (method === 'GET' && pathname === '/api/dashboard') {
        const [agy, aside] = await Promise.all([
          router.antigravity.listConversations(40),
          router.aside.listSessions(),
        ]);
        const asideAliases = router.store.listSessionAliases('aside');
        const agyById = new Map(agy.conversations.map((c) => [c.id, c]));
        const asideById = new Map(
          aside.sessions.map((s) => [
            s.id,
            { ...s, title: asideAliases.get(s.id) || s.title },
          ]),
        );
        const bindings = router.store.listBindings();
        const recentAll = router.store.listMessages({ limit: 80 });
        const pendingHandoffs = router.store.listHandoffs({ status: 'pending' });

        const bindingMap = new Map(bindings.map((b) => [b.id, b]));
        const bridges = bindings.map((b) => {
          const msgs = router.store.listMessages({ bindingId: b.id, limit: 1 });
          const lastMessage = msgs.at(-1) ?? null;
          const leftLive =
            b.leftApp === 'antigravity'
              ? (agyById.get(b.leftSessionId) ?? null)
              : (asideById.get(b.leftSessionId) ?? null);
          const rightLive =
            b.rightApp === 'antigravity'
              ? (agyById.get(b.rightSessionId) ?? null)
              : (asideById.get(b.rightSessionId) ?? null);
          const agyLive =
            b.leftApp === 'antigravity'
              ? (agyById.get(b.leftSessionId) ?? null)
              : b.rightApp === 'antigravity'
                ? (agyById.get(b.rightSessionId) ?? null)
                : null;
          const asideLive =
            b.rightApp === 'aside'
              ? (asideById.get(b.rightSessionId) ?? null)
              : b.leftApp === 'aside'
                ? (asideById.get(b.leftSessionId) ?? null)
                : null;
          return {
            ...b,
            // Never return raw channelToken from list/dashboard endpoints
            channelToken: maskChannelToken(b.channelToken),
            unreadForAntigravity: router.store.countUnreadForBinding(
              b.id,
              'antigravity',
            ),
            unreadForAside: router.store.countUnreadForBinding(b.id, 'aside'),
            hops: router.getAutoHopStatus(b.id),
            lastMessage,
            leftLive,
            rightLive,
            antigravityLive: agyLive,
            asideLive: asideLive,
            pendingHandoffs: pendingHandoffs.filter((h) => h.bindingId === b.id)
              .length,
          };
        });

        sendJson(res, 200, {
          ok: true,
          bridges,
          globalFeed: recentAll.map((m) => ({
            ...m,
            bindingName: bindingMap.get(m.bindingId)?.name ?? m.bindingId,
            summaryInfo: summarizeMessage(m),
          })),
          pendingHandoffs,
        });
        return;
      }

      // Deep live context inspection for a single binding
      const contextMatch = pathname.match(/^\/api\/bindings\/([^/]+)\/context$/);
      if (method === 'GET' && contextMatch) {
        const id = decodeURIComponent(contextMatch[1]);
        const binding = router.store.getBindingByIdOrName(id);
        if (!binding) {
          sendJson(res, 404, { ok: false, error: 'Binding not found.' });
          return;
        }
        const inspectSide = async (side: 'left' | 'right') => {
          const ep = getEndpoint(binding, side);
          if (ep.app === 'antigravity') {
            const conv = await router.antigravity.getConversation(ep.sessionId);
            return {
              side,
              app: 'antigravity' as const,
              sessionId: ep.sessionId,
              title: conv?.title || ep.title || ep.sessionId.slice(0, 8),
              runState: conv?.runState || 'RUN_STATE_IDLE',
              summary: conv?.summary || ep.sessionId,
              conversation: conv,
            };
          }
          const inspected = await router.aside.inspectSession(ep.sessionId);
          const sessionWithAlias =
            inspected.ok && inspected.session
              ? {
                  ...inspected.session,
                  title:
                    router.store.getSessionAlias(
                      'aside',
                      String(inspected.session.id ?? ''),
                    ) || inspected.session.title,
                }
              : inspected.session;
          return {
            side,
            app: 'aside' as const,
            sessionId: ep.sessionId,
            title:
              String(sessionWithAlias?.title || ep.title || ep.sessionId),
            status: inspected.ok
              ? String(sessionWithAlias?.status || 'idle')
              : 'unavailable',
            summary: inspected.ok
              ? inspected.answer ?? ep.sessionId
              : inspected.error ?? 'unavailable',
            aside: inspected.ok
              ? {
                  ok: true,
                  session: sessionWithAlias,
                  latestAnswer: inspected.answer ?? null,
                }
              : { ok: false, error: inspected.error },
          };
        };

        const [leftCtx, rightCtx] = await Promise.all([
          inspectSide('left'),
          inspectSide('right'),
        ]);
        const messages = router.store.listMessages({
          bindingId: binding.id,
          limit: 80,
        });
        const digestOverride = router.store.getBindingDigestOverride(binding.id);
        const digest = computeThreadDigest(binding, messages, digestOverride);
        sendJson(res, 200, {
          ok: true,
          binding: {
            ...binding,
            channelToken: maskChannelToken(binding.channelToken),
          },
          hops: router.getAutoHopStatus(binding.id),
          digest,
          left: leftCtx,
          right: rightCtx,
          antigravity:
            leftCtx.app === 'antigravity'
              ? leftCtx.conversation
              : rightCtx.app === 'antigravity'
                ? rightCtx.conversation
                : null,
          aside:
            rightCtx.app === 'aside'
              ? rightCtx.aside
              : leftCtx.app === 'aside'
                ? leftCtx.aside
                : null,
          messages: messages.map((m) => ({
            ...m,
            summaryInfo: summarizeMessage(m),
          })),
        });
        return;
      }

      // Thread Digest GET & PATCH (manual edit / pin / reset)
      const digestMatch = pathname.match(/^\/api\/bindings\/([^/]+)\/digest$/);
      if (digestMatch) {
        const id = decodeURIComponent(digestMatch[1]);
        const binding = router.store.getBindingByIdOrName(id);
        if (!binding) {
          sendJson(res, 404, { ok: false, error: 'Binding not found.' });
          return;
        }
        const messages = router.store.listMessages({
          bindingId: binding.id,
          limit: 120,
        });
        if (method === 'GET') {
          const override = router.store.getBindingDigestOverride(binding.id);
          sendJson(res, 200, {
            ok: true,
            digest: computeThreadDigest(binding, messages, override),
          });
          return;
        }
        if (method === 'PATCH') {
          if (!auth.isAdmin) {
            sendJson(res, 403, { ok: false, error: 'Admin access required.' });
            return;
          }
          const body = await readJsonBody(req);
          if (body.reset === true) {
            router.store.clearBindingDigestOverride(binding.id);
          } else {
            const existing = computeThreadDigest(
              binding,
              messages,
              router.store.getBindingDigestOverride(binding.id),
            );
            router.store.saveBindingDigestOverride(binding.id, {
              goal: typeof body.goal === 'string' ? body.goal : existing.goal,
              decisions: Array.isArray(body.decisions)
                ? (body.decisions as Array<{ text: string; who: string; when: string }>)
                : existing.decisions,
              openQuestions: Array.isArray(body.openQuestions)
                ? (body.openQuestions as Array<{ text: string; who: string; when: string }>)
                : existing.openQuestions,
              blockers: Array.isArray(body.blockers)
                ? (body.blockers as Array<{ text: string; who: string; when: string }>)
                : existing.blockers,
              nextActions:
                body.nextActions && typeof body.nextActions === 'object'
                  ? (body.nextActions as {
                      antigravity: string[];
                      aside: string[];
                      operator: string[];
                    })
                  : existing.nextActions,
              pinned: body.pinned !== false,
            });
          }
          const updated = computeThreadDigest(
            binding,
            messages,
            router.store.getBindingDigestOverride(binding.id),
          );
          sendJson(res, 200, { ok: true, digest: updated });
          return;
        }
      }

      // G16: Release held messages (auto-hop cap or hourly limit) & reset counters
      const continueMatch = pathname.match(/^\/api\/bindings\/([^/]+)\/continue$/);
      if (method === 'POST' && continueMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const id = decodeURIComponent(continueMatch[1]);
        const body = (await readJsonBody(req).catch(() => ({}))) as Record<
          string,
          unknown
        >;
        const raiseHourlyLimitTo =
          typeof body.hourlyLimit === 'number' && Number.isFinite(body.hourlyLimit)
            ? body.hourlyLimit
            : undefined;
        const result = router.continueHeldMessages(id, {
          raiseHourlyLimitTo,
          actor: auth.actor,
        });
        sendJson(res, result.ok ? 200 : 404, result);
        return;
      }

      // Execute in-bridge command (/aside, /agy, /left, /right, /both, /steer, /queue, /inspect, /stop, /pause, /resume, /reset-hops, /continue, /verify)
      const cmdMatch = pathname.match(/^\/api\/bindings\/([^/]+)\/command$/);
      if (method === 'POST' && cmdMatch) {
        const id = decodeURIComponent(cmdMatch[1]);
        const body = await readJsonBody(req);
        const result = await router.executeBridgeCommand({
          bindingRef: id,
          rawCommand:
            typeof body.command === 'string' ? body.command : undefined,
          action:
            typeof body.action === 'string'
              ? (body.action as never)
              : undefined,
          arg: typeof body.arg === 'string' ? body.arg : undefined,
          actor: auth.actor,
          isAdmin: auth.isAdmin,
        });
        sendJson(res, result.ok ? 200 : result.forbidden ? 403 : 400, result);
        return;
      }

      // Hook registration & inbox pull (loopback / admin only)
      if (method === 'POST' && pathname === '/api/sessions/antigravity/register') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body = await readJsonBody(req);
        if (typeof body.conversationId === 'string' && body.conversationId.trim()) {
          router.store.upsertObservedAntigravitySession({
            conversationId: body.conversationId.trim(),
            title: typeof body.title === 'string' ? body.title : '',
            summary: typeof body.summary === 'string' ? body.summary : '',
            runState:
              typeof body.runState === 'string'
                ? body.runState
                : 'RUN_STATE_RUNNING',
            projectId:
              typeof body.projectId === 'string' ? body.projectId : null,
          });
        }
        if (
          typeof body.lsAddress === 'string' ||
          typeof body.csrfToken === 'string'
        ) {
          router.handleAntigravityCheckIn({
            lsAddress:
              typeof body.lsAddress === 'string' ? body.lsAddress : undefined,
            csrfToken:
              typeof body.csrfToken === 'string' ? body.csrfToken : undefined,
            projectId:
              typeof body.projectId === 'string' ? body.projectId : undefined,
          });
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      const hookInboxMatch = pathname.match(/^\/api\/hooks\/inbox\/([^/]+)$/);
      if (method === 'GET' && hookInboxMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const conversationId = decodeURIComponent(hookInboxMatch[1]);
        const markRead = url.searchParams.get('markRead') !== 'false';
        const bindings = router.policy
          .getBindingsForAntigravity(conversationId)
          .filter((b) => b.status === 'active' && !router.policy.isExpired(b));

        const unreadBatches: Array<{
          binding: {
            id: string;
            name: string;
            peerApp: 'antigravity' | 'aside';
            peerSessionId: string;
            peerTitle: string;
            asideSessionId: string;
            asideTitle: string;
          };
          messages: unknown[];
        }> = [];
        for (const b of bindings) {
          const mySide = findSessionSide(b, 'antigravity', conversationId);
          if (!mySide) continue;
          const peer = getPeerEndpoint(b, mySide);
          const msgs = router.store.listMessagesForSession({
            binding: b,
            side: mySide,
            unreadOnly: true,
            limit: 15,
          });
          if (msgs.length > 0) {
            unreadBatches.push({
              binding: {
                id: b.id,
                name: b.name,
                peerApp: peer.app,
                peerSessionId: peer.sessionId,
                peerTitle: peer.title,
                asideSessionId: peer.sessionId,
                asideTitle: peer.title,
              },
              messages: msgs,
            });
            if (markRead) {
              router.store.markMessagesReadForSession(msgs, b, conversationId);
              const sensitiveIds = msgs
                .filter(
                  (m) =>
                    m.kind === 'verification_response' &&
                    m.metadata.redacted === true,
                )
                .map((m) => m.id);
              if (sensitiveIds.length > 0) {
                router.store.scrubSensitiveMessageBodies(sensitiveIds);
              }
            }
          }
        }
        sendJson(res, 200, {
          ok: true,
          conversationId,
          unreadBatches,
        });
        return;
      }

      // Bindings CRUD
      if (method === 'GET' && pathname === '/api/bindings') {
        const bindings = router.store.listBindings();
        const enriched = bindings.map((b) => ({
          ...b,
          // Never expose raw channelToken from list endpoints (use POST /api/bindings/:id/reveal-token)
          channelToken: maskChannelToken(b.channelToken),
          unreadForAntigravity: router.store.countUnreadForBinding(
            b.id,
            'antigravity',
          ),
          unreadForAside: router.store.countUnreadForBinding(b.id, 'aside'),
        }));
        sendJson(res, 200, { ok: true, bindings: enriched });
        return;
      }

      const revealMatch = pathname.match(
        /^\/api\/bindings\/([^/]+)\/reveal-token$/,
      );
      if (method === 'POST' && revealMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const b = router.store.getBindingByIdOrName(decodeURIComponent(revealMatch[1]));
        if (!b) {
          sendJson(res, 404, { ok: false, error: 'Binding not found.' });
          return;
        }
        sendJson(res, 200, { ok: true, id: b.id, channelToken: b.channelToken });
        return;
      }

      if (method === 'POST' && pathname === '/api/bindings/rotate-all') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body: Record<string, unknown> = await readJsonBody(req).catch(
          () => ({}),
        );
        const notifyAside = body.notifyAside !== false;
        const result = await router.rotateAllChannelTokensAndNotify(
          auth.actor,
          notifyAside,
        );
        sendJson(res, 200, {
          ok: true,
          count: result.rotated.length,
          notified: result.notified,
          bindings: result.rotated.map((b) => ({
            ...b,
            channelToken: maskChannelToken(b.channelToken),
          })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/bindings/disconnect-all') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const closed = router.disconnectAllActiveBindings(
          `operator_disconnect_all:${auth.actor}`,
        );
        sendJson(res, 200, {
          ok: true,
          count: closed.length,
          bindings: closed.map((b) => ({
            ...b,
            channelToken: maskChannelToken(b.channelToken),
          })),
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/bindings') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body = (await readJsonBody(req)) as unknown as CreateBindingInput;
        const leftId = (
          body.leftSessionId ??
          body.antigravityConversationId ??
          ''
        ).trim();
        const rightId = (
          body.rightSessionId ??
          body.asideSessionId ??
          ''
        ).trim();
        if (!leftId || !rightId) {
          sendJson(res, 400, {
            ok: false,
            error:
              'Both session IDs (leftSessionId/antigravityConversationId and rightSessionId/asideSessionId) are required.',
          });
          return;
        }
        try {
          const binding = router.createBinding(body, auth.actor);
          sendJson(res, 201, {
            ok: true,
            binding: {
              ...binding,
              channelToken: maskChannelToken(binding.channelToken),
            },
          });
        } catch (err) {
          sendJson(res, 400, {
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          });
        }
        return;
      }

      const bindingMatch = pathname.match(/^\/api\/bindings\/([^/]+)$/);
      if (bindingMatch) {
        const id = decodeURIComponent(bindingMatch[1]);
        if (method === 'PATCH') {
          const patch = (await readJsonBody(req)) as unknown as UpdateBindingInput;
          if (!auth.isAdmin) {
            const keys = Object.keys(patch ?? {});
            const isPauseOnly = keys.length === 1 && keys[0] === 'status' && patch.status === 'paused';
            if (!isPauseOnly) {
              sendJson(res, 403, {
                ok: false,
                error: 'Admin access required. Mobile devices may only pause a channel.',
              });
              return;
            }
          }
          try {
            const updated = router.updateBinding(id, patch, auth.actor);
            if (!updated) {
              sendJson(res, 404, { ok: false, error: 'Binding not found.' });
              return;
            }
            sendJson(res, 200, {
              ok: true,
              binding: {
                ...updated,
                channelToken: maskChannelToken(updated.channelToken),
              },
            });
          } catch (err) {
            sendJson(res, 400, {
              ok: false,
              error: err instanceof Error ? err.message : String(err),
            });
          }
          return;
        }
        if (method === 'DELETE') {
          if (!auth.isAdmin) {
            sendJson(res, 403, { ok: false, error: 'Admin access required.' });
            return;
          }
          const ok = router.deleteBinding(id, auth.actor);
          sendJson(res, ok ? 200 : 404, { ok });
          return;
        }
      }

      const rotateMatch = pathname.match(
        /^\/api\/bindings\/([^/]+)\/rotate-token$/,
      );
      if (method === 'POST' && rotateMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const updated = router.rotateBindingToken(
          decodeURIComponent(rotateMatch[1]),
          auth.actor,
        );
        if (!updated) {
          sendJson(res, 404, { ok: false, error: 'Binding not found.' });
          return;
        }
        sendJson(res, 200, {
          ok: true,
          binding: {
            ...updated,
            channelToken: maskChannelToken(updated.channelToken),
          },
        });
        return;
      }

      const reconnectMatch = pathname.match(
        /^\/api\/bindings\/([^/]+)\/reconnect$/,
      );
      if (method === 'POST' && reconnectMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body = await readJsonBody(req);
        const result = await router.reconnectBinding(
          decodeURIComponent(reconnectMatch[1]),
          auth.actor,
          body.notifyAside !== false,
        );
        const safeResult = result.binding
          ? {
              ...result,
              binding: {
                ...result.binding,
                channelToken: maskChannelToken(result.binding.channelToken),
              },
            }
          : result;
        sendJson(res, result.ok ? 200 : 404, safeResult);
        return;
      }

      // Binding messages & direct relay
      const msgListMatch = pathname.match(
        /^\/api\/bindings\/([^/]+)\/messages$/,
      );
      if (method === 'GET' && msgListMatch) {
        const id = safeDecodeParam(msgListMatch[1]);
        if (!id) {
          sendJson(res, 400, { ok: false, error: 'Invalid binding identifier.' });
          return;
        }
        const limit = clampLimit(url.searchParams.get('limit'), 80, 200);
        const binding = router.store.getBindingByIdOrName(id);
        const targetId = binding?.id ?? id;
        const messages = router.store.listMessages({ bindingId: targetId, limit });
        const digest = binding
          ? computeThreadDigest(
              binding,
              messages,
              router.store.getBindingDigestOverride(binding.id),
            )
          : null;
        sendJson(res, 200, {
          ok: true,
          digest,
          messages: messages.map((m) => ({
            ...m,
            summaryInfo: summarizeMessage(m),
          })),
        });
        return;
      }

      const msgSendMatch = pathname.match(/^\/api\/bindings\/([^/]+)\/send$/);
      if (method === 'POST' && msgSendMatch) {
        const id = decodeURIComponent(msgSendMatch[1]);
        const body = await readJsonBody(req);
        const text = typeof body.body === 'string' ? body.body.trim() : '';
        if (!text) {
          sendJson(res, 400, { ok: false, error: 'Message body is required.' });
          return;
        }
        const recipient =
          body.recipient === 'antigravity' ||
          body.recipient === 'aside' ||
          body.recipient === 'both'
            ? body.recipient
            : 'both';
        const targetSide =
          body.targetSide === 'left' || body.targetSide === 'right'
            ? body.targetSide
            : undefined;
        const sender = auth.actor.startsWith('mobile:') ? 'mobile' : 'operator';
        const result = await router.sendFromOperator({
          bindingRef: id,
          sender,
          recipient,
          targetSide,
          body: text,
          push: body.push !== false,
        });
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }

      // Q1: Manual "Retry now" endpoint for failed delivery messages
      const retryMsgMatch = pathname.match(/^\/api\/messages\/([^/]+)\/retry$/);
      if (method === 'POST' && retryMsgMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const msgId = decodeURIComponent(retryMsgMatch[1]);
        const result = router.retryFailedMessage(msgId, auth.actor);
        sendJson(res, result.ok ? 200 : 404, result);
        return;
      }

      // Verification Handoffs (Mobile Action Center)
      if (method === 'GET' && pathname === '/api/handoffs') {
        const statusParam = url.searchParams.get('status') || undefined;
        const handoffs = router.store.listHandoffs({
          status: statusParam as never,
          limit: 80,
        });
        sendJson(res, 200, { ok: true, handoffs });
        return;
      }

      if (method === 'POST' && pathname === '/api/handoffs') {
        const body = (await readJsonBody(req)) as unknown as CreateHandoffInput;
        if (!body.title?.trim()) {
          sendJson(res, 400, { ok: false, error: 'Handoff title is required.' });
          return;
        }
        const handoff = router.createVerificationHandoff({
          ...body,
          requester: body.requester ?? 'operator',
          requesterSessionId: body.requesterSessionId ?? auth.actor,
        });
        sendJson(res, 201, { ok: true, handoff });
        return;
      }

      const handoffResolveMatch = pathname.match(
        /^\/api\/handoffs\/([^/]+)\/resolve$/,
      );
      if (method === 'POST' && handoffResolveMatch) {
        const id = decodeURIComponent(handoffResolveMatch[1]);
        const body = await readJsonBody(req);
        const status =
          body.status === 'rejected'
            ? 'rejected'
            : body.status === 'approved'
              ? 'approved'
              : 'completed';
        const result = await router.resolveVerificationHandoff(id, {
          status,
          responseNote:
            typeof body.responseNote === 'string' ? body.responseNote : null,
          // G20: Always derive resolvedBy from authenticated session actor, never caller body.
          resolvedBy: auth.actor,
        });
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }

      // iOS Shortcuts / Android Tasker clean resolve webhook
      if (method === 'POST' && pathname === '/api/mobile/shortcuts/resolve') {
        const body = await readJsonBody(req);
        let handoffId =
          typeof body.handoffId === 'string' ? body.handoffId.trim() : '';
        if (!handoffId) {
          const pending = router.store.listHandoffs({ status: 'pending', limit: 2 });
          if (pending.length === 0) {
            sendJson(res, 404, {
              ok: false,
              error: 'No pending verification handoffs to resolve.',
            });
            return;
          }
          if (pending.length > 1) {
            sendJson(res, 409, {
              ok: false,
              error:
                'Multiple pending verification handoffs exist; pass handoffId explicitly to avoid routing a code to the wrong request.',
              pendingCount: pending.length,
            });
            return;
          }
          handoffId = pending[0].id;
        }
        const result = await router.resolveVerificationHandoff(handoffId, {
          status: body.status === 'rejected' ? 'rejected' : 'completed',
          responseNote:
            typeof body.code === 'string'
              ? body.code
              : typeof body.note === 'string'
                ? body.note
                : null,
          resolvedBy: `${auth.actor} (shortcut)`,
        });
        sendJson(res, result.ok ? 200 : 400, result);
        return;
      }

      // Mobile Pairing (QR code generation)
      if (method === 'POST' && pathname === '/api/mobile/pair/start') {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const body = await readJsonBody(req);
        const label =
          typeof body.label === 'string' && body.label.trim()
            ? body.label.trim()
            : 'My Phone';
        let baseUrl: string;
        if (typeof body.baseUrl === 'string' && body.baseUrl.trim()) {
          const safe = validateSafePairBaseUrl(body.baseUrl);
          if (!safe) {
            sendJson(res, 400, {
              ok: false,
              error: 'INVALID_BASE_URL: baseUrl must be a valid http(s):// URL and cannot target metadata or unspecified hosts.',
            });
            return;
          }
          baseUrl = safe;
        } else {
          baseUrl =
            listReachableNetworkAddresses(config.port).find(
              (u) => !u.includes('127.0.0.1'),
            ) ?? `http://127.0.0.1:${config.port}`;
        }

        // M2-Note3: 5-min expiry + pass pairing code in URL fragment (#pairCode=) so it never hits server/proxy logs
        const pair = router.store.createMobilePairCode(label, 5);
        const pairUrl = `${baseUrl}/#pairCode=${encodeURIComponent(pair.code)}`;
        const qrDataUrl = await QRCode.toDataURL(pairUrl, {
          width: 260,
          margin: 2,
          color: { dark: '#0f172a', light: '#ffffff' },
        });
        sendJson(res, 200, {
          ok: true,
          code: pair.code,
          expiresAt: pair.expiresAt,
          pairUrl,
          qrDataUrl,
          reachableUrls: listReachableNetworkAddresses(config.port),
          bindHostWarning:
            config.host === '127.0.0.1'
              ? 'Server is currently bound to 127.0.0.1 (localhost only). Restart with `--host 0.0.0.0` (or Tailscale serve/funnel) so your phone can reach it over LAN/Tailscale.'
              : null,
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/mobile/devices') {
        sendJson(res, 200, {
          ok: true,
          devices: router.store.listMobileDevices(),
        });
        return;
      }

      const devMatch = pathname.match(/^\/api\/mobile\/devices\/([^/]+)$/);
      if (method === 'DELETE' && devMatch) {
        if (!auth.isAdmin) {
          sendJson(res, 403, { ok: false, error: 'Admin access required.' });
          return;
        }
        const ok = router.store.revokeMobileDevice(
          decodeURIComponent(devMatch[1]),
        );
        sendJson(res, ok ? 200 : 404, { ok });
        return;
      }

      // Audit Log
      if (method === 'GET' && pathname === '/api/audit') {
        const limit = clampLimit(url.searchParams.get('limit'), 80, 200);
        sendJson(res, 200, {
          ok: true,
          events: router.store.listAuditEvents(limit),
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: `Unknown endpoint: ${method} ${pathname}` });
    } catch (err) {
      if (err instanceof URIError) {
        sendJson(res, 400, { ok: false, error: 'Malformed URL parameter encoding.' });
        return;
      }
      sendJson(res, 500, {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const server =
    scheme === 'https' && tlsCertPath && tlsKeyPath
      ? https.createServer(
          {
            cert: fs.readFileSync(tlsCertPath),
            key: fs.readFileSync(tlsKeyPath),
          },
          requestHandler,
        )
      : http.createServer(requestHandler);

  // ---------- Live WebSocket Broadcast ----------
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', (req, socket, head) => {
    const hostHeader = req.headers.host;
    const originHeader =
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

    if (!isAllowedHostHeader(hostHeader, config.host, detectedTailnet)) {
      router.store.recordAudit({
        eventType: 'ws_host_blocked',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked WebSocket with untrusted Host: ${String(hostHeader ?? '(missing)')}`,
      });
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    const url = new URL(
      req.url ?? '/',
      `${scheme}://${hostHeader ?? `127.0.0.1:${config.port}`}`,
    );
    const effectivePort = Number(url.port || config.port);
    if (
      originHeader &&
      !isAllowedOriginHeader(originHeader, hostHeader, scheme, effectivePort)
    ) {
      router.store.recordAudit({
        eventType: 'ws_origin_blocked',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked WebSocket from untrusted Origin: ${originHeader}`,
      });
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }
    if (url.pathname !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    // M2: WebSocket accepts ONLY single-use session-bound ?ticket= OR header/cookie auth (NEVER ?token=)
    const ticket = url.searchParams.get('ticket')?.trim();
    let wsAuthorized = false;
    if (ticket) {
      const entry = wsTickets.get(ticket);
      const reqCookieSid = parseCookieHeader(req.headers.cookie).get('bridge_session') ?? null;
      const cookieMatches = !entry?.boundSessionId || entry.boundSessionId === reqCookieSid;
      if (entry && entry.expiresAt > Date.now() && cookieMatches) {
        wsTickets.delete(ticket); // single-use
        wsAuthorized = true;
      } else {
        wsTickets.delete(ticket);
        router.store.recordAudit({
          eventType: 'ws_ticket_rejected',
          actor: 'anonymous',
          allowed: false,
          reason: `Rejected invalid, expired, reused, or session-mismatched WebSocket ticket on /ws`,
        });
      }
    } else {
      wsAuthorized = authorizeRequest(req).authorized;
    }
    if (!wsAuthorized) {
      router.store.recordAudit({
        eventType: 'ws_auth_denied',
        actor: 'anonymous',
        allowed: false,
        reason: `Blocked unauthenticated WebSocket upgrade on ${redactUrlSecrets(req.url ?? '/ws')}`,
      });
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws) => {
    wsClients.add(ws);
    const snapshot: BridgeWsEvent = {
      type: 'snapshot',
      timestamp: new Date().toISOString(),
      payload: {
        pendingHandoffs: router.store.listHandoffs({ status: 'pending' }),
        activeBindings: router.store.listBindings({ status: 'active' }).length,
      },
    };
    ws.send(JSON.stringify(snapshot));
    ws.on('close', () => wsClients.delete(ws));
    ws.on('error', () => wsClients.delete(ws));
  });

  const wsPingInterval = setInterval(() => {
    for (const client of wsClients) {
      if (client.readyState === 1) {
        try {
          client.ping();
        } catch {
          // ignore
        }
      }
    }
  }, 25_000);
  wsPingInterval.unref?.();

  const onBridgeEvent = (event: BridgeWsEvent) => {
    const serialized = JSON.stringify(sanitizeWsEvent(event));
    for (const client of wsClients) {
      if (client.readyState === 1) {
        client.send(serialized);
      }
    }
  };
  router.on('bridge:event', onBridgeEvent);

  return {
    server,
    wss,
    scheme,
    tlsCertPath,
    issueUiLoginCode,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.port, config.host, () => {
          server.off('error', reject);
          const addr = server.address();
          const boundPort =
            typeof addr === 'object' && addr ? addr.port : config.port;
          resolve({ host: config.host, port: boundPort, scheme });
        });
      });
    },
    stop() {
      clearInterval(wsPingInterval);
      router.off('bridge:event', onBridgeEvent);
      for (const client of wsClients) {
        try {
          client.close(1001, 'Bridge shutting down');
        } catch {
          // ignore already-closed socket
        }
      }
      wsClients.clear();
      return new Promise((resolve) => {
        wss.close(() => {
          server.close(() => resolve());
          server.closeAllConnections();
        });
      });
    },
  };
}
