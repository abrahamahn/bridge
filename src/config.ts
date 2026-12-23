import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export interface BridgeConfig {
  host: string;
  port: number;
  https: boolean;
  tlsCertPath: string | null;
  tlsKeyPath: string | null;
  dataDir: string;
  dbPath: string;
  adminToken: string;
  asideBin: string | null;
  asideTimeoutMs: number;
  runtimeStatePath: string;
  allowUnauthenticatedLoopback: boolean;
}

export interface RuntimeAntigravityCredentials {
  lsAddress?: string;
  csrfToken?: string;
  projectId?: string;
  updatedAt?: string;
}

function ensureDir(dir: string): void {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
}

function loadOrCreateAdminToken(dataDir: string): string {
  if (process.env.BRIDGE_ADMIN_TOKEN?.trim()) {
    return process.env.BRIDGE_ADMIN_TOKEN.trim();
  }
  const tokenPath = path.join(dataDir, 'admin.token');
  if (fs.existsSync(tokenPath)) {
    const existing = fs.readFileSync(tokenPath, 'utf8').trim();
    if (existing.length >= 16) return existing;
  }
  const token = `agb_admin_${crypto.randomBytes(24).toString('hex')}`;
  fs.writeFileSync(tokenPath, `${token}\n`, { mode: 0o600 });
  return token;
}

/**
 * G82: Lightweight admin token reader for hot paths (e.g. per-message stdio MCP proxy).
 * Reads ONLY `BRIDGE_ADMIN_TOKEN` or `<dataDir>/admin.token` without re-running
 * `loadConfig()` or `discoverAsideBinary()`.
 */
export function readAdminToken(dataDir: string): string {
  const fromEnv = process.env.BRIDGE_ADMIN_TOKEN?.trim();
  if (fromEnv) return fromEnv;
  const tokenPath = path.join(dataDir, 'admin.token');
  try {
    if (fs.existsSync(tokenPath)) {
      const existing = fs.readFileSync(tokenPath, 'utf8').trim();
      if (existing.length >= 16) return existing;
    }
  } catch {
    // ignore unreadable token file
  }
  return '';
}

export function discoverAsideBinary(): string | null {
  const explicit = process.env.ASIDE_BIN?.trim();
  if (explicit && fs.existsSync(explicit)) {
    return explicit;
  }

  // 1. Check native Linux/WSL PATH first
  for (const bin of ['aside', 'aside.exe']) {
    try {
      const resolved = execFileSync('which', [bin], {
        stdio: ['ignore', 'pipe', 'ignore'],
        encoding: 'utf8',
        timeout: 2000,
      }).trim();
      if (resolved && fs.existsSync(resolved)) {
        return resolved;
      }
    } catch {
      // not on PATH
    }
  }

  // 2. Check standard Windows user AppData install via WSL /mnt/c mount
  const mntUsers = '/mnt/c/Users';
  if (fs.existsSync(mntUsers)) {
    try {
      const entries = fs.readdirSync(mntUsers, { withFileTypes: true });
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const candidate = path.join(
          mntUsers,
          entry.name,
          'AppData',
          'Local',
          'Aside',
          'CLI',
          'current',
          'aside.exe',
        );
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    } catch {
      // ignore unreadable dirs
    }
  }

  // 3. Fallback: ask Windows `where aside` via cmd.exe interop
  try {
    const winPath = execFileSync('cmd.exe', ['/c', 'where', 'aside'], {
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
      timeout: 4000,
    })
      .split(/\r?\n/)[0]
      ?.trim();
    if (winPath && /^[A-Za-z]:\\/.test(winPath)) {
      const drive = winPath[0].toLowerCase();
      const rest = winPath.slice(2).replace(/\\/g, '/');
      const wslPath = `/mnt/${drive}${rest}`;
      if (fs.existsSync(wslPath)) {
        return wslPath;
      }
    }
  } catch {
    // cmd.exe not available or aside not found
  }

  return null;
}

export function loadConfig(overrides: Partial<BridgeConfig> = {}): BridgeConfig {
  const defaultBridgeDir = path.join(os.homedir(), '.bridge');
  const legacyDariiDir = path.join(os.homedir(), '.darii');
  const legacyAgasideDir = path.join(os.homedir(), '.agaside-bridge');

  if (process.env.DARII_DATA_DIR?.trim() && !process.env.BRIDGE_DATA_DIR?.trim()) {
    console.warn(
      '[bridge] Deprecation warning: DARII_DATA_DIR is deprecated and will be removed in v1.0; use BRIDGE_DATA_DIR instead.',
    );
  }

  const resolvedDefaultDir = fs.existsSync(defaultBridgeDir)
    ? defaultBridgeDir
    : fs.existsSync(legacyDariiDir)
      ? legacyDariiDir
      : fs.existsSync(legacyAgasideDir)
        ? legacyAgasideDir
        : defaultBridgeDir;

  const dataDir =
    overrides.dataDir ??
    process.env.BRIDGE_DATA_DIR?.trim() ??
    process.env.DARII_DATA_DIR?.trim() ??
    process.env.AGASIDE_BRIDGE_DATA_DIR?.trim() ??
    resolvedDefaultDir;

  ensureDir(dataDir);

  const host = overrides.host ?? process.env.BRIDGE_HOST?.trim() ?? '127.0.0.1';
  const port = overrides.port ?? Number(process.env.BRIDGE_PORT ?? '4789');
  const tlsCertPath =
    overrides.tlsCertPath !== undefined
      ? overrides.tlsCertPath
      : process.env.BRIDGE_TLS_CERT?.trim() || null;
  const tlsKeyPath =
    overrides.tlsKeyPath !== undefined
      ? overrides.tlsKeyPath
      : process.env.BRIDGE_TLS_KEY?.trim() || null;
  const https =
    overrides.https ??
    (process.env.BRIDGE_HTTPS === 'true' || Boolean(tlsCertPath && tlsKeyPath));
  const dbPath = overrides.dbPath ?? path.join(dataDir, 'bridge.db');
  const runtimeStatePath =
    overrides.runtimeStatePath ?? path.join(dataDir, 'runtime.json');
  const adminToken = overrides.adminToken ?? loadOrCreateAdminToken(dataDir);
  const asideBin =
    overrides.asideBin !== undefined ? overrides.asideBin : discoverAsideBinary();
  const asideTimeoutMs =
    overrides.asideTimeoutMs ?? Number(process.env.ASIDE_TIMEOUT_MS ?? '90000');

  // Strict security default (P0 lockdown): require Bearer auth even on loopback so
  // untrusted browser tabs / third-party extensions on localhost cannot access APIs.
  // The Control Center UI bootstraps its operator token only via same-origin HTML navigation.
  const allowUnauthenticatedLoopback =
    overrides.allowUnauthenticatedLoopback ??
    process.env.BRIDGE_ALLOW_UNAUTH_LOOPBACK === 'true';

  return {
    host,
    port,
    https,
    tlsCertPath,
    tlsKeyPath,
    dataDir,
    dbPath,
    adminToken,
    asideBin,
    asideTimeoutMs,
    runtimeStatePath,
    allowUnauthenticatedLoopback,
  };
}

export function readRuntimeAntigravityCredentials(
  runtimeStatePath: string,
): RuntimeAntigravityCredentials {
  const fromEnv: RuntimeAntigravityCredentials = {
    lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS?.trim() || undefined,
    csrfToken: process.env.ANTIGRAVITY_CSRF_TOKEN?.trim() || undefined,
    projectId: process.env.ANTIGRAVITY_PROJECT_ID?.trim() || undefined,
  };
  try {
    if (fs.existsSync(runtimeStatePath)) {
      const parsed = JSON.parse(
        fs.readFileSync(runtimeStatePath, 'utf8'),
      ) as RuntimeAntigravityCredentials;
      // G93: Prefer fresher credentials persisted in `runtime.json` (updated by hooks, sidecar,
      // MCP stdio, or rediscovery) over potentially stale process-startup `process.env`!
      const fileLs = parsed.lsAddress?.trim() || undefined;
      const fileCsrf = parsed.csrfToken?.trim() || undefined;
      const fileProj = parsed.projectId?.trim() || undefined;
      if (fileLs || fileCsrf) {
        return {
          lsAddress: fileLs ?? fromEnv.lsAddress,
          csrfToken: fileCsrf ?? fromEnv.csrfToken,
          projectId: fileProj ?? fromEnv.projectId,
          updatedAt: parsed.updatedAt,
        };
      }
    }
  } catch {
    // ignore malformed runtime file
  }
  return fromEnv;
}

export function writeRuntimeAntigravityCredentials(
  runtimeStatePath: string,
  creds: RuntimeAntigravityCredentials,
): void {
  const existing = readRuntimeAntigravityCredentials(runtimeStatePath);
  const merged: RuntimeAntigravityCredentials = {
    lsAddress: creds.lsAddress ?? existing.lsAddress,
    csrfToken: creds.csrfToken ?? existing.csrfToken,
    projectId: creds.projectId ?? existing.projectId,
    updatedAt: new Date().toISOString(),
  };
  ensureDir(path.dirname(runtimeStatePath));
  fs.writeFileSync(runtimeStatePath, JSON.stringify(merged, null, 2), {
    mode: 0o600,
  });
}

export function listReachableNetworkAddresses(
  port: number,
  scheme: 'http' | 'https' = 'http',
): string[] {
  const urls: string[] = [`${scheme}://127.0.0.1:${port}`];
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const info of entries) {
      if (info.family === 'IPv4' && !info.internal) {
        urls.push(`${scheme}://${info.address}:${port}`);
      }
    }
  }
  return Array.from(new Set(urls));
}
