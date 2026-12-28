#!/usr/bin/env node
// Unified single-command Bridge launcher: starts (or reuses) Relay (:4789) + Bridge Core (:4890)
// so you open ONE Control Center URL (http://127.0.0.1:4890) with one sign-in.

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..');
const args = process.argv.slice(2);
const lanMode = args.includes('--lan');

function getFlag(name, fallback) {
  const idx = args.indexOf(name);
  if (idx >= 0 && args[idx + 1]) return args[idx + 1];
  const eq = args.find((a) => a.startsWith(`${name}=`));
  return eq ? eq.slice(name.length + 1) : fallback;
}

const relayPort = Number(getFlag('--relay-port', process.env.BRIDGE_PORT || '4789'));
const corePort = Number(getFlag('--core-port', process.env.UAB_PORT || '4890'));
const relayHost = lanMode ? '0.0.0.0' : '127.0.0.1';
const coreHost = lanMode ? '0.0.0.0' : '127.0.0.1';

const relayCli = path.join(REPO, 'dist', 'cli.js');
if (!fs.existsSync(relayCli)) {
  console.error('Missing dist/cli.js — run `pnpm build` first.');
  process.exit(1);
}

const coreCandidates = [
  path.join(REPO, 'daemon', 'target', 'release', process.platform === 'win32' ? 'uab-daemon.exe' : 'uab-daemon'),
  path.join(REPO, 'daemon', 'target', 'debug', process.platform === 'win32' ? 'uab-daemon.exe' : 'uab-daemon'),
];
const coreBin = coreCandidates.find((p) => fs.existsSync(p));
if (!coreBin) {
  console.error('Missing uab-daemon binary — run `pnpm daemon:build` first.');
  process.exit(1);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function isHealthy(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(1200) });
    return r.ok;
  } catch {
    return false;
  }
}

async function waitHealthy(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await isHealthy(url)) return true;
    await sleep(250);
  }
  return false;
}

const spawned = [];
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\nStopping Bridge (${signal})...`);
  for (const child of spawned) {
    try {
      child.kill('SIGTERM');
    } catch {}
  }
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

const relayHealthUrl = `http://127.0.0.1:${relayPort}/api/health`;
const coreHealthUrl = `http://127.0.0.1:${corePort}/api/health`;

if (await isHealthy(relayHealthUrl)) {
  console.log(`[bridge] Relay already running on :${relayPort} — reusing existing instance.`);
} else {
  const relayProc = spawn(
    process.execPath,
    [relayCli, 'serve', '--host', relayHost, '--port', String(relayPort)],
    { cwd: REPO, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  spawned.push(relayProc);
  relayProc.stdout.on('data', (chunk) => {
    for (const line of chunk.toString().split('\n')) {
      if (line.includes('Bridge Relay listening') || line.includes('SQLite DB')) {
        console.log(`[relay] ${line.trim()}`);
      }
    }
  });
  relayProc.stderr.on('data', (chunk) => process.stderr.write(`[relay] ${chunk}`));
  relayProc.on('exit', (code) => {
    if (!shuttingDown) {
      console.error(`[relay] exited unexpectedly (code=${code})`);
      shutdown('relay-exit');
    }
  });
  if (!(await waitHealthy(relayHealthUrl))) {
    console.error(`[bridge] Relay failed to become healthy on :${relayPort}`);
    shutdown('relay-timeout');
    process.exit(1);
  }
}

if (await isHealthy(coreHealthUrl)) {
  console.log(`[bridge] Core already running on :${corePort}. Open http://127.0.0.1:${corePort}`);
  if (spawned.length === 0) process.exit(0);
} else {
  const coreArgs = [
    '--host',
    coreHost,
    '--port',
    String(corePort),
    '--relay-upstream',
    `http://127.0.0.1:${relayPort}`,
  ];
  const coreProc = spawn(coreBin, coreArgs, {
    cwd: REPO,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  spawned.push(coreProc);
  const forwardCore = (chunk) => {
    const text = chunk.toString();
    process.stderr.write(text);
  };
  coreProc.stdout.on('data', forwardCore);
  coreProc.stderr.on('data', forwardCore);
  coreProc.on('exit', (code) => {
    if (!shuttingDown) {
      console.error(`[core] exited unexpectedly (code=${code})`);
      shutdown('core-exit');
    }
  });
  if (!(await waitHealthy(coreHealthUrl))) {
    console.error(`[bridge] Core failed to become healthy on :${corePort}`);
    shutdown('core-timeout');
    process.exit(1);
  }
  console.log(`\nBridge ready (single entry point):`);
  console.log(`  Web & Desktop UI : http://127.0.0.1:${corePort}`);
  console.log(`  Mobile Approvals : http://127.0.0.1:${corePort}/mobile.html`);
  console.log(`  Relay API Proxy  : http://127.0.0.1:${corePort}/relay/api/* (-> :${relayPort})`);
}
