import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, '../..');

export interface TailscaleInfo {
  installed: boolean;
  connected: boolean;
  dnsName: string | null;
  httpsUrl: string | null;
  serveCommand: string;
}

export interface AntigravityInstallStatus {
  configDir: string;
  mcpInstalled: boolean;
  hooksInstalled: boolean;
  skillInstalled: boolean;
  sidecarInstalled: boolean;
  allCoreInstalled: boolean;
}

export interface AntigravityInstallResult {
  ok: boolean;
  dryRun: boolean;
  configDir: string;
  changes: Array<{
    component: 'mcp' | 'hooks' | 'skill' | 'sidecar';
    path: string;
    action: 'created' | 'updated' | 'unchanged' | 'planned';
    backupPath?: string;
  }>;
  status: AntigravityInstallStatus;
}

export interface AsideConnectorGuides {
  commandLine: string;
  commandParts: { command: string; args: string[] };
  remoteHttpsUrl: string | null;
  localHttpUrl: string;
  mcpJsonStdio: Record<string, unknown>;
  mcpJsonEntryOnly: Record<string, unknown>;
  mcpJsonHttp: Record<string, unknown>;
  isWsl: boolean;
  wslDistro: string | null;
}

function readJsonObject(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  try {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function writeJsonWithBackup(
  filePath: string,
  data: Record<string, unknown>,
  dryRun: boolean,
): { action: 'created' | 'updated' | 'unchanged' | 'planned'; backupPath?: string } {
  const nextContent = `${JSON.stringify(data, null, 2)}\n`;
  const existed = fs.existsSync(filePath);
  if (existed) {
    const prevContent = fs.readFileSync(filePath, 'utf8');
    if (prevContent === nextContent) {
      return { action: 'unchanged' };
    }
  }
  if (dryRun) {
    return { action: 'planned' };
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  let backupPath: string | undefined;
  if (existed) {
    backupPath = `${filePath}.bak`;
    fs.copyFileSync(filePath, backupPath);
  }
  fs.writeFileSync(filePath, nextContent, 'utf8');
  return { action: existed ? 'updated' : 'created', backupPath };
}

export function getDefaultAntigravityConfigDir(): string {
  return (
    process.env.ANTIGRAVITY_CONFIG_DIR?.trim() ||
    path.join(os.homedir(), '.gemini', 'config')
  );
}

export function buildAntigravityConfigSnippets(
  port: number,
  opts?: { scheme?: 'http' | 'https'; host?: string },
) {
  const scheme = opts?.scheme ?? 'http';
  const host = opts?.host ?? '127.0.0.1';
  const nodeBin = process.execPath;
  const distCli = path.join(PROJECT_ROOT, 'dist', 'cli.js');
  const distStdio = path.join(PROJECT_ROOT, 'dist', 'mcp', 'stdio.js');
  const hooksDir = path.join(PROJECT_ROOT, 'integrations', 'antigravity', 'hooks');

  // Use stdio proxy so Antigravity authenticates via local 0600 admin.token without putting secrets in mcp_config.json
  const mcpServerEntry = {
    command: nodeBin,
    args: [distStdio, '--role', 'antigravity'],
    env: {
      AGASIDE_BRIDGE_URL: `${scheme}://${host}:${port}`,
    },
  };

  const hookEntry = {
    SessionStart: [
      {
        type: 'command',
        command: `${nodeBin} ${path.join(hooksDir, 'inject-inbox.mjs')}`,
        timeout: 5,
      },
    ],
    PreInvocation: [
      {
        type: 'command',
        command: `${nodeBin} ${path.join(hooksDir, 'inject-inbox.mjs')}`,
        timeout: 5,
      },
    ],
    PreToolUse: [
      {
        matcher: 'call_mcp_tool|bridge_.*|.*(agaside|darii).*',
        hooks: [
          {
            type: 'command',
            command: `${nodeBin} ${path.join(hooksDir, 'enforce-identity.mjs')}`,
            timeout: 5,
          },
        ],
      },
    ],
  };

  const sidecarConfig = {
    display_name: 'Bridge Session Relay',
    description:
      'Runs the Bridge session-scoped Antigravity <-> Aside <-> Mobile relay daemon with Sidecar agentapi push delivery.',
    command: nodeBin,
    args: [distCli, 'serve', '--port', String(port)],
    restart_policy: 'always',
  };

  return {
    mcpServerEntry,
    mcpConfigFull: { mcpServers: { 'agaside-bridge': mcpServerEntry } },
    hookEntry,
    hooksConfigFull: { 'agaside-session-guard': hookEntry },
    sidecarConfig,
  };
}

export function buildAsideConnectorGuides(
  port: number,
  httpsBaseUrl?: string | null,
): AsideConnectorGuides {
  const nodeBin = process.execPath;
  const distStdio = path.join(PROJECT_ROOT, 'dist', 'mcp', 'stdio.js');
  const wslDistro = process.env.WSL_DISTRO_NAME?.trim() || null;
  const isWsl = Boolean(wslDistro) || os.release().toLowerCase().includes('microsoft');

  const command = isWsl ? 'wsl.exe' : nodeBin;
  const args = isWsl
    ? wslDistro
      ? ['-d', wslDistro, '-e', nodeBin, distStdio, '--role', 'aside']
      : ['-e', nodeBin, distStdio, '--role', 'aside']
    : [distStdio, '--role', 'aside'];

  const commandLine = [command, ...args].join(' ');
  const localHttpUrl = `http://localhost:${port}/mcp/aside`;
  const remoteHttpsUrl = httpsBaseUrl
    ? `${httpsBaseUrl.replace(/\/+$/, '')}/mcp/aside`
    : null;

  const entry = { command, args };
  return {
    commandLine,
    commandParts: entry,
    remoteHttpsUrl,
    localHttpUrl,
    mcpJsonStdio: { mcpServers: { 'agaside-bridge': entry } },
    mcpJsonEntryOnly: { 'agaside-bridge': entry },
    mcpJsonHttp: {
      mcpServers: {
        'agaside-bridge': { url: remoteHttpsUrl ?? localHttpUrl },
      },
    },
    isWsl,
    wslDistro,
  };
}

export function getAntigravityInstallStatus(
  configDir = getDefaultAntigravityConfigDir(),
): AntigravityInstallStatus {
  const mcpPath = path.join(configDir, 'mcp_config.json');
  const hooksPath = path.join(configDir, 'hooks.json');
  const skillPath = path.join(configDir, 'skills', 'agaside-bridge', 'SKILL.md');
  const sidecarPath = path.join(
    configDir,
    'sidecars',
    'agaside-bridge',
    'sidecar.json',
  );

  const mcpDoc = readJsonObject(mcpPath);
  const mcpServers =
    mcpDoc.mcpServers && typeof mcpDoc.mcpServers === 'object'
      ? (mcpDoc.mcpServers as Record<string, unknown>)
      : {};
  const mcpInstalled = Boolean(mcpServers['agaside-bridge']);

  const hooksDoc = readJsonObject(hooksPath);
  const hooksInstalled = Boolean(hooksDoc['agaside-session-guard']);

  const skillInstalled = fs.existsSync(skillPath);
  const sidecarInstalled = fs.existsSync(sidecarPath);

  return {
    configDir,
    mcpInstalled,
    hooksInstalled,
    skillInstalled,
    sidecarInstalled,
    allCoreInstalled: mcpInstalled && hooksInstalled && skillInstalled,
  };
}

export function installAntigravityIntegration(opts: {
  configDir?: string;
  port?: number;
  scheme?: 'http' | 'https';
  installSidecar?: boolean;
  dryRun?: boolean;
} = {}): AntigravityInstallResult {
  const configDir = opts.configDir ?? getDefaultAntigravityConfigDir();
  const port = opts.port ?? 4789;
  const dryRun = Boolean(opts.dryRun);
  const snippets = buildAntigravityConfigSnippets(port, {
    scheme: opts.scheme ?? 'http',
  });
  const changes: AntigravityInstallResult['changes'] = [];

  // 1. Merge mcp_config.json
  const mcpPath = path.join(configDir, 'mcp_config.json');
  const mcpDoc = readJsonObject(mcpPath);
  const existingServers =
    mcpDoc.mcpServers && typeof mcpDoc.mcpServers === 'object'
      ? ({ ...(mcpDoc.mcpServers as Record<string, unknown>) } as Record<
          string,
          unknown
        >)
      : {};
  existingServers['agaside-bridge'] = snippets.mcpServerEntry;
  const mcpRes = writeJsonWithBackup(
    mcpPath,
    { ...mcpDoc, mcpServers: existingServers },
    dryRun,
  );
  changes.push({ component: 'mcp', path: mcpPath, ...mcpRes });

  // 2. Merge hooks.json
  const hooksPath = path.join(configDir, 'hooks.json');
  const hooksDoc = readJsonObject(hooksPath);
  const hooksRes = writeJsonWithBackup(
    hooksPath,
    { ...hooksDoc, 'agaside-session-guard': snippets.hookEntry },
    dryRun,
  );
  changes.push({ component: 'hooks', path: hooksPath, ...hooksRes });

  // 3. Copy skill SKILL.md
  const srcSkill = path.join(
    PROJECT_ROOT,
    'integrations',
    'antigravity',
    'skills',
    'agaside-bridge',
    'SKILL.md',
  );
  const destSkill = path.join(
    configDir,
    'skills',
    'agaside-bridge',
    'SKILL.md',
  );
  const skillBody = fs.readFileSync(srcSkill, 'utf8');
  const skillExisted = fs.existsSync(destSkill);
  const skillSame =
    skillExisted && fs.readFileSync(destSkill, 'utf8') === skillBody;
  if (skillSame) {
    changes.push({ component: 'skill', path: destSkill, action: 'unchanged' });
  } else if (dryRun) {
    changes.push({ component: 'skill', path: destSkill, action: 'planned' });
  } else {
    fs.mkdirSync(path.dirname(destSkill), { recursive: true });
    fs.writeFileSync(destSkill, skillBody, 'utf8');
    changes.push({
      component: 'skill',
      path: destSkill,
      action: skillExisted ? 'updated' : 'created',
    });
  }

  // 4. Optional sidecar.json (never modifies user_config.json to auto-enable)
  if (opts.installSidecar !== false) {
    const sidecarPath = path.join(
      configDir,
      'sidecars',
      'agaside-bridge',
      'sidecar.json',
    );
    const sidecarRes = writeJsonWithBackup(
      sidecarPath,
      snippets.sidecarConfig,
      dryRun,
    );
    changes.push({ component: 'sidecar', path: sidecarPath, ...sidecarRes });
  }

  return {
    ok: true,
    dryRun,
    configDir,
    changes,
    status: getAntigravityInstallStatus(configDir),
  };
}

export function detectTailscaleHttps(port: number): TailscaleInfo {
  const serveCommand = `tailscale serve --bg ${port}`;
  let bin: string | null = null;
  try {
    bin = execFileSync('which', ['tailscale'], {
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
      timeout: 2000,
    }).trim();
  } catch {
    return {
      installed: false,
      connected: false,
      dnsName: null,
      httpsUrl: null,
      serveCommand,
    };
  }

  if (!bin) {
    return {
      installed: false,
      connected: false,
      dnsName: null,
      httpsUrl: null,
      serveCommand,
    };
  }

  try {
    const raw = execFileSync(bin, ['status', '--json'], {
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
      timeout: 3000,
    });
    const parsed = JSON.parse(raw) as {
      BackendState?: string;
      Self?: { DNSName?: string };
    };
    const connected = parsed.BackendState === 'Running';
    const dnsName = parsed.Self?.DNSName
      ? parsed.Self.DNSName.replace(/\.$/, '')
      : null;
    return {
      installed: true,
      connected,
      dnsName,
      httpsUrl: connected && dnsName ? `https://${dnsName}` : null,
      serveCommand,
    };
  } catch {
    return {
      installed: true,
      connected: false,
      dnsName: null,
      httpsUrl: null,
      serveCommand,
    };
  }
}

export function ensureLocalTlsCert(dataDir: string): {
  certPath: string;
  keyPath: string;
  generated: boolean;
} {
  const certsDir = path.join(dataDir, 'certs');
  fs.mkdirSync(certsDir, { recursive: true, mode: 0o700 });
  const certPath = path.join(certsDir, 'localhost.crt');
  const keyPath = path.join(certsDir, 'localhost.key');

  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
    return { certPath, keyPath, generated: false };
  }

  const sanEntries = ['DNS:localhost', 'IP:127.0.0.1'];
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    if (!list) continue;
    for (const info of list) {
      if (info.family === 'IPv4' && !info.internal) {
        sanEntries.push(`IP:${info.address}`);
      }
    }
  }

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '365',
      '-nodes',
      '-subj',
      '/CN=localhost',
      '-addext',
      `subjectAltName=${Array.from(new Set(sanEntries)).join(',')}`,
    ],
    { stdio: ['ignore', 'ignore', 'pipe'], timeout: 10_000 },
  );
  fs.chmodSync(keyPath, 0o600);
  return { certPath, keyPath, generated: true };
}

export interface UniversalAgentSnippet {
  id: string;
  name: string;
  vendor: string;
  connectCommand: string;
  configPath: string;
  supportsSubscriptionCli: boolean;
  mcpConfig: Record<string, unknown>;
}

/**
 * Generates copyable MCP connector snippets for all 15 supported agent programs
 * (Claude Code, Claude Desktop, OpenAI Codex/ChatGPT, ChatGPT Connectors, Grok Bot/CLI,
 * Gemini CLI, Antigravity, Aside, OpenCode, Cursor, Windsurf, VS Code/Copilot, Cline, Zed, Goose).
 */
export function buildUniversalAgentSnippets(
  corePort = 4890,
  relayPort = 4789,
): UniversalAgentSnippet[] {
  const coreUrl = `http://127.0.0.1:${corePort}/mcp`;
  const stdioEntry = {
    command: 'bridge',
    args: ['mcp', '--port', String(corePort)],
    env: { UAB_SESSION_TOKEN: '<session-token-from-bridge-connect>' },
  };
  const mcpJson = { mcpServers: { bridge: stdioEntry } };

  return [
    {
      id: 'claude-code',
      name: 'Claude Code',
      vendor: 'Anthropic',
      connectCommand: `bridge connect claude-code --port ${corePort}`,
      configPath: '~/.claude.json',
      supportsSubscriptionCli: true,
      mcpConfig: mcpJson,
    },
    {
      id: 'claude-desktop',
      name: 'Claude Desktop',
      vendor: 'Anthropic',
      connectCommand: `bridge connect claude-desktop --port ${corePort}`,
      configPath: 'claude_desktop_config.json',
      supportsSubscriptionCli: false,
      mcpConfig: mcpJson,
    },
    {
      id: 'codex',
      name: 'OpenAI Codex (ChatGPT CLI)',
      vendor: 'OpenAI',
      connectCommand: `bridge connect codex --port ${corePort}`,
      configPath: '~/.codex/config.toml',
      supportsSubscriptionCli: true,
      mcpConfig: mcpJson,
    },
    {
      id: 'chatgpt',
      name: 'ChatGPT Desktop / Connectors',
      vendor: 'OpenAI',
      connectCommand: `bridge connect chatgpt --port ${corePort}`,
      configPath: 'ChatGPT Settings -> Connectors',
      supportsSubscriptionCli: false,
      mcpConfig: { url: coreUrl, headers: { 'X-UAB-Session-Token': '<session-token>' } },
    },
    {
      id: 'grok',
      name: 'Grok Bot / Grok CLI',
      vendor: 'xAI',
      connectCommand: `bridge connect grok --port ${corePort}`,
      configPath: '~/.grok/config.toml',
      supportsSubscriptionCli: true,
      mcpConfig: mcpJson,
    },
    {
      id: 'gemini-cli',
      name: 'Gemini CLI',
      vendor: 'Google',
      connectCommand: `bridge connect gemini-cli --port ${corePort}`,
      configPath: '~/.gemini/settings.json',
      supportsSubscriptionCli: true,
      mcpConfig: mcpJson,
    },
    {
      id: 'antigravity',
      name: 'Antigravity',
      vendor: 'Google DeepMind',
      connectCommand: `bridge connect antigravity --port ${corePort}`,
      configPath: '~/.gemini/config/mcp_config.json',
      supportsSubscriptionCli: false,
      mcpConfig: {
        mcpServers: {
          'bridge-core': stdioEntry,
          'agaside-bridge': { url: `http://127.0.0.1:${relayPort}/mcp/antigravity` },
        },
      },
    },
    {
      id: 'aside',
      name: 'Aside Browser',
      vendor: 'Aside',
      connectCommand: `bridge connect aside --port ${corePort}`,
      configPath: 'Aside Settings -> Capabilities & Connectors',
      supportsSubscriptionCli: true,
      mcpConfig: mcpJson,
    },
    {
      id: 'opencode',
      name: 'OpenCode',
      vendor: 'OpenCode',
      connectCommand: `bridge connect opencode --port ${corePort}`,
      configPath: '~/.config/opencode/opencode.json',
      supportsSubscriptionCli: true,
      mcpConfig: { mcp: { bridge: { type: 'local', command: ['bridge', 'mcp', '--port', String(corePort)], enabled: true } } },
    },
    {
      id: 'cursor',
      name: 'Cursor',
      vendor: 'Cursor',
      connectCommand: `bridge connect cursor --port ${corePort}`,
      configPath: '~/.cursor/mcp.json',
      supportsSubscriptionCli: false,
      mcpConfig: mcpJson,
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      vendor: 'Codeium',
      connectCommand: `bridge connect windsurf --port ${corePort}`,
      configPath: '~/.codeium/windsurf/mcp_config.json',
      supportsSubscriptionCli: false,
      mcpConfig: mcpJson,
    },
    {
      id: 'vscode',
      name: 'VS Code / GitHub Copilot',
      vendor: 'Microsoft',
      connectCommand: `bridge connect vscode --port ${corePort}`,
      configPath: 'VS Code User mcp.json',
      supportsSubscriptionCli: false,
      mcpConfig: { servers: { bridge: { type: 'stdio', ...stdioEntry } } },
    },
    {
      id: 'cline',
      name: 'Cline / Roo Code',
      vendor: 'Cline',
      connectCommand: `bridge connect cline --port ${corePort}`,
      configPath: 'cline_mcp_settings.json',
      supportsSubscriptionCli: false,
      mcpConfig: mcpJson,
    },
    {
      id: 'zed',
      name: 'Zed Editor',
      vendor: 'Zed',
      connectCommand: `bridge connect zed --port ${corePort}`,
      configPath: '~/.config/zed/settings.json',
      supportsSubscriptionCli: false,
      mcpConfig: { context_servers: { bridge: { command: { path: 'bridge', args: ['mcp', '--port', String(corePort)] } } } },
    },
    {
      id: 'goose',
      name: 'Block Goose',
      vendor: 'Block',
      connectCommand: `bridge connect goose --port ${corePort}`,
      configPath: '~/.config/goose/config.yaml',
      supportsSubscriptionCli: false,
      mcpConfig: mcpJson,
    },
  ];
}
