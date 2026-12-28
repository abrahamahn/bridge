#!/usr/bin/env node
import QRCode from 'qrcode';
import { AntigravityAdapter } from './adapters/antigravity.js';
import { AsideAdapter } from './adapters/aside.js';
import { listReachableNetworkAddresses, loadConfig } from './config.js';
import {
  buildAsideConnectorGuides,
  detectTailscaleHttps,
  installAntigravityIntegration,
} from './core/installer.js';
import { DeliveryWorker } from './core/delivery.js';
import { BridgeRouter } from './core/router.js';
import { VerificationAutoWatcher } from './core/watcher.js';
import { createBridgeHttpServer } from './server/http.js';
import { BridgeStore } from './store/db.js';
import type {
  AntigravityDeliveryMode,
  AsideDeliveryMode,
  BindingDirection,
  HandoffCategory,
} from './types.js';

function getFlag(args: string[], name: string): string | undefined {
  const eqPrefix = `--${name}=`;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === `--${name}` && i + 1 < args.length) {
      return args[i + 1];
    }
    if (args[i].startsWith(eqPrefix)) {
      return args[i].slice(eqPrefix.length);
    }
  }
  return undefined;
}

function hasFlag(args: string[], name: string): boolean {
  return args.includes(`--${name}`);
}

function printHelp(): void {
  console.log(`
Bridge — Session-scoped Antigravity <-> Aside <-> Mobile Relay

Usage:
  bridge setup [--port 4789] [--https] [--no-sidecar] [--dry-run]
  bridge serve [--host 127.0.0.1|0.0.0.0] [--port 4789] [--lan] [--https] [--tls-cert <path> --tls-key <path>] [--disconnect-on-exit]
  bridge doctor
  bridge sessions
  bridge bind --agy <conv-id> --aside <session-id> [--name <slug>]
             [--left-app antigravity|aside --left <id> --right-app antigravity|aside --right <id>]
             [--direction bidirectional|agy_to_aside|aside_to_agy|left_to_right|right_to_left]
             [--agy-mode hybrid|push|inbox]
             [--aside-mode push_resume|push_queue|push_steer|inbox]
             [--ttl <minutes>]
  bridge bindings
  bridge rotate-tokens [--no-notify]
  bridge pause <binding-id-or-name>
  bridge resume <binding-id-or-name>
  bridge revoke <binding-id-or-name>
  bridge send <binding-id-or-name> --to <aside|antigravity|both> "<message>"
  bridge handoff list
  bridge handoff create --category <github_mobile|google_prompt|apple_verify|google_authenticator|facebook_verify|instagram_verify|2fa_code|oauth_login|approval|custom>
                       --title "<title>" [--code "<2-digit-number>"] [--account "<email>"] [--binding <id>]
  bridge handoff resolve <handoff-id> [--status completed|approved|rejected] [--note "<code-or-note>"]
  bridge pair-mobile [--label "My Phone"] [--url "http://<ip>:4789"]
`);
}

async function main() {
  const invokedAs = (process.argv[1] ?? '').toLowerCase();
  if (invokedAs.endsWith('/darii') || invokedAs.endsWith('\\darii')) {
    console.warn(
      '[bridge] Deprecation warning: the `darii` CLI alias is deprecated and will be removed in v1.0; use `bridge` instead.',
    );
  }
  const args = process.argv.slice(2);
  const cmd = args[0] ?? 'help';
  const rest = args.slice(1);

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  const hostFlag = hasFlag(rest, 'lan')
    ? '0.0.0.0'
    : getFlag(rest, 'host');
  const portFlag = getFlag(rest, 'port');
  const httpsFlag = hasFlag(rest, 'https');
  const tlsCertFlag = getFlag(rest, 'tls-cert');
  const tlsKeyFlag = getFlag(rest, 'tls-key');
  const config = loadConfig({
    host: hostFlag ?? undefined,
    port: portFlag ? Number(portFlag) : undefined,
    https: httpsFlag || Boolean(tlsCertFlag && tlsKeyFlag),
    tlsCertPath: tlsCertFlag ?? undefined,
    tlsKeyPath: tlsKeyFlag ?? undefined,
  });

  const store = new BridgeStore(config.dbPath);
  const aside = new AsideAdapter(config.asideBin, config.asideTimeoutMs);
  const antigravity = new AntigravityAdapter(config.runtimeStatePath, store);
  const router = new BridgeRouter(store, aside, antigravity);

  // If invoked from inside an Antigravity shell, save fresh LS credentials for background use
  if (process.env.ANTIGRAVITY_LS_ADDRESS && process.env.ANTIGRAVITY_CSRF_TOKEN) {
    antigravity.refreshCredentials({
      lsAddress: process.env.ANTIGRAVITY_LS_ADDRESS,
      csrfToken: process.env.ANTIGRAVITY_CSRF_TOKEN,
      projectId: process.env.ANTIGRAVITY_PROJECT_ID,
    });
  }

  try {
    if (cmd === 'setup') {
      const dryRun = hasFlag(rest, 'dry-run');
      const installSidecar = !hasFlag(rest, 'no-sidecar');
      const scheme = config.https ? 'https' : 'http';
      const [asideHealth, agyHealth] = await Promise.all([
        aside.checkHealth(),
        antigravity.checkHealth(),
      ]);
      const tailscale = detectTailscaleHttps(config.port);
      const result = installAntigravityIntegration({
        port: config.port,
        scheme,
        installSidecar,
        dryRun,
      });
      const asideGuides = buildAsideConnectorGuides(
        config.port,
        tailscale.httpsUrl,
      );

      console.log('\n=== Bridge Quickstart Setup ===\n');
      console.log(`1. Antigravity integration (${result.configDir}):`);
      for (const c of result.changes) {
        console.log(
          `   - [${c.action}] ${c.component}: ${c.path}${c.backupPath ? ` (backup: ${c.backupPath})` : ''}`,
        );
      }
      if (installSidecar && !dryRun) {
        console.log(
          '   - Tip: enable "AgAside Session Bridge" in Antigravity Automations/Sidecars if you want it to auto-start.',
        );
      }

      console.log('\n2. Environment checks:');
      console.log(
        `   - Aside CLI          : ${asideHealth.available ? `OK (${asideHealth.version} at ${asideHealth.binPath})` : 'Not detected (MCP-only mode)'}`,
      );
      console.log(
        `   - Antigravity API    : ${agyHealth.conversationServiceConnected ? 'OK' : 'Will connect on next Antigravity turn'} | agentapi: ${agyHealth.agentApiAvailable ? `OK (${agyHealth.agentApiPath})` : 'Inbox/hook mode'}`,
      );
      console.log(
        `   - Tailscale HTTPS    : ${tailscale.httpsUrl ? `READY (${tailscale.httpsUrl}) — run \`${tailscale.serveCommand}\` for trusted HTTPS` : tailscale.installed ? 'Installed (run `tailscale up`, then `tailscale serve --bg ' + config.port + '`)' : 'Not installed (optional)'}`,
      );

      console.log('\n3. Aside two-way connection:');
      console.log(
        '   - Automatic Zero-MCP sync is ALREADY enabled when the daemon runs.',
      );
      console.log(
        '   - Optional (gives Aside direct MCP tools): open Aside -> Settings -> Capabilities -> Connectors -> Add a custom connector:',
      );
      console.log('     * Option A (Command — works everywhere):');
      console.log(`       Name    : Bridge`);
      console.log(`       Type    : Command`);
      console.log(`       Command : ${asideGuides.commandLine}`);
      if (asideGuides.remoteHttpsUrl) {
        console.log('     * Option B (Remote HTTPS — after running `tailscale serve --bg ' + config.port + '`):');
        console.log(`       Type    : Remote HTTPS`);
        console.log(`       URL     : ${asideGuides.remoteHttpsUrl}`);
      }

      console.log('\n4. Start the bridge & pair sessions:');
      console.log(`   pnpm start:lan`);
      console.log(`   Open http://localhost:${config.port} in Chrome/Edge on Windows.\n`);

      store.close();
      return;
    }

    if (cmd === 'serve') {
      // Permanent bindings by default: never wipe bindings on startup or duplicate process launch,
      // and retain active bindings across restarts unless --disconnect-on-exit is explicitly passed.
      const disconnectOnExit =
        hasFlag(rest, 'disconnect-on-exit') && !hasFlag(rest, 'keep-bindings');

      const httpServer = createBridgeHttpServer(config, router);
      const watcher = new VerificationAutoWatcher(router, 2500);
      const deliveryWorker = new DeliveryWorker(router, 2000);
      router.attachWatcher(watcher);
      router.attachDeliveryWorker(deliveryWorker);
      let bound: { host: string; port: number; scheme: 'http' | 'https' };
      try {
        bound = await httpServer.start();
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | undefined)?.code;
        if (code === 'EADDRINUSE') {
          console.error(
            `Bridge Relay is already running on ${config.host}:${config.port} — exiting without modifying active bindings.`,
          );
          store.close();
          process.exit(1);
        }
        throw err;
      }
      deliveryWorker.start();
      watcher.start();
      const urls = listReachableNetworkAddresses(bound.port, bound.scheme);
      const tailscale = detectTailscaleHttps(bound.port);

      const uiLogin = httpServer.issueUiLoginCode(30);
      console.log(`\nBridge Relay listening on ${bound.scheme}://${bound.host}:${bound.port}`);
      console.log(`  Control Center UI : ${bound.scheme}://127.0.0.1:${bound.port}`);
      console.log(`  One-Time UI Code  : ${uiLogin.code} (or paste admin token from ${config.dataDir}/admin.token)`);
      console.log(`  Antigravity MCP   : ${bound.scheme}://127.0.0.1:${bound.port}/mcp/antigravity`);
      console.log(`  Aside MCP         : ${bound.scheme}://127.0.0.1:${bound.port}/mcp/aside`);
      console.log(`  SQLite DB         : ${config.dbPath}`);
      console.log(`  Aside CLI         : ${config.asideBin ?? 'not detected (MCP inbox mode still works)'}`);
      console.log(`  Auto-Sync Watcher : syncing Aside replies + auth prompts every 5s (zero Aside MCP needed)`);
      console.log(`  Delivery Queue    : FIFO persistent worker every 2s (reconciles stuck handoffs, 10m retry backoff)`);
      console.log(`  Binding Lifecycle : ${disconnectOnExit ? 'disconnect & revoke active bindings on quit (--disconnect-on-exit)' : 'permanent (retained across restarts; pass --disconnect-on-exit to revoke on quit)'}`);
      if (httpServer.tlsCertPath) {
        console.log(`  TLS Certificate   : ${httpServer.tlsCertPath}`);
      }
      if (tailscale.httpsUrl) {
        console.log(`  Tailscale HTTPS   : run \`${tailscale.serveCommand}\` -> ${tailscale.httpsUrl}`);
      }
      if (bound.host === '0.0.0.0') {
        console.log(`  LAN/Mobile URLs   : ${urls.join(', ')}`);
      } else {
        console.log(`  Tip: pass --lan (or --host 0.0.0.0) to accept paired mobile phone connections over LAN/Tailscale.`);
      }

      let shuttingDown = false;
      const shutdown = async (signal: string) => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`\nShutting down Bridge (${signal})...`);
        deliveryWorker.stop();
        watcher.stop();
        if (disconnectOnExit) {
          const closed = router.disconnectAllActiveBindings(`app_quit:${signal}`);
          if (closed.length > 0) {
            console.log(
              `Disconnected and closed ${closed.length} active binding(s) and invalidated their channel tokens.`,
            );
          }
        }
        await httpServer.stop();
        store.close();
        process.exit(0);
      };
      process.on('SIGINT', () => void shutdown('SIGINT'));
      process.on('SIGTERM', () => void shutdown('SIGTERM'));
      process.on('SIGHUP', () => void shutdown('SIGHUP'));
      return;
    }

    if (cmd === 'doctor') {
      const [asideHealth, agyHealth] = await Promise.all([
        aside.checkHealth(),
        antigravity.checkHealth(),
      ]);
      const deliveryQueue = store.getDeliveryQueueStats();
      const failedDeliveries = store.listFailedDeliveries(20);
      console.log(
        JSON.stringify(
          {
            ok: failedDeliveries.length === 0,
            node: process.version,
            dataDir: config.dataDir,
            dbPath: config.dbPath,
            aside: asideHealth,
            antigravity: agyHealth,
            deliveryQueue,
            failedDeliveries: failedDeliveries.map((m) => ({
              id: m.id,
              bindingId: m.bindingId,
              recipient: m.recipient,
              attempts: m.attempts,
              detail: m.deliveryDetail,
              createdAt: m.createdAt,
            })),
            reachableUrls: listReachableNetworkAddresses(config.port),
          },
          null,
          2,
        ),
      );
      store.close();
      return;
    }

    if (cmd === 'sessions') {
      const [agy, asideRes] = await Promise.all([
        antigravity.listConversations(25),
        aside.listSessions(),
      ]);
      console.log('\n=== Antigravity Conversations ===');
      if (agy.conversations.length === 0) {
        console.log(`  (none found${agy.error ? ` — ${agy.error}` : ''})`);
      } else {
        for (const c of agy.conversations) {
          console.log(
            `  ${c.id}  [${c.runState}]  ${c.title || c.summary.slice(0, 60) || '(untitled)'}`,
          );
        }
      }
      console.log('\n=== Aside Sessions ===');
      if (asideRes.sessions.length === 0) {
        console.log(`  (none found${asideRes.error ? ` — ${asideRes.error}` : ''})`);
      } else {
        for (const s of asideRes.sessions) {
          console.log(
            `  ${s.id}  [${s.status}]  ${s.title} (${s.source ?? 'cli'})`,
          );
        }
      }
      store.close();
      return;
    }

    if (cmd === 'bind') {
      const leftApp = (
        getFlag(rest, 'left-app') === 'aside' ? 'aside' : 'antigravity'
      ) as 'antigravity' | 'aside';
      const rightApp = (
        getFlag(rest, 'right-app') === 'antigravity' ? 'antigravity' : 'aside'
      ) as 'antigravity' | 'aside';
      const leftId = getFlag(rest, 'left') ?? getFlag(rest, 'agy');
      const rightId = getFlag(rest, 'right') ?? getFlag(rest, 'aside');
      if (!leftId || !rightId) {
        console.error(
          'Error: pass --agy <id> --aside <id> or --left-app <app> --left <id> --right-app <app> --right <id>.',
        );
        process.exitCode = 2;
        store.close();
        return;
      }
      const needsAsideList = leftApp === 'aside' || rightApp === 'aside';
      const asideList = needsAsideList ? await aside.listSessions() : { sessions: [] };
      const resolveTitle = async (app: 'antigravity' | 'aside', id: string) => {
        if (app === 'antigravity') {
          return (await antigravity.getConversation(id))?.title || '';
        }
        return asideList.sessions.find((s) => s.id === id)?.title || '';
      };
      const [leftTitle, rightTitle] = await Promise.all([
        resolveTitle(leftApp, leftId),
        resolveTitle(rightApp, rightId),
      ]);

      const binding = router.createBinding({
        name: getFlag(rest, 'name'),
        leftApp,
        leftSessionId: leftId,
        leftTitle,
        rightApp,
        rightSessionId: rightId,
        rightTitle,
        direction: (getFlag(rest, 'direction') as BindingDirection) ?? 'bidirectional',
        agyDeliveryMode: (getFlag(rest, 'agy-mode') as AntigravityDeliveryMode) ?? 'hybrid',
        asideDeliveryMode: (getFlag(rest, 'aside-mode') as AsideDeliveryMode) ?? 'push_resume',
        expiresInMinutes: getFlag(rest, 'ttl') ? Number(getFlag(rest, 'ttl')) : null,
      });
      console.log(JSON.stringify(binding, null, 2));
      store.close();
      return;
    }

    if (cmd === 'bindings') {
      const masked = store.listBindings().map((b) => ({
        ...b,
        channelToken: `${b.channelToken.slice(0, 10)}...`,
      }));
      console.log(JSON.stringify(masked, null, 2));
      store.close();
      return;
    }

    if (cmd === 'rotate-tokens') {
      const notifyAside = !hasFlag(rest, 'no-notify');
      const { rotated, notified } = await router.rotateAllChannelTokensAndNotify(
        'cli',
        notifyAside,
      );
      console.log(
        JSON.stringify(
          {
            ok: true,
            rotatedCount: rotated.length,
            notified,
            bindings: rotated.map((b) => ({
              id: b.id,
              name: b.name,
              status: b.status,
              channelTokenPrefix: `${b.channelToken.slice(0, 10)}...`,
            })),
          },
          null,
          2,
        ),
      );
      store.close();
      return;
    }

    if (cmd === 'pause' || cmd === 'resume' || cmd === 'revoke') {
      const ref = rest[0];
      if (!ref) {
        console.error(`Usage: bridge ${cmd} <binding-id-or-name>`);
        process.exitCode = 2;
        store.close();
        return;
      }
      const b = store.getBindingByIdOrName(ref);
      if (!b) {
        console.error(`Binding "${ref}" not found.`);
        process.exitCode = 1;
        store.close();
        return;
      }
      const status =
        cmd === 'pause' ? 'paused' : cmd === 'resume' ? 'active' : 'revoked';
      const updated = router.updateBinding(b.id, { status }, 'cli');
      console.log(JSON.stringify(updated, null, 2));
      store.close();
      return;
    }

    if (cmd === 'send') {
      const ref = rest[0];
      const to = (getFlag(rest, 'to') ?? 'both') as 'aside' | 'antigravity' | 'both';
      const msgParts = rest.filter(
        (token, i) =>
          i > 0 &&
          token !== '--to' &&
          rest[i - 1] !== '--to' &&
          !token.startsWith('--to='),
      );
      const body = msgParts.join(' ').trim();
      if (!ref || !body) {
        console.error('Usage: bridge send <binding> --to <aside|antigravity|both> "<message>"');
        process.exitCode = 2;
        store.close();
        return;
      }
      const res = await router.sendFromOperator({
        bindingRef: ref,
        sender: 'operator',
        recipient: to,
        body,
      });
      console.log(JSON.stringify(res, null, 2));
      store.close();
      return;
    }

    if (cmd === 'handoff') {
      const sub = rest[0] ?? 'list';
      const subArgs = rest.slice(1);
      if (sub === 'list') {
        console.log(JSON.stringify(store.listHandoffs({ limit: 50 }), null, 2));
      } else if (sub === 'create') {
        const category = (getFlag(subArgs, 'category') ?? 'custom') as HandoffCategory;
        const title = getFlag(subArgs, 'title') ?? `Verification (${category})`;
        const bindingRef = getFlag(subArgs, 'binding');
        const binding = bindingRef ? store.getBindingByIdOrName(bindingRef) : null;
        const h = router.createVerificationHandoff({
          bindingId: binding?.id ?? null,
          requester: 'operator',
          requesterSessionId: 'cli',
          category,
          title,
          challengeCode: getFlag(subArgs, 'code') ?? null,
          accountHint: getFlag(subArgs, 'account') ?? null,
          instructions: getFlag(subArgs, 'instructions'),
        });
        console.log(JSON.stringify(h, null, 2));
      } else if (sub === 'resolve') {
        const id = subArgs[0];
        if (!id) {
          console.error('Usage: bridge handoff resolve <handoff-id> [--status completed|approved|rejected] [--note "..."]');
          process.exitCode = 2;
          store.close();
          return;
        }
        const status = (getFlag(subArgs, 'status') ?? 'completed') as
          | 'completed'
          | 'approved'
          | 'rejected';
        const res = await router.resolveVerificationHandoff(id, {
          status,
          responseNote: getFlag(subArgs, 'note') ?? null,
          resolvedBy: 'cli',
        });
        console.log(JSON.stringify(res, null, 2));
      }
      store.close();
      return;
    }

    if (cmd === 'pair-mobile') {
      const label = getFlag(rest, 'label') ?? 'My Phone';
      const baseUrl =
        getFlag(rest, 'url')?.replace(/\/+$/, '') ??
        listReachableNetworkAddresses(config.port).find(
          (u) => !u.includes('127.0.0.1'),
        ) ??
        `http://127.0.0.1:${config.port}`;
      const pair = store.createMobilePairCode(label, 10);
      const pairUrl = `${baseUrl}/?pairCode=${encodeURIComponent(pair.code)}`;
      const asciiQr = await QRCode.toString(pairUrl, {
        type: 'terminal',
        small: true,
      });
      console.log('\nScan this QR code from your phone (or open the URL below):');
      console.log(asciiQr);
      console.log(`Pair URL  : ${pairUrl}`);
      console.log(`Pair Code : ${pair.code} (expires ${pair.expiresAt})`);
      console.log('Note: Make sure the bridge daemon is running with `pnpm up:lan` or `bridge serve --lan` (or via Tailscale).');
      store.close();
      return;
    }

    console.error(`Unknown command: ${cmd}`);
    printHelp();
    process.exitCode = 2;
    store.close();
  } catch (err) {
    console.error(err);
    store.close();
    process.exitCode = 1;
  }
}

void main();
