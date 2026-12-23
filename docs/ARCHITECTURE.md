# Bridge (Universal Agent Browser): Architecture and Build Plan

Product name: **Bridge** (internal crate/host prefix `uab`).
Status: Active v0.2, 2026-12-22 (per [`ADR-0002`](adr/0002-full-chromium-fork.md)). Owner: Abe.

## 1. Goal

A single local universal agent desktop app — a Chrome-compatible browser ("Chrome in a different shell") combining five parts:

- **IDE**: a local VS Code-compatible workspace tab (open folder, edit, save, terminal) managed by Core on a privileged `127.0.0.1` origin with Open VSX extensions, blocked from web pages and browser-agent control (proposed in draft [`ADR-0003`](adr/0003-embedded-ide.md)).
- **Browser**: a thin full Chromium fork (per [`ADR-0002`](adr/0002-full-chromium-fork.md)) with full Chrome Web Store extension support, real Google sign-in, and Bridge's own UI/side panel.
- **Browser agent**: reads and acts on tabs in the user's real, signed-in browser under explicit approvals, DOM-integrity binding, and isolated-world snapshots.
- **OS agent**: scoped files (`os_fs_*`), shell (`os_shell_run`), WSL, and desktop control on Windows, with `Guard` / `Ask` / `Auto` policies and a global kill hotkey.
- **Relay & MCP hub**: pairs coding agents (Antigravity, Aside, Claude Code, Codex, Gemini CLI) with browser sessions and external stdio/HTTP MCP servers, deny-by-default.

## 2. Why a Chromium fork (and not Tauri/WebView2 or CEF)

| Requirement | Chromium fork | Tauri + WebView2 | CEF |
|---|---|---|---|
| Chrome Web Store extensions | Yes | No (extensions are off in WebView2 and not configurable) | Limited |
| Google sign-in on websites | Yes | No (Google blocks OAuth in embedded webviews, incl. WebView2) | At risk (embedded framework) |
| Full CDP / private APIs | Yes, plus our own C++ APIs | CDP via CallDevToolsProtocolMethod | CDP yes |
| Own browser UI (tab strip, side panel, omnibox) | Yes | Yes (web UI) | Yes |
| Cost | High build + maintenance | Low | Medium, large bundle anyway |

Runtime weight is about the same in all three (each tab is Chromium). The fork's cost is build and maintenance, not RAM.

Reference: Aside itself is built this way (inspected on this PC):
- `Aside.exe` + `Aside.dll` (326 MB): rebranded Chromium 159 build (`branch-heads/8154`), Chrome-compatible user agent.
- `AsideAgentManager/`: bundled MV3 extension (`sidePanel`, `debugger`, `scripting`, `nativeMessaging`, ...) plus custom private APIs added by C++ patches (`capture-tab-without-userinteraction`, `private.omnibox`, `pref-get-set`, `webcontents.isolated`, `launch-extension`).
- `AsideDaemon/win-x64/aside-daemon.exe`: native daemon with computer-use, sandbox, and native components.

**Design rule**: keep the fork thin. Branding, bundling, and a handful of private APIs live in C++. Everything else lives in the extension and the daemon, which also run in stock Chrome.

## 3. Architecture

```text
┌────────────────────────────────────────────────────────────────────┐
│ UAB Browser (Chromium fork, C++)                                   │
│  • Branding, installer, updater                                    │
│  • Bundled component extension (auto-installed, can't be removed)  │
│  • Private extension APIs: uab.private.* (tab capture, isolated    │
│    agent tabs, omnibox, prefs, native UI hooks)                    │
├────────────────────────────────────────────────────────────────────┤
│ Agent Extension (MV3)                                              │
│  • Side panel UI: sessions, live action log, approvals, MCP hub    │
│  • Browser agent: CDP via chrome.debugger, AX snapshots, actions   │
│  • Talks to the daemon over Native Messaging (or localhost WS dev) │
├────────────────────────────────────────────────────────────────────┤
│ UAB Daemon (Rust, single binary)                                   │
│  • MCP server: browser_*, os_*, bridge_* tools (HTTP & stdio)      │
│  • MCP client hub: connects any stdio/HTTP MCP server              │
│  • Session pairing + policy engine (deny-by-default, audit log)    │
│  • OS agent: files, shell, WSL, desktop windows, screenshots       │
│  • Bridge core (peer session relay + human approvals)              │
├────────────────────────────────────────────────────────────────────┤
│ Clients: Antigravity, Claude Code, Codex, Gemini CLI, Mobile PWA   │
└────────────────────────────────────────────────────────────────────┘
```

### 3.1 Data flow (example)

1. Antigravity calls MCP tool `browser_snapshot` on `uab-daemon` (`http://127.0.0.1:4890/mcp`).
2. Daemon verifies the session token, checks policy (`allow_browser`, `allowed_tabs`, `allowed_sites`, `Guard`/`Ask`/`Auto`, `KillSwitch`), then forwards the JSON-RPC command to the MV3 extension (over Native Messaging or localhost WS bridge).
3. Extension attaches `chrome.debugger` (`1.3`), runs `Accessibility.getFullAXTree` + interactive DOM ref tagging (`e0`, `e1`, ...), and returns a compact snapshot.
4. Daemon records the call in SQLite audit log, broadcasts a live event to the Side Panel & Control Center, and returns the MCP tool result.

### 3.2 Policies

- **Explicit pairing**: sessions are paired explicitly; unpaired callers get nothing.
- **Per-session allowlists**: tabs & sites (browser), folders (OS), external MCP connectors (hub), peer sessions (bridge).
- **Modes**:
  - `Guard`: read-only inspection only (default).
  - `Ask`: mutating actions enqueue an approval item in the Side Panel / Control Center.
  - `Auto`: scoped mutations execute automatically within the session's allowlists.
- **Global kill switch & hotkey**: pauses every active session, trips the kill switch, and immediately detaches all `chrome.debugger` targets.
- **Cross-origin copied-text guard (safety net)**: Bridge fingerprints observed snapshot text & titles per origin in memory (including percent-decoding, Unicode NFKC normalization, invisible-char stripping, and a short rolling buffer across split searches) and prompts before sending copied runs to another origin, with an optional human-only per-session allowance per source site (never covering secrets, keys, or emails). This guard is a **defense-in-depth safety net**, not an impenetrable guarantee against deliberate rewording or custom encoding.
- **Clean disconnect on quit**: shuts down and rotates tokens for active sessions on daemon exit (unless `--keep-sessions` is passed).

## 4. Repo layout (Brave-style, unified under `bridge/`)

Everything lives under the single **`bridge`** repository. All Chromium fork sources live under `chromium/` (mounted/synced into a Windows/macOS Chromium checkout at `chromium/src/bridge/`):

```text
bridge/                      # unified product repo (git)
  chromium/                  # thin Chromium fork tree (synced to chromium/src/bridge/)
    VERSION.json             # pinned Chromium stable/Extended Stable tag (M159)
    BUILD.gn                 # GN targets for branding, component extension & private APIs
    app/                     # BRANDING file, icons, strings, separate User Data dir
    browser/                 # C++ browser code & chrome.bridgePrivate.* IDL (M4)
    chromium_src/            # compile-time overrides of upstream Chromium files
    patches/                 # minimal quilt-style patches + explicit patches/series
    components/              # shared C++ constants & Mojo interfaces
    build/                   # preflight.ps1, bootstrap.ps1, build.ps1, apply-patches.mjs, args.*.gn
    installer/               # Windows/macOS installer & auto-updater config
  extension/                 # MV3 agent extension (runs in stock Chrome & bundled in Bridge)
  daemon/                    # 6-crate Rust Core workspace (:4890)
  apps/shell/                # shared internal UI & Tauri 2 Mobile (iOS/Android) target
  docs/                      # architecture, ADRs (ADR-0001, ADR-0002) and security ledger
  src/ & web/                # Node/TS Antigravity ⇄ Aside session relay + Mobile Verification PWA (:4789)
```

### Patch hygiene

- Avoid modifying Chromium source directly; prefer `chromium/chromium_src/` compile-time overrides over patches.
- One concern per patch, named by intent, explicit `chromium/patches/series` order.
- Every patch must carry a `Bridge-Intent:` header and at least one automated verification test.
- **Licensing**: BSD-3 / MIT compatible only. Never copy GPL-2.0/GPL-3.0/AGPL patches (validated in CI via `pnpm chromium:validate`).

## 5. Build environment (verified 2026-12-22)

- **CPU**: AMD Ryzen 9 8945HS, 16 threads. **RAM**: 31 GB.
- **Disk**: `C:\` has **465 GB free** — well above the 120 GB NTFS requirement for `C:\src\chromium`.
- **Installed on Windows**: Visual Studio 2022 BuildTools (`17.14.27`) with `VCTools`, `VC.Tools.x86.x64`, Windows 11 SDK `10.0.26100.0`, Git `2.53`, Node.js, pnpm, CMake, and `LongPathsEnabled = 1`.
- **Needed for M0**: VS 2022 `VC.ATLMFC` component, Debugging Tools for Windows (x64) in SDK `10.0.26100.0`, and `depot_tools` with `DEPOT_TOOLS_WIN_TOOLCHAIN=0`. Run `chromium/build/preflight.ps1` for exact one-line install commands.

Fast dev build args live in [`chromium/build/args.dev.gn`](../chromium/build/args.dev.gn).

## 6. Milestones

| # | Milestone | Done when |
|---|---|---|
| M0 | Toolchain + vanilla build | Unmodified Chromium stable builds and runs from `out/Dev` |
| M1 | Rebrand + bundle | "UAB" name/icons/user-data dir; agent extension auto-installed as component extension; separate profile from Chrome |
| M2 | Daemon + MCP (stock Chrome first) | Rust daemon exposes `browser_*` over MCP; MV3 extension drives tabs via `chrome.debugger`; Antigravity pairs and reads a page |
| M3 | MCP hub + bridge | Daemon connects stdio + HTTP external MCP servers with per-session allowlists; pairing, relay, approvals work through daemon |
| M4 | OS agent | Scoped files/shell/WSL, desktop windows, screenshots; Guard/Ask/Auto; kill hotkey |
| M5 | Private APIs | First `uab.private.*` APIs (silent tab capture, isolated agent tabs, omnibox) via `chromium_src` overrides |
| M6 | Ship | Installer, auto-updater, code signing, crash reporting; first rebase drill |

## 7. Ongoing costs & risks

- **Rebase cadence**: Regular Chrome Stable shifted to a 2-week cycle in Sept 2026; Bridge tracks **Extended Stable** (8-week cadence with security backports, starting with M160 after M159 M0/M1) and keeps the patch count minimal.
- **Build compute**: Official release builds (`is_official_build = true`, `is_component_build = false`) are heavy; plan a cloud build machine before public distribution.
- **Google services**: Chrome Sync and some Google browser APIs are unavailable to third-party builds; Google OAuth sign-in on websites works normally.
- **DRM**: Widevine requires a Google license agreement; optional for v1.
- **Security**: Daemon binds localhost-only (`127.0.0.1`), enforces session tokens, defaults to `Guard` mode, audits every tool call, and revokes/rotates active sessions on shutdown.
