# Universal Agent Browser: Architecture and Build Plan

Working codename: **UAB** (final name still open; `darii` shortlisted and postponed).
Status: draft v0.1, 2026-12-18. Owner: Abe.

## 1. Goal

A Chrome-compatible desktop browser ("Chrome in a different shell") that is also a universal agent:

- **Browser agent**: reads and acts on tabs in the user's real, signed-in browser.
- **MCP hub**: hosts and connects to any MCP server (stdio or Streamable HTTP), scoped per session.
- **Bridge agent**: pairs coding agents (Antigravity, Claude Code, Codex, Gemini CLI) with browser sessions, deny-by-default.
- **OS agent**: scoped files, shell, WSL and desktop control on Windows, with Guard / Ask / Auto policies and a global kill hotkey.
- **MCP-first**: v1 has no built-in LLM. External MCP clients are the brain. A built-in agent loop (BYO key, or MCP sampling) comes later.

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
- **Clean disconnect on quit**: shuts down and rotates tokens for active sessions on daemon exit (unless `--keep-sessions` is passed).

## 4. Repo layout (Brave-style, unified under `bridge/`)

Everything lives under the single **`bridge`** repository (which can be checked out inside Chromium at `chromium/src/bridge/`):

```text
bridge/                      # unified product repo (git)
  BUILD.gn                   # GN targets for browser code & component extension
  app/                       # branding: icons, strings, product name
  browser/                   # new C++ browser code (private APIs, UI hooks)
  chromium_src/              # compile-time overrides of upstream Chromium files
  patches/                   # minimal quilt-style patches, explicit series file
    series
  components/                # shared C++ components
  extension/                 # MV3 agent extension (runs in stock Chrome & bundled)
  daemon/                    # Rust workspace (uab-core, uab-browser, uab-os, uab-mcp, uab-daemon)
  build/                     # scripts: Windows M0 setup, args.dev.gn, apply-patches, native host
  installer/                 # Windows installer + updater config
  docs/                      # architecture and runbooks
  src/ & web/                # Node/TS Antigravity ⇄ Aside session bridge + Mobile Verification PWA
```

### Patch hygiene

- Avoid modifying Chromium source directly; prefer `chromium_src/` compile-time overrides over patches.
- One concern per patch, named by intent, explicit `patches/series` order.
- Every patch has a one-line intent note and at least one test so rebases verify behavior, not only patch application.
- **Licensing**: BSD-3 / MIT compatible only. Do not copy GPL-3.0 code (such as Helium-original patches).

## 5. Build environment (verified 2026-12-18)

- **CPU**: AMD Ryzen 9 8945HS, 16 threads. **RAM**: 31 GB.
- **Disk**: `C:\` has **506 GB free** (1.9 TB total) — well above the 100+ GB NTFS requirement for `C:\src\chromium`. WSL2 `/` has **800 GB free**.
- **Installed**: Windows SDK `10.0.26100`, Git `2.53`, Rust `1.94.0` (WSL2), Node `24.21.0` (WSL2).
- **Still needed on Windows for M0**: Visual Studio (Community) with "Desktop development with C++" + MFC/ATL components, Debugging Tools for Windows, and `depot_tools` with `DEPOT_TOOLS_WIN_TOOLCHAIN=0`.

Fast dev build args live in [`build/args.dev.gn`](../build/args.dev.gn):

```gn
is_debug = false
is_component_build = true
symbol_level = 0
blink_symbol_level = 0
enable_nacl = false
```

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

- **Rebase cadence**: Chromium ships a major release roughly every 4 weeks. Keep patch count minimal.
- **Build compute**: Official release builds (`is_official_build = true`, `is_component_build = false`) are heavy; plan a cloud build machine before public distribution.
- **Google services**: Chrome Sync and some Google browser APIs are unavailable to third-party builds; Google OAuth sign-in on websites works normally.
- **DRM**: Widevine requires a Google license agreement; optional for v1.
- **Security**: Daemon binds localhost-only (`127.0.0.1`), enforces session tokens, defaults to `Guard` mode, audits every tool call, and revokes/rotates active sessions on shutdown.
