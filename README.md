# Bridge — Universal Agent Browser

> Single monorepo for the **Universal Agent Browser** (Rust MCP/OS/Browser daemon + MV3 Chrome Extension + Chromium fork layout) and the **Antigravity ⇄ Aside Session Bridge & Mobile Verification PWA**.
> See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full architecture and M0–M6 roadmap.

---

## Repository Structure

```text
bridge/
  apps/browser/   # Full Desktop Browser (Electron Chromium WebContentsView + Antigravity/Aside UI + Aside-style Settings)
  scripts/        # Native Windows launcher (launch-browser.ps1)
  daemon/         # Rust workspace: Universal MCP Hub, browser driver, WSL/Windows OS agent, Native Messaging host (:4890)
  extension/      # MV3 Chrome Agent Extension: Side Panel + Aside-style Settings + chrome.debugger AXTree/DOM driver
  build/          # Windows Chromium M0 setup, args.dev.gn, patch runner, Chrome Native Messaging installer
  BUILD.gn        # Chromium GN targets (Brave-style layout)
  app/            # M1 browser branding placeholder
  browser/        # M5 private C++ browser APIs placeholder
  chromium_src/   # Compile-time upstream Chromium overrides (preferred over patches)
  components/     # Shared C++ components
  patches/series  # Explicit quilt-style Chromium patch series (empty in M0)
  installer/      # M6 Windows installer & updater config
  docs/           # Architecture & build plan (ARCHITECTURE.md)
  src/ & web/     # Node/TypeScript Antigravity ⇄ Aside relay daemon + Mobile Companion PWA (:4789)
  integrations/   # Antigravity hooks, skills & sidecar config
```

---

## Part 1 — Full Universal Agent Browser (Desktop App + Stock Chrome)

### Option A — Launch the Standalone Bridge Desktop Browser (Antigravity + Aside UI & Settings)

On **Windows** (from WSL2 or PowerShell — syncs to `%LOCALAPPDATA%\BridgeBrowser`, installs native Windows Electron on first launch, and auto-starts the Rust daemon on `:4890`):

```bash
pnpm browser:win
```

On **Linux / WSLg**:

```bash
pnpm browser:install
pnpm daemon:dev     # terminal 1
pnpm browser:dev    # terminal 2
```

Built-in shortcuts: `Ctrl+T` new tab · `Ctrl+W` close tab · `Ctrl+L` omnibox · `Ctrl+,` Aside-style Settings & Custom Connectors · `Ctrl+\` left rail · `Ctrl+.` right Agent Panel · `Alt+Shift+K` Global Kill Switch.

### Option B — Start Rust Daemon & Use MV3 Extension in Stock Chrome

### 1. Start the Rust Daemon (`:4890`)

```bash
pnpm daemon:dev
# or directly:
cd daemon && cargo run -p uab-daemon -- --port 4890
```

- **Control Center UI**: `http://127.0.0.1:4890`
- **Universal MCP (Streamable HTTP)**: `http://127.0.0.1:4890/mcp`
- **Extension WebSocket Bridge**: `ws://127.0.0.1:4890/ws/extension`
- **MCP Stdio mode**: `uab-daemon --mcp-stdio` (set `UAB_SESSION_TOKEN`)
- **Chrome Native Messaging Host**: `uab-daemon --native-host --port 4890`

### 2. Load the MV3 Agent Extension in Chrome

1. Open `chrome://extensions` in Chrome and enable **Developer mode**.
2. Click **Load unpacked** and select this repo's `extension/` directory (on Windows via WSL: `\\wsl.localhost\Ubuntu-24.04\home\<user>\projects\main\bridge\extension`).
3. Click the **UAB Agent** icon to open the Side Panel (status dot turns green **WS**).
   - For Chrome Native Messaging (`dev.uab.host`), run in Windows PowerShell:
     ```powershell
     .\build\install-native-host.ps1 -ExtensionId <your-extension-id>
     ```

### 3. Pair Any MCP Client (Antigravity, Claude Code, Codex, Gemini CLI)

Create or select a session in the Side Panel (defaults to read-only **Guard** mode; switch to **Ask** for per-write approvals or **Auto** within allowlists), copy its token, and connect to `http://127.0.0.1:4890/mcp` with header:

```text
X-UAB-Session-Token: uab_ses_...
```

- **22 built-in MCP tools**: `browser_*` (tabs, navigate, AXTree + DOM ref snapshot, click, type, scroll, eval, screenshot), `os_*` (scoped FS, WSL2/PowerShell shell, Windows desktop window list/focus & desktop screenshot), `bridge_*` (paired session relay & approvals).
- **External MCP Hub**: connect any Stdio or Streamable HTTP/SSE MCP server and scope access per session.
- **Global Kill Switch** (`Alt+Shift+K` or header button): pauses every active session and detaches all `chrome.debugger` targets immediately.

### 4. Windows Chromium M0 Setup (Optional)

Run from Windows PowerShell (not WSL):

```powershell
.\build\setup-windows-m0.ps1
# Once Visual Studio C++ (with MFC/ATL) + depot_tools are installed:
.\build\setup-windows-m0.ps1 -Fetch
```

---

## Part 2 — Antigravity ⇄ Aside Session Bridge & Mobile Verification (`:4789`)

Session-scoped, deny-by-default bidirectional relay connecting **Antigravity (WSL2/Linux)**, **Aside (Windows/macOS)**, and a **Mobile Companion PWA** (GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook, Instagram).

### 1. Install & Auto-Configure Antigravity

```bash
pnpm install
pnpm setup
```

`pnpm setup` builds the TypeScript bridge, safely merges `agaside-bridge` MCP + identity-guard hooks + skill into `~/.gemini/config/`, verifies Aside CLI & Antigravity `agentapi`, and prints the 1-line Aside connector command.

### 2. Start the Relay Bridge

```bash
pnpm start:lan          # HTTP on 0.0.0.0:4789
# or local HTTPS:
pnpm start:https        # Self-signed HTTPS on 0.0.0.0:4789
# or trusted Tailscale HTTPS:
tailscale serve --bg 4789
```

Open **`http://localhost:4789`** in Chrome/Edge to pair specific `Antigravity conversation ⇄ Aside session` channels, monitor live cross-communication, and pair your phone via QR code for 2FA verification handoffs.

---

## Testing & Verification

```bash
pnpm typecheck && pnpm build && pnpm test   # Node/TypeScript bridge tests
pnpm daemon:test && pnpm daemon:build       # Rust daemon workspace tests & build
```

## License

MIT / BSD-3 compatible only (do not import GPL-3.0 Chromium patches).
