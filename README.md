# Bridge — Universal Agent Browser

> Local-first Universal Agent Browser platform: Rust Core daemon (`:4890`), Chrome/Edge/Brave MV3 Companion Extension, Tauri 2 + CEF desktop shell track (`apps/shell/`), and the session-scoped Antigravity ⇄ Aside Relay & Mobile Verification Control Center (`:4789`).
>
> See [`docs/MASTER_PROMPT.md`](docs/MASTER_PROMPT.md) (frozen v1.0) and [`docs/adr/0001-tauri-cef-window-ownership.md`](docs/adr/0001-tauri-cef-window-ownership.md) for architecture, security model, and sprint acceptance criteria.

---

## Repository Structure

```text
bridge/
  daemon/                # Rust Core workspace (:4890): MCP hub, Policy/Provenance/Leases, OS agent, Native Host, `connect`
  extension/             # Chrome/Edge/Brave MV3 companion extension: Side Panel, Aside-style Settings, chrome.debugger driver
  apps/shell/ui/         # Reusable desktop shell UI (ported for Tauri 2 + CEF Chrome-style windows)
  src/ & web/            # TypeScript Antigravity ⇄ Aside relay daemon + Bridge Control Center & Mobile PWA (:4789)
  integrations/          # Antigravity hooks, skills & sidecar config
  tests/redteam/         # Red-team security regression suite (R1–R10) and S2 real-site fixtures
  docs/                  # Frozen MASTER_PROMPT.md v1.0, ARCHITECTURE.md, and ADRs (`docs/adr/`)
  scripts/               # Windows Native Messaging installer (`install-native-host.ps1`)
  archive/chromium-fork/ # Archived Brave-style Chromium fork skeleton (superseded by Tauri 2 + CEF)
```

---

## Security Baseline (S0 + S1)

- **Localhost lockdown (`:4789` & `:4890`):** binds to `127.0.0.1` by default, zero wildcard CORS, strict `Host` (anti-DNS rebinding) & `Origin` allowlists, `Sec-Fetch-Site: cross-site` CSRF rejection, mandatory Bearer authentication on every `/api/*`, `/ws`, `/ws/extension`, and `/mcp` route, and masked tokens on all list/dashboard endpoints (explicit admin `reveal-token` + `rotate-tokens`).
- **R1 Hidden-Text Stripping & Untrusted Fencing:** `browser_snapshot` strips all 7 hidden-text injection vectors (HTML comments, `display:none`/`visibility:hidden`, `aria-hidden`, off-screen rects, tiny fonts `< 4px`, same-color fg/bg, zero-size overflow) and wraps web/eval/relay/external MCP outputs in `[UNTRUSTED_*_DATA]` fencing (plus R2 URL query/fragment warnings).
- **R3 URL Provenance Gate:** `browser_navigate` and `browser_open_tab` only permit URLs/origins originating from operator input, explicit session allowlists, open tabs, or real `<a href>` links (`PROVENANCE_DENIED` blocks invented plain-text URLs).
- **R4 Extension & Approval UI Hardening:** no `externally_connectable`, strict `sender.id === chrome.runtime.id`, `ev.isTrusted` enforcement on privileged buttons, zero URL privilege flags.
- **R10 Sanitized Control Center Markdown:** local `markdown-it` (`html: false`) + `DOMPurify` (zero CDN), strict `http/https/mailto` links, summary-first message cards (`<= 140` chars), and pinned Thread Digests.
- **Concurrency & Human Control:** exclusive Tab Leases (`TAB_LEASE_CONFLICT`), Take Over / Hand Back, colored agent tab groups, typed `ask_human` / `wait_for_human` (approve, 2FA, PASS, KakaoPay, Toss, CAPTCHA, takeover), and Global Kill Switch (`Alt+Shift+K`).

---

## Part 1 — Bridge Core Rust Daemon & MV3 Companion (`:4890`)

### 1. Start Bridge Core (`:4890`)

```bash
pnpm daemon:dev
# or:
cd daemon && cargo run -p uab-daemon -- --port 4890
```

- **Control Center UI**: `http://127.0.0.1:4890` (operator token auto-generated at `~/.uab/admin.token`, `0600`)
- **Universal MCP (Streamable HTTP)**: `http://127.0.0.1:4890/mcp` (requires `X-UAB-Session-Token`)
- **Extension WebSocket Bridge**: `ws://127.0.0.1:4890/ws/extension` (requires operator token or Native Messaging)
- **One-click MCP client connect**: `cargo run --manifest-path daemon/Cargo.toml -p uab-daemon -- connect <antigravity|claude-code|codex|gemini-cli|cursor|aside>`
- **Chrome Native Messaging Host**: `uab-daemon --native-host --port 4890`

### 2. Load the MV3 Companion Extension in Chrome

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. For Chrome Native Messaging (`dev.uab.host`) on Windows PowerShell:
   ```powershell
   .\scripts\install-native-host.ps1 -ExtensionId <your-extension-id>
   ```
   Or paste your operator token from `~/.uab/admin.token` in Extension Settings and pass `--extension-id <id>` when starting the daemon.

---

## Part 2 — Antigravity ⇄ Aside Session Relay & Mobile Verification (`:4789`)

### 1. Install & Auto-Configure Antigravity

```bash
pnpm install
pnpm setup
```

`pnpm setup` builds the TypeScript relay, merges the `agaside-bridge` stdio proxy MCP (authenticating via local `0600` `admin.token` with zero secrets stored in `mcp_config.json`), installs identity-guard hooks + skill, and prints the Aside connector command.

### 2. Start the Relay

```bash
pnpm start              # Strict localhost 127.0.0.1:4789 (recommended)
# Optional LAN/mobile exposure (still requires Bearer/mobile-paired auth):
pnpm start:lan          # HTTP on 0.0.0.0:4789
pnpm start:https        # Self-signed HTTPS on 0.0.0.0:4789
# Recommended trusted HTTPS for mobile PWA:
tailscale serve --bg 4789
```

Rotate all active channel tokens at any time:

```bash
node dist/cli.js rotate-tokens
```

Open **`http://127.0.0.1:4789`** in Chrome/Edge to monitor channels in Summary-first mode, inspect pinned Thread Digests, bind sessions, and pair your phone via QR code for Mobile Verification handoffs.

---

## Testing & Verification

```bash
pnpm typecheck && pnpm build && pnpm test   # Node/TypeScript relay + S0/S0.5/R1/R5/R10 tests
pnpm daemon:test && pnpm daemon:build       # Rust Core workspace + R1/R2/R3/R4/R5 tests
```

## License

MIT / BSD-3 compatible only.
