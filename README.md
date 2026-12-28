# Bridge — Universal Agent Browser

> Local-first Universal Agent Browser platform: Thin Chromium desktop fork (`chromium/`), 5-crate Rust Core daemon (`:4890`), internal headless MV3 browser runtime (`extension/`), Mobile PWA approvals (`daemon/ui/mobile.html`), and the session-scoped Antigravity ⇄ Aside Relay (`:4789`).
>
> Architecture & Specs: [`docs/adr/0002-full-chromium-fork.md`](docs/adr/0002-full-chromium-fork.md) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/MASTER_PROMPT.md`](docs/MASTER_PROMPT.md) · [`docs/security-ledger.md`](docs/security-ledger.md)

---

## Repository Structure

```text
bridge/
  daemon/                # 5-crate Rust Core workspace (:4890):
                         #   uab-core        — SQLite store, PolicyEngine, WHATWG URL provenance, Blind Vault,
                         #                     Blind Critic & Action Classes, Site Terms, DeviceMesh (B1–B5)
                         #   uab-browser     — Headless MV3 runtime WS/Native bridge (+ --dev-insecure-cdp gated fallback)
                         #   uab-os          — Scoped FS (hard denylist), Class-X Shell (subreaper kill), OS Windows
                         #   uab-mcp         — Universal MCP hub, R9 SHA-256 tool pinning, Tasks/StepLog/Replay
                         #   uab-daemon      — HTTP/WS/MCP/Relay-proxy server, Native Host, Control Center & Mobile PWA (`daemon/ui/`)
  extension/             # Headless internal MV3 runtime bundled in Chromium fork: `background.js`, `snapshot-dom.js`, R11/R13 Fetch/Target gates
  chromium/              # Thin Brave-style Chromium fork (M159/Extended Stable): branding, GN targets,
                         #   bridgePrivate C++ IDL, chromium_src overrides, patches/series, Windows build scripts
  src/ & web/            # TypeScript Antigravity ⇄ Aside relay daemon + Control Center & Mobile PWA (:4789)
  integrations/          # Antigravity hooks, skills & sidecar config
  tests/redteam/         # Red-team security regression suite (R1–R16, A1 DOM runner, A3 adversarial agent)
  docs/                  # Frozen specs, ADRs (ADR-0001, ADR-0002), UX references, and live security ledger
  scripts/               # Windows Native Messaging installer & legacy toolchain helper
```

---

## Security Architecture (R1–R16)

- **Localhost Lockdown (`:4789` & `:4890`)**: Binds strictly to `127.0.0.1`, zero wildcard CORS, `Host` allowlist (anti-DNS rebinding), `Origin` + `Sec-Fetch-Site: cross-site` CSRF rejection, `HttpOnly; SameSite=Strict` cookie login (loopback-only, rejecting reverse-proxy / Tailscale Serve headers), headers-only tokens, single-use 30s session-bound WS tickets, and masked tokens on list endpoints.
- **WHATWG URL Provenance & Egress Gate (H1, H2, N1, R2, R3/R3b, R11, R13)**: Single `url`-crate parser rejects control chars, backslashes in authority, userinfo `@`, and non-http(s) schemes; browser navigates with the re-serialized URL only. Visited untrusted pages seed ONLY exact observed `<a href>` links (fragments preserved). Child popup sessions (`about:blank` included) arm `Fetch.enable` + `Target.setAutoAttach` before resuming.
- **Pre-Keystroke Class-E Typing Guard (R14, R14-2, C2)**: Fires BEFORE the first character reaches any non-task origin for vault secrets, cross-origin snippets, email/phone/token shapes, or 3+ distinct form fields ("giveaway form" threshold) — regardless of field label (`"Search"` cannot bypass).
- **Blind Vault & No Arbitrary JS (R7, V1, H3/R15)**: ChaCha20-Poly1305 encrypted vault with atomic in-frame `location.origin` + `ownerDocument` verification (`vault_fill`). `browser_eval_js` is omitted from `tools/list` and returns `TOOL_DISABLED` unless `--dev-eval-js` is explicitly passed; every tool output is globally vault-redacted.
- **Wired Action Classes & Blind Critic (C0–C2, R8/R8b/R8c)**: Core classifies actions using its own cached snapshot labels (never model-supplied labels), runs the shapes-only Blind Critic on state-changing/egress actions, and extracts live observed checkout totals/recipients directly from the DOM before Act. Unreadable canvas/image prices NEVER fall back to model-claimed amounts.
- **OS Containment & `< 1s` Process-Tree Kill Switch (S1, S2, K1, R16)**:
  - `os_shell_run` is **always Class X** (requires exact per-command human approval in every mode, including Auto) and spawns in an isolated process group (`kill -s KILL -- -<pgid>` / `taskkill /T /F`) so Kill Switch (`Alt+Shift+K`) terminates all grandchildren in `< 1s`.
  - `os_fs_*` enforces an unconditional canonicalized hard denylist (Bridge data dir, Chrome/Edge/CEF profiles, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.claude*`, `~/.codex`, `~/.cursor`, `~/.gemini`, OS keyrings) even if `allowed_paths` contains `*`, and the API/UI reject `*`.
  - `os_win_focus` blocks targeting Bridge/Approval/UAB/Aside windows and enforces a 5s desktop-approval cooldown (R16).
- **Cryptographic Mobile Approvals & Device Mesh (B1–B5)**: Ed25519 local NodeID, 128-bit B1 pairing codes (5-attempt permanent burn + desktop operator confirmation, never granting `admin`), canonical card SHA-256 hashing, WebCrypto ECDSA P-256 / Ed25519 signature verification with single-use nonces and empty wake push payloads.
- **R1 Hidden-Text Stripping & R9 Tool Pinning**: Shared `extension/snapshot-dom.js` rev 3 strips all 7 hidden-text injection vectors and hostile attribute URLs; external MCP tools are SHA-256 pinned on discovery and blocked on mutation (`TOOL_RUGPULL_DETECTED`).
- **Opt-In Redacted Replay (RP1)**: Replay recording defaults to `false`, never records H-class sites (Google auth, banks, PASS, KakaoPay, Toss), redacts secrets before disk, and prunes frames older than 7 days on startup.

---

## Quick Start — Single Command (`pnpm up`)

```bash
pnpm install && pnpm build && pnpm daemon:build
pnpm up           # Starts (or reuses) Relay (:4789) + Bridge Core (:4890) together
# or for LAN / phone access:
pnpm up:lan
```

- **Unified Control Center (Web + Desktop):** `http://127.0.0.1:4890` (one sign-in covers Chat, Browser, IDE, full Relay workspace [Monitor · Bindings with drag-to-reorder & hide/unhide · 6 Mobile Verification presets], Tasks, MCP, Sessions & Vault, Approvals, and Settings with Dark/Light/System themes)
- **Native Windows Core & Launcher:** `daemon/target/x86_64-pc-windows-msvc/release/uab-daemon.exe` (with Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` containment) + `.\chromium\build\launch-bridge.ps1`
- **Built-in Relay Supervision & Live WS Bridge:** `uab-daemon --spawn-relay` supervises Relay natively and forwards live Relay events over Core's single authenticated `/ws` stream.
- **Mobile Signed Approvals PWA:** `http://127.0.0.1:4890/mobile.html` (shared CSS with desktop; non-extractable WebCrypto ECDSA P-256 keypair in IndexedDB; 128-bit B1 pairing + 6-digit SAS confirmation)
- **Universal MCP (Streamable HTTP):** `http://127.0.0.1:4890/mcp` (requires `X-UAB-Session-Token` header)
- **Health & Security Check:** `./daemon/target/debug/uab-daemon doctor`
- **One-click MCP Client Connect** (creates `.bak` backup before editing):
  ```bash
  ./daemon/target/debug/uab-daemon connect <antigravity|claude-code|codex|gemini-cli|cursor|aside> [--dry-run]
  ```
- **Chromium Fork Build (Windows Desktop `Bridge.exe`):** run `.\chromium\build\preflight.ps1` and `.\chromium\build\build.ps1` (bundles headless `extension/` runtime automatically — no separate Chrome Web Store extension needed).

---

## Standalone Relay Setup (`:4789`, Antigravity ⇄ Aside MCP Hooks)

```bash
pnpm setup      # Builds TS relay, configures agaside-bridge MCP (reads 0600 admin.token), installs hooks & skill
pnpm start      # Starts Relay standalone on 127.0.0.1:4789 (or use `pnpm up` above for both)
node dist/cli.js rotate-tokens   # Rotate all active channel tokens
```

---

## Testing & Verification

```bash
pnpm typecheck && pnpm build && pnpm chromium:validate && pnpm test   # TypeScript relay + Vitest
cargo test --manifest-path daemon/Cargo.toml --workspace              # All 5 Rust crates (R1–R17, G1–G134)
node tests/e2e-live-smoke.mjs && node tests/qa/live-chrome-qa.mjs     # Live binaries + Chrome QA
node tests/redteam/ci/run-redteam-dom.mjs                             # A1 Playwright Chromium red-team DOM suite
```

CI runs automatically on push/PR via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## License

MIT / BSD-3 compatible only.
