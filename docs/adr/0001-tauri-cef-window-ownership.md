# ADR-0001: Tauri + CEF Window Ownership, Windows Native Build (O1), and PWA Gateway (O2)

- **Status:** Partially Superseded by [`ADR-0002`](0002-full-chromium-fork.md) (2026-12-22: Decision 1 desktop CEF runtime superseded by Thin Full Chromium Fork; Decisions 2 & 3 remain active)
- **Date:** 2026-12-22
- **Owners:** Antigravity (engineering), Aside (product/security QA)
- **References:** `docs/MASTER_PROMPT.md` §1, §5, §7, §10; `docs/cef-derisk-memo.md`

---

## Context

On 2026-12-22, Abe decided **D1**: Bridge's standalone desktop shell will be built directly on **Tauri 2 + CEF (Chromium)** without an intermediate Electron prototype stage, while the MV3 Chrome companion extension (`extension/`) shares the exact same Core protocol (`/ws/extension` + MCP).

Three open engineering items needed answers before S1 implementation:
- **O1:** Can `bridge` build and run natively on Windows today?
- **O2:** How should the Mobile PWA HTTPS/WSS gateway work in S3?
- **O3:** Who owns the top-level native OS window in the Tauri + CEF shell, and should we use `tauri-runtime-cef` / `cef-rs` or our own thin FFI over the CEF C API?

---

## Decision 1 (O3): CEF Views Window Ownership via Direct `cef` Crate (`cef-rs 158.1.1`) + Tauri 2 (`wry`)

### Chosen Architecture (v1.1 + UI-view correction per `docs/cef-derisk-memo.md`)
We adopt **CEF Views window ownership** (`CefWindow` + Chrome-style `CefBrowserView`) using the **`cef` crate (`tauri-apps/cef-rs`, pinned to `158.1.1+158.0.7`) directly** for BOTH browser windows AND Bridge's own trusted UI windows (tab strip, omnibox, Take Over bar, `ask_human` cards, Mission Control, Settings), keeping **Tauri 2** solely for packaging, signed auto-updater, system tray, and IPC plumbing (avoiding shipping a second WebView2/WebKitGTK engine in production; `wry` may be used temporarily during S1 prototyping only):

0. **Trusted Internal CEF UI (`bridge://ui/…`):** Bridge's own UI loads via a custom CEF scheme handler (`bridge://ui/…`) in its **own isolated `CefRequestContext`**, unreachable from web content, never navigable by agents, with `ev.isTrusted` + 1-second Approve delay on all approval buttons, and strict `frame-ancestors 'none'` so web pages cannot frame or reach `bridge://ui`.

1. **Why Direct `cef` Crate Instead of `tauri-runtime-cef` (Tauri 3 alpha) in v1:**
   - `tauri-runtime-cef` exists only in Tauri 3.0-alpha and currently **disables Chromium's renderer sandbox on Windows** (`tauri#16431` untested on Windows) and suffers a **~15% Windows exit crash (`0xC0000005`, `tauri#16644`)** when windows host child webviews. For an agent browser loading untrusted web content, an unsandboxed Windows renderer blocks release.
   - Using `cef` (`cef-rs`) directly with CEF's `bootstrap.exe` keeps Chromium's Windows renderer sandbox **enabled**, eliminates Tauri 3 alpha churn, and still lets us migrate to `tauri-runtime-cef` once it reaches stable with Windows sandboxing and exit-crash fixes.
2. **Chrome-Style Runtime & Zero Airspace Bugs:** Chrome-style CEF Views host web tabs cleanly without HWND overlay/airspace clipping. Extensions load via `--load-extension` (noting `cef#3877` requires restart for new extensions; Web Store install tested in S1).
3. **In-Process CDP Only + Per-Session DevTools Message-ID Router (Security Requirement):**
   - Agent automation calls `CefBrowserHost::SendDevToolsMessage` / `AddDevToolsMessageObserver` directly in-process. **`--remote-debugging-port` is strictly forbidden**, and the legacy `:9222` fallback is disabled by default (Chrome 136+ ignores it on default profiles anyway).
   - Because a CEF DevTools observer receives ALL replies, Bridge Core implements an explicit **per-session DevTools message-ID router** (`apps/shell/src-tauri/src/devtools_router.rs`) so Session A can never observe Session B's CDP responses.
   - Agent-triggered popups (`window.open`, `target=_blank`) and click/submit navigations are intercepted and routed through the URL provenance gate and placed into the agent's tab group.
4. **Per-Profile `CefRequestContext` Isolation & Direct-Child `cache_path` Rule (`cef#3930`):**
   - `root_cache_path`: `%LOCALAPPDATA%\Bridge\Profiles`
   - `default` user profile: `%LOCALAPPDATA%\Bridge\Profiles\default` (**MUST be a direct child** of `root_cache_path` or CEF silently falls back to in-memory!)
   - Per-agent isolated profile: `%LOCALAPPDATA%\Bridge\Profiles\agent-<sessionId>` (direct child!)
   - Ephemeral incognito context: empty `cache_path` (in-memory).
5. **Honest UA & Never Driving `accounts.google.com`:**
   - Browser sends an honest UA (`… Chrome/158 … Bridge/0.x`) with matching `Sec-CH-UA` brands and `navigator.webdriver === false`.
   - Policy hard-blocks automated driving on `accounts.google.com`, bank portals, and identity checks (`ask_human: takeover`).

### S1 Shell Spike Release Gates & Measurements to Record Here (Pending Windows Toolchain Install)
Once built on Windows, verify and append measured numbers below before closing S1:
- [ ] **Windows renderer sandbox ON** (verified via renderer process integrity level / job object + sandbox check page)
- [ ] **Exit-crash soak:** 100 open/close cycles with 0 crashes (`0xC0000005`)
- [ ] **Two `CefRequestContext` profiles** adhering to direct-child `cache_path` + restart login persistence test
- [ ] Installer / unpacked bundle size (expected ~123 MB installer / ~360 MB unpacked; `libcef.dll` ~272 MB)
- [ ] Cold start time to first painted tab + total RAM (working set across browser + GPU + renderer processes, idle & 10 tabs)
- [ ] Google sign-in test with `Google-Accounts-Check-OAuth-Login:true` and honest `Bridge/x.y` UA (fallback: system-browser OAuth PKCE loopback or Chrome companion extension)
- [ ] One Chrome Web Store install OR `--load-extension` of Bridge companion extension verified
- [ ] `netstat -ano` proof of zero `--remote-debugging-port` listeners while Claude Code drives a shell tab via `bridge mcp`
- [ ] Document v1 stock-CEF media limits (no H.264/AAC/HEVC or Widevine in v1; custom codec licensing deferred to v2 with Abe)

---

## Decision 2 (O1): Windows-Native Build Path

Environment audit on this workstation (2026-12-22):
- **Present on Windows:** Visual Studio 2022 BuildTools (`C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`), Windows SDK `10.0.26100`, Git `2.53`, Node.js, pnpm, Chrome, Edge, and **506 GB free on `C:\`**.
- **Missing on Windows:** `rustup` / `cargo.exe` (`x86_64-pc-windows-msvc`), `cmake`, and `ninja` (required to compile `libcef_dll_wrapper` for CEF). Rust `1.94.0` is currently installed inside WSL2 only.

**Plan:**
1. Install Windows `rustup-init.exe` (`x86_64-pc-windows-msvc` target, backed by existing VS 2022 BuildTools) plus `cmake` and `ninja` (`winget install Kitware.CMake Ninja-build.Ninja`).
2. Build `bridge.exe` (`cargo build --release -p uab-daemon`) natively on Windows so Chrome Native Messaging (`dev.uab.host` registry manifest) and the Windows OS agent run natively without WSL interop overhead.
3. Run the WSL2 Linux `bridge` binary as a **second mesh node** (`os.linux`, WSL shell/fs tools) paired with the Windows primary node (`browser.chrome`, `browser.shell`, `os.windows`).

---

## Decision 3 (O2): Mobile PWA HTTPS/WSS Gateway (S3)

Browsers (especially iOS Safari Home-Screen PWAs with Web Push) cannot speak raw `iroh` QUIC directly and require valid HTTPS/WSS certificates.

**Two-tier gateway design:**
1. **Recommended zero-ops path:** `tailscale serve` / `tailscale funnel` terminating trusted Let's Encrypt TLS in front of the local Bridge Core HTTPS/WSS gateway (`127.0.0.1`).
2. **Self-hosted / no-Tailscale path:** Optional TLS reverse-proxy mode (Caddy / user-supplied ACME cert or user's own relay host) forwarding WSS frames onto the `iroh` mesh.

**Mandatory Gateway Security Controls:**
- **Device-Key Signed Approvals:** Mobile pairing provisions an ed25519 keypair stored in the PWA's IndexedDB/WebCrypto (`extractable: false`). Every Approve/Reject/Take-Over action signs `{ approvalId, site, action, amount, recipient, nonce, exp }` (single-use nonce, 5-minute TTL). Core verifies the signature against the paired device's public key before releasing any hard stop.
- **No Unauthenticated Endpoints:** Every REST/WSS route requires a valid paired device bearer token + strict per-IP rate limiting + audit logging.
- **Zero Cloud Cookie Storage:** Cookies, sessions, vault secrets, and DOM replays remain strictly on user-owned nodes.
