# ADR-0001: Tauri + CEF Window Ownership, Windows Native Build (O1), and PWA Gateway (O2)

- **Status:** Accepted (baseline for S1 Windows spike)
- **Date:** 2026-12-22
- **Owners:** Antigravity (engineering), Aside (product/security QA)
- **References:** `docs/MASTER_PROMPT.md` §1, §5, §7, §10

---

## Context

On 2026-12-22, Abe decided **D1**: Bridge's standalone desktop shell will be built directly on **Tauri 2 + CEF (Chromium)** without an intermediate Electron prototype stage, while the MV3 Chrome companion extension (`extension/`) shares the exact same Core protocol (`/ws/extension` + MCP).

Three open engineering items needed answers before S1 implementation:
- **O1:** Can `bridge` build and run natively on Windows today?
- **O2:** How should the Mobile PWA HTTPS/WSS gateway work in S3?
- **O3:** Who owns the top-level native OS window in the Tauri + CEF shell, and should we use `tauri-runtime-cef` / `cef-rs` or our own thin FFI over the CEF C API?

---

## Decision 1 (O3): CEF Views Window Ownership + `tauri-runtime-cef` Spike with Owned `cef-sys` Fallback

### Chosen Architecture: CEF Views owns the native window (Chrome-style)
We adopt **CEF Views window ownership** (`CefWindow` + Chrome-style `CefBrowserView`) rather than hosting child CEF HWNDs inside a separate `tao`/WebView2 window:

1. **Zero HWND Airspace / Z-Order Bugs:** On Windows, embedding native child `CefBrowser` HWNDs inside a `tao` + WebView2 window causes notorious airspace issues where HTML overlays (settings modals, command palettes, approval banners, context menus) clip behind the Chromium viewport or fail hit-testing. With CEF Views, both the trusted Bridge UI chrome (`apps/shell/ui/`) and web tab views are native Chromium/CEF views composited cleanly on the same ANGLE/D3D11 pipeline.
2. **Chrome-Style Runtime Required:** Per `MASTER_PROMPT.md` §1, we MUST use **Chrome-style** CEF windows/views (not Alloy) so Chrome Web Store extensions, `chrome.tabs`, and standard Chromium session behavior work. `tauri-runtime-cef` defaults to Chrome-style Views and automatically filters conflicting browser accelerators.
3. **In-Process CDP Only (Zero Open Port):** Agent automation MUST call `CefBrowserHost::SendDevToolsMessage` and attach a `CefDevToolsMessageObserver` directly in-process, bridging to Bridge Core over authenticated IPC/WS. **`--remote-debugging-port` is strictly forbidden** — an open localhost CDP socket would bypass every R5 Host/Origin/token guarantee.
4. **Per-Profile `CefRequestContext` Isolation:**
   - `default` user profile (`CefRequestContext` persisted in `%LOCALAPPDATA%\Bridge\Profiles\Default`)
   - Per-agent isolated profiles (`CefRequestContext` in `%LOCALAPPDATA%\Bridge\Profiles\Agent-<sessionId>`)
   - Ephemeral incognito contexts (in-memory cache path)

### Runtime Selection Strategy (`tauri-runtime-cef` vs. Owned Thin FFI)
- **Step 1 (S1 Spike):** Prototype with `tauri-runtime-cef` + `cef-rs` (which provides `#[tauri_runtime_cef::cef_entry_point]` for Windows multi-process startup and caches CEF binary builds via `CEF_PATH` / `%LOCALAPPDATA%\tauri-cef`).
- **Exit Criteria / Fallback Trigger:** During the S1 spike, verify whether `tauri-runtime-cef` cleanly exposes:
  1. Direct access to the underlying `CefBrowserHost` for `SendDevToolsMessage` + `AddDevToolsMessageObserver` (without spawning a debugging port);
  2. Creating multiple Chrome-style `CefBrowserView` tabs bound to distinct `CefRequestContext` instances inside one window;
  3. Chrome extension loading + Web Store installation.
- If `tauri-runtime-cef` blocks any of (1)–(3), we keep **CEF Views ownership** and implement a thin, owned Rust FFI crate (`apps/shell/crates/bridge-cef/`) directly over `cef-rs` / CEF C API (`cef_browser_host_t`, `cef_request_context_create_context`, `cef_window_create_top_level`), reusing Tauri's updater + IPC patterns and the exact same `apps/shell/ui/` frontend.

### S1 Shell Spike Measurements to Record Here (Pending Windows Toolchain Install)
Once built on Windows, append measured numbers below before closing S1:
- [ ] Installer / unpacked bundle size (expected ~170–220 MB due to Chromium/CEF binaries)
- [ ] Cold start time to first painted tab
- [ ] Total RAM (working set across browser + GPU + renderer processes) with 10 open tabs
- [ ] Google sign-in test result in Chrome-style CEF (if blocked: fallback to system-browser OAuth PKCE loopback or Chrome companion extension)
- [ ] One Chrome Web Store extension installed & verified
- [ ] `netstat -ano` proof of zero `--remote-debugging-port` listeners while Claude Code drives a shell tab via `bridge mcp`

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
