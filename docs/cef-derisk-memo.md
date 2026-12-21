# Bridge: Tauri + CEF risk check, and the companion extension's limits

Aside, 2026-12-22. Desk research from GitHub repos and issues, CEF docs, Chrome developer blogs, and Google's policy pages. I didn't build or install anything. Items marked [unverified] come from a single source.

## Verdict
Tauri + CEF is still the right call, and Abe's decision stands. But **the off-the-shelf Tauri CEF runtime isn't ready to ship on Windows**:
- It disables Chromium's sandbox on Windows.
- It sometimes crashes when the app exits.
- It only exists in the Tauri 3 alpha.

S1 has to plan around these. Changes to v1.0 are in §5.

## 1. Rust and Tauri bindings
- **`cef` crate (tauri-apps/cef-rs):**
  - Latest is 158.1.1+158.0.7, about a week old, tracking Chromium 158.
  - Runs on Windows, macOS and Linux, x64 and arm64. Apache-2.0 or MIT.
  - Actively maintained: last push Dec 18, and no open bugs that block us. Two minor FFI bugs: string-list clones come back empty (#517), and an empty out-param CefString becomes null (#507).
  - **Every CEF major release is a breaking crate release**, and CEF ships one roughly every 4–6 weeks. https://github.com/tauri-apps/cef-rs/releases
- **Tauri 2.x has no CEF runtime.**
  - `tauri-runtime-cef` exists only for **Tauri 3.0-alpha** (alpha.8, Dec 13, on CEF 156), and its APIs may still change. https://v3.tauri.app/develop/cef
  - **Windows sandbox is off.** Since M138 only a binary launched through CEF's bootstrap can create Chromium's sandbox. The fix is open PR tauri#16431 and hasn't been tested on Windows. For an agent browser that loads untrusted pages, **this blocks release.**
  - **Windows exit crash:** `0xC0000005` in about 6 of 40 runs when a window has a child webview (tauri#16644). Child webviews are exactly how we'd do tabs.
  - **Linux:** X11 only, plus focus and idle-CPU bugs.

## 2. Window style and extensions
- Alloy-style startup was removed in M128. Chrome-style is the default. Alloy *style* still exists for individual views.
- **Extensions only work in Chrome-style browsers that show Chrome UI.**
  - The old `LoadExtension` call is gone, and there's **no way to install an extension at runtime**: it takes `--load-extension` plus a restart (cef#3877).
  - Action popups have a 2-second delay (cef#4350).
  - Whether **Chrome Web Store installs work at all is unverified.**
- Tauri's Chrome-style child views block Chrome shortcuts (new tab, history), so we have to provide our own.

## 3. Separate profiles (request contexts)
- Supported through `CefRequestContext::CreateContext`, or Tauri's per-webview `data_directory`.
- **Gotcha:** each context's `cache_path` must be a **direct child** of `root_cache_path`. If it isn't, it silently falls back to an in-memory profile, and logins disappear (cef#3930).
- **Bugs:**
  - Inspect Element crashes the browser process for non-global contexts (cef#4168).
  - CDP `Browser.setPermission` can't find in-memory contexts (cef#4379).

## 4. In-process DevTools protocol (what the agent drives)
- `send_dev_tools_message`, `execute_dev_tools_method` and `add_dev_tools_message_observer` are all available. No debugging port is needed. ✔
- **An observer receives every response**, so Core has to route replies by message ID to the session that sent the request. Otherwise one agent can read another agent's results. That's a cross-agent leak: **treat it as a security requirement.**
- **Popups CEF opens itself aren't covered** by the observer. Agent-triggered `window.open` and `target=_blank` popups have to be caught and routed through the provenance gate (this ties to H1: navigation triggered by clicks).

## 5. Google sign-in in CEF
- Google's policy bans OAuth in embedded user agents. Its "secure browser" rules:
  - JavaScript on
  - no header proxying
  - not headless
  - **an honest user agent, never impersonating another browser on accounts.google.com**
  - **no automation**
- Seen in practice in 2026:
  - Spoofing a plain Chrome user agent *without* matching `Sec-CH-UA` brands gets **blocked**.
  - An honest product user agent (`… Chrome/158 … Bridge/0.x`) with matching client hints **passed** in an Electron A/B test (freedom-browser#1326, Nov 2026).
  - Atrium (Tauri + CEF) reports Google OAuth, passkeys and FedCM working.
  - CDP attached on its own didn't trigger a block (ostia#626).
- **Rules for us:**
  1. Use an honest, well-formed user agent with a `Bridge/x.y` product token and matching client-hint brands.
  2. **The agent never drives accounts.google.com.** Google sign-in is always a human step (`ask_human: takeover`), and `navigator.webdriver` must be false.
  3. Test with the `Google-Accounts-Check-OAuth-Login:true` header in S1.
  4. Fallbacks:
     - For Gmail/Calendar API tokens, use system-browser OAuth (loopback + PKCE).
     - For web sessions, use the companion extension in real Chrome.
     - **Never import Chrome cookies.**

## 6. Companion extension (real Chrome) limits
- **Chrome 136+:** `--remote-debugging-port` and `--remote-debugging-pipe` are **ignored for the default profile**. So the daemon's `127.0.0.1:9222` fallback (finding M3) **can't reach the user's real signed-in profile anyway**. It only ever reaches a throwaway profile, or a squatter. Even more reason to remove it.
- **Chrome 144:** you can now attach to the real profile with consent. The user turns on `chrome://inspect/#remote-debugging`, then Chrome asks "Allow" for each connection and shows an infobar. That's an optional power-user path.
- **`chrome.debugger` infobar:** can't be hidden except with `--silent-debugger-extension-api` or an enterprise force-install. We keep it as a consent signal and treat `onDetach` (`canceled_by_user`) as a hard stop.
- **Enterprise:** Chrome 155 briefly made debugger attach all-or-nothing on managed browsers, then rolled it back (Nov 4). Google says a "more flexible approach" is coming. Monitor this.
- **Local Network Access (Chrome 142+):** sites asking to reach localhost get a prompt. Extensions are exempt **only from the service worker, not from content scripts**, and the enterprise opt-out goes away after M163.
  - Rule: **the extension talks to Core only through native messaging, or `fetch`/WebSocket from the service worker.** Never from content scripts.
- **WebMCP:** in origin trial through Chrome 162. `navigator.modelContext` was removed in 152, and it's now `document.modelContext` / `window.toolManager`. WebKit opposes it. **Read site-provided tools when they're there, but don't depend on them.** Rung 2 of the action ladder is an optional extra.

## 7. Size, build and media
- **Windows:** setup.exe about 123 MB, installed size about 360 MB (`libcef.dll` alone is 272 MB), and roughly **420 MB of RAM at idle**.
- First build downloads about 1 GB of CEF (cached).
- CMake and Ninja on top of MSVC.
- The exe and the CEF DLLs must be signed with **the same certificate**.
- Whether updater deltas work is unverified, so plan for full downloads of about 120 MB per CEF major.
- **Codecs:** stock CEF builds **leave out H.264, AAC and HEVC**. Many sites (some video players, Instagram, X video) won't play. We'd need a custom build (`proprietary_codecs=true ffmpeg_branding=Chrome`) and to take on codec licensing.
- **Widevine:** possible, but Netflix-class sites need VMP signing. v2.

## 8. Proposed amendments to MASTER_PROMPT v1.0 (for Antigravity to apply)
1. **§1 shell architecture:**
   - Use the **`cef` crate directly, pinned to one CEF major**, for browser windows and views. This matches ADR-0001's choice of CEF Views owning the window.
   - **Keep Tauri 2 (wry) for Bridge's own UI windows** (settings, Mission Control) and for packaging and the updater.
   - Track `tauri-runtime-cef` and switch once it's stable, sandboxed on Windows, and no longer crashing on exit.
   - **This is still "Tauri + CEF"**, just not the alpha runtime.
2. **S1 release gate:** Chromium's **sandbox has to be on for renderer processes on Windows**. Do this by launching through CEF's `bootstrap.exe` (or our own equivalent). The S1 acceptance test checks that renderers run sandboxed (verify the integrity level / job object, or with a sandbox check page).
3. **S1 shell test list:**
   - Google sign-in with the test header and an honest user agent.
   - A Web Store install, **or** `--load-extension` of our companion.
   - Two request contexts with the direct-child `cache_path` rule, plus a restart persistence test.
   - Exit-crash soak: 100 open/close cycles.
4. **Core DevTools router:** route by message ID per session; block cross-session reads; send popups and `target=_blank` through the provenance gate.
5. **Extension:** talk to Core only through native messaging or service-worker fetch/WebSocket. `onDetach(canceled_by_user)` is a hard stop.
6. **Agent never drives accounts.google.com** (also bank and identity-check pages, by policy); those are always handed to the human.
7. **Remove the 9222 fallback** (M3). Chrome 136+ makes it useless for the real profile anyway.
8. **Release engineering:** a CEF bump pipeline (one per major, about every 4–6 weeks), same-certificate signing, and full-download updates. Track Chrome stable security releases weekly.
9. **Media:** stock CEF in v1, documenting the missing H.264/AAC. Decide on a custom codec build in v2. That's a licensing question for Abe.

## Sources
- cef-rs: https://github.com/tauri-apps/cef-rs/releases · https://lib.rs/crates/cef · https://docs.rs/cef/latest/cef/trait.ImplBrowserHost.html
- Tauri CEF: https://v3.tauri.app/develop/cef · https://crates.io/crates/tauri-runtime-cef/versions · https://github.com/tauri-apps/tauri/pull/16431 · https://github.com/tauri-apps/tauri/issues/16644 · https://github.com/tauri-apps/tauri/issues/14963
- CEF: https://chromiumembedded.github.io/cef/architecture · https://github.com/chromiumembedded/cef/issues/3685 · /3877 · /3930 · /4168 · /4350 · /4379 · /3820 · https://chromiumembedded.github.io/cef/installer.html
- Atrium: https://getatrium.dev/blog/embedding-real-browser-tauri
- Google: https://developers.google.com/identity/protocols/oauth2/policies · https://developers.googleblog.com/guidance-to-developers-affected-by-our-effort-to-block-less-secure-browsers-and-applications · https://support.google.com/accounts/answer/7675428 · https://github.com/solardev-xyz/freedom-browser/issues/1326 · https://github.com/aurigax-ai/ostia/issues/626
- Chrome: https://developer.chrome.com/blog/remote-debugging-port · https://developer.chrome.com/blog/chrome-devtools-mcp-debug-your-browser-session · https://developer.chrome.com/blog/debugger-enterprise-policy-restrictions · https://developer.chrome.com/release-notes/142 · https://developer.chrome.com/docs/ai/webmcp/updates · https://chromestatus.com/feature/5117755740913664
