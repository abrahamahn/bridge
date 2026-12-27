# ADR-0002: Thin Full Chromium Fork for Desktop + Tauri 2 Mobile

- **Status:** Accepted
- **Date:** 2026-12-22
- **Supersedes:** Decision 1 (desktop CEF runtime) of [`ADR-0001`](0001-tauri-cef-window-ownership.md); Decisions 2 (Windows-native Rust Core build) and 3 (Mobile PWA HTTPS/WSS gateway) remain in force.
- **Owners:** Abe (product direction), Antigravity (engineering)
- **References:** [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md), [`chromium/README.md`](../../chromium/README.md), [`docs/security-ledger.md`](../security-ledger.md)

---

## Context

Bridge aims to ship as a native desktop browser (Windows + macOS) and mobile companion/browser app (iOS + Android) with:
- Full Chrome Web Store extension compatibility (1-click install, no restart workarounds).
- Reliable Google sign-in, Passkeys, and modern web platform compatibility.
- Low active browsing memory overhead (matching Chrome's built-in Memory Saver tab discarding and V8 compression).
- First-class agent capabilities: bundled non-removable MV3 agent extension, custom `chrome.bridgePrivate.*` C++ APIs (silent tab capture, isolated agent tabs, omnibox hooks), and native pairing with Bridge's 6-crate Rust Core daemon (`uab-daemon` / `bridge`).

During earlier evaluation (`ADR-0001`), Tauri 2 + CEF (`cef-rs`) was prototyped as an intermediate desktop shell. Comparing active RAM, Chrome Web Store support, OAuth/Google sign-in reliability, Windows renderer sandboxing, and maintenance tradeoffs led to Abe's decision on **2026-12-22**:

> Build Bridge Desktop directly as a **thin full Chromium fork** (Brave / Aside pattern), while keeping **Tauri 2 Mobile** for iOS and Android.

---

## Decision

### 1. Desktop (Windows + macOS): Thin Full Chromium Fork (`chromium/`)
- All Chromium fork code lives inside this monorepo under `chromium/` and mounts into an upstream Chromium checkout at `chromium/src/bridge/`.
- **Thin-fork discipline (Brave-core model):**
  1. Keep 95%+ of Bridge product logic inside the **MV3 extension (`extension/`)** and **Rust Core daemon (`daemon/`)** — both continue running in stock Chrome at all times so feature development never waits on C++ compilation.
  2. Put ONLY branding, component-extension bundling, native-messaging auto-registration, and narrow `chrome.bridgePrivate.*` C++ APIs inside `chromium/`.
  3. Prefer `chromium/chromium_src/` compile-time overrides over patching upstream files; when a patch is unavoidable, keep it minimal, single-purpose, ordered in `chromium/patches/series`, tagged with a `Bridge-Intent:` header, and backed by an automated test.
- **Release channel tracking:**
  - Starting in September 2026 (M153), Google moved regular Chrome Stable from a 4-week cycle to a **2-week cycle**.
  - Bridge starts M0/M1 pinned to Stable **M159 (`159.0.8154.59`, `branch-heads/8154`)** and tracks **Chromium Extended Stable** (8-week cadence with security backports, starting with **M160** in January 2027) to keep rebase overhead manageable for a small team while staying patched against CVEs.
- **License hygiene:** Chromium is BSD-3-Clause. Every file, override, and patch under `chromium/` must be MIT or BSD-3 compatible. Copying GPL-2.0 / GPL-3.0 / AGPL patches is strictly prohibited and enforced by CI (`chromium/build/apply-patches.mjs --validate`).

### 2. Mobile (iOS + Android): Tauri 2 Mobile (NOT Chromium)
- Apple App Store rules (Guideline 2.5.6) require WebKit (`WKWebView`) on iOS outside EU DMA browser entitlements, and shipping full Chromium on mobile is multi-hundred-MB and impractical for a small team.
- Bridge Mobile uses **Tauri 2 Mobile** (`WKWebView` on iOS, Android `WebView` on Android), reusing Bridge's Rust crates (Ed25519/P-256 device-key approval signing, `iroh`/gateway client, vault crypto) and responsive UI (`daemon/ui/mobile.html` / `apps/shell/ui/`).

### 3. Security & Privacy Invariants Preserved (R1–R17)
- **Zero open debug ports:** `--remote-debugging-port` is never enabled; automation flows from `uab-daemon` (`127.0.0.1:4890`) over Chrome Native Messaging (`dev.uab.host`) to the bundled component extension (`chrome.debugger` + `chrome.bridgePrivate`).
- **Separate User Data directory:** Bridge stores profiles in `%LOCALAPPDATA%\Bridge\User Data` (Windows) and `~/Library/Application Support/Bridge` (macOS), never touching stock Chrome user data.
- **Honest identity & hard auth blocks:** Standard Chrome-compatible User-Agent with `Bridge/<version>` token, `navigator.webdriver === false`, and policy-enforced `ask_human: takeover` on `accounts.google.com`, banking, PASS, KakaoPay, and Toss.
- **Memory efficiency:** Inherits Chromium's native Memory Saver tab discarding, V8 pointer compression, GPU process sharing, and Windows/macOS OS renderer sandboxing without a duplicate WebView layer.

### 4. Disposition of Legacy CEF & Tauri Shell Code (Retired 2026-12-27)
- `apps/shell/` (legacy Tauri/CEF desktop shell and duplicate UI copy) and `daemon/crates/bridge-cef-core` have been removed to eliminate duplicate maintenance overhead.
- `extension/` is stripped to its headless internal runtime (`manifest.json`, `background.js`, `snapshot-dom.js`, icons) bundled inside `chromium/`, with all user-facing UI consolidated in `daemon/ui/` (web + mobile PWA) and `web/` (Relay).

---

## Milestones

| Milestone | Scope | Exit Criteria |
|---|---|---|
| **M0** | Windows toolchain + vanilla Chromium build | `chromium/build/preflight.ps1` green; unmodified Chromium 159 builds and launches from `C:\src\chromium\src\out\Dev\chrome.exe` |
| **M1** | Rebrand + bundled component extension | `Bridge.exe` name/icons/separate `User Data` dir; `extension/` auto-loaded as a non-removable MV3 component extension; `dev.uab.host` wired to `uab-daemon.exe` |
| **M2** | Native Windows daemon + live parity | `uab-daemon.exe` compiled natively (`x86_64-pc-windows-msvc`), bundled beside `Bridge.exe`, all R1–R17 security gates + E2E passing against `Bridge.exe` |
| **M3** | Native side panel & minimal Bridge chrome | Minimal Antigravity/Aside-style toolbar & side panel integration hosting Bridge Mission Control, Chat, Approvals, and Settings |
| **M4** | Private C++ APIs (`chrome.bridgePrivate.*`) | `captureTabSilent`, `createIsolatedAgentTab`, `setAgentBadge`, and `getDaemonEndpoint` wired via `chromium_src/` overrides + IDL |
| **M5** | Tauri 2 Mobile (iOS + Android) | Native iOS & Android builds sharing Rust P-256 signing + encrypted approvals/chat gateway |
| **M6** | Ship & Extended Stable rebase drill | Signed Windows/macOS installers, auto-updater metadata, and one clean Extended Stable rebase drill (M159 → M160) |

---

## Workstation M0 Readiness Audit (2026-12-22)

Measured on primary Windows 11 development machine (AMD Ryzen 9 8945HS, 16 threads, 31 GB RAM):
- **Ready:**
  - `C:\` NTFS free space: **465.3 GB** (exceeds 120 GB target)
  - `LongPathsEnabled = 1`
  - Visual Studio Build Tools 2022 (`17.14.27`) with `Workload.VCTools`, `VC.Tools.x86.x64`, and Windows 11 SDK `10.0.26100.0`
  - Git for Windows, Node.js, pnpm, CMake
- **Needed to begin M0:**
  1. VS 2022 ATL/MFC component (`Microsoft.VisualStudio.Component.VC.ATLMFC`)
  2. Debugging Tools for Windows (x64) inside Windows 11 SDK `10.0.26100.0` (`dbghelp.dll` / `cdb.exe`)
  3. `depot_tools` installed at `C:\src\depot_tools` + user env vars `DEPOT_TOOLS_WIN_TOOLCHAIN=0` and `vs2022_install` pointing to VS 2022 BuildTools
  4. (For M2 native daemon) Windows `rustup` (`x86_64-pc-windows-msvc`)
