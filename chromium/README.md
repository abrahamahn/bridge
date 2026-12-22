# Bridge Desktop — Thin Chromium Fork (`chromium/`)

This directory holds Bridge's thin Brave-style Chromium fork layer. When building Bridge Desktop, this tree (plus `../extension/`) is synced into an upstream Chromium checkout at `C:\src\chromium\src\bridge\` on Windows (or `~/src/chromium/src/bridge/` on macOS).

Architecture decision & milestones: [`docs/adr/0002-full-chromium-fork.md`](../docs/adr/0002-full-chromium-fork.md).

## Thin-Fork Rules

1. **Keep the fork thin:** All browser automation, policy enforcement, vault, MCP hub, and UI stay in `extension/` and `daemon/` — both continue working in stock Chrome so daily feature work never waits on C++ compiles.
2. **Override before patching:** Mirror upstream files under `chromium_src/` using `#include <src/...>` before adding a diff to `patches/series`.
3. **Strict patch hygiene:** One concern per patch, ordered in `patches/series`, with a `Bridge-Intent:` header and an automated verification test.
4. **BSD-3 / MIT only:** Never copy GPL-2.0, GPL-3.0, or AGPL code or patches. Enforced in CI by `pnpm chromium:validate`.
5. **No open debug ports:** `--remote-debugging-port` stays off; Bridge communicates over Chrome Native Messaging (`dev.uab.host`) to `uab-daemon` on `127.0.0.1:4890`.

## Quick Start (Windows M0 — First Vanilla Dev Build)

Run from **Windows PowerShell** (not inside WSL; Chromium must live on NTFS):

```powershell
# 1. Check disk space, Visual Studio 2022 C++/ATL/MFC, SDK 10.0.26100 + Debugging Tools, depot_tools
.\chromium\build\preflight.ps1

# 2. Install depot_tools + set DEPOT_TOOLS_WIN_TOOLCHAIN=0 & vs2022_install, then fetch Chromium
.\chromium\build\bootstrap.ps1 -InstallDepotTools -Fetch

# 3. Sync chromium/ + extension/ into C:\src\chromium\src\bridge, validate patches, and build out\Dev
.\chromium\build\build.ps1 -Target chrome
```

## Directory Map

```text
chromium/
  VERSION.json               # Pinned Chromium milestone/tag & Windows toolchain targets
  BUILD.gn                   # GN targets: branding assets, bundled MV3 extension, private APIs
  app/
    BRANDING                 # Chromium BRANDING file (Bridge name, bundle ID, separate User Data)
  browser/
    extensions/api/
      bridge_private/        # M4 chrome.bridgePrivate.* IDL & GN schema target
  chromium_src/              # Brave-style compile-time overrides of upstream Chromium files
  components/                # Shared C++ constants & Mojo interfaces (M1/M4)
  patches/
    series                   # Explicit quilt patch order (empty for M0 vanilla build)
  build/
    preflight.ps1            # Windows prerequisite checker & exact remediation commands
    bootstrap.ps1            # depot_tools setup, fetch --no-history chromium, tag checkout, sync
    build.ps1                # Sync bridge tree, apply patches, gn gen, autoninja build
    apply-patches.mjs        # Cross-platform patch & license/extension-sync validator (CI-tested)
    args.dev.gn              # Fast component dev build args (Ryzen 9 / 31 GB RAM laptop)
    args.release.gn          # Official release build template (LTO, non-component)
  installer/                 # M6 Windows/macOS installer & auto-update channel metadata
```

## CI Validation

Run anytime from WSL/Linux/macOS/Windows without a Chromium checkout:

```bash
pnpm chromium:validate
```
