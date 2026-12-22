# Compile-Time Overrides (`chromium/chromium_src/`)

Following the `brave-core` thin-fork pattern:

1. Mirror the exact relative path of an upstream Chromium header or `.cc` file under `chromium/chromium_src/` (for example `chromium/chromium_src/chrome/browser/extensions/component_loader.cc`).
2. Include the upstream source via `#include <src/...>` (or `#include_next`) and wrap minimal `#define` hooks around only the behavior Bridge extends.
3. Prefer overrides in `chromium_src/` over editing upstream files in `patches/series` so 8-week Extended Stable rebases stay small, reviewable, and mechanical.
4. Keep every file BSD-3 / MIT compatible.
