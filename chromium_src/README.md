# Compile-Time Overrides (`chromium_src/`)

Following the `brave-core` pattern:

- Mirror the relative path of an upstream Chromium header or `.cc` file under `uab/chromium_src/`.
- Include the upstream file via `#include <src/...>` (or `#include_next`) and wrap minimal `#define` hooks around behavior we extend.
- Prefer overrides here over editing upstream files in `patches/series` to keep 4-week Chromium rebases clean and mechanical.
