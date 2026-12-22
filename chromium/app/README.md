# Bridge Branding (`chromium/app/`)

Milestone **M1** branding assets live here:

- [`BRANDING`](BRANDING): Chromium `chrome/app/theme/chromium/BRANDING` override defining product strings (`Bridge`), macOS bundle ID (`dev.bridgebrowser.Bridge`), and separate user-data directory (`Bridge`, so Bridge never collides with stock Chrome's `User Data` profile).
- Application icons (`.ico`, `.icns`, `.png`, `.svg`) — seeded from `extension/icons/` until final vector brand icons are locked.
- String resource overrides (`.grd`/`.grdp`) applied cleanly via `chromium_src/` or minimal M1 branding patch.
