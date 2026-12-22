# Installer & Auto-Updater (`chromium/installer/`)

Milestone **M6** packaging and update configuration:

- **Windows:** `mini_installer` / MSIX packaging bundling `Bridge.exe`, `resources/bridge_agent_extension/`, and native Windows `uab-daemon.exe`, plus automatic `HKCU\Software\Bridge\NativeMessagingHosts\dev.uab.host` registration.
- **macOS:** Universal `.dmg` / signed `.app` bundle (`dev.bridgebrowser.Bridge`), notarization, and Sparkle / Omaha update feed metadata.
- **Mobile (iOS + Android):** Built separately via **Tauri 2 Mobile** (`WKWebView` / Android `WebView`), sharing Bridge's Rust crypto and UI (see `docs/adr/0002-full-chromium-fork.md`).
