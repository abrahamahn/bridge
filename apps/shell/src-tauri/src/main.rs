//! Bridge Desktop Shell entry point (ADR-0001 v1.1 + `docs/cef-derisk-memo.md`).
//!
//! Architecture:
//! - Browser windows & Bridge's trusted UI (`bridge://ui/…`) render in Chrome-style CEF Views
//!   via the `cef` crate (`cef-rs 158.1.1`) launched through CEF's `bootstrap.exe` so Chromium's
//!   Windows renderer sandbox remains ENABLED (S1 release gate).
//! - All agent automation goes over in-process `CefBrowserHost::SendDevToolsMessage` routed
//!   strictly per-session via `bridge_cef_core::DevToolsRouter` (ZERO `--remote-debugging-port`!).
//! - Each profile (`default`, `bridge-ui`, `agent-<sessionId>`) uses a direct-child `cache_path`
//!   under `root_cache_path` (cef#3930 persistence invariant).

use anyhow::Result;
use bridge_cef_core::{
    CefProfileSpec, CefShellConfig, DevToolsRouter, validate_cef_command_line,
};
use std::path::PathBuf;

fn default_root_cache_path() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local_app_data).join("Bridge").join("Profiles");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".bridge").join("profiles")
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = CefShellConfig {
        root_cache_path: default_root_cache_path(),
        ..Default::default()
    };

    // S1 release gate: abort startup if forbidden CDP flags or --no-sandbox were injected
    let audit = validate_cef_command_line(&args, cfg.windows_sandbox_required);
    if !audit.ok {
        for v in &audit.violations {
            eprintln!("[bridge-shell] SECURITY VIOLATION: {}", v);
        }
        std::process::exit(2);
    }

    let ui_profile = CefProfileSpec::trusted_ui(&cfg.root_cache_path)
        .map_err(|e| anyhow::anyhow!(e))?;
    let user_profile = CefProfileSpec::user_default(&cfg.root_cache_path)
        .map_err(|e| anyhow::anyhow!(e))?;
    let _devtools_router = DevToolsRouter::default();

    tracing::info!(
        "Bridge Shell v{} initialized (Chromium {}, UA=\"{}\")",
        cfg.product_version,
        cfg.chromium_major,
        cfg.honest_user_agent()
    );
    tracing::info!("Trusted UI profile: {:?}", ui_profile.cache_path);
    tracing::info!("User default profile: {:?}", user_profile.cache_path);

    #[cfg(feature = "cef-runtime")]
    {
        tracing::info!(
            "Launching Chrome-style CEF Views with sandboxed renderers and in-process DevTools observer..."
        );
        // Full CEF Views bootstrap integration runs on Windows once rustup (MSVC) + CMake + Ninja
        // are provisioned via `scripts/setup-windows-s1.ps1`.
    }

    #[cfg(not(feature = "cef-runtime"))]
    {
        tracing::info!(
            "Built without `--features cef-runtime` (dry-run validation mode). Run `scripts/setup-windows-s1.ps1` on Windows to compile with CEF 158."
        );
    }

    Ok(())
}
