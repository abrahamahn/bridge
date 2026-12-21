use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use uab_core::{CreateSessionInput, PermissionMode, Store};

fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn ensure_agent_session(store: &Store, agent: &str) -> Result<uab_core::AgentSession> {
    let existing = store.list_sessions()?;
    if let Some(found) = existing.into_iter().find(|s| s.name == agent) {
        return Ok(found);
    }
    // Per MASTER_PROMPT.md §3: newly connected agents default to Guard (read-only),
    // browser + bridge enabled, OS shell/fs/windows off until explicitly elevated.
    store.create_session(CreateSessionInput {
        name: agent.to_string(),
        permission_mode: Some(PermissionMode::Guard),
        allow_browser: Some(true),
        allow_os_fs: Some(false),
        allow_os_shell: Some(false),
        allow_os_windows: Some(false),
        allow_bridge: Some(true),
        allowed_tabs: Some(vec!["*".into()]),
        allowed_sites: Some(vec!["*".into()]),
        allowed_mcps: Some(vec![]),
        allowed_paths: Some(vec![]),
        peer_session_ids: Some(vec![]),
        ..Default::default()
    })
}

fn merge_mcp_json(
    target_path: &Path,
    server_key: &str,
    entry: Value,
    dry_run: bool,
) -> Result<String> {
    let mut root: Value = if target_path.exists() {
        let raw = std::fs::read_to_string(target_path)
            .with_context(|| format!("failed to read {}", target_path.display()))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    if !root.is_object() {
        root = json!({});
    }
    let servers = root
        .as_object_mut()
        .unwrap()
        .entry("mcpServers")
        .or_insert_with(|| json!({}));
    if !servers.is_object() {
        *servers = json!({});
    }
    servers
        .as_object_mut()
        .unwrap()
        .insert(server_key.to_string(), entry);

    if dry_run {
        return Ok(format!("[dry-run] would update {}", target_path.display()));
    }
    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if target_path.exists() {
        let bak = target_path.with_extension("json.bak");
        let _ = std::fs::copy(target_path, &bak);
    }
    std::fs::write(target_path, format!("{}\n", serde_json::to_string_pretty(&root)?))?;
    Ok(format!("updated {}", target_path.display()))
}

pub fn run_connect(store: &Store, agent: &str, port: u16, dry_run: bool) -> Result<()> {
    let norm = agent.trim().to_lowercase();
    let valid = [
        "antigravity",
        "claude-code",
        "codex",
        "gemini-cli",
        "cursor",
        "aside",
    ];
    if !valid.contains(&norm.as_str()) {
        return Err(anyhow!(
            "Unknown agent \"{}\". Supported agents: {}",
            agent,
            valid.join(", ")
        ));
    }

    let session = ensure_agent_session(store, &norm)?;
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "uab-daemon".to_string());
    let home = home_dir();

    let stdio_entry = json!({
        "command": exe_path,
        "args": ["--mcp-stdio", "--port", port.to_string()],
        "env": {
            "UAB_SESSION_TOKEN": session.token,
            "UAB_SESSION_ID": session.id
        }
    });

    let http_entry = json!({
        "url": format!("http://127.0.0.1:{}/mcp", port),
        "headers": {
            "X-UAB-Session-Token": session.token
        }
    });

    let mut actions: Vec<String> = Vec::new();
    match norm.as_str() {
        "antigravity" => {
            let cfg = home.join(".gemini/config/mcp_config.json");
            actions.push(merge_mcp_json(&cfg, "bridge-core", stdio_entry.clone(), dry_run)?);
        }
        "claude-code" => {
            let cfg = home.join(".claude.json");
            actions.push(merge_mcp_json(&cfg, "bridge", stdio_entry.clone(), dry_run)?);
        }
        "gemini-cli" => {
            let cfg = home.join(".gemini/settings.json");
            actions.push(merge_mcp_json(&cfg, "bridge", stdio_entry.clone(), dry_run)?);
        }
        "cursor" => {
            let cfg = home.join(".cursor/mcp.json");
            actions.push(merge_mcp_json(&cfg, "bridge", stdio_entry.clone(), dry_run)?);
        }
        "codex" => {
            let snippet_path = home.join(".codex/bridge-mcp-snippet.toml");
            let toml = format!(
                "[mcp_servers.bridge]\ncommand = \"{}\"\nargs = [\"--mcp-stdio\", \"--port\", \"{}\"]\n\n[mcp_servers.bridge.env]\nUAB_SESSION_TOKEN = \"{}\"\nUAB_SESSION_ID = \"{}\"\n",
                exe_path.replace('\\', "\\\\"),
                port,
                session.token,
                session.id
            );
            if dry_run {
                actions.push(format!("[dry-run] would write {}", snippet_path.display()));
            } else {
                if let Some(p) = snippet_path.parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::write(&snippet_path, toml)?;
                actions.push(format!("wrote {} (include in ~/.codex/config.toml)", snippet_path.display()));
            }
        }
        "aside" => {
            actions.push(format!(
                "Aside Connector Command: {} --mcp-stdio --port {}",
                exe_path, port
            ));
        }
        _ => {}
    }

    let summary = json!({
        "ok": true,
        "agent": norm,
        "dryRun": dry_run,
        "session": {
            "id": session.id,
            "name": session.name,
            "permissionMode": session.permission_mode,
            "tokenPrefix": format!("{}...", session.token.chars().take(12).collect::<String>())
        },
        "actions": actions,
        "httpSnippetHint": {
            "url": http_entry["url"],
            "header": "X-UAB-Session-Token"
        }
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
