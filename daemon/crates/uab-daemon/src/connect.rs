use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use uab_core::{CreateSessionInput, PermissionMode, Store};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCatalogEntry {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub category: String,
    pub aliases: Vec<String>,
    pub transport: String,
    pub supports_subscription_cli: bool,
    pub subscription_label: Option<String>,
    pub cli_binary: Option<String>,
    pub cli_path: Option<String>,
    pub installed: bool,
    pub connected: bool,
    pub session_id: Option<String>,
    pub permission_mode: Option<String>,
    pub config_path: Option<String>,
    pub default_models: Vec<String>,
    pub setup_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectAgentOutcome {
    pub ok: bool,
    pub agent: String,
    pub display_name: String,
    pub dry_run: bool,
    pub session_id: String,
    pub session_name: String,
    pub permission_mode: String,
    pub token_prefix: String,
    pub actions: Vec<String>,
    pub stdio_snippet: Value,
    pub http_snippet: Value,
    pub cli_command_hint: Option<String>,
}

struct AgentSpec {
    id: &'static str,
    name: &'static str,
    vendor: &'static str,
    category: &'static str,
    aliases: &'static [&'static str],
    transport: &'static str,
    supports_subscription_cli: bool,
    subscription_label: Option<&'static str>,
    cli_binary: Option<&'static str>,
    default_models: &'static [&'static str],
    setup_hint: &'static str,
}

const AGENT_SPECS: &[AgentSpec] = &[
    AgentSpec {
        id: "claude-code",
        name: "Claude Code",
        vendor: "Anthropic",
        category: "cli",
        aliases: &["claude", "claudecode"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("Claude Pro / Max subscription (claude login)"),
        cli_binary: Some("claude"),
        default_models: &["sonnet", "opus", "haiku"],
        setup_hint: "Auto-patches ~/.claude.json mcpServers.bridge and attaches MCP on every subscription run.",
    },
    AgentSpec {
        id: "claude-desktop",
        name: "Claude Desktop",
        vendor: "Anthropic",
        category: "desktop",
        aliases: &["claude_desktop"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Claude Pro / Max desktop app"),
        cli_binary: None,
        default_models: &["claude-sonnet-4-5", "claude-opus-4-1"],
        setup_hint: "Auto-patches claude_desktop_config.json with Bridge MCP stdio server.",
    },
    AgentSpec {
        id: "codex",
        name: "OpenAI Codex (ChatGPT CLI)",
        vendor: "OpenAI",
        category: "cli",
        aliases: &["openai", "chatgpt-cli", "codex-cli"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("ChatGPT Plus / Pro subscription (codex login)"),
        cli_binary: Some("codex"),
        default_models: &["gpt-5.4", "gpt-5", "o3", "o4-mini"],
        setup_hint: "Runs `codex mcp add bridge` (or writes ~/.codex/config.toml) so ChatGPT Plus/Pro controls Bridge.",
    },
    AgentSpec {
        id: "chatgpt",
        name: "ChatGPT Desktop / Connectors",
        vendor: "OpenAI",
        category: "desktop",
        aliases: &["chatgpt-desktop", "gpt"],
        transport: "http",
        supports_subscription_cli: false,
        subscription_label: Some("ChatGPT Plus / Pro MCP Connectors (Streamable HTTP)"),
        cli_binary: None,
        default_models: &["gpt-5", "o3"],
        setup_hint: "Add Bridge Streamable HTTP MCP URL in ChatGPT Settings -> Connectors (or use Codex CLI for local stdio).",
    },
    AgentSpec {
        id: "grok",
        name: "Grok Bot / Grok CLI",
        vendor: "xAI",
        category: "cli",
        aliases: &["grok-bot", "grok_bot", "grok-cli", "xai"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("SuperGrok / Grok OAuth subscription (grok login)"),
        cli_binary: Some("grok"),
        default_models: &["grok-4", "grok-3", "grok-3-mini"],
        setup_hint: "Runs `grok mcp add bridge` (writes ~/.grok/config.toml) so Grok Bot drives Bridge via MCP.",
    },
    AgentSpec {
        id: "gemini-cli",
        name: "Gemini CLI",
        vendor: "Google",
        category: "cli",
        aliases: &["gemini", "google-gemini"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("Google AI Pro / Google Account OAuth (gemini)"),
        cli_binary: Some("gemini"),
        default_models: &["gemini-2.5-pro", "gemini-2.5-flash"],
        setup_hint: "Auto-patches ~/.gemini/settings.json mcpServers.bridge for Gemini CLI subscription runs.",
    },
    AgentSpec {
        id: "antigravity",
        name: "Antigravity",
        vendor: "Google DeepMind",
        category: "ide",
        aliases: &["agy"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Antigravity workspace agent"),
        cli_binary: None,
        default_models: &["gemini-pro"],
        setup_hint: "Auto-patches ~/.gemini/config/mcp_config.json with bridge-core.",
    },
    AgentSpec {
        id: "aside",
        name: "Aside Browser",
        vendor: "Aside",
        category: "browser",
        aliases: &["aside-cli"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("Aside multi-provider browser agent (aside exec)"),
        cli_binary: Some("aside"),
        default_models: &["default"],
        setup_hint: "Paste the generated Command connector into Aside Settings -> Capabilities & Connectors.",
    },
    AgentSpec {
        id: "opencode",
        name: "OpenCode",
        vendor: "OpenCode",
        category: "cli",
        aliases: &["open-code"],
        transport: "stdio",
        supports_subscription_cli: true,
        subscription_label: Some("Multi-subscription CLI (Claude, ChatGPT, Gemini, xAI, Ollama)"),
        cli_binary: Some("opencode"),
        default_models: &["anthropic/claude-sonnet-4-5", "openai/gpt-5", "xai/grok-3"],
        setup_hint: "Auto-patches ~/.config/opencode/opencode.json with local mcp.bridge.",
    },
    AgentSpec {
        id: "cursor",
        name: "Cursor",
        vendor: "Cursor",
        category: "ide",
        aliases: &["cursor-ide"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Cursor Pro / Ultra IDE"),
        cli_binary: Some("cursor"),
        default_models: &[],
        setup_hint: "Auto-patches ~/.cursor/mcp.json with mcpServers.bridge.",
    },
    AgentSpec {
        id: "windsurf",
        name: "Windsurf",
        vendor: "Codeium",
        category: "ide",
        aliases: &["codeium"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Windsurf Cascade IDE"),
        cli_binary: Some("windsurf"),
        default_models: &[],
        setup_hint: "Auto-patches ~/.codeium/windsurf/mcp_config.json with mcpServers.bridge.",
    },
    AgentSpec {
        id: "vscode",
        name: "VS Code / GitHub Copilot",
        vendor: "Microsoft",
        category: "ide",
        aliases: &["copilot", "github-copilot", "vs-code"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("GitHub Copilot Pro / Business"),
        cli_binary: Some("code"),
        default_models: &[],
        setup_hint: "Auto-patches VS Code user mcp.json (servers.bridge) for GitHub Copilot Agent Mode.",
    },
    AgentSpec {
        id: "cline",
        name: "Cline / Roo Code",
        vendor: "Cline",
        category: "ide",
        aliases: &["roo", "roo-code", "roocode"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Cline / Roo Code VS Code extension"),
        cli_binary: None,
        default_models: &[],
        setup_hint: "Auto-patches cline_mcp_settings.json with mcpServers.bridge.",
    },
    AgentSpec {
        id: "zed",
        name: "Zed Editor",
        vendor: "Zed",
        category: "ide",
        aliases: &["zed-editor"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Zed Agent Panel"),
        cli_binary: Some("zed"),
        default_models: &[],
        setup_hint: "Auto-patches ~/.config/zed/settings.json context_servers.bridge.",
    },
    AgentSpec {
        id: "goose",
        name: "Block Goose",
        vendor: "Block",
        category: "cli",
        aliases: &["block-goose"],
        transport: "stdio",
        supports_subscription_cli: false,
        subscription_label: Some("Goose open-source agent"),
        cli_binary: Some("goose"),
        default_models: &[],
        setup_hint: "Auto-patches ~/.config/goose/config.yaml extensions.bridge.",
    },
];

pub fn resolve_agent_id(raw: &str) -> Option<&'static str> {
    let norm = raw.trim().to_lowercase();
    for spec in AGENT_SPECS {
        if spec.id == norm || spec.aliases.contains(&norm.as_str()) {
            return Some(spec.id);
        }
    }
    None
}

pub fn supported_agent_ids() -> Vec<&'static str> {
    AGENT_SPECS.iter().map(|s| s.id).collect()
}

pub fn home_dir() -> PathBuf {
    std::env::var("BRIDGE_TEST_HOME")
        .or_else(|_| std::env::var("HOME"))
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn find_binary_in_path(name: &str) -> Option<PathBuf> {
    // Allow Aside on WSL via ASIDE_BIN or standard Windows install path
    if name == "aside" {
        if let Ok(explicit) = std::env::var("ASIDE_BIN") {
            let p = PathBuf::from(explicit);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(users) = std::fs::read_dir("/mnt/c/Users") {
            for entry in users.flatten() {
                let cand = entry
                    .path()
                    .join("AppData/Local/Aside/CLI/current/aside.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }

    let path_env = std::env::var_os("PATH")?;
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{}.exe", name),
            format!("{}.cmd", name),
            format!("{}.bat", name),
            name.to_string(),
        ]
    } else {
        vec![name.to_string()]
    };

    for dir in std::env::split_paths(&path_env) {
        for cand in &candidates {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }

    // Check common user-local bin locations even when daemon runs under minimal PATH
    let home = home_dir();
    for rel in [
        ".local/bin",
        ".local/share/pnpm",
        ".npm-global/bin",
        ".cargo/bin",
    ] {
        for cand in &candidates {
            let full = home.join(rel).join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn config_path_for(agent_id: &str, home: &Path) -> Option<PathBuf> {
    match agent_id {
        "antigravity" => Some(home.join(".gemini/config/mcp_config.json")),
        "claude-code" => Some(home.join(".claude.json")),
        "claude-desktop" => {
            if cfg!(target_os = "macos") {
                Some(home.join("Library/Application Support/Claude/claude_desktop_config.json"))
            } else if cfg!(windows) {
                Some(home.join("AppData/Roaming/Claude/claude_desktop_config.json"))
            } else {
                Some(home.join(".config/Claude/claude_desktop_config.json"))
            }
        }
        "codex" => Some(home.join(".codex/config.toml")),
        "gemini-cli" => Some(home.join(".gemini/settings.json")),
        "grok" => Some(home.join(".grok/config.toml")),
        "opencode" => Some(home.join(".config/opencode/opencode.json")),
        "cursor" => Some(home.join(".cursor/mcp.json")),
        "windsurf" => Some(home.join(".codeium/windsurf/mcp_config.json")),
        "vscode" => {
            if cfg!(target_os = "macos") {
                Some(home.join("Library/Application Support/Code/User/mcp.json"))
            } else if cfg!(windows) {
                Some(home.join("AppData/Roaming/Code/User/mcp.json"))
            } else {
                Some(home.join(".config/Code/User/mcp.json"))
            }
        }
        "cline" => Some(
            home.join(".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
        ),
        "zed" => Some(home.join(".config/zed/settings.json")),
        "goose" => Some(home.join(".config/goose/config.yaml")),
        _ => None,
    }
}

fn config_mentions_bridge(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.contains("\"bridge\"")
        || text.contains("\"bridge-core\"")
        || text.contains("[mcp_servers.bridge]")
        || text.contains("[mcp.servers.bridge]")
        || text.contains("bridge:")
}

pub fn list_agent_catalog(store: &Store) -> Result<Vec<AgentCatalogEntry>> {
    let sessions = store.list_sessions()?;
    let home = home_dir();

    let mut out = Vec::with_capacity(AGENT_SPECS.len());
    for spec in AGENT_SPECS {
        let cli_path = spec
            .cli_binary
            .and_then(find_binary_in_path)
            .map(|p| p.display().to_string());
        let cfg_path = config_path_for(spec.id, &home);
        let cfg_exists = cfg_path.as_ref().is_some_and(|p| p.exists());
        let cfg_parent_exists = cfg_path
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(|p| p.exists());
        let installed = cli_path.is_some()
            || cfg_exists
            || (spec.cli_binary.is_none() && cfg_parent_exists);

        let existing_ses = sessions.iter().find(|s| s.name == spec.id);
        let connected = existing_ses.is_some()
            || cfg_path.as_ref().is_some_and(|p| config_mentions_bridge(p));

        out.push(AgentCatalogEntry {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            vendor: spec.vendor.to_string(),
            category: spec.category.to_string(),
            aliases: spec.aliases.iter().map(|s| s.to_string()).collect(),
            transport: spec.transport.to_string(),
            supports_subscription_cli: spec.supports_subscription_cli,
            subscription_label: spec.subscription_label.map(|s| s.to_string()),
            cli_binary: spec.cli_binary.map(|s| s.to_string()),
            cli_path,
            installed,
            connected,
            session_id: existing_ses.map(|s| s.id.clone()),
            permission_mode: existing_ses.map(|s| s.permission_mode.as_str().to_string()),
            config_path: cfg_path.map(|p| p.display().to_string()),
            default_models: spec.default_models.iter().map(|s| s.to_string()).collect(),
            setup_hint: spec.setup_hint.to_string(),
        });
    }
    Ok(out)
}

pub fn ensure_agent_session(store: &Store, agent: &str) -> Result<uab_core::AgentSession> {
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

fn merge_json_section(
    target_path: &Path,
    section_key: &str,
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
        .entry(section_key)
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

fn upsert_toml_mcp_section(
    target_path: &Path,
    header_line: &str,
    block_body: &str,
    dry_run: bool,
) -> Result<String> {
    if dry_run {
        return Ok(format!("[dry-run] would update {}", target_path.display()));
    }
    let existing = if target_path.exists() {
        std::fs::read_to_string(target_path).unwrap_or_default()
    } else {
        String::new()
    };

    // Strip any prior block starting with `header_line` (and its `.env` sub-table) cleanly
    let env_header = format!("{}.env]", header_line.trim_end_matches(']'));
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut skipping = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == header_line || trimmed == env_header {
            skipping = true;
            continue;
        }
        if skipping && trimmed.starts_with('[') && trimmed.ends_with(']') {
            skipping = false;
        }
        if !skipping {
            kept_lines.push(line);
        }
    }

    let mut out = kept_lines.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(block_body);
    if !out.ends_with('\n') {
        out.push('\n');
    }

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if target_path.exists() {
        let bak = target_path.with_extension("toml.bak");
        let _ = std::fs::copy(target_path, &bak);
    }
    std::fs::write(target_path, out)?;
    Ok(format!("updated {}", target_path.display()))
}

fn upsert_goose_yaml(
    target_path: &Path,
    exe_path: &str,
    port: u16,
    token: &str,
    session_id: &str,
    dry_run: bool,
) -> Result<String> {
    if dry_run {
        return Ok(format!("[dry-run] would update {}", target_path.display()));
    }
    let existing = if target_path.exists() {
        std::fs::read_to_string(target_path).unwrap_or_default()
    } else {
        String::new()
    };

    let block = format!(
        "  bridge:\n    name: Bridge Universal Agent Browser\n    type: stdio\n    enabled: true\n    cmd: \"{}\"\n    args:\n      - \"--mcp-stdio\"\n      - \"--port\"\n      - \"{}\"\n    envs:\n      UAB_SESSION_TOKEN: \"{}\"\n      UAB_SESSION_ID: \"{}\"\n",
        exe_path.replace('\\', "\\\\").replace('"', "\\\""),
        port,
        token,
        session_id
    );

    let next = if existing.contains("extensions:") {
        if existing.contains("  bridge:") {
            // Preserve file and write companion snippet to avoid clobbering custom YAML indentation
            let snippet = target_path.with_file_name("bridge-extension.yaml");
            std::fs::write(&snippet, format!("extensions:\n{}", block))?;
            return Ok(format!(
                "wrote {} (bridge already present in config.yaml)",
                snippet.display()
            ));
        }
        format!("{}\n{}", existing.trim_end(), block)
    } else if existing.trim().is_empty() {
        format!("extensions:\n{}", block)
    } else {
        format!("{}\n\nextensions:\n{}", existing.trim_end(), block)
    };

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if target_path.exists() {
        let bak = target_path.with_extension("yaml.bak");
        let _ = std::fs::copy(target_path, &bak);
    }
    std::fs::write(target_path, next)?;
    Ok(format!("updated {}", target_path.display()))
}

fn try_run_cli_mcp_add(bin: &Path, args: &[String]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if out.status.success() {
        Some(format!("registered via `{} mcp add bridge`", bin.display()))
    } else {
        None
    }
}

pub fn connect_agent(
    store: &Store,
    agent: &str,
    port: u16,
    dry_run: bool,
) -> Result<ConnectAgentOutcome> {
    let Some(norm) = resolve_agent_id(agent) else {
        return Err(anyhow!(
            "Unknown agent \"{}\". Supported agents: {}",
            agent,
            supported_agent_ids().join(", ")
        ));
    };
    let spec = AGENT_SPECS.iter().find(|s| s.id == norm).unwrap();

    let session = ensure_agent_session(store, norm)?;
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "bridge".to_string());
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
    let mut cli_command_hint: Option<String> = None;

    match norm {
        "antigravity" => {
            let cfg = config_path_for(norm, &home).unwrap();
            actions.push(merge_json_section(
                &cfg,
                "mcpServers",
                "bridge-core",
                stdio_entry.clone(),
                dry_run,
            )?);
        }
        "claude-code" | "claude-desktop" | "gemini-cli" | "cursor" | "windsurf" | "cline" => {
            let cfg = config_path_for(norm, &home).unwrap();
            actions.push(merge_json_section(
                &cfg,
                "mcpServers",
                "bridge",
                stdio_entry.clone(),
                dry_run,
            )?);
        }
        "vscode" => {
            let cfg = config_path_for(norm, &home).unwrap();
            let vscode_entry = json!({
                "type": "stdio",
                "command": exe_path,
                "args": ["--mcp-stdio", "--port", port.to_string()],
                "env": {
                    "UAB_SESSION_TOKEN": session.token,
                    "UAB_SESSION_ID": session.id
                }
            });
            actions.push(merge_json_section(
                &cfg,
                "servers",
                "bridge",
                vscode_entry,
                dry_run,
            )?);
        }
        "opencode" => {
            let cfg = config_path_for(norm, &home).unwrap();
            let opencode_entry = json!({
                "type": "local",
                "command": [exe_path, "--mcp-stdio", "--port", port.to_string()],
                "enabled": true,
                "environment": {
                    "UAB_SESSION_TOKEN": session.token,
                    "UAB_SESSION_ID": session.id
                }
            });
            actions.push(merge_json_section(
                &cfg,
                "mcp",
                "bridge",
                opencode_entry,
                dry_run,
            )?);
        }
        "zed" => {
            let cfg = config_path_for(norm, &home).unwrap();
            let zed_entry = json!({
                "command": {
                    "path": exe_path,
                    "args": ["--mcp-stdio", "--port", port.to_string()],
                    "env": {
                        "UAB_SESSION_TOKEN": session.token,
                        "UAB_SESSION_ID": session.id
                    }
                }
            });
            actions.push(merge_json_section(
                &cfg,
                "context_servers",
                "bridge",
                zed_entry,
                dry_run,
            )?);
        }
        "codex" => {
            let cfg = config_path_for(norm, &home).unwrap();
            let cli_args = vec![
                "mcp".into(),
                "add".into(),
                "bridge".into(),
                "--env".into(),
                format!("UAB_SESSION_TOKEN={}", session.token),
                "--env".into(),
                format!("UAB_SESSION_ID={}", session.id),
                "--".into(),
                exe_path.clone(),
                "--mcp-stdio".into(),
                "--port".into(),
                port.to_string(),
            ];
            cli_command_hint = Some(format!(
                "codex mcp add bridge --env UAB_SESSION_TOKEN=<token> --env UAB_SESSION_ID={} -- {} --mcp-stdio --port {}",
                session.id, exe_path, port
            ));
            let used_cli = if !dry_run {
                find_binary_in_path("codex").and_then(|bin| try_run_cli_mcp_add(&bin, &cli_args))
            } else {
                None
            };
            if let Some(msg) = used_cli {
                actions.push(msg);
            } else {
                let toml_block = format!(
                    "[mcp_servers.bridge]\ncommand = \"{}\"\nargs = [\"--mcp-stdio\", \"--port\", \"{}\"]\n\n[mcp_servers.bridge.env]\nUAB_SESSION_TOKEN = \"{}\"\nUAB_SESSION_ID = \"{}\"\n",
                    exe_path.replace('\\', "\\\\").replace('"', "\\\""),
                    port,
                    session.token,
                    session.id
                );
                actions.push(upsert_toml_mcp_section(
                    &cfg,
                    "[mcp_servers.bridge]",
                    &toml_block,
                    dry_run,
                )?);
            }
        }
        "grok" => {
            let cfg = config_path_for(norm, &home).unwrap();
            let cli_args = vec![
                "mcp".into(),
                "add".into(),
                "bridge".into(),
                "-s".into(),
                "user".into(),
                "-e".into(),
                format!("UAB_SESSION_TOKEN={}", session.token),
                "-e".into(),
                format!("UAB_SESSION_ID={}", session.id),
                "--".into(),
                exe_path.clone(),
                "--mcp-stdio".into(),
                "--port".into(),
                port.to_string(),
            ];
            cli_command_hint = Some(format!(
                "grok mcp add bridge -s user -e UAB_SESSION_TOKEN=<token> -e UAB_SESSION_ID={} -- {} --mcp-stdio --port {}",
                session.id, exe_path, port
            ));
            let used_cli = if !dry_run {
                find_binary_in_path("grok").and_then(|bin| try_run_cli_mcp_add(&bin, &cli_args))
            } else {
                None
            };
            if let Some(msg) = used_cli {
                actions.push(msg);
            } else {
                let toml_block = format!(
                    "[mcp.servers.bridge]\ncommand = \"{}\"\nargs = [\"--mcp-stdio\", \"--port\", \"{}\"]\n\n[mcp.servers.bridge.env]\nUAB_SESSION_TOKEN = \"{}\"\nUAB_SESSION_ID = \"{}\"\n",
                    exe_path.replace('\\', "\\\\").replace('"', "\\\""),
                    port,
                    session.token,
                    session.id
                );
                actions.push(upsert_toml_mcp_section(
                    &cfg,
                    "[mcp.servers.bridge]",
                    &toml_block,
                    dry_run,
                )?);
            }
        }
        "goose" => {
            let cfg = config_path_for(norm, &home).unwrap();
            actions.push(upsert_goose_yaml(
                &cfg,
                &exe_path,
                port,
                &session.token,
                &session.id,
                dry_run,
            )?);
        }
        "chatgpt" => {
            actions.push(format!(
                "ChatGPT Connector URL: http://127.0.0.1:{}/mcp (Header: X-UAB-Session-Token). For local ChatGPT Plus/Pro CLI execution, also connect `codex`.",
                port
            ));
            cli_command_hint = Some(format!("bridge connect codex --port {}", port));
        }
        "aside" => {
            let cmd_line = format!("{} --mcp-stdio --port {}", exe_path, port);
            actions.push(format!("Aside Connector Command: {}", cmd_line));
            cli_command_hint = Some(cmd_line);
        }
        _ => {}
    }

    Ok(ConnectAgentOutcome {
        ok: true,
        agent: norm.to_string(),
        display_name: spec.name.to_string(),
        dry_run,
        session_id: session.id.clone(),
        session_name: session.name.clone(),
        permission_mode: session.permission_mode.as_str().to_string(),
        token_prefix: format!("{}...", session.token.chars().take(12).collect::<String>()),
        actions,
        stdio_snippet: json!({ "mcpServers": { "bridge": stdio_entry } }),
        http_snippet: http_entry,
        cli_command_hint,
    })
}

pub fn run_connect(store: &Store, agent: &str, port: u16, dry_run: bool) -> Result<()> {
    let outcome = connect_agent(store, agent, port, dry_run)?;
    println!("{}", serde_json::to_string_pretty(&outcome)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_agent_aliases_and_merges_configs_safely() {
        assert_eq!(resolve_agent_id("claude"), Some("claude-code"));
        assert_eq!(resolve_agent_id("grok-bot"), Some("grok"));
        assert_eq!(resolve_agent_id("grok-cli"), Some("grok"));
        assert_eq!(resolve_agent_id("gemini"), Some("gemini-cli"));
        assert_eq!(resolve_agent_id("chatgpt"), Some("chatgpt"));
        assert_eq!(resolve_agent_id("openai"), Some("codex"));
        assert_eq!(resolve_agent_id("copilot"), Some("vscode"));
        assert_eq!(resolve_agent_id("roo"), Some("cline"));
        assert_eq!(resolve_agent_id("opencode"), Some("opencode"));
        assert_eq!(resolve_agent_id("unknown-xyz"), None);

        let dir = std::env::temp_dir().join(format!(
            "bridge-connect-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // JSON merge preserves existing servers and writes .bak
        let json_path = dir.join("mcp.json");
        std::fs::write(&json_path, r#"{"mcpServers":{"existing":{"command":"foo"}}}"#).unwrap();
        let msg = merge_json_section(
            &json_path,
            "mcpServers",
            "bridge",
            json!({"command": "bridge", "args": ["--mcp-stdio"]}),
            false,
        )
        .unwrap();
        assert!(msg.contains("updated"));
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed["mcpServers"]["existing"]["command"], "foo");
        assert_eq!(parsed["mcpServers"]["bridge"]["command"], "bridge");
        assert!(json_path.with_extension("json.bak").exists());

        // TOML upsert preserves other sections and replaces prior bridge block cleanly
        let toml_path = dir.join("config.toml");
        std::fs::write(
            &toml_path,
            "model = \"grok-4\"\n\n[mcp.servers.bridge]\ncommand = \"old\"\n\n[mcp.servers.bridge.env]\nUAB_SESSION_ID = \"old\"\n\n[ui]\ntheme = \"dark\"\n",
        )
        .unwrap();
        upsert_toml_mcp_section(
            &toml_path,
            "[mcp.servers.bridge]",
            "[mcp.servers.bridge]\ncommand = \"new-bridge\"\n",
            false,
        )
        .unwrap();
        let toml_after = std::fs::read_to_string(&toml_path).unwrap();
        assert!(toml_after.contains("model = \"grok-4\""));
        assert!(toml_after.contains("theme = \"dark\""));
        assert!(toml_after.contains("command = \"new-bridge\""));
        assert!(!toml_after.contains("command = \"old\""));

        // Catalog returns all 15 agents and never leaks raw tokens
        let store = Store::open_in_memory().unwrap();
        let catalog = list_agent_catalog(&store).unwrap();
        assert_eq!(catalog.len(), 15);
        assert!(catalog.iter().any(|c| c.id == "grok" && c.supports_subscription_cli));
        assert!(catalog.iter().any(|c| c.id == "claude-code" && c.supports_subscription_cli));
        assert!(catalog.iter().any(|c| c.id == "codex" && c.supports_subscription_cli));
        assert!(catalog.iter().any(|c| c.id == "gemini-cli" && c.supports_subscription_cli));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
