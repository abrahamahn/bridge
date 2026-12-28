use anyhow::{Context, Result, anyhow};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use std::path::Path;

pub fn print_cli_help() {
    println!(
        r#"Bridge — Local-First Universal Agent Browser Core & CLI

Usage:
  bridge serve [--host 127.0.0.1] [--port 4890] [--disconnect-on-exit] [--relay-upstream URL | --no-relay] [--relay-data-dir DIR]
  bridge mcp                                        Run MCP server over stdio JSON-RPC
  bridge native-host [--port 4890]                  Chrome MV3 Native Messaging host bridge
  bridge doctor [--port 4890]                       Run local security & health diagnostics
  bridge connect <agent> [--port 4890] [--dry-run]  Auto-connect an agent program via MCP:
                                                    claude-code, claude-desktop, codex, chatgpt,
                                                    grok, gemini-cli, antigravity, aside, opencode,
                                                    cursor, windsurf, vscode, cline, zed, goose
  bridge agents [--port 4890]                       List all 15 agent programs & live detection status
  bridge models [--port 4890]                       List subscription CLIs, MCP brains & BYO providers
  bridge ask <provider> "<prompt>" [--model M] [--tab] [--port 4890]
                                                    Run a prompt using a subscription CLI, MCP brain, or BYO API
  bridge status [--port 4890]                       Inspect running Bridge Core status
  bridge nodes [--port 4890]                        List local and paired mesh nodes
  bridge kill [--reason "..."] [--port 4890]        Trip emergency global kill switch
  bridge resume [--port 4890]                       Reset emergency kill switch
  bridge task list [--port 4890]                    List tracked autonomous tasks
  bridge task status <task-id> [--port 4890]        Inspect steps & state of a task
  bridge task run "<goal>" [--mode guard|ask|auto] [--node local] [--cap 2.00] [--replay] [--port 4890]
  bridge task steer <task-id> [--pause|--resume|--cancel] [--note "..."] [--port 4890]
"#
    );
}

fn parse_flag_val(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Dispatches client-side control subcommands against a running Bridge Core instance using
/// the local `0600` `admin.token`. Returns `Ok(true)` if a subcommand was handled.
pub async fn maybe_run_client_subcommand(
    args: &[String],
    host: &str,
    port: u16,
    admin_token: &str,
    _data_dir: &Path,
) -> Result<bool> {
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        return Ok(false);
    };

    if matches!(cmd, "help" | "--help" | "-h") {
        print_cli_help();
        return Ok(true);
    }

    if !matches!(cmd, "status" | "nodes" | "kill" | "resume" | "task" | "agents" | "models" | "ask") {
        return Ok(false);
    }

    let base = format!("http://{}:{}", host, port);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let auth_val = format!("Bearer {}", admin_token);

    match cmd {
        "agents" => {
            let resp: Value = client
                .get(format!("{}/api/agents/catalog", base))
                .header(AUTHORIZATION, &auth_val)
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "models" => {
            let resp: Value = client
                .get(format!("{}/api/models/providers", base))
                .header(AUTHORIZATION, &auth_val)
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "ask" => {
            let provider = args
                .get(2)
                .filter(|s| !s.starts_with("--"))
                .cloned()
                .ok_or_else(|| {
                    anyhow!("Usage: bridge ask <claude-code|codex|grok|gemini-cli|api:grok|...> \"<prompt>\" [--model M] [--tab]")
                })?;
            let prompt = args
                .get(3)
                .filter(|s| !s.starts_with("--"))
                .cloned()
                .or_else(|| parse_flag_val(args, "--prompt"))
                .ok_or_else(|| anyhow!("Prompt text is required."))?;
            let model = parse_flag_val(args, "--model");
            let attach_tab = args.iter().any(|a| a == "--tab");
            let thread_id = parse_flag_val(args, "--thread");
            let resp: Value = client
                .post(format!("{}/api/agent/chat", base))
                .header(AUTHORIZATION, &auth_val)
                .header(CONTENT_TYPE, "application/json")
                .json(&json!({
                    "providerId": provider,
                    "prompt": prompt,
                    "model": model,
                    "attachActiveTab": attach_tab,
                    "threadId": thread_id
                }))
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "status" => {
            let resp: Value = client
                .get(format!("{}/api/status", base))
                .header(AUTHORIZATION, &auth_val)
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "nodes" => {
            let resp: Value = client
                .get(format!("{}/api/nodes", base))
                .header(AUTHORIZATION, &auth_val)
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "kill" => {
            let reason = parse_flag_val(args, "--reason")
                .unwrap_or_else(|| "CLI emergency kill switch".to_string());
            let resp: Value = client
                .post(format!("{}/api/kill-switch/trip", base))
                .header(AUTHORIZATION, &auth_val)
                .header(CONTENT_TYPE, "application/json")
                .json(&json!({ "reason": reason }))
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "resume" => {
            let resp: Value = client
                .post(format!("{}/api/kill-switch/reset", base))
                .header(AUTHORIZATION, &auth_val)
                .header(CONTENT_TYPE, "application/json")
                .json(&json!({}))
                .send()
                .await
                .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(true)
        }
        "task" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "list" => {
                    let resp: Value = client
                        .get(format!("{}/api/tasks", base))
                        .header(AUTHORIZATION, &auth_val)
                        .send()
                        .await
                        .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
                "status" => {
                    let tid = args
                        .get(3)
                        .ok_or_else(|| anyhow!("Usage: bridge task status <task-id>"))?;
                    let resp: Value = client
                        .get(format!("{}/api/tasks/{}/steps", base, tid))
                        .header(AUTHORIZATION, &auth_val)
                        .send()
                        .await
                        .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
                "run" => {
                    let goal = args
                        .get(3)
                        .filter(|s| !s.starts_with("--"))
                        .cloned()
                        .or_else(|| parse_flag_val(args, "--goal"))
                        .ok_or_else(|| anyhow!("Usage: bridge task run \"<goal>\""))?;
                    let mode = parse_flag_val(args, "--mode").unwrap_or_else(|| "ask".into());
                    let node = parse_flag_val(args, "--node").unwrap_or_else(|| "local".into());
                    // G11: Reject non-local nodes explicitly until iroh remote transport is enabled
                    if !node.trim().eq_ignore_ascii_case("local") {
                        anyhow::bail!(
                            "REMOTE_NODE_UNSUPPORTED: Remote node execution (\"{}\") over iroh is not enabled yet; use --node local.",
                            node.trim()
                        );
                    }
                    let cap: f64 = parse_flag_val(args, "--cap")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(2.0);
                    let replay = args.iter().any(|a| a == "--replay");
                    let session_id = parse_flag_val(args, "--session")
                        .unwrap_or_else(|| "cli-operator".into());
                    let resp: Value = client
                        .post(format!("{}/api/tasks", base))
                        .header(AUTHORIZATION, &auth_val)
                        .header(CONTENT_TYPE, "application/json")
                        .json(&json!({
                            "sessionId": session_id,
                            "goal": goal,
                            "autonomyMode": mode,
                            "nodeName": node,
                            "costCapUsd": cap,
                            "recordReplay": replay
                        }))
                        .send()
                        .await
                        .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
                "steer" => {
                    let tid = args
                        .get(3)
                        .ok_or_else(|| anyhow!("Usage: bridge task steer <task-id> [--pause|--resume|--cancel] [--note \"...\"]"))?;
                    let status = if args.iter().any(|a| a == "--pause") {
                        Some("paused")
                    } else if args.iter().any(|a| a == "--resume") {
                        Some("running")
                    } else if args.iter().any(|a| a == "--cancel") {
                        Some("cancelled")
                    } else {
                        None
                    };
                    let note = parse_flag_val(args, "--note");
                    let resp: Value = client
                        .post(format!("{}/api/tasks/{}/steer", base, tid))
                        .header(AUTHORIZATION, &auth_val)
                        .header(CONTENT_TYPE, "application/json")
                        .json(&json!({ "status": status, "note": note }))
                        .send()
                        .await
                        .with_context(|| format!("Could not reach Bridge Core on {}", base))?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
                other => {
                    anyhow::bail!("Unknown `bridge task` subcommand: {}", other);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}
