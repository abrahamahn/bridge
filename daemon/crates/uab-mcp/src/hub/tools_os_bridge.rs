#[allow(unused_imports)]
use super::*;

impl UniversalMcpHub {
    #[allow(clippy::too_many_arguments, unused_variables, unused_mut)]
    pub(super) async fn dispatch_os_and_bridge_tool(
        &self,
        session: &AgentSession,
        tool_name: &str,
        args: &Value,
        args_hash: &str,
        task_id_ref: Option<&str>,
        peeked_grants: &mut Vec<PendingMcpCallRecord>,
        peeked_hard_stop: &mut Option<(String, String, CheckoutState)>,
        ask_mode_granted: bool,
        ask_mode_ungranted: bool,
        created_approval_id: &mut Option<String>,
        ask_mode_position_hint: &mut Option<String>,
    ) -> Result<Value> {
        match tool_name {
                "os_fs_read" => {
                    let p = req_str(args, "path")?;
                    let max_b = args
                        .get("maxBytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(65_536) as usize;
                    let content = self.os.fs_read(session, Path::new(p), max_b)?;
                    Ok(json!({ "path": p, "content": content }))
                }
                "os_fs_write" => {
                    let p = req_str(args, "path")?;
                    let content = req_str(args, "content")?;
                    // G97: Resolve canonical path and enforce kill switch, allow_os_fs, S2 hard
                    // denylist, allowed_paths, and Guard mode BEFORE checking code-exec approval.
                    let resolved_path = self
                        .policy
                        .authorize_fs(session, "os_fs_write", Path::new(p), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if session.permission_mode == uab_core::PermissionMode::Guard {
                        let reason = format!(
                            "SCOPE_DENIED: Session \"{}\" is in Guard (read-only) mode; \"os_fs_write\" ({}) is blocked",
                            session.name,
                            resolved_path.display()
                        );
                        let _ = self.store.record_audit(
                            "policy_denied",
                            Some(&session.id),
                            Some("os_fs_write"),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    // G97: Files that can execute code (git hooks/config, .vscode/*, .envrc,
                    // .husky/*, package.json scripts, CI workflows, build scripts, shell dotfiles)
                    // ALWAYS require explicit single-use desktop human approval in ALL modes
                    // (including Auto, even when allow_os_shell == false)!
                    if let Some(exec_reason) =
                        uab_core::classify_code_exec_write_path(&resolved_path, content)
                    {
                        let resolved_str = resolved_path.display().to_string();
                        let bound_hash = PolicyEngine::canonical_mcp_args_hash(&json!({
                            "path": resolved_str,
                            "contentSha256": uab_core::sha256_hex(content),
                        }));
                        if self
                            .policy
                            .peek_mcp_once(
                                &session.id,
                                "__code_exec_write__",
                                "os_fs_write",
                                "code_exec_write",
                                &bound_hash,
                            )
                            .is_some()
                        {
                            peeked_grants.push(PendingMcpCallRecord {
                                session_id: session.id.clone(),
                                connector_name: "__code_exec_write__".to_string(),
                                tool_name: "os_fs_write".to_string(),
                                schema_hash: "code_exec_write".to_string(),
                                args_hash: bound_hash,
                            });
                        } else {
                            let apr_id_out = if let Some(existing_id) = self
                                .store
                                .find_open_pending_mcp_call(
                                    &session.id,
                                    "__code_exec_write__",
                                    "os_fs_write",
                                    "code_exec_write",
                                    &bound_hash,
                                    MCP_APPROVAL_TTL_SECS,
                                )
                                .ok()
                                .flatten()
                            {
                                existing_id
                            } else {
                                let (_, full_args) = build_structured_args_fields(
                                    &self.vault,
                                    &self.ide_guard,
                                    args,
                                );
                                let fname = resolved_path
                                    .file_name()
                                    .and_then(|f| f.to_str())
                                    .unwrap_or(&resolved_str);
                                let session_display = if session.name.trim().is_empty() {
                                    session.id.clone()
                                } else {
                                    session.name.clone()
                                };
                                let safe_content = self
                                    .ide_guard
                                    .redact_secret(&self.vault.redact_text(content));
                                let total_chars = safe_content.chars().count();
                                let preview_limit = 4000usize;
                                let (preview_val, preview_truncated) = if total_chars > preview_limit
                                {
                                    let head: String =
                                        safe_content.chars().take(preview_limit).collect();
                                    (
                                        format!(
                                            "{}\n… [truncated {} more chars; see Details]",
                                            head,
                                            total_chars - preview_limit
                                        ),
                                        true,
                                    )
                                } else {
                                    (safe_content, false)
                                };
                                let action_txt = "Write code-executing file".to_string();
                                let fields = vec![
                                    ApprovalField {
                                        key: "action".into(),
                                        value: action_txt.clone(),
                                        truncated: false,
                                        total_chars: action_txt.chars().count(),
                                        priority: true,
                                    },
                                    ApprovalField {
                                        key: "path".into(),
                                        value: resolved_str.clone(),
                                        truncated: false,
                                        total_chars: resolved_str.chars().count(),
                                        priority: true,
                                    },
                                    ApprovalField {
                                        key: "reason".into(),
                                        value: exec_reason.to_string(),
                                        truncated: false,
                                        total_chars: exec_reason.chars().count(),
                                        priority: true,
                                    },
                                    ApprovalField {
                                        key: "message".into(),
                                        value: preview_val,
                                        truncated: preview_truncated,
                                        total_chars,
                                        priority: true,
                                    },
                                    ApprovalField {
                                        key: "session".into(),
                                        value: session_display.clone(),
                                        truncated: false,
                                        total_chars: session_display.chars().count(),
                                        priority: true,
                                    },
                                ];
                                let detail = format!(
                                    "CODE_EXEC_WRITE_APPROVAL_REQUIRED: Writing \"{}\" ({}) requires explicit desktop approval in every mode (including {}).",
                                    resolved_str,
                                    exec_reason,
                                    session.permission_mode.as_str()
                                );
                                if let Ok(apr) = self.store.create_approval_structured(
                                    &session.id,
                                    "code_exec_write",
                                    &format!("Write executable file: {}", fname),
                                    &detail,
                                    Some(fields),
                                    Some(full_args),
                                ) {
                                    let _ = self.store.save_pending_mcp_call(
                                        &apr.id,
                                        &PendingMcpCallRecord {
                                            session_id: session.id.clone(),
                                            connector_name: "__code_exec_write__".to_string(),
                                            tool_name: "os_fs_write".to_string(),
                                            schema_hash: "code_exec_write".to_string(),
                                            args_hash: bound_hash,
                                        },
                                    );
                                    // G26: Bundle Ask-mode grant so Ask sessions only approve ONCE!
                                    if ask_mode_ungranted {
                                        let _ = self.store.add_pending_extra_grant(
                                            &apr.id,
                                            &PendingMcpCallRecord {
                                                session_id: session.id.clone(),
                                                connector_name: "__builtin__".to_string(),
                                                tool_name: "os_fs_write".to_string(),
                                                schema_hash: "ask_mode".to_string(),
                                                args_hash: args_hash.to_string(),
                                            },
                                        );
                                    }
                                    self.emit(
                                        "approval:created",
                                        serde_json::to_value(&apr).unwrap(),
                                    );
                                    apr.id
                                } else {
                                    String::new()
                                }
                            };
                            let reason = format!(
                                "CODE_EXEC_WRITE_APPROVAL_REQUIRED: Writing \"{}\" ({}) requires explicit desktop human approval in every mode (including {}). [approvalId={}]",
                                resolved_str,
                                exec_reason,
                                session.permission_mode.as_str(),
                                apr_id_out
                            );
                            let _ = self.store.record_audit(
                                "code_exec_write_blocked",
                                Some(&session.id),
                                Some("os_fs_write"),
                                false,
                                &reason,
                            );
                            if !apr_id_out.is_empty() {
                                *created_approval_id = Some(apr_id_out);
                            }
                            anyhow::bail!(reason);
                        }
                    }
                    // H-5: Consume single-use Ask / code-exec grants BEFORE writing so a failed write
                    // cannot keep its grant and concurrent calls cannot double-execute!
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let written = self.os.fs_write(session, Path::new(p), content)?;
                    Ok(json!({ "written": written.display().to_string(), "bytes": content.len() }))
                }
                "os_fs_list" => {
                    let p = req_str(args, "path")?;
                    let depth = args.get("maxDepth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
                    let entries = self.os.fs_list(session, Path::new(p), depth, 150)?;
                    Ok(json!({ "entries": entries }))
                }
                "os_fs_search" => {
                    let p = req_str(args, "path")?;
                    let q = req_str(args, "query")?;
                    let matches = self.os.fs_search(session, Path::new(p), q, 80)?;
                    Ok(json!({ "matches": matches }))
                }
                "os_shell_run" => {
                    let cmd = req_str(args, "command")?;
                    let target = str_arg(args, "target").unwrap_or("wsl");
                    let cwd = str_arg(args, "cwd");
                    let timeout = args
                        .get("timeoutSecs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(30);
                    let dry_run = args
                        .get("dryRun")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    match self
                        .os
                        .shell_run_with_options(session, cmd, target, cwd, timeout, dry_run)
                        .await
                    {
                        Ok(out) => Ok(serde_json::to_value(out)?),
                        Err(err) => {
                            let err_str = err.to_string();
                            // S1 + G18 + G133: Create a structured per-command approval card bound
                            // to the exact command while redacting any Vault or IDE secrets from
                            // card detail, fields, and fullArgs!
                            if err_str.contains("OS_SHELL_APPROVAL_REQUIRED") {
                                let safe_cmd = self
                                    .ide_guard
                                    .redact_secret(&self.vault.redact_text(cmd));
                                let (mut shell_fields, shell_full) = build_structured_args_fields(
                                    &self.vault,
                                    &self.ide_guard,
                                    args,
                                );
                                if self.vault.contains_secret(cmd)
                                    || self.ide_guard.contains_secret(cmd)
                                {
                                    let warn_msg = "Command contains a saved Vault or IDE secret (redacted on this card).";
                                    shell_fields.push(ApprovalField {
                                        key: "critic".into(),
                                        value: warn_msg.to_string(),
                                        truncated: false,
                                        total_chars: warn_msg.chars().count(),
                                        priority: true,
                                    });
                                }
                                if let Ok(apr) = self.store.create_approval_structured(
                                    &session.id,
                                    "shell_command",
                                    &format!("Approve shell command ({})", target),
                                    &format!("Exact command: {}", safe_cmd),
                                    Some(shell_fields),
                                    Some(shell_full),
                                ) {
                                    self.pending_shell_commands
                                        .lock()
                                        .unwrap()
                                        .insert(apr.id.clone(), (session.id.clone(), cmd.to_string()));
                                    *created_approval_id = Some(apr.id.clone());
                                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                                    anyhow::bail!("{} [approvalId={}]", err_str, apr.id);
                                }
                            }
                            Err(err)
                        }
                    }
                }
                "os_win_list" => {
                    let wins = self.os.list_windows(session).await?;
                    Ok(json!({ "windows": wins }))
                }
                "os_win_focus" => {
                    let q = req_str(args, "titleContains")?;
                    // R16: Notify connected Control Center / Side Panel UIs so Approve buttons pause during UIA
                    self.emit(
                        "os_win:active",
                        json!({ "sessionId": session.id, "tool": "os_win_focus", "lockMs": 5000 }),
                    );
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let focused = self.os.focus_window(session, q).await?;
                    Ok(json!({ "focused": focused }))
                }
                "os_desktop_screenshot" => {
                    let b64 = self.os.desktop_screenshot(session).await?;
                    Ok(json!({ "mimeType": "image/png", "base64Length": b64.len(), "data": b64 }))
                }

                // 4. Built-in Peer-to-Peer Bridge & Human Approval tools
                "bridge_list_peers" => {
                    let mut peers = Vec::new();
                    for pid in &session.peer_session_ids {
                        if let Ok(Some(p)) = self.store.get_session_by_id(pid) {
                            peers.push(json!({
                                "id": p.id,
                                "name": p.name,
                                "status": p.status
                            }));
                        }
                    }
                    Ok(json!({ "sessionId": session.id, "peers": peers }))
                }
                "bridge_list_model_providers" => {
                    let ext_tools = self.approved_external_tools(Some(session)).await;
                    let mcp_models: Vec<Value> = ext_tools
                        .into_iter()
                        .filter(|t| {
                            let l = t.original_name.to_ascii_lowercase();
                            l.contains("chat")
                                || l.contains("ask")
                                || l.contains("prompt")
                                || l.contains("complete")
                                || l.contains("model")
                                || l.contains("grok")
                                || l.contains("claude")
                                || l.contains("gpt")
                                || l.contains("gemini")
                        })
                        .map(|t| {
                            json!({
                                "id": format!("mcp:{}:{}", t.connector_name, t.original_name),
                                "connector": t.connector_name,
                                "tool": t.original_name,
                                "description": t.raw_description
                            })
                        })
                        .collect();
                    let byo: Vec<Value> = [
                        uab_core::LlmProviderKind::Anthropic,
                        uab_core::LlmProviderKind::OpenAi,
                        uab_core::LlmProviderKind::Grok,
                        uab_core::LlmProviderKind::Gemini,
                        uab_core::LlmProviderKind::OpenRouter,
                        uab_core::LlmProviderKind::Ollama,
                    ]
                    .into_iter()
                    .map(|k| {
                        let base = k.default_base_url();
                        let has_vault = self
                            .vault
                            .resolve_for_fill(&format!("llm:{}", k.as_str()), base, "secret")
                            .is_ok();
                        let has_env = k
                            .env_key_name()
                            .and_then(|e| std::env::var(e).ok())
                            .is_some_and(|v| !v.trim().is_empty());
                        json!({
                            "id": k.as_str(),
                            "defaultModel": k.default_chat_model(),
                            "configured": k == uab_core::LlmProviderKind::Ollama || has_vault || has_env
                        })
                    })
                    .collect();
                    Ok(json!({
                        "byoProviders": byo,
                        "mcpModelTools": mcp_models,
                        "subscriptionCliHint": "Use Bridge Browser Agent Chat or POST /api/agent/chat for local subscription CLIs (claude-code, codex, grok, gemini-cli, opencode, aside)."
                    }))
                }
                "bridge_ask_model" => {
                    let prov_raw = req_str(args, "provider")?;
                    let prompt_txt = req_str(args, "prompt")?;
                    let model_opt = str_arg(args, "model").map(str::to_string);
                    if let Some(rest) = prov_raw.strip_prefix("mcp:") {
                        let mut parts = rest.splitn(2, ':');
                        let conn_name = parts.next().unwrap_or("");
                        let orig_tool = parts.next().unwrap_or("");
                        if conn_name.is_empty() || orig_tool.is_empty() {
                            anyhow::bail!("Invalid mcp provider format; expected mcp:<connector>:<tool>");
                        }
                        let mut call_args = json!({ "prompt": prompt_txt, "message": prompt_txt });
                        if let Some(ref m) = model_opt {
                            call_args["model"] = json!(m);
                        }
                        // G3: Route through the exact same R9 pin-checked external invocation helper.
                        let raw_res = self
                            .invoke_pinned_external_tool(
                                session,
                                conn_name,
                                orig_tool,
                                call_args,
                                created_approval_id,
                            )
                            .await?;
                        let fenced = fence_untrusted_data(
                            &format!("mcp:{}:{}", conn_name, orig_tool),
                            "MCP_MODEL",
                            &raw_res,
                            None,
                        );
                        return Ok(json!({
                            "content": [{ "type": "text", "text": fenced }],
                            "isError": false
                        }));
                    }
                    // G22: NEVER accept `baseUrl` from agent arguments! Resolve endpoint ONLY from
                    // operator-saved providers in SQLite or the provider's canonical default URL.
                    if args.get("baseUrl").is_some() || args.get("base_url").is_some() {
                        let _ = self.store.record_audit(
                            "ask_model_baseurl_rejected",
                            Some(&session.id),
                            Some("bridge_ask_model"),
                            false,
                            "Rejected agent-supplied baseUrl override in bridge_ask_model (G22)",
                        );
                        anyhow::bail!(
                            "BASE_URL_OVERRIDE_FORBIDDEN: Agents cannot supply baseUrl to bridge_ask_model; configure custom endpoints in Settings -> Models."
                        );
                    }
                    let raw_provider_id = prov_raw.strip_prefix("api:").unwrap_or(prov_raw);
                    let saved_prov = self
                        .store
                        .get_model_provider(prov_raw)
                        .ok()
                        .flatten()
                        .or_else(|| self.store.get_model_provider(raw_provider_id).ok().flatten());
                    let (kind, base, saved_default_model, saved_id) = if let Some(ref sp) = saved_prov
                    {
                        if !sp.enabled {
                            anyhow::bail!("Saved model provider \"{}\" is disabled", sp.id);
                        }
                        let k = match sp.kind.as_str() {
                            "ollama" => uab_core::LlmProviderKind::Ollama,
                            "lmstudio" | "openai_compatible" | "kimi" => {
                                uab_core::LlmProviderKind::OpenAiCompatible
                            }
                            other => uab_core::LlmProviderKind::parse(other)
                                .unwrap_or(uab_core::LlmProviderKind::OpenAiCompatible),
                        };
                        let b = sp
                            .base_url
                            .clone()
                            .filter(|u| !u.trim().is_empty())
                            .unwrap_or_else(|| k.default_base_url().to_string());
                        (k, b, sp.default_model.clone(), Some(sp.id.clone()))
                    } else {
                        let k = uab_core::LlmProviderKind::parse(raw_provider_id).ok_or_else(
                            || {
                                anyhow::anyhow!(
                                    "Unsupported provider \"{}\". Supported: grok, openai, anthropic, gemini, openrouter, ollama, saved provider ID, or mcp:<connector>:<tool>",
                                    prov_raw
                                )
                            },
                        )?;
                        (k, k.default_base_url().to_string(), None, None)
                    };
                    let model = model_opt
                        .or(saved_default_model)
                        .unwrap_or_else(|| kind.default_chat_model().to_string());

                    // G4 + G22: Kill switch, sensitive-data egress check, spend-cap check, and mode gating!
                    self.policy
                        .kill_switch()
                        .check()
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;

                    // Block prompts containing Blind Vault secrets in ALL modes (including local)
                    if self.vault.contains_secret(prompt_txt)
                        || self.vault.redact_text(prompt_txt) != prompt_txt
                    {
                        let reason = format!(
                            "SENSITIVE_EGRESS_BLOCKED: Refused bridge_ask_model to {} because prompt contains a Blind Vault secret.",
                            kind.as_str()
                        );
                        let _ = self.store.record_audit(
                            "ask_model_egress_blocked",
                            Some(&session.id),
                            Some("bridge_ask_model"),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }

                    // Enforce active/paused task spend cap & token/call caps BEFORE incurring external model spend (G4 + G5)
                    let active_budget_task = match task_id_ref {
                        Some(tid) => self.store.get_task(tid).ok().flatten(),
                        None => self
                            .store
                            .list_tasks(50)
                            .ok()
                            .and_then(|tasks| {
                                tasks.into_iter().find(|t| {
                                    t.session_id == session.id
                                        && matches!(t.status.as_str(), "running" | "paused")
                                })
                            }),
                    };
                    if let Some(ref latest_task) = active_budget_task {
                        if latest_task.spent_usd >= latest_task.cost_cap_usd {
                            anyhow::bail!(
                                "COST_CAP_EXCEEDED: Task {} has spent ${:.4} (cap ${:.4}); refusing bridge_ask_model.",
                                latest_task.id,
                                latest_task.spent_usd,
                                latest_task.cost_cap_usd
                            );
                        }
                        if latest_task.tokens_used >= 100_000 {
                            anyhow::bail!(
                                "TOKEN_CAP_EXCEEDED: Task {} reached token cap ({} / 100000); refusing bridge_ask_model.",
                                latest_task.id,
                                latest_task.tokens_used
                            );
                        }
                        if latest_task.step_count >= latest_task.max_steps {
                            anyhow::bail!(
                                "STEP_CAP_EXCEEDED: Task {} reached maxSteps ({}/{}); refusing bridge_ask_model.",
                                latest_task.id,
                                latest_task.step_count,
                                latest_task.max_steps
                            );
                        }
                    }

                    // G22: Parse URL and check EXACT host (NEVER starts_with — `http://127.0.0.1.evil.test` MUST NOT pass!).
                    let parsed_base = parse_safe_http_url(&base)
                        .map_err(|e| anyhow::anyhow!("Invalid provider endpoint URL: {}", e))?;
                    let exact_host = parsed_base.host_str().unwrap_or("");
                    let is_local_endpoint = kind == uab_core::LlmProviderKind::Ollama
                        && matches!(exact_host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
                    if !is_local_endpoint {
                        match session.permission_mode {
                            uab_core::PermissionMode::Guard => {
                                let reason = format!(
                                    "BRIDGE_ASK_MODEL_GUARD_BLOCKED: Session \"{}\" is in Guard (read-only) mode; external LLM egress to {} ({}) is blocked.",
                                    session.name,
                                    kind.as_str(),
                                    base
                                );
                                let _ = self.store.record_audit(
                                    "ask_model_guard_blocked",
                                    Some(&session.id),
                                    Some("bridge_ask_model"),
                                    false,
                                    &reason,
                                );
                                anyhow::bail!(reason);
                            }
                            uab_core::PermissionMode::Ask | uab_core::PermissionMode::Auto => {
                                let prompt_hash = sha256_hex(prompt_txt);
                                // G22: Bind approval strictly to model + exact endpoint URL + prompt hash!
                                let target_binding = format!("{}@{}", model, base);
                                if let Some(apr_id) = self.policy.consume_mcp_once(
                                    &session.id,
                                    "api_model",
                                    kind.as_str(),
                                    &target_binding,
                                    &prompt_hash,
                                ) {
                                    let _ = self.store.record_audit(
                                        "ask_model_approval_consumed",
                                        Some(&session.id),
                                        Some("bridge_ask_model"),
                                        true,
                                        &format!(
                                            "Consumed single-use LLM egress approvalId={} provider={} model={} endpoint={}",
                                            apr_id,
                                            kind.as_str(),
                                            model,
                                            base
                                        ),
                                    );
                                } else {
                                    let preview = truncate_with_notice(
                                        &self.vault.redact_text(prompt_txt),
                                        300,
                                    );
                                    let detail = format!(
                                        "Provider: {} | Model: {} | Endpoint: {} | PromptHash: {} | Prompt: {}",
                                        kind.as_str(),
                                        model,
                                        base,
                                        &prompt_hash[..12],
                                        preview
                                    );
                                    let apr_id_out = if let Some(existing_id) = self
                                        .store
                                        .find_open_pending_mcp_call(
                                            &session.id,
                                            "api_model",
                                            kind.as_str(),
                                            &target_binding,
                                            &prompt_hash,
                                            MCP_APPROVAL_TTL_SECS,
                                        )
                                        .ok()
                                        .flatten()
                                    {
                                        existing_id
                                    } else if let Ok(apr) = self.store.create_approval_structured(
                                        &session.id,
                                        "llm_egress",
                                        &format!("Approve LLM call ({}/{})", kind.as_str(), model),
                                        &detail,
                                        Some(vec![
                                            ApprovalField {
                                                key: "provider".into(),
                                                value: kind.as_str().to_string(),
                                                truncated: false,
                                                total_chars: kind.as_str().chars().count(),
                                                priority: true,
                                            },
                                            ApprovalField {
                                                key: "model".into(),
                                                value: model.clone(),
                                                truncated: false,
                                                total_chars: model.chars().count(),
                                                priority: true,
                                            },
                                            ApprovalField {
                                                key: "endpoint".into(),
                                                value: base.clone(),
                                                truncated: false,
                                                total_chars: base.chars().count(),
                                                priority: true,
                                            },
                                            ApprovalField {
                                                key: "prompt".into(),
                                                value: preview.clone(),
                                                truncated: prompt_txt.chars().count() > 300,
                                                total_chars: prompt_txt.chars().count(),
                                                priority: false,
                                            },
                                        ]),
                                        Some(self.vault.redact_text(prompt_txt)),
                                    ) {
                                        let _ = self.store.save_pending_mcp_call(
                                            &apr.id,
                                            &PendingMcpCallRecord {
                                                session_id: session.id.clone(),
                                                connector_name: "api_model".into(),
                                                tool_name: kind.as_str().into(),
                                                schema_hash: target_binding.clone(),
                                                args_hash: prompt_hash.clone(),
                                            },
                                        );
                                        self.emit(
                                            "approval:created",
                                            serde_json::to_value(&apr).unwrap(),
                                        );
                                        apr.id
                                    } else {
                                        String::new()
                                    };
                                    if !apr_id_out.is_empty() {
                                        *created_approval_id = Some(apr_id_out.clone());
                                    }
                                    let reason = format!(
                                        "BRIDGE_ASK_MODEL_APPROVAL_REQUIRED: External LLM egress to {}/{} ({}) requires single-use human approval for this endpoint and prompt. approvalId={}",
                                        kind.as_str(),
                                        model,
                                        base,
                                        apr_id_out
                                    );
                                    let _ = self.store.record_audit(
                                        "ask_model_approval_required",
                                        Some(&session.id),
                                        Some("bridge_ask_model"),
                                        false,
                                        &reason,
                                    );
                                    anyhow::bail!(reason);
                                }
                            }
                        }
                    }

                    // G22: Vault key is origin-bound to `base`. NEVER send an env API key to any
                    // endpoint whose origin differs from that provider's canonical default origin!
                    let vault_key = saved_id
                        .as_deref()
                        .and_then(|sid| {
                            self.vault
                                .resolve_for_fill(&format!("llm:{}", sid), &base, "secret")
                                .ok()
                                .map(|(_, s)| s)
                        })
                        .or_else(|| {
                            self.vault
                                .resolve_for_fill(&format!("llm:{}", kind.as_str()), &base, "secret")
                                .ok()
                                .map(|(_, s)| s)
                        });
                    let is_canonical = is_canonical_provider_origin(kind, &base);
                    let api_key = vault_key.or_else(|| {
                        if is_canonical {
                            kind.env_key_name()
                                .and_then(|e| std::env::var(e).ok())
                                .filter(|v| !v.trim().is_empty())
                        } else {
                            None
                        }
                    });
                    let client = uab_core::ByoLlmClient::new(uab_core::LlmConfig {
                        provider: kind,
                        model: model.clone(),
                        api_key,
                        base_url: Some(base.clone()),
                        timeout_ms: 25_000,
                    })?;
                    let (reply, usage) = client
                        .complete_chat(
                            "You are a helpful model consulted via Bridge MCP. Be concise and accurate.",
                            &[uab_core::ChatMessage {
                                role: "user".into(),
                                content: prompt_txt.to_string(),
                            }],
                            1024,
                        )
                        .await?;
                    // Charge real token & USD cost into the exact running task (G4 + G5 + G1a)
                    let total_tokens = usage.input_tokens + usage.output_tokens;
                    let usage_status = if usage.usage_measured && usage.price_known {
                        "measured"
                    } else {
                        "unknown"
                    };
                    if usage_status == "unknown" {
                        let target_task = match task_id_ref {
                            Some(tid) => self.store.get_task(tid).ok().flatten(),
                            None => self
                                .store
                                .find_running_task_for_session(&session.id)
                                .ok()
                                .flatten(),
                        };
                        if let Some(t) = target_task {
                            let _ = self.store.mark_task_cost_unknown(&t.id);
                        }
                    }
                    self.record_live_step_with_cost_for_task(
                        session,
                        task_id_ref,
                        "bridge_ask_model",
                        &base,
                        "allow",
                        None,
                        "ok",
                        usage.latency_ms,
                        total_tokens,
                        usage.estimated_usd,
                    );
                    let safe_reply = self.vault.redact_text(&reply);
                    let payload = json!({
                        "provider": kind.as_str(),
                        "model": model,
                        "reply": safe_reply,
                        "usageStatus": usage_status,
                        "usage": usage
                    });
                    let fenced = fence_untrusted_data(
                        &format!("llm:{}:{}", kind.as_str(), model),
                        "LLM_REPLY",
                        &payload,
                        None,
                    );
                    Ok(json!({
                        "content": [{ "type": "text", "text": fenced }],
                        "isError": false
                    }))
                }
                "bridge_send" => {
                    let target_id = req_str(args, "toSessionId")?;
                    let msg_body = req_str(args, "message")?;
                    if self.ide_guard.contains_secret(msg_body) {
                        let reason = "SENSITIVE_EGRESS_BLOCKED: Refusing to send active IDE launch secret in relay message (R-IDE-4).";
                        let _ = self.store.record_audit(
                            "ide_secret_relay_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            reason,
                        );
                        anyhow::bail!(reason);
                    }
                    self.policy
                        .authorize_peer_bridge(session, target_id)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let msg = self.store.create_message(
                        &session.id,
                        target_id,
                        msg_body,
                        json!({ "fromName": session.name }),
                    )?;
                    self.emit("bridge:message", serde_json::to_value(&msg).unwrap());
                    Ok(json!({ "message": msg }))
                }
                "bridge_receive" => {
                    let unread = args
                        .get("unreadOnly")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let msgs = self
                        .store
                        .list_messages_for_session(&session.id, unread, true, 40)?;
                    let fenced = fence_untrusted_data(
                        &format!("relay:{}", session.name),
                        "RELAY",
                        &json!({ "messages": msgs }),
                        None,
                    );
                    Ok(json!({
                        "content": [{ "type": "text", "text": fenced }],
                        "isError": false
                    }))
                }
                "bridge_request_approval" => {
                    let cat = str_arg(args, "category").unwrap_or("approval");
                    let title = req_str(args, "title")?;
                    let detail = str_arg(args, "detail").unwrap_or("");
                    let apr = self
                        .store
                        .create_approval(&session.id, cat, title, detail)?;
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    Ok(json!({ "approval": apr }))
                }
                "ask_human" => {
                    let kind = str_arg(args, "kind").unwrap_or("approve");
                    let title = req_str(args, "title")?;
                    let mut detail_parts: Vec<String> = Vec::new();
                    if let Some(d) = str_arg(args, "detail") {
                        detail_parts.push(d.to_string());
                    }
                    if let Some(site) = str_arg(args, "site") {
                        detail_parts.push(format!("site={}", site));
                    }
                    if let Some(action) = str_arg(args, "action") {
                        detail_parts.push(format!("action={}", action));
                    }
                    if let Some(amount) = str_arg(args, "amount") {
                        detail_parts.push(format!("amount={}", amount));
                    }
                    if let Some(recipient) = str_arg(args, "recipient") {
                        detail_parts.push(format!("recipient={}", recipient));
                    }
                    if let Some(tid) = str_arg(args, "tabId") {
                        detail_parts.push(format!("tabId={}", tid));
                        if kind.eq_ignore_ascii_case("takeover") {
                            self.leases.set_human_takeover(tid, true);
                        }
                    }
                    let detail = detail_parts.join(" | ");
                    let apr = self
                        .store
                        .create_approval(&session.id, kind, title, &detail)?;
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    Ok(json!({
                        "approvalId": apr.id,
                        "kind": kind,
                        "approval": apr,
                        "nextStep": "Call wait_for_human(approvalId) or pause until the user resolves this card."
                    }))
                }
                "wait_for_human" => {
                    let approval_id = req_str(args, "approvalId")?;
                    let timeout_secs = args
                        .get("timeoutSecs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(30)
                        .clamp(1, 300);
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
                    let mut rx = self.events.subscribe();
                    loop {
                        if let Some(apr) = self.store.get_approval(approval_id)? {
                            if apr.status != "pending" {
                                return Ok(json!({
                                    "approvalId": apr.id,
                                    "status": apr.status,
                                    "responseNote": apr.response_note,
                                    "resolvedAt": apr.resolved_at,
                                    "timedOut": false
                                }));
                            }
                        } else {
                            anyhow::bail!("Approval \"{}\" not found", approval_id);
                        }
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            return Ok(json!({
                                "approvalId": approval_id,
                                "status": "pending",
                                "timedOut": true
                            }));
                        }
                        let wait = std::cmp::min(
                            deadline.saturating_duration_since(now),
                            std::time::Duration::from_millis(250),
                        );
                        let _ = tokio::time::timeout(wait, rx.recv()).await;
                    }
                }

                "task_run" => {
                    // G113: Stop task creation immediately when kill switch is tripped
                    self.policy
                        .kill_switch()
                        .check()
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let goal = req_str(args, "goal")?;
                    // G113: Clamp requested autonomyMode strictly to the calling session's own mode
                    // (a Guard session can NEVER create an Ask or Auto task!).
                    let requested_mode = str_arg(args, "autonomyMode")
                        .map(uab_core::PermissionMode::parse)
                        .unwrap_or(session.permission_mode);
                    let clamped_mode = session.permission_mode.strictest(requested_mode);
                    let autonomy = clamped_mode.as_str().to_string();
                    let node_name = str_arg(args, "node").unwrap_or("local").trim().to_string();
                    // G11: Reject remote nodes honestly until iroh remote execution transport is enabled
                    let local_id = self.mesh.local_node_id();
                    if !node_name.eq_ignore_ascii_case("local")
                        && !node_name.eq_ignore_ascii_case(local_id)
                    {
                        anyhow::bail!(
                            "REMOTE_NODE_UNSUPPORTED: Remote node execution (\"{}\") over iroh is not enabled yet; use node \"local\".",
                            node_name
                        );
                    }
                    // G113: Clamp costCapUsd to the $50 maximum and maxSteps to 50 for MCP `task_run`
                    let cost_cap = args
                        .get("costCapUsd")
                        .and_then(|v| v.as_f64())
                        .map(|c| c.clamp(0.01, 50.0));
                    let max_steps = args
                        .get("maxSteps")
                        .and_then(|v| v.as_u64())
                        .map(|n| (n as u32).clamp(1, 50));
                    let record_replay = args
                        .get("recordReplay")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    // G113: Never allow an autonomous task to recursively spawn another autonomous task;
                    // MCP `task_run` creates a tracked record clamped to the session's mode and budget.
                    let autonomous = if task_id_ref.is_some() {
                        false
                    } else {
                        args.get("autonomous")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    };
                    let raw_seed_url = str_arg(args, "seedUrl")
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("about:blank"));
                    let validated_seed_url = if let Some(raw_u) = raw_seed_url {
                        let parsed = uab_core::parse_safe_http_url(raw_u).map_err(|_| {
                            anyhow::anyhow!(
                                "INVALID_START_URL: seedUrl must be a valid http:// or https:// URL."
                            )
                        })?;
                        if let Err(reason) = self.ide_guard.check_url(parsed.as_str()) {
                            anyhow::bail!(reason);
                        }
                        Some(parsed.to_string())
                    } else {
                        None
                    };
                    // G113: Capture any active parent task BEFORE creating the new child record so
                    // `task_run` is recorded in the parent's steps rather than hidden!
                    let parent_task_id = task_id_ref.map(str::to_string).or_else(|| {
                        self.store
                            .find_running_task_for_session(&session.id)
                            .ok()
                            .flatten()
                            .map(|t| t.id)
                    });
                    let task = self.store.create_task(CreateTaskInput {
                        session_id: session.id.clone(),
                        goal: goal.to_string(),
                        autonomy_mode: Some(autonomy),
                        node_name: Some("local".to_string()),
                        cost_cap_usd: cost_cap,
                        max_steps,
                        record_replay,
                        autonomous: Some(autonomous),
                        start_url: validated_seed_url.clone(),
                    })?;
                    let seed_url = validated_seed_url.as_deref().unwrap_or("about:blank");
                    if let Some(ref valid_u) = validated_seed_url {
                        self.provenance.seed_session_operator_url(&session.id, valid_u);
                    }
                    let origin = extract_origin(seed_url).unwrap_or_else(|| "local".to_string());
                    let path_shape = infer_path_shape(seed_url);
                    // G1: NO fake hardcoded step (`allow`, 120 tokens, $0.0005, 4ms)!
                    // Real steps are appended only when real MCP/LLM actions run.
                    // RP1: Replay recording is OPT-IN (`recordReplay: true`) and NEVER recorded on H-class sites!
                    let is_h_site = matches!(
                        self.site_terms.evaluate(session, seed_url, false),
                        SitePolicyDecision::RequireHumanTakeover { .. }
                    );
                    if record_replay && !is_h_site {
                        let safe_goal = redact_for_replay(&self.vault, goal);
                        let redacted_dom = redact_for_replay(
                            &self.vault,
                            &format!("goal={} seed={}", goal, seed_url),
                        );
                        // RP1 + RP1-2: Encrypt replay DOM summary with HKDF replay subkey & task/step AAD!
                        let encrypted_dom = self.vault.encrypt_replay(&task.id, 1, &redacted_dom);
                        let _ = self.store.append_replay_frame(ReplayFrame {
                            id: String::new(),
                            task_id: task.id.clone(),
                            step_index: 1,
                            ts: String::new(),
                            origin,
                            path_shape,
                            ladder_rung: LadderRung::DomAx.as_str().to_string(),
                            action_summary: format!("Task started: {}", safe_goal),
                            dom_summary_redacted: encrypted_dom,
                            keyframe_hash: None,
                        })?;
                    }
                    let updated = self.store.get_task(&task.id)?.unwrap_or(task);
                    // G113: Record the `task_run` invocation in the parent task's StepLog when called
                    // while a parent task is active!
                    if let Some(ref parent_id) = parent_task_id
                        && parent_id != &updated.id
                        && let Ok(Some(parent_task)) = self.store.get_task(parent_id)
                    {
                        let _ = self.store.append_task_step(TaskStepRecord {
                            id: String::new(),
                            task_id: parent_id.clone(),
                            step_index: parent_task.step_count + 1,
                            ts: String::new(),
                            session_id: session.id.clone(),
                            agent: session.name.clone(),
                            action_class: uab_core::ActionClass::M1.as_str().to_string(),
                            ladder_rung: LadderRung::DomAx.as_str().to_string(),
                            tool: "task_run".to_string(),
                            origin: "local".to_string(),
                            path_shape: format!("/tasks/{}", updated.id),
                            provenance: "runtime".to_string(),
                            critic_decision: None,
                            gate_decision: "allow".to_string(),
                            approval_id: None,
                            digest_hash: None,
                            result_code: "ok".to_string(),
                            cost_tokens: 0,
                            cost_usd: 0.0,
                            latency_ms: 0,
                            screenshot_ref: None,
                        });
                    }
                    self.emit("task:created", serde_json::to_value(&updated).unwrap());
                    if autonomous {
                        self.wake_task_runner(&updated.id);
                    }
                    Ok(json!({
                        "task": updated,
                        "kind": if updated.autonomous { "autonomous" } else { "record" }
                    }))
                }
                "task_status" => {
                    let task_id = req_str(args, "taskId")?;
                    let task = self
                        .store
                        .get_task(task_id)?
                        .ok_or_else(|| anyhow::anyhow!("Task \"{}\" not found", task_id))?;
                    // G115: Limit `task_status` strictly to the calling session's own tasks!
                    if task.session_id != session.id {
                        let _ = self.store.record_audit(
                            "task_status_denied",
                            Some(&session.id),
                            Some("task_status"),
                            false,
                            &format!(
                                "Blocked cross-session task_status on task {} owned by {}",
                                task.id, task.session_id
                            ),
                        );
                        anyhow::bail!(
                            "SCOPE_DENIED: task \"{}\" belongs to another session and cannot be inspected by session \"{}\".",
                            task_id,
                            session.name
                        );
                    }
                    let steps = self.store.list_task_steps(task_id)?;
                    let replays = self.store.list_replay_frames(task_id)?;
                    Ok(json!({
                        "task": task,
                        "stepCount": steps.len(),
                        "steps": steps,
                        "replayFrameCount": replays.len()
                    }))
                }
                "task_steer" => {
                    let task_id = req_str(args, "taskId")?;
                    let status = str_arg(args, "status");
                    let note = str_arg(args, "note").map(|n| redact_for_replay(&self.vault, n));
                    let existing = self
                        .store
                        .get_task(task_id)?
                        .ok_or_else(|| anyhow::anyhow!("Task \"{}\" not found", task_id))?;
                    // G29: Agents may NEVER inject human operator notes or steer another session's
                    // or an autonomous task via MCP `task_steer`. Only UI `/api/tasks/:id/steer`
                    // writes human `operator_note`.
                    if existing.session_id != session.id {
                        let _ = self.store.record_audit(
                            "task_steer_denied",
                            Some(&session.id),
                            Some("task_steer"),
                            false,
                            &format!(
                                "Blocked cross-session task_steer on task {} owned by {}",
                                task_id, existing.session_id
                            ),
                        );
                        anyhow::bail!(
                            "SCOPE_DENIED: task \"{}\" does not belong to session \"{}\"",
                            task_id,
                            session.name
                        );
                    }
                    if existing.autonomous {
                        let _ = self.store.record_audit(
                            "task_steer_denied",
                            Some(&session.id),
                            Some("task_steer"),
                            false,
                            &format!(
                                "Blocked MCP task_steer on autonomous task {} (UI operator only)",
                                task_id
                            ),
                        );
                        anyhow::bail!(
                            "SCOPE_DENIED: autonomous task \"{}\" can only be steered by the operator in Bridge UI",
                            task_id
                        );
                    }
                    if let Some(st) = status
                        && !matches!(
                            st,
                            "running" | "paused" | "completed" | "failed" | "waiting_human"
                        )
                    {
                        anyhow::bail!(
                            "INVALID_STATUS: unsupported task status \"{}\"",
                            st
                        );
                    }
                    let updated = self
                        .store
                        .steer_task(task_id, status, note.as_deref())?
                        .ok_or_else(|| anyhow::anyhow!("Task \"{}\" not found", task_id))?;
                    self.emit("task:updated", serde_json::to_value(&updated).unwrap());
                    Ok(json!({ "task": updated }))
                }

                "node_list" => {
                    Ok(json!({
                        "localNodeId": self.mesh.local_node_id(),
                        "nodes": self.mesh.list_nodes()
                    }))
                }

            _ => Err(anyhow::anyhow!("Unknown tool: {}", tool_name)),
        }
    }
}
