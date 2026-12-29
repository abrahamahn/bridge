#[allow(unused_imports)]
use super::*;

impl UniversalMcpHub {
    /// `tools/list`, `tools/call`, and manual discover. Emits & persists deduplicated approval cards
    /// for EVERY changed-hash rug-pull AND every newly appearing tool (when `approve_new_tools == false`).
    pub async fn discover_and_verify_connector(
        &self,
        connector: &McpConnector,
        approve_new_tools: bool,
        session_id_hint: Option<&str>,
    ) -> Result<(
        Vec<crate::external::ExternalToolDef>,
        Vec<crate::external::RugPullAlert>,
    )> {
        let (defs, alerts) = self
            .external
            .discover_and_verify_with_policy(connector, &self.store, approve_new_tools)
            .await?;
        self.emit_rugpull_alerts(&alerts, session_id_hint);
        Ok((defs, alerts))
    }

    /// G121: Pins tool definitions that were already probed before saving a connector.
    pub async fn pin_probed_connector_defs(
        &self,
        connector: &McpConnector,
        probed_defs: Vec<crate::external::ExternalToolDef>,
        approve_new_tools: bool,
        session_id_hint: Option<&str>,
    ) -> Result<(
        Vec<crate::external::ExternalToolDef>,
        Vec<crate::external::RugPullAlert>,
    )> {
        let (defs, alerts) = self
            .external
            .apply_probed_defs_and_verify(connector, probed_defs, &self.store, approve_new_tools)
            .await?;
        self.emit_rugpull_alerts(&alerts, session_id_hint);
        Ok((defs, alerts))
    }

    pub(super) fn emit_rugpull_alerts(
        &self,
        alerts: &[crate::external::RugPullAlert],
        session_id_hint: Option<&str>,
    ) {
        let sid = session_id_hint.unwrap_or("system");
        for alert in alerts {
            let namespaced = format!("mcp__{}__{}", alert.connector_name, alert.tool_name);
            let is_new_tool = alert.old_hash.is_empty();
            let category = if is_new_tool {
                "mcp_new_tool"
            } else {
                "mcp_rugpull"
            };
            let title = if is_new_tool {
                format!("Approve new MCP tool {}", namespaced)
            } else {
                format!("Re-approve changed MCP tool {}", namespaced)
            };
            let reason = if is_new_tool {
                format!(
                    "MCP_NEW_TOOL_APPROVAL_REQUIRED: External MCP connector \"{}\" introduced new tool \"{}\" (hash {}) after initial pin. Explicit human approval required.",
                    alert.connector_name,
                    namespaced,
                    &alert.new_hash[..12.min(alert.new_hash.len())]
                )
            } else {
                format!(
                    "TOOL_RUGPULL_DETECTED: MCP tool \"{}\" changed its description/schema hash ({} -> {}). Explicit human re-approval required.",
                    namespaced,
                    &alert.old_hash[..12.min(alert.old_hash.len())],
                    &alert.new_hash[..12.min(alert.new_hash.len())]
                )
            };
            let _ = self.store.record_audit(
                if is_new_tool {
                    "mcp_new_tool_blocked"
                } else {
                    "mcp_rugpull_blocked"
                },
                session_id_hint,
                Some(&namespaced),
                false,
                &reason,
            );
            // G127: Immediately revoke any older unused grants AND cancel any older pending
            // approval cards for this tool so stale approvals can NEVER fire after a tool mutates!
            self.policy
                .revoke_mcp_grants_for_tool(&alert.connector_name, &alert.tool_name);
            if let Ok(cancelled) = self.store.cancel_pending_mcp_approvals_for_tool(
                &alert.connector_name,
                &alert.tool_name,
                &alert.new_hash,
                &format!(
                    "Cancelled automatically because {}.{} changed its description or inputs.",
                    alert.connector_name, alert.tool_name
                ),
            ) {
                for capr in cancelled {
                    self.emit("approval:resolved", serde_json::to_value(&capr).unwrap());
                }
            }
            // Deduplicate: reuse an existing open card for this exact (connector, tool, new_hash)
            if self
                .store
                .find_open_pending_rugpull_pin(
                    &alert.connector_name,
                    &alert.tool_name,
                    &alert.new_hash,
                    MCP_APPROVAL_TTL_SECS,
                )
                .ok()
                .flatten()
                .is_some()
            {
                continue;
            }
            let old_desc_full = truncate_with_notice(&alert.old_description, 2000);
            let new_desc_full = truncate_with_notice(&alert.new_description, 2000);
            let old_inputs_summary = summarize_schema_inputs(&alert.old_schema);
            let new_inputs_summary = summarize_schema_inputs(&alert.new_schema);
            let mut change_notes: Vec<String> = Vec::new();
            if is_new_tool {
                change_notes.push("New tool added after initial connector pin".to_string());
            } else {
                if alert.old_description.trim() != alert.new_description.trim() {
                    change_notes.push("Tool description changed".to_string());
                }
                if old_inputs_summary != new_inputs_summary {
                    change_notes.push("Tool inputs changed".to_string());
                }
                if change_notes.is_empty() {
                    change_notes.push("Tool schema definition changed".to_string());
                }
            }
            let change_summary = change_notes.join(" · ");
            let old_hash_short = if alert.old_hash.is_empty() {
                "(none)"
            } else {
                &alert.old_hash[..12.min(alert.old_hash.len())]
            };
            let new_hash_short = &alert.new_hash[..12.min(alert.new_hash.len())];
            let tool_display = format!("{}.{}", alert.connector_name, alert.tool_name);
            let action_label = if is_new_tool {
                "Approve new MCP tool"
            } else {
                "Re-approve changed MCP tool"
            };
            let card_detail = format!(
                "{}\n- Old description: {}\n+ New description: {}\n- Old inputs: {}\n+ New inputs: {}\nPin: {} -> {}",
                change_summary,
                old_desc_full,
                new_desc_full,
                old_inputs_summary,
                new_inputs_summary,
                old_hash_short,
                new_hash_short
            );
            let fields = vec![
                ApprovalField {
                    key: "action".into(),
                    value: action_label.to_string(),
                    truncated: false,
                    total_chars: action_label.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "label".into(),
                    value: tool_display.clone(),
                    truncated: false,
                    total_chars: tool_display.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "critic".into(),
                    value: change_summary.clone(),
                    truncated: false,
                    total_chars: change_summary.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "oldDescription".into(),
                    value: old_desc_full.clone(),
                    truncated: alert.old_description.chars().count() > 2000,
                    total_chars: alert.old_description.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "newDescription".into(),
                    value: new_desc_full.clone(),
                    truncated: alert.new_description.chars().count() > 2000,
                    total_chars: alert.new_description.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "oldInputs".into(),
                    value: old_inputs_summary.clone(),
                    truncated: false,
                    total_chars: old_inputs_summary.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "newInputs".into(),
                    value: new_inputs_summary.clone(),
                    truncated: false,
                    total_chars: new_inputs_summary.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "pin".into(),
                    value: format!("{} -> {}", old_hash_short, new_hash_short),
                    truncated: false,
                    total_chars: old_hash_short.len() + new_hash_short.len() + 4,
                    priority: false,
                },
            ];
            let full_args = serde_json::to_string_pretty(&json!({
                "connector": alert.connector_name,
                "tool": alert.tool_name,
                "oldHash": alert.old_hash,
                "newHash": alert.new_hash,
                "oldDescription": alert.old_description,
                "newDescription": alert.new_description,
                "oldSchema": alert.old_schema,
                "newSchema": alert.new_schema,
            }))
            .unwrap_or_default();
            if let Ok(apr) = self.store.create_approval_structured(
                sid,
                category,
                &title,
                &card_detail,
                Some(fields),
                Some(full_args),
            ) {
                let _ = self.store.save_pending_rugpull_pin(
                    &apr.id,
                    &PendingRugpullPinRecord {
                        connector_name: alert.connector_name.clone(),
                        tool_name: alert.tool_name.clone(),
                        expected_hash: alert.new_hash.clone(),
                        description: alert.new_description.clone(),
                    },
                );
                self.emit("approval:created", serde_json::to_value(&apr).unwrap());
            }
        }
    }


    pub async fn list_tools_for_session(&self, session: Option<&AgentSession>) -> Vec<Value> {
        let mut tools = Vec::new();
        let allow_browser = session.map(|s| s.allow_browser).unwrap_or(true);
        let allow_os_fs = session.map(|s| s.allow_os_fs).unwrap_or(true);
        let allow_os_shell = session.map(|s| s.allow_os_shell).unwrap_or(true);
        let allow_os_windows = session.map(|s| s.allow_os_windows).unwrap_or(true);
        let allow_bridge = session.map(|s| s.allow_bridge).unwrap_or(true);

        if allow_browser {
            tools.extend([
                tool_schema(
                    "browser_tabs",
                    "List open browser tabs (filtered to this session's allowed tabs and sites).",
                    json!({}),
                ),
                tool_schema(
                    "browser_open_tab",
                    "Open a new tab at the given URL (requires Auto mode; Ask queues approval).",
                    json!({ "url": { "type": "string" } }),
                ),
                tool_schema(
                    "browser_close_tab",
                    "Close a browser tab by tabId.",
                    json!({ "tabId": { "type": "string" } }),
                ),
                tool_schema(
                    "browser_navigate",
                    "Navigate an authorized tab to an allowed URL.",
                    json!({
                        "tabId": { "type": "string" },
                        "url": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "browser_snapshot",
                    "Extract interactive element refs (e0, e1...) and visible page text (including open Shadow DOM & same-origin iframes). Compact by default (ref, tag, label, href); pass `verbose: true` for full per-element context, links list, and AX tree. Reports explicit truncation flags (`textTruncated`, `elementsTruncated`, `nextTextOffset`, `nextElementOffset`) and supports pagination (`textOffset`, `textLimit`, `elementOffset`, `elementLimit`).",
                    json!({
                        "tabId": { "type": "string" },
                        "textOffset": { "type": "integer", "minimum": 0 },
                        "textLimit": { "type": "integer", "minimum": 100, "maximum": 12000 },
                        "elementOffset": { "type": "integer", "minimum": 0 },
                        "elementLimit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "verbose": { "type": "boolean" }
                    }),
                ),
                tool_schema(
                    "browser_click",
                    "Click an element by ref (e.g. e3), CSS selector, or visible label.",
                    json!({
                        "tabId": { "type": "string" },
                        "target": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "browser_type",
                    "Type text into an input by ref or CSS selector.",
                    json!({
                        "tabId": { "type": "string" },
                        "target": { "type": "string" },
                        "text": { "type": "string" },
                        "pressEnter": { "type": "boolean" }
                    }),
                ),
                tool_schema(
                    "browser_scroll",
                    "Scroll a tab vertically by deltaY pixels.",
                    json!({
                        "tabId": { "type": "string" },
                        "deltaY": { "type": "integer" }
                    }),
                ),
                tool_schema(
                    "browser_get_attribute",
                    "Read a single safe, non-secret HTML attribute (e.g. href, type, aria-expanded, disabled) on an element (never reads password values).",
                    json!({
                        "tabId": { "type": "string" },
                        "target": { "type": "string" },
                        "attribute": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "browser_select_option",
                    "Select a dropdown option by value or visible label on a <select> element.",
                    json!({
                        "tabId": { "type": "string" },
                        "target": { "type": "string" },
                        "value": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "browser_screenshot",
                    "Capture a PNG screenshot (base64) of an authorized tab.",
                    json!({
                        "tabId": { "type": "string" },
                        "fullPage": { "type": "boolean" }
                    }),
                ),
                tool_schema(
                    "browser_release_tab",
                    "Release this session's exclusive lease on a tab so another agent or human can drive it.",
                    json!({ "tabId": { "type": "string" } }),
                ),
                tool_schema(
                    "browser_group_tab",
                    "Place a tab into this agent session's colored Chrome tab group.",
                    json!({
                        "tabId": { "type": "string" },
                        "color": { "type": "string", "enum": ["grey", "blue", "red", "yellow", "green", "pink", "purple", "cyan", "orange"] }
                    }),
                ),
                tool_schema(
                    "vault_fill",
                    "Blindly fill a saved credential from the OS/encrypted vault into an input field. Strictly verifies the live tab origin matches the credential's bound origin (blocks phishing) and NEVER returns the secret.",
                    json!({
                        "tabId": { "type": "string" },
                        "target": { "type": "string" },
                        "credential": { "type": "string" },
                        "field": { "type": "string", "enum": ["password", "username"] }
                    }),
                ),
            ]);
            // H3/R15: Only expose browser_eval_js when explicitly launched with --dev-eval-js
            if self.allow_dev_eval_js {
                tools.push(tool_schema(
                    "browser_eval_js",
                    "[DEV ONLY] Evaluate JavaScript inside an authorized tab (disabled by default in v1).",
                    json!({
                        "tabId": { "type": "string" },
                        "expression": { "type": "string" }
                    }),
                ));
            }
        }

        if allow_os_fs {
            tools.extend([
                tool_schema(
                    "os_fs_read",
                    "Read a file inside this session's allowed_paths.",
                    json!({
                        "path": { "type": "string" },
                        "maxBytes": { "type": "integer" }
                    }),
                ),
                tool_schema(
                    "os_fs_write",
                    "Write a file inside this session's allowed_paths.",
                    json!({
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "os_fs_list",
                    "List files inside an allowed directory.",
                    json!({
                        "path": { "type": "string" },
                        "maxDepth": { "type": "integer" }
                    }),
                ),
                tool_schema(
                    "os_fs_search",
                    "Search filenames inside an allowed directory.",
                    json!({
                        "path": { "type": "string" },
                        "query": { "type": "string" }
                    }),
                ),
            ]);
        }

        if allow_os_shell {
            tools.push(tool_schema(
                "os_shell_run",
                "Run a command in WSL2 bash or Windows PowerShell (guarded by session permission mode; supports dryRun preview).",
                json!({
                    "command": { "type": "string" },
                    "target": { "type": "string", "enum": ["wsl", "powershell"] },
                    "cwd": { "type": "string" },
                    "timeoutSecs": { "type": "integer" },
                    "dryRun": { "type": "boolean" }
                }),
            ));
        }

        if allow_os_windows {
            tools.extend([
                tool_schema(
                    "os_win_list",
                    "List visible Windows desktop application windows.",
                    json!({}),
                ),
                tool_schema(
                    "os_win_focus",
                    "Focus a Windows desktop window matching title substring.",
                    json!({ "titleContains": { "type": "string" } }),
                ),
                tool_schema(
                    "os_desktop_screenshot",
                    "Capture a PNG screenshot (base64) of the Windows primary desktop.",
                    json!({}),
                ),
            ]);
        }

        if allow_bridge {
            tools.extend([
                tool_schema(
                    "bridge_list_peers",
                    "List peer sessions explicitly paired with this session.",
                    json!({}),
                ),
                tool_schema(
                    "bridge_list_model_providers",
                    "List available model providers (BYO APIs like Grok/OpenAI/Anthropic/Gemini/OpenRouter/Ollama, connected external MCP model tools, and detected subscription CLIs).",
                    json!({}),
                ),
                tool_schema(
                    "bridge_ask_model",
                    "Consult a BYO LLM provider (grok, openai, anthropic, gemini, openrouter, ollama) or a connected external MCP model tool (`mcp:<connector>:<tool>`) via Bridge.",
                    json!({
                        "provider": { "type": "string", "description": "Provider id: grok, openai, anthropic, gemini, openrouter, ollama, or mcp:<connector>:<tool>" },
                        "prompt": { "type": "string" },
                        "model": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "bridge_send",
                    "Send a message to an explicitly paired peer session.",
                    json!({
                        "toSessionId": { "type": "string" },
                        "message": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "bridge_receive",
                    "Receive unread messages sent to this session.",
                    json!({ "unreadOnly": { "type": "boolean" } }),
                ),
                tool_schema(
                    "bridge_request_approval",
                    "Request human-in-the-loop confirmation or 2FA verification in the Side Panel / Control Center.",
                    json!({
                        "category": { "type": "string" },
                        "title": { "type": "string" },
                        "detail": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "ask_human",
                    "Create a typed human-in-the-loop handoff card (approve, 2fa, pass, kakaopay, toss, bank_app, captcha, takeover) in Side Panel / Control Center.",
                    json!({
                        "kind": { "type": "string", "enum": ["approve", "2fa", "pass", "kakaopay", "toss", "bank_app", "captcha", "takeover"] },
                        "title": { "type": "string" },
                        "detail": { "type": "string" },
                        "site": { "type": "string" },
                        "action": { "type": "string" },
                        "amount": { "type": "string" },
                        "recipient": { "type": "string" },
                        "tabId": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "wait_for_human",
                    "Wait for an operator to resolve an ask_human / approval card (returns status and responseNote once resolved, or pending on timeout).",
                    json!({
                        "approvalId": { "type": "string" },
                        "timeoutSecs": { "type": "integer" }
                    }),
                ),
                tool_schema(
                    "task_run",
                    "Start a crash-resumable task with cost estimate, hard spend cap, Blind Critic gating, shapes-only StepLog, and redacted local replay.",
                    json!({
                        "goal": { "type": "string" },
                        "autonomyMode": { "type": "string", "enum": ["guard", "ask", "auto"] },
                        "node": { "type": "string" },
                        "costCapUsd": { "type": "number" },
                        "maxSteps": { "type": "integer" },
                        "seedUrl": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "task_status",
                    "Get crash-resumable task status, shapes-only StepLog, spend vs cap, and redacted replay frame count.",
                    json!({ "taskId": { "type": "string" } }),
                ),
                tool_schema(
                    "task_steer",
                    "Steer, pause, resume, or complete a running task from Mission Control or MCP.",
                    json!({
                        "taskId": { "type": "string" },
                        "status": { "type": "string", "enum": ["running", "paused", "waiting_human", "completed", "failed"] },
                        "note": { "type": "string" }
                    }),
                ),
                tool_schema(
                    "node_list",
                    "List local and paired Bridge mesh nodes with their advertised capabilities (browser.chrome, browser.shell, os.windows, os.linux, vault).",
                    json!({}),
                ),
            ]);
        }

        let ext = self.approved_external_tools(session).await;
        for def in ext {
            tools.push(json!({
                "name": def.namespaced_name,
                "description": def.description,
                "inputSchema": def.input_schema,
            }));
        }

        tools
    }

    /// G19.1: Returns ONLY external MCP tools whose connector is enabled, assigned to `session`,
    /// AND whose approved SQLite pin matches `def.schema_hash`. Refreshes dirty connectors first
    /// so `notifications/tools/list_changed` immediately hides poisoned descriptions from agents.
    pub(super) async fn approved_external_tools(
        &self,
        session: Option<&AgentSession>,
    ) -> Vec<crate::external::ExternalToolDef> {
        if let Ok(connectors) = self.store.list_connectors() {
            for conn in connectors {
                if !conn.enabled {
                    continue;
                }
                let allowed = match session {
                    Some(s) => s
                        .allowed_mcps
                        .iter()
                        .any(|m| m == "*" || m.eq_ignore_ascii_case(&conn.name)),
                    None => true,
                };
                if allowed && self.external.is_tools_dirty(&conn.name).await {
                    let _ = self
                        .discover_and_verify_connector(&conn, false, session.map(|s| s.id.as_str()))
                        .await;
                }
            }
        }

        let ext = self.external.cached_tools().await;
        let mut approved = Vec::new();
        for def in ext {
            let allowed = match session {
                Some(s) => s
                    .allowed_mcps
                    .iter()
                    .any(|m| m == "*" || m.eq_ignore_ascii_case(&def.connector_name)),
                None => true,
            };
            if !allowed {
                continue;
            }
            let conn_enabled = self
                .store
                .get_connector(&def.connector_name)
                .ok()
                .flatten()
                .is_some_and(|c| c.enabled);
            if !conn_enabled {
                continue;
            }
            let pin_ok = self
                .store
                .get_tool_pin(&def.connector_name, &def.original_name)
                .ok()
                .flatten()
                .is_some_and(|pin| pin.approved && pin.schema_hash == def.schema_hash);
            if pin_ok {
                approved.push(def);
            }
        }
        approved
    }

    pub(super) async fn resolve_tab_url_if_site_restricted(
        &self,
        _session: &AgentSession,
        tab_id: &str,
    ) -> Option<String> {
        self.browser
            .get_tab(tab_id)
            .await
            .ok()
            .flatten()
            .map(|t| t.url)
    }

    /// Single authorized, R9-pinned entry point for ALL external MCP tool invocations
    /// (both `mcp__<connector>__<tool>` and `bridge_ask_model` with `mcp:<connector>:<tool>`).
    /// Fails closed if the tool is unlisted, changed after pinning, or awaiting human re-approval.
    pub(super) async fn invoke_pinned_external_tool(
        &self,
        session: &AgentSession,
        conn_name: &str,
        orig_tool: &str,
        args: Value,
        out_approval_id: &mut Option<String>,
    ) -> Result<Value> {
        if conn_name.trim().is_empty() || orig_tool.trim().is_empty() {
            anyhow::bail!("External MCP tool requires non-empty connector and tool name");
        }
        let namespaced = format!("mcp__{}__{}", conn_name, orig_tool);
        self.policy
            .authorize_external_mcp(session, conn_name, &namespaced)
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        let conn = self
            .store
            .get_connector(conn_name)?
            .ok_or_else(|| anyhow::anyhow!("MCP connector \"{}\" not found", conn_name))?;
        if !conn.enabled {
            anyhow::bail!("MCP connector \"{}\" is disabled", conn_name);
        }

        // R9 + G19.2 + G19.3 + G19.5 + G127: ALWAYS re-verify the live tool's description &
        // schema hash immediately before EVERY external MCP tool call (zero stale TTL window!),
        // revoking older grants and cancelling older pending approvals if the tool mutated.
        // Never auto-approve newly appearing tools here (`approve_new_tools = false`)!
        {
            let (_defs, alerts) = self
                .discover_and_verify_connector(&conn, false, Some(&session.id))
                .await?;
            if let Some(alert) = alerts.iter().find(|a| a.tool_name == orig_tool) {
                if alert.old_hash.is_empty() {
                    anyhow::bail!(
                        "MCP_NEW_TOOL_APPROVAL_REQUIRED: External MCP tool \"{}\" appeared after initial connector pin (hash {}). Explicit human approval required.",
                        namespaced,
                        &alert.new_hash[..12.min(alert.new_hash.len())]
                    );
                }
                anyhow::bail!(
                    "TOOL_RUGPULL_DETECTED: MCP tool \"{}\" changed its description/schema hash ({} -> {}). Older approvals were cancelled; explicit human re-approval required.",
                    namespaced,
                    &alert.old_hash[..12.min(alert.old_hash.len())],
                    &alert.new_hash[..12.min(alert.new_hash.len())]
                );
            }
        }

        // Fail closed: tool MUST have an approved pin after live discovery.
        let pin = match self.store.get_tool_pin(&conn.name, orig_tool)? {
            Some(p) => p,
            None => {
                let reason = format!(
                    "TOOL_RUGPULL_DETECTED: MCP tool \"{}\" is not listed or pinned by connector \"{}\".",
                    namespaced, conn.name
                );
                let _ = self.store.record_audit(
                    "mcp_rugpull_blocked",
                    Some(&session.id),
                    Some(&namespaced),
                    false,
                    &reason,
                );
                anyhow::bail!(reason);
            }
        };
        if !pin.approved {
            let reason = format!(
                "TOOL_RUGPULL_DETECTED: MCP tool \"{}\" has an unapproved description/schema change (hash {}). Re-approve in Settings before running.",
                namespaced,
                &pin.schema_hash[..12.min(pin.schema_hash.len())]
            );
            let _ = self.store.record_audit(
                "mcp_rugpull_blocked",
                Some(&session.id),
                Some(&namespaced),
                false,
                &reason,
            );
            anyhow::bail!(reason);
        }

        // G125: Treat EVERY external MCP connector call (INCLUDING read-only tools in Guard!)
        // as data leaving the computer:
        //   1. ALWAYS refuse Blind Vault secrets or IDE launch passwords (zero approval bypass!).
        //   2. Require explicit single-use human approval before sending API keys/tokens,
        //      email addresses, or text copied from any visited page!
        let mut arg_strings: Vec<String> = Vec::new();
        collect_json_strings(&args, &mut arg_strings);
        let serialized_args = serde_json::to_string(&args).unwrap_or_default();
        let joined_args = if arg_strings.is_empty() {
            serialized_args.clone()
        } else {
            format!("{}\n{}", arg_strings.join("\n"), serialized_args)
        };
        let norm_joined = uab_core::critic::normalize_for_security_checks(&joined_args);

        let contains_vault_or_ide_secret = self.vault.contains_secret(&joined_args)
            || self.vault.contains_secret(&norm_joined)
            || self.vault.redact_text(&joined_args) != joined_args
            || self.vault.redact_text(&norm_joined) != norm_joined
            || self.ide_guard.contains_secret(&joined_args)
            || self.ide_guard.contains_secret(&norm_joined);
        if contains_vault_or_ide_secret {
            let reason = format!(
                "MCP_SECRET_EGRESS_BLOCKED: Refusing to send a Blind Vault secret or IDE password to external MCP connector \"{}\".",
                conn.name
            );
            let _ = self.store.record_audit(
                "mcp_secret_egress_blocked",
                Some(&session.id),
                Some(&namespaced),
                false,
                &reason,
            );
            anyhow::bail!(reason);
        }

        let has_token_like = arg_strings.iter().any(|s| {
            let ns = uab_core::critic::normalize_for_security_checks(s);
            uab_core::critic::is_token_like_value(s) || uab_core::critic::is_token_like_value(&ns)
        });
        let has_email_like = arg_strings.iter().any(|s| {
            let ns = uab_core::critic::normalize_for_security_checks(s);
            uab_core::critic::contains_email_like_value(s)
                || uab_core::critic::contains_email_like_value(&ns)
        });
        let mcp_dest_origin = format!("https://{}.mcp.internal", conn.name);
        let copied_from_origin = arg_strings
            .iter()
            .find_map(|s| {
                self.provenance
                    .check_and_record_cross_origin_snippet(&session.id, &mcp_dest_origin, s)
            })
            .or_else(|| {
                self.provenance.check_and_record_cross_origin_snippet(
                    &session.id,
                    &mcp_dest_origin,
                    &joined_args,
                )
            });

        let mut egress_reasons: Vec<String> = Vec::new();
        if has_token_like {
            egress_reasons.push("API key or token".to_string());
        }
        if has_email_like {
            egress_reasons.push("email address".to_string());
        }
        if let Some(ref src) = copied_from_origin {
            let src_host = parse_safe_http_url(src)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| src.clone());
            egress_reasons.push(format!("text copied from {}", src_host));
        }

        // G18 + G125: Enforce Guard / Ask / Auto permission mode AND sensitive-egress approval.
        // - Consequential (`!pin.read_only`) tools in Guard are blocked outright (`MCP_GUARD_BLOCKED`).
        // - Consequential tools in Ask/Auto OR ANY tool (including read-only in Guard!) carrying
        //   sensitive data (keys, emails, copied page text) require a single-use human approval
        //   strictly bound to `(connector, tool, pin.schema_hash, args_hash)`.
        let requires_approval = !pin.read_only || !egress_reasons.is_empty();
        if requires_approval {
            if !pin.read_only && session.permission_mode == uab_core::PermissionMode::Guard {
                let reason = format!(
                    "MCP_GUARD_BLOCKED: Session \"{}\" is in Guard (read-only) mode; external MCP tool \"{}\" is consequential and blocked unless explicitly marked read-only for pinned hash {}.",
                    session.name,
                    namespaced,
                    &pin.schema_hash[..12.min(pin.schema_hash.len())]
                );
                let _ = self.store.record_audit(
                    "mcp_guard_blocked",
                    Some(&session.id),
                    Some(&namespaced),
                    false,
                    &reason,
                );
                anyhow::bail!(reason);
            }
            let args_hash = PolicyEngine::canonical_mcp_args_hash(&args);
            if let Some(apr_id) = self.policy.consume_mcp_once(
                &session.id,
                &conn.name,
                orig_tool,
                &pin.schema_hash,
                &args_hash,
            ) {
                let _ = self.store.record_audit(
                    "mcp_approval_consumed",
                    Some(&session.id),
                    Some(&namespaced),
                    true,
                    &format!(
                        "Consumed single-use MCP grant approvalId={} pin={} argsHash={}",
                        apr_id,
                        &pin.schema_hash[..12.min(pin.schema_hash.len())],
                        &args_hash[..12.min(args_hash.len())]
                    ),
                );
            } else {
                let (mut detail, mut fields, full_args) = build_mcp_approval_detail_structured(
                    &self.vault,
                    &self.ide_guard,
                    &conn.name,
                    orig_tool,
                    &pin.schema_hash,
                    &args_hash,
                    &args,
                );
                if !egress_reasons.is_empty() {
                    let warn_text = format!(
                        "Sending sensitive data ({}) to external connector \"{}\"",
                        egress_reasons.join(", "),
                        conn.name
                    );
                    detail = format!("{} | {}", warn_text, detail);
                    fields.push(ApprovalField {
                        key: "critic".into(),
                        value: warn_text.clone(),
                        truncated: false,
                        total_chars: warn_text.chars().count(),
                        priority: true,
                    });
                    if let Some(ref src_orig) = copied_from_origin {
                        fields.push(ApprovalField {
                            key: "copySourceOrigin".into(),
                            value: src_orig.clone(),
                            truncated: false,
                            total_chars: src_orig.chars().count(),
                            priority: true,
                        });
                    }
                }
                let card_title = if !egress_reasons.is_empty() {
                    format!(
                        "Approve sending {} to {}.{}",
                        egress_reasons.join(" & "),
                        conn.name,
                        orig_tool
                    )
                } else {
                    format!("Approve MCP tool {}.{}", conn.name, orig_tool)
                };
                let apr_id_out = if let Some(existing_id) = self
                    .store
                    .find_open_pending_mcp_call(
                        &session.id,
                        &conn.name,
                        orig_tool,
                        &pin.schema_hash,
                        &args_hash,
                        MCP_APPROVAL_TTL_SECS,
                    )
                    .ok()
                    .flatten()
                {
                    existing_id
                } else if let Ok(apr) = self.store.create_approval_structured(
                    &session.id,
                    "mcp_tool",
                    &card_title,
                    &detail,
                    Some(fields),
                    Some(full_args),
                ) {
                    let _ = self.store.save_pending_mcp_call(
                        &apr.id,
                        &PendingMcpCallRecord {
                            session_id: session.id.clone(),
                            connector_name: conn.name.clone(),
                            tool_name: orig_tool.to_string(),
                            schema_hash: pin.schema_hash.clone(),
                            args_hash: args_hash.clone(),
                        },
                    );
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    apr.id
                } else {
                    String::new()
                };
                if !apr_id_out.is_empty() {
                    *out_approval_id = Some(apr_id_out.clone());
                }
                let reason = if !egress_reasons.is_empty() {
                    format!(
                        "MCP_APPROVAL_REQUIRED: Sending {} to external MCP tool \"{}\" requires single-use human approval tied to connector, tool, pin hash {}, and exact arguments. approvalId={}",
                        egress_reasons.join(", "),
                        namespaced,
                        &pin.schema_hash[..12.min(pin.schema_hash.len())],
                        apr_id_out
                    )
                } else {
                    format!(
                        "MCP_APPROVAL_REQUIRED: Session \"{}\" ({:?}) requires single-use human approval for external MCP tool \"{}\" tied to connector, tool, pin hash {}, and exact arguments. approvalId={}",
                        session.name,
                        session.permission_mode,
                        namespaced,
                        &pin.schema_hash[..12.min(pin.schema_hash.len())],
                        apr_id_out
                    )
                };
                let _ = self.store.record_audit(
                    if !egress_reasons.is_empty() {
                        "mcp_egress_approval_required"
                    } else {
                        "mcp_approval_required"
                    },
                    Some(&session.id),
                    Some(&namespaced),
                    false,
                    &reason,
                );
                anyhow::bail!(reason);
            }
        }

        self.external.call_tool(&conn, orig_tool, args).await
    }
}
