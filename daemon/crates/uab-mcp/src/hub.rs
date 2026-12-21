use crate::external::ExternalMcpPool;
use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use std::path::Path;
use tokio::sync::broadcast;
use uab_browser::BrowserDriver;
use uab_core::{AgentSession, LiveEvent, PolicyEngine, Store, url_matches_allowed_sites};
use uab_os::OsAgent;

#[derive(Clone)]
pub struct UniversalMcpHub {
    pub store: Store,
    pub policy: PolicyEngine,
    pub browser: BrowserDriver,
    pub os: OsAgent,
    pub external: ExternalMcpPool,
    pub events: broadcast::Sender<LiveEvent>,
}

impl UniversalMcpHub {
    pub fn new(
        store: Store,
        policy: PolicyEngine,
        browser: BrowserDriver,
        os: OsAgent,
        external: ExternalMcpPool,
        events: broadcast::Sender<LiveEvent>,
    ) -> Self {
        Self {
            store,
            policy,
            browser,
            os,
            external,
            events,
        }
    }

    pub fn emit(&self, event_type: &str, payload: Value) {
        let _ = self.events.send(LiveEvent {
            event_type: event_type.to_string(),
            payload,
            timestamp: Utc::now().to_rfc3339(),
        });
    }

    pub async fn handle_jsonrpc(
        &self,
        body: Value,
        session_token: Option<&str>,
        session_id: Option<&str>,
    ) -> Option<Value> {
        let id = body.get("id").cloned();
        let method = body
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let params = body.get("params").cloned().unwrap_or_else(|| json!({}));

        if id.is_none() && method.starts_with("notifications/") {
            return None;
        }
        let req_id = id.unwrap_or(Value::Null);

        match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": {
                        "name": "uab-daemon",
                        "version": "0.1.0"
                    }
                }
            })),
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            })),
            "tools/list" => {
                let session = self
                    .policy
                    .resolve_active_session(session_token, session_id)
                    .ok();
                let tools = self.list_tools_for_session(session.as_ref()).await;
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": { "tools": tools }
                }))
            }
            "tools/call" => {
                let tool_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                let arg_token = args.get("sessionToken").and_then(|v| v.as_str());
                let arg_sid = args.get("sessionId").and_then(|v| v.as_str());
                let resolved_tok = session_token.or(arg_token);
                let resolved_sid = session_id.or(arg_sid);

                let session = match self
                    .policy
                    .resolve_active_session(resolved_tok, resolved_sid)
                {
                    Ok(s) => s,
                    Err(e) => {
                        self.emit(
                            "tool:denied",
                            json!({ "tool": tool_name, "reason": e.to_string() }),
                        );
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": tool_err(e.to_string())
                        }));
                    }
                };

                let result = self.execute_tool(&session, tool_name, args).await;
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": result
                }))
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            })),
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
                    "Extract Accessibility tree + interactive element refs (e0, e1...) and page text via chrome.debugger.",
                    json!({ "tabId": { "type": "string" } }),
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
                    "browser_eval_js",
                    "Evaluate JavaScript inside an authorized tab via chrome.debugger.",
                    json!({
                        "tabId": { "type": "string" },
                        "expression": { "type": "string" }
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
            ]);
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
                "Run a command in WSL2 bash or Windows PowerShell (guarded by session permission mode).",
                json!({
                    "command": { "type": "string" },
                    "target": { "type": "string", "enum": ["wsl", "powershell"] },
                    "cwd": { "type": "string" },
                    "timeoutSecs": { "type": "integer" }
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
            ]);
        }

        let ext = self.external.cached_tools().await;
        for def in ext {
            let ok = match session {
                Some(s) => s
                    .allowed_mcps
                    .iter()
                    .any(|m| m == "*" || m.eq_ignore_ascii_case(&def.connector_name)),
                None => true,
            };
            if ok {
                tools.push(json!({
                    "name": def.namespaced_name,
                    "description": def.description,
                    "inputSchema": def.input_schema,
                }));
            }
        }

        tools
    }

    async fn resolve_tab_url_if_site_restricted(
        &self,
        session: &AgentSession,
        tab_id: &str,
    ) -> Option<String> {
        if session.allowed_sites.iter().any(|s| s == "*") {
            return None;
        }
        self.browser
            .get_tab(tab_id)
            .await
            .ok()
            .flatten()
            .map(|t| t.url)
    }

    pub async fn execute_tool(
        &self,
        session: &AgentSession,
        tool_name: &str,
        args: Value,
    ) -> Value {
        let args_preview = serde_json::to_string(&args).unwrap_or_default();
        let outcome: Result<Value> = async {
            // 1. External MCP dispatch (`mcp__<connector>__<tool>`)
            if let Some(rest) = tool_name.strip_prefix("mcp__") {
                let mut parts = rest.splitn(2, "__");
                let conn_name = parts.next().unwrap_or_default();
                let orig_tool = parts.next().unwrap_or_default();
                self.policy
                    .authorize_external_mcp(session, conn_name, tool_name)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let conn = self
                    .store
                    .get_connector(conn_name)?
                    .ok_or_else(|| anyhow::anyhow!("MCP connector \"{}\" not found", conn_name))?;
                if !conn.enabled {
                    anyhow::bail!("MCP connector \"{}\" is disabled", conn_name);
                }
                let res = self.external.call_tool(&conn, orig_tool, args).await?;
                return Ok(res);
            }

            // 2. Built-in Browser MCP tools
            match tool_name {
                "browser_tabs" => {
                    self.policy
                        .authorize_browser(session, tool_name, None, None, false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let tabs = self.browser.list_tabs().await?;
                    let wildcard_tab = session.allowed_tabs.iter().any(|t| t == "*");
                    let filtered: Vec<_> = tabs
                        .into_iter()
                        .filter(|t| {
                            (wildcard_tab || session.allowed_tabs.iter().any(|a| a == &t.id))
                                && url_matches_allowed_sites(&t.url, &session.allowed_sites)
                        })
                        .collect();
                    Ok(json!({ "tabs": filtered }))
                }
                "browser_open_tab" => {
                    let url = str_arg(&args, "url").unwrap_or("about:blank");
                    self.policy
                        .authorize_browser(session, tool_name, None, Some(url), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let tab = self.browser.open_tab(url).await?;
                    Ok(json!({ "tab": tab }))
                }
                "browser_close_tab" => {
                    let tid = req_str(&args, "tabId")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.close_tab(tid).await?;
                    Ok(json!({ "closed": tid }))
                }
                "browser_navigate" => {
                    let tid = req_str(&args, "tabId")?;
                    let url = req_str(&args, "url")?;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), Some(url), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let res = self.browser.navigate(tid, url).await?;
                    Ok(json!({ "tabId": tid, "url": url, "result": res }))
                }
                "browser_snapshot" => {
                    let tid = req_str(&args, "tabId")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.snapshot_interactive(tid).await
                }
                "browser_click" => {
                    let tid = req_str(&args, "tabId")?;
                    let target = req_str(&args, "target")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.click(tid, target).await
                }
                "browser_type" => {
                    let tid = req_str(&args, "tabId")?;
                    let target = req_str(&args, "target")?;
                    let text = req_str(&args, "text")?;
                    let enter = args
                        .get("pressEnter")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.type_text(tid, target, text, enter).await
                }
                "browser_scroll" => {
                    let tid = req_str(&args, "tabId")?;
                    let dy = args.get("deltaY").and_then(|v| v.as_i64()).unwrap_or(600);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.scroll(tid, dy).await
                }
                "browser_eval_js" => {
                    let tid = req_str(&args, "tabId")?;
                    let expr = req_str(&args, "expression")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let v = self.browser.eval_js(tid, expr).await?;
                    Ok(json!({ "value": v }))
                }
                "browser_screenshot" => {
                    let tid = req_str(&args, "tabId")?;
                    let full = args
                        .get("fullPage")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let b64 = self.browser.screenshot(tid, full).await?;
                    Ok(json!({ "mimeType": "image/png", "base64Length": b64.len(), "data": b64 }))
                }

                // 3. Built-in OS Agent MCP tools
                "os_fs_read" => {
                    let p = req_str(&args, "path")?;
                    let max_b = args
                        .get("maxBytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(65_536) as usize;
                    let content = self.os.fs_read(session, Path::new(p), max_b)?;
                    Ok(json!({ "path": p, "content": content }))
                }
                "os_fs_write" => {
                    let p = req_str(&args, "path")?;
                    let content = req_str(&args, "content")?;
                    let written = self.os.fs_write(session, Path::new(p), content)?;
                    Ok(json!({ "written": written.display().to_string(), "bytes": content.len() }))
                }
                "os_fs_list" => {
                    let p = req_str(&args, "path")?;
                    let depth = args.get("maxDepth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
                    let entries = self.os.fs_list(session, Path::new(p), depth, 150)?;
                    Ok(json!({ "entries": entries }))
                }
                "os_fs_search" => {
                    let p = req_str(&args, "path")?;
                    let q = req_str(&args, "query")?;
                    let matches = self.os.fs_search(session, Path::new(p), q, 80)?;
                    Ok(json!({ "matches": matches }))
                }
                "os_shell_run" => {
                    let cmd = req_str(&args, "command")?;
                    let target = str_arg(&args, "target").unwrap_or("wsl");
                    let cwd = str_arg(&args, "cwd");
                    let timeout = args
                        .get("timeoutSecs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(30);
                    let out = self.os.shell_run(session, cmd, target, cwd, timeout).await?;
                    Ok(serde_json::to_value(out)?)
                }
                "os_win_list" => {
                    let wins = self.os.list_windows(session).await?;
                    Ok(json!({ "windows": wins }))
                }
                "os_win_focus" => {
                    let q = req_str(&args, "titleContains")?;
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
                "bridge_send" => {
                    let target_id = req_str(&args, "toSessionId")?;
                    let msg_body = req_str(&args, "message")?;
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
                    Ok(json!({ "messages": msgs }))
                }
                "bridge_request_approval" => {
                    let cat = str_arg(&args, "category").unwrap_or("approval");
                    let title = req_str(&args, "title")?;
                    let detail = str_arg(&args, "detail").unwrap_or("");
                    let apr = self
                        .store
                        .create_approval(&session.id, cat, title, detail)?;
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    Ok(json!({ "approval": apr }))
                }

                _ => Err(anyhow::anyhow!("Unknown tool: {}", tool_name)),
            }
        }
        .await;

        match outcome {
            Ok(val) => {
                if let Ok(ev) = self.store.record_audit(
                    "tool_call",
                    Some(&session.id),
                    Some(tool_name),
                    true,
                    "ok",
                ) {
                    self.emit("audit:event", serde_json::to_value(&ev).unwrap());
                }
                if val.get("content").and_then(|c| c.as_array()).is_some() {
                    return val;
                }
                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }],
                    "isError": false
                })
            }
            Err(e) => {
                let mut msg = e.to_string();
                // In Ask mode, automatically create a pending ApprovalRequest card so it appears in the Side Panel
                if msg.starts_with("APPROVAL_REQUIRED:") {
                    let detail = format!("{} | args: {}", msg, args_preview.chars().take(240).collect::<String>());
                    if let Ok(apr) = self.store.create_approval(
                        &session.id,
                        "ask_mode",
                        &format!("{} ({})", tool_name, session.name),
                        &detail,
                    ) {
                        self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                        msg = format!("{} [approvalId={}]", msg, apr.id);
                    }
                }
                self.emit(
                    "audit:event",
                    json!({
                        "eventType": "tool_error",
                        "sessionId": session.id,
                        "toolName": tool_name,
                        "allowed": false,
                        "reason": msg,
                        "createdAt": Utc::now().to_rfc3339(),
                    }),
                );
                tool_err(msg)
            }
        }
    }
}

fn tool_schema(name: &str, description: &str, properties: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties
        }
    })
}

fn tool_err(msg: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    str_arg(args, key).ok_or_else(|| anyhow::anyhow!("Missing required argument \"{}\"", key))
}
