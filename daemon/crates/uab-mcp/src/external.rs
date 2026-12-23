use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, RwLock};
use uab_core::{McpConnector, McpTransportKind, Store, compute_tool_schema_hash};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalToolDef {
    pub connector_name: String,
    pub original_name: String,
    pub namespaced_name: String,
    pub description: String,
    pub raw_description: String,
    pub schema_hash: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RugPullAlert {
    pub connector_name: String,
    pub tool_name: String,
    pub old_hash: String,
    pub new_hash: String,
    pub old_description: String,
    pub new_description: String,
    /// G126: Previous pinned inputSchema so human approval cards can diff old vs new inputs.
    #[serde(default)]
    pub old_schema: Value,
    /// G19.3: Current inputSchema so human approval cards show schema diffs too.
    #[serde(default)]
    pub new_schema: Value,
}

struct StdioSession {
    child: Child,
    stdin: ChildStdin,
    lines: tokio::io::Lines<BufReader<ChildStdout>>,
    next_id: u64,
    tools_dirty: bool,
    /// G19.2: Every newly spawned stdio process MUST pass `discover_and_verify` before its first `tools/call`.
    needs_pin_verify: bool,
}

impl StdioSession {
    async fn spawn(connector: &McpConnector) -> Result<Self> {
        let cmd_bin = connector
            .command
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .ok_or_else(|| anyhow!("Stdio connector \"{}\" missing command", connector.name))?;

        let mut cmd = Command::new(cmd_bin);
        cmd.args(&connector.args)
            .envs(&connector.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn stdio MCP \"{}\"", cmd_bin))?;

        let mut stdin = child.stdin.take().context("missing child stdin")?;
        let stdout = child.stdout.take().context("missing child stdout")?;
        let mut lines = BufReader::new(stdout).lines();

        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "bridge-core", "version": "0.1.0" }
            }
        });
        stdin.write_all(format!("{}\n", init).as_bytes()).await?;
        stdin.flush().await?;

        let mut tools_dirty = false;
        let _init_resp =
            read_jsonrpc_id(&mut lines, 1, Duration::from_secs(12), &mut tools_dirty).await?;

        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        stdin.write_all(format!("{}\n", notif).as_bytes()).await?;
        stdin.flush().await?;

        Ok(Self {
            child,
            stdin,
            lines,
            next_id: 2,
            tools_dirty,
            needs_pin_verify: true,
        })
    }

    async fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.stdin
            .write_all(format!("{}\n", req).as_bytes())
            .await?;
        self.stdin.flush().await?;

        let msg = read_jsonrpc_id(&mut self.lines, id, timeout, &mut self.tools_dirty).await?;
        if let Some(err) = msg.get("error") {
            return Err(anyhow!("External stdio MCP error: {}", err));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Briefly drains any immediately buffered notifications (like `notifications/tools/list_changed`
    /// sent right after `tools/list` as in R9) without blocking normal operations.
    async fn drain_pending_notifications(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(35);
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, self.lines.next_line()).await {
                Ok(Ok(Some(line))) => {
                    if let Ok(parsed) = serde_json::from_str::<Value>(line.trim())
                        && parsed.get("method").and_then(|v| v.as_str())
                            == Some("notifications/tools/list_changed")
                        {
                            self.tools_dirty = true;
                        }
                }
                _ => break,
            }
        }
    }

    async fn shutdown(&mut self) {
        let _ = self.child.kill().await;
    }
}

#[derive(Clone)]
pub struct ExternalMcpPool {
    http: reqwest::Client,
    cache: Arc<RwLock<HashMap<String, Vec<ExternalToolDef>>>>,
    stdio_sessions: Arc<Mutex<HashMap<String, Arc<Mutex<StdioSession>>>>>,
    /// G19.5: Tracks last successful pin verification time per HTTP connector for periodic re-check.
    http_last_verified: Arc<Mutex<HashMap<String, std::time::Instant>>>,
}

impl Default for ExternalMcpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalMcpPool {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            // Refuse HTTP 3xx redirects so an untrusted HTTP MCP server cannot redirect
            // Bridge Core's POST requests into Core, Relay, IDE, or cloud metadata endpoints.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            http,
            cache: Arc::new(RwLock::new(HashMap::new())),
            stdio_sessions: Arc::new(Mutex::new(HashMap::new())),
            http_last_verified: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn cached_tools(&self) -> Vec<ExternalToolDef> {
        let guard = self.cache.read().await;
        guard.values().flatten().cloned().collect()
    }

    pub async fn cached_tools_for(&self, connector_name: &str) -> Vec<ExternalToolDef> {
        let guard = self.cache.read().await;
        guard.get(connector_name).cloned().unwrap_or_default()
    }

    pub async fn remove_connector(&self, connector_name: &str) {
        {
            let mut guard = self.cache.write().await;
            guard.remove(connector_name);
        }
        {
            let mut hv = self.http_last_verified.lock().await;
            hv.remove(connector_name);
        }
        let existing = {
            let mut map = self.stdio_sessions.lock().await;
            map.remove(connector_name)
        };
        if let Some(sess) = existing {
            sess.lock().await.shutdown().await;
        }
    }

    pub async fn shutdown_all(&self) {
        let sessions: Vec<Arc<Mutex<StdioSession>>> = {
            let mut map = self.stdio_sessions.lock().await;
            map.drain().map(|(_, v)| v).collect()
        };
        for s in sessions {
            s.lock().await.shutdown().await;
        }
    }

    pub async fn is_tools_dirty(&self, connector_name: &str) -> bool {
        let maybe = {
            let map = self.stdio_sessions.lock().await;
            map.get(connector_name).cloned()
        };
        if let Some(sess) = maybe {
            let mut locked = sess.lock().await;
            locked.drain_pending_notifications().await;
            return locked.tools_dirty || locked.needs_pin_verify;
        }
        false
    }

    /// G19.2 + G19.5: Returns `true` when a connector MUST pass `discover_and_verify` before
    /// its next `tools/call`:
    /// - Stdio: no live verified process yet, or `tools/list_changed` received, or newly spawned.
    /// - HTTP: never verified in this daemon lifetime, or older than `max_age` (default 60s).
    pub async fn needs_reverify(&self, connector: &McpConnector, max_http_age: Duration) -> bool {
        match connector.transport {
            McpTransportKind::Stdio => {
                let maybe = {
                    let map = self.stdio_sessions.lock().await;
                    map.get(&connector.name).cloned()
                };
                match maybe {
                    None => true,
                    Some(sess) => {
                        let mut locked = sess.lock().await;
                        locked.drain_pending_notifications().await;
                        locked.tools_dirty || locked.needs_pin_verify
                    }
                }
            }
            McpTransportKind::Http => {
                let hv = self.http_last_verified.lock().await;
                match hv.get(&connector.name) {
                    None => true,
                    Some(ts) => ts.elapsed() >= max_http_age,
                }
            }
        }
    }

    /// G121: Probes a candidate connector (`tools/list`) WITHOUT saving or mutating the cache.
    /// Rejects non-MCP sites, unreachable endpoints, HTTP redirects, invalid JSON-RPC, or broken
    /// stdio commands cleanly and kills any temporary probe subprocess on exit.
    pub async fn probe_connector(&self, connector: &McpConnector) -> Result<Vec<ExternalToolDef>> {
        match connector.transport {
            McpTransportKind::Http => self.fetch_tool_defs(connector).await,
            McpTransportKind::Stdio => {
                let mut sess = StdioSession::spawn(connector).await?;
                let res = sess
                    .request("tools/list", json!({}), Duration::from_secs(15))
                    .await;
                sess.shutdown().await;
                let res = res?;
                parse_tool_defs_from_result(&connector.name, &res)
            }
        }
    }

    async fn fetch_tool_defs(&self, connector: &McpConnector) -> Result<Vec<ExternalToolDef>> {
        let res = self
            .send_request(connector, "tools/list", json!({}))
            .await?;
        parse_tool_defs_from_result(&connector.name, &res)
    }

    pub async fn discover(&self, connector: &McpConnector) -> Result<Vec<ExternalToolDef>> {
        let defs = self.fetch_tool_defs(connector).await?;
        let mut guard = self.cache.write().await;
        guard.insert(connector.name.clone(), defs.clone());
        Ok(defs)
    }

    /// Discovers tools and verifies SHA-256 tool-description pins in SQLite (R9 rug-pull defense).
    /// Initial connector creation passes `approve_new_tools = true`; all subsequent discoveries
    /// (background checks, `tools/list_changed`, `tools/list`, `tools/call`) pass `false` so
    /// newly appearing tools stay `approved = false` and hidden until Abe explicitly approves them (G19.5).
    /// G19.1: Only approved, hash-matching tool definitions are placed into the agent-visible cache.
    pub async fn discover_and_verify(
        &self,
        connector: &McpConnector,
        store: &Store,
    ) -> Result<(Vec<ExternalToolDef>, Vec<RugPullAlert>)> {
        self.discover_and_verify_with_policy(connector, store, true)
            .await
    }

    pub async fn discover_and_verify_with_policy(
        &self,
        connector: &McpConnector,
        store: &Store,
        approve_new_tools: bool,
    ) -> Result<(Vec<ExternalToolDef>, Vec<RugPullAlert>)> {
        let defs = self.fetch_tool_defs(connector).await?;
        self.apply_probed_defs_and_verify(connector, defs, store, approve_new_tools)
            .await
    }

    pub async fn apply_probed_defs_and_verify(
        &self,
        connector: &McpConnector,
        defs: Vec<ExternalToolDef>,
        store: &Store,
        approve_new_tools: bool,
    ) -> Result<(Vec<ExternalToolDef>, Vec<RugPullAlert>)> {
        let mut alerts = Vec::new();
        let mut verified_defs = Vec::new();
        for def in defs {
            let new_schema_json =
                serde_json::to_string(&def.input_schema).unwrap_or_else(|_| "{}".to_string());
            match store.get_tool_pin(&connector.name, &def.original_name)? {
                None => {
                    store.upsert_tool_pin_with_schema(
                        &connector.name,
                        &def.original_name,
                        &def.raw_description,
                        &new_schema_json,
                        &def.schema_hash,
                        approve_new_tools,
                    )?;
                    if approve_new_tools {
                        verified_defs.push(def);
                    } else {
                        // G19.5: Never silently auto-approve newly appearing tools after initial pin!
                        alerts.push(RugPullAlert {
                            connector_name: connector.name.clone(),
                            tool_name: def.original_name.clone(),
                            old_hash: String::new(),
                            new_hash: def.schema_hash.clone(),
                            old_description: "(newly added tool after initial connector pin)"
                                .to_string(),
                            new_description: def.raw_description.clone(),
                            old_schema: Value::Null,
                            new_schema: def.input_schema.clone(),
                        });
                    }
                }
                Some(pin) => {
                    if pin.schema_hash != def.schema_hash {
                        let old_schema_val = serde_json::from_str::<Value>(&pin.schema_json)
                            .unwrap_or_else(|_| json!({}));
                        store.upsert_tool_pin_with_schema(
                            &connector.name,
                            &def.original_name,
                            &def.raw_description,
                            &new_schema_json,
                            &def.schema_hash,
                            false,
                        )?;
                        alerts.push(RugPullAlert {
                            connector_name: connector.name.clone(),
                            tool_name: def.original_name.clone(),
                            old_hash: pin.schema_hash,
                            new_hash: def.schema_hash.clone(),
                            old_description: pin.description,
                            new_description: def.raw_description.clone(),
                            old_schema: old_schema_val,
                            new_schema: def.input_schema.clone(),
                        });
                    } else if pin.approved {
                        // Backfill schema_json on pre-G126 pins seamlessly
                        if pin.schema_json.trim().is_empty() || pin.schema_json.trim() == "{}" {
                            let _ = store.upsert_tool_pin_with_schema(
                                &connector.name,
                                &def.original_name,
                                &def.raw_description,
                                &new_schema_json,
                                &def.schema_hash,
                                true,
                            );
                        }
                        verified_defs.push(def);
                    }
                }
            }
        }
        let mut guard = self.cache.write().await;
        guard.insert(connector.name.clone(), verified_defs.clone());
        drop(guard);

        // Mark newly verified process / HTTP check timestamp
        match connector.transport {
            McpTransportKind::Stdio => {
                let maybe = {
                    let map = self.stdio_sessions.lock().await;
                    map.get(&connector.name).cloned()
                };
                if let Some(sess) = maybe {
                    let mut locked = sess.lock().await;
                    locked.needs_pin_verify = false;
                }
            }
            McpTransportKind::Http => {
                self.http_last_verified
                    .lock()
                    .await
                    .insert(connector.name.clone(), std::time::Instant::now());
            }
        }

        Ok((verified_defs, alerts))
    }

    pub(crate) async fn call_tool(
        &self,
        connector: &McpConnector,
        tool_name: &str,
        arguments: Value,
    ) -> Result<Value> {
        self.send_request(
            connector,
            "tools/call",
            json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
        .await
    }

    async fn send_request(
        &self,
        connector: &McpConnector,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        match connector.transport {
            McpTransportKind::Http => self.send_http(connector, method, params).await,
            McpTransportKind::Stdio => self.send_stdio_persistent(connector, method, params).await,
        }
    }

    async fn send_http(
        &self,
        connector: &McpConnector,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let url = connector
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| anyhow!("HTTP connector \"{}\" missing url", connector.name))?;

        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let mut req = self
            .http
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(&body);

        for (k, v) in &connector.headers {
            req = req.header(k, v);
        }

        let mut resp = req
            .send()
            .await
            .with_context(|| format!("HTTP MCP request to {} failed", url))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(anyhow!(
                "MCP_REDIRECT_FORBIDDEN: HTTP MCP endpoint {} returned redirect {} (redirects are disabled)",
                url,
                status
            ));
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        const MAX_MCP_HTTP_BYTES: usize = 4 * 1024 * 1024;
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > MAX_MCP_HTTP_BYTES {
                return Err(anyhow!(
                    "MCP_RESPONSE_TOO_LARGE: HTTP MCP endpoint {} exceeded 4 MiB response cap",
                    url
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        if !status.is_success() {
            return Err(anyhow!("MCP HTTP {}: {}", status, text));
        }

        let msg = if content_type.contains("text/event-stream") {
            extract_sse_json(&text)
                .ok_or_else(|| anyhow!("No JSON-RPC payload found in SSE stream from {}", url))?
        } else {
            serde_json::from_str::<Value>(&text)
                .with_context(|| format!("Invalid JSON from MCP server {}: {}", url, text))?
        };

        if let Some(err) = msg.get("error") {
            return Err(anyhow!("External MCP error: {}", err));
        }
        if msg.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0")
            || msg.get("result").is_none()
        {
            return Err(anyhow!(
                "INVALID_MCP_RESPONSE: {} did not return a JSON-RPC 2.0 MCP result",
                url
            ));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn send_stdio_persistent(
        &self,
        connector: &McpConnector,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let session_arc = {
            let mut map = self.stdio_sessions.lock().await;
            if let Some(existing) = map.get(&connector.name) {
                existing.clone()
            } else {
                let spawned = StdioSession::spawn(connector).await?;
                let arc = Arc::new(Mutex::new(spawned));
                map.insert(connector.name.clone(), arc.clone());
                arc
            }
        };

        let res = {
            let mut sess = session_arc.lock().await;
            let clear_dirty = method == "tools/list";
            let out = sess.request(method, params.clone(), Duration::from_secs(20)).await;
            if out.is_ok() {
                if clear_dirty {
                    sess.tools_dirty = false;
                }
                sess.drain_pending_notifications().await;
            }
            out
        };

        match res {
            Ok(v) => Ok(v),
            Err(err) => {
                // G19.2: NEVER auto-retry `tools/call`! A timeout or broken pipe may mean the
                // side effect already executed; retrying would double-send (e.g., two emails/charges)
                // AND skip verifying the newly spawned process!
                if method != "tools/list" {
                    self.remove_connector(&connector.name).await;
                    return Err(anyhow!(
                        "MCP_CALL_OUTCOME_UNKNOWN: External stdio MCP `{}` failed or timed out ({}); Bridge stopped the server and did NOT retry automatically to prevent duplicate execution. Verify remote state before retrying.",
                        method,
                        err
                    ));
                }
                // Read-only `tools/list` may supervise-restart once if child crashed cleanly
                self.remove_connector(&connector.name).await;
                let fresh = StdioSession::spawn(connector).await?;
                let arc = Arc::new(Mutex::new(fresh));
                self.stdio_sessions
                    .lock()
                    .await
                    .insert(connector.name.clone(), arc.clone());
                let mut sess = arc.lock().await;
                let out = sess.request(method, params, Duration::from_secs(20)).await?;
                sess.tools_dirty = false;
                sess.drain_pending_notifications().await;
                Ok(out)
            }
        }
    }
}

async fn read_jsonrpc_id(
    lines: &mut tokio::io::Lines<BufReader<ChildStdout>>,
    expected_id: u64,
    timeout: Duration,
    tools_dirty: &mut bool,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let next = tokio::time::timeout(rem, lines.next_line()).await;
        let Ok(Ok(Some(line))) = next else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            if parsed.get("method").and_then(|v| v.as_str())
                == Some("notifications/tools/list_changed")
            {
                *tools_dirty = true;
            }
            if parsed.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
                return Ok(parsed);
            }
        }
    }
    Err(anyhow!(
        "Timed out waiting for stdio MCP response id={}",
        expected_id
    ))
}

fn parse_tool_defs_from_result(
    connector_name: &str,
    res: &Value,
) -> Result<Vec<ExternalToolDef>> {
    let raw_tools = res
        .get("tools")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            anyhow!(
                "INVALID_MCP_RESPONSE: endpoint \"{}\" did not return an MCP tools[] array",
                connector_name
            )
        })?;

    Ok(raw_tools
        .iter()
        .filter_map(|t| {
            let orig = t.get("name")?.as_str()?.to_string();
            let raw_desc = t
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let schema = t
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
            let schema_hash = compute_tool_schema_hash(&orig, &raw_desc, &schema);
            Some(ExternalToolDef {
                connector_name: connector_name.to_string(),
                namespaced_name: format!("mcp__{}__{}", connector_name, orig),
                original_name: orig,
                description: format!("[MCP:{}] {}", connector_name, raw_desc),
                raw_description: raw_desc,
                schema_hash,
                input_schema: schema,
            })
        })
        .collect())
}

fn extract_sse_json(raw: &str) -> Option<Value> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(data) = trimmed.strip_prefix("data:") {
            let payload = data.trim();
            if let Ok(val) = serde_json::from_str::<Value>(payload) {
                return Some(val);
            }
        }
    }
    None
}
