use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::RwLock;
use uab_core::{McpConnector, McpTransportKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalToolDef {
    pub connector_name: String,
    pub original_name: String,
    pub namespaced_name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Clone)]
pub struct ExternalMcpPool {
    http: reqwest::Client,
    cache: Arc<RwLock<HashMap<String, Vec<ExternalToolDef>>>>,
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
            .build()
            .expect("reqwest client");
        Self {
            http,
            cache: Arc::new(RwLock::new(HashMap::new())),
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
        let mut guard = self.cache.write().await;
        guard.remove(connector_name);
    }

    pub async fn discover(&self, connector: &McpConnector) -> Result<Vec<ExternalToolDef>> {
        let res = self
            .send_request(connector, "tools/list", json!({}))
            .await?;

        let raw_tools = res
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let defs: Vec<ExternalToolDef> = raw_tools
            .into_iter()
            .filter_map(|t| {
                let orig = t.get("name")?.as_str()?.to_string();
                let desc = t
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let schema = t
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                Some(ExternalToolDef {
                    connector_name: connector.name.clone(),
                    namespaced_name: format!("mcp__{}__{}", connector.name, orig),
                    original_name: orig,
                    description: format!("[MCP:{}] {}", connector.name, desc),
                    input_schema: schema,
                })
            })
            .collect();

        let mut guard = self.cache.write().await;
        guard.insert(connector.name.clone(), defs.clone());
        Ok(defs)
    }

    pub async fn call_tool(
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
            McpTransportKind::Stdio => self.send_stdio(connector, method, params).await,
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

        let resp = req
            .send()
            .await
            .with_context(|| format!("HTTP MCP request to {} failed", url))?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = resp.text().await?;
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
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn send_stdio(
        &self,
        connector: &McpConnector,
        method: &str,
        params: Value,
    ) -> Result<Value> {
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
            .stderr(Stdio::null());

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
                "clientInfo": { "name": "uab-daemon", "version": "0.1.0" }
            }
        });
        stdin
            .write_all(format!("{}\n", init).as_bytes())
            .await?;
        stdin.flush().await?;

        let _init_resp = read_jsonrpc_id(&mut lines, 1, Duration::from_secs(12)).await?;

        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params,
        });
        stdin
            .write_all(format!("{}\n{}\n", notif, req).as_bytes())
            .await?;
        stdin.flush().await?;

        let resp = read_jsonrpc_id(&mut lines, 2, Duration::from_secs(20)).await;
        let _ = child.kill().await;
        let msg = resp?;

        if let Some(err) = msg.get("error") {
            return Err(anyhow!("External stdio MCP error: {}", err));
        }
        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
    }
}

async fn read_jsonrpc_id(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    expected_id: u64,
    timeout: Duration,
) -> Result<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let next = tokio::time::timeout(timeout, lines.next_line()).await;
        let Ok(Ok(Some(line))) = next else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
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
