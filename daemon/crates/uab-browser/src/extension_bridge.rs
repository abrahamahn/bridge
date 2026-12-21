use anyhow::{Result, anyhow};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionInfo {
    pub connected: bool,
    pub transport: Option<String>,
    pub extension_version: Option<String>,
    pub connected_at: Option<String>,
    pub attached_tabs: Vec<String>,
}

struct BridgeInner {
    conn_id: u64,
    tx: Option<mpsc::UnboundedSender<String>>,
    transport: Option<String>,
    extension_version: Option<String>,
    connected_at: Option<String>,
    attached_tabs: Vec<String>,
    pending: HashMap<String, oneshot::Sender<Result<Value>>>,
}

#[derive(Clone)]
pub struct ExtensionBridge {
    inner: Arc<Mutex<BridgeInner>>,
}

impl Default for ExtensionBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionBridge {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BridgeInner {
                conn_id: 0,
                tx: None,
                transport: None,
                extension_version: None,
                connected_at: None,
                attached_tabs: Vec::new(),
                pending: HashMap::new(),
            })),
        }
    }

    pub async fn register(
        &self,
        tx: mpsc::UnboundedSender<String>,
        transport: impl Into<String>,
    ) -> u64 {
        let mut g = self.inner.lock().await;
        g.conn_id += 1;
        let id = g.conn_id;
        // Fail any stale pending requests from a prior connection
        for (_, waiter) in g.pending.drain() {
            let _ = waiter.send(Err(anyhow!("Extension reconnected")));
        }
        g.tx = Some(tx);
        g.transport = Some(transport.into());
        g.connected_at = Some(Utc::now().to_rfc3339());
        g.attached_tabs.clear();
        id
    }

    pub async fn unregister(&self, conn_id: u64) {
        let mut g = self.inner.lock().await;
        if g.conn_id != conn_id {
            return;
        }
        g.tx = None;
        g.transport = None;
        g.extension_version = None;
        g.connected_at = None;
        g.attached_tabs.clear();
        for (_, waiter) in g.pending.drain() {
            let _ = waiter.send(Err(anyhow!("Extension disconnected")));
        }
    }

    pub async fn is_connected(&self) -> bool {
        let g = self.inner.lock().await;
        g.tx.as_ref().is_some_and(|tx| !tx.is_closed())
    }

    pub async fn info(&self) -> ExtensionInfo {
        let g = self.inner.lock().await;
        let connected = g.tx.as_ref().is_some_and(|tx| !tx.is_closed());
        ExtensionInfo {
            connected,
            transport: if connected { g.transport.clone() } else { None },
            extension_version: if connected {
                g.extension_version.clone()
            } else {
                None
            },
            connected_at: if connected {
                g.connected_at.clone()
            } else {
                None
            },
            attached_tabs: if connected {
                g.attached_tabs.clone()
            } else {
                Vec::new()
            },
        }
    }

    /// Process a JSON frame received from the MV3 extension over WebSocket or Native Messaging.
    pub async fn handle_incoming(&self, raw: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(raw) else {
            return;
        };

        // 1. RPC response correlation by id
        if let Some(id) = msg.get("id").and_then(|v| v.as_str()) {
            let waiter = {
                let mut g = self.inner.lock().await;
                g.pending.remove(id)
            };
            if let Some(tx) = waiter {
                if let Some(err) = msg.get("error").filter(|v| !v.is_null()) {
                    let err_msg = err
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| {
                            err.get("message")
                                .and_then(|m| m.as_str())
                                .map(str::to_string)
                        })
                        .unwrap_or_else(|| err.to_string());
                    let _ = tx.send(Err(anyhow!("Extension error: {}", err_msg)));
                } else {
                    let res = msg.get("result").cloned().unwrap_or(Value::Null);
                    let _ = tx.send(Ok(res));
                }
                return;
            }
        }

        // 2. Control / status messages from the extension
        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or_default();
        match msg_type {
            "hello" | "status" => {
                let mut g = self.inner.lock().await;
                if let Some(ver) = msg.get("version").and_then(|v| v.as_str()) {
                    g.extension_version = Some(ver.to_string());
                }
                if let Some(tabs) = msg.get("attachedTabs").and_then(|v| v.as_array()) {
                    g.attached_tabs = tabs
                        .iter()
                        .filter_map(|v| {
                            v.as_str()
                                .map(str::to_string)
                                .or_else(|| v.as_i64().map(|n| n.to_string()))
                        })
                        .collect();
                }
            }
            "ping" => {
                let g = self.inner.lock().await;
                if let Some(tx) = &g.tx {
                    let _ = tx.send(json!({ "type": "pong", "ts": Utc::now().to_rfc3339() }).to_string());
                }
            }
            _ => {}
        }
    }

    pub async fn request(&self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let req_id = format!("rpc_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (resp_tx, resp_rx) = oneshot::channel();

        {
            let mut g = self.inner.lock().await;
            let Some(tx) = g.tx.as_ref().filter(|tx| !tx.is_closed()).cloned() else {
                return Err(anyhow!("MV3 extension is not connected"));
            };
            let payload = json!({
                "id": req_id,
                "type": "rpc",
                "method": method,
                "params": params,
            })
            .to_string();
            g.pending.insert(req_id.clone(), resp_tx);
            if tx.send(payload).is_err() {
                g.pending.remove(&req_id);
                return Err(anyhow!("Failed to send RPC to MV3 extension"));
            }
        }

        match tokio::time::timeout(timeout, resp_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(anyhow!("Extension RPC channel closed for \"{}\"", method)),
            Err(_) => {
                let mut g = self.inner.lock().await;
                g.pending.remove(&req_id);
                Err(anyhow!(
                    "Extension RPC \"{}\" timed out after {}s",
                    method,
                    timeout.as_secs()
                ))
            }
        }
    }

    pub async fn notify(&self, method: &str, params: Value) -> bool {
        let g = self.inner.lock().await;
        let Some(tx) = g.tx.as_ref().filter(|tx| !tx.is_closed()) else {
            return false;
        };
        let payload = json!({
            "type": "event",
            "method": method,
            "params": params,
        })
        .to_string();
        tx.send(payload).is_ok()
    }
}
