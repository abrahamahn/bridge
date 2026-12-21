pub mod external;
pub mod hub;

pub use external::{ExternalMcpPool, ExternalToolDef};
pub use hub::UniversalMcpHub;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::sync::{broadcast, mpsc};
    use uab_browser::BrowserDriver;
    use uab_core::{CreateSessionInput, KillSwitch, LiveEvent, PermissionMode, PolicyEngine, Store};
    use uab_os::OsAgent;

    #[tokio::test]
    async fn mcp_hub_routes_extension_snapshot_enforces_modes_and_enqueues_ask_approval() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser.clone(), os, external, tx);

        // Attach a mock MV3 extension
        let (ext_tx, mut ext_rx) = mpsc::unbounded_channel::<String>();
        let _cid = browser.extension.register(ext_tx, "ws").await;
        let bridge_clone = browser.extension.clone();
        tokio::spawn(async move {
            while let Some(raw) = ext_rx.recv().await {
                let req: serde_json::Value = serde_json::from_str(&raw).unwrap();
                if let Some(id) = req.get("id").and_then(|v| v.as_str()) {
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let result = match method {
                        "browser_snapshot" => json!({
                            "url": "https://github.com/abrahamahn",
                            "title": "GitHub",
                            "elementCount": 1,
                            "elements": [{ "ref": "e0", "tag": "a", "label": "Repos" }],
                            "axTree": [{ "role": "RootWebArea", "name": "GitHub" }]
                        }),
                        _ => json!({}),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    bridge_clone.handle_incoming(&resp).await;
                }
            }
        });

        let ses_guard = store
            .create_session(CreateSessionInput {
                name: "guard-reader".into(),
                permission_mode: Some(PermissionMode::Guard),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();

        let ses_ask = store
            .create_session(CreateSessionInput {
                name: "ask-writer".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();

        // Guard mode CAN read snapshot via connected MV3 extension
        let snap = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "browser_snapshot", "arguments": { "tabId": "101" } }
                }),
                Some(&ses_guard.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(snap["result"]["isError"], false);
        assert!(snap["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("RootWebArea"));

        // Guard mode CANNOT click (read-only)
        let denied = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "browser_click", "arguments": { "tabId": "101", "target": "e0" } }
                }),
                Some(&ses_guard.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(denied["result"]["isError"], true);
        assert!(denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Guard (read-only)"));

        // Ask mode click returns APPROVAL_REQUIRED and automatically creates a pending approval card
        let ask_res = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": { "name": "browser_click", "arguments": { "tabId": "101", "target": "e0" } }
                }),
                Some(&ses_ask.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(ask_res["result"]["isError"], true);
        assert!(ask_res["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("approvalId=apr_"));
        assert_eq!(store.list_approvals(true, 10).unwrap().len(), 1);
    }
}
