pub mod extension_bridge;

pub use extension_bridge::{ExtensionBridge, ExtensionInfo};

use anyhow::{Context, Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserTab {
    pub id: String,
    pub title: String,
    pub url: String,
    #[serde(rename = "type", default = "default_tab_type")]
    pub target_type: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub ws_url: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub window_id: Option<i64>,
}

fn default_tab_type() -> String {
    "page".to_string()
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotOpts {
    pub ref_start: u64,
    pub preserve_refs: bool,
    pub text_offset: Option<u64>,
    pub text_limit: Option<u64>,
    pub element_offset: Option<u64>,
    pub element_limit: Option<u64>,
    /// G98: Only fetch the CDP Accessibility tree when explicitly requested (`verbose: true`).
    pub include_ax_tree: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserHealth {
    pub connected: bool,
    pub mode: String,
    pub extension: ExtensionInfo,
    pub cdp_connected: bool,
    pub cdp_endpoint: String,
    pub browser_version: Option<String>,
    pub tab_count: usize,
    pub error: Option<String>,
}

/// Unified browser driver: routes through the authenticated MV3 Chrome Agent Extension
/// or in-process Tauri+CEF shell (`/ws/extension`). Direct unauthenticated CDP (`:9222`)
/// is DISABLED by default (fixes M3 / MASTER_PROMPT §1) unless explicitly opted into via
/// `--dev-insecure-cdp`.
#[derive(Clone)]
pub struct BrowserDriver {
    pub extension: ExtensionBridge,
    pub cdp: CdpBrowser,
    pub allow_insecure_cdp: bool,
}

impl BrowserDriver {
    pub fn new(cdp_endpoint: impl Into<String>) -> Self {
        Self::new_with_cdp_policy(cdp_endpoint, false)
    }

    pub fn new_with_cdp_policy(cdp_endpoint: impl Into<String>, allow_insecure_cdp: bool) -> Self {
        Self {
            extension: ExtensionBridge::new(),
            cdp: CdpBrowser::new(cdp_endpoint),
            allow_insecure_cdp,
        }
    }

    fn require_cdp_allowed(&self) -> Result<()> {
        if !self.allow_insecure_cdp {
            return Err(anyhow!(
                "No authenticated MV3 extension or CEF shell connected on /ws/extension (unauthenticated :9222 CDP fallback is disabled by default for security; pass --dev-insecure-cdp only for local dev)."
            ));
        }
        Ok(())
    }

    pub async fn health(&self) -> BrowserHealth {
        let ext = self.extension.info().await;
        if ext.connected {
            let tabs = self.list_tabs().await.unwrap_or_default();
            return BrowserHealth {
                connected: true,
                mode: "extension".to_string(),
                extension: ext,
                cdp_connected: false,
                cdp_endpoint: self.cdp.endpoint().to_string(),
                browser_version: Some("Chrome MV3 Agent Extension / CEF Shell".to_string()),
                tab_count: tabs.len(),
                error: None,
            };
        }

        if !self.allow_insecure_cdp {
            return BrowserHealth {
                connected: false,
                mode: "disconnected".to_string(),
                extension: ext,
                cdp_connected: false,
                cdp_endpoint: "disabled (secure default)".to_string(),
                browser_version: None,
                tab_count: 0,
                error: Some(
                    "Connect the Bridge MV3 companion extension or Tauri+CEF shell on /ws/extension."
                        .into(),
                ),
            };
        }

        let cdp_health = self.cdp.health().await;
        BrowserHealth {
            connected: cdp_health.connected,
            mode: if cdp_health.connected {
                "cdp_dev_insecure".to_string()
            } else {
                "disconnected".to_string()
            },
            extension: ext,
            cdp_connected: cdp_health.connected,
            cdp_endpoint: cdp_health.cdp_endpoint,
            browser_version: cdp_health.browser_version,
            tab_count: cdp_health.tab_count,
            error: cdp_health.error,
        }
    }

    pub async fn list_tabs(&self) -> Result<Vec<BrowserTab>> {
        if self.extension.is_connected().await {
            let val = self
                .extension
                .request("browser_tabs", json!({}), Duration::from_secs(10))
                .await?;
            let tabs_val = val.get("tabs").cloned().unwrap_or(val);
            let tabs: Vec<BrowserTab> = serde_json::from_value(tabs_val)
                .context("failed to parse tabs from MV3 extension")?;
            return Ok(tabs);
        }
        self.require_cdp_allowed()?;
        self.cdp.list_tabs().await
    }

    pub async fn get_tab(&self, tab_id: &str) -> Result<Option<BrowserTab>> {
        let tabs = self.list_tabs().await?;
        Ok(tabs.into_iter().find(|t| t.id == tab_id))
    }

    pub async fn open_tab(&self, target_url: &str) -> Result<BrowserTab> {
        if self.extension.is_connected().await {
            let val = self
                .extension
                .request(
                    "browser_open_tab",
                    json!({ "url": target_url }),
                    Duration::from_secs(12),
                )
                .await?;
            let tab_val = val.get("tab").cloned().unwrap_or(val);
            return serde_json::from_value(tab_val)
                .context("failed to parse opened tab from MV3 extension");
        }
        self.require_cdp_allowed()?;
        self.cdp.open_tab(target_url).await
    }

    pub async fn close_tab(&self, tab_id: &str) -> Result<()> {
        if self.extension.is_connected().await {
            self.extension
                .request(
                    "browser_close_tab",
                    json!({ "tabId": tab_id }),
                    Duration::from_secs(10),
                )
                .await?;
            return Ok(());
        }
        self.require_cdp_allowed()?;
        self.cdp.close_tab(tab_id).await
    }

    pub async fn navigate(&self, tab_id: &str, url: &str) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_navigate",
                    json!({ "tabId": tab_id, "url": url }),
                    Duration::from_secs(15),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.navigate(tab_id, url).await
    }

    pub async fn snapshot_interactive(&self, tab_id: &str) -> Result<Value> {
        self.snapshot_interactive_opts(tab_id, 0, false).await
    }

    /// G37 (H-10): Snapshot with monotonic `ref_start` (never reuses ref IDs) or
    /// `preserve_refs: true` (live pre-action inspection without renumbering existing refs).
    pub async fn snapshot_interactive_opts(
        &self,
        tab_id: &str,
        ref_start: u64,
        preserve_refs: bool,
    ) -> Result<Value> {
        self.snapshot_interactive_with_opts(
            tab_id,
            SnapshotOpts {
                ref_start,
                preserve_refs,
                ..Default::default()
            },
        )
        .await
    }

    /// G37 + G74: Snapshot with monotonic `ref_start`, `preserve_refs`, and optional text/element pagination.
    pub async fn snapshot_interactive_with_opts(
        &self,
        tab_id: &str,
        opts: SnapshotOpts,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            let mut params = json!({ "tabId": tab_id });
            if opts.ref_start > 0 {
                params["refStart"] = json!(opts.ref_start);
            }
            if opts.preserve_refs {
                params["preserveRefs"] = json!(true);
            }
            if let Some(v) = opts.text_offset {
                params["textOffset"] = json!(v);
            }
            if let Some(v) = opts.text_limit {
                params["textLimit"] = json!(v);
            }
            if let Some(v) = opts.element_offset {
                params["elementOffset"] = json!(v);
            }
            if let Some(v) = opts.element_limit {
                params["elementLimit"] = json!(v);
            }
            if opts.include_ax_tree {
                params["includeAxTree"] = json!(true);
            }
            return self
                .extension
                .request("browser_snapshot", params, Duration::from_secs(20))
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.snapshot_interactive_with_opts(tab_id, opts).await
    }

    pub async fn click(&self, tab_id: &str, target: &str) -> Result<Value> {
        self.click_with_expected_label_and_context(tab_id, target, None, None)
            .await
    }

    pub async fn click_with_expected_label(
        &self,
        tab_id: &str,
        target: &str,
        expected_label: Option<&str>,
    ) -> Result<Value> {
        self.click_with_expected_label_and_context(tab_id, target, expected_label, None)
            .await
    }

    /// H-3 / G33 / G36: Clicks `target` (refs-only), passing `expected_label` and `expected_context`
    /// so the browser verifies the live DOM element using the exact same `snapshot-dom.js` extractor!
    pub async fn click_with_expected_label_and_context(
        &self,
        tab_id: &str,
        target: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
    ) -> Result<Value> {
        self.click_with_expected_label_context_and_payload(
            tab_id,
            target,
            expected_label,
            expected_context,
            None,
        )
        .await
    }

    /// G47 (H-20): Clicks `target` (refs-only), verifying label, context, AND optional live
    /// composer/form payload hash immediately before clicking in the isolated DOM world!
    pub async fn click_with_expected_label_context_and_payload(
        &self,
        tab_id: &str,
        target: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        expected_payload_hash: Option<&str>,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            let mut params = json!({ "tabId": tab_id, "target": target });
            if let Some(lbl) = expected_label
                && !lbl.trim().is_empty()
            {
                params["expectedLabel"] = json!(lbl);
            }
            if let Some(ctx) = expected_context
                && !ctx.trim().is_empty()
            {
                params["expectedContext"] = json!(ctx);
            }
            if let Some(ph) = expected_payload_hash
                && !ph.trim().is_empty()
            {
                params["expectedPayloadHash"] = json!(ph);
            }
            return self
                .extension
                .request("browser_click", params, Duration::from_secs(15))
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp
            .click_with_expected_label_context_and_payload(
                tab_id,
                target,
                expected_label,
                expected_context,
                expected_payload_hash,
            )
            .await
    }

    pub async fn type_text(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
    ) -> Result<Value> {
        self.type_text_checked(tab_id, target, text, press_enter, None, None, None, false)
            .await
    }

    /// Atomic origin-verified fill (R7 TOCTOU & cross-origin iframe defense for `vault_fill`).
    pub async fn type_text_for_origin(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
    ) -> Result<Value> {
        self.type_text_for_vault(tab_id, target, text, press_enter, expected_origin, false)
            .await
    }

    /// Atomic origin-verified + field-type-verified Blind Vault fill. When `require_password_field`
    /// is true, the target element MUST be a visible `<input type="password">` (blocking exfiltration
    /// of a saved password into a visible text/search/comment box on the same origin).
    pub async fn type_text_for_vault(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        require_password_field: bool,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            let mut params = json!({
                "tabId": tab_id,
                "target": target,
                "text": text,
                "pressEnter": press_enter
            });
            if let Some(orig) = expected_origin {
                params["expectedOrigin"] = json!(orig);
                params["allowSelectorForVault"] = json!(true);
            }
            if require_password_field {
                params["requirePasswordField"] = json!(true);
            }
            return self
                .extension
                .request("browser_type", params, Duration::from_secs(15))
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp
            .type_text_for_vault(
                tab_id,
                target,
                text,
                press_enter,
                expected_origin,
                require_password_field,
            )
            .await
    }

    /// G33 / G34 / G35 / G36 / G38: Verified `browser_type` passing `expected_label`, `expected_context`,
    /// and (when `press_enter` submits a form) `expected_submit_label` + `expected_submit_context`.
    #[allow(clippy::too_many_arguments)]
    pub async fn type_text_checked(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        allow_selector_for_vault: bool,
    ) -> Result<Value> {
        self.type_text_checked_with_submit(
            tab_id,
            target,
            text,
            press_enter,
            expected_origin,
            expected_label,
            expected_context,
            allow_selector_for_vault,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn type_text_checked_with_submit(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        allow_selector_for_vault: bool,
        expected_submit_label: Option<&str>,
        expected_submit_context: Option<&str>,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            let mut params = json!({
                "tabId": tab_id,
                "target": target,
                "text": text,
                "pressEnter": press_enter
            });
            if let Some(orig) = expected_origin {
                params["expectedOrigin"] = json!(orig);
            }
            if let Some(lbl) = expected_label
                && !lbl.trim().is_empty()
            {
                params["expectedLabel"] = json!(lbl);
            }
            if let Some(ctx) = expected_context
                && !ctx.trim().is_empty()
            {
                params["expectedContext"] = json!(ctx);
            }
            if allow_selector_for_vault {
                params["allowSelectorForVault"] = json!(true);
            }
            if let Some(slbl) = expected_submit_label
                && !slbl.trim().is_empty()
            {
                params["expectedSubmitLabel"] = json!(slbl);
            }
            if let Some(sctx) = expected_submit_context
                && !sctx.trim().is_empty()
            {
                params["expectedSubmitContext"] = json!(sctx);
            }
            return self
                .extension
                .request("browser_type", params, Duration::from_secs(15))
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp
            .type_text_checked_with_submit(
                tab_id,
                target,
                text,
                press_enter,
                expected_origin,
                expected_label,
                expected_context,
                allow_selector_for_vault,
                expected_submit_label,
                expected_submit_context,
            )
            .await
    }

    pub async fn scroll(&self, tab_id: &str, delta_y: i64) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_scroll",
                    json!({ "tabId": tab_id, "deltaY": delta_y }),
                    Duration::from_secs(10),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.scroll(tab_id, delta_y).await
    }

    /// Narrow typed alternative to `browser_eval_js` (H3/R15): reads ONE allowlisted non-secret attribute.
    pub async fn get_attribute(
        &self,
        tab_id: &str,
        target: &str,
        attribute: &str,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_get_attribute",
                    json!({ "tabId": tab_id, "target": target, "attribute": attribute }),
                    Duration::from_secs(10),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp
            .run_dom_action(
                tab_id,
                json!({
                    "op": "getAttribute",
                    "target": target,
                    "attribute": attribute,
                }),
            )
            .await
    }

    /// Narrow typed alternative to `browser_eval_js` (H3/R15): selects a dropdown option on a `<select>` element.
    pub async fn select_option(
        &self,
        tab_id: &str,
        target: &str,
        value: &str,
    ) -> Result<Value> {
        self.select_option_checked(tab_id, target, value, None, None)
            .await
    }

    /// G34: Verified `browser_select_option` checking unique visible ref, label, and context.
    pub async fn select_option_checked(
        &self,
        tab_id: &str,
        target: &str,
        value: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            let mut params = json!({ "tabId": tab_id, "target": target, "value": value });
            if let Some(lbl) = expected_label
                && !lbl.trim().is_empty()
            {
                params["expectedLabel"] = json!(lbl);
            }
            if let Some(ctx) = expected_context
                && !ctx.trim().is_empty()
            {
                params["expectedContext"] = json!(ctx);
            }
            return self
                .extension
                .request("browser_select_option", params, Duration::from_secs(12))
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp
            .select_option_checked(tab_id, target, value, expected_label, expected_context)
            .await
    }

    pub async fn eval_js(&self, tab_id: &str, expression: &str) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_eval_js",
                    json!({ "tabId": tab_id, "expression": expression }),
                    Duration::from_secs(15),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.eval_js(tab_id, expression).await
    }

    pub async fn screenshot(&self, tab_id: &str, full_page: bool) -> Result<String> {
        if self.extension.is_connected().await {
            let val = self
                .extension
                .request(
                    "browser_screenshot",
                    json!({ "tabId": tab_id, "fullPage": full_page }),
                    Duration::from_secs(20),
                )
                .await?;
            return val
                .get("data")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| anyhow!("Extension browser_screenshot returned no base64 data"));
        }
        self.require_cdp_allowed()?;
        self.cdp.screenshot(tab_id, full_page).await
    }

    /// Immediately instructs the connected extension to detach all `chrome.debugger` sessions.
    pub async fn detach_all(&self, reason: &str) -> bool {
        self.extension
            .notify("detach_all", json!({ "reason": reason }))
            .await
    }

    /// Assigns a tab to a colored agent tab group in Chrome (via MV3 extension `chrome.tabGroups`).
    pub async fn group_tab(&self, tab_id: &str, title: &str, color: &str) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_group_tab",
                    json!({ "tabId": tab_id, "title": title, "color": color }),
                    Duration::from_secs(10),
                )
                .await;
        }
        Ok(json!({ "grouped": false, "reason": "Requires Chrome MV3 companion extension" }))
    }
}

/// R1 + R12 hardened visible-only DOM snapshot script — embedded directly from
/// `extension/snapshot-dom.js` so the MV3 extension, CEF shell, and Rust browser
/// driver share a single verified source of truth with zero escaping drift.
pub const VISIBLE_SNAPSHOT_JS: &str = include_str!("../../../../extension/snapshot-dom.js");

#[derive(Debug, Clone)]
pub struct CdpHealth {
    pub connected: bool,
    pub cdp_endpoint: String,
    pub browser_version: Option<String>,
    pub tab_count: usize,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct CdpBrowser {
    endpoint: String,
    http: reqwest::Client,
    cmd_seq: std::sync::Arc<Mutex<u64>>,
}

impl CdpBrowser {
    pub fn new(endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
            .expect("reqwest client");
        Self {
            endpoint: ep,
            http,
            cmd_seq: std::sync::Arc::new(Mutex::new(1)),
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub async fn health(&self) -> CdpHealth {
        let ver_url = format!("{}/json/version", self.endpoint);
        let version = match self.http.get(&ver_url).send().await {
            Ok(resp) if resp.status().is_success() => resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("Browser").and_then(|b| b.as_str()).map(str::to_string)),
            Ok(resp) => {
                return CdpHealth {
                    connected: false,
                    cdp_endpoint: self.endpoint.clone(),
                    browser_version: None,
                    tab_count: 0,
                    error: Some(format!("CDP HTTP {}", resp.status())),
                };
            }
            Err(_) => {
                return CdpHealth {
                    connected: false,
                    cdp_endpoint: self.endpoint.clone(),
                    browser_version: None,
                    tab_count: 0,
                    error: Some("Load the MV3 extension in Chrome or launch CDP on :9222".into()),
                };
            }
        };

        let tabs = self.list_tabs().await.unwrap_or_default();
        CdpHealth {
            connected: true,
            cdp_endpoint: self.endpoint.clone(),
            browser_version: version,
            tab_count: tabs.len(),
            error: None,
        }
    }

    pub async fn list_tabs(&self) -> Result<Vec<BrowserTab>> {
        let url = format!("{}/json/list", self.endpoint);
        let all: Vec<BrowserTab> = self
            .http
            .get(&url)
            .send()
            .await
            .with_context(|| {
                format!(
                    "No MV3 extension connected and CDP endpoint {} unreachable",
                    self.endpoint
                )
            })?
            .error_for_status()?
            .json()
            .await?;

        Ok(all
            .into_iter()
            .filter(|t| t.target_type == "page" && !t.url.starts_with("devtools://"))
            .collect())
    }

    pub async fn open_tab(&self, target_url: &str) -> Result<BrowserTab> {
        let encoded = url_encode_query(target_url);
        let url = format!("{}/json/new?{}", self.endpoint, encoded);
        let resp = match self.http.put(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => self.http.get(&url).send().await?,
        };
        let tab: BrowserTab = resp.error_for_status()?.json().await?;
        Ok(tab)
    }

    pub async fn close_tab(&self, tab_id: &str) -> Result<()> {
        let url = format!("{}/json/close/{}", self.endpoint, tab_id);
        self.http.get(&url).send().await?.error_for_status()?;
        Ok(())
    }

    async fn resolve_ws_url(&self, tab_id: &str) -> Result<String> {
        let tabs = self.list_tabs().await?;
        let tab = tabs
            .into_iter()
            .find(|t| t.id == tab_id)
            .ok_or_else(|| anyhow!("CDP tab \"{}\" not found", tab_id))?;
        tab.ws_url
            .ok_or_else(|| anyhow!("Tab \"{}\" does not expose webSocketDebuggerUrl", tab_id))
    }

    pub async fn send_cdp(&self, tab_id: &str, method: &str, params: Value) -> Result<Value> {
        let ws_url = self.resolve_ws_url(tab_id).await?;
        let (mut ws, _) = tokio::time::timeout(Duration::from_secs(6), connect_async(&ws_url))
            .await
            .context("CDP websocket connect timeout")?
            .with_context(|| format!("failed to connect CDP ws {}", ws_url))?;

        let id = {
            let mut seq = self.cmd_seq.lock().await;
            let cur = *seq;
            *seq += 1;
            cur
        };

        let req = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        ws.send(Message::Text(req.to_string().into())).await?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            let next = tokio::time::timeout(Duration::from_secs(15), ws.next()).await;
            let Some(msg_res) = next.ok().flatten() else {
                break;
            };
            let msg = msg_res?;
            if let Message::Text(text) = msg
                && let Ok(parsed) = serde_json::from_str::<Value>(&text)
                    && parsed.get("id").and_then(|v| v.as_u64()) == Some(id) {
                        let _ = ws.close(None).await;
                        if let Some(err) = parsed.get("error") {
                            return Err(anyhow!("CDP error ({}): {}", method, err));
                        }
                        return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                    }
        }
        Err(anyhow!("CDP command \"{}\" timed out", method))
    }

    pub async fn navigate(&self, tab_id: &str, url: &str) -> Result<Value> {
        self.send_cdp(tab_id, "Page.navigate", json!({ "url": url }))
            .await
    }

    pub async fn eval_js(&self, tab_id: &str, expression: &str) -> Result<Value> {
        let res = self
            .send_cdp(
                tab_id,
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            return Err(anyhow!("JS exception: {}", exc));
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// G46 (H-19): Evaluates `expression` inside a fresh CDP isolated world over a single WS
    /// session so hostile page scripts cannot override `getComputedStyle` or DOM prototypes.
    pub async fn eval_js_isolated(&self, tab_id: &str, expression: &str) -> Result<Value> {
        let ws_url = self.resolve_ws_url(tab_id).await?;
        let (mut ws, _) = tokio::time::timeout(Duration::from_secs(6), connect_async(&ws_url))
            .await
            .context("CDP websocket connect timeout")?
            .with_context(|| format!("failed to connect CDP ws {}", ws_url))?;

        let next_id = || async {
            let mut seq = self.cmd_seq.lock().await;
            let cur = *seq;
            *seq += 1;
            cur
        };

        async fn rpc(
            ws: &mut tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            id: u64,
            method: &str,
            params: Value,
        ) -> Result<Value> {
            ws.send(Message::Text(
                json!({ "id": id, "method": method, "params": params })
                    .to_string()
                    .into(),
            ))
            .await?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            while tokio::time::Instant::now() < deadline {
                let Some(msg_res) = tokio::time::timeout(Duration::from_secs(15), ws.next())
                    .await
                    .ok()
                    .flatten()
                else {
                    break;
                };
                if let Message::Text(text) = msg_res?
                    && let Ok(parsed) = serde_json::from_str::<Value>(&text)
                    && parsed.get("id").and_then(|v| v.as_u64()) == Some(id)
                {
                    if let Some(err) = parsed.get("error") {
                        return Err(anyhow!("CDP error ({}): {}", method, err));
                    }
                    return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                }
            }
            Err(anyhow!("CDP command \"{}\" timed out", method))
        }

        let id1 = next_id().await;
        let tree = rpc(&mut ws, id1, "Page.getFrameTree", json!({})).await?;
        let frame_id = tree
            .pointer("/frameTree/frame/id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ISOLATED_WORLD_UNAVAILABLE: missing main frameId"))?
            .to_string();

        let id2 = next_id().await;
        let world = rpc(
            &mut ws,
            id2,
            "Page.createIsolatedWorld",
            json!({ "frameId": frame_id, "worldName": "uab_bridge_isolated" }),
        )
        .await?;
        let context_id = world
            .get("executionContextId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| anyhow!("ISOLATED_WORLD_UNAVAILABLE: missing executionContextId"))?;

        let id3 = next_id().await;
        let res = rpc(
            &mut ws,
            id3,
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "contextId": context_id,
                "returnByValue": true,
                "awaitPromise": true
            }),
        )
        .await?;
        let _ = ws.close(None).await;
        if let Some(exc) = res.get("exceptionDetails") {
            return Err(anyhow!("JS exception: {}", exc));
        }
        Ok(res
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    pub async fn snapshot_interactive(&self, tab_id: &str) -> Result<Value> {
        self.snapshot_interactive_opts(tab_id, 0, false).await
    }

    pub async fn snapshot_interactive_opts(
        &self,
        tab_id: &str,
        ref_start: u64,
        preserve_refs: bool,
    ) -> Result<Value> {
        self.snapshot_interactive_with_opts(
            tab_id,
            SnapshotOpts {
                ref_start,
                preserve_refs,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn snapshot_interactive_with_opts(
        &self,
        tab_id: &str,
        opts: SnapshotOpts,
    ) -> Result<Value> {
        let has_custom = opts.ref_start > 0
            || opts.preserve_refs
            || opts.text_offset.is_some()
            || opts.text_limit.is_some()
            || opts.element_offset.is_some()
            || opts.element_limit.is_some();
        if !has_custom {
            return self.eval_js_isolated(tab_id, VISIBLE_SNAPSHOT_JS).await;
        }
        let trimmed = VISIBLE_SNAPSHOT_JS.trim().trim_end_matches(';');
        let mut opts_val = json!({
            "refStart": opts.ref_start,
            "preserveRefs": opts.preserve_refs,
        });
        if let Some(v) = opts.text_offset {
            opts_val["textOffset"] = json!(v);
        }
        if let Some(v) = opts.text_limit {
            opts_val["textLimit"] = json!(v);
        }
        if let Some(v) = opts.element_offset {
            opts_val["elementOffset"] = json!(v);
        }
        if let Some(v) = opts.element_limit {
            opts_val["elementLimit"] = json!(v);
        }
        let js = format!(
            "(() => {{ const __BRIDGE_SNAPSHOT_OPTS__ = {}; return (\n{}\n); }})()",
            serde_json::to_string(&opts_val)?,
            trimmed
        );
        self.eval_js_isolated(tab_id, &js).await
    }

    async fn run_dom_action(&self, tab_id: &str, action: Value) -> Result<Value> {
        let trimmed = VISIBLE_SNAPSHOT_JS.trim().trim_end_matches(';');
        // Wrap in `return (\n...\n);` so leading `//` comments never trigger JS ASI after `return`!
        let js = format!(
            "(() => {{ const __BRIDGE_ACTION__ = {}; return (\n{}\n); }})()",
            serde_json::to_string(&action)?,
            trimmed
        );
        self.eval_js_isolated(tab_id, &js).await
    }

    pub async fn click(&self, tab_id: &str, selector_or_ref: &str) -> Result<Value> {
        self.click_with_expected_label_and_context(tab_id, selector_or_ref, None, None)
            .await
    }

    pub async fn click_with_expected_label(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        expected_label: Option<&str>,
    ) -> Result<Value> {
        self.click_with_expected_label_and_context(tab_id, selector_or_ref, expected_label, None)
            .await
    }

    pub async fn click_with_expected_label_and_context(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
    ) -> Result<Value> {
        self.click_with_expected_label_context_and_payload(
            tab_id,
            selector_or_ref,
            expected_label,
            expected_context,
            None,
        )
        .await
    }

    pub async fn click_with_expected_label_context_and_payload(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        expected_payload_hash: Option<&str>,
    ) -> Result<Value> {
        self.run_dom_action(
            tab_id,
            json!({
                "op": "click",
                "target": selector_or_ref,
                "expectedLabel": expected_label.filter(|s| !s.trim().is_empty()),
                "expectedContext": expected_context.filter(|s| !s.trim().is_empty()),
                "expectedPayloadHash": expected_payload_hash.filter(|s| !s.trim().is_empty()),
            }),
        )
        .await
    }

    pub async fn type_text(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
    ) -> Result<Value> {
        self.type_text_checked(tab_id, selector_or_ref, text, press_enter, None, None, None, false)
            .await
    }

    pub async fn type_text_for_origin(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
    ) -> Result<Value> {
        self.type_text_for_vault(
            tab_id,
            selector_or_ref,
            text,
            press_enter,
            expected_origin,
            false,
        )
        .await
    }

    pub async fn type_text_for_vault(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        require_password_field: bool,
    ) -> Result<Value> {
        self.run_dom_action(
            tab_id,
            json!({
                "op": "type",
                "target": selector_or_ref,
                "text": text,
                "pressEnter": press_enter,
                "expectedOrigin": expected_origin,
                "allowSelectorForVault": expected_origin.is_some(),
                "requirePasswordField": require_password_field,
            }),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn type_text_checked(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        allow_selector_for_vault: bool,
    ) -> Result<Value> {
        self.type_text_checked_with_submit(
            tab_id,
            selector_or_ref,
            text,
            press_enter,
            expected_origin,
            expected_label,
            expected_context,
            allow_selector_for_vault,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn type_text_checked_with_submit(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
        expected_origin: Option<&str>,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
        allow_selector_for_vault: bool,
        expected_submit_label: Option<&str>,
        expected_submit_context: Option<&str>,
    ) -> Result<Value> {
        self.run_dom_action(
            tab_id,
            json!({
                "op": "type",
                "target": selector_or_ref,
                "text": text,
                "pressEnter": press_enter,
                "expectedOrigin": expected_origin,
                "expectedLabel": expected_label.filter(|s| !s.trim().is_empty()),
                "expectedContext": expected_context.filter(|s| !s.trim().is_empty()),
                "allowSelectorForVault": allow_selector_for_vault,
                "expectedSubmitLabel": expected_submit_label.filter(|s| !s.trim().is_empty()),
                "expectedSubmitContext": expected_submit_context.filter(|s| !s.trim().is_empty()),
            }),
        )
        .await
    }

    pub async fn select_option_checked(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        value: &str,
        expected_label: Option<&str>,
        expected_context: Option<&str>,
    ) -> Result<Value> {
        self.run_dom_action(
            tab_id,
            json!({
                "op": "select",
                "target": selector_or_ref,
                "value": value,
                "expectedLabel": expected_label.filter(|s| !s.trim().is_empty()),
                "expectedContext": expected_context.filter(|s| !s.trim().is_empty()),
            }),
        )
        .await
    }

    pub async fn scroll(&self, tab_id: &str, delta_y: i64) -> Result<Value> {
        let js = format!(
            "(() => {{ window.scrollBy(0, {}); return {{ scrollY: Math.round(window.scrollY), maxScrollY: document.documentElement.scrollHeight }}; }})()",
            delta_y
        );
        self.eval_js(tab_id, &js).await
    }

    pub async fn screenshot(&self, tab_id: &str, full_page: bool) -> Result<String> {
        let res = self
            .send_cdp(
                tab_id,
                "Page.captureScreenshot",
                json!({
                    "format": "png",
                    "captureBeyondViewport": full_page
                }),
            )
            .await?;
        res.get("data")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("CDP Page.captureScreenshot returned no data"))
    }

    pub fn launch_local_debug_browser(port: u16, initial_url: &str) -> Result<String> {
        let candidates = [
            "/mnt/c/Program Files/Google/Chrome/Application/chrome.exe",
            "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
            "/mnt/c/Program Files/Microsoft/Edge/Application/msedge.exe",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
        ];

        let bin = candidates
            .iter()
            .find(|p| std::path::Path::new(p).exists())
            .ok_or_else(|| {
                anyhow!(
                    "No Chrome/Edge binary found to launch with --remote-debugging-port={}",
                    port
                )
            })?;

        let is_win = bin.starts_with("/mnt/c/");
        let profile_arg = if is_win {
            // Never use C:\Users\Public (world-readable by other local users); use %LOCALAPPDATA%\Bridge\dev-profile
            let local_app_data = std::env::var("LOCALAPPDATA")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::process::Command::new("cmd.exe")
                        .args(["/C", "echo %LOCALAPPDATA%"])
                        .output()
                        .ok()
                        .and_then(|o| String::from_utf8(o.stdout).ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.contains('%'))
                })
                .unwrap_or_else(|| "%LOCALAPPDATA%".to_string());
            format!("--user-data-dir={}\\Bridge\\dev-profile", local_app_data)
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            format!("--user-data-dir={}/.bridge/dev-profile", home)
        };

        std::process::Command::new(bin)
            .args([
                &format!("--remote-debugging-port={}", port),
                &profile_arg,
                "--no-first-run",
                "--no-default-browser-check",
                initial_url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("failed to launch {}", bin))?;

        Ok(format!("Launched {} with CDP on port {}", bin, port))
    }
}

fn url_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn extension_bridge_correlates_rpc_and_handles_detach_notify() {
        let driver = BrowserDriver::new("http://127.0.0.1:19222");
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let conn_id = driver.extension.register(tx, "ws").await;
        assert!(driver.extension.is_connected().await);

        let bridge_clone = driver.extension.clone();
        let responder = tokio::spawn(async move {
            let outbound = rx.recv().await.unwrap();
            let parsed: Value = serde_json::from_str(&outbound).unwrap();
            assert_eq!(parsed["method"], "browser_tabs");
            let id = parsed["id"].as_str().unwrap();
            let reply = json!({
                "id": id,
                "result": {
                    "tabs": [{ "id": "42", "title": "GitHub", "url": "https://github.com", "type": "page" }]
                }
            })
            .to_string();
            bridge_clone.handle_incoming(&reply).await;

            // Expect detach_all event next
            let ev = rx.recv().await.unwrap();
            let ev_json: Value = serde_json::from_str(&ev).unwrap();
            assert_eq!(ev_json["method"], "detach_all");
        });

        let tabs = driver.list_tabs().await.unwrap();
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].id, "42");
        assert!(driver.detach_all("kill switch").await);
        responder.await.unwrap();

        driver.extension.unregister(conn_id).await;
        assert!(!driver.extension.is_connected().await);
    }
}
