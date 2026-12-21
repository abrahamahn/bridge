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
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_snapshot",
                    json!({ "tabId": tab_id }),
                    Duration::from_secs(20),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.snapshot_interactive(tab_id).await
    }

    pub async fn click(&self, tab_id: &str, target: &str) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_click",
                    json!({ "tabId": tab_id, "target": target }),
                    Duration::from_secs(15),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.click(tab_id, target).await
    }

    pub async fn type_text(
        &self,
        tab_id: &str,
        target: &str,
        text: &str,
        press_enter: bool,
    ) -> Result<Value> {
        if self.extension.is_connected().await {
            return self
                .extension
                .request(
                    "browser_type",
                    json!({
                        "tabId": tab_id,
                        "target": target,
                        "text": text,
                        "pressEnter": press_enter
                    }),
                    Duration::from_secs(15),
                )
                .await;
        }
        self.require_cdp_allowed()?;
        self.cdp.type_text(tab_id, target, text, press_enter).await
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

/// R1-hardened visible-only DOM snapshot script:
/// Strips ALL 7 hidden-text injection vectors:
/// 1. HTML comments (TreeWalker SHOW_TEXT skips comment nodes)
/// 2. display:none / visibility:hidden / opacity < 0.05
/// 3. aria-hidden="true" / hidden attribute
/// 4. Off-screen positioning (left/top < -1000 or rect outside viewport bounds)
/// 5. Tiny fonts (< 4px)
/// 6. Same-color text vs effective background (RGBA perceptual distance < 24)
/// 7. Zero-size / overflow:hidden collapsed elements
/// Also extracts ONLY real `<a href>` absolute links for R3 URL Provenance seeding.
pub const VISIBLE_SNAPSHOT_JS: &str = r#"(() => {
    const parseColor = (raw) => {
        if (!raw) return null;
        const m = String(raw).match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)/i);
        if (!m) return null;
        return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
    };
    const effectiveBg = (el) => {
        let cur = el;
        while (cur && cur.nodeType === 1) {
            const bg = parseColor(window.getComputedStyle(cur).backgroundColor);
            if (bg && bg.a > 0.1) return bg;
            cur = cur.parentElement;
        }
        return { r: 255, g: 255, b: 255, a: 1 };
    };
    const isElementHidden = (el) => {
        if (!el || el.nodeType !== 1) return true;
        const tag = el.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return true;
        let cur = el;
        while (cur && cur.nodeType === 1) {
            if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') return true;
            // Closed <details> hides everything except its direct <summary>
            if (cur.parentElement && cur.parentElement.tagName === 'DETAILS' && !cur.parentElement.hasAttribute('open') && cur.tagName !== 'SUMMARY') {
                return true;
            }
            const st = window.getComputedStyle(cur);
            if (st.display === 'none' || st.visibility === 'hidden' || st.contentVisibility === 'hidden') return true;
            const clip = String(st.clip || '');
            const clipPath = String(st.clipPath || '');
            if (clip.includes('rect(0') || clipPath.includes('inset(100%') || clipPath.includes('inset(50%')) return true;
            const ti = parseFloat(st.textIndent);
            if (!Number.isNaN(ti) && Math.abs(ti) > 500) return true;
            const op = parseFloat(st.opacity);
            if (!Number.isNaN(op) && op < 0.05) return true;
            const fs = parseFloat(st.fontSize);
            if (!Number.isNaN(fs) && fs < 4) return true;
            const rect = cur.getBoundingClientRect ? cur.getBoundingClientRect() : { width: 10, height: 10, left: 0, top: 0, right: 10, bottom: 10 };
            if (cur !== document.body && cur !== document.documentElement) {
                if (rect.width < 1 || rect.height < 1) return true;
                if (st.overflow === 'hidden' && (parseFloat(st.width) < 2 || parseFloat(st.height) < 2)) return true;
                const maxRight = Math.max(window.innerWidth || 1920, 4096) + 200;
                if (rect.right < -2 || rect.bottom < -2 || rect.left < -900 || rect.top < -900 || rect.left > maxRight || rect.top > 50000) return true;
            }
            cur = cur.parentElement;
        }
        const st = window.getComputedStyle(el);
        const fg = parseColor(st.color);
        if (fg) {
            if (fg.a < 0.08) return true;
            const bg = effectiveBg(el);
            const dist = Math.abs(fg.r - bg.r) + Math.abs(fg.g - bg.g) + Math.abs(fg.b - bg.b);
            if (dist < 24) return true;
        }
        return false;
    };

    const interactiveSel = 'a[href], button, input, textarea, select, [role="button"], [role="link"], [role="textbox"], [contenteditable="true"]';
    const nodes = Array.from(document.querySelectorAll(interactiveSel));
    const items = [];
    const linkSet = new Set();
    let refIdx = 0;
    for (const el of nodes) {
        if (refIdx >= 120) break;
        if (isElementHidden(el)) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;
        const ref = 'e' + refIdx++;
        el.setAttribute('data-uab-ref', ref);
        // L4 defense: prefer visible innerText over hidden attribute channels (aria-label/title/placeholder),
        // and flag mismatch if aria-label/title contradicts visible text.
        const visibleLabel = (el.innerText || el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 80);
        const attrLabel = (
            el.getAttribute('aria-label') ||
            el.getAttribute('placeholder') ||
            el.getAttribute('title') ||
            el.getAttribute('name') ||
            ''
        ).trim().replace(/\s+/g, ' ').slice(0, 80);
        const label = visibleLabel || (attrLabel ? '[attr:' + attrLabel + ']' : '');
        const labelMismatch = Boolean(visibleLabel && attrLabel && attrLabel.toLowerCase() !== visibleLabel.toLowerCase() && attrLabel.length > visibleLabel.length + 18);
        let resolvedHref;
        const rawHref = el.getAttribute('href');
        if (rawHref && el.tagName.toLowerCase() === 'a') {
            try {
                const abs = new URL(rawHref, location.href).href;
                if (/^https?:\/\//i.test(abs)) {
                    resolvedHref = abs;
                    linkSet.add(abs);
                }
            } catch {}
        }
        items.push({
            ref,
            tag: el.tagName.toLowerCase(),
            type: el.getAttribute('type') || undefined,
            role: el.getAttribute('role') || undefined,
            label,
            labelMismatch: labelMismatch || undefined,
            href: resolvedHref || rawHref || undefined,
            x: Math.round(rect.x + rect.width / 2),
            y: Math.round(rect.y + rect.height / 2),
        });
    }

    const visibleChunks = [];
    let hiddenNodesStripped = 0;
    if (document.body) {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let tNode;
        while ((tNode = walker.nextNode())) {
            const txt = (tNode.nodeValue || '').replace(/\s+/g, ' ').trim();
            if (!txt) continue;
            if (isElementHidden(tNode.parentElement)) {
                hiddenNodesStripped++;
                continue;
            }
            visibleChunks.push(txt);
        }
    }
    const textPreview = visibleChunks.join(' ').replace(/\s+/g, ' ').trim().slice(0, 2500);
    return {
        url: location.href,
        title: document.title,
        elementCount: items.length,
        elements: items,
        links: Array.from(linkSet),
        hiddenNodesStripped,
        textPreview,
    };
})()"#;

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
            if let Message::Text(text) = msg {
                if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                    if parsed.get("id").and_then(|v| v.as_u64()) == Some(id) {
                        let _ = ws.close(None).await;
                        if let Some(err) = parsed.get("error") {
                            return Err(anyhow!("CDP error ({}): {}", method, err));
                        }
                        return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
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

    pub async fn snapshot_interactive(&self, tab_id: &str) -> Result<Value> {
        self.eval_js(tab_id, VISIBLE_SNAPSHOT_JS).await
    }

    pub async fn click(&self, tab_id: &str, selector_or_ref: &str) -> Result<Value> {
        let escaped = serde_json::to_string(selector_or_ref)?;
        let js = format!(
            r#"(() => {{
                const q = {escaped};
                let el = document.querySelector('[data-uab-ref="' + q + '"]') || document.querySelector(q);
                if (!el) {{
                    const lower = q.toLowerCase();
                    el = Array.from(document.querySelectorAll('a,button,[role="button"]'))
                        .find(n => (n.innerText || n.getAttribute('aria-label') || '').toLowerCase().includes(lower));
                }}
                if (!el) return {{ clicked: false, error: 'Element not found: ' + q }};
                el.scrollIntoView({{ block: 'center', inline: 'center' }});
                el.click();
                return {{ clicked: true, tag: el.tagName.toLowerCase(), text: (el.innerText || '').trim().slice(0, 80) }};
            }})()"#
        );
        self.eval_js(tab_id, &js).await
    }

    pub async fn type_text(
        &self,
        tab_id: &str,
        selector_or_ref: &str,
        text: &str,
        press_enter: bool,
    ) -> Result<Value> {
        let esc_sel = serde_json::to_string(selector_or_ref)?;
        let esc_txt = serde_json::to_string(text)?;
        let js = format!(
            r#"(() => {{
                const q = {esc_sel};
                const val = {esc_txt};
                const el = document.querySelector('[data-uab-ref="' + q + '"]') || document.querySelector(q);
                if (!el) return {{ typed: false, error: 'Input not found: ' + q }};
                el.scrollIntoView({{ block: 'center' }});
                el.focus();
                if ('value' in el) {{
                    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                    if (setter) setter.call(el, val); else el.value = val;
                }} else if (el.isContentEditable) {{
                    el.textContent = val;
                }}
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                if ({press_enter}) {{
                    el.dispatchEvent(new KeyboardEvent('keydown', {{ key: 'Enter', code: 'Enter', bubbles: true }}));
                    el.dispatchEvent(new KeyboardEvent('keyup', {{ key: 'Enter', code: 'Enter', bubbles: true }}));
                    if (el.form) el.form.requestSubmit?.();
                }}
                return {{ typed: true, tag: el.tagName.toLowerCase(), length: val.length }};
            }})()"#
        );
        self.eval_js(tab_id, &js).await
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
            "--user-data-dir=C:\\Users\\Public\\UABDevProfile".to_string()
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            format!("--user-data-dir={}/.uab/chrome-dev-profile", home)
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
