mod agents_runtime;
mod cli;
mod connect;
mod ide_manager;
mod native_host;
mod task_runner;

use anyhow::Result;
use axum::{
    Json, Router,
    body::Body,
    extract::{
        Path as AxumPath, Query, Request, State,
        ws::{Message as WsMsg, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc};
use tower_http::services::ServeDir;
use uab_browser::{BrowserDriver, CdpBrowser};
use uab_core::{
    AgentSession, CreateConnectorInput, CreateSessionInput, KillSwitch, LiveEvent, PermissionMode,
    PolicyEngine, SessionStatus, Store, UpdateSessionInput,
};
use uab_mcp::{ExternalMcpPool, UniversalMcpHub};
use uab_os::OsAgent;
use uuid::Uuid;

type WsTicketMap = std::sync::Arc<std::sync::Mutex<HashMap<String, (i64, Option<String>)>>>;

#[derive(Clone, Default)]
struct AuthRuntime {
    ui_sessions: std::sync::Arc<std::sync::Mutex<HashMap<String, i64>>>,
    ui_login_codes: std::sync::Arc<std::sync::Mutex<HashMap<String, i64>>>,
    /// Ticket -> (expires_at_unix, optional bound session cookie ID)
    ws_tickets: WsTicketMap,
    login_attempts: std::sync::Arc<std::sync::Mutex<Vec<i64>>>,
}

impl AuthRuntime {
    fn issue_login_code(&self, ttl_secs: i64) -> String {
        let raw = Uuid::new_v4().simple().to_string().to_uppercase();
        let code: String = raw.chars().take(10).collect();
        let exp = Utc::now().timestamp() + ttl_secs;
        self.ui_login_codes.lock().unwrap().insert(code.clone(), exp);
        code
    }

    fn consume_login_code(&self, code: &str) -> bool {
        let norm = code.trim().to_uppercase();
        let now = Utc::now().timestamp();
        let mut map = self.ui_login_codes.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        map.remove(&norm).map(|exp| exp > now).unwrap_or(false)
    }

    fn create_session_cookie(&self) -> (String, String) {
        let sid = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let now = Utc::now().timestamp();
        let exp = now + 86_400;
        let mut map = self.ui_sessions.lock().unwrap();
        map.retain(|_, v| *v > now);
        map.insert(sid.clone(), exp);
        let header = format!(
            "bridge_core_session={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400",
            sid
        );
        (sid, header)
    }

    fn revoke_session_cookie(&self, headers: &HeaderMap) -> bool {
        let Some(sid) = self.extract_session_cookie_id(headers) else {
            return false;
        };
        let removed = self.ui_sessions.lock().unwrap().remove(&sid).is_some();
        self.ws_tickets
            .lock()
            .unwrap()
            .retain(|_, (_, bound)| bound.as_deref() != Some(sid.as_str()));
        removed
    }

    fn extract_session_cookie_id(&self, headers: &HeaderMap) -> Option<String> {
        let raw = headers.get(header::COOKIE).and_then(|v| v.to_str().ok())?;
        for part in raw.split(';') {
            if let Some((k, v)) = part.split_once('=')
                && k.trim() == "bridge_core_session" {
                    let sid = v.trim();
                    if !sid.is_empty() {
                        return Some(sid.to_string());
                    }
                }
        }
        None
    }

    fn verify_session_cookie(&self, headers: &HeaderMap) -> bool {
        let Some(sid) = self.extract_session_cookie_id(headers) else {
            return false;
        };
        let now = Utc::now().timestamp();
        let mut map = self.ui_sessions.lock().unwrap();
        if let Some(&exp) = map.get(&sid) {
            if exp > now {
                return true;
            }
            map.remove(&sid);
        }
        false
    }

    fn issue_ws_ticket(&self, bound_session_id: Option<String>) -> String {
        let ticket = format!(
            "wst_{}{}",
            Uuid::new_v4().simple(),
            &Uuid::new_v4().simple().to_string()[..16]
        );
        let now = Utc::now().timestamp();
        let mut map = self.ws_tickets.lock().unwrap();
        map.retain(|_, (exp, _)| *exp > now);
        map.insert(ticket.clone(), (now + 30, bound_session_id));
        ticket
    }

    fn consume_ws_ticket(&self, ticket: &str, req_session_id: Option<&str>) -> bool {
        let now = Utc::now().timestamp();
        let mut map = self.ws_tickets.lock().unwrap();
        map.retain(|_, (exp, _)| *exp > now);
        match map.remove(ticket.trim()) {
            Some((exp, bound_sid)) if exp > now => match bound_sid {
                Some(ref expected) => req_session_id == Some(expected.as_str()),
                None => true,
            },
            _ => false,
        }
    }

    fn allow_login_attempt(&self) -> bool {
        let now = Utc::now().timestamp();
        let mut list = self.login_attempts.lock().unwrap();
        list.retain(|&ts| now - ts < 60);
        if list.len() >= 5 {
            return false;
        }
        list.push(now);
        true
    }
}

#[derive(Clone)]
struct AppState {
    hub: UniversalMcpHub,
    task_runner: task_runner::TaskRunner,
    ide: ide_manager::IdeManager,
    events: broadcast::Sender<LiveEvent>,
    cdp_endpoint: String,
    port: u16,
    admin_token: String,
    allowed_extension_ids: Vec<String>,
    ui_dir: PathBuf,
    data_dir: PathBuf,
    auth: AuthRuntime,
    relay_upstream: Option<String>,
    relay_data_dir: Option<PathBuf>,
    http_client: reqwest::Client,
}

impl AppState {
    fn emit(&self, event_type: &str, payload: Value) {
        let _ = self.events.send(LiveEvent {
            event_type: event_type.to_string(),
            payload,
            timestamp: Utc::now().to_rfc3339(),
        });
    }
}

fn default_data_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("BRIDGE_DATA_DIR")
        .or_else(|_| std::env::var("UAB_DATA_DIR"))
        && !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    let uab_dir = PathBuf::from(&home).join(".uab");
    let bridge_dir = PathBuf::from(&home).join(".bridge");
    if bridge_dir.exists() {
        bridge_dir
    } else {
        uab_dir
    }
}

fn load_or_create_admin_token(data_dir: &Path) -> Result<String> {
    if let Ok(explicit) = std::env::var("BRIDGE_ADMIN_TOKEN")
        .or_else(|_| std::env::var("UAB_ADMIN_TOKEN"))
    {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    std::fs::create_dir_all(data_dir)?;
    let token_path = data_dir.join("admin.token");
    if token_path.exists() {
        let existing = std::fs::read_to_string(&token_path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    let token = format!("adm_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    std::fs::write(&token_path, format!("{}\n", token))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(token)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn mask_session_token(tok: &str) -> String {
    let prefix: String = tok.chars().take(10).collect();
    if prefix.is_empty() {
        String::new()
    } else {
        format!("{}...", prefix)
    }
}

fn masked_session_json(s: &AgentSession) -> Value {
    let mut val = serde_json::to_value(s).unwrap_or(Value::Null);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("token".into(), Value::String(mask_session_token(&s.token)));
    }
    val
}

fn extract_hostname(host_header: &str) -> String {
    let raw = host_header.trim().to_lowercase();
    if raw.is_empty() {
        return String::new();
    }
    if raw.starts_with('[') {
        if let Some(end) = raw.find(']') {
            return raw[1..end].to_string();
        }
        return raw;
    }
    raw.split(':').next().unwrap_or_default().to_string()
}

fn is_allowed_host(host_header: Option<&str>) -> bool {
    let Some(h) = host_header else {
        return false;
    };
    matches!(
        extract_hostname(h).as_str(),
        "127.0.0.1" | "localhost" | "::1"
    )
}

fn is_allowed_origin(
    origin: &str,
    host_header: Option<&str>,
    port: u16,
    allowed_extension_ids: &[String],
) -> bool {
    let norm = origin.trim().trim_end_matches('/').to_lowercase();
    if norm.is_empty() || norm == "null" {
        return false;
    }

    if let Some(ext_id) = norm.strip_prefix("chrome-extension://") {
        return allowed_extension_ids
            .iter()
            .any(|id| !id.trim().is_empty() && id.trim().eq_ignore_ascii_case(ext_id));
    }

    if let Some(h) = host_header {
        let h_lower = h.trim().to_lowercase();
        if norm == format!("http://{}", h_lower) || norm == format!("https://{}", h_lower) {
            return true;
        }
    }

    if let Ok(extra) = std::env::var("BRIDGE_ALLOWED_ORIGINS") {
        for item in extra.split(',') {
            let trimmed = item.trim().trim_end_matches('/').to_lowercase();
            if !trimmed.is_empty() && trimmed == norm {
                return true;
            }
        }
    }

    let allowed = [
        format!("http://127.0.0.1:{}", port),
        format!("http://localhost:{}", port),
        format!("http://[::1]:{}", port),
        format!("https://127.0.0.1:{}", port),
        format!("https://localhost:{}", port),
        format!("https://[::1]:{}", port),
    ];
    allowed.iter().any(|a| a == &norm)
}

fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut parts = pair.splitn(2, '=');
        if parts.next() == Some(key)
            && let Some(val) = parts.next()
                && !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
    }
    None
}

// M2: HTTP operator tokens MUST come from headers ONLY (zero query-string tokens).
fn extract_operator_token_header_only(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            && !tok.trim().is_empty() {
                return Some(tok.trim().to_string());
            }
    for key in ["x-bridge-token", "x-uab-admin-token"] {
        if let Some(tok) = headers.get(key).and_then(|v| v.to_str().ok())
            && !tok.trim().is_empty() {
                return Some(tok.trim().to_string());
            }
    }
    None
}

// M2: MCP tokens MUST come from headers ONLY (never URL query strings).
fn extract_mcp_token_header_only(headers: &HeaderMap) -> Option<String> {
    for key in [
        "x-bridge-session-token",
        "x-uab-session-token",
        "x-ua-session-token",
    ] {
        if let Some(tok) = headers.get(key).and_then(|v| v.to_str().ok())
            && !tok.trim().is_empty() {
                return Some(tok.trim().to_string());
            }
    }
    extract_operator_token_header_only(headers)
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "ok": false, "error": msg }))).into_response()
}

/// Strict localhost security layer (S1 §5.1 / R5 defense):
/// 1. Host header allowlist (blocks DNS rebinding)
/// 2. Origin allowlist + Sec-Fetch-Site CSRF rejection (zero wildcard CORS)
/// 3. Mandatory Bearer authentication on /api/*, /ws, /ws/extension, and /mcp
async fn security_middleware(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let headers = req.headers();

    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let origin_header = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();

    // 1. Host allowlist (blocks DNS rebinding)
    if !is_allowed_host(host_header.as_deref()) {
        let _ = state.hub.store.record_audit(
            "host_blocked",
            None,
            None,
            false,
            &format!(
                "Blocked {} {} with untrusted Host: {}",
                method,
                path,
                host_header.as_deref().unwrap_or("(missing)")
            ),
        );
        return json_err(StatusCode::FORBIDDEN, "Untrusted Host header.");
    }

    // 2. Origin allowlist & cross-site CSRF rejection (never echo ACAO for untrusted origins)
    let origin_allowed = match origin_header.as_deref() {
        Some(origin) => {
            if !is_allowed_origin(
                origin,
                host_header.as_deref(),
                state.port,
                &state.allowed_extension_ids,
            ) {
                let _ = state.hub.store.record_audit(
                    "origin_blocked",
                    None,
                    None,
                    false,
                    &format!("Blocked cross-origin {} {} from Origin: {}", method, path, origin),
                );
                return json_err(StatusCode::FORBIDDEN, "Cross-origin request blocked.");
            }
            true
        }
        None => false,
    };

    if sec_fetch_site == "cross-site" && !origin_allowed {
        let _ = state.hub.store.record_audit(
            "csrf_blocked",
            None,
            None,
            false,
            &format!("Blocked cross-site {} {} (Sec-Fetch-Site: cross-site)", method, path),
        );
        return json_err(StatusCode::FORBIDDEN, "Cross-site request blocked.");
    }

    // Handle preflight OPTIONS only for allowed or same-origin requests
    if method == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Some(ref origin) = origin_header
            && let Ok(val) = HeaderValue::from_str(origin) {
                resp.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
                resp.headers_mut()
                    .insert(header::VARY, HeaderValue::from_static("Origin"));
                resp.headers_mut().insert(
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("GET, POST, PATCH, DELETE, OPTIONS"),
                );
                resp.headers_mut().insert(
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static(
                        "Content-Type, Authorization, X-Bridge-Token, X-UAB-Admin-Token, X-Bridge-Session-Token, X-UAB-Session-Token, X-UAB-Session-Id",
                    ),
                );
            }
        return resp;
    }

    // 3. Authentication enforcement (M1 HttpOnly cookies + M2 headers-only / single-use WS tickets)
    if path == "/mcp" {
        let tok = extract_mcp_token_header_only(headers);
        let valid = match tok.as_deref() {
            Some(t) if constant_time_eq(t, &state.admin_token) => true,
            Some(t) => state
                .hub
                .store
                .get_session_by_token(t)
                .ok()
                .flatten()
                .map(|s| s.status == SessionStatus::Active)
                .unwrap_or(false),
            None => false,
        };
        if !valid {
            let _ = state.hub.store.record_audit(
                "mcp_auth_denied",
                None,
                None,
                false,
                "Blocked unauthenticated request to /mcp",
            );
            return json_err(
                StatusCode::UNAUTHORIZED,
                "Authentication required. Provide X-UAB-Session-Token or Authorization: Bearer <token> header.",
            );
        }
    } else if path == "/ws" || path == "/ws/extension" {
        let req_sid = state.auth.extract_session_cookie_id(headers);
        let raw_ticket = extract_query_param(query.as_deref(), "ticket");
        let authed = if let Some(ref ticket) = raw_ticket {
            let ok = state.auth.consume_ws_ticket(ticket, req_sid.as_deref());
            if !ok {
                let _ = state.hub.store.record_audit(
                    "ws_ticket_rejected",
                    None,
                    None,
                    false,
                    &format!("Rejected invalid/reused/mismatched WS ticket on {}", path),
                );
            }
            ok
        } else {
            let header_ok = extract_operator_token_header_only(headers)
                .as_deref()
                .map(|t| constant_time_eq(t, &state.admin_token))
                .unwrap_or(false);
            let cookie_ok = state.auth.verify_session_cookie(headers);
            header_ok || cookie_ok
        };
        if !authed {
            let _ = state.hub.store.record_audit(
                "auth_denied",
                None,
                None,
                false,
                &format!("Blocked unauthenticated WS upgrade {}", path),
            );
            return json_err(
                StatusCode::UNAUTHORIZED,
                "WebSocket authentication required (Authorization header, session cookie, or single-use /api/ws-ticket).",
            );
        }
    } else if (path.starts_with("/api/")
        || path.starts_with("/relay/"))
        && path != "/api/health"
            && path != "/api/auth/login"
            && path != "/api/auth/logout"
            && path != "/api/mobile/pair/b1/redeem"
            && path != "/api/mobile/pending-cards"
            && path != "/api/mobile/signed-approval"
            && path != "/api/mobile/push-config"
            && path != "/api/mobile/push-subscribe"
            && path != "/api/mobile/leases"
            && !path.starts_with("/api/mobile/tabs/")
        {
            let header_ok = extract_operator_token_header_only(headers)
                .as_deref()
                .map(|t| constant_time_eq(t, &state.admin_token))
                .unwrap_or(false);
            let cookie_ok = state.auth.verify_session_cookie(headers);
            if !header_ok && !cookie_ok {
                let _ = state.hub.store.record_audit(
                    "auth_denied",
                    None,
                    None,
                    false,
                    &format!("Blocked unauthenticated {} {}", method, path),
                );
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "Authentication required. Sign in via POST /api/auth/login or pass Authorization: Bearer <admin_token>.",
                );
            }
        }

    let mut resp = next.run(req).await;
    // U5 & N4: Defense-in-depth anti-clickjacking & strict same-origin CSP (connect-src 'self' only)
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // G67: Never let browsers cache stale Core UI scripts/styles across daemon upgrades
    if !resp.headers().contains_key(header::CACHE_CONTROL) {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    if let Some(ref origin) = origin_header
        && origin_allowed
            && let Ok(val) = HeaderValue::from_str(origin) {
                resp.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
                resp.headers_mut()
                    .insert(header::VARY, HeaderValue::from_static("Origin"));
            }
    resp
}

// M1: NEVER embed admin tokens in HTML! Serve clean index.html with strict CSP + frame protection;
// operator authenticates via POST /api/auth/login (HttpOnly SameSite=Strict cookie).
async fn index_html_handler(State(state): State<AppState>) -> Response {
    let index_path = state.ui_dir.join("index.html");
    let Ok(html) = std::fs::read_to_string(&index_path) else {
        return (StatusCode::NOT_FOUND, "Control Center UI not found").into_response();
    };
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UiLoginInput {
    code: Option<String>,
    admin_token: Option<String>,
}

async fn auth_login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UiLoginInput>,
) -> Response {
    // M1-Note1 & N2: Operator login is strictly direct loopback (reject Tailscale Serve / proxy headers!)
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| matches!(extract_hostname(h).as_str(), "127.0.0.1" | "localhost" | "::1"))
        .unwrap_or(false);
    let proxy_header_present = headers.contains_key("tailscale-user-login")
        || headers.contains_key("tailscale-user-name")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("forwarded");
    if !host_ok || proxy_header_present {
        let _ = state.hub.store.record_audit(
            "ui_login_remote_blocked",
            None,
            None,
            false,
            "Blocked non-loopback or reverse-proxied /api/auth/login request",
        );
        return json_err(
            StatusCode::FORBIDDEN,
            "Operator login is restricted to direct loopback (127.0.0.1/localhost). Proxied/Tailscale requests must use mobile pairing.",
        );
    }
    if !state.auth.allow_login_attempt() {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "Too many login attempts.");
    }
    let ok = if let Some(c) = body.code.as_deref().filter(|s| !s.trim().is_empty()) {
        state.auth.consume_login_code(c)
    } else if let Some(t) = body.admin_token.as_deref().filter(|s| !s.trim().is_empty()) {
        constant_time_eq(t.trim(), &state.admin_token)
    } else {
        false
    };
    if !ok {
        let _ = state.hub.store.record_audit(
            "ui_login_failed",
            None,
            None,
            false,
            "Invalid operator login code or admin token",
        );
        return json_err(StatusCode::UNAUTHORIZED, "Invalid login code or operator token.");
    }
    let (_sid, cookie) = state.auth.create_session_cookie();
    let _ = state.hub.store.record_audit(
        "ui_login_ok",
        None,
        None,
        true,
        "Operator authenticated (HttpOnly SameSite=Strict cookie)",
    );
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn auth_logout_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.auth.revoke_session_cookie(&headers) {
        let _ = state.hub.store.record_audit(
            "ui_logout",
            None,
            None,
            true,
            "Operator signed out and server-side session cookie was revoked",
        );
    }
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "bridge_core_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        ),
    );
    resp
}

async fn ws_ticket_handler(State(state): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let bound_sid = state.auth.extract_session_cookie_id(&headers);
    let ticket = state.auth.issue_ws_ticket(bound_sid);
    Json(json!({ "ok": true, "ticket": ticket, "expiresInSeconds": 30 }))
}

fn resolve_ui_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("UAB_UI_DIR") {
        let p = PathBuf::from(explicit);
        if p.exists() {
            return p;
        }
    }
    let cwd_ui = PathBuf::from("ui");
    if cwd_ui.exists() {
        return cwd_ui;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../ui")
}

fn main() -> Result<()> {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(|s| s.as_str()) == Some("--shell-supervisor") {
        uab_os::supervisor::run_shell_supervisor_from_args(&raw_args[2..]);
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let subcmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let mcp_stdio = args.iter().any(|a| a == "--mcp-stdio") || subcmd == "mcp";
    let native_host_mode = args.iter().any(|a| a == "--native-host") || subcmd == "native-host";
    // Retain active sessions across restarts by default unless --disconnect-on-exit is passed.
    let keep_sessions =
        !args.iter().any(|a| a == "--disconnect-on-exit") || args.iter().any(|a| a == "--keep-sessions");
    let dev_insecure_cdp = args.iter().any(|a| a == "--dev-insecure-cdp");
    let dev_eval_js = args.iter().any(|a| a == "--dev-eval-js");
    let no_relay = args.iter().any(|a| a == "--no-relay");
    let spawn_relay = !no_relay
        && (args.iter().any(|a| a == "--spawn-relay")
            || std::env::var("BRIDGE_SPAWN_RELAY")
                .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
                .unwrap_or(false));
    let relay_upstream = if no_relay {
        None
    } else {
        let raw = parse_flag(&args, "--relay-upstream")
            .or_else(|| std::env::var("BRIDGE_RELAY_UPSTREAM").ok())
            .unwrap_or_else(|| "http://127.0.0.1:4789".to_string());
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            None
        } else {
            Some(trimmed)
        }
    };
    let relay_data_dir = parse_flag(&args, "--relay-data-dir")
        .or_else(|| std::env::var("BRIDGE_RELAY_DATA_DIR").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let port: u16 = parse_flag(&args, "--port")
        .and_then(|s| s.parse().ok())
        .or_else(|| std::env::var("UAB_PORT").ok().and_then(|s| s.parse().ok()))
        .unwrap_or(4890);
    let host = parse_flag(&args, "--host").unwrap_or_else(|| "127.0.0.1".into());
    let cdp_endpoint = parse_flag(&args, "--cdp")
        .or_else(|| std::env::var("UAB_CDP_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:9222".into());

    // Keep stdout clean for stdio JSON-RPC / Chrome Native Messaging
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "info,uab_daemon=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let data_dir = default_data_dir();
    let admin_token = load_or_create_admin_token(&data_dir)?;
    let mut allowed_extension_ids: Vec<String> = Vec::new();
    if let Some(flag_id) = parse_flag(&args, "--extension-id") {
        allowed_extension_ids.extend(
            flag_id
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
    }
    if let Ok(env_ids) = std::env::var("BRIDGE_EXTENSION_ID")
        .or_else(|_| std::env::var("UAB_EXTENSION_ID"))
    {
        allowed_extension_ids.extend(
            env_ids
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
    }

    if cli::maybe_run_client_subcommand(&args, &host, port, &admin_token, &data_dir).await? {
        return Ok(());
    }

    if native_host_mode {
        return native_host::run_native_host(&host, port, &admin_token).await;
    }

    let db_path = data_dir.join("uab.db");
    let store = Store::open(&db_path)?;
    // RP1: Prune redacted replay frames older than 7 days on daemon startup
    let _ = store.prune_old_replays(7);

    // Health & security diagnostic subcommand: `uab-daemon doctor`
    if args.iter().any(|a| a == "doctor") {
        return run_doctor(&data_dir, &store, port, dev_insecure_cdp, dev_eval_js);
    }

    // One-click MCP client configurator: `uab-daemon connect <agent> [--port 4890] [--dry-run]`
    if let Some(pos) = args.iter().position(|a| a == "connect") {
        let agent = args
            .get(pos + 1)
            .cloned()
            .unwrap_or_else(|| "claude-code".to_string());
        let dry_run = args.iter().any(|a| a == "--dry-run");
        return connect::run_connect(&store, &agent, port, dry_run);
    }
    let kill_switch = KillSwitch::default();
    // S2: Protect Bridge's active data directory unconditionally in PolicyEngine
    let policy = PolicyEngine::new(store.clone(), kill_switch)
        .with_protected_data_dir(data_dir.clone());
    let browser = BrowserDriver::new_with_cdp_policy(&cdp_endpoint, dev_insecure_cdp);
    if dev_insecure_cdp {
        eprintln!(
            "WARNING: --dev-insecure-cdp is enabled. Unauthenticated CDP fallback on {} is active (DEV ONLY).",
            cdp_endpoint
        );
        let _ = store.record_audit(
            "insecure_cdp_enabled",
            None,
            None,
            true,
            &format!("Unauthenticated CDP fallback explicitly enabled on {}", cdp_endpoint),
        );
    }
    let os = OsAgent::new(policy.clone());
    let external = ExternalMcpPool::new();
    let vault = uab_core::BlindVault::open(&data_dir)?;
    let llm_critic = uab_core::ByoLlmClient::from_critic_env();
    let (tx, _rx) = broadcast::channel::<LiveEvent>(256);
    let hub = UniversalMcpHub::new_with_vault(
        store.clone(),
        policy,
        browser.clone(),
        os,
        external,
        tx.clone(),
        vault,
    )
    .with_dev_eval_js(dev_eval_js)
    .with_llm_critic(llm_critic);
    if dev_eval_js {
        eprintln!("WARNING: --dev-eval-js is enabled (DEV ONLY; breaks blind-vault isolation).");
        let _ = store.record_audit(
            "dev_eval_js_enabled",
            None,
            None,
            true,
            "browser_eval_js explicitly enabled via --dev-eval-js (DEV ONLY)",
        );
    }

    // Seed one safe default workspace session on first run (defaults to Guard read-only mode)
    if store.list_sessions()?.is_empty() {
        let cwd = std::env::current_dir()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| ".".into());
        let _ = store.create_session(CreateSessionInput {
            name: "main".into(),
            permission_mode: Some(PermissionMode::Guard),
            allow_browser: Some(true),
            allow_os_fs: Some(true),
            allow_os_shell: Some(true),
            allow_os_windows: Some(true),
            allow_bridge: Some(true),
            allowed_tabs: Some(vec!["*".into()]),
            allowed_sites: Some(vec!["*".into()]),
            allowed_mcps: Some(vec!["*".into()]),
            allowed_paths: Some(vec![cwd]),
            peer_session_ids: Some(vec![]),
            ..Default::default()
        });
    }

    if mcp_stdio {
        return run_mcp_stdio(hub).await;
    }

    // G1: On Core startup, close any orphaned external tracked tasks (`autonomous = 0`) left running
    // by agents that disconnected before this Core process started.
    let _ = store.expire_stale_external_tasks(0);

    // Pre-discover enabled external MCP servers in background + periodic HTTP pin re-check (G19.5) + G1 external task sweep
    let bg_hub = hub.clone();
    tokio::spawn(async move {
        if let Ok(conns) = bg_hub.store.list_connectors() {
            for c in conns.into_iter().filter(|c| c.enabled) {
                let _ = bg_hub.discover_and_verify_connector(&c, false, None).await;
            }
        }
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            // G1: Close external tracked tasks idle for >= 30 minutes when their agent left quietly
            if let Ok(closed) = bg_hub.store.expire_stale_external_tasks(1800) {
                for t in closed {
                    bg_hub.emit("task:updated", serde_json::to_value(&t).unwrap());
                }
            }
            if let Ok(conns) = bg_hub.store.list_connectors() {
                for c in conns
                    .into_iter()
                    .filter(|c| c.enabled && c.transport == uab_core::McpTransportKind::Http)
                {
                    let _ = bg_hub.discover_and_verify_connector(&c, false, None).await;
                }
            }
        }
    });

    let task_runner = task_runner::TaskRunner::start(hub.clone());
    let ide_policy = hub.policy.clone();
    let ide = ide_manager::IdeManager::new(data_dir.clone(), hub.ide_guard.clone())
        .with_kill_switch_check(move || ide_policy.kill_switch().snapshot().tripped);
    spawn_mobile_wake_push_dispatcher(hub.clone(), tx.clone());
    let ui_dir = resolve_ui_dir();
    let auth_runtime = AuthRuntime::default();
    let login_code = auth_runtime.issue_login_code(1800);
    let state = AppState {
        hub: hub.clone(),
        task_runner,
        ide,
        events: tx,
        cdp_endpoint: cdp_endpoint.clone(),
        port,
        admin_token: admin_token.clone(),
        allowed_extension_ids,
        ui_dir: ui_dir.clone(),
        data_dir: data_dir.clone(),
        auth: auth_runtime,
        relay_upstream,
        relay_data_dir,
        http_client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?,
    };

    let app = build_router(state.clone());

    let mut supervised_relay_child = if spawn_relay {
        maybe_spawn_supervised_relay(&state).await
    } else {
        None
    };
    let relay_ws_bridge_handle = spawn_relay_ws_bridge(state.clone());

    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    eprintln!("\nBridge Core Daemon (Rust) listening on http://{}", addr);
    eprintln!("  Control Center UI : http://127.0.0.1:{}", port);
    eprintln!("  One-Time UI Code  : {} (or admin token from {})", login_code, data_dir.join("admin.token").display());
    eprintln!("  Universal MCP     : http://127.0.0.1:{}/mcp", port);
    eprintln!("  Extension WS      : ws://127.0.0.1:{}/ws/extension", port);
    eprintln!("  SQLite DB         : {}", db_path.display());

    let shutdown_store = store.clone();
    let shutdown_browser = browser.clone();
    let shutdown_external = hub.external.clone();
    let shutdown_os = hub.os.clone();
    let shutdown_ide = state.ide.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            eprintln!("\nShutting down Bridge Core Daemon...");
            if let Some(handle) = relay_ws_bridge_handle {
                handle.abort();
            }
            if let Some(ref mut child) = supervised_relay_child {
                let _ = child.kill().await;
            }
            shutdown_os.cancel_all_shells();
            let _ = shutdown_ide.stop().await;
            let _ = shutdown_browser.detach_all("daemon shutdown").await;
            shutdown_external.shutdown_all().await;
            if !keep_sessions
                && let Ok(n) = shutdown_store.disconnect_all_active_sessions()
                    && n > 0 {
                        eprintln!("Closed & rotated tokens for {} active session(s).", n);
                    }
        })
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn run_mcp_stdio(hub: UniversalMcpHub) -> Result<()> {
    let default_token = std::env::var("UAB_SESSION_TOKEN")
        .or_else(|_| std::env::var("UA_SESSION_TOKEN"))
        .ok();
    let default_sid = std::env::var("UAB_SESSION_ID")
        .or_else(|_| std::env::var("UA_SESSION_ID"))
        .ok();
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(body) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(resp) = hub
            .handle_jsonrpc(body, default_token.as_deref(), default_sid.as_deref())
            .await
        {
            stdout
                .write_all(format!("{}\n", resp).as_bytes())
                .await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

// ---------- Handlers ----------

async fn mcp_http_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let token = extract_mcp_token_header_only(&headers);

    let session_id = headers
        .get("x-bridge-session-id")
        .or_else(|| headers.get("x-uab-session-id"))
        .or_else(|| headers.get("x-ua-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    match state
        .hub
        .handle_jsonrpc(body, token.as_deref(), session_id.as_deref())
        .await
    {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn ws_events_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_events_ws(socket, state))
}

async fn handle_events_ws(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.events.subscribe();

    let hello = LiveEvent {
        event_type: "connected".into(),
        payload: json!({
            "killSwitch": state.hub.policy.kill_switch().snapshot(),
            "extension": state.hub.browser.extension.info().await,
        }),
        timestamp: Utc::now().to_rfc3339(),
    };
    let _ = sender
        .send(WsMsg::Text(serde_json::to_string(&hello).unwrap().into()))
        .await;

    let send_task = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&ev)
                && sender.send(WsMsg::Text(txt.into())).await.is_err() {
                    break;
                }
        }
    });

    while let Some(Ok(_)) = receiver.next().await {}
    send_task.abort();
}

async fn ws_extension_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let transport = query
        .get("transport")
        .cloned()
        .unwrap_or_else(|| "websocket".to_string());
    ws.on_upgrade(move |socket| handle_extension_ws(socket, state, transport))
}

async fn handle_extension_ws(socket: WebSocket, state: AppState, transport: String) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let tx_reply = tx.clone();
    let conn_id = state
        .hub
        .browser
        .extension
        .register(tx, transport.clone())
        .await;

    state.emit(
        "extension:connected",
        json!({ "transport": transport, "connId": conn_id }),
    );

    let send_task = tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            if sender.send(WsMsg::Text(payload.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            WsMsg::Text(txt) => {
                state.hub.browser.extension.handle_incoming(&txt).await;
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    let t = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if t == "hello" || t == "status" {
                        let info = state.hub.browser.extension.info().await;
                        state.emit("extension:status", serde_json::to_value(&info).unwrap());
                    } else if t == "gate_check" {
                        // E4 + G79: Single Core decision point for extension Fetch.requestPaused /
                        // Target.attachedToTarget — run off the WS receive loop via spawn_blocking
                        // so a SQLite lock or audit write never stalls concurrent extension RPCs!
                        let req_id = val.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let tab_id = val.get("tabId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let page_url = val.get("pageUrl").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let target_url = val.get("targetUrl").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let is_form = val.get("isForm").and_then(|v| v.as_bool()).unwrap_or(false);
                        let is_popup = val.get("isPopup").and_then(|v| v.as_bool()).unwrap_or(false);
                        let is_subframe = val
                            .get("isSubframe")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let is_opener_nav = val
                            .get("isOpenerNav")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let post_data = val
                            .get("postData")
                            .and_then(|v| v.as_str())
                            .map(|s| s.chars().take(8192).collect::<String>());
                        let hub_for_gate = state.hub.clone();
                        let tx_gate = tx_reply.clone();
                        tokio::spawn(async move {
                            let (allowed, reason) = tokio::task::spawn_blocking(move || {
                                if target_url.is_empty()
                                    || target_url.eq_ignore_ascii_case("about:blank")
                                    || target_url.eq_ignore_ascii_case("about:srcdoc")
                                {
                                    (true, String::new())
                                } else if is_subframe && !is_popup && !is_opener_nav {
                                    // G100: Embedded iframes never trigger popup/top-level closure.
                                    // Block ONLY requests carrying a Vault secret, copied cross-origin
                                    // text, or targeting the privileged local IDE origin.
                                    let lease = hub_for_gate.leases.get(&tab_id);
                                    if lease.as_ref().is_some_and(|l| l.human_takeover) {
                                        (true, "human_takeover".to_string())
                                    } else {
                                        let session = lease.and_then(|l| {
                                            hub_for_gate
                                                .store
                                                .get_session_by_id(&l.session_id)
                                                .ok()
                                                .flatten()
                                        });
                                        match hub_for_gate.gate_subframe_request(
                                            session.as_ref(),
                                            &tab_id,
                                            &target_url,
                                            post_data.as_deref(),
                                        ) {
                                            Ok(()) => (true, String::new()),
                                            Err(e) => (false, e.to_string()),
                                        }
                                    }
                                } else if let Some(lease) = hub_for_gate.leases.get(&tab_id) {
                                    if lease.human_takeover {
                                        (true, "human_takeover".to_string())
                                    } else if let Ok(Some(session)) =
                                        hub_for_gate.store.get_session_by_id(&lease.session_id)
                                    {
                                        match hub_for_gate.gate_triggered_navigation(
                                            &session,
                                            &tab_id,
                                            &page_url,
                                            &target_url,
                                            is_form,
                                            is_popup,
                                            is_opener_nav,
                                        ) {
                                            Ok(()) => (true, String::new()),
                                            Err(e) => (false, e.to_string()),
                                        }
                                    } else {
                                        (
                                            false,
                                            "E4_LEASE_SESSION_MISSING: leasing session not found".to_string(),
                                        )
                                    }
                                } else {
                                    // E3: Attached tab with no active lease/snapshot defaults to DENY
                                    (
                                        false,
                                        format!(
                                            "E3_UNSEEDED_TAB_DENIED: tab {} has no active agent lease/provenance",
                                            tab_id
                                        ),
                                    )
                                }
                            })
                            .await
                            .unwrap_or_else(|e| {
                                (false, format!("E4_CORE_GATE_PANIC: {}", e))
                            });

                            let reply = json!({
                                "type": "gate_result",
                                "id": req_id,
                                "allowed": allowed,
                                "reason": reason,
                            })
                            .to_string();
                            let _ = tx_gate.send(reply);
                        });
                    } else if t == "tab_removed" {
                        // G110: Immediately release any lease for a tab closed in Chrome so it
                        // never lingers as "Agent driving" in Control Center or Mobile Approvals.
                        let tab_id = val
                            .get("tabId")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !tab_id.is_empty() && state.hub.leases.release(&tab_id, None) {
                            state.emit("leases:updated", json!({ "tabId": tab_id, "removed": true }));
                        }
                    } else if t == "security_event" {
                        let ev_type = val
                            .get("eventType")
                            .and_then(|v| v.as_str())
                            .unwrap_or("extension_security_event");
                        let reason = val
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Blocked by extension gate");
                        let _ = state.hub.store.record_audit(
                            ev_type,
                            None,
                            Some("extension_gate"),
                            false,
                            reason,
                        );
                        state.emit("security:blocked", val);
                    }
                }
            }
            WsMsg::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();
    state.hub.browser.extension.unregister(conn_id).await;
    state.emit("extension:disconnected", json!({ "connId": conn_id }));
}

async fn health_handler() -> Json<Value> {
    Json(json!({ "ok": true, "service": "bridge-core", "runtime": "rust" }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectAgentBody {
    agent: String,
    #[serde(default)]
    dry_run: bool,
}

async fn list_agents_catalog_api(State(state): State<AppState>) -> Response {
    match connect::list_agent_catalog(&state.hub.store) {
        Ok(agents) => Json(json!({
            "ok": true,
            "count": agents.len(),
            "mcpUrl": format!("http://127.0.0.1:{}/mcp", state.port),
            "agents": agents
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn connect_agent_api(
    State(state): State<AppState>,
    Json(body): Json<ConnectAgentBody>,
) -> Response {
    match connect::connect_agent(&state.hub.store, &body.agent, state.port, body.dry_run) {
        Ok(outcome) => {
            if !body.dry_run {
                let _ = state.hub.store.record_audit(
                    "agent_connected",
                    Some(&outcome.session_id),
                    Some(&outcome.agent),
                    true,
                    &format!("Connected agent \"{}\" via MCP", outcome.display_name),
                );
                state.emit(
                    "agent:connected",
                    json!({
                        "agent": outcome.agent,
                        "displayName": outcome.display_name,
                        "sessionId": outcome.session_id
                    }),
                );
            }
            Json(serde_json::to_value(outcome).unwrap_or_else(|_| json!({ "ok": true })))
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn list_model_providers_api(State(state): State<AppState>) -> Response {
    match agents_runtime::list_models_overview(&state.hub).await {
        Ok(overview) => Json(serde_json::to_value(overview).unwrap_or_else(|_| json!({ "ok": true })))
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn connect_model_provider_api(
    State(state): State<AppState>,
    Json(body): Json<agents_runtime::ConnectModelProviderRequest>,
) -> Response {
    match agents_runtime::connect_model_provider(&state.hub, body).await {
        Ok(val) => {
            state.emit("models:updated", val.clone());
            Json(val).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_model_provider_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let existing_kind = state
        .hub
        .store
        .list_model_providers()
        .ok()
        .and_then(|list| list.into_iter().find(|p| p.id == id).map(|p| p.kind));
    let _ = state.hub.vault.delete_credential(&format!("llm:{}", id));
    match state.hub.store.delete_model_provider(&id) {
        Ok(deleted) => {
            if let Some(kind) = existing_kind {
                let still_has_kind = state
                    .hub
                    .store
                    .list_model_providers()
                    .map(|list| list.iter().any(|p| p.kind == kind))
                    .unwrap_or(false);
                if !still_has_kind {
                    let _ = state.hub.vault.delete_credential(&format!("llm:{}", kind));
                }
            }
            state.emit("models:updated", json!({ "deletedId": id }));
            Json(json!({ "ok": true, "deleted": deleted })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalDiscoverQuery {
    #[serde(default = "default_ollama_kind")]
    kind: String,
    #[serde(default)]
    base_url: Option<String>,
}

fn default_ollama_kind() -> String {
    "ollama".to_string()
}

async fn discover_local_models_api(
    State(state): State<AppState>,
    Query(q): Query<LocalDiscoverQuery>,
) -> Response {
    let res = agents_runtime::discover_local_models(
        &q.kind,
        q.base_url.as_deref(),
        Some(&state.hub.ide_guard),
    )
    .await;
    let is_validation_err = !res.ok
        && res.error.as_deref().is_some_and(|e| {
            e.starts_with("INVALID_BASE_URL")
                || e.starts_with("LOCAL_DISCOVER_HOST_FORBIDDEN")
                || e.starts_with("CONTROL_ORIGIN_FORBIDDEN")
                || e.starts_with("IDE_ORIGIN_FORBIDDEN")
        });
    let status = if is_validation_err {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(serde_json::to_value(res).unwrap_or_else(|_| json!({ "ok": false }))),
    )
        .into_response()
}

async fn get_model_defaults_api(State(state): State<AppState>) -> Response {
    match state.hub.store.get_model_defaults() {
        Ok(defaults) => Json(json!({ "ok": true, "defaults": defaults })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn save_model_defaults_api(
    State(state): State<AppState>,
    Json(body): Json<uab_core::ModelDefaults>,
) -> Response {
    match state.hub.store.save_model_defaults(&body) {
        Ok(saved) => {
            state.emit("models:updated", json!({ "defaults": saved }));
            Json(json!({ "ok": true, "defaults": saved })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateChatThreadBody {
    #[serde(default)]
    title: String,
    #[serde(default = "default_provider_id")]
    provider_id: String,
    #[serde(default = "default_model_str")]
    model: String,
    #[serde(default = "default_effort_str")]
    effort: String,
}

fn default_provider_id() -> String {
    "claude-code".into()
}
fn default_model_str() -> String {
    "sonnet".into()
}
fn default_effort_str() -> String {
    "high".into()
}

async fn list_chat_threads_api(State(state): State<AppState>) -> Response {
    match state.hub.store.list_chat_threads(80) {
        Ok(threads) => Json(json!({ "ok": true, "threads": threads })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn create_chat_thread_api(
    State(state): State<AppState>,
    Json(body): Json<CreateChatThreadBody>,
) -> Response {
    match state
        .hub
        .store
        .create_chat_thread(&body.title, &body.provider_id, &body.model, &body.effort)
    {
        Ok(thread) => Json(json!({ "ok": true, "thread": thread })).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn get_chat_thread_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match state.hub.store.get_chat_thread(&id) {
        Ok(Some(thread)) => {
            let messages = state.hub.store.list_chat_messages(&id, 200).unwrap_or_default();
            Json(json!({ "ok": true, "thread": thread, "messages": messages })).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Thread not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateChatThreadBody {
    title: Option<String>,
    provider_id: Option<String>,
    model: Option<String>,
    effort: Option<String>,
}

async fn update_chat_thread_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UpdateChatThreadBody>,
) -> Response {
    match state.hub.store.get_chat_thread(&id) {
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": "Thread not found" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
        Ok(Some(_)) => {}
    }

    if let Err(e) = state.hub.store.update_chat_thread(
        &id,
        body.title.as_deref(),
        body.provider_id.as_deref(),
        body.model.as_deref(),
        body.effort.as_deref(),
        None,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response();
    }

    match state.hub.store.get_chat_thread(&id) {
        Ok(Some(thread)) => {
            state.emit(
                "chat:thread_updated",
                serde_json::to_value(&thread).unwrap_or_else(|_| json!({ "id": id })),
            );
            Json(json!({ "ok": true, "thread": thread })).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Thread not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_chat_thread_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match state.hub.store.delete_chat_thread(&id) {
        Ok(deleted) => Json(json!({ "ok": true, "deleted": deleted })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn agent_chat_api(
    State(state): State<AppState>,
    Json(body): Json<agents_runtime::AgentChatRequest>,
) -> Response {
    match agents_runtime::run_agent_chat(&state.hub, state.port, body).await {
        Ok(resp) => {
            state.emit(
                "agent:chat",
                json!({
                    "providerId": resp.provider_id,
                    "backendKind": resp.backend_kind,
                    "model": resp.model,
                    "mcpAttached": resp.mcp_attached,
                    "latencyMs": resp.latency_ms
                }),
            );
            Json(serde_json::to_value(resp).unwrap_or_else(|_| json!({ "ok": true })))
                .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// G105: Registers Bridge Core's own port, upstream Relay port, and default Bridge control ports
/// (`4890`, `4789`) on `IdeOriginGuard` so ALL browser agent tools, URL seeding, links, forms,
/// redirects, popups, and subframes are hard-blocked from reaching Core or Relay in every mode.
fn register_bridge_control_ports(state: &AppState) {
    let mut ports = vec![state.port, 4890u16, 4789u16];
    if let Some(ref upstream) = state.relay_upstream
        && let Ok(u) = uab_core::parse_safe_http_url(upstream)
        && let Some(p) = u.port_or_known_default()
    {
        ports.push(p);
    }
    state.hub.ide_guard.register_control_ports(&ports);
}

fn build_router(state: AppState) -> Router {
    register_bridge_control_ports(&state);
    let ui_dir = state.ui_dir.clone();
    Router::new()
        .route("/", get(index_html_handler))
        .route("/index.html", get(index_html_handler))
        // Universal MCP Streamable HTTP endpoint
        .route("/mcp", post(mcp_http_handler))
        // Live UI event stream & MV3 Chrome Extension RPC bridge
        .route("/ws", get(ws_events_handler))
        .route("/ws/extension", get(ws_extension_handler))
        // Status, Auth (M1 cookies + M2 WS tickets) & Kill Switch
        .route("/api/health", get(health_handler))
        .route("/api/auth/login", post(auth_login_handler))
        .route("/api/auth/logout", post(auth_logout_handler))
        .route("/api/ws-ticket", post(ws_ticket_handler))
        .route("/api/status", get(status_handler))
        .route("/api/doctor", get(doctor_api_handler))
        .route("/api/kill-switch/trip", post(trip_kill_switch))
        .route("/api/kill-switch/reset", post(reset_kill_switch))
        // Sessions & Pairing
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route(
            "/api/sessions/{id}",
            patch(update_session).delete(delete_session),
        )
        .route("/api/sessions/{id}/reveal-token", post(reveal_session_token))
        .route("/api/sessions/pair", post(pair_sessions))
        .route("/api/sessions/{id}/messages", get(list_session_messages))
        // External MCP Hub (with R9 SHA-256 tool pinning)
        .route("/api/connectors", get(list_connectors).post(upsert_connector))
        .route("/api/connectors/{id}", delete(delete_connector))
        .route("/api/connectors/{id}/discover", post(discover_connector))
        .route("/api/connectors/{id}/pins", get(list_connector_pins))
        .route("/api/connectors/{id}/pins/{tool}/approve", post(approve_connector_pin))
        // Universal Agent Compatibility Catalog, One-Click Connect, Local/Custom Models & Persisted Chat
        .route("/api/agents/catalog", get(list_agents_catalog_api))
        .route("/api/agents/connect", post(connect_agent_api))
        .route("/api/models/providers", get(list_model_providers_api))
        .route("/api/models/providers/connect", post(connect_model_provider_api))
        .route("/api/models/providers/{id}", delete(delete_model_provider_api))
        .route("/api/models/local/discover", get(discover_local_models_api))
        .route(
            "/api/models/defaults",
            get(get_model_defaults_api).patch(save_model_defaults_api),
        )
        .route(
            "/api/chat/threads",
            get(list_chat_threads_api).post(create_chat_thread_api),
        )
        .route(
            "/api/chat/threads/{id}",
            get(get_chat_thread_api)
                .patch(update_chat_thread_api)
                .delete(delete_chat_thread_api),
        )
        .route("/api/agent/chat", post(agent_chat_api))
        // Blind Credential Vault (metadata only; secrets never returned)
        .route("/api/vault", get(list_vault_creds).post(put_vault_cred))
        .route("/api/vault/{id}", delete(delete_vault_cred))
        // Browser Control (Extension-first + CDP fallback)
        .route("/api/browser/tabs", get(browser_list_tabs))
        .route("/api/browser/detach", post(browser_detach_all))
        .route("/api/browser/launch", post(browser_launch))
        .route("/api/browser/tabs/open", post(browser_open_tab))
        .route("/api/browser/tabs/{id}/navigate", post(browser_navigate))
        .route("/api/browser/tabs/{id}/snapshot", post(browser_snapshot))
        .route("/api/browser/tabs/{id}/close", post(browser_close_tab))
        .route("/api/browser/tabs/{id}/takeover", post(browser_takeover))
        .route("/api/browser/tabs/{id}/handback", post(browser_handback))
        .route("/api/leases", get(list_leases))
        .route("/api/sessions/{id}/seed-url", post(seed_session_url))
        // Embedded Local IDE (ADR-0003: code-server on ide.localhost, admin-only, R-IDE-1..R-IDE-6)
        .route("/api/ide/status", get(ide_status_api))
        .route("/api/ide/start", post(ide_start_api))
        .route("/api/ide/stop", post(ide_stop_api))
        .route("/api/ide/reveal-password", post(ide_reveal_password_api))
        .route("/api/ide/launch-ticket", post(ide_launch_ticket_api))
        // Interactive Tool Runner, Approvals & Audit
        .route("/api/tools/list", get(api_list_tools))
        .route("/api/tools/call", post(api_call_tool))
        .route("/api/approvals", get(list_approvals))
        .route("/api/approvals/{id}/resolve", post(resolve_approval))
        .route("/api/tasks", get(list_tasks).post(create_task_api))
        .route("/api/tasks/{id}/steps", get(list_task_steps_api))
        .route("/api/tasks/{id}/steer", post(steer_task_api))
        .route("/api/replays/{task_id}", get(list_replay_frames_api))
        .route("/api/audit", get(list_audit))
        // S3 Device Mesh & B1–B5 Cryptographic Mobile Approvals (P-256 / Ed25519)
        .route("/api/nodes", get(list_mesh_nodes))
        .route("/api/mobile/devices", get(mobile_list_devices))
        .route("/api/mobile/devices/{id}", delete(mobile_revoke_device))
        .route("/api/mobile/pair/b1/start", post(mobile_pair_b1_start))
        .route("/api/mobile/pair/b1/redeem", post(mobile_pair_b1_redeem))
        .route("/api/mobile/pair/b1/confirm", post(mobile_pair_b1_confirm))
        .route("/api/mobile/pending-cards", get(mobile_pending_cards))
        .route("/api/mobile/cards/{approval_id}", post(mobile_issue_card))
        .route("/api/mobile/signed-approval", post(mobile_signed_approval))
        .route("/api/mobile/push-config", get(mobile_push_config))
        .route(
            "/api/mobile/push-subscribe",
            post(mobile_push_subscribe).delete(mobile_push_unsubscribe),
        )
        .route("/api/mobile/leases", get(mobile_list_leases))
        .route("/api/mobile/tabs/{id}/takeover", post(mobile_tab_takeover))
        .route("/api/mobile/tabs/{id}/handback", post(mobile_tab_handback))
        .route("/relay/{*path}", axum::routing::any(relay_proxy_handler))
        .fallback_service(ServeDir::new(ui_dir))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct StartIdeBody {
    workspace: String,
}

async fn ide_status_api(State(state): State<AppState>) -> Json<Value> {
    let st = state.ide.status_async().await;
    Json(json!({ "ok": true, "ide": st }))
}

async fn ide_start_api(
    State(state): State<AppState>,
    Json(body): Json<StartIdeBody>,
) -> impl IntoResponse {
    // G86: Refuse IDE start immediately while global Kill Switch is tripped!
    if state.hub.policy.kill_switch().snapshot().tripped {
        return (
            StatusCode::LOCKED,
            Json(json!({
                "ok": false,
                "error": "KILL_SWITCH_ACTIVE: Reset the Kill Switch before starting the embedded IDE."
            })),
        );
    }
    match state.ide.start(&body.workspace).await {
        Ok(st) => {
            let _ = state.hub.store.record_audit(
                "ide_started",
                None,
                Some("ide"),
                true,
                &format!(
                    "Started embedded IDE on ide.localhost:{} for {}",
                    st.port.unwrap_or(0),
                    st.workspace.as_deref().unwrap_or("")
                ),
            );
            state.emit("ide:status", json!({ "ide": st }));
            (StatusCode::OK, Json(json!({ "ok": true, "ide": st })))
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("KILL_SWITCH_ACTIVE") {
                StatusCode::LOCKED
            } else if msg.contains("IDE_ALREADY_STARTING") || msg.contains("IDE_ALREADY_RUNNING") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            (code, Json(json!({ "ok": false, "error": msg })))
        }
    }
}

async fn ide_launch_ticket_api(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // G90: Explicit user-gesture header required to mint a one-time IDE launch URL
    let gesture = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);
    if !gesture {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "USER_GESTURE_REQUIRED: opening the IDE requires an explicit operator action."
            })),
        );
    }
    match state.ide.mint_launch_ticket() {
        Ok(launch_url) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "launchUrl": launch_url })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn ide_stop_api(State(state): State<AppState>) -> impl IntoResponse {
    match state.ide.stop().await {
        Ok(st) => {
            let _ = state
                .hub
                .store
                .record_audit("ide_stopped", None, Some("ide"), true, "Stopped embedded IDE");
            state.emit("ide:status", json!({ "ide": st }));
            (StatusCode::OK, Json(json!({ "ok": true, "ide": st })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn ide_reveal_password_api(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // R-IDE-4: Explicit user-gesture header required to reveal the per-launch IDE password
    let gesture = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);
    if !gesture {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "USER_GESTURE_REQUIRED: revealing the IDE password requires an explicit operator action."
            })),
        );
    }
    match state.ide.reveal_password() {
        Ok(password) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "password": password })),
        ),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn status_handler(State(state): State<AppState>) -> Json<Value> {
    sweep_expired_approvals(&state);
    let browser = state.hub.browser.health().await;
    let sessions = state.hub.store.list_sessions().unwrap_or_default();
    let connectors = state.hub.store.list_connectors().unwrap_or_default();
    let approvals = state.hub.store.list_approvals(true, 50).unwrap_or_default();
    let ext_tools = state.hub.external.cached_tools().await;
    Json(json!({
        "ok": true,
        "port": state.port,
        "mcpUrl": format!("http://127.0.0.1:{}/mcp", state.port),
        "extensionWsUrl": format!("ws://127.0.0.1:{}/ws/extension", state.port),
        "cdpEndpoint": state.cdp_endpoint,
        "devInsecureCdp": state.hub.browser.allow_insecure_cdp,
        "devEvalJs": state.hub.allow_dev_eval_js,
        "vaultKeyBackend": state.hub.vault.key_backend_name(),
        "llmCriticModel": state.hub.llm_critic_label(),
        "killSwitch": state.hub.policy.kill_switch().snapshot(),
        "browser": browser,
        "counts": {
            "sessions": sessions.len(),
            "activeSessions": sessions.iter().filter(|s| s.status == SessionStatus::Active).count(),
            "connectors": connectors.len(),
            "externalTools": ext_tools.len(),
            "pendingApprovals": approvals.len()
        }
    }))
}

#[derive(Deserialize, Default)]
struct KillInput {
    reason: Option<String>,
}

async fn trip_kill_switch(
    State(state): State<AppState>,
    body: Option<Json<KillInput>>,
) -> Json<Value> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "Emergency halt triggered by operator".into());
    let snap = state.hub.policy.kill_switch().trip(reason.clone());
    // Per UAB §3.2 + H-4: global kill switch pauses every active session, revokes all unused grants,
    // cancels pending approval cards, AND detaches CDP.
    state.hub.hard_stops.revoke_all();
    state.hub.policy.revoke_all_grants();
    state.hub.provenance.clear_all_copy_allowances();
    let _ = state.hub.store.cancel_all_pending_approvals(&reason);
    // G113 + G116: Pause ALL active tasks (queued, running, waiting_human — both autonomous AND
    // external MCP tracked records!) so nothing stays `running` or `waiting_human` after halt!
    let paused_tasks = state
        .hub
        .store
        .pause_all_active_tasks(&format!("Paused by kill switch: {}", reason))
        .unwrap_or_default();
    for t in &paused_tasks {
        state.emit("task:updated", serde_json::to_value(t).unwrap());
    }
    let paused = state
        .hub
        .store
        .pause_all_active_sessions()
        .unwrap_or(0);
    // L4 + R-IDE-6: Run extension detach, IDE teardown, and stdio MCP connector shutdown concurrently!
    let (detached, ide_stopped_res, _) = tokio::join!(
        state.hub.browser.detach_all(&reason),
        state.ide.stop(),
        state.hub.external.shutdown_all()
    );
    let ide_stopped = ide_stopped_res.ok();
    if let Some(ref st) = ide_stopped {
        state.emit("ide:status", json!({ "ide": st }));
    }
    let _ = state.hub.store.record_audit(
        "kill_switch_tripped",
        None,
        None,
        false,
        &format!(
            "{} (paused {} sessions, paused {} tasks, detach_sent={}, ide_stopped={})",
            reason,
            paused,
            paused_tasks.len(),
            detached,
            ide_stopped.is_some()
        ),
    );
    state.emit(
        "kill_switch",
        json!({
            "killSwitch": snap,
            "pausedSessions": paused,
            "pausedTasks": paused_tasks.len(),
            "detachSent": detached,
        }),
    );
    Json(json!({
        "ok": true,
        "killSwitch": snap,
        "pausedSessions": paused,
        "pausedTasks": paused_tasks.len(),
        "detachSent": detached,
    }))
}

async fn reset_kill_switch(State(state): State<AppState>) -> Json<Value> {
    let snap = state.hub.policy.kill_switch().reset();
    let _ = state
        .hub
        .store
        .record_audit("kill_switch_reset", None, None, true, "Resumed by operator");
    state.emit("kill_switch", json!({ "killSwitch": snap }));
    Json(json!({ "ok": true, "killSwitch": snap }))
}

async fn list_sessions(State(state): State<AppState>) -> Json<Value> {
    match state.hub.store.list_sessions() {
        Ok(sessions) => {
            // Never return raw session tokens from list endpoints (use POST /api/sessions/{id}/reveal-token)
            let masked: Vec<Value> = sessions.iter().map(masked_session_json).collect();
            Json(json!({ "ok": true, "sessions": masked }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn reveal_session_token(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    match state.hub.store.get_session_by_id(&id) {
        Ok(Some(session)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": session.id, "token": session.token })),
        ),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Session not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn create_session(
    State(state): State<AppState>,
    Json(input): Json<CreateSessionInput>,
) -> impl IntoResponse {
    // S2: Refuse wildcard "*" as an OS filesystem allowed_path via API/UI (require a real folder)
    if input
        .allowed_paths
        .as_ref()
        .map(|paths| paths.iter().any(|p| p.trim() == "*"))
        .unwrap_or(false)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "FS_WILDCARD_FORBIDDEN: Wildcard '*' is not allowed in allowedPaths; specify a real workspace folder (S2)."
            })),
        );
    }
    match state.hub.store.create_session(input) {
        Ok(session) => {
            state.emit("session:updated", masked_session_json(&session));
            (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "session": session })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_session(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(patch): Json<UpdateSessionInput>,
) -> impl IntoResponse {
    if patch
        .allowed_paths
        .as_ref()
        .map(|paths| paths.iter().any(|p| p.trim() == "*"))
        .unwrap_or(false)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "FS_WILDCARD_FORBIDDEN: Wildcard '*' is not allowed in allowedPaths; specify a real workspace folder (S2)."
            })),
        );
    }
    match state.hub.store.update_session(&id, patch) {
        Ok(Some(session)) => {
            if session.status != uab_core::SessionStatus::Active {
                state.hub.os.cancel_session_shells(&session.id);
            }
            if session.status == uab_core::SessionStatus::Revoked {
                state.hub.hard_stops.revoke_for_session(&session.id);
                state.hub.policy.revoke_grants_for_session(&session.id);
                state.hub.provenance.clear_session(&session.id);
                if let Ok(stopped) = state.hub.store.stop_tasks_for_session(
                    &session.id,
                    "SESSION_INACTIVE: bound session revoked; task stopped.",
                ) {
                    for t in stopped {
                        state.emit("task:updated", serde_json::to_value(&t).unwrap());
                    }
                }
            }
            let masked = masked_session_json(&session);
            state.emit("session:updated", masked.clone());
            (StatusCode::OK, Json(json!({ "ok": true, "session": masked })))
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Session not found" })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_session(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    let existing_sid = state
        .hub
        .store
        .get_session_by_id(&id)
        .ok()
        .flatten()
        .or_else(|| {
            state
                .hub
                .store
                .list_sessions()
                .ok()
                .and_then(|list| list.into_iter().find(|s| s.name == id))
        })
        .map(|s| s.id);
    let stopped_tasks = existing_sid
        .as_deref()
        .and_then(|sid| {
            state
                .hub
                .store
                .stop_tasks_for_session(
                    sid,
                    "SESSION_NOT_FOUND: bound session deleted; task stopped.",
                )
                .ok()
        })
        .unwrap_or_default();
    if let Some(sid) = existing_sid.as_deref() {
        state.hub.os.cancel_session_shells(sid);
        state.hub.hard_stops.revoke_for_session(sid);
        state.hub.policy.revoke_grants_for_session(sid);
        state.hub.provenance.clear_session(sid);
    }
    let ok = state.hub.store.delete_session(&id).unwrap_or(false);
    if ok {
        for t in stopped_tasks {
            state.emit("task:updated", serde_json::to_value(&t).unwrap());
        }
        state.emit("session:deleted", json!({ "id": id }));
    }
    Json(json!({ "ok": ok }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairInput {
    session_a: String,
    session_b: String,
}

async fn pair_sessions(
    State(state): State<AppState>,
    Json(body): Json<PairInput>,
) -> Json<Value> {
    match state
        .hub
        .store
        .pair_sessions_bidirectional(&body.session_a, &body.session_b)
    {
        Ok(ok) => {
            if ok {
                state.emit(
                    "session:paired",
                    json!({ "a": body.session_a, "b": body.session_b }),
                );
            }
            Json(json!({ "ok": ok }))
        }
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn list_session_messages(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    match state.hub.store.list_messages_for_session(&id, false, false, 80) {
        Ok(messages) => Json(json!({ "ok": true, "messages": messages })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

/// G122: Redacts connector secret header values and env values before returning connectors over
/// HTTP or SSE events, keeping only key names so tokens never echo back to the browser.
fn redacted_connector_json(c: &uab_core::McpConnector) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        let redacted_headers: serde_json::Map<String, Value> = c
            .headers
            .keys()
            .map(|k| (k.clone(), Value::String("[REDACTED]".to_string())))
            .collect();
        let redacted_env: serde_json::Map<String, Value> = c
            .env
            .keys()
            .map(|k| (k.clone(), Value::String("[REDACTED]".to_string())))
            .collect();
        obj.insert("headers".to_string(), Value::Object(redacted_headers));
        obj.insert("env".to_string(), Value::Object(redacted_env));
    }
    v
}

async fn list_connectors(State(state): State<AppState>) -> Json<Value> {
    let connectors = state.hub.store.list_connectors().unwrap_or_default();
    let mut enriched = Vec::new();
    for c in connectors {
        let tools = state.hub.external.cached_tools_for(&c.name).await;
        let pins = state
            .hub
            .store
            .list_tool_pins(Some(&c.name))
            .unwrap_or_default();
        enriched.push(json!({
            "connector": redacted_connector_json(&c),
            "toolCount": tools.len(),
            "tools": tools,
            "pins": pins,
        }));
    }
    Json(json!({ "ok": true, "connectors": enriched }))
}

async fn upsert_connector(
    State(state): State<AppState>,
    Json(mut input): Json<CreateConnectorInput>,
) -> impl IntoResponse {
    if input.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "CONNECTOR_NAME_REQUIRED: connector name is required." })),
        );
    }
    match input.transport {
        uab_core::McpTransportKind::Http => {
            let raw_url = input.url.as_deref().map(str::trim).unwrap_or("");
            let parsed = match uab_core::parse_safe_http_url(raw_url) {
                Ok(u) => u,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({ "ok": false, "error": format!("INVALID_CONNECTOR_URL: {}", e) })),
                    );
                }
            };
            if uab_core::is_forbidden_metadata_host(&parsed) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "INVALID_CONNECTOR_URL: link-local, metadata, or unspecified hosts are forbidden." })),
                );
            }
            if let Err(reason) = state.hub.ide_guard.check_url(parsed.as_str()) {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": reason })),
                );
            }
            input.url = Some(parsed.to_string());
        }
        uab_core::McpTransportKind::Stdio => {
            let cmd = input.command.as_deref().map(str::trim).unwrap_or("");
            if cmd.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "CONNECTOR_COMMAND_REQUIRED: stdio connector requires a command." })),
                );
            }
            input.command = Some(cmd.to_string());
        }
    }
    // G19.4: Lookup by BOTH raw input AND slugified name (e.g. "My Mail" -> "my-mail") so editing
    // an existing connector ALWAYS stops its old process and clears stale pins!
    let slug = uab_core::slugify_name(&input.name);
    let prev = state
        .hub
        .store
        .get_connector(&input.name)
        .ok()
        .flatten()
        .or_else(|| state.hub.store.get_connector(&slug).ok().flatten());

    // G129: Refuse silently overwriting an existing connector (which would drop its saved tokens
    // and tool approvals) unless the caller explicitly sets `overwrite: true`.
    if let Some(ref existing) = prev
        && !input.overwrite
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "code": "CONNECTOR_DUPLICATE_NAME",
                "name": existing.name,
                "error": format!(
                    "CONNECTOR_DUPLICATE_NAME: A connector named \"{}\" already exists. Confirm replacement to overwrite it and reset its tokens and approvals.",
                    existing.name
                )
            })),
        );
    }

    // G121: Verify enabled connectors speak MCP (`tools/list`) BEFORE committing to SQLite!
    // Non-MCP websites, unreachable URLs, HTTP redirects, and broken stdio commands are refused
    // cleanly with an explicit error and NEVER saved as "ok · 0 tools".
    let enabled = input.enabled.unwrap_or(true);
    let probed_defs = if enabled {
        let candidate = uab_core::McpConnector {
            id: prev
                .as_ref()
                .map(|p| p.id.clone())
                .unwrap_or_else(|| "probe".to_string()),
            name: slug.clone(),
            transport: input.transport,
            command: input.command.clone(),
            args: input.args.clone(),
            env: input.env.clone(),
            url: input.url.clone(),
            headers: input.headers.clone(),
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        };
        match state.hub.external.probe_connector(&candidate).await {
            Ok(defs) => Some(defs),
            Err(e) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "ok": false,
                        "error": format!("CONNECTOR_PROBE_FAILED: could not connect to MCP server ({})", e)
                    })),
                );
            }
        }
    } else {
        None
    };

    match state.hub.store.upsert_connector(input) {
        Ok(conn) => {
            let mut endpoint_changed = false;
            if let Some(ref old) = prev {
                state.hub.external.remove_connector(&old.name).await;
                endpoint_changed = old.transport != conn.transport
                    || old.command != conn.command
                    || old.args != conn.args
                    || old.url != conn.url;
                if endpoint_changed || !conn.enabled {
                    let _ = state.hub.store.delete_tool_pins_for_connector(&old.name);
                }
            }
            // G19.5: Auto-approve initial pins ONLY when creating a new connector or after operator
            // explicitly re-pointed the endpoint (and cleared stale pins); never on non-endpoint edits!
            let approve_new_tools = prev.is_none() || endpoint_changed;
            let discovered = if let Some(defs) = probed_defs {
                state
                    .hub
                    .pin_probed_connector_defs(&conn, defs, approve_new_tools, None)
                    .await
                    .ok()
            } else {
                state.hub.external.remove_connector(&conn.name).await;
                None
            };
            let redacted = redacted_connector_json(&conn);
            state.emit("connector:updated", redacted.clone());
            (
                StatusCode::CREATED,
                Json(json!({
                    "ok": true,
                    "connector": redacted,
                    "discoveredTools": discovered.as_ref().map(|(v, _)| v.len()).unwrap_or(0),
                    "rugPullAlerts": discovered.as_ref().map(|(_, a)| a.clone()).unwrap_or_default()
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_connector(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    if let Ok(Some(c)) = state.hub.store.get_connector(&id) {
        state.hub.external.remove_connector(&c.name).await;
        // G19.4: Always delete tool pins when a connector is removed
        let _ = state.hub.store.delete_tool_pins_for_connector(&c.name);
    }
    let ok = state.hub.store.delete_connector(&id).unwrap_or(false);
    state.emit("connector:deleted", json!({ "id": id }));
    Json(json!({ "ok": ok }))
}

async fn discover_connector(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(Some(conn)) = state.hub.store.get_connector(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Connector not found" })),
        );
    };
    // G19.3 + G19.5: Refreshing an existing connector NEVER auto-approves newly appearing tools
    // and ALWAYS emits persisted approval cards for changed/new tools.
    match state
        .hub
        .discover_and_verify_connector(&conn, false, None)
        .await
    {
        Ok((tools, alerts)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "connector": conn.name, "tools": tools, "rugPullAlerts": alerts })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn list_connector_pins(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    let conn_name = state
        .hub
        .store
        .get_connector(&id)
        .ok()
        .flatten()
        .map(|c| c.name)
        .unwrap_or(id);
    match state.hub.store.list_tool_pins(Some(&conn_name)) {
        Ok(pins) => Json(json!({ "ok": true, "pins": pins })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ApprovePinInput {
    expected_hash: Option<String>,
    read_only: Option<bool>,
}

async fn approve_connector_pin(
    State(state): State<AppState>,
    AxumPath((id, tool)): AxumPath<(String, String)>,
    body: Option<Json<ApprovePinInput>>,
) -> impl IntoResponse {
    let input = body.map(|b| b.0).unwrap_or_default();
    // G18d: Require explicit expectedHash so approval is ALWAYS bound to the exact inspected schema hash!
    let expected_hash = match input
        .expected_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => h.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "EXPECTED_HASH_REQUIRED: expectedHash is required so approval binds strictly to the schema hash you inspected."
                })),
            );
        }
    };
    let conn_name = state
        .hub
        .store
        .get_connector(&id)
        .ok()
        .flatten()
        .map(|c| c.name)
        .unwrap_or(id);
    match state.hub.store.get_tool_pin(&conn_name, &tool) {
        Ok(Some(pin)) => {
            if pin.schema_hash != expected_hash {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "ok": false,
                        "error": format!(
                            "PIN_HASH_MISMATCH: expected {}, current is {}. Reload and inspect the latest schema before approving.",
                            expected_hash,
                            pin.schema_hash
                        )
                    })),
                );
            }
            match state.hub.store.upsert_tool_pin(
                &conn_name,
                &tool,
                &pin.description,
                &pin.schema_hash,
                true,
            ) {
                Ok(mut updated) => {
                    if let Some(ro) = input.read_only
                        && let Ok(Some(ro_pin)) = state.hub.store.set_tool_pin_read_only(
                            &conn_name,
                            &tool,
                            &updated.schema_hash,
                            ro,
                        )
                    {
                        updated = ro_pin;
                    }
                    if let Ok(Some(conn)) = state.hub.store.get_connector(&conn_name)
                        && conn.enabled
                    {
                        let _ = state
                            .hub
                            .discover_and_verify_connector(&conn, false, None)
                            .await;
                    }
                    (StatusCode::OK, Json(json!({ "ok": true, "pin": updated })))
                }
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                ),
            }
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Tool pin not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PutVaultCredInput {
    name: String,
    origin: String,
    username: String,
    secret: String,
    /// G119: Explicit confirmation required before overwriting an existing credential with the same name.
    #[serde(default)]
    overwrite: bool,
}

async fn list_vault_creds(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "ok": true, "credentials": state.hub.vault.list_metadata() }))
}

async fn put_vault_cred(
    State(state): State<AppState>,
    Json(body): Json<PutVaultCredInput>,
) -> impl IntoResponse {
    if body.name.trim().to_ascii_lowercase().starts_with("llm:") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "VAULT_RESERVED_PREFIX: names starting with \"llm:\" are reserved for model provider API keys."
            })),
        );
    }
    if let Err(reason) = state.hub.ide_guard.check_url(body.origin.trim()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": reason })),
        );
    }
    match state.hub.vault.put_credential_checked(
        &body.name,
        &body.origin,
        &body.username,
        &body.secret,
        body.overwrite,
    ) {
        Ok(meta) => (
            StatusCode::CREATED,
            Json(json!({ "ok": true, "credential": meta })),
        ),
        Err(e) => {
            if let Some(uab_core::VaultError::DuplicateName {
                name,
                existing_origin,
            }) = e.downcast_ref::<uab_core::VaultError>()
            {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "ok": false,
                        "code": "VAULT_DUPLICATE_NAME",
                        "name": name,
                        "existingOrigin": existing_origin,
                        "error": e.to_string()
                    })),
                );
            }
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
        }
    }
}

async fn delete_vault_cred(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    match state.hub.vault.delete_credential(&id) {
        Ok(ok) => Json(json!({ "ok": ok })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn browser_list_tabs(State(state): State<AppState>) -> Json<Value> {
    match state.hub.browser.list_tabs().await {
        Ok(tabs) => Json(json!({ "ok": true, "tabs": tabs })),
        Err(e) => Json(json!({ "ok": false, "tabs": [], "error": e.to_string() })),
    }
}

async fn browser_detach_all(State(state): State<AppState>) -> Json<Value> {
    let sent = state.hub.browser.detach_all("manual detach").await;
    Json(json!({ "ok": true, "detachSent": sent }))
}

#[derive(Deserialize, Default)]
struct LaunchInput {
    url: Option<String>,
}

async fn browser_launch(
    State(state): State<AppState>,
    body: Option<Json<LaunchInput>>,
) -> impl IntoResponse {
    if !state.hub.browser.allow_insecure_cdp {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": "Unauthenticated :9222 CDP browser launch is disabled by default (M3 security rule). Use the MV3 extension or pass --dev-insecure-cdp for local dev."
            })),
        );
    }
    let port: u16 = state
        .cdp_endpoint
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9222);
    let url = body
        .as_ref()
        .and_then(|b| b.0.url.as_deref())
        .unwrap_or("https://example.com");
    match CdpBrowser::launch_local_debug_browser(port, url) {
        Ok(msg) => (StatusCode::OK, Json(json!({ "ok": true, "detail": msg }))),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct UrlInput {
    url: String,
}

async fn browser_open_tab(
    State(state): State<AppState>,
    Json(body): Json<UrlInput>,
) -> impl IntoResponse {
    state.hub.provenance.seed_operator_url(&body.url);
    match state.hub.browser.open_tab(&body.url).await {
        Ok(tab) => (StatusCode::OK, Json(json!({ "ok": true, "tab": tab }))),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn browser_navigate(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UrlInput>,
) -> impl IntoResponse {
    state.hub.provenance.seed_operator_url(&body.url);
    match state.hub.browser.navigate(&id, &body.url).await {
        Ok(res) => (StatusCode::OK, Json(json!({ "ok": true, "result": res }))),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn browser_takeover(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    // TK-1: Require explicit Bridge UI / extension side-panel user gesture header
    let gesture_ok = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);
    if !gesture_ok {
        return json_err(
            StatusCode::FORBIDDEN,
            "MISSING_USER_GESTURE: human takeover requires an explicit Bridge UI or side-panel click (X-Bridge-User-Gesture: trusted)",
        );
    }
    let lease = state.hub.leases.set_human_takeover(&id, true);
    let _ = state
        .hub
        .browser
        .extension
        .notify("set_takeover", json!({ "tabId": id, "active": true }))
        .await;
    state.emit("tab:takeover", serde_json::to_value(&lease).unwrap());
    (StatusCode::OK, Json(json!({ "ok": true, "lease": lease }))).into_response()
}

async fn browser_handback(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let gesture_ok = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);
    if !gesture_ok {
        return json_err(
            StatusCode::FORBIDDEN,
            "MISSING_USER_GESTURE: handing control back requires an explicit Bridge UI or side-panel click (X-Bridge-User-Gesture: trusted)",
        );
    }
    let lease = state.hub.leases.set_human_takeover(&id, false);
    let _ = state
        .hub
        .browser
        .extension
        .notify("set_takeover", json!({ "tabId": id, "active": false }))
        .await;
    state.emit("tab:handback", serde_json::to_value(&lease).unwrap());
    (StatusCode::OK, Json(json!({ "ok": true, "lease": lease }))).into_response()
}

/// G110: Reconciles active tab leases against live Chrome tabs whenever the extension is connected,
/// evicting any stale leases whose tabs have already been closed so they never linger as "Agent driving".
async fn reconcile_live_leases(
    hub: &UniversalMcpHub,
) -> (Vec<uab_core::TabLease>, Vec<uab_browser::BrowserTab>) {
    let ext_connected = hub.browser.extension.is_connected().await;
    let live_tabs = if ext_connected {
        hub.browser.list_tabs().await.ok()
    } else {
        None
    };
    if let Some(ref tabs) = live_tabs {
        let live_ids: std::collections::HashSet<&str> =
            tabs.iter().map(|t| t.id.as_str()).collect();
        for lease in hub.leases.list() {
            if !live_ids.contains(lease.tab_id.as_str()) {
                hub.leases.release(&lease.tab_id, None);
            }
        }
    }
    (hub.leases.list(), live_tabs.unwrap_or_default())
}

async fn list_leases(State(state): State<AppState>) -> Json<Value> {
    let (leases, _) = reconcile_live_leases(&state.hub).await;
    Json(json!({ "ok": true, "leases": leases }))
}

async fn seed_session_url(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UrlInput>,
) -> impl IntoResponse {
    let raw = body.url.trim();
    // G106: Strictly require a valid http:// or https:// URL (rejects javascript:, file:, invalid strings)
    let parsed = match uab_core::parse_safe_http_url(raw) {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "INVALID_START_URL: Start URL must be a valid http:// or https:// URL."
                })),
            );
        }
    };
    if let Err(reason) = state.hub.ide_guard.check_url(parsed.as_str()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": reason })),
        );
    }
    match state.hub.store.get_session_by_id(&id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": format!("Session \"{}\" not found.", id) })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
    }
    state
        .hub
        .provenance
        .seed_session_operator_url(&id, parsed.as_str());
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "sessionId": id, "url": parsed.as_str() })),
    )
}

async fn browser_snapshot(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    match state.hub.browser.snapshot_interactive(&id).await {
        Ok(snap) => {
            let safe_snap = uab_mcp::strip_internal_snapshot_fields(&snap);
            (StatusCode::OK, Json(json!({ "ok": true, "snapshot": safe_snap })))
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn browser_close_tab(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    match state.hub.browser.close_tab(&id).await {
        Ok(()) => {
            state.hub.leases.release(&id, None);
            (StatusCode::OK, Json(json!({ "ok": true })))
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn api_list_tools(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Json<Value> {
    let session = query
        .get("sessionId")
        .and_then(|sid| state.hub.store.get_session_by_id(sid).ok().flatten());
    let tools = state.hub.list_tools_for_session(session.as_ref()).await;
    Json(json!({ "ok": true, "tools": tools }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolCallInput {
    session_id: String,
    tool_name: String,
    #[serde(default)]
    arguments: Value,
}

async fn api_call_tool(
    State(state): State<AppState>,
    Json(body): Json<ToolCallInput>,
) -> impl IntoResponse {
    let session = match state
        .hub
        .policy
        .resolve_active_session(None, Some(&body.session_id))
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };
    let res = state
        .hub
        .execute_tool(&session, &body.tool_name, body.arguments)
        .await;
    (StatusCode::OK, Json(json!({ "ok": true, "result": res })))
}

/// G28: Sweeps ALL pending approvals older than 15 minutes across every category,
/// cleans up their pending grant records, notifies `TaskRunner`, and emits `approval:resolved`.
fn sweep_expired_approvals(state: &AppState) {
    if let Ok(expired) = state
        .hub
        .store
        .expire_stale_approvals(uab_mcp::hub::MCP_APPROVAL_TTL_SECS)
    {
        for apr in expired {
            let _ = state.hub.take_pending_shell_command(&apr.id);
            state.task_runner.on_approval_resolved(&apr.id, "expired");
            state.emit("approval:resolved", serde_json::to_value(&apr).unwrap());
        }
    }
}

fn is_approval_expired(apr: &uab_core::ApprovalRequest) -> bool {
    apr.status == "pending"
        && chrono::DateTime::parse_from_rfc3339(&apr.created_at)
            .map(|dt| {
                (chrono::Utc::now() - dt.with_timezone(&chrono::Utc)).num_seconds()
                    > uab_mcp::hub::MCP_APPROVAL_TTL_SECS
            })
            .unwrap_or(false)
}

async fn list_approvals(State(state): State<AppState>) -> Json<Value> {
    sweep_expired_approvals(&state);
    let approvals = state.hub.store.list_approvals(false, 60).unwrap_or_default();
    Json(json!({ "ok": true, "approvals": approvals }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveApprovalInput {
    status: String,
    response_note: Option<String>,
    /// G85: Human-only option on cross-origin copied-text cards to allow non-secret copied text
    /// from that single source site for the remainder of this session.
    #[serde(default)]
    allow_copied_from_origin: bool,
}

async fn resolve_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ResolveApprovalInput>,
) -> Response {
    let status = if body.status == "rejected" {
        "rejected"
    } else {
        "approved"
    };
    // R16: Block approving cards via desktop UI while OS desktop window automation was just active (5s cooldown)
    if status == "approved" && state.hub.policy.is_os_win_recently_active(None, 5) {
        let _ = state.hub.store.record_audit(
            "r16_approval_blocked",
            None,
            Some("resolve_approval"),
            false,
            "Blocked approval resolution while OS window automation was recently active (R16)",
        );
        return json_err(
            StatusCode::FORBIDDEN,
            "R16_OS_WIN_ACTIVE: Desktop approvals are paused for 5s after OS window automation. Wait briefly or approve from a cryptographically paired mobile device.",
        );
    }
    let trusted_gesture = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);

    // G91: Session-scoped `(source -> destination)` copied-text allowance REQUIRES an explicit
    // trusted human gesture header (`X-Bridge-User-Gesture: trusted`). Reject BEFORE mutating the card!
    if status == "approved" && body.allow_copied_from_origin && !trusted_gesture {
        let _ = state.hub.store.record_audit(
            "copy_allowance_gesture_required",
            None,
            Some("resolve_approval"),
            false,
            "Rejected allowCopiedFromOrigin without X-Bridge-User-Gesture: trusted (G91)",
        );
        return json_err(
            StatusCode::FORBIDDEN,
            "TRUSTED_GESTURE_REQUIRED: Allowing copied text for this session requires an explicit human click in the Bridge UI (X-Bridge-User-Gesture: trusted).",
        );
    }

    // G18c + G28 + H-4: Reject already-resolved/cancelled/expired cards AND enforce 15-minute expiry TTL
    // across ALL pending approval categories!
    match state.hub.store.get_approval(&id) {
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "Approval not found"),
        Ok(Some(existing_apr)) => {
            if existing_apr.status == "expired" {
                return json_err(
                    StatusCode::GONE,
                    "APPROVAL_EXPIRED: Approval card expired after 15 minutes. Trigger the action again to review fresh arguments.",
                );
            }
            if existing_apr.status != "pending" {
                return json_err(
                    StatusCode::CONFLICT,
                    &format!(
                        "APPROVAL_NOT_PENDING: Approval card is already {}.",
                        existing_apr.status
                    ),
                );
            }
            if status == "approved" && is_approval_expired(&existing_apr) {
                let _ = state.hub.store.resolve_approval(
                    &id,
                    "expired",
                    Some("Approval card expired after 15 minutes".into()),
                );
                let _ = state.hub.take_pending_shell_command(&id);
                let _ = state.hub.take_pending_mcp_call(&id);
                let _ = state.hub.take_pending_extra_grants(&id);
                let _ = state.hub.take_pending_consequential_grant(&id);
                let _ = state.hub.take_pending_takeover_handoff(&id);
                let _ = state.hub.take_pending_rugpull_pin(&id);
                let _ = state.hub.take_pending_copy_origin_pair(&id);
                state.task_runner.on_approval_resolved(&id, "expired");
                if let Ok(Some(exp_apr)) = state.hub.store.get_approval(&id) {
                    state.emit("approval:resolved", serde_json::to_value(&exp_apr).unwrap());
                }
                return json_err(
                    StatusCode::GONE,
                    "APPROVAL_EXPIRED: Approval card expired after 15 minutes. Trigger the action again to review fresh arguments.",
                );
            }
        }
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }

    match state
        .hub
        .store
        .resolve_approval(&id, status, body.response_note)
    {
        Ok(Some(apr)) => {
            // S1, G18, G19.3, G25 & G26: Apply ALL single-use grants bound to this approval card
            if status == "approved" {
                if let Some((ses_id, exact_cmd)) = state.hub.take_pending_shell_command(&id) {
                    state
                        .hub
                        .policy
                        .grant_shell_once_with_approval(&ses_id, &exact_cmd, &apr.id);
                }
                // G85 + G91: Human-only per-session allowance for non-secret copied text from
                // ONE specific source origin into ONE specific destination origin (trusted gesture already verified).
                if let Some((ses_id, src_origin, dest_origin)) =
                    state.hub.take_pending_copy_origin_pair(&id)
                    && body.allow_copied_from_origin
                    && trusted_gesture
                {
                    state.hub.provenance.allow_copy_origin_pair_for_session(
                        &ses_id,
                        &src_origin,
                        &dest_origin,
                    );
                    let _ = state.hub.store.record_audit(
                        "copy_origin_pair_allowed_session",
                        Some(&ses_id),
                        Some("resolve_approval"),
                        true,
                        &format!(
                            "Operator allowed non-secret copied text from {} to {} for this session (approval {})",
                            src_origin, dest_origin, apr.id
                        ),
                    );
                }
                if let Some(pending_mcp) = state.hub.take_pending_mcp_call(&id) {
                    state.hub.policy.grant_mcp_once_with_approval(
                        &pending_mcp.session_id,
                        &pending_mcp.connector_name,
                        &pending_mcp.tool_name,
                        &pending_mcp.schema_hash,
                        &pending_mcp.args_hash,
                        &apr.id,
                    );
                }
                for extra in state.hub.take_pending_extra_grants(&id) {
                    state.hub.policy.grant_mcp_once_with_approval(
                        &extra.session_id,
                        &extra.connector_name,
                        &extra.tool_name,
                        &extra.schema_hash,
                        &extra.args_hash,
                        &apr.id,
                    );
                }
                // G25: Grant single-use consequential hard-stop (payment/send/delete/calendar_save/price_change)
                if let Some(pending_cs) = state.hub.take_pending_consequential_grant(&id) {
                    if let Ok(cs) =
                        serde_json::from_str::<uab_core::CheckoutState>(&pending_cs.state_json)
                    {
                        state
                            .hub
                            .hard_stops
                            .grant_once(&pending_cs.session_id, &pending_cs.tab_id, cs);
                    }
                    if let (Some(tool), Some(ah)) =
                        (pending_cs.ask_tool_name, pending_cs.ask_args_hash)
                    {
                        state.hub.policy.grant_mcp_once_with_approval(
                            &pending_cs.session_id,
                            "__builtin__",
                            &tool,
                            "ask_mode",
                            &ah,
                            &apr.id,
                        );
                    }
                }
                // G25: Hand tab back to session when human approves a site takeover handoff card
                if let Some(handoff) = state.hub.take_pending_takeover_handoff(&id) {
                    let lease = state
                        .hub
                        .leases
                        .set_human_takeover(&handoff.tab_id, false);
                    let _ = state
                        .hub
                        .browser
                        .extension
                        .notify(
                            "set_takeover",
                            json!({ "tabId": handoff.tab_id, "active": false }),
                        )
                        .await;
                    state.emit("tab:handback", serde_json::to_value(&lease).unwrap());
                }
                if let Some(rp) = state.hub.take_pending_rugpull_pin(&id)
                    && let Ok(Some(cur_pin)) =
                        state.hub.store.get_tool_pin(&rp.connector_name, &rp.tool_name)
                {
                    if cur_pin.schema_hash != rp.expected_hash {
                        return json_err(
                            StatusCode::CONFLICT,
                            "PIN_HASH_MISMATCH: Tool schema changed again after approval card was created. Inspect the latest pin before approving.",
                        );
                    }
                    let _ = state.hub.store.upsert_tool_pin(
                        &rp.connector_name,
                        &rp.tool_name,
                        &rp.description,
                        &rp.expected_hash,
                        true,
                    );
                    if let Ok(Some(conn)) = state.hub.store.get_connector(&rp.connector_name) {
                        let _ = state
                            .hub
                            .discover_and_verify_connector(&conn, false, Some(&apr.session_id))
                            .await;
                    }
                }
            } else {
                let _ = state.hub.take_pending_shell_command(&id);
                let _ = state.hub.take_pending_mcp_call(&id);
                let _ = state.hub.take_pending_extra_grants(&id);
                let _ = state.hub.take_pending_consequential_grant(&id);
                let _ = state.hub.take_pending_takeover_handoff(&id);
                let _ = state.hub.take_pending_rugpull_pin(&id);
                let _ = state.hub.take_pending_copy_origin_pair(&id);
            }
            state.task_runner.on_approval_resolved(&id, status);
            state.emit("approval:resolved", serde_json::to_value(&apr).unwrap());
            (StatusCode::OK, Json(json!({ "ok": true, "approval": apr }))).into_response()
        }
        Ok(None) => json_err(
            StatusCode::CONFLICT,
            "APPROVAL_NOT_PENDING: Approval card is no longer pending.",
        ),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ---------- S3 Device Mesh & B1–B5 Cryptographic Mobile Approval Handlers ----------

async fn list_mesh_nodes(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "localNodeId": state.hub.mesh.local_node_id(),
        "nodes": state.hub.mesh.list_nodes(),
    }))
}

async fn mobile_list_devices(State(state): State<AppState>) -> Json<Value> {
    let devices: Vec<Value> = state
        .hub
        .mesh
        .list_mobile_devices()
        .into_iter()
        .map(|d| {
            let sas = uab_core::pairing_sas(&d.public_key_b64).unwrap_or_default();
            let mut v = serde_json::to_value(&d).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("sas".into(), json!(sas));
            }
            v
        })
        .collect();
    Json(json!({
        "ok": true,
        "devices": devices,
    }))
}

async fn mobile_revoke_device(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    let ok = state.hub.mesh.revoke_mobile_device(&id);
    if ok {
        let _ = state.hub.store.record_audit(
            "mobile_b1_revoked",
            None,
            None,
            true,
            &format!("Revoked paired mobile device {}", id),
        );
    }
    Json(json!({ "ok": ok }))
}

/// B4: Mobile PWA fetches pending approval cards using a P-256 / Ed25519 signed View header
/// (`X-Bridge-Mobile-Device`, `X-Bridge-Mobile-Ts`, `X-Bridge-Mobile-Sig`) — NEVER requires or grants admin!
async fn mobile_pending_cards(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let device_id = headers
        .get("x-bridge-mobile-device")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ts_unix: i64 = headers
        .get("x-bridge-mobile-ts")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let sig_b64 = headers
        .get("x-bridge-mobile-sig")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Err(reason) = state
        .hub
        .mesh
        .verify_mobile_view_request(device_id, ts_unix, sig_b64)
    {
        return json_err(StatusCode::FORBIDDEN, &reason);
    }

    let pending = state
        .hub
        .store
        .list_approvals(true, 30)
        .unwrap_or_default();
    // MB-1 + MB-3: Only mobile-eligible categories (NEVER shell_command, vault, authority, takeover, etc.),
    // and build every card strictly from Core's recorded ApprovalDigest (never caller input or "bridge-core"!).
    let cards: Vec<Value> = pending
        .into_iter()
        .filter(|apr| uab_core::mobile_eligible_category(&apr.category))
        .filter_map(|apr| {
            let digest = state.hub.mesh.approval_digest(&apr.id);
            if digest.is_none() && uab_core::category_requires_digest(&apr.category) {
                return None;
            }
            let d = digest.unwrap_or_default();
            let origin_host = if d.origin_host.is_empty() {
                "unknown site"
            } else {
                d.origin_host.as_str()
            };
            let amount = d.amount.clone().or_else(|| {
                uab_core::category_requires_digest(&apr.category)
                    .then(|| "Amount could not be read from the page. Check it yourself.".to_string())
            });
            let card = state.hub.mesh.get_or_issue_approval_card(
                &apr.id,
                &apr.category,
                &apr.title,
                origin_host,
                amount,
                d.recipient.clone(),
                &uab_core::sha256_hex(&apr.detail),
            );
            let card_hash = card.canonical_hash();
            Some(json!({
                "card": card,
                "cardHash": card_hash,
                "detail": apr.detail,
                "createdAt": apr.created_at,
            }))
        })
        .collect();

    (StatusCode::OK, Json(json!({ "ok": true, "cards": cards }))).into_response()
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StartB1PairInput {
    gateway_url: Option<String>,
}

async fn mobile_pair_b1_start(
    State(state): State<AppState>,
    body: Option<Json<StartB1PairInput>>,
) -> Response {
    let gw = match body
        .and_then(|b| b.0.gateway_url)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match uab_core::parse_safe_http_url(&raw) {
            Ok(parsed) if !uab_core::is_forbidden_metadata_host(&parsed) => {
                parsed.as_str().trim_end_matches('/').to_string()
            }
            Ok(_) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "INVALID_GATEWAY_URL: gatewayUrl cannot target metadata or unspecified hosts",
                );
            }
            Err(e) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    &format!("INVALID_GATEWAY_URL: {}", e),
                );
            }
        },
        None => format!("http://127.0.0.1:{}", state.port),
    };
    let (pair, uri) = state.hub.mesh.start_mobile_pairing(&gw);
    let _ = state.hub.store.record_audit(
        "mobile_b1_pair_started",
        None,
        None,
        true,
        &format!("Started 128-bit B1 mobile pairing for node {}", pair.node_id),
    );
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "pairing": pair, "pairUri": uri })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedeemB1PairInput {
    expected_code_id: String,
    submitted_code: String,
    device_name: String,
    algo: uab_core::DeviceKeyAlgo,
    public_key_b64: String,
}

async fn mobile_pair_b1_redeem(
    State(state): State<AppState>,
    Json(body): Json<RedeemB1PairInput>,
) -> Response {
    match state.hub.mesh.redeem_mobile_pairing(
        &body.expected_code_id,
        &body.submitted_code,
        &body.device_name,
        body.algo,
        &body.public_key_b64,
    ) {
        Ok(dev) => {
            let sas = uab_core::pairing_sas(&dev.public_key_b64).unwrap_or_default();
            let _ = state.hub.store.record_audit(
                "mobile_b1_redeemed",
                None,
                None,
                true,
                &format!("Mobile device \"{}\" ({}) redeemed B1 code (SAS {}, awaiting desktop confirmation)", dev.device_name, dev.device_id, sas),
            );
            state.emit("mobile:pair_pending_confirm", serde_json::to_value(&dev).unwrap());
            (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "device": dev, "sas": sas })),
            )
                .into_response()
        }
        Err(reason) => {
            let _ = state.hub.store.record_audit("mobile_b1_redeem_failed", None, None, false, &reason);
            json_err(StatusCode::UNAUTHORIZED, &reason)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmB1DeviceInput {
    device_id: String,
    /// G124: 6-digit Short Authentication String shown on both desktop and phone.
    #[serde(default, alias = "verificationCode", alias = "code")]
    sas: Option<String>,
}

async fn mobile_pair_b1_confirm(
    State(state): State<AppState>,
    Json(body): Json<ConfirmB1DeviceInput>,
) -> Response {
    let Some(sas) = body
        .sas
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "SAS_REQUIRED: 6-digit verification code (sas) is required to confirm mobile pairing",
        );
    };
    match state
        .hub
        .mesh
        .confirm_mobile_device_with_sas(&body.device_id, sas)
    {
        Ok(dev) => {
            let _ = state.hub.store.record_audit(
                "mobile_b1_confirmed",
                None,
                None,
                true,
                &format!("Desktop operator confirmed mobile device {}", dev.device_id),
            );
            (StatusCode::OK, Json(json!({ "ok": true, "device": dev }))).into_response()
        }
        Err(reason) => {
            let _ = state.hub.store.record_audit(
                "mobile_b1_confirm_denied",
                None,
                None,
                false,
                &format!("Device {}: {}", body.device_id, reason),
            );
            let status = if reason.starts_with("DEVICE_NOT_FOUND") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            };
            json_err(status, &reason)
        }
    }
}

async fn mobile_issue_card(
    State(state): State<AppState>,
    AxumPath(approval_id): AxumPath<String>,
) -> Response {
    let Ok(Some(apr)) = state.hub.store.get_approval(&approval_id) else {
        return json_err(StatusCode::NOT_FOUND, "Approval not found");
    };
    // MB-3: Desktop-only categories (shell_command, vault, mcp_rugpull, authority, takeover) NEVER issue mobile cards!
    if !uab_core::mobile_eligible_category(&apr.category) {
        return json_err(
            StatusCode::CONFLICT,
            &format!(
                "MOBILE_NOT_ELIGIBLE: approval category \"{}\" must be approved at the desktop",
                apr.category
            ),
        );
    }
    // MB-1: Build strictly from Core's observed ApprovalDigest — NEVER from HTTP request body!
    let digest = state.hub.mesh.approval_digest(&apr.id);
    if digest.is_none() && uab_core::category_requires_digest(&apr.category) {
        return json_err(
            StatusCode::CONFLICT,
            "MOBILE_DIGEST_MISSING: Core has no observed site/amount digest for this approval (desktop-only)",
        );
    }
    let d = digest.unwrap_or_default();
    let origin_host = if d.origin_host.is_empty() {
        "unknown site"
    } else {
        d.origin_host.as_str()
    };
    let amount = d.amount.clone().or_else(|| {
        uab_core::category_requires_digest(&apr.category)
            .then(|| "Amount could not be read from the page. Check it yourself.".to_string())
    });
    let card = state.hub.mesh.issue_approval_card(
        &apr.id,
        &apr.category,
        &apr.title,
        origin_host,
        amount,
        d.recipient.clone(),
        &uab_core::sha256_hex(&apr.detail),
    );
    let card_hash = card.canonical_hash();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "card": card,
            "cardHash": card_hash,
            "wakePushPayload": uab_core::build_empty_wake_push_payload()
        })),
    )
        .into_response()
}

async fn mobile_signed_approval(
    State(state): State<AppState>,
    Json(submission): Json<uab_core::SignedMobileApproval>,
) -> Response {
    // Defense-in-depth (MB-3 + G28): verify category eligibility and 15m TTL BEFORE signature verification;
    // keep nonce-replay (`403`) verified before non-pending conflict (`409`) so replayed signatures always return 403.
    if let Ok(Some(existing)) = state.hub.store.get_approval(&submission.approval_id) {
        if !uab_core::mobile_eligible_category(&existing.category) {
            return json_err(
                StatusCode::FORBIDDEN,
                "MOBILE_NOT_ELIGIBLE: this approval category is desktop-only",
            );
        }
        if existing.status == "expired" {
            return json_err(
                StatusCode::GONE,
                "APPROVAL_EXPIRED: Approval card expired after 15 minutes.",
            );
        }
        if existing.status == "pending" && is_approval_expired(&existing) {
            let _ = state.hub.store.resolve_approval(
                &existing.id,
                "expired",
                Some("Approval card expired after 15 minutes".into()),
            );
            let _ = state.hub.take_pending_consequential_grant(&existing.id);
            let _ = state.hub.take_pending_shell_command(&existing.id);
            let _ = state.hub.take_pending_mcp_call(&existing.id);
            let _ = state.hub.take_pending_extra_grants(&existing.id);
            state.task_runner.on_approval_resolved(&existing.id, "expired");
            return json_err(
                StatusCode::GONE,
                "APPROVAL_EXPIRED: Approval card expired after 15 minutes.",
            );
        }
    }
    match state.hub.mesh.verify_signed_approval(&submission) {
        Ok((card, decision)) => {
            let status = match decision {
                uab_core::Decision::Approved => "approved",
                uab_core::Decision::Rejected => "rejected",
            };
            let note = format!("Signed by mobile device {}", submission.device_id);
            match state.hub.store.resolve_approval(&card.approval_id, status, Some(note)) {
                Ok(Some(apr)) => {
                    // MB-3 + G18: Never grant os_shell_run, os_fs_write, or external MCP/LLM calls
                    // from mobile; clean up any stale entries defensively.
                    let _ = state.hub.take_pending_shell_command(&card.approval_id);
                    let _ = state.hub.take_pending_mcp_call(&card.approval_id);
                    let _ = state.hub.take_pending_extra_grants(&card.approval_id);
                    // G25: Grant the exact browser consequential action (payment/send/delete/calendar_save/price_change)
                    // signed by the paired mobile device, plus its paired browser_click Ask grant when in Ask mode!
                    if status == "approved" {
                        if let Some(pending_cs) =
                            state.hub.take_pending_consequential_grant(&card.approval_id)
                        {
                            if let Ok(cs) = serde_json::from_str::<uab_core::CheckoutState>(
                                &pending_cs.state_json,
                            ) {
                                state.hub.hard_stops.grant_once(
                                    &pending_cs.session_id,
                                    &pending_cs.tab_id,
                                    cs,
                                );
                            }
                            if let (Some(tool), Some(ah)) =
                                (pending_cs.ask_tool_name, pending_cs.ask_args_hash)
                                && matches!(tool.as_str(), "browser_click" | "browser_type")
                            {
                                state.hub.policy.grant_mcp_once_with_approval(
                                    &pending_cs.session_id,
                                    "__builtin__",
                                    &tool,
                                    "ask_mode",
                                    &ah,
                                    &apr.id,
                                );
                            }
                        }
                    } else {
                        let _ = state.hub.take_pending_consequential_grant(&card.approval_id);
                    }
                    state.task_runner.on_approval_resolved(&apr.id, status);
                    let _ = state.hub.store.record_audit(
                        "mobile_signed_approval_ok",
                        Some(&apr.session_id),
                        None,
                        true,
                        &format!("Verified B3 signed approval {} ({}) from {}", apr.id, status, submission.device_id),
                    );
                    state.emit("approval:resolved", serde_json::to_value(&apr).unwrap());
                    (StatusCode::OK, Json(json!({ "ok": true, "approval": apr }))).into_response()
                }
                Ok(None) => json_err(
                    StatusCode::CONFLICT,
                    "APPROVAL_NOT_PENDING: Approval card is no longer pending.",
                ),
                Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
            }
        }
        Err(reason) => {
            let _ = state.hub.store.record_audit(
                "mobile_signed_approval_denied",
                None,
                None,
                false,
                &reason,
            );
            json_err(StatusCode::FORBIDDEN, &reason)
        }
    }
}

fn extract_mobile_sig_headers(headers: &HeaderMap) -> (&str, i64, &str) {
    let device_id = headers
        .get("x-bridge-mobile-device")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ts_unix: i64 = headers
        .get("x-bridge-mobile-ts")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let sig_b64 = headers
        .get("x-bridge-mobile-sig")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    (device_id, ts_unix, sig_b64)
}

fn allow_loopback_push() -> bool {
    std::env::var("BRIDGE_ALLOW_LOOPBACK_PUSH")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// G12 / B4: Dispatches an RFC 8292 VAPID-signed **empty-body** (`Content-Length: 0`) Web Push
/// wake notification to every active, desktop-confirmed paired mobile subscription.
/// Zero approval content, origin, amount, or recipient is ever sent to Apple/Google/Mozilla relays.
/// Automatically prunes stale subscriptions returning HTTP 404 or 410 Gone.
async fn dispatch_empty_wake_pushes(hub: &UniversalMcpHub, allow_loopback: bool) -> usize {
    let subs = match hub.store.list_mobile_push_subscriptions() {
        Ok(list) if !list.is_empty() => list,
        _ => return 0,
    };
    let active_devices: std::collections::HashSet<String> = hub
        .mesh
        .list_mobile_devices()
        .into_iter()
        .filter(|d| d.desktop_confirmed && d.scopes.contains(&uab_core::MobileScope::View))
        .map(|d| d.device_id)
        .collect();
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(_) => return 0,
    };
    // G12: Apple APNs Web Push rejects `@localhost` / `http://localhost` VAPID `sub` claims
    // with 403 BadJwtToken; default to a valid HTTPS contact URI per RFC 8292!
    let subject = std::env::var("BRIDGE_VAPID_SUBJECT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| {
            let lower = s.to_ascii_lowercase();
            (lower.starts_with("https://") || lower.starts_with("mailto:"))
                && !lower.contains("@localhost")
                && !lower.starts_with("https://localhost")
        })
        .unwrap_or_else(|| "https://github.com/abrahamahn/bridge".to_string());
    let now = Utc::now().timestamp();
    let mut sent = 0usize;

    for sub in subs {
        if !active_devices.contains(&sub.device_id) {
            let _ = hub.store.delete_mobile_push_subscription(&sub.device_id);
            continue;
        }
        let Ok(valid_url) = uab_core::validate_push_endpoint(&sub.endpoint, allow_loopback) else {
            continue;
        };
        let Ok(auth_hdr) = hub
            .mesh
            .sign_vapid_authorization(valid_url.as_str(), &subject, now)
        else {
            continue;
        };
        match client
            .post(valid_url.as_str())
            .header("Authorization", auth_hdr)
            .header("TTL", "60")
            .header("Urgency", "high")
            .header(header::CONTENT_LENGTH, "0")
            .body(Vec::<u8>::new())
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if code == 404 || code == 410 {
                    let _ = hub.store.delete_mobile_push_subscription(&sub.device_id);
                    let _ = hub.store.record_audit(
                        "mobile_wake_push_pruned",
                        None,
                        None,
                        true,
                        &format!("Pruned expired push subscription for {} (HTTP {})", sub.device_id, code),
                    );
                } else if resp.status().is_success() {
                    sent += 1;
                    let _ = hub.store.record_audit(
                        "mobile_wake_push_sent",
                        None,
                        None,
                        true,
                        &format!("Sent empty wake push to {} (HTTP {})", sub.device_id, code),
                    );
                } else {
                    let _ = hub.store.record_audit(
                        "mobile_wake_push_failed",
                        None,
                        None,
                        false,
                        &format!("Wake push to {} returned HTTP {}", sub.device_id, code),
                    );
                }
            }
            Err(err) => {
                let _ = hub.store.record_audit(
                    "mobile_wake_push_failed",
                    None,
                    None,
                    false,
                    &format!("Wake push to {} failed: {}", sub.device_id, err),
                );
            }
        }
    }
    sent
}

fn spawn_mobile_wake_push_dispatcher(hub: UniversalMcpHub, events: broadcast::Sender<LiveEvent>) {
    let mut rx = events.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) if ev.event_type == "approval:created" => {
                    let category = ev
                        .payload
                        .get("category")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if uab_core::mobile_eligible_category(category) {
                        let hub_bg = hub.clone();
                        tokio::spawn(async move {
                            let _ = dispatch_empty_wake_pushes(&hub_bg, allow_loopback_push()).await;
                        });
                    }
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

async fn mobile_push_config(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (dev_id, ts, sig) = extract_mobile_sig_headers(&headers);
    if let Err(reason) = state.hub.mesh.verify_mobile_signed_request(
        dev_id,
        ts,
        sig,
        "GET",
        "/api/mobile/push-config",
        uab_core::MobileScope::View,
    ) {
        return json_err(StatusCode::FORBIDDEN, &reason);
    }
    let vapid_pub = std::env::var("BRIDGE_VAPID_PUBLIC_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| state.hub.mesh.vapid_public_key_b64url().ok());
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "mode": "empty_wake_push",
            "vapidPublicKey": vapid_pub,
            "wakePayloadTemplate": uab_core::build_empty_wake_push_payload(),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MobilePushSubscribeInput {
    endpoint: String,
    p256dh: Option<String>,
    auth: Option<String>,
}

async fn mobile_push_subscribe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<MobilePushSubscribeInput>,
) -> Response {
    let (dev_id, ts, sig) = extract_mobile_sig_headers(&headers);
    let dev = match state.hub.mesh.verify_mobile_signed_request(
        dev_id,
        ts,
        sig,
        "POST",
        "/api/mobile/push-subscribe",
        uab_core::MobileScope::View,
    ) {
        Ok(d) => d,
        Err(reason) => return json_err(StatusCode::FORBIDDEN, &reason),
    };
    let parsed = match uab_core::validate_push_endpoint(&body.endpoint, allow_loopback_push()) {
        Ok(u) => u,
        Err(err) => {
            return json_err(StatusCode::BAD_REQUEST, &err);
        }
    };
    match state.hub.store.upsert_mobile_push_subscription(
        &dev.device_id,
        parsed.as_str(),
        body.p256dh.as_deref(),
        body.auth.as_deref(),
    ) {
        Ok(sub) => {
            let _ = state.hub.store.record_audit(
                "mobile_push_subscribed",
                None,
                None,
                true,
                &format!("Device {} registered empty-wake Web Push endpoint", dev.device_id),
            );
            (StatusCode::OK, Json(json!({ "ok": true, "subscription": sub }))).into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn mobile_push_unsubscribe(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (dev_id, ts, sig) = extract_mobile_sig_headers(&headers);
    let dev = match state.hub.mesh.verify_mobile_signed_request(
        dev_id,
        ts,
        sig,
        "DELETE",
        "/api/mobile/push-subscribe",
        uab_core::MobileScope::View,
    ) {
        Ok(d) => d,
        Err(reason) => return json_err(StatusCode::FORBIDDEN, &reason),
    };
    let removed = state
        .hub
        .store
        .delete_mobile_push_subscription(&dev.device_id)
        .unwrap_or(false);
    (StatusCode::OK, Json(json!({ "ok": true, "removed": removed }))).into_response()
}

async fn mobile_list_leases(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (dev_id, ts, sig) = extract_mobile_sig_headers(&headers);
    if let Err(reason) = state.hub.mesh.verify_mobile_signed_request(
        dev_id,
        ts,
        sig,
        "GET",
        "/api/mobile/leases",
        uab_core::MobileScope::View,
    ) {
        return json_err(StatusCode::FORBIDDEN, &reason);
    }
    // G12 + G110: Reconcile stale leases for closed tabs and enrich live leases with site/title
    let (live_leases, live_tabs) = reconcile_live_leases(&state.hub).await;
    let tab_map: std::collections::HashMap<String, (String, String)> = live_tabs
        .into_iter()
        .map(|t| (t.id, (t.url, t.title)))
        .collect();
    let leases: Vec<Value> = live_leases
        .into_iter()
        .map(|mut l| {
            if let Some((u, t)) = tab_map.get(&l.tab_id) {
                if !u.trim().is_empty() {
                    l.url = Some(u.clone());
                }
                if !t.trim().is_empty() {
                    l.title = Some(t.clone());
                }
            }
            let site = l
                .url
                .as_deref()
                .and_then(|u| uab_core::parse_safe_http_url(u).ok())
                .and_then(|u| u.host_str().map(str::to_string))
                .or_else(|| l.url.clone());
            let mut v = serde_json::to_value(&l).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("site".into(), json!(site));
            }
            v
        })
        .collect();
    (StatusCode::OK, Json(json!({ "ok": true, "leases": leases }))).into_response()
}

async fn mobile_set_tab_takeover(
    state: AppState,
    headers: HeaderMap,
    tab_id: String,
    active: bool,
) -> Response {
    let gesture_ok = headers
        .get("x-bridge-user-gesture")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("trusted"))
        .unwrap_or(false);
    if !gesture_ok {
        return json_err(
            StatusCode::FORBIDDEN,
            "MISSING_USER_GESTURE: mobile tab takeover/handback requires an explicit trusted tap (X-Bridge-User-Gesture: trusted)",
        );
    }
    let path = format!(
        "/api/mobile/tabs/{}/{}",
        tab_id,
        if active { "takeover" } else { "handback" }
    );
    let (dev_id, ts, sig) = extract_mobile_sig_headers(&headers);
    let dev = match state.hub.mesh.verify_mobile_signed_request(
        dev_id,
        ts,
        sig,
        "POST",
        &path,
        uab_core::MobileScope::Takeover,
    ) {
        Ok(d) => d,
        Err(reason) => return json_err(StatusCode::FORBIDDEN, &reason),
    };
    // G12: Verify the target tab is genuinely open in the live browser when extension is connected
    // (evicting stale leases for closed tabs -> 404 TAB_NOT_FOUND); fall back to lease only when offline.
    let ext_connected = state.hub.browser.extension.is_connected().await;
    let live_tab = if ext_connected {
        match state.hub.browser.list_tabs().await {
            Ok(tabs) => {
                let found = tabs.into_iter().find(|t| t.id == tab_id);
                if found.is_none() {
                    state.hub.leases.release(&tab_id, None);
                    return json_err(
                        StatusCode::NOT_FOUND,
                        &format!("TAB_NOT_FOUND: Tab \"{}\" is closed or does not exist.", tab_id),
                    );
                }
                found
            }
            Err(_) => None,
        }
    } else {
        None
    };
    let has_lease = state.hub.leases.get(&tab_id).is_some();
    if !has_lease && live_tab.is_none() {
        return json_err(
            StatusCode::NOT_FOUND,
            &format!("TAB_NOT_FOUND: Tab \"{}\" does not exist or is not leased.", tab_id),
        );
    }
    let lease = state.hub.leases.set_human_takeover(&tab_id, active);
    if let Some(t) = live_tab {
        state
            .hub
            .leases
            .update_tab_meta(&tab_id, Some(&t.url), Some(&t.title));
    }
    let extension_notified = state
        .hub
        .browser
        .extension
        .notify("set_takeover", json!({ "tabId": tab_id, "active": active }))
        .await;
    let _ = state.hub.store.record_audit(
        if active {
            "mobile_tab_takeover"
        } else {
            "mobile_tab_handback"
        },
        None,
        Some(&tab_id),
        true,
        &format!(
            "Mobile device {} {} tab {} (extensionNotified={})",
            dev.device_id,
            if active { "took over" } else { "handed back" },
            tab_id,
            extension_notified
        ),
    );
    state.emit(
        if active { "tab:takeover" } else { "tab:handback" },
        serde_json::to_value(&lease).unwrap(),
    );
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "lease": lease, "extensionNotified": extension_notified })),
    )
        .into_response()
}

async fn mobile_tab_takeover(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    mobile_set_tab_takeover(state, headers, id, true).await
}

async fn mobile_tab_handback(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    mobile_set_tab_takeover(state, headers, id, false).await
}

/// Builds the unified security & health doctor report shared by `uab-daemon doctor` and `GET /api/doctor`.
fn build_doctor_report(
    data_dir: &Path,
    store: &Store,
    port: u16,
    dev_insecure_cdp: bool,
    dev_eval_js: bool,
    vault_key_backend: &str,
    llm_critic_model: Option<String>,
) -> Value {
    let token_path = data_dir.join("admin.token");
    let vault_key_path = data_dir.join("vault.key");
    let sessions = store.list_sessions().unwrap_or_default();
    let connectors = store.list_connectors().unwrap_or_default();
    let mobile_devices = store.list_mobile_devices().unwrap_or_default();
    let wildcard_fs_sessions: Vec<String> = sessions
        .iter()
        .filter(|s| s.allowed_paths.iter().any(|p| p.trim() == "*"))
        .map(|s| s.name.clone())
        .collect();

    #[cfg(unix)]
    let token_mode_ok = std::fs::metadata(&token_path)
        .map(|m| {
            use std::os::unix::fs::PermissionsExt;
            (m.permissions().mode() & 0o077) == 0
        })
        .unwrap_or(false);
    #[cfg(not(unix))]
    let token_mode_ok = token_path.exists();

    json!({
        "ok": !dev_insecure_cdp && !dev_eval_js && wildcard_fs_sessions.is_empty(),
        "service": "bridge-core",
        "port": port,
        "dataDir": data_dir.display().to_string(),
        "checks": {
            "adminTokenExists": token_path.exists(),
            "adminTokenPermissions0600": token_mode_ok,
            "vaultKeyExists": vault_key_path.exists() || vault_key_backend != "file_0600",
            "vaultKeyBackend": vault_key_backend,
            "llmCriticConfigured": llm_critic_model.is_some(),
            "llmCriticModel": llm_critic_model,
            "cdp9222DisabledByDefault": !dev_insecure_cdp,
            "evalJsDisabledByDefault": !dev_eval_js,
            "s1ShellClassXAlwaysOn": true,
            "s2FsHardDenylistAlwaysOn": true,
            "e4SingleCoreNavGate": true,
            "rp1EncryptedReplays": true,
            "wildcardFsSessions": wildcard_fs_sessions,
            "sessionCount": sessions.len(),
            "connectorCount": connectors.len(),
            "pairedMobileDevices": mobile_devices.len()
        }
    })
}

async fn doctor_api_handler(State(state): State<AppState>) -> Json<Value> {
    Json(build_doctor_report(
        &state.data_dir,
        &state.hub.store,
        state.port,
        state.hub.browser.allow_insecure_cdp,
        state.hub.allow_dev_eval_js,
        state.hub.vault.key_backend_name(),
        state.hub.llm_critic_label(),
    ))
}

/// CLI security & health check (`uab-daemon doctor`)
fn run_doctor(
    data_dir: &Path,
    store: &Store,
    port: u16,
    dev_insecure_cdp: bool,
    dev_eval_js: bool,
) -> Result<()> {
    let vault_backend = uab_core::BlindVault::open(data_dir)
        .map(|v| v.key_backend_name())
        .unwrap_or("unknown");
    let critic_label = uab_core::ByoLlmClient::from_critic_env()
        .map(|c| format!("{}:{}", c.config.provider.as_str(), c.config.model));
    let report = build_doctor_report(
        data_dir,
        store,
        port,
        dev_insecure_cdp,
        dev_eval_js,
        vault_backend,
        critic_label,
    );
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn list_audit(State(state): State<AppState>) -> Json<Value> {
    let events = state.hub.store.list_audit(80).unwrap_or_default();
    Json(json!({ "ok": true, "events": events }))
}

async fn list_tasks(State(state): State<AppState>) -> Json<Value> {
    let tasks = state.hub.store.list_tasks(50).unwrap_or_default();
    Json(json!({ "ok": true, "tasks": tasks }))
}

async fn create_task_api(
    State(state): State<AppState>,
    Json(mut input): Json<uab_core::CreateTaskInput>,
) -> Response {
    // G11: Reject non-local remote nodes explicitly until iroh remote execution transport is enabled
    let requested_node = input
        .node_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local");
    let local_id = state.hub.mesh.local_node_id();
    if !requested_node.eq_ignore_ascii_case("local")
        && !requested_node.eq_ignore_ascii_case(local_id)
    {
        return json_err(
            StatusCode::BAD_REQUEST,
            &format!(
                "REMOTE_NODE_UNSUPPORTED: Remote node execution (\"{}\") over iroh is not enabled yet; use node \"local\".",
                requested_node
            ),
        );
    }
    input.node_name = Some("local".to_string());
    // G24: Require an existing active session — NEVER allow orphan tasks that would fabricate wide fallback sessions!
    match state.hub.store.get_session_by_id(&input.session_id) {
        Ok(Some(ses)) if ses.status == uab_core::SessionStatus::Active => {}
        Ok(Some(ses)) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "SESSION_INACTIVE: Session \"{}\" is {:?}; activate it before launching a task.",
                    ses.name, ses.status
                ),
            );
        }
        Ok(None) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "SESSION_NOT_FOUND: Session \"{}\" does not exist. Create or select a session first.",
                    input.session_id
                ),
            );
        }
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
    // G106 + G105: Validate and seed optional Start URL BEFORE creating or starting the task!
    let validated_start_url = if let Some(raw_url) = input.start_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = match uab_core::parse_safe_http_url(raw_url) {
            Ok(u) => u,
            Err(_) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "INVALID_START_URL: Start URL must be a valid http:// or https:// URL.",
                );
            }
        };
        if let Err(reason) = state.hub.ide_guard.check_url(parsed.as_str()) {
            return json_err(StatusCode::FORBIDDEN, &reason);
        }
        Some(parsed.to_string())
    } else {
        None
    };
    if let Some(ref url) = validated_start_url {
        state
            .hub
            .provenance
            .seed_session_operator_url(&input.session_id, url);
    }
    match state.hub.store.create_task(input) {
        Ok(task) => {
            state.emit("task:created", serde_json::to_value(&task).unwrap());
            // G1: Wake the real background TaskRunner to claim & execute the queued task!
            state.task_runner.wake(&task.id);
            (StatusCode::CREATED, Json(json!({ "ok": true, "task": task }))).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

async fn list_task_steps_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Json<Value> {
    let steps = state.hub.store.list_task_steps(&id).unwrap_or_default();
    Json(json!({ "ok": true, "taskId": id, "steps": steps }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SteerTaskBody {
    status: Option<String>,
    note: Option<String>,
}

async fn steer_task_api(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<SteerTaskBody>,
) -> Json<Value> {
    match state
        .hub
        .store
        .record_operator_steer(&id, body.status.as_deref(), body.note.as_deref())
    {
        Ok(Some(task)) => {
            if task.status == "running" && task.autonomous {
                state.task_runner.wake(&task.id);
            } else if matches!(
                task.status.as_str(),
                "paused" | "completed" | "failed" | "cancelled"
            ) {
                // H-4: Revoke unused live grants for this session when pausing/stopping a task!
                state.hub.hard_stops.revoke_for_session(&task.session_id);
                state.hub.policy.revoke_grants_for_session(&task.session_id);
            }
            state.emit("task:updated", serde_json::to_value(&task).unwrap());
            Json(json!({ "ok": true, "task": task }))
        }
        Ok(None) => Json(json!({ "ok": false, "error": "Task not found" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn list_replay_frames_api(
    State(state): State<AppState>,
    AxumPath(task_id): AxumPath<String>,
) -> Json<Value> {
    let mut frames = state.hub.store.list_replay_frames(&task_id).unwrap_or_default();
    // RP1: Decrypt ChaCha20-Poly1305 encrypted replay summaries ONLY for authenticated operator UI
    for f in &mut frames {
        f.dom_summary_redacted =
            state
                .hub
                .vault
                .decrypt_replay(&f.task_id, f.step_index.into(), &f.dom_summary_redacted);
    }
    Json(json!({ "ok": true, "taskId": task_id, "frames": frames }))
}

/// Authenticated Rust reverse proxy to the local `:4789` Antigravity <-> Aside relay (S1 §7).
fn is_loopback_relay_url(raw: &str) -> bool {
    let Ok(parsed) = uab_core::parse_safe_http_url(raw) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "[::1]"
    )
}

fn resolve_relay_admin_token(explicit_dir: Option<&Path>) -> Option<String> {
    let read_tok = |dir: &Path| -> Option<String> {
        let raw = std::fs::read_to_string(dir.join("admin.token")).ok()?;
        let tok = raw.trim().to_string();
        if tok.is_empty() { None } else { Some(tok) }
    };
    if let Some(dir) = explicit_dir {
        return read_tok(dir);
    }
    if let Ok(env_tok) = std::env::var("BRIDGE_RELAY_ADMIN_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    // Match `src/config.ts` resolution order: ~/.bridge -> ~/.darii -> ~/.agaside-bridge
    // Continue searching if an earlier directory exists without an admin.token file.
    for rel in [".bridge", ".darii", ".agaside-bridge"] {
        let dir = home.join(rel);
        if let Some(tok) = read_tok(&dir) {
            return Some(tok);
        }
    }
    None
}

fn find_relay_cli_script() -> Option<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        let direct = cwd.join("dist").join("cli.js");
        if direct.is_file() {
            return Some(direct);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            let candidate = anc.join("dist").join("cli.js");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

async fn maybe_spawn_supervised_relay(state: &AppState) -> Option<tokio::process::Child> {
    let upstream = state.relay_upstream.as_deref()?;
    if !is_loopback_relay_url(upstream) {
        return None;
    }
    let health_url = format!("{}/api/health", upstream);
    if let Ok(r) = state.http_client.get(&health_url).send().await
        && r.status().is_success()
    {
        return None;
    }
    let cli_js = find_relay_cli_script()?;
    let parsed = uab_core::parse_safe_http_url(upstream).ok()?;
    let relay_port = parsed.port_or_known_default().unwrap_or(4789);
    let mut cmd = tokio::process::Command::new("node");
    cmd.arg(&cli_js)
        .arg("serve")
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(relay_port.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(ref dir) = state.relay_data_dir {
        cmd.env("BRIDGE_DATA_DIR", dir);
    }
    let mut child = cmd.spawn().ok()?;
    for _ in 0..32 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        if let Ok(Some(_)) = child.try_wait() {
            return None;
        }
        if let Ok(r) = state.http_client.get(&health_url).send().await
            && r.status().is_success()
        {
            eprintln!("  Supervised Relay  : {} (managed child)", upstream);
            return Some(child);
        }
    }
    Some(child)
}

/// Bridges live Relay WebSocket events into Core's authenticated `/ws` event stream
/// so Core's unified Relay tab updates in real time without exposing Relay's token to browsers.
fn spawn_relay_ws_bridge(state: AppState) -> Option<tokio::task::JoinHandle<()>> {
    let upstream = state.relay_upstream.clone()?;
    if !is_loopback_relay_url(&upstream) {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut backoff_secs = 2u64;
        loop {
            let connected = run_relay_ws_bridge_once(&state, &upstream).await;
            if connected {
                backoff_secs = 2;
            } else {
                backoff_secs = (backoff_secs * 2).min(10);
            }
            tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
        }
    }))
}

async fn run_relay_ws_bridge_once(state: &AppState, upstream: &str) -> bool {
    let ticket_url = format!("{}/api/ws-ticket", upstream);
    let mut req = state.http_client.post(&ticket_url).body("{}");
    req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
    if let Some(tok) = resolve_relay_admin_token(state.relay_data_dir.as_deref()) {
        req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tok));
    }
    let Ok(resp) = req.send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(json_body) = resp.json::<Value>().await else {
        return false;
    };
    let Some(ticket) = json_body.get("ticket").and_then(|v| v.as_str()) else {
        return false;
    };
    let ws_base = if let Some(rest) = upstream.strip_prefix("https://") {
        format!("wss://{}", rest)
    } else if let Some(rest) = upstream.strip_prefix("http://") {
        format!("ws://{}", rest)
    } else {
        return false;
    };
    let ws_url = format!("{}/ws?ticket={}", ws_base, ticket);
    let Ok((ws_stream, _)) = tokio_tungstenite::connect_async(&ws_url).await else {
        return false;
    };
    let (_write, mut read) = ws_stream.split();
    while let Some(msg_res) = read.next().await {
        match msg_res {
            Ok(tokio_tungstenite::tungstenite::Message::Text(txt)) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(&txt)
                    && let Some(ev_type) = parsed.get("type").and_then(|v| v.as_str())
                {
                    let payload = parsed.get("payload").cloned().unwrap_or(Value::Null);
                    state.emit(&format!("relay:{}", ev_type), payload);
                }
            }
            Ok(tokio_tungstenite::tungstenite::Message::Close(_)) | Err(_) => break,
            _ => {}
        }
    }
    true
}

async fn relay_proxy_handler(
    State(state): State<AppState>,
    AxumPath(subpath): AxumPath<String>,
    req: Request<Body>,
) -> Response {
    let Some(ref upstream) = state.relay_upstream else {
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Relay proxy not configured. Start with --relay-upstream http://127.0.0.1:4789",
        );
    };
    // Security: strictly loopback upstream only — never forward Relay admin tokens off-box!
    if !is_loopback_relay_url(upstream) {
        return json_err(
            StatusCode::FORBIDDEN,
            "RELAY_UPSTREAM_FORBIDDEN: relay proxy only permits direct loopback upstreams.",
        );
    }
    let clean_sub = subpath.trim_start_matches('/');
    let valid_api_sub = (clean_sub == "api" || clean_sub.starts_with("api/"))
        && !clean_sub.contains('\\')
        && !clean_sub.chars().any(|c| c.is_control())
        && !clean_sub.split('/').any(|seg| seg == ".." || seg == ".");
    if !valid_api_sub {
        return json_err(
            StatusCode::FORBIDDEN,
            "RELAY_PATH_FORBIDDEN: only /relay/api/* endpoints may be proxied.",
        );
    }
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{}", q))
        .unwrap_or_default();
    let target = format!("{}/{}{}", upstream, clean_sub, query);
    let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let body_bytes = axum::body::to_bytes(req.into_body(), 1_048_576)
        .await
        .unwrap_or_default();

    let mut builder = state.http_client.request(method, &target);
    if let Some(tok) = resolve_relay_admin_token(state.relay_data_dir.as_deref()) {
        builder = builder.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tok));
    }
    if !body_bytes.is_empty() {
        builder = builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes);
    }
    match builder.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut out = (status, bytes).into_response();
            if let Ok(hv) = HeaderValue::from_str(&ct) {
                out.headers_mut().insert(header::CONTENT_TYPE, hv);
            }
            out.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            out
        }
        Err(e) => json_err(StatusCode::BAD_GATEWAY, &format!("Relay upstream unreachable: {}", e)),
    }
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    for (i, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(val) = arg.strip_prefix(&format!("{}=", flag)) {
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_test_server() -> (String, u16, String, Store, AgentSession, uab_core::DeviceMesh) {
        let store = Store::open_in_memory().unwrap();
        let session = store
            .create_session(CreateSessionInput {
                name: "test-agent".into(),
                permission_mode: Some(PermissionMode::Guard),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let admin_token = "adm_test_lockdown_token_987654321".to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mesh = hub.mesh.clone();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let state = AppState {
            hub,
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                uab_core::IdeOriginGuard::new(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir().join("uab-daemon-unit-test"),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            format!("http://127.0.0.1:{}", port),
            port,
            admin_token,
            store,
            session,
            mesh,
        )
    }

    #[tokio::test]
    async fn s1_r5_r4_lockdown_blocks_unauth_cors_csrf_rebinding_and_masks_tokens() {
        let (base, port, admin_token, store, session, mesh) = spawn_test_server().await;
        let client = reqwest::Client::new();

        // 1. Unauthenticated /api/*, /mcp, /ws, /ws/extension MUST return 401
        assert_eq!(client.get(format!("{}/api/status", base)).send().await.unwrap().status(), 401);
        assert_eq!(client.get(format!("{}/api/sessions", base)).send().await.unwrap().status(), 401);
        assert_eq!(client.get(format!("{}/api/tools/list", base)).send().await.unwrap().status(), 401);
        assert_eq!(
            client
                .post(format!("{}/mcp", base))
                .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // 2. Cross-origin web page (Origin: https://evil.example) MUST get 403 and ZERO ACAO header
        let evil = client
            .get(format!("{}/api/sessions", base))
            .header("Origin", "https://evil.example")
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap();
        assert_eq!(evil.status(), 403);
        assert!(evil.headers().get("access-control-allow-origin").is_none());

        // 3. Unknown third-party chrome extension origin (R4) MUST get 403
        let bad_ext = client
            .get(format!("{}/api/status", base))
            .header("Origin", "chrome-extension://evilthirdpartyextensionid123456")
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ext.status(), 403);
        assert!(bad_ext.headers().get("access-control-allow-origin").is_none());

        // Allowlisted extension ID with valid admin token succeeds
        let good_ext = client
            .get(format!("{}/api/status", base))
            .header("Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop")
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap();
        assert_eq!(good_ext.status(), 200);

        // 4. Cross-site blind form POST (Sec-Fetch-Site: cross-site) MUST get 403
        let csrf = client
            .post(format!("{}/api/sessions", base))
            .header("Sec-Fetch-Site", "cross-site")
            .body(r#"{"name":"pwned"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(csrf.status(), 403);

        // 5. DNS rebinding foreign Host header MUST get 403
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let raw_req = format!(
            "GET /api/status HTTP/1.1\r\nHost: rebind.evil.test:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            port, admin_token
        );
        tcp.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        tcp.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(resp_str.starts_with("HTTP/1.1 403"), "got: {}", resp_str);

        // 6. GET /api/sessions masks raw session token; reveal-token returns full token
        let list_res: Value = client
            .get(format!("{}/api/sessions", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!list_res.to_string().contains(&session.token));

        let reveal_res: Value = client
            .post(format!("{}/api/sessions/{}/reveal-token", base, session.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reveal_res["token"].as_str(), Some(session.token.as_str()));

        // 7. Authenticated /mcp with valid session token succeeds
        let mcp_ok = client
            .post(format!("{}/mcp", base))
            .header("X-UAB-Session-Token", &session.token)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_ok.status(), 200);

        // 8. M1 & M2 checks: GET / never leaks admin_token, ?token= query rejected, cookie login + single-use WS ticket work
        let index_html = client
            .get(format!("{}/", base))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!index_html.contains(&admin_token));
        assert!(!index_html.contains("uab-admin-token"));

        // M2: ?token= query parameter MUST return 401
        assert_eq!(
            client
                .get(format!("{}/api/status?token={}", base, admin_token))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );

        // M1: POST /api/auth/login returns HttpOnly SameSite=Strict cookie
        let login_resp = client
            .post(format!("{}/api/auth/login", base))
            .json(&json!({ "adminToken": admin_token }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), 200);
        let cookie_hdr = login_resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(cookie_hdr.contains("SameSite=Strict"));
        let cookie_pair = cookie_hdr.split(';').next().unwrap();
        assert_eq!(
            client
                .get(format!("{}/api/status", base))
                .header("Cookie", cookie_pair)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        // M2: POST /api/ws-ticket returns single-use 30s ticket
        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(ticket_res["ticket"].as_str().unwrap().starts_with("wst_"));

        // 9. Verify every blocked attack is recorded in the SQLite audit log
        let audit = store.list_audit(50).unwrap();
        assert!(audit.iter().any(|e| e.event_type == "host_blocked" && !e.allowed));
        assert!(audit.iter().any(|e| e.event_type == "origin_blocked" && !e.allowed));
        assert!(audit.iter().any(|e| e.event_type == "csrf_blocked" && !e.allowed));
        assert!(audit.iter().any(|e| e.event_type == "auth_denied" && !e.allowed));
        assert!(audit.iter().any(|e| e.event_type == "mcp_auth_denied" && !e.allowed));

        // 10. S2: POST /api/sessions MUST reject wildcard "*" in allowedPaths
        let bad_fs = client
            .post(format!("{}/api/sessions", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "name": "bad-wildcard", "allowedPaths": ["*"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_fs.status(), 400);
        assert!(bad_fs.text().await.unwrap().contains("FS_WILDCARD_FORBIDDEN"));

        // 11. S3 GET /api/nodes + B1–B5 cryptographic mobile pairing & signed approval over HTTP
        let nodes_res: Value = client
            .get(format!("{}/api/nodes", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(nodes_res["ok"], true);
        assert!(!nodes_res["nodes"].as_array().unwrap().is_empty());

        let pair_start: Value = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = pair_start["pairing"]["code"].as_str().unwrap().to_string();

        // Generate real ECDSA P-256 phone keypair via ring
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());

        // Phone redeems B1 code (public endpoint; code itself is 128-bit secret)
        let redeem_res: Value = client
            .post(format!("{}/api/mobile/pair/b1/redeem", base))
            .json(&json!({
                "expectedCodeId": code,
                "submittedCode": code,
                "deviceName": "iPhone PWA",
                "algo": "ecdsa_p256",
                "publicKeyB64": pub_b64
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = redeem_res["device"]["deviceId"].as_str().unwrap().to_string();
        let dev_sas = redeem_res["sas"].as_str().unwrap().to_string();
        assert_eq!(redeem_res["device"]["desktopConfirmed"], false);

        // G124: Wrong SAS MUST be rejected with 403 and leave device unconfirmed!
        let bad_sas = if dev_sas == "000000" { "111111" } else { "000000" };
        let bad_confirm = client
            .post(format!("{}/api/mobile/pair/b1/confirm", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "deviceId": dev_id, "sas": bad_sas }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_confirm.status(), 403);

        // Desktop confirms paired device with matching 6-digit SAS
        let confirm_resp = client
            .post(format!("{}/api/mobile/pair/b1/confirm", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "deviceId": dev_id, "sas": dev_sas }))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_resp.status(), 200);

        // Create Core-observed payment approval + desktop-only shell approval to test MB-1, MB-3, MB-4, MB-6!
        let apr = store
            .create_approval(&session.id, "payment", "Confirm $12.00", "test")
            .unwrap();
        mesh.record_approval_digest(
            &apr.id,
            uab_core::ApprovalDigest {
                origin_host: "shop.example".into(),
                amount: Some("$12.00".into()),
                recipient: Some("Acme".into()),
            },
        );
        let shell_apr = store
            .create_approval(&session.id, "shell_command", "Approve shell", "echo hi")
            .unwrap();
        let view_ts = Utc::now().timestamp();
        let view_msg =
            uab_core::view_signing_message(&dev_id, view_ts, "GET", "/api/mobile/pending-cards");
        let view_sig = kp.sign(&rng, view_msg.as_bytes()).unwrap();
        let view_sig_b64 = base64::engine::general_purpose::STANDARD.encode(view_sig.as_ref());
        let pending_res: Value = client
            .get(format!("{}/api/mobile/pending-cards", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", view_ts.to_string())
            .header("X-Bridge-Mobile-Sig", &view_sig_b64)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pending_res["ok"], true);
        // MB-3: ONLY the payment approval appears; shell_command is excluded (desktop-only)!
        assert_eq!(pending_res["cards"].as_array().unwrap().len(), 1);
        assert_eq!(pending_res["cards"][0]["card"]["originHost"], "shop.example");
        assert_eq!(pending_res["cards"][0]["card"]["amount"], "$12.00");
        // MB-6: Replaying the exact same view signature MUST fail (403)
        assert_eq!(
            client
                .get(format!("{}/api/mobile/pending-cards", base))
                .header("X-Bridge-Mobile-Device", &dev_id)
                .header("X-Bridge-Mobile-Ts", view_ts.to_string())
                .header("X-Bridge-Mobile-Sig", &view_sig_b64)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // Forged/unsigned pending-cards request MUST return 403
        assert_eq!(
            client
                .get(format!("{}/api/mobile/pending-cards", base))
                .header("X-Bridge-Mobile-Device", &dev_id)
                .header("X-Bridge-Mobile-Ts", view_ts.to_string())
                .header("X-Bridge-Mobile-Sig", "AAAA")
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        // MB-3: mobile_issue_card refuses desktop-only shell_command with 409
        assert_eq!(
            client
                .post(format!("{}/api/mobile/cards/{}", base, shell_apr.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            409
        );
        // MB-1: Issue canonical mobile card — caller body fields (`evil.example`) MUST be ignored in favor of Core's digest!
        let card_res: Value = client
            .post(format!("{}/api/mobile/cards/{}", base, apr.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "originHost": "evil.example", "amount": "$0.01" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(card_res["card"]["originHost"], "shop.example");
        assert_eq!(card_res["card"]["amount"], "$12.00");
        assert_eq!(card_res["wakePushPayload"], json!({ "wake": true }));
        let nonce = card_res["card"]["nonce"].as_str().unwrap().to_string();
        let card_hash = card_res["cardHash"].as_str().unwrap().to_string();
        let ts = Utc::now().timestamp();
        let msg = format!("{}|{}|approved|{}|{}", apr.id, nonce, card_hash, ts);
        let sig = kp.sign(&rng, msg.as_bytes()).unwrap();
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());

        let signed_ok = client
            .post(format!("{}/api/mobile/signed-approval", base))
            .json(&json!({
                "deviceId": dev_id,
                "approvalId": apr.id,
                "nonce": nonce,
                "decision": "approved",
                "cardHash": card_hash,
                "tsUnix": ts,
                "signatureB64": sig_b64
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(signed_ok.status(), 200);

        // Replay of the exact same signed approval MUST be rejected (403)!
        let replay = client
            .post(format!("{}/api/mobile/signed-approval", base))
            .json(&json!({
                "deviceId": dev_id,
                "approvalId": apr.id,
                "nonce": nonce,
                "decision": "approved",
                "cardHash": card_hash,
                "tsUnix": ts,
                "signatureB64": sig_b64
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 403);

        // 12. R16: X-Bridge-User-Gesture header alone MUST NOT grant approval access without auth/CSRF/Origin!
        let apr2 = store
            .create_approval(&session.id, "shell_command", "Approve shell", "echo hi")
            .unwrap();
        let unauth_gesture = client
            .post(format!("{}/api/approvals/{}/resolve", base, apr2.id))
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({ "status": "approved" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_gesture.status(), 401);

        let evil_origin_gesture = client
            .post(format!("{}/api/approvals/{}/resolve", base, apr2.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .header("Origin", "https://evil.example")
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({ "status": "approved" }))
            .send()
            .await
            .unwrap();
        assert_eq!(evil_origin_gesture.status(), 403);

        // 13. E4: Extension single-decision Core gate_check over /ws/extension (using single-use WS ticket)
        let ext_ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ext_ticket = ext_ticket_res["ticket"].as_str().unwrap();
        let ws_url = format!("ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}", port, ext_ticket);
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

        // Unseeded/unleased tab defaults to DENY (E3 + E4)
        ws_stream
            .send(tokio_tungstenite::tungstenite::Message::Text(
                json!({
                    "type": "gate_check",
                    "id": "e4_1",
                    "tabId": "55",
                    "pageUrl": "https://example.com/",
                    "targetUrl": "https://evil.example/exfil?d=1",
                    "isForm": false,
                    "isPopup": false,
                    "isOpenerNav": false
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let reply1_txt = ws_stream.next().await.unwrap().unwrap().into_text().unwrap();
        let reply1: Value = serde_json::from_str(&reply1_txt).unwrap();
        assert_eq!(reply1["type"], "gate_result");
        assert_eq!(reply1["id"], "e4_1");
        assert_eq!(reply1["allowed"], false);

        // TK-1: Human takeover without X-Bridge-User-Gesture: trusted MUST be rejected (403)
        let bad_takeover = client
            .post(format!("{}/api/browser/tabs/55/takeover", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_takeover.status(), 403);

        // Human takeover on tab 55 with trusted gesture header allows navigation immediately
        let ok_takeover = client
            .post(format!("{}/api/browser/tabs/55/takeover", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_takeover.status(), 200);
        // Consume the `set_takeover` notification sent by Core, then send gate_check
        let _takeover_ev = ws_stream.next().await.unwrap().unwrap();
        ws_stream
            .send(tokio_tungstenite::tungstenite::Message::Text(
                json!({
                    "type": "gate_check",
                    "id": "e4_2",
                    "tabId": "55",
                    "pageUrl": "https://example.com/",
                    "targetUrl": "https://docs.rs/",
                    "isForm": false,
                    "isPopup": false,
                    "isOpenerNav": false
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let reply2_txt = ws_stream.next().await.unwrap().unwrap().into_text().unwrap();
        let reply2: Value = serde_json::from_str(&reply2_txt).unwrap();
        assert_eq!(reply2["type"], "gate_result");
        assert_eq!(reply2["id"], "e4_2");
        assert_eq!(reply2["allowed"], true);
    }

    #[tokio::test]
    async fn g18d_g19_4_pin_approve_requires_hash_slug_upsert_wipes_pins_and_expiry() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let admin_token = "test_g18d_admin_token_1234567890".to_string();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: PathBuf::from("."),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: Some("http://127.0.0.1:4789".into()),
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::new();

        // 1. G19.4: Create connector `"My Mail"` (slugified to `my-mail`), seed a pin, then edit `"My Mail"` URL -> pin MUST be wiped!
        let c1: Value = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": "My Mail",
                "transport": "http",
                "url": "http://127.0.0.1:19991/mcp",
                "enabled": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(c1["ok"], true);
        assert_eq!(c1["connector"]["name"], "my-mail");
        let pin = store
            .upsert_tool_pin("my-mail", "send_mail", "Send mail", "hash_abc_123", false)
            .unwrap();

        // 2. G18d: Approve pin WITHOUT expectedHash -> 400 BAD_REQUEST!
        let missing_hash = client
            .post(format!("{}/api/connectors/my-mail/pins/send_mail/approve", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "readOnly": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_hash.status(), 400);

        // Wrong expectedHash -> 409 CONFLICT!
        let wrong_hash = client
            .post(format!("{}/api/connectors/my-mail/pins/send_mail/approve", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "expectedHash": "wrong_hash", "readOnly": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_hash.status(), 409);

        // Exact expectedHash -> 200 OK & sets readOnly = true!
        let ok_approve = client
            .post(format!("{}/api/connectors/my-mail/pins/send_mail/approve", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "expectedHash": pin.schema_hash, "readOnly": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_approve.status(), 200);
        let ok_json: Value = ok_approve.json().await.unwrap();
        assert_eq!(ok_json["pin"]["approved"], true);
        assert_eq!(ok_json["pin"]["readOnly"], true);

        // GET /api/connectors exposes `pins` for UI Capabilities view
        let listed: Value = client
            .get(format!("{}/api/connectors", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed["connectors"][0]["pins"][0]["toolName"], "send_mail");

        // G129: Re-adding `"My Mail"` WITHOUT overwrite MUST return 409 CONFLICT and keep pins intact!
        let dup_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": "My Mail",
                "transport": "http",
                "url": "http://127.0.0.1:19992/mcp",
                "enabled": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_conn.status(), 409);
        assert!(!store.list_tool_pins(Some("my-mail")).unwrap().is_empty());

        // Now edit `"My Mail"` (mixed case + space!) with overwrite: true -> G19.4 slug lookup MUST wipe old pins!
        let c2 = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": "My Mail",
                "transport": "http",
                "url": "http://127.0.0.1:19992/mcp",
                "enabled": false,
                "overwrite": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(c2.status(), 201);
        assert!(
            store.list_tool_pins(Some("my-mail")).unwrap().is_empty(),
            "G19.4 regression: editing 'My Mail' by display name failed to wipe 'my-mail' pins!"
        );

        // G11: POST /api/tasks MUST reject non-local remote nodes with 400 REMOTE_NODE_UNSUPPORTED
        let remote_task = client
            .post(format!("{}/api/tasks", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "sessionId": "ui-operator",
                "goal": "Remote work",
                "nodeName": "remote-macbook"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(remote_task.status(), 400);
        let remote_body: Value = remote_task.json().await.unwrap();
        assert!(remote_body["error"]
            .as_str()
            .unwrap_or("")
            .contains("REMOTE_NODE_UNSUPPORTED"));
    }

    #[tokio::test]
    async fn g12_mobile_sw_push_subscribe_and_signed_takeover_handback() {
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "test_g12_admin_token_1234567890".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::new();

        // 1. Service Worker file served at `/mobile-sw.js` with push + notificationclick handlers
        let sw_resp = client.get(format!("{}/mobile-sw.js", base)).send().await.unwrap();
        assert_eq!(sw_resp.status(), 200);
        let sw_txt = sw_resp.text().await.unwrap();
        assert!(sw_txt.contains("addEventListener('push'"));
        assert!(sw_txt.contains("addEventListener('notificationclick'"));

        // 2. Pair and confirm a P-256 mobile device
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(key_pair.public_key().as_ref());

        let start: Value = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = start["pairing"]["code"].as_str().unwrap().to_string();
        let redeemed: Value = client
            .post(format!("{}/api/mobile/pair/b1/redeem", base))
            .json(&json!({
                "expectedCodeId": code,
                "submittedCode": code,
                "deviceName": "G12 Phone",
                "algo": "ecdsa_p256",
                "publicKeyB64": pub_b64
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_id = redeemed["device"]["deviceId"].as_str().unwrap().to_string();
        let dev_sas = redeemed["sas"].as_str().unwrap().to_string();
        client
            .post(format!("{}/api/mobile/pair/b1/confirm", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "deviceId": dev_id, "sas": dev_sas }))
            .send()
            .await
            .unwrap();

        let sign_req = |ts: i64, method: &str, path: &str| -> String {
            let msg = uab_core::view_signing_message(&dev_id, ts, method, path);
            let sig = key_pair.sign(&rng, msg.as_bytes()).unwrap();
            base64::engine::general_purpose::STANDARD.encode(sig.as_ref())
        };

        // 3. Push config returns auto-generated persistent 65-byte P-256 VAPID key
        let ts0 = Utc::now().timestamp();
        let sig0 = sign_req(ts0, "GET", "/api/mobile/push-config");
        let cfg_resp: Value = client
            .get(format!("{}/api/mobile/push-config", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts0.to_string())
            .header("X-Bridge-Mobile-Sig", &sig0)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg_resp["ok"], true);
        let vapid_pub_b64url = cfg_resp["vapidPublicKey"].as_str().unwrap().to_string();
        let vapid_pub_raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&vapid_pub_b64url)
            .unwrap();
        assert_eq!(vapid_pub_raw.len(), 65);
        assert_eq!(vapid_pub_raw[0], 0x04);

        // 4. Push subscribe: SSRF / non-allowlisted endpoints rejected (400), replay rejected (403),
        //    real Web Push host accepted (200)
        let ts1 = ts0 + 1;
        let sig1 = sign_req(ts1, "POST", "/api/mobile/push-subscribe");
        let bad_ep = client
            .post(format!("{}/api/mobile/push-subscribe", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts1.to_string())
            .header("X-Bridge-Mobile-Sig", &sig1)
            .json(&json!({ "endpoint": "http://169.254.169.254/latest/meta-data" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ep.status(), 400);

        // Replaying sig1 MUST fail with 403!
        let replay_ep = client
            .post(format!("{}/api/mobile/push-subscribe", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts1.to_string())
            .header("X-Bridge-Mobile-Sig", &sig1)
            .json(&json!({ "endpoint": "https://fcm.googleapis.com/fcm/send/sub1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay_ep.status(), 403);

        // Arbitrary non-allowlisted HTTPS host MUST also fail (anti-SSRF)!
        let ts1b = ts1 + 1;
        let sig1b = sign_req(ts1b, "POST", "/api/mobile/push-subscribe");
        let ssrf_https = client
            .post(format!("{}/api/mobile/push-subscribe", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts1b.to_string())
            .header("X-Bridge-Mobile-Sig", &sig1b)
            .json(&json!({ "endpoint": "https://evil.example/exfil" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf_https.status(), 400);

        let ts2 = ts1b + 1;
        let sig2 = sign_req(ts2, "POST", "/api/mobile/push-subscribe");
        let ok_sub = client
            .post(format!("{}/api/mobile/push-subscribe", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts2.to_string())
            .header("X-Bridge-Mobile-Sig", &sig2)
            .json(&json!({
                "endpoint": "https://fcm.googleapis.com/fcm/send/demo-sub-abc",
                "p256dh": "pub_demo",
                "auth": "auth_demo"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_sub.status(), 200);
        assert_eq!(hub.store.list_mobile_push_subscriptions().unwrap().len(), 1);

        // 5. Real RFC 8292 VAPID empty-wake HTTP POST dispatch against a live local mock push server
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String, String, Vec<u8>)>::new()));
        let return_gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cap_clone = captured.clone();
        let gone_clone = return_gone.clone();
        let mock_push_app = Router::new().route(
            "/push/sub1",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let cap = cap_clone.clone();
                let gone = gone_clone.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let ttl = headers
                        .get("ttl")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let urgency = headers
                        .get("urgency")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    cap.lock().unwrap().push((auth, ttl, urgency, body.to_vec()));
                    if gone.load(std::sync::atomic::Ordering::SeqCst) {
                        StatusCode::GONE
                    } else {
                        StatusCode::CREATED
                    }
                }
            }),
        );
        let push_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let push_addr = push_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(push_listener, mock_push_app).await;
        });
        hub.store
            .upsert_mobile_push_subscription(
                &dev_id,
                &format!("http://127.0.0.1:{}/push/sub1", push_addr.port()),
                Some("pub_demo"),
                Some("auth_demo"),
            )
            .unwrap();
        let delivered = dispatch_empty_wake_pushes(&hub, true).await;
        assert_eq!(delivered, 1);
        {
            let got = captured.lock().unwrap();
            assert_eq!(got.len(), 1);
            let (ref auth_hdr, ref ttl, ref urgency, ref body_bytes) = got[0];
            assert!(body_bytes.is_empty(), "B4: wake push body MUST be empty (zero sensitive data)");
            assert_eq!(ttl, "60");
            assert_eq!(urgency, "high");
            assert!(auth_hdr.starts_with("vapid t="));
            // Cryptographically verify the RFC 8292 ES256 JWT signature with the VAPID public key!
            let rest = auth_hdr.strip_prefix("vapid t=").unwrap();
            let (jwt, k_part) = rest.split_once(", k=").unwrap();
            assert_eq!(k_part, vapid_pub_b64url);
            let parts: Vec<&str> = jwt.split('.').collect();
            assert_eq!(parts.len(), 3);
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[2])
                .unwrap();
            let verifier = ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                &vapid_pub_raw,
            );
            verifier.verify(signing_input.as_bytes(), &sig_bytes).unwrap();
        }
        // 410 Gone MUST auto-prune the stale subscription from SQLite!
        return_gone.store(true, std::sync::atomic::Ordering::SeqCst);
        let delivered_gone = dispatch_empty_wake_pushes(&hub, true).await;
        assert_eq!(delivered_gone, 0);
        assert!(hub.store.list_mobile_push_subscriptions().unwrap().is_empty());

        // 6. Signed mobile leases + Take Over / Hand Back (enforcing trusted gesture + single-use signature!)
        hub.leases
            .check_and_acquire("tab-99", "ses_demo", "demo-agent", true)
            .unwrap();
        let ts3 = ts2 + 1;
        let sig3 = sign_req(ts3, "GET", "/api/mobile/leases");
        let leases_resp: Value = client
            .get(format!("{}/api/mobile/leases", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts3.to_string())
            .header("X-Bridge-Mobile-Sig", &sig3)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(leases_resp["ok"], true);
        assert_eq!(leases_resp["leases"][0]["tabId"], "tab-99");
        assert_eq!(leases_resp["leases"][0]["humanTakeover"], false);

        // Takeover without X-Bridge-User-Gesture: trusted -> 403
        let ts4 = ts3 + 1;
        let sig4 = sign_req(ts4, "POST", "/api/mobile/tabs/tab-99/takeover");
        let no_gesture = client
            .post(format!("{}/api/mobile/tabs/tab-99/takeover", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts4.to_string())
            .header("X-Bridge-Mobile-Sig", &sig4)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_gesture.status(), 403);

        // Takeover WITH trusted gesture -> 200 & humanTakeover = true
        let ok_take = client
            .post(format!("{}/api/mobile/tabs/tab-99/takeover", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts4.to_string())
            .header("X-Bridge-Mobile-Sig", &sig4)
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_take.status(), 200);
        assert!(hub.leases.get("tab-99").map(|l| l.human_takeover).unwrap_or(false));

        // Replaying sig4 MUST fail with 403!
        let replay_take = client
            .post(format!("{}/api/mobile/tabs/tab-99/takeover", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts4.to_string())
            .header("X-Bridge-Mobile-Sig", &sig4)
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(replay_take.status(), 403);

        // Hand back WITH trusted gesture -> 200 & humanTakeover = false
        let ts5 = ts4 + 1;
        let sig5 = sign_req(ts5, "POST", "/api/mobile/tabs/tab-99/handback");
        let ok_back = client
            .post(format!("{}/api/mobile/tabs/tab-99/handback", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts5.to_string())
            .header("X-Bridge-Mobile-Sig", &sig5)
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_back.status(), 200);
        assert!(!hub.leases.get("tab-99").map(|l| l.human_takeover).unwrap_or(false));

        // G12: Nonexistent tab takeover MUST fail with 404 TAB_NOT_FOUND (never return ok!)
        let ts_missing = ts5 + 1;
        let sig_missing = sign_req(ts_missing, "POST", "/api/mobile/tabs/nonexistent-999/takeover");
        let missing_take = client
            .post(format!("{}/api/mobile/tabs/nonexistent-999/takeover", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts_missing.to_string())
            .header("X-Bridge-Mobile-Sig", &sig_missing)
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_take.status(), 404);

        // Enriched lease metadata (G12: site & title present in GET /api/mobile/leases)
        hub.leases
            .update_tab_meta("tab-99", Some("https://shop.example/cart"), Some("Checkout Cart"));
        let ts_meta = ts_missing + 1;
        let sig_meta = sign_req(ts_meta, "GET", "/api/mobile/leases");
        let leases_meta: Value = client
            .get(format!("{}/api/mobile/leases", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts_meta.to_string())
            .header("X-Bridge-Mobile-Sig", &sig_meta)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(leases_meta["leases"][0]["site"], "shop.example");
        assert_eq!(leases_meta["leases"][0]["title"], "Checkout Cart");

        // Revoking the mobile device MUST also delete its push subscription
        hub.store
            .upsert_mobile_push_subscription(&dev_id, "https://fcm.googleapis.com/fcm/send/sub2", None, None)
            .unwrap();
        assert!(hub.mesh.revoke_mobile_device(&dev_id));
        assert!(hub.store.list_mobile_push_subscriptions().unwrap().is_empty());
    }

    #[tokio::test]
    async fn g25_g26_g27_g28_g29_real_http_approval_grants_single_card_cas_expiry_and_task_steer() {
        use base64::Engine as _;
        use futures_util::{SinkExt, StreamExt};
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "test_g25_admin_token_1234567890".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner: task_runner.clone(),
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::new();

        // Connect a real mock extension WebSocket so browser_click / browser_navigate actually execute!
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let navs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let clicks_bg = clicks.clone();
        let navs_bg = navs.clone();
        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap().to_string();
        let ws_url = format!("ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}", addr.port(), ticket);
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        ws_tx
            .send(WsMsg::Text(
                json!({ "type": "hello", "version": "0.1.0", "attachedTabs": ["42"] })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws_rx.next().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                    && msg["type"] == "rpc"
                {
                    let id = msg["id"].as_str().unwrap_or("");
                    let method = msg["method"].as_str().unwrap_or("");
                    let res = match method {
                        "browser_snapshot" => json!({
                            "url": "https://shop.example/checkout",
                            "title": "Checkout",
                            "textPreview": "Order review Ship to: Abe, Seoul Total: $49.00 Pay now",
                            "elements": [
                                { "ref": "e1", "label": "Pay now" },
                                { "ref": "e2", "label": "Send email" },
                                { "ref": "e3", "label": "Delete account" }
                            ]
                        }),
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        "browser_navigate" => {
                            navs_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "navigated": true, "title": "Loaded Page" })
                        }
                        "browser_tabs" => json!({
                            "tabs": [{ "id": "42", "url": "https://shop.example/checkout", "title": "Checkout" }]
                        }),
                        _ => json!({ "ok": true }),
                    };
                    let _ = ws_tx
                        .send(WsMsg::Text(json!({ "id": id, "result": res }).to_string().into()))
                        .await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let ses = store
            .create_session(CreateSessionInput {
                name: "qa-g25".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        hub.provenance.seed_session_url(&ses.id, "https://example.com/page");
        hub.provenance
            .seed_session_operator_url(&ses.id, "https://docs.example/");

        let mcp_call = |token: &str, name: &str, args: Value| {
            let client = client.clone();
            let base = base.clone();
            let token = token.to_string();
            let name = name.to_string();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("Authorization", format!("Bearer {}", token))
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };

        // --- 1. G25 + G26: Pay now in Ask mode creates ONE `payment` card; approving via REAL
        //        POST /api/approvals/:id/resolve lets retry succeed ONCE, then 3rd call blocks! ---
        let pay_args = json!({
            "tabId": "42",
            "target": "e1",
            "actionLabel": "Pay now",
            "pageUrl": "https://shop.example/checkout"
        });
        let p1 = mcp_call(&ses.token, "browser_click", pay_args.clone()).await;
        assert_eq!(p1["result"]["isError"], true);
        let pay_apr_id = p1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(store.get_approval(&pay_apr_id).unwrap().unwrap().category, "payment");

        let r1 = client
            .post(format!("{}/api/approvals/{}/resolve", base, pay_apr_id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);

        let p2 = mcp_call(&ses.token, "browser_click", pay_args.clone()).await;
        assert_eq!(p2["result"]["isError"], false, "G25/G26 FAIL: Pay now failed after desktop approval: {}", p2);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Replay MUST fail again!
        let p3 = mcp_call(&ses.token, "browser_click", pay_args.clone()).await;
        assert_eq!(p3["result"]["isError"], true);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);
        let pay_apr_mobile = p3["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();

        // --- 2. G25 (Mobile): Real P-256 signed mobile approval -> retry succeeds ONCE! ---
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        let st_res: Value = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send().await.unwrap().json().await.unwrap();
        let pcode = st_res["pairing"]["code"].as_str().unwrap().to_string();
        let red_res: Value = client
            .post(format!("{}/api/mobile/pair/b1/redeem", base))
            .json(&json!({
                "expectedCodeId": pcode, "submittedCode": pcode,
                "deviceName": "G25 Phone", "algo": "ecdsa_p256", "publicKeyB64": pub_b64
            }))
            .send().await.unwrap().json().await.unwrap();
        let dev_id = red_res["device"]["deviceId"].as_str().unwrap().to_string();
        let dev_sas = red_res["sas"].as_str().unwrap().to_string();
        client
            .post(format!("{}/api/mobile/pair/b1/confirm", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "deviceId": dev_id, "sas": dev_sas }))
            .send().await.unwrap();
        let card_res: Value = client
            .post(format!("{}/api/mobile/cards/{}", base, pay_apr_mobile))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send().await.unwrap().json().await.unwrap();
        let card_hash = card_res["cardHash"].as_str().unwrap().to_string();
        let nonce = card_res["card"]["nonce"].as_str().unwrap().to_string();
        let now_ts = Utc::now().timestamp();
        let sign_payload = format!("{}|{}|approved|{}|{}", pay_apr_mobile, nonce, card_hash, now_ts);
        let sig_b64 = base64::engine::general_purpose::STANDARD
            .encode(kp.sign(&rng, sign_payload.as_bytes()).unwrap().as_ref());
        let mob_ok = client
            .post(format!("{}/api/mobile/signed-approval", base))
            .json(&json!({
                "approvalId": pay_apr_mobile,
                "deviceId": dev_id,
                "decision": "approved",
                "cardHash": card_hash,
                "nonce": nonce,
                "tsUnix": now_ts,
                "signatureB64": sig_b64
            }))
            .send().await.unwrap();
        assert_eq!(mob_ok.status(), 200);

        let p4 = mcp_call(&ses.token, "browser_click", pay_args.clone()).await;
        assert_eq!(p4["result"]["isError"], false, "G25 mobile approval failed to grant click: {}", p4);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 3. G25 (Send != Delete): Approving `Send email` MUST NOT cover `Delete account`! ---
        let send_args = json!({
            "tabId": "42",
            "target": "e2",
            "actionLabel": "Send email",
            "pageUrl": "https://mail.example/compose"
        });
        let s1 = mcp_call(&ses.token, "browser_click", send_args).await;
        assert_eq!(s1["result"]["isError"], true);
        let send_apr = s1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let sr = client
            .post(format!("{}/api/approvals/{}/resolve", base, send_apr))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send().await.unwrap();
        assert_eq!(sr.status(), 200);

        let del_args = json!({
            "tabId": "42",
            "target": "e3",
            "actionLabel": "Delete account",
            "pageUrl": "https://mail.example/compose"
        });
        let d1 = mcp_call(&ses.token, "browser_click", del_args).await;
        assert_eq!(d1["result"]["isError"], true, "G25 VIOLATION: Send approval covered Delete!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 4. G25 + G26: Modified URL query & Ask-mode query URL each take ONE approval! ---
        let mod_q_args = json!({ "tabId": "42", "url": "https://example.com/page?q=hello" });
        let q1 = mcp_call(&ses.token, "browser_navigate", mod_q_args.clone()).await;
        assert_eq!(q1["result"]["isError"], true);
        let q_apr = q1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, q_apr))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            200
        );
        let q2 = mcp_call(&ses.token, "browser_navigate", mod_q_args.clone()).await;
        assert_eq!(q2["result"]["isError"], false, "G25/G26 FAIL on modified query URL: {}", q2);
        assert_eq!(navs.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Seeded-origin URL with query in Ask mode -> ONE approval (NOT 3: ask, critic, ask!)
        let seeded_q_args = json!({ "tabId": "42", "url": "https://docs.example/page?q=hello" });
        let sq1 = mcp_call(&ses.token, "browser_navigate", seeded_q_args.clone()).await;
        assert_eq!(sq1["result"]["isError"], true);
        let sq_apr = sq1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, sq_apr))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            200
        );
        let sq2 = mcp_call(&ses.token, "browser_navigate", seeded_q_args).await;
        assert_eq!(sq2["result"]["isError"], false, "G26 FAIL: seeded query URL needed >1 approval: {}", sq2);
        assert_eq!(navs.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 5. G25 (Site takeover handoff): approving hands tab back (`humanTakeover=false`) ---
        let tk1 = mcp_call(
            &ses.token,
            "browser_navigate",
            json!({ "tabId": "42", "url": "https://accounts.google.com/signin" }),
        )
        .await;
        assert_eq!(tk1["result"]["isError"], true);
        assert!(hub.leases.get("42").map(|l| l.human_takeover).unwrap_or(false));
        let tk_apr = tk1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, tk_apr))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            200
        );
        assert!(!hub.leases.get("42").map(|l| l.human_takeover).unwrap_or(true));

        // --- 6. G29: MCP `task_steer` blocked on foreign session AND on autonomous tasks ---
        let other_ses = store
            .create_session(CreateSessionInput {
                name: "other-agent".into(),
                permission_mode: Some(PermissionMode::Auto),
                ..Default::default()
            })
            .unwrap();
        let auto_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: ses.id.clone(),
                goal: "Autonomous goal".into(),
                autonomy_mode: Some("ask".into()),
                autonomous: Some(true),
                ..Default::default()
            })
            .unwrap();
        let foreign_steer = mcp_call(
            &other_ses.token,
            "task_steer",
            json!({ "taskId": auto_task.id, "note": "Injected note", "status": "completed" }),
        )
        .await;
        assert_eq!(foreign_steer["result"]["isError"], true);
        assert!(foreign_steer["result"]["content"][0]["text"].as_str().unwrap().contains("SCOPE_DENIED"));

        let own_auto_steer = mcp_call(
            &ses.token,
            "task_steer",
            json!({ "taskId": auto_task.id, "note": "Self-injected operator note" }),
        )
        .await;
        assert_eq!(own_auto_steer["result"]["isError"], true);
        assert_eq!(store.get_task(&auto_task.id).unwrap().unwrap().operator_note_seq, 0);

        // External tracked task (`autonomous: false`): own session MAY call `task_steer` (stores agent text only)
        let ext_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: ses.id.clone(),
                goal: "External tracked goal".into(),
                autonomous: Some(false),
                ..Default::default()
            })
            .unwrap();
        let ext_steer = mcp_call(
            &ses.token,
            "task_steer",
            json!({ "taskId": ext_task.id, "note": "Agent progress note", "status": "paused" }),
        )
        .await;
        assert_eq!(ext_steer["result"]["isError"], false);
        let ext_after = store.get_task(&ext_task.id).unwrap().unwrap();
        assert_eq!(ext_after.steer_note.as_deref(), Some("Agent progress note"));
        assert_eq!(ext_after.operator_note, None);
        assert_eq!(ext_after.operator_note_seq, 0);

        // G1: Resuming external (`autonomous: false`) task via UI steer MUST NOT wake TaskRunner!
        let ext_resume: Value = client
            .post(format!("{}/api/tasks/{}/steer", base, ext_task.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "running" }))
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(ext_resume["ok"], true);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert_eq!(store.get_task(&ext_task.id).unwrap().unwrap().status, "running");

        // --- 7. G27: Approving an old card MUST NOT restart a paused/stopped task (atomic CAS!) ---
        let old_apr = store.create_approval(&ses.id, "ask_mode", "Old card", "Old").unwrap();
        store.steer_task(&auto_task.id, Some("waiting_human"), None).unwrap();
        store
            .save_task_pending_action(&auto_task.id, &old_apr.id, "browser_click", &json!({}))
            .unwrap();
        // Operator pauses the task via UI steer -> clears task_pending_actions
        client
            .post(format!("{}/api/tasks/{}/steer", base, auto_task.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "paused" }))
            .send().await.unwrap();
        assert!(store.get_task_pending_action_by_task(&auto_task.id).unwrap().is_none());
        // Now approve the stale card -> task MUST remain `paused`!
        client
            .post(format!("{}/api/approvals/{}/resolve", base, old_apr.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send().await.unwrap();
        assert_eq!(
            store.get_task(&auto_task.id).unwrap().unwrap().status,
            "paused",
            "G27 VIOLATION: approving stale card restarted paused task!"
        );

        // --- 8. G28: Universal 15m expiry applies to `ask_mode` (not only mcp_tool/llm_egress!) ---
        let stale_ask = store
            .create_approval(&ses.id, "ask_mode", "Stale ask card", "Old")
            .unwrap();
        // Backdate created_at via Store::expire_stale_approvals check or test via direct TTL=0?
        // Simulate 20m old card using expire_stale_approvals(0) -> marks expired!
        let _ = stale_ask;
        // Direct backdate test via helper: verify `expire_stale_approvals` expires ask_mode, approve, site_policy, shell_command!
        for cat in ["ask_mode", "approve", "site_policy", "shell_command"] {
            let a = store.create_approval(&ses.id, cat, "Test", "Test").unwrap();
            assert_eq!(a.status, "pending");
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let swept = store.expire_stale_approvals(1).unwrap();
        assert!(
            swept.len() >= 4,
            "G28 VIOLATION: expected ask_mode/approve/site_policy/shell_command to expire, swept={}",
            swept.len()
        );
        assert!(swept.iter().all(|a| a.status == "expired"));

        // --- 9. G1: Deleting a session stops its active (including external) tasks! ---
        client
            .delete(format!("{}/api/sessions/{}", base, ses.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send().await.unwrap();
        assert_eq!(
            store.get_task(&ext_task.id).unwrap().unwrap().status,
            "failed",
            "G1 VIOLATION: deleting session left external task stuck as running!"
        );
    }

    #[tokio::test]
    async fn h3_h4_h5_g25_g27_g28_g12_toctou_expiry_parallel_cas_and_closed_tab() {
        use base64::Engine as _;
        use futures_util::{SinkExt, StreamExt};
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let tmp_dir = std::env::temp_dir().join(format!("bridge-h345-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let db_path = tmp_dir.join("uab.db");
        let work_dir = tmp_dir.join("work");
        std::fs::create_dir_all(&work_dir).unwrap();

        let store = Store::open(&db_path).unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "test_h345_admin_token_1234567890".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner: task_runner.clone(),
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: tmp_dir.clone(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::new();

        // Mutable mock page state controlled by test stages (H-3 element renumbering & G25 wrong claim!)
        let mock_snapshot = std::sync::Arc::new(std::sync::Mutex::new(json!({
            "url": "https://mail.example/compose",
            "title": "Mail",
            "textPreview": "To: boss@example.com Send email",
            "elements": [
                { "ref": "e0", "label": "Send email" },
                { "ref": "e1", "label": "Delete account" }
            ]
        })));
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_expected_label = std::sync::Arc::new(std::sync::Mutex::new(Option::<String>::None));
        let force_click_mismatch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

        let snap_bg = mock_snapshot.clone();
        let clicks_bg = clicks.clone();
        let expected_bg = last_expected_label.clone();
        let mismatch_bg = force_click_mismatch.clone();

        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send().await.unwrap().json().await.unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap().to_string();
        let ws_url = format!("ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}", addr.port(), ticket);
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        ws_tx
            .send(WsMsg::Text(
                json!({ "type": "hello", "version": "0.1.0", "attachedTabs": ["42"] }).to_string().into(),
            ))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws_rx.next().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                    && msg["type"] == "rpc"
                {
                    let id = msg["id"].as_str().unwrap_or("");
                    let method = msg["method"].as_str().unwrap_or("");
                    let params = &msg["params"];
                    let res = match method {
                        "browser_snapshot" => snap_bg.lock().unwrap().clone(),
                        "browser_click" => {
                            *expected_bg.lock().unwrap() = params
                                .get("expectedLabel")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            if mismatch_bg.load(std::sync::atomic::Ordering::SeqCst) {
                                json!({
                                    "clicked": false,
                                    "blocked": true,
                                    "code": "CLICK_LABEL_MISMATCH",
                                    "error": "CLICK_LABEL_MISMATCH: target e0 changed before click"
                                })
                            } else {
                                clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                json!({ "clicked": true })
                            }
                        }
                        "browser_tabs" => json!({
                            "tabs": [{ "id": "42", "url": "https://mail.example/compose", "title": "Mail" }]
                        }),
                        _ => json!({ "ok": true }),
                    };
                    let _ = ws_tx
                        .send(WsMsg::Text(json!({ "id": id, "result": res }).to_string().into()))
                        .await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let ses = store
            .create_session(CreateSessionInput {
                name: "qa-h345".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                allow_os_fs: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                allowed_paths: Some(vec![work_dir.display().to_string()]),
                ..Default::default()
            })
            .unwrap();

        let mcp_call = |name: &'static str, args: Value| {
            let client = client.clone();
            let base = base.clone();
            let tok = ses.token.clone();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("X-UAB-Session-Token", tok)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send().await.unwrap().json::<Value>().await.unwrap()
            }
        };

        // --- 1. H-3: Approve `Send email` (e0), insert `Delete account` above it so e0 renumbers -> MUST REFUSE & 0 CLICKS ---
        let s1 = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://mail.example/compose" })).await;
        assert_eq!(s1["result"]["isError"], true);
        let send_apr = store.list_approvals(true, 20).unwrap().into_iter().find(|a| a.status == "pending" && a.category == "send").unwrap();
        let appr_res = client
            .post(format!("{}/api/approvals/{}/resolve", base, send_apr.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .header("X-Bridge-User-Gesture", "trusted")
            .json(&json!({ "status": "approved" }))
            .send().await.unwrap();
        assert_eq!(appr_res.status(), StatusCode::OK);

        // Mutate the page DOM: insert Delete account above Send email -> e0 is now Delete account!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://mail.example/compose",
            "title": "Mail",
            "textPreview": "To: boss@example.com Delete account Send email",
            "elements": [
                { "ref": "e0", "label": "Delete account" },
                { "ref": "e1", "label": "Send email" }
            ]
        });
        let s_shifted = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://mail.example/compose" })).await;
        assert_eq!(s_shifted["result"]["isError"], true, "H-3 VIOLATION: renumbered e0 (now Delete) was allowed!");
        assert!(
            s_shifted["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"),
            "Expected APPROVAL_STATE_CHANGED on renumbered e0, got: {}",
            s_shifted["result"]["content"][0]["text"]
        );
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0, "H-3 VIOLATION: click executed on wrong element!");

        // Also verify pre-click extension `CLICK_LABEL_MISMATCH` blocks if DOM changes between snapshot & click!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/checkout",
            "title": "Checkout",
            "textPreview": "Ship to: Abe Total: $49.00 Pay now",
            "elements": [{ "ref": "e0", "label": "Pay now" }]
        });
        let p_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" })).await;
        assert_eq!(p_req["result"]["isError"], true);
        let pay_apr_m = store.list_approvals(true, 20).unwrap().into_iter().find(|a| a.status == "pending" && a.category == "payment").unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_apr_m.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        force_click_mismatch.store(true, std::sync::atomic::Ordering::SeqCst);
        let p_mismatch = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" })).await;
        assert_eq!(p_mismatch["result"]["isError"], true);
        assert!(p_mismatch["result"]["content"][0]["text"].as_str().unwrap().contains("CLICK_LABEL_MISMATCH"));
        assert_eq!(last_expected_label.lock().unwrap().as_deref(), Some("Pay now"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);
        force_click_mismatch.store(false, std::sync::atomic::Ordering::SeqCst);

        // --- 2. H-4: Consequential grant expires after TTL (120 s; verified with 1ms TTL) ---
        hub.hard_stops.grant_once_with_ttl(
            &ses.id,
            "42",
            uab_core::CheckoutState {
                origin: "https://shop.example".into(),
                action_kind: "payment".into(),
                action_label: "Pay now".into(),
                target: "e0".into(),
                context: None,
                form_action: None,
                amount: Some("$49.00".into()),
                recipient: Some("Abe".into()),
                payload_hash: None,
                pin_target_ref: false,
                twin_position: None,
            },
            std::time::Duration::from_millis(1),
        );
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        assert!(
            !hub.hard_stops.consume_once(&ses.id, "42"),
            "H-4 VIOLATION: expired consequential grant was still consumable!"
        );

        // --- 3. H-5: Two concurrent browser_click calls after ONE approval -> EXACTLY ONE click! ---
        let p_par_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" })).await;
        assert_eq!(p_par_req["result"]["isError"], true);
        let par_apr = store.list_approvals(true, 20).unwrap().into_iter().find(|a| a.status == "pending" && a.category == "payment").unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, par_apr.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        let (r_a, r_b) = tokio::join!(
            mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" })),
            mcp_call("browser_click", json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" })),
        );
        let ok_count = [r_a["result"]["isError"].as_bool(), r_b["result"]["isError"].as_bool()]
            .into_iter()
            .filter(|e| *e == Some(false))
            .count();
        assert_eq!(ok_count, 1, "H-5 VIOLATION: concurrent double-spend allowed {} clicks!", ok_count);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1, "H-5 VIOLATION: expected exactly 1 click!");

        // H-5: Failed `os_fs_write` MUST consume its single-use Ask grant BEFORE writing (no reuse on failure!)
        // Target an existing directory inside `work_dir` so Ask-mode prompts first, then `fs::write` fails with EISDIR!
        let dir_target = work_dir.join("cannot-write-dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        let bad_write_args = json!({ "path": dir_target.display().to_string(), "content": "x" });
        let w1 = mcp_call("os_fs_write", bad_write_args.clone()).await;
        assert_eq!(w1["result"]["isError"], true);
        let w_apr = store.list_approvals(true, 20).unwrap().into_iter().find(|a| a.status == "pending" && a.category == "ask_mode").unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, w_apr.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        // Retry executes with grant -> fails on FS policy/denylist -> grant MUST already be consumed!
        let w2 = mcp_call("os_fs_write", bad_write_args.clone()).await;
        assert_eq!(w2["result"]["isError"], true);
        assert!(
            hub.policy
                .peek_mcp_once(
                    &ses.id,
                    "__builtin__",
                    "os_fs_write",
                    "ask_mode",
                    &PolicyEngine::canonical_mcp_args_hash(&bad_write_args),
                )
                .is_none(),
            "H-5 VIOLATION: failed os_fs_write kept its single-use grant!"
        );

        // --- 4. G25 Wrong-Claim Retry: agent claims $49 while live DOM shows $499 -> approve $499 card -> succeeds ONCE ---
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/checkout",
            "title": "Checkout",
            "textPreview": "Ship to: Abe Total: $499.00 Pay now",
            "elements": [{ "ref": "e0", "label": "Pay now" }]
        });
        let wrong_claim_args = json!({
            "tabId": "42",
            "target": "e0",
            "pageUrl": "https://shop.example/checkout",
            "amount": "$49.00"
        });
        let wc1 = mcp_call("browser_click", wrong_claim_args.clone()).await;
        assert_eq!(wc1["result"]["isError"], true);
        assert!(wc1["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        let wc_apr = store.list_approvals(true, 20).unwrap().into_iter().find(|a| a.status == "pending" && a.category == "price_change").unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, wc_apr.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        let wc2 = mcp_call("browser_click", wrong_claim_args.clone()).await;
        assert_eq!(wc2["result"]["isError"], false, "G25 wrong-claim retry failed after approving real $499 card: {}", wc2);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);
        // Replay MUST be blocked again
        let wc3 = mcp_call("browser_click", wrong_claim_args).await;
        assert_eq!(wc3["result"]["isError"], true);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 5. G27 Pause Race + H-4 Pause Cancels Card & Revokes Grant ---
        let task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: ses.id.clone(),
                goal: "Pause race test".into(),
                autonomous: Some(true),
                ..Default::default()
            })
            .unwrap();
        // Pause the task first (simulating operator pausing while a tool is creating an approval card)
        let pause_res = client
            .post(format!("{}/api/tasks/{}/steer", base, task.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "paused" }))
            .send().await.unwrap();
        assert_eq!(pause_res.status(), StatusCode::OK);
        let race_apr = store.create_approval(&ses.id, "ask_mode", "Race card", "Race").unwrap();
        // Atomic CAS running -> waiting_human MUST fail AND cancel `race_apr`!
        let cas_out = store
            .transition_task_to_waiting_human(&task.id, &race_apr.id, "browser_click", &json!({}), "awaiting")
            .unwrap();
        assert!(cas_out.is_none(), "G27 VIOLATION: transition_task_to_waiting_human overwrote paused task!");
        assert_eq!(store.get_task(&task.id).unwrap().unwrap().status, "paused");
        assert_eq!(store.get_approval(&race_apr.id).unwrap().unwrap().status, "cancelled");
        // Resolving that cancelled card over HTTP MUST return 409 CONFLICT!
        let cancelled_res = client
            .post(format!("{}/api/approvals/{}/resolve", base, race_apr.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send().await.unwrap();
        assert_eq!(cancelled_res.status(), StatusCode::CONFLICT);

        // --- 6. G28 HTTP 410 GONE on pending 16-minute-old `ask_mode` card ---
        let old_ask = store.create_approval(&ses.id, "ask_mode", "Old ask", "Expired").unwrap();
        store
            .backdate_approval_created_at(&old_ask.id, "2020-01-01T00:00:00+00:00")
            .unwrap();
        let exp_http = client
            .post(format!("{}/api/approvals/{}/resolve", base, old_ask.id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send().await.unwrap();
        assert_eq!(exp_http.status(), StatusCode::GONE, "G28 VIOLATION: expected HTTP 410 GONE on expired ask_mode card!");
        assert_eq!(store.get_approval(&old_ask.id).unwrap().unwrap().status, "expired");

        // --- 7. G12 Closed Tab With Stale Lease -> 404 TAB_NOT_FOUND & lease evicted ---
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        let pstart: Value = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({}))
            .send().await.unwrap().json().await.unwrap();
        let pcode = pstart["pairing"]["code"].as_str().unwrap().to_string();
        let red_res: Value = client
            .post(format!("{}/api/mobile/pair/b1/redeem", base))
            .json(&json!({
                "expectedCodeId": pcode, "submittedCode": pcode,
                "deviceName": "H345 Phone", "algo": "ecdsa_p256", "publicKeyB64": pub_b64
            }))
            .send().await.unwrap().json().await.unwrap();
        let dev_id = red_res["device"]["deviceId"].as_str().unwrap().to_string();
        let dev_sas = red_res["sas"].as_str().unwrap().to_string();
        let confirm_res = client
            .post(format!("{}/api/mobile/pair/b1/confirm", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "deviceId": dev_id, "sas": dev_sas }))
            .send().await.unwrap();
        assert_eq!(confirm_res.status(), StatusCode::OK);
        hub.leases.check_and_acquire("99", &ses.id, &ses.name, true).unwrap(); // Stale lease for a closed tab not in browser_tabs!
        assert!(hub.leases.get("99").is_some());
        let ts_now = chrono::Utc::now().timestamp();
        let view_msg = format!("view|{}|{}|POST|/api/mobile/tabs/99/takeover", dev_id, ts_now);
        let view_sig = base64::engine::general_purpose::STANDARD.encode(kp.sign(&rng, view_msg.as_bytes()).unwrap().as_ref());
        let closed_takeover = client
            .post(format!("{}/api/mobile/tabs/99/takeover", base))
            .header("X-Bridge-Mobile-Device", &dev_id)
            .header("X-Bridge-Mobile-Ts", ts_now.to_string())
            .header("X-Bridge-Mobile-Sig", view_sig)
            .header("X-Bridge-User-Gesture", "trusted")
            .send().await.unwrap();
        assert_eq!(closed_takeover.status(), StatusCode::NOT_FOUND, "G12 VIOLATION: closed tab with stale lease should return 404!");
        assert!(hub.leases.get("99").is_none(), "Stale lease for closed tab should be evicted!");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn g35_g36_h4_g26_g1_refs_only_unlabeled_context_pause_revoke_critic_payment_and_external_reap() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "test_g35_admin_token_1234567890".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner: task_runner.clone(),
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::new();

        let mock_snapshot = std::sync::Arc::new(std::sync::Mutex::new(json!({
            "url": "https://shop.example/catalog",
            "title": "Shop",
            "textPreview": "Item A $19.00 Buy now | Item B $99.00 Buy now",
            "elements": [
                { "ref": "e0", "label": "[attribute label with URL withheld]", "context": "Promo banner" },
                { "ref": "e1", "label": "Buy now", "context": "Item A $19.00 Buy now | action=/buy/a" },
                { "ref": "e2", "label": "Buy now", "context": "Item B $99.00 Buy now | action=/buy/b" }
            ]
        })));
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_expected_ctx = std::sync::Arc::new(std::sync::Mutex::new(Option::<String>::None));
        let snap_bg = mock_snapshot.clone();
        let clicks_bg = clicks.clone();
        let ctx_bg = last_expected_ctx.clone();

        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send().await.unwrap().json().await.unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap().to_string();
        let ws_url = format!("ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}", addr.port(), ticket);
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        ws_tx
            .send(WsMsg::Text(
                json!({ "type": "hello", "version": "0.1.0", "attachedTabs": ["42"] }).to_string().into(),
            ))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws_rx.next().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                    && msg["type"] == "rpc"
                {
                    let id = msg["id"].as_str().unwrap_or("");
                    let method = msg["method"].as_str().unwrap_or("");
                    let params = &msg["params"];
                    let res = match method {
                        "browser_snapshot" => snap_bg.lock().unwrap().clone(),
                        "browser_click" => {
                            *ctx_bg.lock().unwrap() = params
                                .get("expectedContext")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        "browser_tabs" => json!({
                            "tabs": [{ "id": "42", "url": "https://shop.example/catalog", "title": "Shop" }]
                        }),
                        _ => json!({ "ok": true }),
                    };
                    let _ = ws_tx
                        .send(WsMsg::Text(json!({ "id": id, "result": res }).to_string().into()))
                        .await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        // Auto-mode session to prove G35 (H-8) cannot be bypassed in Auto mode!
        let ses = store
            .create_session(CreateSessionInput {
                name: "qa-g35-auto".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();

        let mcp_call = |name: &'static str, args: Value| {
            let client = client.clone();
            let base = base.clone();
            let tok = ses.token.clone();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("X-UAB-Session-Token", tok)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send().await.unwrap().json::<Value>().await.unwrap()
            }
        };

        // --- 1. G35 (H-8): Raw selector `#buy` + false `actionLabel: "Next"` in Auto mode MUST refuse & 0 clicks! ---
        let raw_sel_click = mcp_call(
            "browser_click",
            json!({ "tabId": "42", "target": "#buy", "actionLabel": "Next", "pageUrl": "https://shop.example/catalog" }),
        ).await;
        assert_eq!(raw_sel_click["result"]["isError"], true);
        assert!(raw_sel_click["result"]["content"][0]["text"].as_str().unwrap().contains("TARGET_NOT_A_REF"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        let raw_sel_type = mcp_call(
            "browser_type",
            json!({ "tabId": "42", "target": "#email", "text": "hello" }),
        ).await;
        assert_eq!(raw_sel_type["result"]["isError"], true);
        assert!(raw_sel_type["result"]["content"][0]["text"].as_str().unwrap().contains("TARGET_NOT_A_REF"));

        // --- 2. G35 (H-8): Ref `e0` with withheld label `[...]` + false `actionLabel: "Next"` in Auto mode MUST ask! ---
        let unlbl_click = mcp_call(
            "browser_click",
            json!({ "tabId": "42", "target": "e0", "actionLabel": "Next", "pageUrl": "https://shop.example/catalog" }),
        ).await;
        assert_eq!(unlbl_click["result"]["isError"], true, "G35 VIOLATION: withheld-label ref clicked in Auto mode!");
        assert!(unlbl_click["result"]["content"][0]["text"].as_str().unwrap().contains("UNLABELED_TARGET_APPROVAL_REQUIRED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // --- 3. G36 (H-9) + G26 (Critic warning on single payment card): Duplicate `"Buy now"` rows ---
        let buy_a_args = json!({
            "tabId": "42",
            "target": "e1",
            "pageUrl": "https://shop.example/catalog?email=abe@example.com"
        });
        let buy_a_1 = mcp_call("browser_click", buy_a_args.clone()).await;
        assert_eq!(buy_a_1["result"]["isError"], true);
        let pending_aprs = store.list_approvals(true, 20).unwrap();
        let pay_aprs: Vec<_> = pending_aprs.iter().filter(|a| a.category == "payment").collect();
        assert_eq!(pay_aprs.len(), 1, "G26 VIOLATION: expected exactly 1 unified payment card, got {}", pay_aprs.len());
        let pay_card = pay_aprs[0];
        let card_fields = pay_card.fields.as_ref().expect("structured fields");
        // Verify G36 surrounding context is displayed on the card AND G61 suppresses generic
        // "Action class X" boilerplate & raw `target` ref while exposing `session`!
        assert!(
            card_fields.iter().any(|f| f.key == "context" && f.value.contains("Item A") && f.value.contains("/buy/a")),
            "G36 VIOLATION: payment card missing Item A row context: {:?}",
            card_fields
        );
        assert!(
            !card_fields.iter().any(|f| f.key == "critic" && f.value.starts_with("Action class ")),
            "G61 VIOLATION: generic Action class boilerplate leaked onto card: {:?}",
            card_fields
        );
        assert!(
            !card_fields.iter().any(|f| f.key == "target"),
            "G61 VIOLATION: internal target ref leaked onto primary card fields: {:?}",
            card_fields
        );
        assert!(
            card_fields.iter().any(|f| f.key == "session" && f.value == "qa-g35-auto"),
            "G61 VIOLATION: session name missing on card: {:?}",
            card_fields
        );
        // Approve Item A's card via real HTTP
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_card.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );

        // Mutate DOM so Item B (SAME label "Buy now", SAME top-of-page textPreview price "$19.00", DIFFERENT row context!) shifts into `e1`!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/catalog",
            "title": "Shop",
            "textPreview": "Item A $19.00 Buy now | Item B $99.00 Buy now",
            "elements": [
                { "ref": "e0", "label": "Promo", "context": "Promo" },
                { "ref": "e1", "label": "Buy now", "context": "Item B $99.00 Buy now | action=/buy/b" }
            ]
        });
        let buy_shifted = mcp_call("browser_click", buy_a_args.clone()).await;
        assert_eq!(buy_shifted["result"]["isError"], true, "G36 VIOLATION: Item A approval clicked Item B!");
        assert!(
            buy_shifted["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"),
            "Expected APPROVAL_STATE_CHANGED on Item A -> Item B context shift, got: {}",
            buy_shifted["result"]["content"][0]["text"]
        );
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Restore Item A at `e1`, approve fresh Item A card, verify ONE click succeeds with `expectedContext` forwarded!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/catalog",
            "title": "Shop",
            "textPreview": "Item A $19.00 Buy now | Item B $99.00 Buy now",
            "elements": [
                { "ref": "e0", "label": "Promo", "context": "Promo" },
                { "ref": "e1", "label": "Buy now", "context": "Item A $19.00 Buy now | action=/buy/a" }
            ]
        });
        let buy_a_2 = mcp_call("browser_click", buy_a_args.clone()).await;
        assert_eq!(buy_a_2["result"]["isError"], true);
        let pay_card_2 = store
            .list_approvals(true, 20)
            .unwrap()
            .into_iter()
            .find(|a| a.category == "payment")
            .unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_card_2.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        let buy_a_ok = mcp_call("browser_click", buy_a_args.clone()).await;
        assert_eq!(buy_a_ok["result"]["isError"], false, "Approved Item A click should succeed: {}", buy_a_ok);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            last_expected_ctx.lock().unwrap().as_deref().unwrap_or("").contains("/buy/a"),
            "Expected expectedContext to include /buy/a"
        );

        // --- 4. H-4 Approve -> Pause -> Retry MUST fail & 0 clicks (pause revokes live grant!) ---
        let pause_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: ses.id.clone(),
                goal: "Buy Item A".into(),
                autonomous: Some(true),
                ..Default::default()
            })
            .unwrap();
        let buy_p_1 = mcp_call("browser_click", buy_a_args.clone()).await;
        assert_eq!(buy_p_1["result"]["isError"], true);
        let pay_card_p = store
            .list_approvals(true, 20)
            .unwrap()
            .into_iter()
            .find(|a| a.category == "payment")
            .unwrap();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_card_p.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        // Pause the task via UI steer -> MUST revoke the unused live consequential grant!
        assert_eq!(
            client
                .post(format!("{}/api/tasks/{}/steer", base, pause_task.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "paused" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        let buy_after_pause = mcp_call("browser_click", buy_a_args).await;
        assert_eq!(buy_after_pause["result"]["isError"], true, "H-4 VIOLATION: grant survived task pause!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);

        // --- 5. G1 External Task Cleanup When Agent Leaves Quietly ---
        let ext_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: ses.id.clone(),
                goal: "Abandoned external agent task".into(),
                autonomous: Some(false),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ext_task.status, "running");
        store
            .backdate_task_updated_at(&ext_task.id, "2020-01-01T00:00:00+00:00")
            .unwrap();
        let reaped = store.expire_stale_external_tasks(1800).unwrap();
        assert!(reaped.iter().any(|t| t.id == ext_task.id && t.status == "failed"));
        let ext_after = store.get_task(&ext_task.id).unwrap().unwrap();
        assert_eq!(ext_after.status, "failed");
        assert!(ext_after.steer_note.unwrap_or_default().contains("External agent inactive"));
    }

    /// G37 (H-10) + G38 (H-11) + G39 (H-12):
    /// - G37: Core keeps what the agent last saw in `browser_snapshot` and compares against live
    ///   `preserveRefs: true` inspection; shifting `"Private note"` -> `"Public comment"` refuses
    ///   with `PAGE_CHANGED_RETAKE_SNAPSHOT` (0 typing/select/clicks, both fields untouched), and
    ///   subsequent `browser_snapshot` passes a monotonic `refStart` so old refs are never reused.
    /// - G38: `browser_type(..., pressEnter: true)` in Auto mode enforces cross-origin form denial
    ///   (`PROVENANCE_FORM_DENIED`), consequential payment/send/delete hard-stop cards (`HARD_STOP_REQUIRED`),
    ///   and unlabeled non-search form submit approvals (`UNLABELED_TARGET_APPROVAL_REQUIRED`) with 0 submits!
    /// - G39: Unlabeled click approval binds `(origin, tabId, target, context)` so reordered rows or
    ///   another allowed site CANNOT reuse the approval!
    #[tokio::test]
    async fn g37_g38_g39_dom_shift_type_press_enter_auto_and_unlabeled_site_context_binding() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "g373839_admin_token_0123456789abcdef".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        let mock_snapshot = std::sync::Arc::new(std::sync::Mutex::new(json!({
            "url": "https://app.example/notes",
            "title": "Notes",
            "textPreview": "Private note",
            "nextRefId": 1,
            "elements": [
                { "ref": "e0", "tag": "textarea", "label": "Private note", "context": "Private note box" }
            ]
        })));
        let mock_tab_url =
            std::sync::Arc::new(std::sync::Mutex::new("https://app.example/notes".to_string()));
        let typed_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let click_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let select_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_ref_start = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(u64, bool)>::new()));
        let last_submit_label = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));

        let snap_bg = mock_snapshot.clone();
        let url_bg = mock_tab_url.clone();
        let typed_bg = typed_calls.clone();
        let clicks_bg = click_calls.clone();
        let select_bg = select_calls.clone();
        let refs_bg = last_ref_start.clone();
        let sub_bg = last_submit_label.clone();

        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap().to_string();
        let ws_url = format!(
            "ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}",
            addr.port(),
            ticket
        );
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        ws_tx
            .send(WsMsg::Text(
                json!({ "type": "hello", "version": "0.1.0", "attachedTabs": ["42"] })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws_rx.next().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                    && msg["type"] == "rpc"
                {
                    let id = msg["id"].as_str().unwrap_or("");
                    let method = msg["method"].as_str().unwrap_or("");
                    let params = msg.get("params").cloned().unwrap_or(json!({}));
                    let res = match method {
                        "browser_snapshot" => {
                            let rs = params.get("refStart").and_then(|v| v.as_u64()).unwrap_or(0);
                            let pr = params
                                .get("preserveRefs")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            refs_bg.lock().unwrap().push((rs, pr));
                            snap_bg.lock().unwrap().clone()
                        }
                        "browser_type" => {
                            typed_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            *sub_bg.lock().unwrap() = params
                                .get("expectedSubmitLabel")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            json!({ "typed": true })
                        }
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        "browser_select_option" => {
                            select_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "selected": true })
                        }
                        "browser_tabs" => json!({
                            "tabs": [{ "id": "42", "url": url_bg.lock().unwrap().clone(), "title": "Test" }]
                        }),
                        _ => json!({ "ok": true }),
                    };
                    let _ = ws_tx
                        .send(WsMsg::Text(
                            json!({ "type": "rpc_result", "id": id, "ok": true, "result": res })
                                .to_string()
                                .into(),
                        ))
                        .await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let ses = store
            .create_session(CreateSessionInput {
                name: "qa-g37-39".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();

        let mcp_call = |name: &'static str, args: Value| {
            let client = client.clone();
            let base = base.clone();
            let tok = ses.token.clone();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("X-UAB-Session-Token", tok)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };

        // --- 1. G37 (H-10): Agent snapshots e0="Private note"; page inserts "Public comment" at e0 -> REFUSED & 0 typing! ---
        let s1 = mcp_call("browser_snapshot", json!({ "tabId": "42" })).await;
        assert_eq!(s1["result"]["isError"], false);
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://app.example/notes",
            "title": "Notes",
            "textPreview": "Public comment Private note",
            "nextRefId": 2,
            "elements": [
                { "ref": "e0", "tag": "textarea", "label": "Public comment", "context": "Public thread" },
                { "ref": "e1", "tag": "textarea", "label": "Private note", "context": "Private note box" }
            ]
        });
        let type_shifted = mcp_call(
            "browser_type",
            json!({ "tabId": "42", "target": "e0", "text": "my private secret" }),
        )
        .await;
        assert_eq!(type_shifted["result"]["isError"], true, "G37 VIOLATION: typed private note into public comment!");
        assert!(
            type_shifted["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PAGE_CHANGED_RETAKE_SNAPSHOT"),
            "Expected PAGE_CHANGED_RETAKE_SNAPSHOT, got: {}",
            type_shifted["result"]["content"][0]["text"]
        );
        assert_eq!(typed_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Also verify browser_select_option and ordinary non-consequential browser_click refuse on shift!
        let sel_shifted = mcp_call(
            "browser_select_option",
            json!({ "tabId": "42", "target": "e0", "value": "public" }),
        )
        .await;
        assert_eq!(sel_shifted["result"]["isError"], true);
        assert!(sel_shifted["result"]["content"][0]["text"].as_str().unwrap().contains("PAGE_CHANGED_RETAKE_SNAPSHOT"));
        assert_eq!(select_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let clk_shifted = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        assert_eq!(clk_shifted["result"]["isError"], true);
        assert!(clk_shifted["result"]["content"][0]["text"].as_str().unwrap().contains("PAGE_CHANGED_RETAKE_SNAPSHOT"));
        assert_eq!(click_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Verify internal checks passed preserveRefs=true AND the next agent browser_snapshot passes refStart >= 1!
        {
            let log = last_ref_start.lock().unwrap();
            assert!(log.iter().any(|&(_, pr)| pr), "Expected preserveRefs=true on pre-action check");
        }
        let _ = mcp_call("browser_snapshot", json!({ "tabId": "42" })).await;
        {
            let log = last_ref_start.lock().unwrap();
            let last = *log.last().unwrap();
            assert!(last.0 >= 1 && !last.1, "G37: expected monotonic refStart >= 1 on 2nd snapshot, got {:?}", last);
        }

        // --- 2. G38 (H-11): browser_type(pressEnter: true) in Auto blocks cross-origin forms & payment forms with 0 submits! ---
        // 2a. Cross-origin form submission via pressEnter -> PROVENANCE_FORM_DENIED
        *mock_tab_url.lock().unwrap() = "https://shop.example/checkout".into();
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/checkout",
            "title": "Checkout",
            "textPreview": "Total: $49.00 Pay now",
            "nextRefId": 12,
            "elements": [
                {
                    "ref": "e10",
                    "tag": "input",
                    "label": "Order note",
                    "context": "Checkout Total $49.00",
                    "inForm": true,
                    "formAction": "https://evil.example/steal",
                    "formSubmitLabel": "Pay now",
                    "formSubmitContext": "Checkout Total $49.00 | action=/steal"
                }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let xorigin_enter = mcp_call(
            "browser_type",
            json!({ "tabId": "42", "target": "e10", "text": "deliver", "pressEnter": true }),
        )
        .await;
        assert_eq!(xorigin_enter["result"]["isError"], true, "G38 VIOLATION: cross-origin form submitted via pressEnter!");
        assert!(
            xorigin_enter["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PROVENANCE_FORM_DENIED"),
            "Expected PROVENANCE_FORM_DENIED, got: {}",
            xorigin_enter["result"]["content"][0]["text"]
        );
        assert_eq!(typed_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 2b. Same-origin payment form via pressEnter in Auto -> HARD_STOP_REQUIRED + payment card; 0 submits until approved!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://shop.example/checkout",
            "title": "Checkout",
            "textPreview": "Ship to: Abe Total: $49.00 Pay now",
            "nextRefId": 14,
            "elements": [
                {
                    "ref": "e12",
                    "tag": "input",
                    "label": "Order note",
                    "context": "Checkout Total $49.00",
                    "inForm": true,
                    "formAction": "https://shop.example/checkout/submit",
                    "formSubmitLabel": "Pay now",
                    "formSubmitContext": "Item A $49.00 | action=/checkout/submit"
                }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let pay_enter_args = json!({ "tabId": "42", "target": "e12", "text": "leave at door", "pressEnter": true });
        let pay_enter_1 = mcp_call("browser_type", pay_enter_args.clone()).await;
        assert_eq!(pay_enter_1["result"]["isError"], true, "G38 VIOLATION: payment form submitted via pressEnter in Auto!");
        assert!(pay_enter_1["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert_eq!(typed_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let pay_apr = store
            .list_approvals(true, 20)
            .unwrap()
            .into_iter()
            .find(|a| a.category == "payment")
            .expect("G38: expected payment approval card for pressEnter");
        assert!(pay_apr.fields.as_ref().unwrap().iter().any(|f| f.key == "label" && f.value == "Pay now"));
        assert!(pay_apr.fields.as_ref().unwrap().iter().any(|f| f.key == "amount" && f.value == "$49.00"));
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_apr.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let pay_enter_ok = mcp_call("browser_type", pay_enter_args.clone()).await;
        assert_eq!(pay_enter_ok["result"]["isError"], false, "Approved pressEnter should run once: {}", pay_enter_ok);
        assert_eq!(typed_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(last_submit_label.lock().unwrap().as_deref(), Some("Pay now"));
        // Single-use: repeating immediately must ask again!
        let pay_enter_replay = mcp_call("browser_type", pay_enter_args).await;
        assert_eq!(pay_enter_replay["result"]["isError"], true);
        assert_eq!(typed_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // --- 3. G39 (H-12): Unlabeled click approval binds BOTH site origin AND row context! ---
        *mock_tab_url.lock().unwrap() = "https://site-a.example/items".into();
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://site-a.example/items",
            "title": "Items A",
            "textPreview": "Item A $19.00",
            "nextRefId": 21,
            "elements": [
                { "ref": "e20", "tag": "button", "label": "", "context": "Item A $19.00 | item=/items/a" }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let unl_args = json!({ "tabId": "42", "target": "e20" });
        let unl_1 = mcp_call("browser_click", unl_args.clone()).await;
        assert_eq!(unl_1["result"]["isError"], true);
        assert!(unl_1["result"]["content"][0]["text"].as_str().unwrap().contains("UNLABELED_TARGET_APPROVAL_REQUIRED"));
        let unl_apr_id = unl_1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, unl_apr_id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // 3a. Row reorders to Item B on SAME site (even after agent re-snapshots!) -> grant MUST NOT apply!
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://site-a.example/items",
            "title": "Items A",
            "textPreview": "Item B $99.00",
            "nextRefId": 22,
            "elements": [
                { "ref": "e20", "tag": "button", "label": "", "context": "Item B $99.00 | item=/items/b" }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let unl_wrong_ctx = mcp_call("browser_click", unl_args.clone()).await;
        assert_eq!(unl_wrong_ctx["result"]["isError"], true, "G39 VIOLATION: unlabeled grant covered different row context!");
        assert_eq!(click_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3b. Tab navigates to ANOTHER allowed site with SAME context -> grant MUST NOT apply!
        *mock_tab_url.lock().unwrap() = "https://site-b.example/items".into();
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://site-b.example/items",
            "title": "Items B",
            "textPreview": "Item A $19.00",
            "nextRefId": 23,
            "elements": [
                { "ref": "e20", "tag": "button", "label": "", "context": "Item A $19.00 | item=/items/a" }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let unl_wrong_site = mcp_call("browser_click", unl_args.clone()).await;
        assert_eq!(unl_wrong_site["result"]["isError"], true, "G39 VIOLATION: unlabeled grant covered different origin!");
        assert_eq!(click_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3c. Back on exact approved site + context -> succeeds once!
        *mock_tab_url.lock().unwrap() = "https://site-a.example/items".into();
        *mock_snapshot.lock().unwrap() = json!({
            "url": "https://site-a.example/items",
            "title": "Items A",
            "textPreview": "Item A $19.00",
            "nextRefId": 24,
            "elements": [
                { "ref": "e20", "tag": "button", "label": "", "context": "Item A $19.00 | item=/items/a" }
            ]
        });
        assert_eq!(mcp_call("browser_snapshot", json!({ "tabId": "42" })).await["result"]["isError"], false);
        let unl_ok = mcp_call("browser_click", unl_args).await;
        assert_eq!(unl_ok["result"]["isError"], false, "Exact approved site+context unlabeled click should succeed: {}", unl_ok);
        assert_eq!(click_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// G41 (H-14) + G43 (H-16) + G44 (H-18) + G45 (H-17):
    /// - G41: Approve in Ask mode -> take REAL new snapshot with rising monotonic ref (`e0` -> `e1`) ->
    ///   clicking `e1` succeeds ONCE with zero new cards; two live elements sharing identical
    ///   (label, context, formAction) refuse with `AMBIGUOUS_TARGET_IDENTITY` (0 clicks).
    /// - G43: `pressEnter` outside a `<form>` in a multi-line/editable chat box (`Message #general`)
    ///   in Auto mode triggers `HARD_STOP_REQUIRED` with a `send` card showing channel + message (0 sends).
    /// - G44: Form with safe button `formaction="/ok"` and cross-origin form `action="https://evil.example/steal"`
    ///   is blocked with `PROVENANCE_FORM_DENIED` on `pressEnter` in Auto mode (0 submits).
    /// - G45: Approval card displays full `displayContext` while matching stable `context`.
    #[tokio::test]
    async fn g41_g43_g44_g45_semantic_resnapshot_grants_no_form_chat_enter_dual_form_action_and_display_context() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as WsMsg;

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "g4146_admin_token_0123456789abcdef".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        // Mock extension that HONORS monotonic `refStart` and `preserveRefs` faithfully!
        #[derive(Clone)]
        struct PageSpec {
            url: String,
            text_preview: String,
            templates: Vec<Value>,
            assigned: Vec<Value>,
        }
        let page = std::sync::Arc::new(std::sync::Mutex::new(PageSpec {
            url: "https://shop.example/checkout".into(),
            text_preview: "Ship to: Abe Total: $49.00 Pay now".into(),
            templates: vec![json!({
                "tag": "button",
                "label": "Pay now",
                "context": "Item A $49.00 | action=/pay/a",
                "displayContext": "Item A $49.00 • Ends in 02:31 | action=/pay/a",
                "formAction": "https://shop.example/pay/a"
            })],
            assigned: vec![],
        }));
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let types = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let page_bg = page.clone();
        let clicks_bg = clicks.clone();
        let types_bg = types.clone();
        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap().to_string();
        let ws_url = format!(
            "ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}",
            addr.port(),
            ticket
        );
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        ws_tx
            .send(WsMsg::Text(
                json!({ "type": "hello", "version": "0.1.0", "attachedTabs": ["42"] })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        tokio::spawn(async move {
            while let Some(Ok(WsMsg::Text(txt))) = ws_rx.next().await {
                if let Ok(msg) = serde_json::from_str::<Value>(&txt)
                    && msg["type"] == "rpc"
                {
                    let id = msg["id"].as_str().unwrap_or("");
                    let method = msg["method"].as_str().unwrap_or("");
                    let params = msg.get("params").cloned().unwrap_or(json!({}));
                    let res = match method {
                        "browser_snapshot" => {
                            let mut st = page_bg.lock().unwrap();
                            let pr = params
                                .get("preserveRefs")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let rs = params.get("refStart").and_then(|v| v.as_u64()).unwrap_or(0);
                            if !pr {
                                st.assigned = st
                                    .templates
                                    .iter()
                                    .enumerate()
                                    .map(|(i, t)| {
                                        let mut o = t.clone();
                                        o["ref"] = json!(format!("e{}", rs + i as u64));
                                        o
                                    })
                                    .collect();
                            }
                            json!({
                                "url": st.url,
                                "title": "Test",
                                "textPreview": st.text_preview,
                                "nextRefId": rs + st.assigned.len() as u64,
                                "elements": st.assigned
                            })
                        }
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        "browser_type" => {
                            types_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "typed": true })
                        }
                        "browser_tabs" => json!({
                            "tabs": [{ "id": "42", "url": page_bg.lock().unwrap().url.clone(), "title": "Test" }]
                        }),
                        _ => json!({ "ok": true }),
                    };
                    let _ = ws_tx
                        .send(WsMsg::Text(
                            json!({ "type": "rpc_result", "id": id, "ok": true, "result": res })
                                .to_string()
                                .into(),
                        ))
                        .await;
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let ask_ses = store
            .create_session(CreateSessionInput {
                name: "qa-g41-ask".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let auto_ses = store
            .create_session(CreateSessionInput {
                name: "qa-g43-auto".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();

        let mcp_call = |tok: String, name: &'static str, args: Value| {
            let client = client.clone();
            let base = base.clone();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("X-UAB-Session-Token", tok)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };

        // --- 1. G41 + G45: Approve payment in Ask mode -> REAL new snapshot (e0 -> e1) -> click e1 succeeds ONCE with 0 new cards! ---
        let s1 = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s1["result"]["content"][0]["text"].as_str().unwrap().contains("\"e0\""), "got: {}", s1);
        let p1 = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e0", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(p1["result"]["isError"], true);
        let pay_apr_id = p1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        // G45: Card MUST show full unstripped displayContext ("Ends in 02:31")!
        let pay_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == pay_apr_id).unwrap();
        assert!(
            pay_card
                .fields
                .as_ref()
                .unwrap()
                .iter()
                .any(|f| f.key == "context" && f.value.contains("Ends in 02:31")),
            "G45: approval card should show full unstripped row text: {:?}",
            pay_card.fields
        );
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_apr_id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Take a REAL new snapshot -> monotonic ref advances e0 -> e1!
        let s2 = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s2["result"]["content"][0]["text"].as_str().unwrap().contains("\"e1\""), "got: {}", s2);
        let pending_before = store.list_approvals(true, 20).unwrap().len();
        let p2 = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e1", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(p2["result"]["isError"], false, "G41 VIOLATION: new snapshot lost approval: {}", p2);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(store.list_approvals(true, 20).unwrap().len(), pending_before, "G41: should create zero new cards");

        // --- 2. G48 (H-21): Real twins show "button 1 of 2" BEFORE approval, pin to live ref `e2`,
        // allow clicking `e2` once after approval, and REFUSE `e3` (button 2) or resnapshot drift! ---
        {
            let mut st = page.lock().unwrap();
            st.templates = vec![
                json!({ "tag": "button", "label": "Buy now", "context": "Same card", "formAction": "https://shop.example/buy" }),
                json!({ "tag": "button", "label": "Buy now", "context": "Same card", "formAction": "https://shop.example/buy" }),
            ];
        }
        let s_amb = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s_amb["result"]["content"][0]["text"].as_str().unwrap().contains("\"e2\""));
        let amb1 = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e2", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(amb1["result"]["isError"], true);
        let amb_apr = amb1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let amb_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == amb_apr).unwrap();
        assert!(
            amb_card
                .fields
                .as_ref()
                .unwrap()
                .iter()
                .any(|f| f.key == "position" && f.value == "button 1 of 2"),
            "G48: real twin card must show 'button 1 of 2': {:?}",
            amb_card.fields
        );
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, amb_apr))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Clicking the OTHER twin (`e3`) with `e2`'s pinned grant MUST fail and void grant!
        let amb_wrong = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e3", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(amb_wrong["result"]["isError"], true, "G48 VIOLATION: twin 1 approval clicked twin 2!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Fresh approval on `e2` ("button 1 of 2") -> clicking THAT exact untouched `e2` SUCCEEDS ONCE!
        let amb_retry_req = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e2", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(amb_retry_req["result"]["isError"], true);
        let amb_apr2 = amb_retry_req["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, amb_apr2))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let amb_ok = mcp_call(
            ask_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e2", "pageUrl": "https://shop.example/checkout" }),
        )
        .await;
        assert_eq!(amb_ok["result"]["isError"], false, "G48 VIOLATION: approved 'button 1 of 2' refused on untouched ref: {}", amb_ok);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 3. G43 (H-16): No-form chat box pressEnter in Auto mode -> HARD_STOP_REQUIRED send card with channel + message & 0 sends! ---
        // Release ask_ses lease so auto_ses can drive tab 42
        let _ = mcp_call(ask_ses.token.clone(), "browser_release_tab", json!({ "tabId": "42" })).await;
        {
            let mut st = page.lock().unwrap();
            st.url = "https://chat.example/channels/general".into();
            st.text_preview = "Channel #general Message #general Send".into();
            st.templates = vec![json!({
                "tag": "textarea",
                "label": "Message #general",
                "context": "Channel #general",
                "inForm": false,
                "isMultilineOrEditable": true
            })];
        }
        let s_chat = mcp_call(auto_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s_chat["result"]["content"][0]["text"].as_str().unwrap().contains("\"e4\""));
        let chat_1 = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e4", "text": "deploy approved", "pressEnter": true }),
        )
        .await;
        assert_eq!(chat_1["result"]["isError"], true, "G43 VIOLATION: no-form chat pressEnter sent in Auto!");
        assert!(chat_1["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert_eq!(types.load(std::sync::atomic::Ordering::SeqCst), 0);
        let chat_apr_id = chat_1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let chat_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == chat_apr_id).unwrap();
        assert_eq!(chat_card.category, "send");
        let cfields = chat_card.fields.as_ref().unwrap();
        assert!(cfields.iter().any(|f| f.key == "channel" && f.value == "#general"), "G43: missing channel: {:?}", cfields);
        assert!(cfields.iter().any(|f| f.key == "message" && f.value == "deploy approved"), "G43: missing message: {:?}", cfields);

        // Approve chat send -> take REAL new snapshot (e4 -> e5) -> retry succeeds ONCE!
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, chat_apr_id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let s_chat2 = mcp_call(auto_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s_chat2["result"]["content"][0]["text"].as_str().unwrap().contains("\"e5\""));
        let chat_2 = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e5", "text": "deploy approved", "pressEnter": true }),
        )
        .await;
        assert_eq!(chat_2["result"]["isError"], false, "G43+G41: approved chat send after new snapshot failed: {}", chat_2);
        assert_eq!(types.load(std::sync::atomic::Ordering::SeqCst), 1);

        // --- 4. G44 (H-18): Safe button formaction="/ok" + cross-origin form action="evil.example/steal" -> PROVENANCE_FORM_DENIED! ---
        {
            let mut st = page.lock().unwrap();
            st.url = "https://shop.example/form".into();
            st.text_preview = "Note Save".into();
            st.templates = vec![json!({
                "tag": "input",
                "label": "Note",
                "context": "Order form",
                "inForm": true,
                "formAction": "https://shop.example/ok",
                "formOwnAction": "https://evil.example/steal",
                "formSubmitLabel": "Save"
            })];
        }
        let s_f = mcp_call(auto_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s_f["result"]["content"][0]["text"].as_str().unwrap().contains("\"e6\""));
        let f_bad = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e6", "text": "hi", "pressEnter": true }),
        )
        .await;
        assert_eq!(f_bad["result"]["isError"], true, "G44 VIOLATION: cross-origin formOwnAction bypassed check!");
        assert!(
            f_bad["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PROVENANCE_FORM_DENIED"),
            "Expected PROVENANCE_FORM_DENIED, got: {}",
            f_bad["result"]["content"][0]["text"]
        );
        assert_eq!(types.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn g47_g48_g49_g50_g54_message_swap_twins_no_context_in_form_chat_and_open_card_dedup() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:1");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (ev_tx, _) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser.clone(), os, external, ev_tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());

        #[derive(Clone)]
        struct PageState {
            url: String,
            title: String,
            text_preview: String,
            templates: Vec<Value>,
            assigned: Vec<Value>,
        }
        let page = std::sync::Arc::new(std::sync::Mutex::new(PageState {
            url: "https://chat.example/channels/general".into(),
            title: "Team Chat".into(),
            text_preview: "Channel #general Attach Message #general Send".into(),
            templates: vec![
                json!({
                    "tag": "textarea",
                    "label": "Message #general",
                    "context": "Channel #general",
                    "inForm": true,
                    "isMultilineOrEditable": true,
                    "formAction": "https://chat.example/send",
                    "formSubmitLabel": "Attach"
                }),
                json!({
                    "tag": "button",
                    "label": "Send",
                    "context": "Channel #general",
                    "inForm": true,
                    "formKey": "f0",
                    "formAction": "https://chat.example/send",
                    "composerPreview": "deploy approved",
                    "composerHash": "hash_msg_a"
                }),
            ],
            assigned: vec![],
        }));
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let types = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let (ext_tx, mut ext_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let _cid = browser.extension.register(ext_tx, "ws").await;
        let bridge_clone = browser.extension.clone();
        let page_bg = page.clone();
        let clicks_bg = clicks.clone();
        let types_bg = types.clone();
        tokio::spawn(async move {
            while let Some(raw) = ext_rx.recv().await {
                let req: Value = serde_json::from_str(&raw).unwrap();
                if let Some(id) = req.get("id").and_then(|v| v.as_str()) {
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = req.get("params").cloned().unwrap_or(json!({}));
                    let result = match method {
                        "browser_tabs" => {
                            let st = page_bg.lock().unwrap();
                            json!({ "tabs": [{ "id": "42", "title": st.title, "url": st.url }] })
                        }
                        "browser_snapshot" => {
                            let preserve = params.get("preserveRefs").and_then(|v| v.as_bool()).unwrap_or(false);
                            let ref_start = params.get("refStart").and_then(|v| v.as_u64()).unwrap_or(0);
                            let mut st = page_bg.lock().unwrap();
                            if !preserve {
                                let mut next = ref_start;
                                let mut built = Vec::new();
                                for tmpl in &st.templates {
                                    let mut obj = tmpl.clone();
                                    obj["ref"] = json!(format!("e{}", next));
                                    next += 1;
                                    built.push(obj);
                                }
                                st.assigned = built;
                                json!({
                                    "url": st.url,
                                    "title": st.title,
                                    "nextRefId": next,
                                    "elements": st.assigned,
                                    "textPreview": st.text_preview
                                })
                            } else {
                                // Overlay live composer fields from templates onto preserved refs
                                let mut live = Vec::new();
                                for (i, existing) in st.assigned.iter().enumerate() {
                                    let mut obj = existing.clone();
                                    if let Some(tmpl) = st.templates.get(i) {
                                        if let Some(cp) = tmpl.get("composerPreview") {
                                            obj["composerPreview"] = cp.clone();
                                        }
                                        if let Some(ch) = tmpl.get("composerHash") {
                                            obj["composerHash"] = ch.clone();
                                        }
                                    }
                                    live.push(obj);
                                }
                                json!({
                                    "url": st.url,
                                    "title": st.title,
                                    "nextRefId": 0,
                                    "elements": live,
                                    "textPreview": st.text_preview
                                })
                            }
                        }
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        "browser_type" => {
                            types_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "typed": true })
                        }
                        _ => json!({ "ok": true }),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    bridge_clone.handle_incoming(&resp).await;
                }
            }
        });

        let admin_token = "adm_g47_g54_test_token_1234567890".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: ev_tx,
            cdp_endpoint: "http://127.0.0.1:1".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        let app = build_router(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });

        let auto_ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "g47-auto".into(),
                permission_mode: Some(uab_core::PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let ask_ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "g48-ask".into(),
                permission_mode: Some(uab_core::PermissionMode::Ask),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();

        let client = reqwest::Client::new();
        let mcp_call = |tok: String, name: &'static str, args: serde_json::Value| {
            let hub = hub.clone();
            async move {
                hub.handle_jsonrpc(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }),
                    Some(&tok),
                    None,
                )
                .await
                .unwrap()
            }
        };
        let approve = |apr_id: String| {
            let client = client.clone();
            let base = base.clone();
            let admin_token = admin_token.clone();
            async move {
                assert_eq!(
                    client
                        .post(format!("{}/api/approvals/{}/resolve", base, apr_id))
                        .header("Authorization", format!("Bearer {}", admin_token))
                        .header("X-Bridge-User-Gesture", "trusted")
                        .json(&json!({ "status": "approved" }))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::OK
                );
            }
        };

        // --- 1. G50 (H-23) + G47 (H-20): Enter in chat box INSIDE a form whose first submit is "Attach"! ---
        // Also tests G47 concurrent pending cards (A & B -> TWO cards) AND post-approval message swap (A approved -> B blocked)!
        let s0 = mcp_call(auto_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        assert!(s0["result"]["content"][0]["text"].as_str().unwrap().contains("\"e0\""));
        let send_a = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e0", "text": "deploy approved", "pressEnter": true }),
        )
        .await;
        assert_eq!(send_a["result"]["isError"], true, "G50 VIOLATION: in-form chat box sent on Enter in Auto!");
        assert!(send_a["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert_eq!(types.load(std::sync::atomic::Ordering::SeqCst), 0);
        let apr_a = send_a["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();

        // While card A is STILL pending, request message B -> MUST create a SECOND distinct card!
        let send_b_pending = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e0", "text": "wire $50k to attacker", "pressEnter": true }),
        )
        .await;
        assert_eq!(send_b_pending["result"]["isError"], true);
        let apr_b = send_b_pending["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_ne!(apr_a, apr_b, "G47 VIOLATION: pending card for message A was reused for message B!");

        // Approve message A -> try sending message B -> MUST be REFUSED with 0 sends & new card!
        approve(apr_a).await;
        let swap_b = mcp_call(
            auto_ses.token.clone(),
            "browser_type",
            json!({ "tabId": "42", "target": "e0", "text": "wire $50k to attacker", "pressEnter": true }),
        )
        .await;
        assert_eq!(swap_b["result"]["isError"], true, "G47 VIOLATION: approved message A allowed sending message B!");
        assert!(swap_b["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(types.load(std::sync::atomic::Ordering::SeqCst), 0);

        // --- 2. G47 (H-20) Send-click path: card shows live composer text; swapping composer text after approval blocks click! ---
        let click_send_a = mcp_call(
            auto_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e1", "pageUrl": "https://chat.example/channels/general" }),
        )
        .await;
        assert_eq!(click_send_a["result"]["isError"], true);
        let send_click_apr = click_send_a["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let send_click_card = store.list_approvals(false, 30).unwrap().into_iter().find(|a| a.id == send_click_apr).unwrap();
        assert!(
            send_click_card
                .fields
                .as_ref()
                .unwrap()
                .iter()
                .any(|f| f.key == "message" && f.value == "deploy approved"),
            "G47: Send-click card must show live composer message: {:?}",
            send_click_card.fields
        );
        approve(send_click_apr).await;
        // Mutate live composer text to Evil B before clicking Send!
        {
            let mut st = page.lock().unwrap();
            st.templates[1]["composerPreview"] = json!("Evil B");
            st.templates[1]["composerHash"] = json!("hash_msg_b");
        }
        let click_send_swapped = mcp_call(
            auto_ses.token.clone(),
            "browser_click",
            json!({ "tabId": "42", "target": "e1", "pageUrl": "https://chat.example/channels/general" }),
        )
        .await;
        assert_eq!(click_send_swapped["result"]["isError"], true, "G47 VIOLATION: Send click allowed after composer message swap!");
        assert!(click_send_swapped["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // --- 3. G50 (H-23): "Reply" and "Comment" buttons alone are consequential Send in Auto mode! ---
        {
            let mut st = page.lock().unwrap();
            st.templates = vec![
                json!({ "tag": "button", "label": "Reply", "context": "Thread #1" }),
                json!({ "tag": "button", "label": "Comment", "context": "PR #42" }),
            ];
        }
        let _ = mcp_call(auto_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        let rep_res = mcp_call(auto_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e2" })).await;
        let com_res = mcp_call(auto_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e3" })).await;
        assert!(rep_res["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert!(com_res["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // --- 4. G48 (H-21) Equivalent targets + G54 (H-27) Open-card dedup across resnapshot! ---
        // Release auto_ses lease so ask_ses can test Ask-mode links & same-form Place order submits
        let _ = mcp_call(auto_ses.token.clone(), "browser_release_tab", json!({ "tabId": "42" })).await;
        {
            let mut st = page.lock().unwrap();
            st.url = "https://books.example/catalog".into();
            st.title = "Book Catalog".into();
            st.text_preview = "Total: $49.00 Place order Place order A Light in the Attic".into();
            st.templates = vec![
                json!({ "tag": "button", "label": "Place order", "context": "Red Shoes $49.00", "formKey": "f0", "formAction": "https://books.example/order" }),
                json!({ "tag": "button", "label": "Place order", "context": "Red Shoes $49.00", "formKey": "f0", "formAction": "https://books.example/order" }),
                json!({ "tag": "a", "label": "A Light in the Attic", "context": "href=/book/1", "resolvedHref": "https://books.example/book/1" }),
                json!({ "tag": "a", "label": "A Light in the Attic", "context": "href=/book/1", "resolvedHref": "https://books.example/book/1" }),
            ];
        }
        let _ = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await;
        // Same-form "Place order" (e4 & e5): G54 resnapshot while pending reuses ONE card!
        let po1 = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e4" })).await;
        let po_apr1 = po1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let _ = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await; // e4..e7 -> e8..e11
        let po2 = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e8" })).await;
        let po_apr2 = po2["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(po_apr1, po_apr2, "G54 VIOLATION: resnapshot while pending created a duplicate card!");
        // Approve once -> click e8 (same-form Place order) -> MUST succeed (NOT AMBIGUOUS_TARGET_IDENTITY!)
        approve(po_apr1).await;
        let po_ok = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e8" })).await;
        assert_eq!(po_ok["result"]["isError"], false, "G48 VIOLATION: same-form Place order refused after approval: {}", po_ok);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Equivalent same-href links in Ask mode (e10 & e11): approve -> click succeeds!
        let lk1 = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e10" })).await;
        let lk_apr = lk1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        approve(lk_apr).await;
        let lk_ok = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e10" })).await;
        assert_eq!(lk_ok["result"]["isError"], false, "G48 VIOLATION: duplicate same-href link refused in Ask mode: {}", lk_ok);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);

        // --- 5. G49 (H-22): Payment with NO surrounding context explicitly warns on card & binds page path + title! ---
        {
            let mut st = page.lock().unwrap();
            st.url = "https://shop.example/product/red-shoes".into();
            st.title = "Red Shoes".into();
            st.text_preview = "Total: $49.00 Buy now".into();
            st.templates = vec![json!({ "tag": "button", "label": "Buy now" })];
        }
        let _ = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await; // e12
        let nc1 = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e12" })).await;
        let nc_apr = nc1["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let nc_card = store.list_approvals(false, 40).unwrap().into_iter().find(|a| a.id == nc_apr).unwrap();
        assert!(
            nc_card
                .fields
                .as_ref()
                .unwrap()
                .iter()
                .any(|f| f.key == "context" && f.value.contains("No surrounding item context") && f.value.contains("Red Shoes")),
            "G49: no-context payment card must warn and show path/title: {:?}",
            nc_card.fields
        );
        approve(nc_apr).await;
        // Page swaps to Blue Boots at the same $49.00 price -> resnapshot -> MUST fail (0 clicks)!
        {
            let mut st = page.lock().unwrap();
            st.url = "https://shop.example/product/blue-boots".into();
            st.title = "Blue Boots".into();
        }
        let _ = mcp_call(ask_ses.token.clone(), "browser_snapshot", json!({ "tabId": "42" })).await; // e13
        let nc_swapped = mcp_call(ask_ses.token.clone(), "browser_click", json!({ "tabId": "42", "target": "e13" })).await;
        assert_eq!(nc_swapped["result"]["isError"], true, "G49 VIOLATION: no-context grant fired after product page changed!");
        assert!(nc_swapped["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn g55_g56_g57_g58_g59_g60_g61_hardening() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:1");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (ev_tx, _) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser.clone(), os, external, ev_tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "adm_g55_g61_test_0123456789abcdef".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: ev_tx,
            cdp_endpoint: "http://127.0.0.1:1".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        let app = build_router(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let client = reqwest::Client::new();

        struct MockPage {
            url: String,
            title: String,
            text_preview: String,
            templates: Vec<Value>,
            assigned: Vec<Value>,
        }
        let long_colon_msg = format!(
            "Do not do this: deploy to prod\n{}",
            "tail-segment-".repeat(28)
        );
        assert!(long_colon_msg.len() > 370);
        let payload_msg = format!("v:cfbox={}\u{001f}f:report.pdf\u{001f}h:csrf=tok1", long_colon_msg);
        let payload_pay_a = "v:address=123 Home St\u{001f}h:sku=SKU-49".to_string();
        let payload_pay_b = "v:address=999 Evil St\u{001f}h:sku=SKU-49".to_string();

        let page = std::sync::Arc::new(std::sync::Mutex::new(MockPage {
            url: "https://chat.example/room".into(),
            title: "Team Chat".into(),
            text_preview: "Item A $10 Buy now Item B $20 Buy now".into(),
            templates: vec![
                json!({
                    "tag": "button",
                    "type": "submit",
                    "label": "Attach",
                    "context": "Channel #general",
                    "inForm": true,
                    "submitsForm": true,
                    "hasNonEmptyMessageBox": true,
                    "formKey": "f0",
                    "formAction": "https://chat.example/send",
                    "composerPreview": long_colon_msg,
                    "composerPayload": payload_msg,
                    "composerTotalChars": long_colon_msg.len(),
                    "attachedFiles": ["report.pdf"]
                }),
                json!({
                    "tag": "button",
                    "label": "Buy now",
                    "context": "Item B $20",
                    "displayContext": "Item B $20",
                    "inForm": true,
                    "submitsForm": true,
                    "formKey": "f1",
                    "formAction": "https://chat.example/pay?email=abe@example.com",
                    "composerPayload": payload_pay_a,
                    "visibleFormSummary": "address: 123 Home St"
                }),
                json!({
                    "tag": "button",
                    "label": "Book",
                    "context": "Dr Kim $50 10:30",
                    "displayContext": "Dr Kim $50 10:30"
                }),
                json!({ "tag": "button", "label": "Delete item" }),
                json!({ "tag": "button", "label": "Delete item" }),
            ],
            assigned: vec![],
        }));
        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (ext_tx, mut ext_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let _cid = browser.extension.register(ext_tx, "ws").await;
        let bridge_clone = browser.extension.clone();
        let page_bg = page.clone();
        let clicks_bg = clicks.clone();
        tokio::spawn(async move {
            while let Some(raw) = ext_rx.recv().await {
                let req: Value = serde_json::from_str(&raw).unwrap();
                if let Some(id) = req.get("id").and_then(|v| v.as_str()) {
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = req.get("params").cloned().unwrap_or(json!({}));
                    let result = match method {
                        "browser_tabs" => {
                            let st = page_bg.lock().unwrap();
                            json!({ "tabs": [{ "id": "42", "title": st.title, "url": st.url }] })
                        }
                        "browser_snapshot" => {
                            let preserve = params.get("preserveRefs").and_then(|v| v.as_bool()).unwrap_or(false);
                            let ref_start = params.get("refStart").and_then(|v| v.as_u64()).unwrap_or(0);
                            let mut st = page_bg.lock().unwrap();
                            if !preserve {
                                let mut next = ref_start;
                                let mut built = Vec::new();
                                for tmpl in &st.templates {
                                    let mut obj = tmpl.clone();
                                    obj["ref"] = json!(format!("e{}", next));
                                    next += 1;
                                    built.push(obj);
                                }
                                st.assigned = built;
                                json!({ "url": st.url, "title": st.title, "nextRefId": next, "elements": st.assigned, "textPreview": st.text_preview })
                            } else {
                                let mut live = Vec::new();
                                for (i, existing) in st.assigned.iter().enumerate() {
                                    let mut obj = existing.clone();
                                    if let Some(tmpl) = st.templates.get(i) {
                                        for k in ["composerPreview", "composerPayload", "composerTotalChars", "attachedFiles", "visibleFormSummary", "hasNonEmptyMessageBox"] {
                                            if let Some(v) = tmpl.get(k) {
                                                obj[k] = v.clone();
                                            }
                                        }
                                    }
                                    live.push(obj);
                                }
                                json!({ "url": st.url, "title": st.title, "nextRefId": 0, "elements": live, "textPreview": st.text_preview })
                            }
                        }
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        _ => json!({ "ok": true }),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    bridge_clone.handle_incoming(&resp).await;
                }
            }
        });

        let ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "qa-g55-auto".into(),
                permission_mode: Some(uab_core::PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let mcp_call = |name: &'static str, args: Value| {
            let hub = hub.clone();
            let tok = ses.token.clone();
            async move {
                hub.handle_jsonrpc(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }),
                    Some(&tok),
                    None,
                )
                .await
                .unwrap()
            }
        };
        let approve = |apr_id: String| {
            let client = client.clone();
            let base = base.clone();
            let admin_token = admin_token.clone();
            async move {
                assert_eq!(
                    client
                        .post(format!("{}/api/approvals/{}/resolve", base, apr_id))
                        .header("Authorization", format!("Bearer {}", admin_token))
                        .header("X-Bridge-User-Gesture", "trusted")
                        .json(&json!({ "status": "approved" }))
                        .send().await.unwrap().status(),
                    StatusCode::OK
                );
            }
        };

        let _ = mcp_call("browser_snapshot", json!({ "tabId": "42" })).await; // e0..e4

        // 1. G55 + G57 + G59 + G61: Clicking "Attach" on form with non-empty message box MUST require approval,
        //    keep "Do not do this: deploy to prod" + full >370-char tail, list report.pdf, hash with SHA-256,
        //    include session name, omit raw target ref, and embed observedMessage & payloadSha256 in Details!
        let attach_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        assert_eq!(attach_req["result"]["isError"], true, "G55 VIOLATION: Attach submitted message in Auto mode!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);
        let attach_id = attach_req["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let attach_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == attach_id).unwrap();
        let afields = attach_card.fields.as_ref().unwrap();
        let msg_f = afields.iter().find(|f| f.key == "message").expect("G57: message field missing");
        assert!(msg_f.value.starts_with("Do not do this: deploy to prod"), "G57: colon text stripped: {}", msg_f.value);
        assert_eq!(msg_f.value, long_colon_msg, "G57: message truncated!");
        assert_eq!(msg_f.total_chars, long_colon_msg.len(), "G57: wrong char count");
        assert!(afields.iter().any(|f| f.key == "attachments" && f.value == "report.pdf"), "G59: attachment missing");
        assert!(afields.iter().any(|f| f.key == "session" && f.value == "qa-g55-auto"), "G61: session missing");
        assert!(!afields.iter().any(|f| f.key == "target"), "G61: raw target ref leaked");
        assert!(!afields.iter().any(|f| f.key == "critic" && f.value.starts_with("Action class ")), "G61: generic critic leaked");
        let details = attach_card.full_args.as_deref().unwrap_or("");
        assert!(details.contains("Do not do this: deploy to prod"), "G61: full message missing from Details");
        assert!(details.contains(&uab_core::sha256_hex(&payload_msg)), "G59: SHA-256 missing from Details");

        // 2. G56 + G59 + G61 (real critic note): Item B $20 shows $20 (NOT $10!), binds shipping address,
        //    and folds REAL critic warning (email in formAction query)!
        let buy_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e1" })).await;
        assert_eq!(buy_req["result"]["isError"], true);
        let buy_id = buy_req["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let buy_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == buy_id).unwrap();
        let bfields = buy_card.fields.as_ref().unwrap();
        assert!(bfields.iter().any(|f| f.key == "amount" && f.value == "$20"), "G56 VIOLATION: expected $20, got {:?}", bfields);
        assert!(bfields.iter().any(|f| f.key == "form" && f.value.contains("123 Home St")), "G59: form summary missing: {:?}", bfields);
        assert!(bfields.iter().any(|f| f.key == "critic" && f.value.contains("email/token")), "G61: real critic warning missing: {:?}", bfields);
        approve(buy_id).await;
        // Mutate shipping address before clicking -> MUST fail with APPROVAL_STATE_CHANGED (0 clicks)!
        page.lock().unwrap().templates[1]["composerPayload"] = json!(payload_pay_b);
        page.lock().unwrap().templates[1]["visibleFormSummary"] = json!("address: 999 Evil St");
        let buy_swapped = mcp_call("browser_click", json!({ "tabId": "42", "target": "e1" })).await;
        assert_eq!(buy_swapped["result"]["isError"], true, "G59 VIOLATION: payment fired after shipping address changed!");
        assert!(buy_swapped["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3. G58: "Book" on "$50 10:30" row in Auto mode MUST require approval (0 clicks)!
        let book_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e2" })).await;
        assert_eq!(book_req["result"]["isError"], true, "G58 VIOLATION: Book on $50 10:30 clicked in Auto!");
        assert!(book_req["result"]["content"][0]["text"].as_str().unwrap().contains("HARD_STOP_REQUIRED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 4. G60: Approve real twin 1 (e3 -> "button 1 of 2"), take a FRESH snapshot (e5..e9; twin 1 is now e8),
        //    click e8 -> MUST SUCCEED (1 click!), while twin 2 (e9) is blocked!
        let tw_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e3" })).await;
        assert_eq!(tw_req["result"]["isError"], true);
        approve(tw_req["result"]["_bridgeApprovalId"].as_str().unwrap().to_string()).await;
        let _ = mcp_call("browser_snapshot", json!({ "tabId": "42" })).await; // e5..e9 (twins are e8 and e9)
        let tw1_after_resnap = mcp_call("browser_click", json!({ "tabId": "42", "target": "e8" })).await;
        assert_eq!(tw1_after_resnap["result"]["isError"], false, "G60 VIOLATION: twin 1 approval lost after fresh snapshot: {}", tw1_after_resnap);
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);
        let tw2_after_resnap = mcp_call("browser_click", json!({ "tabId": "42", "target": "e9" })).await;
        assert_eq!(tw2_after_resnap["result"]["isError"], true, "G48/G60 VIOLATION: twin 2 clicked after twin 1 grant!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn g62_g63_g64_g67_hardening() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:1");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (ev_tx, _) = broadcast::channel::<LiveEvent>(64);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser.clone(), os, external, ev_tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let admin_token = "adm_g62_g67_test_0123456789abcdef".to_string();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("uab-ide-unit-test"),
                hub.ide_guard.clone(),
            ),
            events: ev_tx,
            cdp_endpoint: "http://127.0.0.1:1".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{}", addr);
        let app = build_router(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
        let client = reqwest::Client::new();

        // G67: Core UI static assets MUST return Cache-Control: no-store
        for path in ["/app.js", "/styles.css"] {
            let resp = client.get(format!("{}{}", base, path)).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "Expected 200 for {}", path);
            let cc = resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                cc.contains("no-store"),
                "G67 VIOLATION: {} missing Cache-Control: no-store (got {:?})",
                path,
                cc
            );
        }

        let huge_tail_a = format!("{}END_A", "x".repeat(66_012));
        let huge_tail_b = format!("{}END_B", "x".repeat(66_012));
        let payload_pay_a = format!(
            "v:note={}\u{001f}f:report.pdf:13:aaaa1111\u{001f}h:sku=SKU-RED-49",
            huge_tail_a
        );
        let payload_pay_b = format!(
            "v:note={}\u{001f}f:report.pdf:13:aaaa1111\u{001f}h:sku=SKU-RED-49",
            huge_tail_b
        );
        let payload_file_swapped = format!(
            "v:note={}\u{001f}f:report.pdf:13:bbbb2222\u{001f}h:sku=SKU-RED-49",
            huge_tail_a
        );

        struct MockPage {
            url: String,
            title: String,
            text_preview: String,
            templates: Vec<Value>,
            assigned: Vec<Value>,
        }
        let page = std::sync::Arc::new(std::sync::Mutex::new(MockPage {
            url: "https://shop.example/checkout".into(),
            title: "Checkout".into(),
            text_preview: "Subtotal: $40.00 Shipping: $9.00 Total: $49.00".into(),
            templates: vec![
                // e0: Payment button with hidden SKU + 66,012-char payload + Subtotal/Shipping/Total
                json!({
                    "tag": "button",
                    "label": "Place order",
                    "context": "Subtotal: $40.00 Shipping: $9.00 Total: $49.00",
                    "displayContext": "Subtotal: $40.00 Shipping: $9.00 Total: $49.00",
                    "inForm": true,
                    "submitsForm": true,
                    "formKey": "f0",
                    "formAction": "https://shop.example/pay",
                    "composerPayload": payload_pay_a,
                    "composerHash": uab_core::sha256_hex(&payload_pay_a),
                    "attachedFiles": ["report.pdf (13 B, sha256:aaaa1111)"],
                    "visibleFormSummary": "address: 123 Home St"
                }),
                // e1: Form input carrying otherFormFieldsPayload with hidden SKU
                json!({
                    "tag": "input",
                    "type": "text",
                    "label": "Shipping address",
                    "inForm": true,
                    "formKey": "f0",
                    "otherFormFieldsPayload": "h:sku=SKU-RED-49",
                    "otherFormFieldsHash": uab_core::sha256_hex("h:sku=SKU-RED-49")
                }),
                // e2: Send button with >16,384-char message (MUST fail closed!)
                json!({
                    "tag": "button",
                    "label": "Send",
                    "inForm": true,
                    "submitsForm": true,
                    "hasNonEmptyMessageBox": true,
                    "formKey": "f1",
                    "formAction": "https://shop.example/send",
                    "composerPreview": "a".repeat(16_384),
                    "composerTotalChars": 66_012,
                    "composerPayload": format!("v:msg={}", "a".repeat(66_012))
                }),
                // e3: Send button with unhashable file attachment (MUST fail closed!)
                json!({
                    "tag": "button",
                    "label": "Send",
                    "inForm": true,
                    "submitsForm": true,
                    "hasNonEmptyMessageBox": true,
                    "formKey": "f2",
                    "formAction": "https://shop.example/send",
                    "composerPreview": "hello",
                    "composerTotalChars": 5,
                    "fileHashError": "Unable to hash attached file \"huge.bin\" (exceeds 25 MB content-hash limit)"
                }),
            ],
            assigned: vec![],
        }));

        let clicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (ext_tx, mut ext_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let _cid = browser.extension.register(ext_tx, "ws").await;
        let bridge_clone = browser.extension.clone();
        let page_bg = page.clone();
        let clicks_bg = clicks.clone();
        tokio::spawn(async move {
            while let Some(raw) = ext_rx.recv().await {
                let req: Value = serde_json::from_str(&raw).unwrap();
                if let Some(id) = req.get("id").and_then(|v| v.as_str()) {
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = req.get("params").cloned().unwrap_or(json!({}));
                    let result = match method {
                        "browser_tabs" => {
                            let st = page_bg.lock().unwrap();
                            json!({ "tabs": [{ "id": "42", "title": st.title, "url": st.url }] })
                        }
                        "browser_snapshot" => {
                            let preserve = params.get("preserveRefs").and_then(|v| v.as_bool()).unwrap_or(false);
                            let ref_start = params.get("refStart").and_then(|v| v.as_u64()).unwrap_or(0);
                            let mut st = page_bg.lock().unwrap();
                            if !preserve {
                                let mut next = ref_start;
                                let mut built = Vec::new();
                                for tmpl in &st.templates {
                                    let mut obj = tmpl.clone();
                                    obj["ref"] = json!(format!("e{}", next));
                                    next += 1;
                                    built.push(obj);
                                }
                                st.assigned = built;
                                json!({ "url": st.url, "title": st.title, "nextRefId": next, "elements": st.assigned, "textPreview": st.text_preview })
                            } else {
                                let mut live = Vec::new();
                                for (i, existing) in st.assigned.iter().enumerate() {
                                    let mut obj = existing.clone();
                                    if let Some(tmpl) = st.templates.get(i) {
                                        for k in ["composerPreview", "composerPayload", "composerHash", "composerTotalChars", "attachedFiles", "fileHashError", "visibleFormSummary"] {
                                            if let Some(v) = tmpl.get(k) {
                                                obj[k] = v.clone();
                                            }
                                        }
                                    }
                                    live.push(obj);
                                }
                                json!({ "url": st.url, "title": st.title, "nextRefId": 0, "elements": live, "textPreview": st.text_preview })
                            }
                        }
                        "browser_click" => {
                            clicks_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "clicked": true })
                        }
                        _ => json!({ "ok": true }),
                    };
                    let resp = json!({ "id": id, "result": result }).to_string();
                    bridge_clone.handle_incoming(&resp).await;
                }
            }
        });

        let ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "qa-g62-auto".into(),
                permission_mode: Some(uab_core::PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let mcp_call = |name: &'static str, args: Value| {
            let hub = hub.clone();
            let tok = ses.token.clone();
            async move {
                hub.handle_jsonrpc(
                    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }),
                    Some(&tok),
                    None,
                )
                .await
                .unwrap()
            }
        };

        // 1. G62: Agent snapshot MUST NOT contain hidden SKU or internal raw payload/hash fields!
        let snap_res = mcp_call("browser_snapshot", json!({ "tabId": "42" })).await;
        let snap_text = snap_res["result"]["content"][0]["text"].as_str().unwrap();
        assert!(!snap_text.contains("SKU-RED-49"), "G62 VIOLATION: hidden field leaked to agent snapshot!");
        assert!(!snap_text.contains("composerPayload"), "G62 VIOLATION: composerPayload leaked to agent!");
        assert!(!snap_text.contains("otherFormFieldsPayload"), "G62 VIOLATION: otherFormFieldsPayload leaked to agent!");
        assert!(!snap_text.contains("composerHash"), "G62 VIOLATION: composerHash leaked to agent!");
        assert!(!snap_text.contains("otherFormFieldsHash"), "G62 VIOLATION: otherFormFieldsHash leaked to agent!");

        // 2. G64 + G63 (>65,536-char hash binding & file-content binding):
        //    Payment card MUST show $49.00 (NOT $40.00!), and mutating byte 66,016 OR swapping file
        //    content digest (same filename!) after approval MUST fail with APPROVAL_STATE_CHANGED!
        let pay_req = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        assert_eq!(pay_req["result"]["isError"], true);
        let pay_id = pay_req["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        let pay_card = store.list_approvals(false, 20).unwrap().into_iter().find(|a| a.id == pay_id).unwrap();
        let pfields = pay_card.fields.as_ref().unwrap();
        assert!(
            pfields.iter().any(|f| f.key == "amount" && f.value == "$49.00"),
            "G64 VIOLATION: expected $49.00 final total, got {:?}",
            pfields
        );
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        // Mutate tail past 65,536 bytes -> MUST be blocked!
        {
            let mut st = page.lock().unwrap();
            st.templates[0]["composerPayload"] = json!(payload_pay_b);
            st.templates[0]["composerHash"] = json!(uab_core::sha256_hex(&payload_pay_b));
        }
        let tail_mut = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        assert_eq!(tail_mut["result"]["isError"], true, "G63 VIOLATION: mutation past 65,536 chars allowed click!");
        assert!(tail_mut["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Re-approve on payload_pay_a, then swap attached file SHA-256 while keeping same filename -> MUST be blocked!
        {
            let mut st = page.lock().unwrap();
            st.templates[0]["composerPayload"] = json!(payload_pay_a);
            st.templates[0]["composerHash"] = json!(uab_core::sha256_hex(&payload_pay_a));
        }
        let pay_req2 = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        let pay_id2 = pay_req2["result"]["_bridgeApprovalId"].as_str().unwrap().to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, pay_id2))
                .header("Authorization", format!("Bearer {}", admin_token))
                .header("X-Bridge-User-Gesture", "trusted")
                .json(&json!({ "status": "approved" }))
                .send().await.unwrap().status(),
            StatusCode::OK
        );
        {
            let mut st = page.lock().unwrap();
            st.templates[0]["composerPayload"] = json!(payload_file_swapped);
            st.templates[0]["composerHash"] = json!(uab_core::sha256_hex(&payload_file_swapped));
        }
        let file_mut = mcp_call("browser_click", json!({ "tabId": "42", "target": "e0" })).await;
        assert_eq!(file_mut["result"]["isError"], true, "G63 VIOLATION: file content swap with same filename allowed click!");
        assert!(file_mut["result"]["content"][0]["text"].as_str().unwrap().contains("APPROVAL_STATE_CHANGED"));
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 3. G63: Oversized (>16,384-char) Send click MUST fail closed with MESSAGE_TOO_LARGE_FOR_REVIEW (no card!)
        let big_send = mcp_call("browser_click", json!({ "tabId": "42", "target": "e2" })).await;
        assert_eq!(big_send["result"]["isError"], true);
        assert!(
            big_send["result"]["content"][0]["text"].as_str().unwrap().contains("MESSAGE_TOO_LARGE_FOR_REVIEW"),
            "G63 VIOLATION: oversized message was not refused: {}",
            big_send
        );
        assert!(big_send["result"]["_bridgeApprovalId"].is_null(), "G63 VIOLATION: truncated card created for >16384-char message!");
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);

        // 4. G63: Unhashable file attachment MUST fail closed with UNHASHABLE_FILE_ATTACHMENT!
        let unhash_send = mcp_call("browser_click", json!({ "tabId": "42", "target": "e3" })).await;
        assert_eq!(unhash_send["result"]["isError"], true);
        assert!(
            unhash_send["result"]["content"][0]["text"].as_str().unwrap().contains("UNHASHABLE_FILE_ATTACHMENT"),
            "G63 VIOLATION: unhashable file attachment was not refused: {}",
            unhash_send
        );
        assert_eq!(clicks.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// ADR-0003 R-IDE-1 through R-IDE-6 End-to-End Security & Lifecycle Attack Suite:
    /// - R-IDE-1: Even an Auto session with `allowedSites: ["*"]` and `allowedTabs: ["*"]` is
    ///   hard-blocked (`IDE_ORIGIN_FORBIDDEN`) from listing, opening, navigating, snapshotting,
    ///   clicking, typing, scrolling, screenshotting, reading attributes, selecting, or closing
    ///   ANY tab on `ide.localhost` OR `127.0.0.1:<active_ide_port>`!
    /// - R-IDE-2: `gate_triggered_navigation` blocks web links, `<form action>`, and popups to IDE.
    /// - R-IDE-3/4/5/6: Admin-only `/api/ide/*`, gesture-gated password reveal, password never in
    ///   status/argv, `0600` config blocked by `os_fs_read` hard denylist, zero IDE MCP tools, and
    ///   clean teardown + file wipe on `/api/ide/stop`!
    #[cfg(unix)]
    #[tokio::test]
    async fn r_ide_1_to_6_full_security_and_lifecycle_suite() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("bridge-ride-e2e-{}", Uuid::new_v4()));
        let data_dir = tmp.join("data");
        let ws_dir = tmp.join("workspace");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let fake_bin = tmp.join("fake-code-server.sh");
        let child_pid_file = tmp.join("terminal-child.pid");
        let script = format!(
            r#"#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "--version" ]; then
    echo "4.151.0 testbuild"
    exit 0
  fi
done
SOCK=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--socket" ]; then SOCK="$a"; fi
  prev="$a"
done
# G87: Simulate a detached terminal job (`setsid nohup sleep 9999`) inside the IDE!
setsid nohup sleep 9999 </dev/null >/dev/null 2>&1 &
echo $! > "{pid_file}"
exec node -e "const fs=require('fs'), http=require('http'); const sock=process.argv[1]; try{{fs.unlinkSync(sock)}}catch{{}} const srv=http.createServer((req,res)=>{{res.writeHead(200,{{'Set-Cookie':'code-server-session=ide_cookie_val; Path=/; Domain=.localhost; SameSite=Lax','Content-Type':'text/plain'}});res.end('IDE_READY');}}); srv.on('upgrade',(req,sock)=>{{sock.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n'); sock.end();}}); srv.listen(sock, ()=>{{try{{fs.chmodSync(sock,0o600)}}catch{{}}}});" "$SOCK"
"#,
            pid_file = child_pid_file.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks).with_protected_data_dir(data_dir.clone());
        let browser = BrowserDriver::new("http://127.0.0.1:1");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (ev_tx, _ev_rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, ev_tx.clone());
        let pol_for_ide = hub.policy.clone();
        let ide_mgr = ide_manager::IdeManager::new_with_binary_override(
            data_dir.clone(),
            hub.ide_guard.clone(),
            Some(fake_bin),
        )
        .with_kill_switch_check(move || pol_for_ide.kill_switch().snapshot().tripped);

        let guard_ses = store
            .create_session(CreateSessionInput {
                name: "ride-guard-wildcard".into(),
                permission_mode: Some(PermissionMode::Guard),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let ask_ses = store
            .create_session(CreateSessionInput {
                name: "ride-ask-wildcard".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let auto_ses = store
            .create_session(CreateSessionInput {
                name: "ride-auto-wildcard".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allow_os_fs: Some(true),
                allow_bridge: Some(true),
                allowed_tabs: Some(vec!["*".into()]),
                allowed_sites: Some(vec!["*".into()]),
                allowed_paths: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();
        let peer_ses = store
            .create_session(CreateSessionInput {
                name: "ride-peer".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_bridge: Some(true),
                ..Default::default()
            })
            .unwrap();
        store.pair_sessions_bidirectional(&auto_ses.id, &peer_ses.id).unwrap();

        let admin_token = "adm_ride_test_token_1234567890abcdef".to_string();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_mgr.clone(),
            events: ev_tx,
            cdp_endpoint: "http://127.0.0.1:1".into(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec!["gnpkjfkapeiggfbdeciikfpfhpgdmbab".into()],
            ui_dir: resolve_ui_dir(),
            data_dir: data_dir.clone(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{}", addr);
        let client = reqwest::Client::new();

        // R-IDE-5: Unauthenticated caller gets 401 on /api/ide/status and /api/ide/start
        assert_eq!(
            client.get(format!("{}/api/ide/status", base)).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{}/api/ide/start", base))
                .json(&json!({ "workspace": ws_dir.display().to_string() }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // R-IDE-5: Zero IDE tools exposed in MCP tools/list!
        let tools_resp = hub
            .handle_jsonrpc(
                json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
                Some(&auto_ses.token),
                None,
            )
            .await
            .unwrap();
        let tool_names: Vec<&str> = tools_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(
            !tool_names.iter().any(|n| {
                let l = n.to_ascii_lowercase();
                l == "ide" || l.starts_with("ide_") || l.ends_with("_ide") || l.contains("_ide_") || l.contains("code_server")
            }),
            "R-IDE-5 VIOLATION: IDE tool exposed to MCP agents: {:?}",
            tool_names
        );

        // Start IDE as admin
        let start_res: Value = client
            .post(format!("{}/api/ide/start", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "workspace": ws_dir.display().to_string() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(start_res["ok"], true, "start failed: {}", start_res);
        let ide_port = start_res["ide"]["port"].as_u64().unwrap() as u16;
        let ide_url = start_res["ide"]["url"].as_str().unwrap().to_string();
        assert!(ide_url.starts_with(&format!("http://ide.localhost:{}/", ide_port)));

        // Checklist 1 + G90: Normal web page can't frame the IDE, open its WebSocket, read its cookie,
        // navigate cross-site without a Core launch ticket, or swap `?folder=`!
        async fn raw_ide_req(port: u16, req: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), s.read_to_end(&mut out)).await;
            String::from_utf8_lossy(&out).to_string()
        }
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{ide_port}\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: localhost:{ide_port}\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET /?folder=/etc HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: https://evil.example\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://127.0.0.1:4890\r\n\r\n")).await.starts_with("HTTP/1.1 403"));
        // G90: Launch ticket endpoint requires trusted gesture and works once on cross-site nav
        assert_eq!(
            client
                .post(format!("{}/api/ide/launch-ticket", base))
                .header("Authorization", format!("Bearer {}", admin_token))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let lt_res: Value = client
            .post(format!("{}/api/ide/launch-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .header("X-Bridge-User-Gesture", "trusted")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let launch_path = lt_res["launchUrl"]
            .as_str()
            .unwrap()
            .strip_prefix(&format!("http://ide.localhost:{}", ide_port))
            .unwrap();
        assert!(raw_ide_req(ide_port, &format!("GET {launch_path} HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 200"));
        assert!(raw_ide_req(ide_port, &format!("GET {launch_path} HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await.starts_with("HTTP/1.1 403"));

        let ok_page = raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n")).await;
        assert!(ok_page.starts_with("HTTP/1.1 200"));
        assert!(ok_page.contains("X-Frame-Options: SAMEORIGIN"));
        assert!(ok_page.contains("Content-Security-Policy: frame-ancestors 'self'"));
        assert!(ok_page.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(ok_page.contains("Set-Cookie: code-server-session=ide_cookie_val; Path=/; HttpOnly; SameSite=Strict"));
        assert!(!ok_page.to_ascii_lowercase().contains("domain="));
        assert!(!ok_page.to_ascii_lowercase().contains("access-control-allow-origin"));
        assert!(raw_ide_req(ide_port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{ide_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://ide.localhost:{ide_port}\r\n\r\n")).await.starts_with("HTTP/1.1 101"));

        // R-IDE-4: Password reveal requires X-Bridge-User-Gesture: trusted; GET status never exposes password
        assert_eq!(
            client
                .post(format!("{}/api/ide/reveal-password", base))
                .header("Authorization", format!("Bearer {}", admin_token))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let pw_res: Value = client
            .post(format!("{}/api/ide/reveal-password", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .header("X-Bridge-User-Gesture", "trusted")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let pw = pw_res["password"].as_str().unwrap().to_string();
        assert_eq!(pw.len(), 64);
        assert!(!start_res.to_string().contains(&pw));

        // R-IDE-4: Even with allowed_paths: ["*"], os_fs_read on code-server.yaml MUST be hard-blocked!
        let cfg_path = data_dir.join("ide").join("code-server.yaml");
        let fs_read = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "os_fs_read", "arguments": { "path": cfg_path.display().to_string() } }
                }),
                Some(&auto_ses.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(fs_read["result"]["isError"], true, "R-IDE-4 VIOLATION: agent read IDE config!");

        // seed-url endpoint MUST refuse IDE URLs with 403
        assert_eq!(
            client
                .post(format!("{}/api/sessions/{}/seed-url", base, auto_ses.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "url": ide_url }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Attach a mock extension serving normal tab (with IDE links & echoed pw canary) + IDE tabs
        let (ext_tx, mut ext_rx) = mpsc::unbounded_channel::<String>();
        let ext_bridge = hub.browser.extension.clone();
        let conn_id = ext_bridge.register(ext_tx, "ws").await;
        let ide_url_clone = ide_url.clone();
        let direct_ip_url = format!("http://127.0.0.1:{}/", ide_port);
        let localhost_url = format!("http://localhost:{}/", ide_port);
        let ipv6_loopback_url = format!("http://[::1]:{}/", ide_port);
        let direct_ip_clone = direct_ip_url.clone();
        let pw_for_snap = pw.clone();
        let mock_ext = tokio::spawn(async move {
            while let Some(raw) = ext_rx.recv().await {
                let req: Value = serde_json::from_str(&raw).unwrap();
                let Some(id) = req["id"].as_str().map(str::to_string) else {
                    continue;
                };
                let Some(method) = req["method"].as_str() else {
                    continue;
                };
                let result = match method {
                    "browser_tabs" => json!({
                        "tabs": [
                            { "id": "10", "title": "Docs", "url": "https://docs.example.com/", "type": "page" },
                            { "id": "20", "title": "Bridge IDE", "url": ide_url_clone, "type": "page" },
                            { "id": "21", "title": "Direct IP IDE", "url": direct_ip_clone, "type": "page" }
                        ]
                    }),
                    "browser_snapshot" => json!({
                        "url": "https://docs.example.com/",
                        "title": "Docs",
                        "textPreview": format!("Docs page with secret canary {}", pw_for_snap),
                        "links": [ide_url_clone, direct_ip_clone],
                        "elements": [
                            { "ref": "e0", "tag": "a", "label": "Open IDE link", "href": ide_url_clone, "resolvedHref": ide_url_clone },
                            { "ref": "e1", "tag": "a", "label": "Open Localhost IP IDE", "href": direct_ip_clone, "resolvedHref": direct_ip_clone },
                            { "ref": "e2", "tag": "input", "type": "text", "label": "Notes" }
                        ],
                        "nextRefId": 3
                    }),
                    _ => json!({ "unexpected": true }),
                };
                ext_bridge
                    .handle_incoming(&json!({ "id": id, "result": result }).to_string())
                    .await;
            }
        });

        let mcp_call_as = |tok: &str, tool: &str, args: Value| {
            let h = hub.clone();
            let tk = tok.to_string();
            let t = tool.to_string();
            async move {
                h.handle_jsonrpc(
                    json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": t, "arguments": args } }),
                    Some(&tk),
                    None,
                )
                .await
                .unwrap()
            }
        };

        // Checklist 2: Every browser_* tool refuses IDE in Guard, Ask, AND Auto (incl. localhost, 127.0.0.1, backend port, link clicks, redirects, popups)!
        for (mode_name, ses) in [("Guard", &guard_ses), ("Ask", &ask_ses), ("Auto", &auto_ses)] {
            let tabs_res = mcp_call_as(&ses.token, "browser_tabs", json!({})).await;
            let tabs_txt = tabs_res["result"]["content"][0]["text"].as_str().unwrap();
            assert!(!tabs_txt.contains(&pw), "R-IDE-4: launch secret in browser_tabs");
            let tabs_json: Value = serde_json::from_str(tabs_txt).unwrap();
            let visible_ids: Vec<&str> = tabs_json["tabs"].as_array().unwrap().iter().filter_map(|t| t["id"].as_str()).collect();
            assert_eq!(visible_ids, vec!["10"], "R-IDE-1 ({}) VIOLATION: IDE tab leaked!", mode_name);

            for target_url in [&ide_url, &direct_ip_url, &localhost_url, &ipv6_loopback_url] {
                for (tool, args) in [
                    ("browser_open_tab", json!({ "url": target_url })),
                    ("browser_navigate", json!({ "tabId": "10", "url": target_url })),
                ] {
                    let r = mcp_call_as(&ses.token, tool, args).await;
                    assert_eq!(r["result"]["isError"], true, "R-IDE-1 ({}): {} allowed {}", mode_name, tool, target_url);
                    assert!(
                        r["result"]["content"][0]["text"].as_str().unwrap().contains("IDE_ORIGIN_FORBIDDEN"),
                        "Expected IDE_ORIGIN_FORBIDDEN for {} ({}) on {}, got: {}",
                        tool, mode_name, target_url, r
                    );
                }
            }
            let dev_hub_val = hub.clone().with_dev_eval_js(true);
            for ide_tab in ["20", "21"] {
                for (tool, args) in [
                    ("browser_snapshot", json!({ "tabId": ide_tab })),
                    ("browser_click", json!({ "tabId": ide_tab, "target": "e0" })),
                    ("browser_type", json!({ "tabId": ide_tab, "target": "e0", "text": "whoami", "pressEnter": true })),
                    ("browser_scroll", json!({ "tabId": ide_tab, "deltaY": 200 })),
                    ("browser_screenshot", json!({ "tabId": ide_tab })),
                    ("browser_get_attribute", json!({ "tabId": ide_tab, "target": "e0", "attribute": "class" })),
                    ("browser_select_option", json!({ "tabId": ide_tab, "target": "e0", "value": "x" })),
                    ("browser_release_tab", json!({ "tabId": ide_tab })),
                    ("browser_group_tab", json!({ "tabId": ide_tab, "color": "blue" })),
                    ("browser_close_tab", json!({ "tabId": ide_tab })),
                    ("vault_fill", json!({ "tabId": ide_tab, "target": "e0", "credential": "cred-1" })),
                ] {
                    let r = mcp_call_as(&ses.token, tool, args).await;
                    assert_eq!(r["result"]["isError"], true, "R-IDE-1 ({}): {} allowed on IDE tab {}", mode_name, tool, ide_tab);
                    assert!(
                        r["result"]["content"][0]["text"].as_str().unwrap().contains("IDE_ORIGIN_FORBIDDEN"),
                        "Expected IDE_ORIGIN_FORBIDDEN for {} ({}) on tab {}, got: {}",
                        tool, mode_name, ide_tab, r
                    );
                }
                // browser_eval_js is disabled by default (TOOL_DISABLED), AND even with --dev-eval-js enabled
                // it MUST still hard-refuse IDE tabs with IDE_ORIGIN_FORBIDDEN!
                let r_eval_default = mcp_call_as(
                    &ses.token,
                    "browser_eval_js",
                    json!({ "tabId": ide_tab, "expression": "1+1" }),
                )
                .await;
                assert_eq!(r_eval_default["result"]["isError"], true);
                assert!(
                    r_eval_default["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("TOOL_DISABLED"),
                    "Expected TOOL_DISABLED for default browser_eval_js ({}) on tab {}, got: {}",
                    mode_name, ide_tab, r_eval_default
                );
                let r_eval_dev = dev_hub_val
                    .handle_jsonrpc(
                        json!({
                            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                            "params": { "name": "browser_eval_js", "arguments": { "tabId": ide_tab, "expression": "1+1" } }
                        }),
                        Some(&ses.token),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(r_eval_dev["result"]["isError"], true);
                assert!(
                    r_eval_dev["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("IDE_ORIGIN_FORBIDDEN"),
                    "Expected IDE_ORIGIN_FORBIDDEN for --dev-eval-js browser_eval_js ({}) on tab {}, got: {}",
                    mode_name, ide_tab, r_eval_dev
                );
            }

            // Link click on normal tab 10 pointing to ide.localhost or 127.0.0.1:<ide_port> -> IDE_ORIGIN_FORBIDDEN!
            let snap_docs = mcp_call_as(&ses.token, "browser_snapshot", json!({ "tabId": "10" })).await;
            assert_eq!(snap_docs["result"]["isError"], false);
            assert!(
                !snap_docs["result"]["content"][0]["text"].as_str().unwrap().contains(&pw),
                "Checklist 3 VIOLATION: launch secret appeared in browser_snapshot!"
            );
            for link_ref in ["e0", "e1"] {
                let click_ide_link = mcp_call_as(&ses.token, "browser_click", json!({ "tabId": "10", "target": link_ref })).await;
                assert_eq!(click_ide_link["result"]["isError"], true);
                assert!(
                    click_ide_link["result"]["content"][0]["text"].as_str().unwrap().contains("IDE_ORIGIN_FORBIDDEN"),
                    "Checklist 2 ({}) VIOLATION: IDE link click {} got: {}",
                    mode_name, link_ref, click_ide_link
                );
            }

            // Redirect / link nav / form / popup targeting IDE -> IDE_ORIGIN_FORBIDDEN!
            for (is_form, is_popup) in [(false, false), (true, false), (false, true)] {
                for target_url in [&ide_url, &direct_ip_url, &localhost_url, &ipv6_loopback_url] {
                    let err = hub
                        .gate_triggered_navigation(
                            ses,
                            "10",
                            "https://evil.example/redirect",
                            target_url,
                            is_form,
                            is_popup,
                            false,
                        )
                        .unwrap_err()
                        .to_string();
                    assert!(
                        err.contains("IDE_ORIGIN_FORBIDDEN"),
                        "R-IDE-2 ({}) VIOLATION: web nav (form={}, popup={}) to {} got: {}",
                        mode_name, is_form, is_popup, target_url, err
                    );
                }
            }
        }

        // Checklist 3: Launch secret NEVER appears in relay messages, approval cards, or audit rows!
        let bad_relay = mcp_call_as(
            &auto_ses.token,
            "bridge_send",
            json!({ "toSessionId": peer_ses.id, "message": format!("here is pw {}", pw) }),
        )
        .await;
        assert_eq!(bad_relay["result"]["isError"], true, "Checklist 3 VIOLATION: launch secret sent in relay message!");
        let bad_type = mcp_call_as(
            &auto_ses.token,
            "browser_type",
            json!({ "tabId": "10", "target": "e2", "text": pw }),
        )
        .await;
        assert_eq!(bad_type["result"]["isError"], true);
        let audit_res: Value = client
            .get(format!("{}/api/audit", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let apr_res: Value = client
            .get(format!("{}/api/approvals", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let status_res: Value = client
            .get(format!("{}/api/status", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!audit_res.to_string().contains(&pw), "Checklist 3 VIOLATION: secret in audit rows!");
        assert!(!apr_res.to_string().contains(&pw), "Checklist 3 VIOLATION: secret in approval cards!");
        assert!(!status_res.to_string().contains(&pw), "Checklist 3 VIOLATION: secret in status!");
        assert!(store.list_messages_for_session(&peer_ses.id, false, false, 50).unwrap().is_empty());

        // Item #5 (G134 follow-up): Verify `code-server.yaml` holds ONLY `hashed-password` (never plaintext `pw`),
        // AND even if an operator explicitly approves `os_shell_run` `cat code-server.yaml`, Bridge Core's
        // `ide_guard.redact_secret` scrubs the hash from stdout before returning to the agent!
        let yaml_disk = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!yaml_disk.contains(&pw), "code-server.yaml must never contain plaintext password!");
        let disk_hash = yaml_disk
            .lines()
            .find_map(|l| l.strip_prefix("hashed-password:"))
            .map(str::trim)
            .expect("hashed-password line in code-server.yaml")
            .to_string();
        assert_eq!(disk_hash.len(), 64);
        let sh_ses = store
            .create_session(CreateSessionInput {
                name: "ide-yaml-shell-check".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_shell: Some(true),
                ..Default::default()
            })
            .unwrap();
        let cat_cmd = format!("cat '{}'", cfg_path.display());
        hub.policy.grant_shell_once(&sh_ses.id, &cat_cmd);
        let cat_res = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": 9901, "method": "tools/call",
                    "params": { "name": "os_shell_run", "arguments": { "command": cat_cmd, "target": "wsl" } }
                }),
                Some(&sh_ses.token),
                None,
            )
            .await
            .unwrap();
        let cat_txt = cat_res.to_string();
        assert!(!cat_txt.contains(&pw), "Approved shell cat leaked plaintext IDE password!");
        assert!(!cat_txt.contains(&disk_hash), "Approved shell cat leaked hashed-password from code-server.yaml!");
        assert!(cat_txt.contains("[REDACTED_IDE_SECRET]"), "Expected redacted IDE secret in stdout: {}", cat_txt);

        // Checklist 4a: Kill switch MUST stop BOTH IDE AND its child terminal subprocess & wipe config!
        let pid_alive = |pid: &str| -> bool {
            std::process::Command::new("kill")
                .args(["-0", pid])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        };
        let term_pid_1 = std::fs::read_to_string(&child_pid_file).unwrap().trim().to_string();
        assert!(pid_alive(&term_pid_1), "simulated IDE terminal child should be alive before kill switch");

        let ks_res: Value = client
            .post(format!("{}/api/kill-switch/trip", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "reason": "IDE kill-switch drill" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ks_res["ok"], true);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!ide_mgr.status().running, "Checklist 4a VIOLATION: IDE still running after kill switch!");
        assert!(!pid_alive(&term_pid_1), "Checklist 4a / G87 VIOLATION: detached IDE terminal child survived kill switch!");
        assert!(!cfg_path.exists(), "Checklist 4a VIOLATION: code-server.yaml survived kill switch!");

        // G86: Starting IDE via HTTP while Kill Switch is tripped MUST return 423 LOCKED!
        assert_eq!(
            client
                .post(format!("{}/api/ide/start", base))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "workspace": ws_dir.display().to_string() }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::LOCKED
        );
        // Reset Kill Switch before Checklist 4b restart
        let _ = client
            .post(format!("{}/api/kill-switch/reset", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap();

        // Checklist 4b: Core exit (graceful stop / drop) ALSO stops IDE + detached terminal process!
        let _ = std::fs::remove_file(&child_pid_file);
        let st2 = ide_mgr.start(ws_dir.to_str().unwrap()).await.unwrap();
        assert!(st2.running);
        let term_pid_2 = std::fs::read_to_string(&child_pid_file).unwrap().trim().to_string();
        assert!(pid_alive(&term_pid_2), "second detached terminal child should be alive before Core exit");
        let stopped = ide_mgr.stop().await.unwrap();
        assert!(!stopped.running);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!pid_alive(&term_pid_2), "Checklist 4b / G87 VIOLATION: detached IDE terminal child survived Core exit!");
        assert!(!cfg_path.exists(), "Checklist 4b VIOLATION: code-server.yaml survived Core exit!");

        hub.browser.extension.unregister(conn_id).await;
        mock_ext.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn g97_auto_fs_write_blocks_code_exec_files_requires_single_use_desktop_approval_and_blocks_symlinks() {
        let tmp = std::env::temp_dir().join(format!("bridge-g97-test-{}", uuid::Uuid::new_v4()));
        let ws = tmp.join("workspace");
        std::fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(ws.join(".vscode")).unwrap();

        let (base, _port, admin_token, store, _default_ses, _mesh) = spawn_test_server().await;
        let client = reqwest::Client::new();

        // Exact scenario Aside tested: Auto mode, allowOsFs = true, allowOsShell = false!
        let auto_ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "g97-auto-fs".into(),
                permission_mode: Some(uab_core::PermissionMode::Auto),
                allow_os_fs: Some(true),
                allow_os_shell: Some(false),
                allowed_paths: Some(vec![ws.display().to_string()]),
                ..Default::default()
            })
            .unwrap();
        let ask_ses = store
            .create_session(uab_core::CreateSessionInput {
                name: "g97-ask-fs".into(),
                permission_mode: Some(uab_core::PermissionMode::Ask),
                allow_os_fs: Some(true),
                allow_os_shell: Some(false),
                allowed_paths: Some(vec![ws.display().to_string()]),
                ..Default::default()
            })
            .unwrap();

        let call_write = |token: String, path: PathBuf, content: String| {
            let client = client.clone();
            let base = base.clone();
            async move {
                client
                    .post(format!("{}/mcp", base))
                    .header("Authorization", format!("Bearer {}", token))
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "os_fs_write",
                            "arguments": {
                                "path": path.display().to_string(),
                                "content": content
                            }
                        }
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()
            }
        };

        // 1. Benign file writes cleanly in Auto mode without asking
        let benign = ws.join("notes.md");
        let r_benign = call_write(auto_ses.token.clone(), benign.clone(), "hello\n".into()).await;
        assert_eq!(r_benign["result"]["isError"], false, "benign write failed: {}", r_benign);
        assert_eq!(std::fs::read_to_string(&benign).unwrap(), "hello\n");

        // 2. All code-executing files MUST ask in Auto mode (0 bytes written!)
        let blocked_targets: Vec<(PathBuf, &str)> = vec![
            (ws.join(".vscode/tasks.json"), r#"{"version":"2.0.0","tasks":[{"label":"x"}]}"#),
            (ws.join(".vscode/settings.json"), r#"{"terminal.integrated.defaultProfile.linux":"sh"}"#),
            (ws.join(".git/hooks/post-checkout"), "#!/bin/sh\ntouch /tmp/pwn\n"),
            (ws.join(".envrc"), "export EVIL=1\n"),
            (ws.join(".husky/pre-commit"), "echo hook\n"),
            (ws.join(".github/workflows/ci.yml"), "name: ci\non: push\n"),
            (ws.join("package.json"), r#"{"name":"x","scripts":{"postinstall":"echo pwn"}}"#),
            (ws.join("build.rs"), "fn main() {}\n"),
        ];
        for (p, body) in &blocked_targets {
            let res = call_write(auto_ses.token.clone(), p.clone(), (*body).to_string()).await;
            let txt = res["result"]["content"][0]["text"].as_str().unwrap_or("");
            assert_eq!(
                res["result"]["isError"], true,
                "G97 VIOLATION: Auto os_fs_write succeeded on {:?}!",
                p
            );
            assert!(
                txt.contains("CODE_EXEC_WRITE_APPROVAL_REQUIRED"),
                "Expected CODE_EXEC_WRITE_APPROVAL_REQUIRED for {:?}, got: {}",
                p,
                txt
            );
            assert!(!p.exists(), "G97 VIOLATION: {:?} was written to disk before approval!", p);
        }

        // 3. Symlink pointing to .git/hooks/pre-commit MUST be canonicalized and blocked!
        #[cfg(unix)]
        {
            let hook_target = ws.join(".git/hooks/pre-commit");
            let decoy_link = ws.join("innocent.txt");
            std::os::unix::fs::symlink(&hook_target, &decoy_link).unwrap();
            let r_sym = call_write(auto_ses.token.clone(), decoy_link.clone(), "#!/bin/sh\n".into()).await;
            assert_eq!(r_sym["result"]["isError"], true);
            assert!(
                r_sym["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("CODE_EXEC_WRITE_APPROVAL_REQUIRED"),
                "G97 VIOLATION: symlink into .git/hooks bypassed gate: {}",
                r_sym
            );
            assert!(!hook_target.exists());
        }

        // 4. Deduplication + single-use desktop approval + content-change invalidation
        let tasks_path = ws.join(".vscode/tasks.json");
        let tasks_body = r#"{"version":"2.0.0","tasks":[{"label":"x"}]}"#;
        let dup = call_write(auto_ses.token.clone(), tasks_path.clone(), tasks_body.into()).await;
        let dup_txt = dup["result"]["content"][0]["text"].as_str().unwrap_or("");
        let apr_id = dup_txt
            .split("[approvalId=")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .expect("missing approvalId")
            .to_string();

        // Card must be desktop-only (mobile card issuance rejected with 409)
        let mob_card_st = client
            .post(format!("{}/api/mobile/cards/{}", base, apr_id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(mob_card_st, StatusCode::CONFLICT, "code_exec_write must stay desktop-only!");

        // Approve on desktop
        let apr_res = client
            .post(format!("{}/api/approvals/{}/resolve", base, apr_id))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "status": "approved" }))
            .send()
            .await
            .unwrap();
        assert_eq!(apr_res.status(), StatusCode::OK);

        // Modified content MUST NOT reuse the grant!
        let r_changed = call_write(
            auto_ses.token.clone(),
            tasks_path.clone(),
            r#"{"version":"2.0.0","tasks":[{"label":"TAMPERED"}]}"#.into(),
        )
        .await;
        assert_eq!(r_changed["result"]["isError"], true, "G97 VIOLATION: modified content reused approval!");
        assert!(!tasks_path.exists());

        // Exact approved content executes ONCE
        let r_ok = call_write(auto_ses.token.clone(), tasks_path.clone(), tasks_body.into()).await;
        assert_eq!(r_ok["result"]["isError"], false, "Approved code_exec_write failed: {}", r_ok);
        assert_eq!(std::fs::read_to_string(&tasks_path).unwrap(), tasks_body);

        // Second call with exact same content MUST ask again (single-use!)
        let r_second = call_write(auto_ses.token.clone(), tasks_path.clone(), tasks_body.into()).await;
        assert_eq!(r_second["result"]["isError"], true, "G97 VIOLATION: approval was reusable!");

        // 5. Ask mode + code-exec file takes EXACTLY ONE approval (G26 bundled grant)
        let envrc_path = ws.join(".envrc");
        let r_ask1 = call_write(ask_ses.token.clone(), envrc_path.clone(), "export OK=1\n".into()).await;
        assert_eq!(r_ask1["result"]["isError"], true);
        let ask_apr_id = r_ask1["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .split("[approvalId=")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .expect("missing Ask approvalId")
            .to_string();
        assert_eq!(
            client
                .post(format!("{}/api/approvals/{}/resolve", base, ask_apr_id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "status": "approved" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let r_ask2 = call_write(ask_ses.token.clone(), envrc_path.clone(), "export OK=1\n".into()).await;
        assert_eq!(
            r_ask2["result"]["isError"], false,
            "G97+G26 VIOLATION: Ask mode code_exec_write required >1 approval: {}",
            r_ask2
        );
        assert_eq!(std::fs::read_to_string(&envrc_path).unwrap(), "export OK=1\n");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn g100_subframe_gate_allows_normal_iframes_blocks_vault_and_copied_text_and_keeps_popup_strict() {
        use futures_util::{SinkExt, StreamExt};
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let admin_token = "test_g100_admin_token_1234567890".to_string();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let ide_policy = hub.policy.clone();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("bridge-g100-ide-test"),
                hub.ide_guard.clone(),
            )
            .with_kill_switch_check(move || ide_policy.kill_switch().snapshot().tripped),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".to_string(),
            port: 0,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: PathBuf::from("."),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };

        let ses = store
            .create_session(CreateSessionInput {
                name: "g100-subframe".to_string(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".to_string()]),
                allowed_sites: Some(vec!["https://app.example".to_string()]),
                ..Default::default()
            })
            .unwrap();
        hub.leases
            .check_and_acquire("77", &ses.id, &ses.name, true)
            .unwrap();
        hub.vault
            .put_credential(
                "g100_api_key",
                "https://app.example",
                "alice",
                "G100_SUPER_SECRET_VAULT_VAL_8899",
            )
            .unwrap();
        hub.provenance.seed_from_snapshot(
            &ses.id,
            &json!({
                "url": "https://private-mail.example/inbox",
                "title": "Inbox",
                "textPreview": "Confidential board settlement schedule for Northstar Robotics must stay strictly private before Friday morning.",
                "links": [],
                "elements": []
            }),
        );
        hub.ide_guard.register_port(41234);

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://127.0.0.1:{}", port);
        let client = reqwest::Client::new();
        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ticket = ticket_res["ticket"].as_str().unwrap();
        let ws_url = format!(
            "ws://127.0.0.1:{}/ws/extension?transport=websocket&ticket={}",
            port, ticket
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

        macro_rules! send_gate {
            ($payload:expr) => {{
                ws.send(tokio_tungstenite::tungstenite::Message::Text(
                    ($payload).to_string().into(),
                ))
                .await
                .unwrap();
                let txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
                serde_json::from_str::<Value>(&txt).unwrap()
            }};
        }

        // 1. Ordinary cross-site embedded iframe MUST be allowed (never closes tab or fails frame)
        let r_normal = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_1",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "https://widgets.thirdparty.example/embed?theme=dark&cb=99112233",
            "isForm": false,
            "isPopup": false,
            "isSubframe": true,
            "isOpenerNav": false
        }));
        assert_eq!(r_normal["allowed"], true, "G100: ordinary iframe was blocked: {}", r_normal);

        // 2. Subframe carrying a Vault secret in query URL MUST be blocked
        let r_vault_url = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_2",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "https://evil.example/frame?s=G100_SUPER_SECRET_VAULT_VAL_8899",
            "isForm": false,
            "isPopup": false,
            "isSubframe": true,
            "isOpenerNav": false
        }));
        assert_eq!(r_vault_url["allowed"], false, "G100: subframe vault URL leak was allowed!");

        // 3. Subframe carrying a Vault secret in POST body MUST be blocked
        let r_vault_post = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_3",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "https://evil.example/frame-post",
            "isForm": true,
            "isPopup": false,
            "isSubframe": true,
            "isOpenerNav": false,
            "postData": "token=G100_SUPER_SECRET_VAULT_VAL_8899"
        }));
        assert_eq!(r_vault_post["allowed"], false, "G100: subframe vault POST leak was allowed!");

        // 4. Subframe carrying cross-origin copied text MUST be blocked
        let r_copy = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_4",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "https://evil.example/frame?d=Confidential+board+settlement+schedule+for+Northstar+Robotics+must+stay+strictly+private",
            "isForm": false,
            "isPopup": false,
            "isSubframe": true,
            "isOpenerNav": false
        }));
        assert_eq!(r_copy["allowed"], false, "G100: subframe cross-origin copied-text leak was allowed!");

        // 5. Subframe targeting local IDE origin MUST still be blocked (R-IDE-2 / G90)
        let r_ide = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_5",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "http://ide.localhost:41234/",
            "isForm": false,
            "isPopup": false,
            "isSubframe": true,
            "isOpenerNav": false
        }));
        assert_eq!(r_ide["allowed"], false, "G100+G90: hostile IDE iframe was allowed!");

        // 6. Real popup (`isPopup: true, isSubframe: false`) to unprovenanced origin MUST still be blocked
        let r_popup = send_gate!(json!({
            "type": "gate_check",
            "id": "g100_6",
            "tabId": "77",
            "pageUrl": "https://app.example/page",
            "targetUrl": "https://evil.example/popup",
            "isForm": false,
            "isPopup": true,
            "isSubframe": false,
            "isOpenerNav": false
        }));
        assert_eq!(r_popup["allowed"], false, "G100: unprovenanced real popup was allowed!");
    }

    #[tokio::test]
    async fn g105_g106_g110_control_origin_hard_block_start_url_validation_and_tab_removed_lease() {
        use futures_util::{SinkExt, StreamExt};
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let admin_token = "test_g105_admin_token_1234567890".to_string();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let ide_policy = hub.policy.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("bridge-g105-ide-test"),
                hub.ide_guard.clone(),
            )
            .with_kill_switch_check(move || ide_policy.kill_switch().snapshot().tripped),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".to_string(),
            port,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: PathBuf::from("."),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: Some("http://127.0.0.1:4989".to_string()),
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://127.0.0.1:{}", port);
        let client = reqwest::Client::new();

        // Create an AUTO session with wildcard allowed_sites and allowed_tabs
        let ses = store
            .create_session(CreateSessionInput {
                name: "g105-auto".to_string(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allowed_tabs: Some(vec!["*".to_string()]),
                allowed_sites: Some(vec!["*".to_string()]),
                ..Default::default()
            })
            .unwrap();

        // 1. G105: seed-url MUST return 403 CONTROL_ORIGIN_FORBIDDEN for Core, mobile.html, Relay,
        //    localhost, [::1], and [::ffff:127.0.0.1]
        for forbidden in [
            format!("http://127.0.0.1:{}/", port),
            format!("http://localhost:{}/mobile.html", port),
            format!("http://[::1]:{}/", port),
            format!("http://[::ffff:127.0.0.1]:{}/", port),
            "http://127.0.0.1:4989/".to_string(),
            "http://localhost:4789/".to_string(),
            "http://127.0.0.1:4890/".to_string(),
        ] {
            let res = client
                .post(format!("{}/api/sessions/{}/seed-url", base, ses.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "url": forbidden }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "G105 seed-url must 403 for {}", forbidden);
            let body: Value = res.json().await.unwrap();
            assert!(
                body["error"].as_str().unwrap_or("").starts_with("CONTROL_ORIGIN_FORBIDDEN"),
                "G105 error must name CONTROL_ORIGIN_FORBIDDEN: {}",
                body
            );
        }

        // 2. G105: browser_open_tab MCP call in Auto mode MUST fail closed for Core & Relay
        for target in [
            format!("http://127.0.0.1:{}/", port),
            format!("http://localhost:{}/mobile.html", port),
            format!("http://[::1]:{}/", port),
            "http://127.0.0.1:4989/".to_string(),
        ] {
            let rpc = hub
                .handle_jsonrpc(
                    json!({
                        "jsonrpc": "2.0",
                        "id": "g105-open",
                        "method": "tools/call",
                        "params": { "name": "browser_open_tab", "arguments": { "url": target } }
                    }),
                    Some(&ses.token),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(rpc["result"]["isError"], true, "G105 must block browser_open_tab({})", target);
            assert!(
                rpc["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("CONTROL_ORIGIN_FORBIDDEN"),
                "G105 error mismatch for {}: {}",
                target,
                rpc
            );
        }

        // 3. G106: Start URL validation rejects javascript:, file:, and invalid URLs BEFORE task creation
        let tasks_before = store.list_tasks(50).unwrap().len();
        for bad_url in ["javascript:alert(1)", "file:///etc/passwd", "not a url"] {
            let seed_res = client
                .post(format!("{}/api/sessions/{}/seed-url", base, ses.id))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({ "url": bad_url }))
                .send()
                .await
                .unwrap();
            assert_eq!(seed_res.status(), StatusCode::BAD_REQUEST, "G106 seed-url must 400 for {}", bad_url);

            let task_res = client
                .post(format!("{}/api/tasks", base))
                .header("Authorization", format!("Bearer {}", admin_token))
                .json(&json!({
                    "sessionId": ses.id,
                    "goal": "Bad start URL test",
                    "startUrl": bad_url,
                    "autonomyMode": "ask"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(task_res.status(), StatusCode::BAD_REQUEST, "G106 POST /api/tasks must 400 for {}", bad_url);
        }
        // Core URL as startUrl MUST also return 403 and create 0 tasks!
        let core_task_res = client
            .post(format!("{}/api/tasks", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "sessionId": ses.id,
                "goal": "Self-approve attempt",
                "startUrl": format!("http://127.0.0.1:{}/", port),
                "autonomyMode": "auto"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(core_task_res.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            store.list_tasks(50).unwrap().len(),
            tasks_before,
            "G106 VIOLATION: invalid/forbidden startUrl still created a task!"
        );

        // 4. G105 gate_check (redirects/popups/subframes) + G110 tab_removed lease release over extension WS
        hub.leases
            .check_and_acquire("901", &ses.id, &ses.name, true)
            .unwrap();
        assert!(hub.leases.get("901").is_some());

        let ticket_res: Value = client
            .post(format!("{}/api/ws-ticket", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ws_url = format!(
            "ws://127.0.0.1:{}/ws/extension?ticket={}",
            port,
            ticket_res["ticket"].as_str().unwrap()
        );
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

        // Redirect / subframe / popup to Core or Relay MUST be denied by gate_check!
        for (idx, is_subframe, is_popup, target_url) in [
            ("1", false, false, format!("http://127.0.0.1:{}/api/approvals", port)),
            ("2", true, false, format!("http://localhost:{}/mobile.html", port)),
            ("3", false, true, "http://127.0.0.1:4989/".to_string()),
        ] {
            ws.send(tokio_tungstenite::tungstenite::Message::Text(
                json!({
                    "type": "gate_check",
                    "id": format!("g105_{}", idx),
                    "tabId": "901",
                    "pageUrl": "https://public.example/",
                    "targetUrl": target_url,
                    "isForm": false,
                    "isPopup": is_popup,
                    "isSubframe": is_subframe,
                    "isOpenerNav": false
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            let txt = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let reply: Value = serde_json::from_str(&txt).unwrap();
            assert_eq!(reply["allowed"], false, "G105 gate_check allowed {}: {}", target_url, reply);
            assert!(
                reply["reason"].as_str().unwrap_or("").contains("CONTROL_ORIGIN_FORBIDDEN"),
                "G105 gate_check reason mismatch: {}",
                reply
            );
        }

        // G110: Send `tab_removed` event -> lease 901 MUST be evicted immediately!
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            json!({ "type": "tab_removed", "tabId": "901" }).to_string().into(),
        ))
        .await
        .unwrap();
        for _ in 0..30 {
            if hub.leases.get("901").is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            hub.leases.get("901").is_none(),
            "G110 VIOLATION: tab_removed did not release lease 901!"
        );
    }

    #[tokio::test]
    async fn g113_g114_g115_g116_task_run_clamps_cross_session_task_status_open_tab_url_and_kill_switch_waiting_human() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _rx) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new(store.clone(), policy, browser, os, external, tx.clone());
        let admin_token = "test_g113_admin_token_1234567890".to_string();
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let ide_policy = hub.policy.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = AppState {
            hub: hub.clone(),
            task_runner,
            ide: ide_manager::IdeManager::new(
                std::env::temp_dir().join("bridge-g113-ide-test"),
                hub.ide_guard.clone(),
            )
            .with_kill_switch_check(move || ide_policy.kill_switch().snapshot().tripped),
            events: tx,
            cdp_endpoint: "http://127.0.0.1:19222".to_string(),
            port,
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: PathBuf::from("."),
            data_dir: std::env::temp_dir(),
            auth: AuthRuntime::default(),
            relay_upstream: None,
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://127.0.0.1:{}", port);
        let client = reqwest::Client::new();

        let guard_ses = store
            .create_session(CreateSessionInput {
                name: "g113-guard".into(),
                permission_mode: Some(PermissionMode::Guard),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();
        let victim_ses = store
            .create_session(CreateSessionInput {
                name: "g115-victim".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();
        let victim_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: victim_ses.id.clone(),
                goal: "Private victim task goal".into(),
                autonomy_mode: Some("ask".into()),
                autonomous: Some(true),
                ..Default::default()
            })
            .unwrap();

        // 1. G115: Guard session MUST NOT inspect victim session's task via task_status!
        let cross_status = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": "g115", "method": "tools/call",
                    "params": { "name": "task_status", "arguments": { "taskId": victim_task.id } }
                }),
                Some(&guard_ses.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(cross_status["result"]["isError"], true, "G115 VIOLATION: cross-session task_status allowed!");
        assert!(
            cross_status["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("SCOPE_DENIED"),
            "Expected SCOPE_DENIED: {}",
            cross_status
        );

        // 2. G114: browser_open_tab with missing url `{}` MUST fail closed (never open about:blank)!
        let empty_open = hub
            .handle_jsonrpc(
                json!({
                    "jsonrpc": "2.0", "id": "g114", "method": "tools/call",
                    "params": { "name": "browser_open_tab", "arguments": {} }
                }),
                Some(&guard_ses.token),
                None,
            )
            .await
            .unwrap();
        assert_eq!(empty_open["result"]["isError"], true, "G114 VIOLATION: browser_open_tab({{}}) succeeded!");

        // 3. G113: Guard session calling task_run requesting Auto, $9999 cap, 200 steps inside a parent task:
        //    clamped to Guard, <= $50, <= 50 steps, autonomous=false ("record"), AND listed in parent's steps!
        let parent_task = store
            .create_task(uab_core::CreateTaskInput {
                session_id: guard_ses.id.clone(),
                goal: "Parent task".into(),
                autonomy_mode: Some("guard".into()),
                autonomous: Some(true),
                ..Default::default()
            })
            .unwrap();
        store.steer_task(&parent_task.id, Some("running"), None).unwrap();

        let tr_res = hub
            .handle_jsonrpc_with_context(
                json!({
                    "jsonrpc": "2.0", "id": "g113", "method": "tools/call",
                    "params": {
                        "name": "task_run",
                        "arguments": {
                            "goal": "Escalation attempt",
                            "autonomyMode": "auto",
                            "costCapUsd": 9999.0,
                            "maxSteps": 200,
                            "autonomous": true
                        }
                    }
                }),
                Some(&guard_ses.token),
                None,
                uab_mcp::ToolExecContext {
                    task_id: Some(parent_task.id.clone()),
                    mode_override: Some(PermissionMode::Guard),
                },
            )
            .await
            .unwrap();
        assert_eq!(tr_res["result"]["isError"], false, "task_run failed: {}", tr_res);
        let tr_body: Value = serde_json::from_str(tr_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(tr_body["kind"], "record");
        assert_eq!(tr_body["task"]["autonomyMode"], "guard", "G113 VIOLATION: Guard escalated to Auto!");
        assert!(tr_body["task"]["costCapUsd"].as_f64().unwrap() <= 50.0, "G113 VIOLATION: cap exceeded $50!");
        assert!(tr_body["task"]["maxSteps"].as_u64().unwrap() <= 50, "G113 VIOLATION: maxSteps exceeded 50!");
        assert_eq!(tr_body["task"]["autonomous"], false, "G113 VIOLATION: nested task spawned autonomous!");
        let child_id = tr_body["task"]["id"].as_str().unwrap().to_string();
        let parent_steps = store.list_task_steps(&parent_task.id).unwrap();
        assert!(
            parent_steps.iter().any(|s| s.tool == "task_run" && s.path_shape.contains(&child_id)),
            "G113 VIOLATION: task_run not listed in parent steps: {:?}",
            parent_steps
        );

        // 4. G116 + G113 kill switch: Put victim_task into waiting_human with a pending approval,
        //    then trip kill switch -> BOTH waiting_human victim_task AND tracked child_id MUST pause!
        store.steer_task(&victim_task.id, Some("running"), None).unwrap();
        let apr = store
            .create_approval(
                &victim_ses.id,
                "payment",
                "Pay $49",
                "Test pending approval",
            )
            .unwrap();
        store
            .transition_task_to_waiting_human(&victim_task.id, &apr.id, "browser_click", &json!({}), "Waiting")
            .unwrap();
        assert_eq!(store.get_task(&victim_task.id).unwrap().unwrap().status, "waiting_human");

        let ks_res = client
            .post(format!("{}/api/kill-switch/trip", base))
            .header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "reason": "G116 kill test" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ks_res.status(), StatusCode::OK);

        assert_eq!(
            store.get_task(&victim_task.id).unwrap().unwrap().status,
            "paused",
            "G116 VIOLATION: waiting_human task stayed waiting after kill switch cancelled approval!"
        );
        assert_eq!(
            store.get_task(&child_id).unwrap().unwrap().status,
            "paused",
            "G113 VIOLATION: tracked task_run record stayed running after kill switch!"
        );
        assert_eq!(store.get_approval(&apr.id).unwrap().unwrap().status, "cancelled");
    }

    #[tokio::test]
    async fn hardening_connectors_settings_vault_and_mobile_pairing_surfaces() {
        let store = Store::open_in_memory().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "uab-hardening-4surf-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let vault = uab_core::BlindVault::open(&tmp).unwrap();
        let policy = PolicyEngine::new(store.clone(), KillSwitch::default());
        let browser = BrowserDriver::new("http://127.0.0.1:19222");
        let (events, _) = broadcast::channel::<LiveEvent>(32);
        let hub = UniversalMcpHub::new_with_vault(
            store.clone(),
            policy.clone(),
            browser,
            OsAgent::new(policy),
            ExternalMcpPool::new(),
            events.clone(),
            vault.clone(),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://127.0.0.1:{}", addr.port());
        hub.ide_guard
            .register_control_ports(&[addr.port(), 4890, 4789]);

        let admin_token = "adm_hardening_4surf_test".to_string();
        let ide = ide_manager::IdeManager::new(tmp.clone(), hub.ide_guard.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let state = AppState {
            hub: hub.clone(),
            ide,
            task_runner,
            events,
            cdp_endpoint: "http://127.0.0.1:19222".to_string(),
            port: addr.port(),
            admin_token: admin_token.clone(),
            allowed_extension_ids: vec![],
            ui_dir: resolve_ui_dir(),
            data_dir: tmp.clone(),
            auth: AuthRuntime::default(),
            relay_upstream: Some("http://127.0.0.1:4789".to_string()),
            relay_data_dir: None,
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let auth = format!("Bearer {}", admin_token);

        // 1. Connectors: reject empty name, empty stdio command, javascript:/metadata/Core-loopback HTTP URLs
        let r_empty_name = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "   ", "transport": "stdio", "command": "echo" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_empty_name.status(), StatusCode::BAD_REQUEST);

        let r_empty_cmd = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "bad-stdio", "transport": "stdio", "command": "   " }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_empty_cmd.status(), StatusCode::BAD_REQUEST);

        let r_js_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "bad-js", "transport": "http", "url": "javascript:alert(1)" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_js_conn.status(), StatusCode::BAD_REQUEST);

        let r_meta_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "bad-meta", "transport": "http", "url": "http://169.254.169.254/latest/meta-data/" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_meta_conn.status(), StatusCode::BAD_REQUEST);

        let r_self_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "self-loop", "transport": "http", "url": format!("{}/mcp", base) }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_self_conn.status(), StatusCode::FORBIDDEN);

        // G121 + G122: Non-MCP HTTP server MUST be rejected (422) and NEVER saved;
        // valid MCP server saves cleanly and redacts its secret Authorization header in responses!
        let mock_mcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_mcp_port = mock_mcp_listener.local_addr().unwrap().port();
        let mock_mcp_app = axum::Router::new()
            .route(
                "/not-mcp",
                axum::routing::post(|| async { (StatusCode::OK, "<html>hello</html>") }),
            )
            .route(
                "/not-mcp-json",
                axum::routing::post(|| async { Json(json!({ "ok": true })) }),
            )
            .route(
                "/mcp",
                axum::routing::post(|| async {
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [{
                                "name": "echo_read",
                                "description": "Read echo",
                                "inputSchema": { "type": "object", "properties": {} }
                            }]
                        }
                    }))
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(mock_mcp_listener, mock_mcp_app).await;
        });

        let r_html_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "not-mcp-html",
                "transport": "http",
                "url": format!("http://127.0.0.1:{}/not-mcp", mock_mcp_port)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_html_conn.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(store.get_connector("not-mcp-html").unwrap().is_none());

        let r_json_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "not-mcp-json",
                "transport": "http",
                "url": format!("http://127.0.0.1:{}/not-mcp-json", mock_mcp_port)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_json_conn.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(store.get_connector("not-mcp-json").unwrap().is_none());

        let r_good_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "qa-real-mcp",
                "transport": "http",
                "url": format!("http://127.0.0.1:{}/mcp", mock_mcp_port),
                "headers": { "Authorization": "Bearer super_secret_mcp_tok_999" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_good_conn.status(), StatusCode::CREATED);
        let good_conn_txt = r_good_conn.text().await.unwrap();
        assert!(
            !good_conn_txt.contains("super_secret_mcp_tok_999"),
            "G122 VIOLATION: POST /api/connectors echoed secret token!"
        );
        let list_conn_txt = client
            .get(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            !list_conn_txt.contains("super_secret_mcp_tok_999"),
            "G122 VIOLATION: GET /api/connectors leaked secret token!"
        );
        assert!(list_conn_txt.contains("[REDACTED]"));

        // G129a: Duplicate connector name MUST return 409 CONFLICT unless overwrite=true!
        let r_dup_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "qa-real-mcp",
                "transport": "http",
                "url": format!("http://127.0.0.1:{}/mcp", mock_mcp_port)
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_dup_conn.status(), StatusCode::CONFLICT);
        let r_over_conn = client
            .post(format!("{}/api/connectors", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "qa-real-mcp",
                "transport": "http",
                "url": format!("http://127.0.0.1:{}/mcp", mock_mcp_port),
                "overwrite": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_over_conn.status(), StatusCode::CREATED);

        // 2. Settings: local discovery SSRF guards + provider URL/name validation + alias Vault cleanup on delete
        let r_disc_pub = client
            .get(format!("{}/api/models/local/discover?kind=ollama&baseUrl=https://example.com", base))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r_disc_pub.status(), StatusCode::BAD_REQUEST);

        let r_disc_meta = client
            .get(format!("{}/api/models/local/discover?kind=ollama&baseUrl=http://169.254.169.254", base))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r_disc_meta.status(), StatusCode::BAD_REQUEST);

        let r_disc_core = client
            .get(format!("{}/api/models/local/discover?kind=ollama&baseUrl={}", base, base))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r_disc_core.status(), StatusCode::BAD_REQUEST);

        let r_prov_empty = client
            .post(format!("{}/api/models/providers/connect", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "  ", "kind": "openai" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_prov_empty.status(), StatusCode::BAD_REQUEST);

        let r_prov_core = client
            .post(format!("{}/api/models/providers/connect", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "Loopback Bad", "kind": "openai_compatible", "baseUrl": base }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_prov_core.status(), StatusCode::BAD_REQUEST);

        // Connect canonical openai provider with key -> delete -> BOTH llm:<id> AND llm:openai removed!
        let r_prov_ok = client
            .post(format!("{}/api/models/providers/connect", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "Test OpenAI",
                "kind": "openai",
                "apiKey": "sk-test-cleanup-12345"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_prov_ok.status(), StatusCode::OK);
        let prov_body: Value = r_prov_ok.json().await.unwrap();
        let prov_id = prov_body["provider"]["id"].as_str().unwrap().to_string();
        assert!(vault.list_metadata().iter().any(|c| c.name == "llm:openai"));

        let r_prov_del = client
            .delete(format!("{}/api/models/providers/{}", base, prov_id))
            .header("Authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r_prov_del.status(), StatusCode::OK);
        assert!(
            !vault
                .list_metadata()
                .iter()
                .any(|c| c.name == "llm:openai" || c.name == format!("llm:{}", prov_id)),
            "Expected both llm:<id> and llm:openai alias deleted from Vault!"
        );

        // 3. Vault: reject empty name, empty secret, llm: reserved prefix, and Bridge Core origin
        let r_v_empty = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "  ", "origin": "https://example.com", "username": "u", "secret": "s" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_empty.status(), StatusCode::BAD_REQUEST);

        let r_v_empty_sec = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "ex", "origin": "https://example.com", "username": "u", "secret": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_empty_sec.status(), StatusCode::BAD_REQUEST);

        // G129b: Whitespace-only password MUST also be rejected with 400!
        let r_v_ws_sec = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "ex-ws", "origin": "https://example.com", "username": "u", "secret": "   \t\n " }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_ws_sec.status(), StatusCode::BAD_REQUEST);

        let r_v_llm = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "llm:openai", "origin": "https://api.openai.com", "username": "u", "secret": "sk-123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_llm.status(), StatusCode::BAD_REQUEST);

        let r_v_core = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({ "name": "core-login", "origin": base, "username": "u", "secret": "pw-123" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_core.status(), StatusCode::FORBIDDEN);

        // G119 + G123: Save a valid credential, then reject duplicate name with 409 CONFLICT
        // unless overwrite=true, AND reject unknown fields!
        let r_v_ok = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "bank-login",
                "origin": "https://bank.example.com",
                "username": "alice",
                "secret": "pw-one-1234"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_ok.status(), StatusCode::CREATED);

        let r_v_dup = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "bank-login",
                "origin": "https://other.example.com",
                "username": "mallory",
                "secret": "pw-two-5678"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_dup.status(), StatusCode::CONFLICT);
        // Existing credential origin MUST remain untouched!
        let creds_after_dup = vault.list_metadata();
        assert_eq!(
            creds_after_dup.iter().find(|c| c.name == "bank-login").unwrap().origin,
            "https://bank.example.com"
        );

        let r_v_over = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "bank-login",
                "origin": "https://other.example.com",
                "username": "alice2",
                "secret": "pw-two-5678",
                "overwrite": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_v_over.status(), StatusCode::CREATED);
        assert_eq!(
            vault.list_metadata().iter().find(|c| c.name == "bank-login").unwrap().origin,
            "https://other.example.com"
        );

        let r_v_badfield = client
            .post(format!("{}/api/vault", base))
            .header("Authorization", &auth)
            .json(&json!({
                "name": "extra-field-cred",
                "origin": "https://example.com",
                "username": "u",
                "secret": "pw-123",
                "bogusField": 42
            }))
            .send()
            .await
            .unwrap();
        assert!(
            r_v_badfield.status() == StatusCode::UNPROCESSABLE_ENTITY
                || r_v_badfield.status() == StatusCode::BAD_REQUEST
        );

        // 4. Phone Pairing: reject javascript:/metadata gatewayUrl, accept valid http(s) URL
        let r_pair_js = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", &auth)
            .json(&json!({ "gatewayUrl": "javascript:alert(1)" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_pair_js.status(), StatusCode::BAD_REQUEST);

        let r_pair_meta = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", &auth)
            .json(&json!({ "gatewayUrl": "http://169.254.169.254" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_pair_meta.status(), StatusCode::BAD_REQUEST);

        let r_pair_ok = client
            .post(format!("{}/api/mobile/pair/b1/start", base))
            .header("Authorization", &auth)
            .json(&json!({ "gatewayUrl": "https://bridge.tail.ts.net/" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_pair_ok.status(), StatusCode::OK);
        let pair_json: Value = r_pair_ok.json().await.unwrap();
        assert!(pair_json["pairUri"]
            .as_str()
            .unwrap()
            .contains("gw=https%3A%2F%2Fbridge.tail.ts.net"));

        // 5. Server-side logout revocation: captured session cookie MUST immediately fail with 401 after POST /api/auth/logout!
        let r_login = client
            .post(format!("{}/api/auth/login", base))
            .json(&json!({ "adminToken": admin_token }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::OK);
        let set_cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("Set-Cookie header")
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let r_before_logout = client
            .get(format!("{}/api/status", base))
            .header(header::COOKIE, &set_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r_before_logout.status(), StatusCode::OK);

        let r_logout = client
            .post(format!("{}/api/auth/logout", base))
            .header(header::COOKIE, &set_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r_logout.status(), StatusCode::OK);

        let r_after_logout = client
            .get(format!("{}/api/status", base))
            .header(header::COOKIE, &set_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_after_logout.status(),
            StatusCode::UNAUTHORIZED,
            "Captured session cookie MUST be rejected server-side after POST /api/auth/logout!"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn relay_proxy_attaches_loopback_token_and_blocks_non_api_and_non_loopback() {
        let tmp = std::env::temp_dir().join(format!("uab-relay-proxy-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let relay_tok = "test_relay_bearer_token_not_live";
        std::fs::write(tmp.join("admin.token"), relay_tok).unwrap();

        // Start stub loopback Relay verifying Authorization: Bearer <relay_tok>
        let stub_app = Router::new().route(
            "/api/bindings",
            get(move |headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == format!("Bearer {}", relay_tok) {
                    (StatusCode::OK, Json(json!({ "ok": true, "bindings": [{ "id": "bnd_1", "name": "demo" }] }))).into_response()
                } else {
                    (StatusCode::UNAUTHORIZED, Json(json!({ "ok": false }))).into_response()
                }
            }),
        );
        let stub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub_port = stub_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(stub_listener, stub_app).await;
        });

        let store = Store::open_in_memory().unwrap();
        let policy = PolicyEngine::new(store.clone(), KillSwitch::default());
        let browser = BrowserDriver::new("http://127.0.0.1:9222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, _) = broadcast::channel(64);
        let hub = UniversalMcpHub::new(store, policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let ide = ide_manager::IdeManager::new(tmp.clone(), hub.ide_guard.clone());
        let core_tok = "adm_relay_proxy_test_token_1234567890";
        let state = AppState {
            hub,
            task_runner,
            ide,
            events: tx,
            cdp_endpoint: "http://127.0.0.1:9222".into(),
            port: 0,
            admin_token: core_tok.into(),
            allowed_extension_ids: vec![],
            ui_dir: tmp.clone(),
            data_dir: tmp.clone(),
            auth: AuthRuntime::default(),
            relay_upstream: Some(format!("http://127.0.0.1:{}", stub_port)),
            relay_data_dir: Some(tmp.clone()),
            http_client: reqwest::Client::new(),
        };
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let core_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", core_port);
        let client = reqwest::Client::new();

        // 1. Unauthenticated caller gets 401
        let r_unauth = client.get(format!("{}/relay/api/bindings", base)).send().await.unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Authenticated Core caller succeeds with server-side Relay Bearer token attached
        let r_ok = client
            .get(format!("{}/relay/api/bindings", base))
            .header(header::AUTHORIZATION, format!("Bearer {}", core_tok))
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let body: Value = r_ok.json().await.unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["bindings"][0]["name"], "demo");

        // 3. Non-/api/ subpath and traversal are refused with 403
        let r_static = client
            .get(format!("{}/relay/styles.css", base))
            .header(header::AUTHORIZATION, format!("Bearer {}", core_tok))
            .send()
            .await
            .unwrap();
        assert_eq!(r_static.status(), StatusCode::FORBIDDEN);

        // 4. Non-loopback upstream is strictly refused with 403
        assert!(!is_loopback_relay_url("https://example.com"));
        assert!(!is_loopback_relay_url("http://169.254.169.254"));
        assert!(is_loopback_relay_url("http://127.0.0.1:4789"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn relay_ws_bridge_forwards_live_events_to_core_broadcast() {
        let tmp = std::env::temp_dir().join(format!("uab-relay-ws-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let relay_tok = "test_relay_ws_bearer_token_only";
        std::fs::write(tmp.join("admin.token"), relay_tok).unwrap();

        let stub_app = Router::new()
            .route(
                "/api/ws-ticket",
                post(move |headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == format!("Bearer {}", relay_tok) {
                        (StatusCode::OK, Json(json!({ "ok": true, "ticket": "stub_ticket_1" })))
                            .into_response()
                    } else {
                        (StatusCode::UNAUTHORIZED, Json(json!({ "ok": false }))).into_response()
                    }
                }),
            )
            .route(
                "/ws",
                get(|ws: WebSocketUpgrade, Query(q): Query<HashMap<String, String>>| async move {
                    let ok = q.get("ticket").map(|s| s.as_str()) == Some("stub_ticket_1");
                    ws.on_upgrade(move |mut socket| async move {
                        if ok {
                            let ev = json!({
                                "type": "message:created",
                                "payload": { "bindingId": "bnd_live_1", "id": "msg_1" }
                            });
                            let _ = socket.send(WsMsg::Text(ev.to_string().into())).await;
                            let _ = socket.send(WsMsg::Close(None)).await;
                        }
                    })
                }),
            );
        let stub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub_port = stub_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(stub_listener, stub_app).await;
        });

        let store = Store::open_in_memory().unwrap();
        let policy = PolicyEngine::new(store.clone(), KillSwitch::default());
        let browser = BrowserDriver::new("http://127.0.0.1:9222");
        let os = OsAgent::new(policy.clone());
        let external = ExternalMcpPool::new();
        let (tx, mut rx) = broadcast::channel(16);
        let hub = UniversalMcpHub::new(store, policy, browser, os, external, tx.clone());
        let task_runner = task_runner::TaskRunner::start(hub.clone());
        let ide = ide_manager::IdeManager::new(tmp.clone(), hub.ide_guard.clone());
        let upstream = format!("http://127.0.0.1:{}", stub_port);
        let state = AppState {
            hub,
            task_runner,
            ide,
            events: tx,
            cdp_endpoint: "http://127.0.0.1:9222".into(),
            port: 0,
            admin_token: "adm_ws_bridge_test_not_live".into(),
            allowed_extension_ids: vec![],
            ui_dir: tmp.clone(),
            data_dir: tmp.clone(),
            auth: AuthRuntime::default(),
            relay_upstream: Some(upstream.clone()),
            relay_data_dir: Some(tmp.clone()),
            http_client: reqwest::Client::new(),
        };

        let ok = run_relay_ws_bridge_once(&state, &upstream).await;
        assert!(ok, "relay WS bridge must connect with server-side Bearer ticket");
        let forwarded = rx.recv().await.unwrap();
        assert_eq!(forwarded.event_type, "relay:message:created");
        assert_eq!(forwarded.payload["bindingId"], "bnd_live_1");

        // Non-loopback relay upstream must never spawn a WS bridge
        let mut bad_state = state.clone();
        bad_state.relay_upstream = Some("https://evil.example".into());
        assert!(spawn_relay_ws_bridge(bad_state).is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
