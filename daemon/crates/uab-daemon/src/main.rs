mod native_host;

use anyhow::Result;
use axum::{
    Json, Router,
    extract::{
        Path as AxumPath, Query, State,
        ws::{Message as WsMsg, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{delete, get, patch, post},
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc};
use tower_http::{cors::CorsLayer, services::ServeDir};
use uab_browser::{BrowserDriver, CdpBrowser};
use uab_core::{
    CreateConnectorInput, CreateSessionInput, KillSwitch, LiveEvent, PermissionMode, PolicyEngine,
    SessionStatus, Store, UpdateSessionInput,
};
use uab_mcp::{ExternalMcpPool, UniversalMcpHub};
use uab_os::OsAgent;

#[derive(Clone)]
struct AppState {
    hub: UniversalMcpHub,
    events: broadcast::Sender<LiveEvent>,
    cdp_endpoint: String,
    port: u16,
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
    if let Ok(explicit) = std::env::var("UAB_DATA_DIR") {
        if !explicit.trim().is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".uab")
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

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mcp_stdio = args.iter().any(|a| a == "--mcp-stdio");
    let native_host_mode = args.iter().any(|a| a == "--native-host");
    let keep_sessions = args.iter().any(|a| a == "--keep-sessions");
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

    if native_host_mode {
        return native_host::run_native_host(&host, port).await;
    }

    let db_path = default_data_dir().join("uab.db");
    let store = Store::open(&db_path)?;
    let kill_switch = KillSwitch::default();
    let policy = PolicyEngine::new(store.clone(), kill_switch);
    let browser = BrowserDriver::new(&cdp_endpoint);
    let os = OsAgent::new(policy.clone());
    let external = ExternalMcpPool::new();
    let (tx, _rx) = broadcast::channel::<LiveEvent>(256);
    let hub = UniversalMcpHub::new(
        store.clone(),
        policy,
        browser.clone(),
        os,
        external,
        tx.clone(),
    );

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
        });
    }

    if mcp_stdio {
        return run_mcp_stdio(hub).await;
    }

    // Pre-discover enabled external MCP servers in background
    let bg_hub = hub.clone();
    tokio::spawn(async move {
        if let Ok(conns) = bg_hub.store.list_connectors() {
            for c in conns.into_iter().filter(|c| c.enabled) {
                let _ = bg_hub.external.discover(&c).await;
            }
        }
    });

    let state = AppState {
        hub: hub.clone(),
        events: tx,
        cdp_endpoint: cdp_endpoint.clone(),
        port,
    };

    let ui_dir = resolve_ui_dir();
    let app = Router::new()
        // Universal MCP Streamable HTTP endpoint
        .route("/mcp", post(mcp_http_handler))
        // Live UI event stream & MV3 Chrome Extension RPC bridge
        .route("/ws", get(ws_events_handler))
        .route("/ws/extension", get(ws_extension_handler))
        // Status & Kill Switch
        .route("/api/health", get(health_handler))
        .route("/api/status", get(status_handler))
        .route("/api/kill-switch/trip", post(trip_kill_switch))
        .route("/api/kill-switch/reset", post(reset_kill_switch))
        // Sessions & Pairing
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route(
            "/api/sessions/{id}",
            patch(update_session).delete(delete_session),
        )
        .route("/api/sessions/pair", post(pair_sessions))
        .route("/api/sessions/{id}/messages", get(list_session_messages))
        // External MCP Hub
        .route("/api/connectors", get(list_connectors).post(upsert_connector))
        .route("/api/connectors/{id}", delete(delete_connector))
        .route("/api/connectors/{id}/discover", post(discover_connector))
        // Browser Control (Extension-first + CDP fallback)
        .route("/api/browser/tabs", get(browser_list_tabs))
        .route("/api/browser/detach", post(browser_detach_all))
        .route("/api/browser/launch", post(browser_launch))
        .route("/api/browser/tabs/open", post(browser_open_tab))
        .route("/api/browser/tabs/{id}/navigate", post(browser_navigate))
        .route("/api/browser/tabs/{id}/snapshot", post(browser_snapshot))
        .route("/api/browser/tabs/{id}/close", post(browser_close_tab))
        // Interactive Tool Runner, Approvals & Audit
        .route("/api/tools/list", get(api_list_tools))
        .route("/api/tools/call", post(api_call_tool))
        .route("/api/approvals", get(list_approvals))
        .route("/api/approvals/{id}/resolve", post(resolve_approval))
        .route("/api/audit", get(list_audit))
        .fallback_service(ServeDir::new(ui_dir).append_index_html_on_directories(true))
        .layer(CorsLayer::permissive())
        .with_state(state.clone());

    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;

    eprintln!("\nUAB Daemon (Rust) listening on http://{}", addr);
    eprintln!("  Control Center UI : http://127.0.0.1:{}", port);
    eprintln!("  Universal MCP     : http://127.0.0.1:{}/mcp", port);
    eprintln!("  Extension WS      : ws://127.0.0.1:{}/ws/extension", port);
    eprintln!("  CDP Fallback      : {}", cdp_endpoint);
    eprintln!("  SQLite DB         : {}", db_path.display());

    let shutdown_store = store.clone();
    let shutdown_browser = browser.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            eprintln!("\nShutting down UAB Daemon...");
            let _ = shutdown_browser.detach_all("daemon shutdown").await;
            if !keep_sessions {
                if let Ok(n) = shutdown_store.disconnect_all_active_sessions() {
                    if n > 0 {
                        eprintln!("Closed & rotated tokens for {} active session(s).", n);
                    }
                }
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
    Query(query): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let token = headers
        .get("x-uab-session-token")
        .or_else(|| headers.get("x-ua-session-token"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
                .map(str::to_string)
        })
        .or_else(|| query.get("token").cloned());

    let session_id = headers
        .get("x-uab-session-id")
        .or_else(|| headers.get("x-ua-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| query.get("session").cloned());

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
            if let Ok(txt) = serde_json::to_string(&ev) {
                if sender.send(WsMsg::Text(txt.into())).await.is_err() {
                    break;
                }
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
    Json(json!({ "ok": true, "service": "uab-daemon", "runtime": "rust" }))
}

async fn status_handler(State(state): State<AppState>) -> Json<Value> {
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
    // Per UAB §3.2: global kill switch pauses every active session AND detaches CDP
    let paused = state
        .hub
        .store
        .pause_all_active_sessions()
        .unwrap_or(0);
    let detached = state.hub.browser.detach_all(&reason).await;
    let _ = state.hub.store.record_audit(
        "kill_switch_tripped",
        None,
        None,
        false,
        &format!("{} (paused {} sessions, detach_sent={})", reason, paused, detached),
    );
    state.emit(
        "kill_switch",
        json!({
            "killSwitch": snap,
            "pausedSessions": paused,
            "detachSent": detached,
        }),
    );
    Json(json!({
        "ok": true,
        "killSwitch": snap,
        "pausedSessions": paused,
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
        Ok(sessions) => Json(json!({ "ok": true, "sessions": sessions })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn create_session(
    State(state): State<AppState>,
    Json(input): Json<CreateSessionInput>,
) -> impl IntoResponse {
    match state.hub.store.create_session(input) {
        Ok(session) => {
            state.emit("session:updated", serde_json::to_value(&session).unwrap());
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
    match state.hub.store.update_session(&id, patch) {
        Ok(Some(session)) => {
            state.emit("session:updated", serde_json::to_value(&session).unwrap());
            (StatusCode::OK, Json(json!({ "ok": true, "session": session })))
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
    let ok = state.hub.store.delete_session(&id).unwrap_or(false);
    if ok {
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

async fn list_connectors(State(state): State<AppState>) -> Json<Value> {
    let connectors = state.hub.store.list_connectors().unwrap_or_default();
    let mut enriched = Vec::new();
    for c in connectors {
        let tools = state.hub.external.cached_tools_for(&c.name).await;
        enriched.push(json!({
            "connector": c,
            "toolCount": tools.len(),
            "tools": tools,
        }));
    }
    Json(json!({ "ok": true, "connectors": enriched }))
}

async fn upsert_connector(
    State(state): State<AppState>,
    Json(input): Json<CreateConnectorInput>,
) -> impl IntoResponse {
    match state.hub.store.upsert_connector(input) {
        Ok(conn) => {
            let discovered = if conn.enabled {
                state.hub.external.discover(&conn).await.ok()
            } else {
                None
            };
            state.emit("connector:updated", serde_json::to_value(&conn).unwrap());
            (
                StatusCode::CREATED,
                Json(json!({
                    "ok": true,
                    "connector": conn,
                    "discoveredTools": discovered.as_ref().map(|v| v.len()).unwrap_or(0)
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
    match state.hub.external.discover(&conn).await {
        Ok(tools) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "connector": conn.name, "tools": tools })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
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
    match state.hub.browser.navigate(&id, &body.url).await {
        Ok(res) => (StatusCode::OK, Json(json!({ "ok": true, "result": res }))),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn browser_snapshot(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    match state.hub.browser.snapshot_interactive(&id).await {
        Ok(snap) => (StatusCode::OK, Json(json!({ "ok": true, "snapshot": snap }))),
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
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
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

async fn list_approvals(State(state): State<AppState>) -> Json<Value> {
    let approvals = state.hub.store.list_approvals(false, 60).unwrap_or_default();
    Json(json!({ "ok": true, "approvals": approvals }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolveApprovalInput {
    status: String,
    response_note: Option<String>,
}

async fn resolve_approval(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ResolveApprovalInput>,
) -> Json<Value> {
    let status = if body.status == "rejected" {
        "rejected"
    } else {
        "approved"
    };
    match state
        .hub
        .store
        .resolve_approval(&id, status, body.response_note)
    {
        Ok(Some(apr)) => {
            state.emit("approval:resolved", serde_json::to_value(&apr).unwrap());
            Json(json!({ "ok": true, "approval": apr }))
        }
        Ok(None) => Json(json!({ "ok": false, "error": "Not found" })),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })),
    }
}

async fn list_audit(State(state): State<AppState>) -> Json<Value> {
    let events = state.hub.store.list_audit(80).unwrap_or_default();
    Json(json!({ "ok": true, "events": events }))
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
