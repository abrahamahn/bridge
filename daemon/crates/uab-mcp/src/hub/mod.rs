mod external_tools;
mod guards;
mod helpers;
mod snapshot;
mod tools_browser_act;
mod tools_browser_nav;
mod tools_os_bridge;

use crate::external::ExternalMcpPool;
use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use uab_browser::{BrowserDriver, SnapshotOpts};
use uab_core::{
    ActionClass, AgentSession, ApprovalDigest, ApprovalField, BlindCritic, BlindVault,
    ByoLlmClient, CheckoutState, ConsequentialActionGuard, CreateTaskInput, CriticInput,
    CriticProposedAction, CriticStepSummary, DeviceMesh, GateDecision, HardStopOutcome,
    IdeOriginGuard, LadderRung, LiveEvent, McpConnector, PendingConsequentialGrantRecord, PendingMcpCallRecord,
    PendingRugpullPinRecord, PendingTakeoverHandoffRecord, PermissionMode, PolicyEngine,
    ProvenanceTracker, ReplayFrame, SitePolicyDecision, SiteTermsGuard, Store, TabLeaseManager,
    TaskStepRecord, VaultError, classify_consequential_action_with_context,
    evaluate_critic_monotonic, extract_observed_checkout_for_target, extract_origin,
    fence_untrusted_data, fence_untrusted_data_compact,
    guard_attribute_value, has_query_or_fragment, infer_path_shape, infer_value_shape,
    is_canonical_provider_origin, is_snapshot_ref, make_untrusted_mcp_wrapper,
    mode_matrix_decision, parse_safe_http_url, redact_for_replay, sha256_hex,
    url_matches_allowed_sites,
};
use uab_core::critic::classify_action_with_egress;
use uab_os::OsAgent;

pub use snapshot::{compact_snapshot_for_agent, strip_internal_snapshot_fields};
use helpers::*;
use snapshot::{ObservedRefMeta, TabSnapshotState, VerifiedLiveTarget};

pub type PendingMcpCall = PendingMcpCallRecord;
pub type PendingRugpullPin = PendingRugpullPinRecord;

/// G18c: Approval cards for external MCP calls, LLM egress, and rug-pull pins expire after 15 minutes.
pub const MCP_APPROVAL_TTL_SECS: i64 = 900;

/// G1 + G24: Explicit per-invocation execution context binding tool calls, Blind Critic goal,
/// StepLog cost charging, and permission clamping directly to the executing task.
#[derive(Debug, Clone, Default)]
pub struct ToolExecContext {
    pub task_id: Option<String>,
    pub mode_override: Option<PermissionMode>,
}

/// G63: Hard upper bound on message size that can be shown in full on an approval card.
/// Messages longer than this cannot be reviewed in full by the user, so Core fails closed.
pub const MAX_APPROVAL_MESSAGE_CHARS: usize = 16_384;


#[derive(Clone)]
pub struct UniversalMcpHub {
    pub store: Store,
    pub policy: PolicyEngine,
    pub browser: BrowserDriver,
    pub os: OsAgent,
    pub external: ExternalMcpPool,
    pub events: broadcast::Sender<LiveEvent>,
    pub ide_guard: IdeOriginGuard,
    pub provenance: ProvenanceTracker,
    pub leases: TabLeaseManager,
    pub vault: BlindVault,
    pub site_terms: SiteTermsGuard,
    pub hard_stops: ConsequentialActionGuard,
    pub critic: BlindCritic,
    /// Optional BYO LLM Blind Critic (strictly monotonic on top of deterministic `critic`).
    pub llm_critic: Option<ByoLlmClient>,
    pub mesh: DeviceMesh,
    /// G37 (H-10): Last agent-visible snapshot per `(session_id, tab_id)` — NEVER overwritten by
    /// internal pre-action verification snapshots so Core catches DOM shifts before acting!
    agent_seen_snapshots: Arc<Mutex<HashMap<(String, String), TabSnapshotState>>>,
    /// G37 (H-10): Monotonically increasing ref counter per `tab_id` so ref IDs (`e0`, `e1`, ...)
    /// are NEVER reused for a different element across snapshots!
    tab_next_ref: Arc<Mutex<HashMap<String, u64>>>,
    /// S1: Exact pending shell commands awaiting per-command human approval (`approval_id -> (session_id, command)`).
    pending_shell_commands: Arc<Mutex<HashMap<String, (String, String)>>>,
    /// G85 + G91: Pure cross-origin copied-text approval cards eligible for human-only per-session
    /// `(source_origin -> dest_origin)` allowance (`approval_id -> (session_id, source_origin, dest_origin)`).
    /// NEVER populated for secrets, keys, or emails.
    #[allow(clippy::type_complexity)]
    pending_copy_origin_pairs: Arc<Mutex<HashMap<String, (String, String, String)>>>,
    /// G7: Captures the most recent CriticInput for audit/testing inspection.
    last_critic_input: Arc<Mutex<Option<CriticInput>>>,
    /// G1: Optional channel to wake the real background `TaskRunner` when `task_run` creates a task.
    task_wake_tx: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>>,
    /// H3/R15: `browser_eval_js` is DISABLED by default in v1 (prevents blind-vault readback & gate bypass).
    pub allow_dev_eval_js: bool,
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
        Self::new_with_vault(
            store,
            policy,
            browser,
            os,
            external,
            events,
            BlindVault::in_memory(),
        )
    }

    pub fn new_with_vault(
        store: Store,
        policy: PolicyEngine,
        browser: BrowserDriver,
        os: OsAgent,
        external: ExternalMcpPool,
        events: broadcast::Sender<LiveEvent>,
        vault: BlindVault,
    ) -> Self {
        let mesh = DeviceMesh::new_with_store(
            store.clone(),
            "local-node",
            uab_core::default_local_capabilities(),
        );
        let ide_guard = IdeOriginGuard::new();
        let provenance = ProvenanceTracker::with_ide_guard(ide_guard.clone());
        Self {
            store,
            policy,
            browser,
            os,
            external,
            events,
            ide_guard,
            provenance,
            leases: TabLeaseManager::default(),
            vault,
            site_terms: SiteTermsGuard::default(),
            hard_stops: ConsequentialActionGuard::default(),
            critic: BlindCritic::default(),
            llm_critic: None,
            mesh,
            agent_seen_snapshots: Arc::new(Mutex::new(HashMap::new())),
            tab_next_ref: Arc::new(Mutex::new(HashMap::new())),
            pending_shell_commands: Arc::new(Mutex::new(HashMap::new())),
            pending_copy_origin_pairs: Arc::new(Mutex::new(HashMap::new())),
            last_critic_input: Arc::new(Mutex::new(None)),
            task_wake_tx: Arc::new(Mutex::new(None)),
            allow_dev_eval_js: false,
        }
    }

    /// S1: Consumes the exact pending shell command bound to an approval card when human approves it.
    pub fn take_pending_shell_command(&self, approval_id: &str) -> Option<(String, String)> {
        self.pending_shell_commands
            .lock()
            .unwrap()
            .remove(approval_id)
    }

    /// G85 + G91: Records a pure cross-origin copied-text `(source_origin, dest_origin)` pair
    /// eligible for the human-only "Allow <source> -> <dest> for this session" approval button.
    pub fn record_pending_copy_origin_pair(
        &self,
        approval_id: &str,
        session_id: &str,
        source_origin: &str,
        dest_origin: &str,
    ) {
        self.pending_copy_origin_pairs.lock().unwrap().insert(
            approval_id.to_string(),
            (
                session_id.to_string(),
                source_origin.to_string(),
                dest_origin.to_string(),
            ),
        );
    }

    /// G85 + G91: Consumes a pending per-session copy-origin pair on approval resolve/expire/reject.
    pub fn take_pending_copy_origin_pair(
        &self,
        approval_id: &str,
    ) -> Option<(String, String, String)> {
        self.pending_copy_origin_pairs
            .lock()
            .unwrap()
            .remove(approval_id)
    }

    /// G18c: Consumes the exact pending external MCP call from SQLite (survives Core restarts).
    pub fn take_pending_mcp_call(&self, approval_id: &str) -> Option<PendingMcpCall> {
        self.store
            .take_pending_mcp_call(approval_id)
            .ok()
            .flatten()
    }

    /// G18c + G19.3: Consumes the exact rug-pull / new-tool pin approval from SQLite (survives restarts).
    pub fn take_pending_rugpull_pin(&self, approval_id: &str) -> Option<PendingRugpullPin> {
        self.store
            .take_pending_rugpull_pin(approval_id)
            .ok()
            .flatten()
    }

    /// G25: Consumes a persisted consequential hard-stop grant (payment/send/delete/calendar_save/price_change).
    pub fn take_pending_consequential_grant(
        &self,
        approval_id: &str,
    ) -> Option<PendingConsequentialGrantRecord> {
        self.store
            .take_pending_consequential_grant(approval_id)
            .ok()
            .flatten()
    }

    /// G25: Consumes a persisted human-takeover handoff record (hands tab back on operator approval).
    pub fn take_pending_takeover_handoff(
        &self,
        approval_id: &str,
    ) -> Option<PendingTakeoverHandoffRecord> {
        self.store
            .take_pending_takeover_handoff(approval_id)
            .ok()
            .flatten()
    }

    /// G26: Consumes any extra single-use grants bundled on one unified approval card.
    pub fn take_pending_extra_grants(&self, approval_id: &str) -> Vec<PendingMcpCall> {
        self.store
            .take_pending_extra_grants(approval_id)
            .unwrap_or_default()
    }

    /// G26 + H-5: Atomically consumes all peeked single-use grants immediately BEFORE a side-effecting tool runs.
    /// Fails closed (`APPROVAL_GRANT_ALREADY_USED`) if ANY peeked grant was already consumed by a
    /// concurrent caller, expired (H-4), or no longer matches — preventing parallel double-execution!
    fn consume_peeked_grants(
        &self,
        peeked_mcp: &mut Vec<PendingMcpCallRecord>,
        peeked_hard_stop: &mut Option<(String, String, CheckoutState)>,
    ) -> Result<()> {
        let mut seen: std::collections::HashSet<(String, String, String, String, String)> =
            std::collections::HashSet::new();
        for g in peeked_mcp.drain(..) {
            let key = (
                g.session_id.clone(),
                g.connector_name.clone(),
                g.tool_name.clone(),
                g.schema_hash.clone(),
                g.args_hash.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            let Some(apr_id) = self.policy.consume_mcp_once(
                &g.session_id,
                &g.connector_name,
                &g.tool_name,
                &g.schema_hash,
                &g.args_hash,
            ) else {
                anyhow::bail!(
                    "APPROVAL_GRANT_ALREADY_USED: Single-use approval ({}/{}) was already consumed or expired; fresh confirmation required.",
                    g.connector_name,
                    g.schema_hash
                );
            };
            let _ = self.store.record_audit(
                "single_use_grant_consumed",
                Some(&g.session_id),
                Some(&g.tool_name),
                true,
                &format!(
                    "Consumed single-use grant ({}/{}) approvalId={}",
                    g.connector_name, g.schema_hash, apr_id
                ),
            );
        }
        if let Some((sid, tid, expected_state)) = peeked_hard_stop.take() {
            if !self
                .hard_stops
                .consume_once_matching(&sid, &tid, &expected_state)
            {
                anyhow::bail!(
                    "APPROVAL_GRANT_ALREADY_USED: Single-use consequential approval on tab {} was already consumed, expired, or no longer matches; fresh confirmation required.",
                    tid
                );
            }
            let _ = self.store.record_audit(
                "consequential_grant_consumed",
                Some(&sid),
                Some("browser_click"),
                true,
                &format!("Consumed single-use consequential grant on tab {}", tid),
            );
        }
        Ok(())
    }

    /// G7: Returns the last `CriticInput` sent to the Blind Critic (useful for audit/tests).
    pub fn last_critic_input(&self) -> Option<CriticInput> {
        self.last_critic_input.lock().unwrap().clone()
    }

    /// G1: Attaches the real background `TaskRunner` wake channel.
    pub fn set_task_wake_sender(&self, tx: tokio::sync::mpsc::UnboundedSender<String>) {
        *self.task_wake_tx.lock().unwrap() = Some(tx);
    }

    /// G1: Signals the background `TaskRunner` to pick up a newly queued or resumed task.
    pub fn wake_task_runner(&self, task_id: &str) {
        if let Some(ref tx) = *self.task_wake_tx.lock().unwrap() {
            let _ = tx.send(task_id.to_string());
        }
    }


    pub fn with_dev_eval_js(mut self, enabled: bool) -> Self {
        self.allow_dev_eval_js = enabled;
        self
    }

    pub fn with_llm_critic(mut self, client: Option<ByoLlmClient>) -> Self {
        self.llm_critic = client;
        self
    }

    pub fn llm_critic_label(&self) -> Option<String> {
        self.llm_critic
            .as_ref()
            .map(|c| format!("{}:{}", c.config.provider.as_str(), c.config.model))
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
        self.handle_jsonrpc_with_context(body, session_token, session_id, ToolExecContext::default())
            .await
    }

    pub async fn handle_jsonrpc_with_context(
        &self,
        body: Value,
        session_token: Option<&str>,
        session_id: Option<&str>,
        ctx: ToolExecContext,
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

                let result = self
                    .execute_tool_with_context(&session, tool_name, args, ctx)
                    .await;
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


    pub async fn execute_tool(
        &self,
        session: &AgentSession,
        tool_name: &str,
        args: Value,
    ) -> Value {
        self.execute_tool_with_context(session, tool_name, args, ToolExecContext::default())
            .await
    }

    pub async fn execute_tool_with_context(
        &self,
        session: &AgentSession,
        tool_name: &str,
        args: Value,
        ctx: ToolExecContext,
    ) -> Value {
        let started_at = std::time::Instant::now();
        // G41 (H-14): For browser_click / browser_type / browser_select_option, hash the semantic
        // element identity (origin + label + stable context + formAction) instead of the ephemeral
        // monotonic ref ID (`e0` -> `e2`), so taking a fresh snapshot after approval preserves grants!
        let args_hash = self.compute_effective_args_hash(&session.id, tool_name, &args);
        let step_url_hint = str_arg(&args, "url")
            .or_else(|| str_arg(&args, "pageUrl"))
            .unwrap_or("local")
            .to_string();
        let task_id_ref = ctx.task_id.as_deref();

        // G24: Clamp permission mode to the STRICTER of the session mode and task autonomyMode
        // BEFORE evaluating any gate or single-use grant (Guard task in Auto session stays Guard!).
        let mut effective_session_owned = session.clone();
        if let Some(mode_ov) = ctx.mode_override {
            effective_session_owned.permission_mode =
                effective_session_owned.permission_mode.strictest(mode_ov);
        }

        // G1 + G26: PEEK (do NOT consume eagerly!) any single-use Ask-mode approval grant strictly
        // matching `(session_id, tool_name, canonical_args_hash)`. Grants are consumed atomically
        // right before the side-effecting tool actually runs — NEVER wasted when a later gate pauses!
        let mut peeked_grants: Vec<PendingMcpCallRecord> = Vec::new();
        let mut peeked_hard_stop: Option<(String, String, CheckoutState)> = None;
        let original_ask_mode =
            effective_session_owned.permission_mode == uab_core::PermissionMode::Ask;
        let mut ask_mode_granted = false;
        if original_ask_mode
            && !tool_name.starts_with("mcp__")
            && tool_name != "os_shell_run"
            && tool_name != "bridge_ask_model"
            && self
                .policy
                .peek_mcp_once(
                    &session.id,
                    "__builtin__",
                    tool_name,
                    "ask_mode",
                    &args_hash,
                )
                .is_some()
        {
            peeked_grants.push(PendingMcpCallRecord {
                session_id: session.id.clone(),
                connector_name: "__builtin__".to_string(),
                tool_name: tool_name.to_string(),
                schema_hash: "ask_mode".to_string(),
                args_hash: args_hash.clone(),
            });
            ask_mode_granted = true;
            effective_session_owned.permission_mode = uab_core::PermissionMode::Auto;
        }
        let ask_mode_ungranted = original_ask_mode && !ask_mode_granted;
        let session = &effective_session_owned;
        // G1f: Only Core's own approval-creation paths may set `created_approval_id`.
        // External MCP servers can NEVER spoof an approvalId via their error text.
        let mut created_approval_id: Option<String> = None;
        // G48 (H-21): When an Ask-mode target has real non-equivalent twins, carry `"button X of Y"`
        // so the Ask-mode approval card displays disambiguation BEFORE the user approves!
        let mut ask_mode_position_hint: Option<String> = None;
        let outcome: Result<Value> = async {
            // 1. External MCP dispatch (`mcp__<connector>__<tool>`) with R9 Rug-Pull Pinning
            if let Some(rest) = tool_name.strip_prefix("mcp__") {
                let mut parts = rest.splitn(2, "__");
                let conn_name = parts.next().unwrap_or_default();
                let orig_tool = parts.next().unwrap_or_default();
                let res = self
                    .invoke_pinned_external_tool(
                        session,
                        conn_name,
                        orig_tool,
                        args.clone(),
                        &mut created_approval_id,
                    )
                    .await?;
                return Ok(make_untrusted_mcp_wrapper(conn_name, orig_tool, res));
            }

            // 2. Built-in Browser MCP tools
            match tool_name {
                "browser_tabs"
                | "browser_open_tab"
                | "browser_close_tab"
                | "browser_navigate"
                | "browser_snapshot" => {
                    self.dispatch_browser_nav_tool(
                        session,
                        tool_name,
                        &args,
                        &args_hash,
                        task_id_ref,
                        &mut peeked_grants,
                        &mut peeked_hard_stop,
                        ask_mode_granted,
                        ask_mode_ungranted,
                        &mut created_approval_id,
                        &mut ask_mode_position_hint,
                    )
                    .await
                }
                "browser_click"
                | "browser_type"
                | "browser_scroll"
                | "browser_get_attribute"
                | "browser_select_option"
                | "browser_eval_js"
                | "browser_screenshot"
                | "browser_release_tab"
                | "browser_group_tab"
                | "vault_fill" => {
                    self.dispatch_browser_act_tool(
                        session,
                        tool_name,
                        &args,
                        &args_hash,
                        task_id_ref,
                        &mut peeked_grants,
                        &mut peeked_hard_stop,
                        ask_mode_granted,
                        ask_mode_ungranted,
                        &mut created_approval_id,
                        &mut ask_mode_position_hint,
                    )
                    .await
                }
                "os_fs_read"
                | "os_fs_write"
                | "os_fs_list"
                | "os_fs_search"
                | "os_shell_run"
                | "os_win_list"
                | "os_win_focus"
                | "os_desktop_screenshot"
                | "bridge_list_peers"
                | "bridge_list_model_providers"
                | "bridge_ask_model"
                | "bridge_send"
                | "bridge_receive"
                | "bridge_request_approval"
                | "ask_human"
                | "wait_for_human"
                | "task_run"
                | "task_status"
                | "task_steer"
                | "node_list" => {
                    self.dispatch_os_and_bridge_tool(
                        session,
                        tool_name,
                        &args,
                        &args_hash,
                        task_id_ref,
                        &mut peeked_grants,
                        &mut peeked_hard_stop,
                        ask_mode_granted,
                        ask_mode_ungranted,
                        &mut created_approval_id,
                        &mut ask_mode_position_hint,
                    )
                    .await
                }
                _ => Err(anyhow::anyhow!("Unknown tool: {}", tool_name)),
            }
        }
        .await;

        let latency_ms = started_at.elapsed().as_millis() as u64;
        match outcome {
            Ok(val) => {
                // G26 + H-5: Every side-effecting tool consumes its peeked grants BEFORE acting.
                // Clear any remaining non-side-effecting grants defensively if present.
                let _ = self.consume_peeked_grants(&mut peeked_grants, &mut peeked_hard_stop);
                if let Ok(ev) = self.store.record_audit(
                    "tool_call",
                    Some(&session.id),
                    Some(tool_name),
                    true,
                    "ok",
                ) {
                    self.emit("audit:event", serde_json::to_value(&ev).unwrap());
                }
                // Skip duplicate 0-cost step for `bridge_ask_model` (already logged with real cost above)
                if tool_name != "bridge_ask_model" {
                    self.record_live_step_with_cost_for_task(
                        session,
                        task_id_ref,
                        tool_name,
                        &step_url_hint,
                        "allow",
                        None,
                        "ok",
                        latency_ms,
                        0,
                        0.0,
                    );
                }
                // H3/R15 + R-IDE-4 defense-in-depth: redact any vault secret, Bridge token, or IDE launch secret from EVERY tool result!
                if let Some(arr) = val.get("content").and_then(|c| c.as_array()) {
                    let redacted_items: Vec<Value> = arr
                        .iter()
                        .map(|item| {
                            let mut cloned = item.clone();
                            if let Some(t) = cloned.get("text").and_then(|v| v.as_str()) {
                                let safe = self.ide_guard.redact_secret(&self.vault.redact_text(t));
                                cloned["text"] = Value::String(safe);
                            }
                            cloned
                        })
                        .collect();
                    let mut out = val.clone();
                    out["content"] = Value::Array(redacted_items);
                    return out;
                }
                let raw_text = serde_json::to_string_pretty(&val).unwrap_or_default();
                let safe_text = self.ide_guard.redact_secret(&self.vault.redact_text(&raw_text));
                json!({
                    "content": [{ "type": "text", "text": safe_text }],
                    "isError": false
                })
            }
            Err(e) => {
                let mut msg = self
                    .ide_guard
                    .redact_secret(&self.vault.redact_text(&e.to_string()));
                let mut linked_approval_id: Option<String> = created_approval_id;
                // In Ask mode, automatically create (or reuse) a structured ApprovalRequest card
                // persisted in SQLite so approving grants exact single-use execution (G1 + G18)
                if msg.starts_with("APPROVAL_REQUIRED:") && linked_approval_id.is_none() {
                    if let Some(existing_id) = self
                        .store
                        .find_open_pending_mcp_call(
                            &session.id,
                            "__builtin__",
                            tool_name,
                            "ask_mode",
                            &args_hash,
                            MCP_APPROVAL_TTL_SECS,
                        )
                        .ok()
                        .flatten()
                    {
                        linked_approval_id = Some(existing_id.clone());
                        msg = format!("{} [approvalId={}]", msg, existing_id);
                    } else {
                        let (mut fields, full_args) =
                            build_structured_args_fields(&self.vault, &self.ide_guard, &args);
                        fields.insert(
                            0,
                            ApprovalField {
                                key: "tool".into(),
                                value: tool_name.to_string(),
                                truncated: false,
                                total_chars: tool_name.chars().count(),
                                priority: true,
                            },
                        );
                        if let Some(ref pos_txt) = ask_mode_position_hint {
                            fields.insert(
                                1,
                                ApprovalField {
                                    key: "position".into(),
                                    value: pos_txt.clone(),
                                    truncated: false,
                                    total_chars: pos_txt.chars().count(),
                                    priority: true,
                                },
                            );
                        }
                        if let Ok(apr) = self.store.create_approval_structured(
                            &session.id,
                            "ask_mode",
                            &format!("{} ({})", tool_name, session.name),
                            &msg,
                            Some(fields),
                            Some(full_args),
                        ) {
                            let _ = self.store.save_pending_mcp_call(
                                &apr.id,
                                &PendingMcpCallRecord {
                                    session_id: session.id.clone(),
                                    connector_name: "__builtin__".to_string(),
                                    tool_name: tool_name.to_string(),
                                    schema_hash: "ask_mode".to_string(),
                                    args_hash: args_hash.clone(),
                                },
                            );
                            self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                            linked_approval_id = Some(apr.id.clone());
                            msg = format!("{} [approvalId={}]", msg, apr.id);
                        }
                    }
                }
                let gate_dec = if linked_approval_id.is_some() || msg.contains("APPROVAL") {
                    "ask"
                } else {
                    "block"
                };
                self.record_live_step_with_cost_for_task(
                    session,
                    task_id_ref,
                    tool_name,
                    &step_url_hint,
                    gate_dec,
                    linked_approval_id.clone(),
                    "blocked",
                    latency_ms,
                    0,
                    0.0,
                );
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
                let mut err_val = tool_err(msg);
                // G1f: Attach Core-owned `_bridgeApprovalId` strictly from Core's own approval creation!
                if let Some(apr_id) = linked_approval_id {
                    err_val["_bridgeApprovalId"] = Value::String(apr_id);
                }
                err_val
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_live_step_with_cost(
        &self,
        session: &AgentSession,
        tool_name: &str,
        url_hint: &str,
        gate_decision: &str,
        approval_id: Option<String>,
        result_code: &str,
        latency_ms: u64,
        cost_tokens: u64,
        cost_usd: f64,
    ) {
        self.record_live_step_with_cost_for_task(
            session,
            None,
            tool_name,
            url_hint,
            gate_decision,
            approval_id,
            result_code,
            latency_ms,
            cost_tokens,
            cost_usd,
        );
    }

    /// G1a: Appends a shapes-only StepLog row directly to `task_id` (when executing inside a task)
    /// or to the session's active running task (for external MCP clients), preventing cross-task
    /// step/cost misattribution when multiple tasks share one session.
    #[allow(clippy::too_many_arguments)]
    pub fn record_live_step_with_cost_for_task(
        &self,
        session: &AgentSession,
        task_id: Option<&str>,
        tool_name: &str,
        url_hint: &str,
        gate_decision: &str,
        approval_id: Option<String>,
        result_code: &str,
        latency_ms: u64,
        cost_tokens: u64,
        cost_usd: f64,
    ) {
        if matches!(tool_name, "task_run" | "task_status" | "task_steer") {
            return;
        }
        let task = match task_id {
            Some(tid) => match self.store.get_task(tid).ok().flatten() {
                Some(t) => t,
                None => return,
            },
            None => match self.store.find_running_task_for_session(&session.id).ok().flatten() {
                Some(t) => t,
                None => return,
            },
        };
        let class = classify_action_with_egress(
            tool_name,
            None,
            Some(url_hint),
            Some(url_hint),
            None,
            false,
            false,
            false,
        );
        let origin = extract_origin(url_hint).unwrap_or_else(|| "local".to_string());
        let path_shape = if url_hint == "local" {
            "/".to_string()
        } else {
            infer_path_shape(url_hint)
        };
        let _ = self.store.append_task_step(TaskStepRecord {
            id: String::new(),
            task_id: task.id,
            step_index: task.step_count + 1,
            ts: String::new(),
            session_id: session.id.clone(),
            agent: session.name.clone(),
            action_class: class.as_str().to_string(),
            ladder_rung: LadderRung::DomAx.as_str().to_string(),
            tool: tool_name.to_string(),
            origin,
            path_shape,
            provenance: "runtime".to_string(),
            critic_decision: None,
            gate_decision: gate_decision.to_string(),
            approval_id,
            digest_hash: None,
            result_code: result_code.to_string(),
            cost_tokens,
            cost_usd,
            latency_ms,
            screenshot_ref: None,
        });
    }
}
