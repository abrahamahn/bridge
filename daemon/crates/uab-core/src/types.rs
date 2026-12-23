use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum PermissionMode {
    /// Read-only inspection allowed; mutating actions are blocked.
    #[default]
    Guard,
    /// Mutating actions enqueue an approval item in the Side Panel / Control Center.
    Ask,
    /// Scoped mutations execute automatically within this session's allowlists.
    Auto,
}


impl PermissionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "ask" => Self::Ask,
            "auto" => Self::Auto,
            _ => Self::Guard,
        }
    }

    /// G24: Returns the stricter of two permission modes (`Guard` > `Ask` > `Auto`).
    pub fn strictest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Guard, _) | (_, Self::Guard) => Self::Guard,
            (Self::Ask, _) | (_, Self::Ask) => Self::Ask,
            (Self::Auto, Self::Auto) => Self::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Paused,
    Revoked,
}

impl SessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "paused" => Self::Paused,
            "revoked" => Self::Revoked,
            _ => Self::Active,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSession {
    pub id: String,
    pub name: String,
    pub status: SessionStatus,
    pub token: String,
    pub permission_mode: PermissionMode,
    pub allow_browser: bool,
    pub allow_os_fs: bool,
    pub allow_os_shell: bool,
    pub allow_os_windows: bool,
    pub allow_bridge: bool,
    /// Specific tab IDs or ["*"] when unrestricted for this session.
    pub allowed_tabs: Vec<String>,
    /// Allowed browser hostnames/URL prefixes or ["*"].
    pub allowed_sites: Vec<String>,
    /// Origins restricted strictly to read-only operations (Origin Sets §5.4).
    #[serde(default)]
    pub read_only_origins: Vec<String>,
    /// When non-empty, only these origins allow mutating browser writes (Origin Sets §5.4).
    #[serde(default)]
    pub read_write_origins: Vec<String>,
    /// External MCP connector names or ["*"].
    pub allowed_mcps: Vec<String>,
    /// Allowed filesystem root directories for OS FS tools.
    pub allowed_paths: Vec<String>,
    /// Explicitly paired peer session IDs allowed to exchange bridge messages.
    pub peer_session_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSessionInput {
    pub name: String,
    pub permission_mode: Option<PermissionMode>,
    pub allow_browser: Option<bool>,
    pub allow_os_fs: Option<bool>,
    pub allow_os_shell: Option<bool>,
    pub allow_os_windows: Option<bool>,
    pub allow_bridge: Option<bool>,
    pub allowed_tabs: Option<Vec<String>>,
    pub allowed_sites: Option<Vec<String>>,
    pub read_only_origins: Option<Vec<String>>,
    pub read_write_origins: Option<Vec<String>>,
    pub allowed_mcps: Option<Vec<String>>,
    pub allowed_paths: Option<Vec<String>>,
    pub peer_session_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSessionInput {
    pub name: Option<String>,
    pub status: Option<SessionStatus>,
    pub permission_mode: Option<PermissionMode>,
    pub allow_browser: Option<bool>,
    pub allow_os_fs: Option<bool>,
    pub allow_os_shell: Option<bool>,
    pub allow_os_windows: Option<bool>,
    pub allow_bridge: Option<bool>,
    pub allowed_tabs: Option<Vec<String>>,
    pub allowed_sites: Option<Vec<String>>,
    pub read_only_origins: Option<Vec<String>>,
    pub read_write_origins: Option<Vec<String>>,
    pub allowed_mcps: Option<Vec<String>>,
    pub allowed_paths: Option<Vec<String>>,
    pub peer_session_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransportKind {
    Stdio,
    Http,
}

impl McpTransportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "http" => Self::Http,
            _ => Self::Stdio,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpConnector {
    pub id: String,
    pub name: String,
    pub transport: McpTransportKind,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub url: Option<String>,
    pub headers: HashMap<String, String>,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateConnectorInput {
    pub name: String,
    pub transport: McpTransportKind,
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    pub url: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    pub enabled: Option<bool>,
    /// G129: Explicit confirmation required before replacing an existing connector with the same name.
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeMessage {
    pub id: String,
    pub from_session_id: String,
    pub to_session_id: String,
    pub body: String,
    pub metadata: serde_json::Value,
    pub read_at: Option<String>,
    pub created_at: String,
}

/// G18: Structured approval field rendered on its own UI row so agent-supplied values
/// containing commas, pipes, or `FullArgs:` can never spoof sibling fields or the full-args block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalField {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub total_chars: usize,
    #[serde(default)]
    pub priority: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    pub id: String,
    pub session_id: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<ApprovalField>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_args: Option<String>,
    pub status: String,
    pub response_note: Option<String>,
    pub created_at: String,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub event_type: String,
    pub session_id: Option<String>,
    pub tool_name: Option<String>,
    pub allowed: bool,
    pub reason: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchSnapshot {
    pub tripped: bool,
    pub reason: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEvent {
    pub event_type: String,
    pub payload: serde_json::Value,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolPin {
    pub connector_name: String,
    pub tool_name: String,
    pub description: String,
    /// G126: Last pinned JSON inputSchema so changed-tool cards can show exact old vs new inputs.
    #[serde(default)]
    pub schema_json: String,
    pub schema_hash: String,
    pub approved: bool,
    /// G18: Operator-only flag marking THIS exact pinned `schema_hash` as read-only.
    /// Defaults to `false` (consequential); server-supplied `readOnlyHint` is NEVER trusted.
    #[serde(default)]
    pub read_only: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedModelProvider {
    pub id: String,
    pub name: String,
    pub kind: String, // "ollama" | "lmstudio" | "openai_compatible" | "openai" | "anthropic" | "gemini" | "grok" | "openrouter" | "subscription_cli" | "mcp_connector"
    pub base_url: Option<String>,
    pub default_model: Option<String>,
    pub account_label: Option<String>,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertModelProviderInput {
    pub id: Option<String>,
    pub name: String,
    pub kind: String,
    pub base_url: Option<String>,
    pub default_model: Option<String>,
    pub account_label: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelSelection {
    pub provider_id: String,
    pub model: String,
    pub effort: String, // "low" | "medium" | "high" | "xhigh"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelDefaults {
    pub default_model: ModelSelection,
    pub light_model: ModelSelection,
    pub image_model: ModelSelection,
    pub permission_mode: String,
    pub auto_attach_tab: bool,
}

impl Default for ModelDefaults {
    fn default() -> Self {
        Self {
            default_model: ModelSelection {
                provider_id: "claude-code".into(),
                model: "sonnet".into(),
                effort: "high".into(),
            },
            light_model: ModelSelection {
                provider_id: "ollama".into(),
                model: "llama3.2".into(),
                effort: "medium".into(),
            },
            image_model: ModelSelection {
                provider_id: "codex".into(),
                model: "gpt-5.4".into(),
                effort: "medium".into(),
            },
            permission_mode: "ask".into(),
            auto_attach_tab: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatThread {
    pub id: String,
    pub title: String,
    pub provider_id: String,
    pub model: String,
    pub effort: String,
    pub remote_thread_id: Option<String>,
    pub message_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredChatMessage {
    pub id: String,
    pub thread_id: String,
    pub role: String,
    pub content: String,
    pub provider_id: Option<String>,
    pub model: Option<String>,
    pub tool_trace: Vec<serde_json::Value>,
    pub meta: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingMcpCallRecord {
    pub session_id: String,
    pub connector_name: String,
    pub tool_name: String,
    pub schema_hash: String,
    pub args_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingConsequentialGrantRecord {
    pub session_id: String,
    pub tab_id: String,
    pub state_json: String,
    #[serde(default)]
    pub ask_tool_name: Option<String>,
    #[serde(default)]
    pub ask_args_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingTakeoverHandoffRecord {
    pub session_id: String,
    pub tab_id: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRugpullPinRecord {
    pub connector_name: String,
    pub tool_name: String,
    pub expected_hash: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskPendingActionRecord {
    pub task_id: String,
    pub approval_id: String,
    pub tool_name: String,
    pub arguments_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobilePushSubscriptionRecord {
    pub device_id: String,
    pub endpoint: String,
    pub p256dh: Option<String>,
    pub auth: Option<String>,
    pub updated_at: String,
}
