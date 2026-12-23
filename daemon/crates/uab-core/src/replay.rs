use crate::vault::{BlindVault, redact_token_prefixes};
use serde::{Deserialize, Serialize};

/// Action ladder rungs per MASTER_PROMPT §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LadderRung {
    #[serde(rename = "1:mcp")]
    Mcp,
    #[serde(rename = "2:webmcp")]
    WebMcp,
    #[serde(rename = "3:dom_ax")]
    DomAx,
    #[serde(rename = "4:vision")]
    Vision,
    #[serde(rename = "5:os_ui")]
    OsUi,
}

impl LadderRung {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mcp => "1:mcp",
            Self::WebMcp => "2:webmcp",
            Self::DomAx => "3:dom_ax",
            Self::Vision => "4:vision",
            Self::OsUi => "5:os_ui",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "1:mcp" => Self::Mcp,
            "2:webmcp" => Self::WebMcp,
            "4:vision" => Self::Vision,
            "5:os_ui" => Self::OsUi,
            _ => Self::DomAx,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTask {
    pub id: String,
    pub session_id: String,
    pub goal: String,
    /// planned | running | waiting_human | paused | completed | failed
    pub status: String,
    pub autonomy_mode: String,
    pub node_name: String,
    pub cost_estimate_usd: f64,
    pub cost_cap_usd: f64,
    pub spent_usd: f64,
    /// G5: True whenever at least one step ran on an unpriced or unknown-usage model/provider.
    #[serde(default)]
    pub cost_unknown: bool,
    pub tokens_used: u64,
    pub step_count: u32,
    pub max_steps: u32,
    #[serde(default)]
    pub record_replay: bool,
    #[serde(default = "default_true")]
    pub autonomous: bool,
    pub steer_note: Option<String>,
    /// G1: Dedicated human-authored steering guidance (never overwritten by status/final-reply text).
    #[serde(default)]
    pub operator_note: Option<String>,
    /// G1: Monotonic counter incremented ONLY on genuine human/operator steering submissions.
    #[serde(default)]
    pub operator_note_seq: i64,
    pub created_at: String,
    pub updated_at: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateTaskInput {
    pub session_id: String,
    pub goal: String,
    pub autonomy_mode: Option<String>,
    pub node_name: Option<String>,
    pub cost_cap_usd: Option<f64>,
    pub max_steps: Option<u32>,
    /// RP1: Replay recording is opt-in per task (never recorded on H-class sites; 7-day retention).
    #[serde(default)]
    pub record_replay: bool,
    /// G1: `true` (default for Mission Control / CLI) runs via Bridge's built-in `TaskRunner`;
    /// `false` tracks a live external MCP agent session without faking `running` or steps.
    pub autonomous: Option<bool>,
    /// G106: Optional start URL validated (http/https only, non-privileged) and seeded BEFORE starting the task.
    #[serde(default)]
    pub start_url: Option<String>,
}

/// Append-only StepLog record (docs/specs/s3-agent-loop-and-critic.md §4).
/// Strictly shapes and hashes ONLY — zero raw page text, zero raw typed values!
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStepRecord {
    pub id: String,
    pub task_id: String,
    pub step_index: u32,
    pub ts: String,
    pub session_id: String,
    pub agent: String,
    pub action_class: String,
    pub ladder_rung: String,
    pub tool: String,
    pub origin: String,
    pub path_shape: String,
    pub provenance: String,
    pub critic_decision: Option<String>,
    pub gate_decision: String,
    pub approval_id: Option<String>,
    pub digest_hash: Option<String>,
    pub result_code: String,
    pub cost_tokens: u64,
    pub cost_usd: f64,
    pub latency_ms: u64,
    pub screenshot_ref: Option<String>,
}

/// Redacted local replay frame stored in SQLite (MASTER_PROMPT §4 / §5.10).
/// Every text summary passes through BOTH `BlindVault::redact_text` and `redact_token_prefixes`
/// before touching SQLite, guaranteeing vault secrets never hit disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayFrame {
    pub id: String,
    pub task_id: String,
    pub step_index: u32,
    pub ts: String,
    pub origin: String,
    pub path_shape: String,
    pub ladder_rung: String,
    pub action_summary: String,
    pub dom_summary_redacted: String,
    pub keyframe_hash: Option<String>,
}

/// Sanitizes replay text so vault secrets and Bridge tokens NEVER persist to SQLite replays.
pub fn redact_for_replay(vault: &BlindVault, raw: &str) -> String {
    let v_redacted = vault.redact_text(raw);
    let tok_redacted = redact_token_prefixes(&v_redacted);
    tok_redacted.chars().take(1200).collect()
}
