use crate::types::{
    AgentSession, ApprovalField, ApprovalRequest, AuditEvent, BridgeMessage, ChatThread,
    CreateConnectorInput, CreateSessionInput, McpConnector, McpTransportKind,
    MobilePushSubscriptionRecord, ModelDefaults, PendingConsequentialGrantRecord,
    PendingMcpCallRecord, PendingRugpullPinRecord, PendingTakeoverHandoffRecord, PermissionMode,
    SavedModelProvider, SessionStatus, StoredChatMessage, TaskPendingActionRecord,
    UpdateSessionInput, UpsertModelProviderInput,
};
use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

fn new_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("{}_{}", prefix, &raw[..14])
}

fn new_token() -> String {
    let a = Uuid::new_v4().simple().to_string();
    let b = Uuid::new_v4().simple().to_string();
    format!("uab_ses_{}{}", a, &b[..16])
}

pub fn slugify_name(input: &str) -> String {
    slugify(input)
}

fn slugify(input: &str) -> String {
    let s: String = input
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = s.trim_matches('-');
    if trimmed.is_empty() {
        format!("session-{}", &Uuid::new_v4().simple().to_string()[..6])
    } else {
        trimmed.chars().take(40).collect()
    }
}

fn normalize_display_name(raw: &str, max_len: usize, label: &str) -> Result<String> {
    let collapsed: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{} cannot be empty", label);
    }
    Ok(trimmed.chars().take(max_len).collect())
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create db dir {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite db {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                token TEXT NOT NULL UNIQUE,
                permission_mode TEXT NOT NULL DEFAULT 'guard',
                allow_browser INTEGER NOT NULL DEFAULT 1,
                allow_os_fs INTEGER NOT NULL DEFAULT 0,
                allow_os_shell INTEGER NOT NULL DEFAULT 0,
                allow_os_windows INTEGER NOT NULL DEFAULT 0,
                allow_bridge INTEGER NOT NULL DEFAULT 1,
                allowed_tabs_json TEXT NOT NULL DEFAULT '[\"*\"]',
                allowed_sites_json TEXT NOT NULL DEFAULT '[\"*\"]',
                allowed_mcps_json TEXT NOT NULL DEFAULT '[]',
                allowed_paths_json TEXT NOT NULL DEFAULT '[]',
                peer_session_ids_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mcp_connectors (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                transport TEXT NOT NULL,
                command TEXT,
                args_json TEXT NOT NULL DEFAULT '[]',
                env_json TEXT NOT NULL DEFAULT '{}',
                url TEXT,
                headers_json TEXT NOT NULL DEFAULT '{}',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bridge_messages (
                id TEXT PRIMARY KEY,
                from_session_id TEXT NOT NULL,
                to_session_id TEXT NOT NULL,
                body TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                read_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_bridge_msgs_to
                ON bridge_messages(to_session_id, read_at, created_at DESC);

            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                response_note TEXT,
                created_at TEXT NOT NULL,
                resolved_at TEXT
            );

            CREATE TABLE IF NOT EXISTS pending_mcp_calls (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL,
                connector_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_rugpull_pins (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
                connector_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                expected_hash TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_consequential_grants (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL,
                tab_id TEXT NOT NULL,
                state_json TEXT NOT NULL,
                ask_tool_name TEXT,
                ask_args_hash TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_takeover_handoffs (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL,
                tab_id TEXT NOT NULL,
                host TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_extra_grants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                approval_id TEXT NOT NULL REFERENCES approvals(id) ON DELETE CASCADE,
                session_id TEXT NOT NULL,
                connector_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                args_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                session_id TEXT,
                tool_name TEXT,
                allowed INTEGER NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);

            CREATE TABLE IF NOT EXISTS mcp_tool_pins (
                connector_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                description TEXT NOT NULL,
                schema_hash TEXT NOT NULL,
                approved INTEGER NOT NULL DEFAULT 1,
                read_only INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (connector_name, tool_name)
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                goal TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                autonomy_mode TEXT NOT NULL DEFAULT 'ask',
                node_name TEXT NOT NULL DEFAULT 'local',
                cost_estimate_usd REAL NOT NULL DEFAULT 0.02,
                cost_cap_usd REAL NOT NULL DEFAULT 1.0,
                spent_usd REAL NOT NULL DEFAULT 0.0,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                step_count INTEGER NOT NULL DEFAULT 0,
                max_steps INTEGER NOT NULL DEFAULT 25,
                record_replay INTEGER NOT NULL DEFAULT 0,
                autonomous INTEGER NOT NULL DEFAULT 1,
                steer_note TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS task_pending_actions (
                task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
                approval_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS task_steps (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                ts TEXT NOT NULL,
                session_id TEXT NOT NULL,
                agent TEXT NOT NULL,
                action_class TEXT NOT NULL,
                ladder_rung TEXT NOT NULL,
                tool TEXT NOT NULL,
                origin TEXT NOT NULL,
                path_shape TEXT NOT NULL,
                provenance TEXT NOT NULL,
                critic_decision TEXT,
                gate_decision TEXT NOT NULL,
                approval_id TEXT,
                digest_hash TEXT,
                result_code TEXT NOT NULL,
                cost_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL DEFAULT 0.0,
                latency_ms INTEGER NOT NULL DEFAULT 0,
                screenshot_ref TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_task_steps_task ON task_steps(task_id, step_index ASC);

            CREATE TABLE IF NOT EXISTS replays (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                ts TEXT NOT NULL,
                origin TEXT NOT NULL,
                path_shape TEXT NOT NULL,
                ladder_rung TEXT NOT NULL,
                action_summary TEXT NOT NULL,
                dom_summary_redacted TEXT NOT NULL,
                keyframe_hash TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_replays_task ON replays(task_id, step_index ASC);

            CREATE TABLE IF NOT EXISTS mobile_devices (
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                algo TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                desktop_confirmed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mobile_push_subscriptions (
                device_id TEXT PRIMARY KEY,
                endpoint TEXT NOT NULL,
                p256dh TEXT,
                auth TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS kv_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS saved_model_providers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                base_url TEXT,
                default_model TEXT,
                account_label TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_threads (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                model TEXT NOT NULL,
                effort TEXT NOT NULL DEFAULT 'high',
                remote_thread_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL REFERENCES chat_threads(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                provider_id TEXT,
                model TEXT,
                tool_trace_json TEXT NOT NULL DEFAULT '[]',
                meta_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_chat_msgs_thread
                ON chat_messages(thread_id, created_at ASC);
            ",
        )?;

        // Backwards-compatible migrations for columns added after initial schema
        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN allowed_sites_json TEXT NOT NULL DEFAULT '[\"*\"]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN read_only_origins_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE sessions ADD COLUMN read_write_origins_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE mcp_tool_pins ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE mcp_tool_pins ADD COLUMN schema_json TEXT NOT NULL DEFAULT '{}'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN record_replay INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN autonomous INTEGER NOT NULL DEFAULT 1",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN operator_note TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN operator_note_seq INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE approvals ADD COLUMN fields_json TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE approvals ADD COLUMN full_args TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE tasks ADD COLUMN cost_unknown INTEGER NOT NULL DEFAULT 0",
            [],
        );

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    // ---------- Sessions ----------

    fn map_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentSession> {
        let tabs_raw: String = row.get("allowed_tabs_json")?;
        let sites_raw: String = row.get("allowed_sites_json")?;
        let ro_raw: String = row
            .get("read_only_origins_json")
            .unwrap_or_else(|_| "[]".to_string());
        let rw_raw: String = row
            .get("read_write_origins_json")
            .unwrap_or_else(|_| "[]".to_string());
        let mcps_raw: String = row.get("allowed_mcps_json")?;
        let paths_raw: String = row.get("allowed_paths_json")?;
        let peers_raw: String = row.get("peer_session_ids_json")?;
        let status_s: String = row.get("status")?;
        let perm_s: String = row.get("permission_mode")?;

        Ok(AgentSession {
            id: row.get("id")?,
            name: row.get("name")?,
            status: SessionStatus::parse(&status_s),
            token: row.get("token")?,
            permission_mode: PermissionMode::parse(&perm_s),
            allow_browser: row.get::<_, i64>("allow_browser")? != 0,
            allow_os_fs: row.get::<_, i64>("allow_os_fs")? != 0,
            allow_os_shell: row.get::<_, i64>("allow_os_shell")? != 0,
            allow_os_windows: row.get::<_, i64>("allow_os_windows")? != 0,
            allow_bridge: row.get::<_, i64>("allow_bridge")? != 0,
            allowed_tabs: serde_json::from_str(&tabs_raw).unwrap_or_default(),
            allowed_sites: serde_json::from_str(&sites_raw).unwrap_or_else(|_| vec!["*".into()]),
            read_only_origins: serde_json::from_str(&ro_raw).unwrap_or_default(),
            read_write_origins: serde_json::from_str(&rw_raw).unwrap_or_default(),
            allowed_mcps: serde_json::from_str(&mcps_raw).unwrap_or_default(),
            allowed_paths: serde_json::from_str(&paths_raw).unwrap_or_default(),
            peer_session_ids: serde_json::from_str(&peers_raw).unwrap_or_default(),
            created_at: row.get("created_at")?,
            updated_at: row.get("updated_at")?,
        })
    }

    pub fn create_session(&self, input: CreateSessionInput) -> Result<AgentSession> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id = new_id("ses");
        let base_name = slugify(&input.name);
        let mut name = base_name.clone();
        let mut idx = 2u32;
        while conn
            .query_row(
                "SELECT 1 FROM sessions WHERE name = ?1",
                params![&name],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
        {
            name = format!("{}-{}", base_name, idx);
            idx += 1;
        }

        let token = new_token();
        let now = now_iso();
        let perm = input.permission_mode.unwrap_or_default();
        let allowed_tabs = input.allowed_tabs.unwrap_or_else(|| vec!["*".to_string()]);
        let allowed_sites = input
            .allowed_sites
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["*".to_string()]);
        let read_only_origins = input.read_only_origins.unwrap_or_default();
        let read_write_origins = input.read_write_origins.unwrap_or_default();
        let allowed_mcps = input.allowed_mcps.unwrap_or_default();
        let allowed_paths = input.allowed_paths.unwrap_or_default();
        let peer_ids = input.peer_session_ids.unwrap_or_default();

        conn.execute(
            "INSERT INTO sessions (
                id, name, status, token, permission_mode,
                allow_browser, allow_os_fs, allow_os_shell, allow_os_windows, allow_bridge,
                allowed_tabs_json, allowed_sites_json, read_only_origins_json, read_write_origins_json,
                allowed_mcps_json, allowed_paths_json, peer_session_ids_json,
                created_at, updated_at
            ) VALUES (?1, ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                &id,
                &name,
                &token,
                perm.as_str(),
                i64::from(input.allow_browser.unwrap_or(true)),
                i64::from(input.allow_os_fs.unwrap_or(false)),
                i64::from(input.allow_os_shell.unwrap_or(false)),
                i64::from(input.allow_os_windows.unwrap_or(false)),
                i64::from(input.allow_bridge.unwrap_or(true)),
                serde_json::to_string(&allowed_tabs)?,
                serde_json::to_string(&allowed_sites)?,
                serde_json::to_string(&read_only_origins)?,
                serde_json::to_string(&read_write_origins)?,
                serde_json::to_string(&allowed_mcps)?,
                serde_json::to_string(&allowed_paths)?,
                serde_json::to_string(&peer_ids)?,
                &now,
                &now,
            ],
        )?;

        drop(conn);
        self.get_session_by_id(&id)?
            .context("created session disappeared")
    }

    pub fn get_session_by_id(&self, id: &str) -> Result<Option<AgentSession>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM sessions WHERE id = ?1 OR name = ?1",
                params![id],
                Self::map_session,
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_session_by_token(&self, token: &str) -> Result<Option<AgentSession>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM sessions WHERE token = ?1",
                params![token],
                Self::map_session,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_sessions(&self) -> Result<Vec<AgentSession>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare("SELECT * FROM sessions ORDER BY updated_at DESC")?;
        let rows = stmt
            .query_map([], Self::map_session)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn update_session(
        &self,
        id: &str,
        patch: UpdateSessionInput,
    ) -> Result<Option<AgentSession>> {
        let Some(cur) = self.get_session_by_id(id)? else {
            return Ok(None);
        };
        let next_status = patch.status.unwrap_or(cur.status);
        let next_token =
            if cur.status == SessionStatus::Revoked && next_status == SessionStatus::Active {
                new_token()
            } else {
                cur.token.clone()
            };

        let next_name = match patch.name {
            Some(ref raw) => normalize_display_name(raw, 48, "Session name")?,
            None => cur.name.clone(),
        };

        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if next_name.to_lowercase() != cur.name.to_lowercase() {
            let taken: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM sessions WHERE LOWER(name) = LOWER(?1) AND id != ?2",
                    params![&next_name, &cur.id],
                    |r| r.get(0),
                )
                .optional()?;
            if taken.is_some() {
                anyhow::bail!("A session named \"{}\" already exists", next_name);
            }
        }
        conn.execute(
            "UPDATE sessions SET
                name = ?1, status = ?2, token = ?3, permission_mode = ?4,
                allow_browser = ?5, allow_os_fs = ?6, allow_os_shell = ?7,
                allow_os_windows = ?8, allow_bridge = ?9,
                allowed_tabs_json = ?10, allowed_sites_json = ?11,
                read_only_origins_json = ?12, read_write_origins_json = ?13,
                allowed_mcps_json = ?14, allowed_paths_json = ?15, peer_session_ids_json = ?16,
                updated_at = ?17
            WHERE id = ?18",
            params![
                next_name,
                next_status.as_str(),
                next_token,
                patch.permission_mode.unwrap_or(cur.permission_mode).as_str(),
                i64::from(patch.allow_browser.unwrap_or(cur.allow_browser)),
                i64::from(patch.allow_os_fs.unwrap_or(cur.allow_os_fs)),
                i64::from(patch.allow_os_shell.unwrap_or(cur.allow_os_shell)),
                i64::from(patch.allow_os_windows.unwrap_or(cur.allow_os_windows)),
                i64::from(patch.allow_bridge.unwrap_or(cur.allow_bridge)),
                serde_json::to_string(&patch.allowed_tabs.unwrap_or(cur.allowed_tabs))?,
                serde_json::to_string(&patch.allowed_sites.unwrap_or(cur.allowed_sites))?,
                serde_json::to_string(
                    &patch.read_only_origins.unwrap_or(cur.read_only_origins)
                )?,
                serde_json::to_string(
                    &patch.read_write_origins.unwrap_or(cur.read_write_origins)
                )?,
                serde_json::to_string(&patch.allowed_mcps.unwrap_or(cur.allowed_mcps))?,
                serde_json::to_string(&patch.allowed_paths.unwrap_or(cur.allowed_paths))?,
                serde_json::to_string(&patch.peer_session_ids.unwrap_or(cur.peer_session_ids))?,
                now_iso(),
                cur.id,
            ],
        )?;
        drop(conn);
        self.get_session_by_id(&cur.id)
    }

    pub fn pair_sessions_bidirectional(&self, id_a: &str, id_b: &str) -> Result<bool> {
        let (Some(mut a), Some(mut b)) =
            (self.get_session_by_id(id_a)?, self.get_session_by_id(id_b)?)
        else {
            return Ok(false);
        };
        if !a.peer_session_ids.contains(&b.id) {
            a.peer_session_ids.push(b.id.clone());
        }
        if !b.peer_session_ids.contains(&a.id) {
            b.peer_session_ids.push(a.id.clone());
        }
        self.update_session(
            &a.id,
            UpdateSessionInput {
                peer_session_ids: Some(a.peer_session_ids),
                ..Default::default()
            },
        )?;
        self.update_session(
            &b.id,
            UpdateSessionInput {
                peer_session_ids: Some(b.peer_session_ids),
                ..Default::default()
            },
        )?;
        Ok(true)
    }

    /// Pauses every active session (invoked by the global Kill Switch per UAB §3.2).
    pub fn pause_all_active_sessions(&self) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute(
            "UPDATE sessions SET status = 'paused', updated_at = ?1 WHERE status = 'active'",
            params![now_iso()],
        )?;
        Ok(changed)
    }

    /// Revokes & rotates tokens for every active/paused session on clean daemon quit.
    pub fn disconnect_all_active_sessions(&self) -> Result<usize> {
        let active: Vec<AgentSession> = self
            .list_sessions()?
            .into_iter()
            .filter(|s| s.status == SessionStatus::Active)
            .collect();
        if active.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        for s in &active {
            conn.execute(
                "UPDATE sessions SET status = 'revoked', token = ?1, updated_at = ?2 WHERE id = ?3",
                params![new_token(), &now, &s.id],
            )?;
        }
        drop(conn);
        for s in &active {
            let _ = self.stop_tasks_for_session(
                &s.id,
                "SESSION_INACTIVE: bound session revoked; task stopped.",
            );
        }
        Ok(active.len())
    }

    pub fn delete_session(&self, id: &str) -> Result<bool> {
        let target_ids: Vec<String> = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let mut stmt =
                conn.prepare("SELECT id FROM sessions WHERE id = ?1 OR name = ?1")?;
            stmt.query_map(params![id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?
        };
        for sid in &target_ids {
            let _ = self.stop_tasks_for_session(
                sid,
                "SESSION_NOT_FOUND: bound session deleted; task stopped.",
            );
        }
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute(
            "DELETE FROM sessions WHERE id = ?1 OR name = ?1",
            params![id],
        )?;
        Ok(changed > 0)
    }

    /// G1: Transitions any non-terminal tasks (both autonomous and external-tracked) for a
    /// deleted/revoked session to `failed` and clears pending approvals so they never stick as `running`.
    pub fn stop_tasks_for_session(
        &self,
        session_id: &str,
        reason: &str,
    ) -> Result<Vec<crate::replay::AgentTask>> {
        let now = now_iso();
        let affected_ids: Vec<String> = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT id FROM tasks
                 WHERE session_id = ?1
                   AND status IN ('queued', 'running', 'waiting_human', 'paused')",
            )?;
            let ids = stmt
                .query_map(params![session_id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            for tid in &ids {
                conn.execute(
                    "UPDATE tasks SET status = 'failed', steer_note = ?1, updated_at = ?2 WHERE id = ?3",
                    params![reason, &now, tid],
                )?;
                Self::cancel_pending_approvals_for_task_locked(&conn, tid, reason, &now)?;
            }
            ids
        };
        let mut updated = Vec::new();
        for tid in affected_ids {
            if let Some(t) = self.get_task(&tid)? {
                updated.push(t);
            }
        }
        Ok(updated)
    }

    /// G1: Closes external tracked (`autonomous = 0`) tasks whose agent left without calling `task_steer`,
    /// once idle past `max_idle_secs` (or immediately on boot when `max_idle_secs == 0`).
    pub fn expire_stale_external_tasks(
        &self,
        max_idle_secs: i64,
    ) -> Result<Vec<crate::replay::AgentTask>> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let reason = if max_idle_secs <= 0 {
            "External agent disconnected before restart; tracked task closed."
        } else {
            "External agent inactive past idle timeout; tracked task closed."
        };
        let stale_ids: Vec<String> = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT id, updated_at FROM tasks
                 WHERE autonomous = 0
                   AND status IN ('queued', 'running', 'waiting_human')",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<rusqlite::Result<Vec<(String, String)>>>()?;
            let mut ids = Vec::new();
            for (tid, updated_at) in rows {
                let is_stale = if max_idle_secs <= 0 {
                    true
                } else {
                    chrono::DateTime::parse_from_rfc3339(&updated_at)
                        .map(|dt| (now_dt - dt.with_timezone(&Utc)).num_seconds() >= max_idle_secs)
                        .unwrap_or(true)
                };
                if is_stale {
                    conn.execute(
                        "UPDATE tasks SET status = 'failed', steer_note = ?1, updated_at = ?2 WHERE id = ?3",
                        params![reason, &now, &tid],
                    )?;
                    Self::cancel_pending_approvals_for_task_locked(&conn, &tid, reason, &now)?;
                    ids.push(tid);
                }
            }
            ids
        };
        let mut updated = Vec::new();
        for tid in stale_ids {
            if let Some(t) = self.get_task(&tid)? {
                updated.push(t);
            }
        }
        Ok(updated)
    }

    /// Test helper for G1 external-task idle expiry tests.
    pub fn backdate_task_updated_at(&self, id: &str, updated_at_iso: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE tasks SET updated_at = ?1 WHERE id = ?2",
            params![updated_at_iso, id],
        )?;
        Ok(())
    }

    // ---------- External MCP Connectors ----------

    fn map_connector(row: &rusqlite::Row<'_>) -> rusqlite::Result<McpConnector> {
        let t: String = row.get("transport")?;
        let args_raw: String = row.get("args_json")?;
        let env_raw: String = row.get("env_json")?;
        let headers_raw: String = row.get("headers_json")?;
        Ok(McpConnector {
            id: row.get("id")?,
            name: row.get("name")?,
            transport: McpTransportKind::parse(&t),
            command: row.get("command")?,
            args: serde_json::from_str(&args_raw).unwrap_or_default(),
            env: serde_json::from_str::<HashMap<String, String>>(&env_raw).unwrap_or_default(),
            url: row.get("url")?,
            headers: serde_json::from_str::<HashMap<String, String>>(&headers_raw)
                .unwrap_or_default(),
            enabled: row.get::<_, i64>("enabled")? != 0,
            created_at: row.get("created_at")?,
            updated_at: row.get("updated_at")?,
        })
    }

    pub fn upsert_connector(&self, input: CreateConnectorInput) -> Result<McpConnector> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let name = slugify(&input.name);
        let now = now_iso();
        let existing_id: Option<String> = conn
            .query_row(
                "SELECT id FROM mcp_connectors WHERE name = ?1",
                params![&name],
                |r| r.get(0),
            )
            .optional()?;

        let id = existing_id.unwrap_or_else(|| new_id("mcp"));
        conn.execute(
            "INSERT INTO mcp_connectors (
                id, name, transport, command, args_json, env_json, url, headers_json, enabled, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(name) DO UPDATE SET
                transport = excluded.transport,
                command = excluded.command,
                args_json = excluded.args_json,
                env_json = excluded.env_json,
                url = excluded.url,
                headers_json = excluded.headers_json,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at",
            params![
                &id,
                &name,
                input.transport.as_str(),
                input.command,
                serde_json::to_string(&input.args)?,
                serde_json::to_string(&input.env)?,
                input.url,
                serde_json::to_string(&input.headers)?,
                i64::from(input.enabled.unwrap_or(true)),
                &now,
                &now,
            ],
        )?;
        drop(conn);
        self.get_connector(&name)?
            .context("connector disappeared after upsert")
    }

    pub fn get_connector(&self, id_or_name: &str) -> Result<Option<McpConnector>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM mcp_connectors WHERE id = ?1 OR name = ?1",
                params![id_or_name],
                Self::map_connector,
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_connectors(&self) -> Result<Vec<McpConnector>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare("SELECT * FROM mcp_connectors ORDER BY name ASC")?;
        let rows = stmt
            .query_map([], Self::map_connector)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_connector(&self, id_or_name: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute(
            "DELETE FROM mcp_connectors WHERE id = ?1 OR name = ?1",
            params![id_or_name],
        )?;
        Ok(changed > 0)
    }

    // ---------- Peer-to-Peer Bridge Messages ----------

    pub fn create_message(
        &self,
        from_session_id: &str,
        to_session_id: &str,
        body: &str,
        metadata: serde_json::Value,
    ) -> Result<BridgeMessage> {
        let id = new_id("msg");
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO bridge_messages (id, from_session_id, to_session_id, body, metadata_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &id,
                from_session_id,
                to_session_id,
                body,
                serde_json::to_string(&metadata)?,
                &now
            ],
        )?;
        Ok(BridgeMessage {
            id,
            from_session_id: from_session_id.to_string(),
            to_session_id: to_session_id.to_string(),
            body: body.to_string(),
            metadata,
            read_at: None,
            created_at: now,
        })
    }

    pub fn list_messages_for_session(
        &self,
        session_id: &str,
        unread_only: bool,
        mark_read: bool,
        limit: usize,
    ) -> Result<Vec<BridgeMessage>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sql = if unread_only {
            "SELECT * FROM bridge_messages WHERE to_session_id = ?1 AND read_at IS NULL ORDER BY created_at DESC LIMIT ?2"
        } else {
            "SELECT * FROM bridge_messages WHERE to_session_id = ?1 OR from_session_id = ?1 ORDER BY created_at DESC LIMIT ?2"
        };
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt
            .query_map(params![session_id, limit as i64], |r| {
                let meta_raw: String = r.get("metadata_json")?;
                Ok(BridgeMessage {
                    id: r.get("id")?,
                    from_session_id: r.get("from_session_id")?,
                    to_session_id: r.get("to_session_id")?,
                    body: r.get("body")?,
                    metadata: serde_json::from_str(&meta_raw)
                        .unwrap_or_else(|_| serde_json::json!({})),
                    read_at: r.get("read_at")?,
                    created_at: r.get("created_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        if mark_read && !rows.is_empty() {
            let now = now_iso();
            for m in &mut rows {
                if m.to_session_id == session_id && m.read_at.is_none() {
                    conn.execute(
                        "UPDATE bridge_messages SET read_at = ?1 WHERE id = ?2",
                        params![&now, &m.id],
                    )?;
                    m.read_at = Some(now.clone());
                }
            }
        }
        rows.reverse();
        Ok(rows)
    }

    // ---------- Approvals / Verifications ----------

    fn map_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRequest> {
        let fields_json: Option<String> = r.get("fields_json").unwrap_or(None);
        let fields = fields_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Vec<ApprovalField>>(raw).ok());
        let full_args: Option<String> = r.get("full_args").unwrap_or(None);
        Ok(ApprovalRequest {
            id: r.get("id")?,
            session_id: r.get("session_id")?,
            category: r.get("category")?,
            title: r.get("title")?,
            detail: r.get("detail")?,
            fields,
            full_args,
            status: r.get("status")?,
            response_note: r.get("response_note")?,
            created_at: r.get("created_at")?,
            resolved_at: r.get("resolved_at")?,
        })
    }

    pub fn create_approval(
        &self,
        session_id: &str,
        category: &str,
        title: &str,
        detail: &str,
    ) -> Result<ApprovalRequest> {
        self.create_approval_structured(session_id, category, title, detail, None, None)
    }

    pub fn create_approval_structured(
        &self,
        session_id: &str,
        category: &str,
        title: &str,
        detail: &str,
        fields: Option<Vec<ApprovalField>>,
        full_args: Option<String>,
    ) -> Result<ApprovalRequest> {
        let id = new_id("apr");
        let now = now_iso();
        let fields_json = fields
            .as_ref()
            .and_then(|f| serde_json::to_string(f).ok());
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO approvals (id, session_id, category, title, detail, fields_json, full_args, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8)",
            params![&id, session_id, category, title, detail, &fields_json, &full_args, &now],
        )?;
        Ok(ApprovalRequest {
            id,
            session_id: session_id.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            detail: detail.to_string(),
            fields,
            full_args,
            status: "pending".to_string(),
            response_note: None,
            created_at: now,
            resolved_at: None,
        })
    }

    pub fn list_approvals(&self, pending_only: bool, limit: usize) -> Result<Vec<ApprovalRequest>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let sql = if pending_only {
            "SELECT * FROM approvals WHERE status = 'pending' ORDER BY created_at DESC LIMIT ?1"
        } else {
            "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map(params![limit as i64], Self::map_approval)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<ApprovalRequest>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM approvals WHERE id = ?1",
                params![id],
                Self::map_approval,
            )
            .optional()?;
        Ok(row)
    }

    pub fn save_pending_mcp_call(
        &self,
        approval_id: &str,
        rec: &PendingMcpCallRecord,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_mcp_calls (
                approval_id, session_id, connector_name, tool_name, schema_hash, args_hash, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval_id,
                &rec.session_id,
                &rec.connector_name,
                &rec.tool_name,
                &rec.schema_hash,
                &rec.args_hash,
                now_iso(),
            ],
        )?;
        Ok(())
    }

    pub fn find_open_pending_mcp_call(
        &self,
        session_id: &str,
        connector_name: &str,
        tool_name: &str,
        schema_hash: &str,
        args_hash: &str,
        max_age_secs: i64,
    ) -> Result<Option<String>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(max_age_secs)).to_rfc3339();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id: Option<String> = conn
            .query_row(
                "SELECT p.approval_id
                 FROM pending_mcp_calls p
                 JOIN approvals a ON a.id = p.approval_id
                 WHERE a.status = 'pending'
                   AND p.session_id = ?1
                   AND p.connector_name = ?2
                   AND p.tool_name = ?3
                   AND p.schema_hash = ?4
                   AND p.args_hash = ?5
                   AND a.created_at >= ?6
                 ORDER BY a.created_at DESC
                 LIMIT 1",
                params![session_id, connector_name, tool_name, schema_hash, args_hash, cutoff],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    pub fn take_pending_mcp_call(&self, approval_id: &str) -> Result<Option<PendingMcpCallRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let rec = conn
            .query_row(
                "SELECT session_id, connector_name, tool_name, schema_hash, args_hash
                 FROM pending_mcp_calls WHERE approval_id = ?1",
                params![approval_id],
                |r| {
                    Ok(PendingMcpCallRecord {
                        session_id: r.get(0)?,
                        connector_name: r.get(1)?,
                        tool_name: r.get(2)?,
                        schema_hash: r.get(3)?,
                        args_hash: r.get(4)?,
                    })
                },
            )
            .optional()?;
        if rec.is_some() {
            conn.execute(
                "DELETE FROM pending_mcp_calls WHERE approval_id = ?1",
                params![approval_id],
            )?;
        }
        Ok(rec)
    }

    pub fn save_pending_rugpull_pin(
        &self,
        approval_id: &str,
        rec: &PendingRugpullPinRecord,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_rugpull_pins (
                approval_id, connector_name, tool_name, expected_hash, description, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                approval_id,
                &rec.connector_name,
                &rec.tool_name,
                &rec.expected_hash,
                &rec.description,
                now_iso(),
            ],
        )?;
        Ok(())
    }

    pub fn find_open_pending_rugpull_pin(
        &self,
        connector_name: &str,
        tool_name: &str,
        expected_hash: &str,
        max_age_secs: i64,
    ) -> Result<Option<String>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(max_age_secs)).to_rfc3339();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id: Option<String> = conn
            .query_row(
                "SELECT p.approval_id
                 FROM pending_rugpull_pins p
                 JOIN approvals a ON a.id = p.approval_id
                 WHERE a.status = 'pending'
                   AND p.connector_name = ?1
                   AND p.tool_name = ?2
                   AND p.expected_hash = ?3
                   AND a.created_at >= ?4
                 ORDER BY a.created_at DESC
                 LIMIT 1",
                params![connector_name, tool_name, expected_hash, cutoff],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    pub fn take_pending_rugpull_pin(
        &self,
        approval_id: &str,
    ) -> Result<Option<PendingRugpullPinRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let rec = conn
            .query_row(
                "SELECT connector_name, tool_name, expected_hash, description
                 FROM pending_rugpull_pins WHERE approval_id = ?1",
                params![approval_id],
                |r| {
                    Ok(PendingRugpullPinRecord {
                        connector_name: r.get(0)?,
                        tool_name: r.get(1)?,
                        expected_hash: r.get(2)?,
                        description: r.get(3)?,
                    })
                },
            )
            .optional()?;
        if rec.is_some() {
            conn.execute(
                "DELETE FROM pending_rugpull_pins WHERE approval_id = ?1",
                params![approval_id],
            )?;
        }
        Ok(rec)
    }

    // ---------- G25/G26: Consequential, Takeover & Multi-Gate Pending Grants ----------

    pub fn save_pending_consequential_grant(
        &self,
        approval_id: &str,
        rec: &PendingConsequentialGrantRecord,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_consequential_grants (
                approval_id, session_id, tab_id, state_json, ask_tool_name, ask_args_hash, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval_id,
                &rec.session_id,
                &rec.tab_id,
                &rec.state_json,
                &rec.ask_tool_name,
                &rec.ask_args_hash,
                now_iso(),
            ],
        )?;
        Ok(())
    }

    pub fn take_pending_consequential_grant(
        &self,
        approval_id: &str,
    ) -> Result<Option<PendingConsequentialGrantRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let rec = conn
            .query_row(
                "SELECT session_id, tab_id, state_json, ask_tool_name, ask_args_hash
                 FROM pending_consequential_grants WHERE approval_id = ?1",
                params![approval_id],
                |r| {
                    Ok(PendingConsequentialGrantRecord {
                        session_id: r.get(0)?,
                        tab_id: r.get(1)?,
                        state_json: r.get(2)?,
                        ask_tool_name: r.get(3)?,
                        ask_args_hash: r.get(4)?,
                    })
                },
            )
            .optional()?;
        if rec.is_some() {
            conn.execute(
                "DELETE FROM pending_consequential_grants WHERE approval_id = ?1",
                params![approval_id],
            )?;
        }
        Ok(rec)
    }

    /// G47 (H-20) + G48 (H-21) + G54 (H-27): Reuses an open pending consequential card iff its
    /// semantic `CheckoutState` matches via `ConsequentialActionGuard::states_match`:
    /// - ignores ephemeral `target` ref across resnapshots when `!pin_target_ref` (no duplicate cards!)
    /// - distinguishes different message payloads (`payload_hash`) so message B gets its own card
    /// - distinguishes different real twins (`pin_target_ref == true`) so twin 2 gets its own card.
    pub fn find_open_pending_consequential_grant(
        &self,
        session_id: &str,
        tab_id: &str,
        current_state: &crate::CheckoutState,
        max_age_secs: i64,
    ) -> Result<Option<String>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(max_age_secs)).to_rfc3339();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT p.approval_id, p.state_json
             FROM pending_consequential_grants p
             JOIN approvals a ON a.id = p.approval_id
             WHERE a.status = 'pending'
               AND p.session_id = ?1
               AND p.tab_id = ?2
               AND a.created_at >= ?3
             ORDER BY a.created_at DESC
             LIMIT 32",
        )?;
        let rows = stmt.query_map(params![session_id, tab_id, cutoff], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (approval_id, raw_json) = row?;
            if let Ok(pending_state) = serde_json::from_str::<crate::CheckoutState>(&raw_json)
                && crate::ConsequentialActionGuard::states_match(&pending_state, current_state)
            {
                return Ok(Some(approval_id));
            }
        }
        Ok(None)
    }

    pub fn save_pending_takeover_handoff(
        &self,
        approval_id: &str,
        rec: &PendingTakeoverHandoffRecord,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO pending_takeover_handoffs (
                approval_id, session_id, tab_id, host, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![approval_id, &rec.session_id, &rec.tab_id, &rec.host, now_iso()],
        )?;
        Ok(())
    }

    pub fn take_pending_takeover_handoff(
        &self,
        approval_id: &str,
    ) -> Result<Option<PendingTakeoverHandoffRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let rec = conn
            .query_row(
                "SELECT session_id, tab_id, host
                 FROM pending_takeover_handoffs WHERE approval_id = ?1",
                params![approval_id],
                |r| {
                    Ok(PendingTakeoverHandoffRecord {
                        session_id: r.get(0)?,
                        tab_id: r.get(1)?,
                        host: r.get(2)?,
                    })
                },
            )
            .optional()?;
        if rec.is_some() {
            conn.execute(
                "DELETE FROM pending_takeover_handoffs WHERE approval_id = ?1",
                params![approval_id],
            )?;
        }
        Ok(rec)
    }

    pub fn add_pending_extra_grant(
        &self,
        approval_id: &str,
        rec: &PendingMcpCallRecord,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO pending_extra_grants (
                approval_id, session_id, connector_name, tool_name, schema_hash, args_hash, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval_id,
                &rec.session_id,
                &rec.connector_name,
                &rec.tool_name,
                &rec.schema_hash,
                &rec.args_hash,
                now_iso(),
            ],
        )?;
        Ok(())
    }

    pub fn take_pending_extra_grants(
        &self,
        approval_id: &str,
    ) -> Result<Vec<PendingMcpCallRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT session_id, connector_name, tool_name, schema_hash, args_hash
             FROM pending_extra_grants WHERE approval_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map(params![approval_id], |r| {
                Ok(PendingMcpCallRecord {
                    session_id: r.get(0)?,
                    connector_name: r.get(1)?,
                    tool_name: r.get(2)?,
                    schema_hash: r.get(3)?,
                    args_hash: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !rows.is_empty() {
            conn.execute(
                "DELETE FROM pending_extra_grants WHERE approval_id = ?1",
                params![approval_id],
            )?;
        }
        Ok(rows)
    }

    /// G28: Expires ALL pending approvals (regardless of category) older than `ttl_secs`
    /// and cleans up their pending grant records so stale cards never survive.
    pub fn expire_stale_approvals(&self, ttl_secs: i64) -> Result<Vec<ApprovalRequest>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(ttl_secs.max(1))).to_rfc3339();
        let now = now_iso();
        let expired_ids: Vec<String> = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT id FROM approvals WHERE status = 'pending' AND created_at < ?1",
            )?;
            let ids = stmt
                .query_map(params![&cutoff], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            for id in &ids {
                conn.execute(
                    "UPDATE approvals SET status = 'expired', response_note = ?1, resolved_at = ?2 WHERE id = ?3 AND status = 'pending'",
                    params!["Approval card expired after 15 minutes", &now, id],
                )?;
                // G116: Never leave a waiting_human task stranded when its approval card expires!
                conn.execute(
                    "UPDATE tasks
                     SET status = 'failed', steer_note = ?1, updated_at = ?2
                     WHERE status = 'waiting_human'
                       AND id IN (SELECT task_id FROM task_pending_actions WHERE approval_id = ?3)",
                    params!["Approval card expired after 15 minutes", &now, id],
                )?;
                conn.execute("DELETE FROM task_pending_actions WHERE approval_id = ?1", params![id])?;
                conn.execute("DELETE FROM pending_mcp_calls WHERE approval_id = ?1", params![id])?;
                conn.execute("DELETE FROM pending_rugpull_pins WHERE approval_id = ?1", params![id])?;
                conn.execute("DELETE FROM pending_consequential_grants WHERE approval_id = ?1", params![id])?;
                conn.execute("DELETE FROM pending_takeover_handoffs WHERE approval_id = ?1", params![id])?;
                conn.execute("DELETE FROM pending_extra_grants WHERE approval_id = ?1", params![id])?;
            }
            ids
        };
        let mut out = Vec::new();
        for id in expired_ids {
            if let Some(a) = self.get_approval(&id)? {
                out.push(a);
            }
        }
        Ok(out)
    }

    pub fn resolve_approval(
        &self,
        id: &str,
        status: &str,
        response_note: Option<String>,
    ) -> Result<Option<ApprovalRequest>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        let changed = conn.execute(
            "UPDATE approvals SET status = ?1, response_note = ?2, resolved_at = ?3 WHERE id = ?4 AND status = 'pending'",
            params![status, response_note, &now, id],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        let row = conn
            .query_row(
                "SELECT * FROM approvals WHERE id = ?1",
                params![id],
                Self::map_approval,
            )
            .optional()?;
        Ok(row)
    }

    fn cancel_approval_locked(
        conn: &rusqlite::Connection,
        approval_id: &str,
        reason: &str,
        now: &str,
    ) -> Result<bool> {
        let changed = conn.execute(
            "UPDATE approvals SET status = 'cancelled', response_note = ?1, resolved_at = ?2 WHERE id = ?3 AND status = 'pending'",
            params![reason, now, approval_id],
        )?;
        conn.execute(
            "DELETE FROM pending_mcp_calls WHERE approval_id = ?1",
            params![approval_id],
        )?;
        conn.execute(
            "DELETE FROM pending_extra_grants WHERE approval_id = ?1",
            params![approval_id],
        )?;
        conn.execute(
            "DELETE FROM pending_consequential_grants WHERE approval_id = ?1",
            params![approval_id],
        )?;
        conn.execute(
            "DELETE FROM pending_takeover_handoffs WHERE approval_id = ?1",
            params![approval_id],
        )?;
        Ok(changed > 0)
    }

    fn cancel_pending_approvals_for_task_locked(
        conn: &rusqlite::Connection,
        task_id: &str,
        reason: &str,
        now: &str,
    ) -> Result<usize> {
        let apr_ids: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT approval_id FROM task_pending_actions WHERE task_id = ?1",
            )?;
            stmt.query_map(params![task_id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?
        };
        let mut cancelled = 0usize;
        for aid in apr_ids {
            if Self::cancel_approval_locked(conn, &aid, reason, now)? {
                cancelled += 1;
            }
        }
        conn.execute(
            "DELETE FROM task_pending_actions WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(cancelled)
    }

    /// H-4 / G27: Cancels a single pending approval card and removes its persisted pending grants.
    pub fn cancel_approval_if_pending(&self, approval_id: &str, reason: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        Self::cancel_approval_locked(&conn, approval_id, reason, &now)
    }

    /// G28 helper for expiry tests: updates an approval's `created_at` timestamp.
    pub fn backdate_approval_created_at(&self, id: &str, created_at_iso: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE approvals SET created_at = ?1 WHERE id = ?2",
            params![created_at_iso, id],
        )?;
        Ok(())
    }

    /// H-4: Cancels all pending approval cards and wipes their persisted pending grants (used on Global Kill Switch).
    pub fn cancel_all_pending_approvals(&self, reason: &str) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn.unchecked_transaction()?;
        let now = now_iso();
        let ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM approvals WHERE status = 'pending'")?;
            stmt.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?
        };
        let mut cancelled = 0usize;
        for aid in ids {
            if Self::cancel_approval_locked(&tx, &aid, reason, &now)? {
                cancelled += 1;
            }
        }
        // G116: Transition any waiting_human tasks immediately so they never wait forever on cancelled approvals!
        let pause_note = format!("Paused: pending approval cancelled ({})", reason);
        tx.execute(
            "UPDATE tasks
             SET status = 'paused', steer_note = ?1, updated_at = ?2
             WHERE status = 'waiting_human'",
            params![&pause_note, &now],
        )?;
        tx.execute("DELETE FROM task_pending_actions", [])?;
        tx.commit()?;
        Ok(cancelled)
    }

    /// G113 + G116: Pauses ALL active tasks (`queued`, `running`, `waiting_human`) across BOTH
    /// autonomous Mission Control tasks and external MCP tracked records when the kill switch trips,
    /// clearing `task_pending_actions` so nothing can stay `running` or `waiting_human` after halt.
    pub fn pause_all_active_tasks(&self, reason: &str) -> Result<Vec<crate::replay::AgentTask>> {
        let now = now_iso();
        let affected_ids: Vec<String> = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let mut stmt = conn.prepare(
                "SELECT id FROM tasks WHERE status IN ('queued', 'running', 'waiting_human')",
            )?;
            let ids = stmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            for tid in &ids {
                conn.execute(
                    "UPDATE tasks SET status = 'paused', steer_note = ?1, updated_at = ?2 WHERE id = ?3",
                    params![reason, &now, tid],
                )?;
            }
            conn.execute("DELETE FROM task_pending_actions", [])?;
            ids
        };
        let mut out = Vec::new();
        for tid in affected_ids {
            if let Some(t) = self.get_task(&tid)? {
                out.push(t);
            }
        }
        Ok(out)
    }

    // ---------- Audit Events ----------

    pub fn record_audit(
        &self,
        event_type: &str,
        session_id: Option<&str>,
        tool_name: Option<&str>,
        allowed: bool,
        reason: &str,
    ) -> Result<AuditEvent> {
        let id = new_id("aud");
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO audit_events (id, event_type, session_id, tool_name, allowed, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id,
                event_type,
                session_id,
                tool_name,
                i64::from(allowed),
                reason,
                &now
            ],
        )?;
        Ok(AuditEvent {
            id,
            event_type: event_type.to_string(),
            session_id: session_id.map(str::to_string),
            tool_name: tool_name.map(str::to_string),
            allowed,
            reason: reason.to_string(),
            created_at: now,
        })
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt =
            conn.prepare("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT ?1")?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(AuditEvent {
                    id: r.get("id")?,
                    event_type: r.get("event_type")?,
                    session_id: r.get("session_id")?,
                    tool_name: r.get("tool_name")?,
                    allowed: r.get::<_, i64>("allowed")? != 0,
                    reason: r.get("reason")?,
                    created_at: r.get("created_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    // ---------- MCP Tool Description Pins (R9 Rug-Pull Protection) ----------

    pub fn get_tool_pin(
        &self,
        connector_name: &str,
        tool_name: &str,
    ) -> Result<Option<crate::types::McpToolPin>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM mcp_tool_pins WHERE connector_name = ?1 AND tool_name = ?2",
                params![connector_name, tool_name],
                |r| {
                    Ok(crate::types::McpToolPin {
                        connector_name: r.get("connector_name")?,
                        tool_name: r.get("tool_name")?,
                        description: r.get("description")?,
                        schema_json: r
                            .get::<_, String>("schema_json")
                            .unwrap_or_else(|_| "{}".to_string()),
                        schema_hash: r.get("schema_hash")?,
                        approved: r.get::<_, i64>("approved")? != 0,
                        read_only: r.get::<_, i64>("read_only").unwrap_or(0) != 0,
                        updated_at: r.get("updated_at")?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn upsert_tool_pin(
        &self,
        connector_name: &str,
        tool_name: &str,
        description: &str,
        schema_hash: &str,
        approved: bool,
    ) -> Result<crate::types::McpToolPin> {
        let existing_schema = self
            .get_tool_pin(connector_name, tool_name)
            .ok()
            .flatten()
            .map(|p| p.schema_json)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "{}".to_string());
        self.upsert_tool_pin_with_schema(
            connector_name,
            tool_name,
            description,
            &existing_schema,
            schema_hash,
            approved,
        )
    }

    pub fn upsert_tool_pin_with_schema(
        &self,
        connector_name: &str,
        tool_name: &str,
        description: &str,
        schema_json: &str,
        schema_hash: &str,
        approved: bool,
    ) -> Result<crate::types::McpToolPin> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        // G18: Preserve operator `read_only` ONLY if `schema_hash` is unchanged;
        // any hash drift resets `read_only` to 0 (consequential by default).
        let existing_ro: i64 = conn
            .query_row(
                "SELECT schema_hash, read_only FROM mcp_tool_pins WHERE connector_name = ?1 AND tool_name = ?2",
                params![connector_name, tool_name],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1).unwrap_or(0))),
            )
            .optional()?
            .and_then(|(old_hash, ro)| if old_hash == schema_hash { Some(ro) } else { None })
            .unwrap_or(0);
        conn.execute(
            "INSERT INTO mcp_tool_pins (connector_name, tool_name, description, schema_json, schema_hash, approved, read_only, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(connector_name, tool_name) DO UPDATE SET
               description = excluded.description,
               schema_json = excluded.schema_json,
               schema_hash = excluded.schema_hash,
               approved = excluded.approved,
               read_only = excluded.read_only,
               updated_at = excluded.updated_at",
            params![
                connector_name,
                tool_name,
                description,
                schema_json,
                schema_hash,
                approved as i64,
                existing_ro,
                &now
            ],
        )?;
        Ok(crate::types::McpToolPin {
            connector_name: connector_name.to_string(),
            tool_name: tool_name.to_string(),
            description: description.to_string(),
            schema_json: schema_json.to_string(),
            schema_hash: schema_hash.to_string(),
            approved,
            read_only: existing_ro != 0,
            updated_at: now,
        })
    }

    /// G18: Explicitly sets the operator `read_only` flag ONLY for the exact pinned `schema_hash`.
    /// Fails closed (returns `Ok(None)`) if the tool is missing, unapproved, or its hash changed.
    pub fn set_tool_pin_read_only(
        &self,
        connector_name: &str,
        tool_name: &str,
        expected_schema_hash: &str,
        read_only: bool,
    ) -> Result<Option<crate::types::McpToolPin>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        let updated = conn.execute(
            "UPDATE mcp_tool_pins SET read_only = ?1, updated_at = ?2
             WHERE connector_name = ?3 AND tool_name = ?4 AND schema_hash = ?5 AND approved = 1",
            params![
                read_only as i64,
                &now,
                connector_name,
                tool_name,
                expected_schema_hash
            ],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        let row = conn
            .query_row(
                "SELECT * FROM mcp_tool_pins WHERE connector_name = ?1 AND tool_name = ?2",
                params![connector_name, tool_name],
                |r| {
                    Ok(crate::types::McpToolPin {
                        connector_name: r.get("connector_name")?,
                        tool_name: r.get("tool_name")?,
                        description: r.get("description")?,
                        schema_json: r
                            .get::<_, String>("schema_json")
                            .unwrap_or_else(|_| "{}".to_string()),
                        schema_hash: r.get("schema_hash")?,
                        approved: r.get::<_, i64>("approved")? != 0,
                        read_only: r.get::<_, i64>("read_only").unwrap_or(0) != 0,
                        updated_at: r.get("updated_at")?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_tool_pins(&self, connector: Option<&str>) -> Result<Vec<crate::types::McpToolPin>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<crate::types::McpToolPin> {
            Ok(crate::types::McpToolPin {
                connector_name: r.get("connector_name")?,
                tool_name: r.get("tool_name")?,
                description: r.get("description")?,
                schema_json: r
                    .get::<_, String>("schema_json")
                    .unwrap_or_else(|_| "{}".to_string()),
                schema_hash: r.get("schema_hash")?,
                approved: r.get::<_, i64>("approved")? != 0,
                read_only: r.get::<_, i64>("read_only").unwrap_or(0) != 0,
                updated_at: r.get("updated_at")?,
            })
        };
        if let Some(c) = connector {
            let mut stmt = conn.prepare(
                "SELECT * FROM mcp_tool_pins WHERE connector_name = ?1 ORDER BY tool_name ASC",
            )?;
            let rows = stmt
                .query_map(params![c], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        } else {
            let mut stmt = conn.prepare(
                "SELECT * FROM mcp_tool_pins ORDER BY connector_name ASC, tool_name ASC",
            )?;
            let rows = stmt
                .query_map([], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        }
    }

    /// G19.4: Clears all pinned tool hashes for a connector when deleted or re-pointed.
    pub fn delete_tool_pins_for_connector(&self, connector_name: &str) -> Result<usize> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn.execute(
            "DELETE FROM mcp_tool_pins WHERE connector_name = ?1",
            params![connector_name],
        )?;
        Ok(n)
    }

    /// G127: Cancels all pending `mcp_tool` approval cards (and stale `mcp_rugpull` cards for
    /// older hashes) bound to `(connector_name, tool_name)` when a tool description/schema changes.
    pub fn cancel_pending_mcp_approvals_for_tool(
        &self,
        connector_name: &str,
        tool_name: &str,
        new_hash: &str,
        reason: &str,
    ) -> Result<Vec<ApprovalRequest>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let now = now_iso();
        let mut ids: Vec<String> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT p.approval_id FROM pending_mcp_calls p
                 JOIN approvals a ON a.id = p.approval_id
                 WHERE a.status = 'pending' AND p.connector_name = ?1 AND p.tool_name = ?2",
            )?;
            for r in stmt.query_map(params![connector_name, tool_name], |r| r.get::<_, String>(0))? {
                ids.push(r?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT p.approval_id FROM pending_rugpull_pins p
                 JOIN approvals a ON a.id = p.approval_id
                 WHERE a.status = 'pending' AND p.connector_name = ?1 AND p.tool_name = ?2 AND p.expected_hash != ?3",
            )?;
            for r in stmt.query_map(params![connector_name, tool_name, new_hash], |r| {
                r.get::<_, String>(0)
            })? {
                let aid = r?;
                if !ids.contains(&aid) {
                    ids.push(aid);
                }
            }
        }
        let mut cancelled = Vec::new();
        for aid in ids {
            if Self::cancel_approval_locked(&conn, &aid, reason, &now)?
                && let Ok(Some(apr)) = conn
                    .query_row(
                        "SELECT * FROM approvals WHERE id = ?1",
                        params![&aid],
                        Self::map_approval,
                    )
                    .optional()
            {
                cancelled.push(apr);
            }
        }
        Ok(cancelled)
    }

    // ---------- Crash-Resumable Tasks, Shapes-Only StepLog & Redacted Replays ----------

    fn map_task(r: &rusqlite::Row<'_>) -> rusqlite::Result<crate::replay::AgentTask> {
        Ok(crate::replay::AgentTask {
            id: r.get("id")?,
            session_id: r.get("session_id")?,
            goal: r.get("goal")?,
            status: r.get("status")?,
            autonomy_mode: r.get("autonomy_mode")?,
            node_name: r.get("node_name")?,
            cost_estimate_usd: r.get("cost_estimate_usd")?,
            cost_cap_usd: r.get("cost_cap_usd")?,
            spent_usd: r.get("spent_usd")?,
            cost_unknown: r.get::<_, i64>("cost_unknown").unwrap_or(0) != 0,
            tokens_used: r.get::<_, i64>("tokens_used")? as u64,
            step_count: r.get::<_, i64>("step_count")? as u32,
            max_steps: r.get::<_, i64>("max_steps")? as u32,
            record_replay: r.get::<_, i64>("record_replay").unwrap_or(0) != 0,
            autonomous: r.get::<_, i64>("autonomous").unwrap_or(1) != 0,
            steer_note: r.get("steer_note")?,
            operator_note: r.get("operator_note").unwrap_or(None),
            operator_note_seq: r.get::<_, i64>("operator_note_seq").unwrap_or(0),
            created_at: r.get("created_at")?,
            updated_at: r.get("updated_at")?,
        })
    }

    pub fn create_task(
        &self,
        input: crate::replay::CreateTaskInput,
    ) -> Result<crate::replay::AgentTask> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let id = new_id("tsk");
        let now = now_iso();
        let max_steps = input.max_steps.unwrap_or(20).clamp(1, 200);
        // G113: Enforce the $50 hard maximum spend cap across all task creation paths
        let cap = input.cost_cap_usd.unwrap_or(1.0).clamp(0.01, 50.0);
        let budget = crate::critic::CostBudget::estimate_for_steps(max_steps, cap);
        let mode = input.autonomy_mode.unwrap_or_else(|| "ask".to_string());
        let node = input.node_name.unwrap_or_else(|| "local".to_string());
        let autonomous = input.autonomous.unwrap_or(true);
        // G1: Autonomous Mission Control tasks start as `queued` and only enter `running` once
        // TaskRunner claims them with a real model; external MCP-tracked tasks enter `running`
        // immediately because the calling MCP client is actively driving them (zero fake steps).
        let init_status = if autonomous { "queued" } else { "running" };

        conn.execute(
            "INSERT INTO tasks (
                id, session_id, goal, status, autonomy_mode, node_name,
                cost_estimate_usd, cost_cap_usd, spent_usd, tokens_used,
                step_count, max_steps, record_replay, autonomous, steer_note, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0.0, 0, 0, ?9, ?10, ?11, NULL, ?12, ?13)",
            params![
                &id,
                &input.session_id,
                &input.goal,
                init_status,
                &mode,
                &node,
                budget.estimated_usd,
                budget.cap_usd,
                max_steps as i64,
                i64::from(input.record_replay),
                i64::from(autonomous),
                &now,
                &now
            ],
        )?;
        drop(conn);
        self.get_task(&id)?.context("created task disappeared")
    }

    pub fn list_resumable_tasks(&self) -> Result<Vec<crate::replay::AgentTask>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT * FROM tasks WHERE autonomous = 1 AND status IN ('queued', 'running') ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], Self::map_task)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn save_task_pending_action(
        &self,
        task_id: &str,
        approval_id: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO task_pending_actions (
                task_id, approval_id, tool_name, arguments_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                task_id,
                approval_id,
                tool_name,
                serde_json::to_string(arguments)?,
                now_iso(),
            ],
        )?;
        Ok(())
    }

    pub fn get_task_pending_action_by_task(
        &self,
        task_id: &str,
    ) -> Result<Option<TaskPendingActionRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT task_id, approval_id, tool_name, arguments_json, created_at
                 FROM task_pending_actions WHERE task_id = ?1",
                params![task_id],
                |r| {
                    Ok(TaskPendingActionRecord {
                        task_id: r.get(0)?,
                        approval_id: r.get(1)?,
                        tool_name: r.get(2)?,
                        arguments_json: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn find_task_pending_action_by_approval(
        &self,
        approval_id: &str,
    ) -> Result<Option<TaskPendingActionRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT task_id, approval_id, tool_name, arguments_json, created_at
                 FROM task_pending_actions WHERE approval_id = ?1",
                params![approval_id],
                |r| {
                    Ok(TaskPendingActionRecord {
                        task_id: r.get(0)?,
                        approval_id: r.get(1)?,
                        tool_name: r.get(2)?,
                        arguments_json: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn clear_task_pending_action(&self, task_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "DELETE FROM task_pending_actions WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(())
    }

    // ---------- G12: Mobile Web Push Subscriptions (empty wake push only) ----------

    pub fn upsert_mobile_push_subscription(
        &self,
        device_id: &str,
        endpoint: &str,
        p256dh: Option<&str>,
        auth: Option<&str>,
    ) -> Result<MobilePushSubscriptionRecord> {
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO mobile_push_subscriptions (device_id, endpoint, p256dh, auth, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(device_id) DO UPDATE SET
                 endpoint = excluded.endpoint,
                 p256dh = excluded.p256dh,
                 auth = excluded.auth,
                 updated_at = excluded.updated_at",
            params![device_id, endpoint, p256dh, auth, &now],
        )?;
        Ok(MobilePushSubscriptionRecord {
            device_id: device_id.to_string(),
            endpoint: endpoint.to_string(),
            p256dh: p256dh.map(str::to_string),
            auth: auth.map(str::to_string),
            updated_at: now,
        })
    }

    pub fn delete_mobile_push_subscription(&self, device_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let n = conn.execute(
            "DELETE FROM mobile_push_subscriptions WHERE device_id = ?1",
            params![device_id],
        )?;
        Ok(n > 0)
    }

    pub fn list_mobile_push_subscriptions(&self) -> Result<Vec<MobilePushSubscriptionRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT device_id, endpoint, p256dh, auth, updated_at
             FROM mobile_push_subscriptions ORDER BY updated_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(MobilePushSubscriptionRecord {
                    device_id: r.get(0)?,
                    endpoint: r.get(1)?,
                    p256dh: r.get(2)?,
                    auth: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_task(&self, id: &str) -> Result<Option<crate::replay::AgentTask>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row("SELECT * FROM tasks WHERE id = ?1", params![id], Self::map_task)
            .optional()?;
        Ok(row)
    }

    pub fn list_tasks(&self, limit: usize) -> Result<Vec<crate::replay::AgentTask>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare("SELECT * FROM tasks ORDER BY updated_at DESC LIMIT ?1")?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 200) as i64], Self::map_task)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// G1: Records genuine human/operator steering guidance (incrementing `operator_note_seq`)
    /// separately from runner status text so status transitions & model output never loop back as operator notes.
    pub fn record_operator_steer(
        &self,
        id: &str,
        status: Option<&str>,
        operator_note: Option<&str>,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let Some(cur) = self.get_task(id)? else {
            return Ok(None);
        };
        let next_status = status.unwrap_or(&cur.status);
        let clean_note = operator_note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let (next_op_note, next_seq, next_display) = match clean_note {
            Some(n) => (Some(n.clone()), cur.operator_note_seq + 1, Some(n)),
            None => (cur.operator_note, cur.operator_note_seq, cur.steer_note),
        };
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE tasks SET status = ?1, steer_note = ?2, operator_note = ?3, operator_note_seq = ?4, updated_at = ?5 WHERE id = ?6",
            params![next_status, next_display, next_op_note, next_seq, &now, id],
        )?;
        // G27 + H-4: Cancel pending approval cards and wipe pending grants when operator pauses/stops/completes/fails a task
        if matches!(next_status, "paused" | "completed" | "failed" | "cancelled") {
            let cancel_reason = format!("Task {} transitioned to {}", id, next_status);
            Self::cancel_pending_approvals_for_task_locked(&conn, id, &cancel_reason, &now)?;
        }
        drop(conn);
        self.get_task(id)
    }

    /// G27: Atomic compare-and-set transition from `running` -> `waiting_human` ONLY when the task is
    /// still `running` and `autonomous = 1`. If the operator paused/stopped/cancelled the task while
    /// the tool call was in flight, refuses to overwrite the status AND cancels `approval_id` immediately
    /// so approving that stale card can never restart a paused task or leave a live grant!
    pub fn transition_task_to_waiting_human(
        &self,
        task_id: &str,
        approval_id: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
        note: &str,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let now = now_iso();
        let args_json = serde_json::to_string(arguments).unwrap_or_else(|_| "{}".to_string());
        let changed = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let n = conn.execute(
                "UPDATE tasks
                 SET status = 'waiting_human', steer_note = ?1, updated_at = ?2
                 WHERE id = ?3 AND status = 'running' AND autonomous = 1",
                params![note, &now, task_id],
            )?;
            if n == 1 {
                conn.execute(
                    "INSERT INTO task_pending_actions (task_id, approval_id, tool_name, arguments_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(task_id) DO UPDATE SET
                       approval_id = excluded.approval_id,
                       tool_name = excluded.tool_name,
                       arguments_json = excluded.arguments_json,
                       created_at = excluded.created_at",
                    params![task_id, approval_id, tool_name, args_json, &now],
                )?;
            } else {
                let _ = Self::cancel_approval_locked(
                    &conn,
                    approval_id,
                    "Task was paused or stopped before entering waiting_human",
                    &now,
                );
            }
            n
        };
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(task_id)
    }

    /// G27: Atomic compare-and-set transition from `waiting_human` -> `running` ONLY when the task is
    /// still `waiting_human`, autonomous, and still linked to `approval_id`. Prevents approving an
    /// old card from restarting a paused or stopped task.
    pub fn resume_task_from_waiting_human(
        &self,
        task_id: &str,
        approval_id: &str,
        note: &str,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let now = now_iso();
        let changed = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            conn.execute(
                "UPDATE tasks
                 SET status = 'running', steer_note = ?1, updated_at = ?2
                 WHERE id = ?3
                   AND status = 'waiting_human'
                   AND autonomous = 1
                   AND EXISTS (
                       SELECT 1 FROM task_pending_actions
                       WHERE task_id = ?3 AND approval_id = ?4
                   )",
                params![note, &now, task_id, approval_id],
            )?
        };
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(task_id)
    }

    /// G27: Atomic compare-and-set transition from `waiting_human` -> `failed` when an approval card
    /// is denied or expired, clearing `task_pending_actions` without overwriting paused/completed tasks.
    pub fn fail_task_from_waiting_human(
        &self,
        task_id: &str,
        approval_id: &str,
        note: &str,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let now = now_iso();
        let changed = {
            let conn = self.conn.lock().expect("sqlite lock poisoned");
            let n = conn.execute(
                "UPDATE tasks
                 SET status = 'failed', steer_note = ?1, updated_at = ?2
                 WHERE id = ?3
                   AND status = 'waiting_human'
                   AND EXISTS (
                       SELECT 1 FROM task_pending_actions
                       WHERE task_id = ?3 AND approval_id = ?4
                   )",
                params![note, &now, task_id, approval_id],
            )?;
            conn.execute(
                "DELETE FROM task_pending_actions WHERE task_id = ?1 AND approval_id = ?2",
                params![task_id, approval_id],
            )?;
            n
        };
        if changed == 0 {
            return Ok(None);
        }
        self.get_task(task_id)
    }

    /// G5: Marks a task as having at least one unpriced / unknown-usage step so Mission Control
    /// displays `unknown` instead of a misleading `$0.00`.
    pub fn mark_task_cost_unknown(&self, task_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE tasks SET cost_unknown = 1, updated_at = ?1 WHERE id = ?2",
            params![now_iso(), task_id],
        )?;
        Ok(())
    }

    pub fn steer_task(
        &self,
        id: &str,
        status: Option<&str>,
        steer_note: Option<&str>,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let Some(cur) = self.get_task(id)? else {
            return Ok(None);
        };
        let next_status = status.unwrap_or(&cur.status);
        let next_note = steer_note.map(str::to_string).or(cur.steer_note);
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE tasks SET status = ?1, steer_note = ?2, updated_at = ?3 WHERE id = ?4",
            params![next_status, next_note, &now, id],
        )?;
        drop(conn);
        self.get_task(id)
    }

    /// Appends a shapes-only StepLog entry and atomically updates task spend/step counters.
    /// Automatically pauses the task if `spent_usd >= cost_cap_usd` (hard spend cap).
    pub fn append_task_step(
        &self,
        mut rec: crate::replay::TaskStepRecord,
    ) -> Result<crate::replay::TaskStepRecord> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if rec.id.is_empty() {
            rec.id = new_id("stp");
        }
        if rec.ts.is_empty() {
            rec.ts = now_iso();
        }
        conn.execute(
            "INSERT INTO task_steps (
                id, task_id, step_index, ts, session_id, agent, action_class, ladder_rung,
                tool, origin, path_shape, provenance, critic_decision, gate_decision,
                approval_id, digest_hash, result_code, cost_tokens, cost_usd, latency_ms, screenshot_ref
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                &rec.id,
                &rec.task_id,
                rec.step_index as i64,
                &rec.ts,
                &rec.session_id,
                &rec.agent,
                &rec.action_class,
                &rec.ladder_rung,
                &rec.tool,
                &rec.origin,
                &rec.path_shape,
                &rec.provenance,
                &rec.critic_decision,
                &rec.gate_decision,
                &rec.approval_id,
                &rec.digest_hash,
                &rec.result_code,
                rec.cost_tokens as i64,
                rec.cost_usd,
                rec.latency_ms as i64,
                &rec.screenshot_ref,
            ],
        )?;
        conn.execute(
            "UPDATE tasks
             SET step_count = step_count + 1,
                 tokens_used = tokens_used + ?1,
                 spent_usd = spent_usd + ?2,
                 status = CASE WHEN spent_usd + ?2 >= cost_cap_usd THEN 'paused' ELSE status END,
                 updated_at = ?3
             WHERE id = ?4",
            params![rec.cost_tokens as i64, rec.cost_usd, &rec.ts, &rec.task_id],
        )?;
        Ok(rec)
    }

    pub fn list_task_steps(&self, task_id: &str) -> Result<Vec<crate::replay::TaskStepRecord>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt =
            conn.prepare("SELECT * FROM task_steps WHERE task_id = ?1 ORDER BY step_index ASC")?;
        let rows = stmt
            .query_map(params![task_id], |r| {
                Ok(crate::replay::TaskStepRecord {
                    id: r.get("id")?,
                    task_id: r.get("task_id")?,
                    step_index: r.get::<_, i64>("step_index")? as u32,
                    ts: r.get("ts")?,
                    session_id: r.get("session_id")?,
                    agent: r.get("agent")?,
                    action_class: r.get("action_class")?,
                    ladder_rung: r.get("ladder_rung")?,
                    tool: r.get("tool")?,
                    origin: r.get("origin")?,
                    path_shape: r.get("path_shape")?,
                    provenance: r.get("provenance")?,
                    critic_decision: r.get("critic_decision")?,
                    gate_decision: r.get("gate_decision")?,
                    approval_id: r.get("approval_id")?,
                    digest_hash: r.get("digest_hash")?,
                    result_code: r.get("result_code")?,
                    cost_tokens: r.get::<_, i64>("cost_tokens")? as u64,
                    cost_usd: r.get("cost_usd")?,
                    latency_ms: r.get::<_, i64>("latency_ms")? as u64,
                    screenshot_ref: r.get("screenshot_ref")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn append_replay_frame(
        &self,
        mut frame: crate::replay::ReplayFrame,
    ) -> Result<crate::replay::ReplayFrame> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        if frame.id.is_empty() {
            frame.id = new_id("rpl");
        }
        if frame.ts.is_empty() {
            frame.ts = now_iso();
        }
        conn.execute(
            "INSERT INTO replays (
                id, task_id, step_index, ts, origin, path_shape, ladder_rung,
                action_summary, dom_summary_redacted, keyframe_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                &frame.id,
                &frame.task_id,
                frame.step_index as i64,
                &frame.ts,
                &frame.origin,
                &frame.path_shape,
                &frame.ladder_rung,
                &frame.action_summary,
                &frame.dom_summary_redacted,
                &frame.keyframe_hash,
            ],
        )?;
        Ok(frame)
    }

    pub fn list_replay_frames(&self, task_id: &str) -> Result<Vec<crate::replay::ReplayFrame>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt =
            conn.prepare("SELECT * FROM replays WHERE task_id = ?1 ORDER BY step_index ASC")?;
        let rows = stmt
            .query_map(params![task_id], |r| {
                Ok(crate::replay::ReplayFrame {
                    id: r.get("id")?,
                    task_id: r.get("task_id")?,
                    step_index: r.get::<_, i64>("step_index")? as u32,
                    ts: r.get("ts")?,
                    origin: r.get("origin")?,
                    path_shape: r.get("path_shape")?,
                    ladder_rung: r.get("ladder_rung")?,
                    action_summary: r.get("action_summary")?,
                    dom_summary_redacted: r.get("dom_summary_redacted")?,
                    keyframe_hash: r.get("keyframe_hash")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// RP1: Prunes local replay frames older than `retention_days` (default 7 days).
    pub fn prune_old_replays(&self, retention_days: i64) -> Result<usize> {
        let cutoff = (Utc::now() - chrono::Duration::days(retention_days.max(1))).to_rfc3339();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let removed = conn.execute("DELETE FROM replays WHERE ts < ?1", params![cutoff])?;
        Ok(removed)
    }

    /// Returns the most recent actively `"running"` task for `session_id` (used for live StepLog recording).
    pub fn find_running_task_for_session(
        &self,
        session_id: &str,
    ) -> Result<Option<crate::replay::AgentTask>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM tasks WHERE session_id = ?1 AND status = 'running' ORDER BY updated_at DESC LIMIT 1",
                params![session_id],
                Self::map_task,
            )
            .optional()?;
        Ok(row)
    }

    // ---------- Persistent Mobile Devices (B1–B5) & Node Metadata ----------

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let val = conn
            .query_row("SELECT value FROM kv_meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO kv_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn upsert_mobile_device(&self, dev: &crate::mesh::PairedMobileKey) -> Result<()> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let algo_str = serde_json::to_string(&dev.algo)?;
        let scopes_json = serde_json::to_string(&dev.scopes)?;
        conn.execute(
            "INSERT INTO mobile_devices (
                device_id, device_name, algo, public_key_b64, scopes_json, desktop_confirmed, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(device_id) DO UPDATE SET
                device_name = excluded.device_name,
                desktop_confirmed = excluded.desktop_confirmed,
                scopes_json = excluded.scopes_json",
            params![
                &dev.device_id,
                &dev.device_name,
                algo_str.trim_matches('"'),
                &dev.public_key_b64,
                &scopes_json,
                i64::from(dev.desktop_confirmed),
                &dev.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_mobile_devices(&self) -> Result<Vec<crate::mesh::PairedMobileKey>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt =
            conn.prepare("SELECT * FROM mobile_devices ORDER BY created_at DESC")?;
        let rows = stmt
            .query_map([], |r| {
                let algo_raw: String = r.get("algo")?;
                let scopes_raw: String = r.get("scopes_json")?;
                let algo: crate::mesh::DeviceKeyAlgo =
                    serde_json::from_str(&format!("\"{}\"", algo_raw))
                        .unwrap_or(crate::mesh::DeviceKeyAlgo::EcdsaP256);
                let scopes: Vec<crate::mesh::MobileScope> =
                    serde_json::from_str(&scopes_raw).unwrap_or_default();
                Ok(crate::mesh::PairedMobileKey {
                    device_id: r.get("device_id")?,
                    device_name: r.get("device_name")?,
                    algo,
                    public_key_b64: r.get("public_key_b64")?,
                    scopes,
                    desktop_confirmed: r.get::<_, i64>("desktop_confirmed")? != 0,
                    created_at: r.get("created_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_mobile_device(&self, device_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute(
            "DELETE FROM mobile_devices WHERE device_id = ?1",
            params![device_id],
        )?;
        Ok(changed > 0)
    }

    // ---------- Saved Model Providers & Defaults ----------

    pub fn upsert_model_provider(&self, input: UpsertModelProviderInput) -> Result<SavedModelProvider> {
        let now = now_iso();
        let id = input
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("mp_{}", slugify(&input.name)));
        let enabled = input.enabled.unwrap_or(true);
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO saved_model_providers (
                id, name, kind, base_url, default_model, account_label, enabled, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                base_url = excluded.base_url,
                default_model = excluded.default_model,
                account_label = excluded.account_label,
                enabled = excluded.enabled,
                updated_at = excluded.updated_at",
            params![
                &id,
                input.name.trim(),
                input.kind.trim().to_ascii_lowercase(),
                input.base_url.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                input.default_model.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                input.account_label.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                i64::from(enabled),
                &now,
                &now,
            ],
        )?;
        drop(conn);
        self.get_model_provider(&id)?
            .context("saved_model_provider missing after upsert")
    }

    pub fn get_model_provider(&self, id: &str) -> Result<Option<SavedModelProvider>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT * FROM saved_model_providers WHERE id = ?1",
                params![id],
                |r| {
                    Ok(SavedModelProvider {
                        id: r.get("id")?,
                        name: r.get("name")?,
                        kind: r.get("kind")?,
                        base_url: r.get("base_url")?,
                        default_model: r.get("default_model")?,
                        account_label: r.get("account_label")?,
                        enabled: r.get::<_, i64>("enabled")? != 0,
                        created_at: r.get("created_at")?,
                        updated_at: r.get("updated_at")?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_model_providers(&self) -> Result<Vec<SavedModelProvider>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare("SELECT * FROM saved_model_providers ORDER BY created_at ASC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SavedModelProvider {
                    id: r.get("id")?,
                    name: r.get("name")?,
                    kind: r.get("kind")?,
                    base_url: r.get("base_url")?,
                    default_model: r.get("default_model")?,
                    account_label: r.get("account_label")?,
                    enabled: r.get::<_, i64>("enabled")? != 0,
                    created_at: r.get("created_at")?,
                    updated_at: r.get("updated_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_model_provider(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute(
            "DELETE FROM saved_model_providers WHERE id = ?1",
            params![id],
        )?;
        Ok(changed > 0)
    }

    pub fn get_model_defaults(&self) -> Result<ModelDefaults> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM kv_meta WHERE key = 'model_defaults'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s).unwrap_or_default()),
            None => Ok(ModelDefaults::default()),
        }
    }

    pub fn save_model_defaults(&self, defaults: &ModelDefaults) -> Result<ModelDefaults> {
        let raw = serde_json::to_string(defaults)?;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO kv_meta (key, value) VALUES ('model_defaults', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![raw],
        )?;
        Ok(defaults.clone())
    }

    // ---------- Persisted Chat Threads & Messages ----------

    pub fn create_chat_thread(
        &self,
        title: &str,
        provider_id: &str,
        model: &str,
        effort: &str,
    ) -> Result<ChatThread> {
        let id = new_id("thd");
        let now = now_iso();
        let clean_title = if title.trim().is_empty() {
            "New chat".to_string()
        } else {
            title.trim().chars().take(80).collect()
        };
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO chat_threads (id, title, provider_id, model, effort, remote_thread_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)",
            params![&id, &clean_title, provider_id, model, effort, &now, &now],
        )?;
        Ok(ChatThread {
            id,
            title: clean_title,
            provider_id: provider_id.to_string(),
            model: model.to_string(),
            effort: effort.to_string(),
            remote_thread_id: None,
            message_count: 0,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn list_chat_threads(&self, limit: usize) -> Result<Vec<ChatThread>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT t.*, (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS msg_cnt
             FROM chat_threads t
             ORDER BY t.updated_at DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 200) as i64], |r| {
                Ok(ChatThread {
                    id: r.get("id")?,
                    title: r.get("title")?,
                    provider_id: r.get("provider_id")?,
                    model: r.get("model")?,
                    effort: r.get("effort")?,
                    remote_thread_id: r.get("remote_thread_id")?,
                    message_count: r.get("msg_cnt")?,
                    created_at: r.get("created_at")?,
                    updated_at: r.get("updated_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_chat_thread(&self, id: &str) -> Result<Option<ChatThread>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row = conn
            .query_row(
                "SELECT t.*, (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS msg_cnt
                 FROM chat_threads t WHERE t.id = ?1",
                params![id],
                |r| {
                    Ok(ChatThread {
                        id: r.get("id")?,
                        title: r.get("title")?,
                        provider_id: r.get("provider_id")?,
                        model: r.get("model")?,
                        effort: r.get("effort")?,
                        remote_thread_id: r.get("remote_thread_id")?,
                        message_count: r.get("msg_cnt")?,
                        created_at: r.get("created_at")?,
                        updated_at: r.get("updated_at")?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn update_chat_thread(
        &self,
        id: &str,
        title: Option<&str>,
        provider_id: Option<&str>,
        model: Option<&str>,
        effort: Option<&str>,
        remote_thread_id: Option<&str>,
    ) -> Result<()> {
        let Some(cur) = self.get_chat_thread(id)? else {
            return Ok(());
        };
        let next_title = match title {
            Some(raw) => normalize_display_name(raw, 80, "Thread title")?,
            None => cur.title.clone(),
        };
        let now = now_iso();
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "UPDATE chat_threads
             SET title = ?1, provider_id = ?2, model = ?3, effort = ?4, remote_thread_id = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                &next_title,
                provider_id.unwrap_or(&cur.provider_id),
                model.unwrap_or(&cur.model),
                effort.unwrap_or(&cur.effort),
                remote_thread_id.or(cur.remote_thread_id.as_deref()),
                &now,
                id
            ],
        )?;
        Ok(())
    }

    pub fn delete_chat_thread(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let changed = conn.execute("DELETE FROM chat_threads WHERE id = ?1", params![id])?;
        Ok(changed > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_chat_message(
        &self,
        thread_id: &str,
        role: &str,
        content: &str,
        provider_id: Option<&str>,
        model: Option<&str>,
        tool_trace: &[serde_json::Value],
        meta: &serde_json::Value,
    ) -> Result<StoredChatMessage> {
        let id = new_id("cmsg");
        let now = now_iso();
        let trace_json = serde_json::to_string(tool_trace)?;
        let meta_json = serde_json::to_string(meta)?;
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        conn.execute(
            "INSERT INTO chat_messages (id, thread_id, role, content, provider_id, model, tool_trace_json, meta_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &id,
                thread_id,
                role,
                content,
                provider_id,
                model,
                &trace_json,
                &meta_json,
                &now
            ],
        )?;
        conn.execute(
            "UPDATE chat_threads SET updated_at = ?1 WHERE id = ?2",
            params![&now, thread_id],
        )?;
        Ok(StoredChatMessage {
            id,
            thread_id: thread_id.to_string(),
            role: role.to_string(),
            content: content.to_string(),
            provider_id: provider_id.map(str::to_string),
            model: model.map(str::to_string),
            tool_trace: tool_trace.to_vec(),
            meta: meta.clone(),
            created_at: now,
        })
    }

    pub fn list_chat_messages(&self, thread_id: &str, limit: usize) -> Result<Vec<StoredChatMessage>> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT * FROM chat_messages WHERE thread_id = ?1 ORDER BY created_at ASC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![thread_id, limit.clamp(1, 500) as i64], |r| {
                let trace_raw: String = r.get("tool_trace_json")?;
                let meta_raw: String = r.get("meta_json")?;
                Ok(StoredChatMessage {
                    id: r.get("id")?,
                    thread_id: r.get("thread_id")?,
                    role: r.get("role")?,
                    content: r.get("content")?,
                    provider_id: r.get("provider_id")?,
                    model: r.get("model")?,
                    tool_trace: serde_json::from_str(&trace_raw).unwrap_or_default(),
                    meta: serde_json::from_str(&meta_raw).unwrap_or_else(|_| serde_json::json!({})),
                    created_at: r.get("created_at")?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}
