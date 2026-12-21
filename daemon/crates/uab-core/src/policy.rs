use crate::security::parse_safe_http_url;
use crate::store::Store;
use crate::types::{AgentSession, KillSwitchSnapshot, PermissionMode, SessionStatus};
use chrono::Utc;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::watch;
use url::Url;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("KILL_SWITCH_ACTIVE: {0}")]
    KillSwitchActive(String),
    #[error("MISSING_SESSION: provide X-UAB-Session-Token or sessionId")]
    MissingSession,
    #[error("SESSION_NOT_FOUND: unknown session")]
    SessionNotFound,
    #[error("SESSION_INACTIVE: session \"{0}\" is {1}")]
    SessionInactive(String, String),
    #[error("CAPABILITY_DENIED: session \"{0}\" is not permitted to use {1}")]
    CapabilityDenied(String, String),
    #[error("SCOPE_DENIED: {0}")]
    ScopeDenied(String),
    #[error("APPROVAL_REQUIRED: {0}")]
    ApprovalRequired(String),
}

#[derive(Clone)]
pub struct KillSwitch {
    inner: Arc<Mutex<KillSwitchSnapshot>>,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for KillSwitch {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            inner: Arc::new(Mutex::new(KillSwitchSnapshot {
                tripped: false,
                reason: None,
                updated_at: None,
            })),
            tx: Arc::new(tx),
        }
    }
}

impl KillSwitch {
    pub fn trip(&self, reason: impl Into<String>) -> KillSwitchSnapshot {
        let mut g = self.inner.lock().expect("kill switch lock poisoned");
        g.tripped = true;
        g.reason = Some(reason.into());
        g.updated_at = Some(Utc::now().to_rfc3339());
        let _ = self.tx.send(true);
        g.clone()
    }

    pub fn reset(&self) -> KillSwitchSnapshot {
        let mut g = self.inner.lock().expect("kill switch lock poisoned");
        g.tripped = false;
        g.reason = None;
        g.updated_at = Some(Utc::now().to_rfc3339());
        let _ = self.tx.send(false);
        g.clone()
    }

    /// Subscribes to live kill-switch trips so running shells/tasks terminate in < 100ms (§5.8).
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    pub fn snapshot(&self) -> KillSwitchSnapshot {
        self.inner.lock().expect("kill switch lock poisoned").clone()
    }

    pub fn check(&self) -> Result<(), PolicyError> {
        let snap = self.snapshot();
        if snap.tripped {
            return Err(PolicyError::KillSwitchActive(
                snap.reason
                    .unwrap_or_else(|| "Emergency kill switch tripped by operator".to_string()),
            ));
        }
        Ok(())
    }
}

/// Normalizes lexical `..` segments without requiring the target file to already exist.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Canonicalizes a path strictly — even when the leaf does not exist yet — by resolving
/// the nearest existing ancestor via `std::fs::canonicalize` (defeats symlink/junction escapes, §5.8).
fn canonicalize_strict(path: &Path) -> PathBuf {
    let lex = normalize_lexical(path);
    if lex.exists() {
        if let Ok(canon) = std::fs::canonicalize(&lex) {
            return canon;
        }
    }
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = lex.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return lex;
        };
        missing_tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return lex;
        };
        cur = parent;
    }
    let mut resolved = std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in missing_tail.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}

/// H2-hardened WHATWG URL allowlist matcher:
/// Rejects control chars, backslashes in authority, and userinfo (`@`), parses once with WHATWG `Url`,
/// and compares structured `scheme`, `host_str()` label boundaries, `port_or_known_default()`,
/// and segment-safe paths (ZERO string `starts_with` prefix bypasses!).
pub fn url_matches_allowed_sites(url: &str, allowed_sites: &[String]) -> bool {
    if url.trim().eq_ignore_ascii_case("about:blank") {
        return true;
    }
    let Ok(parsed) = parse_safe_http_url(url) else {
        return false;
    };
    if allowed_sites.iter().any(|s| s.trim() == "*") {
        return true;
    }
    let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };

    for raw_rule in allowed_sites {
        let rule = raw_rule.trim();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if rule.contains("://") {
            let Ok(rule_url) = Url::parse(rule) else {
                continue;
            };
            if parsed.scheme() != rule_url.scheme() {
                continue;
            }
            let Some(rule_host) = rule_url.host_str().map(|h| h.to_ascii_lowercase()) else {
                continue;
            };
            if host != rule_host {
                continue;
            }
            if parsed.port_or_known_default() != rule_url.port_or_known_default() {
                continue;
            }
            let rule_path = rule_url.path();
            if rule_path != "/" && !rule_path.is_empty() {
                let target_path = parsed.path();
                let rule_trimmed = rule_path.trim_end_matches('/');
                if target_path != rule_trimmed
                    && !target_path.starts_with(&format!("{}/", rule_trimmed))
                {
                    continue;
                }
            }
            return true;
        }

        let clean_domain = rule
            .to_ascii_lowercase()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_string();
        if clean_domain.is_empty() {
            continue;
        }
        if host == clean_domain || host.ends_with(&format!(".{}", clean_domain)) {
            return true;
        }
    }
    false
}

#[derive(Clone)]
pub struct PolicyEngine {
    store: Store,
    kill_switch: KillSwitch,
}

impl PolicyEngine {
    pub fn new(store: Store, kill_switch: KillSwitch) -> Self {
        Self { store, kill_switch }
    }

    pub fn kill_switch(&self) -> &KillSwitch {
        &self.kill_switch
    }

    fn audit_deny(&self, session_id: Option<&str>, tool_name: Option<&str>, reason: &str) {
        let _ = self
            .store
            .record_audit("policy_denied", session_id, tool_name, false, reason);
    }

    fn check_mutation_mode(
        &self,
        session: &AgentSession,
        tool_name: &str,
        action_desc: &str,
    ) -> Result<(), PolicyError> {
        match session.permission_mode {
            PermissionMode::Guard => {
                let reason = format!(
                    "Session \"{}\" is in Guard (read-only) mode; \"{}\" ({}) is blocked",
                    session.name, tool_name, action_desc
                );
                self.audit_deny(Some(&session.id), Some(tool_name), &reason);
                Err(PolicyError::ScopeDenied(reason))
            }
            PermissionMode::Ask => {
                let reason = format!(
                    "Session \"{}\" is in Ask mode; \"{}\" ({}) requires human approval",
                    session.name, tool_name, action_desc
                );
                self.audit_deny(Some(&session.id), Some(tool_name), &reason);
                Err(PolicyError::ApprovalRequired(reason))
            }
            PermissionMode::Auto => Ok(()),
        }
    }

    pub fn resolve_active_session(
        &self,
        token: Option<&str>,
        session_id_or_name: Option<&str>,
    ) -> Result<AgentSession, PolicyError> {
        self.kill_switch.check()?;

        let found = if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
            self.store.get_session_by_token(tok.trim()).ok().flatten()
        } else if let Some(id) = session_id_or_name.filter(|s| !s.trim().is_empty()) {
            self.store.get_session_by_id(id.trim()).ok().flatten()
        } else {
            return Err(PolicyError::MissingSession);
        };

        let Some(session) = found else {
            self.audit_deny(session_id_or_name, None, "Unknown session token or id");
            return Err(PolicyError::SessionNotFound);
        };

        if session.status != SessionStatus::Active {
            self.audit_deny(
                Some(&session.id),
                None,
                &format!("Session {} is {}", session.name, session.status.as_str()),
            );
            return Err(PolicyError::SessionInactive(
                session.name,
                session.status.as_str().to_string(),
            ));
        }
        Ok(session)
    }

    pub fn authorize_browser(
        &self,
        session: &AgentSession,
        tool_name: &str,
        tab_id: Option<&str>,
        target_url: Option<&str>,
        is_mutating: bool,
    ) -> Result<(), PolicyError> {
        self.kill_switch.check()?;
        if !session.allow_browser {
            self.audit_deny(
                Some(&session.id),
                Some(tool_name),
                "Browser capability disabled for session",
            );
            return Err(PolicyError::CapabilityDenied(
                session.name.clone(),
                "browser".to_string(),
            ));
        }

        if let Some(tid) = tab_id {
            let wildcard = session.allowed_tabs.iter().any(|t| t == "*");
            if !wildcard && !session.allowed_tabs.iter().any(|t| t == tid) {
                let reason = format!(
                    "Tab \"{}\" is outside session \"{}\"'s allowed_tabs",
                    tid, session.name
                );
                self.audit_deny(Some(&session.id), Some(tool_name), &reason);
                return Err(PolicyError::ScopeDenied(reason));
            }
        }

        if let Some(url) = target_url.filter(|u| !u.trim().is_empty()) {
            if !url_matches_allowed_sites(url, &session.allowed_sites) {
                let reason = format!(
                    "Site \"{}\" is outside session \"{}\"'s allowed_sites",
                    url, session.name
                );
                self.audit_deny(Some(&session.id), Some(tool_name), &reason);
                return Err(PolicyError::ScopeDenied(reason));
            }
        }

        if is_mutating {
            let desc = target_url
                .or(tab_id)
                .unwrap_or("browser action");
            self.check_mutation_mode(session, tool_name, desc)?;
        }

        Ok(())
    }

    pub fn authorize_fs(
        &self,
        session: &AgentSession,
        tool_name: &str,
        target_path: &Path,
        is_write: bool,
    ) -> Result<PathBuf, PolicyError> {
        self.kill_switch.check()?;
        if !session.allow_os_fs {
            self.audit_deny(
                Some(&session.id),
                Some(tool_name),
                "OS filesystem capability disabled for session",
            );
            return Err(PolicyError::CapabilityDenied(
                session.name.clone(),
                "os.fs".to_string(),
            ));
        }

        if session.allowed_paths.is_empty() {
            let reason = format!(
                "Session \"{}\" has no allowed_paths configured (deny-by-default)",
                session.name
            );
            self.audit_deny(Some(&session.id), Some(tool_name), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

        // §5.8: Canonicalize nearest existing ancestor so symlinks/junctions on new files cannot escape allowed_paths
        let resolved_target = canonicalize_strict(target_path);

        let mut inside = false;
        for root_str in &session.allowed_paths {
            if root_str == "*" {
                inside = true;
                break;
            }
            let resolved_root = canonicalize_strict(Path::new(root_str));
            if resolved_target.starts_with(&resolved_root) {
                inside = true;
                break;
            }
        }

        if !inside {
            let reason = format!(
                "Path \"{}\" is outside session \"{}\"'s allowed_paths",
                resolved_target.display(),
                session.name
            );
            self.audit_deny(Some(&session.id), Some(tool_name), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

        if is_write {
            self.check_mutation_mode(session, tool_name, &resolved_target.display().to_string())?;
        }

        Ok(resolved_target)
    }

    pub fn authorize_shell(
        &self,
        session: &AgentSession,
        command: &str,
    ) -> Result<(), PolicyError> {
        self.kill_switch.check()?;
        if !session.allow_os_shell {
            self.audit_deny(
                Some(&session.id),
                Some("os_shell_run"),
                "OS shell capability disabled for session",
            );
            return Err(PolicyError::CapabilityDenied(
                session.name.clone(),
                "os.shell".to_string(),
            ));
        }

        let lower = command.to_lowercase();
        let dangerous = [
            "rm -rf /",
            "rm -rf ~",
            "rm -rf /*",
            "del /s /q",
            "remove-item -recurse -force c:\\",
            "format c:",
            "mkfs.",
            "dd if=",
            "shutdown ",
            "reboot",
            "reg delete",
            "bcdedit",
            "diskpart",
            "cipher /w",
            ":(){ :|:& };:",
            "| sh",
            "| bash",
            "iex (",
            "invoke-expression",
        ];
        if dangerous.iter().any(|pat| lower.contains(pat)) {
            let reason = format!("Command blocked by safety guard: {}", command);
            self.audit_deny(Some(&session.id), Some("os_shell_run"), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

        self.check_mutation_mode(session, "os_shell_run", command)
    }

    pub fn authorize_windows(
        &self,
        session: &AgentSession,
        tool_name: &str,
        is_mutating: bool,
    ) -> Result<(), PolicyError> {
        self.kill_switch.check()?;
        if !session.allow_os_windows {
            self.audit_deny(
                Some(&session.id),
                Some(tool_name),
                "OS desktop window capability disabled for session",
            );
            return Err(PolicyError::CapabilityDenied(
                session.name.clone(),
                "os.windows".to_string(),
            ));
        }
        if is_mutating {
            self.check_mutation_mode(session, tool_name, "desktop window focus")?;
        }
        Ok(())
    }

    pub fn authorize_external_mcp(
        &self,
        session: &AgentSession,
        connector_name: &str,
        tool_name: &str,
    ) -> Result<(), PolicyError> {
        self.kill_switch.check()?;
        let allowed = session
            .allowed_mcps
            .iter()
            .any(|m| m == "*" || m.eq_ignore_ascii_case(connector_name));
        if !allowed {
            let reason = format!(
                "External MCP connector \"{}\" is not assigned to session \"{}\"",
                connector_name, session.name
            );
            self.audit_deny(Some(&session.id), Some(tool_name), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }
        Ok(())
    }

    pub fn authorize_peer_bridge(
        &self,
        caller: &AgentSession,
        target_session_id: &str,
    ) -> Result<(), PolicyError> {
        self.kill_switch.check()?;
        if !caller.allow_bridge {
            return Err(PolicyError::CapabilityDenied(
                caller.name.clone(),
                "bridge".to_string(),
            ));
        }
        if !caller
            .peer_session_ids
            .iter()
            .any(|id| id == target_session_id)
        {
            let reason = format!(
                "Session \"{}\" is NOT paired with peer session \"{}\"",
                caller.name, target_session_id
            );
            self.audit_deny(Some(&caller.id), Some("bridge_send"), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }
        Ok(())
    }
}
