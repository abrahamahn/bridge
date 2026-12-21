use crate::store::Store;
use crate::types::{AgentSession, KillSwitchSnapshot, PermissionMode, SessionStatus};
use chrono::Utc;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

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
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(KillSwitchSnapshot {
                tripped: false,
                reason: None,
                updated_at: None,
            })),
        }
    }
}

impl KillSwitch {
    pub fn trip(&self, reason: impl Into<String>) -> KillSwitchSnapshot {
        let mut g = self.inner.lock().expect("kill switch lock poisoned");
        g.tripped = true;
        g.reason = Some(reason.into());
        g.updated_at = Some(Utc::now().to_rfc3339());
        g.clone()
    }

    pub fn reset(&self) -> KillSwitchSnapshot {
        let mut g = self.inner.lock().expect("kill switch lock poisoned");
        g.tripped = false;
        g.reason = None;
        g.updated_at = Some(Utc::now().to_rfc3339());
        g.clone()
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

/// Extract lowercase hostname from a URL string (without requiring an extra URL crate).
fn extract_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => return None,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_lowercase())
    }
}

pub fn url_matches_allowed_sites(url: &str, allowed_sites: &[String]) -> bool {
    if allowed_sites.iter().any(|s| s == "*") {
        return true;
    }
    if url.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    let lower_url = url.trim().to_lowercase();
    let host = extract_host(url);

    for raw_rule in allowed_sites {
        let rule = raw_rule.trim().to_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if rule.contains("://") {
            if lower_url.starts_with(&rule) {
                return true;
            }
            continue;
        }
        let clean_domain = rule.trim_start_matches("*.").trim_start_matches('.');
        if let Some(ref h) = host {
            if h == clean_domain || h.ends_with(&format!(".{}", clean_domain)) {
                return true;
            }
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

        let resolved_target = if target_path.exists() {
            std::fs::canonicalize(target_path).unwrap_or_else(|_| normalize_lexical(target_path))
        } else {
            normalize_lexical(target_path)
        };

        let mut inside = false;
        for root_str in &session.allowed_paths {
            if root_str == "*" {
                inside = true;
                break;
            }
            let root = Path::new(root_str);
            let resolved_root = if root.exists() {
                std::fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root))
            } else {
                normalize_lexical(root)
            };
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
            "format c:",
            "mkfs.",
            "shutdown ",
            "reboot",
            "reg delete",
            "bcdedit",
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
