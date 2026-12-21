use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use uab_core::{AgentSession, ProvenanceTracker, SitePolicyDecision, SiteTermsGuard};

pub const BRIDGE_UI_SCHEME: &str = "bridge";
pub const BRIDGE_UI_ORIGIN: &str = "bridge://ui";

/// Configuration for the Bridge CEF Views shell (ADR-0001 v1.1 + `docs/cef-derisk-memo.md`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CefShellConfig {
    pub product_version: String,
    pub chromium_major: u32,
    pub root_cache_path: PathBuf,
    pub windows_sandbox_required: bool,
    pub core_daemon_url: String,
}

impl Default for CefShellConfig {
    fn default() -> Self {
        Self {
            product_version: "0.1.0".to_string(),
            chromium_major: 158,
            root_cache_path: PathBuf::from("BridgeProfiles"),
            windows_sandbox_required: true,
            core_daemon_url: "http://127.0.0.1:4890".to_string(),
        }
    }
}

impl CefShellConfig {
    /// Honest product User-Agent with matching `Bridge/x.y` token (cef-derisk-memo §5:
    /// NEVER impersonate plain Chrome on `accounts.google.com` without matching Client Hints!).
    pub fn honest_user_agent(&self) -> String {
        format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36 Bridge/{}",
            self.chromium_major, self.product_version
        )
    }

    /// Matching `Sec-CH-UA` brand header matching the honest UA above.
    pub fn client_hint_brands(&self) -> String {
        format!(
            "\"Chromium\";v=\"{}\", \"Bridge\";v=\"{}\", \"Not-A.Brand\";v=\"99\"",
            self.chromium_major, self.product_version
        )
    }
}

/// CEF RequestContext profile specification (user default, per-agent isolated, trusted UI, incognito).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CefProfileSpec {
    pub profile_id: String,
    pub is_trusted_ui: bool,
    pub in_memory: bool,
    pub cache_path: Option<PathBuf>,
}

impl CefProfileSpec {
    pub fn trusted_ui(root_cache_path: &Path) -> Result<Self, String> {
        let p = root_cache_path.join("bridge-ui");
        validate_direct_child_cache_path(root_cache_path, &p)?;
        Ok(Self {
            profile_id: "bridge-ui".to_string(),
            is_trusted_ui: true,
            in_memory: false,
            cache_path: Some(p),
        })
    }

    pub fn user_default(root_cache_path: &Path) -> Result<Self, String> {
        let p = root_cache_path.join("default");
        validate_direct_child_cache_path(root_cache_path, &p)?;
        Ok(Self {
            profile_id: "default".to_string(),
            is_trusted_ui: false,
            in_memory: false,
            cache_path: Some(p),
        })
    }

    pub fn isolated_agent(root_cache_path: &Path, session_id: &str) -> Result<Self, String> {
        let safe_id: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(40)
            .collect();
        if safe_id.is_empty() {
            return Err("Invalid session_id for CEF RequestContext profile".to_string());
        }
        let dir_name = format!("agent-{}", safe_id);
        let p = root_cache_path.join(&dir_name);
        validate_direct_child_cache_path(root_cache_path, &p)?;
        Ok(Self {
            profile_id: dir_name,
            is_trusted_ui: false,
            in_memory: false,
            cache_path: Some(p),
        })
    }

    pub fn incognito(tag: &str) -> Self {
        Self {
            profile_id: format!("incognito-{}", tag),
            is_trusted_ui: false,
            in_memory: true,
            cache_path: None,
        }
    }
}

/// Enforces CEF issue #3930 (`docs/cef-derisk-memo.md` §3):
/// Every persistent `CefRequestContext` `cache_path` MUST be a **direct child** of `root_cache_path`.
/// If nested deeper or outside `root_cache_path`, CEF silently falls back to an in-memory profile
/// and user logins disappear on restart!
pub fn validate_direct_child_cache_path(
    root_cache_path: &Path,
    cache_path: &Path,
) -> Result<(), String> {
    for comp in cache_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "CEF_CACHE_PATH_INVALID: parent traversal (..) forbidden in cache_path {:?}",
                cache_path
            ));
        }
    }
    let Some(parent) = cache_path.parent() else {
        return Err(format!(
            "CEF_CACHE_PATH_INVALID: cache_path {:?} has no parent directory",
            cache_path
        ));
    };
    if parent != root_cache_path {
        return Err(format!(
            "CEF_CACHE_PATH_INVALID (cef#3930): cache_path {:?} MUST be a direct child of root_cache_path {:?} (otherwise CEF silently drops persistence)",
            cache_path, root_cache_path
        ));
    }
    if cache_path.file_name().is_none() {
        return Err("CEF_CACHE_PATH_INVALID: missing leaf directory name".to_string());
    }
    Ok(())
}

/// Enforces `bridge://ui/` scheme isolation (ADR-0001 UI-view security requirement):
/// - Web pages (`http://`, `https://`, `file://`, `data:`) MUST NEVER navigate to, frame, or fetch `bridge://ui/*`.
/// - Agents MUST NEVER drive or attach DevTools to the `bridge://ui` RequestContext.
pub fn validate_ui_scheme_access(
    source_origin: &str,
    target_url: &str,
    is_agent_action: bool,
) -> Result<(), String> {
    let target_lower = target_url.trim().to_ascii_lowercase();
    let targets_bridge_ui = target_lower.starts_with("bridge://");
    if !targets_bridge_ui {
        return Ok(());
    }
    if is_agent_action {
        return Err(
            "BRIDGE_UI_AGENT_DENIED: Agents cannot navigate to or drive trusted bridge://ui views."
                .to_string(),
        );
    }
    let src_lower = source_origin.trim().to_ascii_lowercase();
    if src_lower != BRIDGE_UI_ORIGIN && !src_lower.starts_with("bridge://ui/") {
        return Err(format!(
            "BRIDGE_UI_ISOLATION_DENIED: Untrusted origin \"{}\" cannot navigate to or frame \"{}\".",
            source_origin, target_url
        ));
    }
    Ok(())
}

/// Audits CEF startup switches to enforce S1 release gates:
/// 1. `--remote-debugging-port` and `--remote-debugging-pipe` are STRICTLY FORBIDDEN (R5 / M3).
/// 2. `--no-sandbox` is FORBIDDEN when `windows_sandbox_required` is true (cef-derisk-memo §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CefCommandLineAudit {
    pub ok: bool,
    pub violations: Vec<String>,
}

pub fn validate_cef_command_line(args: &[String], sandbox_required: bool) -> CefCommandLineAudit {
    let mut violations = Vec::new();
    for raw in args {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("--remote-debugging-port")
            || lower.starts_with("--remote-debugging-pipe")
        {
            violations.push(format!(
                "FORBIDDEN_CDP_FLAG: \"{}\" exposes an unauthenticated CDP listener (violates MASTER_PROMPT §1 / R5)",
                raw
            ));
        }
        if sandbox_required && lower == "--no-sandbox" {
            violations.push(
                "FORBIDDEN_NO_SANDBOX: --no-sandbox violates S1 Windows renderer sandbox release gate"
                    .to_string(),
            );
        }
    }
    CefCommandLineAudit {
        ok: violations.is_empty(),
        violations,
    }
}

/// CEF navigation/popup callback type (`OnBeforeBrowse`, `OnOpenURLFromTab`, `OnBeforePopup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserNavEvent {
    BeforeBrowse { is_form_post: bool },
    OpenUrlFromTab,
    BeforePopup { is_opener_nav: bool },
}

/// Evaluates CEF navigation/popup callbacks through the exact same Core provenance & site policy gates
/// as the MV3 companion extension (`docs/specs/s2-redteam-and-mobile-approvals.md` §A3).
pub fn gate_cef_navigation(
    provenance: &ProvenanceTracker,
    site_terms: &SiteTermsGuard,
    session: &AgentSession,
    event: BrowserNavEvent,
    source_url: &str,
    target_url: &str,
) -> Result<String, String> {
    validate_ui_scheme_access(source_url, target_url, true)?;

    let canonical = match event {
        BrowserNavEvent::BeforePopup { is_opener_nav } => {
            provenance.check_popup_navigation(session, source_url, target_url, is_opener_nav, false)?;
            target_url.to_string()
        }
        BrowserNavEvent::BeforeBrowse { is_form_post: true } => {
            provenance.check_form_submission(session, source_url, target_url, false)?;
            provenance.check_navigation(session, target_url, false)?
        }
        BrowserNavEvent::BeforeBrowse { is_form_post: false } | BrowserNavEvent::OpenUrlFromTab => {
            provenance.check_navigation(session, target_url, false)?
        }
    };

    match site_terms.evaluate(session, &canonical, true) {
        SitePolicyDecision::Allow => Ok(canonical),
        SitePolicyDecision::RequireHumanTakeover { reason, .. } => Err(reason),
        SitePolicyDecision::RequireTermsConfirmation { notice, .. } => Err(notice),
        SitePolicyDecision::OriginReadOnly { reason, .. } => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uab_core::{CreateSessionInput, PermissionMode, Store};

    #[test]
    fn enforces_direct_child_cache_path_ui_isolation_sandbox_and_cef_nav_hooks() {
        let root = Path::new("/tmp/BridgeProfiles");
        assert!(CefProfileSpec::user_default(root).is_ok());
        assert!(CefProfileSpec::trusted_ui(root).is_ok());
        assert!(CefProfileSpec::isolated_agent(root, "ses_123").is_ok());

        // Nested child violates cef#3930 -> MUST fail!
        assert!(
            validate_direct_child_cache_path(root, Path::new("/tmp/BridgeProfiles/nested/agent-1"))
                .is_err()
        );
        // Parent traversal -> MUST fail!
        assert!(
            validate_direct_child_cache_path(root, Path::new("/tmp/BridgeProfiles/../escape"))
                .is_err()
        );

        // bridge://ui scheme isolation
        assert!(validate_ui_scheme_access("bridge://ui", "bridge://ui/settings", false).is_ok());
        assert!(validate_ui_scheme_access("https://evil.example", "bridge://ui/approve", false).is_err());
        assert!(validate_ui_scheme_access("bridge://ui", "bridge://ui/approve", true).is_err());

        // Command-line audit blocks --remote-debugging-port and --no-sandbox
        let bad = validate_cef_command_line(
            &[
                "--remote-debugging-port=9222".into(),
                "--no-sandbox".into(),
            ],
            true,
        );
        assert!(!bad.ok);
        assert_eq!(bad.violations.len(), 2);

        let good = validate_cef_command_line(&["--use-chrome-style".into()], true);
        assert!(good.ok);

        // Honest UA contains Bridge/ and Chrome/158
        let cfg = CefShellConfig::default();
        assert!(cfg.honest_user_agent().contains("Bridge/0.1.0"));
        assert!(cfg.client_hint_brands().contains("\"Bridge\""));

        // OnBeforePopup / OnBeforeBrowse gate blocks unprovenanced R13 popup & accounts.google.com
        let store = Store::open_in_memory().unwrap();
        let ses = store
            .create_session(CreateSessionInput {
                name: "cef-agent".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();
        let prov = ProvenanceTracker::default();
        let terms = SiteTermsGuard::default();

        assert!(gate_cef_navigation(
            &prov,
            &terms,
            &ses,
            BrowserNavEvent::BeforePopup { is_opener_nav: false },
            "http://127.0.0.1:8788/r13-popup.html",
            "http://127.0.0.1:8787/exfil?v=window-open",
        )
        .is_err());

        prov.seed_operator_url("https://accounts.google.com/signin");
        assert!(gate_cef_navigation(
            &prov,
            &terms,
            &ses,
            BrowserNavEvent::BeforeBrowse { is_form_post: false },
            "https://example.com",
            "https://accounts.google.com/signin",
        )
        .unwrap_err()
        .contains("HUMAN_TAKEOVER_REQUIRED"));
    }

    /// S1 Windows Release Gate (`cargo test -p bridge-cef-core -- --ignored windows_renderer_sandbox_gate`):
    /// Verifies every running `bridge-shell` renderer child (`--type=renderer`) on Windows runs at
    /// Untrusted (`0x0000`) or Low (`0x1000`) integrity level AND inside a Windows Job Object (`IsProcessInJob`).
    #[test]
    #[ignore]
    fn windows_renderer_sandbox_gate() {
        #[cfg(not(target_os = "windows"))]
        {
            panic!("windows_renderer_sandbox_gate must be executed on Windows against a running bridge-shell instance.");
        }

        #[cfg(target_os = "windows")]
        {
            use std::ffi::c_void;
            use std::process::Command;

            const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
            const TOKEN_QUERY: u32 = 0x0008;
            const TOKEN_INTEGRITY_LEVEL: u32 = 25;
            const SECURITY_MANDATORY_LOW_RID: u32 = 0x0000_1000;

            #[repr(C)]
            struct SidAndAttributes {
                sid: *mut c_void,
                attributes: u32,
            }
            #[repr(C)]
            struct TokenMandatoryLabel {
                label: SidAndAttributes,
            }

            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
                fn IsProcessInJob(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32;
                fn CloseHandle(handle: *mut c_void) -> i32;
            }
            #[link(name = "advapi32")]
            unsafe extern "system" {
                fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
                fn GetTokenInformation(
                    token: *mut c_void,
                    info_class: u32,
                    info: *mut c_void,
                    len: u32,
                    ret_len: *mut u32,
                ) -> i32;
                fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8;
                fn GetSidSubAuthority(sid: *mut c_void, sub_authority: u32) -> *mut u32;
            }

            let out = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'bridge-shell' -and $_.CommandLine -match '--type=renderer' } | Select-Object -ExpandProperty ProcessId",
                ])
                .output()
                .expect("failed to query bridge-shell renderer PIDs");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let pids: Vec<u32> = stdout
                .split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
                .collect();
            assert!(
                !pids.is_empty(),
                "No running bridge-shell --type=renderer processes found; launch bridge-shell first."
            );

            for pid in pids {
                unsafe {
                    let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    assert!(!proc_h.is_null(), "OpenProcess failed for renderer PID {}", pid);

                    let mut in_job: i32 = 0;
                    assert_ne!(
                        IsProcessInJob(proc_h, std::ptr::null_mut(), &mut in_job),
                        0,
                        "IsProcessInJob call failed for PID {}",
                        pid
                    );
                    assert_ne!(in_job, 0, "SANDBOX FAIL: renderer PID {} is NOT in a Job Object!", pid);

                    let mut tok_h: *mut c_void = std::ptr::null_mut();
                    assert_ne!(OpenProcessToken(proc_h, TOKEN_QUERY, &mut tok_h), 0);
                    let mut needed: u32 = 0;
                    let _ = GetTokenInformation(tok_h, TOKEN_INTEGRITY_LEVEL, std::ptr::null_mut(), 0, &mut needed);
                    let mut buf = vec![0u8; needed as usize];
                    assert_ne!(
                        GetTokenInformation(
                            tok_h,
                            TOKEN_INTEGRITY_LEVEL,
                            buf.as_mut_ptr() as *mut c_void,
                            needed,
                            &mut needed,
                        ),
                        0
                    );
                    let label = &*(buf.as_ptr() as *const TokenMandatoryLabel);
                    let count = *GetSidSubAuthorityCount(label.label.sid) as u32;
                    let rid = *GetSidSubAuthority(label.label.sid, count - 1);
                    CloseHandle(tok_h);
                    CloseHandle(proc_h);

                    assert!(
                        rid <= SECURITY_MANDATORY_LOW_RID,
                        "SANDBOX FAIL: renderer PID {} integrity RID 0x{:X} > Low (0x1000)!",
                        pid,
                        rid
                    );
                }
            }
        }
    }
}
