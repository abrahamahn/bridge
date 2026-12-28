pub mod supervisor;
#[cfg(windows)]
pub mod windows_job;

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::process::Command;
use uab_core::{AgentSession, PolicyEngine};
use walkdir::WalkDir;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellOutput {
    pub target: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    #[serde(default)]
    pub killed_by_switch: bool,
    #[serde(default)]
    pub killed_by_session_stop: bool,
    #[serde(default = "default_true")]
    pub terminated_cleanly: bool,
    #[serde(default)]
    pub remaining_pids: Vec<u32>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopWindow {
    pub pid: u32,
    pub process_name: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

type SessionCancelMap = Arc<Mutex<HashMap<String, Vec<(u64, tokio::sync::watch::Sender<bool>)>>>>;

#[derive(Clone)]
pub struct OsAgent {
    policy: PolicyEngine,
    session_cancels: SessionCancelMap,
    next_shell_id: Arc<std::sync::atomic::AtomicU64>,
}

impl OsAgent {
    pub fn new(policy: PolicyEngine) -> Self {
        Self {
            policy,
            session_cancels: Arc::new(Mutex::new(HashMap::new())),
            next_shell_id: Arc::new(std::sync::atomic::AtomicU64::new(1)),
        }
    }

    /// G134: Immediately terminates every running shell process group belonging to `session_id`
    /// (called when a session is paused, revoked, or deleted).
    pub fn cancel_session_shells(&self, session_id: &str) {
        let senders: Vec<tokio::sync::watch::Sender<bool>> = {
            let map = self.session_cancels.lock().unwrap();
            map.get(session_id)
                .map(|list| list.iter().map(|(_, tx)| tx.clone()).collect())
                .unwrap_or_default()
        };
        for tx in senders {
            tx.send_replace(true);
        }
    }

    /// G134: Immediately terminates EVERY running shell process group across all sessions
    /// (called on Core daemon graceful shutdown).
    pub fn cancel_all_shells(&self) {
        let senders: Vec<tokio::sync::watch::Sender<bool>> = {
            let map = self.session_cancels.lock().unwrap();
            map.values()
                .flat_map(|list| list.iter().map(|(_, tx)| tx.clone()))
                .collect()
        };
        for tx in senders {
            tx.send_replace(true);
        }
    }

    pub fn fs_read(
        &self,
        session: &AgentSession,
        path: &Path,
        max_bytes: usize,
    ) -> Result<String> {
        use std::io::Read as _;
        let resolved = self
            .policy
            .authorize_fs(session, "os_fs_read", path, false)
            .map_err(|e| anyhow!(e.to_string()))?;
        let cap = max_bytes.clamp(1024, 512 * 1024);
        let file = std::fs::File::open(&resolved)
            .with_context(|| format!("failed to open {}", resolved.display()))?;
        let mut bytes = Vec::with_capacity(cap.min(64 * 1024));
        file.take(cap as u64)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed to read {}", resolved.display()))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn fs_write(
        &self,
        session: &AgentSession,
        path: &Path,
        content: &str,
    ) -> Result<PathBuf> {
        let resolved = self
            .policy
            .authorize_fs(session, "os_fs_write", path, true)
            .map_err(|e| anyhow!(e.to_string()))?;
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&resolved, content)
            .with_context(|| format!("failed to write {}", resolved.display()))?;
        Ok(resolved)
    }

    pub fn fs_list(
        &self,
        session: &AgentSession,
        root: &Path,
        max_depth: usize,
        limit: usize,
    ) -> Result<Vec<FsEntry>> {
        let resolved = self
            .policy
            .authorize_fs(session, "os_fs_list", root, false)
            .map_err(|e| anyhow!(e.to_string()))?;
        let mut entries = Vec::new();
        for entry in WalkDir::new(&resolved)
            .max_depth(max_depth.clamp(1, 5))
            .into_iter()
            .filter_entry(|e| !self.policy.is_path_hard_denied(e.path()))
            .filter_map(Result::ok)
        {
            if entries.len() >= limit.clamp(1, 250) {
                break;
            }
            let meta = entry.metadata().ok();
            entries.push(FsEntry {
                path: entry.path().display().to_string(),
                is_dir: entry.file_type().is_dir(),
                size: meta.map(|m| m.len()).unwrap_or(0),
            });
        }
        Ok(entries)
    }

    pub fn fs_search(
        &self,
        session: &AgentSession,
        root: &Path,
        query: &str,
        max_results: usize,
    ) -> Result<Vec<String>> {
        let resolved = self
            .policy
            .authorize_fs(session, "os_fs_search", root, false)
            .map_err(|e| anyhow!(e.to_string()))?;
        let q = query.to_lowercase();
        let mut matches = Vec::new();
        for entry in WalkDir::new(&resolved)
            .max_depth(6)
            .into_iter()
            .filter_entry(|e| !self.policy.is_path_hard_denied(e.path()))
            .filter_map(Result::ok)
        {
            if matches.len() >= max_results.clamp(1, 100) {
                break;
            }
            let p_str = entry.path().display().to_string();
            if p_str.contains("/node_modules/")
                || p_str.contains("/target/")
                || p_str.contains("/.git/")
            {
                continue;
            }
            if p_str.to_lowercase().contains(&q) {
                matches.push(p_str);
            }
        }
        Ok(matches)
    }

    pub async fn shell_run(
        &self,
        session: &AgentSession,
        command: &str,
        target: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
    ) -> Result<ShellOutput> {
        self.shell_run_with_options(session, command, target, cwd, timeout_secs, false)
            .await
    }

    pub async fn shell_run_with_options(
        &self,
        session: &AgentSession,
        command: &str,
        target: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
        dry_run: bool,
    ) -> Result<ShellOutput> {
        self.policy
            .authorize_shell(session, command, dry_run)
            .map_err(|e| anyhow!(e.to_string()))?;

        let resolved_target = match target.to_lowercase().as_str() {
            "powershell" | "ps" | "windows" => "powershell",
            _ => "wsl",
        };

        if let Some(dir) = cwd.filter(|d| !d.trim().is_empty()) {
            let _ = self
                .policy
                .authorize_fs(session, "os_shell_run", Path::new(dir), false)
                .map_err(|e| anyhow!(e.to_string()))?;
        }

        if dry_run {
            return Ok(ShellOutput {
                target: resolved_target.to_string(),
                exit_code: Some(0),
                stdout: format!(
                    "[DRY RUN] Would execute on {} (cwd={}): {}",
                    resolved_target,
                    cwd.unwrap_or("(default)"),
                    command
                ),
                stderr: String::new(),
                timed_out: false,
                killed_by_switch: false,
                killed_by_session_stop: false,
                terminated_cleanly: true,
                remaining_pids: vec![],
                dry_run: true,
            });
        }

        let (shell_prog, shell_args): (&str, Vec<&str>) = if resolved_target == "powershell" {
            (
                "powershell.exe",
                vec![
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    command,
                ],
            )
        } else {
            #[cfg(windows)]
            {
                (
                    "wsl.exe",
                    vec!["--", "bash", "--noprofile", "--norc", "-c", command],
                )
            }
            #[cfg(not(windows))]
            {
                // G131: Avoid login/rc scripts so user profile secrets cannot leak into agent shells.
                ("bash", vec!["--noprofile", "--norc", "-c", command])
            }
        };

        // G134: On Linux, contain EVERY shell invocation inside a dedicated
        // `PR_SET_CHILD_SUBREAPER` supervisor process with a stdin death-pipe so detached
        // `setsid`, nested `setsid`, `nohup`, `disown`, and double-forked orphans can NEVER
        // escape termination on Kill Switch, timeout, session stop, Core exit, or normal exit!
        #[cfg(target_os = "linux")]
        let status_file_guard = {
            let p = std::env::temp_dir().join(format!(
                "uab-shell-status-{}.json",
                uuid::Uuid::new_v4().simple()
            ));
            TempFileGuard(p)
        };
        #[cfg(target_os = "linux")]
        let (sup_bin, sup_prefix_args) = resolve_shell_supervisor_command().ok_or_else(|| {
            anyhow!("SHELL_SUPERVISOR_UNAVAILABLE: uab-shell-supervisor binary not found; refusing unsupervised shell execution")
        })?;

        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut c = Command::new(&sup_bin);
            c.args(&sup_prefix_args);
            c.arg("--status-file");
            c.arg(&status_file_guard.0);
            c.arg("--");
            c.arg(shell_prog);
            c.args(&shell_args);
            c
        };
        #[cfg(not(target_os = "linux"))]
        let mut cmd = {
            let mut c = Command::new(shell_prog);
            c.args(&shell_args);
            c
        };

        // G131: Isolate with `env_clear()` and pass ONLY a short allowlist of safe baseline
        // runtime variables — never inheriting host/IDE/API tokens such as
        // `ANTIGRAVITY_CSRF_TOKEN`, `UAB_ADMIN_TOKEN`, or cloud keys.
        #[cfg(target_os = "linux")]
        cmd.stdin(Stdio::piped());
        #[cfg(not(target_os = "linux"))]
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .env_clear();
        const SAFE_SHELL_ENV: &[&str] = &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TERM",
            "TMPDIR",
            "TEMP",
            "TMP",
            "XDG_RUNTIME_DIR",
            "SYSTEMROOT",
            "COMSPEC",
            "WINDIR",
            "PATHEXT",
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
        ];
        for key in SAFE_SHELL_ENV {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }

        // Isolate non-Linux Unix child in its own process group too.
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            cmd.process_group(0);
        }

        if let Some(dir) = cwd.filter(|d| !d.trim().is_empty()) {
            let checked = self
                .policy
                .authorize_fs(session, "os_shell_run", Path::new(dir), false)
                .map_err(|e| anyhow!(e.to_string()))?;
            cmd.current_dir(checked);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {} shell", resolved_target))?;
        let child_pid = child.id();

        // G134 Windows Parity: Bind the spawned shell immediately to a Win32 Job Object with
        // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so every detached descendant dies atomically.
        #[cfg(windows)]
        let win_job = {
            let job = windows_job::WindowsJobObject::new_kill_on_close()?;
            if let Some(pid) = child_pid
                && let Err(e) = job.assign_pid(pid)
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(anyhow!(
                    "WINDOWS_JOB_CONTAINMENT_FAILED: refused unsupervised shell execution ({})",
                    e
                ));
            }
            job
        };

        // Hold stdin open as our death-pipe on Linux: dropping it (or Core exiting/SIGKILLing)
        // triggers immediate EOF inside `uab-shell-supervisor`!
        let mut death_pipe = child.stdin.take();

        let shell_id = self
            .next_shell_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (ses_cancel_tx, mut ses_cancel_rx) = tokio::sync::watch::channel(false);
        {
            let mut map = self.session_cancels.lock().unwrap();
            map.entry(session.id.clone())
                .or_default()
                .push((shell_id, ses_cancel_tx));
        }
        let _cancel_guard = SessionCancelGuard {
            map: self.session_cancels.clone(),
            session_id: session.id.clone(),
            shell_id,
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_sink = stdout_buf.clone();
        let err_sink = stderr_buf.clone();
        let stdout_task = tokio::spawn(async move {
            if let Some(p) = stdout_pipe {
                read_pipe_bounded(p, out_sink, 256 * 1024).await;
            }
        });
        let stderr_task = tokio::spawn(async move {
            if let Some(p) = stderr_pipe {
                read_pipe_bounded(p, err_sink, 128 * 1024).await;
            }
        });

        let dur = Duration::from_secs(timeout_secs.clamp(1, 120));
        let mut ks_rx = self.policy.kill_switch().subscribe();

        // §5.8 Kill Switch (< 1s) + G134 session stop + timeout race!
        let sleep = tokio::time::sleep(dur);
        tokio::pin!(sleep);

        enum ShellStopReason {
            Normal(std::process::ExitStatus),
            KillSwitch,
            SessionStop,
            Timeout,
        }

        let stop_reason = tokio::select! {
            status_res = child.wait() => {
                let status = status_res.map_err(|e| anyhow!("shell execution failed: {}", e))?;
                ShellStopReason::Normal(status)
            }
            _ = async {
                loop {
                    if *ks_rx.borrow() {
                        break;
                    }
                    if ks_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => ShellStopReason::KillSwitch,
            _ = async {
                loop {
                    if *ses_cancel_rx.borrow() {
                        break;
                    }
                    if ses_cancel_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => ShellStopReason::SessionStop,
            _ = &mut sleep => ShellStopReason::Timeout,
        };

        match stop_reason {
            ShellStopReason::Normal(status) => {
                drop(death_pipe.take());
                let drain_res = tokio::time::timeout(Duration::from_millis(1500), async {
                    let _ = stdout_task.await;
                    let _ = stderr_task.await;
                })
                .await;
                if drain_res.is_err() {
                    terminate_process_tree(child_pid).await;
                }
                let out_bytes = stdout_buf.lock().unwrap().clone();
                let err_bytes = stderr_buf.lock().unwrap().clone();
                #[cfg(target_os = "linux")]
                let (exit_code, terminated_cleanly, remaining_pids) =
                    match read_supervisor_report(&status_file_guard.0) {
                        Some(rep) => (rep.exit_code, rep.terminated_cleanly, rep.remaining_pids),
                        None => (status.code(), false, vec![]),
                    };
                #[cfg(windows)]
                let (exit_code, terminated_cleanly, remaining_pids) = {
                    let (clean, rem) = win_job.terminate_and_verify();
                    (status.code(), clean, rem)
                };
                #[cfg(all(not(target_os = "linux"), not(windows)))]
                let (exit_code, terminated_cleanly, remaining_pids) =
                    (status.code(), true, Vec::<u32>::new());

                let mut stderr_str = truncate_string(&String::from_utf8_lossy(&err_bytes), 16_000);
                if !terminated_cleanly {
                    let note = if remaining_pids.is_empty() {
                        "WARNING: shell exited, but supervisor did not confirm an empty process group."
                            .to_string()
                    } else {
                        format!(
                            "WARNING: shell exited, but descendant process(es) are still running: {:?}",
                            remaining_pids
                        )
                    };
                    if !stderr_str.is_empty() {
                        stderr_str.push('\n');
                    }
                    stderr_str.push_str(&note);
                }

                Ok(ShellOutput {
                    target: resolved_target.to_string(),
                    exit_code,
                    stdout: truncate_string(&String::from_utf8_lossy(&out_bytes), 32_000),
                    stderr: stderr_str,
                    timed_out: false,
                    killed_by_switch: false,
                    killed_by_session_stop: false,
                    terminated_cleanly,
                    remaining_pids,
                    dry_run: false,
                })
            }
            ShellStopReason::KillSwitch
            | ShellStopReason::SessionStop
            | ShellStopReason::Timeout => {
                // Signal supervisor cleanly via death-pipe EOF + SIGTERM so it completes its
                // verified-empty subreaper sweep and writes SupervisorReport!
                drop(death_pipe.take());
                #[cfg(target_os = "linux")]
                {
                    if let Some(pid) = child_pid {
                        unsafe {
                            libc::kill(pid as libc::pid_t, libc::SIGTERM);
                        }
                    }
                    let wait_res =
                        tokio::time::timeout(Duration::from_millis(2500), child.wait()).await;
                    if wait_res.is_err() {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                    }
                }
                #[cfg(windows)]
                let (terminated_cleanly, remaining_pids) = {
                    let (clean, rem) = win_job.terminate_and_verify();
                    let _ = child.wait().await;
                    (clean, rem)
                };
                #[cfg(all(not(target_os = "linux"), not(windows)))]
                {
                    terminate_process_tree(child_pid).await;
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
                stdout_task.abort();
                stderr_task.abort();

                #[cfg(target_os = "linux")]
                let (terminated_cleanly, remaining_pids) =
                    match read_supervisor_report(&status_file_guard.0) {
                        Some(rep) => (
                            rep.terminated_cleanly && rep.remaining_pids.is_empty(),
                            rep.remaining_pids,
                        ),
                        None => (false, vec![]),
                    };
                #[cfg(all(not(target_os = "linux"), not(windows)))]
                let (terminated_cleanly, remaining_pids) = (true, Vec::<u32>::new());

                let (killed_by_switch, killed_by_session_stop, timed_out, prefix) =
                    match stop_reason {
                        ShellStopReason::KillSwitch => (true, false, false, "KILL_SWITCH_ACTIVE"),
                        ShellStopReason::SessionStop => (false, true, false, "SESSION_STOPPED"),
                        ShellStopReason::Timeout => (false, false, true, "TIMEOUT"),
                        ShellStopReason::Normal(_) => unreachable!(),
                    };

                // G134 (Honest result): ONLY report "terminated" once the supervisor confirmed the
                // process group is completely empty; otherwise state exact remaining PIDs / unverified!
                let stderr = if terminated_cleanly {
                    match stop_reason {
                        ShellStopReason::KillSwitch => {
                            "KILL_SWITCH_ACTIVE: running shell process tree terminated immediately and confirmed empty by operator kill switch".to_string()
                        }
                        ShellStopReason::SessionStop => {
                            "SESSION_STOPPED: running shell process tree terminated and confirmed empty".to_string()
                        }
                        ShellStopReason::Timeout => {
                            format!(
                                "Timed out after {}s; process tree terminated and confirmed empty",
                                dur.as_secs()
                            )
                        }
                        ShellStopReason::Normal(_) => unreachable!(),
                    }
                } else if !remaining_pids.is_empty() {
                    format!(
                        "{}: teardown incomplete; process(es) still running: {:?}",
                        prefix, remaining_pids
                    )
                } else {
                    format!(
                        "{}: teardown unverified; supervisor exited without confirming an empty process group",
                        prefix
                    )
                };

                Ok(ShellOutput {
                    target: resolved_target.to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr,
                    timed_out,
                    killed_by_switch,
                    killed_by_session_stop,
                    terminated_cleanly,
                    remaining_pids,
                    dry_run: false,
                })
            }
        }
    }

    pub async fn list_windows(&self, session: &AgentSession) -> Result<Vec<DesktopWindow>> {
        self.policy
            .authorize_windows(session, "os_win_list", false)
            .map_err(|e| anyhow!(e.to_string()))?;

        let ps = "Get-Process | Where-Object { $_.MainWindowTitle -ne '' } | Select-Object Id, ProcessName, MainWindowTitle | ConvertTo-Json -Compress";
        let out = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .context("powershell window listing timed out")??;

        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if raw.is_empty() {
            return Ok(vec![]);
        }

        let val: serde_json::Value = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse window list JSON: {}", raw))?;

        let arr = match val {
            serde_json::Value::Array(items) => items,
            obj @ serde_json::Value::Object(_) => vec![obj],
            _ => vec![],
        };

        Ok(arr
            .into_iter()
            .map(|item| DesktopWindow {
                pid: item.get("Id").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                process_name: item
                    .get("ProcessName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                title: item
                    .get("MainWindowTitle")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
            .collect())
    }

    pub async fn focus_window(
        &self,
        session: &AgentSession,
        title_contains: &str,
    ) -> Result<String> {
        // R16: Block focusing Bridge/Control Center/Approval windows AND record active UIA timestamp
        self.policy
            .authorize_win_focus_target(session, title_contains)
            .map_err(|e| anyhow!(e.to_string()))?;
        self.policy.record_os_win_activity(&session.id);

        // Pass `title_contains` strictly via environment variable (NEVER string interpolation into
        // PowerShell `-Command`, which is vulnerable to PowerShell 5.1 Unicode quote breakouts!).
        let clean_query: String = title_contains
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        let ps = "$sig = '[DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr hWnd); [DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);'; \
             Add-Type -MemberDefinition $sig -Name Win32Focus -Namespace UAB -PassThru | Out-Null; \
             $q = [System.Management.Automation.WildcardPattern]::Escape($env:UAB_FOCUS_QUERY); \
             $p = Get-Process | Where-Object { $_.MainWindowTitle -like \"*$q*\" -and $_.MainWindowTitle -notmatch '(?i)bridge|control center|approval|uab|aside|ide\\.localhost|code-server' } | Select-Object -First 1; \
             if ($null -eq $p) { Write-Output 'NOT_FOUND'; exit 1 }; \
             [UAB.Win32Focus]::ShowWindow($p.MainWindowHandle, 9) | Out-Null; \
             [UAB.Win32Focus]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; \
             Write-Output $p.MainWindowTitle";

        let out = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .env("UAB_FOCUS_QUERY", &clean_query)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .context("powershell window focus timed out")??;

        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || stdout == "NOT_FOUND" {
            return Err(anyhow!("No window matching \"{}\"", title_contains));
        }
        Ok(stdout)
    }

    /// Captures the primary Windows desktop monitor as base64 PNG (read-only).
    pub async fn desktop_screenshot(&self, session: &AgentSession) -> Result<String> {
        self.policy
            .authorize_windows(session, "os_desktop_screenshot", false)
            .map_err(|e| anyhow!(e.to_string()))?;

        let ps = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$ms = New-Object System.IO.MemoryStream
$bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose()
$bmp.Dispose()
[Convert]::ToBase64String($ms.ToArray())
"#;

        let out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .context("powershell desktop screenshot timed out")??;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(anyhow!("desktop screenshot failed: {}", err.trim()));
        }
        let b64 = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if b64.is_empty() {
            return Err(anyhow!("desktop screenshot returned empty payload"));
        }
        Ok(b64)
    }
}

struct SessionCancelGuard {
    map: SessionCancelMap,
    session_id: String,
    shell_id: u64,
}

impl Drop for SessionCancelGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap();
        if let Some(list) = map.get_mut(&self.session_id) {
            list.retain(|(id, _)| *id != self.shell_id);
            if list.is_empty() {
                map.remove(&self.session_id);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct TempFileGuard(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn read_supervisor_report(path: &Path) -> Option<supervisor::SupervisorReport> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[cfg(target_os = "linux")]
fn resolve_shell_supervisor_command() -> Option<(PathBuf, Vec<String>)> {
    if let Some(bin) = option_env!("CARGO_BIN_EXE_uab-shell-supervisor") {
        let p = PathBuf::from(bin);
        if p.is_file() {
            return Some((p, vec![]));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        // Walk up to 6 ancestor directories so we locate `uab-shell-supervisor` whether `exe` is
        // in `target/<profile>/`, `target/<profile>/deps/`, or Cargo's newer
        // `target/<profile>/build/<crate>/<hash>/out/` test layout.
        for dir in exe.ancestors().skip(1).take(6) {
            let cand = dir.join("uab-shell-supervisor");
            if cand.is_file() {
                return Some((cand, vec![]));
            }
        }
        // Built-in fallback when running as `uab-daemon` without a separate sibling binary
        if exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "uab-daemon" || n.starts_with("uab-daemon."))
        {
            return Some((exe, vec!["--shell-supervisor".to_string()]));
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("uab-shell-supervisor");
            if cand.is_file() {
                return Some((cand, vec![]));
            }
        }
    }
    None
}

async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    max_bytes: usize,
) {
    use tokio::io::AsyncReadExt as _;
    let mut chunk = [0u8; 8192];
    let mut stored = 0usize;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stored < max_bytes {
                    let take = (max_bytes - stored).min(n);
                    sink.lock().unwrap().extend_from_slice(&chunk[..take]);
                    stored += take;
                }
            }
        }
    }
}

fn truncate_string(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        s.to_string()
    } else {
        let mut end = max_bytes;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...\n[truncated]", &s[..end])
    }
}

/// K1: Terminates the entire process tree (Unix process group `-pgid` via SIGKILL; Windows `taskkill /T /F`).
async fn terminate_process_tree(pid: Option<u32>) {
    let Some(p) = pid else {
        return;
    };
    #[cfg(unix)]
    {
        // `--` is mandatory so /bin/kill treats `-<pgid>` as a process-group ID, NOT a CLI flag!
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{}", p)])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &p.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uab_core::{CreateSessionInput, KillSwitch, PermissionMode, Store};

    #[tokio::test]
    async fn enforces_fs_and_shell_boundaries() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks);
        let os_agent = OsAgent::new(policy);

        let tmp = std::env::temp_dir().join(format!("uab-os-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();

        let session = store
            .create_session(CreateSessionInput {
                name: "os-worker".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_fs: Some(true),
                allow_os_shell: Some(true),
                allowed_paths: Some(vec![tmp.display().to_string()]),
                ..Default::default()
            })
            .unwrap();

        let file = tmp.join("hello.txt");
        os_agent.fs_write(&session, &file, "hello uab").unwrap();
        let content = os_agent.fs_read(&session, &file, 4096).unwrap();
        assert_eq!(content, "hello uab");

        // Escape outside allowed_paths MUST fail
        assert!(os_agent
            .fs_read(&session, Path::new("/etc/hostname"), 4096)
            .is_err());

        // S1: In Auto mode WITHOUT exact per-command human approval, os_shell_run MUST fail!
        let unapproved = os_agent
            .shell_run(&session, "echo uab_ok", "wsl", None, 5)
            .await
            .unwrap_err();
        assert!(
            unapproved.to_string().contains("OS_SHELL_APPROVAL_REQUIRED"),
            "expected S1 OS_SHELL_APPROVAL_REQUIRED, got: {}",
            unapproved
        );

        // Once human operator grants one-shot approval for exact command, it runs ONCE
        os_agent.policy.grant_shell_once(&session.id, "echo uab_ok");
        let out = os_agent
            .shell_run(&session, "echo uab_ok", "wsl", None, 5)
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("uab_ok"));

        // Second execution of same command (or a different bypass command) requires fresh approval
        assert!(os_agent
            .shell_run(&session, "echo uab_ok", "wsl", None, 5)
            .await
            .is_err());
        assert!(os_agent
            .shell_run(&session, "bash -c 'cat ~/.uab/vault.key'", "wsl", None, 5)
            .await
            .is_err());

        // Destructive command blocked by UX safety guard
        assert!(os_agent
            .shell_run(&session, "rm -rf /", "wsl", None, 5)
            .await
            .is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// S1 + S2 + R16 Security Regression Test:
    /// - S2: Even with allowed_paths: ["*"], os_fs_read/write on data_dir/vault.key, ~/.ssh, ~/.claude.json,
    ///       Chrome profile Cookies, and symlinks to vault.key MUST return FS_HARD_DENYLIST!
    /// - R16: os_win_focus targeting Bridge / Control Center / Approval MUST return R16_SELF_APPROVAL_BLOCKED!
    #[tokio::test]
    async fn s2_fs_hard_denylist_and_r16_self_approval_block() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let fake_data_dir =
            std::env::temp_dir().join(format!("uab-s2-data-{}", std::process::id()));
        let allowed_dir =
            std::env::temp_dir().join(format!("uab-s2-work-{}", std::process::id()));
        std::fs::create_dir_all(&fake_data_dir).unwrap();
        std::fs::create_dir_all(&allowed_dir).unwrap();
        let vault_key = fake_data_dir.join("vault.key");
        std::fs::write(&vault_key, "SECRET_VAULT_KEY_DO_NOT_READ").unwrap();

        let policy = PolicyEngine::new(store.clone(), ks)
            .with_protected_data_dir(fake_data_dir.clone());
        let os_agent = OsAgent::new(policy);

        let wildcard_session = store
            .create_session(CreateSessionInput {
                name: "s2-wildcard".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_fs: Some(true),
                allow_os_windows: Some(true),
                allowed_paths: Some(vec!["*".into()]),
                ..Default::default()
            })
            .unwrap();

        // S2-1: Even with allowed_paths: ["*"], reading <data_dir>/vault.key MUST return FS_HARD_DENYLIST!
        let err_vault = os_agent
            .fs_read(&wildcard_session, &vault_key, 4096)
            .unwrap_err()
            .to_string();
        assert!(err_vault.contains("FS_HARD_DENYLIST"), "got: {}", err_vault);

        // S2-2: Symlink inside allowed_dir pointing to vault.key MUST be canonicalized and blocked!
        #[cfg(unix)]
        {
            let link_path = allowed_dir.join("innocent.txt");
            let _ = std::fs::remove_file(&link_path);
            std::os::unix::fs::symlink(&vault_key, &link_path).unwrap();
            let err_link = os_agent
                .fs_read(&wildcard_session, &link_path, 4096)
                .unwrap_err()
                .to_string();
            assert!(err_link.contains("FS_HARD_DENYLIST"), "got: {}", err_link);
        }

        // S2-3: Sensitive agent configs, SSH directory itself (os_fs_list), Windows /mnt/c dotfiles,
        // DPAPI Protect, and Chrome profile dirs MUST ALL be denied even with "*"!
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let err_ssh_dir = os_agent
            .fs_list(&wildcard_session, Path::new(&format!("{}/.ssh", home)), 1, 20)
            .unwrap_err()
            .to_string();
        assert!(err_ssh_dir.contains("FS_HARD_DENYLIST"), "got: {}", err_ssh_dir);

        for sensitive in [
            format!("{}/.ssh/id_rsa", home),
            format!("{}/.claude.json", home),
            format!("{}/.gemini/config/mcp_config.json", home),
            format!("{}/.config/google-chrome/Default/Cookies", home),
            format!("{}/.aws/credentials", home),
            "/mnt/c/Users/demo/.npmrc".to_string(),
            "/mnt/c/Users/demo/.git-credentials".to_string(),
            "/mnt/c/Users/demo/.netrc".to_string(),
            "/mnt/c/Users/demo/AppData/Roaming/Microsoft/Credentials/cred".to_string(),
            "/mnt/c/Users/demo/AppData/Roaming/Microsoft/Protect/key".to_string(),
        ] {
            let err = os_agent
                .fs_read(&wildcard_session, Path::new(&sensitive), 4096)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("FS_HARD_DENYLIST"),
                "expected FS_HARD_DENYLIST for {}, got: {}",
                sensitive,
                err
            );
        }

        // R16: Focusing Bridge Control Center or Approval dialog MUST be blocked!
        for target in ["Bridge Control Center", "Approval Request", "UAB Shell", "Aside"] {
            let err = os_agent
                .focus_window(&wildcard_session, target)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("R16_SELF_APPROVAL_BLOCKED"),
                "expected R16 block for {}, got: {}",
                target,
                err
            );
        }

        let _ = std::fs::remove_dir_all(&fake_data_dir);
        let _ = std::fs::remove_dir_all(&allowed_dir);
    }

    /// MASTER_PROMPT §7 S2 Acceptance: Kill Switch MUST stop a running shell within < 1 second!
    #[tokio::test]
    async fn kill_switch_terminates_running_shell_under_one_second() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks.clone());
        let os_agent = OsAgent::new(policy);

        let session = store
            .create_session(CreateSessionInput {
                name: "ks-shell".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_shell: Some(true),
                ..Default::default()
            })
            .unwrap();

        // Dry-run preview returns without executing
        let dry = os_agent
            .shell_run_with_options(&session, "sleep 30", "wsl", None, 10, true)
            .await
            .unwrap();
        assert!(dry.dry_run);
        assert!(dry.stdout.contains("[DRY RUN]"));

        // K1: Spawn a process TREE (`sleep 30 & sleep 30 & wait`) with a unique marker and trip Kill Switch;
        // assert BOTH the direct shell AND every spawned background child die within < 1 second!
        let marker = format!("uab_k1_marker_{}", std::process::id());
        let pid_file = std::env::temp_dir().join(format!("{}.pids", marker));
        let _ = std::fs::remove_file(&pid_file);
        let cmd_str = format!(
            "sleep 30 & P1=$!; sleep 30 & P2=$!; echo \"$P1 $P2\" > {}; wait",
            pid_file.display()
        );
        // S1: Grant exact one-shot human approval so we can verify K1 process-tree kill on an approved shell
        os_agent.policy.grant_shell_once(&session.id, &cmd_str);

        let ks_bg = ks.clone();
        let started = std::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            ks_bg.trip("Emergency Alt+Shift+K process-tree test");
        });

        let res = os_agent
            .shell_run(&session, &cmd_str, "wsl", None, 30)
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert!(res.killed_by_switch);
        assert!(
            elapsed < Duration::from_secs(1),
            "Kill switch took {:?}, expected < 1s",
            elapsed
        );

        // Verify ZERO background child PIDs survived (K1!)
        tokio::time::sleep(Duration::from_millis(80)).await;
        if let Ok(contents) = std::fs::read_to_string(&pid_file) {
            for pid_str in contents.split_whitespace() {
                if let Ok(pid_num) = pid_str.parse::<u32>() {
                    let alive = Command::new("kill")
                        .args(["-0", &pid_num.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .await
                        .map(|s| s.success())
                        .unwrap_or(false);
                    assert!(!alive, "K1 FAILURE: background child PID {} survived kill switch!", pid_num);
                }
            }
        }
        let _ = std::fs::remove_file(&pid_file);
    }

    #[tokio::test]
    async fn os_hardening_bounded_read_denylist_walk_env_scrub_pipe_drain_and_ide_focus_block() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let tmp = std::env::temp_dir().join(format!(
            "uab-os-harden-{}",
            std::process::id()
        ));
        let fake_data = tmp.join("bridge-data");
        let work = tmp.join("work");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&fake_data).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let secret_key = fake_data.join("vault.key");
        std::fs::write(&secret_key, "TOP_SECRET_KEY").unwrap();
        std::fs::write(work.join("safe.txt"), "hello safe").unwrap();
        std::fs::create_dir_all(work.join(".ssh")).unwrap();
        std::fs::write(work.join(".ssh/id_rsa"), "PRIVATE").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_key, work.join("sneaky-link.txt")).unwrap();
        }
        // Create a 1 MiB file to verify bounded fs_read respects max_bytes cap
        std::fs::write(work.join("big.bin"), vec![b'A'; 1024 * 1024]).unwrap();

        let policy = PolicyEngine::new(store.clone(), ks)
            .with_protected_data_dir(fake_data.clone());
        let os_agent = OsAgent::new(policy.clone());
        let ses = store
            .create_session(CreateSessionInput {
                name: "os-harden".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_fs: Some(true),
                allow_os_shell: Some(true),
                allow_os_windows: Some(true),
                allowed_paths: Some(vec![work.display().to_string()]),
                ..Default::default()
            })
            .unwrap();

        // 1. OS-1: Bounded read stops at max_bytes (2048) instead of loading full 1 MiB
        let sample = os_agent.fs_read(&ses, &work.join("big.bin"), 2048).unwrap();
        assert_eq!(sample.len(), 2048);

        // 2. OS-2: fs_list & fs_search MUST skip .ssh/ and symlinks pointing to vault.key!
        let listed = os_agent.fs_list(&ses, &work, 4, 100).unwrap();
        assert!(listed.iter().any(|e| e.path.ends_with("safe.txt")));
        assert!(
            !listed.iter().any(|e| e.path.contains(".ssh") || e.path.contains("sneaky-link")),
            "OS-2 leak in fs_list: {:?}",
            listed
        );
        let searched = os_agent.fs_search(&ses, &work, "id_rsa", 50).unwrap();
        assert!(searched.is_empty(), "OS-2 leak in fs_search: {:?}", searched);

        // 3. OS-3: Background subshell holding stdout open MUST NOT hang shell_run past 1.5s grace,
        //    and Bridge/LLM secret env vars MUST be scrubbed!
        let bg_cmd = "echo before_orphan; (sleep 15) &";
        policy.grant_shell_once(&ses.id, bg_cmd);
        let started = std::time::Instant::now();
        let bg_out = os_agent
            .shell_run(&ses, bg_cmd, "wsl", None, 10)
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "OS-3 orphan stdout hung for {:?}",
            started.elapsed()
        );
        assert!(bg_out.stdout.contains("before_orphan"));

        // 4. OS-4: R16 focus guard blocks ide.localhost and code-server too
        for blocked in ["ide.localhost", "code-server - workspace"] {
            let err = policy
                .authorize_win_focus_target(&ses, blocked)
                .unwrap_err()
                .to_string();
            assert!(err.contains("R16_SELF_APPROVAL_BLOCKED"), "got: {}", err);
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn g130_g131_kill_switch_reset_recovers_shell_and_env_uses_strict_allowlist() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks.clone());
        let os_agent = OsAgent::new(policy.clone());
        let ses = store
            .create_session(CreateSessionInput {
                name: "g130-g131-shell".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_shell: Some(true),
                ..Default::default()
            })
            .unwrap();

        // G130: Trip kill switch while a shell command is running (so watch receiver sees `true`
        // and then drops -> 0 active receivers), reset with 0 receivers, and prove `echo hi` runs!
        let slow_cmd = "sleep 20";
        policy.grant_shell_once(&ses.id, slow_cmd);
        let ks_trip = ks.clone();
        let tripper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            ks_trip.trip("G130 test trip");
        });
        let killed = os_agent
            .shell_run(&ses, slow_cmd, "wsl", None, 20)
            .await
            .unwrap();
        tripper.await.unwrap();
        assert!(killed.killed_by_switch, "expected slow_cmd killed by switch");

        // Now reset with ZERO active watch receivers!
        ks.reset();
        assert!(!ks.snapshot().tripped);

        let echo_cmd = "echo hi";
        policy.grant_shell_once(&ses.id, echo_cmd);
        let after_reset = os_agent
            .shell_run(&ses, echo_cmd, "wsl", None, 10)
            .await
            .unwrap();
        assert!(
            !after_reset.killed_by_switch,
            "G130 VIOLATION: shell still killed after kill switch reset: {:?}",
            after_reset
        );
        assert_eq!(after_reset.exit_code, Some(0));
        assert_eq!(after_reset.stdout.trim(), "hi");

        // G131: Verify agent shell inherits ONLY the strict allowlist (plus shell defaults),
        // never host/IDE/agent tokens such as ANTIGRAVITY_CSRF_TOKEN!
        #[cfg(not(windows))]
        let (env_cmd, env_target) = ("env", "wsl");
        #[cfg(windows)]
        let (env_cmd, env_target) = (
            "Get-ChildItem Env: | ForEach-Object { \"$($_.Name)=$($_.Value)\" }",
            "powershell",
        );
        policy.grant_shell_once(&ses.id, env_cmd);
        let env_out = os_agent
            .shell_run(&ses, env_cmd, env_target, None, 10)
            .await
            .unwrap();
        assert_eq!(env_out.exit_code, Some(0));
        let allowed_vars: std::collections::HashSet<&str> = [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TERM",
            "TMPDIR",
            "TEMP",
            "TMP",
            "XDG_RUNTIME_DIR",
            "SYSTEMROOT",
            "COMSPEC",
            "WINDIR",
            "PATHEXT",
            "USERPROFILE",
            "HOMEDRIVE",
            "HOMEPATH",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            // Set by bash / PowerShell itself
            "PWD",
            "SHLVL",
            "_",
            "OLDPWD",
            "PSMODULEPATH",
            "PSEXECUTIONPOLICYPREFERENCE",
        ]
        .into_iter()
        .collect();
        for line in env_out.stdout.lines() {
            if let Some((name, _)) = line.split_once('=') {
                let norm_name = name.trim().to_ascii_uppercase();
                assert!(
                    allowed_vars.contains(norm_name.as_str()),
                    "G131 VIOLATION: unexpected env var leaked to agent shell: {}",
                    name
                );
                assert_ne!(norm_name, "ANTIGRAVITY_CSRF_TOKEN");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn g134_subreaper_kills_setsid_nested_setsid_and_double_fork_on_kill_timeout_normal_and_session_stop() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks.clone());
        let os_agent = OsAgent::new(policy.clone());
        let ses = store
            .create_session(CreateSessionInput {
                name: "g134-subreaper".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_shell: Some(true),
                ..Default::default()
            })
            .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "uab-g134-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let pid_is_alive = |pid: u32| -> bool {
            let proc_dir = PathBuf::from(format!("/proc/{}", pid));
            if !proc_dir.exists() {
                return false;
            }
            if let Ok(stat) = std::fs::read_to_string(proc_dir.join("stat"))
                && let Some(rp) = stat.rfind(')')
                && let Some(state) = stat.get(rp + 2..).and_then(|r| r.chars().next())
                && (state == 'Z' || state == 'X')
            {
                return false;
            }
            unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
        };

        // Helper: build the 3 escape patterns (setsid, nested setsid, Python double-fork), each writing
        // its escaped leaf PID to `pidfile` and holding an infinite sleep.
        let build_cmd = |pattern: &str, pidfile: &Path, keep_fg_alive: bool| -> String {
            let pf = pidfile.display().to_string();
            let fg_tail = if keep_fg_alive {
                "sleep 7199"
            } else {
                // Wait briefly until the detached leaf has written its PID, then exit normally!
                "for i in $(seq 1 40); do [ -s \"$PF\" ] && break; sleep 0.02; done; echo normal_done"
            };
            match pattern {
                "setsid" => format!(
                    "PF='{pf}'; (setsid sh -c 'echo $$ > \"'$PF'\"; exec sleep 7200' >/dev/null 2>&1 &) ; {tail}",
                    pf = pf,
                    tail = fg_tail
                ),
                "nested_setsid" => format!(
                    "PF='{pf}'; (setsid bash -c 'setsid sh -c \"echo \\$\\$ > {pf}; exec sleep 7200\" >/dev/null 2>&1 & sleep 7198' >/dev/null 2>&1 &) ; {tail}",
                    pf = pf,
                    tail = fg_tail
                ),
                "double_fork" => format!(
                    "PF='{pf}'; python3 -c 'import os, time; p = os.fork();\nif p > 0: os._exit(0)\nos.setsid()\np2 = os.fork()\nif p2 > 0: os._exit(0)\nopen(\"{pf}\", \"w\").write(str(os.getpid()))\ntime.sleep(7200)' >/dev/null 2>&1 ; {tail}",
                    pf = pf,
                    tail = fg_tail
                ),
                _ => unreachable!(),
            }
        };

        let wait_for_pidfile = |pidfile: PathBuf| async move {
            for _ in 0..80 {
                if let Ok(txt) = std::fs::read_to_string(&pidfile)
                    && let Ok(pid) = txt.trim().parse::<u32>()
                    && pid > 1
                {
                    return Some(pid);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            None
        };

        // Matrix: 3 escape patterns × 3 triggers (kill_switch, timeout, normal_exit) = 9 cases!
        for pattern in ["setsid", "nested_setsid", "double_fork"] {
            // (A) Kill Switch trip
            {
                let pf = tmp.join(format!("{}-ks.pid", pattern));
                let cmd = build_cmd(pattern, &pf, true);
                policy.grant_shell_once(&ses.id, &cmd);
                let pf_watch = pf.clone();
                let ks_trip = ks.clone();
                let tripper = tokio::spawn(async move {
                    let spawned = wait_for_pidfile(pf_watch).await;
                    assert!(spawned.is_some(), "G134 setup: {} failed to write pidfile", pattern);
                    ks_trip.trip(format!("G134 kill switch test ({})", pattern));
                    spawned.unwrap()
                });
                let out = os_agent.shell_run(&ses, &cmd, "wsl", None, 30).await.unwrap();
                let leaf_pid = tripper.await.unwrap();
                ks.reset();

                assert!(out.killed_by_switch, "{} ks: expected killed_by_switch", pattern);
                assert!(out.terminated_cleanly, "{} ks: expected terminated_cleanly: {:?}", pattern, out);
                assert!(out.remaining_pids.is_empty(), "{} ks: remaining={:?}", pattern, out.remaining_pids);
                assert!(out.stderr.contains("confirmed empty"), "{} ks stderr={}", pattern, out.stderr);
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(
                    !pid_is_alive(leaf_pid),
                    "G134 VIOLATION: {} leaf PID {} survived Kill Switch!",
                    pattern,
                    leaf_pid
                );
            }

            // (B) Timeout (1s)
            {
                let pf = tmp.join(format!("{}-to.pid", pattern));
                let cmd = build_cmd(pattern, &pf, true);
                policy.grant_shell_once(&ses.id, &cmd);
                let out = os_agent.shell_run(&ses, &cmd, "wsl", None, 1).await.unwrap();
                let leaf_pid: u32 = std::fs::read_to_string(&pf)
                    .expect("timeout pidfile written")
                    .trim()
                    .parse()
                    .unwrap();

                assert!(out.timed_out, "{} timeout: expected timed_out", pattern);
                assert!(out.terminated_cleanly, "{} timeout: expected terminated_cleanly: {:?}", pattern, out);
                assert!(out.remaining_pids.is_empty());
                assert!(out.stderr.contains("confirmed empty"), "{} timeout stderr={}", pattern, out.stderr);
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(
                    !pid_is_alive(leaf_pid),
                    "G134 VIOLATION: {} leaf PID {} survived timeout!",
                    pattern,
                    leaf_pid
                );
            }

            // (C) Normal exit (detached background job MUST NOT outlive the shell!)
            {
                let pf = tmp.join(format!("{}-norm.pid", pattern));
                let cmd = build_cmd(pattern, &pf, false);
                policy.grant_shell_once(&ses.id, &cmd);
                let out = os_agent.shell_run(&ses, &cmd, "wsl", None, 10).await.unwrap();
                let leaf_pid: u32 = std::fs::read_to_string(&pf)
                    .expect("normal-exit pidfile written")
                    .trim()
                    .parse()
                    .unwrap();

                assert!(!out.timed_out && !out.killed_by_switch);
                assert_eq!(out.exit_code, Some(0), "{} normal exit: {:?}", pattern, out);
                assert!(out.stdout.contains("normal_done"));
                assert!(out.terminated_cleanly, "{} normal exit: expected terminated_cleanly: {:?}", pattern, out);
                assert!(out.remaining_pids.is_empty());
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert!(
                    !pid_is_alive(leaf_pid),
                    "G134 VIOLATION: {} leaf PID {} outlived normal shell exit!",
                    pattern,
                    leaf_pid
                );
            }
        }

        // (D) Session stop kills detached setsid child immediately (`cancel_session_shells`)!
        {
            let pf = tmp.join("setsid-session-stop.pid");
            let cmd = build_cmd("setsid", &pf, true);
            policy.grant_shell_once(&ses.id, &cmd);
            let pf_watch = pf.clone();
            let os_cancel = os_agent.clone();
            let sid = ses.id.clone();
            let stopper = tokio::spawn(async move {
                let spawned = wait_for_pidfile(pf_watch).await.expect("session-stop pidfile");
                os_cancel.cancel_session_shells(&sid);
                spawned
            });
            let out = os_agent.shell_run(&ses, &cmd, "wsl", None, 30).await.unwrap();
            let leaf_pid = stopper.await.unwrap();
            assert!(out.killed_by_session_stop, "expected killed_by_session_stop: {:?}", out);
            assert!(out.terminated_cleanly && out.remaining_pids.is_empty());
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !pid_is_alive(leaf_pid),
                "G134 VIOLATION: setsid leaf PID {} survived session stop!",
                leaf_pid
            );
        }

        // (E) Core graceful-shutdown `cancel_all_shells` kills detached setsid child immediately!
        {
            let pf = tmp.join("setsid-core-shutdown.pid");
            let cmd = format!(
                "(setsid bash -c 'echo $$ > \"{}\"; exec sleep 7200' >/dev/null 2>&1 &) ; sleep 7199",
                pf.display()
            );
            policy.grant_shell_once(&ses.id, &cmd);
            let pf_watch = pf.clone();
            let os_cancel = os_agent.clone();
            let stopper = tokio::spawn(async move {
                let spawned = wait_for_pidfile(pf_watch).await.expect("shutdown pidfile");
                os_cancel.cancel_all_shells();
                spawned
            });
            let out = os_agent.shell_run(&ses, &cmd, "wsl", None, 30).await.unwrap();
            let leaf_pid = stopper.await.unwrap();
            assert!(out.killed_by_session_stop && out.terminated_cleanly && out.remaining_pids.is_empty());
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !pid_is_alive(leaf_pid),
                "G134 VIOLATION: setsid leaf PID {} survived Core shutdown cancel_all_shells!",
                leaf_pid
            );
        }

        // (F) Core SIGKILL simulation: dropping supervisor stdin death-pipe (with zero SIGTERM)
        // tears down detached setsid child cleanly!
        {
            let pf = tmp.join("setsid-deathpipe.pid");
            let sf = tmp.join("setsid-deathpipe-status.json");
            let cmd = format!(
                "(setsid bash -c 'echo $$ > \"{}\"; exec sleep 7200' >/dev/null 2>&1 &) ; sleep 7199",
                pf.display()
            );
            let (sup_bin, sup_args) = resolve_shell_supervisor_command().expect("supervisor binary");
            let mut sup = tokio::process::Command::new(&sup_bin)
                .args(&sup_args)
                .arg("--status-file")
                .arg(&sf)
                .arg("--")
                .arg("bash")
                .args(["--noprofile", "--norc", "-c", &cmd])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn supervisor");
            let death_pipe = sup.stdin.take();
            let leaf_pid = wait_for_pidfile(pf).await.expect("deathpipe pidfile");
            assert!(pid_is_alive(leaf_pid), "leaf should be alive before death-pipe drop");
            // Simulate sudden Core SIGKILL: drop stdin pipe without sending SIGTERM!
            drop(death_pipe);
            let st = tokio::time::timeout(Duration::from_secs(3), sup.wait())
                .await
                .expect("supervisor should exit promptly on stdin EOF")
                .expect("wait supervisor");
            assert!(st.success(), "supervisor should exit 0 after clean teardown");
            let rep = read_supervisor_report(&sf).expect("status report written");
            assert!(rep.terminated_cleanly && rep.remaining_pids.is_empty(), "report={:?}", rep);
            assert!(
                !pid_is_alive(leaf_pid),
                "G134 VIOLATION: setsid leaf PID {} survived Core SIGKILL (death-pipe EOF)!",
                leaf_pid
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn g134_windows_job_object_kills_detached_children_on_kill_switch_and_normal_exit() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks.clone());
        let os = OsAgent::new(policy.clone());

        let ses = store
            .create_session(CreateSessionInput {
                name: "win-job-test".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_os_shell: Some(true),
                ..Default::default()
            })
            .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "uab-win-job-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        // 1. Detached child spawned via Start-Process dies immediately on Kill Switch trip
        let pf = tmp.join("detached.pid");
        let ps_cmd = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 120' -WindowStyle Hidden -PassThru; Set-Content -Path '{}' -Value $p.Id; Start-Sleep -Seconds 120",
            pf.display()
        );
        policy.grant_shell_once(&ses.id, &ps_cmd);
        let os_c = os.clone();
        let ses_c = ses.clone();
        let handle = tokio::spawn(async move {
            os_c.shell_run(&ses_c, &ps_cmd, "powershell", None, 30).await
        });

        let mut leaf_pid: Option<u32> = None;
        for _ in 0..160 {
            if let Ok(raw) = std::fs::read_to_string(&pf)
                && let Ok(pid) = raw.trim().parse::<u32>()
            {
                leaf_pid = Some(pid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let leaf_pid = leaf_pid.expect("detached Windows child PID written");
        ks.trip("win-g134-test");
        let out = handle.await.unwrap().expect("shell_run returned");
        assert!(out.killed_by_switch);
        assert!(out.terminated_cleanly, "stderr={}", out.stderr);
        assert!(out.remaining_pids.is_empty());

        // Verify the detached PID is genuinely gone from Windows
        let probe = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                &format!("if (Get-Process -Id {} -ErrorAction SilentlyContinue) {{ exit 1 }} else {{ exit 0 }}", leaf_pid),
            ])
            .status()
            .await
            .unwrap();
        assert!(
            probe.success(),
            "G134 Windows VIOLATION: detached PID {} survived Job Object Kill Switch!",
            leaf_pid
        );

        // 2. Normal exit also cleans up detached background Start-Process children!
        ks.reset();
        let pf2 = tmp.join("detached-normal.pid");
        let ps_normal = format!(
            "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 120' -WindowStyle Hidden -PassThru; Set-Content -Path '{}' -Value $p.Id; Write-Output 'done'",
            pf2.display()
        );
        policy.grant_shell_once(&ses.id, &ps_normal);
        let out2 = os.shell_run(&ses, &ps_normal, "powershell", None, 20).await.unwrap();
        assert_eq!(out2.exit_code, Some(0));
        assert!(out2.terminated_cleanly, "stderr={}", out2.stderr);
        let leaf_pid2: u32 = std::fs::read_to_string(&pf2).unwrap().trim().parse().unwrap();
        let probe2 = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-Command",
                &format!("if (Get-Process -Id {} -ErrorAction SilentlyContinue) {{ exit 1 }} else {{ exit 0 }}", leaf_pid2),
            ])
            .status()
            .await
            .unwrap();
        assert!(
            probe2.success(),
            "G134 Windows VIOLATION: detached PID {} outlived normal shell exit!",
            leaf_pid2
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
