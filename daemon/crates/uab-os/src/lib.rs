use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;
use uab_core::{AgentSession, PolicyEngine};
use walkdir::WalkDir;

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

#[derive(Clone)]
pub struct OsAgent {
    policy: PolicyEngine,
}

impl OsAgent {
    pub fn new(policy: PolicyEngine) -> Self {
        Self { policy }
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
                dry_run: true,
            });
        }

        let mut cmd = if resolved_target == "powershell" {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ]);
            c
        } else {
            // G131: Avoid login/rc scripts so user profile secrets cannot leak into agent shells.
            let mut c = Command::new("bash");
            c.args(["--noprofile", "--norc", "-c", command]);
            c
        };

        // G131: Close stdin, isolate with `env_clear()`, and pass ONLY a short allowlist of safe
        // baseline runtime variables — never inheriting host/IDE/API tokens such as
        // `ANTIGRAVITY_CSRF_TOKEN`, `UAB_ADMIN_TOKEN`, or cloud keys.
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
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

        // K1: Isolate child in its own process group so Kill Switch kills the ENTIRE process tree
        // (including backgrounded subshells like `sh -c "sleep 30 & sleep 30"`), never just the direct child!
        #[cfg(unix)]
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

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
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

        // §5.8 Kill Switch (< 1s): race child completion against live KillSwitch watch & timeout!
        let sleep = tokio::time::sleep(dur);
        tokio::pin!(sleep);

        tokio::select! {
            status_res = child.wait() => {
                let status = status_res.map_err(|e| anyhow!("shell execution failed: {}", e))?;
                // Bounded post-exit pipe drain (1.5s grace): prevents background subshells holding
                // stdout/stderr open from hanging os_shell_run while preserving captured bytes.
                let drain_res = tokio::time::timeout(
                    Duration::from_millis(1500),
                    async {
                        let _ = stdout_task.await;
                        let _ = stderr_task.await;
                    },
                )
                .await;
                if drain_res.is_err() {
                    terminate_process_tree(child_pid).await;
                }
                let out_bytes = stdout_buf.lock().unwrap().clone();
                let err_bytes = stderr_buf.lock().unwrap().clone();
                Ok(ShellOutput {
                    target: resolved_target.to_string(),
                    exit_code: status.code(),
                    stdout: truncate_string(&String::from_utf8_lossy(&out_bytes), 32_000),
                    stderr: truncate_string(&String::from_utf8_lossy(&err_bytes), 16_000),
                    timed_out: false,
                    killed_by_switch: false,
                    dry_run: false,
                })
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
            } => {
                terminate_process_tree(child_pid).await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                stdout_task.abort();
                stderr_task.abort();
                Ok(ShellOutput {
                    target: resolved_target.to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: "KILL_SWITCH_ACTIVE: running shell process tree terminated immediately by operator kill switch".to_string(),
                    timed_out: false,
                    killed_by_switch: true,
                    dry_run: false,
                })
            }
            _ = &mut sleep => {
                terminate_process_tree(child_pid).await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                stdout_task.abort();
                stderr_task.abort();
                Ok(ShellOutput {
                    target: resolved_target.to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: format!("Timed out after {}s", dur.as_secs()),
                    timed_out: true,
                    killed_by_switch: false,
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

        // G131: Verify agent shell inherits ONLY the strict allowlist (plus bash's own PWD/SHLVL/_),
        // never host/IDE/agent tokens such as ANTIGRAVITY_CSRF_TOKEN!
        let env_cmd = "env";
        policy.grant_shell_once(&ses.id, env_cmd);
        let env_out = os_agent
            .shell_run(&ses, env_cmd, "wsl", None, 10)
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
            // Set by bash itself
            "PWD",
            "SHLVL",
            "_",
            "OLDPWD",
        ]
        .into_iter()
        .collect();
        for line in env_out.stdout.lines() {
            if let Some((name, _)) = line.split_once('=') {
                assert!(
                    allowed_vars.contains(name),
                    "G131 VIOLATION: unexpected env var leaked to agent shell: {}",
                    name
                );
                assert_ne!(name, "ANTIGRAVITY_CSRF_TOKEN");
            }
        }
    }
}
