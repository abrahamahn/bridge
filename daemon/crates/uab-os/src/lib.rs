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
        let resolved = self
            .policy
            .authorize_fs(session, "os_fs_read", path, false)
            .map_err(|e| anyhow!(e.to_string()))?;
        let bytes = std::fs::read(&resolved)
            .with_context(|| format!("failed to read {}", resolved.display()))?;
        let cap = max_bytes.clamp(1024, 512 * 1024);
        let slice = if bytes.len() > cap { &bytes[..cap] } else { &bytes };
        Ok(String::from_utf8_lossy(slice).into_owned())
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
        self.policy
            .authorize_shell(session, command)
            .map_err(|e| anyhow!(e.to_string()))?;

        let resolved_target = match target.to_lowercase().as_str() {
            "powershell" | "ps" | "windows" => "powershell",
            _ => "wsl",
        };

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
            let mut c = Command::new("bash");
            c.args(["-lc", command]);
            c
        };

        // Close stdin so Windows .exe interop never blocks in WSL2
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(dir) = cwd.filter(|d| !d.trim().is_empty()) {
            let checked = self
                .policy
                .authorize_fs(session, "os_shell_run", Path::new(dir), false)
                .map_err(|e| anyhow!(e.to_string()))?;
            cmd.current_dir(checked);
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {} shell", resolved_target))?;

        let dur = Duration::from_secs(timeout_secs.clamp(1, 120));
        match tokio::time::timeout(dur, child.wait_with_output()).await {
            Ok(Ok(out)) => Ok(ShellOutput {
                target: resolved_target.to_string(),
                exit_code: out.status.code(),
                stdout: truncate_string(&String::from_utf8_lossy(&out.stdout), 32_000),
                stderr: truncate_string(&String::from_utf8_lossy(&out.stderr), 16_000),
                timed_out: false,
            }),
            Ok(Err(e)) => Err(anyhow!("shell execution failed: {}", e)),
            Err(_) => Ok(ShellOutput {
                target: resolved_target.to_string(),
                exit_code: None,
                stdout: String::new(),
                stderr: format!("Timed out after {}s", dur.as_secs()),
                timed_out: true,
            }),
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
        self.policy
            .authorize_windows(session, "os_win_focus", true)
            .map_err(|e| anyhow!(e.to_string()))?;

        let escaped = title_contains.replace('\'', "''");
        let ps = format!(
            "$sig = '[DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr hWnd); [DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);'; \
             Add-Type -MemberDefinition $sig -Name Win32Focus -Namespace UAB -PassThru | Out-Null; \
             $p = Get-Process | Where-Object {{ $_.MainWindowTitle -like '*{escaped}*' }} | Select-Object -First 1; \
             if ($null -eq $p) {{ Write-Output 'NOT_FOUND'; exit 1 }}; \
             [UAB.Win32Focus]::ShowWindow($p.MainWindowHandle, 9) | Out-Null; \
             [UAB.Win32Focus]::SetForegroundWindow($p.MainWindowHandle) | Out-Null; \
             Write-Output $p.MainWindowTitle"
        );

        let out = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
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

        // Safe WSL bash command succeeds
        let out = os_agent
            .shell_run(&session, "echo uab_ok", "wsl", None, 5)
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("uab_ok"));

        // Destructive command blocked by safety guard
        assert!(os_agent
            .shell_run(&session, "rm -rf /", "wsl", None, 5)
            .await
            .is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
