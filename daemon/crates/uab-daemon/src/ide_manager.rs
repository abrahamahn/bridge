//! Embedded Local IDE Manager (ADR-0003: `code-server >= 4.151.0` on `ide.localhost:<port>`).
//! Enforces:
//! - R-IDE-1/2: Both public gateway port and internal backend port registered in `IdeOriginGuard`
//! - R-IDE-3: Dedicated `ide.localhost` host enforced by built-in loopback HTTP+WS security gateway
//!   (rejects foreign `Host`, cross-origin `Origin`, cross-site `Sec-Fetch-Dest: iframe`, and cross-origin
//!   WebSockets with `403`, injects `X-Frame-Options: SAMEORIGIN` + `CSP: frame-ancestors 'self'`,
//!   hardens `Set-Cookie` with `HttpOnly; SameSite=Lax`, and launches `code-server` with
//!   `--disable-proxy --disable-file-cache --disable-telemetry --disable-update-check`)
//! - R-IDE-4: 256-bit CSPRNG password born atomically in `0600` config file only, never in `argv` or status
//! - R-IDE-5: Admin-only lifecycle via Core REST endpoints (zero IDE MCP tools)
//! - R-IDE-6: Clean process-group teardown + config wipe on stop, Kill Switch, Core exit, or Drop.

use anyhow::{Context, Result, anyhow, bail};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use uab_core::IdeOriginGuard;

/// Minimum required `code-server` version per ADR-0003 (security & proxy/cache hardening).
pub const MIN_CODE_SERVER_VERSION: (u32, u32, u32) = (4, 151, 0);

const OPEN_VSX_GALLERY_JSON: &str =
    r#"{"serviceUrl":"https://open-vsx.org/vscode/gallery","itemUrl":"https://open-vsx.org/vscode/item"}"#;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdeStatus {
    pub running: bool,
    pub binary_found: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub version_ok: bool,
    pub port: Option<u16>,
    /// Always uses dedicated `ide.localhost` host (never `127.0.0.1`) for cookie isolation (R-IDE-3).
    pub url: Option<String>,
    pub workspace: Option<String>,
    pub has_password: bool,
    pub extension_gallery: &'static str,
    pub note: Option<String>,
}

struct RunningIde {
    child: Child,
    pid: Option<u32>,
    public_port: u16,
    #[allow(dead_code)]
    backend_port: u16,
    proxy_task: Option<JoinHandle<()>>,
    workspace: String,
    password: String,
    config_path: PathBuf,
    binary_path: String,
    version: Option<String>,
}

impl RunningIde {
    fn terminate_and_wipe(&mut self) {
        if let Some(handle) = self.proxy_task.take() {
            handle.abort();
        }
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            // Kill the entire process group started with `process_group(0)` — terminates
            // both `code-server` AND any integrated terminal child processes (R-IDE-6)!
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &format!("-{}", pid)])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.start_kill();
        if self.config_path.exists() {
            // Overwrite config bytes before unlinking so the ephemeral password is wiped cleanly
            let _ = std::fs::write(&self.config_path, b"");
            let _ = std::fs::remove_file(&self.config_path);
        }
        self.password.clear();
    }
}

impl Drop for RunningIde {
    fn drop(&mut self) {
        self.terminate_and_wipe();
    }
}

#[derive(Clone)]
pub struct IdeManager {
    data_dir: PathBuf,
    guard: IdeOriginGuard,
    binary_override: Option<PathBuf>,
    inner: Arc<Mutex<Option<RunningIde>>>,
}

impl IdeManager {
    pub fn new(data_dir: PathBuf, guard: IdeOriginGuard) -> Self {
        Self {
            data_dir,
            guard,
            binary_override: None,
            inner: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(test)]
    pub fn new_with_binary_override(
        data_dir: PathBuf,
        guard: IdeOriginGuard,
        binary_override: Option<PathBuf>,
    ) -> Self {
        Self {
            data_dir,
            guard,
            binary_override,
            inner: Arc::new(Mutex::new(None)),
        }
    }

    pub fn ide_runtime_dir(&self) -> PathBuf {
        self.data_dir.join("ide")
    }

    /// Returns internal backend port (for testing that BOTH public and backend ports are blocked).
    #[cfg(test)]
    pub fn active_backend_port(&self) -> Option<u16> {
        self.inner.lock().unwrap().as_ref().map(|r| r.backend_port)
    }

    /// Discovers `code-server` binary (or explicit/env override) and parses its version.
    pub fn discover_binary(&self) -> (Option<PathBuf>, Option<String>, bool) {
        let bin = self
            .binary_override
            .clone()
            .filter(|p| p.exists() && p.is_file())
            .or_else(find_code_server_binary);
        let Some(path) = bin else {
            return (None, None, false);
        };
        #[cfg(test)]
        let allow_test = std::env::var("BRIDGE_IDE_ALLOW_TEST_BIN")
            .map(|v| v == "1")
            .unwrap_or(false);
        #[cfg(not(test))]
        let allow_test = false;
        let version = probe_code_server_version(&path);
        let ok = allow_test
            || version
                .as_deref()
                .and_then(parse_semver_triple)
                .map(|v| v >= MIN_CODE_SERVER_VERSION)
                .unwrap_or(false);
        (Some(path), version, ok)
    }

    /// Returns current status without EVER exposing the session password (R-IDE-4).
    pub fn status(&self) -> IdeStatus {
        let mut lock = self.inner.lock().unwrap();
        // Reap exited child so status stays honest if `code-server` exited externally
        if let Some(ref mut running) = *lock
            && let Ok(Some(_)) = running.child.try_wait()
        {
            running.terminate_and_wipe();
            self.guard.clear_port();
            *lock = None;
        }
        if let Some(ref running) = *lock {
            let url = build_ide_url(running.public_port, &running.workspace);
            return IdeStatus {
                running: true,
                binary_found: true,
                binary_path: Some(running.binary_path.clone()),
                version: running.version.clone(),
                version_ok: true,
                port: Some(running.public_port),
                url: Some(url),
                workspace: Some(running.workspace.clone()),
                has_password: !running.password.is_empty(),
                extension_gallery: "Open VSX",
                note: None,
            };
        }
        drop(lock);

        let (bin_opt, version, version_ok) = self.discover_binary();
        let note = match (&bin_opt, version_ok) {
            (None, _) => Some(
                "code-server >= 4.151.0 not installed in WSL (MIT). Install code-server to launch the embedded IDE."
                    .to_string(),
            ),
            (Some(_), false) => Some(format!(
                "Found code-server {} — version >= {}.{}.{} is required by ADR-0003.",
                version.as_deref().unwrap_or("unknown"),
                MIN_CODE_SERVER_VERSION.0,
                MIN_CODE_SERVER_VERSION.1,
                MIN_CODE_SERVER_VERSION.2
            )),
            (Some(_), true) => None,
        };
        IdeStatus {
            running: false,
            binary_found: bin_opt.is_some(),
            binary_path: bin_opt.map(|p| p.display().to_string()),
            version,
            version_ok,
            port: None,
            url: None,
            workspace: None,
            has_password: false,
            extension_gallery: "Open VSX",
            note,
        }
    }

    /// Returns the active session password ONLY for the explicit user-gesture admin reveal endpoint (R-IDE-4).
    pub fn reveal_password(&self) -> Result<String> {
        let lock = self.inner.lock().unwrap();
        let Some(ref running) = *lock else {
            bail!("IDE_NOT_RUNNING: Start the embedded IDE first.");
        };
        Ok(running.password.clone())
    }

    /// Starts `code-server` behind the Core loopback security gateway on `ide.localhost:<public_port>`
    /// with a fresh 256-bit password stored ONLY in an atomically-created `0600` config file.
    pub async fn start(&self, workspace_raw: &str) -> Result<IdeStatus> {
        let trimmed = workspace_raw.trim();
        if trimmed.is_empty() {
            bail!("INVALID_WORKSPACE: Provide an existing workspace directory path.");
        }
        let ws_path = Path::new(trimmed);
        if !ws_path.exists() || !ws_path.is_dir() {
            bail!(
                "INVALID_WORKSPACE: Directory \"{}\" does not exist or is not a folder.",
                trimmed
            );
        }
        let canon_ws = std::fs::canonicalize(ws_path)
            .with_context(|| format!("failed to canonicalize workspace {}", trimmed))?;
        let workspace_str = canon_ws.display().to_string();

        // Stop any existing instance cleanly before starting a fresh one
        let _ = self.stop().await;

        let (bin_opt, version, version_ok) = self.discover_binary();
        let Some(bin_path) = bin_opt else {
            bail!(
                "IDE_BINARY_NOT_FOUND: code-server >= 4.151.0 is not installed in WSL. Install MIT code-server to use the embedded IDE."
            );
        };
        if !version_ok {
            bail!(
                "IDE_VERSION_UNSUPPORTED: code-server {} is older than required {}.{}.{} (ADR-0003).",
                version.as_deref().unwrap_or("unknown"),
                MIN_CODE_SERVER_VERSION.0,
                MIN_CODE_SERVER_VERSION.1,
                MIN_CODE_SERVER_VERSION.2
            );
        }

        // Bind public gateway listener first (no port-reuse race) and allocate internal backend port
        let proxy_listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind loopback security gateway for IDE")?;
        let public_port = proxy_listener.local_addr()?.port();
        let backend_port = allocate_free_loopback_port()?;
        let password = generate_ide_password()?;

        let runtime_dir = self.ide_runtime_dir();
        let user_data_dir = runtime_dir.join("user-data");
        let extensions_dir = runtime_dir.join("extensions");
        std::fs::create_dir_all(&user_data_dir)?;
        std::fs::create_dir_all(&extensions_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700));
        }

        let config_path = runtime_dir.join("code-server.yaml");
        let config_body = format!(
            "bind-addr: 127.0.0.1:{}\nauth: password\npassword: {}\ncert: false\n",
            backend_port, password
        );
        // R-IDE-4: Create `code-server.yaml` atomically with `0600` mode (zero readable window!)
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&config_path)
                .context("failed to open 0600 code-server.yaml")?;
            file.write_all(config_body.as_bytes())?;
            std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
                .context("failed to chmod 0600 code-server.yaml")?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&config_path, config_body)?;
        }

        // Register BOTH public gateway port & internal backend port + launch secret BEFORE spawning!
        self.guard.register_ports(&[public_port, backend_port]);
        self.guard.set_active_secret(Some(password.clone()));

        let mut cmd = Command::new(&bin_path);
        cmd.args([
            "--config",
            &config_path.display().to_string(),
            "--bind-addr",
            &format!("127.0.0.1:{}", backend_port),
            "--auth",
            "password",
            "--disable-proxy",
            "--disable-file-cache",
            "--disable-telemetry",
            "--disable-update-check",
            "--user-data-dir",
            &user_data_dir.display().to_string(),
            "--extensions-dir",
            &extensions_dir.display().to_string(),
            &workspace_str,
        ])
        .env("EXTENSIONS_GALLERY", OPEN_VSX_GALLERY_JSON)
        // Never leak Bridge admin/API secrets into the IDE terminal environment!
        .env_remove("BRIDGE_ADMIN_TOKEN")
        .env_remove("UAB_ADMIN_TOKEN")
        .env_remove("DARII_ADMIN_TOKEN")
        .env_remove("AGASIDE_BRIDGE_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::write(&config_path, b"");
                let _ = std::fs::remove_file(&config_path);
                self.guard.clear_port();
                return Err(anyhow!("Failed to spawn code-server: {}", e));
            }
        };
        let pid = child.id();

        // Wait up to 10 seconds for internal code-server listener readiness
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(exit)) = child.try_wait() {
                let _ = std::fs::write(&config_path, b"");
                let _ = std::fs::remove_file(&config_path);
                self.guard.clear_port();
                bail!("code-server exited before becoming ready (status: {})", exit);
            }
            if TcpStream::connect(("127.0.0.1", backend_port))
                .await
                .is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        if !ready {
            let mut tmp = RunningIde {
                child,
                pid,
                public_port,
                backend_port,
                proxy_task: None,
                workspace: workspace_str,
                password,
                config_path,
                binary_path: bin_path.display().to_string(),
                version,
            };
            tmp.terminate_and_wipe();
            self.guard.clear_port();
            bail!(
                "Timed out waiting for code-server on 127.0.0.1:{}",
                backend_port
            );
        }

        // Launch the dedicated loopback HTTP/1.1 + WebSocket security gateway on `ide.localhost:<public_port>`
        let proxy_task = spawn_ide_security_gateway(proxy_listener, public_port, backend_port);

        let running = RunningIde {
            child,
            pid,
            public_port,
            backend_port,
            proxy_task: Some(proxy_task),
            workspace: workspace_str,
            password,
            config_path,
            binary_path: bin_path.display().to_string(),
            version,
        };
        *self.inner.lock().unwrap() = Some(running);
        Ok(self.status())
    }

    /// Stops the security gateway, kills `code-server` and its entire terminal process group,
    /// wipes the `0600` config file, and clears `IdeOriginGuard` (R-IDE-6).
    pub async fn stop(&self) -> Result<IdeStatus> {
        let taken = self.inner.lock().unwrap().take();
        if let Some(mut running) = taken {
            running.terminate_and_wipe();
            let _ = tokio::time::timeout(Duration::from_secs(2), running.child.wait()).await;
        }
        self.guard.clear_port();
        Ok(self.status())
    }
}

/// R-IDE-3 Loopback HTTP/1.1 + WebSocket Security Gateway:
/// - Rejects any `Host` other than `ide.localhost:<public_port>` (`403`, blocks DNS rebinding & `127.0.0.1` cookie sharing)
/// - Rejects cross-site framing (`Sec-Fetch-Dest: iframe/frame/embed/object` with non-`same-origin` `Sec-Fetch-Site`)
/// - Rejects cross-origin WebSocket upgrades and cross-origin `Origin` headers (`403`)
/// - Injects `X-Frame-Options: SAMEORIGIN`, `Content-Security-Policy: frame-ancestors 'self'`,
///   `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, strips any CORS allow-origin,
///   and hardens `Set-Cookie` headers with `HttpOnly; SameSite=Lax` (host-only to `ide.localhost`).
fn spawn_ide_security_gateway(
    listener: TokioTcpListener,
    public_port: u16,
    #[allow(dead_code)]
    backend_port: u16,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = handle_gateway_connection(client, public_port, backend_port).await;
            });
        }
    })
}

async fn write_gateway_error(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Content-Security-Policy: frame-ancestors 'self'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn handle_gateway_connection(
    mut client: TcpStream,
    public_port: u16,
    #[allow(dead_code)]
    backend_port: u16,
) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= 65_536 {
            write_gateway_error(&mut client, "431 Request Header Fields Too Large", "Header too large").await;
            return Ok(());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end]).unwrap_or("");
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        write_gateway_error(&mut client, "400 Bad Request", "Empty request").await;
        return Ok(());
    };

    let expected_host = format!("ide.localhost:{}", public_port);
    let expected_origin = format!("http://ide.localhost:{}", public_port);

    let mut host_val: Option<String> = None;
    let mut origin_val: Option<String> = None;
    let mut upgrade_val: Option<String> = None;
    let mut sec_fetch_dest: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut forwarded_headers: Vec<(String, String)> = Vec::new();

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("host") {
                host_val = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("origin") {
                origin_val = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("upgrade") {
                upgrade_val = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("sec-fetch-dest") {
                sec_fetch_dest = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                sec_fetch_site = Some(val.to_string());
            }
            forwarded_headers.push((key.to_string(), val.to_string()));
        }
    }

    // 1. Strict Host check: ONLY `ide.localhost:<public_port>` is accepted (R-IDE-3 cookie & DNS-rebinding defense)
    if !host_val
        .as_deref()
        .is_some_and(|h| h.eq_ignore_ascii_case(&expected_host))
    {
        write_gateway_error(
            &mut client,
            "403 Forbidden",
            "IDE_HOST_FORBIDDEN: Embedded IDE must be accessed only via ide.localhost.",
        )
        .await;
        return Ok(());
    }

    // 2. Block cross-site / cross-origin iframe embedding at HTTP layer
    if let Some(dest) = sec_fetch_dest.as_deref()
        && matches!(
            dest.to_ascii_lowercase().as_str(),
            "iframe" | "frame" | "embed" | "object" | "fencedframe"
        )
        && !sec_fetch_site
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("same-origin"))
    {
        write_gateway_error(
            &mut client,
            "403 Forbidden",
            "IDE_FRAME_FORBIDDEN: External pages cannot embed the IDE in a frame.",
        )
        .await;
        return Ok(());
    }

    let is_ws_upgrade = upgrade_val
        .as_deref()
        .is_some_and(|u| u.to_ascii_lowercase().contains("websocket"));

    // 3. Strict Origin enforcement:
    //    - WebSocket upgrades MUST supply exact `Origin: http://ide.localhost:<public_port>`
    //    - Any non-WS request carrying an `Origin` header MUST ALSO match `http://ide.localhost:<public_port>`
    if is_ws_upgrade {
        if !origin_val
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(&expected_origin))
        {
            write_gateway_error(
                &mut client,
                "403 Forbidden",
                "IDE_WS_ORIGIN_FORBIDDEN: Cross-origin WebSocket connection to IDE rejected.",
            )
            .await;
            return Ok(());
        }
    } else if let Some(orig) = origin_val.as_deref()
        && !orig.eq_ignore_ascii_case(&expected_origin)
    {
        write_gateway_error(
            &mut client,
            "403 Forbidden",
            "IDE_ORIGIN_MISMATCH: Cross-origin request to IDE rejected.",
        )
        .await;
        return Ok(());
    }

    // Connect to internal `code-server` backend on 127.0.0.1:<backend_port>
    let mut backend = match TcpStream::connect(("127.0.0.1", backend_port)).await {
        Ok(s) => s,
        Err(_) => {
            write_gateway_error(&mut client, "502 Bad Gateway", "IDE backend unavailable").await;
            return Ok(());
        }
    };

    // Rebuild request head (rewrite Connection: close on non-WS HTTP so every response head is hardened)
    let mut req_out = String::with_capacity(head_end + 64);
    req_out.push_str(req_line);
    req_out.push_str("\r\n");
    for (k, v) in &forwarded_headers {
        if !is_ws_upgrade && k.eq_ignore_ascii_case("connection") {
            continue;
        }
        req_out.push_str(k);
        req_out.push_str(": ");
        req_out.push_str(v);
        req_out.push_str("\r\n");
    }
    if !is_ws_upgrade {
        req_out.push_str("Connection: close\r\n");
    }
    req_out.push_str("\r\n");

    backend.write_all(req_out.as_bytes()).await?;
    if head_end < buf.len() {
        backend.write_all(&buf[head_end..]).await?;
    }

    if is_ws_upgrade {
        let (mut c_read, mut c_write) = client.into_split();
        let (mut b_read, mut b_write) = backend.into_split();
        tokio::select! {
            _ = tokio::io::copy(&mut c_read, &mut b_write) => {}
            _ = tokio::io::copy(&mut b_read, &mut c_write) => {}
        }
        let _ = c_write.shutdown().await;
        let _ = b_write.shutdown().await;
        return Ok(());
    }

    // For HTTP responses: read backend response header, inject anti-frame & hardened cookie headers, then relay body!
    let mut resp_buf = Vec::with_capacity(4096);
    let resp_head_end = loop {
        if let Some(pos) = find_header_end(&resp_buf) {
            break pos;
        }
        if resp_buf.len() >= 65_536 {
            write_gateway_error(&mut client, "502 Bad Gateway", "Backend header too large").await;
            return Ok(());
        }
        let n = backend.read(&mut tmp).await?;
        if n == 0 {
            if !resp_buf.is_empty() {
                let _ = client.write_all(&resp_buf).await;
            }
            return Ok(());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
    };

    let resp_head = std::str::from_utf8(&resp_buf[..resp_head_end]).unwrap_or("");
    let mut resp_lines = resp_head.split("\r\n");
    let status_line = resp_lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let mut out_head = String::with_capacity(resp_head_end + 256);
    out_head.push_str(status_line);
    out_head.push_str("\r\n");
    for line in resp_lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("x-frame-options")
                || key.eq_ignore_ascii_case("access-control-allow-origin")
                || key.eq_ignore_ascii_case("access-control-allow-credentials")
                || key.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if key.eq_ignore_ascii_case("content-security-policy") {
                // Ensure frame-ancestors 'self' is always present
                let lower = val.to_ascii_lowercase();
                if lower.contains("frame-ancestors") {
                    out_head.push_str("Content-Security-Policy: ");
                    out_head.push_str(val);
                    out_head.push_str("\r\n");
                } else {
                    out_head.push_str("Content-Security-Policy: ");
                    out_head.push_str(val);
                    out_head.push_str("; frame-ancestors 'self'\r\n");
                }
                continue;
            }
            if key.eq_ignore_ascii_case("set-cookie") {
                out_head.push_str("Set-Cookie: ");
                out_head.push_str(&harden_ide_cookie(val));
                out_head.push_str("\r\n");
                continue;
            }
            out_head.push_str(key);
            out_head.push_str(": ");
            out_head.push_str(val);
            out_head.push_str("\r\n");
        }
    }
    if !out_head
        .to_ascii_lowercase()
        .contains("content-security-policy:")
    {
        out_head.push_str("Content-Security-Policy: frame-ancestors 'self'\r\n");
    }
    out_head.push_str("X-Frame-Options: SAMEORIGIN\r\n");
    out_head.push_str("X-Content-Type-Options: nosniff\r\n");
    out_head.push_str("Referrer-Policy: no-referrer\r\n");
    out_head.push_str("Connection: close\r\n\r\n");

    client.write_all(out_head.as_bytes()).await?;
    if resp_head_end < resp_buf.len() {
        client.write_all(&resp_buf[resp_head_end..]).await?;
    }
    let _ = tokio::io::copy(&mut backend, &mut client).await;
    let _ = client.shutdown().await;
    Ok(())
}

/// Ensures IDE cookies stay host-only on `ide.localhost` (strips any `Domain=` attribute),
/// adds `HttpOnly` (invisible to JS), and adds `SameSite=Lax` (not sent in cross-site frames/POSTs).
fn harden_ide_cookie(raw: &str) -> String {
    let mut parts: Vec<String> = raw
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.to_ascii_lowercase().starts_with("domain="))
        .collect();
    if !parts.iter().any(|p| p.eq_ignore_ascii_case("httponly")) {
        parts.push("HttpOnly".to_string());
    }
    if !parts
        .iter()
        .any(|p| p.to_ascii_lowercase().starts_with("samesite="))
    {
        parts.push("SameSite=Lax".to_string());
    }
    parts.join("; ")
}

fn build_ide_url(port: u16, workspace: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(workspace.as_bytes()).collect();
    format!("http://ide.localhost:{}/?folder={}", port, encoded)
}

fn allocate_free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .context("failed to bind ephemeral loopback port for IDE")?;
    Ok(listener.local_addr()?.port())
}

fn generate_ide_password() -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| anyhow!("OS CSPRNG failed generating IDE password"))?;
    let mut out = String::with_capacity(64);
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

fn find_code_server_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("BRIDGE_IDE_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.exists() && p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("code-server");
            if cand.exists() && cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidates = [
            PathBuf::from(&home).join(".local/bin/code-server"),
            PathBuf::from("/usr/bin/code-server"),
            PathBuf::from("/usr/local/bin/code-server"),
        ];
        for cand in candidates {
            if cand.exists() && cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn probe_code_server_version(bin: &Path) -> Option<String> {
    let out = std::process::Command::new(bin)
        .args(["--version", "--config", "/dev/null"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        for tok in line.split_whitespace() {
            if parse_semver_triple(tok).is_some() {
                return Some(tok.to_string());
            }
        }
    }
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .map(str::to_string)
}

fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let clean = raw.trim().trim_start_matches('v');
    let mut parts = clean.split(['.', '-', '+']);
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_hardens_cookie_and_builds_ide_localhost_url() {
        assert_eq!(parse_semver_triple("4.151.0"), Some((4, 151, 0)));
        assert_eq!(parse_semver_triple("v4.152.3-rc1"), Some((4, 152, 3)));
        assert!(parse_semver_triple("4.151.0").unwrap() >= MIN_CODE_SERVER_VERSION);
        assert!(parse_semver_triple("4.150.9").unwrap() < MIN_CODE_SERVER_VERSION);
        let u = build_ide_url(51234, "/workspace/my project");
        assert!(u.starts_with("http://ide.localhost:51234/?folder="));
        assert!(!u.contains("127.0.0.1"));
        let cookie = harden_ide_cookie("code-server-session=abc; Path=/; Domain=.localhost");
        assert!(!cookie.to_ascii_lowercase().contains("domain="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r_ide_3_to_6_lifecycle_0600_config_no_argv_password_open_vsx_and_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("bridge-ide-test-{}", uuid::Uuid::new_v4()));
        let data_dir = tmp.join("data");
        let ws_dir = tmp.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let fake_bin = tmp.join("fake-code-server.sh");
        let argv_log = tmp.join("argv.log");
        let script = format!(
            r#"#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "--version" ]; then
    echo "4.151.0 abcdef123"
    exit 0
  fi
done
printf '%s\n' "$@" > "{argv}"
printf 'GALLERY=%s\n' "$EXTENSIONS_GALLERY" >> "{argv}"
printf 'ADMIN=%s\n' "${{BRIDGE_ADMIN_TOKEN:-}}" >> "{argv}"
PORT=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--bind-addr" ]; then
    PORT="${{a##*:}}"
  fi
  prev="$a"
done
exec node -e "const http=require('http'); const srv=http.createServer((req,res)=>{{res.writeHead(200,{{'Set-Cookie':'code-server-session=s1; Path=/; Domain=.localhost','Content-Type':'text/plain'}});res.end('IDE_OK');}}); srv.on('upgrade',(req,sock)=>{{sock.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n'); sock.end();}}); srv.listen(Number(process.argv[1]), '127.0.0.1');" "$PORT"
"#,
            argv = argv_log.display()
        );
        std::fs::write(&fake_bin, script).unwrap();
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let guard = IdeOriginGuard::new();
        let mgr = IdeManager::new_with_binary_override(data_dir.clone(), guard.clone(), Some(fake_bin));

        let st = mgr.start(ws_dir.to_str().unwrap()).await.unwrap();
        assert!(st.running);
        let port = st.port.unwrap();
        let backend_port = mgr.active_backend_port().unwrap();
        assert_ne!(port, backend_port);
        assert!(st.url.as_deref().unwrap().starts_with(&format!("http://ide.localhost:{}/", port)));
        assert!(guard.is_ide_url(&format!("http://127.0.0.1:{}/", port)));
        assert!(guard.is_ide_url(&format!("http://127.0.0.1:{}/", backend_port)));

        let pw = mgr.reveal_password().unwrap();
        assert_eq!(pw.len(), 64);

        let cfg_path = data_dir.join("ide").join("code-server.yaml");
        let meta = std::fs::metadata(&cfg_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(cfg_text.contains(&format!("password: {}", pw)));

        let argv_text = std::fs::read_to_string(&argv_log).unwrap();
        assert!(!argv_text.contains(&pw), "R-IDE-4: password leaked into argv!");
        assert!(argv_text.contains("--disable-proxy"));
        assert!(argv_text.contains("--disable-file-cache"));
        assert!(argv_text.contains("--disable-telemetry"));
        assert!(argv_text.contains("https://open-vsx.org/vscode/gallery"));

        // Verify security gateway enforces Host, anti-frame, WS Origin, and cookie hardening!
        async fn raw_http(port: u16, req: &str) -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
            String::from_utf8_lossy(&out).to_string()
        }

        // 1. Direct Host: 127.0.0.1:<port> rejected (403)
        let bad_host = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_host.starts_with("HTTP/1.1 403"), "bad host got: {}", bad_host);

        // 2. Cross-site iframe rejected (403)
        let bad_frame = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_frame.starts_with("HTTP/1.1 403"), "cross-site iframe got: {}", bad_frame);

        // 3. Cross-origin WebSocket rejected (403)
        let bad_ws = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: https://evil.example\r\n\r\n")).await;
        assert!(bad_ws.starts_with("HTTP/1.1 403"), "cross-origin WS got: {}", bad_ws);

        // 4. Same-origin WebSocket accepted (101)
        let ok_ws = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://ide.localhost:{port}\r\n\r\n")).await;
        assert!(ok_ws.starts_with("HTTP/1.1 101"), "same-origin WS got: {}", ok_ws);

        // 5. Normal ide.localhost HTTP carries X-Frame-Options, CSP frame-ancestors 'self', HttpOnly SameSite=Lax cookie, and zero ACAO
        let ok_http = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(ok_http.starts_with("HTTP/1.1 200"), "ok http got: {}", ok_http);
        assert!(ok_http.contains("X-Frame-Options: SAMEORIGIN"));
        assert!(ok_http.contains("Content-Security-Policy: frame-ancestors 'self'"));
        assert!(ok_http.contains("Set-Cookie: code-server-session=s1; Path=/; HttpOnly; SameSite=Lax"));
        assert!(!ok_http.to_ascii_lowercase().contains("access-control-allow-origin"));

        let stopped = mgr.stop().await.unwrap();
        assert!(!stopped.running);
        assert!(!cfg_path.exists());
        assert!(guard.active_ports().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
