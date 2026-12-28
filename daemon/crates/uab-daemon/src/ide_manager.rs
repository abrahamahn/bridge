//! Embedded Local IDE Manager (ADR-0003: `code-server >= 4.151.0` on `ide.localhost:<port>`).
//! Enforces:
//! - R-IDE-1/2: Public gateway port registered in `IdeOriginGuard` (zero backend TCP port — G89!)
//! - R-IDE-3 + G89 + G90: Dedicated `ide.localhost` host enforced by built-in loopback HTTP+WS
//!   security gateway proxying over a `0600` Unix domain socket inside `0700` runtime dir:
//!   - Rejects foreign `Host`, cross-origin `Origin`, cross-site `Sec-Fetch-Dest: iframe`,
//!     cross-origin WebSockets, cross-site top-level navigations (unless carrying a Core-minted
//!     one-time launch ticket), and non-pinned `?folder=` / `?workspace=` overrides (`403`)
//!   - Injects `X-Frame-Options: SAMEORIGIN`, `CSP: frame-ancestors 'self'`,
//!     `Cross-Origin-Opener-Policy: same-origin`, `Referrer-Policy: same-origin` (G95: prevents
//!     Chrome sending `Origin: null` on same-origin `/login` POST while still rejecting `Origin: null`),
//!     strips ACAO, hardens `Set-Cookie` with `HttpOnly; SameSite=Strict` (host-only), and sets the
//!     authenticated `code-server-session` cookie on one-time `?bridge_launch=<ticket>` redemption.
//!   - Launches `code-server` with `--socket --socket-mode 0600 --disable-proxy
//!     --disable-file-cache --disable-telemetry --disable-update-check`
//! - R-IDE-4 + G89: 256-bit CSPRNG password lives in RAM only; `0600` `code-server.yaml` stores
//!   ONLY `hashed-password` (SHA-256 hex, zero plaintext on disk, never in `argv` or status)
//! - R-IDE-5: Admin-only lifecycle via Core REST endpoints (zero IDE MCP tools)
//! - R-IDE-6 + G86 + G87: Lifecycle lock + cancel generation prevents kill-switch / concurrent-start
//!   races; `uab-ide-supervisor` (`PR_SET_CHILD_SUBREAPER` + death-pipe + `PR_SET_PDEATHSIG`) kills
//!   `code-server` and EVERY detached `setsid`/`nohup` terminal child on stop, kill switch,
//!   Core `SIGTERM`, AND Core `SIGKILL`, plus startup stale-artifact sweep
//! - G88: Strict `env_clear()` allowlist (zero model API keys / `PASSWORD` / `VSCODE_OPTIONS`)
//! - G92: Cached `(path, mtime)` version probe executed via `tokio::task::spawn_blocking`.

use anyhow::{Context, Result, anyhow, bail};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use uab_core::IdeOriginGuard;

/// Minimum required `code-server` version per ADR-0003 (security & proxy/cache hardening).
pub const MIN_CODE_SERVER_VERSION: (u32, u32, u32) = (4, 151, 0);

const OPEN_VSX_GALLERY_JSON: &str =
    r#"{"serviceUrl":"https://open-vsx.org/vscode/gallery","itemUrl":"https://open-vsx.org/vscode/item"}"#;

const LAUNCH_TICKET_TTL: Duration = Duration::from_secs(60);
const MAX_ACTIVE_LAUNCH_TICKETS: usize = 16;

type KillSwitchChecker = Arc<dyn Fn() -> bool + Send + Sync>;
type VersionCache = Arc<Mutex<Option<(PathBuf, Option<SystemTime>, Option<String>)>>>;
type TicketMap = Arc<Mutex<HashMap<String, Instant>>>;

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

/// Handle tracked IMMEDIATELY after spawning the supervisor so `stop()` / Kill Switch can
/// cancel and kill an in-flight startup even before the Unix socket becomes ready (G86).
struct StartingIde {
    #[cfg_attr(not(unix), allow(dead_code))]
    supervisor_pid: Option<u32>,
    death_pipe: Option<ChildStdin>,
    config_path: PathBuf,
    socket_path: PathBuf,
    pidfile_path: PathBuf,
    temp_sock_dir: Option<PathBuf>,
}

impl StartingIde {
    fn terminate_and_wipe(&mut self) {
        // Closing the stdin death-pipe wakes `uab-ide-supervisor` immediately!
        let _ = self.death_pipe.take();
        #[cfg(unix)]
        if let Some(pid) = self.supervisor_pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        wipe_file(&self.config_path);
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_file(&self.pidfile_path);
        if let Some(ref d) = self.temp_sock_dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

struct RunningIde {
    child: Child,
    #[cfg_attr(not(unix), allow(dead_code))]
    supervisor_pid: Option<u32>,
    death_pipe: Option<ChildStdin>,
    public_port: u16,
    proxy_task: Option<JoinHandle<()>>,
    workspace: String,
    password: String,
    config_path: PathBuf,
    socket_path: PathBuf,
    pidfile_path: PathBuf,
    temp_sock_dir: Option<PathBuf>,
    binary_path: String,
    version: Option<String>,
}

impl RunningIde {
    fn signal_teardown(&mut self) {
        if let Some(handle) = self.proxy_task.take() {
            handle.abort();
        }
        // Dropping stdin pipe immediately signals `uab-ide-supervisor` to kill every descendant
        // (including `setsid nohup` terminal processes) and wipe config/socket!
        let _ = self.death_pipe.take();
        #[cfg(unix)]
        if let Some(pid) = self.supervisor_pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        wipe_file(&self.config_path);
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_file(&self.pidfile_path);
        self.password.clear();
    }

    fn force_kill_and_wipe(&mut self) {
        self.signal_teardown();
        #[cfg(unix)]
        if let Some(pid) = self.supervisor_pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
        if let Some(ref d) = self.temp_sock_dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

impl Drop for RunningIde {
    fn drop(&mut self) {
        self.signal_teardown();
        if let Some(ref d) = self.temp_sock_dir {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

#[derive(Clone)]
pub struct IdeManager {
    data_dir: PathBuf,
    guard: IdeOriginGuard,
    binary_override: Option<PathBuf>,
    kill_switch_check: Option<KillSwitchChecker>,
    start_lock: Arc<tokio::sync::Mutex<()>>,
    cancel_gen: Arc<AtomicU64>,
    starting: Arc<Mutex<Option<StartingIde>>>,
    inner: Arc<Mutex<Option<RunningIde>>>,
    launch_tickets: TicketMap,
    version_cache: VersionCache,
}

impl IdeManager {
    pub fn new(data_dir: PathBuf, guard: IdeOriginGuard) -> Self {
        cleanup_stale_ide_artifacts(&data_dir);
        Self {
            data_dir,
            guard,
            binary_override: None,
            kill_switch_check: None,
            start_lock: Arc::new(tokio::sync::Mutex::new(())),
            cancel_gen: Arc::new(AtomicU64::new(0)),
            starting: Arc::new(Mutex::new(None)),
            inner: Arc::new(Mutex::new(None)),
            launch_tickets: Arc::new(Mutex::new(HashMap::new())),
            version_cache: Arc::new(Mutex::new(None)),
        }
    }

    /// G86: Connects Core's global Kill Switch so `start()` refuses while tripped and aborts
    /// immediately if tripped mid-startup.
    pub fn with_kill_switch_check<F>(mut self, check: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        self.kill_switch_check = Some(Arc::new(check));
        self
    }

    #[cfg(test)]
    pub fn new_with_binary_override(
        data_dir: PathBuf,
        guard: IdeOriginGuard,
        binary_override: Option<PathBuf>,
    ) -> Self {
        cleanup_stale_ide_artifacts(&data_dir);
        Self {
            data_dir,
            guard,
            binary_override,
            kill_switch_check: None,
            start_lock: Arc::new(tokio::sync::Mutex::new(())),
            cancel_gen: Arc::new(AtomicU64::new(0)),
            starting: Arc::new(Mutex::new(None)),
            inner: Arc::new(Mutex::new(None)),
            launch_tickets: Arc::new(Mutex::new(HashMap::new())),
            version_cache: Arc::new(Mutex::new(None)),
        }
    }

    fn is_kill_switch_tripped(&self) -> bool {
        self.kill_switch_check
            .as_ref()
            .map(|f| f())
            .unwrap_or(false)
    }

    pub fn ide_runtime_dir(&self) -> PathBuf {
        self.data_dir.join("ide")
    }

    fn resolve_binary_path(&self) -> Option<PathBuf> {
        self.binary_override
            .clone()
            .filter(|p| p.exists() && p.is_file())
            .or_else(find_code_server_binary)
    }

    fn is_version_ok(version: Option<&str>) -> bool {
        #[cfg(test)]
        let allow_test = std::env::var("BRIDGE_IDE_ALLOW_TEST_BIN")
            .map(|v| v == "1")
            .unwrap_or(false);
        #[cfg(not(test))]
        let allow_test = false;
        allow_test
            || version
                .and_then(parse_semver_triple)
                .map(|v| v >= MIN_CODE_SERVER_VERSION)
                .unwrap_or(false)
    }

    /// G92: Cached + `spawn_blocking` version probe keyed by `(binary_path, mtime)`.
    pub async fn discover_binary_async(&self) -> (Option<PathBuf>, Option<String>, bool) {
        let Some(path) = self.resolve_binary_path() else {
            return (None, None, false);
        };
        let mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        if let Some((ref c_path, c_mtime, ref c_ver)) = *self.version_cache.lock().unwrap()
            && c_path == &path
            && c_mtime == mtime
        {
            let ok = Self::is_version_ok(c_ver.as_deref());
            return (Some(path), c_ver.clone(), ok);
        }
        let path_for_probe = path.clone();
        let version = tokio::task::spawn_blocking(move || probe_code_server_version(&path_for_probe))
            .await
            .ok()
            .flatten();
        *self.version_cache.lock().unwrap() = Some((path.clone(), mtime, version.clone()));
        let ok = Self::is_version_ok(version.as_deref());
        (Some(path), version, ok)
    }

    fn build_stopped_status(
        bin_opt: Option<PathBuf>,
        version: Option<String>,
        version_ok: bool,
    ) -> IdeStatus {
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

    fn running_status_if_alive(&self) -> Option<IdeStatus> {
        let mut lock = self.inner.lock().unwrap();
        if let Some(ref mut running) = *lock
            && let Ok(Some(_)) = running.child.try_wait()
        {
            running.signal_teardown();
            if let Some(ref d) = running.temp_sock_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            self.launch_tickets.lock().unwrap().clear();
            self.guard.clear_port();
            *lock = None;
        }
        lock.as_ref().map(|running| {
            let url = build_ide_url(running.public_port, &running.workspace);
            IdeStatus {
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
            }
        })
    }

    /// G92: Async status helper for HTTP routes — NEVER blocks Tokio workers with sync subprocess probes!
    pub async fn status_async(&self) -> IdeStatus {
        if let Some(st) = self.running_status_if_alive() {
            return st;
        }
        let (bin_opt, version, version_ok) = self.discover_binary_async().await;
        Self::build_stopped_status(bin_opt, version, version_ok)
    }

    /// Non-blocking cached status snapshot (never spawns subprocesses — safe on Kill Switch hot path!).
    pub fn status(&self) -> IdeStatus {
        if let Some(st) = self.running_status_if_alive() {
            return st;
        }
        let bin_opt = self.resolve_binary_path();
        let Some(path) = bin_opt else {
            return Self::build_stopped_status(None, None, false);
        };
        let mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok());
        let version = if let Some((ref c_path, c_mtime, ref c_ver)) =
            *self.version_cache.lock().unwrap()
            && c_path == &path
            && c_mtime == mtime
        {
            c_ver.clone()
        } else {
            None
        };
        let version_ok = Self::is_version_ok(version.as_deref());
        Self::build_stopped_status(Some(path), version, version_ok)
    }

    /// Returns the active session password ONLY for the explicit user-gesture admin reveal endpoint (R-IDE-4).
    pub fn reveal_password(&self) -> Result<String> {
        let lock = self.inner.lock().unwrap();
        let Some(ref running) = *lock else {
            bail!("IDE_NOT_RUNNING: Start the embedded IDE first.");
        };
        Ok(running.password.clone())
    }

    /// G90: Mints a single-use, 60-second launch ticket allowing a legitimate Core UI click to
    /// transition into `http://ide.localhost:<port>` without opening the IDE to arbitrary cross-site links.
    pub fn mint_launch_ticket(&self) -> Result<String> {
        let port = {
            let lock = self.inner.lock().unwrap();
            let Some(ref running) = *lock else {
                bail!("IDE_NOT_RUNNING: Start the embedded IDE first.");
            };
            running.public_port
        };
        let ticket = generate_random_hex_256()?;
        let now = Instant::now();
        let mut map = self.launch_tickets.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        if map.len() >= MAX_ACTIVE_LAUNCH_TICKETS
            && let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_k);
        }
        map.insert(ticket.clone(), now + LAUNCH_TICKET_TTL);
        Ok(format!(
            "http://ide.localhost:{}/?bridge_launch={}",
            port, ticket
        ))
    }

    /// Starts `code-server` inside `uab-ide-supervisor` over a `0600` Unix domain socket (G89),
    /// with `hashed-password` only on disk, strict env allowlist (G88), and atomic lifecycle
    /// locking + cancel generation (G86).
    pub async fn start(&self, workspace_raw: &str) -> Result<IdeStatus> {
        // G86: Refuse immediately if global Kill Switch is tripped!
        if self.is_kill_switch_tripped() {
            bail!("KILL_SWITCH_ACTIVE: Cannot start the embedded IDE while Kill Switch is tripped.");
        }

        // G86: Serialize concurrent starts cleanly (second concurrent start fails instead of overwriting!)
        let _start_guard = self.start_lock.try_lock().map_err(|_| {
            anyhow!("IDE_ALREADY_STARTING: Embedded IDE startup is already in progress.")
        })?;

        if self.running_status_if_alive().is_some() {
            bail!("IDE_ALREADY_RUNNING: Stop the running IDE before starting another workspace.");
        }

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

        let my_gen = self.cancel_gen.load(Ordering::SeqCst);

        let (bin_opt, version, version_ok) = self.discover_binary_async().await;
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

        if self.cancel_gen.load(Ordering::SeqCst) != my_gen || self.is_kill_switch_tripped() {
            bail!("IDE_START_CANCELLED: Embedded IDE startup was cancelled.");
        }

        // Bind public gateway listener ONLY (G89: ZERO internal backend TCP port!)
        let proxy_listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind loopback security gateway for IDE")?;
        let public_port = proxy_listener.local_addr()?.port();
        let password = generate_random_hex_256()?;
        let hashed_password = sha256_hex(password.as_bytes());

        let runtime_dir = self.ide_runtime_dir();
        let user_data_dir = runtime_dir.join("user-data");
        let extensions_dir = runtime_dir.join("extensions");
        let xdg_config = runtime_dir.join("xdg-config");
        let xdg_data = runtime_dir.join("xdg-data");
        let xdg_cache = runtime_dir.join("xdg-cache");
        for dir in [
            &runtime_dir,
            &user_data_dir,
            &extensions_dir,
            &xdg_config,
            &xdg_data,
            &xdg_cache,
        ] {
            std::fs::create_dir_all(dir)?;
        }
        // G99: Disable built-in Copilot/Chat panel & automatic port forwarding/listing by default
        // (preserving any custom keys the user may later add in settings.json).
        ensure_clean_ide_settings(&user_data_dir)
            .context("failed to initialize clean default IDE settings.json (G99)")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700));
        }

        // G89: Use a `0600` Unix domain socket inside `0700` dir (handling Linux 108-byte SUN_LEN safely)
        let (socket_path, temp_sock_dir) = resolve_ide_socket_path(&runtime_dir)?;
        let _ = std::fs::remove_file(&socket_path);

        let config_path = runtime_dir.join("code-server.yaml");
        let pidfile_path = runtime_dir.join("supervisor.pid");

        // G89: Store ONLY `hashed-password` on disk (mode 0600) — NEVER the plaintext password!
        let config_body = format!(
            "auth: password\nhashed-password: {}\ncert: false\n",
            hashed_password
        );
        write_file_0600(&config_path, config_body.as_bytes())
            .context("failed to write 0600 code-server.yaml")?;

        // Register public gateway port + BOTH plaintext password AND hash in IdeOriginGuard BEFORE spawning!
        self.guard.register_ports(&[public_port]);
        self.guard
            .set_active_secrets(vec![password.clone(), hashed_password.clone()]);

        if self.cancel_gen.load(Ordering::SeqCst) != my_gen || self.is_kill_switch_tripped() {
            cleanup_start_files(&config_path, &socket_path, &pidfile_path, temp_sock_dir.as_deref());
            self.guard.clear_port();
            bail!("IDE_START_CANCELLED: Embedded IDE startup was cancelled.");
        }

        let cs_args = vec![
            "--config".to_string(),
            config_path.display().to_string(),
            "--socket".to_string(),
            socket_path.display().to_string(),
            "--socket-mode".to_string(),
            "0600".to_string(),
            "--auth".to_string(),
            "password".to_string(),
            "--disable-proxy".to_string(),
            "--disable-file-cache".to_string(),
            "--disable-telemetry".to_string(),
            "--disable-update-check".to_string(),
            "--user-data-dir".to_string(),
            user_data_dir.display().to_string(),
            "--extensions-dir".to_string(),
            extensions_dir.display().to_string(),
            workspace_str.clone(),
        ];

        // G87: Launch through `uab-ide-supervisor` (PR_SET_CHILD_SUBREAPER + death-pipe + PR_SET_PDEATHSIG)
        let supervisor_bin = find_supervisor_binary();
        let mut cmd = if let Some(ref sup) = supervisor_bin {
            let mut c = Command::new(sup);
            c.args([
                "--config",
                &config_path.display().to_string(),
                "--socket",
                &socket_path.display().to_string(),
                "--pidfile",
                &pidfile_path.display().to_string(),
                "--",
                &bin_path.display().to_string(),
            ])
            .args(&cs_args);
            // G87: Isolate `uab-ide-supervisor` in its own process group so a process-group
            // SIGKILL targeting Core closes the stdin death-pipe cleanly instead of SIGKILLing
            // the supervisor before it can reap `code-server` and detached terminal jobs!
            #[cfg(unix)]
            c.process_group(0);
            c
        } else {
            let mut c = Command::new(&bin_path);
            c.args(&cs_args);
            #[cfg(unix)]
            c.process_group(0);
            c
        };

        // G88: Strict environment allowlist (`env_clear()` + safe shell/locale basics ONLY).
        // Never leaks model API keys, Bridge admin tokens, `PASSWORD`, `HASHED_PASSWORD`, or `VSCODE_OPTIONS`!
        cmd.env_clear();
        for key in [
            "HOME",
            "PATH",
            "USER",
            "LOGNAME",
            "LANG",
            "TERM",
            "SHELL",
            "TMPDIR",
            "XDG_RUNTIME_DIR",
        ] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in std::env::vars() {
            if k.starts_with("LC_") {
                cmd.env(k, v);
            }
        }
        cmd.env("EXTENSIONS_GALLERY", OPEN_VSX_GALLERY_JSON)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // G87: Never SIGKILL `uab-ide-supervisor` on drop — closing its stdin death-pipe
            // triggers deterministic subreaper teardown of `code-server` + all terminal jobs!
            .kill_on_drop(supervisor_bin.is_none());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                cleanup_start_files(&config_path, &socket_path, &pidfile_path, temp_sock_dir.as_deref());
                self.guard.clear_port();
                return Err(anyhow!("Failed to spawn IDE supervisor/code-server: {}", e));
            }
        };
        let supervisor_pid = child.id();
        let death_pipe = child.stdin.take();

        // G86: Publish in-flight handle IMMEDIATELY so any concurrent `stop()` / Kill Switch can kill it!
        {
            *self.starting.lock().unwrap() = Some(StartingIde {
                supervisor_pid,
                death_pipe,
                config_path: config_path.clone(),
                socket_path: socket_path.clone(),
                pidfile_path: pidfile_path.clone(),
                temp_sock_dir: temp_sock_dir.clone(),
            });
        }

        // Wait up to 12 seconds for `code-server` Unix socket readiness, checking cancellation EVERY 50ms!
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        #[allow(unused_mut)]
        let mut ready = false;
        let mut cancel_reason: Option<String> = None;

        while tokio::time::Instant::now() < deadline {
            if self.cancel_gen.load(Ordering::SeqCst) != my_gen || self.is_kill_switch_tripped() {
                cancel_reason = Some(
                    "IDE_START_CANCELLED: Embedded IDE startup was cancelled by stop or Kill Switch."
                        .to_string(),
                );
                break;
            }
            if let Ok(Some(exit)) = child.try_wait() {
                cancel_reason = Some(format!(
                    "code-server exited before becoming ready (status: {})",
                    exit
                ));
                break;
            }
            #[cfg(unix)]
            if tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if !ready || cancel_reason.is_some() {
            if let Some(mut st) = self.starting.lock().unwrap().take() {
                st.terminate_and_wipe();
            }
            // Wait briefly for supervisor to finish tearing down its subreaper tree before returning!
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            let _ = child.start_kill();
            cleanup_start_files(&config_path, &socket_path, &pidfile_path, temp_sock_dir.as_deref());
            self.guard.clear_port();
            bail!(
                "{}",
                cancel_reason.unwrap_or_else(|| format!(
                    "Timed out waiting for code-server Unix socket at {}",
                    socket_path.display()
                ))
            );
        }

        // G86: Atomic publish gate — verify cancel_gen AND kill switch one final time under lock!
        let published_err = {
            let mut st_lock = self.starting.lock().unwrap();
            let mut inner_lock = self.inner.lock().unwrap();
            if self.cancel_gen.load(Ordering::SeqCst) != my_gen || self.is_kill_switch_tripped() {
                if let Some(mut st) = st_lock.take() {
                    st.terminate_and_wipe();
                }
                Some("IDE_START_CANCELLED: Embedded IDE startup cancelled before publish.")
            } else {
                let pipe = st_lock.take().and_then(|mut s| s.death_pipe.take());
                let proxy_task = spawn_ide_security_gateway(
                    proxy_listener,
                    public_port,
                    socket_path.clone(),
                    workspace_str.clone(),
                    hashed_password,
                    self.launch_tickets.clone(),
                );
                *inner_lock = Some(RunningIde {
                    child,
                    supervisor_pid,
                    death_pipe: pipe,
                    public_port,
                    proxy_task: Some(proxy_task),
                    workspace: workspace_str,
                    password,
                    config_path,
                    socket_path,
                    pidfile_path,
                    temp_sock_dir,
                    binary_path: bin_path.display().to_string(),
                    version,
                });
                None
            }
        };

        if let Some(err_msg) = published_err {
            self.guard.clear_port();
            bail!("{}", err_msg);
        }

        Ok(self.status_async().await)
    }

    /// Stops any in-flight startup OR running IDE, triggers subreaper teardown (killing `code-server`
    /// and EVERY `setsid`/`nohup` terminal child), wipes config & socket, revokes launch tickets,
    /// and clears `IdeOriginGuard` (R-IDE-6 + G86 + G87).
    pub async fn stop(&self) -> Result<IdeStatus> {
        // G86: Immediately advance cancel generation BEFORE touching locks so any concurrent `start()` aborts!
        self.cancel_gen.fetch_add(1, Ordering::SeqCst);
        self.launch_tickets.lock().unwrap().clear();

        let inflight_opt = self.starting.lock().unwrap().take();
        if let Some(mut inflight) = inflight_opt {
            inflight.terminate_and_wipe();
            #[cfg(unix)]
            if let Some(pid) = inflight.supervisor_pid {
                wait_pid_exit(pid, Duration::from_secs(2)).await;
            }
        }

        let taken = self.inner.lock().unwrap().take();
        if let Some(mut running) = taken {
            running.signal_teardown();
            // Give `uab-ide-supervisor` up to 2.5s to cleanly SIGKILL all subreaper descendants & exit!
            if tokio::time::timeout(Duration::from_millis(2500), running.child.wait())
                .await
                .is_err()
            {
                running.force_kill_and_wipe();
                let _ = tokio::time::timeout(Duration::from_millis(500), running.child.wait()).await;
            }
            if let Some(ref d) = running.temp_sock_dir {
                let _ = std::fs::remove_dir_all(d);
            }
        }
        self.guard.clear_port();
        // L4: NEVER spawn `code-server --version` on stop / Kill Switch hot path!
        Ok(self.status())
    }
}

#[cfg(unix)]
async fn wait_pid_exit(pid: u32, max_wait: Duration) {
    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        if !alive {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// G87: Startup cleanup sweep — removes stale `code-server.yaml` / `code-server.sock` and kills
/// any orphaned `uab-ide-supervisor` left behind after an unclean crash/power loss.
pub fn cleanup_stale_ide_artifacts(data_dir: &Path) {
    let runtime_dir = data_dir.join("ide");
    let pidfile = runtime_dir.join("supervisor.pid");
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string(&pidfile)
        && let Some(sup_pid) = text
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u32>().ok())
    {
        let cmdline_path = format!("/proc/{}/cmdline", sup_pid);
        if let Ok(cmdline) = std::fs::read(&cmdline_path) {
            let cmd_str = String::from_utf8_lossy(&cmdline);
            if cmd_str.contains("uab-ide-supervisor") {
                unsafe {
                    libc::kill(sup_pid as libc::pid_t, libc::SIGTERM);
                }
                std::thread::sleep(Duration::from_millis(120));
                unsafe {
                    libc::kill(sup_pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
    }
    wipe_file(&runtime_dir.join("code-server.yaml"));
    let _ = std::fs::remove_file(runtime_dir.join("code-server.sock"));
    let _ = std::fs::remove_file(&pidfile);
}

fn wipe_file(path: &Path) {
    if path.exists() {
        if path.is_file() {
            let _ = std::fs::write(path, b"");
        }
        let _ = std::fs::remove_file(path);
    }
}

fn cleanup_start_files(
    config_path: &Path,
    socket_path: &Path,
    pidfile_path: &Path,
    temp_sock_dir: Option<&Path>,
) {
    wipe_file(config_path);
    let _ = std::fs::remove_file(socket_path);
    let _ = std::fs::remove_file(pidfile_path);
    if let Some(d) = temp_sock_dir {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// G99: Writes clean default VS Code settings into BOTH `user-data/User/settings.json` AND
/// `user-data/Machine/settings.json` on IDE start, disabling the built-in Copilot/Chat panel
/// and automatic port forwarding/listing from other projects while preserving any user-customized keys.
fn ensure_clean_ide_settings(user_data_dir: &Path) -> Result<()> {
    let defaults: &[(&str, serde_json::Value)] = &[
        ("chat.disableAIFeatures", serde_json::json!(true)),
        ("chat.commandCenter.enabled", serde_json::json!(false)),
        ("github.copilot.enable", serde_json::json!({ "*": false })),
        ("workbench.secondarySideBar.defaultVisibility", serde_json::json!("hidden")),
        ("remote.autoForwardPorts", serde_json::json!(false)),
        ("remote.restoreForwardedPorts", serde_json::json!(false)),
        (
            "remote.otherPortsAttributes",
            serde_json::json!({ "onAutoForward": "ignore" }),
        ),
        ("telemetry.telemetryLevel", serde_json::json!("off")),
    ];
    for subdir in ["User", "Machine"] {
        let dir = user_data_dir.join(subdir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("settings.json");
        let mut obj = if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            map
        } else {
            serde_json::Map::new()
        };
        for (k, v) in defaults {
            obj.entry((*k).to_string()).or_insert_with(|| v.clone());
        }
        let body = serde_json::to_string_pretty(&serde_json::Value::Object(obj))?;
        write_file_0600(&path, body.as_bytes())?;
    }
    Ok(())
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

fn resolve_ide_socket_path(runtime_dir: &Path) -> Result<(PathBuf, Option<PathBuf>)> {
    let preferred = runtime_dir.join("code-server.sock");
    if preferred.as_os_str().len() <= 96 {
        return Ok((preferred, None));
    }
    // Linux sockaddr_un sun_path is capped at 108 bytes; fall back to a private 0700 /tmp dir
    let short_id = &sha256_hex(runtime_dir.to_string_lossy().as_bytes())[..12];
    let dir = std::env::temp_dir().join(format!("bridge-ide-{}", short_id));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok((dir.join("cs.sock"), Some(dir)))
}

fn find_supervisor_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("BRIDGE_IDE_SUPERVISOR_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.exists() && p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let direct = dir.join("uab-ide-supervisor");
        if direct.exists() && direct.is_file() {
            return Some(direct);
        }
        // When running unit tests (`target/debug/deps/uab_daemon-*`), binary sits one dir up!
        if let Some(parent) = dir.parent() {
            let up = parent.join("uab-ide-supervisor");
            if up.exists() && up.is_file() {
                return Some(up);
            }
        }
    }
    #[cfg(test)]
    {
        let manifest_target = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/debug/uab-ide-supervisor");
        if manifest_target.exists() && manifest_target.is_file() {
            return Some(manifest_target);
        }
    }
    None
}

/// R-IDE-3 + G89 + G90 Loopback HTTP/1.1 + WebSocket Security Gateway (over `0600` Unix socket):
/// - Rejects any `Host` other than `ide.localhost:<public_port>` (`403`)
/// - Rejects cross-site framing (`Sec-Fetch-Dest: iframe|frame|embed|object`) (`403`)
/// - Rejects cross-origin WebSockets & cross-origin `Origin` headers (`403`)
/// - Rejects cross-site / same-site navigations (`Sec-Fetch-Site` != `same-origin`/`none`, or
///   foreign `Referer`) UNLESS carrying a valid one-time `bridge_launch` ticket from Core UI (`403`)
/// - Pins `?folder=` strictly to the started workspace and blocks `?workspace=` (`403`)
/// - Injects `X-Frame-Options: SAMEORIGIN`, `CSP: frame-ancestors 'self'`,
///   `Cross-Origin-Opener-Policy: same-origin`, `X-Content-Type-Options: nosniff`,
///   `Referrer-Policy: same-origin` (G95), strips ACAO, forces `HttpOnly; SameSite=Strict` cookies,
///   and signs the user directly into `code-server` on one-time launch ticket redemption.
fn spawn_ide_security_gateway(
    listener: TokioTcpListener,
    public_port: u16,
    socket_path: PathBuf,
    pinned_workspace: String,
    session_cookie_hash: String,
    launch_tickets: TicketMap,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                break;
            };
            let sock = socket_path.clone();
            let ws = pinned_workspace.clone();
            let cookie_hash = session_cookie_hash.clone();
            let tickets = launch_tickets.clone();
            tokio::spawn(async move {
                let _ = handle_gateway_connection(
                    client,
                    public_port,
                    &sock,
                    &ws,
                    &cookie_hash,
                    &tickets,
                )
                .await;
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
         Cross-Origin-Opener-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: same-origin\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn write_launch_trampoline(
    stream: &mut TcpStream,
    pinned_workspace: &str,
    session_cookie_hash: &str,
) {
    let encoded: String = url::form_urlencoded::byte_serialize(pinned_workspace.as_bytes()).collect();
    let target = format!("/?folder={}", encoded);
    let nonce = generate_random_hex_256()
        .map(|s| s[..24].to_string())
        .unwrap_or_else(|_| "bridgeide".to_string());
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Opening Bridge IDE</title></head>\
         <body><script nonce=\"{nonce}\">window.location.replace({target_js});</script>\
         <noscript><a href=\"{target_html}\">Open Bridge IDE</a></noscript></body></html>",
        nonce = nonce,
        target_js = serde_json::to_string(&target).unwrap_or_else(|_| "\"/\"".to_string()),
        target_html = target.replace('&', "&amp;").replace('"', "&quot;"),
    );
    // G95: Set `code-server-session` directly on valid one-time launch ticket redemption so
    // clicking Open IDE in Bridge Core signs Abe straight in with a host-only HttpOnly SameSite=Strict cookie.
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Set-Cookie: code-server-session={session_cookie_hash}; Path=/; HttpOnly; SameSite=Strict\r\n\
         X-Frame-Options: SAMEORIGIN\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'nonce-{nonce}'; frame-ancestors 'self'\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: same-origin\r\n\
         Cache-Control: no-store\r\n\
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

fn validate_pinned_workspace(requested: &str, pinned_workspace: &str) -> bool {
    let req_trimmed = requested.trim();
    if req_trimmed == pinned_workspace {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(req_trimmed)
        && canon.to_string_lossy() == pinned_workspace
    {
        return true;
    }
    false
}

fn consume_launch_ticket(tickets: &TicketMap, raw_ticket: &str) -> bool {
    let now = Instant::now();
    let mut map = tickets.lock().unwrap();
    map.retain(|_, exp| *exp > now);
    map.remove(raw_ticket).is_some_and(|exp| exp > now)
}

async fn handle_gateway_connection(
    mut client: TcpStream,
    public_port: u16,
    socket_path: &Path,
    pinned_workspace: &str,
    session_cookie_hash: &str,
    launch_tickets: &TicketMap,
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
    let req_target = req_line.split_whitespace().nth(1).unwrap_or("/");

    let expected_host = format!("ide.localhost:{}", public_port);
    let expected_origin = format!("http://ide.localhost:{}", public_port);

    let mut host_val: Option<String> = None;
    let mut origin_val: Option<String> = None;
    let mut referer_val: Option<String> = None;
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
            } else if key.eq_ignore_ascii_case("referer") {
                referer_val = Some(val.to_string());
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

    // 3. Parse query string for one-time launch ticket AND pinned workspace enforcement (G90)
    let mut launch_ticket_param: Option<String> = None;
    if let Some((_, query)) = req_target.split_once('?') {
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            let kl = k.to_ascii_lowercase();
            if kl == "bridge_launch" {
                launch_ticket_param = Some(v.into_owned());
            } else if kl == "workspace" {
                write_gateway_error(
                    &mut client,
                    "403 Forbidden",
                    "IDE_WORKSPACE_PINNED: Opening arbitrary workspace files is blocked; IDE is pinned to the started workspace.",
                )
                .await;
                return Ok(());
            } else if kl == "folder" && !validate_pinned_workspace(&v, pinned_workspace) {
                write_gateway_error(
                    &mut client,
                    "403 Forbidden",
                    "IDE_WORKSPACE_PINNED: Requested folder does not match the started Bridge IDE workspace.",
                )
                .await;
                return Ok(());
            }
        }
    }

    let is_ws_upgrade = upgrade_val
        .as_deref()
        .is_some_and(|u| u.to_ascii_lowercase().contains("websocket"));

    // 4. G90 One-time launch ticket redemption: allows legitimate Core UI "Open IDE" clicks
    //    to transition into `http://ide.localhost:<port>/?folder=<pinned>` cleanly via a
    //    same-origin HTML trampoline (preserving `SameSite=Strict` cookies & wiping ticket from URL).
    if let Some(ticket) = launch_ticket_param {
        if is_ws_upgrade || !consume_launch_ticket(launch_tickets, &ticket) {
            write_gateway_error(
                &mut client,
                "403 Forbidden",
                "IDE_LAUNCH_TICKET_INVALID: Launch ticket is missing, expired, or already used. Click Open IDE in Bridge again.",
            )
            .await;
            return Ok(());
        }
        write_launch_trampoline(&mut client, pinned_workspace, session_cookie_hash).await;
        return Ok(());
    }

    // 5. G90 Block cross-site / same-site navigations and foreign Referers without a launch ticket!
    if let Some(site) = sec_fetch_site.as_deref() {
        let sl = site.to_ascii_lowercase();
        if sl != "same-origin" && sl != "none" {
            write_gateway_error(
                &mut client,
                "403 Forbidden",
                "IDE_CROSS_SITE_FORBIDDEN: Cross-site navigation to the embedded IDE requires a one-time launch ticket from Bridge.",
            )
            .await;
            return Ok(());
        }
    }
    if let Some(ref_raw) = referer_val.as_deref() {
        let ref_origin = url::Url::parse(ref_raw)
            .ok()
            .map(|u| u.origin().ascii_serialization());
        if !ref_origin
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(&expected_origin))
        {
            write_gateway_error(
                &mut client,
                "403 Forbidden",
                "IDE_CROSS_SITE_FORBIDDEN: External page referer rejected by IDE gateway.",
            )
            .await;
            return Ok(());
        }
    }

    // 6. Strict Origin enforcement for WebSockets and Origin-bearing HTTP requests:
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

    // 7. Connect to internal `code-server` backend over its `0600` Unix domain socket (G89)!
    #[cfg(not(unix))]
    {
        let _ = (socket_path, req_line, forwarded_headers, is_ws_upgrade, head_end, &buf);
        write_gateway_error(&mut client, "501 Not Implemented", "Unix socket IDE backend unavailable on this OS").await;
        Ok(())
    }
    #[cfg(unix)]
    {
    let mut backend = match tokio::net::UnixStream::connect(socket_path).await {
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

    // For HTTP responses: read backend response header, inject anti-frame / COOP / hardened cookie headers!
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
                || key.eq_ignore_ascii_case("cross-origin-opener-policy")
                || key.eq_ignore_ascii_case("referrer-policy")
                || key.eq_ignore_ascii_case("access-control-allow-origin")
                || key.eq_ignore_ascii_case("access-control-allow-credentials")
                || key.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if key.eq_ignore_ascii_case("content-security-policy") {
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
    out_head.push_str("Cross-Origin-Opener-Policy: same-origin\r\n");
    out_head.push_str("X-Content-Type-Options: nosniff\r\n");
    out_head.push_str("Referrer-Policy: same-origin\r\n");
    out_head.push_str("Connection: close\r\n\r\n");

    client.write_all(out_head.as_bytes()).await?;
    if resp_head_end < resp_buf.len() {
        client.write_all(&resp_buf[resp_head_end..]).await?;
    }
    let _ = tokio::io::copy(&mut backend, &mut client).await;
    let _ = client.shutdown().await;
    Ok(())
    }
}

/// G90: Ensures IDE cookies stay host-only on `ide.localhost` (strips any `Domain=` attribute),
/// forces `HttpOnly`, and upgrades/forces `SameSite=Strict` (never sent on cross-site navigations!).
#[cfg_attr(not(unix), allow(dead_code))]
fn harden_ide_cookie(raw: &str) -> String {
    let mut parts: Vec<String> = raw
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| {
            let low = s.to_ascii_lowercase();
            !s.is_empty() && !low.starts_with("domain=") && !low.starts_with("samesite=")
        })
        .collect();
    if !parts.iter().any(|p| p.eq_ignore_ascii_case("httponly")) {
        parts.push("HttpOnly".to_string());
    }
    parts.push("SameSite=Strict".to_string());
    parts.join("; ")
}

fn build_ide_url(port: u16, workspace: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(workspace.as_bytes()).collect();
    format!("http://ide.localhost:{}/?folder={}", port, encoded)
}

fn generate_random_hex_256() -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| anyhow!("OS CSPRNG failed generating IDE secret"))?;
    let mut out = String::with_capacity(64);
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{:02x}", b));
    }
    out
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
    #[cfg(unix)]
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parses_semver_hardens_cookie_and_builds_ide_localhost_url() {
        assert_eq!(parse_semver_triple("4.151.0"), Some((4, 151, 0)));
        assert_eq!(parse_semver_triple("v4.152.3-rc1"), Some((4, 152, 3)));
        assert!(parse_semver_triple("4.151.0").unwrap() >= MIN_CODE_SERVER_VERSION);
        assert!(parse_semver_triple("4.150.9").unwrap() < MIN_CODE_SERVER_VERSION);
        let u = build_ide_url(51234, "/workspace/my project");
        assert!(u.starts_with("http://ide.localhost:51234/?folder="));
        assert!(!u.contains("127.0.0.1"));
        let cookie =
            harden_ide_cookie("code-server-session=abc; Path=/; Domain=.localhost; SameSite=Lax");
        assert!(!cookie.to_ascii_lowercase().contains("domain="));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(!cookie.contains("SameSite=Lax"));
    }

    #[cfg(unix)]
    fn write_fake_unix_code_server(
        path: &Path,
        argv_log: &Path,
        env_log: &Path,
        version_counter_file: Option<&Path>,
        delay_ms: u64,
        spawn_detached_pid_file: Option<&Path>,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let ver_count_line = version_counter_file
            .map(|p| format!("echo 1 >> \"{}\"", p.display()))
            .unwrap_or_default();
        let delay_line = if delay_ms > 0 {
            format!("sleep {:.2}", (delay_ms as f64) / 1000.0)
        } else {
            String::new()
        };
        let detached_line = spawn_detached_pid_file
            .map(|p| {
                format!(
                    "setsid nohup sleep 9999 </dev/null >/dev/null 2>&1 & echo $! > \"{}\"",
                    p.display()
                )
            })
            .unwrap_or_default();

        let script = format!(
            r#"#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "--version" ]; then
    {ver_count_line}
    echo "4.151.0 abcdef123"
    exit 0
  fi
done
printf '%s\n' "$@" > "{argv}"
env > "{env}"
{detached_line}
{delay_line}
SOCK=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--socket" ]; then
    SOCK="$a"
  fi
  prev="$a"
done
exec node -e "const fs=require('fs'), http=require('http'); const sock=process.argv[1]; try{{fs.unlinkSync(sock)}}catch{{}} const srv=http.createServer((req,res)=>{{res.writeHead(200,{{'Set-Cookie':'code-server-session=s1; Path=/; Domain=.localhost; SameSite=Lax','Content-Type':'text/plain'}});res.end('IDE_OK:'+req.url);}}); srv.on('upgrade',(req,sock)=>{{sock.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n'); sock.end();}}); srv.listen(sock, ()=>{{try{{fs.chmodSync(sock,0o600)}}catch{{}}}});" "$SOCK"
"#,
            argv = argv_log.display(),
            env = env_log.display(),
            ver_count_line = ver_count_line,
            delay_line = delay_line,
            detached_line = detached_line,
        );
        std::fs::write(path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    async fn raw_http(port: u16, req: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    }

    #[cfg(unix)]
    fn pid_is_alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r_ide_3_to_6_g88_g89_g90_g92_socket_hash_env_coop_ticket_pin_and_cache() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("bridge-ide-test-{}", uuid::Uuid::new_v4()));
        let data_dir = tmp.join("data");
        let ws_dir = tmp.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let canon_ws = std::fs::canonicalize(&ws_dir).unwrap();
        let canon_ws_str = canon_ws.display().to_string();

        let fake_bin = tmp.join("fake-code-server.sh");
        let argv_log = tmp.join("argv.log");
        let env_log = tmp.join("env.log");
        let ver_count = tmp.join("ver.count");
        write_fake_unix_code_server(&fake_bin, &argv_log, &env_log, Some(&ver_count), 0, None);

        // Set sensitive env vars in parent to prove G88 env_clear allowlist blocks ALL of them!
        // SAFETY: isolated test-only env vars checked against child `env` dump.
        unsafe {
            std::env::set_var("OPENAI_API_KEY", "sk-test-g88-openai-secret");
            std::env::set_var("PASSWORD", "g88-override-pw");
            std::env::set_var("HASHED_PASSWORD", "g88-override-hash");
            std::env::set_var("VSCODE_OPTIONS", "--auth=none");
            std::env::set_var("BRIDGE_ADMIN_TOKEN", "adm_g88_should_not_leak");
        }

        let guard = IdeOriginGuard::new();
        let mgr = IdeManager::new_with_binary_override(data_dir.clone(), guard.clone(), Some(fake_bin));

        // G92: Repeated `status_async()` calls while stopped MUST hit cache (exactly 1 `--version` probe)!
        for _ in 0..5 {
            let st = mgr.status_async().await;
            assert!(!st.running);
            assert!(st.version_ok);
            assert_eq!(st.version.as_deref(), Some("4.151.0"));
        }
        let probe_calls = std::fs::read_to_string(&ver_count)
            .unwrap()
            .lines()
            .count();
        assert_eq!(probe_calls, 1, "G92 VIOLATION: expected cached version probe (1 call), got {}", probe_calls);

        let st = mgr.start(&canon_ws_str).await.unwrap();
        assert!(st.running);
        let port = st.port.unwrap();
        // G89: ONLY ONE TCP port registered (zero internal backend TCP port!)
        assert_eq!(guard.active_ports(), vec![port]);
        assert!(st.url.as_deref().unwrap().starts_with(&format!("http://ide.localhost:{}/", port)));
        assert!(guard.is_ide_url(&format!("http://127.0.0.1:{}/", port)));

        let pw = mgr.reveal_password().unwrap();
        assert_eq!(pw.len(), 64);
        let pw_hash = sha256_hex(pw.as_bytes());
        assert!(guard.contains_secret(&pw));
        assert!(guard.contains_secret(&pw_hash));

        // G89: `0600` config contains ONLY `hashed-password:` — ZERO plaintext password on disk!
        let cfg_path = data_dir.join("ide").join("code-server.yaml");
        let meta = std::fs::metadata(&cfg_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!cfg_text.contains(&pw), "G89 VIOLATION: plaintext password on disk!");
        assert!(cfg_text.contains(&format!("hashed-password: {}", pw_hash)));

        // G99: Both User/settings.json and Machine/settings.json disable Copilot/Chat & auto port forwarding by default!
        for sub in ["User", "Machine"] {
            let s_path = data_dir.join("ide").join("user-data").join(sub).join("settings.json");
            let s_json: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&s_path).unwrap()).unwrap();
            assert_eq!(s_json["chat.disableAIFeatures"], serde_json::json!(true));
            assert_eq!(s_json["github.copilot.enable"]["*"], serde_json::json!(false));
            assert_eq!(s_json["remote.autoForwardPorts"], serde_json::json!(false));
            assert_eq!(s_json["remote.restoreForwardedPorts"], serde_json::json!(false));
            assert_eq!(
                s_json["remote.otherPortsAttributes"]["onAutoForward"],
                serde_json::json!("ignore")
            );
            assert_eq!(s_json["telemetry.telemetryLevel"], serde_json::json!("off"));
        }

        let argv_text = std::fs::read_to_string(&argv_log).unwrap();
        assert!(!argv_text.contains(&pw), "R-IDE-4: password leaked into argv!");
        assert!(!argv_text.contains(&pw_hash), "R-IDE-4: hash leaked into argv!");
        assert!(argv_text.contains("--socket"));
        assert!(argv_text.contains("--socket-mode"));
        assert!(!argv_text.contains("--bind-addr"), "G89 VIOLATION: should use --socket, not --bind-addr!");
        assert!(argv_text.contains("--disable-proxy"));
        assert!(argv_text.contains("--disable-file-cache"));
        assert!(argv_text.contains("--disable-telemetry"));

        // G88: Strict environment allowlist — ZERO model keys, PASSWORD, HASHED_PASSWORD, VSCODE_OPTIONS, or admin token!
        let env_text = std::fs::read_to_string(&env_log).unwrap();
        for forbidden in [
            "OPENAI_API_KEY=",
            "sk-test-g88-openai-secret",
            "PASSWORD=g88",
            "HASHED_PASSWORD=",
            "VSCODE_OPTIONS=",
            "BRIDGE_ADMIN_TOKEN=",
        ] {
            assert!(
                !env_text.contains(forbidden),
                "G88 VIOLATION: forbidden env {:?} leaked into IDE process!",
                forbidden
            );
        }
        assert!(env_text.contains("https://open-vsx.org/vscode/gallery"));

        // Gateway checks (R-IDE-3 + G90):
        // 1. Direct Host: 127.0.0.1:<port> rejected (403)
        let bad_host = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_host.starts_with("HTTP/1.1 403"));

        // 2. Cross-site iframe rejected (403)
        let bad_frame = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_frame.starts_with("HTTP/1.1 403"));

        // 3. G90: Cross-site top-level navigation WITHOUT launch ticket rejected (403)!
        let bad_cross_nav = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_cross_nav.starts_with("HTTP/1.1 403"), "G90 cross-site nav got: {}", bad_cross_nav);
        assert!(bad_cross_nav.contains("IDE_CROSS_SITE_FORBIDDEN"));

        // 4. G90: Foreign Referer without ticket rejected (403)!
        let bad_ref = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nReferer: https://evil.example/page\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_ref.starts_with("HTTP/1.1 403"), "G90 foreign referer got: {}", bad_ref);

        // 5. G90: Unpinned `?folder=/etc` and `?workspace=/tmp/x.code-workspace` rejected (403)!
        let bad_folder = raw_http(port, &format!("GET /?folder=/etc HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_folder.starts_with("HTTP/1.1 403"), "G90 unpinned folder got: {}", bad_folder);
        assert!(bad_folder.contains("IDE_WORKSPACE_PINNED"));
        let bad_ws_param = raw_http(port, &format!("GET /?workspace=/tmp/a.code-workspace HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n")).await;
        assert!(bad_ws_param.starts_with("HTTP/1.1 403"));

        // 6. G90 + G95: One-time launch ticket works ONCE on cross-site nav (returns trampoline with
        //    authenticated `code-server-session` cookie + Referrer-Policy: same-origin), replay gets 403!
        let launch_url = mgr.mint_launch_ticket().unwrap();
        let launch_path = launch_url.strip_prefix(&format!("http://ide.localhost:{}", port)).unwrap();
        let ok_ticket = raw_http(port, &format!("GET {launch_path} HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: cross-site\r\nReferer: http://127.0.0.1:4890/\r\nConnection: close\r\n\r\n")).await;
        assert!(ok_ticket.starts_with("HTTP/1.1 200"), "G90 launch ticket got: {}", ok_ticket);
        assert!(ok_ticket.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(ok_ticket.contains("Referrer-Policy: same-origin"));
        assert!(!ok_ticket.contains("Referrer-Policy: no-referrer"));
        assert!(
            ok_ticket.contains(&format!(
                "Set-Cookie: code-server-session={}; Path=/; HttpOnly; SameSite=Strict",
                pw_hash
            )),
            "G95 VIOLATION: launch ticket trampoline did not set authenticated session cookie: {}",
            ok_ticket
        );
        assert!(ok_ticket.contains("window.location.replace("));
        let replay_ticket = raw_http(port, &format!("GET {launch_path} HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")).await;
        assert!(replay_ticket.starts_with("HTTP/1.1 403"), "G90 ticket replay must fail!");

        // 6b. G95: POST /login with same-origin Origin succeeds while Origin: null stays rejected (403)!
        let null_origin_post = raw_http(
            port,
            &format!(
                "POST /login HTTP/1.1\r\nHost: ide.localhost:{port}\r\nOrigin: null\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\nConnection: close\r\n\r\npassword=x"
            ),
        )
        .await;
        assert!(
            null_origin_post.starts_with("HTTP/1.1 403") && null_origin_post.contains("IDE_ORIGIN_MISMATCH"),
            "G95 VIOLATION: Origin: null must stay rejected, got: {}",
            null_origin_post
        );
        let ok_login_post = raw_http(
            port,
            &format!(
                "POST /login HTTP/1.1\r\nHost: ide.localhost:{port}\r\nOrigin: http://ide.localhost:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\nConnection: close\r\n\r\npassword=x"
            ),
        )
        .await;
        assert!(ok_login_post.starts_with("HTTP/1.1 200"), "G95 same-origin POST /login got: {}", ok_login_post);
        assert!(ok_login_post.contains("Referrer-Policy: same-origin"));

        // 7. Cross-origin WebSocket rejected (403); same-origin WebSocket accepted (101)
        let bad_ws = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: https://evil.example\r\n\r\n")).await;
        assert!(bad_ws.starts_with("HTTP/1.1 403"));
        let ok_ws = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: ide.localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: http://ide.localhost:{port}\r\n\r\n")).await;
        assert!(ok_ws.starts_with("HTTP/1.1 101"));

        // 8. Same-origin HTTP to pinned folder carries XFO, CSP frame-ancestors 'self', COOP: same-origin, Referrer-Policy: same-origin, HttpOnly SameSite=Strict cookie!
        let encoded_ws: String = url::form_urlencoded::byte_serialize(canon_ws_str.as_bytes()).collect();
        let ok_http = raw_http(port, &format!("GET /?folder={encoded_ws} HTTP/1.1\r\nHost: ide.localhost:{port}\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n")).await;
        assert!(ok_http.starts_with("HTTP/1.1 200"), "ok http got: {}", ok_http);
        assert!(ok_http.contains("X-Frame-Options: SAMEORIGIN"));
        assert!(ok_http.contains("Content-Security-Policy: frame-ancestors 'self'"));
        assert!(ok_http.contains("Cross-Origin-Opener-Policy: same-origin"));
        assert!(ok_http.contains("Referrer-Policy: same-origin"));
        assert!(!ok_http.contains("Referrer-Policy: no-referrer"));
        assert!(ok_http.contains("Set-Cookie: code-server-session=s1; Path=/; HttpOnly; SameSite=Strict"));
        assert!(!ok_http.to_ascii_lowercase().contains("access-control-allow-origin"));

        let stopped = mgr.stop().await.unwrap();
        assert!(!stopped.running);
        assert!(!cfg_path.exists());
        assert!(guard.active_ports().is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn g86_kill_switch_during_slow_start_and_concurrent_starts_never_leak() {
        let tmp = std::env::temp_dir().join(format!("bridge-ide-g86-{}", uuid::Uuid::new_v4()));
        let data_dir = tmp.join("data");
        let ws_dir = tmp.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let slow_bin = tmp.join("slow-code-server.sh");
        let argv_log = tmp.join("argv.log");
        let env_log = tmp.join("env.log");
        let detached_pid_file = tmp.join("detached.pid");
        // Sleeps 3 seconds before binding socket — gives plenty of window to trip Kill Switch mid-start!
        write_fake_unix_code_server(
            &slow_bin,
            &argv_log,
            &env_log,
            None,
            3000,
            Some(&detached_pid_file),
        );

        let tripped = Arc::new(AtomicBool::new(false));
        let tripped_clone = tripped.clone();
        let guard = IdeOriginGuard::new();
        let mgr = IdeManager::new_with_binary_override(data_dir.clone(), guard.clone(), Some(slow_bin.clone()))
            .with_kill_switch_check(move || tripped_clone.load(Ordering::SeqCst));

        // 1. Start slow binary, trip Kill Switch + stop at 400ms -> start MUST fail, zero survivors, zero config!
        let mgr_start = mgr.clone();
        let ws_str = ws_dir.display().to_string();
        let start_handle = tokio::spawn(async move { mgr_start.start(&ws_str).await });
        tokio::time::sleep(Duration::from_millis(400)).await;
        tripped.store(true, Ordering::SeqCst);
        let _ = mgr.stop().await;

        let start_res = start_handle.await.unwrap();
        assert!(start_res.is_err(), "G86 VIOLATION: slow start succeeded despite Kill Switch!");
        assert!(!mgr.status_async().await.running);
        assert!(guard.active_ports().is_empty());
        assert!(!data_dir.join("ide").join("code-server.yaml").exists());
        if let Ok(pid_txt) = std::fs::read_to_string(&detached_pid_file)
            && let Ok(pid) = pid_txt.trim().parse::<u32>()
        {
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(!pid_is_alive(pid), "G86/G87 VIOLATION: detached process survived mid-start kill!");
        }

        // 2. Starting while Kill Switch is STILL tripped MUST be refused immediately!
        let refused = mgr.start(&ws_dir.display().to_string()).await;
        assert!(
            refused.unwrap_err().to_string().contains("KILL_SWITCH_ACTIVE"),
            "G86 VIOLATION: start allowed while kill switch tripped!"
        );

        // 3. Untrip Kill Switch and fire TWO concurrent starts -> exactly ONE wins, second gets IDE_ALREADY_STARTING!
        tripped.store(false, Ordering::SeqCst);
        let fast_bin = tmp.join("fast-code-server.sh");
        write_fake_unix_code_server(&fast_bin, &argv_log, &env_log, None, 250, None);
        let mgr2 = IdeManager::new_with_binary_override(data_dir.clone(), guard.clone(), Some(fast_bin));
        let ws_a = ws_dir.display().to_string();
        let ws_b = ws_dir.display().to_string();
        let (r1, r2) = tokio::join!(mgr2.start(&ws_a), mgr2.start(&ws_b));
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1, "G86 VIOLATION: expected exactly 1 concurrent start winner, got r1={:?}, r2={:?}", r1, r2);
        assert!(mgr2.status_async().await.running);
        let _ = mgr2.stop().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn g87_subreaper_kills_setsid_nohup_descendant_on_stop_sigkill_and_startup_cleanup() {
        let tmp = std::env::temp_dir().join(format!("bridge-ide-g87-{}", uuid::Uuid::new_v4()));
        let data_dir = tmp.join("data");
        let ws_dir = tmp.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();

        let bin = tmp.join("detached-code-server.sh");
        let argv_log = tmp.join("argv.log");
        let env_log = tmp.join("env.log");
        let pid_file = tmp.join("setsid-sleep.pid");
        write_fake_unix_code_server(&bin, &argv_log, &env_log, None, 0, Some(&pid_file));

        // 1. Explicit stop() MUST kill `setsid nohup sleep 9999`!
        let guard = IdeOriginGuard::new();
        let mgr = IdeManager::new_with_binary_override(data_dir.clone(), guard.clone(), Some(bin.clone()));
        let st = mgr.start(&ws_dir.display().to_string()).await.unwrap();
        assert!(st.running);
        let sleep_pid_1: u32 = std::fs::read_to_string(&pid_file).unwrap().trim().parse().unwrap();
        assert!(pid_is_alive(sleep_pid_1), "setsid nohup sleep 9999 should be alive before stop()");

        mgr.stop().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        if pid_is_alive(sleep_pid_1) {
            let stat = std::fs::read_to_string(format!("/proc/{}/stat", sleep_pid_1)).unwrap_or_default();
            let sup = find_supervisor_binary();
            panic!(
                "G87 VIOLATION: setsid nohup sleep 9999 (pid={}) survived stop()! sup={:?}, stat={:?}",
                sleep_pid_1, sup, stat
            );
        }
        assert!(!data_dir.join("ide").join("code-server.yaml").exists());

        // 2. Simulate Core dying by SIGKILL (`kill -9` on parent holding supervisor stdin pipe)!
        //    `uab-ide-supervisor` MUST detect death-pipe EOF, kill `setsid nohup sleep 9999`, AND wipe config/socket!
        let sup_bin = find_supervisor_binary().expect("uab-ide-supervisor binary must be built");
        let cfg_2 = tmp.join("sigkill-cs.yaml");
        let sock_2 = tmp.join("sigkill-cs.sock");
        let pf_2 = tmp.join("sigkill-sup.pid");
        let sleep_file_2 = tmp.join("sigkill-sleep.pid");
        write_fake_unix_code_server(&bin, &argv_log, &env_log, None, 0, Some(&sleep_file_2));
        write_file_0600(&cfg_2, b"hashed-password: deadbeef\n").unwrap();

        // Spawn a mock Core parent bash process that opens a pipe to `uab-ide-supervisor` and sleeps
        let mut fake_core = Command::new("bash")
            .args([
                "-c",
                &format!(
                    "exec 3> >(\"{sup}\" --config \"{cfg}\" --socket \"{sock}\" --pidfile \"{pf}\" -- \"{bin}\" --socket \"{sock}\"); sleep 60",
                    sup = sup_bin.display(),
                    cfg = cfg_2.display(),
                    sock = sock_2.display(),
                    pf = pf_2.display(),
                    bin = bin.display(),
                ),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let fake_core_pid = fake_core.id().unwrap();

        // Wait until the `setsid nohup sleep 9999` PID file AND Unix socket appear
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < wait_deadline {
            if sleep_file_2.exists() && tokio::net::UnixStream::connect(&sock_2).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let sleep_pid_2: u32 = std::fs::read_to_string(&sleep_file_2)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(pid_is_alive(sleep_pid_2), "setsid nohup sleep 9999 should be alive before Core SIGKILL");

        // Send SIGKILL (`kill -9`) to mock Core!
        unsafe {
            libc::kill(fake_core_pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = fake_core.wait().await;

        // Wait up to 2s for `uab-ide-supervisor` to catch death-pipe EOF & kill `setsid nohup sleep 9999`!
        let dead_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < dead_deadline {
            if !pid_is_alive(sleep_pid_2) && !cfg_2.exists() && !sock_2.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !pid_is_alive(sleep_pid_2),
            "G87 VIOLATION: setsid nohup sleep 9999 survived Core SIGKILL!"
        );
        assert!(!cfg_2.exists(), "G87 VIOLATION: code-server.yaml survived Core SIGKILL!");
        assert!(!sock_2.exists(), "G87 VIOLATION: code-server.sock survived Core SIGKILL!");

        // 3. Startup cleanup wipes leftover stale artifacts when Core boots!
        let stale_dir = tmp.join("stale-data").join("ide");
        std::fs::create_dir_all(&stale_dir).unwrap();
        std::fs::write(stale_dir.join("code-server.yaml"), b"stale").unwrap();
        std::fs::write(stale_dir.join("code-server.sock"), b"stale").unwrap();
        let _fresh_mgr = IdeManager::new(tmp.join("stale-data"), IdeOriginGuard::new());
        assert!(!stale_dir.join("code-server.yaml").exists());
        assert!(!stale_dir.join("code-server.sock").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
