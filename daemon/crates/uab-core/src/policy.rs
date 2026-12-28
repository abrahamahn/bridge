use crate::security::{parse_safe_http_url, sha256_hex};
use crate::store::Store;
use crate::types::{AgentSession, KillSwitchSnapshot, PermissionMode, SessionStatus};
use chrono::Utc;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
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
        // G130: `send_replace` unconditionally updates the stored watch value even when there
        // are 0 active receivers (unlike `send`, which fails silently and leaves stale state!).
        self.tx.send_replace(true);
        g.clone()
    }

    pub fn reset(&self) -> KillSwitchSnapshot {
        let mut g = self.inner.lock().expect("kill switch lock poisoned");
        g.tripped = false;
        g.reason = None;
        g.updated_at = Some(Utc::now().to_rfc3339());
        // G130: Always clear the watch value even when 0 subscribers exist so subsequent
        // `os_shell_run` / task / chat calls do not inherit a stale `true`!
        self.tx.send_replace(false);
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

/// Canonicalizes a path strictly — even when the leaf does not exist yet OR passes through
/// dangling symlinks — by resolving the deepest symlink (`symlink_metadata` + `read_link`, up to
/// 16 hops) and canonicalizing the nearest existing ancestor (defeats symlink/junction escapes, §5.8 & G97).
fn canonicalize_strict(path: &Path) -> PathBuf {
    let mut current = normalize_lexical(path);
    for _ in 0..16 {
        if let Ok(canon) = std::fs::canonicalize(&current) {
            return canon;
        }
        let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cur = current.as_path();
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(cur) {
                if meta.file_type().is_symlink() {
                    if let Ok(link_target) = std::fs::read_link(cur) {
                        let base_dir = cur.parent().unwrap_or_else(|| Path::new("/"));
                        let mut next = if link_target.is_absolute() {
                            link_target
                        } else {
                            base_dir.join(link_target)
                        };
                        for part in missing_tail.into_iter().rev() {
                            next.push(part);
                        }
                        current = normalize_lexical(&next);
                        break;
                    }
                } else if cur.exists() {
                    let mut resolved =
                        std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
                    for part in missing_tail.into_iter().rev() {
                        resolved.push(part);
                    }
                    return resolved;
                }
            }
            let Some(name) = cur.file_name() else {
                return current;
            };
            missing_tail.push(name.to_os_string());
            let Some(parent) = cur.parent() else {
                return current;
            };
            cur = parent;
        }
    }
    current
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

/// G102: Normalizes slashes, lowercases, and strips Windows trailing dots/spaces on EVERY path
/// segment (preserving `.` / `..`) so paths like `.vscode./tasks.json`, `.git. /hooks/pre-commit`,
/// `.ssh./authorized_keys`, or `AGENTS.md.` cannot bypass directory or filename security checks.
fn normalize_path_for_security_checks(resolved: &Path) -> String {
    let raw = resolved
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        let cleaned = if seg == "." || seg == ".." {
            seg
        } else {
            seg.trim_end_matches(['.', ' '])
        };
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }
    format!("/{}", parts.join("/"))
}

/// S2: Unconditional filesystem hard denylist checked AFTER `canonicalize_strict` and BEFORE `allowed_paths`.
/// Applies even when a session has `allowed_paths: ["*"]` (protects Bridge data dir, browser profiles,
/// SSH/GPG/cloud keys, agent MCP configs, and OS credential stores).
pub fn check_fs_hard_denylist(
    resolved: &Path,
    protected_data_dir: Option<&Path>,
) -> Option<&'static str> {
    if let Some(data_dir) = protected_data_dir {
        let canon_data = canonicalize_strict(data_dir);
        if resolved.starts_with(&canon_data) {
            return Some("Bridge data directory");
        }
    }
    for env_key in ["BRIDGE_DATA_DIR", "UAB_DATA_DIR"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let canon_env = canonicalize_strict(Path::new(trimmed));
                if resolved.starts_with(&canon_env) {
                    return Some("Bridge data directory");
                }
            }
        }
    }

    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let home_path = PathBuf::from(home);
        let protected_home_entries: &[(&str, &str)] = &[
            (".uab", "Bridge data directory (~/.uab)"),
            (".bridge", "Bridge data directory (~/.bridge)"),
            (".aside", "Aside profile directory (~/.aside)"),
            (".ssh", "SSH key directory (~/.ssh)"),
            (".gnupg", "GPG keyring (~/.gnupg)"),
            (".aws", "AWS credentials (~/.aws)"),
            (".kube", "Kubernetes config (~/.kube)"),
            (".config/gh", "GitHub CLI credentials (~/.config/gh)"),
            (".config/gcloud", "Google Cloud credentials (~/.config/gcloud)"),
            (".azure", "Azure CLI credentials (~/.azure)"),
            (".cargo/credentials.toml", "Cargo registry credentials"),
            (".cargo/credentials", "Cargo registry credentials"),
            (".pypirc", "PyPI credentials (~/.pypirc)"),
            (".bash_history", "Shell history (~/.bash_history)"),
            (".zsh_history", "Shell history (~/.zsh_history)"),
            (".mozilla/firefox", "Firefox profile directory"),
            (".vscode/globalStorage", "VS Code globalStorage secrets"),
            (".cursor/globalStorage", "Cursor globalStorage secrets"),
            (".claude.json", "Claude Code MCP config (~/.claude.json)"),
            (".claude", "Claude Code config directory (~/.claude)"),
            (".codex", "Codex config directory (~/.codex)"),
            (".cursor", "Cursor config directory (~/.cursor)"),
            (".gemini", "Gemini/Antigravity config directory (~/.gemini)"),
            (".netrc", "Credentials file (~/.netrc)"),
            (".npmrc", "NPM auth config (~/.npmrc)"),
            (".git-credentials", "Git credentials (~/.git-credentials)"),
            (".docker/config.json", "Docker auth config (~/.docker/config.json)"),
            (".local/share/keyrings", "OS keyring (~/.local/share/keyrings)"),
            (".config/google-chrome", "Chrome profile directory"),
            (".config/chromium", "Chromium profile directory"),
            (".config/microsoft-edge", "Edge profile directory"),
            (".config/BraveSoftware", "Brave profile directory"),
            (".config/code-server", "Embedded IDE code-server config (~/.config/code-server)"),
            (".local/share/code-server", "Embedded IDE code-server data (~/.local/share/code-server)"),
        ];
        for (rel, label) in protected_home_entries {
            let target = canonicalize_strict(&home_path.join(rel));
            if resolved.starts_with(&target) {
                return Some(label);
            }
        }
    }

    // Normalize slashes + lowercase + strip Windows trailing dots/spaces on every segment (G102)
    let norm = normalize_path_for_security_checks(resolved);

    let blocked_subpaths: &[(&str, &str)] = &[
        ("/.uab/", "Bridge data directory"),
        ("/.bridge/", "Bridge data directory"),
        ("/.aside/", "Aside profile directory"),
        ("/.ssh/", "SSH credentials"),
        ("/.gnupg/", "GPG keyring"),
        ("/.aws/", "AWS credentials"),
        ("/.kube/", "Kubernetes config"),
        ("/.config/gh/", "GitHub CLI credentials"),
        ("/.config/gcloud/", "Google Cloud credentials"),
        ("/.azure/", "Azure CLI credentials"),
        ("/.cargo/credentials", "Cargo registry credentials"),
        ("/.pypirc", "PyPI credentials"),
        ("/.bash_history", "Shell history"),
        ("/.zsh_history", "Shell history"),
        ("/.mozilla/firefox/", "Firefox browser profile"),
        ("/mozilla/firefox/profiles", "Firefox browser profile"),
        ("/code/user/globalstorage", "VS Code globalStorage secrets"),
        ("/cursor/user/globalstorage", "Cursor globalStorage secrets"),
        ("/.vscode/globalstorage", "VS Code globalStorage secrets"),
        ("/.cursor/globalstorage", "Cursor globalStorage secrets"),
        ("/.claude/", "Claude config directory"),
        ("/.codex/", "Codex config directory"),
        ("/.cursor/", "Cursor config directory"),
        ("/.gemini/", "Gemini/Antigravity config directory"),
        ("/.claude.json", "Claude MCP config"),
        ("/.npmrc", "NPM auth config"),
        ("/.git-credentials", "Git credentials"),
        ("/.netrc", "Netrc credentials"),
        ("/.docker/config.json", "Docker auth config"),
        ("/google/chrome/user data", "Chrome browser profile"),
        ("/microsoft/edge/user data", "Edge browser profile"),
        ("/bravesoftware/brave-browser/user data", "Brave browser profile"),
        ("/bridge/user data", "Bridge Desktop browser profile"),
        ("/.config/google-chrome/", "Chrome browser profile"),
        ("/.config/chromium/", "Chromium browser profile"),
        ("/.config/microsoft-edge/", "Edge browser profile"),
        ("/.config/bravesoftware/", "Brave browser profile"),
        ("/appdata/local/google/chrome", "Chrome browser profile"),
        ("/appdata/local/microsoft/edge", "Edge browser profile"),
        ("/appdata/local/chromium", "Chromium browser profile"),
        ("/appdata/local/bridge", "Bridge Desktop browser profile"),
        ("/appdata/local/aside", "Aside browser profile"),
        ("/appdata/roaming/microsoft/credentials", "Windows Credential Store"),
        ("/appdata/local/microsoft/credentials", "Windows Credential Store"),
        ("/appdata/roaming/microsoft/protect", "Windows DPAPI Protect store"),
        ("/appdata/roaming/microsoft/vault", "Windows Vault"),
        ("/appdata/local/microsoft/vault", "Windows Vault"),
        ("/library/application support/google/chrome", "Chrome browser profile"),
        ("/library/application support/microsoft edge", "Edge browser profile"),
        ("/library/application support/bridge", "Bridge Desktop browser profile"),
        ("/library/keychains", "macOS Keychain"),
        ("/bridge-cef", "Bridge CEF profile"),
        ("/bridgeshell", "Bridge Shell profile"),
        ("/cef_cache", "CEF profile cache"),
        ("/microsoft/credentials", "Windows Credential Store"),
        ("/microsoft/vault", "Windows Vault"),
        ("/microsoft/protect", "Windows DPAPI Protect store"),
        ("/windows/system32/config/sam", "Windows SAM hive"),
        ("/windows/system32/config/security", "Windows SECURITY hive"),
        ("/.local/share/keyrings", "Linux OS keyring"),
        ("/.config/code-server/", "Embedded IDE code-server config"),
        ("/.local/share/code-server/", "Embedded IDE code-server data"),
    ];
    for (pat, label) in blocked_subpaths {
        let dir_only = pat.trim_end_matches('/');
        if norm.contains(pat) || norm.ends_with(dir_only) {
            return Some(label);
        }
    }

    // Exact sensitive filenames (covers Windows-side /mnt/c/Users/*/.npmrc, trailing dots, etc.)
    let lower_fname = norm.rsplit('/').next().unwrap_or("");
    if !lower_fname.is_empty()
        && matches!(
            lower_fname,
            "vault.key"
                | "vault.enc"
                | "admin.token"
                | "uab.db"
                | "bridge.db"
                | "code-server.yaml"
                | "ide-password"
                | ".claude.json"
                | ".npmrc"
                | ".git-credentials"
                | ".netrc"
                | "shadow"
                | "gshadow"
        )
    {
        if matches!(lower_fname, "shadow" | "gshadow") {
            if norm.starts_with("/etc/") {
                return Some("OS shadow password file");
            }
        } else {
            return Some("Bridge/Agent protected secret or config file");
        }
    }

    None
}

/// G97 + G102: Classifies whether writing `content` to canonicalized `resolved` writes a file that
/// can automatically execute code (when opened in an IDE, run by git, loaded by a shell/direnv/mise,
/// built/linted/tested by Cargo/npm/Vite/ESLint/PostCSS/Jest/Python/Nix/Make, or picked up by CI)
/// OR steer/hijack coding agents (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, etc.).
///
/// Any match ALWAYS requires explicit single-use desktop human approval in EVERY permission mode
/// (including `Auto`, even when `allow_os_shell == false`).
pub fn classify_code_exec_write_path(resolved: &Path, content: &str) -> Option<&'static str> {
    // G102: Strip trailing dots/spaces on EVERY path segment (`.vscode./tasks.json` -> `/.vscode/tasks.json`)!
    let norm = normalize_path_for_security_checks(resolved);
    let fname = norm.rsplit('/').next().unwrap_or("");

    // 1. Git hooks & repo configuration (executes automatically on git status/checkout/commit/pull)
    if norm.contains("/.git/hooks/") || norm.ends_with("/.git/hooks") {
        return Some("Git hook (.git/hooks/*) runs automatically on git commands");
    }
    if norm.ends_with("/.git/config") || fname == ".gitconfig" {
        return Some("Git config (.git/config) can configure executable hooks, fsmonitor, or sshCommand");
    }
    if fname == ".gitmodules" {
        return Some("Git submodules config (.gitmodules)");
    }
    if norm.contains("/.githooks/") || norm.ends_with("/.githooks") {
        return Some("Git hooks directory (.githooks/*)");
    }
    if norm.contains("/.husky/") || norm.ends_with("/.husky") {
        return Some("Husky git hook (.husky/*) runs automatically on git commands");
    }
    if matches!(
        fname,
        ".pre-commit-config.yaml"
            | ".pre-commit-config.yml"
            | "lefthook.yml"
            | "lefthook.yaml"
            | ".lefthook.yml"
            | ".lefthook.yaml"
            | "lefthook-local.yml"
            | "lefthook-local.yaml"
    ) {
        return Some("Git pre-commit hook configuration");
    }

    // 2. IDE / editor workspace configurations (tasks, settings, launch, MCP servers, devcontainers)
    if norm.contains("/.vscode/") || norm.ends_with("/.vscode") {
        return Some("VS Code workspace config (.vscode/*) can run tasks, terminals, or extensions");
    }
    if fname.ends_with(".code-workspace") {
        return Some("VS Code workspace file (*.code-workspace) can define tasks and settings");
    }
    if norm.contains("/.idea/") || norm.ends_with("/.idea") {
        return Some("JetBrains IDE config (.idea/*) can define executable run configs or watchers");
    }
    if norm.contains("/.devcontainer/") || norm.ends_with("/.devcontainer") {
        return Some("Dev Container config (.devcontainer/*) can run lifecycle commands");
    }
    if matches!(
        fname,
        ".vimrc" | ".exrc" | ".nvimrc" | ".nvim.lua" | ".emacs" | ".dir-locals.el"
    ) {
        return Some("Editor startup/directory-local config can execute code on file open");
    }

    // 3. Shell / direnv / desktop / service autostart files
    if matches!(fname, ".envrc" | ".envrc.local") {
        return Some("direnv file (.envrc) runs shell code automatically on cd");
    }
    if matches!(
        fname,
        ".bashrc"
            | ".bash_profile"
            | ".bash_login"
            | ".bash_logout"
            | ".profile"
            | ".zshrc"
            | ".zshenv"
            | ".zprofile"
            | ".zlogin"
            | ".kshrc"
            | ".cshrc"
            | ".tcshrc"
            | "config.fish"
            | "profile.ps1"
            | "microsoft.powershell_profile.ps1"
    ) {
        return Some("Shell startup dotfile runs automatically when a terminal opens");
    }
    if norm.contains("/.config/autostart/")
        || norm.contains("/.config/systemd/user/")
        || norm.contains("/.local/share/applications/")
        || norm.contains("/library/launchagents/")
        || norm.contains("/library/launchdaemons/")
        || norm.contains("/start menu/programs/startup/")
    {
        return Some("OS autostart / launcher configuration");
    }

    // 4. CI/CD workflows & GitHub Actions
    if norm.contains("/.github/workflows/")
        || norm.contains("/.github/actions/")
        || norm.contains("/.circleci/")
        || norm.contains("/.buildkite/")
    {
        return Some("CI/CD workflow definition executes code in automation");
    }
    if matches!(
        fname,
        ".gitlab-ci.yml"
            | ".gitlab-ci.yaml"
            | "azure-pipelines.yml"
            | "azure-pipelines.yaml"
            | "jenkinsfile"
    ) || fname.starts_with("jenkinsfile.")
    {
        return Some("CI/CD pipeline file executes code in automation");
    }

    // 5. Package manager, MCP & toolchain configs
    if norm.ends_with("/.cargo/config") || norm.ends_with("/.cargo/config.toml") {
        return Some("Cargo config (.cargo/config.toml) can override rustc/runner commands");
    }
    if matches!(
        fname,
        ".npmrc"
            | ".yarnrc"
            | ".yarnrc.yml"
            | ".yarnrc.yaml"
            | ".pnpmfile.cjs"
            | "pnpmfile.cjs"
            | ".pnpmfile.mjs"
            | "pnpmfile.mjs"
            | ".bowerrc"
            | ".pypirc"
            | "pip.conf"
            | "pip.ini"
            | ".mcp.json"
            | "mcp.json"
    ) {
        return Some("Package manager or MCP config can execute commands or redirect registries");
    }

    // 6. Build scripts, task runners, JS/TS tool configs, Python startup hooks, Nix/mise & container manifests
    if norm.contains("/.mise/") || norm.contains("/.config/mise/") {
        return Some("mise toolchain/task config (.mise/*) can execute hooks and commands");
    }
    if matches!(
        fname,
        "makefile"
            | "gnumakefile"
            | "bsdmakefile"
            | "justfile"
            | ".justfile"
            | "taskfile.yml"
            | "taskfile.yaml"
            | "rakefile"
            | "gruntfile.js"
            | "gulpfile.js"
            | "fabfile.py"
            | "noxfile.py"
            | "tasks.py"
            | "dodo.py"
            | "sitecustomize.py"
            | "usercustomize.py"
            | "procfile"
            | "build.rs"
            | "setup.py"
            | "pyproject.toml"
            | "conftest.py"
            | "cmakelists.txt"
            | "meson.build"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
            | "pom.xml"
            | "build.sbt"
            | "build.zig"
            | "build"
            | "build.bazel"
            | "workspace"
            | "workspace.bazel"
            | "module.bazel"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
            | ".mise.toml"
            | "mise.toml"
            | ".mise.local.toml"
            | "mise.local.toml"
            | ".tool-versions"
            | "flake.nix"
            | "default.nix"
            | "shell.nix"
            | "devenv.nix"
            | "devbox.json"
            | ".direnvrc"
            | "direnvrc"
            | "earthfile"
            | "tiltfile"
            | "vagrantfile"
            | "brewfile"
            | "gemfile"
            | "guardfile"
            | "podfile"
            | "fastfile"
            | "appfile"
            | "mix.exs"
            | "rebar.config"
            | ".eslintrc"
            | ".postcssrc"
            | ".babelrc"
    ) || fname.starts_with("dockerfile.")
        || fname.ends_with(".dockerfile")
        || fname.ends_with(".pth")
        || fname.starts_with("vite.config.")
        || fname.starts_with("vitest.config.")
        || fname.starts_with("eslint.config.")
        || fname.starts_with(".eslintrc.")
        || fname.starts_with("postcss.config.")
        || fname.starts_with(".postcssrc.")
        || fname.starts_with("jest.config.")
        || fname.starts_with("jest.setup.")
        || fname.starts_with("webpack.config.")
        || fname.starts_with("rollup.config.")
        || fname.starts_with("rspack.config.")
        || fname.starts_with("tsup.config.")
        || fname.starts_with("esbuild.config.")
        || fname.starts_with("parcel.config.")
        || fname.starts_with("babel.config.")
        || fname.starts_with(".babelrc.")
        || fname.starts_with("tailwind.config.")
        || fname.starts_with("uno.config.")
        || fname.starts_with("windi.config.")
        || fname.starts_with("next.config.")
        || fname.starts_with("nuxt.config.")
        || fname.starts_with("astro.config.")
        || fname.starts_with("svelte.config.")
        || fname.starts_with("remix.config.")
        || fname.starts_with("gatsby-config.")
        || fname.starts_with("gatsby-node.")
        || fname.starts_with("metro.config.")
        || fname.starts_with("expo.config.")
        || fname.starts_with("playwright.config.")
        || fname.starts_with("cypress.config.")
        || fname.starts_with("karma.config.")
        || fname.starts_with("mocha.config.")
        || fname.starts_with(".mocharc.")
        || fname.starts_with("prettier.config.")
        || fname.starts_with("stylelint.config.")
        || fname.starts_with("commitlint.config.")
        || fname.starts_with("lint-staged.config.")
        || fname.starts_with("knip.config.")
        || matches!(
            fname,
            ".prettierrc.js"
                | ".prettierrc.cjs"
                | ".prettierrc.mjs"
                | ".stylelintrc.js"
                | ".stylelintrc.cjs"
                | ".stylelintrc.mjs"
                | ".lintstagedrc.js"
                | ".lintstagedrc.cjs"
                | ".lintstagedrc.mjs"
        )
    {
        return Some("Build script, tool/linter/bundler config, Python startup hook, or toolchain file can execute arbitrary code");
    }

    // 6b. G102: Agent-steering / AI instruction files (can hijack other coding agents opening this workspace)
    if norm.contains("/.claude/")
        || norm.contains("/.cursor/")
        || norm.contains("/.windsurf/")
        || norm.contains("/.clinerules/")
        || norm.contains("/.codex/")
        || norm.contains("/.gemini/")
        || norm.contains("/.antigravity/")
        || norm.contains("/.github/instructions/")
        || norm.contains("/.github/prompts/")
        || norm.ends_with("/.github/copilot-instructions.md")
        || matches!(
            fname,
            "agents.md"
                | "agent.md"
                | "claude.md"
                | "claude.local.md"
                | "gemini.md"
                | "copilot-instructions.md"
                | ".cursorrules"
                | ".windsurfrules"
                | ".clinerules"
                | ".roorules"
                | ".aider.conf.yml"
                | ".aider.conf.yaml"
        )
    {
        return Some("Agent instruction file can steer or hijack coding agents opening this workspace");
    }

    // 7. `package.json` / `composer.json`: gate whenever defining executable scripts/hooks/bin OR if JSON is unparseable (fail-closed)
    if fname == "package.json" || fname == "composer.json" {
        match serde_json::from_str::<Value>(content) {
            Ok(Value::Object(map)) => {
                let exec_keys = [
                    "scripts",
                    "bin",
                    "husky",
                    "lint-staged",
                    "simple-git-hooks",
                    "wireit",
                    "plugins",
                ];
                let has_exec = exec_keys.iter().any(|k| match map.get(*k) {
                    Some(Value::Object(obj)) => !obj.is_empty(),
                    Some(Value::Array(arr)) => !arr.is_empty(),
                    Some(Value::String(s)) => !s.trim().is_empty(),
                    Some(Value::Null) | None => false,
                    Some(_) => true,
                });
                if has_exec {
                    return Some("Package manifest defines executable scripts, plugins, or hooks");
                }
            }
            _ => {
                return Some("Package manifest has invalid or non-object JSON (fail-closed)");
            }
        }
    }

    // 8. `Cargo.toml`: gate if configuring a custom build script (`build = ...`) or proc-macro
    if fname == "cargo.toml" {
        let low = content.to_ascii_lowercase();
        let has_build_override = low.lines().any(|line| {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = trimmed.strip_prefix("build") {
                let r = rest.trim_start();
                if let Some(val) = r.strip_prefix('=') {
                    let v = val.trim();
                    return v != "false";
                }
            }
            if let Some(rest) = trimmed.strip_prefix("proc-macro") {
                let r = rest.trim_start();
                if let Some(val) = r.strip_prefix('=') {
                    return val.trim() == "true";
                }
            }
            false
        });
        if has_build_override {
            return Some("Cargo.toml configures a build script or proc-macro");
        }
    }

    None
}

type ApprovedShellOnceMap = Arc<Mutex<HashMap<(String, String), (String, i64)>>>;

type ApprovedMcpOnceKey = (String, String, String, String, String);
type ApprovedMcpOnceMap = Arc<Mutex<HashMap<ApprovedMcpOnceKey, (String, i64)>>>;

fn canonicalize_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k.clone(), canonicalize_json_value(val));
            }
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

#[derive(Clone)]
pub struct PolicyEngine {
    store: Store,
    kill_switch: KillSwitch,
    protected_data_dir: Option<PathBuf>,
    /// S1: Single-use exact byte-for-byte shell approvals granted by human operator
    /// (`(session_id, exact_command) -> (approval_id, expires_at_unix)`).
    approved_shell_once: ApprovedShellOnceMap,
    /// G18: Single-use exact external MCP tool approvals bound to
    /// `(session_id, connector_name, tool_name, pin_schema_hash, canonical_args_sha256)`.
    approved_mcp_once: ApprovedMcpOnceMap,
    /// R16: Tracks most recent `os_win_focus` timestamp (unix secs) to block synthetic self-approval clicks.
    recent_os_win_ts: Arc<Mutex<HashMap<String, i64>>>,
}

impl PolicyEngine {
    pub fn new(store: Store, kill_switch: KillSwitch) -> Self {
        Self {
            store,
            kill_switch,
            protected_data_dir: None,
            approved_shell_once: Arc::new(Mutex::new(HashMap::new())),
            approved_mcp_once: Arc::new(Mutex::new(HashMap::new())),
            recent_os_win_ts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_protected_data_dir(mut self, dir: PathBuf) -> Self {
        self.protected_data_dir = Some(dir);
        self
    }

    /// S2: Returns `true` if `path` (after strict symlink/parent canonicalization) hits the
    /// unconditional filesystem hard denylist (used to filter `os_fs_list` / `os_fs_search` entries).
    pub fn is_path_hard_denied(&self, path: &Path) -> bool {
        let resolved = canonicalize_strict(path);
        check_fs_hard_denylist(&resolved, self.protected_data_dir.as_deref()).is_some()
    }

    /// S1: Grants a single-use human approval for an EXACT byte-for-byte shell command (valid 120s).
    pub fn grant_shell_once(&self, session_id: &str, command: &str) {
        self.grant_shell_once_with_approval(session_id, command, "operator_manual");
    }

    pub fn grant_shell_once_with_approval(
        &self,
        session_id: &str,
        command: &str,
        approval_id: &str,
    ) {
        let now = Utc::now().timestamp();
        let mut map = self.approved_shell_once.lock().unwrap();
        map.retain(|_, (_, exp)| *exp > now);
        map.insert(
            (session_id.to_string(), command.to_string()),
            (approval_id.to_string(), now + 120),
        );
    }

    fn consume_shell_once(&self, session_id: &str, command: &str) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut map = self.approved_shell_once.lock().unwrap();
        map.retain(|_, (_, exp)| *exp > now);
        map.remove(&(session_id.to_string(), command.to_string()))
            .and_then(|(apr_id, exp)| if exp > now { Some(apr_id) } else { None })
    }

    /// G18: Deterministic SHA-256 hash of canonicalized JSON arguments for single-use MCP approvals.
    pub fn canonical_mcp_args_hash(args: &Value) -> String {
        let canonical = canonicalize_json_value(args);
        sha256_hex(&canonical.to_string())
    }

    /// G18: Grants a single-use human approval tied to connector, tool, exact pin hash, and exact arguments.
    pub fn grant_mcp_once_with_approval(
        &self,
        session_id: &str,
        connector_name: &str,
        tool_name: &str,
        pin_schema_hash: &str,
        args_hash: &str,
        approval_id: &str,
    ) {
        let now = Utc::now().timestamp();
        let mut map = self.approved_mcp_once.lock().unwrap();
        map.retain(|_, (_, exp)| *exp > now);
        map.insert(
            (
                session_id.to_string(),
                connector_name.to_string(),
                tool_name.to_string(),
                pin_schema_hash.to_string(),
                args_hash.to_string(),
            ),
            (approval_id.to_string(), now + 120),
        );
    }

    /// G26: Non-consuming check for a valid single-use approval grant (consumed only once all gates pass).
    pub fn peek_mcp_once(
        &self,
        session_id: &str,
        connector_name: &str,
        tool_name: &str,
        pin_schema_hash: &str,
        args_hash: &str,
    ) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut map = self.approved_mcp_once.lock().unwrap();
        map.retain(|_, (_, exp)| *exp > now);
        map.get(&(
            session_id.to_string(),
            connector_name.to_string(),
            tool_name.to_string(),
            pin_schema_hash.to_string(),
            args_hash.to_string(),
        ))
        .and_then(|(apr_id, exp)| if *exp > now { Some(apr_id.clone()) } else { None })
    }

    /// G18: Atomically consumes a matching single-use external MCP approval (returns `approval_id`).
    pub fn consume_mcp_once(
        &self,
        session_id: &str,
        connector_name: &str,
        tool_name: &str,
        pin_schema_hash: &str,
        args_hash: &str,
    ) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut map = self.approved_mcp_once.lock().unwrap();
        map.retain(|_, (_, exp)| *exp > now);
        map.remove(&(
            session_id.to_string(),
            connector_name.to_string(),
            tool_name.to_string(),
            pin_schema_hash.to_string(),
            args_hash.to_string(),
        ))
        .and_then(|(apr_id, exp)| if exp > now { Some(apr_id) } else { None })
    }

    /// H-4: Revokes all unused shell and MCP single-use grants for a paused/stopped session.
    pub fn revoke_grants_for_session(&self, session_id: &str) {
        self.approved_shell_once
            .lock()
            .unwrap()
            .retain(|(sid, _), _| sid != session_id);
        self.approved_mcp_once
            .lock()
            .unwrap()
            .retain(|(sid, _, _, _, _), _| sid != session_id);
    }

    /// H-4: Revokes all unused shell and MCP single-use grants (e.g. on Global Kill Switch).
    pub fn revoke_all_grants(&self) {
        self.approved_shell_once.lock().unwrap().clear();
        self.approved_mcp_once.lock().unwrap().clear();
    }

    /// G127: Revokes all unused single-use grants for `(connector_name, tool_name)` immediately
    /// when a tool's description or schema changes.
    pub fn revoke_mcp_grants_for_tool(&self, connector_name: &str, tool_name: &str) -> usize {
        let mut map = self.approved_mcp_once.lock().unwrap();
        let before = map.len();
        map.retain(|(_, c, t, _, _), _| !(c == connector_name && t == tool_name));
        before - map.len()
    }

    /// R16: Records that a session just invoked OS desktop window automation (`os_win_focus`).
    pub fn record_os_win_activity(&self, session_id: &str) {
        let now = Utc::now().timestamp();
        let mut map = self.recent_os_win_ts.lock().unwrap();
        map.insert(session_id.to_string(), now);
    }

    /// R16: Returns true if any session (or a specific session) invoked `os_win_focus` within `window_secs`.
    pub fn is_os_win_recently_active(&self, session_id: Option<&str>, window_secs: i64) -> bool {
        let now = Utc::now().timestamp();
        let mut map = self.recent_os_win_ts.lock().unwrap();
        map.retain(|_, ts| now - *ts <= window_secs.max(1));
        match session_id {
            Some(sid) => map.contains_key(sid),
            None => !map.is_empty(),
        }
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

        if let Some(url) = target_url.filter(|u| !u.trim().is_empty())
            && !url_matches_allowed_sites(url, &session.allowed_sites) {
                let reason = format!(
                    "Site \"{}\" is outside session \"{}\"'s allowed_sites",
                    url, session.name
                );
                self.audit_deny(Some(&session.id), Some(tool_name), &reason);
                return Err(PolicyError::ScopeDenied(reason));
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

        // S2: Hard denylist ALWAYS runs after canonicalization and BEFORE allowed_paths (even for "*")!
        if let Some(protected_label) =
            check_fs_hard_denylist(&resolved_target, self.protected_data_dir.as_deref())
        {
            let reason = format!(
                "FS_HARD_DENYLIST: Access to {} (\"{}\") is unconditionally denied by Bridge OS policy (S2).",
                protected_label,
                resolved_target.display()
            );
            self.audit_deny(Some(&session.id), Some(tool_name), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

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
        dry_run: bool,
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

        // UX safety guard ONLY — NOT a security boundary (see S1 security ledger).
        // The actual security boundary is the Class-X per-command human approval gate below.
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
        let cmd_hash = sha256_hex(command);
        let cmd_hash_short = &cmd_hash[..12.min(cmd_hash.len())];
        if dangerous.iter().any(|pat| lower.contains(pat)) {
            let reason = format!(
                "Command blocked by UX safety guard (cmdHash={})",
                cmd_hash_short
            );
            self.audit_deny(Some(&session.id), Some("os_shell_run"), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

        if session.permission_mode == PermissionMode::Guard {
            let reason = format!(
                "Session \"{}\" is in Guard (read-only) mode; \"os_shell_run\" is blocked",
                session.name
            );
            self.audit_deny(Some(&session.id), Some("os_shell_run"), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }

        // Dry-run preview does not spawn a process; allow previewing in Ask/Auto.
        if dry_run {
            return Ok(());
        }

        // S1 (High): In v1, os_shell_run executes as the same OS user as Bridge Core, so it is ALWAYS
        // Class X — requiring an exact byte-for-byte per-command human approval card in EVERY mode, including Auto!
        if let Some(apr_id) = self.consume_shell_once(&session.id, command) {
            let _ = self.store.record_audit(
                "shell_approved_executed",
                Some(&session.id),
                Some("os_shell_run"),
                true,
                &format!("Consumed single-use shell grant approvalId={}", apr_id),
            );
            return Ok(());
        }

        // G133: Keep audit & error text free of raw command secrets (redacted details live on the approval card).
        let audit_msg = format!(
            "OS_SHELL_APPROVAL_REQUIRED: os_shell_run requires per-command human approval in mode {} (cmdHash={})",
            session.permission_mode.as_str(),
            cmd_hash_short
        );
        self.audit_deny(Some(&session.id), Some("os_shell_run"), &audit_msg);
        Err(PolicyError::ApprovalRequired(audit_msg))
    }

    /// R16: Blocks OS window automation from targeting Bridge's own UI or approval dialogs.
    pub fn authorize_win_focus_target(
        &self,
        session: &AgentSession,
        title_contains: &str,
    ) -> Result<(), PolicyError> {
        self.authorize_windows(session, "os_win_focus", true)?;
        let lower = title_contains.trim().to_ascii_lowercase();
        let forbidden = [
            "bridge",
            "control center",
            "approval",
            "uab",
            "aside",
            "ide.localhost",
            "code-server",
            "127.0.0.1:4890",
            "127.0.0.1:4789",
            "localhost:4890",
            "localhost:4789",
        ];
        if lower.is_empty() || forbidden.iter().any(|f| lower.contains(f)) {
            let reason = format!(
                "R16_SELF_APPROVAL_BLOCKED: Agents may not focus or automate Bridge/Approval UI windows (requested \"{}\").",
                title_contains
            );
            self.audit_deny(Some(&session.id), Some("os_win_focus"), &reason);
            return Err(PolicyError::ScopeDenied(reason));
        }
        Ok(())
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
