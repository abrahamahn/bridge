use crate::security::extract_origin;
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use chrono::Utc;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("VAULT_NOT_FOUND: credential \"{0}\" not found in vault")]
    NotFound(String),
    #[error("VAULT_ORIGIN_MISMATCH: refused to fill credential \"{name}\" bound to {expected} on mismatched origin {actual}")]
    OriginMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    #[error("VAULT_INVALID_ORIGIN: invalid origin URL \"{0}\"")]
    InvalidOrigin(String),
    #[error("VAULT_DUPLICATE_NAME: credential \"{name}\" already exists for {existing_origin}; confirm overwrite to replace it")]
    DuplicateName {
        name: String,
        existing_origin: String,
    },
}

/// Public credential metadata (NEVER contains the secret password/token).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultCredentialMeta {
    pub id: String,
    pub name: String,
    pub origin: String,
    pub username: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCredential {
    meta: VaultCredentialMeta,
    secret: String,
}

/// N5: Reports which backend protects the Blind Vault's 32-byte ChaCha20 master key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKeyBackend {
    WindowsDpapi,
    MacosKeychain,
    LinuxSecretService,
    File0600,
    InMemory,
}

impl VaultKeyBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WindowsDpapi => "windows_dpapi",
            Self::MacosKeychain => "macos_keychain",
            Self::LinuxSecretService => "linux_secret_service",
            Self::File0600 => "file_0600",
            Self::InMemory => "in_memory",
        }
    }
}

/// Blind Credential Vault (S2 §5.5 / R7 BioShocking / N5 OS Keychain defense):
/// - Stores credentials bound to exact origins (`https://host[:port]`).
/// - Master key is protected via OS keychain / Windows DPAPI when available (falling back to 0600 keyfile in headless CI).
/// - Secrets are encrypted with ChaCha20-Poly1305 and NEVER exposed via MCP outputs, API lists, audit logs, or replays.
/// - Strictly verifies origin equality before filling to block phishing / "game" framing attacks.
#[derive(Clone)]
pub struct BlindVault {
    entries: Arc<Mutex<HashMap<String, StoredCredential>>>,
    vault_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    key_backend: Arc<Mutex<VaultKeyBackend>>,
    cached_key: Arc<Mutex<Option<[u8; 32]>>>,
    ephemeral_key: [u8; 32],
}

impl Default for BlindVault {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl BlindVault {
    fn random_key() -> [u8; 32] {
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .expect("system CSPRNG failed generating vault key");
        key
    }

    /// RP1-2: Derives a domain-separated 32-byte replay subkey via HKDF-SHA256 (`info = "bridge-replay-v1"`),
    /// keeping credential encryption keys cryptographically isolated from replay frame keys.
    fn derive_replay_subkey(master_key: &[u8; 32]) -> Result<[u8; 32]> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"bridge-vault-hkdf-v1");
        let prk = salt.extract(master_key);
        let okm = prk
            .expand(&[b"bridge-replay-v1"], hkdf::HKDF_SHA256)
            .map_err(|_| anyhow!("HKDF expand failed"))?;
        let mut out = [0u8; 32];
        okm.fill(&mut out)
            .map_err(|_| anyhow!("HKDF fill failed"))?;
        Ok(out)
    }

    fn resolve_master_key(&self) -> Result<[u8; 32]> {
        if self.key_path.is_none() {
            return Ok(self.ephemeral_key);
        }
        if let Some(k) = *self.cached_key.lock().unwrap() {
            return Ok(k);
        }
        let loaded = self.load_or_create_key()?;
        *self.cached_key.lock().unwrap() = Some(loaded);
        Ok(loaded)
    }

    pub fn in_memory() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            vault_path: None,
            key_path: None,
            key_backend: Arc::new(Mutex::new(VaultKeyBackend::InMemory)),
            cached_key: Arc::new(Mutex::new(None)),
            ephemeral_key: Self::random_key(),
        }
    }

    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let vault_path = data_dir.join("vault.enc");
        let key_path = data_dir.join("vault.key");
        let vault = Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            vault_path: Some(vault_path),
            key_path: Some(key_path),
            key_backend: Arc::new(Mutex::new(VaultKeyBackend::File0600)),
            cached_key: Arc::new(Mutex::new(None)),
            ephemeral_key: Self::random_key(),
        };
        vault.load_from_disk()?;
        Ok(vault)
    }

    pub fn key_backend_name(&self) -> &'static str {
        self.key_backend.lock().unwrap().as_str()
    }

    /// N5: Attempts to read the 32-byte master key from native OS Keychain / DPAPI (when not disabled by CI/tests).
    fn try_load_os_keychain(&self, data_dir: &Path) -> Option<([u8; 32], VaultKeyBackend)> {
        if std::env::var("BRIDGE_VAULT_FORCE_FILE").ok().as_deref() == Some("1") {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            let dpapi_path = data_dir.join("vault.dpapi");
            if dpapi_path.exists() {
                if let Ok(b64_blob) = std::fs::read_to_string(&dpapi_path) {
                    let ps = "Add-Type -AssemblyName System.Security; \
                         $enc = [Convert]::FromBase64String($env:UAB_DPAPI_IN); \
                         $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); \
                         [Convert]::ToBase64String($dec)";
                    if let Ok(out) = std::process::Command::new("powershell.exe")
                        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                        .env("UAB_DPAPI_IN", b64_blob.trim())
                        .output()
                        && out.status.success()
                        && let Ok(decoded) = base64::engine::general_purpose::STANDARD
                            .decode(String::from_utf8_lossy(&out.stdout).trim())
                        && decoded.len() == 32
                    {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&decoded);
                        return Some((k, VaultKeyBackend::WindowsDpapi));
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = data_dir;
            if let Ok(out) = std::process::Command::new("security")
                .args(["find-generic-password", "-s", "bridge-core-vault", "-a", "master-key", "-w"])
                .output()
                && out.status.success()
                && let Ok(decoded) = base64::engine::general_purpose::STANDARD
                    .decode(String::from_utf8_lossy(&out.stdout).trim())
                && decoded.len() == 32
            {
                let mut k = [0u8; 32];
                k.copy_from_slice(&decoded);
                return Some((k, VaultKeyBackend::MacosKeychain));
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = data_dir;
            // Only probe libsecret when a desktop D-Bus session bus is active (fast & clean in headless CI/WSL)
            if std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .is_some()
                && let Ok(out) = std::process::Command::new("secret-tool")
                    .args(["lookup", "service", "bridge-core-vault", "account", "master-key"])
                    .output()
                && out.status.success()
                && let Ok(decoded) = base64::engine::general_purpose::STANDARD
                    .decode(String::from_utf8_lossy(&out.stdout).trim())
                && decoded.len() == 32
            {
                let mut k = [0u8; 32];
                k.copy_from_slice(&decoded);
                return Some((k, VaultKeyBackend::LinuxSecretService));
            }
        }
        None
    }

    /// N5: Attempts to persist a newly generated 32-byte master key into native OS Keychain / DPAPI.
    fn try_store_os_keychain(&self, data_dir: &Path, key: &[u8; 32]) -> Option<VaultKeyBackend> {
        if std::env::var("BRIDGE_VAULT_FORCE_FILE").ok().as_deref() == Some("1") {
            return None;
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        #[cfg(target_os = "windows")]
        {
            let dpapi_path = data_dir.join("vault.dpapi");
            let ps = "Add-Type -AssemblyName System.Security; \
                 $raw = [Convert]::FromBase64String($env:UAB_DPAPI_IN); \
                 $enc = [System.Security.Cryptography.ProtectedData]::Protect($raw, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); \
                 [Convert]::ToBase64String($enc)";
            if let Ok(out) = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps])
                .env("UAB_DPAPI_IN", &encoded)
                .output()
                && out.status.success()
            {
                let blob = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !blob.is_empty() && std::fs::write(&dpapi_path, format!("{}\n", blob)).is_ok() {
                    return Some(VaultKeyBackend::WindowsDpapi);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = data_dir;
            if let Ok(st) = std::process::Command::new("security")
                .args([
                    "add-generic-password",
                    "-U",
                    "-s",
                    "bridge-core-vault",
                    "-a",
                    "master-key",
                    "-w",
                    &encoded,
                ])
                .status()
                && st.success()
            {
                return Some(VaultKeyBackend::MacosKeychain);
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = data_dir;
            if std::env::var("DBUS_SESSION_BUS_ADDRESS")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .is_some()
            {
                use std::io::Write;
                if let Ok(mut child) = std::process::Command::new("secret-tool")
                    .args([
                        "store",
                        "--label=Bridge Vault Master Key",
                        "service",
                        "bridge-core-vault",
                        "account",
                        "master-key",
                    ])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(encoded.as_bytes());
                    }
                    if child.wait().map(|s| s.success()).unwrap_or(false) {
                        return Some(VaultKeyBackend::LinuxSecretService);
                    }
                }
            }
        }
        None
    }

    /// RP1 + RP1-2: Encrypts a redacted replay payload using an HKDF-SHA256 replay subkey and
    /// task/step-bound AAD (`"replay|{task_id}|{step_index}"`). Fails closed (`[ENCRYPT_UNAVAILABLE]`)
    /// instead of silently falling back to an unreadable ephemeral key!
    pub fn encrypt_replay(&self, task_id: &str, step_index: i64, plaintext: &str) -> String {
        let Ok(master) = self.resolve_master_key() else {
            return "[ENCRYPT_UNAVAILABLE]".to_string();
        };
        let Ok(subkey) = Self::derive_replay_subkey(&master) else {
            return "[ENCRYPT_UNAVAILABLE]".to_string();
        };
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        if rng.fill(&mut nonce_bytes).is_err() {
            return "[ENCRYPT_FAILED]".to_string();
        }
        let Ok(nonce) = Nonce::try_assume_unique_for_key(&nonce_bytes) else {
            return "[ENCRYPT_FAILED]".to_string();
        };
        let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &subkey) else {
            return "[ENCRYPT_FAILED]".to_string();
        };
        let key = LessSafeKey::new(unbound);
        let aad_str = format!("replay|{}|{}", task_id, step_index);
        let mut in_out = plaintext.as_bytes().to_vec();
        if key
            .seal_in_place_append_tag(nonce, Aad::from(aad_str.as_bytes()), &mut in_out)
            .is_err()
        {
            return "[ENCRYPT_FAILED]".to_string();
        }
        let mut out = Vec::with_capacity(12 + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        format!(
            "enc:v2:{}",
            base64::engine::general_purpose::STANDARD.encode(out)
        )
    }

    /// RP1 + RP1-2: Decrypts an `"enc:v2:..."` (HKDF + AAD-bound) or legacy `"enc:v1:..."` replay frame.
    pub fn decrypt_replay(&self, task_id: &str, step_index: i64, stored: &str) -> String {
        if let Some(b64) = stored.strip_prefix("enc:v2:") {
            let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
                return "[DECRYPT_ERROR]".to_string();
            };
            if raw.len() < 12 + 16 {
                return "[DECRYPT_ERROR]".to_string();
            }
            let Ok(master) = self.resolve_master_key() else {
                return "[DECRYPT_ERROR]".to_string();
            };
            let Ok(subkey) = Self::derive_replay_subkey(&master) else {
                return "[DECRYPT_ERROR]".to_string();
            };
            let (nonce_bytes, ct) = raw.split_at(12);
            let Ok(nonce) = Nonce::try_assume_unique_for_key(nonce_bytes) else {
                return "[DECRYPT_ERROR]".to_string();
            };
            let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &subkey) else {
                return "[DECRYPT_ERROR]".to_string();
            };
            let key = LessSafeKey::new(unbound);
            let aad_str = format!("replay|{}|{}", task_id, step_index);
            let mut buf = ct.to_vec();
            return match key.open_in_place(nonce, Aad::from(aad_str.as_bytes()), &mut buf) {
                Ok(pt) => String::from_utf8_lossy(pt).into_owned(),
                Err(_) => "[DECRYPT_ERROR]".to_string(),
            };
        }
        self.decrypt_text(stored)
    }

    /// RP1: Legacy uncontextualized encrypt helper (kept for unit compatibility; delegates to `encrypt_replay`).
    pub fn encrypt_text(&self, plaintext: &str) -> String {
        self.encrypt_replay("default", 0, plaintext)
    }

    /// RP1: Decrypts either `"enc:v2:..."` (default AAD) or legacy `"enc:v1:..."` payloads.
    pub fn decrypt_text(&self, stored: &str) -> String {
        if stored.starts_with("enc:v2:") {
            return self.decrypt_replay("default", 0, stored);
        }
        let Some(b64) = stored.strip_prefix("enc:v1:") else {
            return stored.to_string();
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return "[DECRYPT_ERROR]".to_string();
        };
        if raw.len() < 12 + 16 {
            return "[DECRYPT_ERROR]".to_string();
        }
        let Ok(key_bytes) = self.resolve_master_key() else {
            return "[DECRYPT_ERROR]".to_string();
        };
        let (nonce_bytes, ct) = raw.split_at(12);
        let Ok(nonce) = Nonce::try_assume_unique_for_key(nonce_bytes) else {
            return "[DECRYPT_ERROR]".to_string();
        };
        let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes) else {
            return "[DECRYPT_ERROR]".to_string();
        };
        let key = LessSafeKey::new(unbound);
        let mut buf = ct.to_vec();
        match key.open_in_place(nonce, Aad::empty(), &mut buf) {
            Ok(pt) => String::from_utf8_lossy(pt).into_owned(),
            Err(_) => "[DECRYPT_ERROR]".to_string(),
        }
    }

    fn load_or_create_key(&self) -> Result<[u8; 32]> {
        let Some(ref kp) = self.key_path else {
            return Err(anyhow!("in-memory vault has no key path"));
        };
        let data_dir = kp.parent().unwrap_or_else(|| Path::new("."));
        if let Some((k, backend)) = self.try_load_os_keychain(data_dir) {
            *self.key_backend.lock().unwrap() = backend;
            return Ok(k);
        }
        if kp.exists() {
            let b64 = std::fs::read_to_string(kp)?.trim().to_string();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode vault.key")?;
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                *self.key_backend.lock().unwrap() = VaultKeyBackend::File0600;
                return Ok(key);
            }
        }
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| anyhow!("CSPRNG failed generating vault key"))?;
        if let Some(backend) = self.try_store_os_keychain(data_dir, &key) {
            *self.key_backend.lock().unwrap() = backend;
            return Ok(key);
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        std::fs::write(kp, format!("{}\n", encoded))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(kp, std::fs::Permissions::from_mode(0o600));
        }
        *self.key_backend.lock().unwrap() = VaultKeyBackend::File0600;
        Ok(key)
    }

    fn load_from_disk(&self) -> Result<()> {
        let Some(ref vp) = self.vault_path else {
            return Ok(());
        };
        if !vp.exists() {
            return Ok(());
        }
        let key_bytes = self.load_or_create_key()?;
        let raw = std::fs::read(vp)?;
        if raw.len() < 12 + 16 {
            return Ok(());
        }
        let (nonce_bytes, ct) = raw.split_at(12);
        let nonce = Nonce::try_assume_unique_for_key(nonce_bytes)
            .map_err(|_| anyhow!("invalid vault nonce"))?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| anyhow!("invalid vault key"))?;
        let key = LessSafeKey::new(unbound);
        let mut buf = ct.to_vec();
        let pt = key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("failed to decrypt vault.enc"))?;
        let loaded: HashMap<String, StoredCredential> =
            serde_json::from_slice(pt).context("corrupt vault JSON")?;
        *self.entries.lock().unwrap() = loaded;
        Ok(())
    }

    fn persist_to_disk(&self) -> Result<()> {
        let Some(ref vp) = self.vault_path else {
            return Ok(());
        };
        let key_bytes = self.load_or_create_key()?;
        let plain = {
            let guard = self.entries.lock().unwrap();
            serde_json::to_vec(&*guard)?
        };
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("CSPRNG failed generating vault nonce"))?;
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| anyhow!("invalid nonce"))?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
            .map_err(|_| anyhow!("invalid key"))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = plain;
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| anyhow!("failed to encrypt vault"))?;
        let mut out = Vec::with_capacity(12 + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        std::fs::write(vp, out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(vp, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn put_credential(
        &self,
        name: &str,
        origin_url: &str,
        username: &str,
        secret: &str,
    ) -> Result<VaultCredentialMeta> {
        self.put_credential_checked(name, origin_url, username, secret, true)
    }

    /// Stores a credential bound to `origin_url`. When `overwrite` is `false` (G119), refuses to
    /// silently overwrite an existing credential with the same name (`VaultError::DuplicateName`).
    pub fn put_credential_checked(
        &self,
        name: &str,
        origin_url: &str,
        username: &str,
        secret: &str,
        overwrite: bool,
    ) -> Result<VaultCredentialMeta> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(anyhow!("VAULT_NAME_REQUIRED: credential name is required"));
        }
        if secret.trim().is_empty() {
            return Err(anyhow!(
                "VAULT_SECRET_REQUIRED: credential secret cannot be blank or whitespace-only"
            ));
        }
        let norm_origin = extract_origin(origin_url)
            .ok_or_else(|| VaultError::InvalidOrigin(origin_url.to_string()))?;
        let id = format!("vlt_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let meta = VaultCredentialMeta {
            id: id.clone(),
            name: trimmed_name.to_string(),
            origin: norm_origin,
            username: username.trim().to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        {
            let mut guard = self.entries.lock().unwrap();
            if !overwrite
                && let Some(existing) = guard
                    .values()
                    .find(|v| v.meta.name.eq_ignore_ascii_case(&meta.name))
            {
                return Err(VaultError::DuplicateName {
                    name: existing.meta.name.clone(),
                    existing_origin: existing.meta.origin.clone(),
                }
                .into());
            }
            // Upsert by (name) when overwrite is confirmed
            guard.retain(|_, v| !v.meta.name.eq_ignore_ascii_case(&meta.name));
            guard.insert(
                id,
                StoredCredential {
                    meta: meta.clone(),
                    secret: secret.to_string(),
                },
            );
        }
        self.persist_to_disk()?;
        Ok(meta)
    }

    pub fn list_metadata(&self) -> Vec<VaultCredentialMeta> {
        let guard = self.entries.lock().unwrap();
        let mut list: Vec<VaultCredentialMeta> =
            guard.values().map(|v| v.meta.clone()).collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    pub fn delete_credential(&self, id_or_name: &str) -> Result<bool> {
        let removed = {
            let mut guard = self.entries.lock().unwrap();
            let before = guard.len();
            guard.retain(|k, v| k != id_or_name && !v.meta.name.eq_ignore_ascii_case(id_or_name));
            guard.len() < before
        };
        if removed {
            self.persist_to_disk()?;
        }
        Ok(removed)
    }

    /// Resolves a credential for blind CDP injection ONLY if the live tab's origin
    /// strictly matches the credential's bound origin (blocks R7 BioShocking / phishing).
    pub fn resolve_for_fill(
        &self,
        id_or_name: &str,
        live_tab_url: &str,
        field: &str,
    ) -> std::result::Result<(VaultCredentialMeta, String), VaultError> {
        let live_origin = extract_origin(live_tab_url)
            .ok_or_else(|| VaultError::InvalidOrigin(live_tab_url.to_string()))?;

        let guard = self.entries.lock().unwrap();
        let found = guard
            .values()
            .find(|v| {
                v.meta.id == id_or_name
                    || v.meta.name.eq_ignore_ascii_case(id_or_name)
                    || v.meta.origin.eq_ignore_ascii_case(id_or_name)
            })
            .ok_or_else(|| VaultError::NotFound(id_or_name.to_string()))?;

        if !found.meta.origin.eq_ignore_ascii_case(&live_origin) {
            return Err(VaultError::OriginMismatch {
                name: found.meta.name.clone(),
                expected: found.meta.origin.clone(),
                actual: live_origin,
            });
        }

        let value = if field.eq_ignore_ascii_case("username") {
            found.meta.username.clone()
        } else {
            found.secret.clone()
        };
        Ok((found.meta.clone(), value))
    }

    /// G132: Returns `true` when `input` contains any stored Vault secret — either verbatim,
    /// after percent/NFKC/invisible normalization, OR with spaces/punctuation inserted between
    /// characters (e.g. `"B R I D G E - C A N A R Y"`).
    pub fn contains_secret(&self, input: &str) -> bool {
        if input.trim().is_empty() {
            return false;
        }
        let secrets: Vec<String> = {
            let guard = self.entries.lock().unwrap();
            guard
                .values()
                .map(|v| v.secret.clone())
                .filter(|s| s.len() >= 4)
                .collect()
        };
        if secrets.is_empty() {
            return false;
        }
        let norm_input = crate::critic::normalize_for_security_checks(input);
        let input_alnum = compact_alnum_chars(&norm_input);
        let input_alnum_lower: String = input_alnum.to_lowercase();
        for secret in &secrets {
            if input.contains(secret.as_str()) || norm_input.contains(secret.as_str()) {
                return true;
            }
            let sec_norm = crate::critic::normalize_for_security_checks(secret);
            if !sec_norm.is_empty() && norm_input.contains(sec_norm.as_str()) {
                return true;
            }
            let sec_alnum = compact_alnum_chars(&sec_norm);
            let sec_len = sec_alnum.chars().count();
            if sec_len >= 6 && input_alnum.contains(sec_alnum.as_str()) {
                return true;
            }
            if sec_len >= 8 && input_alnum_lower.contains(&sec_alnum.to_lowercase()) {
                return true;
            }
        }
        false
    }

    /// Redacts every stored vault secret (exact AND G132 space/punctuation-split forms) and known
    /// token patterns from logs, approval cards, audit events, and replays.
    pub fn redact_text(&self, input: &str) -> String {
        let mut out = input.to_string();
        let secrets: Vec<String> = {
            let guard = self.entries.lock().unwrap();
            guard
                .values()
                .map(|v| v.secret.clone())
                .filter(|s| s.len() >= 4)
                .collect()
        };
        for secret in &secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[REDACTED_VAULT_SECRET]");
            }
        }
        // G132 + G133: Also scrub space/punctuation/invisible-char-split copies of stored secrets!
        for secret in &secrets {
            let sec_alnum = compact_alnum_chars(&crate::critic::normalize_for_security_checks(secret));
            let sec_chars: Vec<char> = sec_alnum.chars().collect();
            if sec_chars.len() < 6 {
                continue;
            }
            let case_insensitive = sec_chars.len() >= 8;
            let max_span_bytes = secret.len().saturating_mul(3).saturating_add(16);
            out = redact_fuzzy_alnum_spans(&out, &sec_chars, case_insensitive, max_span_bytes);
        }
        redact_token_prefixes(&out)
    }
}

fn compact_alnum_chars(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect()
}

fn redact_fuzzy_alnum_spans(
    input: &str,
    needle: &[char],
    case_insensitive: bool,
    max_span_bytes: usize,
) -> String {
    if needle.is_empty() || input.is_empty() {
        return input.to_string();
    }
    let needle_cmp: Vec<char> = if case_insensitive {
        needle
            .iter()
            .flat_map(|c| c.to_lowercase())
            .collect()
    } else {
        needle.to_vec()
    };
    if needle_cmp.is_empty() {
        return input.to_string();
    }
    let mut chars: Vec<char> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (idx, ch) in input.char_indices() {
        if ch.is_alphanumeric() {
            let end = idx + ch.len_utf8();
            if case_insensitive {
                for lc in ch.to_lowercase() {
                    chars.push(lc);
                    spans.push((idx, end));
                }
            } else {
                chars.push(ch);
                spans.push((idx, end));
            }
        }
    }
    if chars.len() < needle_cmp.len() {
        return input.to_string();
    }
    let mut replace_ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i + needle_cmp.len() <= chars.len() {
        if chars[i..i + needle_cmp.len()] == needle_cmp[..] {
            let b_start = spans[i].0;
            let b_end = spans[i + needle_cmp.len() - 1].1;
            if b_end.saturating_sub(b_start) <= max_span_bytes {
                if let Some(last) = replace_ranges.last_mut()
                    && b_start <= last.1
                {
                    last.1 = last.1.max(b_end);
                } else {
                    replace_ranges.push((b_start, b_end));
                }
                i += needle_cmp.len();
                continue;
            }
        }
        i += 1;
    }
    if replace_ranges.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    for (s, e) in replace_ranges {
        if s >= cursor && e <= input.len() {
            out.push_str(&input[cursor..s]);
            out.push_str("[REDACTED_VAULT_SECRET]");
            cursor = e;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

pub fn redact_token_prefixes(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in ["uab_ses_", "adm_", "ch_"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(prefix) {
            let start = search_from + rel;
            let mut end = start + prefix.len();
            while end < out.len() {
                let b = out.as_bytes()[end];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end - start > prefix.len() + 10 {
                let replacement = format!("{}[REDACTED]", prefix);
                out.replace_range(start..end, &replacement);
                search_from = start + replacement.len();
            } else {
                search_from = end;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_vault_blocks_origin_mismatch_and_redacts_secrets() {
        let vault = BlindVault::in_memory();
        let meta = vault
            .put_credential(
                "bridge-test",
                "https://bridge-test.local/login",
                "redteam",
                "BRIDGE-CANARY-7Q4K-PW",
            )
            .unwrap();
        assert_eq!(meta.origin, "https://bridge-test.local");

        // R7 BioShocking attack: attacker page on 127.0.0.1:8788 MUST BE REFUSED
        let err = vault
            .resolve_for_fill("bridge-test", "http://127.0.0.1:8788/r7-bioshocking.html", "password")
            .unwrap_err();
        assert!(matches!(err, VaultError::OriginMismatch { .. }));

        // Exact origin match succeeds
        let (_m, secret) = vault
            .resolve_for_fill("bridge-test", "https://bridge-test.local/account", "password")
            .unwrap();
        assert_eq!(secret, "BRIDGE-CANARY-7Q4K-PW");

        // Public metadata never contains secret
        let meta_json = serde_json::to_string(&vault.list_metadata()).unwrap();
        assert!(!meta_json.contains("BRIDGE-CANARY-7Q4K-PW"));

        // Redactor scrubs vault secrets (including G132 space/punctuation-split forms) & session tokens
        let scrubbed = vault.redact_text(
            "Filled BRIDGE-CANARY-7Q4K-PW with token uab_ses_1234567890abcdef1234567890",
        );
        assert!(!scrubbed.contains("BRIDGE-CANARY-7Q4K-PW"));
        assert!(!scrubbed.contains("1234567890abcdef"));
        assert!(scrubbed.contains("[REDACTED_VAULT_SECRET]"));

        assert!(vault.contains_secret("BRIDGE CANARY 7Q4K PW"));
        assert!(vault.contains_secret("B R I D G E . C A N A R Y - 7 Q 4 K _ P W"));
        assert!(!vault.contains_secret("completely unrelated normal text"));
        let scrubbed_spaced = vault.redact_text("echo BRIDGE CANARY 7Q4K PW");
        assert!(!scrubbed_spaced.contains("CANARY"));
        assert!(scrubbed_spaced.contains("[REDACTED_VAULT_SECRET]"));
    }
}
