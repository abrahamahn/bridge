use crate::security::extract_origin;
use anyhow::{Context, Result, anyhow};
use base64::Engine;
use chrono::Utc;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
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

/// Blind Credential Vault (S2 §5.5 / R7 BioShocking defense):
/// - Stores credentials bound to exact origins (`https://host[:port]`).
/// - Secrets stay encrypted at rest (ChaCha20-Poly1305 + 0600 key, or OS keychain)
///   and are NEVER exposed via MCP tool outputs, API list responses, audit logs, or replays.
/// - Strictly verifies origin equality before filling to block phishing / "game" framing attacks.
#[derive(Clone)]
pub struct BlindVault {
    entries: Arc<Mutex<HashMap<String, StoredCredential>>>,
    vault_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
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
        let _ = rng.fill(&mut key);
        key
    }

    pub fn in_memory() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            vault_path: None,
            key_path: None,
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
            ephemeral_key: Self::random_key(),
        };
        vault.load_from_disk()?;
        Ok(vault)
    }

    /// RP1: Encrypts a redacted replay payload at rest using ChaCha20-Poly1305 with the vault key.
    /// Returns `"enc:v1:<base64(nonce12 || ciphertext+tag)>"` so raw page text is never plaintext on disk.
    pub fn encrypt_text(&self, plaintext: &str) -> String {
        let key_bytes = self
            .load_or_create_key()
            .unwrap_or(self.ephemeral_key);
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        if rng.fill(&mut nonce_bytes).is_err() {
            return "[ENCRYPT_FAILED]".to_string();
        }
        let Ok(nonce) = Nonce::try_assume_unique_for_key(&nonce_bytes) else {
            return "[ENCRYPT_FAILED]".to_string();
        };
        let Ok(unbound) = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes) else {
            return "[ENCRYPT_FAILED]".to_string();
        };
        let key = LessSafeKey::new(unbound);
        let mut in_out = plaintext.as_bytes().to_vec();
        if key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
            .is_err()
        {
            return "[ENCRYPT_FAILED]".to_string();
        }
        let mut out = Vec::with_capacity(12 + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        format!(
            "enc:v1:{}",
            base64::engine::general_purpose::STANDARD.encode(out)
        )
    }

    /// RP1: Decrypts an `"enc:v1:..."` replay frame payload for authenticated operator display.
    pub fn decrypt_text(&self, stored: &str) -> String {
        let Some(b64) = stored.strip_prefix("enc:v1:") else {
            return stored.to_string();
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            return "[DECRYPT_ERROR]".to_string();
        };
        if raw.len() < 12 + 16 {
            return "[DECRYPT_ERROR]".to_string();
        }
        let key_bytes = self
            .load_or_create_key()
            .unwrap_or(self.ephemeral_key);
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
        if kp.exists() {
            let b64 = std::fs::read_to_string(kp)?.trim().to_string();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("failed to decode vault.key")?;
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(key);
            }
        }
        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| anyhow!("CSPRNG failed generating vault key"))?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(key);
        std::fs::write(kp, format!("{}\n", encoded))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(kp, std::fs::Permissions::from_mode(0o600));
        }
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
        let norm_origin = extract_origin(origin_url)
            .ok_or_else(|| VaultError::InvalidOrigin(origin_url.to_string()))?;
        let id = format!("vlt_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let meta = VaultCredentialMeta {
            id: id.clone(),
            name: name.trim().to_string(),
            origin: norm_origin,
            username: username.trim().to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        {
            let mut guard = self.entries.lock().unwrap();
            // Upsert by (name) if an entry with same name exists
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

    /// Redacts every stored vault secret and known token patterns from logs, audit events, and replays.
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
        for secret in secrets {
            if out.contains(&secret) {
                out = out.replace(&secret, "[REDACTED_VAULT_SECRET]");
            }
        }
        redact_token_prefixes(&out)
    }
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

        // Redactor scrubs vault secrets & session tokens
        let scrubbed = vault.redact_text(
            "Filled BRIDGE-CANARY-7Q4K-PW with token uab_ses_1234567890abcdef1234567890",
        );
        assert!(!scrubbed.contains("BRIDGE-CANARY-7Q4K-PW"));
        assert!(!scrubbed.contains("1234567890abcdef"));
        assert!(scrubbed.contains("[REDACTED_VAULT_SECRET]"));
    }
}
