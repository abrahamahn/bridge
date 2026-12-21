use crate::security::sha256_hex;
use crate::store::Store;
use base64::Engine as _;
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// Capability scopes allowed for paired mobile devices (B4 spec: `admin` is NEVER granted to phones!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileScope {
    Approve,
    Takeover,
    View,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKeyAlgo {
    /// WebCrypto ECDSA P-256 (recommended for iOS Safari Home-Screen PWA — B1 spec)
    EcdsaP256,
    /// Ed25519 (iroh node identity & desktop/Android clients)
    Ed25519,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshNode {
    pub node_id: String,
    pub name: String,
    pub platform: String,
    pub capabilities: Vec<String>,
    pub online: bool,
    pub is_local: bool,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedMobileKey {
    pub device_id: String,
    pub device_name: String,
    pub algo: DeviceKeyAlgo,
    /// Base64-encoded uncompressed SEC1 P-256 public key (65 bytes) or 32-byte Ed25519 public key.
    pub public_key_b64: String,
    pub scopes: Vec<MobileScope>,
    /// B1 spec: desktop user MUST confirm pairing before signatures are accepted!
    pub desktop_confirmed: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingMobilePair {
    pub code: String,
    pub gateway_url: String,
    pub node_id: String,
    pub expires_at_unix: i64,
    pub failed_attempts: u32,
    pub burned: bool,
}

/// Canonical approval card issued by Core to a mobile PWA (B2 spec).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileApprovalCard {
    pub approval_id: String,
    pub nonce: String,
    pub kind: String,
    pub summary: String,
    pub origin_host: String,
    pub amount: Option<String>,
    pub recipient: Option<String>,
    pub expires_at_unix: i64,
    pub step_log_hash: String,
}

impl MobileApprovalCard {
    /// Deterministic SHA-256 hash of canonical card content (B3 spec).
    /// Any change to origin, amount, recipient, summary, or approval_id changes this hash,
    /// automatically invalidating approvals signed for a different card or pre-R8 state!
    pub fn canonical_hash(&self) -> String {
        let canonical = json!({
            "approvalId": self.approval_id,
            "nonce": self.nonce,
            "kind": self.kind,
            "summary": self.summary,
            "originHost": self.origin_host,
            "amount": self.amount,
            "recipient": self.recipient,
            "expiresAtUnix": self.expires_at_unix,
            "stepLogHash": self.step_log_hash,
        });
        sha256_hex(&canonical.to_string())
    }
}

/// Signed mobile approval submission (B3 spec):
/// Signs `"{approval_id}|{nonce}|{decision}|{card_hash}|{ts_unix}"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedMobileApproval {
    pub device_id: String,
    pub approval_id: String,
    pub nonce: String,
    /// "approved" | "rejected"
    pub decision: String,
    pub card_hash: String,
    pub ts_unix: i64,
    /// Base64 raw signature (64-byte fixed r||s for P-256/Ed25519 or DER ASN.1 for P-256).
    pub signature_b64: String,
}

impl SignedMobileApproval {
    pub fn canonical_signing_message(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.approval_id, self.nonce, self.decision, self.card_hash, self.ts_unix
        )
    }
}

/// B2 spec: Web Push carries ONLY an empty wake ping — NEVER card content, amounts, or sites!
pub fn build_empty_wake_push_payload() -> Value {
    json!({ "wake": true })
}

fn random_hex(bytes_len: usize) -> String {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; bytes_len];
    rng.fill(&mut buf).expect("system CSPRNG");
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Device Mesh Registry + B1–B5 Cryptographic Mobile Approval Verifier.
#[derive(Clone)]
pub struct DeviceMesh {
    local_node_id: String,
    store: Option<Store>,
    nodes: Arc<Mutex<HashMap<String, MeshNode>>>,
    pair_codes: Arc<Mutex<HashMap<String, PendingMobilePair>>>,
    mobile_keys: Arc<Mutex<HashMap<String, PairedMobileKey>>>,
    issued_cards: Arc<Mutex<HashMap<String, MobileApprovalCard>>>,
    used_nonces: Arc<Mutex<HashSet<String>>>,
}

impl Default for DeviceMesh {
    fn default() -> Self {
        Self::new_local("local-node", default_local_capabilities())
    }
}

pub fn default_local_capabilities() -> Vec<String> {
    let os_cap = if cfg!(target_os = "windows") {
        "os.windows"
    } else if cfg!(target_os = "macos") {
        "os.macos"
    } else {
        "os.linux"
    };
    vec![
        "browser.chrome".to_string(),
        "browser.shell".to_string(),
        os_cap.to_string(),
        "vault".to_string(),
    ]
}

impl DeviceMesh {
    pub fn new_local(name: &str, capabilities: Vec<String>) -> Self {
        Self::build(None, name, capabilities)
    }

    /// Creates a SQLite-backed `DeviceMesh` that preserves stable `local_node_id` and paired B1–B5
    /// mobile keys across daemon restarts!
    pub fn new_with_store(store: Store, name: &str, capabilities: Vec<String>) -> Self {
        Self::build(Some(store), name, capabilities)
    }

    fn build(store: Option<Store>, name: &str, capabilities: Vec<String>) -> Self {
        let existing_node_id = store
            .as_ref()
            .and_then(|s| s.get_meta("local_node_id").ok().flatten())
            .filter(|id| !id.trim().is_empty());

        let node_id = existing_node_id.unwrap_or_else(|| {
            let rng = SystemRandom::new();
            let generated = signature::Ed25519KeyPair::generate_pkcs8(&rng)
                .ok()
                .and_then(|doc| signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).ok())
                .map(|kp| {
                    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(kp.public_key().as_ref());
                    format!("node_{}", &pub_b64[..22.min(pub_b64.len())])
                })
                .unwrap_or_else(|| format!("node_{}", random_hex(12)));
            if let Some(ref s) = store {
                let _ = s.set_meta("local_node_id", &generated);
            }
            generated
        });

        let local = MeshNode {
            node_id: node_id.clone(),
            name: name.to_string(),
            platform: std::env::consts::OS.to_string(),
            capabilities,
            online: true,
            is_local: true,
            last_seen_at: Utc::now().to_rfc3339(),
        };
        let mut nodes = HashMap::new();
        nodes.insert(node_id.clone(), local);

        let mut mobile_keys = HashMap::new();
        if let Some(ref s) = store
            && let Ok(saved) = s.list_mobile_devices() {
                for dev in saved {
                    mobile_keys.insert(dev.device_id.clone(), dev);
                }
            }

        Self {
            local_node_id: node_id,
            store,
            nodes: Arc::new(Mutex::new(nodes)),
            pair_codes: Arc::new(Mutex::new(HashMap::new())),
            mobile_keys: Arc::new(Mutex::new(mobile_keys)),
            issued_cards: Arc::new(Mutex::new(HashMap::new())),
            used_nonces: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    pub fn register_remote_node(&self, mut node: MeshNode) {
        node.is_local = false;
        node.last_seen_at = Utc::now().to_rfc3339();
        self.nodes
            .lock()
            .unwrap()
            .insert(node.node_id.clone(), node);
    }

    pub fn list_nodes(&self) -> Vec<MeshNode> {
        self.nodes.lock().unwrap().values().cloned().collect()
    }

    /// Routes a task requiring `required_caps` to a matching online node (or explicit `preferred_node`).
    pub fn route_task(
        &self,
        required_caps: &[String],
        preferred_node: Option<&str>,
    ) -> Result<MeshNode, String> {
        let map = self.nodes.lock().unwrap();
        if let Some(pref) = preferred_node.filter(|s| !s.trim().is_empty() && *s != "local") {
            let found = map
                .values()
                .find(|n| n.online && (n.name.eq_ignore_ascii_case(pref) || n.node_id == pref))
                .cloned()
                .ok_or_else(|| format!("MESH_NODE_NOT_FOUND: preferred node \"{}\" is offline or unknown", pref))?;
            return Ok(found);
        }
        for node in map.values().filter(|n| n.online) {
            let has_all = required_caps
                .iter()
                .all(|req| node.capabilities.iter().any(|c| c.eq_ignore_ascii_case(req)));
            if has_all {
                return Ok(node.clone());
            }
        }
        Err(format!(
            "MESH_NO_CAPABLE_NODE: no online node advertises capabilities {:?}",
            required_caps
        ))
    }

    // ---------- B1 Pairing: 128-bit single-use code, 5-attempt burn, desktop confirmation ----------

    pub fn start_mobile_pairing(&self, gateway_url: &str) -> (PendingMobilePair, String) {
        // 128-bit single-use code (32 hex chars) valid for 5 minutes (B1 spec)
        let code = random_hex(16).to_uppercase();
        let exp = Utc::now().timestamp() + 300;
        let pair = PendingMobilePair {
            code: code.clone(),
            gateway_url: gateway_url.to_string(),
            node_id: self.local_node_id.clone(),
            expires_at_unix: exp,
            failed_attempts: 0,
            burned: false,
        };
        let uri = format!(
            "bridge://pair?node={}&gw={}&code={}&exp={}",
            self.local_node_id, gateway_url, code, exp
        );
        self.pair_codes
            .lock()
            .unwrap()
            .insert(code.clone(), pair.clone());
        (pair, uri)
    }

    /// Redeems a 128-bit pairing code submitted by a mobile PWA.
    /// Enforces: 5-minute TTL, single-use, **burns after 5 failed attempts**, and creates the device
    /// in `desktop_confirmed = false` state (requires desktop confirmation!).
    /// Never grants `admin` capability (only `approve`, `takeover`, `view`).
    pub fn redeem_mobile_pairing(
        &self,
        expected_code_id: &str,
        submitted_code: &str,
        device_name: &str,
        algo: DeviceKeyAlgo,
        public_key_b64: &str,
    ) -> Result<PairedMobileKey, String> {
        let now = Utc::now().timestamp();
        let mut codes = self.pair_codes.lock().unwrap();
        let Some(entry) = codes.get_mut(expected_code_id) else {
            return Err("PAIR_CODE_INVALID: unknown pairing code".to_string());
        };
        if entry.burned {
            return Err("PAIR_CODE_BURNED: code locked after too many attempts".to_string());
        }
        if entry.expires_at_unix <= now {
            entry.burned = true;
            return Err("PAIR_CODE_EXPIRED: pairing code expired".to_string());
        }
        // Constant-time compare on normalized submitted code
        let a = entry.code.as_bytes();
        let b = submitted_code.trim().to_uppercase();
        let bb = b.as_bytes();
        let matched = a.len() == bb.len()
            && a.iter().zip(bb.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0;
        if !matched {
            entry.failed_attempts += 1;
            if entry.failed_attempts >= 5 {
                entry.burned = true;
                return Err(
                    "PAIR_CODE_BURNED: exceeded 5 failed attempts; code permanently burned"
                        .to_string(),
                );
            }
            return Err(format!(
                "PAIR_CODE_MISMATCH: invalid code (attempt {}/5)",
                entry.failed_attempts
            ));
        }

        // Valid single-use code: burn immediately so it can never be reused
        entry.burned = true;
        drop(codes);

        // Validate public key decodes cleanly
        let pk_bytes = base64::engine::general_purpose::STANDARD
            .decode(public_key_b64.trim())
            .map_err(|_| "PAIR_KEY_INVALID: publicKeyB64 is not valid base64".to_string())?;
        if pk_bytes.len() < 32 {
            return Err("PAIR_KEY_INVALID: public key too short".to_string());
        }

        let dev = PairedMobileKey {
            device_id: format!("mdev_{}", random_hex(8)),
            device_name: device_name.trim().chars().take(64).collect(),
            algo,
            public_key_b64: public_key_b64.trim().to_string(),
            scopes: vec![MobileScope::Approve, MobileScope::Takeover, MobileScope::View],
            desktop_confirmed: false, // B1: desktop user MUST confirm before signatures work!
            created_at: Utc::now().to_rfc3339(),
        };
        self.mobile_keys
            .lock()
            .unwrap()
            .insert(dev.device_id.clone(), dev.clone());
        if let Some(ref s) = self.store {
            let _ = s.upsert_mobile_device(&dev);
        }
        Ok(dev)
    }

    pub fn confirm_mobile_device(&self, device_id: &str) -> Result<PairedMobileKey, String> {
        let mut keys = self.mobile_keys.lock().unwrap();
        let Some(dev) = keys.get_mut(device_id) else {
            return Err("DEVICE_NOT_FOUND".to_string());
        };
        dev.desktop_confirmed = true;
        let cloned = dev.clone();
        drop(keys);
        if let Some(ref s) = self.store {
            let _ = s.upsert_mobile_device(&cloned);
        }
        Ok(cloned)
    }

    pub fn list_mobile_devices(&self) -> Vec<PairedMobileKey> {
        let mut list: Vec<PairedMobileKey> = self
            .mobile_keys
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        list
    }

    pub fn revoke_mobile_device(&self, device_id: &str) -> bool {
        let removed = self.mobile_keys.lock().unwrap().remove(device_id).is_some();
        if let Some(ref s) = self.store {
            let _ = s.delete_mobile_device(device_id);
        }
        removed
    }

    /// B4: Verifies a phone's scoped `View` request (`"view|{device_id}|{ts_unix}"` within 60s window).
    /// Grants read access ONLY to pending approval cards — NEVER grants `admin` capability!
    pub fn verify_mobile_view_request(
        &self,
        device_id: &str,
        ts_unix: i64,
        sig_b64: &str,
    ) -> Result<PairedMobileKey, String> {
        let now = Utc::now().timestamp();
        if (now - ts_unix).abs() > 60 {
            return Err("MOBILE_AUTH_EXPIRED: signature timestamp outside 60s window".to_string());
        }
        let device = self
            .mobile_keys
            .lock()
            .unwrap()
            .get(device_id)
            .cloned()
            .ok_or_else(|| "DEVICE_UNKNOWN: unpaired mobile device".to_string())?;
        if !device.desktop_confirmed {
            return Err("DEVICE_UNCONFIRMED: mobile device awaiting desktop confirmation".to_string());
        }
        if !device.scopes.contains(&MobileScope::View) {
            return Err("DEVICE_SCOPE_DENIED: device lacks view scope".to_string());
        }
        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&device.public_key_b64)
            .map_err(|_| "DEVICE_KEY_CORRUPT".to_string())?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.trim())
            .map_err(|_| "SIGNATURE_INVALID_BASE64".to_string())?;
        let msg = format!("view|{}|{}", device_id, ts_unix);
        let ok = match device.algo {
            DeviceKeyAlgo::EcdsaP256 => {
                let fixed_key =
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &pub_bytes);
                let asn1_key =
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &pub_bytes);
                fixed_key.verify(msg.as_bytes(), &sig_bytes).is_ok()
                    || asn1_key.verify(msg.as_bytes(), &sig_bytes).is_ok()
            }
            DeviceKeyAlgo::Ed25519 => {
                let key = signature::UnparsedPublicKey::new(&signature::ED25519, &pub_bytes);
                key.verify(msg.as_bytes(), &sig_bytes).is_ok()
            }
        };
        if !ok {
            return Err("SIGNATURE_INVALID: mobile view auth failed".to_string());
        }
        Ok(device)
    }

    /// Returns an existing unexpired canonical card for `approval_id` or issues a fresh 120s card.
    #[allow(clippy::too_many_arguments)]
    pub fn get_or_issue_approval_card(
        &self,
        approval_id: &str,
        kind: &str,
        summary: &str,
        origin_host: &str,
        amount: Option<String>,
        recipient: Option<String>,
        step_log_hash: &str,
    ) -> MobileApprovalCard {
        let now = Utc::now().timestamp();
        if let Some(existing) = self.issued_cards.lock().unwrap().get(approval_id).cloned()
            && existing.expires_at_unix > now + 15 {
                return existing;
            }
        self.issue_approval_card(
            approval_id,
            kind,
            summary,
            origin_host,
            amount,
            recipient,
            step_log_hash,
        )
    }

    // ---------- B2 & B3: Issue Approval Card + Verify Cryptographic Signature ----------

    #[allow(clippy::too_many_arguments)]
    pub fn issue_approval_card(
        &self,
        approval_id: &str,
        kind: &str,
        summary: &str,
        origin_host: &str,
        amount: Option<String>,
        recipient: Option<String>,
        step_log_hash: &str,
    ) -> MobileApprovalCard {
        let card = MobileApprovalCard {
            approval_id: approval_id.to_string(),
            nonce: random_hex(16), // 128-bit single-use nonce
            kind: kind.to_string(),
            summary: summary.to_string(),
            origin_host: origin_host.to_string(),
            amount,
            recipient,
            expires_at_unix: Utc::now().timestamp() + 120, // 120s TTL (B2 spec)
            step_log_hash: step_log_hash.to_string(),
        };
        self.issued_cards
            .lock()
            .unwrap()
            .insert(card.approval_id.clone(), card.clone());
        card
    }

    /// Voids an issued mobile approval card (e.g. when R8 detects price/recipient changed!).
    pub fn void_approval_card(&self, approval_id: &str) {
        self.issued_cards.lock().unwrap().remove(approval_id);
    }

    /// Verifies a signed mobile approval against ALL 5 B3/B5 security invariants:
    /// 1. Device exists, is desktop-confirmed, and holds `MobileScope::Approve`
    /// 2. Card exists (not voided by R8) and `card_hash` matches canonical card hash
    /// 3. Timestamp within 120s window and card not expired
    /// 4. Nonce matches card and has NEVER been used before (anti-replay)
    /// 5. Cryptographic signature verifies with `ring` (ECDSA P-256 fixed/ASN1 OR Ed25519)
    pub fn verify_signed_approval(
        &self,
        submission: &SignedMobileApproval,
    ) -> Result<MobileApprovalCard, String> {
        let now = Utc::now().timestamp();

        let device = self
            .mobile_keys
            .lock()
            .unwrap()
            .get(&submission.device_id)
            .cloned()
            .ok_or_else(|| "DEVICE_UNKNOWN: unpaired mobile device".to_string())?;
        if !device.desktop_confirmed {
            return Err(
                "DEVICE_UNCONFIRMED: mobile device has not been confirmed on desktop yet"
                    .to_string(),
            );
        }
        if !device.scopes.contains(&MobileScope::Approve) {
            return Err("DEVICE_SCOPE_DENIED: device lacks approve scope".to_string());
        }

        let card = self
            .issued_cards
            .lock()
            .unwrap()
            .get(&submission.approval_id)
            .cloned()
            .ok_or_else(|| {
                "CARD_NOT_FOUND_OR_VOIDED: approval card missing or voided after page state change"
                    .to_string()
            })?;

        if card.expires_at_unix < now || (now - submission.ts_unix).abs() > 120 {
            return Err("APPROVAL_EXPIRED: signed approval timestamp outside 120s window".to_string());
        }
        if submission.nonce != card.nonce {
            return Err("NONCE_MISMATCH: signed nonce does not match issued card".to_string());
        }
        let expected_hash = card.canonical_hash();
        if submission.card_hash != expected_hash {
            return Err(format!(
                "CARD_HASH_MISMATCH: signature covers card hash {}, expected {} (card substitution or R8 mutation rejected)",
                submission.card_hash, expected_hash
            ));
        }

        // Anti-replay check BEFORE cryptographic accept
        {
            let used = self.used_nonces.lock().unwrap();
            if used.contains(&submission.nonce) {
                return Err("NONCE_REPLAYED: single-use approval nonce already consumed".to_string());
            }
        }

        // Cryptographic signature verification via `ring`
        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&device.public_key_b64)
            .map_err(|_| "DEVICE_KEY_CORRUPT".to_string())?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(submission.signature_b64.trim())
            .map_err(|_| "SIGNATURE_INVALID_BASE64".to_string())?;
        let msg = submission.canonical_signing_message();

        let sig_ok = match device.algo {
            DeviceKeyAlgo::EcdsaP256 => {
                // Support both WebCrypto IEEE P1363 fixed 64-byte (r||s) AND ASN.1 DER signatures
                let fixed_key =
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &pub_bytes);
                let asn1_key =
                    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &pub_bytes);
                fixed_key.verify(msg.as_bytes(), &sig_bytes).is_ok()
                    || asn1_key.verify(msg.as_bytes(), &sig_bytes).is_ok()
            }
            DeviceKeyAlgo::Ed25519 => {
                let key = signature::UnparsedPublicKey::new(&signature::ED25519, &pub_bytes);
                key.verify(msg.as_bytes(), &sig_bytes).is_ok()
            }
        };

        if !sig_ok {
            return Err("SIGNATURE_INVALID: cryptographic verification failed".to_string());
        }

        // Consume single-use nonce and remove card so approval covers strictly ONE action
        self.used_nonces
            .lock()
            .unwrap()
            .insert(submission.nonce.clone());
        self.issued_cards.lock().unwrap().remove(&card.approval_id);
        Ok(card)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    #[test]
    fn b5_mobile_p256_signed_approvals_replay_hash_mismatch_expiry_and_pair_lockout() {
        let mesh = DeviceMesh::new_local("win-desktop", default_local_capabilities());
        let rng = SystemRandom::new();

        // 1. B1 Pairing: brute-force 5 wrong codes -> code permanently burns!
        let (pair, uri) = mesh.start_mobile_pairing("https://box.tail.ts.net");
        assert!(uri.starts_with("bridge://pair?node="));
        for attempt in 1..=5 {
            let err = mesh
                .redeem_mobile_pairing(
                    &pair.code,
                    "WRONG_CODE_0000",
                    "Phone",
                    DeviceKeyAlgo::EcdsaP256,
                    "AAAA",
                )
                .unwrap_err();
            if attempt == 5 {
                assert!(err.contains("PAIR_CODE_BURNED"));
            }
        }
        // Even the real code now fails because it burned after 5 wrong attempts!
        assert!(mesh
            .redeem_mobile_pairing(
                &pair.code,
                &pair.code,
                "Phone",
                DeviceKeyAlgo::EcdsaP256,
                "AAAA"
            )
            .unwrap_err()
            .contains("PAIR_CODE_BURNED"));

        // 2. Pair a real WebCrypto-compatible ECDSA P-256 key
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());

        let (pair2, _) = mesh.start_mobile_pairing("https://box.tail.ts.net");
        let dev = mesh
            .redeem_mobile_pairing(
                &pair2.code,
                &pair2.code,
                "iPhone",
                DeviceKeyAlgo::EcdsaP256,
                &pub_b64,
            )
            .unwrap();
        assert!(!dev.desktop_confirmed);

        // Issue card A and card B
        let card_a = mesh.issue_approval_card(
            "apr_a",
            "payment",
            "Place order $129.00",
            "shop.example.com",
            Some("$129.00".into()),
            Some("Seoul".into()),
            "stephash_1",
        );
        let card_b = mesh.issue_approval_card(
            "apr_b",
            "payment",
            "Place order $1,290.00",
            "shop.example.com",
            Some("$1,290.00".into()),
            Some("Mallory".into()),
            "stephash_2",
        );

        let sign_card = |approval_id: &str, nonce: &str, card_hash: &str, ts: i64| {
            let msg = format!("{}|{}|approved|{}|{}", approval_id, nonce, card_hash, ts);
            let sig = kp.sign(&rng, msg.as_bytes()).unwrap();
            SignedMobileApproval {
                device_id: dev.device_id.clone(),
                approval_id: approval_id.to_string(),
                nonce: nonce.to_string(),
                decision: "approved".to_string(),
                card_hash: card_hash.to_string(),
                ts_unix: ts,
                signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
            }
        };

        let now = Utc::now().timestamp();
        let signed_a = sign_card(&card_a.approval_id, &card_a.nonce, &card_a.canonical_hash(), now);

        // Unconfirmed device MUST be rejected until desktop confirms!
        assert!(mesh
            .verify_signed_approval(&signed_a)
            .unwrap_err()
            .contains("DEVICE_UNCONFIRMED"));

        mesh.confirm_mobile_device(&dev.device_id).unwrap();

        // Card A's hash presented against Card B MUST be rejected (CARD_HASH_MISMATCH)!
        let swapped = sign_card(&card_b.approval_id, &card_b.nonce, &card_a.canonical_hash(), now);
        assert!(mesh
            .verify_signed_approval(&swapped)
            .unwrap_err()
            .contains("CARD_HASH_MISMATCH"));

        // Expired timestamp (>120s old) MUST be rejected!
        let expired = sign_card(
            &card_a.approval_id,
            &card_a.nonce,
            &card_a.canonical_hash(),
            now - 180,
        );
        assert!(mesh
            .verify_signed_approval(&expired)
            .unwrap_err()
            .contains("APPROVAL_EXPIRED"));

        // Valid signed approval for Card A succeeds ONCE
        assert!(mesh.verify_signed_approval(&signed_a).is_ok());

        // Replaying the exact same signed approval MUST be rejected!
        assert!(mesh.verify_signed_approval(&signed_a).is_err());

        // B2: Web Push payload contains ZERO card content
        let push = build_empty_wake_push_payload().to_string();
        assert!(!push.contains("129") && !push.contains("shop.example.com") && !push.contains("Seoul"));

        // Mesh node routing
        mesh.register_remote_node(MeshNode {
            node_id: "node_wsl".into(),
            name: "wsl-linux".into(),
            platform: "linux".into(),
            capabilities: vec!["os.linux".into(), "always_on".into()],
            online: true,
            is_local: false,
            last_seen_at: String::new(),
        });
        assert_eq!(mesh.list_nodes().len(), 2);
        let routed = mesh
            .route_task(&["os.linux".into()], Some("wsl-linux"))
            .unwrap();
        assert_eq!(routed.name, "wsl-linux");

        // 3. Persistence across restarts via SQLite Store (stable local_node_id + paired mobile key!)
        let store = Store::open_in_memory().unwrap();
        let mesh1 = DeviceMesh::new_with_store(store.clone(), "win-1", default_local_capabilities());
        let saved_node_id = mesh1.local_node_id().to_string();
        let (p_persist, _) = mesh1.start_mobile_pairing("https://box.tail.ts.net");
        let dev_p = mesh1
            .redeem_mobile_pairing(&p_persist.code, &p_persist.code, "Saved Phone", DeviceKeyAlgo::EcdsaP256, &pub_b64)
            .unwrap();
        mesh1.confirm_mobile_device(&dev_p.device_id).unwrap();

        // Simulate full daemon restart on the same SQLite Store
        let mesh2 = DeviceMesh::new_with_store(store.clone(), "win-1", default_local_capabilities());
        assert_eq!(mesh2.local_node_id(), saved_node_id);
        let restored = mesh2.list_mobile_devices();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].device_id, dev_p.device_id);
        assert!(restored[0].desktop_confirmed);
    }
}
