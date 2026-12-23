use crate::security::{parse_safe_http_url, sha256_hex};
use crate::store::Store;
use base64::Engine as _;
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// MB-1: Core-owned approval digest. Mobile cards are built ONLY from this, never from request bodies.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalDigest {
    /// Host the user will act on, as observed by Core (never model-supplied).
    pub origin_host: String,
    /// Amount as read from the live page; None means "could not be read" (R8-2 wording on card).
    pub amount: Option<String>,
    pub recipient: Option<String>,
}

/// MB-3 + G18: Categories a paired phone may resolve. Strictly limited to explicit browser
/// actions with a visible origin/target. Built-in `ask_mode` (e.g. `os_fs_write`), `approve`,
/// shell commands, MCP rug-pull re-approvals, site-terms notices, takeovers, vault, and OAuth
/// authority grants are strictly desktop-only.
pub fn mobile_eligible_category(category: &str) -> bool {
    matches!(
        category,
        "payment" | "send" | "delete" | "calendar_save" | "price_change"
    )
}

/// MB-1: Categories whose card is meaningless without an observed browser origin/amount digest.
pub fn category_requires_digest(category: &str) -> bool {
    matches!(
        category,
        "payment" | "send" | "delete" | "price_change" | "calendar_save"
    )
}

/// MB-4: 6-digit short authentication string (SAS) shown on BOTH phone and desktop confirm dialog.
/// `SAS = (big-endian u32 of SHA-256(raw public key bytes)[0..4]) mod 1_000_000`, zero-padded.
pub fn pairing_sas(public_key_b64: &str) -> Result<String, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| "PAIR_KEY_INVALID".to_string())?;
    let d = ring::digest::digest(&ring::digest::SHA256, &raw);
    let b = d.as_ref();
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    Ok(format!("{:06}", n))
}

/// MB-6: Canonical view signing message bound to exact HTTP method and path.
pub fn view_signing_message(device_id: &str, ts_unix: i64, method: &str, path: &str) -> String {
    format!(
        "view|{}|{}|{}|{}",
        device_id,
        ts_unix,
        method.to_ascii_uppercase(),
        path
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approved,
    Rejected,
}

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
    /// Deterministic SHA-256 hash of canonical card content (B3 / MB-2 spec).
    /// Explicitly writes keys in fixed sorted order (immune to `serde_json/preserve_order` feature drift!)
    /// matching `mobile.js::canonicalCardHash` byte-for-byte.
    pub fn canonical_hash(&self) -> String {
        let j = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into());
        let jopt = |o: &Option<String>| match o {
            Some(s) => j(s),
            None => "null".to_string(),
        };
        let canon = format!(
            "{{\"amount\":{},\"approvalId\":{},\"expiresAtUnix\":{},\"kind\":{},\"nonce\":{},\"originHost\":{},\"recipient\":{},\"stepLogHash\":{},\"summary\":{}}}",
            jopt(&self.amount),
            j(&self.approval_id),
            self.expires_at_unix,
            j(&self.kind),
            j(&self.nonce),
            j(&self.origin_host),
            jopt(&self.recipient),
            j(&self.step_log_hash),
            j(&self.summary),
        );
        sha256_hex(&canon)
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

/// G12 / B4: SSRF-safe Web Push endpoint validator.
/// Allows ONLY known HTTPS browser Web Push services (FCM, Mozilla Autopush, Apple Web Push,
/// Windows WNS, Samsung Push) with no credentials and default port, preventing a paired mobile
/// device from turning Core's wake-push dispatcher into an SSRF proxy. Loopback is allowed ONLY
/// when `allow_loopback` is explicitly enabled (tests / `BRIDGE_ALLOW_LOOPBACK_PUSH=1`).
pub fn validate_push_endpoint(endpoint: &str, allow_loopback: bool) -> Result<url::Url, String> {
    let parsed = parse_safe_http_url(endpoint)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("INVALID_PUSH_ENDPOINT: credentials in push URL are forbidden".to_string());
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_lowercase();
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
    if is_loopback {
        if allow_loopback {
            return Ok(parsed);
        }
        return Err("INVALID_PUSH_ENDPOINT: loopback push endpoints are disabled".to_string());
    }
    if parsed.scheme() != "https" {
        return Err("INVALID_PUSH_ENDPOINT: Web Push endpoint must use https://".to_string());
    }
    if let Some(port) = parsed.port()
        && port != 443
    {
        return Err("INVALID_PUSH_ENDPOINT: Web Push endpoint must use default port 443".to_string());
    }
    let is_known_push_host = host == "fcm.googleapis.com"
        || host == "updates.push.services.mozilla.com"
        || host.ends_with(".push.services.mozilla.com")
        || host == "web.push.apple.com"
        || host.ends_with(".push.apple.com")
        || host.ends_with(".notify.windows.com")
        || host.ends_with(".push.samsungosp.com");
    if !is_known_push_host {
        return Err(format!(
            "INVALID_PUSH_ENDPOINT: host \"{}\" is not an allowlisted Web Push service",
            host
        ));
    }
    Ok(parsed)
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
    /// MB-1: Core-observed digests keyed by approval_id (never populated from caller HTTP bodies).
    approval_digests: Arc<Mutex<HashMap<String, ApprovalDigest>>>,
    /// MB-6: Short replay cache for mobile View signatures (`device|ts|sig -> ts`).
    seen_view_sigs: Arc<Mutex<HashMap<String, i64>>>,
    /// G12 / B4: Persistent P-256 PKCS#8 VAPID keypair for RFC 8292 empty-wake Web Push.
    vapid_pkcs8: Arc<Mutex<Option<Vec<u8>>>>,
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
            approval_digests: Arc::new(Mutex::new(HashMap::new())),
            seen_view_sigs: Arc::new(Mutex::new(HashMap::new())),
            vapid_pkcs8: Arc::new(Mutex::new(None)),
        }
    }

    /// MB-1: Records Core-observed origin/amount/recipient for an approval card.
    pub fn record_approval_digest(&self, approval_id: &str, digest: ApprovalDigest) {
        self.approval_digests
            .lock()
            .unwrap()
            .insert(approval_id.to_string(), digest);
    }

    /// MB-1: Returns Core's recorded digest for `approval_id`, if any.
    pub fn approval_digest(&self, approval_id: &str) -> Option<ApprovalDigest> {
        self.approval_digests
            .lock()
            .unwrap()
            .get(approval_id)
            .cloned()
    }

    /// MB-6: Enforces single-use mobile view signatures within the 60s window.
    pub fn consume_view_signature(
        &self,
        device_id: &str,
        ts_unix: i64,
        sig_b64: &str,
        now: i64,
    ) -> Result<(), String> {
        let mut seen = self.seen_view_sigs.lock().unwrap();
        seen.retain(|_, ts| (now - *ts).abs() <= 60);
        let key = format!("{}|{}|{}", device_id, ts_unix, sig_b64.trim());
        if seen.contains_key(&key) {
            return Err("MOBILE_VIEW_REPLAYED: view signature already used".to_string());
        }
        seen.insert(key, ts_unix);
        Ok(())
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
        let now = Utc::now().timestamp();
        let code = random_hex(16).to_uppercase();
        let exp = now + 300;
        let pair = PendingMobilePair {
            code: code.clone(),
            gateway_url: gateway_url.to_string(),
            node_id: self.local_node_id.clone(),
            expires_at_unix: exp,
            failed_attempts: 0,
            burned: false,
        };
        let encoded_gw: String = url::form_urlencoded::byte_serialize(gateway_url.as_bytes()).collect();
        let encoded_node: String =
            url::form_urlencoded::byte_serialize(self.local_node_id.as_bytes()).collect();
        let uri = format!(
            "bridge://pair?node={}&gw={}&code={}&exp={}",
            encoded_node, encoded_gw, code, exp
        );
        let mut codes = self.pair_codes.lock().unwrap();
        codes.retain(|_, p| !p.burned && p.expires_at_unix > now);
        codes.insert(code.clone(), pair.clone());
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

        // Strictly validate public key format per declared algorithm
        let pk_bytes = base64::engine::general_purpose::STANDARD
            .decode(public_key_b64.trim())
            .map_err(|_| "PAIR_KEY_INVALID: publicKeyB64 is not valid base64".to_string())?;
        match algo {
            DeviceKeyAlgo::EcdsaP256 => {
                if pk_bytes.len() != 65 || pk_bytes[0] != 0x04 {
                    return Err(
                        "PAIR_KEY_INVALID: ECDSA P-256 public key must be a 65-byte uncompressed SEC1 point (0x04 || X || Y)"
                            .to_string(),
                    );
                }
            }
            DeviceKeyAlgo::Ed25519 => {
                if pk_bytes.len() != 32 {
                    return Err(
                        "PAIR_KEY_INVALID: Ed25519 public key must be exactly 32 bytes".to_string(),
                    );
                }
            }
        }

        let clean_name: String = device_name
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .chars()
            .take(64)
            .collect();
        let clean_name = if clean_name.is_empty() {
            "Mobile device".to_string()
        } else {
            clean_name
        };

        let dev = PairedMobileKey {
            device_id: format!("mdev_{}", random_hex(8)),
            device_name: clean_name,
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

    /// G124: Confirms a paired mobile device ONLY if `submitted_sas` matches the device's
    /// 6-digit Short Authentication String (`pairing_sas(public_key_b64)`) in constant time.
    pub fn confirm_mobile_device_with_sas(
        &self,
        device_id: &str,
        submitted_sas: &str,
    ) -> Result<PairedMobileKey, String> {
        let normalized: String = submitted_sas
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if normalized.len() != 6 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
            return Err(
                "SAS_INVALID: verification code must be 6 digits matching the phone screen"
                    .to_string(),
            );
        }
        let mut keys = self.mobile_keys.lock().unwrap();
        let Some(dev) = keys.get_mut(device_id) else {
            return Err("DEVICE_NOT_FOUND".to_string());
        };
        let expected = pairing_sas(&dev.public_key_b64)?;
        let diff = expected
            .as_bytes()
            .iter()
            .zip(normalized.as_bytes().iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(
                "SAS_MISMATCH: verification code does not match this phone's key".to_string(),
            );
        }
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
            let _ = s.delete_mobile_push_subscription(device_id);
        }
        removed
    }

    fn load_or_create_vapid_pkcs8(&self) -> Result<Vec<u8>, String> {
        if let Ok(env_b64) = std::env::var("BRIDGE_VAPID_PRIVATE_KEY") {
            let trimmed = env_b64.trim();
            if !trimmed.is_empty() {
                return base64::engine::general_purpose::STANDARD
                    .decode(trimmed)
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
                    .map_err(|e| format!("INVALID_VAPID_PRIVATE_KEY: {}", e));
            }
        }
        let mut guard = self.vapid_pkcs8.lock().unwrap();
        if let Some(ref existing) = *guard {
            return Ok(existing.clone());
        }
        if let Some(ref s) = self.store
            && let Ok(Some(saved_b64)) = s.get_meta("vapid_pkcs8_b64")
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(saved_b64.trim())
            && !bytes.is_empty()
        {
            *guard = Some(bytes.clone());
            return Ok(bytes);
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "VAPID_KEYGEN_FAILED".to_string())?;
        let bytes = pkcs8.as_ref().to_vec();
        if let Some(ref s) = self.store {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let _ = s.set_meta("vapid_pkcs8_b64", &b64);
        }
        *guard = Some(bytes.clone());
        Ok(bytes)
    }

    /// G12 / B4: Uncompressed 65-byte P-256 VAPID application server public key (URL-safe base64 no-pad).
    pub fn vapid_public_key_b64url(&self) -> Result<String, String> {
        let pkcs8 = self.load_or_create_vapid_pkcs8()?;
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| "VAPID_KEY_CORRUPT".to_string())?;
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()))
    }

    /// G12 / B4: Signs an RFC 8292 VAPID ES256 Authorization header (`vapid t=<jwt>, k=<pub>`)
    /// for sending an empty-body Web Push wake signal to `endpoint`.
    pub fn sign_vapid_authorization(
        &self,
        endpoint: &str,
        subject: &str,
        now_unix: i64,
    ) -> Result<String, String> {
        let parsed = parse_safe_http_url(endpoint)?;
        let aud = match parsed.port() {
            Some(port) => format!(
                "{}://{}:{}",
                parsed.scheme(),
                parsed.host_str().unwrap_or(""),
                port
            ),
            None => format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or("")),
        };
        let pkcs8 = self.load_or_create_vapid_pkcs8()?;
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| "VAPID_KEY_CORRUPT".to_string())?;
        let header_json = json!({ "typ": "JWT", "alg": "ES256" }).to_string();
        let claims_json = json!({
            "aud": aud,
            "exp": now_unix + 3600,
            "sub": subject
        })
        .to_string();
        let b64url = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let signing_input = format!(
            "{}.{}",
            b64url.encode(header_json.as_bytes()),
            b64url.encode(claims_json.as_bytes())
        );
        let sig = kp
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| "VAPID_SIGN_FAILED".to_string())?;
        let jwt = format!("{}.{}", signing_input, b64url.encode(sig.as_ref()));
        let pub_k = b64url.encode(kp.public_key().as_ref());
        Ok(format!("vapid t={}, k={}", jwt, pub_k))
    }

    /// B4 / MB-6: Verifies a phone's scoped `View` request bound to exact method & path
    /// (`"view|{device_id}|{ts_unix}|GET|/api/mobile/pending-cards"` within 60s, single-use replay cache).
    /// Grants read access ONLY to mobile-eligible pending cards — NEVER grants `admin` capability!
    pub fn verify_mobile_view_request(
        &self,
        device_id: &str,
        ts_unix: i64,
        sig_b64: &str,
    ) -> Result<PairedMobileKey, String> {
        self.verify_mobile_signed_request(
            device_id,
            ts_unix,
            sig_b64,
            "GET",
            "/api/mobile/pending-cards",
            MobileScope::View,
        )
    }

    /// G12 + MB-6: Verifies a single-use P-256 / Ed25519 signed mobile request bound to exact
    /// `(device_id, ts_unix, method, path)` and checks that the desktop-confirmed device holds `required_scope`.
    pub fn verify_mobile_signed_request(
        &self,
        device_id: &str,
        ts_unix: i64,
        sig_b64: &str,
        method: &str,
        path: &str,
        required_scope: MobileScope,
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
        if !device.scopes.contains(&required_scope) {
            return Err(format!(
                "DEVICE_SCOPE_DENIED: device lacks {:?} scope",
                required_scope
            ));
        }
        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&device.public_key_b64)
            .map_err(|_| "DEVICE_KEY_CORRUPT".to_string())?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.trim())
            .map_err(|_| "SIGNATURE_INVALID_BASE64".to_string())?;
        let msg = view_signing_message(device_id, ts_unix, method, path);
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
            return Err("SIGNATURE_INVALID: mobile request auth failed".to_string());
        }
        self.consume_view_signature(device_id, ts_unix, sig_b64, now)?;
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

    /// Verifies a signed mobile approval against ALL B3/B5 + MB-5/MB-6 security invariants:
    /// 1. Decision is strictly allowlisted (`"approved"` | `"rejected"`)
    /// 2. Device exists, is desktop-confirmed, and holds `MobileScope::Approve`
    /// 3. Check + cryptographic verification + nonce/card consumption happen under ONE `issued_cards` lock
    ///    (eliminates MB-5 concurrent double-resolve race; garbage signatures never burn pending cards!)
    /// 4. Timestamp within 120s window, card not expired/voided, `card_hash` matches canonical hash
    /// 5. Cryptographic signature verifies with `ring` (ECDSA P-256 fixed/ASN1 OR Ed25519)
    pub fn verify_signed_approval(
        &self,
        submission: &SignedMobileApproval,
    ) -> Result<(MobileApprovalCard, Decision), String> {
        let decision = match submission.decision.as_str() {
            "approved" => Decision::Approved,
            "rejected" => Decision::Rejected,
            _ => {
                return Err(
                    "DECISION_INVALID: decision must be \"approved\" or \"rejected\"".to_string(),
                );
            }
        };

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

        let pub_bytes = base64::engine::general_purpose::STANDARD
            .decode(&device.public_key_b64)
            .map_err(|_| "DEVICE_KEY_CORRUPT".to_string())?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(submission.signature_b64.trim())
            .map_err(|_| "SIGNATURE_INVALID_BASE64".to_string())?;
        let msg = submission.canonical_signing_message();

        // MB-5: Hold the `issued_cards` lock across check, verify, and atomic consume!
        let mut cards = self.issued_cards.lock().unwrap();
        let card = cards.get(&submission.approval_id).cloned().ok_or_else(|| {
            "CARD_NOT_FOUND_OR_VOIDED: approval card missing, voided, or already used".to_string()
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

        let sig_ok = match device.algo {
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

        if !sig_ok {
            return Err("SIGNATURE_INVALID: cryptographic verification failed".to_string());
        }

        // Atomic single-use consume while still holding `cards` lock
        if !self.used_nonces.lock().unwrap().insert(card.nonce.clone()) {
            return Err("NONCE_REPLAYED: single-use approval nonce already consumed".to_string());
        }
        cards.remove(&card.approval_id);
        Ok((card, decision))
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

        // 1. B1 Pairing: 5-attempt burn per issued code (128-bit entropy prevents guessing unknown codes — MB-7)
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

    #[test]
    fn mb1_to_mb6_hardening_concurrency_allowlist_sas_and_canonical_hash_vectors() {
        // MB-2 shared cross-language canonical card hash vector (includes Hangul & em-dash)
        let vec_card = MobileApprovalCard {
            approval_id: "apr_test_0001".into(),
            nonce: "n_5f2c9a".into(),
            kind: "payment".into(),
            summary: "Place order: Acme Trail Runner X2 — 결제".into(),
            origin_host: "shop.example".into(),
            amount: Some("USD 129.00".into()),
            recipient: None,
            expires_at_unix: 1_798_000_000,
            step_log_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
        };
        assert_eq!(
            vec_card.canonical_hash(),
            "b32c3c7191e7f3a19584e844a68766e695e85d4e50b840f4f2a268fd7ca11995"
        );

        // MB-4 shared cross-language SAS vector (0x04 || 0x01*64 -> "418590")
        let mut raw_pk = vec![4u8];
        raw_pk.extend(std::iter::repeat_n(1u8, 64));
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_pk);
        assert_eq!(pairing_sas(&pk_b64).unwrap(), "418590");

        // MB-3 + G18 desktop-only categories (including ask_mode & generic approve!)
        for c in [
            "shell_command",
            "mcp_rugpull",
            "mcp_tool",
            "site_policy",
            "takeover",
            "vault",
            "authority",
            "ask_mode",
            "approve",
        ] {
            assert!(!mobile_eligible_category(c), "{}", c);
        }
        for c in ["payment", "send", "delete", "calendar_save", "price_change"] {
            assert!(mobile_eligible_category(c), "{}", c);
        }

        // MB-6 view signature single-use & method/path binding
        let mesh = DeviceMesh::new_local("desktop", default_local_capabilities());
        assert_eq!(
            view_signing_message("mdev_1", 100, "get", "/api/mobile/pending-cards"),
            "view|mdev_1|100|GET|/api/mobile/pending-cards"
        );
        assert!(mesh.consume_view_signature("mdev_1", 100, "sig", 100).is_ok());
        assert!(mesh.consume_view_signature("mdev_1", 100, "sig", 110).is_err());

        // Pair a P-256 key to test MB-5 concurrency, garbage-sig non-burn, and MB-6 decision allowlist
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let dev_pub = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
        let (p, _) = mesh.start_mobile_pairing("https://local");
        let dev = mesh
            .redeem_mobile_pairing(&p.code, &p.code, "Phone", DeviceKeyAlgo::EcdsaP256, &dev_pub)
            .unwrap();
        mesh.confirm_mobile_device(&dev.device_id).unwrap();

        let sign = |card: &MobileApprovalCard, decision: &str, ts: i64| {
            let msg = format!("{}|{}|{}|{}|{}", card.approval_id, card.nonce, decision, card.canonical_hash(), ts);
            let sig = kp.sign(&rng, msg.as_bytes()).unwrap();
            SignedMobileApproval {
                device_id: dev.device_id.clone(),
                approval_id: card.approval_id.clone(),
                nonce: card.nonce.clone(),
                decision: decision.into(),
                card_hash: card.canonical_hash(),
                ts_unix: ts,
                signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
            }
        };

        let now = Utc::now().timestamp();
        let card1 = mesh.issue_approval_card("apr_allow", "payment", "Buy", "shop.example", Some("$10".into()), None, "h1");
        // Decision must be strict allowlist
        assert!(mesh.verify_signed_approval(&sign(&card1, "APPROVE", now)).unwrap_err().starts_with("DECISION_INVALID"));
        // Garbage signature must NOT burn the pending card
        let mut forged = sign(&card1, "approved", now);
        forged.signature_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
        assert!(mesh.verify_signed_approval(&forged).unwrap_err().starts_with("SIGNATURE_INVALID"));
        // Real submission still succeeds after garbage attempt
        assert_eq!(mesh.verify_signed_approval(&sign(&card1, "rejected", now)).unwrap().1, Decision::Rejected);

        // MB-5: 16 concurrent identical signed approvals -> EXACTLY 1 succeeds!
        let card2 = mesh.issue_approval_card("apr_race", "payment", "Buy", "shop.example", Some("$99".into()), None, "h2");
        let sub = sign(&card2, "approved", now);
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let m = mesh.clone();
                let s = sub.clone();
                std::thread::spawn(move || m.verify_signed_approval(&s).is_ok())
            })
            .collect();
        let ok_count = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(ok_count, 1);
    }

    #[test]
    fn mobile_pairing_validates_key_format_encodes_gateway_and_sanitizes_name() {
        let mesh = DeviceMesh::new_local("win-desktop", default_local_capabilities());
        let (_pair0, uri) = mesh.start_mobile_pairing("https://gw.example.com/a?x=1&code=FAKE");
        // Gateway URL query parameter MUST be percent-encoded so it can't inject `&code=FAKE`
        assert!(!uri.contains("&code=FAKE&code="), "uri={}", uri);
        assert!(uri.contains("%26code%3DFAKE"), "uri={}", uri);

        // Wrong P-256 key length (32 bytes instead of 65-byte uncompressed SEC1) MUST fail
        let (p1, _) = mesh.start_mobile_pairing("https://gw.example.com");
        let bad_32 = base64::engine::general_purpose::STANDARD.encode([0x04u8; 32]);
        let err1 = mesh
            .redeem_mobile_pairing(&p1.code, &p1.code, "Phone", DeviceKeyAlgo::EcdsaP256, &bad_32)
            .unwrap_err();
        assert!(err1.contains("PAIR_KEY_INVALID"), "err1={}", err1);

        // 65 bytes without 0x04 SEC1 uncompressed prefix MUST fail for P-256
        let (p2, _) = mesh.start_mobile_pairing("https://gw.example.com");
        let bad_prefix = base64::engine::general_purpose::STANDARD.encode([0x02u8; 65]);
        let err2 = mesh
            .redeem_mobile_pairing(&p2.code, &p2.code, "Phone", DeviceKeyAlgo::EcdsaP256, &bad_prefix)
            .unwrap_err();
        assert!(err2.contains("PAIR_KEY_INVALID"), "err2={}", err2);

        // Wrong Ed25519 key length (65 bytes instead of 32) MUST fail
        let (p3, _) = mesh.start_mobile_pairing("https://gw.example.com");
        let mut p256_shape = [0u8; 65];
        p256_shape[0] = 0x04;
        let bad_ed = base64::engine::general_purpose::STANDARD.encode(p256_shape);
        let err3 = mesh
            .redeem_mobile_pairing(&p3.code, &p3.code, "Phone", DeviceKeyAlgo::Ed25519, &bad_ed)
            .unwrap_err();
        assert!(err3.contains("PAIR_KEY_INVALID"), "err3={}", err3);

        // Valid 32-byte Ed25519 key with blank/control-only device name defaults cleanly
        let (p4, _) = mesh.start_mobile_pairing("https://gw.example.com");
        let good_ed = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let dev = mesh
            .redeem_mobile_pairing(&p4.code, &p4.code, "  \n\r\t  ", DeviceKeyAlgo::Ed25519, &good_ed)
            .unwrap();
        assert_eq!(dev.device_name, "Mobile device");
    }
}
