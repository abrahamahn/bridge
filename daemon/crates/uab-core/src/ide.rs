use crate::security::parse_safe_http_url;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use url::Url;

/// Canonical privilege-boundary error code for R-IDE-1 and R-IDE-2 (ADR-0003).
pub const IDE_ORIGIN_FORBIDDEN_MSG: &str = "IDE_ORIGIN_FORBIDDEN: Embedded IDE origin is privileged (integrated terminal & workspace access) and hard-blocked from all browser agent tools, web links, forms, redirects, and popups (R-IDE-1/R-IDE-2). Use os_fs_* and os_shell_run instead.";

/// Returns `true` if `host` is the dedicated IDE loopback hostname (`ide.localhost` or `*.ide.localhost`).
pub fn is_ide_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "ide.localhost" || h.ends_with(".ide.localhost")
}

/// Returns `true` if `host` resolves to local loopback or unspecified interface (`127.0.0.0/8`,
/// `localhost`, `*.localhost`, `::1`, `::`, `0.0.0.0`, IPv4-mapped IPv6 `::ffff:127.x.x.x`).
fn is_loopback_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.starts_with("127.") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    false
}

/// Parses HTTP(S) or WS(S) URLs to inspect host + port even if the scheme is non-HTTP (e.g. `ws://ide.localhost:8080`).
fn parse_host_and_port(raw_url: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw_url.trim();
    if let Ok(u) = parse_safe_http_url(trimmed) {
        let host = u.host_str()?.to_ascii_lowercase();
        return Some((host, u.port_or_known_default()));
    }
    if let Ok(u) = Url::parse(trimmed) {
        let host = u.host_str()?.to_ascii_lowercase();
        return Some((host, u.port_or_known_default()));
    }
    None
}

/// Static host check (`ide.localhost` / `*.ide.localhost`) that applies even before an IDE process starts.
pub fn is_static_ide_url(raw_url: &str) -> bool {
    if let Some((host, _)) = parse_host_and_port(raw_url)
        && is_ide_hostname(&host)
    {
        return true;
    }
    // Fail-closed on malformed authority strings mentioning `ide.localhost` (e.g. parser-differential tricks)
    let lower = raw_url.trim().to_ascii_lowercase();
    if let Some(after) = lower.find("://").map(|i| &lower[i + 3..]) {
        let auth = after.split(['/', '?', '#']).next().unwrap_or("");
        let host_part = auth.rsplit('@').next().unwrap_or(auth);
        let host_only = host_part.split(':').next().unwrap_or(host_part);
        if is_ide_hostname(host_only) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct GuardState {
    /// Active loopback port(s) owned by the embedded IDE public security gateway (G89: backend is a Unix socket!).
    active_ports: Vec<u16>,
    /// Active per-launch IDE secrets (both plaintext launch secret & config hash; used strictly for leak prevention & redaction).
    active_secrets: Vec<String>,
}

/// Shared runtime guard enforcing ADR-0003 `R-IDE-1`, `R-IDE-2`, and `R-IDE-4`:
/// - Blocks ALL browser agent tools AND web-triggered navigations/forms/redirects/popups from ever
///   reaching `ide.localhost` (any port) OR any loopback URL targeting any active IDE port!
/// - Tracks the active per-launch secret solely to block/redact accidental exfil in snapshots,
///   audit logs, approval cards, typed inputs, or relay messages.
#[derive(Clone, Default)]
pub struct IdeOriginGuard {
    state: Arc<Mutex<GuardState>>,
}

impl IdeOriginGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a single active IDE port BEFORE spawning `code-server`.
    pub fn register_port(&self, port: u16) {
        self.register_ports(&[port]);
    }

    /// Registers all active IDE ports (public security proxy + internal backend) BEFORE spawning.
    pub fn register_ports(&self, ports: &[u16]) {
        self.state.lock().unwrap().active_ports = ports.to_vec();
    }

    /// Clears all active IDE ports and wipes all tracked active secrets after teardown.
    pub fn clear_port(&self) {
        let mut st = self.state.lock().unwrap();
        st.active_ports.clear();
        for sec in &mut st.active_secrets {
            sec.clear();
        }
        st.active_secrets.clear();
    }

    pub fn active_port(&self) -> Option<u16> {
        self.state.lock().unwrap().active_ports.first().copied()
    }

    pub fn active_ports(&self) -> Vec<u16> {
        self.state.lock().unwrap().active_ports.clone()
    }

    /// Tracks a single active per-launch secret in memory so Core can block/redact it from all surfaces.
    pub fn set_active_secret(&self, secret: Option<String>) {
        self.set_active_secrets(secret.into_iter().collect());
    }

    /// Tracks all active per-launch IDE secrets (plaintext password + SHA-256 hash) for leak prevention/redaction.
    pub fn set_active_secrets(&self, secrets: Vec<String>) {
        let mut st = self.state.lock().unwrap();
        for prev in &mut st.active_secrets {
            prev.clear();
        }
        st.active_secrets = secrets
            .into_iter()
            .filter(|s| s.len() >= 16)
            .collect();
    }

    /// Returns `true` if `text` contains any active per-launch IDE secret (ignoring invisible chars).
    pub fn contains_secret(&self, text: &str) -> bool {
        let st = self.state.lock().unwrap();
        if st.active_secrets.is_empty() {
            return false;
        }
        if st.active_secrets.iter().any(|sec| text.contains(sec.as_str())) {
            return true;
        }
        let cleaned = crate::critic::strip_invisible_chars(text);
        st.active_secrets
            .iter()
            .any(|sec| cleaned.contains(sec.as_str()))
    }

    /// Redacts any occurrence of any active per-launch IDE secret from `text`.
    pub fn redact_secret(&self, text: &str) -> String {
        let st = self.state.lock().unwrap();
        if st.active_secrets.is_empty() {
            return text.to_string();
        }
        let mut out = text.to_string();
        for sec in &st.active_secrets {
            if out.contains(sec.as_str()) {
                out = out.replace(sec.as_str(), "[REDACTED_IDE_SECRET]");
            }
        }
        out
    }

    /// Returns `true` if `raw_url` targets `ide.localhost` OR any active loopback IDE port.
    pub fn is_ide_url(&self, raw_url: &str) -> bool {
        if is_static_ide_url(raw_url) {
            return true;
        }
        let ports = self.active_ports();
        if ports.is_empty() {
            return false;
        }
        if let Some((host, Some(port))) = parse_host_and_port(raw_url)
            && ports.contains(&port)
            && is_loopback_host(&host)
        {
            return true;
        }
        false
    }

    /// Fails closed with `IDE_ORIGIN_FORBIDDEN` whenever `raw_url` targets the embedded IDE.
    pub fn check_url(&self, raw_url: &str) -> Result<(), String> {
        if self.is_ide_url(raw_url) {
            return Err(IDE_ORIGIN_FORBIDDEN_MSG.to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r_ide_1_and_2_blocks_ide_localhost_and_active_loopback_port_variants() {
        let guard = IdeOriginGuard::new();

        // Even with no active port, ide.localhost (any port/scheme/subdomain) is ALWAYS blocked!
        for blocked in [
            "http://ide.localhost:8080/",
            "http://ide.localhost:8080/?folder=/workspace",
            "https://ide.localhost/",
            "http://sub.ide.localhost:12345/terminal",
            "ws://ide.localhost:8080/ws",
            "http://IDE.LOCALHOST.:9000/",
        ] {
            assert!(guard.is_ide_url(blocked), "should block {}", blocked);
            assert!(guard.check_url(blocked).unwrap_err().starts_with("IDE_ORIGIN_FORBIDDEN"));
        }

        // Normal loopback services (Core :4890, Relay :4789) are NOT blocked before registration
        assert!(!guard.is_ide_url("http://127.0.0.1:4890/"));
        assert!(!guard.is_ide_url("http://127.0.0.1:4789/"));
        assert!(!guard.is_ide_url("http://localhost:3000/"));

        // Register ephemeral public + backend IDE ports -> ALL loopback aliases for BOTH ports are blocked!
        guard.register_ports(&[51234, 51236]);
        for blocked_port in [
            "http://127.0.0.1:51234/",
            "http://127.0.0.1:51236/",
            "http://127.0.0.1:51234/?folder=/tmp",
            "http://localhost:51234/",
            "http://localhost:51236/",
            "http://[::1]:51234/",
            "http://127.0.0.2:51234/",
            "http://127.1:51234/",
            "http://0x7f000001:51234/",
            "http://[::ffff:127.0.0.1]:51234/",
            "http://[::]:51234/",
            "http://0.0.0.0:51234/",
            "http://foo.localhost:51234/",
            "ws://127.0.0.1:51234/",
        ] {
            assert!(guard.is_ide_url(blocked_port), "should block active port {}", blocked_port);
        }
        // Other ports on 127.0.0.1 stay unaffected
        assert!(!guard.is_ide_url("http://127.0.0.1:51235/"));
        assert!(!guard.is_ide_url("https://github.com/"));

        guard.set_active_secrets(vec![
            "deadbeef1234567890abcdef12345678".into(),
            "99887766554433221100ffeeddccbbaa".into(),
        ]);
        assert!(guard.contains_secret("leak deadbeef1234567890abcdef12345678 here"));
        assert!(guard.contains_secret("hash=99887766554433221100ffeeddccbbaa"));
        assert!(guard.contains_secret("deadbeef\u{200B}1234567890abcdef12345678"));
        assert_eq!(
            guard.redact_secret("pw=deadbeef1234567890abcdef12345678 h=99887766554433221100ffeeddccbbaa"),
            "pw=[REDACTED_IDE_SECRET] h=[REDACTED_IDE_SECRET]"
        );

        guard.clear_port();
        assert!(!guard.is_ide_url("http://127.0.0.1:51234/"));
        assert!(!guard.is_ide_url("http://127.0.0.1:51236/"));
        assert!(!guard.contains_secret("deadbeef1234567890abcdef12345678"));
        // ide.localhost stays blocked even after clear
        assert!(guard.is_ide_url("http://ide.localhost:51234/"));
    }
}
