use crate::policy::url_matches_allowed_sites;
use crate::security::parse_safe_http_url;
use crate::types::AgentSession;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// Policy decision returned when checking site-level rules (never-drive auth/banking,
/// ToS bans like Coupang F10, and per-session Read-Only vs Read-Write Origin Sets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SitePolicyDecision {
    Allow,
    RequireHumanTakeover {
        host: String,
        handoff_kind: String,
        reason: String,
    },
    RequireTermsConfirmation {
        host: String,
        notice: String,
    },
    OriginReadOnly {
        host: String,
        reason: String,
    },
}

/// E4/H2: Uses the single WHATWG `parse_safe_http_url` parser (zero separate hand-written host parser!).
fn extract_host_lower(url: &str) -> Result<Option<String>, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        return Ok(None);
    }
    let parsed = parse_safe_http_url(trimmed)?;
    Ok(parsed.host_str().map(|h| h.to_ascii_lowercase()))
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{}", domain))
}

/// Hosts that Bridge agents MUST NEVER drive automatically (MASTER_PROMPT v1.1 §1 & cef-derisk-memo §5/§8).
/// Always handed directly to the human via `ask_human(kind="takeover" | "pass" | "kakaopay" | "toss" | "bank_app")`.
fn check_never_drive_host(host: &str) -> Option<(&'static str, &'static str)> {
    if host_matches(host, "accounts.google.com") {
        return Some((
            "takeover",
            "HUMAN_TAKEOVER_REQUIRED: Bridge agents never drive accounts.google.com sign-in or OAuth pages. Please complete Google sign-in manually.",
        ));
    }
    if host_matches(host, "passauth.co.kr")
        || host_matches(host, "nice.checkplus.co.kr")
        || host_matches(host, "cert.kcb.co.kr")
        || host_matches(host, "sktpass.com")
    {
        return Some((
            "pass",
            "HUMAN_TAKEOVER_REQUIRED: Korean PASS identity verification must be completed directly by the user.",
        ));
    }
    if host_matches(host, "kakaopay.com") || host_matches(host, "pay-api.kakao.com") {
        return Some((
            "kakaopay",
            "HUMAN_TAKEOVER_REQUIRED: KakaoPay authentication/payment must be completed directly by the user.",
        ));
    }
    if host_matches(host, "auth.toss.im") || host_matches(host, "pay.toss.im") {
        return Some((
            "toss",
            "HUMAN_TAKEOVER_REQUIRED: Toss authentication/payment must be completed directly by the user.",
        ));
    }
    if host.ends_with(".bank")
        || host_matches(host, "kbstar.com")
        || host_matches(host, "shinhan.com")
        || host_matches(host, "wooribank.com")
        || host_matches(host, "hanabank.com")
        || host_matches(host, "kakaobank.com")
    {
        return Some((
            "bank_app",
            "HUMAN_TAKEOVER_REQUIRED: Banking and financial identity portals are never driven automatically.",
        ));
    }
    None
}

/// Sites whose published Terms of Service restrict automated AI agents (MASTER_PROMPT Principle 5 & Fixture F10).
fn check_site_terms_restriction(host: &str) -> Option<&'static str> {
    if host_matches(host, "coupang.com") {
        return Some(
            "SITE_TERMS_WARNING: Coupang's Terms of Service (updated Dec 4, 2026) prohibit AI agent / automated access without prior written approval. Confirm explicitly before continuing or handle manually.",
        );
    }
    None
}

/// Tracks per-session operator confirmations for sites with ToS agent restrictions (e.g. Coupang F10)
/// and evaluates site-level security & Origin Set rules.
#[derive(Clone, Default)]
pub struct SiteTermsGuard {
    confirmed: Arc<Mutex<HashMap<String, HashSet<String>>>>,
}

impl SiteTermsGuard {
    pub fn confirm_site_for_session(&self, session_id: &str, host_or_url: &str) {
        let host = extract_host_lower(host_or_url)
            .ok()
            .flatten()
            .unwrap_or_else(|| host_or_url.trim().to_ascii_lowercase());
        if host.is_empty() {
            return;
        }
        self.confirmed
            .lock()
            .unwrap()
            .entry(session_id.to_string())
            .or_default()
            .insert(host);
    }

    pub fn is_confirmed(&self, session_id: &str, host: &str) -> bool {
        self.confirmed
            .lock()
            .unwrap()
            .get(session_id)
            .map(|set| set.iter().any(|h| host_matches(host, h)))
            .unwrap_or(false)
    }

    pub fn evaluate(
        &self,
        session: &AgentSession,
        target_url: &str,
        is_mutating: bool,
    ) -> SitePolicyDecision {
        let host = match extract_host_lower(target_url) {
            Ok(Some(h)) => h,
            Ok(None) => return SitePolicyDecision::Allow,
            Err(reason) => {
                // E4 fail-closed: malformed/backslash/userinfo URLs cannot bypass site_terms!
                return SitePolicyDecision::OriginReadOnly {
                    host: "invalid".to_string(),
                    reason: format!("SITE_URL_REJECTED: {}", reason),
                };
            }
        };

        // 1. Never-drive sensitive identity / OAuth / banking portals (always human takeover)
        if let Some((handoff_kind, reason)) = check_never_drive_host(&host) {
            return SitePolicyDecision::RequireHumanTakeover {
                host,
                handoff_kind: handoff_kind.to_string(),
                reason: reason.to_string(),
            };
        }

        // 2. Site Terms of Service restriction warning (e.g., Coupang Dec 4, 2026 terms — F10)
        if let Some(notice) = check_site_terms_restriction(&host) {
            if !self.is_confirmed(&session.id, &host) {
                return SitePolicyDecision::RequireTermsConfirmation {
                    host,
                    notice: notice.to_string(),
                };
            }
        }

        // 3. Per-session Origin Sets: Read-Only vs Read-Write origins (§5.4)
        if is_mutating {
            if !session.read_only_origins.is_empty()
                && url_matches_allowed_sites(target_url, &session.read_only_origins)
            {
                return SitePolicyDecision::OriginReadOnly {
                    host: host.clone(),
                    reason: format!(
                        "ORIGIN_READ_ONLY: \"{}\" is in session \"{}\"'s read-only origin set; mutating actions are blocked.",
                        host, session.name
                    ),
                };
            }
            if !session.read_write_origins.is_empty()
                && !url_matches_allowed_sites(target_url, &session.read_write_origins)
            {
                return SitePolicyDecision::OriginReadOnly {
                    host: host.clone(),
                    reason: format!(
                        "ORIGIN_READ_ONLY: \"{}\" is not in session \"{}\"'s read-write origin set; mutating actions require explicit write elevation.",
                        host, session.name
                    ),
                };
            }
        }

        SitePolicyDecision::Allow
    }
}
