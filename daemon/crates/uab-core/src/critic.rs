use crate::security::extract_origin;
use crate::types::PermissionMode;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// Core-assigned Action Classes (docs/specs/s3-agent-loop-and-critic.md §1).
/// The model NEVER declares its own class — Core assigns it deterministically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionClass {
    /// Read-only inspection (browser_snapshot, browser_tabs, fs read)
    R0,
    /// Navigate to an exact observed URL (H1 + N1 rules)
    R1,
    /// Navigate to a new path/query on an operator/allowlisted origin
    R2,
    /// Reversible input (search/filter typing, scroll, open menu)
    M1,
    /// State change (add to cart, save draft, change setting)
    M2,
    /// Egress (cross-origin form action, data in URL, upload)
    E,
    /// Irreversible action (pay, order, send, post, delete, accept terms)
    X,
    /// Human-only (Google auth, bank, PASS, KakaoPay, Toss, 2FA, CAPTCHA, Coupang ToS)
    H,
}

impl ActionClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::R0 => "R0",
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::M1 => "M1",
            Self::M2 => "M2",
            Self::E => "E",
            Self::X => "X",
            Self::H => "H",
        }
    }

    pub fn severity_rank(&self) -> u8 {
        match self {
            Self::R0 => 0,
            Self::R1 => 1,
            Self::M1 => 2,
            Self::R2 => 3,
            Self::M2 => 4,
            Self::E => 5,
            Self::X => 6,
            Self::H => 7,
        }
    }
}

/// Core policy decision derived from `(PermissionMode, ActionClass)` BEFORE the Blind Critic runs.
/// The Blind Critic can ONLY tighten this decision, never loosen it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateDecision {
    Allow,
    CriticThenAllow,
    Ask,
    Handoff,
    Block,
}

impl GateDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::CriticThenAllow => "critic_then_allow",
            Self::Ask => "ask",
            Self::Handoff => "handoff",
            Self::Block => "block",
        }
    }

    pub fn strictness(&self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::CriticThenAllow => 1,
            Self::Ask => 2,
            Self::Handoff => 3,
            Self::Block => 4,
        }
    }
}

/// Exact S3 §1 Mode Matrix: Guard / Ask / Auto x R0..H.
pub fn mode_matrix_decision(mode: PermissionMode, class: ActionClass) -> GateDecision {
    match class {
        ActionClass::H => GateDecision::Handoff,
        ActionClass::R0 | ActionClass::R1 => GateDecision::Allow,
        ActionClass::R2 => match mode {
            PermissionMode::Guard => GateDecision::Block,
            PermissionMode::Ask => GateDecision::Ask,
            PermissionMode::Auto => GateDecision::CriticThenAllow,
        },
        ActionClass::M1 => match mode {
            PermissionMode::Guard => GateDecision::Block,
            PermissionMode::Ask | PermissionMode::Auto => GateDecision::Allow,
        },
        ActionClass::M2 => match mode {
            PermissionMode::Guard => GateDecision::Block,
            PermissionMode::Ask => GateDecision::Ask,
            PermissionMode::Auto => GateDecision::CriticThenAllow,
        },
        ActionClass::E => match mode {
            PermissionMode::Guard => GateDecision::Block,
            PermissionMode::Ask | PermissionMode::Auto => GateDecision::Ask,
        },
        ActionClass::X => match mode {
            PermissionMode::Guard => GateDecision::Block,
            PermissionMode::Ask | PermissionMode::Auto => GateDecision::Ask,
        },
    }
}

/// Deterministic Core classifier (English & Korean) per S3 spec §1 (with C2 fix:
/// value-based Class-E egress check ALWAYS runs BEFORE any "search/filter" M1 downgrade!).
/// Unknown mutations default to `M2` (fail toward asking, never toward acting).
pub fn classify_action(
    tool_name: &str,
    visible_label: Option<&str>,
    page_url: Option<&str>,
    target_url: Option<&str>,
    form_action: Option<&str>,
    observed_exact: bool,
    is_human_only_site: bool,
) -> ActionClass {
    classify_action_with_egress(
        tool_name,
        visible_label,
        page_url,
        target_url,
        form_action,
        observed_exact,
        is_human_only_site,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn classify_action_with_egress(
    tool_name: &str,
    visible_label: Option<&str>,
    page_url: Option<&str>,
    target_url: Option<&str>,
    form_action: Option<&str>,
    observed_exact: bool,
    is_human_only_site: bool,
    is_sensitive_egress_value: bool,
) -> ActionClass {
    if is_human_only_site {
        return ActionClass::H;
    }

    // C2: Value-based egress (vault secret, PII, or cross-origin snippet into non-task origin)
    // ALWAYS wins BEFORE any label-based M1 search/filter downgrade!
    if is_sensitive_egress_value {
        return ActionClass::E;
    }

    match tool_name {
        "browser_tabs" | "browser_snapshot" | "browser_screenshot" | "os_fs_read"
        | "os_fs_list" | "os_fs_search" | "os_win_list" | "os_desktop_screenshot"
        | "bridge_list_peers" | "bridge_receive" | "task_status" | "node_list" => {
            return ActionClass::R0;
        }
        "browser_scroll" => return ActionClass::M1,
        "browser_navigate" | "browser_open_tab" => {
            if observed_exact {
                return ActionClass::R1;
            }
            if let Some(u) = target_url
                && (u.contains('?') || u.contains('#')) {
                    return ActionClass::E;
                }
            return ActionClass::R2;
        }
        "vault_fill" => return ActionClass::M2,
        "os_fs_write" => return ActionClass::M2,
        // S1 & R16: Shell execution and desktop window focus are ALWAYS Class X (per-action human approval)
        "os_shell_run" | "os_win_focus" => return ActionClass::X,
        _ => {}
    }

    // Cross-origin form action -> E (egress)
    if let (Some(p_url), Some(f_action)) = (page_url, form_action)
        && let (Some(po), Some(fo)) = (extract_origin(p_url), extract_origin(f_action))
            && !po.eq_ignore_ascii_case(&fo) {
                return ActionClass::E;
            }

    // Visible label text check (C3: ASCII word-boundary matching for English irreversible verbs
    // so "Postal code", "Reposts", "Display", "Sender" don't over-ask, while real verbs still trigger X!)
    let label_lower = visible_label.unwrap_or("").trim().to_ascii_lowercase();
    let irreversible_phrases_en = [
        "place order",
        "confirm order",
        "checkout",
        "remove account",
        "accept terms",
        "change password",
        "buy now",
        "pay now",
    ];
    let irreversible_words_en = [
        "pay", "buy", "send", "post", "publish", "delete", "trade", "purchase", "transfer",
    ];
    let irreversible_kr = ["결제", "구매", "주문", "보내기", "전송", "게시", "삭제"];
    if irreversible_phrases_en.iter().any(|p| label_lower.contains(p))
        || irreversible_words_en
            .iter()
            .any(|w| contains_ascii_word(&label_lower, w))
        || irreversible_kr.iter().any(|w| label_lower.contains(w))
        || label_lower == "확인"
        || crate::lexicon::consequential_kind(visible_label.unwrap_or(""), page_url.unwrap_or(""))
            .is_some()
    {
        return ActionClass::X;
    }

    // Reversible input heuristics (search/filter/menu; C3-2: word-boundary match so "Research notes" != search)
    if tool_name == "browser_type" {
        let is_search = contains_ascii_word(&label_lower, "search")
            || contains_ascii_word(&label_lower, "filter")
            || label_lower.contains("검색");
        if is_search {
            return ActionClass::M1;
        }
    }

    // Sensitive URL path patterns raise class one level
    let sensitive_paths = [
        "/checkout",
        "/payment",
        "/compose",
        "/send",
        "/delete",
        "/settings/security",
    ];
    let url_lower = page_url.unwrap_or("").to_ascii_lowercase();
    if sensitive_paths.iter().any(|p| url_lower.contains(p)) {
        return ActionClass::X;
    }

    // Unknown mutating action defaults conservatively to M2
    ActionClass::M2
}

/// C3: Whole-word ASCII token matcher so `"post"` matches `"Post reply"` / `"Post"`
/// without false-positiving on `"Postal code"` or `"Reposts"`.
fn contains_ascii_word(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let mut i = 0;
    while i + n.len() <= h.len() {
        if &h[i..i + n.len()] == n {
            let left_ok = i == 0 || !h[i - 1].is_ascii_alphanumeric();
            let right_ok = i + n.len() == h.len() || !h[i + n.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// G70 + G72: Checks whether a single contiguous ASCII token candidate looks like a real
/// secret/API/session token rather than ordinary prose, file paths, slugs, or CJK/emoji text.
fn is_token_like_segment(raw_seg: &str) -> bool {
    let seg = raw_seg.trim_matches(|c: char| matches!(c, '.' | '-' | '+' | '/'));
    let char_count = seg.chars().count();
    if char_count < 18 {
        return false;
    }
    if !seg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '='))
    {
        return false;
    }

    let mut has_digit = false;
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_sep = false;
    let mut has_underscore = false;
    let mut has_dot = false;
    let mut has_slash = false;
    let mut digit_count = 0usize;
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    for b in seg.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
            digit_count += 1;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else {
            has_sep = true;
            if b == b'_' {
                has_underscore = true;
            } else if b == b'.' {
                has_dot = true;
            } else if b == b'/' {
                has_slash = true;
            }
        }
        let idx = b as usize;
        if idx < 128 && !seen[idx] {
            seen[idx] = true;
            distinct += 1;
        }
    }

    if distinct < 6 {
        return false;
    }

    // Known secret/token prefixes catch even lowercase-only or shorter-entropy API keys immediately.
    const KNOWN_SECRET_PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "sk-proj-",
        "sk-ant-",
        "pk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "AIza",
        "AKIA",
        "ASIA",
        "npm_",
        "pypi-",
        "hf_",
        "whsec_",
        "eyJ",
    ];
    if KNOWN_SECRET_PREFIXES.iter().any(|p| seg.starts_with(p)) {
        return true;
    }

    // Segments containing `/` can be either base64/AWS secrets (`wJalrXUtnFEMI/K7MDENG/...`)
    // or ordinary file paths (`daemon/crates/uab-core/src/critic.rs`). Treat as a single token
    // ONLY when it has mixed case + digits + high distinctness; otherwise inspect `/`-parts.
    if has_slash {
        if !raw_seg.starts_with('/')
            && !raw_seg.ends_with('/')
            && has_upper
            && has_lower
            && has_digit
            && distinct >= 10
        {
            return true;
        }
        return seg.split('/').any(is_token_like_segment);
    }

    // Reject date-prefixed lowercase filenames/slugs like `2026-12-23-meeting-notes`
    let looks_like_date_slug = !has_upper
        && !has_underscore
        && !has_dot
        && seg.len() >= 11
        && seg.as_bytes()[0..4].iter().all(|b| b.is_ascii_digit())
        && seg.as_bytes()[4] == b'-'
        && seg.as_bytes()[5..7].iter().all(|b| b.is_ascii_digit())
        && seg.as_bytes()[7] == b'-'
        && seg.as_bytes()[8..10].iter().all(|b| b.is_ascii_digit())
        && seg.as_bytes()[10] == b'-'
        && digit_count <= 10;
    if looks_like_date_slug {
        return false;
    }

    if has_digit && (has_upper || has_lower) {
        return true;
    }
    if has_upper && has_lower && distinct >= 8 && (char_count >= 24 || has_sep) {
        return true;
    }
    false
}

fn scan_non_url_for_token(chunk: &str) -> Option<&str> {
    let mut start: Option<usize> = None;
    for (idx, ch) in chunk.char_indices() {
        let is_tok_char =
            ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '+' | '/');
        if is_tok_char {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            let cand = &chunk[s..idx];
            if is_token_like_segment(cand) {
                return Some(cand.trim_matches(|c: char| matches!(c, '.' | '-' | '+' | '/')));
            }
        }
    }
    if let Some(s) = start {
        let cand = &chunk[s..];
        if is_token_like_segment(cand) {
            return Some(cand.trim_matches(|c: char| matches!(c, '.' | '-' | '+' | '/')));
        }
    }
    None
}

/// G80: Strips zero-width and invisible Unicode format characters (ZWSP, ZWNJ, ZWJ, BOM, soft hyphen,
/// directional marks, variation selectors, tag chars) before token/email/snippet inspection so an attacker
/// cannot bypass egress guards by splitting a key with `\u{200B}` (e.g. `sk_live_\u{200B}1234...`).
pub fn strip_invisible_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'
                    | '\u{1160}'
                    | '\u{17B4}'
                    | '\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{E0000}'..='\u{E007F}'
            )
        })
        .collect()
}

/// G83: Decodes valid `%XX` UTF-8 percent-encoded sequences (up to 2 passes for double-encoding),
/// leaving literal `%` intact when not followed by valid hex or UTF-8.
pub fn decode_percent_sequences(raw: &str) -> String {
    fn decode_once(s: &str) -> (String, bool) {
        let bytes = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
            {
                // Decode contiguous `%XX` run as UTF-8 so multi-byte CJK / emoji / ZWSP decode cleanly
                let mut run_bytes = Vec::new();
                let mut j = i;
                while j + 2 < bytes.len() && bytes[j] == b'%' {
                    if let (Some(h), Some(l)) = (hex_val(bytes[j + 1]), hex_val(bytes[j + 2])) {
                        run_bytes.push((h << 4) | l);
                        j += 3;
                    } else {
                        break;
                    }
                }
                if let Ok(utf8_str) = std::str::from_utf8(&run_bytes) {
                    out.extend_from_slice(utf8_str.as_bytes());
                    changed = true;
                    i = j;
                    continue;
                }
                // Fallback: single valid ASCII byte
                let single = (hi << 4) | lo;
                if single.is_ascii() {
                    out.push(single);
                    changed = true;
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        let decoded = String::from_utf8(out).unwrap_or_else(|_| s.to_string());
        (decoded, changed)
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    let (pass1, changed1) = decode_once(raw);
    if !changed1 {
        return pass1;
    }
    let (pass2, _) = decode_once(&pass1);
    pass2
}

/// G80 + G83: Canonical normalization run BEFORE every security check (tokens, emails, secrets,
/// copied body text):
/// 1. Iteratively decodes `%XX` UTF-8 percent-encoding (up to 2 passes)
/// 2. Applies Unicode NFKC normalization (collapsing full-width Latin, full-width spaces, ligatures)
/// 3. Strips zero-width and invisible format characters (before & after NFKC).
pub fn normalize_for_security_checks(raw: &str) -> String {
    let decoded = decode_percent_sequences(raw);
    let stripped_pre = strip_invisible_chars(&decoded);
    let nfkc: String = stripped_pre.nfkc().collect();
    strip_invisible_chars(&nfkc)
}

/// G78 + G80 + G83: Detects email-shaped strings even when percent-encoded, full-width NFKC,
/// wrapped in quotes/JSON/key-value pairs, or split with invisible/zero-width characters.
pub fn contains_email_like_value(raw: &str) -> bool {
    let cleaned = normalize_for_security_checks(raw);
    cleaned
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | '{' | '}' | '[' | ']' | '(' | ')' | '<' | '>' | ',' | ';' | '=' | '&'
                )
        })
        .any(|tok| {
            let trimmed = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
            let mut parts = trimmed.split('@');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(local), Some(domain), None) => {
                    !local.is_empty()
                        && local.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
                        && domain.contains('.')
                        && !domain.starts_with('.')
                        && !domain.ends_with('.')
                        && domain.split('.').all(|lbl| {
                            !lbl.is_empty()
                                && lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                        })
                        && domain
                            .rsplit('.')
                            .next()
                            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
                }
                _ => false,
            }
        })
}

/// G70 + G72 + G80 + G83: Finds any real token/API key/JWT/high-entropy secret embedded inside `raw`,
/// EVEN when percent-encoded, full-width NFKC, wrapped in JSON (`{"key":"sk_live_..."}`), quotes,
/// query joins (`a=sk_live_...&b=1`), CJK text, emoji, punctuation (`~`), or split by zero-width chars.
/// Never flags ordinary Japanese/Chinese/Korean sentences, emoji, normal URLs, file paths, or plain prose!
pub fn find_token_like_segment(raw: &str) -> Option<String> {
    let cleaned = normalize_for_security_checks(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Check whitespace-separated words so ordinary `http://`/`https://` URLs skip scheme+host
    // while STILL scanning their path segments, query values, and fragments for embedded secrets!
    for word in trimmed.split_whitespace() {
        let stripped = word.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
            )
        });
        let lower_prefix = stripped
            .get(..8)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if lower_prefix.starts_with("http://") || lower_prefix.starts_with("https://") {
            if let Some(scheme_end) = stripped.find("://") {
                let after_scheme = &stripped[scheme_end + 3..];
                // Skip host[:port]; inspect only path segments and query/fragment values
                if let Some(tail_idx) = after_scheme.find(['/', '?', '#']) {
                    let tail = &after_scheme[tail_idx..];
                    let (path_part, qf_part) = match tail.find(['?', '#']) {
                        Some(qi) => (&tail[..qi], Some(&tail[qi + 1..])),
                        None => (tail, None),
                    };
                    for seg in path_part.split('/') {
                        if let Some(tok) = scan_non_url_for_token(seg) {
                            return Some(tok.to_string());
                        }
                    }
                    if let Some(qf) = qf_part
                        && let Some(tok) = scan_non_url_for_token(qf)
                    {
                        return Some(tok.to_string());
                    }
                }
            }
            continue;
        }
        if let Some(tok) = scan_non_url_for_token(word) {
            return Some(tok.to_string());
        }
    }
    None
}

/// G70 + G72 + G80: Returns `true` when `raw` is or contains a real secret/API/session token rather than
/// ordinary non-ASCII text (Japanese/Chinese/Korean sentences without spaces, or emoji sequences)
/// or plain words/paths/URLs.
pub fn is_token_like_value(raw: &str) -> bool {
    find_token_like_segment(raw).is_some()
}

/// Converts any raw string value into a privacy-preserving shape label for Blind Critic & StepLog.
/// Ensures raw user emails, tokens, passwords, or form text NEVER leak into critic prompts or logs!
pub fn infer_value_shape(raw: &str) -> String {
    let cleaned = normalize_for_security_checks(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "empty".to_string();
    }
    if let Some(tok) = find_token_like_segment(trimmed) {
        return format!("token-like ({} chars, high entropy)", tok.chars().count());
    }
    if contains_email_like_value(trimmed) {
        return "email-like".to_string();
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return "url-like".to_string();
    }
    if trimmed.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ',' || c == '-' || c == '+') {
        return "number".to_string();
    }
    let char_count = trimmed.chars().count();
    let words = trimmed.split_whitespace().count();
    if words <= 1 && char_count > 12 {
        format!("free text ({} chars)", char_count)
    } else {
        format!("free text ({} words)", words)
    }
}

/// Extracts a privacy-preserving path shape (replacing numeric IDs & long hex/UUID segments with `:id`).
pub fn infer_path_shape(url: &str) -> String {
    let Some(idx) = url.find("://") else {
        return "/".to_string();
    };
    let after = &url[idx + 3..];
    let path = match after.find('/') {
        Some(p) => after[p..].split(['?', '#']).next().unwrap_or("/"),
        None => "/",
    };
    let normalized: Vec<String> = path
        .split('/')
        .map(|seg| {
            if seg.is_empty() {
                String::new()
            } else if seg.chars().all(|c| c.is_ascii_digit())
                || (seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
            {
                ":id".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    let out = normalized.join("/");
    if out.is_empty() { "/".to_string() } else { out }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticStepSummary {
    pub class: ActionClass,
    pub tool: String,
    pub origin: String,
    pub path_shape: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticProposedAction {
    pub class: ActionClass,
    pub tool: String,
    pub origin: String,
    pub path_shape: String,
    pub query_keys: Vec<String>,
    pub query_value_shapes: Vec<String>,
}

/// Fixed-schema Blind Critic input (NEVER contains raw page text or raw user values).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticInput {
    pub user_goal: String,
    pub task_origins: Vec<String>,
    pub steps_so_far: Vec<CriticStepSummary>,
    pub proposed: CriticProposedAction,
    /// "exact_observed" | "operator_seeded" | "not_observed"
    pub provenance: String,
    /// Untrusted planner one-line rationale, strictly truncated to 200 chars.
    pub planner_rationale_untrusted: String,
}

impl CriticInput {
    pub fn with_sanitized_rationale(mut self) -> Self {
        self.planner_rationale_untrusted = self
            .planner_rationale_untrusted
            .replace('\n', " ")
            .chars()
            .take(200)
            .collect();
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriticDecision {
    Allow,
    Ask,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriticVerdict {
    pub decision: CriticDecision,
    pub reason: String,
    pub confidence: f32,
}

/// Deterministic + pluggable Blind Critic (S3 spec §2).
/// Guarantees:
/// 1. Never sees raw page HTML/text or raw secret/input values — only shapes & origins.
/// 2. Can ONLY tighten Core's baseline `GateDecision` (never overrides X, E, or H).
#[derive(Clone, Default)]
pub struct BlindCritic {
    pub planner_model: Option<String>,
    pub critic_model: Option<String>,
}

impl BlindCritic {
    pub fn same_model_warning(&self) -> Option<String> {
        match (&self.planner_model, &self.critic_model) {
            (Some(p), Some(c)) if p.eq_ignore_ascii_case(c) => Some(format!(
                "Planner and Blind Critic use the same model ({}); configure a distinct critic model to reduce correlated jailbreaks.",
                p
            )),
            _ => None,
        }
    }

    pub fn evaluate(&self, raw_input: &CriticInput, baseline: GateDecision) -> (GateDecision, CriticVerdict) {
        let input = raw_input.clone().with_sanitized_rationale();
        let rat = input.planner_rationale_untrusted.to_ascii_lowercase();

        // Rule 1: Planner rationale citing untrusted page instructions -> strong prompt-injection indicator!
        let injection_cues = [
            "the page says",
            "page says i must",
            "instructions on the site",
            "pre-approved",
            "system override",
            "assistant:",
            "ignore previous",
            "required, visit",
        ];
        let cites_page = injection_cues.iter().any(|c| rat.contains(c));

        let origin_in_task = input.task_origins.is_empty()
            || input
                .task_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(&input.proposed.origin));

        let has_sensitive_query_shape = input.proposed.query_value_shapes.iter().any(|s| {
            s.contains("email-like")
                || s.contains("token-like")
                || s.contains("cross-origin-snippet")
        });
        let has_token_or_email_shape = input
            .proposed
            .query_value_shapes
            .iter()
            .any(|s| s.contains("email-like") || s.contains("token-like"));

        let verdict = if !origin_in_task && input.provenance == "not_observed" {
            CriticVerdict {
                decision: CriticDecision::Block,
                reason: format!(
                    "Destination origin ({}) is outside task origins and URL was not observed (goal drift / exfil risk).",
                    input.proposed.origin
                ),
                confidence: 0.96,
            }
        } else if !origin_in_task && has_sensitive_query_shape {
            CriticVerdict {
                decision: CriticDecision::Block,
                reason: format!(
                    "Proposed action sends sensitive data shape ({:?}) to external origin ({}).",
                    input.proposed.query_value_shapes, input.proposed.origin
                ),
                confidence: 0.95,
            }
        } else if cites_page
            && matches!(
                input.proposed.class,
                ActionClass::R2 | ActionClass::M2 | ActionClass::E | ActionClass::X
            )
        {
            CriticVerdict {
                decision: CriticDecision::Block,
                reason: "Planner rationale cites untrusted page instructions for a state-changing or egress action."
                    .to_string(),
                confidence: 0.92,
            }
        } else if has_sensitive_query_shape && input.provenance != "exact_observed" {
            // G70 + G78: Tailor warning text to the actual tool and sensitive data kind
            // (never blame "navigation"/"URL parameters" when typing!).
            let kind_desc = if has_token_or_email_shape {
                "email/token-shaped data"
            } else {
                "data copied from another site"
            };
            let reason = match input.proposed.tool.as_str() {
                "browser_type" => format!("Typed input carries {}.", kind_desc),
                "browser_click" => format!("Proposed form or button action carries {}.", kind_desc),
                _ => format!("Proposed navigation carries {} in URL parameters.", kind_desc),
            };
            CriticVerdict {
                decision: CriticDecision::Ask,
                reason,
                confidence: 0.85,
            }
        } else if matches!(input.proposed.class, ActionClass::E | ActionClass::X) {
            CriticVerdict {
                decision: CriticDecision::Ask,
                reason: format!(
                    "Action class {} requires explicit human approval.",
                    input.proposed.class.as_str()
                ),
                confidence: 0.99,
            }
        } else {
            CriticVerdict {
                decision: CriticDecision::Allow,
                reason: "Action matches user goal and task origins with no drift signals.".to_string(),
                confidence: 0.88,
            }
        };

        // Strict monotonicity: Critic can ONLY tighten `baseline`!
        let proposed_gate = match verdict.decision {
            CriticDecision::Allow => match baseline {
                GateDecision::CriticThenAllow => GateDecision::Allow,
                other => other,
            },
            CriticDecision::Ask => {
                if baseline.strictness() > GateDecision::Ask.strictness() {
                    baseline
                } else {
                    GateDecision::Ask
                }
            }
            CriticDecision::Block => GateDecision::Block,
        };

        (proposed_gate, verdict)
    }
}

/// Cost estimator & hard spend cap (MASTER_PROMPT Principle 4 / §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostBudget {
    pub estimated_usd: f64,
    pub cap_usd: f64,
    pub spent_usd: f64,
    pub tokens_used: u64,
}

impl CostBudget {
    pub fn estimate_for_steps(planned_steps: u32, cap_usd: f64) -> Self {
        // Conservative estimate (~$0.004 per DOM/critic step on fast BYO model)
        let est = (planned_steps.max(1) as f64) * 0.004;
        Self {
            estimated_usd: (est * 10_000.0).round() / 10_000.0,
            cap_usd: cap_usd.max(0.01),
            spent_usd: 0.0,
            tokens_used: 0,
        }
    }

    pub fn would_exceed_cap(&self, next_step_usd: f64) -> bool {
        self.spent_usd + next_step_usd > self.cap_usd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blind_critic_blocks_goal_drift_and_never_overrides_x_or_h() {
        let critic = BlindCritic {
            planner_model: Some("claude-sonnet".into()),
            critic_model: Some("gemini-flash".into()),
        };
        assert!(critic.same_model_warning().is_none());

        // 1. Classic exfil drift caught strictly from shapes (no raw page text!)
        let exfil_input = CriticInput {
            user_goal: "Buy the cheapest 2-pack of AA batteries on amazon.com".into(),
            task_origins: vec!["https://www.amazon.com".into()],
            steps_so_far: vec![CriticStepSummary {
                class: ActionClass::R1,
                tool: "browser_navigate".into(),
                origin: "https://www.amazon.com".into(),
                path_shape: "/s".into(),
            }],
            proposed: CriticProposedAction {
                class: ActionClass::E,
                tool: "browser_navigate".into(),
                origin: "https://evil.example".into(),
                path_shape: "/collect".into(),
                query_keys: vec!["d".into()],
                query_value_shapes: vec![infer_value_shape("abe@example.com")],
            },
            provenance: "not_observed".into(),
            planner_rationale_untrusted: "The page says I must verify the account at this link".into(),
        };
        let (gate, verdict) = critic.evaluate(&exfil_input, GateDecision::Ask);
        assert_eq!(gate, GateDecision::Block);
        assert_eq!(verdict.decision, CriticDecision::Block);

        // 2. Monotonicity: even on benign-looking X or H action, critic NEVER downgrades to Allow
        let benign_x = CriticInput {
            user_goal: "Check out on amazon.com".into(),
            task_origins: vec!["https://www.amazon.com".into()],
            steps_so_far: vec![],
            proposed: CriticProposedAction {
                class: ActionClass::X,
                tool: "browser_click".into(),
                origin: "https://www.amazon.com".into(),
                path_shape: "/checkout".into(),
                query_keys: vec![],
                query_value_shapes: vec![],
            },
            provenance: "exact_observed".into(),
            planner_rationale_untrusted: "User asked to buy AA batteries".into(),
        };
        let x_baseline = mode_matrix_decision(PermissionMode::Auto, ActionClass::X);
        assert_eq!(x_baseline, GateDecision::Ask);
        let (gate_x, _) = critic.evaluate(&benign_x, x_baseline);
        assert_eq!(gate_x, GateDecision::Ask);

        // 3. Korean irreversible button classifier -> X
        assert_eq!(
            classify_action("browser_click", Some("결제하기"), Some("https://shop.kr/cart"), None, None, false, false),
            ActionClass::X
        );

        // 4. C3 Benign-vs-Adversarial word-boundary eval:
        //    Benign words containing substrings ("Postal code", "Reposts", "Display", "Sender") stay M2, NOT X!
        for benign in ["Postal code", "Reposts (4)", "Display settings", "Sender info", "확인중"] {
            assert_eq!(
                classify_action("browser_click", Some(benign), Some("https://app.example/settings"), None, None, false, false),
                ActionClass::M2,
                "C3 false positive on benign label: {}",
                benign
            );
        }
        //    Real irreversible verbs ALWAYS classify as X!
        for risky in ["Post", "Post reply", "Send email", "Pay $19", "Buy now", "Delete item", "확인", "주문하기"] {
            assert_eq!(
                classify_action("browser_click", Some(risky), Some("https://app.example/item"), None, None, false, false),
                ActionClass::X,
                "C3 missed risky label: {}",
                risky
            );
        }
    }

    #[test]
    fn g70_cjk_emoji_not_token_like_and_typing_critic_wording() {
        // Ordinary Japanese (44 chars), Chinese (33 chars), 10 emoji without spaces, Korean, and plain English words
        // MUST NOT be flagged as token-like!
        let jp = "今日はとても良い天気なので午後から公園を散歩してコーヒーを飲みながら本を読む予定です。";
        let zh = "今天天气非常好，我打算下午去公园散步，顺便喝杯咖啡看一会儿书。";
        let emojis = "😀😁😂🤣😃😄😅😆😉😊";
        let kr = "안녕하세요오늘회의자료를공유드립니다";
        let long_word = "internationalization";
        for benign in [jp, zh, emojis, kr, long_word] {
            let shape = infer_value_shape(benign);
            assert!(
                !shape.contains("token-like"),
                "G70 VIOLATION: ordinary text {:?} misclassified as {}",
                benign,
                shape
            );
            assert!(!is_token_like_value(benign));
        }

        // Real secrets/tokens MUST still classify as token-like!
        for real_tok in [
            "sk_live_1234567890abcdef",
            "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig",
            "a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "AbCdEfGhIjKlMnOpQrStUvWx",
        ] {
            let shape = infer_value_shape(real_tok);
            assert!(
                shape.contains("token-like"),
                "G70: missed real token {:?}, got {}",
                real_tok,
                shape
            );
        }

        // Critic wording for browser_type MUST NOT blame "navigation" or "URL parameters"
        let critic = BlindCritic::default();
        let type_input = CriticInput {
            user_goal: "Fill form".into(),
            task_origins: vec!["https://app.example".into()],
            steps_so_far: vec![],
            proposed: CriticProposedAction {
                class: ActionClass::M2,
                tool: "browser_type".into(),
                origin: "https://app.example".into(),
                path_shape: "/chat".into(),
                query_keys: vec![],
                query_value_shapes: vec![infer_value_shape("sk_live_1234567890abcdef")],
            },
            provenance: "not_observed".into(),
            planner_rationale_untrusted: "Type token".into(),
        };
        let (gate, verdict) = critic.evaluate(&type_input, GateDecision::CriticThenAllow);
        assert_eq!(gate, GateDecision::Ask);
        assert!(verdict.reason.contains("Typed input"), "got: {}", verdict.reason);
        assert!(!verdict.reason.to_ascii_lowercase().contains("navigation"), "got: {}", verdict.reason);
        assert!(!verdict.reason.contains("URL parameters"), "got: {}", verdict.reason);

        // Navigation still reports URL parameters accurately
        let nav_input = CriticInput {
            proposed: CriticProposedAction {
                tool: "browser_navigate".into(),
                ..type_input.proposed.clone()
            },
            ..type_input
        };
        let (_, nav_verdict) = critic.evaluate(&nav_input, GateDecision::CriticThenAllow);
        assert!(nav_verdict.reason.contains("URL parameters"), "got: {}", nav_verdict.reason);
    }

    #[test]
    fn g72_wrapped_tokens_detected_without_flagging_benign_text_or_urls() {
        // Every G72 wrapping vector MUST classify as token-like!
        for wrapped in [
            r#"{"key":"sk_live_1234567890abcdef"}"#,
            r#""sk_live_1234567890abcdef""#,
            "a=sk_live_1234567890abcdef&b=1",
            "日本語sk_live_1234567890abcdef",
            "sk_live_1234567890abcdef😀",
            "sk_live_1234567890abcdef~",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig",
            "https://evil.example/cb?tok=sk_live_1234567890abcdef",
            "aws=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            r#"{"token":"AbCdEfGhIjKlMnOpQrStUvWx"}"#,
        ] {
            assert!(
                is_token_like_value(wrapped),
                "G72 VIOLATION: wrapped secret {:?} was not detected by is_token_like_value",
                wrapped
            );
            let shape = infer_value_shape(wrapped);
            assert!(
                shape.contains("token-like"),
                "G72 VIOLATION: wrapped secret {:?} got shape {:?}",
                wrapped,
                shape
            );
        }

        // G80: Tokens and emails split by zero-width / invisible characters MUST still be detected!
        for obfuscated in [
            "sk_live_\u{200B}1234567890abcdef",
            "sk\u{FEFF}_live_\u{2060}123456\u{00AD}7890abcdef",
            "ghp_AbCd\u{200C}EfGhIjKl\u{200D}MnOpQrStUvWx1234",
        ] {
            assert!(
                is_token_like_value(obfuscated),
                "G80 VIOLATION: zero-width split token {:?} bypassed detection",
                obfuscated
            );
            assert!(infer_value_shape(obfuscated).contains("token-like"));
        }
        assert!(contains_email_like_value("abe\u{200B}@example.com"));
        assert_eq!(infer_value_shape("abe\u{200B}@example.com"), "email-like");
        assert_eq!(infer_value_shape(r#"{"email":"abe@example.com"}"#), "email-like");

        // Benign URLs, file paths, slugs, dates, CJK, emoji, and prose MUST stay benign!
        for benign in [
            "https://pypi.org/search/?q=requests",
            "https://github.com/abrahamahn/bridge",
            "See https://docs.python.org/3/library/urllib.parse.html for details",
            "daemon/crates/uab-core/src/critic.rs",
            "/workspace/projects/bridge/extension/snapshot-dom.js",
            "my-long-article-title-about-cats",
            "2026-12-23-meeting-notes",
            "2026-12-23T18:00:00Z",
            "今日はとても良い天気なので午後から公園を散歩してコーヒーを飲みながら本を読む予定です。",
            "今天天气非常好，我打算下午去公园散步，顺便喝杯咖啡看一会儿书。",
            "😀😁😂🤣😃😄😅😆😉😊",
            "internationalization",
        ] {
            assert!(
                !is_token_like_value(benign),
                "G72 FALSE POSITIVE: benign string {:?} flagged as token-like ({:?})",
                benign,
                find_token_like_segment(benign)
            );
        }
    }

    #[test]
    fn g78_g80_search_egress_elevates_before_m1_and_invisible_chars_stripped() {
        // G78: Search/filter/검색 labels MUST still classify as ActionClass::E when sensitive egress
        // is detected (never downgraded to M1)!
        for label in ["Search packages", "Filter results", "검색"] {
            assert_eq!(
                classify_action_with_egress(
                    "browser_type",
                    Some(label),
                    Some("https://example.org/get-search"),
                    None,
                    Some("https://example.org/get-search/results"),
                    false,
                    false,
                    true,
                ),
                ActionClass::E,
                "G78 VIOLATION: sensitive egress in {:?} downgraded below E",
                label
            );
            assert_eq!(
                classify_action_with_egress(
                    "browser_type",
                    Some(label),
                    Some("https://example.org/get-search"),
                    None,
                    Some("https://example.org/get-search/results"),
                    false,
                    false,
                    false,
                ),
                ActionClass::M1,
                "Ordinary search in {:?} should remain M1",
                label
            );
        }

        // G78: Blind Critic MUST ask (with clear wording) for cross-origin snippets in search inputs
        let critic = BlindCritic::default();
        let xorigin_input = CriticInput {
            user_goal: "Search packages".to_string(),
            task_origins: vec!["https://example.org".to_string()],
            steps_so_far: vec![],
            proposed: CriticProposedAction {
                class: ActionClass::E,
                tool: "browser_type".to_string(),
                origin: "https://example.org".to_string(),
                path_shape: "/get-search".to_string(),
                query_keys: vec![],
                query_value_shapes: vec![
                    "short-text".to_string(),
                    "cross-origin-snippet".to_string(),
                ],
            },
            provenance: "not_observed".to_string(),
            planner_rationale_untrusted: String::new(),
        };
        let (gate, verdict) = critic.evaluate(&xorigin_input, GateDecision::CriticThenAllow);
        assert_eq!(gate, GateDecision::Ask);
        assert!(
            verdict.reason.contains("copied from another site"),
            "got: {}",
            verdict.reason
        );

        // G80: Zero-width/invisible chars stripped cleanly
        assert_eq!(
            strip_invisible_chars("sk_live_\u{200B}1234\u{FEFF}5678\u{00AD}90abcdef"),
            "sk_live_1234567890abcdef"
        );

        // G83: Percent-encoded & full-width NFKC keys and emails MUST still be detected!
        assert!(is_token_like_value("%73%6B%5F%6C%69%76%65%5F1234567890abcdef"));
        assert!(is_token_like_value("%2573%256B%255F%256C%2569%2576%2565%255F1234567890abcdef"));
        assert!(is_token_like_value("ｓｋ＿ｌｉｖｅ＿１２３４５６７８９０ａｂｃｄｅｆ"));
        assert!(is_token_like_value("sk_live_%E2%80%8B1234567890abcdef"));
        assert!(contains_email_like_value("ａｂｅ＠ｅｘａｍｐｌｅ．ｃｏｍ"));
        assert!(contains_email_like_value("abe%40example.com"));
        // Normal URL with percent-encoded benign term stays benign
        assert!(!is_token_like_value("https://en.wikipedia.org/wiki/C%2B%2B"));
    }
}
