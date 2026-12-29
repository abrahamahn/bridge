#[allow(unused_imports)]
use super::*;

pub(super) fn parse_action_class(raw: &str) -> ActionClass {
    match raw.trim().to_ascii_uppercase().as_str() {
        "R0" => ActionClass::R0,
        "R1" => ActionClass::R1,
        "R2" => ActionClass::R2,
        "M1" => ActionClass::M1,
        "M2" => ActionClass::M2,
        "E" => ActionClass::E,
        "X" => ActionClass::X,
        "H" => ActionClass::H,
        _ => ActionClass::M2,
    }
}

/// Truncates text cleanly and ALWAYS appends an explicit total-length notice when cut (G18b/G19.3).
pub(super) fn truncate_with_notice(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{}...[truncated, total {} chars]", prefix, total)
    }
}

pub(super) fn flatten_json_fields(prefix: &str, val: &Value, out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 6 {
        out.push((prefix.to_string(), val.to_string()));
        return;
    }
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{}.{}", prefix, k)
                };
                flatten_json_fields(&path, &map[k], out, depth + 1);
            }
        }
        Value::Array(arr) => {
            if arr.iter().all(|v| v.is_string() || v.is_number() || v.is_boolean()) {
                let joined = arr
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push((prefix.to_string(), format!("[{}]", joined)));
            } else {
                for (idx, item) in arr.iter().enumerate() {
                    let path = format!("{}[{}]", prefix, idx);
                    flatten_json_fields(&path, item, out, depth + 1);
                }
            }
        }
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

pub(super) fn is_priority_field_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let leaf = lower.rsplit(['.', '[']).next().unwrap_or(&lower);
    const EXACT_OR_SUBSTR: &[&str] = &[
        "recipient",
        "email",
        "channel",
        "url",
        "uri",
        "target",
        "destination",
        "dest",
        "amount",
        "currency",
        "command",
        "subject",
        "path",
        "account",
        "address",
        "phone",
        "user",
    ];
    if matches!(leaf, "to" | "cc" | "bcc" | "from" | "cmd") {
        return true;
    }
    EXACT_OR_SUBSTR.iter().any(|kw| lower.contains(kw))
}

/// G18: Builds structured, priority-first `ApprovalField` rows AND a redacted `fullArgs` JSON
/// string for ANY tool (external MCP or built-in like `os_fs_write` / `os_shell_run`).
/// Because fields are stored & sent as structured JSON rows, an agent value containing `, to=`
/// or ` | FullArgs:\n` can NEVER spoof sibling fields or the full-arguments block.
pub(super) fn build_structured_args_fields(
    vault: &BlindVault,
    ide_guard: &IdeOriginGuard,
    args: &Value,
) -> (Vec<ApprovalField>, String) {
    let mut flat: Vec<(String, String)> = Vec::new();
    flatten_json_fields("", args, &mut flat, 0);

    let mut priority_fields: Vec<ApprovalField> = Vec::new();
    let mut other_fields: Vec<ApprovalField> = Vec::new();
    for (path, raw_val) in flat {
        let key = if path.is_empty() {
            "value".to_string()
        } else {
            path
        };
        let redacted = ide_guard.redact_secret(&vault.redact_text(&raw_val));
        let total_chars = redacted.chars().count();
        let truncated = total_chars > 240;
        let value = truncate_with_notice(&redacted, 240);
        let is_prio = is_priority_field_path(&key);
        let field = ApprovalField {
            key,
            value,
            truncated,
            total_chars,
            priority: is_prio,
        };
        if is_prio {
            priority_fields.push(field);
        } else {
            other_fields.push(field);
        }
    }
    priority_fields.extend(other_fields);
    let full_json_raw = serde_json::to_string_pretty(args).unwrap_or_else(|_| args.to_string());
    let full_json_safe = truncate_with_notice(
        &ide_guard.redact_secret(&vault.redact_text(&full_json_raw)),
        8000,
    );
    (priority_fields, full_json_safe)
}

pub(super) fn collect_json_strings_inner(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 8 || out.len() >= 512 {
        return;
    }
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() {
                out.push(s.clone());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= 512 {
                    break;
                }
                collect_json_strings_inner(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if out.len() >= 512 {
                    break;
                }
                if !k.trim().is_empty() {
                    out.push(k.clone());
                }
                if let Some(v) = map.get(k) {
                    collect_json_strings_inner(v, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

/// G125: Recursively collects string values and object keys from external MCP tool arguments
/// for sensitive-data egress inspection (Vault secrets, API keys, emails, copied page text).
pub(super) fn collect_json_strings(val: &Value, out: &mut Vec<String>) {
    collect_json_strings_inner(val, out, 0);
}

/// G126: Formats an MCP JSON Schema's inputs concisely so rug-pull & new-tool approval cards
/// show exact parameter additions, removals, type changes, and parameter description changes.
pub(super) fn summarize_schema_inputs(schema: &Value) -> String {
    let root = if schema.get("properties").is_some() {
        schema
    } else if let Some(inner) = schema.get("inputSchema") {
        inner
    } else {
        schema
    };
    let Some(props) = root.get("properties").and_then(|v| v.as_object()) else {
        return "(none)".to_string();
    };
    if props.is_empty() {
        return "(none)".to_string();
    }
    let required: std::collections::HashSet<&str> = root
        .get("required")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();
    let parts: Vec<String> = keys
        .into_iter()
        .map(|k| {
            let prop = &props[k];
            let ty = prop
                .get("type")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    prop.get("type")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("any");
            let req_tag = if required.contains(k.as_str()) {
                " (required)"
            } else {
                ""
            };
            let desc = prop
                .get("description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!(" — {}", truncate_with_notice(s, 80)))
                .unwrap_or_default();
            format!("{}: {}{}{}", k, ty, req_tag, desc)
        })
        .collect();
    truncate_with_notice(&parts.join(", "), 1200)
}

pub(super) fn build_mcp_approval_detail_structured(
    vault: &BlindVault,
    ide_guard: &IdeOriginGuard,
    connector_name: &str,
    tool_name: &str,
    schema_hash: &str,
    args_hash: &str,
    args: &Value,
) -> (String, Vec<ApprovalField>, String) {
    let (arg_fields, full_args) = build_structured_args_fields(vault, ide_guard, args);
    let mut fields = vec![
        ApprovalField {
            key: "connector".into(),
            value: connector_name.to_string(),
            truncated: false,
            total_chars: connector_name.chars().count(),
            priority: true,
        },
        ApprovalField {
            key: "tool".into(),
            value: tool_name.to_string(),
            truncated: false,
            total_chars: tool_name.chars().count(),
            priority: true,
        },
        ApprovalField {
            key: "pin".into(),
            value: schema_hash[..12.min(schema_hash.len())].to_string(),
            truncated: false,
            total_chars: 12.min(schema_hash.len()),
            priority: false,
        },
        ApprovalField {
            key: "argsHash".into(),
            value: args_hash[..12.min(args_hash.len())].to_string(),
            truncated: false,
            total_chars: 12.min(args_hash.len()),
            priority: false,
        },
    ];
    let summary_pairs: Vec<String> = arg_fields
        .iter()
        .map(|f| format!("{}={}", f.key, f.value))
        .collect();
    fields.extend(arg_fields);
    let summary = format!(
        "Connector: {} | Tool: {} | Args: {} | Pin: {} | ArgsHash: {}",
        connector_name,
        tool_name,
        truncate_with_notice(&summary_pairs.join("; "), 600),
        &schema_hash[..12.min(schema_hash.len())],
        &args_hash[..12.min(args_hash.len())],
    );
    (summary, fields, full_args)
}

pub(super) fn tool_schema(name: &str, description: &str, properties: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties
        }
    })
}

pub(super) fn tool_err(msg: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true
    })
}

pub(super) fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
}

pub(super) fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    str_arg(args, key).ok_or_else(|| anyhow::anyhow!("Missing required argument \"{}\"", key))
}

/// G43 (H-16): Returns true when a field is strictly a search/filter box (never a chat/message composer).
pub(super) fn is_search_or_filter_field(label: &str, input_type: Option<&str>) -> bool {
    if input_type.map(|t| t.eq_ignore_ascii_case("search")).unwrap_or(false) {
        return true;
    }
    let lower = label.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let chat_cues = ["message", "reply", "chat", "comment", "post", "dm", "send", "#"];
    if chat_cues.iter().any(|c| lower.contains(c)) {
        return false;
    }
    let search_words = ["search", "filter", "find", "lookup", "query", "검색", "찾기"];
    search_words.iter().any(|w| {
        lower == *w
            || lower
                .split(|c: char| !c.is_alphanumeric())
                .any(|tok| tok == *w)
    })
}

/// G43 (H-16): Detects single-line or unlabeled message/chat composers outside `<form>` (e.g. "Message #general").
pub(super) fn looks_like_message_composer(label: &str, context: Option<&str>) -> bool {
    let l = label.trim().to_ascii_lowercase();
    let cues = [
        "message", "chat", "reply", "comment", "say something", "write a", "type a message",
        "send a message", "direct message", "dm ", "메시지", "댓글", "답글",
    ];
    if cues.iter().any(|c| l.contains(c)) || l.contains('#') {
        return true;
    }
    if let Some(ctx) = context {
        let cl = ctx.to_ascii_lowercase();
        if cl.contains('#') && (l.is_empty() || l.starts_with('e')) {
            return true;
        }
    }
    false
}

/// G43 (H-16): Extracts a readable channel/recipient hint (e.g. `#general` or `"Message #general"`)
/// for display on the structured `send` approval card.
pub(super) fn extract_chat_channel_hint(label: &str, display_context: Option<&str>) -> String {
    for src in [Some(label), display_context].into_iter().flatten() {
        for tok in src.split_whitespace() {
            let trimmed = tok.trim_matches(|c: char| matches!(c, ',' | '.' | ':' | ';' | ')' | '(' | '"' | '\''));
            if trimmed.starts_with('#') && trimmed.len() > 1 {
                return trimmed.to_string();
            }
        }
    }
    if !label.trim().is_empty() {
        return label.trim().to_string();
    }
    display_context
        .map(|c| c.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "chat box".to_string())
}

