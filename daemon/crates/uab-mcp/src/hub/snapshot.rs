#[allow(unused_imports)]
use super::*;

/// G62: Strip internal Core-only payload/hash fields (`composerPayload`, `otherFormFieldsPayload`,
/// `composerHash`, `otherFormFieldsHash`, `fileHashError`) from any snapshot before returning it
/// to an agent or REST caller so hidden `<input type="hidden">` values (e.g. CSRF/security tokens)
/// never leak outside Core!
pub fn strip_internal_snapshot_fields(snap: &Value) -> Value {
    let mut cleaned = snap.clone();
    if let Some(elements) = cleaned.get_mut("elements").and_then(|v| v.as_array_mut()) {
        for el in elements {
            if let Some(obj) = el.as_object_mut() {
                obj.remove("composerPayload");
                obj.remove("otherFormFieldsPayload");
                obj.remove("composerHash");
                obj.remove("otherFormFieldsHash");
                obj.remove("fileHashError");
                obj.remove("formGetParams");
            }
        }
    }
    cleaned
}

/// G101: Cleans readable distinguishing context from `displayContext` / `context` (without truncating
/// yet), stripping internal `action=`/`href=`/`form=` segments and G53 `~<hex>` tail hashes.
fn clean_disambiguation_context(eo: &serde_json::Map<String, Value>) -> String {
    let raw = eo
        .get("displayContext")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            eo.get("context")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("");
    if raw.is_empty() {
        return String::new();
    }
    let mut readable: Vec<String> = Vec::new();
    for seg in raw.split('|') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let cleaned_seg = if let Some((head, tail)) = s.rsplit_once('~')
            && (8..=16).contains(&tail.len())
            && tail.chars().all(|c| c.is_ascii_hexdigit())
        {
            head.trim()
        } else {
            s
        };
        if cleaned_seg.is_empty() {
            continue;
        }
        let low = cleaned_seg.to_ascii_lowercase();
        if low.starts_with("action=") || low.starts_with("href=") || low.starts_with("form=") {
            continue;
        }
        let collapsed = cleaned_seg
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !collapsed.is_empty() {
            readable.push(collapsed);
        }
    }
    readable.join(" | ")
}

/// G101: Formats a cleaned context string to <= 72 chars. When peers sharing the same label share
/// a long common opening (`peer_shared_prefix >= 20` chars), shows a short opening anchor plus
/// the differing portion (e.g. `"Dr Kim, Senior… … standard care $50 10:30"` vs `"... $50 14:00"`)
/// instead of cutting off before the difference!
fn format_compact_disambiguation_context(cleaned: &str, peer_shared_prefix: usize) -> String {
    let chars: Vec<char> = cleaned.chars().collect();
    if chars.len() <= 72 {
        return cleaned.to_string();
    }
    if peer_shared_prefix >= 20 && peer_shared_prefix < chars.len() {
        // Step back up to 16 chars to the nearest word boundary so the diff keeps a couple anchor words
        let min_back = peer_shared_prefix.saturating_sub(16);
        let mut diff_start = peer_shared_prefix;
        while diff_start > min_back && !chars[diff_start - 1].is_whitespace() {
            diff_start -= 1;
        }
        while diff_start < chars.len() && chars[diff_start].is_whitespace() {
            diff_start += 1;
        }
        let diff_slice: String = chars[diff_start..].iter().collect();
        let diff_chars: Vec<char> = diff_slice.chars().collect();
        // Keep a concise opening anchor (up to 22 chars at a word boundary)
        let mut head_end = 22usize.min(diff_start);
        while head_end > 8 && head_end < chars.len() && !chars[head_end].is_whitespace() {
            head_end -= 1;
        }
        let head_anchor: String = chars[..head_end].iter().collect::<String>().trim_end().to_string();
        let tail_budget = 72usize.saturating_sub(head_anchor.chars().count() + 3); // " … "
        let tail_part = if diff_chars.len() <= tail_budget {
            diff_slice
        } else {
            let cut: String = diff_chars.into_iter().take(tail_budget.saturating_sub(1)).collect();
            format!("{}…", cut.trim_end())
        };
        if !head_anchor.is_empty() && !tail_part.is_empty() {
            return format!("{} … {}", head_anchor, tail_part);
        }
    }
    // Preserve tail price/time segment (e.g. `... | $50 10:30`) when truncating long rows!
    if let Some((head, tail)) = cleaned.rsplit_once(" | ") {
        let tail_chars: Vec<char> = tail.chars().collect();
        if tail_chars.len() <= 28 {
            let head_budget = 72usize.saturating_sub(tail_chars.len() + 4);
            let head_part: String = head.chars().take(head_budget).collect();
            return format!("{}… | {}", head_part.trim_end(), tail);
        }
    }
    let prefix: String = chars.into_iter().take(71).collect();
    format!("{}…", prefix.trim_end())
}

fn shared_prefix_chars(a: &str, b: &str) -> usize {
    a.chars()
        .zip(b.chars())
        .take_while(|(ca, cb)| ca.eq_ignore_ascii_case(cb))
        .count()
}

/// G98 + G101: Compacts a `browser_snapshot` JSON payload before returning it to agents.
/// - Drops duplicate `resolvedHref` (emitting one canonical `href`), per-element `context`/`displayContext`
///   (EXCEPT on repeated-label elements per G101, which get a concise distinguishing `context`!),
///   `x`/`y`, internal form fields, top-level `links`, and `axTree` unless `verbose == true`.
/// - Always runs `strip_internal_snapshot_fields` first so G62 hidden form payloads NEVER leak even
///   when `verbose == true`.
pub fn compact_snapshot_for_agent(snap: &Value, verbose: bool) -> Value {
    let cleaned = strip_internal_snapshot_fields(snap);
    if verbose {
        return cleaned;
    }
    let Some(obj) = cleaned.as_object() else {
        return cleaned;
    };
    let mut out = serde_json::Map::new();
    for key in [
        "url",
        "title",
        "elementCount",
        "textPreview",
        "truncated",
        "textOffset",
        "textLimit",
        "textReturnedChars",
        "textTruncated",
        "nextTextOffset",
        "textTotalChars",
        "elementOffset",
        "elementLimit",
        "elementsTruncated",
        "nextElementOffset",
        "elementsTotal",
    ] {
        if let Some(v) = obj.get(key)
            && !v.is_null()
        {
            out.insert(key.to_string(), v.clone());
        }
    }
    if let Some(frames) = obj.get("crossOriginFrames").and_then(|v| v.as_array())
        && !frames.is_empty()
    {
        out.insert("crossOriginFrames".to_string(), Value::Array(frames.clone()));
    }
    if let Some(stripped) = obj.get("hiddenNodesStripped").and_then(|v| v.as_u64())
        && stripped > 0
    {
        out.insert("hiddenNodesStripped".to_string(), json!(stripped));
    }
    let compact_elements: Vec<Value> = obj
        .get("elements")
        .and_then(|v| v.as_array())
        .map(|arr| {
            // G101 pass 1: Count normalized non-empty labels so ONLY repeated labels get short context.
            let mut label_counts: HashMap<String, usize> = HashMap::new();
            for el in arr {
                if let Some(lbl) = el.get("label").and_then(|v| v.as_str()) {
                    let norm = lbl.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        *label_counts.entry(norm).or_insert(0) += 1;
                    }
                }
            }
            // G101 pass 2: For repeated labels, gather full cleaned contexts, detect long shared
            // openings across distinct peers (so `/edge-contexts` 10:30 vs 14:00 "Book" rows show
            // the differing tail!), and count identical `(label, ctx)` pairs for twin ordinals.
            let mut raw_ctxs: Vec<Option<(String, String)>> = Vec::with_capacity(arr.len());
            let mut group_ctxs: HashMap<String, Vec<String>> = HashMap::new();
            for el in arr {
                let Some(eo) = el.as_object() else {
                    raw_ctxs.push(None);
                    continue;
                };
                let norm_lbl = eo
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if !norm_lbl.is_empty() && label_counts.get(&norm_lbl).copied().unwrap_or(0) >= 2 {
                    let cleaned = clean_disambiguation_context(eo);
                    if !cleaned.is_empty() {
                        group_ctxs
                            .entry(norm_lbl.clone())
                            .or_default()
                            .push(cleaned.clone());
                    }
                    raw_ctxs.push(Some((norm_lbl, cleaned)));
                } else {
                    raw_ctxs.push(None);
                }
            }
            let mut short_ctxs: Vec<Option<String>> = Vec::with_capacity(arr.len());
            let mut pair_totals: HashMap<(String, String), usize> = HashMap::new();
            for item in &raw_ctxs {
                if let Some((norm_lbl, cleaned)) = item {
                    let mut max_peer_lcp = 0usize;
                    if let Some(peers) = group_ctxs.get(norm_lbl) {
                        for peer in peers {
                            if !peer.eq_ignore_ascii_case(cleaned) {
                                let lcp = shared_prefix_chars(cleaned, peer);
                                if lcp > max_peer_lcp {
                                    max_peer_lcp = lcp;
                                }
                            }
                        }
                    }
                    let ctx = format_compact_disambiguation_context(cleaned, max_peer_lcp);
                    let key = (norm_lbl.clone(), ctx.to_ascii_lowercase());
                    *pair_totals.entry(key).or_insert(0) += 1;
                    short_ctxs.push(Some(ctx));
                } else {
                    short_ctxs.push(None);
                }
            }
            let mut pair_seen: HashMap<(String, String), usize> = HashMap::new();

            arr.iter()
                .enumerate()
                .filter_map(|(idx, el)| {
                    let eo = el.as_object()?;
                    let mut c = serde_json::Map::new();
                    if let Some(v) = eo.get("ref") {
                        c.insert("ref".to_string(), v.clone());
                    }
                    if let Some(v) = eo.get("tag") {
                        c.insert("tag".to_string(), v.clone());
                    }
                    if let Some(v) = eo.get("type").filter(|v| !v.is_null()) {
                        c.insert("type".to_string(), v.clone());
                    }
                    if let Some(v) = eo.get("role").filter(|v| !v.is_null()) {
                        c.insert("role".to_string(), v.clone());
                    }
                    let mut norm_lbl = String::new();
                    if let Some(v) = eo.get("label").and_then(|v| v.as_str())
                        && !v.is_empty()
                    {
                        norm_lbl = v.trim().to_ascii_lowercase();
                        c.insert("label".to_string(), Value::String(v.to_string()));
                    }
                    if let Some(Some(raw_ctx)) = short_ctxs.get(idx) {
                        let key = (norm_lbl, raw_ctx.to_ascii_lowercase());
                        let total = pair_totals.get(&key).copied().unwrap_or(1);
                        let ord = pair_seen.entry(key).or_insert(0);
                        *ord += 1;
                        let disambig = if raw_ctx.is_empty() {
                            format!("{} of {}", *ord, total)
                        } else if total >= 2 {
                            format!("{} ({} of {})", raw_ctx, *ord, total)
                        } else {
                            raw_ctx.clone()
                        };
                        c.insert("context".to_string(), Value::String(disambig));
                    }
                    if let Some(href) = eo
                        .get("resolvedHref")
                        .and_then(|v| v.as_str())
                        .or_else(|| eo.get("href").and_then(|v| v.as_str()))
                        && !href.is_empty()
                    {
                        c.insert("href".to_string(), Value::String(href.to_string()));
                    }
                    if eo.get("attrMismatch").and_then(|v| v.as_bool()) == Some(true) {
                        c.insert("attrMismatch".to_string(), Value::Bool(true));
                    }
                    if let Some(files) = eo.get("attachedFiles").and_then(|v| v.as_array())
                        && !files.is_empty()
                    {
                        c.insert("attachedFiles".to_string(), Value::Array(files.clone()));
                    }
                    Some(Value::Object(c))
                })
                .collect()
        })
        .unwrap_or_default();
    out.insert("elements".to_string(), Value::Array(compact_elements));
    Value::Object(out)
}

/// G37 (H-10) + G38 (H-11) + G43 (H-16) + G44 (H-18) + G45 (H-17) + G47 (H-20) + G48 (H-21):
/// Per-ref metadata from `browser_snapshot`.
#[derive(Debug, Clone, Default)]
pub(super) struct ObservedRefMeta {
    pub(super) tag: Option<String>,
    pub(super) input_type: Option<String>,
    pub(super) label: Option<String>,
    pub(super) context: Option<String>,
    pub(super) display_context: Option<String>,
    pub(super) resolved_href: Option<String>,
    pub(super) form_key: Option<String>,
    pub(super) submit_param: Option<String>,
    pub(super) form_action: Option<String>,
    pub(super) form_own_action: Option<String>,
    pub(super) form_method: Option<String>,
    pub(super) input_name: Option<String>,
    pub(super) form_get_params: Vec<(String, String)>,
    pub(super) in_form: bool,
    pub(super) submits_form: bool,
    pub(super) has_non_empty_message_box: bool,
    pub(super) is_multiline_or_editable: bool,
    pub(super) form_submit_label: Option<String>,
    pub(super) form_submit_context: Option<String>,
    pub(super) form_submit_display_context: Option<String>,
    pub(super) composer_preview: Option<String>,
    pub(super) composer_payload: Option<String>,
    pub(super) composer_hash: Option<String>,
    pub(super) composer_total_chars: Option<usize>,
    pub(super) composer_truncated: bool,
    pub(super) attached_files: Vec<String>,
    pub(super) file_hash_error: Option<String>,
    pub(super) visible_form_summary: Option<String>,
    pub(super) other_form_fields_payload: Option<String>,
    pub(super) other_form_fields_hash: Option<String>,
    pub(super) ref_order: usize,
}

impl ObservedRefMeta {
    pub(super) fn is_submit_like(&self) -> bool {
        match self.tag.as_deref() {
            Some("button") => !matches!(self.input_type.as_deref(), Some("button" | "reset")),
            Some("input") => matches!(self.input_type.as_deref(), Some("submit" | "image")),
            _ => false,
        }
    }

    pub(super) fn kind_noun(&self) -> &'static str {
        match self.tag.as_deref() {
            Some("a") => "link",
            Some("button") => "button",
            Some("input")
                if matches!(
                    self.input_type.as_deref(),
                    Some("submit" | "button" | "image")
                ) =>
            {
                "button"
            }
            Some("input") => "input",
            Some("textarea") => "field",
            Some("select") => "menu",
            _ => "control",
        }
    }
}

/// G37 (H-10): Snapshot state remembered for what the agent last saw on `(session_id, tab_id)`.
#[derive(Debug, Clone, Default)]
pub(super) struct TabSnapshotState {
    pub(super) origin: Option<String>,
    pub(super) refs: HashMap<String, ObservedRefMeta>,
}

pub(super) struct VerifiedLiveTarget {
    pub(super) meta: ObservedRefMeta,
    pub(super) live_origin: Option<String>,
    pub(super) live_snap: Option<Value>,
    /// G48 (H-21): Non-equivalent twin position `(1_based_pos, total)` in what the agent last saw.
    pub(super) seen_twin_info: Option<(usize, usize)>,
    /// G48 (H-21): Non-equivalent twin position `(1_based_pos, total)` on the live DOM right now.
    pub(super) live_twin_info: Option<(usize, usize)>,
}


impl UniversalMcpHub {
    /// R-IDE-1 (ADR-0003) + G105: Hard-blocks ALL browser agent tools from inspecting or acting on
    /// any tab or URL belonging to the embedded IDE (`ide.localhost` / active `code-server` port)
    /// OR Bridge Core & Relay control surfaces across ALL permission modes (`Guard`, `Ask`, `Auto`)
    /// and even when `allowedSites` is `["*"]`.
    pub(super) async fn ensure_tab_not_ide(
        &self,
        session: &AgentSession,
        tool_name: &str,
        tab_id: &str,
        url_hint: Option<&str>,
    ) -> Result<()> {
        let audit_kind = |reason: &str| {
            if reason.starts_with("CONTROL_ORIGIN_FORBIDDEN") {
                "control_origin_blocked"
            } else {
                "ide_origin_blocked"
            }
        };
        if let Some(u) = url_hint
            && let Err(reason) = self.ide_guard.check_url(u)
        {
            let _ = self.store.record_audit(
                audit_kind(&reason),
                Some(&session.id),
                Some(tool_name),
                false,
                &format!("tab={}: {}", tab_id, reason),
            );
            anyhow::bail!(reason);
        }
        if let Some(lease) = self.leases.get(tab_id)
            && let Some(ref u) = lease.url
            && let Err(reason) = self.ide_guard.check_url(u)
        {
            let _ = self.store.record_audit(
                audit_kind(&reason),
                Some(&session.id),
                Some(tool_name),
                false,
                &format!("tab={}: {}", tab_id, reason),
            );
            anyhow::bail!(reason);
        }
        if let Ok(Some(tab)) = self.browser.get_tab(tab_id).await
            && let Err(reason) = self.ide_guard.check_url(&tab.url)
        {
            let _ = self.store.record_audit(
                audit_kind(&reason),
                Some(&session.id),
                Some(tool_name),
                false,
                &format!("tab={}: {}", tab_id, reason),
            );
            anyhow::bail!(reason);
        }
        Ok(())
    }

    pub(super) fn parse_snapshot_state(snap: &Value) -> TabSnapshotState {
        let origin = snap
            .get("url")
            .and_then(|v| v.as_str())
            .and_then(extract_origin);
        let mut refs = HashMap::new();
        if let Some(els) = snap.get("elements").and_then(|v| v.as_array()) {
            for (ref_order, el) in els.iter().enumerate() {
                let Some(r) = el.get("ref").and_then(|v| v.as_str()) else {
                    continue;
                };
                let tag = el
                    .get("tag")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase());
                let input_type = el
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase());
                let label = el
                    .get("label")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty() && !s.starts_with('['))
                    .map(str::to_string);
                let context = el
                    .get("context")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let display_context = el
                    .get("displayContext")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let resolved_href = el
                    .get("resolvedHref")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        el.get("href")
                            .and_then(|v| v.as_str())
                            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                    })
                    .map(str::to_string);
                let form_key = el
                    .get("formKey")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let submit_param = el
                    .get("submitParam")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let form_action = el
                    .get("formAction")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let form_own_action = el
                    .get("formOwnAction")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let form_method = el
                    .get("formMethod")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_ascii_lowercase());
                let input_name = el
                    .get("inputName")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let form_get_params: Vec<(String, String)> = el
                    .get("formGetParams")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|pair| {
                                let p = pair.as_array()?;
                                let k = p.first()?.as_str()?.trim();
                                let v = p.get(1)?.as_str()?;
                                (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let form_submit_label = el
                    .get("formSubmitLabel")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty() && !s.starts_with('['))
                    .map(str::to_string);
                let form_submit_context = el
                    .get("formSubmitContext")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let form_submit_display_context = el
                    .get("formSubmitDisplayContext")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let composer_preview = el
                    .get("composerPreview")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let composer_payload = el
                    .get("composerPayload")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let composer_hash = el
                    .get("composerHash")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let composer_total_chars = el
                    .get("composerTotalChars")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let composer_truncated = el
                    .get("composerTruncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let attached_files: Vec<String> = el
                    .get("attachedFiles")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let file_hash_error = el
                    .get("fileHashError")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let visible_form_summary = el
                    .get("visibleFormSummary")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let other_form_fields_payload = el
                    .get("otherFormFieldsPayload")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let other_form_fields_hash = el
                    .get("otherFormFieldsHash")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                let in_form = el.get("inForm").and_then(|v| v.as_bool()).unwrap_or(false)
                    || form_key.is_some()
                    || form_action.is_some()
                    || form_own_action.is_some()
                    || form_submit_label.is_some();
                let default_submits_form = in_form
                    && match tag.as_deref() {
                        Some("button") => {
                            !matches!(input_type.as_deref(), Some("button" | "reset"))
                        }
                        Some("input") => {
                            matches!(input_type.as_deref(), Some("submit" | "image"))
                        }
                        _ => false,
                    };
                let submits_form = el
                    .get("submitsForm")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(default_submits_form);
                let has_non_empty_message_box = el
                    .get("hasNonEmptyMessageBox")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let default_multiline_or_editable = tag.as_deref() == Some("textarea")
                    || el
                        .get("role")
                        .and_then(|v| v.as_str())
                        .map(|r| r.eq_ignore_ascii_case("textbox"))
                        .unwrap_or(false);
                let is_multiline_or_editable = el
                    .get("isMultilineOrEditable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(default_multiline_or_editable);
                refs.insert(
                    r.to_string(),
                    ObservedRefMeta {
                        tag,
                        input_type,
                        label,
                        context,
                        display_context,
                        resolved_href,
                        form_key,
                        submit_param,
                        form_action,
                        form_own_action,
                        form_method,
                        input_name,
                        form_get_params,
                        in_form,
                        submits_form,
                        has_non_empty_message_box,
                        is_multiline_or_editable,
                        form_submit_label,
                        form_submit_context,
                        form_submit_display_context,
                        composer_preview,
                        composer_payload,
                        composer_hash,
                        composer_total_chars,
                        composer_truncated,
                        attached_files,
                        file_hash_error,
                        visible_form_summary,
                        other_form_fields_payload,
                        other_form_fields_hash,
                        ref_order,
                    },
                );
            }
        }
        TabSnapshotState { origin, refs }
    }

    /// G37 (H-10): Records what the agent saw on its own `browser_snapshot` call.
    /// Internal pre-action checks MUST NEVER call this.
    pub(super) fn record_agent_snapshot(&self, session_id: &str, tab_id: &str, snap: &Value) {
        let state = Self::parse_snapshot_state(snap);
        self.agent_seen_snapshots
            .lock()
            .unwrap()
            .insert((session_id.to_string(), tab_id.to_string()), state);
    }

    /// G48 (H-21): Returns `true` when two live controls are functionally identical targets:
    /// - two `<a>` links with the same full resolved URL (e.g. product image + title link)
    /// - two submit controls of the exact same `<form>` with the same action, param, and values
    ///   (e.g. "Place order" above and below the order summary).
    pub(super) fn are_equivalent_targets(a: &ObservedRefMeta, b: &ObservedRefMeta) -> bool {
        if a.tag.as_deref() == Some("a")
            && b.tag.as_deref() == Some("a")
            && a.resolved_href
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            && Self::opt_str_eq_ci(&a.resolved_href, &b.resolved_href)
        {
            return true;
        }
        if a.form_key.is_some()
            && a.form_key == b.form_key
            && a.is_submit_like()
            && b.is_submit_like()
            && Self::opt_str_eq_ci(&a.form_action, &b.form_action)
            && Self::opt_str_eq_ci(&a.submit_param, &b.submit_param)
            && Self::opt_str_eq_ci(&a.composer_hash, &b.composer_hash)
        {
            return true;
        }
        false
    }

    /// G48 (H-21): Returns `Some((1_based_index, total))` ONLY when `>= 2` non-equivalent visible
    /// elements in `tab` share identical `(label, context, form_action, form_submit_label)`.
    /// Equivalent same-href links and same-form submits return `None` (one semantic target!).
    pub(super) fn find_real_twin_position(
        tab: &TabSnapshotState,
        target: &str,
        meta: &ObservedRefMeta,
    ) -> Option<(usize, usize)> {
        let mut group: Vec<(&str, usize)> = vec![(target, meta.ref_order)];
        for (ref_id, cand) in &tab.refs {
            if ref_id == target {
                continue;
            }
            if Self::opt_str_eq_ci(&meta.label, &cand.label)
                && Self::opt_str_eq_ci(&meta.context, &cand.context)
                && Self::opt_str_eq_ci(&meta.form_action, &cand.form_action)
                && Self::opt_str_eq_ci(&meta.form_submit_label, &cand.form_submit_label)
                && !Self::are_equivalent_targets(meta, cand)
            {
                group.push((ref_id.as_str(), cand.ref_order));
            }
        }
        if group.len() <= 1 {
            return None;
        }
        group.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
        let total = group.len();
        let pos = group
            .iter()
            .position(|(r, _)| *r == target)
            .map(|i| i + 1)
            .unwrap_or(1);
        Some((pos, total))
    }

    /// G41 (H-14) + G48 (H-21): Computes a semantic `args_hash` for browser element actions
    /// (`browser_click`, `browser_type`, `browser_select_option`) by replacing the ephemeral monotonic
    /// `target` ref (`e0` -> `e2`) with semantic identity (`origin`, `label`, `context`, `formAction`,
    /// `formSubmitLabel`, `formSubmitContext`). For REAL non-equivalent twins, keeps `"pinnedRef": target`
    /// so the grant stays tied to that exact live element (`button 1 of 2`)!
    pub(super) fn compute_effective_args_hash(&self, session_id: &str, tool_name: &str, args: &Value) -> String {
        if matches!(
            tool_name,
            "browser_click" | "browser_type" | "browser_select_option"
        ) && let (Some(tid), Some(target)) = (str_arg(args, "tabId"), str_arg(args, "target"))
        {
            let seen_opt = self
                .agent_seen_snapshots
                .lock()
                .unwrap()
                .get(&(session_id.to_string(), tid.to_string()))
                .and_then(|t| {
                    t.refs.get(target).map(|m| {
                        let twin_pos = Self::find_real_twin_position(t, target, m);
                        (t.origin.clone(), m.clone(), twin_pos)
                    })
                });
            if let Some((origin, meta, twin_pos)) = seen_opt {
                let mut norm_args = args.clone();
                if let Some(obj) = norm_args.as_object_mut() {
                    obj.remove("target");
                    let mut sem = json!({
                        "origin": origin.unwrap_or_default().to_ascii_lowercase(),
                        "label": meta.label.unwrap_or_default().trim().to_ascii_lowercase(),
                        "context": meta.context.unwrap_or_default().trim().to_ascii_lowercase(),
                        "formAction": meta.form_action.unwrap_or_default().trim().to_ascii_lowercase(),
                        "formSubmitLabel": meta.form_submit_label.unwrap_or_default().trim().to_ascii_lowercase(),
                        "formSubmitContext": meta.form_submit_context.unwrap_or_default().trim().to_ascii_lowercase(),
                    });
                    // G60: Pin real twins by structural slot ("1 of 2") instead of ephemeral ref ID
                    // so approval survives fresh browser_snapshot calls while still blocking Twin 2!
                    if let Some((pos, total)) = twin_pos {
                        sem["twinSlot"] = json!(format!("{} of {}", pos, total));
                    }
                    obj.insert("_semanticTarget".into(), sem);
                }
                return PolicyEngine::canonical_mcp_args_hash(&norm_args);
            }
        }
        PolicyEngine::canonical_mcp_args_hash(args)
    }

    pub(super) fn opt_str_eq_ci(a: &Option<String>, b: &Option<String>) -> bool {
        a.as_deref()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case(b.as_deref().unwrap_or("").trim())
    }
}
