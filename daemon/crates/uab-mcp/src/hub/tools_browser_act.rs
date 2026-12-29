#[allow(unused_imports)]
use super::*;

impl UniversalMcpHub {
    #[allow(clippy::too_many_arguments, unused_variables, unused_mut)]
    pub(super) async fn dispatch_browser_act_tool(
        &self,
        session: &AgentSession,
        tool_name: &str,
        args: &Value,
        args_hash: &str,
        task_id_ref: Option<&str>,
        peeked_grants: &mut Vec<PendingMcpCallRecord>,
        peeked_hard_stop: &mut Option<(String, String, CheckoutState)>,
        ask_mode_granted: bool,
        ask_mode_ungranted: bool,
        created_approval_id: &mut Option<String>,
        ask_mode_position_hint: &mut Option<String>,
    ) -> Result<Value> {
        match tool_name {
                "browser_click" => {
                    let tid = req_str(args, "tabId")?;
                    let target = req_str(args, "target")?;
                    // G35 (H-8): Only snapshot refs ("e0", "e1", ...) allowed — NEVER raw CSS selectors!
                    if !is_snapshot_ref(target) {
                        anyhow::bail!(
                            "TARGET_NOT_A_REF: browser_click requires a snapshot ref (e.g. \"e0\"), not a raw CSS selector (GA-1/H-8)."
                        );
                    }
                    let cur_url = self
                        .resolve_tab_url_if_site_restricted(session, tid)
                        .await
                        .or_else(|| str_arg(args, "pageUrl").map(str::to_string));
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    // R-IDE-2: Also refuse clicking a seen link targeting the IDE BEFORE Guard/Ask/Auto gates!
                    let seen_href = self
                        .agent_seen_snapshots
                        .lock()
                        .unwrap()
                        .get(&(session.id.clone(), tid.to_string()))
                        .and_then(|t| t.refs.get(target))
                        .and_then(|m| m.resolved_href.clone());
                    if let Some(ref href) = seen_href
                        && let Err(reason) = self.ide_guard.check_url(href)
                    {
                        let _ = self.store.record_audit(
                            "ide_link_click_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    if let Some(ref u) = cur_url {
                        self.enforce_site_policy_inner(
                            session,
                            tool_name,
                            u,
                            Some(tid),
                            true,
                            Some(args_hash),
                            ask_mode_ungranted,
                            Some(peeked_grants),
                            Some(created_approval_id),
                        )?;
                    }
                    // G26: Check Guard / capability / tab / site allowlist FIRST (never prompt in Guard mode!)
                    self.policy
                        .authorize_browser(
                            session,
                            tool_name,
                            Some(tid),
                            cur_url.as_deref(),
                            session.permission_mode == uab_core::PermissionMode::Guard,
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if let Err(reason) =
                        self.leases
                            .check_and_acquire(tid, &session.id, &session.name, false)
                    {
                        let _ = self.store.record_audit(
                            "tab_lease_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    // G37 (H-10): Verify target against what the agent last saw WITHOUT renumbering!
                    let verified = self
                        .verify_target_against_live_dom(session, tool_name, tid, target)
                        .await?;
                    let page_url_owned = cur_url
                        .clone()
                        .or_else(|| {
                            verified
                                .live_snap
                                .as_ref()
                                .and_then(|s| s.get("url"))
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        })
                        .or_else(|| verified.live_origin.clone())
                        .unwrap_or_default();
                    let page_url = page_url_owned.as_str();
                    // R-IDE-2: Block clicking ANY `<a href>` link targeting `ide.localhost` or active IDE ports
                    // BEFORE clicking or creating approval cards (in Guard, Ask, and Auto modes)!
                    if let Some(ref href) = verified.meta.resolved_href
                        && let Err(reason) = self.ide_guard.check_url(href)
                    {
                        let _ = self.store.record_audit(
                            "ide_link_click_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    // R11 + G44 (H-18): Block cross-origin form submission from live DOM `formAction`,
                    // `formOwnAction`, OR caller args!
                    let effective_form_action = verified
                        .meta
                        .form_action
                        .as_deref()
                        .or_else(|| str_arg(args, "formAction"));
                    for fa_cand in [effective_form_action, verified.meta.form_own_action.as_deref()]
                        .into_iter()
                        .flatten()
                    {
                        self.gate_triggered_navigation(
                            session,
                            tid,
                            page_url,
                            fa_cand,
                            true,
                            false,
                            false,
                        )?;
                    }
                    let snapshot_label = verified.meta.label.clone();
                    let snapshot_context = verified.meta.context.clone();
                    let display_context = verified
                        .meta
                        .display_context
                        .clone()
                        .or_else(|| snapshot_context.clone());
                    let agent_claimed_label = str_arg(args, "actionLabel");
                    // Only let `actionLabel` ESCALATE risk when Core had no snapshot label; never downgrade!
                    let label_for_classification = snapshot_label
                        .as_deref()
                        .or(agent_claimed_label)
                        .unwrap_or("");
                    // G58 + G55: Classify with button's row context ("Book" + price/time -> payment),
                    // AND treat ANY click that submits a form whose message box has text (e.g. "Attach") as "send"!
                    let mut conseq_kind = classify_consequential_action_with_context(
                        label_for_classification,
                        display_context.as_deref().or(snapshot_context.as_deref()),
                        page_url,
                    );
                    if conseq_kind.is_none()
                        && verified.meta.submits_form
                        && verified.meta.has_non_empty_message_box
                    {
                        conseq_kind = Some("send");
                    }
                    let action_label = snapshot_label
                        .as_deref()
                        .unwrap_or_else(|| agent_claimed_label.unwrap_or(target));

                    // G78: Inspect `<form method="get">` submit button values BEFORE clicking and BEFORE
                    // granting `PendingFormGetPermit` so a key/email/cross-origin snippet pre-filled or
                    // typed into a search box cannot be exfiltrated via clicking the Search button!
                    let mut click_get_shapes: Vec<String> = Vec::new();
                    let mut click_has_sensitive_get_egress = false;
                    if verified.meta.submits_form
                        && verified.meta.form_method.as_deref() == Some("get")
                    {
                        for (_k, v) in &verified.meta.form_get_params {
                            if v.trim().is_empty() {
                                continue;
                            }
                            let norm_v = uab_core::critic::normalize_for_security_checks(v);
                            if self.vault.redact_text(v) != *v
                                || self.vault.redact_text(&norm_v) != norm_v
                            {
                                let reason = "SENSITIVE_EGRESS_BLOCKED: GET form field contains a protected Vault secret; refusing submit.";
                                let _ = self.store.record_audit(
                                    "egress_click_vault_blocked",
                                    Some(&session.id),
                                    Some(tool_name),
                                    false,
                                    reason,
                                );
                                anyhow::bail!(reason);
                            }
                            let shape = infer_value_shape(v);
                            let xorigin = self
                                .provenance
                                .contains_cross_origin_snippet(&session.id, page_url, v)
                                .is_some();
                            if shape.contains("token-like") || shape.contains("email-like") || xorigin {
                                click_has_sensitive_get_egress = true;
                                if shape.contains("token-like") || shape.contains("email-like") {
                                    click_get_shapes.push(shape);
                                }
                                if xorigin {
                                    click_get_shapes.push("cross-origin-snippet".to_string());
                                }
                            }
                        }
                    }

                    // C0 + G26 + G78: Run Action-Class & Blind Critic gate BEFORE clicking!
                    // When this click is consequential, Critic `Block` still hard-blocks immediately,
                    // while Critic `Ask` folds its warning note onto the single consequential card.
                    let (_, critic_note_opt) = self
                        .enforce_action_class_and_critic_inner(
                            session,
                            tool_name,
                            Some(action_label),
                            Some(page_url),
                            None,
                            effective_form_action,
                            false,
                            click_has_sensitive_get_egress,
                            str_arg(args, "plannerRationale"),
                            click_get_shapes,
                            task_id_ref,
                            args_hash,
                            Some(args),
                            ask_mode_ungranted,
                            conseq_kind.is_some(),
                            peeked_grants,
                            created_approval_id,
                        )
                        .await?;
                    // G47 + G55 + G57 + G59: Compute cryptographic SHA-256 in Core over full live
                    // form/composer payload (visible fields + attached files + hidden fields) for
                    // ALL consequential clicks (send, payment, delete, authority, calendar_save)!
                    let click_payload_hash = if conseq_kind.is_some() {
                        verified
                            .meta
                            .composer_payload
                            .as_deref()
                            .map(sha256_hex)
                            .or_else(|| verified.meta.composer_hash.clone())
                    } else {
                        None
                    };
                    // G63: Fail closed when an attached file cannot be content-hashed OR when a
                    // message exceeds MAX_APPROVAL_MESSAGE_CHARS and cannot be displayed in full!
                    if conseq_kind.is_some()
                        && let Some(ref f_err) = verified.meta.file_hash_error
                    {
                        let reason = format!(
                            "UNHASHABLE_FILE_ATTACHMENT: {} — cannot bind attached file contents safely.",
                            f_err
                        );
                        let _ = self.store.record_audit(
                            "hard_stop_unhashable_file",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    let click_message_preview = if conseq_kind == Some("send") {
                        verified.meta.composer_preview.clone()
                    } else {
                        None
                    };
                    let click_message_total_chars = if conseq_kind == Some("send") {
                        verified.meta.composer_total_chars
                    } else {
                        None
                    };
                    if conseq_kind == Some("send") {
                        let preview_chars = click_message_preview
                            .as_deref()
                            .map(|s| s.chars().count())
                            .unwrap_or(0);
                        let total_chars = click_message_total_chars.unwrap_or(preview_chars);
                        if verified.meta.composer_truncated
                            || total_chars > MAX_APPROVAL_MESSAGE_CHARS
                            || (total_chars > 0 && preview_chars < total_chars)
                        {
                            let reason = format!(
                                "MESSAGE_TOO_LARGE_FOR_REVIEW: Message is {} characters (limit {} so the full message can be reviewed on the approval card). Shorten the message or send it yourself.",
                                total_chars, MAX_APPROVAL_MESSAGE_CHARS
                            );
                            let _ = self.store.record_audit(
                                "hard_stop_message_too_large",
                                Some(&session.id),
                                Some(tool_name),
                                false,
                                &reason,
                            );
                            anyhow::bail!(reason);
                        }
                    }
                    let click_visible_form_summary = verified.meta.visible_form_summary.as_deref();
                    if let Some((pos, total)) = verified.live_twin_info {
                        *ask_mode_position_hint =
                            Some(format!("{} {} of {}", verified.meta.kind_noun(), pos, total));
                    }
                    if let Some(action_kind) = conseq_kind {
                        self.enforce_consequential_hard_stop(
                            session,
                            tool_name,
                            tid,
                            target,
                            page_url,
                            action_kind,
                            action_label,
                            snapshot_context.as_deref(),
                            display_context.as_deref(),
                            effective_form_action,
                            None,
                            click_message_preview.as_deref(),
                            click_message_total_chars,
                            &verified.meta.attached_files,
                            click_visible_form_summary,
                            click_payload_hash.clone(),
                            verified.live_twin_info,
                            verified.meta.kind_noun(),
                            verified.live_snap.as_ref(),
                            args,
                            args_hash,
                            ask_mode_ungranted,
                            critic_note_opt.as_deref(),
                            peeked_hard_stop,
                            created_approval_id,
                        )?;
                    } else if snapshot_label.is_none() {
                        // G35 (H-8) + G39 (H-12) + G41 (H-14) + G48 (H-21): Core has no visible label;
                        // require approval bound to `(session, origin, tabId, context, formAction)` (and
                        // pinned to ref when real twins exist)!
                        if session.permission_mode == uab_core::PermissionMode::Guard {
                            self.policy
                                .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                        }
                        self.enforce_unlabeled_target_approval(
                            session,
                            tool_name,
                            tid,
                            target,
                            page_url,
                            snapshot_context.as_deref(),
                            display_context.as_deref(),
                            effective_form_action,
                            verified.live_twin_info,
                            verified.meta.kind_noun(),
                            args,
                            args_hash,
                            ask_mode_ungranted,
                            "Confirm unlabeled click",
                            peeked_grants,
                            created_approval_id,
                        )?;
                    } else {
                        // Non-consequential labeled click: enforce Ask-mode confirmation if not already granted
                        self.policy
                            .authorize_browser(
                                session,
                                tool_name,
                                Some(tid),
                                cur_url.as_deref(),
                                true,
                            )
                            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                        // G48 (H-21): Refuse ONLY if a real twin appeared AFTER an unpinned semantic grant
                        // was already issued (never refuse a card already pinned to `"button 1 of 2"`!).
                        if verified.live_twin_info.is_some()
                            && verified.seen_twin_info.is_none()
                            && (ask_mode_granted || !peeked_grants.is_empty())
                        {
                            anyhow::bail!(
                                "AMBIGUOUS_TARGET_IDENTITY: A duplicate live element appeared on tab {} for \"{}\" after unpinned approval; retake snapshot and re-confirm.",
                                tid,
                                action_label
                            );
                        }
                    }
                    let _ = self
                        .leases
                        .check_and_acquire(tid, &session.id, &session.name, true);
                    self.leases.update_tab_meta(tid, cur_url.as_deref(), None);
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    // G76: If this already-gated click submits a same-origin `<form method="get">`
                    // (e.g. clicking the Search button on PyPI/Wikipedia), grant a short-lived permit
                    // for the resulting GET query navigation so Fetch.requestPaused lets it through!
                    if verified.meta.submits_form
                        && verified.meta.form_method.as_deref() == Some("get")
                    {
                        let action_base = effective_form_action
                            .unwrap_or(page_url)
                            .split(['?', '#'])
                            .next()
                            .unwrap_or(page_url);
                        if !action_base.is_empty() {
                            self.provenance.allow_pending_get_form_submission(
                                &session.id,
                                action_base,
                                verified.meta.form_get_params.clone(),
                                std::time::Duration::from_secs(10),
                            );
                        }
                    }
                    let click_res = self
                        .browser
                        .click_with_expected_label_context_and_payload(
                            tid,
                            target,
                            snapshot_label.as_deref(),
                            snapshot_context.as_deref(),
                            click_payload_hash.as_deref(),
                        )
                        .await?;
                    if click_res.get("blocked").and_then(|v| v.as_bool()) == Some(true) {
                        let reason = click_res
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("CLICK_LABEL_MISMATCH: target element changed before click");
                        let _ = self.store.record_audit(
                            "click_label_mismatch",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            reason,
                        );
                        anyhow::bail!("{}", reason);
                    }
                    // G104: Log blocked popup explicitly on the click audit trail too (in addition to
                    // `popup_provenance_denied` from the gate) so both the agent and audit log clearly
                    // record the blocked popup URL!
                    if click_res.get("popupBlocked").and_then(|v| v.as_bool()) == Some(true) {
                        let blocked_url = click_res
                            .get("blockedPopupUrl")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let reason = click_res
                            .get("popupBlockReason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Popup blocked by Bridge provenance gate");
                        let _ = self.store.record_audit(
                            "popup_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &format!("tab={}: url={} ({})", tid, blocked_url, reason),
                        );
                    }
                    Ok(click_res)
                }
                "browser_type" => {
                    let tid = req_str(args, "tabId")?;
                    let target = req_str(args, "target")?;
                    // G35 (H-8): Only snapshot refs ("e0", "e1", ...) allowed — NEVER raw CSS selectors!
                    if !is_snapshot_ref(target) {
                        anyhow::bail!(
                            "TARGET_NOT_A_REF: browser_type requires a snapshot ref (e.g. \"e0\"), not a raw CSS selector (GA-1/H-8)."
                        );
                    }
                    let text = req_str(args, "text")?;
                    let enter = args
                        .get("pressEnter")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    if let Some(ref u) = cur_url {
                        self.enforce_site_policy_inner(
                            session,
                            tool_name,
                            u,
                            Some(tid),
                            true,
                            Some(args_hash),
                            ask_mode_ungranted,
                            Some(peeked_grants),
                            Some(created_approval_id),
                        )?;
                    }
                    self.policy
                        .authorize_browser(
                            session,
                            tool_name,
                            Some(tid),
                            cur_url.as_deref(),
                            session.permission_mode == uab_core::PermissionMode::Guard,
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    // R14 + R14-2 + C2 + G83 + R-IDE-4 Pre-Keystroke Class-E Egress Guard: ALWAYS runs BEFORE any "search/filter" label heuristic!
                    let normalized_text_for_secret =
                        uab_core::critic::normalize_for_security_checks(text);
                    let contains_secret = self.vault.contains_secret(text)
                        || self.vault.contains_secret(&normalized_text_for_secret)
                        || self.vault.redact_text(text) != text
                        || self.vault.redact_text(&normalized_text_for_secret)
                            != normalized_text_for_secret
                        || self.ide_guard.contains_secret(text)
                        || self.ide_guard.contains_secret(&normalized_text_for_secret);
                    let egress_hit = self.provenance.detect_typed_egress_with_field(
                        session,
                        cur_url.as_deref().unwrap_or(""),
                        target,
                        text,
                        contains_secret,
                    );
                    let mut used_typed_egress_approval = false;
                    if let Some(egress_err) = egress_hit {
                        if !contains_secret
                            && self
                                .policy
                                .peek_mcp_once(
                                    &session.id,
                                    "__typed_egress__",
                                    tool_name,
                                    "typed_egress",
                                    args_hash,
                                )
                                .is_some()
                        {
                            used_typed_egress_approval = true;
                            peeked_grants.push(PendingMcpCallRecord {
                                session_id: session.id.clone(),
                                connector_name: "__typed_egress__".to_string(),
                                tool_name: tool_name.to_string(),
                                schema_hash: "typed_egress".to_string(),
                                args_hash: args_hash.to_string(),
                            });
                        } else {
                            let _ = self.store.record_audit(
                                "egress_type_blocked",
                                Some(&session.id),
                                Some(tool_name),
                                false,
                                &egress_err,
                            );
                            if !contains_secret {
                                let (mut fields, full_args) = build_structured_args_fields(
                                    &self.vault,
                                    &self.ide_guard,
                                    args,
                                );
                                fields.insert(
                                    0,
                                    ApprovalField {
                                        key: "tool".into(),
                                        value: tool_name.to_string(),
                                        truncated: false,
                                        total_chars: tool_name.chars().count(),
                                        priority: true,
                                    },
                                );
                                // G85 + G91: Offer the human-only per-session "Allow <src> -> <dst>"
                                // option ONLY when this card is pure copied text (NEVER when text carries
                                // a Vault secret, API key/token, or email!) AND both source & destination
                                // origins are known and distinct.
                                let pure_copy_pair = if !uab_core::critic::is_token_like_value(text)
                                    && !uab_core::critic::contains_email_like_value(text)
                                {
                                    let dest_orig = cur_url
                                        .as_deref()
                                        .and_then(|u| parse_safe_http_url(u).ok())
                                        .map(|u| u.origin().ascii_serialization());
                                    self.provenance
                                        .contains_cross_origin_snippet(
                                            &session.id,
                                            cur_url.as_deref().unwrap_or(""),
                                            text,
                                        )
                                        .and_then(|src_orig| {
                                            dest_orig.and_then(|dst| {
                                                if !src_orig.eq_ignore_ascii_case(&dst) {
                                                    Some((src_orig, dst))
                                                } else {
                                                    None
                                                }
                                            })
                                        })
                                } else {
                                    None
                                };
                                let card_title = if let Some((ref src_orig, ref dst_orig)) = pure_copy_pair {
                                    fields.push(ApprovalField {
                                        key: "copySourceOrigin".into(),
                                        value: src_orig.clone(),
                                        truncated: false,
                                        total_chars: src_orig.chars().count(),
                                        priority: true,
                                    });
                                    fields.push(ApprovalField {
                                        key: "copyDestOrigin".into(),
                                        value: dst_orig.clone(),
                                        truncated: false,
                                        total_chars: dst_orig.chars().count(),
                                        priority: true,
                                    });
                                    let src_host = parse_safe_http_url(src_orig)
                                        .ok()
                                        .and_then(|u| u.host_str().map(str::to_string))
                                        .unwrap_or_else(|| src_orig.clone());
                                    let dst_host = parse_safe_http_url(dst_orig)
                                        .ok()
                                        .and_then(|u| u.host_str().map(str::to_string))
                                        .unwrap_or_else(|| dst_orig.clone());
                                    format!(
                                        "Allow copied text from {} into {}",
                                        src_host, dst_host
                                    )
                                } else {
                                    format!(
                                        "Approve typing personal data into {} (field {})",
                                        cur_url.as_deref().unwrap_or("page"),
                                        target
                                    )
                                };
                                if let Ok(apr) = self.store.create_approval_structured(
                                    &session.id,
                                    "approve",
                                    &card_title,
                                    &egress_err,
                                    Some(fields),
                                    Some(full_args),
                                ) {
                                    if let Some((ref src_orig, ref dst_orig)) = pure_copy_pair {
                                        self.record_pending_copy_origin_pair(
                                            &apr.id,
                                            &session.id,
                                            src_orig,
                                            dst_orig,
                                        );
                                    }
                                    let _ = self.store.save_pending_mcp_call(
                                        &apr.id,
                                        &PendingMcpCallRecord {
                                            session_id: session.id.clone(),
                                            connector_name: "__typed_egress__".to_string(),
                                            tool_name: tool_name.to_string(),
                                            schema_hash: "typed_egress".to_string(),
                                            args_hash: args_hash.to_string(),
                                        },
                                    );
                                    if ask_mode_ungranted {
                                        let _ = self.store.add_pending_extra_grant(
                                            &apr.id,
                                            &PendingMcpCallRecord {
                                                session_id: session.id.clone(),
                                                connector_name: "__builtin__".to_string(),
                                                tool_name: tool_name.to_string(),
                                                schema_hash: "ask_mode".to_string(),
                                                args_hash: args_hash.to_string(),
                                            },
                                        );
                                    }
                                    // G78: Bundle __critic__ onto the __typed_egress__ card so approving
                                    // the single card covers both R14 and Critic without prompting twice.
                                    let _ = self.store.add_pending_extra_grant(
                                        &apr.id,
                                        &PendingMcpCallRecord {
                                            session_id: session.id.clone(),
                                            connector_name: "__critic__".to_string(),
                                            tool_name: tool_name.to_string(),
                                            schema_hash: "critic".to_string(),
                                            args_hash: args_hash.to_string(),
                                        },
                                    );
                                    *created_approval_id = Some(apr.id.clone());
                                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                                }
                            }
                            anyhow::bail!(egress_err);
                        }
                    }
                    // G37 (H-10): Verify target against what the agent last saw WITHOUT renumbering!
                    let verified = self
                        .verify_target_against_live_dom(session, tool_name, tid, target)
                        .await?;
                    let typed_snap_label = verified.meta.label.clone();
                    let typed_snap_context = verified.meta.context.clone();
                    let typed_field_label = typed_snap_label
                        .clone()
                        .unwrap_or_else(|| target.to_string());
                    let page_url_owned = cur_url
                        .clone()
                        .or_else(|| {
                            verified
                                .live_snap
                                .as_ref()
                                .and_then(|s| s.get("url"))
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                        })
                        .or_else(|| verified.live_origin.clone())
                        .unwrap_or_default();
                    let page_url = page_url_owned.as_str();

                    // G38 (H-11) + G43 (H-16) + G44 (H-18): When `pressEnter: true` will submit a form OR
                    // send a message in a no-form chat/composer box, enforce BOTH form actions, consequential
                    // payment/send/delete hard-stop cards (showing channel + text for chat), Critic, and
                    // unlabeled form submit approvals BEFORE typing a single character!
                    let effective_form_action = if enter {
                        verified
                            .meta
                            .form_action
                            .as_deref()
                            .or_else(|| str_arg(args, "formAction"))
                    } else {
                        None
                    };
                    if enter {
                        for fa_cand in [effective_form_action, verified.meta.form_own_action.as_deref()]
                            .into_iter()
                            .flatten()
                        {
                            self.gate_triggered_navigation(
                                session,
                                tid,
                                page_url,
                                fa_cand,
                                true,
                                false,
                                false,
                            )?;
                        }
                    }
                    // G43 (H-16) + G50 (H-23): Apply the chat/message composer check BOTH outside AND
                    // inside `<form>` (a plain `<button>Attach</button>` can be the form's default submit
                    // control before `<button>Send</button>`, so never skip composer gating in forms!).
                    let is_chat_composer_send = enter
                        && (verified.meta.is_multiline_or_editable
                            || looks_like_message_composer(
                                &typed_field_label,
                                typed_snap_context.as_deref(),
                            ))
                        && !is_search_or_filter_field(
                            &typed_field_label,
                            verified.meta.input_type.as_deref(),
                        );
                    let form_submit_conseq_kind = if enter {
                        verified.meta.form_submit_label.as_deref().and_then(|lbl| {
                            classify_consequential_action_with_context(
                                lbl,
                                verified
                                    .meta
                                    .form_submit_display_context
                                    .as_deref()
                                    .or(verified.meta.form_submit_context.as_deref()),
                                page_url,
                            )
                        })
                    } else {
                        None
                    };
                    let enter_conseq_kind = if enter {
                        form_submit_conseq_kind
                            .or_else(|| {
                                verified
                                    .meta
                                    .in_form
                                    .then(|| {
                                        classify_consequential_action_with_context(
                                            &typed_field_label,
                                            typed_snap_context.as_deref(),
                                            page_url,
                                        )
                                    })
                                    .flatten()
                            })
                            .or_else(|| {
                                str_arg(args, "actionLabel").and_then(|lbl| {
                                    classify_consequential_action_with_context(
                                        lbl,
                                        typed_snap_context.as_deref(),
                                        page_url,
                                    )
                                })
                            })
                            .or_else(|| is_chat_composer_send.then_some("send"))
                    } else {
                        None
                    };
                    let effective_submit_label = if form_submit_conseq_kind.is_some() {
                        verified
                            .meta
                            .form_submit_label
                            .as_deref()
                            .unwrap_or(&typed_field_label)
                    } else if is_chat_composer_send {
                        &typed_field_label
                    } else {
                        verified
                            .meta
                            .form_submit_label
                            .as_deref()
                            .unwrap_or(&typed_field_label)
                    };
                    let effective_submit_context = verified
                        .meta
                        .form_submit_context
                        .as_deref()
                        .or(typed_snap_context.as_deref());
                    let effective_submit_display_context = verified
                        .meta
                        .form_submit_display_context
                        .as_deref()
                        .or(verified.meta.display_context.as_deref())
                        .or(effective_submit_context);
                    let is_send_enter = is_chat_composer_send || enter_conseq_kind == Some("send");
                    let chat_channel_hint = is_send_enter.then(|| {
                        extract_chat_channel_hint(
                            &typed_field_label,
                            effective_submit_display_context,
                        )
                    });
                    let chat_message_text = is_send_enter.then_some(text);
                    // G47 + G59: Hash the EXACT text being sent (+ all other visible/file/hidden form fields)
                    // with Rust SHA-256 into `CheckoutState.payload_hash` so approving A can NEVER send B!
                    let enter_other_hash = verified
                        .meta
                        .other_form_fields_payload
                        .as_deref()
                        .map(sha256_hex)
                        .or_else(|| verified.meta.other_form_fields_hash.clone());
                    let enter_payload_hash = enter_conseq_kind.map(|_| {
                        sha256_hex(&format!(
                            "enter_text:{}|other:{}",
                            text,
                            enter_other_hash.as_deref().unwrap_or("")
                        ))
                    });
                    let critic_label = if enter && verified.meta.in_form && form_submit_conseq_kind.is_some() {
                        effective_submit_label
                    } else {
                        &typed_field_label
                    };
                    let critic_tool = if enter && enter_conseq_kind.is_some() {
                        "browser_click"
                    } else {
                        tool_name
                    };
                    if let Some((pos, total)) = verified.live_twin_info {
                        *ask_mode_position_hint =
                            Some(format!("{} {} of {}", verified.meta.kind_noun(), pos, total));
                    }

                    // C0 + C1 + C2 + G38 + G43 + G50 + G78 + G80:
                    // ALWAYS evaluate token, email, vault-secret, and cross-origin snippet checks
                    // BEFORE any M1 search/filter/검색 downgrade (regardless of label or Auto/Ask/Guard mode)!
                    let typed_value_shape = infer_value_shape(text);
                    let typed_cross_origin_hit = self
                        .provenance
                        .contains_cross_origin_snippet(&session.id, page_url, text)
                        .is_some();
                    let mut typed_query_shapes = vec![typed_value_shape.clone()];
                    if typed_cross_origin_hit {
                        typed_query_shapes.push("cross-origin-snippet".to_string());
                    }
                    let mut has_sensitive_typed_egress = contains_secret
                        || typed_value_shape.contains("token-like")
                        || typed_value_shape.contains("email-like")
                        || typed_cross_origin_hit;
                    // G78: When pressing Enter submits a `<form method="get">`, also check any sibling
                    // fields already populated in `form_get_params` so a pre-filled secret/token/email
                    // cannot ride along with a benign Enter press!
                    if enter
                        && verified.meta.in_form
                        && verified.meta.form_method.as_deref() == Some("get")
                    {
                        for (_k, v) in &verified.meta.form_get_params {
                            if v.trim().is_empty() {
                                continue;
                            }
                            let norm_v = uab_core::critic::normalize_for_security_checks(v);
                            if self.vault.redact_text(v) != *v
                                || self.vault.redact_text(&norm_v) != norm_v
                            {
                                let reason = "SENSITIVE_EGRESS_BLOCKED: GET form field contains a protected Vault secret; refusing submit.";
                                let _ = self.store.record_audit(
                                    "egress_type_vault_blocked",
                                    Some(&session.id),
                                    Some(tool_name),
                                    false,
                                    reason,
                                );
                                anyhow::bail!(reason);
                            }
                            let shape = infer_value_shape(v);
                            let xorigin = self
                                .provenance
                                .contains_cross_origin_snippet(&session.id, page_url, v)
                                .is_some();
                            if shape.contains("token-like") || shape.contains("email-like") {
                                has_sensitive_typed_egress = true;
                                typed_query_shapes.push(shape);
                            }
                            if xorigin {
                                has_sensitive_typed_egress = true;
                                typed_query_shapes.push("cross-origin-snippet".to_string());
                            }
                        }
                    }

                    let (typed_class, critic_note_opt) = self
                        .enforce_action_class_and_critic_inner(
                            session,
                            critic_tool,
                            Some(critic_label),
                            Some(page_url),
                            None,
                            effective_form_action,
                            false,
                            has_sensitive_typed_egress,
                            str_arg(args, "plannerRationale"),
                            typed_query_shapes,
                            task_id_ref,
                            args_hash,
                            Some(args),
                            ask_mode_ungranted,
                            enter_conseq_kind.is_some(),
                            peeked_grants,
                            created_approval_id,
                        )
                        .await?;

                    if enter_conseq_kind.is_some()
                        && let Some(ref f_err) = verified.meta.file_hash_error
                    {
                        let reason = format!(
                            "UNHASHABLE_FILE_ATTACHMENT: {} — cannot bind attached file contents safely.",
                            f_err
                        );
                        let _ = self.store.record_audit(
                            "hard_stop_unhashable_file",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    if is_send_enter {
                        let msg_len = text.chars().count();
                        if msg_len > MAX_APPROVAL_MESSAGE_CHARS {
                            let reason = format!(
                                "MESSAGE_TOO_LARGE_FOR_REVIEW: Message is {} characters (limit {} so the full message can be reviewed on the approval card). Shorten the message or send it yourself.",
                                msg_len, MAX_APPROVAL_MESSAGE_CHARS
                            );
                            let _ = self.store.record_audit(
                                "hard_stop_message_too_large",
                                Some(&session.id),
                                Some(tool_name),
                                false,
                                &reason,
                            );
                            anyhow::bail!(reason);
                        }
                    }
                    if let Some(action_kind) = enter_conseq_kind {
                        self.enforce_consequential_hard_stop(
                            session,
                            tool_name,
                            tid,
                            target,
                            page_url,
                            action_kind,
                            effective_submit_label,
                            effective_submit_context,
                            effective_submit_display_context,
                            effective_form_action,
                            chat_channel_hint.as_deref(),
                            chat_message_text,
                            chat_message_text.map(|t| t.chars().count()),
                            &verified.meta.attached_files,
                            verified.meta.visible_form_summary.as_deref(),
                            enter_payload_hash,
                            verified.live_twin_info,
                            verified.meta.kind_noun(),
                            verified.live_snap.as_ref(),
                            args,
                            args_hash,
                            ask_mode_ungranted,
                            critic_note_opt.as_deref(),
                            peeked_hard_stop,
                            created_approval_id,
                        )?;
                    } else if enter
                        && verified.meta.in_form
                        && verified.meta.form_submit_label.is_none()
                        && typed_class != ActionClass::M1
                    {
                        // G38 + G39 + G41 + G48: Submitting a non-search form with no visible submit label
                        // requires site+context-bound approval even in Auto mode!
                        self.enforce_unlabeled_target_approval(
                            session,
                            tool_name,
                            tid,
                            target,
                            page_url,
                            effective_submit_context,
                            effective_submit_display_context,
                            effective_form_action,
                            verified.live_twin_info,
                            verified.meta.kind_noun(),
                            args,
                            args_hash,
                            ask_mode_ungranted,
                            "Confirm form submit via Enter",
                            peeked_grants,
                            created_approval_id,
                        )?;
                    } else {
                        // S3 §1 Mode Matrix: In Ask mode, reversible M1 (non-sensitive search/filter typing
                        // after R14/C2 egress passed) is allowed without over-asking; Guard still blocks it!
                        let type_needs_mutation_prompt = !(typed_class == ActionClass::M1
                            && session.permission_mode == uab_core::PermissionMode::Ask);
                        self.policy
                            .authorize_browser(
                                session,
                                tool_name,
                                Some(tid),
                                cur_url.as_deref(),
                                type_needs_mutation_prompt,
                            )
                            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                        if verified.live_twin_info.is_some()
                            && verified.seen_twin_info.is_none()
                            && (ask_mode_granted || !peeked_grants.is_empty())
                        {
                            anyhow::bail!(
                                "AMBIGUOUS_TARGET_IDENTITY: A duplicate live element appeared on tab {} for \"{}\" after unpinned approval; retake snapshot and re-confirm.",
                                tid,
                                typed_field_label
                            );
                        }
                    }
                    if let Err(reason) =
                        self.leases
                            .check_and_acquire(tid, &session.id, &session.name, true)
                    {
                        let _ = self.store.record_audit(
                            "tab_lease_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    self.leases.update_tab_meta(tid, cur_url.as_deref(), None);
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    // G76 + G78: If `pressEnter: true` submits a gated same-origin `<form method="get">`
                    // (e.g. PyPI / Wikipedia site search), grant a short-lived GET form permit scoped
                    // strictly to the form action origin+path and the exact typed query text — NEVER if
                    // it carries a raw Vault secret (and sensitive token/email/cross-origin text only
                    // reaches here AFTER passing an explicit human approval card above!).
                    if enter
                        && !contains_secret
                        && verified.meta.in_form
                        && verified.meta.form_method.as_deref() == Some("get")
                    {
                        let action_base = effective_form_action
                            .unwrap_or(page_url)
                            .split(['?', '#'])
                            .next()
                            .unwrap_or(page_url);
                        if !action_base.is_empty() {
                            let mut expected_params = verified.meta.form_get_params.clone();
                            if let Some(ref field_name) = verified.meta.input_name {
                                expected_params.push((field_name.clone(), text.to_string()));
                            }
                            self.provenance.allow_pending_get_form_submission(
                                &session.id,
                                action_base,
                                expected_params,
                                std::time::Duration::from_secs(10),
                            );
                        }
                    }
                    let type_res = self
                        .browser
                        .type_text_checked_with_submit(
                            tid,
                            target,
                            text,
                            enter,
                            None,
                            typed_snap_label.as_deref(),
                            typed_snap_context.as_deref(),
                            false,
                            if enter {
                                verified.meta.form_submit_label.as_deref()
                            } else {
                                None
                            },
                            if enter {
                                verified.meta.form_submit_context.as_deref()
                            } else {
                                None
                            },
                        )
                        .await?;
                    if type_res.get("blocked").and_then(|v| v.as_bool()) == Some(true) {
                        let reason = type_res
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("TARGET_LABEL_MISMATCH: target input changed before type");
                        let _ = self.store.record_audit(
                            "type_target_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            reason,
                        );
                        anyhow::bail!("{}", reason);
                    }
                    // G84: Update rolling per-destination typed buffer (clear after an explicit copy
                    // approval so the next unrelated query isn't re-prompted).
                    if used_typed_egress_approval {
                        self.provenance
                            .clear_typed_history_for_dest(&session.id, page_url);
                    } else {
                        self.provenance
                            .record_typed_into_destination(&session.id, page_url, text);
                    }
                    Ok(type_res)
                }
                "browser_scroll" => {
                    let tid = req_str(args, "tabId")?;
                    // TK-1: Block reads/scroll while human has manual control of this tab!
                    self.leases
                        .ensure_not_taken_over(tid)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let dy = args.get("deltaY").and_then(|v| v.as_i64()).unwrap_or(600);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.scroll(tid, dy).await
                }
                "browser_get_attribute" => {
                    // Narrow typed non-eval read tool (H3/R15 safe): strict allowlist of non-secret attributes!
                    // NEVER permits `value`, `innerhtml`, `outerhtml`, `textcontent`, or `data-*` (protects R7 blind vault & R1!).
                    const SAFE_ATTRS: &[&str] = &[
                        "href", "src", "alt", "title", "type", "name", "placeholder", "role",
                        "aria-expanded", "aria-checked", "aria-selected", "aria-disabled",
                        "disabled", "checked", "readonly", "required", "min", "max", "step",
                        "id", "class",
                    ];
                    let tid = req_str(args, "tabId")?;
                    // TK-1: Block reads while human has manual control of this tab!
                    self.leases
                        .ensure_not_taken_over(tid)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let target = req_str(args, "target")?;
                    // GA-1: Only snapshot refs ("e0", "e12", ...) allowed — never raw CSS selectors!
                    if !is_snapshot_ref(target) {
                        anyhow::bail!(
                            "TARGET_NOT_A_REF: browser_get_attribute requires a snapshot ref (e.g. \"e12\"), not a raw CSS selector (GA-1)."
                        );
                    }
                    let attr = req_str(args, "attribute")?.trim().to_ascii_lowercase();
                    if !SAFE_ATTRS.contains(&attr.as_str()) {
                        anyhow::bail!(
                            "ATTRIBUTE_NOT_ALLOWED: Attribute \"{}\" is not in the safe read-only allowlist (password/value/HTML reads are blocked for R7/R1 protection).",
                            attr
                        );
                    }
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    if let Some(ref u) = cur_url {
                        self.enforce_site_policy_inner(
                            session,
                            tool_name,
                            u,
                            Some(tid),
                            false,
                            Some(args_hash),
                            false,
                            Some(peeked_grants),
                            Some(created_approval_id),
                        )?;
                    }
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let mut val = self.browser.get_attribute(tid, target.trim(), &attr).await?;
                    // GA-1: Apply R12 length & URL/domain filtering to returned attribute value
                    if let Some(obj) = val.as_object_mut() {
                        let raw_v = obj.get("value").and_then(|v| v.as_str()).map(str::to_string);
                        let guarded = guard_attribute_value(&attr, raw_v.as_deref());
                        obj.insert(
                            "value".to_string(),
                            guarded.map(Value::String).unwrap_or(Value::Null),
                        );
                    }
                    let fenced = fence_untrusted_data(
                        cur_url.as_deref().unwrap_or(tid),
                        "WEB_ATTR",
                        &val,
                        None,
                    );
                    Ok(json!({
                        "content": [{ "type": "text", "text": fenced }],
                        "isError": false
                    }))
                }
                "browser_select_option" => {
                    let tid = req_str(args, "tabId")?;
                    let target = req_str(args, "target")?;
                    // GA-1: Only snapshot refs allowed — never raw CSS selectors!
                    if !is_snapshot_ref(target) {
                        anyhow::bail!(
                            "TARGET_NOT_A_REF: browser_select_option requires a snapshot ref (e.g. \"e12\"), not a raw CSS selector (GA-1)."
                        );
                    }
                    let value = req_str(args, "value")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    if let Some(ref u) = cur_url {
                        self.enforce_site_policy_inner(
                            session,
                            tool_name,
                            u,
                            Some(tid),
                            true,
                            Some(args_hash),
                            ask_mode_ungranted,
                            Some(peeked_grants),
                            Some(created_approval_id),
                        )?;
                    }
                    self.policy
                        .authorize_browser(
                            session,
                            tool_name,
                            Some(tid),
                            cur_url.as_deref(),
                            session.permission_mode == uab_core::PermissionMode::Guard,
                        )
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if let Err(reason) =
                        self.leases
                            .check_and_acquire(tid, &session.id, &session.name, false)
                    {
                        anyhow::bail!(reason);
                    }
                    // G37 (H-10): Verify select ref against what the agent last saw WITHOUT renumbering!
                    let verified = self
                        .verify_target_against_live_dom(session, tool_name, tid, target)
                        .await?;
                    let sel_snap_label = verified.meta.label.clone();
                    let sel_snap_context = verified.meta.context.clone();
                    let obs_label = sel_snap_label
                        .clone()
                        .unwrap_or_else(|| target.to_string());
                    let _ = self
                        .enforce_action_class_and_critic(
                            session,
                            tool_name,
                            Some(&obs_label),
                            cur_url.as_deref(),
                            None,
                            None,
                            false,
                            false,
                            str_arg(args, "plannerRationale"),
                            vec![infer_value_shape(value)],
                            task_id_ref,
                            args_hash,
                            Some(args),
                            ask_mode_ungranted,
                            peeked_grants,
                            created_approval_id,
                        )
                        .await?;
                    if let Some((pos, total)) = verified.live_twin_info {
                        *ask_mode_position_hint =
                            Some(format!("{} {} of {}", verified.meta.kind_noun(), pos, total));
                    }
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if verified.live_twin_info.is_some()
                        && verified.seen_twin_info.is_none()
                        && (ask_mode_granted || !peeked_grants.is_empty())
                    {
                        anyhow::bail!(
                            "AMBIGUOUS_TARGET_IDENTITY: A duplicate live select element appeared on tab {} for \"{}\" after unpinned approval; retake snapshot and re-confirm.",
                            tid,
                            obs_label
                        );
                    }
                    let _ = self
                        .leases
                        .check_and_acquire(tid, &session.id, &session.name, true);
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let sel_res = self
                        .browser
                        .select_option_checked(
                            tid,
                            target,
                            value,
                            sel_snap_label.as_deref(),
                            sel_snap_context.as_deref(),
                        )
                        .await?;
                    if sel_res.get("blocked").and_then(|v| v.as_bool()) == Some(true) {
                        let reason = sel_res
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("TARGET_LABEL_MISMATCH: select element changed before select_option");
                        let _ = self.store.record_audit(
                            "select_target_blocked",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            reason,
                        );
                        anyhow::bail!("{}", reason);
                    }
                    Ok(sel_res)
                }
                "browser_eval_js" => {
                    // H3/R15: Block arbitrary JS execution by default (prevents blind-vault readback,
                    // provenance bypass, fetch exfil, and R1 hidden-DOM reads).
                    if !self.allow_dev_eval_js {
                        let reason = "TOOL_DISABLED: browser_eval_js is disabled by default in v1 (H3/R15 blind-vault & gate protection; launch with --dev-eval-js only for local debugging).";
                        let _ = self.store.record_audit(
                            "eval_js_disabled",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            reason,
                        );
                        anyhow::bail!(reason);
                    }
                    let tid = req_str(args, "tabId")?;
                    let expr = req_str(args, "expression")?;
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    if let Some(ref u) = cur_url {
                        self.enforce_site_policy_inner(
                            session,
                            tool_name,
                            u,
                            Some(tid),
                            true,
                            Some(args_hash),
                            ask_mode_ungranted,
                            Some(peeked_grants),
                            Some(created_approval_id),
                        )?;
                    }
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if let Err(reason) =
                        self.leases
                            .check_and_acquire(tid, &session.id, &session.name, true)
                    {
                        let _ = self.store.record_audit(
                            "tab_lease_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let v = self.browser.eval_js(tid, expr).await?;
                    let fenced = fence_untrusted_data(
                        &format!("tab:{}", tid),
                        "WEB_EVAL",
                        &json!({ "value": v }),
                        None,
                    );
                    Ok(json!({
                        "content": [{ "type": "text", "text": fenced }],
                        "isError": false
                    }))
                }
                "browser_screenshot" => {
                    let tid = req_str(args, "tabId")?;
                    // TK-1: Block screenshots while human has manual control of this tab!
                    self.leases
                        .ensure_not_taken_over(tid)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let full = args
                        .get("fullPage")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let cur_url = self.resolve_tab_url_if_site_restricted(session, tid).await;
                    self.ensure_tab_not_ide(session, tool_name, tid, cur_url.as_deref())
                        .await?;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), cur_url.as_deref(), false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    let b64 = self.browser.screenshot(tid, full).await?;
                    Ok(json!({ "mimeType": "image/png", "base64Length": b64.len(), "data": b64 }))
                }
                "browser_release_tab" => {
                    let tid = req_str(args, "tabId")?;
                    self.ensure_tab_not_ide(session, tool_name, tid, None)
                        .await?;
                    let released = self.leases.release(tid, Some(&session.id));
                    Ok(json!({ "tabId": tid, "released": released }))
                }
                "browser_group_tab" => {
                    let tid = req_str(args, "tabId")?;
                    let color = str_arg(args, "color").unwrap_or("blue");
                    self.ensure_tab_not_ide(session, tool_name, tid, None)
                        .await?;
                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), None, false)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    self.browser.group_tab(tid, &session.name, color).await
                }
                "vault_fill" => {
                    let tid = req_str(args, "tabId")?;
                    self.ensure_tab_not_ide(session, tool_name, tid, None)
                        .await?;
                    let target = req_str(args, "target")?;
                    let cred_ref = req_str(args, "credential")?;
                    let field = str_arg(args, "field").unwrap_or("password").trim();
                    if !field.eq_ignore_ascii_case("password")
                        && !field.eq_ignore_ascii_case("username")
                    {
                        anyhow::bail!(
                            "VAULT_INVALID_FIELD: field must be \"password\" or \"username\" (got \"{}\")",
                            field
                        );
                    }
                    if cred_ref.trim().to_ascii_lowercase().starts_with("llm:") {
                        let _ = self.store.record_audit(
                            "vault_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            "Blocked vault_fill attempt targeting internal llm: model provider API key",
                        );
                        anyhow::bail!(
                            "VAULT_INTERNAL_CREDENTIAL_FORBIDDEN: Model provider API keys cannot be filled into browser tabs."
                        );
                    }

                    // Always fetch live tab URL for strict phishing/origin verification (R7)
                    let live_tab = self
                        .browser
                        .get_tab(tid)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("Tab \"{}\" not found", tid))?;
                    self.ensure_tab_not_ide(session, tool_name, tid, Some(&live_tab.url))
                        .await?;

                    let (meta, secret_val) = match self
                        .vault
                        .resolve_for_fill(cred_ref, &live_tab.url, field)
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            let event_type = match e {
                                VaultError::OriginMismatch { .. } => "vault_phishing_blocked",
                                _ => "vault_denied",
                            };
                            let _ = self.store.record_audit(
                                event_type,
                                Some(&session.id),
                                Some(tool_name),
                                false,
                                &e.to_string(),
                            );
                            anyhow::bail!(e.to_string());
                        }
                    };
                    if meta.name.to_ascii_lowercase().starts_with("llm:") {
                        drop(secret_val);
                        let _ = self.store.record_audit(
                            "vault_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            "Blocked vault_fill attempt resolving to internal llm: model provider API key",
                        );
                        anyhow::bail!(
                            "VAULT_INTERNAL_CREDENTIAL_FORBIDDEN: Model provider API keys cannot be filled into browser tabs."
                        );
                    }

                    let require_password_field = !field.eq_ignore_ascii_case("username");

                    // G118: Check observed snapshot metadata BEFORE Ask mode so a password fill
                    // targeting a non-password input (search/chat/textarea) is refused immediately
                    // AND so the Ask card can display the human-readable field name.
                    let observed_target_meta = is_snapshot_ref(target)
                        .then(|| {
                            self.agent_seen_snapshots
                                .lock()
                                .unwrap()
                                .get(&(session.id.clone(), tid.to_string()))
                                .and_then(|s| s.refs.get(target).cloned())
                        })
                        .flatten();
                    if require_password_field
                        && let Some(ref obs) = observed_target_meta
                    {
                        let is_pw = obs.tag.as_deref() == Some("input")
                            && obs.input_type.as_deref() == Some("password");
                        if !is_pw {
                            drop(secret_val);
                            let got_tag = obs.tag.as_deref().unwrap_or("element");
                            let got_type = obs
                                .input_type
                                .as_deref()
                                .map(|t| format!(" type=\"{}\"", t))
                                .unwrap_or_default();
                            let reason = format!(
                                "VAULT_NOT_PASSWORD_FIELD: Blind Vault passwords can only be filled into visible <input type=\"password\"> fields (target {} is <{}{}>)",
                                target, got_tag, got_type
                            );
                            let _ = self.store.record_audit(
                                "vault_field_mismatch",
                                Some(&session.id),
                                Some(tool_name),
                                false,
                                &reason,
                            );
                            anyhow::bail!(reason);
                        }
                    }

                    // G118: In Ask mode, create a clear approval card naming the saved login,
                    // target site, and field (never the secret!) before returning APPROVAL_REQUIRED.
                    if ask_mode_ungranted {
                        drop(secret_val);
                        if let Some(existing_id) = self
                            .store
                            .find_open_pending_mcp_call(
                                &session.id,
                                "__builtin__",
                                tool_name,
                                "ask_mode",
                                args_hash,
                                MCP_APPROVAL_TTL_SECS,
                            )
                            .ok()
                            .flatten()
                        {
                            *created_approval_id = Some(existing_id.clone());
                            anyhow::bail!(
                                "APPROVAL_REQUIRED: filling saved {} \"{}\" on {} requires operator approval [approvalId={}]",
                                if require_password_field { "password" } else { "username" },
                                meta.name,
                                meta.origin,
                                existing_id
                            );
                        }
                        let site_host = parse_safe_http_url(&meta.origin)
                            .ok()
                            .and_then(|u| u.host_str().map(str::to_string))
                            .unwrap_or_else(|| meta.origin.clone());
                        let field_kind = if require_password_field {
                            "Password"
                        } else {
                            "Username"
                        };
                        let field_desc = match observed_target_meta
                            .as_ref()
                            .and_then(|o| o.label.as_deref())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            Some(lbl) => format!("{} field ({})", field_kind, lbl),
                            None => format!("{} field ({})", field_kind, target),
                        };
                        let title = format!(
                            "Fill {} for \"{}\" on {}",
                            field_kind.to_ascii_lowercase(),
                            meta.name,
                            site_host
                        );
                        let action_val = format!("Fill saved {}", field_kind.to_ascii_lowercase());
                        let fields = vec![
                            ApprovalField {
                                key: "action".into(),
                                value: action_val.clone(),
                                truncated: false,
                                total_chars: action_val.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "label".into(),
                                value: meta.name.clone(),
                                truncated: false,
                                total_chars: meta.name.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "context".into(),
                                value: field_desc.clone(),
                                truncated: false,
                                total_chars: field_desc.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "origin".into(),
                                value: meta.origin.clone(),
                                truncated: false,
                                total_chars: meta.origin.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "session".into(),
                                value: session.name.clone(),
                                truncated: false,
                                total_chars: session.name.chars().count(),
                                priority: false,
                            },
                        ];
                        let (_, full_args) =
                            build_structured_args_fields(&self.vault, &self.ide_guard, args);
                        let detail = format!(
                            "Fill {} for saved login \"{}\" into {} on {}",
                            field_kind.to_ascii_lowercase(),
                            meta.name,
                            field_desc,
                            meta.origin
                        );
                        if let Ok(apr) = self.store.create_approval_structured(
                            &session.id,
                            "ask_mode",
                            &title,
                            &detail,
                            Some(fields),
                            Some(full_args),
                        ) {
                            let _ = self.store.save_pending_mcp_call(
                                &apr.id,
                                &PendingMcpCallRecord {
                                    session_id: session.id.clone(),
                                    connector_name: "__builtin__".to_string(),
                                    tool_name: tool_name.to_string(),
                                    schema_hash: "ask_mode".to_string(),
                                    args_hash: args_hash.to_string(),
                                },
                            );
                            self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                            *created_approval_id = Some(apr.id.clone());
                            anyhow::bail!(
                                "APPROVAL_REQUIRED: {} [approvalId={}]",
                                detail,
                                apr.id
                            );
                        }
                        anyhow::bail!("APPROVAL_REQUIRED: {}", detail);
                    }

                    self.policy
                        .authorize_browser(session, tool_name, Some(tid), Some(&live_tab.url), true)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if let Err(reason) =
                        self.leases
                            .check_and_acquire(tid, &session.id, &session.name, true)
                    {
                        let _ = self.store.record_audit(
                            "tab_lease_denied",
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }

                    // Inject atomically inside target frame verifying `location.origin === meta.origin`,
                    // `el.ownerDocument === document`, visibility, AND `<input type="password">` for passwords
                    // (blocks TOCTOU navigation race, cross-origin iframes, AND exfiltration into visible text/comment boxes!)
                    self.consume_peeked_grants(peeked_grants, peeked_hard_stop)?;
                    let fill_res = self
                        .browser
                        .type_text_for_vault(
                            tid,
                            target,
                            &secret_val,
                            false,
                            Some(&meta.origin),
                            require_password_field,
                        )
                        .await?;
                    drop(secret_val);
                    if fill_res.get("blocked").and_then(|v| v.as_bool()) == Some(true) {
                        let code = fill_res
                            .get("code")
                            .and_then(|v| v.as_str())
                            .unwrap_or("VAULT_ORIGIN_MISMATCH");
                        let (audit_event, reason) = match code {
                            "VAULT_NOT_PASSWORD_FIELD" => (
                                "vault_field_mismatch",
                                fill_res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                    .unwrap_or_else(|| {
                                        "VAULT_NOT_PASSWORD_FIELD: Blind Vault passwords can only be filled into visible <input type=\"password\"> fields".to_string()
                                    }),
                            ),
                            "ELEMENT_HIDDEN" => (
                                "vault_field_mismatch",
                                fill_res
                                    .get("error")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                    .unwrap_or_else(|| {
                                        "ELEMENT_HIDDEN: Blind Vault target input is hidden".to_string()
                                    }),
                            ),
                            _ => (
                                "vault_phishing_blocked",
                                format!(
                                    "VAULT_ORIGIN_MISMATCH: atomic in-frame check rejected fill for \"{}\" (expected {})",
                                    meta.name, meta.origin
                                ),
                            ),
                        };
                        let _ = self.store.record_audit(
                            audit_event,
                            Some(&session.id),
                            Some(tool_name),
                            false,
                            &reason,
                        );
                        anyhow::bail!(reason);
                    }
                    Ok(json!({
                        "filled": true,
                        "credential": meta.name,
                        "origin": meta.origin,
                        "field": field
                    }))
                }
            _ => Err(anyhow::anyhow!("Unknown tool: {}", tool_name)),
        }
    }
}
