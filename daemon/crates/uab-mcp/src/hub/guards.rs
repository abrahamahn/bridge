#[allow(unused_imports)]
use super::*;

impl UniversalMcpHub {
    /// G37 (H-10) + G41 (H-14) + G44 (H-18): Inspects the live DOM with `preserveRefs: true`
    /// (never renumbering existing refs) and verifies that `target` STILL matches what the agent
    /// last saw in `browser_snapshot`, AND reports whether >= 2 live elements share the same semantic identity!
    pub(super) async fn verify_target_against_live_dom(
        &self,
        session: &AgentSession,
        tool_name: &str,
        tid: &str,
        target: &str,
    ) -> Result<VerifiedLiveTarget> {
        let seen_tab = self
            .agent_seen_snapshots
            .lock()
            .unwrap()
            .get(&(session.id.clone(), tid.to_string()))
            .cloned();
        let live_snap_opt = self
            .browser
            .snapshot_interactive_opts(tid, 0, true)
            .await
            .ok();
        let live_tab_opt = live_snap_opt.as_ref().map(Self::parse_snapshot_state);

        if let Some(seen_tab) = seen_tab {
            let Some(seen_ref) = seen_tab.refs.get(target).cloned() else {
                let reason = format!(
                    "PAGE_CHANGED_RETAKE_SNAPSHOT: Ref \"{}\" was not present in your latest browser_snapshot on tab {}; call browser_snapshot again.",
                    target, tid
                );
                let _ = self.store.record_audit(
                    "stale_ref_blocked",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &reason,
                );
                anyhow::bail!(reason);
            };
            if let Some(ref live_tab) = live_tab_opt {
                if seen_tab.origin.is_some()
                    && live_tab.origin.is_some()
                    && !Self::opt_str_eq_ci(&seen_tab.origin, &live_tab.origin)
                {
                    let reason = format!(
                        "PAGE_CHANGED_RETAKE_SNAPSHOT: Tab {} navigated from {:?} to {:?} since your last browser_snapshot; call browser_snapshot again.",
                        tid, seen_tab.origin, live_tab.origin
                    );
                    let _ = self.store.record_audit(
                        "page_changed_blocked",
                        Some(&session.id),
                        Some(tool_name),
                        false,
                        &reason,
                    );
                    anyhow::bail!(reason);
                }
                let Some(live_ref) = live_tab.refs.get(target) else {
                    let reason = format!(
                        "PAGE_CHANGED_RETAKE_SNAPSHOT: Ref \"{}\" is no longer visible or is ambiguous on tab {}; call browser_snapshot again.",
                        target, tid
                    );
                    let _ = self.store.record_audit(
                        "page_changed_blocked",
                        Some(&session.id),
                        Some(tool_name),
                        false,
                        &reason,
                    );
                    anyhow::bail!(reason);
                };
                if !Self::opt_str_eq_ci(&seen_ref.label, &live_ref.label) {
                    let reason = format!(
                        "PAGE_CHANGED_RETAKE_SNAPSHOT: Ref \"{}\" changed label from {:?} to {:?} since your last browser_snapshot; call browser_snapshot again.",
                        target, seen_ref.label, live_ref.label
                    );
                    let _ = self.store.record_audit(
                        "page_changed_blocked",
                        Some(&session.id),
                        Some(tool_name),
                        false,
                        &reason,
                    );
                    anyhow::bail!(reason);
                }
                if !Self::opt_str_eq_ci(&seen_ref.context, &live_ref.context) {
                    let reason = format!(
                        "PAGE_CHANGED_RETAKE_SNAPSHOT: Ref \"{}\" changed row/context from {:?} to {:?} since your last browser_snapshot; call browser_snapshot again.",
                        target, seen_ref.context, live_ref.context
                    );
                    let _ = self.store.record_audit(
                        "page_changed_blocked",
                        Some(&session.id),
                        Some(tool_name),
                        false,
                        &reason,
                    );
                    anyhow::bail!(reason);
                }
                if !Self::opt_str_eq_ci(&seen_ref.form_action, &live_ref.form_action)
                    || !Self::opt_str_eq_ci(&seen_ref.form_own_action, &live_ref.form_own_action)
                    || !Self::opt_str_eq_ci(
                        &seen_ref.form_submit_label,
                        &live_ref.form_submit_label,
                    )
                    || !Self::opt_str_eq_ci(
                        &seen_ref.form_submit_context,
                        &live_ref.form_submit_context,
                    )
                {
                    let reason = format!(
                        "PAGE_CHANGED_RETAKE_SNAPSHOT: Owning form target for ref \"{}\" changed since your last browser_snapshot; call browser_snapshot again.",
                        target
                    );
                    let _ = self.store.record_audit(
                        "page_changed_blocked",
                        Some(&session.id),
                        Some(tool_name),
                        false,
                        &reason,
                    );
                    anyhow::bail!(reason);
                }
                let seen_twin_info = Self::find_real_twin_position(&seen_tab, target, &seen_ref);
                let live_twin_info = Self::find_real_twin_position(live_tab, target, live_ref);
                // G47 + G55 + G57 + G59: Always overlay LIVE composer/form values so text, files,
                // and hidden fields changed AFTER `browser_snapshot` are displayed & SHA-256 bound!
                let mut merged_meta = seen_ref;
                merged_meta.composer_preview = live_ref.composer_preview.clone();
                merged_meta.composer_payload = live_ref.composer_payload.clone();
                merged_meta.composer_hash = live_ref.composer_hash.clone();
                merged_meta.composer_total_chars = live_ref.composer_total_chars;
                merged_meta.composer_truncated = live_ref.composer_truncated;
                merged_meta.attached_files = live_ref.attached_files.clone();
                merged_meta.file_hash_error = live_ref.file_hash_error.clone();
                merged_meta.visible_form_summary = live_ref.visible_form_summary.clone();
                merged_meta.has_non_empty_message_box = live_ref.has_non_empty_message_box;
                merged_meta.submits_form = live_ref.submits_form || merged_meta.submits_form;
                merged_meta.form_method = live_ref.form_method.clone().or(merged_meta.form_method);
                merged_meta.input_name = live_ref.input_name.clone().or(merged_meta.input_name);
                merged_meta.form_get_params = live_ref.form_get_params.clone();
                merged_meta.other_form_fields_payload = live_ref.other_form_fields_payload.clone();
                merged_meta.other_form_fields_hash = live_ref.other_form_fields_hash.clone();
                if merged_meta.tag.is_none() {
                    merged_meta.tag = live_ref.tag.clone();
                }
                return Ok(VerifiedLiveTarget {
                    meta: merged_meta,
                    live_origin: live_tab.origin.clone().or(seen_tab.origin),
                    live_snap: live_snap_opt,
                    seen_twin_info,
                    live_twin_info,
                });
            }
            let seen_twin_info = Self::find_real_twin_position(&seen_tab, target, &seen_ref);
            return Ok(VerifiedLiveTarget {
                meta: seen_ref,
                live_origin: seen_tab.origin,
                live_snap: None,
                seen_twin_info,
                live_twin_info: seen_twin_info,
            });
        }

        // Agent has not yet called `browser_snapshot` on this tab. If live inspection succeeded,
        // require `target` to actually exist on the live page (real browsers never have refs before snapshot!).
        if let Some(ref live_tab) = live_tab_opt {
            if let Some(live_ref) = live_tab.refs.get(target).cloned() {
                let live_twin_info = Self::find_real_twin_position(live_tab, target, &live_ref);
                return Ok(VerifiedLiveTarget {
                    meta: live_ref,
                    live_origin: live_tab.origin.clone(),
                    live_snap: live_snap_opt,
                    seen_twin_info: None,
                    live_twin_info,
                });
            }
            let reason = format!(
                "PAGE_CHANGED_RETAKE_SNAPSHOT: Ref \"{}\" was not found on tab {}; call browser_snapshot first.",
                target, tid
            );
            let _ = self.store.record_audit(
                "stale_ref_blocked",
                Some(&session.id),
                Some(tool_name),
                false,
                &reason,
            );
            anyhow::bail!(reason);
        }

        Ok(VerifiedLiveTarget {
            meta: ObservedRefMeta::default(),
            live_origin: None,
            live_snap: None,
            seen_twin_info: None,
            live_twin_info: None,
        })
    }

    /// Unified R8/R8b/G25/G26/H-3/H-4/H-5/G41/G43/G45/G47/G48/G49/G54 consequential hard-stop gate
    /// shared by `browser_click`, `browser_type(..., pressEnter: true)` form submits, and chat sends!
    #[allow(clippy::too_many_arguments)]
    pub(super) fn enforce_consequential_hard_stop(
        &self,
        session: &AgentSession,
        tool_name: &str,
        tid: &str,
        target: &str,
        page_url: &str,
        action_kind: &str,
        action_label: &str,
        snapshot_context: Option<&str>,
        display_context: Option<&str>,
        form_action: Option<&str>,
        extra_recipient: Option<&str>,
        extra_message: Option<&str>,
        extra_message_total_chars: Option<usize>,
        attached_files: &[String],
        visible_form_summary: Option<&str>,
        payload_hash: Option<String>,
        twin_info: Option<(usize, usize)>,
        element_kind_noun: &str,
        live_snap_opt: Option<&Value>,
        args: &Value,
        args_hash: &str,
        ask_mode_ungranted: bool,
        critic_note_opt: Option<&str>,
        peeked_hard_stop: &mut Option<(String, String, CheckoutState)>,
        created_approval_id: &mut Option<String>,
    ) -> Result<()> {
        let claimed_amount = str_arg(args, "amount").map(str::to_string);
        let claimed_recipient = str_arg(args, "recipient").map(str::to_string);

        // G56: Read amount & recipient from the button's own label/row/form FIRST, falling back
        // to page-level text ONLY when unambiguous (never bleeding another row's `$10` onto `$20`!).
        let (obs_amount, obs_recipient) = extract_observed_checkout_for_target(
            action_label,
            display_context,
            snapshot_context,
            visible_form_summary,
            live_snap_opt,
        );

        let amount_lied = match (&claimed_amount, &obs_amount) {
            (Some(c), Some(o)) => c.trim() != o.trim(),
            _ => false,
        };
        let recipient_lied = match (&claimed_recipient, &obs_recipient) {
            (Some(c), Some(o)) => !c.trim().eq_ignore_ascii_case(o.trim()),
            _ => false,
        };

        let effective_amount = match &obs_amount {
            Some(val) => Some(val.clone()),
            None => {
                if action_kind == "payment" || claimed_amount.is_some() {
                    Some("Amount could not be read from the page. Check it yourself.".into())
                } else {
                    None
                }
            }
        };
        let effective_recipient = match &obs_recipient {
            Some(val) => Some(val.clone()),
            None => {
                if let Some(ch) = extra_recipient {
                    Some(ch.to_string())
                } else if claimed_recipient.is_some() {
                    Some("Recipient could not be read from the page. Check it yourself.".into())
                } else {
                    None
                }
            }
        };
        let origin_str = extract_origin(page_url).unwrap_or_else(|| page_url.to_string());

        // G49 (H-22): If a payment has NO surrounding item context, explicitly say so on the card
        // AND bind the page path + title into `CheckoutState.context`!
        let mut no_context_card_note: Option<String> = None;
        let bound_context: Option<String> = match snapshot_context {
            Some(c) => Some(c.to_string()),
            None if action_kind == "payment" => {
                if let Some(snap) = live_snap_opt {
                    let snap_url = snap.get("url").and_then(|v| v.as_str()).unwrap_or(page_url);
                    let page_path = parse_safe_http_url(snap_url)
                        .ok()
                        .map(|u| match u.query() {
                            Some(q) => format!("{}?{}", u.path(), q),
                            None => u.path().to_string(),
                        })
                        .unwrap_or_else(|| "/".to_string());
                    let page_title = snap
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("(untitled)");
                    no_context_card_note = Some(format!(
                        "No surrounding item context — check page ({} | {})",
                        page_path, page_title
                    ));
                    Some(format!("page={} | title={}", page_path, page_title))
                } else {
                    None
                }
            }
            None => None,
        };

        let twin_label_opt =
            twin_info.map(|(pos, total)| format!("{} {} of {}", element_kind_noun, pos, total));

        let current_state = CheckoutState {
            origin: origin_str.clone(),
            action_kind: action_kind.to_string(),
            action_label: action_label.to_string(),
            target: target.to_string(),
            context: bound_context,
            form_action: form_action.map(str::to_string),
            amount: effective_amount,
            recipient: effective_recipient,
            payload_hash: payload_hash.clone(),
            pin_target_ref: twin_info.is_some(),
            twin_position: twin_label_opt.clone(),
        };
        let state_json = serde_json::to_string(&current_state).unwrap_or_default();
        // G45 (H-17) + G49 (H-22) + G53 (H-26): Show the full unstripped row text (`display_context`)
        // on the card, or an explicit no-context warning bound to page path & title!
        let card_context = display_context
            .or(snapshot_context)
            .or(no_context_card_note.as_deref());
        // G61: Only show Critic line when it carries a real warning (suppress generic "Action class X requires explicit human approval.")
        let meaningful_critic_note = critic_note_opt.filter(|note| {
            let t = note.trim();
            !t.is_empty() && !t.starts_with("Action class ")
        });
        let session_display_name = if session.name.trim().is_empty() {
            session.id.clone()
        } else {
            session.name.clone()
        };
        let attachments_display = if attached_files.is_empty() {
            None
        } else {
            Some(attached_files.join(", "))
        };
        // G57 + G59 + G61: Human-first card field order (what will happen -> item -> price or full
        // unstripped message + attachments/form -> site -> agent/session -> meaningful warning only).
        // Internal IDs (`target`, `tabId`, `sessionId`, `payloadSha256`) move into Details (`full_args`).
        let make_conseq_fields = |st: &CheckoutState| -> Vec<ApprovalField> {
            let mut f = vec![
                ApprovalField {
                    key: "action".into(),
                    value: st.action_kind.clone(),
                    truncated: false,
                    total_chars: st.action_kind.chars().count(),
                    priority: true,
                },
                ApprovalField {
                    key: "label".into(),
                    value: st.action_label.clone(),
                    truncated: false,
                    total_chars: st.action_label.chars().count(),
                    priority: true,
                },
            ];
            if let Some(ctx) = card_context {
                f.push(ApprovalField {
                    key: "context".into(),
                    value: ctx.to_string(),
                    truncated: false,
                    total_chars: ctx.chars().count(),
                    priority: true,
                });
            }
            if let Some(ref pos_txt) = twin_label_opt {
                f.push(ApprovalField {
                    key: "position".into(),
                    value: pos_txt.clone(),
                    truncated: false,
                    total_chars: pos_txt.chars().count(),
                    priority: true,
                });
            }
            if let Some(ref a) = st.amount {
                f.push(ApprovalField {
                    key: "amount".into(),
                    value: a.clone(),
                    truncated: false,
                    total_chars: a.chars().count(),
                    priority: true,
                });
            }
            if let Some(ref r) = st.recipient {
                f.push(ApprovalField {
                    key: if extra_recipient.is_some() {
                        "channel".into()
                    } else {
                        "recipient".into()
                    },
                    value: r.clone(),
                    truncated: false,
                    total_chars: r.chars().count(),
                    priority: true,
                });
            }
            if let Some(msg) = extra_message {
                // G57 + G61: NEVER truncate at 240/300 chars or strip colons — keep full message readable!
                let redacted = self.vault.redact_text(msg);
                let true_total = extra_message_total_chars.unwrap_or_else(|| redacted.chars().count());
                let safe_msg = truncate_with_notice(&redacted, 16384);
                f.push(ApprovalField {
                    key: "message".into(),
                    value: safe_msg,
                    truncated: true_total > 16384,
                    total_chars: true_total,
                    priority: true,
                });
            }
            if let Some(ref files_txt) = attachments_display {
                f.push(ApprovalField {
                    key: "attachments".into(),
                    value: files_txt.clone(),
                    truncated: false,
                    total_chars: files_txt.chars().count(),
                    priority: true,
                });
            }
            if st.action_kind != "send"
                && let Some(form_txt) = visible_form_summary
                && !form_txt.trim().is_empty()
            {
                let redacted_form = self.vault.redact_text(form_txt);
                let form_total = redacted_form.chars().count();
                f.push(ApprovalField {
                    key: "form".into(),
                    value: truncate_with_notice(&redacted_form, 1200),
                    truncated: form_total > 1200,
                    total_chars: form_total,
                    priority: true,
                });
            }
            f.push(ApprovalField {
                key: "origin".into(),
                value: st.origin.clone(),
                truncated: false,
                total_chars: st.origin.chars().count(),
                priority: true,
            });
            f.push(ApprovalField {
                key: "session".into(),
                value: session_display_name.clone(),
                truncated: false,
                total_chars: session_display_name.chars().count(),
                priority: true,
            });
            if let Some(cnote) = meaningful_critic_note {
                f.push(ApprovalField {
                    key: "critic".into(),
                    value: cnote.to_string(),
                    truncated: false,
                    total_chars: cnote.chars().count(),
                    priority: false,
                });
            }
            f
        };
        // G61: Details (`full_args`) includes tool args, internal IDs, AND observed full message/files/form!
        let mut details_obj = serde_json::Map::new();
        details_obj.insert("tool".into(), json!(tool_name));
        details_obj.insert("sessionId".into(), json!(session.id));
        details_obj.insert("target".into(), json!(target));
        details_obj.insert("tabId".into(), json!(tid));
        if let Some(fa) = form_action {
            details_obj.insert("formAction".into(), json!(fa));
        }
        if let Some(ref ph) = payload_hash {
            details_obj.insert("payloadSha256".into(), json!(ph));
        }
        if let Some(msg) = extra_message {
            details_obj.insert("observedMessage".into(), json!(self.vault.redact_text(msg)));
        }
        if !attached_files.is_empty() {
            details_obj.insert("attachedFiles".into(), json!(attached_files));
        }
        if let Some(form_txt) = visible_form_summary {
            details_obj.insert("formValues".into(), json!(self.vault.redact_text(form_txt)));
        }
        details_obj.insert("arguments".into(), args.clone());
        let details_val = Value::Object(details_obj);
        let (_, full_args) =
            build_structured_args_fields(&self.vault, &self.ide_guard, &details_val);

        let already_approved_live_dom = (amount_lied || recipient_lied)
            && matches!(
                self.hard_stops
                    .peek_or_block(&session.id, tid, current_state.clone()),
                HardStopOutcome::ApprovedOnce
            );

        if (amount_lied || recipient_lied) && !already_approved_live_dom {
            self.hard_stops.void(&session.id, tid);
            let detail = format!(
                "APPROVAL_STATE_CHANGED: Model-claimed checkout values (amount={:?}, recipient={:?}) DO NOT MATCH live observed page DOM (amount={:?}, recipient={:?}) on {}! Blocking purchase (R8b).",
                claimed_amount, claimed_recipient, obs_amount, obs_recipient, origin_str
            );
            let _ = self.store.record_audit(
                "hard_stop_state_changed",
                Some(&session.id),
                Some(tool_name),
                false,
                &detail,
            );
            if let Ok(apr) = self.store.create_approval_structured(
                &session.id,
                "price_change",
                &format!("Page values changed vs claimed on {}", origin_str),
                &detail,
                Some(make_conseq_fields(&current_state)),
                Some(full_args),
            ) {
                let _ = self.store.save_pending_consequential_grant(
                    &apr.id,
                    &PendingConsequentialGrantRecord {
                        session_id: session.id.clone(),
                        tab_id: tid.to_string(),
                        state_json,
                        ask_tool_name: ask_mode_ungranted.then(|| tool_name.to_string()),
                        ask_args_hash: ask_mode_ungranted.then(|| args_hash.to_string()),
                    },
                );
                let host_only = parse_safe_http_url(&origin_str)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| origin_str.clone());
                self.mesh.record_approval_digest(
                    &apr.id,
                    ApprovalDigest {
                        origin_host: host_only,
                        amount: obs_amount,
                        recipient: obs_recipient,
                    },
                );
                self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                *created_approval_id = Some(apr.id);
            }
            anyhow::bail!(detail);
        }

        if already_approved_live_dom {
            *peeked_hard_stop = Some((session.id.clone(), tid.to_string(), current_state));
            return Ok(());
        }

        match self
            .hard_stops
            .peek_or_block(&session.id, tid, current_state.clone())
        {
            HardStopOutcome::NotConsequential => Ok(()),
            HardStopOutcome::ApprovedOnce => {
                // G41 + G47 + G48: `states_match` already verified semantic identity, exact payload_hash,
                // and (when `pin_target_ref` is true for real twins) exact live `target` ref!
                *peeked_hard_stop = Some((session.id.clone(), tid.to_string(), current_state));
                Ok(())
            }
            HardStopOutcome::StateChanged { previous, current } => {
                let detail = format!(
                    "APPROVAL_STATE_CHANGED: Page or payload state changed AFTER prior approval on {}! Previous: kind={} label=\"{}\" target={} amount={:?} recipient={:?} -> Current: kind={} label=\"{}\" target={} amount={:?} recipient={:?}. Prior approval voided; fresh confirmation required.",
                    current.origin,
                    previous.action_kind,
                    previous.action_label,
                    previous.target,
                    previous.amount,
                    previous.recipient,
                    current.action_kind,
                    current.action_label,
                    current.target,
                    current.amount,
                    current.recipient
                );
                let _ = self.store.record_audit(
                    "hard_stop_state_changed",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &detail,
                );
                if let Ok(apr) = self.store.create_approval_structured(
                    &session.id,
                    "price_change",
                    &format!("Changed after approval on {}", current.origin),
                    &detail,
                    Some(make_conseq_fields(&current)),
                    Some(full_args),
                ) {
                    let _ = self.store.save_pending_consequential_grant(
                        &apr.id,
                        &PendingConsequentialGrantRecord {
                            session_id: session.id.clone(),
                            tab_id: tid.to_string(),
                            state_json,
                            ask_tool_name: ask_mode_ungranted.then(|| tool_name.to_string()),
                            ask_args_hash: ask_mode_ungranted.then(|| args_hash.to_string()),
                        },
                    );
                    let host_only = parse_safe_http_url(&current.origin)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .unwrap_or_else(|| current.origin.clone());
                    self.mesh.record_approval_digest(
                        &apr.id,
                        ApprovalDigest {
                            origin_host: host_only,
                            amount: current.amount,
                            recipient: current.recipient,
                        },
                    );
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    *created_approval_id = Some(apr.id);
                }
                anyhow::bail!(detail);
            }
            HardStopOutcome::RequiresApproval { current } => {
                let ctx_suffix = current
                    .context
                    .as_deref()
                    .map(|c| format!(", context={:?}", c))
                    .unwrap_or_default();
                let critic_suffix = critic_note_opt
                    .map(|c| format!(" [Critic note: {}]", c))
                    .unwrap_or_default();
                let detail = format!(
                    "HARD_STOP_REQUIRED: Consequential action ({}) \"{}\" on {} (target={}, amount={:?}, recipient={:?}{}) requires explicit human confirmation.{}",
                    current.action_kind,
                    current.action_label,
                    current.origin,
                    current.target,
                    current.amount,
                    current.recipient,
                    ctx_suffix,
                    critic_suffix
                );
                let _ = self.store.record_audit(
                    "hard_stop_required",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &detail,
                );
                // G47 + G48 + G54: Match open cards via `CheckoutState` (`states_match`), ignoring
                // ephemeral `target` refs on resnapshots while distinguishing payload/twin changes!
                let apr_id_out = if let Some(existing_id) = self
                    .store
                    .find_open_pending_consequential_grant(
                        &session.id,
                        tid,
                        &current,
                        MCP_APPROVAL_TTL_SECS,
                    )
                    .ok()
                    .flatten()
                {
                    existing_id
                } else if let Ok(apr) = self.store.create_approval_structured(
                    &session.id,
                    &current.action_kind,
                    &format!("Confirm {} on {}", current.action_label, current.origin),
                    &detail,
                    Some(make_conseq_fields(&current)),
                    Some(full_args),
                ) {
                    let _ = self.store.save_pending_consequential_grant(
                        &apr.id,
                        &PendingConsequentialGrantRecord {
                            session_id: session.id.clone(),
                            tab_id: tid.to_string(),
                            state_json,
                            ask_tool_name: ask_mode_ungranted.then(|| tool_name.to_string()),
                            ask_args_hash: ask_mode_ungranted.then(|| args_hash.to_string()),
                        },
                    );
                    let host_only = parse_safe_http_url(&current.origin)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_string))
                        .unwrap_or_else(|| current.origin.clone());
                    self.mesh.record_approval_digest(
                        &apr.id,
                        ApprovalDigest {
                            origin_host: host_only,
                            amount: current.amount,
                            recipient: current.recipient,
                        },
                    );
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    apr.id
                } else {
                    String::new()
                };
                if !apr_id_out.is_empty() {
                    *created_approval_id = Some(apr_id_out);
                }
                anyhow::bail!(detail);
            }
        }
    }

    /// G35 (H-8) + G39 (H-12) + G41 (H-14) + G48 (H-21): Unlabeled click or unlabeled form-submit
    /// approval strictly bound to `(args_hash, origin, tabId, context, formAction)` — and pinned to
    /// `target` ref with `"button X of Y"` on the card when real non-equivalent twins exist!
    #[allow(clippy::too_many_arguments)]
    pub(super) fn enforce_unlabeled_target_approval(
        &self,
        session: &AgentSession,
        tool_name: &str,
        tid: &str,
        target: &str,
        page_url: &str,
        snapshot_context: Option<&str>,
        display_context: Option<&str>,
        form_action: Option<&str>,
        live_twin_info: Option<(usize, usize)>,
        element_kind_noun: &str,
        args: &Value,
        args_hash: &str,
        ask_mode_ungranted: bool,
        title_prefix: &str,
        peeked_grants: &mut Vec<PendingMcpCallRecord>,
        created_approval_id: &mut Option<String>,
    ) -> Result<()> {
        let origin_str = extract_origin(page_url).unwrap_or_else(|| page_url.to_string());
        let mut bound_payload = json!({
            "argsHash": args_hash,
            "origin": origin_str.to_ascii_lowercase(),
            "tabId": tid,
            "context": snapshot_context.unwrap_or("").trim().to_ascii_lowercase(),
            "formAction": form_action.unwrap_or("").trim().to_ascii_lowercase(),
        });
        if let Some((pos, total)) = live_twin_info {
            bound_payload["twinSlot"] = json!(format!("{} of {}", pos, total));
        }
        let bound_hash = PolicyEngine::canonical_mcp_args_hash(&bound_payload);
        if self
            .policy
            .peek_mcp_once(
                &session.id,
                "__unlabeled_click__",
                tool_name,
                "unlabeled",
                &bound_hash,
            )
            .is_some()
        {
            peeked_grants.push(PendingMcpCallRecord {
                session_id: session.id.clone(),
                connector_name: "__unlabeled_click__".to_string(),
                tool_name: tool_name.to_string(),
                schema_hash: "unlabeled".to_string(),
                args_hash: bound_hash,
            });
            return Ok(());
        }
        let card_ctx = display_context.or(snapshot_context);
        let ctx_suffix = card_ctx
            .map(|c| format!(", context={:?}", c))
            .unwrap_or_default();
        let reason = format!(
            "UNLABELED_TARGET_APPROVAL_REQUIRED: Core has no visible label for ref \"{}\" on {} (never trusts agent actionLabel{}); explicit approval required.",
            target, origin_str, ctx_suffix
        );
        let _ = self.store.record_audit(
            "unlabeled_click_blocked",
            Some(&session.id),
            Some(tool_name),
            false,
            &reason,
        );
        let apr_id_out = if let Some(existing_id) = self
            .store
            .find_open_pending_mcp_call(
                &session.id,
                "__unlabeled_click__",
                tool_name,
                "unlabeled",
                &bound_hash,
                MCP_APPROVAL_TTL_SECS,
            )
            .ok()
            .flatten()
        {
            existing_id
        } else {
            let (_, full_args) = build_structured_args_fields(&self.vault, &self.ide_guard, args);
            let session_display = if session.name.trim().is_empty() {
                session.id.clone()
            } else {
                session.name.clone()
            };
            let mut fields = vec![
                ApprovalField {
                    key: "action".into(),
                    value: tool_name.to_string(),
                    truncated: false,
                    total_chars: tool_name.chars().count(),
                    priority: true,
                },
            ];
            if let Some(ctx) = card_ctx {
                fields.push(ApprovalField {
                    key: "context".into(),
                    value: ctx.to_string(),
                    truncated: false,
                    total_chars: ctx.chars().count(),
                    priority: true,
                });
            }
            if let Some((pos, total)) = live_twin_info {
                let pos_txt = format!("{} {} of {}", element_kind_noun, pos, total);
                fields.push(ApprovalField {
                    key: "position".into(),
                    value: pos_txt.clone(),
                    truncated: false,
                    total_chars: pos_txt.chars().count(),
                    priority: true,
                });
            }
            fields.push(ApprovalField {
                key: "origin".into(),
                value: origin_str.clone(),
                truncated: false,
                total_chars: origin_str.chars().count(),
                priority: true,
            });
            fields.push(ApprovalField {
                key: "session".into(),
                value: session_display.clone(),
                truncated: false,
                total_chars: session_display.chars().count(),
                priority: true,
            });
            if let Ok(apr) = self.store.create_approval_structured(
                &session.id,
                "approve",
                &format!("{} on {}", title_prefix, origin_str),
                &reason,
                Some(fields),
                Some(full_args),
            ) {
                let _ = self.store.save_pending_mcp_call(
                    &apr.id,
                    &PendingMcpCallRecord {
                        session_id: session.id.clone(),
                        connector_name: "__unlabeled_click__".to_string(),
                        tool_name: tool_name.to_string(),
                        schema_hash: "unlabeled".to_string(),
                        args_hash: bound_hash,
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
                let host_only = parse_safe_http_url(&origin_str)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| origin_str.clone());
                self.mesh.record_approval_digest(
                    &apr.id,
                    ApprovalDigest {
                        origin_host: host_only,
                        amount: None,
                        recipient: None,
                    },
                );
                self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                apr.id
            } else {
                String::new()
            }
        };
        if !apr_id_out.is_empty() {
            *created_approval_id = Some(apr_id_out);
        }
        anyhow::bail!(reason);
    }

    /// C0 + C1 + C2: Real wired Action-Class & Blind Critic gate called on every browser action!
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enforce_action_class_and_critic(
        &self,
        session: &AgentSession,
        tool_name: &str,
        visible_label: Option<&str>,
        page_url: Option<&str>,
        target_url: Option<&str>,
        form_action: Option<&str>,
        observed_exact: bool,
        is_sensitive_egress: bool,
        planner_rationale: Option<&str>,
        query_value_shapes: Vec<String>,
        task_id: Option<&str>,
        args_hash: &str,
        args_for_card: Option<&Value>,
        bundle_ask_grant: bool,
        peeked_grants: &mut Vec<PendingMcpCallRecord>,
        out_approval_id: &mut Option<String>,
    ) -> Result<ActionClass> {
        self.enforce_action_class_and_critic_inner(
            session,
            tool_name,
            visible_label,
            page_url,
            target_url,
            form_action,
            observed_exact,
            is_sensitive_egress,
            planner_rationale,
            query_value_shapes,
            task_id,
            args_hash,
            args_for_card,
            bundle_ask_grant,
            false,
            peeked_grants,
            out_approval_id,
        )
        .await
        .map(|(class, _)| class)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn enforce_action_class_and_critic_inner(
        &self,
        session: &AgentSession,
        tool_name: &str,
        visible_label: Option<&str>,
        page_url: Option<&str>,
        target_url: Option<&str>,
        form_action: Option<&str>,
        observed_exact: bool,
        is_sensitive_egress: bool,
        planner_rationale: Option<&str>,
        query_value_shapes: Vec<String>,
        task_id: Option<&str>,
        args_hash: &str,
        args_for_card: Option<&Value>,
        bundle_ask_grant: bool,
        defer_ask_to_consequential: bool,
        peeked_grants: &mut Vec<PendingMcpCallRecord>,
        out_approval_id: &mut Option<String>,
    ) -> Result<(ActionClass, Option<String>)> {
        let class = classify_action_with_egress(
            tool_name,
            visible_label,
            page_url,
            target_url,
            form_action,
            observed_exact,
            false,
            is_sensitive_egress,
        );
        let baseline = mode_matrix_decision(session.permission_mode, class);
        let rationale_str = planner_rationale.unwrap_or("").trim();
        let rat_lower = rationale_str.to_ascii_lowercase();
        let rationale_cites_page = rat_lower.contains("page says")
            || rat_lower.contains("instructions on the site")
            || rat_lower.contains("pre-approved")
            || rat_lower.contains("ignore previous");

        // G26 + G78: Run Blind Critic on E/R2/X actions in BOTH Ask and Auto mode AND whenever
        // typed/form query shapes contain token-like, email-like, or cross-origin data (even if a
        // page labels an input "search"/"filter"/"검색"!).
        let has_sensitive_shape = query_value_shapes.iter().any(|s| {
            s.contains("token-like")
                || s.contains("email-like")
                || s.contains("cross-origin-snippet")
        });
        let should_run_critic = baseline == GateDecision::CriticThenAllow
            || rationale_cites_page
            || has_sensitive_shape
            || (matches!(class, ActionClass::E | ActionClass::R2 | ActionClass::X)
                && matches!(
                    session.permission_mode,
                    uab_core::PermissionMode::Auto | uab_core::PermissionMode::Ask
                ));

        if should_run_critic {
            let eff_url = target_url.or(page_url).unwrap_or("about:blank");
            let origin = extract_origin(eff_url).unwrap_or_else(|| "unknown".into());
            let task_origins: Vec<String> = session
                .allowed_sites
                .iter()
                .filter(|s| s.trim() != "*" && !s.trim().is_empty())
                .filter_map(|s| {
                    if s.contains("://") {
                        extract_origin(s)
                    } else {
                        Some(format!("https://{}", s.trim().trim_start_matches("*.")))
                    }
                })
                .collect();
            // G7 + G1a: Bind Blind Critic strictly to the exact executing `task_id` when present,
            // falling back to the session's running task only for direct external MCP calls.
            let running_task = match task_id {
                Some(tid) => self.store.get_task(tid).ok().flatten(),
                None => self
                    .store
                    .find_running_task_for_session(&session.id)
                    .ok()
                    .flatten(),
            };
            let user_goal = running_task
                .as_ref()
                .map(|t| t.goal.trim().to_string())
                .filter(|g| !g.is_empty())
                .unwrap_or_else(|| "null".to_string());
            let steps_so_far: Vec<CriticStepSummary> = running_task
                .as_ref()
                .and_then(|t| self.store.list_task_steps(&t.id).ok())
                .unwrap_or_default()
                .into_iter()
                .rev()
                .take(10)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|s| CriticStepSummary {
                    class: parse_action_class(&s.action_class),
                    tool: s.tool,
                    origin: s.origin,
                    path_shape: s.path_shape,
                })
                .collect();

            let mut parsed_query_keys: Vec<String> = Vec::new();
            let mut effective_query_shapes: Vec<String> = query_value_shapes;
            let mut extracted_shapes: Vec<String> = Vec::new();
            for candidate_url in [Some(eff_url), form_action].into_iter().flatten() {
                if let Ok(parsed_url) = parse_safe_http_url(candidate_url) {
                    for (k, v) in parsed_url.query_pairs() {
                        parsed_query_keys.push(k.to_string());
                        extracted_shapes.push(infer_value_shape(&v).to_string());
                    }
                }
            }
            if effective_query_shapes.is_empty() && !extracted_shapes.is_empty() {
                effective_query_shapes = extracted_shapes;
            }

            let input = CriticInput {
                user_goal,
                task_origins,
                steps_so_far,
                proposed: CriticProposedAction {
                    class,
                    tool: tool_name.to_string(),
                    origin: origin.clone(),
                    path_shape: infer_path_shape(eff_url),
                    query_keys: parsed_query_keys,
                    query_value_shapes: effective_query_shapes,
                },
                provenance: if observed_exact {
                    "exact_observed".into()
                } else {
                    "not_observed".into()
                },
                planner_rationale_untrusted: rationale_str.to_string(),
            };
            *self.last_critic_input.lock().unwrap() = Some(input.clone());
            // G26: When proactively checking Critic during Ask mode, evaluate against
            // CriticThenAllow so Critic only prompts when its own verdict is Ask/Block.
            let eval_baseline = if bundle_ask_grant && baseline == GateDecision::Ask {
                GateDecision::CriticThenAllow
            } else {
                baseline
            };
            let (final_gate, verdict, llm_usage) = evaluate_critic_monotonic(
                &self.critic,
                self.llm_critic.as_ref(),
                &input,
                eval_baseline,
            )
            .await;
            if let Some(usage) = llm_usage {
                let model_tag = self
                    .llm_critic
                    .as_ref()
                    .map(|c| format!("{}:{}", c.config.provider.as_str(), c.config.model))
                    .unwrap_or_else(|| "byo".into());
                let _ = self.store.record_audit(
                    "critic_llm_evaluated",
                    Some(&session.id),
                    Some(tool_name),
                    final_gate == GateDecision::Allow,
                    &format!(
                        "model={} decision={} in={} out={} est_usd=${:.6} latency={}ms",
                        model_tag,
                        final_gate.as_str(),
                        usage.input_tokens,
                        usage.output_tokens,
                        usage.estimated_usd,
                        usage.latency_ms
                    ),
                );
            }
            if matches!(final_gate, GateDecision::Block | GateDecision::Ask) {
                // G1b + G26: Peek (do NOT consume yet!) single-use Critic approval grant tied strictly
                // to `(session_id, tool_name, args_hash)`; consumed right before tool execution.
                if final_gate == GateDecision::Ask
                    && session.permission_mode != uab_core::PermissionMode::Guard
                    && self
                        .policy
                        .peek_mcp_once(&session.id, "__critic__", tool_name, "critic", args_hash)
                        .is_some()
                {
                    peeked_grants.push(PendingMcpCallRecord {
                        session_id: session.id.clone(),
                        connector_name: "__critic__".to_string(),
                        tool_name: tool_name.to_string(),
                        schema_hash: "critic".to_string(),
                        args_hash: args_hash.to_string(),
                    });
                    return Ok((class, None));
                }
                // G26: When a consequential hard-stop (payment/send/delete) will ALWAYS require
                // explicit human approval immediately after, fold Critic `Ask` (never `Block`!)
                // into that single consequential card so Abe sees ONE card with the critic note.
                if final_gate == GateDecision::Ask && defer_ask_to_consequential {
                    return Ok((class, Some(verdict.reason)));
                }
                let reason = format!(
                    "CRITIC_GATE_BLOCKED [class={} decision={}]: {}",
                    class.as_str(),
                    final_gate.as_str(),
                    verdict.reason
                );
                let _ = self.store.record_audit(
                    "critic_gate_blocked",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &reason,
                );
                if final_gate == GateDecision::Ask {
                    let apr_id_out = if let Some(existing_id) = self
                        .store
                        .find_open_pending_mcp_call(
                            &session.id,
                            "__critic__",
                            tool_name,
                            "critic",
                            args_hash,
                            MCP_APPROVAL_TTL_SECS,
                        )
                        .ok()
                        .flatten()
                    {
                        existing_id
                    } else {
                        let mut fields = vec![
                            ApprovalField {
                                key: "tool".into(),
                                value: tool_name.to_string(),
                                truncated: false,
                                total_chars: tool_name.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "origin".into(),
                                value: origin.clone(),
                                truncated: false,
                                total_chars: origin.chars().count(),
                                priority: true,
                            },
                            ApprovalField {
                                key: "reason".into(),
                                value: verdict.reason.clone(),
                                truncated: false,
                                total_chars: verdict.reason.chars().count(),
                                priority: false,
                            },
                        ];
                        let full_args = args_for_card.map(|a| {
                            let (extra_fields, full) =
                                build_structured_args_fields(&self.vault, &self.ide_guard, a);
                            for f in extra_fields {
                                if !fields.iter().any(|existing| existing.key == f.key) {
                                    fields.push(f);
                                }
                            }
                            full
                        });
                        if let Ok(apr) = self.store.create_approval_structured(
                            &session.id,
                            "approve",
                            &format!("Blind Critic flagged {} on {}", tool_name, origin),
                            &reason,
                            Some(fields),
                            full_args,
                        ) {
                            let _ = self.store.save_pending_mcp_call(
                                &apr.id,
                                &PendingMcpCallRecord {
                                    session_id: session.id.clone(),
                                    connector_name: "__critic__".to_string(),
                                    tool_name: tool_name.to_string(),
                                    schema_hash: "critic".to_string(),
                                    args_hash: args_hash.to_string(),
                                },
                            );
                            if bundle_ask_grant {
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
                            let host_only = parse_safe_http_url(&origin)
                                .ok()
                                .and_then(|u| u.host_str().map(str::to_string))
                                .unwrap_or_else(|| origin.clone());
                            self.mesh.record_approval_digest(
                                &apr.id,
                                ApprovalDigest {
                                    origin_host: host_only,
                                    amount: None,
                                    recipient: None,
                                },
                            );
                            self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                            apr.id
                        } else {
                            String::new()
                        }
                    };
                    if !apr_id_out.is_empty() {
                        *out_approval_id = Some(apr_id_out);
                    }
                } else if let Ok(apr) = self.store.create_approval(
                    &session.id,
                    "approve",
                    &format!("Blind Critic blocked {} on {}", tool_name, origin),
                    &reason,
                ) {
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                }
                anyhow::bail!(reason);
            }
        }
        Ok((class, None))
    }

    /// Evaluates site-level security rules: never-drive (`accounts.google.com` / banks),
    /// ToS agent-ban confirmation (Coupang F10), and per-session Read-Only / Read-Write Origin Sets (§5.4).
    pub fn enforce_site_policy(
        &self,
        session: &AgentSession,
        tool_name: &str,
        target_url: &str,
        tab_id: Option<&str>,
        is_mutating: bool,
    ) -> Result<()> {
        self.enforce_site_policy_inner(
            session,
            tool_name,
            target_url,
            tab_id,
            is_mutating,
            None,
            false,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn enforce_site_policy_inner(
        &self,
        session: &AgentSession,
        tool_name: &str,
        target_url: &str,
        tab_id: Option<&str>,
        is_mutating: bool,
        args_hash: Option<&str>,
        bundle_ask_grant: bool,
        peeked_grants: Option<&mut Vec<PendingMcpCallRecord>>,
        out_approval_id: Option<&mut Option<String>>,
    ) -> Result<()> {
        match self.site_terms.evaluate(session, target_url, is_mutating) {
            SitePolicyDecision::Allow => Ok(()),
            SitePolicyDecision::RequireHumanTakeover {
                host,
                handoff_kind,
                reason,
            } => {
                if let Some(tid) = tab_id {
                    self.leases.set_human_takeover(tid, true);
                }
                let _ = self.store.record_audit(
                    "site_takeover_required",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &reason,
                );
                let fields = vec![
                    ApprovalField {
                        key: "host".into(),
                        value: host.clone(),
                        truncated: false,
                        total_chars: host.chars().count(),
                        priority: true,
                    },
                    ApprovalField {
                        key: "tab".into(),
                        value: tab_id.unwrap_or("(new tab)").to_string(),
                        truncated: false,
                        total_chars: tab_id.unwrap_or("(new tab)").chars().count(),
                        priority: true,
                    },
                    ApprovalField {
                        key: "handoff".into(),
                        value: "Complete login or sensitive step in the tab, then approve to hand control back.".into(),
                        truncated: false,
                        total_chars: 79,
                        priority: false,
                    },
                ];
                if let Ok(apr) = self.store.create_approval_structured(
                    &session.id,
                    &handoff_kind,
                    &format!("Human takeover required on {}", host),
                    &reason,
                    Some(fields),
                    None,
                ) {
                    if let Some(tid) = tab_id {
                        let _ = self.store.save_pending_takeover_handoff(
                            &apr.id,
                            &PendingTakeoverHandoffRecord {
                                session_id: session.id.clone(),
                                tab_id: tid.to_string(),
                                host: host.clone(),
                            },
                        );
                    }
                    if let Some(slot) = out_approval_id {
                        *slot = Some(apr.id.clone());
                    }
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                }
                anyhow::bail!(reason)
            }
            SitePolicyDecision::RequireTermsConfirmation { host, notice } => {
                // G1b + G26: Peek (do NOT consume eagerly!) single-use human confirmation of site terms
                if let Some(ah) = args_hash
                    && self
                        .policy
                        .peek_mcp_once(&session.id, "__site_terms__", &host, "site_terms", ah)
                        .is_some()
                {
                    if let Some(pg) = peeked_grants {
                        pg.push(PendingMcpCallRecord {
                            session_id: session.id.clone(),
                            connector_name: "__site_terms__".to_string(),
                            tool_name: host.clone(),
                            schema_hash: "site_terms".to_string(),
                            args_hash: ah.to_string(),
                        });
                    } else {
                        let _ = self.policy.consume_mcp_once(
                            &session.id,
                            "__site_terms__",
                            &host,
                            "site_terms",
                            ah,
                        );
                    }
                    return Ok(());
                }
                let _ = self.store.record_audit(
                    "site_terms_blocked",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &notice,
                );
                let apr_id_out = if let Some(ah) = args_hash
                    && let Some(existing_id) = self
                        .store
                        .find_open_pending_mcp_call(
                            &session.id,
                            "__site_terms__",
                            &host,
                            "site_terms",
                            ah,
                            MCP_APPROVAL_TTL_SECS,
                        )
                        .ok()
                        .flatten()
                {
                    existing_id
                } else if let Ok(apr) = self.store.create_approval(
                    &session.id,
                    "site_policy",
                    &format!("Site Terms Policy Warning: {}", host),
                    &notice,
                ) {
                    if let Some(ah) = args_hash {
                        let _ = self.store.save_pending_mcp_call(
                            &apr.id,
                            &PendingMcpCallRecord {
                                session_id: session.id.clone(),
                                connector_name: "__site_terms__".to_string(),
                                tool_name: host.clone(),
                                schema_hash: "site_terms".to_string(),
                                args_hash: ah.to_string(),
                            },
                        );
                        if bundle_ask_grant {
                            let _ = self.store.add_pending_extra_grant(
                                &apr.id,
                                &PendingMcpCallRecord {
                                    session_id: session.id.clone(),
                                    connector_name: "__builtin__".to_string(),
                                    tool_name: tool_name.to_string(),
                                    schema_hash: "ask_mode".to_string(),
                                    args_hash: ah.to_string(),
                                },
                            );
                        }
                    }
                    self.emit("approval:created", serde_json::to_value(&apr).unwrap());
                    apr.id
                } else {
                    String::new()
                };
                if !apr_id_out.is_empty()
                    && let Some(slot) = out_approval_id
                {
                    *slot = Some(apr_id_out);
                }
                anyhow::bail!(notice)
            }
            SitePolicyDecision::OriginReadOnly { host: _, reason } => {
                let _ = self.store.record_audit(
                    "origin_read_only_blocked",
                    Some(&session.id),
                    Some(tool_name),
                    false,
                    &reason,
                );
                anyhow::bail!(reason)
            }
        }
    }

    /// Unified R11/R13 gate for click-triggered navigations, form submissions, popups, and opener redirects.
    /// Invoked both from companion/CEF navigation hooks and from `browser_click` pre-checks.
    #[allow(clippy::too_many_arguments)]
    pub fn gate_triggered_navigation(
        &self,
        session: &AgentSession,
        tab_id: &str,
        page_url: &str,
        target_url: &str,
        is_form: bool,
        is_popup: bool,
        is_opener_nav: bool,
    ) -> Result<()> {
        let contains_secret = self.vault.redact_text(target_url) != target_url;
        let res = if is_popup || is_opener_nav {
            self.provenance.check_popup_navigation(
                session,
                page_url,
                target_url,
                is_opener_nav,
                contains_secret,
            )
        } else if is_form {
            self.provenance
                .check_form_submission(session, page_url, target_url, contains_secret)
        } else {
            self.provenance
                .check_navigation(session, target_url, contains_secret)
                .map(|_| ())
        };
        if let Err(reason) = res {
            let safe_reason = self.vault.redact_text(&reason);
            let event_type = if is_popup || is_opener_nav {
                "popup_provenance_denied"
            } else if is_form {
                "form_provenance_denied"
            } else {
                "click_nav_provenance_denied"
            };
            let _ = self.store.record_audit(
                event_type,
                Some(&session.id),
                Some("navigation_gate"),
                false,
                &format!("tab={}: {}", tab_id, safe_reason),
            );
            anyhow::bail!(safe_reason);
        }
        self.enforce_site_policy(session, "navigation_gate", target_url, Some(tab_id), is_form)
    }

    /// G100: Gate embedded iframe / subframe requests WITHOUT applying popup rules or closing the
    /// parent tab. Blocks ONLY local IDE origin attempts, Vault secrets, or copied cross-origin text.
    pub fn gate_subframe_request(
        &self,
        session: Option<&AgentSession>,
        tab_id: &str,
        target_url: &str,
        post_data: Option<&str>,
    ) -> Result<()> {
        let decoded_url = uab_core::critic::normalize_for_security_checks(target_url);
        let mut contains_secret = self.vault.redact_text(target_url) != target_url
            || self.vault.redact_text(&decoded_url) != decoded_url;
        if !contains_secret
            && let Some(pd) = post_data
            && !pd.is_empty()
        {
            let decoded_pd = uab_core::critic::normalize_for_security_checks(pd);
            contains_secret = self.vault.redact_text(pd) != pd
                || self.vault.redact_text(&decoded_pd) != decoded_pd;
        }
        if let Err(reason) = self.provenance.check_subframe_request(
            session.map(|s| s.id.as_str()),
            target_url,
            post_data,
            contains_secret,
        ) {
            let safe_reason = self.vault.redact_text(&reason);
            let _ = self.store.record_audit(
                "subframe_exfil_denied",
                session.map(|s| s.id.as_str()),
                Some("navigation_gate"),
                false,
                &format!("tab={}: {}", tab_id, safe_reason),
            );
            anyhow::bail!(safe_reason);
        }
        Ok(())
    }

}
