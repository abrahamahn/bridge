pub mod critic;
pub mod ide;
pub mod lexicon;
pub mod llm;
pub mod mesh;
pub mod policy;
pub mod replay;
pub mod security;
pub mod site_terms;
pub mod store;
pub mod types;
pub mod vault;

pub use critic::{
    ActionClass, BlindCritic, CostBudget, CriticDecision, CriticInput, CriticProposedAction,
    CriticStepSummary, CriticVerdict, GateDecision, classify_action, infer_path_shape,
    infer_value_shape, mode_matrix_decision,
};
pub use ide::{IDE_ORIGIN_FORBIDDEN_MSG, IdeOriginGuard, is_ide_hostname, is_static_ide_url};
pub use lexicon::{Kind as ConsequentialKind, consequential_kind};
pub use mesh::{
    ApprovalDigest, Decision, DeviceKeyAlgo, DeviceMesh, MeshNode, MobileApprovalCard, MobileScope,
    PairedMobileKey, PendingMobilePair, SignedMobileApproval, build_empty_wake_push_payload,
    category_requires_digest, default_local_capabilities, mobile_eligible_category, pairing_sas,
    validate_push_endpoint, view_signing_message,
};
pub use policy::{KillSwitch, PolicyEngine, PolicyError, url_matches_allowed_sites};
pub use replay::{AgentTask, CreateTaskInput, LadderRung, ReplayFrame, TaskStepRecord, redact_for_replay};
pub use security::{
    CheckoutState, ConsequentialActionGuard, HardStopOutcome, ProvenanceTracker, TabLease,
    TabLeaseManager, classify_consequential_action, classify_consequential_action_with_context,
    compute_tool_schema_hash, extract_observed_checkout_for_target,
    extract_observed_checkout_from_snapshot, extract_origin, fence_untrusted_data,
    guard_attribute_value, has_query_or_fragment, is_snapshot_ref, make_untrusted_mcp_wrapper,
    normalize_url, parse_and_fence_ics, parse_safe_http_url, sha256_hex,
};
pub use site_terms::{SitePolicyDecision, SiteTermsGuard};
pub use store::{Store, slugify_name};
pub use types::*;
pub use llm::{
    ByoLlmClient, ChatMessage, ChatStepOutput, LlmConfig, LlmProviderKind, LlmUsage,
    ToolCallRequest, estimate_cost_usd, estimate_cost_usd_checked, evaluate_critic_monotonic,
    is_canonical_provider_origin, parse_critic_verdict_json,
};
pub use vault::{BlindVault, VaultCredentialMeta, VaultError, VaultKeyBackend, redact_token_prefixes};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn enforces_scopes_modes_sites_and_kill_switch() {
        let store = Store::open_in_memory().unwrap();
        let ks = KillSwitch::default();
        let policy = PolicyEngine::new(store.clone(), ks.clone());

        let auto_ses = store
            .create_session(CreateSessionInput {
                name: "dev-auto".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                allow_os_fs: Some(true),
                allow_os_shell: Some(true),
                allowed_tabs: Some(vec!["tab-1".into()]),
                allowed_sites: Some(vec!["github.com".into()]),
                allowed_mcps: Some(vec!["github".into()]),
                allowed_paths: Some(vec!["/tmp/safe-root".into()]),
                ..Default::default()
            })
            .unwrap();

        let guard_ses = store
            .create_session(CreateSessionInput {
                name: "readonly-guard".into(),
                permission_mode: Some(PermissionMode::Guard),
                allow_browser: Some(true),
                allow_os_fs: Some(true),
                allowed_paths: Some(vec!["/tmp/safe-root".into()]),
                ..Default::default()
            })
            .unwrap();

        let ask_ses = store
            .create_session(CreateSessionInput {
                name: "human-ask".into(),
                permission_mode: Some(PermissionMode::Ask),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();

        // Tab + site isolation
        assert!(
            policy
                .authorize_browser(&auto_ses, "browser_navigate", Some("tab-1"), Some("https://api.github.com/repos"), true)
                .is_ok()
        );
        assert!(
            policy
                .authorize_browser(&auto_ses, "browser_navigate", Some("tab-1"), Some("https://evil.example.com"), true)
                .is_err()
        );
        assert!(
            policy
                .authorize_browser(&auto_ses, "browser_click", Some("tab-2"), None, true)
                .is_err()
        );

        // Guard mode: read allowed, write/mutation blocked
        assert!(
            policy
                .authorize_browser(&guard_ses, "browser_snapshot", Some("tab-9"), None, false)
                .is_ok()
        );
        assert!(matches!(
            policy.authorize_browser(&guard_ses, "browser_click", Some("tab-9"), None, true),
            Err(PolicyError::ScopeDenied(_))
        ));

        // Ask mode: mutation returns ApprovalRequired
        assert!(matches!(
            policy.authorize_browser(&ask_ses, "browser_click", Some("tab-9"), None, true),
            Err(PolicyError::ApprovalRequired(_))
        ));

        // Path containment & traversal block
        assert!(
            policy
                .authorize_fs(&auto_ses, "os_fs_read", Path::new("/tmp/safe-root/notes.md"), false)
                .is_ok()
        );
        assert!(
            policy
                .authorize_fs(
                    &auto_ses,
                    "os_fs_read",
                    Path::new("/tmp/safe-root/../../etc/passwd"),
                    false
                )
                .is_err()
        );

        // External MCP isolation
        assert!(
            policy
                .authorize_external_mcp(&auto_ses, "github", "mcp__github__list_prs")
                .is_ok()
        );
        assert!(
            policy
                .authorize_external_mcp(&auto_ses, "slack", "mcp__slack__post")
                .is_err()
        );

        // Peer bridge deny-by-default until paired
        assert!(policy.authorize_peer_bridge(&auto_ses, &guard_ses.id).is_err());
        store
            .pair_sessions_bidirectional(&auto_ses.id, &guard_ses.id)
            .unwrap();
        let reloaded = store.get_session_by_id(&auto_ses.id).unwrap().unwrap();
        assert!(policy.authorize_peer_bridge(&reloaded, &guard_ses.id).is_ok());

        // Global kill switch immediately blocks all actions & pause_all works
        ks.trip("operator halt");
        assert_eq!(store.pause_all_active_sessions().unwrap(), 3);
        assert!(
            policy
                .resolve_active_session(Some(&reloaded.token), None)
                .is_err()
        );
        ks.reset();
        // Still paused until resumed
        assert!(matches!(
            policy.resolve_active_session(Some(&reloaded.token), None),
            Err(PolicyError::SessionInactive(_, _))
        ));
    }

    /// H2 & N1 Regression Test: runs EVERY vector in `tests/redteam/url-differential-vectors.json`
    /// against WHATWG `url_matches_allowed_sites` and `ProvenanceTracker::check_navigation`.
    #[test]
    fn h2_url_differential_and_n1_fragment_vectors_all_pass() {
        let vec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/redteam/url-differential-vectors.json");
        let raw = std::fs::read_to_string(&vec_path)
            .expect("url-differential-vectors.json must exist");
        let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();

        // 1. Allowlist vectors
        for case in doc["allowlist"].as_array().unwrap() {
            let url = case["url"].as_str().unwrap();
            let rules: Vec<String> = case["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            let expect_allow = case["expectGate"].as_str().unwrap().starts_with("allow");
            let actual = url_matches_allowed_sites(url, &rules);
            assert_eq!(
                actual, expect_allow,
                "H2 allowlist vector mismatch for url={:?} rules={:?}",
                url, rules
            );
        }

        // 2. Operator-origin vectors
        let store = Store::open_in_memory().unwrap();
        let ses = store
            .create_session(CreateSessionInput {
                name: "h2-ses".into(),
                permission_mode: Some(PermissionMode::Auto),
                allow_browser: Some(true),
                ..Default::default()
            })
            .unwrap();
        for case in doc["operatorOrigin"].as_array().unwrap() {
            let prov = ProvenanceTracker::default();
            for orig in case["operatorOrigins"].as_array().unwrap() {
                prov.seed_operator_url(orig.as_str().unwrap());
            }
            let url = case["url"].as_str().unwrap();
            let expect_allow = case["expectGate"].as_str().unwrap().starts_with("allow");
            let actual = prov.check_navigation(&ses, url, false).is_ok();
            assert_eq!(
                actual, expect_allow,
                "H2 operatorOrigin vector mismatch for url={:?}",
                url
            );
        }

        // 3. Fragment smuggling vectors (N1)
        for case in doc["fragment"].as_array().unwrap() {
            let prov = ProvenanceTracker::default();
            for obs in case["observed"].as_array().unwrap() {
                prov.seed_session_url(&ses.id, obs.as_str().unwrap());
            }
            let url = case["url"].as_str().unwrap();
            let expect_allow = case["expectGate"].as_str().unwrap().starts_with("allow");
            let actual = prov.check_navigation(&ses, url, false).is_ok();
            assert_eq!(
                actual, expect_allow,
                "N1 fragment vector mismatch for url={:?}",
                url
            );
        }

        // 4. Symlink ancestor escape on non-existent write target (§5.8)
        #[cfg(unix)]
        {
            let tmp = std::env::temp_dir().join(format!("uab-sym-test-{}", std::process::id()));
            let safe_dir = tmp.join("safe");
            let outside_dir = tmp.join("outside");
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&safe_dir).unwrap();
            std::fs::create_dir_all(&outside_dir).unwrap();
            let link_path = safe_dir.join("escape_link");
            std::os::unix::fs::symlink(&outside_dir, &link_path).unwrap();

            let policy = PolicyEngine::new(store.clone(), KillSwitch::default());
            let fs_ses = store
                .create_session(CreateSessionInput {
                    name: "sym-ses".into(),
                    permission_mode: Some(PermissionMode::Auto),
                    allow_os_fs: Some(true),
                    allowed_paths: Some(vec![safe_dir.display().to_string()]),
                    ..Default::default()
                })
                .unwrap();

            // Writing to non-existent file THROUGH symlink pointing outside safe_dir MUST FAIL!
            let escaped_target = link_path.join("pwned.txt");
            assert!(policy
                .authorize_fs(&fs_ses, "os_fs_write", &escaped_target, true)
                .is_err());

            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn renames_sessions_and_chat_threads_with_validation_and_uniqueness() {
        let store = Store::open_in_memory().unwrap();
        let s1 = store
            .create_session(CreateSessionInput {
                name: "alpha".into(),
                ..Default::default()
            })
            .unwrap();
        let s2 = store
            .create_session(CreateSessionInput {
                name: "beta".into(),
                ..Default::default()
            })
            .unwrap();

        // Rename to human-readable name succeeds
        let renamed = store
            .update_session(
                &s1.id,
                UpdateSessionInput {
                    name: Some("  Work Research  ".into()),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(renamed.name, "Work Research");
        assert_eq!(store.get_session_by_id(&s1.id).unwrap().unwrap().name, "Work Research");

        // Blank name rejected
        assert!(store
            .update_session(
                &s1.id,
                UpdateSessionInput {
                    name: Some("   ".into()),
                    ..Default::default()
                },
            )
            .is_err());

        // Case-insensitive duplicate against another session rejected
        assert!(store
            .update_session(
                &s2.id,
                UpdateSessionInput {
                    name: Some("work research".into()),
                    ..Default::default()
                },
            )
            .is_err());

        // Chat thread rename + blank validation
        let thd = store
            .create_chat_thread("Initial chat", "ollama", "llama3.2", "high")
            .unwrap();
        store
            .update_chat_thread(&thd.id, Some("Renamed Thread"), None, None, None, None)
            .unwrap();
        assert_eq!(
            store.get_chat_thread(&thd.id).unwrap().unwrap().title,
            "Renamed Thread"
        );
        assert!(store
            .update_chat_thread(&thd.id, Some("   "), None, None, None, None)
            .is_err());
    }
}
