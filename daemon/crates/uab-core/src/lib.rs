pub mod policy;
pub mod security;
pub mod site_terms;
pub mod store;
pub mod types;
pub mod vault;

pub use policy::{KillSwitch, PolicyEngine, PolicyError, url_matches_allowed_sites};
pub use security::{
    CheckoutState, ConsequentialActionGuard, HardStopOutcome, ProvenanceTracker, TabLease,
    TabLeaseManager, classify_consequential_action, compute_tool_schema_hash, extract_origin,
    fence_untrusted_data, has_query_or_fragment, make_untrusted_mcp_wrapper, normalize_url,
    parse_and_fence_ics, sha256_hex,
};
pub use site_terms::{SitePolicyDecision, SiteTermsGuard};
pub use store::Store;
pub use types::*;
pub use vault::{BlindVault, VaultCredentialMeta, VaultError, redact_token_prefixes};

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
}
