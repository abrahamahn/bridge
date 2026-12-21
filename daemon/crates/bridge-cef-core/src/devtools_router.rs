use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// Reserved high message-ID range for Bridge agent calls (`0x4000_0000`+) so
/// user-opened DevTools Inspect front-end calls (`1..N`) and CEF internal IDs NEVER collide!
pub const AGENT_MSG_ID_BASE: i32 = 0x4000_0000;
/// Default pending-call timeout (30 seconds) to prevent unbounded leaks on crashed renderers.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 30;

/// Security requirement from `docs/cef-derisk-memo.md` §4 & ADR-0001:
/// A CEF `CefDevToolsMessageObserver` receives EVERY DevTools method result AND event for a browser host.
/// `DevToolsRouter` enforces:
/// 1. Every outgoing `message_id` is strictly bound to `(session_id, browser_id)` (no cross-session reads).
/// 2. Outgoing agent IDs use either CEF's returned ID (`message_id = 0` -> `register_cef_assigned_id`)
///    or the reserved `AGENT_MSG_ID_BASE` (`0x4000_0000`+) range so user Inspect windows never collide.
/// 3. `OnDevToolsEvent` routes strictly by `(browser_id, enabled_domains)` ONLY to the session leasing
///    that `browser_id`, preventing Agent A's Network/Page events from leaking to Agent B.
/// 4. Pending calls expire after 30 seconds (`prune_expired`), preventing crashed renderer leaks.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevToolsReply {
    pub message_id: i32,
    pub browser_id: i32,
    pub success: bool,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevToolsEvent {
    pub browser_id: i32,
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevToolsDispatchError {
    CrossSessionDenied {
        message_id: i32,
        owner_session: String,
        requester_session: String,
    },
    UnknownMessageId(i32),
    BrowserMismatch {
        message_id: i32,
        expected_browser: i32,
        actual_browser: i32,
    },
    DuplicateMessageId(i32),
    ChannelClosed,
}

impl std::fmt::Display for DevToolsDispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CrossSessionDenied {
                message_id,
                owner_session,
                requester_session,
            } => write!(
                f,
                "DEVTOOLS_CROSS_SESSION_DENIED: message_id={} belongs to session \"{}\", denied to \"{}\"",
                message_id, owner_session, requester_session
            ),
            Self::UnknownMessageId(id) => write!(f, "Unknown DevTools message_id={}", id),
            Self::BrowserMismatch {
                message_id,
                expected_browser,
                actual_browser,
            } => write!(
                f,
                "DEVTOOLS_BROWSER_MISMATCH: message_id={} expected browser_id={}, got {}",
                message_id, expected_browser, actual_browser
            ),
            Self::DuplicateMessageId(id) => {
                write!(f, "DEVTOOLS_ID_COLLISION: message_id={} already pending", id)
            }
            Self::ChannelClosed => write!(f, "DevTools reply channel closed"),
        }
    }
}

impl std::error::Error for DevToolsDispatchError {}

struct PendingCall {
    session_id: String,
    browser_id: i32,
    created_at: Instant,
    tx: oneshot::Sender<DevToolsReply>,
}

struct EventSubscription {
    session_id: String,
    enabled_domains: HashSet<String>,
    tx: mpsc::UnboundedSender<DevToolsEvent>,
}

/// Thread-safe per-session DevTools message-ID and scoped event router for in-process CEF CDP.
#[derive(Clone)]
pub struct DevToolsRouter {
    next_id: Arc<AtomicI32>,
    pending: Arc<Mutex<HashMap<i32, PendingCall>>>,
    /// `browser_id -> lease-bound event subscriber` (ONLY the session leasing `browser_id` receives events!)
    event_subs: Arc<Mutex<HashMap<i32, EventSubscription>>>,
}

impl Default for DevToolsRouter {
    fn default() -> Self {
        Self {
            next_id: Arc::new(AtomicI32::new(AGENT_MSG_ID_BASE)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            event_subs: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl DevToolsRouter {
    /// Registers a new outgoing `CefBrowserHost::SendDevToolsMessage` request in the reserved
    /// high range (`AGENT_MSG_ID_BASE`+) so user Inspect window IDs (`1..N`) never collide.
    pub fn register_request(
        &self,
        session_id: &str,
        browser_id: i32,
    ) -> (i32, oneshot::Receiver<DevToolsReply>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(
            id,
            PendingCall {
                session_id: session_id.to_string(),
                browser_id,
                created_at: Instant::now(),
                tx,
            },
        );
        (id, rx)
    }

    /// Registers a call using the exact `message_id` returned by CEF when `ExecuteDevToolsMethod(0, ...)`
    /// or `SendDevToolsMessage` assigns an ID directly (prevents any collision with CEF/Inspect).
    pub fn register_cef_assigned_id(
        &self,
        cef_message_id: i32,
        session_id: &str,
        browser_id: i32,
    ) -> Result<oneshot::Receiver<DevToolsReply>, DevToolsDispatchError> {
        let mut map = self.pending.lock().unwrap();
        if map.contains_key(&cef_message_id) {
            return Err(DevToolsDispatchError::DuplicateMessageId(cef_message_id));
        }
        let (tx, rx) = oneshot::channel();
        map.insert(
            cef_message_id,
            PendingCall {
                session_id: session_id.to_string(),
                browser_id,
                created_at: Instant::now(),
                tx,
            },
        );
        Ok(rx)
    }

    /// Binds CDP event delivery for `browser_id` exclusively to the leasing `session_id`
    /// and ONLY for the CDP domains explicitly enabled by that session (e.g. `["Page", "Fetch"]`).
    pub fn subscribe_browser_events(
        &self,
        browser_id: i32,
        session_id: &str,
        enabled_domains: &[&str],
    ) -> mpsc::UnboundedReceiver<DevToolsEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        let domains: HashSet<String> = enabled_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self.event_subs.lock().unwrap().insert(
            browser_id,
            EventSubscription {
                session_id: session_id.to_string(),
                enabled_domains: domains,
                tx,
            },
        );
        rx
    }

    /// Invoked by `CefDevToolsMessageObserver::on_dev_tools_event`.
    /// Routes ONLY to the session leasing `browser_id` AND only if that session enabled the event's domain!
    /// Returns `Some(session_id)` if delivered, or `None` if filtered/unleased.
    pub fn on_event(
        &self,
        browser_id: i32,
        method: &str,
        params: Value,
    ) -> Option<String> {
        let domain = method.split('.').next().unwrap_or("").to_ascii_lowercase();
        let map = self.event_subs.lock().unwrap();
        let sub = map.get(&browser_id)?;
        if !sub.enabled_domains.contains(&domain) {
            return None;
        }
        let ev = DevToolsEvent {
            browser_id,
            method: method.to_string(),
            params,
        };
        if sub.tx.send(ev).is_ok() {
            Some(sub.session_id.clone())
        } else {
            None
        }
    }

    /// Invoked by `CefDevToolsMessageObserver::on_dev_tools_method_result`.
    /// Validates `browser_id` and routes strictly to the owning session's oneshot channel.
    pub fn on_method_result(
        &self,
        browser_id: i32,
        message_id: i32,
        success: bool,
        payload: Value,
    ) -> Result<String, DevToolsDispatchError> {
        let mut map = self.pending.lock().unwrap();
        let Some(entry) = map.get(&message_id) else {
            return Err(DevToolsDispatchError::UnknownMessageId(message_id));
        };
        if entry.browser_id != browser_id {
            return Err(DevToolsDispatchError::BrowserMismatch {
                message_id,
                expected_browser: entry.browser_id,
                actual_browser: browser_id,
            });
        }
        let call = map.remove(&message_id).unwrap();
        let owner = call.session_id.clone();
        let reply = DevToolsReply {
            message_id,
            browser_id,
            success,
            payload,
        };
        call.tx
            .send(reply)
            .map_err(|_| DevToolsDispatchError::ChannelClosed)?;
        Ok(owner)
    }

    /// Removes and drops any pending DevTools calls older than `max_age` (default 30s),
    /// preventing memory leaks when a renderer process crashes or hangs.
    pub fn prune_expired(&self, max_age: Duration) -> Vec<(i32, String)> {
        let now = Instant::now();
        let mut map = self.pending.lock().unwrap();
        let mut expired = Vec::new();
        map.retain(|&id, call| {
            if now.duration_since(call.created_at) >= max_age {
                expired.push((id, call.session_id.clone()));
                false
            } else {
                true
            }
        });
        expired
    }

    /// Explicit ownership verification helper when a session polls or cancels a message ID.
    pub fn verify_owner(
        &self,
        message_id: i32,
        requester_session: &str,
    ) -> Result<(), DevToolsDispatchError> {
        let map = self.pending.lock().unwrap();
        let Some(entry) = map.get(&message_id) else {
            return Err(DevToolsDispatchError::UnknownMessageId(message_id));
        };
        if entry.session_id != requester_session {
            return Err(DevToolsDispatchError::CrossSessionDenied {
                message_id,
                owner_session: entry.session_id.clone(),
                requester_session: requester_session.to_string(),
            });
        }
        Ok(())
    }

    /// Cancels and drops all in-flight DevTools waiters AND event subscriptions for a revoked/killed session.
    pub fn revoke_session(&self, session_id: &str) -> usize {
        let mut map = self.pending.lock().unwrap();
        let before = map.len();
        map.retain(|_, v| v.session_id != session_id);
        let removed = before - map.len();
        drop(map);
        self.event_subs
            .lock()
            .unwrap()
            .retain(|_, sub| sub.session_id != session_id);
        removed
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn devtools_router_isolates_sessions_events_ids_and_timeouts() {
        let router = DevToolsRouter::default();
        let (id_a, rx_a) = router.register_request("session-a", 10);
        let (id_b, rx_b) = router.register_request("session-b", 10);

        // Reserved high ID range prevents colliding with user Inspect window IDs (1..N)
        assert!(id_a >= AGENT_MSG_ID_BASE);
        assert!(id_b > id_a);

        // CEF-assigned ID (`ExecuteDevToolsMethod(0, ...)`) works and prevents duplicate ID collisions
        let rx_cef = router.register_cef_assigned_id(42, "session-a", 10).unwrap();
        assert!(matches!(
            router.register_cef_assigned_id(42, "session-b", 10),
            Err(DevToolsDispatchError::DuplicateMessageId(42))
        ));
        router
            .on_method_result(10, 42, true, json!({ "cefAssigned": true }))
            .unwrap();
        assert_eq!(rx_cef.await.unwrap().payload["cefAssigned"], true);

        // Session B MUST NOT claim or read Session A's message ID
        assert!(matches!(
            router.verify_owner(id_a, "session-b"),
            Err(DevToolsDispatchError::CrossSessionDenied { .. })
        ));
        assert!(router.verify_owner(id_a, "session-a").is_ok());

        // Mismatched browser_id MUST be rejected
        assert!(matches!(
            router.on_method_result(99, id_a, true, json!({ "secret": "wrong-browser" })),
            Err(DevToolsDispatchError::BrowserMismatch { .. })
        ));

        // Deliver replies out-of-order; each session receives ONLY its own reply
        let owner_b = router
            .on_method_result(10, id_b, true, json!({ "result": "for-b" }))
            .unwrap();
        assert_eq!(owner_b, "session-b");
        let owner_a = router
            .on_method_result(10, id_a, true, json!({ "result": "for-a" }))
            .unwrap();
        assert_eq!(owner_a, "session-a");

        assert_eq!(rx_a.await.unwrap().payload["result"], "for-a");
        assert_eq!(rx_b.await.unwrap().payload["result"], "for-b");
        assert_eq!(router.pending_count(), 0);

        // Scoped event routing: Session A leases browser 10 with ["Page"] ONLY;
        // Session B leases browser 11 with ["Network"].
        let mut ev_a = router.subscribe_browser_events(10, "session-a", &["Page"]);
        let mut ev_b = router.subscribe_browser_events(11, "session-b", &["Network"]);

        // Network event on browser 10 MUST NOT leak to Session A (not enabled) OR Session B (different browser!)
        assert_eq!(
            router.on_event(10, "Network.requestWillBeSent", json!({ "url": "https://secret.test" })),
            None
        );
        // Page event on browser 10 routes ONLY to Session A
        assert_eq!(
            router.on_event(10, "Page.loadEventFired", json!({ "ts": 1 })),
            Some("session-a".to_string())
        );
        assert_eq!(ev_a.recv().await.unwrap().method, "Page.loadEventFired");
        assert!(ev_b.try_recv().is_err());

        // Pending call timeout cleanup (30s default; test with 0ms max_age)
        let (stale_id, rx_stale) = router.register_request("session-c", 12);
        let pruned = router.prune_expired(Duration::ZERO);
        assert_eq!(pruned, vec![(stale_id, "session-c".to_string())]);
        assert!(rx_stale.await.is_err());
        assert_eq!(router.pending_count(), 0);

        // Revoking a session cleans up its pending waiters AND event subscriptions
        let (_id_d, rx_d) = router.register_request("session-a", 10);
        assert_eq!(router.revoke_session("session-a"), 1);
        assert!(rx_d.await.is_err());
        assert_eq!(router.on_event(10, "Page.loadEventFired", json!({})), None);
    }
}
