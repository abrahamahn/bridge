use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// Security requirement from `docs/cef-derisk-memo.md` §4 & ADR-0001:
/// A CEF `CefDevToolsMessageObserver` receives EVERY DevTools method result for a browser host.
/// `DevToolsRouter` strictly binds every outgoing `message_id` to `(session_id, browser_id)` so
/// Session A can NEVER read Session B's CDP responses (cross-agent leak prevention).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevToolsReply {
    pub message_id: i32,
    pub browser_id: i32,
    pub success: bool,
    pub payload: Value,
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
            Self::ChannelClosed => write!(f, "DevTools reply channel closed"),
        }
    }
}

impl std::error::Error for DevToolsDispatchError {}

struct PendingCall {
    session_id: String,
    browser_id: i32,
    tx: oneshot::Sender<DevToolsReply>,
}

/// Thread-safe per-session DevTools message-ID router for in-process CEF CDP.
#[derive(Clone)]
pub struct DevToolsRouter {
    next_id: Arc<AtomicI32>,
    pending: Arc<Mutex<HashMap<i32, PendingCall>>>,
}

impl Default for DevToolsRouter {
    fn default() -> Self {
        Self {
            next_id: Arc::new(AtomicI32::new(1)),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl DevToolsRouter {
    /// Registers a new outgoing `CefBrowserHost::SendDevToolsMessage` request for `(session_id, browser_id)`.
    /// Returns `(message_id, receiver)` — the caller embeds `message_id` in the CDP JSON call and awaits `receiver`.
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
                tx,
            },
        );
        (id, rx)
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

    /// Cancels and drops all in-flight DevTools waiters belonging to a revoked/killed session.
    pub fn revoke_session(&self, session_id: &str) -> usize {
        let mut map = self.pending.lock().unwrap();
        let before = map.len();
        map.retain(|_, v| v.session_id != session_id);
        before - map.len()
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
    async fn devtools_router_isolates_sessions_and_blocks_cross_session_reads() {
        let router = DevToolsRouter::default();
        let (id_a, rx_a) = router.register_request("session-a", 10);
        let (id_b, rx_b) = router.register_request("session-b", 10);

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

        // Revoking a session cleans up its pending waiters cleanly
        let (_id_c, rx_c) = router.register_request("session-c", 11);
        assert_eq!(router.revoke_session("session-c"), 1);
        assert!(rx_c.await.is_err());
    }
}
