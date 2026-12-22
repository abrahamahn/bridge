# Bridge Browser C++ Code (`chromium/browser/`)

Milestone **M1 / M4** custom C++ browser extensions live here:

- `extensions/api/bridge_private/`: Schema (`bridge_private.idl`) and C++ implementation for `chrome.bridgePrivate.*` (allowlisted exclusively to the bundled Bridge component extension ID):
  - `captureTabSilent`: Silent tab capture without stealing window focus or requiring a fresh user gesture.
  - `createIsolatedAgentTab`: Creates a tab inside an agent-scoped tab group / isolated storage partition.
  - `setAgentBadge`: Renders a native browser indicator when an agent session is attached to a tab.
  - `getDaemonEndpoint`: Reports bundled `uab-daemon` Native Messaging host readiness.
- Component extension loader hook registering `resources/bridge_agent_extension/` automatically on startup.

Keep this layer thin: policy enforcement, vault encryption, MCP hub, and side-panel UI remain in `extension/` and `daemon/`.
