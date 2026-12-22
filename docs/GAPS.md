# Bridge: Gap Register

Source of truth for all open engineering, security, and live-QA gaps tracked jointly by **Aside** and **Antigravity** under [`docs/QUALITY_BAR.md`](QUALITY_BAR.md).

Status vocabulary: `open` · `built` (commit SHA) · `tested` (test name + CI run) · `live` (steps + output/screenshot) · `waiting-on-abe` (exact question).

---

## A. Fix First

| ID | Summary | Evidence / Target | Status |
|---|---|---|---|
| **G1** | Mission Control task start does not run a real loop (`create_task_api` saves `running` with no worker; `task_run` logs hardcoded `allow`, `120` tokens, `\$0.0005`, `4 ms`). Build real `Plan → Critic → Gate → Act → StepLog` loop through `hub.handle_jsonrpc`, surviving restart, pausing on approvals, respecting caps & kill switch. | `uab-daemon/src/main.rs:2740`, `uab-mcp/src/hub.rs:2097-2183` | `open` |
| **G2** | Chat launches vendor CLIs (`claude`, `codex`, `grok`, `gemini`, `opencode`) with page text and without locking down native shell/file/web tools or isolating cwd/env. Lock down flags + empty temp cwd + minimal env; refuse page attachment for any CLI whose lock-down isn't verified. | `uab-daemon/src/agents_runtime.rs:1597-1715` | `open` |
| **G3** | `bridge_ask_model` (`mcp:<connector>:<tool>`) skips the R9 changed-tool description pin check (`hub.rs:882-933`). Unified behind `invoke_pinned_external_tool` + `pub(crate) call_tool` + fail-closed unlisted-tool guard. | `5346fc3` · `uab-mcp/src/hub.rs`, `uab-mcp/src/external.rs`, `g3_bridge_ask_model_blocks_rugpull_mcp_without_invoking_tool` | `tested` |
| **G16** | Automatic relay cap review pass 2: fix 6th-relay suppression, clear `stopped` on Continue, exclude held messages from `listMessagesForSession`/hook inbox, match `[BRIDGE_DONE]` only alone on last line of final batch msg, persist limits across restart, show held banner on global feed. | `src/core/router.ts`, `src/core/delivery.ts`, `src/store/db.ts`, `web/app.js` | `open` (pass 2) |
| **G17** | Single-channel attribution review pass 2: derive owner from `[Bridge msg <id>` at start of answered turn's user message (verified in DB), or if no transcript, keep in Bridge queue until idle and persist owner in DB before calling resume (no busy-turn misattribution, no 5s race, no 30m/restart loss, no clearing on progress sends). | `src/core/watcher.ts`, `src/core/router.ts`, `src/core/delivery.ts`, `src/store/db.ts` | `open` (pass 2) |
| **G18** | Connected external MCP tools (`mcp__...` and `bridge_ask_model` `mcp:...`) skip Ask and Guard mode checks (`hub.rs:963-972`, `policy.rs:783-803`). Enforced inside `invoke_pinned_external_tool`, consequential by default (server `readOnlyHint` ignored; operator-only per-hash `read_only`), single-use approvals bound to `(session, connector, tool, pin hash, canonical args hash)`. | `uab-mcp/src/hub.rs`, `uab-core/src/policy.rs`, `uab-core/src/store.rs`, `uab-daemon/src/main.rs`, `g18_external_mcp_enforces_guard_and_ask_single_use_arg_and_hash_bound_approvals` | `tested` |
| **G19.1** | Agents still see changed/unapproved external MCP tool descriptions in `list_tools_for_session` (`hub.rs:817-833`) and `bridge_list_model_providers` (`hub.rs:1881-1905`). `discover_and_verify` caches only approved hash-matching defs, and `approved_external_tools` refreshes dirty connectors and filters both endpoints strictly by approved DB pin + connector allowlist. | `uab-mcp/src/hub.rs`, `uab-mcp/src/external.rs`, `g19_1_changed_or_unapproved_mcp_tools_hidden_from_tools_list_and_model_providers` | `tested` |

---

## B. Fix Next

| ID | Summary | Evidence / Target | Status |
|---|---|---|---|
| **G4** | `bridge_ask_model` API-provider branch has no Guard/Ask mode check, prompt egress check, budget charge, or untrusted reply fencing. | `uab-mcp/src/hub.rs:1937-1974` | `open` |
| **G5** | Spend caps cannot trigger: live steps hardcode `cost_tokens: 0, cost_usd: 0.0`, and chat has no spend cap. Record real provider usage; show `unknown` for subscription CLIs without usage reporting. | `uab-mcp/src/hub.rs:2368`, `uab-daemon/src/agents_runtime.rs` | `open` |
| **G6** | Kill switch does not cancel an already-running chat or kill its child process tree (`kill_on_drop` only kills the direct child). Subscribe to kill switch and reap full process group in `< 1s`. | `uab-daemon/src/agents_runtime.rs` | `open` |
| **G7** | Blind Critic receives placeholder `"Session <name> task"`, empty step list, and empty query keys instead of the real task goal, recent step classes, and URL query keys (or `null` when no goal exists). | `uab-mcp/src/hub.rs:194-212` | `open` |
| **G8** | Codex session token is passed in CLI arguments (`-c ...UAB_SESSION_TOKEN=`), and prompts are passed on the command line where local processes can read them. Pass token via env/`0600` file, prompt via stdin (or `--` separator). | `uab-daemon/src/agents_runtime.rs:1624-1628` | `open` |
| **G9** | `mcpAttached` reports `true` for Grok, Gemini, and OpenCode even when Bridge never passed its MCP config or observed a session connect. | `uab-daemon/src/agents_runtime.rs` | `open` |
| **G10** | Truncating tool results at 4,000 chars and tab snapshots at 12,000 chars can drop the closing untrusted-data fence. Truncate content BEFORE fencing. | `uab-daemon/src/agents_runtime.rs:1133,1507` | `open` |
| **G19.2-4** | Remaining changed-tool protection holes: (2) never retry `tools/call` on stdio error/timeout (return "result unknown") and re-verify newly spawned processes before first call; (3) make `resolve_approval` update the pin to the exact hash Abe approved (and show schema diff); (4) stop process & clear pins on connector edit/disable/delete, plus periodic pin re-check for HTTP connectors. | `uab-mcp/src/external.rs`, `uab-daemon/src/main.rs`, `uab-core/src/store.rs` | `open` |

---

## C. Planned / Platform Track

| ID | Item | State | Status |
|---|---|---|---|
| **G11** | Second device (S3 `iroh` remote node) | `route_task` / `register_remote_node` exist without `iroh` transport; `--node` silently stored and ignored. Reject non-`local` nodes explicitly until remote dispatch works. | `open` |
| **G12** | Phone approvals away from the desk | Signed approvals exist; `daemon/ui/mobile.html` lacks Service Worker, Web Push subscription flow, and Take Over / Hand Back view. | `open` |
| **G13** | Windows-native Core (`uab-daemon.exe`) | Needs Windows `rustup` (`x86_64-pc-windows-msvc`). | `waiting-on-abe` (install Windows `rustup`) |
| **G14** | Chromium fork M0 | Abe approved full Chromium fork on 2026-12-22, installed VS ATL/MFC + Windows Debugging Tools, and started `C:\src\chromium` fetch; M1 patches wait on M0 vanilla build completion. | `waiting-on-abe` (M0 checkout/build in progress) |
| **G15** | Align `MASTER_PROMPT.md` with `ADR-0002` | All remaining Tauri + CEF references (`SHIP ORDER`, §1, §4, §7, §10 `O3`) aligned with Thin Full Chromium Fork (Desktop) + Tauri 2 Mobile (`ADR-0002`). | `tested` (`pnpm chromium:validate`) |

---

## D. Live Verification (Disposable Instance Only — Never Abe's Live Services)

Run on disposable `:4990` (Core) + `:4989` (Relay) with temp data dir & temp Chrome profile:
- **L1.** Two agents in separate tab groups concurrently, zero collisions.
- **L2.** R1–R17 against running Core + real Chrome with extension.
- **L3.** 10 real-site fixtures (stop before any purchase, send, or post).
- **L4.** Kill switch stops running shell, agent chat, and debugger session within 1 second.
- **L5.** Mobile B1 pairing + SAS + one signed approval.
- **L6.** Q1 message queue: idle agent, busy agent, relay restart with queued message.
- **L7.** Changed UI screens checked at 1440 / 1024 / 390 px, light & dark, long names, empty, error, slow response.

---

## E. Confirmed Closed

- **LIVE-1** (`live`, 2026-12-22 18:40 KST by Aside): cookie-free client gets `401`, foreign `Origin` gets `403`, zero tokens and zero CORS wildcard. *(Note: running relay binds `0.0.0.0`; changing to `127.0.0.1` waits on Abe.)*
- **Q1 Delivery Queue** (`tested`, `063fb03`, reviewed by Aside; live check tracked in **L6**).
- **Same-App Session Bindings** (`Antigravity <-> Antigravity` & `Aside <-> Aside`, `tests/same-app-bindings.test.ts`).
- **Relay renames, masked tokens, Monitor delete + confirmation modal** (`85f5294`, admin-only, reviewed by Aside).
- **Chat UI HTML escaping** (scanned across 5 UI files by Aside; zero injection found).
