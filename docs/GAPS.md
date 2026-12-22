# Bridge: Gap Register

Source of truth for all open engineering, security, and live-QA gaps tracked jointly by **Aside** and **Antigravity** under [`docs/QUALITY_BAR.md`](QUALITY_BAR.md).

Status vocabulary: `open` · `built` (commit SHA) · `tested` (test name + CI run) · `live` (steps + output/screenshot) · `waiting-on-abe` (exact question).

---

## A. Fix First

| ID | Summary | Evidence / Target | Status |
|---|---|---|---|
| **G1** | Mission Control task start does not run a real loop (`create_task_api` saves `running` with no worker; `task_run` logs hardcoded `allow`, `120` tokens, `\$0.0005`, `4 ms`). Build real `Plan → Critic → Gate → Act → StepLog` loop through `hub.handle_jsonrpc`, surviving restart, pausing on approvals, respecting caps & kill switch. | `uab-daemon/src/main.rs:2740`, `uab-mcp/src/hub.rs:2097-2183` | `open` |
| **G2** | Chat launches vendor CLIs (`claude`, `codex`, `grok`, `gemini`, `opencode`) with page text and without locking down native shell/file/web tools or isolating cwd/env. Locked down `claude` (`--tools ""`, `--strict-mcp-config`, `--allowedTools mcp__bridge__*`, `--permission-mode dontAsk`, `--max-turns`, `--restricted` if supported, fail-closed probe) and `codex` (`--sandbox read-only`, `--ephemeral`, `--ignore-user-config`, `--ignore-rules`, fail-closed probe); isolated empty `0700` temp cwd + minimal allowlisted `env_clear()`; refused `attach_active_tab` on all unverified CLIs (`codex`, `grok`, `gemini-cli`, `opencode`, `aside`). | `uab-daemon/src/agents_runtime.rs`, `g2_g8_g9_claude_cli_lockdown_temp_cwd_minimal_env_stdin_and_fail_closed`, `g2_g8_g9_codex_and_unverified_clis_hide_tokens_and_refuse_tab_attach` | `tested` |
| **G3** | `bridge_ask_model` (`mcp:<connector>:<tool>`) skips the R9 changed-tool description pin check (`hub.rs:882-933`). Unified behind `invoke_pinned_external_tool` + `pub(crate) call_tool` + fail-closed unlisted-tool guard. | `5346fc3` · `uab-mcp/src/hub.rs`, `uab-mcp/src/external.rs`, `g3_bridge_ask_model_blocks_rugpull_mcp_without_invoking_tool` | `tested` |
| **G16** | Automatic relay cap pass 2: removed 6th-hop forced `stopped`, cleared `stopped`/`autoTurnsLeft` on Continue, filtered held messages out of `listMessagesForSession`/`countUnreadForBinding`/hook inbox, matched `[BRIDGE_DONE]` strictly alone on the last line of the final batch msg, persisted rate state in SQLite (`binding_rate_state`), and added held banner to global All-Channels feed. | `src/core/router.ts`, `src/core/delivery.ts`, `src/store/db.ts`, `src/server/http.ts`, `web/app.js`, `tests/same-app-bindings.test.ts` (G16 Pass 2) | `tested` |
| **G17** | Single-channel attribution pass 2: derives owner from `[Bridge msg <id>` at start of answered turn's user message verified in DB; when `inspect` has no transcript, holds in Bridge's queue while session is running (never stealing Abe's turn) and persists owner + pre-turn baseline in SQLite (`aside_turn_owners`) BEFORE `session resume` (no 5s race, no 30m/restart loss, progress notes keep owner). | `src/adapters/aside.ts`, `src/core/watcher.ts`, `src/core/router.ts`, `src/core/delivery.ts`, `src/store/db.ts`, `tests/same-app-bindings.test.ts` (G17 Pass 2) | `tested` |
| **G18** | Connected external MCP tools (`mcp__...` and `bridge_ask_model` `mcp:...`): Guard/Ask mode + operator-only per-hash `read_only` + single-use arg/hash-bound approvals landed (`bc95357`). Follow-up from Aside review: add Auto-mode check (Blind Critic / consequential gate) and ensure approval card never hides recipient/key fields under preview truncation. | `bc95357` · `uab-mcp/src/hub.rs`, `uab-core/src/policy.rs`, `uab-core/src/store.rs`, `uab-daemon/src/main.rs` | `built` (follow-up open for Auto + card preview) |
| **G19.1** | Agents no longer see changed/unapproved external MCP tool descriptions in `list_tools_for_session` or `bridge_list_model_providers`. Accepted as `tested` by Aside. | `bc95357` · `uab-mcp/src/hub.rs`, `uab-mcp/src/external.rs`, `g19_1_changed_or_unapproved_mcp_tools_hidden_from_tools_list_and_model_providers` | `tested` (accepted) |

---

## B. Fix Next

| ID | Summary | Evidence / Target | Status |
|---|---|---|---|
| **G4** | `bridge_ask_model` API-provider branch has no Guard/Ask mode check, prompt egress check, budget charge, or untrusted reply fencing. | `uab-mcp/src/hub.rs:1937-1974` | `open` |
| **G5** | Spend caps cannot trigger: live steps hardcode `cost_tokens: 0, cost_usd: 0.0`, and chat has no spend cap. Record real provider usage; show `unknown` for subscription CLIs without usage reporting. | `uab-mcp/src/hub.rs:2368`, `uab-daemon/src/agents_runtime.rs` | `open` |
| **G6** | Kill switch does not cancel an already-running chat or kill its child process tree (`kill_on_drop` only kills the direct child). Subscribe to kill switch and reap full process group in `< 1s`. | `uab-daemon/src/agents_runtime.rs` | `open` |
| **G7** | Blind Critic receives placeholder `"Session <name> task"`, empty step list, and empty query keys instead of the real task goal, recent step classes, and URL query keys (or `null` when no goal exists). | `uab-mcp/src/hub.rs:194-212` | `open` |
| **G8** | Codex session token removed from CLI argv (passed only via `env_vars` + child env); all subscription CLI prompts delivered via child `stdin` (closed for EOF), zero prompt text or tokens in `argv`. | `uab-daemon/src/agents_runtime.rs`, `g2_g8_g9_claude_cli_lockdown_temp_cwd_minimal_env_stdin_and_fail_closed`, `g2_g8_g9_codex_and_unverified_clis_hide_tokens_and_refuse_tab_attach` | `tested` |
| **G9** | `mcpAttached` now reports `true` ONLY when Bridge actually attaches its MCP config (`claude-code`, `codex` with `enable_mcp_tools: true`, local/BYO native MCP loop); `false` for `grok`, `gemini-cli`, `opencode`, `aside` in both `run_agent_chat` and `list_models_overview`. | `uab-daemon/src/agents_runtime.rs`, `g2_g8_g9_codex_and_unverified_clis_hide_tokens_and_refuse_tab_attach` | `tested` |
| **G10** | Replaced raw `.chars().take(...)` on fenced snapshots (12,000) and MCP tool outputs (4,000) with `truncate_preserving_untrusted_fence`, truncating inner body before the closing `[END_UNTRUSTED_...]` marker so fences can never be clipped. | `uab-daemon/src/agents_runtime.rs`, `g10_truncate_preserving_untrusted_fence_never_drops_closing_marker` | `tested` |
| **G19.2-4** | Remaining changed-tool protection holes: (2) never retry `tools/call` on stdio error/timeout (return "result unknown") and re-verify newly spawned processes before first call; (3) make `resolve_approval` update the pin to the exact hash Abe approved (and show schema diff); (4) stop process & clear pins on connector edit/disable/delete, plus periodic pin re-check for HTTP connectors. | `uab-mcp/src/external.rs`, `uab-daemon/src/main.rs`, `uab-core/src/store.rs` | `open` |

---

## C. Planned / Platform Track

| ID | Item | State | Status |
|---|---|---|---|
| **G11** | Second device (S3 `iroh` remote node) | `route_task` / `register_remote_node` exist without `iroh` transport; `--node` silently stored and ignored. Reject non-`local` nodes explicitly until remote dispatch works. | `open` |
| **G12** | Phone approvals away from the desk | Signed approvals exist; `daemon/ui/mobile.html` lacks Service Worker, Web Push subscription flow, and Take Over / Hand Back view. | `open` |
| **G13** | Windows-native Core (`uab-daemon.exe`) | Needs Windows `rustup` (`x86_64-pc-windows-msvc`). | `waiting-on-abe` (install Windows `rustup`) |
| **G14** | Chromium fork M0 | Abe approved full Chromium fork on 2026-12-22, installed VS ATL/MFC + Windows Debugging Tools, and started `C:\src\chromium` fetch; M1 patches wait on M0 vanilla build completion. | `waiting-on-abe` (M0 checkout/build in progress) |
| **G15** | Align `MASTER_PROMPT.md` with `ADR-0002` | All Tauri + CEF desktop references (`SHIP ORDER`, §1, §4, §7, §10 `O1` & `O3`) aligned with Thin Full Chromium Fork (Desktop) + Tauri 2 Mobile (`ADR-0002`). | `tested` (accepted) |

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
