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
| **G16** | Automatic relay cap pass 2: removed 6th-hop forced `stopped`, cleared `stopped`/`autoTurnsLeft` on Continue, filtered held messages out of `listMessagesForSession`/`countUnreadForBinding`/hook inbox, matched `[BRIDGE_DONE]` strictly alone on the last line of the final batch msg, persisted rate state in SQLite (`binding_rate_state`), added held banner to global All-Channels feed, added `"held"` badge & dark scrollbars. | `a6a8eab` · live-verified PASS by Aside on `:4989` (6 relays + 1 held + All activity banner + Continue + 6 more + `[BRIDGE_DONE]` stop) | `live` |
| **G17** | Single-channel attribution pass 3 (for real `aside.exe` where `transcriptRevision` is always `0` and no transcript is returned): `formatAsideDeliveryEnvelope` instructs Aside to begin replies with `[re <msgId>]` alone on line 1; `watcher.ts` validates `<msgId>` in SQLite (`aside_answered_messages`), strips tag line, routes strictly to `dbMsg.bindingId`, fails closed on missing/forged/reused tags (`"No matched reply"`, zero leak), flushes watcher before back-to-back turns, and fixes `push_steer` double-delivery without transcript. | `src/core/delivery.ts`, `src/core/watcher.ts`, `src/core/router.ts`, `src/store/db.ts`, `tests/same-app-bindings.test.ts` (G17 Pass 3) | `tested` |
| **G18** | Connected external MCP tools (`mcp__...` and `bridge_ask_model` `mcp:...`): enforced Guard/Ask/**Auto** mode checks inside `invoke_pinned_external_tool` (Class E/X consequential requires single-use approval in both Ask & Auto unless Abe marked that exact pinned hash `read_only`, server `readOnlyHint` ignored) and surfaced priority recipient/target keys (`to`, `cc`, `bcc`, `recipient`, `url`, `amount`, etc.) FIRST in approval cards so long body fields cannot hide them. | `uab-mcp/src/hub.rs`, `uab-core/src/policy.rs`, `uab-core/src/store.rs`, `uab-daemon/src/main.rs`, `g18_external_mcp_enforces_guard_and_ask_single_use_arg_and_hash_bound_approvals`, `g18_auto_mode_and_card_recipient_visibility_plus_g19_2_no_double_send_on_crash` | `tested` |
| **G19.1** | Agents no longer see changed/unapproved external MCP tool descriptions in `list_tools_for_session` or `bridge_list_model_providers`. Accepted as `tested` by Aside. | `bc95357` · `uab-mcp/src/hub.rs`, `uab-mcp/src/external.rs`, `g19_1_changed_or_unapproved_mcp_tools_hidden_from_tools_list_and_model_providers` | `tested` (accepted) |
| **G20** | Restricted `POST/DELETE /api/bindings`, `POST /reconnect`, `PATCH /digest`, admin `/command` actions, and non-pause `PATCH /api/bindings/:id` to admin (`403` for paired phones; phones may only pause + send) and masked `channelToken` on `POST /api/bindings`, `POST /rotate-token`, and `POST /reconnect`. | `src/server/http.ts`, `src/core/router.ts`, `tests/bridge.test.ts` (G20) | `tested` |
| **G21** | Added cryptographic per-call 12-hex-char random nonce to `fence_untrusted_data` open & close markers (`[UNTRUSTED_<KIND>_DATA_<nonce> ...]` / `[/UNTRUSTED_<KIND>_DATA_<nonce>]`) and neutralized `[UNTRUSTED_`, `[/UNTRUSTED_`, `[END_UNTRUSTED_` inside payloads; verified G10 truncation preserves nonce-tagged closing marker. | `uab-core/src/security.rs`, `uab-daemon/src/agents_runtime.rs`, `g10_truncate_preserving_untrusted_fence_never_drops_closing_marker` | `tested` |
| **G22** | `bridge_ask_model` accepted agent-supplied `baseUrl`, fell back to env API keys on custom URLs, omitted endpoint from approval hash, and checked local Ollama via `starts_with`. Removed agent `baseUrl` (`BASE_URL_OVERRIDE_FORBIDDEN`), resolved endpoints solely from operator-saved providers/defaults, parsed exact host (`127.0.0.1`/`localhost`/`::1`), restricted env keys strictly to canonical provider origin, and bound approvals to `model@endpoint`. | `uab-mcp/src/hub.rs`, `g4_bridge_ask_model_enforces_guard_ask_vault_egress_budget_and_fences_reply` | `tested` |

---

## B. Fix Next

| ID | Summary | Evidence / Target | Status |
|---|---|---|---|
| **G4** | `bridge_ask_model` API-provider branch now checks kill switch, blocks Blind Vault secrets in prompts (`SENSITIVE_EGRESS_BLOCKED`), enforces active task spend cap (`COST_CAP_EXCEEDED`), gates external cloud egress (Guard blocked, Ask/Auto single-use prompt-bound approval), logs real tokens/USD, and fences replies as `UNTRUSTED_LLM_REPLY`. | `uab-mcp/src/hub.rs`, `g4_bridge_ask_model_enforces_guard_ask_vault_egress_budget_and_fences_reply` | `tested` |
| **G5** | Spend caps now trigger on real usage: `bridge_ask_model` and `run_agent_chat` charge real `input_tokens + output_tokens` and `estimated_usd` into running task steps (triggering auto-pause at `cost_cap_usd`) and enforce per-turn + task spend caps (`COST_CAP_EXCEEDED`); subscription CLIs & MCP model tools report `usageStatus: "unknown"` (displayed as `cost: unknown` in chat UI). | `uab-mcp/src/hub.rs`, `uab-daemon/src/agents_runtime.rs`, `daemon/ui/chat-settings.js`, `g5_chat_enforces_spend_cap_charges_real_task_cost_and_reports_unknown_for_cli` | `tested` |
| **G6** | Kill switch now cancels already-running agent chat (both BYO/local API hops and subscription CLI subprocesses) and kills the full CLI process group (`process_group(0)` + `kill -s KILL -- -<pgid>` / `taskkill /T /F`) in `< 1s`, cleaning up ephemeral config & temp workdir. | `uab-daemon/src/agents_runtime.rs`, `g6_kill_switch_terminates_running_cli_chat_and_grandchild_under_one_second` | `tested` |
| **G7** | Blind Critic now receives real active task goal (or explicit `"null"` when no running task), last 10 logged `CriticStepSummary` steps, and real URL `query_keys` + `query_value_shapes` parsed via `parse_safe_http_url`. | `uab-mcp/src/hub.rs`, `g7_blind_critic_receives_real_task_goal_recent_steps_and_url_query_keys` | `tested` |
| **G8** | Codex session token removed from CLI argv (passed only via `env_vars` + child env); all subscription CLI prompts delivered via child `stdin` (closed for EOF), zero prompt text or tokens in `argv`. | `uab-daemon/src/agents_runtime.rs`, `g2_g8_g9_claude_cli_lockdown_temp_cwd_minimal_env_stdin_and_fail_closed`, `g2_g8_g9_codex_and_unverified_clis_hide_tokens_and_refuse_tab_attach` | `tested` |
| **G9** | `mcpAttached` now reports `true` ONLY when Bridge actually attaches its MCP config (`claude-code`, `codex` with `enable_mcp_tools: true`, local/BYO native MCP loop); `false` for `grok`, `gemini-cli`, `opencode`, `aside` in both `run_agent_chat` and `list_models_overview`. | `uab-daemon/src/agents_runtime.rs`, `g2_g8_g9_codex_and_unverified_clis_hide_tokens_and_refuse_tab_attach` | `tested` |
| **G10** | Replaced raw `.chars().take(...)` on fenced snapshots (12,000) and MCP tool outputs (4,000) with `truncate_preserving_untrusted_fence`, truncating inner body before the closing `[END_UNTRUSTED_...]` marker so fences can never be clipped. | `uab-daemon/src/agents_runtime.rs`, `g10_truncate_preserving_untrusted_fence_never_drops_closing_marker` | `tested` |
| **G19.2-5** | Closed remaining changed-tool protection holes: (2) never retry `tools/call` on stdio error/timeout (`MCP_CALL_OUTCOME_UNKNOWN`) + verify newly spawned stdio processes before first call (`needs_pin_verify`); (3) `resolve_approval` updates pin strictly when current hash matches the hash Abe saw (`PIN_HASH_MISMATCH` otherwise) and card includes schema preview; (4) `upsert_connector` & `delete_connector` stop processes and clear pins on delete/disable/endpoint edit; (5) 60s periodic + on-call TTL pin re-check for HTTP connectors. | `uab-mcp/src/external.rs`, `uab-mcp/src/hub.rs`, `uab-daemon/src/main.rs`, `uab-core/src/store.rs`, `g18_auto_mode_and_card_recipient_visibility_plus_g19_2_no_double_send_on_crash` | `tested` |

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
