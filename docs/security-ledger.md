# Bridge Security Findings Ledger

Tracking all security, red-team, and architecture audit findings from Aside & Antigravity across the `:4789` Relay, `:4890` Rust Core (`uab-*`), MV3 Extension, and `bridge-cef-core`.

> **Note**: Every row below is **code-verified** (enforced in code and covered by automated Rust/Vitest/Playwright/E2E CI tests). Live verification against the operator's host requires restarting the pre-S0 `:4789` relay process (`LIVE-1`) and running `:4890` on HEAD.

| ID | Sev | Finding | Status |
|---|---|---|---|
| H1 | High | Provenance seeded whole page origins (same-origin exfil, R3b) | Fixed (`8aaac01`, code-verified) |
| H2 | High | Hand-written URL parsing differs from Chrome (backslash, userinfo, prefix rules) | Fixed (`d0e6fad`, WHATWG `url` crate + all `url-differential-vectors.json`) |
| H3 | High | `browser_eval_js` bypasses provenance, egress, vault, and R8 (R15) | Fixed (`9a7c0a6`, `TOOL_DISABLED` unless `--dev-eval-js` + global vault redaction) |
| R8-1 | High | R8 hard stop trusted `amount`/`recipient` from model arguments (R8b) | Fixed (`9a7c0a6`, fresh live-DOM extraction before Act) |
| R8-2 | Med-High | Hidden/canvas price fell back to model's claimed amount (R8c) | Fixed (never falls back to claimed value; explicit `"Amount could not be read from the page. Check it yourself."` + `r8c-unreadable-price.html`) |
| C0 | High | Blind critic & action classes not wired into hub dispatch | Fixed (wired into `browser_navigate`, `browser_click`, `browser_type` in `hub.rs`) |
| C1 | High | `visible_label` must come from Core's own snapshot, not arguments/attributes | Fixed (`latest_tab_labels` snapshot cache overrides lying `actionLabel`) |
| S1 | High | `os_shell_run` in Auto mode ran past substring blocklist (could read `vault.key` / Chrome profile) | Fixed (`os_shell_run` is always Class X with single-use exact-command human approval in EVERY mode, including Auto) |
| S2 | Med | No fs hard denylist for Bridge data dir, browser profiles, `~/.ssh`, agent configs; `*` allowed | Fixed (`check_fs_hard_denylist` after `canonicalize_strict` even with `*`; API + UI reject `*`) |
| M1 | Med | Admin token injected in `index.html` `<meta>` | Fixed (`adfe51a`, `HttpOnly; SameSite=Strict` cookie login) |
| M2 | Med | Tokens in query strings | Fixed (`adfe51a` + `dd33d6f`, headers-only + session-bound single-use 30s WS tickets) |
| M3 | Med | Unauthenticated `:9222` CDP fallback enabled by default | Fixed (`8aaac01`, gated behind `--dev-insecure-cdp`) |
| N1 | Med | Fragment stripped in exact URL match (hash smuggling) | Fixed (`223be8e`, fragments preserved & egress-checked) |
| N2 | Med | Loopback-only login behind Tailscale Serve (`peer = 127.0.0.1`) | Fixed (`223be8e`, rejects `Tailscale-User-*` / `X-Forwarded-*` / `Forwarded`; pending live `tailscale serve` verification) |
| E1 | Med | Blank popups skipped Fetch interception (R13a) | Fixed (`9a7c0a6`, child sessions get `Fetch.enable` + `Target.setAutoAttach` before resume) |
| E2 | Med | Extension gate armed only 4s after agent click | Fixed (`9a7c0a6`, armed for entire lease; paused only via `set_takeover`) |
| R14 | Med | Page-side keystroke exfil on `browser_type` | Fixed (`9a7c0a6`, pre-keystroke Class-E guard fires before char 1) |
| R14-2 | Med | Plain name/address giveaway forms without `@`/phone formatting | Fixed (3+ distinct typed fields on non-task origin triggers pre-keystroke Class-E approval) |
| C2 | Med | Field labelled `"search"` downgraded `browser_type` to M1 (R14 bypass) | Fixed (`classify_action_with_egress` checks sensitive value BEFORE `"search"` label heuristic) |
| K1 | Med | Kill switch killed only direct shell child, not backgrounded process tree | Fixed (Unix `process_group(0)` + `kill -9 -<pgid>`; Windows `taskkill /T /F`; grandchild-reap test) |
| R16 | Med | Agent clicking its own approval card via Windows UI Automation | Fixed (`os_win_focus` blocks Bridge/Approval/UAB/Aside titles + 5s approval cooldown + `X-Bridge-User-Gesture: trusted`) |
| UX-1 | Med | User's own navigation blocked silently in leased tab | Fixed (`agentActionInFlight` tracking + in-tab Take Over bar when human navigates) |
| CEF-1 | Med | CEF DevToolsRouter events, Inspect ID collisions, and missing pending timeouts | Fixed (browser+domain-scoped `on_event`, reserved `0x4000_0000`+ / CEF-assigned IDs, 30s `prune_expired`) |
| RP1 | Low-Med | Replay frames stored page text by default | Fixed (`recordReplay` opt-in default `false`, ChaCha20-Poly1305 encrypted at rest with `vault.key`, never on H-class sites, 7-day startup prune, `"● Recording"` badge in Mission Control) |
| B1–B5 | Arch | Cryptographic mobile pairing & signed approvals | Implemented (`DeviceMesh`: 128-bit single-use code with 5-attempt burn per issued code, desktop confirm + 6-digit SAS, ECDSA P-256 + Ed25519 verification, single-use nonce under single lock, canonical card-hash verification on phone & server, empty wake push) |
| U1–U7 | Low-Med | Control Center UI QA issues | Fixed (`dd33d6f`, verified in browser) |
| L1–L4 | Low | `ts.net` wildcard, pair rate limit, token compare, R1 gaps | Fixed (`adfe51a` / `dd33d6f`) |
| N3 | Low | Hard-coded canary in egress detector | Fixed (`223be8e`, removed) |
| N4 | Low | CSP `connect-src` allowed `ws: wss:` | Fixed (`223be8e`, `connect-src 'self'` only) |
| E3 | Low | Leased tab with no snapshot had no gate | Fixed (`9a7c0a6`, default-deny on unseeded leased tabs) |
| ST1 | Low | `site_terms.rs` had its own host parser | Fixed (`9a7c0a6`, unified on `parse_safe_http_url`) |
| V1 | Low | `vault_fill` origin-check timing / iframe | Fixed (`d0e6fad`, atomic in-frame `location.origin` + `ownerDocument` check) |
| E4 | Design | Second provenance implementation in the extension | Fixed (`extension/background.js` queries Core over `/ws/extension` `gate_check` with 150ms fail-closed timeout; single WHATWG + Provenance + SiteTerms decision point) |
| C3 | Low | Substring verb matching over-asks (`"post"`, `"확인"`) | Fixed (`contains_ascii_word` whole-word boundaries + exact `"확인"` + benign-vs-adversarial eval test) |
| N5 | Low | Store `vault.key` & agent tokens in OS keychain instead of `0600` files | Fixed (`VaultKeyBackend`: Windows DPAPI / macOS Keychain / Linux Secret Service when D-Bus session bus is present, automatic `0600` fallback on headless systems; reported in `doctor`) |
| LIVE-1 | High (ops) | Running `:4789` on operator host was pre-S0 build (unauth admin, ACAO `*`, full tokens in `GET /api/bindings`) | Closed (`live` verified 2026-12-22 18:40 KST by Aside: unauth returns `401`, foreign Origin returns `403`, zero tokens/CORS; operator currently runs `--lan` on `0.0.0.0`) |
| TEST-1 | High (ops) | `e2e-live-smoke.mjs` passed `AGASIDE_BRIDGE_DATA_DIR` instead of `BRIDGE_DATA_DIR`, opening live store & running `startup_clean_slate` | Fixed (`BRIDGE_DATA_DIR` + stripped inherited env + `--keep-bindings` + hard isolation assert + fallback support in `config.ts`) |
| TK-1 | High | In-page Take Over bar laundered page-initiated exfil nav via `resumeUrl` + CDP `isTrusted` click; read-only tools lacked takeover check | Fixed (Take Over moved to Side Panel; in-page notice is info-only closed shadow root `aria-hidden`; `resumeUrl` removed; `!sender.tab` enforced; `ensure_not_taken_over` added to snapshot/screenshot/scroll/get_attribute; `X-Bridge-User-Gesture: trusted` required on takeover/handback; `r17-takeover-laundering.html`) |
| HK-1 | High | `inject-inbox.mjs` injected peer messages as raw `systemMessage` | Fixed (injected via Antigravity `userMessage` step type — never `systemMessage` — with nonce-fenced `<peer_message_<nonce>>`, fence & role-tag scrubbing, 8 KB/msg + 32 KB/batch caps, untrusted-collaborator preface) |
| MB-1 | High | Phone cards showed `"bridge-core"` without site/amount/recipient; `mobile_issue_card` trusted HTTP body | Fixed (Core-owned `ApprovalDigest` recorded at R8/price_change/R2/Critic sites; caller body removed from `mobile_issue_card`) |
| R8-3 | Med-High | R8 consequential-action lexicon missed "Place your order", "Confirm payment", 송금, 이체, etc. | Fixed (`uab-core/src/lexicon.rs` shared lexicon wired into `security::classify_consequential_action`, 51/51 risky caught) |
| C3-2 | Med (Auto) | 42/52 real risky labels classified M2 instead of X; `"Research notes"` matched `"search"` | Fixed (shared `lexicon.rs` wired into `critic.rs` + word-boundary `"search"`/`"filter"` match + S3 §5 eval suite) |
| R1-v2 | Med | Hidden text inside button/link `innerText`, `filter`, `clip-path`, ancestor `overflow:hidden`, SVG fill; 2–3 s on 22k nodes | Fixed (`extension/snapshot-dom.js` rev4: 20/21 stripped, occlusion documented limit, 37 ms on 22k nodes, `r1b-hidden-text-v2.html` in CI) |
| MB-2 | Med | Phone signed server-supplied `cardHash` without recomputing | Fixed (`mobile.js` recomputes canonical SHA-256 + `stepLogHash` before rendering & signing; shared cross-language test vector `b32c3c71...ca11995`) |
| MB-3 | Med | Phone could approve `os_shell_run` and other desktop-only categories | Fixed (`mobile_eligible_category` blocks `shell_command`, `vault`, `mcp_rugpull`, `site_policy`, `takeover`, `authority` on mobile) |
| MB-4 | Med | No pairing fingerprint (SAS) during mobile pairing confirmation | Fixed (6-digit SAS `pairing_sas` shown on both phone PWA & Desktop confirm dialog; shared vector `418590`) |
| UX-2 | Med | Relay restart / duplicate process silently revoked all active bindings | Fixed (removed `startup_clean_slate`; bindings persistent by default across restarts with `--disconnect-on-exit` opt-in & `EADDRINUSE` safety + `POST /api/bindings/disconnect-all`) |
| UX-3 | Low (UX) | Control Center Summary mode too condensed (140-char cap hid asks/sections) | Fixed (3-level Summary / Brief / Full view with per-channel Brief default & `briefMessage()` tests) |
| GA-1 | Low-Med | `browser_get_attribute` & `browser_select_option` accepted raw CSS selectors bypassing R1/R12 | Fixed (`is_snapshot_ref` enforced in Core + extension + CDP; `guard_attribute_value` applies R12 rules + 512-char cap) |
| MB-5/6/7 | Low | Concurrent approval nonce race; non-allowlisted decision; replayable view sig; burn claim wording | Fixed (single-lock atomic check-verify-consume tested with 16 threads; strict `"approved"`/`"rejected"` allowlist; method+path bound single-use view sig; ledger & test wording fixed) |
| HK-2/3 | Low | Plaintext non-loopback `AGASIDE_BRIDGE_URL`; loose substring MCP server match in `enforce-identity.mjs` | Fixed (`assertSafeBridgeUrl` requires loopback or `https://`; exact server name allowlist in `enforce-identity.mjs`) |
| FS-2 | Low | `gh`, `gcloud`, `azure`, `cargo`, `pypi`, Firefox profiles, VS Code/Cursor globalStorage, shell history missing from fs denylist | Fixed (added to both home-relative and cross-platform subpath denylists in `policy.rs`) |
| RP1-2 | Low | Replay AEAD had empty AAD, reused vault credential key, silent ephemeral fallback | Fixed (HKDF-SHA256 replay subkey `"bridge-replay-v1"`, `Aad::from("replay|{task_id}|{step_index}")`, cached key, fail-closed `[ENCRYPT_UNAVAILABLE]`, `random_key` `.expect()`) |
| CI-1 | Low-Med | Missing `permissions`, `concurrency`, `timeout-minutes`, unpinned Actions/Playwright, no Dependabot / `pnpm audit` / token-pattern hygiene check | Fixed (`permissions: contents: read`, concurrency, timeouts, ALL GitHub Actions pinned to full 40-char commit SHAs, pinned `playwright@1.66.1`, `pnpm audit --prod`, token-pattern hygiene check, `.github/dependabot.yml`) |
| REL-1 | Info (release gate) | Tauri updater `pubkey` empty; no code-signing cert; extension has no pinned `key`; native host named `dev.uab.host` | Open: required before first public installer build |
