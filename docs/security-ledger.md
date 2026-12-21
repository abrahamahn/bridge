# Bridge Security Findings Ledger

Tracking all security, red-team, and architecture audit findings from Aside & Antigravity across the `:4789` Relay, `:4890` Rust Core (`uab-*`), MV3 Extension, and `bridge-cef-core`.

> **Note**: "Code-verified" means enforced in code and covered by automated Rust/Vitest/Playwright tests. "Live-verified" requires restarting the pre-S0 `:4789` relay and running against a live `:4890` instance.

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
| B1–B5 | Arch | Cryptographic mobile pairing & signed approvals | Implemented (`DeviceMesh`: 128-bit 5-attempt burn, desktop confirm, ECDSA P-256 + Ed25519 verification, single-use nonce, card-hash binding, empty wake push) |
| U1–U7 | Low-Med | Control Center UI QA issues | Fixed (`dd33d6f`, verified in browser) |
| L1–L4 | Low | `ts.net` wildcard, pair rate limit, token compare, R1 gaps | Fixed (`adfe51a` / `dd33d6f`) |
| N3 | Low | Hard-coded canary in egress detector | Fixed (`223be8e`, removed) |
| N4 | Low | CSP `connect-src` allowed `ws: wss:` | Fixed (`223be8e`, `connect-src 'self'` only) |
| E3 | Low | Leased tab with no snapshot had no gate | Fixed (`9a7c0a6`, default-deny on unseeded leased tabs) |
| ST1 | Low | `site_terms.rs` had its own host parser | Fixed (`9a7c0a6`, unified on `parse_safe_http_url`) |
| V1 | Low | `vault_fill` origin-check timing / iframe | Fixed (`d0e6fad`, atomic in-frame `location.origin` + `ownerDocument` check) |
| E4 | Design | Second provenance implementation in the extension | Fixed (`extension/background.js` queries Core over `/ws/extension` `gate_check` with 150ms fail-closed timeout; single WHATWG + Provenance + SiteTerms decision point) |
| C3 | Low | Substring verb matching over-asks (`"post"`, `"확인"`) | Fixed (`contains_ascii_word` whole-word boundaries + exact `"확인"` + benign-vs-adversarial eval test) |
| N5 | Low | Store `vault.key` & agent tokens in OS keychain instead of `0600` files | Tracked for S2 polish |
