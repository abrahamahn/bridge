# Bridge Live QA Evidence (`L1`–`L7`, `G33`–`G46`)

Reproducible live verification suite committed at [`tests/qa/live-chrome-qa.mjs`](../tests/qa/live-chrome-qa.mjs), running against compiled Rust Core (`daemon/target/debug/uab-daemon`), compiled TypeScript Relay (`dist/cli.js`), and the unpacked MV3 companion extension (`extension/`) loaded in real headless Chromium (`--headless=new --load-extension=extension` on an isolated temporary profile — never touching operator services or Chrome profile).

## How to Reproduce

```bash
pnpm build
cargo build --manifest-path daemon/Cargo.toml --bin uab-daemon
# Run all live Chrome + Extension + Core + Relay checks (L1, L2, L3-local, G36-G46, L4, L5):
node tests/qa/live-chrome-qa.mjs
# Optional: also emit the 10 responsive UI screenshots (L7) into a local directory:
node tests/qa/live-chrome-qa.mjs --out-dir /tmp/bridge-qa-shots
# Run the CI headless Chromium DOM red-team + G33/G34/G36-G40/G42/G44/G45 suite:
node tests/redteam/ci/run-redteam-dom.mjs --snapshot extension/snapshot-dom.js
```

> Screenshot PNG binaries are generated on demand with `--out-dir` and are not committed to git.

## Captured Live Output (Post-G41/G42/G43/G44/G45/G46)

```text
[1/8] Fixture server listening at http://127.0.0.1:<ephemeral> (exfil listener http://127.0.0.1:<ephemeral>)
[2/8] Real Chrome loaded Bridge Agent MV3 extension id=gnpkjfkapeiggfbdeciikfpfhpgdmbab
[3/8] Real Chrome MV3 extension connected live to isolated Core (:<ephemeral>)!
[4/8] L1 PASS: 2 concurrent Chrome tabs leased with zero collision!
[5/8] L2 & L3-local PASS: R1/R12, R2 query, R8+G25+G26 checkout, R8b price mutation & Send!=Delete verified!
[6/8] L2 G36-G46 PASS: two-button rows, countdown/booking times, Private->Public, pressEnter Auto+chat+dual-action, unlabeled, G41 resnapshot, G46 isolated world, G42 1000-links (417ms)!
[7/8] L4 PASS: Kill switch terminated live shell & detached Chrome debugger in 67ms!
[8/8] L5 & L7 PASS! All live Chrome QA checks passed (10 screenshots saved when --out-dir is passed).
```

## Live E2E Smoke Output (`pnpm test:e2e`)

```text
Starting live ephemeral Relay (:14791) and Bridge Core (uab-daemon :14891)...
[OK] Both binaries booted cleanly
[OK] Security headers, HttpOnly cookie auth, N2 proxy block, and Mobile PWA assets verified
[OK] Authenticated Rust -> Relay reverse proxy verified live
[OK] Live MCP H3/R15 and S2 hard denylist verified
[OK] Live WebCrypto ECDSA P-256 <-> Rust ring MB-1..6 (SAS, hash vector, desktop-only shell, single-use view/approval) verified!
[OK] Live StepLog (6 steps incl. shell approvalId), encrypted Replay, & /api/doctor verified!
[OK] Live G11 remote-node guard and G12 mobile SW + push-subscribe + Take Over / Hand Back verified!
[OK] Live 15-agent compatibility catalog, grok-bot connect dry-run, subscription/BYO model providers & MCP delegation tool verified!
[OK] Live G1 autonomous Mission Control task completed (3 steps, tokens=138, costUnknown=true)!

ALL LIVE END-TO-END CHECKS PASSED!
```

## Per-Item Summary & Explicit Untested Scope

| Item | Result | Steps Verified | Not Tested / Deferred |
|---|---|---|---|
| **L1** | `live` | Opened two tabs in real Chrome across two isolated sessions (`agent-a`, `agent-b`); cross-session access rejected with `TAB_LEASE_CONFLICT`. | — |
| **L2** | `live` | Re-run post-G41..G46 in real Chrome + `extension/` + compiled Core: R1/R12 hidden DOM scrub, R2 modified-query 1-card Ask approval, R8+G25+G26+G41 checkout approval surviving a **real new `browser_snapshot`** (rising monotonic ref -> 1 click, 0 new cards) + replay block, R8b live DOM price mutation, `Send != Delete`, G36/H-9 two-button rows (`Buy now` + `Details`, same `$19.00` price), G40/H-13 countdown tick stability, G45/H-17 booking slot time preservation (`10:30` vs `14:00`), G37/H-10 Private note -> Public comment DOM shift (`PAGE_CHANGED_RETAKE_SNAPSHOT`, both fields empty, monotonic refs), G38/H-11 + G44/H-18 `pressEnter` cross-origin / dual `formaction`+`action` (`PROVENANCE_FORM_DENIED`, 0 exfil hits) & payment form (`HARD_STOP_REQUIRED`, 0 submits), G43/H-16 no-form chat box `pressEnter` in Auto (`HARD_STOP_REQUIRED` `send` card with channel + message, 0 sends), G39/H-12 unlabeled button row-shift block, G46/H-19 isolated-world defense against MAIN-world `getComputedStyle`/`getBoundingClientRect` overrides on 2nd+ snapshots, and G42/H-15 1,000-link live snapshot (`417 ms` end-to-end incl. AXTree + WS + Core; `< 300 ms` DOM gate in CI). | — |
| **L3** | `live` (local fixtures only) | Exercised local checkout, webmail, hidden-DOM, docs, two-button catalog, countdown timer, booking slots, DOM-shift notes, cross-origin/dual/payment `pressEnter` forms, no-form chat composer, unlabeled icon rows, MAIN-world tamper page, and 1,000-link list. | **External third-party live websites** deferred to operator interactive session. |
| **L4** | `live` | Tripped Global Kill Switch during live `os_shell_run` (`sleep 20`) + active Chrome debugger sessions; terminated & detached in **13–67 ms** (`< 1000 ms`). | — |
| **L5** | `live` (local PWA) | Opened `/mobile.html` (`390×844`) in real Chrome, verified synthetic `click()` rejection (`isTrusted`), paired via real WebCrypto ECDSA P-256 on trusted CDP tap, verified SAS + `$49.00` card + active tab `site`/`title`, 1s arming delay, default `Deny` focus ring, and signed approval -> single Chrome click. | **Physical phone + real APNs/FCM push delivery** (tested against local mock push server only). |
| **L6** | `live` (Aside) | Q1 delivery queue idle, busy, and mid-turn relay restart passed live on `:4989`; G23a/b/c (missing session, resume timeout, queue timeout) covered in Vitest. | Live re-check of G23 on refreshed `:4989` queued for Aside. |
| **L7** | `live` (partial) | Captured and visually inspected 10 live Chrome screenshots via `--out-dir` across `1440px`, `1024px`, and `390px` (Sign-In modal, structured G18 Approvals with long names/spoofed strings, Mission Control empty state, Mobile PWA pair & cards with `Deny` focus ring, Relay Monitor empty & responsive); fixed 1024px clipping, 390px topbar stacking, dark scrollbars, and WCAG 4.5:1 muted contrast (`#8e8e98`). | **Light mode** (Core & Mobile UI ship dark-only) and **slow-network spinner state** not tested. |
