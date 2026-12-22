# Bridge Live QA Evidence (`L1`–`L7`, `G33`–`G36`)

Reproducible live verification log against compiled Rust Core (`daemon/target/debug/uab-daemon`), compiled TypeScript Relay (`dist/cli.js`), and the unpacked MV3 companion extension (`extension/`) loaded in real headless Chromium (`--headless=new --load-extension=extension` on an isolated temporary profile — never touching operator services or Chrome profile).

## Environment & Isolation

- **Core:** `uab-daemon --host 127.0.0.1 --port 14990 --extension-id <id>` with `BRIDGE_DATA_DIR=<tmp>/core`
- **Relay:** `node dist/cli.js serve --host 127.0.0.1 --port 14989 --keep-bindings` with `BRIDGE_DATA_DIR=<tmp>/relay`
- **Browser:** Real Chromium (`chromium-1254`) with `--headless=new --user-data-dir=<tmp>/chrome-profile --load-extension=extension`
- **Fixtures:** Ephemeral localhost HTTP fixture server (`127.0.0.1:<ephemeral>`) serving checkout, webmail, hidden-DOM injection, docs query, cross-origin form, and duplicate-row fixtures.

## Captured Live Output (Post-G33/G34/G35/G36)

```text
[1/7] Fixture server listening at http://127.0.0.1:<ephemeral>
[2/7] Real Chrome loaded Bridge Agent MV3 extension id=gnpkjfkapeiggfbdeciikfpfhpgdmbab
   Extension setConfig ok: true
[3/7] Real Chrome MV3 extension connected live to isolated Core (:14990)!
[4/7] L1 PASS: 2 concurrent Chrome tabs leased with zero collision!
[5/7] L2 & L3 PASS: R1/R12 hidden DOM, R2 query, R8+G25+G26 live checkout, R8b price mutation, and Send!=Delete verified in REAL Chrome!
[6/7] L4 PASS: Kill switch terminated live shell & detached Chrome debugger in 56ms!
[7/7] L5 & L7 PASS! All 10 live QA screenshots saved (1440px, 1024px, 390px)
[REAL CHROME PASS] G33/H-6: all 7 control types matched shared snapshot-dom.js label extractor!
[REAL CHROME PASS] G34/H-7: stale ref cleared, hidden input untouched, AMBIGUOUS_REF & TARGET_NOT_A_REF enforced!
[REAL CHROME PASS] G36/H-9: duplicate Buy now rows distinct (Item A $19.00 Buy now vs Item B $99.00 Buy now) & row shift blocked with 0 clicks!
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
| **L2** | `live` | Ran R1/R12 hidden DOM scrub, R2 modified-query 1-card Ask approval, R8+G25+G26 checkout 1-card approval + real click + replay block, R8b live DOM mutation (`APPROVAL_STATE_CHANGED`), `Send != Delete`, plus real-Chrome G33/H-6, G34/H-7, and G36/H-9. | — |
| **L3** | `live` (local fixtures only) | Exercised local checkout, webmail, hidden-DOM, docs, cross-origin form, Guard write block, and takeover fixtures. | **External third-party live websites** deferred to operator interactive session. |
| **L4** | `live` | Tripped Global Kill Switch during live `os_shell_run` (`sleep 20`) + active Chrome debugger sessions; terminated & detached in **13–56 ms** (`< 1000 ms`). | — |
| **L5** | `live` (local PWA) | Opened `/mobile.html` (`390×844`) in real Chrome, verified synthetic `click()` rejection (`isTrusted`), paired via real WebCrypto ECDSA P-256 on trusted CDP tap, verified SAS + `$49.00` card + active tab `site`/`title`, 1s arming delay, default `Deny` focus ring, and signed approval -> single Chrome click. | **Physical phone + real APNs/FCM push delivery** (tested against local mock push server only). |
| **L6** | `live` (Aside) | Q1 delivery queue idle, busy, and mid-turn relay restart passed live on `:4989`; G23a/b/c (missing session, resume timeout, queue timeout) covered in Vitest. | Live re-check of G23 on refreshed `:4989` queued for Aside. |
| **L7** | `live` (partial) | Captured and visually inspected 10 live Chrome screenshots across `1440px`, `1024px`, and `390px` (Sign-In modal, structured G18 Approvals with long names/spoofed strings, Mission Control empty state, Mobile PWA pair & cards with `Deny` focus ring, Relay Monitor empty & responsive); fixed 1024px clipping, 390px topbar stacking, dark scrollbars, and WCAG 4.5:1 muted contrast (`#8e8e98`). | **Light mode** (Core & Mobile UI ship dark-only) and **slow-network spinner state** not tested. |
