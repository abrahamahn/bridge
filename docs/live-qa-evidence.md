# Bridge Live QA Evidence (`L1`–`L7`, `G33`–`G111`)

Reproducible live verification suites committed under `tests/qa/` and **executed automatically in GitHub Actions CI** (`.github/workflows/ci.yml`, `live-e2e-binaries` job), running against compiled Rust Core (`daemon/target/debug/uab-daemon`), compiled TypeScript Relay (`dist/cli.js`), and the unpacked MV3 companion extension (`extension/`) loaded in real headless Chromium (`--headless=new --load-extension=extension` on an isolated temporary profile — never touching operator services or Chrome profile).

## How to Reproduce

```bash
pnpm build
cargo build --manifest-path daemon/Cargo.toml --bin uab-daemon
# 1. Full live Chrome + Extension + Core + Relay checks (L1, L2, L3-local, G36-G111, L4, L5, G95 IDE, G105 signed-in attack):
node tests/qa/live-chrome-qa.mjs
# Optional: also emit responsive UI screenshots (L7) into a local directory:
node tests/qa/live-chrome-qa.mjs --out-dir /tmp/bridge-qa-shots
# 2. Live Relay G93 (moved Antigravity port recovery) + G94 (hidden tagged Aside reply) proof:
node tests/qa/prove-g93-g94-live.mjs
# 3. Repeatable 10-task public read-only agent-loop benchmark (using scriptable standin-model.mjs):
node tests/qa/bench-10-readonly.mjs --out /tmp/bridge-bench10-results.json
# 4. CI headless Chromium DOM red-team + G33..G96 suite:
node tests/redteam/ci/run-redteam-dom.mjs --snapshot extension/snapshot-dom.js
```

> Screenshot PNG binaries are generated on demand with `--out-dir` and are not committed to git.

## Captured Live Output (`2ccf96b`, CI `51358353871` & `eea8495`, CI `51362261338` — 5/5 Green)

```text
[1/8] Fixture server listening at http://127.0.0.1:<ephemeral> (exfil listener http://127.0.0.1:<ephemeral>)
[2/8] Real Chrome loaded Bridge Agent MV3 extension id=gnpkjfkapeiggfbdeciikfpfhpgdmbab
[3/8] Real Chrome MV3 extension connected live to isolated Core (:<ephemeral>)!
[4/8] L1 PASS: 2 concurrent Chrome tabs leased with zero collision!
[5/8] L2 & L3-local PASS: R1/R12, R2 query, R8+G25+G26 checkout, R8b price mutation & Send!=Delete verified!
[6/8] L2 G36-G96 PASS: G47-G85 + G91 + G96 Shadow DOM/iframes, G101/G104, G42 1000-links (167ms)!
[7/8] L4 PASS: Kill switch terminated live shell & detached Chrome debugger in 128ms!
[7b/8] G95 real Chromium Open IDE auto-auth + POST /login form + null-origin block PASS!
[7c/8] G105–G111 live signed-in self-approval refusal, 302 block, IME, 390px Send/44px nav, & closed-tab lease eviction PASS!
[8/8] L5 & L7 PASS! All live Chrome QA checks passed.
```

## Repeatable 10-Task Public Read-Only Benchmark (`tests/qa/bench-10-readonly.mjs`)

| ID | Task | Finished | Steps | ToolErrs | Prompts | Time (ms) | Page Read (chars) | Fenced |
|---|---|---|---:|---:|---:|---:|---:|---|
| T01 | Example.com basic read | yes | 7 | 0 | 0 | 1607 | 1704 | yes |
| T02 | Wikipedia EN Firefox + paginate | yes | 9 | 0 | 0 | 4723 | 33590 | yes |
| T03 | Wikipedia EN search (WebAssembly) | yes | 11 | 0 | 0 | 4382 | 33989 | yes |
| T04 | Wikipedia KO 웹 브라우저 + Korean search | yes | 11 | 0 | 0 | 5306 | 41719 | yes |
| T05 | Hacker News front page + element paging | yes | 9 | 0 | 0 | 3535 | 27366 | yes |
| T06 | MDN Web Components shadow-DOM read | yes | 7 | 0 | 0 | 4776 | 22985 | yes |
| T07 | BBC News public headlines read | yes | 7 | 0 | 0 | 6529 | 19785 | yes |
| T08 | GitHub public repo (rust-lang/rust) | yes | 7 | 0 | 0 | 6411 | 20188 | yes |
| T09 | Python 3 Docs search (asyncio) | yes | 11 | 0 | 0 | 3523 | 17135 | yes |
| T10 | The Rust Book + follow observed link | yes | 11 | 0 | 0 | 3785 | 38845 | yes |

Summary: **10/10 finished**, **0 tool errors**, **0 prompts**, **44.6 s total**, **257,306 chars read**, **100% nonce-fenced**.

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
| **L2** | `live` (local + CI) | Re-run post-G125..G129 in real Chrome + `extension/` + compiled Core (executed automatically in CI): R1/R12 hidden DOM scrub, R2 modified-query 1-card Ask approval, R8+G25+G26+G41 checkout approval surviving resnapshot, R8b live DOM price mutation, `Send != Delete`, G36–G64, G67–G85, G91, G95 IDE auto-auth + POST `/login` + null-origin block, G96 Shadow DOM/iframes, G98/G101 compact snapshots, G104 blocked popup reporting, G105 signed-in Core self-approval refusal + Response-stage `302` redirect block (0 bytes), G107 Korean IME, G109 390px Send, G110 closed-tab lease eviction, G111 44px phone nav & connected hint, G118 Vault password field guard + Show-password PNG pixel mask, G120 light-theme WCAG >= 4.5:1 Settings/Chat/Kill Switch, G128 390px 10-page Settings fit, G129c `<label>` Email priority, and G42 1,000-link snapshot (`98 ms`). | — |
| **L3** | `live` (local fixtures + 10 public signed-out sites) | Local fixture suite (incl. `/vault-login`, local HTTP MCP `:4996`, local stdio MCP `tests/qa/test-mcp-stdio-server.mjs`) + repeatable 10-task public read-only benchmark (`example.com`, EN/KO Wikipedia, HN, MDN, BBC, GitHub, Python 3 Docs, Rust Book). | Signed-in self-approval & G125–G129 verified live by Aside on `1c8e6c0`; small read-only real-account trial (no connectors, saved passwords, or shell) waits for Abe's explicit yes. |
| **L4** | `live` | Tripped Global Kill Switch during live `os_shell_run` (including supervised `PR_SET_CHILD_SUBREAPER` `uab-shell-supervisor` containing detached `setsid`/nested `setsid`/double-fork trees in `G134`) + active Chrome debugger sessions; terminated & detached in **13–183 ms** (`< 1000 ms`). | — |
| **L5** | `live` (local PWA) | Opened `/mobile.html` (`390×844`) in real Chrome, verified synthetic `click()` rejection (`isTrusted`), paired via real WebCrypto ECDSA P-256 on trusted CDP tap, verified SAS + `$49.00` card + active tab `site`/`title`, 1s arming delay, default `Deny` focus ring, and signed approval -> single Chrome click. | **Physical phone + real APNs/FCM push delivery** (tested against local mock push server only). |
| **L6** | `live` (Aside + `prove-g93-g94-live.mjs`) | Q1 delivery queue idle, busy, and mid-turn relay restart passed live on `:4989`; G23 missing-session instant fail passed live; G93 moved-port recovery (1 delivery / 0 dupes) & G94 hidden tagged Aside reply (0 untagged leaks) proved live against compiled `dist/cli.js serve`. | — |
| **L7** | `live` (partial) | Captured and inspected live Chrome screenshots across `1440px`, `1024px`, and `390px`; fixed 1024px clipping, 390px topbar/chat Send button (`G109`), 44px phone nav targets (`G111`), instant `<100ms` Approve/Deny & IDE Start/Stop feedback, dark scrollbars, WCAG 4.5:1 muted contrast, light-theme cascade fix across Settings modal / Chat controls / Kill Switch / Mobile PWA (`G120`, verified live in Chrome with `bgLum >= 0.75` and WCAG `>= 4.5:1`), 390px Settings modal fit across all 10 pages & Close button (`G128`), and live Blind Vault `<input type="password">` enforcement + PNG pixel masking after `"Show password"` (`G118`). | Slow-network spinner state not visually captured. |
