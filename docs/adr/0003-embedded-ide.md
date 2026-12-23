# ADR-0003: Embedded Local IDE Inside Bridge

- **Status:** Draft / Proposed (2026-12-23 — design only, not yet implemented)
- **Owner:** Abe
- **Related:** [`ADR-0002`](0002-full-chromium-fork.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md)

## 1. Context

Bridge's five-part goal is a single local universal agent app combining:
**IDE + Browser + Browser agent + OS agent + Relay**.

Writing a full code editor, language-server client, git diff viewer, and integrated terminal from scratch would take months and distract from Bridge's browser/agent/security core. Instead, Bridge can embed an MIT-licensed VS Code web server managed by Core (`uab-daemon`) and opened as a privileged tab inside Bridge's Chromium browser.

## 2. Candidate Evaluation: `code-server` vs. `OpenVSCode Server`

| Criterion | `code-server` (Coder, MIT) | `OpenVSCode Server` (Gitpod, MIT) |
|---|---|---|
| License | MIT | MIT |
| Upstream sync | Tracks VS Code releases closely; widely deployed | Tracks VS Code directly with minimal patches |
| Windows native support | Official releases target Linux/macOS (Windows runs via WSL or npm source build) | Official releases target Linux/macOS (Windows via WSL) |
| Auth / token model | Built-in `--auth password` / hashed password / cookie or reverse-proxy auth | Built-in `--connection-token` / `--connection-token-file` per-launch secret |
| Extension marketplace | Open VSX Registry by default | Open VSX Registry by default |
| Footprint & maintenance | Single Node runtime bundle; active community | Smaller patch delta vs. upstream VS Code web |

### Recommendation (Draft)

- **Prefer `OpenVSCode Server` (MIT)** as the default backend for v1 because `--connection-token-file` maps 1-to-1 onto Core's per-launch random secret and `0600` file model, with minimal downstream patches on top of upstream VS Code Web. Keep the launcher behind a thin `IdeBackend` trait in `uab-daemon` so `code-server` can be swapped in without changing UI or security boundaries.
- **Extensions:** Use **Open VSX** exclusively (`https://open-vsx.org`). Microsoft's Visual Studio Marketplace terms prohibit non-Microsoft products from connecting to it.
- **Platform note (Windows + WSL):** On Windows, launch the IDE server inside WSL (matching Abe's dev workspace) or via a local Windows-compatible Node bundle once validated; bind strictly to `127.0.0.1` on an ephemeral high port chosen by Core.

## 3. Lifecycle & Startup

1. Core (`uab-daemon`) owns the IDE child process (never started automatically by web content or agents).
2. On user click (`Open IDE` in Bridge) or explicit operator API call (`POST /api/ide/start`), Core:
   - Generates a fresh 256-bit random connection token stored only in memory + a `0600` temp token file (removed on exit).
   - Binds the IDE server exclusively to `127.0.0.1:<ephemeral_port>` with `--connection-token-file`.
   - Ties the child process group to Core's shutdown handler and Global Kill Switch cleanup.
3. Bridge opens the IDE in a dedicated tab (`http://127.0.0.1:<port>/?tkn=...` exchanged immediately into an `HttpOnly; SameSite=Strict` session cookie, or proxied through a dedicated privileged Core origin so the token never stays in browser history).

## 4. Security Boundaries (Non-Negotiable)

Because the IDE includes an integrated terminal and arbitrary workspace write access, **its origin is privileged — equivalent to local OS shell execution**:

1. **Loopback + per-launch secret:** Bind strictly to `127.0.0.1` with a fresh per-launch secret; reject non-loopback `Host` headers and cross-origin `Origin` headers (matching Bridge Core's S0/R5 lockdown).
2. **Inaccessible to web pages:** Ordinary web pages and tabs must never be able to fetch, frame (`X-Frame-Options: DENY` / `frame-ancestors 'none'`), navigate to, or open popups pointing at the IDE origin (enforced in Core's `ProvenanceTracker` + `Extension` Fetch gate).
3. **Hard-blocked from the Browser Agent (R-IDE-1):** `browser_snapshot`, `browser_click`, `browser_type`, `browser_navigate`, `browser_open_tab`, `browser_screenshot`, and `browser_get_attribute` MUST hard-deny the IDE origin and any IDE tab in **all** modes (`Guard`, `Ask`, and `Auto`).
   - Rationale: if a browser agent could click or type inside the IDE tab, it could type arbitrary commands into the IDE's integrated terminal and completely bypass `os_shell_run` approvals and `os_fs` path allowlists.
   - Agents must continue interacting with code exclusively through `os_fs_*` and `os_shell_run` under Bridge's existing policy and approval gates.
4. **No secret leakage:** Never expose the IDE connection token or port in MCP tool outputs, snapshots, or peer relay messages.

## 5. Minimal v1 Scope (When Approved to Build)

Do not build the IDE until this ADR is accepted and M0 Chromium build milestones are in motion. First milestone scope:

- Start/stop IDE server from Bridge Control Center (`Open folder` picker).
- Open a local folder, edit files, and save.
- Integrated terminal for the human operator.
- Core enforcement tests proving web pages and browser-agent tools (`browser_*`) cannot reach, read, click, or type into the IDE origin.
