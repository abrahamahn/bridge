# ADR-0003: Embedded Local IDE Inside Bridge

- **Status:** Accepted Draft (2026-12-23 — updated with `code-server` 4.151.0+ & `ide.localhost` isolation)
- **Owner:** Abe
- **Related:** [`ADR-0002`](0002-full-chromium-fork.md), [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md)

## 1. Context

Bridge's five-part goal is a single local universal agent app combining:
**IDE + Browser + Browser agent + OS agent + Relay**.

Writing a full code editor, language-server client, git diff viewer, and integrated terminal from scratch would take months and distract from Bridge's browser/agent/security core. Instead, Bridge runs an MIT-licensed VS Code web server managed by Core (`uab-daemon`) and opens it as a privileged tab inside Bridge's Chromium browser.

## 2. Candidate Evaluation: `code-server` vs. `OpenVSCode Server`

| Criterion | `code-server` (Coder, MIT) | `OpenVSCode Server` (Gitpod, MIT) |
|---|---|---|
| License | MIT | MIT |
| Maintenance cadence | Actively released (latest release Dec 2026, `>= 4.151.0`) | Slower release cadence (latest observed release Feb 2026) |
| Runtime target | Linux/WSL & macOS (no native Windows release — runs in WSL alongside dev workspaces) | Linux/WSL & macOS |
| Auth / config model | `--auth password` via `0600` YAML config (`password:` never in `argv`) | `--connection-token-file` |
| Hardening flags | `--disable-proxy`, `--disable-file-cache`, `--disable-telemetry`, `--bind-addr 127.0.0.1:<port>` | Limited built-in proxy/cache disable flags |
| Extension marketplace | Open VSX Registry (`https://open-vsx.org`) | Open VSX Registry |

### Decision

- **Use `code-server >= 4.151.0` (MIT)** managed by Core (`uab-daemon`) in WSL/Linux (behind a thin `IdeManager` abstraction so backends stay swappable).
- **Extensions:** Use **Open VSX** exclusively. Microsoft's Visual Studio Marketplace terms prohibit non-Microsoft products from connecting to it.

## 3. Lifecycle & Startup

1. Core (`uab-daemon`) owns the `code-server` child process (never started automatically by web pages or MCP agents).
2. On explicit operator request (`POST /api/ide/start` behind Core admin auth), Core:
   - Validates the requested workspace folder exists and is a directory.
   - Allocates a free ephemeral port on `127.0.0.1`.
   - Generates a fresh 256-bit random password written ONLY to an ephemeral `0600` config file inside Core's protected runtime directory (never passed in CLI `argv`, never logged, deleted on stop/drop).
   - Launches `code-server` in its own process group (`process_group(0)`) with:
     - `--bind-addr 127.0.0.1:<port>`
     - `--auth password`
     - `--config <0600_config_path>`
     - `--disable-proxy` (prevents arbitrary port-forwarding through `/proxy/<port>`!)
     - `--disable-file-cache`
     - `--disable-telemetry`
     - `--disable-update-check`
   - Registers the active port in Core's `IdeOriginGuard` BEFORE spawning the child so zero startup race exists.
3. Bridge opens the IDE on its **own dedicated loopback hostname**: `http://ide.localhost:<port>/?folder=<workspace>` (RFC 6761 `.localhost` resolves to `127.0.0.1` in Chromium while isolating cookies from `http://127.0.0.1:4890` and `http://127.0.0.1:4789`, because browsers share cookies across ports on the same host!).

## 4. Security Boundaries (Non-Negotiable — `R-IDE-1` through `R-IDE-6`)

Because the IDE includes an integrated terminal and arbitrary workspace write access, **its origin is privileged — equivalent to local OS shell execution**:

1. **`R-IDE-1` — Hard-block ALL Browser Agent tools:** `browser_open_tab`, `browser_navigate`, `browser_snapshot`, `browser_click`, `browser_type`, `browser_select_option`, `browser_scroll`, `browser_screenshot`, and `browser_get_attribute` MUST immediately reject (`IDE_ORIGIN_FORBIDDEN`) any URL or tab matching `ide.localhost` (any port) OR `127.0.0.1:<ide_port>` / `localhost:<ide_port>` / `[::1]:<ide_port>` in **all** permission modes (`Guard`, `Ask`, and `Auto`), even if `allowedSites` is `["*"]`! `browser_tabs` omits privileged IDE tabs from agent listings.
   - Rationale: if a browser agent could read, click, or type into the IDE tab, it could execute arbitrary commands in the IDE terminal and bypass `os_shell_run` approvals and `os_fs` path allowlists. Agents must keep using `os_fs_*` and `os_shell_run`.
2. **`R-IDE-2` — Inaccessible to web pages:** Core's `gate_triggered_navigation` and `ProvenanceTracker` hard-block any web page link navigation, form submission, redirect, or popup targeting `ide.localhost` or the active IDE port.
3. **`R-IDE-3` — Cookie & host isolation:** Served strictly on `ide.localhost:<port>` (never `127.0.0.1` in browser tabs), with `--disable-proxy` and `--disable-file-cache` enabled on `code-server`.
4. **`R-IDE-4` — Secret hygiene:** Per-launch random password lives ONLY in a `0600` config file (deleted on stop/exit), NEVER in process `argv`, NEVER in `GET /api/ide/status`, NEVER in audit logs, and Core's `uab-os` hard denylist blocks `os_fs_*` from reading Bridge's IDE runtime secret directory. Password reveal requires an explicit admin `POST /api/ide/reveal-password` with `X-Bridge-User-Gesture: trusted`.
5. **`R-IDE-5` — Operator-only lifecycle:** Only Core admin endpoints (`/api/ide/*`) can start/stop the IDE; MCP agents have zero tools to start, stop, or inspect the IDE password or port.
6. **`R-IDE-6` — Clean teardown:** Core kills the `code-server` process group and wipes its `0600` config file on `/api/ide/stop` and daemon shutdown.

## 5. Minimal v1 Scope

- Core-managed `IdeManager` + `IdeOriginGuard` enforcing `R-IDE-1`..`R-IDE-6` across `uab-core`, `uab-mcp`, `uab-os`, and `uab-daemon`.
- Minimal `IDE` tab in Bridge Core Control Center (folder picker/input, Start / Stop / Open `ide.localhost` tab / Copy password, live status).
- Automated security test suite verifying `R-IDE-1`..`R-IDE-6` (blocked browser agent tools even in Auto `["*"]`, blocked web navigation/forms/popups, secret file denylist, no password in argv/status).
- Integration with local `code-server >= 4.151.0`: open folder, edit file, save, integrated terminal.
