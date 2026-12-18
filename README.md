# AgAside Bridge

A **session-scoped**, deny-by-default bidirectional bridge connecting **Antigravity (WSL2)**, **Aside (Windows)**, and a **Mobile Companion PWA** (iOS / Android).

Instead of copying and pasting between Antigravity and Aside—or exposing every browser session globally—AgAside lets you explicitly pair individual sessions (`Antigravity conversationId ↔ Aside sessionId`) with per-pair Push/Inbox delivery, direction limits, TTLs, audit logs, and **Human-in-the-Loop Mobile Verification Handoffs**.

## Key Features

- **Deny-by-Default Session Isolation**: Only explicitly bound session pairs can message or inspect each other. Cross-session access attempts are blocked and logged in the audit trail.
- **Tamper-Proof Antigravity Identity**: Included `PreToolUse` hook stamps `_verifiedConversationId` from Antigravity's runtime payload onto every bridge MCP call so no session can spoof another session's ID.
- **Hybrid Delivery (Configurable Per Pair)**:
  - **Antigravity → Aside**: Uses Windows `aside.exe` via WSL2 interop (`aside session resume / queue / steer --json`, auto-falling back to `queue` when Aside is busy) or queues to the Aside MCP inbox.
  - **Aside → Antigravity**: Uses Antigravity Sidecar `agentapi send-message` for instant push wake, OR automatically injects unread messages via the `PreInvocation` hook / `bridge_receive_from_aside`.
- **Desktop + Mobile Companion PWA**: Installable as a standalone Windows app (Edge/Chrome/Aside "Install App") and on iOS/Android ("Add to Home Screen") using one-time QR pairing with scoped bearer tokens.
- **Mobile Verification Action Center + Auto-Watcher**: Background watcher polls active bound Aside sessions every 6 seconds to auto-detect waiting auth prompts, alongside MCP tools (`bridge_request_human_verification`). Includes first-class human-in-the-loop templates for:
  - **GitHub Mobile** (displays the 2-digit number prominently on your phone)
  - **Google Prompt** (displays the 2-digit number + Google app launcher)
  - **Apple Verification** (6-digit trusted-device code input + Allow confirmation)
  - **Google Authenticator** (numeric keypad + Paste button for 6-digit TOTP)
  - **Facebook** & **Instagram** (in-app approval or 2FA code entry)
  - Sensitive 6-digit codes are automatically **redacted** from persistent audit logs and scrubbed after one-time delivery.

## Quick Start

```bash
pnpm install
pnpm build

# Verify Aside CLI (Windows interop), Antigravity ConversationService, and Node SQLite
pnpm cli doctor

# Start the bridge daemon (use --lan for mobile phone access over LAN/Tailscale)
pnpm start
# or for LAN / Tailscale mobile access:
node dist/cli.js serve --lan --port 4789
```

Open **http://127.0.0.1:4789** on Windows (you can install it from Chrome/Edge/Aside as a standalone desktop app).

## Wiring Into Antigravity (WSL2)

1. **MCP Server**: Merge [integrations/antigravity/mcp_config.json](integrations/antigravity/mcp_config.json) into `~/.gemini/config/mcp_config.json`:
   ```json
   {
     "mcpServers": {
       "agaside-bridge": {
         "url": "http://127.0.0.1:4789/mcp/antigravity"
       }
     }
   }
   ```
2. **Identity Enforcement + Auto-Inbox Hooks**: Merge [integrations/antigravity/hooks.json](integrations/antigravity/hooks.json) into `~/.gemini/config/hooks.json` (or `.agents/hooks.json` per workspace).
3. **Optional Sidecar (for instant Aside → Antigravity push wake via `agentapi`)**: Copy [integrations/antigravity/sidecar.json](integrations/antigravity/sidecar.json) to `~/.gemini/config/sidecars/agaside-bridge/sidecar.json` and enable **AgAside Session Bridge** in Antigravity's Automations/Sidecars dashboard.
4. **Skill**: Copy [integrations/antigravity/skills/agaside-bridge/SKILL.md](integrations/antigravity/skills/agaside-bridge/SKILL.md) to `~/.gemini/config/skills/agaside-bridge/SKILL.md`.

## Wiring Into Aside (Windows)

1. In Aside, go to **Settings → Capabilities → MCP Servers** and add a custom Streamable HTTP MCP server:
   - **URL**: `http://127.0.0.1:4789/mcp/aside`
   - *(Optional per-channel pin)*: `http://127.0.0.1:4789/mcp/aside?channelToken=<your-channel-token>`
2. Optionally add [integrations/aside/SKILL.md](integrations/aside/SKILL.md) as a custom skill in Aside so browser agents automatically trigger Mobile Verification cards whenever hitting 2FA/login approvals.

## Pairing Your Phone (Mobile Companion PWA)

1. Start the daemon with LAN/Tailscale access:
   ```bash
   node dist/cli.js serve --lan --port 4789
   ```
   *(If accessing from Windows LAN into WSL2, Tailscale inside WSL2 or `netsh interface portproxy` / WSL2 mirrored networking makes your phone reach `http://<ip>:4789` seamlessly.)*
2. Open **Setup & Audit → Pair Mobile Companion** (or run `node dist/cli.js pair-mobile`) and scan the QR code on your phone.
3. On iOS Safari tap **Share → Add to Home Screen** (or Android Chrome **Install App**) and tap **Alerts** to enable notifications.

### iOS Shortcuts / Android Tasker Webhook

```http
POST http://<bridge-host>:4789/api/mobile/shortcuts/resolve
Authorization: Bearer <paired-mobile-token>
Content-Type: application/json

{
  "status": "completed",
  "code": "123456"
}
```
Omitting `handoffId` resolves the newest pending verification handoff and resumes the waiting session immediately.

## CLI Reference

```bash
node dist/cli.js doctor
node dist/cli.js sessions
node dist/cli.js bind --agy <conversationId> --aside <asideSessionId> --name jobs-sync
node dist/cli.js bindings
node dist/cli.js pause jobs-sync
node dist/cli.js resume jobs-sync
node dist/cli.js send jobs-sync --to aside "Check latest notifications and report back"
node dist/cli.js handoff create --category github_mobile --title "GitHub deploy login" --code 47
node dist/cli.js handoff resolve <handoffId> --status completed
node dist/cli.js pair-mobile --label "My iPhone"
```
