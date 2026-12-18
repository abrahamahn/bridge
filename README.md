# darii (`darii.dev`)

**Darii** (*다리*, Korean for *bridge*) is a **session-scoped**, deny-by-default bidirectional bridge connecting **Antigravity (WSL2/Linux)**, **Aside (Windows/macOS)**, and a **Mobile Companion PWA** (iOS / Android).

Pair individual `Antigravity conversation ↔ Aside browser session` channels so they can cross-communicate back and forth automatically—without copying and pasting, and without exposing unrelated sessions.

---

## 2-Minute Quickstart

### Step 1 — Install & Auto-Configure Antigravity (One Command)
```bash
git clone https://github.com/abrahamahn/bridge.git
cd bridge
pnpm install
pnpm setup
```
`pnpm setup` automatically:
- Builds the project (`tsc`)
- Safely merges `agaside-bridge` MCP, identity-guard hooks, skill, and optional sidecar into `~/.gemini/config/` *(backs up existing files as `.bak`)*
- Verifies Aside CLI (`aside.exe` / `aside`), Antigravity `ConversationService`, `agentapi`, and Tailscale HTTPS
- Prints the exact 1-line command for Aside

### Step 2 — Start the Bridge & Open Control Center
```bash
pnpm start:lan
```
Open **`http://localhost:4789`** in **Chrome or Edge on Windows** *(do not open it inside an Aside browser tab; Edge/Chrome also lets you click **Install app** for a standalone desktop window)*.

> You can also run the Antigravity setup anytime via the **1-Click Install** button inside **Quickstart & Setup** in the Control Center UI.

### Step 3 — Pair Specific Sessions & Monitor Live
1. Open the **Bindings** tab → pick one **Antigravity conversation** (left) and one **Aside session** (right) → click **Bind** (enforced unique per session pair — no duplicates).
2. Switch to **Monitor** to watch live cross-communication across all channels, inspect live Antigravity ⇄ Aside context, and run in-bridge commands (`/steer`, `/queue`, `/both`, `/inspect`, `/stop`, `/pause`, `/reset-hops`, `/verify`).
3. **Two-way sync already works with zero Aside MCP setup** (Aside replies are captured via `aside.exe` + `transcriptRevision` watcher and pushed directly into the paired Antigravity conversation via `agentapi`).

### Step 4 — Optional: Add Direct Bridge Tools Inside Aside (1-Line Paste)
If you also want Aside to call `bridge_send_to_antigravity` and `bridge_request_human_verification` directly:
1. Open **Aside → Settings → Capabilities → Connectors → Add a custom connector**.
2. Set **Name** to `Darii`, **Type** to **Command**.
3. Copy the 1-line command from **Setup** in the Control Center (or `pnpm setup` output), paste into **Command**, leave **Environment variables** blank, and click **Add**.

---

## Instant Delivery (Fixing `"queued"` Messages in Antigravity)

By default, Aside → Antigravity messages push **immediately** (no waiting for your next turn) using `~/.gemini/antigravity/bin/agentapi send-message` — even when running the bridge from a normal terminal outside an Antigravity Sidecar.

If a message ever shows `queued` instead of `delivered_push`:
1. Make sure you ran **`pnpm setup`** (or clicked **1-Click Install Antigravity** in **Quickstart & Setup**) so Antigravity's hooks keep live language-server credentials refreshed in `~/.agaside-bridge/runtime.json`.
2. Restart the bridge daemon (`Ctrl+C`, then `pnpm start:lan`) so it runs the latest build with automatic `~/.gemini/antigravity/bin/agentapi` discovery.
3. Open **Quickstart & Setup → Connection Health** and confirm:
   - **Antigravity ConversationService**: `Connected`
   - **Antigravity Push Wake (`agentapi`)**: `Active Push`
4. *(Optional)* Enable **AgAside Session Bridge** in Antigravity's **Automations / Sidecars** dashboard to auto-start the bridge with Antigravity and use `--as-user` delivery.

---

## Easier HTTPS Setup (Recommended for Mobile & Aside `Remote HTTPS`)

Mobile PWA notifications, clipboard paste, and Aside's **Remote HTTPS** connector all prefer a **trusted HTTPS** origin.

### Option A — Trusted HTTPS via Tailscale Serve (Best, 1 Command)
Keep the bridge running (`pnpm start:lan`) and expose it privately to your own Tailscale tailnet with an automatic Let's Encrypt certificate:
```bash
tailscale serve --bg 4789
```
Now you get a trusted `https://<your-machine>.<tailnet>.ts.net` URL that works:
- In **Aside → Add a custom connector → Remote HTTPS**: `https://<your-machine>.<tailnet>.ts.net/mcp/aside`
- On your **iPhone / Android Mobile Companion PWA** (with Web Notifications, Clipboard Paste, and Add to Home Screen) from anywhere!

### Option B — Local Self-Signed HTTPS (`--https`)
```bash
pnpm start:https
# or provide trusted mkcert files:
node dist/cli.js serve --lan --tls-cert ./cert.pem --tls-key ./key.pem
```

---

## Automatic Back-and-Forth Collaboration

Once Antigravity is set up (`pnpm setup` or **1-Click Install**) and two sessions are paired:
- **Start from Antigravity**: Tell your Antigravity session *"Cross-communicate with my bound Aside session to verify `<task>` and go back and forth until fixed."*
- **Start from Relay Chat**: Send a task to **Aside** or **Antigravity** on a bound channel.
- Each incoming message carries cross-communication instructions so Antigravity calls `bridge_send_to_aside` and Aside replies automatically back via `agentapi` / MCP.
- **Safety Guard**: Automatic bursts cap at **6 consecutive hops** (reset whenever you send a new message) and stop immediately when a reply includes `[BRIDGE_DONE]`, preventing runaway AI-to-AI loops.

---

## Mobile Companion & Verification Action Center

1. Open **Quickstart & Setup → Pair Mobile Companion** (or run `node dist/cli.js pair-mobile`), scan the QR code on your phone, tap **Add to Home Screen** (iOS) / **Install App** (Android), and tap **Alerts**.
2. First-class human-in-the-loop verification cards (auto-detected every 5s from bound Aside sessions or triggered via `bridge_request_human_verification`):
   - **GitHub Mobile** & **Google Prompt** — displays the on-screen 2-digit number prominently on your phone
   - **Apple Verification** & **Google Authenticator** — numeric keypad + Paste button; 6-digit codes are redacted from persistent audit logs and scrubbed after one-time delivery
   - **Facebook** & **Instagram** — app approval or 2FA code entry
3. **iOS Shortcuts / Android Tasker Webhook**:
   ```http
   POST https://<your-bridge>/api/mobile/shortcuts/resolve
   Authorization: Bearer <paired-mobile-token>
   Content-Type: application/json

   { "status": "completed", "code": "123456" }
   ```

---

## Security & Isolation Guarantees

- **Deny-by-Default Allowlist**: Only explicitly paired `(Antigravity conversationId ↔ Aside sessionId)` channels can communicate; all other sessions are rejected and logged in **Audit**.
- **Tamper-Proof Antigravity Identity**: The `PreToolUse` hook stamps `_verifiedConversationId` directly from Antigravity's runtime payload so no session can spoof another session's ID.
- **Per-Channel Controls**: Direction (`bidirectional`, `agy_to_aside`, `aside_to_agy`), Push vs Inbox delivery modes, TTL auto-expiry, Pause/Resume, Token Rotation, and Revocation.
- **Auto-Disconnect on Quit & Token Handshake on Reconnect**: Whenever `darii` exits (`SIGINT`/`SIGTERM`/`SIGHUP`)—or restarts after a crash—all active bindings are automatically closed (`revoked`) and their channel tokens rotated (pass `--keep-bindings` to persist across restarts). Clicking **Reconnect** in the UI automatically delivers the fresh `channelToken` back to Aside.

## CLI Cheat Sheet

```bash
pnpm setup                      # Build + auto-configure Antigravity + print Aside command
pnpm start:lan                  # Start bridge on 0.0.0.0:4789 (HTTP)
pnpm start:https                # Start bridge on 0.0.0.0:4789 (local HTTPS)
node dist/cli.js doctor         # Check Aside CLI, Antigravity API, agentapi, network URLs
node dist/cli.js sessions       # List live Antigravity conversations & Aside sessions
node dist/cli.js bind --agy <convId> --aside <asideId> --name my-pair
node dist/cli.js pair-mobile    # Print terminal QR code to pair your phone
```
