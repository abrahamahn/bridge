---
name: agaside-bridge
description: >-
  Communicate with the specific Aside browser session explicitly bound to this
  Antigravity conversation, and trigger Human-in-the-Loop Mobile Verification
  handoffs (GitHub Mobile, Google Prompt, Apple, Google Authenticator, Facebook,
  Instagram).
---

# AgAside Session Bridge (Antigravity Side)

Use the `agaside-bridge` MCP server to collaborate with the Aside browser session
paired to **this** conversation (deny-by-default isolation prevents cross-talk
with any other session).

## Workflow

1. **Discover your bound channel**: Call `bridge_list_my_bindings` first.
   If no binding exists, ask the user to pair this conversation in the AgAside
   Control Center (`http://127.0.0.1:4789`).
2. **Delegate browser work or send context**: Call `bridge_send_to_aside` with
   clear instructions and any file paths or URLs in `attachments`.
   - Default (`push_resume`) delivers immediately to the paired Aside session
     and returns Aside's answer when it finishes within `waitSeconds` (or
     auto-falls back to `push_queue` if Aside is mid-step).
3. **Check live Aside progress or unread replies**:
   - Call `bridge_receive_from_aside` to read queued messages.
   - Call `bridge_inspect_aside_session` to check the paired Aside session's
     live status and latest answer.
4. **Human-in-the-Loop Mobile Verification**:
   Whenever a workflow hits 2FA or mobile device approval, call
   `bridge_request_human_verification` with the matching provider preset:
   - `github_mobile` (include the 2-digit `challengeCode` shown on screen)
   - `google_prompt` (include the 2-digit `challengeCode` shown on screen)
   - `apple_verify` (6-digit Apple trusted-device code or Allow confirmation)
   - `google_authenticator` (6-digit TOTP code)
   - `facebook_verify` (Facebook app approval or 2FA code)
   - `instagram_verify` (Instagram "This Was Me" or 2FA code)
   Then wait for the user's confirmation via `bridge_check_handoff(handoffId)`
   or the next resumed turn. Never attempt to bypass CAPTCHAs or OS prompts.
