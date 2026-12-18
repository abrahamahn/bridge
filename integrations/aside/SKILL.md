---
name: agaside-bridge
description: >-
  Send browser task results, extracted data, and URLs from this Aside session
  back to its explicitly bound Antigravity dev conversation, and alert the user
  on their phone when hitting GitHub Mobile, Google, Apple, Google Authenticator,
  Facebook, or Instagram verification prompts.
---

# AgAside Session Bridge (Aside Side)

When working in an Aside session paired with an Antigravity conversation via
AgAside Bridge (`http://127.0.0.1:4789/mcp/aside`):

1. **Always pass your scoped `channelToken`** (included in messages pushed from
   Antigravity, or copied from the AgAside Control Center) to prove access to
   your assigned channel.
2. **Send findings back to Antigravity**: Call `bridge_send_to_antigravity`
   with structured results, extracted logs/DOM snippets, or URLs.
3. **Check messages from Antigravity**: Call `bridge_receive_from_antigravity`.
4. **Mobile Verification Handoff**:
   If a page triggers a human verification check, DO NOT loop or guess codes.
   Immediately call `bridge_request_human_verification` with:
   - `category`: `github_mobile`, `google_prompt`, `apple_verify`,
     `google_authenticator`, `facebook_verify`, `instagram_verify`, `2fa_code`,
     or `oauth_login`
   - `challengeCode`: the on-screen 2-digit number (for GitHub Mobile / Google Prompt)
   - `accountHint`: email or username being verified
   - `title`: short summary of what is waiting
   Then pause until the user confirms on their phone (which automatically resumes
   this Aside session or resolves `bridge_check_handoff`).
