# Live Test Guide: ChatGPT Web (MCP Events) & Gemini Web Tasks

This guide separates what is **implemented**, **simulated locally**, and **awaiting external live verification** (no live accounts, public endpoints, or production infrastructure have been modified).

## Status Matrix

| Capability | Status | Notes |
| --- | --- | --- |
| Native MCP Events (`initialize`/`server/discover`, `events/list`, `events/subscribe`, `events/unsubscribe`, challenge handshake, Standard Webhooks HMAC-SHA256, SSRF blocking, 410/413 non-retry) | **Implemented & locally verified** | Verified by Rust unit tests + `scripts/cross-provider-events-e2e.py` (Tokio & `--threaded`) against a local loopback webhook receiver. |
| 5-ID session separation & `claimed`/`unverified`/`verified`/`mismatched` binding semantics | **Implemented & locally verified** | `MCP-Session-Id` never yields `Continued`; mock wake-ups return `simulated`, never `live_triggered`. |
| `gemini_web_tasks` adapter + opaque-ID Gmail wake-up builder + MCP `smh_get_message` / `smh_ack_message` / `smh_complete_message` (`readOnlyHint` annotations) | **Implemented & simulated locally** | Zero task payload/secrets in wake-up emails verified in unit + E2E tests. |
| Live ChatGPT Web Work-chat MCP Events subscription & delivery | **Not yet externally verified** | Requires approved public HTTPS deployment behind Caddy/Nginx + OAuth 2.1 consent. |
| Live Gemini Web Tasks Gmail monitor trigger + background MCP tool execution + task-thread continuity | **Not yet externally verified** | Requires personal Google AI Pro/Ultra account in a supported region + approved public HTTPS deployment. |

---

## Prerequisites (When You Approve Public Deployment)

1. Expose **only** the public MCP listener (`--public-mcp-listen 127.0.0.1:8788 --public-origin <your-https-origin> --trust-proxy`) behind Caddy/Nginx with valid TLS. Keep the private dashboard (`127.0.0.1:8787`) local-only and **do NOT set `SMH_ALLOW_LOOPBACK_WEBHOOKS`** in production.
2. Confirm `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, and `/mcp` respond over HTTPS.
3. Register target agents in SMH (via `smh-server ctl` or admin `/api/agents/register`):
   - `chatgpt-web` with `adapter_kind: "chatgpt_mcp_events"`
   - `gemini-web-1` with `adapter_kind: "gemini_web_tasks"`

---

## Live Test A: ChatGPT Web — Native MCP Events

1. **Connect SMH in ChatGPT Web:** Add your public HTTPS `/mcp` endpoint as a custom MCP connector/plugin and complete the OAuth 2.1 + PKCE admin consent flow.
2. **Verify discovery & subscription in an eligible Work chat:**
   - Ask ChatGPT to watch SMH event `agent.message.received` filtered to `{"agent_id": "chatgpt-web"}` and, when triggered, call `smh_get_message` with the received `message_id`, acknowledge via `smh_ack_message`, perform the requested read-only check, and submit the result via `smh_complete_message`.
   - Confirm in SMH (`GET /api/events/subscriptions` with admin cookie) that a deterministic `sub_...` record was created with `verified_at` populated (confirming ChatGPT echoed the Standard Webhooks challenge).
3. **Trigger a live event from SMH:**
   - Send a test message to `chatgpt-web` via `POST /api/messages/send` with a unique `message_id` (e.g., `live-cgpt-001`) and harmless test payload.
   - Verify SMH dispatches `agent.message.received` with HTTP `2xx` (check audit log for `mcp_event_deliver` = `delivered`) and that the webhook payload contained only opaque IDs.
4. **Verify continuation & correlation:**
   - Observe whether ChatGPT responds **inside the same subscribed Work chat** and calls `smh_get_message` → `smh_ack_message` → `smh_complete_message` with `live-cgpt-001`.
   - Send a second message (`live-cgpt-002`) referencing context from `live-cgpt-001` to verify whether ChatGPT preserves conversation state across multiple event deliveries. Record the observed result before marking any session `verified`.

---

## Live Test B: Gemini Web Tasks — Gmail Monitor + MCP Connector

1. **Verify account eligibility:** Personal Google Account (18+, Google AI Pro or Ultra, History on, supported region; not EEA/UK/Switzerland/Nigeria, not Work/School).
2. **Connect SMH as a Custom Connected App on Gemini Web:**
   - Open `gemini.google.com` → **Menu** → **Settings** → **Connected Apps** → **Custom apps** → **Add a custom app**.
   - Enter your public HTTPS `/mcp` URL; complete OAuth 2.1 + PKCE linking (SMH exposes `registration_endpoint` for RFC 7591 DCR).
   - Verify `smh_get_message` and `smh_list_inbox` appear as read-only tools (`readOnlyHint: true`).
3. **Create the Gemini Task with a Gmail monitor (conversationally):**
   - Open a new **Task** on `gemini.google.com` and instruct Gemini:
     > "Whenever I receive an email with subject starting with `[SMH-WAKE] message:`, extract the `smh_message_id` from the email, call `smh_get_message` on my connected SMH app to fetch the message, call `smh_ack_message`, complete the authorized read-only request, and submit the result with `smh_complete_message`."
4. **Trigger Test 1 (opaque wake-up):**
   - Persist a test message (`live-gem-001`) for `gemini-web-1` in SMH via `POST /api/messages/send`.
   - Generate the sanitized email descriptor via `POST /api/gemini/wakeup-preview` (`{"message_id": "live-gem-001"}`). Verify the subject and body contain **only** the opaque message ID and correlation ID (no sensitive payload or tokens).
   - Manually send that exact email to your personal Gmail inbox (or via an approved mailer).
   - Wait for the Gmail monitor to fire (non-real-time latency is expected). Record:
     1. Trigger latency from email arrival to Gemini run start.
     2. Whether Gemini executes `smh_get_message` automatically or pauses for manual confirmation.
     3. Whether `smh_ack_message` and `smh_complete_message` succeed with correlated `live-gem-001`.
5. **Trigger Test 2 (thread continuity check — DO NOT assume preserved beforehand):**
   - Send a second message (`live-gem-002`) asking Gemini to recall a non-email fact from `live-gem-001`, and send its opaque wake-up email.
   - Observe whether Gemini executes inside the **same task thread with prior context intact** or starts a fresh isolated context. Only update SMH's `gemini_web_tasks` `session_continuation` capability if live evidence proves thread preservation.
