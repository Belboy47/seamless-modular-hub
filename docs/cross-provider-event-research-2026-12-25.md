# Cross-Provider Event Integration Research & Interoperability Analysis (2026-12-25)

## 1. Reference Implementations & Agent Relay Analysis

All six target repositories and both Agent Relay projects (`AgentWorkforce/relay` and `agent-relay.dev` are distinct Apache-2.0 projects sharing the name) were inspected as of 2026-12-25.

| Project | License & Stack | Event Delivery & Session Model | Auth, Persistence & Recovery | Reusable Patterns for SMH | What SMH Explicitly Avoids |
| --- | --- | --- | --- | --- | --- |
| **Concord MCP** (`get-concord-ai/concord-mcp`) | MIT; TypeScript, SQLite | 5 MCP tools; piggybacks waiting messages on tool results; Git `commondir` worktree canonicalization; 3-signal liveness (`heartbeat`, `activity`, `status`) | Local SQLite; monotonic `expected_version` CAS; `idempotency_key`; `CONCORD_ALLOWED_ROOTS` allowlist; no local auth | `expected_version` CAS, `idempotency_key`, 3-signal liveness, waiting-message piggybacking | IP-retaining telemetry without auto-expiry; unauthenticated local mode |
| **Repowire** (`prassanna-ravishankar/repowire`) | MIT; Go, SQLite | Local HTTP/WS + remote Streamable HTTP (`get_reply` long-polls 0-20s; cannot push unsolicited into idle ChatGPT); daemon-minted thread certs | SQLite OAuth 2.0 (DCR caps, PKCE S256 only, rotating refresh with reuse-revocation, hashed-only tokens); remote `ask_agent` tracker is in-memory | SQLite OAuth DCR caps + PKCE S256 + refresh reuse-revocation, hashed-only credentials | In-memory in-flight RPC/ask correlation lost on restart |
| **Hermes Agent** (`NousResearch/hermes-agent`) | MIT (fork notice bars reusing Nous's Google OAuth ID); Python/TS | Gateway + HMAC webhook (`X-Hub-Signature-256`) + ACP adapter + cron; session turn-leases & `lineage_adoption` | Fail-closed webhook startup (refuses without secret); SQLite `state.db`; known Dec 2026 sync SQLite writes wedging asyncio loop | Fail-closed webhook auth, suspend-aware cooldowns, turn-leases | Blocking sync SQLite writes on async executor threads |
| **OpenClaw** (`openclaw/openclaw`) | MIT; TS/Node + Rust crates, SQLite/PG | Gateway WS/HTTP + `mcp-events` plugin (MCP `2026-07-28` OpenAI profile) + Gmail Pub/Sub; separates logical `sessionKey` from stored session (`isolated` vs `persistent`) | Token-distinct hook auth, loopback-included rate limit, DNS-pinning SSRF guard; durable ingress queue (`maxPendingEvents` 10k, atomic claim->receipt) | Logical vs. stored session separation, durable ingress queue, DNS-pinning SSRF guard | In-memory hook idempotency cache; query-param tokens |
| **hoptell** (`EminUZUN/hoptell`) | Apache-2.0; Node + optional Rust/WASM | WS relay + hooks + tmux idle nudges (no message text in nudges) + loopback MCP (Origin refused) | OIDC broker with rotating-refresh reuse kill; CAS policy grants (`--rev`/`--policy-rev`); zero-JS 60s approval UI; offline direct msgs queued in memory | CAS policy revisions, content-free wake nudges, Origin-refused loopback MCP | In-memory offline queues; unreviewed experimental E2EE |
| **Agent Tincan** (`mvanhorn/agent-tincan`) | MIT; Go, Tailscale `tsnet`, SQLite | 8 wake methods including SEP-3415 `mcp-events`, metadata-only Standard Webhooks, email; send journal (90m TTL); max 4 hops / cycle -> HTTP 409 | Tailscale `WhoIs` + owner approval hold queue; SQLite durable queue + claim leases + progress renewal + hash-chained audit log | Send journal preventing double-send on requeue, hop/cycle detection, hash-chained audit log, metadata-only wakes | Chrome-extension browser-session scraping (`*-web` adapters) |
| **Agent Relay (A)** (`AgentWorkforce/relay`) | Apache-2.0; Rust/TS | Channels/DMs, Relayfile webhook-to-VFS, Cloud-gated shared sessions | Role-separated token classes (node/agent/observer/worker enrollment via stdin/file) | Role-separated token classes, Relayfile typed webhook mapping | Cloud-gated session search for self-hosted deployments |
| **Agent Relay (B)** (`agent-relay.dev`) | Apache-2.0; Python | Local IPC daemon, JSONL logs, optional rate-limit header proxy, `.agent-relay/` handoff/resume packets | Local config only; proxy requires local CA trust | Structured handoff packets on switch/rate-limit | Local-CA MITM proxy as default; JSONL-only state without SQLite |

## 2. Native MCP Events (ChatGPT Web + Final SEP-3415)

- **Specification status:** The finalized Events extension is **SEP-3415** (`io.modelcontextprotocol/events`, Beta under MCP `2026-07-28`), while OpenAI's ChatGPT MCP Events guide tracks the pre-final prototype (`capabilities.events: {}`, `webhook-id = eventId`, error codes `-32011..-32015` vs. SEP-3415's `capabilities.extensions["io.modelcontextprotocol/events"]`, per-delivery `webhook-id`, and `-32023..-32027`).
- **SMH implementation (`server/src/dashboard/mcp_events.rs`):**
  - Advertises both `"events": {}` and `"extensions": { "io.modelcontextprotocol/events": { "listChanged": false } }` on `initialize` and `server/discover`.
  - Implements `events/list`, `events/subscribe`, and `events/unsubscribe` (webhook mode only, matching ChatGPT's supported profile).
  - Derives deterministic `subscription_id` from `(principal, delivery.url, event_name, canonical_json(arguments))` via SHA-256.
  - Validates `whsec_<base64>` secrets (24-64 decoded bytes), signs all challenge and event POSTs with Standard Webhooks `HMAC-SHA256` (`v1,<base64>`), sets `webhook-id`, `webhook-timestamp`, `webhook-signature`, and `X-MCP-Subscription-Id`, enforces the 256 KiB payload cap, blocks SSRF via connection-time DNS resolution + IP pinning + no redirects (with explicit `SMH_ALLOW_LOOPBACK_WEBHOOKS=1` dev-only opt-in), and never retries HTTP `410` or `413`.
  - Emits opaque triage metadata only (`message_id`, `correlation_id`, `from_agent`, `to_agent`, `kind`); full payloads are retrieved via authenticated `smh_get_message`.

## 3. Gemini Web Tasks & Gmail Monitors

- **Official capabilities (`support.google.com/gemini/answer/17094710`, `answer/17209137`, Google Connected Apps MCP docs):**
  - Gmail monitors require **Google AI Pro or Ultra** on a **personal Google Account** (18+, History on; unavailable in EEA, UK, Switzerland, Nigeria; not on Work/School accounts). Limits: 50 active schedules, 15 concurrent running tasks, approximate/non-real-time trigger latency.
  - Gemini Web Custom Connected Apps require **Streamable HTTP (`2025-03-26+`)**, **OAuth 2.1 + PKCE (`S256`)** with RFC 7591 `registration_endpoint` (or manual client credentials), **non-rotating refresh tokens**, and explicit tool annotations (`readOnlyHint: true`, `destructiveHint: false` on read tools; omitted annotations default to destructive).
  - **Unverified externally:** Official docs do not guarantee whether a Gmail-monitor-triggered standard Gemini Task preserves the same LLM context across firings, nor whether background runs can invoke `readOnlyHint: true` custom MCP tools without interactive confirmation.
- **SMH `gemini_web_tasks` adapter:** Separate from `gemini_cli`. Builds metadata-only Gmail wake-up notifications containing only opaque `message_id` and `correlation_id` (zero task payload or credentials) and marks session continuity `unverified` until confirmed by live testing.

## 4. Interoperability: A2A v1.0 & Agent Client Protocol (ACP v1)

Note: IBM's REST-based *Agent Communication Protocol* (BeeAI) merged into Linux Foundation **A2A** in August 2025. **Agent Client Protocol (ACP v1)** (`agentclientprotocol.com`) is the active JSON-RPC 2.0 stdio protocol for driving local coding agents.

| SMH Interface | A2A v1.0 Overlap | ACP v1 Overlap | Recommendation |
| --- | --- | --- | --- |
| **Agent Registry** (`agents.rs`) | `AgentCard` at `/.well-known/agent-card.json` (`skills[]`, `supportedInterfaces[]`, JWS signatures) | `initialize` capability exchange for local CLI subprocesses | Keep SMH's SQLite registry authoritative; project `AgentCard` JSON at the edge when cross-org discovery is needed. |
| **`MessageEnvelope`** (`agents.rs`) | `Message` (`messageId`, `contextId`, `taskId`, `parts[]`) | `session/prompt` (`ContentBlock[]`) & `session/update` | Translate at an A2A edge adapter; preserve SMH's 5-stage delivery tracking and retry/TTL metadata internally. |
| **Task Lifecycle** (`tasks.rs`) | `Task` (`SUBMITTED`, `WORKING`, `INPUT_REQUIRED`, `AUTH_REQUIRED`, `COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`, `artifacts[]`) | Prompt-turn scoped (`session/prompt` -> `stopReason`); no durable queue | Align future external task views to A2A v1.0 states; retain SMH's `interrupted` state, exclusive leases, and `task_checkpoints` for crash recovery. |
| **`StdioJsonRpcRuntime`** (`client/src/plugins/external.rs`) | No stdio binding | Direct match: newline-delimited JSON-RPC 2.0 over stdio (`initialize`, `session/new` passing `mcpServers[]`, `session/prompt`, `session/cancel`) | Consider an ACP v1 adapter for local coding-agent subprocesses in a future milestone while keeping `PluginRuntime` for lightweight tool plugins and future WASM. |
| **MCP Server + Events** (`mcp.rs`, `mcp_events.rs`) | Explicitly complementary (MCP = tools/events; A2A = agent delegation) | Explicitly complementary (ACP passes `mcpServers[]` to spawned agents) | Keep MCP Streamable HTTP + SEP-3415 Events as SMH's primary tool and event ingress/egress surface. |

**What remains uniquely SMH (not replaced by A2A, ACP, or MCP):** cross-provider bridging (ChatGPT Web MCP Events <-> Gemini Web Tasks <-> local nodes), centralized action-time authorization/ACLs, durable webhook subscription ownership, and hub-level checkpoint reconciliation after crashes.

---

## 6. Verified OpenAI MCP Events Profile vs. Final SEP-3415 Hardening Delta

| Dimension | OpenAI MCP Events Guide (Oct 2, 2026) | SEP-3415 Final (Nov 19, 2026, `io.modelcontextprotocol/events`) | SMH Hardened Behavior |
| --- | --- | --- | --- |
| **Error codes** | `-32011..-32015` (e.g., `-32015` `CallbackEndpointError` with `data.reason`) | `-32023` (`NotFound`), `-32024` (`Forbidden`), `-32025` (`ResourceExhausted`), `-32026` (`Unsupported`), `-32027` (`CallbackEndpointError`), `-32020` (`HeaderMismatch`), `-32602` (`InvalidParams`) | Defaults to SEP-3415 (`-32023..-32027`); set `SMH_MCP_EVENTS_PROFILE=openai` for `-32011..-32015` compatibility. |
| **`webhook-id`** | Uses `event.eventId` | Unique per `(subscription, event)` delivery; MUST NOT be derived from `eventId`; retries MUST keep identical `webhook-id` while recomputing fresh `webhook-timestamp` and `webhook-signature` | Persists unique `msg_<hex>` `delivery_id` per subscription delivery before I/O; reuses identical `webhook-id` across retries with fresh timestamp/HMAC. |
| **Cursor semantics** | `cursor` / `nextCursor` on `events/list`; `events/subscribe` takes `cursor` and returns `{ id, refreshBefore, cursor, truncated }` | Same pagination & opaque monotonic cursor; `truncated: true` signals skipped history | Implements `cursor`/`nextCursor` pagination on `events/list` and sets `truncated: true` on `events/subscribe` when a supplied cursor is not in retained history. |
| **Subscription expiration** | `ttlMs` request -> ISO-8601 UTC `refreshBefore`; client renews via `events/subscribe` before `refreshBefore` | Server MUST grant `<= requested ttlMs`; returns `refreshBefore: null` only if `ttlMs: null` was requested and persisted across restarts | Clamps granted TTL to `<= requested ttlMs`; returns `null` only on explicit `ttlMs: null`; deactivates expired subscriptions on enqueue and delivery. |
